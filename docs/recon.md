# Offline reconnaissance inventory

`prowler.py recon` turns local files into a service inventory, a list of API
operations and a graph that shows how they relate. It works offline. Give it
at least one input file and an output directory. You can use each input flag
more than once. YAML files require PyYAML from `requirements.txt`.

## Example

```sh
cat > api.json <<'JSON'
{
  "openapi": "3.1.0",
  "info": {"version": "2026.1"},
  "servers": [{"url": "https://app.example.test"}],
  "paths": {
    "/api/orders/{id}": {"get": {"operationId": "getOrder"}}
  }
}
JSON

cat > archive.jsonl <<'JSONL'
{"url":"https://app.example.test/api/orders/7","source":"Wayback Machine"}
JSONL

python3 prowler.py recon --openapi api.json --historical archive.jsonl --output-dir recon-output
```

Open `recon-output/report.md` to see the results. The API table lists
`GET /api/orders/{id}` under `https://app.example.test`. The document record
shows two versions. `3.1.0` is the OpenAPI format version, and `2026.1` is the
API version declared in the file. The historical table lists
`https://app.example.test/api/orders/7` with Wayback Machine as the source.
The capture date is blank because the input left it out.

## Input formats

| Flag | Accepted records |
| --- | --- |
| `--prowler` | `analysis.jsonl` envelopes with a nested `observation` object or `findings` array. Also accepts flat inspection observations, saved HTTP technology records, and batch JSON lists or streaming/replay JSONL findings. A `.jsonl` or `.ndjson` extension enables line-by-line recovery even if the first record is malformed. |
| `--openapi` | OpenAPI 3.x or Swagger 2.0 in JSON or in `.yaml` or `.yml`. Operations come from HTTP method entries under `paths`, including supported local Path Item JSON pointers. |
| `--historical` | One JSON object per line with an HTTP(S) `url`, an archive `source` label or HTTP(S) URL, and an optional `captured_at`. Use an ISO calendar date, a timestamp such as `2026-01-01T00:00:00Z`, or a 14-digit archive capture time. |

Saved Prowler records can include a timestamp, an HTTP status and technology
hints. Recon reads the `Server`, `X-Powered-By` and `X-Generator` headers. It also
reads `webserver` and the `tech`, `technologies` and `cpe` lists. These fields
can suggest a product and version, but the reports give them low confidence.
For example, a server banner may come from a proxy. If two inputs report
different versions, the inventory keeps both values and their sources.

Content-discovery links and endpoints need both a `source_url` and a destination
`url`. A technique such as `fetch_call` is stored as `extraction_method`. An
explicit HTTP `method` can be retained. Body-based GraphQL and OpenAPI detector
findings record an observed URL without expanding the detected schema.

Recon looks for an OpenAPI server on the operation first, then on the path,
then on the document. It uses variable defaults when the document supplies
them. For Swagger, it uses the declared host, base path and HTTP(S) schemes.
Each known origin gets its own operation record. If the declared server is
relative or incomplete, the operation stays under its source document.

The catalog reads operations under `paths`. It can follow a JSON pointer to
a Path Item in the same document. Unsupported references appear in the input
diagnostics. The catalog covers the declared paths and keeps schemas,
callbacks and webhooks outside its scope. The YAML reader rejects aliases.

Inputs must be regular UTF-8 files. The importer limits JSON and YAML documents
and individual JSONL lines to 16 MiB, nesting and Path Item reference chains to
64 levels, and operation/server combinations to 25,000 per document. JSONL
imports can recover at the next line after an invalid record.

## Schema 1 reports

`inventory.json` and `graph.json` use `schema_version: 1`. All three reports
share a deterministic `report_id`. Each file is replaced atomically. POSIX
publishers take turns writing to a given output directory. The shared ID
identifies a matching set if publication is interrupted. Record IDs
are stable across argument order and repeated imports of the same files.
Source identity uses the input kind and normalized absolute filename, so
moving an input can change its source, document and evidence IDs. Reported
file labels use sanitized basenames.

### Inventory

| Record collection | Identity and fields |
| --- | --- |
| `inputs` | Input `id`, `kind`, `file_label`, import `status` and `evidence_count`. |
| `input_diagnostics` | `input_id`, `locator`, `severity` and a short `reason`. |
| `services` | Known HTTP(S) `origin` or `document_id` when the origin is unknown. |
| `documents` | `input_id`, `file_label`, `specification`, `specification_version` and optional `api_version`. |
| `technologies` | `service_id`, normalized `product`, candidate `version`, evidence `kind`, `confidence` and `role`. Roles are `http_server_banner`, `application_hint` and `reported_technology`. |
| `endpoints` | `service_id`, normalized `url`, evidence `kind` and optional HTTP `method`. These are separate from documented route templates. |
| `operations` | `service_id`, HTTP `method`, declared `path_template` and `documented` kind. Supporting claims carry the source document, route locator, optional `operation_id`, origin and server URL. The evidence locator points to the operation definition, which may be in a referenced Path Item. Swagger claims can include the declared scheme. |
| `evidence` | `id`, `kind`, `input_id`, `input_kind`, `file_label`, `locator`, optional `timestamp` and an allowlisted `claim`. Locators are one-based JSONL lines or zero-based JSON pointers. A journal locator can include a path under its line. |

Each service, document, technology, endpoint and operation has an `id` and
one or more `evidence_ids`. Evidence kinds are `observed` for recorded HTTP
metadata or detector results, `documented` for declarations, `referenced` for
static links, and `historical` for archive records. Endpoint records retain
their evidence kind even when their URLs coincide. Concrete URLs and
templated operations have separate identities.

JSON `null` represents unavailable timestamps, HTTP methods, response status,
declared versions or origins. The technology version string `unknown` means
the input supplied no supported version for that product. The report removes
URL userinfo, query strings, fragments, authentication headers, cookies and
body excerpts. URLs that differ only by removed fields can collapse into one
record with multiple supporting sources. URL path components remain visible.

### Graph and Markdown

Graph nodes have `id`, `kind` and `label`. Edges have `id`, `kind`, `source`
and `target` node IDs, and one or more inventory `evidence_ids`.

| Edge kind | Direction and meaning |
| --- | --- |
| `document_defines_operation` | Document → operation declared in that document. |
| `resource_references_url` | Source resource → endpoint referenced in saved content. |
| `service_has_technology_observation` | Service → technology candidate supported by recorded HTTP evidence. |
| `historical_evidence_records_url` | Historical evidence → URL named in the archive record. |

`report.md` includes service and version tables, operations grouped by origin
or document, endpoint evidence, input diagnostics and up to 25 relationships.
`graph.json` contains the full graph.

| Status | What happened | Exit code |
| --- | --- | --- |
| `complete` | The import finished without errors. | 0 |
| `partial` | The import hit errors and kept some evidence. | 1 |
| `failed` | The import hit errors and kept no evidence. | 1 |

Look at the input diagnostics for details. A `skipped` entry explains why a
record or optional field was left out. An `error` flags invalid or unsupported
input. Recon writes the diagnostics if it can write to the output directory.
Write failures return 1. Invalid command arguments return 2.
