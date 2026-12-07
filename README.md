# Prowler Recon

Prowler Recon turns saved HTTP records, API specifications, and historical URLs into an inventory you can review offline. This is the public demo of the inventory I added to my private Prowler project.

## Try the demo

From this directory, run the command below with Python 3.10 or newer. The example uses made-up data for `app.example.test`.

```sh
python3 prowler.py recon \
  --prowler examples/observations.jsonl \
  --openapi examples/openapi.json \
  --historical examples/archive.jsonl \
  --output-dir output
```

Open `output/report.md` or read the [sample report](examples/report.md). The report shows two saved server versions and where each one came from. It also shows a documented API route, a link found in JavaScript, and a URL from an archive.

The command also writes `inventory.json` with the evidence and `graph.json` with the relationships. JSON and JSONL inputs use Python's standard library. For YAML, install PyYAML with `python3 -m pip install -r requirements.txt`.

## How it works

- The inventory keeps observations, documented operations, static links, and historical records separate.
- Each finding links back to a file and a line or document path. If two sources give different versions, the report keeps both.
- The importer removes URL credentials, queries, fragments, and response body excerpts from the reports.
- The tests run the command with networking and subprocess calls disabled.

See the [input and output guide](docs/recon.md) for the report format. Run `python3 tests/test_recon.py` to check the demo locally. The tests include YAML fixtures and require PyYAML.
