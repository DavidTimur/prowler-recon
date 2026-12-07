"""Readable and machine-readable report output."""
from __future__ import annotations

import json
import os
import tempfile
from collections import Counter, defaultdict


def markdown(value):
    # Neutralize Markdown punctuation and HTML from any evidence cell or heading.
    return "".join(f"&#{ord(char)};" if char in "&<>|[]`_*\\~!" else char for char in str(value))


def table(lines, headings, rows):
    lines.extend(["| " + " | ".join(headings) + " |",
                  "| " + " | ".join("---" for _ in headings) + " |"])
    for row in rows:
        lines.append("| " + " | ".join(markdown(value) if value is not None else "—" for value in row) + " |")
    lines.append("")


def render(inventory, graph):
    evidence = {item["id"]: item for item in inventory["evidence"]}
    nodes = {item["id"]: item["label"] for item in graph["nodes"]}
    inputs = {item["id"]: item for item in inventory["inputs"]}
    label_counts = Counter(item["file_label"] for item in inputs.values())
    labels = {}
    for item in inputs.values():
        name = item["file_label"]
        labels[item["id"]] = name if label_counts[name] == 1 else f'{name} ({item["id"][-8:]})'
    for document in inventory["documents"]:
        nodes[document["id"]] = labels[document["input_id"]]
    for service in inventory["services"]:
        if service["document_id"]:
            nodes[service["id"]] = nodes[service["document_id"]]
    services = sorted(inventory["services"], key=lambda item: (nodes[item["id"]], item["id"]))

    def origins(ids):
        locations = sorted({f'{labels[evidence[ref]["input_id"]]} ({evidence[ref]["locator"]})' for ref in ids})
        if len(locations) > 5:
            return ", ".join(locations[:5]) + f" (+{len(locations) - 5} in inventory.json)"
        return ", ".join(locations)

    lines = [
        "# Prowler offline recon", "",
        f'Import status **{inventory["status"]}** · schema {inventory["schema_version"]} · `{inventory["report_id"]}`',
        "", "## Services and technology versions", "",
    ]
    by_service = defaultdict(list)
    for technology in inventory["technologies"]:
        by_service[technology["service_id"]].append(technology)
    service_rows = []
    for service in services:
        for tech in sorted(by_service[service["id"]],
                           key=lambda item: (item["product"], item["version"], item["role"], item["id"])):
            service_rows.append((nodes[service["id"]], tech["product"], tech["version"],
                                 tech["role"], tech["confidence"], origins(tech["evidence_ids"])))
        if service["id"] not in by_service:
            service_rows.append((nodes[service["id"]], None, "unknown", None, None,
                                 origins(service["evidence_ids"])))
    table(lines, ("Service or document", "Product", "Version", "Evidence role", "Confidence", "Source"), service_rows)

    lines.extend(["## API documents", ""])
    table(lines, ("Document", "Format", "Format version", "API version"),
          ((nodes[doc["id"]], doc["specification"], doc["specification_version"], doc["api_version"] or "unknown")
           for doc in inventory["documents"]))

    lines.extend(["## Documented operations", ""])
    by_service.clear()
    for operation in inventory["operations"]:
        by_service[operation["service_id"]].append(operation)
    if not by_service:
        lines.extend(["No documented operations.", ""])
    for service in services:
        operations = by_service.get(service["id"])
        if not operations:
            continue
        lines.extend([f'### {markdown(nodes[service["id"]])}', ""])
        rows = []
        for operation in sorted(operations, key=lambda item: (item["path_template"], item["method"])):
            for ref in operation["evidence_ids"]:
                claim = evidence[ref]["claim"]
                server = claim["server_url"]
                if claim["origin"] is None and claim["swagger_scheme"]:
                    server = f'{server} ({claim["swagger_scheme"]})'
                rows.append((operation["method"], operation["path_template"], claim["operation_id"],
                             server, origins([ref])))
        table(lines, ("Method", "Declared path", "Operation ID", "Server", "Source"), rows)

    headings = {
        "observed": ("URL", "Method", "HTTP status", "Detector", "Source"),
        "referenced": ("URL", "Method", "Referencing resource", "Technique", "Source"),
        "historical": ("URL", "Method", "Archive", "Captured at", "Source"),
    }
    for kind, title in (("observed", "Recorded HTTP evidence"), ("referenced", "Static references"),
                        ("historical", "Historical URLs")):
        lines.extend([f"## {title}", ""])
        rows = []
        for endpoint in sorted(inventory["endpoints"], key=lambda item: (item["url"], item["id"])):
            if endpoint["kind"] != kind:
                continue
            for ref in endpoint["evidence_ids"]:
                item = evidence[ref]
                claim = item["claim"]
                details = {"observed": [claim.get("http_status"), claim.get("detector")],
                           "referenced": [claim.get("source_url"), claim.get("extraction_method")],
                           "historical": [claim.get("archive_source"), item["timestamp"]]}
                rows.append((endpoint["url"], endpoint["method"], *details[kind], origins([ref])))
        table(lines, headings[kind], rows)

    lines.extend(["## Relationships", "",
                  f'Showing up to 25 of {len(graph["edges"])} relationships. The full graph is in `graph.json`.', ""])
    table(lines, ("From", "Relationship", "To", "Source"),
          ((nodes[edge["source"]], edge["kind"], nodes[edge["target"]], origins(edge["evidence_ids"]))
           for edge in graph["edges"][:25]))

    lines.extend(["## Inputs", ""])
    table(lines, ("Input", "Kind", "Status", "Evidence records"),
          ((labels[item["id"]], item["kind"], item["status"], item["evidence_count"]) for item in inputs.values()))
    if inventory["input_diagnostics"]:
        table(lines, ("Input", "Record", "Severity", "Reason"),
              ((labels[entry["input_id"]], entry["locator"], entry["severity"], entry["reason"])
               for entry in inventory["input_diagnostics"]))
    return "\n".join(lines)


def json_report(value):
    return json.dumps(value, indent=2, ensure_ascii=True, sort_keys=True, allow_nan=False) + "\n"


def publish(directory, outputs):
    """Stage all files before atomically replacing each destination."""
    directory.mkdir(parents=True, exist_ok=True)
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY) if os.name == "posix" else None
    staged = []
    try:
        if directory_fd is not None:
            # Serialize concurrent publishers without creating a fourth report file.
            import fcntl
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
        for filename, content in outputs.items():
            target = directory / filename
            if target.is_dir():
                raise IsADirectoryError
            fd, name = tempfile.mkstemp(prefix=".recon-", dir=directory)
            staged.append((name, target))
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
        for name, target in staged:
            os.replace(name, target)
    finally:
        if directory_fd is not None:
            os.close(directory_fd)
        for name, _ in staged:
            try:
                os.unlink(name)
            except FileNotFoundError:
                pass
