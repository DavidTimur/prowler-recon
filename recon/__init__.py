"""Local-only Prowler reconnaissance inventory CLI."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .inputs import InvalidInput, import_records, read_local
from .model import SCHEMA_VERSION, Inventory, Source, stable_id
from .openapi import import_openapi
from .report import json_report, publish, render

OUTPUTS = ("inventory.json", "graph.json", "report.md")


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="prowler.py recon",
        description="Build offline recon reports from explicit local evidence files.",
        epilog="Writes inventory.json, graph.json and report.md (schema 1). "
               "Inputs are UTF-8. The limit is 16 MiB per JSON/YAML document or JSONL line. "
               "Exit 1 indicates a failed or partial import or write.",
        allow_abbrev=False,
    )
    parser.add_argument("--prowler", action="append", type=Path, default=[], metavar="FILE",
                        help="repeatable Prowler observation journal or findings export (JSON or JSONL)")
    parser.add_argument("--openapi", action="append", type=Path, default=[], metavar="FILE",
                        help="repeatable OpenAPI 3.x or Swagger 2.0 document (JSON, .yaml or .yml)")
    parser.add_argument("--historical", action="append", type=Path, default=[], metavar="FILE",
                        help="repeatable historical URL JSONL with url, source and optional captured_at")
    parser.add_argument("--output-dir", required=True, type=Path, metavar="DIR",
                        help="write or replace the three report files in this local directory")
    args = parser.parse_args(argv)
    requested = {
        (kind, Path(os.path.abspath(path)))
        for kind in ("prowler", "openapi", "historical") for path in getattr(args, kind)
    }
    if not requested:
        parser.error("at least one --prowler, --openapi or --historical file is required")
    output_paths = {os.path.realpath(args.output_dir / name) for name in OUTPUTS}
    if any(os.path.realpath(path) in output_paths for _, path in requested):
        parser.error("an input file overlaps a report destination")

    inventory = Inventory()
    sources = []
    for kind, path in sorted(requested):
        source = Source(inventory, kind, path)
        sources.append(source)
        try:
            if kind == "openapi":
                import_openapi(source, read_local(path))
            else:
                import_records(source)
        except InvalidInput as exc:
            source.diagnostic("#", str(exc))
        except OSError as exc:
            detail = os.strerror(exc.errno) if exc.errno else "I/O error"
            source.diagnostic("#", f"cannot read input ({detail})")

    report, graph = inventory.export()
    inputs = sorted((source.export() for source in sources), key=lambda record: record["id"])
    diagnostics = sorted(
        (d for source in sources for d in source.diagnostics),
        key=lambda d: (d["input_id"], d["locator"], d["severity"], d["reason"]),
    )
    errors = [entry for entry in diagnostics if entry["severity"] == "error"]
    status = ("partial" if report["evidence"] else "failed") if errors else "complete"
    report.update(schema_version=SCHEMA_VERSION, status=status, inputs=inputs, input_diagnostics=diagnostics)
    report_id = stable_id("report", report, graph)
    report["report_id"] = report_id
    graph.update(schema_version=SCHEMA_VERSION, status=status, report_id=report_id)
    try:
        publish(args.output_dir, {
            "inventory.json": json_report(report),
            "graph.json": json_report(graph),
            "report.md": render(report, graph),
        })
    except OSError as exc:
        detail = os.strerror(exc.errno) if exc.errno else type(exc).__name__
        print(f"recon: could not publish reports ({detail})", file=sys.stderr)
        return 1

    if errors:
        labels = {source.id: source.file_label for source in sources}
        for error in errors[:10]:
            print(f'{labels[error["input_id"]]} {error["locator"]}: {error["reason"]}', file=sys.stderr)
        print(f"recon: {status} import ({len(errors)} errors). See input_diagnostics in inventory.json.",
              file=sys.stderr)
    else:
        print(f'recon: wrote all three reports ({len(report["evidence"])} evidence records)')
    return 1 if errors else 0
