#!/usr/bin/env python3
"""Offline regressions for the recon CLI and its versioned report files."""
from __future__ import annotations

import contextlib
import io
import json
import os
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from recon.inputs import MAX_BYTES, MAX_DEPTH

ROOT = Path(__file__).resolve().parents[1]
APP = "https://app.example.test"
FILES = ("inventory.json", "graph.json", "report.md")


class ReconTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root / "output"

    def write(self, name, value):
        path = self.root / name
        path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
        return str(path)

    def jsonl(self, name, *rows):
        return self.write(name, "".join(json.dumps(row) + "\n" for row in rows))

    def run_cli(self, *args, expected=0, output=True):
        stdout, stderr = io.StringIO(), io.StringIO()
        argv = ["prowler.py", "recon", *args]
        if output:
            argv += ["--output-dir", str(self.output)]
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(stdout))
            stack.enter_context(contextlib.redirect_stderr(stderr))
            stack.enter_context(patch.object(sys, "argv", argv))
            stack.enter_context(patch.dict(sys.modules, {"cli": None, "inspection": None}))
            for target in ("socket.socket", "socket.getaddrinfo", "socket.create_connection",
                           "subprocess.Popen", "os.system", "os.posix_spawn", "os.posix_spawnp"):
                stack.enter_context(patch(target, side_effect=AssertionError(target)))
            with self.assertRaises(SystemExit) as result:
                runpy.run_path(str(ROOT / "prowler.py"), run_name="__main__")
        self.assertEqual(result.exception.code, expected, stderr.getvalue())
        return stdout.getvalue(), stderr.getvalue()

    def reports(self):
        inventory, graph = (json.loads((self.output / name).read_text()) for name in FILES[:2])
        report = (self.output / FILES[2]).read_text()
        self.assertEqual(inventory["report_id"], graph["report_id"])
        self.assertIn(inventory["report_id"], report)
        self.assertEqual(inventory["schema_version"], 1)
        self.assertEqual(graph["schema_version"], 1)
        self.assertEqual(inventory["status"], graph["status"])
        evidence = {item["id"] for item in inventory["evidence"]}
        nodes = {item["id"]: item["kind"] for item in graph["nodes"]}
        for collection in ("services", "documents", "technologies", "endpoints", "operations"):
            for item in inventory[collection]:
                self.assertIn(item["id"], nodes)
                self.assertTrue(set(item["evidence_ids"]) <= evidence and item["evidence_ids"])
        edge_types = {
            "service_has_technology_observation": ("service", "technology"),
            "resource_references_url": ("resource", "endpoint"),
            "document_defines_operation": ("document", "operation"),
            "historical_evidence_records_url": ("evidence", "endpoint"),
        }
        self.assertEqual(len(nodes), len(graph["nodes"]))
        self.assertEqual(len(graph["edges"]), len({item["id"] for item in graph["edges"]}))
        for edge in graph["edges"]:
            self.assertEqual((nodes[edge["source"]], nodes[edge["target"]]), edge_types[edge["kind"]])
            self.assertTrue(set(edge["evidence_ids"]) <= evidence and edge["evidence_ids"])
        return inventory, graph, report

    def test_help_and_required_inputs(self):
        help_text, _ = self.run_cli("--help", output=False)
        for term in (*FILES, "--openapi", "--historical", "--prowler", "--output-dir"):
            self.assertIn(term, help_text)
        self.run_cli(expected=2)
        self.run_cli("--prowler", "fake", output=False, expected=2)
        self.run_cli("https://app.example.test", expected=2)

    def test_journal_batch_and_stream_formats_with_provenance(self):
        # Observation and finding envelopes follow AnalysisService._journal.
        # The batch exporter writes a list, while atomic_append_jsonl and replay
        # both write one bare finding per line.
        reference = {
            "dimension": "content_discovery", "category": "endpoint", "type": "JS API Endpoint",
            "source_url": APP + "/script.js?value=PRIVATE_SOURCE",
            "url": APP + "/api/orders/7?token=PRIVATE_QUERY#PRIVATE_FRAGMENT",
            "confidence": "low", "extraction_method": "fetch_call", "evidence": "PRIVATE_JS_BODY",
        }
        journal = self.jsonl(
            "analysis.jsonl",
            {"event": "observation", "observation": {
                "url": "https://USER:PRIVATE_PASSWORD@APP.example.test:443/",
                "status": 200, "headers": {
                    "Server": "nginx/1.24.0 (PRIVATE_COMMENT)", "X-Powered-By": "Express",
                    "Set-Cookie": "SESSION=PRIVATE_COOKIE", "Authorization": "Bearer PRIVATE_AUTH",
                },
                "body": "PRIVATE_RESPONSE",
            }, "timestamp": "2025-06-01T12:30:00Z", "findings": [reference]},
            {"event": "observation", "observation": {
                "url": APP + "/api/orders/7", "status": 201, "headers": {"server": "nginx/1.26.2"},
            }, "findings": []},
            {"event": "finding", "findings": [{"dimension": "2b_secret", "source_url": APP,
                                               "reasoning": "PRIVATE_FINDING"}]},
            {"event": "summary", "counts": {"observations": 2}},
        )
        batch = self.write("batch.json", [reference, {
            "dimension": "graphql_discovery", "url": APP + "/graphql", "evidence": "PRIVATE_GRAPHQL",
        }])
        stream = self.jsonl("stream.jsonl", reference)
        tool = self.jsonl("httpx.jsonl", {"url": APP, "status_code": 200,
                                         "tech": ["WordPress:6.4.3", "Express"],
                                         "cpe": [{"product": "WordPress", "version": "6.4.3"}]})
        archived = self.jsonl("archive.jsonl", {"url": APP + "/api/orders/7", "source": "Wayback Machine"})
        spec = self.write("openapi.json", {
            "openapi": "3.1.0", "info": {"version": "2025.06"},
            "servers": [{"url": "https://APP.example.test:443/v1?key=PRIVATE_SERVER"}],
            "paths": {"/api/orders/{id}": {
                "get": {"operationId": "readOrder"}, "post": {"operationId": "writeOrder"},
                "parameters": [], "summary": "PRIVATE_SUMMARY", "x-owner": "PRIVATE_OWNER",
            }},
        })
        inputs = ["--prowler", journal, "--prowler", batch, "--prowler", stream, "--prowler", tool,
                  "--historical", archived, "--openapi", spec]
        self.run_cli(*inputs)
        inventory, graph, report = self.reports()
        self.assertEqual(inventory["status"], "complete")
        self.assertEqual([item["origin"] for item in inventory["services"]], [APP])
        nginx = [item for item in inventory["technologies"] if item["product"] == "nginx"]
        self.assertEqual({item["version"] for item in nginx}, {"1.24.0", "1.26.2"})
        self.assertTrue(all(item["role"] == "http_server_banner" for item in nginx))
        self.assertEqual({item["version"] for item in inventory["technologies"] if item["product"] == "express"},
                         {"unknown"})
        wordpress = next(item for item in inventory["technologies"] if item["product"] == "wordpress")
        self.assertEqual(len(wordpress["evidence_ids"]), 2)
        self.assertEqual({(op["method"], op["path_template"]) for op in inventory["operations"]},
                         {("GET", "/api/orders/{id}"), ("POST", "/api/orders/{id}")})
        document = inventory["documents"][0]
        self.assertEqual((document["specification_version"], document["api_version"]), ("3.1.0", "2025.06"))
        evidence = {item["id"]: item for item in inventory["evidence"]}
        declarations = [evidence[ref]["claim"] for op in inventory["operations"] for ref in op["evidence_ids"]]
        self.assertEqual({claim["operation_id"] for claim in declarations}, {"readOrder", "writeOrder"})
        self.assertEqual({claim["server_url"] for claim in declarations}, {APP + "/v1"})
        order_url = APP + "/api/orders/7"
        order_entries = {item["kind"]: item for item in inventory["endpoints"] if item["url"] == order_url}
        self.assertEqual(set(order_entries), {"observed", "historical", "referenced"})
        self.assertIsNone(order_entries["referenced"]["method"])
        refs = [evidence[ref] for ref in order_entries["referenced"]["evidence_ids"]]
        self.assertEqual({ref["file_label"] for ref in refs}, {"analysis.jsonl", "batch.json", "stream.jsonl"})
        self.assertEqual({ref["locator"] for ref in refs}, {"line 1/findings/0", "#/0", "line 1"})
        self.assertTrue(all(ref["claim"]["extraction_method"] == "fetch_call" for ref in refs))
        self.assertIn("2025-06-01T12:30:00Z", {ref["timestamp"] for ref in refs})
        self.assertIsNone(evidence[order_entries["historical"]["evidence_ids"][0]]["timestamp"])
        self.assertEqual({item["kind"] for item in graph["edges"]}, {
            "document_defines_operation", "resource_references_url",
            "service_has_technology_observation", "historical_evidence_records_url",
        })
        self.assertEqual({item["severity"] for item in inventory["input_diagnostics"]}, {"skipped"})
        for name in FILES:
            output = (self.output / name).read_text()
            self.assertNotIn("PRIVATE_", output)
            self.assertNotIn(str(self.root), output)
        self.assertIn("Static references", report)
        initial = [(self.output / name).read_bytes() for name in FILES]
        pairs = [inputs[index:index + 2] for index in range(0, len(inputs), 2)]
        self.run_cli(*(value for pair in reversed(pairs) for value in pair))
        self.assertEqual(initial, [(self.output / name).read_bytes() for name in FILES])

    def test_yaml_servers_and_local_path_reference(self):
        spec = self.write("multi.yaml", """openapi: 3.1.0
info:
  version: '0.12.0'
servers:
  - url: 'https://{region}.example.test/root'
    variables:
      region:
        default: app
paths:
  /root:
    get: {}
  /api/{id}:
    $ref: '#/components/pathItems/Orders'
    servers:
      - url: ./v2
    summary: read/write
    parameters: []
  /shared:
    servers:
      - url: '//alternate.example.test:443/base'
    get: {}
components:
  pathItems:
    Orders:
      get:
        operationId: getOrder
      post:
        servers:
          - url: https://write.example.test/v3
          - url: http://write.example.test:8080/v4
""")
        self.run_cli("--openapi", spec)
        inventory, _, _ = self.reports()
        self.assertEqual(inventory["documents"][0]["api_version"], "0.12.0")
        self.assertEqual(len(inventory["operations"]), 5)
        services = {item["id"]: item for item in inventory["services"]}
        get_order = next(item for item in inventory["operations"] if item["path_template"] == "/api/{id}"
                         and item["method"] == "GET")
        self.assertIsNone(services[get_order["service_id"]]["origin"])
        self.assertEqual(services[get_order["service_id"]]["document_id"], inventory["documents"][0]["id"])
        get_evidence = next(item for item in inventory["evidence"] if item["id"] == get_order["evidence_ids"][0])
        self.assertEqual(get_evidence["locator"], "#/components/pathItems/Orders/get")
        self.assertEqual(get_evidence["claim"]["path_locator"], "#/paths/~1api~1{id}")
        claims = [item["claim"] for item in inventory["evidence"] if "server_url" in item["claim"]]
        self.assertEqual({(item["origin"], item["server_url"]) for item in claims}, {
            (APP, APP + "/root"), (None, "./v2"), (None, "//alternate.example.test:443/base"),
            ("https://write.example.test", "https://write.example.test/v3"),
            ("http://write.example.test:8080", "http://write.example.test:8080/v4"),
        })

    def test_missing_origins_keep_same_named_documents_separate(self):
        files = []
        for name in ("left", "right"):
            (self.root / name).mkdir()
            files.append(self.write(f"{name}/api.json", {
                "openapi": "3.0.3", "paths": {"/status": {"get": {}}},
            }))
        self.run_cli("--openapi", files[0], "--openapi", files[1])
        inventory, _, _ = self.reports()
        self.assertEqual(len(inventory["operations"]), 2)
        self.assertEqual({doc["api_version"] for doc in inventory["documents"]}, {None})
        self.assertEqual({service["origin"] for service in inventory["services"]}, {None})
        self.assertEqual(len({service["document_id"] for service in inventory["services"]}), 2)

    def test_streaming_findings_can_use_a_json_filename(self):
        stream = self.jsonl("stream.json", {"dimension": "swagger_discovery", "url": APP + "/api.json"},
                            {"dimension": "graphql_discovery", "url": APP + "/graphql"})
        self.run_cli("--prowler", stream)
        inventory, _, _ = self.reports()
        self.assertEqual(len(inventory["endpoints"]), 2)
        self.assertEqual({item["locator"] for item in inventory["evidence"]}, {"line 1", "line 2"})

    def test_swagger_context_with_and_without_scheme(self):
        swagger = {"swagger": "2.0", "host": "app.example.test:8080", "basePath": "/v2",
                   "paths": {"/pets/{id}": {"get": {"schemes": ["https"]}, "put": {}}}}
        path = self.write("swagger.json", swagger)
        self.run_cli("--openapi", path)
        inventory, _, _ = self.reports()
        self.assertEqual(inventory["documents"][0]["specification"], "swagger")
        declarations = [item["claim"] for item in inventory["evidence"] if "server_url" in item["claim"]]
        self.assertEqual({(item["method"], item["origin"], item["server_url"]) for item in declarations}, {
            ("GET", "https://app.example.test:8080", "https://app.example.test:8080/v2"),
            ("PUT", None, "//app.example.test:8080/v2"),
        })

    def test_partial_reports_include_malformed_lines_and_unsupported_refs(self):
        # Recovery must import both valid lines even when there is a corrupt
        # record in between. External references remain inert input data.
        expected_good = {"url": APP + "/a", "source": "CDX", "captured_at": "20260101000000"}
        historical = self.write("broken.jsonl", json.dumps(expected_good) + "\n{PRIVATE_BROKEN\n" +
                                json.dumps({**expected_good, "url": APP + "/b"}) + "\n")
        openapi = self.write("refs.json", {"openapi": "3.1.0", "paths": {
            "/absolute": {"$ref": "https://app.example.test/foo?token=PRIVATE_REMOTE"},
            "/relative": {"$ref": "./PRIVATE_FILE.yaml#/paths"},
            "/loop": {"$ref": "#/paths/~1loop"},
            "/missing": {"$ref": "#/components/pathItems/does-not-exist"},
            "/ok": {"get": {}},
        }})
        _, errors = self.run_cli("--openapi", openapi, "--historical", historical, expected=1)
        inventory, graph, report = self.reports()
        self.assertEqual(inventory["status"], "partial")
        self.assertEqual({item["url"] for item in inventory["endpoints"]}, {APP + "/a", APP + "/b"})
        self.assertEqual([item["path_template"] for item in inventory["operations"]], ["/ok"])
        self.assertIn("broken.jsonl line 2: malformed JSON", errors)
        self.assertIn("unsupported reference", errors)
        self.assertIn("cyclic", errors)
        self.assertIn("local reference", errors)
        self.assertNotIn("PRIVATE_", errors + json.dumps(inventory) + json.dumps(graph) + report)

    def test_size_depth_and_unsafe_yaml_are_failed_inputs(self):
        huge = self.root / "large.json"
        with huge.open("wb") as stream:
            stream.truncate(MAX_BYTES + 1)
        deep = self.write("deep.json", "[" * (MAX_DEPTH + 2) + "{}" + "]" * (MAX_DEPTH + 2))
        yaml = self.write("unsafe.yaml", "!!python/object/apply:os.system ['PRIVATE_COMMAND']\n")
        alias = self.write("alias.yaml", "openapi: 3.1.0\npaths: &a {x-alias: *a}\n")
        deep_yaml = self.write("deep.yaml", "x: " + "[" * (MAX_DEPTH + 2) + "]" * (MAX_DEPTH + 2))
        _, errors = self.run_cli("--prowler", str(huge), "--prowler", deep,
                                 "--openapi", yaml, "--openapi", alias, "--openapi", deep_yaml, expected=1)
        inventory, _, _ = self.reports()
        self.assertEqual(inventory["status"], "failed")
        self.assertEqual([item["status"] for item in inventory["inputs"]], ["failed"] * 5)
        self.assertFalse(inventory["evidence"])
        for message in ("size limit", "nesting limit", "unsupported YAML", "aliases are unsupported"):
            self.assertIn(message, errors)
        self.assertNotIn("PRIVATE_", errors)

    def test_invalid_urls_and_side_data_do_not_escape(self):
        historical = self.jsonl("archive.jsonl",
                                {"url": "javascript:PRIVATE_SCRIPT", "source": "CDX"},
                                {"url": APP + "/\rPRIVATE_CONTROL", "source": "CDX"},
                                {"url": APP + "/safe?auth=PRIVATE_URL", "source": "CDX",
                                 "captured_at": "PRIVATE_TIMESTAMP", "cookie": "PRIVATE_EXTRA"})
        _, errors = self.run_cli("--historical", historical, expected=1)
        inventory, graph, report = self.reports()
        self.assertEqual([record["url"] for record in inventory["endpoints"]], [APP + "/safe"])
        self.assertNotIn("PRIVATE_", errors + json.dumps(inventory) + json.dumps(graph) + report)

    def test_oversized_jsonl_line_does_not_hide_following_record(self):
        archive = self.root / "large-line.jsonl"
        with archive.open("wb") as stream:
            stream.seek(MAX_BYTES + 10)
            stream.write(b"\n")
            stream.write(json.dumps({"url": APP + "/kept", "source": "CDX"}).encode() + b"\n")
        _, errors = self.run_cli("--historical", str(archive), expected=1)
        inventory, _, _ = self.reports()
        self.assertEqual(inventory["status"], "partial")
        self.assertIn("line 1: JSONL record exceeds", errors)
        self.assertEqual(inventory["evidence"][0]["locator"], "line 2")

    def test_publish_does_not_replace_input_or_publish_failed_staging(self):
        self.output.mkdir()
        destination = self.output / "inventory.json"
        destination.write_text("[]")
        self.run_cli("--prowler", str(destination), expected=2)
        self.assertEqual(destination.read_text(), "[]")
        source = self.write("empty.json", [])
        (self.output / "graph.json").mkdir()
        self.run_cli("--prowler", source, expected=1)
        self.assertEqual(destination.read_text(), "[]")
        self.assertFalse((self.output / "report.md").exists())
        self.assertEqual(list(self.output.glob(".recon-*")), [])


if __name__ == "__main__":
    unittest.main()
