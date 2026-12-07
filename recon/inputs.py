"""Bounded local readers and adapters for Prowler and archive exports."""
from __future__ import annotations

import json
import os
import re
import stat

from .model import HTTP_METHODS, http_url, label, pointer, stable_id, timestamp

MAX_BYTES = 16 * 1024 * 1024
MAX_DEPTH = 64
TECH_HEADERS = {
    "server": "http_server_banner", "x-powered-by": "application_hint",
    "x-generator": "application_hint",
}
API_DIMENSIONS = ("api_discovery", "graphql_discovery", "swagger_discovery")
CONTENT_DIMENSIONS = ("content_discovery", "2d_content_discovery")
EXTRACTION_METHODS = ("fetch_call", "url_assignment", "path_literal")
PRODUCT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._+ -]{0,63}")
VERSION = re.compile(r"[vV]?[0-9][a-zA-Z0-9._+~-]{0,63}")


class InvalidInput(ValueError):
    """An input error with a fixed, safe diagnostic."""


def open_local(path):
    # Nonblocking open lets us reject FIFOs and similar non-regular inputs.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise InvalidInput("expected a regular local file")
        return os.fdopen(fd, "rb")
    except (OSError, InvalidInput):
        os.close(fd)
        raise


def read_local(path):
    with open_local(path) as stream:
        if os.fstat(stream.fileno()).st_size > MAX_BYTES:
            raise InvalidInput("input exceeds the 16 MiB size limit")
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise InvalidInput("input exceeds the 16 MiB size limit")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InvalidInput("input is not UTF-8") from None


def check_depth(value, depth=0):
    if depth > MAX_DEPTH:
        raise InvalidInput("input exceeds the nesting limit")
    if isinstance(value, dict):
        children = value.values()
    elif isinstance(value, list):
        children = value
    else:
        return
    for child in children:
        check_depth(child, depth + 1)


def json_value(text):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise InvalidInput("JSON object contains duplicate keys")
            result[key] = value
        return result

    def invalid_number(_):
        raise InvalidInput("invalid JSON number")

    try:
        data = json.loads(text, object_pairs_hook=pairs, parse_constant=invalid_number)
    except InvalidInput:
        raise
    except RecursionError:
        raise InvalidInput("input exceeds the nesting limit") from None
    except ValueError:
        raise InvalidInput("malformed JSON") from None
    check_depth(data)
    return data


def jsonl_records(source):
    with open_local(source.path) as stream:
        number = 0
        while line := stream.readline(MAX_BYTES + 1):
            number += 1
            locator = f"line {number}"
            if len(line) > MAX_BYTES:
                source.diagnostic(locator, "JSONL record exceeds the 16 MiB size limit")
                while line and not line.endswith(b"\n"):
                    line = stream.readline(64 * 1024)
                continue
            try:
                decoded = line.decode("utf-8-sig" if number == 1 else "utf-8")
                if decoded.strip():
                    yield locator, json_value(decoded)
            except UnicodeDecodeError:
                source.diagnostic(locator, "JSONL record is not UTF-8")
            except InvalidInput as exc:
                source.diagnostic(locator, str(exc))


def starts_with_jsonl_record(path):
    # The scanner chooses the format with --stream independently of the name.
    with open_local(path) as stream:
        while line := stream.readline(MAX_BYTES + 1):
            if len(line) > MAX_BYTES:
                return False
            try:
                decoded = line.decode("utf-8-sig").strip()
                if not decoded:
                    continue
                return decoded.startswith("{") and isinstance(json_value(decoded), dict)
            except (UnicodeDecodeError, InvalidInput):
                return False
    return False


def records(source):
    if source.kind == "historical" or source.path.suffix.lower() in {".jsonl", ".ndjson"}:
        yield from jsonl_records(source)
        return

    try:
        value = json_value(read_local(source.path))
    except InvalidInput:
        if not starts_with_jsonl_record(source.path):
            raise
        yield from jsonl_records(source)
        return
    if isinstance(value, list):
        for index, record in enumerate(value):
            yield pointer((index,)), record
    else:
        yield "#", value


def record_time(source, row, locator, field="timestamp", default=None):
    value = row.get(field)
    if value is None:
        return default
    time = timestamp(value)
    if time is None:
        source.diagnostic(locator, f"invalid {field}")
    return time


def explicit_method(source, row, locator):
    method = row.get("method")
    if method is None:
        return None
    if isinstance(method, str) and len(method) < 16 and method.upper() in HTTP_METHODS:
        return method.upper()
    source.diagnostic(locator, "unsupported HTTP method")
    return None


def historical(source, locator, row):
    address = http_url(row.get("url"))
    archive = label(row.get("source"))
    if archive is None:
        archive_url = http_url(row.get("source"))
        archive = archive_url[1] if archive_url else None
    if address is None or archive is None:
        source.diagnostic(locator, "historical record requires an HTTP(S) URL and an archive source")
        return
    evidence_id = source.evidence(
        "historical", locator, {"url": address[1], "archive_source": archive},
        record_time(source, row, locator, "captured_at"),
    )
    inventory = source.inventory
    endpoint_id = inventory.endpoint("historical", address, None, evidence_id)
    inventory.node(evidence_id, "evidence", archive)
    inventory.edge("historical_evidence_records_url", evidence_id, endpoint_id, evidence_id)


def product_version(value, *, banner=False):
    if not isinstance(value, str) or len(value) > 256 or any(not char.isprintable() for char in value):
        return None, "unknown"
    value = value.split("(", 1)[0].strip() if banner else value.strip()
    parsed = re.fullmatch(r"(.+?)[/: ]([vV]?[0-9][a-zA-Z0-9._+~-]{0,63})(?: .*)?", value)
    if parsed:
        product, version = parsed.groups()
        return (product.strip().lower(), version) if PRODUCT.fullmatch(product.strip()) else (None, "unknown")
    if PRODUCT.fullmatch(value):
        return value.lower(), "unknown"
    return None, "unknown"


def technologies(source, row, locator, address, time):
    def candidate(field, role, product, version):
        if not product:
            source.diagnostic(locator, f"unsupported technology value in {field}", severity="skipped")
            return
        origin, url = address
        confidence = "low"
        claim = {"url": url, "field": field, "role": role, "product": product,
                 "version": version, "confidence": confidence}
        evidence_id = source.evidence("observed", locator, claim, time)
        inventory = source.inventory
        service_id = inventory.service(origin, None, evidence_id, display=origin)
        tech_id = inventory.add(
            "technologies", (service_id, product, version, role, "observed", confidence), evidence_id,
            display=f"{product} {version}", service_id=service_id, product=product,
            version=version, role=role, kind="observed", confidence=confidence,
        )
        inventory.edge("service_has_technology_observation", service_id, tech_id, evidence_id)

    headers = row.get("headers", {})
    if not isinstance(headers, dict):
        source.diagnostic(locator, "HTTP headers must be an object")
        headers = {}
    for name, value in headers.items():
        field = name.lower()
        if field in TECH_HEADERS:
            candidate(field, TECH_HEADERS[field], *product_version(value, banner=True))
    if "webserver" in row:
        candidate("webserver", "http_server_banner", *product_version(row["webserver"], banner=True))

    for field in ("tech", "technologies", "cpe"):
        values = row.get(field, [])
        if not isinstance(values, list):
            source.diagnostic(locator, f"{field} must be an array")
            continue
        for value in values:
            if isinstance(value, dict):
                name, version = value.get("product"), value.get("version")
                product = name.lower() if isinstance(name, str) and PRODUCT.fullmatch(name) else None
                version = version if isinstance(version, str) and VERSION.fullmatch(version) else "unknown"
            else:
                product, version = product_version(value)
            candidate(field, "reported_technology", product, version)


def observation(source, locator, row, time):
    address = http_url(row.get("url"))
    if address is None:
        source.diagnostic(locator, "observation requires an HTTP(S) URL")
        return
    status = row.get("status", row.get("status_code"))
    if status is None or type(status) is int and status == 0:
        status = None
    elif type(status) is not int or not 100 <= status <= 599:
        source.diagnostic(locator, "invalid HTTP status")
        status = None
    has_metadata = any(row.get(field) for field in ("headers", "webserver", "tech", "technologies", "cpe"))
    if status is None and not has_metadata:
        source.diagnostic(locator, "no recorded HTTP response or technology metadata", severity="skipped")
        return
    method = explicit_method(source, row, locator)
    evidence_id = source.evidence(
        "observed", locator, {"url": address[1], "http_status": status, "method": method}, time,
    )
    source.inventory.endpoint("observed", address, method, evidence_id)
    technologies(source, row, locator, address, time)


def finding(source, locator, row, time):
    if not isinstance(row, dict):
        source.diagnostic(locator, "finding must be an object")
        return
    dimension = row.get("dimension")
    if dimension in CONTENT_DIMENSIONS and row.get("category") in ("link", "endpoint"):
        origin = http_url(row.get("source_url"))
        destination = http_url(row.get("url"))
        if not origin or not destination:
            source.diagnostic(locator, "content reference requires HTTP(S) source and destination URLs")
            return
        claim = {"source_url": origin[1], "url": destination[1], "category": row["category"]}
        if row.get("extraction_method") in EXTRACTION_METHODS:
            claim["extraction_method"] = row["extraction_method"]
        method = explicit_method(source, row, locator)
        claim["method"] = method
        evidence_id = source.evidence("referenced", locator, claim, record_time(source, row, locator, default=time))
        inventory = source.inventory
        inventory.service(origin[0], None, evidence_id, display=origin[0])
        resource_id = inventory.node(stable_id("resource", origin[1]), "resource", origin[1])
        endpoint_id = inventory.endpoint("referenced", destination, method, evidence_id)
        inventory.edge("resource_references_url", resource_id, endpoint_id, evidence_id)
    elif dimension in API_DIMENSIONS:
        address = http_url(row.get("url"))
        if address is None:
            source.diagnostic(locator, "API discovery finding requires an HTTP(S) URL")
            return
        method = explicit_method(source, row, locator)
        evidence_id = source.evidence(
            "observed", locator, {"url": address[1], "detector": dimension, "method": method},
            record_time(source, row, locator, default=time),
        )
        source.inventory.endpoint("observed", address, method, evidence_id)
    else:
        source.diagnostic(locator, "finding carries no supported reconnaissance evidence", severity="skipped")


def prowler(source, locator, row):
    event = row.get("event")
    if event in ("observation", "finding"):
        time = record_time(source, row, locator)
        if event == "observation":
            nested = row.get("observation")
            if isinstance(nested, dict):
                location = f"{locator}/observation"
                observation(source, location, nested, record_time(source, nested, location, default=time))
            elif row.get("outcome") == "unreadable":
                source.diagnostic(locator, "journal reports an unreadable observation", severity="skipped")
            else:
                source.diagnostic(locator, "journal observation must contain an observation object")
        findings = row.get("findings", [])
        if isinstance(findings, list):
            for index, entry in enumerate(findings):
                finding(source, f"{locator}/findings/{index}", entry, time)
        else:
            source.diagnostic(locator, "journal findings must be an array")
    elif event is not None:
        source.diagnostic(locator, "journal event carries no reconnaissance evidence", severity="skipped")
    elif "dimension" in row:
        finding(source, locator, row, None)
    elif any(field in row for field in ("url", "status", "status_code", "headers", "tech", "cpe",
                                         "technologies", "webserver")):
        observation(source, locator, row, record_time(source, row, locator))
    else:
        source.diagnostic(locator, "unrecognized Prowler record")


def import_records(source):
    adapter = historical if source.kind == "historical" else prowler
    for locator, row in records(source):
        if isinstance(row, dict):
            adapter(source, locator, row)
        else:
            source.diagnostic(locator, "expected an object record")
