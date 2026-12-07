"""Normalized records and provenance for the offline recon reports."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import unicodedata
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

SCHEMA_VERSION = 1
HTTP_METHODS = frozenset("GET PUT POST DELETE OPTIONS HEAD PATCH TRACE CONNECT QUERY".split())
RECORD_TYPES = {
    "services": "service", "documents": "document", "technologies": "technology",
    "endpoints": "endpoint", "operations": "operation", "evidence": "evidence",
}
MAX_URL = 2048
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
SAFE_PATH = re.compile(r"/[a-zA-Z0-9._~!$&'()*+,;=:@%/{\}-]*")
SAFE_LABEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9 ._+():-]*")


def stable_id(kind: str, *parts) -> str:
    encoded = json.dumps(parts, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return f"{kind}_{hashlib.sha256(encoded.encode()).hexdigest()[:24]}"


def label(value, limit: int = 96) -> str | None:
    if isinstance(value, str) and len(value) <= limit and SAFE_LABEL.fullmatch(value):
        return value.rstrip()
    return None


def timestamp(value) -> str | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        if re.fullmatch(r"[0-9]{14}", value):
            datetime.strptime(value, "%Y%m%d%H%M%S")
        elif re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[Tt ][0-9:.]+(?:[Zz]|[+-][0-9]{2}:[0-9]{2})?)?", value):
            datetime.fromisoformat(value.upper())
        else:
            return None
    except ValueError:
        return None
    return value


def safe_path(value, *, template=False) -> str | None:
    if (not isinstance(value, str) or len(value) > MAX_URL or value.startswith("//")
            or not SAFE_PATH.fullmatch(value) or re.search(r"%(?![a-fA-F0-9]{2})", value)):
        return None
    if not template and ("{" in value or "}" in value):
        return None
    return value


def http_url(value, *, network_path=False) -> tuple[str | None, str] | None:
    """Return a normalized origin and URL with no userinfo, query or fragment."""
    if not isinstance(value, str) or len(value) > MAX_URL * 4:
        return None
    # urllib otherwise strips some controls before parsing.
    address = value.split("#", 1)[0].split("?", 1)[0]
    if "\\" in address or any(c.isspace() or unicodedata.category(c).startswith("C") for c in address):
        return None
    try:
        parts = urlsplit(address)
        host = parts.hostname
        port = parts.port
        relative = network_path and not parts.scheme and address.startswith("//")
        if not host or (not relative and parts.scheme not in {"https", "http"}):
            return None
        authority = parts.netloc.rsplit("@", 1)[-1]
        if ":" in host:
            if "%" in host or not re.fullmatch(r"\[[a-fA-F0-9:.]+\](?::[0-9]+)?", authority):
                return None
            host = f"[{ipaddress.IPv6Address(host).compressed}]"
        else:
            if "[" in authority or "]" in authority:
                return None
            host = host.encode("idna").decode("ascii").lower()
            if len(host) > 254 or not all(HOST_LABEL.fullmatch(item) for item in host.removesuffix(".").split(".")):
                return None
    except (ValueError, UnicodeError):
        return None
    path = safe_path(parts.path or "/")
    if path is None:
        return None
    if relative:
        suffix = f":{port}" if port is not None else ""
        return None, f"//{host}{suffix}{path}"
    default_port = 443 if parts.scheme == "https" else 80
    suffix = f":{port}" if port is not None and port != default_port else ""
    origin = f"{parts.scheme}://{host}{suffix}"
    return origin, origin + path


def pointer(parts) -> str:
    tokens = []
    for part in parts:
        part = str(part)
        if len(part) > MAX_URL or (part and not re.fullmatch(r"[a-zA-Z0-9._~!$&'()*+,;=:@%/{} -]+", part)):
            part = stable_id("key", part)
        tokens.append(part.replace("~", "~0").replace("/", "~1"))
    locator = "#" + "".join("/" + token for token in tokens)
    if len(locator) > MAX_URL + 64:
        return locator[:MAX_URL] + "/" + stable_id("tail", locator)
    return locator


class Inventory:
    def __init__(self):
        self.records = {name: {} for name in RECORD_TYPES}
        self.nodes = {}
        self.edges = {}

    def node(self, node_id, kind, name):
        self.nodes.setdefault(node_id, {"id": node_id, "kind": kind, "label": name})
        return node_id

    def add(self, collection, key, evidence_id, *, display, **fields):
        kind = RECORD_TYPES[collection]
        item_id = stable_id(kind, *key)
        item = self.records[collection].setdefault(
            item_id, {"id": item_id, **fields, "evidence_ids": set()},
        )
        item["evidence_ids"].add(evidence_id)
        return self.node(item_id, kind, display)

    def edge(self, kind, source, target, evidence_id):
        edge_id = stable_id("edge", kind, source, target)
        edge = self.edges.setdefault(edge_id, {
            "id": edge_id, "kind": kind, "source": source, "target": target,
            "evidence_ids": set(),
        })
        edge["evidence_ids"].add(evidence_id)

    def service(self, origin, document_id, evidence_id, *, display):
        return self.add("services", (origin, document_id), evidence_id,
                        display=display, origin=origin, document_id=document_id)

    def endpoint(self, kind, address, method, evidence_id):
        origin, url = address
        service_id = self.service(origin, None, evidence_id, display=origin)
        return self.add("endpoints", (kind, service_id, url, method), evidence_id,
                        display=url, kind=kind, service_id=service_id, url=url, method=method)

    def export(self):
        def sorted_records(records):
            return [
                {**entry, "evidence_ids": sorted(entry["evidence_ids"])}
                if "evidence_ids" in entry else entry
                for _, entry in sorted(records.items())
            ]

        inventory = {name: sorted_records(records) for name, records in self.records.items()}
        graph = {"nodes": sorted_records(self.nodes), "edges": sorted_records(self.edges)}
        return inventory, graph


class Source:
    def __init__(self, inventory: Inventory, kind: str, path: Path):
        self.inventory = inventory
        self.kind = kind
        self.path = path
        self.id = stable_id("input", kind, str(path))
        self.file_label = re.sub(r"[^a-zA-Z0-9._-]", "_", path.name)[:120] or "input"
        self.diagnostics = []
        self.evidence_ids = set()

    def diagnostic(self, locator, reason, *, severity="error"):
        self.diagnostics.append({
            "input_id": self.id, "locator": locator, "severity": severity, "reason": reason,
        })

    def evidence(self, kind, locator, claim, time=None):
        evidence_id = stable_id("evidence", self.id, kind, locator, time, claim)
        self.inventory.records["evidence"][evidence_id] = {
            "id": evidence_id, "kind": kind, "input_id": self.id, "input_kind": self.kind,
            "file_label": self.file_label, "locator": locator, "timestamp": time,
            "claim": claim,
        }
        self.evidence_ids.add(evidence_id)
        return evidence_id

    def export(self):
        errors = any(d["severity"] == "error" for d in self.diagnostics)
        return {
            "id": self.id, "kind": self.kind, "file_label": self.file_label,
            "status": ("partial" if self.evidence_ids else "failed") if errors else "complete",
            "evidence_count": len(self.evidence_ids),
        }
