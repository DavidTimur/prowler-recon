"""Read the operation catalog from local OpenAPI 3.x and Swagger 2.0 documents."""
from __future__ import annotations

import re
from urllib.parse import unquote

from .inputs import InvalidInput, MAX_DEPTH, check_depth, json_value
from .model import http_url, label, pointer, safe_path

SWAGGER_METHODS = ("get", "put", "post", "delete", "options", "head", "patch")
METHODS = (*SWAGGER_METHODS, "trace", "query")
LOCAL_VARIABLE = re.compile(r"\{([^{}]+)\}")
MAX_CONTEXTS = 25_000
UNSUPPORTED_REFERENCE = "unsupported reference. Expected an in-document JSON pointer"


def yaml_value(data):
    try:
        import yaml
    except ImportError:
        raise InvalidInput("YAML input requires PyYAML") from None

    class BoundedLoader(yaml.SafeLoader):
        depth = 0

        def compose_node(self, parent, index):
            if self.check_event(yaml.AliasEvent):
                raise InvalidInput("YAML aliases are unsupported")
            if self.depth > MAX_DEPTH:
                raise InvalidInput("input exceeds the nesting limit")
            self.depth += 1
            try:
                return super().compose_node(parent, index)
            finally:
                self.depth -= 1

        def construct_mapping(self, node, deep=False):
            result = super().construct_mapping(node, deep=deep)
            if len(result) != len(node.value):
                raise InvalidInput("YAML mapping contains duplicate keys")
            return result

    try:
        value = yaml.load(data, Loader=BoundedLoader)
    except RecursionError:
        raise InvalidInput("input exceeds the nesting limit") from None
    except InvalidInput:
        raise
    except (yaml.YAMLError, ValueError, TypeError, OverflowError):
        raise InvalidInput("malformed or unsupported YAML") from None
    check_depth(value)
    return value


def local_pointer(reference):
    if not isinstance(reference, str) or not reference.startswith("#/"):
        return None
    try:
        fragment = unquote(reference[1:], errors="strict")
    except UnicodeError:
        return None
    if re.search(r"%(?![a-fA-F0-9]{2})", reference) or re.search(r"~(?![01])", fragment):
        return None
    return [key.replace("~1", "/").replace("~0", "~") for key in fragment[1:].split("/")]


def unsupported_references(value, parts=()):
    """Flag external or unsupported pointer forms without dereferencing them."""
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "$ref":
                if local_pointer(child) is None:
                    yield pointer((*parts, "$ref"))
            elif key != "example" and not (key == "examples" and isinstance(child, list)):
                yield from unsupported_references(child, (*parts, key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from unsupported_references(child, (*parts, index))


def path_item(source, document, route, item, bad_references):
    parts = ("paths", route)
    locator = pointer(parts)
    chain = []
    seen = set()
    while isinstance(item, dict) and "$ref" in item:
        keys = local_pointer(item["$ref"])
        if keys is None:
            location = pointer((*parts, "$ref"))
            if location not in bad_references:
                source.diagnostic(location, UNSUPPORTED_REFERENCE)
                bad_references.add(location)
            return None
        key = tuple(keys)
        if key in seen or len(chain) >= MAX_DEPTH:
            source.diagnostic(locator, "cyclic or overly deep path-item reference")
            return None
        seen.add(key)
        chain.append((parts, item))
        parts = key
        item = document
        for token in keys:
            if isinstance(item, dict):
                item = item.get(token)
            elif isinstance(item, list) and token.isascii() and token.isdecimal() and len(token) <= 9:
                index = int(token)
                item = item[index] if index < len(item) else None
            else:
                item = None
                break

    if not isinstance(item, dict):
        source.diagnostic(locator, "path item or its local reference must be an object")
        return None
    merged = dict(item)
    locations = dict.fromkeys(item, parts)
    for referring_parts, referring in reversed(chain):
        for key, value in referring.items():
            if key == "$ref":
                continue
            if key in merged and key in (*METHODS, "servers"):
                source.diagnostic(locator, "path-item reference has conflicting method or server definitions")
                return None
            merged[key] = value
            locations[key] = referring_parts
    return merged, locations


def server_address(server):
    if not isinstance(server, dict) or not isinstance(server.get("url"), str):
        return None
    url = server["url"]
    variables = server.get("variables", {})

    def default(match):
        variable = variables.get(match[1]) if isinstance(variables, dict) else None
        value = variable.get("default") if isinstance(variable, dict) else None
        return value if isinstance(value, str) and len(value) <= 512 else match[0]

    if len(url) > 2048:
        return None
    url = LOCAL_VARIABLE.sub(default, url)
    address = http_url(url, network_path=True)
    if address is not None:
        return address
    # Relative server URLs remain document-scoped. Keep origin-relative or
    # document-relative paths without resolving against the local filename.
    url = url.split("#", 1)[0].split("?", 1)[0]
    if safe_path(url):
        return None, url
    if ":" not in url and safe_path("/" + url) and url:
        return None, url
    return None


def openapi_servers(source, inherited, value, locator):
    if value is None or value == []:
        return inherited
    if not isinstance(value, list):
        source.diagnostic(locator, "servers must be an array")
        return [(None, None)]
    servers = set()
    for index, server in enumerate(value):
        address = server_address(server)
        if address is None:
            source.diagnostic(f"{locator}/{index}", "unsupported server URL or unresolved server variable")
            servers.add((None, None))
        else:
            servers.add(address)
    return sorted(servers, key=lambda entry: (entry[0] or "", entry[1] or ""))


def swagger_servers(source, document, schemes, locator):
    base = safe_path(document.get("basePath", "/"))
    host = document.get("host")
    if base is None:
        source.diagnostic("#/basePath", "unsupported Swagger base path")
        return [(None, None, None)]
    if host is not None and (not isinstance(host, str) or any(char in host for char in "/?#@")
                             or http_url(f"https://{host}/") is None):
        source.diagnostic("#/host", "invalid Swagger host")
        host = None
    if not isinstance(schemes, list):
        source.diagnostic(locator, "schemes must be an array")
        schemes = []
    servers = set()
    relative = http_url(f"//{host}{base}", network_path=True)[1] if host else base
    for scheme in schemes:
        if scheme in ("http", "https"):
            origin, url = http_url(f"{scheme}://{host}{base}") if host else (None, relative)
            servers.add((origin, url, scheme))
        else:
            source.diagnostic(locator, "unsupported Swagger scheme")
    return sorted(servers) or [(None, relative, None)]


def parse_document(source, data):
    document = yaml_value(data) if source.path.suffix.lower() in {".yaml", ".yml"} else json_value(data)
    if not isinstance(document, dict):
        raise InvalidInput("expected an OpenAPI or Swagger object")
    if document.get("swagger") in ("2.0", 2.0) and "openapi" not in document:
        specification, specification_version = "swagger", "2.0"
    elif ("swagger" not in document and isinstance(document.get("openapi"), str)
          and re.fullmatch(r"3\.[0-9]{1,3}\.[0-9]{1,3}", document["openapi"])):
        specification, specification_version = "openapi", document["openapi"]
    else:
        raise InvalidInput("expected an OpenAPI 3.x or Swagger 2.0 format version")

    info = document.get("info")
    raw_version = info.get("version") if isinstance(info, dict) else None
    if type(raw_version) in (int, float):
        raw_version = str(raw_version)
    api_version = label(raw_version, 128)
    if (info is not None and not isinstance(info, dict)) or (raw_version is not None and api_version is None):
        source.diagnostic("#/info", "unsupported API document version", severity="skipped")
    return document, specification, specification_version, api_version


def import_openapi(source, data):
    document, specification, specification_version, api_version = parse_document(source, data)
    bad_references = set(unsupported_references(document))
    for location in sorted(bad_references):
        source.diagnostic(location, UNSUPPORTED_REFERENCE)
    document_claim = {
        "specification": specification, "specification_version": specification_version,
        "api_version": api_version,
    }
    inventory = source.inventory
    paths = document.get("paths", {})
    if not isinstance(paths, dict):
        raise InvalidInput("paths must be an object")

    doc_evidence = source.evidence("documented", "#", document_claim)
    document_id = inventory.add("documents", (source.id,), doc_evidence, display=source.file_label,
                                input_id=source.id, file_label=source.file_label, **document_claim)
    swagger = specification == "swagger"
    base_schemes = document.get("schemes", [])
    if swagger:
        base_servers = swagger_servers(source, document, base_schemes, "#/schemes")
    else:
        base_servers = openapi_servers(source, [(None, "/")], document.get("servers"), "#/servers")
    context_count = 0
    for raw_route, value in paths.items():
        if isinstance(raw_route, str) and raw_route.startswith("x-"):
            continue
        route = safe_path(raw_route, template=True)
        locator = pointer(("paths", raw_route)) if route else "#/paths"
        if route is None:
            source.diagnostic(locator, "unsupported declared route")
            continue
        resolved = path_item(source, document, route, value, bad_references)
        if resolved is None:
            continue
        item, locations = resolved
        server_parts = locations.get("servers", ("paths", route))
        servers = base_servers if swagger else openapi_servers(
            source, base_servers, item.get("servers"), pointer((*server_parts, "servers")),
        )
        methods = SWAGGER_METHODS if swagger else METHODS
        for method in methods:
            if method not in item:
                continue
            operation = item[method]
            location = pointer((*locations[method], method))
            if not isinstance(operation, dict) or "$ref" in operation:
                source.diagnostic(location, "expected an inline operation object")
                continue
            operation_id = label(operation.get("operationId"), 128)
            if operation_id is None and operation.get("operationId") is not None:
                source.diagnostic(location, "unsupported operationId", severity="skipped")
            if swagger:
                operation_servers = (swagger_servers(source, document, operation["schemes"], f"{location}/schemes")
                                     if "schemes" in operation else servers)
            else:
                operation_servers = [(origin, url, None) for origin, url in openapi_servers(
                    source, servers, operation.get("servers"), f"{location}/servers",
                )]
            for origin, server, scheme in operation_servers:
                if context_count >= MAX_CONTEXTS:
                    source.diagnostic(location, "document exceeds the operation context limit")
                    return
                context_count += 1
                claim = {"document_id": document_id, "method": method.upper(), "path_template": route,
                         "path_locator": locator,
                         "operation_id": operation_id, "server_url": server, "origin": origin,
                         "swagger_scheme": scheme}
                evidence_id = source.evidence("documented", location, claim)
                service_id = inventory.service(origin, None if origin else document_id, evidence_id,
                                               display=origin or source.file_label)
                operation_node = inventory.add(
                    "operations", (service_id, method, route), evidence_id,
                    display=f"{method.upper()} {route}", kind="documented",
                    service_id=service_id, method=method.upper(), path_template=route,
                )
                inventory.edge("document_defines_operation", document_id, operation_node, evidence_id)
