"""Explicit protocol adapters. MCP metadata never supplies authenticated identity."""
import base64
import json
from .contracts import canonical, digest
from .network import https_request

MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18")
PREFIX = "io.modelcontextprotocol/"


def request_message(method, params=None, *, revision=MODERN, identifier=1):
    if revision not in (MODERN, *LEGACY):
        raise ValueError("Unsupported protocol revision")
    params = dict(params or {})
    # Do not forward self-asserted identity, capabilities, continuations or trace baggage.
    params.pop("_meta", None)
    if revision == MODERN:
        params["_meta"] = {PREFIX + "protocolVersion": MODERN,
                           PREFIX + "clientCapabilities": {},
                           PREFIX + "clientInfo": {"name": "AgentGuard", "version": "0.2.0"}}
    return {"jsonrpc": "2.0", "id": identifier, "method": method, "params": params}


def header_value(value):
    value = str(value).lower() if isinstance(value, bool) else str(value)
    if value == value.strip() and all(32 <= ord(c) <= 126 for c in value) and not (value.startswith("=?base64?") and value.endswith("?=")):
        return value
    return "=?base64?" + base64.b64encode(value.encode()).decode() + "?="


def request_headers(message, revision=MODERN, definition=None):
    headers = {"MCP-Protocol-Version": revision}
    if revision != MODERN:
        return headers
    headers["Mcp-Method"] = message["method"]
    if message["method"] in ("tools/call", "prompts/get", "resources/read"):
        headers["Mcp-Name"] = header_value(message["params"].get("name", message["params"].get("uri", "")))
    if definition:
        def visit(schema, values):
            for name, field in schema.get("properties", {}).items():
                if name not in values or values[name] is None:
                    continue
                annotation = field.get("x-mcp-header")
                if annotation:
                    headers["Mcp-Param-" + annotation] = header_value(values[name])
                if isinstance(values[name], dict):
                    visit(field, values[name])
        visit(definition["inputSchema"], message["params"]["arguments"])
    return headers


def validate_request(message, headers):
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or type(message.get("id")) not in (int, str):
        raise ValueError("Invalid JSON-RPC request")
    params = message.get("params", {})
    if not isinstance(message.get("method"), str) or not isinstance(params, dict) or not isinstance(params.get("_meta"), dict):
        raise ValueError("Invalid request method or metadata")
    revision = params.get("_meta", {}).get(PREFIX + "protocolVersion")
    if revision != MODERN or not isinstance(params.get("_meta", {}).get(PREFIX + "clientCapabilities"), dict):
        raise ValueError("Modern requests require version and capabilities metadata")
    lowered = {k.lower(): v for k, v in headers.items()}
    for name, value in request_headers(message).items():
        if lowered.get(name.lower()) != value:
            raise ValueError("MCP header/body mismatch")
    return revision


def catalog_key(endpoint, revision, principal, definition_sha256):
    return digest({"endpoint": endpoint, "revision": revision, "authorization": principal.model_dump(mode="json"),
                   "definition": definition_sha256})


class HTTPTransport:
    """Bounded JSON response profile. SSE, MRTR and server requests fail closed."""
    def __init__(self, endpoint, hosts, *, revision=MODERN, credential=None, timeout=15):
        self.endpoint, self.hosts, self.revision = endpoint, hosts, revision
        self.credential, self.timeout, self.session = credential, timeout, None
        self.identifier = 0
        if revision not in (MODERN, *LEGACY):
            raise ValueError("Unsupported protocol revision")

    def _send(self, message, definition=None, notification=False):
        headers = request_headers(message, self.revision, definition)
        headers["Accept"] = "application/json, text/event-stream"
        if self.credential:
            headers["Authorization"] = "Bearer " + self.credential
        if self.session and self.revision in LEGACY:
            headers["Mcp-Session-Id"] = self.session
        content, response_headers = https_request(self.endpoint, self.hosts, body=message, headers=headers,
            timeout=self.timeout, allowed_statuses=(200, 202, 204) if notification else (200,))
        if notification:
            return {}
        lowered = {k.lower(): v for k, v in response_headers.items()}
        if "application/json" not in lowered.get("content-type", ""):
            raise ValueError("Unsupported MCP streaming response")
        if self.revision in LEGACY and message["method"] == "initialize":
            session = lowered.get("mcp-session-id")
            if session and (len(session) > 256 or not all(33 <= ord(c) <= 126 for c in session)):
                raise ValueError("Invalid legacy session")
            self.session = session
        response = json.loads(content)
        if not isinstance(response, dict) or response.get("jsonrpc") != "2.0" or response.get("id") != message["id"] or "error" in response:
            raise ValueError("MCP response or version negotiation failed")
        result = response.get("result")
        if not isinstance(result, dict) or result.get("resultType", "complete") != "complete":
            raise ValueError("MCP continuation or server-requested action is unsupported")
        return result

    def rpc(self, method, params=None, definition=None):
        self.identifier += 1
        return self._send(request_message(method, params, revision=self.revision, identifier=self.identifier), definition)

    def discover(self):
        if self.revision == MODERN:
            discovery = self.rpc("server/discover")
            if MODERN not in discovery.get("supportedVersions", []):
                raise ValueError("Pinned protocol is not supported; explicit legacy selection required")
        else:
            discovery = self.rpc("initialize", {"protocolVersion": self.revision, "capabilities": {},
                                                "clientInfo": {"name": "AgentGuard", "version": "0.2.0"}})
            if discovery.get("protocolVersion") != self.revision:
                raise ValueError("Legacy version negotiation mismatch")
            self._send({"jsonrpc": "2.0", "method": "notifications/initialized"}, notification=True)
        if not isinstance(discovery.get("capabilities"), dict):
            raise ValueError("Invalid discovery capabilities")
        return discovery

    def list_items(self, kind):
        if kind not in ("tools", "prompts", "resources"):
            raise ValueError("Unsupported catalog kind")
        rows, cursor, seen, cursors = [], None, set(), set()
        for _ in range(4):
            result = self.rpc(kind + "/list", {"cursor": cursor} if cursor else {})
            page = result.get(kind)
            if not isinstance(page, list):
                raise ValueError("Invalid MCP catalog page")
            for item in page:
                key = item.get("uri") if kind == "resources" else item.get("name")
                if not isinstance(key, str) or not key or len(key) > 512 or key in seen:
                    raise ValueError("Invalid or duplicate catalog identity")
                seen.add(key)
                if kind == "tools" and not isinstance(item.get("inputSchema"), dict):
                    raise ValueError("Invalid tool definition")
                rows.append(item)
                if len(rows) > 100 or len(canonical(rows)) > 1024 * 1024:
                    raise ValueError("Catalog inspection budget exceeded")
            cursor = result.get("nextCursor")
            if cursor is None:
                return rows
            if not isinstance(cursor, str) or not cursor or len(cursor) > 1024 or cursor in cursors:
                raise ValueError("Invalid pagination cursor")
            cursors.add(cursor)
        raise ValueError("Catalog pagination incomplete")

    def inspect(self):
        discovery = self.discover()
        result = {"protocol_revision": self.revision, "discovery": discovery}
        for kind in ("tools", "prompts", "resources"):
            result[kind] = self.list_items(kind) if kind in discovery["capabilities"] else []
        result["catalog_sha256"] = digest(result)
        return result
