"""Bounded stdio discovery workload, run only after the target privilege drop.

All output is target-originated, untrusted metadata. Never calls a tool, supplies
roots, handles sampling, or installs packages. The outer observer owns deadlines.
"""
import json
import os
import select
import subprocess
import sys
import time

VERSION = "2026-07-28"
LEGACY_VERSION = "2025-06-18"
PREFIX = "io.modelcontextprotocol/"
MAX_BYTES = 256 * 1024


class ProtocolError(ValueError):
    def __init__(self, code):
        super().__init__("protocol error")
        self.code = code


def probe(command, seconds=8, version="auto"):
    if version not in ("auto", VERSION, LEGACY_VERSION, "2025-11-25"):
        raise ValueError("unsupported version")
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, bufsize=0)
    deadline = time.monotonic() + seconds
    pending = bytearray()
    received = 0
    messages = 0

    def send(message):
        process.stdin.write((json.dumps(message, separators=(",", ":")) + "\n").encode("utf-8"))

    def receive(identifier, maximum_wait=None):
        nonlocal received, messages
        response_deadline = min(deadline, time.monotonic() + maximum_wait) if maximum_wait else deadline
        while time.monotonic() < response_deadline:
            if b"\n" not in pending:
                ready, _, _ = select.select([process.stdout], [], [], max(0, response_deadline - time.monotonic()))
                if not ready:
                    break
                chunk = os.read(process.stdout.fileno(), 8192)
                received += len(chunk)
                if not chunk or received > MAX_BYTES:
                    raise ValueError("response limit or closed stream")
                pending.extend(chunk)
                continue
            line, _, rest = pending.partition(b"\n")
            pending[:] = rest
            messages += 1
            if messages > 300:
                raise ValueError("message limit")
            message = json.loads(line)
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                raise ValueError("invalid response")
            if "method" in message:
                # Fail closed on requests. Notifications may be ignored within budgets.
                if "id" in message:
                    raise ValueError("server requests are unsupported")
                continue
            if message.get("id") != identifier:
                raise ValueError("unexpected response")
            if "error" in message:
                raise ProtocolError(message["error"].get("code"))
            if not isinstance(message.get("result"), dict) or message["result"].get("resultType", "complete") != "complete":
                raise ValueError("unsupported response or continuation")
            return message["result"]
        raise ValueError("protocol deadline")

    try:
        negotiated = VERSION if version == "auto" else version
        metadata = {PREFIX + "protocolVersion": VERSION, PREFIX + "clientCapabilities": {},
                    PREFIX + "clientInfo": {"name": "AgentGuard", "version": "0.2.0"}}
        identifier = 1
        if negotiated == VERSION:
            send({"jsonrpc": "2.0", "id": identifier, "method": "server/discover", "params": {"_meta": metadata}})
            try:
                initialized = receive(identifier, maximum_wait=2 if version == "auto" else None)
                if VERSION not in initialized.get("supportedVersions", []):
                    raise ValueError("unsupported modern version")
            except ProtocolError as exc:
                # A recognized modern error never triggers a downgrade.
                if version != "auto" or exc.code in (-32020, -32021, -32022):
                    raise
                negotiated = LEGACY_VERSION
                identifier += 1
        if negotiated != VERSION:
            send({"jsonrpc": "2.0", "id": identifier, "method": "initialize", "params": {
                "protocolVersion": negotiated, "capabilities": {}, "clientInfo": {"name": "AgentGuard", "version": "0.2.0"}}})
            initialized = receive(identifier)
            if initialized.get("protocolVersion") != negotiated:
                raise ValueError("unsupported legacy negotiation")
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        if not isinstance(initialized.get("capabilities"), dict):
            raise ValueError("invalid capabilities")
        tools, cursor, seen = [], None, set()
        if "tools" in initialized["capabilities"]:
            for page in range(4):
                params = {"cursor": cursor} if cursor else {}
                if negotiated == VERSION:
                    params["_meta"] = metadata
                send({"jsonrpc": "2.0", "id": identifier + page + 1, "method": "tools/list", "params": params})
                result = receive(identifier + page + 1)
                if not isinstance(result.get("tools"), list):
                    raise ValueError("invalid tools list")
                for tool in result["tools"]:
                    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"] or len(tool["name"]) > 128 or tool["name"] in seen:
                        raise ValueError("invalid or duplicate tool")
                    if not isinstance(tool.get("inputSchema"), dict):
                        raise ValueError("invalid tool schema")
                    seen.add(tool["name"])
                    tools.append({"name": tool["name"]})
                    if len(tools) > 100:
                        raise ValueError("tool limit")
                cursor = result.get("nextCursor")
                if cursor is None:
                    break
                if not isinstance(cursor, str) or not cursor or len(cursor) > 1024:
                    raise ValueError("invalid cursor")
            if cursor is not None:
                raise ValueError("page limit")
        return {"status": "completed", "protocolVersion": negotiated, "tools": tools, "toolsCalled": 0}
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=0.3)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.wait(timeout=0.3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=1)
        process.stdout.close()


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("node", "python", "shell") or not sys.argv[2].startswith("/sample/"):
        return 2
    runtime, entry = sys.argv[1:]
    command = {"node": ["/usr/bin/node", entry], "python": ["/usr/bin/python3", "-I", "-B", entry], "shell": ["/bin/sh", entry]}[runtime]
    try:
        result = probe(command)
    except (OSError, ValueError, UnicodeError, RecursionError, subprocess.SubprocessError):
        result = {"status": "failed", "tools": [], "toolsCalled": 0}
    print(json.dumps(result, ensure_ascii=True), flush=True)
    return 0 if result["status"] == "completed" else 2


if __name__ == "__main__":
    sys.exit(main())
