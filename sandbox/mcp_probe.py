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

VERSION = "2025-06-18"
MAX_BYTES = 256 * 1024


def probe(command, seconds=8):
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, bufsize=0)
    deadline = time.monotonic() + seconds
    pending = bytearray()
    received = 0
    messages = 0

    def send(message):
        process.stdin.write((json.dumps(message, separators=(",", ":")) + "\n").encode("utf-8"))

    def receive(identifier):
        nonlocal received, messages
        while time.monotonic() < deadline:
            if b"\n" not in pending:
                ready, _, _ = select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))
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
            if message.get("id") != identifier or "error" in message or not isinstance(message.get("result"), dict):
                raise ValueError("unexpected response")
            return message["result"]
        raise ValueError("protocol deadline")

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": VERSION, "capabilities": {}, "clientInfo": {"name": "AgentGuard", "version": "0.1.0"}}})
        initialized = receive(1)
        if initialized.get("protocolVersion") != VERSION or not isinstance(initialized.get("capabilities"), dict):
            raise ValueError("unsupported negotiation")
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools, cursor, seen = [], None, set()
        if "tools" in initialized["capabilities"]:
            for page in range(4):
                send({"jsonrpc": "2.0", "id": page + 2, "method": "tools/list", "params": {"cursor": cursor} if cursor else {}})
                result = receive(page + 2)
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
        return {"status": "completed", "protocolVersion": VERSION, "tools": tools, "toolsCalled": 0}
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
