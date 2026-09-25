"""Protocol tests mock pipes and subprocesses; no sample executes on the host."""
import io
import json
import unittest
from unittest.mock import MagicMock, patch
import mcp_probe


class ProbeTests(unittest.TestCase):
    def run_probe(self, responses, version=mcp_probe.LEGACY_VERSION):
        process = MagicMock()
        process.stdin = io.BytesIO()
        sent = []
        process.stdin = MagicMock(write=lambda value: sent.append(json.loads(value)))
        process.stdout.fileno.return_value = 123
        chunks = iter([(json.dumps(row) + "\n").encode() for row in responses] + [b""])
        with patch.object(mcp_probe.subprocess, "Popen", return_value=process), patch.object(mcp_probe.select, "select", return_value=([123], [], [])), patch.object(mcp_probe.os, "read", side_effect=lambda *_: next(chunks)):
            result = mcp_probe.probe(["mock-only"], version=version)
        return result, sent, process

    def initialized(self):
        return {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": mcp_probe.LEGACY_VERSION, "capabilities": {"tools": {}}}}

    def test_handshake_pagination_and_no_tool_calls(self):
        result, sent, process = self.run_probe([self.initialized(),
            {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "first", "inputSchema": {}}], "nextCursor": "page2"}},
            {"jsonrpc": "2.0", "id": 3, "result": {"tools": [{"name": "second", "inputSchema": {}}]}}])
        self.assertEqual(result["status"], "completed")
        self.assertEqual([row["method"] for row in sent], ["initialize", "notifications/initialized", "tools/list", "tools/list"])
        self.assertEqual(sent[-1]["params"], {"cursor": "page2"})
        self.assertEqual(result["toolsCalled"], 0)
        process.stdin.close.assert_called_once()

    def test_wrong_version_requests_duplicates_and_protocol_errors_fail(self):
        wrong = self.initialized()
        wrong["result"]["protocolVersion"] = "unknown"
        for rows in [[wrong], [self.initialized(), {"jsonrpc": "2.0", "id": 9, "method": "sampling/createMessage"}],
                     [self.initialized(), {"jsonrpc": "2.0", "id": 2, "error": {"code": -1}}],
                     [self.initialized(), {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "a", "inputSchema": {}}, {"name": "a", "inputSchema": {}}]}}]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.run_probe(rows)

    def test_response_bytes_and_tool_count_are_bounded(self):
        for tools in [[{"name": str(i), "inputSchema": {}} for i in range(101)], [{"name": "a", "inputSchema": {}, "description": "x" * (mcp_probe.MAX_BYTES + 1)}]]:
            with self.assertRaises(ValueError):
                self.run_probe([self.initialized(), {"jsonrpc": "2.0", "id": 2, "result": {"tools": tools}}])

    def test_modern_stateless_requests_include_metadata(self):
        result, sent, _ = self.run_probe([
            {"jsonrpc": "2.0", "id": 1, "result": {"supportedVersions": [mcp_probe.VERSION], "capabilities": {"tools": {}}}},
            {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "first", "inputSchema": {}}]}}
        ], version=mcp_probe.VERSION)
        self.assertEqual([row["method"] for row in sent], ["server/discover", "tools/list"])
        for row in sent:
            self.assertEqual(row["params"]["_meta"][mcp_probe.PREFIX + "protocolVersion"], mcp_probe.VERSION)
            self.assertEqual(row["params"]["_meta"][mcp_probe.PREFIX + "clientCapabilities"], {})
        self.assertEqual(result["protocolVersion"], mcp_probe.VERSION)

    def test_auto_legacy_fallback_and_no_downgrade_on_modern_error(self):
        legacy = self.initialized()
        legacy["id"] = 2
        result, sent, _ = self.run_probe([
            {"jsonrpc": "2.0", "id": 1, "error": {"code": -32601}}, legacy,
            {"jsonrpc": "2.0", "id": 3, "result": {"tools": []}}
        ], version="auto")
        self.assertEqual(result["protocolVersion"], mcp_probe.LEGACY_VERSION)
        self.assertEqual(sent[1]["method"], "initialize")
        with self.assertRaises(ValueError):
            self.run_probe([{"jsonrpc": "2.0", "id": 1, "error": {"code": -32022}}], version="auto")


if __name__ == "__main__":
    unittest.main()
