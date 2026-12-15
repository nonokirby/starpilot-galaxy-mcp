"""End-to-end test of stdio JSON-RPC MCP transport."""

from __future__ import annotations

import io
import json
import unittest

from galaxy_mcp.config import GalaxyConfig
from galaxy_mcp.galaxy_client import GalaxyClient
from galaxy_mcp.mcp_protocol import run_stdio
from tests.mock_galaxy import MockGalaxyServer


class StdioMcpTest(unittest.TestCase):
  def test_stdio_initialize_list_and_call(self):
    mock = MockGalaxyServer(password="stdio-pass", reverse_proxy_origin="https://galaxy.example.com")
    port = mock.start()
    self.addCleanup(mock.stop)

    client = GalaxyClient(
      GalaxyConfig(
        base_url=f"http://127.0.0.1:{port}",
        auth_mode="reverse_proxy",
        origin="https://galaxy.example.com",
        password="stdio-pass",
      )
    )
    messages = [
      {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
      {"jsonrpc": "2.0", "method": "notifications/initialized"},
      {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "galaxy://settings/page/slc"}},
      {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "set_setting", "arguments": {"setting": "SLCOffset", "value": 5}}},
    ]
    stdin = io.StringIO("\n".join(json.dumps(m) for m in messages) + "\n")
    stdout = io.StringIO()

    run_stdio(client, stdin=stdin, stdout=stdout)
    lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    # Notification produces no response -> 3 responses for IDs 1, 2, 3
    self.assertEqual([m["id"] for m in lines], [1, 2, 3])
    self.assertEqual(lines[0]["result"]["protocolVersion"], "2025-03-26")
    self.assertIn("Speed Limit Controller", lines[1]["result"]["contents"][0]["text"])
    self.assertEqual(lines[2]["result"]["structuredContent"]["newValue"], "5")
    self.assertEqual(mock.pages["slc"]["rows"][1]["value"], "5")


if __name__ == "__main__":
  unittest.main()
