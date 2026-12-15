"""Tests for cloud PaaS PORT/HOST fallbacks and root server.py entrypoint."""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import unittest
from unittest import mock

from galaxy_mcp.config import ServerConfig
from tests.test_oauth_and_mcp import asgi_request


class CloudCompatTest(unittest.TestCase):
  def test_port_env_fallback_binds_all_interfaces(self):
    with mock.patch.dict(os.environ, {"PORT": "8080"}, clear=True):
      cfg = ServerConfig.from_env()
      self.assertEqual(cfg.port, 8080)
      self.assertEqual(cfg.host, "0.0.0.0")

  def test_mcp_port_and_host_take_precedence_over_port(self):
    with mock.patch.dict(os.environ, {"PORT": "8080", "MCP_PORT": "9000", "MCP_HOST": "127.0.0.1"}, clear=True):
      cfg = ServerConfig.from_env()
      self.assertEqual(cfg.port, 9000)
      self.assertEqual(cfg.host, "127.0.0.1")

  def test_root_server_module_exports_working_asgi_app(self):
    import server
    importlib.reload(server)
    status, _, body = asyncio.run(asgi_request(server.app, "GET", "/healthz"))
    self.assertEqual(status, 200)
    data = json.loads(body)
    self.assertEqual(data["status"], "ok")
    self.assertEqual(data["service"], "starpilot-galaxy-mcp")

  def test_server_py_auto_detects_piped_stdio_and_responds_immediately(self):
    import subprocess
    import sys

    env = {k: v for k, v in os.environ.items() if k not in ("PORT", "MCP_PORT", "MCP_TRANSPORT")}
    proc = subprocess.Popen(
      [sys.executable, "server.py"],
      stdin=subprocess.PIPE,
      stdout=subprocess.PIPE,
      stderr=subprocess.PIPE,
      text=True,
      env=env,
    )
    try:
      assert proc.stdin is not None and proc.stdout is not None
      proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}) + "\n")
      proc.stdin.flush()
      line = proc.stdout.readline()
      resp = json.loads(line)
      self.assertEqual(resp["id"], 1)
      self.assertEqual(resp["result"]["serverInfo"]["name"], "starpilot-galaxy-mcp")

      proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n")
      proc.stdin.flush()
      line2 = proc.stdout.readline()
      resp2 = json.loads(line2)
      self.assertEqual(resp2["id"], 2)
      self.assertGreaterEqual(len(resp2["result"]["tools"]), 10)
    finally:
      if proc.stdin:
        proc.stdin.close()
      proc.wait(timeout=3)
      if proc.stdout:
        proc.stdout.close()
      if proc.stderr:
        proc.stderr.close()


if __name__ == "__main__":
  unittest.main()
