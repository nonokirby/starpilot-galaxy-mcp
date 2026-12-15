"""Tests for GalaxyClient reverse-proxy, Firestar gateway, and direct local authentication."""

from __future__ import annotations

import base64
import json
import unittest

from galaxy_mcp.config import GalaxyConfig
from galaxy_mcp.galaxy_client import (
  GalaxyAuthError,
  GalaxyAuthThrottledError,
  GalaxyClient,
  normalize_galaxy_cookie,
)
from tests.mock_galaxy import MockGalaxyServer


class GalaxyClientTest(unittest.TestCase):
  def test_reverse_proxy_direct_peer_sends_exact_host_and_origin_and_refreshes_on_401(self):
    mock = MockGalaxyServer(password="my-galaxy-pw", reverse_proxy_origin="https://galaxy.example.com")
    port = mock.start()
    self.addCleanup(mock.stop)

    # Direct-to-comma proxy-peer mode: connects to http://127.0.0.1:<port> with Host/Origin of https://galaxy.example.com
    cfg = GalaxyConfig(
      base_url=f"http://127.0.0.1:{port}",
      auth_mode="reverse_proxy",
      origin="https://galaxy.example.com",
      password="my-galaxy-pw",
    )
    client = GalaxyClient(cfg)
    data = client.request_json("GET", "/api/galaxy/device-name")
    self.assertEqual(data, {"name": "My Comma 3X"})

    # Verify exact Host & Origin headers on login POST
    login_req = next(r for r in mock.request_log if r["path"] == "/api/auth/login")
    self.assertEqual(login_req["host"], "galaxy.example.com")
    self.assertEqual(login_req["origin"], "https://galaxy.example.com")
    self.assertEqual(login_req["content-type"], "application/json")

    # Revoke server-side sessions to simulate 30-min expiry / comma restart -> client auto re-authenticates!
    mock.sessions.clear()
    data_after_expiry = client.request_json("GET", "/api/galaxy/device-name")
    self.assertEqual(data_after_expiry, {"name": "My Comma 3X"})

  def test_reverse_proxy_wrong_origin_fails_with_clear_error(self):
    mock = MockGalaxyServer(password="my-galaxy-pw", reverse_proxy_origin="https://galaxy.example.com")
    port = mock.start()
    self.addCleanup(mock.stop)

    cfg = GalaxyConfig(
      base_url=f"http://127.0.0.1:{port}",
      auth_mode="reverse_proxy",
      origin="https://wrong.example.com",
      password="my-galaxy-pw",
    )
    client = GalaxyClient(cfg)
    with self.assertRaises(GalaxyAuthError) as ctx:
      client.request_json("GET", "/api/galaxy/device-name")
    self.assertEqual(ctx.exception.status, 403)

  def test_login_throttle_429_surfaces_cleanly(self):
    mock = MockGalaxyServer(password="correct-pw", reverse_proxy_origin="https://galaxy.example.com")
    port = mock.start()
    self.addCleanup(mock.stop)

    cfg = GalaxyConfig(
      base_url=f"http://127.0.0.1:{port}",
      auth_mode="reverse_proxy",
      origin="https://galaxy.example.com",
    )
    client = GalaxyClient(cfg)
    for _ in range(5):
      with self.assertRaises(GalaxyAuthError):
        client.login_with_password("wrong-pw")
    with self.assertRaises(GalaxyAuthThrottledError) as ctx:
      client.login_with_password("correct-pw")
    self.assertEqual(ctx.exception.status, 429)

  def test_firestar_gateway_mode_cookie_and_slug_prefix(self):
    slug = "AbCdEfGh12345678"
    session = "f" * 64
    mock = MockGalaxyServer(remote_transport=True, remote_slug=slug, remote_session=session)
    port = mock.start()
    self.addCleanup(mock.stop)

    # Raw phone app key "<slug>:<session>" gets URL-encoded automatically.
    cfg = GalaxyConfig(
      base_url=f"http://127.0.0.1:{port}/{slug}",
      auth_mode="firestar_gateway",
      origin="https://galaxy.firestar.link",
      host_header="galaxy.firestar.link",
      session_token=f"{slug}:{session}",
    )
    client = GalaxyClient(cfg)
    self.assertEqual(client.request_json("GET", "/api/galaxy/device-name"), {"name": "My Comma 3X"})

    # Also works with base64url multi-device gateway cookie format!
    b64_cookie = base64.urlsafe_b64encode(json.dumps({slug: session}).encode()).decode().rstrip("=")
    client2 = GalaxyClient(
      GalaxyConfig(
        base_url=f"http://127.0.0.1:{port}/{slug}",
        auth_mode="firestar_gateway",
        origin="https://galaxy.firestar.link",
        host_header="galaxy.firestar.link",
        session_token=b64_cookie,
      )
    )
    self.assertEqual(client2.request_json("POST", "/api/settings/mode", json_body={"mode": "advanced"}), {"mode": "advanced"})

  def test_direct_local_bootstrap_without_password(self):
    mock = MockGalaxyServer(password=None, reverse_proxy_origin=None)
    port = mock.start()
    self.addCleanup(mock.stop)

    cfg = GalaxyConfig(base_url=f"http://127.0.0.1:{port}", auth_mode="auto")
    self.assertEqual(cfg.resolved_auth_mode, "direct_local")
    client = GalaxyClient(cfg)
    self.assertEqual(client.request_json("GET", "/api/galaxy/device-name"), {"name": "My Comma 3X"})

  def test_normalize_galaxy_cookie(self):
    self.assertEqual(normalize_galaxy_cookie("galaxy_session=abc; Path=/"), "abc")
    self.assertEqual(normalize_galaxy_cookie("AbCd123456789012:deadbeef"), "AbCd123456789012%3Adeadbeef")
    self.assertEqual(normalize_galaxy_cookie("AbCd123456789012%3Adeadbeef"), "AbCd123456789012%3Adeadbeef")


if __name__ == "__main__":
  unittest.main()
