"""Tests for user-accessible galaxy.firestar.link browser token & URL+password auth (zero hardcoding)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

from galaxy_mcp.config import GalaxyConfig, ServerConfig, validate_galaxy_url
from galaxy_mcp.galaxy_client import (
  GalaxyAuthError,
  GalaxyClient,
  parse_browser_token,
)
from galaxy_mcp.http_app import create_app
from galaxy_mcp.settings_adapter import GalaxySettingsAdapter
from galaxy_mcp.tools import call_tool
from tests.mock_galaxy import MockGalaxyServer
from tests.test_oauth_and_mcp import asgi_request


class FirestarUserAuthTest(unittest.TestCase):
  def test_parse_browser_token_all_formats_without_hardcoded_url(self):
    slug = "MyCommaSlug12345"
    sess = "b" * 64

    # 1. Raw Phone app key "<slug>:<session>"
    p1 = parse_browser_token(f"{slug}:{sess}")
    self.assertEqual(p1.base_url, f"https://galaxy.firestar.link/{slug}")
    self.assertEqual(p1.auth_mode, "firestar_gateway")
    self.assertEqual(p1.cookie, f"{slug}%3A{sess}")

    # 2. QR deep link "starpilot-remote://add?key=..."
    p2 = parse_browser_token(f"starpilot-remote://add?key={slug}%3A{sess}")
    self.assertEqual(p2.base_url, f"https://galaxy.firestar.link/{slug}")
    self.assertEqual(p2.cookie, f"{slug}%3A{sess}")

    # 3. Browser v2 base64url JSON galaxy_session cookie (single device -> auto-detects URL)
    b64_single = base64.urlsafe_b64encode(json.dumps({slug: sess}).encode()).decode().rstrip("=")
    p3 = parse_browser_token(f"Cookie: galaxy_session={b64_single}; Path=/")
    self.assertEqual(p3.base_url, f"https://galaxy.firestar.link/{slug}")
    self.assertEqual(p3.cookie, b64_single)

    # 4. Browser v2 multi-device cookie requires URL to pick device, then succeeds
    other = "OtherComma678901"
    b64_multi = base64.urlsafe_b64encode(json.dumps({slug: sess, other: "c" * 64}).encode()).decode().rstrip("=")
    with self.assertRaises(ValueError) as ctx:
      parse_browser_token(b64_multi)
    self.assertIn(slug, str(ctx.exception))
    self.assertIn(other, str(ctx.exception))

    p4 = parse_browser_token(b64_multi, url=f"https://galaxy.firestar.link/{other}")
    self.assertEqual(p4.base_url, f"https://galaxy.firestar.link/{other}")
    self.assertEqual(p4.slug, other)

  def test_ssrf_blocks_cloud_metadata_and_private_when_disallowed(self):
    with self.assertRaises(ValueError):
      validate_galaxy_url("http://169.254.169.254/latest/meta-data")
    with self.assertRaises(ValueError):
      validate_galaxy_url("http://metadata.google.internal")
    with self.assertRaises(ValueError):
      validate_galaxy_url("http://192.168.1.50:8082", allow_private_urls=False)
    self.assertEqual(
      validate_galaxy_url("https://galaxy.firestar.link/MyCommaSlug12345", allow_private_urls=False),
      "https://galaxy.firestar.link/MyCommaSlug12345",
    )

  def test_zero_preconfig_mcp_tools_connect_with_browser_token_and_disconnect(self):
    slug = "UserSlug12345678"
    sess = "d" * 64
    mock = MockGalaxyServer(remote_transport=True, remote_slug=slug, remote_session=sess)
    port = mock.start()
    self.addCleanup(mock.stop)

    # Start with COMPLETELY UNCONFIGURED GalaxyConfig (no URL, no token, no password!)
    adapter = GalaxySettingsAdapter(GalaxyClient(GalaxyConfig()))
    initial = call_tool(adapter, "galaxy_status", {})
    self.assertFalse(initial["isError"])
    self.assertFalse(initial["structuredContent"]["connected"])

    # Attempting to search before connecting gives a clear actionable error
    unauth = call_tool(adapter, "search_settings", {"query": "speed limit"})
    self.assertTrue(unauth["isError"])
    self.assertIn("galaxy_connect", unauth["structuredContent"]["error"])

    # User connects at runtime with browser v2 galaxy_session cookie + URL
    b64_cookie = base64.urlsafe_b64encode(json.dumps({slug: sess}).encode()).decode().rstrip("=")
    connected = call_tool(
      adapter,
      "galaxy_connect",
      {"url": f"http://127.0.0.1:{port}/{slug}", "token": b64_cookie},
    )
    self.assertFalse(connected["isError"])
    self.assertTrue(connected["structuredContent"]["connected"])
    self.assertEqual(connected["structuredContent"]["deviceName"]["name"], "My Comma 3X")

    # Now user can change settings!
    changed = call_tool(adapter, "set_setting", {"setting": "SpeedLimitController", "value": "On"})
    self.assertFalse(changed["isError"])
    self.assertEqual(changed["structuredContent"]["status"], "saved")
    self.assertEqual(mock.pages["slc"]["rows"][0]["value"], "On")

    # Disconnect clears in-memory session
    disconnected = call_tool(adapter, "galaxy_disconnect", {})
    self.assertFalse(disconnected["structuredContent"]["connected"])
    self.assertIsNone(adapter.client.session_cookie)

  def test_zero_preconfig_mcp_connect_with_firestar_url_and_password_form(self):
    slug = "LoginSlug1234567"
    sess = "e" * 64
    mock = MockGalaxyServer(
      remote_transport=True,
      remote_slug=slug,
      remote_session=sess,
      gateway_login_password="user-pw-42",
    )
    port = mock.start()
    self.addCleanup(mock.stop)

    adapter = GalaxySettingsAdapter(GalaxyClient(GalaxyConfig()))
    # Wrong password rejected
    bad = call_tool(
      adapter,
      "galaxy_connect",
      {
        "url": f"http://127.0.0.1:{port}/{slug}",
        "password": "wrong-password",
        "origin": "https://galaxy.firestar.link",
      },
    )
    self.assertTrue(bad["isError"])

    # Correct URL + password signs in through the gateway HTML form, captures galaxy_session, and works!
    ok = call_tool(
      adapter,
      "galaxy_connect",
      {
        "url": f"http://127.0.0.1:{port}/{slug}",
        "password": "user-pw-42",
        "origin": "https://galaxy.firestar.link",
      },
    )
    self.assertFalse(ok["isError"])
    self.assertTrue(ok["structuredContent"]["connected"])
    self.assertEqual(ok["structuredContent"]["deviceName"]["name"], "My Comma 3X")

  def test_bot_challenge_stops_cleanly_and_advises_browser_token(self):
    slug = "BotSlug123456789"
    mock = MockGalaxyServer(remote_transport=True, remote_slug=slug, simulate_bot_challenge=True)
    port = mock.start()
    self.addCleanup(mock.stop)

    client = GalaxyClient(
      GalaxyConfig(
        base_url=f"http://127.0.0.1:{port}/{slug}",
        auth_mode="firestar_gateway",
        origin="https://galaxy.firestar.link",
        host_header="galaxy.firestar.link",
      )
    )
    with self.assertRaises(GalaxyAuthError) as ctx:
      client.login_via_firestar_gateway("any-password")
    self.assertEqual(ctx.exception.code, "bot_challenge")
    self.assertIn("browser", str(ctx.exception).lower())

  def test_oauth_and_headers_work_with_zero_server_preconfiguration(self):
    slug = "OAuthSlug1234567"
    sess = "9" * 64
    mock = MockGalaxyServer(remote_transport=True, remote_slug=slug, remote_session=sess)
    port = mock.start()
    self.addCleanup(mock.stop)

    # Server starts with ZERO Galaxy URL, ZERO password, ZERO session token!
    app = create_app(
      ServerConfig(
        galaxy=GalaxyConfig(),
        public_url="https://mcp.example.com",
        mcp_auth_mode="galaxy_oauth",
      )
    )

    # 1. Dynamic client registration + OAuth authorize using browser token + URL in the web form
    _, _, reg_body = asyncio.run(
      asgi_request(
        app,
        "POST",
        "/oauth/register",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"client_name": "Phone Gemini", "redirect_uris": ["https://gemini.google.com/cb"]}).encode(),
      )
    )
    client_id = json.loads(reg_body)["client_id"]

    verifier = "p" * 64
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    q = urlencode({
      "response_type": "code",
      "client_id": client_id,
      "redirect_uri": "https://gemini.google.com/cb",
      "code_challenge": challenge,
      "code_challenge_method": "S256",
      "state": "st1",
    })
    status, headers, html_body = asyncio.run(asgi_request(app, "GET", f"/oauth/authorize?{q}"))
    self.assertEqual(status, 200)
    self.assertIn(b"Browser Token / Phone App Key", html_body)
    self.assertIn(b"Galaxy Login URL", html_body)
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', html_body.decode()).group(1)
    csrf_cookie = headers["set-cookie"].split(";", 1)[0]

    form = urlencode({
      "csrf_token": csrf,
      "token": f"{slug}:{sess}",
      "galaxy_url": f"http://127.0.0.1:{port}/{slug}",
    }).encode()
    status, headers, _ = asyncio.run(
      asgi_request(
        app,
        "POST",
        "/oauth/authorize",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": csrf_cookie},
        body=form,
      )
    )
    self.assertEqual(status, 302)
    code = parse_qs(urlsplit(headers["location"]).query)["code"][0]

    status, _, tok_body = asyncio.run(
      asgi_request(
        app,
        "POST",
        "/oauth/token",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=urlencode({
          "grant_type": "authorization_code",
          "code": code,
          "client_id": client_id,
          "redirect_uri": "https://gemini.google.com/cb",
          "code_verifier": verifier,
        }).encode(),
      )
    )
    self.assertEqual(status, 200)
    access_token = json.loads(tok_body)["access_token"]

    # Call MCP tool using the user-scoped OAuth token!
    status, _, mcp_body = asyncio.run(
      asgi_request(
        app,
        "POST",
        "/mcp",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {access_token}"},
        body=json.dumps({
          "jsonrpc": "2.0",
          "id": 1,
          "method": "tools/call",
          "params": {"name": "galaxy_status", "arguments": {}},
        }).encode(),
      )
    )
    self.assertEqual(status, 200)
    self.assertEqual(json.loads(mcp_body)["result"]["structuredContent"]["deviceName"]["name"], "My Comma 3X")

    # 2. Per-request X-Galaxy-Url + X-Galaxy-Token headers also work with zero server config!
    status, _, hdr_body = asyncio.run(
      asgi_request(
        app,
        "POST",
        "/mcp",
        headers={
          "Content-Type": "application/json",
          "X-Galaxy-Url": f"http://127.0.0.1:{port}/{slug}",
          "X-Galaxy-Token": f"{slug}:{sess}",
        },
        body=json.dumps({
          "jsonrpc": "2.0",
          "id": 2,
          "method": "tools/call",
          "params": {"name": "galaxy_status", "arguments": {}},
        }).encode(),
      )
    )
    self.assertEqual(status, 200)
    self.assertEqual(json.loads(hdr_body)["result"]["structuredContent"]["deviceName"]["name"], "My Comma 3X")


if __name__ == "__main__":
  unittest.main()
