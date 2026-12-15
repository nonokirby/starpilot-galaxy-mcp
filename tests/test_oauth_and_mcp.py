"""End-to-end tests for OAuth 2.1 PKCE + Galaxy proxy authentication + Streamable HTTP MCP."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

from galaxy_mcp.config import GalaxyConfig, ServerConfig
from galaxy_mcp.http_app import create_app
from tests.mock_galaxy import MockGalaxyServer


async def asgi_request(
  app,
  method: str,
  path: str,
  *,
  headers: dict[str, str] | None = None,
  body: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
  """Lightweight in-process ASGI caller (no httpx dependency required)."""
  parts = urlsplit(path)
  raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
  if not any(k == b"host" for k, _ in raw_headers):
    raw_headers.append((b"host", b"mcp.example.com"))

  scope = {
    "type": "http",
    "asgi": {"version": "3.0"},
    "http_version": "1.1",
    "method": method.upper(),
    "scheme": "https",
    "path": parts.path,
    "raw_path": parts.path.encode("utf-8"),
    "query_string": parts.query.encode("utf-8"),
    "headers": raw_headers,
    "client": ("203.0.113.10", 54321),
    "server": ("mcp.example.com", 443),
  }

  sent_body = False

  async def receive():
    nonlocal sent_body
    if not sent_body:
      sent_body = True
      return {"type": "http.request", "body": body, "more_body": False}
    return {"type": "http.disconnect"}

  status_code = 500
  resp_headers: dict[str, str] = {}
  chunks: list[bytes] = []

  async def send(message):
    nonlocal status_code
    if message["type"] == "http.response.start":
      status_code = message["status"]
      for k, v in message.get("headers", []):
        key = k.decode("latin-1").lower()
        val = v.decode("latin-1")
        if key in resp_headers:
          resp_headers[key] = resp_headers[key] + "\n" + val
        else:
          resp_headers[key] = val
    elif message["type"] == "http.response.body":
      chunks.append(message.get("body", b""))

  await app(scope, receive, send)
  return status_code, resp_headers, b"".join(chunks)


class OAuthAndMcpHttpTest(unittest.TestCase):
  def setUp(self):
    self.mock = MockGalaxyServer(password="car-secret-99", reverse_proxy_origin="https://galaxy.example.com")
    self.galaxy_port = self.mock.start()
    self.addCleanup(self.mock.stop)

    self.config = ServerConfig(
      galaxy=GalaxyConfig(
        base_url=f"http://127.0.0.1:{self.galaxy_port}",
        auth_mode="reverse_proxy",
        origin="https://galaxy.example.com",
        password=None,  # Zero-stored-password mode: relies strictly on live Galaxy OAuth login!
      ),
      public_url="https://mcp.example.com",
      mcp_auth_mode="galaxy_oauth",
      bearer_token="static-dev-token-123",
    )
    self.app = create_app(self.config)

  def _req(self, method: str, path: str, *, headers=None, body: bytes = b""):
    return asyncio.run(asgi_request(self.app, method, path, headers=headers, body=body))

  def test_full_oauth2_pkce_galaxy_proxy_auth_and_mcp_setting_change(self):
    # 1. Unauthenticated /mcp returns 401 with RFC 9728 WWW-Authenticate resource_metadata
    status, headers, _ = self._req(
      "POST",
      "/mcp",
      headers={"Content-Type": "application/json"},
      body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode(),
    )
    self.assertEqual(status, 401)
    self.assertIn("resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\"", headers["www-authenticate"])

    # 2. Discover Protected Resource & Authorization Server metadata
    status, _, body = self._req("GET", "/.well-known/oauth-protected-resource")
    self.assertEqual(status, 200)
    prm = json.loads(body)
    self.assertEqual(prm["resource"], "https://mcp.example.com/mcp")
    self.assertEqual(prm["authorization_servers"], ["https://mcp.example.com"])

    status, _, body = self._req("GET", "/.well-known/oauth-authorization-server")
    self.assertEqual(status, 200)
    asm = json.loads(body)
    self.assertEqual(asm["token_endpoint"], "https://mcp.example.com/oauth/token")
    self.assertEqual(asm["registration_endpoint"], "https://mcp.example.com/oauth/register")

    # 3. Dynamic Client Registration (RFC 7591)
    status, _, body = self._req(
      "POST",
      "/oauth/register",
      headers={"Content-Type": "application/json"},
      body=json.dumps({
        "client_name": "Gemini Phone Assistant",
        "redirect_uris": ["https://gemini.google.com/oauth/callback"],
        "token_endpoint_auth_method": "none",
      }).encode(),
    )
    self.assertEqual(status, 201)
    client_id = json.loads(body)["client_id"]

    # 4. Start PKCE authorize flow
    verifier = "v" * 64
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    auth_query = urlencode({
      "response_type": "code",
      "client_id": client_id,
      "redirect_uri": "https://gemini.google.com/oauth/callback",
      "code_challenge": challenge,
      "code_challenge_method": "S256",
      "state": "xyz123",
      "scope": "galaxy:read galaxy:write",
    })
    status, headers, html_body = self._req("GET", f"/oauth/authorize?{auth_query}")
    self.assertEqual(status, 200)
    csrf_match = re.search(r'name="csrf_token" value="([^"]+)"', html_body.decode())
    self.assertIsNotNone(csrf_match)
    assert csrf_match is not None
    csrf_token = csrf_match.group(1)
    csrf_cookie = headers["set-cookie"].split(";", 1)[0]

    # 5. Wrong Galaxy password is rejected (verified live against Galaxy!)
    bad_form = urlencode({"csrf_token": csrf_token, "credential": "wrong-password"}).encode()
    status, _, err_html = self._req(
      "POST",
      "/oauth/authorize",
      headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": csrf_cookie},
      body=bad_form,
    )
    self.assertEqual(status, 401)
    self.assertIn(b"Sign in failed", err_html)

    # 6. Correct Galaxy password succeeds and redirects with authorization code
    good_form = urlencode({"csrf_token": csrf_token, "credential": "car-secret-99"}).encode()
    status, headers, _ = self._req(
      "POST",
      "/oauth/authorize",
      headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": csrf_cookie},
      body=good_form,
    )
    self.assertEqual(status, 302)
    loc = urlsplit(headers["location"])
    loc_params = parse_qs(loc.query)
    self.assertEqual(loc_params["state"][0], "xyz123")
    auth_code = loc_params["code"][0]

    # 7. Exchange code + PKCE verifier for access token
    token_form = urlencode({
      "grant_type": "authorization_code",
      "code": auth_code,
      "client_id": client_id,
      "redirect_uri": "https://gemini.google.com/oauth/callback",
      "code_verifier": verifier,
    }).encode()
    status, _, body = self._req(
      "POST",
      "/oauth/token",
      headers={"Content-Type": "application/x-www-form-urlencoded"},
      body=token_form,
    )
    self.assertEqual(status, 200)
    tokens = json.loads(body)
    access_token = tokens["access_token"]
    self.assertEqual(tokens["token_type"], "Bearer")

    # 8. MCP Initialize over Streamable HTTP
    auth_headers = {
      "Content-Type": "application/json",
      "Authorization": f"Bearer {access_token}",
    }
    status, headers, body = self._req(
      "POST",
      "/mcp",
      headers=auth_headers,
      body=json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "gemini", "version": "1.0"}},
      }).encode(),
    )
    self.assertEqual(status, 200)
    session_id = headers["mcp-session-id"]
    init_res = json.loads(body)
    self.assertEqual(init_res["result"]["protocolVersion"], "2025-11-25")

    # 9. MCP tools/list
    session_headers = {**auth_headers, "MCP-Session-Id": session_id}
    status, _, body = self._req(
      "POST",
      "/mcp",
      headers=session_headers,
      body=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode(),
    )
    self.assertEqual(status, 200)
    tool_names = {t["name"] for t in json.loads(body)["result"]["tools"]}
    self.assertTrue({"search_settings", "set_setting", "list_settings_pages", "galaxy_status"}.issubset(tool_names))

    # 10. MCP tools/call -> search_settings & set_setting
    status, _, body = self._req(
      "POST",
      "/mcp",
      headers=session_headers,
      body=json.dumps({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "set_setting", "arguments": {"setting": "SpeedLimitController", "value": "On"}},
      }).encode(),
    )
    self.assertEqual(status, 200)
    call_res = json.loads(body)["result"]
    self.assertFalse(call_res["isError"])
    self.assertEqual(call_res["structuredContent"]["status"], "saved")
    self.assertEqual(self.mock.pages["slc"]["rows"][0]["value"], "On")

    # 11. Revoke OAuth token -> subsequent MCP request returns 401
    status, _, _ = self._req(
      "POST",
      "/oauth/revoke",
      headers={"Content-Type": "application/x-www-form-urlencoded"},
      body=urlencode({"token": access_token}).encode(),
    )
    self.assertEqual(status, 200)
    status, _, _ = self._req(
      "POST",
      "/mcp",
      headers=session_headers,
      body=json.dumps({"jsonrpc": "2.0", "id": 4, "method": "ping"}).encode(),
    )
    self.assertEqual(status, 401)

  def test_galaxy_session_cookie_passthrough_and_origin_guard(self):
    # Mint a genuine Galaxy session cookie on the mock server
    self.mock.sessions.add("live-galaxy-cookie-xyz")

    # Reject disallowed Origin header (DNS rebinding / CSRF protection)
    status, _, _ = self._req(
      "POST",
      "/mcp",
      headers={
        "Content-Type": "application/json",
        "Origin": "https://evil.example.com",
        "Cookie": "galaxy_session=live-galaxy-cookie-xyz",
      },
      body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode(),
    )
    self.assertEqual(status, 403)

    # Valid Galaxy session cookie works cleanly!
    status, _, body = self._req(
      "POST",
      "/mcp",
      headers={
        "Content-Type": "application/json",
        "Origin": "https://mcp.example.com",
        "Cookie": "galaxy_session=live-galaxy-cookie-xyz",
      },
      body=json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "galaxy_status", "arguments": {}},
      }).encode(),
    )
    self.assertEqual(status, 200)
    self.assertEqual(json.loads(body)["result"]["structuredContent"]["deviceName"]["name"], "My Comma 3X")

    # Invalid Galaxy cookie is rejected live
    status, _, _ = self._req(
      "POST",
      "/mcp",
      headers={"Content-Type": "application/json", "Cookie": "galaxy_session=forged-cookie"},
      body=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode(),
    )
    self.assertEqual(status, 401)


if __name__ == "__main__":
  unittest.main()
