"""Starlette ASGI app exposing Streamable HTTP MCP and Galaxy-backed OAuth 2.1 proxy auth."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import anyio
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from galaxy_mcp import __version__
from galaxy_mcp.config import ServerConfig
from galaxy_mcp.galaxy_client import GalaxyClient
from galaxy_mcp.mcp_protocol import McpProtocolEngine, McpSession
from galaxy_mcp.oauth_proxy import AuthError, GalaxyOAuthProvider
from galaxy_mcp.settings_adapter import GalaxySettingsAdapter


_SECURITY_HEADERS = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
}

_LOGIN_CSP = (
  "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
  "frame-ancestors 'none'; base-uri 'none'"
)


def _request_issuer(request: Request, config: ServerConfig) -> str:
  if config.public_url:
    return config.public_url
  scheme = request.headers.get("x-forwarded-proto") or request.url.scheme
  host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
  return f"{scheme}://{host}".rstrip("/")


def _origin_allowed(request: Request, config: ServerConfig) -> bool:
  origin = request.headers.get("origin")
  if not origin:
    return True
  cleaned = origin.strip().rstrip("/")
  allowed = set(config.allowed_origins)
  issuer = _request_issuer(request, config)
  allowed.add(issuer)
  if config.public_url:
    allowed.add(config.public_url)
  if cleaned in allowed:
    return True
  # Permit localhost browser origins only when server itself is bound locally without public_url.
  if not config.public_url:
    parsed = urlsplit(cleaned)
    if parsed.hostname in ("localhost", "127.0.0.1", "::1"):
      return True
  return False


def create_app(
  config: ServerConfig,
  *,
  galaxy_client: GalaxyClient | None = None,
  oauth_provider: GalaxyOAuthProvider | None = None,
  engine: McpProtocolEngine | None = None,
) -> Starlette:
  """Construct the ASGI application for StarPilot Galaxy MCP."""
  base_client = galaxy_client or GalaxyClient(config.galaxy)
  auth = oauth_provider or GalaxyOAuthProvider(config, base_client)
  mcp = engine or McpProtocolEngine(
    require_confirmation_for_high_impact=config.require_confirmation_for_high_impact,
  )

  def _cors_headers(request: Request, *, public_metadata: bool = False) -> dict[str, str]:
    origin = request.headers.get("origin")
    if not origin:
      return {}
    if public_metadata:
      return {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "Authorization, Content-Type, MCP-Protocol-Version, MCP-Session-Id",
      }
    if not _origin_allowed(request, config):
      return {}
    return {
      "Access-Control-Allow-Origin": origin.strip().rstrip("/"),
      "Vary": "Origin",
      "Access-Control-Allow-Credentials": "true",
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type, MCP-Protocol-Version, MCP-Session-Id, X-Galaxy-Session, X-Galaxy-Token, X-Galaxy-Url",
      "Access-Control-Expose-Headers": "MCP-Session-Id, MCP-Protocol-Version, WWW-Authenticate",
    }

  def _json(
    data: Any,
    *,
    request: Request | None = None,
    status_code: int = 200,
    extra_headers: dict[str, str] | None = None,
    public_metadata: bool = False,
  ) -> JSONResponse:
    cors = _cors_headers(request, public_metadata=public_metadata) if request is not None else {}
    headers = {**_SECURITY_HEADERS, **cors, **(extra_headers or {})}
    return JSONResponse(data, status_code=status_code, headers=headers)

  async def options_public(request: Request) -> Response:
    return Response(status_code=204, headers={**_SECURITY_HEADERS, **_cors_headers(request, public_metadata=True)})

  async def options_mcp(request: Request) -> Response:
    if not _origin_allowed(request, config):
      return _json({"error": "Origin not allowed"}, status_code=403)
    return Response(status_code=204, headers={**_SECURITY_HEADERS, **_cors_headers(request)})

  async def healthz(request: Request) -> Response:
    return _json({
      "status": "ok",
      "service": "starpilot-galaxy-mcp",
      "version": __version__,
      "galaxyAuthMode": config.galaxy.resolved_auth_mode,
      "galaxyPreconfigured": config.galaxy.configured,
      "mcpAuthMode": config.mcp_auth_mode,
    }, request=request)

  async def well_known_protected_resource(request: Request) -> Response:
    issuer = _request_issuer(request, config)
    return _json(auth.protected_resource_metadata(issuer), request=request, public_metadata=True)

  async def well_known_auth_server(request: Request) -> Response:
    issuer = _request_issuer(request, config)
    return _json(auth.authorization_server_metadata(issuer), request=request, public_metadata=True)

  async def oauth_register(request: Request) -> Response:
    if config.mcp_auth_mode != "galaxy_oauth":
      return _json({"error": "invalid_request", "error_description": "OAuth is disabled."}, request=request, status_code=404)
    try:
      body = await request.json()
    except Exception:
      return _json({"error": "invalid_client_metadata", "error_description": "Invalid JSON body."}, request=request, status_code=400)
    try:
      result = auth.register_client(body)
    except AuthError as exc:
      return _json({"error": exc.oauth_error, "error_description": str(exc)}, request=request, status_code=exc.status)
    return _json(result, request=request, status_code=201)

  async def oauth_authorize_get(request: Request) -> Response:
    if config.mcp_auth_mode != "galaxy_oauth":
      return _json({"error": "invalid_request", "error_description": "OAuth is disabled."}, request=request, status_code=404)
    try:
      csrf_token, html_doc = auth.start_authorization(dict(request.query_params))
    except AuthError as exc:
      return _json({"error": exc.oauth_error, "error_description": str(exc)}, request=request, status_code=exc.status)
    response = HTMLResponse(
      html_doc,
      status_code=200,
      headers={**_SECURITY_HEADERS, "Content-Security-Policy": _LOGIN_CSP},
    )
    secure = _request_issuer(request, config).startswith("https://")
    response.set_cookie(
      "mcp_oauth_csrf",
      csrf_token,
      max_age=300,
      httponly=True,
      secure=secure,
      samesite="lax",
      path="/oauth/authorize",
    )
    return response

  async def oauth_authorize_post(request: Request) -> Response:
    if config.mcp_auth_mode != "galaxy_oauth":
      return _json({"error": "invalid_request", "error_description": "OAuth is disabled."}, request=request, status_code=404)
    form = await request.form()
    csrf_form = str(form.get("csrf_token") or "")
    token_field = str(form.get("token") or "")
    galaxy_url_field = str(form.get("galaxy_url") or "")
    password_field = str(form.get("password") or "")
    credential_field = str(form.get("credential") or "")
    csrf_cookie = request.cookies.get("mcp_oauth_csrf", "")
    peer = request.client.host if request.client else "unknown"
    try:
      redirect_url, error_html, _ = await anyio.to_thread.run_sync(
        lambda: auth.complete_authorization(
          csrf_form=csrf_form,
          csrf_cookie=csrf_cookie,
          peer=peer,
          token=token_field,
          galaxy_url=galaxy_url_field,
          password=password_field,
          credential=credential_field,
        )
      )
    except AuthError as exc:
      return _json({"error": exc.oauth_error, "error_description": str(exc)}, request=request, status_code=exc.status)

    if error_html is not None:
      return HTMLResponse(
        error_html,
        status_code=401,
        headers={**_SECURITY_HEADERS, "Content-Security-Policy": _LOGIN_CSP},
      )

    assert redirect_url is not None
    resp = RedirectResponse(url=redirect_url, status_code=302, headers=_SECURITY_HEADERS)
    resp.delete_cookie("mcp_oauth_csrf", path="/oauth/authorize")
    return resp

  async def oauth_token(request: Request) -> Response:
    if config.mcp_auth_mode != "galaxy_oauth":
      return _json({"error": "invalid_request", "error_description": "OAuth is disabled."}, request=request, status_code=404)
    content_type = request.headers.get("content-type", "").lower()
    if "application/json" in content_type:
      try:
        raw = await request.json()
        form_data = {str(k): str(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
      except Exception:
        return _json({"error": "invalid_request", "error_description": "Invalid JSON body."}, request=request, status_code=400)
    else:
      form = await request.form()
      form_data = {str(k): str(v) for k, v in form.items()}
    try:
      token_resp = await anyio.to_thread.run_sync(lambda: auth.exchange_token(form_data))
    except AuthError as exc:
      return _json({"error": exc.oauth_error, "error_description": str(exc)}, request=request, status_code=exc.status)
    return _json(token_resp, request=request, status_code=200)

  async def oauth_revoke(request: Request) -> Response:
    if config.mcp_auth_mode != "galaxy_oauth":
      return _json({"error": "invalid_request"}, request=request, status_code=404)
    form = await request.form()
    token = str(form.get("token") or "")
    auth.revoke_token(token)
    return Response(status_code=200, headers={**_SECURITY_HEADERS, **_cors_headers(request)})

  async def _authenticate(request: Request):
    headers_lower = {k.lower(): v for k, v in request.headers.items()}
    return await anyio.to_thread.run_sync(lambda: auth.authenticate_headers(headers_lower))

  async def mcp_post(request: Request) -> Response:
    if not _origin_allowed(request, config):
      return _json({"error": "Origin not allowed"}, status_code=403)

    issuer = _request_issuer(request, config)
    try:
      auth_ctx = await _authenticate(request)
    except AuthError as exc:
      return _json(
        {"error": exc.oauth_error, "error_description": str(exc)},
        request=request,
        status_code=exc.status,
        extra_headers={"WWW-Authenticate": auth.www_authenticate_header(issuer, error=exc.oauth_error)},
      )

    raw_body = await request.body()
    if len(raw_body) > 256 * 1024:
      return _json({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request body too large"}}, request=request, status_code=413)
    try:
      payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
      return _json({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}, request=request, status_code=400)

    session_id = request.headers.get("mcp-session-id")
    created_session: list[McpSession] = []

    is_init = isinstance(payload, dict) and payload.get("method") == "initialize"
    if session_id and not is_init:
      session = mcp.get_session(session_id, subject=auth_ctx.subject)
      if session is None:
        return _json({"error": "Invalid or expired MCP session. Re-initialize."}, request=request, status_code=404)
      adapter = session.adapter
    else:
      adapter = GalaxySettingsAdapter(auth_ctx.galaxy_client)

    def _on_session(sess: McpSession) -> None:
      created_session.append(sess)

    def _dispatch():
      if isinstance(payload, list):
        out = []
        for item in payload:
          res = mcp.handle_message(
            item,
            adapter=adapter,
            session_callback=_on_session,
            subject=auth_ctx.subject,
            galaxy_client=auth_ctx.galaxy_client,
          )
          if res is not None:
            out.append(res)
        return out
      return mcp.handle_message(
        payload,
        adapter=adapter,
        session_callback=_on_session,
        subject=auth_ctx.subject,
        galaxy_client=auth_ctx.galaxy_client,
      )

    result = await anyio.to_thread.run_sync(_dispatch)

    extra_headers: dict[str, str] = {}
    if created_session:
      extra_headers["MCP-Session-Id"] = created_session[0].session_id
      extra_headers["MCP-Protocol-Version"] = created_session[0].protocol_version
    elif session_id:
      extra_headers["MCP-Session-Id"] = session_id

    if result is None or result == []:
      return Response(status_code=202, headers={**_SECURITY_HEADERS, **_cors_headers(request), **extra_headers})
    return _json(result, request=request, status_code=200, extra_headers=extra_headers)

  async def mcp_get(request: Request) -> Response:
    if not _origin_allowed(request, config):
      return _json({"error": "Origin not allowed"}, status_code=403)
    issuer = _request_issuer(request, config)
    try:
      await _authenticate(request)
    except AuthError as exc:
      return _json(
        {"error": exc.oauth_error, "error_description": str(exc)},
        request=request,
        status_code=exc.status,
        extra_headers={"WWW-Authenticate": auth.www_authenticate_header(issuer, error=exc.oauth_error)},
      )
    # Per Streamable HTTP MCP spec, servers that don't push unsolicited server-to-client SSE return 405.
    return Response(status_code=405, headers={**_SECURITY_HEADERS, **_cors_headers(request), "Allow": "POST, DELETE"})

  async def mcp_delete(request: Request) -> Response:
    if not _origin_allowed(request, config):
      return _json({"error": "Origin not allowed"}, status_code=403)
    issuer = _request_issuer(request, config)
    try:
      auth_ctx = await _authenticate(request)
    except AuthError as exc:
      return _json(
        {"error": exc.oauth_error, "error_description": str(exc)},
        request=request,
        status_code=exc.status,
        extra_headers={"WWW-Authenticate": auth.www_authenticate_header(issuer, error=exc.oauth_error)},
      )
    session_id = request.headers.get("mcp-session-id", "")
    if not session_id:
      return _json({"error": "Missing MCP-Session-Id header"}, request=request, status_code=400)
    deleted = mcp.delete_session(session_id, subject=auth_ctx.subject)
    return Response(status_code=204 if deleted else 404, headers={**_SECURITY_HEADERS, **_cors_headers(request)})

  routes = [
    Route("/healthz", healthz, methods=["GET"]),
    Route("/.well-known/oauth-protected-resource", well_known_protected_resource, methods=["GET"]),
    Route("/.well-known/oauth-protected-resource", options_public, methods=["OPTIONS"]),
    Route("/.well-known/oauth-protected-resource/mcp", well_known_protected_resource, methods=["GET"]),
    Route("/.well-known/oauth-protected-resource/mcp", options_public, methods=["OPTIONS"]),
    Route("/.well-known/oauth-authorization-server", well_known_auth_server, methods=["GET"]),
    Route("/.well-known/oauth-authorization-server", options_public, methods=["OPTIONS"]),
    Route("/oauth/register", oauth_register, methods=["POST"]),
    Route("/oauth/register", options_mcp, methods=["OPTIONS"]),
    Route("/oauth/authorize", oauth_authorize_get, methods=["GET"]),
    Route("/oauth/authorize", oauth_authorize_post, methods=["POST"]),
    Route("/oauth/token", oauth_token, methods=["POST"]),
    Route("/oauth/token", options_mcp, methods=["OPTIONS"]),
    Route("/oauth/revoke", oauth_revoke, methods=["POST"]),
    Route("/mcp", mcp_post, methods=["POST"]),
    Route("/mcp", mcp_get, methods=["GET"]),
    Route("/mcp", mcp_delete, methods=["DELETE"]),
    Route("/mcp", options_mcp, methods=["OPTIONS"]),
    Route("/", mcp_post, methods=["POST"]),
    Route("/", mcp_delete, methods=["DELETE"]),
    Route("/", options_mcp, methods=["OPTIONS"]),
  ]
  return Starlette(routes=routes)
