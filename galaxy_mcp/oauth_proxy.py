"""OAuth 2.1 (PKCE + DCR + RFC 9728) and Galaxy proxy session authentication for remote MCP clients."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import html
from http.cookies import SimpleCookie
import secrets
import threading
import time
from typing import Any
from urllib.parse import urlencode, urlsplit

from galaxy_mcp.config import GalaxyConfig, ServerConfig
from galaxy_mcp.galaxy_client import (
  GalaxyAuthError,
  GalaxyAuthThrottledError,
  GalaxyClient,
  GalaxyError,
  normalize_galaxy_cookie,
)


def _sha256_bytes(value: str) -> bytes:
  return hashlib.sha256(value.encode("utf-8")).digest()


def _pkce_s256(verifier: str) -> str:
  digest = hashlib.sha256(verifier.encode("ascii")).digest()
  return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def validate_redirect_uri(uri: str) -> bool:
  """Allow https, loopback http, and native mobile app custom schemes; reject dangerous schemes."""
  if not isinstance(uri, str) or not (1 <= len(uri) <= 2048):
    return False
  parsed = urlsplit(uri)
  scheme = parsed.scheme.lower()
  if not scheme or scheme in ("javascript", "data", "vbscript", "file", "blob"):
    return False
  if scheme == "https":
    return bool(parsed.netloc) and not parsed.fragment
  if scheme == "http":
    return parsed.hostname in ("localhost", "127.0.0.1", "::1") and not parsed.fragment
  return bool(parsed.netloc or parsed.path) and not parsed.fragment


@dataclass(frozen=True)
class OAuthClientRecord:
  client_id: str
  client_name: str
  redirect_uris: tuple[str, ...]
  token_endpoint_auth_method: str
  client_secret_hash: bytes | None
  created_at: float


@dataclass(frozen=True)
class AuthCodeRecord:
  client_id: str
  redirect_uri: str
  code_challenge: str
  scope: str
  resource: str | None
  expires_at: float
  galaxy_config: GalaxyConfig
  galaxy_cookie: str
  galaxy_cookie_expires_at: float


@dataclass
class TokenRecord:
  client_id: str
  scope: str
  resource: str | None
  expires_at: float
  galaxy_config: GalaxyConfig
  galaxy_cookie: str
  galaxy_cookie_expires_at: float
  refresh_key: bytes | None = None


@dataclass(frozen=True)
class RefreshRecord:
  client_id: str
  scope: str
  resource: str | None
  expires_at: float
  galaxy_config: GalaxyConfig
  galaxy_cookie: str
  galaxy_cookie_expires_at: float


@dataclass(frozen=True)
class PendingCsrf:
  client_id: str
  redirect_uri: str
  state: str
  code_challenge: str
  scope: str
  resource: str | None
  expires_at: float


@dataclass(frozen=True)
class AuthContext:
  method: str
  subject: str
  scope: str
  galaxy_client: GalaxyClient


class AuthError(Exception):
  def __init__(self, message: str, *, status: int = 401, oauth_error: str = "invalid_token"):
    super().__init__(message)
    self.status = status
    self.oauth_error = oauth_error


class GalaxyOAuthProvider:
  """Verifies incoming MCP callers live against StarPilot Galaxy (Firestar gateway or reverse proxy)."""

  MAX_CLIENTS = 256
  MAX_CODES = 128
  MAX_TOKENS = 256
  MAX_CSRF = 256
  MAX_FAILURES = 5
  FAILURE_WINDOW = 30.0

  def __init__(self, config: ServerConfig, base_galaxy_client: GalaxyClient, *, clock=time.monotonic):
    self.config = config
    self.base_galaxy_client = base_galaxy_client
    self._clock = clock
    self._lock = threading.Lock()
    self._clients: dict[str, OAuthClientRecord] = {}
    self._codes: dict[bytes, AuthCodeRecord] = {}
    self._access_tokens: dict[bytes, TokenRecord] = {}
    self._refresh_tokens: dict[bytes, RefreshRecord] = {}
    self._csrf: dict[bytes, PendingCsrf] = {}
    self._failures: dict[str, tuple[int, float]] = {}

  def _cleanup(self) -> None:
    now = self._clock()
    self._codes = {k: v for k, v in self._codes.items() if v.expires_at > now}
    self._access_tokens = {k: v for k, v in self._access_tokens.items() if v.expires_at > now}
    self._refresh_tokens = {k: v for k, v in self._refresh_tokens.items() if v.expires_at > now}
    self._csrf = {k: v for k, v in self._csrf.items() if v.expires_at > now}
    self._failures = {k: v for k, v in self._failures.items() if v[1] > now}

  def _check_rate_limit(self, peer: str) -> None:
    now = self._clock()
    entry = self._failures.get(peer)
    if entry and entry[0] >= self.MAX_FAILURES and now < entry[1]:
      raise AuthError("Too many failed login attempts. Try again shortly.", status=429, oauth_error="temporarily_unavailable")

  def _record_failure(self, peer: str) -> None:
    now = self._clock()
    count, until = self._failures.get(peer, (0, 0.0))
    if until <= now:
      count = 0
    count += 1
    self._failures[peer] = (count, now + self.FAILURE_WINDOW)

  def _clear_failures(self, peer: str) -> None:
    self._failures.pop(peer, None)

  # --- RFC 9728 / RFC 8414 metadata ---

  def protected_resource_metadata(self, issuer: str | None = None) -> dict[str, Any]:
    base = (issuer or self.config.issuer_url).rstrip("/")
    return {
      "resource": f"{base}/mcp",
      "authorization_servers": [base],
      "bearer_methods_supported": ["header"],
      "scopes_supported": ["galaxy:read", "galaxy:write"],
      "resource_name": "StarPilot Galaxy MCP Server",
    }

  def authorization_server_metadata(self, issuer: str | None = None) -> dict[str, Any]:
    base = (issuer or self.config.issuer_url).rstrip("/")
    return {
      "issuer": base,
      "authorization_endpoint": f"{base}/oauth/authorize",
      "token_endpoint": f"{base}/oauth/token",
      "registration_endpoint": f"{base}/oauth/register",
      "revocation_endpoint": f"{base}/oauth/revoke",
      "response_types_supported": ["code"],
      "grant_types_supported": ["authorization_code", "refresh_token"],
      "code_challenge_methods_supported": ["S256"],
      "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
      "scopes_supported": ["galaxy:read", "galaxy:write"],
    }

  def www_authenticate_header(self, issuer: str | None = None, *, error: str | None = None) -> str:
    base = (issuer or self.config.issuer_url).rstrip("/")
    parts = [f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"']
    if error:
      parts.append(f'error="{error}"')
    return ", ".join(parts)

  # --- RFC 7591 Dynamic Client Registration ---

  def register_client(self, payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
      raise AuthError("Registration body must be a JSON object.", status=400, oauth_error="invalid_client_metadata")
    raw_uris = payload.get("redirect_uris")
    if not isinstance(raw_uris, list) or not raw_uris or len(raw_uris) > 10:
      raise AuthError("`redirect_uris` must be a non-empty list (max 10).", status=400, oauth_error="invalid_redirect_uri")
    uris: list[str] = []
    for uri in raw_uris:
      if not isinstance(uri, str) or not validate_redirect_uri(uri):
        raise AuthError(f"Invalid redirect_uri: {uri!r}", status=400, oauth_error="invalid_redirect_uri")
      uris.append(uri)

    client_name = str(payload.get("client_name") or "MCP Client").strip()[:80] or "MCP Client"
    auth_method = str(payload.get("token_endpoint_auth_method") or "none").strip()
    if auth_method not in ("none", "client_secret_post"):
      raise AuthError("Unsupported token_endpoint_auth_method.", status=400, oauth_error="invalid_client_metadata")

    client_id = "gx_" + secrets.token_urlsafe(18)
    client_secret: str | None = None
    secret_hash: bytes | None = None
    if auth_method == "client_secret_post":
      client_secret = secrets.token_urlsafe(32)
      secret_hash = _sha256_bytes(client_secret)

    record = OAuthClientRecord(
      client_id=client_id,
      client_name=client_name,
      redirect_uris=tuple(uris),
      token_endpoint_auth_method=auth_method,
      client_secret_hash=secret_hash,
      created_at=self._clock(),
    )
    with self._lock:
      self._cleanup()
      if len(self._clients) >= self.MAX_CLIENTS:
        oldest = min(self._clients, key=lambda cid: self._clients[cid].created_at)
        self._clients.pop(oldest, None)
      self._clients[client_id] = record

    response: dict[str, Any] = {
      "client_id": client_id,
      "client_name": client_name,
      "redirect_uris": list(uris),
      "grant_types": ["authorization_code", "refresh_token"],
      "response_types": ["code"],
      "token_endpoint_auth_method": auth_method,
    }
    if client_secret is not None:
      response["client_secret"] = client_secret
    return response

  # --- Authorization Endpoint (GET form + POST live credential check against Galaxy) ---

  def start_authorization(self, params: dict[str, str]) -> tuple[str, str]:
    """Validate OAuth authorize query params and return (csrf_token, html_page)."""
    if params.get("response_type") != "code":
      raise AuthError("Only response_type=code is supported.", status=400, oauth_error="unsupported_response_type")
    client_id = params.get("client_id", "").strip()
    redirect_uri = params.get("redirect_uri", "").strip()
    code_challenge = params.get("code_challenge", "").strip()
    code_challenge_method = params.get("code_challenge_method", "").strip()
    state = params.get("state", "")
    scope = params.get("scope", "galaxy:read galaxy:write").strip() or "galaxy:read galaxy:write"
    resource = params.get("resource", "").strip() or None

    if code_challenge_method != "S256" or not (43 <= len(code_challenge) <= 128):
      raise AuthError("PKCE with code_challenge_method=S256 is required.", status=400, oauth_error="invalid_request")

    with self._lock:
      self._cleanup()
      client = self._clients.get(client_id)
      if client is None:
        raise AuthError("Unknown client_id. Register via /oauth/register first.", status=400, oauth_error="invalid_client")
      if redirect_uri not in client.redirect_uris:
        raise AuthError("redirect_uri does not match registered client.", status=400, oauth_error="invalid_redirect_uri")

      csrf_token = secrets.token_urlsafe(24)
      if len(self._csrf) >= self.MAX_CSRF:
        self._csrf.pop(next(iter(self._csrf)))
      self._csrf[_sha256_bytes(csrf_token)] = PendingCsrf(
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state,
        code_challenge=code_challenge,
        scope=scope,
        resource=resource,
        expires_at=self._clock() + 300,
      )
      client_name = client.client_name

    return csrf_token, self.render_login_html(client_name=client_name, csrf_token=csrf_token, scope=scope)

  def render_login_html(
    self,
    *,
    client_name: str,
    csrf_token: str,
    scope: str,
    error: str = "",
    prefill_url: str = "",
  ) -> str:
    default_url = prefill_url or (self.config.galaxy.base_url or "")
    err_html = f'<p class="err" role="alert">{html.escape(error)}</p>' if error else ""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in to StarPilot Galaxy MCP</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b1020; color: #eef2ff; margin: 0; padding: 20px; display: grid; place-items: center; min-height: 100vh; box-sizing: border-box; }}
  main {{ width: 100%; max-width: 460px; background: #141c33; border: 1px solid #263356; border-radius: 16px; padding: 24px; box-shadow: 0 20px 50px rgba(0,0,0,.45); }}
  h1 {{ margin: 0 0 8px; font-size: 1.25rem; }}
  p {{ color: #a7b4d6; font-size: .9rem; line-height: 1.45; }}
  .meta {{ background: #0f162a; border: 1px solid #223055; border-radius: 10px; padding: 10px 12px; font-size: .84rem; margin: 12px 0; }}
  fieldset {{ border: 1px solid #263356; border-radius: 12px; padding: 14px; margin: 14px 0; }}
  legend {{ padding: 0 6px; font-weight: 600; font-size: .9rem; color: #c7d4ff; }}
  label {{ display: block; font-weight: 600; margin: 10px 0 4px; font-size: .86rem; }}
  input {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 10px; border: 1px solid #334574; background: #0b1020; color: #fff; font-size: .95rem; }}
  .hint {{ color: #8c9cc4; font-size: .78rem; margin-top: 4px; }}
  .or {{ text-align: center; color: #7e8db8; font-size: .8rem; font-weight: 700; letter-spacing: .08em; margin: 8px 0; }}
  button {{ width: 100%; margin-top: 14px; padding: 12px; border: 0; border-radius: 10px; background: #4f7cff; color: #fff; font-weight: 600; font-size: 1rem; cursor: pointer; }}
  button:hover {{ background: #3b69f2; }}
  .err {{ background: #3b1723; border: 1px solid #9e2a4b; color: #ffd4de; padding: 10px 12px; border-radius: 10px; }}
</style>
</head>
<body>
<main>
  <h1>Authorize {html.escape(client_name)}</h1>
  <p>Authenticate directly with your StarPilot Galaxy proxy (<code>galaxy.firestar.link</code> or your reverse proxy). Nothing is hardcoded or saved to disk.</p>
  <div class="meta">
    <div><strong>Permissions:</strong> {html.escape(scope)}</div>
  </div>
  {err_html}
  <form method="post" action="/oauth/authorize" autocomplete="off">
    <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
    <fieldset>
      <legend>Option 1 — Browser Token / Phone App Key</legend>
      <label for="token">Galaxy Session Token or Phone App Key</label>
      <input id="token" name="token" type="password" placeholder="slug:session or galaxy_session browser cookie">
      <div class="hint">Paste your browser <code>galaxy_session</code> cookie, Galaxy Phone app key (<code>slug:session</code>), or <code>starpilot-remote://add?key=...</code> link. Your <code>galaxy.firestar.link</code> URL is auto-detected.</div>
    </fieldset>
    <div class="or">— OR —</div>
    <fieldset>
      <legend>Option 2 — Galaxy Login URL &amp; Password</legend>
      <label for="galaxy_url">Galaxy URL</label>
      <input id="galaxy_url" name="galaxy_url" type="url" value="{html.escape(default_url)}" placeholder="https://galaxy.firestar.link/Your16CharSlug">
      <label for="password">Galaxy Password</label>
      <input id="password" name="password" type="password" placeholder="Enter your Galaxy password">
      <div class="hint">Works with <code>https://galaxy.firestar.link/&lt;slug&gt;</code> or your own Galaxy reverse-proxy HTTPS URL.</div>
    </fieldset>
    <button type="submit">Approve &amp; Sign In</button>
  </form>
</main>
</body>
</html>"""

  def complete_authorization(
    self,
    *,
    csrf_form: str,
    csrf_cookie: str,
    peer: str,
    token: str = "",
    galaxy_url: str = "",
    password: str = "",
    credential: str = "",
  ) -> tuple[str | None, str | None, str | None]:
    """Verify user-provided browser token OR URL+password live against Galaxy and issue an auth code."""
    with self._lock:
      self._cleanup()
      self._check_rate_limit(peer)
      if not csrf_form or not csrf_cookie or not hmac.compare_digest(csrf_form, csrf_cookie):
        raise AuthError("Login session expired or CSRF token mismatch. Restart sign-in.", status=400, oauth_error="invalid_request")
      pending = self._csrf.get(_sha256_bytes(csrf_form))
      if pending is None:
        raise AuthError("Authorization request expired. Please start sign-in again.", status=400, oauth_error="invalid_request")
      client = self._clients.get(pending.client_id)
      client_name = client.client_name if client else "MCP Client"

    # Backward compatibility: single `credential` field maps to token (firestar) or password (reverse_proxy).
    effective_token = token.strip()
    effective_password = password
    effective_url = galaxy_url.strip() or (self.config.galaxy.base_url or "")
    if credential and not effective_token and not effective_password:
      if self.config.galaxy.resolved_auth_mode == "firestar_gateway":
        effective_token = credential.strip()
      else:
        effective_password = credential

    try:
      if effective_token:
        resolved_cfg, galaxy_cookie, cookie_expires, _ = self.base_galaxy_client.authenticate_user_credentials(
          url=effective_url or None,
          token=effective_token,
          apply_to_self=False,
        )
      elif effective_password:
        # Preserve configured reverse-proxy origin/host_header when user uses the server's preconfigured URL.
        preserve_origin = (
          self.config.galaxy.origin
          if (self.config.galaxy.base_url and effective_url.rstrip("/") == self.config.galaxy.base_url.rstrip("/"))
          else None
        )
        resolved_cfg, galaxy_cookie, cookie_expires, _ = self.base_galaxy_client.authenticate_user_credentials(
          url=effective_url or None,
          password=effective_password,
          origin=preserve_origin,
          apply_to_self=False,
        )
      else:
        raise ValueError("Enter either a Galaxy browser token / Phone app key OR a Galaxy URL and password.")
    except (GalaxyAuthThrottledError, GalaxyAuthError, GalaxyError, ValueError) as exc:
      with self._lock:
        self._record_failure(peer)
      return (
        None,
        self.render_login_html(
          client_name=client_name,
          csrf_token=csrf_form,
          scope=pending.scope,
          error=str(exc),
          prefill_url=effective_url,
        ),
        None,
      )

    code = secrets.token_urlsafe(32)
    with self._lock:
      self._clear_failures(peer)
      self._csrf.pop(_sha256_bytes(csrf_form), None)
      if len(self._codes) >= self.MAX_CODES:
        self._codes.pop(next(iter(self._codes)))
      self._codes[_sha256_bytes(code)] = AuthCodeRecord(
        client_id=pending.client_id,
        redirect_uri=pending.redirect_uri,
        code_challenge=pending.code_challenge,
        scope=pending.scope,
        resource=pending.resource,
        expires_at=self._clock() + self.config.auth_code_ttl_seconds,
        galaxy_config=resolved_cfg,
        galaxy_cookie=galaxy_cookie,
        galaxy_cookie_expires_at=cookie_expires,
      )

    query: dict[str, str] = {"code": code}
    if pending.state:
      query["state"] = pending.state
    sep = "&" if "?" in pending.redirect_uri else "?"
    return f"{pending.redirect_uri}{sep}{urlencode(query)}", None, None

  # --- Token Exchange & Refresh ---

  def _verify_client_auth(self, client: OAuthClientRecord, client_secret: str | None) -> None:
    if client.token_endpoint_auth_method == "client_secret_post":
      if not client_secret or client.client_secret_hash is None:
        raise AuthError("Missing client_secret.", status=401, oauth_error="invalid_client")
      if not hmac.compare_digest(_sha256_bytes(client_secret), client.client_secret_hash):
        raise AuthError("Invalid client_secret.", status=401, oauth_error="invalid_client")

  def exchange_token(self, form: dict[str, str]) -> dict[str, Any]:
    grant_type = form.get("grant_type", "").strip()
    client_id = form.get("client_id", "").strip()
    client_secret = form.get("client_secret")

    if grant_type == "authorization_code":
      code = form.get("code", "").strip()
      redirect_uri = form.get("redirect_uri", "").strip()
      code_verifier = form.get("code_verifier", "").strip()
      if not code or not code_verifier or not client_id:
        raise AuthError("Missing code, client_id, or code_verifier.", status=400, oauth_error="invalid_request")

      with self._lock:
        self._cleanup()
        client = self._clients.get(client_id)
        if client is None:
          raise AuthError("Unknown client_id.", status=401, oauth_error="invalid_client")
        self._verify_client_auth(client, client_secret)

        record = self._codes.pop(_sha256_bytes(code), None)
        if record is None or record.client_id != client_id or record.redirect_uri != redirect_uri:
          raise AuthError("Authorization code is invalid or expired.", status=400, oauth_error="invalid_grant")

        try:
          computed = _pkce_s256(code_verifier)
        except UnicodeEncodeError as exc:
          raise AuthError("Invalid code_verifier.", status=400, oauth_error="invalid_grant") from exc
        if not hmac.compare_digest(computed, record.code_challenge):
          raise AuthError("PKCE code_verifier mismatch.", status=400, oauth_error="invalid_grant")

        return self._mint_tokens_locked(
          client_id=client_id,
          scope=record.scope,
          resource=record.resource,
          galaxy_config=record.galaxy_config,
          galaxy_cookie=record.galaxy_cookie,
          galaxy_cookie_expires_at=record.galaxy_cookie_expires_at,
        )

    if grant_type == "refresh_token":
      refresh_token = form.get("refresh_token", "").strip()
      if not refresh_token or not client_id:
        raise AuthError("Missing refresh_token or client_id.", status=400, oauth_error="invalid_request")

      with self._lock:
        self._cleanup()
        client = self._clients.get(client_id)
        if client is None:
          raise AuthError("Unknown client_id.", status=401, oauth_error="invalid_client")
        self._verify_client_auth(client, client_secret)

        refresh_rec = self._refresh_tokens.pop(_sha256_bytes(refresh_token), None)
        if refresh_rec is None or refresh_rec.client_id != client_id:
          raise AuthError("Refresh token is invalid or expired.", status=400, oauth_error="invalid_grant")

      galaxy_cookie = refresh_rec.galaxy_cookie
      cookie_expires = refresh_rec.galaxy_cookie_expires_at
      try:
        # Only fall back to env password if targeting the same base_url configured in env.
        pw_fallback = (
          self.config.galaxy.password
          if (self.config.galaxy.base_url and refresh_rec.galaxy_config.base_url == self.config.galaxy.base_url)
          else ""
        )
        temp_client = self.base_galaxy_client.fork(
          config_override=refresh_rec.galaxy_config,
          session_cookie=galaxy_cookie,
          session_expires_at=cookie_expires,
          password_override=pw_fallback,
        )
        galaxy_cookie = temp_client.ensure_authenticated(force_refresh=(self._clock() >= cookie_expires))
        cookie_expires = temp_client.session_expires_at
      except GalaxyError as exc:
        raise AuthError(f"Upstream Galaxy session could not be refreshed: {exc}", status=400, oauth_error="invalid_grant") from exc

      with self._lock:
        return self._mint_tokens_locked(
          client_id=client_id,
          scope=refresh_rec.scope,
          resource=refresh_rec.resource,
          galaxy_config=refresh_rec.galaxy_config,
          galaxy_cookie=galaxy_cookie,
          galaxy_cookie_expires_at=cookie_expires,
        )

    raise AuthError(f"Unsupported grant_type: {grant_type!r}", status=400, oauth_error="unsupported_grant_type")

  def _mint_tokens_locked(
    self,
    *,
    client_id: str,
    scope: str,
    resource: str | None,
    galaxy_config: GalaxyConfig,
    galaxy_cookie: str,
    galaxy_cookie_expires_at: float,
  ) -> dict[str, Any]:
    now = self._clock()
    access_token = secrets.token_urlsafe(32)
    refresh_token = secrets.token_urlsafe(32)
    access_key = _sha256_bytes(access_token)
    refresh_key = _sha256_bytes(refresh_token)

    if len(self._access_tokens) >= self.MAX_TOKENS:
      oldest = min(self._access_tokens, key=lambda k: self._access_tokens[k].expires_at)
      self._access_tokens.pop(oldest, None)
    if len(self._refresh_tokens) >= self.MAX_TOKENS:
      oldest = min(self._refresh_tokens, key=lambda k: self._refresh_tokens[k].expires_at)
      self._refresh_tokens.pop(oldest, None)

    self._access_tokens[access_key] = TokenRecord(
      client_id=client_id,
      scope=scope,
      resource=resource,
      expires_at=now + self.config.access_token_ttl_seconds,
      galaxy_config=galaxy_config,
      galaxy_cookie=galaxy_cookie,
      galaxy_cookie_expires_at=galaxy_cookie_expires_at,
      refresh_key=refresh_key,
    )
    self._refresh_tokens[refresh_key] = RefreshRecord(
      client_id=client_id,
      scope=scope,
      resource=resource,
      expires_at=now + self.config.refresh_token_ttl_seconds,
      galaxy_config=galaxy_config,
      galaxy_cookie=galaxy_cookie,
      galaxy_cookie_expires_at=galaxy_cookie_expires_at,
    )
    return {
      "access_token": access_token,
      "token_type": "Bearer",
      "expires_in": self.config.access_token_ttl_seconds,
      "refresh_token": refresh_token,
      "scope": scope,
    }

  def revoke_token(self, token: str) -> None:
    if not token:
      return
    key = _sha256_bytes(token)
    with self._lock:
      rec = self._access_tokens.pop(key, None)
      if rec is not None and rec.refresh_key is not None:
        self._refresh_tokens.pop(rec.refresh_key, None)
      self._refresh_tokens.pop(key, None)

  # --- Request Authentication ---

  def authenticate_headers(self, headers: dict[str, str]) -> AuthContext:
    """Authenticate an incoming MCP HTTP request via OAuth Bearer, static Bearer, or Galaxy token/cookie."""
    mode = self.config.mcp_auth_mode
    if mode == "none":
      return AuthContext(
        method="none",
        subject="local",
        scope="galaxy:read galaxy:write",
        galaxy_client=self.base_galaxy_client,
      )

    auth_header = headers.get("authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
      token = auth_header[7:].strip()
      if not token:
        raise AuthError("Empty Bearer token.", status=401)

      # 1. Static Bearer token (if configured)
      if self.config.bearer_token and hmac.compare_digest(token, self.config.bearer_token):
        return AuthContext(
          method="bearer",
          subject="static-bearer",
          scope="galaxy:read galaxy:write",
          galaxy_client=self.base_galaxy_client,
        )

      # 2. OAuth 2.1 access token (issued after live Galaxy authentication)
      if mode == "galaxy_oauth":
        key = _sha256_bytes(token)
        with self._lock:
          self._cleanup()
          rec = self._access_tokens.get(key)
        if rec is None:
          raise AuthError("Access token is invalid or expired.", status=401)
        pw_fallback = (
          self.config.galaxy.password
          if (self.config.galaxy.base_url and rec.galaxy_config.base_url == self.config.galaxy.base_url)
          else ""
        )
        client = self.base_galaxy_client.fork(
          config_override=rec.galaxy_config,
          session_cookie=rec.galaxy_cookie,
          session_expires_at=rec.galaxy_cookie_expires_at,
          password_override=pw_fallback,
        )
        return AuthContext(
          method="galaxy_oauth",
          subject=rec.client_id,
          scope=rec.scope,
          galaxy_client=client,
        )

      raise AuthError("Invalid Bearer token.", status=401)

    # 3. Direct Galaxy browser token / Phone app key / galaxy_session cookie passthrough
    if mode == "galaxy_cookie" or self.config.allow_galaxy_cookie_passthrough:
      token_val = self._extract_cookie_from_headers(headers)
      url_hdr = headers.get("x-galaxy-url", "").strip() or None
      if token_val:
        try:
          resolved_cfg, cookie, expires_at, _ = self.base_galaxy_client.authenticate_user_credentials(
            url=url_hdr,
            token=token_val,
            origin=(
              self.config.galaxy.origin
              if (not url_hdr or (self.config.galaxy.base_url and url_hdr.rstrip("/") == self.config.galaxy.base_url.rstrip("/")))
              else None
            ),
            apply_to_self=False,
          )
        except (GalaxyError, ValueError) as exc:
          raise AuthError(f"Galaxy token/cookie rejected: {exc}", status=401) from exc
        client = self.base_galaxy_client.fork(
          config_override=resolved_cfg,
          session_cookie=cookie,
          session_expires_at=expires_at,
          password_override="",
        )
        return AuthContext(
          method="galaxy_cookie",
          subject="galaxy-session-token",
          scope="galaxy:read galaxy:write",
          galaxy_client=client,
        )

    raise AuthError(
      "Authentication required. Sign in with Galaxy OAuth (browser token or URL + password) or pass X-Galaxy-Token / galaxy_session cookie.",
      status=401,
    )

  @staticmethod
  def _extract_cookie_from_headers(headers: dict[str, str]) -> str | None:
    for hdr_name in ("x-galaxy-token", "x-galaxy-session"):
      direct = headers.get(hdr_name, "").strip()
      if direct:
        return direct
    raw_cookie = headers.get("cookie", "")
    if not raw_cookie:
      return None
    jar = SimpleCookie()
    try:
      jar.load(raw_cookie)
    except Exception:
      return None
    if "galaxy_session" in jar and jar["galaxy_session"].value:
      return normalize_galaxy_cookie(jar["galaxy_session"].value)
    return None
