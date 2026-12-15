"""Upstream HTTP client for StarPilot Galaxy with reverse-proxy, gateway, and local auth."""

from __future__ import annotations

from dataclasses import dataclass
import http.client
from http.cookies import SimpleCookie
import json
import ssl
import threading
import time
from typing import Any
from urllib.parse import quote, urlsplit

from galaxy_mcp.config import GalaxyConfig


class GalaxyError(Exception):
  """Base error for upstream StarPilot Galaxy communication."""

  def __init__(self, message: str, *, status: int | None = None, code: str | None = None, payload: Any = None):
    super().__init__(message)
    self.status = status
    self.code = code
    self.payload = payload


class GalaxyAuthError(GalaxyError):
  """Authentication with Galaxy failed or session expired."""


class GalaxyAuthThrottledError(GalaxyAuthError):
  """Galaxy throttled login attempts (HTTP 429)."""


class GalaxyConflictError(GalaxyError):
  """Optimistic concurrency conflict (HTTP 409) — page/settings state changed."""


class GalaxyUnavailableError(GalaxyError):
  """Galaxy is unreachable or returned 503."""


@dataclass(frozen=True)
class GalaxyResponse:
  status: int
  headers: dict[str, str]
  raw_body: bytes
  data: Any


@dataclass
class SessionState:
  cookie: str | None = None
  expires_at: float = 0.0
  local_access: bool = False
  gateway_access: bool = False
  authenticated: bool = False


def normalize_galaxy_cookie(token: str) -> str:
  """Normalize a Galaxy session token or Firestar phone app key for the Cookie header."""
  value = token.strip()
  if value.startswith("galaxy_session="):
    value = value.removeprefix("galaxy_session=").strip()
  if ";" in value:
    value = value.split(";", 1)[0].strip()
  # Firestar Link app keys are "<16-char slug>:<64-hex session>" — encode ":" as "%3A" like Galaxy does.
  if ":" in value and "%" not in value:
    value = quote(value, safe="")
  return value


def extract_session_cookie(set_cookie_values: list[str]) -> tuple[str | None, int | None]:
  """Extract galaxy_session value and optional Max-Age from Set-Cookie header(s)."""
  for header_val in set_cookie_values:
    jar = SimpleCookie()
    try:
      jar.load(header_val)
    except Exception:
      continue
    if "galaxy_session" in jar:
      morsel = jar["galaxy_session"]
      max_age: int | None = None
      raw_max_age = morsel.get("max-age")
      if raw_max_age:
        try:
          max_age = int(raw_max_age)
        except ValueError:
          max_age = None
      return morsel.value or None, max_age
  return None, None


class GalaxyClient:
  """Thread-safe HTTP client that speaks Galaxy's exact proxy, gateway, and local auth contracts."""

  DEFAULT_SESSION_LIFETIME = 1800
  REFRESH_BUFFER_SECONDS = 60

  def __init__(
    self,
    config: GalaxyConfig,
    *,
    session_cookie: str | None = None,
    session_expires_at: float = 0.0,
    password_override: str | None = None,
    clock=time.monotonic,
  ):
    self.config = config
    self._clock = clock
    self._lock = threading.Lock()
    self._password = password_override if password_override is not None else config.password
    self._session = SessionState()

    initial_cookie = session_cookie or config.session_token
    if initial_cookie:
      self._session.cookie = normalize_galaxy_cookie(initial_cookie)
      self._session.expires_at = session_expires_at if session_expires_at > 0 else float("inf")
      self._session.authenticated = True
      self._session.gateway_access = config.resolved_auth_mode == "firestar_gateway"

    self._ssl_context: ssl.SSLContext | None = None
    if config.base_parts.scheme == "https":
      self._ssl_context = ssl.create_default_context() if config.verify_tls else ssl._create_unverified_context()

  def fork(
    self,
    *,
    session_cookie: str | None = None,
    session_expires_at: float = 0.0,
    password_override: str | None = None,
  ) -> GalaxyClient:
    """Create an isolated client sharing config but bound to a specific caller's Galaxy session."""
    return GalaxyClient(
      self.config,
      session_cookie=session_cookie,
      session_expires_at=session_expires_at,
      password_override=password_override,
      clock=self._clock,
    )

  @property
  def session_cookie(self) -> str | None:
    with self._lock:
      return self._session.cookie

  @property
  def session_expires_at(self) -> float:
    with self._lock:
      return self._session.expires_at

  def _full_path(self, path: str) -> str:
    if not path.startswith("/"):
      path = "/" + path
    prefix = self.config.base_path
    if prefix and not path.startswith(prefix + "/") and path != prefix:
      return prefix + path
    return path

  def _open_connection(self) -> http.client.HTTPConnection:
    parts = self.config.base_parts
    hostname = parts.hostname or "127.0.0.1"
    if parts.scheme == "https":
      port = parts.port or 443
      return http.client.HTTPSConnection(
        hostname,
        port,
        timeout=self.config.timeout_seconds,
        context=self._ssl_context,
      )
    port = parts.port or 80
    return http.client.HTTPConnection(hostname, port, timeout=self.config.timeout_seconds)

  def raw_request(
    self,
    method: str,
    path: str,
    *,
    json_body: Any = None,
    cookie: str | None = None,
    include_origin: bool | None = None,
    extra_headers: dict[str, str] | None = None,
  ) -> GalaxyResponse:
    """Execute one HTTP request with exact Host/Origin/Cookie semantics required by Galaxy."""
    method_upper = method.upper()
    full_path = self._full_path(path)
    is_mutation = method_upper not in ("GET", "HEAD")
    send_origin = is_mutation if include_origin is None else include_origin

    body_bytes: bytes | None = None
    if json_body is not None:
      body_bytes = json.dumps(json_body, separators=(",", ":"), allow_nan=False).encode("utf-8")

    conn = self._open_connection()
    try:
      conn.putrequest(method_upper, full_path, skip_host=True, skip_accept_encoding=False)
      # Galaxy strictly requires exactly one Host header matching the configured reverse proxy origin or local socket.
      conn.putheader("Host", self.config.effective_host)
      conn.putheader("Accept", "application/json, text/plain;q=0.8, */*;q=0.5")
      conn.putheader("Cache-Control", "no-store")
      if send_origin:
        conn.putheader("Origin", self.config.effective_origin)
      if cookie:
        conn.putheader("Cookie", f"galaxy_session={cookie}")
      if body_bytes is not None:
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(len(body_bytes)))
      elif is_mutation:
        conn.putheader("Content-Length", "0")
      for key, value in (extra_headers or {}).items():
        if key.lower() not in ("host", "origin", "cookie", "content-type", "content-length"):
          conn.putheader(key, value)
      conn.endheaders(body_bytes)

      response = conn.getresponse()
      raw = response.read()
      headers_dict = {k.lower(): v for k, v in response.getheaders()}
      set_cookies = response.headers.get_all("Set-Cookie") or []
      if set_cookies:
        headers_dict["set-cookie-all"] = "\n".join(set_cookies)
    except (OSError, http.client.HTTPException, ssl.SSLError, TimeoutError) as exc:
      raise GalaxyUnavailableError(f"Could not reach StarPilot Galaxy at {self.config.base_url}: {exc}") from exc
    finally:
      conn.close()

    parsed: Any = None
    content_type = headers_dict.get("content-type", "")
    if raw:
      if "json" in content_type.lower() or raw.lstrip().startswith((b"{", b"[")):
        try:
          parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
          parsed = None
    return GalaxyResponse(status=response.status, headers=headers_dict, raw_body=raw, data=parsed)

  def _parse_error_info(self, resp: GalaxyResponse) -> tuple[str, str | None]:
    if isinstance(resp.data, dict):
      msg = resp.data.get("error") or resp.data.get("message") or f"HTTP {resp.status}"
      code = resp.data.get("code")
      return str(msg), str(code) if code is not None else None
    text = resp.raw_body.decode("utf-8", errors="replace").strip()[:200]
    return text or f"HTTP {resp.status}", None

  def check_session(self, *, cookie: str | None = None) -> tuple[dict[str, Any], str | None, int | None]:
    """Call GET /api/auth/session and return (json_data, new_cookie, max_age)."""
    resp = self.raw_request("GET", "/api/auth/session", cookie=cookie)
    if resp.status == 403:
      msg, code = self._parse_error_info(resp)
      raise GalaxyAuthError(
        f"Galaxy rejected request origin/host ({msg}). Check GALAXY_ORIGIN ({self.config.effective_origin}), "
        f"GALAXY_HOST ({self.config.effective_host}), and Galaxy's Reverse Proxy IP configuration.",
        status=403,
        code=code,
        payload=resp.data,
      )
    if resp.status >= 500:
      msg, code = self._parse_error_info(resp)
      raise GalaxyUnavailableError(msg, status=resp.status, code=code, payload=resp.data)
    if resp.status != 200 or not isinstance(resp.data, dict):
      msg, code = self._parse_error_info(resp)
      raise GalaxyError(f"Unexpected /api/auth/session response ({resp.status}): {msg}", status=resp.status, code=code)

    set_cookies = resp.headers.get("set-cookie-all", "").splitlines() if resp.headers.get("set-cookie-all") else []
    new_cookie, max_age = extract_session_cookie(set_cookies)
    return resp.data, new_cookie, max_age

  def login_with_password(self, password: str) -> tuple[str, float]:
    """Authenticate against Galaxy POST /api/auth/login and return (cookie_value, expires_at)."""
    if not isinstance(password, str) or not (6 <= len(password) <= 255):
      raise GalaxyAuthError("Galaxy password must be between 6 and 255 characters.", status=400)
    resp = self.raw_request("POST", "/api/auth/login", json_body={"password": password})
    if resp.status == 429:
      msg, code = self._parse_error_info(resp)
      raise GalaxyAuthThrottledError(
        f"Galaxy temporarily throttled logins ({msg}). Wait 30 seconds before retrying.",
        status=429,
        code=code,
        payload=resp.data,
      )
    if resp.status == 403:
      msg, code = self._parse_error_info(resp)
      raise GalaxyAuthError(
        f"Galaxy rejected reverse-proxy Origin/Host on login ({msg}). Verify Galaxy's Reverse proxy "
        f"settings match peer IP and origin {self.config.effective_origin}.",
        status=403,
        code=code,
        payload=resp.data,
      )
    if resp.status == 409:
      msg, code = self._parse_error_info(resp)
      raise GalaxyAuthError(
        f"Galaxy login requires gateway cookie authentication ({msg}). Provide GALAXY_SESSION_TOKEN "
        "(Phone app key from Galaxy Remote Access) when connecting via galaxy.firestar.link.",
        status=409,
        code=code,
        payload=resp.data,
      )
    if resp.status == 503:
      msg, code = self._parse_error_info(resp)
      raise GalaxyUnavailableError(
        f"Galaxy password authentication is not configured or unavailable ({msg}). "
        "Configure a Galaxy password on the comma device first.",
        status=503,
        code=code,
        payload=resp.data,
      )
    if resp.status != 200:
      msg, code = self._parse_error_info(resp)
      raise GalaxyAuthError(f"Galaxy sign in failed: {msg}", status=resp.status, code=code, payload=resp.data)

    set_cookies = resp.headers.get("set-cookie-all", "").splitlines() if resp.headers.get("set-cookie-all") else []
    new_cookie, max_age = extract_session_cookie(set_cookies)
    if not new_cookie:
      raise GalaxyAuthError("Galaxy login succeeded but did not issue a galaxy_session cookie.", status=502)
    lifetime = max_age if (max_age is not None and max_age > 0) else self.DEFAULT_SESSION_LIFETIME
    expires_at = self._clock() + max(30, lifetime - self.REFRESH_BUFFER_SECONDS)
    return new_cookie, expires_at

  def verify_session_cookie(self, cookie_value: str) -> dict[str, Any]:
    """Validate an externally supplied galaxy_session cookie live against Galaxy."""
    normalized = normalize_galaxy_cookie(cookie_value)
    if not normalized:
      raise GalaxyAuthError("Empty galaxy_session cookie.", status=401)
    info, _, _ = self.check_session(cookie=normalized)
    if info.get("authenticated") is not True:
      raise GalaxyAuthError("Provided galaxy_session cookie is not authenticated.", status=401, payload=info)
    return info

  def ensure_authenticated(self, *, force_refresh: bool = False) -> str:
    """Return a valid galaxy_session cookie, authenticating or refreshing as needed."""
    with self._lock:
      now = self._clock()
      if not force_refresh and self._session.cookie and now < self._session.expires_at:
        return self._session.cookie

      mode = self.config.resolved_auth_mode

      if mode == "firestar_gateway":
        token = self._session.cookie or (normalize_galaxy_cookie(self.config.session_token) if self.config.session_token else None)
        if not token:
          raise GalaxyAuthError(
            "Firestar gateway mode requires GALAXY_SESSION_TOKEN (the Phone app key from Galaxy → Remote access).",
            status=401,
          )
        info, _, _ = self.check_session(cookie=token)
        if info.get("authenticated") is not True:
          raise GalaxyAuthError(
            "Firestar gateway session token was rejected by Galaxy. Refresh the Phone app key from Galaxy.",
            status=401,
            payload=info,
          )
        self._session = SessionState(
          cookie=token,
          expires_at=now + self.DEFAULT_SESSION_LIFETIME,
          local_access=bool(info.get("localAccess")),
          gateway_access=bool(info.get("gatewayAccess", True)),
          authenticated=True,
        )
        return token

      if mode == "direct_local":
        info, new_cookie, max_age = self.check_session(cookie=None if force_refresh else self._session.cookie)
        if info.get("authenticated") is True and (new_cookie or self._session.cookie):
          cookie = new_cookie or self._session.cookie
          assert cookie is not None
          lifetime = max_age if (max_age is not None and max_age > 0) else self.DEFAULT_SESSION_LIFETIME
          self._session = SessionState(
            cookie=cookie,
            expires_at=now + max(30, lifetime - self.REFRESH_BUFFER_SECONDS),
            local_access=bool(info.get("localAccess", True)),
            gateway_access=bool(info.get("gatewayAccess", False)),
            authenticated=True,
          )
          return cookie
        # Fall back to password login if the connection turned out to be proxied/non-local.
        if self._password:
          cookie, expires_at = self.login_with_password(self._password)
          self._session = SessionState(cookie=cookie, expires_at=expires_at, local_access=False, authenticated=True)
          return cookie
        raise GalaxyAuthError(
          "Galaxy did not grant a passwordless local session and no GALAXY_PASSWORD is configured.",
          status=401,
          payload=info,
        )

      # reverse_proxy mode
      if not force_refresh and self._session.cookie:
        # Validate existing cookie if expiry was unknown.
        info, _, _ = self.check_session(cookie=self._session.cookie)
        if info.get("authenticated") is True:
          self._session.expires_at = now + 300
          self._session.authenticated = True
          return self._session.cookie

      if not self._password:
        # Try checking session in case the peer actually has direct local access.
        info, new_cookie, max_age = self.check_session(cookie=self._session.cookie)
        if info.get("authenticated") is True and (new_cookie or self._session.cookie):
          cookie = new_cookie or self._session.cookie
          assert cookie is not None
          lifetime = max_age if (max_age is not None and max_age > 0) else self.DEFAULT_SESSION_LIFETIME
          self._session = SessionState(
            cookie=cookie,
            expires_at=now + max(30, lifetime - self.REFRESH_BUFFER_SECONDS),
            local_access=bool(info.get("localAccess", False)),
            gateway_access=bool(info.get("gatewayAccess", False)),
            authenticated=True,
          )
          return cookie
        raise GalaxyAuthError(
          "Galaxy proxy session expired or missing, and no GALAXY_PASSWORD is available for automatic refresh. "
          "Re-authenticate through OAuth or configure GALAXY_PASSWORD.",
          status=401,
          payload=info,
        )

      cookie, expires_at = self.login_with_password(self._password)
      self._session = SessionState(cookie=cookie, expires_at=expires_at, local_access=False, authenticated=True)
      return cookie

  def invalidate_session(self) -> None:
    with self._lock:
      self._session.cookie = None
      self._session.expires_at = 0.0
      self._session.authenticated = False

  def request_json(
    self,
    method: str,
    path: str,
    *,
    json_body: Any = None,
    retry_auth: bool = True,
  ) -> Any:
    """Perform an authenticated JSON request with automatic 401 session refresh."""
    cookie = self.ensure_authenticated()
    resp = self.raw_request(method, path, json_body=json_body, cookie=cookie)

    if resp.status == 401 and retry_auth and self.config.resolved_auth_mode != "firestar_gateway":
      cookie = self.ensure_authenticated(force_refresh=True)
      resp = self.raw_request(method, path, json_body=json_body, cookie=cookie)

    if resp.status == 200:
      if resp.data is None:
        raise GalaxyError(f"Galaxy returned non-JSON body for {method} {path}", status=resp.status)
      return resp.data

    msg, code = self._parse_error_info(resp)
    if resp.status == 401:
      raise GalaxyAuthError(msg, status=401, code=code, payload=resp.data)
    if resp.status == 409:
      raise GalaxyConflictError(msg, status=409, code=code, payload=resp.data)
    if resp.status == 503:
      raise GalaxyUnavailableError(msg, status=503, code=code, payload=resp.data)
    raise GalaxyError(msg, status=resp.status, code=code, payload=resp.data)

  def request_text(self, path: str, *, retry_auth: bool = True) -> tuple[int, str]:
    """Perform an authenticated GET expecting text (e.g., /js/settings.js for optional discovery)."""
    cookie = self.ensure_authenticated()
    resp = self.raw_request("GET", path, cookie=cookie)
    if resp.status == 401 and retry_auth and self.config.resolved_auth_mode != "firestar_gateway":
      cookie = self.ensure_authenticated(force_refresh=True)
      resp = self.raw_request("GET", path, cookie=cookie)
    return resp.status, resp.raw_body.decode("utf-8", errors="replace")

  def session_summary(self) -> dict[str, Any]:
    """Return non-secret connection and authentication status."""
    cookie = self.ensure_authenticated()
    info, _, _ = self.check_session(cookie=cookie)
    return {
      "baseUrl": self.config.base_url,
      "effectiveOrigin": self.config.effective_origin,
      "effectiveHost": self.config.effective_host,
      "authMode": self.config.resolved_auth_mode,
      "authenticated": bool(info.get("authenticated")),
      "localAccess": bool(info.get("localAccess")),
      "gatewayAccess": bool(info.get("gatewayAccess", False)),
      "state": info.get("state", "unknown"),
    }
