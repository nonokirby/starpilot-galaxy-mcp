"""Upstream HTTP client for StarPilot Galaxy with Firestar gateway, reverse-proxy, and local auth."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, replace
import http.client
from http.cookies import SimpleCookie
from html.parser import HTMLParser
import json
import re
import ssl
import threading
import time
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlencode, urljoin, urlsplit

from galaxy_mcp.config import GalaxyConfig, validate_galaxy_url


FIRESTAR_ORIGIN = "https://galaxy.firestar.link"
_SLUG_RE = re.compile(r"^[A-Za-z0-9]{16}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_BOT_CHALLENGE_MARKERS = (
  "cf-turnstile",
  "challenges.cloudflare.com",
  "g-recaptcha",
  "h-captcha",
  "hcaptcha.com",
  "verify you are human",
  "cdn-cgi/challenge-platform",
)


class GalaxyError(Exception):
  """Base error for upstream StarPilot Galaxy communication."""

  def __init__(self, message: str, *, status: int | None = None, code: str | None = None, payload: Any = None):
    super().__init__(message)
    self.status = status
    self.code = code
    self.payload = payload


class GalaxyAuthError(GalaxyError):
  """Authentication with Galaxy failed, is missing, or session expired."""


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


@dataclass(frozen=True)
class ParsedToken:
  cookie: str
  base_url: str | None
  auth_mode: str
  slug: str | None = None


class _LoginFormParser(HTMLParser):
  """Minimal stdlib HTML parser to discover a gateway login <form> without brittle assumptions."""

  def __init__(self):
    super().__init__()
    self.forms: list[dict[str, Any]] = []
    self._current: dict[str, Any] | None = None

  def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
    attr_map = {k.lower(): (v or "") for k, v in attrs}
    tag_low = tag.lower()
    if tag_low == "form":
      self._current = {
        "action": attr_map.get("action", ""),
        "method": (attr_map.get("method") or "POST").upper(),
        "inputs": [],
      }
    elif tag_low == "input" and self._current is not None:
      self._current["inputs"].append({
        "type": (attr_map.get("type") or "text").lower(),
        "name": attr_map.get("name", ""),
        "value": attr_map.get("value", ""),
      })

  def handle_endtag(self, tag: str) -> None:
    if tag.lower() == "form" and self._current is not None:
      self.forms.append(self._current)
      self._current = None


def extract_firestar_slug(url: str | None) -> str | None:
  """Extract the 16-character Galaxy slug from a Firestar Link URL path if present."""
  if not url:
    return None
  parts = urlsplit(url.strip())
  segments = [seg for seg in parts.path.split("/") if seg]
  if segments and _SLUG_RE.fullmatch(segments[0]):
    return segments[0]
  return None


def normalize_firestar_url(url: str) -> tuple[str, str | None]:
  """Normalize https://galaxy.firestar.link/<slug>/... to https://galaxy.firestar.link/<slug>."""
  cleaned = url.strip().rstrip("/")
  parts = urlsplit(cleaned)
  slug = extract_firestar_slug(cleaned)
  if slug and (parts.hostname or "").lower() == "galaxy.firestar.link":
    return f"{FIRESTAR_ORIGIN}/{slug}", slug
  return cleaned, slug


def normalize_galaxy_cookie(token: str) -> str:
  """Normalize a Galaxy session token, browser cookie, or Firestar phone app key for Cookie headers."""
  value = token.strip()
  if value.lower().startswith("cookie:"):
    value = value.split(":", 1)[1].strip()
  if value.startswith("starpilot-remote://"):
    parsed = urlsplit(value)
    key_vals = parse_qs(parsed.query).get("key")
    if key_vals and key_vals[0]:
      value = key_vals[0].strip()
  if "galaxy_session=" in value:
    jar = SimpleCookie()
    try:
      jar.load(value)
      if "galaxy_session" in jar and jar["galaxy_session"].value:
        value = jar["galaxy_session"].value
    except Exception:
      value = value.split("galaxy_session=", 1)[1].split(";", 1)[0].strip()
  if ";" in value:
    value = value.split(";", 1)[0].strip()
  # Firestar Link app keys are "<16-char slug>:<64-hex session>" — encode ":" as "%3A" like Galaxy does.
  if ":" in value and "%" not in value:
    value = quote(value, safe="")
  return value


def parse_browser_token(
  token: str,
  *,
  url: str | None = None,
  allow_private_urls: bool = True,
) -> ParsedToken:
  """Parse any user-supplied Galaxy browser token, Phone app key, or deep-link QR payload.

  Supports:
  - Phone app key: `<16-char-slug>:<64-hex>` or `<16-char-slug>%3A<64-hex>`
  - QR deep link: `starpilot-remote://add?key=<slug>%3A<64-hex>`
  - Browser `galaxy_session` cookie (v2 base64url JSON `{ "<slug>": "<64-hex>", ... }`)
  - Reverse-proxy `galaxy_session` cookie paired with an explicit `url`
  """
  if not isinstance(token, str) or not token.strip():
    raise ValueError("A Galaxy browser token or Phone app key is required.")

  normalized_cookie = normalize_galaxy_cookie(token)
  if not normalized_cookie:
    raise ValueError("Could not extract a galaxy_session token from the provided value.")

  explicit_url: str | None = None
  explicit_slug: str | None = None
  if url and url.strip():
    validated = validate_galaxy_url(url, allow_private_urls=allow_private_urls)
    explicit_url, explicit_slug = normalize_firestar_url(validated)

  decoded = unquote(normalized_cookie)

  # Format 1: `<16-char-slug>:<64-hex>` (Phone app key / v1 gateway cookie)
  if ":" in decoded:
    maybe_slug, maybe_session = decoded.split(":", 1)
    if _SLUG_RE.fullmatch(maybe_slug) and _HEX64_RE.fullmatch(maybe_session):
      if explicit_slug and explicit_slug != maybe_slug:
        raise ValueError(
          f"Token belongs to Galaxy slug {maybe_slug!r}, which does not match URL slug {explicit_slug!r}."
        )
      target_url = explicit_url or f"{FIRESTAR_ORIGIN}/{maybe_slug}"
      return ParsedToken(
        cookie=quote(f"{maybe_slug}:{maybe_session}", safe=""),
        base_url=target_url,
        auth_mode="firestar_gateway",
        slug=maybe_slug,
      )

  # Format 2: Browser v2 `galaxy_session` cookie — base64url-encoded JSON `{slug: 64-hex-session}`
  if re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", decoded):
    try:
      raw_json = base64.b64decode(decoded + "=" * (-len(decoded) % 4), altchars=b"-_", validate=True)
      sessions_map = json.loads(raw_json.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, binascii.Error, json.JSONDecodeError):
      sessions_map = None

    if isinstance(sessions_map, dict):
      valid_slugs = [
        k for k, v in sessions_map.items()
        if isinstance(k, str) and _SLUG_RE.fullmatch(k) and isinstance(v, str) and _HEX64_RE.fullmatch(v)
      ]
      if valid_slugs:
        if explicit_slug:
          if explicit_slug not in valid_slugs:
            raise ValueError(
              f"The browser token does not contain a session for slug {explicit_slug!r}. "
              f"Slugs found in this browser token: {valid_slugs}."
            )
          chosen_slug = explicit_slug
        elif len(valid_slugs) == 1:
          chosen_slug = valid_slugs[0]
        else:
          raise ValueError(
            "This browser token contains sessions for multiple comma devices. "
            f"Pass `url` (e.g. `https://galaxy.firestar.link/<slug>`) for one of: {valid_slugs}."
          )
        target_url = explicit_url or f"{FIRESTAR_ORIGIN}/{chosen_slug}"
        return ParsedToken(
          cookie=normalized_cookie,
          base_url=target_url,
          auth_mode="firestar_gateway",
          slug=chosen_slug,
        )

  # Format 3: Opaque reverse-proxy or local session cookie (requires explicit URL)
  if explicit_url is None:
    raise ValueError(
      "Could not detect a Firestar Link device slug inside this token. "
      "Please also provide `url` (e.g. `https://galaxy.firestar.link/<slug>` or `https://galaxy.example.com`)."
    )
  host = (urlsplit(explicit_url).hostname or "").lower()
  mode = "firestar_gateway" if host == "galaxy.firestar.link" else "reverse_proxy"
  return ParsedToken(cookie=normalized_cookie, base_url=explicit_url, auth_mode=mode, slug=explicit_slug)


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


def _collect_cookies(jar: dict[str, str], set_cookie_values: list[str]) -> None:
  for header_val in set_cookie_values:
    parsed = SimpleCookie()
    try:
      parsed.load(header_val)
    except Exception:
      continue
    for name, morsel in parsed.items():
      if morsel.value:
        jar[name] = morsel.value


def _contains_bot_challenge(html_text: str) -> bool:
  lower = html_text.lower()
  return any(marker in lower for marker in _BOT_CHALLENGE_MARKERS)


class GalaxyClient:
  """Thread-safe HTTP client that speaks Galaxy's Firestar gateway, reverse-proxy, and local auth contracts."""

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
      # Auto-infer https://galaxy.firestar.link/<slug> if session_token was provided without GALAXY_BASE_URL.
      if not config.configured:
        try:
          parsed = parse_browser_token(initial_cookie, allow_private_urls=config.allow_private_urls)
          if parsed.base_url:
            self.config = replace(
              config,
              base_url=parsed.base_url,
              auth_mode=parsed.auth_mode,
              origin=FIRESTAR_ORIGIN if parsed.auth_mode == "firestar_gateway" else config.origin,
            )
            initial_cookie = parsed.cookie
        except ValueError:
          pass
      self._session.cookie = normalize_galaxy_cookie(initial_cookie)
      self._session.expires_at = session_expires_at if session_expires_at > 0 else float("inf")
      self._session.authenticated = True
      self._session.gateway_access = self.config.resolved_auth_mode == "firestar_gateway"

    self._ssl_context: ssl.SSLContext | None = None
    self._refresh_ssl_context()

  def _refresh_ssl_context(self) -> None:
    if self.config.configured and self.config.base_parts.scheme == "https":
      self._ssl_context = ssl.create_default_context() if self.config.verify_tls else ssl._create_unverified_context()
    else:
      self._ssl_context = None

  def fork(
    self,
    *,
    config_override: GalaxyConfig | None = None,
    session_cookie: str | None = None,
    session_expires_at: float = 0.0,
    password_override: str | None = None,
  ) -> GalaxyClient:
    """Create an isolated client bound to a specific caller's Galaxy config & session."""
    return GalaxyClient(
      config_override or self.config,
      session_cookie=session_cookie,
      session_expires_at=session_expires_at,
      password_override=password_override,
      clock=self._clock,
    )

  @property
  def is_configured(self) -> bool:
    with self._lock:
      return self.config.configured

  @property
  def session_cookie(self) -> str | None:
    with self._lock:
      return self._session.cookie

  @property
  def session_expires_at(self) -> float:
    with self._lock:
      return self._session.expires_at

  def _require_configured(self) -> None:
    if not self.config.configured:
      raise GalaxyAuthError(
        "Not connected to StarPilot Galaxy yet. Call `galaxy_connect` with either your "
        "`galaxy.firestar.link` browser token / Phone app key, OR your Galaxy login URL "
        "(`https://galaxy.firestar.link/<slug>` or reverse-proxy URL) and password.",
        status=401,
        code="not_connected",
      )

  def _full_path(self, path: str, *, apply_base_prefix: bool = True) -> str:
    if not path.startswith("/"):
      path = "/" + path
    if not apply_base_prefix:
      return path
    prefix = self.config.base_path
    if prefix and not path.startswith(prefix + "/") and path != prefix:
      return prefix + path
    return path

  def _open_connection(self) -> http.client.HTTPConnection:
    self._require_configured()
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
    raw_body: bytes | None = None,
    content_type: str | None = None,
    cookie: str | None = None,
    cookie_header: str | None = None,
    include_origin: bool | None = None,
    apply_base_prefix: bool = True,
    extra_headers: dict[str, str] | None = None,
  ) -> GalaxyResponse:
    """Execute one HTTP request with exact Host/Origin/Cookie semantics required by Galaxy."""
    self._require_configured()
    method_upper = method.upper()
    full_path = self._full_path(path, apply_base_prefix=apply_base_prefix)
    is_mutation = method_upper not in ("GET", "HEAD")
    send_origin = is_mutation if include_origin is None else include_origin

    body_bytes: bytes | None = raw_body
    effective_ct = content_type
    if json_body is not None:
      body_bytes = json.dumps(json_body, separators=(",", ":"), allow_nan=False).encode("utf-8")
      effective_ct = "application/json"

    conn = self._open_connection()
    try:
      conn.putrequest(method_upper, full_path, skip_host=True, skip_accept_encoding=False)
      conn.putheader("Host", self.config.effective_host)
      conn.putheader("Accept", "application/json, text/html;q=0.9, text/plain;q=0.8, */*;q=0.5")
      conn.putheader("Cache-Control", "no-store")
      if send_origin:
        conn.putheader("Origin", self.config.effective_origin)
      if cookie_header:
        conn.putheader("Cookie", cookie_header)
      elif cookie:
        conn.putheader("Cookie", f"galaxy_session={cookie}")
      if body_bytes is not None:
        if effective_ct:
          conn.putheader("Content-Type", effective_ct)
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
    resp_ct = headers_dict.get("content-type", "")
    if raw:
      if "json" in resp_ct.lower() or raw.lstrip().startswith((b"{", b"[")):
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
    if resp.status == 401:
      msg, code = self._parse_error_info(resp)
      raise GalaxyAuthError(f"Galaxy session is not authenticated ({msg}).", status=401, code=code, payload=resp.data)
    if resp.status >= 500:
      msg, code = self._parse_error_info(resp)
      raise GalaxyUnavailableError(msg, status=resp.status, code=code, payload=resp.data)
    if resp.status != 200 or not isinstance(resp.data, dict):
      # When galaxy.firestar.link redirects/serves HTML login page instead of JSON for /api/auth/session:
      if resp.status in (301, 302, 303, 307, 308) or (resp.status == 200 and "text/html" in resp.headers.get("content-type", "").lower()):
        return {"authenticated": False, "localAccess": False, "gatewayAccess": True, "state": "configured"}, None, None
      msg, code = self._parse_error_info(resp)
      raise GalaxyError(f"Unexpected /api/auth/session response ({resp.status}): {msg}", status=resp.status, code=code)

    set_cookies = resp.headers.get("set-cookie-all", "").splitlines() if resp.headers.get("set-cookie-all") else []
    new_cookie, max_age = extract_session_cookie(set_cookies)
    return resp.data, new_cookie, max_age

  def login_with_password(self, password: str) -> tuple[str, float]:
    """Authenticate against either galaxy.firestar.link gateway OR Galaxy reverse-proxy /api/auth/login."""
    self._require_configured()
    if not isinstance(password, str) or not (6 <= len(password) <= 255):
      raise GalaxyAuthError("Galaxy password must be between 6 and 255 characters.", status=400)

    if self.config.resolved_auth_mode == "firestar_gateway":
      return self.login_via_firestar_gateway(password)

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
      # Device says gateway auth is required -> try Firestar gateway login flow automatically!
      return self.login_via_firestar_gateway(password)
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

  def login_via_firestar_gateway(self, password: str) -> tuple[str, float]:
    """Authenticate against galaxy.firestar.link/<slug> using its live login form or gateway login endpoint.

    Never hardcodes credentials and never attempts to bypass anti-bot/CAPTCHA challenges.
    """
    self._require_configured()
    slug = extract_firestar_slug(self.config.base_url)
    if not slug:
      raise GalaxyAuthError(
        "Firestar gateway login requires a URL containing your 16-character Galaxy slug "
        "(for example `https://galaxy.firestar.link/<your-16-char-slug>`).",
        status=400,
      )

    cookies: dict[str, str] = {}
    current_path = f"/{slug}"
    resp: GalaxyResponse | None = None

    # 1. GET the login page, following up to 5 same-origin redirects.
    for _ in range(5):
      cookie_hdr = "; ".join(f"{k}={v}" for k, v in cookies.items()) or None
      resp = self.raw_request("GET", current_path, cookie_header=cookie_hdr, apply_base_prefix=False)
      set_cookies = resp.headers.get("set-cookie-all", "").splitlines() if resp.headers.get("set-cookie-all") else []
      _collect_cookies(cookies, set_cookies)
      if resp.status in (301, 302, 303, 307, 308):
        loc = resp.headers.get("location", "").strip()
        if not loc:
          break
        resolved = urljoin(f"{self.config.effective_origin}{current_path}", loc)
        parsed_loc = urlsplit(resolved)
        if parsed_loc.netloc and parsed_loc.netloc != self.config.effective_host:
          break
        current_path = parsed_loc.path + (f"?{parsed_loc.query}" if parsed_loc.query else "")
        continue
      break

    assert resp is not None
    html_text = resp.raw_body.decode("utf-8", errors="replace")
    if _contains_bot_challenge(html_text):
      raise GalaxyAuthError(
        "galaxy.firestar.link presented a human verification / CAPTCHA challenge. "
        "Sign in using your browser, copy your `galaxy_session` cookie (or Galaxy Phone app key), "
        "and connect with the browser token instead.",
        status=403,
        code="bot_challenge",
      )

    def _try_cookie_from_response(r: GalaxyResponse) -> tuple[str | None, int | None]:
      sc = r.headers.get("set-cookie-all", "").splitlines() if r.headers.get("set-cookie-all") else []
      _collect_cookies(cookies, sc)
      return extract_session_cookie(sc)

    obtained_cookie: str | None = None
    max_age: int | None = None
    referer = f"{self.config.effective_origin}{current_path}"

    # 2. If the gateway served an HTML <form>, dynamically discover its action and fields and submit.
    parser = _LoginFormParser()
    parser.feed(html_text)
    password_forms = [
      form for form in parser.forms
      if any(inp["type"] == "password" or "pass" in inp["name"].lower() for inp in form["inputs"])
    ]
    if password_forms:
      form = password_forms[0]
      action_raw = form["action"].strip() or current_path
      action_url = urljoin(referer, action_raw)
      action_parts = urlsplit(action_url)
      action_path = action_parts.path + (f"?{action_parts.query}" if action_parts.query else "")

      fields: dict[str, str] = {}
      pw_field = None
      for inp in form["inputs"]:
        name = inp["name"]
        if not name:
          continue
        if inp["type"] == "password" or ("pass" in name.lower() and pw_field is None):
          pw_field = name
          fields[name] = password
        elif inp["type"] == "hidden":
          fields[name] = inp["value"]
        elif "slug" in name.lower() and not inp["value"]:
          fields[name] = slug
      if pw_field is None:
        fields["password"] = password

      cookie_hdr = "; ".join(f"{k}={v}" for k, v in cookies.items()) or None
      post_resp = self.raw_request(
        "POST",
        action_path,
        raw_body=urlencode(fields).encode("utf-8"),
        content_type="application/x-www-form-urlencoded",
        cookie_header=cookie_hdr,
        include_origin=True,
        apply_base_prefix=False,
        extra_headers={"Referer": referer},
      )
      if post_resp.status == 429:
        raise GalaxyAuthThrottledError("galaxy.firestar.link throttled login attempts. Wait a moment and retry.", status=429)
      if _contains_bot_challenge(post_resp.raw_body.decode("utf-8", errors="replace")):
        raise GalaxyAuthError(
          "galaxy.firestar.link required a CAPTCHA during sign-in. Use your browser token or Phone app key instead.",
          status=403,
          code="bot_challenge",
        )
      obtained_cookie, max_age = _try_cookie_from_response(post_resp)

    # 3. Fallback: JS fetch / JSON gateway login endpoints (discovered in HTML or standard gateway paths).
    if not obtained_cookie:
      discovered_endpoints = re.findall(
        r"""["']((?:/_gateway/|/api/|/)?[A-Za-z0-9_/-]*login[A-Za-z0-9_/-]*)["']""",
        html_text,
        flags=re.IGNORECASE,
      )
      candidates = list(dict.fromkeys([
        *discovered_endpoints,
        "/_gateway/login",
        f"/{slug}/login",
        "/api/login",
        "/login",
      ]))
      for endpoint in candidates:
        ep = endpoint if endpoint.startswith("/") else "/" + endpoint
        cookie_hdr = "; ".join(f"{k}={v}" for k, v in cookies.items()) or None
        post_resp = self.raw_request(
          "POST",
          ep,
          json_body={"slug": slug, "password": password},
          cookie_header=cookie_hdr,
          include_origin=True,
          apply_base_prefix=False,
          extra_headers={"Referer": referer},
        )
        if post_resp.status == 429:
          raise GalaxyAuthThrottledError("galaxy.firestar.link throttled login attempts. Wait a moment and retry.", status=429)
        if post_resp.status in (404, 405):
          continue
        obtained_cookie, max_age = _try_cookie_from_response(post_resp)
        if not obtained_cookie and isinstance(post_resp.data, dict):
          token_val = post_resp.data.get("sessionToken") or post_resp.data.get("token")
          if isinstance(token_val, str) and token_val:
            obtained_cookie = normalize_galaxy_cookie(
              f"{slug}:{token_val}" if _HEX64_RE.fullmatch(token_val) else token_val
            )
        if obtained_cookie:
          break
        if post_resp.status in (401, 403):
          raise GalaxyAuthError(
            "Sign in to galaxy.firestar.link failed — check your Galaxy password and URL slug, "
            "or authenticate with your browser `galaxy_session` token / Phone app key.",
            status=post_resp.status,
          )

    if not obtained_cookie:
      raise GalaxyAuthError(
        "Could not complete password login against galaxy.firestar.link (invalid password, offline comma, "
        "or unsupported login flow). You can always paste your browser `galaxy_session` cookie or Galaxy Phone app key instead.",
        status=401,
      )

    # 4. Verify the obtained cookie live against /<slug>/api/auth/session.
    self.verify_session_cookie(obtained_cookie)
    lifetime = max_age if (max_age is not None and max_age > 0) else self.DEFAULT_SESSION_LIFETIME
    expires_at = self._clock() + max(30, lifetime - self.REFRESH_BUFFER_SECONDS)
    return obtained_cookie, expires_at

  def verify_session_cookie(self, cookie_value: str) -> dict[str, Any]:
    """Validate an externally supplied galaxy_session cookie live against Galaxy."""
    normalized = normalize_galaxy_cookie(cookie_value)
    if not normalized:
      raise GalaxyAuthError("Empty galaxy_session cookie.", status=401)
    info, _, _ = self.check_session(cookie=normalized)
    if info.get("authenticated") is not True:
      raise GalaxyAuthError("Provided galaxy_session token is not authenticated or has expired.", status=401, payload=info)
    return info

  def authenticate_user_credentials(
    self,
    *,
    url: str | None = None,
    token: str | None = None,
    password: str | None = None,
    origin: str | None = None,
    apply_to_self: bool = True,
  ) -> tuple[GalaxyConfig, str, float, dict[str, Any]]:
    """Verify user-supplied Galaxy browser token OR login URL + password live against Galaxy.

    Never persists credentials to disk. When `apply_to_self=True`, updates this client's
    in-memory target config and session cookie so subsequent tool calls use it immediately.
    """
    allow_private = self.config.allow_private_urls
    if token and token.strip():
      parsed = parse_browser_token(token, url=url or self.config.base_url, allow_private_urls=allow_private)
      target_url = parsed.base_url
      assert target_url is not None
      target_origin = (
        origin.strip() if (origin and origin.strip()) else
        (FIRESTAR_ORIGIN if parsed.auth_mode == "firestar_gateway" else None)
      )
      new_cfg = replace(
        self.config,
        base_url=target_url,
        auth_mode=parsed.auth_mode,
        origin=target_origin,
        host_header=(
          "galaxy.firestar.link"
          if parsed.auth_mode == "firestar_gateway" and (urlsplit(target_url).hostname or "").lower() != "galaxy.firestar.link"
          else None
        ),
        password=None,
        session_token=None,
      )
      probe = self.fork(config_override=new_cfg, session_cookie=parsed.cookie, password_override="")
      session_info = probe.verify_session_cookie(parsed.cookie)
      expires_at = self._clock() + self.DEFAULT_SESSION_LIFETIME
      cookie = parsed.cookie
    elif password and password.strip():
      raw_url = (url or self.config.base_url or "").strip()
      if not raw_url:
        raise ValueError(
          "Provide `url` (e.g. `https://galaxy.firestar.link/<your-16-char-slug>` or `https://galaxy.example.com`) "
          "alongside `password`."
        )
      validated = validate_galaxy_url(raw_url, allow_private_urls=allow_private)
      normalized_url, slug = normalize_firestar_url(validated)
      host_low = (urlsplit(normalized_url).hostname or "").lower()
      is_firestar = host_low == "galaxy.firestar.link" or (origin is not None and origin.strip().rstrip("/") == FIRESTAR_ORIGIN)
      auth_mode = "firestar_gateway" if is_firestar else "reverse_proxy"
      new_cfg = replace(
        self.config,
        base_url=normalized_url,
        auth_mode=auth_mode,
        origin=(origin.strip() if (origin and origin.strip()) else (FIRESTAR_ORIGIN if is_firestar else None)),
        host_header=("galaxy.firestar.link" if is_firestar and host_low != "galaxy.firestar.link" else None),
        password=None,
        session_token=None,
      )
      probe = self.fork(config_override=new_cfg, password_override="")
      cookie, expires_at = probe.login_with_password(password)
      session_info, _, _ = probe.check_session(cookie=cookie)
    else:
      raise ValueError(
        "Provide either `token` (browser `galaxy_session` cookie or Phone app key) OR `url` + `password`."
      )

    if apply_to_self:
      with self._lock:
        self.config = new_cfg
        self._password = None
        self._refresh_ssl_context()
        self._session = SessionState(
          cookie=cookie,
          expires_at=expires_at,
          local_access=bool(session_info.get("localAccess")),
          gateway_access=bool(session_info.get("gatewayAccess", new_cfg.resolved_auth_mode == "firestar_gateway")),
          authenticated=True,
        )
    return new_cfg, cookie, expires_at, session_info

  def disconnect(self) -> None:
    """Clear in-memory credentials and session state for this client."""
    with self._lock:
      self._password = None
      self._session = SessionState()

  def ensure_authenticated(self, *, force_refresh: bool = False) -> str:
    """Return a valid galaxy_session cookie, authenticating or refreshing as needed."""
    self._require_configured()
    with self._lock:
      now = self._clock()
      if not force_refresh and self._session.cookie and now < self._session.expires_at:
        return self._session.cookie

      mode = self.config.resolved_auth_mode

      if mode == "firestar_gateway":
        token = self._session.cookie or (normalize_galaxy_cookie(self.config.session_token) if self.config.session_token else None)
        if not token and self._password:
          cookie, expires_at = self.login_via_firestar_gateway(self._password)
          self._session = SessionState(
            cookie=cookie,
            expires_at=expires_at,
            local_access=False,
            gateway_access=True,
            authenticated=True,
          )
          return cookie
        if not token:
          raise GalaxyAuthError(
            "Firestar gateway authentication required. Call `galaxy_connect` with your browser `galaxy_session` token, "
            "Phone app key (`<slug>:<session>`), or `https://galaxy.firestar.link/<slug>` + password.",
            status=401,
            code="not_authenticated",
          )
        info, _, _ = self.check_session(cookie=token)
        if info.get("authenticated") is not True:
          raise GalaxyAuthError(
            "Firestar gateway session token was rejected or expired. Re-authenticate via `galaxy_connect`.",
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
        if self._password:
          cookie, expires_at = self.login_with_password(self._password)
          self._session = SessionState(cookie=cookie, expires_at=expires_at, local_access=False, authenticated=True)
          return cookie
        raise GalaxyAuthError(
          "Galaxy did not grant a passwordless local session and no password is available. Authenticate via `galaxy_connect`.",
          status=401,
          payload=info,
        )

      # reverse_proxy mode
      if not force_refresh and self._session.cookie:
        info, _, _ = self.check_session(cookie=self._session.cookie)
        if info.get("authenticated") is True:
          self._session.expires_at = now + 300
          self._session.authenticated = True
          return self._session.cookie

      if not self._password:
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
          "Galaxy proxy session expired or missing. Re-authenticate via `galaxy_connect` or OAuth.",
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

    if resp.status == 401 and retry_auth and (self._password or self.config.resolved_auth_mode == "direct_local"):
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
    if resp.status == 401 and retry_auth and (self._password or self.config.resolved_auth_mode == "direct_local"):
      cookie = self.ensure_authenticated(force_refresh=True)
      resp = self.raw_request("GET", path, cookie=cookie)
    return resp.status, resp.raw_body.decode("utf-8", errors="replace")

  def session_summary(self) -> dict[str, Any]:
    """Return non-secret connection and authentication status."""
    if not self.config.configured:
      return {
        "connected": False,
        "authenticated": False,
        "message": (
          "Not connected to StarPilot Galaxy. Call `galaxy_connect` with a browser token / Phone app key, "
          "or a Galaxy login URL (`https://galaxy.firestar.link/<slug>`) and password."
        ),
      }
    cookie = self.ensure_authenticated()
    info, _, _ = self.check_session(cookie=cookie)
    return {
      "connected": True,
      "baseUrl": self.config.base_url,
      "effectiveOrigin": self.config.effective_origin,
      "effectiveHost": self.config.effective_host,
      "authMode": self.config.resolved_auth_mode,
      "authenticated": bool(info.get("authenticated")),
      "localAccess": bool(info.get("localAccess")),
      "gatewayAccess": bool(info.get("gatewayAccess", False)),
      "state": info.get("state", "unknown"),
    }
