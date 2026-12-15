"""Configuration for the StarPilot Galaxy MCP server."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address
import os
from urllib.parse import urlsplit


VALID_GALAXY_MODES = frozenset(("auto", "reverse_proxy", "firestar_gateway", "direct_local"))
VALID_MCP_AUTH_MODES = frozenset(("galaxy_oauth", "galaxy_cookie", "bearer", "none"))

_BLOCKED_METADATA_HOSTS = frozenset((
  "169.254.169.254",
  "metadata.google.internal",
  "metadata.goog",
  "100.100.100.200",
))


def _env_bool(name: str, default: bool) -> bool:
  raw = os.environ.get(name)
  if raw is None or not raw.strip():
    return default
  return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_float(name: str, default: float) -> float:
  raw = os.environ.get(name)
  if raw is None or not raw.strip():
    return default
  return float(raw.strip())


def _env_int(name: str, default: int) -> int:
  raw = os.environ.get(name)
  if raw is None or not raw.strip():
    return default
  return int(raw.strip())


def _normalize_origin(origin: str) -> str:
  raw = origin.strip().rstrip("/")
  parsed = urlsplit(raw)
  if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.path or parsed.query or parsed.fragment:
    raise ValueError(f"Origin must be scheme://host[:port] without path or query: {origin!r}")
  return f"{parsed.scheme}://{parsed.netloc}"


def validate_galaxy_url(base_url: str, *, allow_private_urls: bool = True) -> str:
  """Validate and normalize a Galaxy base URL while blocking cloud metadata SSRF targets."""
  raw = base_url.strip().rstrip("/")
  parsed = urlsplit(raw)
  if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.query or parsed.fragment:
    raise ValueError(f"Galaxy URL must be a valid http(s) URL without query or fragment: {base_url!r}")
  hostname = (parsed.hostname or "").lower()
  if not hostname or hostname in _BLOCKED_METADATA_HOSTS:
    raise ValueError(f"Target host is not allowed: {hostname!r}")
  if not allow_private_urls:
    if parsed.scheme != "https":
      raise ValueError("Only HTTPS Galaxy URLs are permitted on this server.")
    if hostname in ("localhost", "127.0.0.1", "::1") or hostname.endswith(".local"):
      raise ValueError(f"Local/private Galaxy host is not permitted: {hostname!r}")
    try:
      addr = ip_address(hostname)
      if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
        raise ValueError(f"Private IP address is not permitted: {hostname!r}")
    except ValueError as exc:
      # Non-IP DNS hostname is fine; re-raise if it was our explicit private-IP rejection.
      if "not permitted" in str(exc):
        raise
  return raw


@dataclass(frozen=True)
class GalaxyConfig:
  """Upstream connection and authentication configuration for StarPilot Galaxy.

  `base_url` may be None when the server starts without preconfigured credentials;
  users can then authenticate dynamically via `galaxy_connect`, OAuth 2.1, or headers.
  """

  base_url: str | None = None
  auth_mode: str = "auto"
  origin: str | None = None
  host_header: str | None = None
  password: str | None = None
  session_token: str | None = None
  timeout_seconds: float = 8.0
  verify_tls: bool = True
  discovery_cache_ttl: float = 60.0
  enable_js_page_discovery: bool = True
  allow_private_urls: bool = True

  def __post_init__(self) -> None:
    if self.auth_mode not in VALID_GALAXY_MODES:
      raise ValueError(f"GALAXY_AUTH_MODE must be one of {sorted(VALID_GALAXY_MODES)}, got {self.auth_mode!r}")
    if self.base_url is not None and self.base_url.strip():
      normalized_base = validate_galaxy_url(self.base_url, allow_private_urls=self.allow_private_urls)
      object.__setattr__(self, "base_url", normalized_base)
    else:
      object.__setattr__(self, "base_url", None)
    if self.origin is not None and self.origin.strip():
      object.__setattr__(self, "origin", _normalize_origin(self.origin))
    else:
      object.__setattr__(self, "origin", None)
    if self.host_header is not None:
      cleaned_host = self.host_header.strip()
      object.__setattr__(self, "host_header", cleaned_host or None)
    if self.timeout_seconds <= 0:
      raise ValueError("GALAXY_TIMEOUT_SECONDS must be positive")
    if self.discovery_cache_ttl < 0:
      raise ValueError("GALAXY_DISCOVERY_CACHE_TTL must be >= 0")

  @property
  def configured(self) -> bool:
    return bool(self.base_url)

  @property
  def base_parts(self):
    if not self.base_url:
      raise ValueError("Galaxy URL is not configured yet.")
    return urlsplit(self.base_url)

  @property
  def base_path(self) -> str:
    return self.base_parts.path.rstrip("/") if self.base_url else ""

  @property
  def resolved_auth_mode(self) -> str:
    if self.auth_mode != "auto":
      return self.auth_mode
    if self.session_token:
      if not self.base_url or (self.base_parts.hostname or "").lower() == "galaxy.firestar.link":
        return "firestar_gateway"
    if self.base_url and (self.base_parts.hostname or "").lower() == "galaxy.firestar.link":
      return "firestar_gateway"
    if self.origin is not None or (self.base_url and self.base_parts.scheme == "https") or self.password:
      return "reverse_proxy"
    return "direct_local"

  @property
  def effective_origin(self) -> str:
    if self.origin is not None:
      return self.origin
    if not self.base_url:
      return "https://galaxy.firestar.link"
    parts = self.base_parts
    return f"{parts.scheme}://{parts.netloc}"

  @property
  def effective_host(self) -> str:
    if self.host_header:
      return self.host_header
    return urlsplit(self.effective_origin).netloc


@dataclass(frozen=True)
class ServerConfig:
  """Downstream MCP server & authentication configuration."""

  galaxy: GalaxyConfig
  host: str = "127.0.0.1"
  port: int = 8765
  public_url: str | None = None
  mcp_auth_mode: str = "galaxy_oauth"
  bearer_token: str | None = None
  allow_galaxy_cookie_passthrough: bool = True
  access_token_ttl_seconds: int = 24 * 3600
  refresh_token_ttl_seconds: int = 30 * 24 * 3600
  auth_code_ttl_seconds: int = 120
  allowed_origins: tuple[str, ...] = ()
  require_confirmation_for_high_impact: bool = True

  def __post_init__(self) -> None:
    if self.mcp_auth_mode not in VALID_MCP_AUTH_MODES:
      raise ValueError(f"MCP_AUTH_MODE must be one of {sorted(VALID_MCP_AUTH_MODES)}, got {self.mcp_auth_mode!r}")
    if self.public_url is not None and self.public_url.strip():
      object.__setattr__(self, "public_url", _normalize_origin(self.public_url))
    else:
      object.__setattr__(self, "public_url", None)
    if self.mcp_auth_mode == "bearer" and not self.bearer_token:
      raise ValueError("MCP_BEARER_TOKEN is required when MCP_AUTH_MODE=bearer")
    if self.port < 0 or self.port > 65535:
      raise ValueError(f"Invalid port: {self.port}")

  @property
  def issuer_url(self) -> str:
    if self.public_url:
      return self.public_url
    host = "127.0.0.1" if self.host in ("0.0.0.0", "::", "") else self.host
    return f"http://{host}:{self.port}"

  @classmethod
  def from_env(cls) -> ServerConfig:
    raw_base_url = os.environ.get("GALAXY_BASE_URL", "").strip()
    base_url = raw_base_url or None
    origin = os.environ.get("GALAXY_ORIGIN")
    host_header = os.environ.get("GALAXY_HOST")
    password = os.environ.get("GALAXY_PASSWORD")
    if password == "":
      password = None
    session_token = os.environ.get("GALAXY_SESSION_TOKEN")
    if session_token is not None:
      session_token = session_token.strip() or None
    bearer_token = os.environ.get("MCP_BEARER_TOKEN")
    if bearer_token is not None:
      bearer_token = bearer_token.strip() or None
    allowed_raw = os.environ.get("MCP_ALLOWED_ORIGINS", "")
    allowed_origins = tuple(item.strip().rstrip("/") for item in allowed_raw.split(",") if item.strip())

    galaxy = GalaxyConfig(
      base_url=base_url,
      auth_mode=os.environ.get("GALAXY_AUTH_MODE", "auto").strip().lower(),
      origin=origin,
      host_header=host_header,
      password=password,
      session_token=session_token,
      timeout_seconds=_env_float("GALAXY_TIMEOUT_SECONDS", 8.0),
      verify_tls=_env_bool("GALAXY_VERIFY_TLS", True),
      discovery_cache_ttl=_env_float("GALAXY_DISCOVERY_CACHE_TTL", 60.0),
      enable_js_page_discovery=_env_bool("GALAXY_ENABLE_JS_DISCOVERY", True),
      allow_private_urls=_env_bool("GALAXY_ALLOW_PRIVATE_URLS", True),
    )
    raw_port = os.environ.get("MCP_PORT") or os.environ.get("PORT")
    port = int(raw_port.strip()) if (raw_port and raw_port.strip()) else 8765
    raw_host = os.environ.get("MCP_HOST") or os.environ.get("HOST")
    if raw_host and raw_host.strip():
      host = raw_host.strip()
    elif os.environ.get("PORT"):
      host = "0.0.0.0"
    else:
      host = "127.0.0.1"

    return cls(
      galaxy=galaxy,
      host=host,
      port=port,
      public_url=os.environ.get("MCP_PUBLIC_URL"),
      mcp_auth_mode=os.environ.get("MCP_AUTH_MODE", "galaxy_oauth").strip().lower(),
      bearer_token=bearer_token,
      allow_galaxy_cookie_passthrough=_env_bool("MCP_ALLOW_GALAXY_COOKIE", True),
      access_token_ttl_seconds=_env_int("MCP_ACCESS_TOKEN_TTL", 24 * 3600),
      refresh_token_ttl_seconds=_env_int("MCP_REFRESH_TOKEN_TTL", 30 * 24 * 3600),
      auth_code_ttl_seconds=_env_int("MCP_AUTH_CODE_TTL", 120),
      allowed_origins=allowed_origins,
      require_confirmation_for_high_impact=_env_bool("MCP_CONFIRM_HIGH_IMPACT", True),
    )
