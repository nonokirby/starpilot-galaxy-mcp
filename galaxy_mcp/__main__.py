"""CLI entrypoint for StarPilot Galaxy MCP server."""

from __future__ import annotations

import argparse
from dataclasses import replace
import os
import stat
import sys

from galaxy_mcp.config import ServerConfig
from galaxy_mcp.galaxy_client import GalaxyClient
from galaxy_mcp.http_app import create_app
from galaxy_mcp.mcp_protocol import run_stdio


def _stdin_is_piped() -> bool:
  try:
    mode = os.fstat(sys.stdin.fileno()).st_mode
    return stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)
  except (OSError, ValueError, AttributeError):
    return False


def _default_transport() -> str:
  explicit = os.environ.get("MCP_TRANSPORT", "").strip().lower()
  if explicit in ("http", "stdio"):
    return explicit
  if os.environ.get("PORT") or os.environ.get("MCP_PORT"):
    return "http"
  if _stdin_is_piped():
    return "stdio"
  return "http"


def build_parser() -> argparse.ArgumentParser:
  parser = argparse.ArgumentParser(
    prog="galaxy-mcp",
    description="API-resilient MCP server with StarPilot Galaxy proxy authentication.",
  )
  parser.add_argument(
    "--transport",
    choices=("http", "stdio"),
    default=None,
    help="MCP transport: 'http' (Streamable HTTP + OAuth 2.1) or 'stdio' (auto-detected when stdin is piped).",
  )
  parser.add_argument("--host", default=None, help="Bind host for HTTP transport (default: 127.0.0.1 or 0.0.0.0 with PORT).")
  parser.add_argument("--port", type=int, default=None, help="Bind port for HTTP transport (default: PORT or 8765).")
  parser.add_argument("--public-url", default=None, help="Public HTTPS origin of this MCP server (e.g. https://mcp.example.com).")
  parser.add_argument("--galaxy-url", default=None, help="Galaxy base URL (e.g. https://galaxy.example.com or http://192.168.1.50:8082).")
  parser.add_argument("--galaxy-origin", default=None, help="Exact HTTPS origin configured in Galaxy Reverse proxy settings.")
  parser.add_argument("--galaxy-auth-mode", choices=("auto", "reverse_proxy", "firestar_gateway", "direct_local"), default=None)
  parser.add_argument("--mcp-auth-mode", choices=("galaxy_oauth", "galaxy_cookie", "bearer", "none"), default=None)
  return parser


def main(argv: list[str] | None = None) -> int:
  args = build_parser().parse_args(argv)
  transport = args.transport or _default_transport()
  config = ServerConfig.from_env()

  galaxy_updates = {}
  if args.galaxy_url:
    galaxy_updates["base_url"] = args.galaxy_url
  if args.galaxy_origin:
    galaxy_updates["origin"] = args.galaxy_origin
  if args.galaxy_auth_mode:
    galaxy_updates["auth_mode"] = args.galaxy_auth_mode
  if galaxy_updates:
    config = replace(config, galaxy=replace(config.galaxy, **galaxy_updates))

  server_updates = {}
  if args.host:
    server_updates["host"] = args.host
  if args.port is not None:
    server_updates["port"] = args.port
  if args.public_url:
    server_updates["public_url"] = args.public_url
  if args.mcp_auth_mode:
    server_updates["mcp_auth_mode"] = args.mcp_auth_mode
  if server_updates:
    config = replace(config, **server_updates)

  if transport == "stdio":
    client = GalaxyClient(config.galaxy)
    run_stdio(
      client,
      require_confirmation_for_high_impact=config.require_confirmation_for_high_impact,
    )
    return 0

  import uvicorn

  app = create_app(config)
  print(
    f"StarPilot Galaxy MCP listening on http://{config.host}:{config.port}/mcp "
    f"(galaxy={config.galaxy.base_url} [{config.galaxy.resolved_auth_mode}], mcp_auth={config.mcp_auth_mode})",
    file=sys.stderr,
    flush=True,
  )
  uvicorn.run(app, host=config.host, port=config.port, log_level="info")
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
