"""Root ASGI / FastMCP / CLI entrypoint for mcphosting.io and cloud Python runtimes.

Supports:
- `uvicorn server:app --host 0.0.0.0 --port $PORT` (ASGI app with full Galaxy OAuth 2.1 + Streamable HTTP /mcp)
- `python server.py` (automatically binds 0.0.0.0:$PORT when PORT is set)
- FastMCP-based hosts that inspect `server.mcp` when `fastmcp` or `mcp.server.fastmcp` is installed
"""

from __future__ import annotations

from typing import Any

from galaxy_mcp.__main__ import main
from galaxy_mcp.config import ServerConfig
from galaxy_mcp.galaxy_client import GalaxyClient
from galaxy_mcp.http_app import create_app
from galaxy_mcp.settings_adapter import GalaxySettingsAdapter
from galaxy_mcp.tools import SERVER_INSTRUCTIONS, call_tool


config = ServerConfig.from_env()
app = create_app(config)


def _build_fastmcp_bridge():
  """Optionally expose a FastMCP object when running inside a FastMCP-specific host runner."""
  fastmcp_cls = None
  for module_name in ("fastmcp", "mcp.server.fastmcp"):
    try:
      module = __import__(module_name, fromlist=["FastMCP"])
      fastmcp_cls = getattr(module, "FastMCP", None)
      if fastmcp_cls is not None:
        break
    except ImportError:
      continue
  if fastmcp_cls is None:
    return None

  try:
    server = fastmcp_cls("starpilot-galaxy-mcp", instructions=SERVER_INSTRUCTIONS)
  except TypeError:
    server = fastmcp_cls("starpilot-galaxy-mcp")

  shared_cfg = ServerConfig.from_env()
  shared_adapter = GalaxySettingsAdapter(GalaxyClient(shared_cfg.galaxy))

  def _run(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    res = call_tool(
      shared_adapter,
      tool_name,
      arguments,
      require_confirmation_for_high_impact=shared_cfg.require_confirmation_for_high_impact,
    )
    return res.get("structuredContent", res)

  @server.tool()
  def galaxy_connect(
    token: str | None = None,
    url: str | None = None,
    password: str | None = None,
    origin: str | None = None,
  ) -> dict[str, Any]:
    """Authenticate with galaxy.firestar.link (or reverse proxy) using a browser token/Phone app key or login URL + password."""
    return _run("galaxy_connect", {"token": token, "url": url, "password": password, "origin": origin})

  @server.tool()
  def galaxy_disconnect() -> dict[str, Any]:
    """Clear in-memory Galaxy session credentials."""
    return _run("galaxy_disconnect", {})

  @server.tool()
  def galaxy_status() -> dict[str, Any]:
    """Check Galaxy proxy auth status, comma device name, parked/offroad state, and pending restarts."""
    return _run("galaxy_status", {})

  @server.tool()
  def list_settings_pages(force_refresh: bool = False) -> dict[str, Any]:
    """Dynamically discover all settings pages currently exposed by StarPilot Galaxy."""
    return _run("list_settings_pages", {"force_refresh": force_refresh})

  @server.tool()
  def get_settings_page(page: str) -> dict[str, Any]:
    """Fetch live settings rows, current values, choices, and ranges on a specific Galaxy page."""
    return _run("get_settings_page", {"page": page})

  @server.tool()
  def search_settings(
    query: str,
    limit: int = 20,
    include_unavailable: bool = True,
    force_refresh: bool = False,
  ) -> dict[str, Any]:
    """Search across all dynamically discovered StarPilot Galaxy settings by keywords."""
    return _run(
      "search_settings",
      {
        "query": query,
        "limit": limit,
        "include_unavailable": include_unavailable,
        "force_refresh": force_refresh,
      },
    )

  @server.tool()
  def set_setting(
    setting: str | None = None,
    page: str | None = None,
    row: int | None = None,
    value: str | int | float | bool | None = None,
    direction: int | None = None,
    dry_run: bool = False,
    confirmed: bool = False,
  ) -> dict[str, Any]:
    """Validate, preview, and apply a StarPilot setting change (gates confirm:true actions)."""
    return _run(
      "set_setting",
      {
        "setting": setting,
        "page": page,
        "row": row,
        "value": value,
        "direction": direction,
        "dry_run": dry_run,
        "confirmed": confirmed,
      },
    )

  @server.tool()
  def preview_setting_change(
    setting: str | None = None,
    page: str | None = None,
    row: int | None = None,
    value: str | int | float | bool | None = None,
    direction: int | None = None,
  ) -> dict[str, Any]:
    """Dry-run preview returning Galaxy's confirmation question, proposed value, and intent token."""
    return _run(
      "preview_setting_change",
      {"setting": setting, "page": page, "row": row, "value": value, "direction": direction},
    )

  @server.tool()
  def confirm_setting_change(intent: str, page: str | None = None) -> dict[str, Any]:
    """Commit a previously previewed setting change using its intent token."""
    return _run("confirm_setting_change", {"intent": intent, "page": page})

  @server.tool()
  def reset_setting_to_default(
    setting: str | None = None,
    page: str | None = None,
    row: int | None = None,
    confirmed: bool = False,
    dry_run: bool = False,
  ) -> dict[str, Any]:
    """Preview or confirm resetting a single StarPilot setting to its default value."""
    return _run(
      "reset_setting_to_default",
      {"setting": setting, "page": page, "row": row, "confirmed": confirmed, "dry_run": dry_run},
    )

  @server.tool()
  def get_non_default_settings() -> dict[str, Any]:
    """List all saved StarPilot settings that currently differ from their defaults."""
    return _run("get_non_default_settings", {})

  @server.tool()
  def get_restart_needs() -> dict[str, Any]:
    """Check whether saved settings changes require a car restart or comma reboot."""
    return _run("get_restart_needs", {})

  @server.tool()
  def set_settings_mode(mode: str) -> dict[str, Any]:
    """Switch Galaxy settings visibility mode between 'simple' and 'advanced'."""
    return _run("set_settings_mode", {"mode": mode})

  return server


mcp = _build_fastmcp_bridge() or app


if __name__ == "__main__":
  raise SystemExit(main())
