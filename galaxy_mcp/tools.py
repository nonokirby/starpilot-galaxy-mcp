"""MCP tool definitions, resources, prompts, and handlers for StarPilot Galaxy."""

from __future__ import annotations

import json
from typing import Any

from galaxy_mcp.galaxy_client import GalaxyError
from galaxy_mcp.settings_adapter import GalaxySettingsAdapter


SERVER_INSTRUCTIONS = (
  "You are connected to a StarPilot Galaxy MCP server for controlling a StarPilot openpilot comma device. "
  "Credentials are NEVER hardcoded. If Galaxy is not connected yet, call `galaxy_connect` using what the user provides: "
  "either (1) a `galaxy.firestar.link` browser `galaxy_session` token, Phone app key (`<slug>:<session>`), or "
  "`starpilot-remote://add?key=...` link, OR (2) their Galaxy login URL (`https://galaxy.firestar.link/<slug>` or "
  "reverse-proxy URL) plus password. Never repeat or display the user's password or raw token back in your responses. "
  "NEVER guess setting IDs, page names, or allowed choices — StarPilot settings change across versions and vehicles. "
  "Always use `search_settings` or `list_settings_pages` + `get_settings_page` first to discover the live setting metadata, "
  "current value, availability, and exact valid choices/range. "
  "Use `set_setting` to apply changes. If a tool returns `status: 'confirmation_required'`, read Galaxy's exact `question` "
  "to the user and wait for explicit confirmation before calling `confirm_setting_change` with the returned `intent`. "
  "After a setting is saved, mention any `restartNeeds` (car restart or comma reboot) returned by Galaxy."
)


TOOLS: list[dict[str, Any]] = [
  {
    "name": "galaxy_connect",
    "title": "Connect & Authenticate with StarPilot Galaxy",
    "description": (
      "Authenticate this session with StarPilot Galaxy at `https://galaxy.firestar.link` (or a custom reverse proxy) "
      "without hardcoding credentials. Pass EITHER: "
      "(1) `token`: a browser `galaxy_session` cookie value, Galaxy Phone app key (`<16-char-slug>:<64-hex>`), "
      "or `starpilot-remote://add?key=...` link (the `galaxy.firestar.link/<slug>` URL is auto-detected from the token), OR "
      "(2) `url` (`https://galaxy.firestar.link/<slug>` or reverse-proxy URL) + `password`. "
      "Credentials are verified live against Galaxy and kept only in memory for the current session (never written to disk)."
    ),
    "inputSchema": {
      "type": "object",
      "properties": {
        "token": {
          "type": "string",
          "description": (
            "Browser `galaxy_session` cookie value (base64url JSON or `slug:session`), Phone app key, "
            "or `starpilot-remote://add?key=...` deep link."
          ),
        },
        "url": {
          "type": "string",
          "description": (
            "Galaxy login URL, e.g. `https://galaxy.firestar.link/<16-char-slug>` or `https://galaxy.example.com`. "
            "Optional when `token` already contains a single Firestar device slug; required with `password`."
          ),
        },
        "password": {
          "type": "string",
          "description": "Galaxy password used to sign in at `url` (never stored on disk or echoed back).",
        },
        "origin": {
          "type": "string",
          "description": "Optional explicit HTTPS reverse-proxy origin when connecting directly to a local comma IP.",
        },
      },
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": False,
      "destructiveHint": False,
      "idempotentHint": True,
      "openWorldHint": True,
    },
  },
  {
    "name": "galaxy_disconnect",
    "title": "Disconnect & Clear Galaxy Session",
    "description": "Clear the in-memory Galaxy session token and credentials for the current MCP session.",
    "inputSchema": {
      "type": "object",
      "properties": {},
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": False,
      "destructiveHint": False,
      "idempotentHint": True,
      "openWorldHint": False,
    },
  },
  {
    "name": "galaxy_status",
    "title": "Get Galaxy & Device Status",
    "description": (
      "Check Galaxy proxy authentication status, comma device name, parked/offroad state, "
      "vehicle identification, settings visibility mode, and pending restart reminders."
    ),
    "inputSchema": {
      "type": "object",
      "properties": {},
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": True,
      "destructiveHint": False,
      "idempotentHint": True,
      "openWorldHint": False,
    },
  },
  {
    "name": "list_settings_pages",
    "title": "List Galaxy Settings Pages",
    "description": (
      "Dynamically discover all settings pages currently exposed by this comma's StarPilot Galaxy version "
      "(no hardcoded catalog). Returns page IDs, titles, subtitles, and editable control counts."
    ),
    "inputSchema": {
      "type": "object",
      "properties": {
        "force_refresh": {
          "type": "boolean",
          "description": "Bypass the short discovery cache and re-crawl Galaxy live.",
          "default": False,
        },
      },
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": True,
      "destructiveHint": False,
      "idempotentHint": True,
      "openWorldHint": False,
    },
  },
  {
    "name": "get_settings_page",
    "title": "Get Settings Page",
    "description": (
      "Fetch live settings rows on a specific Galaxy page (for example 'slc', 'aol', 'lane', 'torque', "
      "'profiles', 'conditional', 'display', 'sounds', 'power', 'localization', 'developer'). "
      "Returns each setting's current value, exact valid choices, numeric min/max/step/unit, and availability."
    ),
    "inputSchema": {
      "type": "object",
      "properties": {
        "page": {
          "type": "string",
          "description": "Galaxy settings page ID from `list_settings_pages` or `search_settings`.",
        },
      },
      "required": ["page"],
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": True,
      "destructiveHint": False,
      "idempotentHint": True,
      "openWorldHint": False,
    },
  },
  {
    "name": "search_settings",
    "title": "Search StarPilot Settings",
    "description": (
      "Search across all dynamically discovered Galaxy settings by keywords (matching labels, IDs, descriptions, "
      "current values, units, and page titles). Use this first when the user asks to view or change a setting."
    ),
    "inputSchema": {
      "type": "object",
      "properties": {
        "query": {
          "type": "string",
          "description": "Keywords describing the setting (e.g., 'speed limit', 'always on lateral', 'brightness', 'metric').",
        },
        "limit": {
          "type": "integer",
          "description": "Maximum number of results to return (1-100).",
          "minimum": 1,
          "maximum": 100,
          "default": 20,
        },
        "include_unavailable": {
          "type": "boolean",
          "description": "Include settings that are currently locked or unavailable for this vehicle/state.",
          "default": True,
        },
        "force_refresh": {
          "type": "boolean",
          "description": "Force a fresh live crawl before searching.",
          "default": False,
        },
      },
      "required": ["query"],
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": True,
      "destructiveHint": False,
      "idempotentHint": True,
      "openWorldHint": False,
    },
  },
  {
    "name": "set_setting",
    "title": "Change a StarPilot Setting",
    "description": (
      "Change a StarPilot setting through Galaxy's transactional preview/confirm API. "
      "You can identify the setting by `setting` (ID or label) with optional `page` (or `page` + `row`). "
      "Values are validated against Galaxy's live choices/min/max/step. "
      "Normal preference changes apply immediately unless `dry_run` is true. "
      "High-impact or reset actions (`confirm: true` in Galaxy) pause and return `status: 'confirmation_required'` "
      "with Galaxy's exact `question` and `intent` unless `confirmed` is explicitly true."
    ),
    "inputSchema": {
      "type": "object",
      "properties": {
        "setting": {
          "type": "string",
          "description": "Setting ID or label (e.g., 'SpeedLimitController' or 'Always On Lateral').",
        },
        "page": {
          "type": "string",
          "description": "Optional Galaxy settings page ID to disambiguate or speed up lookup.",
        },
        "row": {
          "type": "integer",
          "description": "Optional 0-based row index on `page`.",
          "minimum": 0,
        },
        "value": {
          "description": "Desired target value (choice label like 'On'/'Off', boolean, or numeric value within min..max).",
          "oneOf": [
            {"type": "string"},
            {"type": "number"},
            {"type": "boolean"},
          ],
        },
        "direction": {
          "type": "integer",
          "enum": [-1, 0, 1],
          "description": "Optional step direction (-1 previous/decrease, +1 next/increase, 0 trigger confirm action) instead of `value`.",
        },
        "dry_run": {
          "type": "boolean",
          "description": "If true, only previews the change and returns an `intent` without saving.",
          "default": False,
        },
        "confirmed": {
          "type": "boolean",
          "description": "Set to true only after the user has explicitly confirmed a high-impact/reset action.",
          "default": False,
        },
      },
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": False,
      "destructiveHint": False,
      "idempotentHint": True,
      "openWorldHint": False,
    },
  },
  {
    "name": "preview_setting_change",
    "title": "Preview a Setting Change",
    "description": (
      "Preview a StarPilot setting change without saving. Returns Galaxy's exact confirmation `question`, "
      "`proposed` value, and a short-lived `intent` token (~60s) that can be passed to `confirm_setting_change`."
    ),
    "inputSchema": {
      "type": "object",
      "properties": {
        "setting": {"type": "string", "description": "Setting ID or label."},
        "page": {"type": "string", "description": "Optional Galaxy settings page ID."},
        "row": {"type": "integer", "minimum": 0, "description": "Optional 0-based row index on `page`."},
        "value": {
          "oneOf": [
            {"type": "string"},
            {"type": "number"},
            {"type": "boolean"},
          ],
          "description": "Target value to preview.",
        },
        "direction": {
          "type": "integer",
          "enum": [-1, 0, 1],
          "description": "Optional step direction (-1, 0, or 1).",
        },
      },
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": True,
      "destructiveHint": False,
      "idempotentHint": True,
      "openWorldHint": False,
    },
  },
  {
    "name": "confirm_setting_change",
    "title": "Confirm Previewed Setting Change",
    "description": (
      "Commit a previously previewed setting change or reset using the `intent` token returned by "
      "`preview_setting_change`, `set_setting`, or `reset_setting_to_default`."
    ),
    "inputSchema": {
      "type": "object",
      "properties": {
        "intent": {
          "type": "string",
          "description": "Short-lived intent token returned by preview.",
        },
        "page": {
          "type": "string",
          "description": "Optional page ID to receive the refreshed page snapshot.",
        },
      },
      "required": ["intent"],
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": False,
      "destructiveHint": False,
      "idempotentHint": False,
      "openWorldHint": False,
    },
  },
  {
    "name": "reset_setting_to_default",
    "title": "Reset Setting to StarPilot Default",
    "description": (
      "Reset a single setting back to its StarPilot default value. Requires explicit user confirmation "
      "(`confirmed: true`) or returns a preview `intent` and `question` to confirm."
    ),
    "inputSchema": {
      "type": "object",
      "properties": {
        "setting": {"type": "string", "description": "Setting ID or label."},
        "page": {"type": "string", "description": "Optional Galaxy settings page ID."},
        "row": {"type": "integer", "minimum": 0, "description": "Optional 0-based row index on `page`."},
        "confirmed": {"type": "boolean", "default": False, "description": "Set true once user confirmed the reset."},
        "dry_run": {"type": "boolean", "default": False, "description": "Preview the default reset without saving."},
      },
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": False,
      "destructiveHint": True,
      "idempotentHint": True,
      "openWorldHint": False,
    },
  },
  {
    "name": "get_non_default_settings",
    "title": "List Non-Default Settings",
    "description": "List all saved StarPilot settings that currently differ from their StarPilot defaults.",
    "inputSchema": {
      "type": "object",
      "properties": {},
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": True,
      "destructiveHint": False,
      "idempotentHint": True,
      "openWorldHint": False,
    },
  },
  {
    "name": "get_restart_needs",
    "title": "Get Pending Restart Needs",
    "description": "Check whether saved settings changes are waiting for a car restart or a comma reboot to take effect.",
    "inputSchema": {
      "type": "object",
      "properties": {},
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": True,
      "destructiveHint": False,
      "idempotentHint": True,
      "openWorldHint": False,
    },
  },
  {
    "name": "set_settings_mode",
    "title": "Set Simple or Advanced Settings Mode",
    "description": "Switch Galaxy's saved settings visibility mode between 'simple' and 'advanced'.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "mode": {
          "type": "string",
          "enum": ["simple", "advanced"],
          "description": "Target settings mode.",
        },
      },
      "required": ["mode"],
      "additionalProperties": False,
    },
    "annotations": {
      "readOnlyHint": False,
      "destructiveHint": False,
      "idempotentHint": True,
      "openWorldHint": False,
    },
  },
]


RESOURCES: list[dict[str, Any]] = [
  {
    "uri": "galaxy://status",
    "name": "galaxy-status",
    "title": "StarPilot Galaxy Status",
    "description": "Live connection, vehicle, parked state, and restart reminders.",
    "mimeType": "application/json",
  },
  {
    "uri": "galaxy://settings/pages",
    "name": "galaxy-settings-pages",
    "title": "StarPilot Galaxy Settings Pages",
    "description": "Dynamically discovered settings pages and sections.",
    "mimeType": "application/json",
  },
]


RESOURCE_TEMPLATES: list[dict[str, Any]] = [
  {
    "uriTemplate": "galaxy://settings/page/{page}",
    "name": "galaxy-settings-page",
    "title": "StarPilot Galaxy Settings Page",
    "description": "Live settings rows, choices, and values for a specific Galaxy settings page.",
    "mimeType": "application/json",
  },
]


PROMPTS: list[dict[str, Any]] = [
  {
    "name": "change-starpilot-setting",
    "title": "Change a StarPilot Setting Safely",
    "description": "Guide the assistant to look up a StarPilot setting dynamically, verify choices/availability, and apply it.",
    "arguments": [
      {
        "name": "request",
        "description": "What setting change the driver asked for (e.g., 'turn on Always On Lateral' or 'set follow distance to 1.5s').",
        "required": True,
      },
    ],
  },
]


def _tool_ok(payload: dict[str, Any]) -> dict[str, Any]:
  return {
    "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
    "structuredContent": payload,
    "isError": False,
  }


def _tool_err(message: str, *, code: str | None = None, status: int | None = None, details: Any = None) -> dict[str, Any]:
  payload: dict[str, Any] = {"error": message}
  if code:
    payload["code"] = code
  if status is not None:
    payload["status"] = status
  if details is not None:
    payload["details"] = details
  return {
    "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
    "structuredContent": payload,
    "isError": True,
  }


def call_tool(
  adapter: GalaxySettingsAdapter,
  name: str,
  arguments: dict[str, Any] | None,
  *,
  require_confirmation_for_high_impact: bool = True,
) -> dict[str, Any]:
  args = arguments if isinstance(arguments, dict) else {}
  try:
    if name == "galaxy_connect":
      return _tool_ok(
        adapter.connect(
          url=args.get("url"),
          token=args.get("token"),
          password=args.get("password"),
          origin=args.get("origin"),
        )
      )

    if name == "galaxy_disconnect":
      return _tool_ok(adapter.disconnect())

    if name == "galaxy_status":
      return _tool_ok(adapter.get_galaxy_status())

    if name == "list_settings_pages":
      return _tool_ok(adapter.list_pages(force_refresh=bool(args.get("force_refresh", False))))

    if name == "get_settings_page":
      page = args.get("page")
      if not isinstance(page, str) or not page.strip():
        return _tool_err("`page` must be a non-empty string.")
      return _tool_ok(adapter.get_page(page))

    if name == "search_settings":
      query = args.get("query")
      if not isinstance(query, str) or not query.strip():
        return _tool_err("`query` must be a non-empty string.")
      limit = int(args.get("limit", 20))
      return _tool_ok(
        adapter.search_settings(
          query,
          limit=limit,
          include_unavailable=bool(args.get("include_unavailable", True)),
          force_refresh=bool(args.get("force_refresh", False)),
        )
      )

    if name == "set_setting":
      return _tool_ok(
        adapter.set_setting(
          page=args.get("page"),
          setting=args.get("setting"),
          row_index=args.get("row"),
          value=args.get("value"),
          direction=args.get("direction"),
          confirmed=bool(args.get("confirmed", False)),
          dry_run=bool(args.get("dry_run", False)),
          require_confirmation_for_high_impact=require_confirmation_for_high_impact,
        )
      )

    if name == "preview_setting_change":
      return _tool_ok(
        adapter.preview_change(
          page=args.get("page"),
          setting=args.get("setting"),
          row_index=args.get("row"),
          value=args.get("value"),
          direction=args.get("direction"),
        )
      )

    if name == "confirm_setting_change":
      intent = args.get("intent")
      if not isinstance(intent, str) or not intent.strip():
        return _tool_err("`intent` must be a non-empty string.")
      return _tool_ok(adapter.confirm_change(intent.strip(), page=args.get("page")))

    if name == "reset_setting_to_default":
      return _tool_ok(
        adapter.reset_setting_to_default(
          page=args.get("page"),
          setting=args.get("setting"),
          row_index=args.get("row"),
          confirmed=bool(args.get("confirmed", False)),
          dry_run=bool(args.get("dry_run", False)),
        )
      )

    if name == "get_non_default_settings":
      return _tool_ok(adapter.get_non_default_settings())

    if name == "get_restart_needs":
      return _tool_ok(adapter.get_restart_needs())

    if name == "set_settings_mode":
      mode = args.get("mode")
      if not isinstance(mode, str):
        return _tool_err("`mode` must be 'simple' or 'advanced'.")
      return _tool_ok(adapter.set_settings_mode(mode))

    return _tool_err(f"Unknown tool: {name}", code="unknown_tool")
  except GalaxyError as exc:
    return _tool_err(str(exc), code=exc.code, status=exc.status, details=exc.payload)
  except (ValueError, TypeError) as exc:
    return _tool_err(str(exc), code="invalid_arguments")


def read_resource(adapter: GalaxySettingsAdapter, uri: str) -> dict[str, Any]:
  if uri == "galaxy://status":
    data = adapter.get_galaxy_status()
  elif uri == "galaxy://settings/pages":
    data = adapter.list_pages()
  elif uri.startswith("galaxy://settings/page/"):
    page = uri.removeprefix("galaxy://settings/page/").strip("/")
    data = adapter.get_page(page)
  else:
    raise KeyError(f"Unknown resource URI: {uri}")
  return {
    "contents": [
      {
        "uri": uri,
        "mimeType": "application/json",
        "text": json.dumps(data, indent=2, ensure_ascii=False),
      }
    ]
  }


def get_prompt(name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
  if name != "change-starpilot-setting":
    raise KeyError(f"Unknown prompt: {name}")
  req = str((arguments or {}).get("request") or "").strip()
  return {
    "description": "Safely discover and update a StarPilot setting via Galaxy.",
    "messages": [
      {
        "role": "user",
        "content": {
          "type": "text",
          "text": (
            f"The driver wants to change a StarPilot setting: {req}\n\n"
            "1. Call `search_settings` to find the exact live setting, page, current value, and allowed choices/range.\n"
            "2. If the setting is unavailable or ambiguous, explain why and ask for clarification.\n"
            "3. Call `set_setting` with the exact matching page/setting and value.\n"
            "4. If Galaxy returns `confirmation_required`, ask the driver to confirm Galaxy's exact `question` before calling `confirm_setting_change`.\n"
            "5. Report the saved value and any `restartNeeds` clearly and concisely."
          ),
        },
      }
    ],
  }
