# StarPilot Galaxy MCP Server

An API-resilient **Model Context Protocol (MCP)** server with **StarPilot Galaxy proxy authentication**, designed so your phone's Gemini assistant (or any Streamable HTTP / stdio MCP client) can inspect and change StarPilot openpilot settings safely.

> [!IMPORTANT]
> **Built Entirely with Gemini 4 Neon — Use at Your Own Risk**
>
> This entire project—architecture, source code, tests, and documentation—was created with **Gemini 4 Neon**.
> **You are using this software completely at your own risk.** It is provided **"AS IS"** without warranty of any kind. Because StarPilot / openpilot controls vehicle driving assistance features, always review setting changes carefully, never rely on an AI assistant while driving, and confirm critical settings directly on your comma device or in the galaxy web app before getting on the road.

For step-by-step installation, Galaxy Reverse Proxy / Firestar Link configuration, Docker, HTTPS deployment, and phone setup, see **[Setup.MD](Setup.MD)**.

---

## Key Features

- **Full StarPilot Galaxy Proxy Authentication**:
  - **Upstream (MCP Server → Galaxy)**: Speaks StarPilot Galaxy's exact reverse-proxy authentication contract (`reverse_proxy.py` / `http_server.py` — single `Host` header, strict `Origin` header on mutations, `POST /api/auth/login` password auth, HttpOnly `galaxy_session` cookie management, automatic 401 session refresh, and 429 throttle handling), plus **Firestar Link gateway** (`galaxy.firestar.link/<slug>`) and **direct local LAN** modes.
  - **Downstream (Phone Gemini → MCP Server)**: Protects `/mcp` with standard **OAuth 2.1 + PKCE + Dynamic Client Registration** (RFC 9728, RFC 8414, RFC 7591) where the login page verifies your **Galaxy password** (or Firestar Phone app key) **live against Galaxy**. Also supports live-verified `galaxy_session` cookie passthrough and optional static Bearer tokens.
- **Built Not to Break When Galaxy's API Changes**:
  - **Zero hardcoded settings catalog**: Never hardcodes setting names, page layouts, choices, or numeric min/max/step bounds. Everything is discovered live from Galaxy.
  - **Multi-source dynamic page discovery**: Crawls `GET /api/settings/pages/hub`, follows `sections`, `pageLevels`, and every nested `row.page` link via bounded BFS, optionally inspects Galaxy's own `/js/settings.js` for new top-level pages, and silently ignores `404`s for removed or renamed pages.
  - **Page-move resilience**: `set_setting` locates settings across all discovered pages by ID or label even when `page` is omitted—if StarPilot moves a setting to a new page, it keeps working automatically.
  - **Tolerant schema parsing**: Handles renamed optional fields (`id`/`key`, `reason`/`description`, `defaultValue`/`default_value`), preserves unknown future fields under `extra`, and degrades gracefully if optional endpoints (`/api/settings/restart-needs`, `/api/settings/non-defaults`, `/api/settings/mode`) return `404`/`405`.
  - **Protocol & concurrency fallbacks**: Automatically retries once on `409 Conflict` (stale view) by refreshing the page and re-locating the row, falls back from direct `value` preview to `direction` step preview if rejected, and falls back from `confirm` with `page` to `confirm` without `page`.
- **Safety Guardrails for Driving Settings**:
  - Respects Galaxy's transactional `preview → confirm` flow and on-device parked/offroad/vehicle authority checks.
  - Any setting Galaxy marks `confirm: true` (such as calibration resets, driver monitoring resets, or profile resets) pauses and returns `status: "confirmation_required"` with Galaxy's exact `question` and short-lived `intent` token so the assistant must ask you before confirming.
  - Reports pending `restartNeeds` (car restart or comma reboot) after changes so the assistant can inform you when a setting takes effect.

---

## Architecture

```
Phone Gemini Assistant (Streamable HTTP / OAuth 2.1 + PKCE)
        │  HTTPS  (Authorization: Bearer <oauth-token>)
        ▼
┌──────────────────────────────────────────────────────────┐
│  starpilot-galaxy-mcp  (Starlette ASGI + MCP JSON-RPC)   │
│                                                          │
│  • oauth_proxy.py     — RFC 9728/8414/7591 OAuth 2.1     │
│                         (verifies credentials live vs    │
│                          Galaxy /api/auth/login)         │
│  • mcp_protocol.py    — MCP 2025-11-25 / 2025-06-18 /    │
│                         2025-03-26 / 2024-11-05 + stdio  │
│  • settings_adapter.py— Dynamic BFS page discovery,      │
│                         tolerant normalization, fuzzy    │
│                         search, 409 retry & fallbacks    │
│  • galaxy_client.py   — Exact Host/Origin/Cookie client  │
└──────────────────────────────────────────────────────────┘
        │  Reverse Proxy / Firestar Link / LAN
        ▼
StarPilot Galaxy on comma device (port 8082 / gateway)
```

### Package Layout

| File | Responsibility |
| --- | --- |
| `galaxy_mcp/config.py` | Typed environment & CLI configuration (`GalaxyConfig`, `ServerConfig`). |
| `galaxy_mcp/galaxy_client.py` | Thread-safe HTTP client enforcing Galaxy's exact `Host`, `Origin`, `Content-Type`, and `galaxy_session` cookie rules with automatic 401 refresh and 429 handling. |
| `galaxy_mcp/settings_adapter.py` | Dynamic settings page crawler, tolerant row normalizer, natural-language search, value coercion, preview/confirm transaction engine, and API-evolution fallbacks. |
| `galaxy_mcp/oauth_proxy.py` | OAuth 2.1 Authorization Code + PKCE, Dynamic Client Registration, Protected Resource Metadata, CSRF/rate-limiting, and `galaxy_session` cookie passthrough. |
| `galaxy_mcp/tools.py` | MCP tool schemas, read-only/destructive annotations, handlers, resources, and prompts. |
| `galaxy_mcp/mcp_protocol.py` | JSON-RPC 2.0 MCP protocol engine, session manager, and `stdio` transport. |
| `galaxy_mcp/http_app.py` | Starlette ASGI app exposing `/mcp`, `/oauth/*`, `/.well-known/*`, and `/healthz` with Origin & security headers. |
| `galaxy_mcp/__main__.py` | `galaxy-mcp` CLI entrypoint (`--transport http` or `--transport stdio`). |

---

## MCP Capabilities

### Tools

| Tool | Type | Description |
| --- | --- | --- |
| `galaxy_connect` | Mutating | Authenticate this session live against `https://galaxy.firestar.link` (or a reverse proxy) using a **browser `galaxy_session` token / Phone app key** OR a **Galaxy login URL + password**. Never hardcoded or written to disk. |
| `galaxy_disconnect` | Mutating | Clear in-memory Galaxy session credentials for the current MCP session. |
| `galaxy_status` | Read-only | Check Galaxy proxy auth status, comma device name, parked/offroad state, vehicle identification, settings mode, and pending restarts. |
| `list_settings_pages` | Read-only | Dynamically discover all settings pages and sections exposed by the device. |
| `get_settings_page` | Read-only | Inspect live rows on a page: current values, exact choices, numeric `minimum`/`maximum`/`step`/`unit`, availability, and lock reasons. |
| `search_settings` | Read-only | Keyword search across all dynamically discovered settings (labels, IDs, descriptions, values, units, and page titles). |
| `set_setting` | Mutating | Validate, preview, and apply a setting change. Supports `dry_run`, case-insensitive/boolean choice aliases, numeric unit stripping, and pauses with `confirmation_required` on high-impact `confirm: true` rows. |
| `preview_setting_change` | Read-only | Dry-run preview returning Galaxy's exact confirmation `question`, `proposed` value, and `intent` token (~60s TTL). |
| `confirm_setting_change` | Mutating | Commit a previously previewed `intent`. |
| `reset_setting_to_default` | Destructive | Preview or confirm resetting a single setting to its StarPilot default. |
| `get_non_default_settings` | Read-only | List all saved settings currently modified from StarPilot defaults. |
| `get_restart_needs` | Read-only | Check if saved changes require a car restart or comma reboot. |
| `set_settings_mode` | Mutating | Switch Galaxy's saved settings visibility mode between `simple` and `advanced`. |

### Resources & Prompts

- **Resources**:
  - `galaxy://status` — Live connection, device, vehicle, and restart status.
  - `galaxy://settings/pages` — Dynamically discovered settings page index.
  - `galaxy://settings/page/{page}` — Live settings rows for any discovered page.
- **Prompt**:
  - `change-starpilot-setting` — Guides the assistant to search dynamically, inspect live choices/availability, apply safely, respect confirmation prompts, and report restart requirements.

### HTTP Endpoints

- `POST /mcp`, `GET /mcp`, `DELETE /mcp` — Streamable HTTP MCP transport.
- `GET /.well-known/oauth-protected-resource` (and `/mcp` suffix) — RFC 9728 Protected Resource Metadata.
- `GET /.well-known/oauth-authorization-server` — RFC 8414 Authorization Server Metadata.
- `POST /oauth/register` — RFC 7591 Dynamic Client Registration.
- `GET /oauth/authorize`, `POST /oauth/authorize` — OAuth 2.1 + PKCE login form backed live by Galaxy.
- `POST /oauth/token`, `POST /oauth/revoke` — Token exchange, refresh rotation, and revocation.
- `GET /healthz` — Public liveness check (non-secret).

---

## Documentation & Setup

- **[Setup.MD](Setup.MD)** — Full setup instructions for Galaxy Reverse Proxy, Firestar Link, Docker, Caddy/Tailscale Funnel, and phone Gemini configuration.
- **[.env.example](.env.example)** — Annotated environment variable reference.

---

## License

Licensed under **Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International (CC BY-NC-SA 4.0)** with an explicit **Licensor Attribution Waiver** — see [LICENSE](LICENSE).

In plain terms:
- You may use, copy, modify, and redistribute this project for **any non-commercial purpose**, **with or without credit**.
- **Commercial use is not permitted.**
- Any modified or redistributed versions must be shared under **the same license**.
- Provided **AS IS**, with **no warranty**—use at your own risk.
