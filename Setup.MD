# Setup Guide — StarPilot Galaxy MCP Server

This guide walks through configuring **StarPilot Galaxy** on your comma device, running the MCP server, exposing it securely over HTTPS, and connecting your phone's Gemini assistant.

> [!WARNING]
> **Built entirely with Gemini 4 Neon — Use at Your Own Risk.**
> This project interacts with settings on a StarPilot / openpilot driving device. Verify all changes on your device before driving, keep your Galaxy credentials private, and see [Readme.MD](Readme.MD) and [LICENSE](LICENSE) for full details.

---

## Prerequisites

- **Python 3.11+** (or Docker) on a machine that can reach your comma device (or reach `https://galaxy.firestar.link`).
- A comma device running **StarPilot** with **Galaxy** enabled and a **Galaxy password** configured on-device.
- An HTTPS reverse proxy or tunnel in front of this MCP server so your phone can connect over TLS (e.g., **Caddy**, **Nginx**, **Cloudflare Tunnel**, or **Tailscale Funnel**).

---

## 1. Choose Your Upstream Galaxy Connection Mode

### Option A (Recommended): Galaxy Reverse Proxy Mode

1. On your comma device (while parked/offroad), make sure you have set a **Galaxy password** via device controls.
2. Open **Galaxy → Toggles → Developer → Reverse proxy**.
3. Configure:
   - **Proxy IP address**: the literal LAN IP of the proxy/server as seen by the comma (for example `192.168.1.2`).
   - **Public HTTPS origin**: the exact HTTPS origin without path or trailing slash (for example `https://galaxy.example.com`).
4. Enable **Reverse proxy** and save with confirmation.

You can then connect the MCP server either:

- **Through your external HTTPS reverse proxy**:
  ```bash
  export GALAXY_BASE_URL="https://galaxy.example.com"
  export GALAXY_ORIGIN="https://galaxy.example.com"
  export GALAXY_AUTH_MODE="reverse_proxy"
  ```
- **Or directly to the comma from the machine whose LAN IP matches `Proxy IP address`**:
  ```bash
  export GALAXY_BASE_URL="http://192.168.1.50:8082"
  export GALAXY_ORIGIN="https://galaxy.example.com"
  export GALAXY_AUTH_MODE="reverse_proxy"
  ```
  In this mode, the MCP server sends `Host: galaxy.example.com` and `Origin: https://galaxy.example.com` directly to port `8082`, satisfying Galaxy's `ReverseProxy.allows(...)` check while still requiring password authentication.

### Option B: Firestar Link Gateway Mode (No Home Reverse Proxy Needed)

1. Pair your comma for remote access in **Galaxy → Galaxy Access & Connections → Remote access**.
2. Click **Show app key** to copy your **Phone app key** (`<16-char-slug>:<64-hex-session>`).
3. Configure:
   ```bash
   export GALAXY_BASE_URL="https://galaxy.firestar.link/YOUR_16_CHAR_SLUG"
   export GALAXY_ORIGIN="https://galaxy.firestar.link"
   export GALAXY_AUTH_MODE="firestar_gateway"
   export GALAXY_SESSION_TOKEN="YOUR_16_CHAR_SLUG:YOUR_64_HEX_SESSION_KEY"
   ```

### Option C: Direct Local LAN Mode (Local Testing Only)

When running on the same local network directly against the comma without reverse proxy rules:
```bash
export GALAXY_BASE_URL="http://192.168.1.50:8082"
export GALAXY_AUTH_MODE="direct_local"
```

---

## 2. Configure Downstream Authentication (Phone → MCP Server)

| `MCP_AUTH_MODE` | Behavior | Best For |
| --- | --- | --- |
| `galaxy_oauth` *(default)* | Standard MCP **OAuth 2.1 + PKCE + Dynamic Client Registration** (`/.well-known/oauth-protected-resource`). The OAuth login screen verifies your **Galaxy password** (or Firestar Phone app key) **live against Galaxy**. | Phone Gemini / remote MCP clients |
| `galaxy_cookie` | Validates incoming `Cookie: galaxy_session=...` or `X-Galaxy-Session` live against Galaxy's `/api/auth/session`. | Mounting `/mcp` behind the same reverse proxy as Galaxy |
| `bearer` | Requires a static `Authorization: Bearer <MCP_BEARER_TOKEN>` header. | Clients that do not support MCP OAuth 2.1 |
| `none` | Disables downstream auth (use **only** on loopback / isolated LAN). | Local testing |

### Zero-Stored-Password vs. Auto-Refreshing Sessions

- **Zero-stored-password mode**: Leave `GALAXY_PASSWORD` unset. When you sign in on your phone via OAuth, your password is verified live against Galaxy and never stored on disk; the resulting Galaxy session lasts 30 minutes (Galaxy's built-in session TTL).
- **Auto-refresh mode**: Set `GALAXY_PASSWORD` in the server's environment. OAuth sign-in still requires entering your real Galaxy password, and long-lived OAuth tokens automatically refresh Galaxy's 30-minute session whenever it expires. If you change your Galaxy password on the comma, refreshes immediately stop working.

See [`.env.example`](.env.example) for all available environment variables.

---

## 3. Install & Run

### Python (virtual environment)

```bash
git clone https://github.com/nonokirby/starpilot-galaxy-mcp.git
cd starpilot-galaxy-mcp
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

export GALAXY_BASE_URL="https://galaxy.example.com"
export GALAXY_ORIGIN="https://galaxy.example.com"
export GALAXY_AUTH_MODE="reverse_proxy"
export GALAXY_PASSWORD="your-galaxy-password"   # optional
export MCP_PUBLIC_URL="https://mcp.example.com"
export MCP_AUTH_MODE="galaxy_oauth"

galaxy-mcp --transport http --host 127.0.0.1 --port 8765
```

### Docker

```bash
docker build -t starpilot-galaxy-mcp .
docker run -d --name galaxy-mcp --restart unless-stopped \
  -p 127.0.0.1:8765:8765 \
  --env-file .env \
  starpilot-galaxy-mcp
```

### HTTPS Front-End Examples

**Caddy:**
```caddyfile
mcp.example.com {
    reverse_proxy 127.0.0.1:8765
}
```

**Tailscale Funnel:**
```bash
tailscale funnel 8765
```
Set `MCP_PUBLIC_URL` to your `https://<machine>.<tailnet>.ts.net` URL.

### Deploying on `app.mcphosting.io`

> [!NOTE]
> `mcphosting.io` runs in the cloud with **no static outbound IP**, so it cannot connect to your comma's local LAN IP. Use **Firestar Link** (`https://galaxy.firestar.link/<slug>`) or your own public HTTPS reverse proxy (`https://galaxy.example.com`). Encrypted **Runtime secrets** and **outbound HTTPS host allowlists** require a **Private project** (Pro/Team plan)—never commit secrets into a public repository.

1. In **https://app.mcphosting.io/**, go to **Projects → New private project** (or **+ New project**), choose **GitHub**, enter `https://github.com/nonokirby/starpilot-galaxy-mcp` (`main`), and deploy.
2. Allow the outbound HTTPS host (`galaxy.firestar.link` or your `galaxy.example.com` reverse-proxy domain).
3. Add the environment variables from Step 1 under **Runtime secrets**, plus `MCP_PUBLIC_URL=https://<your-project>.mcphosting.app`.
4. Under **Endpoint access**, choose either:
   - **`Application handles access`** + `MCP_AUTH_MODE=galaxy_oauth` (recommended: phone signs in using your Galaxy credentials via our OAuth 2.1 flow), **or**
   - **`Require OAuth`** + `MCP_AUTH_MODE=none` (lets `mcphosting.io` handle OAuth at the edge).

Verify the server is running:
```bash
curl https://mcp.example.com/healthz
```

---

## 4. Connect from Your Phone's Gemini Assistant / MCP Client

- **MCP Endpoint URL**: `https://mcp.example.com/mcp`
- **Transport**: Streamable HTTP
- **Authentication**: OAuth 2.1 (auto-discovered via `https://mcp.example.com/.well-known/oauth-protected-resource`)
  - When prompted to sign in, enter your **Galaxy password** (or your **Phone app key** if using Firestar Link mode).

If your client only supports a static header instead of OAuth, set `MCP_AUTH_MODE=bearer` and `MCP_BEARER_TOKEN=<random-secret>`, and configure `Authorization: Bearer <random-secret>` in the client.

---

## 5. Local `stdio` Mode (Optional)

For desktop MCP hosts or CLI debugging:
```bash
GALAXY_BASE_URL="http://192.168.1.50:8082" galaxy-mcp --transport stdio
```

---

## 6. Running the Test Suite

```bash
python3 -m unittest discover -s tests -v
```
