"""Faithful in-process HTTP mock of StarPilot Galaxy for testing proxy auth and API evolution."""

from __future__ import annotations

import base64
import copy
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import threading
from typing import Any
from urllib.parse import unquote, urlsplit


def _default_pages() -> dict[str, dict[str, Any]]:
  return {
    "hub": {
      "page": "hub",
      "title": "Toggles",
      "subtitle": "Driving and device settings",
      "parked": True,
      "level": "simple",
      "levels": ["simple", "advanced"],
      "settingsMode": "simple",
      "vehicleIdentified": True,
      "sections": [
        {"id": "lateral", "title": "Lateral (Steering)", "pages": [{"id": "aol", "title": "Always On Lateral"}]},
        {"id": "longitudinal", "title": "Longitudinal", "pages": [{"id": "slc", "title": "Speed Limit Controller"}]},
      ],
      "pageLevels": {"aol": ["simple"], "slc": ["simple", "advanced"], "developer": ["advanced"]},
      "rows": [
        {"id": "", "label": "Always On Lateral", "value": "On", "page": "aol", "available": True, "choices": [], "step": 0, "minimum": 0, "maximum": 0, "unit": "", "reason": "", "action": False, "confirm": False, "heading": False},
        {"id": "", "label": "Speed Limit Controller", "value": "Off", "page": "slc", "available": True, "choices": [], "step": 0, "minimum": 0, "maximum": 0, "unit": "", "reason": "", "action": False, "confirm": False, "heading": False},
        {"id": "", "label": "Developer", "value": "Advanced driving and display settings", "page": "developer", "available": True, "choices": [], "step": 0, "minimum": 0, "maximum": 0, "unit": "", "reason": "", "action": False, "confirm": False, "heading": False},
      ],
    },
    "aol": {
      "page": "aol",
      "title": "Always On Lateral",
      "subtitle": "Keep steering active when cruise is off.",
      "parked": True,
      "level": "simple",
      "levels": ["simple"],
      "settingsMode": "simple",
      "vehicleIdentified": True,
      "rows": [
        {
          "id": "AlwaysOnLateral",
          "level": "simple",
          "label": "Always On Lateral",
          "value": "Off",
          "choices": ["Off", "On"],
          "step": 0,
          "minimum": 0,
          "maximum": 0,
          "unit": "",
          "available": True,
          "reason": "Keep lateral control active when longitudinal cruise is disengaged.",
          "page": "",
          "action": True,
          "confirm": False,
          "defaultValue": "Off",
          "resetAvailable": True,
          "heading": False,
        },
        {
          "id": "LaneCenteringStrength",
          "level": "advanced",
          "label": "Lane Centering Strength",
          "value": "100",
          "choices": [],
          "step": 5,
          "minimum": 50,
          "maximum": 150,
          "unit": "%",
          "available": True,
          "reason": "Adjust steering centering strength.",
          "page": "",
          "action": True,
          "confirm": False,
          "defaultValue": "100",
          "resetAvailable": True,
          "displayScale": "lane-strength",
          "heading": False,
        },
      ],
    },
    "slc": {
      "page": "slc",
      "title": "Speed Limit Controller",
      "subtitle": "Adapt set speed to road speed limits.",
      "parked": True,
      "level": "simple",
      "levels": ["simple", "advanced"],
      "settingsMode": "simple",
      "vehicleIdentified": True,
      "rows": [
        {
          "id": "SpeedLimitController",
          "level": "simple",
          "label": "Speed Limit Controller",
          "value": "Off",
          "choices": ["Off", "On"],
          "step": 0,
          "minimum": 0,
          "maximum": 0,
          "unit": "",
          "available": True,
          "reason": "Automatically adjust cruise speed to posted limits.",
          "page": "",
          "action": True,
          "confirm": False,
          "defaultValue": "Off",
          "resetAvailable": True,
          "heading": False,
        },
        {
          "id": "SLCOffset",
          "level": "simple",
          "label": "Speed Limit Offset",
          "value": "0",
          "choices": [],
          "step": 1,
          "minimum": -10,
          "maximum": 20,
          "unit": "mph",
          "available": True,
          "reason": "Offset above or below the speed limit.",
          "page": "",
          "action": True,
          "confirm": False,
          "defaultValue": "0",
          "resetAvailable": True,
          "heading": False,
        },
        {
          "id": "slc_reset",
          "level": "advanced",
          "label": "Reset Speed Limit Offsets",
          "value": "0 mph",
          "choices": [],
          "step": 0,
          "minimum": 0,
          "maximum": 0,
          "unit": "",
          "available": True,
          "reason": "Reset all speed limit offsets back to zero.",
          "page": "",
          "action": True,
          "confirm": True,
          "defaultValue": None,
          "resetAvailable": False,
          "heading": False,
        },
      ],
    },
    "display": {
      "page": "display",
      "title": "Display",
      "subtitle": "Screen brightness and display timing.",
      "parked": True,
      "level": "simple",
      "levels": ["simple"],
      "settingsMode": "simple",
      "vehicleIdentified": True,
      "rows": [
        {
          "id": "ScreenBrightness",
          "level": "simple",
          "label": "Screen Brightness",
          "value": "Auto",
          "choices": ["Auto"],
          "step": 5,
          "minimum": 10,
          "maximum": 100,
          "unit": "%",
          "available": True,
          "reason": "Adjust screen brightness or use Auto.",
          "page": "",
          "action": True,
          "confirm": False,
          "defaultValue": "Auto",
          "resetAvailable": True,
          "heading": False,
        },
      ],
    },
    "developer": {
      "page": "developer",
      "title": "Developer",
      "subtitle": "Advanced driving and display settings.",
      "parked": True,
      "level": "advanced",
      "levels": ["advanced"],
      "settingsMode": "simple",
      "vehicleIdentified": True,
      "rows": [
        {
          "id": "calibration_reset",
          "level": "advanced",
          "label": "Reset Calibration",
          "value": "Calibrated",
          "choices": [],
          "step": 0,
          "minimum": 0,
          "maximum": 0,
          "unit": "",
          "available": True,
          "reason": "Reset camera and steering calibration.",
          "page": "",
          "action": True,
          "confirm": True,
          "defaultValue": None,
          "resetAvailable": False,
          "heading": False,
        },
        {
          "id": "AlphaLockedFeature",
          "level": "advanced",
          "label": "Alpha Locked Feature",
          "value": "Off",
          "choices": ["Off", "On"],
          "step": 0,
          "minimum": 0,
          "maximum": 0,
          "unit": "",
          "available": False,
          "alphaLong": True,
          "reason": "Requires Alpha Longitudinal.",
          "page": "",
          "action": False,
          "confirm": False,
          "defaultValue": "Off",
          "resetAvailable": False,
          "heading": False,
        },
      ],
    },
  }


class MockGalaxyServer:
  """Configurable Galaxy mock matching server.py's exact auth, origin, and settings contracts."""

  def __init__(
    self,
    *,
    password: str | None = "secretpass",
    reverse_proxy_origin: str | None = None,
    remote_transport: bool = False,
    remote_slug: str = "TestSlug12345678",
    remote_session: str = "a" * 64,
    gateway_login_password: str | None = None,
    simulate_bot_challenge: bool = False,
    pages: dict[str, dict[str, Any]] | None = None,
    settings_js: str | None = None,
    reject_confirm_page_field: bool = False,
    reject_value_preview: bool = False,
    disable_optional_endpoints: bool = False,
    conflict_once_on_preview: bool = False,
  ):
    self.password = password
    self.reverse_proxy_origin = reverse_proxy_origin
    self.remote_transport = remote_transport
    self.remote_slug = remote_slug
    self.remote_session = remote_session
    self.gateway_login_password = gateway_login_password
    self.simulate_bot_challenge = simulate_bot_challenge
    self.pages = copy.deepcopy(pages if pages is not None else _default_pages())
    self.settings_js = settings_js if settings_js is not None else (
      'export const SETTINGS_SECTIONS = [\n'
      '  { id: "visual", pages: ["display", "ui_layout"] },\n'
      ']\n'
    )
    self.reject_confirm_page_field = reject_confirm_page_field
    self.reject_value_preview = reject_value_preview
    self.disable_optional_endpoints = disable_optional_endpoints
    self.conflict_once_on_preview = conflict_once_on_preview

    self.settings_mode = "simple"
    self.device_name = "My Comma 3X"
    self.restart_items: list[dict[str, str]] = []
    self.sessions: set[str] = set()
    self.local_sessions: set[str] = set()
    self.views: dict[str, tuple[str, list[dict[str, Any]]]] = {}
    self.intents: dict[str, dict[str, Any]] = {}
    self.failed_logins = 0
    self.throttled = False
    self.request_log: list[dict[str, Any]] = []
    self._lock = threading.Lock()
    self._server: ThreadingHTTPServer | None = None
    self._thread: threading.Thread | None = None

  def start(self) -> int:
    mock_ref = self

    class Handler(BaseHTTPRequestHandler):
      def log_message(self, fmt, *args):
        pass

      def _send_json(self, status: int, data: Any, *, cookie: str | None = None):
        raw = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        if cookie is not None:
          self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(raw)

      def _session_cookie(self) -> str | None:
        jar = SimpleCookie()
        try:
          jar.load(self.headers.get("Cookie", ""))
        except Exception:
          return None
        return jar["galaxy_session"].value if "galaxy_session" in jar else None

      def _gateway_cookie_valid(self, token: str | None) -> bool:
        if not token:
          return False
        decoded = unquote(token)
        if decoded == f"{mock_ref.remote_slug}:{mock_ref.remote_session}":
          return True
        try:
          raw = base64.urlsafe_b64decode(decoded + "=" * (-len(decoded) % 4))
          data = json.loads(raw)
          return isinstance(data, dict) and data.get(mock_ref.remote_slug) == mock_ref.remote_session
        except Exception:
          return False

      def _check_origin_and_host(self, *, mutation: bool) -> bool:
        hosts = self.headers.get_all("Host", [])
        origins = self.headers.get_all("Origin", [])
        if len(hosts) != 1 or len(origins) > 1:
          self._send_json(403, {"error": "Ambiguous request origin"})
          return False
        host = hosts[0]
        origin = origins[0] if origins else None

        if mock_ref.remote_transport:
          valid_host = host in (f"{mock_ref.remote_slug}.devices.local", "galaxy.firestar.link")
          valid_origin = origin is None or origin == "https://galaxy.firestar.link"
          if not valid_host or not valid_origin or (mutation and origin != "https://galaxy.firestar.link"):
            self._send_json(403, {"error": "Remote Galaxy request denied"})
            return False
          prefix = f"/{mock_ref.remote_slug}"
          if self.path.startswith(prefix + "/") or self.path == prefix:
            self.path = self.path[len(prefix):] or "/"
          return True

        if mock_ref.reverse_proxy_origin is not None:
          expected_host = urlsplit(mock_ref.reverse_proxy_origin).netloc
          if host != expected_host or (mutation and origin != mock_ref.reverse_proxy_origin) or (
            origin is not None and origin != mock_ref.reverse_proxy_origin
          ):
            self._send_json(403, {"error": "Local access only"})
            return False
          return True

        expected_host = f"127.0.0.1:{self.server.server_port}"
        if host not in (expected_host, f"localhost:{self.server.server_port}"):
          self._send_json(403, {"error": "Local access only"})
          return False
        if (mutation and origin != f"http://{host}") or (origin is not None and origin != f"http://{host}"):
          self._send_json(403, {"error": "Local access only"})
          return False
        return True

      def _is_direct_local(self) -> bool:
        return not mock_ref.remote_transport and mock_ref.reverse_proxy_origin is None

      def _is_authed(self) -> bool:
        token = self._session_cookie()
        with mock_ref._lock:
          if mock_ref.remote_transport:
            return self._gateway_cookie_valid(token)
          if self._is_direct_local() and token in mock_ref.local_sessions:
            return True
          return token in mock_ref.sessions

      def do_GET(self):
        with mock_ref._lock:
          mock_ref.request_log.append({
            "method": "GET",
            "path": self.path,
            "host": self.headers.get("Host"),
            "origin": self.headers.get("Origin"),
            "cookie": self.headers.get("Cookie"),
          })
        if not self._check_origin_and_host(mutation=False):
          return
        path = urlsplit(self.path).path

        if path == "/" and mock_ref.remote_transport:
          if mock_ref.simulate_bot_challenge:
            body = b'<html><body><div class="cf-turnstile">Verify you are human</div></body></html>'
          else:
            body = (
              '<html><body><form method="POST" action="/_gateway/login">'
              f'<input type="hidden" name="slug" value="{mock_ref.remote_slug}">'
              '<input type="hidden" name="csrf" value="gw-csrf-1">'
              '<input type="password" name="password">'
              '<button type="submit">Sign in</button></form></body></html>'
            ).encode("utf-8")
          self.send_response(200)
          self.send_header("Content-Type", "text/html; charset=utf-8")
          self.send_header("Content-Length", str(len(body)))
          self.end_headers()
          self.wfile.write(body)
          return

        if path == "/api/auth/session":
          if self._is_direct_local():
            token = self._session_cookie()
            with mock_ref._lock:
              if token not in mock_ref.local_sessions:
                token = secrets.token_urlsafe(24)
                mock_ref.local_sessions.add(token)
            self._send_json(
              200,
              {"authenticated": True, "state": "configured", "localAccess": True},
              cookie=f"galaxy_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=1800",
            )
            return
          if mock_ref.remote_transport:
            self._send_json(
              200,
              {"authenticated": self._is_authed(), "localAccess": False, "gatewayAccess": True, "state": "configured"},
            )
            return
          state = "configured" if mock_ref.password else "setup_required"
          self._send_json(
            200,
            {"authenticated": bool(mock_ref.password) and self._is_authed(), "localAccess": False, "state": state},
          )
          return

        if path == "/js/settings.js":
          raw = mock_ref.settings_js.encode("utf-8")
          self.send_response(200)
          self.send_header("Content-Type", "application/javascript")
          self.send_header("Content-Length", str(len(raw)))
          self.end_headers()
          self.wfile.write(raw)
          return

        if not self._is_authed():
          if not mock_ref.remote_transport and not self._is_direct_local() and not mock_ref.password:
            self._send_json(503, {"error": "Remote Galaxy access is not configured", "code": "setup_required"})
            return
          self._send_json(401, {"error": "Sign in to Galaxy"})
          return

        if path == "/api/galaxy/device-name":
          self._send_json(200, {"name": mock_ref.device_name})
          return
        if path == "/api/companion/runtime":
          self._send_json(200, {"schemaVersion": 1, "monitor": "local", "instance": "mock-1"})
          return
        if path == "/api/settings/restart-needs":
          if mock_ref.disable_optional_endpoints:
            self._send_json(404, {"error": "Capability unavailable"})
            return
          self._send_json(200, {"items": list(mock_ref.restart_items), "carOn": False})
          return
        if path == "/api/settings/non-defaults":
          if mock_ref.disable_optional_endpoints:
            self._send_json(404, {"error": "Capability unavailable"})
            return
          rows = []
          with mock_ref._lock:
            for pid, p in mock_ref.pages.items():
              for r in p["rows"]:
                if r.get("defaultValue") is not None and str(r.get("value")) != str(r.get("defaultValue")):
                  rows.append({"id": len(rows), "page": pid, "label": r["label"], "current": r["value"], "default": r["defaultValue"], "modified": True})
          self._send_json(200, {"view": "rec-1", "rows": rows, "count": len(rows), "resettableCount": len(rows)})
          return
        if path == "/api/settings/mode":
          if mock_ref.disable_optional_endpoints:
            self._send_json(404, {"error": "Capability unavailable"})
            return
          self._send_json(200, {"mode": mock_ref.settings_mode})
          return
        if path.startswith("/api/settings/pages/"):
          page_id = unquote(path.removeprefix("/api/settings/pages/"))
          with mock_ref._lock:
            if page_id not in mock_ref.pages:
              self._send_json(404, {"error": "Settings page unavailable"})
              return
            page_copy = copy.deepcopy(mock_ref.pages[page_id])
            page_copy["settingsMode"] = mock_ref.settings_mode
            view_id = secrets.token_urlsafe(16)
            mock_ref.views[view_id] = (page_id, copy.deepcopy(page_copy["rows"]))
            page_copy["view"] = view_id
          self._send_json(200, page_copy)
          return

        self._send_json(404, {"error": "Capability unavailable"})

      def do_POST(self):
        with mock_ref._lock:
          mock_ref.request_log.append({
            "method": "POST",
            "path": self.path,
            "host": self.headers.get("Host"),
            "origin": self.headers.get("Origin"),
            "cookie": self.headers.get("Cookie"),
            "content-type": self.headers.get("Content-Type"),
          })
        if not self._check_origin_and_host(mutation=True):
          return
        path = urlsplit(self.path).path

        if mock_ref.remote_transport and path == "/_gateway/login":
          from urllib.parse import parse_qs
          length = int(self.headers.get("Content-Length", "0"))
          raw = self.rfile.read(length).decode("utf-8")
          ct = self.headers.get("Content-Type", "").lower()
          if "application/json" in ct:
            data = json.loads(raw)
            pw = data.get("password", "")
            slug = data.get("slug", "")
          else:
            parsed = parse_qs(raw)
            pw = (parsed.get("password") or [""])[0]
            slug = (parsed.get("slug") or [""])[0]
          expected_pw = mock_ref.gateway_login_password or mock_ref.password
          if slug == mock_ref.remote_slug and expected_pw and pw == expected_pw:
            b64_val = base64.urlsafe_b64encode(
              json.dumps({mock_ref.remote_slug: mock_ref.remote_session}).encode()
            ).decode().rstrip("=")
            self.send_response(302)
            self.send_header("Location", f"/{mock_ref.remote_slug}/")
            self.send_header("Set-Cookie", f"galaxy_session={b64_val}; HttpOnly; SameSite=Lax; Path=/; Max-Age=1800")
            self.send_header("Content-Length", "0")
            self.end_headers()
          else:
            self._send_json(401, {"error": "Invalid gateway password"})
          return

        if self.headers.get("Content-Type", "").lower() != "application/json":
          self._send_json(415, {"error": "JSON required"})
          return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))

        if path == "/api/auth/login":
          if mock_ref.remote_transport:
            self._send_json(409, {"error": "Sign in through Galaxy", "code": "gateway_auth_required"})
            return
          if not mock_ref.password:
            self._send_json(503, {"error": "Local Galaxy access is unavailable"})
            return
          with mock_ref._lock:
            if mock_ref.throttled or mock_ref.failed_logins >= 5:
              mock_ref.throttled = True
              self._send_json(429, {"error": "Try again shortly"})
              return
            if body.get("password") != mock_ref.password:
              mock_ref.failed_logins += 1
              self._send_json(401, {"error": "Sign in failed"})
              return
            mock_ref.failed_logins = 0
            token = secrets.token_urlsafe(24)
            mock_ref.sessions.add(token)
          self._send_json(
            200,
            {"authenticated": True},
            cookie=f"galaxy_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=1800",
          )
          return

        if not self._is_authed():
          self._send_json(401, {"error": "Sign in to Galaxy"})
          return

        if path == "/api/settings/mode":
          mode = body.get("mode")
          if mode not in ("simple", "advanced"):
            self._send_json(400, {"error": "Invalid request"})
            return
          mock_ref.settings_mode = mode
          self._send_json(200, {"mode": mode})
          return

        if path == "/api/settings/reset-default":
          view_id = body.get("view")
          row_idx = body.get("row")
          with mock_ref._lock:
            view = mock_ref.views.get(view_id)
            if view is None or not isinstance(row_idx, int) or not (0 <= row_idx < len(view[1])):
              self._send_json(409, {"error": "Saved settings changed; refresh the page"})
              return
            page_id, rows = view
            row = rows[row_idx]
            if not row.get("resetAvailable"):
              self._send_json(409, {"error": "Default is unavailable"})
              return
            intent_id = secrets.token_urlsafe(16)
            proposed = str(row["defaultValue"])
            row_key = row.get("id") or row.get("key") or ""
            mock_ref.intents[intent_id] = {"page": page_id, "row_idx": row_idx, "proposed": proposed, "label": row["label"], "key": row_key}
          self._send_json(200, {"intent": intent_id, "proposed": proposed, "question": f"Reset {row['label']} to its default ({proposed})?"})
          return

        if path == "/api/settings/preview":
          if mock_ref.conflict_once_on_preview:
            mock_ref.conflict_once_on_preview = False
            self._send_json(409, {"error": "Saved settings changed; refresh the page"})
            return
          view_id = body.get("view")
          row_idx = body.get("row")
          with mock_ref._lock:
            view = mock_ref.views.get(view_id)
            if view is None or not isinstance(row_idx, int) or not (0 <= row_idx < len(view[1])):
              self._send_json(409, {"error": "Saved settings changed; refresh the page"})
              return
            page_id, view_rows = view
            if mock_ref.pages[page_id]["rows"] != view_rows:
              self._send_json(409, {"error": "Saved settings changed; refresh the page"})
              return
            row = view_rows[row_idx]
            if not row.get("available"):
              self._send_json(409, {"error": "Settings are unavailable"})
              return
            if "value" in body:
              if mock_ref.reject_value_preview:
                self._send_json(400, {"error": "Direct value preview disabled in this mock"})
                return
              proposed = str(body["value"])
            elif "direction" in body:
              direction = body["direction"]
              if row.get("confirm"):
                proposed = "confirm"
              elif row.get("choices"):
                choices = row["choices"]
                cur = choices.index(row["value"]) if row["value"] in choices else 0
                nxt = cur + direction
                if not (0 <= nxt < len(choices)):
                  self._send_json(409, {"error": "Unavailable choice"})
                  return
                proposed = choices[nxt]
              else:
                proposed = str(float(row["value"]) + direction * float(row["step"]))
            else:
              self._send_json(400, {"error": "Invalid request"})
              return
            intent_id = secrets.token_urlsafe(16)
            row_key = row.get("id") or row.get("key") or ""
            mock_ref.intents[intent_id] = {"page": page_id, "row_idx": row_idx, "proposed": proposed, "label": row["label"], "key": row_key}
          question = (
            f"Reset {row['label']}? This cannot be undone." if row.get("confirm")
            else f"Set {row['label'].lower()} to {proposed}?"
          )
          self._send_json(200, {"intent": intent_id, "proposed": proposed, "question": question})
          return

        if path == "/api/settings/confirm":
          if mock_ref.reject_confirm_page_field and "page" in body:
            self._send_json(400, {"error": "Invalid request"})
            return
          if body.get("confirmed") is not True or not isinstance(body.get("intent"), str):
            self._send_json(400, {"error": "Invalid request"})
            return
          with mock_ref._lock:
            intent = mock_ref.intents.pop(body["intent"], None)
            if intent is None:
              self._send_json(409, {"error": "Confirmation expired"})
              return
            page_id = intent["page"]
            row = mock_ref.pages[page_id]["rows"][intent["row_idx"]]
            if not row.get("confirm"):
              row["value"] = intent["proposed"]
            else:
              row["value"] = "Reset done"
            if (row.get("id") or row.get("key")) == "AlwaysOnLateral" and row["value"] == "On":
              mock_ref.restart_items = [{"key": "AlwaysOnLateral", "label": "Always On Lateral", "kind": "car"}]
            res: dict[str, Any] = {"saved": True}
            if "page" in body and body["page"] in mock_ref.pages:
              p_copy = copy.deepcopy(mock_ref.pages[body["page"]])
              new_view = secrets.token_urlsafe(16)
              mock_ref.views[new_view] = (body["page"], copy.deepcopy(p_copy["rows"]))
              p_copy["view"] = new_view
              res["page"] = p_copy
          self._send_json(200, res)
          return

        self._send_json(405, {"error": "Method unavailable"})

    self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    self._thread.start()
    return self._server.server_port

  def stop(self) -> None:
    if self._server is not None:
      self._server.shutdown()
      if self._thread is not None:
        self._thread.join(timeout=2)
      self._server.server_close()
      self._server = None
      self._thread = None
