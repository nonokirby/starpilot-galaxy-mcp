"""MCP JSON-RPC 2.0 protocol handler and stdio transport."""

from __future__ import annotations

from dataclasses import dataclass
import json
import secrets
import sys
import threading
import time
from typing import Any

from galaxy_mcp import __version__
from galaxy_mcp.galaxy_client import GalaxyClient
from galaxy_mcp.settings_adapter import GalaxySettingsAdapter
from galaxy_mcp.tools import (
  PROMPTS,
  RESOURCE_TEMPLATES,
  RESOURCES,
  SERVER_INSTRUCTIONS,
  TOOLS,
  call_tool,
  get_prompt,
  read_resource,
)


SUPPORTED_PROTOCOL_VERSIONS = (
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
)


@dataclass
class McpSession:
  session_id: str
  protocol_version: str
  subject: str
  created_at: float
  last_seen: float
  adapter: GalaxySettingsAdapter


class McpProtocolEngine:
  """Handles MCP JSON-RPC 2.0 messages for both Streamable HTTP and stdio transports."""

  MAX_SESSIONS = 128
  SESSION_TTL = 2 * 3600

  def __init__(self, *, require_confirmation_for_high_impact: bool = True, clock=time.monotonic):
    self.require_confirmation_for_high_impact = require_confirmation_for_high_impact
    self._clock = clock
    self._lock = threading.Lock()
    self._sessions: dict[str, McpSession] = {}

  def _cleanup_sessions(self) -> None:
    now = self._clock()
    self._sessions = {
      sid: sess
      for sid, sess in self._sessions.items()
      if (now - sess.last_seen) < self.SESSION_TTL
    }

  def create_session(self, *, protocol_version: str, subject: str, galaxy_client: GalaxyClient) -> McpSession:
    now = self._clock()
    session_id = secrets.token_urlsafe(24)
    session = McpSession(
      session_id=session_id,
      protocol_version=protocol_version,
      subject=subject,
      created_at=now,
      last_seen=now,
      adapter=GalaxySettingsAdapter(galaxy_client, clock=self._clock),
    )
    with self._lock:
      self._cleanup_sessions()
      if len(self._sessions) >= self.MAX_SESSIONS:
        oldest = min(self._sessions, key=lambda sid: self._sessions[sid].last_seen)
        self._sessions.pop(oldest, None)
      self._sessions[session_id] = session
    return session

  def get_session(self, session_id: str, *, subject: str) -> McpSession | None:
    with self._lock:
      self._cleanup_sessions()
      sess = self._sessions.get(session_id)
      if sess is None or sess.subject != subject:
        return None
      sess.last_seen = self._clock()
      return sess

  def delete_session(self, session_id: str, *, subject: str) -> bool:
    with self._lock:
      sess = self._sessions.get(session_id)
      if sess is None or sess.subject != subject:
        return False
      self._sessions.pop(session_id, None)
      return True

  @staticmethod
  def negotiate_version(requested: str | None) -> str:
    if requested in SUPPORTED_PROTOCOL_VERSIONS:
      return requested
    return SUPPORTED_PROTOCOL_VERSIONS[0]

  @staticmethod
  def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}

  @staticmethod
  def _err(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
      err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}

  def handle_message(
    self,
    message: Any,
    *,
    adapter: GalaxySettingsAdapter,
    session_callback=None,
    subject: str = "local",
    galaxy_client: GalaxyClient | None = None,
  ) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request/notification. Returns None for notifications."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
      return self._err(None, -32600, "Invalid JSON-RPC 2.0 request.")

    method = message.get("method")
    req_id = message.get("id")
    is_notification = "id" not in message
    params = message.get("params") if isinstance(message.get("params"), dict) else {}

    if not isinstance(method, str) or not method:
      return None if is_notification else self._err(req_id, -32600, "Missing JSON-RPC method.")

    # Notifications produce no JSON-RPC response body.
    if is_notification:
      return None

    if method == "initialize":
      version = self.negotiate_version(params.get("protocolVersion"))
      if session_callback is not None and galaxy_client is not None:
        session = self.create_session(protocol_version=version, subject=subject, galaxy_client=galaxy_client)
        session_callback(session)
      return self._ok(
        req_id,
        {
          "protocolVersion": version,
          "capabilities": {
            "tools": {"listChanged": False},
            "resources": {"subscribe": False, "listChanged": False},
            "prompts": {"listChanged": False},
          },
          "serverInfo": {
            "name": "starpilot-galaxy-mcp",
            "title": "StarPilot Galaxy MCP Server",
            "version": __version__,
          },
          "instructions": SERVER_INSTRUCTIONS,
        },
      )

    if method == "ping":
      return self._ok(req_id, {})

    if method == "tools/list":
      return self._ok(req_id, {"tools": TOOLS})

    if method == "tools/call":
      tool_name = params.get("name")
      if not isinstance(tool_name, str) or not tool_name:
        return self._err(req_id, -32602, "Missing tool `name`.")
      arguments = params.get("arguments")
      result = call_tool(
        adapter,
        tool_name,
        arguments,
        require_confirmation_for_high_impact=self.require_confirmation_for_high_impact,
      )
      return self._ok(req_id, result)

    if method == "resources/list":
      return self._ok(req_id, {"resources": RESOURCES})

    if method == "resources/templates/list":
      return self._ok(req_id, {"resourceTemplates": RESOURCE_TEMPLATES})

    if method == "resources/read":
      uri = params.get("uri")
      if not isinstance(uri, str) or not uri:
        return self._err(req_id, -32602, "Missing resource `uri`.")
      try:
        return self._ok(req_id, read_resource(adapter, uri))
      except KeyError as exc:
        return self._err(req_id, -32002, str(exc))
      except Exception as exc:
        return self._err(req_id, -32603, str(exc))

    if method == "prompts/list":
      return self._ok(req_id, {"prompts": PROMPTS})

    if method == "prompts/get":
      prompt_name = params.get("name")
      if not isinstance(prompt_name, str) or not prompt_name:
        return self._err(req_id, -32602, "Missing prompt `name`.")
      try:
        return self._ok(req_id, get_prompt(prompt_name, params.get("arguments")))
      except KeyError as exc:
        return self._err(req_id, -32602, str(exc))

    return self._err(req_id, -32601, f"Method not found: {method}")


def run_stdio(
  galaxy_client: GalaxyClient,
  *,
  require_confirmation_for_high_impact: bool = True,
  stdin=None,
  stdout=None,
) -> None:
  """Run the MCP server over newline-delimited JSON-RPC stdio."""
  in_stream = stdin or sys.stdin
  out_stream = stdout or sys.stdout
  engine = McpProtocolEngine(require_confirmation_for_high_impact=require_confirmation_for_high_impact)
  adapter = GalaxySettingsAdapter(galaxy_client)

  while True:
    raw_line = in_stream.readline()
    if not raw_line:
      break
    line = raw_line.strip()
    if not line:
      continue
    try:
      payload = json.loads(line)
    except json.JSONDecodeError as exc:
      resp = engine._err(None, -32700, f"Parse error: {exc}")
      out_stream.write(json.dumps(resp) + "\n")
      out_stream.flush()
      continue

    if isinstance(payload, list):
      responses = []
      for item in payload:
        res = engine.handle_message(item, adapter=adapter)
        if res is not None:
          responses.append(res)
      if responses:
        out_stream.write(json.dumps(responses) + "\n")
        out_stream.flush()
    else:
      res = engine.handle_message(payload, adapter=adapter)
      if res is not None:
        out_stream.write(json.dumps(res) + "\n")
        out_stream.flush()
