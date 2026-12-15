"""API-resilient dynamic settings discovery, search, and transactional updates for StarPilot Galaxy."""

from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import math
import re
import threading
import time
from typing import Any
from urllib.parse import quote

from galaxy_mcp.galaxy_client import (
  GalaxyClient,
  GalaxyConflictError,
  GalaxyError,
)


# Fallback seed pages only used as best-effort probes; missing/renamed pages (404) are silently skipped.
FALLBACK_SEED_PAGES: tuple[str, ...] = (
  "hub",
  "aol",
  "lane_change",
  "lane",
  "torque",
  "torque/developer",
  "torque/bluepilot",
  "tuning",
  "profiles",
  "profiles/developer",
  "conditional",
  "conditional/cem",
  "curve",
  "slc",
  "personalities",
  "aggressive",
  "standard",
  "relaxed",
  "traffic",
  "wheel",
  "display",
  "appearance",
  "pip",
  "sentry",
  "vasm",
  "sounds",
  "vehicle",
  "power",
  "data",
  "starport_options",
  "localization",
  "developer",
)

# Pages in web/js/settings.js that are frontend-only UI views rather than /api/settings/pages/* routes.
FRONTEND_ONLY_PAGES = frozenset(("ui_layout", "favorites", "browser_preferences"))

MAX_DISCOVERED_PAGES = 128

_KNOWN_ROW_KEYS = frozenset((
  "id", "key", "label", "title", "name", "value", "choices", "step", "minimum", "maximum",
  "unit", "available", "reason", "description", "learnedValue", "page", "action", "confirm",
  "repairValue", "defaultValue", "default_value", "resetAvailable", "reset_available",
  "displayScale", "heading", "collapsed", "status", "level", "revision", "links",
  "alphaLong", "alphaLongChoices", "cableRequired", "previewSound",
  "coordinate", "acceptedFindingValue", "coordinateLocked", "learningEligible",
))

_TRUTHY_WORDS = frozenset(("on", "true", "yes", "enable", "enabled", "1", "start", "active"))
_FALSY_WORDS = frozenset(("off", "false", "no", "disable", "disabled", "0", "stop", "inactive"))

_PAGE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_/-]{0,96}$")


def validate_page_id(page: str) -> str:
  cleaned = page.strip().strip("/")
  if not cleaned or ".." in cleaned or not _PAGE_ID_RE.fullmatch(cleaned):
    raise ValueError(f"Invalid settings page identifier: {page!r}")
  return cleaned


def _normalize_text(text: str) -> str:
  return re.sub(r"\s+", " ", text.lower().replace("&", " and ")).strip()


def _extract_pages_from_settings_js(source: str) -> list[str]:
  """Best-effort extraction of page IDs from Galaxy's own web/js/settings.js."""
  found: list[str] = []
  # Match pages: ["a", "b", ...]
  for match in re.finditer(r'pages\s*:\s*\[([^\]]+)\]', source):
    for item in re.findall(r'["\']([A-Za-z0-9_/-]+)["\']', match.group(1)):
      if item not in FRONTEND_ONLY_PAGES and _PAGE_ID_RE.fullmatch(item):
        found.append(item)
  # Match page: "..."
  for match in re.finditer(r'\bpage\s*:\s*["\']([A-Za-z0-9_/-]+)["\']', source):
    item = match.group(1)
    if item not in FRONTEND_ONLY_PAGES and _PAGE_ID_RE.fullmatch(item):
      found.append(item)
  # Preserve order, deduplicate.
  return list(dict.fromkeys(found))


def normalize_row(raw: dict[str, Any], index: int) -> dict[str, Any]:
  """Tolerantly normalize a Galaxy settings row while preserving unknown future fields."""
  row_id = str(raw.get("id") or raw.get("key") or "")
  label = str(raw.get("label") or raw.get("title") or raw.get("name") or "")
  choices_raw = raw.get("choices")
  choices = [str(item) for item in choices_raw] if isinstance(choices_raw, list) else []
  step = raw.get("step")
  minimum = raw.get("minimum")
  maximum = raw.get("maximum")
  try:
    step_num = float(step) if step is not None else 0.0
  except (TypeError, ValueError):
    step_num = 0.0
  try:
    min_num = float(minimum) if minimum is not None else 0.0
  except (TypeError, ValueError):
    min_num = 0.0
  try:
    max_num = float(maximum) if maximum is not None else 0.0
  except (TypeError, ValueError):
    max_num = 0.0

  page_link = str(raw.get("page") or "")
  available = bool(raw.get("available", True))
  heading = bool(raw.get("heading", False))
  status = bool(raw.get("status", False))
  action = bool(raw.get("action", bool(row_id and available and not page_link and not heading and not status)))
  confirm = bool(raw.get("confirm", False))
  default_val = raw.get("defaultValue") if "defaultValue" in raw else raw.get("default_value")
  reset_available = bool(raw.get("resetAvailable", raw.get("reset_available", False)))

  control_kind = "navigation" if page_link else (
    "heading" if heading else (
      "status" if status else (
        "confirm_action" if confirm else (
          "choice_or_number" if (choices and step_num > 0) else (
            "choice" if choices else (
              "number" if step_num > 0 else "readonly"
            )
          )
        )
      )
    )
  )

  normalized: dict[str, Any] = {
    "index": index,
    "id": row_id,
    "label": label,
    "value": raw.get("value"),
    "kind": control_kind,
    "available": available,
    "action": action,
    "confirm": confirm,
    "page": page_link,
    "choices": choices,
    "step": step_num,
    "minimum": min_num,
    "maximum": max_num,
    "unit": str(raw.get("unit") or ""),
    "reason": str(raw.get("reason") or raw.get("description") or ""),
    "level": raw.get("level") or "",
    "defaultValue": default_val,
    "resetAvailable": reset_available,
    "heading": heading,
    "status": status,
  }
  for opt_key in (
    "learnedValue", "repairValue", "displayScale", "alphaLong",
    "alphaLongChoices", "cableRequired", "collapsed", "revision",
  ):
    if raw.get(opt_key) is not None and raw.get(opt_key) is not False:
      normalized[opt_key] = raw[opt_key]

  extra = {k: v for k, v in raw.items() if k not in _KNOWN_ROW_KEYS}
  if extra:
    normalized["extra"] = extra
  return normalized


def normalize_page(page_id: str, raw: dict[str, Any]) -> dict[str, Any]:
  """Tolerantly normalize a Galaxy settings page payload."""
  raw_rows = raw.get("rows")
  rows_list = raw_rows if isinstance(raw_rows, list) else []
  normalized_rows = [
    normalize_row(row, idx)
    for idx, row in enumerate(rows_list)
    if isinstance(row, dict)
  ]
  return {
    "page": str(raw.get("page") or page_id),
    "title": str(raw.get("title") or page_id),
    "subtitle": str(raw.get("subtitle") or ""),
    "parked": raw.get("parked"),
    "level": raw.get("level") or "",
    "levels": raw.get("levels") if isinstance(raw.get("levels"), list) else [],
    "settingsMode": raw.get("settingsMode"),
    "vehicleIdentified": raw.get("vehicleIdentified"),
    "view": raw.get("view"),
    "sections": raw.get("sections") if isinstance(raw.get("sections"), list) else None,
    "pageLevels": raw.get("pageLevels") if isinstance(raw.get("pageLevels"), dict) else None,
    "rows": normalized_rows,
  }


def coerce_setting_value(row: dict[str, Any], raw_value: str | int | float | bool) -> tuple[str | int | float, str | None]:
  """Validate and coerce a requested value against a row's live choices/range/step metadata.

  Returns (coerced_value, None) on success or (raw_value, human_readable_error) on validation error.
  """
  choices: list[str] = row.get("choices") or []
  step = float(row.get("step") or 0)
  minimum = float(row.get("minimum") or 0)
  maximum = float(row.get("maximum") or 0)
  unit = str(row.get("unit") or "").strip()

  # Normalize boolean inputs to string form first.
  if isinstance(raw_value, bool):
    text_value = "On" if raw_value else "Off"
  else:
    text_value = str(raw_value).strip()

  # 1. Choice matching
  if choices:
    if text_value in choices:
      return text_value, None
    lower_map = {c.lower(): c for c in choices}
    if text_value.lower() in lower_map:
      return lower_map[text_value.lower()], None

    # Binary toggle synonym matching (On/Off, Enabled/Disabled, Yes/No).
    if len(choices) == 2:
      lower_set = {c.lower() for c in choices}
      pairs = (("on", "off"), ("enabled", "disabled"), ("yes", "no"), ("true", "false"))
      for pos, neg in pairs:
        if lower_set == {pos, neg}:
          if text_value.lower() in _TRUTHY_WORDS:
            return lower_map[pos], None
          if text_value.lower() in _FALSY_WORDS:
            return lower_map[neg], None

  # 2. Numeric range + step matching (when step > 0 and either no choices or "Auto" is in choices)
  if step > 0 and (not choices or "Auto" in choices):
    candidate = text_value
    if unit and candidate.lower().endswith(unit.lower()):
      candidate = candidate[:-len(unit)].strip()
    try:
      number = float(candidate)
    except ValueError:
      if choices:
        return text_value, f"Invalid value {raw_value!r}. Allowed choices: {choices}, or a number from {minimum:g} to {maximum:g} (step {step:g})."
      return text_value, f"Invalid numeric value {raw_value!r}. Expected a number from {minimum:g} to {maximum:g} (step {step:g})."

    if not math.isfinite(number):
      return text_value, "Numeric value must be finite."
    if number < minimum - 1e-9 or number > maximum + 1e-9:
      return text_value, f"Value {number:g} is outside the allowed range [{minimum:g}, {maximum:g}] {unit}.".strip()
    number = min(max(number, minimum), maximum)
    steps = (number - minimum) / step
    nearest_steps = round(steps)
    snapped = minimum + nearest_steps * step
    if not math.isclose(steps, nearest_steps, rel_tol=0.0, abs_tol=1e-5):
      return (
        text_value,
        f"Value {number:g} does not align with step {step:g} starting at {minimum:g}. Nearest valid value: {snapped:g}.",
      )
    # Use clean int/float representation matching Galaxy's validator.
    if math.isclose(snapped, round(snapped), rel_tol=0.0, abs_tol=1e-9):
      return int(round(snapped)), None
    return round(snapped, 8), None

  if choices:
    extra_hint = ""
    alpha_choices = row.get("alphaLongChoices")
    if isinstance(alpha_choices, list) and any(text_value.lower() == str(c).lower() for c in alpha_choices):
      extra_hint = " (Note: that choice requires Alpha Longitudinal.)"
    return text_value, f"Unavailable choice {raw_value!r}. Valid choices right now: {choices}.{extra_hint}"

  return text_value, "This setting does not expose selectable choices or a numeric step."


@dataclass
class _CachedCatalog:
  fetched_at: float
  pages: dict[str, dict[str, Any]]
  sections: list[dict[str, Any]]
  discovery_sources: list[str]
  failed_pages: list[str]


class GalaxySettingsAdapter:
  """Self-discovering, schema-tolerant settings adapter over GalaxyClient."""

  def __init__(self, client: GalaxyClient, *, clock=time.monotonic):
    self.client = client
    self._clock = clock
    self._lock = threading.Lock()
    self._catalog_cache: _CachedCatalog | None = None

  def invalidate_cache(self) -> None:
    with self._lock:
      self._catalog_cache = None

  def _fetch_raw_page(self, page_id: str) -> dict[str, Any]:
    validated = validate_page_id(page_id)
    encoded = quote(validated, safe="")
    data = self.client.request_json("GET", f"/api/settings/pages/{encoded}")
    if not isinstance(data, dict):
      raise GalaxyError(f"Unexpected payload for settings page {validated!r}")
    return data

  def get_page(self, page_id: str) -> dict[str, Any]:
    raw = self._fetch_raw_page(page_id)
    return normalize_page(page_id, raw)

  def _discover_js_pages(self) -> list[str]:
    if not self.client.config.enable_js_page_discovery:
      return []
    try:
      status, text = self.client.request_text("/js/settings.js")
      if status == 200 and text:
        return _extract_pages_from_settings_js(text)
    except GalaxyError:
      pass
    return []

  def discover_all_pages(self, *, force_refresh: bool = False) -> _CachedCatalog:
    """Dynamically crawl all available settings pages via hub -> JS -> fallback seeds -> recursive row links."""
    ttl = self.client.config.discovery_cache_ttl
    with self._lock:
      if (
        not force_refresh
        and self._catalog_cache is not None
        and ttl > 0
        and (self._clock() - self._catalog_cache.fetched_at) < ttl
      ):
        return self._catalog_cache

    discovery_sources: list[str] = []
    pages: dict[str, dict[str, Any]] = {}
    sections: list[dict[str, Any]] = []
    failed_pages: list[str] = []
    queued: set[str] = set()
    queue: deque[str] = deque()

    def enqueue(pid: str) -> None:
      if not pid or pid in FRONTEND_ONLY_PAGES:
        return
      try:
        cleaned = validate_page_id(pid)
      except ValueError:
        return
      if cleaned not in queued and len(queued) < MAX_DISCOVERED_PAGES:
        queued.add(cleaned)
        queue.append(cleaned)

    # 1. Start with hub (Galaxy's canonical root settings discovery endpoint).
    try:
      hub_norm = self.get_page("hub")
      pages["hub"] = hub_norm
      queued.add("hub")
      discovery_sources.append("api:hub")
      if isinstance(hub_norm.get("sections"), list):
        sections = hub_norm["sections"]
        for sec in sections:
          if isinstance(sec, dict):
            for p in sec.get("pages") or []:
              if isinstance(p, dict) and isinstance(p.get("id"), str):
                enqueue(p["id"])
      if isinstance(hub_norm.get("pageLevels"), dict):
        for pid in hub_norm["pageLevels"].keys():
          if isinstance(pid, str):
            enqueue(pid)
      for row in hub_norm["rows"]:
        if row.get("page"):
          enqueue(row["page"])
    except GalaxyError as exc:
      if exc.status not in (404, 405):
        raise
      failed_pages.append("hub")

    # 2. Best-effort live discovery from Galaxy's own frontend bundle (/js/settings.js).
    js_pages = self._discover_js_pages()
    if js_pages:
      discovery_sources.append("js:settings.js")
      for pid in js_pages:
        enqueue(pid)

    # 3. Resilient fallback seed pages: probe full list only if hub failed, else just non-hub root pages.
    if "hub" in pages:
      for pid in ("display", "appearance", "sounds", "power", "data", "starport_options", "localization", "pip", "sentry", "vasm", "vehicle"):
        enqueue(pid)
    else:
      discovery_sources.append("fallback_seeds")
      for pid in FALLBACK_SEED_PAGES:
        enqueue(pid)

    # 4. Bounded parallel BFS following every row.page link discovered at runtime (with total time budget).
    crawl_deadline = self._clock() + max(5.0, min(15.0, self.client.config.timeout_seconds * 1.5))
    while queue and self._clock() < crawl_deadline:
      batch: list[str] = []
      while queue and len(batch) < 8:
        pid = queue.popleft()
        if pid not in pages:
          batch.append(pid)
      if not batch:
        break

      def _load(pid: str) -> tuple[str, dict[str, Any] | None, GalaxyError | None]:
        try:
          return pid, self.get_page(pid), None
        except GalaxyError as err:
          return pid, None, err

      with ThreadPoolExecutor(max_workers=min(6, len(batch))) as pool:
        futures = [pool.submit(_load, pid) for pid in batch]
        for fut in as_completed(futures):
          pid, norm, err = fut.result()
          if err is not None:
            if err.status == 401:
              raise err
            if err.status not in (404, 405):
              failed_pages.append(pid)
            continue
          assert norm is not None
          pages[pid] = norm
          if isinstance(norm.get("pageLevels"), dict):
            for child in norm["pageLevels"].keys():
              if isinstance(child, str):
                enqueue(child)
          for row in norm["rows"]:
            if row.get("page"):
              enqueue(row["page"])

    catalog = _CachedCatalog(
      fetched_at=self._clock(),
      pages=pages,
      sections=sections,
      discovery_sources=discovery_sources,
      failed_pages=sorted(set(failed_pages)),
    )
    with self._lock:
      self._catalog_cache = catalog
    return catalog

  def list_pages(self, *, force_refresh: bool = False) -> dict[str, Any]:
    catalog = self.discover_all_pages(force_refresh=force_refresh)
    page_summaries = []
    for pid in sorted(catalog.pages.keys()):
      p = catalog.pages[pid]
      editable_count = sum(1 for r in p["rows"] if r["action"] and not r["heading"] and not r["status"])
      total_controls = sum(1 for r in p["rows"] if not r["page"] and not r["heading"] and not r["status"])
      page_summaries.append({
        "page": pid,
        "title": p["title"],
        "subtitle": p["subtitle"],
        "parked": p["parked"],
        "levels": p["levels"],
        "editableCount": editable_count,
        "settingCount": total_controls,
      })
    return {
      "pages": page_summaries,
      "sections": catalog.sections,
      "count": len(page_summaries),
      "discoverySources": catalog.discovery_sources,
      **({"failedPages": catalog.failed_pages} if catalog.failed_pages else {}),
    }

  def search_settings(self, query: str, *, limit: int = 25, include_unavailable: bool = True, force_refresh: bool = False) -> dict[str, Any]:
    words = [w for w in _normalize_text(query).split() if w]
    if not words:
      raise ValueError("Search query cannot be empty.")
    catalog = self.discover_all_pages(force_refresh=force_refresh)
    matches: list[tuple[tuple[int, int, str, str], dict[str, Any]]] = []
    seen_keys: set[tuple[str, str, str]] = set()

    for pid, page in catalog.pages.items():
      if pid == "hub":
        continue
      title = page["title"]
      for row in page["rows"]:
        if row["page"] or row["heading"] or row["status"]:
          continue
        if not include_unavailable and not row["available"]:
          continue
        dedup = (pid, row["id"], row["label"])
        if dedup in seen_keys:
          continue
        haystack = _normalize_text(" ".join([
          row["id"],
          row["label"],
          str(row["value"] or ""),
          row["reason"],
          row["unit"],
          title,
          pid.replace("/", " "),
          " ".join(row["choices"]),
        ]))
        if not all(w in haystack for w in words):
          continue
        seen_keys.add(dedup)
        norm_label = _normalize_text(row["label"])
        norm_id = _normalize_text(row["id"])
        exact_rank = 0 if (norm_label == _normalize_text(query) or norm_id == _normalize_text(query)) else (
          1 if (norm_label.startswith(words[0]) or norm_id.startswith(words[0])) else 2
        )
        avail_rank = 0 if row["available"] else 1
        matches.append((
          (exact_rank, avail_rank, pid, row["label"].lower()),
          {
            "page": pid,
            "pageTitle": title,
            "row": row["index"],
            "id": row["id"],
            "label": row["label"],
            "value": row["value"],
            "kind": row["kind"],
            "available": row["available"],
            "confirm": row["confirm"],
            "choices": row["choices"],
            "minimum": row["minimum"],
            "maximum": row["maximum"],
            "step": row["step"],
            "unit": row["unit"],
            "defaultValue": row["defaultValue"],
            "resetAvailable": row["resetAvailable"],
            "reason": row["reason"],
            **({"displayScale": row["displayScale"]} if row.get("displayScale") else {}),
            **({"alphaLong": True} if row.get("alphaLong") else {}),
            **({"cableRequired": True} if row.get("cableRequired") else {}),
          },
        ))

    matches.sort(key=lambda item: item[0])
    bounded = [item[1] for item in matches[:max(1, min(limit, 100))]]
    return {
      "query": query,
      "count": len(bounded),
      "totalMatches": len(matches),
      "matches": bounded,
    }

  def _resolve_row_on_page(
    self,
    page: dict[str, Any],
    *,
    setting: str | None = None,
    row_index: int | None = None,
  ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    rows = page["rows"]
    if row_index is not None:
      if 0 <= row_index < len(rows):
        return rows[row_index], []
      return None, []
    if not setting:
      return None, []

    needle = setting.strip()
    needle_low = needle.lower()
    actionable = [r for r in rows if not r["page"] and not r["heading"] and not r["status"]]

    # 1. Exact ID match
    for r in actionable:
      if r["id"] and r["id"] == needle:
        return r, []
    # 2. Case-insensitive ID match
    for r in actionable:
      if r["id"] and r["id"].lower() == needle_low:
        return r, []
    # 3. Exact label match
    for r in actionable:
      if r["label"] and r["label"] == needle:
        return r, []
    # 4. Case-insensitive label match
    for r in actionable:
      if r["label"] and r["label"].lower() == needle_low:
        return r, []
    # 5. Substring match on label or id
    partial = [
      r for r in actionable
      if (r["id"] and needle_low in r["id"].lower()) or (r["label"] and needle_low in r["label"].lower())
    ]
    if len(partial) == 1:
      return partial[0], []
    return None, partial

  def _locate_page_and_row(
    self,
    *,
    page: str | None = None,
    setting: str | None = None,
    row_index: int | None = None,
  ) -> tuple[dict[str, Any], dict[str, Any]]:
    if page:
      page_data = self.get_page(page)
      row, ambiguous = self._resolve_row_on_page(page_data, setting=setting, row_index=row_index)
      if row is not None:
        return page_data, row
      if ambiguous:
        options = [{"row": r["index"], "id": r["id"], "label": r["label"], "value": r["value"]} for r in ambiguous[:10]]
        raise ValueError(f"Setting {setting!r} matched multiple rows on page {page!r}: {options}")
      available_rows = [
        {"row": r["index"], "id": r["id"], "label": r["label"]}
        for r in page_data["rows"]
        if not r["page"] and not r["heading"] and not r["status"]
      ][:20]
      raise ValueError(f"Setting {setting or row_index!r} was not found on page {page!r}. Rows on page: {available_rows}")

    if not setting:
      raise ValueError("Provide either `page` + `row`/`setting`, or a `setting` name/ID to search across all pages.")

    # Auto-locate across all discovered pages so moving a setting to a new page never breaks calls!
    catalog = self.discover_all_pages()
    exact_hits: list[tuple[str, dict[str, Any]]] = []
    partial_hits: list[tuple[str, dict[str, Any]]] = []
    needle_low = setting.strip().lower()

    for pid, cached_page in catalog.pages.items():
      if pid == "hub":
        continue
      for r in cached_page["rows"]:
        if r["page"] or r["heading"] or r["status"]:
          continue
        if (r["id"] and r["id"].lower() == needle_low) or (r["label"] and r["label"].lower() == needle_low):
          exact_hits.append((pid, r))
        elif (r["id"] and needle_low in r["id"].lower()) or (r["label"] and needle_low in r["label"].lower()):
          partial_hits.append((pid, r))

    hits = exact_hits if exact_hits else partial_hits
    if len(hits) == 1:
      target_pid, target_row = hits[0]
      fresh_page = self.get_page(target_pid)
      fresh_row, _ = self._resolve_row_on_page(fresh_page, setting=target_row["id"] or target_row["label"])
      if fresh_row is not None:
        return fresh_page, fresh_row
    if len(hits) > 1:
      candidates = [
        {"page": pid, "row": r["index"], "id": r["id"], "label": r["label"], "value": r["value"]}
        for pid, r in hits[:10]
      ]
      raise ValueError(f"Multiple settings matched {setting!r}. Specify `page` and `setting`: {candidates}")

    # Last attempt: keyword search
    search_result = self.search_settings(setting, limit=8)
    if search_result["count"] == 1:
      hit = search_result["matches"][0]
      fresh_page = self.get_page(hit["page"])
      fresh_row, _ = self._resolve_row_on_page(fresh_page, setting=hit["id"] or hit["label"])
      if fresh_row is not None:
        return fresh_page, fresh_row
    if search_result["count"] > 1:
      raise ValueError(f"Ambiguous setting {setting!r}. Closest matches: {search_result['matches'][:6]}")
    raise ValueError(f"No setting matching {setting!r} was found in Galaxy.")

  def _post_preview(
    self,
    page_data: dict[str, Any],
    row: dict[str, Any],
    *,
    value: str | int | float | bool | None = None,
    direction: int | None = None,
    reset_default: bool = False,
  ) -> dict[str, Any]:
    view_id = page_data.get("view")
    if not view_id:
      raise GalaxyError(f"Galaxy page {page_data['page']!r} did not include a transaction view token.")

    if not row["available"] and not reset_default:
      reason = row.get("reason") or "Setting is currently unavailable."
      if row.get("alphaLong"):
        reason = f"Alpha Longitudinal required. {reason}"
      elif row.get("cableRequired"):
        reason = f"Tesla CAN add-on cable required. {reason}"
      raise GalaxyError(f"Cannot modify {row['label']!r}: {reason}", status=409, code="setting_unavailable")

    if reset_default:
      if not row.get("resetAvailable"):
        raise GalaxyError(f"Default reset is not available for {row['label']!r}.", status=409, code="reset_unavailable")
      return self.client.request_json("POST", "/api/settings/reset-default", json_body={"view": view_id, "row": row["index"]})

    if row["confirm"]:
      return self.client.request_json(
        "POST",
        "/api/settings/preview",
        json_body={"view": view_id, "row": row["index"], "direction": 0},
      )

    if direction is not None:
      if direction not in (-1, 0, 1):
        raise ValueError("`direction` must be -1, 0, or 1.")
      return self.client.request_json(
        "POST",
        "/api/settings/preview",
        json_body={"view": view_id, "row": row["index"], "direction": direction},
      )

    if value is None:
      raise ValueError("Either `value` or `direction` must be provided.")

    coerced, err = coerce_setting_value(row, value)
    if err is not None:
      raise ValueError(err)

    try:
      return self.client.request_json(
        "POST",
        "/api/settings/preview",
        json_body={"view": view_id, "row": row["index"], "value": coerced},
      )
    except GalaxyError as exc:
      # API-resilience fallback: if a future/older endpoint rejects direct `value`, try single-step `direction`.
      if exc.status == 400 and row["choices"] and isinstance(coerced, str) and str(row["value"]) in row["choices"]:
        cur_idx = row["choices"].index(str(row["value"]))
        tgt_idx = row["choices"].index(coerced)
        delta = tgt_idx - cur_idx
        if delta in (-1, 1):
          return self.client.request_json(
            "POST",
            "/api/settings/preview",
            json_body={"view": view_id, "row": row["index"], "direction": delta},
          )
      raise

  def _post_confirm(self, intent: str, *, page: str | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"intent": intent, "confirmed": True}
    if page:
      body["page"] = page
    try:
      result = self.client.request_json("POST", "/api/settings/confirm", json_body=body)
    except GalaxyError as exc:
      # Fallback if a server version only accepts {"intent", "confirmed"} without "page".
      if page and exc.status == 400:
        result = self.client.request_json("POST", "/api/settings/confirm", json_body={"intent": intent, "confirmed": True})
      else:
        raise
    self.invalidate_cache()
    return result if isinstance(result, dict) else {"saved": True}

  def preview_change(
    self,
    *,
    page: str | None = None,
    setting: str | None = None,
    row_index: int | None = None,
    value: str | int | float | bool | None = None,
    direction: int | None = None,
    reset_default: bool = False,
  ) -> dict[str, Any]:
    """Preview a setting change (with automatic single retry on 409 stale view)."""
    for attempt in range(2):
      page_data, row = self._locate_page_and_row(page=page, setting=setting, row_index=row_index)
      try:
        preview = self._post_preview(page_data, row, value=value, direction=direction, reset_default=reset_default)
        return {
          "status": "preview",
          "page": page_data["page"],
          "pageTitle": page_data["title"],
          "row": row["index"],
          "id": row["id"],
          "label": row["label"],
          "currentValue": row["value"],
          "proposed": preview.get("proposed"),
          "question": preview.get("question"),
          "intent": preview.get("intent"),
          "highImpactConfirm": bool(row["confirm"]),
          "parked": page_data.get("parked"),
        }
      except GalaxyConflictError:
        if attempt == 1:
          raise
        self.invalidate_cache()
        # On retry, bind to the resolved page and stable row id/label.
        page = page_data["page"]
        setting = row["id"] or row["label"]
        row_index = None
    raise GalaxyConflictError("Saved settings changed; retry preview.")

  def confirm_change(self, intent: str, *, page: str | None = None) -> dict[str, Any]:
    validated_page = validate_page_id(page) if page else None
    result = self._post_confirm(intent, page=validated_page)
    saved = bool(result.get("saved", True))
    response: dict[str, Any] = {"status": "saved" if saved else "not_saved", "saved": saved}
    if validated_page:
      response["page"] = validated_page
    if isinstance(result.get("page"), dict):
      response["updatedPage"] = normalize_page(validated_page or str(result["page"].get("page", "")), result["page"])
    restart_needs = self.get_restart_needs(silent_on_unsupported=True)
    if restart_needs.get("supported") and restart_needs.get("items"):
      response["restartNeeds"] = restart_needs["items"]
    return response

  def set_setting(
    self,
    *,
    page: str | None = None,
    setting: str | None = None,
    row_index: int | None = None,
    value: str | int | float | bool | None = None,
    direction: int | None = None,
    confirmed: bool = False,
    dry_run: bool = False,
    require_confirmation_for_high_impact: bool = True,
  ) -> dict[str, Any]:
    """High-level setting change: resolves setting, previews, gates high-impact actions, and confirms."""
    for attempt in range(2):
      page_data, row = self._locate_page_and_row(page=page, setting=setting, row_index=row_index)
      # No-op check when setting already has the exact requested value.
      if not row["confirm"] and direction is None and value is not None:
        coerced, err = coerce_setting_value(row, value)
        if err is not None:
          raise ValueError(err)
        if _values_equal(row["value"], coerced):
          return {
            "status": "unchanged",
            "saved": True,
            "page": page_data["page"],
            "id": row["id"],
            "label": row["label"],
            "value": row["value"],
            "message": f"{row['label']} is already set to {row['value']}.",
          }

      try:
        preview = self._post_preview(page_data, row, value=value, direction=direction)
      except GalaxyConflictError:
        if attempt == 1:
          raise
        self.invalidate_cache()
        page = page_data["page"]
        setting = row["id"] or row["label"]
        row_index = None
        continue

      intent = preview.get("intent")
      if not isinstance(intent, str) or not intent:
        raise GalaxyError("Galaxy preview response did not return an intent token.")

      if dry_run:
        return {
          "status": "preview",
          "page": page_data["page"],
          "id": row["id"],
          "label": row["label"],
          "previousValue": row["value"],
          "proposed": preview.get("proposed"),
          "question": preview.get("question"),
          "intent": intent,
          "highImpactConfirm": bool(row["confirm"]),
        }

      if require_confirmation_for_high_impact and row["confirm"] and not confirmed:
        return {
          "status": "confirmation_required",
          "page": page_data["page"],
          "id": row["id"],
          "label": row["label"],
          "previousValue": row["value"],
          "proposed": preview.get("proposed"),
          "question": preview.get("question"),
          "intent": intent,
          "message": (
            "This is a high-impact or reset action. Ask the user to confirm the question above, "
            "then call `confirm_setting_change` with this `intent` (valid for ~60 seconds)."
          ),
        }

      try:
        confirm_res = self._post_confirm(intent, page=page_data["page"])
      except GalaxyConflictError:
        if attempt == 1:
          raise
        self.invalidate_cache()
        page = page_data["page"]
        setting = row["id"] or row["label"]
        row_index = None
        continue

      new_value = preview.get("proposed")
      updated_row = None
      if isinstance(confirm_res.get("page"), dict):
        norm_updated = normalize_page(page_data["page"], confirm_res["page"])
        updated_row, _ = self._resolve_row_on_page(norm_updated, setting=row["id"] or row["label"])
        if updated_row is not None:
          new_value = updated_row.get("value")

      restart_needs = self.get_restart_needs(silent_on_unsupported=True)
      out: dict[str, Any] = {
        "status": "saved",
        "saved": bool(confirm_res.get("saved", True)),
        "page": page_data["page"],
        "pageTitle": page_data["title"],
        "id": row["id"],
        "label": row["label"],
        "previousValue": row["value"],
        "newValue": new_value,
        "unit": row["unit"],
        "question": preview.get("question"),
      }
      if restart_needs.get("supported") and restart_needs.get("items"):
        out["restartNeeds"] = restart_needs["items"]
      return out

    raise GalaxyConflictError("Saved settings changed while applying update; please retry.")

  def reset_setting_to_default(
    self,
    *,
    page: str | None = None,
    setting: str | None = None,
    row_index: int | None = None,
    confirmed: bool = False,
    dry_run: bool = False,
  ) -> dict[str, Any]:
    preview = self.preview_change(page=page, setting=setting, row_index=row_index, reset_default=True)
    if dry_run or not confirmed:
      return {
        **preview,
        "status": "preview" if dry_run else "confirmation_required",
        "message": (
          "Dry-run preview ready." if dry_run else
          "Ask the user to confirm resetting this setting to default, then call `confirm_setting_change` with this `intent`."
        ),
      }
    confirm_res = self.confirm_change(str(preview["intent"]), page=str(preview["page"]))
    return {
      "status": confirm_res["status"],
      "saved": confirm_res["saved"],
      "page": preview["page"],
      "id": preview["id"],
      "label": preview["label"],
      "previousValue": preview["currentValue"],
      "newValue": preview["proposed"],
      **({"restartNeeds": confirm_res["restartNeeds"]} if "restartNeeds" in confirm_res else {}),
    }

  def get_restart_needs(self, *, silent_on_unsupported: bool = False) -> dict[str, Any]:
    try:
      data = self.client.request_json("GET", "/api/settings/restart-needs")
      if isinstance(data, dict):
        return {"supported": True, "items": data.get("items", []), "carOn": data.get("carOn")}
      return {"supported": True, "raw": data}
    except GalaxyError as exc:
      if exc.status in (404, 405, 503) or silent_on_unsupported:
        return {"supported": False, "items": [], "detail": str(exc)}
      raise

  def get_non_default_settings(self) -> dict[str, Any]:
    try:
      data = self.client.request_json("GET", "/api/settings/non-defaults")
      if isinstance(data, dict):
        return {"supported": True, **data}
      return {"supported": True, "raw": data}
    except GalaxyError as exc:
      if exc.status in (404, 405):
        return {"supported": False, "rows": [], "detail": "This Galaxy version does not expose /api/settings/non-defaults."}
      raise

  def get_settings_mode(self) -> dict[str, Any]:
    try:
      data = self.client.request_json("GET", "/api/settings/mode")
      return {"supported": True, **(data if isinstance(data, dict) else {"raw": data})}
    except GalaxyError as exc:
      if exc.status in (404, 405):
        return {"supported": False, "detail": "This Galaxy version does not expose /api/settings/mode."}
      raise

  def set_settings_mode(self, mode: str) -> dict[str, Any]:
    normalized = mode.strip().lower()
    if normalized not in ("simple", "advanced"):
      raise ValueError("`mode` must be 'simple' or 'advanced'.")
    data = self.client.request_json("POST", "/api/settings/mode", json_body={"mode": normalized})
    self.invalidate_cache()
    return data if isinstance(data, dict) else {"mode": normalized}

  def connect(
    self,
    *,
    url: str | None = None,
    token: str | None = None,
    password: str | None = None,
    origin: str | None = None,
  ) -> dict[str, Any]:
    """Authenticate this session against Galaxy using user-supplied token or URL+password."""
    self.client.authenticate_user_credentials(
      url=url,
      token=token,
      password=password,
      origin=origin,
      apply_to_self=True,
    )
    self.invalidate_cache()
    status = self.get_galaxy_status()
    return {
      "connected": True,
      "message": "Authenticated with StarPilot Galaxy (stored in memory for this session only; never written to disk).",
      **status,
    }

  def disconnect(self) -> dict[str, Any]:
    self.client.disconnect()
    self.invalidate_cache()
    return {
      "connected": False,
      "message": "Disconnected and cleared in-memory Galaxy session credentials.",
    }

  def get_galaxy_status(self) -> dict[str, Any]:
    session = self.client.session_summary()
    if not session.get("connected", True):
      return {"connected": False, "session": session}
    status: dict[str, Any] = {"connected": True, "session": session}
    for key, path in (
      ("deviceName", "/api/galaxy/device-name"),
      ("runtime", "/api/companion/runtime"),
      ("settingsMode", "/api/settings/mode"),
      ("restartNeeds", "/api/settings/restart-needs"),
    ):
      try:
        status[key] = self.client.request_json("GET", path)
      except GalaxyError:
        pass
    try:
      hub = self.get_page("hub")
      status["parked"] = hub.get("parked")
      status["vehicleIdentified"] = hub.get("vehicleIdentified")
    except GalaxyError:
      pass
    return status


def _values_equal(current: Any, target: Any) -> bool:
  if str(current) == str(target):
    return True
  try:
    a, b = float(str(current)), float(str(target))
    return math.isfinite(a) and math.isfinite(b) and math.isclose(a, b, rel_tol=0.0, abs_tol=1e-7)
  except (TypeError, ValueError):
    return False
