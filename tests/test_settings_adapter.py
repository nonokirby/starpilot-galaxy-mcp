"""Tests for API-resilient dynamic discovery, coercion, and transactional updates in GalaxySettingsAdapter."""

from __future__ import annotations

import copy
import unittest

from galaxy_mcp.config import GalaxyConfig
from galaxy_mcp.galaxy_client import GalaxyClient, GalaxyError
from galaxy_mcp.settings_adapter import GalaxySettingsAdapter
from tests.mock_galaxy import MockGalaxyServer, _default_pages


class SettingsAdapterTest(unittest.TestCase):
  def _make_adapter(self, mock: MockGalaxyServer) -> GalaxySettingsAdapter:
    port = mock.start()
    self.addCleanup(mock.stop)
    cfg = GalaxyConfig(
      base_url=f"http://127.0.0.1:{port}",
      auth_mode="reverse_proxy",
      origin="https://galaxy.example.com",
      password="secretpass",
    )
    return GalaxySettingsAdapter(GalaxyClient(cfg))

  def test_dynamic_discovery_search_and_safe_setting_update_with_restart_needs(self):
    mock = MockGalaxyServer(reverse_proxy_origin="https://galaxy.example.com")
    adapter = self._make_adapter(mock)

    pages = adapter.list_pages()
    page_ids = {p["page"] for p in pages["pages"]}
    self.assertTrue({"hub", "aol", "slc", "display", "developer"}.issubset(page_ids))

    # Search dynamically without knowing page IDs
    found = adapter.search_settings("speed limit")
    self.assertGreaterEqual(found["count"], 2)
    self.assertEqual(found["matches"][0]["page"], "slc")

    # Change setting using boolean/lowercase alias without specifying page
    res = adapter.set_setting(setting="Always On Lateral", value=True)
    self.assertEqual(res["status"], "saved")
    self.assertEqual(res["newValue"], "On")
    self.assertEqual(res["restartNeeds"][0]["kind"], "car")

    # Calling again with same value is a clean no-op
    noop = adapter.set_setting(setting="AlwaysOnLateral", value="on")
    self.assertEqual(noop["status"], "unchanged")

  def test_numeric_unit_stripping_auto_choice_and_step_validation(self):
    mock = MockGalaxyServer(reverse_proxy_origin="https://galaxy.example.com")
    adapter = self._make_adapter(mock)

    # Numeric with unit suffix on Auto+slider row
    res = adapter.set_setting(page="display", setting="ScreenBrightness", value="75%")
    self.assertEqual(res["status"], "saved")
    self.assertEqual(res["newValue"], "75")

    # Switch back to Auto
    res_auto = adapter.set_setting(page="display", setting="Screen Brightness", value="auto")
    self.assertEqual(res_auto["status"], "saved")
    self.assertEqual(res_auto["newValue"], "Auto")

    # Bad step gives helpful nearest-valid suggestion
    with self.assertRaises(ValueError) as ctx:
      adapter.set_setting(page="display", setting="ScreenBrightness", value=73)
    self.assertIn("Nearest valid value: 75", str(ctx.exception))

    # Out of range rejected cleanly
    with self.assertRaises(ValueError) as ctx2:
      adapter.set_setting(page="slc", setting="SLCOffset", value=999)
    self.assertIn("outside the allowed range", str(ctx2.exception))

  def test_high_impact_confirm_gate_and_explicit_confirm_flow(self):
    mock = MockGalaxyServer(reverse_proxy_origin="https://galaxy.example.com")
    adapter = self._make_adapter(mock)

    # Calling set_setting on a confirm:true row MUST pause and ask for confirmation!
    gated = adapter.set_setting(setting="Reset Calibration")
    self.assertEqual(gated["status"], "confirmation_required")
    self.assertTrue(gated["intent"])
    self.assertIn("Reset Calibration", gated["question"])
    self.assertEqual(mock.pages["developer"]["rows"][0]["value"], "Calibrated")

    # Confirming with the returned intent applies it
    applied = adapter.confirm_change(gated["intent"], page=gated["page"])
    self.assertTrue(applied["saved"])
    self.assertEqual(mock.pages["developer"]["rows"][0]["value"], "Reset done")

  def test_409_stale_view_automatically_retries_and_succeeds(self):
    mock = MockGalaxyServer(reverse_proxy_origin="https://galaxy.example.com", conflict_once_on_preview=True)
    adapter = self._make_adapter(mock)

    res = adapter.set_setting(page="slc", setting="SpeedLimitController", value="On")
    self.assertEqual(res["status"], "saved")
    self.assertEqual(res["newValue"], "On")

  def test_api_evolution_resilience_new_pages_moved_settings_extra_fields_and_fallbacks(self):
    # Simulate a future Galaxy release where:
    # 1. `slc` was renamed to `speed_suite_v2` and discovered ONLY via hub + js/settings.js
    # 2. A brand-new page `future_pilot/beta` exists only via /js/settings.js with unknown extra fields
    # 3. `/api/settings/confirm` rejects the `page` field (400)
    # 4. `/api/settings/preview` rejects direct `value` (400), requiring `direction` fallback
    # 5. Optional endpoints (`/api/settings/restart-needs`, `/api/settings/non-defaults`, `/api/settings/mode`) return 404
    pages = copy.deepcopy(_default_pages())
    slc_page = pages.pop("slc")
    slc_page["page"] = "speed_suite_v2"
    slc_page["title"] = "Speed Suite v2"
    pages["speed_suite_v2"] = slc_page
    pages["hub"]["sections"][1]["pages"] = [{"id": "speed_suite_v2", "title": "Speed Suite v2"}]
    pages["hub"]["rows"][1]["page"] = "speed_suite_v2"

    pages["future_pilot/beta"] = {
      "page": "future_pilot/beta",
      "title": "Future Pilot Beta",
      "subtitle": "Brand new page added in future StarPilot release.",
      "parked": True,
      "rows": [
        {
          "key": "WarpDriveMode",  # Future API uses `key` instead of `id` and `description` instead of `reason`!
          "label": "Warp Drive Mode",
          "value": "Off",
          "choices": ["Off", "On"],
          "available": True,
          "description": "Engage experimental warp drive.",
          "futureBadge": "beta-v9",
        },
      ],
    }

    mock = MockGalaxyServer(
      reverse_proxy_origin="https://galaxy.example.com",
      pages=pages,
      settings_js='export const SETTINGS_SECTIONS = [{ id: "future", pages: ["future_pilot/beta"] }]\n',
      reject_confirm_page_field=True,
      reject_value_preview=True,
      disable_optional_endpoints=True,
    )
    adapter = self._make_adapter(mock)

    # Discovers both renamed `speed_suite_v2` AND brand-new `future_pilot/beta`!
    listed = adapter.list_pages()
    pids = {p["page"] for p in listed["pages"]}
    self.assertIn("speed_suite_v2", pids)
    self.assertIn("future_pilot/beta", pids)
    self.assertNotIn("slc", pids)

    # Extra unknown field preserved cleanly
    beta_page = adapter.get_page("future_pilot/beta")
    self.assertEqual(beta_page["rows"][0]["id"], "WarpDriveMode")
    self.assertEqual(beta_page["rows"][0]["extra"], {"futureBadge": "beta-v9"})

    # Setting works even when `value` preview returns 400 (falls back to `direction`),
    # `confirm` rejects `page` (falls back to `{intent, confirmed}`),
    # and `SpeedLimitController` moved to a renamed page!
    res = adapter.set_setting(setting="SpeedLimitController", value="On")
    self.assertEqual(res["status"], "saved")
    self.assertEqual(res["page"], "speed_suite_v2")
    self.assertEqual(mock.pages["speed_suite_v2"]["rows"][0]["value"], "On")

    # Brand new future setting works too!
    res2 = adapter.set_setting(setting="Warp Drive Mode", value=True)
    self.assertEqual(res2["status"], "saved")
    self.assertEqual(mock.pages["future_pilot/beta"]["rows"][0]["value"], "On")

    # Optional endpoints degrade gracefully instead of crashing
    self.assertFalse(adapter.get_restart_needs()["supported"])
    self.assertFalse(adapter.get_non_default_settings()["supported"])
    self.assertFalse(adapter.get_settings_mode()["supported"])

  def test_unavailable_setting_returns_clear_lock_reason(self):
    mock = MockGalaxyServer(reverse_proxy_origin="https://galaxy.example.com")
    adapter = self._make_adapter(mock)

    with self.assertRaises(GalaxyError) as ctx:
      adapter.set_setting(page="developer", setting="AlphaLockedFeature", value="On")
    self.assertIn("Alpha Longitudinal", str(ctx.exception))


if __name__ == "__main__":
  unittest.main()
