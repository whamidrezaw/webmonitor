"""Comprehensive unit tests for per-site AI custom prompts (default/custom/append)
and snapshot comparison modes (latest/initial/both + reanchor without history loss)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp.test_utils import make_mocked_request

from webmonitor.ai_gemini import (
    AiResult,
    AiUserConfig,
    ai_config_fingerprint,
    build_system_instruction,
    resolve_watch_ai_config,
)
from webmonitor.bot import AdminBot, _Callback
from webmonitor.config import BrowserConfig, Config, ConfigError, TelegramConfig, Watch, parse_watch
from webmonitor.engine import Monitor, watch_fingerprint
from webmonitor.extract import Snapshot
from webmonitor.fetchers import FetchResult
from webmonitor.miniapp import MiniApp, make_admin_token, miniapp_secret


def _make_config(root: Path) -> Config:
    return Config(
        path=root / "monitor-config.json",
        data_dir=root / "data",
        timezone="UTC",
        telegram=TelegramConfig(token="123456:ABCDEF", chat_ids=["100"], admin_ids=["100"]),
        browser=BrowserConfig(),
        watches=[],
    )


def _snap(lines: list[str], title: str = "Test") -> tuple[Snapshot, FetchResult]:
    html = "<html><head><title>" + title + "</title></head><body>" + "".join(f"<p>{x}</p>" for x in lines) + "</body></html>"
    res = FetchResult("https://example.org", "https://example.org", 200, "text/html", html, html.encode("utf-8"), "http")
    return Snapshot(lines=lines, links=[], title=title, headings=[""] * len(lines), anchors=[""] * len(lines)), res


class PerSiteAiAndCompareModeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._old_env = os.environ.get("WEBMONITOR_MINIAPP_SECRET")
        os.environ["WEBMONITOR_MINIAPP_SECRET"] = "test_secret_key_for_site_ai_and_compare_modes_123456"
        self.cfg = _make_config(self.root)
        self.m = Monitor(self.cfg)
        self.m.store.upsert_user("100", username="admin", name="Admin", role="superadmin", plan="superadmin", status="active")

    async def asyncTearDown(self) -> None:
        self.m.store.close()
        if self._old_env is None:
            os.environ.pop("WEBMONITOR_MINIAPP_SECRET", None)
        else:
            os.environ["WEBMONITOR_MINIAPP_SECRET"] = self._old_env
        self._tmp.cleanup()

    # ------------------------------------------------------------------ 1. Config & Fingerprint
    def test_config_parses_new_fields_and_preserves_watch_fingerprint(self) -> None:
        w_base = parse_watch({"id": "s1", "url": "https://example.org"})
        self.assertEqual(w_base.ai_prompt_mode, "default")
        self.assertEqual(w_base.ai_custom_prompt, "")
        self.assertEqual(w_base.compare_mode, "latest")

        w_custom = parse_watch({
            "id": "s1",
            "url": "https://example.org",
            "ai_prompt_mode": "custom",
            "ai_custom_prompt": "با لحن صمیمی برای گروه بنویس",
            "compare_mode": "initial",
        })
        self.assertEqual(w_custom.ai_prompt_mode, "custom")
        self.assertEqual(w_custom.ai_custom_prompt, "با لحن صمیمی برای گروه بنویس")
        self.assertEqual(w_custom.compare_mode, "initial")
        # Changing AI prompt or compare_mode must NOT reset snapshot extraction fingerprint
        self.assertEqual(watch_fingerprint(w_base), watch_fingerprint(w_custom))

        with self.assertRaises(ConfigError):
            parse_watch({"id": "s1", "url": "https://example.org", "ai_prompt_mode": "invalid"})
        with self.assertRaises(ConfigError):
            parse_watch({"id": "s1", "url": "https://example.org", "compare_mode": "invalid"})
        with self.assertRaises(ConfigError):
            parse_watch({"id": "s1", "url": "https://example.org", "ai_custom_prompt": "x" * 1501})

    # ------------------------------------------------------------------ 2. AI Prompt Modes
    def test_ai_prompt_modes_default_custom_append_and_cache_fingerprint(self) -> None:
        base_cfg = AiUserConfig(
            api_key="AIza_fake_key_12345678",
            language="fa",
            style="structured",
            custom_prompt="پرامپت عمومی کاربر",
            auto_curate_enabled=True,
        )
        # Stored site prompt, but mode switched back to 'default' (core) -> must ignore site prompt without deleting it
        w_default = Watch(
            id="s1",
            url="https://example.org",
            ai_prompt_mode="default",
            ai_custom_prompt="پرامپت اختصاصی سایت برای کانال",
        )
        eff_default = resolve_watch_ai_config(base_cfg, w_default)
        sys_default = build_system_instruction(eff_default, mode="event")
        self.assertIn("پرامپت عمومی کاربر", sys_default)
        self.assertNotIn("پرامپت اختصاصی سایت برای کانال", sys_default)
        self.assertIn("تیترهای واضح", sys_default)  # core structured style present

        # Mode 'custom' -> replaces core style & global prompt with site prompt, keeps security & markdown guards
        w_custom = Watch(
            id="s1",
            url="https://example.org",
            ai_prompt_mode="custom",
            ai_custom_prompt="مثل ادمین کانال نرخ ارز با ایموجی روایت کن",
        )
        eff_custom = resolve_watch_ai_config(base_cfg, w_custom)
        sys_custom = build_system_instruction(eff_custom, mode="event")
        self.assertIn("مثل ادمین کانال نرخ ارز با ایموجی روایت کن", sys_custom)
        self.assertNotIn("پرامپت عمومی کاربر", sys_custom)
        self.assertNotIn("تیترهای واضح، بولت‌پوینت‌های منظم", sys_custom)
        self.assertIn("<untrusted_website_data>", sys_custom)
        self.assertIn("Markdown", sys_custom)

        # Mode 'append' -> keeps core style + appends site prompt
        w_append = Watch(
            id="s1",
            url="https://example.org",
            ai_prompt_mode="append",
            ai_custom_prompt="در پایان لینک ثبت‌نام را یادآوری کن",
        )
        eff_append = resolve_watch_ai_config(base_cfg, w_append)
        sys_append = build_system_instruction(eff_append, mode="event")
        self.assertIn("تیترهای واضح", sys_append)
        self.assertIn("در پایان لینک ثبت‌نام را یادآوری کن", sys_append)

        # Cache fingerprints must differ across all three modes
        fps = {
            ai_config_fingerprint(eff_default, "ev:1"),
            ai_config_fingerprint(eff_custom, "ev:1"),
            ai_config_fingerprint(eff_append, "ev:1"),
        }
        self.assertEqual(len(fps), 3)

    # ------------------------------------------------------------------ 3. Compare Modes (initial / revert / both / reanchor)
    async def test_compare_mode_initial_and_revert_to_day_one_still_notifies(self) -> None:
        rec = self.m.registry.add({
            "id": "price_site",
            "name": "نرخ ارز",
            "url": "https://example.org",
            "compare_mode": "initial",
        }, owner_id="100")
        w = rec.watch

        # Day 1 baseline: 100
        s1, r1 = _snap(["دلار: 60000"])
        out1 = await self.m._apply_snapshot(w, w.url, None, s1, r1)
        self.assertIn("baseline saved", out1)

        # Change 1: 60000 -> 62000
        prev = self.m.store.get_page(w.id, w.url)
        s2, r2 = _snap(["دلار: 62000"])
        out2 = await self.m._apply_snapshot(w, w.url, prev, s2, r2)
        self.assertIn("CHANGE detected", out2)

        # Change 2: 62000 -> 65000 (must compare against initial 60000, NOT 62000!)
        prev2 = self.m.store.get_page(w.id, w.url)
        s3, r3 = _snap(["دلار: 65000"])
        out3 = await self.m._apply_snapshot(w, w.url, prev2, s3, r3)
        self.assertIn("CHANGE detected", out3)
        ev_change2 = self.m.store.recent_events(watch_id=w.id, limit=1)[0]
        payload2 = json.loads(ev_change2["payload"])
        joined2 = payload2["header"] + "\n" + "\n".join(payload2["blocks"])
        self.assertIn("نسبت به اولین دیتای ثبت‌شده", payload2["header"])
        self.assertIn("60000", joined2)
        self.assertIn("65000", joined2)
        self.assertNotIn("62000", joined2)

        # Change 3: Revert back to Day 1 value (65000 -> 60000) -> MUST still notify with latest change + revert banner!
        prev3 = self.m.store.get_page(w.id, w.url)
        s4, r4 = _snap(["دلار: 60000"])
        out4 = await self.m._apply_snapshot(w, w.url, prev3, s4, r4)
        self.assertIn("CHANGE detected", out4)
        ev_revert = self.m.store.recent_events(watch_id=w.id, limit=1)[0]
        self.assertEqual(ev_revert["status"], "pending")
        payload_rev = json.loads(ev_revert["payload"])
        joined_rev = payload_rev["header"] + "\n" + "\n".join(payload_rev["blocks"])
        self.assertIn("بازگشت به نقطهٔ شروع", payload_rev["header"])
        self.assertIn("65000", joined_rev)
        self.assertIn("60000", joined_rev)

    async def test_compare_mode_both_and_reanchor_preserves_event_history(self) -> None:
        rec = self.m.registry.add({
            "id": "both_site",
            "name": "سایت ترکیبی",
            "url": "https://example.org",
            "compare_mode": "both",
        }, owner_id="100")
        w = rec.watch

        s1, r1 = _snap(["ظرفیت: 100"])
        await self.m._apply_snapshot(w, w.url, None, s1, r1)

        s2, r2 = _snap(["ظرفیت: 80"])
        await self.m._apply_snapshot(w, w.url, self.m.store.get_page(w.id, w.url), s2, r2)

        s3, r3 = _snap(["ظرفیت: 50"])
        await self.m._apply_snapshot(w, w.url, self.m.store.get_page(w.id, w.url), s3, r3)

        ev = self.m.store.recent_events(watch_id=w.id, limit=1)[0]
        payload = json.loads(ev["payload"])
        all_blocks = "\n".join(payload["blocks"])
        # Contains BOTH latest (80 -> 50) and cumulative initial (100 -> 50)
        self.assertIn("80", all_blocks)
        self.assertIn("100", all_blocks)
        self.assertIn("50", all_blocks)
        self.assertIn("تغییرات تجمعی نسبت به اولین دیتای ثبت‌شده", all_blocks)

        # Reanchor current state (50) as new initial baseline without deleting previous 2 events
        events_before = len(self.m.store.recent_events(watch_id=w.id, limit=10))
        self.assertEqual(events_before, 2)
        updated_pages = self.m.store.reanchor_watch_initial(w.id)
        self.assertEqual(updated_pages, 1)
        self.assertEqual(len(self.m.store.recent_events(watch_id=w.id, limit=10)), 2)

        # Next change (50 -> 40) now uses 50 as initial baseline (100 is no longer the baseline)
        s4, r4 = _snap(["ظرفیت: 40"])
        await self.m._apply_snapshot(w, w.url, self.m.store.get_page(w.id, w.url), s4, r4)
        ev_after = self.m.store.recent_events(watch_id=w.id, limit=1)[0]
        blocks_after = "\n".join(json.loads(ev_after["payload"])["blocks"])
        self.assertIn("50", blocks_after)
        self.assertIn("40", blocks_after)
        self.assertNotIn("100", blocks_after)

    # ------------------------------------------------------------------ 4. Auto-Curate + MiniApp & Bot Parity
    async def test_auto_curate_miniapp_and_bot_controls_use_site_prompt(self) -> None:
        secret = miniapp_secret(self.m.store)
        self.m.store.save_user_ai_config(
            "100", secret, api_key="AIza_fake_key_99999999", auto_curate_enabled=True
        )
        rec = self.m.registry.add({
            "id": "embassy_ai",
            "name": "سفارت",
            "url": "https://example.org",
            "ai_auto_curate": "on",
            "ai_prompt_mode": "custom",
            "ai_custom_prompt": "پرامپت مخصوص گروه ویزا",
        }, owner_id="100")

        captured_cfgs: list[AiUserConfig] = []

        async def _fake_analyze_event(sess, cfg, **kwargs):
            captured_cfgs.append(cfg)
            return AiResult(ok=True, markdown="**آپدیت سفارت**", telegram_html="<b>آپدیت سفارت</b>", model=cfg.model)

        s1, r1 = _snap(["نوبت: بسته"])
        await self.m._apply_snapshot(rec.watch, rec.watch.url, None, s1, r1)
        s2, r2 = _snap(["نوبت: باز شد"])
        with patch("webmonitor.ai_gemini.analyze_event", side_effect=_fake_analyze_event):
            await self.m._apply_snapshot(
                rec.watch, rec.watch.url, self.m.store.get_page(rec.id, rec.watch.url), s2, r2
            )
        self.assertEqual(len(captured_cfgs), 1)
        self.assertEqual(captured_cfgs[0].site_prompt_mode, "custom")
        self.assertEqual(captured_cfgs[0].site_custom_prompt, "پرامپت مخصوص گروه ویزا")

        # MiniApp reanchor & update endpoint check
        app = MiniApp(self.m)
        token = make_admin_token(secret, "100")
        req_reanchor = make_mocked_request(
            "POST",
            f"/api/app/site/{rec.key}/reanchor",
            headers={"X-Admin-Token": token},
            match_info={"key": str(rec.key)},
        )
        resp = await app.handle_site_reanchor(req_reanchor)
        self.assertEqual(resp.status, 200)
        body = json.loads(resp.text)
        self.assertTrue(body["ok"])
        self.assertEqual(body["pages"], 1)

        # Bot cycle_ai_prompt_mode & cycle_compare_mode check (switching back to default preserves prompt text!)
        bot = AdminBot(self.m)
        bot.tg = MagicMock()
        bot.tg.send_text = AsyncMock(return_value={"message_id": 1})
        bot.tg.edit_text = AsyncMock(return_value={"message_id": 1})
        bot.tg.answer_callback = AsyncMock()
        await bot.cycle_ai_prompt_mode("100", rec.key)  # custom -> append
        self.assertEqual(self.m.registry.get(key=rec.key, all_owners=True).watch.ai_prompt_mode, "append")
        await bot.cycle_ai_prompt_mode("100", rec.key)  # append -> default
        w_reverted = self.m.registry.get(key=rec.key, all_owners=True).watch
        self.assertEqual(w_reverted.ai_prompt_mode, "default")
        self.assertEqual(w_reverted.ai_custom_prompt, "پرامپت مخصوص گروه ویزا")  # preserved!

        ctx = _Callback(bot.tg, "cb-ra")
        await bot.reanchor_site_initial(ctx, "100", rec.key)
        bot.tg.answer_callback.assert_awaited()


if __name__ == "__main__":
    unittest.main()
