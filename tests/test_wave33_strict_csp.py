"""Tests for Wave 3.3: strict CSP without 'unsafe-inline' in Mini App and Challenge pages."""

from __future__ import annotations

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

from aiohttp import web

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from webmonitor.challenge import ChallengeManager  # noqa: E402
from webmonitor.config import parse_config  # noqa: E402
from webmonitor.engine import Monitor  # noqa: E402
from webmonitor.miniapp import MiniApp, make_admin_token, miniapp_secret  # noqa: E402


class Wave33StrictCspHttpTests(unittest.IsolatedAsyncioTestCase):
    async def test_miniapp_and_challenge_csp_forbid_unsafe_inline_and_serve_static_assets(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = parse_config({
                "data_dir": str(root / "data"),
                "telegram": {"enabled": False},
                "watches": [{"id": "s1", "name": "S1", "url": "https://example.com"}],
            }, root / "monitor-config.json")
            cfg.data_dir = root / "data"
            mon = Monitor(cfg)
            cm = ChallengeManager(host="127.0.0.1", port=0)
            mini = MiniApp(mon)
            cm.add_routes(mini.register_routes)
            try:
                await cm.start()
                assert cm._site is not None
                port = cm._site._server.sockets[0].getsockname()[1]
                base = f"http://127.0.0.1:{port}"
                sess = cm.create(watch_id="s1", watch_label="Test Site", url="https://example.com")

                import aiohttp

                async with aiohttp.ClientSession() as client:
                    # 1. /app HTML & strict CSP
                    async with client.get(f"{base}/app") as r_app:
                        self.assertEqual(r_app.status, 200)
                        csp = r_app.headers.get("Content-Security-Policy", "")
                        self.assertNotIn("unsafe-inline", csp)
                        self.assertIn("script-src 'self' https://telegram.org", csp)
                        self.assertIn("style-src 'self'", csp)
                        app_html = await r_app.text()
                        self.assertEqual(re.findall(r"<style\b", app_html, re.I), [])
                        self.assertEqual(re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", app_html, re.I), [])
                        self.assertEqual(re.findall(r"\bon[a-z]+\s*=", app_html, re.I), [])
                        self.assertEqual(re.findall(r"\bstyle\s*=", app_html, re.I), [])

                    # 2. /app static CSS & JS
                    async with client.get(f"{base}/app/static/miniapp.css") as r_css:
                        self.assertEqual(r_css.status, 200)
                        self.assertIn("text/css", r_css.headers.get("Content-Type", ""))
                    async with client.get(f"{base}/app/static/miniapp.js") as r_js:
                        self.assertEqual(r_js.status, 200)
                        self.assertIn("javascript", r_js.headers.get("Content-Type", ""))

                    # 3. /c/<token> Challenge HTML & strict CSP
                    async with client.get(f"{base}/c/{sess.token}") as r_ch:
                        self.assertEqual(r_ch.status, 200)
                        ch_csp = r_ch.headers.get("Content-Security-Policy", "")
                        self.assertNotIn("unsafe-inline", ch_csp)
                        self.assertIn("script-src 'self'", ch_csp)
                        self.assertIn("style-src 'self'", ch_csp)
                        ch_html = await r_ch.text()
                        self.assertEqual(re.findall(r"<style\b", ch_html, re.I), [])
                        self.assertEqual(re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", ch_html, re.I), [])
                        self.assertEqual(re.findall(r"\bon[a-z]+\s*=", ch_html, re.I), [])
                        self.assertEqual(re.findall(r"\bstyle\s*=", ch_html, re.I), [])

                    # 4. Challenge static CSS & JS
                    async with client.get(f"{base}/challenge/static/challenge.css") as r_ccss:
                        self.assertEqual(r_ccss.status, 200)
                        self.assertIn("text/css", r_ccss.headers.get("Content-Type", ""))
                    async with client.get(f"{base}/challenge/static/challenge.js") as r_cjs:
                        self.assertEqual(r_cjs.status, 200)
                        self.assertIn("javascript", r_cjs.headers.get("Content-Type", ""))
            finally:
                await cm.close()
                mon.store.close()


class Wave33StrictCspBrowserTests(unittest.IsolatedAsyncioTestCase):
    async def test_miniapp_zero_csp_console_errors_in_patchright(self):
        if os.environ.get("WEBMONITOR_SKIP_BROWSER", "").strip() == "1":
            self.skipTest("WEBMONITOR_SKIP_BROWSER=1")
        try:
            from patchright.async_api import async_playwright
        except ImportError:
            self.skipTest("patchright is not installed")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = parse_config({
                "data_dir": str(root / "data"),
                "telegram": {"enabled": False},
                "watches": [{"id": "s1", "name": "S1", "url": "https://example.com"}],
            }, root / "monitor-config.json")
            cfg.data_dir = root / "data"
            mon = Monitor(cfg)
            mon.store.upsert_user("1001", username="sa", name="SA", role="superadmin", plan="superadmin", status="active")
            mon.registry.add({"id": "s1", "name": "S1", "url": "https://example.com"}, created_by="1001", owner_id="1001")
            mini = MiniApp(mon)
            app = web.Application()
            mini.register_routes(app)
            runner = web.AppRunner(app, access_log=None)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            port = site._server.sockets[0].getsockname()[1]
            tok = make_admin_token(miniapp_secret(mon.store), "1001")
            url = f"http://127.0.0.1:{port}/app#t={tok}"

            csp_errors: list[str] = []
            page_errors: list[str] = []

            try:
                async with async_playwright() as pw:
                    try:
                        browser = await pw.chromium.launch(headless=True)
                    except Exception:
                        browser = await pw.chromium.launch(channel="chrome", headless=True)
                    page = await browser.new_page()
                    def _on_console(msg):
                        loc = (msg.location or {}).get("url", "") if hasattr(msg, "location") else ""
                        if "telegram.org" in loc or loc.endswith("/favicon.ico"):
                            return
                        if "Content Security Policy" in msg.text or "unsafe-inline" in msg.text or msg.type == "error":
                            csp_errors.append(msg.text)

                    page.on("console", _on_console)
                    page.on("pageerror", lambda exc: page_errors.append(str(exc)))
                    await page.goto(url, wait_until="networkidle")
                    await page.click("#view-tab-events")
                    await page.click("#view-tab-sites")
                    await page.click("#btn-top-settings")
                    await page.locator("[data-click='closeModals']:visible").first.click()
                    await browser.close()
            finally:
                await runner.cleanup()
                mon.store.close()

            self.assertEqual(page_errors, [], f"Page errors: {page_errors}")
            self.assertEqual(csp_errors, [], f"CSP/console errors: {csp_errors}")
