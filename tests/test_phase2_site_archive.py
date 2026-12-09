"""Phase 2 regression tests: streaming disk-backed site ZIP archive, MiniApp endpoints, and Bot wiring."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from aiohttp import web
from aiohttp.test_utils import AioHTTPTestCase

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from webmonitor.archive import (  # noqa: E402
    ArchiveEmptyError,
    build_site_archive,
    safe_slug,
)
from webmonitor.bot import AdminBot  # noqa: E402
from webmonitor.config import parse_config  # noqa: E402
from webmonitor.engine import Monitor  # noqa: E402
from webmonitor.extract import Snapshot  # noqa: E402
from webmonitor.miniapp import MiniApp, make_admin_token, make_download_token, miniapp_secret  # noqa: E402


class _FakeTelegram:
    def __init__(self):
        self.texts: list[tuple[str, str, dict | None]] = []
        self.edits: list[tuple[str, int, str, dict | None]] = []
        self.acks: list[tuple[str, str, bool]] = []
        self.docs: list[tuple[str, str, bytes, str, str]] = []

    async def send_text(self, chat_id: str, text: str, reply_markup: dict | None = None, **_kw):
        self.texts.append((str(chat_id), text, reply_markup))
        return {"message_id": len(self.texts)}

    async def edit_text(self, chat_id: str, message_id: int, text: str, reply_markup: dict | None = None):
        self.edits.append((str(chat_id), message_id, text, reply_markup))
        return {"message_id": message_id}

    async def answer_callback(self, query_id: str, text: str = "", alert: bool = False):
        self.acks.append((query_id, text, alert))

    async def send_document(self, chat_id: str, filename: str, data: bytes | os.PathLike[str] | Path,
                            caption: str = "", content_type: str = "application/octet-stream", **_kw):
        raw = Path(data).read_bytes() if isinstance(data, os.PathLike) else data  # noqa: ASYNC240
        self.docs.append((str(chat_id), filename, raw, caption, content_type))
        return {"message_id": 200 + len(self.docs)}

    async def close(self):
        return None


def _make_config(data_dir: Path, *, with_telegram: bool = True) -> object:
    raw = {
        "data_dir": str(data_dir),
        "timezone": "UTC",
        "telegram": {
            "enabled": with_telegram,
            "token": "123456:ABCDEF_0123456789_abcdefghijklmnop" if with_telegram else "",
            "chat_ids": ["-1001234567890"] if with_telegram else [],
            "admin_ids": ["111"] if with_telegram else [],
            "commands": False,
        },
        "watches": [
            {
                "id": "embassy_site",
                "name": "سفارت آلمان <script>x</script>",
                "url": "https://example.org/ir-de/",
                "type": "page",
                "interval_seconds": 300,
            },
            {
                "id": "empty_site",
                "name": "سایت بدون دیتا",
                "url": "https://example.net/",
                "type": "page",
                "interval_seconds": 300,
            },
        ],
    }
    return parse_config(raw, data_dir)


def _seed_site_pages(m: Monitor) -> None:
    m.registry.sync_from_config()
    records = m.registry.records()
    m._by_id = {r.id: r.watch for r in records if r.watch is not None}
    m.store.touch_admin("111", "SuperAdmin")
    m.store.set_setting("miniapp_secret", "b" * 64)

    home_snap = Snapshot(
        lines=["Welcome line 1", "Alert <script>alert(1)</script> text"],
        links=[
            ("Visa Info", "https://example.org/ir-de/visa"),
            ("Evil JS", "javascript:alert(2)"),
        ],
        title="Home <script>boom()</script>",
        headings=["Main Section", "Main Section"],
    )
    sub1_snap = Snapshot(
        lines=["Appointment details"],
        links=[("Booking", "https://example.org/ir-de/book")],
        title="CON",
        headings=["Appointments"],
    )
    sub2_snap = Snapshot(
        lines=["Traversing test"],
        links=[],
        title='Bad:Name*With?Chars<>|"\\',
        headings=[""],
    )

    m.store.record_page(
        "embassy_site",
        "https://example.org/ir-de/",
        digest=home_snap.digest,
        snapshot=home_snap.to_json(),
        title=home_snap.title,
        engine="http",
        changed=True,
    )
    m.store.record_page(
        "embassy_site",
        "https://example.org/ir-de/con",
        digest=sub1_snap.digest,
        snapshot=sub1_snap.to_json(),
        title=sub1_snap.title,
        engine="http",
        changed=True,
    )
    m.store.record_page(
        "embassy_site",
        "https://example.org/ir-de/../../evil:file*name?",
        digest=sub2_snap.digest,
        snapshot=sub2_snap.to_json(),
        title=sub2_snap.title,
        engine="http",
        changed=False,
    )
    m.store.update_watch("embassy_site", last_ok=1700000100.0, last_crawl=1700000200.0)

    shot_dir = m.config.data_dir / "shots" / "embassy_site"
    shot_dir.mkdir(parents=True, exist_ok=True)
    (shot_dir / "latest.jpg").write_bytes(b"\xff\xd8\xff\xe0TESTJPEG\xff\xd9")


class Phase2ArchiveBuilderTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)

    async def asyncTearDown(self):
        self._tmp.cleanup()

    async def test_safe_slug_blocks_traversal_windows_chars_and_reserved_names(self):
        self.assertEqual(safe_slug("../../etc/passwd"), "etc-passwd")
        self.assertEqual(safe_slug("CON"), "p-con")
        self.assertEqual(safe_slug('a<>:"/\\|?*b'), "a-b")
        self.assertLessEqual(len(safe_slug("x" * 120)), 44)
        self.assertEqual(safe_slug("...///   "), "page")

    async def test_build_site_archive_structure_xss_safety_and_screenshot(self):
        cfg = _make_config(self.data_dir, with_telegram=False)
        m = Monitor(cfg, dry_run=True)
        try:
            _seed_site_pages(m)
            res = build_site_archive(
                m.store.path,
                self.data_dir,
                watch_id="embassy_site",
                watch_label="سفارت آلمان <script>x</script>",
                watch_url="https://example.org/ir-de/",
                tz=m.tz,
            )
            try:
                self.assertTrue(res.path.exists())
                self.assertEqual(res.page_count, 3)
                self.assertTrue(res.has_screenshot)
                self.assertTrue(res.filename.startswith("site-embassy_site-"))
                self.assertTrue(res.filename.endswith(".zip"))

                with zipfile.ZipFile(res.path, "r") as zf:
                    names = zf.namelist()
                    self.assertIn("manifest.json", names)
                    self.assertIn("index.html", names)
                    self.assertIn("pages/000-home.html", names)
                    self.assertIn("pages/000-home.md", names)
                    self.assertIn("screenshots/latest.jpg", names)
                    # Zip-Slip & Windows forbidden char checks on every entry
                    for name in names:
                        self.assertNotIn("..", name)
                        self.assertNotIn("\\", name)
                        for ch in '<>:"|?*':
                            self.assertNotIn(ch, name)

                    manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                    self.assertEqual(manifest["id"], "embassy_site")
                    self.assertEqual(manifest["page_count"], 3)
                    self.assertTrue(manifest["has_screenshot"])
                    self.assertEqual(manifest["pages"][0]["html_file"], "pages/000-home.html")
                    self.assertEqual(manifest["pages"][0]["md_file"], "pages/000-home.md")

                    # Offline XSS checks on index.html and home page
                    index_html = zf.read("index.html").decode("utf-8")
                    home_html = zf.read("pages/000-home.html").decode("utf-8")
                    home_md = zf.read("pages/000-home.md").decode("utf-8")
                    self.assertNotIn("<script>", index_html)
                    self.assertNotIn("<script>", home_html)
                    self.assertNotIn("href=\"javascript:", home_html.lower())
                    self.assertIn("&lt;script&gt;", home_html)
                    self.assertIn('href="https://example.org/ir-de/visa"', home_html)
                    self.assertIn("Welcome line 1", home_md)
                    self.assertIn("## Main Section", home_md)
                    self.assertEqual(zf.read("screenshots/latest.jpg"), b"\xff\xd8\xff\xe0TESTJPEG\xff\xd9")
            finally:
                res.path.unlink(missing_ok=True)
        finally:
            await m.close()

    async def test_build_site_archive_empty_site_raises_clear_persian_error(self):
        cfg = _make_config(self.data_dir, with_telegram=False)
        m = Monitor(cfg, dry_run=True)
        try:
            _seed_site_pages(m)
            with self.assertRaises(ArchiveEmptyError) as ctx:
                build_site_archive(
                    m.store.path,
                    self.data_dir,
                    watch_id="empty_site",
                    watch_label="سایت بدون دیتا",
                    watch_url="https://example.net/",
                    tz=m.tz,
                )
            self.assertIn("هنوز دیتایی", str(ctx.exception))
        finally:
            await m.close()


class Phase2MiniAppArchiveTests(AioHTTPTestCase):
    async def get_application(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        cfg = _make_config(self.data_dir, with_telegram=True)
        self.monitor = Monitor(cfg, dry_run=False)
        self.fake_tg = _FakeTelegram()
        self.monitor.notifier = self.fake_tg
        _seed_site_pages(self.monitor)
        self.token = make_admin_token(miniapp_secret(self.monitor.store), "111")
        app = web.Application()
        MiniApp(self.monitor).register_routes(app)
        return app

    async def tearDownAsync(self):
        await super().tearDownAsync()
        await self.monitor.close()
        self._tmp.cleanup()

    def _headers(self) -> dict[str, str]:
        return {"X-Admin-Token": self.token, "X-Requested-With": "XMLHttpRequest"}

    async def test_archive_metadata_streaming_download_scope_isolation_and_temp_cleanup(self):
        rec = self.monitor.registry.get(watch_id="embassy_site")
        empty_rec = self.monitor.registry.get(watch_id="empty_site")

        # 1. Empty site returns 422 with clear Persian message
        resp_empty = await self.client.get(f"/api/app/site/{empty_rec.key}/archive", headers=self._headers())
        self.assertEqual(resp_empty.status, 422)
        body_empty = await resp_empty.json()
        self.assertIn("هنوز دیتایی", body_empty["error"])

        # 2. Metadata endpoint issues scoped download URL
        resp_meta = await self.client.get(f"/api/app/site/{rec.key}/archive", headers=self._headers())
        self.assertEqual(resp_meta.status, 200)
        meta = await resp_meta.json()
        self.assertTrue(meta["ok"])
        self.assertEqual(meta["page_count"], 3)
        self.assertIn(f"/api/app/site/{rec.key}/archive/download?t=", meta["download_url"])

        # 3. Wrong scope token (export_watches or other watch) rejected with 403
        bad_scope_tok = make_download_token(miniapp_secret(self.monitor.store), "111", "export_watches")
        resp_bad1 = await self.client.get(f"/api/app/site/{rec.key}/archive/download?t={bad_scope_tok}")
        self.assertEqual(resp_bad1.status, 403)
        other_watch_tok = make_download_token(miniapp_secret(self.monitor.store), "111", "site_archive:empty_site")
        resp_bad2 = await self.client.get(f"/api/app/site/{rec.key}/archive/download?t={other_watch_tok}")
        self.assertEqual(resp_bad2.status, 403)

        # 4. Valid scoped token streams valid ZIP and deletes temp file in finally
        created_paths: list[Path] = []
        orig_build = build_site_archive

        def _spy_build(*args, **kwargs):
            r = orig_build(*args, **kwargs)
            created_paths.append(r.path)
            return r

        with mock.patch("webmonitor.miniapp.build_site_archive", side_effect=_spy_build):
            resp_dl = await self.client.get(meta["download_url"])
            self.assertEqual(resp_dl.status, 200)
            self.assertEqual(resp_dl.headers.get("Content-Type"), "application/zip")
            self.assertIn("attachment; filename=", resp_dl.headers.get("Content-Disposition", ""))
            self.assertEqual(resp_dl.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp_dl.headers.get("Cache-Control"), "private, no-store")
            zip_bytes = await resp_dl.read()

        self.assertEqual(len(created_paths), 1)
        self.assertFalse(created_paths[0].exists(), "Temp ZIP file must be removed after streaming")
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            self.assertIn("manifest.json", zf.namelist())
            self.assertIn("index.html", zf.namelist())

        # 5. POST /archive fallback sends ZIP to Telegram chat and cleans up temp file
        created_paths.clear()
        with mock.patch("webmonitor.miniapp.build_site_archive", side_effect=_spy_build):
            resp_post = await self.client.post(
                f"/api/app/site/{rec.key}/archive",
                headers=self._headers(),
                json={"send_to_chat": True},
            )
            self.assertEqual(resp_post.status, 200)
            post_body = await resp_post.json()
            self.assertTrue(post_body["ok"])
            self.assertTrue(post_body["sent_to_chat"])

        self.assertEqual(len(created_paths), 1)
        self.assertFalse(created_paths[0].exists())
        self.assertEqual(len(self.fake_tg.docs), 1)
        self.assertEqual(self.fake_tg.docs[0][4], "application/zip")

        # 6. Oversized archive (> 48MB limit) returns 413 and cleans up temp file
        created_paths.clear()
        with mock.patch("webmonitor.miniapp.TELEGRAM_MAX_ARCHIVE_BYTES", 10), \
             mock.patch("webmonitor.miniapp.build_site_archive", side_effect=_spy_build):
            resp_big = await self.client.post(
                f"/api/app/site/{rec.key}/archive",
                headers=self._headers(),
                json={"send_to_chat": True},
            )
            self.assertEqual(resp_big.status, 413)
        self.assertEqual(len(created_paths), 1)
        self.assertFalse(created_paths[0].exists())


class Phase2BotArchiveTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        cfg = _make_config(self.data_dir, with_telegram=True)
        self.monitor = Monitor(cfg, dry_run=False)
        _seed_site_pages(self.monitor)
        self.tg = _FakeTelegram()
        self.bot = AdminBot(self.monitor)
        self.bot.tg = self.tg

    async def asyncTearDown(self):
        await self.monitor.close()
        self._tmp.cleanup()

    async def _cb(self, data: str):
        cb = {
            "id": "q-zip",
            "from": {"id": 111, "first_name": "Admin"},
            "data": data,
            "message": {"message_id": 10, "chat": {"id": 111, "type": "private"}},
        }
        await self.bot._on_callback(cb)

    async def test_bot_zip_callback_sends_document_and_enforces_48mb_guard(self):
        rec = self.monitor.registry.get(watch_id="embassy_site")
        empty_rec = self.monitor.registry.get(watch_id="empty_site")

        # 1. Valid site -> sends ZIP document with Persian caption
        await self._cb(f"zip:{rec.key}")
        self.assertEqual(len(self.tg.docs), 1)
        chat_id, fname, payload, caption, ctype = self.tg.docs[0]
        self.assertEqual(chat_id, "111")
        self.assertTrue(fname.endswith(".zip"))
        self.assertEqual(ctype, "application/zip")
        self.assertIn("آرشیو کامل", caption)
        with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
            self.assertIn("manifest.json", zf.namelist())

        # 2. Empty site -> clear Persian info message, no extra document
        await self._cb(f"zip:{empty_rec.key}")
        self.assertEqual(len(self.tg.docs), 1)
        self.assertTrue(any("هنوز دیتایی" in t[1] for t in self.tg.texts))

        # 3. 48MB guard -> sends Persian size warning, no extra document
        with mock.patch("webmonitor.bot.TELEGRAM_MAX_ARCHIVE_BYTES", 10):
            await self._cb(f"zip:{rec.key}")
        self.assertEqual(len(self.tg.docs), 1)
        self.assertTrue(any("سقف ۴۸ مگابایت" in t[1] for t in self.tg.texts))


if __name__ == "__main__":
    unittest.main()
