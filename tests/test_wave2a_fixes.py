"""Regression tests for Wave 2A surgical fixes (BUG-001/002/004/006/008/009/010/012/015, DATA-001/002/003, PERF-001/002)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import aiohttp

from webmonitor import analyzer
from webmonitor.config import ConfigError, CrawlConfig, Proxy, Watch, parse_config
from webmonitor.engine import DIGESTABLE, Monitor
from webmonitor.extract import Snapshot, extract_headlines, page_snapshot, parse_html
from webmonitor.fetchers import BrowserFetcher, FetchError, FetchResult, HttpFetcher, _atomic_write_bytes
from webmonitor.netguard import GuardedResolver
from webmonitor.storage import Store


def _make_config(tmp: Path, **overrides):
    raw = {
        "timezone": "Asia/Tehran",
        "data_dir": str(tmp / "data"),
        "watches": [],
        **overrides,
    }
    return parse_config(raw, tmp / "monitor-config.json")


class TestBug001OpenChallengeOrder(unittest.IsolatedAsyncioTestCase):
    async def test_ensure_runs_before_active_increment_and_recovers_on_error(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            bf = BrowserFetcher(cfg)
            observed_active = []

            async def fake_ensure():
                observed_active.append(bf._active)
                raise FetchError("browser", "boom")

            bf._ensure = fake_ensure  # type: ignore[method-assign]
            w = Watch(id="w1", url="http://127.0.0.1:8080/test")
            with self.assertRaises(FetchError):
                await bf.open_challenge(w.url, w)

            self.assertEqual(observed_active, [0])
            self.assertEqual(bf._active, 0)
            self.assertEqual(bf._challenges_active, 0)
            self.assertFalse(bf._challenge_sem.locked())


class TestBug002And009AtomicTempFiles(unittest.TestCase):
    def test_atomic_write_bytes_cleans_up_temp_on_replace_failure(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "cookies" / "site.json"
            with mock.patch("webmonitor.fetchers.os.replace", side_effect=OSError("replace failed")):
                with self.assertRaises(OSError):
                    _atomic_write_bytes(target, b'{"a":1}', private=True)
            leftovers = list((Path(td) / "cookies").glob("*.tmp"))
            self.assertEqual(leftovers, [])
            self.assertFalse(target.exists())

    def test_save_shot_writes_atomically_without_leaving_tmp(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            mon = Monitor(cfg, dry_run=True)
            try:
                digest = mon._save_shot("s1", b"\xff\xd8\xff\xe0test-jpeg")
                shot_path = mon._shot_path("s1", digest)
                self.assertIsNotNone(shot_path)
                assert shot_path is not None
                self.assertEqual(shot_path.read_bytes(), b"\xff\xd8\xff\xe0test-jpeg")
                self.assertEqual(list(shot_path.parent.glob("*.tmp")), [])
            finally:
                mon.store.close()


class TestBug004HttpSocksCacheCap(unittest.IsolatedAsyncioTestCase):
    async def test_socks_cache_evicts_and_closes_oldest_sessions(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            hf = HttpFetcher(cfg)
            hf._MAX_SOCKS_SESSIONS = 3
            closed: list[str] = []

            class DummySession:
                def __init__(self, key: str):
                    self.key = key
                    self.closed = False

                async def close(self):
                    self.closed = True
                    closed.append(self.key)

            dummy_connector_mod = mock.MagicMock()
            dummy_connector_mod.ProxyConnector.from_url.side_effect = lambda u: u

            with mock.patch("webmonitor.fetchers.HAS_SOCKS", True), \
                 mock.patch.dict("sys.modules", {"aiohttp_socks": dummy_connector_mod}), \
                 mock.patch.object(hf, "_new_session", side_effect=lambda conn=None: DummySession(str(conn))):
                for i in range(5):
                    w = Watch(id=f"w{i}", url="https://example.com",
                              proxy=Proxy.parse(f"socks5://127.0.0.1:{1080 + i}", "proxy"))
                    hf._route(w)
                await asyncio.sleep(0.05)

            self.assertEqual(len(hf._socks), 3)
            self.assertEqual(len(closed), 2)
            self.assertIn("socks5://127.0.0.1:1080", closed)
            self.assertIn("socks5://127.0.0.1:1081", closed)
            await hf.close()


class TestBug006ConfigValidation(unittest.TestCase):
    def test_empty_optional_fields_and_miniapp_off_remain_valid(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td), miniapp_url="", heartbeat_url="", telegram={"proxy": ""})
            self.assertEqual(cfg.miniapp_url, "")
            self.assertEqual(cfg.heartbeat_url, "")
            self.assertIsNone(cfg.telegram.proxy)

            cfg_off = _make_config(Path(td), miniapp_url="off")
            self.assertEqual(cfg_off.miniapp_url, "off")

    def test_invalid_urls_and_telegram_proxy_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ConfigError):
                _make_config(Path(td), miniapp_url="https://")
            with self.assertRaises(ConfigError):
                _make_config(Path(td), heartbeat_url="https://")
            with self.assertRaises(ConfigError):
                _make_config(Path(td), heartbeat_url="off")
            with self.assertRaises(ConfigError):
                _make_config(Path(td), telegram={"proxy": "ftp://127.0.0.1:21"})
            with self.assertRaises(ConfigError):
                _make_config(Path(td), telegram={"proxy": "http://"})

            cfg_ok = _make_config(
                Path(td),
                miniapp_url="https://panel.example.com/",
                heartbeat_url="https://hc-ping.com/abc",
                telegram={"proxy": "socks5://127.0.0.1:1080"},
            )
            self.assertEqual(cfg_ok.miniapp_url, "https://panel.example.com")
            self.assertEqual(cfg_ok.heartbeat_url, "https://hc-ping.com/abc")
            self.assertEqual(cfg_ok.telegram.proxy, "socks5://127.0.0.1:1080")


class TestBug008AndData001002StorageAndCleanup(unittest.IsolatedAsyncioTestCase):
    async def test_remove_watch_clears_timeout_hits_and_in_memory_dicts(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            mon = Monitor(cfg, dry_run=True)
            try:
                mon.store.set_setting("timeout_hits:w1", "3")
                mon._stats["w1"]["changes"] = 5
                mon._drift["w1"] = {"level": "major"}
                mon._suggestions["w1"] = {"selector": "#main"}
                mon._task_stats["watch:w1"] = {"restarts": 1}
                mon._task_stats["crawl:w1"] = {"restarts": 2}
                mon._crash_alerts["watch:w1"] = 123.0

                await mon.remove_watch("w1")

                self.assertEqual(mon.store.get_setting("timeout_hits:w1", ""), "")
                self.assertNotIn("w1", mon._stats)
                self.assertNotIn("w1", mon._drift)
                self.assertNotIn("w1", mon._suggestions)
                self.assertNotIn("watch:w1", mon._task_stats)
                self.assertNotIn("crawl:w1", mon._task_stats)
                self.assertNotIn("watch:w1", mon._crash_alerts)
            finally:
                await mon.close()

    def test_store_busy_timeout_index_backup_cleanup_and_prune(self):
        with tempfile.TemporaryDirectory() as td:
            store = Store(Path(td) / "monitor.db")
            try:
                busy = store.conn.execute("PRAGMA busy_timeout").fetchone()[0]
                self.assertEqual(busy, 30000)

                indexes = {
                    r[1] for r in store.conn.execute("PRAGMA index_list(events)").fetchall()
                }
                self.assertIn("events_created", indexes)

                # DATA-001: partial backup file removed on VACUUM INTO failure
                bdir = Path(td) / "backups"
                bdir.mkdir(parents=True, exist_ok=True)
                real_connect = sqlite3.connect

                class FailingConn:
                    def execute(self, sql, params=()):
                        if "VACUUM INTO" in sql and params:
                            Path(params[0]).write_bytes(b"partial")
                            raise sqlite3.OperationalError("disk full")
                        return None

                    def close(self):
                        pass

                with mock.patch("webmonitor.storage.sqlite3.connect", return_value=FailingConn()):
                    with self.assertRaises(sqlite3.OperationalError):
                        store.backup(bdir)
                self.assertEqual(list(bdir.glob("monitor-*.db")), [])

                # DATA-002: prune executes cleanly with wal_checkpoint(PASSIVE)
                store.add_event("w1", "https://example.com", "change", "old", {}, status="sent")
                store.prune(30)
            finally:
                store.close()


class TestBug010PingGuardedResolver(unittest.IsolatedAsyncioTestCase):
    async def test_ping_uses_guarded_resolver_connector(self):
        captured_connectors = []

        class FakeResp:
            status = 200
            headers: dict = {}
            url = "https://example.com/ping"

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        class FakeSession:
            def __init__(self, *args, connector=None, **kwargs):
                captured_connectors.append(connector)

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            def get(self, url, allow_redirects=False):
                return FakeResp()

        with mock.patch("webmonitor.engine.is_public_host", new=mock.AsyncMock(return_value=True)), \
             mock.patch("webmonitor.engine.ensure_public_url", new=mock.AsyncMock(return_value=None)), \
             mock.patch("webmonitor.engine.aiohttp.ClientSession", side_effect=FakeSession):
            ok = await Monitor._ping("https://example.com/ping")

        self.assertTrue(ok)
        self.assertEqual(len(captured_connectors), 1)
        self.assertIsInstance(captured_connectors[0]._resolver, GuardedResolver)
        await captured_connectors[0].close()


class TestBug012SolvingLockTimeout(unittest.IsolatedAsyncioTestCase):
    async def test_solve_challenge_closes_even_when_solving_lock_is_stuck(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td), challenge_ttl_seconds=10)
            mon = Monitor(cfg, dry_run=True)
            try:
                closed = False

                class FakeCB:
                    async def frame(self):
                        return b""

                    async def click(self, x, y):
                        pass

                    async def type(self, text):
                        pass

                    async def key(self, name):
                        pass

                    async def click_turnstile(self):
                        return False

                    async def current_html(self):
                        return ""

                    async def done(self):
                        return b"{}"

                    async def close(self):
                        nonlocal closed
                        closed = True

                w = Watch(id="w1", url="https://example.com")
                mon._challenge_ready = True
                mon.browser.unavailable = None
                mon.browser.open_challenge = mock.AsyncMock(return_value=FakeCB())  # type: ignore[method-assign]
                mon._notify_challenge = mock.AsyncMock()  # type: ignore[method-assign]

                orig_create = mon.challenge.create

                def create_and_jam(*args, **kwargs):
                    sess = orig_create(*args, **kwargs)
                    # Hold solving_lock indefinitely, then immediately trigger cancel
                    asyncio.get_running_loop().create_task(sess.solving_lock.acquire())
                    asyncio.get_running_loop().call_later(0.05, lambda: asyncio.create_task(mon.challenge.cancel(sess.token)))
                    return sess

                mon.challenge.create = create_and_jam  # type: ignore[method-assign]
                # Speed up the wait_for timeout specifically for solving_lock.acquire()
                real_wait_for = asyncio.wait_for

                async def fast_wait_for(aw, timeout=None):
                    if timeout == 2.5:
                        return await real_wait_for(aw, timeout=0.05)
                    return await real_wait_for(aw, timeout=timeout)

                with mock.patch("webmonitor.engine.asyncio.wait_for", side_effect=fast_wait_for):
                    solved = await mon._maybe_solve_challenge(w, w.url)

                self.assertFalse(solved)
                self.assertTrue(closed)
            finally:
                await mon.close()


class TestBug015RegistryLock(unittest.IsolatedAsyncioTestCase):
    async def test_concurrent_registry_mutations_serialize_without_deadlock(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            mon = Monitor(cfg, dry_run=True)
            try:
                rec = mon.registry.add({"name": "Site A", "url": "https://example.com/a"}, created_by="test")
                await mon.apply_watch(rec.watch)

                active_inside = 0
                max_concurrent = 0
                orig_apply = mon.apply_watch

                async def tracked_apply(w):
                    nonlocal active_inside, max_concurrent
                    active_inside += 1
                    max_concurrent = max(max_concurrent, active_inside)
                    await asyncio.sleep(0.02)
                    try:
                        return await orig_apply(w)
                    finally:
                        active_inside -= 1

                mon.apply_watch = tracked_apply  # type: ignore[method-assign]

                async def mutate(idx: int):
                    async with mon._registry_lock:
                        r = mon.registry.get(key=rec.key)
                        updated = mon.registry.update(rec.key, dict(r.spec, name=f"Site {idx}"))
                        await mon.apply_watch(updated.watch)

                await asyncio.wait_for(asyncio.gather(*(mutate(i) for i in range(6))), timeout=5.0)
                self.assertEqual(max_concurrent, 1)
                self.assertTrue(mon.registry.get(key=rec.key).label.startswith("Site "))
            finally:
                await mon.close()


class TestData003LazyCrawlSnapshots(unittest.IsolatedAsyncioTestCase):
    async def test_crawl_uses_lazy_snapshot_only_when_digest_changes(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_config(Path(td))
            mon = Monitor(cfg, dry_run=True)
            mon.crawl_jitter_range = (0.0, 0.0)
            try:
                w = Watch(
                    id="emb",
                    url="https://example.com/",
                    crawl=CrawlConfig(max_pages=10, max_depth=1, concurrency=2),
                )
                pages = {
                    "https://example.com/": "<html><body><a href='/p1'>P1</a><a href='/p2'>P2</a></body></html>",
                    "https://example.com/p1": "<html><body><h1>Page 1</h1><p>Initial text alpha</p></body></html>",
                    "https://example.com/p2": "<html><body><h1>Page 2</h1><p>Stable text beta</p></body></html>",
                }

                async def fake_fetch(target, url, candidate, conditional=None):
                    html = pages[url]
                    return FetchResult(url, url, 200, "text/html", html, html.encode(), "http")

                mon._fetch = fake_fetch  # type: ignore[method-assign]
                mon._root_links["emb"] = [("P1", "https://example.com/p1"), ("P2", "https://example.com/p2")]

                # First crawl builds baseline
                res1 = await mon.crawl(w)
                self.assertIn("2 checked", res1)

                # Modify ONLY p1; p2 stays unchanged
                pages["https://example.com/p1"] = "<html><body><h1>Page 1</h1><p>Updated text gamma</p></body></html>"

                get_page_calls: list[str] = []
                real_get_page = mon.store.get_page

                def spy_get_page(wid, url):
                    get_page_calls.append(url)
                    return real_get_page(wid, url)

                with mock.patch.object(mon.store, "page_rows", side_effect=AssertionError("crawl must not call page_rows")), \
                     mock.patch.object(mon.store, "get_page", side_effect=spy_get_page):
                    res2 = await mon.crawl(w)

                self.assertIn("1 changed", res2)
                # Only the changed page (/p1) triggered lazy snapshot fetch; unchanged /p2 did not!
                self.assertEqual(get_page_calls, ["https://example.com/p1"])
                events = mon.store.recent_events("emb", 5)
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]["url"], "https://example.com/p1")
            finally:
                await mon.close()


class TestPerf001AndPerf002(unittest.TestCase):
    def test_build_analysis_parses_html_once_with_identical_output(self):
        html = (
            "<html><head><title>News Portal</title></head><body>"
            "<nav><a href='/home'>Home</a></nav>"
            "<main id='content'>"
            + "".join(
                f"<article><h2><a href='https://news.example.com/story-{i}'>Breaking headline number {i} today</a></h2>"
                f"<p>Detailed paragraph content for story number {i} with enough words to be counted.</p></article>"
                for i in range(1, 18)
            )
            + "</main></body></html>"
        )
        res = FetchResult(
            "https://news.example.com/", "https://news.example.com/", 200, "text/html",
            html, html.encode("utf-8"), "http",
        )
        # Reference values from fresh parses
        ref_body_len = page_snapshot(parse_html(html, res.final_url), res.final_url).text_length
        ref_headlines = len(extract_headlines(parse_html(html, res.final_url), res.final_url))

        with mock.patch("webmonitor.analyzer.parse_html", wraps=parse_html) as spy_parse:
            analysis = analyzer.build_analysis(res.url, {"http": res}, [])

        self.assertEqual(spy_parse.call_count, 1)
        self.assertEqual(analysis.body_length, ref_body_len)
        self.assertEqual(analysis.headlines, ref_headlines)
        self.assertTrue(analysis.newsy)

    def test_last_events_by_watch_matches_last_event_and_avoids_n_plus_1(self):
        with tempfile.TemporaryDirectory() as td:
            store = Store(Path(td) / "monitor.db")
            try:
                store.add_event("w1", "https://a.test", "change", "first w1", {}, status="sent")
                store.add_event("w1", "https://a.test", "error", "err w1", {}, status="sent")
                store.add_event("w1", "https://a.test", "new_items", "second w1", {}, status="sent")
                store.add_event("w2", "https://b.test", "file", "file w2", {}, status="sent")
                store.add_event("w3", "https://c.test", "error", "only error", {}, status="sent")

                grouped = store.last_events_by_watch(DIGESTABLE)
                self.assertEqual(set(grouped.keys()), {"w1", "w2"})
                self.assertEqual(grouped["w1"]["id"], store.last_event("w1", DIGESTABLE)["id"])
                self.assertEqual(grouped["w1"]["summary"], "second w1")
                self.assertEqual(grouped["w2"]["id"], store.last_event("w2", DIGESTABLE)["id"])
                self.assertIsNone(store.last_event("w3", DIGESTABLE))
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
