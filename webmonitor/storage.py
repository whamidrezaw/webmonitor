"""SQLite state: page snapshots, seen items, per-watch health and the notification outbox.

Every detected change is written as an event in the *same transaction* as the
new snapshot (outbox pattern). Events stay "pending" until Telegram confirms
delivery, so a network outage or a crash can delay a notification but never
lose it.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections import Counter
from pathlib import Path

from .util import match_key

SCHEMA = """
CREATE TABLE IF NOT EXISTS pages (
    watch_id      TEXT NOT NULL,
    url           TEXT NOT NULL,
    kind          TEXT NOT NULL DEFAULT 'page',
    digest        TEXT,
    snapshot      TEXT,
    title         TEXT,
    engine        TEXT,
    fingerprint   TEXT,
    etag          TEXT,
    last_modified TEXT,
    size          INTEGER,
    first_seen    REAL NOT NULL,
    last_seen     REAL,
    last_changed  REAL,
    fail_count    INTEGER NOT NULL DEFAULT 0,
    initial_snapshot TEXT,
    initial_seen  REAL,
    PRIMARY KEY (watch_id, url)
);
CREATE TABLE IF NOT EXISTS seen_items (
    watch_id   TEXT NOT NULL,
    item_id    TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL,
    PRIMARY KEY (watch_id, item_id)
);
CREATE TABLE IF NOT EXISTS watch_state (
    watch_id           TEXT PRIMARY KEY,
    engine             TEXT,
    fingerprint        TEXT,
    crawl_fingerprint  TEXT,
    consecutive_errors INTEGER NOT NULL DEFAULT 0,
    first_error_at     REAL,
    last_error         TEXT,
    alerted            INTEGER NOT NULL DEFAULT 0,
    last_ok            REAL,
    last_check         REAL,
    last_crawl         REAL,
    last_notified      REAL,
    route              TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    watch_id     TEXT NOT NULL,
    url          TEXT,
    kind         TEXT NOT NULL,
    created      REAL NOT NULL,
    summary      TEXT,
    payload      TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',
    attempts     INTEGER NOT NULL DEFAULT 0,
    next_attempt REAL NOT NULL DEFAULT 0,
    progress     TEXT,
    sent_at      REAL,
    last_error   TEXT
);
CREATE INDEX IF NOT EXISTS events_pending ON events(status, next_attempt);
CREATE INDEX IF NOT EXISTS events_watch ON events(watch_id, created);
CREATE INDEX IF NOT EXISTS events_created ON events(created);
CREATE TABLE IF NOT EXISTS watches (
    key         INTEGER PRIMARY KEY AUTOINCREMENT,
    watch_id    TEXT NOT NULL UNIQUE,
    spec        TEXT NOT NULL,
    origin      TEXT NOT NULL DEFAULT 'bot',
    config_hash TEXT,
    deleted     INTEGER NOT NULL DEFAULT 0,
    created     REAL NOT NULL,
    updated     REAL NOT NULL,
    created_by  TEXT
);
CREATE TABLE IF NOT EXISTS admins (
    user_id    TEXT PRIMARY KEY,
    name       TEXT,
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS users (
    user_id       TEXT PRIMARY KEY,
    username      TEXT NOT NULL DEFAULT '',
    name          TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL DEFAULT 'user',
    plan          TEXT NOT NULL DEFAULT 'free',
    status        TEXT NOT NULL DEFAULT 'pending',
    max_watches   INTEGER,
    max_subpages  INTEGER,
    min_interval  INTEGER,
    allow_browser INTEGER,
    allow_proxy   INTEGER,
    allow_ai      INTEGER,
    created       REAL NOT NULL,
    last_seen     REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS user_channels (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id    TEXT NOT NULL,
    chat_id     TEXT NOT NULL UNIQUE,
    title       TEXT NOT NULL DEFAULT '',
    chat_type   TEXT NOT NULL DEFAULT 'channel',
    verified_at REAL NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    last_error  TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS user_settings (
    owner_id TEXT NOT NULL,
    key      TEXT NOT NULL,
    value    TEXT NOT NULL,
    PRIMARY KEY (owner_id, key)
);
CREATE TABLE IF NOT EXISTS invite_codes (
    code       TEXT PRIMARY KEY,
    plan       TEXT NOT NULL DEFAULT 'free',
    max_uses   INTEGER NOT NULL DEFAULT 1,
    used_count INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT '',
    expires_at REAL,
    created    REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_analyses (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id      TEXT NOT NULL,
    source_kind   TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    fingerprint   TEXT NOT NULL DEFAULT '',
    title         TEXT NOT NULL,
    model         TEXT NOT NULL,
    markdown      TEXT NOT NULL,
    telegram_html TEXT NOT NULL,
    truncated     INTEGER NOT NULL DEFAULT 0,
    meta_json     TEXT NOT NULL DEFAULT '{}',
    created       REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ai_analyses_owner_src ON ai_analyses(owner_id, source_kind, source_id, created DESC);
"""

_WATCH_COLUMNS = {
    "engine", "fingerprint", "crawl_fingerprint", "consecutive_errors", "first_error_at", "last_error",
    "alerted", "last_ok", "last_check", "last_crawl", "last_notified", "route",
}
_USER_UPDATABLE_COLUMNS = {
    "username", "name", "role", "plan", "status",
    "max_watches", "max_subpages", "min_interval", "allow_browser", "allow_proxy", "allow_ai", "last_seen",
}
_USER_OVERRIDE_COLUMNS = ("max_watches", "max_subpages", "min_interval", "allow_browser", "allow_proxy", "allow_ai")
_UNSET = object()
# Columns added after the first release: (table, column, type) — added to older databases on start.
_MIGRATIONS = (
    ("watch_state", "route", "TEXT"),
    ("watches", "owner_id", "TEXT NOT NULL DEFAULT ''"),
    ("watches", "target_chat_id", "TEXT NOT NULL DEFAULT ''"),
    ("events", "owner_id", "TEXT NOT NULL DEFAULT ''"),
    ("users", "allow_ai", "INTEGER"),
    ("pages", "initial_snapshot", "TEXT"),
    ("pages", "initial_seen", "REAL"),
)
_POST_MIGRATION_INDEXES = (
    "CREATE INDEX IF NOT EXISTS watches_owner ON watches(owner_id, deleted)",
    "CREATE INDEX IF NOT EXISTS events_owner_created ON events(owner_id, created)",
    "CREATE INDEX IF NOT EXISTS user_channels_owner ON user_channels(owner_id)",
)
_WATCH_SETTING_PREFIXES = (
    "rate_limit_since:", "rate_limit_notified:", "timeout:", "timeout_hits:", "exit_ip:", "challenge_cooldown:", "tip:",
)
_SEARCHABLE_KINDS = ("change", "changed", "new_items", "items", "crawl", "new_page", "removed_page", "file")

Event = tuple  # (kind, summary, payload: dict, status)


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(path), timeout=30, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=30000")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)
        for table, column, kind in _MIGRATIONS:
            columns = {row[1] for row in self.conn.execute(f"PRAGMA table_info({table})")}
            if column not in columns:
                with self.conn:
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
        with self.conn:
            for idx_sql in _POST_MIGRATION_INDEXES:
                self.conn.execute(idx_sql)
            self.conn.execute(
                "UPDATE pages SET initial_snapshot = snapshot, "
                "initial_seen = COALESCE(first_seen, last_changed, last_seen) "
                "WHERE (initial_snapshot IS NULL OR initial_snapshot = '') "
                "AND snapshot IS NOT NULL AND snapshot != ''"
            )

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # ------------------------------------------------------------------ events

    def _insert_event(self, watch_id: str, url: str | None, event: Event, *, owner_id: str | None = None) -> int:
        kind, summary, payload, status = event
        now = time.time()
        resolved_owner = owner_id
        if resolved_owner is None:
            row = self.conn.execute("SELECT owner_id FROM watches WHERE watch_id = ?", (watch_id,)).fetchone()
            resolved_owner = str(row[0] or "") if row else ""
        cur = self.conn.execute(
            "INSERT INTO events (watch_id, url, kind, created, summary, payload, status, sent_at, owner_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (watch_id, url, kind, now, summary, json.dumps(payload, ensure_ascii=False), status,
             None if status == "pending" else now, str(resolved_owner or "")),
        )
        return cur.lastrowid

    def add_event(self, watch_id: str, url: str | None, kind: str, summary: str, payload: dict,
                  status: str = "pending", *, owner_id: str | None = None) -> int:
        with self._lock, self.conn:
            return self._insert_event(watch_id, url, (kind, summary, payload, status), owner_id=owner_id)

    def pending_events(self, now: float | None = None) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(
                "SELECT * FROM events WHERE status = 'pending' AND next_attempt <= ? ORDER BY id",
                (now if now is not None else time.time(),),
            ).fetchall()

    def pending_count(self) -> int:
        with self._lock:
            return self.conn.execute("SELECT COUNT(*) FROM events WHERE status = 'pending'").fetchone()[0]

    def clear_pending_events(self, watch_id: str | None = None) -> int:
        """Cancel pending events in the outbox (all or for a specific watch) so they are not sent."""
        now = time.time()
        with self._lock, self.conn:
            if watch_id:
                cur = self.conn.execute(
                    "UPDATE events SET status = 'filtered', sent_at = ?, last_error = 'cleared by admin' "
                    "WHERE status = 'pending' AND watch_id = ?",
                    (now, watch_id),
                )
            else:
                cur = self.conn.execute(
                    "UPDATE events SET status = 'filtered', sent_at = ?, last_error = 'cleared by admin' "
                    "WHERE status = 'pending'",
                    (now,),
                )
            return cur.rowcount

    def set_event_progress(self, event_id: int, progress: list[str]) -> None:
        with self._lock, self.conn:
            self.conn.execute("UPDATE events SET progress = ? WHERE id = ?", (json.dumps(progress), event_id))

    def mark_events_sent(self, event_ids: list[int]) -> None:
        now = time.time()
        with self._lock, self.conn:
            self.conn.executemany(
                "UPDATE events SET status = 'sent', sent_at = ?, last_error = NULL WHERE id = ?",
                [(now, event_id) for event_id in event_ids],
            )

    def finish_events(self, event_ids: list[int], status: str, error: str) -> None:
        """Close events that cannot (or need not) be retried: status 'sent' or 'failed'."""
        now = time.time()
        with self._lock, self.conn:
            self.conn.executemany(
                "UPDATE events SET status = ?, sent_at = ?, last_error = ? WHERE id = ?",
                [(status, now, error[:500], event_id) for event_id in event_ids],
            )

    def mark_event_retry(self, event_id: int, attempts: int, next_attempt: float, error: str) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                "UPDATE events SET attempts = ?, next_attempt = ?, last_error = ? WHERE id = ?",
                (attempts, next_attempt, error[:500], event_id),
            )

    def recent_events(self, watch_id: str | None = None, limit: int = 20, kinds=None,
                      *, owner_id: str | None = None) -> list[sqlite3.Row]:
        lim = max(1, min(5000, int(limit)))
        kind_list = list(kinds) if kinds else []
        clauses: list[str] = []
        params: list = []
        if watch_id:
            clauses.append("watch_id = ?")
            params.append(watch_id)
        if owner_id is not None:
            clauses.append("owner_id = ?")
            params.append(str(owner_id))
        if kind_list:
            marks = ",".join("?" * len(kind_list))
            clauses.append(f"kind IN ({marks})")
            params.extend(kind_list)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            return self.conn.execute(
                f"SELECT * FROM events{where} ORDER BY id DESC LIMIT ?", (*params, lim)  # noqa: S608
            ).fetchall()

    def last_event(self, watch_id: str, kinds) -> sqlite3.Row | None:
        kinds = list(kinds)
        if not kinds:
            return None
        marks = ",".join("?" * len(kinds))
        with self._lock:
            return self.conn.execute(
                f"SELECT * FROM events WHERE watch_id = ? AND kind IN ({marks}) ORDER BY id DESC LIMIT 1",  # noqa: S608
                (watch_id, *kinds),
            ).fetchone()

    def last_events_by_watch(self, kinds) -> dict[str, sqlite3.Row]:
        """Return the newest event per watch_id matching ``kinds`` in a single query."""
        kinds = list(kinds)
        if not kinds:
            return {}
        marks = ",".join("?" * len(kinds))
        with self._lock:
            rows = self.conn.execute(
                f"SELECT e.* FROM events e "  # noqa: S608
                f"INNER JOIN (SELECT watch_id, MAX(id) AS max_id FROM events WHERE kind IN ({marks}) GROUP BY watch_id) m "
                f"ON e.id = m.max_id",
                kinds,
            ).fetchall()
        return {row["watch_id"]: row for row in rows}

    def get_event(self, event_id: int, *, owner_id: str | None = None) -> sqlite3.Row | None:
        with self._lock:
            if owner_id is not None:
                return self.conn.execute(
                    "SELECT * FROM events WHERE id = ? AND owner_id = ?", (event_id, str(owner_id))
                ).fetchone()
            return self.conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()

    def count_events(self, watch_id: str, kinds, since: float) -> int:
        kinds = list(kinds)
        if not kinds:
            return 0
        marks = ",".join("?" * len(kinds))
        with self._lock:
            return self.conn.execute(
                f"SELECT COUNT(*) FROM events WHERE watch_id = ? AND kind IN ({marks}) AND created >= ?",  # noqa: S608
                (watch_id, *kinds, since)).fetchone()[0]

    def event_counts_since(self, since: float) -> dict[str, Counter]:
        counts: dict[str, Counter] = {}
        with self._lock:
            rows = self.conn.execute(
                "SELECT watch_id, kind, COUNT(*) AS n FROM events WHERE created >= ? GROUP BY watch_id, kind", (since,)
            ).fetchall()
        for row in rows:
            counts.setdefault(row["watch_id"], Counter())[row["kind"]] = row["n"]
        return counts

    def daily_activity(self, days: int = 7, watch_id: str | None = None, now: float | None = None,
                       *, owner_id: str | None = None) -> list[dict]:
        """Return oldest-to-newest 24h buckets of change and error counts over the past ``days`` days."""
        n_days = max(1, min(30, int(days)))
        cur = now if now is not None else time.time()
        since = cur - n_days * 86400
        buckets = [{"slot": i, "changes": 0, "errors": 0} for i in range(n_days)]
        clauses = ["created >= ?"]
        params: list = [since]
        if watch_id:
            clauses.append("watch_id = ?")
            params.append(watch_id)
        if owner_id is not None:
            clauses.append("owner_id = ?")
            params.append(str(owner_id))
        where = " AND ".join(clauses)
        with self._lock:
            rows = self.conn.execute(f"SELECT kind, created FROM events WHERE {where}", params).fetchall()  # noqa: S608
        for row in rows:
            age_days = int(max(0.0, cur - float(row["created"])) // 86400)
            idx = (n_days - 1) - min(n_days - 1, age_days)
            kind = row["kind"]
            if kind in _SEARCHABLE_KINDS:
                buckets[idx]["changes"] += 1
            elif kind == "error":
                buckets[idx]["errors"] += 1
        return buckets

    def search_events(self, query: str, limit: int = 20, max_scan: int = 400,
                      *, owner_id: str | None = None) -> list[sqlite3.Row]:
        """Thread-safe bounded search across recent change events (handles Persian/Unicode & SQL wildcards)."""
        q_norm = match_key((query or "").strip()).strip()
        if not q_norm:
            return []
        marks = ",".join("?" * len(_SEARCHABLE_KINDS))
        clauses = [f"kind IN ({marks})"]
        params: list = [*_SEARCHABLE_KINDS]
        if owner_id is not None:
            clauses.append("owner_id = ?")
            params.append(str(owner_id))
        where = " AND ".join(clauses)
        with self._lock:
            rows = self.conn.execute(
                f"SELECT id, watch_id, url, kind, created, summary, payload, status, owner_id FROM events "  # noqa: S608
                f"WHERE {where} ORDER BY id DESC LIMIT ?",
                (*params, max(1, int(max_scan))),
            ).fetchall()
        matches: list[sqlite3.Row] = []
        for row in rows:
            summary = match_key(row["summary"] or "")
            if q_norm in summary or q_norm in match_key(row["payload"] or ""):
                matches.append(row)
                if len(matches) >= limit:
                    break
        return matches

    # ------------------------------------------------------------------ pages

    def get_page(self, watch_id: str, url: str) -> sqlite3.Row | None:
        with self._lock:
            return self.conn.execute("SELECT * FROM pages WHERE watch_id = ? AND url = ?", (watch_id, url)).fetchone()

    def page_rows(self, watch_id: str) -> dict[str, sqlite3.Row]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM pages WHERE watch_id = ?", (watch_id,)).fetchall()
        return {row["url"]: row for row in rows}

    def page_metadata(self, watch_id: str) -> dict[str, sqlite3.Row]:
        """Lightweight page rows for crawling without loading snapshot JSON blobs into RAM."""
        with self._lock:
            rows = self.conn.execute(
                "SELECT watch_id, url, kind, digest, (snapshot IS NOT NULL AND snapshot != '') AS has_snapshot, "
                "title, engine, fingerprint, etag, last_modified, size, first_seen, last_seen, last_changed, fail_count "
                "FROM pages WHERE watch_id = ?",
                (watch_id,),
            ).fetchall()
        return {row["url"]: row for row in rows}

    def page_counts(self) -> dict[str, int]:
        """Count tracked pages per watch without loading snapshot blobs."""
        with self._lock:
            rows = self.conn.execute("SELECT watch_id, COUNT(*) AS n FROM pages GROUP BY watch_id").fetchall()
        return {row["watch_id"]: row["n"] for row in rows}

    def page_count_for(self, watch_id: str) -> int:
        """Count tracked pages for one watch without loading snapshot blobs."""
        with self._lock:
            row = self.conn.execute("SELECT COUNT(*) FROM pages WHERE watch_id = ?", (watch_id,)).fetchone()
        return int(row[0] or 0) if row else 0

    def page_summaries(self, watch_id: str, limit: int = 80) -> list[sqlite3.Row]:
        """Return lightweight metadata for subpages of a watch without loading large snapshot blobs."""
        with self._lock:
            return self.conn.execute(
                "SELECT url, title, engine, last_seen, last_changed FROM pages "
                "WHERE watch_id = ? ORDER BY last_changed DESC, last_seen DESC LIMIT ?",
                (watch_id, limit),
            ).fetchall()

    def page_urls(self, watch_id: str) -> set[str]:
        with self._lock:
            return {r[0] for r in self.conn.execute("SELECT url FROM pages WHERE watch_id = ?", (watch_id,)).fetchall()}

    def record_page(self, watch_id: str, url: str, *, kind: str = "page", digest: str | None = None,
                    snapshot: str | None = None, title: str | None = None, engine: str | None = None,
                    fingerprint: str | None = None, etag: str | None = None, last_modified: str | None = None,
                    size: int | None = None, changed: bool = False, event: Event | None = None,
                    reanchor_initial: bool = False) -> int | None:
        """Upsert a page snapshot and (atomically) queue its change event. Returns inserted event id if any."""
        now = time.time()
        ev_id: int | None = None
        init_snap = snapshot if snapshot else None
        init_ts = now if init_snap is not None else None
        reanchor_flag = 1 if reanchor_initial else 0
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO pages (watch_id, url, kind, digest, snapshot, title, engine, fingerprint, etag,
                                   last_modified, size, first_seen, last_seen, last_changed, fail_count,
                                   initial_snapshot, initial_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                ON CONFLICT(watch_id, url) DO UPDATE SET
                    kind = excluded.kind, digest = excluded.digest, snapshot = excluded.snapshot,
                    title = excluded.title, engine = excluded.engine, fingerprint = excluded.fingerprint,
                    etag = excluded.etag, last_modified = excluded.last_modified, size = excluded.size,
                    last_seen = excluded.last_seen,
                    last_changed = CASE WHEN ? THEN excluded.last_seen ELSE pages.last_changed END,
                    fail_count = 0,
                    initial_snapshot = CASE
                        WHEN ? OR pages.initial_snapshot IS NULL OR pages.initial_snapshot = ''
                        THEN COALESCE(excluded.snapshot, pages.initial_snapshot)
                        ELSE pages.initial_snapshot
                    END,
                    initial_seen = CASE
                        WHEN ? OR pages.initial_snapshot IS NULL OR pages.initial_snapshot = ''
                        THEN CASE WHEN excluded.snapshot IS NOT NULL AND excluded.snapshot != '' THEN excluded.last_seen ELSE pages.initial_seen END
                        ELSE COALESCE(pages.initial_seen, pages.first_seen, excluded.last_seen)
                    END
                """,
                (watch_id, url, kind, digest, snapshot, title, engine, fingerprint, etag, last_modified, size,
                 now, now, now if changed else None, init_snap, init_ts,
                 1 if changed else 0, reanchor_flag, reanchor_flag),
            )
            if event is not None:
                ev_id = self._insert_event(watch_id, url, event)
        return ev_id

    def reanchor_watch_initial(self, watch_id: str) -> int:
        """Pin each stored page's current snapshot as its new initial baseline without clearing history."""
        now = time.time()
        with self._lock, self.conn:
            cur = self.conn.execute(
                "UPDATE pages SET initial_snapshot = snapshot, initial_seen = ? "
                "WHERE watch_id = ? AND snapshot IS NOT NULL AND snapshot != ''",
                (now, watch_id),
            )
            return max(0, cur.rowcount or 0)

    def watch_initial_seen(self, watch_id: str, primary_url: str = "") -> float | None:
        """Timestamp of the pinned initial baseline for a watch (primary URL first, else earliest page)."""
        with self._lock:
            if primary_url:
                row = self.conn.execute(
                    "SELECT COALESCE(initial_seen, first_seen) FROM pages WHERE watch_id = ? AND url = ?",
                    (watch_id, primary_url),
                ).fetchone()
                if row and row[0]:
                    return float(row[0])
            row = self.conn.execute(
                "SELECT MIN(COALESCE(initial_seen, first_seen)) FROM pages "
                "WHERE watch_id = ? AND snapshot IS NOT NULL AND snapshot != ''",
                (watch_id,),
            ).fetchone()
            return float(row[0]) if row and row[0] else None

    def touch_page(self, watch_id: str, url: str, etag: str | None = None, last_modified: str | None = None) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                "UPDATE pages SET last_seen = ?, fail_count = 0, etag = COALESCE(?, etag), "
                "last_modified = COALESCE(?, last_modified) WHERE watch_id = ? AND url = ?",
                (time.time(), etag, last_modified, watch_id, url),
            )

    def page_failed(self, watch_id: str, url: str) -> int:
        with self._lock:
            with self.conn:
                self.conn.execute("UPDATE pages SET fail_count = fail_count + 1 WHERE watch_id = ? AND url = ?",
                                  (watch_id, url))
            row = self.conn.execute("SELECT fail_count FROM pages WHERE watch_id = ? AND url = ?",
                                    (watch_id, url)).fetchone()
            return row[0] if row else 0

    def delete_page(self, watch_id: str, url: str, event: Event | None = None) -> None:
        with self._lock, self.conn:
            self.conn.execute("DELETE FROM pages WHERE watch_id = ? AND url = ?", (watch_id, url))
            if event is not None:
                self._insert_event(watch_id, url, event)

    # ------------------------------------------------------------------ items

    def seen_ids(self, watch_id: str) -> set[str]:
        with self._lock:
            return {r[0] for r in self.conn.execute("SELECT item_id FROM seen_items WHERE watch_id = ?", (watch_id,)).fetchall()}

    def has_items(self, watch_id: str) -> bool:
        with self._lock:
            return self.conn.execute("SELECT 1 FROM seen_items WHERE watch_id = ? LIMIT 1", (watch_id,)).fetchone() is not None

    def record_items(self, watch_id: str, item_ids: list[str], *, reset: bool = False, fingerprint: str | None = None,
                     event: Event | None = None) -> None:
        now = time.time()
        with self._lock, self.conn:
            if reset:
                self.conn.execute("DELETE FROM seen_items WHERE watch_id = ?", (watch_id,))
            self.conn.executemany(
                "INSERT INTO seen_items (watch_id, item_id, first_seen, last_seen) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(watch_id, item_id) DO UPDATE SET last_seen = excluded.last_seen",
                [(watch_id, item_id, now, now) for item_id in item_ids],
            )
            if fingerprint is not None:
                self._upsert_watch(watch_id, {"fingerprint": fingerprint})
            if event is not None:
                self._insert_event(watch_id, None, event)

    # ------------------------------------------------------------------ watch state

    def watch_state(self, watch_id: str) -> dict:
        with self._lock:
            row = self.conn.execute("SELECT * FROM watch_state WHERE watch_id = ?", (watch_id,)).fetchone()
        return dict(row) if row else {}

    def all_watch_states(self) -> dict[str, dict]:
        """Return all watch_state rows in a single query."""
        with self._lock:
            rows = self.conn.execute("SELECT * FROM watch_state").fetchall()
        return {row["watch_id"]: dict(row) for row in rows}

    def _upsert_watch(self, watch_id: str, fields: dict) -> None:
        unknown = set(fields) - _WATCH_COLUMNS
        if unknown:
            raise ValueError(f"unknown watch_state columns: {unknown}")
        self.conn.execute("INSERT OR IGNORE INTO watch_state (watch_id) VALUES (?)", (watch_id,))
        if fields:
            assignments = ", ".join(f"{column} = ?" for column in fields)
            self.conn.execute(f"UPDATE watch_state SET {assignments} WHERE watch_id = ?",  # noqa: S608
                              (*fields.values(), watch_id))

    def update_watch(self, watch_id: str, **fields) -> None:
        if fields.get("consecutive_errors") == 0 and "last_error" not in fields:
            fields["last_error"] = ""
        with self._lock, self.conn:
            self._upsert_watch(watch_id, fields)

    def record_check_error(self, watch_id: str, message: str) -> dict:
        now = time.time()
        with self._lock:
            with self.conn:
                self._upsert_watch(watch_id, {})
                self.conn.execute(
                    "UPDATE watch_state SET consecutive_errors = consecutive_errors + 1, last_error = ?, last_check = ?, "
                    "first_error_at = COALESCE(first_error_at, ?) WHERE watch_id = ?",
                    (message[:500], now, now, watch_id),
                )
            return self.watch_state(watch_id)

    def record_check_ok(self, watch_id: str) -> dict:
        """Mark a successful check; returns the state from *before* the reset."""
        with self._lock:
            previous = self.watch_state(watch_id)
            now = time.time()
            with self.conn:
                self._upsert_watch(watch_id, {"consecutive_errors": 0, "last_error": "", "first_error_at": None,
                                              "alerted": 0, "last_ok": now, "last_check": now})
            return previous

    # ------------------------------------------------------------------ watch definitions (managed by the bot)

    def list_specs(self, include_deleted: bool = False, *, owner_id: str | None = None) -> list[sqlite3.Row]:
        clauses: list[str] = []
        params: list = []
        if not include_deleted:
            clauses.append("deleted = 0")
        if owner_id is not None:
            clauses.append("owner_id = ?")
            params.append(str(owner_id))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            return self.conn.execute(f"SELECT * FROM watches{where} ORDER BY key", params).fetchall()  # noqa: S608

    def count_watches(self, owner_id: str) -> int:
        with self._lock:
            row = self.conn.execute(
                "SELECT COUNT(*) FROM watches WHERE deleted = 0 AND owner_id = ?", (str(owner_id),)
            ).fetchone()
        return int(row[0] or 0) if row else 0

    def get_spec(self, key: int | None = None, watch_id: str | None = None,
                 *, owner_id: str | None = None) -> sqlite3.Row | None:
        with self._lock:
            if key is not None:
                if owner_id is not None:
                    return self.conn.execute(
                        "SELECT * FROM watches WHERE key = ? AND owner_id = ?", (key, str(owner_id))
                    ).fetchone()
                return self.conn.execute("SELECT * FROM watches WHERE key = ?", (key,)).fetchone()
            if owner_id is not None:
                return self.conn.execute(
                    "SELECT * FROM watches WHERE watch_id = ? AND owner_id = ?", (watch_id, str(owner_id))
                ).fetchone()
            return self.conn.execute("SELECT * FROM watches WHERE watch_id = ?", (watch_id,)).fetchone()

    def add_spec(self, watch_id: str, spec: dict, origin: str = "bot", config_hash: str | None = None,
                 created_by: str | None = None, *, owner_id: str = "", target_chat_id: str = "") -> int:
        now = time.time()
        with self._lock, self.conn:
            cur = self.conn.execute(
                "INSERT INTO watches (watch_id, spec, origin, config_hash, created, updated, created_by, "
                "owner_id, target_chat_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (watch_id, json.dumps(spec, ensure_ascii=False), origin, config_hash, now, now, created_by,
                 str(owner_id or ""), str(target_chat_id or "")),
            )
            return cur.lastrowid

    def save_spec(self, key: int, spec: dict, config_hash: str | None = None, undelete: bool = False,
                  *, target_chat_id: str | None = None) -> None:
        with self._lock, self.conn:
            if target_chat_id is not None:
                self.conn.execute(
                    "UPDATE watches SET spec = ?, updated = ?, config_hash = COALESCE(?, config_hash), "
                    "deleted = CASE WHEN ? THEN 0 ELSE deleted END, target_chat_id = ? WHERE key = ?",
                    (json.dumps(spec, ensure_ascii=False), time.time(), config_hash, 1 if undelete else 0,
                     str(target_chat_id), key),
                )
            else:
                self.conn.execute(
                    "UPDATE watches SET spec = ?, updated = ?, config_hash = COALESCE(?, config_hash), "
                    "deleted = CASE WHEN ? THEN 0 ELSE deleted END WHERE key = ?",
                    (json.dumps(spec, ensure_ascii=False), time.time(), config_hash, 1 if undelete else 0, key),
                )

    def remove_spec(self, key: int, tombstone: bool) -> None:
        """Tombstones keep watches from monitor-config.json from being imported again."""
        with self._lock, self.conn:
            if tombstone:
                self.conn.execute("UPDATE watches SET deleted = 1, updated = ? WHERE key = ?", (time.time(), key))
            else:
                self.conn.execute("DELETE FROM watches WHERE key = ?", (key,))

    # ------------------------------------------------------------------ admins & settings

    def touch_admin(self, user_id: str, name: str) -> None:
        now = time.time()
        with self._lock, self.conn:
            self.conn.execute(
                "INSERT INTO admins (user_id, name, first_seen, last_seen) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(user_id) DO UPDATE SET name = excluded.name, last_seen = excluded.last_seen",
                (user_id, name, now, now),
            )

    def admin_ids(self) -> list[str]:
        with self._lock:
            return [r[0] for r in self.conn.execute("SELECT user_id FROM admins ORDER BY first_seen").fetchall()]

    def remove_admin(self, user_id: str) -> None:
        with self._lock, self.conn:
            self.conn.execute("DELETE FROM admins WHERE user_id = ?", (str(user_id),))

    def get_setting(self, key: str, default: str) -> str:
        with self._lock:
            row = self.conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row[0] if row and row[0] is not None else default

    def set_setting(self, key: str, value: str) -> None:
        with self._lock, self.conn:
            self.conn.execute("INSERT INTO settings (key, value) VALUES (?, ?) "
                              "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))

    # ------------------------------------------------------------------ multi-tenant users, channels, settings & invites

    def upsert_user(
        self,
        user_id: str,
        *,
        username: str = "",
        name: str = "",
        role: str = "user",
        plan: str = "free",
        status: str = "pending",
        max_watches: int | None = None,
        max_subpages: int | None = None,
        min_interval: int | None = None,
        allow_browser: bool | None = None,
        allow_proxy: bool | None = None,
    ) -> sqlite3.Row:
        uid = str(user_id).strip()
        now = time.time()
        with self._lock:
            with self.conn:
                self.conn.execute(
                    """
                    INSERT INTO users (
                        user_id, username, name, role, plan, status,
                        max_watches, max_subpages, min_interval, allow_browser, allow_proxy,
                        created, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(user_id) DO UPDATE SET
                        username = CASE WHEN excluded.username != '' THEN excluded.username ELSE users.username END,
                        name = CASE WHEN excluded.name != '' THEN excluded.name ELSE users.name END,
                        last_seen = excluded.last_seen
                    """,
                    (
                        uid, str(username or ""), str(name or ""), role, plan, status,
                        max_watches, max_subpages, min_interval,
                        None if allow_browser is None else (1 if allow_browser else 0),
                        None if allow_proxy is None else (1 if allow_proxy else 0),
                        now, now,
                    ),
                )
            return self.conn.execute("SELECT * FROM users WHERE user_id = ?", (uid,)).fetchone()

    def get_user(self, user_id: str) -> sqlite3.Row | None:
        with self._lock:
            return self.conn.execute("SELECT * FROM users WHERE user_id = ?", (str(user_id).strip(),)).fetchone()

    def list_users(self, *, status: str | None = None) -> list[sqlite3.Row]:
        with self._lock:
            if status is not None:
                return self.conn.execute(
                    "SELECT * FROM users WHERE status = ? ORDER BY created ASC", (status,)
                ).fetchall()
            return self.conn.execute("SELECT * FROM users ORDER BY created ASC").fetchall()

    def user_count(self) -> int:
        with self._lock:
            row = self.conn.execute("SELECT COUNT(*) FROM users").fetchone()
        return int(row[0] or 0) if row else 0

    def is_multitenant_active(self) -> bool:
        """True once at least one non-superadmin tenant user exists in the database."""
        with self._lock:
            row = self.conn.execute("SELECT COUNT(*) FROM users WHERE role != 'superadmin'").fetchone()
        return int(row[0] or 0) > 0 if row else False

    def update_user(self, user_id: str, *, reset_overrides: bool = False, **fields) -> sqlite3.Row | None:
        filtered = {k: v for k, v in fields.items() if v is not _UNSET}
        unknown = set(filtered) - _USER_UPDATABLE_COLUMNS
        if unknown:
            raise ValueError(f"unknown user columns: {unknown}")
        norm: dict = {}
        if reset_overrides:
            for col in _USER_OVERRIDE_COLUMNS:
                norm[col] = None
        for k, v in filtered.items():
            if k in ("allow_browser", "allow_proxy", "allow_ai") and v is not None:
                norm[k] = 1 if v else 0
            else:
                norm[k] = v
        if not norm:
            return self.get_user(user_id)
        assignments = ", ".join(f"{col} = ?" for col in norm)
        uid = str(user_id).strip()
        with self._lock:
            with self.conn:
                self.conn.execute(f"UPDATE users SET {assignments} WHERE user_id = ?", (*norm.values(), uid))  # noqa: S608
            return self.conn.execute("SELECT * FROM users WHERE user_id = ?", (uid,)).fetchone()

    def get_system_subpage_hard_cap(self) -> int:
        from .tenants import parse_system_subpage_hard_cap
        return parse_system_subpage_hard_cap(self.get_setting("system_max_subpages_hard_cap", ""))

    def set_system_subpage_hard_cap(self, value: int) -> int:
        from .tenants import MAX_SYSTEM_SUBPAGE_HARD_CAP
        val = int(value)
        if val < 0 or val > MAX_SYSTEM_SUBPAGE_HARD_CAP:
            raise ValueError(f"سقف زیرصفحه باید بین ۰ تا {MAX_SYSTEM_SUBPAGE_HARD_CAP} باشد")
        self.set_setting("system_max_subpages_hard_cap", str(val))
        return val

    def upsert_user_channel(
        self,
        owner_id: str,
        chat_id: str,
        *,
        title: str = "",
        chat_type: str = "channel",
    ) -> dict:
        owner = str(owner_id).strip()
        cid = str(chat_id).strip()
        now = time.time()
        with self._lock:
            existing = self.conn.execute("SELECT * FROM user_channels WHERE chat_id = ?", (cid,)).fetchone()
            if existing is not None and str(existing["owner_id"]) != owner:
                raise ValueError("این کانال/گروه قبلاً به کاربر دیگری متصل شده است.")
            with self.conn:
                self.conn.execute(
                    """
                    INSERT INTO user_channels (owner_id, chat_id, title, chat_type, verified_at, enabled, last_error)
                    VALUES (?, ?, ?, ?, ?, 1, '')
                    ON CONFLICT(chat_id) DO UPDATE SET
                        title = excluded.title,
                        chat_type = excluded.chat_type,
                        verified_at = excluded.verified_at,
                        enabled = 1,
                        last_error = ''
                    """,
                    (owner, cid, str(title or cid), str(chat_type or "channel"), now),
                )
            row = self.conn.execute("SELECT * FROM user_channels WHERE chat_id = ?", (cid,)).fetchone()
        return dict(row)

    def get_channel_by_chat_id(self, chat_id: str) -> sqlite3.Row | None:
        with self._lock:
            return self.conn.execute(
                "SELECT * FROM user_channels WHERE chat_id = ?", (str(chat_id).strip(),)
            ).fetchone()

    def list_user_channels(self, owner_id: str, *, only_enabled: bool = False) -> list[dict]:
        owner = str(owner_id).strip()
        query = "SELECT * FROM user_channels WHERE owner_id = ?"
        if only_enabled:
            query += " AND enabled = 1"
        query += " ORDER BY id ASC"
        with self._lock:
            rows = self.conn.execute(query, (owner,)).fetchall()
        return [dict(r) for r in rows]

    def toggle_user_channel(self, owner_id: str, channel_id: int, enabled: bool) -> bool:
        with self._lock, self.conn:
            cur = self.conn.execute(
                "UPDATE user_channels SET enabled = ?, last_error = CASE WHEN ? THEN '' ELSE last_error END "
                "WHERE id = ? AND owner_id = ?",
                (1 if enabled else 0, 1 if enabled else 0, int(channel_id), str(owner_id).strip()),
            )
            return (cur.rowcount or 0) > 0

    def remove_user_channel(self, owner_id: str, channel_id: int) -> bool:
        with self._lock, self.conn:
            cur = self.conn.execute(
                "DELETE FROM user_channels WHERE id = ? AND owner_id = ?",
                (int(channel_id), str(owner_id).strip()),
            )
            return (cur.rowcount or 0) > 0

    def mark_channel_error(self, chat_id: str, error: str, *, disable: bool = False) -> dict | None:
        cid = str(chat_id).strip()
        with self._lock:
            with self.conn:
                if disable:
                    self.conn.execute(
                        "UPDATE user_channels SET last_error = ?, enabled = 0 WHERE chat_id = ?",
                        (str(error or "")[:500], cid),
                    )
                else:
                    self.conn.execute(
                        "UPDATE user_channels SET last_error = ? WHERE chat_id = ?",
                        (str(error or "")[:500], cid),
                    )
            row = self.conn.execute("SELECT * FROM user_channels WHERE chat_id = ?", (cid,)).fetchone()
        return dict(row) if row else None

    def get_user_setting(self, owner_id: str, key: str, default: str = "") -> str:
        with self._lock:
            row = self.conn.execute(
                "SELECT value FROM user_settings WHERE owner_id = ? AND key = ?",
                (str(owner_id).strip(), key),
            ).fetchone()
        return row[0] if row and row[0] is not None else default

    def set_user_setting(self, owner_id: str, key: str, value: str) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                "INSERT INTO user_settings (owner_id, key, value) VALUES (?, ?, ?) "
                "ON CONFLICT(owner_id, key) DO UPDATE SET value = excluded.value",
                (str(owner_id).strip(), key, str(value)),
            )

    def delete_user_setting(self, owner_id: str, key: str) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                "DELETE FROM user_settings WHERE owner_id = ? AND key = ?",
                (str(owner_id).strip(), key),
            )

    def has_user_ai_key(self, owner_id: str) -> bool:
        uid = str(owner_id or "").strip()
        if not uid:
            return False
        return bool(self.get_user_setting(uid, "ai_api_key_enc", "").strip())

    def get_user_ai_config(self, owner_id: str, secret: str):
        from .ai_gemini import (
            ALLOWED_LANGUAGES, ALLOWED_STYLES, AiUserConfig, DEFAULT_GEMINI_MODEL,
            MAX_CUSTOM_PROMPT_CHARS, decrypt_api_key, validate_model_name,
        )
        uid = str(owner_id or "").strip()
        enc = self.get_user_setting(uid, "ai_api_key_enc", "")
        api_key = decrypt_api_key(enc, secret, uid) if enc else ""
        raw_model = self.get_user_setting(uid, "ai_model", DEFAULT_GEMINI_MODEL)
        try:
            model = validate_model_name(raw_model)
        except ValueError:
            model = DEFAULT_GEMINI_MODEL
        lang = self.get_user_setting(uid, "ai_language", "fa").strip().lower()
        if lang not in ALLOWED_LANGUAGES:
            lang = "fa"
        style = self.get_user_setting(uid, "ai_style", "structured").strip().lower()
        if style not in ALLOWED_STYLES:
            style = "structured"
        prompt = self.get_user_setting(uid, "ai_custom_prompt", "")[:MAX_CUSTOM_PROMPT_CHARS]
        auto_curate = self.get_user_setting(uid, "ai_auto_curate", "off") == "on"
        return AiUserConfig(
            api_key=api_key,
            model=model,
            language=lang,
            style=style,
            custom_prompt=prompt,
            auto_curate_enabled=auto_curate,
        )

    def save_user_ai_config(
        self,
        owner_id: str,
        secret: str,
        *,
        api_key: str | None = None,
        clear_api_key: bool = False,
        model: str | None = None,
        language: str | None = None,
        style: str | None = None,
        custom_prompt: str | None = None,
        auto_curate_enabled: bool | None = None,
    ):
        from .ai_gemini import (
            ALLOWED_LANGUAGES, ALLOWED_STYLES, MAX_CUSTOM_PROMPT_CHARS,
            encrypt_api_key, validate_model_name,
        )
        uid = str(owner_id or "").strip()
        if not uid:
            raise ValueError("owner_id is required")
        if clear_api_key:
            self.delete_user_setting(uid, "ai_api_key_enc")
        elif api_key is not None and str(api_key).strip():
            blob = encrypt_api_key(str(api_key).strip(), secret, uid)
            self.set_user_setting(uid, "ai_api_key_enc", blob)
        if model is not None:
            clean_m = validate_model_name(model)
            self.set_user_setting(uid, "ai_model", clean_m)
        if language is not None:
            lang = str(language).strip().lower()
            if lang not in ALLOWED_LANGUAGES:
                raise ValueError("زبان خروجی AI نامعتبر است")
            self.set_user_setting(uid, "ai_language", lang)
        if style is not None:
            st = str(style).strip().lower()
            if st not in ALLOWED_STYLES:
                raise ValueError("سبک خروجی AI نامعتبر است")
            self.set_user_setting(uid, "ai_style", st)
        if custom_prompt is not None:
            pr = str(custom_prompt).strip()
            if len(pr) > MAX_CUSTOM_PROMPT_CHARS:
                raise ValueError(f"طول پرامپت سفارشی حداکثر {MAX_CUSTOM_PROMPT_CHARS} کاراکتر است")
            self.set_user_setting(uid, "ai_custom_prompt", pr)
        if auto_curate_enabled is not None:
            self.set_user_setting(uid, "ai_auto_curate", "on" if auto_curate_enabled else "off")
        return self.get_user_ai_config(uid, secret)

    # ------------------------------------------------------------------ AI analyses cache (per-owner)

    @staticmethod
    def _row_to_ai_analysis(row: sqlite3.Row | None) -> dict | None:
        if row is None:
            return None
        try:
            meta = json.loads(row["meta_json"] or "{}")
            if not isinstance(meta, dict):
                meta = {}
        except Exception:
            meta = {}
        return {
            "id": int(row["id"]),
            "owner_id": str(row["owner_id"]),
            "source_kind": str(row["source_kind"]),
            "source_id": str(row["source_id"]),
            "fingerprint": str(row["fingerprint"] or ""),
            "title": str(row["title"] or ""),
            "model": str(row["model"] or ""),
            "markdown": str(row["markdown"] or ""),
            "telegram_html": str(row["telegram_html"] or ""),
            "truncated": bool(row["truncated"]),
            "meta": meta,
            "created": float(row["created"] or 0.0),
        }

    def save_ai_analysis(
        self,
        owner_id: str,
        source_kind: str,
        source_id: str,
        *,
        fingerprint: str = "",
        title: str = "",
        model: str = "",
        markdown: str = "",
        telegram_html: str = "",
        truncated: bool = False,
        meta: dict | None = None,
        max_keep: int = 50,
    ) -> dict:
        uid = str(owner_id or "").strip()
        if not uid:
            raise ValueError("owner_id is required")
        now = time.time()
        meta_s = json.dumps(meta or {}, ensure_ascii=False)
        with self._lock:
            with self.conn:
                cur = self.conn.execute(
                    """
                    INSERT INTO ai_analyses
                        (owner_id, source_kind, source_id, fingerprint, title, model, markdown, telegram_html, truncated, meta_json, created)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (uid, str(source_kind), str(source_id), str(fingerprint or ""), str(title or ""),
                     str(model or ""), str(markdown or ""), str(telegram_html or ""),
                     1 if truncated else 0, meta_s, now),
                )
                aid = cur.lastrowid
                keep = max(1, int(max_keep))
                self.conn.execute(
                    """
                    DELETE FROM ai_analyses
                    WHERE owner_id = ? AND id NOT IN (
                        SELECT id FROM ai_analyses WHERE owner_id = ? ORDER BY created DESC, id DESC LIMIT ?
                    )
                    """,
                    (uid, uid, keep),
                )
            row = self.conn.execute("SELECT * FROM ai_analyses WHERE id = ?", (aid,)).fetchone()
        return self._row_to_ai_analysis(row)  # type: ignore[return-value]

    def get_latest_ai_analysis(
        self,
        owner_id: str,
        source_kind: str,
        source_id: str,
        *,
        fingerprint: str | None = None,
    ) -> dict | None:
        uid = str(owner_id or "").strip()
        with self._lock:
            if fingerprint is not None:
                row = self.conn.execute(
                    """
                    SELECT * FROM ai_analyses
                    WHERE owner_id = ? AND source_kind = ? AND source_id = ? AND fingerprint = ?
                    ORDER BY created DESC, id DESC LIMIT 1
                    """,
                    (uid, str(source_kind), str(source_id), str(fingerprint)),
                ).fetchone()
            else:
                row = self.conn.execute(
                    """
                    SELECT * FROM ai_analyses
                    WHERE owner_id = ? AND source_kind = ? AND source_id = ?
                    ORDER BY created DESC, id DESC LIMIT 1
                    """,
                    (uid, str(source_kind), str(source_id)),
                ).fetchone()
        return self._row_to_ai_analysis(row)

    def get_ai_analysis(self, analysis_id: int, *, owner_id: str) -> dict | None:
        uid = str(owner_id or "").strip()
        if not uid:
            return None
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM ai_analyses WHERE id = ? AND owner_id = ?",
                (int(analysis_id), uid),
            ).fetchone()
        return self._row_to_ai_analysis(row)

    def iter_pages_for_ai(self, watch_id: str, *, primary_url: str = ""):
        """Yield `(url, title, snapshot, last_changed)` ordered by primary URL first then most recently changed."""
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT url, title, snapshot, last_changed
                FROM pages
                WHERE watch_id = ?
                ORDER BY CASE WHEN url = ? THEN 0 ELSE 1 END,
                         COALESCE(last_changed, 0) DESC,
                         COALESCE(last_seen, 0) DESC
                """,
                (watch_id, str(primary_url or "")),
            ).fetchall()
        for row in rows:
            yield (
                str(row["url"] or ""),
                str(row["title"] or ""),
                str(row["snapshot"] or ""),
                float(row["last_changed"] or 0.0),
            )

    def all_user_settings(self, owner_id: str) -> dict[str, str]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT key, value FROM user_settings WHERE owner_id = ?", (str(owner_id).strip(),)
            ).fetchall()
        return {row["key"]: row["value"] for row in rows}

    def create_invite_code(
        self,
        code: str,
        *,
        plan: str = "free",
        max_uses: int = 1,
        created_by: str = "",
        expires_at: float | None = None,
    ) -> dict:
        clean = str(code).strip().upper()
        now = time.time()
        with self._lock:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO invite_codes (code, plan, max_uses, used_count, created_by, expires_at, created) "
                    "VALUES (?, ?, ?, 0, ?, ?, ?)",
                    (clean, plan, max(1, int(max_uses)), str(created_by or ""), expires_at, now),
                )
            row = self.conn.execute("SELECT * FROM invite_codes WHERE code = ?", (clean,)).fetchone()
        return dict(row)

    def get_invite_code(self, code: str) -> dict | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM invite_codes WHERE code = ?", (str(code or "").strip().upper(),)
            ).fetchone()
        return dict(row) if row else None

    def list_invite_codes(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM invite_codes ORDER BY created DESC").fetchall()
        return [dict(r) for r in rows]

    def redeem_invite_code(self, code: str, *, now: float | None = None) -> dict:
        """Atomically validate and consume one use of an invite code. Raises `ValueError` if invalid/expired/used."""
        clean = str(code or "").strip().upper()
        cur_ts = time.time() if now is None else float(now)
        with self._lock:
            with self.conn:
                row = self.conn.execute("SELECT * FROM invite_codes WHERE code = ?", (clean,)).fetchone()
                if row is None:
                    raise ValueError("کد دعوت معتبر نیست.")
                if row["expires_at"] is not None and cur_ts > float(row["expires_at"]):
                    raise ValueError("کد دعوت منقضی شده است.")
                if int(row["used_count"]) >= int(row["max_uses"]):
                    raise ValueError("ظرفیت استفاده از این کد دعوت تکمیل شده است.")
                self.conn.execute(
                    "UPDATE invite_codes SET used_count = used_count + 1 WHERE code = ?", (clean,)
                )
            updated = self.conn.execute("SELECT * FROM invite_codes WHERE code = ?", (clean,)).fetchone()
        return dict(updated)

    def redeem_invite_for_user(
        self,
        code: str,
        user_id: str,
        *,
        username: str = "",
        name: str = "",
        now: float | None = None,
    ) -> tuple[dict, sqlite3.Row]:
        """Atomically redeem an invite code and activate/create a pending/new user in one transaction."""
        uid = str(user_id or "").strip()
        if not uid:
            raise ValueError("شناسه کاربر معتبر نیست.")
        clean = str(code or "").strip().upper()
        cur_ts = time.time() if now is None else float(now)
        uname = str(username or "")
        disp_name = str(name or "")
        with self._lock, self.conn:
            user_row = self.conn.execute("SELECT * FROM users WHERE user_id = ?", (uid,)).fetchone()
            if user_row is not None:
                cur_status = str(user_row["status"] or "")
                if cur_status == "suspended":
                    raise ValueError("حساب شما معلق شده است.")
                if cur_status == "active":
                    raise ValueError("حساب شما از قبل فعال است و نیازی به کد دعوت ندارد.")

            row = self.conn.execute("SELECT * FROM invite_codes WHERE code = ?", (clean,)).fetchone()
            if row is None:
                raise ValueError("کد دعوت معتبر نیست.")
            if row["expires_at"] is not None and cur_ts > float(row["expires_at"]):
                raise ValueError("کد دعوت منقضی شده است.")
            if int(row["used_count"]) >= int(row["max_uses"]):
                raise ValueError("ظرفیت استفاده از این کد دعوت تکمیل شده است.")

            from .tenants import PLANS
            allowed_plans = {p for p in PLANS if p != "superadmin"}
            plan = str(row["plan"] or "free")
            if plan not in allowed_plans:
                raise ValueError("پلن کد دعوت معتبر نیست.")

            self.conn.execute(
                "UPDATE invite_codes SET used_count = used_count + 1 WHERE code = ?", (clean,)
            )
            if user_row is None:
                self.conn.execute(
                    """
                    INSERT INTO users (user_id, username, name, role, plan, status, created, last_seen)
                    VALUES (?, ?, ?, 'user', ?, 'active', ?, ?)
                    """,
                    (uid, uname, disp_name, plan, cur_ts, cur_ts),
                )
            else:
                self.conn.execute(
                    """
                    UPDATE users
                    SET status = 'active',
                        plan = ?,
                        username = CASE WHEN ? != '' THEN ? ELSE username END,
                        name = CASE WHEN ? != '' THEN ? ELSE name END,
                        last_seen = ?
                    WHERE user_id = ?
                    """,
                    (plan, uname, uname, disp_name, disp_name, cur_ts, uid),
                )
            updated_inv = self.conn.execute("SELECT * FROM invite_codes WHERE code = ?", (clean,)).fetchone()
            updated_user = self.conn.execute("SELECT * FROM users WHERE user_id = ?", (uid,)).fetchone()
        return dict(updated_inv), updated_user

    def migrate_to_multitenant(
        self,
        primary_owner_id: str,
        legacy_channels: list[str] | None = None,
    ) -> dict[str, int]:
        """Zero-loss, idempotent migration of legacy single-tenant data to `primary_owner_id` (superadmin)."""
        from .tenants import USER_SCOPED_SETTINGS

        owner = str(primary_owner_id or "").strip()
        if not owner:
            return {"users_created": 0, "watches_migrated": 0, "events_migrated": 0,
                    "settings_migrated": 0, "channels_migrated": 0}
        now = time.time()
        stats = {
            "users_created": 0,
            "watches_migrated": 0,
            "events_migrated": 0,
            "settings_migrated": 0,
            "channels_migrated": 0,
        }
        with self._lock, self.conn:
            cur_u = self.conn.execute(
                "INSERT OR IGNORE INTO users (user_id, username, name, role, plan, status, created, last_seen) "
                "VALUES (?, '', 'SuperAdmin', 'superadmin', 'superadmin', 'active', ?, ?)",
                (owner, now, now),
            )
            stats["users_created"] = max(0, cur_u.rowcount or 0)

            cur_w = self.conn.execute("UPDATE watches SET owner_id = ? WHERE owner_id = ''", (owner,))
            stats["watches_migrated"] = max(0, cur_w.rowcount or 0)

            cur_e = self.conn.execute("UPDATE events SET owner_id = ? WHERE owner_id = ''", (owner,))
            stats["events_migrated"] = max(0, cur_e.rowcount or 0)

            for key in USER_SCOPED_SETTINGS:
                row = self.conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
                if row is not None and row[0] is not None:
                    cur_s = self.conn.execute(
                        "INSERT OR IGNORE INTO user_settings (owner_id, key, value) VALUES (?, ?, ?)",
                        (owner, key, str(row[0])),
                    )
                    stats["settings_migrated"] += max(0, cur_s.rowcount or 0)

            for raw_cid in (legacy_channels or []):
                cid = str(raw_cid or "").strip()
                if not cid or cid == owner or cid == "console":
                    continue
                ctype = "channel" if cid.startswith("-100") else ("group" if cid.startswith("-") else "channel")
                cur_c = self.conn.execute(
                    "INSERT OR IGNORE INTO user_channels "
                    "(owner_id, chat_id, title, chat_type, verified_at, enabled, last_error) "
                    "VALUES (?, ?, ?, ?, ?, 1, '')",
                    (owner, cid, cid, ctype, now),
                )
                stats["channels_migrated"] += max(0, cur_c.rowcount or 0)
        return stats

    # ------------------------------------------------------------------ health & backup

    def quick_check(self) -> str:
        """``"ok"`` or the first problem SQLite reports (a fast structural check, run once at start-up)."""
        try:
            with self._lock:
                row = self.conn.execute("PRAGMA quick_check(1)").fetchone()
            return str(row[0]) if row else "no result"
        except sqlite3.Error as exc:
            return f"{type(exc).__name__}: {exc}"

    def overdue_outbox_age(self, now: float | None = None) -> float:
        """Seconds the oldest *due* notification has been waiting (0 when nothing is overdue).

        Events that wait on purpose (retry back-off, cooldown digests) are not due yet and do not count; a
        number that keeps growing means alerts are being created but cannot be delivered."""
        now = time.time() if now is None else now
        with self._lock:
            row = self.conn.execute("SELECT MIN(created) FROM events WHERE status = 'pending' AND next_attempt <= ?",
                                    (now,)).fetchone()
        return max(0.0, now - row[0]) if row and row[0] is not None else 0.0

    def backup(self, directory: Path, keep: int = 7, *, strip_master_secret: bool = False) -> Path | None:
        """Write a consistent copy of the database into ``directory`` and drop all but the newest ``keep``.

        Sites added from the Telegram panel exist only in this database, so a copy is the only way back after
        a damaged disk or file. It uses its own connection (``VACUUM INTO``), which makes it safe to call from a
        worker thread while the monitor keeps writing. A copy that fails its own integrity check is deleted
        and ``None`` is returned."""
        directory.mkdir(parents=True, exist_ok=True)
        # UTC stamp + microseconds: names sort in the order the copies were made (also across a DST change)
        moment = time.time()
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(moment))
        target = directory / f"monitor-{stamp}-{int(moment % 1 * 1_000_000):06d}.db"
        source = sqlite3.connect(str(self.path), timeout=30)
        try:
            source.execute("VACUUM INTO ?", (str(target),))
        except Exception:
            target.unlink(missing_ok=True)
            raise
        finally:
            source.close()
        should_strip = bool(strip_master_secret or os.environ.get("WEBMONITOR_MINIAPP_SECRET", "").strip())
        copy = sqlite3.connect(str(target))
        try:
            if should_strip:
                copy.execute("PRAGMA journal_mode=DELETE")
                copy.execute("PRAGMA secure_delete=ON")
                copy.execute("DELETE FROM settings WHERE key = 'miniapp_secret'")
                copy.commit()
            verdict = copy.execute("PRAGMA quick_check(1)").fetchone()
        finally:
            copy.close()
        if not verdict or verdict[0] != "ok":
            target.unlink(missing_ok=True)
            return None
        try:
            os.chmod(target, 0o600)  # the copy holds the admin list and every watch definition
        except OSError:
            pass
        if keep > 0:  # the new copy plus the newest keep-1 older ones stay; manual pre-v* backups stay untouched
            self.prune_backups(directory, keep_auto=keep, exclude=target)
        return target

    @staticmethod
    def prune_backups(directory: Path, *, keep_auto: int = 7, keep_manual: int = 0, exclude: Path | None = None) -> int:
        """Prune old automatic backups (`monitor-*.db` and `monitor-*.db.zip`) to at most `keep_auto` each.

        Manual release backups (`pre-v*`) are preserved untouched unless `keep_manual > 0` is explicitly passed.
        """
        if not directory.is_dir():
            return 0
        removed = 0
        if keep_auto > 0:
            for pattern in ("monitor-*.db", "monitor-*.db.zip"):
                files = sorted(directory.glob(pattern))
                if len(files) > keep_auto:
                    for old in files[:-keep_auto]:
                        if exclude is not None and old == exclude:
                            continue
                        try:
                            old.unlink(missing_ok=True)
                            removed += 1
                        except OSError:
                            pass
        if keep_manual > 0:
            manuals = sorted(directory.glob("pre-v*.db"))
            if len(manuals) > keep_manual:
                for old in manuals[:-keep_manual]:
                    try:
                        old.unlink(missing_ok=True)
                        removed += 1
                    except OSError:
                        pass
        return removed

    # ------------------------------------------------------------------ maintenance

    def reset_watch(self, watch_id: str, *, clear_events: bool = False) -> None:
        with self._lock, self.conn:
            for table in ("pages", "seen_items", "watch_state"):
                self.conn.execute(f"DELETE FROM {table} WHERE watch_id = ?", (watch_id,))  # noqa: S608
            if clear_events:
                self.conn.execute("DELETE FROM events WHERE watch_id = ?", (watch_id,))
            self.conn.executemany(
                "DELETE FROM settings WHERE key = ?",
                [(f"{prefix}{watch_id}",) for prefix in _WATCH_SETTING_PREFIXES],
            )

    clear_watch_state = reset_watch

    def clear_all_cache_and_history(self, *, owner_id: str | None = None) -> dict[str, int]:
        """Wipe cached snapshots, seen items, watch states, events, and per-watch settings.

        When `owner_id` is given, strictly scopes the cleanup to that tenant's watches and events.
        Preserves watch definitions (`watches`), `admins`, `users`, `miniapp_secret`, and global panel settings.
        """
        counts: dict[str, int] = {"pages": 0, "seen_items": 0, "watch_state": 0, "events": 0, "settings": 0}
        scoped = str(owner_id).strip() if owner_id is not None else None
        if owner_id is not None and not scoped:
            raise ValueError("owner_id must not be empty")
        with self._lock:
            with self.conn:
                if scoped is None:
                    for table in ("pages", "seen_items", "watch_state", "events"):
                        cur = self.conn.execute(f"DELETE FROM {table}")  # noqa: S608
                        counts[table] = max(0, cur.rowcount or 0)
                    self.conn.execute("DELETE FROM ai_analyses")
                    like_clauses = " OR ".join("key LIKE ?" for _ in _WATCH_SETTING_PREFIXES)
                    params = [f"{prefix}%" for prefix in _WATCH_SETTING_PREFIXES]
                    cur = self.conn.execute(f"DELETE FROM settings WHERE {like_clauses}", params)  # noqa: S608
                    counts["settings"] = max(0, cur.rowcount or 0)
                else:
                    wids = [
                        r[0] for r in self.conn.execute(
                            "SELECT watch_id FROM watches WHERE owner_id = ?", (scoped,)
                        ).fetchall()
                    ]
                    if wids:
                        marks = ",".join("?" * len(wids))
                        for table in ("pages", "seen_items", "watch_state"):
                            cur = self.conn.execute(f"DELETE FROM {table} WHERE watch_id IN ({marks})", wids)  # noqa: S608
                            counts[table] = max(0, cur.rowcount or 0)
                        cur_ev = self.conn.execute(
                            f"DELETE FROM events WHERE owner_id = ? OR watch_id IN ({marks})", (scoped, *wids)  # noqa: S608
                        )
                        counts["events"] = max(0, cur_ev.rowcount or 0)
                        setting_keys = [(f"{prefix}{wid}",) for wid in wids for prefix in _WATCH_SETTING_PREFIXES]
                        cur_set = self.conn.executemany("DELETE FROM settings WHERE key = ?", setting_keys)
                        counts["settings"] = max(0, cur_set.rowcount or 0)
                    else:
                        cur_ev = self.conn.execute("DELETE FROM events WHERE owner_id = ?", (scoped,))
                        counts["events"] = max(0, cur_ev.rowcount or 0)
                    self.conn.execute("DELETE FROM ai_analyses WHERE owner_id = ?", (scoped,))
            try:
                self.conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
            except sqlite3.Error:
                pass
        return counts

    def factory_reset_panel(
        self,
        *,
        owner_id: str | None = None,
        disconnect_channels: bool = True,
    ) -> dict[str, int | bool | list[str]]:
        """Reset the panel (or a single tenant's panel when `owner_id` is given).

        Preserves `admins`, `users`, and `miniapp_secret`.
        Watches originally seeded from `monitor-config.json` (`origin = 'config'`) are tombstoned
        (`deleted = 1`) so `WatchRegistry.sync_from_config()` will NOT re-import them on restart.
        """
        now = time.time()
        scoped = str(owner_id).strip() if owner_id is not None else None
        if owner_id is not None and not scoped:
            raise ValueError("owner_id must not be empty")
        counts: dict[str, int | bool | list[str]] = {
            "watches": 0, "config_tombstoned": 0, "bot_watches_deleted": 0,
            "pages": 0, "seen_items": 0, "watch_state": 0, "events": 0, "settings": 0,
            "channels_removed": 0, "channels_disconnected": bool(disconnect_channels), "watch_ids": [],
        }
        with self._lock:
            with self.conn:
                if scoped is None:
                    wids = [r[0] for r in self.conn.execute("SELECT watch_id FROM watches").fetchall()]
                    counts["watch_ids"] = wids
                    active_watches = self.conn.execute("SELECT COUNT(*) FROM watches WHERE deleted = 0").fetchone()[0]
                    counts["watches"] = int(active_watches or 0)
                    cur_tomb = self.conn.execute(
                        "UPDATE watches SET deleted = 1, updated = ? WHERE origin = 'config' AND deleted = 0",
                        (now,),
                    )
                    counts["config_tombstoned"] = max(0, cur_tomb.rowcount or 0)
                    cur_del = self.conn.execute("DELETE FROM watches WHERE origin != 'config'")
                    counts["bot_watches_deleted"] = max(0, cur_del.rowcount or 0)
                    for table in ("pages", "seen_items", "watch_state", "events"):
                        cur = self.conn.execute(f"DELETE FROM {table}")  # noqa: S608
                        counts[table] = max(0, cur.rowcount or 0)
                    self.conn.execute("DELETE FROM ai_analyses")
                    cur_set = self.conn.execute("DELETE FROM settings WHERE key != 'miniapp_secret'")
                    counts["settings"] = max(0, cur_set.rowcount or 0)
                    self.conn.execute("DELETE FROM user_settings")
                    if disconnect_channels:
                        self.conn.execute(
                            "INSERT INTO settings (key, value) VALUES ('channels_disconnected', 'on') "
                            "ON CONFLICT(key) DO UPDATE SET value = 'on'"
                        )
                else:
                    wids = [
                        r[0] for r in self.conn.execute(
                            "SELECT watch_id FROM watches WHERE owner_id = ?", (scoped,)
                        ).fetchall()
                    ]
                    counts["watch_ids"] = wids
                    active_watches = self.conn.execute(
                        "SELECT COUNT(*) FROM watches WHERE deleted = 0 AND owner_id = ?", (scoped,)
                    ).fetchone()[0]
                    counts["watches"] = int(active_watches or 0)
                    cur_tomb = self.conn.execute(
                        "UPDATE watches SET deleted = 1, updated = ? "
                        "WHERE origin = 'config' AND owner_id = ? AND deleted = 0",
                        (now, scoped),
                    )
                    counts["config_tombstoned"] = max(0, cur_tomb.rowcount or 0)
                    cur_del = self.conn.execute(
                        "DELETE FROM watches WHERE origin != 'config' AND owner_id = ?", (scoped,)
                    )
                    counts["bot_watches_deleted"] = max(0, cur_del.rowcount or 0)
                    if wids:
                        marks = ",".join("?" * len(wids))
                        for table in ("pages", "seen_items", "watch_state"):
                            cur = self.conn.execute(f"DELETE FROM {table} WHERE watch_id IN ({marks})", wids)  # noqa: S608
                            counts[table] = max(0, cur.rowcount or 0)
                        cur_ev = self.conn.execute(
                            f"DELETE FROM events WHERE owner_id = ? OR watch_id IN ({marks})", (scoped, *wids)  # noqa: S608
                        )
                        counts["events"] = max(0, cur_ev.rowcount or 0)
                        setting_keys = [(f"{prefix}{wid}",) for wid in wids for prefix in _WATCH_SETTING_PREFIXES]
                        self.conn.executemany("DELETE FROM settings WHERE key = ?", setting_keys)
                    else:
                        cur_ev = self.conn.execute("DELETE FROM events WHERE owner_id = ?", (scoped,))
                        counts["events"] = max(0, cur_ev.rowcount or 0)
                    self.conn.execute("DELETE FROM ai_analyses WHERE owner_id = ?", (scoped,))
                    cur_ch = self.conn.execute("DELETE FROM user_channels WHERE owner_id = ?", (scoped,))
                    counts["channels_removed"] = max(0, cur_ch.rowcount or 0)
                    cur_us = self.conn.execute("DELETE FROM user_settings WHERE owner_id = ?", (scoped,))
                    counts["settings"] = max(0, cur_us.rowcount or 0)
                    if disconnect_channels:
                        self.conn.execute(
                            "INSERT INTO user_settings (owner_id, key, value) VALUES (?, 'channels_disconnected', 'on') "
                            "ON CONFLICT(owner_id, key) DO UPDATE SET value = 'on'",
                            (scoped,),
                        )
            try:
                self.conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
            except sqlite3.Error:
                pass
        return counts

    def forget_unknown_watches(self, known_ids: list[str]) -> list[str]:
        known = set(known_ids)
        with self._lock:
            stored = {r[0] for r in self.conn.execute(
                "SELECT watch_id FROM pages UNION SELECT watch_id FROM seen_items UNION SELECT watch_id FROM watch_state"
            ).fetchall()}
            for (key,) in self.conn.execute("SELECT key FROM settings").fetchall():
                for prefix in _WATCH_SETTING_PREFIXES:
                    if key.startswith(prefix):
                        wid = key[len(prefix):]
                        if wid:
                            stored.add(wid)
                        break
            stale = sorted(stored - known)
            for watch_id in stale:
                self.reset_watch(watch_id)
            return stale

    def prune(self, history_days: int) -> None:
        now = time.time()
        with self._lock:
            with self.conn:
                self.conn.execute("DELETE FROM events WHERE status IN ('sent', 'filtered', 'failed') AND created < ?",
                                  (now - history_days * 86400,))
                self.conn.execute("DELETE FROM seen_items WHERE last_seen < ?", (now - max(history_days, 60) * 86400,))
            try:
                self.conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
            except sqlite3.Error:
                pass
