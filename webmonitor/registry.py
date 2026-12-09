"""Watch definitions, stored in SQLite and managed from the Telegram panel.

monitor-config.json only *seeds* the registry: its watches are imported once
(and again only if their entry in the file changes). Everything else — adding,
editing, pausing and deleting sites — happens in the database, so the config
file never has to be edited on the server.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass
from urllib.parse import urlsplit

from .config import ConfigError, Watch, parse_watch
from .util import sha256_text


@dataclass
class WatchRecord:
    key: int            # short numeric handle (used in bot buttons)
    id: str
    spec: dict          # the definition, same keys as an entry of "watches" in the config file
    origin: str         # "config" | "bot"
    watch: Watch | None
    error: str = ""
    owner_id: str = ""
    target_chat_id: str = ""

    @property
    def label(self) -> str:
        return self.watch.label if self.watch else (self.spec.get("name") or self.id)


def spec_hash(spec: dict) -> str:
    return sha256_text(json.dumps(spec, sort_keys=True, ensure_ascii=False))


def default_crawl(url: str) -> dict:
    """Crawl scope for a URL: its first path section (e.g. /ir-de/…), or the whole site."""
    parts = urlsplit(url)
    host = re.escape((parts.hostname or "").removeprefix("www."))
    segments = [s for s in parts.path.split("/") if s]
    if segments and "." not in segments[0]:
        include = rf"^https?://(www\.)?{host}/{re.escape(segments[0])}(/|$|\?)"
    else:
        include = rf"^https?://(www\.)?{host}/"
    return {"include": [include], "max_pages": 100, "max_depth": 2, "interval_seconds": 900}


class ScopedWatchRegistry:
    """Tenant-bound facade over `WatchRegistry` that enforces `owner_id` on every operation."""

    def __init__(self, registry: WatchRegistry, owner_id: str):
        clean = str(owner_id or "").strip()
        if not clean:
            raise ValueError("owner_id must not be empty")
        self._registry = registry
        self.owner_id = clean

    def records(self) -> list[WatchRecord]:
        return self._registry.records(owner_id=self.owner_id)

    def get(self, key: int | None = None, watch_id: str | None = None) -> WatchRecord | None:
        return self._registry.get(key=key, watch_id=watch_id, owner_id=self.owner_id)

    def watches(self) -> list[Watch]:
        return self._registry.watches(owner_id=self.owner_id)

    def add(self, spec: dict, created_by: str | None = None, *, target_chat_id: str = "") -> WatchRecord:
        return self._registry.add(
            spec, created_by=created_by or self.owner_id, owner_id=self.owner_id, target_chat_id=target_chat_id
        )

    def update(self, key: int, spec: dict, *, target_chat_id: str | None = None) -> WatchRecord:
        return self._registry.update(key, spec, owner_id=self.owner_id, target_chat_id=target_chat_id)

    def delete(self, key: int) -> WatchRecord | None:
        return self._registry.delete(key, owner_id=self.owner_id)

    def clone(self, key: int, *, created_by: str | None = None) -> WatchRecord:
        return self._registry.clone(key, owner_id=self.owner_id, created_by=created_by or self.owner_id)


class WatchRegistry:
    def __init__(self, store, config, *, strict_isolation: bool = False):
        self.store = store
        self.config = config
        self.strict_isolation = bool(strict_isolation)

    def for_owner(self, owner_id: str) -> ScopedWatchRegistry:
        """Return a permanently tenant-scoped view of this registry."""
        return ScopedWatchRegistry(self, owner_id)

    def _primary_owner_id(self) -> str:
        tg = getattr(self.config, "telegram", None)
        if tg is not None:
            for uid in (getattr(tg, "admin_ids", None) or ()):
                s = str(uid or "").strip()
                if s:
                    return s
            for cid in (getattr(tg, "chat_ids", None) or ()):
                s = str(cid or "").strip()
                if s and s.isdigit():
                    return s
        admins = self.store.admin_ids() if hasattr(self.store, "admin_ids") else []
        return str(admins[0]) if admins else ""

    def _resolve_scope(self, owner_id: str | None, all_owners: bool) -> str | None:
        """Enforce fail-closed tenant scoping: require explicit `owner_id` or `all_owners=True` in multi-tenant mode."""
        if owner_id is not None:
            clean = str(owner_id).strip()
            if not clean:
                raise ValueError("owner_id must not be empty")
            return clean
        if all_owners:
            return None
        if self.strict_isolation or (hasattr(self.store, "is_multitenant_active") and self.store.is_multitenant_active()):
            raise ValueError("owner_id or all_owners=True is required in multi-tenant mode")
        return None

    # ------------------------------------------------------------------ reading

    def _record(self, row) -> WatchRecord:
        spec = json.loads(row["spec"])
        keys = row.keys() if hasattr(row, "keys") else ()
        owner_id = str(row["owner_id"] or "") if "owner_id" in keys else ""
        target_chat_id = str(row["target_chat_id"] or "") if "target_chat_id" in keys else ""
        try:
            watch = parse_watch(spec, self.config.defaults)
            return WatchRecord(row["key"], row["watch_id"], spec, row["origin"], watch, "", owner_id, target_chat_id)
        except ConfigError as exc:
            return WatchRecord(row["key"], row["watch_id"], spec, row["origin"], None, str(exc), owner_id, target_chat_id)

    def records(self, *, owner_id: str | None = None, all_owners: bool = False) -> list[WatchRecord]:
        scoped_owner = self._resolve_scope(owner_id, all_owners)
        return [self._record(row) for row in self.store.list_specs(owner_id=scoped_owner)]

    def get(self, key: int | None = None, watch_id: str | None = None,
            *, owner_id: str | None = None, all_owners: bool = False) -> WatchRecord | None:
        scoped_owner = self._resolve_scope(owner_id, all_owners)
        row = self.store.get_spec(key=key, watch_id=watch_id, owner_id=scoped_owner)
        if row is None or row["deleted"]:
            return None
        return self._record(row)

    def watches(self, *, owner_id: str | None = None, all_owners: bool = False) -> list[Watch]:
        return [record.watch for record in self.records(owner_id=owner_id, all_owners=all_owners) if record.watch is not None]

    # ------------------------------------------------------------------ syncing with the config file

    def sync_from_config(self, *, primary_owner_id: str = "") -> list[str]:
        """Import new/changed watches from monitor-config.json (exclusively owned by superadmin)."""
        owner = str(primary_owner_id or "").strip() or self._primary_owner_id()
        notes = []
        for spec in self.config.raw_watches:
            watch_id = spec.get("id")
            digest = spec_hash(spec)
            row = self.store.get_spec(watch_id=watch_id)
            if row is None:
                self.store.add_spec(watch_id, spec, origin="config", config_hash=digest, owner_id=owner)
                notes.append(f"imported watch {watch_id!r} from the config file")
            elif row["origin"] == "config" and row["config_hash"] != digest:
                self.store.save_spec(row["key"], spec, config_hash=digest, undelete=True)
                notes.append(f"watch {watch_id!r} changed in the config file; updated")
        return notes

    # ------------------------------------------------------------------ changes

    def validate(self, spec: dict) -> Watch:
        return parse_watch(spec, self.config.defaults)

    def new_id(self, url: str) -> str:
        host = (urlsplit(url).hostname or "site").removeprefix("www.")
        base = re.sub(r"[^A-Za-z0-9]+", "-", host).strip("-")[:30] or "site"
        while True:
            candidate = f"{base}-{secrets.token_hex(2)}"
            if self.store.get_spec(watch_id=candidate) is None:
                return candidate

    def resolve_import_id(self, spec: dict, *, owner_id: str | None = None) -> dict:
        """Return a copy of `spec` whose `id` does not collide with another tenant's watch."""
        out = dict(spec)
        req_id = out.get("id")
        if isinstance(req_id, str) and req_id and self.store.get_spec(watch_id=req_id) is not None:
            if owner_id is None or self.get(watch_id=req_id, owner_id=owner_id) is not None:
                raise ConfigError(f"a watch with id {req_id!r} already exists")
            out["id"] = self.new_id(out.get("url", ""))
        return out

    def add(self, spec: dict, created_by: str | None = None,
            *, owner_id: str | None = None, target_chat_id: str = "") -> WatchRecord:
        spec = dict(spec)
        spec.setdefault("id", self.new_id(spec.get("url", "")))
        self.validate(spec)
        if self.store.get_spec(watch_id=spec["id"]) is not None:
            raise ConfigError(f"a watch with id {spec['id']!r} already exists")
        resolved_owner = str(owner_id).strip() if owner_id is not None else self._primary_owner_id()
        key = self.store.add_spec(
            spec["id"],
            spec,
            origin="bot",
            created_by=created_by,
            owner_id=resolved_owner,
            target_chat_id=str(target_chat_id or ""),
        )
        return self.get(key=key, all_owners=True)

    def update(self, key: int, spec: dict,
               *, owner_id: str | None = None, all_owners: bool = False,
               target_chat_id: str | None = None) -> WatchRecord:
        current = self.get(key=key, owner_id=owner_id, all_owners=all_owners)
        if current is None:
            raise ConfigError("this site no longer exists")
        spec = dict(spec, id=current.id)  # the id never changes: history and state are keyed by it
        self.validate(spec)
        self.store.save_spec(key, spec, target_chat_id=target_chat_id)
        return self.get(key=key, owner_id=owner_id, all_owners=all_owners)

    def delete(self, key: int, *, owner_id: str | None = None, all_owners: bool = False) -> WatchRecord | None:
        record = self.get(key=key, owner_id=owner_id, all_owners=all_owners)
        if record is not None:
            self.store.remove_spec(key, tombstone=record.origin == "config")
        return record

    def clone(self, key: int, *, owner_id: str | None = None, all_owners: bool = False,
              created_by: str | None = None) -> WatchRecord:
        record = self.get(key=key, owner_id=owner_id, all_owners=all_owners)
        if record is None:
            raise ConfigError("this site no longer exists")
        spec = dict(record.spec)
        spec.pop("id", None)
        base_name = (spec.get("name") or record.label).strip()
        spec["name"] = f"{base_name} (کپی)"[:80]
        return self.add(
            spec,
            created_by=created_by,
            owner_id=record.owner_id,
            target_chat_id=record.target_chat_id,
        )
