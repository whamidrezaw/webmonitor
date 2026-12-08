"""Streaming, disk-backed ZIP archive builder for a watch's latest stored site & subpages.

Builds `site-<safe_id>-<YYYYMMDD-HHMM>.zip` on a temporary file on disk using a dedicated
SQLite read connection and fetching one snapshot blob at a time so RAM usage stays flat
even on large crawled sites (safe within tight container memory limits).
"""

from __future__ import annotations

import html
import json
import os
import re
import sqlite3
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .extract import Snapshot
from .util import fa_datetime, fa_digits

TELEGRAM_MAX_ARCHIVE_BYTES = 48 * 1024 * 1024  # 48 MiB safety ceiling below Telegram's 50 MB Bot API limit
_UNSAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9_-]+")
_WINDOWS_RESERVED = frozenset({
    "con", "prn", "aux", "nul",
    "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
    "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
})


class ArchiveEmptyError(ValueError):
    """Raised when a watch has no stored pages to archive yet."""


@dataclass
class SiteArchiveResult:
    path: Path
    filename: str
    size_bytes: int
    page_count: int
    has_screenshot: bool
    exported_at: str


def safe_slug(raw: str, *, default: str = "page", max_len: int = 44) -> str:
    """Produce a cross-platform (Windows/Android/Linux) Zip-Slip-safe filename slug."""
    text = (raw or "").strip().lower()
    # Strip any path separators or traversal markers before regex cleanup
    text = text.replace("\\", "/").replace("..", "-")
    slug = _UNSAFE_SLUG_RE.sub("-", text).strip("-_.")
    slug = re.sub(r"-{2,}", "-", slug)
    if not slug:
        slug = default
    if slug in _WINDOWS_RESERVED:
        slug = f"p-{slug}"
    if len(slug) > max_len:
        slug = slug[:max_len].rstrip("-_.") or default
    return slug


def archive_filename(watch_id: str, now: float | None = None) -> str:
    stamp = time.strftime("%Y%m%d-%H%M", time.localtime(now if now is not None else time.time()))
    return f"site-{safe_slug(watch_id, default='site', max_len=36)}-{stamp}.zip"


def _safe_http_url(url: str) -> str:
    """Only allow http:// and https:// URLs in offline HTML hrefs to prevent XSS."""
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        scheme = urlsplit(raw).scheme.lower()
    except ValueError:
        return ""
    return raw if scheme in ("http", "https") else ""


def _parse_snapshot(raw: str | None, fallback_title: str = "") -> Snapshot:
    if not raw:
        return Snapshot(lines=[], links=[], title=fallback_title)
    try:
        snap = Snapshot.from_json(raw)
        if not snap.title and fallback_title:
            snap.title = fallback_title
        return snap
    except Exception:
        lines = [line.strip() for line in str(raw).splitlines() if line.strip()]
        return Snapshot(lines=lines, links=[], title=fallback_title)


def _find_latest_screenshot(data_dir: Path, watch_id: str) -> Path | None:
    shots_dir = data_dir / "shots" / watch_id
    if not shots_dir.is_dir():
        return None
    candidates = [
        p for p in shots_dir.iterdir()
        if p.is_file() and p.suffix.lower() in (".jpg", ".jpeg", ".png")
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def _normalize_url_key(url: str) -> str:
    return (url or "").strip().rstrip("/").lower()


def _slug_from_url_or_title(url: str, title: str) -> str:
    try:
        parts = urlsplit(url)
        path_bits = [seg for seg in parts.path.split("/") if seg]
        candidate = "-".join(path_bits[-2:]) if path_bits else ""
    except ValueError:
        candidate = ""
    if not candidate:
        candidate = title or "page"
    return safe_slug(candidate, default="page", max_len=44)


def _render_page_md(meta: dict, snap: Snapshot, tz) -> str:
    title = snap.title or meta["title"] or meta["url"]
    seen_str = fa_datetime(meta["last_seen"], tz) if meta["last_seen"] else "—"
    changed_str = fa_datetime(meta["last_changed"], tz) if meta["last_changed"] else "—"
    out = [
        f"# {title}",
        "",
        f"- **URL:** {meta['url']}",
        f"- **نوع:** {meta['kind']}",
        f"- **آخرین بررسی:** {seen_str}",
        f"- **آخرین تغییر:** {changed_str}",
        f"- **تعداد خطوط:** {len(snap.lines)}",
        "",
        "---",
        "",
    ]
    last_heading = ""
    for idx, line in enumerate(snap.lines):
        heading = snap.headings[idx] if idx < len(snap.headings) else ""
        if heading and heading != last_heading:
            out.append(f"## {heading}")
            out.append("")
            last_heading = heading
        out.append(line)
    if snap.links:
        out.extend(["", "---", "", "## لینک‌ها", ""])
        for link_item in snap.links:
            if isinstance(link_item, (list, tuple)) and len(link_item) >= 2:
                ltext, lurl = str(link_item[0] or "").strip(), str(link_item[1] or "").strip()
            else:
                ltext, lurl = "", str(link_item)
            safe_u = _safe_http_url(lurl)
            if safe_u:
                out.append(f"- [{ltext or safe_u}]({safe_u})")
            elif ltext or lurl:
                out.append(f"- {ltext or lurl}")
    out.append("")
    return "\n".join(out)


_BASE_CSS = """
:root{color-scheme:light dark;--bg:#0b1118;--card:#121a24;--border:#233142;--fg:#e8eef5;--muted:#93a4b8;--accent:#38bdf8;--code:#0f1722}
@media (prefers-color-scheme:light){:root{--bg:#f6f8fb;--card:#ffffff;--border:#dce3ec;--fg:#111827;--muted:#5b6778;--accent:#0284c7;--code:#f1f5f9}}
*{box-sizing:border-box}
body{margin:0;padding:24px 16px 48px;font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif;background:var(--bg);color:var(--fg);line-height:1.7}
.wrap{max-width:980px;margin:0 auto}
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:18px 20px;margin-bottom:16px}
h1{margin:0 0 8px;font-size:1.35rem}
h2{margin:18px 0 8px;font-size:1.05rem;color:var(--accent);border-bottom:1px solid var(--border);padding-bottom:4px}
.meta{display:flex;flex-wrap:wrap;gap:10px 18px;font-size:.86rem;color:var(--muted)}
.ltr{direction:ltr;unicode-bidi:embed;word-break:break-all}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;background:var(--code);border:1px solid var(--border);font-size:.78rem;color:var(--muted)}
.content-line{margin:0 0 6px;white-space:pre-wrap;word-break:break-word}
table{width:100%;border-collapse:collapse;font-size:.88rem}
th,td{padding:10px 8px;border-bottom:1px solid var(--border);text-align:right;vertical-align:top}
th{color:var(--muted);font-weight:600}
.shot{max-width:100%;height:auto;border-radius:10px;border:1px solid var(--border);margin-top:8px}
.btn{display:inline-block;padding:4px 10px;border-radius:8px;border:1px solid var(--border);background:var(--code);font-size:.8rem;margin-left:4px}
"""


def _render_page_html(meta: dict, snap: Snapshot, tz) -> str:
    title = snap.title or meta["title"] or meta["url"]
    esc_title = html.escape(title, quote=True)
    esc_url = html.escape(meta["url"], quote=True)
    safe_url = _safe_http_url(meta["url"])
    url_html = (
        f'<a class="ltr" href="{html.escape(safe_url, quote=True)}" target="_blank" rel="noopener noreferrer">{esc_url}</a>'
        if safe_url else f'<span class="ltr">{esc_url}</span>'
    )
    seen_str = html.escape(fa_datetime(meta["last_seen"], tz) if meta["last_seen"] else "—", quote=True)
    changed_str = html.escape(fa_datetime(meta["last_changed"], tz) if meta["last_changed"] else "—", quote=True)

    body_parts: list[str] = []
    last_heading = ""
    for idx, line in enumerate(snap.lines):
        heading = snap.headings[idx] if idx < len(snap.headings) else ""
        if heading and heading != last_heading:
            body_parts.append(f"<h2>{html.escape(heading, quote=True)}</h2>")
            last_heading = heading
        body_parts.append(f'<p class="content-line">{html.escape(line, quote=True)}</p>')
    if not body_parts:
        body_parts.append('<p class="meta">محتوای متنی برای این صفحه ذخیره نشده است.</p>')

    links_html = ""
    if snap.links:
        items = []
        for link_item in snap.links:
            if isinstance(link_item, (list, tuple)) and len(link_item) >= 2:
                ltext, lurl = str(link_item[0] or "").strip(), str(link_item[1] or "").strip()
            else:
                ltext, lurl = "", str(link_item)
            safe_u = _safe_http_url(lurl)
            if safe_u:
                label = html.escape(ltext or safe_u, quote=True)
                href = html.escape(safe_u, quote=True)
                items.append(f'<li><a href="{href}" target="_blank" rel="noopener noreferrer">{label}</a></li>')
            elif ltext or lurl:
                items.append(f"<li>{html.escape(ltext or lurl, quote=True)}</li>")
        if items:
            links_html = '<div class="card"><h2>🔗 لینک‌های صفحه</h2><ul>' + "".join(items) + "</ul></div>"

    return (
        "<!doctype html>\n"
        '<html lang="fa" dir="rtl"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{esc_title}</title><style>{_BASE_CSS}</style></head><body><div class=\"wrap\">"
        '<div class="card"><p><a class="btn" href="../index.html">⬅️ بازگشت به فهرست سایت</a></p>'
        f"<h1>{esc_title}</h1>"
        f'<div class="meta"><span>🔗 {url_html}</span>'
        f"<span>🕒 آخرین بررسی: {seen_str}</span>"
        f"<span>✏️ آخرین تغییر: {changed_str}</span>"
        f'<span class="badge">{fa_digits(len(snap.lines))} خط</span></div></div>'
        f'<div class="card">{"".join(body_parts)}</div>'
        f"{links_html}"
        "</div></body></html>"
    )


def _render_index_html(manifest: dict, tz) -> str:
    label = html.escape(str(manifest.get("label") or manifest.get("id") or ""), quote=True)
    site_url = str(manifest.get("url") or "")
    safe_site_url = _safe_http_url(site_url)
    url_html = (
        f'<a class="ltr" href="{html.escape(safe_site_url, quote=True)}" target="_blank" rel="noopener noreferrer">'
        f"{html.escape(site_url, quote=True)}</a>"
        if safe_site_url else f'<span class="ltr">{html.escape(site_url, quote=True)}</span>'
    )
    exported_at = html.escape(str(manifest.get("exported_at") or "—"), quote=True)
    last_ok = html.escape(fa_datetime(manifest["last_ok"], tz) if manifest.get("last_ok") else "—", quote=True)
    last_crawl = html.escape(fa_datetime(manifest["last_crawl"], tz) if manifest.get("last_crawl") else "—", quote=True)

    shot_block = ""
    if manifest.get("has_screenshot"):
        shot_block = (
            '<div class="card"><h2>📸 آخرین اسکرین‌شات ذخیره‌شده</h2>'
            '<img class="shot" src="screenshots/latest.jpg" alt="آخرین اسکرین‌شات سایت"></div>'
        )

    rows_html = []
    for p in manifest.get("pages", []):
        idx = fa_digits(p["index"])
        ptitle = html.escape(str(p.get("title") or p.get("url") or ""), quote=True)
        purl = str(p.get("url") or "")
        safe_pu = _safe_http_url(purl)
        pu_html = (
            f'<a class="ltr" href="{html.escape(safe_pu, quote=True)}" target="_blank" rel="noopener noreferrer">'
            f"{html.escape(purl, quote=True)}</a>"
            if safe_pu else f'<span class="ltr">{html.escape(purl, quote=True)}</span>'
        )
        seen = html.escape(fa_datetime(p["last_seen"], tz) if p.get("last_seen") else "—", quote=True)
        changed = html.escape(fa_datetime(p["last_changed"], tz) if p.get("last_changed") else "—", quote=True)
        hfile = html.escape(str(p["html_file"]), quote=True)
        mfile = html.escape(str(p["md_file"]), quote=True)
        rows_html.append(
            f"<tr><td>{idx}</td>"
            f"<td><b>{ptitle}</b><div style='font-size:.78rem;margin-top:2px'>{pu_html}</div></td>"
            f"<td>{fa_digits(p.get('line_count', 0))}</td>"
            f"<td>{seen}</td><td>{changed}</td>"
            f'<td><a class="btn" href="{hfile}">HTML</a><a class="btn" href="{mfile}">MD</a></td></tr>'
        )

    return (
        "<!doctype html>\n"
        '<html lang="fa" dir="rtl"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>آرشیو سایت — {label}</title><style>{_BASE_CSS}</style></head><body><div class=\"wrap\">"
        '<div class="card">'
        f"<h1>📦 آرشیو کامل سایت: {label}</h1>"
        f'<div class="meta"><span>🔗 {url_html}</span>'
        f"<span>📂 تعداد صفحات: {fa_digits(manifest.get('page_count', 0))}</span>"
        f"<span>🕒 تاریخ خروجی: {exported_at}</span>"
        f"<span>✅ آخرین بررسی موفق: {last_ok}</span>"
        f"<span>🕷 آخرین خزش: {last_crawl}</span></div></div>"
        f"{shot_block}"
        '<div class="card"><h2>📄 فهرست صفحات و زیرصفحه‌ها</h2>'
        '<table><thead><tr><th>#</th><th>عنوان و نشانی</th><th>خطوط</th><th>آخرین بررسی</th><th>آخرین تغییر</th><th>فایل‌ها</th></tr></thead>'
        f"<tbody>{''.join(rows_html)}</tbody></table></div>"
        "</div></body></html>"
    )


def build_site_archive(
    db_path: Path,
    data_dir: Path,
    *,
    watch_id: str,
    watch_label: str,
    watch_url: str,
    tz,
    now: float | None = None,
) -> SiteArchiveResult:
    """Build a streaming ZIP archive of one watch's stored pages on a temporary disk file.

    Caller is responsible for deleting `result.path` in a `finally:` block.
    Raises `ArchiveEmptyError` if the watch has no stored pages yet.
    """
    ts = now if now is not None else time.time()
    filename = archive_filename(watch_id, now=ts)
    exported_at = fa_datetime(ts, tz)

    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.execute("PRAGMA query_only=ON")
    conn.row_factory = sqlite3.Row
    tmp_path: Path | None = None
    try:
        meta_rows = conn.execute(
            "SELECT url, kind, title, last_seen, last_changed FROM pages WHERE watch_id = ?",
            (watch_id,),
        ).fetchall()
        if not meta_rows:
            raise ArchiveEmptyError("هنوز دیتایی برای این سایت ذخیره نشده؛ ابتدا یک‌بار بررسی کنید.")

        ws_row = conn.execute("SELECT last_ok, last_crawl FROM watch_state WHERE watch_id = ?", (watch_id,)).fetchone()
        last_ok = ws_row["last_ok"] if ws_row else None
        last_crawl = ws_row["last_crawl"] if ws_row else None

        root_norm = _normalize_url_key(watch_url)
        sorted_metas = sorted(
            meta_rows,
            key=lambda r: (
                0 if _normalize_url_key(r["url"]) == root_norm else 1,
                (urlsplit(r["url"]).path or "").lower(),
                (r["title"] or "").lower(),
                r["url"],
            ),
        )

        shot_path = _find_latest_screenshot(data_dir, watch_id)
        has_shot = shot_path is not None

        fd, raw_tmp = tempfile.mkstemp(prefix="wm-archive-", suffix=".zip")
        os.close(fd)
        tmp_path = Path(raw_tmp)

        manifest_pages: list[dict] = []
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for idx, mrow in enumerate(sorted_metas):
                row = conn.execute(
                    "SELECT url, kind, title, engine, last_seen, last_changed, snapshot "
                    "FROM pages WHERE watch_id = ? AND url = ?",
                    (watch_id, mrow["url"]),
                ).fetchone()
                if row is None:
                    continue
                page_meta = {
                    "url": row["url"],
                    "kind": row["kind"] or "page",
                    "title": row["title"] or "",
                    "last_seen": row["last_seen"],
                    "last_changed": row["last_changed"],
                }
                snap = _parse_snapshot(row["snapshot"], fallback_title=page_meta["title"])
                if idx == 0:
                    stem = "000-home"
                else:
                    slug = _slug_from_url_or_title(page_meta["url"], snap.title or page_meta["title"])
                    stem = f"{idx:03d}-{slug}"
                html_rel = f"pages/{stem}.html"
                md_rel = f"pages/{stem}.md"

                zf.writestr(html_rel, _render_page_html(page_meta, snap, tz).encode("utf-8"))
                zf.writestr(md_rel, _render_page_md(page_meta, snap, tz).encode("utf-8"))

                manifest_pages.append({
                    "index": idx,
                    "url": page_meta["url"],
                    "kind": page_meta["kind"],
                    "title": snap.title or page_meta["title"] or page_meta["url"],
                    "last_seen": page_meta["last_seen"],
                    "last_changed": page_meta["last_changed"],
                    "html_file": html_rel,
                    "md_file": md_rel,
                    "line_count": len(snap.lines),
                    "link_count": len(snap.links),
                })

            if not manifest_pages:
                raise ArchiveEmptyError("هنوز دیتایی برای این سایت ذخیره نشده؛ ابتدا یک‌بار بررسی کنید.")

            if shot_path is not None:
                zf.write(shot_path, arcname="screenshots/latest.jpg")

            manifest = {
                "id": watch_id,
                "label": watch_label,
                "url": watch_url,
                "exported_at": exported_at,
                "last_ok": last_ok,
                "last_crawl": last_crawl,
                "page_count": len(manifest_pages),
                "has_screenshot": has_shot,
                "pages": manifest_pages,
            }
            zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"))
            zf.writestr("index.html", _render_index_html(manifest, tz).encode("utf-8"))

        size_bytes = tmp_path.stat().st_size
        return SiteArchiveResult(
            path=tmp_path,
            filename=filename,
            size_bytes=size_bytes,
            page_count=len(manifest_pages),
            has_screenshot=has_shot,
            exported_at=exported_at,
        )
    except Exception:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise
    finally:
        conn.close()
