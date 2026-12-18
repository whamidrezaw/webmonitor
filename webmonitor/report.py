"""Diffing snapshots and rendering Telegram-ready (HTML) reports.

A report payload is a JSON-serialisable dict::

    {"header": str, "cont": str, "blocks": [str], "full_blocks": [str] | None,
     "doc_title": str | None, "attach": bool, "silent": bool, "buttons": [[button]] | None}

Every block is a self-contained, tag-balanced HTML snippet, so messages can be
split between blocks without ever producing invalid Telegram HTML. ``blocks``
are shortened for chat; ``full_blocks`` (when different) hold the complete text
and are sent as an HTML file attachment. ``buttons`` (an inline keyboard, e.g.
"open the page") go under the last message.

Layout of a report: a header (what happened, where, when, a one-line summary),
then the details grouped by the part of the page they belong to ("📍 …"), each
group inside a quote block — long groups are collapsible.
"""

from __future__ import annotations

import difflib
import re
from collections import Counter
from dataclasses import dataclass
from datetime import tzinfo
from urllib.parse import urlsplit

from .util import KeywordMatcher, clean_text, esc, esc_attr, fa_datetime, fa_digits, fa_number, human_duration, truncate

MSG_LINE_LIMIT = 1800     # max chars of one changed line inside a Telegram message
EXCERPT_LINES = 35        # lines shown for a newly discovered page
SECTION_CHARS = 2800      # max size of one quoted group (a Telegram message holds ~3900)
EXPAND_LINES = 12         # longer groups are collapsible ("expandable" quote)
EXPAND_CHARS = 1200
RULE = "━━━━━━━━━━━━━━"
SEPARATOR = "┈┈┈┈"
OPEN_PAGE = "🌐 باز کردن صفحه"
_KEYCAPS = ("1️⃣", "2️⃣", "3️⃣", "4️⃣", "5️⃣", "6️⃣", "7️⃣", "8️⃣", "9️⃣", "🔟")


@dataclass
class Hunk:
    kind: str          # add | remove | modify
    old: str = ""
    new: str = ""
    context: str = ""  # section heading or nearest meaningful unchanged line
    anchor: str = ""   # DOM id near this change (used for a jump link)


# --------------------------------------------------------------------------- diffing

def _similarity(a: str, b: str) -> float:
    sm = difflib.SequenceMatcher(None, a.split(), b.split(), autojunk=False)
    if sm.real_quick_ratio() < 0.45 or sm.quick_ratio() < 0.45:
        return 0.0
    return sm.ratio()


def _pair_replace(olds: list[str], news: list[str]) -> list[Hunk]:
    """Pair similar old/new lines of a replaced block (in order) to show word-level edits."""
    if not olds or not news or len(olds) * len(news) > 3000:
        return [Hunk("remove", old=o) for o in olds] + [Hunk("add", new=n) for n in news]
    pairs: dict[int, int] = {}
    start = 0
    for i, old in enumerate(olds):
        best, best_ratio = None, 0.0
        for j in range(start, len(news)):
            ratio = _similarity(old, news[j])
            if ratio > best_ratio:
                best, best_ratio = j, ratio
        if best is not None and best_ratio >= 0.35:
            pairs[i] = best
            start = best + 1
    hunks: list[Hunk] = []
    j = 0
    for i, old in enumerate(olds):
        if i in pairs:
            while j < pairs[i]:
                hunks.append(Hunk("add", new=news[j]))
                j += 1
            hunks.append(Hunk("modify", old=old, new=news[j]))
            j += 1
        else:
            hunks.append(Hunk("remove", old=old))
    hunks.extend(Hunk("add", new=n) for n in news[j:])
    return hunks


def _changed_indices(lines: list[str], start: int, end: int, remaining: Counter[str] | None) -> list[int]:
    """Keep only unmatched copies, retaining their positions for headings and jump links."""
    if remaining is None:
        return list(range(start, end))
    indices = []
    for i in range(start, end):
        if remaining[lines[i]] > 0:
            remaining[lines[i]] -= 1
            indices.append(i)
    return indices


def _meaningful(line: str) -> bool:
    """Good enough to tell the reader *where* a change is (not a counter, a time or an icon)."""
    return sum(ch.isalpha() for ch in line) >= 4


def _section_indices(lines: list[str], headings: list[str], shared: set[str]) -> dict[str, list[int]]:
    """Keep unmatched titles together so a rename does not repeat unchanged rows."""
    groups: dict[str, list[int]] = {}
    for i in range(len(lines)):
        heading = _at(headings, i)
        groups.setdefault(heading if heading in shared else "", []).append(i)
    return groups


def diff_lines(old: list[str], new: list[str], ignore_reorder: bool = True,
               new_headings: list[str] | None = None,
               new_anchors: list[str] | None = None,
               old_headings: list[str] | None = None) -> list[Hunk]:
    # Match repeated values within their own sections. A status moving from
    # Tehran to Shiraz matters even when the page-wide counts stay the same.
    if ignore_reorder and old_headings and new_headings:
        shared = set(old_headings).intersection(new_headings) - {""}
        if len(shared) >= 2:
            before = _section_indices(old, old_headings, shared)
            after = _section_indices(new, new_headings, shared)
            changes = []
            for heading in dict.fromkeys([*after, *before]):
                left, right = before.get(heading, []), after.get(heading, [])
                changes.extend(_diff_group(
                    [old[i] for i in left], [new[j] for j in right], True,
                    [_at(new_headings, j) for j in right], [_at(new_anchors, j) for j in right],
                    [_at(old_headings, i) for i in left],
                ))
            return changes
    return _diff_group(old, new, ignore_reorder, new_headings, new_anchors, old_headings)


def _diff_group(old: list[str], new: list[str], ignore_reorder: bool,
                new_headings: list[str] | None, new_anchors: list[str] | None,
                old_headings: list[str] | None) -> list[Hunk]:
    if old == new:
        return []
    # A heading followed by a single value identifies the field even when
    # its old and new values share no words (e.g. "open" -> "closed").
    if (len(old) == len(new) == 2 and old[0] == new[0] == _at(old_headings, 1) == _at(new_headings, 1)
            and len(old[1].split()) == len(new[1].split()) == 1):
        return [Hunk("modify", old[1], new[1], new[0], _at(new_anchors, 1))]
    removed = added = None
    if ignore_reorder:
        # Reserve exact matches before pairing similar lines. Otherwise two moved
        # rows can become a spurious edit and trigger a keyword alert.
        old_counts, new_counts = Counter(old), Counter(new)
        if old_counts == new_counts:
            return []
        removed, added = old_counts - new_counts, new_counts - old_counts
    sm = difflib.SequenceMatcher(None, old, new, autojunk=False)
    hunks: list[Hunk] = []
    last_equal = ""
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            last_equal = next((line for line in reversed(new[j1:j2]) if _meaningful(line)), last_equal)
            continue
        old_indices = _changed_indices(old, i1, i2, removed)
        new_indices = _changed_indices(new, j1, j2, added)
        group = _pair_replace([old[i] for i in old_indices], [new[j] for j in new_indices])
        old_pos = new_pos = 0
        for h in group:
            j = new_indices[new_pos] if new_pos < len(new_indices) else j2
            if h.kind == "remove":
                # The next surviving line might already belong to the next section.
                heading = _at(old_headings, old_indices[old_pos])
                h.context = heading or last_equal
                for neighbor in (j - 1, j):
                    if _at(new_headings, neighbor) == heading:
                        h.anchor = _at(new_anchors, neighbor)
                        if h.anchor:
                            break
            else:
                h.context = _at(new_headings, j) or last_equal
                h.anchor = _at(new_anchors, j)
                new_pos += 1
            if h.kind != "add":
                old_pos += 1
        hunks.extend(group)
    return hunks


def _at(values: list[str] | None, index: int) -> str:
    return (values[index] or "").strip() if values and 0 <= index < len(values) else ""


def diff_links(old: list, new: list) -> tuple[list, list]:
    old_urls = {url for _, url in old}
    new_urls = {url for _, url in new}
    added = [(text, url) for text, url in new if url not in old_urls]
    removed = [(text, url) for text, url in old if url not in new_urls]
    return added, removed


# --------------------------------------------------------------------------- building blocks

def word_diff_html(old: str, new: str, budget: int | None = MSG_LINE_LIMIT, context_words: int | None = 45) -> str:
    """Inline word diff: removed words struck through, inserted words bold+underlined.

    With ``budget``/``context_words`` set to None the full line is rendered.
    """
    a, b = old.split(" "), new.split(" ")
    ops = difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()
    parts: list[str] = []
    used = 0
    n = context_words
    for index, (tag, i1, i2, j1, j2) in enumerate(ops):
        if tag == "equal":
            words = a[i1:i2]
            first, last = index == 0, index == len(ops) - 1
            if n is None:
                text = " ".join(words)
            elif first and not last and len(words) > n:
                text = "… " + " ".join(words[-n:])
            elif last and not first and len(words) > n:
                text = " ".join(words[:n]) + " …"
            elif not first and not last and len(words) > 2 * n:
                text = " ".join(words[:n]) + " … " + " ".join(words[-n:])
            else:
                text = " ".join(words)
            part = esc(text)
        else:
            cut = (lambda s: truncate(s, 600)) if budget else (lambda s: s)
            removed = cut(" ".join(a[i1:i2])) if tag in ("delete", "replace") else ""
            added = cut(" ".join(b[j1:j2])) if tag in ("insert", "replace") else ""
            segments = []
            if removed:
                segments.append(f"<s>{esc(removed)}</s>")
            if added:
                segments.append(f"<b><u>{esc(added)}</u></b>")
            part = " ".join(segments)
        if budget and used + len(part) > budget and parts:
            if index == 1 and ops[0][0] == "equal":
                # Keep the first edit visible. Start the remaining context at a
                # word boundary so we don't cut through an escaped HTML entity.
                room = budget - len(part) - 3
                tail = parts[0][-room:].partition(" ")[2] if room > 0 else ""
                parts[0] = f"… {tail}" if tail else "…"
                used = len(parts[0]) + 1
            else:
                parts.append("…")
                break
        parts.append(part)
        used += len(part) + 1
    return " ".join(parts)


def render_hunk(h: Hunk, full: bool = False, style: str = "inline") -> str:
    """One changed line: 🟢 added · 🔴 removed · 🟡 edited.

    ``style``: "inline" word-diff (default), "before_after" (before + after + word diff),
    or "side_by_side" (clean two-part before/after comparison).
    """
    cut = (lambda s: s) if full else (lambda s: truncate(s, MSG_LINE_LIMIT))
    if h.kind == "add":
        return f"🟢 {esc(cut(h.new))}"
    if h.kind == "remove":
        return f"🔴 <s>{esc(cut(h.old))}</s>"
    if style == "side_by_side":
        return (
            f"🟡 <b>مقایسهٔ دوطرفه:</b>\n"
            f"⫷ <b>قبل:</b> <s>{esc(cut(h.old))}</s>\n"
            f"⫸ <b>بعد:</b> <b><u>{esc(cut(h.new))}</u></b>"
        )
    if style == "before_after":
        wdiff = word_diff_html(h.old, h.new, budget=None if full else MSG_LINE_LIMIT,
                               context_words=None if full else 45)
        return (
            f"🟡 <b>ویرایش خط:</b>\n"
            f"   🔴 <i>قبل:</i> <s>{esc(cut(h.old))}</s>\n"
            f"   🟢 <i>بعد:</i> <b><u>{esc(cut(h.new))}</u></b>\n"
            f"   🔍 <i>کلمه‌به‌کلمه:</i> {wdiff}"
        )
    if full:
        return f"🟡 {word_diff_html(h.old, h.new, budget=None, context_words=None)}"
    return f"🟡 {word_diff_html(h.old, h.new)}"


def render_link(text: str, url: str, icon: str = "•", removed: bool = False) -> str:
    label = esc(truncate(text or _display_url(url), 120))
    if removed:
        label = f"<s>{label}</s>"
    return f'{icon} <a href="{esc_attr(url)}">{label}</a>'


def _display_url(url: str) -> str:
    return truncate(url.rstrip("/"), 100)


def _chunks(lines: list[str], limit: int = SECTION_CHARS):
    chunk: list[str] = []
    size = 0
    for line in lines:
        if chunk and size + len(line) + 1 > limit:
            yield chunk
            chunk, size = [], 0
        chunk.append(line)
        size += len(line) + 1
    if chunk:
        yield chunk


def quote(lines: list[str]) -> str:
    """Lines in a Telegram quote block; long ones collapse ("expandable") to keep the chat tidy."""
    body = "\n".join(lines)
    if len(lines) > EXPAND_LINES or len(body) > EXPAND_CHARS:
        return f"<blockquote expandable>{body}</blockquote>"
    return f"<blockquote>{body}</blockquote>"


def _grouped(heading: str, lines: list[str], *, sep: str = "\n") -> list[str]:
    """``heading`` + quoted lines, split into blocks that each fit in one message."""
    blocks = []
    for index, chunk in enumerate(_chunks(lines)):
        title = heading if index == 0 else (heading + " <i>(ادامه)</i>" if heading else "")
        if sep != "\n" and len(chunk) > 1:
            spaced: list[str] = []
            for idx, item in enumerate(chunk):
                if idx > 0:
                    spaced.append("")
                spaced.append(item)
            blocks.append((f"{title}\n" if title else "") + quote(spaced))
        else:
            blocks.append((f"{title}\n" if title else "") + quote(chunk))
    return blocks


def _sections(hunks: list[Hunk], full: bool, show_context: bool, style: str = "inline",
              base_url: str | None = None) -> list[str]:
    """Changes grouped under the part of the page they belong to (📍 nearest unchanged line)."""
    groups: list[tuple[str, list[str], str]] = []
    for h in hunks:
        ctx = h.context if show_context else ""
        if not groups or ctx != groups[-1][0]:
            groups.append((ctx, [], ""))
        if not groups[-1][2] and h.anchor:
            groups[-1] = (groups[-1][0], groups[-1][1], h.anchor)
        groups[-1][1].append(render_hunk(h, full, style))
    blocks = []
    for context, lines, first_anchor in groups:
        heading = f"📍 <b>{esc(truncate(context, 90))}</b>" if context else ""
        # Sprint 4.1: if the first hunk in this group has an anchor, add a jump link under the heading.
        if first_anchor:
            anchor_href = f"#{esc_attr(first_anchor)}"
            if base_url and base_url.startswith(("http://", "https://")):
                from urllib.parse import urlunsplit
                parts = urlsplit(base_url)
                full_jump = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, first_anchor))
                anchor_href = esc_attr(full_jump)
            link_tag = f'<a href="{anchor_href}">#{esc(truncate(first_anchor, 30))}</a>'
            heading = f"{heading} {link_tag}" if heading else link_tag
        blocks.extend(_grouped(heading, lines, sep="\n\n"))
    return blocks


IMPORTANT_LINK_MAX = 3  # keep the header short


def _important_removed(watch, removed: list) -> list:
    """Removed links whose label matches a watch keyword (bounded, deduped)."""
    keywords = getattr(watch, "keywords", None) or []
    if not keywords or not removed:
        return []
    matcher = KeywordMatcher.for_watch(watch)
    result = []
    seen = set()
    for text, url in removed:
        if not text:
            continue
        if url in seen:
            continue
        if matcher.find(text):
            result.append((text, url))
            seen.add(url)
            if len(result) >= IMPORTANT_LINK_MAX:
                break
    return result


def _link_blocks(added: list, removed: list) -> list[str]:
    blocks = []
    if added:
        blocks += _grouped(f"🔗 <b>لینک‌های تازه ({fa_digits(len(added))})</b>",
                           [render_link(text, url) for text, url in added])
    if removed:
        blocks += _grouped(f"⛓ <b>لینک‌های حذف‌شده ({fa_digits(len(removed))})</b>",
                           [render_link(text, url, removed=True) for text, url in removed])
    return blocks


def page_button(url: str | None) -> list | None:
    return [[{"text": OPEN_PAGE, "url": url}]] if url and url.startswith(("http://", "https://")) else None


def _header(icon: str, title: str, ts: float, tz: tzinfo, *, url: str | None = None, url_label: str = "",
            lines=(), rule: bool = False) -> str:
    parts = [f"{icon} <b>{title}</b>", f"🕒 {fa_datetime(ts, tz)}"]
    if url:
        parts.append(f'🔗 <a href="{esc_attr(url)}">{esc(url_label or _display_url(url))}</a>')
    parts.extend(line for line in lines if line)
    if rule:
        parts.append(RULE)
    return "\n".join(parts)


def _payload(header: str, cont: str, blocks: list[str], *, silent: bool, doc_title: str | None,
             full_blocks: list[str] | None = None, attach: bool = False, buttons: list | None = None) -> dict:
    """``attach``: send the full report file even if all messages fit (text was shortened)."""
    # Sprint 4.3: always keep full_blocks so the panel can re-send the complete diff.
    if full_blocks is None:
        full_blocks = blocks
    return {"header": header, "cont": cont, "blocks": blocks, "full_blocks": full_blocks,
            "doc_title": doc_title, "attach": bool(attach and doc_title), "silent": silent, "buttons": buttons}


def render_document(title: str, header_html: str, blocks: list[str]) -> str:
    """Stand-alone HTML file with the complete report (sent as a Telegram document or exported from Mini App)."""
    body = "\n".join(f'<div class="b" data-block="{i}">{block}</div>' for i, block in enumerate(blocks))
    n_add = sum(block.count("🟢 ") for block in blocks)
    n_mod = sum(block.count("🟡 ") for block in blocks)
    n_del = sum(block.count("🔴 ") for block in blocks)
    total_hunks = n_add + n_mod + n_del
    meter_html = ""
    if total_hunks > 0:
        p_add = round(100.0 * n_add / total_hunks, 2)
        p_mod = round(100.0 * n_mod / total_hunks, 2)
        p_del = max(0.0, round(100.0 - p_add - p_mod, 2))
        meter_html = (
            f'<div class="meter" role="img" aria-label="نسبت تغییرات: {fa_digits(n_add)} جدید، '
            f'{fa_digits(n_mod)} ویرایش، {fa_digits(n_del)} حذف">'
            f'<span class="m-add" style="width:{p_add}%"></span>'
            f'<span class="m-mod" style="width:{p_mod}%"></span>'
            f'<span class="m-del" style="width:{p_del}%"></span>'
            "</div>"
        )
    return (
        "<!doctype html><html lang=\"fa\" dir=\"rtl\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<meta name=\"theme-color\" id=\"meta-theme\" content=\"#090d14\">"
        f"<title>{esc(title)}</title><style>"
        ":root{color-scheme:light;--bg:#eef2f7;--card:#ffffff;--border:#dce3ee;--text:#0f172a;--muted:#526075;"
        "--header-bg:#edf4ff;--quote-bg:#f8fafc;--quote-border:#93b4f8;--link:#1d4ed8;"
        "--del-fg:#b42318;--del-bg:#fdecea;--ins-fg:#067647;--ins-bg:#e7f6ec;--mod-fg:#b45309}"
        "@media(prefers-color-scheme:dark){:root:not(.light){color-scheme:dark;--bg:#090d14;--card:#111826;--border:#263248;"
        "--text:#f1f5f9;--muted:#9aa8bd;--header-bg:#152036;--quote-bg:#0d1420;--quote-border:#3b82f6;"
        "--link:#7aa7ff;--del-fg:#fca5a5;--del-bg:#3b181e;--ins-fg:#6ee7b7;--ins-bg:#102e23;--mod-fg:#fbbf24}}"
        ":root.dark{color-scheme:dark;--bg:#090d14;--card:#111826;--border:#263248;--text:#f1f5f9;--muted:#9aa8bd;"
        "--header-bg:#152036;--quote-bg:#0d1420;--quote-border:#3b82f6;--link:#7aa7ff;"
        "--del-fg:#fca5a5;--del-bg:#3b181e;--ins-fg:#6ee7b7;--ins-bg:#102e23;--mod-fg:#fbbf24}"
        "*{box-sizing:border-box}"
        ":focus-visible{outline:2px solid var(--link);outline-offset:2px;border-radius:6px}"
        "body{font-family:Vazirmatn,Tahoma,'Segoe UI',sans-serif;max-width:1060px;margin:auto;padding:16px;"
        "line-height:1.92;background:var(--bg);color:var(--text)}"
        ".meter{display:flex;height:8px;border-radius:999px;overflow:hidden;background:var(--border);margin:8px 0 12px;gap:2px}"
        ".meter span{display:block;height:100%}.m-add{background:var(--ins-fg)}.m-mod{background:var(--mod-fg)}.m-del{background:var(--del-fg)}"
        ".toolbar{position:sticky;top:8px;z-index:10;display:flex;flex-wrap:wrap;gap:6px;align-items:center;"
        "background:var(--card);border:1px solid var(--border);border-radius:12px;padding:8px 10px;"
        "margin:10px 0;box-shadow:0 6px 18px rgba(0,0,0,.1)}"
        ".toolbar input{flex:1;min-width:185px;padding:8px 12px;border:1px solid var(--border);"
        "border-radius:8px;background:var(--bg);color:var(--text);font-family:inherit;font-size:14px;min-height:40px}"
        ".toolbar button{padding:6px 11px;border:1px solid var(--border);border-radius:8px;"
        "background:var(--bg);color:var(--text);cursor:pointer;font-family:inherit;font-size:12.5px;font-weight:600;"
        "min-height:40px;font-variant-numeric:tabular-nums;touch-action:manipulation;"
        "transition:background-color .14s ease,border-color .14s ease,transform .12s ease}"
        ".toolbar button:active{transform:scale(.97)}"
        ".toolbar button.active{background:var(--link);color:#fff;border-color:var(--link)}"
        ".toolbar .sep{width:1px;height:24px;background:var(--border);margin:0 2px}"
        ".h,.b{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:12px 16px;"
        "margin:10px 0;white-space:pre-wrap;unicode-bidi:plaintext;overflow-wrap:anywhere}"
        ".b.focused{border-color:var(--link);box-shadow:0 0 0 2px color-mix(in srgb,var(--link) 25%,transparent)}"
        ".h{background:var(--header-bg)}blockquote{margin:8px 0;padding:8px 14px;"
        "border-inline-start:3px solid var(--quote-border);background:var(--quote-bg);"
        "border-radius:8px;white-space:pre-wrap}"
        "s{color:var(--del-fg);background:var(--del-bg);padding:0 3px;border-radius:4px}"
        "b u{color:var(--ins-fg);background:var(--ins-bg);text-decoration:none;padding:0 3px;border-radius:4px}"
        ".sbs-row{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:6px 0;white-space:pre-wrap}"
        "@media(max-width:680px){.sbs-row{grid-template-columns:1fr}}"
        ".sbs-col{padding:8px 10px;border-radius:8px;border:1px solid var(--border);font-size:13.5px}"
        ".sbs-old{background:var(--del-bg);color:var(--del-fg)}"
        ".sbs-new{background:var(--ins-bg);color:var(--ins-fg)}"
        "a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline}i{color:var(--muted)}"
        "@media(prefers-reduced-motion:reduce){*{transition:none!important;scroll-behavior:auto!important}}"
        "@media print{body{background:#fff;color:#000;max-width:none;padding:0}.toolbar{display:none!important}"
        ".h,.b{box-shadow:none;break-inside:avoid;border-color:#ccc}}"
        "</style></head><body>"
        f'<div class="h" id="report-header">{header_html}</div>'
        f"{meter_html}"
        '<div class="toolbar" role="search" aria-label="فیلتر و جستجوی تغییرات">'
        '<input id="q" type="search" placeholder="🔍 جستجو در تغییرات (کلمه، عدد، لینک — کلید /)…">'
        f'<button type="button" class="kbtn active" data-kind="">همه ({fa_digits(len(blocks))})</button>'
        f'<button type="button" class="kbtn" data-kind="🟢">🟢 جدید ({fa_digits(n_add)})</button>'
        f'<button type="button" class="kbtn" data-kind="🟡">🟡 ویرایش ({fa_digits(n_mod)})</button>'
        f'<button type="button" class="kbtn" data-kind="🔴">🔴 حذف ({fa_digits(n_del)})</button>'
        '<span class="sep" aria-hidden="true"></span>'
        '<button type="button" id="btn-prev" title="بخش قبلی (کلید k)">↑ قبلی</button>'
        '<button type="button" id="btn-next" title="بخش بعدی (کلید j)">↓ بعدی</button>'
        '<button type="button" id="btn-split" title="نمایش ستونی قبل و بعد در کنار هم">◫ نمای دوطرفه</button>'
        '<button type="button" id="btn-copy" title="کپی خلاصهٔ گزارش">📋 کپی</button>'
        '<button type="button" id="btn-theme" title="تغییر پوستهٔ روشن / تیره">🌓 پوسته</button>'
        '</div>'
        f'{body}'
        "<script>"
        "(function(){"
        "let curKind='',splitOn=false,navIdx=-1;"
        "const qEl=document.getElementById('q'),blocks=Array.from(document.querySelectorAll('.b'));"
        "blocks.forEach(b=>{b.dataset.origHtml=b.innerHTML;});"
        "function visibleBlocks(){return blocks.filter(el=>el.style.display!=='none');}"
        "function filterBlocks(){const q=(qEl.value||'').toLowerCase();navIdx=-1;"
        "blocks.forEach(el=>{el.classList.remove('focused');const t=el.textContent.toLowerCase();"
        "const okQ=!q||t.includes(q);const okK=!curKind||el.textContent.includes(curKind);"
        "el.style.display=(okQ&&okK)?'':'none';});}"
        "function stepBlock(delta){const vis=visibleBlocks();if(!vis.length)return;"
        "blocks.forEach(el=>el.classList.remove('focused'));"
        "navIdx=(navIdx+delta+vis.length)%vis.length;"
        "const target=vis[navIdx];target.classList.add('focused');"
        "target.scrollIntoView({block:'center',behavior:'smooth'});}"
        "document.querySelectorAll('.kbtn').forEach(btn=>btn.addEventListener('click',()=>{"
        "curKind=btn.dataset.kind||'';document.querySelectorAll('.kbtn').forEach(b=>b.classList.remove('active'));"
        "btn.classList.add('active');filterBlocks();}));"
        "qEl.addEventListener('input',filterBlocks);"
        "document.getElementById('btn-prev').addEventListener('click',()=>stepBlock(-1));"
        "document.getElementById('btn-next').addEventListener('click',()=>stepBlock(1));"
        "document.addEventListener('keydown',ev=>{"
        "if(ev.key==='/'&&document.activeElement!==qEl){ev.preventDefault();qEl.focus();}"
        "else if(document.activeElement!==qEl&&(ev.key==='j'||ev.key==='J')){ev.preventDefault();stepBlock(1);}"
        "else if(document.activeElement!==qEl&&(ev.key==='k'||ev.key==='K')){ev.preventDefault();stepBlock(-1);}});"
        "function buildSplitHtml(html){"
        "return html.replace(/🟡[^\\n]*\\n\\s*(?:⫷|🔴)[^:]*:\\s*(?:<\\/[bi]>\\s*)?<s>([\\s\\S]*?)<\\/s>\\n\\s*(?:⫸|🟢)[^:]*:\\s*(?:<\\/[bi]>\\s*)?<b><u>([\\s\\S]*?)<\\/u><\\/b>/g,"
        "'<div class=\"sbs-row\"><div class=\"sbs-col sbs-old\"><b>⫷ قبل:</b><br>$1</div><div class=\"sbs-col sbs-new\"><b>⫸ بعد:</b><br>$2</div></div>');}"
        "const splitBtn=document.getElementById('btn-split');"
        "splitBtn.addEventListener('click',()=>{splitOn=!splitOn;splitBtn.classList.toggle('active',splitOn);"
        "blocks.forEach(b=>{b.innerHTML=splitOn?buildSplitHtml(b.dataset.origHtml):b.dataset.origHtml;});filterBlocks();});"
        "const copyBtn=document.getElementById('btn-copy');"
        "copyBtn.addEventListener('click',async()=>{"
        "const txt=(document.getElementById('report-header').innerText+'\\n\\n'+visibleBlocks().map(b=>b.innerText).join('\\n\\n')).trim();"
        "try{await navigator.clipboard.writeText(txt);copyBtn.textContent='✅ کپی شد';setTimeout(()=>{copyBtn.textContent='📋 کپی';},1500);}catch(_){}});"
        "const root=document.documentElement,metaTheme=document.getElementById('meta-theme');"
        "document.getElementById('btn-theme').addEventListener('click',()=>{"
        "const isDark=root.classList.contains('dark')||(!root.classList.contains('light')&&window.matchMedia&&matchMedia('(prefers-color-scheme:dark)').matches);"
        "root.classList.toggle('light',isDark);root.classList.toggle('dark',!isDark);"
        "if(metaTheme)metaTheme.setAttribute('content',isDark?'#eef2f7':'#090d14');});"
        "})();"
        "</script></body></html>"
    )


def _page_identity(watch, url: str, page_title: str) -> str:
    """One line identifying which page changed: main page or subpage, with title and relative path.

    Example: '🏠 صفحهٔ اصلی · «سفارت آلمان - اطلاعات ویزا»'
             '📂 زیرصفحه: 2752046 · «اطلاعیه‌های ویزا»'
    """
    parts = []
    try:
        base = urlsplit(watch.url)
        cur = urlsplit(url)
    except Exception:
        base = cur = None
    if base is not None and cur is not None and base.netloc == cur.netloc:
        base_path = (base.path or "/").rstrip("/") or "/"
        cur_path = cur.path or "/"
        if cur_path == base_path or cur_path == base_path + "/":
            parts.append("🏠 <b>صفحهٔ اصلی</b>")
        else:
            rel = cur_path
            if rel.startswith(base_path + "/"):
                rel = rel[len(base_path) + 1:]
            elif rel.startswith("/"):
                rel = rel.lstrip("/")
            parts.append(f"📂 زیرصفحه: <code>{esc(truncate(rel, 80))}</code>")
    else:
        parts.append("📄 صفحه")
    if page_title:
        parts.append(f"«{esc(truncate(page_title, 100))}»")
    return " · ".join(parts)


def _keywords_line(hits: list[str]) -> str:
    return f"🔑 <b>کلمات کلیدی:</b> {esc('، '.join(hits))}" if hits else ""


def _item_noun(watch) -> str:
    host = (urlsplit(watch.url).hostname or "").lower()
    if host in ("t.me", "telegram.me"):
        return "پست"
    return "خبر" if watch.type in ("feed", "headlines") else "مورد"


def _item_icon(watch) -> str:
    return {"پست": "📢", "خبر": "📰"}.get(_item_noun(watch), "📌")


def _published(value: str, tz: tzinfo) -> str:
    """RSS (RFC 822) or ISO 8601 date in the configured timezone (Jalali)."""
    from datetime import datetime, timezone
    from email.utils import parsedate_to_datetime

    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        try:
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return truncate(clean_text(value), 60)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return fa_datetime(dt.timestamp(), tz)


# --------------------------------------------------------------------------- events

# --------------------------------------------------------------------------- layout drift

DRIFT_MIN_LINES = 8            # smaller pages are never classified: every change of a tiny page is "everything"
DRIFT_MASS = 0.5               # share of the distinct lines that was replaced
DRIFT_VOCAB = 0.35             # words (without digits) shared by old and new text, below this = new vocabulary
DRIFT_VOCAB_NO_HEADINGS = 0.2  # pages without headings need stronger proof of a redesign
DRIFT_HEADINGS = 0.5           # share of the old headings that must survive
DRIFT_COLLAPSE = 0.2           # new text shorter than this share of the old one ...
DRIFT_COLLAPSE_MIN_CHARS = 400  # ... counts only for pages that had some substance
DRIFT_SAMPLE = 6               # changes shown in the shortened message of a redesign
DRIFT_LABELS = {"mass": "تغییر گسترده", "redesign": "بازطراحی احتمالی", "collapse": "کوتاه شدن ناگهانی محتوا"}
_WORD = re.compile(r"[^\W\d_]{3,}")


@dataclass(frozen=True)
class Drift:
    """How much of a page changed at once, and whether it looks like a redesign instead of news.

    ``mass``     half of the lines or more were replaced (fine for tables of dates, news lists, ...);
    ``redesign`` ... and the vocabulary and the headings are new as well: the site was most likely rebuilt;
    ``collapse`` the text shrank to a fraction (sold out, maintenance page, half-loaded page).
    A drift never hides a change - it only labels it and, for redesign/collapse, shortens the message.
    """
    level: str = "normal"
    churn: float = 0.0
    vocab: float = 1.0
    headings: float = 1.0
    size: float = 1.0

    def as_dict(self) -> dict:
        return {"level": self.level, "churn": round(self.churn, 2), "vocab": round(self.vocab, 2),
                "headings": round(self.headings, 2), "size": round(self.size, 2)}


def _vocabulary(lines) -> set:
    return {word.lower() for line in lines for word in _WORD.findall(line)}


def assess_drift(old_lines, new_lines, old_headings, new_headings, old_chars: int, new_chars: int) -> Drift:
    """Compare two snapshots of the same page (pure function, no I/O)."""
    old_set, new_set = set(old_lines), set(new_lines)
    if len(old_set) < DRIFT_MIN_LINES:
        return Drift()
    union = len(old_set | new_set)
    churn = 1 - len(old_set & new_set) / union if union else 0.0
    old_words, new_words = _vocabulary(old_lines), _vocabulary(new_lines)
    vocab = len(old_words & new_words) / min(len(old_words), len(new_words)) if old_words and new_words else 0.0
    old_heads = {h for h in old_headings if h}
    headings = len(old_heads & {h for h in new_headings if h}) / len(old_heads) if old_heads else 1.0
    size = new_chars / old_chars if old_chars else 1.0
    level = "normal"
    if old_chars >= DRIFT_COLLAPSE_MIN_CHARS and size <= DRIFT_COLLAPSE:
        level = "collapse"
    elif churn >= DRIFT_MASS:
        level = "mass"
        structure_gone = headings < DRIFT_HEADINGS if old_heads else vocab < DRIFT_VOCAB_NO_HEADINGS
        if vocab < DRIFT_VOCAB and structure_gone:
            level = "redesign"
    return Drift(level, churn, vocab, headings, size)


def _drift_lines(drift: Drift) -> list[str]:
    if drift.level == "redesign":
        return ["🧱 <b>احتمالاً سایت بازطراحی شده:</b> بیشتر خط‌ها و عنوان‌ها یکجا عوض شده و واژگان تقریباً کاملاً جدید است.",
                "ℹ️ وضعیت جدید به‌عنوان مبنا ذخیره شد. اگر انتظارش را نداشتید، در کارت سایت «✏️ ویرایش ← 🎯 حالت پایش» "
                "را بزنید تا بخش درست دوباره انتخاب شود."]
    if drift.level == "collapse":
        return [f"📉 <b>حجم محتوا ناگهان به ~{fa_digits(round(drift.size * 100))}٪ قبل رسید.</b> ممکن است ظرفیت تمام شده، "
                "صفحهٔ نگهداری یا بارگذاری ناقص باشد.",
                "ℹ️ متن جدید پایین نشان داده شده است؛ وضعیت جدید به‌عنوان مبنا ذخیره شد."]
    return [f"🧭 <b>تغییر گسترده:</b> حدود {fa_digits(round(drift.churn * 100))}٪ از خط‌ها عوض شده؛ "
            "اگر این صفحه فهرست یا جدول تاریخ‌هاست، طبیعی است."]


@dataclass
class KeywordMatch:
    text: str
    terms: list[str]
    anchor: str = ""
    removed: bool = False
    context: str = ""

    def alarm_detail(self) -> str:
        detail = self.text
        if self.removed:
            detail = f"حذف «{'، '.join(self.terms)}» از سطر یا لینک قبلی — {detail}"
        if self.context and self.context != self.text:
            detail = f"{truncate(self.context, 90)}\n{detail}"
        return detail


def matching_changes(watch, hunks: list[Hunk], links_added: list, links_removed=()):
    """Prefer current matches for alarms. Report losses only when explicitly enabled."""
    if not watch.keywords:
        return
    matcher = KeywordMatcher.for_watch(watch)
    for h in hunks:
        if h.kind in ("add", "modify"):
            hits = matcher.find(h.new, previous=h.old)
            if hits:
                yield KeywordMatch(h.new, hits, h.anchor, context=h.context)
    for text, _ in links_added:
        hits = matcher.find(text)
        if hits:
            yield KeywordMatch(text, hits)
    if not getattr(watch, "keyword_on_remove", False):
        return
    for h in hunks:
        if not h.old:
            continue
        previous = matcher.find(h.old)
        if previous:
            present = set(matcher.find(h.new)) if h.new else set()
            lost = [kw for kw in previous if kw not in present]
            if lost:
                yield KeywordMatch(h.old, lost, h.anchor, removed=True, context=h.context)
    for text, _ in links_removed:
        hits = matcher.find(text)
        if hits:
            yield KeywordMatch(text, hits, removed=True)


def render_initial_comparison_blocks(
    watch,
    hunks_init: list[Hunk],
    links_added_init: list,
    links_removed_init: list,
    init_label: str,
    *,
    style: str = "inline",
    shown_url: str = "",
    is_json: bool = False,
) -> tuple[list[str], list[str]]:
    """Build secondary report blocks comparing the current snapshot against the pinned initial baseline."""
    counts = Counter(h.kind for h in hunks_init)
    stats = []
    if counts["add"]:
        stats.append(f"🟢 {fa_digits(counts['add'])} جدید")
    if counts["remove"]:
        stats.append(f"🔴 {fa_digits(counts['remove'])} حذف")
    if counts["modify"]:
        stats.append(f"🟡 {fa_digits(counts['modify'])} ویرایش")
    if links_added_init:
        stats.append(f"🔗 {fa_digits(len(links_added_init))} لینک تازه")
    if links_removed_init:
        stats.append(f"⛓ {fa_digits(len(links_removed_init))} لینک حذف‌شده")
    if not stats:
        msg = (
            f"{RULE}\n"
            f"📐 <b>مقایسه با اولین دیتای ثبت‌شده ({esc(init_label)}):</b>\n"
            "↩️ وضعیت فعلی سایت دقیقاً با اولین دیتای ثبت‌شده یکسان است."
        )
        return [msg], [msg]
    banner = (
        f"{RULE}\n"
        f"📐 <b>تغییرات تجمعی نسبت به اولین دیتای ثبت‌شده ({esc(init_label)}):</b>\n"
        f"📊 {' · '.join(stats)}"
    )
    short_b = [banner] + _sections(hunks_init, full=False, show_context=not is_json, style=style, base_url=shown_url) + _link_blocks(links_added_init, links_removed_init)
    full_b = [banner] + _sections(hunks_init, full=True, show_context=not is_json, style=style, base_url=shown_url) + _link_blocks(links_added_init, links_removed_init)
    return short_b, full_b


def change_event(watch, url: str, hunks: list[Hunk], links_added: list, links_removed: list,
                 ts: float, tz: tzinfo, page_title: str = "", total_chars: int = 0,
                 style: str = "", drift: Drift | None = None, *,
                 compare_note: str = "",
                 extra_blocks: list[str] | None = None,
                 extra_full_blocks: list[str] | None = None) -> tuple[dict, str, list[str]]:
    """Payload, one-line summary and keyword hits for a content change."""
    style = style or getattr(watch, "report_style", "inline")
    counts = Counter(h.kind for h in hunks)
    matched, lost = set(), set()
    match_anchor = ""
    for match in matching_changes(watch, hunks, links_added, links_removed):
        (lost if match.removed else matched).update(match.terms)
        match_anchor = match_anchor or match.anchor
    hits = [kw for kw in watch.keywords if kw in matched or kw in lost]
    stats = []
    if counts["add"]:
        stats.append(f"🟢 {fa_digits(counts['add'])} جدید")
    if counts["remove"]:
        stats.append(f"🔴 {fa_digits(counts['remove'])} حذف")
    if counts["modify"]:
        stats.append(f"🟡 {fa_digits(counts['modify'])} ویرایش")
    if links_added:
        stats.append(f"🔗 {fa_digits(len(links_added))} لینک تازه")
    if links_removed:
        stats.append(f"⛓ {fa_digits(len(links_removed))} لینک حذف‌شده")
    important_removed = _important_removed(watch, links_removed)
    is_json = getattr(watch, "type", "page") == "json"
    shown_url = watch.page_url if is_json else url
    lines = []
    if is_json and matched and "{availability}" in getattr(watch, "json_template", ""):
        from .analyzer import GOETHE, goethe_seat_opened

        if watch.json_template == GOETHE["template"] and any(
            h.kind == "modify" and goethe_seat_opened(h.old, h.new) for h in hunks
        ):
            lines.append("🎉 <b>ظرفیت/نوبت آزاد شد — هرچه زودتر ثبت‌نام کنید!</b>")
    if not is_json:
        lines.append(_page_identity(watch, url, page_title))
    lines.append("📊 <b>خلاصه:</b> " + " · ".join(stats))
    if compare_note:
        lines.append(compare_note)

    # --- Sprint 1.1: حجم تغییر ---
    if total_chars > 0:
        changed_chars = sum(len(h.new or h.old) for h in hunks)
        percent = min(100.0, 100.0 * changed_chars / total_chars)
        percent_text = fa_digits(f"{percent:.1f}".replace(".", "٫"))
        lines.append(
            f"📈 حجم تغییر: ~{percent_text}٪ از متن "
            f"({fa_number(changed_chars)} از {fa_number(total_chars)} حرف)"
        )

    compact = drift is not None and drift.level in ("redesign", "collapse")
    if drift is not None and drift.level != "normal":
        lines.extend(_drift_lines(drift))

    # --- Sprint 1.1: بخش‌های درگیر ---
    contexts = list(dict.fromkeys(h.context.strip() for h in hunks if h.context and h.context.strip()))
    if contexts:
        shown = contexts[:5]
        extra = len(contexts) - len(shown)
        text = " · ".join(esc(truncate(c, 45)) for c in shown)
        if extra > 0:
            text += f" · <i>+{fa_digits(extra)} بخش دیگر</i>"
        lines.append(f"📌 بخش‌های درگیر: {text}")

    if important_removed:
        lines.append("⚠️ <b>لینک مهم حذف شد:</b>")
        for text, _ in important_removed:
            lines.append(f"   🔗 <s>{esc(truncate(text, 80))}</s>")
    lines.append(_keywords_line([kw for kw in hits if kw in matched]))
    if lost:
        terms = "، ".join(kw for kw in hits if kw in lost)
        lines.append(f"🔻 <b>کلیدواژهٔ حذف‌شده از سطر یا لینک:</b> {esc(terms)}")
    # Sprint 4.1: direct jump link to the part of the page where the change is.
    if shown_url and shown_url.startswith(("http://", "https://")) and not is_json:
        jump_anchor = match_anchor or next((h.anchor for h in hunks if h.anchor), "")
        if jump_anchor:
            from urllib.parse import urlsplit, urlunsplit
            parts = urlsplit(shown_url)
            jump_url = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, jump_anchor))
            lines.append(f'🔗 <a href="{esc_attr(jump_url)}">پرش به بخش «{esc(truncate(jump_anchor, 40))}»</a>')
    if compact:
        icon, title = (("🧱", f"احتمال بازطراحی سایت «{esc(watch.label)}»") if drift.level == "redesign"
                       else ("📉", f"محتوای «{esc(watch.label)}» ناگهان کوتاه شد"))
    else:
        icon, title = "🚨" if hits else "🔔", f"تغییر در «{esc(watch.label)}»"
    header = _header(icon, title, ts, tz, url=shown_url, lines=lines, rule=True)
    if compact:
        # a rebuilt site changes everything at once: a short sample here, the complete diff as an attachment
        sample = [h for h in hunks if h.kind in ("add", "modify")][:DRIFT_SAMPLE] or hunks[:DRIFT_SAMPLE]
        blocks = _sections(sample, full=False, show_context=not is_json, style=style, base_url=shown_url)
        rest = len(hunks) - len(sample)
        blocks.append(f"<i>… و {fa_digits(max(rest, 0))} تغییر دیگر — گزارش کامل در فایل پیوست است.</i>")
    else:
        blocks = (_sections(hunks, full=False, show_context=not is_json, style=style, base_url=shown_url)
                  + _link_blocks(links_added, links_removed))
    full_blocks = _sections(hunks, full=True, show_context=not is_json, style=style, base_url=shown_url) + _link_blocks(links_added, links_removed)
    if extra_blocks:
        blocks = list(blocks) + list(extra_blocks)
    if extra_full_blocks:
        full_blocks = list(full_blocks) + list(extra_full_blocks)
    summary = "، ".join(s.split(" ", 1)[1] for s in stats)
    if drift is not None and drift.level != "normal":
        summary = f"{DRIFT_LABELS[drift.level]} · {summary}"
    # Word-level excerpts can omit context even when both lines fit MSG_LINE_LIMIT.
    shortened = blocks != full_blocks
    payload = _payload(header, f"<i>ادامهٔ تغییرات «{esc(watch.label)}»</i>", blocks,
                       silent=watch.silent and not hits, doc_title=f"تغییرات {watch.label}",
                       full_blocks=full_blocks, attach=shortened or compact, buttons=page_button(shown_url))
    return payload, summary, hits


def new_page_event(watch, url: str, snapshot, ts: float, tz: tzinfo) -> tuple[dict, str, list[str]]:
    hits = KeywordMatcher.for_watch(watch).find(snapshot.title, *snapshot.lines)
    title = snapshot.title or url
    lines = [f"📄 <b>{esc(truncate(title, 150))}</b>",
             f"📏 {fa_number(len(snapshot.lines))} خط متن", _keywords_line(hits)]
    header = _header("🚨" if hits else "🆕", f"صفحهٔ جدید در «{esc(watch.label)}»", ts, tz, url=url, lines=lines,
                     rule=True)
    excerpt = _grouped("", [esc(truncate(line, 600)) for line in snapshot.lines[:EXCERPT_LINES]])
    if len(snapshot.lines) > EXCERPT_LINES:
        excerpt.append(f"<i>… و {fa_number(len(snapshot.lines) - EXCERPT_LINES)} خط دیگر "
                       "(متن کامل در فایل پیوست)</i>")
    full = _grouped("", [esc(line) for line in snapshot.lines])
    shortened = len(snapshot.lines) > EXCERPT_LINES or any(len(line) > 600 for line in snapshot.lines)
    payload = _payload(header, f"<i>ادامهٔ صفحهٔ جدید «{esc(watch.label)}»</i>", excerpt,
                       silent=watch.silent and not hits, doc_title=title, full_blocks=full, attach=shortened,
                       buttons=page_button(url))
    return payload, f"صفحهٔ جدید: {truncate(title, 80)}", hits


def removed_page_event(watch, url: str, title: str, ts: float, tz: tzinfo) -> tuple[dict, str]:
    lines = [f"📄 <b>{esc(truncate(title, 150))}</b>" if title else "",
             "این صفحه دیگر باز نمی‌شود (خطای ۴۰۴ در دو بررسی پیاپی)؛ احتمالاً از سایت برداشته شده است."]
    header = _header("🗑", f"صفحه‌ای از «{esc(watch.label)}» حذف شد", ts, tz, url=url, lines=lines)
    return (_payload(header, "", [], silent=watch.silent, doc_title=None),
            f"صفحه حذف شد: {truncate(title or url, 80)}")


def _size(value: int) -> str:
    if value >= 1024 * 1024:
        return fa_digits(f"{value / (1024 * 1024):.1f}".replace(".", "٫")) + " مگابایت"
    if value >= 1024:
        return fa_number(round(value / 1024)) + " کیلوبایت"
    return fa_number(value) + " بایت"


def file_event(watch, url: str, kind: str, info: dict, ts: float, tz: tzinfo) -> tuple[dict, str]:
    name = url.rstrip("/").rsplit("/", 1)[-1] or url
    title = f"فایل جدید در «{esc(watch.label)}»" if kind == "new" else f"فایلی در «{esc(watch.label)}» عوض شد"
    lines = [f'📎 <a href="{esc_attr(url)}">{esc(truncate(name, 120))}</a>']
    if info.get("old_size") is not None and info.get("size") is not None:
        lines.append(f"📦 حجم: {_size(info['old_size'])} ← {_size(info['size'])}")
    elif info.get("size") is not None:
        lines.append(f"📦 حجم: {_size(info['size'])}")
    if info.get("content_type"):
        lines.append(f"🗂 نوع: {esc(info['content_type'])}")
    header = _header("📎", title, ts, tz, lines=lines)
    return (_payload(header, "", [], silent=watch.silent, doc_title=None, buttons=page_button(url)),
            f"فایل {'جدید' if kind == 'new' else 'تغییرکرده'}: {truncate(name, 80)}")


def _number(index: int) -> str:
    return _KEYCAPS[index - 1] if index <= len(_KEYCAPS) else f"<b>{fa_digits(index)}.</b>"


def new_items_event(watch, items: list, ts: float, tz: tzinfo, hits: list[str]) -> tuple[dict, str]:
    count = len(items)
    noun = _item_noun(watch)
    amount = f"{fa_digits(count)} {noun} تازه" if count > 1 else f"{noun} تازه"
    header = _header("🚨" if hits else _item_icon(watch), f"{amount} در «{esc(watch.label)}»", ts, tz,
                     lines=[_keywords_line(hits)], rule=True)
    blocks, full = [], []
    shortened = False
    for index, item in enumerate(items, 1):
        title = esc(truncate(item.title, 250))
        title_html = f'<a href="{esc_attr(item.url)}">{title}</a>' if item.url else title
        head = f"{_number(index)} <b>{title_html}</b>"
        body = item.text
        if body.startswith(item.title):
            body = body[len(item.title):].lstrip(" ·\n")
        when = f"\n<i>🕒 {esc(_published(item.published, tz))}</i>" if item.published else ""
        shortened = shortened or len(body) > 700
        blocks.append(head + (f"\n{quote(esc(truncate(body, 700)).splitlines())}" if body else "") + when)
        full.append(head + (f"\n{quote(esc(body).splitlines())}" if body else "") + when)
    payload = _payload(header, f"<i>ادامهٔ {noun}‌های تازهٔ «{esc(watch.label)}»</i>", blocks,
                       silent=watch.silent and not hits, doc_title=f"{noun}‌های تازه {watch.label}", full_blocks=full,
                       attach=shortened, buttons=page_button(watch.page_url))
    return payload, f"{fa_digits(count)} {noun} تازه: {truncate(items[0].title, 70)}"


def error_event(watch, error: str, count: int, hint: str, ts: float, tz: tzinfo,
                key: int | None = None) -> tuple[dict, str]:
    lines = [f"\n❌ <b>{fa_digits(count)} بار پیاپی</b> ناموفق بود. آخرین خطا:",
             f"<code>{esc(truncate(error, 400))}</code>"]
    if hint:
        lines.append(f"\n💡 <b>راهنما:</b> {hint}")
    lines.append("\n🔄 سیستم خودکار به تلاش ادامه می‌دهد (با فاصلهٔ بیشتر، تا سایت مسدودتر نکند) "
                 "و پس از رفع مشکل خبر می‌دهد.")
    header = _header("⚠️", f"مشکل در بررسی «{esc(watch.label)}»", ts, tz, url=watch.page_url, lines=lines)
    buttons = page_button(watch.page_url) or []
    if key is not None:
        buttons = [[{"text": "🧪 تست دسترسی", "callback_data": f"+dg:{key}"},
                    {"text": "📄 کارت سایت", "callback_data": f"+c:{key}"}]] + buttons
    return (_payload(header, "", [], silent=False, doc_title=None, buttons=buttons or None),
            f"خطا ×{count}: {truncate(error, 100)}")


def recovered_event(watch, down_seconds: float, ts: float, tz: tzinfo) -> tuple[dict, str]:
    lines = [f"⏱ مدت اختلال: {human_duration(down_seconds)}", "پایش عادی ادامه دارد."]
    header = _header("✅", f"«{esc(watch.label)}» دوباره با موفقیت بررسی شد", ts, tz, url=watch.page_url,
                     lines=lines)
    return _payload(header, "", [], silent=True, doc_title=None, buttons=page_button(watch.page_url)), "رفع شد"


def info_event(header_html: str, blocks: list[str] | None = None, silent: bool = True,
               buttons: list | None = None) -> dict:
    return _payload(header_html, "", list(blocks or []), silent=silent, doc_title=None, buttons=buttons)


def digest_payload(watch, payloads: list[dict], first_ts: float, last_ts: float) -> dict:
    """Merge several pending payloads of one watch (used while a cooldown is active)."""
    header = (f"🔔 <b>{fa_digits(len(payloads))} رویداد در «{esc(watch.label)}»</b>\n"
              f"⏳ طی {human_duration(last_ts - first_ts)} گذشته (حالت تجمیع / cooldown)")
    blocks: list[str] = []
    full_blocks: list[str] = []
    for index, payload in enumerate(payloads, 1):
        marker = f"<b>{SEPARATOR} {fa_digits(index)} {SEPARATOR}</b>\n{payload['header']}"
        blocks.append(marker)
        blocks.extend(payload["blocks"])
        full_blocks.append(marker)
        full_blocks.extend(payload.get("full_blocks") or payload["blocks"])
    return _payload(header, f"<i>ادامهٔ رویدادهای «{esc(watch.label)}»</i>", blocks,
                    silent=all(p.get("silent") for p in payloads), doc_title=f"رویدادهای {watch.label}",
                    full_blocks=full_blocks, attach=any(p.get("attach") for p in payloads),
                    buttons=page_button(watch.page_url))
