"""The Telegram Mini App front end (one self-contained HTML page: CSS, markup and JavaScript).

It lives apart from ``miniapp.py`` (the REST API) so that the page can be read, linted and tested on its own -
``tests/test_welle4a.py`` loads it in a real browser. All text that comes from monitored sites is escaped here;
the ready-made diff HTML (``header_html`` / ``blocks_html``) is escaped on the server (``report.py``).

Design notes (governed by DESIGN.md)
* Phone first (Telegram opens it at ~390 px), light and dark: the colours follow Telegram's theme variables,
  and the semantic colours (green / red / amber) have a darker set for the light theme so that they stay readable.
* Every clickable thing is a real <button> or <a>: it can be reached and used with the keyboard and a screen reader.
* Transitions are explicit and compositor-friendly; hover states only fire on fine pointers; numbers use tabular-nums.
* Includes a 0ms Ctrl+K command palette, 7-day SVG activity pulse, live selector preview sandbox, HTML diff export,
  and portable JSON watch backup export/import.
"""

import hashlib

MINIAPP_CSS = r""":root {
  color-scheme: dark;
  --bg: var(--tg-theme-secondary-bg-color, #0b0f17);
  --card: var(--tg-theme-bg-color, #151c28);
  --surface-2: color-mix(in srgb, var(--card) 82%, #ffffff 6%);
  --surface-3: color-mix(in srgb, var(--card) 72%, #ffffff 12%);
  --border: rgba(148, 163, 184, 0.2);
  --border-strong: rgba(148, 163, 184, 0.34);
  --text: var(--tg-theme-text-color, #f1f5f9);
  --muted: var(--tg-theme-hint-color, #9aa8bd);
  --primary: var(--tg-theme-button-color, #2563eb);
  --primary-fg: var(--tg-theme-button-text-color, #ffffff);
  --radius: 14px;
  --ease-out: cubic-bezier(0.23, 1, 0.32, 1);
  --success: #34d399; --success-bg: rgba(52, 211, 153, 0.15);
  --danger: #f87171;  --danger-bg: rgba(248, 113, 113, 0.15);
  --warn: #fbbf24;    --warn-bg: rgba(251, 191, 36, 0.15);
  --link: #7aa7ff;
}
:root.light {
  color-scheme: light;
  --bg: var(--tg-theme-secondary-bg-color, #eef1f6);
  --card: var(--tg-theme-bg-color, #ffffff);
  --surface-2: #f4f6fa;
  --surface-3: #e8edf5;
  --text: var(--tg-theme-text-color, #0f172a);
  --muted: var(--tg-theme-hint-color, #566074);
  --primary: var(--tg-theme-button-color, #1d4ed8);
  --success: #047857; --success-bg: rgba(4, 120, 87, 0.12);
  --danger: #b91c1c;  --danger-bg: rgba(185, 28, 28, 0.1);
  --warn: #92400e;    --warn-bg: rgba(180, 83, 9, 0.12);
  --link: #1d4ed8;
  --border: rgba(60, 60, 67, 0.18);
  --border-strong: rgba(60, 60, 67, 0.3);
}
* { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
[hidden] { display: none !important; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0; padding: 0 0 calc(70px + env(safe-area-inset-bottom));
  font-family: Vazirmatn, system-ui, -apple-system, 'Segoe UI', Tahoma, sans-serif;
  background: var(--bg); color: var(--text); line-height: 1.6; font-size: 14px;
}
button, input, select, textarea { font-family: inherit; }
button, a, summary, input, select { touch-action: manipulation; }
select option { background: var(--card); color: var(--text); }
:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; border-radius: 6px; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.skip-link {
  position: fixed; top: -120px; inset-inline-start: 12px; z-index: 200;
  padding: 8px 14px; min-height: 40px; border-radius: 10px;
  background: var(--primary); color: var(--primary-fg); font-weight: 700; text-decoration: none;
}
.skip-link:focus { top: 10px; }
a { color: var(--link); }
.container { max-width: 780px; margin: 0 auto; padding: 10px 12px; }

/* ---- header */
header.top {
  position: sticky; top: 0; z-index: 30; background: var(--card); border-bottom: 1px solid var(--border);
  padding: 8px 12px; padding-top: calc(8px + env(safe-area-inset-top));
  display: flex; justify-content: space-between; align-items: center; gap: 8px;
}
.brand { display: flex; align-items: center; gap: 10px; min-width: 0; background: none; border: none; color: inherit;
  padding: 0; cursor: pointer; text-align: start; min-height: 44px; }
.brand-icon { width: 36px; height: 36px; border-radius: 10px; flex: none; color: #fff;
  background: linear-gradient(135deg, #2563eb, #1e40af); display: flex; align-items: center; justify-content: center;
  box-shadow: inset 0 1px 0 rgba(255,255,255,0.22); }
.brand-text { min-width: 0; }
.brand h1 { font-size: 16px; line-height: 1.45; margin: 0; font-weight: 700; white-space: nowrap;
  overflow: hidden; text-overflow: ellipsis; letter-spacing: -0.01em; }
.brand small { font-size: 11px; color: var(--muted); display: block; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-variant-numeric: tabular-nums; }
.top-actions { display: flex; gap: 6px; flex: none; }

/* ---- controls */
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 8px 14px;
  border-radius: 10px; border: 1px solid var(--border); background: var(--card); color: var(--text);
  font-size: 13px; font-weight: 600; cursor: pointer; min-height: 44px; text-decoration: none;
  transition: transform 140ms var(--ease-out), background-color 140ms var(--ease-out), border-color 140ms var(--ease-out), opacity 140ms linear;
}
.btn:active { transform: scale(0.97); }
.btn[disabled] { opacity: .6; cursor: progress; }
.btn.primary { background: var(--primary); color: var(--primary-fg); border-color: transparent; }
.btn.success { background: var(--success-bg); color: var(--success); border-color: transparent; }
.btn.danger { background: var(--danger-bg); color: var(--danger); border-color: transparent; }
.btn.sm { padding: 5px 12px; font-size: 12px; min-height: 40px; border-radius: 9px; }
.icon-btn { width: 44px; min-height: 44px; padding: 0; font-size: 18px; }
@media (hover: hover) and (pointer: fine) {
  .btn:not([disabled]):not(.primary):not(.success):not(.danger):hover { background: var(--surface-2); border-color: var(--border-strong); }
  .btn.primary:not([disabled]):hover { filter: brightness(1.07); }
  .fchip[aria-pressed="false"]:hover { background: var(--surface-2); border-color: var(--border-strong); }
  .site-card:hover { border-color: var(--border-strong); }
  .cmd-item:hover { background: var(--surface-2); }
}
.input {
  width: 100%; padding: 10px 12px; min-height: 44px; border-radius: 10px; border: 1px solid var(--border);
  background: var(--bg); color: var(--text); font-size: 14px;
  transition: border-color 140ms var(--ease-out), background-color 140ms var(--ease-out);
}
.input:focus { border-color: var(--primary); }
textarea.input { min-height: 0; }
label.lbl { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }
.badge {
  display: inline-flex; align-items: center; gap: 4px; padding: 2px 9px; border-radius: 999px;
  font-size: 11.5px; font-weight: 600; white-space: nowrap; font-variant-numeric: tabular-nums;
}
.badge.ok { background: var(--success-bg); color: var(--success); }
.badge.error, .badge.broken { background: var(--danger-bg); color: var(--danger); }
.badge.paused, .badge.pending, .badge.warn { background: var(--warn-bg); color: var(--warn); }
.badge.neutral { background: rgba(148, 163, 184, 0.16); color: var(--muted); }
.badge.info { background: color-mix(in srgb, var(--primary) 16%, transparent); color: var(--link); }

/* ---- health strip & 7-day telemetry spark-bars */
.health { width: 100%; text-align: start; display: flex; align-items: center; gap: 10px; padding: 10px 12px; min-height: 48px;
  border-radius: var(--radius); border: 1px solid var(--border); background: var(--card); color: var(--text); cursor: pointer; margin-bottom: 10px;
  transition: border-color 140ms var(--ease-out), background-color 140ms var(--ease-out); }
.health .dot { width: 10px; height: 10px; border-radius: 50%; flex: none; background: var(--success); }
.health.warn .dot { background: var(--warn); } .health.error .dot { background: var(--danger); }
.health .txt { flex: 1; min-width: 0; font-weight: 600; font-size: 13px; }
.health .txt small { display: block; font-weight: 400; color: var(--muted); font-size: 12px; font-variant-numeric: tabular-nums; }
.health .chev { color: var(--muted); transition: transform 160ms var(--ease-out); } .health[aria-expanded="true"] .chev { transform: rotate(180deg); }
.health-detail { border: 1px solid var(--border); background: var(--card); border-radius: var(--radius); padding: 8px 12px; margin: -4px 0 10px; }
.health-detail li { list-style: none; padding: 8px 0; border-bottom: 1px solid var(--border); font-size: 13px; }
.health-detail li:last-child { border-bottom: none; }
.health-detail ul { margin: 0; padding: 0; }
.link-btn { background: none; border: none; color: var(--link); padding: 0; font-size: inherit; text-decoration: underline; cursor: pointer; text-align: start; }

.spark-card { background: var(--bg); border: 1px solid var(--border); border-radius: 11px; padding: 8px 10px; margin-top: 8px; }
.spark-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 12px; margin-bottom: 4px; }
.spark-meta { color: var(--muted); font-variant-numeric: tabular-nums; font-size: 11.5px; }
.spark-svg { width: 100%; height: 42px; display: block; }

/* ---- filter chips & toolbar */
.chips { display: flex; gap: 6px; overflow-x: auto; padding: 2px 0 8px; scrollbar-width: none; }
.chips::-webkit-scrollbar { display: none; }
.fchip { flex: none; min-height: 40px; padding: 6px 14px; border-radius: 999px; border: 1px solid var(--border); background: var(--card);
  color: var(--text); font-size: 13px; font-weight: 600; cursor: pointer; white-space: nowrap;
  transition: background-color 140ms var(--ease-out), border-color 140ms var(--ease-out), transform 140ms var(--ease-out); }
.fchip:active { transform: scale(0.97); }
.fchip[aria-pressed="true"] { background: var(--primary); color: var(--primary-fg); border-color: transparent; }
.fchip .n { opacity: .88; margin-inline-start: 4px; font-weight: 700; font-variant-numeric: tabular-nums; }
.toolbar { display: flex; gap: 6px; margin-bottom: 10px; }
.toolbar .input { flex: 1; min-width: 0; }
.toolbar .btn { padding: 8px 11px; flex: none; }

/* ---- site cards */
.site-card { display: flex; align-items: stretch; gap: 4px; background: var(--card); border: 1px solid var(--border);
  border-inline-start: 4px solid var(--border); border-radius: var(--radius); margin-bottom: 8px;
  transition: border-color 140ms var(--ease-out); }
.site-card.st-ok { border-inline-start-color: var(--success); }
.site-card.st-error { border-inline-start-color: var(--danger); }
.site-card.st-warn, .site-card.st-paused { border-inline-start-color: var(--warn); }
.card-open { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 3px; text-align: start; padding: 11px 12px;
  background: none; border: none; color: inherit; cursor: pointer; border-radius: var(--radius); min-height: 44px; }
.card-title { font-size: 15px; font-weight: 700; line-height: 1.45; overflow-wrap: anywhere; }
.card-badges { display: flex; flex-wrap: wrap; gap: 5px; }
.card-host { font-size: 12px; color: var(--muted); direction: ltr; text-align: start; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.card-times { font-size: 12px; color: var(--muted); display: flex; flex-wrap: wrap; gap: 0 12px; font-variant-numeric: tabular-nums; }
.card-times span { white-space: nowrap; }
.card-note { font-size: 12.5px; }
.card-note.err { color: var(--danger); } .card-note.warn { color: var(--warn); }
.card-side { display: flex; align-items: center; padding-inline-end: 6px; }
.skeleton { height: 92px; border-radius: var(--radius); margin-bottom: 8px; border: 1px solid var(--border);
  background: linear-gradient(90deg, var(--card), color-mix(in srgb, var(--card) 85%, var(--muted)), var(--card)); background-size: 200% 100%;
  animation: shimmer 1.3s linear infinite; }
@keyframes shimmer { from { background-position: 100% 0; } to { background-position: -100% 0; } }
@media (prefers-reduced-motion: reduce) { .skeleton { animation: none; } * { transition: none !important; } }

/* ---- boxes, tabs, settings */
.panel-box { background: var(--card); border: 1px solid var(--border); border-radius: var(--radius); padding: 14px; margin-bottom: 10px; }
.panel-box h2, .panel-box h3, .panel-box h4 { margin: 0 0 8px; }
.notice { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 12px;
  border-radius: 12px; border: 1px solid transparent; margin-bottom: 10px; font-size: 13px; }
.notice.warn { background: var(--warn-bg); border-color: var(--warn); } .notice.info { background: color-mix(in srgb, var(--primary) 12%, transparent); border-color: var(--primary); }
.notice.err { background: var(--danger-bg); border-color: var(--danger); }
.notice .grow { flex: 1; min-width: 180px; } .notice small { display: block; color: var(--muted); font-size: 12px; }
.meta-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
.tabs { display: flex; gap: 4px; margin: 10px 0; padding: 4px; border-radius: 12px; background: var(--card); border: 1px solid var(--border); }
.tab { flex: 1; min-width: 0; padding: 8px 4px; min-height: 44px; border-radius: 9px; border: none; background: transparent; color: var(--muted);
  font-size: 12.5px; font-weight: 600; cursor: pointer; line-height: 1.3;
  transition: background-color 140ms var(--ease-out), color 140ms var(--ease-out); }
.tab[aria-selected="true"] { background: var(--primary); color: var(--primary-fg); }
.facts { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.fact { background: var(--bg); border-radius: 10px; padding: 8px 10px; border: 1px solid var(--border); }
.fact span { display: block; font-size: 11.5px; color: var(--muted); } .fact b { font-size: 13px; overflow-wrap: anywhere; font-variant-numeric: tabular-nums; }
.group-title { font-size: 12px; font-weight: 700; color: var(--muted); margin: 14px 2px 6px; letter-spacing: .02em; }
.setting-row { display: flex; align-items: center; gap: 12px; padding: 12px 0; border-bottom: 1px solid var(--border); }
.setting-row:last-child { border-bottom: none; }
.setting-info { flex: 1; min-width: 0; } .setting-info b { display: block; font-size: 14px; } .setting-info small { color: var(--muted); font-size: 12px; display: block; }
.setting-row.stack { flex-direction: column; align-items: stretch; gap: 8px; }
.row-inline { display: flex; gap: 8px; align-items: center; }
.switch { position: relative; width: 52px; min-width: 52px; height: 32px; background: rgba(148, 163, 184, 0.45); border-radius: 99px; cursor: pointer;
  transition: background-color 160ms var(--ease-out); flex: none; border: none; padding: 0; }
.switch::after { content: ""; position: absolute; top: 4px; right: 4px; width: 24px; height: 24px; background: #fff; border-radius: 50%;
  transition: transform 160ms var(--ease-out); }
.switch.on { background: #059669; } .switch.on::after { transform: translateX(-20px); }
.diff-block { background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; margin-top: 8px; white-space: pre-wrap;
  unicode-bidi: plaintext; overflow-wrap: anywhere; font-size: 13px; line-height: 1.85; }
.diff-block blockquote { margin: 6px 0; padding: 6px 10px; border-inline-start: 3px solid var(--primary); background: rgba(59,130,246,0.07); border-radius: 6px; }
.diff-block s { color: var(--danger); background: var(--danger-bg); padding: 0 3px; border-radius: 4px; }
.diff-block b u { color: var(--success); background: var(--success-bg); text-decoration: none; padding: 0 3px; border-radius: 4px; }
.diff-block a { color: var(--link); }
.sbs-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin: 6px 0; white-space: pre-wrap; }
@media (max-width: 560px) { .sbs-grid { grid-template-columns: 1fr; } }
.sbs-cell { padding: 7px 9px; border-radius: 8px; border: 1px solid var(--border); font-size: 12.5px; }
.sbs-old { background: var(--danger-bg); color: var(--danger); }
.sbs-new { background: var(--success-bg); color: var(--success); }
details.event { background: var(--card); border: 1px solid var(--border); border-radius: 12px; margin-bottom: 8px; }
details.event > summary { list-style: none; cursor: pointer; padding: 10px 12px; min-height: 44px; display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
details.event > summary::-webkit-details-marker { display: none; }
details.event > summary .when { font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums; }
details.event > summary .sum { flex-basis: 100%; font-size: 13px; font-weight: 600; overflow-wrap: anywhere; }
details.event[open] > summary { border-bottom: 1px solid var(--border); }
details.event .body { padding: 0 12px 12px; }
.ev-foot { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 8px; }

/* ---- smart analyzer choice cards & challenge ripple */
.choice-list { display: flex; flex-direction: column; gap: 6px; margin-top: 6px; }
.choice-btn { width: 100%; text-align: start; padding: 10px 12px; min-height: 48px; border-radius: 11px; border: 1px solid var(--border);
  background: var(--bg); color: var(--text); cursor: pointer; display: flex; flex-direction: column; gap: 2px;
  transition: border-color 140ms var(--ease-out), background-color 140ms var(--ease-out); }
.choice-btn.active { border-color: var(--primary); background: color-mix(in srgb, var(--primary) 13%, var(--bg)); }
.choice-btn b { font-size: 13.5px; }
.choice-btn small { font-size: 12px; color: var(--muted); }
.preview-box { background: var(--bg); border: 1px dashed var(--border); border-radius: 10px; padding: 8px 10px; font-size: 12px;
  max-height: 180px; overflow-y: auto; white-space: pre-wrap; unicode-bidi: plaintext; color: var(--muted); margin-top: 6px; }
.ch-ripple { position: absolute; width: 24px; height: 24px; border: 2.5px solid #38bdf8; border-radius: 50%;
  transform: translate(-50%, -50%); pointer-events: none; display: none; box-shadow: 0 0 0 4px rgba(56,189,248,.25); }

/* ---- instant command palette (0ms transition per Emil Kowalski frequency rule) */
#modal-cmd { align-items: flex-start; padding-top: max(12px, 7vh); transition: none !important; }
#modal-cmd .modal { border-radius: 16px; max-width: 520px; padding: 12px; transition: none !important; }
.cmd-list { display: flex; flex-direction: column; gap: 4px; max-height: 58vh; overflow-y: auto; margin-top: 8px; }
.cmd-item {
  width: 100%; min-height: 44px; padding: 8px 10px; border-radius: 10px; border: 1px solid transparent;
  background: transparent; color: var(--text); cursor: pointer; text-align: start;
  display: flex; justify-content: space-between; align-items: center; gap: 8px;
}
.cmd-item.active { background: color-mix(in srgb, var(--primary) 15%, var(--card)); border-color: var(--primary); }
.cmd-item small { color: var(--muted); font-size: 11.5px; direction: ltr; }

.toast { position: fixed; bottom: calc(18px + env(safe-area-inset-bottom)); left: 50%; transform: translateX(-50%); max-width: 92vw; background: #1e293b; color: #fff;
  padding: 10px 18px; border-radius: 14px; font-size: 13px; font-weight: 600; box-shadow: 0 8px 24px rgba(0,0,0,.4); z-index: 100; display: none; text-align: center; }
.modal-backdrop { position: fixed; inset: 0; background: rgba(0,0,0,.6); z-index: 60; display: none; align-items: flex-end; justify-content: center; }
.modal { background: var(--card); border: 1px solid var(--border); border-radius: 18px 18px 0 0; max-width: 560px; width: 100%; max-height: 92vh; overflow-y: auto;
  overscroll-behavior: contain; padding: 18px 16px calc(18px + env(safe-area-inset-bottom)); }
@media (min-width: 600px) { .modal-backdrop { align-items: center; padding: 14px; } .modal { border-radius: 16px; } }
.modal h2 { font-size: 17px; margin: 0 0 12px; }
.chipx { display: inline-flex; align-items: center; padding: 4px 10px; border-radius: 99px; background: color-mix(in srgb, var(--primary) 15%, transparent); color: var(--link); font-size: 12px; }
img.live-shot { width: 100%; border-radius: 10px; border: 1px solid var(--border); margin-top: 8px; }
.empty { text-align: center; color: var(--muted); padding: 26px 12px; }
.empty .big { font-size: 34px; display: block; margin-bottom: 6px; }

/* ---- view switch, bulk mode, persona profiles ---- */
.view-switch { display: flex; gap: 4px; background: color-mix(in srgb, var(--card) 60%, var(--bg)); padding: 4px; border-radius: 12px; margin-bottom: 10px; border: 1px solid var(--border); }
.vtab { flex: 1; min-height: 40px; border: none; background: transparent; color: var(--muted); border-radius: 9px; font-size: 13px; font-weight: 600; cursor: pointer; transition: all 120ms var(--ease-out); display: flex; align-items: center; justify-content: center; gap: 6px; }
.vtab.active { background: var(--card); color: var(--text); box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
.bulk-bar { position: sticky; bottom: calc(12px + env(safe-area-inset-bottom)); z-index: 40; background: var(--card); border: 1px solid var(--primary); border-radius: 14px; padding: 10px 14px; box-shadow: 0 8px 24px rgba(0,0,0,0.25); display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 10px; }
.site-check { width: 34px; height: 34px; border-radius: 8px; border: 1.5px solid var(--border); background: var(--bg); color: #fff; cursor: pointer; display: flex; align-items: center; justify-content: center; flex-shrink: 0; margin-inline-end: 8px; align-self: center; transition: all 120ms; }
.site-check.checked { background: var(--primary); border-color: var(--primary); }
.site-card.selected { border-color: var(--primary); background: color-mix(in srgb, var(--primary) 8%, var(--card)); }
.profile-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(140px, 1fr)); gap: 8px; margin: 8px 0; }
.profile-btn { padding: 10px 12px; border-radius: 12px; border: 1px solid var(--border); background: var(--bg); color: var(--text); cursor: pointer; text-align: start; display: flex; flex-direction: column; gap: 3px; min-height: 52px; transition: all 120ms; }
.profile-btn:hover, .profile-btn.active { border-color: var(--primary); background: color-mix(in srgb, var(--primary) 12%, var(--card)); }
.profile-btn b { font-size: 12.5px; display: flex; align-items: center; gap: 4px; }
.profile-btn small { font-size: 11px; color: var(--muted); line-height: 1.35; }
.u-s0 { margin-bottom:8px; }
.u-s1 { display:flex;align-items:center;gap:8px; }
.u-s2 { display:flex;gap:6px;flex-wrap:wrap; }
.u-s3 { display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px; }
.u-s4 { display:flex;flex-direction:column;gap:12px; }
.u-s5 { flex:1; }
.u-s6 { padding:0; }
.u-s7 { display:flex;gap:8px;justify-content:flex-end; }
.u-s8 { display:flex;justify-content:flex-end;margin-top:14px; }
.u-s9 { max-width:640px; }
.u-s10 { max-width:660px; }
.u-s11 { margin:0;font-size:15px; }
.u-s12 { max-width:680px; }
.u-s13 { display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;gap:8px;flex-wrap:wrap; }
.u-s14 { margin:0; }
.u-s15 { display:flex;gap:6px;align-items:center; }
.u-s16 { font-size:12px;color:var(--muted);margin:0 0 8px; }
.u-s17 { position:relative;background:#000;border-radius:10px;overflow:hidden;border:1px solid var(--border); }
.u-s18 { width:100%;display:block;cursor:crosshair; }
.u-s19 { margin-top:8px; }
.u-s20 { display:flex;gap:6px;flex-wrap:wrap;margin-top:10px;justify-content:space-between; }
.u-s21 { vertical-align:middle;display:inline-block; }
.u-s22 { display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;gap:8px; }
.u-s23 { display:flex;justify-content:space-between;align-items:center;font-size:12px;color:var(--muted);gap:8px;flex-wrap:wrap; }
.u-s24 { display:flex;gap:8px;align-items:center; }
.u-s25 { margin-top:6px; }
.u-s26 { margin:0;height:70px; }
.u-s27 { font-size:18px;line-height:1.5; }
.u-s28 { font-size:12px;word-break:break-all;display:inline-block; }
.u-s29 { display:flex;gap:8px;flex-wrap:wrap;margin-top:10px; }
.u-s30 { margin:10px 0 0; }
.u-s31 { margin-top:10px; }
.u-s32 { display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;flex-wrap:wrap; }
.u-s33 { flex-wrap:wrap; }
.u-s34 { max-width:210px; }
.u-s35 { width:96px; }
.u-s36 { display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap; }
.u-s37 { font-size:15px; }
.u-s38 { display:flex;gap:8px;margin-top:8px;flex-wrap:wrap; }
.u-s39 { display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px; }
.u-s40 { font-size:15px;margin:0; }
.u-s41 { padding:8px 0;border-bottom:1px solid var(--border);font-size:12px; }
.u-s42 { font-weight:700; }
.u-s43 { display:inline-block;word-break:break-all; }
.u-s44 { color:var(--muted); }
.u-s45 { margin:0;background:var(--bg); }
.u-s46 { display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px; }
.u-s47 { font-size:12.5px;padding:4px 0;border-bottom:1px solid var(--border); }
.u-s48 { font-size:12px;color:var(--muted); }
.u-s49 { margin:6px 0 0; }
.u-s50 { color:var(--text); }
.u-s51 { font-size:11.5px;color:var(--muted);margin-bottom:4px; }
.u-s52 { padding:14px; }
.u-s53 { margin:0;padding:10px 12px; }
.u-s54 { font-size:12px;color:var(--muted);margin-bottom:4px; }
.u-s55 { font-size:13px; }
.u-s56 { display:flex;gap:8px;flex-wrap:wrap; }
.u-s57 { display:flex;align-items:center;gap:8px;font-size:.82rem;color:var(--muted);cursor:pointer; }
.u-s58 { display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap; }
.u-s59 { display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap; }
.u-s60 { font-size:12px;display:flex;flex-direction:column;gap:3px;flex:1;min-width:190px; }
.u-s61 { display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:8px; }
.u-s62 { font-size:12px;display:flex;flex-direction:column;gap:3px; }
.u-s63 { display:flex;align-items:center;gap:8px;font-size:12.5px;cursor:pointer; }
.u-s64 { margin-bottom:8px;padding:10px 12px; }
.u-s65 { display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px;flex-wrap:wrap; }
.u-s66 { display:flex;align-items:center;gap:6px;min-width:0; }
.u-s67 { padding:2px 8px;min-height:28px;font-weight:700; }
.u-s68 { font-size:11px;color:var(--muted); }
.u-s69 { font-size:12px;line-height:1.6;color:var(--text); }
.u-s70 { font-size:11px;color:var(--muted);direction:ltr;text-align:left;word-break:break-all;margin-top:2px; }
.u-s71 { margin-top:6px;display:flex;gap:6px;flex-wrap:wrap; }
.u-s72 { display:flex;justify-content:space-between;align-items:center;margin-bottom:6px; }
.u-s73 { margin:0 0 10px;padding:10px 12px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap; }
.u-s74 { display:flex;flex-direction:column;gap:2px; }
.u-s75 { color:var(--muted);font-size:12px; }
.u-s76 { margin-top:20px;text-align:center;padding:24px 16px; }
.u-s77 { font-size:40px;margin-bottom:8px; }
.u-s78 { margin:0 0 8px; }
.u-s79 { color:var(--muted);font-size:13px;margin:0; }
.u-s80 { margin-top:20px;padding:20px 16px; }
.u-s81 { text-align:center;margin-bottom:14px; }
.u-s82 { font-size:38px;margin-bottom:6px; }
.u-s83 { margin:0 0 6px; }
.u-s84 { border:none;padding:0; }
.u-s85 { margin-top:12px;text-align:center; }
.u-s86 { height:64px; }
.u-s87 { padding:10px 0; }
.u-s88 { display:flex;gap:6px;flex-wrap:wrap;margin-top:4px; }
.u-s89 { padding:16px 8px; }
.u-s90 { padding-top:0; }
.u-s91 { height:90px; }
.u-s92 { margin-top:8px;background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:8px 10px; }
.u-s93 { cursor:pointer;font-size:12.5px;font-weight:600; }
.u-s94 { margin-inline-start:6px; }
.u-s95 { display:flex;flex-direction:column;gap:8px;margin-top:10px; }
.u-s96 { display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:8px; }
.u-s97 { display:flex;gap:12px;flex-wrap:wrap;font-size:12.5px; }
.u-s98 { display:flex;align-items:center;gap:5px;cursor:pointer; }
.u-s99 { display:flex;gap:6px;flex-wrap:wrap;margin-top:6px; }
.u-s100 { padding:12px; }
.u-s101 { display:flex;justify-content:space-between;align-items:center;gap:8px;padding:6px 0;border-bottom:1px solid var(--border);font-size:12.5px; }
.u-s102 { margin:0 0 12px;background:var(--bg); }
.u-s103 { display:flex;gap:12px;flex-wrap:wrap;font-size:13px; }
.u-s104 { width:76px; }
.u-s105 { margin-top:12px; }
.u-s106 { margin:8px 0; }
.u-s107 { display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px; }
.u-s108 { margin:0 0 10px;background:var(--bg);max-height:46vh;overflow-y:auto;line-height:1.8;font-size:13.5px;word-break:break-word; }
.u-s109 { display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px; }
.u-s110 { padding:8px 0 0; }
"""

MINIAPP_JS = r"""const tg = window.Telegram && window.Telegram.WebApp ? window.Telegram.WebApp : null;
if (tg) {
  tg.ready();
  tg.expand();
  if (tg.BackButton) tg.BackButton.onClick(() => showHome());
  if (tg.onEvent) tg.onEvent("themeChanged", () => applyTheme());
}

// ---- theme: Telegram's own scheme first, then its colour variables, then the system setting
function applyTheme() {
  let light = null;
  const pref = localStorage.getItem("wm_theme_preference");
  if (pref === "dark") light = false;
  else if (pref === "light") light = true;
  if (light === null && tg && tg.colorScheme) light = tg.colorScheme === "light";
  if (light === null) {
    const bg = getComputedStyle(document.documentElement).getPropertyValue("--tg-theme-bg-color").trim();
    const m = /^#([0-9a-f]{6})$/i.exec(bg);
    if (m) {
      const n = parseInt(m[1], 16);
      light = (0.299 * (n >> 16) + 0.587 * ((n >> 8) & 255) + 0.114 * (n & 255)) > 150;
    }
  }
  if (light === null) light = !!(window.matchMedia && matchMedia("(prefers-color-scheme: light)").matches);
  document.documentElement.classList.toggle("light", light);
  document.documentElement.classList.toggle("dark", !light);
  const metaTheme = document.getElementById("meta-theme-color");
  if (metaTheme) metaTheme.setAttribute("content", light ? "#eef1f6" : "#0b0f17");
}
applyTheme();

function svgIcon(name, size = 16) {
  const icons = {
    check: '<path d="M20 6 9 17l-5-5"/>',
    refresh: '<path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/>',
    settings: '<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>',
    plus: '<path d="M5 12h14"/><path d="M12 5v14"/>',
    bell: '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>',
    camera: '<path d="M14.5 4h-5L7 7H4a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-3l-2.5-3z"/><circle cx="12" cy="13" r="3"/>',
    clock: '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    trash: '<path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>',
    copy: '<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
    shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
  };
  const body = icons[name] || '';
  return `<svg class="u-s21" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`;
}

const FALLBACK_PROFILES = [
  {id: "embassy", icon: "landmark", label: "نوبت سفارت و ویزا", desc: "هشدار و بیدارباش فوری + خزش صفحات نوبت",
   type_hint: "page", defaults: {interval_seconds: 120, alarm: true, crawl_enabled: true, report_style: "before_after", keywords: ["نوبت", "ویزا", "Termin", "appointment"]}},
  {id: "exam", icon: "graduation", label: "ظرفیت آزمون (گوته و آیلتس)", desc: "پایش برخط و سریع ظرفیت‌ها",
   type_hint: "json", defaults: {interval_seconds: 60, alarm: true, crawl_enabled: false, keywords: ["جای خالی", "buchbar", "verfügbar"]}},
  {id: "official", icon: "building", label: "اطلاعیهٔ دانشگاه و سازمان", desc: "فهرست اطلاعیه‌ها با خزش زیرصفحه‌ها",
   type_hint: "page", defaults: {interval_seconds: 900, crawl_enabled: true, report_style: "inline"}},
  {id: "news", icon: "newspaper", label: "اخبار و رسانه", desc: "فقط تیترهای تازه به‌صورت بی‌صدا",
   type_hint: "headlines", defaults: {interval_seconds: 300, silent: true, crawl_enabled: false}},
  {id: "telegram", icon: "send", label: "کانال عمومی تلگرام", desc: "پست‌های تازه و اطلاعیه‌ها",
   type_hint: "items", defaults: {interval_seconds: 180, crawl_enabled: false}},
  {id: "price_api", icon: "chart", label: "قیمت، موجودی و API", desc: "مقایسهٔ دوطرفه همراه عکس صفحه",
   type_hint: "page", defaults: {interval_seconds: 600, crawl_enabled: false, report_style: "side_by_side", notify_mode: "both"}}
];
const allProfiles = FALLBACK_PROFILES;
const PROFILE_EMOJIS = {landmark: "🏛", graduation: "🎓", building: "🏢", newspaper: "📰", send: "✈️", chart: "📈"};

let homeView = "sites"; // 'sites' | 'events'
let bulkMode = false;
const selectedSiteKeys = new Set();
let eventsFeed = [];
let eventsFeedKind = "all";
let activeProfileId = null;

const params = new URLSearchParams(window.location.search);
// the admin token (only used outside a Telegram Web App button) arrives in the URL fragment, which is never
// sent to the server; it is read once and removed from the address bar
const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ""));
const urlToken = hashParams.get("t") || "";
if (urlToken && window.history && history.replaceState) {
  history.replaceState(null, "", window.location.pathname + window.location.search);
}
const initialSiteKey = params.get("site") ? parseInt(params.get("site"), 10) : null;
const initialSiteTab = params.get("tab") || "overview";

let appState = null;
let appSig = "";
let curFilter = "all";
let currentSiteKey = null;
let currentSiteData = null;
let currentSiteTab = "overview";
let diffSplitMode = false;
let lastOpener = null;
let wizardData = null;
let wizardChoiceIndex = -1;
let wizardCity = "";
let challengeForceDone = false;
let cmdItems = [];
let cmdActiveIndex = 0;

const INTERVAL_PRESETS = [
  [30, "هر ۳۰ ثانیه"], [60, "هر ۱ دقیقه"], [90, "هر ۹۰ ثانیه"], [120, "هر ۲ دقیقه"], [180, "هر ۳ دقیقه"],
  [300, "هر ۵ دقیقه"], [600, "هر ۱۰ دقیقه"], [900, "هر ۱۵ دقیقه"], [1800, "هر ۳۰ دقیقه"], [3600, "هر ۱ ساعت"],
  [7200, "هر ۲ ساعت"], [10800, "هر ۳ ساعت"], [14400, "هر ۴ ساعت"], [21600, "هر ۶ ساعت"], [43200, "هر ۱۲ ساعت"], [86400, "هر ۲۴ ساعت"],
];

// ---------------------------------------------------------------- helpers
function escHtml(s) {
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function escAttr(s) { return escHtml(s); }
function safeHref(u) {
  const s = String(u ?? "").trim();
  return /^https?:\/\//i.test(s) ? escHtml(s) : "#";
}
function safeImageDataUrl(u) {
  const s = String(u ?? "").trim();
  return /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/i.test(s) ? escHtml(s) : "";
}
const _ALLOWED_DIFF_TAGS = new Set(["b", "strong", "i", "em", "u", "ins", "s", "strike", "del", "code", "pre", "blockquote", "br", "div", "span", "a"]);
const _ALLOWED_DIFF_CLASSES = new Set(["sbs-grid", "sbs-cell", "sbs-old", "sbs-new"]);
const _DROP_SUBTREE_TAGS = new Set(["script", "style", "iframe", "object", "embed", "svg", "math", "template"]);
function sanitizeTelegramHtml(raw) {
  if (!raw) return "";
  if (typeof DOMParser === "undefined") return escHtml(raw);
  const doc = new DOMParser().parseFromString(String(raw), "text/html");
  function walk(node) {
    if (node.nodeType === 3) return escHtml(node.nodeValue || "");
    if (node.nodeType !== 1) return "";
    const tag = node.tagName.toLowerCase();
    if (_DROP_SUBTREE_TAGS.has(tag)) return "";
    let inner = "";
    for (const child of node.childNodes) inner += walk(child);
    if (!_ALLOWED_DIFF_TAGS.has(tag)) return inner;
    if (tag === "br") return "<br>";
    let attrs = "";
    if (tag === "a") {
      const href = String(node.getAttribute("href") || "").trim();
      if (/^https?:\/\//i.test(href)) {
        attrs = ` href="${escHtml(href)}" target="_blank" rel="noopener"`;
      }
    } else if (tag === "div" || tag === "span") {
      const cls = String(node.getAttribute("class") || "").split(/\s+/).filter(c => _ALLOWED_DIFF_CLASSES.has(c)).join(" ");
      if (cls) attrs += ` class="${cls}"`;
      const dir = String(node.getAttribute("dir") || "").toLowerCase();
      if (dir === "ltr" || dir === "rtl") attrs += ` dir="${dir}"`;
    } else if (tag === "blockquote" && node.hasAttribute("expandable")) {
      attrs = " expandable";
    } else if (tag === "code") {
      const dir = String(node.getAttribute("dir") || "").toLowerCase();
      if (dir === "ltr" || dir === "rtl") attrs += ` dir="${dir}"`;
    }
    return `<${tag}${attrs}>${inner}</${tag}>`;
  }
  let out = "";
  for (const child of doc.body.childNodes) out += walk(child);
  return out;
}
function fa(n) {
  try { return Number(n).toLocaleString("fa-IR"); } catch (_) { return String(n); }
}
function faDur(sec) {
  sec = Math.max(0, Math.round(sec || 0));
  if (sec < 60) return fa(sec) + " ثانیه";
  if (sec < 3600) return fa(Math.round(sec / 60)) + " دقیقه";
  if (sec < 86400) return fa(Math.round(sec / 3600)) + " ساعت";
  return fa(Math.round(sec / 86400)) + " روز";
}
function hostOf(url) {
  try { return new URL(url).host; } catch (_) { return url || ""; }
}
function syncUrlState() {
  if (!window.history || !history.replaceState) return;
  const sp = new URLSearchParams();
  if (currentSiteKey) {
    sp.set("site", String(currentSiteKey));
    if (currentSiteTab && currentSiteTab !== "overview") sp.set("tab", currentSiteTab);
  }
  const q = sp.toString();
  history.replaceState(null, "", window.location.pathname + (q ? "?" + q : ""));
}
function openExternalLink(url) {
  if (!url) return;
  try {
    const abs = new URL(url, window.location.origin).href;
    if (tg && typeof tg.openLink === "function" && /^https?:\/\//i.test(abs)) {
      tg.openLink(abs);
      return;
    }
    window.open(abs, "_blank", "noopener");
  } catch (_) {
    window.open(url, "_blank", "noopener");
  }
}
document.addEventListener("click", ev => {
  const a = ev.target && ev.target.closest ? ev.target.closest("a[href]") : null;
  if (!a) return;
  const href = a.getAttribute("href") || "";
  if (a.target === "_blank" && /^https?:\/\//i.test(href) && tg && typeof tg.openLink === "function") {
    ev.preventDefault();
    tg.openLink(href);
  }
});
function triggerBlobDownload(filename, content, mimeType) {
  const blob = new Blob([content], {type: mimeType});
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
async function deliverMiniAppFile({downloadUrl, filename, content, mimeType, sendToChat, browserToast}) {
  const inTelegram = Boolean(tg && (tg.initData || (tg.platform && tg.platform !== "unknown")));
  const absUrl = downloadUrl ? new URL(downloadUrl, window.location.origin).href : "";
  if (inTelegram) {
    if (absUrl.startsWith("https://") && typeof tg.downloadFile === "function") {
      try {
        tg.downloadFile({url: absUrl, file_name: filename}, accepted => {
          if (accepted === false) {
            toast("دانلود لغو شد");
          } else {
            haptic("success");
            toast("⬇️ دانلود فایل آغاز شد");
          }
        });
        return;
      } catch (_) {
        // Older or incompatible WebView: fall back to sending the file in the bot chat.
      }
    }
    if (typeof sendToChat === "function") {
      await sendToChat();
      haptic("success");
      toast("📨 فایل به چت تلگرام شما ارسال شد");
      return;
    }
  }
  if (content === null || content === undefined) {
    if (downloadUrl) {
      const a = document.createElement("a");
      a.href = downloadUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      haptic("success");
      toast(browserToast || "⬇️ دانلود فایل آغاز شد");
      return;
    }
  }
  triggerBlobDownload(filename, content, mimeType);
  haptic("success");
  toast(browserToast || "⬇️ فایل دانلود شد");
}
function renderActivitySvg(buckets, titleText) {
  if (!Array.isArray(buckets) || !buckets.length) return "";
  const totalChanges = buckets.reduce((acc, b) => acc + (b.changes || 0), 0);
  const totalErrors = buckets.reduce((acc, b) => acc + (b.errors || 0), 0);
  const peak = Math.max(1, ...buckets.map(b => (b.changes || 0) + (b.errors || 0)));
  const n = buckets.length;
  const step = 224 / n;
  const barW = Math.max(10, Math.floor(step - 8));
  const bars = buckets.map((b, idx) => {
    const ch = b.changes || 0;
    const er = b.errors || 0;
    const sum = ch + er;
    const x = Math.round(idx * step + (step - barW) / 2);
    if (!sum) {
      return `<rect x="${x}" y="37" width="${barW}" height="3" rx="1.5" fill="var(--border)"></rect>`;
    }
    const totalH = Math.max(5, Math.round((sum / peak) * 34));
    const errH = er ? Math.max(3, Math.round((er / sum) * totalH)) : 0;
    const chH = Math.max(0, totalH - errH);
    const yTop = 40 - totalH;
    let parts = "";
    if (er) parts += `<rect x="${x}" y="${yTop}" width="${barW}" height="${errH}" rx="2" fill="var(--danger)"></rect>`;
    if (chH > 0) parts += `<rect x="${x}" y="${yTop + errH}" width="${barW}" height="${chH}" rx="2" fill="var(--primary)"></rect>`;
    return parts;
  }).join("");
  const summaryLabel = `${fa(totalChanges)} تغییر` + (totalErrors ? ` · ${fa(totalErrors)} خطا` : " · بدون خطا");
  return `<div class="spark-card">
    <div class="spark-head">
      <b>📈 ${escHtml(titleText)}</b>
      <span class="spark-meta">${summaryLabel}</span>
    </div>
    <svg class="spark-svg" viewBox="0 0 224 42" preserveAspectRatio="none" role="img" aria-label="${escHtml(titleText)} — ${summaryLabel}">${bars}</svg>
  </div>`;
}
function buildIntervalOptions(currentSec, currentHuman) {
  const seen = new Set(INTERVAL_PRESETS.map(p => p[0]));
  let html = "";
  if (currentSec && !seen.has(currentSec)) {
    html += `<option value="${currentSec}" selected>هر ${escHtml(currentHuman || (currentSec + " ثانیه"))} (سفارشی)</option>`;
  }
  return html + INTERVAL_PRESETS.map(([sec, label]) =>
    `<option value="${sec}" ${currentSec === sec ? "selected" : ""}>${label}</option>`).join("");
}
function haptic(kind = "light") {
  try {
    if (tg && tg.HapticFeedback) {
      if (kind === "success" || kind === "error") tg.HapticFeedback.notificationOccurred(kind);
      else tg.HapticFeedback.impactOccurred(kind);
    }
  } catch (_) {}
}
function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.display = "block";
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.style.display = "none"; }, 3200);
}
function askConfirm(message) {
  return new Promise(resolve => {
    let settled = false;
    const finish = ok => { if (!settled) { settled = true; resolve(!!ok); } };
    const canShowConfirm = Boolean(tg && typeof tg.showConfirm === "function"
      && (typeof tg.isVersionAtLeast !== "function" || tg.isVersionAtLeast("6.2")));
    if (canShowConfirm) {
      try {
        tg.showConfirm(message, finish);
        return;
      } catch (_) {}
    }
    finish(window.confirm(message));
  });
}
function toggleSwitch(btn) {
  btn.classList.toggle("on");
  btn.setAttribute("aria-checked", btn.classList.contains("on") ? "true" : "false");
}
// a labelled on/off row; `onclick` is the JavaScript to run when it is switched
function switchRow(id, title, desc, on, action, arg = "", arg2 = "") {
  return `<div class="setting-row">
    <div class="setting-info"><b id="${id}-l">${title}</b><small>${desc}</small></div>
    <button class="switch ${on ? "on" : ""}" role="switch" aria-checked="${on ? "true" : "false"}" aria-labelledby="${id}-l" data-click="${escAttr(action)}" data-arg="${escAttr(arg)}" data-arg2="${escAttr(arg2)}"></button>
  </div>`;
}
function formatDiffHtml(html) {
  if (!diffSplitMode || !html) return html;
  return html.replace(
    /🟡[^\n]*\n\s*(?:⫷|🔴)[^:]*:\s*(?:<\/[bi]>\s*)?<s>([\s\S]*?)<\/s>\n\s*(?:⫸|🟢)[^:]*:\s*(?:<\/[bi]>\s*)?<b><u>([\s\S]*?)<\/u><\/b>/g,
    '<div class="sbs-grid"><div class="sbs-cell sbs-old"><b>⫷ قبل:</b><br>$1</div><div class="sbs-cell sbs-new"><b>⫸ بعد:</b><br>$2</div></div>'
  );
}
async function api(path, opts = {}) {
  const headers = Object.assign({"Content-Type": "application/json"}, opts.headers || {});
  if (tg && tg.initData) headers["X-Telegram-Init-Data"] = tg.initData;
  if (urlToken) headers["X-Admin-Token"] = urlToken;
  const res = await fetch(path, Object.assign({}, opts, {headers}));
  const data = await res.json().catch(() => ({ok: false, error: "خطای ارتباط با سرور"}));
  if (!res.ok || !data.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.payload = data;
    throw err;
  }
  return data;
}

// ---------------------------------------------------------------- loading
let pollFailures = 0;
let authExpired = false;
let lastStateAt = 0;
let pollTimer = null;
async function loadState(silent = false) {
  try {
    const fresh = await api("/api/app/state");
    pollFailures = 0;
    authExpired = false;
    lastStateAt = Date.now();
    const sig = JSON.stringify(Object.assign({}, fresh, {uptime_human: ""}));
    const changed = sig !== appSig;
    appSig = sig;
    appState = fresh;
    const acc = appState.account || null;
    const accStatus = appState.account_status || (acc && acc.status) || "active";
    const isSuper = Boolean(acc && acc.role === "superadmin" && acc.user_id !== "local");
    const gateEl = document.getElementById("view-account-gate");
    const homeEl = document.getElementById("view-home");
    const siteEl = document.getElementById("view-site");
    const topAct = document.getElementById("top-actions");
    const adminBtn = document.getElementById("btn-top-admin");
    const chanBtn = document.getElementById("btn-top-channels");
    if (adminBtn) adminBtn.hidden = !isSuper || accStatus !== "active";
    if (chanBtn) chanBtn.hidden = !acc || acc.user_id === "local" || accStatus !== "active";
    if (accStatus === "pending" || accStatus === "suspended") {
      if (topAct) topAct.hidden = true;
      if (homeEl) homeEl.hidden = true;
      if (siteEl) siteEl.hidden = true;
      if (gateEl) { gateEl.hidden = false; renderAccountGate(accStatus, acc); }
      document.getElementById("nav-sub").textContent = accStatus === "pending" ? "⏳ در انتظار تایید دسترسی" : "⛔ حساب مسدود شده";
      return;
    }
    if (gateEl) { gateEl.hidden = true; gateEl.innerHTML = ""; }
    if (topAct) topAct.hidden = false;
    if (!currentSiteKey && homeEl) homeEl.hidden = false;
    document.getElementById("nav-sub").textContent = `روشن از ${appState.uptime_human} پیش · ${fa((appState.sites || []).length)} سایت`;
    if (changed || !silent) renderHome();
    if (initialSiteKey && !currentSiteKey && !window._initialOpened) {
      window._initialOpened = true;
      if (TAB_IDS.includes(initialSiteTab)) currentSiteTab = initialSiteTab;
      openSite(initialSiteKey, TAB_IDS.includes(initialSiteTab));
    }
  } catch (err) {
    pollFailures += 1;
    if (err && (err.status === 401 || err.status === 403)) {
      authExpired = true;
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      const authMsg = "🔒 نشست منقضی شده یا دسترسی غیرمجاز است؛ لطفاً دوباره از داخل ربات وارد شوید.";
      document.getElementById("nav-sub").textContent = "🔒 نشست منقضی شده — ورود مجدد از ربات";
      toast(authMsg);
      if (!appState) {
        document.getElementById("sites-list").innerHTML = `<div class="notice err"><div class="grow"><b>نشست منقضی شده است</b><small>${escHtml(err.message || authMsg)}</small></div></div>`;
      }
      return;
    }
    if (!silent) toast("❌ " + err.message);
    document.getElementById("nav-sub").textContent = pollFailures >= 2
      ? "⚠️ اتصال قطع شده — نمایش آخرین دادهٔ ذخیره‌شده"
      : "ارتباط برقرار نشد";
    if (!appState) {
      document.getElementById("sites-list").innerHTML = `<div class="notice err"><div class="grow"><b>اتصال به مانیتور برقرار نشد</b><small>${escHtml(err.message)}</small></div>
        <button class="btn sm" data-click="loadState">🔄 تلاش دوباره</button></div>`;
    }
  }
}

// ---------------------------------------------------------------- home
function siteRank(s) {
  const challenge = (appState.challenges || []).some(c => c.watch_id === s.id);
  if (s.status === "error" || s.status === "broken" || challenge) return 0;
  if (s.suggestion) return 1;
  if (s.drift) return 2;
  if (s.status === "pending") return 3;
  if (s.changes_24h) return 4;
  if (s.status === "ok") return 5;
  return 6;
}
function matchesFilter(s) {
  const r = siteRank(s);
  if (curFilter === "error") return r === 0 || r === 1;
  if (curFilter === "changed") return s.changes_24h > 0 || !!s.drift;
  if (curFilter === "ok") return s.status === "ok";
  if (curFilter === "paused") return s.status === "paused";
  return true;
}
function setFilter(f) {
  haptic("light");
  curFilter = f;
  renderHome();
}
function renderFilters(sites) {
  const count = fn => sites.filter(fn).length;
  const items = [
    ["all", "همه", sites.length],
    ["error", "⚠️ نیاز به توجه", count(s => { const r = siteRank(s); return r === 0 || r === 1; })],
    ["changed", "🔔 تغییر ۲۴ساعت", count(s => s.changes_24h > 0 || !!s.drift)],
    ["ok", "🟢 سالم", count(s => s.status === "ok")],
    ["paused", "⏸ متوقف", count(s => s.status === "paused")],
  ];
  document.getElementById("filter-chips").innerHTML = items
    .filter(([key, , n]) => key === "all" || n > 0 || curFilter === key)
    .map(([key, label, n]) => `<button class="fchip" aria-pressed="${curFilter === key}" data-click="setFilter" data-arg="${escAttr(key)}">${label}<span class="n">${fa(n)}</span></button>`)
    .join("");
}

function healthItems(h) {
  const label = id => { const s = (appState.sites || []).find(x => x.id === id); return s ? s.label : id; };
  const siteKey = id => { const s = (appState.sites || []).find(x => x.id === id); return s ? s.key : null; };
  const items = [];
  const link = (id, text) => { const k = siteKey(id); return k !== null ? `<button class="link-btn" data-click="openSite" data-arg="${escAttr(k)}">${escHtml(text)}</button>` : escHtml(text); };
  if (h.db && h.db.integrity && !["ok", "unchecked"].includes(h.db.integrity)) items.push(["error", "🛑 دیتابیس سالم نیست؛ از نسخهٔ پشتیبان استفاده کنید."]);
  for (const p of (h.watches && h.watches.problem_sites) || []) {
    if (p.problem === "failing") items.push(["warn", `⚠️ ${link(p.id, label(p.id))} — ${fa(p.errors)} خطای پیاپی${p.error ? ": " + escHtml(p.error) : ""}`]);
    else if (p.problem === "stale") items.push(["warn", `⏳ ${link(p.id, label(p.id))} — مدت‌هاست بررسی موفق نداشته`]);
    else if (p.problem === "never_checked") items.push(["warn", `⏳ ${link(p.id, label(p.id))} — هنوز بررسی موفقی نداشته`]);
  }
  if (h.outbox && h.outbox.overdue_s >= 300) items.push([h.outbox.overdue_s >= 1800 ? "error" : "warn", `📨 پیام‌ها دیر به تلگرام می‌رسند (قدیمی‌ترین: ${faDur(h.outbox.overdue_s)} در صف)`]);
  for (const [name, t] of Object.entries(h.tasks || {})) {
    if (!t.running) items.push(["error", `🧩 بخش «${escHtml(name)}» متوقف است`]);
    else if (t.last_crash_s !== null && t.last_crash_s < 3600) items.push(["warn", `🔁 بخش «${escHtml(name)}» ${faDur(t.last_crash_s)} پیش دوباره راه‌اندازی شد`]);
  }
  if (h.db && h.db.last_backup_age_s !== null && h.db.last_backup_age_s > 2 * 86400) items.push(["warn", `💾 آخرین نسخهٔ پشتیبان ${faDur(h.db.last_backup_age_s)} پیش بوده`]);
  for (const d of h.drift || []) items.push(["info", `🧱 ${link(d.watch, label(d.watch))} — ${d.level === "redesign" ? "بازطراحی احتمالی" : d.level === "collapse" ? "کوتاه شدن ناگهانی محتوا" : "تغییر گسترده"} (${faDur(d.age_s)} پیش)`]);
  return items;
}
function renderHealth() {
  const strip = document.getElementById("health-strip");
  const detail = document.getElementById("health-detail");
  const h = appState && appState.health;
  if (!h) { strip.hidden = true; detail.hidden = true; return; }
  const items = healthItems(h);
  const level = h.status === "down" ? "error" : h.status === "degraded" ? "warn" : "ok";
  const attention = items.filter(i => i[0] !== "info").length;
  let title, sub = "";
  if (level === "ok") {
    title = "همه‌چیز سالم است";
    const b = h.db && h.db.last_backup_age_s;
    sub = b !== null && b !== undefined ? `آخرین نسخهٔ پشتیبان ${faDur(b)} پیش` : "";
    if (items.length) sub = `${fa(items.length)} رویداد اخیر برای مشاهده` + (sub ? " · " + sub : "");
  } else {
    title = level === "error" ? "مانیتور مشکل جدی دارد" : "نیاز به توجه";
    sub = attention ? `${fa(attention)} مورد` : "";
  }
  strip.hidden = false;
  strip.className = "health " + (level === "ok" ? "" : level);
  document.getElementById("health-text").innerHTML = `${escHtml(title)}${sub ? `<small>${escHtml(sub)}</small>` : ""}`;
  const pulseSvg = renderActivitySvg(appState.activity_7d || [], "نبض ۷ روز اخیر کل سامانه");
  const listHtml = items.length ? `<ul>${items.map(i => `<li>${i[1]}</li>`).join("")}</ul>` : "";
  detail.innerHTML = listHtml + pulseSvg;
  if (!detail.innerHTML) { strip.setAttribute("aria-expanded", "false"); detail.hidden = true; }
}
function toggleHealth() {
  const strip = document.getElementById("health-strip");
  const detail = document.getElementById("health-detail");
  const open = strip.getAttribute("aria-expanded") !== "true";
  strip.setAttribute("aria-expanded", open ? "true" : "false");
  detail.hidden = !open || !detail.innerHTML;
}

function siteCard(s) {
  const r = siteRank(s);
  const cls = r === 0 ? "st-error" : r <= 2 ? "st-warn" : s.status === "paused" ? "st-paused" : s.status === "ok" ? "st-ok" : "";
  const isSelected = selectedSiteKeys.has(s.key);
  const badges = [`<span class="badge ${escHtml(s.status)}">${escHtml(s.status_label)}</span>`];
  if (s.checking) badges.push(`<span class="badge info">${svgIcon('refresh', 11)} بررسی زنده…</span>`);
  if (s.drift) badges.push(`<span class="badge warn">🧱 ${s.drift.level === "redesign" ? "بازطراحی" : s.drift.level === "collapse" ? "محتوا کوتاه شد" : "تغییر گسترده"}</span>`);
  if (s.changes_24h) badges.push(`<span class="badge info">🔔 ${fa(s.changes_24h)} تغییر</span>`);
  if (s.only_keywords) badges.push(`<span class="badge neutral">🎯 کلیدی</span>`);
  const never = /^هنوز/.test(s.last_ok_ago || "");
  const times = [never ? "⏳ هنوز بررسی موفقی نشده" : `✅ بررسی ${escHtml(s.last_ok_ago)}`];
  if (s.last_change_ago && s.last_change_ago !== "بدون تغییر") times.push(`🔔 تغییر ${escHtml(s.last_change_ago)}`);
  if (s.next_due_in !== null && s.next_due_in !== undefined && s.status !== "paused") {
    times.push(`⏳ نوبت بعد: ${faDur(s.next_due_in)}`);
  }
  times.push(`⏱ هر ${escHtml(s.interval_human)}`);
  let note = "";
  if (s.suggestion) note = `<span class="card-note warn">💡 پیشنهاد: انتخابگر ${escHtml(s.suggestion.selector)} (${fa(Math.round(s.suggestion.cover * 100))}٪)</span>`;
  else if (s.last_error && (s.status === "error" || s.status === "broken")) note = `<span class="card-note err">❌ ${escHtml(s.last_error)}</span>`;
  else if (s.last_change_summary && s.changes_24h) note = `<span class="card-note">${escHtml(s.last_change_summary)}</span>`;

  const checkHtml = bulkMode ? `
    <button type="button" class="site-check ${isSelected ? 'checked' : ''}" role="checkbox" aria-checked="${isSelected}" aria-label="انتخاب «${escHtml(s.label)}»" data-click="toggleSiteSelect" data-arg="${escAttr(s.key)}">
      ${isSelected ? svgIcon('check', 13) : ''}
    </button>` : '';

  return `<article class="site-card ${cls} ${isSelected ? 'selected' : ''}" data-key="${s.key}" role="listitem">
    ${checkHtml}
    <button class="card-open" data-click="${bulkMode ? 'toggleSiteSelect' : 'openSite'}" data-arg="${escAttr(s.key)}" aria-label="باز کردن «${escHtml(s.label)}» — ${escHtml(s.status_label)}">
      <span class="card-title">${escHtml(s.label)}</span>
      <span class="card-badges">${badges.join("")}</span>
      <span class="card-host">${escHtml(hostOf(s.page_url))}</span>
      <span class="card-times">${times.map(t => `<span>${t}</span>`).join("")}</span>
      ${note}
    </button>
    <span class="card-side"><button class="btn icon-btn" data-click="quickCheck" data-arg="${escAttr(s.key)}" aria-label="بررسی فوری «${escHtml(s.label)}»" title="بررسی فوری">${svgIcon('refresh', 18)}</button></span>
  </article>`;
}

function renderHome() {
  if (!appState) return;
  const sites = appState.sites || [];
  renderAccountQuotaStrip();
  renderHealth();
  renderFilters(sites);

  let banners = "";
  if (appState.pending_outbox && appState.pending_outbox > 0) {
    banners += `<div class="notice warn"><div class="grow"><b>📨 ${fa(appState.pending_outbox)} پیام در صف ارسال به تلگرام</b></div>
      <button class="btn sm danger" data-click="clearPendingOutbox">🧹 پاکسازی صف</button></div>`;
  }
  banners += (appState.challenges || []).map(c => `<div class="notice warn"><div class="grow"><b>🛡 چالش کپچا برای «${escHtml(c.watch_label)}»</b>
      <small>یک لمس برای حل زنده داخل مینی‌اپ</small></div>
      <button class="btn sm primary" data-click="openChallengeModal" data-arg="${escAttr(c.token)}">🔓 حل کپچا</button></div>`).join("");
  document.getElementById("challenge-banner").innerHTML = banners;

  const bulkBar = document.getElementById("bulk-bar");
  if (bulkBar) {
    bulkBar.hidden = (!bulkMode || selectedSiteKeys.size === 0);
    const bulkCount = document.getElementById("bulk-count");
    if (bulkCount) bulkCount.textContent = `${fa(selectedSiteKeys.size)} سایت انتخاب شد`;
  }
  const btnBulk = document.getElementById("btn-bulk-mode");
  if (btnBulk) {
    btnBulk.classList.toggle("active", bulkMode);
    btnBulk.textContent = bulkMode ? "❌ خروج از انتخاب گروهی" : "☑️ انتخاب گروهی";
  }

  if (homeView === "events") {
    document.getElementById("filter-chips").hidden = true;
    document.getElementById("sites-list").hidden = true;
    document.getElementById("events-feed-panel").hidden = false;
    return;
  }
  document.getElementById("filter-chips").hidden = false;
  document.getElementById("sites-list").hidden = false;
  document.getElementById("events-feed-panel").hidden = true;

  const q = (document.getElementById("site-q").value || "").trim().toLowerCase();
  const list = sites.filter(s => matchesFilter(s) && (!q || s.label.toLowerCase().includes(q) || s.url.toLowerCase().includes(q)))
    .sort((a, b) => siteRank(a) - siteRank(b) || (b.last_change_ts || 0) - (a.last_change_ts || 0) || a.label.localeCompare(b.label, "fa"));
  const el = document.getElementById("sites-list");
  if (!sites.length) {
    el.innerHTML = `<div class="empty"><span class="big" aria-hidden="true">🛰</span><b>هنوز سایتی اضافه نکرده‌اید</b><br>
      <small>آدرس یک صفحه (مثلاً صفحهٔ نوبت‌دهی) را اضافه کنید تا مانیتور هر تغییر آن را به تلگرام بفرستد.</small><br><br>
      <button class="btn primary" data-click="openAddModal">➕ افزودن نخستین سایت</button></div>`;
    return;
  }
  el.innerHTML = list.length ? list.map(siteCard).join("")
    : `<div class="empty"><span class="big" aria-hidden="true">🔎</span>هیچ سایتی با این فیلتر پیدا نشد.</div>`;
}

function onSearchInput() {
  document.getElementById("search-results").innerHTML = "";
  renderHome();
}

async function runHistorySearch() {
  const q = (document.getElementById("site-q").value || "").trim();
  if (!q) { toast("عبارتی برای جستجو بنویسید"); document.getElementById("site-q").focus(); return; }
  haptic("light");
  const box = document.getElementById("search-results");
  box.innerHTML = `<div class="panel-box">⏳ در حال جستجوی «${escHtml(q)}» در تاریخچه…</div>`;
  try {
    const res = await api(`/api/app/search?q=${encodeURIComponent(q)}`);
    if (!res.results.length) { box.innerHTML = `<div class="panel-box">نتیجه‌ای برای «${escHtml(q)}» یافت نشد.</div>`; return; }
    box.innerHTML = `<div class="panel-box">
      <div class="u-s22">
        <b>🔍 ${fa(res.results.length)} نتیجه در تاریخچه</b>
        <button class="btn sm" data-click="clearSearchResults">بستن</button>
      </div>
      ${res.results.map(ev => `
        <div class="diff-block">
          <div class="u-s23">
            <span>🕒 ${escHtml(ev.created_human)} · #${fa(ev.id)}</span>
            <span class="u-s24">
              ${ev.url ? `<a href="${safeHref(ev.url)}" target="_blank" rel="noopener">🔗 صفحه</a>` : ""}
              ${(ev.blocks_html && ev.blocks_html.length) ? `<button class="btn sm" type="button" data-click="downloadEventReport" data-arg="${escAttr(ev.id)}">📄 گزارش HTML</button>` : ""}
              <button class="btn sm" type="button" data-ai-event="${ev.id}">✨ تحلیل AI</button>
            </span>
          </div>
          <div>${sanitizeTelegramHtml(ev.header_html)}</div>
          ${(ev.blocks_html || []).slice(0, 3).map(b => `<div class="u-s25">${sanitizeTelegramHtml(formatDiffHtml(b))}</div>`).join("")}
        </div>`).join("")}
    </div>`;
  } catch (e) {
    box.innerHTML = "";
    toast("❌ " + e.message);
  }
}

async function downloadEventReport(eventId, btn) {
  haptic("light");
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "⏳ آماده‌سازی…"; }
  try {
    const res = await api(`/api/app/event/${eventId}/report`);
    await deliverMiniAppFile({
      downloadUrl: res.download_url || "",
      filename: res.filename || `event-${eventId}.html`,
      content: res.html,
      mimeType: "text/html;charset=utf-8",
      sendToChat: () => api(`/api/app/event/${eventId}/report`, {method: "POST", body: JSON.stringify({send_to_chat: true})}),
      browserToast: "📄 فایل گزارش HTML دانلود شد",
    });
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

async function quickCheck(key, btn) {
  haptic("light");
  const origHtml = btn.innerHTML;
  btn.disabled = true;
  btn.textContent = btn.classList.contains("icon-btn") ? "⏳" : "⏳ در حال بررسی…";
  try {
    const r = await api(`/api/app/site/${key}/check`, {method: "POST"});
    haptic("success");
    if (r && r.background) {
      toast("⏳ بررسی در پس‌زمینه آغاز شد؛ نتیجه به‌زودی ثبت می‌شود");
      setTimeout(() => {
        loadState(true);
        if (currentSiteKey === key) openSite(key, true);
      }, 3500);
    } else {
      toast(`✅ بررسی شد (${fa(r.elapsed)} ثانیه): ${r.outcome}`);
      await loadState(true);
      if (currentSiteKey === key) await openSite(key, true);
    }
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = origHtml;
  }
}

async function checkAllSites() {
  haptic("medium");
  toast("🔄 بررسی فوری همهٔ سایت‌ها شروع شد");
  try {
    await api("/api/app/check-all", {method: "POST"});
    setTimeout(() => loadState(true), 2500);
  } catch (e) {
    toast("❌ " + e.message);
  }
}

async function clearPendingOutbox(watchId = null) {
  haptic("medium");
  try {
    const res = await api("/api/app/clear-outbox", {method: "POST", body: JSON.stringify(watchId ? {watch_id: watchId} : {})});
    haptic("success");
    toast(`🧹 ${fa(res.cleared)} پیام از صف پاک شد`);
    await loadState(true);
  } catch (e) {
    toast("❌ " + e.message);
  }
}

// ================================================================= ONE SITE
const TAB_IDS = ["overview", "diffs", "settings", "subpages"];

async function openSite(key, keepTab = false) {
  haptic("light");
  currentSiteKey = key;
  if (!keepTab) currentSiteTab = "overview";
  syncUrlState();
  document.getElementById("view-home").hidden = true;
  document.getElementById("view-site").hidden = false;
  if (tg && tg.BackButton) tg.BackButton.show();
  if (!keepTab) window.scrollTo(0, 0);
  document.getElementById("site-header-card").innerHTML = `<div class="skeleton u-s26"></div>`;
  try {
    currentSiteData = await api(`/api/app/site/${key}`);
    renderSiteProfile();
  } catch (e) {
    toast("❌ " + e.message);
    showHome();
  }
}

function showHome() {
  currentSiteKey = null;
  syncUrlState();
  document.getElementById("view-site").hidden = true;
  document.getElementById("view-home").hidden = false;
  if (tg && tg.BackButton) tg.BackButton.hide();
  loadState(true);
}

function switchSiteTab(tab, focus = false) {
  haptic("light");
  currentSiteTab = tab;
  syncUrlState();
  TAB_IDS.forEach(t => {
    const btn = document.getElementById(`tab-btn-${t}`);
    btn.setAttribute("aria-selected", t === tab ? "true" : "false");
    btn.tabIndex = t === tab ? 0 : -1;
    document.getElementById(`site-tab-${t}`).hidden = t !== tab;
  });
  if (focus) document.getElementById(`tab-btn-${tab}`).focus();
}
document.getElementById("site-tabs").addEventListener("keydown", ev => {
  // the layout is right-to-left: the key that points left reaches the NEXT tab in the markup
  const step = ev.key === "ArrowLeft" ? 1 : ev.key === "ArrowRight" ? -1 : 0;
  if (!step) return;
  ev.preventDefault();
  const i = TAB_IDS.indexOf(currentSiteTab);
  switchSiteTab(TAB_IDS[(i + step + TAB_IDS.length) % TAB_IDS.length], true);
});

const EVENT_ICONS = {change: "🔔", error: "⚠️", recovery: "✅", recovered: "✅", new_items: "🆕", removed: "🗑", removed_page: "🗑", new_page: "🆕", file: "📎", info: "ℹ️", baseline: "📌"};

function toggleDiffSplit() {
  diffSplitMode = !diffSplitMode;
  renderSiteProfile();
}

function renderSiteProfile() {
  if (!currentSiteData) return;
  const s = currentSiteData.site;
  const ch = currentSiteData.challenge;
  document.getElementById("site-top-badges").innerHTML = `<span class="badge ${escHtml(s.status)}">${escHtml(s.status_label)}</span>`;

  let alerts = "";
  const isSuper = Boolean(appState && appState.account && (appState.account.role === "superadmin" || appState.account.user_id === "local"));
  if (s.alarm_ringing) alerts += `<div class="notice err"><div class="grow"><b>⏰ هشدار بیدارباش این سایت فعال است</b><small>تا زمان تایید شما تکرار می‌شود</small></div>
      <button class="btn sm primary" data-click="ackSiteAlarm" data-arg="${escAttr(s.key)}">🔕 قطع بیدارباش (دیدم)</button></div>`;
  if (ch) alerts += `<div class="notice warn"><div class="grow"><b>🛡 این سایت منتظر حل کپچا / کلودفلر است</b><small>زمان باقی‌مانده: ${fa(ch.remaining)} ثانیه</small></div>
      <button class="btn sm primary" data-click="openChallengeModal" data-arg="${escAttr(ch.token)}">🔓 حل زنده</button></div>`;
  if (s.suggestion) alerts += `<div class="notice info"><div class="grow"><b>💡 ساختار صفحه عوض شده است</b>
      <small>انتخابگر فعلی (<code dir="ltr">${escHtml(s.selector || "")}</code>) دیگر چیزی پیدا نمی‌کند؛ بخش <code dir="ltr">${escHtml(s.suggestion.selector)}</code>
      همان محتوای قبلی را دارد (${fa(Math.round(s.suggestion.cover * 100))}٪ هم‌پوشانی).</small></div>
      <button class="btn sm primary" data-click="applySuggestion" data-arg="${escAttr(s.key)}">اعمال این انتخابگر</button></div>`;
  if (!s.proxy && s.route === "fallback") alerts += `<div class="notice info"><div class="grow"><b>🛡 این سایت از طریق پروکسی پشتیبان بررسی می‌شود</b><small>به دلیل مسدودی قبلی IP سرور به مسیر پشتیبان منتقل شده است</small></div>
      <button class="btn sm" data-click="resetSiteRouteDirect" data-arg="${escAttr(s.key)}">🔌 برگشت به مستقیم</button></div>`;
  if (s.drift) alerts += `<div class="notice warn"><div class="grow"><b>🧱 ${s.drift.level === "redesign" ? "این صفحه احتمالاً بازطراحی شده" : s.drift.level === "collapse" ? "محتوای این صفحه ناگهان کوتاه شد" : "بخش بزرگی از این صفحه یکجا عوض شد"}</b>
      <small>${faDur(s.drift.age_s)} پیش؛ وضعیت جدید به‌عنوان مبنا ذخیره شده است.</small></div>
      <button class="btn sm" data-click="switchSiteTab" data-arg="diffs" data-arg2="true">دیدن تغییر</button></div>`;
  if (s.status === "error" && s.last_error && !s.suggestion) alerts += `<div class="notice err"><div class="grow"><b>❌ آخرین خطا</b><small>${escHtml(s.last_error)}</small></div></div>`;

  const cmpOverviewMap = {
    latest: "آخرین تغییر",
    initial: "اولین دیتا (روز اول)" + (s.initial_seen_label ? ` · ${s.initial_seen_label}` : ""),
    both: "هر دو هم‌زمان" + (s.initial_seen_label ? ` · ${s.initial_seen_label}` : ""),
  };
  const aiModeOverviewMap = {
    default: s.ai_custom_prompt ? "هستهٔ پروژه (پرامپت ذخیره و غیرفعال)" : "هستهٔ پروژه",
    custom: "پرامپت اختصاصی کامل ✨",
    append: "ترکیبی (هسته + سایت) ➕",
  };

  document.getElementById("site-header-card").innerHTML = `
    ${alerts}
    <h2 class="u-s27">${escHtml(s.label)}</h2>
    <a class="u-s28" href="${safeHref(s.page_url)}" target="_blank" rel="noopener" dir="ltr">🔗 ${escHtml(s.page_url)}</a>
    <div class="u-s29">
      <button class="btn primary" data-click="quickCheck" data-arg="${escAttr(s.key)}">🔄 بررسی الان</button>
      <button class="btn" type="button" data-click="quickPreviewSite" data-arg="${escAttr(s.key)}">👁 پیش‌نمایش</button>
      <button class="btn" data-click="captureSiteScreenshot" data-arg="${escAttr(s.key)}">📸 عکس زنده</button>
      <button class="btn" data-click="diagnoseSite" data-arg="${escAttr(s.key)}">🧪 تست دسترسی</button>
      <button class="btn" type="button" data-ai-site="${escAttr(s.key)}">✨ تحلیل AI</button>
      <button class="btn" type="button" data-click="downloadSiteArchive" data-arg="${escAttr(s.key)}">📦 دانلود ZIP</button>
      ${isSuper ? `<button class="btn" type="button" data-click="probeSiteExitIp" data-arg="${escAttr(s.key)}">🌐 IP خروجی</button>` : ""}
      <button class="btn" data-click="toggleSiteField" data-arg="enabled" data-arg2="${!s.enabled}">${s.enabled ? "⏸ توقف موقت" : "▶️ ادامهٔ پایش"}</button>
    </div>`;

  const lastChange = s.last_change_summary ? `<div class="notice info u-s30"><div class="grow"><b>آخرین تغییر (${escHtml(s.last_change_ago)})</b><small>${escHtml(s.last_change_summary)}</small></div>
      <button class="btn sm" data-click="switchSiteTab" data-arg="diffs" data-arg2="true">تاریخچه</button></div>` : "";
  const routeBadge = s.proxy ? `پروکسی اختصاصی` : (s.route === "fallback" ? "پروکسی پشتیبان (WARP)" : "مستقیم");
  const sitePulse = renderActivitySvg(currentSiteData.activity_7d || [], "فعالیت ۷ روز اخیر این سایت");
  document.getElementById("site-tab-overview").innerHTML = `
    <div class="panel-box">
      <div class="facts">
        <div class="fact"><span>✅ آخرین بررسی موفق</span><b>${/^هنوز/.test(s.last_ok_ago || "") ? "هنوز موفق نبوده" : escHtml(s.last_ok_ago)}</b></div>
        <div class="fact"><span>🔔 آخرین تغییر</span><b>${escHtml(s.last_change_ago)}</b></div>
        <div class="fact"><span>⏱ فاصلهٔ بررسی</span><b>هر ${escHtml(s.interval_human)}</b></div>
        <div class="fact"><span>⚙️ موتور و مسیر</span><b>${escHtml(s.engine_label)} · ${escHtml(routeBadge)}</b></div>
        <div class="fact"><span>🧭 نوع پایش</span><b>${escHtml(s.type_label)}</b></div>
        <div class="fact"><span>📂 زیرصفحه‌ها</span><b>${fa(s.subpages_count)}</b></div>
        <div class="fact"><span>🎯 کلمات کلیدی</span><b>${s.keywords.length ? escHtml(s.keywords.join("، ")) : "همهٔ تغییرات"}</b></div>
        <div class="fact"><span>🍪 کوکی</span><b>${s.has_cookies ? "دارد" : "ندارد"}</b></div>
        ${(s.type === "page" || s.type === "json") ? `<div class="fact"><span>📐 مبنای سنجش</span><b>${escHtml(cmpOverviewMap[s.compare_mode || "latest"] || "آخرین تغییر")}</b></div>` : ""}
        <div class="fact"><span>🧠 پرامپت AI سایت</span><b>${escHtml(aiModeOverviewMap[s.ai_prompt_mode || "default"] || "هستهٔ پروژه")}</b></div>
      </div>
      ${sitePulse}
      ${lastChange}
      <div class="u-s31" id="quick-preview-box" aria-live="polite"></div>
      <div class="u-s31" id="exit-ip-box" aria-live="polite"></div>
      <div class="u-s31" id="diag-box" aria-live="polite"></div>
      <div class="u-s31" id="live-shot-box" aria-live="polite"></div>
    </div>`;

  const evs = currentSiteData.events || [];
  document.getElementById("site-tab-diffs").innerHTML = `
    <div class="panel-box">
      <div class="u-s32">
        <h3 class="u-s11">🕘 تاریخچه (${fa(evs.length)})</h3>
        <div class="row-inline u-s33">
          <button class="btn sm ${diffSplitMode ? "primary" : ""}" data-click="toggleDiffSplit">◫ نمای دوطرفه</button>
          <input class="input u-s34" type="search" aria-label="جستجو در تاریخچهٔ همین سایت" placeholder="جستجو در همین سایت…" data-input="filterSiteDiffs">
        </div>
      </div>
      ${evs.length === 0 ? `<div class="empty">هنوز تغییری برای این سایت ثبت نشده است.</div>` : evs.map((ev, i) => `
        <details class="event site-diff-item" ${i === 0 ? "open" : ""}>
          <summary>
            <span aria-hidden="true">${EVENT_ICONS[ev.kind] || "📌"}</span>
            <span class="when">${escHtml(ev.created_short || ev.created_human)} · شمارهٔ ${fa(ev.id)}</span>
            ${ev.drift_level ? `<span class="badge warn">🧱 ${ev.drift_level === "redesign" ? "بازطراحی" : ev.drift_level === "collapse" ? "محتوا کوتاه شد" : "تغییر گسترده"}</span>` : ""}
            ${ev.summary ? `<span class="sum">${escHtml(ev.summary)}</span>` : ""}
          </summary>
          <div class="body">
            <div class="diff-block">${sanitizeTelegramHtml(ev.header_html)}</div>
            ${(ev.blocks_html || []).map(b => `<div class="diff-block">${sanitizeTelegramHtml(formatDiffHtml(b))}</div>`).join("")}
            <div class="ev-foot">
              ${ev.url ? `<a href="${safeHref(ev.url)}" target="_blank" rel="noopener">🔗 باز کردن صفحه</a>` : `<span></span>`}
              ${(ev.blocks_html && ev.blocks_html.length) ? `<button class="btn sm" type="button" data-click="downloadEventReport" data-arg="${escAttr(ev.id)}">📄 گزارش کامل HTML</button>` : ""}
              <button class="btn sm" type="button" data-ai-event="${ev.id}">✨ تحلیل AI</button>
            </div>
          </div>
        </details>`).join("")}
    </div>`;

  document.getElementById("site-tab-settings").innerHTML = `
    <div class="group-title">پایش</div>
    <div class="panel-box">
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="edit-name">📝 نام نمایشی سایت</label></b><small>نام دلخواه برای شناسایی سریع در اعلان‌ها و داشبورد</small></div>
        <div class="row-inline">
          <input class="input u-s5" id="edit-name" value="${escHtml(s.name || '')}" placeholder="نام دلخواه سایت">
          <button class="btn" data-click="saveSiteName">ذخیره نام</button>
        </div>
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="edit-url">🔗 آدرس صفحه (URL)</label></b><small>تغییر آدرس بدون از دست رفتن تنظیمات یا تاریخچه</small></div>
        <div class="row-inline">
          <input class="input u-s5" id="edit-url" dir="ltr" autocapitalize="off" spellcheck="false" value="${escHtml(s.url || '')}" placeholder="https://example.com">
          <button class="btn" data-click="saveSiteUrl">تغییر آدرس</button>
        </div>
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="set-watch-type">🧭 حالت و نوع پایش سایت</label></b><small>می‌توانید مستقیم نوع پایش را تغییر دهید یا با دکمهٔ بررسی هوشمند، بخش‌های صفحه را مجدد اسکن کنید</small></div>
        <select class="input" id="set-watch-type" data-change="toggleSiteField" data-arg="type">
          <option value="page" ${s.type === "page" ? "selected" : ""}>📄 کل صفحه یا بخش انتخابی (کلمه‌به‌کلمه)</option>
          <option value="headlines" ${s.type === "headlines" ? "selected" : ""}>📰 تیترهای خبری جدید</option>
          <option value="items" ${s.type === "items" ? "selected" : ""}>📌 فهرست آیتم‌ها / کانال تلگرام</option>
          <option value="feed" ${s.type === "feed" ? "selected" : ""}>📡 خبرخوان RSS/Atom</option>
          <option value="json" ${s.type === "json" ? "selected" : ""}>🎓 ظرفیت آزمون / دادهٔ API (JSON)</option>
        </select>
        <div class="u-s36">
          <button class="btn" type="button" data-click="reanalyzeCurrentSite">🔎 بررسی هوشمند مجدد صفحه (پیشنهاد حالت پایش)</button>
        </div>
        <div id="reanalyze-box" aria-live="polite"></div>
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="set-profile-preset">🎯 اعمال الگوی آماده (پروفایل کاربری)</label></b><small>تنظیم فوری انتخابگرها، بازه و موتور متناسب با نوع سایت</small></div>
        <div class="row-inline">
          <select class="input u-s5" id="set-profile-preset">
            <option value="">انتخاب الگوی متناسب با این سایت…</option>
            ${((appState && appState.profiles) || FALLBACK_PROFILES).map(p => `<option value="${p.id}">${PROFILE_EMOJIS[p.icon] || "🎯"} ${escHtml(p.label)} — ${escHtml(p.desc)}</option>`).join("")}
          </select>
          <button class="btn" data-click="applySelectedPreset">اعمال الگو</button>
        </div>
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="set-interval">⏱ فاصلهٔ بررسی</label></b><small>فعلی: هر ${escHtml(s.interval_human)} (صفحهٔ اصلی و زیرصفحه‌ها)</small></div>
        <select class="input" id="set-interval" data-change="toggleSiteFieldInt" data-arg="interval_seconds">${buildIntervalOptions(s.interval_seconds, s.interval_human)}</select>
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="custom-interval-val">✍️ زمان دلخواه</label></b><small>هر عددی بین ۱ دقیقه تا ۲۴ ساعت</small></div>
        <div class="row-inline">
          <input class="input u-s5" id="custom-interval-val" type="number" inputmode="decimal" min="1" max="1440" placeholder="مثلاً 3">
          <select class="input u-s35" id="custom-interval-unit" aria-label="واحد زمان"><option value="3600" selected>ساعت</option><option value="60">دقیقه</option></select>
          <button class="btn primary" data-click="saveCustomInterval">ثبت</button>
        </div>
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="set-engine">⚙️ موتور دریافت صفحه</label></b><small>پیشنهاد: خودکار (در صورت مسدودی به شبیه‌ساز کروم و مرورگر می‌رود)</small></div>
        <select class="input" id="set-engine" data-change="toggleSiteField" data-arg="engine">
          <option value="auto" ${s.engine === "auto" ? "selected" : ""}>خودکار (پیشنهادی)</option>
          <option value="http" ${s.engine === "http" ? "selected" : ""}>سریع (HTTP)</option>
          <option value="impersonate" ${s.engine === "impersonate" ? "selected" : ""}>شبیه‌ساز کروم (ضدکلودفلر)</option>
          <option value="browser" ${s.engine === "browser" ? "selected" : ""}>مرورگر کامل</option>
        </select>
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="edit-proxy">🌐 پروکسی اختصاصی این سایت</label></b><small>خالی بگذارید تا از مسیر خودکار یا پروکسی پشتیبان استفاده شود</small></div>
        <div class="row-inline">
          <input class="input u-s5" id="edit-proxy" dir="ltr" autocapitalize="off" spellcheck="false" value="${escHtml(s.proxy || '')}" placeholder="socks5://127.0.0.1:40000">
          <button class="btn" data-click="saveSiteProxy">ذخیره</button>
        </div>
        ${(!s.proxy && s.route === "fallback") ? `<div class="u-s36"><button class="btn sm" type="button" data-click="resetSiteRouteDirect" data-arg="${escAttr(s.key)}">🔌 برگشت از پروکسی پشتیبان به مسیر مستقیم</button></div>` : ""}
      </div>
      ${s.type === "page" ? switchRow("sw-crawl", `🕷 خزش زیرصفحه‌ها (${fa(s.subpages_count)} صفحه)`, "پایش لینک‌های داخلی این بخش؛ خاموش کردن پیام‌ها را کم می‌کند", s.crawl_enabled, "toggleSiteField", "crawl_enabled", !s.crawl_enabled) : ""}
    </div>

    <div class="group-title">اعلان‌ها</div>
    <div class="panel-box">
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="edit-kw">🔑 کلمات کلیدی</label></b><small>با ویرگول جدا کنید؛ تغییرهای دارای این کلمه‌ها اولویت می‌گیرند</small></div>
        <div class="row-inline">
          <input class="input u-s5" id="edit-kw" value="${escHtml(s.keywords.join(', '))}" placeholder="نوبت, ویزا, Termin">
          <button class="btn primary" data-click="saveKeywords">ذخیره</button>
        </div>
      </div>
      ${switchRow("sw-wholekw", "تطبیق کلمهٔ کامل", "مثلاً «موجود» در «ناموجود» تطبیق ندارد", s.keyword_whole_words, "toggleSiteField", "keyword_whole_words", !s.keyword_whole_words)}
      ${s.type === "page" || s.type === "json" ? switchRow("sw-newkw", "فقط کلیدواژهٔ تازه", "در سطر ویرایش‌شده، فقط عبارتی اولویت می‌گیرد که قبلاً در همان سطر نبود", s.keyword_new_only, "toggleSiteField", "keyword_new_only", !s.keyword_new_only) : ""}
      ${s.type === "page" || s.type === "json" ? switchRow("sw-removekw", "هشدار حذف کلیدواژه", "حذف عبارت از یک سطر یا حذف لینک حاوی آن هم هشدار می‌دهد، حتی اگر عبارت جای دیگری باقی بماند", s.keyword_on_remove, "toggleSiteField", "keyword_on_remove", !s.keyword_on_remove) : ""}
      ${switchRow("sw-onlykw", "🎯 فقط تغییرهای دارای کلمهٔ کلیدی", "بقیهٔ تغییرها ثبت می‌شوند ولی پیام نمی‌فرستند", s.only_keywords, "toggleOnlyKeywords", !s.only_keywords)}
      ${switchRow("sw-alarm", "⏰ حالت بیدارباش", "تکرار هشدار تا وقتی «دیدم» را بزنید", s.alarm, "toggleSiteField", "alarm", !s.alarm)}
      ${switchRow("sw-silent", "🔕 ارسال بی‌صدا", "بدون صدای اعلان (مگر کلمهٔ کلیدی داشته باشد)", s.silent, "toggleSiteField", "silent", !s.silent)}
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="set-notify-mode">📨 حالت ارسال اعلان و عکس صفحه</label></b><small>ارسال فقط گزارش متنی، فقط تصویر صفحه، یا هر دو هم‌زمان</small></div>
        <select class="input" id="set-notify-mode" data-change="toggleSiteField" data-arg="notify_mode">
          <option value="text" ${(s.notify_mode || "text") === "text" ? "selected" : ""}>📝 فقط متن</option>
          <option value="both" ${s.notify_mode === "both" ? "selected" : ""}>📸 متن + عکس صفحه</option>
          <option value="screenshot" ${s.notify_mode === "screenshot" ? "selected" : ""}>🖼 فقط عکس صفحه</option>
        </select>
      </div>
      ${(s.notify_mode === "both" || s.notify_mode === "screenshot") ? `
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="set-shot-region">📐 ناحیهٔ عکس‌برداری از صفحه</label></b><small>فقط کادر انتخابگر زیر نظر گرفته شود یا کل صفحه</small></div>
        <select class="input" id="set-shot-region" data-change="toggleSiteField" data-arg="screenshot_region">
          <option value="watch" ${(s.screenshot_region || "watch") === "watch" ? "selected" : ""}>بخش زیر نظر (انتخابگر)</option>
          <option value="page" ${s.screenshot_region === "page" ? "selected" : ""}>کل صفحه</option>
        </select>
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="set-shot-audience">👥 مخاطب ارسال عکس صفحه</label></b><small>تصویر برای کانال/گروه فرستاده شود یا فقط خصوصی مدیران</small></div>
        <select class="input" id="set-shot-audience" data-change="toggleSiteField" data-arg="screenshot_audience">
          <option value="channel" ${(s.screenshot_audience || "channel") === "channel" ? "selected" : ""}>کانال / گروه اطلاع‌رسانی</option>
          <option value="admins" ${s.screenshot_audience === "admins" ? "selected" : ""}>فقط خصوصی مدیران</option>
          <option value="both" ${s.screenshot_audience === "both" ? "selected" : ""}>هر دو (کانال + خصوصی مدیران)</option>
        </select>
      </div>
      ${switchRow("sw-shot-daily", "🗓 ارسال عکس در گزارش روزانه", "تصویر این سایت در گزارش خلاصهٔ روزانه هم قرار بگیرد", Boolean(s.screenshot_daily), "toggleSiteField", "screenshot_daily", !s.screenshot_daily)}
      ` : ""}
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="set-rstyle">📝 سبک نمایش تغییرات</label></b><small>نحوهٔ نمایش خطوط ویرایش‌شده در پیام‌ها و فایل HTML</small></div>
        <select class="input" id="set-rstyle" data-change="toggleSiteField" data-arg="report_style">
          <option value="inline" ${s.report_style === "inline" ? "selected" : ""}>درون‌خطی (فشرده و کلمه‌به‌کلمه)</option>
          <option value="before_after" ${s.report_style === "before_after" ? "selected" : ""}>قبل / بعد + مقایسهٔ کلمه‌به‌کلمه (کامل)</option>
          <option value="side_by_side" ${s.report_style === "side_by_side" ? "selected" : ""}>مقایسهٔ دوطرفه (قبل ⫷⫸ بعد)</option>
        </select>
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="set-target-chat">📢 مقصد ارسال اعلان این سایت</label></b><small>می‌توانید اعلان این سایت را به یکی از کانال‌های متصل‌شدهٔ خود هدایت کنید</small></div>
        <select class="input" id="set-target-chat" data-change="toggleSiteField" data-arg="target_chat_id">
          ${buildTargetChannelOptions(s.target_chat_id || "")}
        </select>
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="set-ai-curate">🤖 انتشار خودکار هوشمند با AI</label></b><small>مرتب‌سازی خودکار اعلان تغییر این سایت با Gemini پیش از ارسال به کانال/چت</small></div>
        <select class="input" id="set-ai-curate" data-change="toggleSiteField" data-arg="ai_auto_curate">
          <option value="inherit" ${(s.ai_auto_curate || "inherit") === "inherit" ? "selected" : ""}>پیروی از تنظیمات کلی هوش مصنوعی</option>
          <option value="on" ${s.ai_auto_curate === "on" ? "selected" : ""}>روشن (همیشه برای این سایت)</option>
          <option value="off" ${s.ai_auto_curate === "off" ? "selected" : ""}>خاموش (فقط اعلان استاندارد)</option>
        </select>
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="set-ai-pmode">🧠 حالت دستور (پرامپت) هوش مصنوعی این سایت</label></b><small>هر زمان از پرامپت اختصاصی راضی نبودید، با انتخاب گزینهٔ اول (یا دکمهٔ بازگشت) بدون پاک شدن متنتان به پرامپت استاندارد هسته برگردید</small></div>
        <select class="input" id="set-ai-pmode" data-change="toggleSiteField" data-arg="ai_prompt_mode">
          <option value="default" ${(s.ai_prompt_mode || "default") === "default" ? "selected" : ""}>پرامپت استاندارد هستهٔ پروژه (حالت پیش‌فرض)</option>
          <option value="custom" ${s.ai_prompt_mode === "custom" ? "selected" : ""}>پرامپت اختصاصی کامل این سایت (لحن و قالب ۱۰۰٪ شخصی)</option>
          <option value="append" ${s.ai_prompt_mode === "append" ? "selected" : ""}>ترکیبی (قالب هستهٔ پروژه + دستور اختصاصی این سایت)</option>
        </select>
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="edit-ai-prompt">✍️ پرامپت اختصاصی این سایت برای کانال / گروه</label></b><small>نحوهٔ تعریف، لحن، ایموجی‌ها و نکاتی که می‌خواهید AI از تغییرات این سایت برای گروهتان بنویسد (حداکثر ۱۵۰۰ کاراکتر)</small></div>
        <textarea class="input" id="edit-ai-prompt" rows="3" maxlength="1500" placeholder="مثلاً: با لحن صمیمی ادمین کانال شروع کن، قیمت یا تاریخ جدید را بولد بنویس و در پایان نظر کوتاه بده…">${escHtml(s.ai_custom_prompt || "")}</textarea>
        <div class="u-s36">
          <button class="btn primary" type="button" data-click="saveSiteAiPrompt">💾 ذخیره و فعال‌سازی پرامپت سایت</button>
          ${(s.ai_prompt_mode || "default") !== "default" ? `<button class="btn" type="button" data-click="resetSiteAiPromptMode">↩️ استفاده از پرامپت هسته</button>` : ""}
        </div>
      </div>
    </div>

    <div class="group-title">تشخیص تغییر</div>
    <div class="panel-box">
      ${s.type === "page" || s.type === "json" ? `
      <div class="setting-row stack">
        <div class="setting-info">
          <b><label for="set-cmp-mode">📐 مبنای سنجش تغییرات این سایت</label></b>
          <small>تغییرات را نسبت به آخرین وضعیت بسنجد، یا نسبت به اولین دیتای ثبت‌شده (روز اول)${s.initial_seen_label ? ` — نقطهٔ شروع فعلی: <b>${escHtml(s.initial_seen_label)}</b>` : ""}</small>
        </div>
        <select class="input" id="set-cmp-mode" data-change="toggleSiteField" data-arg="compare_mode">
          <option value="latest" ${(s.compare_mode || "latest") === "latest" ? "selected" : ""}>نسبت به آخرین تغییر / وضعیت قبلی (پیش‌فرض)</option>
          <option value="initial" ${s.compare_mode === "initial" ? "selected" : ""}>نسبت به اولین دیتای ثبت‌شده (نقطهٔ شروع روز اول)</option>
          <option value="both" ${s.compare_mode === "both" ? "selected" : ""}>هر دو هم‌زمان (آخرین تغییر + مقایسه با روز اول)</option>
        </select>
        <div class="u-s36">
          <button class="btn" type="button" data-click="reanchorSiteInitial" data-arg="${s.key}">📌 تنظیم وضعیت فعلی به‌عنوان نقطهٔ شروع جدید</button>
        </div>
      </div>
      ` : ""}
      ${switchRow("sw-links", "🔗 گزارش تغییر آدرس لینک‌ها", "اگر خاموش باشد فقط تغییر متن گزارش می‌شود", s.track_links, "toggleSiteField", "track_links", !s.track_links)}
      ${switchRow("sw-reorder", "🔍 حساسیت حداکثری (حتی جابه‌جایی خطوط)", "کوچک‌ترین تغییرها و جابه‌جایی پاراگراف‌ها هم گزارش شود", !s.ignore_reorder, "toggleSiteField", "ignore_reorder", !s.ignore_reorder)}
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="edit-sel">🎯 انتخابگر بخش صفحه (CSS Selector)</label></b><small>مثلاً <code>#main</code> یا <code>article</code> — خالی یعنی کل صفحه</small></div>
        <input class="input" id="edit-sel" dir="ltr" autocapitalize="off" spellcheck="false" value="${escHtml(s.selector || '')}" placeholder="#main">
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="edit-excl">🚫 بخش‌های حذفی (Exclude Selectors)</label></b><small>حذف تبلیغات، شمارنده یا فوتر مزاحم (با ویرگول جدا کنید)</small></div>
        <input class="input" id="edit-excl" dir="ltr" autocapitalize="off" spellcheck="false" value="${escHtml((s.exclude_selectors || []).join(', '))}" placeholder=".ads, .cookie-banner">
      </div>
      <div class="setting-row stack">
        <div class="setting-info"><b><label for="edit-igpat">🔇 الگوهای نادیده‌گرفتن خط (Regex)</label></b><small>هر خط یک عبارت باقاعده (مثلاً تاریخ یا شمارندهٔ بازدید)</small></div>
        <textarea class="input" id="edit-igpat" dir="ltr" autocapitalize="off" spellcheck="false" rows="2" placeholder="^بازدید امروز:">${escHtml((s.ignore_patterns || []).join('\n'))}</textarea>
        <div class="u-s36">
          <button class="btn" type="button" data-click="previewDetectionFilters">👁 پیش‌نمایش استخراج</button>
          <button class="btn primary" data-click="saveDetectionFilters">💾 ذخیره فیلترهای تشخیص</button>
        </div>
        <div id="extract-preview-box" aria-live="polite"></div>
      </div>
    </div>

    <div class="group-title">منطقهٔ خطر</div>
    <div class="panel-box">
      <div class="setting-row">
        <div class="setting-info"><b>📋 کپی کردن این سایت (Clone)</b><small>یک نسخهٔ مشابه با همین تنظیمات بسازید (برای بخش‌های دیگر همین سایت)</small></div>
        <button class="btn" data-click="cloneCurrentSite" data-arg="${escAttr(s.key)}">کپی گرفتن</button>
      </div>
      <div class="setting-row">
        <div class="setting-info"><b>🧹 شروع از صفر</b><small>حافظه و نسخه‌های قبلی این سایت پاک می‌شود</small></div>
        <button class="btn danger" data-click="resetSiteMemory" data-arg="${escAttr(s.key)}">ریست</button>
      </div>
      <div class="setting-row">
        <div class="setting-info"><b>🗑 حذف سایت</b><small>این سایت کامل از مانیتور برداشته می‌شود</small></div>
        <button class="btn danger" data-click="deleteSite" data-arg="${escAttr(s.key)}">حذف</button>
      </div>
    </div>`;

  const subs = currentSiteData.subpages || [];
  document.getElementById("site-tab-subpages").innerHTML = `
    <div class="panel-box">
      <h3 class="u-s37">🍪 وارد کردن کوکی</h3>
      <p class="u-s16">اگر سایت لاگین یا کوکی <code>cf_clearance</code> می‌خواهد، خروجی JSON افزونهٔ Cookie-Editor، فرمت Netscape یا رشتهٔ کوکی را اینجا بچسبانید (برای هر دو موتور شبیه‌ساز کروم و مرورگر اعمال می‌شود):</p>
      <textarea class="input" id="cookie-input" rows="3" dir="ltr" autocapitalize="off" spellcheck="false" aria-label="متن کوکی" placeholder='[{"name":"cf_clearance","value":"..."}] یا cf_clearance=...;'></textarea>
      <div class="u-s38">
        <button class="btn primary" data-click="submitCookies" data-arg="${escAttr(s.key)}">🍪 ذخیره کوکی</button>
        ${s.has_cookies ? `<button class="btn danger" data-click="clearCookies" data-arg="${escAttr(s.key)}">پاک کردن کوکی فعلی</button>` : ""}
      </div>
    </div>
    <div class="panel-box">
      <div class="u-s39">
        <h3 class="u-s40">📂 صفحه‌های کشف‌شده (${fa(subs.length)})</h3>
        <div class="u-s2">
          <button class="btn sm" type="button" data-ai-site="${s.key}">✨ تحلیل کل سایت با AI</button>
          <button class="btn sm primary" type="button" data-click="downloadSiteArchive" data-arg="${escAttr(s.key)}">📦 دانلود کامل سایت (ZIP)</button>
        </div>
      </div>
      ${subs.length ? subs.map(p => `
        <div class="u-s41">
          <div class="u-s42">${escHtml(p.title)}</div>
          <a class="u-s43" href="${safeHref(p.url)}" target="_blank" rel="noopener" dir="ltr">${escHtml(p.url)}</a>
          <div class="u-s44">آخرین بازدید: ${escHtml(p.last_seen)} · آخرین تغییر: ${escHtml(p.last_changed)}</div>
        </div>`).join("") : `<div class="empty">هنوز زیرصفحه‌ای کشف نشده است.</div>`}
    </div>`;

  switchSiteTab(currentSiteTab);
}

function filterSiteDiffs(q) {
  q = (q || "").toLowerCase();
  document.querySelectorAll(".site-diff-item").forEach(el => {
    const hit = !q || el.textContent.toLowerCase().includes(q);
    el.hidden = !hit;
    if (hit && q) el.open = true;
  });
}

async function diagnoseSite(key, btn) {
  haptic("light");
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "⏳ در حال تست همهٔ مسیرها…";
  switchSiteTab("overview");
  const box = document.getElementById("diag-box");
  box.innerHTML = `<div class="notice info"><div class="grow"><b>🧪 در حال آزمایش موتورهای دریافت از روی سرور…</b><small>HTTP، شبیه‌ساز کروم و مرورگر بررسی می‌شوند.</small></div></div>`;
  try {
    const res = await api(`/api/app/site/${key}/diagnose`, {method: "POST"});
    haptic("success");
    const rec = res.recommended;
    box.innerHTML = `
      <div class="panel-box u-s45">
        <div class="u-s46">
          <b>🧪 نتیجهٔ تست دسترسی</b>
          ${rec ? `<button class="btn sm primary" data-click="applyDiagRecommendation" data-arg="${escAttr(key)}" data-arg2="${escAttr(rec.route)}" data-arg3="${escAttr(rec.engine)}">⚡ استفاده از ${escHtml(rec.engine_label)} (${rec.route === 'fallback' ? 'پروکسی پشتیبان' : 'مستقیم'})</button>` : ""}
        </div>
        ${res.results.map(r => `<div class="u-s47">
          ${r.ok ? "✅" : "❌"} <b>${escHtml(r.route_label)} · ${escHtml(r.engine_label)}:</b> <span class="u-s44">${escHtml(r.detail)}</span>
        </div>`).join("")}
      </div>`;
  } catch (e) {
    haptic("error");
    box.innerHTML = "";
    toast("❌ " + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

async function applyDiagRecommendation(key, route, engine) {
  haptic("medium");
  try {
    await api(`/api/app/site/${key}/update`, {method: "POST", body: JSON.stringify({route, engine})});
    toast("✅ بهترین روش و مسیر دسترسی ذخیره شد");
    await openSite(key, true);
  } catch (e) {
    toast("❌ " + e.message);
  }
}

async function captureSiteScreenshot(key, btn) {
  haptic("light");
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "📸 در حال عکس‌برداری…";
  try {
    const res = await api(`/api/app/site/${key}/screenshot`, {method: "POST"});
    haptic("success");
    switchSiteTab("overview");
    const dlUrl = res.download_url || "";
    const fname = res.filename || `site-${key}.jpg`;
    const digest = res.digest || "";
    window._currentLiveShot = {key, digest, downloadUrl: dlUrl, filename: fname};
    document.getElementById("live-shot-box").innerHTML = `
      <div class="u-s46">
        <div class="u-s48">📸 تصویر زنده، ثبت‌شده در ${escHtml(res.taken_at)}:</div>
        <div class="u-s2">
          <button type="button" class="btn sm primary" data-click="sendLiveShotToChat" data-arg="${escAttr(key)}" data-arg2="${escAttr(digest)}">📨 ارسال به چت تلگرام</button>
          <button type="button" class="btn sm" data-click="downloadLiveShot">📥 دانلود فایل عکس</button>
        </div>
      </div>
      <img class="live-shot" src="${safeImageDataUrl(res.image_data_url)}" alt="تصویر زندهٔ صفحه">`;
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

async function sendLiveShotToChat(key, digest, btn) {
  haptic("light");
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "⏳ در حال ارسال به چت…";
  try {
    await api(`/api/app/site/${key}/screenshot`, {
      method: "POST",
      body: JSON.stringify({digest, send_to_chat: true}),
    });
    haptic("success");
    toast("✅ عکس با کیفیت اصلی به چت تلگرام شما ارسال شد");
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

async function downloadLiveShot(btnOrUrl, legacyFilename) {
  haptic("light");
  const isBtn = Boolean(btnOrUrl && typeof btnOrUrl === "object" && "disabled" in btnOrUrl);
  const btn = isBtn ? btnOrUrl : null;
  const shot = isBtn ? (window._currentLiveShot || {}) : {downloadUrl: btnOrUrl, filename: legacyFilename};
  const downloadUrl = shot.downloadUrl || "";
  const filename = shot.filename || "screenshot.jpg";
  if (!downloadUrl) {
    toast("⚠️ لینک دانلود در دسترس نیست؛ از «ارسال به چت تلگرام» استفاده کنید.");
    return;
  }
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "⏳ آماده‌سازی…"; }
  try {
    const absUrl = new URL(downloadUrl, window.location.origin).href;
    const inTelegram = Boolean(tg && (tg.initData || (tg.platform && tg.platform !== "unknown")));
    if (inTelegram) {
      if (absUrl.startsWith("https://") && typeof tg.downloadFile === "function") {
        try {
          tg.downloadFile({url: absUrl, file_name: filename}, accepted => {
            if (accepted === false) {
              toast("دانلود لغو شد");
            } else {
              haptic("success");
              toast("⬇️ دانلود فایل آغاز شد");
            }
          });
          return;
        } catch (_) {}
      }
      if (shot.key && shot.digest) {
        await api(`/api/app/site/${shot.key}/screenshot`, {
          method: "POST",
          body: JSON.stringify({digest: shot.digest, send_to_chat: true}),
        });
        haptic("success");
        toast("📨 عکس به چت تلگرام شما ارسال شد");
        return;
      }
    }
    const headers = {};
    if (tg && tg.initData) headers["X-Telegram-Init-Data"] = tg.initData;
    if (urlToken) headers["X-Admin-Token"] = urlToken;
    const res = await fetch(absUrl, {headers});
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const blob = await res.blob();
    triggerBlobDownload(filename, blob, blob.type || "image/jpeg");
    haptic("success");
    toast("⬇️ دانلود فایل آغاز شد");
  } catch (e) {
    haptic("error");
    toast("❌ " + (e.message || "دانلود ناموفق بود"));
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

function _captureSiteDraft(excludeField) {
  const fieldToId = {
    name: "edit-name", url: "edit-url", selector: "edit-sel", exclude_selectors: "edit-excl",
    ignore_patterns: "edit-igpat", keywords: "edit-kw", proxy: "edit-proxy", interval_seconds: "custom-interval-val",
    ai_custom_prompt: "edit-ai-prompt",
  };
  const skipId = fieldToId[excludeField] || "";
  const vals = {};
  Object.values(fieldToId).forEach(id => {
    if (id === skipId) return;
    const el = document.getElementById(id);
    if (el) vals[id] = el.value;
  });
  const pv = document.getElementById("extract-preview-box");
  return {vals, previewHtml: pv ? pv.innerHTML : ""};
}

function _restoreSiteDraft(draft) {
  if (!draft) return;
  Object.entries(draft.vals || {}).forEach(([id, val]) => {
    const el = document.getElementById(id);
    if (el && val !== undefined) el.value = val;
  });
  if (draft.previewHtml) {
    const pv = document.getElementById("extract-preview-box");
    if (pv) pv.innerHTML = draft.previewHtml;
  }
}

async function toggleSiteField(field, value) {
  const targetKey = currentSiteKey;
  if (!targetKey) return;
  const draft = _captureSiteDraft(field);
  haptic("light");
  try {
    await api(`/api/app/site/${targetKey}/update`, {method: "POST", body: JSON.stringify({[field]: value})});
    haptic("success");
    toast("✅ ذخیره شد");
    if (currentSiteKey === targetKey) {
      await openSite(targetKey, true);
      if (currentSiteKey === targetKey) _restoreSiteDraft(draft);
    }
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
    if (currentSiteKey === targetKey) {
      await openSite(targetKey, true);
      if (currentSiteKey === targetKey) _restoreSiteDraft(draft);
    }
  }
}

async function saveSiteProxy() {
  const val = (document.getElementById("edit-proxy").value || "").trim();
  await toggleSiteField("proxy", val);
}

async function previewDetectionFilters(btn) {
  if (!currentSiteKey) return;
  haptic("light");
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "⏳ دریافت پیش‌نمایش…";
  const box = document.getElementById("extract-preview-box");
  box.innerHTML = `<div class="notice info u-s49"><div class="grow"><b>👁 در حال استخراج آزمایشی با فیلترهای فعلی…</b><small>بدون تغییر در حافظهٔ پایش</small></div></div>`;
  const selector = (document.getElementById("edit-sel").value || "").trim();
  const exclude_selectors = (document.getElementById("edit-excl").value || "").trim();
  const ignore_patterns = (document.getElementById("edit-igpat").value || "").trim();
  try {
    const res = await api(`/api/app/site/${currentSiteKey}/preview`, {
      method: "POST",
      body: JSON.stringify({selector, exclude_selectors, ignore_patterns}),
    });
    haptic("success");
    const sample = (res.lines || []).length ? res.lines.map(escHtml).join("\n") : "(هیچ خطی با این انتخابگر/فیلتر باقی نماند)";
    const crawlMeta = res.crawl_count ? ` · ${fa(res.crawl_count)} لینک خزش` : "";
    box.innerHTML = `
      <div class="preview-box u-s50">
        <div class="u-s51">⚙️ ${escHtml(res.engine_label)} · HTTP ${res.status} · ${fa(res.elapsed)}s · ${fa(res.line_count)} خط (${fa(res.char_count)} کاراکتر · ${fa(res.links_count)} لینک${crawlMeta})</div>
        <div>${sample}</div>
      </div>`;
  } catch (e) {
    haptic("error");
    box.innerHTML = `<div class="notice warn u-s49"><div class="grow"><b>⚠️ پیش‌نمایش ناموفق بود</b><small>${escHtml(e.message)}</small></div></div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

async function saveDetectionFilters() {
  if (!currentSiteKey) return;
  haptic("light");
  const selector = (document.getElementById("edit-sel").value || "").trim();
  const exclude_selectors = (document.getElementById("edit-excl").value || "").trim();
  const ignore_patterns = (document.getElementById("edit-igpat").value || "").trim();
  try {
    await api(`/api/app/site/${currentSiteKey}/update`, {
      method: "POST",
      body: JSON.stringify({selector, exclude_selectors, ignore_patterns}),
    });
    haptic("success");
    toast("✅ فیلترهای تشخیص ذخیره شد");
    await openSite(currentSiteKey, true);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  }
}

async function applySuggestion(key, btn) {
  haptic("medium");
  btn.disabled = true;
  try {
    const r = await api(`/api/app/site/${key}/apply-suggestion`, {method: "POST"});
    haptic("success");
    toast(`✅ انتخابگر ${r.selector} اعمال شد: ${r.outcome}`);
    await loadState(true);
    await openSite(key, true);
  } catch (e) {
    haptic("error");
    btn.disabled = false;
    toast("❌ " + e.message);
  }
}

async function toggleOnlyKeywords(enable) {
  if (!currentSiteData || !currentSiteData.site) return;
  if (enable && (!currentSiteData.site.keywords || !currentSiteData.site.keywords.length)) {
    toast("⚠️ اول کلمات کلیدی را وارد و ذخیره کنید");
    return;
  }
  await toggleSiteField("only_keywords", enable);
}

async function saveCustomInterval() {
  const val = parseFloat(document.getElementById("custom-interval-val").value || "0");
  const unit = parseInt(document.getElementById("custom-interval-unit").value || "3600", 10);
  if (!val || val <= 0) { toast("یک عدد معتبر وارد کنید"); return; }
  await toggleSiteField("interval_seconds", Math.max(15, Math.min(86400, Math.round(val * unit))));
}

async function saveKeywords() {
  const raw = document.getElementById("edit-kw").value || "";
  await toggleSiteField("keywords", raw.replace(/،/g, ",").split(",").map(s => s.trim()).filter(Boolean));
}

async function saveSiteAiPrompt() {
  if (!currentSiteKey) return;
  const el = document.getElementById("edit-ai-prompt");
  const text = (el ? el.value : "").trim();
  const modeEl = document.getElementById("set-ai-pmode");
  let mode = modeEl ? modeEl.value : "default";
  if (text && mode === "default") mode = "custom";
  if (!text) mode = "default";
  haptic("light");
  try {
    await api(`/api/app/site/${currentSiteKey}/update`, {
      method: "POST",
      body: JSON.stringify({ai_custom_prompt: text, ai_prompt_mode: mode}),
    });
    haptic("success");
    toast(text ? "✅ پرامپت اختصاصی سایت ذخیره و فعال شد" : "✅ پرامپت سایت پاک شد (حالت پیش‌فرض هسته)");
    await openSite(currentSiteKey, true);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  }
}

async function resetSiteAiPromptMode() {
  await toggleSiteField("ai_prompt_mode", "default");
}

async function reanchorSiteInitial(key) {
  if (!key) return;
  if (!await askConfirm("آخرین محتوای ذخیره‌شدهٔ فعلی این سایت به‌عنوان «نقطهٔ شروع جدید» ثبت شود؟ (تاریخچهٔ رویدادها حفظ می‌شود)")) return;
  haptic("medium");
  try {
    const r = await api(`/api/app/site/${key}/reanchor`, {method: "POST"});
    haptic("success");
    toast(`📌 نقطهٔ شروع جدید ثبت شد (${r.initial_seen_label || "الان"})`);
    await openSite(key, true);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  }
}

async function resetSiteRouteDirect(key) {
  if (!key) return;
  haptic("medium");
  try {
    await api(`/api/app/site/${key}/update`, {method: "POST", body: JSON.stringify({route: "direct"})});
    haptic("success");
    toast("🔌 مسیر سایت به حالت مستقیم برگردانده شد");
    await openSite(key, true);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  }
}

async function ackSiteAlarm(key) {
  if (!key) return;
  haptic("medium");
  try {
    await api(`/api/app/site/${key}/ack-alarm`, {method: "POST"});
    haptic("success");
    toast("✅ هشدار بیدارباش قطع شد");
    await openSite(key, true);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  }
}

async function quickPreviewSite(key, btn) {
  if (!key) return;
  haptic("light");
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "⏳ دریافت…"; }
  switchSiteTab("overview");
  const box = document.getElementById("quick-preview-box");
  if (box) box.innerHTML = `<div class="notice info"><div class="grow"><b>👁 در حال دریافت پیش‌نمایش زندهٔ محتوای سایت…</b></div></div>`;
  try {
    const res = await api(`/api/app/site/${key}/preview`, {method: "POST", body: "{}"});
    haptic("success");
    const sample = (res.lines || []).length ? res.lines.map(escHtml).join("\n") : "(محتوایی استخراج نشد)";
    const crawlMeta = res.crawl_count ? ` · ${fa(res.crawl_count)} لینک خزش` : "";
    if (box) {
      box.innerHTML = `
        <div class="preview-box u-s50">
          <div class="u-s51">👁 پیش‌نمایش زنده · ⚙️ ${escHtml(res.engine_label)} · HTTP ${res.status} · ${fa(res.elapsed)}s · ${fa(res.line_count)} خط (${fa(res.char_count)} کاراکتر · ${fa(res.links_count)} لینک${crawlMeta})</div>
          <div>${sample}</div>
        </div>`;
    }
  } catch (e) {
    haptic("error");
    if (box) box.innerHTML = `<div class="notice warn"><div class="grow"><b>⚠️ پیش‌نمایش ناموفق بود</b><small>${escHtml(e.message)}</small></div></div>`;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

async function probeSiteExitIp(key, btn) {
  if (!key) return;
  haptic("light");
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "⏳ بررسی IP…"; }
  switchSiteTab("overview");
  const box = document.getElementById("exit-ip-box");
  if (box) box.innerHTML = `<div class="notice info"><div class="grow"><b>🌐 در حال بررسی IP خروجی سرور برای این سایت…</b></div></div>`;
  try {
    const res = await api(`/api/app/site/${key}/exit-ip`, {method: "POST"});
    haptic("success");
    if (box) {
      box.innerHTML = `<div class="notice info"><div class="grow"><b>🌐 IP خروجی: <code dir="ltr">${escHtml(res.ip)}</code></b><small>مسیر: ${escHtml(res.route_label)} — این همان IPای است که سایت هدف می‌بیند.</small></div></div>`;
    }
  } catch (e) {
    haptic("error");
    if (box) box.innerHTML = "";
    toast("❌ " + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

let reanalyzeResult = null;
async function reanalyzeCurrentSite(btn) {
  if (!currentSiteData || !currentSiteData.site) return;
  const s = currentSiteData.site;
  haptic("light");
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "⏳ در حال تحلیل صفحه…"; }
  const box = document.getElementById("reanalyze-box");
  if (box) box.innerHTML = `<div class="notice info u-s14"><div class="grow"><b>🔎 در حال تحلیل هوشمند ساختار صفحه…</b></div></div>`;
  try {
    const res = await api("/api/app/analyze", {method: "POST", body: JSON.stringify({url: s.page_url || s.url})});
    reanalyzeResult = res;
    haptic("success");
    if (box) {
      box.innerHTML = `
        <div class="panel-box u-s53">
          <b class="u-s55">🎯 پیشنهادهای پایش برای این صفحه (با کلیک اعمال می‌شود):</b>
          <div class="choice-list">
            ${(res.choices || []).map((c, idx) => `
              <button type="button" class="choice-btn" data-click="applyReanalyzeChoice" data-arg="${idx}">
                <b>${c.recommended ? "⭐ " : ""}${escHtml(c.label)}</b>
                ${c.desc ? `<small>${escHtml(c.desc)}</small>` : ""}
              </button>`).join("")}
          </div>
        </div>`;
    }
  } catch (e) {
    haptic("error");
    if (box) box.innerHTML = `<div class="notice warn u-s14"><div class="grow"><b>⚠️ ${escHtml(e.message)}</b></div></div>`;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

async function applyReanalyzeChoice(idx) {
  if (!currentSiteKey || !reanalyzeResult || !reanalyzeResult.choices || !reanalyzeResult.choices[idx]) return;
  const ch = reanalyzeResult.choices[idx];
  const upd = {type: ch.type};
  if (ch.type === "feed" || ch.type === "json") {
    if (ch.url) upd.url = ch.url;
  }
  if (ch.type === "json") {
    upd.link = ch.page || reanalyzeResult.url;
    if (ch.preset) upd.preset = ch.preset;
  } else if (ch.type === "items") {
    upd.selector = ch.selector || "";
    if (ch.link_selector) upd.item_link_selector = ch.link_selector;
    if (ch.exclude && ch.exclude.length) upd.exclude_selectors = ch.exclude;
  } else {
    upd.selector = ch.selector || "";
  }
  haptic("medium");
  try {
    await api(`/api/app/site/${currentSiteKey}/update`, {method: "POST", body: JSON.stringify(upd)});
    haptic("success");
    toast(`✅ حالت پایش به «${ch.label}» تغییر کرد`);
    reanalyzeResult = null;
    await openSite(currentSiteKey, true);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  }
}

async function resetSiteMemory(key) {
  if (!await askConfirm("حافظه و نسخه‌های قبلی این سایت پاک شود و از نو شروع کند؟")) return;
  haptic("medium");
  try {
    await api(`/api/app/site/${key}/reset`, {method: "POST"});
    toast("🧹 حافظهٔ سایت پاک شد و بررسی مجدد آغاز شد");
    await openSite(key, true);
  } catch (e) {
    toast("❌ " + e.message);
  }
}

async function submitCookies(key) {
  const val = document.getElementById("cookie-input").value.trim();
  if (!val) { toast("متن کوکی را وارد کنید"); return; }
  try {
    const r = await api(`/api/app/site/${key}/cookies`, {method: "POST", body: JSON.stringify({cookies: val})});
    haptic("success");
    toast(`✅ ${fa(r.count)} کوکی ذخیره شد`);
    await openSite(key, true);
  } catch (e) {
    toast("❌ " + e.message);
  }
}

async function clearCookies(key) {
  try {
    await api(`/api/app/site/${key}/cookies`, {method: "POST", body: JSON.stringify({cookies: "-"})});
    toast("🗑 کوکی‌های سایت پاک شد");
    await openSite(key, true);
  } catch (e) {
    toast("❌ " + e.message);
  }
}

async function downloadSiteArchive(key, btn) {
  haptic("light");
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "⏳ آماده‌سازی ZIP…";
  try {
    const res = await api(`/api/app/site/${key}/archive`);
    await deliverMiniAppFile({
      downloadUrl: res.download_url || "",
      filename: res.filename || "site-archive.zip",
      content: null,
      mimeType: "application/zip",
      sendToChat: () => api(`/api/app/site/${key}/archive`, {method: "POST", body: JSON.stringify({send_to_chat: true})}),
      browserToast: `📦 آرشیو ${fa(res.page_count)} صفحه آمادهٔ دانلود شد`,
    });
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

async function deleteSite(key) {
  if (!await askConfirm("این سایت کامل حذف شود؟")) return;
  try {
    await api(`/api/app/site/${key}/delete`, {method: "POST"});
    toast("🗑 سایت حذف شد");
    showHome();
  } catch (e) {
    toast("❌ " + e.message);
  }
}

// ================================================================= MODALS, COMMAND PALETTE & SMART WIZARD
function openModal(id, focusId) {
  haptic("light");
  lastOpener = document.activeElement;
  const el = document.getElementById(id);
  el.style.display = "flex";
  el.setAttribute("aria-hidden", "false");
  document.body.style.overflow = "hidden";
  const target = focusId ? document.getElementById(focusId) : el.querySelector("button, input, select");
  if (target) {
    try { target.focus(); } catch (_) {}
    setTimeout(() => { try { target.focus(); } catch (_) {} }, 30);
  }
}
function closeModals() {
  if (typeof stopChallengeTimers === "function") stopChallengeTimers();
  document.querySelectorAll(".modal-backdrop").forEach(el => { el.style.display = "none"; el.setAttribute("aria-hidden", "true"); });
  document.body.style.overflow = "";
  if (lastOpener && lastOpener.focus) { try { lastOpener.focus(); } catch (_) {} }
  lastOpener = null;
}
document.addEventListener("keydown", ev => {
  if ((ev.ctrlKey || ev.metaKey) && (ev.key === "k" || ev.key === "K")) {
    ev.preventDefault();
    const cmd = document.getElementById("modal-cmd");
    if (cmd.getAttribute("aria-hidden") === "false") closeModals();
    else openCmdModal();
    return;
  }
  if (ev.key === "Escape") closeModals();
  if (ev.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) {
    const qEl = document.getElementById("site-q");
    const vHome = document.getElementById("view-home");
    if (qEl && vHome && !vHome.hidden) {
      ev.preventDefault();
      qEl.focus();
      qEl.select();
    }
  }
});
document.querySelectorAll(".modal-backdrop").forEach(el => el.addEventListener("click", ev => {
  if (ev.target === el && el.id !== "modal-challenge") closeModals();
}));

function openCmdModal() {
  const qEl = document.getElementById("cmd-q");
  qEl.value = "";
  cmdActiveIndex = 0;
  renderCmdList();
  openModal("modal-cmd", "cmd-q");
}
function renderCmdList() {
  const q = (document.getElementById("cmd-q").value || "").trim().toLowerCase();
  const baseActions = [
    {label: "➕ افزودن سایت جدید", sub: "Smart URL Analyzer", run: () => { closeModals(); openAddModal(); }},
    {label: "🔄 بررسی فوری همهٔ سایت‌ها", sub: "Check all now", run: () => { closeModals(); checkAllSites(); }},
    {label: "📊 جریان رویدادها و تغییرات سراسری", sub: "Events & Audit Timeline", run: () => { closeModals(); showHome(); setHomeView('events'); }},
    {label: "☑️ فعال‌سازی حالت عملیات گروهی (Bulk)", sub: "Multi-select actions", run: () => { closeModals(); showHome(); toggleBulkMode(); }},
    {label: "🎨 تغییر تم ظاهری (تیره / روشن)", sub: "Theme Toggle", run: () => {
      const cur = localStorage.getItem("wm_theme_preference") || (document.documentElement.classList.contains("dark") ? "dark" : "light");
      onThemePreferenceChange(cur === "dark" ? "light" : "dark");
      closeModals();
    }},
    {label: "⚙️ تنظیمات کلی و پشتیبان‌گیری", sub: "Settings & Export/Import", run: () => { closeModals(); openSettingsModal(); }},
    {label: "📢 کانال‌های اطلاع‌رسانی من", sub: "My Channels", run: () => { closeModals(); openChannelsModal(); }},
    ...((appState && appState.account && appState.account.role === "superadmin" && appState.account.user_id !== "local")
      ? [{label: "👑 مدیریت پلتفرم (سوپرادمین)", sub: "Platform Admin", run: () => { closeModals(); openAdminModal(); }}]
      : []),
    {label: "⚠️ نمایش سایت‌های نیازمند توجه", sub: "Filter: attention", run: () => { closeModals(); showHome(); setFilter("error"); }},
    {label: "🔔 نمایش تغییرات ۲۴ ساعت اخیر", sub: "Filter: changed", run: () => { closeModals(); showHome(); setFilter("changed"); }},
  ];
  const siteActions = ((appState && appState.sites) || []).map(s => ({
    label: `${s.status === "ok" ? "🟢" : s.status === "paused" ? "⏸" : "⚠️"} ${s.label}`,
    sub: hostOf(s.page_url),
    hay: `${s.label} ${s.url} ${s.id}`.toLowerCase(),
    run: () => { closeModals(); openSite(s.key); },
  }));
  cmdItems = [
    ...baseActions.filter(a => !q || a.label.toLowerCase().includes(q) || a.sub.toLowerCase().includes(q)),
    ...siteActions.filter(s => !q || s.hay.includes(q)),
  ].slice(0, 30);
  if (cmdActiveIndex >= cmdItems.length) cmdActiveIndex = 0;
  const listEl = document.getElementById("cmd-list");
  if (!cmdItems.length) {
    listEl.innerHTML = `<div class="empty u-s52">موردی یافت نشد.</div>`;
    return;
  }
  listEl.innerHTML = cmdItems.map((item, idx) => `
    <button type="button" class="cmd-item ${idx === cmdActiveIndex ? "active" : ""}" role="option" aria-selected="${idx === cmdActiveIndex}" data-click="runCmdItem" data-arg="${escAttr(idx)}">
      <span>${escHtml(item.label)}</span>
      <small>${escHtml(item.sub || "")}</small>
    </button>`).join("");
  const activeBtn = listEl.querySelector(".cmd-item.active");
  if (activeBtn && activeBtn.scrollIntoView) activeBtn.scrollIntoView({block: "nearest"});
}
function runCmdItem(idx) {
  const item = cmdItems[idx];
  if (item && item.run) item.run();
}
function onCmdKeydown(ev) {
  if (!cmdItems.length) return;
  if (ev.key === "ArrowDown") {
    ev.preventDefault();
    cmdActiveIndex = (cmdActiveIndex + 1) % cmdItems.length;
    renderCmdList();
  } else if (ev.key === "ArrowUp") {
    ev.preventDefault();
    cmdActiveIndex = (cmdActiveIndex - 1 + cmdItems.length) % cmdItems.length;
    renderCmdList();
  } else if (ev.key === "Enter") {
    ev.preventDefault();
    runCmdItem(cmdActiveIndex);
  }
}

function resetAddWizard() {
  wizardData = null;
  wizardChoiceIndex = -1;
  wizardCity = "";
  activeProfileId = null;
  renderAddProfiles();
  const box = document.getElementById("add-analysis-box");
  if (box) { box.hidden = true; box.innerHTML = ""; }
}
function onAddUrlEdit() {
  if (wizardData && document.getElementById("add-url").value.trim() !== wizardData.url) {
    resetAddWizard();
  }
}
function openAddModal() {
  resetAddWizard();
  renderAddProfiles();
  const chSel = document.getElementById("add-target-chat");
  if (chSel) chSel.innerHTML = buildTargetChannelOptions("");
  openModal("modal-add", "add-url");
}

async function runSmartAnalyze() {
  const url = document.getElementById("add-url").value.trim();
  if (!url) { toast("اول آدرس صفحه یا @کانال را بنویسید"); document.getElementById("add-url").focus(); return; }
  const btn = document.getElementById("btn-analyze");
  const box = document.getElementById("add-analysis-box");
  btn.disabled = true;
  btn.textContent = "⏳ بررسی…";
  box.hidden = false;
  box.innerHTML = `<div class="notice info u-s14"><div class="grow"><b>🔎 در حال تحلیل ساختار صفحه از روی سرور…</b><small>تشخیص بخش‌های مهم، خبرخوان، جدول آزمون گوته و محافظ ضدربات</small></div></div>`;
  try {
    const res = await api("/api/app/analyze", {method: "POST", body: JSON.stringify({url})});
    wizardData = res;
    document.getElementById("add-url").value = res.url;
    if (!document.getElementById("add-name").value.trim() && res.suggested_name) {
      document.getElementById("add-name").value = res.suggested_name;
    }
    const intervalEl = document.getElementById("add-interval");
    if (res.recommended_interval && Array.from(intervalEl.options).some(o => parseInt(o.value, 10) === res.recommended_interval)) {
      intervalEl.value = String(res.recommended_interval);
    }
    const recIdx = Math.max(0, res.choices.findIndex(c => c.recommended));
    selectWizardChoice(recIdx);
    haptic("success");
  } catch (e) {
    haptic("error");
    wizardData = null;
    wizardChoiceIndex = -1;
    box.innerHTML = `<div class="notice warn u-s14"><div class="grow"><b>⚠️ ${escHtml(e.message)}</b></div></div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = "🔎 بررسی هوشمند";
  }
}

function selectWizardChoice(idx) {
  if (!wizardData || !wizardData.choices[idx]) return;
  wizardChoiceIndex = idx;
  const ch = wizardData.choices[idx];
  document.getElementById("add-type").value = ch.type;
  if (ch.preset === "goethe" && wizardData.goethe_keywords && wizardData.goethe_keywords.length && !document.getElementById("add-keywords").value.trim()) {
    document.getElementById("add-keywords").value = wizardData.goethe_keywords.join(", ");
  }
  const crawlBtn = document.getElementById("add-crawl");
  if (ch.type !== "page" && crawlBtn.classList.contains("on")) toggleSwitch(crawlBtn);
  renderWizardBox();
}

async function onWizardCityChange(city) {
  wizardCity = city;
  if (!wizardData) return;
  const sel = document.getElementById("add-city");
  if (sel) sel.disabled = true;
  try {
    const res = await api("/api/app/analyze", {method: "POST", body: JSON.stringify({url: wizardData.url, city})});
    wizardData = res;
    renderWizardBox();
  } catch (e) {
    haptic("error");
    toast("❌ " + (e.message || "خطا در به‌روزرسانی فیلتر شهر"));
  } finally {
    const curSel = document.getElementById("add-city");
    if (curSel) curSel.disabled = false;
  }
}

function renderWizardBox() {
  const box = document.getElementById("add-analysis-box");
  if (!wizardData) return;
  const ch = wizardData.choices[wizardChoiceIndex] || wizardData.choices[0];
  const notes = [];
  notes.push(`⚙️ ${escHtml(wizardData.engine_label)} (${fa(wizardData.elapsed)} ثانیه)`);
  if (wizardData.route === "fallback") notes.push("🛡 از طریق پروکسی پشتیبان");
  if (wizardData.protected) notes.push("🛡 دارای محافظ ضدربات");
  const cityPicker = (ch && ch.cities && ch.cities.length) ? `
    <div class="u-s19">
      <label class="lbl" for="add-city">📍 فیلتر شهر آزمون</label>
      <select class="input" id="add-city" data-change="onWizardCityChange">
        <option value="">🌍 همهٔ شهرها</option>
        ${ch.cities.map(c => `<option value="${escHtml(c)}" ${wizardCity === c ? "selected" : ""}>${escHtml(c)}</option>`).join("")}
      </select>
    </div>` : "";
  const previewText = (ch && ch.preview && ch.preview.length) ? ch.preview.map(escHtml).join("\n") : "(پیش‌نمایش خالی است)";
  box.hidden = false;
  box.innerHTML = `
    <div class="panel-box u-s53">
      <div class="u-s54">${notes.join(" · ")}</div>
      <b class="u-s55">🎯 پیشنهادهای پایش (یکی را انتخاب کنید):</b>
      <div class="choice-list">
        ${wizardData.choices.map((c, i) => `
          <button type="button" class="choice-btn ${i === wizardChoiceIndex ? "active" : ""}" data-click="selectWizardChoice" data-arg="${escAttr(i)}">
            <b>${c.recommended ? "⭐ " : ""}${escHtml(c.label)}</b>
            ${c.desc ? `<small>${escHtml(c.desc)}</small>` : ""}
          </button>`).join("")}
      </div>
      ${cityPicker}
      <div class="preview-box" aria-label="پیش‌نمایش محتوای انتخابی"><b>👁 پیش‌نمایش:</b>\n${previewText}</div>
    </div>`;
}

function openSettingsModal() {
  if (!appState) return;
  const st = appState.settings || {};
  const acc = appState.account || null;
  const isSuper = Boolean(acc && acc.role === "superadmin" && acc.user_id !== "local");
  const accSummaryHtml = (acc && acc.user_id !== "local") ? `
    <div class="setting-row stack">
      <div class="setting-info">
        <b>👤 حساب کاربری (${escHtml(planLabel(acc.plan))})</b>
        <small>سایت‌ها: ${fa(acc.watch_count || 0)} از ${acc.max_watches >= 999 ? "∞" : fa(acc.max_watches)} · کانال‌ها: ${fa(acc.channel_count || 0)} از ${acc.max_channels >= 999 ? "∞" : fa(acc.max_channels)} · حداقل بازه: ${faDur(acc.min_interval_seconds || 30)}</small>
      </div>
      <div class="u-s56">
        <button class="btn sm" type="button" data-click="closeAndOpenChannels">📢 کانال‌های من</button>
        ${isSuper ? `<button class="btn sm primary" type="button" data-click="closeAndOpenAdmin">👑 مدیریت پلتفرم</button>` : ""}
      </div>
    </div>` : "";
  const customFp = (st.fallback_proxy && st.fallback_proxy !== "auto" && st.fallback_proxy !== "off") ? st.fallback_proxy : "";
  document.getElementById("global-settings-body").innerHTML = `
    ${accSummaryHtml}
    <div class="setting-row stack">
      <div class="setting-info"><b><label for="gs-rstyle">📝 سبک پیش‌فرض گزارش تغییرات</label></b><small>برای سایت‌های جدید و گزارش‌های پیش‌فرض</small></div>
      <select class="input" id="gs-rstyle" data-change="saveGlobalSetting" data-arg="report_style">
        <option value="inline" ${st.report_style === "inline" ? "selected" : ""}>درون‌خطی (فشرده و کلمه‌به‌کلمه)</option>
        <option value="before_after" ${st.report_style === "before_after" ? "selected" : ""}>قبل / بعد + کلمه‌به‌کلمه (کامل)</option>
        <option value="side_by_side" ${st.report_style === "side_by_side" ? "selected" : ""}>مقایسهٔ دوطرفه (قبل ⫷⫸ بعد)</option>
      </select>
    </div>
    <div class="setting-row stack">
      <div class="setting-info"><b><label for="gs-sysmsg">📨 مقصد پیام‌های سیستمی (خطا، رفع خطا، گزارش روزانه)</label></b><small>پیام‌های وضعیت فنی فقط در چت خصوصی مدیران بیاید یا در کانال/گروه هم منتشر شود</small></div>
      <select class="input" id="gs-sysmsg" data-change="saveGlobalSetting" data-arg="system_messages">
        <option value="admins" ${(st.system_messages || "admins") === "admins" ? "selected" : ""}>فقط خصوصی مدیران (پیشنهادی)</option>
        <option value="channel" ${st.system_messages === "channel" ? "selected" : ""}>در کانال / گروه اطلاع‌رسانی</option>
      </select>
    </div>
    ${switchRow("gs-shot", "📸 عکس خودکار با همهٔ تغییرها", "همراه هر گزارش تغییر، تصویر صفحه هم می‌آید", st.auto_screenshot, "saveGlobalSetting", "auto_screenshot", !st.auto_screenshot)}
    ${switchRow("gs-quiet", "🌙 ساعت سکوت شبانه (۲۳:۰۰ تا ۰۷:۰۰)", "تغییرهای عادی بی‌صدا می‌آیند؛ بیدارباش‌ها با صدا", st.quiet_hours, "saveGlobalSetting", "quiet_hours", !st.quiet_hours)}
    ${switchRow("gs-daily", "📊 گزارش خلاصهٔ روزانه", "هر روز آمار سلامت پایش ارسال شود", st.daily_digest, "saveGlobalSetting", "daily_digest", !st.daily_digest)}
    ${switchRow("gs-start", "🚀 پیام شروع‌به‌کار سرویس", "هنگام ری‌استارت سرور اطلاع بده", st.startup_notify, "saveGlobalSetting", "startup_notify", !st.startup_notify)}
    ${switchRow("gs-ch-broadcast", "📢 ارسال تغییرات به کانال/گروه", st.channels_disconnected ? "در حال حاضر قطع است (تغییرات فقط خصوصی برای مدیران)" : "تغییر سایت‌ها در کانال/گروه اطلاع‌رسانی منتشر می‌شود", !st.channels_disconnected, "saveGlobalSetting", "channels_disconnected", !st.channels_disconnected)}
    <div class="setting-row stack">
      <div class="setting-info"><b><label for="gs-fp-mode">🛡 پروکسی پشتیبان ضدمسدودی</label></b><small>وقتی سایتی IP سرور را مسدود کند، خودکار از این مسیر می‌رود</small></div>
      <select class="input" id="gs-fp-mode" data-change="onFallbackModeChange">
        <option value="auto" ${st.fallback_proxy === "auto" ? "selected" : ""}>خودکار (Cloudflare WARP)</option>
        <option value="off" ${st.fallback_proxy === "off" ? "selected" : ""}>خاموش</option>
        <option value="custom" ${customFp ? "selected" : ""}>آدرس پروکسی دلخواه</option>
      </select>
      <div class="row-inline" id="gs-fp-custom-row" ${customFp ? "" : "hidden"}>
        <input class="input u-s5" id="gs-fp-url" dir="ltr" autocapitalize="off" spellcheck="false" value="${escHtml(customFp)}" placeholder="socks5://127.0.0.1:40000">
        <button class="btn sm primary" data-click="saveFallbackProxy">ذخیره</button>
      </div>
    </div>
    <div class="setting-row stack">
      <div class="setting-info"><b><label for="gs-theme-pref">🎨 تم ظاهری مینی‌اپ</label></b><small>خودکار هماهنگ با تلگرام یا تم روشن/تیرهٔ ثابت</small></div>
      <select class="input" id="gs-theme-pref" data-change="onThemePreferenceChange">
        <option value="auto" ${(localStorage.getItem("wm_theme_preference") || "auto") === "auto" ? "selected" : ""}>خودکار (پیروی از تلگرام یا سیستم)</option>
        <option value="dark" ${localStorage.getItem("wm_theme_preference") === "dark" ? "selected" : ""}>همیشه تیره (Dark)</option>
        <option value="light" ${localStorage.getItem("wm_theme_preference") === "light" ? "selected" : ""}>همیشه روشن (Light)</option>
      </select>
    </div>
    <div class="setting-row stack" id="gs-ai-section">
      <div class="setting-info"><b>🤖 هوش مصنوعی (Gemini / AI Studio)</b><small>در حال بارگذاری تنظیمات…</small></div>
    </div>
    <div class="setting-row stack">
      <div class="setting-info"><b>💾 پشتیبان‌گیری و انتقال سایت‌ها</b><small>خروجی JSON بدون افشای رمز پروکسی · درون‌ریزی هوشمند با حذف تکراری‌ها</small></div>
      <div class="u-s56">
        <button class="btn sm" type="button" data-click="exportWatchesJson">📤 دانلود پشتیبان JSON</button>
        <button class="btn sm" type="button" data-click="triggerImportFile">📥 درون‌ریزی فایل JSON</button>
        ${isSuper ? `<button class="btn sm" type="button" data-click="sendFullDbBackup">🗄 بکاپ کامل دیتابیس (ZIP به تلگرام)</button>` : ""}
        <input type="file" id="gs-import-file" accept=".json,application/json" hidden data-change="importWatchesFile">
      </div>
      <small class="u-s44">💡 اگر انتخاب فایل در موبایل باز نشد، فایل JSON را مستقیماً برای چت ربات بفرستید.</small>
    </div>
    <div class="setting-row">
      <div class="setting-info"><b>🧹 صف پیام‌های در انتظار</b><small>${fa(appState.pending_outbox || 0)} پیام منتظر ارسال است</small></div>
      <button class="btn danger" data-click="clearPendingOutbox">پاکسازی</button>
    </div>
    <div class="setting-row stack">
      <div class="setting-info"><b>🧼 پاکسازی کش و تاریخچه (شروع تازه)</b><small>همهٔ ${fa((appState.sites || []).length)} لینک و کانال‌ها حفظ می‌شوند؛ فقط کش صفحات، رویدادها و اسکرین‌شات‌ها پاک و پایش پلکانی از نو شروع می‌شود</small></div>
      <label class="u-s57">
        <input type="checkbox" id="gs-clean-cookies">
        <span>حذف کوکی‌ها و نشست‌های کلودفلر همزمان (اختیاری — پیش‌فرض حفظ می‌شود)</span>
      </label>
      <div>
        <button class="btn sm" type="button" data-click="runCleanupCache">🧹 پاکسازی کش و تاریخچه</button>
      </div>
    </div>
    <div class="setting-row stack">
      <div class="setting-info"><b>☢️ صفر کردن کامل پنل (Factory Reset)</b><small>حذف تمام سایت‌ها، تاریخچه، اسکرین‌شات‌ها و کوکی‌ها + قطع ارسال به کانال (مدیران، کلید مینی‌اپ و فایل کانفیگ حفظ می‌شوند)</small></div>
      <div>
        <button class="btn sm danger" type="button" data-click="runFactoryReset">☢️ صفر کردن کامل پنل</button>
      </div>
    </div>`;
  openModal("modal-settings");
  loadAiConfigSection();
}

async function loadAiConfigSection() {
  const box = document.getElementById("gs-ai-section");
  if (!box) return;
  try {
    const res = await api("/api/app/ai/config");
    renderAiConfigSection(res.ai || {});
  } catch (e) {
    box.innerHTML = `<div class="setting-info"><b>🤖 هوش مصنوعی (Gemini / AI Studio)</b><small>خطا در بارگذاری: ${escHtml(e.message)}</small></div>`;
  }
}

function renderAiConfigSection(ai) {
  const box = document.getElementById("gs-ai-section");
  if (!box) return;
  if (ai.allow_ai === false) {
    box.innerHTML = `<div class="setting-info">
      <b>🤖 هوش مصنوعی (Gemini / AI Studio)</b>
      <small>⛔ دسترسی به قابلیت هوش مصنوعی توسط مدیر سیستم برای حساب شما غیرفعال شده است.</small>
    </div>`;
    return;
  }
  const presets = Array.isArray(ai.model_presets) && ai.model_presets.length
    ? ai.model_presets
    : ["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"];
  const curModel = String(ai.model || "gemini-2.5-flash");
  const isCustomModel = !presets.includes(curModel);
  const statusBadge = ai.has_api_key
    ? `<span class="badge ok" dir="ltr">متصل: ${escHtml(ai.api_key_masked || "****")}</span>`
    : `<span class="badge neutral">تنظیم نشده</span>`;
  box.innerHTML = `
    <div class="u-s58">
      <b>🤖 هوش مصنوعی (Gemini / AI Studio)</b>
      ${statusBadge}
    </div>
    <small class="u-s44">کلید API شخصی شما با رمزنگاری احرازشده ذخیره می‌شود و هرگز در پاسخ‌ها یا لاگ‌ها نمایش داده نمی‌شود.</small>
    <div class="row-inline">
      <input class="input u-s5" id="ai-key-input" type="password" dir="ltr" autocomplete="off" spellcheck="false" placeholder="${ai.has_api_key ? "کلید جدید برای جایگزینی (خالی = حفظ کلید فعلی)" : "کلید Gemini API (AIza...)"}">
      ${ai.has_api_key ? `<button class="btn sm danger" type="button" data-ai-action="clear_key">🗑 حذف کلید</button>` : ""}
    </div>
    <div class="u-s59">
      <label class="u-s60">
        <span>مدل Gemini</span>
        <select class="input" id="ai-model-select" dir="ltr">
          ${presets.map(m => `<option value="${escHtml(m)}" ${!isCustomModel && curModel === m ? "selected" : ""}>${escHtml(m)}</option>`).join("")}
          <option value="__custom__" ${isCustomModel ? "selected" : ""}>مدل دلخواه (ورود دستی)…</option>
        </select>
      </label>
      <button class="btn sm" type="button" data-ai-action="models" id="ai-models-btn">🔄 دریافت لیست مدل‌های قابل دسترس</button>
    </div>
    <input class="input" id="ai-model-custom" dir="ltr" autocapitalize="off" spellcheck="false" value="${isCustomModel ? escHtml(curModel) : ""}" placeholder="نام مدل دلخواه (مثلاً gemini-2.5-flash)" ${isCustomModel ? "" : "hidden"}>
    <div class="u-s61">
      <label class="u-s62">
        <span>زبان خروجی</span>
        <select class="input" id="ai-lang-select">
          <option value="fa" ${ai.language === "fa" ? "selected" : ""}>فارسی</option>
          <option value="en" ${ai.language === "en" ? "selected" : ""}>انگلیسی</option>
          <option value="de" ${ai.language === "de" ? "selected" : ""}>آلمانی</option>
          <option value="auto" ${ai.language === "auto" ? "selected" : ""}>خودکار</option>
        </select>
      </label>
      <label class="u-s62">
        <span>سبک خلاصه‌سازی</span>
        <select class="input" id="ai-style-select">
          <option value="structured" ${ai.style === "structured" ? "selected" : ""}>ساختاریافته</option>
          <option value="concise" ${ai.style === "concise" ? "selected" : ""}>خلاصه و فشرده</option>
          <option value="executive" ${ai.style === "executive" ? "selected" : ""}>گزارش مدیریتی</option>
        </select>
      </label>
    </div>
    <label class="u-s62">
      <span>پرامپت سفارشی (اختیاری — حداکثر ۱۵۰۰ کاراکتر)</span>
      <textarea class="input" id="ai-prompt-input" rows="2" maxlength="1500" placeholder="مثلاً: تاریخ‌ها و لینک‌های ثبت‌نام را در بالای گزارش بیاور…">${escHtml(ai.custom_prompt || "")}</textarea>
    </label>
    <label class="u-s63">
      <input type="checkbox" id="ai-auto-curate" ${ai.auto_curate_enabled ? "checked" : ""}>
      <span>انتشار خودکار هوشمند در کانال/گروه (مرتب‌سازی خودکار تغییرات با Gemini)</span>
    </label>
    <div class="u-s56">
      <button class="btn sm primary" type="button" data-ai-action="save">💾 ذخیره تنظیمات AI</button>
      <button class="btn sm" type="button" data-ai-action="test">🧪 تست اتصال API</button>
    </div>
    <div class="u-s48" id="ai-test-status" aria-live="polite"></div>`;
}

function populateAiModelSelect(models, currentModel) {
  const sel = document.getElementById("ai-model-select");
  const customInp = document.getElementById("ai-model-custom");
  if (!sel || !Array.isArray(models) || !models.length) return;
  const cur = String(currentModel || "").trim();
  const ids = models.map(m => String((m && m.id) || "").trim()).filter(Boolean);
  const hasCur = Boolean(cur && ids.includes(cur));
  const opts = models.map(m => {
    const id = String((m && m.id) || "").trim();
    if (!id) return "";
    const dn = String((m && m.display_name) || "").trim();
    const label = (dn && dn.toLowerCase() !== id.toLowerCase()) ? `${dn} (${id})` : id;
    return `<option value="${escHtml(id)}" ${hasCur && cur === id ? "selected" : ""}>${escHtml(label)}</option>`;
  }).filter(Boolean);
  if (cur && !hasCur) {
    opts.push(`<option value="${escHtml(cur)}" selected>${escHtml(cur)} (فعلی)</option>`);
  }
  opts.push(`<option value="__custom__">مدل دلخواه (ورود دستی)…</option>`);
  sel.innerHTML = opts.join("");
  if (customInp) customInp.hidden = sel.value !== "__custom__";
}

document.getElementById("global-settings-body").addEventListener("change", ev => {
  if (ev.target && ev.target.id === "ai-model-select") {
    const customInp = document.getElementById("ai-model-custom");
    if (customInp) customInp.hidden = ev.target.value !== "__custom__";
  }
});

document.getElementById("global-settings-body").addEventListener("click", async ev => {
  const btn = ev.target && ev.target.closest ? ev.target.closest("button[data-ai-action]") : null;
  if (!btn || btn.disabled) return;
  const action = btn.getAttribute("data-ai-action");
  const modelSel = document.getElementById("ai-model-select");
  const modelCust = document.getElementById("ai-model-custom");
  const resolvedModel = (modelSel && modelSel.value === "__custom__")
    ? ((modelCust && modelCust.value.trim()) || "")
    : ((modelSel && modelSel.value) || "gemini-2.5-flash");
  if (action === "clear_key") {
    const ok = await askConfirm("کلید Gemini API ذخیره‌شده از حساب شما حذف شود؟");
    if (!ok) return;
  }
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "⏳…";
  haptic("light");
  try {
    if (action === "clear_key") {
      const res = await api("/api/app/ai/config", {method: "POST", body: JSON.stringify({clear_api_key: true})});
      haptic("success");
      toast("🗑 کلید Gemini API حذف شد");
      renderAiConfigSection(res.ai || {});
      await loadState(true);
    } else if (action === "save") {
      const keyInp = document.getElementById("ai-key-input");
      const langSel = document.getElementById("ai-lang-select");
      const styleSel = document.getElementById("ai-style-select");
      const promptInp = document.getElementById("ai-prompt-input");
      const autoChk = document.getElementById("ai-auto-curate");
      const payload = {
        model: resolvedModel,
        language: langSel ? langSel.value : "fa",
        style: styleSel ? styleSel.value : "structured",
        custom_prompt: promptInp ? promptInp.value : "",
        auto_curate_enabled: Boolean(autoChk && autoChk.checked),
      };
      const newKey = keyInp ? keyInp.value.trim() : "";
      if (newKey) payload.api_key = newKey;
      const res = await api("/api/app/ai/config", {method: "POST", body: JSON.stringify(payload)});
      haptic("success");
      toast("✅ تنظیمات هوش مصنوعی ذخیره شد");
      renderAiConfigSection(res.ai || {});
      await loadState(true);
    } else if (action === "models") {
      const keyInp = document.getElementById("ai-key-input");
      const stEl = document.getElementById("ai-test-status");
      if (stEl) stEl.textContent = "⏳ در حال دریافت لیست مدل‌های قابل دسترس از Gemini API…";
      const payload = {};
      const typedKey = keyInp ? keyInp.value.trim() : "";
      if (typedKey) payload.api_key = typedKey;
      const res = await api("/api/app/ai/models", {method: "POST", body: JSON.stringify(payload)});
      const list = Array.isArray(res.models) ? res.models : [];
      populateAiModelSelect(list, resolvedModel || res.current_model || "");
      haptic("success");
      const msg = `✅ ${fa(list.length)} مدل قابل دسترس برای این کلید دریافت شد. مدل مورد نظر را انتخاب و ذخیره کنید.`;
      toast(msg);
      if (stEl) stEl.textContent = msg;
    } else if (action === "test") {
      const keyInp = document.getElementById("ai-key-input");
      const stEl = document.getElementById("ai-test-status");
      if (stEl) stEl.textContent = "⏳ در حال تست ارتباط با Gemini API…";
      const payload = {model: resolvedModel};
      const typedKey = keyInp ? keyInp.value.trim() : "";
      if (typedKey) payload.api_key = typedKey;
      const res = await api("/api/app/ai/test", {method: "POST", body: JSON.stringify(payload)});
      haptic("success");
      toast(res.message || "✅ اتصال برقرار است");
      if (stEl) stEl.textContent = res.message || "✅ اتصال برقرار است";
    }
  } catch (e) {
    haptic("error");
    const avail = e && e.payload && Array.isArray(e.payload.available_models) ? e.payload.available_models : [];
    if (action === "test" && avail.length) {
      populateAiModelSelect(avail, resolvedModel);
    }
    toast("❌ " + e.message);
    const stEl = document.getElementById("ai-test-status");
    if ((action === "test" || action === "models") && stEl) stEl.textContent = "❌ " + e.message;
  } finally {
    if (btn.isConnected) { btn.disabled = false; btn.textContent = orig; }
  }
});

async function runCleanupCache(btn) {
  const siteCount = (appState && appState.sites) ? appState.sites.length : 0;
  const clearCookies = Boolean(document.getElementById("gs-clean-cookies") && document.getElementById("gs-clean-cookies").checked);
  const cookieMsg = clearCookies ? "کوکی‌ها و نشست‌ها نیز حذف می‌شوند." : "کوکی‌ها و نشست‌ها حفظ می‌شوند.";
  const ok = await askConfirm(
    `کش صفحات، تاریخچهٔ رویدادها و اسکرین‌شات‌های هر ${fa(siteCount)} سایت پاک شوند؟ لینک‌ها و کانال‌ها حفظ می‌شوند. ${cookieMsg}`
  );
  if (!ok) return;
  haptic("medium");
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "⏳ در حال پاکسازی…";
  try {
    const res = await api("/api/app/cleanup-cache", {method: "POST", body: JSON.stringify({clear_cookies: clearCookies})});
    haptic("success");
    toast(`✅ کش ${fa(res.watches_kept)} سایت پاک شد (${fa(res.pages)} صفحه · ${fa(res.events)} رویداد)`);
    await loadState(true);
    openSettingsModal();
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

async function runFactoryReset(btn) {
  const siteCount = (appState && appState.sites) ? appState.sites.length : 0;
  const step1 = await askConfirm(
    `مرحلهٔ ۱ از ۲: همهٔ ${fa(siteCount)} سایت، تاریخچه، اسکرین‌شات‌ها و کوکی‌ها حذف و ارسال به کانال قطع شود؟ (مدیران و کلید مینی‌اپ حفظ می‌شوند)`
  );
  if (!step1) return;
  const step2 = await askConfirm(
    `تایید نهایی (مرحلهٔ ۲ از ۲): آیا از صفر کردن کامل پنل و حذف ${fa(siteCount)} سایت مطمئن هستید؟ این کار قابل بازگشت نیست.`
  );
  if (!step2) return;
  haptic("heavy");
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "⏳ در حال صفر کردن…";
  try {
    const res = await api("/api/app/factory-reset", {method: "POST", body: JSON.stringify({confirm: true, disconnect_channels: true})});
    haptic("success");
    toast(`✅ پنل صفر شد (${fa(res.watches)} سایت و ${fa(res.pages)} صفحه حذف شد)`);
    closeModals();
    await loadState(true);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

async function exportWatchesJson(btn) {
  haptic("light");
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "⏳ آماده‌سازی…";
  try {
    const res = await api("/api/app/export?redact=1");
    await deliverMiniAppFile({
      downloadUrl: res.download_url || "",
      filename: res.filename || "watches-backup.json",
      content: JSON.stringify(res.bundle, null, 2),
      mimeType: "application/json;charset=utf-8",
      sendToChat: () => api("/api/app/export", {method: "POST", body: JSON.stringify({send_to_chat: true})}),
      browserToast: `📤 پشتیبان ${fa(res.count)} سایت دانلود شد`,
    });
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

async function importWatchesFile(input) {
  const file = input.files && input.files[0];
  input.value = "";
  if (!file) return;
  haptic("medium");
  try {
    const raw = await file.text();
    const res = await api("/api/app/import", {method: "POST", body: JSON.stringify({raw})});
    haptic("success");
    toast(`✅ ${fa(res.added)} سایت اضافه شد · ${fa(res.duplicates)} تکراری · ${fa(res.invalid)} ردشده`);
    await loadState(true);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  }
}

function onFallbackModeChange(val) {
  if (val === "custom") {
    document.getElementById("gs-fp-custom-row").hidden = false;
    document.getElementById("gs-fp-url").focus();
  } else {
    saveGlobalSetting("fallback_proxy", val);
  }
}

async function saveGlobalSetting(k, v) {
  haptic("light");
  try {
    await api("/api/app/settings", {method: "POST", body: JSON.stringify({[k]: v})});
    await loadState(true);
    openSettingsModal();
    toast("✅ ذخیره شد");
  } catch (e) {
    toast("❌ " + e.message);
  }
}

function onThemePreferenceChange(val) {
  if (val === "dark" || val === "light") {
    localStorage.setItem("wm_theme_preference", val);
  } else {
    localStorage.removeItem("wm_theme_preference");
  }
  applyTheme();
  haptic("light");
  toast("🎨 تم با موفقیت تغییر کرد");
}

function setHomeView(view) {
  homeView = view;
  const sitesTab = document.getElementById("view-tab-sites");
  const eventsTab = document.getElementById("view-tab-events");
  if (sitesTab) {
    sitesTab.classList.toggle("active", view === "sites");
    sitesTab.setAttribute("aria-selected", view === "sites" ? "true" : "false");
  }
  if (eventsTab) {
    eventsTab.classList.toggle("active", view === "events");
    eventsTab.setAttribute("aria-selected", view === "events" ? "true" : "false");
  }
  renderHome();
  if (view === "events") {
    loadEventsFeed();
  }
}

async function loadEventsFeed(kind) {
  if (kind !== undefined) eventsFeedKind = kind;
  const listEl = document.getElementById("events-feed-list");
  if (!listEl) return;
  ["all", "changes", "errors"].forEach(k => {
    const btn = document.getElementById(`ef-${k}`);
    if (btn) {
      const active = (eventsFeedKind || "all") === k;
      btn.classList.toggle("active-chip", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    }
  });
  listEl.innerHTML = `<div class="empty"><span class="big">⏳</span>در حال بارگذاری رویدادها…</div>`;
  try {
    const res = await api(`/api/app/events?filter=${encodeURIComponent(eventsFeedKind || "all")}&limit=50`);
    eventsFeed = res.events || [];
    renderEventsFeed();
  } catch (e) {
    listEl.innerHTML = `<div class="empty"><span class="big">⚠️</span>خطا در بارگذاری رویدادها: ${escHtml(e.message)}</div>`;
  }
}

const EVENT_KIND_LABELS = {
  change: "تغییر", new_page: "صفحهٔ جدید", removed_page: "صفحهٔ حذف‌شده",
  new_items: "مورد جدید", file: "فایل جدید", error: "خطا",
  recovered: "رفع خطا", info: "اطلاع‌رسانی", baseline: "نسخهٔ مرجع",
};
function renderEventsFeed() {
  const listEl = document.getElementById("events-feed-list");
  if (!listEl) return;
  if (!eventsFeed || !eventsFeed.length) {
    listEl.innerHTML = `<div class="empty"><span class="big">📭</span>رویدادی یافت نشد.</div>`;
    return;
  }
  listEl.innerHTML = eventsFeed.map(ev => {
    const kind = ev.kind || "";
    const isErr = kind.includes("error") || kind.includes("fail");
    const isChange = kind.includes("change") || kind.includes("new_") || kind === "file" || kind === "removed_page";
    const badgeClass = isErr ? "danger" : (isChange ? "warn" : "neutral");
    const kindLabel = EVENT_KIND_LABELS[kind] || kind || "رویداد";
    const siteKey = ev.site_key;
    const siteLabel = ev.site_label || "سامانه";
    const hasSite = siteKey !== null && siteKey !== undefined;
    return `
      <article class="panel-box u-s64">
        <div class="u-s65">
          <div class="u-s66">
            <span class="badge ${badgeClass}">${escHtml(kindLabel)}</span>
            ${hasSite
              ? `<button type="button" class="btn sm u-s67" data-click="openSite" data-arg="${escAttr(siteKey)}">${escHtml(siteLabel)}</button>`
              : `<b class="u-s55">${escHtml(siteLabel)}</b>`}
          </div>
          <span class="u-s68">${escHtml(ev.created_human || "")}</span>
        </div>
        <div class="u-s69">${escHtml(ev.summary || "")}</div>
        ${ev.url ? `<div class="u-s70"><a href="${safeHref(ev.url)}" target="_blank" rel="noopener">${escHtml(ev.url)}</a></div>` : ""}
        ${ev.has_report ? `<div class="u-s71"><button type="button" class="btn sm" data-click="downloadEventReport" data-arg="${escAttr(ev.id)}">📄 گزارش HTML</button><button type="button" class="btn sm" data-ai-event="${ev.id}">✨ تحلیل AI</button></div>` : `<div class="u-s25"><button type="button" class="btn sm" data-ai-event="${ev.id}">✨ تحلیل AI</button></div>`}
      </article>`;
  }).join("");
}

function toggleBulkMode() {
  bulkMode = !bulkMode;
  if (!bulkMode) selectedSiteKeys.clear();
  const btn = document.getElementById("btn-bulk-mode");
  if (btn) btn.classList.toggle("active", bulkMode);
  renderHome();
}

function toggleSiteSelect(key, ev) {
  if (ev) ev.stopPropagation();
  key = parseInt(key, 10);
  if (selectedSiteKeys.has(key)) selectedSiteKeys.delete(key);
  else selectedSiteKeys.add(key);
  updateBulkBar();
  const card = document.querySelector(`.site-card[data-key="${key}"]`);
  if (card) {
    card.classList.toggle("selected", selectedSiteKeys.has(key));
    const chk = card.querySelector(".site-check");
    if (chk) {
      chk.classList.toggle("checked", selectedSiteKeys.has(key));
      chk.setAttribute("aria-checked", selectedSiteKeys.has(key) ? "true" : "false");
      chk.innerHTML = selectedSiteKeys.has(key) ? svgIcon("check", 13) : "";
    }
  }
}

function selectAllSites(select) {
  if (!appState || !appState.sites) return;
  if (select) {
    appState.sites.forEach(s => selectedSiteKeys.add(s.key));
  } else {
    selectedSiteKeys.clear();
  }
  renderHome();
}

function updateBulkBar() {
  const bar = document.getElementById("bulk-bar");
  const countSpan = document.getElementById("bulk-count");
  if (countSpan) countSpan.textContent = `${fa(selectedSiteKeys.size)} سایت انتخاب شد`;
  if (bar) bar.hidden = (!bulkMode || selectedSiteKeys.size === 0);
}

async function runBulkAction(action) {
  if (!selectedSiteKeys.size) {
    toast("ابتدا حداقل یک سایت را انتخاب کنید");
    return;
  }
  const keys = Array.from(selectedSiteKeys);
  const labels = {
    check: "بررسی فوری",
    pause: "توقف پایش",
    resume: "ادامهٔ پایش",
    silent_on: "بی‌صدا کردن",
    silent_off: "باصدا کردن",
    delete: "حذف کامل"
  };
  const label = labels[action] || action;
  if (action === "delete" && !(await askConfirm(`آیا از حذف ${fa(keys.length)} سایت انتخاب‌شده مطمئن هستید؟`))) {
    return;
  }
  haptic("medium");
  try {
    const res = await api("/api/app/bulk", {
      method: "POST",
      body: JSON.stringify({keys, action})
    });
    haptic("success");
    toast(`✅ عملیات «${label}» برای ${fa(res.affected)} سایت انجام شد`);
    selectedSiteKeys.clear();
    await loadState(true);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  }
}

function renderAddProfiles() {
  const box = document.getElementById("add-profiles-box");
  if (!box) return;
  const profiles = (appState && appState.profiles && appState.profiles.length) ? appState.profiles : (allProfiles || FALLBACK_PROFILES);
  box.innerHTML = `
    <div>
      <div class="u-s72">
        <label class="lbl u-s14">🎯 الگوهای آماده (پرسونای کاربری)</label>
        ${activeProfileId ? `<button type="button" class="btn sm" data-click="selectAddProfile" data-arg="">پاک کردن انتخاب</button>` : ""}
      </div>
      <div class="profile-grid">
        ${profiles.map(p => `
          <button type="button" class="profile-btn ${activeProfileId === p.id ? "active" : ""}" data-click="selectAddProfile" data-arg="${escAttr(p.id)}">
            <b>${PROFILE_EMOJIS[p.icon] || "🎯"} ${escHtml(p.label)}</b>
            <small>${escHtml(p.desc)}</small>
          </button>`).join("")}
      </div>
    </div>`;
}

function selectAddProfile(id) {
  haptic("light");
  if (!id || activeProfileId === id) {
    activeProfileId = null;
    renderAddProfiles();
    return;
  }
  activeProfileId = id;
  renderAddProfiles();
  const profiles = (appState && appState.profiles) || (allProfiles || FALLBACK_PROFILES);
  const p = profiles.find(x => x.id === id);
  if (!p) return;
  const d = p.defaults || {};
  const nextType = p.type_hint || d.type;
  if (nextType) document.getElementById("add-type").value = nextType;
  if (d.interval_seconds) document.getElementById("add-interval").value = String(d.interval_seconds);
  if (d.keywords && !document.getElementById("add-keywords").value.trim()) {
    document.getElementById("add-keywords").value = d.keywords.join(", ");
  }
  const crawlBtn = document.getElementById("add-crawl");
  if (crawlBtn) {
    const crawlOn = Boolean(d.crawl_enabled);
    crawlBtn.classList.toggle("on", crawlOn);
    crawlBtn.setAttribute("aria-checked", crawlOn ? "true" : "false");
  }
}

async function saveSiteName(btn) {
  if (!currentSiteData) return;
  const name = (document.getElementById("edit-name").value || "").trim();
  haptic("light");
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "⏳…"; }
  try {
    await api(`/api/app/site/${currentSiteData.site.key}/update`, {
      method: "POST",
      body: JSON.stringify({name})
    });
    haptic("success");
    toast("✅ نام نمایشی ذخیره شد");
    await loadState(true);
    await openSite(currentSiteData.site.key, true);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

async function saveSiteUrl(btn) {
  if (!currentSiteData) return;
  const url = (document.getElementById("edit-url").value || "").trim();
  if (!url) { toast("آدرس سایت نمی‌تواند خالی باشد"); return; }
  haptic("light");
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "⏳…"; }
  try {
    await api(`/api/app/site/${currentSiteData.site.key}/update`, {
      method: "POST",
      body: JSON.stringify({url})
    });
    haptic("success");
    toast("✅ آدرس سایت به‌روزرسانی شد");
    await loadState(true);
    await openSite(currentSiteData.site.key, true);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

async function applySelectedPreset() {
  if (!currentSiteData) return;
  const sel = document.getElementById("set-profile-preset");
  const pid = sel ? sel.value : "";
  if (!pid) { toast("لطفاً یک الگو انتخاب کنید"); return; }
  const profiles = (appState && appState.profiles) || (allProfiles || FALLBACK_PROFILES);
  const p = profiles.find(x => x.id === pid);
  if (!p || !p.defaults) return;
  const d = p.defaults;
  const patch = {};
  if (d.interval_seconds) patch.interval_seconds = d.interval_seconds;
  if (d.type) patch.type = d.type;
  if (d.engine) patch.engine = d.engine;
  if (d.selector !== undefined) patch.selector = d.selector;
  if (d.exclude_selectors) patch.exclude_selectors = d.exclude_selectors;
  if (d.ignore_patterns) patch.ignore_patterns = d.ignore_patterns;
  if (d.alarm !== undefined) patch.alarm = d.alarm;
  if (d.only_keywords !== undefined) patch.only_keywords = d.only_keywords;
  if (d.keywords && d.keywords.length) {
    const existing = currentSiteData.site.keywords || [];
    const merged = Array.from(new Set([...existing, ...d.keywords]));
    patch.keywords = merged;
  }
  haptic("medium");
  try {
    await api(`/api/app/site/${currentSiteData.site.key}/update`, {
      method: "POST",
      body: JSON.stringify(patch)
    });
    haptic("success");
    toast(`✅ الگوی «${p.label}» با موفقیت اعمال شد`);
    await loadState(true);
    await openSite(currentSiteData.site.key, true);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  }
}

async function cloneCurrentSite(key) {
  key = (key !== undefined) ? key : (currentSiteData && currentSiteData.site.key);
  if (key === undefined || key === null) return;
  haptic("medium");
  try {
    const res = await api(`/api/app/site/${key}/clone`, {method: "POST"});
    haptic("success");
    const clonedName = res.name || (currentSiteData && currentSiteData.site && currentSiteData.site.label) || "";
    toast(clonedName ? `📋 سایت کپی شد: ${clonedName}` : "📋 سایت کپی شد");
    await loadState(true);
    openSite(res.key);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  }
}

async function sendFullDbBackup(btn) {
  haptic("medium");
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "⏳ در حال ارسال به تلگرام…"; }
  try {
    await api("/api/app/backup-db", {method: "POST"});
    haptic("success");
    toast("🗄 بکاپ کامل دیتابیس (ZIP) به چت تلگرام شما ارسال شد");
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

let addSitePending = false;
async function submitAddSite() {
  if (addSitePending) return;
  const url = document.getElementById("add-url").value.trim();
  if (!url) { toast("آدرس سایت را وارد کنید"); document.getElementById("add-url").focus(); return; }
  addSitePending = true;
  const submitBtn = document.getElementById("btn-submit-add");
  const origSubmit = submitBtn ? submitBtn.textContent : "";
  if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = "⏳ در حال ذخیره…"; }
  haptic("medium");
  const payload = {
    url,
    name: document.getElementById("add-name").value.trim(),
    type: document.getElementById("add-type").value,
    interval_seconds: parseInt(document.getElementById("add-interval").value, 10),
    keywords: document.getElementById("add-keywords").value,
    crawl_enabled: document.getElementById("add-crawl").classList.contains("on"),
    only_keywords: Boolean(document.getElementById("add-onlykw") && document.getElementById("add-onlykw").classList.contains("on")),
    alarm: Boolean(document.getElementById("add-alarm") && document.getElementById("add-alarm").classList.contains("on")),
    silent: Boolean(document.getElementById("add-silent") && document.getElementById("add-silent").classList.contains("on")),
    ai_auto_curate: (document.getElementById("add-ai-curate") ? document.getElementById("add-ai-curate").value : "inherit"),
    target_chat_id: (document.getElementById("add-target-chat") ? document.getElementById("add-target-chat").value : ""),
  };
  if (activeProfileId) payload.profile = activeProfileId;
  if (wizardData && wizardData.choices[wizardChoiceIndex]) {
    const ch = wizardData.choices[wizardChoiceIndex];
    payload.type = ch.type;
    if (ch.type === "feed" || ch.type === "json") payload.url = ch.url || url;
    if (ch.type === "json") {
      payload.link = ch.page || wizardData.url;
      payload.alarm = true;
      if (wizardCity && ch.filter_field) payload.json_filter = {[ch.filter_field]: wizardCity};
    } else if (ch.type === "items") {
      payload.item_selector = ch.selector;
      if (ch.link_selector) payload.item_link_selector = ch.link_selector;
      if (ch.exclude && ch.exclude.length) payload.exclude_selectors = ch.exclude;
    } else if (ch.selector) {
      payload.selector = ch.selector;
    }
    if (ch.type === "page" && ch.preview_total > 0 && ch.preview_total < 90) {
      payload.min_content_length = Math.max(1, Math.floor(ch.preview_total / 3));
    }
    if (wizardData.route) payload.route = wizardData.route;
    if (wizardData.engine) payload.preferred_engine = wizardData.engine;
  }
  try {
    const res = await api("/api/app/add", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    resetAddWizard();
    closeModals();
    toast("✅ سایت اضافه شد و پایش آغاز شد");
    await loadState(true);
    openSite(res.key);
  } catch (e) {
    toast("❌ " + e.message);
  } finally {
    addSitePending = false;
    if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = origSubmit || "✅ ذخیره و شروع پایش"; }
  }
}

let activeChallengeToken = null;
let challengeRemaining = 0;
let challengeCountdownTimer = null;
let challengeFrameTimer = null;
let challengeFrameInFlight = false;
function stopChallengeTimers() {
  if (challengeCountdownTimer) { clearInterval(challengeCountdownTimer); challengeCountdownTimer = null; }
  if (challengeFrameTimer) { clearTimeout(challengeFrameTimer); challengeFrameTimer = null; }
  activeChallengeToken = null;
}
function _scheduleNextChallengeFrame(token) {
  if (challengeFrameTimer) { clearTimeout(challengeFrameTimer); challengeFrameTimer = null; }
  if (!activeChallengeToken || activeChallengeToken !== token) return;
  challengeFrameTimer = setTimeout(async () => {
    challengeFrameTimer = null;
    if (!activeChallengeToken || activeChallengeToken !== token) return;
    if (!document.hidden) await refreshChallengeFrame(true);
    _scheduleNextChallengeFrame(token);
  }, 3000);
}
function _renderChallengeTimer() {
  const el = document.getElementById("ch-timer");
  if (!el) return;
  const s = Math.max(0, Math.floor(challengeRemaining));
  const m = Math.floor(s / 60);
  const rem = s % 60;
  const remStr = String(rem).padStart(2, "0").replace(/\d/g, d => "۰۱۲۳۴۵۶۷۸۹"[d]);
  el.textContent = `${fa(m)}:${remStr}`;
}
async function openChallengeModal(token, label) {
  stopChallengeTimers();
  activeChallengeToken = token;
  challengeForceDone = false;
  if (!label) {
    const found = (appState && appState.challenges || []).find(c => c.token === token);
    label = (found && found.watch_label) || (currentSiteData && currentSiteData.site && currentSiteData.site.label) || "";
  }
  document.getElementById("ch-title").textContent = label ? `🛡 حل کپچا — «${label}»` : "🛡 حل زندهٔ کپچا";
  document.getElementById("ch-coords").textContent = "1280×900";
  openModal("modal-challenge");
  await refreshChallengeFrame();
  if (activeChallengeToken !== token) return;
  challengeCountdownTimer = setInterval(() => {
    if (!activeChallengeToken || activeChallengeToken !== token) { stopChallengeTimers(); return; }
    if (challengeRemaining > 0) {
      challengeRemaining -= 1;
      _renderChallengeTimer();
    } else {
      stopChallengeTimers();
      toast("⌛ زمان چالش به پایان رسید");
    }
  }, 1000);
  _scheduleNextChallengeFrame(token);
}

async function refreshChallengeFrame(silent = false) {
  const token = activeChallengeToken;
  if (!token || challengeFrameInFlight) return;
  challengeFrameInFlight = true;
  try {
    const res = await api(`/api/app/challenge/${token}/frame`);
    if (activeChallengeToken !== token) return;
    document.getElementById("ch-img").src = res.image_data_url;
    challengeRemaining = Math.max(0, Number(res.remaining || 0));
    _renderChallengeTimer();
  } catch (e) {
    if (e.status === 404 || e.status === 410) stopChallengeTimers();
    if (!silent) toast("❌ " + e.message);
  } finally {
    challengeFrameInFlight = false;
  }
}

function onChallengeImageMove(ev) {
  const img = document.getElementById("ch-img");
  const rect = img.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  const x = Math.round((ev.clientX - rect.left) * ((img.naturalWidth || 1280) / rect.width));
  const y = Math.round((ev.clientY - rect.top) * ((img.naturalHeight || 900) / rect.height));
  const badge = document.getElementById("ch-coords");
  if (badge) badge.textContent = `${x}, ${y}`;
}

async function onChallengeImageClick(ev) {
  if (!activeChallengeToken) return;
  const img = document.getElementById("ch-img");
  const rect = img.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  const relX = ev.clientX - rect.left;
  const relY = ev.clientY - rect.top;
  const ripple = document.getElementById("ch-ripple");
  if (ripple) {
    ripple.style.left = relX + "px";
    ripple.style.top = relY + "px";
    ripple.style.display = "block";
    clearTimeout(window._rippleTimer);
    window._rippleTimer = setTimeout(() => { ripple.style.display = "none"; }, 900);
  }
  const x = Math.round(relX * ((img.naturalWidth || 1280) / rect.width));
  const y = Math.round(relY * ((img.naturalHeight || 900) / rect.height));
  const badge = document.getElementById("ch-coords");
  if (badge) badge.textContent = `${x}, ${y}`;
  haptic("light");
  toast(`🖱 کلیک در (${x}, ${y}) ارسال شد…`);
  try {
    await api(`/api/app/challenge/${activeChallengeToken}/action`, {method: "POST", body: JSON.stringify({action: "click", x, y})});
    setTimeout(() => refreshChallengeFrame(), 1800);
  } catch (e) {
    toast("❌ " + e.message);
  }
}

async function sendChallengeText() {
  if (!activeChallengeToken) return;
  const input = document.getElementById("ch-text");
  const text = (input.value || "").trim();
  if (!text) return;
  try {
    await api(`/api/app/challenge/${activeChallengeToken}/action`, {method: "POST", body: JSON.stringify({action: "type", text})});
    input.value = "";
    toast("⌨️ متن ارسال شد");
    setTimeout(() => refreshChallengeFrame(), 1200);
  } catch (e) {
    toast("❌ " + e.message);
  }
}

async function sendChallengeKey(key) {
  if (!activeChallengeToken) return;
  try {
    await api(`/api/app/challenge/${activeChallengeToken}/action`, {method: "POST", body: JSON.stringify({action: "key", key})});
    setTimeout(() => refreshChallengeFrame(), 1200);
  } catch (e) {
    toast("❌ " + e.message);
  }
}

async function clickTurnstileCenter() {
  if (!activeChallengeToken) return;
  haptic("medium");
  toast("🎯 کلیک روی چک‌باکس کپچا ارسال شد…");
  try {
    await api(`/api/app/challenge/${activeChallengeToken}/action`, {method: "POST", body: JSON.stringify({action: "turnstile"})});
    setTimeout(() => refreshChallengeFrame(), 2000);
  } catch (e) {
    toast("❌ " + e.message);
  }
}

async function finishChallenge(mode) {
  if (!activeChallengeToken) return;
  haptic("success");
  try {
    await api(`/api/app/challenge/${activeChallengeToken}/action`, {
      method: "POST",
      body: JSON.stringify({action: mode, force: mode === "done" && challengeForceDone}),
    });
    activeChallengeToken = null;
    challengeForceDone = false;
    closeModals();
    toast(mode === "done" ? "✅ چالش ثبت شد و کوکی ذخیره گردید" : "❌ چالش لغو شد");
    await loadState(true);
  } catch (e) {
    if (mode === "done" && e.payload && e.payload.still_blocked) {
      challengeForceDone = true;
      await refreshChallengeFrame();
    }
    toast("❌ " + e.message);
  }
}

// ================================================================= MULTI-TENANT ACCOUNT, CHANNELS & SUPERADMIN
function planLabel(plan) {
  if (plan === "superadmin") return "سوپرادمین 👑";
  if (plan === "pro") return "حرفه‌ای ⭐";
  return "رایگان";
}
function statusLabelFa(st) {
  if (st === "active") return "فعال";
  if (st === "pending") return "در انتظار تایید";
  if (st === "suspended") return "مسدود";
  return st || "نامشخص";
}
async function copyTextSafe(text) {
  const val = String(text || "");
  if (!val) return;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(val);
      haptic("success");
      toast("📋 کپی شد: " + val);
      return;
    }
  } catch (_) {}
  try {
    const ta = document.createElement("textarea");
    ta.value = val;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
    haptic("success");
    toast("📋 کپی شد: " + val);
  } catch (_) {
    toast("کد: " + val);
  }
}

function buildTargetChannelOptions(currentId) {
  const cur = String(currentId || "");
  const chans = (appState && Array.isArray(appState.channels)) ? appState.channels : [];
  let html = `<option value="" ${!cur ? "selected" : ""}>📢 همهٔ کانال‌های فعال (پیش‌فرض)</option>`;
  let matched = !cur;
  for (const ch of chans) {
    const cid = String(ch.chat_id || "");
    const sel = cid === cur ? "selected" : "";
    if (sel) matched = true;
    const uname = ch.username ? ` (@${ch.username})` : "";
    const statusTag = ch.enabled ? "" : " [متوقف]";
    html += `<option value="${escHtml(cid)}" ${sel}>${escHtml((ch.title || cid) + uname + statusTag)}</option>`;
  }
  if (cur && !matched) {
    html += `<option value="${escHtml(cur)}" selected>${escHtml(cur)} (کانال ثبت‌شده)</option>`;
  }
  return html;
}

function renderAccountQuotaStrip() {
  const el = document.getElementById("account-quota-strip");
  if (!el) return;
  const acc = appState && appState.account;
  if (!acc || acc.user_id === "local") {
    el.hidden = true;
    el.innerHTML = "";
    return;
  }
  const maxW = (!acc.max_watches || acc.max_watches >= 999) ? "∞" : fa(acc.max_watches);
  const effSub = Number(acc.effective_subpage_cap || 0);
  const subTxt = effSub > 0 ? `زیرصفحه: تا ${fa(effSub)}` : "زیرصفحه: نامحدود";
  const brTxt = acc.allow_browser ? "مرورگر فعال" : "حالت سبک";
  el.hidden = false;
  el.innerHTML = `<div class="panel-box u-s73">
    <div class="u-s74">
      <b class="u-s55">👤 پلن ${escHtml(planLabel(acc.plan))}</b>
      <small class="u-s75">سایت: ${fa(acc.watch_count || 0)}/${maxW} · ${escHtml(subTxt)} · ${escHtml(brTxt)}</small>
    </div>
    <div class="u-s2">
      <button class="btn sm" type="button" data-click="openChannelsModal">📢 کانال‌ها (${fa((appState.channels || []).length)})</button>
      ${acc.role === "superadmin" ? `<button class="btn sm primary" type="button" data-click="openAdminModal">👑 مدیریت</button>` : ""}
    </div>
  </div>`;
}

function renderAccountGate(status, acc) {
  const el = document.getElementById("view-account-gate");
  if (!el) return;
  if (status === "suspended") {
    el.innerHTML = `<div class="panel-box u-s76">
      <div class="u-s77">⛔</div>
      <h2 class="u-s78">دسترسی حساب شما مسدود شده است</h2>
      <p class="u-s79">حساب کاربری شما توسط مدیر پلتفرم غیرفعال شده است. برای پیگیری با مدیر سامانه تماس بگیرید.</p>
    </div>`;
    return;
  }
  el.innerHTML = `<div class="panel-box u-s80">
    <div class="u-s81">
      <div class="u-s82">⏳</div>
      <h2 class="u-s83">حساب شما در انتظار تایید است</h2>
      <p class="u-s79">درخواست عضویت شما ثبت شده و پس از تایید مدیر پلتفرم فعال می‌شود.</p>
    </div>
    <div class="setting-row stack u-s84">
      <div class="setting-info">
        <b><label for="gate-invite-code">🎟 کد دعوت دارید؟</label></b>
        <small>اگر کد دعوت دریافت کرده‌اید همینجا وارد کنید تا حسابتان بلافاصله فعال شود</small>
      </div>
      <div class="row-inline">
        <input class="input u-s5" id="gate-invite-code" dir="ltr" autocapitalize="characters" spellcheck="false" placeholder="مثلاً: WM-AB12CD34">
        <button class="btn primary" type="button" id="btn-redeem-invite" data-click="submitRedeemInvite">✅ فعال‌سازی</button>
      </div>
    </div>
    <div class="u-s85">
      <button class="btn sm" type="button" data-click="loadState" data-arg="false">🔄 بررسی مجدد وضعیت</button>
    </div>
  </div>`;
}

async function submitRedeemInvite(btn) {
  const inp = document.getElementById("gate-invite-code");
  const code = inp ? inp.value.trim() : "";
  if (!code) { toast("لطفاً کد دعوت را وارد کنید"); if (inp) inp.focus(); return; }
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "⏳ بررسی…"; }
  haptic("medium");
  try {
    const res = await api("/api/app/account/redeem-invite", {
      method: "POST",
      body: JSON.stringify({code}),
    });
    haptic("success");
    toast(`✅ حساب شما با پلن ${planLabel(res.account && res.account.plan)} فعال شد!`);
    appSig = "";
    await loadState(false);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

async function openChannelsModal() {
  openModal("modal-channels");
  const body = document.getElementById("channels-modal-body");
  if (!body) return;
  body.innerHTML = `<div class="skeleton u-s86"></div>`;
  try {
    const res = await api("/api/app/channels");
    if (appState) appState.channels = res.channels || [];
    renderChannelsModal(res.channels || []);
  } catch (e) {
    body.innerHTML = `<div class="notice err"><div class="grow"><b>خطا در بارگذاری کانال‌ها</b><small>${escHtml(e.message)}</small></div></div>`;
  }
}

function renderChannelsModal(channels) {
  const body = document.getElementById("channels-modal-body");
  if (!body) return;
  const rows = channels.length ? channels.map(ch => {
    const id = parseInt(ch.id, 10) || 0;
    const uname = ch.username ? ` · @${ch.username}` : "";
    const statusBadge = ch.enabled
      ? `<span class="badge ok">فعال</span>`
      : `<span class="badge paused">متوقف</span>`;
    return `<div class="setting-row stack u-s87">
      <div class="u-s58">
        <div>
          <b>📢 ${escHtml(ch.title || ch.chat_id)}</b>
          <div class="u-s48" dir="ltr">${escHtml(String(ch.chat_id || "") + uname)}</div>
        </div>
        ${statusBadge}
      </div>
      <div class="u-s88">
        <button class="btn sm" type="button" data-ch-action="test" data-ch-id="${id}">🧪 تست ارسال</button>
        <button class="btn sm" type="button" data-ch-action="toggle" data-ch-id="${id}">${ch.enabled ? "⏸ توقف" : "▶️ فعال"}</button>
        <button class="btn sm danger" type="button" data-ch-action="delete" data-ch-id="${id}">🗑 حذف</button>
      </div>
    </div>`;
  }).join("") : `<div class="empty u-s89">هنوز کانالی متصل نکرده‌اید.</div>`;

  body.innerHTML = `
    <div class="setting-row stack u-s90">
      <div class="setting-info">
        <b><label for="ch-add-input">➕ اتصال کانال جدید</label></b>
        <small>ابتدا ربات را با دسترسی ارسال پیام در کانال خود ادمین کنید، سپس آیدی عمومی (<code>@channel</code>) یا شناسه عددی (<code>-100...</code>) را وارد کنید. برای کانال‌های خصوصی می‌توانید یک پیام از کانال را در بخش «📢 کانال‌های من» ربات فوروارد کنید.</small>
      </div>
      <div class="row-inline">
        <input class="input u-s5" id="ch-add-input" dir="ltr" autocapitalize="off" spellcheck="false" placeholder="@mychannel یا -1001234567890">
        <button class="btn primary" type="button" id="btn-ch-add" data-click="submitAddChannel">اتصال</button>
      </div>
    </div>
    <div id="channels-list">${rows}</div>`;
}

async function submitAddChannel(btn) {
  const inp = document.getElementById("ch-add-input");
  const channel = inp ? inp.value.trim() : "";
  if (!channel) { toast("آیدی یا شناسه کانال را وارد کنید"); if (inp) inp.focus(); return; }
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "⏳ بررسی…"; }
  haptic("medium");
  try {
    await api("/api/app/channels", {method: "POST", body: JSON.stringify({chat_id: channel})});
    haptic("success");
    toast("✅ کانال با موفقیت متصل و تایید شد");
    const fresh = await api("/api/app/channels");
    if (appState) appState.channels = fresh.channels || [];
    renderChannelsModal(fresh.channels || []);
    await loadState(true);
    if (currentSiteKey && currentSiteData) renderSiteProfile();
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

document.getElementById("channels-modal-body").addEventListener("click", async ev => {
  const btn = ev.target && ev.target.closest ? ev.target.closest("button[data-ch-action]") : null;
  if (!btn || btn.disabled) return;
  const action = btn.getAttribute("data-ch-action");
  const id = parseInt(btn.getAttribute("data-ch-id") || "0", 10);
  if (!id) return;
  if (action === "delete") {
    const ok = await askConfirm("این کانال از حساب شما حذف شود؟ سایت‌های متصل به این کانال به حالت پیش‌فرض برمی‌گردند.");
    if (!ok) return;
  }
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "⏳…";
  haptic("light");
  try {
    if (action === "test") {
      await api(`/api/app/channels/${id}/test`, {method: "POST"});
      haptic("success");
      toast("✅ پیام تست به کانال ارسال شد");
    } else if (action === "toggle") {
      const r = await api(`/api/app/channels/${id}/toggle`, {method: "POST"});
      haptic("success");
      toast(r.enabled ? "▶️ کانال فعال شد" : "⏸ کانال متوقف شد");
      const fresh = await api("/api/app/channels");
      if (appState) appState.channels = fresh.channels || [];
      renderChannelsModal(fresh.channels || []);
      await loadState(true);
    } else if (action === "delete") {
      await api(`/api/app/channels/${id}/delete`, {method: "POST"});
      haptic("success");
      toast("🗑 کانال حذف شد");
      const fresh = await api("/api/app/channels");
      if (appState) appState.channels = fresh.channels || [];
      renderChannelsModal(fresh.channels || []);
      await loadState(true);
      if (currentSiteKey && currentSiteData) renderSiteProfile();
    }
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    if (btn.isConnected) { btn.disabled = false; btn.textContent = orig; }
  }
});

let lastCreatedInviteCode = "";
async function openAdminModal() {
  openModal("modal-admin");
  const body = document.getElementById("admin-modal-body");
  if (!body) return;
  body.innerHTML = `<div class="skeleton u-s91"></div>`;
  try {
    const res = await api("/api/app/admin/overview");
    renderAdminModal(res);
  } catch (e) {
    body.innerHTML = `<div class="notice err"><div class="grow"><b>خطا در بارگذاری پنل سوپرادمین</b><small>${escHtml(e.message)}</small></div></div>`;
  }
}

function renderAdminModal(data) {
  const body = document.getElementById("admin-modal-body");
  if (!body) return;
  const st = data.stats || {};
  const mode = data.registration_mode || "approval";
  const sysSubCap = Number(data.system_max_subpages_hard_cap ?? 300);
  const myUid = String((appState && appState.account && appState.account.user_id) || "");
  const users = data.users || [];
  const invites = data.invites || [];

  const usersHtml = users.length ? users.map(u => {
    const uid = String(u.user_id || "");
    const isSelf = uid === myUid;
    const badgeCls = u.status === "active" ? "ok" : u.status === "pending" ? "warn" : "error";
    const nameStr = u.name || u.display_name || u.username || uid;
    const unameStr = u.username ? ` (@${u.username})` : "";
    const ov = u.overrides || {};
    const eff = u.effective || {};
    const hasCustom = Object.values(ov).some(v => v !== null && v !== undefined);
    const effMaxW = (!eff.max_watches || eff.max_watches >= 999) ? "∞" : fa(eff.max_watches);
    const effSub = Number(eff.effective_subpage_cap || 0);
    const effSubTxt = effSub > 0 ? fa(effSub) : "نامحدود";
    const quotaFormHtml = (!isSelf && u.role !== "superadmin") ? `
      <details class="admin-quota-details u-s92">
        <summary class="u-s93">⚙️ سهمیهٔ سفارشی ${hasCustom ? '<span class="badge info u-s94">سفارشی</span>' : ""}</summary>
        <div class="admin-quota-form u-s95" data-uid="${escHtml(uid)}">
          <div class="u-s96">
            <label class="u-s62">
              <span>سقف سایت (۰=نامحدود)</span>
              <input class="input" type="number" min="0" max="10000" data-qf="max_watches" value="${ov.max_watches !== null && ov.max_watches !== undefined ? escHtml(ov.max_watches) : ""}" placeholder="پیش‌فرض: ${escHtml(eff.max_watches ?? "")}">
            </label>
            <label class="u-s62">
              <span>حداقل بازه (ثانیه)</span>
              <input class="input" type="number" min="15" max="86400" data-qf="min_interval" value="${ov.min_interval !== null && ov.min_interval !== undefined ? escHtml(ov.min_interval) : ""}" placeholder="پیش‌فرض: ${escHtml(eff.min_interval ?? "")}">
            </label>
            <label class="u-s62">
              <span>سقف زیرصفحه (اختیاری)</span>
              <input class="input" type="number" min="0" max="2000" data-qf="max_subpages" value="${ov.max_subpages !== null && ov.max_subpages !== undefined ? escHtml(ov.max_subpages) : ""}" placeholder="۰ = نامحدود پلنی">
            </label>
          </div>
          <div class="u-s97">
            <label class="u-s98"><input type="checkbox" data-qf="allow_browser" ${eff.allow_browser ? "checked" : ""}> مرورگر Playwright</label>
            <label class="u-s98"><input type="checkbox" data-qf="allow_proxy" ${eff.allow_proxy ? "checked" : ""}> پروکسی اختصاصی</label>
            <label class="u-s98"><input type="checkbox" data-qf="allow_ai" ${eff.allow_ai !== false ? "checked" : ""}> هوش مصنوعی AI</label>
          </div>
          <div class="u-s2">
            <button class="btn sm primary" type="button" data-admin-quota-save="1" data-uid="${escHtml(uid)}">💾 ذخیره سهمیه</button>
            <button class="btn sm" type="button" data-admin-quota-reset="1" data-uid="${escHtml(uid)}">↩️ بازگشت به پیش‌فرض پلن</button>
          </div>
        </div>
      </details>` : "";
    const actionsHtml = isSelf ? `<span class="badge info">شما</span>` : `
      <div class="u-s99">
        ${u.status !== "active" ? `<button class="btn sm primary" type="button" data-admin-action="approve_free" data-uid="${escHtml(uid)}">✅ تایید رایگان</button>` : ""}
        ${u.plan !== "pro" && u.role !== "superadmin" ? `<button class="btn sm" type="button" data-admin-action="approve_pro" data-uid="${escHtml(uid)}">⭐ ارتقا به Pro</button>` : ""}
        ${u.plan === "pro" && u.role !== "superadmin" ? `<button class="btn sm" type="button" data-admin-action="set_free" data-uid="${escHtml(uid)}">↩️ پلن رایگان</button>` : ""}
        ${u.status === "suspended"
          ? `<button class="btn sm primary" type="button" data-admin-action="activate" data-uid="${escHtml(uid)}">🔓 رفع مسدودی</button>`
          : (u.role !== "superadmin" ? `<button class="btn sm danger" type="button" data-admin-action="suspend" data-uid="${escHtml(uid)}">⛔ مسدود</button>` : "")}
      </div>${quotaFormHtml}`;
    return `<div class="setting-row stack u-s87">
      <div class="u-s58">
        <div>
          <b>${escHtml(nameStr + unameStr)}</b>
          <div class="u-s48" dir="ltr">ID: ${escHtml(uid)} · ${escHtml(planLabel(u.plan))} · سایت ${fa(u.watch_count || 0)}/${effMaxW} · زیرصفحه: ${effSubTxt} · کانال: ${fa(u.channel_count || 0)}</div>
        </div>
        <span class="badge ${badgeCls}">${escHtml(statusLabelFa(u.status))}</span>
      </div>
      ${actionsHtml}
    </div>`;
  }).join("") : `<div class="empty u-s100">کاربری ثبت نشده است.</div>`;

  const invitesHtml = invites.length ? invites.slice(0, 10).map(inv => `
    <div class="u-s101">
      <div>
        <code dir="ltr">${escHtml(inv.code)}</code>
        <span class="u-s44"> · ${escHtml(planLabel(inv.plan))} · ${fa(inv.uses || 0)}/${fa(inv.max_uses || 1)}</span>
      </div>
      <button class="btn sm" type="button" data-copy="${escHtml(inv.code)}">📋 کپی</button>
    </div>`).join("") : `<div class="u-s48">هنوز کد دعوتی ساخته نشده است.</div>`;

  body.innerHTML = `
    <div class="panel-box u-s102">
      <div class="u-s103">
        <span>👥 کل کاربران: <b>${fa(st.users_total || 0)}</b></span>
        <span>✅ فعال: <b>${fa(st.users_active || 0)}</b></span>
        <span>⏳ در انتظار: <b>${fa(st.users_pending || 0)}</b></span>
        <span>🛰 سایت‌ها: <b>${fa(st.watches_total || 0)}</b></span>
        <span>📨 صف: <b>${fa(st.pending_outbox || 0)}</b></span>
      </div>
    </div>

    <div class="setting-row stack">
      <div class="setting-info">
        <b>🔐 حالت ثبت‌نام کاربران جدید</b>
        <small>${mode === "open" ? "ثبت‌نام آزاد است (کاربر جدید با پلن رایگان فعال می‌شود)" : "عضویت با تایید سوپرادمین یا کد دعوت (پیشنهادی برای کنترل مصرف سرور)"}</small>
      </div>
      <div class="u-s56">
        <button class="btn sm ${mode === "approval" ? "primary" : ""}" type="button" data-reg-mode="approval">🔐 تایید / کد دعوت</button>
        <button class="btn sm ${mode === "open" ? "primary" : ""}" type="button" data-reg-mode="open">🌐 ثبت‌نام آزاد</button>
      </div>
    </div>

    <div class="setting-row stack">
      <div class="setting-info">
        <b><label for="admin-sys-subcap">🛡 سقف ایمنی زیرصفحهٔ کل سیستم (۰ = نامحدود)</label></b>
        <small>برای محافظت از رم سرور روی کاربران عادی اعمال می‌شود (سوپرادمین بدون محدودیت است · فعلی: ${sysSubCap > 0 ? fa(sysSubCap) + " صفحه" : "نامحدود"})</small>
      </div>
      <div class="row-inline">
        <input class="input u-s5" id="admin-sys-subcap" type="number" min="0" max="2000" value="${escHtml(sysSubCap)}">
        <button class="btn sm primary" type="button" data-admin-sys-cap="1">💾 ذخیره سقف</button>
      </div>
    </div>

    <div class="setting-row stack">
      <div class="setting-info"><b>🎟 ساخت کد دعوت جدید</b><small>کد دعوت یک‌بارمصرف یا چندبارمصرف با پلن مشخص</small></div>
      <div class="row-inline">
        <select class="input u-s5" id="admin-inv-plan">
          <option value="free">پلن رایگان (Free)</option>
          <option value="pro">پلن حرفه‌ای (Pro)</option>
        </select>
        <input class="input u-s104" id="admin-inv-uses" type="number" min="1" max="100" value="1" aria-label="تعداد دفعات مجاز">
        <button class="btn primary sm" type="button" id="btn-admin-create-inv" data-click="submitCreateInvite">➕ ساخت کد</button>
      </div>
      ${lastCreatedInviteCode ? `<div class="notice info u-s49"><div class="grow"><b>کد جدید:</b> <code dir="ltr">${escHtml(lastCreatedInviteCode)}</code></div><button class="btn sm" type="button" data-copy="${escHtml(lastCreatedInviteCode)}">📋 کپی</button></div>` : ""}
      <div class="u-s19">${invitesHtml}</div>
    </div>

    <div class="group-title u-s105">👥 فهرست کاربران (${fa(users.length)})</div>
    <div>${usersHtml}</div>`;
}

async function submitCreateInvite(btn) {
  const planEl = document.getElementById("admin-inv-plan");
  const usesEl = document.getElementById("admin-inv-uses");
  const plan = planEl ? planEl.value : "free";
  const max_uses = Math.max(1, parseInt((usesEl && usesEl.value) || "1", 10) || 1);
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "⏳…"; }
  haptic("medium");
  try {
    const res = await api("/api/app/admin/invites", {
      method: "POST",
      body: JSON.stringify({plan, max_uses}),
    });
    lastCreatedInviteCode = (res.invite && res.invite.code) || "";
    haptic("success");
    toast("🎟 کد دعوت ساخته شد: " + lastCreatedInviteCode);
    const overview = await api("/api/app/admin/overview");
    renderAdminModal(overview);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    if (btn && btn.isConnected) { btn.disabled = false; btn.textContent = orig; }
  }
}

document.getElementById("admin-modal-body").addEventListener("click", async ev => {
  const copyBtn = ev.target && ev.target.closest ? ev.target.closest("button[data-copy]") : null;
  if (copyBtn) {
    await copyTextSafe(copyBtn.getAttribute("data-copy") || "");
    return;
  }
  const modeBtn = ev.target && ev.target.closest ? ev.target.closest("button[data-reg-mode]") : null;
  if (modeBtn && !modeBtn.disabled) {
    const mode = modeBtn.getAttribute("data-reg-mode");
    const orig = modeBtn.textContent;
    modeBtn.disabled = true;
    modeBtn.textContent = "⏳…";
    haptic("light");
    try {
      await api("/api/app/admin/registration-mode", {method: "POST", body: JSON.stringify({mode})});
      haptic("success");
      toast("✅ حالت ثبت‌نام ذخیره شد");
      const overview = await api("/api/app/admin/overview");
      renderAdminModal(overview);
    } catch (e) {
      haptic("error");
      toast("❌ " + e.message);
    } finally {
      if (modeBtn.isConnected) { modeBtn.disabled = false; modeBtn.textContent = orig; }
    }
    return;
  }
  const sysCapBtn = ev.target && ev.target.closest ? ev.target.closest("button[data-admin-sys-cap]") : null;
  if (sysCapBtn && !sysCapBtn.disabled) {
    const inp = document.getElementById("admin-sys-subcap");
    const val = parseInt((inp && inp.value) || "0", 10);
    if (Number.isNaN(val) || val < 0 || val > 2000) {
      toast("❌ سقف زیرصفحه باید عددی بین ۰ تا ۲۰۰۰ باشد");
      return;
    }
    const orig = sysCapBtn.textContent;
    sysCapBtn.disabled = true;
    sysCapBtn.textContent = "⏳…";
    haptic("medium");
    try {
      await api("/api/app/admin/settings", {
        method: "POST",
        body: JSON.stringify({system_max_subpages_hard_cap: val}),
      });
      haptic("success");
      toast("✅ سقف ایمنی زیرصفحه ذخیره شد");
      const overview = await api("/api/app/admin/overview");
      renderAdminModal(overview);
      await loadState(true);
    } catch (e) {
      haptic("error");
      toast("❌ " + e.message);
    } finally {
      if (sysCapBtn.isConnected) { sysCapBtn.disabled = false; sysCapBtn.textContent = orig; }
    }
    return;
  }
  const qSaveBtn = ev.target && ev.target.closest ? ev.target.closest("button[data-admin-quota-save]") : null;
  if (qSaveBtn && !qSaveBtn.disabled) {
    const uid = qSaveBtn.getAttribute("data-uid") || "";
    const form = qSaveBtn.closest(".admin-quota-form");
    if (!uid || !form) return;
    const payload = {};
    for (const k of ["max_watches", "min_interval", "max_subpages"]) {
      const el = form.querySelector(`input[data-qf="${k}"]`);
      if (el) {
        const raw = el.value.trim();
        payload[k] = raw === "" ? null : parseInt(raw, 10);
      }
    }
    for (const k of ["allow_browser", "allow_proxy", "allow_ai"]) {
      const el = form.querySelector(`input[data-qf="${k}"]`);
      if (el) payload[k] = Boolean(el.checked);
    }
    const orig = qSaveBtn.textContent;
    qSaveBtn.disabled = true;
    qSaveBtn.textContent = "⏳…";
    haptic("medium");
    try {
      await api(`/api/app/admin/users/${encodeURIComponent(uid)}`, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      haptic("success");
      toast("✅ سهمیهٔ سفارشی ذخیره شد");
      const overview = await api("/api/app/admin/overview");
      renderAdminModal(overview);
    } catch (e) {
      haptic("error");
      toast("❌ " + e.message);
    } finally {
      if (qSaveBtn.isConnected) { qSaveBtn.disabled = false; qSaveBtn.textContent = orig; }
    }
    return;
  }
  const qResetBtn = ev.target && ev.target.closest ? ev.target.closest("button[data-admin-quota-reset]") : null;
  if (qResetBtn && !qResetBtn.disabled) {
    const uid = qResetBtn.getAttribute("data-uid") || "";
    if (!uid) return;
    const orig = qResetBtn.textContent;
    qResetBtn.disabled = true;
    qResetBtn.textContent = "⏳…";
    haptic("light");
    try {
      await api(`/api/app/admin/users/${encodeURIComponent(uid)}`, {
        method: "POST",
        body: JSON.stringify({reset_overrides: true}),
      });
      haptic("success");
      toast("↩️ سهمیه به پیش‌فرض پلن بازگشت");
      const overview = await api("/api/app/admin/overview");
      renderAdminModal(overview);
    } catch (e) {
      haptic("error");
      toast("❌ " + e.message);
    } finally {
      if (qResetBtn.isConnected) { qResetBtn.disabled = false; qResetBtn.textContent = orig; }
    }
    return;
  }
  const actBtn = ev.target && ev.target.closest ? ev.target.closest("button[data-admin-action]") : null;
  if (!actBtn || actBtn.disabled) return;
  const action = actBtn.getAttribute("data-admin-action");
  const uid = actBtn.getAttribute("data-uid") || "";
  if (!uid) return;
  if (action === "suspend") {
    const ok = await askConfirm(`حساب کاربر ${uid} مسدود شود؟`);
    if (!ok) return;
  }
  const payload = {};
  if (action === "approve_free") { payload.status = "active"; payload.plan = "free"; }
  else if (action === "approve_pro") { payload.status = "active"; payload.plan = "pro"; }
  else if (action === "set_free") { payload.plan = "free"; }
  else if (action === "activate") { payload.status = "active"; }
  else if (action === "suspend") { payload.status = "suspended"; }
  const orig = actBtn.textContent;
  actBtn.disabled = true;
  actBtn.textContent = "⏳…";
  haptic("medium");
  try {
    await api(`/api/app/admin/users/${encodeURIComponent(uid)}`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    haptic("success");
    toast("✅ وضعیت کاربر به‌روزرسانی شد");
    const overview = await api("/api/app/admin/overview");
    renderAdminModal(overview);
  } catch (e) {
    haptic("error");
    toast("❌ " + e.message);
  } finally {
    if (actBtn.isConnected) { actBtn.disabled = false; actBtn.textContent = orig; }
  }
});

document.getElementById("sites-list").innerHTML = `<div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div>`;
// ================================================================= ON-DEMAND AI ANALYSIS MODAL (PHASE C)
let currentAiAnalysis = null;
let currentAiRequest = null; // {kind: 'event'|'site', id: number}

async function openAiAnalysis(kind, id, forceRefresh = false) {
  currentAiRequest = {kind, id};
  currentAiAnalysis = null;
  const titleEl = document.getElementById("ai-res-title");
  const bodyEl = document.getElementById("ai-res-body");
  if (titleEl) titleEl.textContent = kind === "site" ? "✨ تحلیل هوشمند کل سایت" : "✨ تحلیل و مرتب‌سازی رویداد با AI";
  if (bodyEl) {
    bodyEl.innerHTML = `<div class="notice info"><div class="grow"><b>⏳ در حال ارسال به Gemini و مرتب‌سازی محتوا…</b><small>ممکن است چند ثانیه زمان ببرد.</small></div></div>`;
  }
  openModal("modal-ai-result");
  haptic("light");
  try {
    const endpoint = kind === "site"
      ? `/api/app/ai/analyze-site/${encodeURIComponent(id)}`
      : `/api/app/ai/analyze-event/${encodeURIComponent(id)}`;
    const res = await api(endpoint, {
      method: "POST",
      body: JSON.stringify({force_refresh: Boolean(forceRefresh)}),
    });
    currentAiAnalysis = res.analysis || null;
    renderAiResultModal(currentAiAnalysis);
    haptic("success");
  } catch (e) {
    haptic("error");
    if (bodyEl) {
      bodyEl.innerHTML = `<div class="notice err"><div class="grow"><b>❌ تحلیل ناموفق بود</b><small>${escHtml(e.message)}</small></div></div>`;
    }
  }
}

function renderAiResultModal(an) {
  const bodyEl = document.getElementById("ai-res-body");
  if (!bodyEl || !an) return;
  const titleEl = document.getElementById("ai-res-title");
  if (titleEl && an.title) titleEl.textContent = "✨ " + an.title;
  const badges = [
    `<span class="badge info" dir="ltr">${escHtml(an.model || "gemini")}</span>`,
    an.cached ? `<span class="badge neutral">⚡ از کش</span>` : `<span class="badge ok">🆕 تازه</span>`,
  ];
  if (an.pages_total > 0) {
    badges.push(`<span class="badge neutral">📄 ${fa(an.pages_included || 0)} از ${fa(an.pages_total)} صفحه</span>`);
  }
  const truncWarn = an.truncated
    ? `<div class="notice warn u-s106"><div class="grow"><b>ℹ️ بخشی از متن ورودی به دلیل حجم بالا کوتاه شد</b><small>خلاصه بر اساس مهم‌ترین بخش‌ها تولید شده است.</small></div></div>`
    : "";
  const chans = (appState && Array.isArray(appState.channels)) ? appState.channels.filter(c => c.enabled) : [];
  const targetOpts = `<option value="self">💬 چت خصوصی من</option>` + chans.map(c =>
    `<option value="${escHtml(c.chat_id)}">📢 ${escHtml(c.title || c.chat_id)}</option>`
  ).join("");
  const previewHtml = sanitizeTelegramHtml(String(an.html_preview || "").replace(/\n/g, "<br>"));
  bodyEl.innerHTML = `
    <div class="u-s107">${badges.join("")}</div>
    ${truncWarn}
    <div class="panel-box u-s108">${previewHtml || escHtml(an.markdown || "")}</div>
    <div class="u-s109">
      <button class="btn sm" type="button" data-ai-res-act="copy">📋 کپی متن</button>
      <button class="btn sm" type="button" data-ai-res-act="dl_html">📄 دانلود HTML</button>
      <button class="btn sm" type="button" data-ai-res-act="dl_md">📝 دانلود Markdown</button>
      <button class="btn sm" type="button" data-ai-res-act="refresh">🔄 تحلیل مجدد</button>
    </div>
    <div class="setting-row stack u-s110">
      <div class="setting-info"><b><label for="ai-pub-target">📢 ارسال مستقیم به کانال یا چت</label></b></div>
      <div class="row-inline">
        <select class="input u-s5" id="ai-pub-target">${targetOpts}</select>
        <button class="btn sm primary" type="button" data-ai-res-act="publish">📢 ارسال</button>
      </div>
    </div>`;
}

document.addEventListener("click", ev => {
  const evBtn = ev.target && ev.target.closest ? ev.target.closest("button[data-ai-event]") : null;
  if (evBtn) {
    const eid = parseInt(evBtn.getAttribute("data-ai-event") || "0", 10);
    if (eid) openAiAnalysis("event", eid, false);
    return;
  }
  const siteBtn = ev.target && ev.target.closest ? ev.target.closest("button[data-ai-site]") : null;
  if (siteBtn) {
    const skey = parseInt(siteBtn.getAttribute("data-ai-site") || "0", 10);
    if (skey) openAiAnalysis("site", skey, false);
  }
});

document.getElementById("ai-res-body").addEventListener("click", async ev => {
  const btn = ev.target && ev.target.closest ? ev.target.closest("button[data-ai-res-act]") : null;
  if (!btn || btn.disabled || !currentAiAnalysis) return;
  const act = btn.getAttribute("data-ai-res-act");
  const an = currentAiAnalysis;
  if (act === "copy") {
    await copyTextSafe(an.markdown || "");
    return;
  }
  if (act === "refresh") {
    if (currentAiRequest) await openAiAnalysis(currentAiRequest.kind, currentAiRequest.id, true);
    return;
  }
  if (act === "publish") {
    const sel = document.getElementById("ai-pub-target");
    const target = sel ? sel.value : "self";
    if (target !== "self") {
      const label = sel && sel.options[sel.selectedIndex] ? sel.options[sel.selectedIndex].text : target;
      const ok = await askConfirm(`این گزارش هوشمند در «${label}» منتشر شود؟`);
      if (!ok) return;
    }
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "⏳ ارسال…";
    haptic("medium");
    try {
      const res = await api(`/api/app/ai/analyses/${an.id}/publish`, {
        method: "POST",
        body: JSON.stringify({target}),
      });
      haptic("success");
      toast(`✅ با موفقیت ارسال شد (${fa(res.chunks_sent || 1)} پیام)`);
    } catch (e) {
      haptic("error");
      toast("❌ " + e.message);
    } finally {
      if (btn.isConnected) { btn.disabled = false; btn.textContent = orig; }
    }
    return;
  }
  if (act === "dl_html" || act === "dl_md") {
    const fmt = act === "dl_html" ? "html" : "md";
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "⏳…";
    try {
      await deliverMiniAppFile({
        downloadUrl: fmt === "html" ? an.download_html_url : an.download_md_url,
        filename: fmt === "html" ? (an.filename_html || `ai-report-${an.id}.html`) : (an.filename_md || `ai-report-${an.id}.md`),
        content: null,
        mimeType: fmt === "html" ? "text/html;charset=utf-8" : "text/markdown;charset=utf-8",
        sendToChat: () => api(`/api/app/ai/analyses/${an.id}/send-file`, {
          method: "POST",
          body: JSON.stringify({format: fmt}),
        }),
        browserToast: fmt === "html" ? "📄 فایل HTML دانلود شد" : "📝 فایل Markdown دانلود شد",
      });
    } catch (e) {
      haptic("error");
      toast("❌ " + e.message);
    } finally {
      if (btn.isConnected) { btn.disabled = false; btn.textContent = orig; }
    }
  }
});
loadState();
pollTimer = setInterval(() => {
  if (!document.hidden && !currentSiteKey && !authExpired) loadState(true);
}, 15000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && !authExpired && !currentSiteKey && (Date.now() - lastStateAt > 15000)) {
    loadState(true);
  }
});

// ---------------------------------------------------------------- central CSP event delegation
function _parseTypedArg(raw) {
  if (raw === "true") return true;
  if (raw === "false") return false;
  if (raw === "null") return null;
  return raw;
}
const _CLICK_HANDLERS = {
  showHome: () => showHome(),
  openAdminModal: () => openAdminModal(),
  openChannelsModal: () => openChannelsModal(),
  openSettingsModal: () => openSettingsModal(),
  openAddModal: () => openAddModal(),
  openCmdModal: () => openCmdModal(),
  closeModals: () => closeModals(),
  closeAndOpenAdmin: () => { closeModals(); openAdminModal(); },
  closeAndOpenChannels: () => { closeModals(); openChannelsModal(); },
  toggleHealth: () => toggleHealth(),
  setHomeView: (el) => setHomeView(el.dataset.arg),
  toggleBulkMode: () => toggleBulkMode(),
  runHistorySearch: () => runHistorySearch(),
  checkAllSites: () => checkAllSites(),
  loadEventsFeed: (el) => loadEventsFeed(el.dataset.arg),
  selectAllSites: (el) => selectAllSites(el.dataset.arg === "true"),
  runBulkAction: (el) => runBulkAction(el.dataset.arg),
  switchSiteTab: (el) => switchSiteTab(el.dataset.arg, el.dataset.arg2 === "true"),
  runSmartAnalyze: () => runSmartAnalyze(),
  toggleSwitch: (el) => toggleSwitch(el),
  submitAddSite: () => submitAddSite(),
  setFilter: (el) => setFilter(el.dataset.arg),
  loadState: (el) => loadState(el.dataset.arg === "false" ? false : undefined),
  openSite: (el) => openSite(Number(el.dataset.arg)),
  toggleSiteSelect: (el, e) => toggleSiteSelect(Number(el.dataset.arg), e),
  quickCheck: (el) => quickCheck(Number(el.dataset.arg), el),
  captureSiteScreenshot: (el) => captureSiteScreenshot(Number(el.dataset.arg), el),
  diagnoseSite: (el) => diagnoseSite(Number(el.dataset.arg), el),
  downloadSiteArchive: (el) => downloadSiteArchive(Number(el.dataset.arg), el),
  cloneCurrentSite: (el) => cloneCurrentSite(Number(el.dataset.arg)),
  resetSiteMemory: (el) => resetSiteMemory(Number(el.dataset.arg)),
  deleteSite: (el) => deleteSite(Number(el.dataset.arg)),
  applySuggestion: (el) => applySuggestion(Number(el.dataset.arg), el),
  applyDiagRecommendation: (el) => applyDiagRecommendation(Number(el.dataset.arg), el.dataset.arg2, el.dataset.arg3),
  toggleSiteField: (el) => toggleSiteField(el.dataset.arg, _parseTypedArg(el.dataset.arg2)),
  toggleOnlyKeywords: (el) => toggleOnlyKeywords(el.dataset.arg === "true"),
  saveGlobalSetting: (el) => saveGlobalSetting(el.dataset.arg, _parseTypedArg(el.dataset.arg2)),
  saveSiteName: (el) => saveSiteName(el),
  saveSiteUrl: (el) => saveSiteUrl(el),
  saveCustomInterval: () => saveCustomInterval(),
  saveKeywords: () => saveKeywords(),
  saveSiteAiPrompt: () => saveSiteAiPrompt(),
  resetSiteAiPromptMode: () => resetSiteAiPromptMode(),
  reanchorSiteInitial: (el) => reanchorSiteInitial(Number(el.dataset.arg)),
  resetSiteRouteDirect: (el) => resetSiteRouteDirect(Number(el.dataset.arg)),
  ackSiteAlarm: (el) => ackSiteAlarm(Number(el.dataset.arg)),
  quickPreviewSite: (el) => quickPreviewSite(Number(el.dataset.arg), el),
  probeSiteExitIp: (el) => probeSiteExitIp(Number(el.dataset.arg), el),
  reanalyzeCurrentSite: (el) => reanalyzeCurrentSite(el),
  applyReanalyzeChoice: (el) => applyReanalyzeChoice(Number(el.dataset.arg)),
  sendFullDbBackup: (el) => sendFullDbBackup(el),
  previewDetectionFilters: (el) => previewDetectionFilters(el),
  saveDetectionFilters: () => saveDetectionFilters(),
  saveSiteProxy: () => saveSiteProxy(),
  submitCookies: (el) => submitCookies(Number(el.dataset.arg)),
  clearCookies: (el) => clearCookies(Number(el.dataset.arg)),
  downloadEventReport: (el) => downloadEventReport(Number(el.dataset.arg), el),
  toggleDiffSplit: () => toggleDiffSplit(),
  selectAddProfile: (el) => selectAddProfile(el.dataset.arg || null),
  applySelectedPreset: () => applySelectedPreset(),
  selectWizardChoice: (el) => selectWizardChoice(Number(el.dataset.arg)),
  runCmdItem: (el) => runCmdItem(Number(el.dataset.arg)),
  clearSearchResults: () => { const r = document.getElementById("search-results"); if (r) r.innerHTML = ""; },
  triggerImportFile: () => { const f = document.getElementById("gs-import-file"); if (f) f.click(); },
  exportWatchesJson: (el) => exportWatchesJson(el),
  saveFallbackProxy: () => { const inp = document.getElementById("gs-fp-url"); saveGlobalSetting("fallback_proxy", inp ? inp.value.trim() : ""); },
  clearPendingOutbox: () => clearPendingOutbox(),
  runCleanupCache: (el) => runCleanupCache(el),
  runFactoryReset: (el) => runFactoryReset(el),
  submitRedeemInvite: (el) => submitRedeemInvite(el),
  submitAddChannel: (el) => submitAddChannel(el),
  submitCreateInvite: (el) => submitCreateInvite(el),
  openChallengeModal: (el) => openChallengeModal(el.dataset.arg),
  onChallengeImageClick: (_el, e) => onChallengeImageClick(e),
  clickTurnstileCenter: () => clickTurnstileCenter(),
  refreshChallengeFrame: () => refreshChallengeFrame(),
  sendChallengeText: () => sendChallengeText(),
  sendChallengeKey: (el) => sendChallengeKey(el.dataset.arg),
  finishChallenge: (el) => finishChallenge(el.dataset.arg),
  downloadLiveShot: (el) => downloadLiveShot(el),
  sendLiveShotToChat: (el) => sendLiveShotToChat(Number(el.dataset.arg), el.dataset.arg2, el),
};
const _CHANGE_HANDLERS = {
  importWatchesFile: (el) => importWatchesFile(el),
  onFallbackModeChange: (el) => onFallbackModeChange(el.value),
  onThemePreferenceChange: (el) => onThemePreferenceChange(el.value),
  onWizardCityChange: (el) => onWizardCityChange(el.value),
  saveGlobalSetting: (el) => saveGlobalSetting(el.dataset.arg, el.value),
  toggleSiteField: (el) => toggleSiteField(el.dataset.arg, el.value),
  toggleSiteFieldInt: (el) => toggleSiteField(el.dataset.arg, parseInt(el.value, 10)),
};
const _INPUT_HANDLERS = {
  filterSiteDiffs: (el) => filterSiteDiffs(el.value),
  onAddUrlEdit: () => onAddUrlEdit(),
  onSearchInput: () => onSearchInput(),
  renderCmdList: () => renderCmdList(),
};
document.addEventListener("click", (e) => {
  const el = e.target && e.target.closest ? e.target.closest("[data-click]") : null;
  if (!el) return;
  const fn = _CLICK_HANDLERS[el.dataset.click];
  if (fn) fn(el, e);
});
document.addEventListener("change", (e) => {
  const el = e.target && e.target.closest ? e.target.closest("[data-change]") : null;
  if (!el) return;
  const fn = _CHANGE_HANDLERS[el.dataset.change];
  if (fn) fn(el, e);
});
document.addEventListener("input", (e) => {
  const el = e.target && e.target.closest ? e.target.closest("[data-input]") : null;
  if (!el) return;
  const fn = _INPUT_HANDLERS[el.dataset.input];
  if (fn) fn(el, e);
});
document.addEventListener("keydown", (e) => {
  const el = e.target && e.target.closest ? e.target.closest("[data-keydown]") : null;
  if (!el) return;
  if (el.dataset.keydown === "onCmdKeydown") onCmdKeydown(e);
});
document.addEventListener("mousemove", (e) => {
  const el = e.target && e.target.closest ? e.target.closest("[data-mousemove]") : null;
  if (!el) return;
  if (el.dataset.mousemove === "onChallengeImageMove") onChallengeImageMove(e);
});
"""

MINIAPP_CSS_VER = hashlib.sha256(MINIAPP_CSS.encode("utf-8")).hexdigest()[:12]
MINIAPP_JS_VER = hashlib.sha256(MINIAPP_JS.encode("utf-8")).hexdigest()[:12]

MINIAPP_HTML = r"""<!doctype html>
<html lang="fa" dir="rtl" class="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" id="meta-theme-color" content="#0b0f17">
<title>داشبورد هوشمند مانیتور</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<link rel="stylesheet" href="/app/static/miniapp.css?v=__MINIAPP_CSS_VER__">
</head>
<body>
<a class="skip-link" href="#main">پرش به محتوای اصلی</a>
<header class="top">
  <button class="brand" data-click="showHome" aria-label="بازگشت به صفحهٔ اصلی">
    <span class="brand-icon" aria-hidden="true">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
        <circle cx="12" cy="12" r="9"></circle>
        <circle cx="12" cy="12" r="4"></circle>
        <path d="M12 3v3M21 12h-3M12 12l5.2-5.2"></path>
      </svg>
    </span>
    <span class="brand-text">
      <h1 id="nav-title">مانیتور سایت‌ها</h1>
      <small id="nav-sub">در حال اتصال…</small>
    </span>
  </button>
  <div class="top-actions" id="top-actions">
    <button class="btn sm" id="btn-top-admin" data-click="openAdminModal" aria-label="مدیریت پلتفرم" title="مدیریت پلتفرم" hidden>👑</button>
    <button class="btn sm" id="btn-top-channels" data-click="openChannelsModal" aria-label="کانال‌های من" title="کانال‌های من" hidden>📢</button>
    <button class="btn icon-btn" id="btn-top-settings" data-click="openSettingsModal" aria-label="تنظیمات کلی" title="تنظیمات کلی">⚙️</button>
    <button class="btn primary" id="btn-top-add" data-click="openAddModal" aria-label="افزودن سایت جدید">➕ سایت</button>
  </div>
</header>

<main class="container" id="main">
  <!-- ACCOUNT GATE (PENDING / SUSPENDED) -->
  <div id="view-account-gate" hidden></div>

  <!-- HOME -->
  <div id="view-home">
    <div id="account-quota-strip" hidden></div>
    <div id="challenge-banner"></div>
    <button class="health" id="health-strip" aria-expanded="false" aria-controls="health-detail" data-click="toggleHealth" hidden>
      <span class="dot" aria-hidden="true"></span>
      <span class="txt" id="health-text"></span>
      <span class="chev" aria-hidden="true">▾</span>
    </button>
    <div class="health-detail" id="health-detail" hidden></div>

    <div class="view-switch" role="tablist" aria-label="انتخاب نمای اصلی داشبورد">
      <button class="vtab active" role="tab" id="view-tab-sites" aria-selected="true" data-click="setHomeView" data-arg="sites">📋 لیست سایت‌ها</button>
      <button class="vtab" role="tab" id="view-tab-events" aria-selected="false" data-click="setHomeView" data-arg="events">⚡ جریان رویدادها</button>
      <button class="vtab" type="button" id="btn-bulk-mode" data-click="toggleBulkMode">☑️ انتخاب گروهی</button>
    </div>

    <div class="chips" id="filter-chips" role="group" aria-label="فیلتر سایت‌ها"></div>
    <div class="toolbar">
      <input class="input" id="site-q" type="search" aria-label="جستجوی نام یا آدرس سایت" placeholder="🔍 نام سایت یا آدرس… (کلید /)" data-input="onSearchInput">
      <button class="btn" type="button" data-click="openCmdModal" title="فرمان سریع و پرش به سایت (Ctrl+K)" aria-label="فرمان سریع و پرش به سایت">⌘</button>
      <button class="btn" type="button" data-click="runHistorySearch" title="جستجو در تاریخچهٔ تغییرات" aria-label="جستجو در تاریخچهٔ تغییرات">🕘</button>
      <button class="btn" type="button" data-click="checkAllSites" title="بررسی فوری همهٔ سایت‌ها" aria-label="بررسی فوری همهٔ سایت‌ها">🔄</button>
    </div>
    <div id="search-results" aria-live="polite"></div>
    <div id="sites-list" role="list"></div>
    <div id="events-feed-panel" hidden>
      <div class="chips u-s0" id="events-filter-chips">
        <button class="fchip active-chip" id="ef-all" aria-pressed="true" data-click="loadEventsFeed" data-arg="all">همه رویدادها</button>
        <button class="fchip" id="ef-changes" aria-pressed="false" data-click="loadEventsFeed" data-arg="changes">🔔 فقط تغییرات</button>
        <button class="fchip" id="ef-errors" aria-pressed="false" data-click="loadEventsFeed" data-arg="errors">⚠️ فقط خطاها</button>
      </div>
      <div id="events-feed-list"></div>
    </div>
    <div id="bulk-bar" class="bulk-bar" hidden>
      <div class="u-s1">
        <b id="bulk-count">۰ سایت انتخاب شد</b>
        <button class="btn sm" type="button" data-click="selectAllSites" data-arg="true">انتخاب همه</button>
        <button class="btn sm" type="button" data-click="selectAllSites" data-arg="false">لغو انتخاب</button>
      </div>
      <div class="u-s2">
        <button class="btn sm primary" type="button" data-click="runBulkAction" data-arg="check">🔄 بررسی</button>
        <button class="btn sm" type="button" data-click="runBulkAction" data-arg="pause">⏸ توقف</button>
        <button class="btn sm" type="button" data-click="runBulkAction" data-arg="resume">▶️ ادامه</button>
        <button class="btn sm" type="button" data-click="runBulkAction" data-arg="silent_on">🔕 بی‌صدا</button>
        <button class="btn sm" type="button" data-click="runBulkAction" data-arg="silent_off">🔔 صدادار</button>
        <button class="btn sm danger" type="button" data-click="runBulkAction" data-arg="delete">🗑 حذف</button>
      </div>
    </div>
  </div>

  <!-- ONE SITE -->
  <div id="view-site" hidden>
    <div class="u-s3">
      <button class="btn sm" data-click="showHome">➡️ همهٔ سایت‌ها</button>
      <div id="site-top-badges"></div>
    </div>
    <div class="panel-box" id="site-header-card"></div>
    <div class="tabs" role="tablist" aria-label="بخش‌های سایت" id="site-tabs">
      <button class="tab" role="tab" id="tab-btn-overview" aria-controls="site-tab-overview" aria-selected="true" data-click="switchSiteTab" data-arg="overview">📊<br>وضعیت</button>
      <button class="tab" role="tab" id="tab-btn-diffs" aria-controls="site-tab-diffs" aria-selected="false" tabindex="-1" data-click="switchSiteTab" data-arg="diffs">🕘<br>تاریخچه</button>
      <button class="tab" role="tab" id="tab-btn-settings" aria-controls="site-tab-settings" aria-selected="false" tabindex="-1" data-click="switchSiteTab" data-arg="settings">⚙️<br>تنظیمات</button>
      <button class="tab" role="tab" id="tab-btn-subpages" aria-controls="site-tab-subpages" aria-selected="false" tabindex="-1" data-click="switchSiteTab" data-arg="subpages">📂<br>صفحات و کوکی</button>
    </div>
    <div id="site-tab-overview" role="tabpanel" aria-labelledby="tab-btn-overview"></div>
    <div id="site-tab-diffs" role="tabpanel" aria-labelledby="tab-btn-diffs" hidden></div>
    <div id="site-tab-settings" role="tabpanel" aria-labelledby="tab-btn-settings" hidden></div>
    <div id="site-tab-subpages" role="tabpanel" aria-labelledby="tab-btn-subpages" hidden></div>
  </div>
</main>

<!-- ADD SITE -->
<div class="modal-backdrop" id="modal-add" role="dialog" aria-modal="true" aria-labelledby="add-title" aria-hidden="true">
  <div class="modal">
    <h2 id="add-title">➕ افزودن سایت جدید</h2>
    <div class="u-s4">
      <div id="add-profiles-box"></div>
      <div><label class="lbl" for="add-url">🔗 آدرس صفحه یا @کانال تلگرام</label>
        <div class="row-inline">
          <input class="input u-s5" id="add-url" dir="ltr" inputmode="url" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="https://teheran.diplo.de/ir-fa" data-input="onAddUrlEdit">
          <button class="btn sm" type="button" id="btn-analyze" data-click="runSmartAnalyze">🔎 بررسی هوشمند</button>
        </div>
      </div>
      <div id="add-analysis-box" hidden></div>
      <div><label class="lbl" for="add-name">📝 نام دلخواه</label>
        <input class="input" id="add-name" placeholder="مثلاً: سفارت آلمان — بخش ویزا"></div>
      <div><label class="lbl" for="add-type">🧭 نوع پایش</label>
        <select class="input" id="add-type">
          <option value="page">📄 کل صفحه یا بخش انتخابی (کلمه‌به‌کلمه)</option>
          <option value="headlines">📰 تیترهای خبری جدید</option>
          <option value="items">📌 فهرست آیتم‌ها / کانال تلگرام</option>
          <option value="feed">📡 خبرخوان RSS/Atom</option>
          <option value="json">🎓 ظرفیت آزمون / دادهٔ API</option>
        </select></div>
      <div><label class="lbl" for="add-interval">⏱ فاصلهٔ بررسی</label>
        <select class="input" id="add-interval">
          <option value="60">هر ۱ دقیقه</option><option value="120">هر ۲ دقیقه</option><option value="180">هر ۳ دقیقه</option>
          <option value="300">هر ۵ دقیقه</option><option value="900" selected>هر ۱۵ دقیقه</option><option value="1800">هر ۳۰ دقیقه</option>
          <option value="3600">هر ۱ ساعت</option><option value="7200">هر ۲ ساعت</option><option value="10800">هر ۳ ساعت</option>
          <option value="21600">هر ۶ ساعت</option><option value="43200">هر ۱۲ ساعت</option><option value="86400">هر ۲۴ ساعت</option>
        </select></div>
      <div><label class="lbl" for="add-keywords">🔑 کلمات کلیدی مهم (با ویرگول جدا کنید)</label>
        <input class="input" id="add-keywords" placeholder="نوبت, ویزا, Termin, appointment"></div>
      <div class="setting-row u-s6">
        <div class="setting-info"><b id="add-crawl-lbl">🕷 خزش خودکار زیرصفحه‌ها</b><small>پایش لینک‌ها و زیرصفحه‌های داخلی این بخش</small></div>
        <button class="switch on" id="add-crawl" role="switch" aria-checked="true" aria-labelledby="add-crawl-lbl" data-click="toggleSwitch"></button>
      </div>
      <details class="panel-box u-s53">
        <summary class="u-s93">⚙️ گزینه‌های بیشتر اعلان، کانال و هوش مصنوعی (اختیاری)</summary>
        <div class="u-s4">
          <div><label class="lbl" for="add-target-chat">📢 مقصد ارسال اعلان این سایت</label>
            <select class="input" id="add-target-chat"><option value="">📢 همهٔ کانال‌های فعال (پیش‌فرض)</option></select>
          </div>
          <div><label class="lbl" for="add-ai-curate">🤖 انتشار خودکار هوشمند با AI</label>
            <select class="input" id="add-ai-curate">
              <option value="inherit" selected>پیروی از تنظیمات کلی هوش مصنوعی</option>
              <option value="on">روشن (همیشه برای این سایت)</option>
              <option value="off">خاموش (فقط اعلان استاندارد)</option>
            </select>
          </div>
          <div class="setting-row u-s6">
            <div class="setting-info"><b id="add-onlykw-lbl">🎯 فقط تغییرات دارای کلمهٔ کلیدی</b><small>بقیهٔ تغییرات ثبت شوند ولی پیام نفرستند</small></div>
            <button class="switch" id="add-onlykw" role="switch" aria-checked="false" aria-labelledby="add-onlykw-lbl" data-click="toggleSwitch"></button>
          </div>
          <div class="setting-row u-s6">
            <div class="setting-info"><b id="add-alarm-lbl">⏰ حالت بیدارباش</b><small>تکرار هشدار تا وقتی تایید کنید</small></div>
            <button class="switch" id="add-alarm" role="switch" aria-checked="false" aria-labelledby="add-alarm-lbl" data-click="toggleSwitch"></button>
          </div>
          <div class="setting-row u-s6">
            <div class="setting-info"><b id="add-silent-lbl">🔕 ارسال بی‌صدا</b><small>بدون صدای نوتیفیکیشن (مگر کلیدواژه داشته باشد)</small></div>
            <button class="switch" id="add-silent" role="switch" aria-checked="false" aria-labelledby="add-silent-lbl" data-click="toggleSwitch"></button>
          </div>
        </div>
      </details>
      <div class="u-s7">
        <button class="btn" type="button" data-click="closeModals">انصراف</button>
        <button class="btn primary" id="btn-submit-add" type="button" data-click="submitAddSite">✅ ذخیره و شروع پایش</button>
      </div>
    </div>
  </div>
</div>

<!-- GLOBAL SETTINGS -->
<div class="modal-backdrop" id="modal-settings" role="dialog" aria-modal="true" aria-labelledby="gs-title" aria-hidden="true">
  <div class="modal">
    <h2 id="gs-title">⚙️ تنظیمات کلی</h2>
    <div id="global-settings-body"></div>
    <div class="u-s8"><button class="btn primary" data-click="closeModals">بستن</button></div>
  </div>
</div>

<!-- MY CHANNELS -->
<div class="modal-backdrop" id="modal-channels" role="dialog" aria-modal="true" aria-labelledby="ch-modal-title" aria-hidden="true">
  <div class="modal">
    <h2 id="ch-modal-title">📢 کانال‌های اطلاع‌رسانی من</h2>
    <div id="channels-modal-body"></div>
    <div class="u-s8"><button class="btn primary" data-click="closeModals">بستن</button></div>
  </div>
</div>

<!-- SUPERADMIN PLATFORM -->
<div class="modal-backdrop" id="modal-admin" role="dialog" aria-modal="true" aria-labelledby="admin-modal-title" aria-hidden="true">
  <div class="modal u-s9">
    <h2 id="admin-modal-title">👑 مدیریت پلتفرم</h2>
    <div id="admin-modal-body"></div>
    <div class="u-s8"><button class="btn primary" data-click="closeModals">بستن</button></div>
  </div>
</div>

<!-- ON-DEMAND AI RESULT -->
<div class="modal-backdrop" id="modal-ai-result" role="dialog" aria-modal="true" aria-labelledby="ai-res-title" aria-hidden="true">
  <div class="modal u-s10">
    <h2 id="ai-res-title">✨ تحلیل هوشمند AI</h2>
    <div id="ai-res-body"></div>
    <div class="u-s8"><button class="btn primary" data-click="closeModals">بستن</button></div>
  </div>
</div>

<!-- COMMAND PALETTE -->
<div class="modal-backdrop" id="modal-cmd" role="dialog" aria-modal="true" aria-labelledby="cmd-title" aria-hidden="true">
  <div class="modal">
    <div class="u-s3">
      <h2 class="u-s11" id="cmd-title">⌘ فرمان سریع و پرش به سایت</h2>
      <button class="btn sm" type="button" data-click="closeModals">بستن</button>
    </div>
    <input class="input" id="cmd-q" type="search" autocomplete="off" aria-label="جستجوی فرمان یا سایت" placeholder="نام سایت، آدرس یا عملیات…" data-input="renderCmdList" data-keydown="onCmdKeydown">
    <div class="cmd-list" id="cmd-list" role="listbox" aria-label="نتایج فرمان سریع"></div>
  </div>
</div>

<!-- LIVE CAPTCHA -->
<div class="modal-backdrop" id="modal-challenge" role="dialog" aria-modal="true" aria-labelledby="ch-title" aria-hidden="true">
  <div class="modal u-s12">
    <div class="u-s13">
      <h2 class="u-s14" id="ch-title">🛡 حل زندهٔ کپچا</h2>
      <div class="u-s15">
        <span class="badge neutral" id="ch-coords" dir="ltr">1280×900</span>
        <span class="badge neutral" id="ch-timer" role="timer">--:--</span>
      </div>
    </div>
    <p class="u-s16">روی مربع تیک کپچا یا دکمهٔ داخل تصویر لمس کنید تا کلیک شما مستقیماً در مرورگر سرور اعمال شود:</p>
    <div class="u-s17">
      <img class="u-s18" id="ch-img" alt="صفحهٔ چالش" data-mousemove="onChallengeImageMove" data-click="onChallengeImageClick">
      <span id="ch-ripple" class="ch-ripple" aria-hidden="true"></span>
    </div>
    <div class="row-inline u-s19">
      <input class="input u-s5" id="ch-text" placeholder="تایپ متن در صفحهٔ کپچا (اختیاری)…">
      <button class="btn sm" type="button" data-click="sendChallengeText">⌨️ ارسال متن</button>
      <button class="btn sm" type="button" data-click="sendChallengeKey" data-arg="Tab" aria-label="ارسال کلید Tab">⇥</button>
      <button class="btn sm" type="button" data-click="sendChallengeKey" data-arg="Enter" aria-label="ارسال کلید Enter">⏎</button>
    </div>
    <div class="u-s20">
      <div class="u-s2">
        <button class="btn sm" data-click="refreshChallengeFrame">🔄 تصویر جدید</button>
        <button class="btn sm" data-click="clickTurnstileCenter">🎯 کلیک روی مربع کپچا</button>
        <button class="btn sm" type="button" data-click="sendChallengeKey" data-arg="PageDown" aria-label="اسکرول به پایین">⬇ پایین</button>
        <button class="btn sm" type="button" data-click="sendChallengeKey" data-arg="PageUp" aria-label="اسکرول به بالا">⬆ بالا</button>
      </div>
      <div class="u-s2">
        <button class="btn sm danger" data-click="finishChallenge" data-arg="cancel">❌ لغو</button>
        <button class="btn sm success" data-click="finishChallenge" data-arg="done">✅ حل شد</button>
      </div>
    </div>
  </div>
</div>

<div class="toast" id="toast" role="status" aria-live="polite"></div>

<script src="/app/static/miniapp.js?v=__MINIAPP_JS_VER__" defer></script>
</body>
</html>
""".replace("__MINIAPP_CSS_VER__", MINIAPP_CSS_VER).replace("__MINIAPP_JS_VER__", MINIAPP_JS_VER)
