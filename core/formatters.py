"""Rendering.

Audit fixes:
  * S10 — Telegram output moved from Markdown to HTML with `html.escape()` on
    every user-controlled value (`target`, `source`, `title`, details). A nick
    containing '*' or a backtick used to break entity parsing, and the failing
    `answer()` was outside the try/except, so the user silently got nothing.
  * S13 — only http/https URLs become links (blocks javascript:/data:/tg:).
  * Phase 2.3 — verified findings, pivot links, rate-limited/error sources and
    warnings are now visually separate; "Найдено" counts only verified hits.
  * Message length is bounded so a hostile 4000-char <title> cannot exceed the
    4096-char Telegram limit.
"""

from __future__ import annotations

import html
import json
from collections.abc import Iterable

from core.models import RecordStatus, ScanRecord, ScanReport, TargetType
from core.netguard import is_safe_link

TELEGRAM_LIMIT = 4096
_SAFE_TAIL = "\n\n<i>Отчёт усечён — полный список в HTML-досье.</i>"


def esc(value: object) -> str:
    return html.escape(str(value), quote=False)


def _short(value: object, limit: int = 120) -> str:
    text = str(value).replace("\n", " ").strip()
    return text[:limit] + ("…" if len(text) > limit else "")


class ReportFormatter:
    # ---------------------------------------------------------------- Telegram
    @staticmethod
    def format_telegram_html(report: ScanReport, max_records: int = 15, max_links: int = 8) -> str:
        emojis = {
            TargetType.USERNAME: "👤",
            TargetType.EMAIL: "📧",
            TargetType.DOMAIN: "🌐",
            TargetType.IP: "🖥",
            TargetType.INFRA_IOT: "🎯",
            TargetType.PHONE: "📱",
            TargetType.GOOGLE: "🔎",
            TargetType.EXIF: "📷",
            TargetType.LEAK_REPUTATION: "🛡",
        }
        emoji = emojis.get(report.target_type, "🔍")

        found = report.get_found_records()
        links = report.get_link_records()
        problems = report.get_problem_records()

        lines = [
            f"{emoji} <b>OSINT-отчёт:</b> <code>{esc(report.target)}</code>",
            f"⚙️ <b>Модуль:</b> {esc(report.module_name)}",
            f"⏱ <b>Время:</b> {report.execution_time_seconds:.2f} с | "
            f"📊 <b>Подтверждено:</b> {report.total_found} из {report.total_scanned} проверенных источников",
        ]

        if report.error_message:
            lines.append(f"\n❌ <b>Ошибка:</b> {esc(report.error_message)}")

        for warning in report.warnings:
            lines.append(f"\n⚠️ <i>{esc(warning)}</i>")

        if found:
            lines.append("\n✅ <b>Подтверждённые находки:</b>")
            for i, rec in enumerate(found[:max_records], 1):
                lines.append(f"{i}. {ReportFormatter._render_record(rec)}")
            if len(found) > max_records:
                lines.append(f"<i>…и ещё {len(found) - max_records} — см. HTML-досье.</i>")
        elif not report.error_message:
            lines.append("\n❎ <b>Подтверждённых совпадений не обнаружено.</b>")

        if problems:
            lines.append("\n🟡 <b>Источники без результата (ошибка/лимит):</b>")
            for rec in problems[:5]:
                mark = "лимит" if rec.status == RecordStatus.RATE_LIMITED else "ошибка"
                lines.append(f"• {esc(rec.source)} — {mark}")
            if len(problems) > 5:
                lines.append(f"<i>…и ещё {len(problems) - 5}.</i>")

        if links:
            lines.append("\n🔗 <b>Ссылки для ручной проверки</b> <i>(ничего не проверено автоматически)</i>:")
            for rec in links[:max_links]:
                lines.append(f"• {ReportFormatter._render_record(rec, with_title=False)}")
            if len(links) > max_links:
                lines.append(f"<i>…и ещё {len(links) - max_links} — см. HTML-досье.</i>")

        lines.append("\n🛡 <b>OSINT Suite v3.0</b> · <i>используйте только законно</i>")

        text = "\n".join(lines)
        if len(text) > TELEGRAM_LIMIT:
            text = text[: TELEGRAM_LIMIT - len(_SAFE_TAIL)] + _SAFE_TAIL
        return text

    @staticmethod
    def _render_record(rec: ScanRecord, with_title: bool = True) -> str:
        label = esc(rec.source)
        if is_safe_link(rec.url):
            head = f'<b><a href="{html.escape(rec.url or "", quote=True)}">{label}</a></b>'
        else:
            head = f"<b>{label}</b>"

        parts = [head]
        if with_title and rec.title:
            parts.append(f"— {esc(_short(rec.title, 110))}")
        elif not with_title and rec.title:
            parts.append(f"<i>{esc(_short(rec.title, 80))}</i>")

        if rec.confidence == "low":
            parts.append("<i>(низкая достоверность)</i>")

        line = " ".join(parts)

        if with_title and rec.details:
            snippets = []
            for key, value in list(rec.details.items())[:3]:
                if value in (None, "", [], {}):
                    continue
                if isinstance(value, str) and value.startswith("http"):
                    continue
                snippets.append(f"<code>{esc(key)}</code>: {esc(_short(value, 60))}")
            if snippets:
                line += "\n   └ " + " | ".join(snippets)
        return line

    # Backwards-compatible alias (older call sites used Markdown).
    @staticmethod
    def format_telegram_markdown(report: ScanReport, max_records: int = 15) -> str:
        return ReportFormatter.format_telegram_html(report, max_records=max_records)

    # -------------------------------------------------------------------- HTML
    @staticmethod
    def generate_html_dossier(report: ScanReport) -> str:
        """Standalone dark-themed dossier. All values escaped (kept from v2.5, which was correct)."""
        generated_at = report.start_time.strftime("%Y-%m-%d %H:%M:%S UTC")

        def rows(records: Iterable[ScanRecord]) -> str:
            out = []
            for i, rec in enumerate(records, 1):
                if is_safe_link(rec.url):
                    url_cell = (
                        f'<a href="{html.escape(rec.url or "", quote=True)}" target="_blank" '
                        f'rel="noopener noreferrer nofollow" class="link-btn">Открыть ↗</a>'
                    )
                elif rec.url:
                    url_cell = f'<span class="text-muted">{html.escape(rec.url)}</span>'
                else:
                    url_cell = '<span class="text-muted">—</span>'

                details_json = (
                    html.escape(json.dumps(rec.details, ensure_ascii=False, indent=2, default=str))
                    if rec.details
                    else ""
                )
                details_cell = (
                    f"<pre class='details-box'>{details_json}</pre>"
                    if details_json
                    else "<span class='text-muted'>Нет данных</span>"
                )
                out.append(
                    f"""
            <tr>
                <td class="col-num">{i}</td>
                <td><strong>{html.escape(rec.source)}</strong><br>
                    <span class="text-muted">{html.escape(rec.title or "")}</span></td>
                <td><span class="badge">{html.escape(rec.category)}</span></td>
                <td><span class="badge status-{html.escape(rec.status.value)}">{html.escape(rec.status.value)}</span></td>
                <td>{url_cell}</td>
                <td>{details_cell}</td>
            </tr>"""
                )
            return "\n".join(out)

        verified = report.get_found_records()
        links = report.get_link_records()
        problems = report.get_problem_records()

        verified_rows = rows(verified) or "<tr><td colspan='6' class='text-center'>Подтверждённых находок нет</td></tr>"
        link_rows = rows(links) or "<tr><td colspan='6' class='text-center'>Нет ссылок</td></tr>"
        problem_rows = rows(problems)

        warnings_html = ""
        if report.warnings or report.error_message:
            items = "".join(f"<li>{html.escape(w)}</li>" for w in report.warnings)
            if report.error_message:
                items += f"<li><strong>Ошибка:</strong> {html.escape(report.error_message)}</li>"
            warnings_html = f'<div class="warnbox"><strong>Ограничения этого отчёта</strong><ul>{items}</ul></div>'

        problems_section = (
            f"""
        <h2>Источники без результата ({len(problems)})</h2>
        <div class="table-container"><table>{_THEAD}<tbody>{problem_rows}</tbody></table></div>"""
            if problems
            else ""
        )

        return f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>OSINT Dossier: {html.escape(report.target)}</title>
<style>
:root {{ --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#c9d1d9; --muted:#8b949e;
        --green:#2ea043; --blue:#58a6ff; --yellow:#d29922; }}
* {{ box-sizing:border-box; margin:0; padding:0; }}
body {{ font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
       background:var(--bg); color:var(--text); line-height:1.6; padding:24px 16px; }}
.container {{ max-width:1200px; margin:0 auto; }}
header {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:24px;
         margin-bottom:24px; display:flex; justify-content:space-between; flex-wrap:wrap; gap:16px; }}
h1 {{ font-size:24px; color:#fff; margin-bottom:4px; }}
h2 {{ font-size:18px; margin:24px 0 12px; color:#fff; }}
.target-pill {{ display:inline-block; background:#238636; color:#fff; padding:2px 10px;
               border-radius:12px; font-weight:bold; font-family:monospace; }}
.stats-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:16px; margin-bottom:16px; }}
.stat-card {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:16px; text-align:center; }}
.stat-card .val {{ font-size:28px; font-weight:bold; color:var(--blue); }}
.stat-card .val.green {{ color:var(--green); }}
.stat-card .label {{ font-size:13px; color:var(--muted); text-transform:uppercase; letter-spacing:.5px; }}
.warnbox {{ background:rgba(210,153,34,.12); border:1px solid var(--yellow); border-radius:8px;
           padding:14px 18px; margin-bottom:20px; }}
.warnbox ul {{ margin-left:18px; }}
.table-container {{ background:var(--card); border:1px solid var(--border); border-radius:8px; overflow-x:auto; }}
table {{ width:100%; border-collapse:collapse; text-align:left; font-size:14px; }}
th {{ background:#1c2128; color:var(--muted); padding:12px 16px; border-bottom:1px solid var(--border); }}
td {{ padding:12px 16px; border-bottom:1px solid var(--border); vertical-align:top; }}
.badge {{ padding:2px 8px; border-radius:6px; font-size:12px; background:#21262d; border:1px solid var(--border); }}
.status-found {{ border-color:var(--green); color:var(--green); }}
.status-external_link, .status-manual_check {{ border-color:var(--blue); color:var(--blue); }}
.status-error, .status-rate_limited {{ border-color:var(--yellow); color:var(--yellow); }}
.link-btn {{ color:var(--blue); text-decoration:none; background:rgba(88,166,255,.1); padding:4px 10px; border-radius:6px; }}
.details-box {{ font-family:monospace; font-size:12px; background:#0d1117; padding:6px 10px;
               border-radius:4px; max-height:140px; overflow:auto; color:var(--muted); }}
.text-muted {{ color:var(--muted); }} .text-center {{ text-align:center; }}
footer {{ margin-top:24px; text-align:center; font-size:12px; color:var(--muted); }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>OSINT Dossier</h1>
      <div>Цель: <span class="target-pill">{html.escape(report.target)}</span> ·
           Тип: <strong>{html.escape(report.target_type.value.upper())}</strong></div>
    </div>
    <div style="text-align:right;font-size:13px;color:var(--muted)">
      Модуль: <code>{html.escape(report.module_name)}</code><br>
      Дата: {generated_at}<br>
      ID: <code>{html.escape(report.scan_id)}</code>
    </div>
  </header>

  <div class="stats-grid">
    <div class="stat-card"><div class="val green">{report.total_found}</div>
      <div class="label">Подтверждено</div></div>
    <div class="stat-card"><div class="val">{report.total_scanned}</div>
      <div class="label">Проверено источников</div></div>
    <div class="stat-card"><div class="val">{len(links)}</div>
      <div class="label">Ссылок для ручной проверки</div></div>
    <div class="stat-card"><div class="val">{report.execution_time_seconds:.2f}s</div>
      <div class="label">Время работы</div></div>
  </div>

  {warnings_html}

  <h2>Подтверждённые находки ({len(verified)})</h2>
  <div class="table-container"><table>{_THEAD}<tbody>{verified_rows}</tbody></table></div>

  <h2>Ссылки для ручной проверки ({len(links)})</h2>
  <p class="text-muted" style="margin-bottom:8px">Эти источники <strong>не проверялись</strong> автоматически.</p>
  <div class="table-container"><table>{_THEAD}<tbody>{link_rows}</tbody></table></div>
  {problems_section}

  <footer>Сгенерировано OSINT Suite v3.0 · Использовать строго в законных целях.</footer>
</div>
</body>
</html>"""


_THEAD = """<thead><tr>
<th style="width:40px">#</th><th>Источник</th><th>Категория</th>
<th>Статус</th><th>Ссылка</th><th>Детали</th></tr></thead>"""
