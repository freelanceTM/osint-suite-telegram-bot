import html
import json
from datetime import datetime
from typing import Optional
from core.models import ScanReport, RecordStatus, TargetType


class ReportFormatter:
    @staticmethod
    def format_telegram_markdown(report: ScanReport, max_records: int = 15) -> str:
        """
        Formats the report for a Telegram message (respecting character limits).
        """
        found_records = report.get_found_records()
        
        type_emojis = {
            TargetType.USERNAME: "👤",
            TargetType.EMAIL: "📧",
            TargetType.DOMAIN: "🌐",
            TargetType.IP: "🖥️",
            TargetType.PHONE: "📱",
            TargetType.GOOGLE: "🎯",
        }
        emoji = type_emojis.get(report.target_type, "🔍")

        lines = [
            f"{emoji} *OSINT Отчет:* `{report.target}`",
            f"⚡ *Модуль:* `{report.module_name}` | ⏱ *Время:* `{report.execution_time_seconds:.2f}с`",
            f"📊 *Найдено:* `{report.total_found}` из `{report.total_scanned}` проверенных\n"
        ]

        if report.error_message:
            lines.append(f"⚠️ *Ошибка:* {report.error_message}\n")

        if not found_records:
            lines.append("❌ *Совпадений в открытых источниках не обнаружено.*")
            return "\n".join(lines)

        lines.append("📌 *Найденные профили / ресурсы:*")
        for i, rec in enumerate(found_records[:max_records], 1):
            source_bold = f"*{rec.source}*"
            if rec.url:
                lines.append(f"{i}. {source_bold}: [Перейти]({rec.url})")
            else:
                extra = f" ({rec.title})" if rec.title else ""
                lines.append(f"{i}. {source_bold}{extra}")
            
            # Additional details if available
            if rec.details:
                detail_snippets = []
                for k, v in list(rec.details.items())[:3]:
                    if v and not str(v).startswith("http"):
                        detail_snippets.append(f"`{k}`: {v}")
                if detail_snippets:
                    lines.append(f"   └ " + " | ".join(detail_snippets))

        if len(found_records) > max_records:
            remaining = len(found_records) - max_records
            lines.append(f"\n_...и ещё {remaining} результатов (см. прикрепленный HTML-досье отчет)._")

        lines.append("\n🛡 *OSINT Suite v2.0* | _Конфиденциально_")
        return "\n".join(lines)

    @staticmethod
    def generate_html_dossier(report: ScanReport) -> str:
        """
        Generates a standalone, responsive, dark-themed HTML dossier for offline viewing.
        """
        found_records = report.get_found_records()
        generated_at = report.start_time.strftime("%Y-%m-%d %H:%M:%S UTC")

        rows_html = []
        for i, rec in enumerate(found_records, 1):
            url_cell = f'<a href="{html.escape(rec.url)}" target="_blank" class="link-btn">Открыть ↗</a>' if rec.url else '<span class="text-muted">—</span>'
            details_json = html.escape(json.dumps(rec.details, ensure_ascii=False, indent=2)) if rec.details else ""
            details_cell = f"<pre class='details-box'>{details_json}</pre>" if details_json else "<span class='text-muted'>Нет данных</span>"
            
            row = f"""
            <tr>
                <td class="col-num">{i}</td>
                <td class="col-source"><strong>{html.escape(rec.source)}</strong></td>
                <td class="col-cat"><span class="badge badge-cat">{html.escape(rec.category)}</span></td>
                <td class="col-url">{url_cell}</td>
                <td class="col-details">{details_cell}</td>
            </tr>
            """
            rows_html.append(row)

        all_rows = "\n".join(rows_html) if rows_html else "<tr><td colspan='5' class='text-center'>Совпадений не обнаружено</td></tr>"

        html_template = f"""<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OSINT Dossier: {html.escape(report.target)}</title>
    <style>
        :root {{
            --bg-color: #0d1117;
            --card-bg: #161b22;
            --border-color: #30363d;
            --text-primary: #c9d1d9;
            --text-muted: #8b949e;
            --accent-green: #2ea043;
            --accent-blue: #58a6ff;
            --accent-cyan: #39c5bb;
            --badge-bg: #21262d;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-primary);
            line-height: 1.6;
            padding: 24px 16px;
        }}
        .container {{
            max-width: 1100px;
            margin: 0 auto;
        }}
        header {{
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 24px;
            margin-bottom: 24px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 16px;
        }}
        .header-title h1 {{
            font-size: 24px;
            color: #fff;
            margin-bottom: 4px;
        }}
        .header-title .target-pill {{
            display: inline-block;
            background: #238636;
            color: #fff;
            padding: 2px 10px;
            border-radius: 12px;
            font-weight: bold;
            font-family: monospace;
        }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }}
        .stat-card {{
            background: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 16px;
            text-align: center;
        }}
        .stat-card .val {{
            font-size: 28px;
            font-weight: bold;
            color: var(--accent-blue);
        }}
        .stat-card .val.green {{ color: var(--accent-green); }}
        .stat-card .label {{
            font-size: 13px;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        .table-container {{
            background: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            overflow-x: auto;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            text-align: left;
            font-size: 14px;
        }}
        th {{
            background: #1c2128;
            color: var(--text-muted);
            padding: 12px 16px;
            border-bottom: 1px solid var(--border-color);
            font-weight: 600;
        }}
        td {{
            padding: 12px 16px;
            border-bottom: 1px solid var(--border-color);
            vertical-align: top;
        }}
        tr:hover {{
            background: rgba(255,255,255,0.02);
        }}
        .badge {{
            padding: 2px 8px;
            border-radius: 6px;
            font-size: 12px;
            background: var(--badge-bg);
            border: 1px solid var(--border-color);
        }}
        .link-btn {{
            color: var(--accent-blue);
            text-decoration: none;
            font-weight: 500;
            background: rgba(88, 166, 255, 0.1);
            padding: 4px 10px;
            border-radius: 6px;
            display: inline-block;
            transition: 0.2s;
        }}
        .link-btn:hover {{
            background: rgba(88, 166, 255, 0.25);
            text-decoration: underline;
        }}
        .details-box {{
            font-family: monospace;
            font-size: 12px;
            background: #0d1117;
            padding: 6px 10px;
            border-radius: 4px;
            max-height: 120px;
            overflow-y: auto;
            color: #8b949e;
        }}
        .text-muted {{ color: var(--text-muted); }}
        .text-center {{ text-align: center; }}
        footer {{
            margin-top: 24px;
            text-align: center;
            font-size: 12px;
            color: var(--text-muted);
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="header-title">
                <h1>OSINT Dossier Report</h1>
                <div>Цель: <span class="target-pill">{html.escape(report.target)}</span> &bull; Тип: <strong>{report.target_type.value.upper()}</strong></div>
            </div>
            <div style="text-align: right; font-size: 13px; color: var(--text-muted);">
                Модуль: <code>{html.escape(report.module_name)}</code><br>
                Дата: {generated_at}
            </div>
        </header>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="val green">{report.total_found}</div>
                <div class="label">Найдено совпадений</div>
            </div>
            <div class="stat-card">
                <div class="val">{report.total_scanned}</div>
                <div class="label">Проверено источников</div>
            </div>
            <div class="stat-card">
                <div class="val">{report.execution_time_seconds:.2f}s</div>
                <div class="label">Время работы</div>
            </div>
        </div>

        <div class="table-container">
            <table>
                <thead>
                    <tr>
                        <th style="width: 40px;">#</th>
                        <th>Источник / Сервис</th>
                        <th>Категория</th>
                        <th>Ссылка</th>
                        <th>Детали и метаданные</th>
                    </tr>
                </thead>
                <tbody>
                    {all_rows}
                </tbody>
            </table>
        </div>

        <footer>
            Сгенерировано платформой <strong>OSINT Suite v2.0</strong>. Использовать строго в законных целях.
        </footer>
    </div>
</body>
</html>"""
        return html_template
