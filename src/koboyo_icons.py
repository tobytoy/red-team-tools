"""
Koboyo Icons Module
====================
Provides hand-drawn vector stroke SVG icons from Koboyo Icons (https://koboyo.com/icons)
for security reports and UI components.
"""

from __future__ import annotations

import re
from typing import Any

# Collection of hand-drawn SVG vector stroke icons following Koboyo aesthetic
KOBOYO_SVG_ASSETS: dict[str, str] = {
    # Shield & Security Protection
    "shield": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 '
        '5.16-1.26 9-6.45 9-12V7l-9-5z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>'
    ),
    "shield-check": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 '
        '5.16-1.26 9-6.45 9-12V7l-9-5z"/><path d="M9 12l2 2 4-4"/></svg>'
    ),
    "shield-alert": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 '
        '5.16-1.26 9-6.45 9-12V7l-9-5z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>'
    ),
    # Lock & Confidentiality
    "lock": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>'
        '<path d="M7 11V7a5 5 0 0 1 10 0v4"/><circle cx="12" cy="16" r="1"/></svg>'
    ),
    "key": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-1.5 1.5l-3 3m-5 5A5 5 0 1 1 2 7a5 5 0 0 1 7.5 6.5l5.5 5.5V21h2v-2h2v-2l1.5-1.5"/></svg>'
    ),
    # Vulnerability & Bug
    "bug": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><path d="M12 2v2"/><path d="M8.5 4.5l1.5 2"/>'
        '<path d="M15.5 4.5l-1.5 2"/><rect x="7" y="8" width="10" height="12" rx="5"/>'
        '<path d="M4 11h3"/><path d="M17 11h3"/><path d="M3 16h4"/><path d="M17 16h4"/></svg>'
    ),
    "bug-shield": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L4 6v5c0 5 3.5 9.5 8 11 4.5-1.5 8-6 8-11V6l-8-4z"/>'
        '<path d="M9 12h6"/><path d="M12 9v6"/></svg>'
    ),
    # Server & Tech Stack
    "server": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="8" rx="2"/>'
        '<rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/>'
        '<line x1="6" y1="18" x2="6.01" y2="18"/><line x1="10" y1="6" x2="14" y2="6"/><line x1="10" y1="18" x2="14" y2="18"/></svg>'
    ),
    # Endpoint & Sitemap
    "sitemap": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="3" width="6" height="4" rx="1"/>'
        '<rect x="3" y="17" width="6" height="4" rx="1"/><rect x="15" y="17" width="6" height="4" rx="1"/>'
        '<path d="M12 7v5m0 0H6v5m6-5h6v5"/></svg>'
    ),
    # Methodology & Compass
    "compass": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/>'
        '<polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76"/></svg>'
    ),
    # Executive Summary & Chart
    "chart": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><path d="M18 20V10"/><path d="M12 20V4"/>'
        '<path d="M6 20v-6"/><path d="M3 20h18"/></svg>'
    ),
    # Roadmap & Calendar
    "calendar": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="18" rx="2" ry="2"/>'
        '<line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/>'
        '<path d="M8 14h.01"/><path d="M12 14h.01"/><path d="M16 14h.01"/><path d="M8 18h.01"/><path d="M12 18h.01"/></svg>'
    ),
    # Status Icons
    "check": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>'
        '<polyline points="22 4 12 14.01 9 11.01"/></svg>'
    ),
    "cross": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/>'
        '<line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>'
    ),
    "warning": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>'
        '<line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>'
    ),
    "info": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/>'
        '<line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>'
    ),
    "skull": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"><path d="M12 2C7.5 2 4 5.5 4 10c0 2.5 1.2 4.7 3 6.1V19a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1v-2.9c1.8-1.4 3-3.6 3-6.1 0-4.5-3.5-8-8-8z"/>'
        '<circle cx="9" cy="10" r="1.5"/><circle cx="15" cy="10" r="1.5"/><line x1="10" y1="17" x2="10" y2="20"/><line x1="14" y1="17" x2="14" y2="20"/></svg>'
    )
}


def get_koboyo_svg(
    name: str,
    size: int = 20,
    color: str | None = None,
    extra_class: str = "",
) -> str:
    """
    Get a Koboyo SVG icon by name.

    Args:
        name: Name of the icon in KOBOYO_SVG_ASSETS.
        size: Size in pixels (width and height).
        color: CSS color string (if None, relies on currentColor).
        extra_class: Additional CSS class names.

    Returns:
        Formatted HTML SVG string.
    """
    raw_svg = KOBOYO_SVG_ASSETS.get(name, KOBOYO_SVG_ASSETS["shield"])
    style_attr = f'style="width:{size}px; height:{size}px; display:inline-block; vertical-align:middle;'
    if color:
        style_attr += f' color:{color};'
    style_attr += '"'

    class_str = f'koboyo-icon koboyo-icon-{name} {extra_class}'.strip()
    class_attr = f'class="{class_str}"'

    # Inject style and class into the root <svg> tag
    svg_with_attrs = raw_svg.replace('<svg ', f'<svg {class_attr} {style_attr} ')
    return svg_with_attrs


def enhance_html_with_koboyo_icons(html: str) -> str:
    """
    Post-process HTML content to upgrade text emojis and indicators into Koboyo SVG icons.
    """
    # 1. Title Shield Emoji replacement
    html = re.sub(
        r'<h1>\s*🛡️\s*',
        f'<h1><span class="koboyo-title-icon">{get_koboyo_svg("shield-check", size=26, color="#F59E0B")}</span> ',
        html
    )

    # 2. Section Header Emojis
    section_icon_map = [
        (r'1\.\s*機密聲明', 'lock', '#38BDF8'),
        (r'2\.\s*執行摘要', 'chart', '#38BDF8'),
        (r'3\.\s*測試方法論', 'compass', '#38BDF8'),
        (r'4\.\s*目標基本資訊', 'server', '#38BDF8'),
        (r'5\.\s*Security Headers', 'shield', '#38BDF8'),
        (r'6\.\s*SSL/TLS', 'key', '#38BDF8'),
        (r'7\.\s*端點發現', 'sitemap', '#38BDF8'),
        (r'8\.\s*漏洞詳細清單', 'bug', '#F59E0B'),
        (r'9\.\s*商業風險', 'shield-alert', '#EF4444'),
        (r'10\.\s*優先修復路線圖', 'calendar', '#10B981'),
    ]

    for pattern, icon, color in section_icon_map:
        svg_icon = get_koboyo_svg(icon, size=20, color=color, extra_class="section-icon")
        html = re.sub(
            rf'(<h2>\s*)({pattern})',
            rf'\1<span class="h2-icon-wrap">{svg_icon}</span> \2',
            html
        )

    # 3. Table Status Badges / Emoji replacement
    # Critical badge replacement
    html = re.sub(
        r'🔴\s*(?:<strong>)?\s*(?:Critical|\*\*Critical\*\*)\s*(?:</strong>)?',
        f'<span class="koboyo-badge badge-critical">{get_koboyo_svg("skull", size=14, color="#EF4444")} Critical</span>',
        html,
        flags=re.IGNORECASE
    )

    # High badge replacement
    html = re.sub(
        r'🟠\s*(?:<strong>)?\s*(?:High|\*\*HIGH\*\*|\*\*High\*\*)\s*(?:</strong>)?',
        f'<span class="koboyo-badge badge-high">{get_koboyo_svg("warning", size=14, color="#F97316")} High</span>',
        html,
        flags=re.IGNORECASE
    )

    # Medium badge replacement
    html = re.sub(
        r'🟡\s*(?:<strong>)?\s*(?:Medium|\*\*Medium\*\*)\s*(?:</strong>)?',
        f'<span class="koboyo-badge badge-medium">{get_koboyo_svg("alert", size=14, color="#EAB308")} Medium</span>',
        html,
        flags=re.IGNORECASE
    )

    # Low badge replacement
    html = re.sub(
        r'🔵\s*(?:<strong>)?\s*(?:Low|\*\*Low\*\*)\s*(?:</strong>)?',
        f'<span class="koboyo-badge badge-low">{get_koboyo_svg("info", size=14, color="#3B82F6")} Low</span>',
        html,
        flags=re.IGNORECASE
    )

    # Info badge replacement
    html = re.sub(
        r'ℹ️\s*(?:<strong>)?\s*(?:Info|\*\*Info\*\*)\s*(?:</strong>)?',
        f'<span class="koboyo-badge badge-info">{get_koboyo_svg("info", size=14, color="#64748B")} Info</span>',
        html,
        flags=re.IGNORECASE
    )

    # Pass / Fail Table Cell Statuses
    html = re.sub(
        r'✅\s*已設定',
        f'<span class="koboyo-status status-pass">{get_koboyo_svg("check", size=15, color="#10B981")} 已設定</span>',
        html
    )
    html = re.sub(
        r'❌\s*缺失',
        f'<span class="koboyo-status status-fail">{get_koboyo_svg("cross", size=15, color="#EF4444")} 缺失</span>',
        html
    )
    html = re.sub(
        r'⚠️\s*版本號裸露',
        f'<span class="koboyo-status status-warn">{get_koboyo_svg("warning", size=15, color="#F59E0B")} 版本號裸露</span>',
        html
    )
    html = re.sub(
        r'⚠️\s*明文洩露',
        f'<span class="koboyo-status status-warn">{get_koboyo_svg("warning", size=15, color="#F59E0B")} 明文洩露</span>',
        html
    )
    html = re.sub(
        r'⚠️\s*過期',
        f'<span class="koboyo-status status-warn">{get_koboyo_svg("warning", size=15, color="#F59E0B")} 過期</span>',
        html
    )

    return html
