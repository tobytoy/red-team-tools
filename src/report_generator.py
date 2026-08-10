"""
Report Generator & Formatter
==============================
Converts Markdown security reports into styled HTML and PDF files.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

from src.koboyo_icons import enhance_html_with_koboyo_icons
from src.logger import get_logger

logger = get_logger("red_team_scanner.report_generator")


class ReportGenerator:
    """Generates HTML and PDF versions of security assessment reports."""

    def __init__(self) -> None:
        pass

    def md_to_html(self, md_path: str | Path, title: str = "資安評估與滲透測試分析報告") -> Path:
        """Convert markdown file to styled HTML document."""
        md_file = Path(md_path)
        if not md_file.exists():
            raise FileNotFoundError(f"Markdown report not found: {md_path}")

        with open(md_file, "r", encoding="utf-8") as f:
            md_content = f.read()

        html_body = self._markdown_to_html_simple(md_content)
        enhanced_body = enhance_html_with_koboyo_icons(html_body)
        full_html = self._wrap_html_template(enhanced_body, title=title)

        html_path = md_file.with_suffix(".html")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(full_html)

        logger.info(f"[ReportGenerator] Generated HTML: {html_path}")
        return html_path

    def html_to_pdf(self, html_path: str | Path) -> Path:
        """Convert HTML document to PDF using WeasyPrint via conda toby env if needed."""
        html_file = Path(html_path)
        pdf_path = html_file.with_suffix(".pdf")

        cmd = [
            "conda", "run", "-n", "toby", "weasyprint",
            str(html_file), str(pdf_path)
        ]

        logger.info(f"[ReportGenerator] Converting HTML to PDF: {pdf_path}")
        proc = subprocess.run(cmd, capture_output=True, text=True)

        if proc.returncode != 0:
            logger.error(f"[ReportGenerator] WeasyPrint failed: {proc.stderr}")
            raise RuntimeError(f"PDF generation failed: {proc.stderr}")

        logger.info(f"[ReportGenerator] Generated PDF: {pdf_path}")
        return pdf_path

    def _markdown_to_html_simple(self, md: str) -> str:
        """Simple lightweight markdown to HTML converter with table and code block support."""
        try:
            import markdown
            return markdown.markdown(md, extensions=["tables", "fenced_code", "codehilite"])
        except ImportError:
            # Fallback simple regex converter
            html = md
            # Headers
            html = re.sub(r"^# (.*?)$", r"<h1>\1</h1>", html, flags=re.M)
            html = re.sub(r"^## (.*?)$", r"<h2>\1</h2>", html, flags=re.M)
            html = re.sub(r"^### (.*?)$", r"<h3>\1</h3>", html, flags=re.M)
            # Bold & Inline code
            html = re.sub(r"\*\*(.*?)\*\*", r"<strong>\1</strong>", html)
            html = re.sub(r"`(.*?)`", r"<code>\1</code>", html)
            # Code blocks
            html = re.sub(r"```(.*?)\n(.*?)```", r"<pre><code>\2</code></pre>", html, flags=re.S)
            # Paragraphs
            paragraphs = html.split("\n\n")
            formatted = []
            for p in paragraphs:
                p = p.strip()
                if not p.startswith("<"):
                    formatted.append(f"<p>{p}</p>")
                else:
                    formatted.append(p)
            return "\n".join(formatted)

    def _wrap_html_template(self, content: str, title: str) -> str:
        """Wrap HTML body in professional dark theme report CSS template."""
        pygments_css = ""
        try:
            from pygments.formatters import HtmlFormatter
            pygments_css = HtmlFormatter(style="monokai").get_style_defs(".codehilite")
        except Exception:
            pass

        import base64
        bg_file = Path(__file__).resolve().parent.parent / "assets" / "images" / "report_bg_border.png"
        if not bg_file.exists():
            bg_file = Path(__file__).resolve().parent.parent / "outputs" / "report_bg_border.png"
        bg_data_uri = ""
        if bg_file.exists():
            b64_str = base64.b64encode(bg_file.read_bytes()).decode("utf-8")
            bg_data_uri = f"data:image/png;base64,{b64_str}"

        return f"""<!DOCTYPE html>
<html lang="zh-TW">
<head>
<meta charset="UTF-8">
<title>{title}</title>
<style>
  @font-face {{
    font-family: "Noto Sans TC Local";
    src: url("file:///home/toby/.local/share/fonts/NotoSansTC-Variable.ttf");
  }}

  @page {{
    size: A4 portrait;
    margin: 36mm 28mm 30mm 28mm;
    background-image: url("{bg_data_uri}");
    background-size: 210mm 297mm;
    background-position: -28mm -36mm;
    background-repeat: no-repeat;
    @bottom-right {{
      content: counter(page) " / " counter(pages);
      font-family: "Noto Sans TC Local", "Noto Sans TC", "Microsoft JhengHei", "PingFang TC", sans-serif;
      font-size: 8.5pt;
      color: #94A3B8;
      vertical-align: top;
      padding-top: 4mm;
    }}
    @bottom-left {{
      content: "機密文件 • 資安評估報告";
      font-family: "Noto Sans TC Local", "Noto Sans TC", "Microsoft JhengHei", "PingFang TC", sans-serif;
      font-size: 8.5pt;
      color: #94A3B8;
      vertical-align: top;
      padding-top: 4mm;
    }}
  }}

  body {{
    font-family: "Noto Sans TC Local", "Noto Sans TC", "Microsoft JhengHei", "PingFang TC", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    color: #E2E8F0;
    line-height: 1.6;
    font-size: 10pt;
    background-color: transparent !important;
    margin: 0;
    padding: 0;
  }}

  h1 {{
    font-size: 18pt;
    color: #F59E0B;
    border-bottom: 2px solid #D97706;
    padding-bottom: 8px;
    margin-top: 0;
    margin-bottom: 16px;
    page-break-after: avoid;
  }}

  h2 {{
    font-size: 14pt;
    color: #38BDF8;
    border-bottom: 1px solid rgba(56, 189, 248, 0.25);
    padding-bottom: 4px;
    margin-top: 25px;
    margin-bottom: 12px;
    page-break-after: avoid;
  }}

  h3 {{
    font-size: 12pt;
    color: #F8FAFC;
    margin-top: 20px;
    margin-bottom: 10px;
    page-break-after: avoid;
  }}

  p {{
    margin-top: 0;
    margin-bottom: 12px;
    text-align: justify;
    color: #E2E8F0;
  }}

  code {{
    font-family: "JetBrains Mono", "Courier New", Courier, monospace;
    background-color: #1E293B;
    color: #38BDF8;
    border: 1px solid rgba(56, 189, 248, 0.3);
    padding: 2px 6px;
    border-radius: 4px;
    font-size: 9.5pt;
    white-space: pre-wrap !important;
    word-break: break-all !important;
  }}

  pre, .codehilite pre {{
    background-color: #0B132B !important;
    color: #F8FAFC !important;
    border: 1px solid #1E293B !important;
    border-left: 4px solid #F59E0B !important;
    padding: 12px 16px !important;
    border-radius: 6px !important;
    font-family: "JetBrains Mono", "Courier New", Courier, monospace !important;
    font-size: 9pt !important;
    line-height: 1.4 !important;
    page-break-inside: avoid !important;
    white-space: pre-wrap !important;
    word-break: break-all !important;
    overflow-wrap: break-word !important;
    word-wrap: break-word !important;
  }}

  pre code, .codehilite pre code {{
    background-color: transparent !important;
    border: none !important;
    color: inherit !important;
    padding: 0 !important;
    white-space: pre-wrap !important;
    word-break: break-all !important;
    overflow-wrap: break-word !important;
  }}

  /* Pygments Syntax Highlighting Theme (Monokai Dark) */
  {pygments_css}

  /* Custom Syntax Overrides for Clear Contrast */
  .codehilite .nt {{ color: #F92672 !important; font-weight: bold; }} /* Tag name */
  .codehilite .na {{ color: #A6E22E !important; }}                     /* Attribute */
  .codehilite .s, .codehilite .s1, .codehilite .s2 {{ color: #E6DB74 !important; }} /* String */
  .codehilite .k, .codehilite .kd, .codehilite .kr {{ color: #66D9EF !important; font-weight: bold; }} /* Keyword */
  .codehilite .c, .codehilite .c1, .codehilite .cm {{ color: #75715E !important; font-style: italic; }} /* Comment */
  .codehilite .m, .codehilite .mi, .codehilite .mf {{ color: #AE81FF !important; }} /* Number */
  .codehilite .o {{ color: #F92672 !important; }}                     /* Operator */

  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 16px 0 24px 0;
    font-size: 9.5pt;
    background-color: #0F172A;
    border-radius: 6px;
    overflow: hidden;
    page-break-inside: avoid;
  }}

  th {{
    background-color: #1E293B;
    color: #FBBF24;
    font-weight: 600;
    text-align: left;
    padding: 10px 12px;
    border: 1px solid #334155;
    border-bottom: 2px solid #F59E0B;
  }}

  td {{
    padding: 9px 12px;
    border: 1px solid #1E293B;
    vertical-align: top;
    color: #E2E8F0;
  }}

  tr:nth-child(even) {{
    background-color: #131C2E;
  }}

  blockquote {{
    margin: 16px 0;
    padding: 12px 16px;
    background-color: rgba(30, 41, 59, 0.6);
    border-left: 4px solid #F59E0B;
    color: #FDE68A;
    border-radius: 0 6px 6px 0;
  }}

  blockquote p {{
    margin: 0;
    color: #FDE68A;
  }}

  ul, ol {{
    margin-top: 0;
    margin-bottom: 16px;
    padding-left: 24px;
    color: #CBD5E1;
  }}

  li {{
    margin-bottom: 6px;
  }}

  hr {{
    border: none;
    border-top: 1px solid #1E293B;
    margin: 30px 0;
  }}

  /* Koboyo Icons & Badges Styling */
  .koboyo-icon {{
    display: inline-block;
    vertical-align: middle;
  }}

  .h2-icon-wrap {{
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 28px;
    height: 28px;
    background: rgba(56, 189, 248, 0.12);
    border: 1px solid rgba(56, 189, 248, 0.3);
    border-radius: 6px;
    margin-right: 8px;
  }}

  .koboyo-title-icon {{
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 34px;
    height: 34px;
    background: rgba(245, 158, 11, 0.15);
    border: 1px solid rgba(245, 158, 11, 0.4);
    border-radius: 8px;
    margin-right: 10px;
  }}

  .koboyo-badge {{
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px 8px;
    font-size: 8.5pt;
    font-weight: 700;
    border-radius: 4px;
    letter-spacing: 0.3px;
  }}

  .badge-critical {{
    background-color: rgba(239, 68, 68, 0.18);
    color: #FCA5A5;
    border: 1px solid rgba(239, 68, 68, 0.4);
  }}

  .badge-high {{
    background-color: rgba(249, 115, 22, 0.18);
    color: #FDBA74;
    border: 1px solid rgba(249, 115, 22, 0.4);
  }}

  .badge-medium {{
    background-color: rgba(234, 179, 8, 0.18);
    color: #FDE047;
    border: 1px solid rgba(234, 179, 8, 0.4);
  }}

  .badge-low {{
    background-color: rgba(59, 130, 246, 0.18);
    color: #93C5FD;
    border: 1px solid rgba(59, 130, 246, 0.4);
  }}

  .badge-info {{
    background-color: rgba(100, 116, 139, 0.18);
    color: #CBD5E1;
    border: 1px solid rgba(100, 116, 139, 0.4);
  }}

  .koboyo-status {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-weight: 500;
  }}

  .status-pass {{ color: #34D399; }}
  .status-fail {{ color: #F87171; }}
  .status-warn {{ color: #FBBF24; }}
</style>
</head>
<body style="background-color: #0B0F19;">
{content}
</body>
</html>
"""
