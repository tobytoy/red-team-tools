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
        full_html = self._wrap_html_template(html_body, title=title)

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
    size: A4;
    margin: 20mm 15mm 20mm 15mm;
    background-color: #0B0F19;
    @bottom-right {{
      content: counter(page) " / " counter(pages);
      font-family: "Noto Sans TC Local", "Noto Sans TC", "Microsoft JhengHei", "PingFang TC", sans-serif;
      font-size: 9pt;
      color: #64748B;
    }}
    @bottom-left {{
      content: "機密文件 • 資安評估報告";
      font-family: "Noto Sans TC Local", "Noto Sans TC", "Microsoft JhengHei", "PingFang TC", sans-serif;
      font-size: 9pt;
      color: #64748B;
    }}
  }}

  body {{
    font-family: "Noto Sans TC Local", "Noto Sans TC", "Microsoft JhengHei", "PingFang TC", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    color: #CBD5E1;
    line-height: 1.6;
    font-size: 10.5pt;
    background-color: #0B0F19;
    margin: 0;
    padding: 0;
  }}

  h1 {{
    font-size: 18pt;
    color: #00D4FF;
    border-bottom: 2px solid #0284C7;
    padding-bottom: 8px;
    margin-top: 35px;
    margin-bottom: 16px;
    page-break-after: avoid;
  }}

  h2 {{
    font-size: 14pt;
    color: #38BDF8;
    border-bottom: 1px solid rgba(56, 189, 248, 0.2);
    padding-bottom: 4px;
    margin-top: 25px;
    margin-bottom: 12px;
    page-break-after: avoid;
  }}

  h3 {{
    font-size: 12pt;
    color: #F1F5F9;
    margin-top: 20px;
    margin-bottom: 10px;
    page-break-after: avoid;
  }}

  p {{
    margin-top: 0;
    margin-bottom: 12px;
    text-align: justify;
    color: #CBD5E1;
  }}

  code {{
    font-family: "JetBrains Mono", "Courier New", Courier, monospace;
    background-color: #1E293B;
    color: #38BDF8;
    border: 1px solid rgba(56, 189, 248, 0.3);
    padding: 2px 6px;
    border-radius: 4px;
    font-size: 9.5pt;
  }}

  pre {{
    background-color: #0F172A;
    color: #F8FAFC;
    border: 1px solid #1E293B;
    border-left: 4px solid #0EA5E9;
    padding: 12px 16px;
    border-radius: 6px;
    overflow-x: auto;
    font-family: "JetBrains Mono", "Courier New", Courier, monospace;
    font-size: 9pt;
    line-height: 1.4;
    page-break-inside: avoid;
  }}

  pre code {{
    background-color: transparent;
    border: none;
    color: inherit;
    padding: 0;
  }}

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
    background-color: #0284C7;
    color: #FFFFFF;
    font-weight: 600;
    text-align: left;
    padding: 10px 12px;
    border: 1px solid #0284C7;
  }}

  td {{
    padding: 9px 12px;
    border: 1px solid #1E293B;
    vertical-align: top;
    color: #CBD5E1;
  }}

  tr:nth-child(even) {{
    background-color: #162032;
  }}

  blockquote {{
    margin: 16px 0;
    padding: 12px 16px;
    background-color: #131C2E;
    border-left: 4px solid #0EA5E9;
    color: #93C5FD;
    border-radius: 0 6px 6px 0;
  }}

  blockquote p {{
    margin: 0;
    color: #93C5FD;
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
</style>
</head>
<body style="background-color: #0B0F19;">
{content}
</body>
</html>
"""
