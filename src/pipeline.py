"""
Scan Pipeline Orchestrator
===========================
Connects all scanning phases (HTTPX → Katana → SSLyze → Nuclei → AI Report),
emits progress callbacks to the Streamlit UI, and handles structured output.

Usage:
    from src.pipeline import ScanPipeline

    def on_progress(step, message, data=None):
        print(f"[{step}] {message}")

    pipeline = ScanPipeline(on_progress=on_progress, api_key="sk-...")
    results = pipeline.run("https://example.com")
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable

from src.config import load_config
from src.logger import get_logger, setup_logger

logger = get_logger("red_team_scanner.pipeline")


class ScanPipeline:
    """
    Orchestrates the full multi-phase web security scan.

    Phases:
      1. HTTPX   - Recon & tech stack identification
      2. Katana  - Web crawling & endpoint discovery
      3. SSLyze  - SSL/TLS certificate & cipher audit
      4. Nuclei  - Vulnerability scanning on all discovered endpoints
      5. AI      - Remediation report generation
    """

    STEPS = ["httpx", "katana", "sslyze", "nuclei", "ai"]

    def __init__(
        self,
        on_progress: Callable[[str, str, Any], None] | None = None,
        api_key: str | None = None,
        provider: str | None = None,
    ) -> None:
        """
        Args:
            on_progress: Callback invoked at each pipeline step.
                         Signature: on_progress(step_name, message, data)
            api_key:     AI provider API key (OpenAI or Claude).
            provider:    "openai" | "claude". Uses config default if None.
        """
        self.cfg = load_config()
        self.on_progress = on_progress or self._default_progress
        self.api_key = api_key
        self.provider = provider

        # Setup logging
        setup_logger(
            log_level=self.cfg.app.log_level,
            log_file=self.cfg.app.log_file,
        )

    def run(self, target: str) -> dict[str, Any]:
        """
        Execute the full scan pipeline on the given target.

        Args:
            target: Target URL (e.g. "https://example.com").

        Returns:
            Aggregated results dict containing all phase outputs and AI report.
        """
        logger.info(f"[Pipeline] ═══ Starting scan: {target} ═══")
        start_time = time.time()

        results: dict[str, Any] = {
            "target": target,
            "httpx": {},
            "katana": {},
            "sslyze": {},
            "nuclei": {},
            "simple_report": "",
            "ai_report": "",
            "scan_duration_sec": 0,
        }

        # ── Phase 1: HTTPX ──────────────────────────────────────────
        self._emit("httpx", "🔍 啟動 HTTPX 偵查掃描…")
        try:
            from src.scanners.httpx import HTTPXScanner
            httpx_scanner = HTTPXScanner()
            results["httpx"] = httpx_scanner.scan(target)
            count = len(results["httpx"].get("results", []))
            self._emit("httpx", f"✅ HTTPX 完成，獲得 {count} 筆 HTTP 回應資料", results["httpx"])
        except Exception as exc:
            self._emit("httpx", f"❌ HTTPX 掃描失敗：{exc}")
            results["httpx"] = {"error": str(exc)}

        # ── Phase 2: Katana ─────────────────────────────────────────
        self._emit("katana", "🕷️ 啟動 Katana 網站爬蟲…")
        try:
            from src.scanners.katana import KatanaScanner
            katana_scanner = KatanaScanner()
            results["katana"] = katana_scanner.crawl(target)
            count = len(results["katana"].get("endpoints", []))
            self._emit("katana", f"✅ Katana 完成，發現 {count} 個端點", results["katana"])
        except Exception as exc:
            self._emit("katana", f"❌ Katana 爬蟲失敗：{exc}")
            results["katana"] = {"error": str(exc)}

        # ── Phase 3: SSLyze ─────────────────────────────────────────
        self._emit("sslyze", "🔐 啟動 SSLyze SSL/TLS 分析…")
        try:
            from src.scanners.sslyze_scanner import SSLyzeScanner
            from urllib.parse import urlparse
            parsed = urlparse(target)
            host = parsed.hostname or target
            port = parsed.port or (443 if parsed.scheme == "https" else 80)

            sslyze_scanner = SSLyzeScanner()
            results["sslyze"] = sslyze_scanner.analyze(host, port)
            self._emit("sslyze", "✅ SSL/TLS 分析完成", results["sslyze"])
        except Exception as exc:
            self._emit("sslyze", f"❌ SSLyze 分析失敗：{exc}")
            results["sslyze"] = {"error": str(exc)}

        # ── Phase 4: Nuclei ─────────────────────────────────────────
        endpoints = results["katana"].get("endpoints", [target])
        if not endpoints:
            endpoints = [target]

        self._emit("nuclei", f"🎯 啟動 Nuclei 漏洞掃描（{len(endpoints)} 個端點）…")
        try:
            from src.scanners.nuclei import NucleiScanner
            nuclei_scanner = NucleiScanner()
            results["nuclei"] = nuclei_scanner.scan(endpoints)
            summary = results["nuclei"].get("summary", {})
            self._emit(
                "nuclei",
                f"✅ Nuclei 完成，漏洞摘要：{summary}",
                results["nuclei"],
            )
        except Exception as exc:
            self._emit("nuclei", f"❌ Nuclei 掃描失敗：{exc}")
            results["nuclei"] = {"error": str(exc)}

        # Record scan duration before report generation
        elapsed = round(time.time() - start_time, 1)
        results["scan_duration_sec"] = elapsed

        # ── Phase 5: Local & AI Reports ─────────────────────────────
        self._emit("report", "📝 生成純 Python 自動化報告 (SimpleReporter)…")
        try:
            from src.reporters import SimpleReporter
            simple_reporter = SimpleReporter()
            results["simple_report"] = simple_reporter.generate(results)
            self._emit("report", "✅ 純 Python 自動化報告生成完成")
        except Exception as exc:
            self._emit("report", f"❌ 純 Python 報告生成失敗：{exc}")
            results["simple_report"] = f"純 Python 報告生成失敗：{exc}"

        if self.api_key:
            self._emit("ai", "🤖 生成 AI 深度安全報告 (AIReporter)…")
            try:
                from src.ai.reporter import AIReporter
                reporter = AIReporter(api_key=self.api_key, provider=self.provider)
                results["ai_report"] = reporter.generate(results)
                self._emit("ai", "✅ AI 報告生成完畢")
            except Exception as exc:
                self._emit("ai", f"❌ AI 報告生成失敗：{exc}")
                results["ai_report"] = f"AI 報告生成失敗：{exc}"

        # ── Final: Save results ─────────────────────────────────────
        output_path = self._save_results(target, results)
        logger.info(f"[Pipeline] ═══ Scan complete in {elapsed}s → {output_path} ═══")
        self._emit("done", f"🏁 掃描完成！耗時 {elapsed} 秒。報告已儲存至 {output_path}")

        return results

    # ── Internal Helpers ─────────────────────────────────────────────

    def _emit(self, step: str, message: str, data: Any = None) -> None:
        """Fire progress callback and log the event."""
        logger.info(f"[Pipeline:{step.upper()}] {message}")
        self.on_progress(step, message, data)

    def _save_results(self, target: str, results: dict[str, Any]) -> Path:
        """Persist scan results to outputs/ directory as JSON and Markdown/HTML/PDF."""
        output_dir = Path(self.cfg.app.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        from urllib.parse import urlparse
        host = urlparse(target).hostname or "unknown"
        timestamp = int(time.time())
        filename = output_dir / f"scan_{host}_{timestamp}.json"

        # Exclude full report strings from JSON
        json_results = {k: v for k, v in results.items() if k not in ("ai_report", "simple_report")}
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(json_results, f, ensure_ascii=False, indent=2)

        from src.report_generator import ReportGenerator
        rg = ReportGenerator()

        # Save Simple Report
        if results.get("simple_report"):
            simple_path = output_dir / f"report_{host}_{timestamp}_simple.md"
            with open(simple_path, "w", encoding="utf-8") as f:
                f.write(results["simple_report"])
            logger.info(f"[Pipeline] Simple report saved → {simple_path}")
            try:
                html_path = rg.md_to_html(simple_path, title=f"資安評估報告(簡易版) - {host}")
                rg.html_to_pdf(html_path)
            except Exception as exc:
                logger.warning(f"[Pipeline] Simple report HTML/PDF conversion skipped: {exc}")

        # Save AI Report if generated
        if results.get("ai_report"):
            ai_path = output_dir / f"report_{host}_{timestamp}.md"
            with open(ai_path, "w", encoding="utf-8") as f:
                f.write(results["ai_report"])
            logger.info(f"[Pipeline] AI report saved → {ai_path}")
            try:
                html_path = rg.md_to_html(ai_path, title=f"資安評估與滲透測試分析報告 - {host}")
                rg.html_to_pdf(html_path)
            except Exception as exc:
                logger.warning(f"[Pipeline] AI report HTML/PDF conversion skipped: {exc}")

        return filename

    @staticmethod
    def _default_progress(step: str, message: str, data: Any = None) -> None:
        print(f"[{step.upper():8s}] {message}")
