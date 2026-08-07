"""
Katana Crawler Wrapper
=======================
Wraps the ProjectDiscovery `katana` Go binary.
Executes headless/standard web crawling to discover all endpoints,
subpaths, and hidden API routes.

Usage:
    from src.scanners.katana import KatanaScanner
    scanner = KatanaScanner()
    endpoints = scanner.crawl("https://example.com")
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from src.config import load_config, resolve_tool_path
from src.logger import get_logger

logger = get_logger("red_team_scanner.katana")


class KatanaScanner:
    """
    Wrapper around the `katana` CLI binary (ProjectDiscovery).
    Returns a list of discovered endpoint URLs for a given target.
    """

    def __init__(self) -> None:
        self.cfg = load_config().katana
        try:
            self.bin_path = resolve_tool_path("katana")
            logger.info(f"[Katana] Binary located at: {self.bin_path}")
        except FileNotFoundError as e:
            logger.error(str(e))
            raise

    def crawl(self, target: str) -> dict[str, Any]:
        """
        Crawl the target URL and return discovered endpoints.

        Args:
            target: Target URL (e.g. "https://example.com").

        Returns:
            dict with keys:
              - endpoints: sorted list of unique discovered URLs (str)
              - raw_lines: list of raw output lines
              - errors:    any stderr output
        """
        logger.info(f"[Katana] Starting crawl → {target}")

        cmd = [
            self.bin_path,
            "-u", target,
            "-depth", str(self.cfg.depth),
            "-concurrency", str(self.cfg.concurrency),
            "-timeout", str(self.cfg.timeout),
            "-jsonl",
            "-no-color",
            "-silent",
        ]

        if self.cfg.headless:
            cmd.append("-headless")

        if self.cfg.js_crawl:
            cmd.append("-js-crawl")

        for flag in self.cfg.extra_flags:
            cmd.append(flag)

        logger.debug(f"[Katana] Command: {' '.join(cmd)}")

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            logger.error("[Katana] Crawl timed out.")
            return {"endpoints": [], "raw_lines": [], "errors": "Timeout"}
        except FileNotFoundError:
            logger.error(f"[Katana] Binary not found at {self.bin_path}")
            return {"endpoints": [], "raw_lines": [], "errors": "Binary not found"}

        stderr = proc.stderr.strip()
        raw_lines = [line for line in proc.stdout.splitlines() if line.strip()]

        # Katana -json emits JSON objects; plain mode emits bare URLs
        endpoints: list[str] = []
        for line in raw_lines:
            try:
                obj = json.loads(line)
                url = obj.get("request", {}).get("endpoint") or obj.get("endpoint", "")
                if url:
                    endpoints.append(url)
            except json.JSONDecodeError:
                # Plain URL output (non-JSON mode)
                endpoints.append(line.strip())

        endpoints = sorted(set(endpoints))

        if stderr:
            logger.warning(f"[Katana] Stderr: {stderr[:300]}")

        logger.info(f"[Katana] Crawl complete. {len(endpoints)} endpoint(s) discovered.")
        return {
            "endpoints": endpoints,
            "raw_lines": raw_lines,
            "errors": stderr,
        }
