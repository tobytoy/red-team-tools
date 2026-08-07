"""
HTTPX Scanner Wrapper
======================
Wraps the ProjectDiscovery `httpx` Go binary.
Performs recon scanning: HTTP status, headers, server info, TLS certificate
details, and technology stack detection.

Usage:
    from src.scanners.httpx import HTTPXScanner
    scanner = HTTPXScanner()
    results = scanner.scan("https://example.com")
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from src.config import load_config, resolve_tool_path
from src.logger import get_logger

logger = get_logger("red_team_scanner.httpx")


class HTTPXScanner:
    """
    Wrapper around the `httpx` CLI binary (ProjectDiscovery).
    Returns parsed JSON scan results for a given target URL.
    """

    def __init__(self) -> None:
        self.cfg = load_config().httpx
        try:
            self.bin_path = resolve_tool_path("httpx")
            logger.info(f"[HTTPX] Binary located at: {self.bin_path}")
        except FileNotFoundError as e:
            logger.error(str(e))
            raise

    def scan(self, target: str) -> dict[str, Any]:
        """
        Run httpx against the target URL and return structured results.

        Args:
            target: Target URL (e.g. "https://example.com").

        Returns:
            dict with keys:
              - raw_lines: list of raw JSON strings from httpx
              - results:   list of parsed dicts (one per URL probed)
              - errors:    any stderr output
        """
        logger.info(f"[HTTPX] Starting recon scan → {target}")

        cmd = [
            self.bin_path,
            "-u", target,
            "-timeout", str(self.cfg.timeout),
            "-threads", str(self.cfg.threads),
            "-retries", str(self.cfg.retries),
            "-title",
            "-tech-detect",
            "-status-code",
            "-content-length",
            "-response-time",
            "-tls-probe",
            "-json",
            "-no-color",
            "-include-response-header", "strict-transport-security,x-frame-options,x-content-type-options,content-security-policy,referrer-policy,x-powered-by,server",
        ]

        if self.cfg.follow_redirects:
            cmd.append("-follow-redirects")

        # Add extra flags from config
        for flag in self.cfg.extra_flags:
            cmd.append(flag)

        logger.debug(f"[HTTPX] Command: {' '.join(cmd)}")

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.cfg.timeout + 30,
            )
        except subprocess.TimeoutExpired:
            logger.error("[HTTPX] Scan timed out.")
            return {"raw_lines": [], "results": [], "errors": "Timeout"}
        except FileNotFoundError:
            logger.error(f"[HTTPX] Binary not found at {self.bin_path}")
            return {"raw_lines": [], "results": [], "errors": "Binary not found"}

        stderr = proc.stderr.strip()
        raw_lines = [line for line in proc.stdout.splitlines() if line.strip()]

        results = []
        for line in raw_lines:
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                logger.warning(f"[HTTPX] Non-JSON line skipped: {line[:80]}")

        if stderr:
            logger.warning(f"[HTTPX] Stderr: {stderr[:300]}")

        logger.info(f"[HTTPX] Scan complete. {len(results)} result(s) returned.")
        return {
            "raw_lines": raw_lines,
            "results": results,
            "errors": stderr,
        }
