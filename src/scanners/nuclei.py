"""
Nuclei Scanner Wrapper
=======================
Wraps the ProjectDiscovery `nuclei` v3 Go binary.
Executes targeted vulnerability scans on discovered URLs using Nuclei templates.

Usage:
    from src.scanners.nuclei import NucleiScanner
    scanner = NucleiScanner()
    findings = scanner.scan(["https://example.com", "https://example.com/api"])
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from src.config import load_config, resolve_tool_path
from src.logger import get_logger

logger = get_logger("red_team_scanner.nuclei")


class NucleiScanner:
    """
    Wrapper around the `nuclei` v3 CLI binary (ProjectDiscovery).
    Accepts a list of target URLs and returns structured vulnerability findings.
    """

    def __init__(self) -> None:
        self.cfg = load_config().nuclei
        try:
            self.bin_path = resolve_tool_path("nuclei")
            logger.info(f"[Nuclei] Binary located at: {self.bin_path}")
        except FileNotFoundError as e:
            logger.error(str(e))
            raise

    def scan(self, targets: list[str]) -> dict[str, Any]:
        """
        Run nuclei against a list of target URLs.

        Args:
            targets: List of URLs to scan (output from Katana crawler).

        Returns:
            dict with keys:
              - findings:   list of parsed vulnerability dicts
              - raw_lines:  raw JSON output lines
              - summary:    counts by severity
              - errors:     stderr output
        """
        if not targets:
            logger.warning("[Nuclei] No targets provided. Skipping scan.")
            return {"findings": [], "raw_lines": [], "summary": {}, "errors": "No targets"}

        logger.info(f"[Nuclei] Starting vulnerability scan on {len(targets)} endpoint(s).")

        # Write targets to temp file
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False, prefix="nuclei_targets_"
        ) as f:
            f.write("\n".join(targets))
            targets_file = f.name

        severity_str = ",".join(self.cfg.severity)

        cmd = [
            self.bin_path,
            "-l", targets_file,
            "-rate-limit", str(self.cfg.rate_limit),
            "-concurrency", str(self.cfg.concurrency),
            "-timeout", str(self.cfg.timeout),
            "-severity", severity_str,
            "-jsonl",
            "-no-color",
            "-silent",
        ]

        if self.cfg.get("templates"):
            cmd += ["-t", self.cfg.templates]

        for flag in self.cfg.extra_flags:
            cmd.append(flag)

        logger.debug(f"[Nuclei] Command: {' '.join(cmd)}")

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600,
            )
        except subprocess.TimeoutExpired:
            logger.error("[Nuclei] Scan timed out.")
            return {"findings": [], "raw_lines": [], "summary": {}, "errors": "Timeout"}
        except FileNotFoundError:
            logger.error(f"[Nuclei] Binary not found at {self.bin_path}")
            return {"findings": [], "raw_lines": [], "summary": {}, "errors": "Binary not found"}
        finally:
            Path(targets_file).unlink(missing_ok=True)

        stderr = proc.stderr.strip()
        raw_lines = [line for line in proc.stdout.splitlines() if line.strip()]

        findings = []
        for line in raw_lines:
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                logger.warning(f"[Nuclei] Non-JSON line skipped: {line[:80]}")

        # Build severity summary
        summary: dict[str, int] = {}
        for f in findings:
            sev = f.get("info", {}).get("severity", "unknown").lower()
            summary[sev] = summary.get(sev, 0) + 1

        if stderr:
            logger.warning(f"[Nuclei] Stderr: {stderr[:500]}")

        logger.info(
            f"[Nuclei] Scan complete. {len(findings)} finding(s). Summary: {summary}"
        )
        return {
            "findings": findings,
            "raw_lines": raw_lines,
            "summary": summary,
            "errors": stderr,
        }
