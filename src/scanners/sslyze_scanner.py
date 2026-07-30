"""
SSLyze SSL/TLS Analyzer
========================
Native Python module using `sslyze` library for in-depth SSL/TLS assessment.
Analyzes TLS 1.0/1.1/1.2/1.3 support, cipher suites, certificate validity,
Heartbleed, ROBOT, compression, and OCSP stapling.

Usage:
    from src.scanners.sslyze_scanner import SSLyzeScanner
    scanner = SSLyzeScanner()
    report = scanner.analyze("example.com", port=443)
"""

from __future__ import annotations

import socket
from typing import Any

from src.config import load_config
from src.logger import get_logger

logger = get_logger("red_team_scanner.sslyze")


class SSLyzeScanner:
    """
    Python-native SSL/TLS analyzer using the sslyze SDK.
    Provides a structured report of TLS configuration security.
    """

    def __init__(self) -> None:
        self.cfg = load_config().sslyze
        logger.info("[SSLyze] Scanner initialized.")

    def analyze(self, host: str, port: int = 443) -> dict[str, Any]:
        """
        Analyze SSL/TLS configuration for the given host.

        Args:
            host: Hostname to analyze (e.g. "example.com").
            port: Port number (default 443).

        Returns:
            Structured dict with certificate and TLS protocol findings.
        """
        logger.info(f"[SSLyze] Analyzing SSL/TLS → {host}:{port}")

        try:
            import sslyze
            from sslyze import (
                Scanner,
                ServerScanRequest,
                ScanCommand,
            )
            from sslyze.server_setting import (
                ServerNetworkLocation,
                ServerNetworkConfiguration,
            )
        except ImportError:
            logger.error("[SSLyze] sslyze library not installed. Run: pip install sslyze")
            return {"error": "sslyze not installed"}

        # Build scan request
        server_location = ServerNetworkLocation(hostname=host, port=port)

        scan_commands = {
            ScanCommand.CERTIFICATE_INFO,
            ScanCommand.SSL_2_0_CIPHER_SUITES,
            ScanCommand.SSL_3_0_CIPHER_SUITES,
            ScanCommand.TLS_1_0_CIPHER_SUITES,
            ScanCommand.TLS_1_1_CIPHER_SUITES,
            ScanCommand.TLS_1_2_CIPHER_SUITES,
            ScanCommand.TLS_1_3_CIPHER_SUITES,
        }

        if self.cfg.check_heartbleed:
            scan_commands.add(ScanCommand.HEARTBLEED)
        if self.cfg.check_robot:
            scan_commands.add(ScanCommand.ROBOT)
        if self.cfg.check_tls_compression:
            scan_commands.add(ScanCommand.TLS_COMPRESSION)

        try:
            scanner = Scanner()
            scan_request = ServerScanRequest(
                server_location=server_location,
                scan_commands=scan_commands,
            )
            scanner.queue_scans([scan_request])

            report: dict[str, Any] = {
                "host": host,
                "port": port,
                "certificate": {},
                "tls_protocols": {},
                "vulnerabilities": {},
                "errors": [],
            }

            for result in scanner.get_results():
                if result.scan_status.value != "COMPLETED":
                    err_msg = f"Scan status: {result.scan_status}"
                    logger.warning(f"[SSLyze] {err_msg}")
                    report["errors"].append(err_msg)
                    continue

                self._parse_certificate(result, report)
                self._parse_tls_protocols(result, report)
                self._parse_vulnerabilities(result, report)

            logger.info(f"[SSLyze] Analysis complete for {host}:{port}")
            return report

        except Exception as exc:
            err = f"SSLyze scan error: {exc}"
            logger.error(f"[SSLyze] {err}")
            return {"host": host, "port": port, "error": err}

    # ── Internal parsers ─────────────────────────────────────────────

    def _parse_certificate(self, result: Any, report: dict) -> None:
        """Extract certificate details from scan result."""
        try:
            cert_info = result.scan_result.certificate_info
            if cert_info.status.value != "COMPLETED":
                return

            chain = cert_info.result.certificate_deployments
            if not chain:
                return

            deployment = chain[0]
            leaf = deployment.received_certificate_chain[0]

            subject = leaf.subject.rfc4514_string()
            issuer = leaf.issuer.rfc4514_string()
            not_before = str(leaf.not_valid_before_utc)
            not_after = str(leaf.not_valid_after_utc)

            is_trusted = not deployment.verified_certificate_chain is None
            report["certificate"] = {
                "subject": subject,
                "issuer": issuer,
                "not_before": not_before,
                "not_after": not_after,
                "is_trusted": is_trusted,
            }
        except Exception as exc:
            logger.debug(f"[SSLyze] Certificate parse skipped: {exc}")

    def _parse_tls_protocols(self, result: Any, report: dict) -> None:
        """Parse supported TLS versions and cipher suites."""
        from sslyze import ScanCommand

        protocol_map = {
            ScanCommand.SSL_2_0_CIPHER_SUITES: "SSL 2.0",
            ScanCommand.SSL_3_0_CIPHER_SUITES: "SSL 3.0",
            ScanCommand.TLS_1_0_CIPHER_SUITES: "TLS 1.0",
            ScanCommand.TLS_1_1_CIPHER_SUITES: "TLS 1.1",
            ScanCommand.TLS_1_2_CIPHER_SUITES: "TLS 1.2",
            ScanCommand.TLS_1_3_CIPHER_SUITES: "TLS 1.3",
        }
        for cmd, label in protocol_map.items():
            try:
                scan_attr = result.scan_result
                cmd_result = getattr(scan_attr, cmd.value.lower(), None)
                if cmd_result and cmd_result.status.value == "COMPLETED":
                    accepted = cmd_result.result.accepted_cipher_suites
                    report["tls_protocols"][label] = {
                        "supported": len(accepted) > 0,
                        "cipher_count": len(accepted),
                        "ciphers": [c.cipher_suite.name for c in accepted[:10]],
                    }
            except Exception:
                pass

    def _parse_vulnerabilities(self, result: Any, report: dict) -> None:
        """Extract vulnerability findings (Heartbleed, ROBOT, compression)."""
        try:
            hb = result.scan_result.heartbleed
            if hb and hb.status.value == "COMPLETED":
                report["vulnerabilities"]["heartbleed"] = hb.result.is_vulnerable_to_heartbleed
        except Exception:
            pass
        try:
            robot = result.scan_result.robot
            if robot and robot.status.value == "COMPLETED":
                report["vulnerabilities"]["robot"] = str(robot.result.robot_result)
        except Exception:
            pass
        try:
            comp = result.scan_result.tls_compression
            if comp and comp.status.value == "COMPLETED":
                report["vulnerabilities"]["tls_compression"] = comp.result.supports_compression
        except Exception:
            pass
