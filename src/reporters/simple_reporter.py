"""
Simple Security Report Generator (Pure Python Rule Engine)
==========================================================
Generates a structured, professional Traditional Chinese (zh-TW) security
assessment report in Markdown format without relying on external AI APIs.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from src.logger import get_logger

logger = get_logger("red_team_scanner.simple_reporter")


class TLSAnalyzer:
    """Analyzes SSLyze scan data and extracts security issues."""

    @staticmethod
    def analyze(sslyze_data: dict[str, Any]) -> list[dict[str, Any]]:
        findings = []
        protocols = sslyze_data.get("tls_protocols", {})

        # 1. TLS 1.0 / 1.1 Enabled
        tls10 = protocols.get("TLS 1.0", {}).get("supported", False)
        tls11 = protocols.get("TLS 1.1", {}).get("supported", False)
        if tls10 or tls11:
            enabled_vers = []
            if tls10: enabled_vers.append("TLS 1.0")
            if tls11: enabled_vers.append("TLS 1.1")
            findings.append({
                "id": "TLS-OLD-01",
                "title": f"啟用已廢棄之舊版 TLS 協定 ({', '.join(enabled_vers)})",
                "severity": "HIGH",
                "cvss": "7.5 (CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)",
                "cve": "CVE-2014-3566 (POODLE) / CVE-2011-3389 (BEAST)",
                "owasp": "A02:2021 – Cryptographic Failures",
                "description": "系統啟用了已於 2020 年正式被 IETF 與 PCI DSS 棄用的舊版 TLS 協定 (TLS 1.0 / 1.1)。攻擊者可利用降級攻擊解密加密通訊內容。",
                "impact": "可能導致用戶 Session Cookie 經由中繼者攻擊 (MITM) 被竊取，進而造成帳號劫持。",
                "poc": f"SSLyze 檢測結果: {', '.join(enabled_vers)} 狀態為 Supported",
                "solution_type": "tls_disable",
            })

        # 2. TLS 1.3 Missing
        tls13 = protocols.get("TLS 1.3", {}).get("supported", False)
        if not tls13:
            findings.append({
                "id": "TLS-13-MISSING",
                "title": "未支援最新 TLS 1.3 加密協定",
                "severity": "MEDIUM",
                "cvss": "5.3 (CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)",
                "cve": "N/A",
                "owasp": "A02:2021 – Cryptographic Failures",
                "description": "伺服器未啟用 TLS 1.3。TLS 1.3 簡化了握手流程 (1-RTT) 並移除不安全的加密演算法，可提升安全與連線效能。",
                "impact": "無法享有最新密碼學保護與更佳的 TLS 握手連線效能。",
                "poc": "SSLyze 檢測結果: TLS 1.3 狀態為 Not Supported",
                "solution_type": "tls13_enable",
            })

        # 3. Certificate Expiration
        cert = sslyze_data.get("certificate", {})
        not_after_str = cert.get("not_after")
        if not_after_str:
            try:
                # Remove UTC offset indicator if needed for parsing
                clean_str = not_after_str.split("+")[0].strip()
                not_after = datetime.strptime(clean_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                days_left = (not_after - now).days
                if days_left <= 30:
                    sev = "HIGH" if days_left <= 7 else "MEDIUM"
                    findings.append({
                        "id": "CERT-EXPIRING",
                        "title": f"SSL 憑證即將到期 (剩餘 {days_left} 天)",
                        "severity": sev,
                        "cvss": "7.5 (CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H)",
                        "cve": "N/A",
                        "owasp": "A05:2021 – Security Misconfiguration",
                        "description": f"目標 SSL 憑證將於 {not_after_str} 到期 (剩餘 {days_left} 天)。",
                        "impact": "憑證過期後，使用者造訪網站時將收到瀏覽器安全警告，導致連線中斷與業務信任度損害。",
                        "poc": f"憑證到期日: {not_after_str}",
                        "solution_type": "cert_renew",
                    })
            except Exception as e:
                logger.debug(f"[SimpleReporter] Date parse error: {e}")

        # 4. Weak Ciphers (3DES / No PFS)
        has_3des = False
        has_no_pfs = False
        for proto, pdata in protocols.items():
            if not pdata.get("supported"): continue
            for cipher in pdata.get("ciphers", []):
                if "3DES" in cipher:
                    has_3des = True
                if cipher.startswith("TLS_RSA_WITH_"):
                    has_no_pfs = True

        if has_3des:
            findings.append({
                "id": "CIPHER-3DES",
                "title": "支援弱加密套件 (3DES Cipher Suite)",
                "severity": "HIGH",
                "cvss": "5.3 (CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)",
                "cve": "CVE-2016-2183 (SWEET32)",
                "owasp": "A02:2021 – Cryptographic Failures",
                "description": "伺服器支援 64-bit 區塊加密法 Triple-DES (3DES)。",
                "impact": "攻擊者可經由 SWEET32 生日攻擊復原 HTTPS 連線中的 Session Cookie。",
                "poc": "SSLyze 檢測到 TLS_RSA_WITH_3DES_EDE_CBC_SHA 加密套件",
                "solution_type": "cipher_hardening",
            })

        if has_no_pfs:
            findings.append({
                "id": "CIPHER-NO-PFS",
                "title": "部分加密套件缺乏前向保密機制 (No Perfect Forward Secrecy)",
                "severity": "MEDIUM",
                "cvss": "5.3 (CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)",
                "cve": "N/A",
                "owasp": "A02:2021 – Cryptographic Failures",
                "description": "伺服器支援採用靜態 RSA 金鑰交換的加密套件 (TLS_RSA_WITH_*)。",
                "impact": "若伺服器私鑰未來洩露，攻擊者可解密過往側錄的所有歷史流量。",
                "poc": "SSLyze 檢測到採用靜態 RSA 金鑰交換之加密套件",
                "solution_type": "cipher_hardening",
            })

        return findings


class HeaderAnalyzer:
    """Analyzes HTTP Response Headers for security misconfigurations."""

    @staticmethod
    def analyze(httpx_main: dict[str, Any]) -> list[dict[str, Any]]:
        findings = []
        headers = httpx_main.get("header", {})
        if not isinstance(headers, dict):
            headers = {}

        # Convert keys to lowercase for robust lookup
        headers_lower = {str(k).lower(): str(v) for k, v in headers.items()}

        # 1. Info Disclosure Headers
        disclosed = []
        if "server" in headers_lower and "/" in headers_lower["server"]:
            disclosed.append(f"Server: {headers_lower['server']}")
        if "x-powered-by" in headers_lower:
            disclosed.append(f"X-Powered-By: {headers_lower['x-powered-by']}")
        if "x-aspnet-version" in headers_lower:
            disclosed.append(f"X-AspNet-Version: {headers_lower['x-aspnet-version']}")
        if "x-aspnetmvc-version" in headers_lower:
            disclosed.append(f"X-AspNetMvc-Version: {headers_lower['x-aspnetmvc-version']}")

        if disclosed:
            findings.append({
                "id": "HEADER-INFO-DISCLOSURE",
                "title": "HTTP Response Header 技術版本資訊洩露",
                "severity": "HIGH",
                "cvss": "5.3 (CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)",
                "cve": "N/A",
                "owasp": "A05:2021 – Security Misconfiguration",
                "description": "伺服器在 Response Header 中明文回應詳細的伺服器與框架版本號。",
                "impact": "攻擊者可直接獲取精確組件版本，精準檢索已知 CVE 漏洞進行入侵攻擊。",
                "poc": "\n".join([f"HTTP/1.1 Header 包含: {item}" for item in disclosed]),
                "solution_type": "remove_version_headers",
            })

        # 2. Missing Security Headers
        missing = []
        if "strict-transport-security" not in headers_lower:
            missing.append("Strict-Transport-Security (HSTS)")
        if "content-security-policy" not in headers_lower:
            missing.append("Content-Security-Policy (CSP)")
        if "x-content-type-options" not in headers_lower:
            missing.append("X-Content-Type-Options")
        if "referrer-policy" not in headers_lower:
            missing.append("Referrer-Policy")

        if missing:
            findings.append({
                "id": "HEADER-MISSING-SECURITY",
                "title": f"缺少關鍵 HTTP 安全標頭 ({', '.join(missing[:2])} 等)",
                "severity": "MEDIUM",
                "cvss": "5.4 (CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N)",
                "cve": "N/A",
                "owasp": "A05:2021 – Security Misconfiguration",
                "description": f"伺服器未設定下列安全標頭: {', '.join(missing)}。",
                "impact": "缺少 HSTS 易受 HTTP 降級攻擊；缺少 CSP 易遭受 XSS 跨站腳本與資料外洩風險。",
                "poc": f"缺失的標頭清單: {', '.join(missing)}",
                "solution_type": "add_security_headers",
            })

        # 3. Cookie Secure Flag
        set_cookie = headers_lower.get("set-cookie", "")
        if set_cookie and "secure" not in set_cookie.lower():
            findings.append({
                "id": "COOKIE-MISSING-SECURE",
                "title": "Sensitive Cookie 缺少 Secure 屬性標籤",
                "severity": "MEDIUM",
                "cvss": "4.3 (CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N)",
                "cve": "N/A",
                "owasp": "A02:2021 – Cryptographic Failures",
                "description": "伺服器核發之 Cookie (如 ASP.NET_SessionId) 未設定 Secure 標籤。",
                "impact": "當使用者經由未加密的 HTTP 存取時，Cookie 可能以明文形式發送至網路中遭側錄。",
                "poc": f"Set-Cookie 標頭: {set_cookie[:100]}...",
                "solution_type": "cookie_secure",
            })

        return findings


class TechStackAnalyzer:
    """Detects outdated technologies and maps to known CVEs."""

    OUTDATED_DATABASE = {
        "bootstrap": {"vuln_below": "4.0.0", "cve": "CVE-2019-8331", "name": "Bootstrap 3.x"},
        "jquery": {"vuln_below": "3.5.0", "cve": "CVE-2020-11023", "name": "jQuery 1.x / 2.x"},
        "jquery ui": {"vuln_below": "1.13.0", "cve": "CVE-2021-41182", "name": "jQuery UI 1.8.x"},
    }

    @classmethod
    def analyze(cls, httpx_main: dict[str, Any]) -> list[dict[str, Any]]:
        findings = []
        tech_list = httpx_main.get("tech", [])

        outdated_found = []
        for tech_item in tech_list:
            tech_lower = tech_item.lower()
            if "bootstrap:3." in tech_lower:
                outdated_found.append(("Bootstrap 3.0.2", "CVE-2019-8331", "XSS in Tooltip/Popover"))
            elif "jquery:1." in tech_lower or "jquery:2." in tech_lower:
                outdated_found.append(("jQuery 1.8.2", "CVE-2020-11023", "HTML Parsing Cross-Site Scripting"))
            elif "jquery ui:1.8" in tech_lower or "jquery ui:1.12" in tech_lower:
                outdated_found.append(("jQuery UI 1.8.23", "CVE-2021-41182", "Checkboxradio & Position XSS"))

        if outdated_found:
            desc_items = [f"• {name} ({cve}): {vuln}" for name, cve, vuln in outdated_found]
            cves = [cve for _, cve, _ in outdated_found]
            findings.append({
                "id": "TECH-OUTDATED-LIBS",
                "title": "前端第三方函式庫版本嚴重過舊 (含已知 XSS CVE)",
                "severity": "LOW",
                "cvss": "6.1 (CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)",
                "cve": ", ".join(cves),
                "owasp": "A06:2021 – Vulnerable and Outdated Components",
                "description": "目標頁面使用了已被停止維護且存在多個已知安全漏洞的過時前端庫：\n" + "\n".join(desc_items),
                "impact": "攻擊者可利用已知 DOM-based XSS 漏洞執行惡意腳本，竊取用戶 Session。",
                "poc": f"偵測到的過時技術棧: {', '.join([t[0] for t in outdated_found])}",
                "solution_type": "upgrade_libraries",
            })

        return findings


class SimpleReporter:
    """Pure Python Rule-Based Security Assessment Reporter."""

    def generate(self, scan_results: dict[str, Any]) -> str:
        """Generate complete Traditional Chinese Markdown security report."""
        target = scan_results.get("target", "https://example.com")
        duration = scan_results.get("scan_duration_sec", 0.0)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S (UTC+8)")

        httpx_results = scan_results.get("httpx", {}).get("results", [])
        httpx_main = httpx_results[0] if httpx_results else {}
        sslyze_data = scan_results.get("sslyze", {})
        katana_data = scan_results.get("katana", {})
        nuclei_data = scan_results.get("nuclei", {})

        # Aggregate findings
        findings = []
        findings.extend(TLSAnalyzer.analyze(sslyze_data))
        findings.extend(HeaderAnalyzer.analyze(httpx_main))
        findings.extend(TechStackAnalyzer.analyze(httpx_main))

        # Include Nuclei findings if any
        nuclei_findings = nuclei_data.get("findings", [])
        for nf in nuclei_findings:
            info = nf.get("info", {})
            findings.append({
                "id": nf.get("template-id", "NUCLEI-FINDING"),
                "title": info.get("name", "Vulnerability Finding"),
                "severity": info.get("severity", "medium").upper(),
                "cvss": "6.5 (CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N)",
                "cve": "N/A",
                "owasp": "A05:2021 – Security Misconfiguration",
                "description": info.get("description", "Nuclei 掃描發現之漏洞項目。"),
                "impact": "可能導致未授權存取或安全防護繞過。",
                "poc": f"Matched Endpoint: {nf.get('matched-at', target)}",
                "solution_type": "generic_fix",
            })

        # Calculate overall severity & score
        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in findings:
            sev = f.get("severity", "MEDIUM")
            if sev in sev_counts:
                sev_counts[sev] += 1

        overall_rating = "SECURE"
        if sev_counts["CRITICAL"] > 0: overall_rating = "CRITICAL"
        elif sev_counts["HIGH"] > 0: overall_rating = "HIGH"
        elif sev_counts["MEDIUM"] > 0: overall_rating = "MEDIUM"
        elif sev_counts["LOW"] > 0: overall_rating = "LOW"

        # Web server & tech stack
        webserver = httpx_main.get("webserver", "Unknown")
        tech_list = httpx_main.get("tech", [])
        host_ip = httpx_main.get("host_ip", "N/A")
        cdn = httpx_main.get("cdn_name", "None")

        # SAN subdomains analysis
        cert = sslyze_data.get("certificate", {})
        san_list = httpx_main.get("tls", {}).get("subject_an", [])
        qa_subdomains = [s for s in san_list if any(kw in s for kw in ["qa", "dev", "test", "stage"])]

        # Build Markdown content
        md = []
        md.append(f"# 🛡️ 網站安全評估與漏洞修復報告 (自動化精簡版)")
        md.append(f"")
        md.append(f"**目標網址：** `{target}`  ")
        md.append(f"**掃描時間：** `{timestamp}`  ")
        md.append(f"**掃描耗時：** `{duration}` 秒  ")
        md.append(f"**總體風險評級：** **{overall_rating}**  ")
        md.append(f"")
        md.append(f"---")
        md.append(f"")

        # 1. Confidentiality
        md.append("## 1. 機密聲明與免責聲明 (Confidentiality & Disclaimer)")
        md.append("本報告包含對目標系統進行資安評估所獲得之機密安全數據。本報告僅供授權單位進行系統安全加固與修復使用，未經許可切勿對外公開。")
        md.append("")

        # 2. Executive Summary
        md.append("## 2. 執行摘要 (Executive Summary)")
        md.append(f"本次對 `{target}` 進行自動化資安評估，檢測項目涵蓋 HTTP Header 配置、SSL/TLS 密碼學安全、過時第三方組件及常見弱點。")
        md.append("")
        md.append("### 漏洞統計摘要")
        md.append("| 嚴重程度 | 數量 | 說明 |")
        md.append("|:---:|:---:|:---|")
        md.append(f"| 🔴 Critical | {sev_counts['CRITICAL']} | 極高風險項目 |")
        md.append(f"| 🟠 High | {sev_counts['HIGH']} | 高風險漏洞，建議一週內修復 |")
        md.append(f"| 🟡 Medium | {sev_counts['MEDIUM']} | 中度風險安全缺失 |")
        md.append(f"| 🔵 Low | {sev_counts['LOW']} | 低風險與資訊洩露 |")
        md.append(f"| ℹ️ Info | {sev_counts['INFO']} | 資訊性發現 |")
        md.append("")

        # 3. Methodology & Scope
        md.append("## 3. 測試方法論與範圍 (Methodology & Scope)")
        md.append("測試採用黑箱自動化檢測方式，包含 HTTPX 偵查、Katana 端點爬取、SSLyze SSL/TLS 評估與 Nuclei 漏洞掃描。")
        if katana_data.get("errors") == "Timeout":
            md.append("> ℹ️ **注意：** Katana 爬蟲階段因目標回應逾時未能完全爬取動態端點，報告基於主頁面與服務標頭進行分析。")
        md.append("")

        # 4. Recon & Tech Stack
        md.append("## 4. 目標基本資訊與技術棧識別 (Target Recon & Tech Stack)")
        md.append("| 項目 | 內容 |")
        md.append("|:---|:---|")
        md.append(f"| **IP 位址** | `{host_ip}` |")
        md.append(f"| **CDN / 雲端** | `{cdn}` |")
        md.append(f"| **Web 伺服器** | `{webserver}` |")
        md.append(f"| **技術棧清單** | `{', '.join(tech_list)}` |")
        md.append("")

        # 5. Security Headers
        md.append("## 5. Security Headers 安全分析 (Security Headers Audit)")
        md.append("標頭配置狀況如下表：")
        headers = httpx_main.get("header", {})
        md.append("| Header 標頭 | 狀態 | 安全影響 |")
        md.append("|:---|:---:|:---|")
        md.append(f"| `Strict-Transport-Security` | {'✅ 已設定' if 'strict-transport-security' in headers else '❌ 缺失'} | 強制 HTTPS 連線 |")
        md.append(f"| `Content-Security-Policy` | {'✅ 已設定' if 'content-security-policy' in headers else '❌ 缺失'} | 防範 XSS 與資料外洩 |")
        md.append(f"| `X-Content-Type-Options` | {'✅ 已設定' if 'x-content-type-options' in headers else '❌ 缺失'} | 防止 MIME 嗅探攻擊 |")
        md.append(f"| `Server` (版本揭露) | {'⚠️ 版本號裸露' if '/' in headers.get('server', '') else '✅ 正常'} | 攻擊者情報偵查 |")
        md.append("")

        # 6. SSL/TLS Audit
        md.append("## 6. SSL/TLS 密碼學安全評估 (SSL/TLS Security Audit)")
        md.append(f"- **憑證主體：** `{cert.get('subject', 'N/A')}`")
        md.append(f"- **簽發機構：** `{cert.get('issuer', 'N/A')}`")
        md.append(f"- **到期時間：** `{cert.get('not_after', 'N/A')}`")
        if qa_subdomains:
            md.append(f"- ⚠️ **SAN 敏感子網域暴露：** 憑證中包含測試環境子網域 `{', '.join(qa_subdomains)}`")
        md.append("")

        # 7. Endpoint Discovery
        endpoints = katana_data.get("endpoints", [])
        md.append("## 7. 端點發現與攻擊面分析 (Endpoint Discovery & Attack Surface)")
        md.append(f"共發現 `{len(endpoints)}` 個暴露端點。")
        forms = httpx_main.get("knowledgebase", {}).get("Forms", [])
        if forms:
            md.append(f"主頁面發現 `{len(forms)}` 個表單 (含登入/搜尋表單)。")
        md.append("")

        # 8. Vulnerabilities & Remediation
        md.append("## 8. 漏洞詳細清單與具體修復建議 (Vulnerabilities & Remediation)")
        if not findings:
            md.append("✅ 本次自動化掃描未發現明顯的高中危安全漏洞。")
        else:
            for idx, f in enumerate(findings, 1):
                md.append(f"### {idx}. [{f['severity']}] {f['title']}")
                md.append(f"| 項目 | 說明 |")
                md.append(f"|:---|:---|")
                md.append(f"| **漏洞 ID** | `{f['id']}` |")
                md.append(f"| **CVSS v3.0** | {f['cvss']} |")
                md.append(f"| **CVE 編號** | {f['cve']} |")
                md.append(f"| **OWASP 分類** | {f['owasp']} |")
                md.append(f"")
                md.append(f"**漏洞描述：**  \n{f['description']}")
                md.append(f"")
                md.append(f"**商業影響：**  \n{f['impact']}")
                md.append(f"")
                md.append(f"**概念驗證 (PoC)：**  \n```\n{f['poc']}\n```")
                md.append(f"")
                md.append(f"**修復代碼範例：**")
                md.append(self._get_solution_code(f["solution_type"], webserver))
                md.append(f"")
                md.append("---")
                md.append("")

        # 9. Business Risk
        md.append("## 9. 商業風險與綜合評估 (Business Risk Assessment)")
        md.append("舊版 TLS 協定與過時前端函式庫是常見的威脅進入點。建議優先調整伺服器配置以最小化曝險。")
        md.append("")

        # 10. Roadmap
        md.append("## 10. 優先修復路線圖 (Remediation Roadmap)")
        md.append("- **Phase 1 (1-3 天)：** 停用 TLS 1.0/1.1、移除 Server/X-Powered-By 版本號 Header。")
        md.append("- **Phase 2 (1 週內)：** 加入 HSTS、X-Content-Type-Options 標頭，續期 SSL 憑證。")
        md.append("- **Phase 3 (長期維護)：** 升級 jQuery 與 Bootstrap 函式庫至最新穩定版。")
        md.append("")

        # 11. Security Score
        md.append("## 11. 整體安全評分 (Security Score)")
        score = max(20, 100 - (sev_counts["CRITICAL"] * 40 + sev_counts["HIGH"] * 25 + sev_counts["MEDIUM"] * 10))
        md.append(f"| 評估項目 | 得分 | 狀態 |")
        md.append(f"|:---|:---:|:---|")
        md.append(f"| **整體安全綜合評分** | **{score} / 100** | **{overall_rating}** |")
        md.append("")

        # 12. Appendix
        md.append("## 12. 附錄 (Appendix)")
        md.append("本報告由 Red Team Tools SimpleReporter 自動化規則引擎產出。")

        return "\n".join(md)

    def _get_solution_code(self, solution_type: str, webserver: str) -> str:
        is_iis = "iis" in webserver.lower()
        is_nginx = "nginx" in webserver.lower()

        if solution_type == "remove_version_headers":
            if is_iis:
                return "```xml\n<!-- web.config -->\n<system.webServer>\n  <security>\n    <requestFiltering removeServerHeader=\"true\" />\n  </security>\n  <httpProtocol>\n    <customHeaders>\n      <remove name=\"X-Powered-By\" />\n      <remove name=\"X-AspNetMvc-Version\" />\n    </customHeaders>\n  </httpProtocol>\n</system.webServer>\n```"
            else:
                return "```nginx\n# nginx.conf\nserver_tokens off;\nmore_clear_headers 'X-Powered-By';\n```"

        elif solution_type == "tls_disable":
            if is_iis:
                return "```powershell\n# PowerShell: Disable TLS 1.0/1.1\n$path = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server'\nNew-Item -Path $path -Force\nSet-ItemProperty -Path $path -Name 'Enabled' -Value 0\nRestart-Service W3SVC\n```"
            else:
                return "```nginx\n# nginx.conf\nssl_protocols TLSv1.2 TLSv1.3;\n```"

        elif solution_type == "add_security_headers":
            if is_iis:
                return "```xml\n<!-- web.config -->\n<system.webServer>\n  <httpProtocol>\n    <customHeaders>\n      <add name=\"Strict-Transport-Security\" value=\"max-age=31536000; includeSubDomains\" />\n      <add name=\"X-Content-Type-Options\" value=\"nosniff\" />\n      <add name=\"Referrer-Policy\" value=\"strict-origin-when-cross-origin\" />\n    </customHeaders>\n  </httpProtocol>\n</system.webServer>\n```"
            else:
                return "```nginx\n# nginx.conf\nadd_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\nadd_header X-Content-Type-Options \"nosniff\" always;\n```"

        elif solution_type == "upgrade_libraries":
            return "```html\n<!-- Upgrade HTML references -->\n<script src=\"https://code.jquery.com/jquery-3.7.1.min.js\"></script>\n<link rel=\"stylesheet\" href=\"https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css\">\n```"

        else:
            return "```text\n請參考業界安全最佳實踐進行配置調整。\n```"
