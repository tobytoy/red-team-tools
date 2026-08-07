"""
AI Remediation Reporter
========================
Consolidates scanner outputs (HTTPX, Katana, SSLyze, Nuclei) into a structured
JSON prompt and interfaces with OpenAI or Anthropic Claude to generate a
Traditional Chinese (zh-TW) professional vulnerability remediation report.

Usage:
    from src.ai.reporter import AIReporter
    reporter = AIReporter(api_key="sk-...", provider="openai")
    report = reporter.generate(scan_results)
"""

from __future__ import annotations

import json
import os
from typing import Any

from src.config import load_config
from src.logger import get_logger

logger = get_logger("red_team_scanner.ai_reporter")


class AIReporter:
    """
    AI-powered vulnerability remediation report generator.
    Supports OpenAI GPT and Anthropic Claude providers.
    """

    SYSTEM_PROMPT = """\
你是一位資深的網路安全工程師兼滲透測試顧問，專門為企業撰寫繁體中文的資安評估報告。
你的報告必須嚴格遵循以下專業規範與章節結構：

【機密聲明與基本資訊】
報告開頭須包含文件機密等級標示、授權聲明與聲明事項（Statement of Confidentiality & Disclaimer）。

【報告必要章節結構】
1. **機密聲明與免責聲明** (Confidentiality & Disclaimer)
2. **執行摘要** (Executive Summary) — 包含測試範圍、主要發現統計表格 (Critical/High/Medium/Low/Info)、整體風險評級與風險圓餅圖/矩陣說明
3. **測試方法論與範圍** (Methodology & Scope) — 包含測試階段（偵查、爬網、TLS評估、漏洞掃描）、使用的業界標準工具說明與限制
4. **目標基本資訊與技術棧識別** (Target Recon & Tech Stack) — 包含 Web 伺服器、前端/後端框架、雲端/CDN 基礎設施與其已知風險 (含 CVE 編號)
5. **Security Headers 安全分析** (Security Headers Audit) — 針對 HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy 逐一分析合規/缺失狀態
6. **SSL/TLS 密碼學安全評估** (SSL/TLS Security Audit) — 包含憑證有效期限警示、協議版本支援狀況、弱加密套件 (如 3DES, No-PFS) 警示，並特別列出【推薦啟用的安全 Cipher Suites 清單】 (TLS 1.2/1.3)
7. **端點發現與攻擊面分析** (Endpoint Discovery & Attack Surface) — 包含爬網獲得的 URL 清單摘要、API 端點、敏感表單（登入/註冊/搜尋）與 SAN 子網域分析
8. **漏洞詳細清單** (Vulnerability Findings) — 每個發現或識別到的弱點必須獨立成區塊，包含：
   - **漏洞名稱與編號** (Title & Vulnerability ID)
   - **嚴重程度與 CVSS v3.0 Base Score** (包含 Vector String，如 7.5 HIGH CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)
   - **CVE 編號** (如適用，務必給出真實或關聯之 CVE)
   - **OWASP Top 10 分類** (如 A01:2021-Broken Access Control, A05:2021-Security Misconfiguration)
   - **漏洞技術說明** (Description)
   - **商業影響評估** (Business Impact)
   - **概念驗證 (Proof of Concept / PoC)** (以 code block 呈現實際 HTTP Header、請求/回應封包或命令輸出實證)
   - **具體修復建議與程式碼範例** (Solution) (針對目標實際使用的技術棧，如 IIS web.config 設定、ASP.NET 程式碼修改範例)
9. **商業風險與綜合評估** (Business Risk Assessment)
10. **優先修復路線圖** (Remediation Roadmap) — 按時間軸分為：立即處理(24h)、短期處理(1-2週)、中期處理(1個月)、長期規劃
11. **結論** (Conclusion)
12. **附錄** (Appendix) — 包含工具掃描原始數據與說明

【格式要求】
- 嚴格使用 Markdown 格式輸出
- 風險等級統一標示為英文：Critical / High / Medium / Low / Informational
- 每個漏洞欄位必須標準化且條理分明
- 修復建議必須給出可執行的語法或代碼範例
"""

    def __init__(
        self,
        api_key: str | None = None,
        provider: str | None = None,
    ) -> None:
        self.cfg = load_config().ai
        self.provider = provider or self.cfg.provider
        self.model = self.cfg.model
        self.max_tokens = self.cfg.max_tokens
        self.temperature = self.cfg.temperature

        # Resolve API key: constructor arg → env var → error
        if api_key:
            self.api_key = api_key
        elif self.provider == "openai":
            self.api_key = os.environ.get("OPENAI_API_KEY", "")
        elif self.provider == "claude":
            self.api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        else:
            self.api_key = ""

        logger.info(f"[AI] Reporter initialized. Provider: {self.provider}, Model: {self.model}")

    def generate(self, scan_results: dict[str, Any]) -> str:
        """
        Generate a Traditional Chinese vulnerability remediation report.

        Args:
            scan_results: Combined results from all scanners:
                          {
                            "target": str,
                            "httpx": dict,
                            "katana": dict,
                            "sslyze": dict,
                            "nuclei": dict,
                          }

        Returns:
            Markdown-formatted security report string (zh-TW).
        """
        if not self.api_key:
            logger.error("[AI] No API key provided. Cannot generate report.")
            return "❌ 錯誤：未設定 API 金鑰，無法生成 AI 安全報告。"

        user_prompt = self._build_prompt(scan_results)
        logger.info(f"[AI] Sending prompt to {self.provider} ({self.model})...")

        try:
            if self.provider == "openai":
                return self._call_openai(user_prompt)
            elif self.provider == "claude":
                return self._call_claude(user_prompt)
            else:
                return f"❌ 不支援的 AI 提供商: {self.provider}"
        except Exception as exc:
            logger.error(f"[AI] Report generation failed: {exc}")
            return f"❌ AI 報告生成失敗：{exc}"

    # ── Prompt Builder ───────────────────────────────────────────────

    def _build_prompt(self, scan_results: dict[str, Any]) -> str:
        """Build a structured JSON prompt from aggregated scan results."""
        target = scan_results.get("target", "未知目標")

        httpx_data = scan_results.get("httpx", {})
        katana_data = scan_results.get("katana", {})
        sslyze_data = scan_results.get("sslyze", {})
        nuclei_data = scan_results.get("nuclei", {})

        httpx_results = httpx_data.get("results", [])
        httpx_main = httpx_results[0] if httpx_results else {}

        endpoints = katana_data.get("endpoints", [])
        nuclei_findings = nuclei_data.get("findings", [])
        nuclei_summary = nuclei_data.get("summary", {})
        sslyze_report = {
            k: v for k, v in sslyze_data.items()
            if k not in ("errors",)
        }

        # Extract Security Headers if present in HTTPX
        headers = httpx_main.get("header", {})
        security_headers_status = {
            "strict_transport_security": headers.get("strict_transport_security", "Missing"),
            "content_security_policy": headers.get("content_security_policy", "Missing"),
            "x_frame_options": headers.get("x_frame_options", "Missing"),
            "x_content_type_options": headers.get("x_content_type_options", "Missing"),
            "server": headers.get("server", httpx_main.get("webserver", "Unknown")),
            "x_powered_by": headers.get("x_powered_by", "Missing"),
        }

        prompt_data = {
            "scan_target": target,
            "server_overview": {
                "url": target,
                "title": httpx_main.get("title", ""),
                "status_code": httpx_main.get("status_code"),
                "ip": httpx_main.get("host_ip"),
                "cdn": httpx_main.get("cdn_name"),
                "web_server": httpx_main.get("webserver"),
                "tech_stack": httpx_main.get("tech", []),
                "content_length": httpx_main.get("content_length"),
                "response_time": httpx_main.get("time"),
            },
            "security_headers": security_headers_status,
            "forms_discovered": httpx_main.get("knowledgebase", {}).get("Forms", []),
            "discovered_endpoints_count": len(endpoints),
            "discovered_endpoints_sample": endpoints[:35],
            "ssl_tls_report": sslyze_report,
            "vulnerability_summary_by_severity": nuclei_summary,
            "vulnerability_findings": nuclei_findings[:30],
        }

        return f"""以下是對目標網站 **{target}** 的自動化資安掃描結果數據（JSON 格式）：

```json
{json.dumps(prompt_data, ensure_ascii=False, indent=2)}
```

請根據上述掃描數據，撰寫一份極具專業度的繁體中文【資安評估與滲透測試分析報告】。
特別注意：
1. 若掃描數據中發現過時組件 (如 jQuery 1.8.2, Bootstrap 3.0.2)，請查閱並標註具體的 CVE 編號與 CVSS 評分。
2. 漏洞區塊必須包含 Synopsis/Description/CVSS v3.0/CVE/OWASP/PoC/Solution 的完整標準欄位。
3. SSL/TLS 章節請務必列出【推薦啟用的 SSL/TLS Cipher Suites】清單。
4. Security Headers 分析需說明缺失 Headers 之影響與修復 Header 設定值。
"""

    # ── Provider Calls ────────────────────────────────────────────────

    def _call_openai(self, user_prompt: str) -> str:
        """Call OpenAI Chat Completions API."""
        try:
            from openai import OpenAI
        except ImportError:
            return "❌ openai 套件未安裝。請執行：conda run -n toby pip install openai"

        client = OpenAI(api_key=self.api_key)
        response = client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": self.SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            max_tokens=self.max_tokens,
            temperature=self.temperature,
        )
        content = response.choices[0].message.content or ""
        logger.info(f"[AI] OpenAI response received. Tokens used: {response.usage.total_tokens}")
        return content

    def _call_claude(self, user_prompt: str) -> str:
        """Call Anthropic Claude Messages API."""
        try:
            import anthropic
        except ImportError:
            return "❌ anthropic 套件未安裝。請執行：conda run -n toby pip install anthropic"

        client = anthropic.Anthropic(api_key=self.api_key)
        response = client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=self.SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}],
        )
        content = response.content[0].text if response.content else ""
        logger.info(f"[AI] Claude response received.")
        return content
