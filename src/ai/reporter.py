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
你的報告風格必須：
1. 專業、清晰、條理分明
2. 對每個漏洞提供具體的修復程式碼範例（根據偵測到的技術棧使用對應語言）
3. 以 CVSS 風險等級進行分類（Critical / High / Medium / Low / Info）
4. 提供商業影響說明（Business Impact）
5. 報告結尾提供優先修復路線圖（Remediation Roadmap）
使用 Markdown 格式輸出。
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

        # Summarize key findings for the prompt
        httpx_data = scan_results.get("httpx", {})
        katana_data = scan_results.get("katana", {})
        sslyze_data = scan_results.get("sslyze", {})
        nuclei_data = scan_results.get("nuclei", {})

        httpx_results = httpx_data.get("results", [])
        endpoints = katana_data.get("endpoints", [])[:50]  # cap at 50
        nuclei_findings = nuclei_data.get("findings", [])
        nuclei_summary = nuclei_data.get("summary", {})
        sslyze_report = {
            k: v for k, v in sslyze_data.items()
            if k not in ("errors",)
        }

        prompt_data = {
            "scan_target": target,
            "recon_summary": httpx_results[:3] if httpx_results else [],
            "discovered_endpoints_count": len(endpoints),
            "discovered_endpoints_sample": endpoints[:20],
            "ssl_tls_report": sslyze_report,
            "vulnerability_summary_by_severity": nuclei_summary,
            "vulnerability_findings": nuclei_findings[:30],  # top 30 findings
        }

        return f"""以下是對目標網站 **{target}** 的自動化安全掃描結果（JSON格式）：

```json
{json.dumps(prompt_data, ensure_ascii=False, indent=2)}
```

請根據以上掃描資料，產生一份完整的繁體中文資安評估報告，包含：
1. **執行摘要** (Executive Summary)
2. **偵查結果** (Recon Findings) - 伺服器技術棧、Header分析
3. **SSL/TLS 安全評估** (SSL/TLS Security)
4. **端點發現** (Endpoint Discovery)
5. **漏洞清單** (Vulnerability Findings) - 按嚴重程度分類，附修復建議與程式碼範例
6. **商業風險評估** (Business Risk Assessment)
7. **優先修復路線圖** (Remediation Roadmap)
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
