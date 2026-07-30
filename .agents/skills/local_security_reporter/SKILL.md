# Local Security Report Skill

This skill defines how an AI agent should read local scan JSON results produced by the Red Team Web Security Scanner and generate a comprehensive Traditional Chinese (zh-TW) security assessment and remediation report.

## 1. Scan JSON Storage Location

Scan results are automatically saved in the project root's `outputs/` directory:
- Path format: `outputs/scan_{hostname}_{timestamp}.json`
- Example: `outputs/scan_example.com_1785310000.json`

---

## 2. Scan JSON Structure

The output JSON file contains 5 primary sections:

```json
{
  "target": "https://example.com",
  "scan_duration_sec": 45.2,
  "httpx": {
    "results": [
      {
        "url": "https://example.com",
        "status_code": 200,
        "title": "Example Domain",
        "webserver": "nginx/1.18.0",
        "tech": ["Nginx", "React", "Cloudflare"]
      }
    ],
    "raw_lines": [],
    "errors": ""
  },
  "katana": {
    "endpoints": [
      "https://example.com/",
      "https://example.com/api/v1/users",
      "https://example.com/admin"
    ],
    "raw_lines": [],
    "errors": ""
  },
  "sslyze": {
    "host": "example.com",
    "port": 443,
    "certificate": {
      "subject": "CN=example.com",
      "issuer": "CN=Let's Encrypt Authority X3",
      "not_before": "2026-01-01 00:00:00+00:00",
      "not_after": "2026-04-01 00:00:00+00:00",
      "is_trusted": true
    },
    "tls_protocols": {
      "TLS 1.2": { "supported": true, "cipher_count": 12 },
      "TLS 1.3": { "supported": true, "cipher_count": 3 }
    },
    "vulnerabilities": {
      "heartbleed": false,
      "robot": "NOT_VULNERABLE",
      "tls_compression": false
    }
  },
  "nuclei": {
    "summary": {
      "high": 1,
      "medium": 2,
      "low": 0
    },
    "findings": [
      {
        "template-id": "cors-misconfig",
        "info": {
          "name": "CORS Misconfiguration",
          "severity": "high",
          "description": "Wildcard or origin reflection in Access-Control-Allow-Origin header.",
          "tags": ["cors", "generic"],
          "reference": ["https://portswigger.net/web-security/cors"]
        },
        "matched-at": "https://example.com/api/v1/users"
      }
    ],
    "raw_lines": [],
    "errors": ""
  }
}
```

---

## 3. Required Report Schema & Format

When producing the report locally, the AI must output Markdown formatted in Traditional Chinese (zh-TW) with the following structure:

### Report Markdown Template

```markdown
# 🛡️ 網站安全評估與漏洞修復報告

**目標網址：** `{target}`
**掃描時間：** `{timestamp}`
**總體風險評級：** `[CRITICAL / HIGH / MEDIUM / LOW / SECURE]`

---

## 1. 執行摘要 (Executive Summary)
- 簡述資安測試結果與整體曝險狀況。
- 漏洞數量統計（Critical / High / Medium / Low / Info）。

## 2. 偵查與技術棧分析 (Recon & Tech Stack)
- 伺服器資訊：Web Server, Header 安全設定。
- 辨識出的前端/後端技術棧。

## 3. SSL/TLS 安全評估 (SSL/TLS Assessment)
- 憑證有效性與簽發機構。
- 支援之 TLS 版本及潛在弱加密法（Weak Ciphers）。
- 特殊漏洞評估（Heartbleed, ROBOT 等）。

## 4. 端點與路徑覆蓋率 (Endpoint Discovery)
- 爬取端點總數。
- 敏感 API 或管理介面清單。

## 5. 漏洞清單與具體修復建議 (Vulnerabilities & Remediation)
針對每個漏洞項目，提供：
1. **漏洞名稱與 CVSS 嚴重程度**
2. **受影響端點 (Matched At)**
3. **漏洞描述與潛在危害 (Business Impact)**
4. **具體修復程式碼範例**（依據偵測到的技術棧給出相應語言程式碼，如 Nginx, React, Node.js, Python 等）

## 6. 優先修復路線圖 (Remediation Roadmap)
- Phase 1 (緊急 24 小時內): Critical / High 漏洞修復。
- Phase 2 (一週內): Medium 漏洞修復與 TLS 強化。
- Phase 3 (長期維護): 安全 Header 設定與持續監控。
```

---

## 4. How AI Agent Should Use This Skill

1. Read the target scan JSON file from `outputs/scan_*.json`.
2. Extract tech stack from `httpx.results` to contextualize code remediation snippets.
3. Group and prioritize `nuclei.findings` by severity.
4. Synthesize the findings and output the complete report matching the Markdown template above to `outputs/report_{hostname}_{timestamp}.md` or directly display it in the Streamlit UI.
