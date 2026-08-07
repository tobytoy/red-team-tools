# Local Security Report Skill

This skill defines how an AI agent or automated reporter should read local scan JSON results produced by the Red Team Web Security Scanner and generate a comprehensive Traditional Chinese (zh-TW) professional security assessment and remediation report.

---

## 1. Scan JSON Storage Location

Scan results are automatically saved in the project root's `outputs/` directory:
- Path format: `outputs/scan_{hostname}_{timestamp}.json`
- Example: `outputs/scan_example.com_1785310000.json`

---

## 2. Comprehensive Scan JSON Schema

The output JSON file contains 5 primary sections with full diagnostic fields:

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
        "webserver": "Microsoft-IIS/10.0",
        "tech": ["Bootstrap:3.0.2", "jQuery:1.8.2", "IIS:10.0", "Microsoft ASP.NET:4.0.30319"],
        "cdn_name": "aws",
        "host_ip": "54.68.166.198",
        "header": {
          "server": "Microsoft-IIS/10.0",
          "x_powered_by": "ASP.NET",
          "x_aspnet_version": "4.0.30319",
          "x_aspnetmvc_version": "5.2",
          "set_cookie": "ASP.NET_SessionId=...; path=/; HttpOnly; SameSite=Lax",
          "strict_transport_security": null,
          "content_security_policy": null
        },
        "tls": {
          "tls_version": "tls12",
          "cipher": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
          "subject_an": ["example.com", "qa.example.com", "api-dev.example.com"]
        },
        "knowledgebase": {
          "Forms": [
            { "type": "login", "fields": { "Account": "username", "Password": "password" } }
          ]
        },
        "cpe": [
          { "cpe": "cpe:2.3:a:webp:webp_server_go:*:*:*:*:*:*:*:*" }
        ]
      }
    ],
    "raw_lines": [],
    "errors": ""
  },
  "katana": {
    "endpoints": [
      "https://example.com/",
      "https://example.com/api/v1/users"
    ],
    "errors": "Timeout"
  },
  "sslyze": {
    "host": "example.com",
    "port": 443,
    "certificate": {
      "subject": "CN=example.com",
      "issuer": "CN=ZeroSSL RSA DV SSL CA 2",
      "not_before": "2026-05-05 00:00:00+00:00",
      "not_after": "2026-08-03 23:59:59+00:00",
      "is_trusted": true
    },
    "tls_protocols": {
      "TLS 1.0": { "supported": true, "cipher_count": 5, "ciphers": ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"] },
      "TLS 1.1": { "supported": true, "cipher_count": 5, "ciphers": ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"] },
      "TLS 1.2": { "supported": true, "cipher_count": 15, "ciphers": ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"] },
      "TLS 1.3": { "supported": false, "cipher_count": 0, "ciphers": [] }
    },
    "vulnerabilities": {
      "heartbleed": false,
      "robot": "NOT_VULNERABLE",
      "tls_compression": false
    },
    "errors": []
  },
  "nuclei": {
    "summary": { "high": 1, "medium": 2 },
    "findings": [
      {
        "template-id": "cors-misconfig",
        "info": {
          "name": "CORS Misconfiguration",
          "severity": "high",
          "description": "Wildcard or origin reflection in Access-Control-Allow-Origin header.",
          "reference": ["https://portswigger.net/web-security/cors"]
        },
        "matched-at": "https://example.com/api/v1/users"
      }
    ]
  }
}
```

---

## 3. Tech-Stack-Aware Remediation Mapping

When generating code remediation snippets in Section 8 of the report, use exact configurations based on the identified webserver and technology stack:

| Detected Tech / Server | Recommended Config Format | Snippet Location |
|:---|:---|:---|
| **Microsoft-IIS / ASP.NET** | XML (`web.config`) & C# (`Global.asax.cs`) | `<system.webServer>` / `<customHeaders>` |
| **Nginx** | Nginx Directives (`nginx.conf`) | `server {}` / `location {}` block |
| **Apache HTTPd** | Apache Config (`.htaccess` / `httpd.conf`) | `Header set ...` / `SSLProtocol` |
| **Node.js / Express** | JavaScript (`helmet` middleware) | `app.use(helmet())` |
| **PHP** | PHP functions | `header(...)` / `ini_set(...)` |
| **Python / Django** | Python settings | `SECURE_HSTS_SECONDS`, `CSP_DEFAULT_SRC` |

---

## 4. Professional 12-Section Report Schema

The generated report MUST follow this comprehensive 12-section Traditional Chinese (zh-TW) Markdown template:

```markdown
# 🛡️ 網站安全評估與漏洞修復報告

**目標網址：** `{target}`
**掃描時間：** `{timestamp}`
**掃描耗時：** `{scan_duration_sec}` 秒
**總體風險評級：** `[CRITICAL / HIGH / MEDIUM / LOW / SECURE]`

---

## 1. 機密聲明與免責聲明 (Confidentiality & Disclaimer)
- 聲明文件機密等級與授權範圍。

## 2. 執行摘要 (Executive Summary)
- 測試結果與風險統計表格 (Critical / High / Medium / Low / Info)。
- 整體風險評級結論與建議處置時限。

## 3. 測試方法論與範圍 (Methodology & Scope)
- 測試階段說明 (HTTPX 偵查、Katana 爬圖、SSLyze SSL/TLS 分析、Nuclei 漏洞掃描)。
- 工具與限制說明 (如 Katana 逾時處理方式)。

## 4. 目標基本資訊與技術棧識別 (Target Recon & Tech Stack)
- IP 位址、CDN / 雲端服務、Web 伺服器、作業系統。
- 識別出的前端/後端框架與版本安全狀態。

## 5. Security Headers 安全分析 (Security Headers Audit)
- HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy 缺失評估。

## 6. SSL/TLS 密碼學安全評估 (SSL/TLS Security Audit)
- 憑證有效性與剩餘天數警示。
- 支援之 TLS 版本 (TLS 1.0/1.1 停用、TLS 1.3 啟用)。
- 弱加密套件 (3DES, No-PFS) 評估與【推薦 Cipher Suites 清單】。
- SAN 子網域敏感資訊揭露分析。

## 7. 端點發現與攻擊面分析 (Endpoint Discovery & Attack Surface)
- 爬取端點總數與敏感表單 (登入/搜尋/註冊) 清單。

## 8. 漏洞詳細清單與具體修復建議 (Vulnerabilities & Remediation)
針對每個漏洞項目，提供：
1. **漏洞名稱、ID、嚴重程度與 CVSS v3.0 Vector String**
2. **CVE 編號與 OWASP Top 10 (2021) 分類**
3. **受影響端點 (Matched At)**
4. **漏洞描述與商業影響評估 (Business Impact)**
5. **概念驗證 PoC (HTTP Header / Request 實證)**
6. **具體修復程式碼範例** (依技術棧給出相應 web.config, nginx.conf 等代碼)

## 9. 商業風險與綜合評估 (Business Risk Assessment)
- 評估攻擊者鏈結漏洞可能造成的損害 (資料洩露、Session 劫持等)。

## 10. 優先修復路線圖 (Remediation Roadmap)
- Phase 0 (立即 24 小時內): 憑證過期等極危項目。
- Phase 1 (1-3 天): Critical / High 漏洞修復與 TLS 停用。
- Phase 2 (1 週內): Medium 漏洞修復與 Header 設定。
- Phase 3 (長期): 前端組件升級與 WAF 部署。

## 11. 整體安全評分 (Security Score)
- 各項防禦指標評分表 (0-100分) 與總分。

## 12. 附錄 (Appendix)
- 原始工具掃描版本與數據說明。
```

---

## 5. Supporting Skill Resources

- **Sample Report**: [`examples/sample_report.md`](file:///home/toby/projects/Github/red-team-tools/.agents/skills/local_security_reporter/examples/sample_report.md)
- **CVE Reference Table**: [`references/cve_reference.md`](file:///home/toby/projects/Github/red-team-tools/.agents/skills/local_security_reporter/references/cve_reference.md)
- **CVSS & OWASP Guidelines**: [`references/cvss_guidelines.md`](file:///home/toby/projects/Github/red-team-tools/.agents/skills/local_security_reporter/references/cvss_guidelines.md)
