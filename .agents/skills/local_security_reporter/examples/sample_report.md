# 🛡️ 網站安全評估與漏洞修復報告

**目標網址：** `https://www.3people.com.tw/`
**掃描時間：** `2026-07-31 14:23:34 (UTC+8)`
**掃描耗時：** `538.9 秒（約 9 分鐘）`
**總體風險評級：** ⚠️ **MEDIUM（中等風險）**
**報告產出時間：** `2026-08-03`

---

## 1. 執行摘要 (Executive Summary)

本次對 `www.3people.com.tw`（三民輔考）所進行的自動化資安掃描，揭露了多項值得關注的安全配置問題。雖然 Nuclei 弱點掃描未偵測到已知的高危 CVE 漏洞，但系統在 **TLS 版本支援**、**安全 HTTP 標頭**、**技術版本洩露**，以及**憑證有效期間過短**等面向仍存在明顯的安全缺口，需盡快處理。

### 漏洞統計摘要

| 嚴重程度 | 數量 | 說明 |
|:---:|:---:|:---|
| 🔴 Critical | 0 | 無 |
| 🟠 High | 2 | TLS 1.0/1.1 啟用、技術版本洩露 |
| 🟡 Medium | 3 | 缺少安全標頭、憑證即將到期、Cookie 配置不足 |
| 🔵 Low | 2 | 子網域資訊暴露、CDN 配置建議 |
| ℹ️ Info | 2 | 技術棧識別、CDN 偵測 |

> **整體評估：** 系統基礎架構具備 HTTPS 加密，但採用已被業界標準棄用的舊版 TLS 協定，且大量技術版本資訊在 Response Header 中明文曝露，可被攻擊者用於精準鎖定已知 CVE 漏洞。**建議在一週內完成高風險項目修復。**

---

## 2. 偵查與技術棧分析 (Recon & Tech Stack)

### 2.1 主機基本資訊

| 項目 | 內容 |
|:---|:---|
| **IP 位址** | `54.68.166.198` |
| **CDN/雲端服務** | AWS（Amazon Web Services）Cloud |
| **Web 伺服器** | Microsoft IIS 10.0 |
| **作業系統** | Windows Server |
| **HTTP 狀態碼** | 200 OK |
| **頁面大小** | ~475 KB（6,571 行 HTML）|

### 2.2 識別出的技術棧

| 技術 | 版本 | 安全狀態 |
|:---|:---|:---|
| Microsoft IIS | 10.0 | ✅ 最新 IIS 版本，但版本號洩露 |
| Microsoft ASP.NET | 4.0.30319 | ⚠️ .NET Framework 4.0，已停止主流支援 |
| ASP.NET MVC | 5.2 | ⚠️ 版本號洩露（`X-AspNetMvc-Version` 標頭）|
| Bootstrap | 3.0.2 | 🔴 **嚴重過舊**，2013 年版本，已有多個已知 XSS 漏洞 |
| jQuery | 1.8.2 | 🔴 **嚴重過舊**，2012 年版本，存在多個已知 XSS/prototype pollution |
| jQuery UI | 1.8.23 | 🔴 **嚴重過舊**，多個 XSS 漏洞（CVE-2021-41182 等）|
| Google Tag Manager | 最新 | ✅ 第三方服務，需注意 CSP 設定 |
| BootstrapCDN | 3.0.2 | ⚠️ 使用舊版 CDN 資源 |

### 2.3 HTTP Response Header 安全分析

| Header | 現況 | 問題 |
|:---|:---|:---|
| `X-Powered-By` | `ASP.NET` | 🔴 洩露技術棧 |
| `X-AspNet-Version` | `4.0.30319` | 🔴 洩露 .NET 精確版本 |
| `X-AspNetMvc-Version` | `5.2` | 🔴 洩露 MVC 版本 |
| `Server` | `Microsoft-IIS/10.0` | 🔴 洩露伺服器版本 |
| `X-Frame-Options` | `SAMEORIGIN` | ✅ 已設定 |
| `Content-Security-Policy` | **未設定** | 🟠 缺少 CSP |
| `Strict-Transport-Security` | **未設定** | 🟠 缺少 HSTS |
| `X-Content-Type-Options` | **未設定** | 🟡 缺少防 MIME 嗅探 |
| `Referrer-Policy` | **未設定** | 🟡 缺少來源隱私保護 |
| `Permissions-Policy` | **未設定** | 🟡 缺少功能權限控管 |

---

## 3. SSL/TLS 安全評估 (SSL/TLS Assessment)

### 3.1 憑證資訊

| 項目 | 內容 | 狀態 |
|:---|:---|:---|
| **憑證主體** | `CN=www.3people.com.tw` | ✅ |
| **簽發機構** | ZeroSSL GmbH（ZeroSSL RSA DV SSL CA 2）| ✅ 受信任 CA |
| **憑證類型** | DV（Domain Validation）| ℹ️ 建議升級為 OV |
| **有效期限開始** | 2026-05-05 | ✅ |
| **有效期限到期** | **2026-08-03 23:59:59 UTC** | 🔴 **即將到期** |
| **可信任狀態** | `is_trusted: true` | ✅ |

---

## 4. 漏洞清單與具體修復建議 (Vulnerabilities & Remediation)

### 🔴 HIGH-01：TLS 1.0 / TLS 1.1 啟用（舊版協定）
- **嚴重程度**：🔴 High
- **受影響端點**：`www.3people.com.tw:443`
- **修復方式**：透過 IIS Crypto 或 PowerShell 停用 TLS 1.0/1.1 機制。

---

## 5. 整體安全評分

| 評估項目 | 分數 | 說明 |
|:---|:---:|:---|
| **整體評分** | **37/100** | **中等風險，需立即行動** |
