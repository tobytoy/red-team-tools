# 📊 CVSS v3.0 評分標準與 OWASP Top 10 指南

本指南說明資安報告中風險評級、CVSS v3.0 Vector 計算及 OWASP Top 10 (2021) 類別的標準規範。

## 1. 評級等級對照表 (Severity Mapping)

| 評級 | CVSS 分數區間 | 處置時限要求 | 說明 |
|:---|:---:|:---:|:---|
| 🔴 **Critical** | 9.0 - 10.0 | 24 小時內 | 可被遠端無條件執行任意命令 (RCE)、未授權讀取全庫資料等 |
| 🟠 **High** | 7.0 - 8.9 | 1 - 3 個工作天 | 包含舊版 TLS 1.0/1.1 啟用、版本資訊洩露致 RCE 鏈結、SQLi、XSS |
| 🟡 **Medium** | 4.0 - 6.9 | 1 週內 | 缺少關鍵 HTTP 安全標頭、憑證即將到期、Cookie 缺少 Secure 標籤 |
| 🔵 **Low** | 0.1 - 3.9 | 1 個月內 | 子網域資訊暴露、敏感標頭揭露次要資訊 |
| ℹ️ **Info** | 0.0 | 觀察/記錄 | 技術棧識別、正常 HTTP 功能響應 |

---

## 2. 常見 OWASP Top 10 (2021) 分類

- **A01:2021 – Broken Access Control (權限控制失效)**：未授權 API 存取、越權讀取。
- **A02:2021 – Cryptographic Failures (加密機制失效)**：TLS 1.0/1.1、弱 Cipher (3DES)、Cookie 未標註 Secure。
- **A03:2021 – Injection (注入攻擊)**：SQL Injection, Command Injection, Cross-Site Scripting (XSS)。
- **A04:2021 – Insecure Design (不安全設計)**：缺乏 Rate Limiting, CAPTCHA。
- **A05:2021 – Security Misconfiguration (安全設定缺陷)**：缺少 HSTS/CSP, Server Header 揭露版本。
- **A06:2021 – Vulnerable and Outdated Components (過時或具漏洞的組件)**：使用舊版 jQuery, Bootstrap, IIS。
- **A07:2021 – Identification and Authentication Failures (身份識別與驗證失效)**：Session 機制缺失、弱密碼政策。
