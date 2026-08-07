# 📚 常見過時技術棧 CVE 速查參考

此文件整理常見 Web 框架、伺服器與前端函式庫在過時版本下的已知 CVE 漏洞，供報告生成時查詢與對照。

## 1. 前端函式庫 (Frontend Libraries)

| 套件 | 安全版本界線 | 過時版本範例 | 已知 CVE / 漏洞型態 | CVSS v3 |
|:---|:---|:---|:---|:---:|
| **jQuery** | `>= 3.5.0` (推薦 3.7+) | `1.8.x`, `1.12.x`, `2.x` | **CVE-2020-11022 / CVE-2020-11023** (HTML 解析 XSS)<br>**CVE-2015-9251** (AJAX 跨站腳本執行) | 6.1 MEDIUM |
| **jQuery UI** | `>= 1.13.0` (推薦 1.14+) | `1.8.x`, `1.12.x` | **CVE-2021-41182** (Checkboxradio XSS)<br>**CVE-2021-41183** (Form Reset XSS)<br>**CVE-2021-41184** (Position XSS) | 6.1 MEDIUM |
| **Bootstrap** | `>= 4.6.2` / `>= 5.3.0` | `3.0.x`, `3.3.x` | **CVE-2019-8331** (Tooltip / Popover XSS)<br>**CVE-2018-14041** (Collapse data-parent XSS)<br>**CVE-2018-14040** (Scrollspy XSS) | 6.1 MEDIUM |
| **Lodash** | `>= 4.17.21` | `< 4.17.21` | **CVE-2021-23337** (Command Injection)<br>**CVE-2020-8203** (Prototype Pollution) | 7.2 HIGH |

---

## 2. Web 伺服器與後端框架 (Web Servers & Frameworks)

| 技術 | 安全版本界線 | 過時版本範例 | 已知 CVE / 漏洞型態 | CVSS v3 |
|:---|:---|:---|:---|:---:|
| **Microsoft IIS** | IIS 10.0+ | IIS 6.0, 7.5, 8.5 | **CVE-2017-7269** (IIS 6.0 Buffer Overflow RCE)<br>**CVE-2015-1635** (HTTP.sys RCE MS15-034) | 9.8 CRITICAL |
| **ASP.NET / .NET**| `.NET 8 / 9` (LTS) | `.NET 4.0`, `4.5` | **CVE-2020-1147** (.NET Framework XML RCE)<br>**CVE-2019-0613** (ASP.NET Health Monitoring DoS) | 7.8 HIGH |
| **Nginx** | `>= 1.24.0` | `< 1.20.0` | **CVE-2021-23017** (DNS Resolver Off-by-one Heap Overflow)<br>**CVE-2017-7529** (Integer Overflow in Range Filter) | 7.7 HIGH |
| **Apache HTTPd** | `>= 2.4.58` | `2.4.49`, `2.4.50` | **CVE-2021-41773** / **CVE-2021-42013** (Path Traversal & RCE) | 9.8 CRITICAL |

---

## 3. SSL/TLS 與協定漏洞 (SSL/TLS & Protocol Vulnerabilities)

| 項目 | 相關協定/演算法 | 漏洞名稱 / CVE | CVSS v3 |
|:---|:---|:---|:---:|
| **TLS 1.0 / 1.1** | TLS 1.0, TLS 1.1 | **POODLE (CVE-2014-3566)**, **BEAST (CVE-2011-3389)** | 7.5 HIGH |
| **3DES Cipher** | `TLS_RSA_WITH_3DES_EDE_CBC_SHA` | **SWEET32 (CVE-2016-2183)** (Birthday attack on 64-bit block ciphers) | 5.3 MEDIUM |
| **OpenSSL** | TLS Heartbeat extension | **Heartbleed (CVE-2014-0160)** | 7.5 HIGH |
| **RSA Static Key** | Cipher suites without Forward Secrecy | **No PFS Risk** (歷史密文遭破譯風險) | 5.3 MEDIUM |
