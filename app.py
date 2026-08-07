"""
Red Team Web Security Scanner — Streamlit Dashboard
=====================================================
Main entry point for the interactive web security scanning platform.

Launch:
    conda run -n toby streamlit run app.py
"""

from __future__ import annotations

import json
import queue
import threading
import time
from pathlib import Path
from typing import Any

import streamlit as st

# ─────────────────────────────────────────────────────────────────────────────
# Page Config (MUST be first Streamlit call)
# ─────────────────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Red Team Scanner",
    page_icon="🔴",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────────────────────────────────────
# Custom CSS — Dark Cyberpunk Aesthetic
# ─────────────────────────────────────────────────────────────────────────────
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
    }

    /* Dark background */
    .stApp {
        background: linear-gradient(135deg, #0a0e1a 0%, #0d1b2a 50%, #0a0e1a 100%);
        color: #e2e8f0;
    }

    /* Sidebar */
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0f1923 0%, #0a0e1a 100%);
        border-right: 1px solid rgba(0, 212, 255, 0.15);
    }

    /* Main header */
    .main-header {
        background: linear-gradient(135deg, rgba(0,212,255,0.08) 0%, rgba(139,0,255,0.08) 100%);
        border: 1px solid rgba(0, 212, 255, 0.2);
        border-radius: 16px;
        padding: 24px 32px;
        margin-bottom: 24px;
        backdrop-filter: blur(10px);
    }
    .main-header h1 {
        font-size: 2rem;
        font-weight: 700;
        background: linear-gradient(90deg, #00d4ff, #8b00ff);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        background-clip: text;
        margin: 0;
    }
    .main-header p {
        color: #94a3b8;
        margin: 6px 0 0 0;
        font-size: 0.9rem;
    }

    /* Metric cards */
    .metric-card {
        background: rgba(15, 25, 35, 0.8);
        border: 1px solid rgba(0, 212, 255, 0.15);
        border-radius: 12px;
        padding: 20px;
        text-align: center;
        transition: transform 0.2s, border-color 0.2s;
    }
    .metric-card:hover {
        transform: translateY(-2px);
        border-color: rgba(0, 212, 255, 0.4);
    }
    .metric-card .value {
        font-size: 2rem;
        font-weight: 700;
        font-family: 'JetBrains Mono', monospace;
    }
    .metric-card .label {
        font-size: 0.8rem;
        color: #64748b;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    .critical { color: #ff4444; }
    .high     { color: #ff8c00; }
    .medium   { color: #ffd700; }
    .low      { color: #00c851; }
    .info     { color: #00d4ff; }

    /* Progress log */
    .log-container {
        background: #050a0f;
        border: 1px solid rgba(0, 212, 255, 0.1);
        border-radius: 12px;
        padding: 16px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.8rem;
        max-height: 300px;
        overflow-y: auto;
    }
    .log-entry {
        padding: 3px 0;
        border-bottom: 1px solid rgba(255,255,255,0.03);
    }
    .log-httpx  { color: #00d4ff; }
    .log-katana { color: #8b00ff; }
    .log-sslyze { color: #ffd700; }
    .log-nuclei { color: #ff4444; }
    .log-ai     { color: #00c851; }
    .log-done   { color: #ffffff; font-weight: 600; }

    /* Findings table */
    .finding-critical { background: rgba(255,68,68,0.1); border-left: 3px solid #ff4444; }
    .finding-high     { background: rgba(255,140,0,0.1); border-left: 3px solid #ff8c00; }
    .finding-medium   { background: rgba(255,215,0,0.1); border-left: 3px solid #ffd700; }
    .finding-low      { background: rgba(0,200,81,0.1);  border-left: 3px solid #00c851; }
    .finding-info     { background: rgba(0,212,255,0.1); border-left: 3px solid #00d4ff; }

    /* Button overrides */
    .stButton > button {
        background: linear-gradient(135deg, #00d4ff, #0080ff);
        color: #000 !important;
        font-weight: 600;
        border: none;
        border-radius: 8px;
        padding: 0.5rem 2rem;
        transition: all 0.2s;
    }
    .stButton > button:hover {
        background: linear-gradient(135deg, #00b8d9, #006bdd);
        transform: translateY(-1px);
        box-shadow: 0 4px 20px rgba(0, 212, 255, 0.3);
    }

    /* Tab styling */
    .stTabs [data-baseweb="tab-list"] {
        background: rgba(15,25,35,0.5);
        border-radius: 8px;
        gap: 4px;
        padding: 4px;
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 6px;
        color: #64748b;
    }
    .stTabs [aria-selected="true"] {
        background: rgba(0, 212, 255, 0.15) !important;
        color: #00d4ff !important;
    }

    /* Input fields */
    .stTextInput input {
        background: rgba(15, 25, 35, 0.8) !important;
        border: 1px solid rgba(0, 212, 255, 0.2) !important;
        border-radius: 8px !important;
        color: #e2e8f0 !important;
        font-family: 'JetBrains Mono', monospace;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# ─────────────────────────────────────────────────────────────────────────────
# Session State Initialization
# ─────────────────────────────────────────────────────────────────────────────
def _init_state() -> None:
    defaults = {
        "scan_running": False,
        "scan_results": None,
        "log_entries": [],
        "progress_queue": queue.Queue(),
        "scan_done": False,
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


_init_state()


# ─────────────────────────────────────────────────────────────────────────────
# Sidebar
# ─────────────────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## ⚙️ 掃描設定")
    st.divider()

    st.markdown("**🔑 AI 分析方式**")
    ai_mode = st.radio(
        "分析模式",
        options=["本地 AI Skill 分析 (免 API Key)", "線上 API 分析 (OpenAI / Claude)"],
        index=0,
        key="ai_mode",
    )
    
    if ai_mode == "線上 API 分析 (OpenAI / Claude)":
        ai_provider = st.selectbox(
            "AI 提供商",
            options=["openai", "claude"],
            index=0,
            key="ai_provider",
        )
        ai_model_map = {
            "openai": ["gpt-4o", "gpt-4o-mini", "gpt-4-turbo"],
            "claude": ["claude-opus-4-5", "claude-sonnet-4-5", "claude-haiku-3-5"],
        }
        ai_model = st.selectbox(
            "模型",
            options=ai_model_map[ai_provider],
            key="ai_model",
        )
        api_key = st.text_input(
            "API Key",
            type="password",
            placeholder="sk-... 或 sk-ant-...",
            key="api_key_input",
            help="OpenAI 或 Anthropic Claude API 金鑰。不會被儲存。",
        )
    else:
        api_key = ""
        ai_provider = "local"

    st.divider()
    st.markdown("**📡 掃描選項**")
    run_sslyze = st.checkbox("SSL/TLS 分析 (SSLyze)", value=True)
    run_ai = st.checkbox("報告產出機制", value=True)

    st.divider()
    st.markdown("**🛠 工具狀態**")
    _check_cols = st.columns(1)
    for tool in ["httpx", "katana", "nuclei"]:
        try:
            from src.config import resolve_tool_path
            resolve_tool_path(tool)
            st.success(f"✅ {tool}", icon=None)
        except Exception:
            st.error(f"❌ {tool} 未安裝")


# ─────────────────────────────────────────────────────────────────────────────
# Main Header
# ─────────────────────────────────────────────────────────────────────────────
st.markdown(
    """
    <div class="main-header">
        <h1>🔴 Red Team Web Security Scanner</h1>
        <p>Powered by HTTPX · Katana · SSLyze · Nuclei · AI — 自動化漏洞偵測與修復建議平台</p>
    </div>
    """,
    unsafe_allow_html=True,
)

# Target input
col_input, col_btn = st.columns([4, 1])
with col_input:
    target_url = st.text_input(
        "目標 URL",
        placeholder="https://example.com",
        label_visibility="collapsed",
        key="target_url",
    )
with col_btn:
    scan_btn = st.button("🚀 開始掃描", use_container_width=True, disabled=st.session_state.scan_running)


# ─────────────────────────────────────────────────────────────────────────────
# Scan Execution (Background Thread)
# ─────────────────────────────────────────────────────────────────────────────
def _run_scan_thread(
    target: str,
    api_key: str,
    provider: str,
    enable_sslyze: bool,
    enable_ai: bool,
    progress_q: queue.Queue,
) -> None:
    """Run the full scan pipeline in a background thread."""
    from src.logger import setup_logger
    from src.pipeline import ScanPipeline

    setup_logger()

    def on_progress(step: str, message: str, data: Any = None) -> None:
        progress_q.put({"step": step, "message": message, "data": data})

    try:
        pipeline = ScanPipeline(
            on_progress=on_progress,
            api_key=api_key if enable_ai else None,
            provider=provider,
        )
        results = pipeline.run(target)
        progress_q.put({"step": "__done__", "results": results})
    except Exception as exc:
        progress_q.put({"step": "__error__", "message": str(exc)})


if scan_btn and target_url:
    if not target_url.startswith(("http://", "https://")):
        st.warning("⚠️ 請輸入包含 http:// 或 https:// 的完整 URL")
    else:
        st.session_state.scan_running = True
        st.session_state.scan_done = False
        st.session_state.scan_results = None
        st.session_state.log_entries = []
        st.session_state.progress_queue = queue.Queue()

        thread = threading.Thread(
            target=_run_scan_thread,
            args=(
                target_url,
                api_key,
                ai_provider,
                run_sslyze,
                run_ai,
                st.session_state.progress_queue,
            ),
            daemon=True,
        )
        thread.start()
        st.rerun()


# ─────────────────────────────────────────────────────────────────────────────
# Live Progress Display
# ─────────────────────────────────────────────────────────────────────────────
if st.session_state.scan_running:
    # Drain the queue
    q: queue.Queue = st.session_state.progress_queue
    while not q.empty():
        msg = q.get_nowait()
        if msg["step"] == "__done__":
            st.session_state.scan_results = msg["results"]
            st.session_state.scan_running = False
            st.session_state.scan_done = True
        elif msg["step"] == "__error__":
            st.session_state.scan_running = False
            st.error(f"掃描錯誤：{msg['message']}")
        else:
            st.session_state.log_entries.append(msg)

    # Show progress
    st.markdown("### ⚡ 即時掃描進度")
    log_html = '<div class="log-container">'
    step_icons = {
        "httpx": "🔍", "katana": "🕷️", "sslyze": "🔐",
        "nuclei": "🎯", "ai": "🤖", "done": "🏁",
    }
    for entry in st.session_state.log_entries:
        step = entry.get("step", "")
        icon = step_icons.get(step, "•")
        css_class = f"log-{step}" if step in step_icons else "log-done"
        log_html += (
            f'<div class="log-entry {css_class}">'
            f'{icon} {entry["message"]}'
            f"</div>"
        )
    log_html += "</div>"
    st.markdown(log_html, unsafe_allow_html=True)

    if st.session_state.scan_running:
        with st.spinner("掃描進行中…"):
            time.sleep(2)
        st.rerun()


# ─────────────────────────────────────────────────────────────────────────────
# Results Dashboard
# ─────────────────────────────────────────────────────────────────────────────
if st.session_state.scan_done and st.session_state.scan_results:
    results: dict[str, Any] = st.session_state.scan_results
    target = results.get("target", "")
    nuclei_data = results.get("nuclei", {})
    summary = nuclei_data.get("summary", {})
    findings = nuclei_data.get("findings", [])
    katana_data = results.get("katana", {})
    endpoints = katana_data.get("endpoints", [])
    httpx_data = results.get("httpx", {})
    httpx_results = httpx_data.get("results", [])
    sslyze_data = results.get("sslyze", {})
    duration = results.get("scan_duration_sec", 0)

    st.success(f"✅ 掃描完成！目標：**{target}** | 耗時：**{duration}** 秒")

    # ── Metric Cards ─────────────────────────────────────────────────
    st.markdown("### 📊 漏洞摘要")
    m_cols = st.columns(6)
    metric_data = [
        ("critical", "critical", "🔴 嚴重"),
        ("high",     "high",     "🟠 高危"),
        ("medium",   "medium",   "🟡 中危"),
        ("low",      "low",      "🟢 低危"),
        ("info",     "info",     "🔵 資訊"),
    ]
    with m_cols[0]:
        st.markdown(
            f'<div class="metric-card"><div class="value info">{len(endpoints)}</div>'
            f'<div class="label">端點數量</div></div>',
            unsafe_allow_html=True,
        )
    for col, (key, css, label) in zip(m_cols[1:], metric_data):
        val = summary.get(key, 0)
        with col:
            st.markdown(
                f'<div class="metric-card"><div class="value {css}">{val}</div>'
                f'<div class="label">{label}</div></div>',
                unsafe_allow_html=True,
            )
    st.markdown("<br>", unsafe_allow_html=True)

    # ── Tabs ─────────────────────────────────────────────────────────
    tab_recon, tab_endpoints, tab_ssl, tab_vulns, tab_report = st.tabs([
        "🔍 偵查結果",
        "🕷️ 端點列表",
        "🔐 SSL/TLS",
        "🎯 漏洞清單",
        "🤖 AI 安全報告",
    ])

    # Recon Tab
    with tab_recon:
        st.markdown("#### HTTPX 掃描結果")
        if httpx_results:
            for r in httpx_results:
                with st.expander(f"{r.get('url', '')} — {r.get('status_code', '')}"):
                    st.json(r)
        else:
            st.info("無 HTTPX 資料")

    # Endpoints Tab
    with tab_endpoints:
        st.markdown(f"#### 已發現 {len(endpoints)} 個端點")
        if endpoints:
            search = st.text_input("🔎 篩選端點", placeholder="/api", key="ep_filter")
            filtered = [e for e in endpoints if search.lower() in e.lower()] if search else endpoints
            st.markdown(f"顯示 **{len(filtered)}** / {len(endpoints)} 個端點")
            for ep in filtered:
                st.code(ep, language=None)
        else:
            st.info("無端點資料")

    # SSL/TLS Tab
    with tab_ssl:
        st.markdown("#### SSL/TLS 安全評估")
        if sslyze_data and "error" not in sslyze_data:
            cert = sslyze_data.get("certificate", {})
            if cert:
                st.markdown("**憑證資訊**")
                st.table({k: [v] for k, v in cert.items()})

            tls = sslyze_data.get("tls_protocols", {})
            if tls:
                st.markdown("**TLS 協議支援**")
                tls_rows = []
                for proto, info in tls.items():
                    supported = "✅" if info.get("supported") else "❌"
                    tls_rows.append({
                        "協議": proto,
                        "支援": supported,
                        "加密套件數": info.get("cipher_count", 0),
                    })
                st.table(tls_rows)

            vulns = sslyze_data.get("vulnerabilities", {})
            if vulns:
                st.markdown("**漏洞偵測**")
                for name, val in vulns.items():
                    icon = "🔴" if val else "✅"
                    st.markdown(f"{icon} **{name}**: `{val}`")
        elif "error" in sslyze_data:
            st.error(f"SSLyze 錯誤：{sslyze_data['error']}")
        else:
            st.info("無 SSL/TLS 資料")

    # Vulnerabilities Tab
    with tab_vulns:
        st.markdown(f"#### 漏洞清單（共 {len(findings)} 筆）")
        if findings:
            sev_filter = st.multiselect(
                "嚴重程度篩選",
                options=["critical", "high", "medium", "low", "info"],
                default=["critical", "high", "medium", "low", "info"],
                key="sev_filter",
            )
            filtered_findings = [
                f for f in findings
                if f.get("info", {}).get("severity", "").lower() in sev_filter
            ]
            st.markdown(f"顯示 **{len(filtered_findings)}** / {len(findings)} 筆")
            sev_css = {
                "critical": "finding-critical",
                "high": "finding-high",
                "medium": "finding-medium",
                "low": "finding-low",
                "info": "finding-info",
            }
            for f in filtered_findings:
                info = f.get("info", {})
                sev = info.get("severity", "info").lower()
                name = info.get("name", "未知漏洞")
                matcher = f.get("matcher-name", "")
                matched_at = f.get("matched-at", "")
                css = sev_css.get(sev, "finding-info")
                with st.expander(f"[{sev.upper()}] {name}"):
                    st.markdown(
                        f'<div class="{css}" style="padding:12px;border-radius:8px;">'
                        f"**描述：** {info.get('description', '無')}<br>"
                        f"**位置：** `{matched_at}`<br>"
                        f"**標籤：** {', '.join(info.get('tags', []))}<br>"
                        f"**參考：** {', '.join(info.get('reference', [])[:3])}"
                        f"</div>",
                        unsafe_allow_html=True,
                    )
                    st.json(f)
        else:
            st.success("🎉 未發現漏洞")

    # Report Tab
    with tab_report:
        simple_rep = results.get("simple_report", "")
        ai_rep = results.get("ai_report", "")

        st.markdown("#### 📄 自動化資安評估報告")
        
        # Notice box regarding simple vs detailed report
        st.info(
            "💡 **報告說明**：目前顯示的是由純 Python 規則引擎 (SimpleReporter) 秒級產出的【簡易版報告】。\n"
            "• 報告對應之 **HTML** (藍色專業主題) 與 **PDF** 檔案已自動儲存於 `outputs/` 目錄中。\n"
            "• 如需包含完整 PoC、專屬程式碼與深度趨勢分析的【詳細版報告】，可在左側邊欄輸入 API Key 執行線上 AI 分析，或於對話中指示 AI 載入 `.agents/skills/local_security_reporter/SKILL.md` 讀取 `scan_*.json` 來產出。"
        )

        rep_tabs = st.tabs(["📝 簡易版報告 (Python 規則引擎)", "🤖 詳細版報告 (AI 生成)"])

        with rep_tabs[0]:
            if simple_rep:
                st.markdown(simple_rep)
                st.download_button(
                    label="📥 下載簡易版 Markdown 報告",
                    data=simple_rep,
                    file_name=f"report_simple_{int(time.time())}.md",
                    mime="text/markdown",
                    key="dl_simple_md",
                )
            else:
                st.warning("尚無簡易版報告資料。")

        with rep_tabs[1]:
            if ai_rep and not ai_rep.startswith("❌"):
                st.markdown(ai_rep)
                st.download_button(
                    label="📥 下載詳細版 Markdown 報告",
                    data=ai_rep,
                    file_name=f"report_ai_{int(time.time())}.md",
                    mime="text/markdown",
                    key="dl_ai_md",
                )
            elif ai_rep.startswith("❌"):
                st.error(ai_rep)
            else:
                st.info("💡 尚未執行線上 AI 詳細報告分析。您可以在左側邊欄填入 API Key 後重新掃描，或使用本地 Agent 載入 Skill 進行生成。")

    # JSON Export
    st.divider()
    col_dl1, col_dl2 = st.columns(2)
    with col_dl1:
        json_str = json.dumps(
            {k: v for k, v in results.items() if k != "ai_report"},
            ensure_ascii=False, indent=2
        )
        st.download_button(
            "📥 下載完整 JSON 結果",
            data=json_str,
            file_name=f"scan_results_{int(time.time())}.json",
            mime="application/json",
        )

elif not st.session_state.scan_running and not st.session_state.scan_done:
    # Welcome screen
    st.markdown(
        """
        <div style="text-align:center; padding:60px 20px;">
            <div style="font-size:4rem; margin-bottom:16px;">🎯</div>
            <h2 style="color:#94a3b8; font-weight:400;">輸入目標 URL 並按下「開始掃描」</h2>
            <p style="color:#475569; max-width:600px; margin:0 auto;">
                本平台將自動執行 HTTPX 偵查 → Katana 爬蟲 → SSLyze SSL分析 → Nuclei 漏洞掃描，
                最後由 AI 產出繁體中文專業資安報告。
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )
