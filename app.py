import streamlit as st
from core.graph import build_security_graph
from dotenv import load_dotenv

load_dotenv()

st.set_page_config(
    page_title="AI Code Security Auditor",
    page_icon="🔐",
    layout="wide"
)

st.markdown("""
<style>
.stApp { background-color: #0a0f1e; color: #f1f5f9; }
.critical { background:#450a0a; border-left:4px solid #ef4444;
            padding:10px; border-radius:5px; margin:4px 0; }
.high     { background:#431407; border-left:4px solid #f97316;
            padding:10px; border-radius:5px; margin:4px 0; }
.medium   { background:#422006; border-left:4px solid #f59e0b;
            padding:10px; border-radius:5px; margin:4px 0; }
.low      { background:#052e16; border-left:4px solid #10b981;
            padding:10px; border-radius:5px; margin:4px 0; }
.score-box{ text-align:center; padding:20px;
            border-radius:10px; margin:10px 0; }
</style>
""", unsafe_allow_html=True)

st.title("🔐 AI Code Security Auditor")
st.caption(
    "Multi-Agent Security Scanner powered by "
    "LangGraph + Groq"
)

# Session state
if "result" not in st.session_state:
    st.session_state.result = None

# ── Input Section ────────────────────────────────────────────
col1, col2 = st.columns([1, 1.5])

with col1:
    st.subheader("📝 Input Code")

    language = st.selectbox(
        "Language",
        ["Python", "JavaScript", "Java",
         "PHP", "Go", "TypeScript", "Other"]
    )

    # Upload or paste
    tab_paste, tab_upload = st.tabs(
        ["Paste Code", "Upload File"]
    )

    with tab_paste:
        code_input = st.text_area(
            "Paste your code here",
            height=300,
            placeholder="def login(username, password):\n    ..."
        )

    with tab_upload:
        uploaded = st.file_uploader(
            "Upload code file",
            type=["py", "js", "java", "php",
                  "go", "ts", "txt"]
        )
        if uploaded:
            code_input = uploaded.read().decode("utf-8")
            st.success(f"✅ {uploaded.name} loaded!")
            st.code(code_input[:500] + "...", language="python")

    if st.button(
        "🔍 Run Security Audit",
        use_container_width=True,
        type="primary"
    ):
        if not code_input:
            st.error("Please paste or upload code!")
        else:
            with st.spinner(
                "🔐 Running multi-agent security scan..."
            ):
                graph = build_security_graph()
                result = graph.invoke({
                    "code": code_input,
                    "language": language,
                    "vulnerabilities": [],
                    "owasp_issues": [],
                    "quality_issues": [],
                    "fixed_code": "",
                    "security_score": 0,
                    "severity_counts": {},
                    "final_report": "",
                    "needs_deep_scan": False
                })
                st.session_state.result = result
                st.rerun()

# ── Results Section ───────────────────────────────────────────
with col2:
    if st.session_state.result:
        r = st.session_state.result
        score = r["security_score"]
        counts = r["severity_counts"]

        # Score display
        if score >= 80:
            color = "#10b981"
            verdict = "SECURE ✅"
        elif score >= 60:
            color = "#f59e0b"
            verdict = "NEEDS IMPROVEMENT 🟡"
        elif score >= 40:
            color = "#f97316"
            verdict = "HIGH RISK 🟠"
        else:
            color = "#ef4444"
            verdict = "CRITICAL RISK 🔴"

        st.markdown(f"""
        <div class="score-box"
             style="background:#1e293b;
                    border:2px solid {color}">
            <h1 style="color:{color};margin:0">
                {score}/100
            </h1>
            <h3 style="color:{color};margin:5px 0">
                {verdict}
            </h3>
            <div style="display:flex;
                        justify-content:center;
                        gap:20px; margin-top:10px">
                <span style="color:#ef4444">
                    🔴 {counts.get('CRITICAL',0)} Critical
                </span>
                <span style="color:#f97316">
                    🟠 {counts.get('HIGH',0)} High
                </span>
                <span style="color:#f59e0b">
                    🟡 {counts.get('MEDIUM',0)} Medium
                </span>
                <span style="color:#10b981">
                    🟢 {counts.get('LOW',0)} Low
                </span>
            </div>
        </div>
        """, unsafe_allow_html=True)

        # Result tabs
        tab1, tab2, tab3, tab4, tab5 = st.tabs([
            "⚠️ Vulnerabilities",
            "🛡️ OWASP",
            "📊 Quality",
            "🔧 Fixed Code",
            "📋 Report"
        ])

        with tab1:
            vulns = r["vulnerabilities"]
            if vulns:
                for v in vulns:
                    sev = v.get("severity", "").upper()
                    css = {
                        "CRITICAL": "critical",
                        "HIGH": "high",
                        "MEDIUM": "medium",
                        "LOW": "low"
                    }.get(sev, "low")
                    
                    st.markdown(f"""
                    <div class="{css}">
                        <b>{sev}: {v.get('type','')}</b><br/>
                        {v.get('description','')}<br/>
                        <i>Exploit: {v.get('exploit','')}</i>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.success("No vulnerabilities detected!")

        with tab2:
            for issue in r["owasp_issues"]:
                status = issue.get("status", "")
                color = (
                    "critical" if status == "VIOLATED"
                    else "low"
                )
                st.markdown(f"""
                <div class="{color}">
                    <b>{issue.get('category','')}</b>
                    — {status}<br/>
                    {issue.get('detail','')}
                </div>
                """, unsafe_allow_html=True)

        with tab3:
            for issue in r["quality_issues"]:
                st.warning(issue)

        with tab4:
            if r["fixed_code"]:
                st.success("✅ Auto-fixed code generated!")
                st.code(
                    r["fixed_code"],
                    language=language.lower()
                )
                st.download_button(
                    "⬇️ Download Fixed Code",
                    r["fixed_code"],
                    file_name="secure_code.py",
                    mime="text/plain"
                )
            else:
                st.info("No fixes required!")

        with tab5:
            st.markdown(r["final_report"])
            st.download_button(
                "⬇️ Download Report",
                r["final_report"],
                file_name="security_report.md",
                mime="text/markdown"
            )

    else:
        st.markdown("""
        <div style='text-align:center;
                    padding:60px; color:#64748B;'>
            <h2>🔐</h2>
            <h3>Paste your code and run security audit</h3>
            <p>
                Vulnerability Scanner • OWASP Checker<br/>
                Code Quality • Auto-Fix Generator
            </p>
        </div>
        """, unsafe_allow_html=True)

st.markdown("---")
st.caption(
    "🔐 AI Code Security Auditor · "
    "LangGraph + Groq · "
    "Educational purposes only"
)