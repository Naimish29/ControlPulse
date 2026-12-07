"""ControlPulse AI — Interactive Enterprise Risk & Compliance Audit Workbench.

Run locally with:
    streamlit run app.py
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from dotenv import load_dotenv

from src.data_generator import DEFAULT_DB_PATH, generate_enterprise_dataset
from src.rag_auditor import DEFAULT_POLICY_PATH, PolicyRAGAuditor
from src.report_exporter import export_excel_deliverable, export_markdown_deliverable
from src.risk_engine import DEFAULT_SQL_PATH, parse_named_sql_queries, run_full_audit

PROJECT_ROOT = Path(__file__).resolve().parent
load_dotenv(PROJECT_ROOT / ".env")

st.set_page_config(
    page_title="ControlPulse AI | Enterprise Risk & Compliance Governance",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Consulting-grade custom CSS
st.markdown(
    """
    <style>
    .block-container { padding-top: 1.4rem; padding-bottom: 2rem; }
    .hero-banner {
        background: linear-gradient(135deg, #111827 0%, #1F2937 65%, #7C2D12 100%);
        color: #FFFFFF;
        padding: 1.25rem 1.6rem;
        border-radius: 10px;
        border-left: 6px solid #D04A02;
        margin-bottom: 1.2rem;
    }
    .hero-banner h1 { margin: 0; font-size: 1.65rem; font-weight: 700; color: #FFFFFF; }
    .hero-banner p { margin: 0.35rem 0 0 0; font-size: 0.94rem; color: #E5E7EB; }
    .kpi-card {
        background: #FFFFFF;
        border: 1px solid #E5E7EB;
        border-top: 4px solid #D04A02;
        border-radius: 8px;
        padding: 0.85rem 1rem;
        box-shadow: 0 1px 2px rgba(0,0,0,0.04);
    }
    .kpi-label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: #6B7280; font-weight: 600; }
    .kpi-value { font-size: 1.55rem; font-weight: 700; color: #111827; margin-top: 0.2rem; }
    .kpi-sub { font-size: 0.78rem; color: #4B5563; margin-top: 0.15rem; }
    .sev-badge {
        display: inline-block; padding: 0.18rem 0.55rem; border-radius: 999px;
        font-size: 0.78rem; font-weight: 700;
    }
    .sev-Critical { background: #FEE2E2; color: #991B1B; }
    .sev-High { background: #FFEDD5; color: #9A3412; }
    .sev-Medium { background: #FEF9C3; color: #854D0E; }
    .rag-box {
        background: #F9FAFB; border: 1px solid #D1D5DB; border-left: 5px solid #D04A02;
        border-radius: 8px; padding: 1rem 1.2rem; margin-top: 0.5rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def _ensure_database_exists() -> None:
    if not DEFAULT_DB_PATH.exists():
        generate_enterprise_dataset(db_path=DEFAULT_DB_PATH, n_records=5000, seed=42, drift_shift=False)


@st.cache_data(show_spinner="Running SQL + Pandas + Isolation Forest audit pipeline...")
def load_audit_results(db_mtime: float, contamination: float):
    _ = db_mtime  # cache key tied to DB modification time
    return run_full_audit(
        db_path=DEFAULT_DB_PATH,
        sql_path=DEFAULT_SQL_PATH,
        contamination=contamination,
    )


@st.cache_resource
def load_rag_auditor(api_key: str, model_name: str) -> PolicyRAGAuditor:
    return PolicyRAGAuditor(
        policy_path=DEFAULT_POLICY_PATH,
        api_key=api_key,
        model_name=model_name,
    )


_ensure_database_exists()

# ------------------------------------------------------------------
# Sidebar Controls
# ------------------------------------------------------------------
with st.sidebar:
    st.markdown("### 🛡️ ControlPulse AI")
    st.caption("Enterprise Risk, Data Governance & AI Model Assurance")
    st.divider()

    st.subheader("1. Audit Data & ML Controls")
    simulate_drift = st.toggle(
        "Simulate Covariate Drift (Current Window)",
        value=False,
        help="Injects a +45% spend distribution shift in the recent 30-day batch to test SR 11-7 PSI Drift alerts.",
    )
    contamination = st.slider(
        "Isolation Forest Sensitivity",
        min_value=0.005,
        max_value=0.040,
        value=0.015,
        step=0.005,
        format="%.3f",
        help="Expected proportion of behavioral anomalies in the baseline distribution.",
    )

    if st.button("🔄 Regenerate 5,000-Row Audit DB", use_container_width=True):
        with st.spinner("Generating 5,000 synthetic transactions & seeding SQLite..."):
            generate_enterprise_dataset(
                db_path=DEFAULT_DB_PATH,
                n_records=5000,
                seed=42,
                drift_shift=simulate_drift,
            )
            st.cache_data.clear()
        st.success("SQLite audit database regenerated.")

    st.divider()
    st.subheader("2. GenAI / RAG Configuration")
    env_key = os.getenv("GEMINI_API_KEY", "").strip()
    custom_key = st.text_input(
        "Gemini API Key (Optional)",
        value=env_key,
        type="password",
        placeholder="Leave blank for Offline Fallback Mode",
    )
    model_name = st.text_input("Gemini Model", value=os.getenv("GEMINI_MODEL", "gemini-2.5-flash"))
    prefer_llm = st.toggle(
        "Use Live Gemini Explanations",
        value=bool(custom_key),
        disabled=not bool(custom_key),
        help="Automatically uses deterministic Offline Rule-Mapped Fallback Mode when no key is provided.",
    )

    if custom_key and prefer_llm:
        st.success(f"Mode: Live Gemini RAG ({model_name})")
    else:
        st.info("Mode: Offline Rule-Mapped Fallback")

db_mtime = DEFAULT_DB_PATH.stat().st_mtime
audit_res = load_audit_results(db_mtime=db_mtime, contamination=contamination)
rag = load_rag_auditor(api_key=custom_key, model_name=model_name)

with st.sidebar:
    st.divider()
    st.subheader("3. Client Audit Deliverables")

    @st.cache_data(show_spinner=False)
    def _build_deliverables(_mtime: float, _contam: float):
        xlsx_bytes = export_excel_deliverable(audit_res, rag, prefer_llm=False)
        md_str = export_markdown_deliverable(audit_res, rag, top_n_findings=12)
        csv_bytes = audit_res.exceptions_df.to_csv(index=False).encode("utf-8")
        return xlsx_bytes, md_str, csv_bytes

    xlsx_data, md_data, csv_data = _build_deliverables(db_mtime, contamination)

    st.download_button(
        label="📊 Download Excel Deliverable (.xlsx)",
        data=xlsx_data,
        file_name="ControlPulse_Client_Audit_Deliverable.xlsx",
        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        use_container_width=True,
    )
    st.download_button(
        label="📝 Download Executive Summary (.md)",
        data=md_data,
        file_name="ControlPulse_Executive_Audit_Report.md",
        mime="text/markdown",
        use_container_width=True,
    )
    st.download_button(
        label="📄 Export Exceptions Register (.csv)",
        data=csv_data,
        file_name="ControlPulse_Exceptions_Register.csv",
        mime="text/csv",
        use_container_width=True,
    )

# ------------------------------------------------------------------
# Hero Header
# ------------------------------------------------------------------
st.markdown(
    """
    <div class="hero-banner">
        <h1>ControlPulse AI — Enterprise Risk & Compliance Governance Platform</h1>
        <p>Automated Internal Controls (SOX 404), Procurement Fraud, PII Data Governance, Isolation Forest Behavioral Scoring & Policy RAG Workbench</p>
    </div>
    """,
    unsafe_allow_html=True,
)

# ------------------------------------------------------------------
# Executive KPI Strip
# ------------------------------------------------------------------
kpis = audit_res.kpis
c1, c2, c3, c4, c5 = st.columns(5)

with c1:
    st.markdown(
        f"""<div class="kpi-card">
            <div class="kpi-label">Transactions Audited</div>
            <div class="kpi-value">{kpis['total_transactions']:,}</div>
            <div class="kpi-sub">Total Volume: ${kpis['total_volume_usd']:,.0f}</div>
        </div>""",
        unsafe_allow_html=True,
    )
with c2:
    st.markdown(
        f"""<div class="kpi-card">
            <div class="kpi-label">Control Pass Rate</div>
            <div class="kpi-value">{kpis['control_pass_rate_pct']:.2f}%</div>
            <div class="kpi-sub">{kpis['unique_flagged_transactions']:,} unique records flagged</div>
        </div>""",
        unsafe_allow_html=True,
    )
with c3:
    st.markdown(
        f"""<div class="kpi-card">
            <div class="kpi-label">Flagged Exposure</div>
            <div class="kpi-value">${kpis['flagged_exposure_usd']:,.0f}</div>
            <div class="kpi-sub">{kpis['total_exceptions']:,} total rule exceptions</div>
        </div>""",
        unsafe_allow_html=True,
    )
with c4:
    st.markdown(
        f"""<div class="kpi-card">
            <div class="kpi-label">Critical / High Alerts</div>
            <div class="kpi-value">{kpis['critical_count']} / {kpis['high_count']}</div>
            <div class="kpi-sub">Medium Severity: {kpis['medium_count']}</div>
        </div>""",
        unsafe_allow_html=True,
    )
with c5:
    st.markdown(
        f"""<div class="kpi-card">
            <div class="kpi-label">ML Governance & Drift</div>
            <div class="kpi-value">+{kpis['ml_net_new_discoveries']} ML</div>
            <div class="kpi-sub">{kpis['drift_status']}</div>
        </div>""",
        unsafe_allow_html=True,
    )

st.write("")

# ------------------------------------------------------------------
# Main Audit Workbench Tabs
# ------------------------------------------------------------------
tab_overview, tab_workbench, tab_ml, tab_rag, tab_sql = st.tabs(
    [
        "📈 Executive Overview",
        "🔍 Exception Workbench & AI Rationale",
        "🤖 Isolation Forest & Model Drift",
        "📚 Policy RAG Copilot",
        "🗄️ SQL Rules & Data Lineage",
    ]
)

# ==================== TAB 1: EXECUTIVE OVERVIEW ====================
with tab_overview:
    col_l, col_r = st.columns([1.25, 1.0])

    with col_l:
        st.subheader("Financial Exposure & Findings by Control Rule")
        rule_df = audit_res.rule_summary_df.copy()
        fig_rule = px.bar(
            rule_df.sort_values("exposure_usd", ascending=True),
            x="exposure_usd",
            y="rule_id",
            color="severity",
            orientation="h",
            text="exception_count",
            color_discrete_map={
                "Critical": "#B91C1C",
                "High": "#D04A02",
                "Medium": "#CA8A04",
                "Low": "#15803D",
            },
            labels={"exposure_usd": "Exposure (USD)", "rule_id": "Audit Rule", "exception_count": "Flags"},
            height=410,
        )
        fig_rule.update_traces(texttemplate="%{text} flags", textposition="outside")
        fig_rule.update_layout(margin=dict(l=10, r=40, t=20, b=20), legend_title_text="Severity")
        st.plotly_chart(fig_rule, use_container_width=True)

    with col_r:
        st.subheader("Departmental Risk Concentration")
        dept_df = (
            audit_res.exceptions_df.groupby(["department", "severity"], as_index=False)
            .agg(exceptions=("exception_id", "count"), exposure=("amount_usd", "sum"))
        )
        fig_dept = px.bar(
            dept_df,
            x="department",
            y="exceptions",
            color="severity",
            barmode="stack",
            color_discrete_map={
                "Critical": "#B91C1C",
                "High": "#D04A02",
                "Medium": "#CA8A04",
            },
            labels={"department": "Department", "exceptions": "Flagged Exceptions"},
            height=410,
        )
        fig_dept.update_layout(margin=dict(l=10, r=10, t=20, b=20), xaxis_tickangle=-25)
        st.plotly_chart(fig_dept, use_container_width=True)

    st.subheader("Assurance Summary Matrix (Rule → Policy Mapping)")
    st.dataframe(
        rule_df.style.format({"exposure_usd": "${:,.2f}"}),
        use_container_width=True,
        hide_index=True,
    )

# ==================== TAB 2: EXCEPTION WORKBENCH & AI RATIONALE ====================
with tab_workbench:
    exc_df = audit_res.exceptions_df.copy()

    f1, f2, f3, f4, f5 = st.columns(5)
    with f1:
        sel_sev = st.multiselect(
            "Severity",
            options=["Critical", "High", "Medium"],
            default=["Critical", "High", "Medium"],
        )
    with f2:
        sel_layer = st.multiselect(
            "Detection Layer",
            options=sorted(exc_df["detection_layer"].unique().tolist()),
            default=sorted(exc_df["detection_layer"].unique().tolist()),
        )
    with f3:
        sel_policy = st.multiselect(
            "Policy Clause",
            options=sorted(exc_df["policy_id"].unique().tolist()),
            default=[],
            placeholder="All Policies",
        )
    with f4:
        sel_dept = st.multiselect(
            "Department",
            options=sorted(exc_df["department"].dropna().unique().tolist()),
            default=[],
            placeholder="All Departments",
        )
    with f5:
        search_q = st.text_input("Search Txn / Vendor / ID", placeholder="e.g., TXN-04 or VND-")

    filtered = exc_df[
        exc_df["severity"].isin(sel_sev) & exc_df["detection_layer"].isin(sel_layer)
    ]
    if sel_policy:
        filtered = filtered[filtered["policy_id"].isin(sel_policy)]
    if sel_dept:
        filtered = filtered[filtered["department"].isin(sel_dept)]
    if search_q.strip():
        q = search_q.strip().lower()
        mask = (
            filtered["transaction_id"].astype(str).str.lower().str.contains(q)
            | filtered["exception_id"].astype(str).str.lower().str.contains(q)
            | filtered["vendor_id"].astype(str).str.lower().str.contains(q)
            | filtered["requester_id"].astype(str).str.lower().str.contains(q)
            | filtered["finding_detail"].astype(str).str.lower().str.contains(q)
        )
        filtered = filtered[mask]

    st.caption(f"Showing **{len(filtered):,}** of **{len(exc_df):,}** flagged exceptions.")

    display_cols = [
        "exception_id",
        "transaction_id",
        "severity",
        "policy_id",
        "rule_id",
        "detection_layer",
        "record_type",
        "department",
        "amount_usd",
        "ml_risk_score",
        "finding_detail",
    ]
    st.dataframe(
        filtered[display_cols].style.format({"amount_usd": "${:,.2f}", "ml_risk_score": "{:.1f}"}),
        use_container_width=True,
        height=310,
        hide_index=True,
    )

    st.divider()
    st.subheader("🧠 AI Audit Explanation & Policy Remediation Panel")

    if filtered.empty:
        st.warning("No exceptions match the current filter criteria.")
    else:
        options_map = {
            f"{r['exception_id']} | {r['transaction_id']} | {r['severity']} | {r['policy_id']} (${float(r['amount_usd']):,.2f})": r
            for r in filtered.head(150).to_dict("records")
        }
        selected_label = st.selectbox(
            "Select a Flagged Exception to Generate Policy-Grounded Audit Rationale",
            options=list(options_map.keys()),
        )
        selected_row = options_map[selected_label]

        explanation = rag.explain_exception(selected_row, prefer_llm=prefer_llm)

        left_p, right_p = st.columns([1.45, 1.0])
        with left_p:
            sev = str(selected_row["severity"])
            st.markdown(
                f"""
                <div class="rag-box">
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <span><span class="sev-badge sev-{sev}">{sev.upper()}</span>
                        &nbsp;<strong>{explanation.policy_id} — {explanation.policy_title}</strong></span>
                        <span style="font-size:0.8rem; color:#4B5563;">Retrieval Cosine Sim: <strong>{explanation.similarity_score:.2f}</strong> | {explanation.mode_used}</span>
                    </div>
                    <p style="margin-top:0.75rem; margin-bottom:0.4rem;"><strong>Plain-English Risk Rationale:</strong></p>
                    <p style="margin-top:0; color:#1F2937;">{explanation.risk_rationale}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.markdown("#### Recommended Remediation Steps")
            for idx_s, step in enumerate(explanation.remediation_steps, start=1):
                st.markdown(f"**{idx_s}.** {step}")

        with right_p:
            st.markdown("#### Transaction & Control Evidence")
            evidence = {
                "Transaction ID": selected_row.get("transaction_id"),
                "Record Type": selected_row.get("record_type"),
                "Timestamp": selected_row.get("transaction_timestamp"),
                "Amount (USD)": f"${float(selected_row.get('amount_usd', 0)):,.2f}",
                "Department": selected_row.get("department"),
                "Requester ID": selected_row.get("requester_id"),
                "Approver ID": selected_row.get("approver_id") or "NULL",
                "Approver Role": selected_row.get("approver_role") or "NULL",
                "Vendor ID": selected_row.get("vendor_id") or "N/A",
                "ML Anomaly Score": f"{selected_row.get('ml_risk_score', 0):.1f} / 100",
                "ML Feature Drivers": selected_row.get("feature_attribution") or "Within normal multi-feature bounds",
            }
            st.table(pd.DataFrame(evidence.items(), columns=["Attribute", "Observed Value"]))

            with st.expander("View Retrieved Policy Mandate Text"):
                st.caption(explanation.policy_section)
                st.write(explanation.policy_excerpt)

# ==================== TAB 3: ISOLATION FOREST & MODEL DRIFT ====================
with tab_ml:
    drift = audit_res.drift_report
    st.subheader("AI Model Control & Drift Check Report (SR 11-7 / POL-AIMR-501)")

    d1, d2, d3, d4 = st.columns(4)
    d1.metric("Governance Status", str(drift["status"]))
    d2.metric("Max Feature PSI", f"{drift['max_psi']:.4f}", delta=f"Threshold: {drift['psi_threshold']}")
    d3.metric(
        "Current Anomaly Rate",
        f"{drift['current_anomaly_rate_pct']:.2f}%",
        delta=f"{drift['rate_shift_pp']:+.2f} pp vs Baseline",
    )
    d4.metric("Baseline / Current Rows", f"{drift['baseline_count']:,} / {drift['current_count']:,}")

    if drift["status"] == "Recalibration Required":
        st.error(f"**Model Governance Alert:** {drift['recommended_action']}")
    elif drift["status"] == "Watch / Moderate Drift":
        st.warning(f"**Model Governance Watch:** {drift['recommended_action']}")
    else:
        st.success(f"**Model Governance Attestation:** {drift['recommended_action']}")

    col_psi, col_dist = st.columns(2)
    with col_psi:
        psi_df = pd.DataFrame(
            [{"Feature": k, "PSI": v} for k, v in drift["psi_by_feature"].items()]
        )
        fig_psi = px.bar(
            psi_df,
            x="Feature",
            y="PSI",
            title="Population Stability Index (PSI) by Monitored Feature",
            color="PSI",
            color_continuous_scale=["#15803D", "#CA8A04", "#B91C1C"],
            range_color=[0, 0.35],
            height=360,
        )
        fig_psi.add_hline(y=0.25, line_dash="dash", line_color="#B91C1C", annotation_text="Recalibration Threshold (0.25)")
        fig_psi.add_hline(y=0.10, line_dash="dot", line_color="#CA8A04", annotation_text="Watch (0.10)")
        fig_psi.update_layout(margin=dict(l=10, r=10, t=40, b=20))
        st.plotly_chart(fig_psi, use_container_width=True)

    with col_dist:
        txn_df = audit_res.transactions_df
        fig_hist = px.histogram(
            txn_df,
            x="ml_risk_score",
            color="audit_batch",
            barmode="overlay",
            nbins=40,
            histnorm="probability density",
            title="Isolation Forest Risk Score Distribution (Baseline vs. Current)",
            color_discrete_map={"Baseline": "#374151", "Current": "#D04A02"},
            height=360,
        )
        fig_hist.update_layout(margin=dict(l=10, r=10, t=40, b=20))
        st.plotly_chart(fig_hist, use_container_width=True)

    st.subheader("Top Behavioral Outliers Flagged by Isolation Forest")
    ml_only_df = audit_res.exceptions_df[
        audit_res.exceptions_df["detection_layer"] == "Isolation Forest ML"
    ].head(30)
    st.dataframe(
        ml_only_df[
            [
                "exception_id",
                "transaction_id",
                "record_type",
                "department",
                "amount_usd",
                "ml_risk_score",
                "feature_attribution",
            ]
        ].style.format({"amount_usd": "${:,.2f}", "ml_risk_score": "{:.1f}"}),
        use_container_width=True,
        hide_index=True,
    )

# ==================== TAB 4: POLICY RAG COPILOT ====================
with tab_rag:
    st.subheader("Enterprise Risk & Compliance Policy Copilot")
    st.caption("Ask policy questions grounded in `docs/enterprise_risk_policy.md` using local TF-IDF retrieval + Gemini/Offline Fallback.")

    sample_qs = [
        "What is the approval requirement for vendor payouts above $50,000?",
        "How should PII such as SSNs or credit card numbers in payment memos be handled?",
        "What triggers Isolation Forest model recalibration under AI Model Risk policy?",
        "What constitutes a split purchase structuring violation?",
    ]
    chosen_sample = st.selectbox("Quick Sample Questions", ["(Type custom question below)"] + sample_qs)
    user_q = st.text_input(
        "Ask a Compliance Question",
        value="" if chosen_sample.startswith("(Type") else chosen_sample,
        placeholder="e.g., What is the receipt requirement for employee travel expenses?",
    )

    if st.button("🔎 Query Policy Knowledge Base", type="primary") and user_q.strip():
        ans = rag.ask_policy_copilot(user_q.strip(), prefer_llm=prefer_llm)
        st.markdown(f"**Engine:** `{ans['mode']}`")
        st.markdown(ans["answer"])
        st.caption(
            "Retrieved Clauses: "
            + " | ".join(f"{pid} ({title}, sim={sim:.2f})" for pid, title, sim in ans["citations"])
        )

    st.divider()
    st.subheader("Indexed Policy Clause Library")
    for chunk in rag.chunks:
        with st.expander(f"[{chunk.policy_id}] {chunk.title} — {chunk.section}"):
            st.markdown(f"**Control Objective:** {chunk.control_objective}")
            st.markdown(f"**Policy Mandate:** {chunk.policy_mandate}")
            st.markdown(f"**Required Remediation:** {chunk.required_remediation}")

# ==================== TAB 5: SQL RULES & DATA LINEAGE ====================
with tab_sql:
    st.subheader("Deterministic SQL Audit Queries (`sql/risk_rules.sql`)")
    queries = parse_named_sql_queries(DEFAULT_SQL_PATH)
    sel_sql_name = st.selectbox("Inspect Named SQL Audit Rule", list(queries.keys()))
    st.code(queries[sel_sql_name], language="sql")

    st.divider()
    st.subheader("SQLite Database Schema & Live Table Preview (`data/enterprise_audit.db`)")
    tbl_choice = st.radio("Select SQLite Table", ["transactions", "vendors", "employees"], horizontal=True)
    with sqlite3.connect(DEFAULT_DB_PATH) as conn:
        preview_df = pd.read_sql_query(f"SELECT * FROM {tbl_choice} LIMIT 50", conn)
        total_cnt = pd.read_sql_query(f"SELECT COUNT(*) AS cnt FROM {tbl_choice}", conn).iloc[0]["cnt"]
    st.caption(f"Table `{tbl_choice}` — Total Rows: **{int(total_cnt):,}** (showing first 50)")
    st.dataframe(preview_df, use_container_width=True, height=300, hide_index=True)
