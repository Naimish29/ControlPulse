"""ControlPulse AI — Client Audit Deliverable Exporter (.xlsx & .md).

Generates executive-ready PwC Risk Consulting deliverables:
1. Formatted multi-sheet Excel workbook (`openpyxl`) with KPI summary,
   styled Exception Register, Rule/Policy Matrix, and AI Model Drift Governance.
2. Board-ready Markdown Executive Audit Summary with policy citations and
   remediation roadmap.
"""

from __future__ import annotations

from datetime import datetime
from io import BytesIO
from typing import Dict, List

import pandas as pd
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from src.rag_auditor import PolicyRAGAuditor
from src.risk_engine import AuditRunResult

# PwC-inspired neutral & amber-crimson executive palette
HEADER_FILL = PatternFill(start_color="1F2937", end_color="1F2937", fill_type="solid")
SUBHEADER_FILL = PatternFill(start_color="374151", end_color="374151", fill_type="solid")
ACCENT_FILL = PatternFill(start_color="D04A02", end_color="D04A02", fill_type="solid")
ZEBRA_FILL = PatternFill(start_color="F9FAFB", end_color="F9FAFB", fill_type="solid")

SEVERITY_FILLS = {
    "Critical": PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid"),
    "High": PatternFill(start_color="FFEDD5", end_color="FFEDD5", fill_type="solid"),
    "Medium": PatternFill(start_color="FEF9C3", end_color="FEF9C3", fill_type="solid"),
    "Low": PatternFill(start_color="DCFCE7", end_color="DCFCE7", fill_type="solid"),
}

SEVERITY_FONTS = {
    "Critical": Font(name="Calibri", size=10, bold=True, color="991B1B"),
    "High": Font(name="Calibri", size=10, bold=True, color="9A3412"),
    "Medium": Font(name="Calibri", size=10, bold=True, color="854D0E"),
    "Low": Font(name="Calibri", size=10, bold=True, color="166534"),
}

THIN_BORDER = Border(
    left=Side(style="thin", color="D1D5DB"),
    right=Side(style="thin", color="D1D5DB"),
    top=Side(style="thin", color="D1D5DB"),
    bottom=Side(style="thin", color="D1D5DB"),
)


def _style_table_sheet(ws, df: pd.DataFrame, start_row: int = 1, severity_col_name: str | None = None) -> None:
    headers = list(df.columns)
    for col_idx, header in enumerate(headers, start=1):
        cell = ws.cell(row=start_row, column=col_idx, value=str(header).replace("_", " ").title())
        cell.fill = HEADER_FILL
        cell.font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = THIN_BORDER

    ws.row_dimensions[start_row].height = 24

    for r_offset, row in enumerate(df.itertuples(index=False), start=1):
        excel_row = start_row + r_offset
        is_zebra = r_offset % 2 == 0
        for col_idx, val in enumerate(row, start=1):
            col_name = headers[col_idx - 1]
            clean_val = "" if pd.isna(val) else val
            cell = ws.cell(row=excel_row, column=col_idx, value=clean_val)
            cell.font = Font(name="Calibri", size=10, color="111827")
            cell.border = THIN_BORDER
            cell.alignment = Alignment(vertical="top", wrap_text=True)

            if "usd" in col_name.lower() or "amount" in col_name.lower() or "exposure" in col_name.lower():
                if isinstance(clean_val, (int, float)):
                    cell.number_format = "$#,##0.00"
                    cell.alignment = Alignment(horizontal="right", vertical="top")
            elif "score" in col_name.lower() or "psi" in col_name.lower():
                if isinstance(clean_val, (int, float)):
                    cell.number_format = "0.00"
                    cell.alignment = Alignment(horizontal="right", vertical="top")

            if severity_col_name and col_name == severity_col_name and str(clean_val) in SEVERITY_FILLS:
                cell.fill = SEVERITY_FILLS[str(clean_val)]
                cell.font = SEVERITY_FONTS[str(clean_val)]
                cell.alignment = Alignment(horizontal="center", vertical="top")
            elif is_zebra:
                cell.fill = ZEBRA_FILL

    ws.freeze_panes = f"A{start_row + 1}"
    ws.auto_filter.ref = f"A{start_row}:{get_column_letter(len(headers))}{start_row + len(df)}"

    for col_idx, col_name in enumerate(headers, start=1):
        col_letter = get_column_letter(col_idx)
        max_len = max(
            [len(str(col_name)) + 4]
            + [min(len(str(v)), 48) for v in df[col_name].head(60).tolist()]
        )
        ws.column_dimensions[col_letter].width = max(13, min(max_len + 3, 52))


def export_excel_deliverable(
    audit_result: AuditRunResult,
    rag_auditor: PolicyRAGAuditor,
    prefer_llm: bool = False,
) -> bytes:
    """Create a formatted multi-sheet Excel audit deliverable and return bytes."""
    wb = Workbook()

    # 1. Executive Summary Sheet
    ws_exec = wb.active
    ws_exec.title = "Executive Summary"
    ws_exec["A1"] = "ControlPulse AI — Enterprise Risk & Compliance Audit Deliverable"
    ws_exec["A1"].font = Font(name="Calibri", size=16, bold=True, color="FFFFFF")
    ws_exec["A1"].fill = ACCENT_FILL
    ws_exec.merge_cells("A1:D1")
    ws_exec.row_dimensions[1].height = 30

    ws_exec["A2"] = f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Methodology: SQL + Pandas + Isolation Forest + Policy RAG"
    ws_exec["A2"].font = Font(name="Calibri", size=10, italic=True, color="4B5563")
    ws_exec.merge_cells("A2:D2")

    kpis = audit_result.kpis
    kpi_rows = [
        ("Total Transactions Audited", kpis["total_transactions"], "#,##0"),
        ("Total Transaction Volume (USD)", kpis["total_volume_usd"], "$#,##0.00"),
        ("Total Control Exceptions Flagged", kpis["total_exceptions"], "#,##0"),
        ("Unique Flagged Transactions", kpis["unique_flagged_transactions"], "#,##0"),
        ("Flagged Financial Exposure (USD)", kpis["flagged_exposure_usd"], "$#,##0.00"),
        ("Overall Control Pass Rate (%)", kpis["control_pass_rate_pct"] / 100.0, "0.00%"),
        ("Critical Severity Findings", kpis["critical_count"], "#,##0"),
        ("High Severity Findings", kpis["high_count"], "#,##0"),
        ("Medium Severity Findings", kpis["medium_count"], "#,##0"),
        ("ML-Only Net New Discoveries", kpis["ml_net_new_discoveries"], "#,##0"),
        ("AI Model Drift Governance Status", kpis["drift_status"], "@"),
    ]

    ws_exec["A4"] = "Executive Audit Metric"
    ws_exec["B4"] = "Observed Value"
    for col in ("A4", "B4"):
        ws_exec[col].fill = HEADER_FILL
        ws_exec[col].font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
        ws_exec[col].border = THIN_BORDER

    for idx, (label, val, num_fmt) in enumerate(kpi_rows, start=5):
        c1 = ws_exec.cell(row=idx, column=1, value=label)
        c2 = ws_exec.cell(row=idx, column=2, value=val)
        c1.font = Font(name="Calibri", size=10, bold=True, color="111827")
        c2.font = Font(name="Calibri", size=10, color="111827")
        c2.number_format = num_fmt
        c1.border = THIN_BORDER
        c2.border = THIN_BORDER
        if idx % 2 == 0:
            c1.fill = ZEBRA_FILL
            c2.fill = ZEBRA_FILL

    ws_exec.column_dimensions["A"].width = 40
    ws_exec.column_dimensions["B"].width = 32
    ws_exec.column_dimensions["C"].width = 24
    ws_exec.column_dimensions["D"].width = 24

    # 2. Control Exceptions Sheet (enriched with offline RAG policy rationale & remediation)
    ws_exc = wb.create_sheet(title="Control Exceptions")
    exc_export = audit_result.exceptions_df.copy()

    # Attach policy rationale & primary remediation for top 250 or all rows cleanly
    rationales: List[str] = []
    remediations: List[str] = []
    for row in exc_export.to_dict("records"):
        exp = rag_auditor.explain_exception(row, prefer_llm=prefer_llm)
        rationales.append(exp.risk_rationale)
        remediations.append(" | ".join(exp.remediation_steps))

    exc_export["policy_risk_rationale"] = rationales
    exc_export["recommended_remediation"] = remediations

    cols_order = [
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
        "requester_id",
        "approver_id",
        "vendor_id",
        "transaction_timestamp",
        "finding_detail",
        "policy_risk_rationale",
        "recommended_remediation",
    ]
    cols_present = [c for c in cols_order if c in exc_export.columns]
    _style_table_sheet(ws_exc, exc_export[cols_present], start_row=1, severity_col_name="severity")

    # 3. Rule & Policy Matrix Sheet
    ws_rules = wb.create_sheet(title="Rule & Policy Matrix")
    if not audit_result.rule_summary_df.empty:
        _style_table_sheet(
            ws_rules, audit_result.rule_summary_df, start_row=1, severity_col_name="severity"
        )

    # 4. AI Model Governance & Drift Sheet
    ws_drift = wb.create_sheet(title="AI Model Governance")
    drift = audit_result.drift_report
    ws_drift["A1"] = "SR 11-7 / POL-AIMR-501 AI Model Control & Drift Attestation"
    ws_drift["A1"].font = Font(name="Calibri", size=13, bold=True, color="FFFFFF")
    ws_drift["A1"].fill = HEADER_FILL
    ws_drift.merge_cells("A1:C1")

    meta_rows = [
        ("Model Identifier", drift["model_name"]),
        ("Baseline Sample Size", drift["baseline_count"]),
        ("Current Audit Window Sample Size", drift["current_count"]),
        ("Baseline Anomaly Flag Rate (%)", f"{drift['baseline_anomaly_rate_pct']}%"),
        ("Current Anomaly Flag Rate (%)", f"{drift['current_anomaly_rate_pct']}%"),
        ("Flag Rate Shift (pp)", f"{drift['rate_shift_pp']:+.2f} pp"),
        ("Maximum Feature PSI (Threshold: 0.25)", drift["max_psi"]),
        ("Governance Status", drift["status"]),
        ("Recommended Action", drift["recommended_action"]),
    ]
    for r_idx, (k, v) in enumerate(meta_rows, start=3):
        c1 = ws_drift.cell(row=r_idx, column=1, value=k)
        c2 = ws_drift.cell(row=r_idx, column=2, value=v)
        c1.font = Font(name="Calibri", size=10, bold=True)
        c1.border = THIN_BORDER
        c2.border = THIN_BORDER

    psi_df = pd.DataFrame(
        [
            {
                "monitored_feature": feat,
                "psi_score": val,
                "threshold": 0.25,
                "status": "Breach (>0.25)" if val > 0.25 else ("Watch (0.10-0.25)" if val >= 0.10 else "Stable (<0.10)"),
            }
            for feat, val in drift["psi_by_feature"].items()
        ]
    )
    _style_table_sheet(ws_drift, psi_df, start_row=14)
    ws_drift.column_dimensions["A"].width = 36
    ws_drift.column_dimensions["B"].width = 48
    ws_drift.column_dimensions["C"].width = 22

    buf = BytesIO()
    wb.save(buf)
    buf.seek(0)
    return buf.getvalue()


def export_markdown_deliverable(
    audit_result: AuditRunResult,
    rag_auditor: PolicyRAGAuditor,
    top_n_findings: int = 10,
) -> str:
    """Generate a consulting-grade Markdown Executive Audit Summary."""
    kpis = audit_result.kpis
    drift = audit_result.drift_report
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines: List[str] = [
        "# ControlPulse AI — Executive Internal Control & Compliance Audit Report",
        f"**Engagement:** Automated Enterprise Risk, Data Governance & AI Model Assurance  ",
        f"**Report Generated:** {now_str}  ",
        f"**Scope:** {kpis['total_transactions']:,} Enterprise Transactions & Approvals (`${kpis['total_volume_usd']:,.2f}` Total Volume)",
        "",
        "---",
        "",
        "## 1. Executive Summary & Assurance KPIs",
        "",
        "| Metric | Observed Result |",
        "| :--- | ---: |",
        f"| Total Transactions & Access Logs Audited | **{kpis['total_transactions']:,}** |",
        f"| Total Audited Spend / Volume | **${kpis['total_volume_usd']:,.2f}** |",
        f"| Total Control Exceptions Flagged | **{kpis['total_exceptions']:,}** |",
        f"| Unique Flagged Transactions | **{kpis['unique_flagged_transactions']:,}** |",
        f"| Flagged Financial Exposure | **${kpis['flagged_exposure_usd']:,.2f}** |",
        f"| Overall Control Pass Rate | **{kpis['control_pass_rate_pct']:.2f}%** |",
        f"| Critical / High / Medium Findings | **{kpis['critical_count']} / {kpis['high_count']} / {kpis['medium_count']}** |",
        f"| Net-New ML Behavioral Discoveries | **{kpis['ml_net_new_discoveries']}** |",
        f"| AI Model Governance Status (`POL-AIMR-501`) | **{drift['status']}** |",
        "",
        "---",
        "",
        "## 2. Control & Policy Exception Breakdown",
        "",
        "| Rule ID | Policy Clause | Severity | Detection Layer | Exceptions | Unique Txns | Exposure (USD) |",
        "| :--- | :--- | :--- | :--- | ---: | ---: | ---: |",
    ]

    for row in audit_result.rule_summary_df.itertuples(index=False):
        lines.append(
            f"| `{row.rule_id}` | `{row.policy_id}` | **{row.severity}** | {row.detection_layer} | "
            f"{row.exception_count} | {row.unique_transactions} | ${row.exposure_usd:,.2f} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            f"## 3. Priority Findings & RAG Policy Remediation Plan (Top {top_n_findings})",
            "",
        ]
    )

    top_excs = audit_result.exceptions_df.head(top_n_findings).to_dict("records")
    for row in top_excs:
        exp = rag_auditor.explain_exception(row, prefer_llm=False)
        lines.extend(
            [
                f"### {exp.exception_id} — `{row['transaction_id']}` ({row['severity']} | {exp.policy_id}: {exp.policy_title})",
                f"- **Record:** {row['record_type']} | **Department:** {row['department']} | **Amount:** ${float(row['amount_usd']):,.2f} | **ML Risk Score:** {row['ml_risk_score']}/100",
                f"- **Risk Rationale:** {exp.risk_rationale}",
                "- **Remediation Steps:**",
            ]
        )
        for idx, step in enumerate(exp.remediation_steps, start=1):
            lines.append(f"  {idx}. {step}")
        lines.append("")

    lines.extend(
        [
            "---",
            "",
            "## 4. AI Model Control & Drift Assessment (`POL-AIMR-501` / SR 11-7)",
            "",
            f"- **Model:** `{drift['model_name']}`",
            f"- **Baseline vs. Current Window:** {drift['baseline_count']:,} baseline vs. {drift['current_count']:,} current records",
            f"- **Anomaly Flag Rate:** {drift['baseline_anomaly_rate_pct']}% (Baseline) → {drift['current_anomaly_rate_pct']}% (Current) | Shift: **{drift['rate_shift_pp']:+.2f} pp**",
            f"- **Max Population Stability Index (PSI):** **{drift['max_psi']:.4f}** (Governance Threshold: `0.25`)",
            f"- **Governance Verdict:** **{drift['status']}** — {drift['recommended_action']}",
            "",
            "| Monitored Feature | PSI Score | Governance Threshold | Status |",
            "| :--- | ---: | ---: | :--- |",
        ]
    )

    for feat, val in drift["psi_by_feature"].items():
        status = "Breach (>0.25)" if val > 0.25 else ("Watch (0.10-0.25)" if val >= 0.10 else "Stable (<0.10)")
        lines.append(f"| {feat} | {val:.4f} | 0.2500 | {status} |")

    return "\n".join(lines)
