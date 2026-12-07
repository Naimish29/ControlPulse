"""End-to-end automated verification tests for ControlPulse AI."""

from __future__ import annotations

from pathlib import Path

from src.data_generator import generate_enterprise_dataset
from src.rag_auditor import DEFAULT_POLICY_PATH, PolicyRAGAuditor
from src.report_exporter import export_excel_deliverable, export_markdown_deliverable
from src.risk_engine import DEFAULT_SQL_PATH, run_full_audit


def test_end_to_end_pipeline(tmp_path: Path) -> None:
    db_file = tmp_path / "test_audit.db"
    counts = generate_enterprise_dataset(db_path=db_file, n_records=5000, seed=42, drift_shift=False)
    assert counts["transactions"] == 5000
    assert counts["employees"] >= 100
    assert counts["vendors"] >= 40

    result = run_full_audit(db_path=db_file, sql_path=DEFAULT_SQL_PATH, contamination=0.015)
    assert result.kpis["total_transactions"] == 5000
    assert result.kpis["total_exceptions"] > 150

    expected_rules = {
        "RULE_SOD_SELF_APPROVAL",
        "RULE_DOA_THRESHOLD_BREACH",
        "RULE_DORMANT_OR_OFFHOURS_APPROVAL",
        "RULE_SPLIT_PURCHASE",
        "RULE_DUPLICATE_INVOICE",
        "RULE_UNVERIFIED_VENDOR",
        "RULE_SHARED_BANK_ACCOUNT",
        "RULE_EXPENSE_POLICY_CAP",
        "RULE_MISSING_RECEIPT_EXPENSE",
        "RULE_PII_DATA_LEAKAGE",
        "RULE_LINEAGE_NULL_OR_BACKDATED",
        "RULE_ML_BEHAVIORAL_ANOMALY",
    }
    observed_rules = set(result.exceptions_df["rule_id"].unique())
    assert expected_rules.issubset(observed_rules), f"Missing rules: {expected_rules - observed_rules}"

    # Verify RAG offline fallback mode
    rag = PolicyRAGAuditor(policy_path=DEFAULT_POLICY_PATH, api_key="")
    assert len(rag.chunks) == 12
    sample_exc = result.exceptions_df.iloc[0].to_dict()
    explanation = rag.explain_exception(sample_exc, prefer_llm=False)
    assert explanation.policy_id == sample_exc["policy_id"]
    assert len(explanation.remediation_steps) >= 2
    assert "Offline" in explanation.mode_used

    # Verify Excel & Markdown deliverables
    xlsx_bytes = export_excel_deliverable(result, rag, prefer_llm=False)
    assert len(xlsx_bytes) > 10000
    md_text = export_markdown_deliverable(result, rag, top_n_findings=5)
    assert "ControlPulse AI" in md_text
    assert "AI Model Control & Drift Assessment" in md_text


def test_drift_simulation_triggers_alert(tmp_path: Path) -> None:
    db_file = tmp_path / "test_drift.db"
    generate_enterprise_dataset(db_path=db_file, n_records=2000, seed=7, drift_shift=True)
    result = run_full_audit(db_path=db_file, sql_path=DEFAULT_SQL_PATH, contamination=0.015)
    assert result.drift_report["max_psi"] > 0.10
