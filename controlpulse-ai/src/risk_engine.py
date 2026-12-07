"""ControlPulse AI — Deterministic + ML Risk Engine & Model Drift Auditor.

Combines three complementary assurance layers over `data/enterprise_audit.db`:
1. SQL Control & Lineage Rules (`sql/risk_rules.sql`)
2. Python/Pandas Procurement Structuring, T&E Policy Caps & Regex PII Checks
3. Scikit-learn Isolation Forest Behavioral Anomaly Detection + SR 11-7 Drift Report
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "enterprise_audit.db"
DEFAULT_SQL_PATH = PROJECT_ROOT / "sql" / "risk_rules.sql"

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

PII_PATTERNS = {
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "Payment Card PAN": re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b"),
    "IBAN": re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,26}\b"),
    "Personal Email": re.compile(r"\b[A-Za-z0-9._%+-]+@(?:gmail|yahoo|hotmail|outlook)\.com\b", re.IGNORECASE),
}


@dataclass
class AuditRunResult:
    """Container for complete risk & model governance audit outputs."""

    transactions_df: pd.DataFrame
    exceptions_df: pd.DataFrame
    rule_summary_df: pd.DataFrame
    drift_report: Dict[str, object]
    kpis: Dict[str, object]


def parse_named_sql_queries(sql_path: Path | str = DEFAULT_SQL_PATH) -> Dict[str, str]:
    """Parse `-- name: <RULE_ID>` blocks from `sql/risk_rules.sql`."""
    content = Path(sql_path).read_text(encoding="utf-8")
    queries: Dict[str, str] = {}
    current_name: str | None = None
    buffer: List[str] = []

    for line in content.splitlines():
        match = re.match(r"^\s*--\s*name:\s*([A-Za-z0-9_]+)\s*$", line)
        if match:
            if current_name and buffer:
                queries[current_name] = "\n".join(buffer).strip()
            current_name = match.group(1)
            buffer = []
        elif current_name is not None:
            buffer.append(line)

    if current_name and buffer:
        queries[current_name] = "\n".join(buffer).strip()

    return queries


def _run_sql_rules(conn: sqlite3.Connection, sql_path: Path) -> pd.DataFrame:
    queries = parse_named_sql_queries(sql_path)
    frames: List[pd.DataFrame] = []
    for rule_name, query in queries.items():
        if not query:
            continue
        df_rule = pd.read_sql_query(query, conn)
        if not df_rule.empty:
            df_rule["detection_layer"] = "SQL Control Rule"
            frames.append(df_rule)

    if not frames:
        return pd.DataFrame()
    return pd.concat(frames, ignore_index=True)


def _check_split_purchases(txn_df: pd.DataFrame) -> pd.DataFrame:
    """Detect POL-PROC-201 split purchase structuring within rolling 48-hour windows."""
    vp = txn_df[(txn_df["record_type"] == "Vendor Payout") & (txn_df["vendor_id"].notna())].copy()
    if vp.empty:
        return pd.DataFrame()

    vp["txn_dt"] = pd.to_datetime(vp["transaction_timestamp"], errors="coerce")
    vp = vp.sort_values(["vendor_id", "txn_dt"]).reset_index(drop=True)

    flagged_rows: List[dict] = []
    seen_txns = set()

    for vendor_id, group in vp.groupby("vendor_id"):
        if len(group) < 2:
            continue
        rows = group.to_dict("records")
        for i in range(len(rows)):
            window = [rows[i]]
            t_start = rows[i]["txn_dt"]
            for j in range(i + 1, len(rows)):
                if (rows[j]["txn_dt"] - t_start).total_seconds() <= 48 * 3600:
                    window.append(rows[j])
                else:
                    break

            if len(window) < 2:
                continue

            # Check structuring just below $10k or $50k thresholds
            sub_10k = [r for r in window if 8000 <= float(r["amount_usd"]) < 10000]
            sub_50k = [r for r in window if 40000 <= float(r["amount_usd"]) < 50000]

            if len(sub_10k) >= 2 and sum(float(r["amount_usd"]) for r in sub_10k) >= 10000:
                cluster_sum = sum(float(r["amount_usd"]) for r in sub_10k)
                for r in sub_10k:
                    if r["transaction_id"] not in seen_txns:
                        seen_txns.add(r["transaction_id"])
                        flagged_rows.append(
                            {
                                "transaction_id": r["transaction_id"],
                                "record_type": r["record_type"],
                                "transaction_timestamp": r["transaction_timestamp"],
                                "amount_usd": r["amount_usd"],
                                "requester_id": r["requester_id"],
                                "approver_id": r["approver_id"],
                                "approver_role": r["approver_role"],
                                "vendor_id": vendor_id,
                                "department": r["department"],
                                "rule_id": "RULE_SPLIT_PURCHASE",
                                "policy_id": "POL-PROC-201",
                                "severity": "High",
                                "detection_layer": "Pandas Governance Check",
                                "finding_detail": (
                                    f"Potential $10k DoA threshold structuring: {len(sub_10k)} payouts to "
                                    f"{vendor_id} within 48h totaling ${cluster_sum:,.2f}."
                                ),
                            }
                        )

            if len(sub_50k) >= 2 and sum(float(r["amount_usd"]) for r in sub_50k) >= 50000:
                cluster_sum = sum(float(r["amount_usd"]) for r in sub_50k)
                for r in sub_50k:
                    if r["transaction_id"] not in seen_txns:
                        seen_txns.add(r["transaction_id"])
                        flagged_rows.append(
                            {
                                "transaction_id": r["transaction_id"],
                                "record_type": r["record_type"],
                                "transaction_timestamp": r["transaction_timestamp"],
                                "amount_usd": r["amount_usd"],
                                "requester_id": r["requester_id"],
                                "approver_id": r["approver_id"],
                                "approver_role": r["approver_role"],
                                "vendor_id": vendor_id,
                                "department": r["department"],
                                "rule_id": "RULE_SPLIT_PURCHASE",
                                "policy_id": "POL-PROC-201",
                                "severity": "Critical",
                                "detection_layer": "Pandas Governance Check",
                                "finding_detail": (
                                    f"Potential $50k Executive Dual-Signoff structuring: {len(sub_50k)} payouts to "
                                    f"{vendor_id} within 48h totaling ${cluster_sum:,.2f}."
                                ),
                            }
                        )

    return pd.DataFrame(flagged_rows)


def _check_expense_caps(txn_df: pd.DataFrame) -> pd.DataFrame:
    """Detect POL-EXP-301 T&E cap & weekend spend breaches."""
    exp = txn_df[txn_df["record_type"] == "Employee Expense"].copy()
    if exp.empty:
        return pd.DataFrame()

    exp["txn_dt"] = pd.to_datetime(exp["transaction_timestamp"], errors="coerce")
    exp["is_weekend"] = exp["txn_dt"].dt.weekday >= 5

    flagged_rows: List[dict] = []
    for row in exp.to_dict("records"):
        amt = float(row["amount_usd"])
        cat = str(row["expense_category"] or "")
        reason = None
        if cat == "Meals & Entertainment" and amt > 500.0:
            reason = f"Meals & Entertainment claim (${amt:,.2f}) exceeds $500 corporate cap."
        elif cat == "Lodging" and amt > 1500.0:
            reason = f"Lodging claim (${amt:,.2f}) exceeds $1,500 corporate cap without VP exception."
        elif row["is_weekend"] and amt > 1000.0:
            reason = f"Weekend discretionary expense (${amt:,.2f}) exceeds $1,000 review threshold."

        if reason:
            flagged_rows.append(
                {
                    "transaction_id": row["transaction_id"],
                    "record_type": row["record_type"],
                    "transaction_timestamp": row["transaction_timestamp"],
                    "amount_usd": amt,
                    "requester_id": row["requester_id"],
                    "approver_id": row["approver_id"],
                    "approver_role": row["approver_role"],
                    "vendor_id": row["vendor_id"],
                    "department": row["department"],
                    "rule_id": "RULE_EXPENSE_POLICY_CAP",
                    "policy_id": "POL-EXP-301",
                    "severity": "Medium",
                    "detection_layer": "Pandas Governance Check",
                    "finding_detail": reason,
                }
            )
    return pd.DataFrame(flagged_rows)


def _check_pii_leakage(txn_df: pd.DataFrame) -> pd.DataFrame:
    """Detect POL-DG-401 unmasked PII/PCI leakage inside free-text memos."""
    flagged_rows: List[dict] = []
    for row in txn_df.to_dict("records"):
        memo = str(row.get("description_memo") or "")
        matched_types: List[str] = []
        for pii_label, pattern in PII_PATTERNS.items():
            if pattern.search(memo):
                matched_types.append(pii_label)
        if matched_types:
            flagged_rows.append(
                {
                    "transaction_id": row["transaction_id"],
                    "record_type": row["record_type"],
                    "transaction_timestamp": row["transaction_timestamp"],
                    "amount_usd": float(row["amount_usd"]),
                    "requester_id": row["requester_id"],
                    "approver_id": row["approver_id"],
                    "approver_role": row["approver_role"],
                    "vendor_id": row["vendor_id"],
                    "department": row["department"],
                    "rule_id": "RULE_PII_DATA_LEAKAGE",
                    "policy_id": "POL-DG-401",
                    "severity": "Critical",
                    "detection_layer": "Pandas Governance Check",
                    "finding_detail": (
                        f"Unmasked sensitive PII detected in description_memo: {', '.join(matched_types)} "
                        "(masked from audit log per POL-DG-401)."
                    ),
                }
            )
    return pd.DataFrame(flagged_rows)


def _compute_psi(expected: np.ndarray, actual: np.ndarray, bins: int = 10) -> float:
    """Calculate Population Stability Index (PSI) between baseline and current distributions."""
    expected = expected[~np.isnan(expected)]
    actual = actual[~np.isnan(actual)]
    if len(expected) == 0 or len(actual) == 0:
        return 0.0

    quantiles = np.linspace(0, 100, bins + 1)
    bin_edges = np.unique(np.percentile(expected, quantiles))
    if len(bin_edges) < 3:
        return 0.0

    bin_edges[0] = -np.inf
    bin_edges[-1] = np.inf

    exp_counts, _ = np.histogram(expected, bins=bin_edges)
    act_counts, _ = np.histogram(actual, bins=bin_edges)

    eps = 1e-4
    exp_pct = np.maximum(exp_counts / max(len(expected), 1), eps)
    act_pct = np.maximum(act_counts / max(len(actual), 1), eps)

    psi = float(np.sum((act_pct - exp_pct) * np.log(act_pct / exp_pct)))
    return round(psi, 4)


def _run_isolation_forest_and_drift(
    txn_df: pd.DataFrame, contamination: float = 0.015
) -> Tuple[pd.DataFrame, pd.DataFrame, Dict[str, object]]:
    """Train Isolation Forest on Baseline batch and score full dataset with SR 11-7 drift diagnostics."""
    df = txn_df.copy()
    txn_dt = pd.to_datetime(df["transaction_timestamp"], errors="coerce")
    app_dt = pd.to_datetime(df["approval_timestamp"], errors="coerce")

    lag_mins = (app_dt - txn_dt).dt.total_seconds() / 60.0
    median_lag = float(lag_mins[lag_mins >= 0].median()) if (lag_mins >= 0).any() else 120.0
    df["approval_lag_mins"] = lag_mins.fillna(median_lag).clip(lower=-1440.0, upper=10080.0)
    df["log_amount"] = np.log1p(df["amount_usd"].astype(float).clip(lower=0.0))
    df["txn_hour"] = txn_dt.dt.hour.fillna(12).astype(float)
    df["is_weekend"] = (txn_dt.dt.weekday >= 5).astype(float)
    df["is_foreign_currency"] = (df["currency"] != "USD").astype(float)
    df["is_dual_signoff"] = df["dual_signoff"].fillna(0).astype(float)

    # Peer group amount z-score within department & record type
    grp_stats = df.groupby(["department", "record_type"])["log_amount"].transform("mean")
    grp_std = df.groupby(["department", "record_type"])["log_amount"].transform("std").replace(0, 1.0).fillna(1.0)
    df["peer_amount_zscore"] = ((df["log_amount"] - grp_stats) / grp_std).fillna(0.0)

    feature_cols = [
        "log_amount",
        "approval_lag_mins",
        "txn_hour",
        "is_weekend",
        "is_foreign_currency",
        "is_dual_signoff",
        "peer_amount_zscore",
    ]
    feature_labels = {
        "log_amount": "Transaction Amount (Log USD)",
        "approval_lag_mins": "Approval Latency (Mins)",
        "txn_hour": "Submission Hour (UTC)",
        "is_weekend": "Weekend Execution",
        "is_foreign_currency": "Non-USD Currency",
        "is_dual_signoff": "Dual Sign-Off Flag",
        "peer_amount_zscore": "Peer Department Z-Score",
    }

    baseline_mask = df["audit_batch"] == "Baseline"
    if baseline_mask.sum() < 100:
        baseline_mask = pd.Series(True, index=df.index)

    scaler = StandardScaler()
    X_base = scaler.fit_transform(df.loc[baseline_mask, feature_cols])
    X_all = scaler.transform(df[feature_cols])

    iso = IsolationForest(
        n_estimators=160,
        contamination=contamination,
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(X_base)

    # Higher raw_anomaly = more anomalous
    raw_decision = iso.decision_function(X_all)
    preds = iso.predict(X_all)  # -1 is anomaly, 1 is normal

    min_d, max_d = float(raw_decision.min()), float(raw_decision.max())
    denom = (max_d - min_d) if (max_d - min_d) > 1e-9 else 1.0
    df["ml_risk_score"] = np.round((max_d - raw_decision) / denom * 100.0, 2)
    df["ml_is_outlier"] = preds == -1

    # Feature attribution using standardized deviations from baseline mean
    attr_list: List[str] = []
    for idx_row in range(len(df)):
        if not df.iloc[idx_row]["ml_is_outlier"]:
            attr_list.append("")
            continue
        z_vec = X_all[idx_row]
        top_idx = np.argsort(np.abs(z_vec))[::-1][:3]
        parts = [f"{feature_labels[feature_cols[k]]} ({z_vec[k]:+.1f}σ)" for k in top_idx]
        attr_list.append("; ".join(parts))
    df["feature_attribution"] = attr_list

    # Build ML exception rows for outlier records
    ml_outliers = df[df["ml_is_outlier"]].copy()
    ml_rows: List[dict] = []
    for row in ml_outliers.to_dict("records"):
        score = float(row["ml_risk_score"])
        severity = "High" if score >= 82.0 else "Medium"
        ml_rows.append(
            {
                "transaction_id": row["transaction_id"],
                "record_type": row["record_type"],
                "transaction_timestamp": row["transaction_timestamp"],
                "amount_usd": float(row["amount_usd"]),
                "requester_id": row["requester_id"],
                "approver_id": row["approver_id"],
                "approver_role": row["approver_role"],
                "vendor_id": row["vendor_id"],
                "department": row["department"],
                "rule_id": "RULE_ML_BEHAVIORAL_ANOMALY",
                "policy_id": "POL-AIMR-502",
                "severity": severity,
                "detection_layer": "Isolation Forest ML",
                "finding_detail": (
                    f"Behavioral ML outlier (Risk Score {score:.1f}/100). "
                    f"Top drivers: {row['feature_attribution']}."
                ),
            }
        )

    # AI Model Control & Drift Check (POL-AIMR-501)
    base_df = df[df["audit_batch"] == "Baseline"]
    curr_df = df[df["audit_batch"] == "Current"]

    psi_metrics = {
        "Amount Distribution (USD)": _compute_psi(
            base_df["amount_usd"].to_numpy(dtype=float),
            curr_df["amount_usd"].to_numpy(dtype=float),
        ),
        "Approval Latency (Mins)": _compute_psi(
            base_df["approval_lag_mins"].to_numpy(dtype=float),
            curr_df["approval_lag_mins"].to_numpy(dtype=float),
        ),
        "Isolation Forest Risk Score": _compute_psi(
            base_df["ml_risk_score"].to_numpy(dtype=float),
            curr_df["ml_risk_score"].to_numpy(dtype=float),
        ),
        "Peer Department Z-Score": _compute_psi(
            base_df["peer_amount_zscore"].to_numpy(dtype=float),
            curr_df["peer_amount_zscore"].to_numpy(dtype=float),
        ),
    }

    base_rate = float(base_df["ml_is_outlier"].mean() * 100.0) if len(base_df) else 0.0
    curr_rate = float(curr_df["ml_is_outlier"].mean() * 100.0) if len(curr_df) else 0.0
    rate_shift_pp = round(curr_rate - base_rate, 2)
    max_psi = max(psi_metrics.values()) if psi_metrics else 0.0

    if max_psi > 0.25 or abs(rate_shift_pp) > 3.0:
        drift_status = "Recalibration Required"
        drift_action = (
            f"Drift threshold breached (Max PSI={max_psi:.4f} vs 0.25, Flag Rate Shift={rate_shift_pp:+.2f} pp vs ±3.0 pp). "
            "Escalate to Model Risk Committee for champion-challenger recalibration per POL-AIMR-501."
        )
    elif max_psi >= 0.10 or abs(rate_shift_pp) >= 1.5:
        drift_status = "Watch / Moderate Drift"
        drift_action = (
            f"Moderate shift observed (Max PSI={max_psi:.4f}, Flag Rate Shift={rate_shift_pp:+.2f} pp). "
            "Continue monitoring next weekly batch before retraining per POL-AIMR-501."
        )
    else:
        drift_status = "Healthy / Within Tolerance"
        drift_action = (
            f"Model feature distributions (Max PSI={max_psi:.4f}) and anomaly scoring "
            f"(Shift={rate_shift_pp:+.2f} pp) remain stable within SR 11-7 bounds."
        )

    drift_report = {
        "model_name": "IsolationForest-ControlPulse-v1",
        "baseline_count": int(len(base_df)),
        "current_count": int(len(curr_df)),
        "baseline_anomaly_rate_pct": round(base_rate, 2),
        "current_anomaly_rate_pct": round(curr_rate, 2),
        "rate_shift_pp": rate_shift_pp,
        "psi_by_feature": psi_metrics,
        "max_psi": max_psi,
        "psi_threshold": 0.25,
        "status": drift_status,
        "recommended_action": drift_action,
    }

    return df, pd.DataFrame(ml_rows), drift_report


def run_full_audit(
    db_path: Path | str = DEFAULT_DB_PATH,
    sql_path: Path | str = DEFAULT_SQL_PATH,
    contamination: float = 0.015,
) -> AuditRunResult:
    """Execute complete SQL + Pandas + ML risk & model governance audit."""
    db_path = Path(db_path)
    sql_path = Path(sql_path)

    with sqlite3.connect(db_path) as conn:
        txn_df = pd.read_sql_query("SELECT * FROM transactions", conn)
        sql_exceptions = _run_sql_rules(conn, sql_path)

    pandas_split = _check_split_purchases(txn_df)
    pandas_exp = _check_expense_caps(txn_df)
    pandas_pii = _check_pii_leakage(txn_df)

    enriched_txn_df, ml_exceptions, drift_report = _run_isolation_forest_and_drift(
        txn_df, contamination=contamination
    )

    parts = [df for df in [sql_exceptions, pandas_split, pandas_exp, pandas_pii, ml_exceptions] if not df.empty]
    if parts:
        exceptions_df = pd.concat(parts, ignore_index=True)
    else:
        exceptions_df = pd.DataFrame(
            columns=[
                "transaction_id",
                "record_type",
                "transaction_timestamp",
                "amount_usd",
                "requester_id",
                "approver_id",
                "approver_role",
                "vendor_id",
                "department",
                "rule_id",
                "policy_id",
                "severity",
                "detection_layer",
                "finding_detail",
            ]
        )

    # Enrich exceptions with ML risk score & feature attribution
    score_lookup = enriched_txn_df.set_index("transaction_id")[["ml_risk_score", "feature_attribution", "description_memo", "audit_batch"]]
    exceptions_df = exceptions_df.merge(score_lookup, on="transaction_id", how="left")

    exceptions_df["severity_rank"] = exceptions_df["severity"].map(SEVERITY_ORDER).fillna(9)
    exceptions_df = exceptions_df.sort_values(
        by=["severity_rank", "amount_usd", "ml_risk_score"],
        ascending=[True, False, False],
    ).reset_index(drop=True)
    exceptions_df.insert(0, "exception_id", [f"EXC-{i:04d}" for i in range(1, len(exceptions_df) + 1)])
    exceptions_df = exceptions_df.drop(columns=["severity_rank"])

    # Build transaction-level violation counts
    exc_counts = exceptions_df.groupby("transaction_id").size().rename("exception_count")
    enriched_txn_df = enriched_txn_df.merge(exc_counts, on="transaction_id", how="left")
    enriched_txn_df["exception_count"] = enriched_txn_df["exception_count"].fillna(0).astype(int)

    # Rule summary table
    if not exceptions_df.empty:
        rule_summary_df = (
            exceptions_df.groupby(["rule_id", "policy_id", "severity", "detection_layer"], as_index=False)
            .agg(
                exception_count=("exception_id", "count"),
                unique_transactions=("transaction_id", "nunique"),
                exposure_usd=("amount_usd", "sum"),
            )
            .sort_values(by=["exception_count", "exposure_usd"], ascending=[False, False])
            .reset_index(drop=True)
        )
    else:
        rule_summary_df = pd.DataFrame()

    unique_flagged_txns = int(exceptions_df["transaction_id"].nunique()) if not exceptions_df.empty else 0
    total_txns = int(len(enriched_txn_df))
    flagged_exposure = (
        float(
            exceptions_df.drop_duplicates(subset=["transaction_id"])["amount_usd"].sum()
        )
        if not exceptions_df.empty
        else 0.0
    )

    det_txns = set(
        exceptions_df[exceptions_df["detection_layer"] != "Isolation Forest ML"]["transaction_id"]
    )
    ml_txns = set(
        exceptions_df[exceptions_df["detection_layer"] == "Isolation Forest ML"]["transaction_id"]
    )
    ml_net_new = len(ml_txns - det_txns)

    kpis = {
        "total_transactions": total_txns,
        "total_volume_usd": round(float(enriched_txn_df["amount_usd"].sum()), 2),
        "total_exceptions": int(len(exceptions_df)),
        "unique_flagged_transactions": unique_flagged_txns,
        "flagged_exposure_usd": round(flagged_exposure, 2),
        "control_pass_rate_pct": round(((total_txns - unique_flagged_txns) / max(total_txns, 1)) * 100.0, 2),
        "critical_count": int((exceptions_df["severity"] == "Critical").sum()),
        "high_count": int((exceptions_df["severity"] == "High").sum()),
        "medium_count": int((exceptions_df["severity"] == "Medium").sum()),
        "ml_net_new_discoveries": int(ml_net_new),
        "drift_status": drift_report["status"],
    }

    return AuditRunResult(
        transactions_df=enriched_txn_df,
        exceptions_df=exceptions_df,
        rule_summary_df=rule_summary_df,
        drift_report=drift_report,
        kpis=kpis,
    )


if __name__ == "__main__":
    res = run_full_audit()
    print("KPIs:", res.kpis)
    print("Drift Report:", res.drift_report)
