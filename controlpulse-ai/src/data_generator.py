"""Synthetic Enterprise Audit Dataset Generator for ControlPulse AI.

Generates ~5,000 realistic corporate vendor payouts, employee expenses, and
system approval records alongside employee IAM and vendor master tables, stored
in a local SQLite database (`data/enterprise_audit.db`).

Controlled internal control breaches, data governance defects, PII leaks, and
behavioral anomalies are deterministically injected so SQL, Pandas, and
Isolation Forest engines can detect and audit them end-to-end.
"""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "enterprise_audit.db"

DEPARTMENTS: Dict[str, str] = {
    "Finance": "CC-100-FIN",
    "Procurement": "CC-200-PRC",
    "Engineering": "CC-300-ENG",
    "Sales": "CC-400-SLS",
    "Marketing": "CC-500-MKT",
    "Operations": "CC-600-OPS",
    "IT Security": "CC-700-SEC",
    "Human Resources": "CC-800-HR",
}

ROLES_POOL = ["Analyst", "Senior Analyst", "Manager", "Director", "VP", "Controller", "CFO"]
ROLE_WEIGHTS = [0.30, 0.22, 0.24, 0.14, 0.06, 0.03, 0.01]

VENDOR_CATEGORIES = [
    ("Cloud Infrastructure", ["ApexCloud Systems", "Stratos Compute LLC", "Vanguard Hosting Corp", "Nimbus Data Inc"]),
    ("Management Consulting", ["Meridian Advisory Group", "Keystone Strategy Partners", "Northstar Risk LLP", "Halcyon Consulting"]),
    ("Software & SaaS", ["PulseSoft Enterprise", "Veritas Security Suite", "OrbitFlow SaaS", "Cortex Analytics Inc"]),
    ("Hardware & IT", ["Ironclad Hardware Supply", "MetroTech Equipment", "Summit Peripherals Ltd", "CoreGrid Networks"]),
    ("Logistics & Facilities", ["Atlas Freight Partners", "Clearview Facilities", "Crestline Logistics", "Harbor Supply Co"]),
]

CLEAN_MEMOS = {
    "Vendor Payout": [
        "Monthly enterprise infrastructure subscription per MSA",
        "Quarterly advisory retainer milestone settlement",
        "Annual software license renewal - global seats",
        "Data center hardware procurement PO settlement",
        "Regional office facilities & maintenance invoice",
    ],
    "Employee Expense": [
        "Client discovery workshop travel & accommodation",
        "Quarterly stakeholder dinner - enterprise account",
        "Regional risk summit airfare and ground transport",
        "Team training & compliance certification fee",
        "On-site audit fieldwork lodging and meals",
    ],
    "System Approval": [
        "ERP vendor master bank detail update verification",
        "Production IAM privileged role elevation sign-off",
        "Treasury wire batch release authorization",
        "SOX quarterly user access recertification approval",
        "AP payment run threshold override review",
    ],
}


def _hash_bank(seed_str: str) -> str:
    return hashlib.sha256(seed_str.encode("utf-8")).hexdigest()[:24]


def _generate_employees(rng: np.random.Generator, n_employees: int = 160) -> pd.DataFrame:
    first_names = [
        "Aarav", "Priya", "Liam", "Sophia", "Noah", "Maya", "Ethan", "Elena",
        "Rohan", "Nisha", "Marcus", "Claire", "Devon", "Hannah", "Vikram", "Chloe",
        "Daniel", "Ananya", "Lucas", "Zara", "Julian", "Meera", "Owen", "Tessa",
    ]
    last_names = [
        "Sharma", "Patel", "Chen", "Williams", "Kulkarni", "Rodriguez", "Kim",
        "Anderson", "Verma", "Brooks", "Nair", "Foster", "Bennett", "Kapoor",
        "Hayes", "Morgan", "Gupta", "Sullivan", "Chauhan", "Reed",
    ]
    dept_names = list(DEPARTMENTS.keys())
    rows = []
    base_date = datetime(2020, 1, 15)

    for i in range(1, n_employees + 1):
        dept = dept_names[i % len(dept_names)]
        role = rng.choice(ROLES_POOL, p=ROLE_WEIGHTS)
        # Keep a handful of dormant/terminated accounts for IAM control testing
        if i in {12, 37, 84, 119, 145}:
            status = "Terminated"
        elif i in {25, 63, 108}:
            status = "Dormant"
        elif i in {51, 132}:
            status = "Inactive"
        else:
            status = "Active"

        fname = first_names[i % len(first_names)]
        lname = last_names[(i * 7) % len(last_names)]
        hire_date = (base_date + timedelta(days=int(rng.integers(0, 1800)))).strftime("%Y-%m-%d")
        rows.append(
            {
                "employee_id": f"EMP-{i:04d}",
                "full_name": f"{fname} {lname}",
                "department": dept,
                "role": str(role),
                "status": status,
                "cost_center": DEPARTMENTS[dept],
                "hire_date": hire_date,
            }
        )
    return pd.DataFrame(rows)


def _generate_vendors(rng: np.random.Generator) -> pd.DataFrame:
    rows = []
    idx = 1
    countries = ["USA", "UK", "Germany", "India", "Singapore", "Canada"]
    base_date = datetime(2021, 3, 1)

    for category, names in VENDOR_CATEGORIES:
        for name in names:
            for suffix in ["", " Global", " Solutions"]:
                if idx > 55:
                    break
                v_id = f"VND-{idx:04d}"
                kyc_status = "Verified"
                risk_tier = str(rng.choice(["Low", "Medium"], p=[0.75, 0.25]))
                if idx in {14, 29, 44}:
                    kyc_status = "Unverified"
                    risk_tier = "High"
                elif idx in {19, 38}:
                    kyc_status = "Pending"
                    risk_tier = "Medium"
                elif idx in {47, 52}:
                    kyc_status = "Watchlist_Flagged"
                    risk_tier = "Critical"

                bank_hash = _hash_bank(f"BANK-{v_id}-{idx * 17}")
                onboarding_date = (base_date + timedelta(days=int(rng.integers(0, 1600)))).strftime("%Y-%m-%d")
                rows.append(
                    {
                        "vendor_id": v_id,
                        "vendor_name": f"{name}{suffix}".strip(),
                        "category": category,
                        "country": str(rng.choice(countries, p=[0.45, 0.15, 0.10, 0.15, 0.08, 0.07])),
                        "kyc_status": kyc_status,
                        "bank_account_hash": bank_hash,
                        "onboarding_date": onboarding_date,
                        "risk_tier": risk_tier,
                    }
                )
                idx += 1

    df = pd.DataFrame(rows)
    # Inject shared bank account hashes between distinct vendor pairs (shell/collusion indicator)
    if len(df) >= 35:
        df.loc[df["vendor_id"] == "VND-0031", "bank_account_hash"] = df.loc[
            df["vendor_id"] == "VND-0008", "bank_account_hash"
        ].values[0]
        df.loc[df["vendor_id"] == "VND-0041", "bank_account_hash"] = df.loc[
            df["vendor_id"] == "VND-0022", "bank_account_hash"
        ].values[0]
    return df


def _pick_compliant_approver(
    rng: np.random.Generator,
    active_emps: pd.DataFrame,
    requester_id: str,
    amount: float,
) -> Tuple[str, str, str, int]:
    """Select an independent active approver satisfying DoA policy."""
    if amount >= 50000:
        eligible = active_emps[
            (active_emps["role"].isin(["VP", "Controller", "CFO"]))
            & (active_emps["employee_id"] != requester_id)
        ]
        dual = 1
    elif amount >= 10000:
        eligible = active_emps[
            (active_emps["role"].isin(["Director", "VP", "Controller", "CFO"]))
            & (active_emps["employee_id"] != requester_id)
        ]
        dual = int(rng.choice([0, 1], p=[0.7, 0.3]))
    else:
        eligible = active_emps[
            (active_emps["role"].isin(["Manager", "Director", "VP", "Controller", "CFO"]))
            & (active_emps["employee_id"] != requester_id)
        ]
        dual = 0

    if eligible.empty:
        eligible = active_emps[active_emps["employee_id"] != requester_id]

    row = eligible.iloc[int(rng.integers(0, len(eligible)))]
    return str(row["employee_id"]), str(row["role"]), str(row["status"]), dual


def generate_enterprise_dataset(
    db_path: Path | str = DEFAULT_DB_PATH,
    n_records: int = 5000,
    seed: int = 42,
    drift_shift: bool = False,
) -> Dict[str, int]:
    """Generate and persist synthetic enterprise audit data into SQLite.

    Args:
        db_path: Output SQLite database file path.
        n_records: Total number of transaction/log records to generate (~5,000).
        seed: Deterministic random seed for reproducibility.
        drift_shift: Optional flag to simulate stronger covariate drift in the
            recent audit window (useful for testing Model Drift alerts).

    Returns:
        Summary dictionary of row counts written per table.
    """
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    rng = np.random.default_rng(seed)
    employees_df = _generate_employees(rng)
    vendors_df = _generate_vendors(rng)

    active_emps = employees_df[employees_df["status"] == "Active"].reset_index(drop=True)
    verified_vendors = vendors_df[
        (vendors_df["kyc_status"] == "Verified")
        & (~vendors_df["vendor_id"].isin(["VND-0008", "VND-0022", "VND-0031", "VND-0041"]))
    ].reset_index(drop=True)

    anchor_end = datetime(2026, 12, 1, 18, 0, 0)
    anchor_start = anchor_end - timedelta(days=90)
    baseline_cutoff = anchor_end - timedelta(days=30)

    record_types = ["Vendor Payout", "Employee Expense", "System Approval"]
    record_weights = [0.46, 0.39, 0.15]
    currencies = ["USD", "EUR", "GBP", "INR", "SGD"]
    currency_weights = [0.76, 0.10, 0.06, 0.05, 0.03]

    records: List[dict] = []
    for idx in range(1, n_records + 1):
        rec_type = str(rng.choice(record_types, p=record_weights))
        # First ~65% in Baseline window (days 0..60), remaining ~35% in Current window (days 60..90)
        if idx <= int(n_records * 0.65):
            day_offset = int(rng.integers(0, 60))
            audit_batch = "Baseline"
        else:
            day_offset = int(rng.integers(60, 90))
            audit_batch = "Current"

        # Normal business hours (08:00 - 19:00) on weekdays mostly
        txn_dt = anchor_start + timedelta(days=day_offset)
        if txn_dt.weekday() >= 5 and rng.random() < 0.85:
            txn_dt = txn_dt - timedelta(days=int(txn_dt.weekday() - 4))
        hour = int(rng.integers(8, 19))
        minute = int(rng.integers(0, 60))
        txn_dt = txn_dt.replace(hour=hour, minute=minute, second=int(rng.integers(0, 60)))

        req_row = active_emps.iloc[int(rng.integers(0, len(active_emps)))]
        requester_id = str(req_row["employee_id"])
        department = str(req_row["department"])
        cost_center = str(req_row["cost_center"])

        drift_mult = 1.45 if (drift_shift and audit_batch == "Current") else 1.0

        if rec_type == "Vendor Payout":
            amount = float(np.round(np.clip(np.exp(rng.normal(8.4, 0.95)) * drift_mult, 250.0, 92000.0), 2))
            v_row = verified_vendors.iloc[int(rng.integers(0, len(verified_vendors)))]
            vendor_id = str(v_row["vendor_id"])
            invoice_number = f"INV-{20260000 + idx}"
            exp_cat = str(v_row["category"])
            has_receipt = 1
        elif rec_type == "Employee Expense":
            exp_cat = str(
                rng.choice(
                    ["Meals & Entertainment", "Lodging", "Travel", "Software & Cloud", "Training"],
                    p=[0.35, 0.25, 0.22, 0.10, 0.08],
                )
            )
            if exp_cat == "Meals & Entertainment":
                amount = float(np.round(np.clip(rng.gamma(3.0, 48.0) * drift_mult, 18.0, 420.0), 2))
            elif exp_cat == "Lodging":
                amount = float(np.round(np.clip(rng.gamma(4.0, 140.0) * drift_mult, 95.0, 1300.0), 2))
            else:
                amount = float(np.round(np.clip(rng.gamma(3.2, 160.0) * drift_mult, 25.0, 3200.0), 2))
            vendor_id = None
            invoice_number = None
            has_receipt = 1
        else:  # System Approval
            amount = float(np.round(np.clip(rng.choice([0.0, 500.0, 2500.0, 8500.0], p=[0.45, 0.25, 0.20, 0.10]), 0.0, 15000.0), 2))
            vendor_id = None
            invoice_number = None
            exp_cat = "Access & Control Sign-Off"
            has_receipt = 1

        approver_id, approver_role, approver_status, dual_signoff = _pick_compliant_approver(
            rng, active_emps, requester_id, amount
        )
        lag_minutes = int(rng.integers(15, 480))
        app_dt = txn_dt + timedelta(minutes=lag_minutes)
        # Keep normal approvals inside 08:00-20:59 without ever backdating below txn_dt
        if app_dt.hour >= 21 or app_dt.hour < 6:
            next_morning = (app_dt + timedelta(days=1)) if app_dt.hour >= 21 else app_dt
            app_dt = next_morning.replace(hour=int(rng.integers(9, 18)), minute=int(rng.integers(0, 60)))

        status = str(rng.choice(["Approved", "Pending", "Rejected"], p=[0.91, 0.05, 0.04]))
        currency = str(rng.choice(currencies, p=currency_weights))
        memo = str(rng.choice(CLEAN_MEMOS[rec_type]))

        records.append(
            {
                "transaction_id": f"TXN-{idx:05d}",
                "record_type": rec_type,
                "transaction_timestamp": txn_dt.strftime("%Y-%m-%d %H:%M:%S"),
                "approval_timestamp": app_dt.strftime("%Y-%m-%d %H:%M:%S") if status != "Pending" else None,
                "amount_usd": amount,
                "currency": currency,
                "department": department,
                "cost_center": cost_center,
                "requester_id": requester_id,
                "approver_id": approver_id if status != "Pending" else None,
                "approver_role": approver_role if status != "Pending" else None,
                "approver_status": approver_status if status != "Pending" else None,
                "vendor_id": vendor_id,
                "invoice_number": invoice_number,
                "expense_category": exp_cat,
                "dual_signoff": dual_signoff,
                "has_receipt": has_receipt,
                "status": status,
                "description_memo": memo,
                "audit_batch": audit_batch,
            }
        )

    df = pd.DataFrame(records)

    # ------------------------------------------------------------------
    # Deterministic Anomaly & Governance Defect Injection (Current & Baseline)
    # Concentrating majority in Current window so audit workbench highlights active risk,
    # while keeping realistic low background noise in Baseline.
    # ------------------------------------------------------------------
    current_indices = df.index[df["audit_batch"] == "Current"].to_numpy()
    rng.shuffle(current_indices)
    cursor = 0

    def take_indices(count: int) -> List[int]:
        nonlocal cursor
        chosen = current_indices[cursor : cursor + count].tolist()
        cursor += count
        return chosen

    # 1. POL-IC-101: Self-Approval (Maker == Checker)
    for i in take_indices(18):
        df.at[i, "status"] = "Approved"
        df.at[i, "approver_id"] = df.at[i, "requester_id"]
        df.at[i, "approver_role"] = "Manager"
        df.at[i, "approver_status"] = "Active"
        df.at[i, "amount_usd"] = float(np.round(rng.uniform(4200, 28500), 2))
        if pd.isna(df.at[i, "approval_timestamp"]):
            df.at[i, "approval_timestamp"] = df.at[i, "transaction_timestamp"]

    # 2. POL-IC-102: DoA Threshold Breaches (High-value without dual signoff or senior role)
    for i in take_indices(22):
        df.at[i, "record_type"] = "Vendor Payout"
        df.at[i, "status"] = "Approved"
        if i % 2 == 0:
            df.at[i, "amount_usd"] = float(np.round(rng.uniform(52000, 145000), 2))
            df.at[i, "dual_signoff"] = 0
            df.at[i, "approver_role"] = "Manager"
        else:
            df.at[i, "amount_usd"] = float(np.round(rng.uniform(12500, 44000), 2))
            df.at[i, "approver_role"] = "Analyst"

    # 3. POL-IC-103: Dormant / Terminated Approvers & Off-Hours High-Value Approvals
    bad_emps = employees_df[employees_df["status"].isin(["Terminated", "Dormant", "Inactive"])]
    for idx_pos, i in enumerate(take_indices(20)):
        df.at[i, "status"] = "Approved"
        if idx_pos < 10:
            bad_emp = bad_emps.iloc[idx_pos % len(bad_emps)]
            df.at[i, "approver_id"] = str(bad_emp["employee_id"])
            df.at[i, "approver_role"] = str(bad_emp["role"])
            df.at[i, "approver_status"] = str(bad_emp["status"])
        else:
            df.at[i, "amount_usd"] = float(np.round(rng.uniform(14000, 48000), 2))
            df.at[i, "approver_role"] = "Director"
            txn_ts = datetime.strptime(str(df.at[i, "transaction_timestamp"]), "%Y-%m-%d %H:%M:%S")
            off_ts = txn_ts.replace(hour=int(rng.choice([23, 0, 1, 2, 3])), minute=int(rng.integers(5, 55)))
            if off_ts < txn_ts:
                off_ts = off_ts + timedelta(days=1)
            df.at[i, "approval_timestamp"] = off_ts.strftime("%Y-%m-%d %H:%M:%S")

    # 4. POL-PROC-201: Split Purchases / Threshold Structuring (clusters of 2-3 txns just below $10k or $50k)
    split_indices = take_indices(24)
    for cluster_idx in range(0, 24, 3):
        cluster_rows = split_indices[cluster_idx : cluster_idx + 3]
        v_row = verified_vendors.iloc[cluster_idx % len(verified_vendors)]
        base_ts = anchor_end - timedelta(days=int(rng.integers(2, 24)), hours=int(rng.integers(1, 10)))
        req_id = str(active_emps.iloc[cluster_idx % len(active_emps)]["employee_id"])
        threshold_50k = (cluster_idx // 3) % 2 == 1
        for k, r_idx in enumerate(cluster_rows):
            df.at[r_idx, "record_type"] = "Vendor Payout"
            df.at[r_idx, "vendor_id"] = str(v_row["vendor_id"])
            df.at[r_idx, "requester_id"] = req_id
            df.at[r_idx, "status"] = "Approved"
            ts = base_ts + timedelta(hours=k * 6)
            df.at[r_idx, "transaction_timestamp"] = ts.strftime("%Y-%m-%d %H:%M:%S")
            df.at[r_idx, "approval_timestamp"] = (ts + timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
            if threshold_50k:
                df.at[r_idx, "amount_usd"] = float(np.round(rng.uniform(46500, 49600), 2))
                df.at[r_idx, "approver_role"] = "Director"
                df.at[r_idx, "dual_signoff"] = 0
            else:
                df.at[r_idx, "amount_usd"] = float(np.round(rng.uniform(9100, 9920), 2))
                df.at[r_idx, "approver_role"] = "Manager"
            df.at[r_idx, "description_memo"] = f"Phase {k + 1} milestone split deliverable"

    # 5. POL-PROC-202: Duplicate Invoices / Same-Amount 72h Payouts
    dup_indices = take_indices(20)
    for pair_idx in range(0, 20, 2):
        orig_i = dup_indices[pair_idx]
        dup_i = dup_indices[pair_idx + 1]
        v_id = str(verified_vendors.iloc[pair_idx % len(verified_vendors)]["vendor_id"])
        amt = float(np.round(rng.uniform(4800, 24500), 2))
        inv = f"INV-DUP-{9100 + pair_idx}"
        ts1 = anchor_end - timedelta(days=int(rng.integers(3, 25)), hours=4)
        ts2 = ts1 + timedelta(hours=int(rng.integers(4, 36)))
        for idx_item, ts in [(orig_i, ts1), (dup_i, ts2)]:
            df.at[idx_item, "record_type"] = "Vendor Payout"
            df.at[idx_item, "vendor_id"] = v_id
            df.at[idx_item, "amount_usd"] = amt
            df.at[idx_item, "invoice_number"] = inv if pair_idx % 4 == 0 else f"INV-RPT-{idx_item}"
            df.at[idx_item, "transaction_timestamp"] = ts.strftime("%Y-%m-%d %H:%M:%S")
            df.at[idx_item, "approval_timestamp"] = (ts + timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
            df.at[idx_item, "status"] = "Approved"

    # 6. POL-PROC-203: Unverified / Watchlist Vendors & Shared Bank Account Vendors
    risky_vendors = vendors_df[
        vendors_df["kyc_status"].isin(["Unverified", "Pending", "Watchlist_Flagged"])
    ]["vendor_id"].tolist()
    shared_bank_vendors = ["VND-0008", "VND-0031", "VND-0022", "VND-0041"]
    for idx_pos, i in enumerate(take_indices(20)):
        df.at[i, "record_type"] = "Vendor Payout"
        df.at[i, "status"] = "Approved"
        if idx_pos < 12:
            df.at[i, "vendor_id"] = risky_vendors[idx_pos % len(risky_vendors)]
            df.at[i, "amount_usd"] = float(np.round(rng.uniform(7500, 39000), 2))
        else:
            df.at[i, "vendor_id"] = shared_bank_vendors[idx_pos % len(shared_bank_vendors)]
            df.at[i, "amount_usd"] = float(np.round(rng.uniform(11000, 42000), 2))
        df.at[i, "invoice_number"] = f"INV-KYC-{i}"

    # 7. POL-EXP-301 & POL-EXP-302: Expense Caps, Weekend Spend, Missing Receipts
    for idx_pos, i in enumerate(take_indices(36)):
        df.at[i, "record_type"] = "Employee Expense"
        df.at[i, "vendor_id"] = None
        df.at[i, "invoice_number"] = None
        df.at[i, "status"] = "Approved"
        if idx_pos < 14:
            # Cap / weekend breach
            df.at[i, "expense_category"] = "Meals & Entertainment" if idx_pos % 2 == 0 else "Lodging"
            df.at[i, "amount_usd"] = (
                float(np.round(rng.uniform(680, 1450), 2))
                if idx_pos % 2 == 0
                else float(np.round(rng.uniform(1750, 3200), 2))
            )
            df.at[i, "has_receipt"] = 1
        else:
            # Missing receipt >= $75
            df.at[i, "expense_category"] = "Travel"
            df.at[i, "amount_usd"] = float(np.round(rng.uniform(140, 890), 2))
            df.at[i, "has_receipt"] = 0

    # 8. POL-DG-401: PII Leakage in Memos (SSN, Credit Card PAN, IBAN, Personal Email)
    pii_samples = [
        "Reimbursement for contractor John Doe SSN 412-88-9301 travel",
        "Corporate card fallback PAN 4532-8910-4421-8890 charged for vendor",
        "Wire routed to IBAN DE89370400440532013000 urgent settlement",
        "Send remittance advice to personal email alex.mercer88@gmail.com",
        "Executive tax adjustment ref SSN 589-24-7712 approved",
        "Manual card override 5412 7512 3412 3456 for conference fee",
    ]
    for idx_pos, i in enumerate(take_indices(22)):
        df.at[i, "description_memo"] = pii_samples[idx_pos % len(pii_samples)]

    # 9. POL-DG-402: Data Lineage Breaks (Null cost_center / Null approver / Backdated approval)
    for idx_pos, i in enumerate(take_indices(18)):
        df.at[i, "status"] = "Approved"
        if idx_pos < 6:
            df.at[i, "cost_center"] = None
        elif idx_pos < 12:
            df.at[i, "approver_id"] = None
            df.at[i, "approver_role"] = None
        else:
            txn_ts = datetime.strptime(str(df.at[i, "transaction_timestamp"]), "%Y-%m-%d %H:%M:%S")
            df.at[i, "approval_timestamp"] = (txn_ts - timedelta(hours=int(rng.integers(2, 48)))).strftime(
                "%Y-%m-%d %H:%M:%S"
            )

    # 10. Subtle Behavioral Outliers for Isolation Forest (extreme multi-feature profiles)
    for idx_pos, i in enumerate(take_indices(18)):
        df.at[i, "status"] = "Approved"
        df.at[i, "record_type"] = "System Approval" if idx_pos % 3 == 0 else "Employee Expense"
        df.at[i, "amount_usd"] = float(np.round(rng.uniform(18500, 48000), 2))
        df.at[i, "currency"] = str(rng.choice(["INR", "SGD", "GBP"]))
        txn_ts = datetime.strptime(str(df.at[i, "transaction_timestamp"]), "%Y-%m-%d %H:%M:%S")
        # Rapid 15-second approval at 04:15 AM on a Sunday
        days_to_sun = (6 - txn_ts.weekday()) % 7
        sun_ts = (txn_ts + timedelta(days=days_to_sun)).replace(hour=4, minute=15, second=0)
        df.at[i, "transaction_timestamp"] = sun_ts.strftime("%Y-%m-%d %H:%M:%S")
        df.at[i, "approval_timestamp"] = (sun_ts + timedelta(seconds=15)).strftime("%Y-%m-%d %H:%M:%S")
        df.at[i, "approver_role"] = "Director"
        df.at[i, "dual_signoff"] = 0

    # Persist to SQLite cleanly
    if db_path.exists():
        db_path.unlink()

    with sqlite3.connect(db_path) as conn:
        employees_df.to_sql("employees", conn, if_exists="replace", index=False)
        vendors_df.to_sql("vendors", conn, if_exists="replace", index=False)
        df.to_sql("transactions", conn, if_exists="replace", index=False)

        conn.execute("CREATE INDEX idx_txn_id ON transactions(transaction_id);")
        conn.execute("CREATE INDEX idx_txn_vendor ON transactions(vendor_id);")
        conn.execute("CREATE INDEX idx_txn_req ON transactions(requester_id);")
        conn.execute("CREATE INDEX idx_txn_batch ON transactions(audit_batch);")
        conn.commit()

    return {
        "employees": len(employees_df),
        "vendors": len(vendors_df),
        "transactions": len(df),
    }


if __name__ == "__main__":
    counts = generate_enterprise_dataset()
    print(f"Generated SQLite dataset at {DEFAULT_DB_PATH}: {counts}")
