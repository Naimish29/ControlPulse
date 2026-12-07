# ControlPulse AI — Automated Enterprise Risk & Compliance Governance Platform

**ControlPulse AI** is an end-to-end automated internal control testing, data governance, AI model risk management, and policy-grounded audit explanation workbench tailored for **Enterprise Risk Consulting & Internal Audit** engagements.

It demonstrates how modern Risk Advisory teams combine **deterministic SQL & Python control testing**, **unsupervised Machine Learning (Isolation Forest)**, **SR 11-7 Model Drift Governance**, and **Retrieval-Augmented Generation (RAG)** over corporate policies to accelerate audit cycles from weeks to seconds.

---

## 1. Business Problem & Consulting Value
Enterprise Finance, Procurement, and IT Compliance teams process thousands of vendor disbursements, T&E claims, and IAM approvals monthly. Traditional manual sampling (<5% of population) misses systemic control breakdowns:
- **SOX 404 & Segregation of Duties (SoD) gaps:** Self-approvals (`requester_id = approver_id`), Delegation of Authority (DoA) bypasses, and approvals by dormant/terminated identities.
- **Procurement & Third-Party Fraud:** Split purchases structured just below `$10k` / `$50k` approval thresholds, duplicate invoices, payouts to unverified/watchlist vendors, and shared vendor bank hashes.
- **Data Governance & Privacy Breaches:** Unmasked PII (SSNs, Credit Card PANs, IBANs, personal emails) leaked into free-text memos, missing cost centers, and backdated approval timestamps.
- **AI Model Risk & Opaque Alerts:** Unmonitored anomaly models drifting silently over time or producing black-box alerts without policy linkage.

**ControlPulse AI** tests **100% of the transaction population (~5,000 records)**, explains every exception against exact corporate policy clauses, monitors its own ML model drift, and exports client-ready Excel & Markdown audit deliverables in one click.

---

## 2. System Architecture

```text
┌─────────────────────────────────────────────────────────────────────────┐
│               1. Synthetic Enterprise Audit DB (SQLite)                 │
│     data/enterprise_audit.db  (transactions, vendors, employees)        │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
        ┌───────────────────────┼───────────────────────┐
        ▼                       ▼                       ▼
┌───────────────────┐ ┌─────────────────────┐ ┌───────────────────────────┐
│  SQL Rules Engine │ │  Pandas Governance  │ │  Isolation Forest ML +    │
│ sql/risk_rules.sql│ │ Split POs, T&E Caps │ │  SR 11-7 PSI Drift Check  │
│ (SoD, DoA, KYC,   │ │ & Regex PII Scan    │ │ (7-Feature Z-Score &      │
│  Lineage, Dupes)  │ │                     │ │  Feature Attribution)     │
└─────────┬─────────┘ └──────────┬──────────┘ └─────────────┬─────────────┘
          └──────────────────────┼──────────────────────────┘
                                 ▼
              ┌──────────────────────────────────────┐
              │   Unified Risk Exception Register    │
              │   (Prioritized by Severity & USD)    │
              └──────────────────┬───────────────────┘
                                 │
                                 ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                Policy RAG Auditor (src/rag_auditor.py)                  │
│  TF-IDF Cosine Retrieval over docs/enterprise_risk_policy.md            │
│  ──► Live Google Gemini (google-genai) OR Offline Rule-Mapped Fallback  │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│     Streamlit Workbench (app.py) & Deliverable Exporter (.xlsx / .md)   │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Implemented Risk Rules & Policy Mapping

| Rule ID | Policy Clause | Detection Layer | Control Objective |
| :--- | :--- | :--- | :--- |
| `RULE_SOD_SELF_APPROVAL` | `POL-IC-101` | SQL | Detects Maker-Checker breaches (`requester_id = approver_id`) |
| `RULE_DOA_THRESHOLD_BREACH` | `POL-IC-102` | SQL | Validates >= `$10k` Director+ & >= `$50k` VP+ dual-signoff DoA |
| `RULE_DORMANT_OR_OFFHOURS_APPROVAL` | `POL-IC-103` | SQL | Flags Terminated/Dormant approvers & off-hours (`22:00–05:00`) approvals > `$10k` |
| `RULE_SPLIT_PURCHASE` | `POL-PROC-201` | Pandas | Rolling 48h window detection of invoice structuring below `$10k` / `$50k` |
| `RULE_DUPLICATE_INVOICE` | `POL-PROC-202` | SQL | Flags identical vendor invoice numbers or same-amount payouts within 72h |
| `RULE_UNVERIFIED_VENDOR` | `POL-PROC-203` | SQL | Blocks payouts to `Unverified`, `Pending`, or `Watchlist_Flagged` vendors |
| `RULE_SHARED_BANK_ACCOUNT` | `POL-PROC-203` | SQL | Identifies bank account hashes shared across distinct vendor entities |
| `RULE_EXPENSE_POLICY_CAP` | `POL-EXP-301` | Pandas | Flags Meals > `$500`, Lodging > `$1,500`, or Weekend spend > `$1,000` |
| `RULE_MISSING_RECEIPT_EXPENSE` | `POL-EXP-302` | SQL | Flags employee expenses >= `$75` without itemized receipt |
| `RULE_PII_DATA_LEAKAGE` | `POL-DG-401` | Pandas | Regex detection of unmasked SSN, PAN, IBAN, and personal emails in memos |
| `RULE_LINEAGE_NULL_OR_BACKDATED` | `POL-DG-402` | SQL | Detects null `cost_center`/`approver_id` and `approval_timestamp < transaction_timestamp` |
| `RULE_ML_BEHAVIORAL_ANOMALY` | `POL-AIMR-502` | Isolation Forest | Multi-dimensional behavioral outliers with top-3 feature z-score attribution |
| **Model Drift Governance** | `POL-AIMR-501` | Drift Engine | Monitors feature & score **PSI** (`>0.25` threshold) & flag-rate shift (`>3.0 pp`) |

---

## 4. Folder Structure

```text
controlpulse-ai/
├── app.py                        # Main Streamlit dashboard & audit workbench
├── requirements.txt              # Clean, pinned dependencies
├── .env.example                  # GEMINI_API_KEY placeholder
├── README.md                     # Consulting-grade documentation
├── docs/
│   └── enterprise_risk_policy.md # Corporate Internal Controls, Procurement, PII & AI Model Policy
├── sql/
│   └── risk_rules.sql            # Named SQL audit queries for control & governance testing
├── src/
│   ├── __init__.py
│   ├── data_generator.py         # Generates 5,000 realistic records with injected anomalies & gaps
│   ├── risk_engine.py            # Executes SQL rules + Pandas checks + Isolation Forest + Drift report
│   ├── rag_auditor.py            # Chunks policy doc, TF-IDF retrieval, Gemini / Offline explanation
│   └── report_exporter.py        # Exports formatted Excel (.xlsx) & Markdown executive audit summary
└── tests/
    └── test_pipeline.py          # Automated end-to-end verification tests
```

---

## 5. Local Setup & Execution

### Prerequisites
- Python **3.10+** (tested on Python 3.12)

### Installation
```bash
cd controlpulse-ai
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Optional: Configure Gemini API Key
ControlPulse AI runs seamlessly **out-of-the-box in Offline Rule-Mapped Fallback Mode** with zero API keys required. To enable live Gemini synthesis:
```bash
cp .env.example .env
# Edit .env and add your GEMINI_API_KEY
```

### Generate Dataset & Run Audit CLI Check
```bash
python -m src.data_generator
python -m src.risk_engine
```

### Launch Interactive Streamlit Workbench
```bash
streamlit run app.py
```

### Run Automated Test Suite
```bash
pytest -v
```

---

## 6. Sample Audit Output (5,000-Row Baseline Run)
- **Transactions Audited:** `5,000` (Vendor Payouts, Employee Expenses, System Approvals)
- **Deterministic + ML Rules Triggered:** All 12 control & governance rules active
- **AI Model Drift Check (`POL-AIMR-501`):** Computes Baseline (65%) vs. Current (35%) PSI across Amount, Approval Latency, ML Score, and Peer Z-Score; toggle *"Simulate Covariate Drift"* in the sidebar to observe automated `Recalibration Required` governance alerts.
- **Client Deliverables:** Export a 4-tab formatted Excel workbook (`Executive Summary`, `Control Exceptions`, `Rule & Policy Matrix`, `AI Model Governance`) or a board-ready Markdown Executive Report directly from the sidebar.
