# Enterprise Internal Controls, Data Governance & AI Model Risk Policy
**Document ID:** CORP-GOV-POL-2026-v3.2  
**Owner:** Office of Enterprise Risk Management & Internal Audit  
**Effective Date:** January 1, 2026  
**Scope:** All Global Subsidiaries, Procurement, Accounts Payable (AP), Travel & Expense (T&E), Data Engineering, and Automated Risk Analytics Systems.

---

## Section 1: Internal Controls & Segregation of Duties (SoD)

### [POL-IC-101] Maker-Checker Segregation of Duties (Self-Approval Prohibition)
**Control Objective:** Prevent unauthorized disbursements and occupational fraud by enforcing strict separation between transaction initiation and approval.  
**Policy Mandate:** No employee, contractor, or system administrator may approve, release, or override a financial payout, vendor invoice, or employee expense reimbursement that they initiated, submitted, or created (`requester_id = approver_id`). Any self-approved transaction is classified as a **Critical Control Deficiency** under SOX Section 404 internal control frameworks.  
**Required Remediation:** Immediately place a hold on pending settlement (or initiate clawback if disbursed), revoke conflicting ERP/IAM approval entitlements for the requester, and route the transaction for independent retroactive approval by the Business Unit Controller.

### [POL-IC-102] Tiered Approval Authority & Executive Dual-Signoff Thresholds
**Control Objective:** Ensure high-value disbursements receive commensurate management oversight.  
**Policy Mandate:** Disbursements and expense claims must adhere to the Corporate Delegation of Authority (DoA) matrix:
- **Tier 1 (< \$10,000):** Analyst or Manager approval required.
- **Tier 2 (\$10,000 – \$49,999.99):** Senior Manager or Director approval (`approver_role` in `['Director', 'VP', 'Controller', 'CFO']`) required.
- **Tier 3 (>= \$50,000):** Executive approval (`VP`, `Controller`, or `CFO`) **and** mandatory secondary compliance sign-off (`dual_signoff = 1`) required prior to wire release.
**Required Remediation:** Freeze disbursement if unsettled, obtain retrospective executive dual-signoff from the Regional VP/Controller within 48 hours, and log a DoA configuration exception ticket in the GRC register.

### [POL-IC-103] Out-of-Hours Approvals & Dormant/Terminated Identity Controls
**Control Objective:** Detect compromised credentials, unauthorized off-cycle overrides, and stale IAM access.  
**Policy Mandate:** Approvals executed during restricted off-hours (`22:00–05:00` UTC/local business hours) for amounts exceeding \$10,000, or any approval executed under an identity marked `Inactive`, `Terminated`, or `Dormant`, constitute a **High-Severity Access & Control Violation**.  
**Required Remediation:** Trigger immediate IAM session revocation and credential reset for the approver account, verify transaction authenticity via out-of-band callback with the Business Unit Head, and audit the identity de-provisioning SLA.

---

## Section 2: Procurement & Vendor Master Data Governance

### [POL-PROC-201] Split Purchase & Approval Threshold Structuring Prevention
**Control Objective:** Prevent circumvention of Delegation of Authority (DoA) controls through artificial invoice/PO splitting.  
**Policy Mandate:** Splitting a single economic obligation into multiple smaller invoices, purchase orders, or payouts to the same vendor within a rolling **48-hour window** (or same business week) such that individual amounts fall just below the \$10,000 or \$50,000 approval tiers while their cumulative sum exceeds the tier threshold is strictly prohibited.  
**Required Remediation:** Consolidate related invoices under a single master PO, escalate the combined spend to the appropriate DoA tier approver (Director/VP), and issue a formal procurement compliance warning to the requesting cost center.

### [POL-PROC-202] Duplicate Invoice & Double-Payment Prevention
**Control Objective:** Prevent financial leakage caused by duplicate billing or system reprocessing errors.  
**Policy Mandate:** Accounts Payable systems must block identical `invoice_number` submissions per vendor, as well as same-vendor, same-amount payouts submitted within a **72-hour window** without a documented recurring-retainer contract flag.  
**Required Remediation:** Place immediate payment stop on duplicate wire/ACH batch, issue vendor debit memo or recovery notice if already settled, and perform root-cause analysis on ERP duplicate-check configuration.

### [POL-PROC-203] Vendor KYC Verification & Shared Bank Account Prohibition
**Control Objective:** Mitigate third-party fraud, shell-company payouts, and conflict-of-interest schemes.  
**Policy Mandate:** Disbursements are strictly prohibited to any vendor whose `vendor_kyc_status` is `Unverified`, `Pending`, or `Watchlist_Flagged`. Furthermore, a vendor bank account hash (`vendor_bank_hash`) matching an employee reimbursement bank account or shared across multiple distinct vendors without parent-subsidiary documentation is a **Critical Fraud Indicator**.  
**Required Remediation:** Suspend vendor master record immediately, escalate to Corporate Investigations & Third-Party Risk Management (TPRM) for beneficial ownership verification, and freeze all open AP balances.

---

## Section 3: Employee Travel & Expense (T&E) Controls

### [POL-EXP-301] Expense Caps & Non-Business / Weekend Spend Governance
**Control Objective:** Enforce policy limits on discretionary corporate card and out-of-pocket expenses.  
**Policy Mandate:** Single meal/entertainment expenses exceeding **\$500**, lodging exceeding **\$1,500** per claim without prior VP exception, or weekend/holiday discretionary charges exceeding **\$1,000** without documented client-engagement justification are flagged for mandatory audit review.  
**Required Remediation:** Request itemized business purpose and client attendee list from the employee; disallow non-compliant portion via payroll deduction if unsubstantiated within 10 business days.

### [POL-EXP-302] Substantiation & Receipt Integrity Mandate
**Control Objective:** Maintain tax-deductibility and audit trail completeness for all employee reimbursements.  
**Policy Mandate:** Every employee expense transaction of **\$75 or more** must have a verified itemized receipt attached (`has_receipt = 1`). Submitting unreceipted expenses >= \$75 breaches corporate reimbursement policy and IRS accountable plan rules.  
**Required Remediation:** Return claim to employee for itemized receipt upload; suspend corporate card privileges if repeated violations occur within a rolling 90-day period.

---

## Section 4: Enterprise Data Governance & Privacy (PII) Controls

### [POL-DG-401] Sensitive PII & Payment Credential Leakage Prohibition
**Control Objective:** Enforce GDPR, CCPA, and PCI-DSS data minimization across operational logs and payment memos.  
**Policy Mandate:** Free-text fields (`description_memo`, `audit_notes`, `vendor_memo`) must **never** store unmasked Personally Identifiable Information (PII) or financial credentials, including Social Security Numbers (`XXX-XX-XXXX`), Payment Card Primary Account Numbers (13–19 digit PANs), unmasked IBAN/routing-account numbers, or personal email addresses in public audit tables.  
**Required Remediation:** Execute automated tokenization/redaction job on affected database columns, notify the Data Protection Officer (DPO) within 24 hours if production logs were replicated downstream, and remediate upstream ETL/UI input validation.

### [POL-DG-402] Data Completeness, Referential Integrity & Chronological Lineage
**Control Objective:** Guarantee trustworthy, audit-ready financial records across source-to-report pipelines.  
**Policy Mandate:** All transaction records entering the Enterprise Audit Warehouse must satisfy strict schema governance: non-null `approver_id` for approved payouts, valid `cost_center` code, valid `currency`, and chronological integrity where `approval_timestamp >= transaction_timestamp`. Backdated approvals (`approval_timestamp < transaction_timestamp`) or orphaned null foreign keys represent a **Data Governance & Lineage Break**.  
**Required Remediation:** Quarantine malformed records in the ETL staging layer, alert the Data Steward for the originating ERP module, and reconstruct timestamp lineage from raw system event logs.

---

## Section 5: AI & Model Risk Management (SR 11-7 / NIST AI RMF)

### [POL-AIMR-501] Behavioral Anomaly Model Drift & Stability Governance
**Control Objective:** Ensure unsupervised ML risk models remain calibrated and free from silent performance degradation.  
**Policy Mandate:** Production anomaly detection models (e.g., Isolation Forest transaction scorers) must undergo automated **Population Stability Index (PSI)** and feature-distribution drift evaluation comparing current audit batches against the validated baseline window. A PSI exceeding **0.25** (significant shift) or an anomaly flag-rate deviation exceeding **+/- 3.0 percentage points** from baseline requires formal Model Risk Committee review and threshold recalibration.  
**Required Remediation:** Flag affected batch with a Model Governance Warning, trigger supervised champion-challenger recalibration using recent verified audit outcomes, and document validation evidence in the Model Inventory.

### [POL-AIMR-502] Explainability, Human-in-the-Loop (HITL) & Deterministic Fallback
**Control Objective:** Prevent opaque "black-box" enforcement actions and ensure operational resilience.  
**Policy Mandate:** No AI-generated behavioral anomaly score may trigger automated account suspension or payment clawback without: (1) human auditor review (HITL), (2) transparent feature-level attribution explaining why the record deviated from peer baselines, and (3) a deterministic rule-mapped fallback explanation path whenever external LLM/GenAI APIs are unreachable or unconfigured.  
**Required Remediation:** Present top contributing behavioral features alongside deterministic policy mapping to the Risk Auditor before final disposition; log auditor override decisions for continuous model feedback.
