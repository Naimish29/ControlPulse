-- ControlPulse AI — Deterministic SQL Audit & Data Governance Rules
-- Executed against SQLite database: data/enterprise_audit.db
-- Each query block is delimited by `-- name: <RULE_ID>`

-- name: RULE_SOD_SELF_APPROVAL
-- Policy: POL-IC-101 | Severity: Critical
-- Detects transactions where requester_id equals approver_id (Maker-Checker breach)
SELECT
    t.transaction_id,
    t.record_type,
    t.transaction_timestamp,
    t.amount_usd,
    t.requester_id,
    t.approver_id,
    t.approver_role,
    t.vendor_id,
    t.department,
    'RULE_SOD_SELF_APPROVAL' AS rule_id,
    'POL-IC-101' AS policy_id,
    'Critical' AS severity,
    'Self-approval detected: requester_id (' || t.requester_id || ') matches approver_id (' || COALESCE(t.approver_id, 'NULL') || ').' AS finding_detail
FROM transactions t
WHERE t.status = 'Approved'
  AND t.requester_id IS NOT NULL
  AND t.approver_id IS NOT NULL
  AND t.requester_id = t.approver_id;

-- name: RULE_DOA_THRESHOLD_BREACH
-- Policy: POL-IC-102 | Severity: High
-- Detects high-value transactions approved without required Delegation of Authority tier or dual sign-off
SELECT
    t.transaction_id,
    t.record_type,
    t.transaction_timestamp,
    t.amount_usd,
    t.requester_id,
    t.approver_id,
    t.approver_role,
    t.vendor_id,
    t.department,
    'RULE_DOA_THRESHOLD_BREACH' AS rule_id,
    'POL-IC-102' AS policy_id,
    CASE WHEN t.amount_usd >= 50000 THEN 'Critical' ELSE 'High' END AS severity,
    CASE
        WHEN t.amount_usd >= 50000 AND t.dual_signoff = 0
            THEN 'Tier-3 payout >= $50,000 ($' || printf('%.2f', t.amount_usd) || ') executed without mandatory dual_signoff.'
        WHEN t.amount_usd >= 50000 AND t.approver_role NOT IN ('VP', 'Controller', 'CFO')
            THEN 'Tier-3 payout >= $50,000 ($' || printf('%.2f', t.amount_usd) || ') approved by unauthorized role: ' || COALESCE(t.approver_role, 'Unknown') || '.'
        ELSE 'Tier-2 payout >= $10,000 ($' || printf('%.2f', t.amount_usd) || ') approved by insufficient role: ' || COALESCE(t.approver_role, 'Unknown') || '.'
    END AS finding_detail
FROM transactions t
WHERE t.status = 'Approved'
  AND (
      (t.amount_usd >= 50000 AND (t.dual_signoff = 0 OR t.approver_role NOT IN ('VP', 'Controller', 'CFO')))
      OR
      (t.amount_usd >= 10000 AND t.amount_usd < 50000 AND t.approver_role NOT IN ('Director', 'VP', 'Controller', 'CFO'))
  );

-- name: RULE_DORMANT_OR_OFFHOURS_APPROVAL
-- Policy: POL-IC-103 | Severity: High
-- Detects approvals by Inactive/Terminated/Dormant identities or high-value approvals between 22:00 and 05:00
SELECT
    t.transaction_id,
    t.record_type,
    t.transaction_timestamp,
    t.amount_usd,
    t.requester_id,
    t.approver_id,
    t.approver_role,
    t.vendor_id,
    t.department,
    'RULE_DORMANT_OR_OFFHOURS_APPROVAL' AS rule_id,
    'POL-IC-103' AS policy_id,
    CASE WHEN t.approver_status IN ('Terminated', 'Inactive') THEN 'Critical' ELSE 'High' END AS severity,
    CASE
        WHEN t.approver_status IN ('Terminated', 'Inactive', 'Dormant')
            THEN 'Approval executed by ' || t.approver_status || ' identity (' || COALESCE(t.approver_id, 'NULL') || ').'
        ELSE 'High-value approval ($' || printf('%.2f', t.amount_usd) || ') executed during restricted off-hours (' || strftime('%H:%M', t.approval_timestamp) || ').'
    END AS finding_detail
FROM transactions t
WHERE t.status = 'Approved'
  AND (
      t.approver_status IN ('Terminated', 'Inactive', 'Dormant')
      OR (
          t.amount_usd > 10000
          AND t.approval_timestamp IS NOT NULL
          AND (CAST(strftime('%H', t.approval_timestamp) AS INTEGER) >= 22 OR CAST(strftime('%H', t.approval_timestamp) AS INTEGER) < 5)
      )
  );

-- name: RULE_DUPLICATE_INVOICE
-- Policy: POL-PROC-202 | Severity: High
-- Detects duplicate invoice_number per vendor or identical vendor + amount within 72 hours
SELECT
    t1.transaction_id,
    t1.record_type,
    t1.transaction_timestamp,
    t1.amount_usd,
    t1.requester_id,
    t1.approver_id,
    t1.approver_role,
    t1.vendor_id,
    t1.department,
    'RULE_DUPLICATE_INVOICE' AS rule_id,
    'POL-PROC-202' AS policy_id,
    'High' AS severity,
    'Potential duplicate payout to vendor ' || t1.vendor_id || ' ($' || printf('%.2f', t1.amount_usd) || ', invoice ' || COALESCE(t1.invoice_number, 'N/A') || ') matching ' || t2.transaction_id || '.' AS finding_detail
FROM transactions t1
JOIN transactions t2
  ON t1.vendor_id = t2.vendor_id
 AND t1.transaction_id > t2.transaction_id
 AND t1.vendor_id IS NOT NULL
 AND (
     (t1.invoice_number IS NOT NULL AND t1.invoice_number = t2.invoice_number)
     OR (
         ABS(t1.amount_usd - t2.amount_usd) < 0.01
         AND ABS(julianday(t1.transaction_timestamp) - julianday(t2.transaction_timestamp)) <= 3.0
     )
 );

-- name: RULE_UNVERIFIED_VENDOR
-- Policy: POL-PROC-203 | Severity: Critical
-- Detects disbursements to Unverified, Pending, or Watchlist_Flagged vendors
SELECT
    t.transaction_id,
    t.record_type,
    t.transaction_timestamp,
    t.amount_usd,
    t.requester_id,
    t.approver_id,
    t.approver_role,
    t.vendor_id,
    t.department,
    'RULE_UNVERIFIED_VENDOR' AS rule_id,
    'POL-PROC-203' AS policy_id,
    CASE WHEN v.kyc_status = 'Watchlist_Flagged' THEN 'Critical' ELSE 'High' END AS severity,
    'Disbursement to vendor ' || t.vendor_id || ' (' || v.vendor_name || ') with KYC status: ' || v.kyc_status || '.' AS finding_detail
FROM transactions t
JOIN vendors v ON t.vendor_id = v.vendor_id
WHERE t.record_type = 'Vendor Payout'
  AND v.kyc_status IN ('Unverified', 'Pending', 'Watchlist_Flagged');

-- name: RULE_SHARED_BANK_ACCOUNT
-- Policy: POL-PROC-203 | Severity: Critical
-- Detects bank account hashes shared across multiple vendors (shell company / collusion indicator)
SELECT
    t.transaction_id,
    t.record_type,
    t.transaction_timestamp,
    t.amount_usd,
    t.requester_id,
    t.approver_id,
    t.approver_role,
    t.vendor_id,
    t.department,
    'RULE_SHARED_BANK_ACCOUNT' AS rule_id,
    'POL-PROC-203' AS policy_id,
    'Critical' AS severity,
    'Vendor ' || t.vendor_id || ' shares bank hash (' || substr(v.bank_account_hash, 1, 10) || '...) with another distinct vendor entity.' AS finding_detail
FROM transactions t
JOIN vendors v ON t.vendor_id = v.vendor_id
WHERE v.bank_account_hash IN (
    SELECT bank_account_hash
    FROM vendors
    GROUP BY bank_account_hash
    HAVING COUNT(DISTINCT vendor_id) > 1
);

-- name: RULE_MISSING_RECEIPT_EXPENSE
-- Policy: POL-EXP-302 | Severity: Medium
-- Detects employee expenses >= $75 lacking an itemized receipt
SELECT
    t.transaction_id,
    t.record_type,
    t.transaction_timestamp,
    t.amount_usd,
    t.requester_id,
    t.approver_id,
    t.approver_role,
    t.vendor_id,
    t.department,
    'RULE_MISSING_RECEIPT_EXPENSE' AS rule_id,
    'POL-EXP-302' AS policy_id,
    'Medium' AS severity,
    'Employee expense of $' || printf('%.2f', t.amount_usd) || ' (>= $75 threshold) submitted without itemized receipt.' AS finding_detail
FROM transactions t
WHERE t.record_type = 'Employee Expense'
  AND t.amount_usd >= 75.0
  AND t.has_receipt = 0;

-- name: RULE_LINEAGE_NULL_OR_BACKDATED
-- Policy: POL-DG-402 | Severity: High
-- Detects data governance lineage breaks: missing approver/cost_center or approval_timestamp earlier than transaction_timestamp
SELECT
    t.transaction_id,
    t.record_type,
    t.transaction_timestamp,
    t.amount_usd,
    t.requester_id,
    t.approver_id,
    t.approver_role,
    t.vendor_id,
    t.department,
    'RULE_LINEAGE_NULL_OR_BACKDATED' AS rule_id,
    'POL-DG-402' AS policy_id,
    'High' AS severity,
    CASE
        WHEN t.cost_center IS NULL OR TRIM(t.cost_center) = ''
            THEN 'Data lineage break: missing mandatory cost_center code.'
        WHEN t.status = 'Approved' AND (t.approver_id IS NULL OR TRIM(t.approver_id) = '')
            THEN 'Data lineage break: Approved transaction missing mandatory approver_id.'
        ELSE 'Chronological lineage violation: approval_timestamp (' || t.approval_timestamp || ') precedes transaction_timestamp (' || t.transaction_timestamp || ').'
    END AS finding_detail
FROM transactions t
WHERE (t.cost_center IS NULL OR TRIM(t.cost_center) = '')
   OR (t.status = 'Approved' AND (t.approver_id IS NULL OR TRIM(t.approver_id) = ''))
   OR (t.approval_timestamp IS NOT NULL AND t.approval_timestamp < t.transaction_timestamp);
