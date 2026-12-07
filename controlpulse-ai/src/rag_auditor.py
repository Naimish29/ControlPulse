"""ControlPulse AI — Policy RAG Auditor & Explainability Engine.

Chunks `docs/enterprise_risk_policy.md` into clause-level chunks, indexes them
with a lightweight local TF-IDF cosine-similarity retriever, and produces
plain-English risk rationales + concrete remediation plans via either:
  1. Google Gemini (`google-genai`) when `GEMINI_API_KEY` is configured, or
  2. Deterministic Offline Rule-Mapped Fallback Mode (zero external dependency).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np
from dotenv import load_dotenv
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY_PATH = PROJECT_ROOT / "docs" / "enterprise_risk_policy.md"

load_dotenv(PROJECT_ROOT / ".env")


@dataclass
class PolicyChunk:
    """Structured representation of a single enterprise policy clause."""

    policy_id: str
    section: str
    title: str
    control_objective: str
    policy_mandate: str
    required_remediation: str
    raw_text: str


@dataclass
class AuditExplanation:
    """Structured RAG audit explanation for a flagged exception."""

    exception_id: str
    transaction_id: str
    policy_id: str
    policy_title: str
    policy_section: str
    similarity_score: float
    mode_used: str
    risk_rationale: str
    remediation_steps: List[str]
    policy_excerpt: str


class PolicyRAGAuditor:
    """Local TF-IDF RAG engine with modular Gemini + Offline Fallback generation."""

    def __init__(
        self,
        policy_path: Path | str = DEFAULT_POLICY_PATH,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
    ) -> None:
        self.policy_path = Path(policy_path)
        self.api_key = (api_key if api_key is not None else os.getenv("GEMINI_API_KEY", "")).strip()
        self.model_name = (model_name or os.getenv("GEMINI_MODEL", "gemini-2.5-flash")).strip()
        self.chunks: List[PolicyChunk] = self._load_and_chunk_policy(self.policy_path)
        self._vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2))
        self._corpus_matrix = self._vectorizer.fit_transform([c.raw_text for c in self.chunks])

    @property
    def is_llm_enabled(self) -> bool:
        return bool(self.api_key)

    @staticmethod
    def _load_and_chunk_policy(policy_path: Path) -> List[PolicyChunk]:
        text = policy_path.read_text(encoding="utf-8")
        chunks: List[PolicyChunk] = []
        current_section = "General Governance"

        lines = text.splitlines()
        i = 0
        while i < len(lines):
            line = lines[i]
            sec_match = re.match(r"^##\s+(.+)$", line.strip())
            if sec_match:
                current_section = sec_match.group(1).strip()
                i += 1
                continue

            clause_match = re.match(r"^###\s+\[([A-Z0-9\-]+)\]\s+(.+)$", line.strip())
            if clause_match:
                policy_id = clause_match.group(1).strip()
                title = clause_match.group(2).strip()
                body_lines: List[str] = [line]
                i += 1
                while i < len(lines) and not re.match(r"^##{1,2}\s+", lines[i].strip()):
                    body_lines.append(lines[i])
                    i += 1

                raw_block = "\n".join(body_lines).strip()
                obj = PolicyRAGAuditor._extract_field(raw_block, "Control Objective")
                mandate = PolicyRAGAuditor._extract_field(raw_block, "Policy Mandate")
                remed = PolicyRAGAuditor._extract_field(raw_block, "Required Remediation")

                chunks.append(
                    PolicyChunk(
                        policy_id=policy_id,
                        section=current_section,
                        title=title,
                        control_objective=obj,
                        policy_mandate=mandate,
                        required_remediation=remed,
                        raw_text=f"{current_section}\n{raw_block}",
                    )
                )
                continue

            i += 1

        if not chunks:
            raise ValueError(f"No policy clauses found in {policy_path}")
        return chunks

    @staticmethod
    def _extract_field(block: str, label: str) -> str:
        pattern = re.compile(
            rf"\*\*{re.escape(label)}:\*\*\s*(.+?)(?=\n\*\*[A-Za-z ]+:\*\*|\Z)",
            re.DOTALL,
        )
        m = pattern.search(block)
        if not m:
            return ""
        return re.sub(r"\s+", " ", m.group(1)).strip()

    def retrieve_policy_clauses(
        self, query: str, top_k: int = 2, preferred_policy_id: Optional[str] = None
    ) -> List[tuple[PolicyChunk, float]]:
        """Retrieve top-k policy chunks via TF-IDF cosine similarity + exact ID boost."""
        q_vec = self._vectorizer.transform([query])
        sims = cosine_similarity(q_vec, self._corpus_matrix).flatten()

        scored: List[tuple[PolicyChunk, float]] = []
        for idx, chunk in enumerate(self.chunks):
            score = float(sims[idx])
            if preferred_policy_id and chunk.policy_id == preferred_policy_id:
                score = min(1.0, score + 0.55)
            scored.append((chunk, round(score, 4)))

        scored.sort(key=lambda x: x[1], reverse=True)
        return scored[:top_k]

    def explain_exception(
        self, exception_row: Dict[str, object], prefer_llm: bool = True
    ) -> AuditExplanation:
        """Generate plain-English risk rationale and remediation for a flagged exception."""
        exc_id = str(exception_row.get("exception_id", "EXC-0000"))
        txn_id = str(exception_row.get("transaction_id", "TXN-00000"))
        rule_id = str(exception_row.get("rule_id", ""))
        policy_id = str(exception_row.get("policy_id", ""))
        severity = str(exception_row.get("severity", "Medium"))
        finding = str(exception_row.get("finding_detail", ""))
        rec_type = str(exception_row.get("record_type", ""))
        dept = str(exception_row.get("department", ""))
        amt = float(exception_row.get("amount_usd", 0.0) or 0.0)
        req_id = str(exception_row.get("requester_id", "N/A"))
        app_id = str(exception_row.get("approver_id", "N/A"))
        vendor_id = str(exception_row.get("vendor_id", "N/A"))
        ml_score = exception_row.get("ml_risk_score", "N/A")

        query_text = f"{policy_id} {rule_id} {rec_type} {finding}"
        retrieved = self.retrieve_policy_clauses(query_text, top_k=2, preferred_policy_id=policy_id)
        top_chunk, top_sim = retrieved[0]

        if prefer_llm and self.is_llm_enabled:
            llm_result = self._generate_with_gemini(exception_row, retrieved)
            if llm_result is not None:
                rationale, steps = llm_result
                return AuditExplanation(
                    exception_id=exc_id,
                    transaction_id=txn_id,
                    policy_id=top_chunk.policy_id,
                    policy_title=top_chunk.title,
                    policy_section=top_chunk.section,
                    similarity_score=top_sim,
                    mode_used=f"Live Gemini RAG ({self.model_name})",
                    risk_rationale=rationale,
                    remediation_steps=steps,
                    policy_excerpt=top_chunk.policy_mandate,
                )

        # Deterministic Offline Rule-Mapped Fallback Mode
        rationale, steps = self._build_offline_explanation(
            exception_row=exception_row,
            chunk=top_chunk,
            amt=amt,
            severity=severity,
            dept=dept,
            rec_type=rec_type,
            req_id=req_id,
            app_id=app_id,
            vendor_id=vendor_id,
            ml_score=ml_score,
            finding=finding,
        )
        return AuditExplanation(
            exception_id=exc_id,
            transaction_id=txn_id,
            policy_id=top_chunk.policy_id,
            policy_title=top_chunk.title,
            policy_section=top_chunk.section,
            similarity_score=top_sim,
            mode_used="Offline Rule-Mapped Fallback Mode",
            risk_rationale=rationale,
            remediation_steps=steps,
            policy_excerpt=top_chunk.policy_mandate,
        )

    def _generate_with_gemini(
        self,
        exception_row: Dict[str, object],
        retrieved: List[tuple[PolicyChunk, float]],
    ) -> Optional[tuple[str, List[str]]]:
        """Call Google Gemini via `google-genai` with structured fallback on error."""
        try:
            from google import genai  # type: ignore

            client = genai.Client(api_key=self.api_key)
            context_blocks = "\n\n".join(
                f"[{c.policy_id}] {c.title} ({c.section})\nObjective: {c.control_objective}\nMandate: {c.policy_mandate}\nRemediation: {c.required_remediation}"
                for c, _ in retrieved
            )
            prompt = (
                "You are a PwC Senior Enterprise Risk & Internal Controls Specialist.\n"
                "Given the flagged audit exception and the retrieved corporate policy clauses below, "
                "produce:\n"
                "1) RATIONALE: A concise 2-3 sentence plain-English risk rationale citing the exact policy ID and financial/governance exposure.\n"
                "2) REMEDIATION: Exactly 3 numbered concrete remediation steps tailored to this transaction.\n\n"
                f"FLAGGED EXCEPTION:\n"
                f"- Exception ID: {exception_row.get('exception_id')}\n"
                f"- Transaction ID: {exception_row.get('transaction_id')} ({exception_row.get('record_type')})\n"
                f"- Department: {exception_row.get('department')} | Amount: ${float(exception_row.get('amount_usd', 0)):,.2f}\n"
                f"- Severity: {exception_row.get('severity')} | Rule: {exception_row.get('rule_id')}\n"
                f"- Requester: {exception_row.get('requester_id')} | Approver: {exception_row.get('approver_id')} | Vendor: {exception_row.get('vendor_id')}\n"
                f"- ML Risk Score: {exception_row.get('ml_risk_score')}/100\n"
                f"- Finding Detail: {exception_row.get('finding_detail')}\n\n"
                f"RETRIEVED POLICY CLAUSES:\n{context_blocks}\n\n"
                "Format strictly as:\n"
                "RATIONALE: <text>\n"
                "REMEDIATION:\n"
                "1. <step 1>\n"
                "2. <step 2>\n"
                "3. <step 3>"
            )

            response = client.models.generate_content(
                model=self.model_name,
                contents=prompt,
            )
            text = (response.text or "").strip()
            if not text:
                return None

            rat_match = re.search(r"RATIONALE:\s*(.+?)\nREMEDIATION:", text, re.DOTALL)
            rem_match = re.search(r"REMEDIATION:\s*(.+)$", text, re.DOTALL)
            if not rat_match or not rem_match:
                return text, [retrieved[0][0].required_remediation]

            rationale = re.sub(r"\s+", " ", rat_match.group(1)).strip()
            steps = [
                re.sub(r"^\d+[\.\)]\s*", "", line).strip()
                for line in rem_match.group(1).splitlines()
                if line.strip()
            ]
            return rationale, steps[:4] if steps else [retrieved[0][0].required_remediation]
        except Exception:
            return None

    @staticmethod
    def _build_offline_explanation(
        exception_row: Dict[str, object],
        chunk: PolicyChunk,
        amt: float,
        severity: str,
        dept: str,
        rec_type: str,
        req_id: str,
        app_id: str,
        vendor_id: str,
        ml_score: object,
        finding: str,
    ) -> tuple[str, List[str]]:
        """Deterministic consulting-grade rationale and remediation without external APIs."""
        rule_id = str(exception_row.get("rule_id", ""))
        rationale = (
            f"[{severity} Risk | {chunk.policy_id}] Transaction {exception_row.get('transaction_id')} "
            f"({rec_type}, {dept}, ${amt:,.2f}) triggered {rule_id}: {finding} "
            f"Under '{chunk.title}', {chunk.control_objective.rstrip('.').lower()}, "
            f"exposing the enterprise to potential financial leakage, regulatory non-compliance, or SOX 404 control deficiency "
            f"(Isolation Forest Behavioral Score: {ml_score}/100)."
        )

        # Break policy remediation into actionable steps + add transaction-specific action
        base_clauses = [
            s.strip().rstrip(".")
            for s in re.split(r",\s*(?:and\s+)?|;\s*", chunk.required_remediation)
            if s.strip()
        ]
        steps: List[str] = []
        if vendor_id and vendor_id not in ("None", "nan", "N/A"):
            steps.append(
                f"Place immediate audit hold on disbursement ${amt:,.2f} linked to vendor {vendor_id} and requester {req_id}."
            )
        else:
            steps.append(
                f"Quarantine record {exception_row.get('transaction_id')} (${amt:,.2f}, requester {req_id}, approver {app_id}) for independent controller review."
            )

        for clause in base_clauses[:2]:
            formatted = clause[0].upper() + clause[1:] + "."
            if formatted not in steps:
                steps.append(formatted)

        steps.append(
            f"Log exception {exception_row.get('exception_id')} in the GRC Remediation Tracker and retain sign-off evidence under {chunk.policy_id}."
        )
        return rationale, steps[:4]

    def ask_policy_copilot(self, question: str, prefer_llm: bool = True) -> Dict[str, object]:
        """Answer free-form compliance/policy questions grounded in retrieved policy chunks."""
        retrieved = self.retrieve_policy_clauses(question, top_k=2)
        best_chunk, best_sim = retrieved[0]

        if prefer_llm and self.is_llm_enabled:
            try:
                from google import genai  # type: ignore

                client = genai.Client(api_key=self.api_key)
                ctx = "\n\n".join(
                    f"[{c.policy_id}] {c.title}: {c.policy_mandate} Remediation: {c.required_remediation}"
                    for c, _ in retrieved
                )
                resp = client.models.generate_content(
                    model=self.model_name,
                    contents=(
                        "Answer the enterprise risk & compliance question concisely using ONLY the policy context below. "
                        "Always cite the Policy ID(s).\n\n"
                        f"QUESTION: {question}\n\nPOLICY CONTEXT:\n{ctx}"
                    ),
                )
                if resp.text:
                    return {
                        "answer": resp.text.strip(),
                        "mode": f"Live Gemini RAG ({self.model_name})",
                        "citations": [(c.policy_id, c.title, sim) for c, sim in retrieved],
                    }
            except Exception:
                pass

        offline_answer = (
            f"**Relevant Policy: [{best_chunk.policy_id}] {best_chunk.title}** (*{best_chunk.section}*)\n\n"
            f"- **Control Objective:** {best_chunk.control_objective}\n"
            f"- **Mandate:** {best_chunk.policy_mandate}\n"
            f"- **Required Remediation:** {best_chunk.required_remediation}"
        )
        return {
            "answer": offline_answer,
            "mode": "Offline TF-IDF Policy Retrieval Mode",
            "citations": [(c.policy_id, c.title, sim) for c, sim in retrieved],
        }
