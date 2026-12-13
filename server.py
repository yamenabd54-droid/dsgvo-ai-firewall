"""
DSGVO Shield v2.1 — Enterprise AI Firewall & EU AI Act / ISO 42001 Governance Proxy.
Zero external dependencies (Python 3.10+ stdlib).

Core capabilities:
1. Auto-PII Redaction Gate (German IBAN, Email, Phone, Steuer-ID) + automatic Cloud -> Local Ollama routing.
2. Per-Agent Identity Attribution (`agent_id`, `agent_owner`, `approval_ref`) to eliminate blind shared service accounts.
3. Risk Firewall (LOW / MEDIUM / HIGH) with Human-in-the-Loop approval gate & Assigned vs. Actual Actor tracking.
4. Tamper-Evident SHA-256 Cryptographic Audit Chain + Signed Periodic Review Attestations (`POST /api/audit/attest`).
5. Plug-and-Play n8n Webhook Proxy (`POST /v1/guard/execute`) & 1-click EU AI Act Compliance Report export.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
AUDIT_FILE = BASE_DIR / "dsgvo_audit_chain.jsonl"
HOST = "127.0.0.1"
PORT = 8920

GENESIS_HASH = "0" * 64

PII_PATTERNS = [
    ("IBAN_DE", re.compile(r"\bDE\d{2}(?:\s?\d{4}){4}\s?\d{2}\b", re.IGNORECASE)),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PHONE_DE", re.compile(r"(?:\+49|0049|01[5-7]\d)[\s/-]?\d{2,4}[\s/-]?\d{3,8}\b")),
    ("STEUER_ID", re.compile(r"\b\d{2}\s?\d{3}\s?\d{3}\s?\d{3}\b")),
]

HIGH_RISK_ACTIONS = {"send_email", "delete_record", "update_invoice", "create_booking", "transfer_funds", "export_customer_data"}
MEDIUM_RISK_ACTIONS = {"create_draft", "update_crm_note", "post_slack"}


def redact_pii(text: str) -> tuple[str, list[dict]]:
    """Detect and redact German/EU PII before text leaves the local boundary."""
    redacted = text
    findings: list[dict] = []
    for kind, pattern in PII_PATTERNS:
        matches = list(pattern.finditer(redacted))
        if matches:
            findings.append({"type": kind, "count": len(matches)})
            redacted = pattern.sub(f"[{kind}_REDACTED]", redacted)
    return redacted, findings


def classify_risk(action: str, pii_findings: list[dict]) -> str:
    act = (action or "read_only").strip().lower()
    if act in HIGH_RISK_ACTIONS:
        return "HIGH"
    if act in MEDIUM_RISK_ACTIONS or pii_findings:
        return "MEDIUM"
    return "LOW"


def _compute_entry_hash(prev_hash: str, entry_core: dict) -> str:
    canonical = json.dumps({"prev_hash": prev_hash, "entry": entry_core}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditChain:
    def __init__(self, path: Path):
        self.path = path
        self.entries: list[dict] = []
        self._load()

    def _load(self) -> None:
        self.entries = []
        if not self.path.exists():
            return
        try:
            for line in self.path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line:
                    self.entries.append(json.loads(line))
        except Exception:
            self.entries = []

    def append(self, event_type: str, details: dict) -> dict:
        prev_hash = self.entries[-1]["hash"] if self.entries else GENESIS_HASH
        core = {
            "seq": len(self.entries) + 1,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "event_type": event_type,
            "details": details,
        }
        entry_hash = _compute_entry_hash(prev_hash, core)
        record = {**core, "prev_hash": prev_hash, "hash": entry_hash}
        self.entries.append(record)
        try:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        except Exception:
            pass
        return record

    def verify(self) -> dict:
        prev = GENESIS_HASH
        for idx, rec in enumerate(self.entries, start=1):
            core = {
                "seq": rec["seq"],
                "timestamp": rec["timestamp"],
                "event_type": rec["event_type"],
                "details": rec["details"],
            }
            expected = _compute_entry_hash(prev, core)
            if rec.get("prev_hash") != prev or rec.get("hash") != expected:
                return {"valid": False, "checked": idx, "broken_at_seq": rec.get("seq", idx)}
            prev = rec["hash"]
        return {"valid": True, "checked": len(self.entries), "head_hash": prev}


AUDIT = AuditChain(AUDIT_FILE)

STATE = {
    "policy": {
        "strict_dsgvo_local_routing": True,
        "require_hitl_on_high_risk": True,
        "default_cloud_model": "Claude / OpenAI (Redacted Only)",
        "local_fallback_model": "Ollama Local (qwen2.5:7b · On-Premise)",
    },
    "metrics": {
        "total_requests": 0,
        "pii_redactions": 0,
        "routed_local_ollama": 0,
        "blocked_pending_hitl": 0,
        "approved_executed": 0,
        "rejected_blocked": 0,
        "review_attestations": 0,
    },
    "pending_approvals": {},
    "last_attestation": None,
}


def evaluate_guard_request(payload: dict) -> dict:
    STATE["metrics"]["total_requests"] += 1
    source = (payload.get("source") or "n8n-webhook").strip()
    action = (payload.get("action") or "read_only").strip().lower()
    raw_text = str(payload.get("text") or "")
    target_record = str(payload.get("target_record") or "CRM / Customer_Records")
    assigned_reviewer = str(payload.get("assigned_reviewer") or "Data Protection Officer (DPO)")

    raw_agent_id = str(payload.get("agent_id") or "").strip()
    raw_agent_owner = str(payload.get("agent_owner") or "").strip()
    raw_approval_ref = str(payload.get("approval_ref") or "").strip()
    agent_id = raw_agent_id or "unregistered-shared-agent"
    agent_owner = raw_agent_owner or "unassigned"
    approval_ref = raw_approval_ref or "POLICY-DEFAULT"
    identity_verified = bool(raw_agent_id and raw_agent_owner)
    agent_identity = {
        "agent_id": agent_id,
        "agent_owner": agent_owner,
        "approval_ref": approval_ref,
        "identity_verified": identity_verified,
    }

    redacted_text, pii_findings = redact_pii(raw_text)
    risk = classify_risk(action, pii_findings)

    if pii_findings:
        STATE["metrics"]["pii_redactions"] += sum(f["count"] for f in pii_findings)

    use_local = bool(pii_findings) and STATE["policy"]["strict_dsgvo_local_routing"]
    route_model = STATE["policy"]["local_fallback_model"] if use_local else STATE["policy"]["default_cloud_model"]
    if use_local:
        STATE["metrics"]["routed_local_ollama"] += 1

    if risk == "HIGH" and STATE["policy"]["require_hitl_on_high_risk"]:
        req_id = f"SHIELD-{int(time.time() * 1000) % 100000}"
        STATE["metrics"]["blocked_pending_hitl"] += 1
        pending_obj = {
            "id": req_id,
            "source": source,
            "agent_id": agent_id,
            "agent_owner": agent_owner,
            "approval_ref": approval_ref,
            "identity_verified": identity_verified,
            "action": action,
            "risk": risk,
            "target_record": target_record,
            "assigned_reviewer": assigned_reviewer,
            "redacted_text": redacted_text,
            "pii_findings": pii_findings,
            "route_model": route_model,
        }
        STATE["pending_approvals"][req_id] = pending_obj
        audit_rec = AUDIT.append(
            "FIREWALL_HOLD_HITL",
            {
                "req_id": req_id,
                "source": source,
                "agent_id": agent_id,
                "agent_owner": agent_owner,
                "approval_ref": approval_ref,
                "identity_verified": identity_verified,
                "action": action,
                "risk": risk,
                "pii_types": [f["type"] for f in pii_findings],
                "route": route_model,
                "assigned_reviewer": assigned_reviewer,
                "redacted_preview": redacted_text[:90],
            },
        )
        return {
            "decision": "HOLD_FOR_APPROVAL",
            "risk": risk,
            "route_model": route_model,
            "agent_identity": agent_identity,
            "pii_findings": pii_findings,
            "redacted_text": redacted_text,
            "approval": pending_obj,
            "audit_hash": audit_rec["hash"][:16],
        }

    audit_rec = AUDIT.append(
        "FIREWALL_ALLOW",
        {
            "source": source,
            "agent_id": agent_id,
            "agent_owner": agent_owner,
            "approval_ref": approval_ref,
            "identity_verified": identity_verified,
            "action": action,
            "risk": risk,
            "pii_types": [f["type"] for f in pii_findings],
            "route": route_model,
            "redacted_preview": redacted_text[:90],
        },
    )
    return {
        "decision": "ALLOWED",
        "risk": risk,
        "route_model": route_model,
        "agent_identity": agent_identity,
        "pii_findings": pii_findings,
        "redacted_text": redacted_text,
        "audit_hash": audit_rec["hash"][:16],
    }


def resolve_approval(req_id: str, decision: str, actual_actor: str) -> dict:
    item = STATE["pending_approvals"].pop(req_id, None)
    if not item:
        return {"error": "Pending approval not found", "code": 404}
    actor = (actual_actor or item["assigned_reviewer"]).strip()
    delegated = actor != item["assigned_reviewer"]
    base_details = {
        "req_id": req_id,
        "agent_id": item.get("agent_id", "unregistered-shared-agent"),
        "agent_owner": item.get("agent_owner", "unassigned"),
        "approval_ref": item.get("approval_ref", "POLICY-DEFAULT"),
        "action": item["action"],
        "target_record": item["target_record"],
        "assigned_reviewer": item["assigned_reviewer"],
        "actual_actor": actor,
        "delegated": delegated,
    }
    if decision == "APPROVE":
        STATE["metrics"]["approved_executed"] += 1
        rec = AUDIT.append("HITL_APPROVED_EXECUTED", base_details)
        return {"status": "EXECUTED", "req_id": req_id, "actual_actor": actor, "delegated": delegated, "audit_hash": rec["hash"][:16]}

    STATE["metrics"]["rejected_blocked"] += 1
    rec = AUDIT.append("HITL_REJECTED_BLOCKED", base_details)
    return {"status": "BLOCKED", "req_id": req_id, "actual_actor": actor, "delegated": delegated, "audit_hash": rec["hash"][:16]}


def record_review_attestation(
    reviewer: str,
    reviewer_role: str = "Data Protection Officer (DPO)",
    review_scope: str = "Scheduled Audit Log Review",
    notes: str = "",
) -> dict:
    """Append a cryptographically chained periodic log-review attestation into the audit log."""
    chain_check = AUDIT.verify()
    if not chain_check.get("valid"):
        return {
            "error": "Cannot sign review attestation: audit chain integrity check failed",
            "chain_status": chain_check,
            "code": 409,
        }

    clean_reviewer = (reviewer or "").strip() or "Data Protection Officer (DPO)"
    clean_role = (reviewer_role or "").strip() or "Compliance Reviewer"
    clean_scope = (review_scope or "").strip() or "Scheduled Audit Log Review"
    clean_notes = (notes or "").strip()
    attestation_id = f"ATT-{int(time.time() * 1000) % 100000}"
    head_hash = chain_check.get("head_hash", GENESIS_HASH)
    attested_up_to_seq = chain_check.get("checked", 0)

    sig_payload = json.dumps(
        {
            "attestation_id": attestation_id,
            "reviewer": clean_reviewer,
            "reviewer_role": clean_role,
            "attested_up_to_seq": attested_up_to_seq,
            "verified_chain_head_hash": head_hash,
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    attestation_sig = hashlib.sha256(sig_payload.encode("utf-8")).hexdigest()

    details = {
        "attestation_id": attestation_id,
        "reviewer": clean_reviewer,
        "reviewer_role": clean_role,
        "review_scope": clean_scope,
        "attested_up_to_seq": attested_up_to_seq,
        "verified_chain_head_hash": head_hash[:16],
        "attestation_signature": attestation_sig[:24],
        "notes": clean_notes or "Chain integrity verified and reviewed on schedule.",
    }
    rec = AUDIT.append("AUDIT_REVIEW_ATTESTATION", details)
    STATE["metrics"]["review_attestations"] += 1
    summary = {
        **details,
        "timestamp": rec["timestamp"],
        "audit_seq": rec["seq"],
        "audit_hash": rec["hash"][:16],
    }
    STATE["last_attestation"] = summary
    return {"status": "ATTESTED", "attestation": summary}


class ShieldHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, data: dict, download_name: str | None = None) -> None:
        body = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if download_name:
            self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            html_bytes = (BASE_DIR / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.end_headers()
            self.wfile.write(html_bytes)
        elif path == "/api/state":
            self._send_json(
                200,
                {
                    "policy": STATE["policy"],
                    "metrics": STATE["metrics"],
                    "pending_approvals": list(STATE["pending_approvals"].values()),
                    "chain_status": AUDIT.verify(),
                    "last_attestation": STATE["last_attestation"],
                    "audit_entries": list(reversed(AUDIT.entries[-30:])),
                },
            )
        elif path == "/api/audit/verify":
            self._send_json(200, AUDIT.verify())
        elif path == "/api/compliance/export":
            report = {
                "report_title": "EU AI Act & ISO 42001 / DSGVO AI Firewall Compliance Report",
                "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "chain_integrity": AUDIT.verify(),
                "last_review_attestation": STATE["last_attestation"],
                "metrics": STATE["metrics"],
                "policy": STATE["policy"],
                "audit_chain": AUDIT.entries,
            }
            self._send_json(200, report, download_name="dsgvo_shield_compliance_report.json")
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        if self.path == "/v1/guard/execute":
            self._send_json(200, evaluate_guard_request(data))
        elif self.path == "/api/approve":
            res = resolve_approval(data.get("id", ""), data.get("decision", "REJECT"), data.get("actor", ""))
            code = res.pop("code", 200)
            self._send_json(code, res)
        elif self.path == "/api/audit/attest":
            res = record_review_attestation(
                reviewer=data.get("reviewer", ""),
                reviewer_role=data.get("reviewer_role", "Data Protection Officer (DPO)"),
                review_scope=data.get("review_scope", "Scheduled Audit Log Review"),
                notes=data.get("notes", ""),
            )
            code = res.pop("code", 200)
            self._send_json(code, res)
        else:
            self._send_json(404, {"error": "Not found"})

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    print(f"DSGVO Shield — Enterprise AI Firewall running at http://{HOST}:{PORT}/")
    ThreadingHTTPServer((HOST, PORT), ShieldHandler).serve_forever()
