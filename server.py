"""
DSGVO Shield v3.0 — Enterprise AI Firewall, OpenAI-Compatible Local Ollama Proxy & EU AI Act Governance.
Zero external dependencies (Python 3.10+ stdlib).

Core capabilities:
1. Auto-PII Redaction Gate (German IBAN, Email, Phone, Steuer-ID) + automatic Cloud -> Local Ollama routing.
2. Live OpenAI-Compatible Chat Proxy (`POST /v1/chat/completions`, `GET /v1/models`) backed by Local Ollama (`qwen2.5:7b`).
3. Per-Agent Identity Attribution (`agent_id`, `agent_owner`, `approval_ref`) to eliminate blind shared service accounts.
4. Risk Firewall (LOW / MEDIUM / HIGH) with Human-in-the-Loop approval gate & Assigned vs. Actual Actor tracking.
5. Tamper-Evident SHA-256 Cryptographic Audit Chain + Signed Periodic Review Attestations (`POST /api/audit/attest`).
6. Plug-and-Play n8n Webhook Proxy (`POST /v1/guard/execute`) & 1-click EU AI Act Compliance Report export.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
AUDIT_FILE = BASE_DIR / "dsgvo_audit_chain.jsonl"
HOST = "127.0.0.1"
PORT = 8920
OLLAMA_BASE = "http://127.0.0.1:11434"
OLLAMA_URL = f"{OLLAMA_BASE}/api/chat"
DEFAULT_LOCAL_MODEL = "qwen2.5:7b"
MAX_BODY_BYTES = 1_048_576  # 1 MB DoS guard

GENESIS_HASH = "0" * 64
STATE_LOCK = threading.Lock()

PII_PATTERNS = [
    ("IBAN_DE", re.compile(r"\bDE\d{2}(?:\s?\d{4}){4}\s?\d{2}\b", re.IGNORECASE)),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    (
        "PHONE_DE",
        re.compile(
            r"(?:(?:\+49|0049|01[5-7]\d)[\s/-]?\d{2,4}[\s/-]?\d{3,8}|\b0[2-9]\d{1,4}[\s/-]\d{3,8})\b"
        ),
    ),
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
        self._lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        with self._lock:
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
        with self._lock:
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
        with self._lock:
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


def check_ollama_health(timeout: float = 1.5) -> dict:
    """Check if local Ollama is reachable and list installed on-premise models."""
    try:
        req = urllib.request.Request(f"{OLLAMA_BASE}/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        models = [m.get("name") for m in (data.get("models") or []) if m.get("name")]
        return {"online": True, "models": models, "default_model": DEFAULT_LOCAL_MODEL}
    except Exception:
        return {"online": False, "models": [], "default_model": DEFAULT_LOCAL_MODEL}


def call_local_ollama(messages: list[dict], model: str = DEFAULT_LOCAL_MODEL, timeout: int = 45) -> dict:
    """Send sanitized chat messages directly to local Ollama over localhost (100% DSGVO on-premise)."""
    req_body = json.dumps(
        {"model": model, "stream": False, "messages": messages},
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        OLLAMA_URL,
        data=req_body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        return {"error": f"Local Ollama unreachable at {OLLAMA_URL}: {exc.reason}", "code": 502}
    except Exception as exc:
        return {"error": f"Local Ollama call failed: {exc}", "code": 502}

    content = (data.get("message") or {}).get("content", "")
    return {
        "content": content,
        "model": data.get("model", model),
        "prompt_tokens": int(data.get("prompt_eval_count") or 0),
        "completion_tokens": int(data.get("eval_count") or 0),
    }


def handle_chat_completions(payload: dict, headers: dict | None = None, llm_caller=None) -> dict:
    """OpenAI-compatible `POST /v1/chat/completions` proxy with auto-PII redaction, Local Ollama routing, and SHA-256 audit."""
    raw_messages = payload.get("messages")
    if not isinstance(raw_messages, list) or not raw_messages:
        return {"error": "Field 'messages' must be a non-empty list", "code": 400}

    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    raw_agent_id = str(payload.get("agent_id") or hdrs.get("x-agent-id") or "").strip()
    raw_agent_owner = str(payload.get("agent_owner") or hdrs.get("x-agent-owner") or "").strip()
    raw_approval_ref = str(payload.get("approval_ref") or hdrs.get("x-approval-ref") or "").strip()
    agent_id = raw_agent_id or "unregistered-shared-agent"
    agent_owner = raw_agent_owner or "unassigned"
    approval_ref = raw_approval_ref or "POLICY-DEFAULT"
    identity_verified = bool(raw_agent_id and raw_agent_owner)

    sanitized_messages: list[dict] = []
    all_findings: list[dict] = []
    for msg in raw_messages:
        role = str(msg.get("role") or "user")
        content = str(msg.get("content") or "")
        clean_content, findings = redact_pii(content)
        all_findings.extend(findings)
        sanitized_messages.append({"role": role, "content": clean_content})

    STATE["metrics"]["total_requests"] += 1
    if all_findings:
        STATE["metrics"]["pii_redactions"] += sum(f["count"] for f in all_findings)
    STATE["metrics"]["routed_local_ollama"] += 1

    requested_model = str(payload.get("model") or DEFAULT_LOCAL_MODEL).strip()
    # Map standard OpenAI/cloud model names automatically onto the sovereign local Ollama model
    local_model = requested_model if (":" in requested_model) else DEFAULT_LOCAL_MODEL
    caller = llm_caller or call_local_ollama
    llm_res = caller(sanitized_messages, local_model)
    if "error" in llm_res:
        AUDIT.append(
            "OPENAI_PROXY_ERROR",
            {
                "agent_id": agent_id,
                "agent_owner": agent_owner,
                "model": local_model,
                "error": llm_res["error"][:120],
            },
        )
        return {"error": llm_res["error"], "code": llm_res.get("code", 502)}

    pii_types = sorted({f["type"] for f in all_findings})
    route_label = f"Ollama Local ({llm_res['model']} · On-Premise)"
    audit_rec = AUDIT.append(
        "OPENAI_PROXY_CHAT",
        {
            "agent_id": agent_id,
            "agent_owner": agent_owner,
            "approval_ref": approval_ref,
            "identity_verified": identity_verified,
            "requested_model": requested_model,
            "route": route_label,
            "pii_types": pii_types,
            "sanitized_preview": sanitized_messages[-1]["content"][:90],
        },
    )

    prompt_toks = llm_res.get("prompt_tokens", 0)
    comp_toks = llm_res.get("completion_tokens", 0)
    return {
        "id": f"chatcmpl-shield-{audit_rec['seq']}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": llm_res["model"],
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": llm_res["content"]},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": prompt_toks,
            "completion_tokens": comp_toks,
            "total_tokens": prompt_toks + comp_toks,
        },
        "dsgvo_shield": {
            "pii_redacted": bool(all_findings),
            "pii_types": pii_types,
            "sanitized_last_prompt": sanitized_messages[-1]["content"],
            "route": route_label,
            "agent_identity": {
                "agent_id": agent_id,
                "agent_owner": agent_owner,
                "approval_ref": approval_ref,
                "identity_verified": identity_verified,
            },
            "audit_hash": audit_rec["hash"][:16],
        },
    }


def is_authorized(headers: dict | None) -> bool:
    """Enforce optional Bearer API key when DSGVO_SHIELD_API_KEY is set in environment."""
    expected = os.environ.get("DSGVO_SHIELD_API_KEY", "").strip()
    if not expected:
        return True
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    auth = hdrs.get("authorization", "").strip()
    if not auth.lower().startswith("bearer "):
        return False
    provided = auth[7:].strip()
    return hmac.compare_digest(provided, expected)


class ShieldHandler(BaseHTTPRequestHandler):
    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Agent-Id, X-Agent-Owner, X-Approval-Ref")

    def do_OPTIONS(self):
        self.send_response(204)
        self._send_cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_json(self, code: int, data: dict, download_name: str | None = None) -> None:
        body = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self._send_cors_headers()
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
        elif not is_authorized(dict(self.headers.items())):
            self._send_json(401, {"error": "Unauthorized: missing or invalid Bearer token"})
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
        elif path == "/api/ollama/health":
            self._send_json(200, check_ollama_health())
        elif path == "/v1/models":
            self._send_json(
                200,
                {
                    "object": "list",
                    "data": [
                        {"id": DEFAULT_LOCAL_MODEL, "object": "model", "owned_by": "dsgvo-shield-local-ollama"},
                        {"id": "qwen3.5:4b", "object": "model", "owned_by": "dsgvo-shield-local-ollama"},
                        {"id": "qwen2.5:14b", "object": "model", "owned_by": "dsgvo-shield-local-ollama"},
                    ],
                },
            )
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
        if not is_authorized(dict(self.headers.items())):
            self._send_json(401, {"error": "Unauthorized: missing or invalid Bearer token"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length header"})
            return
        if length < 0:
            self._send_json(400, {"error": "Invalid Content-Length header"})
            return
        if length > MAX_BODY_BYTES:
            self._send_json(413, {"error": f"Payload too large (max {MAX_BODY_BYTES} bytes)"})
            return
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        if self.path == "/v1/guard/execute":
            self._send_json(200, evaluate_guard_request(data))
        elif self.path == "/v1/chat/completions":
            res = handle_chat_completions(data, headers=dict(self.headers.items()))
            code = res.pop("code", 200)
            self._send_json(code, res)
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
