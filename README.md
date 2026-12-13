# 🛡️ DSGVO Shield v2.1 — Enterprise AI Firewall & EU AI Act / ISO 42001 Governance

A zero-dependency **DSGVO / EU AI Act Firewall & Governance Proxy** for **n8n workflows** and **AI Agents** — designed specifically for German & European enterprises deploying LLMs safely in production.

![DSGVO Shield — Enterprise AI Firewall](shield_preview.png)

## Why This Matters

Before European enterprises allow AI agents to touch CRM, ERP, or customer communications, they need six non-negotiable guarantees:

1. **Per-Agent Identity Attribution (`v2.1`):** Captures `agent_id`, `agent_owner`, and `approval_ref` on every request (and flags unregistered/shared service accounts via `identity_verified: false`), linking every action to a specific agent, owner, and policy approval.
2. **Auto-PII Redaction & Sovereign Routing:** Automatically detects and redacts German **IBAN**, **Email**, **Phone (`+49` / `01x`)**, and **Steuer-ID** before prompts leave the boundary, and forces sensitive payloads onto **Local Ollama (On-Premise)** instead of external cloud APIs.
3. **Risk-Based Human-in-the-Loop Firewall (`LOW` / `MEDIUM` / `HIGH`):** High-risk actions (`send_email`, `update_invoice`, `delete_record`, `create_booking`) are automatically held in an approval queue showing the exact sanitized payload, `Agent Identity`, `Target Record`, `Assigned Reviewer`, and **`Actual Actor`** (`Delegated=True/False`).
4. **Tamper-Proof SHA-256 Audit Chain:** Every firewall decision is cryptographically chained (`prev_hash` → `SHA-256`) in `dsgvo_audit_chain.jsonl` with 1-click **Verify Chain Integrity** and **EU AI Act / ISO 42001 Compliance Report JSON Export** (`GET /api/compliance/export`).
5. **Signed Periodic Log Review Attestations (`v2.1`):** Auditors/DPOs can sign scheduled log-review checkpoints (`POST /api/audit/attest`), appending an `AUDIT_REVIEW_ATTESTATION` block with reviewer identity, timestamp, and verified chain head hash (blocked with `409 Conflict` if tampering is detected).
6. **Plug-and-Play `n8n` Webhook Proxy:** Drop `POST /v1/guard/execute` in front of any `n8n` AI Agent node.

## Quick Start

```bash
python server.py
```
Open `http://127.0.0.1:8920/` in your browser.

## Run Automated Security & Tamper-Detection Tests

```bash
python -m unittest test_shield.py -v
```

## Author

**Mohamad Yamen Abdullah** — AI Solutions Engineer (`n8n`, `Python`, `Ollama`, `AI Governance`, `DSGVO`) · Stuttgart, Germany  
- Portfolio: https://lab-ultron.netlify.app/
- LinkedIn: https://www.linkedin.com/in/mohamad-yamen-abdullah-393909370/
