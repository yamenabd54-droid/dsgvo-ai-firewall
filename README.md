# 🛡️ DSGVO Shield — Enterprise AI Firewall & EU AI Act Governance

A zero-dependency **DSGVO / EU AI Act Firewall & Governance Proxy** for **n8n workflows** and **AI Agents** — designed specifically for German & European enterprises deploying LLMs safely in production.

![DSGVO Shield — Enterprise AI Firewall](shield_preview.png)

## Why This Matters

Before European enterprises allow AI agents to touch CRM, ERP, or customer communications, they need four non-negotiable guarantees:

1. **Auto-PII Redaction & Sovereign Routing:** Automatically detects and redacts German **IBAN**, **Email**, **Phone (`+49` / `01x`)**, and **Steuer-ID** before prompts leave the boundary, and forces sensitive payloads onto **Local Ollama (On-Premise)** instead of external cloud APIs.
2. **Risk-Based Human-in-the-Loop Firewall (`LOW` / `MEDIUM` / `HIGH`):** High-risk actions (`send_email`, `update_invoice`, `delete_record`, `create_booking`) are automatically held in an approval queue showing the exact sanitized payload, `Target Record`, `Assigned Reviewer`, and **`Actual Actor`** (`Delegated=True/False`).
3. **Tamper-Proof SHA-256 Audit Chain:** Every firewall decision is cryptographically chained (`prev_hash` → `SHA-256`) in `dsgvo_audit_chain.jsonl` with 1-click **Verify Chain Integrity** and **EU AI Act Compliance Report JSON Export** (`GET /api/compliance/export`).
4. **Plug-and-Play `n8n` Webhook Proxy:** Drop `POST /v1/guard/execute` in front of any `n8n` AI Agent node.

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
