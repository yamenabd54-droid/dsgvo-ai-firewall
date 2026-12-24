# 🛡️ DSGVO Shield: PII-Redacting Proxy for n8n & Local Ollama (Learning Project)

> **Portfolio / learning project.** Built and tested on my own machine. It is not used in production and has not been reviewed by a security or legal expert.

A zero-dependency Python proxy that sits between **n8n / AI agents** and a **local Ollama** model. It redacts German personal data, holds risky actions for human approval and writes a tamper-evident audit log. I built it to understand what companies in Germany need before they let AI agents touch customer data.

![KORTEX Live AI Suite — DSGVO Shield, EU AI Act & Shopify GEO Scanner](kortex_scanner_hd.png)

![DSGVO Shield dashboard](shield_preview.png)

## Why This Matters

Before companies let AI agents touch CRM, ERP or customer communication, they usually ask for guarantees like these. This project tries each one in a small, testable way:

1. **Per-Agent Identity Attribution (`v2.1`):** Captures `agent_id`, `agent_owner`, and `approval_ref` on every request (and flags unregistered/shared service accounts via `identity_verified: false`), linking every action to a specific agent, owner, and policy approval.
2. **Auto-PII Redaction & Sovereign Routing:** Automatically detects and redacts German **IBAN**, **Email**, **Phone (`+49` / `01x`)**, and **Steuer-ID** before prompts leave the boundary, and forces sensitive payloads onto **Local Ollama (On-Premise)** instead of external cloud APIs.
3. **Risk-Based Human-in-the-Loop Firewall (`LOW` / `MEDIUM` / `HIGH`):** High-risk actions (`send_email`, `update_invoice`, `delete_record`, `create_booking`) are automatically held in an approval queue showing the exact sanitized payload, `Agent Identity`, `Target Record`, `Assigned Reviewer`, and **`Actual Actor`** (`Delegated=True/False`).
4. **Tamper-Proof SHA-256 Audit Chain:** Every firewall decision is cryptographically chained (`prev_hash` → `SHA-256`) in `dsgvo_audit_chain.jsonl` with 1-click **Verify Chain Integrity** and a **JSON audit report export** (`GET /api/compliance/export`).
5. **Signed Periodic Log Review Attestations (`v2.1`):** Auditors/DPOs can sign scheduled log-review checkpoints (`POST /api/audit/attest`), appending an `AUDIT_REVIEW_ATTESTATION` block with reviewer identity, timestamp, and verified chain head hash (blocked with `409 Conflict` if tampering is detected).
6. **Live OpenAI-Compatible Local Ollama Proxy (`v3.0`):** Point any `n8n` OpenAI Chat Model node or SDK to `http://127.0.0.1:8920/v1` (`POST /v1/chat/completions`, `GET /v1/models`) — German PII is automatically redacted before hitting local `Ollama` (`qwen2.5:7b`), and every call is cryptographically audited.
7. **Basic hardening:** `1 MB` DoS payload cap (`413`), thread-safe `SHA-256` audit chain (`threading.Lock`), German landline + mobile PII redaction (`0711`/`030`/`+49`), XSS-escaped dashboard, CORS support, and optional constant-time `Authorization: Bearer` API key (`DSGVO_SHIELD_API_KEY`).
8. **Plug-and-Play `n8n` Webhook Proxy:** Drop `POST /v1/guard/execute` in front of any `n8n` AI Agent node.

## Quick Start

```bash
python server.py
```
Open `http://127.0.0.1:8920/` in your browser.

## 🤖 Model Context Protocol (MCP) Server (`v3.2`)

Run DSGVO Shield as a **zero-dependency MCP Server** (JSON-RPC 2.0 over `stdio`) for **Claude Desktop, Microsoft Foundry, Cursor, or Antigravity**:

```bash
python mcp_server.py
```

**Exposed MCP Tools:**
- `dsgvo_redact_text` — German PII redaction (`DE_IBAN`, `UST_ID`, `EMAIL`, `PHONE_DE`, `STEUER_ID`, `IPV4`, `DATE_DOB`, `PLZ_DE`) + SHA-256 audit hash
- `eu_ai_act_classify`: simple keyword-based helper that suggests an EU AI Act (2024/1689) risk tier (`PROHIBITED` / `HIGH_RISK` / `LIMITED_RISK` / `MINIMAL_RISK`) + compliance checklist
- `generate_llms_txt` — GEO / AI-Traffic `llms.txt` & `Schema.org JSON-LD` generator for Shopify stores & German websites
- `audit_prompt_safety` — Combined DSGVO redaction + prompt-injection detection + audit attestation

**Live Interactive Browser Demo:** https://kortex-labs.netlify.app/scanner.html

## Run Automated Security & MCP Tests

```bash
python -m unittest discover -p "test_*.py" -v
```

## Author

**Mohamad Yamen Abdullah**: Junior AI Automation Developer (self-taught, trained chef IHK) · Stuttgart, Germany  
- Portfolio: https://kortex-labs.netlify.app/
- LinkedIn: https://www.linkedin.com/in/mohamad-yamen-abdullah-393909370/

## Limitations
- Not legal advice: the EU AI Act helper is keyword-based and only a starting point, it does not make a system compliant.
- PII detection is regex-based (German formats). Names and free-text personal data are not detected.
- The API key check is optional and there is no user management. Meant for local use, not for the public internet.

## What I learned
- How an OpenAI-compatible API works, so n8n can talk to a local model through my proxy.
- Writing regex for German IBAN, phone numbers and Steuer-ID, and testing them.
- Hash chains (SHA-256) for tamper-evident logs, and the basics of MCP servers.
