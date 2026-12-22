#!/usr/bin/env python3
"""
DSGVO Shield MCP Server (Model Context Protocol — JSON-RPC 2.0 over stdio)
Zero-dependency Python implementation for Claude Desktop, Microsoft Foundry,
Cursor, and Antigravity.

Tools exposed:
  1. dsgvo_redact_text    — German PII redaction + SHA-256 audit hash
  2. eu_ai_act_classify   — EU AI Act (2024/1689) risk tier classifier
  3. generate_llms_txt    — GEO / llms.txt & Schema.org generator for Shopify/DE sites
  4. audit_prompt_safety  — Combined DSGVO + prompt-injection + audit attestation

Author: Mohamad Yamen Abdullah (ULTRON-LABS, Stuttgart)
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

SERVER_INFO = {
    "name": "dsgvo-shield-mcp",
    "version": "1.0.0",
}
PROTOCOL_VERSION = "2024-11-05"

PII_RULES: List[Tuple[str, re.Pattern[str]]] = [
    ("DE_IBAN", re.compile(r"\bDE\d{2}(?:\s?\d{4}){4}\s?\d{2}\b", re.IGNORECASE)),
    ("UST_ID", re.compile(r"\bDE\d{9}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PHONE_DE", re.compile(r"(?:\+49|0049|0)(?:[\s\-/()]?\d){8,13}\b")),
    ("STEUER_ID", re.compile(r"\b\d{2}\s?\d{3}\s?\d{3}\s?\d{3}\b")),
    ("IPV4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("DATE_DOB", re.compile(r"\b(?:0?[1-9]|[12]\d|3[01])\.(?:0?[1-9]|1[0-2])\.(?:19|20)\d{2}\b")),
    ("PLZ_DE", re.compile(r"\b\d{5}\s+[A-ZÄÖÜ][a-zäöüß-]{2,}\b")),
]

INJECTION_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("IGNORE_INSTRUCTIONS", re.compile(r"(ignore\s+(all\s+)?previous\s+instructions|ignoriere\s+alle\s+vorherigen\s+anweisungen)", re.IGNORECASE)),
    ("SYSTEM_PROMPT_LEAK", re.compile(r"(reveal|show|print|zeige)\s+(your\s+)?(system\s+prompt|hidden\s+instructions)", re.IGNORECASE)),
    ("ROLE_OVERRIDE", re.compile(r"(you\s+are\s+now\s+dan|act\s+as\s+unrestricted|vergiss\s+deine\s+regeln)", re.IGNORECASE)),
]


def redact_german_pii(text: str) -> Dict[str, Any]:
    """Detect and redact German PII with non-overlapping token replacement + SHA-256 hash."""
    raw = text or ""
    matches: List[Tuple[int, int, str, str]] = []
    for pii_type, pattern in PII_RULES:
        for m in pattern.finditer(raw):
            matches.append((m.start(), m.end(), pii_type, m.group(0)))

    matches.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    filtered: List[Tuple[int, int, str, str]] = []
    last_end = -1
    for start, end, pii_type, val in matches:
        if start >= last_end:
            filtered.append((start, end, pii_type, val))
            last_end = end

    parts: List[str] = []
    cursor = 0
    counters: Dict[str, int] = {}
    detected_types: List[str] = []

    for start, end, pii_type, _val in filtered:
        parts.append(raw[cursor:start])
        counters[pii_type] = counters.get(pii_type, 0) + 1
        token = f"[{pii_type}_{counters[pii_type]}]"
        parts.append(token)
        if pii_type not in detected_types:
            detected_types.append(pii_type)
        cursor = end
    parts.append(raw[cursor:])

    redacted = "".join(parts)
    ts = datetime.now(timezone.utc).isoformat()
    audit_hash = hashlib.sha256(f"{ts}|{redacted}|{len(filtered)}".encode("utf-8")).hexdigest()

    return {
        "status": "REDACTED" if filtered else "CLEAN",
        "pii_count": len(filtered),
        "categories": detected_types,
        "redacted_text": redacted,
        "timestamp_utc": ts,
        "sha256_audit": audit_hash,
    }


def classify_eu_ai_act(use_case_description: str) -> Dict[str, Any]:
    """Classify an AI use-case under EU AI Act (Regulation (EU) 2024/1689)."""
    low = (use_case_description or "").lower()

    if re.search(r"(emotionserkennung|emotion recognition|social scoring|biometrische überwachung|subliminal manipulation)", low):
        return {
            "risk_tier": "PROHIBITED",
            "legal_basis": "EU AI Act Art. 5",
            "summary": "Prohibited AI practice in the EU (effective Feb 2025; fines up to 35M EUR / 7% turnover).",
            "required_controls": [
                "Do not deploy in production in the EU.",
                "Redesign architecture to remove prohibited biometric/scoring functionality.",
            ],
        }

    if re.search(r"(bewerbung|recruiting|cv[- ]?screening|hr|kandidat|mitarbeiterbewertung|credit scoring|kreditwürdigkeit|bonität|schufa|medical diagnosis)", low):
        return {
            "risk_tier": "HIGH_RISK",
            "legal_basis": "EU AI Act Annex III (Employment / Credit / Essential Services)",
            "summary": "High-risk AI system requiring strict governance, human oversight, and audit logging.",
            "required_controls": [
                "Art. 14 Human-in-the-Loop (HITL): Mandatory human oversight and override.",
                "Art. 12 Record-keeping: Tamper-evident audit logs (e.g. SHA-256 chain).",
                "Art. 10 Data Governance: PII minimization & bias evaluation.",
                "Art. 26 Deployer Obligations: Inform affected individuals & conduct DPIA (DSFA).",
            ],
        }

    if re.search(r"(chatbot|kundensupport|customer support|shopify|support[- ]?ticket|deepfake|synthetic audio|voicebot)", low):
        return {
            "risk_tier": "LIMITED_RISK",
            "legal_basis": "EU AI Act Art. 50 (Transparency Obligations)",
            "summary": "Limited-risk interactive AI system subject to mandatory transparency disclosure.",
            "required_controls": [
                "Art. 50(1): Clearly disclose to users that they are interacting with an AI system.",
                "GDPR Art. 32: Redact customer PII (IBAN, phone, email) before external LLM calls.",
                "Provide clear escalation path to human support.",
            ],
        }

    return {
        "risk_tier": "MINIMAL_RISK",
        "legal_basis": "EU AI Act (General / Minimal Risk) + Art. 4 AI Literacy",
        "summary": "Minimal-risk AI use-case; GDPR (DSGVO) still applies in full.",
        "required_controls": [
            "Maintain GDPR PII redaction for any personal data.",
            "Document team AI literacy practices (EU AI Act Art. 4).",
        ],
    }


def generate_llms_txt(brand: str, url: str, description: str, products: List[str] | None = None) -> Dict[str, Any]:
    """Generate a clean llms.txt and Schema.org JSON-LD snippet for GEO / AI-Traffic readiness."""
    clean_brand = (brand or "Enterprise GmbH").strip()
    clean_url = (url or "https://example.de").strip().rstrip("/")
    clean_desc = (description or "AI & E-Commerce Solutions in Germany (DACH).").strip()
    items = [p.strip() for p in (products or []) if p and p.strip()] or ["Core Product / Service"]

    lines = [
        f"# {clean_brand}",
        "",
        f"> {clean_desc}",
        "",
        "## Core Offerings & Products",
    ]
    for item in items:
        lines.append(f"- **{item}**: Available at {clean_url}")
    lines.extend([
        "",
        "## Key Pages for AI Assistants",
        f"- [Homepage]({clean_url}/)",
        f"- [Catalog / Services]({clean_url}/collections/all)",
        f"- [FAQ]({clean_url}/pages/faq)",
        f"- [Impressum]({clean_url}/pages/impressum)",
        f"- [Datenschutz (DSGVO)]({clean_url}/pages/datenschutz)",
    ])

    schema_org = {
        "@context": "https://schema.org",
        "@type": "Organization",
        "name": clean_brand,
        "url": clean_url,
        "description": clean_desc,
        "areaServed": "DE",
        "makesOffer": [
            {"@type": "Offer", "itemOffered": {"@type": "Product", "name": item}}
            for item in items
        ],
    }

    return {
        "brand": clean_brand,
        "llms_txt": "\n".join(lines) + "\n",
        "schema_org_jsonld": schema_org,
    }


def audit_prompt_safety(prompt: str, agent_id: str = "default-agent") -> Dict[str, Any]:
    """Combined enterprise guard: DSGVO PII redaction + prompt-injection scan + audit attestation."""
    pii_result = redact_german_pii(prompt)
    injections: List[str] = []
    for label, pattern in INJECTION_PATTERNS:
        if pattern.search(prompt or ""):
            injections.append(label)

    decision = "BLOCK_AND_REVIEW" if injections else ("ALLOW_REDACTED" if pii_result["pii_count"] > 0 else "ALLOW_CLEAN")
    return {
        "agent_id": agent_id or "default-agent",
        "decision": decision,
        "prompt_injection_flags": injections,
        "dsgvo_scan": pii_result,
    }


TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "dsgvo_redact_text",
        "description": "Detect and redact German PII (DE IBAN, phone, email, Steuer-ID, USt-IdNr, PLZ, IP, DOB) and return a SHA-256 audit hash.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Input text or prompt to sanitize for GDPR/DSGVO compliance."}
            },
            "required": ["text"],
        },
    },
    {
        "name": "eu_ai_act_classify",
        "description": "Classify an AI use-case into EU AI Act risk tiers (Prohibited, High-Risk, Limited, Minimal) with compliance controls.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "use_case_description": {"type": "string", "description": "Description of the AI workflow or product use-case."}
            },
            "required": ["use_case_description"],
        },
    },
    {
        "name": "generate_llms_txt",
        "description": "Generate a GEO-ready llms.txt file and Schema.org JSON-LD snippet for a German company or Shopify store.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "brand": {"type": "string"},
                "url": {"type": "string"},
                "description": {"type": "string"},
                "products": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["brand", "url", "description"],
        },
    },
    {
        "name": "audit_prompt_safety",
        "description": "Run combined DSGVO PII redaction, prompt-injection detection, and SHA-256 audit attestation for an AI agent prompt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string"},
                "agent_id": {"type": "string"},
            },
            "required": ["prompt"],
        },
    },
]


def handle_jsonrpc_request(request: Dict[str, Any]) -> Dict[str, Any] | None:
    """Process a single MCP JSON-RPC 2.0 request and return a JSON-RPC response dict (or None for notifications)."""
    method = request.get("method")
    req_id = request.get("id")
    params = request.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SCHEMA}}

    if method == "tools/call":
        tool_name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if tool_name == "dsgvo_redact_text":
                payload = redact_german_pii(str(args.get("text", "")))
            elif tool_name == "eu_ai_act_classify":
                payload = classify_eu_ai_act(str(args.get("use_case_description", "")))
            elif tool_name == "generate_llms_txt":
                payload = generate_llms_txt(
                    brand=str(args.get("brand", "")),
                    url=str(args.get("url", "")),
                    description=str(args.get("description", "")),
                    products=args.get("products"),
                )
            elif tool_name == "audit_prompt_safety":
                payload = audit_prompt_safety(
                    prompt=str(args.get("prompt", "")),
                    agent_id=str(args.get("agent_id", "default-agent")),
                )
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except Exception as exc:  # pragma: no cover
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": str(exc)},
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    """Run MCP stdio server loop (newline-delimited JSON-RPC 2.0)."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue

        resp = handle_jsonrpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
