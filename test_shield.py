import os
import tempfile
import threading
import unittest
from pathlib import Path

import server


class TestDsgvoShield(unittest.TestCase):
    def test_redacts_german_iban_email_and_phone(self):
        text = "Kunde max@firma.de, Tel +49 176 99887766, IBAN DE89 3704 0044 0532 0130 00"
        redacted, findings = server.redact_pii(text)
        self.assertIn("[EMAIL_REDACTED]", redacted)
        self.assertIn("[PHONE_DE_REDACTED]", redacted)
        self.assertIn("[IBAN_DE_REDACTED]", redacted)
        self.assertEqual(len(findings), 3)

    def test_high_risk_held_and_delegated_actor_audited(self):
        with tempfile.TemporaryDirectory() as tmp:
            server.AUDIT = server.AuditChain(Path(tmp) / "audit.jsonl")
            server.STATE["pending_approvals"].clear()
            res = server.evaluate_guard_request(
                {
                    "source": "n8n",
                    "action": "send_email",
                    "text": "Send to test@example.de IBAN DE89370400440532013000",
                    "assigned_reviewer": "DPO",
                }
            )
            self.assertEqual(res["decision"], "HOLD_FOR_APPROVAL")
            self.assertIn("Ollama Local", res["route_model"])
            req_id = res["approval"]["id"]

            dec = server.resolve_approval(req_id, "APPROVE", "Head of IT Security (Delegated)")
            self.assertEqual(dec["status"], "EXECUTED")
            self.assertTrue(dec["delegated"])
            self.assertTrue(server.AUDIT.verify()["valid"])

    def test_audit_chain_detects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            chain = server.AuditChain(Path(tmp) / "audit.jsonl")
            chain.append("FIREWALL_ALLOW", {"action": "read_only"})
            chain.append("FIREWALL_ALLOW", {"action": "create_draft"})
            self.assertTrue(chain.verify()["valid"])
            # Tamper with block 1
            chain.entries[0]["details"]["action"] = "TAMPERED"
            check = chain.verify()
            self.assertFalse(check["valid"])
            self.assertEqual(check["broken_at_seq"], 1)

    def test_per_agent_identity_metadata_recorded_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            server.AUDIT = server.AuditChain(Path(tmp) / "audit.jsonl")
            server.STATE["pending_approvals"].clear()
            res = server.evaluate_guard_request(
                {
                    "source": "n8n",
                    "agent_id": "agent-erp-invoicing-01",
                    "agent_owner": "M. Weber (Finance)",
                    "approval_ref": "POL-FIN-2026-04",
                    "action": "update_invoice",
                    "text": "Update invoice INV-99",
                    "assigned_reviewer": "DPO",
                }
            )
            self.assertTrue(res["agent_identity"]["identity_verified"])
            self.assertEqual(res["agent_identity"]["agent_id"], "agent-erp-invoicing-01")
            req_id = res["approval"]["id"]

            dec = server.resolve_approval(req_id, "APPROVE", "DPO")
            self.assertEqual(dec["status"], "EXECUTED")
            last_entry = server.AUDIT.entries[-1]["details"]
            self.assertEqual(last_entry["agent_id"], "agent-erp-invoicing-01")
            self.assertEqual(last_entry["agent_owner"], "M. Weber (Finance)")
            self.assertEqual(last_entry["approval_ref"], "POL-FIN-2026-04")

            # Unregistered / shared service account should be flagged
            anon = server.evaluate_guard_request({"action": "read_only", "text": "Hello"})
            self.assertFalse(anon["agent_identity"]["identity_verified"])
            self.assertEqual(anon["agent_identity"]["agent_id"], "unregistered-shared-agent")

    def test_signed_review_attestation_appended_to_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            server.AUDIT = server.AuditChain(Path(tmp) / "audit.jsonl")
            server.STATE["last_attestation"] = None
            server.evaluate_guard_request({"action": "read_only", "text": "Policy check"})
            pre_verify = server.AUDIT.verify()

            att = server.record_review_attestation(
                reviewer="Fractional CISO (ISO 42001)",
                reviewer_role="CISO",
                notes="Weekly Art. 12 review passed",
            )
            self.assertEqual(att["status"], "ATTESTED")
            self.assertEqual(att["attestation"]["attested_up_to_seq"], pre_verify["checked"])
            self.assertEqual(att["attestation"]["verified_chain_head_hash"], pre_verify["head_hash"][:16])
            self.assertEqual(server.AUDIT.entries[-1]["event_type"], "AUDIT_REVIEW_ATTESTATION")
            self.assertTrue(server.AUDIT.verify()["valid"])
            self.assertIsNotNone(server.STATE["last_attestation"])

    def test_attestation_blocked_if_chain_tampered(self):
        with tempfile.TemporaryDirectory() as tmp:
            server.AUDIT = server.AuditChain(Path(tmp) / "audit.jsonl")
            server.AUDIT.append("FIREWALL_ALLOW", {"action": "read_only"})
            server.AUDIT.entries[0]["details"]["action"] = "TAMPERED"

            att = server.record_review_attestation(reviewer="DPO")
            self.assertEqual(att["code"], 409)
            self.assertIn("error", att)

    def test_openai_chat_completions_redacts_pii_and_audits(self):
        with tempfile.TemporaryDirectory() as tmp:
            server.AUDIT = server.AuditChain(Path(tmp) / "audit.jsonl")
            captured = {}

            def fake_ollama(messages, model):
                captured["messages"] = messages
                captured["model"] = model
                return {
                    "content": "Zusammenfassung erstellt ohne sensible Daten.",
                    "model": model,
                    "prompt_tokens": 24,
                    "completion_tokens": 12,
                }

            res = server.handle_chat_completions(
                {
                    "model": "gpt-4o",
                    "messages": [
                        {"role": "user", "content": "Kunde max@firma.de, IBAN DE89 3704 0044 0532 0130 00"}
                    ],
                },
                headers={"X-Agent-Id": "agent-n8n-chat-01", "X-Agent-Owner": "Yamen", "X-Approval-Ref": "POL-01"},
                llm_caller=fake_ollama,
            )
            self.assertEqual(res["object"], "chat.completion")
            self.assertEqual(captured["model"], server.DEFAULT_LOCAL_MODEL)
            self.assertIn("[EMAIL_REDACTED]", captured["messages"][0]["content"])
            self.assertIn("[IBAN_DE_REDACTED]", captured["messages"][0]["content"])
            self.assertTrue(res["dsgvo_shield"]["pii_redacted"])
            self.assertEqual(res["dsgvo_shield"]["agent_identity"]["agent_id"], "agent-n8n-chat-01")
            self.assertEqual(server.AUDIT.entries[-1]["event_type"], "OPENAI_PROXY_CHAT")
            self.assertTrue(server.AUDIT.verify()["valid"])

    def test_openai_chat_completions_handles_ollama_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            server.AUDIT = server.AuditChain(Path(tmp) / "audit.jsonl")
            res = server.handle_chat_completions(
                {"model": "qwen2.5:7b", "messages": [{"role": "user", "content": "Hallo"}]},
                llm_caller=lambda m, mod: {"error": "Connection refused", "code": 502},
            )
            self.assertEqual(res["code"], 502)
            self.assertEqual(server.AUDIT.entries[-1]["event_type"], "OPENAI_PROXY_ERROR")

    def test_redacts_german_landline_without_date_false_positive(self):
        text = "Termin am 16.12.2026, Büro Stuttgart 0711 123456 oder Berlin 030/9876543"
        redacted, findings = server.redact_pii(text)
        self.assertIn("16.12.2026", redacted)
        self.assertEqual(redacted.count("[PHONE_DE_REDACTED]"), 2)
        self.assertEqual(findings[0]["type"], "PHONE_DE")

    def test_concurrent_audit_chain_append_is_thread_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            chain = server.AuditChain(Path(tmp) / "audit.jsonl")
            threads = [
                threading.Thread(target=lambda i=i: chain.append("FIREWALL_ALLOW", {"worker": i}))
                for i in range(20)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            check = chain.verify()
            self.assertTrue(check["valid"])
            self.assertEqual(check["checked"], 20)

    def test_optional_bearer_api_key_auth(self):
        prev = os.environ.pop("DSGVO_SHIELD_API_KEY", None)
        try:
            self.assertTrue(server.is_authorized({}))
            os.environ["DSGVO_SHIELD_API_KEY"] = "top-secret-enterprise-key"
            self.assertFalse(server.is_authorized({}))
            self.assertFalse(server.is_authorized({"Authorization": "Bearer wrong-key"}))
            self.assertTrue(server.is_authorized({"Authorization": "Bearer top-secret-enterprise-key"}))
        finally:
            if prev is None:
                os.environ.pop("DSGVO_SHIELD_API_KEY", None)
            else:
                os.environ["DSGVO_SHIELD_API_KEY"] = prev


if __name__ == "__main__":
    unittest.main()
