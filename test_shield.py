import tempfile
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


if __name__ == "__main__":
    unittest.main()
