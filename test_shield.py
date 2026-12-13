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


if __name__ == "__main__":
    unittest.main()
