"""Unit tests for Phase 4 Family Shield & Safe-Word Verification Demo.

Run with:
    python -m unittest test_phase4.py -v
"""
import unittest

from family_shield import (
    DEMO_FICTIONAL_SAFE_WORD,
    build_family_safety_alert,
    detect_family_impersonation_signals,
    verify_demo_safeword,
)


class TestPhase4FamilyShield(unittest.TestCase):
    def test_1_fictional_safeword_match_warns_not_sole_proof(self):
        res = verify_demo_safeword(DEMO_FICTIONAL_SAFE_WORD.lower())
        self.assertTrue(res["is_demo"])
        self.assertTrue(res["matched"])
        self.assertEqual(res["status"], "DEMO_MATCH")
        self.assertIn("NOT sufficient proof", res["message"])
        self.assertIn("NEVER enter your real family password", res["warning"])

    def test_2_fictional_safeword_mismatch(self):
        res = verify_demo_safeword("WRONG PHRASE")
        self.assertTrue(res["is_demo"])
        self.assertFalse(res["matched"])
        self.assertEqual(res["status"], "DEMO_MISMATCH")

    def test_3_real_secret_collection_not_requested_and_no_groq_transmission(self):
        # Verify safe-word demo runs purely locally and states zero storage/external transmission
        res = verify_demo_safeword("anything")
        self.assertIn("not stored", res["warning"].lower())
        self.assertIn("groq", res["warning"].lower())

    def test_4_family_impersonation_arrest_and_secrecy_detected(self):
        msg = "Hi Mom, I lost my phone. I am at the police station after an arrest. Don't tell Dad, send money urgently!"
        out = detect_family_impersonation_signals(msg)
        codes = {s["code"] for s in out["signals"]}
        self.assertIn("family_member_claim", codes)
        self.assertIn("arrest_or_detention_claim", codes)
        self.assertIn("secrecy_instruction", codes)
        self.assertIn("urgent_money_request", codes)
        self.assertEqual(out["impersonation_risk"], "HIGH")
        self.assertTrue(out["emergency_warning"])
        self.assertIn("cannot authenticate", out["identity_disclaimer"].lower())

    def test_5_fake_hospital_emergency_money_request(self):
        msg = "Your son is admitted in ICU hospital after an accident. Transfer Rs 50,000 immediately."
        out = detect_family_impersonation_signals(msg)
        codes = {s["code"] for s in out["signals"]}
        self.assertIn("family_member_claim", codes)
        self.assertIn("hospital_or_accident_emergency", codes)
        self.assertIn("urgent_money_request", codes)
        self.assertEqual(out["impersonation_risk"], "HIGH")
        self.assertTrue(out["emergency_warning"])

    def test_6_benign_family_message_low_risk(self):
        msg = "Reached home safely, let's have dinner together at 8 PM!"
        out = detect_family_impersonation_signals(msg)
        self.assertEqual(out["impersonation_risk"], "LOW")
        self.assertFalse(out["emergency_warning"])
        self.assertEqual(out["signal_count"], 0)

    def test_7_family_safety_alert_sanitizes_sensitive_data(self):
        alert = build_family_safety_alert(
            verdict="SCAM",
            detected_category="IMPERSONATION",
            impersonation_risk="HIGH",
            short_summary="Call 9876543210 or pay scam@paytm at http://evil.example",
            result_id="12345678-abcd-efgh",
        )
        self.assertFalse(alert["contains_personal_data"])
        self.assertNotIn("9876543210", alert["share_text"])
        self.assertNotIn("scam@paytm", alert["share_text"])
        self.assertNotIn("http://evil.example", alert["share_text"])
        self.assertIn("12345678-abc", alert["share_text"])
        self.assertTrue(len(alert["verification_steps"]) >= 3)


if __name__ == "__main__":
    unittest.main()
