"""Unit tests for Phase 3 Unified Verdict & User-Facing Intelligence.

Run with:
    python -m unittest test_phase3.py -v
"""
import unittest

from verdict_engine import UnifiedVerdict, build_unified_verdict


def _make_fp(
    findings=None,
    signals=None,
    indicators=None,
    contradictions=None,
    benign_support=None,
    benign_contra=None,
    scam_status="SUCCESS",
    alt_status="SUCCESS",
):
    return {
        "scam_patterns": {"status": scam_status, "error": None if scam_status == "SUCCESS" else "provider_timeout", "findings": findings or [], "summary": ""},
        "language_analysis": {"status": "SUCCESS", "error": None, "signals": signals or [], "summary": ""},
        "link_number_check": {"status": "SUCCESS", "error": None, "indicators": indicators or [], "summary": ""},
        "story_plausibility": {"status": "SUCCESS", "error": None, "assessment": "", "supporting_observations": [], "contradictions": contradictions or [], "missing_information": []},
        "alternative_view": {"status": alt_status, "error": None if alt_status == "SUCCESS" else "provider_timeout", "benign_explanation": "Check independently.", "supporting_evidence": benign_support or [], "contradicting_evidence": benign_contra or [], "verification_needed": []},
    }


def _meta(completed=5, failed=0):
    return {
        "execution_mode": "PARALLEL",
        "overall_status": "COMPLETE" if failed == 0 else "PARTIAL",
        "completed_analysts": completed,
        "failed_analysts": failed,
        "model": "openai/gpt-oss-120b",
        "latency_ms": 120,
    }


class TestPhase3UnifiedVerdict(unittest.TestCase):
    def test_1_clear_scam_authoritative_sebi_mismatch(self):
        out = build_unified_verdict(
            analysis_result={"scam_category": "INVESTMENT", "overall_risk": "high", "hindi_summary": "फर्जी निवेश ऑफर।"},
            five_perspectives=_make_fp(
                findings=[{"pattern_name": "Guaranteed Return", "evidence": "200% profit", "confidence": "HIGH"}],
            ),
            analysis_metadata=_meta(),
            evidence_aggregation={"contradictions_between_analysts": [], "unavailable_analysts": []},
            trusted_source_evidence={"retrieval_status": "COMPLETE", "sources": []},
            sebi_verification={"status": "mismatch", "reason": "Registration belongs to another entity."},
            entities={"upi_ids": ["scam@paytm"], "urls": ["http://fake.xyz"]},
        )
        UnifiedVerdict.model_validate(out)
        self.assertEqual(out["verdict"], "SCAM")
        self.assertEqual(out["confidence"], "HIGH")
        self.assertIn("scam@paytm", out["explanation_hindi"])
        self.assertIn("http://fake.xyz", out["explanation_hindi"])

    def test_2_clear_scam_corroborated_non_financial(self):
        out = build_unified_verdict(
            analysis_result={"scam_category": "DIGITAL_ARREST", "overall_risk": "high"},
            five_perspectives=_make_fp(
                findings=[{"pattern_name": "Digital Arrest", "evidence": "arrest warrant video call", "confidence": "HIGH"}],
                signals=[{"signal_name": "Intimidation", "supporting_text": "stay on video call", "confidence": "HIGH"}],
                indicators=[{"indicator_type": "phone", "value": "9876543210", "verification_status": "SUSPICIOUS", "provenance": "AI_INFERENCE"}],
                contradictions=["Police do not interrogate on video calls."],
            ),
            analysis_metadata=_meta(),
            evidence_aggregation={"contradictions_between_analysts": [], "unavailable_analysts": []},
            trusted_source_evidence={"retrieval_status": "PARTIAL", "sources": []},
            entities={"phone_numbers": ["9876543210"]},
        )
        self.assertEqual(out["verdict"], "SCAM")
        self.assertEqual(out["confidence"], "MEDIUM")
        self.assertIn("9876543210", out["explanation_hindi"])
        self.assertTrue(any("1930" in a or "cybercrime.gov.in" in a for a in out["recommended_actions"]))

    def test_3_aggressive_language_alone_not_scam(self):
        out = build_unified_verdict(
            analysis_result={"scam_category": "UNKNOWN", "overall_risk": "low"},
            five_perspectives=_make_fp(
                signals=[{"signal_name": "Urgency", "supporting_text": "Reply today", "confidence": "HIGH"}],
            ),
            analysis_metadata=_meta(),
            evidence_aggregation={"contradictions_between_analysts": [], "unavailable_analysts": []},
            trusted_source_evidence={"retrieval_status": "COMPLETE", "sources": []},
        )
        self.assertNotEqual(out["verdict"], "SCAM")
        self.assertEqual(out["verdict"], "SUSPICIOUS")

    def test_4_conflicting_findings_cant_be_sure(self):
        out = build_unified_verdict(
            analysis_result={"scam_category": "BANK_KYC", "overall_risk": "medium"},
            five_perspectives=_make_fp(
                findings=[{"pattern_name": "Bank KYC", "evidence": "update kyc", "confidence": "HIGH"}],
                benign_support=["Matches standard bank reminder wording.", "No link provided."],
            ),
            analysis_metadata=_meta(),
            evidence_aggregation={
                "contradictions_between_analysts": ["Scam Pattern vs Alternative View conflict"],
                "unavailable_analysts": [],
            },
            trusted_source_evidence={"retrieval_status": "COMPLETE", "sources": []},
        )
        self.assertEqual(out["verdict"], "CANT_BE_SURE")
        self.assertEqual(out["confidence"], "LOW")

    def test_5_benign_message_looks_safe_with_disclaimer(self):
        out = build_unified_verdict(
            analysis_result={"scam_category": "PARCEL_DELIVERY", "overall_risk": "low"},
            five_perspectives=_make_fp(
                benign_support=["Standard out-for-delivery notification with no fee or link."],
            ),
            analysis_metadata=_meta(),
            evidence_aggregation={"contradictions_between_analysts": [], "unavailable_analysts": []},
            trusted_source_evidence={"retrieval_status": "COMPLETE", "sources": []},
        )
        self.assertEqual(out["verdict"], "LOOKS_SAFE")
        self.assertEqual(out["confidence"], "MEDIUM")
        self.assertTrue(any("not guarantee" in lim.lower() for lim in out["limitations"]))

    def test_6_partial_analysts_and_unavailable_sources_honest_limitations(self):
        out = build_unified_verdict(
            analysis_result={"scam_category": "UPI_PAYMENT", "overall_risk": "low"},
            five_perspectives=_make_fp(scam_status="UNAVAILABLE", alt_status="UNAVAILABLE"),
            analysis_metadata=_meta(completed=3, failed=2),
            evidence_aggregation={"contradictions_between_analysts": [], "unavailable_analysts": ["scam_patterns", "alternative_view"]},
            trusted_source_evidence={"retrieval_status": "UNAVAILABLE", "sources": []},
        )
        self.assertEqual(out["confidence"], "LOW")
        self.assertTrue(any("Incomplete analysis" in l for l in out["limitations"]))
        self.assertTrue(any("UNAVAILABLE" in l for l in out["limitations"]))
        self.assertTrue(any("No authoritative external registry" in l for l in out["limitations"]))

    def test_7_category_propagates_from_analyst_when_classifier_returns_unknown(self):
        out = build_unified_verdict(
            analysis_result={"scam_category": "UNKNOWN", "overall_risk": "high"},
            five_perspectives=_make_fp(
                findings=[{"pattern_name": "Broker Impersonation", "category": "INVESTMENT", "evidence": "fake trading link", "confidence": "HIGH"}],
            ),
            analysis_metadata=_meta(),
            evidence_aggregation={"contradictions_between_analysts": [], "unavailable_analysts": []},
            trusted_source_evidence={"retrieval_status": "UNAVAILABLE", "sources": []},
        )
        self.assertEqual(out["detected_category"], "INVESTMENT")

    def test_8_category_stays_unknown_when_genuinely_ambiguous(self):
        out = build_unified_verdict(
            analysis_result={"scam_category": "UNKNOWN", "overall_risk": "low"},
            five_perspectives=_make_fp(
                findings=[{"pattern_name": "Unclear", "category": "UNKNOWN", "evidence": "hi", "confidence": "LOW"}],
            ),
            analysis_metadata=_meta(),
            evidence_aggregation={"contradictions_between_analysts": [], "unavailable_analysts": []},
            trusted_source_evidence={"retrieval_status": "UNAVAILABLE", "sources": []},
        )
        self.assertEqual(out["detected_category"], "UNKNOWN")

    def test_9_parcel_delivery_propagates_and_digital_arrest(self):
        parcel = build_unified_verdict(
            analysis_result={"scam_category": "PARCEL_DELIVERY", "overall_risk": "high"},
            five_perspectives=_make_fp(
                findings=[{"pattern_name": "Parcel Fee", "category": "PARCEL_DELIVERY", "evidence": "pay customs", "confidence": "HIGH"}],
            ),
            analysis_metadata=_meta(),
            evidence_aggregation={"contradictions_between_analysts": [], "unavailable_analysts": []},
            trusted_source_evidence={"retrieval_status": "COMPLETE", "sources": []},
        )
        self.assertEqual(parcel["detected_category"], "PARCEL_DELIVERY")
        self.assertTrue(any("courier" in a.lower() for a in parcel["recommended_actions"]))


if __name__ == "__main__":
    unittest.main()
