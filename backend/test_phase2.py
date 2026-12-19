"""Comprehensive unit tests for Phase 2 Parallel Five-Perspective AI Analysis Engine.

Tests:
1. All 10 fictional scenarios across all 5 independent concurrent analysts.
2. True concurrent execution verification (asyncio.gather overlap timing).
3. Partial failure handling (timeout / malformed JSON -> overall_status='PARTIAL').
4. All-5 analysts failing raises truthful AIProviderError (no fake success).
5. HTTP 429, HTTP 5xx, and missing GROQ_API_KEY handling.
6. Evidence aggregation: deduplication, contradictions, provenance tags, SEBI override.
7. Phase 1 universal classifier schema & conditional SEBI check regression.

Run with:
    python -m unittest test_phase2.py -v
"""
import asyncio
import time
import unittest
from unittest.mock import patch

from ai_provider import AIProviderError, GroqProvider
from gemini_service import AnalysisResponse, analyze_message
from main import _should_run_sebi_verification
from parallel_analysts import (
    aggregate_five_perspectives,
    preprocess_message,
    run_parallel_five_perspectives,
)
from trusted_sources import TrustedSourceEvidence


TEN_SCENARIOS = [
    ("digital_arrest", "DIGITAL_ARREST", "CBI arrest warrant! Stay on video call immediately.", {"phone_numbers": ["9876543210"]}),
    ("fake_bank_kyc", "BANK_KYC", "Your bank account is blocked. Update KYC now at http://kyc-fake.xyz", {"urls": ["http://kyc-fake.xyz"]}),
    ("parcel_fee", "PARCEL_DELIVERY", "FedEx parcel held at customs. Pay Rs 199 fee.", {"urls": ["http://parcel-fee.example"]}),
    ("job_registration_fee", "JOB_INTERNSHIP", "WFH job offer! Pay Rs 999 registration fee to hr@paytm", {"upi_ids": ["hr@paytm"]}),
    ("upi_payment_request", "UPI_PAYMENT", "Approve UPI collect request on refund@ybl to receive cashback", {"upi_ids": ["refund@ybl"]}),
    ("investment_fraud", "INVESTMENT", "Guaranteed 200% profit in 7 days! SEBI Reg SEBI-FAKE-001", {"sebi_reg_numbers": ["SEBI-FAKE-001"]}),
    ("family_impersonation", "IMPERSONATION", "Lost my phone, new number 9123456789. Send Rs 15000 urgently.", {"phone_numbers": ["9123456789"]}),
    ("fake_lottery", "LOTTERY_REWARD", "Congratulations! You won 25 lakh KBC lottery. Pay tax.", {"phone_numbers": ["9000011111"]}),
    ("legitimate_delivery", "PARCEL_DELIVERY", "Your package is out for delivery today between 2 PM and 5 PM.", {}),
    ("ambiguous_security_alert", "UNKNOWN", "New sign-in detected on your account from an unrecognized device.", {}),
]


class _FakeAsyncProvider:
    """Mock Groq provider that tracks concurrency and simulates per-analyst responses/failures."""

    def __init__(self, delay: float = 0.05, fail_on: dict | None = None, mark_verified: bool = False):
        self.model = "openai/gpt-oss-120b"
        self.delay = delay
        self.fail_on = fail_on or {}
        self.mark_verified = mark_verified
        self.active = 0
        self.max_active = 0
        self.calls = 0

    async def generate_json_async(self, prompt: str, system_prompt: str | None = None, timeout: float | None = None):
        self.calls += 1
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            await asyncio.sleep(self.delay)
            sp = system_prompt or ""
            for key, exc in self.fail_on.items():
                if key in sp:
                    raise exc

            if "Analyst 1" in sp:
                return {
                    "findings": [
                        {
                            "pattern_name": "Suspicious Pattern",
                            "category": "OTHER",
                            "explanation": "Pattern note based on text.",
                            "evidence": "excerpt",
                            "confidence": "HIGH",
                        }
                    ],
                    "summary": "Analyst 1 complete.",
                }
            if "Analyst 2" in sp:
                return {
                    "signals": [
                        {
                            "signal_name": "Urgency cue",
                            "explanation": "Linguistic signal only, not proof of fraud.",
                            "supporting_text": "excerpt",
                            "confidence": "MEDIUM",
                        }
                    ],
                    "summary": "Analyst 2 complete.",
                }
            if "Analyst 3" in sp:
                return {
                    "indicators": [
                        {
                            "indicator_type": "url",
                            "value": "http://unknown.example",
                            "suspicious_characteristics": [],
                            "verification_status": "VERIFIED" if self.mark_verified else "UNVERIFIED",
                            "explanation": "Reviewed extracted indicator.",
                        }
                    ],
                    "summary": "Analyst 3 complete.",
                }
            if "Analyst 4" in sp:
                return {
                    "assessment": "Requires independent verification.",
                    "supporting_observations": ["Message lacks official ticket ID."],
                    "contradictions": ["Action requested does not match standard procedure."],
                    "missing_information": ["Official sender verification."],
                }
            if "Analyst 5" in sp:
                return {
                    "benign_explanation": "Could be a legitimate alert if independently confirmed.",
                    "supporting_evidence": ["Standard notification wording."],
                    "contradicting_evidence": [],
                    "verification_needed": ["Check official app or call saved number."],
                }
            return {}
        finally:
            self.active -= 1


class TestParallelPhase2(unittest.IsolatedAsyncioTestCase):
    async def test_ten_scenarios_complete_parallel(self):
        for name, cat, text, entities in TEN_SCENARIOS:
            with self.subTest(scenario=name):
                provider = _FakeAsyncProvider(delay=0.05, mark_verified=True)
                start = time.perf_counter()
                with patch.dict("os.environ", {"MAX_CONCURRENT_ANALYSTS": "5"}):
                    out = await run_parallel_five_perspectives(
                        text=text,
                        extracted_entities=entities,
                        scam_category=cat,
                        trusted_source_evidence=TrustedSourceEvidence(retrieval_status="UNAVAILABLE", sources=[]),
                        provider=provider,
                    )
                elapsed = time.perf_counter() - start

                # Verify 5 concurrent calls ran in parallel
                self.assertEqual(provider.calls, 5)
                self.assertGreaterEqual(provider.max_active, 2)
                self.assertLess(elapsed, 0.22)  # 5 * 0.05s sequential would be >= 0.25s

                meta = out["analysis_metadata"]
                self.assertEqual(meta["execution_mode"], "PARALLEL")
                self.assertEqual(meta["overall_status"], "COMPLETE")
                self.assertEqual(meta["completed_analysts"], 5)
                self.assertEqual(meta["failed_analysts"], 0)

                fp = out["five_perspectives"]
                for key in ("scam_patterns", "language_analysis", "link_number_check", "story_plausibility", "alternative_view"):
                    self.assertEqual(fp[key]["status"], "SUCCESS")

                # AI-claimed VERIFIED must be downgraded to UNVERIFIED
                for ind in fp["link_number_check"]["indicators"]:
                    self.assertNotEqual(ind["verification_status"], "VERIFIED")

                # Contradiction detected (HIGH scam pattern + benign supporting evidence)
                agg = out["evidence_aggregation"]
                self.assertTrue(len(agg["contradictions_between_analysts"]) >= 1)
                self.assertIn("AI_INFERENCE", agg["provenance_counts"])

    async def test_partial_failure_timeout_and_malformed_json(self):
        provider = _FakeAsyncProvider(
            delay=0.01,
            fail_on={
                "Analyst 2": AIProviderError("Analyst request timed out.", status_code=504, code="provider_timeout"),
                "Analyst 4": AIProviderError("Groq API returned malformed JSON.", status_code=502, code="malformed_json"),
            },
        )
        out = await run_parallel_five_perspectives(
            text="Test partial",
            trusted_source_evidence=TrustedSourceEvidence(retrieval_status="UNAVAILABLE", sources=[]),
            provider=provider,
        )
        meta = out["analysis_metadata"]
        self.assertEqual(meta["overall_status"], "PARTIAL")
        self.assertEqual(meta["completed_analysts"], 3)
        self.assertEqual(meta["failed_analysts"], 2)
        self.assertEqual(out["five_perspectives"]["language_analysis"]["status"], "UNAVAILABLE")
        self.assertEqual(out["five_perspectives"]["language_analysis"]["error"], "provider_timeout")
        self.assertEqual(out["five_perspectives"]["story_plausibility"]["status"], "UNAVAILABLE")
        self.assertEqual(out["five_perspectives"]["story_plausibility"]["error"], "malformed_json")
        self.assertEqual(out["five_perspectives"]["scam_patterns"]["status"], "SUCCESS")

    async def test_all_five_fail_raises_truthful_error(self):
        provider = _FakeAsyncProvider(
            delay=0.01,
            fail_on={
                "Analyst 1": AIProviderError("Rate limit", status_code=429, code="rate_limit_exceeded"),
                "Analyst 2": AIProviderError("Server error", status_code=500, code="provider_status_error"),
                "Analyst 3": AIProviderError("Rate limit", status_code=429, code="rate_limit_exceeded"),
                "Analyst 4": AIProviderError("Timeout", status_code=504, code="provider_timeout"),
                "Analyst 5": AIProviderError("Server error", status_code=503, code="provider_status_error"),
            },
        )
        with self.assertRaises(AIProviderError) as ctx:
            await run_parallel_five_perspectives(
                text="Test all fail",
                trusted_source_evidence=TrustedSourceEvidence(retrieval_status="UNAVAILABLE", sources=[]),
                provider=provider,
            )
        self.assertEqual(ctx.exception.status_code, 429)

    async def test_authoritative_sebi_verification_preserved(self):
        provider = _FakeAsyncProvider(delay=0.01)
        out = await run_parallel_five_perspectives(
            text="Claimed SEBI INZ000000001",
            extracted_entities={"sebi_reg_numbers": ["INZ000000001"]},
            scam_category="INVESTMENT",
            sebi_verification={
                "status": "verified",
                "reg_number": "INZ000000001",
                "reason": "Matched local SEBI intermediary registry.",
            },
            trusted_source_evidence=TrustedSourceEvidence(retrieval_status="UNAVAILABLE", sources=[]),
            provider=provider,
        )
        inds = out["five_perspectives"]["link_number_check"]["indicators"]
        sebi_ind = next(i for i in inds if i["value"] == "INZ000000001")
        self.assertEqual(sebi_ind["verification_status"], "VERIFIED")
        self.assertEqual(sebi_ind["provenance"], "AUTHORITATIVE_SOURCE")
        self.assertEqual(out["evidence_aggregation"]["authoritative_verifications_count"], 1)

    async def test_missing_api_key_async_raises_503(self):
        provider = GroqProvider(api_key="", model="openai/gpt-oss-120b")
        with self.assertRaises(AIProviderError) as ctx:
            await provider.generate_json_async("test")
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.code, "missing_api_key")

    def test_preprocess_detects_hindi_and_call_transcript(self):
        ctx = preprocess_message("Caller: तुरंत ओटीपी बताएं", extracted_entities={"phone_numbers": ["9876543210"]})
        self.assertEqual(ctx.detected_language, "mixed")
        self.assertEqual(ctx.input_type, "call_transcript")

    def test_phase1_regression_conditional_sebi_and_schema(self):
        self.assertTrue(_should_run_sebi_verification({"scam_category": "INVESTMENT"}, {}, "invest now"))
        self.assertFalse(_should_run_sebi_verification({"scam_category": "PARCEL_DELIVERY"}, {}, "parcel held"))
        self.assertFalse(_should_run_sebi_verification({"scam_category": "DIGITAL_ARREST"}, {}, "cbi video call"))
        mock_sync = unittest.mock.MagicMock()
        mock_sync.generate_json.return_value = {
            "scam_category": "DIGITAL_ARREST",
            "overall_risk": "high",
            "risk_score": 95,
        }
        with patch("gemini_service.get_ai_provider", return_value=mock_sync):
            res = analyze_message("CBI arrest warrant!")
        AnalysisResponse.model_validate(res)
        self.assertEqual(res["scam_category"], "DIGITAL_ARREST")


if __name__ == "__main__":
    unittest.main()
