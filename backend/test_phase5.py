"""Unit tests for Phase 5 Advanced Threat Intelligence & Production Readiness.

Uses mocked external API calls — never hits live VirusTotal / Google Safe Browsing.

Run with:
    python -m unittest test_phase5.py -v
"""
from __future__ import annotations

import os
import unittest
import urllib.error
from unittest.mock import patch

from graph_engine import build_graph
from threat_intel import (
    build_threat_intel_report,
    check_url_reputation,
    clear_intel_cache,
    inspect_phone_identifier,
    inspect_upi_identifier,
    normalize_and_validate_url,
    redact_sensitive_text,
)
from verdict_engine import build_unified_verdict


class TestPhase5ThreatIntel(unittest.TestCase):
    def setUp(self):
        clear_intel_cache()

    def test_1_malicious_url_result(self):
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "fake-key", "VIRUSTOTAL_API_KEY": ""}):
            with patch(
                "threat_intel._check_google_safe_browsing",
                return_value={"status": "MALICIOUS", "threat_types": ["SOCIAL_ENGINEERING"]},
            ):
                res = check_url_reputation("http://phish-test.example/login")
        self.assertEqual(res.status, "MALICIOUS")
        self.assertIn("SOCIAL_ENGINEERING", res.threat_types)
        self.assertEqual(res.provider, "google_safe_browsing")

    def test_2_suspicious_url_result(self):
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "", "VIRUSTOTAL_API_KEY": "fake-vt"}):
            with patch(
                "threat_intel._check_virustotal",
                return_value={"status": "SUSPICIOUS", "threat_types": ["vt_suspicious:2"]},
            ):
                res = check_url_reputation("suspicious-test.example")
        self.assertEqual(res.status, "SUSPICIOUS")
        self.assertEqual(res.provider, "virustotal")

    def test_3_no_threat_found_includes_not_guaranteed_safe_disclaimer(self):
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "fake-key", "VIRUSTOTAL_API_KEY": ""}):
            with patch(
                "threat_intel._check_google_safe_browsing",
                return_value={"status": "NO_THREAT_FOUND", "threat_types": []},
            ):
                res = check_url_reputation("https://clean-test.example")
        self.assertEqual(res.status, "NO_THREAT_FOUND")
        self.assertIn("does NOT guarantee", res.explanation)

        # Verify cache hit on repeat call
        cached = check_url_reputation("https://clean-test.example")
        self.assertTrue(cached.cached)

    def test_4_missing_threat_intel_api_keys_returns_unavailable(self):
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "", "VIRUSTOTAL_API_KEY": ""}):
            res = check_url_reputation("https://no-key-test.example")
        self.assertEqual(res.status, "UNAVAILABLE")
        self.assertEqual(res.providers_checked, [])
        self.assertIn("not_configured", res.providers_unavailable[0])

    def test_5_provider_timeout_handled_honestly(self):
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "fake-key", "VIRUSTOTAL_API_KEY": ""}):
            with patch("threat_intel._check_google_safe_browsing", side_effect=TimeoutError("timed out")):
                res = check_url_reputation("https://timeout-test.example")
        self.assertEqual(res.status, "UNAVAILABLE")
        self.assertIn("google_safe_browsing:timeout_or_unreachable", res.providers_unavailable)

    def test_6_provider_rate_limit_429_handled(self):
        err_429 = urllib.error.HTTPError("https://api.example", 429, "Too Many Requests", {}, None)
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "", "VIRUSTOTAL_API_KEY": "fake-vt"}):
            with patch("threat_intel._check_virustotal", side_effect=err_429):
                res = check_url_reputation("https://ratelimit-test.example")
        self.assertEqual(res.status, "UNAVAILABLE")
        self.assertIn("virustotal:rate_limited", res.providers_unavailable)

    def test_7_invalid_and_private_urls_rejected(self):
        for bad in ("javascript:alert(1)", "file:///etc/passwd", "http://127.0.0.1/admin", "http://localhost:8000", "not-a-url"):
            with self.subTest(url=bad):
                self.assertIsNone(normalize_and_validate_url(bad))
                res = check_url_reputation(bad)
                self.assertEqual(res.status, "UNVERIFIED")
                self.assertEqual(res.provider, "VALIDATION")

    def test_8_phone_and_upi_local_only_unverified(self):
        p = inspect_phone_identifier("+91 9876543210")
        self.assertTrue(p.format_valid)
        self.assertEqual(p.verification_status, "UNVERIFIED")
        self.assertFalse(p.external_check_performed)

        u = inspect_upi_identifier("example@ybl")
        self.assertTrue(u.format_valid)
        self.assertEqual(u.verification_status, "UNVERIFIED")
        self.assertFalse(u.external_check_performed)
        self.assertIn("@ybl", u.public_info)

    def test_9_sensitive_information_redaction(self):
        sample = "key=gsk_1234567890abcdef token=Bearer abcdefghijklmnop otp: 482910"
        out = redact_sensitive_text(sample)
        self.assertNotIn("gsk_1234567890abcdef", out)
        self.assertNotIn("abcdefghijklmnop", out)
        self.assertNotIn("482910", out)
        self.assertIn("[REDACTED_GROQ_KEY]", out)

    def test_10_demo_data_labelled_and_not_authoritative_proof(self):
        graph = build_graph()
        case_nodes = [n for n in graph["nodes"] if n.get("type") == "case"]
        self.assertTrue(len(case_nodes) >= 1)
        for node in case_nodes:
            self.assertTrue(node.get("is_demo_reference"))
            self.assertEqual(node.get("data_origin"), "DEMO_SEED_REFERENCE")

        # Verify demo-only linked case does NOT trigger authoritative SCAM verdict alone
        out = build_unified_verdict(
            analysis_result={"scam_category": "UNKNOWN", "overall_risk": "low"},
            five_perspectives={
                "scam_patterns": {"status": "SUCCESS", "findings": []},
                "language_analysis": {"status": "SUCCESS", "signals": []},
                "link_number_check": {"status": "SUCCESS", "indicators": []},
                "story_plausibility": {"status": "SUCCESS", "contradictions": [], "missing_information": []},
                "alternative_view": {"status": "SUCCESS", "supporting_evidence": [], "contradicting_evidence": [], "verification_needed": []},
            },
            analysis_metadata={"completed_analysts": 5, "failed_analysts": 0},
            evidence_aggregation={"contradictions_between_analysts": [], "unavailable_analysts": []},
            trusted_source_evidence={"retrieval_status": "UNAVAILABLE", "sources": []},
            related_cases=[{"name": "Demo Case", "is_demo_reference": True, "data_origin": "DEMO_SEED_REFERENCE"}],
        )
        self.assertNotEqual(out["verdict"], "SCAM")
        self.assertTrue(any("demo" in l.lower() for l in out["limitations"]))

    def test_11_malicious_url_intel_drives_high_confidence_scam_verdict(self):
        out = build_unified_verdict(
            analysis_result={"scam_category": "PHISHING", "overall_risk": "high"},
            five_perspectives={
                "scam_patterns": {"status": "SUCCESS", "findings": []},
                "language_analysis": {"status": "SUCCESS", "signals": []},
                "link_number_check": {"status": "SUCCESS", "indicators": []},
                "story_plausibility": {"status": "SUCCESS", "contradictions": [], "missing_information": []},
                "alternative_view": {"status": "SUCCESS", "supporting_evidence": [], "contradicting_evidence": [], "verification_needed": []},
            },
            analysis_metadata={"completed_analysts": 5, "failed_analysts": 0},
            evidence_aggregation={"contradictions_between_analysts": [], "unavailable_analysts": []},
            trusted_source_evidence={"retrieval_status": "COMPLETE", "sources": []},
            threat_intel={
                "overall_status": "COMPLETE",
                "urls": [{"original_value": "http://bad.example", "normalized_url": "http://bad.example/", "status": "MALICIOUS", "provider": "google_safe_browsing"}],
            },
        )
        self.assertEqual(out["verdict"], "SCAM")
        self.assertEqual(out["confidence"], "HIGH")

    def test_12_partial_provider_failure_handled(self):
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "k1", "VIRUSTOTAL_API_KEY": "k2"}):
            with patch("threat_intel._check_google_safe_browsing", side_effect=TimeoutError("timeout")):
                with patch(
                    "threat_intel._check_virustotal",
                    return_value={"status": "NO_THREAT_FOUND", "threat_types": []},
                ):
                    res = check_url_reputation("https://partial-test.example")
        self.assertEqual(res.status, "NO_THREAT_FOUND")
        self.assertEqual(res.providers_checked, ["virustotal"])
        self.assertIn("google_safe_browsing:timeout_or_unreachable", res.providers_unavailable)

    def test_13_full_report_with_no_keys(self):
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "", "VIRUSTOTAL_API_KEY": ""}):
            rep = build_threat_intel_report(
                {"urls": ["https://a.example"], "phone_numbers": ["9876543210"], "upi_ids": ["pay@ybl"]}
            )
        self.assertEqual(rep.overall_status, "UNAVAILABLE")
        self.assertEqual(len(rep.urls), 1)
        self.assertEqual(len(rep.phones), 1)
        self.assertEqual(len(rep.upis), 1)
        self.assertEqual(rep.provider_availability["sebi_local_registry"], "AVAILABLE_LOCAL_SNAPSHOT")

    def test_14_health_reports_boolean_provider_config_without_secrets(self):
        import main as app_main

        with patch.dict(
            os.environ,
            {
                "GROQ_API_KEY": "gsk_supersecretvalue",
                "GOOGLE_SAFE_BROWSING_API_KEY": "",
                "VIRUSTOTAL_API_KEY": "vt_secretvalue",
            },
        ):
            res = app_main.health()

        self.assertEqual(res["status"], "ok")
        self.assertTrue(res["groq_configured"])
        self.assertFalse(res["google_safe_browsing_configured"])
        self.assertTrue(res["virustotal_configured"])
        self.assertNotIn("gsk_supersecretvalue", str(res))
        self.assertNotIn("vt_secretvalue", str(res))


if __name__ == "__main__":
    unittest.main()
