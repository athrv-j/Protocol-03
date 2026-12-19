"""Unit tests for Phase 2.5 Trusted Source Verification Layer.

Uses mocked HTTP responses — does not depend on live websites.

Run with:
    python -m unittest test_trusted_sources.py -v
"""
from __future__ import annotations

import io
import unittest
import urllib.error
from unittest.mock import MagicMock, patch

from parallel_analysts import run_parallel_five_perspectives
from trusted_sources import (
    TRUSTED_SOURCE_REGISTRY,
    _AllowlistRedirectHandler,
    clear_cache,
    retrieve_trusted_source_evidence,
    select_trusted_sources,
)


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200):
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = {}

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, behavior):
        self._behavior = behavior
        self.requested_urls = []

    def open(self, req, timeout=5.0):
        self.requested_urls.append(req.full_url)
        return self._behavior(req.full_url, timeout)


class _FakeAsyncProvider:
    def __init__(self):
        self.model = "openai/gpt-oss-120b"
        self.prompts_seen = []

    async def generate_json_async(self, prompt: str, system_prompt: str | None = None, timeout: float | None = None):
        self.prompts_seen.append(prompt)
        sp = system_prompt or ""
        if "Analyst 1" in sp:
            return {"findings": [], "summary": "ok"}
        if "Analyst 2" in sp:
            return {"signals": [], "summary": "ok"}
        if "Analyst 3" in sp:
            return {"indicators": [], "summary": "ok"}
        if "Analyst 4" in sp:
            return {"assessment": "ok", "supporting_observations": [], "contradictions": [], "missing_information": []}
        return {"benign_explanation": "Insufficient context.", "supporting_evidence": [], "contradicting_evidence": [], "verification_needed": []}


class TestTrustedSources(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        clear_cache()

    def test_1_upi_selects_npci(self):
        self.assertIn("npci_fraud_awareness", select_trusted_sources("UPI_PAYMENT"))

    def test_2_digital_arrest_selects_niti_aayog(self):
        selected = select_trusted_sources("DIGITAL_ARREST")
        self.assertIn("niti_digital_arrest", selected)
        self.assertIn("cybercrime_portal", selected)

    def test_3_bank_kyc_selects_rbi(self):
        self.assertIn("rbi_official", select_trusted_sources("BANK_KYC"))

    def test_4_reporting_guidance_selects_cybercrime_portal(self):
        for cat in ("DIGITAL_ARREST", "BANK_KYC", "UPI_PAYMENT", "PARCEL_DELIVERY", "JOB_INTERNSHIP", "OTHER", "UNKNOWN"):
            with self.subTest(category=cat):
                self.assertIn("cybercrime_portal", select_trusted_sources(cat))

    def test_5_irrelevant_sources_not_included(self):
        self.assertNotIn("niti_digital_arrest", select_trusted_sources("UPI_PAYMENT"))
        self.assertNotIn("npci_fraud_awareness", select_trusted_sources("DIGITAL_ARREST"))
        self.assertNotIn("rbi_official", select_trusted_sources("PARCEL_DELIVERY"))
        self.assertNotIn("npci_fraud_awareness", select_trusted_sources("LOTTERY_REWARD", is_payment_related=False))
        self.assertIn("npci_fraud_awareness", select_trusted_sources("LOTTERY_REWARD", is_payment_related=True))

    def test_6_unavailable_sources_marked_honestly(self):
        def _fail(url, timeout):
            raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)

        opener = _FakeOpener(_fail)
        with patch("trusted_sources.urllib.request.build_opener", return_value=opener):
            ev = retrieve_trusted_source_evidence("DIGITAL_ARREST")

        self.assertEqual(ev.retrieval_status, "UNAVAILABLE")
        for s in ev.sources:
            self.assertEqual(s.verification_status, "UNAVAILABLE")
            self.assertIsNone(s.provenance)
            self.assertEqual(s.excerpt, "")
            self.assertIsNone(s.retrieved_at)
            self.assertEqual(s.error, "http_403")

    def test_7_timeout_does_not_crash(self):
        def _timeout(url, timeout):
            raise TimeoutError("timed out")

        opener = _FakeOpener(_timeout)
        with patch("trusted_sources.urllib.request.build_opener", return_value=opener):
            ev = retrieve_trusted_source_evidence("BANK_KYC")

        self.assertEqual(ev.retrieval_status, "UNAVAILABLE")
        self.assertTrue(all(s.error == "source_unreachable_or_timeout" for s in ev.sources))

    def test_8_malformed_html_handled_safely(self):
        malformed = b"<html><script>bad()</script><div><b>Digital arrest scams</b> use impersonation and fear tactics on calls! Call 1930."
        opener = _FakeOpener(lambda url, timeout: _FakeResponse(malformed))
        with patch("trusted_sources.urllib.request.build_opener", return_value=opener):
            ev = retrieve_trusted_source_evidence("DIGITAL_ARREST")

        self.assertEqual(ev.retrieval_status, "COMPLETE")
        self.assertNotIn("bad()", ev.sources[0].excerpt)
        self.assertIn("Digital arrest scams", ev.sources[0].excerpt)

    def test_9_arbitrary_user_urls_never_fetched(self):
        html = b"<html><body><p>Report cyber crime fraud immediately on helpline 1930 portal.</p></body></html>"
        opener = _FakeOpener(lambda url, timeout: _FakeResponse(html))
        with patch("trusted_sources.urllib.request.build_opener", return_value=opener):
            ev = retrieve_trusted_source_evidence("PHISHING")

        allowlisted_urls = {str(v["source_url"]) for v in TRUSTED_SOURCE_REGISTRY.values()}
        for requested in opener.requested_urls:
            self.assertIn(requested, allowlisted_urls)
        self.assertTrue(all(s.source_url in allowlisted_urls for s in ev.sources))

        # Verify redirect handler blocks untrusted hosts and HTTP downgrades
        handler = _AllowlistRedirectHandler({"www.rbi.org.in"})
        req = MagicMock()
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/phish")
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://www.rbi.org.in/")
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://127.0.0.1/admin")

    def test_10_preserves_source_url_and_timestamp(self):
        html = b"<html><body><p>NPCI fraud awareness: never share your UPI PIN or approve unknown collect requests.</p></body></html>"
        opener = _FakeOpener(lambda url, timeout: _FakeResponse(html))
        with patch("trusted_sources.urllib.request.build_opener", return_value=opener):
            ev = retrieve_trusted_source_evidence("UPI_PAYMENT")

        self.assertEqual(ev.retrieval_status, "COMPLETE")
        npci = next(s for s in ev.sources if s.source_name == "NPCI Fraud Awareness")
        self.assertEqual(npci.source_url, "https://www.npci.org.in/fraud-awareness")
        self.assertIsNotNone(npci.retrieved_at)
        self.assertEqual(npci.provenance, "AUTHORITATIVE_SOURCE")
        self.assertEqual(npci.verification_status, "RETRIEVED")

    async def test_11_pipeline_passes_retrieved_evidence_to_all_five_analysts(self):
        html = b"<html><body><p>NITI Aayog digital arrest warning: police never interrogate over video calls. Report to 1930.</p></body></html>"
        opener = _FakeOpener(lambda url, timeout: _FakeResponse(html))
        fake_provider = _FakeAsyncProvider()
        with patch("trusted_sources.urllib.request.build_opener", return_value=opener):
            out = await run_parallel_five_perspectives(
                text="CBI officer says visit http://evil-user-link.example immediately!",
                extracted_entities={"urls": ["http://evil-user-link.example"]},
                scam_category="DIGITAL_ARREST",
                provider=fake_provider,
            )

        # User URL was never fetched
        self.assertFalse(any("evil-user-link.example" in u for u in opener.requested_urls))
        # All 5 analysts got the retrieved trusted-source reference block
        self.assertEqual(len(fake_provider.prompts_seen), 5)
        for p in fake_provider.prompts_seen:
            self.assertIn("NITI Aayog", p)
            self.assertIn("<trusted_reference_context>", p)
        self.assertEqual(out["trusted_source_evidence"]["retrieval_status"], "COMPLETE")
        self.assertEqual(out["analysis_metadata"]["overall_status"], "COMPLETE")


if __name__ == "__main__":
    unittest.main()
