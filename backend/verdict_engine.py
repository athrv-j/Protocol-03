"""Unified Evidence-Based Verdict Engine (Phase 3).

Synthesizes Phase 1 universal classification, Phase 2 five parallel Groq analysts,
Phase 2.5 trusted-source evidence, and deterministic SEBI verification into one of
four exact verdicts: SCAM, SUSPICIOUS, CANT_BE_SURE, LOOKS_SAFE.

Rules:
- Never blindly averages analyst scores.
- Never promotes AI inference into authoritative verification.
- Lowers confidence and flags limitations honestly when analysts/sources are unavailable.
- Zero additional Groq API calls.
"""
from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

VerdictLabel = Literal["SCAM", "SUSPICIOUS", "CANT_BE_SURE", "LOOKS_SAFE"]
ConfidenceLabel = Literal["LOW", "MEDIUM", "HIGH"]


class UnifiedVerdict(BaseModel):
    verdict: VerdictLabel
    confidence: ConfidenceLabel
    risk_score: int = Field(ge=0, le=100)
    short_summary: str
    detected_category: str
    primary_reasons: List[str] = Field(default_factory=list)
    supporting_evidence: List[str] = Field(default_factory=list)
    contradictory_evidence: List[str] = Field(default_factory=list)
    trusted_source_evidence: Dict[str, Any] = Field(default_factory=dict)
    five_perspectives: Dict[str, Any] = Field(default_factory=dict)
    analysis_metadata: Dict[str, Any] = Field(default_factory=dict)
    evidence_aggregation: Dict[str, Any] = Field(default_factory=dict)
    explanation_hindi: str
    recommended_actions: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)


_CATEGORY_ACTIONS: Dict[str, List[str]] = {
    "DIGITAL_ARREST": [
        "Do not transfer money or stay trapped on a video/phone interrogation call.",
        "Do not share OTPs, Aadhaar/PAN details, or bank information.",
        "Verify independently by contacting local police or official government helplines.",
        "If you suspect cybercrime, consider reporting it at cybercrime.gov.in or calling Helpline 1930.",
    ],
    "BANK_KYC": [
        "Do not click suspicious KYC or account-update links from SMS/WhatsApp.",
        "Never share OTPs, UPI PINs, CVV numbers, or net-banking passwords.",
        "Contact your bank directly using the official phone number on your card, passbook, or official website.",
    ],
    "UPI_PAYMENT": [
        "Never scan a QR code or enter your UPI PIN to receive money or refunds.",
        "Verify the recipient name and UPI ID independently before authorizing any payment.",
        "If an unauthorized or suspicious transaction occurred, contact your bank immediately and consider reporting to Helpline 1930.",
    ],
    "PARCEL_DELIVERY": [
        "Verify the delivery status directly through the courier company's official website or mobile app.",
        "Avoid paying customs, clearance, or re-delivery fees through unsolicited links.",
    ],
    "JOB_INTERNSHIP": [
        "Do not pay unexplained registration, training, or security-deposit fees for a job or internship.",
        "Verify the employer and recruiter independently through the company's official website and email domain.",
    ],
    "INVESTMENT": [
        "Verify registration claims independently on official regulator portals (such as sebi.gov.in).",
        "Avoid guaranteed-return or risk-free profit promises.",
        "Never transfer investment funds to personal UPI handles or unverified accounts.",
    ],
    "IMPERSONATION": [
        "Pause before sending money or personal details — call the person on their previously saved phone number.",
        "Ask a personal question only the real person would know to confirm identity.",
    ],
    "LOTTERY_REWARD": [
        "Do not pay processing fees, taxes, or deposits to claim an unsolicited prize or lottery.",
        "Verify promotions only through the official app or website of the stated brand.",
    ],
    "PHISHING": [
        "Do not open unsolicited links or install unknown APK files.",
        "Never enter passwords, OTPs, or card details on pages reached via unexpected alerts.",
        "Open the official app or type the known website address manually to check your account.",
    ],
    "OTHER": [
        "Do not transfer money or share sensitive details until you verify the sender independently.",
        "If you believe a fraud attempt occurred, consider reporting it at cybercrime.gov.in or Helpline 1930.",
    ],
    "UNKNOWN": [
        "Pause and verify the sender through an independent, official channel before taking action.",
        "Never share OTPs, PINs, or passwords over unsolicited messages.",
    ],
}

_CATEGORY_HI_LABELS: Dict[str, str] = {
    "DIGITAL_ARREST": "डिजिटल अरेस्ट / फर्जी पुलिस धमकी",
    "BANK_KYC": "बैंक या केवाईसी (KYC) फ्रॉड",
    "UPI_PAYMENT": "यूपीआई (UPI) पेमेंट फ्रॉड",
    "PARCEL_DELIVERY": "पार्सल या डिलीवरी स्कैम",
    "JOB_INTERNSHIP": "फर्जी नौकरी या इंटर्नशिप ऑफर",
    "INVESTMENT": "फर्जी निवेश / ट्रेडिंग ऑफर",
    "IMPERSONATION": "रिश्तेदार या अधिकारी बनकर ठगी",
    "LOTTERY_REWARD": "फर्जी लॉटरी या इनाम",
    "PHISHING": "फ़िशिंग लिंक / अकाउंट अलर्ट",
    "OTHER": "संदिग्ध संदेश",
    "UNKNOWN": "अस्पष्ट संदेश",
}


def _collect_factual_details(entities: Dict[str, Any]) -> str:
    """Format exact URLs, phone numbers, and UPI IDs without inventing anything."""
    bits: List[str] = []
    urls = entities.get("urls") or []
    phones = entities.get("phone_numbers") or []
    upis = entities.get("upi_ids") or []
    if upis:
        bits.append(f"UPI ID: {', '.join(str(x) for x in upis[:3])}")
    if phones:
        bits.append(f"नंबर: {', '.join(str(x) for x in phones[:3])}")
    if urls:
        bits.append(f"लिंक: {', '.join(str(x) for x in urls[:2])}")
    return " | ".join(bits)


def _build_simple_hindi_explanation(
    verdict: VerdictLabel,
    category: str,
    existing_hindi_summary: str,
    entities: Dict[str, Any],
    primary_reasons: List[str],
    incomplete: bool,
) -> str:
    """Create a short, natural Hindi explanation preserving exact URLs/numbers/UPI IDs."""
    cat_hi = _CATEGORY_HI_LABELS.get(category, "संदिग्ध संदेश")
    factual = _collect_factual_details(entities)

    if verdict == "SCAM":
        lead = f"यह संदेश {cat_hi} जैसा लग रहा है। इसमें ठगी के साफ संकेत मिले हैं।"
        care = "पैसे बिल्कुल न भेजें, किसी अनजान लिंक पर क्लिक न करें और OTP या PIN किसी के साथ साझा न करें।"
    elif verdict == "SUSPICIOUS":
        lead = f"यह संदेश {cat_hi} से जुड़ा संदिग्ध संदेश है। इसमें कुछ चेतावनी वाले संकेत मिले हैं।"
        care = "कोई भी कदम उठाने से पहले आधिकारिक वेबसाइट या बैंक के असली नंबर से खुद जांच लें।"
    elif verdict == "CANT_BE_SURE":
        lead = f"इस संदेश ({cat_hi}) के बारे में अभी पक्का नहीं कहा जा सकता क्योंकि जानकारी अधूरी या आपस में विरोधाभासी है।"
        care = "जब तक खुद पुष्टि न कर लें, पैसे या निजी जानकारी साझा न करें।"
    else:
        lead = "इस संदेश में अभी ठगी के कोई बड़े संकेत नहीं मिले हैं, लेकिन यह पूरी तरह सुरक्षित होने की गारंटी नहीं है।"
        care = "फिर भी OTP, PIN या पासवर्ड किसी को कभी न बताएं।"

    parts = [lead]
    if existing_hindi_summary and existing_hindi_summary.strip():
        parts.append(existing_hindi_summary.strip())
    if factual:
        parts.append(f"संदेश में मिली जानकारी — {factual}।")
    parts.append(care)
    if incomplete:
        parts.append("ध्यान दें: कुछ जांच हिस्से अभी पूरे उपलब्ध नहीं हो पाए।")
    return " ".join(parts)


_SPECIFIC_CATEGORIES = {
    "DIGITAL_ARREST",
    "BANK_KYC",
    "PARCEL_DELIVERY",
    "UPI_PAYMENT",
    "JOB_INTERNSHIP",
    "INVESTMENT",
    "IMPERSONATION",
    "LOTTERY_REWARD",
    "PHISHING",
}

_CONF_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _resolve_detected_category(
    analysis_result: Dict[str, Any],
    five_perspectives: Dict[str, Any],
    sebi_verification: Optional[Dict[str, Any]] = None,
) -> str:
    """Propagate the best evidence-supported specific category without brand hardcoding."""
    primary = str(analysis_result.get("scam_category", "UNKNOWN")).strip().upper() or "UNKNOWN"
    if primary in _SPECIFIC_CATEGORIES:
        return primary

    # Fallback 1: propagate strongest specific category from independent Scam Pattern Analyst
    findings = (five_perspectives.get("scam_patterns") or {}).get("findings") or []
    candidates = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        fcat = str(f.get("category", "")).strip().upper()
        if fcat in _SPECIFIC_CATEGORIES:
            rank = _CONF_RANK.get(str(f.get("confidence", "LOW")).strip().upper(), 0)
            candidates.append((rank, fcat))
    if candidates:
        candidates.sort(key=lambda x: x[0], reverse=True)
        return candidates[0][1]

    # Fallback 2: authoritative SEBI registry finding implies investment-related impersonation/claim
    if (sebi_verification or {}).get("status") in ("mismatch", "not_found"):
        return "INVESTMENT"

    return primary if primary in ("OTHER", "UNKNOWN") else "UNKNOWN"


def build_unified_verdict(
    analysis_result: Dict[str, Any],
    five_perspectives: Dict[str, Any],
    analysis_metadata: Dict[str, Any],
    evidence_aggregation: Dict[str, Any],
    trusted_source_evidence: Dict[str, Any],
    sebi_verification: Optional[Dict[str, Any]] = None,
    entities: Optional[Dict[str, Any]] = None,
    related_cases: Optional[List[Dict[str, Any]]] = None,
    threat_intel: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Deterministically compute a unified, evidence-based verdict from all available layers."""
    entities = entities or analysis_result.get("entities") or {}
    related_cases = related_cases or []
    category = _resolve_detected_category(analysis_result, five_perspectives, sebi_verification=sebi_verification)

    # Extract per-analyst data safely
    scam_p = five_perspectives.get("scam_patterns") or {}
    lang_p = five_perspectives.get("language_analysis") or {}
    link_p = five_perspectives.get("link_number_check") or {}
    story_p = five_perspectives.get("story_plausibility") or {}
    alt_p = five_perspectives.get("alternative_view") or {}

    findings = scam_p.get("findings") or []
    signals = lang_p.get("signals") or []
    indicators = link_p.get("indicators") or []
    contradictions = list(evidence_aggregation.get("contradictions_between_analysts") or [])
    unavailable = list(evidence_aggregation.get("unavailable_analysts") or [])

    completed_analysts = int(analysis_metadata.get("completed_analysts", 5 - len(unavailable)))
    failed_analysts = int(analysis_metadata.get("failed_analysts", len(unavailable)))
    incomplete_analysis = failed_analysts > 0

    high_patterns = [f for f in findings if str(f.get("confidence", "")).upper() == "HIGH"]
    med_patterns = [f for f in findings if str(f.get("confidence", "")).upper() == "MEDIUM"]
    high_lang = [s for s in signals if str(s.get("confidence", "")).upper() == "HIGH"]
    med_lang = [s for s in signals if str(s.get("confidence", "")).upper() == "MEDIUM"]
    suspicious_inds = [i for i in indicators if str(i.get("verification_status", "")).upper() == "SUSPICIOUS"]
    unverified_inds = [i for i in indicators if str(i.get("verification_status", "")).upper() == "UNVERIFIED"]

    story_contradictions = story_p.get("contradictions") or []
    benign_support = alt_p.get("supporting_evidence") or []
    benign_contradict = alt_p.get("contradicting_evidence") or []

    # Authoritative signals (deterministic registry, real URL threat intel, or known case links ONLY)
    sebi_status = (sebi_verification or {}).get("status", "not_applicable")
    ti_urls = (threat_intel or {}).get("urls") or []
    malicious_urls = [u for u in ti_urls if str(u.get("status", "")).upper() == "MALICIOUS"]
    suspicious_ti_urls = [u for u in ti_urls if str(u.get("status", "")).upper() == "SUSPICIOUS"]
    has_auth_scam_proof = sebi_status in ("mismatch", "not_found") or len(malicious_urls) > 0
    has_auth_safe_proof = sebi_status == "verified" and not suspicious_inds and not high_patterns and not malicious_urls and not suspicious_ti_urls

    # Weighted evidence signals (NOT a naive average of analyst confidence scores)
    score = 0
    primary_reasons: List[str] = []
    supporting_evidence: List[str] = []
    contradictory_evidence: List[str] = list(contradictions)

    if malicious_urls:
        score += 55
        providers_used = sorted({str(u.get("provider", "URL intel")) for u in malicious_urls})
        primary_reasons.append(
            f"Authoritative URL threat intelligence ({', '.join(providers_used)}) flagged {len(malicious_urls)} URL(s) as MALICIOUS."
        )
        for u in malicious_urls[:3]:
            supporting_evidence.append(f"[AUTHORITATIVE_SOURCE / {u.get('provider', 'URL_INTEL')}] {u.get('normalized_url') or u.get('original_value')} — MALICIOUS")
    elif suspicious_ti_urls:
        score += 25
        primary_reasons.append(
            f"External URL threat intelligence flagged {len(suspicious_ti_urls)} URL(s) as SUSPICIOUS."
        )

    if sebi_status in ("mismatch", "not_found"):
        score += 50
        reason = (sebi_verification or {}).get("reason") or f"SEBI registry check returned '{sebi_status}'."
        primary_reasons.append(f"Authoritative SEBI check flagged an issue: {reason}")
        supporting_evidence.append(f"[AUTHORITATIVE_SOURCE] {reason}")

    if related_cases:
        # Clearly distinguish seeded demo/reference cases from live verified threat intelligence
        demo_only = all(rc.get("is_demo_reference") for rc in related_cases)
        score += 15 if demo_only else 35
        case_names = ", ".join(str(rc.get("name", "Known case")) for rc in related_cases[:2])
        if demo_only:
            primary_reasons.append(f"Shares identifier(s) with demo/reference dataset case(s): {case_names} (not live threat intel).")
            supporting_evidence.append(f"[DEMO_SEED_REFERENCE] {case_names}")
        else:
            primary_reasons.append(f"Shares extracted identifier(s) with documented fraud case(s): {case_names}.")
            supporting_evidence.append(f"[REFERENCE_EVIDENCE] Linked case(s): {case_names}")

    if high_patterns:
        score += min(30, 15 * len(high_patterns))
        primary_reasons.append(
            f"Scam pattern analysis flagged {len(high_patterns)} high-confidence pattern match(es) (AI inference)."
        )
        for f in high_patterns[:3]:
            ev = f.get("evidence") or f.get("explanation") or f.get("pattern_name")
            if ev:
                supporting_evidence.append(f"[AI_INFERENCE / {f.get('pattern_name', 'Pattern')}] {ev}")
    elif med_patterns:
        score += min(18, 9 * len(med_patterns))
        primary_reasons.append(
            f"Scam pattern analysis noted {len(med_patterns)} medium-confidence pattern indicator(s) (AI inference)."
        )

    if suspicious_inds:
        score += min(25, 12 * len(suspicious_inds))
        primary_reasons.append(
            f"{len(suspicious_inds)} extracted link/number/payment indicator(s) showed suspicious text-level traits."
        )
        for ind in suspicious_inds[:3]:
            supporting_evidence.append(
                f"[{ind.get('provenance', 'RULE_BASED')}] {ind.get('indicator_type', 'indicator')}: {ind.get('value', '')}"
            )

    if high_lang:
        # Language alone is capped so aggressive tone alone can never produce a SCAM verdict
        score += min(15, 8 * len(high_lang))
        primary_reasons.append(
            f"Language analysis detected {len(high_lang)} high-pressure or manipulation signal(s) (not standalone proof)."
        )
    elif med_lang:
        score += min(8, 4 * len(med_lang))

    if story_contradictions:
        score += min(15, 7 * len(story_contradictions))
        for sc in story_contradictions[:2]:
            supporting_evidence.append(f"[AI_INFERENCE / Story] {sc}")

    # Incorporate benign supporting evidence downward without blindly erasing risk
    if benign_support and not has_auth_scam_proof:
        score -= min(18, 6 * len(benign_support))
        for bs in benign_support[:2]:
            contradictory_evidence.append(f"[Benign support] {bs}")

    for bc in benign_contradict[:2]:
        supporting_evidence.append(f"[Alternative view contra] {bc}")

    if has_auth_safe_proof:
        score = min(score, 15)
        contradictory_evidence.append(
            "[AUTHORITATIVE_SOURCE] Local SEBI registry verified the claimed registration with no suspicious indicators."
        )

    risk_score = max(0, min(100, int(round(score))))

    # ── Determine Exact Four-State Verdict ────────────────────────────────────
    critical_unavailable = "scam_patterns" in unavailable or "alternative_view" in unavailable
    has_conflict = (len(contradictions) > 0 and not has_auth_scam_proof) or (
        len(high_patterns) > 0 and len(benign_support) >= 2 and not has_auth_scam_proof
    )

    if has_auth_scam_proof:
        verdict: VerdictLabel = "SCAM"
    elif (
        len(high_patterns) >= 1
        and (len(suspicious_inds) >= 1 or len(story_contradictions) >= 1)
        and not has_conflict
        and not critical_unavailable
        and risk_score >= 40
    ):
        # Multiple corroborating specific signals — never solely language tone or single AI score
        verdict = "SCAM"
    elif completed_analysts <= 2 and not has_auth_scam_proof:
        verdict = "CANT_BE_SURE"
    elif has_conflict:
        verdict = "CANT_BE_SURE"
    elif (
        risk_score >= 25
        or len(high_patterns) > 0
        or len(med_patterns) > 0
        or len(suspicious_inds) > 0
        or len(high_lang) > 0
        or str(analysis_result.get("overall_risk", "")).lower() in ("high", "medium")
    ):
        verdict = "SUSPICIOUS"
    elif (
        incomplete_analysis
        or category == "UNKNOWN"
        and not benign_support
        and len(unverified_inds) > 0
    ):
        verdict = "CANT_BE_SURE"
    elif not findings and not suspicious_inds and not high_lang and (benign_support or has_auth_safe_proof or str(analysis_result.get("overall_risk", "")).lower() in ("low", "not_applicable")):
        verdict = "LOOKS_SAFE"
    else:
        verdict = "CANT_BE_SURE"

    # ── Confidence Calculation (lowered honestly when incomplete/conflicting) ─
    if verdict == "SCAM" and has_auth_scam_proof and not incomplete_analysis:
        confidence: ConfidenceLabel = "HIGH"
    elif verdict == "SCAM" and not incomplete_analysis and len(supporting_evidence) >= 2:
        confidence = "MEDIUM"
    elif verdict == "LOOKS_SAFE" and has_auth_safe_proof and not incomplete_analysis:
        confidence = "HIGH"
    elif verdict == "LOOKS_SAFE" and not incomplete_analysis and len(benign_support) >= 1:
        confidence = "MEDIUM"
    elif verdict == "SUSPICIOUS" and not incomplete_analysis and not has_conflict:
        confidence = "MEDIUM"
    else:
        confidence = "LOW"

    # ── Limitations (Explicit Honesty) ────────────────────────────────────────
    limitations: List[str] = []
    if unavailable:
        limitations.append(
            f"Incomplete analysis: {len(unavailable)} analyst(s) unavailable ({', '.join(unavailable)})."
        )
    ts_status = (trusted_source_evidence or {}).get("retrieval_status", "UNAVAILABLE")
    if ts_status != "COMPLETE":
        limitations.append(
            f"Trusted official source retrieval status is {ts_status}; some awareness excerpts could not be fetched."
        )
    if unverified_inds:
        limitations.append(
            f"{len(unverified_inds)} extracted URL/phone/payment identifier(s) were NOT verified against any live external reputation service."
        )
    if not has_auth_scam_proof and not has_auth_safe_proof:
        limitations.append(
            "No authoritative external registry confirmed or disproved the sender's identity."
        )
    if threat_intel and threat_intel.get("overall_status") == "UNAVAILABLE":
        limitations.append(
            "External URL threat-intelligence providers were unavailable or not configured; URLs were not verified externally."
        )
    if related_cases and all(rc.get("is_demo_reference") for rc in related_cases):
        limitations.append(
            "Matched graph cases come from seeded fictional/reference demo data, not live verified threat intelligence."
        )
    if verdict == "LOOKS_SAFE":
        limitations.append(
            "LOOKS_SAFE does not guarantee that this message is legitimate or completely free of risk."
        )

    # ── Short Summary ─────────────────────────────────────────────────────────
    summary_map = {
        "SCAM": f"Strong, corroborating evidence indicates a likely {category.replace('_', ' ').title()} scam.",
        "SUSPICIOUS": f"Multiple warning signs suggest potential {category.replace('_', ' ').title()} risk, though evidence is not definitive.",
        "CANT_BE_SURE": "Available evidence is insufficient, conflicting, or incomplete to issue a confident verdict.",
        "LOOKS_SAFE": "No meaningful scam indicators were detected; available evidence is consistent with a benign message (not a guarantee of safety).",
    }
    short_summary = summary_map[verdict]

    if not primary_reasons:
        primary_reasons.append(short_summary)

    # ── Category-Specific Safe Actions ────────────────────────────────────────
    recommended_actions = list(_CATEGORY_ACTIONS.get(category, _CATEGORY_ACTIONS["UNKNOWN"]))

    # ── Simple Hindi Explanation (preserves factual URLs/numbers/UPI IDs) ─────
    explanation_hindi = _build_simple_hindi_explanation(
        verdict=verdict,
        category=category,
        existing_hindi_summary=str(analysis_result.get("hindi_summary", "")),
        entities=entities,
        primary_reasons=primary_reasons,
        incomplete=incomplete_analysis,
    )

    verdict_obj = UnifiedVerdict(
        verdict=verdict,
        confidence=confidence,
        risk_score=risk_score,
        short_summary=short_summary,
        detected_category=category,
        primary_reasons=primary_reasons,
        supporting_evidence=supporting_evidence,
        contradictory_evidence=contradictory_evidence,
        trusted_source_evidence=trusted_source_evidence,
        five_perspectives=five_perspectives,
        analysis_metadata=analysis_metadata,
        evidence_aggregation=evidence_aggregation,
        explanation_hindi=explanation_hindi,
        recommended_actions=recommended_actions,
        limitations=limitations,
    )
    return verdict_obj.model_dump()
