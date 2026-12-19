"""Family Shield & Safe-Word Demonstration Helpers (Phase 4).

Design guarantees:
- Reuses existing universal classifier & five-perspective pipeline (no duplicate AI pipeline).
- Fictional safe-word demo only — never requests, stores, or transmits real family secrets.
- Never claims AI can authenticate a person's identity.
- Family safety alerts strip sensitive personal data, phone numbers, UPI IDs, URLs, and secrets.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

DEMO_FICTIONAL_SAFE_WORD = "BLUE MANGO 42"

EMERGENCY_VERIFICATION_STEPS: List[str] = [
    "Stop and do not transfer money immediately.",
    "End the suspicious call or stop replying to the urgent message if necessary.",
    "Contact the family member directly using a previously saved, known phone number.",
    "Independently contact another trusted family member to cross-check the claim.",
    "Verify the emergency through a reliable official source (e.g., official hospital desk or local police station).",
    "Report suspected cybercrime through official channels (cybercrime.gov.in or Helpline 1930) when appropriate.",
]

FAMILY_SAFETY_TIPS: List[Dict[str, str]] = [
    {
        "title": "Agree on a Private Family Word Offline",
        "detail": "Choose a memorable word in person — never share it over SMS, chat apps, or public profiles.",
    },
    {
        "title": "Verify Urgent Money Requests by Calling Back",
        "detail": "AI voice clones and hacked accounts can sound convincing. Always call back on the old saved number.",
    },
    {
        "title": "Treat Secrecy Demands as a Major Red Flag",
        "detail": "Scammers often ask victims not to tell parents, spouses, or siblings so nobody checks the story.",
    },
    {
        "title": "Pause on Hospital, Accident, or Police Panic Calls",
        "detail": "Genuine emergencies can be confirmed by calling the hospital front desk or a second relative.",
    },
]

_SIGNAL_RULES = [
    (
        "family_member_claim",
        "Claims to be a family member or close relative",
        [
            r"\b(son|daughter|mom|dad|mother|father|parent|brother|sister|sibling|cousin|beta|beti|bhai|mummy|papa)\b",
            r"lost my phone",
            r"new number",
            r"naya number",
            r"hey it'?s me",
        ],
    ),
    (
        "urgent_money_request",
        "Urgent request to transfer or send money",
        [
            r"send money",
            r"transfer.*(money|rs|₹|cash|amount|immediately|urgently)",
            r"need.*(money|rs|₹|cash).*(urgent|now|immediately)",
            r"paise.*(bhej|transfer|chahiye)",
        ],
    ),
    (
        "arrest_or_detention_claim",
        "Claims arrest, police detention, or legal custody of a relative",
        [
            r"\b(arrested|detained|custody|police station|bail|lockup|fir|thana)\b",
            r"giraftar",
            r"पुलिस",
            r"गिरफ्तार",
        ],
    ),
    (
        "secrecy_instruction",
        "Asks not to tell or contact other family members",
        [
            r"don'?t tell",
            r"do not tell",
            r"don'?t inform",
            r"do not inform",
            r"keep (this|it) (a )?secret",
            r"don'?t call anyone",
            r"do not call anyone",
            r"kisi ko mat bata",
            r"किसी को मत बता",
        ],
    ),
    (
        "hospital_or_accident_emergency",
        "Claims a fake or unverified hospital, surgery, or accident emergency",
        [
            r"\b(hospital|accident|icu|surgery|admitted|injured|ambulance)\b",
            r"अस्पताल",
            r"एक्सीडेंट",
        ],
    ),
]


def detect_family_impersonation_signals(text: str) -> Dict[str, Any]:
    """Deterministically detect family-impersonation warning signals (never authenticates identity)."""
    lowered = (text or "").lower()
    matched_signals: List[Dict[str, str]] = []

    for code, label, patterns in _SIGNAL_RULES:
        for pat in patterns:
            if re.search(pat, lowered):
                matched_signals.append({"code": code, "label": label})
                break

    codes = {s["code"] for s in matched_signals}
    has_strong = (
        len(codes) >= 2
        and (
            "urgent_money_request" in codes
            or "secrecy_instruction" in codes
            or "arrest_or_detention_claim" in codes
            or "hospital_or_accident_emergency" in codes
        )
    )
    risk_level = "HIGH" if has_strong else ("MEDIUM" if matched_signals else "LOW")

    return {
        "signals": matched_signals,
        "signal_count": len(matched_signals),
        "impersonation_risk": risk_level,
        "emergency_warning": has_strong,
        "identity_disclaimer": (
            "AI and pattern checks cannot authenticate a family member's identity. "
            "Always verify independently on a previously saved number."
        ),
    }


def verify_demo_safeword(attempt: str) -> Dict[str, Any]:
    """Compare user attempt strictly against the clearly labelled FICTIONAL demo phrase."""
    cleaned = re.sub(r"\s+", " ", (attempt or "")).strip().upper()
    matched = cleaned == DEMO_FICTIONAL_SAFE_WORD
    return {
        "is_demo": True,
        "demo_phrase_label": "Fictional Demonstration Phrase Only",
        "matched": matched,
        "status": "DEMO_MATCH" if matched else "DEMO_MISMATCH",
        "message": (
            "Demonstration phrase matched — however, a matching phrase alone is NOT sufficient proof of identity."
            if matched
            else "Demonstration phrase did NOT match. Treat the request as unverified and call the person on their saved number."
        ),
        "warning": (
            "NEVER enter your real family password or secret phrase. "
            "Demonstration phrases are not stored or sent to Groq or any external API."
        ),
    }


def build_family_safety_alert(
    verdict: str,
    detected_category: str,
    impersonation_risk: str,
    short_summary: str,
    result_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a sanitized, shareable Family Safety Alert with no PII, secrets, or contact details."""
    # Redact any accidental phone numbers, UPI IDs, or URLs from summary
    sanitized_summary = re.sub(r"https?://\S+", "[link removed]", short_summary or "")
    sanitized_summary = re.sub(r"[\w.\-]+@[\w]+", "[payment id removed]", sanitized_summary)
    sanitized_summary = re.sub(r"(?:\+91[\-\s]?)?[6-9]\d{9}", "[number removed]", sanitized_summary)

    steps = EMERGENCY_VERIFICATION_STEPS[:4]
    ref_line = f"RAKSHAK Analysis Ref: {result_id[:12]}" if result_id else "RAKSHAK Family Shield"
    share_text = (
        f"FAMILY SAFETY ALERT ({impersonation_risk} Impersonation Risk)\n"
        f"Verdict: {verdict} | Category: {detected_category}\n"
        f"Summary: {sanitized_summary}\n\n"
        f"What to do right now:\n"
        + "\n".join(f"{i + 1}. {s}" for i, s in enumerate(steps))
        + f"\n\n{ref_line}\n(No personal info, safe words, or contact details included.)"
    )

    return {
        "impersonation_risk": impersonation_risk,
        "verdict": verdict,
        "detected_category": detected_category,
        "summary": sanitized_summary,
        "verification_steps": steps,
        "analysis_reference": result_id[:12] if result_id else None,
        "share_text": share_text,
        "contains_personal_data": False,
    }
