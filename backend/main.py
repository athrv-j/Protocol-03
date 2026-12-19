import os
import time
import uuid
import hashlib
import json
import threading
import urllib.request
import urllib.parse
from collections import defaultdict, deque
from fastapi import FastAPI, File, UploadFile, Form, HTTPException, Request, Depends, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
from dotenv import load_dotenv

import config
from auth import AuthenticatedUser, get_current_user, get_optional_user
from supabase_client import SupabaseError
from database import (
    init_db,
    save_analysis,
    get_analysis,
    get_analysis_by_share_token,
    create_or_get_share_token,
    revoke_share_token,
    get_my_analyses,
    get_my_alerts,
    get_my_activity,
    save_community_report,
    get_community_report_count,
    verify_sebi_registry,
)
import family_service
from ai_provider import AIProviderError
from gemini_service import analyze_message, calculate_risk_iq
from parallel_analysts import run_parallel_five_perspectives
from verdict_engine import build_unified_verdict
from threat_intel import (
    build_threat_intel_report,
    get_provider_availability,
    redact_sensitive_text,
)
from family_shield import (
    DEMO_FICTIONAL_SAFE_WORD,
    EMERGENCY_VERIFICATION_STEPS,
    FAMILY_SAFETY_TIPS,
    build_family_safety_alert,
    detect_family_impersonation_signals,
)
from graph_engine import build_graph, get_entity_subgraph
from ocr_service import extract_text_from_image, extract_text_from_base64, pre_extract_entities
from evidence_engine import build_evidence_package, compare_cases, ask_rakshak_evidence_bound

load_dotenv()

MAX_TEXT_LENGTH = 8000
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_TTS_LENGTH = 600
RATE_LIMIT_PER_MIN = max(1, int(os.getenv("RATE_LIMIT_PER_MIN", "30") or "30"))
FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:5173").rstrip("/")

_RAW_CORS = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").strip()
_CORS_ORIGINS = [o.strip() for o in _RAW_CORS.split(",") if o.strip()]
_CORS_ALLOW_CREDENTIALS = "*" not in _CORS_ORIGINS

_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, deque] = defaultdict(deque)


def _check_rate_limit(request: Optional[Request], bucket_name: str = "default"):
    """Lightweight per-IP sliding-window rate limiter (60s window)."""
    if request is None:
        return
    ip = request.client.host if request.client else "unknown"
    key = f"{bucket_name}:{ip}"
    now = time.time()
    cutoff = now - 60.0
    with _RATE_LOCK:
        dq = _RATE_BUCKETS[key]
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= RATE_LIMIT_PER_MIN:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Please wait a minute and try again.",
            )
        dq.append(now)


app = FastAPI(
    title="Rakshak API",
    description="AI Financial Firewall & Universal Scam Defense",
    version="2.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_credentials=_CORS_ALLOW_CREDENTIALS,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


def _raise_supabase_http(exc: SupabaseError):
    raise HTTPException(status_code=exc.status_code, detail=exc.message)


# Initialize DB connectivity & verify documented cases on startup
@app.on_event("startup")
async def startup_event():
    status = init_db()
    print(f"[Rakshak] Backend started. Supabase connected={status.get('connected')}.")

# ── Health ────────────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    availability = get_provider_availability()
    return {
        "status": "ok",
        "service": "Rakshak API",
        "version": "2.0.0",
        "database_backend": "supabase_postgresql",
        "supabase_configured": config.is_supabase_configured(),
        "supabase_user_rls_configured": config.is_supabase_user_rls_configured(),
        "supabase_admin_configured": config.is_supabase_admin_configured(),
        "smtp_configured": config.is_smtp_configured(),
        "groq_configured": availability["groq_ai"] == "CONFIGURED",
        "google_safe_browsing_configured": availability["google_safe_browsing"] == "CONFIGURED",
        "virustotal_configured": availability["virustotal"] == "CONFIGURED",
        "providers": availability,
    }

# ── Analyze: Text Input ───────────────────────────────────────────────────────

class TextAnalyzeRequest(BaseModel):
    text: str
    user_flagged_items: Optional[List[str]] = []

def _should_run_sebi_verification(gemini_result: dict, entities: dict, text: str = "") -> bool:
    """Apply specialist SEBI registry checks conditionally (investment, registration claims, or regulatory impersonation)."""
    category = str(gemini_result.get("scam_category", "")).upper()
    if category == "INVESTMENT":
        return True
    if entities.get("sebi_reg_numbers"):
        return True
    lowered = (text or "").lower()
    if any(kw in lowered for kw in ["sebi", "amfi", "arn-", "nse", "bse", "cdsl", "nsdl"]):
        return True
    claims = gemini_result.get("claims", [])
    if any(c.get("type") in ("guaranteed_return", "regulator_approved") for c in claims):
        return True
    return False

def enrich_with_sebi_verification(gemini_result: dict, entities: dict, text: str = ""):
    """Enrich Trust Passport with deterministic SEBI registry ground-truth check when applicable."""
    if "trust_passport" not in gemini_result:
        gemini_result["trust_passport"] = {}

    category = str(gemini_result.get("scam_category", "UNKNOWN")).upper()
    is_unrelated = (
        gemini_result.get("content_type") == "unrelated"
        and gemini_result.get("overall_risk") == "not_applicable"
        and category in ("UNKNOWN", "OTHER", "")
    )
    if is_unrelated:
        gemini_result["overall_risk"] = "not_applicable"
        gemini_result["risk_score"] = 0
        gemini_result["red_flags"] = []
        gemini_result["trust_passport"]["registration_status"] = "not_applicable"
        gemini_result["trust_passport"]["payment_id_risk"] = "not_applicable"
        return

    # Skip SEBI registry checks for non-investment scams (e.g. parcel, job, digital arrest, impersonation, lottery)
    if not _should_run_sebi_verification(gemini_result, entities, text):
        gemini_result["trust_passport"]["registration_status"] = "not_applicable"
        return

    sebi_info = verify_sebi_registry(
        claimed_regs=entities.get("sebi_reg_numbers", []),
        org_names=entities.get("org_names", []),
        domains=entities.get("urls", []),
        upi_ids=entities.get("upi_ids", [])
    )

    status = sebi_info.get("status", "not_applicable")
    gemini_result["trust_passport"]["registration_status"] = status
    gemini_result["trust_passport"]["sebi_registry_verification"] = sebi_info

    if status == "mismatch":
        reason = sebi_info.get("reason", "SEBI Registration mismatch")
        gemini_result["red_flags"].insert(0, f"🚨 REGULATORY MISMATCH: {reason}")
        gemini_result["overall_risk"] = "high"
        gemini_result["risk_score"] = max(gemini_result.get("risk_score", 0), 92)
    elif status == "not_found":
        reason = sebi_info.get("reason", "Registration not found")
        gemini_result["red_flags"].insert(0, f"⚠️ UNVERIFIED REGISTRATION: {reason}")
        gemini_result["overall_risk"] = "high"
        gemini_result["risk_score"] = max(gemini_result.get("risk_score", 0), 85)
    elif status == "verified":
        # Check if legitimate broker communication without suspicious claims
        is_safe = all(c.get("risk") != "high" for c in gemini_result.get("claims", []))
        if is_safe and not entities.get("upi_ids"):
            gemini_result["overall_risk"] = "low"
            gemini_result["risk_score"] = min(gemini_result.get("risk_score", 100), 15)
            gemini_result["content_type"] = "educational"

def _enrich_link_number_check(analysis_result: dict, entities: dict):
    """Merge regex-extracted indicators and authoritative SEBI verification into five_perspectives.link_number_check."""
    fp = analysis_result.get("five_perspectives")
    if not isinstance(fp, dict):
        return
    lnc = fp.setdefault("link_number_check", {"indicators": [], "summary": ""})
    indicators = lnc.setdefault("indicators", [])
    existing_values = {str(item.get("value", "")).strip().lower() for item in indicators if isinstance(item, dict)}

    type_map = [
        ("upi_ids", "upi_id"),
        ("phone_numbers", "phone"),
        ("urls", "url"),
        ("social_handles", "social_handle"),
        ("sebi_reg_numbers", "sebi_reg"),
    ]
    for ent_key, ind_type in type_map:
        for val in entities.get(ent_key, []):
            norm = str(val).strip().lower()
            if norm and norm not in existing_values:
                indicators.append({
                    "indicator_type": ind_type,
                    "value": val,
                    "suspicious_characteristics": [],
                    "verification_status": "UNVERIFIED",
                    "explanation": "Extracted from submitted message; no live external reputation or registry verification performed.",
                })
                existing_values.add(norm)

    # Apply authoritative SEBI registry result if it ran
    sebi_info = analysis_result.get("trust_passport", {}).get("sebi_registry_verification")
    if isinstance(sebi_info, dict) and sebi_info.get("status") in ("verified", "mismatch", "not_found"):
        reg_val = sebi_info.get("reg_number") or sebi_info.get("claimed_reg")
        if reg_val:
            sebi_status = sebi_info["status"]
            mapped_status = "VERIFIED" if sebi_status == "verified" else "SUSPICIOUS"
            reason = sebi_info.get("reason", "Checked against local SEBI Recognised Intermediaries registry.")
            matched = False
            for item in indicators:
                if str(item.get("value", "")).strip().upper() == str(reg_val).strip().upper():
                    item["verification_status"] = mapped_status
                    item["explanation"] = f"{reason} (Authoritative local SEBI registry check.)"
                    matched = True
            if not matched:
                indicators.append({
                    "indicator_type": "sebi_reg",
                    "value": reg_val,
                    "suspicious_characteristics": [] if mapped_status == "VERIFIED" else [sebi_status],
                    "verification_status": mapped_status,
                    "explanation": f"{reason} (Authoritative local SEBI registry check.)",
                })

    if not lnc.get("summary"):
        lnc["summary"] = (
            f"{len(indicators)} indicator(s) extracted. Only authoritative registry checks can mark an indicator VERIFIED; "
            "URLs are never visited."
        )


@app.post("/analyze/text")
async def analyze_text(
    req: TextAnalyzeRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    _check_rate_limit(request, "analyze_text")
    if not req.text or len(req.text.strip()) < 2:
        raise HTTPException(status_code=400, detail="Text too short.")
    if len(req.text) > MAX_TEXT_LENGTH:
        raise HTTPException(status_code=413, detail=f"Message too long (max {MAX_TEXT_LENGTH} characters).")

    result_id = str(uuid.uuid4())
    text = req.text.strip()

    # Pre-extract entities via regex
    regex_entities = pre_extract_entities(text)

    # AI provider deep analysis (Groq) — truthful error propagation, no silent fake fallback
    try:
        gemini_result = analyze_message(text)
    except AIProviderError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=str(exc),
        )

    # Merge regex + Gemini entities (Gemini wins, regex fills gaps)
    entities = gemini_result.get("entities", {})
    for key in ["upi_ids", "phone_numbers", "urls", "social_handles"]:
        existing = entities.get(key, [])
        regex_found = regex_entities.get(key, [])
        merged = list(set(existing + regex_found))
        entities[key] = merged
    gemini_result["entities"] = entities

    # Deterministic SEBI Registry verification (conditional on investment/regulatory claims)
    enrich_with_sebi_verification(gemini_result, entities, text=text)

    # Parallel Five-Perspective AI Analysis Engine (5 independent concurrent Groq analysts)
    sebi_verif_pre = gemini_result.get("trust_passport", {}).get("sebi_registry_verification")
    try:
        parallel_output = await run_parallel_five_perspectives(
            text=text,
            extracted_entities=entities,
            scam_category=gemini_result.get("scam_category", "UNKNOWN"),
            sebi_verification=sebi_verif_pre,
        )
    except AIProviderError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=str(exc),
        )
    gemini_result["five_perspectives"] = parallel_output["five_perspectives"]
    gemini_result["analysis_metadata"] = parallel_output["analysis_metadata"]
    gemini_result["evidence_aggregation"] = parallel_output["evidence_aggregation"]
    gemini_result["trusted_source_evidence"] = parallel_output["trusted_source_evidence"]

    # Build Scam DNA graph
    graph_data = build_graph(entities=entities, current_case_id=result_id)
    related_cases = graph_data.get("related_cases", [])

    # Update payment ID risk if related cases found
    if related_cases:
        gemini_result["trust_passport"]["payment_id_risk"] = "linked_to_known_case"

    # Build evidence package (provenance-backed intelligence)
    sebi_verif = gemini_result.get("trust_passport", {}).get("sebi_registry_verification", {})
    evidence_package = build_evidence_package(
        analysis_result=gemini_result,
        entities=entities,
        text=text,
        sebi_verification=sebi_verif,
        related_cases=related_cases
    )

    # Phase 5: URL threat intelligence & local-only phone/UPI format checks
    threat_intel_report = build_threat_intel_report(entities).model_dump()
    gemini_result["threat_intel"] = threat_intel_report

    # Build unified evidence-based verdict (Phase 3 — zero extra Groq calls)
    unified_verdict = build_unified_verdict(
        analysis_result=gemini_result,
        five_perspectives=parallel_output["five_perspectives"],
        analysis_metadata=parallel_output["analysis_metadata"],
        evidence_aggregation=parallel_output["evidence_aggregation"],
        trusted_source_evidence=parallel_output["trusted_source_evidence"],
        sebi_verification=sebi_verif,
        entities=entities,
        related_cases=related_cases,
        threat_intel=threat_intel_report,
    )
    gemini_result["unified_verdict"] = unified_verdict
    # Keep single authoritative risk score and resolved category consistent across all consumers
    gemini_result["risk_score"] = unified_verdict["risk_score"]
    gemini_result["scam_category"] = unified_verdict["detected_category"]

    # Deterministic Family Shield impersonation signals & sanitized alert (zero extra AI calls, no DB leak)
    family_signals = detect_family_impersonation_signals(text)
    family_alert = build_family_safety_alert(
        verdict=unified_verdict["verdict"],
        detected_category=unified_verdict["detected_category"],
        impersonation_risk=family_signals["impersonation_risk"],
        short_summary=unified_verdict["short_summary"],
        result_id=result_id,
    )

    # Risk IQ score (if user flagged some items)
    risk_iq_data = None
    if req.user_flagged_items:
        try:
            risk_iq_data = calculate_risk_iq(
                actual_flags=gemini_result.get("red_flags", []),
                user_flags=req.user_flagged_items
            )
        except AIProviderError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail=str(exc),
            )

    # Save to Supabase PostgreSQL owned strictly by verified JWT subject (RLS enforced)
    try:
        save_analysis(
            result_id,
            {
                "input_text": text,
                **gemini_result,
                "related_cases": related_cases,
                "risk_iq_score": risk_iq_data.get("score", 0) if risk_iq_data else 0,
                "evidence_package": evidence_package,
            },
            owner_user_id=current_user.user_id,
            access_token=current_user.access_token,
            source_type="text",
        )
        sharing_info = family_service.apply_family_sharing_for_analysis(
            access_token=current_user.access_token,
            owner_user_id=current_user.user_id,
            analysis_id=result_id,
            family_signals=family_signals,
            family_alert=family_alert,
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)

    return {
        "result_id": result_id,
        "owner_user_id": current_user.user_id,
        "share_url": f"/result/{result_id}",
        "family_sharing": sharing_info,
        "analysis": gemini_result,
        "unified_verdict": unified_verdict,
        "five_perspectives": gemini_result.get("five_perspectives"),
        "analysis_metadata": gemini_result.get("analysis_metadata"),
        "evidence_aggregation": gemini_result.get("evidence_aggregation"),
        "trusted_source_evidence": gemini_result.get("trusted_source_evidence"),
        "threat_intel": gemini_result.get("threat_intel"),
        "family_impersonation": family_signals,
        "family_safety_alert": family_alert,
        "evidence_package": evidence_package,
        "related_cases": related_cases,
        "graph": graph_data,
        "risk_iq": risk_iq_data,
    }

# ── Analyze: Screenshot Upload ────────────────────────────────────────────────

@app.post("/analyze/screenshot")
async def analyze_screenshot(
    request: Request,
    file: UploadFile = File(...),
    user_flagged_items: str = Form(default="[]"),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    _check_rate_limit(request, "analyze_screenshot")
    if not file.content_type or not file.content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail="Only image files are accepted.")

    image_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(image_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded image exceeds the 5 MB safety limit.")

    # OCR extraction
    ocr_text = extract_text_from_image(image_bytes)
    if not ocr_text or len(ocr_text.strip()) < 5:
        raise HTTPException(
            status_code=422,
            detail="Could not extract text from image. Please paste the message text instead."
        )

    try:
        user_flags = json.loads(user_flagged_items) if user_flagged_items else []
        if not isinstance(user_flags, list):
            raise ValueError("must be list")
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid user_flagged_items JSON format.")

    result_id = str(uuid.uuid4())
    regex_entities = pre_extract_entities(ocr_text)
    try:
        gemini_result = analyze_message(ocr_text)
    except AIProviderError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=str(exc),
        )

    entities = gemini_result.get("entities", {})
    for key in ["upi_ids", "phone_numbers", "urls", "social_handles"]:
        entities[key] = list(set(entities.get(key, []) + regex_entities.get(key, [])))
    gemini_result["entities"] = entities

    # Deterministic SEBI Registry verification (conditional on investment/regulatory claims)
    enrich_with_sebi_verification(gemini_result, entities, text=ocr_text)

    # Parallel Five-Perspective AI Analysis Engine (5 independent concurrent Groq analysts)
    sebi_verif_pre = gemini_result.get("trust_passport", {}).get("sebi_registry_verification")
    try:
        parallel_output = await run_parallel_five_perspectives(
            text=ocr_text,
            extracted_entities=entities,
            scam_category=gemini_result.get("scam_category", "UNKNOWN"),
            input_type="screenshot_ocr",
            sebi_verification=sebi_verif_pre,
        )
    except AIProviderError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=str(exc),
        )
    gemini_result["five_perspectives"] = parallel_output["five_perspectives"]
    gemini_result["analysis_metadata"] = parallel_output["analysis_metadata"]
    gemini_result["evidence_aggregation"] = parallel_output["evidence_aggregation"]
    gemini_result["trusted_source_evidence"] = parallel_output["trusted_source_evidence"]

    graph_data = build_graph(entities=entities, current_case_id=result_id)
    related_cases = graph_data.get("related_cases", [])
    if related_cases:
        gemini_result["trust_passport"]["payment_id_risk"] = "linked_to_known_case"

    # Build evidence package
    sebi_verif = gemini_result.get("trust_passport", {}).get("sebi_registry_verification", {})
    evidence_package = build_evidence_package(
        analysis_result=gemini_result,
        entities=entities,
        text=ocr_text,
        sebi_verification=sebi_verif,
        related_cases=related_cases
    )

    # Phase 5: URL threat intelligence & local-only phone/UPI format checks
    threat_intel_report = build_threat_intel_report(entities).model_dump()
    gemini_result["threat_intel"] = threat_intel_report

    # Build unified evidence-based verdict (Phase 3 — zero extra Groq calls)
    unified_verdict = build_unified_verdict(
        analysis_result=gemini_result,
        five_perspectives=parallel_output["five_perspectives"],
        analysis_metadata=parallel_output["analysis_metadata"],
        evidence_aggregation=parallel_output["evidence_aggregation"],
        trusted_source_evidence=parallel_output["trusted_source_evidence"],
        sebi_verification=sebi_verif,
        entities=entities,
        related_cases=related_cases,
        threat_intel=threat_intel_report,
    )
    gemini_result["unified_verdict"] = unified_verdict
    # Keep single authoritative risk score and resolved category consistent across all consumers
    gemini_result["risk_score"] = unified_verdict["risk_score"]
    gemini_result["scam_category"] = unified_verdict["detected_category"]

    # Deterministic Family Shield impersonation signals & sanitized alert (zero extra AI calls)
    family_signals = detect_family_impersonation_signals(ocr_text)
    family_alert = build_family_safety_alert(
        verdict=unified_verdict["verdict"],
        detected_category=unified_verdict["detected_category"],
        impersonation_risk=family_signals["impersonation_risk"],
        short_summary=unified_verdict["short_summary"],
        result_id=result_id,
    )

    risk_iq_data = None
    if user_flags:
        try:
            risk_iq_data = calculate_risk_iq(
                actual_flags=gemini_result.get("red_flags", []),
                user_flags=user_flags
            )
        except AIProviderError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail=str(exc),
            )

    try:
        save_analysis(
            result_id,
            {
                "input_text": ocr_text,
                **gemini_result,
                "related_cases": related_cases,
                "risk_iq_score": risk_iq_data.get("score", 0) if risk_iq_data else 0,
                "evidence_package": evidence_package,
            },
            owner_user_id=current_user.user_id,
            access_token=current_user.access_token,
            source_type="screenshot_ocr",
        )
        sharing_info = family_service.apply_family_sharing_for_analysis(
            access_token=current_user.access_token,
            owner_user_id=current_user.user_id,
            analysis_id=result_id,
            family_signals=family_signals,
            family_alert=family_alert,
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)

    return {
        "result_id": result_id,
        "owner_user_id": current_user.user_id,
        "ocr_text": ocr_text,
        "share_url": f"/result/{result_id}",
        "family_sharing": sharing_info,
        "analysis": gemini_result,
        "unified_verdict": unified_verdict,
        "five_perspectives": gemini_result.get("five_perspectives"),
        "analysis_metadata": gemini_result.get("analysis_metadata"),
        "evidence_aggregation": gemini_result.get("evidence_aggregation"),
        "trusted_source_evidence": gemini_result.get("trusted_source_evidence"),
        "threat_intel": gemini_result.get("threat_intel"),
        "family_impersonation": family_signals,
        "family_safety_alert": family_alert,
        "evidence_package": evidence_package,
        "related_cases": related_cases,
        "graph": graph_data,
        "risk_iq": risk_iq_data,
    }

# ── Get Saved Result (Owner or Active Family Member with Share Grant) ─────────

@app.get("/result/{result_id}")
def get_result(
    result_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        result = get_analysis(
            result_id,
            access_token=current_user.access_token,
            requester_user_id=current_user.user_id,
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)
    if not result:
        raise HTTPException(status_code=404, detail="Result not found or access denied.")
    graph_data = build_graph(
        entities=result.get("entities", {}),
        current_case_id=result_id
    )
    ev_entities = result.get("entities", {})
    sebi_verif = result.get("trust_passport", {}).get("sebi_registry_verification", {})
    ev_related = result.get("related_cases", [])
    evidence_package = result.get("evidence_package") or build_evidence_package(
        analysis_result=result,
        entities=ev_entities,
        text=result.get("input_text", ""),
        sebi_verification=sebi_verif,
        related_cases=ev_related
    )
    if evidence_package and (
        result.get("content_type") == "unrelated"
        and result.get("overall_risk") == "not_applicable"
        and str(result.get("scam_category", "UNKNOWN")).upper() in ("UNKNOWN", "OTHER", "")
    ):
        evidence_package["hero_theme"] = "unrelated"
        evidence_package["hero_status"] = "NON-FINANCIAL / NO RISK"
    return {
        "result_id": result_id,
        "is_owner": result.get("owner_user_id") == current_user.user_id,
        "owner_user_id": result.get("owner_user_id"),
        "input_text_redacted": bool(result.get("input_text_redacted", False)),
        "analysis": result,
        "unified_verdict": result.get("unified_verdict"),
        "five_perspectives": result.get("five_perspectives"),
        "analysis_metadata": result.get("analysis_metadata"),
        "evidence_aggregation": result.get("evidence_aggregation"),
        "trusted_source_evidence": result.get("trusted_source_evidence"),
        "threat_intel": result.get("threat_intel"),
        "evidence_package": evidence_package,
        "graph": graph_data,
    }


@app.get("/shared/{share_token}")
def get_public_shared_result(share_token: str):
    """Fetch an explicitly shared analysis via its unguessable share token (no private data)."""
    try:
        result = get_analysis_by_share_token(share_token)
    except SupabaseError as exc:
        _raise_supabase_http(exc)
    if not result:
        raise HTTPException(status_code=404, detail="Shared report not found or link revoked.")
    graph_data = build_graph(
        entities=result.get("entities", {}),
        current_case_id=result.get("result_id") or "shared",
    )
    ev_entities = result.get("entities", {})
    sebi_verif = result.get("trust_passport", {}).get("sebi_registry_verification", {})
    ev_related = result.get("related_cases", [])
    evidence_package = result.get("evidence_package") or build_evidence_package(
        analysis_result=result,
        entities=ev_entities,
        text="",
        sebi_verification=sebi_verif,
        related_cases=ev_related,
    )
    return {
        "result_id": "shared",
        "is_public_share_view": True,
        "input_text_redacted": True,
        "analysis": result,
        "unified_verdict": result.get("unified_verdict"),
        "five_perspectives": result.get("five_perspectives"),
        "analysis_metadata": result.get("analysis_metadata"),
        "evidence_aggregation": result.get("evidence_aggregation"),
        "trusted_source_evidence": result.get("trusted_source_evidence"),
        "threat_intel": result.get("threat_intel"),
        "evidence_package": evidence_package,
        "graph": graph_data,
    }

# ── Scam DNA Graph ────────────────────────────────────────────────────────────

@app.get("/graph/full")
def full_graph():
    """Return the entire Scam DNA graph (all seeded cases)."""
    return build_graph()

@app.get("/graph/entity/{entity_id:path}")
def entity_subgraph(entity_id: str):
    """Return a focused 2-hop subgraph around a specific entity."""
    return get_entity_subgraph(entity_id)

# ── Risk IQ Score ─────────────────────────────────────────────────────────────

class RiskIQRequest(BaseModel):
    actual_flags: List[str]
    user_flags: List[str]

@app.post("/risk-iq")
def risk_iq(req: RiskIQRequest):
    try:
        return calculate_risk_iq(req.actual_flags, req.user_flags)
    except AIProviderError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=str(exc),
        )

# ── Whisper Network (Community Reports) ───────────────────────────────────────

class WhisperReportRequest(BaseModel):
    content: str

@app.post("/whisper/report")
async def submit_whisper_report(
    req: WhisperReportRequest,
    current_user: Optional[AuthenticatedUser] = Depends(get_optional_user),
):
    if len(req.content.strip()) < 10:
        raise HTTPException(status_code=400, detail="Content too short.")
    entities = pre_extract_entities(req.content)
    submitter_hash = hashlib.sha256(req.content[:50].encode()).hexdigest()[:16]
    try:
        report_id = save_community_report(
            req.content,
            entities,
            submitter_hash,
            submitted_by=current_user.user_id if current_user else None,
            access_token=current_user.access_token if current_user else None,
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)
    return {
        "success": True,
        "report_id": report_id,
        "message": "Thank you for helping protect the community!",
        "message_hindi": "समुदाय की सुरक्षा में मदद के लिए धन्यवाद!",
        "total_reports": get_community_report_count()
    }

@app.get("/whisper/stats")
def whisper_stats():
    return {
        "total_community_reports": get_community_report_count(),
        "message": "Every report helps protect more investors."
    }

# ── WhatsApp Share (Tokenized, Owner-Controlled, Revocable) ───────────────────

@app.post("/result/{result_id}/share")
def enable_public_share(
    result_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        share = create_or_get_share_token(
            result_id,
            owner_user_id=current_user.user_id,
            access_token=current_user.access_token,
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)
    share_url = f"{FRONTEND_URL}/shared/{share['share_token']}"
    return {**share, "share_url": share_url}


@app.delete("/result/{result_id}/share")
def disable_public_share(
    result_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return revoke_share_token(
            result_id,
            owner_user_id=current_user.user_id,
            access_token=current_user.access_token,
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/share/{result_id}")
def get_share_info(
    result_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        result = get_analysis(
            result_id,
            access_token=current_user.access_token,
            requester_user_id=current_user.user_id,
        )
        if not result:
            raise HTTPException(status_code=404, detail="Result not found.")
        if result.get("owner_user_id") != current_user.user_id:
            raise HTTPException(status_code=403, detail="Only the owner can share this analysis.")
        share = create_or_get_share_token(
            result_id,
            owner_user_id=current_user.user_id,
            access_token=current_user.access_token,
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)
    risk = result.get("overall_risk", "unknown")
    summary = result.get("english_summary", "Check this investment message on Rakshak.")
    public_link = f"{FRONTEND_URL}/shared/{share['share_token']}"
    whatsapp_text = (
        f"I used Rakshak to check a suspicious message.\n"
        f"Risk Level: {risk.upper()}\n"
        f"{summary}\n\n"
        f"Check it yourself: {public_link}\n"
        f"Stay safe from scams!"
    )
    encoded_wa = urllib.parse.quote(whatsapp_text)
    whatsapp_url = f"https://wa.me/?text={encoded_wa}"
    return {
        "result_id": result_id,
        "share_token": share["share_token"],
        "share_url": public_link,
        "risk": risk,
        "whatsapp_url": whatsapp_url,
        "share_text": whatsapp_text
    }

# ── Family Shield Overview (No secrets stored or collected) ──────────────────

@app.get("/family-shield/overview")
def family_shield_overview():
    """Return fictional demo metadata, emergency verification steps, and family safety tips."""
    return {
        "demo_phrase_label": "Fictional Demonstration Phrase",
        "demo_phrase_hint": "Use only the fictional demo phrase shown in the UI — never enter real family secrets.",
        "emergency_verification_steps": EMERGENCY_VERIFICATION_STEPS,
        "family_safety_tips": FAMILY_SAFETY_TIPS,
        "identity_disclaimer": (
            "AI cannot authenticate a person's identity. A matching phrase alone is not sufficient proof of identity."
        ),
        "stores_secrets": False,
        "sends_safewords_to_ai": False,
    }

# ── Authoritative Data & Ontology Endpoints ─────────────────────────────────

@app.get("/data/intermediaries")
def get_intermediaries():
    """Return the curated SEBI Recognised Intermediaries dataset."""
    path = os.path.join(os.path.dirname(__file__), "data", "authoritative", "sebi_intermediaries.json")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"error": "Dataset not found"}

@app.get("/data/scam-dna")
def get_scam_dna():
    """Return the 28 Scam DNA behavioral indicators and 8 SEBI attack stages."""
    path = os.path.join(os.path.dirname(__file__), "data", "ontology", "behaviours.json")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"error": "Ontology not found"}

@app.get("/data/cases")
def get_documented_cases():
    """Return documented SEBI enforcement cases and syndicate intelligence graphs."""
    path = os.path.join(os.path.dirname(__file__), "data", "cases", "documented_cases.json")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            cases = json.load(f)
        if isinstance(cases, list):
            return [
                {**c, "is_demo_reference": True, "data_origin": "DEMO_SEED_REFERENCE"}
                if isinstance(c, dict) else c
                for c in cases
            ]
        return cases
    return {"error": "Cases not found"}

@app.get("/data/hard-negatives")
def get_hard_negatives():
    """Return verified legitimate broker and regulatory communications (benchmark)."""
    path = os.path.join(os.path.dirname(__file__), "data", "cases", "hard_negatives.json")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"error": "Hard negatives not found"}

# ── Compare Cases ─────────────────────────────────────────────────────────────

class CompareCasesRequest(BaseModel):
    text_a: str
    text_b: str

@app.post("/analyze/compare")
async def compare_two_cases(req: CompareCasesRequest):
    if len(req.text_a.strip()) < 5 or len(req.text_b.strip()) < 5:
        raise HTTPException(status_code=400, detail="Both messages must contain at least 5 characters.")
    entities_a = pre_extract_entities(req.text_a)
    entities_b = pre_extract_entities(req.text_b)
    result = compare_cases(req.text_a, req.text_b, entities_a, entities_b)
    return result

# ── Ask Rakshak (Evidence-Bound) ──────────────────────────────────────────────

class AskRakshakRequest(BaseModel):
    result_id: str
    question: str

@app.post("/analyze/ask")
async def ask_rakshak(
    req: AskRakshakRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    if len(req.question.strip()) < 3:
        raise HTTPException(status_code=400, detail="Question too short.")
    try:
        case_data = get_analysis(
            req.result_id,
            access_token=current_user.access_token,
            requester_user_id=current_user.user_id,
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)
    if not case_data:
        raise HTTPException(status_code=404, detail="Case not found or access denied.")
    answer = ask_rakshak_evidence_bound(case_data, req.question)
    return answer

# ── Authenticated Profile, History & Notifications ───────────────────────────

class ProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = None
    username: Optional[str] = None
    avatar_url: Optional[str] = None
    preferences: Optional[Dict[str, Any]] = None


@app.get("/profile")
def get_profile(current_user: AuthenticatedUser = Depends(get_current_user)):
    try:
        return family_service.get_my_profile(
            current_user.access_token,
            current_user.user_id,
            email=current_user.email,
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.patch("/profile")
def patch_profile(
    req: ProfileUpdateRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.update_my_profile(
            access_token=current_user.access_token,
            user_id=current_user.user_id,
            full_name=req.full_name,
            username=req.username,
            avatar_url=req.avatar_url,
            preferences=req.preferences,
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/profiles/username/{username}")
def lookup_profile_username(
    username: str,
    request: Request,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    _check_rate_limit(request, "username_lookup")
    try:
        result = family_service.lookup_username_minimal(current_user.access_token, username)
    except SupabaseError as exc:
        _raise_supabase_http(exc)
    if not result:
        raise HTTPException(status_code=404, detail="No user found with that username.")
    return result


@app.get("/my/analyses")
def my_analyses(
    limit: int = Query(default=50, ge=1, le=100),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return {
            "analyses": get_my_analyses(
                current_user.access_token, current_user.user_id, limit=limit
            )
        }
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/my/alerts")
def my_alerts(
    limit: int = Query(default=50, ge=1, le=100),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return {
            "alerts": get_my_alerts(
                current_user.access_token, current_user.user_id, limit=limit
            )
        }
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/my/activity")
def my_activity(
    limit: int = Query(default=30, ge=1, le=100),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return get_my_activity(
            current_user.access_token, current_user.user_id, limit=limit
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/notifications")
def get_notifications(
    limit: int = Query(default=30, ge=1, le=100),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return {
            "notifications": family_service.list_notifications(
                current_user.access_token, current_user.user_id, limit=limit
            )
        }
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.post("/notifications/{notification_id}/read")
def read_notification(
    notification_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.mark_notification_read(
            current_user.access_token, current_user.user_id, notification_id
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


# ── Family Group Management, Invitations & Shared Intelligence ───────────────

class FamilyCreateRequest(BaseModel):
    name: str


class FamilyUpdateRequest(BaseModel):
    name: str


class SharingPreferencesRequest(BaseModel):
    share_future_analyses: bool = False
    share_alert_summaries: bool = False
    share_full_message_text: bool = False


class EmailInviteRequest(BaseModel):
    email: str


class UsernameInviteRequest(BaseModel):
    username: str


class AcceptInvitationRequest(BaseModel):
    share_future_analyses: bool = False
    share_alert_summaries: bool = False
    share_full_message_text: bool = False


@app.post("/families")
def create_family(
    req: FamilyCreateRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.create_family(
            current_user.access_token, current_user.user_id, req.name
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/families")
def list_families(current_user: AuthenticatedUser = Depends(get_current_user)):
    try:
        return {
            "families": family_service.list_my_families(
                current_user.access_token, current_user.user_id
            )
        }
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/families/{family_id}")
def get_family(
    family_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.get_family_details(
            current_user.access_token, family_id, current_user.user_id
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.patch("/families/{family_id}")
def patch_family(
    family_id: str,
    req: FamilyUpdateRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.rename_family(
            current_user.access_token, family_id, current_user.user_id, req.name
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/families/{family_id}/members")
def list_family_members(
    family_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return {
            "members": family_service.get_family_members(
                current_user.access_token, family_id, current_user.user_id
            )
        }
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.patch("/families/{family_id}/preferences")
def patch_family_preferences(
    family_id: str,
    req: SharingPreferencesRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.update_member_sharing_preferences(
            access_token=current_user.access_token,
            family_id=family_id,
            user_id=current_user.user_id,
            share_future_analyses=req.share_future_analyses,
            share_alert_summaries=req.share_alert_summaries,
            share_full_message_text=req.share_full_message_text,
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.delete("/families/{family_id}/members/{member_user_id}")
def delete_family_member(
    family_id: str,
    member_user_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.remove_family_member(
            current_user.access_token, family_id, current_user.user_id, member_user_id
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.post("/families/{family_id}/leave")
def leave_family(
    family_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.leave_family(
            current_user.access_token, family_id, current_user.user_id
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.post("/families/{family_id}/invitations/email")
def create_email_invitation(
    family_id: str,
    req: EmailInviteRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    _check_rate_limit(request, "invite_email")
    try:
        return family_service.invite_by_email(
            current_user.access_token, family_id, current_user.user_id, req.email
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.post("/families/{family_id}/invitations/username")
def create_username_invitation(
    family_id: str,
    req: UsernameInviteRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    _check_rate_limit(request, "invite_username")
    try:
        return family_service.invite_by_username(
            current_user.access_token, family_id, current_user.user_id, req.username
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/families/{family_id}/invitations")
def list_family_invitations(
    family_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return {
            "invitations": family_service.list_family_invitations_admin(
                current_user.access_token, family_id, current_user.user_id
            )
        }
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/family-invitations")
def list_my_family_invitations(
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return {
            "invitations": family_service.list_my_invitations(
                current_user.access_token, current_user.user_id, email=current_user.email
            )
        }
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/family-invitations/preview")
def preview_family_invitation(
    token: str = Query(..., min_length=20),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.preview_invitation_by_token(token)
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.post("/family-invitations/{invitation_id}/accept")
def accept_family_invitation(
    invitation_id: str,
    req: AcceptInvitationRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.accept_invitation(
            access_token=current_user.access_token,
            invitation_id=invitation_id,
            user_id=current_user.user_id,
            share_future_analyses=req.share_future_analyses,
            share_alert_summaries=req.share_alert_summaries,
            share_full_message_text=req.share_full_message_text,
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.post("/family-invitations/{invitation_id}/decline")
def decline_family_invitation(
    invitation_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.decline_invitation(
            current_user.access_token, invitation_id, current_user.user_id, email=current_user.email
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.post("/family-invitations/{invitation_id}/revoke")
def revoke_family_invitation(
    invitation_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.revoke_invitation(
            current_user.access_token, invitation_id, current_user.user_id
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.post("/family-invitations/{invitation_id}/resend")
def resend_family_invitation(
    invitation_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.resend_invitation(
            current_user.access_token, invitation_id, current_user.user_id
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/families/{family_id}/activity")
def get_family_activity_route(
    family_id: str,
    limit: int = Query(default=40, ge=1, le=100),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return family_service.get_family_activity(
            current_user.access_token, family_id, current_user.user_id, limit=limit
        )
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/families/{family_id}/analyses")
def get_family_analyses_route(
    family_id: str,
    member_user_id: Optional[str] = Query(default=None),
    verdict: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return {
            "analyses": family_service.get_family_analyses(
                access_token=current_user.access_token,
                family_id=family_id,
                caller_user_id=current_user.user_id,
                member_user_id=member_user_id,
                verdict=verdict,
                category=category,
                date_from=date_from,
                date_to=date_to,
                limit=limit,
            )
        }
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/families/{family_id}/alerts")
def get_family_alerts_route(
    family_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return {
            "alerts": family_service.get_family_alerts(
                current_user.access_token, family_id, current_user.user_id, limit=limit
            )
        }
    except SupabaseError as exc:
        _raise_supabase_http(exc)


@app.get("/families/{family_id}/members/{member_user_id}/analyses")
def get_family_member_analyses_route(
    family_id: str,
    member_user_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    try:
        return {
            "analyses": family_service.get_family_analyses(
                access_token=current_user.access_token,
                family_id=family_id,
                caller_user_id=current_user.user_id,
                member_user_id=member_user_id,
                limit=limit,
            )
        }
    except SupabaseError as exc:
        _raise_supabase_http(exc)

# ── Demo Cases ────────────────────────────────────────────────────────────────

@app.get("/data/demo-cases")
def get_demo_cases():
    """Return the curated demo cases for the frontend Try Demo Case feature."""
    path = os.path.join(os.path.dirname(__file__), "data", "cases", "demo_cases.json")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            cases = json.load(f)
        if isinstance(cases, list):
            return [
                {**c, "is_demo_reference": True, "data_origin": "DEMO_SEED_REFERENCE"}
                if isinstance(c, dict) else c
                for c in cases
            ]
        return cases
    return []

# ── Multi-Lingual Regional Voice TTS (Speech Synthesis for Bharat) ────────────

_TTS_CACHE = {}

def _chunk_speech_text(text: str, max_len: int = 120) -> list[str]:
    """Split long regional text into safe chunks for Google Translate TTS API."""
    import re
    # Split by full stops, purna viram (।), exclamation, question marks, newlines
    tokens = re.split(r'([।\.!\?\n]+)', text.strip())
    chunks = []
    curr = ""
    for part in tokens:
        if not part:
            continue
        if len(curr) + len(part) <= max_len:
            curr += part
        else:
            if curr.strip():
                chunks.append(curr.strip())
            if len(part) <= max_len:
                curr = part
            else:
                words = part.split(' ')
                sub = ""
                for w in words:
                    if len(sub) + len(w) + 1 <= max_len:
                        sub += (' ' if sub else '') + w
                    else:
                        if sub.strip():
                            chunks.append(sub.strip())
                        sub = w
                curr = sub
    if curr.strip():
        chunks.append(curr.strip())
    return [c for c in chunks if c.strip()]

@app.get("/tts")
def stream_tts(request: Request, lang: str = "hi", text: str = ""):
    """Stream authentic regional voice audio for Indian languages (Marathi, Telugu, Tamil, Gujarati, Bengali, Punjabi, Hindi, English)."""
    _check_rate_limit(request, "tts")
    clean_text = text.strip()
    if not clean_text:
        raise HTTPException(status_code=400, detail="Text required.")
    if len(clean_text) > MAX_TTS_LENGTH:
        clean_text = clean_text[:MAX_TTS_LENGTH]
    
    clean_lang = lang.split("-")[0].lower()
    # Normalize regional language codes supported by Google TTS
    valid_langs = {"hi", "mr", "te", "ta", "gu", "bn", "pa", "en"}
    if clean_lang not in valid_langs:
        clean_lang = "hi"
    
    cache_key = f"{clean_lang}:{clean_text}"
    if cache_key in _TTS_CACHE:
        return Response(content=_TTS_CACHE[cache_key], media_type="audio/mpeg", headers={"Cache-Control": "public, max-age=86400"})
    
    chunks = _chunk_speech_text(clean_text, max_len=120)
    if not chunks:
        chunks = [clean_text[:120]]
    
    combined_audio = bytearray()
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    }

    try:
        for chunk in chunks:
            encoded = urllib.parse.quote(chunk)
            url = f"https://translate.google.com/translate_tts?ie=UTF-8&client=tw-ob&tl={clean_lang}&q={encoded}"
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=10) as res:
                combined_audio.extend(res.read())
        
        result_bytes = bytes(combined_audio)
        if len(_TTS_CACHE) < 500:
            _TTS_CACHE[cache_key] = result_bytes
        return Response(content=result_bytes, media_type="audio/mpeg", headers={"Cache-Control": "public, max-age=86400"})
    except Exception as e:
        safe_msg = redact_sensitive_text(type(e).__name__)
        raise HTTPException(status_code=500, detail=f"TTS service temporarily unavailable ({safe_msg}).")


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port)

