"""Supabase PostgreSQL Repository Layer (Phase 7B+ — SQLite fully replaced).

All active database operations target Supabase PostgreSQL via PostgREST:
- User-scoped operations use the caller's verified JWT so RLS is enforced.
- Reference/aggregate reads use the public anon client or admin client as appropriate.
- `verify_sebi_registry` remains a deterministic local JSON lookup against
  `data/authoritative/sebi_intermediaries.json`.

Original SQLite database backup is stored outside the deployed application.
"""
from __future__ import annotations

import json
import os
import secrets
from typing import Any, Dict, List, Optional

import config
from supabase_client import (
    SupabaseError,
    get_admin_client,
    get_public_client,
    get_user_client,
)

DEMO_CASES: List[Dict[str, Any]] = [
    {
        "id": 1, "name": "ABC Invest Scam", "description": "Fake investment scheme promising 250% returns",
        "upi_ids": ["abcinvest@xyz", "abc.invest@paytm"],
        "phones": ["9876543210", "8765432109"],
        "domains": ["abc-invest.com", "abcinvest.in"],
        "social_handles": ["@ABCInvestOfficial", "@abc_invest_guru"],
        "sebi_regs": ["SEBI-FAKE-001", "INH000FAKE1"],
        "patterns": ["guaranteed_return", "urgency", "telegram_migration", "fake_sebi_reg"],
        "risk": "high", "reported_count": 47,
    },
]


def _get_seeded_cases() -> List[Dict[str, Any]]:
    """Load documented reference cases from authoritative JSON if available."""
    json_path = os.path.join(os.path.dirname(__file__), "data", "cases", "documented_cases.json")
    if os.path.exists(json_path):
        try:
            with open(json_path, "r", encoding="utf-8") as f:
                cases = json.load(f)
                if cases and isinstance(cases, list):
                    return cases
        except Exception as e:
            print(f"[DB] Error loading documented_cases.json: {e}")
    return DEMO_CASES


def _normalize_case_row(case: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": int(case["id"]),
        "case_code": case.get("case_id") or case.get("case_code"),
        "name": case.get("name", f"Case {case['id']}"),
        "description": case.get("description", ""),
        "upi_ids": case.get("upi_ids", []),
        "phones": case.get("phones", []),
        "domains": case.get("domains", []),
        "social_handles": case.get("social_handles", []),
        "sebi_regs": case.get("sebi_regs", []),
        "patterns": case.get("patterns", []),
        "scam_dna_steps": case.get("scam_dna_steps", []),
        "risk": case.get("risk", "high"),
        "reported_count": int(case.get("reported_count", 1)),
        "is_demo_reference": True,
        "data_origin": "DEMO_SEED_REFERENCE",
    }


def verify_sebi_registry(claimed_regs=None, org_names=None, domains=None, upi_ids=None):
    """Verify entities against the local SEBI Recognised Intermediaries Registry JSON."""
    claimed_regs = claimed_regs or []
    org_names = org_names or []
    domains = domains or []
    upi_ids = upi_ids or []

    registry_path = os.path.join(
        os.path.dirname(__file__), "data", "authoritative", "sebi_intermediaries.json"
    )
    if not os.path.exists(registry_path):
        return {
            "status": "not_applicable",
            "message": "SEBI Intermediaries registry not loaded.",
            "matched_entity": None,
        }

    try:
        with open(registry_path, "r", encoding="utf-8") as f:
            registry_data = json.load(f)
            intermediaries = registry_data.get("intermediaries", [])
    except Exception as e:
        return {
            "status": "not_applicable",
            "message": f"Registry read error: {e}",
            "matched_entity": None,
        }

    for reg in claimed_regs:
        clean_reg = reg.strip().upper()
        match = next(
            (item for item in intermediaries if item["reg_number"].upper() == clean_reg),
            None,
        )
        if match:
            has_domain_mismatch = False
            if domains:
                clean_domains = [d.lower().replace("www.", "") for d in domains]
                off_domains = [od.lower() for od in match.get("official_domains", [])]
                if not any(
                    cd in off_domains or any(od in cd for od in off_domains)
                    for cd in clean_domains
                ):
                    has_domain_mismatch = True

            has_suspicious_upi = False
            if upi_ids:
                auth_upis = [au.lower() for au in match.get("authorized_upi_handles", [])]
                if not any(u.lower() in auth_upis for u in upi_ids):
                    has_suspicious_upi = True

            if has_domain_mismatch or has_suspicious_upi:
                return {
                    "status": "mismatch",
                    "legal_name": match["name"],
                    "reg_number": match["reg_number"],
                    "entity_type": match["entity_type"],
                    "reason": (
                        f"Registration number {reg} belongs to genuine entity '{match['name']}', "
                        "but communication channels (UPI/domain) do NOT match official records. "
                        "High probability of broker impersonation."
                    ),
                    "official_domains": match.get("official_domains", []),
                    "official_handles": match.get("verified_handles", []),
                }

            return {
                "status": "verified",
                "legal_name": match["name"],
                "reg_number": match["reg_number"],
                "entity_type": match["entity_type"],
                "reason": f"Registration verified on SEBI Registry for '{match['name']}'.",
                "official_domains": match.get("official_domains", []),
                "official_handles": match.get("verified_handles", []),
            }
        return {
            "status": "not_found",
            "claimed_reg": reg,
            "reason": (
                f"Registration number '{reg}' is NOT found in SEBI active intermediary "
                "database or uses an illegitimate format."
            ),
        }

    for org in org_names:
        clean_org = org.strip().lower()
        match = next(
            (
                item
                for item in intermediaries
                if clean_org in item["name"].lower()
                or any(clean_org in h.lower() for h in item.get("verified_handles", []))
            ),
            None,
        )
        if match:
            return {
                "status": "unverified",
                "legal_name": match["name"],
                "reg_number": match["reg_number"],
                "reason": (
                    f"Message mentions '{match['name']}', but no verified authorization "
                    "or official domain was confirmed."
                ),
            }

    return {
        "status": "not_applicable",
        "reason": "No specific SEBI registration number or recognized intermediary claimed.",
    }


def init_db() -> Dict[str, Any]:
    """Verify Supabase PostgreSQL connectivity and idempotently seed documented_cases."""
    if not config.is_supabase_configured():
        print(
            "[DB] Supabase credentials not configured yet. "
            "Set SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, and SUPABASE_SECRET_KEY."
        )
        return {"connected": False, "seeded_cases": 0}

    if not config.is_supabase_admin_configured():
        print("[DB] Supabase configured (public/user mode). Skipping automatic case seeding.")
        return {"connected": True, "seeded_cases": 0}

    try:
        admin = get_admin_client()
        cases_to_seed = [_normalize_case_row(c) for c in _get_seeded_cases()]
        admin.insert(
            "documented_cases",
            cases_to_seed,
            upsert=True,
            on_conflict="id",
            returning=False,
        )
        print(f"[DB] Supabase PostgreSQL connected. Verified {len(cases_to_seed)} documented cases.")
        return {"connected": True, "seeded_cases": len(cases_to_seed)}
    except Exception as exc:
        print(f"[DB] Supabase startup check warning: {type(exc).__name__}")
        return {"connected": False, "seeded_cases": 0}


def get_all_cases() -> List[Dict[str, Any]]:
    """Fetch documented reference cases from Supabase PostgreSQL (JSON fallback if unconfigured)."""
    if config.is_supabase_user_rls_configured():
        try:
            client = get_public_client()
            rows = client.select("documented_cases", params={"select": "*", "order": "id.asc"})
            if rows and isinstance(rows, list):
                return rows
        except Exception as exc:
            print(f"[DB] documented_cases read fallback: {type(exc).__name__}")
    elif config.is_supabase_admin_configured():
        try:
            client = get_admin_client()
            rows = client.select("documented_cases", params={"select": "*", "order": "id.asc"})
            if rows and isinstance(rows, list):
                return rows
        except Exception as exc:
            print(f"[DB] documented_cases admin read fallback: {type(exc).__name__}")

    # Non-DB static reference JSON fallback (read-only) so public Scam DNA graph remains viewable
    return [_normalize_case_row(c) for c in _get_seeded_cases()]


def save_analysis(
    result_id: str,
    data: Dict[str, Any],
    owner_user_id: str,
    access_token: str,
    source_type: str = "text",
) -> Dict[str, Any]:
    """Persist a user-owned analysis and normalized five perspectives using user JWT (RLS)."""
    uv = data.get("unified_verdict") or {}
    row = {
        "id": result_id,
        "owner_user_id": owner_user_id,
        "source_type": source_type,
        "input_text": data.get("input_text", ""),
        "entities": data.get("entities", {}),
        "claims": data.get("claims", []),
        "content_type": data.get("content_type", ""),
        "overall_risk": data.get("overall_risk", ""),
        "verdict": uv.get("verdict"),
        "confidence": uv.get("confidence"),
        "risk_score": uv.get("risk_score", data.get("risk_score")),
        "scam_category": uv.get("detected_category") or data.get("scam_category"),
        "red_flags": data.get("red_flags", []),
        "safe_next_steps": data.get("safe_next_steps", []),
        "hindi_summary": data.get("hindi_summary", ""),
        "related_cases": data.get("related_cases", []),
        "risk_iq_score": int(data.get("risk_iq_score", 0) or 0),
        "full_payload": data,
        "is_public_shared": False,
        "is_legacy_unowned": False,
        "data_origin": "USER_SUBMITTED",
    }

    client = get_user_client(access_token)
    saved = client.insert("analysis_results", row, upsert=True, on_conflict="id")
    saved_row = saved[0] if isinstance(saved, list) and saved else row

    # Persist normalized five-perspective analyst outputs
    fp = data.get("five_perspectives") or {}
    if isinstance(fp, dict):
        meta = data.get("analysis_metadata") or {}
        failed = set((data.get("evidence_aggregation") or {}).get("unavailable_analysts") or [])
        perspectives_rows = []
        for key in (
            "scam_patterns",
            "language_analysis",
            "link_number_check",
            "story_plausibility",
            "alternative_view",
        ):
            p_val = fp.get(key)
            if p_val is None:
                continue
            status = "UNAVAILABLE" if key in failed else "COMPLETED"
            summary = p_val.get("summary", "") if isinstance(p_val, dict) else ""
            perspectives_rows.append(
                {
                    "analysis_id": result_id,
                    "perspective_key": key,
                    "status": status,
                    "summary": str(summary)[:2000],
                    "payload": p_val if isinstance(p_val, dict) else {"value": p_val},
                }
            )
        if perspectives_rows:
            try:
                client.insert(
                    "analysis_perspectives",
                    perspectives_rows,
                    upsert=True,
                    on_conflict="analysis_id,perspective_key",
                    returning=False,
                )
            except SupabaseError as exc:
                print(f"[DB] analysis_perspectives warning ({exc.code}): {exc.message}")

    return saved_row


def get_analysis_record(
    result_id: str,
    access_token: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch raw analysis_results row obeying RLS when access_token is supplied."""
    if not access_token:
        return None
    client = get_user_client(access_token)
    row = client.select(
        "analysis_results",
        params={"id": f"eq.{result_id}", "select": "*"},
        single=True,
    )
    return row


def _hydrate_analysis_payload(row: Dict[str, Any]) -> Dict[str, Any]:
    payload = row.get("full_payload")
    if isinstance(payload, dict) and payload:
        hydrated = dict(payload)
    else:
        hydrated = {
            "input_text": row.get("input_text", ""),
            "entities": row.get("entities", {}),
            "claims": row.get("claims", []),
            "content_type": row.get("content_type", ""),
            "overall_risk": row.get("overall_risk", ""),
            "red_flags": row.get("red_flags", []),
            "safe_next_steps": row.get("safe_next_steps", []),
            "hindi_summary": row.get("hindi_summary", ""),
            "related_cases": row.get("related_cases", []),
            "risk_iq_score": row.get("risk_iq_score", 0),
        }
    hydrated.setdefault("owner_user_id", row.get("owner_user_id"))
    hydrated.setdefault("is_legacy_unowned", row.get("is_legacy_unowned", False))
    hydrated.setdefault("data_origin", row.get("data_origin", "USER_SUBMITTED"))
    hydrated.setdefault("created_at", row.get("created_at"))
    hydrated.setdefault("is_public_shared", row.get("is_public_shared", False))
    hydrated.setdefault("share_token", row.get("share_token"))
    return hydrated


def get_analysis(
    result_id: str,
    access_token: Optional[str] = None,
    requester_user_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch and hydrate an analysis result enforcing ownership and family-text redaction."""
    row = get_analysis_record(result_id, access_token=access_token)
    if not row:
        return None
    payload = _hydrate_analysis_payload(row)

    # Enforce strict full-text redaction for family members who did NOT receive text consent
    owner_id = row.get("owner_user_id")
    if requester_user_id and owner_id and owner_id != requester_user_id and access_token:
        client = get_user_client(access_token)
        shares = client.select(
            "family_checks",
            params={
                "analysis_id": f"eq.{result_id}",
                "select": "include_full_text,family_id",
            },
        ) or []
        allow_text = any(bool(s.get("include_full_text")) for s in shares)
        if not allow_text:
            payload["input_text"] = "[Hidden by owner privacy setting]"
            payload["input_text_redacted"] = True
        else:
            payload["input_text_redacted"] = False
    return payload


def get_analysis_by_share_token(share_token: str) -> Optional[Dict[str, Any]]:
    """Fetch an explicitly publicly shared analysis by its unguessable share_token."""
    if not share_token or len(share_token) < 16:
        return None
    admin = get_admin_client()
    row = admin.select(
        "analysis_results",
        params={
            "share_token": f"eq.{share_token}",
            "is_public_shared": "eq.true",
            "select": "*",
        },
        single=True,
    )
    if not row:
        return None
    payload = _hydrate_analysis_payload(row)
    # Never leak private owner IDs or raw submitted text on public share links by default
    payload.pop("owner_user_id", None)
    payload.pop("share_token", None)
    payload["input_text"] = "[Redacted on public share link]"
    payload["input_text_redacted"] = True
    payload["is_public_share_view"] = True
    return payload


def create_or_get_share_token(result_id: str, owner_user_id: str, access_token: str) -> Dict[str, Any]:
    """Enable public link sharing on an owned analysis using an unguessable random token."""
    client = get_user_client(access_token)
    row = client.select(
        "analysis_results",
        params={"id": f"eq.{result_id}", "select": "id,owner_user_id,is_public_shared,share_token"},
        single=True,
    )
    if not row:
        raise SupabaseError(404, "Analysis result not found.")
    if row.get("owner_user_id") != owner_user_id:
        raise SupabaseError(403, "Only the analysis owner can create a public share link.")

    token = row.get("share_token") or secrets.token_urlsafe(24)
    client.update(
        "analysis_results",
        match={"id": f"eq.{result_id}"},
        payload={"is_public_shared": True, "share_token": token},
        returning=False,
    )
    return {"result_id": result_id, "share_token": token, "is_public_shared": True}


def revoke_share_token(result_id: str, owner_user_id: str, access_token: str) -> Dict[str, Any]:
    """Disable and clear a public share link for an owned analysis."""
    client = get_user_client(access_token)
    row = client.select(
        "analysis_results",
        params={"id": f"eq.{result_id}", "select": "id,owner_user_id"},
        single=True,
    )
    if not row:
        raise SupabaseError(404, "Analysis result not found.")
    if row.get("owner_user_id") != owner_user_id:
        raise SupabaseError(403, "Only the analysis owner can revoke a share link.")

    client.update(
        "analysis_results",
        match={"id": f"eq.{result_id}"},
        payload={"is_public_shared": False, "share_token": None},
        returning=False,
    )
    return {"result_id": result_id, "is_public_shared": False}


def save_alert(
    owner_user_id: str,
    access_token: str,
    family_alert: Dict[str, Any],
    analysis_id: Optional[str] = None,
    family_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Persist a sanitized alert owned by the user (private by default unless family_id set)."""
    client = get_user_client(access_token)
    row = {
        "owner_user_id": owner_user_id,
        "analysis_id": analysis_id,
        "family_id": family_id,
        "impersonation_risk": str(family_alert.get("impersonation_risk", "LOW")).upper(),
        "verdict": str(family_alert.get("verdict", "CANT_BE_SURE")).upper(),
        "scam_category": str(family_alert.get("detected_category", "UNKNOWN")).upper(),
        "sanitized_summary": str(family_alert.get("summary", ""))[:1000],
        "share_text": str(family_alert.get("share_text", ""))[:2000],
        "contains_personal_data": False,
    }
    res = client.insert("alerts", row)
    return res[0] if isinstance(res, list) and res else None


def get_my_analyses(access_token: str, owner_user_id: str, limit: int = 50) -> List[Dict[str, Any]]:
    """Return authenticated user's own analyses ordered newest first."""
    client = get_user_client(access_token)
    rows = client.select(
        "analysis_results",
        params={
            "owner_user_id": f"eq.{owner_user_id}",
            "select": (
                "id,source_type,content_type,overall_risk,verdict,confidence,"
                "risk_score,scam_category,risk_iq_score,is_public_shared,share_token,"
                "is_legacy_unowned,data_origin,created_at"
            ),
            "order": "created_at.desc",
            "limit": str(min(max(1, limit), 100)),
        },
    )
    return rows or []


def get_my_alerts(access_token: str, owner_user_id: str, limit: int = 50) -> List[Dict[str, Any]]:
    """Return authenticated user's own alerts ordered newest first."""
    client = get_user_client(access_token)
    rows = client.select(
        "alerts",
        params={
            "owner_user_id": f"eq.{owner_user_id}",
            "select": "*",
            "order": "created_at.desc",
            "limit": str(min(max(1, limit), 100)),
        },
    )
    return rows or []


def get_my_activity(access_token: str, owner_user_id: str, limit: int = 30) -> Dict[str, Any]:
    """Return combined personal activity summary for authenticated user."""
    analyses = get_my_analyses(access_token, owner_user_id, limit=limit)
    alerts = get_my_alerts(access_token, owner_user_id, limit=limit)
    items: List[Dict[str, Any]] = []
    for a in analyses:
        items.append(
            {
                "type": "analysis",
                "id": a["id"],
                "verdict": a.get("verdict"),
                "risk_score": a.get("risk_score"),
                "scam_category": a.get("scam_category"),
                "created_at": a.get("created_at"),
                "visibility": "PUBLIC_LINK" if a.get("is_public_shared") else "PRIVATE",
            }
        )
    for al in alerts:
        items.append(
            {
                "type": "alert",
                "id": al["id"],
                "analysis_id": al.get("analysis_id"),
                "family_id": al.get("family_id"),
                "impersonation_risk": al.get("impersonation_risk"),
                "verdict": al.get("verdict"),
                "scam_category": al.get("scam_category"),
                "summary": al.get("sanitized_summary"),
                "created_at": al.get("created_at"),
            }
        )
    items.sort(key=lambda x: x.get("created_at") or "", reverse=True)
    return {
        "total_analyses": len(analyses),
        "total_alerts": len(alerts),
        "activity": items[:limit],
    }


def save_community_report(
    content: str,
    entities: Dict[str, Any],
    submitter_hash: str,
    submitted_by: Optional[str] = None,
    access_token: Optional[str] = None,
) -> Any:
    """Save a Whisper Network community report in PostgreSQL."""
    row = {
        "submitted_by": submitted_by,
        "content": content,
        "extracted_entities": entities,
        "submitter_hash": submitter_hash,
        "is_legacy_unowned": False,
    }
    client = get_user_client(access_token) if access_token else get_public_client()
    res = client.insert("community_reports", row)
    if isinstance(res, list) and res:
        return res[0].get("id")
    return None


def get_community_report_count() -> int:
    """Return total Whisper Network report count via admin client (no raw report leakage)."""
    if not config.is_supabase_admin_configured():
        return 0
    try:
        admin = get_admin_client()
        return int(admin.select("community_reports", params={"select": "id"}, count="exact") or 0)
    except Exception:
        return 0
