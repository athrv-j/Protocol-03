"""Supabase PostgreSQL Repository Layer (No Auth / Anonymous Access via FastAPI).

All active database operations target Supabase PostgreSQL via server-side PostgREST:
- Existing tables, IDs, indexes, constraints, and migrated records are preserved.
- No login, user_id, session, or JWT is required for normal RAKSHAK functionality.
- FastAPI holds privileged Supabase credentials exclusively on the server.
- `verify_sebi_registry` remains a deterministic local JSON lookup against
  `data/authoritative/sebi_intermediaries.json`.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

import config
from supabase_client import (
    SupabaseError,
    get_admin_client,
    get_public_client,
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
    """Verify Supabase PostgreSQL connectivity without modifying existing migrated data."""
    if not config.is_supabase_configured():
        print(
            "[DB] Supabase credentials not configured yet. "
            "Set SUPABASE_URL and SUPABASE_SECRET_KEY in backend/.env."
        )
        return {"connected": False, "seeded_cases": 0}

    try:
        client = (
            get_admin_client()
            if config.is_supabase_admin_configured()
            else get_public_client()
        )
        count = client.select("documented_cases", params={"select": "id"}, count="exact")
        print(f"[DB] Supabase PostgreSQL connected. documented_cases count={count}.")
        return {"connected": True, "documented_cases": int(count or 0)}
    except Exception as exc:
        print(f"[DB] Supabase startup check warning: {type(exc).__name__}")
        return {"connected": False, "documented_cases": 0}


def get_all_cases() -> List[Dict[str, Any]]:
    """Fetch documented reference cases from Supabase PostgreSQL (read-only JSON fallback)."""
    if config.is_supabase_admin_configured():
        try:
            client = get_admin_client()
            rows = client.select("documented_cases", params={"select": "*", "order": "id.asc"})
            if rows and isinstance(rows, list):
                return rows
        except Exception as exc:
            print(f"[DB] documented_cases admin read fallback: {type(exc).__name__}")
    elif config.is_supabase_public_configured():
        try:
            client = get_public_client()
            rows = client.select("documented_cases", params={"select": "*", "order": "id.asc"})
            if rows and isinstance(rows, list):
                return rows
        except Exception as exc:
            print(f"[DB] documented_cases public read fallback: {type(exc).__name__}")

    return [_normalize_case_row(c) for c in _get_seeded_cases()]


def save_analysis(
    result_id: str,
    data: Dict[str, Any],
    source_type: str = "text",
) -> Dict[str, Any]:
    """Persist an analysis result and its five perspectives in Supabase PostgreSQL."""
    uv = data.get("unified_verdict") or {}
    row = {
        "id": result_id,
        "owner_user_id": None,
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
        "is_public_shared": True,
        "is_legacy_unowned": False,
        "data_origin": "USER_SUBMITTED",
    }

    client = get_admin_client()
    saved = client.insert("analysis_results", row, upsert=True, on_conflict="id")
    saved_row = saved[0] if isinstance(saved, list) and saved else row

    # Persist normalized five-perspective analyst outputs
    fp = data.get("five_perspectives") or {}
    if isinstance(fp, dict):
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
    hydrated.setdefault("is_legacy_unowned", row.get("is_legacy_unowned", False))
    hydrated.setdefault("data_origin", row.get("data_origin", "USER_SUBMITTED"))
    hydrated.setdefault("created_at", row.get("created_at"))
    return hydrated


def get_analysis(result_id: str) -> Optional[Dict[str, Any]]:
    """Fetch and hydrate an analysis result from Supabase PostgreSQL by result ID."""
    if not result_id or len(result_id.strip()) < 8:
        return None
    client = get_admin_client()
    row = client.select(
        "analysis_results",
        params={"id": f"eq.{result_id}", "select": "*"},
        single=True,
    )
    if not row:
        return None
    return _hydrate_analysis_payload(row)


def save_alert(
    family_alert: Dict[str, Any],
    analysis_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Attempt to persist a sanitized alert in Supabase PostgreSQL.

    If the existing `alerts` table still enforces `owner_user_id NOT NULL`,
    skips without failing the main analysis pipeline and logs a clear note.
    """
    if not config.is_supabase_admin_configured():
        return None
    client = get_admin_client()
    row = {
        "owner_user_id": None,
        "analysis_id": analysis_id,
        "family_id": None,
        "impersonation_risk": str(family_alert.get("impersonation_risk", "LOW")).upper(),
        "verdict": str(family_alert.get("verdict", "CANT_BE_SURE")).upper(),
        "scam_category": str(family_alert.get("detected_category", "UNKNOWN")).upper(),
        "sanitized_summary": str(family_alert.get("summary", ""))[:1000],
        "share_text": str(family_alert.get("share_text", ""))[:2000],
        "contains_personal_data": False,
    }
    try:
        res = client.insert("alerts", row)
        return res[0] if isinstance(res, list) and res else None
    except SupabaseError as exc:
        print(f"[DB] alert save skipped ({exc.code}): {exc.message}")
        return None


def save_community_report(
    content: str,
    entities: Dict[str, Any],
    submitter_hash: str,
) -> Any:
    """Save an anonymous Whisper Network community report in Supabase PostgreSQL."""
    row = {
        "submitted_by": None,
        "content": content,
        "extracted_entities": entities,
        "submitter_hash": submitter_hash,
        "is_legacy_unowned": False,
    }
    client = get_admin_client()
    res = client.insert("community_reports", row)
    if isinstance(res, list) and res:
        return res[0].get("id")
    return None


def get_community_report_count() -> int:
    """Return total Whisper Network report count from Supabase PostgreSQL."""
    if not config.is_supabase_admin_configured():
        return 0
    try:
        admin = get_admin_client()
        return int(admin.select("community_reports", params={"select": "id"}, count="exact") or 0)
    except Exception:
        return 0
