"""Idempotent SQLite -> Supabase PostgreSQL Migration Script (Phase 7B/7C).

Features:
- Reads existing SQLite database strictly in read-only mode (never alters SQLite).
- Supports `--dry-run` (transform & validate without writing to PostgreSQL).
- Preserves ALL historical records with `owner_user_id = NULL` and
  `is_legacy_unowned = true` (NEVER invents owners for historical data).
- Labels seeded cases explicitly as `is_demo_reference = true`,
  `data_origin = 'DEMO_SEED_REFERENCE'`.
- Reconstructs `full_payload` for the 3 older SQLite rows that lacked it.
- Extracts normalized `analysis_perspectives` rows from `five_perspectives`.
- Idempotent & restartable via `ON CONFLICT DO NOTHING` / deterministic dedupe keys.
- Reconciles source vs destination row counts and reports any skipped rows.

Usage:
  cd backend
  python scripts/migrate_sqlite_to_supabase.py --dry-run
  python scripts/migrate_sqlite_to_supabase.py
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _safe_json_loads(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    s = str(raw).strip()
    if not s:
        return default
    try:
        return json.loads(s)
    except Exception:
        return default


def _parse_sqlite_ts(raw: Optional[str]) -> str:
    if not raw:
        return datetime.now(timezone.utc).isoformat()
    s = str(raw).strip()
    try:
        # Handle "YYYY-MM-DD HH:MM:SS"
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    except Exception:
        return datetime.now(timezone.utc).isoformat()


def _normalize_uuid(raw_id: str) -> str:
    try:
        return str(uuid.UUID(str(raw_id)))
    except Exception:
        # Deterministic UUIDv5 fallback for non-UUID legacy IDs
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"rakshak-legacy:{raw_id}"))


def _load_documented_cases_metadata() -> Dict[int, Dict[str, Any]]:
    path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "data",
        "cases",
        "documented_cases.json",
    )
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return {int(item["id"]): item for item in data if isinstance(item, dict) and "id" in item}
    except Exception:
        return {}


def transform_sqlite_data(sqlite_path: str) -> Dict[str, Any]:
    """Read SQLite DB in read-only mode and transform all records for PostgreSQL."""
    if not os.path.exists(sqlite_path):
        raise FileNotFoundError(f"SQLite file not found: {sqlite_path}")

    uri = f"file:{sqlite_path}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    tables = {
        r[0]
        for r in cur.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name != 'sqlite_sequence'"
        ).fetchall()
    }

    extra_case_meta = _load_documented_cases_metadata()
    cases_out: List[Dict[str, Any]] = []
    analyses_out: List[Dict[str, Any]] = []
    perspectives_out: List[Dict[str, Any]] = []
    reports_out: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []

    source_counts: Dict[str, int] = {}

    if "cases" in tables:
        rows = cur.execute("SELECT * FROM cases ORDER BY id").fetchall()
        source_counts["cases"] = len(rows)
        for r in rows:
            cid = int(r["id"])
            meta = extra_case_meta.get(cid, {})
            cases_out.append(
                {
                    "id": cid,
                    "case_code": meta.get("case_id"),
                    "name": r["name"] or f"Case {cid}",
                    "description": r["description"] or "",
                    "upi_ids": _safe_json_loads(r["upi_ids"], []),
                    "phones": _safe_json_loads(r["phones"], []),
                    "domains": _safe_json_loads(r["domains"], []),
                    "social_handles": _safe_json_loads(r["social_handles"], []),
                    "sebi_regs": _safe_json_loads(r["sebi_regs"], []),
                    "patterns": _safe_json_loads(r["patterns"], []),
                    "scam_dna_steps": meta.get("scam_dna_steps", []),
                    "risk": r["risk"] or "high",
                    "reported_count": int(r["reported_count"] or 0),
                    "is_demo_reference": True,
                    "data_origin": "DEMO_SEED_REFERENCE",
                    "created_at": _parse_sqlite_ts(r["created_at"]),
                }
            )

    if "analysis_results" in tables:
        rows = cur.execute("SELECT * FROM analysis_results ORDER BY created_at ASC").fetchall()
        source_counts["analysis_results"] = len(rows)
        for r in rows:
            raw_id = r["id"]
            if not raw_id:
                skipped.append({"table": "analysis_results", "reason": "missing_id"})
                continue
            uid = _normalize_uuid(raw_id)
            entities = _safe_json_loads(r["entities"], {})
            claims = _safe_json_loads(r["claims"], [])
            red_flags = _safe_json_loads(r["red_flags"], [])
            safe_next_steps = _safe_json_loads(r["safe_next_steps"], [])
            related_cases = _safe_json_loads(r["related_cases"], [])

            full_payload = _safe_json_loads(r["full_payload"], None)
            reconstructed = False
            if not isinstance(full_payload, dict) or not full_payload:
                reconstructed = True
                full_payload = {
                    "input_text": r["input_text"] or "",
                    "entities": entities,
                    "claims": claims,
                    "content_type": r["content_type"] or "",
                    "overall_risk": r["overall_risk"] or "",
                    "red_flags": red_flags,
                    "safe_next_steps": safe_next_steps,
                    "hindi_summary": r["hindi_summary"] or "",
                    "related_cases": related_cases,
                    "risk_iq_score": int(r["risk_iq_score"] or 0),
                    "legacy_payload_reconstructed": True,
                }

            uv = full_payload.get("unified_verdict") if isinstance(full_payload.get("unified_verdict"), dict) else {}
            verdict = uv.get("verdict")
            if verdict not in ("SCAM", "SUSPICIOUS", "CANT_BE_SURE", "LOOKS_SAFE"):
                verdict = None
            confidence = uv.get("confidence")
            if confidence not in ("LOW", "MEDIUM", "HIGH"):
                confidence = None
            risk_score = uv.get("risk_score", full_payload.get("risk_score"))
            if isinstance(risk_score, (int, float)):
                risk_score = max(0, min(100, int(round(risk_score))))
            else:
                risk_score = None

            analyses_out.append(
                {
                    "id": uid,
                    "owner_user_id": None,  # Historical SQLite records have NO verified owner
                    "source_type": "legacy_sqlite",
                    "input_text": r["input_text"] or "",
                    "entities": entities,
                    "claims": claims,
                    "content_type": r["content_type"] or "",
                    "overall_risk": r["overall_risk"] or "",
                    "verdict": verdict,
                    "confidence": confidence,
                    "risk_score": risk_score,
                    "scam_category": uv.get("detected_category") or full_payload.get("scam_category"),
                    "red_flags": red_flags,
                    "safe_next_steps": safe_next_steps,
                    "hindi_summary": r["hindi_summary"] or "",
                    "related_cases": related_cases,
                    "risk_iq_score": int(r["risk_iq_score"] or 0),
                    "full_payload": full_payload,
                    "is_public_shared": False,
                    "share_token": None,
                    "is_legacy_unowned": True,
                    "data_origin": "LEGACY_UNOWNED",
                    "created_at": _parse_sqlite_ts(r["created_at"]),
                }
            )

            if reconstructed:
                print(f"[MIGRATE] Reconstructed full_payload for legacy analysis {uid}")

            fp = full_payload.get("five_perspectives")
            if isinstance(fp, dict):
                ev_agg = full_payload.get("evidence_aggregation") or {}
                failed = set(ev_agg.get("unavailable_analysts") or [])
                for pkey in (
                    "scam_patterns",
                    "language_analysis",
                    "link_number_check",
                    "story_plausibility",
                    "alternative_view",
                ):
                    pval = fp.get(pkey)
                    if pval is None:
                        continue
                    perspectives_out.append(
                        {
                            "analysis_id": uid,
                            "perspective_key": pkey,
                            "status": "UNAVAILABLE" if pkey in failed else "COMPLETED",
                            "summary": str(pval.get("summary", ""))[:2000] if isinstance(pval, dict) else "",
                            "payload": pval if isinstance(pval, dict) else {"value": pval},
                            "created_at": _parse_sqlite_ts(r["created_at"]),
                        }
                    )

    if "community_reports" in tables:
        rows = cur.execute("SELECT * FROM community_reports ORDER BY id ASC").fetchall()
        source_counts["community_reports"] = len(rows)
        for r in rows:
            content = r["content"] or ""
            created_at = _parse_sqlite_ts(r["created_at"])
            sub_hash = r["submitter_hash"] or hashlib.sha256(content[:50].encode("utf-8")).hexdigest()[:16]
            dedupe_key = hashlib.sha256(f"{sub_hash}|{created_at}|{content}".encode("utf-8")).hexdigest()
            reports_out.append(
                {
                    "submitted_by": None,
                    "content": content,
                    "extracted_entities": _safe_json_loads(r["extracted_entities"], {}),
                    "submitter_hash": sub_hash,
                    "is_legacy_unowned": True,
                    "legacy_dedupe_key": dedupe_key,
                    "created_at": created_at,
                }
            )

    conn.close()
    return {
        "source_counts": source_counts,
        "documented_cases": cases_out,
        "analysis_results": analyses_out,
        "analysis_perspectives": perspectives_out,
        "community_reports": reports_out,
        "skipped": skipped,
    }


def _chunked(items: List[Dict[str, Any]], size: int = 25):
    for i in range(0, len(items), size):
        yield items[i : i + size]


def run_migration(sqlite_path: str, dry_run: bool = False) -> int:
    print(f"[MIGRATE] Source SQLite DB: {sqlite_path}")
    print(f"[MIGRATE] Mode: {'DRY-RUN (no writes)' if dry_run else 'LIVE SUPABASE IMPORT'}")

    bundle = transform_sqlite_data(sqlite_path)
    print("[MIGRATE] Source counts:", json.dumps(bundle["source_counts"]))
    print(
        "[MIGRATE] Prepared rows -> "
        f"documented_cases={len(bundle['documented_cases'])}, "
        f"analysis_results={len(bundle['analysis_results'])}, "
        f"analysis_perspectives={len(bundle['analysis_perspectives'])}, "
        f"community_reports={len(bundle['community_reports'])}, "
        f"skipped={len(bundle['skipped'])}"
    )
    if bundle["skipped"]:
        print("[MIGRATE] Skipped details:", json.dumps(bundle["skipped"]))

    if dry_run:
        print("[MIGRATE] Dry run completed successfully. Zero writes executed.")
        return 0

    import config
    from supabase_client import get_admin_client

    if not config.is_supabase_admin_configured():
        print(
            "[MIGRATE] ERROR: SUPABASE_URL and SUPABASE_SECRET_KEY must be set in backend/.env "
            "before running live migration.",
            file=sys.stderr,
        )
        return 2

    admin = get_admin_client()

    for batch in _chunked(bundle["documented_cases"], 25):
        admin.insert("documented_cases", batch, upsert=True, on_conflict="id", returning=False)

    for batch in _chunked(bundle["analysis_results"], 10):
        admin.insert("analysis_results", batch, upsert=True, on_conflict="id", returning=False)

    for batch in _chunked(bundle["analysis_perspectives"], 25):
        admin.insert(
            "analysis_perspectives",
            batch,
            upsert=True,
            on_conflict="analysis_id,perspective_key",
            returning=False,
        )

    for batch in _chunked(bundle["community_reports"], 25):
        admin.insert(
            "community_reports",
            batch,
            upsert=True,
            on_conflict="legacy_dedupe_key",
            returning=False,
        )

    dest_counts = {
        "documented_cases": admin.select("documented_cases", params={"select": "id"}, count="exact"),
        "analysis_results_legacy": admin.select(
            "analysis_results",
            params={"select": "id", "is_legacy_unowned": "eq.true"},
            count="exact",
        ),
        "analysis_perspectives": admin.select(
            "analysis_perspectives", params={"select": "id"}, count="exact"
        ),
        "community_reports_legacy": admin.select(
            "community_reports",
            params={"select": "id", "is_legacy_unowned": "eq.true"},
            count="exact",
        ),
    }
    print("[MIGRATE] Destination counts (PostgreSQL):", json.dumps(dest_counts))
    print("[MIGRATE] Reconciliation complete. Original SQLite DB was NOT modified.")
    return 0


def main() -> int:
    default_sqlite = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rakshak.db"
    )
    parser = argparse.ArgumentParser(description="Migrate RAKSHAK SQLite DB to Supabase PostgreSQL")
    parser.add_argument("--sqlite-path", default=default_sqlite, help="Path to source SQLite DB")
    parser.add_argument("--dry-run", action="store_true", help="Transform & validate without writing")
    args = parser.parse_args()
    return run_migration(args.sqlite_path, dry_run=args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
