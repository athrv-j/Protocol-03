"""Family Group, Invitation & Shared Scam Intelligence Service (Phase 7D).

Security guarantees:
- Every operation derives caller identity from verified JWT claims (never body params).
- Membership creation occurs strictly via atomic PostgreSQL RPCs
  (`create_family_with_admin`, `accept_family_invitation`).
- Invitation tokens are cryptographically random (32 bytes); ONLY SHA-256 hashes are stored.
- Username lookups normalize case, validate allowed characters, and return minimal fields only.
- Family members never see raw submitted message text unless the owner explicitly enabled
  `share_full_message_text` / `include_full_text`.
- Leaving or being removed immediately ends family visibility without deleting owner records.
"""
from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import config
from database import save_alert
from email_service import send_family_invitation_email
from supabase_client import (
    SupabaseError,
    admin_find_user_by_email,
    admin_get_user_email,
    admin_invite_user_by_email,
    get_admin_client,
    get_user_client,
)

USERNAME_REGEX = re.compile(r"^[a-z0-9][a-z0-9_]{2,29}$")
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def normalize_username(raw: str) -> str:
    return (raw or "").strip().lower()


def validate_username(raw: str) -> str:
    username = normalize_username(raw)
    if not USERNAME_REGEX.match(username):
        raise SupabaseError(
            400,
            "Username must be 3–30 characters, start with a letter or digit, "
            "and contain only lowercase letters, digits, or underscores.",
        )
    return username


def normalize_email(raw: str) -> str:
    email = (raw or "").strip().lower()
    if not EMAIL_REGEX.match(email) or len(email) > 254:
        raise SupabaseError(400, "Please enter a valid email address.")
    return email


def hash_invitation_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_invitation_token() -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    return raw, hash_invitation_token(raw)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except Exception:
        return None


# ── Profiles & User Preferences ──────────────────────────────────────────────

def get_my_profile(access_token: str, user_id: str, email: Optional[str] = None) -> Dict[str, Any]:
    client = get_user_client(access_token)
    profile = client.select(
        "profiles",
        params={"id": f"eq.{user_id}", "select": "id,username,full_name,avatar_url,created_at,updated_at"},
        single=True,
    )
    prefs = client.select(
        "user_preferences",
        params={"user_id": f"eq.{user_id}", "select": "*"},
        single=True,
    )
    return {
        "profile": profile or {"id": user_id, "username": None, "full_name": ""},
        "email": email,
        "preferences": prefs or {},
    }


def update_my_profile(
    access_token: str,
    user_id: str,
    full_name: Optional[str] = None,
    username: Optional[str] = None,
    avatar_url: Optional[str] = None,
    preferences: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    client = get_user_client(access_token)
    patch: Dict[str, Any] = {}
    if full_name is not None:
        clean_name = full_name.strip()
        if not (1 <= len(clean_name) <= 80):
            raise SupabaseError(400, "Full name must be between 1 and 80 characters.")
        patch["full_name"] = clean_name
    if username is not None:
        patch["username"] = validate_username(username)
    if avatar_url is not None:
        clean_url = avatar_url.strip()
        if clean_url and not clean_url.startswith("https://"):
            raise SupabaseError(400, "Avatar URL must use HTTPS.")
        patch["avatar_url"] = clean_url or None

    if patch:
        client.update("profiles", match={"id": f"eq.{user_id}"}, payload=patch)

    if isinstance(preferences, dict):
        allowed_pref_keys = {
            "preferred_language",
            "email_notifications",
            "in_app_notifications",
            "default_share_analyses",
            "default_share_alerts",
            "default_share_full_text",
        }
        pref_patch = {k: v for k, v in preferences.items() if k in allowed_pref_keys}
        if pref_patch:
            existing = client.select(
                "user_preferences",
                params={"user_id": f"eq.{user_id}", "select": "user_id"},
                single=True,
            )
            if existing:
                client.update("user_preferences", match={"user_id": f"eq.{user_id}"}, payload=pref_patch)
            else:
                client.insert("user_preferences", {"user_id": user_id, **pref_patch})

    return get_my_profile(access_token, user_id)


def lookup_username_minimal(access_token: str, raw_username: str) -> Optional[Dict[str, Any]]:
    """Lookup minimal non-private profile details for exact normalized username."""
    clean = validate_username(raw_username)
    client = get_user_client(access_token)
    rows = client.rpc("lookup_profile_by_username", {"p_username": clean})
    if isinstance(rows, list) and rows:
        item = rows[0]
        return {
            "id": item["id"],
            "username": item["username"],
            "full_name": item["full_name"],
        }
    return None


# ── Authorization Helpers ────────────────────────────────────────────────────

def _require_active_membership(
    access_token: str, family_id: str, user_id: str
) -> Dict[str, Any]:
    client = get_user_client(access_token)
    mem = client.select(
        "family_members",
        params={
            "family_id": f"eq.{family_id}",
            "user_id": f"eq.{user_id}",
            "status": "eq.ACTIVE",
            "select": "*",
        },
        single=True,
    )
    if not mem:
        raise SupabaseError(403, "You are not an active member of this family.")
    return mem


def _require_family_admin(
    access_token: str, family_id: str, user_id: str
) -> Dict[str, Any]:
    mem = _require_active_membership(access_token, family_id, user_id)
    if mem.get("role") != "ADMIN":
        raise SupabaseError(403, "Only family administrators can perform this action.")
    return mem


def _create_notification(
    user_id: str,
    notif_type: str,
    title: str,
    body: str,
    metadata: Optional[Dict[str, Any]] = None,
) -> None:
    if not config.is_supabase_admin_configured():
        return
    try:
        admin = get_admin_client()
        admin.insert(
            "notifications",
            {
                "user_id": user_id,
                "type": notif_type,
                "title": title[:160],
                "body": body[:600],
                "metadata": metadata or {},
            },
            returning=False,
        )
    except Exception:
        pass


def _get_profiles_map(user_ids: List[str]) -> Dict[str, Dict[str, Any]]:
    unique_ids = sorted({uid for uid in user_ids if uid})
    if not unique_ids or not config.is_supabase_admin_configured():
        return {}
    admin = get_admin_client()
    in_clause = ",".join(unique_ids)
    rows = admin.select(
        "profiles",
        params={"id": f"in.({in_clause})", "select": "id,username,full_name,avatar_url"},
    ) or []
    return {r["id"]: r for r in rows}


# ── Family Creation & Management ─────────────────────────────────────────────

def create_family(access_token: str, user_id: str, name: str) -> Dict[str, Any]:
    clean = (name or "").strip()
    if not (2 <= len(clean) <= 80):
        raise SupabaseError(400, "Family name must be between 2 and 80 characters.")
    client = get_user_client(access_token)
    family = client.rpc("create_family_with_admin", {"p_name": clean})
    return family


def list_my_families(access_token: str, user_id: str) -> List[Dict[str, Any]]:
    client = get_user_client(access_token)
    memberships = client.select(
        "family_members",
        params={
            "user_id": f"eq.{user_id}",
            "status": "eq.ACTIVE",
            "select": (
                "id,family_id,role,status,share_future_analyses,share_alert_summaries,"
                "share_full_message_text,consent_accepted_at,joined_at"
            ),
        },
    ) or []
    if not memberships:
        return []
    family_ids = ",".join(m["family_id"] for m in memberships)
    families = client.select(
        "families",
        params={"id": f"in.({family_ids})", "select": "*", "order": "created_at.desc"},
    ) or []
    fam_by_id = {f["id"]: f for f in families}
    result = []
    for m in memberships:
        fam = fam_by_id.get(m["family_id"])
        if not fam:
            continue
        result.append(
            {
                **fam,
                "my_membership": m,
            }
        )
    return result


def get_family_details(access_token: str, family_id: str, user_id: str) -> Dict[str, Any]:
    my_mem = _require_active_membership(access_token, family_id, user_id)
    client = get_user_client(access_token)
    family = client.select(
        "families",
        params={"id": f"eq.{family_id}", "select": "*"},
        single=True,
    )
    if not family:
        raise SupabaseError(404, "Family not found.")
    members = get_family_members(access_token, family_id, user_id)
    return {
        **family,
        "my_membership": my_mem,
        "member_count": len(members),
        "members": members,
    }


def rename_family(access_token: str, family_id: str, user_id: str, name: str) -> Dict[str, Any]:
    _require_family_admin(access_token, family_id, user_id)
    clean = (name or "").strip()
    if not (2 <= len(clean) <= 80):
        raise SupabaseError(400, "Family name must be between 2 and 80 characters.")
    client = get_user_client(access_token)
    updated = client.update("families", match={"id": f"eq.{family_id}"}, payload={"name": clean})
    return updated[0] if isinstance(updated, list) and updated else {"id": family_id, "name": clean}


def get_family_members(access_token: str, family_id: str, user_id: str) -> List[Dict[str, Any]]:
    _require_active_membership(access_token, family_id, user_id)
    client = get_user_client(access_token)
    rows = client.select(
        "family_members",
        params={
            "family_id": f"eq.{family_id}",
            "status": "eq.ACTIVE",
            "select": (
                "id,family_id,user_id,role,status,share_future_analyses,"
                "share_alert_summaries,share_full_message_text,consent_accepted_at,joined_at"
            ),
            "order": "joined_at.asc",
        },
    ) or []
    user_ids = [r["user_id"] for r in rows]
    profiles_map = _get_profiles_map(user_ids)

    # Aggregate shared check and alert counts per member (strictly family-scoped)
    checks = client.select(
        "family_checks",
        params={"family_id": f"eq.{family_id}", "select": "owner_user_id"},
    ) or []
    alerts = client.select(
        "alerts",
        params={"family_id": f"eq.{family_id}", "select": "owner_user_id"},
    ) or []
    check_counts: Dict[str, int] = {}
    for c in checks:
        check_counts[c["owner_user_id"]] = check_counts.get(c["owner_user_id"], 0) + 1
    alert_counts: Dict[str, int] = {}
    for a in alerts:
        alert_counts[a["owner_user_id"]] = alert_counts.get(a["owner_user_id"], 0) + 1

    members = []
    for r in rows:
        uid = r["user_id"]
        prof = profiles_map.get(uid, {})
        members.append(
            {
                "id": r["id"],
                "user_id": uid,
                "role": r["role"],
                "status": r["status"],
                "username": prof.get("username"),
                "full_name": prof.get("full_name") or "Family Member",
                "avatar_url": prof.get("avatar_url"),
                "share_future_analyses": r.get("share_future_analyses", False),
                "share_alert_summaries": r.get("share_alert_summaries", False),
                "share_full_message_text": r.get("share_full_message_text", False),
                "joined_at": r.get("joined_at"),
                "shared_check_count": check_counts.get(uid, 0),
                "shared_alert_count": alert_counts.get(uid, 0),
            }
        )
    return members


def update_member_sharing_preferences(
    access_token: str,
    family_id: str,
    user_id: str,
    share_future_analyses: bool,
    share_alert_summaries: bool,
    share_full_message_text: bool,
) -> Dict[str, Any]:
    _require_active_membership(access_token, family_id, user_id)
    client = get_user_client(access_token)
    updated = client.update(
        "family_members",
        match={"family_id": f"eq.{family_id}", "user_id": f"eq.{user_id}"},
        payload={
            "share_future_analyses": bool(share_future_analyses),
            "share_alert_summaries": bool(share_alert_summaries),
            "share_full_message_text": bool(share_full_message_text),
            "consent_accepted_at": _utcnow().isoformat(),
        },
    )
    return updated[0] if isinstance(updated, list) and updated else {}


def remove_family_member(
    access_token: str,
    family_id: str,
    actor_user_id: str,
    target_user_id: str,
) -> Dict[str, Any]:
    _require_family_admin(access_token, family_id, actor_user_id)
    if actor_user_id == target_user_id:
        raise SupabaseError(400, "Use the Leave Family endpoint to remove yourself.")

    admin = get_admin_client()
    target = admin.select(
        "family_members",
        params={
            "family_id": f"eq.{family_id}",
            "user_id": f"eq.{target_user_id}",
            "status": "eq.ACTIVE",
            "select": "*",
        },
        single=True,
    )
    if not target:
        raise SupabaseError(404, "Active family member not found.")

    admin.update(
        "family_members",
        match={"id": f"eq.{target['id']}"},
        payload={
            "status": "REMOVED",
            "ended_at": _utcnow().isoformat(),
            "share_future_analyses": False,
            "share_alert_summaries": False,
            "share_full_message_text": False,
        },
        returning=False,
    )
    _create_notification(
        target_user_id,
        "member_removed",
        "Removed from family group",
        "Your access to a RAKSHAK family protection group has ended. Your personal analysis records remain safely preserved.",
        {"family_id": family_id},
    )
    return {"removed": True, "user_id": target_user_id, "family_id": family_id}


def leave_family(access_token: str, family_id: str, user_id: str) -> Dict[str, Any]:
    mem = _require_active_membership(access_token, family_id, user_id)
    admin = get_admin_client()
    if mem.get("role") == "ADMIN":
        admins = admin.select(
            "family_members",
            params={
                "family_id": f"eq.{family_id}",
                "role": "eq.ADMIN",
                "status": "eq.ACTIVE",
                "select": "id,user_id",
            },
        ) or []
        other_members = admin.select(
            "family_members",
            params={
                "family_id": f"eq.{family_id}",
                "role": "eq.MEMBER",
                "status": "eq.ACTIVE",
                "select": "id",
            },
        ) or []
        if len(admins) <= 1 and other_members:
            raise SupabaseError(
                400,
                "You are the only administrator. Remove other members or assign another admin before leaving.",
            )

    admin.update(
        "family_members",
        match={"id": f"eq.{mem['id']}"},
        payload={
            "status": "LEFT",
            "ended_at": _utcnow().isoformat(),
            "share_future_analyses": False,
            "share_alert_summaries": False,
            "share_full_message_text": False,
        },
        returning=False,
    )
    return {
        "left": True,
        "family_id": family_id,
        "message": "You have left the family group. Family visibility has ended immediately; your original records remain intact.",
    }


# ── Family Invitations (Email & Username) ────────────────────────────────────

def _expire_stale_invitation(inv: Dict[str, Any]) -> bool:
    exp = _parse_iso(inv.get("expires_at"))
    if inv.get("status") == "PENDING" and exp and exp <= _utcnow():
        if config.is_supabase_admin_configured():
            try:
                get_admin_client().update(
                    "family_invitations",
                    match={"id": f"eq.{inv['id']}"},
                    payload={"status": "EXPIRED"},
                    returning=False,
                )
            except Exception:
                pass
        return True
    return False


def invite_by_email(
    access_token: str,
    family_id: str,
    inviter_user_id: str,
    raw_email: str,
) -> Dict[str, Any]:
    _require_family_admin(access_token, family_id, inviter_user_id)
    email = normalize_email(raw_email)

    admin = get_admin_client()
    family = admin.select("families", params={"id": f"eq.{family_id}", "select": "id,name"}, single=True)
    if not family:
        raise SupabaseError(404, "Family not found.")

    inviter_prof = _get_profiles_map([inviter_user_id]).get(inviter_user_id, {})
    inviter_name = inviter_prof.get("full_name") or "A family administrator"

    # Check whether recipient already has a Supabase Auth account
    existing_auth_user = admin_find_user_by_email(email)
    existing_uid = existing_auth_user.get("id") if existing_auth_user else None

    if existing_uid:
        already_member = admin.select(
            "family_members",
            params={
                "family_id": f"eq.{family_id}",
                "user_id": f"eq.{existing_uid}",
                "status": "eq.ACTIVE",
                "select": "id",
            },
            single=True,
        )
        if already_member:
            raise SupabaseError(409, "This user is already an active member of the family.")

    # Check for duplicate active pending invitation
    dup_rows = admin.select(
        "family_invitations",
        params={
            "family_id": f"eq.{family_id}",
            "invitee_email": f"eq.{email}",
            "status": "eq.PENDING",
            "select": "id,expires_at,status",
        },
    ) or []
    for dup in dup_rows:
        if not _expire_stale_invitation(dup):
            raise SupabaseError(409, "A pending invitation already exists for this email address.")

    raw_token, token_hash = generate_invitation_token()
    expires_at = _utcnow() + timedelta(days=config.INVITE_EXPIRY_DAYS)
    invite_url = f"{config.FRONTEND_URL}/invitations/accept?token={raw_token}"

    created = admin.insert(
        "family_invitations",
        {
            "family_id": family_id,
            "inviter_user_id": inviter_user_id,
            "invite_method": "EMAIL",
            "invitee_email": email,
            "invitee_user_id": existing_uid,
            "invitation_token_hash": token_hash,
            "status": "PENDING",
            "expires_at": expires_at.isoformat(),
        },
    )
    inv_row = created[0] if isinstance(created, list) and created else {}

    delivery: Dict[str, Any]
    if existing_uid:
        # Existing account: create in-app notification + send SMTP email if configured
        _create_notification(
            existing_uid,
            "family_invite",
            f"Invitation to join {family['name']}",
            f"{inviter_name} invited you to join {family['name']} on RAKSHAK Family Shield.",
            {"invitation_id": inv_row.get("id"), "family_id": family_id},
        )
        delivery = send_family_invitation_email(
            recipient_email=email,
            family_name=family["name"],
            inviter_name=inviter_name,
            invite_url=invite_url,
            expires_at_iso=expires_at.strftime("%Y-%m-%d %H:%M UTC"),
        )
    else:
        # New user: use Supabase Auth Admin inviteUserByEmail from trusted server
        redirect_to = f"{config.FRONTEND_URL}/auth/callback?next=/invitations/accept%3Ftoken%3D{raw_token}"
        try:
            admin_invite_user_by_email(
                email=email,
                redirect_to=redirect_to,
                data={"invited_family_name": family["name"]},
            )
            delivery = {
                "email_sent": True,
                "email_status": "SUPABASE_INVITE_SENT",
                "message": "Invitation sent via Supabase Auth email.",
            }
        except SupabaseError as exc:
            delivery = {
                "email_sent": False,
                "email_status": "SUPABASE_INVITE_FAILED",
                "message": f"Invitation record created, but email invite could not be dispatched ({exc.message}).",
            }

    return {
        "invitation": {
            "id": inv_row.get("id"),
            "family_id": family_id,
            "invite_method": "EMAIL",
            "invitee_email": email,
            "status": "PENDING",
            "expires_at": expires_at.isoformat(),
            "existing_account": bool(existing_uid),
        },
        "delivery": delivery,
    }


def invite_by_username(
    access_token: str,
    family_id: str,
    inviter_user_id: str,
    raw_username: str,
) -> Dict[str, Any]:
    _require_family_admin(access_token, family_id, inviter_user_id)
    target_profile = lookup_username_minimal(access_token, raw_username)
    if not target_profile:
        raise SupabaseError(404, "No user found with that username.")

    target_uid = target_profile["id"]
    if target_uid == inviter_user_id:
        raise SupabaseError(400, "You are already a member of this family.")

    admin = get_admin_client()
    family = admin.select("families", params={"id": f"eq.{family_id}", "select": "id,name"}, single=True)
    if not family:
        raise SupabaseError(404, "Family not found.")

    already_member = admin.select(
        "family_members",
        params={
            "family_id": f"eq.{family_id}",
            "user_id": f"eq.{target_uid}",
            "status": "eq.ACTIVE",
            "select": "id",
        },
        single=True,
    )
    if already_member:
        raise SupabaseError(409, "This user is already an active member of the family.")

    dup_rows = admin.select(
        "family_invitations",
        params={
            "family_id": f"eq.{family_id}",
            "invitee_user_id": f"eq.{target_uid}",
            "status": "eq.PENDING",
            "select": "id,expires_at,status",
        },
    ) or []
    for dup in dup_rows:
        if not _expire_stale_invitation(dup):
            raise SupabaseError(409, "A pending invitation already exists for this username.")

    raw_token, token_hash = generate_invitation_token()
    expires_at = _utcnow() + timedelta(days=config.INVITE_EXPIRY_DAYS)

    created = admin.insert(
        "family_invitations",
        {
            "family_id": family_id,
            "inviter_user_id": inviter_user_id,
            "invite_method": "USERNAME",
            "invitee_user_id": target_uid,
            "invitation_token_hash": token_hash,
            "status": "PENDING",
            "expires_at": expires_at.isoformat(),
        },
    )
    inv_row = created[0] if isinstance(created, list) and created else {}

    inviter_prof = _get_profiles_map([inviter_user_id]).get(inviter_user_id, {})
    inviter_name = inviter_prof.get("full_name") or "A family administrator"

    _create_notification(
        target_uid,
        "family_invite",
        f"Invitation to join {family['name']}",
        f"{inviter_name} invited you to join {family['name']} on RAKSHAK Family Shield.",
        {"invitation_id": inv_row.get("id"), "family_id": family_id},
    )

    # Optional email notification if recipient opted in
    delivery = {"email_sent": False, "email_status": "IN_APP_ONLY"}
    prefs = admin.select(
        "user_preferences",
        params={"user_id": f"eq.{target_uid}", "select": "email_notifications"},
        single=True,
    )
    if prefs and prefs.get("email_notifications"):
        recipient_email = admin_get_user_email(target_uid)
        if recipient_email:
            invite_url = f"{config.FRONTEND_URL}/invitations/accept?token={raw_token}"
            delivery = send_family_invitation_email(
                recipient_email=recipient_email,
                family_name=family["name"],
                inviter_name=inviter_name,
                invite_url=invite_url,
                expires_at_iso=expires_at.strftime("%Y-%m-%d %H:%M UTC"),
            )

    return {
        "invitation": {
            "id": inv_row.get("id"),
            "family_id": family_id,
            "invite_method": "USERNAME",
            "invitee_username": target_profile["username"],
            "invitee_full_name": target_profile["full_name"],
            "status": "PENDING",
            "expires_at": expires_at.isoformat(),
        },
        "delivery": delivery,
    }


def list_family_invitations_admin(
    access_token: str, family_id: str, user_id: str
) -> List[Dict[str, Any]]:
    _require_family_admin(access_token, family_id, user_id)
    client = get_user_client(access_token)
    rows = client.select(
        "family_invitations",
        params={
            "family_id": f"eq.{family_id}",
            "select": (
                "id,family_id,inviter_user_id,invite_method,invitee_email,"
                "invitee_user_id,status,expires_at,accepted_at,declined_at,"
                "revoked_at,resent_count,last_sent_at,created_at"
            ),
            "order": "created_at.desc",
        },
    ) or []
    uids = [r["invitee_user_id"] for r in rows if r.get("invitee_user_id")]
    pmap = _get_profiles_map(uids)
    for r in rows:
        if _expire_stale_invitation(r):
            r["status"] = "EXPIRED"
        prof = pmap.get(r.get("invitee_user_id") or "", {})
        r["invitee_username"] = prof.get("username")
        r["invitee_full_name"] = prof.get("full_name")
    return rows


def list_my_invitations(
    access_token: str, user_id: str, email: Optional[str] = None
) -> List[Dict[str, Any]]:
    """List pending and recent invitations addressed strictly to the caller."""
    client = get_user_client(access_token)
    rows = client.select(
        "family_invitations",
        params={
            "select": (
                "id,family_id,inviter_user_id,invite_method,invitee_email,"
                "invitee_user_id,status,expires_at,accepted_at,declined_at,created_at"
            ),
            "order": "created_at.desc",
        },
    ) or []

    norm_email = email.strip().lower() if email else None
    mine = [
        r
        for r in rows
        if r.get("invitee_user_id") == user_id
        or (norm_email and str(r.get("invitee_email") or "").lower() == norm_email)
    ]

    if not mine:
        return []

    admin = get_admin_client()
    fam_ids = ",".join(sorted({r["family_id"] for r in mine}))
    families = admin.select("families", params={"id": f"in.({fam_ids})", "select": "id,name"}) or []
    fam_map = {f["id"]: f["name"] for f in families}
    inviter_map = _get_profiles_map([r["inviter_user_id"] for r in mine])

    result = []
    for r in mine:
        if _expire_stale_invitation(r):
            r["status"] = "EXPIRED"
        inviter = inviter_map.get(r["inviter_user_id"], {})
        result.append(
            {
                **r,
                "family_name": fam_map.get(r["family_id"], "Family Group"),
                "inviter_full_name": inviter.get("full_name") or "Family Admin",
                "inviter_username": inviter.get("username"),
            }
        )
    return result


def preview_invitation_by_token(raw_token: str) -> Dict[str, Any]:
    """Return safe preview of an invitation link without exposing private account info."""
    if not raw_token or len(raw_token) < 20:
        raise SupabaseError(400, "Invalid invitation token.")
    token_hash = hash_invitation_token(raw_token)
    admin = get_admin_client()
    inv = admin.select(
        "family_invitations",
        params={
            "invitation_token_hash": f"eq.{token_hash}",
            "select": "id,family_id,inviter_user_id,invite_method,status,expires_at",
        },
        single=True,
    )
    if not inv:
        raise SupabaseError(404, "Invitation not found.")
    if _expire_stale_invitation(inv):
        inv["status"] = "EXPIRED"
    fam = admin.select("families", params={"id": f"eq.{inv['family_id']}", "select": "name"}, single=True)
    inviter = _get_profiles_map([inv["inviter_user_id"]]).get(inv["inviter_user_id"], {})
    return {
        "invitation_id": inv["id"],
        "family_name": fam["name"] if fam else "Family Group",
        "inviter_full_name": inviter.get("full_name") or "Family Administrator",
        "inviter_username": inviter.get("username"),
        "status": inv["status"],
        "expires_at": inv["expires_at"],
    }


def accept_invitation(
    access_token: str,
    invitation_id: str,
    user_id: str,
    share_future_analyses: bool,
    share_alert_summaries: bool,
    share_full_message_text: bool,
) -> Dict[str, Any]:
    """Accept an invitation atomically via RLS-protected RPC with explicit sharing consent."""
    client = get_user_client(access_token)
    member = client.rpc(
        "accept_family_invitation",
        {
            "p_invitation_id": invitation_id,
            "p_share_analyses": bool(share_future_analyses),
            "p_share_alerts": bool(share_alert_summaries),
            "p_share_full_text": bool(share_full_message_text),
        },
    )
    # Notify inviter
    try:
        admin = get_admin_client()
        inv = admin.select(
            "family_invitations",
            params={"id": f"eq.{invitation_id}", "select": "family_id,inviter_user_id"},
            single=True,
        )
        if inv:
            accepter = _get_profiles_map([user_id]).get(user_id, {})
            _create_notification(
                inv["inviter_user_id"],
                "invite_accepted",
                "Family invitation accepted",
                f"{accepter.get('full_name') or 'A member'} joined your family protection group.",
                {"family_id": inv["family_id"], "user_id": user_id},
            )
    except Exception:
        pass
    return member


def decline_invitation(
    access_token: str, invitation_id: str, user_id: str, email: Optional[str] = None
) -> Dict[str, Any]:
    client = get_user_client(access_token)
    inv = client.select(
        "family_invitations",
        params={
            "id": f"eq.{invitation_id}",
            "select": "id,family_id,inviter_user_id,invite_method,invitee_email,invitee_user_id,status,expires_at",
        },
        single=True,
    )
    if not inv:
        raise SupabaseError(404, "Invitation not found.")
    if inv.get("status") != "PENDING":
        raise SupabaseError(400, f"Invitation cannot be declined (status: {inv.get('status')}).")
    norm_email = email.strip().lower() if email else None
    is_target = inv.get("invitee_user_id") == user_id or (
        norm_email and str(inv.get("invitee_email") or "").lower() == norm_email
    )
    if not is_target:
        raise SupabaseError(403, "Only the invited recipient can decline this invitation.")

    get_admin_client().update(
        "family_invitations",
        match={"id": f"eq.{invitation_id}"},
        payload={"status": "DECLINED", "declined_at": _utcnow().isoformat()},
        returning=False,
    )
    return {"id": invitation_id, "status": "DECLINED"}


def revoke_invitation(access_token: str, invitation_id: str, user_id: str) -> Dict[str, Any]:
    admin = get_admin_client()
    inv = admin.select(
        "family_invitations",
        params={"id": f"eq.{invitation_id}", "select": "id,family_id,status"},
        single=True,
    )
    if not inv:
        raise SupabaseError(404, "Invitation not found.")
    _require_family_admin(access_token, inv["family_id"], user_id)
    if inv["status"] != "PENDING":
        raise SupabaseError(400, "Only pending invitations can be revoked.")
    admin.update(
        "family_invitations",
        match={"id": f"eq.{invitation_id}"},
        payload={"status": "REVOKED", "revoked_at": _utcnow().isoformat()},
        returning=False,
    )
    return {"id": invitation_id, "status": "REVOKED"}


def resend_invitation(access_token: str, invitation_id: str, user_id: str) -> Dict[str, Any]:
    admin = get_admin_client()
    inv = admin.select(
        "family_invitations",
        params={
            "id": f"eq.{invitation_id}",
            "select": "id,family_id,invite_method,invitee_email,invitee_user_id,status,resent_count",
        },
        single=True,
    )
    if not inv:
        raise SupabaseError(404, "Invitation not found.")
    _require_family_admin(access_token, inv["family_id"], user_id)
    if inv["status"] not in ("PENDING", "EXPIRED"):
        raise SupabaseError(400, "Only pending or expired invitations can be resent.")

    raw_token, token_hash = generate_invitation_token()
    expires_at = _utcnow() + timedelta(days=config.INVITE_EXPIRY_DAYS)
    admin.update(
        "family_invitations",
        match={"id": f"eq.{invitation_id}"},
        payload={
            "invitation_token_hash": token_hash,
            "status": "PENDING",
            "expires_at": expires_at.isoformat(),
            "resent_count": int(inv.get("resent_count", 0)) + 1,
            "last_sent_at": _utcnow().isoformat(),
        },
        returning=False,
    )

    family = admin.select("families", params={"id": f"eq.{inv['family_id']}", "select": "name"}, single=True)
    inviter = _get_profiles_map([user_id]).get(user_id, {})
    invite_url = f"{config.FRONTEND_URL}/invitations/accept?token={raw_token}"
    delivery: Dict[str, Any] = {"email_sent": False, "email_status": "RESENT_IN_APP"}

    if inv.get("invitee_email"):
        delivery = send_family_invitation_email(
            recipient_email=inv["invitee_email"],
            family_name=family["name"] if family else "Family Group",
            inviter_name=inviter.get("full_name") or "Family Admin",
            invite_url=invite_url,
            expires_at_iso=expires_at.strftime("%Y-%m-%d %H:%M UTC"),
        )
    return {
        "id": invitation_id,
        "status": "PENDING",
        "expires_at": expires_at.isoformat(),
        "delivery": delivery,
    }


# ── Automatic Sharing Fan-Out on New Analysis ────────────────────────────────

def apply_family_sharing_for_analysis(
    access_token: str,
    owner_user_id: str,
    analysis_id: str,
    family_signals: Dict[str, Any],
    family_alert: Dict[str, Any],
) -> Dict[str, Any]:
    """Share an analysis/alert with active families where the owner opted in."""
    client = get_user_client(access_token)
    memberships = client.select(
        "family_members",
        params={
            "user_id": f"eq.{owner_user_id}",
            "status": "eq.ACTIVE",
            "select": (
                "family_id,share_future_analyses,share_alert_summaries,share_full_message_text"
            ),
        },
    ) or []

    # Always save private owner alert
    try:
        save_alert(
            owner_user_id=owner_user_id,
            access_token=access_token,
            family_alert=family_alert,
            analysis_id=analysis_id,
            family_id=None,
        )
    except Exception as exc:
        print(f"[Family] Private alert save warning: {type(exc).__name__}")

    shared_families: List[str] = []
    shared_alert_families: List[str] = []

    for mem in memberships:
        fam_id = mem["family_id"]
        if mem.get("share_future_analyses"):
            try:
                client.insert(
                    "family_checks",
                    {
                        "analysis_id": analysis_id,
                        "family_id": fam_id,
                        "owner_user_id": owner_user_id,
                        "include_full_text": bool(mem.get("share_full_message_text")),
                        "impersonation_risk": str(family_signals.get("impersonation_risk", "LOW")).upper(),
                        "signal_count": int(family_signals.get("signal_count", 0) or 0),
                        "signals": family_signals.get("signals", []),
                        "emergency_warning": bool(family_signals.get("emergency_warning", False)),
                    },
                    upsert=True,
                    on_conflict="analysis_id,family_id",
                    returning=False,
                )
                shared_families.append(fam_id)
            except Exception as exc:
                print(f"[Family] Share link warning: {type(exc).__name__}")

        if mem.get("share_alert_summaries"):
            try:
                save_alert(
                    owner_user_id=owner_user_id,
                    access_token=access_token,
                    family_alert=family_alert,
                    analysis_id=analysis_id,
                    family_id=fam_id,
                )
                shared_alert_families.append(fam_id)
                # Notify co-members on high-risk scam/impersonation alerts
                if (
                    family_alert.get("verdict") == "SCAM"
                    or family_alert.get("impersonation_risk") == "HIGH"
                ):
                    co_members = get_admin_client().select(
                        "family_members",
                        params={
                            "family_id": f"eq.{fam_id}",
                            "status": "eq.ACTIVE",
                            "select": "user_id",
                        },
                    ) or []
                    for cm in co_members:
                        if cm["user_id"] != owner_user_id:
                            _create_notification(
                                cm["user_id"],
                                "family_alert",
                                "Family Safety Alert",
                                f"A family member shared a {family_alert.get('verdict', 'SCAM')} warning ({family_alert.get('detected_category', 'UNKNOWN')}).",
                                {"family_id": fam_id, "analysis_id": analysis_id},
                            )
            except Exception as exc:
                print(f"[Family] Shared alert warning: {type(exc).__name__}")

    return {
        "shared_with_families": shared_families,
        "shared_alerts_with_families": shared_alert_families,
    }


# ── Family Shared Intelligence Queries ───────────────────────────────────────

def get_family_analyses(
    access_token: str,
    family_id: str,
    caller_user_id: str,
    member_user_id: Optional[str] = None,
    verdict: Optional[str] = None,
    category: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    _require_active_membership(access_token, family_id, caller_user_id)
    client = get_user_client(access_token)

    check_params: Dict[str, str] = {
        "family_id": f"eq.{family_id}",
        "select": (
            "id,analysis_id,owner_user_id,include_full_text,"
            "impersonation_risk,signal_count,emergency_warning,shared_at"
        ),
        "order": "shared_at.desc",
        "limit": str(min(max(1, limit), 100)),
    }
    if member_user_id:
        check_params["owner_user_id"] = f"eq.{member_user_id}"

    checks = client.select("family_checks", params=check_params) or []
    if not checks:
        return []

    analysis_ids = ",".join(c["analysis_id"] for c in checks)
    analyses = client.select(
        "analysis_results",
        params={
            "id": f"in.({analysis_ids})",
            "select": (
                "id,owner_user_id,source_type,input_text,overall_risk,verdict,"
                "confidence,risk_score,scam_category,risk_iq_score,created_at"
            ),
        },
    ) or []
    a_by_id = {a["id"]: a for a in analyses}
    pmap = _get_profiles_map([c["owner_user_id"] for c in checks])

    results = []
    for c in checks:
        a = a_by_id.get(c["analysis_id"])
        if not a:
            continue
        if verdict and str(a.get("verdict") or "").upper() != verdict.upper():
            continue
        if category and str(a.get("scam_category") or "").upper() != category.upper():
            continue
        created_at = a.get("created_at") or c.get("shared_at") or ""
        if date_from and created_at[:10] < date_from[:10]:
            continue
        if date_to and created_at[:10] > date_to[:10]:
            continue

        is_owner = a.get("owner_user_id") == caller_user_id
        can_see_text = is_owner or bool(c.get("include_full_text"))
        prof = pmap.get(c["owner_user_id"], {})
        results.append(
            {
                "analysis_id": a["id"],
                "owner_user_id": a["owner_user_id"],
                "owner_username": prof.get("username"),
                "owner_full_name": prof.get("full_name") or "Family Member",
                "verdict": a.get("verdict"),
                "confidence": a.get("confidence"),
                "risk_score": a.get("risk_score"),
                "scam_category": a.get("scam_category"),
                "overall_risk": a.get("overall_risk"),
                "impersonation_risk": c.get("impersonation_risk"),
                "emergency_warning": c.get("emergency_warning"),
                "created_at": created_at,
                "shared_at": c.get("shared_at"),
                "visibility": "SHARED",
                "include_full_text": bool(c.get("include_full_text")),
                "input_text_preview": (
                    (a.get("input_text") or "")[:240]
                    if can_see_text
                    else "[Hidden by owner privacy setting]"
                ),
            }
        )
    return results


def get_family_alerts(
    access_token: str, family_id: str, caller_user_id: str, limit: int = 50
) -> List[Dict[str, Any]]:
    _require_active_membership(access_token, family_id, caller_user_id)
    client = get_user_client(access_token)
    rows = client.select(
        "alerts",
        params={
            "family_id": f"eq.{family_id}",
            "select": "*",
            "order": "created_at.desc",
            "limit": str(min(max(1, limit), 100)),
        },
    ) or []
    pmap = _get_profiles_map([r["owner_user_id"] for r in rows])
    for r in rows:
        prof = pmap.get(r["owner_user_id"], {})
        r["owner_username"] = prof.get("username")
        r["owner_full_name"] = prof.get("full_name") or "Family Member"
    return rows


def get_family_activity(
    access_token: str, family_id: str, caller_user_id: str, limit: int = 40
) -> Dict[str, Any]:
    analyses = get_family_analyses(access_token, family_id, caller_user_id, limit=limit)
    alerts = get_family_alerts(access_token, family_id, caller_user_id, limit=limit)
    feed: List[Dict[str, Any]] = []
    for a in analyses:
        feed.append(
            {
                "type": "shared_analysis",
                "id": a["analysis_id"],
                "analysis_id": a["analysis_id"],
                "owner_user_id": a["owner_user_id"],
                "owner_username": a["owner_username"],
                "owner_full_name": a["owner_full_name"],
                "verdict": a["verdict"],
                "risk_score": a["risk_score"],
                "scam_category": a["scam_category"],
                "timestamp": a["shared_at"] or a["created_at"],
            }
        )
    for al in alerts:
        feed.append(
            {
                "type": "shared_alert",
                "id": al["id"],
                "analysis_id": al.get("analysis_id"),
                "owner_user_id": al["owner_user_id"],
                "owner_username": al.get("owner_username"),
                "owner_full_name": al.get("owner_full_name"),
                "verdict": al.get("verdict"),
                "impersonation_risk": al.get("impersonation_risk"),
                "scam_category": al.get("scam_category"),
                "summary": al.get("sanitized_summary"),
                "timestamp": al.get("created_at"),
            }
        )
    feed.sort(key=lambda x: x.get("timestamp") or "", reverse=True)
    return {
        "family_id": family_id,
        "shared_analysis_count": len(analyses),
        "shared_alert_count": len(alerts),
        "activity": feed[:limit],
    }


def list_notifications(access_token: str, user_id: str, limit: int = 30) -> List[Dict[str, Any]]:
    client = get_user_client(access_token)
    rows = client.select(
        "notifications",
        params={
            "user_id": f"eq.{user_id}",
            "select": "*",
            "order": "created_at.desc",
            "limit": str(min(max(1, limit), 100)),
        },
    )
    return rows or []


def mark_notification_read(access_token: str, user_id: str, notification_id: str) -> Dict[str, Any]:
    client = get_user_client(access_token)
    updated = client.update(
        "notifications",
        match={"id": f"eq.{notification_id}", "user_id": f"eq.{user_id}"},
        payload={"read_at": _utcnow().isoformat()},
    )
    return updated[0] if isinstance(updated, list) and updated else {"id": notification_id}
