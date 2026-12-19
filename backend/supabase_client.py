"""Supabase PostgREST & Auth Admin Client Wrapper (Phase 7B).

Design guarantees:
- User-scoped operations send `apikey: SUPABASE_PUBLISHABLE_KEY` +
  `Authorization: Bearer <user_jwt>` so PostgreSQL Row Level Security (RLS)
  is strictly enforced on every query.
- Server-only admin client sends `SUPABASE_SECRET_KEY` and is reserved ONLY
  for trusted administrative tasks (e.g., Auth inviteUserByEmail for new users,
  email lookup, aggregate counts, legacy unowned reads, and migration).
- Never logs keys or access tokens.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

import httpx
from fastapi import HTTPException

import config


class SupabaseError(Exception):
    """Sanitized error from Supabase HTTP calls."""

    def __init__(self, status_code: int, message: str, code: Optional[str] = None):
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.code = code


class PostgRESTClient:
    """Thin PostgREST HTTP client preserving RLS for user JWTs."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        bearer_token: str,
        timeout: float = 15.0,
    ):
        self.rest_url = f"{base_url.rstrip('/')}/rest/v1"
        self.auth_url = f"{base_url.rstrip('/')}/auth/v1"
        self._headers = {
            "apikey": api_key,
            "Authorization": f"Bearer {bearer_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        self._timeout = timeout

    def _handle_response(self, resp: httpx.Response) -> Any:
        if 200 <= resp.status_code < 300:
            if resp.status_code == 204 or not resp.text.strip():
                return None
            return resp.json()

        code = None
        msg = f"Database request failed ({resp.status_code})."
        try:
            body = resp.json()
            if isinstance(body, dict):
                code = body.get("code")
                raw_msg = body.get("message") or body.get("error_description") or body.get("msg")
                if raw_msg:
                    msg = str(raw_msg)
        except Exception:
            pass

        # Translate common Postgres error codes cleanly
        status = resp.status_code
        if code == "23505":
            status = 409
        elif code == "42501":
            status = 403
        elif code == "P0002":
            status = 404
        elif code == "22023":
            status = 400
        elif code == "22P02":
            status = 400
        raise SupabaseError(status_code=status, message=msg, code=code)

    def select(
        self,
        table: str,
        params: Optional[Dict[str, str]] = None,
        single: bool = False,
        count: Optional[str] = None,
    ) -> Any:
        headers = dict(self._headers)
        if single:
            headers["Accept"] = "application/vnd.pgrst.object+json"
        if count:
            headers["Prefer"] = f"count={count}"
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.get(f"{self.rest_url}/{table}", headers=headers, params=params)
        if count:
            content_range = resp.headers.get("Content-Range", "")
            total = 0
            if "/" in content_range:
                tail = content_range.split("/")[-1]
                if tail.isdigit():
                    total = int(tail)
            if 200 <= resp.status_code < 300:
                return total
        if single and resp.status_code == 406:
            return None
        return self._handle_response(resp)

    def insert(
        self,
        table: str,
        payload: Dict[str, Any] | List[Dict[str, Any]],
        upsert: bool = False,
        on_conflict: Optional[str] = None,
        returning: bool = True,
    ) -> Any:
        headers = dict(self._headers)
        prefer_parts = []
        prefer_parts.append("return=representation" if returning else "return=minimal")
        if upsert:
            prefer_parts.append("resolution=merge-duplicates")
        headers["Prefer"] = ",".join(prefer_parts)
        params = {"on_conflict": on_conflict} if on_conflict else None
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.post(
                f"{self.rest_url}/{table}",
                headers=headers,
                params=params,
                json=payload,
            )
        return self._handle_response(resp)

    def update(
        self,
        table: str,
        match: Dict[str, str],
        payload: Dict[str, Any],
        returning: bool = True,
    ) -> Any:
        headers = dict(self._headers)
        headers["Prefer"] = "return=representation" if returning else "return=minimal"
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.patch(
                f"{self.rest_url}/{table}",
                headers=headers,
                params=match,
                json=payload,
            )
        return self._handle_response(resp)

    def delete(self, table: str, match: Dict[str, str], returning: bool = False) -> Any:
        headers = dict(self._headers)
        headers["Prefer"] = "return=representation" if returning else "return=minimal"
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.delete(
                f"{self.rest_url}/{table}",
                headers=headers,
                params=match,
            )
        return self._handle_response(resp)

    def rpc(self, function_name: str, args: Optional[Dict[str, Any]] = None) -> Any:
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.post(
                f"{self.rest_url}/rpc/{function_name}",
                headers=self._headers,
                json=args or {},
            )
        return self._handle_response(resp)


def get_user_client(access_token: str) -> PostgRESTClient:
    """Return a PostgREST client scoped to the authenticated user's JWT (RLS enforced)."""
    if not config.is_supabase_user_rls_configured():
        raise HTTPException(
            status_code=503,
            detail="Supabase publishable key / URL is not configured on the server.",
        )
    return PostgRESTClient(
        base_url=config.SUPABASE_URL,
        api_key=config.SUPABASE_PUBLISHABLE_KEY,
        bearer_token=access_token,
    )


def get_public_client() -> PostgRESTClient:
    """Return an unauthenticated anon/publishable client (RLS public-read policies only)."""
    if not config.is_supabase_user_rls_configured():
        raise HTTPException(
            status_code=503,
            detail="Supabase URL / publishable key is not configured on the server.",
        )
    return PostgRESTClient(
        base_url=config.SUPABASE_URL,
        api_key=config.SUPABASE_PUBLISHABLE_KEY,
        bearer_token=config.SUPABASE_PUBLISHABLE_KEY,
    )


def get_admin_client() -> PostgRESTClient:
    """Return a server-only privileged client.

    Use strictly for trusted backend operations AFTER authorizing the caller.
    """
    if not config.is_supabase_admin_configured():
        raise HTTPException(
            status_code=503,
            detail="Supabase secret key is not configured on the server.",
        )
    return PostgRESTClient(
        base_url=config.SUPABASE_URL,
        api_key=config.SUPABASE_SECRET_KEY,
        bearer_token=config.SUPABASE_SECRET_KEY,
    )


def admin_find_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    """Lookup an auth.users record by exact email via Supabase Auth Admin API."""
    if not config.is_supabase_admin_configured():
        return None
    normalized = email.strip().lower()
    headers = {
        "apikey": config.SUPABASE_SECRET_KEY,
        "Authorization": f"Bearer {config.SUPABASE_SECRET_KEY}",
    }
    page = 1
    with httpx.Client(timeout=10.0) as client:
        while page <= 10:
            resp = client.get(
                f"{config.SUPABASE_URL}/auth/v1/admin/users",
                headers=headers,
                params={"page": str(page), "per_page": "200"},
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            users = data.get("users", []) if isinstance(data, dict) else []
            for user in users:
                if str(user.get("email", "")).strip().lower() == normalized:
                    return user
            if len(users) < 200:
                break
            page += 1
    return None


def admin_invite_user_by_email(email: str, redirect_to: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Invite a NEW user via Supabase Auth Admin API (server-only secret key)."""
    if not config.is_supabase_admin_configured():
        raise HTTPException(
            status_code=503,
            detail="SUPABASE_SECRET_KEY is required to invite new users by email.",
        )
    headers = {
        "apikey": config.SUPABASE_SECRET_KEY,
        "Authorization": f"Bearer {config.SUPABASE_SECRET_KEY}",
        "Content-Type": "application/json",
    }
    payload: Dict[str, Any] = {"email": email.strip().lower()}
    if data:
        payload["data"] = data
    with httpx.Client(timeout=12.0) as client:
        resp = client.post(
            f"{config.SUPABASE_URL}/auth/v1/invite",
            headers=headers,
            params={"redirect_to": redirect_to},
            json=payload,
        )
    if 200 <= resp.status_code < 300:
        return resp.json()
    try:
        err_msg = resp.json().get("msg") or resp.json().get("error_description") or "Invite failed"
    except Exception:
        err_msg = f"Supabase Auth invite failed ({resp.status_code})"
    raise SupabaseError(status_code=resp.status_code, message=str(err_msg))


def admin_get_user_email(user_id: str) -> Optional[str]:
    """Fetch a user's email server-side via Auth Admin API (never expose unnecessarily)."""
    if not config.is_supabase_admin_configured():
        return None
    headers = {
        "apikey": config.SUPABASE_SECRET_KEY,
        "Authorization": f"Bearer {config.SUPABASE_SECRET_KEY}",
    }
    with httpx.Client(timeout=8.0) as client:
        resp = client.get(
            f"{config.SUPABASE_URL}/auth/v1/admin/users/{user_id}",
            headers=headers,
        )
    if resp.status_code == 200:
        return resp.json().get("email")
    return None
