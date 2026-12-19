"""Supabase PostgREST Server Client Wrapper.

FastAPI acts as the single controlled interface to Supabase PostgreSQL:
- Privileged server-only access (`SUPABASE_SECRET_KEY`) stays exclusively in FastAPI.
- Never exposed to frontend code or browser bundles.
- Never logs keys or credentials.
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
    """Thin PostgREST HTTP client for server-side Supabase PostgreSQL access."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        bearer_token: str,
        timeout: float = 15.0,
    ):
        self.rest_url = f"{base_url.rstrip('/')}/rest/v1"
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

        status = resp.status_code
        if code == "23505":
            status = 409
        elif code == "42501":
            status = 403
        elif code == "P0002":
            status = 404
        elif code in ("22023", "22P02"):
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
        prefer_parts = ["return=representation" if returning else "return=minimal"]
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


def get_admin_client() -> PostgRESTClient:
    """Return server-only Supabase PostgreSQL client (never exposed to frontend)."""
    if not config.is_supabase_admin_configured():
        raise HTTPException(
            status_code=503,
            detail="Supabase database is not configured on the server (missing SUPABASE_URL or SUPABASE_SECRET_KEY).",
        )
    return PostgRESTClient(
        base_url=config.SUPABASE_URL,
        api_key=config.SUPABASE_SECRET_KEY,
        bearer_token=config.SUPABASE_SECRET_KEY,
    )


def get_public_client() -> PostgRESTClient:
    """Return anon/publishable PostgREST client for public reference tables only."""
    if not config.is_supabase_public_configured():
        raise HTTPException(
            status_code=503,
            detail="Supabase URL / publishable key is not configured on the server.",
        )
    return PostgRESTClient(
        base_url=config.SUPABASE_URL,
        api_key=config.SUPABASE_PUBLISHABLE_KEY,
        bearer_token=config.SUPABASE_PUBLISHABLE_KEY,
    )
