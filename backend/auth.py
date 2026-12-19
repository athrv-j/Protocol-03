"""Independent Supabase JWT Authentication for FastAPI (Phase 7B).

Security guarantees:
- Verifies JWT signatures via Supabase JWKS (ES256/RS256) with TTL caching.
- Supports legacy HS256 ONLY if SUPABASE_JWT_SECRET is explicitly configured.
- Validates issuer (`${SUPABASE_URL}/auth/v1`), audience (`authenticated`), and expiration (`exp`).
- Derives user UUID strictly from verified JWT `sub` claim.
- Never trusts client-supplied `user_id` or `family_id`.
- Never logs access tokens.
"""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, Optional

import httpx
import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

import config

_JWKS_CACHE_TTL_SECONDS = 3600
_JWKS_LOCK = threading.Lock()
_JWKS_CACHE: Dict[str, Any] = {"expires_at": 0.0, "keys": {}}

_bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedUser:
    """Verified identity extracted strictly from a validated Supabase access token."""

    user_id: str
    email: Optional[str]
    role: str
    access_token: str
    aal: Optional[str] = None


def _expected_issuer() -> str:
    return f"{config.SUPABASE_URL}/auth/v1"


def _fetch_jwks(force_refresh: bool = False) -> Dict[str, Any]:
    if not config.SUPABASE_URL:
        raise HTTPException(
            status_code=503,
            detail="Supabase authentication is not configured on the server.",
        )

    now = time.time()
    with _JWKS_LOCK:
        if not force_refresh and _JWKS_CACHE["expires_at"] > now and _JWKS_CACHE["keys"]:
            return _JWKS_CACHE["keys"]

    jwks_url = f"{config.SUPABASE_URL}/auth/v1/.well-known/jwks.json"
    try:
        resp = httpx.get(jwks_url, timeout=8.0)
        resp.raise_for_status()
        payload = resp.json()
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Unable to retrieve Supabase signing keys for token verification.",
        )

    keys_by_kid: Dict[str, Any] = {}
    for jwk in payload.get("keys", []):
        kid = jwk.get("kid")
        kty = jwk.get("kty")
        if not kid or not kty:
            continue
        try:
            if kty == "EC":
                keys_by_kid[kid] = jwt.algorithms.ECAlgorithm.from_jwk(jwk)
            elif kty == "RSA":
                keys_by_kid[kid] = jwt.algorithms.RSAAlgorithm.from_jwk(jwk)
            elif kty == "OKP":
                keys_by_kid[kid] = jwt.algorithms.OKPAlgorithm.from_jwk(jwk)
        except Exception:
            continue

    with _JWKS_LOCK:
        _JWKS_CACHE["keys"] = keys_by_kid
        _JWKS_CACHE["expires_at"] = now + _JWKS_CACHE_TTL_SECONDS
    return keys_by_kid


def clear_jwks_cache() -> None:
    """Clear cached JWKS keys (useful for tests or key rotation)."""
    with _JWKS_LOCK:
        _JWKS_CACHE["keys"] = {}
        _JWKS_CACHE["expires_at"] = 0.0


def verify_supabase_token(token: str) -> AuthenticatedUser:
    """Independently verify a Supabase access JWT and return AuthenticatedUser."""
    if not token or len(token) < 20:
        raise HTTPException(status_code=401, detail="Missing or malformed access token.")

    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid access token format.")

    alg = str(header.get("alg", "")).upper()
    kid = header.get("kid")
    issuer = _expected_issuer() if config.SUPABASE_URL else None

    if alg in ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EDDSA"):
        keys = _fetch_jwks(force_refresh=False)
        signing_key = keys.get(kid) if kid else None
        if signing_key is None:
            # Handle key rotation once
            keys = _fetch_jwks(force_refresh=True)
            signing_key = keys.get(kid) if kid else None
        if signing_key is None:
            raise HTTPException(status_code=401, detail="Unknown token signing key.")
        decode_key = signing_key
        allowed_algs = [alg]
    elif alg == "HS256":
        if not config.SUPABASE_JWT_SECRET:
            raise HTTPException(
                status_code=503,
                detail="HS256 token received, but SUPABASE_JWT_SECRET is not configured.",
            )
        decode_key = config.SUPABASE_JWT_SECRET
        allowed_algs = ["HS256"]
    else:
        raise HTTPException(status_code=401, detail="Unsupported token signing algorithm.")

    try:
        options = {
            "require": ["exp", "sub"],
            "verify_aud": True,
            "verify_iss": bool(issuer),
        }
        claims = jwt.decode(
            token,
            decode_key,
            algorithms=allowed_algs,
            audience="authenticated",
            issuer=issuer,
            options=options,
            leeway=15,
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Session expired. Please sign in again.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid or unauthorized access token.")

    sub = claims.get("sub", "")
    try:
        canonical_uid = str(uuid.UUID(str(sub)))
    except Exception:
        raise HTTPException(status_code=401, detail="Token subject is not a valid user UUID.")

    email = claims.get("email")
    role = str(claims.get("role", "authenticated"))
    if role not in ("authenticated", "service_role"):
        raise HTTPException(status_code=403, detail="Unauthorized token role.")

    return AuthenticatedUser(
        user_id=canonical_uid,
        email=str(email).strip().lower() if email else None,
        role=role,
        access_token=token,
        aal=claims.get("aal"),
    )


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
) -> AuthenticatedUser:
    """FastAPI dependency enforcing a valid authenticated Supabase JWT."""
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Authentication required.")
    return verify_supabase_token(credentials.credentials)


def get_optional_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
) -> Optional[AuthenticatedUser]:
    """FastAPI dependency returning AuthenticatedUser when a Bearer token is supplied.

    If a token IS present but invalid/expired, raises 401 rather than silently downgrading.
    """
    if not credentials:
        auth_header = request.headers.get("authorization", "")
        if auth_header:
            raise HTTPException(status_code=401, detail="Malformed Authorization header.")
        return None
    if credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Bearer authentication scheme required.")
    return verify_supabase_token(credentials.credentials)
