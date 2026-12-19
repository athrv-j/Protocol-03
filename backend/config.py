"""Centralized backend environment configuration.

Keeps Supabase PostgreSQL credentials strictly on the server.
Never hardcodes credentials. Never prints or logs secret values.
"""
from __future__ import annotations

import os
from dotenv import load_dotenv

load_dotenv()

SUPABASE_URL: str = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_PUBLISHABLE_KEY: str = (
    os.getenv("SUPABASE_PUBLISHABLE_KEY", "").strip()
    or os.getenv("SUPABASE_ANON_KEY", "").strip()
)
SUPABASE_SECRET_KEY: str = (
    os.getenv("SUPABASE_SECRET_KEY", "").strip()
    or os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
)
DATABASE_URL: str = os.getenv("DATABASE_URL", "").strip()

FRONTEND_URL: str = os.getenv("FRONTEND_URL", "http://localhost:5173").strip().rstrip("/")
_DEFAULT_ALLOWED_ORIGINS: list[str] = [
    "https://protocol-03.vercel.app",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]


def _build_cors_origins() -> list[str]:
    """Parse explicit allowed origins (no wildcards), strip trailing slashes, merge FRONTEND_URL."""
    raw = os.getenv("CORS_ORIGINS", "").strip()
    candidates: list[str] = []
    if raw:
        candidates.extend(raw.split(","))
    if FRONTEND_URL:
        candidates.append(FRONTEND_URL)
    candidates.extend(_DEFAULT_ALLOWED_ORIGINS)

    seen: set[str] = set()
    origins: list[str] = []
    for item in candidates:
        cleaned = item.strip().rstrip("/")
        if not cleaned or cleaned == "*" or cleaned in seen:
            continue
        seen.add(cleaned)
        origins.append(cleaned)
    return origins


CORS_ORIGINS: list[str] = _build_cors_origins()

RATE_LIMIT_PER_MIN: int = max(1, int(os.getenv("RATE_LIMIT_PER_MIN", "30") or "30"))


def is_supabase_configured() -> bool:
    """Return True when Supabase URL and at least one API key are set."""
    return bool(SUPABASE_URL and (SUPABASE_SECRET_KEY or SUPABASE_PUBLISHABLE_KEY))


def is_supabase_admin_configured() -> bool:
    """Return True when server-only Supabase secret key is set for backend DB access."""
    return bool(SUPABASE_URL and SUPABASE_SECRET_KEY)


def is_supabase_public_configured() -> bool:
    """Return True when Supabase publishable key is configured (for public read tables)."""
    return bool(SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY)
