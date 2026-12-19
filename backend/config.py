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
_RAW_CORS: str = os.getenv(
    "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
).strip()
CORS_ORIGINS: list[str] = [o.strip() for o in _RAW_CORS.split(",") if o.strip()]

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
