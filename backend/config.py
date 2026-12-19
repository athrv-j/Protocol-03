"""Centralized backend environment configuration (Phase 7B+).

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
SUPABASE_JWT_SECRET: str = os.getenv("SUPABASE_JWT_SECRET", "").strip()
DATABASE_URL: str = os.getenv("DATABASE_URL", "").strip()

FRONTEND_URL: str = os.getenv("FRONTEND_URL", "http://localhost:5173").strip().rstrip("/")
_RAW_CORS: str = os.getenv(
    "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
).strip()
CORS_ORIGINS: list[str] = [o.strip() for o in _RAW_CORS.split(",") if o.strip()]

RATE_LIMIT_PER_MIN: int = max(1, int(os.getenv("RATE_LIMIT_PER_MIN", "30") or "30"))
INVITE_EXPIRY_DAYS: int = max(1, int(os.getenv("FAMILY_INVITE_EXPIRY_DAYS", "7") or "7"))

# Optional SMTP settings for sending family invitations to existing registered users
SMTP_HOST: str = os.getenv("SMTP_HOST", "").strip()
SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587") or "587")
SMTP_USER: str = os.getenv("SMTP_USER", "").strip()
SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "").strip()
SMTP_FROM_EMAIL: str = os.getenv("SMTP_FROM_EMAIL", "").strip()
SMTP_USE_TLS: bool = os.getenv("SMTP_USE_TLS", "true").strip().lower() not in ("0", "false", "no")


def is_supabase_configured() -> bool:
    """Return True when Supabase URL and at least one API key are set."""
    return bool(SUPABASE_URL and (SUPABASE_PUBLISHABLE_KEY or SUPABASE_SECRET_KEY))


def is_supabase_admin_configured() -> bool:
    """Return True when server-only Supabase secret key is set."""
    return bool(SUPABASE_URL and SUPABASE_SECRET_KEY)


def is_supabase_user_rls_configured() -> bool:
    """Return True when Supabase publishable key is available for user-scoped RLS calls."""
    return bool(SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY)


def is_smtp_configured() -> bool:
    """Return True when SMTP email delivery is configured."""
    return bool(SMTP_HOST and SMTP_FROM_EMAIL)
