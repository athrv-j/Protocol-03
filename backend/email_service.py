"""Transactional Email Helper for Family Invitations (Phase 7D).

- Uses SMTP when SMTP_HOST and SMTP_FROM_EMAIL are configured.
- Never fabricates email delivery: reports SMTP_NOT_CONFIGURED honestly.
- Never logs passwords, tokens, or invitation links in plaintext.
"""
from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Dict

import config


def send_family_invitation_email(
    recipient_email: str,
    family_name: str,
    inviter_name: str,
    invite_url: str,
    expires_at_iso: str,
) -> Dict[str, object]:
    """Send a family invitation email via configured SMTP server."""
    if not config.is_smtp_configured():
        return {
            "email_sent": False,
            "email_status": "SMTP_NOT_CONFIGURED",
            "message": (
                "Invitation saved in database. SMTP is not configured, so share the "
                "invitation link manually or configure SMTP_* environment variables."
            ),
        }

    msg = EmailMessage()
    msg["Subject"] = f"RAKSHAK Family Shield invitation to join {family_name}"
    msg["From"] = config.SMTP_FROM_EMAIL
    msg["To"] = recipient_email

    plain_body = (
        f"Hello,\n\n"
        f"{inviter_name} has invited you to join the family protection group "
        f"\"{family_name}\" on RAKSHAK.\n\n"
        f"Open this secure link to sign in or create an account, review the invitation, "
        f"and explicitly accept or decline:\n"
        f"{invite_url}\n\n"
        f"This invitation expires at: {expires_at_iso}\n\n"
        f"Privacy note: Joining is optional and you control whether to share future "
        f"scam analysis summaries, sanitized alerts, or full message text.\n"
        f"If you did not expect this invitation, you can safely ignore this email.\n"
    )
    msg.set_content(plain_body)

    try:
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=12) as server:
            if config.SMTP_USE_TLS:
                server.starttls()
            if config.SMTP_USER and config.SMTP_PASSWORD:
                server.login(config.SMTP_USER, config.SMTP_PASSWORD)
            server.send_message(msg)
        return {
            "email_sent": True,
            "email_status": "SENT",
            "message": "Invitation email sent successfully.",
        }
    except Exception:
        return {
            "email_sent": False,
            "email_status": "SMTP_ERROR",
            "message": "Invitation saved, but email delivery failed. Check SMTP settings.",
        }
