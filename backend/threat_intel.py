"""Advanced Threat Intelligence Layer (Phase 5).

Capabilities:
- Safe URL validation & normalization (never visits URLs, never downloads files).
- Optional Google Safe Browsing API v4 lookup (via GOOGLE_SAFE_BROWSING_API_KEY).
- Optional VirusTotal API v3 URL lookup (via VIRUSTOTAL_API_KEY, read-only lookup).
- In-memory TTL caching, strict timeouts, rate-limit (429) and error handling.
- Honest Phone & UPI format validation ONLY — never invents reputation DBs or transmits
  personal phone numbers / UPI handles to external services.
- Sensitive data redaction helper for safe logging.
- Provider availability summary (never exposes key values).
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

ThreatStatus = Literal["MALICIOUS", "SUSPICIOUS", "NO_THREAT_FOUND", "UNVERIFIED", "UNAVAILABLE"]

DEFAULT_INTEL_TIMEOUT = 5.0
INTEL_CACHE_TTL_SECONDS = 1800  # 30 minutes
MAX_INTEL_RESPONSE_BYTES = 128 * 1024  # 128 KB

_CACHE_LOCK = threading.Lock()
_URL_CACHE: Dict[str, tuple[float, Dict[str, Any]]] = {}


def clear_intel_cache() -> None:
    with _CACHE_LOCK:
        _URL_CACHE.clear()


# ── Models ────────────────────────────────────────────────────────────────────


class URLThreatResult(BaseModel):
    original_value: str
    normalized_url: Optional[str] = None
    status: ThreatStatus = "UNAVAILABLE"
    provider: str = "NONE"
    providers_checked: List[str] = Field(default_factory=list)
    providers_unavailable: List[str] = Field(default_factory=list)
    threat_types: List[str] = Field(default_factory=list)
    checked_at: Optional[str] = None
    explanation: str = ""
    cached: bool = False


class IdentifierIntelResult(BaseModel):
    indicator_type: Literal["phone", "upi_id"]
    extracted_value: str
    format_valid: bool
    public_info: str
    verification_status: Literal["UNVERIFIED"] = "UNVERIFIED"
    external_check_performed: bool = False
    explanation: str


class ThreatIntelReport(BaseModel):
    overall_status: Literal["COMPLETE", "PARTIAL", "UNAVAILABLE"] = "UNAVAILABLE"
    urls: List[URLThreatResult] = Field(default_factory=list)
    phones: List[IdentifierIntelResult] = Field(default_factory=list)
    upis: List[IdentifierIntelResult] = Field(default_factory=list)
    provider_availability: Dict[str, str] = Field(default_factory=dict)
    disclaimer: str = (
        "NO_THREAT_FOUND does not mean a URL is guaranteed safe. "
        "Phone numbers and UPI IDs are format-checked locally only and are not sent to external services."
    )


# ── Sensitive Data Redaction ──────────────────────────────────────────────────


def redact_sensitive_text(text: str) -> str:
    """Redact API keys, bearer tokens, and OTP-like secrets before logging."""
    if not text:
        return ""
    redacted = re.sub(r"\bgsk_[A-Za-z0-9_\-]{10,}\b", "[REDACTED_GROQ_KEY]", text)
    redacted = re.sub(r"\bAIza[A-Za-z0-9_\-]{20,}\b", "[REDACTED_API_KEY]", redacted)
    redacted = re.sub(r"\bsk-[A-Za-z0-9_\-]{16,}\b", "[REDACTED_API_KEY]", redacted)
    redacted = re.sub(r"(?i)bearer\s+[A-Za-z0-9._\-]{12,}", "Bearer [REDACTED_TOKEN]", redacted)
    redacted = re.sub(r"(?i)(otp|pin|password|passcode)\s*[:=\-]?\s*\d{4,8}", r"\1 [REDACTED]", redacted)
    return redacted


# ── Safe URL Validation & Normalization ───────────────────────────────────────


def normalize_and_validate_url(raw_url: str) -> Optional[str]:
    """Safely validate and normalize an HTTP/HTTPS URL without making any network request."""
    if not raw_url or not isinstance(raw_url, str):
        return None
    candidate = raw_url.strip()
    if not candidate or len(candidate) > 2048 or any(ord(c) < 32 for c in candidate):
        return None
    if re.match(r"^(javascript|data|file|ftp|vbscript):", candidate, re.IGNORECASE):
        return None
    if not re.match(r"^https?://", candidate, re.IGNORECASE):
        candidate = "https://" + candidate

    try:
        parsed = urllib.parse.urlparse(candidate)
    except ValueError:
        return None

    if parsed.scheme.lower() not in ("http", "https"):
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host or "." not in host:
        return None
    if host in ("localhost", "localhost.localdomain"):
        return None
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return None
    except ValueError:
        pass

    netloc = host if parsed.port is None else f"{host}:{parsed.port}"
    return urllib.parse.urlunparse((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.params, parsed.query, ""))


# ── Provider Availability ─────────────────────────────────────────────────────


def get_provider_availability() -> Dict[str, str]:
    """Report configuration status of external providers honestly (never prints key values)."""
    return {
        "groq_ai": "CONFIGURED" if bool(os.getenv("GROQ_API_KEY", "").strip()) else "NOT_CONFIGURED",
        "google_safe_browsing": (
            "CONFIGURED" if bool(os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()) else "NOT_CONFIGURED"
        ),
        "virustotal": "CONFIGURED" if bool(os.getenv("VIRUSTOTAL_API_KEY", "").strip()) else "NOT_CONFIGURED",
        "sebi_local_registry": "AVAILABLE_LOCAL_SNAPSHOT",
    }


# ── External Provider Checks (Only Run When Keys Are Configured) ──────────────


def _check_google_safe_browsing(url: str, api_key: str, timeout: float = DEFAULT_INTEL_TIMEOUT) -> Dict[str, Any]:
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={urllib.parse.quote(api_key)}"
    body = json.dumps(
        {
            "client": {"clientId": "rakshak", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(MAX_INTEL_RESPONSE_BYTES)
    data = json.loads(raw.decode("utf-8", errors="ignore") or "{}")
    matches = data.get("matches") or []
    if matches:
        threat_types = sorted({str(m.get("threatType", "UNKNOWN")) for m in matches if isinstance(m, dict)})
        return {"status": "MALICIOUS", "threat_types": threat_types}
    return {"status": "NO_THREAT_FOUND", "threat_types": []}


def _check_virustotal(url: str, api_key: str, timeout: float = DEFAULT_INTEL_TIMEOUT) -> Dict[str, Any]:
    # Read-only lookup using base64url(url) — never uploads private files or submits new scans
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    req = urllib.request.Request(endpoint, headers={"x-apikey": api_key}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(MAX_INTEL_RESPONSE_BYTES)
    data = json.loads(raw.decode("utf-8", errors="ignore") or "{}")
    stats = (
        (data.get("data") or {}).get("attributes", {}).get("last_analysis_stats") or {}
    )
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    if malicious > 0:
        return {"status": "MALICIOUS", "threat_types": [f"vt_malicious:{malicious}"]}
    if suspicious > 0:
        return {"status": "SUSPICIOUS", "threat_types": [f"vt_suspicious:{suspicious}"]}
    return {"status": "NO_THREAT_FOUND", "threat_types": []}


def check_url_reputation(raw_url: str, timeout: float = DEFAULT_INTEL_TIMEOUT) -> URLThreatResult:
    """Validate URL safely and check configured threat-intelligence providers with caching."""
    normalized = normalize_and_validate_url(raw_url)
    if not normalized:
        return URLThreatResult(
            original_value=str(raw_url),
            normalized_url=None,
            status="UNVERIFIED",
            provider="VALIDATION",
            explanation="Invalid or unsupported URL format (or private/local address); external lookup skipped.",
        )

    now = time.time()
    with _CACHE_LOCK:
        cached = _URL_CACHE.get(normalized)
        if cached and cached[0] > now:
            data = dict(cached[1])
            data["original_value"] = str(raw_url)
            data["cached"] = True
            return URLThreatResult(**data)

    gsb_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

    if not gsb_key and not vt_key:
        return URLThreatResult(
            original_value=str(raw_url),
            normalized_url=normalized,
            status="UNAVAILABLE",
            provider="NONE",
            providers_checked=[],
            providers_unavailable=["google_safe_browsing:not_configured", "virustotal:not_configured"],
            explanation=(
                "No URL threat-intelligence API credentials configured "
                "(GOOGLE_SAFE_BROWSING_API_KEY / VIRUSTOTAL_API_KEY). URL was NOT visited or fabricated as safe."
            ),
        )

    checked: List[str] = []
    unavailable: List[str] = []
    threat_types: List[str] = []
    statuses: List[ThreatStatus] = []

    providers = []
    if gsb_key:
        providers.append(("google_safe_browsing", lambda: _check_google_safe_browsing(normalized, gsb_key, timeout)))
    else:
        unavailable.append("google_safe_browsing:not_configured")

    if vt_key:
        providers.append(("virustotal", lambda: _check_virustotal(normalized, vt_key, timeout)))
    else:
        unavailable.append("virustotal:not_configured")

    for name, fn in providers:
        try:
            res = fn()
            checked.append(name)
            statuses.append(res["status"])
            threat_types.extend(res.get("threat_types", []))
        except urllib.error.HTTPError as exc:
            if exc.code == 404 and name == "virustotal":
                checked.append(name)
                statuses.append("UNVERIFIED")
            elif exc.code == 429:
                unavailable.append(f"{name}:rate_limited")
            else:
                unavailable.append(f"{name}:http_{exc.code}")
        except (TimeoutError, urllib.error.URLError):
            unavailable.append(f"{name}:timeout_or_unreachable")
        except Exception:
            unavailable.append(f"{name}:provider_error")

    if "MALICIOUS" in statuses:
        final_status: ThreatStatus = "MALICIOUS"
        explanation = "One or more authoritative URL threat-intelligence providers flagged this URL as malicious."
    elif "SUSPICIOUS" in statuses:
        final_status = "SUSPICIOUS"
        explanation = "An external threat-intelligence provider flagged this URL as suspicious."
    elif "NO_THREAT_FOUND" in statuses:
        final_status = "NO_THREAT_FOUND"
        explanation = "No threat was found in checked providers. This does NOT guarantee the URL is safe."
    elif "UNVERIFIED" in statuses:
        final_status = "UNVERIFIED"
        explanation = "URL had no prior reputation record in the checked provider(s)."
    else:
        final_status = "UNAVAILABLE"
        explanation = "Configured URL threat-intelligence provider(s) could not be reached."

    checked_at = datetime.now(timezone.utc).isoformat()
    result = URLThreatResult(
        original_value=str(raw_url),
        normalized_url=normalized,
        status=final_status,
        provider=",".join(checked) if checked else "NONE",
        providers_checked=checked,
        providers_unavailable=unavailable,
        threat_types=sorted(set(threat_types)),
        checked_at=checked_at if checked else None,
        explanation=explanation,
        cached=False,
    )

    if checked:
        with _CACHE_LOCK:
            _URL_CACHE[normalized] = (now + INTEL_CACHE_TTL_SECONDS, result.model_dump())

    return result


# ── Local-Only Phone & UPI Format Checks ──────────────────────────────────────


def inspect_phone_identifier(phone: str) -> IdentifierIntelResult:
    cleaned = re.sub(r"[\s\-()]+", "", str(phone or ""))
    valid = bool(re.match(r"^(?:\+91|91)?[6-9]\d{9}$", cleaned))
    return IdentifierIntelResult(
        indicator_type="phone",
        extracted_value=str(phone),
        format_valid=valid,
        public_info=(
            "Matches standard Indian 10-digit mobile format."
            if valid
            else "Does not match standard Indian 10-digit mobile format."
        ),
        verification_status="UNVERIFIED",
        external_check_performed=False,
        explanation=(
            "Format checked locally only. RAKSHAK does not claim ownership or fraud reputation "
            "and does not send phone numbers to external services."
        ),
    )


def inspect_upi_identifier(upi: str) -> IdentifierIntelResult:
    cleaned = str(upi or "").strip()
    valid = bool(re.match(r"^[a-zA-Z0-9._\-]{2,256}@[a-zA-Z0-9.\-]{2,64}$", cleaned))
    handle = cleaned.split("@", 1)[1].lower() if "@" in cleaned else ""
    return IdentifierIntelResult(
        indicator_type="upi_id",
        extracted_value=cleaned,
        format_valid=valid,
        public_info=(
            f"Matches UPI VPA format (PSP suffix: @{handle})."
            if valid
            else "Does not match standard UPI VPA format."
        ),
        verification_status="UNVERIFIED",
        external_check_performed=False,
        explanation=(
            "Format checked locally only. No external UPI reputation registry is queried, "
            "so legitimacy is unverified."
        ),
    )


def build_threat_intel_report(entities: Dict[str, List[str]]) -> ThreatIntelReport:
    """Build complete Phase 5 threat-intelligence report for extracted entities."""
    urls = list(dict.fromkeys(entities.get("urls") or []))
    phones = list(dict.fromkeys(entities.get("phone_numbers") or []))
    upis = list(dict.fromkeys(entities.get("upi_ids") or []))

    url_results = [check_url_reputation(u) for u in urls[:10]]
    phone_results = [inspect_phone_identifier(p) for p in phones[:10]]
    upi_results = [inspect_upi_identifier(u) for u in upis[:10]]

    availability = get_provider_availability()
    has_any_url_provider = (
        availability["google_safe_browsing"] == "CONFIGURED" or availability["virustotal"] == "CONFIGURED"
    )
    if url_results:
        checked_urls = sum(1 for u in url_results if u.providers_checked)
        if checked_urls == len(url_results):
            overall: Literal["COMPLETE", "PARTIAL", "UNAVAILABLE"] = "COMPLETE"
        elif checked_urls > 0:
            overall = "PARTIAL"
        else:
            overall = "UNAVAILABLE"
    else:
        overall = "COMPLETE" if has_any_url_provider else "UNAVAILABLE"

    return ThreatIntelReport(
        overall_status=overall,
        urls=url_results,
        phones=phone_results,
        upis=upi_results,
        provider_availability=availability,
    )
