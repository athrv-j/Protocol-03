import asyncio
import json
import os
from typing import Any, Dict, Optional

from dotenv import load_dotenv

load_dotenv()


class AIProviderError(Exception):
    """Structured, truthful error raised when an AI provider request or response fails."""

    def __init__(self, message: str, status_code: int = 502, code: str = "ai_provider_error"):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


def _parse_float_env(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
        return val if val > 0 else default
    except ValueError:
        return default


def _parse_int_env(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


def get_analysis_config() -> Dict[str, Any]:
    """Read provider and parallel execution settings from environment variables."""
    return {
        "model": os.getenv("GROQ_MODEL", "openai/gpt-oss-120b").strip(),
        "analyst_timeout": _parse_float_env("ANALYST_TIMEOUT", 25.0),
        "analysis_timeout": _parse_float_env("ANALYSIS_TIMEOUT", 60.0),
        "max_concurrent_analysts": _parse_int_env("MAX_CONCURRENT_ANALYSTS", 2),
    }


def _extract_json_dict(raw_content: Any) -> Dict[str, Any]:
    if not raw_content or not isinstance(raw_content, str):
        raise AIProviderError(
            "Groq API returned no JSON text content.",
            status_code=502,
            code="empty_model_content",
        )

    text = raw_content.strip()
    if text.startswith("```"):
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            text = text[start : end + 1]

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AIProviderError(
            "Groq API returned malformed JSON.",
            status_code=502,
            code="malformed_json",
        ) from exc

    if not isinstance(parsed, dict):
        raise AIProviderError(
            "Groq API JSON response must be an object.",
            status_code=502,
            code="invalid_json_type",
        )

    return parsed


class GroqProvider:
    """Groq API provider supporting both sync and pooled async structured JSON generation."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        timeout: Optional[float] = None,
        max_retries: int = 2,
    ):
        cfg = get_analysis_config()
        self.api_key = (api_key if api_key is not None else os.getenv("GROQ_API_KEY", "")).strip()
        self.model = (model if model is not None else cfg["model"]).strip()
        self.timeout = timeout if timeout is not None else cfg["analyst_timeout"]
        self.max_retries = max(0, min(max_retries, 3))
        self._sync_client = None
        self._async_client = None

    def _validate_config(self):
        if not self.api_key:
            raise AIProviderError(
                "GROQ_API_KEY is missing or empty. Set GROQ_API_KEY in backend/.env.",
                status_code=503,
                code="missing_api_key",
            )
        if not self.model:
            raise AIProviderError(
                "GROQ_MODEL is missing or empty. Set GROQ_MODEL in backend/.env.",
                status_code=503,
                code="missing_model",
            )

    def _get_client(self):
        self._validate_config()
        if self._sync_client is not None:
            return self._sync_client
        try:
            from groq import Groq
        except ImportError as exc:
            raise AIProviderError(
                "The 'groq' Python SDK is not installed. Run: pip install -r requirements.txt",
                status_code=500,
                code="sdk_not_installed",
            ) from exc
        self._sync_client = Groq(api_key=self.api_key, timeout=self.timeout, max_retries=0)
        return self._sync_client

    def _get_async_client(self):
        self._validate_config()
        if self._async_client is not None:
            return self._async_client
        try:
            from groq import AsyncGroq
        except ImportError as exc:
            raise AIProviderError(
                "The 'groq' Python SDK is not installed. Run: pip install -r requirements.txt",
                status_code=500,
                code="sdk_not_installed",
            ) from exc
        self._async_client = AsyncGroq(api_key=self.api_key, timeout=self.timeout, max_retries=0)
        return self._async_client

    def _map_sdk_error(self, exc: Exception) -> AIProviderError:
        try:
            from groq import (
                APIConnectionError,
                APIStatusError,
                APITimeoutError,
                AuthenticationError,
                RateLimitError,
            )
        except ImportError:
            AuthenticationError = RateLimitError = APITimeoutError = APIConnectionError = APIStatusError = ()

        if isinstance(exc, AIProviderError):
            return exc
        if isinstance(exc, AuthenticationError):
            return AIProviderError(
                "Groq API authentication failed. Verify GROQ_API_KEY.",
                status_code=401,
                code="authentication_failed",
            )
        if isinstance(exc, RateLimitError):
            return AIProviderError(
                "Groq API rate limit reached. Please retry shortly.",
                status_code=429,
                code="rate_limit_exceeded",
            )
        if isinstance(exc, APITimeoutError):
            return AIProviderError(
                "Groq API request timed out. Please retry.",
                status_code=504,
                code="provider_timeout",
            )
        if isinstance(exc, APIConnectionError):
            return AIProviderError(
                "Network error communicating with Groq API.",
                status_code=502,
                code="network_error",
            )
        if isinstance(exc, APIStatusError):
            status = getattr(exc, "status_code", 502) or 502
            return AIProviderError(
                f"Groq API returned status {status}.",
                status_code=status if 400 <= status < 600 else 502,
                code="provider_status_error",
            )
        return AIProviderError(
            f"Unexpected error calling Groq API: {type(exc).__name__}",
            status_code=502,
            code="provider_unexpected_error",
        )

    def generate_json(self, prompt: str, system_prompt: Optional[str] = None) -> Dict[str, Any]:
        """Call Groq chat completions synchronously with JSON object output and retry on transient network/rate errors."""
        import time as _time

        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        last_err: Optional[AIProviderError] = None
        for attempt in range(self.max_retries + 1):
            client = self._get_client()
            try:
                response = client.chat.completions.create(
                    model=self.model,
                    messages=messages,
                    response_format={"type": "json_object"},
                    temperature=0.1,
                )
                choices = getattr(response, "choices", None)
                if not choices or not getattr(choices[0], "message", None):
                    raise AIProviderError(
                        "Groq API returned an empty or invalid response structure.",
                        status_code=502,
                        code="invalid_model_response",
                    )
                return _extract_json_dict(getattr(choices[0].message, "content", None))
            except Exception as exc:
                mapped = self._map_sdk_error(exc)
                last_err = mapped
                if mapped.code == "network_error":
                    # Reset stale pooled HTTP client on connection drops
                    self._sync_client = None
                retryable = mapped.code in ("network_error", "rate_limit_exceeded", "provider_timeout") or (
                    mapped.status_code in (429, 500, 502, 503, 504)
                    and mapped.code
                    not in (
                        "missing_api_key",
                        "missing_model",
                        "malformed_json",
                        "invalid_json_type",
                        "empty_model_content",
                        "invalid_model_response",
                    )
                )
                if retryable and attempt < self.max_retries:
                    _time.sleep(0.8 * (attempt + 1))
                    continue
                raise mapped from exc

        raise last_err or AIProviderError("Groq request failed.", status_code=502, code="provider_error")

    async def generate_json_async(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Call Groq asynchronously with JSON object output and bounded retries for 429/5xx/network drops."""
        req_timeout = timeout if timeout is not None else self.timeout
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        last_err: Optional[AIProviderError] = None
        for attempt in range(self.max_retries + 1):
            client = self._get_async_client()
            try:
                response = await asyncio.wait_for(
                    client.chat.completions.create(
                        model=self.model,
                        messages=messages,
                        response_format={"type": "json_object"},
                        temperature=0.1,
                    ),
                    timeout=req_timeout,
                )
                choices = getattr(response, "choices", None)
                if not choices or not getattr(choices[0], "message", None):
                    raise AIProviderError(
                        "Groq API returned an empty or invalid response structure.",
                        status_code=502,
                        code="invalid_model_response",
                    )
                return _extract_json_dict(getattr(choices[0].message, "content", None))
            except asyncio.TimeoutError:
                last_err = AIProviderError(
                    "Analyst request timed out.",
                    status_code=504,
                    code="provider_timeout",
                )
                break
            except Exception as exc:
                mapped = self._map_sdk_error(exc)
                last_err = mapped
                if mapped.code == "network_error":
                    # Reset stale pooled HTTP client on connection drops
                    self._async_client = None
                retryable = mapped.code in ("network_error", "rate_limit_exceeded") or (
                    mapped.status_code in (429, 500, 502, 503, 504)
                    and mapped.code
                    not in (
                        "missing_api_key",
                        "missing_model",
                        "malformed_json",
                        "invalid_json_type",
                        "empty_model_content",
                        "invalid_model_response",
                        "provider_timeout",
                    )
                )
                if retryable and attempt < self.max_retries:
                    await asyncio.sleep(1.2 * (attempt + 1))
                    continue
                raise mapped from exc

        raise last_err or AIProviderError("Analyst request failed.", status_code=502, code="provider_error")


_SHARED_PROVIDER: Optional[GroqProvider] = None


def get_ai_provider() -> GroqProvider:
    """Return a shared, reusable AI provider instance (avoids re-initializing clients per analyst)."""
    global _SHARED_PROVIDER
    env_key = os.getenv("GROQ_API_KEY", "").strip()
    env_model = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b").strip()
    if (
        _SHARED_PROVIDER is None
        or _SHARED_PROVIDER.api_key != env_key
        or _SHARED_PROVIDER.model != env_model
    ):
        _SHARED_PROVIDER = GroqProvider()
    return _SHARED_PROVIDER
