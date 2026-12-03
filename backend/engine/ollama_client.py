"""
SENTRA Local Ollama Client
==========================
Lightweight HTTP client for local Ollama inference (default qwen3:1.7b)
designed for 16 GB RAM CPU environments with single-concurrency locking,
disabled thinking mode by default, bounded context, and graceful degradation.
"""

import json
import logging
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import httpx
import config

logger = logging.getLogger("sentra.engine.ollama_client")

_ollama_semaphore: Optional[threading.Semaphore] = None
_semaphore_size: int = 0


def _get_semaphore() -> threading.Semaphore:
    global _ollama_semaphore, _semaphore_size
    limit = max(1, config.OLLAMA_MAX_CONCURRENT_REQUESTS)
    if _ollama_semaphore is None or _semaphore_size != limit:
        _ollama_semaphore = threading.Semaphore(limit)
        _semaphore_size = limit
    return _ollama_semaphore


class OllamaUnavailableError(RuntimeError):
    """Raised when the local Ollama service or configured model is unavailable or invalid."""
    pass


def check_ollama_available() -> Tuple[bool, str, List[str]]:
    """Check if local Ollama is reachable and whether the configured model is installed."""
    base_url = config.OLLAMA_BASE_URL
    if not base_url:
        return False, "Ollama base URL is not configured.", []
    try:
        resp = httpx.get(f"{base_url}/api/tags", timeout=3.0)
        if resp.status_code != 200:
            return False, f"Ollama returned HTTP {resp.status_code}", []
        data = resp.json()
        models = [m.get("name", "") for m in data.get("models", []) if m.get("name")]
        target_model = config.OLLAMA_MODEL
        if target_model and target_model not in models:
            # Also match base tag without :latest if applicable
            if not any(m == target_model or m.split(":")[0] == target_model for m in models):
                return False, f"Model '{target_model}' not found in Ollama ({', '.join(models) or 'none'})", models
        return True, f"Ready ({target_model})", models
    except httpx.ConnectError:
        return False, "Ollama service not reachable at configured endpoint.", []
    except httpx.TimeoutException:
        return False, "Ollama health check timed out.", []
    except Exception as exc:
        return False, f"Ollama check failed: {exc}", []


DEFAULT_ANALYSIS_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "explanation": {"type": "string"},
        "impact": {"type": "string"},
        "reason_for_priority": {"type": "string"},
        "evidence_sufficient": {"type": "boolean"},
        "missing_information": {"type": "string"},
        "human_review_needed": {"type": "boolean"},
        "can_resolve_from_existing_evidence": {"type": "boolean"},
        "remediation_ready": {"type": "boolean"},
        "decision": {
            "type": "string",
            "enum": [
                "RECOMMEND_REMEDIATION",
                "REVIEW_EXISTING_EVIDENCE",
                "REQUEST_HUMAN_REVIEW",
                "INSUFFICIENT_EVIDENCE",
            ],
        },
        "decision_reason": {"type": "string"},
        "remediation": {"type": "string"},
        "verification_guidance": {"type": "string"},
        "confidence": {"type": "number"},
    },
    "required": [
        "explanation",
        "impact",
        "reason_for_priority",
        "evidence_sufficient",
        "missing_information",
        "human_review_needed",
        "remediation_ready",
        "decision",
        "decision_reason",
        "remediation",
        "verification_guidance",
    ],
}


def generate_local_analysis(
    prompt: str,
    model_override: Optional[str] = None,
    response_schema: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Send a single bounded schema-constrained JSON inference request to Ollama.
    Returns dict with keys: text, model, prompt_tokens, eval_tokens, response_time_ms.
    """
    model_name = (model_override or config.OLLAMA_MODEL).strip()
    base_url = config.OLLAMA_BASE_URL
    if not base_url or not model_name:
        raise OllamaUnavailableError("Ollama is not configured.")

    payload = {
        "model": model_name,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are SENTRA AI, a defensive security assistant. "
                    "Use ONLY the provided scanner evidence. Return ONLY valid JSON matching the required schema."
                ),
            },
            {"role": "user", "content": prompt},
        ],
        "stream": False,
        "think": config.OLLAMA_THINK,
        "format": response_schema if response_schema is not None else DEFAULT_ANALYSIS_SCHEMA,
        "keep_alive": config.OLLAMA_KEEP_ALIVE,
        "options": {
            "num_ctx": config.OLLAMA_CONTEXT_LENGTH,
            "num_predict": 700,
            "temperature": 0.2,
        },
    }

    sem = _get_semaphore()
    t0 = time.perf_counter()
    with sem:
        try:
            resp = httpx.post(
                f"{base_url}/api/chat",
                json=payload,
                timeout=float(config.OLLAMA_TIMEOUT_SECONDS),
            )
        except httpx.ConnectError as exc:
            raise OllamaUnavailableError(f"Ollama service is not running at {base_url}.") from exc
        except httpx.TimeoutException as exc:
            raise OllamaUnavailableError(
                f"Ollama request timed out after {config.OLLAMA_TIMEOUT_SECONDS}s."
            ) from exc
        except Exception as exc:
            raise OllamaUnavailableError(f"Ollama request failed: {exc}") from exc

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    if resp.status_code == 404:
        raise OllamaUnavailableError(f"Ollama model '{model_name}' is not installed.")
    if resp.status_code != 200:
        raise OllamaUnavailableError(f"Ollama returned HTTP {resp.status_code}: {resp.text[:200]}")

    try:
        body = resp.json()
    except json.JSONDecodeError as exc:
        raise OllamaUnavailableError("Ollama returned non-JSON HTTP response.") from exc

    message_obj = body.get("message") or {}
    content = (message_obj.get("content") or body.get("response") or "").strip()
    if not content:
        raise OllamaUnavailableError("Ollama returned an empty response.")

    return {
        "text": content,
        "model": model_name,
        "prompt_tokens": int(body.get("prompt_eval_count") or 0),
        "eval_tokens": int(body.get("eval_count") or 0),
        "response_time_ms": elapsed_ms,
    }
