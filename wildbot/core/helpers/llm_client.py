from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class LLMConfig:
    provider: str  # "gemini", "openai", "anthropic", "ollama"
    api_key: str = ""
    model: str = ""
    base_url: str = ""
    timeout: int = 60


DEFAULT_MODELS: dict[str, str] = {
    "gemini": "gemini-2.5-flash",
    "openai": "gpt-4o-mini",
    "anthropic": "claude-3-5-haiku-latest",
    "ollama": "llama3.1",
}


def resolve_llm_config(
    provider: str = "",
    api_key: str = "",
    model: str = "",
    base_url: str = "",
    timeout: int = 60,
) -> LLMConfig | None:
    """Resolve LLM provider & credentials from explicit args or environment variables."""
    prov = provider.strip().lower() or os.environ.get("LLM_PROVIDER", "").strip().lower()
    key = api_key.strip() or os.environ.get("LLM_API_KEY", "").strip()

    if not prov:
        if os.environ.get("GEMINI_API_KEY"):
            prov = "gemini"
        elif os.environ.get("OPENAI_API_KEY") or key:
            prov = "openai"
        elif os.environ.get("ANTHROPIC_API_KEY"):
            prov = "anthropic"
        elif os.environ.get("OLLAMA_URL"):
            prov = "ollama"
        else:
            return None

    if not key:
        if prov == "gemini":
            key = os.environ.get("GEMINI_API_KEY", "").strip()
        elif prov == "openai":
            key = os.environ.get("OPENAI_API_KEY", "").strip()
        elif prov == "anthropic":
            key = os.environ.get("ANTHROPIC_API_KEY", "").strip()

    if prov != "ollama" and not key:
        return None

    resolved_model = (
        model.strip()
        or os.environ.get("WILDBOT_LLM_MODEL", "").strip()
        or os.environ.get("LLM_MODEL", "").strip()
        or DEFAULT_MODELS.get(prov, "")
    )
    resolved_url = (
        base_url.strip()
        or os.environ.get("LLM_BASE_URL", "").strip()
        or (os.environ.get("OPENAI_BASE_URL", "").strip() if prov == "openai" else "")
        or (os.environ.get("OLLAMA_URL", "").strip() if prov == "ollama" else "")
    )
    return LLMConfig(
        provider=prov,
        api_key=key,
        model=resolved_model,
        base_url=resolved_url.rstrip("/"),
        timeout=int(timeout),
    )


def _post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: int) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"LLM HTTP {exc.code} error: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"LLM connection error: {exc.reason}") from exc


def generate_text(config: LLMConfig, system_prompt: str, user_prompt: str) -> str:
    """Send a completion request to Gemini, OpenAI, Anthropic, or Ollama using Python stdlib only."""
    prov = config.provider.lower()

    if prov == "gemini":
        base = config.base_url or "https://generativelanguage.googleapis.com/v1beta"
        url = f"{base}/models/{config.model}:generateContent?key={config.api_key}"
        payload = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": 0.2},
        }
        data = _post_json(url, payload, headers={}, timeout=config.timeout)
        candidates = data.get("candidates") or []
        if not candidates:
            raise RuntimeError(f"Gemini returned no candidates: {data}")
        parts = (candidates[0].get("content") or {}).get("parts") or []
        return "".join(str(p.get("text", "")) for p in parts).strip()

    if prov == "openai":
        base = config.base_url or "https://api.openai.com/v1"
        url = f"{base}/chat/completions"
        payload = {
            "model": config.model,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        data = _post_json(
            url,
            payload,
            headers={"Authorization": f"Bearer {config.api_key}"},
            timeout=config.timeout,
        )
        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError(f"OpenAI returned no choices: {data}")
        return str((choices[0].get("message") or {}).get("content", "")).strip()

    if prov == "anthropic":
        base = config.base_url or "https://api.anthropic.com/v1"
        url = f"{base}/messages"
        payload = {
            "model": config.model,
            "max_tokens": 2048,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        data = _post_json(
            url,
            payload,
            headers={
                "x-api-key": config.api_key,
                "anthropic-version": "2023-06-01",
            },
            timeout=config.timeout,
        )
        content = data.get("content") or []
        return "".join(str(block.get("text", "")) for block in content if isinstance(block, dict)).strip()

    if prov == "ollama":
        base = config.base_url or "http://127.0.0.1:11434"
        url = f"{base}/api/chat"
        payload = {
            "model": config.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        data = _post_json(url, payload, headers={}, timeout=config.timeout)
        return str((data.get("message") or {}).get("content", "")).strip()

    raise ValueError(f"Unsupported LLM provider: {config.provider!r} (expected gemini, openai, anthropic, or ollama)")
