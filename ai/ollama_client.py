"""Local Ollama HTTP & LangChain client for System 1 and System 2 agents."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from ai.config import DEFAULT_OLLAMA_BASE_URL, DEFAULT_OLLAMA_MODEL, DEFAULT_OLLAMA_MODEL_REF


class OllamaError(RuntimeError):
    """Raised when Ollama is unreachable, model is missing, or output is invalid."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


@dataclass(frozen=True)
class OllamaStatus:
    reachable: bool
    base_url: str
    configured_model: str
    expected_digest_prefix: str
    model_available: bool
    model_digest: str | None
    model_size_bytes: int | None
    ollama_version: str | None
    available_models: tuple[str, ...]
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "reachable": self.reachable,
            "base_url": self.base_url,
            "configured_model": self.configured_model,
            "expected_digest_prefix": self.expected_digest_prefix,
            "model_available": self.model_available,
            "model_digest": self.model_digest,
            "model_size_bytes": self.model_size_bytes,
            "ollama_version": self.ollama_version,
            "available_models": list(self.available_models),
            "error": self.error,
        }


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Parse a strict JSON object from LLM text (strips ```json fences if present)."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise OllamaError("empty_llm_output", "Ollama returned an empty response")
    text = raw_text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, flags=re.DOTALL | re.IGNORECASE)
    if fence:
        text = fence.group(1).strip()
    else:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise OllamaError("non_json_llm_output", f"No JSON object found in response: {text[:160]}")
        text = text[start : end + 1]
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise OllamaError("invalid_json_llm_output", f"Invalid JSON from Ollama: {exc}") from exc
    if not isinstance(parsed, dict):
        raise OllamaError("non_object_llm_output", "LLM JSON output must be an object")
    return parsed


class OllamaClient:
    """Thin, timeout-bounded wrapper over local Ollama REST API (with optional ChatOllama)."""

    def __init__(
        self,
        base_url: str = DEFAULT_OLLAMA_BASE_URL,
        model: str = DEFAULT_OLLAMA_MODEL,
        expected_digest_prefix: str = DEFAULT_OLLAMA_MODEL_REF,
        timeout_seconds: float = 45.0,
        max_retries: int = 2,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.expected_digest_prefix = expected_digest_prefix
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries

    def _get_json(self, path: str, timeout: float = 5.0) -> dict[str, Any]:
        req = urllib.request.Request(f"{self.base_url}{path}", method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise OllamaError("ollama_http_error", f"HTTP {exc.code} from {path}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise OllamaError("ollama_unreachable", f"Cannot reach Ollama at {self.base_url}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise OllamaError("ollama_bad_response", f"Invalid JSON from {path}") from exc

    def _post_json(self, path: str, payload: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout_seconds) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            if exc.code == 404:
                raise OllamaError("ollama_model_missing", f"Model '{self.model}' not found in Ollama: {detail}") from exc
            if exc.code == 412:
                raise OllamaError("ollama_version_too_old", f"Ollama upgrade required: {detail}") from exc
            raise OllamaError("ollama_http_error", f"HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise OllamaError("ollama_unreachable", f"Ollama request failed: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise OllamaError("ollama_bad_response", "Invalid JSON returned by Ollama generate API") from exc

    def status(self, timeout: float = 4.0) -> OllamaStatus:
        version: str | None = None
        try:
            ver_data = self._get_json("/api/version", timeout=timeout)
            version = str(ver_data.get("version")) if ver_data.get("version") else None
        except OllamaError as exc:
            return OllamaStatus(
                reachable=False,
                base_url=self.base_url,
                configured_model=self.model,
                expected_digest_prefix=self.expected_digest_prefix,
                model_available=False,
                model_digest=None,
                model_size_bytes=None,
                ollama_version=None,
                available_models=(),
                error=exc.message,
            )

        try:
            tags = self._get_json("/api/tags", timeout=timeout)
        except OllamaError as exc:
            return OllamaStatus(
                reachable=True,
                base_url=self.base_url,
                configured_model=self.model,
                expected_digest_prefix=self.expected_digest_prefix,
                model_available=False,
                model_digest=None,
                model_size_bytes=None,
                ollama_version=version,
                available_models=(),
                error=exc.message,
            )

        models = tags.get("models") if isinstance(tags.get("models"), list) else []
        names: list[str] = []
        matched: dict[str, Any] | None = None
        for entry in models:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", ""))
            names.append(name)
            if name == self.model or name == f"{self.model}:latest":
                matched = entry

        if matched is None:
            return OllamaStatus(
                reachable=True,
                base_url=self.base_url,
                configured_model=self.model,
                expected_digest_prefix=self.expected_digest_prefix,
                model_available=False,
                model_digest=None,
                model_size_bytes=None,
                ollama_version=version,
                available_models=tuple(names),
                error=f"model_not_installed:{self.model}",
            )

        digest = str(matched.get("digest", "")) or None
        size_bytes = int(matched["size"]) if isinstance(matched.get("size"), (int, float)) else None
        return OllamaStatus(
            reachable=True,
            base_url=self.base_url,
            configured_model=self.model,
            expected_digest_prefix=self.expected_digest_prefix,
            model_available=True,
            model_digest=digest,
            model_size_bytes=size_bytes,
            ollama_version=version,
            available_models=tuple(names),
            error=None,
        )

    def chat_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
        num_predict: int = 512,
    ) -> tuple[dict[str, Any], float]:
        """Call Ollama /api/chat expecting JSON object output; returns (parsed_dict, latency_ms)."""
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "format": "json",
            "options": {
                "temperature": temperature,
                "num_predict": num_predict,
            },
        }
        last_error: OllamaError | None = None
        for attempt in range(self.max_retries + 1):
            started = time.perf_counter()
            try:
                response = self._post_json("/api/chat", payload)
                latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                message = response.get("message") if isinstance(response.get("message"), dict) else {}
                content = str(message.get("content", ""))
                parsed = extract_json_object(content)
                return parsed, latency_ms
            except OllamaError as exc:
                last_error = exc
                if exc.code in {"ollama_model_missing", "ollama_version_too_old"}:
                    raise
                if attempt < self.max_retries:
                    time.sleep(min(2.0, 0.4 * (attempt + 1)))
        assert last_error is not None
        raise last_error

    def build_langchain_model(self, temperature: float = 0.1):
        """Return a langchain_ollama.ChatOllama instance bound to the configured model."""
        from langchain_ollama import ChatOllama  # lazy import for minimal environments

        return ChatOllama(
            model=self.model,
            base_url=self.base_url,
            temperature=temperature,
            format="json",
            timeout=self.timeout_seconds,
        )
