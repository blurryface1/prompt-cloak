"""Priority-ordered multi-provider failover router for local semantic redaction."""

from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
import os
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.request

from .config import DetectorProvider, ShieldConfig
from .vault import VALID_CATEGORIES, normalize_category


class BackendError(RuntimeError):
    """Base error for detector backend failures."""


class BackendUnavailableError(BackendError):
    """Raised when no enabled detector provider is reachable or all fail over."""


class BackendResponseError(BackendError):
    """Raised when a detector provider returns malformed or schema-violating output."""


@dataclass(frozen=True)
class DetectedSpan:
    """Sensitive span candidate extracted by a detector provider."""

    span: str
    category: str


@dataclass(frozen=True)
class EndpointTarget:
    """Resolved OpenAI-compatible detector endpoint."""

    id: str
    name: str
    base_url: str
    model: str
    api_key: Optional[str]
    timeout_s: float


DETECTOR_SYSTEM_PROMPT = (
    "你是本地内容安全脱敏检测器（Local Semantic Redaction Detector）。"
    "任务：仅从用户输入文本中找出**明确涉及成人内容、敏感隐私、内部保密标签或可能触发云端大模型内容审核拦截的具体敏感词或短语**（2~24字）。\n"
    "严格规则：\n"
    "1. 只标真正的敏感词/短语：不要误报普通日常用语、普通新闻/工作对话、编程代码、命令行输出、JSON 字段名、"
    "英文技术术语（如 result, error, status, timeout, Fail-Open, PostToolUse, proxy, plugin, hook 等）或路径斜杠 `/`、扩展名 `.mp4`。\n"
    "2. 精准粒度：每个 `span` 应是原文中逐字原样出现的最小敏感词或短语（不要把整句话或超过 24 字的长段整体标出）。\n"
    "3. 严格原样复制：严禁改写、翻译或编造原文不存在的字符。\n"
    "4. 分类枚举：`category` 只能从 THEME, STYLE, ROLE, SCENE, TAG, NAME, MISC 中选一个中性类别。\n"
    "5. 如果全文是普通技术/代码/日常文本且不含任何敏感词，必须返回 {\"findings\": []}。"
)

FINDINGS_JSON_SCHEMA: Dict[str, Any] = {
    "type": "json_schema",
    "json_schema": {
        "name": "sensitive_findings",
        "strict": True,
        "schema": {
            "type": "object",
            "properties": {
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "span": {"type": "string", "minLength": 1},
                            "category": {
                                "type": "string",
                                "enum": list(VALID_CATEGORIES),
                            },
                        },
                        "required": ["span", "category"],
                        "additionalProperties": False,
                    },
                }
            },
            "required": ["findings"],
            "additionalProperties": False,
        },
    },
}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable HTTP redirects to prevent cross-protocol or unexpected host redirection."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({code})", headers, fp)


_HTTP_OPENER = urllib.request.build_opener(_NoRedirectHandler())


class LocalLLMBackend:
    """Priority-ordered failover detector router with per-provider locks and cooldown TTL."""

    def __init__(self, config: ShieldConfig, cooldown_s: Optional[float] = None) -> None:
        self._config = config
        self._cooldown_s = config.cooldown_s if cooldown_s is None else float(cooldown_s)
        self._state_lock = threading.Lock()
        self._provider_locks: Dict[str, threading.Lock] = {}
        self._cached_keys: Dict[Tuple[str, str], str] = {}
        self._down_until: Dict[str, float] = {}
        self._down_detail: Dict[str, str] = {}

    def _lock_for(self, provider_id: str) -> threading.Lock:
        with self._state_lock:
            lock = self._provider_locks.get(provider_id)
            if lock is None:
                lock = threading.Lock()
                self._provider_locks[provider_id] = lock
            return lock

    def _mark_down(self, provider_id: str, detail: str) -> None:
        if self._cooldown_s <= 0:
            return
        with self._state_lock:
            self._down_until[provider_id] = time.monotonic() + self._cooldown_s
            self._down_detail[provider_id] = detail

    def _clear_down(self, provider_id: str) -> None:
        with self._state_lock:
            self._down_until.pop(provider_id, None)
            self._down_detail.pop(provider_id, None)

    def _cooldown_reason(self, provider_id: str) -> Optional[str]:
        with self._state_lock:
            until = self._down_until.get(provider_id, 0.0)
            if time.monotonic() < until:
                return self._down_detail.get(provider_id, "cooldown")
            return None

    def _resolve_api_key(self, provider: DetectorProvider) -> Optional[str]:
        key_env = provider.api_key_env
        if key_env:
            env_val = os.environ.get(key_env, "").strip()
            if env_val:
                return env_val
        if not provider.secrets_bin or not key_env:
            return None

        cache_key = (provider.secrets_bin, key_env)
        with self._state_lock:
            cached = self._cached_keys.get(cache_key)
            if cached:
                return cached
        try:
            proc = subprocess.run(
                [provider.secrets_bin, "get", key_env],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise BackendUnavailableError(
                f"Unable to resolve API key {key_env} from secrets helper"
            ) from exc
        token = proc.stdout.strip()
        if not token:
            raise BackendUnavailableError(f"Empty API key {key_env} from secrets helper")
        with self._state_lock:
            self._cached_keys[cache_key] = token
        return token

    def probe_endpoint(
        self,
        base_url: str,
        api_key: Optional[str],
        timeout_override_s: Optional[float] = None,
    ) -> Tuple[bool, str]:
        """Check whether an OpenAI-compatible /models endpoint responds within health timeout."""
        headers = {"Accept": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(f"{base_url}/models", headers=headers, method="GET")
        timeout = (
            min(self._config.health_timeout_s, timeout_override_s)
            if timeout_override_s is not None
            else self._config.health_timeout_s
        )
        try:
            with _HTTP_OPENER.open(req, timeout=max(0.1, timeout)) as resp:
                if 200 <= resp.status < 300:
                    return True, "ok"
                return False, f"http_{resp.status}"
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            return False, f"http_{code}"
        except (OSError, urllib.error.URLError, ValueError, http.client.HTTPException) as exc:
            return False, type(exc).__name__

    def _probe_provider(self, provider: DetectorProvider) -> Dict[str, Any]:
        ok = False
        detail = "disabled"
        latency_ms: Optional[int] = None
        started = time.monotonic()
        try:
            api_key = self._resolve_api_key(provider)
            ok, detail = self.probe_endpoint(provider.base_url, api_key)
            latency_ms = int(round((time.monotonic() - started) * 1000))
        except BackendUnavailableError as exc:
            detail = str(exc)
            latency_ms = int(round((time.monotonic() - started) * 1000))
        return {
            "id": provider.id,
            "name": provider.name,
            "base_url": provider.base_url,
            "url": provider.base_url,
            "model": provider.model,
            "enabled": provider.enabled,
            "priority": provider.priority,
            "ok": ok,
            "detail": detail,
            "latency_ms": latency_ms,
        }

    def health_summary(self, probe_all: bool = False) -> Dict[str, Any]:
        """Return connectivity summary across all configured providers ordered by priority."""
        providers = self._config.effective_providers()
        results: List[Dict[str, Any]] = []
        active_provider_id: Optional[str] = None

        for provider in providers:
            if provider.enabled or probe_all:
                entry = self._probe_provider(provider)
            else:
                entry = {
                    "id": provider.id,
                    "name": provider.name,
                    "base_url": provider.base_url,
                    "url": provider.base_url,
                    "model": provider.model,
                    "enabled": False,
                    "priority": provider.priority,
                    "ok": False,
                    "detail": "disabled",
                    "latency_ms": None,
                }
            results.append(entry)
            if provider.enabled and entry["ok"] and active_provider_id is None:
                active_provider_id = provider.id

        return {
            "providers": results,
            "active_provider_id": active_provider_id,
            "ready": active_provider_id is not None,
        }

    def detect_sensitive_spans(
        self, text: str, timeout_override_s: Optional[float] = None
    ) -> Tuple[List[DetectedSpan], str]:
        """Attempt enabled providers in priority order with automatic failover and cooldown."""
        if not text.strip():
            return [], "skipped"

        enabled_providers = [p for p in self._config.effective_providers() if p.enabled]
        if not enabled_providers:
            raise BackendUnavailableError("No enabled detector providers configured")

        deadline = (
            time.monotonic() + timeout_override_s if timeout_override_s is not None else None
        )
        failures: List[str] = []

        for provider in enabled_providers:
            if deadline is not None and (deadline - time.monotonic()) <= 0.2:
                failures.append(f"{provider.id}:deadline_exhausted")
                break

            cooldown = self._cooldown_reason(provider.id)
            if cooldown is not None:
                failures.append(f"{provider.id}:cooldown({cooldown})")
                continue

            spans, err = self._try_provider(provider, text, deadline)
            if err is None:
                self._clear_down(provider.id)
                return spans, provider.id

            self._mark_down(provider.id, err)
            failures.append(f"{provider.id}:{err}")

        summary = "; ".join(failures) if failures else "no_providers"
        raise BackendUnavailableError(f"All detector providers unavailable ({summary})")

    def _try_provider(
        self,
        provider: DetectorProvider,
        text: str,
        deadline: Optional[float],
    ) -> Tuple[List[DetectedSpan], Optional[str]]:
        try:
            api_key = self._resolve_api_key(provider)
        except BackendUnavailableError as exc:
            return [], str(exc)

        probe_budget: Optional[float] = None
        if deadline is not None:
            rem_before = deadline - time.monotonic()
            if rem_before <= 0.2:
                return [], "deadline_exhausted"
            probe_budget = min(rem_before, max(0.2, rem_before * 0.25))

        ok, detail = self.probe_endpoint(
            provider.base_url,
            api_key,
            timeout_override_s=probe_budget,
        )
        if not ok:
            return [], detail

        base_timeout = provider.timeout_s or self._config.llm_timeout_s
        if deadline is not None:
            rem_after = deadline - time.monotonic()
            if rem_after <= 0.2:
                return [], "deadline_exhausted"
            req_timeout = min(base_timeout, rem_after)
        else:
            req_timeout = base_timeout
        target = EndpointTarget(
            id=provider.id,
            name=provider.name,
            base_url=provider.base_url,
            model=provider.model,
            api_key=api_key,
            timeout_s=req_timeout,
        )
        with self._lock_for(provider.id):
            try:
                raw_reply = self._request_completion(target, text)
                spans = self._parse_findings(raw_reply)
                return spans, None
            except BackendError as exc:
                return [], str(exc)

    def _request_completion(self, target: EndpointTarget, text: str) -> str:
        payload = {
            "model": target.model,
            "temperature": 0.0,
            "seed": 42,
            "stream": False,
            "response_format": FINDINGS_JSON_SCHEMA,
            "messages": [
                {"role": "system", "content": DETECTOR_SYSTEM_PROMPT},
                {"role": "user", "content": text},
            ],
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if target.api_key:
            headers["Authorization"] = f"Bearer {target.api_key}"

        req = urllib.request.Request(
            f"{target.base_url}/chat/completions",
            data=body,
            headers=headers,
            method="POST",
        )
        if target.timeout_s <= 0.1:
            raise BackendUnavailableError("Detector total deadline budget exhausted")
        try:
            with _HTTP_OPENER.open(req, timeout=target.timeout_s) as resp:
                resp_body = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            raise BackendResponseError(f"HTTP_{code}") from exc
        except (OSError, urllib.error.URLError, ValueError, http.client.HTTPException) as exc:
            raise BackendUnavailableError(f"transport_{type(exc).__name__}") from exc

        try:
            parsed = json.loads(resp_body)
            content = parsed["choices"][0]["message"]["content"]
            if not isinstance(content, str):
                raise BackendResponseError("message_content_not_string")
            return content
        except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
            raise BackendResponseError("malformed_openai_response") from exc

    @staticmethod
    def _parse_findings(content: str) -> List[DetectedSpan]:
        cleaned = content.strip()
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if len(lines) >= 3 and lines[-1].strip() == "```":
                cleaned = "\n".join(lines[1:-1]).strip()
        try:
            obj = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise BackendResponseError("invalid_json_output") from exc

        if not isinstance(obj, dict) or not isinstance(obj.get("findings"), list):
            raise BackendResponseError("missing_findings_list")

        results: List[DetectedSpan] = []
        for item in obj["findings"]:
            if not isinstance(item, dict):
                raise BackendResponseError("finding_entry_not_object")
            span = item.get("span")
            category = item.get("category")
            if not isinstance(span, str) or not span.strip():
                continue
            if not isinstance(category, str):
                raise BackendResponseError("finding_category_not_string")
            results.append(DetectedSpan(span=span, category=normalize_category(category)))
        return results
