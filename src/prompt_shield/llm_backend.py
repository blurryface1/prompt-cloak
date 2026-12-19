"""Local LLM backend router for Windows GPU node and optional Mac fallback."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.request

from .config import ShieldConfig
from .vault import VALID_CATEGORIES, normalize_category


class BackendError(RuntimeError):
    """Base error for local LLM redaction backend failures."""


class BackendUnavailableError(BackendError):
    """Raised when no healthy local LLM backend is reachable."""


class BackendResponseError(BackendError):
    """Raised when the local LLM returns malformed or schema-violating output."""


@dataclass(frozen=True)
class DetectedSpan:
    """Sensitive span candidate extracted by the local LLM."""

    span: str
    category: str


@dataclass(frozen=True)
class EndpointTarget:
    """Resolved local OpenAI-compatible backend endpoint."""

    name: str
    base_url: str
    model: str
    api_key: Optional[str]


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


class LocalLLMBackend:
    """Serialized OpenAI-compatible local LLM detector with Windows primary and Mac fallback."""

    def __init__(self, config: ShieldConfig) -> None:
        self._config = config
        self._gpu_lock = threading.Lock()
        self._key_lock = threading.Lock()
        self._cached_win_key: Optional[str] = None
        self._win_down_until: float = 0.0
        self._win_down_detail: str = "unreachable"

    def _load_windows_api_key(self) -> Optional[str]:
        env_key = os.environ.get(self._config.windows_api_key_secret, "").strip()
        if env_key:
            return env_key
        if not self._config.secrets_bin:
            return None
        with self._key_lock:
            if self._cached_win_key:
                return self._cached_win_key
            try:
                proc = subprocess.run(
                    [self._config.secrets_bin, "get", self._config.windows_api_key_secret],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=True,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                raise BackendUnavailableError(
                    "Unable to resolve local LLM API key from secrets helper"
                ) from exc
            token = proc.stdout.strip()
            if not token:
                raise BackendUnavailableError("Empty local LLM API key from secrets helper")
            self._cached_win_key = token
            return token

    def probe_endpoint(self, base_url: str, api_key: Optional[str]) -> Tuple[bool, str]:
        """Check whether an OpenAI-compatible /models endpoint responds within health timeout."""
        headers = {"Accept": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(f"{base_url}/models", headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self._config.health_timeout_s) as resp:
                if 200 <= resp.status < 300:
                    return True, "ok"
                return False, f"http_{resp.status}"
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            return False, f"http_{code}"
        except (OSError, urllib.error.URLError) as exc:
            return False, type(exc).__name__

    def _probe_with_latency(
        self, base_url: str, api_key: Optional[str]
    ) -> Tuple[bool, str, int]:
        started = time.monotonic()
        ok, detail = self.probe_endpoint(base_url, api_key)
        elapsed_ms = int(round((time.monotonic() - started) * 1000))
        return ok, detail, elapsed_ms

    def health_summary(self, probe_all: bool = False) -> Dict[str, Any]:
        """Return connectivity summary for primary Windows node and optional Mac fallback."""
        win_ok = False
        win_detail = "secret_unavailable"
        win_ms: Optional[int] = None
        try:
            win_key = self._load_windows_api_key()
            win_ok, win_detail, win_ms = self._probe_with_latency(
                self._config.windows_llm_url, win_key
            )
        except BackendUnavailableError as exc:
            win_detail = str(exc)

        mac_ok = False
        mac_detail = "disabled"
        mac_ms: Optional[int] = None
        if self._config.fallback_mac_llm or probe_all:
            mac_ok, mac_detail, mac_ms = self._probe_with_latency(
                self._config.mac_llm_url, "local"
            )

        return {
            "windows": {
                "url": self._config.windows_llm_url,
                "model": self._config.windows_model,
                "ok": win_ok,
                "detail": win_detail,
                "latency_ms": win_ms,
            },
            "mac_fallback": {
                "enabled": self._config.fallback_mac_llm,
                "url": self._config.mac_llm_url,
                "model": self._config.mac_model,
                "ok": mac_ok,
                "detail": mac_detail,
                "latency_ms": mac_ms,
            },
            "ready": win_ok or (self._config.fallback_mac_llm and mac_ok),
        }

    def _select_target(self) -> EndpointTarget:
        win_err = "unreachable"
        now = time.monotonic()
        if now < self._win_down_until:
            win_err = self._win_down_detail
        else:
            try:
                win_key = self._load_windows_api_key()
                win_ok, win_err = self.probe_endpoint(self._config.windows_llm_url, win_key)
                if win_ok:
                    self._win_down_until = 0.0
                    return EndpointTarget(
                        name="windows",
                        base_url=self._config.windows_llm_url,
                        model=self._config.windows_model,
                        api_key=win_key,
                    )
                self._win_down_until = time.monotonic() + 15.0
                self._win_down_detail = win_err
            except BackendUnavailableError as exc:
                win_err = str(exc)
                self._win_down_until = time.monotonic() + 15.0
                self._win_down_detail = win_err

        if self._config.fallback_mac_llm:
            mac_ok, mac_err = self.probe_endpoint(self._config.mac_llm_url, "local")
            if mac_ok:
                return EndpointTarget(
                    name="mac_fallback",
                    base_url=self._config.mac_llm_url,
                    model=self._config.mac_model,
                    api_key="local",
                )
            raise BackendUnavailableError(
                f"Windows backend unavailable ({win_err}) and Mac fallback unavailable ({mac_err})"
            )

        raise BackendUnavailableError(
            f"Windows local LLM unavailable ({win_err}); start Windows vlm-node or enable fallback"
        )

    def detect_sensitive_spans(
        self, text: str, timeout_override_s: Optional[float] = None
    ) -> Tuple[List[DetectedSpan], str]:
        """Invoke the active local LLM under the single-GPU FIFO lock to detect sensitive spans."""
        if not text.strip():
            return [], "skipped"
        with self._gpu_lock:
            target = self._select_target()
            raw_reply = self._request_completion(target, text, timeout_override_s=timeout_override_s)
            spans = self._parse_findings(raw_reply)
            return spans, target.name

    def _request_completion(
        self,
        target: EndpointTarget,
        text: str,
        timeout_override_s: Optional[float] = None,
    ) -> str:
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
        timeout = (
            min(self._config.llm_timeout_s, timeout_override_s)
            if timeout_override_s is not None
            else self._config.llm_timeout_s
        )
        if timeout <= 0.1:
            raise BackendUnavailableError("Local LLM total deadline budget exhausted")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                resp_body = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            raise BackendResponseError(f"Local LLM HTTP {code}") from exc
        except (OSError, urllib.error.URLError) as exc:
            raise BackendUnavailableError(
                f"Local LLM transport error: {type(exc).__name__}"
            ) from exc

        try:
            parsed = json.loads(resp_body)
            choices = parsed["choices"]
            content = choices[0]["message"]["content"]
            if not isinstance(content, str):
                raise BackendResponseError("Local LLM message content is not a string")
            return content
        except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
            raise BackendResponseError("Malformed OpenAI response from local LLM") from exc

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
            raise BackendResponseError("Local LLM output is not valid JSON") from exc

        if not isinstance(obj, dict) or not isinstance(obj.get("findings"), list):
            raise BackendResponseError("Local LLM JSON missing findings list")

        results: List[DetectedSpan] = []
        for item in obj["findings"]:
            if not isinstance(item, dict):
                raise BackendResponseError("Finding entry must be an object")
            span = item.get("span")
            category = item.get("category")
            if not isinstance(span, str) or not span.strip():
                continue
            if not isinstance(category, str):
                raise BackendResponseError("Finding category must be a string")
            results.append(DetectedSpan(span=span, category=normalize_category(category)))
        return results
