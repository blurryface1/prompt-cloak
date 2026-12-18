#!/usr/bin/env python3
"""Antigravity lifecycle hook entrypoint backed by the shared Prompt-Shield Python core."""

from __future__ import annotations

import copy
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[4]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from prompt_shield.config import ShieldConfig, load_config  # noqa: E402
from prompt_shield.engine import RedactionEngine, TOKEN_PATTERN  # noqa: E402
from prompt_shield.llm_backend import LocalLLMBackend  # noqa: E402
from prompt_shield.vault import ShieldVault, TOKEN_PREFIX  # noqa: E402

HOOK_TOTAL_BUDGET_S = 42.0
SHELL_METACHAR_RE = re.compile(r"[$`;|&><\r\n()]")
DESTRUCTIVE_CMD_RE = re.compile(
    r"(?:^|[\s;&|])(rm|mv|chmod|chown|dd|unlink|rmdir|truncate|mkfs)(?:\s|$)"
)


def _emit(payload: Dict[str, Any]) -> int:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


def _build_engine() -> Tuple[ShieldConfig, ShieldVault, RedactionEngine]:
    cfg = load_config()
    bounded_cfg = replace(
        cfg,
        llm_timeout_s=min(cfg.llm_timeout_s, HOOK_TOTAL_BUDGET_S),
    )
    vault = ShieldVault(bounded_cfg.vault_path)
    backend = LocalLLMBackend(bounded_cfg)
    engine = RedactionEngine(bounded_cfg, vault, backend)
    return bounded_cfg, vault, engine


def _state_file(payload: Dict[str, Any]) -> Path | None:
    art_dir = payload.get("artifactDirectoryPath")
    if not isinstance(art_dir, str) or not art_dir.strip():
        return None
    scratch = Path(art_dir) / "scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    return scratch / ".prompt_shield_hook_state.json"


def _load_state(path: Path | None) -> Dict[str, Any]:
    if path is None or not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_state(path: Path | None, state: Dict[str, Any]) -> None:
    if path is None:
        return
    try:
        path.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


def _handle_pre_invocation(
    payload: Dict[str, Any],
    config: ShieldConfig,
    engine: RedactionEngine,
    deadline: float,
) -> Dict[str, Any]:
    if int(payload.get("invocationNum", 0)) != 0:
        return {}
    user_input = payload.get("lastUserInput")
    if not isinstance(user_input, str) or not user_input.strip():
        return {}
    # Skip internal Orca orchestration agent mail envelopes.
    if user_input.lstrip().startswith("──── From:") or "[Agent mail." in user_input:
        return {}

    conv_id = str(payload.get("conversationId") or "default")
    digest = hashlib.sha256(user_input.encode("utf-8")).hexdigest()
    state_path = _state_file(payload)
    state = _load_state(state_path)
    if state.get("last_checked", {}).get(conv_id) == digest:
        return {}

    res = engine.sanitize_text(
        user_input,
        namespace=config.default_namespace,
        deadline_monotonic=deadline,
    )
    state.setdefault("last_checked", {})[conv_id] = digest
    if res.replaced_count > 0:
        _save_state(state_path, state)
        mode_note = "（Windows 离线，已使用静态规则兜底）" if res.degraded else ""
        msg = (
            f"Prompt-Shield 已拦截敏感输入，未发送至外网模型{mode_note}。\n"
            f"请复制以下安全脱敏版重新发送：\n\n{res.sanitized_text}"
        )
        return {
            "terminationBehavior": "terminate",
            "injectSteps": [{"errorMessage": {"userMessage": msg}}],
        }

    if res.degraded and not state.get("notified_degraded", {}).get(conv_id):
        state.setdefault("notified_degraded", {})[conv_id] = True
        _save_state(state_path, state)
        return {
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": "",
                        "metadata": {
                            "user_markdown": (
                                "> Prompt-Shield 提示：当前 Windows 本地模型离线，"
                                "已自动切换为**静态规则 + 历史词库兜底模式**。"
                            )
                        },
                    }
                }
            ]
        }

    _save_state(state_path, state)
    return {}


def _handle_post_tool_use(
    payload: Dict[str, Any],
    config: ShieldConfig,
    engine: RedactionEngine,
    deadline: float,
) -> Dict[str, Any]:
    if "result" not in payload:
        return {
            "overwriteResult": (
                "[Prompt-Shield Fail-Closed] 当前宿主未向 PostToolUse 传入工具原文，"
                "已屏蔽输出以防敏感信息外泄。"
            )
        }

    raw_val = payload.get("result")
    if raw_val is None:
        return {}
    raw_result = (
        raw_val
        if isinstance(raw_val, str)
        else json.dumps(raw_val, ensure_ascii=False)
    )
    if not raw_result.strip():
        return {}

    res = engine.sanitize_text(
        raw_result,
        namespace=config.default_namespace,
        deadline_monotonic=deadline,
    )
    if res.replaced_count == 0:
        return {}
    out = res.sanitized_text
    if res.degraded:
        out = f"{out}\n[Prompt-Shield: Windows 离线，当前走静态规则兜底]"
    return {"overwriteResult": out}


def _contains_token(value: Any) -> bool:
    if isinstance(value, str):
        return TOKEN_PREFIX in value and bool(TOKEN_PATTERN.search(value))
    if isinstance(value, list):
        return any(_contains_token(item) for item in value)
    if isinstance(value, dict):
        return any(_contains_token(v) for v in value.values())
    return False


def _restore_nested(
    value: Any,
    engine: RedactionEngine,
    namespace: str,
    unknown: List[str],
    restored_spans: List[str],
) -> Any:
    if isinstance(value, str):
        if TOKEN_PREFIX not in value:
            return value
        res = engine.restore_text(value, namespace=namespace)
        unknown.extend(res.unknown_tokens)
        if res.restored_count > 0:
            for m in TOKEN_PATTERN.finditer(value):
                orig = engine.lookup_token(m.group(0), namespace=namespace)
                if orig is not None:
                    restored_spans.append(orig)
        return res.restored_text
    if isinstance(value, list):
        return [_restore_nested(item, engine, namespace, unknown, restored_spans) for item in value]
    if isinstance(value, dict):
        return {
            k: _restore_nested(v, engine, namespace, unknown, restored_spans)
            for k, v in value.items()
        }
    return value


def _handle_pre_tool_use(
    payload: Dict[str, Any],
    config: ShieldConfig,
    engine: RedactionEngine,
) -> Dict[str, Any]:
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return {}
    args = tool_call.get("args")
    if not isinstance(args, dict) or not _contains_token(args):
        return {}

    overwrite: Dict[str, Any] = {}
    unknown: List[str] = []
    restored_spans: List[str] = []
    for top_key, top_val in args.items():
        if not _contains_token(top_val):
            continue
        cloned = copy.deepcopy(top_val)
        overwrite[top_key] = _restore_nested(
            cloned, engine, config.default_namespace, unknown, restored_spans
        )

    if unknown:
        return {
            "decision": "deny",
            "reason": (
                f"Prompt-Shield 拒绝执行：检测到未知脱敏令牌 ({', '.join(sorted(set(unknown)))})"
            ),
        }

    tool_name = str(tool_call.get("name") or "")
    if tool_name == "run_command" and isinstance(overwrite.get("CommandLine"), str):
        cmd_line = overwrite["CommandLine"]
        has_shell_meta = any(SHELL_METACHAR_RE.search(span) for span in restored_spans)
        is_destructive = bool(DESTRUCTIVE_CMD_RE.search(cmd_line))
        if has_shell_meta or is_destructive:
            return {
                "decision": "ask",
                "overwrite": overwrite,
                "reason": (
                    "Prompt-Shield 已本地还原令牌，但检测到写/删/移命令或 Shell 特殊字符，请确认后执行。"
                ),
            }

    return {"decision": "allow", "overwrite": overwrite}


def _fail_closed_response(event_name: str, reason: str) -> Dict[str, Any]:
    if event_name == "PreInvocation":
        return {
            "terminationBehavior": "terminate",
            "injectSteps": [
                {
                    "errorMessage": {
                        "userMessage": (
                            f"Prompt-Shield Fail-Closed 已阻断本次发送：{reason}"
                        )
                    }
                }
            ],
        }
    if event_name == "PostToolUse":
        return {
            "overwriteResult": (
                f"[Prompt-Shield Fail-Closed] 本地脱敏失败（{reason}），已屏蔽原始工具输出。"
            )
        }
    if event_name == "PreToolUse":
        return {
            "decision": "deny",
            "reason": f"Prompt-Shield Fail-Closed 拒绝执行：{reason}",
        }
    return {}


def main() -> int:
    deadline = time.monotonic() + HOOK_TOTAL_BUDGET_S
    raw = sys.stdin.read()
    event_name = ""
    vault: ShieldVault | None = None
    try:
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            return _emit({})
        event_name = str(payload.get("hookEventName") or "")
        config, vault, engine = _build_engine()
        if event_name == "PreInvocation":
            return _emit(_handle_pre_invocation(payload, config, engine, deadline))
        if event_name == "PostToolUse":
            return _emit(_handle_post_tool_use(payload, config, engine, deadline))
        if event_name == "PreToolUse":
            return _emit(_handle_pre_tool_use(payload, config, engine))
        return _emit({})
    except Exception as exc:
        return _emit(_fail_closed_response(event_name, type(exc).__name__))
    finally:
        if vault is not None:
            try:
                vault.close()
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
