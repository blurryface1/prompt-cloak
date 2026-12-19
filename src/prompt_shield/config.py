"""Configuration loader for Prompt-Shield."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "prompt-shield" / "config.json"
DEFAULT_STATIC_RULES_PATH = Path.home() / ".config" / "prompt-shield" / "static_rules.txt"
DEFAULT_VAULT_PATH = Path.home() / ".local" / "share" / "prompt-shield" / "vault.db"
DEFAULT_SECRETS_BIN = ""
VALID_OFFLINE_MODES = ("static_fallback", "strict_fail_closed")


@dataclass(frozen=True)
class ShieldConfig:
    """Runtime settings for the shared Prompt-Shield redaction engine."""

    upstream_magpie_url: str = "http://127.0.0.1:3425/v1"
    windows_llm_url: str = "http://127.0.0.1:8080/v1"
    windows_model: str = "qwen3-vl-8b"
    windows_api_key_secret: str = "PROMPT_SHIELD_LLM_API_KEY"
    secrets_bin: str = DEFAULT_SECRETS_BIN
    fallback_mac_llm: bool = False
    mac_llm_url: str = "http://127.0.0.1:8081/v1"
    mac_model: str = "qwen3-8b-abliterated"
    vault_path: str = str(DEFAULT_VAULT_PATH)
    default_namespace: str = "default"
    health_timeout_s: float = 2.0
    llm_timeout_s: float = 90.0
    max_chunk_chars: int = 3500
    strict_blacklist: bool = True
    blacklist_terms: List[str] = field(default_factory=list)
    offline_mode: str = "static_fallback"
    static_rules_path: str = str(DEFAULT_STATIC_RULES_PATH)
    privacy_stamp_path: str = ""


def _expand(path_str: str) -> str:
    return str(Path(os.path.expanduser(path_str)))


def _parse_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("1", "true", "yes", "on"):
            return True
        if lowered in ("0", "false", "no", "off"):
            return False
    return default


def _load_file_overrides(config_path: Path) -> Dict[str, Any]:
    if not config_path.exists():
        return {}
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Config root must be a JSON object: {config_path}")
    return raw


def load_config(config_path: Optional[Path] = None) -> ShieldConfig:
    """Load ShieldConfig from JSON file and environment variable overrides."""
    path = config_path or Path(
        os.environ.get("PROMPT_SHIELD_CONFIG", str(DEFAULT_CONFIG_PATH))
    )
    data = _load_file_overrides(Path(os.path.expanduser(str(path))))

    def pick(key: str, env_key: str, default: Any) -> Any:
        if env_key in os.environ and os.environ[env_key].strip() != "":
            return os.environ[env_key].strip()
        return data.get(key, default)

    def pick_any(keys: tuple[str, ...], env_keys: tuple[str, ...], default: Any) -> Any:
        for env_key in env_keys:
            if env_key in os.environ and os.environ[env_key].strip() != "":
                return os.environ[env_key].strip()
        for key in keys:
            if key in data and data[key] is not None and str(data[key]).strip() != "":
                return data[key]
        return default

    blacklist = data.get("blacklist_terms", [])
    if not isinstance(blacklist, list):
        raise ValueError("blacklist_terms must be a JSON list of strings")

    raw_offline_mode = str(
        pick("offline_mode", "PROMPT_SHIELD_OFFLINE_MODE", "static_fallback")
    ).strip().lower()
    if raw_offline_mode not in VALID_OFFLINE_MODES:
        raw_offline_mode = "static_fallback"

    raw_stamp = str(
        pick("privacy_stamp_path", "PROMPT_SHIELD_PRIVACY_STAMP", "")
    ).strip()

    return ShieldConfig(
        upstream_magpie_url=str(
            pick("upstream_magpie_url", "PROMPT_SHIELD_UPSTREAM_URL", "http://127.0.0.1:3425/v1")
        ).rstrip("/"),
        windows_llm_url=str(
            pick("windows_llm_url", "PROMPT_SHIELD_WIN_LLM_URL", "http://127.0.0.1:8080/v1")
        ).rstrip("/"),
        windows_model=str(pick("windows_model", "PROMPT_SHIELD_WIN_MODEL", "qwen3-vl-8b")),
        windows_api_key_secret=str(
            pick("windows_api_key_secret", "PROMPT_SHIELD_WIN_SECRET_KEY", "PROMPT_SHIELD_LLM_API_KEY")
        ),
        secrets_bin=_expand(raw_secrets)
        if (raw_secrets := str(pick("secrets_bin", "PROMPT_SHIELD_SECRETS_BIN", DEFAULT_SECRETS_BIN)).strip())
        else "",
        fallback_mac_llm=_parse_bool(
            pick_any(
                ("fallback_llm_enabled", "fallback_mac_llm"),
                ("PROMPT_SHIELD_FALLBACK_LLM", "PROMPT_SHIELD_FALLBACK_MAC"),
                False,
            ),
            False,
        ),
        mac_llm_url=str(
            pick_any(
                ("fallback_llm_url", "mac_llm_url"),
                ("PROMPT_SHIELD_FALLBACK_LLM_URL", "PROMPT_SHIELD_MAC_LLM_URL"),
                "http://127.0.0.1:8081/v1",
            )
        ).rstrip("/"),
        mac_model=str(
            pick_any(
                ("fallback_llm_model", "mac_model"),
                ("PROMPT_SHIELD_FALLBACK_LLM_MODEL", "PROMPT_SHIELD_MAC_MODEL"),
                "qwen3-8b-abliterated",
            )
        ),
        vault_path=_expand(
            str(pick("vault_path", "PROMPT_SHIELD_VAULT_PATH", str(DEFAULT_VAULT_PATH)))
        ),
        default_namespace=str(
            pick("default_namespace", "PROMPT_SHIELD_NAMESPACE", "default")
        ),
        health_timeout_s=float(pick("health_timeout_s", "PROMPT_SHIELD_HEALTH_TIMEOUT", 2.0)),
        llm_timeout_s=float(pick("llm_timeout_s", "PROMPT_SHIELD_LLM_TIMEOUT", 90.0)),
        max_chunk_chars=int(pick("max_chunk_chars", "PROMPT_SHIELD_MAX_CHUNK_CHARS", 3500)),
        strict_blacklist=_parse_bool(
            pick("strict_blacklist", "PROMPT_SHIELD_STRICT_BLACKLIST", True),
            True,
        ),
        blacklist_terms=[str(t) for t in blacklist if str(t).strip()],
        offline_mode=raw_offline_mode,
        static_rules_path=_expand(
            str(
                pick(
                    "static_rules_path",
                    "PROMPT_SHIELD_STATIC_RULES",
                    str(DEFAULT_STATIC_RULES_PATH),
                )
            )
        ),
        privacy_stamp_path=_expand(raw_stamp) if raw_stamp else "",
    )
