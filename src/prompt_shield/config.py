"""Configuration loader, validator, and atomic writer for Prompt-Cloak."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import secrets
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "prompt-shield" / "config.json"
DEFAULT_STATIC_RULES_PATH = Path.home() / ".config" / "prompt-shield" / "static_rules.txt"
DEFAULT_VAULT_PATH = Path.home() / ".local" / "share" / "prompt-shield" / "vault.db"
DEFAULT_SECRETS_BIN = ""
VALID_OFFLINE_MODES = ("static_fallback", "strict_fail_closed")

_PROVIDER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_ENV_KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
_UNSAFE_PATH_CHARS_RE = re.compile(r"[\s;&|`$<>'\"\r\n]")


@dataclass(frozen=True)
class DetectorProvider:
    """Single OpenAI-compatible detector provider entry in the failover chain."""

    id: str
    name: str
    base_url: str
    model: str
    enabled: bool = True
    priority: int = 10
    api_key_env: str = ""
    secrets_bin: str = ""
    timeout_s: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize provider to a JSON-safe dictionary (never contains plaintext secrets)."""
        data: Dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "base_url": self.base_url,
            "model": self.model,
            "enabled": self.enabled,
            "priority": self.priority,
            "api_key_env": self.api_key_env,
            "secrets_bin": self.secrets_bin,
        }
        if self.timeout_s is not None:
            data["timeout_s"] = self.timeout_s
        return data


@dataclass(frozen=True)
class ShieldConfig:
    """Runtime settings for the shared redaction engine and provider failover chain."""

    upstream_magpie_url: str = "http://127.0.0.1:3425/v1"
    providers: Tuple[DetectorProvider, ...] = ()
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
    cooldown_s: float = 15.0
    max_chunk_chars: int = 3500
    strict_blacklist: bool = True
    blacklist_terms: List[str] = field(default_factory=list)
    offline_mode: str = "static_fallback"
    static_rules_path: str = str(DEFAULT_STATIC_RULES_PATH)
    privacy_stamp_path: str = ""
    config_path: str = str(DEFAULT_CONFIG_PATH)

    def effective_providers(self) -> Tuple[DetectorProvider, ...]:
        """Return active provider list, falling back to legacy fields if constructed directly."""
        if self.providers or self._has_explicit_empty_providers():
            return tuple(sorted(self.providers, key=lambda p: p.priority))
        return _build_legacy_providers(
            primary_url=self.windows_llm_url,
            primary_model=self.windows_model,
            primary_key_env=self.windows_api_key_secret,
            secrets_bin=self.secrets_bin,
            fallback_enabled=self.fallback_mac_llm,
            fallback_url=self.mac_llm_url,
            fallback_model=self.mac_model,
        )

    def _has_explicit_empty_providers(self) -> bool:
        return bool(getattr(self, "_providers_explicit", False))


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


def validate_base_url(raw_url: str) -> str:
    """Validate an OpenAI-compatible HTTP(S) base URL without embedded credentials."""
    url = (raw_url or "").strip().rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError("base_url must use http:// or https:// with a valid host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("base_url must not contain embedded user:pass credentials")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("base_url has an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("base_url port must be within 1..65535")
    return url


def validate_env_key_name(raw_key: str) -> str:
    """Ensure api_key_env is either empty or a valid uppercase environment variable name."""
    key = (raw_key or "").strip()
    if not key:
        return ""
    if not _ENV_KEY_RE.match(key):
        raise ValueError(
            "api_key_env must be an uppercase env var name (e.g. LOCAL_LLM_API_KEY), never a plaintext key"
        )
    return key


def validate_secrets_bin(raw_path: str, require_exists: bool = False) -> str:
    """Validate an optional secrets helper executable path without shell metacharacters."""
    cleaned = (raw_path or "").strip()
    if not cleaned:
        return ""
    if _UNSAFE_PATH_CHARS_RE.search(cleaned):
        raise ValueError("secrets_bin must not contain whitespace or shell metacharacters")
    expanded = _expand(cleaned)
    if require_exists:
        p = Path(expanded)
        if not p.is_file() or not os.access(str(p), os.X_OK):
            raise ValueError("secrets_bin must point to an existing executable file")
    return expanded


def validate_provider_dict(
    raw: Any,
    index: int,
    require_secrets_bin_exists: bool = False,
) -> DetectorProvider:
    """Parse and validate a single provider dictionary."""
    if not isinstance(raw, dict):
        raise ValueError(f"providers[{index}] must be a JSON object")
    raw_id = str(raw.get("id") or "").strip().lower()
    if not _PROVIDER_ID_RE.match(raw_id):
        raise ValueError(f"providers[{index}].id must match ^[a-z0-9][a-z0-9_-]{{0,47}}$")
    name = str(raw.get("name") or raw_id).strip()
    if not name or len(name) > 80:
        raise ValueError(f"providers[{index}].name must be 1..80 characters")
    base_url = validate_base_url(str(raw.get("base_url") or ""))
    model = str(raw.get("model") or "").strip()
    if not model or len(model) > 120:
        raise ValueError(f"providers[{index}].model must be 1..120 characters")
    enabled = _parse_bool(raw.get("enabled", True), True)
    try:
        priority = int(raw.get("priority", (index + 1) * 10))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"providers[{index}].priority must be an integer") from exc
    api_key_env = validate_env_key_name(str(raw.get("api_key_env") or ""))
    secrets_bin = validate_secrets_bin(
        str(raw.get("secrets_bin") or ""),
        require_exists=require_secrets_bin_exists,
    )
    timeout_raw = raw.get("timeout_s")
    timeout_s: Optional[float] = None
    if timeout_raw is not None and str(timeout_raw).strip() != "":
        try:
            timeout_s = float(timeout_raw)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"providers[{index}].timeout_s must be a positive number") from exc
        if timeout_s <= 0 or timeout_s > 600:
            raise ValueError(f"providers[{index}].timeout_s must be within (0, 600]")
    return DetectorProvider(
        id=raw_id,
        name=name,
        base_url=base_url,
        model=model,
        enabled=enabled,
        priority=priority,
        api_key_env=api_key_env,
        secrets_bin=secrets_bin,
        timeout_s=timeout_s,
    )


def parse_providers_list(
    raw_list: Any,
    require_secrets_bin_exists: bool = False,
) -> Tuple[DetectorProvider, ...]:
    """Validate and sort a list of provider objects by priority while preserving order."""
    if not isinstance(raw_list, list):
        raise ValueError("providers must be a JSON list")
    parsed: List[DetectorProvider] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_list):
        provider = validate_provider_dict(
            item,
            idx,
            require_secrets_bin_exists=require_secrets_bin_exists,
        )
        if provider.id in seen_ids:
            raise ValueError(f"Duplicate provider id: {provider.id}")
        seen_ids.add(provider.id)
        parsed.append(provider)
    ordered = sorted(enumerate(parsed), key=lambda pair: (pair[1].priority, pair[0]))
    return tuple(item for _, item in ordered)


def _build_legacy_providers(
    *,
    primary_url: str,
    primary_model: str,
    primary_key_env: str,
    secrets_bin: str,
    fallback_enabled: bool,
    fallback_url: str,
    fallback_model: str,
) -> Tuple[DetectorProvider, ...]:
    providers: List[DetectorProvider] = [
        DetectorProvider(
            id="primary",
            name="Primary Detector",
            base_url=primary_url.rstrip("/"),
            model=primary_model,
            enabled=True,
            priority=10,
            api_key_env=primary_key_env,
            secrets_bin=secrets_bin,
        )
    ]
    if fallback_enabled or fallback_url:
        providers.append(
            DetectorProvider(
                id="fallback",
                name="Fallback Detector",
                base_url=fallback_url.rstrip("/"),
                model=fallback_model,
                enabled=fallback_enabled,
                priority=20,
                api_key_env="",
                secrets_bin="",
            )
        )
    return tuple(providers)


def _load_file_overrides(config_path: Path) -> Dict[str, Any]:
    if not config_path.exists():
        return {}
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Config root must be a JSON object: {config_path}")
    return raw


def load_config(config_path: Optional[Path] = None) -> ShieldConfig:
    """Load ShieldConfig with strict precedence: PROVIDERS_JSON > config providers > legacy."""
    resolved_path = Path(
        os.path.expanduser(
            str(config_path or os.environ.get("PROMPT_SHIELD_CONFIG", str(DEFAULT_CONFIG_PATH)))
        )
    )
    data = _load_file_overrides(resolved_path)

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

    raw_stamp = str(pick("privacy_stamp_path", "PROMPT_SHIELD_PRIVACY_STAMP", "")).strip()
    win_url = str(pick("windows_llm_url", "PROMPT_SHIELD_WIN_LLM_URL", "http://127.0.0.1:8080/v1")).rstrip("/")
    win_model = str(pick("windows_model", "PROMPT_SHIELD_WIN_MODEL", "qwen3-vl-8b"))
    win_secret = str(pick("windows_api_key_secret", "PROMPT_SHIELD_WIN_SECRET_KEY", "PROMPT_SHIELD_LLM_API_KEY"))
    raw_secrets = str(pick("secrets_bin", "PROMPT_SHIELD_SECRETS_BIN", DEFAULT_SECRETS_BIN)).strip()
    secrets_bin = _expand(raw_secrets) if raw_secrets else ""
    fb_enabled = _parse_bool(
        pick_any(
            ("fallback_llm_enabled", "fallback_mac_llm"),
            ("PROMPT_SHIELD_FALLBACK_LLM", "PROMPT_SHIELD_FALLBACK_MAC"),
            False,
        ),
        False,
    )
    fb_url = str(
        pick_any(
            ("fallback_llm_url", "mac_llm_url"),
            ("PROMPT_SHIELD_FALLBACK_LLM_URL", "PROMPT_SHIELD_MAC_LLM_URL"),
            "http://127.0.0.1:8081/v1",
        )
    ).rstrip("/")
    fb_model = str(
        pick_any(
            ("fallback_llm_model", "mac_model"),
            ("PROMPT_SHIELD_FALLBACK_LLM_MODEL", "PROMPT_SHIELD_MAC_MODEL"),
            "qwen3-8b-abliterated",
        )
    )

    providers_explicit = False
    env_providers_raw = os.environ.get("PROMPT_SHIELD_PROVIDERS_JSON", "").strip()
    if env_providers_raw:
        providers = parse_providers_list(json.loads(env_providers_raw))
        providers_explicit = True
    elif "providers" in data:
        providers = parse_providers_list(data["providers"])
        providers_explicit = True
    else:
        providers = _build_legacy_providers(
            primary_url=win_url,
            primary_model=win_model,
            primary_key_env=win_secret,
            secrets_bin=secrets_bin,
            fallback_enabled=fb_enabled,
            fallback_url=fb_url,
            fallback_model=fb_model,
        )

    cfg = ShieldConfig(
        upstream_magpie_url=str(
            pick("upstream_magpie_url", "PROMPT_SHIELD_UPSTREAM_URL", "http://127.0.0.1:3425/v1")
        ).rstrip("/"),
        providers=providers,
        windows_llm_url=win_url,
        windows_model=win_model,
        windows_api_key_secret=win_secret,
        secrets_bin=secrets_bin,
        fallback_mac_llm=fb_enabled,
        mac_llm_url=fb_url,
        mac_model=fb_model,
        vault_path=_expand(str(pick("vault_path", "PROMPT_SHIELD_VAULT_PATH", str(DEFAULT_VAULT_PATH)))),
        default_namespace=str(pick("default_namespace", "PROMPT_SHIELD_NAMESPACE", "default")),
        health_timeout_s=float(pick("health_timeout_s", "PROMPT_SHIELD_HEALTH_TIMEOUT", 2.0)),
        llm_timeout_s=float(pick("llm_timeout_s", "PROMPT_SHIELD_LLM_TIMEOUT", 90.0)),
        cooldown_s=float(pick("cooldown_s", "PROMPT_SHIELD_COOLDOWN_S", 15.0)),
        max_chunk_chars=int(pick("max_chunk_chars", "PROMPT_SHIELD_MAX_CHUNK_CHARS", 3500)),
        strict_blacklist=_parse_bool(pick("strict_blacklist", "PROMPT_SHIELD_STRICT_BLACKLIST", True), True),
        blacklist_terms=[str(t) for t in blacklist if str(t).strip()],
        offline_mode=raw_offline_mode,
        static_rules_path=_expand(
            str(pick("static_rules_path", "PROMPT_SHIELD_STATIC_RULES", str(DEFAULT_STATIC_RULES_PATH)))
        ),
        privacy_stamp_path=_expand(raw_stamp) if raw_stamp else "",
        config_path=str(resolved_path),
    )
    object.__setattr__(cfg, "_providers_explicit", providers_explicit)
    return cfg


def save_config_updates(
    config_path: Path,
    *,
    providers: Optional[Sequence[Any]] = None,
    offline_mode: Optional[str] = None,
    health_timeout_s: Optional[float] = None,
    strict_blacklist: Optional[bool] = None,
) -> ShieldConfig:
    """Validate and atomically persist config updates to config_path with 0600 permissions."""
    resolved = Path(os.path.expanduser(str(config_path)))
    existing = _load_file_overrides(resolved) if resolved.exists() else {}
    updated = dict(existing)

    if providers is not None:
        parsed_providers = parse_providers_list(list(providers), require_secrets_bin_exists=True)
        updated["providers"] = [p.to_dict() for p in parsed_providers]
    if offline_mode is not None:
        norm_mode = str(offline_mode).strip().lower()
        if norm_mode not in VALID_OFFLINE_MODES:
            raise ValueError(f"offline_mode must be one of {VALID_OFFLINE_MODES}")
        updated["offline_mode"] = norm_mode
    if health_timeout_s is not None:
        ht = float(health_timeout_s)
        if ht <= 0 or ht > 30:
            raise ValueError("health_timeout_s must be within (0, 30]")
        updated["health_timeout_s"] = ht
    if strict_blacklist is not None:
        updated["strict_blacklist"] = bool(strict_blacklist)

    resolved.parent.mkdir(parents=True, exist_ok=True)
    if resolved.parent.stat().st_uid == os.getuid() and str(resolved.parent.resolve()) not in ("/tmp", "/private/tmp"):
        os.chmod(resolved.parent, 0o700)

    tmp_path = resolved.parent / f"{resolved.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    payload = json.dumps(updated, indent=2, ensure_ascii=False) + "\n"
    try:
        tmp_path.write_text(payload, encoding="utf-8")
        os.chmod(tmp_path, 0o600)
        os.replace(str(tmp_path), str(resolved))
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    return load_config(resolved)
