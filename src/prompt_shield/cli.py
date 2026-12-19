"""CLI entrypoint for Prompt-Shield shared core, health status, and dictionary operations."""

from __future__ import annotations

import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
from typing import List, Optional

from .config import ShieldConfig, VALID_OFFLINE_MODES, load_config, save_config_updates
from .engine import RedactionEngine, ResidualSensitiveError, TOKEN_PATTERN
from .llm_backend import BackendError, LocalLLMBackend
from .static_rules import builtin_rules_summary, validate_rules_text
from .vault import ShieldVault, VALID_CATEGORIES, VaultError

MAX_SANDBOX_TEXT_CHARS = 50000


def _build_runtime(config: ShieldConfig) -> tuple[ShieldVault, LocalLLMBackend, RedactionEngine]:
    vault = ShieldVault(config.vault_path)
    backend = LocalLLMBackend(config)
    engine = RedactionEngine(config, vault, backend)
    return vault, backend, engine


def _cmd_status(config: ShieldConfig, args: argparse.Namespace) -> int:
    vault, backend, _ = _build_runtime(config)
    try:
        ns = args.namespace or config.default_namespace
        count, epoch = vault.count_stats(ns)
        backend_info = backend.health_summary(probe_all=bool(getattr(args, "probe_all", False)))
        summary = {
            "upstream_magpie": config.upstream_magpie_url,
            "config_path": config.config_path,
            "vault_path": str(vault.db_path),
            "namespace": ns,
            "offline_mode": config.offline_mode,
            "health_timeout_s": config.health_timeout_s,
            "strict_blacklist": config.strict_blacklist,
            "static_rules_path": config.static_rules_path,
            "mapping_count": count,
            "rules_epoch": epoch,
            "backend": backend_info,
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0 if (backend_info["ready"] or config.offline_mode == "static_fallback") else 1
    finally:
        vault.close()


def _cmd_config(config: ShieldConfig, args: argparse.Namespace) -> int:
    """Read or atomically update detector providers and offline fallback policy."""
    if args.config_action == "get":
        print(
            json.dumps(
                {
                    "ok": True,
                    "config_path": config.config_path,
                    "offline_mode": config.offline_mode,
                    "health_timeout_s": config.health_timeout_s,
                    "strict_blacklist": config.strict_blacklist,
                    "providers": [p.to_dict() for p in config.effective_providers()],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        print(json.dumps({"ok": False, "error": "Invalid JSON stdin"}, ensure_ascii=False))
        return 2
    if not isinstance(payload, dict):
        print(json.dumps({"ok": False, "error": "Payload must be a JSON object"}, ensure_ascii=False))
        return 2

    try:
        updated = save_config_updates(
            Path(config.config_path),
            providers=payload.get("providers") if "providers" in payload else None,
            offline_mode=payload.get("offline_mode") if "offline_mode" in payload else None,
            health_timeout_s=payload.get("health_timeout_s") if "health_timeout_s" in payload else None,
            strict_blacklist=payload.get("strict_blacklist") if "strict_blacklist" in payload else None,
        )
    except (ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 4

    _touch_privacy_stamp(updated)
    print(
        json.dumps(
            {
                "ok": True,
                "config_path": updated.config_path,
                "offline_mode": updated.offline_mode,
                "health_timeout_s": updated.health_timeout_s,
                "strict_blacklist": updated.strict_blacklist,
                "providers": [p.to_dict() for p in updated.effective_providers()],
            },
            ensure_ascii=False,
        )
    )
    return 0


def _cmd_sanitize(config: ShieldConfig, args: argparse.Namespace) -> int:
    text = args.text if args.text is not None else sys.stdin.read()
    vault, _, engine = _build_runtime(config)
    try:
        res = engine.sanitize_text(
            text,
            namespace=args.namespace or config.default_namespace,
            use_llm=not args.vault_only,
        )
        if args.json:
            print(
                json.dumps(
                    {
                        "sanitized_text": res.sanitized_text,
                        "replaced_count": res.replaced_count,
                        "new_tokens_created": res.new_tokens_created,
                        "backend_used": res.backend_used,
                        "degraded": res.degraded,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            sys.stdout.write(res.sanitized_text)
        return 0
    finally:
        vault.close()


def _cmd_sanitize_json(config: ShieldConfig, _args: argparse.Namespace) -> int:
    """Batch-sanitize JSON items from stdin for Magpie Bun plugin delegation."""
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        print(json.dumps({"ok": False, "code": "invalid_json", "message": "Invalid JSON stdin"}))
        return 2
    if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
        print(json.dumps({"ok": False, "code": "invalid_payload", "message": "Missing items list"}))
        return 2

    overrides = {}
    if isinstance(payload.get("offline_mode"), str) and payload["offline_mode"] in VALID_OFFLINE_MODES:
        overrides["offline_mode"] = payload["offline_mode"]
    if isinstance(payload.get("fallback_mac_llm"), bool):
        overrides["fallback_mac_llm"] = payload["fallback_mac_llm"]
    if isinstance(payload.get("strict_blacklist"), bool):
        overrides["strict_blacklist"] = payload["strict_blacklist"]
    if overrides:
        config = replace(config, **overrides)

    namespace = str(payload.get("namespace") or config.default_namespace)
    vault: Optional[ShieldVault] = None
    try:
        vault, _, engine = _build_runtime(config)
        results = []
        any_degraded = False
        for entry in payload["items"]:
            if not isinstance(entry, dict):
                continue
            item_id = str(entry.get("id", ""))
            role = str(entry.get("role", "user"))
            text = str(entry.get("text", ""))
            res = engine.sanitize_message_cached(role, text, namespace=namespace)
            if res.degraded:
                any_degraded = True
            results.append(
                {
                    "id": item_id,
                    "sanitized_text": res.sanitized_text,
                    "replaced_count": res.replaced_count,
                    "new_tokens_created": res.new_tokens_created,
                    "backend_used": res.backend_used,
                    "cache_hit": res.cache_hit,
                    "degraded": res.degraded,
                }
            )
        print(
            json.dumps(
                {
                    "ok": True,
                    "namespace": namespace,
                    "degraded": any_degraded,
                    "items": results,
                },
                ensure_ascii=False,
            )
        )
        return 0
    except (BackendError, VaultError, ResidualSensitiveError) as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "code": type(exc).__name__,
                    "message": str(exc),
                },
                ensure_ascii=False,
            )
        )
        return 3
    finally:
        if vault is not None:
            vault.close()


def _cmd_restore(config: ShieldConfig, args: argparse.Namespace) -> int:
    text = args.text if args.text is not None else sys.stdin.read()
    vault, _, engine = _build_runtime(config)
    try:
        res = engine.restore_text(
            text,
            namespace=args.namespace or config.default_namespace,
        )
        if args.json:
            print(
                json.dumps(
                    {
                        "restored_text": res.restored_text,
                        "restored_count": res.restored_count,
                        "unknown_tokens": list(res.unknown_tokens),
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            sys.stdout.write(res.restored_text)
        return 0
    finally:
        vault.close()


def _touch_privacy_stamp(config: ShieldConfig) -> None:
    """Bump optional Magpie privacyRules stamp file so RulePack refreshes cached detections."""
    candidates = []
    if config.privacy_stamp_path:
        candidates.append(Path(config.privacy_stamp_path))
    repo_stamp = Path(__file__).resolve().parents[2] / "magpie-privacy-rules" / "epoch.stamp"
    if repo_stamp.parent.is_dir():
        candidates.append(repo_stamp)
    now_str = f"{time.time_ns()}\n"
    for target in candidates:
        try:
            target.write_text(now_str, encoding="utf-8")
        except OSError:
            pass


def _cmd_dict(config: ShieldConfig, args: argparse.Namespace) -> int:
    vault, _, engine = _build_runtime(config)
    ns = args.namespace or config.default_namespace
    try:
        if args.dict_action == "add":
            term = sys.stdin.read().strip() if getattr(args, "stdin", False) else (args.term or "")
            if not term:
                print(json.dumps({"ok": False, "error": "Empty term"}, ensure_ascii=False))
                return 2
            created = engine.add_manual_terms([(term, args.category)], namespace=ns)
            _touch_privacy_stamp(config)
            print(json.dumps({"added": created[0][1], "category": args.category}, ensure_ascii=False))
            return 0
        if args.dict_action == "rm":
            target = sys.stdin.read().strip() if getattr(args, "stdin", False) else (args.target or "")
            if not target:
                print(json.dumps({"removed": False, "error": "Empty target"}, ensure_ascii=False))
                return 2
            ok = vault.remove_mapping(ns, target)
            if ok:
                _touch_privacy_stamp(config)
            print(json.dumps({"removed": ok}, ensure_ascii=False))
            return 0 if ok else 1
        if args.dict_action == "reveal":
            raw = vault.lookup_token(ns, args.token)
            if raw is None:
                print(json.dumps({"found": False, "token": args.token}, ensure_ascii=False))
                return 1
            records = [r for r in vault.list_mappings(ns) if r.token == args.token]
            rec = records[0] if records else None
            print(
                json.dumps(
                    {
                        "found": True,
                        "token": args.token,
                        "category": rec.category if rec else "MISC",
                        "source": rec.source if rec else "unknown",
                        "raw": raw,
                    },
                    ensure_ascii=False,
                )
            )
            return 0
        records = vault.list_mappings(ns)
        if args.show_raw:
            out = [
                {
                    "token": r.token,
                    "category": r.category,
                    "source": r.source,
                    "raw_length": len(r.raw_span),
                    "raw": r.raw_span,
                }
                for r in records
            ]
        else:
            out = [
                {
                    "token": r.token,
                    "category": r.category,
                    "source": r.source,
                    "raw_length": len(r.raw_span),
                }
                for r in records
            ]
        print(json.dumps({"namespace": ns, "count": len(out), "items": out}, ensure_ascii=False, indent=2))
        return 0
    finally:
        vault.close()


def _snapshot_vault_for_sandbox(real_db_path: Path, sandbox_db_path: Path) -> None:
    """Copy a consistent read-only SQLite snapshot into sandbox_db_path without writing real_db_path."""
    if not real_db_path.exists():
        return
    uri = f"file:{real_db_path}?mode=ro"
    src_conn: Optional[sqlite3.Connection] = None
    dst_conn: Optional[sqlite3.Connection] = None
    try:
        src_conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        dst_conn = sqlite3.connect(str(sandbox_db_path))
        src_conn.backup(dst_conn)
        os.chmod(sandbox_db_path, 0o600)
    except (OSError, sqlite3.Error) as exc:
        raise VaultError(f"Sandbox snapshot failed: {type(exc).__name__}") from exc
    finally:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()


def _cmd_validate_rules(config: ShieldConfig, args: argparse.Namespace) -> int:
    """Validate static rules text line-by-line and emit structured JSON."""
    if args.file:
        content = Path(os.path.expanduser(args.file)).read_text(encoding="utf-8")
    else:
        content = sys.stdin.read()
    count, errors = validate_rules_text(content)
    ok = len(errors) == 0
    print(
        json.dumps(
            {
                "ok": ok,
                "count": count,
                "errors": errors,
                "static_rules_path": os.path.expanduser(config.static_rules_path),
                "builtin_summary": builtin_rules_summary(),
            },
            ensure_ascii=False,
        )
    )
    return 0 if ok else 4


def _apply_payload_overrides(config: ShieldConfig, payload: dict) -> ShieldConfig:
    overrides = {}
    if isinstance(payload.get("offline_mode"), str) and payload["offline_mode"] in VALID_OFFLINE_MODES:
        overrides["offline_mode"] = payload["offline_mode"]
    if isinstance(payload.get("fallback_mac_llm"), bool):
        overrides["fallback_mac_llm"] = payload["fallback_mac_llm"]
    if isinstance(payload.get("strict_blacklist"), bool):
        overrides["strict_blacklist"] = payload["strict_blacklist"]
    return replace(config, **overrides) if overrides else config


def _cmd_test_sanitize(config: ShieldConfig, _args: argparse.Namespace) -> int:
    """Run sanitize + restore strictly inside an isolated temp Vault snapshot with zero writes to real DB."""
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        print(json.dumps({"ok": False, "code": "invalid_json", "message": "Invalid JSON stdin"}))
        return 2
    if not isinstance(payload, dict) or not isinstance(payload.get("text"), str):
        print(json.dumps({"ok": False, "code": "invalid_payload", "message": "Missing text string"}))
        return 2
    text = payload["text"]
    if len(text) > MAX_SANDBOX_TEXT_CHARS:
        print(
            json.dumps(
                {
                    "ok": False,
                    "code": "text_too_large",
                    "message": f"Text exceeds {MAX_SANDBOX_TEXT_CHARS} characters",
                }
            )
        )
        return 2

    cfg = _apply_payload_overrides(config, payload)
    namespace = str(payload.get("namespace") or cfg.default_namespace)
    started = time.monotonic()
    real_path = Path(os.path.expanduser(cfg.vault_path))

    with tempfile.TemporaryDirectory(prefix="ps-sandbox-") as tmp_dir:
        sandbox_db = Path(tmp_dir) / "sandbox.db"
        try:
            _snapshot_vault_for_sandbox(real_path, sandbox_db)
        except VaultError as exc:
            elapsed_ms = int(round((time.monotonic() - started) * 1000))
            print(
                json.dumps(
                    {
                        "ok": False,
                        "sandbox_only": True,
                        "code": type(exc).__name__,
                        "message": str(exc),
                        "elapsed_ms": elapsed_ms,
                    },
                    ensure_ascii=False,
                )
            )
            return 3
        tmp_cfg = replace(cfg, vault_path=str(sandbox_db))
        vault, _, engine = _build_runtime(tmp_cfg)
        try:
            return _emit_test_sanitize_result(engine, vault, text, namespace, started)
        finally:
            vault.close()


def _restore_sandbox_safely(
    sanitized_text: str,
    original_text: str,
    token_map: dict[str, str],
) -> str:
    """Restore only tokens introduced during sanitization, never expanding pre-existing input tokens."""
    preexisting = set(TOKEN_PATTERN.findall(original_text))

    def _replace(match) -> str:
        tok = match.group(0)
        if tok in preexisting:
            return tok
        return token_map.get(tok, tok)

    return TOKEN_PATTERN.sub(_replace, sanitized_text)


def _emit_test_sanitize_result(
    engine: RedactionEngine,
    vault: ShieldVault,
    text: str,
    namespace: str,
    started: float,
) -> int:
    try:
        san = engine.sanitize_text(text, namespace=namespace, use_llm=True)
        token_map = vault.get_token_map(namespace)
        restored_text = _restore_sandbox_safely(san.sanitized_text, text, token_map)
        elapsed_ms = int(round((time.monotonic() - started) * 1000))
        print(
            json.dumps(
                {
                    "ok": True,
                    "sandbox_only": True,
                    "sanitized_text": san.sanitized_text,
                    "restored_text": restored_text,
                    "replaced_count": san.replaced_count,
                    "new_tokens_created": san.new_tokens_created,
                    "backend_used": san.backend_used,
                    "degraded": san.degraded,
                    "roundtrip_exact": restored_text == text,
                    "elapsed_ms": elapsed_ms,
                },
                ensure_ascii=False,
            )
        )
        return 0
    except (BackendError, VaultError, ResidualSensitiveError) as exc:
        elapsed_ms = int(round((time.monotonic() - started) * 1000))
        print(
            json.dumps(
                {
                    "ok": False,
                    "sandbox_only": True,
                    "code": type(exc).__name__,
                    "message": str(exc),
                    "elapsed_ms": elapsed_ms,
                },
                ensure_ascii=False,
            )
        )
        return 3


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(prog="prompt-shield")
    parser.add_argument("--config", help="Optional path to config.json")
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Inspect detector providers, offline policy, and vault health")
    p_status.add_argument("--namespace", help="Vault namespace")
    p_status.add_argument("--probe-all", action="store_true", help="Probe all configured providers including disabled")

    p_cfg = sub.add_parser("config", help="Read or update detector providers and offline fallback settings")
    c_sub = p_cfg.add_subparsers(dest="config_action", required=True)
    c_sub.add_parser("get", help="Print effective providers and fallback settings as JSON")
    c_sub.add_parser("set", help="Validate and atomically save providers/offline_mode from JSON stdin")

    p_san = sub.add_parser("sanitize", help="Sanitize text from argument or stdin")
    p_san.add_argument("text", nargs="?", help="Input text (reads stdin if omitted)")
    p_san.add_argument("--namespace", help="Vault namespace")
    p_san.add_argument("--vault-only", action="store_true", help="Use only Vault dictionary")
    p_san.add_argument("--json", action="store_true", help="Output JSON summary")

    sub.add_parser("sanitize-json", help="Batch-sanitize JSON items from stdin")
    sub.add_parser("test-sanitize", help="Run isolated sandbox sanitize+restore test from JSON stdin")

    p_val = sub.add_parser("validate-rules", help="Validate static rules syntax line-by-line")
    p_val.add_argument("--file", help="Optional path to rules file (reads stdin if omitted)")

    p_res = sub.add_parser("restore", help="Restore tokens locally from argument or stdin")
    p_res.add_argument("text", nargs="?", help="Tokenized text (reads stdin if omitted)")
    p_res.add_argument("--namespace", help="Vault namespace")
    p_res.add_argument("--json", action="store_true", help="Output JSON summary")

    p_dict = sub.add_parser("dict", help="Manage local deterministic dictionary entries")
    p_dict.add_argument("--namespace", help="Vault namespace")
    d_sub = p_dict.add_subparsers(dest="dict_action", required=True)
    d_add = d_sub.add_parser("add", help="Add a term to the local Vault")
    d_add.add_argument("term", nargs="?", help="Exact term to redact (or use --stdin)")
    d_add.add_argument("--stdin", action="store_true", help="Read term from stdin")
    d_add.add_argument("--category", default="MISC", choices=list(VALID_CATEGORIES))
    d_rm = d_sub.add_parser("rm", help="Remove a term or token from the Vault")
    d_rm.add_argument("target", nargs="?", help="Token or exact raw term (or use --stdin)")
    d_rm.add_argument("--stdin", action="store_true", help="Read target from stdin")
    d_ls = d_sub.add_parser("list", help="List registered tokens")
    d_ls.add_argument("--show-raw", action="store_true", help="Include raw text locally")
    d_rev = d_sub.add_parser("reveal", help="Reveal raw text for a single token")
    d_rev.add_argument("token", help="Exact token to reveal")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    config = load_config(Path(args.config)) if args.config else load_config()

    handlers = {
        "status": _cmd_status,
        "config": _cmd_config,
        "sanitize": _cmd_sanitize,
        "sanitize-json": _cmd_sanitize_json,
        "test-sanitize": _cmd_test_sanitize,
        "validate-rules": _cmd_validate_rules,
        "restore": _cmd_restore,
        "dict": _cmd_dict,
    }
    return handlers[args.command](config, args)


if __name__ == "__main__":
    raise SystemExit(main())
