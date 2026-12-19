"""Tests for static fallback rules, strict mode, sanitize-json CLI, and concurrent Vault writes."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

from prompt_shield.config import ShieldConfig
from prompt_shield.engine import RedactionEngine
from prompt_shield.llm_backend import BackendUnavailableError, DetectedSpan
from prompt_shield.static_rules import detect_static_spans, load_static_rules
from prompt_shield.vault import ShieldVault

REPO_ROOT = Path(__file__).resolve().parent.parent


class OfflineDetector:
    """Stub detector that always simulates an unreachable Windows LLM node."""

    def __init__(self) -> None:
        self.calls = 0

    def detect_sensitive_spans(self, text: str):
        self.calls += 1
        raise BackendUnavailableError("simulated Windows offline")


class ToggleDetector:
    """Stub detector that can toggle between offline and online."""

    def __init__(self, online: bool = False) -> None:
        self.online = online
        self.calls = 0

    def detect_sensitive_spans(self, text: str):
        self.calls += 1
        if not self.online:
            raise BackendUnavailableError("simulated Windows offline")
        findings = []
        if "新谐音词" in text:
            findings.append(DetectedSpan("新谐音词", "THEME"))
        return findings, "windows"


class StaticFallbackTests(unittest.TestCase):
    """Verify 3-tier offline fallback, custom static rules, and strict Fail-Closed."""

    def test_static_rules_file_and_builtin_matching(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rules_file = Path(tmp) / "static_rules.txt"
            rules_file.write_text(
                "# comment line\n"
                "ROLE:自定义角色词\n"
                "TAG:re:CODE-[0-9]{3}\n"
                "默认杂项词\n",
                encoding="utf-8",
            )
            rules = load_static_rules(str(rules_file))
            spans = detect_static_spans(
                "包含 PRIVATE_SAMPLE_TERM、SECRET-CODE-123、自定义角色词、CODE-808 和 默认杂项词",
                rules,
            )
            by_span = {item.span: item.category for item in spans}
            self.assertEqual(by_span["PRIVATE_SAMPLE_TERM"], "THEME")
            self.assertEqual(by_span["SECRET-CODE-123"], "TAG")
            self.assertEqual(by_span["自定义角色词"], "ROLE")
            self.assertEqual(by_span["CODE-808"], "TAG")
            self.assertEqual(by_span["默认杂项词"], "MISC")

    def test_offline_static_fallback_uses_vault_history_and_skips_permanent_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rules_file = Path(tmp) / "static_rules.txt"
            rules_file.write_text("THEME:自定义规则词\n", encoding="utf-8")
            vault = ShieldVault(str(Path(tmp) / "vault.db"))
            self.addCleanup(vault.close)
            vault.get_or_create_token("ns1", "历史沉淀词", "NAME", source="llm")

            detector = ToggleDetector(online=False)
            cfg = ShieldConfig(
                vault_path=str(Path(tmp) / "vault.db"),
                default_namespace="ns1",
                offline_mode="static_fallback",
                static_rules_path=str(rules_file),
            )
            engine = RedactionEngine(cfg, vault, detector)

            sample = "整理 历史沉淀词 与 自定义规则词 以及 新谐音词"
            res_offline = engine.sanitize_message_cached("user", sample, namespace="ns1")
            self.assertTrue(res_offline.degraded)
            self.assertEqual(res_offline.backend_used, "static_fallback")
            self.assertNotIn("历史沉淀词", res_offline.sanitized_text)
            self.assertNotIn("自定义规则词", res_offline.sanitized_text)
            self.assertIn("新谐音词", res_offline.sanitized_text)
            self.assertEqual(
                engine.restore_text(res_offline.sanitized_text, namespace="ns1").restored_text,
                sample,
            )

            # Degraded result must not pollute permanent message_cache when Windows comes online.
            detector.online = True
            res_online = engine.sanitize_message_cached("user", sample, namespace="ns1")
            self.assertFalse(res_online.degraded)
            self.assertEqual(res_online.backend_used, "windows")
            self.assertNotIn("新谐音词", res_online.sanitized_text)
            self.assertEqual(
                engine.restore_text(res_online.sanitized_text, namespace="ns1").restored_text,
                sample,
            )

    def test_strict_fail_closed_blocks_when_windows_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = ShieldVault(str(Path(tmp) / "vault.db"))
            self.addCleanup(vault.close)
            cfg = ShieldConfig(
                vault_path=str(Path(tmp) / "vault.db"),
                offline_mode="strict_fail_closed",
            )
            engine = RedactionEngine(cfg, vault, OfflineDetector())
            with self.assertRaises(BackendUnavailableError):
                engine.sanitize_text("整理 PRIVATE_SAMPLE_TERM 目录")

    def test_concurrent_vault_writes_begin_immediate_are_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "vault.db")
            vault = ShieldVault(db_path)
            self.addCleanup(vault.close)
            results: list[str] = []
            errors: list[Exception] = []
            lock = threading.Lock()

            def worker(idx: int) -> None:
                try:
                    t1 = vault.get_or_create_token("default", "共享并发词", "THEME")
                    t2 = vault.get_or_create_token("default", f"独立词_{idx}", "TAG")
                    with lock:
                        results.append(f"{t1}|{t2}")
                except Exception as exc:
                    with lock:
                        errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5)

            self.assertEqual(errors, [])
            shared_tokens = {r.split("|")[0] for r in results}
            self.assertEqual(len(shared_tokens), 1)

    def test_cli_sanitize_json_supports_static_fallback_and_strict_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT / "src")
            env["PROMPT_SHIELD_CONFIG"] = str(Path(tmp) / "none.json")
            env["PROMPT_SHIELD_VAULT_PATH"] = str(Path(tmp) / "vault.db")
            env["PROMPT_SHIELD_WIN_LLM_URL"] = "http://127.0.0.1:9/v1"
            env["PROMPT_SHIELD_HEALTH_TIMEOUT"] = "0.2"
            env["PROMPT_SHIELD_LLM_API_KEY"] = "test-dummy-key"

            req_fallback = json.dumps(
                {
                    "namespace": "cli_ns",
                    "offline_mode": "static_fallback",
                    "items": [{"id": "m1", "role": "user", "text": "目录 /media/PRIVATE_SAMPLE_TERM_01"}],
                },
                ensure_ascii=False,
            )
            p1 = subprocess.run(
                [sys.executable, "-m", "prompt_shield.cli", "sanitize-json"],
                input=req_fallback,
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)
            out1 = json.loads(p1.stdout)
            self.assertTrue(out1["ok"])
            self.assertTrue(out1["degraded"])
            self.assertNotIn("PRIVATE_SAMPLE_TERM", out1["items"][0]["sanitized_text"])

            req_strict = json.dumps(
                {
                    "namespace": "cli_ns",
                    "offline_mode": "strict_fail_closed",
                    "items": [{"id": "m2", "role": "user", "text": "另一段待检测文本"}],
                },
                ensure_ascii=False,
            )
            p2 = subprocess.run(
                [sys.executable, "-m", "prompt_shield.cli", "sanitize-json"],
                input=req_strict,
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            self.assertEqual(p2.returncode, 3)
            out2 = json.loads(p2.stdout)
            self.assertFalse(out2["ok"])
            self.assertEqual(out2["code"], "BackendUnavailableError")

    def test_cli_validate_rules_reports_valid_and_invalid_lines(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")

        p_ok = subprocess.run(
            [sys.executable, "-m", "prompt_shield.cli", "validate-rules"],
            input="# ok\nTHEME:示例词\nTAG:re:CODE-[0-9]{2}\n",
            capture_output=True,
            text=True,
            env=env,
            timeout=5,
            check=False,
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        d_ok = json.loads(p_ok.stdout)
        self.assertTrue(d_ok["ok"])
        self.assertEqual(d_ok["count"], 2)
        self.assertGreater(d_ok["builtin_summary"]["total"], 0)

        p_bad = subprocess.run(
            [sys.executable, "-m", "prompt_shield.cli", "validate-rules"],
            input="THEME:正常词\nTAG:re:[unclosed(\n",
            capture_output=True,
            text=True,
            env=env,
            timeout=5,
            check=False,
        )
        self.assertEqual(p_bad.returncode, 4)
        d_bad = json.loads(p_bad.stdout)
        self.assertFalse(d_bad["ok"])
        self.assertEqual(d_bad["errors"][0]["line"], 2)

    def test_cli_sandbox_isolated_preserves_token_ids_and_blocks_reveal_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            rules_file = Path(tmp) / "static_rules.txt"
            rules_file.write_text("THEME:演示测试词\n", encoding="utf-8")

            vault = ShieldVault(str(db_path))
            tok1 = vault.get_or_create_token("default", "先删词", "NAME", source="manual")
            tok2 = vault.get_or_create_token("default", "已有密词", "NAME", source="manual")
            vault.remove_mapping("default", tok1)
            before_stats = vault.count_stats("default")
            vault.close()

            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT / "src")
            env["PROMPT_SHIELD_CONFIG"] = str(Path(tmp) / "none.json")
            env["PROMPT_SHIELD_VAULT_PATH"] = str(db_path)
            env["PROMPT_SHIELD_STATIC_RULES"] = str(rules_file)
            env["PROMPT_SHIELD_WIN_LLM_URL"] = "http://127.0.0.1:9/v1"
            env["PROMPT_SHIELD_MAC_LLM_URL"] = "http://127.0.0.1:9/v1"
            env["PROMPT_SHIELD_HEALTH_TIMEOUT"] = "0.2"
            env["PROMPT_SHIELD_LLM_API_KEY"] = "test-dummy-key"

            # Even if sandbox_only=False is passed, real DB stays untouched and tok2 ID does not drift.
            p_sb = subprocess.run(
                [sys.executable, "-m", "prompt_shield.cli", "test-sanitize"],
                input=json.dumps(
                    {
                        "text": "包含 已有密词 和 演示测试词",
                        "namespace": "default",
                        "offline_mode": "static_fallback",
                        "sandbox_only": False,
                    },
                    ensure_ascii=False,
                ),
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            self.assertEqual(p_sb.returncode, 0, p_sb.stderr)
            d_sb = json.loads(p_sb.stdout)
            self.assertTrue(d_sb["ok"])
            self.assertTrue(d_sb["sandbox_only"])
            self.assertIn(tok2, d_sb["sanitized_text"])
            self.assertEqual(d_sb["restored_text"], "包含 已有密词 和 演示测试词")

            # Pasting raw existing token must NOT expand its plaintext in sandbox restored_text.
            p_bypass = subprocess.run(
                [sys.executable, "-m", "prompt_shield.cli", "test-sanitize"],
                input=json.dumps(
                    {"text": f"尝试探针 {tok2}", "namespace": "default", "offline_mode": "static_fallback"},
                    ensure_ascii=False,
                ),
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            self.assertEqual(p_bypass.returncode, 0, p_bypass.stderr)
            d_bypass = json.loads(p_bypass.stdout)
            self.assertNotIn("已有密词", d_bypass["restored_text"])
            self.assertIn(tok2, d_bypass["restored_text"])

            v_after = ShieldVault(str(db_path))
            self.addCleanup(v_after.close)
            self.assertEqual(v_after.count_stats("default"), before_stats)

    def test_cli_dict_stdin_reveal_and_status_probe_all(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT / "src")
            env["PROMPT_SHIELD_CONFIG"] = str(Path(tmp) / "none.json")
            env["PROMPT_SHIELD_VAULT_PATH"] = str(db_path)
            env["PROMPT_SHIELD_WIN_LLM_URL"] = "http://127.0.0.1:9/v1"
            env["PROMPT_SHIELD_MAC_LLM_URL"] = "http://127.0.0.1:9/v1"
            env["PROMPT_SHIELD_HEALTH_TIMEOUT"] = "0.2"
            env["PROMPT_SHIELD_LLM_API_KEY"] = "test-dummy-key"

            p_add = subprocess.run(
                [sys.executable, "-m", "prompt_shield.cli", "dict", "add", "--category", "NAME", "--stdin"],
                input="已有密词",
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            self.assertEqual(p_add.returncode, 0, p_add.stderr)
            tok = json.loads(p_add.stdout)["added"]

            p_ls = subprocess.run(
                [sys.executable, "-m", "prompt_shield.cli", "dict", "list"],
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            self.assertEqual(p_ls.returncode, 0, p_ls.stderr)
            self.assertNotIn("已有密词", p_ls.stdout)
            self.assertEqual(json.loads(p_ls.stdout)["items"][0]["raw_length"], 4)

            p_rev = subprocess.run(
                [sys.executable, "-m", "prompt_shield.cli", "dict", "reveal", tok],
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            self.assertEqual(p_rev.returncode, 0, p_rev.stderr)
            self.assertEqual(json.loads(p_rev.stdout)["raw"], "已有密词")

            p_st = subprocess.run(
                [sys.executable, "-m", "prompt_shield.cli", "status", "--probe-all"],
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            self.assertEqual(p_st.returncode, 0, p_st.stderr)
            st_data = json.loads(p_st.stdout)
            probed = st_data["backend"]["providers"]
            self.assertGreaterEqual(len(probed), 2)
            self.assertIsNotNone(probed[0]["latency_ms"])
            self.assertIsNotNone(probed[1]["latency_ms"])
            self.assertNotEqual(probed[1]["detail"], "disabled")


if __name__ == "__main__":
    unittest.main()
