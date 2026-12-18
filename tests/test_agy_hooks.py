"""End-to-end tests for the Antigravity native plugin hook_entry.py."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from prompt_shield.vault import ShieldVault

REPO_ROOT = Path(__file__).resolve().parent.parent
HOOK_SCRIPT = REPO_ROOT / ".agents" / "plugins" / "prompt-shield" / "scripts" / "hook_entry.py"


class AntigravityHooksTests(unittest.TestCase):
    """Verify PreInvocation, PostToolUse, PreToolUse, and Fail-Open -> Fail-Closed conversion."""

    def _run_hook(
        self,
        payload: dict,
        vault_path: Path,
        offline_mode: str = "static_fallback",
        extra_env: dict | None = None,
    ) -> tuple[int, dict]:
        env = dict(os.environ)
        env["PROMPT_SHIELD_CONFIG"] = str(vault_path.parent / "none.json")
        env["PROMPT_SHIELD_STATIC_RULES"] = str(vault_path.parent / "empty_rules.txt")
        env["PROMPT_SHIELD_VAULT_PATH"] = str(vault_path)
        env["PROMPT_SHIELD_WIN_LLM_URL"] = "http://127.0.0.1:9/v1"
        env["PROMPT_SHIELD_HEALTH_TIMEOUT"] = "0.2"
        env["PROMPT_SHIELD_OFFLINE_MODE"] = offline_mode
        env["PROMPT_SHIELD_LLM_API_KEY"] = "test-dummy-key"
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            [sys.executable, str(HOOK_SCRIPT)],
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True,
            text=True,
            env=env,
            timeout=5,
            check=False,
        )
        parsed = json.loads(proc.stdout.strip())
        return proc.returncode, parsed

    def test_pre_invocation_terminates_sensitive_prompt_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "vault.db"
            art_dir = Path(tmp) / "artifacts"
            payload = {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "conv-1",
                "artifactDirectoryPath": str(art_dir),
                "lastUserInput": "请整理目录 /media/PRIVATE_SAMPLE_TERM合集",
            }
            code, res = self._run_hook(payload, vault_path)
            self.assertEqual(code, 0)
            self.assertEqual(res.get("terminationBehavior"), "terminate")
            err_msg = res["injectSteps"][0]["errorMessage"]["userMessage"]
            self.assertIn("‹PS:", err_msg)
            self.assertNotIn("PRIVATE_SAMPLE_TERM", err_msg)

            # Follow-up invocationNum > 0 in same turn is skipped immediately.
            code2, res2 = self._run_hook({**payload, "invocationNum": 1}, vault_path)
            self.assertEqual(code2, 0)
            self.assertEqual(res2, {})

            # Internal Orca agent mail envelope must pass through untouched.
            mail_payload = {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "conv-mail",
                "lastUserInput": "──── From: STRUCTWORKER_1 (worker_done) ────\n[Agent mail. result PostToolUse Fail-Open]",
            }
            code3, res3 = self._run_hook(mail_payload, vault_path)
            self.assertEqual(code3, 0)
            self.assertEqual(res3, {})

    def test_pre_invocation_strict_mode_exits_zero_with_terminate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "vault.db"
            payload = {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "conv-strict",
                "lastUserInput": "普通文本但严格模式需要本地模型",
            }
            code, res = self._run_hook(payload, vault_path, offline_mode="strict_fail_closed")
            self.assertEqual(code, 0)
            self.assertEqual(res.get("terminationBehavior"), "terminate")
            self.assertIn("Fail-Closed", res["injectSteps"][0]["errorMessage"]["userMessage"])

    def test_post_tool_use_redacts_result_in_place_and_masks_on_strict_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "vault.db"
            payload = {
                "hookEventName": "PostToolUse",
                "toolCall": {"id": "t1", "name": "run_command", "args": {"CommandLine": "ls"}},
                "result": "file_a.mp4\n/media/PRIVATE_SAMPLE_TERM_高清.mp4\n",
            }
            code, res = self._run_hook(payload, vault_path, offline_mode="static_fallback")
            self.assertEqual(code, 0)
            self.assertIn("overwriteResult", res)
            self.assertNotIn("PRIVATE_SAMPLE_TERM", res["overwriteResult"])
            self.assertIn("‹PS:", res["overwriteResult"])
            self.assertIn("静态规则兜底", res["overwriteResult"])

            code_strict, res_strict = self._run_hook(
                payload, vault_path, offline_mode="strict_fail_closed"
            )
            self.assertEqual(code_strict, 0)
            self.assertIn("Fail-Closed", res_strict.get("overwriteResult", ""))
            self.assertNotIn("PRIVATE_SAMPLE_TERM", res_strict.get("overwriteResult", ""))

    def test_pre_tool_use_restores_nested_args_denies_unknown_and_asks_on_destructive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "vault.db"
            vault = ShieldVault(str(vault_path))
            tok_dir = vault.get_or_create_token("default", "示例目录名", "NAME")
            tok_meta = vault.get_or_create_token("default", "危险;注入$(id)", "NAME")
            vault.close()

            # 1) Nested MCP object: deep copy preserves sibling keys during top-level overwrite.
            code1, res1 = self._run_hook(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {
                        "id": "t2",
                        "name": "mcp_custom",
                        "args": {
                            "Arguments": {"path": f"/media/{tok_dir}/01.mp4", "keep": 123},
                            "ServerName": "media",
                        },
                    },
                },
                vault_path,
            )
            self.assertEqual(code1, 0)
            self.assertEqual(res1["decision"], "allow")
            self.assertEqual(
                res1["overwrite"]["Arguments"],
                {"path": "/media/示例目录名/01.mp4", "keep": 123},
            )
            self.assertNotIn("ServerName", res1["overwrite"])

            # 2) Unknown hallucinated token must be denied.
            code2, res2 = self._run_hook(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {
                        "id": "t3",
                        "name": "read_file",
                        "args": {"Path": "/media/‹PS:MISC_999›.txt"},
                    },
                },
                vault_path,
            )
            self.assertEqual(code2, 0)
            self.assertEqual(res2["decision"], "deny")

            # 3) Destructive mv command or shell metacharacters downgrade to ask.
            code3, res3 = self._run_hook(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {
                        "id": "t4",
                        "name": "run_command",
                        "args": {"CommandLine": f"mv '/media/{tok_dir}' '/media/archive/'"},
                    },
                },
                vault_path,
            )
            self.assertEqual(code3, 0)
            self.assertEqual(res3["decision"], "ask")
            self.assertIn("示例目录名", res3["overwrite"]["CommandLine"])

            code4, res4 = self._run_hook(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {
                        "id": "t5",
                        "name": "run_command",
                        "args": {"CommandLine": f"ls '/media/{tok_meta}'"},
                    },
                },
                vault_path,
            )
            self.assertEqual(code4, 0)
            self.assertEqual(res4["decision"], "ask")


if __name__ == "__main__":
    unittest.main()
