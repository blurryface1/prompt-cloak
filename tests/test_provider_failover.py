"""Tests for generic multi-provider failover, cooldown TTL, config validation, and hot reload."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

from prompt_shield.config import (
    DetectorProvider,
    ShieldConfig,
    load_config,
    save_config_updates,
)
from prompt_shield.engine import RedactionEngine
from prompt_shield.llm_backend import BackendUnavailableError, LocalLLMBackend
from prompt_shield.vault import ShieldVault

REPO_ROOT = Path(__file__).resolve().parent.parent
HELPER_BIN = REPO_ROOT / "magpie-privacy-rules" / "bin" / "privacy-helper"


class _MockDetectorServer:
    """Lightweight local HTTP server simulating an OpenAI-compatible detector endpoint."""

    def __init__(self, mode: str = "ok", hit_span: str = "演示机密词") -> None:
        self.mode = mode
        self.hit_span = hit_span
        self.models_hits = 0
        self.chat_hits = 0
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                parent.models_hits += 1
                if parent.mode == "down":
                    self.send_response(503)
                    self.end_headers()
                    return
                body = json.dumps({"object": "list", "data": [{"id": "mock"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:  # noqa: N802
                parent.chat_hits += 1
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length) if length > 0 else b""
                if parent.mode == "http500":
                    self.send_response(500)
                    self.end_headers()
                    return
                if parent.mode == "bad_json":
                    content = "not valid json"
                else:
                    content = json.dumps(
                        {"findings": [{"span": parent.hit_span, "category": "THEME"}]},
                        ensure_ascii=False,
                    )
                reply = json.dumps(
                    {"choices": [{"message": {"role": "assistant", "content": content}}]},
                    ensure_ascii=False,
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}/v1"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


class ProviderFailoverTests(unittest.TestCase):
    """Verify priority failover, inference error switch, cooldown skip, validation, and hot reload."""

    def test_priority_failover_on_inference_500_and_cooldown_skip(self) -> None:
        srv_a = _MockDetectorServer(mode="http500", hit_span="演示机密词")
        srv_b = _MockDetectorServer(mode="ok", hit_span="演示机密词")
        self.addCleanup(srv_a.close)
        self.addCleanup(srv_b.close)

        cfg = ShieldConfig(
            providers=(
                DetectorProvider(id="provider-a", name="Provider A", base_url=srv_a.base_url, model="m-a", priority=10),
                DetectorProvider(id="provider-b", name="Provider B", base_url=srv_b.base_url, model="m-b", priority=20),
            ),
            health_timeout_s=1.0,
            llm_timeout_s=5.0,
            cooldown_s=30.0,
        )
        backend = LocalLLMBackend(cfg)

        spans1, used1 = backend.detect_sensitive_spans("文本包含 演示机密词")
        self.assertEqual(used1, "provider-b")
        self.assertEqual([s.span for s in spans1], ["演示机密词"])
        self.assertEqual(srv_a.chat_hits, 1)
        self.assertEqual(srv_b.chat_hits, 1)

        # Second call must skip cooled-down provider-a with 0 network probes.
        spans2, used2 = backend.detect_sensitive_spans("再次包含 演示机密词")
        self.assertEqual(used2, "provider-b")
        self.assertEqual([s.span for s in spans2], ["演示机密词"])
        self.assertEqual(srv_a.models_hits, 1)
        self.assertEqual(srv_a.chat_hits, 1)
        self.assertEqual(srv_b.chat_hits, 2)

    def test_explicit_empty_providers_ignores_legacy_env_and_supports_pure_static(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            rules_path = Path(tmp) / "static_rules.txt"
            vault_path = Path(tmp) / "vault.db"
            cfg_path.write_text(
                json.dumps({"providers": [], "offline_mode": "static_fallback"}),
                encoding="utf-8",
            )
            rules_path.write_text("THEME:纯静态词\n", encoding="utf-8")

            old_env = os.environ.get("PROMPT_SHIELD_WIN_LLM_URL")
            os.environ["PROMPT_SHIELD_WIN_LLM_URL"] = "http://127.0.0.1:9999/v1"
            try:
                cfg = load_config(cfg_path)
                self.assertEqual(cfg.effective_providers(), ())
            finally:
                if old_env is None:
                    os.environ.pop("PROMPT_SHIELD_WIN_LLM_URL", None)
                else:
                    os.environ["PROMPT_SHIELD_WIN_LLM_URL"] = old_env

            vault = ShieldVault(str(vault_path))
            self.addCleanup(vault.close)
            static_cfg = ShieldConfig(
                providers=(),
                vault_path=str(vault_path),
                static_rules_path=str(rules_path),
                offline_mode="static_fallback",
            )
            object.__setattr__(static_cfg, "_providers_explicit", True)
            engine = RedactionEngine(static_cfg, vault, LocalLLMBackend(static_cfg))
            res = engine.sanitize_text("整理 纯静态词 目录")
            self.assertTrue(res.degraded)
            self.assertEqual(res.backend_used, "static_fallback")
            self.assertNotIn("纯静态词", res.sanitized_text)

            strict_cfg = ShieldConfig(
                providers=(),
                vault_path=str(vault_path),
                static_rules_path=str(rules_path),
                offline_mode="strict_fail_closed",
            )
            object.__setattr__(strict_cfg, "_providers_explicit", True)
            strict_engine = RedactionEngine(strict_cfg, vault, LocalLLMBackend(strict_cfg))
            with self.assertRaises(BackendUnavailableError):
                strict_engine.sanitize_text("整理 纯静态词 目录")

    def test_config_validation_rejects_plaintext_keys_embedded_creds_and_bad_secrets_bin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"

            with self.assertRaises(ValueError):
                save_config_updates(
                    cfg_path,
                    providers=[
                        {
                            "id": "p1",
                            "name": "Bad Key",
                            "base_url": "http://127.0.0.1:8080/v1",
                            "model": "m1",
                            "api_key_env": "sk-live-secret-12345",
                        }
                    ],
                )

            with self.assertRaises(ValueError):
                save_config_updates(
                    cfg_path,
                    providers=[
                        {
                            "id": "p2",
                            "name": "Embedded Cred",
                            "base_url": "http://user:pass@127.0.0.1:8080/v1",
                            "model": "m1",
                        }
                    ],
                )

            with self.assertRaises(ValueError):
                save_config_updates(
                    cfg_path,
                    providers=[
                        {
                            "id": "p3",
                            "name": "Bad Bin",
                            "base_url": "http://127.0.0.1:8080/v1",
                            "model": "m1",
                            "secrets_bin": "/bin/sh -c evil",
                        }
                    ],
                )

            with self.assertRaises(ValueError):
                save_config_updates(
                    cfg_path,
                    providers=[
                        {
                            "id": "p4",
                            "name": "Bad Port",
                            "base_url": "http://127.0.0.1:abc/v1",
                            "model": "m1",
                        }
                    ],
                )

            saved = save_config_updates(
                cfg_path,
                providers=[
                    {
                        "id": "prov-b",
                        "name": "Provider B",
                        "base_url": "http://127.0.0.1:8082/v1",
                        "model": "m-b",
                        "priority": 20,
                    },
                    {
                        "id": "prov-a",
                        "name": "Provider A",
                        "base_url": "http://127.0.0.1:8080/v1",
                        "model": "m-a",
                        "priority": 10,
                        "api_key_env": "LOCAL_LLM_API_KEY",
                    },
                ],
                offline_mode="static_fallback",
            )
            self.assertEqual([p.id for p in saved.effective_providers()], ["prov-a", "prov-b"])
            self.assertEqual(cfg_path.stat().st_mode & 0o777, 0o600)

    def test_deadline_budget_exhaustion_stops_remaining_providers(self) -> None:
        srv_b = _MockDetectorServer(mode="ok", hit_span="演示机密词")
        self.addCleanup(srv_b.close)
        cfg = ShieldConfig(
            providers=(
                DetectorProvider(
                    id="prov-invalid",
                    name="Invalid URL",
                    base_url="http://127.0.0.1:abc/v1",
                    model="m-a",
                    priority=10,
                ),
                DetectorProvider(
                    id="prov-b",
                    name="Provider B",
                    base_url=srv_b.base_url,
                    model="m-b",
                    priority=20,
                ),
            ),
            health_timeout_s=0.5,
            llm_timeout_s=5.0,
        )
        backend = LocalLLMBackend(cfg)
        with self.assertRaises(BackendUnavailableError) as ctx:
            backend.detect_sensitive_spans("演示机密词", timeout_override_s=0.1)
        self.assertIn("deadline_exhausted", str(ctx.exception))
        self.assertEqual(srv_b.models_hits, 0)

        spans, used = backend.detect_sensitive_spans("包含 演示机密词", timeout_override_s=5.0)
        self.assertEqual(used, "prov-b")
        self.assertEqual([s.span for s in spans], ["演示机密词"])

    def test_privacy_helper_hot_reloads_valid_config_and_survives_malformed_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            db_path = Path(tmp) / "vault.db"
            rules_path = Path(tmp) / "static_rules.txt"
            rules_path.write_text("THEME:热重载测试词\n", encoding="utf-8")
            cfg_path.write_text(
                json.dumps(
                    {
                        "providers": [],
                        "offline_mode": "static_fallback",
                        "vault_path": str(db_path),
                        "static_rules_path": str(rules_path),
                    }
                ),
                encoding="utf-8",
            )

            env = dict(os.environ)
            env["PROMPT_SHIELD_PYTHON"] = sys.executable
            env["PROMPT_SHIELD_CONFIG"] = str(cfg_path)

            def pack(text: str) -> bytes:
                raw = text.encode("utf-8")
                return struct.pack("<II", 1, len(raw)) + raw

            with subprocess.Popen(
                [str(HELPER_BIN)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            ) as proc:
                try:
                    _ = json.loads(proc.stdout.readline().decode("utf-8"))

                    # 1) Initial static_fallback returns status=0
                    proc.stdin.write(pack("包含 热重载测试词"))
                    proc.stdin.flush()
                    (st1,) = struct.unpack("<I", proc.stdout.read(4))
                    self.assertEqual(st1, 0)
                    (n1,) = struct.unpack("<I", proc.stdout.read(4))
                    self.assertEqual(n1, 1)
                    _, _, _, lbl_len = struct.unpack("<IIfB", proc.stdout.read(13))
                    _ = proc.stdout.read(lbl_len)

                    # 2) Malformed config.json must NOT crash helper; previous valid runtime stays active
                    cfg_path.write_text("{broken json", encoding="utf-8")
                    proc.stdin.write(pack("包含 热重载测试词"))
                    proc.stdin.flush()
                    (st2,) = struct.unpack("<I", proc.stdout.read(4))
                    self.assertEqual(st2, 0)
                    (n2,) = struct.unpack("<I", proc.stdout.read(4))
                    self.assertEqual(n2, 1)
                    _, _, _, lbl_len2 = struct.unpack("<IIfB", proc.stdout.read(13))
                    _ = proc.stdout.read(lbl_len2)

                    # 3) Hot-reload to strict_fail_closed must immediately emit status=1
                    cfg_path.write_text(
                        json.dumps(
                            {
                                "providers": [],
                                "offline_mode": "strict_fail_closed",
                                "vault_path": str(db_path),
                                "static_rules_path": str(rules_path),
                            }
                        ),
                        encoding="utf-8",
                    )
                    proc.stdin.write(pack("触发热重载严格阻断"))
                    proc.stdin.flush()
                    (st3,) = struct.unpack("<I", proc.stdout.read(4))
                    self.assertEqual(st3, 1)
                    (msg_len,) = struct.unpack("<I", proc.stdout.read(4))
                    msg = proc.stdout.read(msg_len).decode("utf-8")
                    self.assertIn("fail-closed", msg.lower())

                    proc.stdin.close()
                    self.assertEqual(proc.wait(timeout=5), 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
