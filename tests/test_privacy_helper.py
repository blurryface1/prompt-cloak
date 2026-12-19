"""Tests for Magpie native privacyRules binary helper and UTF-8 byte offset mapping."""

from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from prompt_shield.config import ShieldConfig, load_config
from prompt_shield.engine import RedactionEngine
from prompt_shield.llm_backend import DetectedSpan
from prompt_shield.vault import ShieldVault

REPO_ROOT = Path(__file__).resolve().parent.parent
HELPER_BIN = REPO_ROOT / "magpie-privacy-rules" / "bin" / "privacy-helper"


def _pack_request(texts: list[str]) -> bytes:
    buf = bytearray(struct.pack("<I", len(texts)))
    for text in texts:
        raw = text.encode("utf-8")
        buf.extend(struct.pack("<I", len(raw)))
        buf.extend(raw)
    return bytes(buf)


def _read_exact(stream, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = stream.read(size - len(buf))
        if not chunk:
            raise EOFError("Unexpected EOF reading helper stdout")
        buf.extend(chunk)
    return bytes(buf)


def _read_response(stream) -> tuple[int, object]:
    (status,) = struct.unpack("<I", _read_exact(stream, 4))
    if status != 0:
        (msg_len,) = struct.unpack("<I", _read_exact(stream, 4))
        return status, _read_exact(stream, msg_len).decode("utf-8")
    return 0, None


def _read_ok_batch(stream, count: int) -> list[list[tuple[int, int, float, str]]]:
    results = []
    for _ in range(count):
        (span_count,) = struct.unpack("<I", _read_exact(stream, 4))
        spans = []
        for _ in range(span_count):
            start, end, score, label_len = struct.unpack("<IIfB", _read_exact(stream, 13))
            label = _read_exact(stream, label_len).decode("utf-8")
            spans.append((start, end, score, label))
        results.append(spans)
    return results


class _StaticStubDetector:
    def detect_sensitive_spans(self, text: str):
        hits = []
        if "机密短语" in text:
            hits.append(DetectedSpan("机密短语", "THEME"))
        if "机密" in text:
            hits.append(DetectedSpan("机密", "MISC"))
        return hits, "stub"


class PrivacyHelperTests(unittest.TestCase):
    """Verify UTF-8 byte offsets, longest-match dedup, pf-serve framing, and Fail-Closed."""

    def test_detect_spans_with_offsets_handles_utf8_emoji_and_overlap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = ShieldVault(str(Path(tmp) / "vault.db"))
            self.addCleanup(vault.close)
            cfg = ShieldConfig(
                vault_path=str(Path(tmp) / "vault.db"),
                static_rules_path=str(Path(tmp) / "none.txt"),
            )
            engine = RedactionEngine(cfg, vault, _StaticStubDetector())
            text = "🚀前缀 机密短语 与 机密短语 结尾"
            spans = engine.detect_spans_with_offsets(text, namespace="default")
            self.assertEqual(len(spans), 2)
            raw_bytes = text.encode("utf-8")
            for span in spans:
                self.assertEqual(raw_bytes[span.start : span.end].decode("utf-8"), "机密短语")
                self.assertEqual(span.label, "THEME")
                self.assertGreaterEqual(span.score, 0.5)

    def test_config_fallback_llm_neutral_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "config.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "fallback_llm_enabled": True,
                        "fallback_llm_url": "http://127.0.0.1:8082/v1",
                        "fallback_llm_model": "bge-onnx-demo",
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(cfg_file)
            self.assertTrue(cfg.fallback_mac_llm)
            self.assertEqual(cfg.mac_llm_url, "http://127.0.0.1:8082/v1")
            self.assertEqual(cfg.mac_model, "bge-onnx-demo")

    def test_binary_protocol_roundtrip_and_strict_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            rules_path = Path(tmp) / "static_rules.txt"
            rules_path.write_text("THEME:示例隐私词\nTAG:re:DEMO-[0-9]{3}\n", encoding="utf-8")

            base_env = dict(os.environ)
            base_env["PROMPT_SHIELD_PYTHON"] = sys.executable
            base_env["PROMPT_SHIELD_CONFIG"] = str(Path(tmp) / "none.json")
            base_env["PROMPT_SHIELD_VAULT_PATH"] = str(db_path)
            base_env["PROMPT_SHIELD_STATIC_RULES"] = str(rules_path)
            base_env["PROMPT_SHIELD_WIN_LLM_URL"] = "http://127.0.0.1:9/v1"
            base_env["PROMPT_SHIELD_HEALTH_TIMEOUT"] = "0.2"
            base_env["PROMPT_SHIELD_OFFLINE_MODE"] = "static_fallback"

            with subprocess.Popen(
                [str(HELPER_BIN)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=base_env,
            ) as proc:
                try:
                    hello_line = proc.stdout.readline().decode("utf-8")
                    hello = json.loads(hello_line)
                    self.assertEqual(hello["device"], "prompt-cloak")
                    self.assertFalse(hello["gpu"])

                    texts = [
                        "普通安全技术文档 JSON payload",
                        "🎬包含 示例隐私词 和 DEMO-404 与 示例隐私词",
                    ]
                    proc.stdin.write(_pack_request(texts))
                    proc.stdin.flush()

                    status, err_msg = _read_response(proc.stdout)
                    self.assertEqual(status, 0, err_msg)
                    batch = _read_ok_batch(proc.stdout, len(texts))
                    self.assertEqual(batch[0], [])
                    self.assertEqual(len(batch[1]), 3)
                    raw1 = texts[1].encode("utf-8")
                    decoded = [(raw1[s:e].decode("utf-8"), lbl) for s, e, _sc, lbl in batch[1]]
                    self.assertEqual(
                        decoded,
                        [("示例隐私词", "SENSITIVE"), ("DEMO-404", "SENSITIVE"), ("示例隐私词", "SENSITIVE")],
                    )
                    proc.stdin.close()
                    self.assertEqual(proc.wait(timeout=5), 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)

            # Strict fail-closed mode must emit status=1 when local backends are unreachable.
            strict_env = {**base_env, "PROMPT_SHIELD_OFFLINE_MODE": "strict_fail_closed"}
            with subprocess.Popen(
                [str(HELPER_BIN)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=strict_env,
            ) as proc2:
                try:
                    _ = json.loads(proc2.stdout.readline().decode("utf-8"))
                    proc2.stdin.write(_pack_request(["触发严格阻断测试"]))
                    proc2.stdin.flush()
                    status2, msg2 = _read_response(proc2.stdout)
                    self.assertEqual(status2, 1)
                    self.assertIn("fail-closed", str(msg2).lower())
                    self.assertNotIn("触发严格阻断测试", str(msg2))
                    proc2.stdin.close()
                    self.assertEqual(proc2.wait(timeout=5), 0)
                finally:
                    if proc2.poll() is None:
                        proc2.kill()
                        proc2.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
