"""Magpie native privacyRules binary helper speaking the pf-serve stdio protocol."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import struct
import sys
import time
from typing import BinaryIO, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from prompt_shield.config import load_config  # noqa: E402
from prompt_shield.engine import ByteSpan, RedactionEngine  # noqa: E402
from prompt_shield.llm_backend import BackendError, LocalLLMBackend  # noqa: E402
from prompt_shield.vault import ShieldVault, VaultError  # noqa: E402

BATCH_DEADLINE_S = float(os.environ.get("PROMPT_SHIELD_PRIVACY_DEADLINE_S", "45.0"))
PRIVACY_RULE_LABEL = "SENSITIVE"


def _read_exact(stream: BinaryIO, size: int) -> Optional[bytes]:
    if size <= 0:
        return b""
    buf = bytearray()
    while len(buf) < size:
        chunk = stream.read(size - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _read_request_batch(stream: BinaryIO) -> Optional[List[str]]:
    hdr = _read_exact(stream, 4)
    if hdr is None:
        return None
    (count,) = struct.unpack("<I", hdr)
    texts: List[str] = []
    for _ in range(count):
        len_hdr = _read_exact(stream, 4)
        if len_hdr is None:
            return None
        (byte_len,) = struct.unpack("<I", len_hdr)
        raw = _read_exact(stream, byte_len)
        if raw is None:
            return None
        texts.append(raw.decode("utf-8", errors="replace"))
    return texts


def _encode_ok_response(batch_spans: List[List[ByteSpan]]) -> bytes:
    out = bytearray(struct.pack("<I", 0))
    label_bytes = PRIVACY_RULE_LABEL.encode("utf-8")
    for spans in batch_spans:
        out.extend(struct.pack("<I", len(spans)))
        for span in spans:
            out.extend(
                struct.pack(
                    "<IIfB",
                    span.start,
                    span.end,
                    float(span.score),
                    len(label_bytes),
                )
            )
            out.extend(label_bytes)
    return bytes(out)


def _encode_error_response(message: str) -> bytes:
    msg_bytes = message.encode("utf-8")[:4096]
    return struct.pack("<II", 1, len(msg_bytes)) + msg_bytes


def _serve_loop(inp: BinaryIO, out: BinaryIO) -> int:
    started_boot = time.monotonic()
    config = load_config()
    vault = ShieldVault(config.vault_path)
    backend = LocalLLMBackend(config)
    engine = RedactionEngine(config, vault, backend)
    boot_ms = int(round((time.monotonic() - started_boot) * 1000))

    hello = {"device": "prompt-cloak", "gpu": False, "ms": max(1, boot_ms)}
    out.write((json.dumps(hello, separators=(",", ":")) + "\n").encode("utf-8"))
    out.flush()

    try:
        while True:
            texts = _read_request_batch(inp)
            if texts is None:
                return 0
            deadline = time.monotonic() + BATCH_DEADLINE_S
            try:
                batch_results: List[List[ByteSpan]] = []
                for text in texts:
                    spans = engine.detect_spans_with_offsets(
                        text,
                        namespace=config.default_namespace,
                        use_llm=True,
                        persist_new_terms=True,
                        deadline_monotonic=deadline,
                    )
                    batch_results.append(spans)
                out.write(_encode_ok_response(batch_results))
                out.flush()
            except (BackendError, VaultError) as exc:
                err_name = type(exc).__name__
                out.write(_encode_error_response(f"Prompt-Cloak fail-closed: {err_name}"))
                out.flush()
            except Exception as exc:  # noqa: BLE001
                err_name = type(exc).__name__
                out.write(_encode_error_response(f"Prompt-Cloak helper error: {err_name}"))
                out.flush()
    finally:
        vault.close()


def main() -> int:
    # Reserve original stdout FD exclusively for binary frames; redirect Python stdout to stderr.
    proto_fd = os.dup(1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    with os.fdopen(proto_fd, "wb", buffering=0) as proto_out:
        return _serve_loop(sys.stdin.buffer, proto_out)


if __name__ == "__main__":
    raise SystemExit(main())
