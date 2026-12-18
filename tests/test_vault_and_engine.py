"""Offline tests for the SQLite vault and deterministic redaction engine."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import stat
import tempfile
import unittest
from typing import Callable, List, Optional, Sequence, Tuple

from prompt_shield.config import ShieldConfig
from prompt_shield.engine import (
    RedactionEngine,
    ResidualSensitiveError,
    split_text_chunks,
)
from prompt_shield.llm_backend import DetectedSpan
from prompt_shield.vault import ShieldVault, VaultError

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "synthetic_corpus.json"


def make_config(vault_path: Path, **overrides: object) -> ShieldConfig:
    """Build an isolated ShieldConfig for offline vault and engine tests."""
    base = ShieldConfig(
        vault_path=str(vault_path),
        default_namespace="test_ns",
    )
    return replace(base, **overrides)


class StubDetector:
    """Deterministic span detector used by offline engine tests."""

    def __init__(
        self,
        spans: Optional[Sequence[Tuple[str, str]]] = None,
        scanner: Optional[Callable[[str], List[Tuple[str, str]]]] = None,
    ) -> None:
        self._spans = list(spans or [])
        self._scanner = scanner
        self.calls: List[str] = []

    def detect_sensitive_spans(self, text: str) -> Tuple[List[DetectedSpan], str]:
        """Return configured spans verbatim, optionally scanning the input."""
        self.calls.append(text)
        if self._scanner is not None:
            raw_spans = self._scanner(text)
        else:
            raw_spans = self._spans
        spans = [DetectedSpan(span=span, category=category) for span, category in raw_spans]
        return spans, "stub"


class VaultTests(unittest.TestCase):
    """Vault permission, isolation, epoch, and error handling tests."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp_path = Path(self._tmp.name)

    def _open_vault(self, relative: str = "vault_store/vault.db") -> ShieldVault:
        vault = ShieldVault(str(self.tmp_path / relative))
        self.addCleanup(vault.close)
        return vault

    def test_vault_directory_and_file_permissions(self) -> None:
        vault = self._open_vault()
        db_path = vault.db_path
        parent_mode = stat.S_IMODE(db_path.parent.stat().st_mode)
        file_mode = stat.S_IMODE(db_path.stat().st_mode)
        self.assertEqual(parent_mode, 0o700)
        self.assertEqual(file_mode, 0o600)
        self.assertTrue(db_path.is_file())

    def test_same_term_same_token_and_namespace_isolation(self) -> None:
        vault = self._open_vault()
        token_a = vault.get_or_create_token("ns_a", "NEBULA", "THEME", source="llm")
        token_a_again = vault.get_or_create_token("ns_a", "NEBULA", "TAG", source="manual")
        self.assertEqual(token_a, token_a_again)
        self.assertEqual(token_a, "‹PS:THEME_001›")

        token_b = vault.get_or_create_token("ns_a", "星核", "NAME")
        self.assertEqual(token_b, "‹PS:NAME_001›")

        isolated = vault.get_or_create_token("ns_b", "NEBULA", "THEME")
        self.assertEqual(isolated, "‹PS:THEME_001›")

        self.assertEqual(
            vault.get_token_map("ns_a"),
            {token_a: "NEBULA", token_b: "星核"},
        )
        self.assertEqual(vault.get_token_map("ns_b"), {isolated: "NEBULA"})
        self.assertEqual(vault.lookup_token("ns_a", token_b), "星核")
        self.assertIsNone(vault.lookup_token("ns_b", token_b))

        self.assertTrue(vault.remove_mapping("ns_a", "星核"))
        self.assertFalse(vault.remove_mapping("ns_a", "星核"))
        self.assertEqual(vault.get_token_map("ns_b"), {isolated: "NEBULA"})

    def test_manual_dict_add_remove_bumps_epoch_and_invalidates_cache(self) -> None:
        vault = self._open_vault()
        config = make_config(vault.db_path)
        detector = StubDetector()
        engine = RedactionEngine(config, vault, detector)
        namespace = "cache_ns"
        text = "NEBULA appears with extra safe context words"

        self.assertEqual(vault.get_rules_epoch(namespace), 1)

        first = engine.add_manual_terms([("NEBULA", "THEME")], namespace=namespace)
        self.assertEqual(first[0][1], "‹PS:THEME_001›")
        self.assertEqual(vault.get_rules_epoch(namespace), 2)

        result_one = engine.sanitize_message_cached("user", text, namespace=namespace)
        self.assertFalse(result_one.cache_hit)
        self.assertNotIn("NEBULA", result_one.sanitized_text)
        self.assertEqual(vault.get_cached_message(namespace, "user", text), result_one.sanitized_text)
        self.assertEqual(len(detector.calls), 1)

        result_two = engine.sanitize_message_cached("user", text, namespace=namespace)
        self.assertTrue(result_two.cache_hit)
        self.assertEqual(result_two.sanitized_text, result_one.sanitized_text)
        self.assertEqual(len(detector.calls), 1)

        engine.add_manual_terms([("星核", "NAME")], namespace=namespace)
        self.assertEqual(vault.get_rules_epoch(namespace), 3)
        self.assertIsNone(vault.get_cached_message(namespace, "user", text))

        result_three = engine.sanitize_message_cached("user", text, namespace=namespace)
        self.assertFalse(result_three.cache_hit)
        self.assertEqual(len(detector.calls), 2)

        self.assertTrue(vault.remove_mapping(namespace, "星核"))
        self.assertEqual(vault.get_rules_epoch(namespace), 4)
        self.assertIsNone(vault.get_cached_message(namespace, "user", text))

        result_four = engine.sanitize_message_cached("user", text, namespace=namespace)
        self.assertFalse(result_four.cache_hit)
        self.assertEqual(len(detector.calls), 3)

    def test_closed_vault_raises_vault_error(self) -> None:
        vault = self._open_vault()
        vault.close()
        with self.assertRaises(VaultError):
            vault.get_rules_epoch("ns_a")
        with self.assertRaises(VaultError):
            vault.count_stats("ns_a")
        with self.assertRaises(VaultError):
            vault.list_mappings("ns_a")


class EngineCorpusTests(unittest.TestCase):
    """Corpus round-trip, overlap, hallucination, chunking, and blacklist tests."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.vault = ShieldVault(str(Path(self._tmp.name) / "vault.db"))
        self.addCleanup(self.vault.close)
        self.config = make_config(self.vault.db_path)

    def test_fixture_has_fifty_valid_samples(self) -> None:
        cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(len(cases), 50)
        valid_categories = {"THEME", "STYLE", "ROLE", "SCENE", "TAG", "NAME", "MISC"}
        seen_categories = set()
        for index, case in enumerate(cases, 1):
            self.assertEqual(case["id"], "case_%02d" % index)
            self.assertIsInstance(case["text"], str)
            self.assertIsInstance(case["findings"], list)
            for finding in case["findings"]:
                self.assertIn(finding["category"], valid_categories)
                seen_categories.add(finding["category"])
                self.assertTrue(finding["span"])
                self.assertIn(finding["span"], case["text"])
        self.assertEqual(seen_categories, valid_categories)

    def test_corpus_round_trip_char_consistency_and_zero_residual(self) -> None:
        cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        consistent_cases = 0
        for case in cases:
            namespace = "corpus_%s" % case["id"]
            spans = [
                (finding["span"], finding["category"])
                for finding in case["findings"]
            ]
            detector = StubDetector(spans)
            engine = RedactionEngine(self.config, self.vault, detector)
            text = case["text"]

            sanitized = engine.sanitize_text(text, namespace=namespace)
            restored = engine.restore_text(sanitized.sanitized_text, namespace=namespace)

            if restored.restored_text == text:
                consistent_cases += 1
            self.assertEqual(restored.restored_text, text, case["id"])
            self.assertEqual(restored.unknown_tokens, (), case["id"])

            for finding in case["findings"]:
                self.assertNotIn(finding["span"], sanitized.sanitized_text, case["id"])

            tokens = _find_tokens(sanitized.sanitized_text)
            if case["findings"]:
                self.assertGreaterEqual(len(tokens), 1, case["id"])
            self.assertEqual(restored.restored_count, len(tokens), case["id"])
            self.assertNotIn("‹PS:", _remove_tokens(sanitized.sanitized_text), case["id"])

        self.assertEqual(len(cases), 50)
        self.assertEqual(consistent_cases, 50)

    def test_overlapping_spans_choose_longest_without_nested_replacement(self) -> None:
        detector = StubDetector([("NEBULA", "THEME"), ("NEBULA_ALPHA", "TAG")])
        engine = RedactionEngine(self.config, self.vault, detector)
        namespace = "overlap_ns"
        text = "NEBULA_ALPHA and NEBULA"
        result = engine.sanitize_text(text, namespace=namespace)
        token_map = self.vault.get_token_map(namespace)
        reverse_map = {raw: token for token, raw in token_map.items()}
        long_token = reverse_map["NEBULA_ALPHA"]
        short_token = reverse_map["NEBULA"]

        self.assertEqual(result.sanitized_text, "%s and %s" % (long_token, short_token))
        self.assertEqual(len(_find_tokens(result.sanitized_text)), 2)
        self.assertNotIn(long_token, short_token)
        self.assertNotIn(short_token, long_token)
        restored = engine.restore_text(result.sanitized_text, namespace=namespace)
        self.assertEqual(restored.restored_text, text)
        self.assertEqual(restored.restored_count, 2)

    def test_hallucinated_and_token_like_spans_are_filtered(self) -> None:
        detector = StubDetector([
            ("GHOST_TERM", "THEME"),
            ("‹PS:THEME_001›", "THEME"),
            ("NEBULA", "THEME"),
        ])
        engine = RedactionEngine(self.config, self.vault, detector)
        namespace = "hallucination_ns"
        text = "Only NEBULA exists here."
        result = engine.sanitize_text(text, namespace=namespace)

        self.assertNotIn("GHOST_TERM", result.sanitized_text)
        self.assertEqual(result.new_tokens_created, 1)
        mappings = self.vault.list_mappings(namespace)
        self.assertEqual([record.raw_span for record in mappings], ["NEBULA"])
        self.assertEqual(
            engine.restore_text(result.sanitized_text, namespace=namespace).restored_text,
            text,
        )

    def test_long_text_chunking_preserves_all_characters(self) -> None:
        config = replace(self.config, max_chunk_chars=64)
        terms = [("NEBULA", "THEME"), ("星核", "NAME"), ("QUARTZ", "TAG")]
        detector = StubDetector(
            scanner=lambda chunk: [(span, cat) for span, cat in terms if span in chunk]
        )
        engine = RedactionEngine(config, self.vault, detector)
        namespace = "chunk_ns"
        lines = ["line %02d contains NEBULA and 星核 note" % index for index in range(12)]
        lines.insert(5, "safe line without any sensitive term at all")
        text = "\n".join(lines) + "\n"

        chunks = split_text_chunks(text, config.max_chunk_chars)
        self.assertGreater(len(chunks), 1)
        self.assertEqual("".join(chunks), text)
        for chunk in chunks:
            self.assertLessEqual(len(chunk), config.max_chunk_chars)

        result = engine.sanitize_text(text, namespace=namespace)
        for raw, _ in terms:
            self.assertNotIn(raw, result.sanitized_text)
        self.assertGreaterEqual(len(_find_tokens(result.sanitized_text)), 2)
        restored = engine.restore_text(result.sanitized_text, namespace=namespace)
        self.assertEqual(restored.restored_text, text)

        long_line = "A" * 150
        slices = split_text_chunks(long_line, 64)
        self.assertEqual("".join(slices), long_line)
        self.assertEqual([len(item) for item in slices], [64, 64, 22])
        self.assertEqual(split_text_chunks("tiny", 64), ["tiny"])
        self.assertEqual(split_text_chunks(long_line, 0), [long_line])

    def test_strict_blacklist_blocks_residual_sensitive_text(self) -> None:
        config = replace(
            self.config,
            strict_blacklist=True,
            blacklist_terms=["GUARDTERM"],
        )
        engine = RedactionEngine(config, self.vault, StubDetector([]))
        namespace = "blacklist_ns"

        normal = engine.sanitize_text("text with GUARDTERM inside", namespace=namespace)
        self.assertNotIn("GUARDTERM", normal.sanitized_text)
        self.assertEqual(
            engine.restore_text(normal.sanitized_text, namespace=namespace).restored_text,
            "text with GUARDTERM inside",
        )

        with self.assertRaises(ResidualSensitiveError):
            engine.sanitize_text("GUARD‹PS:THEME_001›TERM", namespace=namespace)

        self.vault.put_cached_message(
            namespace, "user", "raw-cache-key", "cached leaks GUARDTERM"
        )
        with self.assertRaises(ResidualSensitiveError):
            engine.sanitize_message_cached("user", "raw-cache-key", namespace=namespace)

    def test_empty_text_is_skipped_and_restore_leaves_unknown_tokens(self) -> None:
        engine = RedactionEngine(self.config, self.vault, StubDetector())
        skipped = engine.sanitize_text("   \n\t ", namespace="misc_ns")
        self.assertEqual(skipped.backend_used, "skipped")
        self.assertEqual(skipped.replaced_count, 0)
        self.assertEqual(skipped.sanitized_text, "   \n\t ")

        unknown = "前 ‹PS:STYLE_999› 后"
        restored = engine.restore_text(unknown, namespace="misc_ns")
        self.assertEqual(restored.restored_text, unknown)
        self.assertEqual(restored.unknown_tokens, ("‹PS:STYLE_999›",))


def _find_tokens(text: str) -> List[str]:
    from prompt_shield.engine import TOKEN_PATTERN

    return [match.group(0) for match in TOKEN_PATTERN.finditer(text)]


def _remove_tokens(text: str) -> str:
    from prompt_shield.engine import TOKEN_PATTERN

    return TOKEN_PATTERN.sub("", text)


if __name__ == "__main__":
    unittest.main()
