"""Core deterministic span replacement and reversible restoration engine."""

from __future__ import annotations

from dataclasses import dataclass
import re
import time
from typing import Dict, Iterable, List, Optional, Protocol, Sequence, Tuple

from .config import ShieldConfig
from .llm_backend import BackendError, BackendUnavailableError, DetectedSpan
from .static_rules import detect_static_spans, load_static_rules
from .vault import ShieldVault, VALID_CATEGORIES, normalize_category

TOKEN_PATTERN = re.compile(
    r"‹PS:(?:" + "|".join(VALID_CATEGORIES) + r")_\d{3,}›"
)
MAX_LLM_SPAN_CHARS = 30
_COMMON_TECH_ASCII_WORDS = frozenset(
    {
        "result",
        "results",
        "error",
        "errors",
        "status",
        "state",
        "hook",
        "hooks",
        "plugin",
        "plugins",
        "proxy",
        "token",
        "tokens",
        "model",
        "models",
        "config",
        "timeout",
        "stdout",
        "stderr",
        "stdin",
        "json",
        "http",
        "https",
        "true",
        "false",
        "null",
        "none",
        "default",
        "strict",
        "fallback",
        "cache",
        "vault",
        "test",
        "tests",
        "pass",
        "fail",
        "failed",
        "ok",
        "posttooluse",
        "pretooluse",
        "preinvocation",
        "postinvocation",
        "fail-open",
        "fail-closed",
    }
)


def _is_plausible_llm_span(span: str) -> bool:
    """Reject obvious 8B model hallucinations such as whole sentences or common code terms."""
    cleaned = span.strip()
    if len(cleaned) < 2 or len(cleaned) > MAX_LLM_SPAN_CHARS:
        return False
    if cleaned.lower() in _COMMON_TECH_ASCII_WORDS:
        return False
    return True


class ResidualSensitiveError(RuntimeError):
    """Raised when strict blacklist re-check detects unredacted sensitive terms."""


class SpanDetector(Protocol):
    """Protocol implemented by local LLM detectors and test mocks."""

    def detect_sensitive_spans(self, text: str) -> Tuple[List[DetectedSpan], str]:
        """Detect sensitive spans verbatim from text and return (spans, backend_name)."""


@dataclass(frozen=True)
class SanitizeResult:
    """Result of sanitizing one piece of text."""

    sanitized_text: str
    replaced_count: int
    new_tokens_created: int
    backend_used: str
    cache_hit: bool = False
    degraded: bool = False


@dataclass(frozen=True)
class RestoreResult:
    """Result of restoring tokens in one piece of text."""

    restored_text: str
    restored_count: int
    unknown_tokens: Tuple[str, ...]


@dataclass(frozen=True)
class ByteSpan:
    """Detected sensitive span expressed as UTF-8 byte offsets for native gateway redactors."""

    start: int
    end: int
    score: float
    label: str


def char_offsets_to_utf8_bytes(text: str) -> List[int]:
    """Build a mapping from Python character indices [0..len(text)] to UTF-8 byte offsets."""
    offsets = [0] * (len(text) + 1)
    byte_pos = 0
    for idx, ch in enumerate(text):
        byte_pos += len(ch.encode("utf-8"))
        offsets[idx + 1] = byte_pos
    return offsets


def split_text_chunks(text: str, max_chars: int) -> List[str]:
    """Split long text on line boundaries without dropping any characters."""
    if max_chars <= 0 or len(text) <= max_chars:
        return [text]
    chunks: List[str] = []
    current: List[str] = []
    current_len = 0
    for line in text.splitlines(keepends=True):
        if len(line) > max_chars:
            if current:
                chunks.append("".join(current))
                current = []
                current_len = 0
            for idx in range(0, len(line), max_chars):
                chunks.append(line[idx : idx + max_chars])
            continue
        if current_len + len(line) > max_chars and current:
            chunks.append("".join(current))
            current = [line]
            current_len = len(line)
        else:
            current.append(line)
            current_len += len(line)
    if current:
        chunks.append("".join(current))
    return chunks


def _find_all_occurrences(text: str, needle: str) -> List[Tuple[int, int]]:
    positions: List[Tuple[int, int]] = []
    if not needle:
        return positions
    start = 0
    step = len(needle)
    while True:
        idx = text.find(needle, start)
        if idx < 0:
            break
        positions.append((idx, idx + step))
        start = idx + 1
    return positions


def _select_non_overlapping(
    candidates: Sequence[Tuple[int, int, str]],
) -> List[Tuple[int, int, str]]:
    """Select non-overlapping spans prioritizing earliest start then longest match."""
    ordered = sorted(candidates, key=lambda item: (item[0], -(item[1] - item[0])))
    selected: List[Tuple[int, int, str]] = []
    cursor = 0
    for start, end, token in ordered:
        if start < cursor:
            continue
        selected.append((start, end, token))
        cursor = end
    return selected


def _apply_span_replacements(
    text: str,
    span_to_token: Dict[str, str],
    protected_ranges: Sequence[Tuple[int, int]],
) -> Tuple[str, int]:
    """Perform a single-pass character-offset slice replacement without nested pollution."""
    if not span_to_token:
        return text, 0
    candidates: List[Tuple[int, int, str]] = []
    for raw_span, token in span_to_token.items():
        for start, end in _find_all_occurrences(text, raw_span):
            if any(not (end <= p_start or start >= p_end) for p_start, p_end in protected_ranges):
                continue
            candidates.append((start, end, token))
    chosen = _select_non_overlapping(candidates)
    if not chosen:
        return text, 0

    parts: List[str] = []
    pos = 0
    for start, end, token in chosen:
        parts.append(text[pos:start])
        parts.append(token)
        pos = end
    parts.append(text[pos:])
    return "".join(parts), len(chosen)


def _existing_token_ranges(text: str) -> List[Tuple[int, int]]:
    return [(m.start(), m.end()) for m in TOKEN_PATTERN.finditer(text)]


class RedactionEngine:
    """Coordinates Vault lookup, local LLM span detection, offset replacement, and restoration."""

    def __init__(
        self,
        config: ShieldConfig,
        vault: ShieldVault,
        detector: SpanDetector,
    ) -> None:
        self._config = config
        self._vault = vault
        self._detector = detector

    def _ensure_blacklist_registered(self, namespace: str) -> None:
        for term in self._config.blacklist_terms:
            self._vault.get_or_create_token(
                namespace=namespace,
                raw_span=term,
                category="MISC",
                source="blacklist",
            )

    def sanitize_text(
        self,
        text: str,
        namespace: Optional[str] = None,
        use_llm: bool = True,
        deadline_monotonic: Optional[float] = None,
    ) -> SanitizeResult:
        """Sanitize arbitrary text into deterministic neutral tokens."""
        ns = namespace or self._config.default_namespace
        if not text or not text.strip():
            return SanitizeResult(text, 0, 0, "skipped")

        self._ensure_blacklist_registered(ns)
        chunks = split_text_chunks(text, self._config.max_chunk_chars)
        sanitized_chunks: List[str] = []
        total_replaced = 0
        total_new = 0
        backend_used = "vault"
        degraded = False

        for chunk in chunks:
            res = self._sanitize_chunk(
                chunk, ns, use_llm=use_llm, deadline_monotonic=deadline_monotonic
            )
            sanitized_chunks.append(res.sanitized_text)
            total_replaced += res.replaced_count
            total_new += res.new_tokens_created
            if res.degraded:
                degraded = True
            if res.backend_used not in ("vault", "skipped"):
                backend_used = res.backend_used

        return SanitizeResult(
            sanitized_text="".join(sanitized_chunks),
            replaced_count=total_replaced,
            new_tokens_created=total_new,
            backend_used=backend_used,
            degraded=degraded,
        )

    def sanitize_message_cached(
        self,
        role: str,
        text: str,
        namespace: Optional[str] = None,
    ) -> SanitizeResult:
        """Sanitize a conversation message using rules_epoch-aware Vault caching."""
        ns = namespace or self._config.default_namespace
        if not text or not text.strip():
            return SanitizeResult(text, 0, 0, "skipped", cache_hit=True)

        cached = self._vault.get_cached_message(ns, role, text)
        if cached is not None:
            self._verify_blacklist_clean(cached)
            return SanitizeResult(cached, 0, 0, "cache", cache_hit=True)

        res = self.sanitize_text(text, namespace=ns, use_llm=True)
        if not res.degraded:
            self._vault.put_cached_message(ns, role, text, res.sanitized_text)
        return res

    def _sanitize_chunk(
        self,
        chunk: str,
        namespace: str,
        use_llm: bool,
        deadline_monotonic: Optional[float] = None,
    ) -> SanitizeResult:
        records = self._vault.list_mappings(namespace)
        span_to_token: Dict[str, str] = {r.raw_span: r.token for r in records}
        protected = _existing_token_ranges(chunk)

        pre_sanitized, _ = _apply_span_replacements(chunk, span_to_token, protected)
        backend_used = "vault"
        new_tokens = 0
        degraded = False

        residual_text = TOKEN_PATTERN.sub("", pre_sanitized).strip()
        if use_llm and residual_text:
            findings: List[DetectedSpan]
            source_tag = "llm"
            try:
                remaining: Optional[float] = None
                if deadline_monotonic is not None:
                    remaining = deadline_monotonic - time.monotonic()
                    if remaining <= 0.2:
                        raise BackendUnavailableError("Total sanitization deadline exceeded")
                if remaining is not None:
                    try:
                        findings, backend_used = self._detector.detect_sensitive_spans(
                            pre_sanitized, timeout_override_s=remaining
                        )
                    except TypeError:
                        findings, backend_used = self._detector.detect_sensitive_spans(pre_sanitized)
                else:
                    findings, backend_used = self._detector.detect_sensitive_spans(pre_sanitized)
            except BackendError:
                if self._config.offline_mode != "static_fallback":
                    raise
                rules = load_static_rules(self._config.static_rules_path)
                findings = detect_static_spans(pre_sanitized, rules)
                backend_used = "static_fallback"
                source_tag = "static"
                degraded = True

            for finding in findings:
                span = finding.span
                if not span or TOKEN_PATTERN.search(span):
                    continue
                if span not in chunk:
                    continue
                if source_tag == "llm" and not _is_plausible_llm_span(span):
                    continue
                if span not in span_to_token:
                    token = self._vault.get_or_create_token(
                        namespace=namespace,
                        raw_span=span,
                        category=finding.category,
                        source=source_tag,
                    )
                    span_to_token[span] = token
                    new_tokens += 1

        final_text, replaced_count = _apply_span_replacements(
            chunk, span_to_token, protected
        )
        self._verify_blacklist_clean(final_text)
        return SanitizeResult(
            sanitized_text=final_text,
            replaced_count=replaced_count,
            new_tokens_created=new_tokens,
            backend_used=backend_used,
            degraded=degraded,
        )

    def _verify_blacklist_clean(self, sanitized_text: str) -> None:
        if not self._config.strict_blacklist or not self._config.blacklist_terms:
            return
        stripped = TOKEN_PATTERN.sub("", sanitized_text)
        for term in self._config.blacklist_terms:
            if term and term in stripped:
                raise ResidualSensitiveError(
                    "Strict blacklist re-check blocked outbound text containing residual term"
                )

    def restore_text(
        self,
        text: str,
        namespace: Optional[str] = None,
    ) -> RestoreResult:
        """Restore known tokens back to original strings, leaving unknown tokens intact."""
        ns = namespace or self._config.default_namespace
        if not text or "‹PS:" not in text:
            return RestoreResult(text, 0, ())

        token_map = self._vault.get_token_map(ns)
        restored_count = 0
        unknown: List[str] = []

        def replace_match(match: re.Match[str]) -> str:
            nonlocal restored_count
            token = match.group(0)
            original = token_map.get(token)
            if original is None:
                unknown.append(token)
                return token
            restored_count += 1
            return original

        restored = TOKEN_PATTERN.sub(replace_match, text)
        return RestoreResult(
            restored_text=restored,
            restored_count=restored_count,
            unknown_tokens=tuple(unknown),
        )

    def lookup_token(self, token: str, namespace: Optional[str] = None) -> Optional[str]:
        """Resolve a single token from the vault for streaming restoration."""
        ns = namespace or self._config.default_namespace
        return self._vault.lookup_token(ns, token)

    def detect_spans_with_offsets(
        self,
        text: str,
        namespace: Optional[str] = None,
        use_llm: bool = True,
        persist_new_terms: bool = True,
        deadline_monotonic: Optional[float] = None,
    ) -> List[ByteSpan]:
        """Detect sensitive spans across text and return non-overlapping UTF-8 byte offsets."""
        ns = namespace or self._config.default_namespace
        if not text or not text.strip():
            return []

        self._ensure_blacklist_registered(ns)
        records = self._vault.list_mappings(ns)
        span_meta: Dict[str, Tuple[str, float]] = {
            r.raw_span: (normalize_category(r.category), 1.0) for r in records
        }
        rules = load_static_rules(self._config.static_rules_path)
        for static_hit in detect_static_spans(text, rules):
            if static_hit.span and static_hit.span not in span_meta:
                span_meta[static_hit.span] = (normalize_category(static_hit.category), 1.0)

        if use_llm:
            self._collect_llm_spans_for_offsets(
                text,
                ns,
                span_meta,
                persist_new_terms=persist_new_terms,
                deadline_monotonic=deadline_monotonic,
            )

        protected = _existing_token_ranges(text)
        candidates: List[Tuple[int, int, str, float]] = []
        for raw_span, (label, score) in span_meta.items():
            for start, end in _find_all_occurrences(text, raw_span):
                if any(not (end <= p_s or start >= p_e) for p_s, p_e in protected):
                    continue
                candidates.append((start, end, label, score))

        if not candidates:
            return []

        ordered = sorted(candidates, key=lambda item: (item[0], -(item[1] - item[0]), -item[3]))
        byte_offsets = char_offsets_to_utf8_bytes(text)
        selected: List[ByteSpan] = []
        cursor = 0
        for start, end, label, score in ordered:
            if start < cursor or start >= end:
                continue
            selected.append(
                ByteSpan(
                    start=byte_offsets[start],
                    end=byte_offsets[end],
                    score=max(0.5, min(1.0, float(score))),
                    label=normalize_category(label),
                )
            )
            cursor = end
        return selected

    def _collect_llm_spans_for_offsets(
        self,
        text: str,
        namespace: str,
        span_meta: Dict[str, Tuple[str, float]],
        persist_new_terms: bool,
        deadline_monotonic: Optional[float],
    ) -> None:
        chunks = split_text_chunks(text, self._config.max_chunk_chars)
        for chunk in chunks:
            if not chunk.strip():
                continue
            try:
                remaining: Optional[float] = None
                if deadline_monotonic is not None:
                    remaining = deadline_monotonic - time.monotonic()
                    if remaining <= 0.2:
                        raise BackendUnavailableError("Total detection deadline exceeded")
                if remaining is not None:
                    try:
                        findings, _backend = self._detector.detect_sensitive_spans(
                            chunk, timeout_override_s=remaining
                        )
                    except TypeError:
                        findings, _backend = self._detector.detect_sensitive_spans(chunk)
                else:
                    findings, _backend = self._detector.detect_sensitive_spans(chunk)
            except BackendError:
                if self._config.offline_mode != "static_fallback":
                    raise
                return

            for finding in findings:
                span = finding.span
                if not span or TOKEN_PATTERN.search(span) or span not in chunk:
                    continue
                if not _is_plausible_llm_span(span):
                    continue
                cat = normalize_category(finding.category)
                if span not in span_meta:
                    span_meta[span] = (cat, 0.92)
                    if persist_new_terms:
                        self._vault.get_or_create_token(
                            namespace=namespace,
                            raw_span=span,
                            category=cat,
                            source="llm",
                        )

    def add_manual_terms(
        self,
        terms: Iterable[Tuple[str, str]],
        namespace: Optional[str] = None,
    ) -> List[Tuple[str, str]]:
        """Register manual dictionary entries and invalidate stale message cache entries."""
        ns = namespace or self._config.default_namespace
        created: List[Tuple[str, str]] = []
        for raw_span, category in terms:
            token = self._vault.get_or_create_token(
                namespace=ns,
                raw_span=raw_span,
                category=category,
                source="manual",
                bump_epoch=True,
            )
            created.append((raw_span, token))
        return created
