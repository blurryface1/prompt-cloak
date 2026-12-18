"""Static keyword and regex fallback matcher used when local LLM nodes are offline."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Pattern, Sequence, Tuple

from .llm_backend import DetectedSpan
from .vault import VALID_CATEGORIES, normalize_category

# Minimal neutral built-in fallback rules for out-of-the-box demos and tests.
# Add domain-specific terms in ~/.config/prompt-shield/static_rules.txt or via the UI console.
BUILTIN_STATIC_RULES: Tuple[Tuple[str, str, bool], ...] = (
    ("PRIVATE_SAMPLE_TERM", "THEME", False),
    ("CONFIDENTIAL_PROJECT_TAG", "TAG", False),
    (r"SECRET-CODE-[0-9]{3,4}", "TAG", True),
)


@dataclass(frozen=True)
class StaticRule:
    """Single compiled literal or regex static redaction rule."""

    pattern: Pattern[str]
    category: str


def _parse_rule_line(raw_line: str) -> StaticRule | None:
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None
    category = "MISC"
    body = line
    if ":" in line:
        prefix, rest = line.split(":", 1)
        upper_prefix = prefix.strip().upper()
        if upper_prefix in VALID_CATEGORIES:
            category = normalize_category(upper_prefix)
            body = rest.strip()
    if not body:
        return None
    if body.lower().startswith("re:"):
        expr = body[3:].strip()
        if not expr:
            return None
        return StaticRule(re.compile(expr, re.IGNORECASE), category)
    return StaticRule(re.compile(re.escape(body), re.IGNORECASE), category)


def load_static_rules(rules_path: str, include_builtin: bool = True) -> List[StaticRule]:
    """Load built-in and optional user-defined static redaction rules."""
    rules: List[StaticRule] = []
    if include_builtin:
        for expr, category, is_regex in BUILTIN_STATIC_RULES:
            compiled = re.compile(expr, re.IGNORECASE) if is_regex else re.compile(re.escape(expr), re.IGNORECASE)
            rules.append(StaticRule(compiled, category))

    path = Path(os.path.expanduser(rules_path))
    if path.exists() and path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            parsed = _parse_rule_line(line)
            if parsed is not None:
                rules.append(parsed)
    return rules


def detect_static_spans(text: str, rules: Sequence[StaticRule]) -> List[DetectedSpan]:
    """Extract all verbatim substring matches from text using compiled static rules."""
    if not text or not rules:
        return []
    seen: set[str] = set()
    findings: List[DetectedSpan] = []
    for rule in rules:
        for match in rule.pattern.finditer(text):
            span = match.group(0)
            if span and span not in seen:
                seen.add(span)
                findings.append(DetectedSpan(span=span, category=rule.category))
    return findings


def validate_rules_text(content: str) -> Tuple[int, List[Dict[str, Any]]]:
    """Validate static rules line-by-line and collect regex compilation errors."""
    valid_count = 0
    errors: List[Dict[str, Any]] = []
    for idx, raw_line in enumerate(content.splitlines(), start=1):
        try:
            parsed = _parse_rule_line(raw_line)
            if parsed is not None:
                valid_count += 1
        except re.error as exc:
            errors.append({"line": idx, "message": str(exc)})
    return valid_count, errors


def builtin_rules_summary() -> Dict[str, Any]:
    """Return aggregate counts of built-in static rules by category."""
    by_category: Dict[str, int] = {}
    regex_count = 0
    for _expr, category, is_regex in BUILTIN_STATIC_RULES:
        by_category[category] = by_category.get(category, 0) + 1
        if is_regex:
            regex_count += 1
    return {
        "total": len(BUILTIN_STATIC_RULES),
        "regex_count": regex_count,
        "literal_count": len(BUILTIN_STATIC_RULES) - regex_count,
        "by_category": by_category,
    }
