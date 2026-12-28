"""Unified memoized Rust exemption index for doc `compile_fail`, `// ❌`, and scoped `allow` directives."""

from __future__ import annotations

import dataclasses
import re
from types import MappingProxyType
from typing import Dict, Mapping, Optional, Sequence, Set, Tuple

from verifier.core import is_fence_close, parse_fence_open
from verifier.core.basic_syntax_reteach_rule import (
    SECURITY_DRIFT_LINT_ALLOW_RE,
    SECURITY_DRIFT_LINT_ALLOW_RULE_RE,
)
from verifier.core.shared_patterns import TYPESTATE_LINT_ALLOW_RE
from verifier.parsers import parse_fence_info_tokens
from verifier.snapshot import get_active_snapshot

from .lazy_variants import _canonical_cache_key, register_doc_exemption_variant
from .rust_comment_span import RustLexResult

_DOC_COMMENT_LINE_RE = re.compile(r"^(///|//!)(.*)$")


@dataclasses.dataclass(frozen=True)
class RustExemptionIndex:
    """Memoized per-file Rust exemption line index (1-based line numbers)."""

    compile_fail_doc_lines: frozenset[int]
    cross_mark_comment_only_lines: frozenset[int]
    cross_mark_all_lines: frozenset[int]
    cross_mark_has_code: bool
    security_drift_unscoped_lines: frozenset[int]
    security_drift_unscoped_has_code: bool
    typestate_allow_lines: frozenset[int]
    typestate_allow_has_code: bool
    scoped_rule_spans: Mapping[str, Tuple[frozenset[int], bool]]

    @property
    def doc_only_lines(self) -> frozenset[int]:
        """1-based line numbers for `compile_fail` doc fences and comment-only `// ❌` lines."""
        return self.compile_fail_doc_lines | self.cross_mark_comment_only_lines

    def query(
        self,
        *,
        allow_kind: str = "security_drift",
        rule: Optional[str] = None,
    ) -> Tuple[Set[int], bool, bool]:
        """Return `(exempt_lines_1based, code_lines_exempted, doc_only)` for standard allow kinds."""
        exempt: Set[int] = set(self.compile_fail_doc_lines) | set(self.cross_mark_all_lines)
        code_exempted = self.cross_mark_has_code
        doc_only = not self.cross_mark_has_code

        if allow_kind == "security_drift":
            if self.security_drift_unscoped_lines:
                exempt |= self.security_drift_unscoped_lines
                code_exempted = code_exempted or self.security_drift_unscoped_has_code
                doc_only = False
        elif allow_kind == "typestate":
            if self.typestate_allow_lines:
                exempt |= self.typestate_allow_lines
                code_exempted = code_exempted or self.typestate_allow_has_code
                doc_only = False

        if rule is not None and rule in self.scoped_rule_spans:
            rule_lines, rule_has_code = self.scoped_rule_spans[rule]
            exempt |= rule_lines
            code_exempted = code_exempted or rule_has_code
            doc_only = False

        return exempt, code_exempted, doc_only


_EMPTY_EXEMPTION_INDEX = RustExemptionIndex(
    compile_fail_doc_lines=frozenset(),
    cross_mark_comment_only_lines=frozenset(),
    cross_mark_all_lines=frozenset(),
    cross_mark_has_code=False,
    security_drift_unscoped_lines=frozenset(),
    security_drift_unscoped_has_code=False,
    typestate_allow_lines=frozenset(),
    typestate_allow_has_code=False,
    scoped_rule_spans=MappingProxyType({}),
)


def parse_compile_fail_doc_lines(raw_lines: Sequence[str]) -> frozenset[int]:
    """Return 1-based line numbers belonging to `///` or `//!` `compile_fail` doc fences."""
    out: Set[int] = set()
    in_compile_fail_doc = False
    doc_fence_char = ""
    doc_fence_len = 0
    for idx, line in enumerate(raw_lines):
        line_no = idx + 1
        doc_match = _DOC_COMMENT_LINE_RE.match(line.lstrip())
        if in_compile_fail_doc:
            if doc_match:
                out.add(line_no)
                if is_fence_close(doc_match.group(2), doc_fence_char, doc_fence_len):
                    in_compile_fail_doc = False
                continue
            in_compile_fail_doc = False
        if doc_match:
            opened = parse_fence_open(doc_match.group(2))
            if opened is not None and "compile_fail" in parse_fence_info_tokens(opened[2]):
                in_compile_fail_doc = True
                doc_fence_char, doc_fence_len = opened[0], opened[1]
                out.add(line_no)
    return frozenset(out)


def _expand_directive_span(
    raw_lines: Sequence[str],
    masked_lines: Sequence[str],
    start_idx: int,
    *,
    allow_pending_item: bool,
) -> Tuple[Set[int], bool]:
    """Expand a directive at 0-based `start_idx` across its inline brace block or pending item."""
    n = len(raw_lines)
    exempt: Set[int] = {start_idx + 1}
    masked_line = masked_lines[start_idx] if start_idx < len(masked_lines) else raw_lines[start_idx]
    has_code = bool(masked_line.strip())
    skip_brace_depth = 0
    pending_item_skip = False
    pending_paren_depth = 0
    pending_bracket_depth = 0

    if allow_pending_item and not has_code:
        pending_item_skip = True
    else:
        skip_brace_depth = max(0, masked_line.count("{") - masked_line.count("}"))

    idx = start_idx + 1
    while idx < n and (skip_brace_depth > 0 or pending_item_skip):
        line = raw_lines[idx]
        m_line = masked_lines[idx] if idx < len(masked_lines) else line
        exempt.add(idx + 1)
        has_code = has_code or bool(m_line.strip())
        if skip_brace_depth > 0:
            skip_brace_depth = max(0, skip_brace_depth + m_line.count("{") - m_line.count("}"))
            idx += 1
            continue
        stripped = line.lstrip()
        if m_line.strip() == "" or stripped.startswith("#["):
            idx += 1
            continue
        pending_paren_depth += m_line.count("(") - m_line.count(")")
        pending_bracket_depth += m_line.count("[") - m_line.count("]")
        open_b, close_b = m_line.count("{"), m_line.count("}")
        if open_b > close_b:
            pending_item_skip = False
            skip_brace_depth = open_b - close_b
        elif (open_b > 0 and open_b == close_b) or (
            pending_paren_depth <= 0 and pending_bracket_depth <= 0 and ";" in m_line
        ):
            pending_item_skip = False
        idx += 1
    return exempt, has_code


def _build_exemption_index(text: str, lex: RustLexResult) -> RustExemptionIndex:
    if (
        "compile_fail" not in text
        and "// ❌" not in text
        and "security-drift-lint" not in text
        and "typestate-lint" not in text.lower()
    ):
        return _EMPTY_EXEMPTION_INDEX

    raw_lines = text.splitlines()
    masked_lines = lex.masked_code.splitlines()
    cf_lines = parse_compile_fail_doc_lines(raw_lines) if "compile_fail" in text else frozenset()

    cross_comment_only: Set[int] = set()
    cross_all: Set[int] = set()
    cross_has_code = False
    sec_lines: Set[int] = set()
    sec_has_code = False
    ts_lines: Set[int] = set()
    ts_has_code = False
    scoped_lines: Dict[str, Set[int]] = {}
    scoped_has_code: Dict[str, bool] = {}

    for idx, line in enumerate(raw_lines):
        line_no = idx + 1
        if line_no in cf_lines:
            continue
        rule_match = SECURITY_DRIFT_LINT_ALLOW_RULE_RE.search(line)
        if rule_match is not None:
            rules = {tok.strip() for tok in rule_match.group(1).split(",") if tok.strip()}
            if rules:
                span, has_code = _expand_directive_span(
                    raw_lines, masked_lines, idx, allow_pending_item=True
                )
                for r in rules:
                    scoped_lines.setdefault(r, set()).update(span)
                    scoped_has_code[r] = scoped_has_code.get(r, False) or has_code
                continue

        if "// ❌" in line:
            m_line = masked_lines[idx] if idx < len(masked_lines) else line
            if m_line.strip() == "":
                cross_comment_only.add(line_no)
                cross_all.add(line_no)
            else:
                span, has_code = _expand_directive_span(
                    raw_lines, masked_lines, idx, allow_pending_item=False
                )
                cross_all.update(span)
                cross_has_code = cross_has_code or has_code

        if SECURITY_DRIFT_LINT_ALLOW_RE.search(line):
            span, has_code = _expand_directive_span(
                raw_lines, masked_lines, idx, allow_pending_item=False
            )
            sec_lines.update(span)
            sec_has_code = sec_has_code or has_code

        if TYPESTATE_LINT_ALLOW_RE.search(line):
            span, has_code = _expand_directive_span(
                raw_lines, masked_lines, idx, allow_pending_item=False
            )
            ts_lines.update(span)
            ts_has_code = ts_has_code or has_code

    scoped_frozen = MappingProxyType(
        {r: (frozenset(lines), scoped_has_code[r]) for r, lines in scoped_lines.items()}
    )
    return RustExemptionIndex(
        compile_fail_doc_lines=cf_lines,
        cross_mark_comment_only_lines=frozenset(cross_comment_only),
        cross_mark_all_lines=frozenset(cross_all),
        cross_mark_has_code=cross_has_code,
        security_drift_unscoped_lines=frozenset(sec_lines),
        security_drift_unscoped_has_code=sec_has_code,
        typestate_allow_lines=frozenset(ts_lines),
        typestate_allow_has_code=ts_has_code,
        scoped_rule_spans=scoped_frozen,
    )


def get_rust_exemption_index(text: str, lex: RustLexResult) -> RustExemptionIndex:
    """Return memoized `RustExemptionIndex` for `text`, cached in `RepoSnapshot._runtime_caches`."""
    snap = get_active_snapshot()
    if snap is None:
        return _build_exemption_index(text, lex)
    cache = snap.get_cache("rust_exemption_index")
    key = _canonical_cache_key(text)
    cached = cache.get(key)
    if cached is not None:
        return cached
    built = _build_exemption_index(text, lex)
    cache[key] = built
    return built


def _compute_custom_allow_exemptions(
    text: str,
    lex: RustLexResult,
    allow_re: re.Pattern[str],
    rule: Optional[str],
) -> Tuple[Set[int], bool, bool]:
    idx = get_rust_exemption_index(text, lex)
    exempt, code_exempted, doc_only = idx.query(allow_kind="none", rule=rule)
    if allow_re.search(text):
        raw_lines = text.splitlines()
        masked_lines = lex.masked_code.splitlines()
        for i, line in enumerate(raw_lines):
            if (i + 1) in idx.compile_fail_doc_lines:
                continue
            if SECURITY_DRIFT_LINT_ALLOW_RULE_RE.search(line):
                continue
            if allow_re.search(line):
                span, has_code = _expand_directive_span(
                    raw_lines, masked_lines, i, allow_pending_item=False
                )
                exempt.update(span)
                code_exempted = code_exempted or has_code
                doc_only = False
    return exempt, code_exempted, doc_only


def compute_rust_exempted_lines(
    text: str,
    lex: RustLexResult,
    *,
    allow_re: re.Pattern[str] = SECURITY_DRIFT_LINT_ALLOW_RE,
    rule: Optional[str] = None,
) -> Tuple[Set[int], bool]:
    """Return `(exempt_lines_1based, code_lines_exempted)` using the unified memoized index."""
    if allow_re is SECURITY_DRIFT_LINT_ALLOW_RE:
        exempt, code_exempted, _ = get_rust_exemption_index(text, lex).query(
            allow_kind="security_drift", rule=rule
        )
        return exempt, code_exempted
    if allow_re is TYPESTATE_LINT_ALLOW_RE:
        exempt, code_exempted, _ = get_rust_exemption_index(text, lex).query(
            allow_kind="typestate", rule=rule
        )
        return exempt, code_exempted
    exempt, code_exempted, _ = _compute_custom_allow_exemptions(text, lex, allow_re, rule)
    return exempt, code_exempted


def strip_rust_exemptions(
    text: str,
    lex: RustLexResult,
    *,
    allow_re: re.Pattern[str] = SECURITY_DRIFT_LINT_ALLOW_RE,
    rule: Optional[str] = None,
) -> str:
    """Replace exempted lines with empty lines while preserving 1-based line numbers and `doc_only` caching."""
    if allow_re is SECURITY_DRIFT_LINT_ALLOW_RE:
        exempt, _, doc_only = get_rust_exemption_index(text, lex).query(
            allow_kind="security_drift", rule=rule
        )
    elif allow_re is TYPESTATE_LINT_ALLOW_RE:
        exempt, _, doc_only = get_rust_exemption_index(text, lex).query(
            allow_kind="typestate", rule=rule
        )
    else:
        exempt, _, doc_only = _compute_custom_allow_exemptions(text, lex, allow_re, rule)

    if not exempt:
        return text
    raw_lines = text.splitlines()
    result = "\n".join("" if (i + 1) in exempt else line for i, line in enumerate(raw_lines))
    if doc_only:
        register_doc_exemption_variant(text, result)
    return result


def mask_typestate_allow_lines_unified(source: str) -> Optional[str]:
    """Space-blank `typestate-lint: allow`, `// ❌`, and `compile_fail` doc lines, preserving newlines."""
    if "typestate-lint: allow" not in source:
        return None
    raw_lines_keep = source.splitlines(keepends=True)
    raw_lines = [
        ln[: len(ln) - (2 if ln.endswith("\r\n") else (1 if ln.endswith(("\n", "\r")) else 0))]
        for ln in raw_lines_keep
    ]
    cf_lines = parse_compile_fail_doc_lines(raw_lines) if "compile_fail" in source else frozenset()
    out: list[str] = []
    for idx, (ln, body) in enumerate(zip(raw_lines_keep, raw_lines)):
        line_no = idx + 1
        blank = (
            line_no in cf_lines
            or "typestate-lint: allow" in body
            or "// ❌" in body
        )
        out.append(((" " * len(body)) + ln[len(body) :]) if blank else ln)
    return "".join(out)
