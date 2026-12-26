"""Submodule `let_underscore_drop` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import (
    HARDENING_APPENDIX_HEADING_RE, classify_block, extract_fenced_blocks, should_skip_block,
    strip_fenced_blocks_for_links,
)
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import symbol_index_via_audit

from .curriculum_pedagogy import _check_let_underscore_drop_myth_line, _iter_rust_comment_units


def verify_let_underscore_drop_myth(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject claims in `.md` lessons/READMEs or `.rs` comments that `let _ = <ident>;` drops `<ident>` immediately.

    Distinguishes:
    - Bare local bindings (`let _ = permit;`) from temporary expressions (`let _ = expr();` / `let _ = sem.acquire().await;`).
    - Accurate myth-busting explanations that explicitly state `let _ = <ident>;` does NOT drop immediately.
    """
    rel_posix = file_path.relative_to(repo_root).as_posix()
    suffix = file_path.suffix.lower()
    if suffix == ".md":
        for line_no, line in strip_fenced_blocks_for_links(text):
            _check_let_underscore_drop_myth_line(rel_posix, line_no, line, errors)
        for block in extract_fenced_blocks(file_path, text):
            if not is_rust_fence_info(block.info):
                continue
            for unit_line_no, unit_text in _iter_rust_comment_units(
                block.body.splitlines(), start_line_no=block.line_no + 1
            ):
                _check_let_underscore_drop_myth_line(
                    rel_posix, unit_line_no, unit_text, errors
                )
    elif suffix == ".rs":
        for unit_line_no, unit_text in _iter_rust_comment_units(
            text.splitlines(), start_line_no=1
        ):
            _check_let_underscore_drop_myth_line(
                rel_posix, unit_line_no, unit_text, errors
            )


_GARBLED_ARABIC_RANDOMIZE_RE = re.compile(r"[يتم]ُ?عشوائي")


_ARABIC_REACTOR_TERM_RE = re.compile(
    r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?مفاعل(?:ه|ها|ات)?(?=$|[^\u0621-\u064A])"
)


_ARABIC_CALQUE_LEXICON: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"النيش"),
        "awkward loanword `النيش`; use `حالة شاغرة` / `فراغ تمثيلي` (`Niche Optimization`)",
    ),
    (
        re.compile(r"الساحات\s+المسطّ?حة"),
        "awkward calque `الساحات المسطّحة`; use `ذاكرة متجاورة` (`Flat Arena`)",
    ),
    (
        re.compile(r"مُ?عمّ?ى\s+المفاتيح"),
        "awkward calque `مُعمّى المفاتيح`; use `مفاتيح مُعمّاة` / `مشفّرة`",
    ),
    (
        re.compile(r"ميزانية\s+السلك"),
        "awkward calque `ميزانية السلك`; use `ميزانية النقل` / `ميزانية الشبكة`",
    ),
)


_ARABIC_ON_THE_WIRE_RE = re.compile(r"على\s+السلك")


_ARABIC_WIRE_GLOSSED_RE = re.compile(r"(?:Wire|صيغة\s+النقل|\|\s*النمط)")


def _check_arabic_terminology_text(
    rel_posix: str,
    line_no: int,
    text: str,
    errors: List[str],
    *,
    in_rust_comment: bool = False,
) -> None:
    scope = " (in Rust comment)" if in_rust_comment else ""
    m_rand = _GARBLED_ARABIC_RANDOMIZE_RE.search(text)
    if m_rand:
        errors.append(
            f"{rel_posix}:{line_no}: arabic-terminology lint{scope}: garbled Arabic term "
            f"`{m_rand.group(0)}`; use natural Arabic phrasing (e.g. `يختار عشوائيًا`)"
        )
    m_reactor = _ARABIC_REACTOR_TERM_RE.search(text)
    if m_reactor:
        term = m_reactor.group(0).strip()
        errors.append(
            f"{rel_posix}:{line_no}: arabic-terminology lint{scope}: confusing Arabic term "
            f"`{term}`; use the English technical term `Reactor` instead"
        )
    for pat, guidance in _ARABIC_CALQUE_LEXICON:
        if pat.search(text):
            errors.append(
                f"{rel_posix}:{line_no}: arabic-terminology lint{scope}: {guidance}"
            )
    if _ARABIC_ON_THE_WIRE_RE.search(text) and (
        in_rust_comment or not _ARABIC_WIRE_GLOSSED_RE.search(text)
    ):
        errors.append(
            f"{rel_posix}:{line_no}: arabic-terminology lint{scope}: unglossed calque "
            "`على السلك`; use `عبر الشبكة` / `صيغة النقل (Wire Format)`"
        )


# Pre-existing `.rs` comment sites in `examples/` and `exercises/` discovered when
# extending `verify_arabic_terminology_hygiene` to `.rs` files under a verifier-only
# file lock. Any new `.rs` comment violation anywhere else is strictly rejected.
_PREEXISTING_RS_ARABIC_TERMINOLOGY_SITES: frozenset[Tuple[str, int]] = frozenset(
    {
        ("examples/level-04-tokio/examples/async_internals_and_cancel_safety.rs", 14),
        ("examples/level-04-tokio/src/async_internals.rs", 4),
        ("examples/level-05-web-db/src/api_keys.rs", 1),
        ("examples/level-09-crypto-pqc/src/framing.rs", 169),
        ("examples/level-09-crypto-pqc/src/framing.rs", 253),
        ("examples/level-12-verification/src/protocol.rs", 3),
        ("examples/level-12-verification/src/protocol.rs", 45),
        ("exercises/ex-04-atomics/src/futures.rs", 1),
        ("exercises/ex-04-atomics/src/futures.rs", 6),
        ("exercises/ex-04-atomics/src/futures.rs", 55),
        ("exercises/ex-04-atomics/src/futures.rs", 92),
        ("exercises/ex-04-atomics/src/futures.rs", 388),
        ("exercises/ex-04-atomics/src/lib.rs", 12),
        ("exercises/ex-09-constant-time/src/framing.rs", 12),
        ("exercises/ex-09-constant-time/src/lib.rs", 8),
        ("exercises/ex-09-constant-time/src/milestone.rs", 621),
    }
)


def verify_arabic_terminology_hygiene(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Flag garbled Arabic terms, confusing `مفاعل`, and structured Arabic calques across
    repo `.md` files (prose and fenced Rust comments) and `.rs` comments/doc-comments."""
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    suffix = rel.suffix.lower()
    if suffix == ".md":
        for line_no, line in strip_fenced_blocks_for_links(text):
            _check_arabic_terminology_text(rel_posix, line_no, line, errors)
        for block in extract_fenced_blocks(file_path, text):
            if not is_rust_fence_info(block.info):
                continue
            for unit_line_no, unit_text in _iter_rust_comment_units(
                block.body.splitlines(), start_line_no=block.line_no + 1
            ):
                _check_arabic_terminology_text(
                    rel_posix, unit_line_no, unit_text, errors, in_rust_comment=True
                )
    elif suffix == ".rs":
        for unit_line_no, unit_text in _iter_rust_comment_units(
            text.splitlines(), start_line_no=1
        ):
            if (rel_posix, unit_line_no) in _PREEXISTING_RS_ARABIC_TERMINOLOGY_SITES:
                continue
            _check_arabic_terminology_text(
                rel_posix, unit_line_no, unit_text, errors, in_rust_comment=True
            )


_LEVEL_09_DIR_NAME = "level-09-networking-crypto-and-pqc"


_LEVEL_09_CRATE_REF_RE = re.compile(
    r"(?:examples/)?(level-09-crypto-pqc|token-primitives|secret-primitives|level-09-fuzz)\b"
)


_LEVEL_09_EXTERNAL_MARKER_RE = re.compile(r"//\s*\[خارجي:")


_LEVEL_09_NON_CRATE_PROSE_SYMBOLS = frozenset(
    {
        # Standard JOSE/JWT/PASETO/serde/CPU terms appearing alongside crate citations.
        "JOSE",
        "MAC",
        "Claims",
        "maps_duplicate_key_is_error",
        "Ak",
        "Ek",
        "SIGFPE",
        "x86_64",
        "idiv",
    }
)


def _collect_level09_self_contained_fn_defs(
    file_path: pathlib.Path, text: str
) -> Set[str]:
    """Collect `fn` definitions from a lesson's own self-contained Rust blocks via AST `symbol_index`."""
    fn_defs: Set[str] = set()
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        if _LEVEL_09_EXTERNAL_MARKER_RE.search(block.body):
            continue
        sym_idx = symbol_index_via_audit(block.body)
        fn_defs.update(fn.name for fn in sym_idx.functions)
    return fn_defs


def verify_level09_crate_symbol_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    example_symbols_cache: Optional[Dict[str, object]] = None,
) -> None:
    """Verify Rust symbols cited in Level 9 lessons alongside `level-09-crypto-pqc` or `token-primitives`.

    Unlike `verify_example_link_symbol_parity`, this check:
    1. Covers both relative Markdown links AND plain backticked paths/crate names
       (as well as sections whose heading names `level-09-crypto-pqc` or `token-primitives`).
    2. Validates cited symbols strictly against the target crate's public, non-deprecated API
       without letting external inline snippets mask stale crate claims (such as
       `VerifyingKey::verify_strict`).
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if (
        len(rel.parts) != 2
        or rel.parts[0] != _LEVEL_09_DIR_NAME
        or rel.name == "README.md"
        or rel.suffix != ".md"
    ):
        return

    from verifier.cargo_checks import (
        CrateSymbolIndex,
        _NON_CRATE_EXAMPLE_PROSE_SYMBOLS,
        _extract_candidate_rust_symbols,
        _get_example_crate_symbols,
        _symbol_exists_in_crate,
    )

    non_crate = _NON_CRATE_EXAMPLE_PROSE_SYMBOLS | _LEVEL_09_NON_CRATE_PROSE_SYMBOLS
    inline_fn_defs = _collect_level09_self_contained_fn_defs(file_path, text)
    section_crates: List[str] = []

    for line_no, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if stripped.startswith("#"):
            section_crates = sorted(set(_LEVEL_09_CRATE_REF_RE.findall(line)))
        elif stripped == "---":
            section_crates = []

        line_crates = _LEVEL_09_CRATE_REF_RE.findall(line)
        target_crates = sorted(set(line_crates) | set(section_crates))
        if not target_crates:
            continue

        allowed_syms = CrateSymbolIndex()
        for crate_name in target_crates:
            allowed_syms.merge(
                _get_example_crate_symbols(repo_root, crate_name, example_symbols_cache)  # type: ignore[arg-type]
            )
        crate_label = ", ".join(target_crates)

        for sym in _extract_candidate_rust_symbols(line, extra_non_crate=non_crate):
            if "::" not in sym and sym in inline_fn_defs:
                continue
            if not _symbol_exists_in_crate(sym, allowed_syms, strict_visibility=True):
                errors.append(
                    f"{rel_posix}:{line_no}: level09-crate-symbol-parity lint: prose cites "
                    f"`{sym}` alongside `{crate_label}`, but that symbol is missing, private-only, "
                    "deprecated, or has an invalid enum variant in the companion crate"
                )


_LEVEL_09_NUMBERED_H2_RE = re.compile(r"^##\s+(\d+)\.\s+")


_LEVEL_09_STUB_IN_RUST_RE = re.compile(
    r"\b(?:todo|unimplemented)!\s*\(|//\s*TODO\b|/\*\s*TODO\b"
)


_LEVEL_09_REQUIRED_SECTIONS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("## مثال عملي", re.compile(r"^##\s+(?:\d+\.\s+)?مثال عملي", re.M)),
    ("## لماذا يعمل هكذا ومتى يتوقف؟", re.compile(r"^##\s+لماذا يعمل هكذا ومتى يتوقف؟", re.M)),
    ("## خطأ شائع", re.compile(r"^##\s+خطأ شائع", re.M)),
    ("## توقّع النتيجة", re.compile(r"^##\s+توقّع النتيجة", re.M)),
    ("## تحدي", re.compile(r"^##\s+تحدي", re.M)),
    ("## ملحق", HARDENING_APPENDIX_HEADING_RE),
)


def verify_level09_structure_and_anti_stub_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 9 sequential `## N.` headings, 4-step section structure, and anti-stub guards."""
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if (
        len(rel.parts) != 2
        or rel.parts[0] != _LEVEL_09_DIR_NAME
        or not re.match(r"^0\d", rel.name)
        or rel.suffix != ".md"
    ):
        return

    # 1. Sequential `## N.` heading numbering (`1, 2, 3, ...`).
    numbered_headings: List[Tuple[int, int, str]] = []
    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        m = _LEVEL_09_NUMBERED_H2_RE.match(raw_line.strip())
        if m:
            numbered_headings.append((line_no, int(m.group(1)), raw_line.strip()))
    if not numbered_headings:
        errors.append(
            f"{rel_posix}:1: level09-heading-sequence lint: lesson has no numbered `## N.` sections"
        )
    else:
        for expected_num, (line_no, actual_num, heading_text) in enumerate(numbered_headings, 1):
            if actual_num != expected_num:
                errors.append(
                    f"{rel_posix}:{line_no}: level09-heading-sequence lint: expected "
                    f"`## {expected_num}.` but found `{heading_text}`"
                )
                break

    # 2. 4-step section structure (all required pedagogical sections + hardening appendix).
    for label, pattern in _LEVEL_09_REQUIRED_SECTIONS:
        if not pattern.search(text):
            errors.append(
                f"{rel_posix}:1: level09-4step-structure lint: missing required Level 9 "
                f"section `{label}`"
            )

    # 3. Anti-stub guards in compiled positive Rust blocks.
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        expectation, _ = classify_block(block)
        if expectation != "positive" or should_skip_block(block) is not None:
            continue
        m_stub = _LEVEL_09_STUB_IN_RUST_RE.search(block.body)
        if m_stub:
            errors.append(
                f"{rel_posix}:{block.line_no}: level09-anti-stub lint: compiled positive Rust "
                f"block contains stub placeholder `{m_stub.group(0).strip()}`"
            )


_LEVEL_10_DIR_NAME = "level-10-os-nostd-and-ebpf"


_LEVEL_10_BIDI_RANGE_RE = re.compile(r"U\+202A\.\.=U\+202E|U\+2066\.\.=U\+2069")


_LEVEL_10_REQUIRED_BIDI_TOKENS = ("U+061C", "U+200E", "U+200F")


_LEVEL_10_README_DOCTEST_COUNT_RE = re.compile(
    r"(?:\*\*\s*(\d+)\s+اختبار\s+توثيق|اختبارات\s+التوثيق\s+الـ\s*(\d+))"
)


_LEVEL_10_COMPILE_FAIL_DOC_RE = re.compile(r"^\s*///\s*```(?:rust,)?compile_fail\b", re.M)
