"""Submodule `let_underscore_drop` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import (
    HARDENING_APPENDIX_HEADING_RE, REQUIRED_LEN_PATTERNS,
    ARABIC_CHAR_RE, HTTP_URL_STRIP_RE, INLINE_BACKTICK_SPAN_RE, NUMBERED_H2_PREFIX_RE,
)
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import classify_block, should_skip_block, symbol_index_via_audit

from .arabic_glossary_registry import (
    CONTEXT_AWARE_CALQUE_RULES,
    SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
    SCOPE_MARKDOWN_AND_RUST_COMMENTS,
    normalize_arabic_diacritics,
)
from .curriculum_pedagogy import _check_let_underscore_drop_myth_line, _iter_rust_comment_units
from verifier.snapshot import ParsedMarkdownDoc, get_parsed_markdown_doc, snapshot_rel_posix


def verify_let_underscore_drop_myth(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject claims in `.md` lessons/READMEs or `.rs` comments that `let _ = <ident>;` drops `<ident>` immediately.

    Distinguishes:
    - Bare local bindings (`let _ = permit;`) from temporary expressions (`let _ = expr();` / `let _ = sem.acquire().await;`).
    - Accurate myth-busting explanations that explicitly state `let _ = <ident>;` does NOT drop immediately.
    """
    if "let _" not in text:
        return
    rel_posix = rel_posix or snapshot_rel_posix(file_path, repo_root)
    suffix = file_path.suffix.lower()
    if suffix == ".md":
        parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
        for line_no, line in parsed.non_fenced_lines:
            _check_let_underscore_drop_myth_line(rel_posix, line_no, line, errors)
        for block in parsed.rust_blocks:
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
    (
        re.compile(r"صندوق\s+رمل"),
        "awkward calque `صندوق رمل`; use `بيئة معزولة` (`Sandbox`)",
    ),
    (
        re.compile(r"على\s+السلك"),
        "awkward calque `على السلك`; use `عبر الشبكة` / `صيغة النقل (Wire Format)`",
    ),
    (
        re.compile(r"سكر\s+نحوي"),
        "awkward calque `سكر نحوي`; use `اختصار نحوي` (`Syntactic Sugar`)",
    ),
    (
        re.compile(r"مسموم"),
        "awkward calque `مسموم`; use `في حالة خطأ غير متسقة` / `قفل متضرّر (Poisoned)`",
    ),
    (
        re.compile(r"عناوين\s+سحرية"),
        "awkward calque `عناوين سحرية`; use `عناوين ثابتة معروفة مسبقًا` / `عناوين مرمّزة مباشرة`",
    ),
    (
        re.compile(r"تسميم\s+BTB"),
        "awkward calque `تسميم BTB`; use `حقن أهداف خاطئة في مخزن التفرّع (BTB Injection)`",
    ),
    (
        re.compile(r"استبدال\s+نصوص\s+أعمى"),
        "awkward calque `استبدال نصوص أعمى`; use `استبدال نصي مباشر دون تحليل البنية`",
    ),
    (
        re.compile(r"بالوقت\s+الحقيقي"),
        "awkward calque `بالوقت الحقيقي`; use `فوريًا` / `لحظيًا` / `في الزمن الحقيقي (Real-Time)`",
    ),
    (
        re.compile(r"بشكل\s+أعمى"),
        "awkward calque `بشكل أعمى`; use `دون تحقق` / `تلقائيًا دون فحص`",
    ),
    (
        re.compile(r"هلع\s+ال[إا]زاحة\s+المفرطة"),
        "awkward calque `هلع الإزاحة المفرطة`; use `توقّف طارئ بسبب تجاوز الإزاحة` / `تجاوز حدود الإزاحة (Out-of-Bounds Panic)`",
    ),
)


_ARABIC_CALQUE_ANY_RE = re.compile(
    "|".join(f"(?:{pat.pattern})" for pat, _ in _ARABIC_CALQUE_LEXICON)
)
_CONTEXT_CALQUE_RULE_STEMS: dict[str, tuple[str, ...]] = {
    "cache-loanword": ("كاش",),
    "cookie-loanword": ("كوكي",),
    "bytecode-loanword": ("بايت",),
    "crate-loanword": ("كريت",),
    "proxy-loanword": ("بروكسي",),
    "token-loanword": ("توكن",),
    "shell-calque": ("صدفة", "قشرة"),
    "poisoned-adj-calque": ("مسمم",),
    "cookie-calque": ("كعك",),
    "syn-cookie-file-calque": ("ملف",),
    "poisoning-calque": ("تسميم",),
    "thread-wire-calque": ("سلك", "أسلاك", "اسلاك"),
    "wrapper-calque": ("غلاف", "مغلف"),
    "compiler-calque": ("مصرف",),
    "volatile-register-calque": ("متطاير",),
    "mutex-calque": ("قفل",),
    "sanitizer-medical-calque": ("معقم", "مطهر"),
    "closure-shutdown-calque": ("إغلاق", "اغلاق"),
    "pepper-seasoning-calque": ("تتبيل",),
    "vlan-peeling-calque": ("تقشير",),
    "tenant-bleed-calque": ("نزيف",),
    "tatweel-backtick-hybrid": ("ـ",),
}
_CONTEXT_CALQUE_ALL_STEMS: tuple[str, ...] = tuple(
    stem for stems in _CONTEXT_CALQUE_RULE_STEMS.values() for stem in stems
)
_CONTEXT_CALQUE_HAS_UNMAPPED = any(
    rule.name not in _CONTEXT_CALQUE_RULE_STEMS for rule in CONTEXT_AWARE_CALQUE_RULES
)
_ARABIC_TERM_FAST_STEMS: tuple[str, ...] = ("عشوائي", "مفاعل") + _CONTEXT_CALQUE_ALL_STEMS


def _strip_non_arabic_inline_code(text: str) -> str:
    """Strip non-Arabic inline code spans while preserving Arabic inline backtick spans for calque scanning."""
    return INLINE_BACKTICK_SPAN_RE.sub(
        lambda m: f" {m.group(1)} " if ARABIC_CHAR_RE.search(m.group(1)) else " ",
        text,
    )


_FENCED_TEXT_INFO_TOKENS = frozenset({"", "text", "txt", "plaintext"})
_FENCED_BASH_INFO_TOKENS = frozenset({"bash", "sh", "shell", "zsh", "console"})


def _has_arabic_terminology_candidate(norm_text: str) -> bool:
    """Fast O(n) C-level substring prefilter before running per-rule regexes."""
    if _CONTEXT_CALQUE_HAS_UNMAPPED:
        return True
    for stem in _ARABIC_TERM_FAST_STEMS:
        if stem in norm_text:
            return True
    return bool(_ARABIC_CALQUE_ANY_RE.search(norm_text))


def _extract_bash_comment(line: str) -> Optional[str]:
    stripped = line.lstrip()
    if stripped.startswith("#"):
        return stripped
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[idx:]
    return None


def _check_arabic_terminology_text(
    rel_posix: str,
    line_no: int,
    text: str,
    errors: List[str],
    *,
    in_rust_comment: bool = False,
    fenced_kind: Optional[str] = None,
) -> None:
    if not ARABIC_CHAR_RE.search(text):
        return
    if fenced_kind == "text":
        scope = " (in fenced text block)"
    elif fenced_kind == "bash_comment":
        scope = " (in fenced bash comment)"
    elif in_rust_comment:
        scope = " (in Rust comment)"
    else:
        scope = ""

    norm_text = normalize_arabic_diacritics(text)
    if not _has_arabic_terminology_candidate(norm_text):
        return
    if "عشوائي" in norm_text:
        m_rand = _GARBLED_ARABIC_RANDOMIZE_RE.search(norm_text)
        if m_rand:
            errors.append(
                f"{rel_posix}:{line_no}: arabic-terminology lint{scope}: garbled Arabic term "
                f"`{m_rand.group(0)}`; use natural Arabic phrasing (e.g. `يختار عشوائيًا`)"
            )
    if "مفاعل" in norm_text:
        m_reactor = _ARABIC_REACTOR_TERM_RE.search(norm_text)
        if m_reactor:
            term = m_reactor.group(0).strip()
            errors.append(
                f"{rel_posix}:{line_no}: arabic-terminology lint{scope}: confusing Arabic term "
                f"`{term}`; use the English technical term `Reactor` instead"
            )
    if _ARABIC_CALQUE_ANY_RE.search(norm_text):
        for pat, guidance in _ARABIC_CALQUE_LEXICON:
            if pat.search(norm_text):
                errors.append(
                    f"{rel_posix}:{line_no}: arabic-terminology lint{scope}: {guidance}"
                )

    if not _CONTEXT_CALQUE_HAS_UNMAPPED and not any(
        stem in norm_text for stem in _CONTEXT_CALQUE_ALL_STEMS
    ):
        return
    prose_only = normalize_arabic_diacritics(
        HTTP_URL_STRIP_RE.sub(" ", _strip_non_arabic_inline_code(text))
    )
    raw_no_urls = HTTP_URL_STRIP_RE.sub(" ", norm_text)
    for rule in CONTEXT_AWARE_CALQUE_RULES:
        if rule.exclude_path_prefixes and rel_posix.startswith(rule.exclude_path_prefixes):
            continue
        target = raw_no_urls if rule.match_raw_inline_code else prose_only
        stems = _CONTEXT_CALQUE_RULE_STEMS.get(rule.name)
        if stems is not None and not any(s in target for s in stems):
            continue
        if fenced_kind in ("text", "bash_comment"):
            if rule.scope != SCOPE_MARKDOWN_AND_FENCED_BLOCKS:
                continue
        elif fenced_kind == "rust_comment" or in_rust_comment:
            if rule.scope not in (
                SCOPE_MARKDOWN_AND_RUST_COMMENTS,
                SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
            ):
                continue
        if rule.pattern.search(target):
            if rule.allow_context is not None and rule.allow_context.search(norm_text):
                continue
            errors.append(
                f"{rel_posix}:{line_no}: arabic-terminology lint{scope} ({rule.name}): "
                f"{rule.guidance}"
            )


def verify_arabic_terminology_hygiene(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Flag garbled Arabic terms, confusing `مفاعل`, and structured Arabic calques across
    repo `.md` files (prose, fenced Rust comments, `text` diagrams, and `bash` comments)
    and `.rs` comments/doc-comments."""
    if not ARABIC_CHAR_RE.search(text):
        return
    if not _has_arabic_terminology_candidate(normalize_arabic_diacritics(text)):
        return
    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(file_path, repo_root))
    rel_posix = rel.as_posix()
    suffix = rel.suffix.lower()
    if suffix == ".md":
        parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
        for line_no, line in parsed.non_fenced_lines:
            _check_arabic_terminology_text(rel_posix, line_no, line, errors)
        for block in parsed.code_blocks:
            if is_rust_fence_info(block.info):
                for unit_line_no, unit_text in _iter_rust_comment_units(
                    block.body.splitlines(), start_line_no=block.line_no + 1
                ):
                    _check_arabic_terminology_text(
                        rel_posix,
                        unit_line_no,
                        unit_text,
                        errors,
                        in_rust_comment=True,
                        fenced_kind="rust_comment",
                    )
                continue
            first_tok = block.info_tokens[0].lower() if block.info_tokens else ""
            if first_tok in _FENCED_TEXT_INFO_TOKENS:
                for offset, raw_line in enumerate(block.body.splitlines(), start=1):
                    _check_arabic_terminology_text(
                        rel_posix,
                        block.line_no + offset,
                        raw_line,
                        errors,
                        fenced_kind="text",
                    )
            elif first_tok in _FENCED_BASH_INFO_TOKENS:
                for offset, raw_line in enumerate(block.body.splitlines(), start=1):
                    comment = _extract_bash_comment(raw_line)
                    if comment is not None:
                        _check_arabic_terminology_text(
                            rel_posix,
                            block.line_no + offset,
                            comment,
                            errors,
                            fenced_kind="bash_comment",
                        )
    elif suffix == ".rs":
        for unit_line_no, unit_text in _iter_rust_comment_units(
            text.splitlines(), start_line_no=1
        ):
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
    file_path: pathlib.Path,
    text: str,
    *,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> Set[str]:
    """Collect `fn` definitions from a lesson's own self-contained Rust blocks via AST `symbol_index`."""
    fn_defs: Set[str] = set()
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.rust_blocks:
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
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Verify Rust symbols cited in Level 9 lessons alongside `level-09-crypto-pqc` or `token-primitives`.

    Unlike `verify_example_link_symbol_parity`, this check:
    1. Covers both relative Markdown links AND plain backticked paths/crate names
       (as well as sections whose heading names `level-09-crypto-pqc` or `token-primitives`).
    2. Validates cited symbols strictly against the target crate's public, non-deprecated API
       without letting external inline snippets mask stale crate claims (such as
       `VerifyingKey::verify_strict`).
    """
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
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
        NON_CRATE_EXAMPLE_PROSE_SYMBOLS,
        extract_candidate_rust_symbols,
        get_example_crate_symbols,
        symbol_exists_in_crate,
    )

    non_crate = NON_CRATE_EXAMPLE_PROSE_SYMBOLS | _LEVEL_09_NON_CRATE_PROSE_SYMBOLS
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    inline_fn_defs = _collect_level09_self_contained_fn_defs(file_path, text, doc=parsed)
    section_crates: List[str] = []

    for line_no, line in parsed.non_fenced_lines:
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
                get_example_crate_symbols(repo_root, crate_name, example_symbols_cache)  # type: ignore[arg-type]
            )
        crate_label = ", ".join(target_crates)

        for sym in extract_candidate_rust_symbols(line, extra_non_crate=non_crate):
            if "::" not in sym and sym in inline_fn_defs:
                continue
            if not symbol_exists_in_crate(sym, allowed_syms, strict_visibility=True):
                errors.append(
                    f"{rel_posix}:{line_no}: level09-crate-symbol-parity lint: prose cites "
                    f"`{sym}` alongside `{crate_label}`, but that symbol is missing, private-only, "
                    "deprecated, or has an invalid enum variant in the companion crate"
                )




_LEVEL_09_STUB_IN_RUST_RE = re.compile(
    r"\b(?:todo|unimplemented)!\s*\(|//\s*TODO\b|/\*\s*TODO\b"
)


_LEVEL_09_SECTION_LABELS = frozenset({
    "## مثال عملي",
    "## لماذا يعمل هكذا ومتى يتوقف؟",
    "## خطأ شائع",
    "## توقّع النتيجة",
    "## تحدي",
})
_LEVEL_09_REQUIRED_SECTIONS: Tuple[Tuple[str, re.Pattern[str]], ...] = tuple(
    item for item in REQUIRED_LEN_PATTERNS if item[0] in _LEVEL_09_SECTION_LABELS
) + (("## ملحق", HARDENING_APPENDIX_HEADING_RE),)


def verify_level09_structure_and_anti_stub_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce Level 9 sequential `## N.` headings, 4-step section structure, and anti-stub guards."""
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    rel_posix = rel.as_posix()
    if (
        len(rel.parts) != 2
        or rel.parts[0] != _LEVEL_09_DIR_NAME
        or not re.match(r"^0\d", rel.name)
        or rel.suffix != ".md"
    ):
        return

    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    # 1. Sequential `## N.` heading numbering (`1, 2, 3, ...`).
    numbered_headings: List[Tuple[int, int, str]] = []
    for line_no, raw_line in parsed.non_fenced_lines:
        m = NUMBERED_H2_PREFIX_RE.match(raw_line.strip())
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
    for block in parsed.rust_blocks:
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
