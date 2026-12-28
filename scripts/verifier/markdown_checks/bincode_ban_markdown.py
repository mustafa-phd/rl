"""Submodule `bincode_ban_markdown` for `verifier.markdown_checks`."""

from __future__ import annotations

import dataclasses
import pathlib
import re
from typing import Dict, List, Optional, Tuple
from verifier.concept_manifest import CLOSURE_PARAM_RE
from verifier.core import FN_MAIN_RE, is_fence_close
from verifier.snapshot import RUST_WORKSPACE_ROOTS, is_course_track_dir, snapshot_rel_posix

from .lesson_code_block import _BINCODE_ADVISORY_RE, _BINCODE_WORD_RE


def _is_bincode_ban_target(rel: pathlib.Path) -> bool:
    """Return True if `rel` is subject to the repository-wide `bincode` recommendation ban."""
    if rel == pathlib.Path("README.md") or rel == pathlib.Path("مصادر.txt"):
        return True
    suffix = rel.suffix.lower()
    if suffix == ".sh":
        return True
    parts = rel.parts
    if not parts:
        return False
    if is_course_track_dir(parts[0]) and suffix == ".md":
        return True
    if parts[0] in RUST_WORKSPACE_ROOTS and rel.name == "README.md":
        return True
    if (
        len(parts) == 3
        and parts[0] == ".github"
        and parts[1] == "workflows"
        and suffix in (".yml", ".yaml")
    ):
        return True
    return False


def verify_bincode_ban_markdown(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Ban recommendations of archived/sunset `bincode` across repo READMEs, lessons,
    `مصادر.txt`, shell scripts (`*.sh`), and `.github/workflows/`.

    Mentions in explicit advisory/warning contexts (e.g., citing `RUSTSEC-2025-0141`,
    deprecated/abandoned, or `لا تستخدم`/`تجنّب`) or inside explicit anti-pattern blocks
    (`// ❌` / `# ❌`) are allowed.
    """
    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(file_path, repo_root))
    if not _is_bincode_ban_target(rel):
        return
    if not _BINCODE_WORD_RE.search(text):
        return

    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_is_antipattern = False
    fence_lines: List[Tuple[int, str]] = []

    def _flush_fence() -> None:
        if fence_is_antipattern:
            return
        for lno, fline in fence_lines:
            if _BINCODE_WORD_RE.search(fline) and not _BINCODE_ADVISORY_RE.search(fline):
                errors.append(
                    f"{rel}:{lno}: sunset-crate lint: `bincode` is archived/unmaintained "
                    "(RUSTSEC-2025-0141); recommend `postcard`, `rkyv`, or `borsh` instead "
                    "unless explicitly framed as an advisory/warning"
                )

    for line_no, line in enumerate(lines, 1):
        stripped = line.lstrip()
        if not in_fence:
            fm = re.match(r"^(`{3,}|~{3,})", stripped)
            if fm:
                in_fence = True
                fence_char = fm.group(1)[0]
                fence_len = len(fm.group(1))
                fence_is_antipattern = False
                fence_lines = []
                continue
            if (
                _BINCODE_WORD_RE.search(line)
                and not _BINCODE_ADVISORY_RE.search(line)
                and "// ❌" not in line
                and "# ❌" not in line
            ):
                errors.append(
                    f"{rel}:{line_no}: sunset-crate lint: `bincode` is archived/unmaintained "
                    "(RUSTSEC-2025-0141); recommend `postcard`, `rkyv`, or `borsh` instead "
                    "unless explicitly framed as an advisory/warning"
                )
        else:
            if is_fence_close(line, fence_char, fence_len):
                _flush_fence()
                in_fence = False
                fence_lines = []
                continue
            if "// ❌" in line or "# ❌" in line:
                fence_is_antipattern = True
            fence_lines.append((line_no, line))

    if in_fence:
        _flush_fence()


_CLIPPY_RESTRICTION_LINTS_RE = re.compile(
    r"\b(unwrap_used|module_name_repetitions)\b"
)


_CLIPPY_PEDANTIC_RE = re.compile(r"\b(?:clippy::)?pedantic\b", re.I)


_CLIPPY_RESTRICTION_QUALIFIER_RE = re.compile(
    r"(?:"
    r"\b(?:clippy::)?restriction\b"
    r"|\bnot\s+(?:in|part\s+of|under)\s+(?:clippy::)?pedantic\b"
    r"|ليس(?:ت)?\s+(?:من|ضمن|تحت)\s+`?(?:clippy::)?pedantic"
    r"|لا\s+(?:ينتمي|تنتمي)\s+(?:إلى|لـ)\s+`?(?:clippy::)?pedantic"
    r")",
    re.I,
)


_CLAUSE_SPLIT_RE = re.compile(r"(?<=[.؟؛])\s+|\|")


def verify_clippy_lint_group_accuracy(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Ensure `unwrap_used` and `module_name_repetitions` are never misclassified under `clippy::pedantic`.

    Both lints belong to `clippy::restriction`, not `clippy::pedantic`.
    """
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(md_file, repo_root)))
    if not (rel.parts and is_course_track_dir(rel.parts[0]) and rel.suffix == ".md"):
        return
    if not _CLIPPY_RESTRICTION_LINTS_RE.search(text):
        return

    for line_no, line in enumerate(text.splitlines(), 1):
        if not _CLIPPY_RESTRICTION_LINTS_RE.search(line):
            continue
        if not _CLIPPY_PEDANTIC_RE.search(line):
            continue
        for clause in _CLAUSE_SPLIT_RE.split(line):
            lint_match = _CLIPPY_RESTRICTION_LINTS_RE.search(clause)
            if not lint_match:
                continue
            if _CLIPPY_PEDANTIC_RE.search(clause) and not _CLIPPY_RESTRICTION_QUALIFIER_RE.search(
                clause
            ):
                errors.append(
                    f"{rel}:{line_no}: clippy-group lint: `{lint_match.group(1)}` belongs to "
                    "`clippy::restriction`, not `clippy::pedantic`"
                )
                break


_LEVEL_01_README_REL = "level-01-foundations/README.md"


_LESSON_01_TARGET_REL = "level-01-foundations/01-cargo-variables-and-types.md"


_LESSON_02_TARGET_REL = "level-01-foundations/02-functions-and-control-flow.md"


_LESSON_03_TARGET_REL = "level-01-foundations/03-memory-model-and-ownership.md"


_LESSON_04_TARGET_REL = "level-01-foundations/04-borrowing-and-slices.md"


_LESSON_05_TARGET_REL = "level-01-foundations/05-lifetimes.md"


_LESSON_06_TARGET_REL = "level-01-foundations/06-utf8-strings-and-os-paths.md"


_LESSON_07_TARGET_REL = "level-01-foundations/07-day-one-tooling-and-debugging.md"


_LESSON_08_TARGET_REL = "level-01-foundations/08-lifetime-variance.md"


DEFAULT_LESSON_01_MAX_FIRST_BLOCK_LINES = 10


DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES = 25


_PEDAGOGICAL_COMPOUND_ASSIGN_RE = re.compile(
    r"(?:\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=)"
)


_PEDAGOGICAL_L1_1_PREMATURE_PROSE_TYPE_RE = re.compile(
    r"`(?:u8|u16|u32|u64|u128|i8|i16|i32|i64|i128|usize|isize|f32|f64|bool|char|&str|\[u8;\s*\d+\]|Vec<[^>]*>|String)`"
)


_PEDAGOGICAL_L1_1_NUMERIC_SUFFIX_RE = re.compile(
    r"(?<!\w)-?\d+(?:_\d+)*(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize|f32|f64)\b"
)


_PEDAGOGICAL_L1_1_VISUAL_UNDERSCORE_RE = re.compile(r"\b\d+_\d+(?:_\d+)*\b")


_PEDAGOGICAL_L1_1_PREMATURE_CODE_TYPE_RE = re.compile(
    r"(?::\s*(?:u8|u16|u32|u64|u128|i8|i16|i32|i64|i128|usize|isize|f32|f64|bool|char|&str)\b)"
)


_PEDAGOGICAL_L1_1_PREMATURE_CONST_STATIC_RE = re.compile(
    r"(?:\bconst\s+[A-Z_]|\bstatic\s+[A-Z_])"
)


_PEDAGOGICAL_L1_1_PREMATURE_TURBOFISH_RE = re.compile(r"::<")


_PEDAGOGICAL_L1_1_FN_MAIN_RE = FN_MAIN_RE


_PEDAGOGICAL_SHORT_FN_MAIN_RE = re.compile(
    r"\b(?:async\s+)?fn\s+main\s*\(\s*\)\s*(?:->\s*(?:[A-Za-z0-9_:]+\s*::\s*)*Result\s*<[^>{}]*>\s*)?\{"
)


_PEDAGOGICAL_L1_1_ASSERT_RE = re.compile(r"\bassert(?:_eq)?!")


_PEDAGOGICAL_L1_1_PRINTLN_RE = re.compile(r"\bprintln!")


_PEDAGOGICAL_L1_1_AS_CAST_RE = re.compile(r"\bas\b")


_PEDAGOGICAL_L1_1_FORBIDDEN_CODE_RE = re.compile(
    r"(?:\bstruct\s+\w+|\benum\s+\w+|\bimpl\b|\btrait\s+\w+|\bdyn\s+\w+|#\[\s*derive\b"
    r"|\bmod\s+\w+|\bpub\b|\buse\s+\w"
    r"|\bAtomic(?:Usize|Isize|Bool|U\d+|I\d+)\b|\bMutex\b|\bOnceLock\b|\bOrdering::"
    r"|\*(?:const|mut)\s+\w+"
    r"|\bVec(?:\s*::|\s*<)|\bvec!|\bString\b)"
)


_PEDAGOGICAL_L1_1_OPTION_RESULT_RE = re.compile(
    r"(?:\b(?:Option|Result|Some|None|Ok|Err|try_from|checked_add|unwrap_or)\b|!=)"
)


_PEDAGOGICAL_L1_1_FORBIDDEN_PROSE_RE = re.compile(
    r"(?:\bAtomic(?:Usize|Isize|Bool|U\d+|I\d+)\b|\bMutex\b|\bOnceLock\b|\bOrdering::Relaxed\b"
    r"|\*const\s+u8\b|\bVec(?:\s*::<\w+|\s*<))"
)


_PEDAGOGICAL_L1_2_FORBIDDEN_CODE_RE = re.compile(
    r"(?:\bstruct\s+\w+|\benum\s+\w+|\bimpl\b|\btrait\s+\w+|\bdyn\s+\w+|#\[\s*derive\b"
    r"|\bmod\s+\w+|\bpub\b"
    r"|\bAtomic(?:Usize|Isize|Bool|U\d+|I\d+)\b|\bMutex\b|\bOnceLock\b|\bOrdering::"
    r"|\*(?:const|mut)\s+\w+"
    r"|\bVec(?:\s*::|\s*<)|\bvec!|\bString\b)"
)


_PEDAGOGICAL_L1_2_STATIC_LIFETIME_RE = re.compile(r"'static\b")


_PEDAGOGICAL_L1_2_MUT_REF_RE = re.compile(r"&\s*mut\b")


_PEDAGOGICAL_L1_2_FOR_REF_RE = re.compile(r"\bfor\b[^\{\n]*\bin\s*&")


_PEDAGOGICAL_L1_2_UNARY_DEREF_RE = re.compile(
    r"(?:^|[\(\[\{,;=!&|+\-<>:]|\b(?:if|while|return|break|in|let|match)\s+)\s*\*\s*[a-zA-Z_]"
)


_PEDAGOGICAL_L1_2_CLOSURE_RE = CLOSURE_PARAM_RE


_PEDAGOGICAL_L1_2_MATCH_RE = re.compile(r"\bmatch\b")


_PEDAGOGICAL_L1_2_OPTION_RESULT_RE = re.compile(
    r"(?:\b(?:Option|Result|Some|None|Ok|Err)\b|\.(?:unwrap_or|ok_or)\s*\()"
)


_PEDAGOGICAL_LEVEL_01_PREMATURE_L2_L7_RE = re.compile(
    r"(?:\bstruct\s+\w+|\benum\s+\w+|\bimpl\b|\btrait\s+\w+|\bdyn\s+\w+|#\[\s*derive\b"
    r"|\bUnsafeCell\b|\bPhantomData\b|\bPhantomPinned\b"
    r"|\*(?:const|mut)\s+\w+|&raw\s+(?:const|mut)\b"
    r"|\bBox(?:\s*::|\s*<)|\bRefCell\b|\bCell(?:\s*::|\s*<)"
    r"|\bFn(?:Mut|Once)?\s*\(|\bwhere\b)"
)


_PEDAGOGICAL_LEVEL_01_CHEAT_SHEET_HEADING_RE = re.compile(
    r"^#{2,3}\s+.*(?:تمهيد ذاتي|مفاتيح الصياغة|تمهيد سريع)", re.I
)


_PEDAGOGICAL_LEVEL_01_README_CHEAT_SHEET_RE = re.compile(
    r"(?:تمهيد\s+`?(?:struct|enum|trait)|مفاتيح الصياغة)", re.I
)


_PEDAGOGICAL_LEVEL_01_README_DEFERRED_CONSTRUCT_RE = re.compile(
    r"`(?:Option|Result|HashMap|Cow|mod|pub|#\[test\]|\?)`"
)


_PEDAGOGICAL_L1_1_STALE_POINTER_RE = re.compile(
    r"(?:(?:checked_|overflowing_|saturating_|wrapping_|Checked).*?(?:الدرس\s*1\.2|02-functions-and-control-flow\.md)"
    r"|(?:الدرس\s*1\.2|02-functions-and-control-flow\.md).*?(?:checked_|overflowing_|saturating_|wrapping_|Option|Result))",
    re.I,
)


_PREDICT_OUTPUT_HEADING_RE = re.compile(r"^##\s+.*توق[ّ]?ع النتيجة")


@dataclasses.dataclass(frozen=True)
class _PedagogyConstructRule:
    pattern: re.Pattern[str]
    message_template: str


@dataclasses.dataclass(frozen=True)
class _PedagogyGatedRule:
    heading_key: str
    pattern: re.Pattern[str]
    message_template: str
    check_code: bool = True
    check_prose: bool = False


@dataclasses.dataclass(frozen=True)
class _PedagogySectionOrderRule:
    before_key: str
    after_key: str
    message: str


@dataclasses.dataclass(frozen=True)
class _LessonPedagogySpec:
    headings: Dict[str, re.Pattern[str]]
    section_orders: Tuple[_PedagogySectionOrderRule, ...] = ()
    forbidden_code: Tuple[_PedagogyConstructRule, ...] = ()
    forbidden_prose: Tuple[_PedagogyConstructRule, ...] = ()
    gated_rules: Tuple[_PedagogyGatedRule, ...] = ()
    max_first_block_lines: Optional[int] = None
    first_block_forbidden: Tuple[_PedagogyConstructRule, ...] = ()
    require_println_prose_before_code: bool = False
    require_println_output_comments: bool = False
    ban_cheat_sheet_headings: bool = False
    ban_short_fn_main_max_lines: Optional[int] = None


_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE: Tuple[_PedagogyConstructRule, ...] = (
    _PedagogyConstructRule(
        _PEDAGOGICAL_LEVEL_01_PREMATURE_L2_L7_RE,
        "premature Level 2/7 construct `{match}` must not be used in Level 1 code; use Level 1 primitives/functions/references and cross-link to Level 2 or 7",
    ),
    _PedagogyConstructRule(
        _PEDAGOGICAL_L1_2_CLOSURE_RE,
        "closure syntax `{match}` must not be used in Level 1 before Closures (2.5)",
    ),
)
