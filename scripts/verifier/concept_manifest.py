"""Declarative cross-level Rust concept dependency manifest for Levels 1-12."""

from dataclasses import dataclass
import re
from typing import Callable, FrozenSet, List, Optional, Sequence, Tuple

LEVEL_DIR_NUM_RE = re.compile(r"^level-(\d+)(?:-|$)")
_LEVEL_DIR_RE = LEVEL_DIR_NUM_RE
CLOSURE_PARAM_RE = re.compile(r"(?:(?:\(|,\s*|=\s*|\bmove\s+)\s*\|[^|\n]{0,40}\|)")
QUESTION_MARK_OP_RE = re.compile(r"\?")
USE_IMPORT_STMT_RE = re.compile(r"\buse\s+[a-zA-Z_:]")
UNWRAP_CALL_RE = re.compile(r"\.\s*unwrap\s*\(\s*\)")
_LESSON_FILE_ORDER_RE = re.compile(r"^(\d+)([a-z]?)-")

# Pre-existing Level 4 unsafe allowlist (empty — all 3 Level 4 lessons are now 100% safe).
LEVEL_04_UNSAFE_ALLOWLIST: FrozenSet[str] = frozenset()


@dataclass(frozen=True)
class ConceptRule:
    """Maps a Rust concept regex to the curriculum level (and optional lesson) that introduces it."""

    name: str
    introducing_level: int
    pattern: re.Pattern[str]
    description: str
    allowlisted_files: FrozenSet[str] = frozenset()
    introducing_lesson_file: Optional[str] = None


@dataclass(frozen=True)
class IntraLevelConceptRule:
    """Maps a Rust concept regex to the lesson within a level that introduces it."""

    name: str
    level: int
    introducing_lesson_file: str
    pattern: re.Pattern[str]
    description: str
    allowlisted_files: FrozenSet[str] = frozenset()
    match_raw: bool = False


# Lessons 2.6 and 2.6b introduce `mod` + `pub` + `mod sealed` from first principles
# specifically to teach sealed typestate encapsulation (enforced by typestate_compliance.py).
LEVEL_02_SEALED_TYPESTATE_ALLOWLIST: FrozenSet[str] = frozenset(
    {
        "level-02-domain-and-abstractions/06-typestate-and-invariants.md",
        "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md",
    }
)


INTRA_LEVEL_CONCEPT_RULES: Tuple[IntraLevelConceptRule, ...] = (
    IntraLevelConceptRule(
        name="level-01-compound-assignment",
        level=1,
        introducing_lesson_file="02-functions-and-control-flow.md",
        pattern=re.compile(r"(?:\+=|-=|\*=|/=|%=)"),
        description="compound assignment operator `{match}`",
    ),
    IntraLevelConceptRule(
        name="level-01-binary-hex-format-spec",
        level=1,
        introducing_lesson_file="06-utf8-strings-and-os-paths.md",
        pattern=re.compile(r"\{[^{}\n]*:#[bxBX]\}"),
        description="binary/hex format specifier `{match}`",
        match_raw=True,
    ),
    IntraLevelConceptRule(
        name="level-02-iterator-adapters",
        level=2,
        introducing_lesson_file="05-iterators-and-closures.md",
        pattern=re.compile(
            r"\.(?:iter|into_iter|iter_mut|enumerate|map|filter|fold|collect|any|all|find)\s*\("
        ),
        description="iterator adapter `{match}`",
    ),
    IntraLevelConceptRule(
        name="level-02-closures",
        level=2,
        introducing_lesson_file="05-iterators-and-closures.md",
        pattern=CLOSURE_PARAM_RE,
        description="closure syntax `{match}`",
    ),
    IntraLevelConceptRule(
        name="level-04-tokio-runtime",
        level=4,
        introducing_lesson_file="05-tokio-runtime-patterns-and-pitfalls.md",
        pattern=re.compile(r"\btokio::"),
        description="Tokio runtime API `{match}`",
    ),
)


CONCEPT_MANIFEST: Tuple[ConceptRule, ...] = (
    ConceptRule(
        name="option-result",
        introducing_level=2,
        pattern=re.compile(
            r"\b(?:Option|Result|Some|None|Ok|Err)\b|\.(?:unwrap_or|ok_or)\s*\("
        ),
        description="`Option`/`Result` construct `{match}`",
    ),
    ConceptRule(
        name="try-operator",
        introducing_level=2,
        pattern=QUESTION_MARK_OP_RE,
        description="`?` error-propagation operator `{match}`",
    ),
    ConceptRule(
        name="cow-smart-pointer",
        introducing_level=2,
        pattern=re.compile(r"\bCow\b"),
        description="`Cow` smart pointer `{match}`",
        introducing_lesson_file="04-smart-pointers-and-interior-mutability.md",
    ),
    ConceptRule(
        name="iterator-adapters",
        introducing_level=2,
        pattern=re.compile(
            r"\.(?:iter|into_iter|iter_mut|enumerate|map|filter|fold|collect)\s*\("
        ),
        description="iterator adapter `{match}`",
    ),
    ConceptRule(
        name="format-macro",
        introducing_level=2,
        pattern=re.compile(r"\bformat!"),
        description="`format!` macro `{match}`",
    ),
    ConceptRule(
        name="use-imports",
        introducing_level=3,
        pattern=USE_IMPORT_STMT_RE,
        description="`use` import `{match}`",
    ),
    ConceptRule(
        name="pub-visibility",
        introducing_level=3,
        pattern=re.compile(r"\bpub\b"),
        description="`pub` visibility modifier `{match}`",
        allowlisted_files=LEVEL_02_SEALED_TYPESTATE_ALLOWLIST,
    ),
    ConceptRule(
        name="assert-macros",
        introducing_level=3,
        pattern=re.compile(r"\bassert(?:_eq|_ne)?!"),
        description="assertion macro `{match}`",
        introducing_lesson_file="03-testing-and-documentation.md",
    ),
    ConceptRule(
        name="mod-declarations",
        introducing_level=3,
        pattern=re.compile(r"\bmod\s+\w+"),
        description="module declaration `{match}`",
        allowlisted_files=LEVEL_02_SEALED_TYPESTATE_ALLOWLIST,
    ),
    ConceptRule(
        name="test-attributes",
        introducing_level=3,
        pattern=re.compile(r"#\[\s*test\s*\]"),
        description="test attribute `{match}`",
    ),
    ConceptRule(
        name="unwrap-method",
        introducing_level=2,
        pattern=UNWRAP_CALL_RE,
        description="`.unwrap()` call `{match}`",
    ),
    ConceptRule(
        name="vec-repeat-macro",
        introducing_level=2,
        pattern=re.compile(r"\bvec!\s*\[[^\]\n;]+;[^\]\n]+\]"),
        description="`vec![val; n]` repeat syntax `{match}`",
    ),
    ConceptRule(
        name="std-io-fs-process",
        introducing_level=3,
        pattern=re.compile(r"\bstd::(?:io|fs|process)::"),
        description="`std::io`/`std::fs`/`std::process` API `{match}`",
        introducing_lesson_file="05-cli-streams-files-and-processes.md",
    ),
    ConceptRule(
        name="serde-macros",
        introducing_level=3,
        pattern=re.compile(r"\bserde::|#\[\s*serde\s*\("),
        description="`serde` serialization/derive construct `{match}`",
    ),
    ConceptRule(
        name="std-sync-primitives",
        introducing_level=4,
        pattern=re.compile(r"\bstd::sync::|\b(?:Arc|Mutex|RwLock|LazyLock|OnceLock)\b"),
        description="multi-threaded synchronization primitive `{match}`",
    ),
    ConceptRule(
        name="std-thread",
        introducing_level=4,
        pattern=re.compile(r"\bstd::thread::"),
        description="`std::thread` concurrency API `{match}`",
    ),
    ConceptRule(
        name="send-sync-traits",
        introducing_level=4,
        pattern=re.compile(r"\b(?:Send|Sync)\b"),
        description="concurrency auto-trait `{match}`",
    ),
    ConceptRule(
        name="async-tokio",
        introducing_level=4,
        pattern=re.compile(r"\basync\s+fn\b|\.await\b|\btokio::"),
        description="async / Tokio concurrency construct `{match}`",
    ),
    ConceptRule(
        name="unsafe-and-raw-pointers",
        introducing_level=7,
        pattern=re.compile(r"\bunsafe\b|\*const\b|\*mut\b"),
        description="`unsafe` / raw pointer construct `{match}`",
        allowlisted_files=LEVEL_04_UNSAFE_ALLOWLIST,
    ),
)


def extract_level_number(rel_posix: str) -> Optional[int]:
    """Return the 1-based curriculum level number for a `level-XX-*/...` path."""
    m = _LEVEL_DIR_RE.match(rel_posix)
    return int(m.group(1)) if m else None


_LINE_COMMENT_STRIP_RE = re.compile(r"//.*$")


def _lesson_order_key(filename: str) -> Optional[Tuple[int, str]]:
    """Return a sortable `(number, suffix)` key for a lesson filename like `05b-...md`."""
    m = _LESSON_FILE_ORDER_RE.match(filename)
    if not m:
        return None
    return (int(m.group(1)), m.group(2))


def verify_cross_level_concepts(
    rel_posix: str,
    rust_blocks: Sequence[Tuple[int, str]],
    mask_fn: Callable[[str], str],
    errors: List[str],
) -> None:
    """Enforce `CONCEPT_MANIFEST` and `INTRA_LEVEL_CONCEPT_RULES` across fenced Rust blocks."""
    level_num = extract_level_number(rel_posix)
    if level_num is None or rel_posix.endswith("/README.md"):
        return

    applicable_rules = tuple(
        rule
        for rule in CONCEPT_MANIFEST
        if level_num < rule.introducing_level and rel_posix not in rule.allowlisted_files
    )

    lesson_filename = rel_posix.rsplit("/", 1)[-1]
    lesson_key = _lesson_order_key(lesson_filename)

    applicable_manifest_intra: Tuple[ConceptRule, ...] = ()
    applicable_intra_rules: Tuple[IntraLevelConceptRule, ...] = ()
    if lesson_key is not None:
        applicable_manifest_intra = tuple(
            rule
            for rule in CONCEPT_MANIFEST
            if rule.introducing_level == level_num
            and rule.introducing_lesson_file is not None
            and rel_posix not in rule.allowlisted_files
            and (intro_key := _lesson_order_key(rule.introducing_lesson_file)) is not None
            and lesson_key < intro_key
        )
        applicable_intra_rules = tuple(
            rule
            for rule in INTRA_LEVEL_CONCEPT_RULES
            if rule.level == level_num
            and rel_posix not in rule.allowlisted_files
            and (intro_key := _lesson_order_key(rule.introducing_lesson_file)) is not None
            and lesson_key < intro_key
        )

    if not applicable_rules and not applicable_manifest_intra and not applicable_intra_rules:
        return

    for block_start, body in rust_blocks:
        masked = mask_fn(body)
        raw_lines = body.splitlines()
        for offset, code_line in enumerate(masked.splitlines(), 1):
            abs_line = block_start + offset
            raw_line = raw_lines[offset - 1] if offset - 1 < len(raw_lines) else ""
            raw_no_comment = _LINE_COMMENT_STRIP_RE.sub("", raw_line)
            for rule in applicable_rules:
                for m in rule.pattern.finditer(code_line):
                    desc = rule.description.format(match=m.group(0).strip())
                    errors.append(
                        f"{rel_posix}:{abs_line}: pedagogical-ordering lint: {desc} "
                        f"used in Level {level_num} before Level {rule.introducing_level} "
                        "introduces it"
                    )
            for rule in applicable_manifest_intra:
                for m in rule.pattern.finditer(code_line):
                    desc = rule.description.format(match=m.group(0).strip())
                    errors.append(
                        f"{rel_posix}:{abs_line}: pedagogical-ordering lint: {desc} "
                        f"used in Level {level_num} before `{rule.introducing_lesson_file}` "
                        "introduces it"
                    )
            for intra_rule in applicable_intra_rules:
                target_line = raw_no_comment if intra_rule.match_raw else code_line
                for m in intra_rule.pattern.finditer(target_line):
                    desc = intra_rule.description.format(match=m.group(0).strip())
                    errors.append(
                        f"{rel_posix}:{abs_line}: pedagogical-ordering lint: {desc} "
                        f"used in Level {level_num} before `{intra_rule.introducing_lesson_file}` "
                        "introduces it"
                    )
