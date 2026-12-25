"""Declarative cross-level Rust concept dependency manifest for Levels 1-12."""

from dataclasses import dataclass
import re
from typing import Callable, FrozenSet, List, Optional, Sequence, Tuple

_LEVEL_DIR_RE = re.compile(r"^level-(\d{2})-")

# Temporary coordination allowlist for Lesson 3.2, which is owned by parallel PR c46a8a9a.
# Remove once PR c46a8a9a merges and relocates L3.2's concurrency/async blocks to Level 4.
_L3_02_TEMP_CONCURRENCY_ALLOWLIST: FrozenSet[str] = frozenset(
    {
        "level-03-tooling-errors-testing-macros/02-error-engineering.md",
    }
)

# Pre-existing Level 4 unsafe allowlist (empty — all 3 Level 4 lessons are now 100% safe).
LEVEL_04_UNSAFE_ALLOWLIST: FrozenSet[str] = frozenset()


@dataclass(frozen=True)
class ConceptRule:
    """Maps a Rust concept regex to the curriculum level that introduces it."""

    name: str
    introducing_level: int
    pattern: re.Pattern[str]
    description: str
    allowlisted_files: FrozenSet[str] = frozenset()


CONCEPT_MANIFEST: Tuple[ConceptRule, ...] = (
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
        allowlisted_files=_L3_02_TEMP_CONCURRENCY_ALLOWLIST,
    ),
    ConceptRule(
        name="std-thread",
        introducing_level=4,
        pattern=re.compile(r"\bstd::thread::"),
        description="`std::thread` concurrency API `{match}`",
        allowlisted_files=_L3_02_TEMP_CONCURRENCY_ALLOWLIST,
    ),
    ConceptRule(
        name="send-sync-traits",
        introducing_level=4,
        pattern=re.compile(r"\b(?:Send|Sync)\b"),
        description="concurrency auto-trait `{match}`",
        allowlisted_files=_L3_02_TEMP_CONCURRENCY_ALLOWLIST,
    ),
    ConceptRule(
        name="async-tokio",
        introducing_level=4,
        pattern=re.compile(r"\basync\s+fn\b|\.await\b|\btokio::"),
        description="async / Tokio concurrency construct `{match}`",
        allowlisted_files=_L3_02_TEMP_CONCURRENCY_ALLOWLIST,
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


def verify_cross_level_concepts(
    rel_posix: str,
    rust_blocks: Sequence[Tuple[int, str]],
    mask_fn: Callable[[str], str],
    errors: List[str],
) -> None:
    """Enforce `CONCEPT_MANIFEST` across fenced Rust blocks for all 12 levels."""
    level_num = extract_level_number(rel_posix)
    if level_num is None or rel_posix.endswith("/README.md"):
        return

    applicable_rules = tuple(
        rule
        for rule in CONCEPT_MANIFEST
        if level_num < rule.introducing_level and rel_posix not in rule.allowlisted_files
    )
    if not applicable_rules:
        return

    for block_start, body in rust_blocks:
        masked = mask_fn(body)
        for offset, code_line in enumerate(masked.splitlines(), 1):
            abs_line = block_start + offset
            for rule in applicable_rules:
                for m in rule.pattern.finditer(code_line):
                    desc = rule.description.format(match=m.group(0).strip())
                    errors.append(
                        f"{rel_posix}:{abs_line}: pedagogical-ordering lint: {desc} "
                        f"used in Level {level_num} before Level {rule.introducing_level} "
                        "introduces it"
                    )
