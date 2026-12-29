"""Submodule `level03_04_pedagogy_tables` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional

from verifier.core import extract_fenced_blocks
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import lex_rust2024_via_audit
from verifier.security_checks import is_vulnerable_demo_block
from verifier.snapshot import snapshot_rel_posix

from .bincode_ban_markdown import _LessonPedagogySpec, _PedagogyConstructRule


_L3_01_REL = "level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md"
_L3_02_REL = "level-03-tooling-errors-testing-macros/02-error-engineering.md"
_L3_02B_REL = "level-03-tooling-errors-testing-macros/02b-panic-containment-and-diagnostics.md"
_L3_03_REL = "level-03-tooling-errors-testing-macros/03-testing-and-documentation.md"
_L3_04_REL = "level-03-tooling-errors-testing-macros/04-declarative-macros.md"
_L3_04B_REL = "level-03-tooling-errors-testing-macros/04b-procedural-macros.md"
_L3_05_REL = "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md"
_L3_06_REL = "level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md"

_L3_ERROR_CRATES_RE = re.compile(r"\b(?:thiserror|anyhow)\b")
_L3_PANIC_HOOK_RE = re.compile(r"\b(?:catch_unwind|set_hook)\b")
_L3_TEST_ATTR_RE = re.compile(r"#\[\s*test\b")
_L3_MACRO_RULES_RE = re.compile(r"\bmacro_rules!")
_L3_PROC_MACRO_RE = re.compile(r"#\[\s*proc_macro(?:_derive|_attribute)?\b")
_L3_COMMAND_RE = re.compile(r"\bCommand::")

_L3_FORBID_ERROR_CRATES = _PedagogyConstructRule(
    _L3_ERROR_CRATES_RE,
    "`{match}` used before Lesson 3.2 (Error Engineering)",
)
_L3_FORBID_PANIC_HOOK = _PedagogyConstructRule(
    _L3_PANIC_HOOK_RE,
    "`{match}` used before Lesson 3.2b (Panic Containment & Diagnostics)",
)
_L3_FORBID_TEST_ATTR = _PedagogyConstructRule(
    _L3_TEST_ATTR_RE,
    "`{match}` used before Lesson 3.3 (Testing & Documentation)",
)
_L3_FORBID_MACRO_RULES = _PedagogyConstructRule(
    _L3_MACRO_RULES_RE,
    "`{match}` used before Lesson 3.4 (Declarative Macros)",
)
_L3_FORBID_PROC_MACRO = _PedagogyConstructRule(
    _L3_PROC_MACRO_RE,
    "`{match}` used before Lesson 3.4b (Procedural Macros)",
)
_L3_FORBID_COMMAND = _PedagogyConstructRule(
    _L3_COMMAND_RE,
    "`{match}` used before Lesson 3.5 (CLI, Streams, Files & Processes)",
)

LEVEL_03_PEDAGOGY_TABLE: Dict[str, _LessonPedagogySpec] = {
    _L3_01_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _L3_FORBID_ERROR_CRATES,
            _L3_FORBID_PANIC_HOOK,
            _L3_FORBID_TEST_ATTR,
            _L3_FORBID_MACRO_RULES,
            _L3_FORBID_PROC_MACRO,
            _L3_FORBID_COMMAND,
        ),
    ),
    _L3_02_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _L3_FORBID_PANIC_HOOK,
            _L3_FORBID_TEST_ATTR,
            _L3_FORBID_MACRO_RULES,
            _L3_FORBID_PROC_MACRO,
            _L3_FORBID_COMMAND,
        ),
    ),
    _L3_02B_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _L3_FORBID_TEST_ATTR,
            _L3_FORBID_MACRO_RULES,
            _L3_FORBID_PROC_MACRO,
            _L3_FORBID_COMMAND,
        ),
    ),
    _L3_03_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _L3_FORBID_MACRO_RULES,
            _L3_FORBID_PROC_MACRO,
            _L3_FORBID_COMMAND,
        ),
    ),
    _L3_04_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _L3_FORBID_PROC_MACRO,
            _L3_FORBID_COMMAND,
        ),
    ),
    _L3_04B_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(_L3_FORBID_COMMAND,),
    ),
    _L3_05_REL: _LessonPedagogySpec(headings={}),
    _L3_06_REL: _LessonPedagogySpec(headings={}),
}


_L4_01_REL = "level-04-concurrency-and-tokio/01-threads-channels-and-sync.md"
_L4_02_REL = "level-04-concurrency-and-tokio/02-atomics-and-memory-ordering.md"
_L4_03_REL = "level-04-concurrency-and-tokio/03-lock-free-patterns.md"
_L4_04_REL = "level-04-concurrency-and-tokio/04-async-internals-pin-and-executors.md"
_L4_05_REL = "level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md"
_L4_05B_REL = "level-04-concurrency-and-tokio/05b-durable-queues-and-graceful-workers.md"
_L4_06_REL = "level-04-concurrency-and-tokio/06-distributed-consensus-and-dst.md"

_L4_ATOMIC_RE = re.compile(
    r"\b(?:Atomic(?:Bool|U8|U16|U32|U64|Usize|I8|I16|I32|I64|Isize|Ptr)|Ordering::)"
)
_L4_ASYNC_PIN_RE = re.compile(r"\b(?:Pin\s*<|Future\b|async\s+(?:fn|move|\{))|\.await\b")
_L4_TOKIO_RE = re.compile(r"\btokio::|#\[\s*tokio::")

_L4_FORBID_ATOMIC = _PedagogyConstructRule(
    _L4_ATOMIC_RE,
    "atomic primitive `{match}` used before Lesson 4.2 (Atomics & Memory Ordering)",
)
_L4_FORBID_ASYNC_PIN = _PedagogyConstructRule(
    _L4_ASYNC_PIN_RE,
    "async/Pin construct `{match}` used before Lesson 4.4 (Async Internals, Pin & Executors)",
)
_L4_FORBID_TOKIO = _PedagogyConstructRule(
    _L4_TOKIO_RE,
    "`Tokio` runtime construct `{match}` used before Lesson 4.5 (Tokio Runtime Patterns)",
)

LEVEL_04_PEDAGOGY_TABLE: Dict[str, _LessonPedagogySpec] = {
    _L4_01_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _L4_FORBID_ATOMIC,
            _L4_FORBID_ASYNC_PIN,
            _L4_FORBID_TOKIO,
        ),
    ),
    _L4_02_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _L4_FORBID_ASYNC_PIN,
            _L4_FORBID_TOKIO,
        ),
    ),
    _L4_03_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _L4_FORBID_ASYNC_PIN,
            _L4_FORBID_TOKIO,
        ),
    ),
    _L4_04_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(_L4_FORBID_TOKIO,),
    ),
    _L4_05_REL: _LessonPedagogySpec(headings={}),
    _L4_05B_REL: _LessonPedagogySpec(headings={}),
    _L4_06_REL: _LessonPedagogySpec(headings={}),
}


_KV_SPEC_DEF_RE = re.compile(r"\bmacro_rules!\s+kv_spec\b")
_BARE_KV_SPEC_MUNCH_RE = re.compile(r"(?<!\$crate::)\bkv_spec!\s*\(\s*@munch\b")
_DOLLAR_CRATE_KV_SPEC_RE = re.compile(r"\$crate::kv_spec!\s*\(\s*@munch\b")
_QUALIFIED_STD_CORE_PATH_RE = re.compile(r"::(?:core|std)::")
_ROUTE_TABLE_FN_RE = re.compile(r"\bpub\s+fn\s+route_table\b")
_ROUTE_TABLE_QUALIFIED_SOME_CALL_RE = re.compile(
    r"::core::option::Option::Some\s*\(\s*#handler\s*\(\s*\)\s*\)"
)
_ROUTE_TABLE_QUALIFIED_NONE_RE = re.compile(r"::core::option::Option::None\b")


def verify_level03_macro_hygiene_and_route_table_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Guard Level 3.4 `kv_spec!` macro hygiene (`$crate::` + `::core::`/`::std::`),
    Level 3.4b `route_table!` `::core::option::Option::Some(#handler())` and duplicate-route
    rejection, and Level 3.5 `TempFileGuard` RAII cleanup parity."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    if rel not in (_L3_04_REL, _L3_04B_REL, _L3_05_REL):
        return

    if rel == _L3_05_REL:
        if "struct TempFileGuard" not in text or "impl Drop for TempFileGuard" not in text:
            errors.append(
                f"{rel}:1: level03-05-raii-guard lint: Lesson 3.5 must retain "
                "`struct TempFileGuard` with `impl Drop for TempFileGuard` for RAII temp-file cleanup"
            )
        return

    for block in extract_fenced_blocks(file_path, text, repo_root=repo_root):
        if not is_rust_fence_info(block.info) or is_vulnerable_demo_block(block):
            continue
        if "compile_fail" in {tok.lower() for tok in block.info_tokens}:
            continue
        masked = lex_rust2024_via_audit(block.body).masked_code
        if rel == _L3_04_REL and _KV_SPEC_DEF_RE.search(masked):
            if _BARE_KV_SPEC_MUNCH_RE.search(masked) or not _DOLLAR_CRATE_KV_SPEC_RE.search(masked):
                errors.append(
                    f"{rel}:{block.line_no}: level03-macro-hygiene lint: `kv_spec!` recursive "
                    "`@munch` arms must invoke `$crate::kv_spec!(@munch ...)` for cross-crate hygiene"
                )
            if not _QUALIFIED_STD_CORE_PATH_RE.search(masked):
                errors.append(
                    f"{rel}:{block.line_no}: level03-macro-hygiene lint: `kv_spec!` must use "
                    "fully qualified `::core::`/`::std::` paths for `#![no_implicit_prelude]` safety"
                )
        elif rel == _L3_04B_REL and _ROUTE_TABLE_FN_RE.search(masked):
            if not _ROUTE_TABLE_QUALIFIED_SOME_CALL_RE.search(masked):
                errors.append(
                    f"{rel}:{block.line_no}: level03-route-table-parity lint: `route_table!` must "
                    "emit `::core::option::Option::Some(#handler())` (matching `examples/level-03-derive`)"
                )
            if not _ROUTE_TABLE_QUALIFIED_NONE_RE.search(masked):
                errors.append(
                    f"{rel}:{block.line_no}: level03-route-table-parity lint: `route_table!` must "
                    "emit `::core::option::Option::None` for unmatched routes"
                )
            if "HashSet" not in masked or ".insert(" not in masked:
                errors.append(
                    f"{rel}:{block.line_no}: level03-route-table-parity lint: `route_table!` must "
                    "reject duplicate routes using a `HashSet` (`seen.insert(...)`) at compile time"
                )
