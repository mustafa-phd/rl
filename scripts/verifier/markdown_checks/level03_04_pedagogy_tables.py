"""Submodule `level03_04_pedagogy_tables` for `verifier.markdown_checks`."""

from __future__ import annotations

import re
from typing import Dict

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
