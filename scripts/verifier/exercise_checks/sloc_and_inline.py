"""Submodule `sloc_and_inline` for `verifier.exercise_checks`."""

from __future__ import annotations

import math
import pathlib
import re
from typing import Dict, List, Tuple
from verifier.rust_audit import (
    count_inline_cfg_test_lines_via_audit, get_rust_symbol_index, lex_rust2024_via_audit,
)
from verifier.snapshot import snapshot_iter_rs_files, snapshot_read_text

from .sloc_ceilings import (
    EXAMPLE_TEST_HELPER_FN_CEILINGS,
    INLINE_CFG_TEST_RATIO_CEILINGS_PCT,
    SRC_FILE_SLOC_CEILINGS,
    TEST_FN_SLOC_CEILINGS,
)


# ---------------------------------------------------------------------------
# Permanent SLOC & Inline `#[cfg(test)]` Anti-Regression Guardrails (Req 6)
# ---------------------------------------------------------------------------

_INLINE_CFG_TEST_UPPER_EXAMPLE_CRATES: Tuple[str, ...] = (
    "examples/level-08-performance",
    "examples/level-09-crypto-pqc",
    "examples/level-09-fuzz",
    "examples/level-10-nostd",
    "examples/level-12-verification",
)


_MAX_INLINE_CFG_TEST_RATIO_PCT: int = 15


_MAX_SRC_FILE_SLOC_BUDGET: int = 600


_MAX_NON_TEST_FN_LINES: int = 150


_SLOC_GUARDED_SRC_DIRS: Tuple[str, ...] = (
    "exercises/ex-05-web-db/src",
    "exercises/ex-06-web-security/src",
    "exercises/ex-guard-kit/src",
    "examples/authority-primitives/src",
    "examples/token-primitives/src",
    "examples/ttl-store/src",
)


def _is_dedicated_test_submodule_file(rs_path: pathlib.Path) -> bool:
    """Return True for dedicated sibling test submodule files (`*_tests.rs`, `tests_*.rs`, `tests.rs`)."""
    name = rs_path.name
    return name == "tests.rs" or name.endswith("_tests.rs") or name.startswith("tests_")


def _iter_workspace_crates(repo_root: pathlib.Path) -> List[Tuple[str, pathlib.Path]]:
    """Yield `(rel_posix, crate_dir)` for all workspace crates under `examples/` and `exercises/`."""
    crates: List[Tuple[str, pathlib.Path]] = []
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        for entry in sorted(ws_dir.iterdir()):
            if entry.is_dir() and (entry / "src").is_dir():
                crates.append((f"{ws_name}/{entry.name}", entry))
    return crates


def verify_sloc_and_inline_test_guardrails(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce permanent SLOC, inline `#[cfg(test)]`, and per-function size guardrails
    across all workspace crates under `examples/` and `exercises/`:

    1. Inline `#[cfg(test)]` ratio strictly `< 15%` of production `src/` SLOC (or
       `<= HEAD ceiling` for legacy crates not yet below 15%).
    2. Maximum `<= 600` SLOC per `src/**/*.rs` file (or `<= HEAD ceiling` for legacy files
       not yet split below 600 SLOC).
    3. AST-backed `<= 150` lines per Rust function across all `examples/` and `exercises/`
       files, including `#[test]` functions, `#[cfg(test)]` modules, dedicated `*_tests.rs`
       submodules, and `exercises/*/tests/**` suites (with exact zero-slack HEAD ceilings
       in `TEST_FN_SLOC_CEILINGS` for pre-existing legacy test functions).
    """
    for crate_rel, crate_dir in _iter_workspace_crates(repo_root):
        src_dir = crate_dir / "src"
        total_prod_sloc = 0
        inline_cfg_test_sloc = 0
        for rs_file in snapshot_iter_rs_files(src_dir):
            if not rs_file.is_file():
                continue
            rel_posix = rs_file.relative_to(repo_root).as_posix()
            raw = snapshot_read_text(rs_file)
            line_count = len(raw.splitlines())
            max_sloc = SRC_FILE_SLOC_CEILINGS.get(rel_posix, _MAX_SRC_FILE_SLOC_BUDGET)
            if line_count > max_sloc:
                errors.append(
                    f"{rel_posix}:1: src-sloc-budget lint: file has {line_count} SLOC "
                    f"(max <= {max_sloc}); split into focused submodules"
                )
            if not _is_dedicated_test_submodule_file(rs_file):
                total_prod_sloc += line_count
                inline_cfg_test_sloc += count_inline_cfg_test_lines_via_audit(raw)

        if total_prod_sloc > 0:
            pct = (inline_cfg_test_sloc * 100.0) / total_prod_sloc
            ceiling_pct = INLINE_CFG_TEST_RATIO_CEILINGS_PCT.get(crate_rel)
            if ceiling_pct is None:
                if inline_cfg_test_sloc * 100 >= total_prod_sloc * _MAX_INLINE_CFG_TEST_RATIO_PCT:
                    errors.append(
                        f"{crate_rel}/src: inline-cfg-test-budget lint: inline #[cfg(test)] accounts for "
                        f"{inline_cfg_test_sloc}/{total_prod_sloc} SLOC ({pct:.1f}%), which meets or exceeds "
                        f"the strictly < {_MAX_INLINE_CFG_TEST_RATIO_PCT}% budget; extract black-box tests "
                        "into `tests/` or private-helper tests into sibling `*_tests.rs` modules"
                    )
            elif pct > ceiling_pct + 1e-9:
                errors.append(
                    f"{crate_rel}/src: inline-cfg-test-budget lint: inline #[cfg(test)] accounts for "
                    f"{inline_cfg_test_sloc}/{total_prod_sloc} SLOC ({pct:.1f}%), exceeding "
                    f"the non-increasing ceiling <= {ceiling_pct:.1f}%; extract tests into `tests/` "
                    "or sibling `*_tests.rs` modules"
                )

    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(ws_dir):
            if not rs_file.is_file():
                continue
            rel_ws = rs_file.relative_to(ws_dir)
            in_tests_dir = "tests" in rel_ws.parts
            is_test_file = in_tests_dir or _is_dedicated_test_submodule_file(rs_file)
            rel_posix = rs_file.relative_to(repo_root).as_posix()
            sym_idx = get_rust_symbol_index(rs_file)
            for fn in sym_idx.functions:
                if not fn.has_body:
                    continue
                fn_lines = fn.end_line - fn.start_line + 1
                is_test_fn = fn.in_cfg_test or fn.is_test or is_test_file
                if is_test_fn:
                    max_fn_lines = TEST_FN_SLOC_CEILINGS.get(
                        (rel_posix, fn.name),
                        EXAMPLE_TEST_HELPER_FN_CEILINGS.get(
                            (rel_posix, fn.name), _MAX_NON_TEST_FN_LINES
                        ),
                    )
                else:
                    max_fn_lines = _MAX_NON_TEST_FN_LINES
                if fn_lines > max_fn_lines:
                    fn_kind = "test function" if is_test_fn else "non-test function"
                    errors.append(
                        f"{rel_posix}:{fn.start_line}: fn-sloc-budget lint: {fn_kind} "
                        f"`{fn.name}` has {fn_lines} lines (max <= {max_fn_lines}); "
                        "split into focused helpers"
                    )


def check_sloc_ceilings_zero_slack(repo_root: pathlib.Path) -> List[str]:
    """Self-check verifying that `sloc_ceilings.py` has zero unnecessary slack above current HEAD."""
    issues: List[str] = []
    if EXAMPLE_TEST_HELPER_FN_CEILINGS:
        issues.append(
            "EXAMPLE_TEST_HELPER_FN_CEILINGS must remain empty "
            f"(found {len(EXAMPLE_TEST_HELPER_FN_CEILINGS)} entries)"
        )

    actual_ratios: Dict[str, float] = {}
    actual_src_sloc: Dict[str, int] = {}
    for crate_rel, crate_dir in _iter_workspace_crates(repo_root):
        total_prod_sloc = 0
        inline_cfg_test_sloc = 0
        for rs_file in snapshot_iter_rs_files(crate_dir / "src"):
            if not rs_file.is_file():
                continue
            rel_posix = rs_file.relative_to(repo_root).as_posix()
            raw = snapshot_read_text(rs_file)
            line_count = len(raw.splitlines())
            actual_src_sloc[rel_posix] = line_count
            if not _is_dedicated_test_submodule_file(rs_file):
                total_prod_sloc += line_count
                inline_cfg_test_sloc += count_inline_cfg_test_lines_via_audit(raw)
        if total_prod_sloc > 0:
            actual_ratios[crate_rel] = (inline_cfg_test_sloc * 100.0) / total_prod_sloc

    for crate_rel, ceiling_pct in sorted(INLINE_CFG_TEST_RATIO_CEILINGS_PCT.items()):
        actual = actual_ratios.get(crate_rel)
        if actual is None:
            issues.append(f"stale INLINE_CFG_TEST_RATIO_CEILINGS_PCT entry: {crate_rel}")
            continue
        if actual < _MAX_INLINE_CFG_TEST_RATIO_PCT:
            issues.append(
                f"stale INLINE_CFG_TEST_RATIO_CEILINGS_PCT entry {crate_rel}: "
                f"actual {actual:.1f}% is now < {_MAX_INLINE_CFG_TEST_RATIO_PCT}%"
            )
            continue
        tight = math.ceil(actual * 10.0 - 1e-12) / 10.0
        if ceiling_pct > tight + 1e-9:
            issues.append(
                f"loose INLINE_CFG_TEST_RATIO_CEILINGS_PCT for {crate_rel}: "
                f"ceiling {ceiling_pct:.1f}% > tight HEAD {tight:.1f}%"
            )

    for rel_posix, ceiling_sloc in sorted(SRC_FILE_SLOC_CEILINGS.items()):
        actual_sloc = actual_src_sloc.get(rel_posix)
        if actual_sloc is None:
            issues.append(f"stale SRC_FILE_SLOC_CEILINGS entry: {rel_posix}")
        elif actual_sloc <= _MAX_SRC_FILE_SLOC_BUDGET:
            issues.append(
                f"stale SRC_FILE_SLOC_CEILINGS entry {rel_posix}: "
                f"actual {actual_sloc} <= {_MAX_SRC_FILE_SLOC_BUDGET}"
            )
        elif ceiling_sloc != actual_sloc:
            issues.append(
                f"loose/mismatched SRC_FILE_SLOC_CEILINGS for {rel_posix}: "
                f"ceiling {ceiling_sloc} != actual {actual_sloc}"
            )

    actual_fn_lines: Dict[Tuple[str, str], int] = {}
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(ws_dir):
            if not rs_file.is_file():
                continue
            rel_posix = rs_file.relative_to(repo_root).as_posix()
            for fn in get_rust_symbol_index(rs_file).functions:
                if fn.has_body:
                    key = (rel_posix, fn.name)
                    fn_len = fn.end_line - fn.start_line + 1
                    actual_fn_lines[key] = max(actual_fn_lines.get(key, 0), fn_len)

    for (rel_posix, fn_name), ceiling_len in sorted(TEST_FN_SLOC_CEILINGS.items()):
        actual_len = actual_fn_lines.get((rel_posix, fn_name))
        if actual_len is None:
            issues.append(f"stale TEST_FN_SLOC_CEILINGS entry: {rel_posix}::{fn_name}")
        elif actual_len <= _MAX_NON_TEST_FN_LINES:
            issues.append(
                f"stale TEST_FN_SLOC_CEILINGS entry {rel_posix}::{fn_name}: "
                f"actual {actual_len} <= {_MAX_NON_TEST_FN_LINES}"
            )
        elif ceiling_len != actual_len:
            issues.append(
                f"loose/mismatched TEST_FN_SLOC_CEILINGS for {rel_posix}::{fn_name}: "
                f"ceiling {ceiling_len} != actual {actual_len}"
            )
    return issues


_EX04_MULTI_SEED_RE = re.compile(
    r"\bfor\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+(?:0\s*\.\.=?|1\s*\.\.=?)\s*(?:[1-9]\d+(?:u\d+|usize)?|SEEDS|NUM_SEEDS)\b"
)


def verify_ex04_concurrency_completeness(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Guard Level 4 (`exercises/ex-04-atomics/`) MIT 6.5840 & Rust Atomics and Locks invariants:
    1. `src/milestone.rs`: `loom` check-then-act test for `BoundedPermitPool`.
    2. `src/lock_free.rs`: lock-free data structure (`compare_exchange_weak`/`LockFreeRingQueue`) + `loom::model`.
    3. `src/raft.rs`: hands-on `RaftNode` + `RaftStorage`/`PersistentState` + multi-seed fault-injection DST.
    4. `src/tokio_patterns.rs` & `drills/06_borrowed_permit_across_spawn.rs`: Tokio cancellation/permit drills.
    """
    ex04_dir = repo_root / "exercises" / "ex-04-atomics"
    if not ex04_dir.is_dir():
        return

    # 1. milestone.rs: loom check-then-act test
    milestone_rs = ex04_dir / "src" / "milestone.rs"
    if not milestone_rs.is_file():
        errors.append(
            "exercises/ex-04-atomics/src/milestone.rs: ex04-completeness lint: missing `src/milestone.rs`"
        )
    else:
        m_text = snapshot_read_text(milestone_rs)
        m_masked = lex_rust2024_via_audit(m_text).masked_code
        if "loom::model" not in m_masked or "BoundedPermitPool" not in m_masked:
            errors.append(
                "exercises/ex-04-atomics/src/milestone.rs: ex04-completeness lint: missing `loom::model` "
                "check-then-act race test for `BoundedPermitPool`"
            )

    # 2. lock_free.rs: lock-free structure + loom::model
    lock_free_rs = ex04_dir / "src" / "lock_free.rs"
    if not lock_free_rs.is_file():
        errors.append(
            "exercises/ex-04-atomics/src/lock_free.rs: ex04-completeness lint: missing `src/lock_free.rs` "
            "(lock-free data structure + loom coverage)"
        )
    else:
        lf_text = snapshot_read_text(lock_free_rs)
        lf_masked = lex_rust2024_via_audit(lf_text).masked_code
        if "LockFreeRingQueue" not in lf_masked or "loom::model" not in lf_masked:
            errors.append(
                "exercises/ex-04-atomics/src/lock_free.rs: ex04-completeness lint: must retain "
                "`LockFreeRingQueue` and `loom::model` tests"
            )

    # 3. raft.rs: hands-on Raft with persistence + multi-seed fault-injection DST
    raft_rs = ex04_dir / "src" / "raft.rs"
    if not raft_rs.is_file():
        errors.append(
            "exercises/ex-04-atomics/src/raft.rs: ex04-completeness lint: missing `src/raft.rs` "
            "(hands-on Raft with persistence + multi-seed DST)"
        )
    else:
        r_text = snapshot_read_text(raft_rs)
        r_masked = lex_rust2024_via_audit(r_text).masked_code
        missing_raft = [
            sym
            for sym in ("RaftNode", "RaftStorage", "PersistentState")
            if sym not in r_masked
        ]
        if missing_raft or not _EX04_MULTI_SEED_RE.search(r_masked):
            detail = (
                f"missing {', '.join(missing_raft)}"
                if missing_raft
                else "missing multi-seed fault-injection DST loop"
            )
            errors.append(
                f"exercises/ex-04-atomics/src/raft.rs: ex04-completeness lint: {detail}"
            )

    # 4. tokio_patterns.rs + drills/06_borrowed_permit_across_spawn.rs
    tokio_rs = ex04_dir / "src" / "tokio_patterns.rs"
    if not tokio_rs.is_file():
        errors.append(
            "exercises/ex-04-atomics/src/tokio_patterns.rs: ex04-completeness lint: missing "
            "`src/tokio_patterns.rs` (Tokio cancellation/permit/shutdown drills)"
        )
    else:
        t_text = snapshot_read_text(tokio_rs)
        t_masked = lex_rust2024_via_audit(t_text).masked_code
        if (
            "select_frame_or_interrupt" not in t_masked
            or "BoundedBlockingExecutor" not in t_masked
            or "run_bounded_workers" not in t_masked
        ):
            errors.append(
                "exercises/ex-04-atomics/src/tokio_patterns.rs: ex04-completeness lint: must retain "
                "`select_frame_or_interrupt`, `BoundedBlockingExecutor`, and `run_bounded_workers`"
            )

    drill06 = ex04_dir / "drills" / "06_borrowed_permit_across_spawn.rs"
    if not drill06.is_file():
        errors.append(
            "exercises/ex-04-atomics/drills/06_borrowed_permit_across_spawn.rs: ex04-completeness lint: "
            "missing borrowed-permit-across-spawn drill"
        )

    verify_level04_readme_parity(repo_root, errors)


_L04_EXAMPLES_COUNT_RE = re.compile(r"(\d+)\s+اختبارًا.*?(?:ضمن|في)\s+(\d+)\s+ملف(?:ًا)?\s+Rust")


_L04_TOKIO_TEST_ATTR_RE = re.compile(r"#\[\s*tokio::test(?:\s*\([^)]*\))?\s*\]")


_L04_README_TOKIO_COUNT_RE = re.compile(
    r"(\d+)\s+(?:اختبارات\s+)?`#\[tokio::test\]`"
)


def verify_level04_readme_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `level-04-concurrency-and-tokio/README.md` test counts and `src/durable_queue.rs`
    documentation stay in sync with `examples/level-04-tokio` and `exercises/ex-04-atomics`."""
    readme = repo_root / "level-04-concurrency-and-tokio" / "README.md"
    if not readme.is_file():
        return
    text = snapshot_read_text(readme)
    rel_readme = "level-04-concurrency-and-tokio/README.md"

    l4_examples_dir = repo_root / "examples" / "level-04-tokio"
    if l4_examples_dir.is_dir():
        rs_files = [
            p
            for p in snapshot_iter_rs_files(l4_examples_dir)
            if "target" not in p.relative_to(l4_examples_dir).parts
        ]
        actual_tests = sum(
            sum(1 for fn in get_rust_symbol_index(p).functions if fn.is_test)
            for p in rs_files
        )
        actual_files = len(rs_files)
        for line_no, line in enumerate(text.splitlines(), start=1):
            if "examples/level-04-tokio" not in line:
                continue
            m = _L04_EXAMPLES_COUNT_RE.search(line)
            if m:
                stated_tests = int(m.group(1))
                stated_files = int(m.group(2))
                if stated_tests != actual_tests or stated_files != actual_files:
                    errors.append(
                        f"{rel_readme}:{line_no}: level04-readme-parity lint: README states "
                        f"{stated_tests} tests across {stated_files} Rust files in "
                        f"`examples/level-04-tokio`, but crate has {actual_tests} tests across "
                        f"{actual_files} Rust files"
                    )

    ex04_src = repo_root / "exercises" / "ex-04-atomics" / "src"
    if ex04_src.is_dir():
        if (ex04_src / "durable_queue.rs").is_file() and "src/durable_queue.rs" not in text:
            errors.append(
                f"{rel_readme}:1: level04-readme-parity lint: `exercises/ex-04-atomics/src/durable_queue.rs` "
                "exists but is not documented in `level-04-concurrency-and-tokio/README.md`"
            )
        actual_tokio = 0
        for rs_path in snapshot_iter_rs_files(ex04_src):
            masked = lex_rust2024_via_audit(snapshot_read_text(rs_path)).masked_code
            actual_tokio += len(_L04_TOKIO_TEST_ATTR_RE.findall(masked))
        for line_no, line in enumerate(text.splitlines(), start=1):
            for m in _L04_README_TOKIO_COUNT_RE.finditer(line):
                stated_tokio = int(m.group(1))
                if stated_tokio != actual_tokio:
                    errors.append(
                        f"{rel_readme}:{line_no}: level04-readme-parity lint: README states "
                        f"{stated_tokio} `#[tokio::test]` in `exercises/ex-04-atomics`, "
                        f"but crate has {actual_tokio}"
                    )
