"""Submodule `exercise_parity_hygiene` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
from typing import List
from verifier.core import parse_workspace_members
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    crate_id_for_rs_path,
    get_rust_symbol_index,
    is_structural_only_rs_file,
    run_ex_guard_audit_batch,
    strip_line_comments,
)
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    get_active_snapshot,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_entries,
    snapshot_read_text,
)


def verify_examples_target_feature_safety(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Reject `#[target_feature(...)]` combined with `unsafe fn` and safe `unsafe fn` trampolines across `examples/`."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return
    trampoline_reqs: List[dict[str, object]] = []
    for _rel_rs_file, rs_file in snapshot_iter_rs_entries(examples_dir, repo_root):
        rel_path = pathlib.PurePosixPath(_rel_rs_file)
        if any(part in (".git", "target") for part in rel_path.parts):
            continue
        rel_posix = rel_path.as_posix()
        for fn in get_rust_symbol_index(rs_file).functions:
            if fn.has_target_feature and fn.is_unsafe:
                errors.append(
                    f"{rel_posix}:{fn.start_line}: target-feature-safety lint: "
                    f"`#[target_feature(...)]` function `{fn.name}` must be a safe `fn` under "
                    "Rust 2024 (use capability tokens and scoped `unsafe` blocks with `// SAFETY:` instead of `unsafe fn`)"
                )
        text = snapshot_read_text(rs_file)
        if "unsafe" in text and "fn" in text and not is_structural_only_rs_file(rel_posix, crate_id_for_rs_path(rs_file, repo_root)):
            trampoline_reqs.append({"id": rel_posix, "source": text, "checks": ["safe_unsafe_fn_trampoline"]})
    if trampoline_reqs:
        if get_active_snapshot(repo_root) is not None:
            for req in trampoline_reqs:
                rel_posix = str(req["id"])
                for finding in audit_ast_checks_via_audit(str(req["source"]), ("safe_unsafe_fn_trampoline",), require_inline_mod=False, skip_cfg_test=True, repo_root=repo_root):
                    errors.append(f"{rel_posix}:{int(finding.get('line', 1))}: target-feature-safety lint: {finding.get('detail', '')}")
        else:
            batch_out = run_ex_guard_audit_batch(trampoline_reqs, repo_root=repo_root)
            for req in trampoline_reqs:
                rel_posix = str(req["id"])
                for finding in (batch_out.get(rel_posix) or {}).get("findings") or ():
                    if finding.get("audit") == "safe_unsafe_fn_trampoline":
                        errors.append(f"{rel_posix}:{int(finding.get('line', 1))}: target-feature-safety lint: {finding.get('detail', '')}")


ALLOWED_GLOBAL_ALLOC_FILE = "examples/rl-alloc-counter/src/global_alloc.rs"

REQUIRED_ALLOC_BUDGET_EXERCISES = (
    "ex-01-ownership", "ex-02-typestate", "ex-03-errors-and-macros", "ex-04-atomics",
    "ex-05-web-db", "ex-06-web-security", "ex-07-unsafe-ffi", "ex-08-perf-swar",
    "ex-09-constant-time", "ex-10-nostd-mmio", "ex-11-hardening", "ex-12-invariants",
    "ex-20-network-edge",
)


def verify_no_contains_key_before_insert(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Flag `<map>.contains_key(<k>)` followed by `<map>.insert(<k>, ...)` on the same map/key in `src/`."""
    reqs: List[dict[str, object]] = []
    for root_name in RUST_WORKSPACE_ROOTS:
        workspace_dir = repo_root / root_name
        if not snapshot_is_dir(workspace_dir):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(workspace_dir, repo_root):
            rel_path = pathlib.PurePosixPath(_rel_rs_file)
            if any(part in (".git", "target", "tests", "drills") for part in rel_path.parts):
                continue
            rel_posix = rel_path.as_posix()
            if "src" not in rel_path.parts or rs_file.name.endswith("_tests.rs"):
                continue
            if is_structural_only_rs_file(rel_posix, crate_id_for_rs_path(rs_file, repo_root)):
                continue
            text = snapshot_read_text(rs_file)
            has_probe = "contains_key" in text and any(m in text for m in (".insert(", ".get(", ".get_ref(", ".get_mut(", ".get_key_value(", "::insert(", "::get(", "::get_mut("))
            if not has_probe and not ("split_whitespace" in text and ".join(" in text):
                continue
            reqs.append({"id": rel_posix, "source": text, "checks": ["contains_key_before_insert"]})
    if not reqs:
        return
    if get_active_snapshot(repo_root) is not None:
        for req in reqs:
            rel_posix = str(req["id"])
            for finding in audit_ast_checks_via_audit(str(req["source"]), ("contains_key_before_insert",), require_inline_mod=False, skip_cfg_test=True, repo_root=repo_root):
                errors.append(f"{rel_posix}:{int(finding.get('line', 1))}: {finding.get('detail', '')}")
        return
    batch_out = run_ex_guard_audit_batch(reqs, repo_root=repo_root)
    for req in reqs:
        rel_posix = str(req["id"])
        for finding in (batch_out.get(rel_posix) or {}).get("findings") or ():
            if finding.get("audit") == "contains_key_before_insert":
                errors.append(f"{rel_posix}:{int(finding.get('line', 1))}: {finding.get('detail', '')}")


def verify_single_global_alloc_harness(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce single `GlobalAlloc` implementation, single-test dev-dependency harness hygiene,
    allocation-budget integration test coverage across `examples/` and all 12 learner `exercises/`,
    and single-probe `HashMap::entry` lookups."""
    crates_with_alloc_budget_test: set[tuple[str, str]] = set()

    for root_name in RUST_WORKSPACE_ROOTS:
        workspace_dir = repo_root / root_name
        if not snapshot_is_dir(workspace_dir):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(workspace_dir, repo_root):
            rel_path = pathlib.PurePosixPath(_rel_rs_file)
            if any(part in (".git", "target") for part in rel_path.parts):
                continue
            rel_posix = rel_path.as_posix()
            if rel_posix == ALLOWED_GLOBAL_ALLOC_FILE:
                continue
            sym_idx = get_rust_symbol_index(rs_file)
            for imp in sym_idx.impls:
                if imp.is_unsafe and imp.trait_name == "GlobalAlloc":
                    errors.append(
                        f"{rel_posix}:{imp.start_line}: global-alloc-harness lint: "
                        f"duplicate `unsafe impl GlobalAlloc` is forbidden outside "
                        f"`{ALLOWED_GLOBAL_ALLOC_FILE}` (reuse `rl_alloc_counter::CountingAllocator` instead)"
                    )

            is_integration_test = (
                len(rel_path.parts) >= 4
                and rel_path.parts[0] == root_name
                and rel_path.parts[2] == "tests"
            )
            has_global_alloc = any(c.has_global_allocator for c in sym_idx.consts)
            code_text = strip_line_comments(snapshot_read_text(rs_file)) if is_integration_test else ""
            has_alloc_suite = is_integration_test and "allocation_budget_suite!" in code_text
            if is_integration_test and (has_global_alloc or has_alloc_suite):
                crate_name = rel_path.parts[1]
                test_fns = [fn for fn in sym_idx.functions if fn.is_test]
                if not (root_name == "examples" and crate_name == "rl-alloc-counter"):
                    if len(test_fns) > 1 or (has_alloc_suite and test_fns):
                        bad_fn = test_fns[0] if has_alloc_suite else test_fns[1]
                        total_tests = len(test_fns) + (1 if has_alloc_suite else 0)
                        errors.append(f"{rel_posix}:{bad_fn.start_line}: global-alloc-harness lint: `#[global_allocator]` integration test binary defines {total_tests} `#[test]` functions; combine all allocation-budget checks into a single sequential `#[test]` function so lock-free `CountingAllocator` counters cannot race under parallel `cargo test`")
                for mod in sym_idx.mods:
                    if mod.path_attr and ("rl-alloc-counter" in mod.path_attr or "rl_alloc_counter" in mod.path_attr):
                        errors.append(f"{rel_posix}:{mod.start_line}: global-alloc-harness lint: `#[global_allocator]` integration test must import `rl-alloc-counter` via `[dev-dependencies]` in `Cargo.toml` instead of `#[path = ...]`")
                has_counter_ref = "CountingAllocator" in code_text or "rl_alloc_counter" in code_text
                if len(rel_path.parts) == 4 and (has_alloc_suite or (test_fns and has_counter_ref)):
                    crates_with_alloc_budget_test.add((root_name, crate_name))

    examples_manifest = repo_root / "examples" / "Cargo.toml"
    if snapshot_is_file(examples_manifest):
        for member in parse_workspace_members(examples_manifest):
            if "/" not in member and member not in ("rl-alloc-counter", "rl-snippet-harness") and ("examples", member) not in crates_with_alloc_budget_test:
                errors.append(f"examples/{member}: global-alloc-harness lint: missing `rl-alloc-counter` `#[global_allocator]` allocation-budget integration test under `tests/*.rs`")

    exercises_manifest = repo_root / "exercises" / "Cargo.toml"
    if snapshot_is_file(exercises_manifest):
        exercise_members = set(parse_workspace_members(exercises_manifest))
        for member in REQUIRED_ALLOC_BUDGET_EXERCISES:
            if member in exercise_members and ("exercises", member) not in crates_with_alloc_budget_test:
                errors.append(f"exercises/{member}: global-alloc-harness lint: missing `rl-alloc-counter` `#[global_allocator]` allocation-budget integration test under `tests/*.rs`")

    verify_no_contains_key_before_insert(repo_root, errors)
