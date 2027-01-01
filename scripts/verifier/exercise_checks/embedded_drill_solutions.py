"""Submodule `embedded_drill_solutions` for `verifier.exercise_checks`."""

from __future__ import annotations

import concurrent.futures
import pathlib
import re
import subprocess
import tempfile
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.core import (
    ACTIVE_NO_STD_RE, REQUIRED_WORKSPACE_EDITION,
    rustc_worker_count, extract_fenced_blocks,
)
from verifier.rust_audit import (
    get_rust_symbol_index, lex_rust2024_via_audit, symbol_index_via_audit,
)
from verifier.snapshot import snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iter_rs_files, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix

from .lesson_prose_symbol import (
    _DRILL_DEFINED_ITEM_RE, _DRILL_EXTERNAL_DRIVER_RE, _DRILL_RUST_HINT_RE,
    _DRILL_SYMBOL_IGNORED_NAMES, _EMBEDDED_DRILL_SOLUTION_RE, _L05_ANTI_SPOILER_PATTERNS,
    _NEGATIVE_FIXTURE_BINDING_RE, _RAW_DRILL_FN_MAIN_RE, _collect_crate_drill_functions,
    _collect_crate_drill_metadata, _collect_crate_src_todo_functions,
    _extract_drill_string_candidates,
)


def _is_pure_canary_enum_fixture(
    lit_sym: object,
    subdir_name: str,
    has_main: bool,
    matched_syms: Sequence[str],
    crate_drill_symbols: Dict[str, str],
    crate_drill_fns: Dict[str, str],
) -> bool:
    """Return True for pure enum-only AST/canary test fixtures in `tests/` that define no
    functions, structs, traits, or impls and only match drills that define functions."""
    if subdir_name != "tests" or has_main or not getattr(lit_sym, "parse_ok", False):
        return False
    if (
        getattr(lit_sym, "functions", ())
        or getattr(lit_sym, "structs", ())
        or getattr(lit_sym, "traits", ())
        or getattr(lit_sym, "impls", ())
    ):
        return False
    if not getattr(lit_sym, "enums", ()):
        return False
    drills_with_fns = set(crate_drill_fns.values())
    matched_drills = {crate_drill_symbols[s] for s in matched_syms}
    return bool(matched_drills) and matched_drills.issubset(drills_with_fns)


def _collect_drill_string_probes_for_file(
    rel_rs: str,
    subdir_name: str,
    candidates: Sequence[Tuple[int, str, str, Optional[str]]],
    crate_drill_symbols: Dict[str, str],
    crate_lib_drills: Set[str],
    drill_to_syms: Dict[str, Set[str]],
    crate_drill_fns: Dict[str, str],
    work_dir: Optional[pathlib.Path],
    skip_compile: bool,
    kind_labels: Dict[str, str],
    probe_counter: List[int],
    pending_probes: List[Tuple[pathlib.Path, str, List[str], str, Optional[str]]],
    errors: List[str],
) -> None:
    """Inspect string-literal drill candidates in a single exercise `.rs` file and queue rustc probes."""
    if subdir_name != "tests" and (skip_compile or not crate_drill_symbols or work_dir is None):
        return
    for lit_line_no, lit_kind, lit_body, binding_name in candidates:
        if not _DRILL_RUST_HINT_RE.search(lit_body):
            continue
        masked_lit = lex_rust2024_via_audit(lit_body).masked_code
        lit_sym = symbol_index_via_audit(lit_body)
        is_negative_binding = bool(
            binding_name and _NEGATIVE_FIXTURE_BINDING_RE.search(binding_name)
        )
        is_external_driver = bool(_DRILL_EXTERNAL_DRIVER_RE.search(masked_lit))
        non_stub_err: Optional[str] = None
        all_drill_fns_are_stubs = False
        if subdir_name == "tests" and crate_drill_fns and not is_external_driver:
            matched_drill_fn_defs = [
                fn for fn in lit_sym.functions if fn.has_body and fn.name in crate_drill_fns
            ]
            non_stub_drill_fns = sorted(
                {fn.name for fn in matched_drill_fn_defs if not fn.is_stub_body}
            )
            all_drill_fns_are_stubs = bool(matched_drill_fn_defs) and not non_stub_drill_fns
            if non_stub_drill_fns:
                fn_preview = ", ".join(non_stub_drill_fns[:5])
                fn_drill_refs = ", ".join(
                    sorted({crate_drill_fns[fn_name] for fn_name in non_stub_drill_fns})
                )
                non_stub_err = (
                    f"{rel_rs}:{lit_line_no}: embedded-drill-solution lint: "
                    f"{kind_labels[lit_kind]} embeds non-stub drill function body "
                    f"for `{fn_preview}` from {fn_drill_refs}; replace with empty "
                    f"or `todo!()` synthetic AST stubs in learner-facing "
                    f"{subdir_name}/"
                )
                if skip_compile or is_negative_binding or work_dir is None:
                    errors.append(non_stub_err)
                    continue
        if skip_compile or not crate_drill_symbols or work_dir is None or is_negative_binding:
            continue
        if subdir_name == "tests" and (is_external_driver or all_drill_fns_are_stubs):
            continue
        if lit_sym.parse_ok:
            defined_syms = {
                item.name
                for item in (*lit_sym.functions, *lit_sym.structs, *lit_sym.enums, *lit_sym.traits)
                if item.name not in _DRILL_SYMBOL_IGNORED_NAMES
            }
            has_main = any(fn.name == "main" and not fn.in_fn_body for fn in lit_sym.functions)
            has_no_std = lit_sym.crate_attrs.no_std or lit_sym.crate_attrs.cfg_attr_no_std
        else:
            defined_syms = {
                m.group(1)
                for m in _DRILL_DEFINED_ITEM_RE.finditer(masked_lit)
                if m.group(1) not in _DRILL_SYMBOL_IGNORED_NAMES
            }
            has_main = bool(_RAW_DRILL_FN_MAIN_RE.search(masked_lit))
            has_no_std = bool(ACTIVE_NO_STD_RE.search(lit_body))
        matched_syms = sorted(defined_syms & crate_drill_symbols.keys())
        if not matched_syms:
            if non_stub_err is not None:
                errors.append(non_stub_err)
            continue
        if _is_pure_canary_enum_fixture(
            lit_sym,
            subdir_name,
            has_main,
            matched_syms,
            crate_drill_symbols,
            crate_drill_fns,
        ):
            continue
        if not has_main and subdir_name != "tests":
            matched_drills = {crate_drill_symbols[s] for s in matched_syms}
            matches_lib_drill = any(
                d in crate_lib_drills
                and (len(matched_syms) >= 2 or len(drill_to_syms.get(d, set())) <= 1)
                for d in matched_drills
            )
            if not has_no_std and not matches_lib_drill:
                continue
        probe_counter[0] += 1
        idx = probe_counter[0]
        probe_rs = work_dir / f"raw_drill_probe_{idx}.rs"
        probe_out = work_dir / f"raw_drill_probe_{idx}"
        rustc_cmd = ["rustc", "--edition", REQUIRED_WORKSPACE_EDITION]
        if not has_main:
            rustc_cmd.extend(["--crate-type", "lib"])
        rustc_cmd.extend([str(probe_rs), "-o", str(probe_out)])
        sym_preview = ", ".join(matched_syms[:5])
        drill_refs = ", ".join(sorted({crate_drill_symbols[s] for s in matched_syms}))
        crate_mode = "" if has_main else " (`--crate-type lib`)"
        err_msg = (
            f"{rel_rs}:{lit_line_no}: embedded-drill-solution lint: "
            f"{kind_labels[lit_kind]} compiles cleanly under "
            f"`rustc --edition {REQUIRED_WORKSPACE_EDITION}`{crate_mode} "
            f"and defines drill symbol(s) `{sym_preview}` from "
            f"{drill_refs}; remove embedded working drill solutions "
            f"from learner-facing {subdir_name}/"
        )
        pending_probes.append((probe_rs, lit_body, rustc_cmd, err_msg, non_stub_err))


def _collect_src_todo_probes_for_file(
    rel_rs: str,
    candidates: Sequence[Tuple[int, str, str, Optional[str]]],
    crate_src_todo_fns: Dict[str, str],
    work_dir: pathlib.Path,
    kind_labels: Dict[str, str],
    probe_counter: List[int],
    pending_probes: List[Tuple[pathlib.Path, str, List[str], str, Optional[str]]],
) -> None:
    """Queue rustc metadata probes for string literals that implement unsolved `src/` `todo!()` functions."""
    for lit_line_no, lit_kind, lit_body, binding_name in candidates:
        if not _DRILL_RUST_HINT_RE.search(lit_body):
            continue
        if binding_name and _NEGATIVE_FIXTURE_BINDING_RE.search(binding_name):
            continue
        lit_sym = symbol_index_via_audit(lit_body)
        matched_todo_fns = sorted(
            {
                fn.name
                for fn in lit_sym.functions
                if fn.has_body
                and fn.name in crate_src_todo_fns
                and fn.name not in _DRILL_SYMBOL_IGNORED_NAMES
                and not fn.is_stub_body
            }
        )
        if not matched_todo_fns:
            continue
        probe_counter[0] += 1
        idx = probe_counter[0]
        probe_rs = work_dir / f"raw_src_probe_{idx}.rs"
        probe_out = work_dir / f"raw_src_probe_{idx}.rmeta"
        rustc_cmd = [
            "rustc",
            "--edition",
            REQUIRED_WORKSPACE_EDITION,
            "--crate-type",
            "lib",
            "--emit=metadata",
            str(probe_rs),
            "-o",
            str(probe_out),
        ]
        sym_preview = ", ".join(matched_todo_fns[:5])
        src_refs = ", ".join(sorted({crate_src_todo_fns[s] for s in matched_todo_fns}))
        err_msg = (
            f"{rel_rs}:{lit_line_no}: embedded-src-solution lint: "
            f"{kind_labels[lit_kind]} compiles cleanly under "
            f"`rustc --edition {REQUIRED_WORKSPACE_EDITION}` (`--crate-type lib`) "
            f"and defines unsolved `todo!()` function(s) `{sym_preview}` from "
            f"{src_refs}; replace with minimal non-compiling AST fragments"
        )
        pending_probes.append((probe_rs, lit_body, rustc_cmd, err_msg, None))


def _collect_exercise_drill_file_checks(
    exercises_dir: pathlib.Path,
    repo_root: pathlib.Path,
    work_dir: Optional[pathlib.Path],
    skip_compile: bool,
    errors: List[str],
) -> List[
    Tuple[
        str,
        str,
        List[Tuple[int, str, str, Optional[str]]],
        Dict[str, str],
        Set[str],
        Dict[str, Set[str]],
        Dict[str, str],
        Dict[str, str],
        bool,
        bool,
    ]
]:
    """Scan exercise crates, emit non-probe errors, and return pending file checks."""
    pending_file_checks: List[
        Tuple[
            str,
            str,
            List[Tuple[int, str, str, Optional[str]]],
            Dict[str, str],
            Set[str],
            Dict[str, Set[str]],
            Dict[str, str],
            Dict[str, str],
            bool,
            bool,
        ]
    ] = []
    for crate_dir in sorted(snapshot_iterdir(exercises_dir)):
        if not snapshot_is_dir(crate_dir) or not crate_dir.name.startswith("ex-"):
            continue
        crate_drill_symbols, crate_lib_drills, drill_to_syms = _collect_crate_drill_metadata(
            crate_dir, repo_root
        )
        crate_drill_fns = _collect_crate_drill_functions(crate_dir, repo_root)
        crate_src_todo_fns = _collect_crate_src_todo_functions(crate_dir, repo_root)
        has_drills_dir = snapshot_is_dir(crate_dir / "drills")
        for subdir_name in ("src", "tests"):
            subdir = crate_dir / subdir_name
            if not snapshot_is_dir(subdir):
                continue
            for _rel_rs_file, rs_file in snapshot_iter_rs_entries(subdir, repo_root):
                if not snapshot_is_file(rs_file):
                    continue
                rel_rs = _rel_rs_file
                content = snapshot_read_text(rs_file)
                masked_content = lex_rust2024_via_audit(content).masked_code
                if has_drills_dir:
                    for match in _EMBEDDED_DRILL_SOLUTION_RE.finditer(masked_content):
                        line_no = content.count("\n", 0, match.start()) + 1
                        errors.append(
                            f"{rel_rs}:{line_no}: embedded-drill-solution lint: found "
                            f"embedded drill solution binding `{match.group(1)}` inside "
                            f"learner-accessible exercise crate; move reference solutions "
                            f"to maintainer tests in scripts/test_verify_course.py"
                        )
                if crate_dir.name == "ex-05-web-db" and subdir_name == "src":
                    rs_sym = get_rust_symbol_index(rs_file)
                    for fn in rs_sym.functions:
                        if fn.name in (
                            "assert_drill_harness_self_checks",
                            "verify_drill_source_invariants",
                        ):
                            errors.append(
                                f"{rel_rs}:{fn.start_line}: drill-harness-isolation lint: "
                                f"`fn {fn.name}` must not live in learner-facing "
                                f"`exercises/ex-05-web-db/src/`; keep drill verification "
                                f"under `exercises/ex-05-web-db/tests/`"
                            )
                run_drill_probes = (
                    (subdir_name == "tests" and bool(crate_drill_fns))
                    or (
                        not skip_compile
                        and work_dir is not None
                        and bool(crate_drill_symbols)
                    )
                )
                run_src_todo_probes = (
                    not skip_compile
                    and subdir_name == "tests"
                    and bool(crate_src_todo_fns)
                    and work_dir is not None
                )
                if not (run_drill_probes or run_src_todo_probes):
                    continue
                candidates = _extract_drill_string_candidates(content)
                if not candidates:
                    continue
                pending_file_checks.append(
                    (
                        rel_rs,
                        subdir_name,
                        candidates,
                        crate_drill_symbols,
                        crate_lib_drills,
                        drill_to_syms,
                        crate_drill_fns,
                        crate_src_todo_fns,
                        run_drill_probes,
                        run_src_todo_probes,
                    )
                )
    return pending_file_checks


def collect_ex10_doc_prewarm_snippets(repo_root: pathlib.Path) -> List[str]:
    """Collect fenced Rust doc snippets from `examples/level-10-nostd/src/lib.rs` without IPC."""
    ex10_lib = repo_root / "examples" / "level-10-nostd" / "src" / "lib.rs"
    if not snapshot_is_file(ex10_lib):
        return []
    doc_lines = [
        (st[4:] if st[3:].startswith(" ") else st[3:])
        for raw_ln in snapshot_read_text(ex10_lib).splitlines()
        for st in (raw_ln.lstrip(),)
        if st.startswith(("///", "//!"))
    ]
    return [
        blk.body
        for blk in extract_fenced_blocks(ex10_lib, "\n".join(doc_lines))
        if blk.body
        and (
            not blk.info_tokens
            or blk.info_tokens[0].lower() in ("rust", "no_run", "ignore", "should_panic")
        )
    ]


def collect_exercise_drill_prewarm_literals(
    repo_root: pathlib.Path,
    *,
    skip_compile: bool = False,
) -> List[str]:
    """Collect candidate exercise string literals from cached Stage-1 AST inspection for Stage-2
    structural-only prewarming (zero divergence from `_extract_drill_string_candidates`)."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return []
    literals: List[str] = []
    subdirs = ("tests",) if skip_compile else ("src", "tests")
    for crate_dir in sorted(snapshot_iterdir(exercises_dir)):
        if not snapshot_is_dir(crate_dir) or not crate_dir.name.startswith("ex-"):
            continue
        has_drills = snapshot_is_dir(crate_dir / "drills")
        if not has_drills and skip_compile:
            continue
        for subdir_name in subdirs:
            if not has_drills and subdir_name != "tests":
                continue
            subdir = crate_dir / subdir_name
            if not snapshot_is_dir(subdir):
                continue
            for rs_file in snapshot_iter_rs_files(subdir):
                if not snapshot_is_file(rs_file):
                    continue
                for _line_no, _kind, lit_body, _binding in _extract_drill_string_candidates(
                    snapshot_read_text(rs_file)
                ):
                    if _DRILL_RUST_HINT_RE.search(lit_body):
                        literals.append(lit_body)
    literals.extend(collect_ex10_doc_prewarm_snippets(repo_root))
    return literals


def verify_embedded_drill_solutions_and_l05_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
    tmp_dir: Optional[pathlib.Path] = None,
    skip_compile: bool = False,
) -> None:
    """Reject embedded drill solution bindings and compiling string-literal solutions across
    `exercises/*/{src,tests}/`, isolate `ex-05-web-db` drill harness, and enforce L05 anti-spoilers."""
    exercises_dir = repo_root / "exercises"
    if snapshot_is_dir(exercises_dir):
        owned_tmp: Optional[tempfile.TemporaryDirectory[str]] = None
        work_dir = tmp_dir
        if not skip_compile and work_dir is None:
            owned_tmp = tempfile.TemporaryDirectory(prefix="verify_raw_drills_")
            work_dir = pathlib.Path(owned_tmp.name)
        try:
            probe_counter = [0]
            pending_probes: List[Tuple[pathlib.Path, str, List[str], str, Optional[str]]] = []
            kind_labels = {
                "concat": "`concat!(...)` string",
                "format": "`format!(...)` template",
                "raw": "raw string",
                "str": "string literal",
            }
            pending_file_checks = _collect_exercise_drill_file_checks(
                exercises_dir, repo_root, work_dir, skip_compile, errors
            )

            for (
                rel_rs,
                subdir_name,
                candidates,
                crate_drill_symbols,
                crate_lib_drills,
                drill_to_syms,
                crate_drill_fns,
                crate_src_todo_fns,
                run_drill_probes,
                run_src_todo_probes,
            ) in pending_file_checks:
                if run_drill_probes:
                    _collect_drill_string_probes_for_file(
                        rel_rs,
                        subdir_name,
                        candidates,
                        crate_drill_symbols,
                        crate_lib_drills,
                        drill_to_syms,
                        crate_drill_fns,
                        work_dir,
                        skip_compile,
                        kind_labels,
                        probe_counter,
                        pending_probes,
                        errors,
                    )
                if run_src_todo_probes and work_dir is not None:
                    _collect_src_todo_probes_for_file(
                        rel_rs,
                        candidates,
                        crate_src_todo_fns,
                        work_dir,
                        kind_labels,
                        probe_counter,
                        pending_probes,
                    )

            if pending_probes:
                def _run_probe(
                    spec: Tuple[pathlib.Path, str, List[str], str, Optional[str]],
                ) -> Optional[str]:
                    probe_rs, lit_body, rustc_cmd, err_msg, fallback_err = spec
                    probe_rs.write_text(lit_body, encoding="utf-8")
                    try:
                        comp = subprocess.run(
                            rustc_cmd,
                            capture_output=True,
                            text=True,
                            timeout=30,
                        )
                    except subprocess.TimeoutExpired:
                        return fallback_err
                    return err_msg if comp.returncode == 0 else fallback_err

                workers = min(rustc_worker_count(), len(pending_probes))
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                    for probe_err in executor.map(_run_probe, pending_probes):
                        if probe_err is not None:
                            errors.append(probe_err)
        finally:
            if owned_tmp is not None:
                owned_tmp.cleanup()

    level05_dir = repo_root / "level-05-web-and-databases"
    if not snapshot_is_dir(level05_dir):
        return
    for md_file in snapshot_glob_files(level05_dir, "*.md"):
        if not snapshot_is_file(md_file) or md_file.name == "README.md":
            continue
        text = snapshot_read_text(md_file)
        rel_md = snapshot_rel_posix(md_file, repo_root)
        for block in extract_fenced_blocks(md_file, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            for pattern, reason in _L05_ANTI_SPOILER_PATTERNS:
                if pattern.search(block.body):
                    errors.append(
                        f"{rel_md}:{block.line_no}: level-05 anti-spoiler lint: Rust block "
                        f"{reason}; keep lesson examples in an orthogonal domain"
                    )


_L09_ANTI_SPOILER_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(?:MAX_LEEWAY_SECS|DEFAULT_MAX_TOKEN_AGE_SECS)\b"),
        "mirrors exercises/ex-09-constant-time/src/tokens.rs constants",
    ),
    (
        re.compile(r"\b(?:struct|enum)\s+(?:JwtClaimsView|JwtPolicy|JwtAudienceView|AudienceView)\b"),
        "mirrors exercises/ex-09-constant-time/src/tokens.rs types",
    ),
    (
        re.compile(r"\bfn\s+validate_verified_claims\b"),
        "mirrors exercises/ex-09-constant-time/src/tokens.rs (`validate_jwt_claims`)",
    ),
    (
        re.compile(r"\bstruct\s+(?:Elf64Header|Elf64Summary)\b"),
        "mirrors exercises/ex-09-constant-time/src/binary_vm.rs (`Elf64Summary`)",
    ),
    (
        re.compile(r"\bfn\s+parse_elf64_(?:header|magic_and_class)\b"),
        "mirrors exercises/ex-09-constant-time/src/binary_vm.rs (`parse_elf64_magic_and_class`)",
    ),
)


_L09_SECRET_TUPLE_32_RE = re.compile(
    r"\bstruct\s+[A-Z][A-Za-z0-9_]*\s*\(\s*(?:pub(?:\([^)]*\))?\s+)?\[\s*u8\s*;\s*32\s*\]\s*\)"
)


_L09_DEBUG_IMPL_RE = re.compile(r"\bimpl\b[^\{]*\bDebug\s+for\b")
