"""Submodule `harness_and_api_key_guards` for `verifier.exercise_checks`."""

from __future__ import annotations

import os
import pathlib
import re
from typing import Dict, FrozenSet, List, Optional, Set, Tuple
from verifier.core import find_matching_paren_end
from verifier.rust_audit import (
    extract_fn_body_spans,
    get_cfg_test_spans_via_audit,
    get_rust_symbol_index,
    lex_rust2024_via_audit,
    strip_line_comments,
)
from verifier.snapshot import snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix

from .exercise_zero_dependency import (
    _BLOCK_COMMENT_RE, _CONST_INCLUDE_STR_BINDING_RE, _DRILL_SUITE_SELF_CHECK_CALL_RE,
    _FETCH_UPDATE_GUARD_LITERAL_RE, _FORBIDDEN_LEARNER_LIB_DRILL_SYMBOL_RE,
    _INCLUDE_STR_CALL_RE, _LET_INCLUDE_STR_BINDING_RE, _SIMPLE_IDENT_ARG_RE,
    _TRY_UPDATE_GUARD_LITERAL_RE, _UNCACHED_PARSED_SOURCE_CALL_RE,
    _extract_include_str_target_at,
)


_CHILD_MOD_DECL_RE = re.compile(
    r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;"
)

# Pre-existing split submodules outside Wave 69 Seat 423 scope; new split submodules
# under any AST-guarded parent module must be covered by ParsedSource/DrillContract tests.
_SPLIT_SUBMODULE_AST_ALLOWLIST: FrozenSet[str] = frozenset(
    {
        "exercises/ex-05-web-db/src/rest_patterns/etag_cursor.rs",
        "exercises/ex-05-web-db/src/rest_patterns/idempotency.rs",
        "exercises/ex-06-web-security/src/modern_auth/scoped_token.rs",
        "exercises/ex-06-web-security/src/policy/rebac.rs",
    }
)


def _resolve_include_str_rel(
    rs_path: pathlib.Path,
    target: str,
    repo_root: pathlib.Path,
) -> Optional[str]:
    resolved = pathlib.Path(os.path.normpath(rs_path.parent / target))
    rel = snapshot_rel_posix(resolved, repo_root)
    if rel.startswith("/") or rel.startswith("../"):
        return None
    return rel


def _check_split_submodule_ast_coverage(
    exercises_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Require every AST-guarded `exercises/ex-*/src/<mod>.rs` parent to cover its child `.rs` submodules."""
    if not snapshot_is_dir(exercises_dir):
        return

    for crate_dir in sorted(snapshot_iterdir(exercises_dir)):
        if (
            not snapshot_is_dir(crate_dir)
            or not crate_dir.name.startswith("ex-")
            or crate_dir.name in ("ex-ast-core", "ex-guard-kit", "ex-guard-audit")
        ):
            continue

        ast_covered_files: Set[str] = set()
        src_entries_by_rel: Dict[str, Tuple[pathlib.Path, str, str]] = {}

        for subdir_name in ("src", "tests"):
            subdir = crate_dir / subdir_name
            if not snapshot_is_dir(subdir):
                continue
            for rel, rs_path in snapshot_iter_rs_entries(subdir, repo_root):
                rel_parts = pathlib.PurePosixPath(rel).parts
                if "target" in rel_parts or ".git" in rel_parts:
                    continue
                try:
                    raw_text = snapshot_read_text(rs_path)
                except OSError as exc:
                    errors.append(
                        f"{rel}: unable to read Rust file for split-submodule AST coverage check: {exc}"
                    )
                    continue

                masked = lex_rust2024_via_audit(raw_text).masked_code
                if subdir_name == "src" and rs_path.parent == subdir:
                    src_entries_by_rel[rel] = (rs_path, raw_text, masked)

                if ("ParsedSource" in masked or "DrillContract" in masked) and "include_str!" in masked:
                    for inc_m in _INCLUDE_STR_CALL_RE.finditer(masked):
                        target = _extract_include_str_target_at(raw_text, masked, inc_m.end() - 1)
                        if target is None:
                            continue
                        resolved_rel = _resolve_include_str_rel(rs_path, target, repo_root)
                        if resolved_rel is not None:
                            ast_covered_files.add(resolved_rel)

        src_dir = crate_dir / "src"
        for parent_rel, (parent_path, parent_raw, parent_masked) in sorted(src_entries_by_rel.items()):
            if parent_rel not in ast_covered_files:
                continue
            if parent_path.name == "lib.rs" or parent_path.name.endswith("_tests.rs"):
                continue

            child_dir = src_dir / parent_path.stem
            if not snapshot_is_dir(child_dir):
                continue

            cfg_test_spans = get_cfg_test_spans_via_audit(parent_raw)
            for mod_m in _CHILD_MOD_DECL_RE.finditer(parent_masked):
                if any(start <= mod_m.start() < end for start, end in cfg_test_spans):
                    continue
                submod = mod_m.group(1)
                candidate_rs = child_dir / f"{submod}.rs"
                candidate_mod = child_dir / submod / "mod.rs"
                child_path: Optional[pathlib.Path] = None
                if snapshot_is_file(candidate_rs):
                    child_path = candidate_rs
                elif snapshot_is_file(candidate_mod):
                    child_path = candidate_mod
                if child_path is None:
                    continue

                child_rel = snapshot_rel_posix(child_path, repo_root)
                if child_rel in ast_covered_files or child_rel in _SPLIT_SUBMODULE_AST_ALLOWLIST:
                    continue
                errors.append(
                    f"{parent_rel}: split-submodule-ast-coverage lint: AST-guarded module "
                    f"declares child submodule `{child_rel}` which is not covered by any "
                    "`ParsedSource`/`DrillContract` `include_str!` AST test; parse the child "
                    "submodule in AST tests or allowlist explicitly"
                )


def _check_repeated_uncached_include_str_parses(
    exercises_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject repeated uncached `ParsedSource::parse*` calls on the same `include_str!` target.

    Scans `exercises/ex-*/src/**` and `exercises/ex-*/tests/**` (excluding `ex-guard-kit`),
    allowing `ParsedSource::parse_cached*` and inline synthetic fixture parses.
    """
    _check_split_submodule_ast_coverage(exercises_dir, repo_root, errors)
    for crate_dir in sorted(snapshot_iterdir(exercises_dir)):
        if (
            not snapshot_is_dir(crate_dir)
            or not crate_dir.name.startswith("ex-")
            or crate_dir.name in ("ex-ast-core", "ex-guard-kit", "ex-guard-audit")
        ):
            continue
        for subdir_name in ("src", "tests"):
            subdir = crate_dir / subdir_name
            if not snapshot_is_dir(subdir):
                continue
            for rel, rs_path in snapshot_iter_rs_entries(subdir, repo_root):
                rel_parts = pathlib.PurePosixPath(rel).parts
                if "target" in rel_parts or ".git" in rel_parts:
                    continue
                try:
                    raw_text = snapshot_read_text(rs_path)
                except OSError as exc:
                    errors.append(
                        f"{rel}: unable to read Rust file for AST-cache anti-regression check: {exc}"
                    )
                    continue

                masked = lex_rust2024_via_audit(raw_text).masked_code
                if "ParsedSource" not in masked:
                    continue

                # Collect module-level `const`/`static` bindings initialized from `include_str!(...)`.
                const_bindings: Dict[str, str] = {}
                for bm in _CONST_INCLUDE_STR_BINDING_RE.finditer(masked):
                    target = _extract_include_str_target_at(raw_text, masked, bm.end() - 1)
                    if target is not None:
                        const_bindings[bm.group(1)] = target

                # Collect function-local `let` bindings initialized from `include_str!(...)`.
                fn_spans = extract_fn_body_spans(masked)
                local_bindings_by_span: List[Tuple[int, int, Dict[str, Tuple[int, str]]]] = []
                if "include_str!" in masked:
                    for _, body_start, body_end in fn_spans:
                        body_masked = masked[body_start:body_end]
                        if "include_str!" not in body_masked:
                            continue
                        span_bindings: Dict[str, Tuple[int, str]] = {}
                        for lm in _LET_INCLUDE_STR_BINDING_RE.finditer(body_masked):
                            abs_open = body_start + lm.end() - 1
                            target = _extract_include_str_target_at(raw_text, masked, abs_open)
                            if target is not None:
                                span_bindings[lm.group(1)] = (body_start + lm.start(), target)
                        if span_bindings:
                            local_bindings_by_span.append((body_start, body_end, span_bindings))

                target_calls: Dict[str, List[str]] = {}
                for pm in _UNCACHED_PARSED_SOURCE_CALL_RE.finditer(masked):
                    method_name = pm.group(1)
                    open_paren_idx = pm.end() - 1
                    close_end = find_matching_paren_end(masked, open_paren_idx)
                    if close_end is None:
                        continue
                    arg_masked = masked[open_paren_idx + 1 : close_end - 1]
                    target: Optional[str] = None

                    inc_m = _INCLUDE_STR_CALL_RE.search(arg_masked)
                    if inc_m is not None:
                        abs_inc_open = open_paren_idx + 1 + inc_m.end() - 1
                        target = _extract_include_str_target_at(raw_text, masked, abs_inc_open)
                    else:
                        ident_m = _SIMPLE_IDENT_ARG_RE.match(arg_masked)
                        if ident_m is not None:
                            ident = ident_m.group(1)
                            for body_start, body_end, span_bindings in local_bindings_by_span:
                                if body_start <= pm.start() < body_end and ident in span_bindings:
                                    bind_pos, bind_target = span_bindings[ident]
                                    if bind_pos < pm.start():
                                        target = bind_target
                                        break
                            if target is None and ident in const_bindings:
                                target = const_bindings[ident]

                    if target is not None:
                        target_calls.setdefault(target, []).append(method_name)

                for target, methods in sorted(target_calls.items()):
                    if len(methods) > 1:
                        methods_summary = ", ".join(
                            f"ParsedSource::{m}" for m in sorted(set(methods))
                        )
                        errors.append(
                            f"{rel}: repeated-uncached-parse lint: {len(methods)} uncached "
                            f"`ParsedSource::parse*` calls ({methods_summary}) on "
                            f"`include_str!(\"{target}\")`; consolidate behind a helper using "
                            "`ParsedSource::parse_cached*` (e.g. `ParsedSource::parse_cached_or_panic`)"
                        )


def _check_guarded_crate_harness_isolation(
    exercises_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce drill-guard isolation out of learner `src/lib.rs` and uniform `tests/` harnesses.

    Across all guarded exercise crates (`ex-01`..`ex-12`, with zero exemptions):
    1. Reject `drill_contract`, `verify_drill_source_invariants`, `drills_compile_and_pass`,
       and drill self-test functions inside learner-edited `src/lib.rs`.
    2. Require the drill harness under `tests/` (`tests/drills.rs`, or `tests/drill_engine/mod.rs`
       + `tests/drill_harness.rs` for `ex-05-web-db`) to define `drills_compile_and_pass` and
       invoke `DrillSuite::assert_contract_self_checks`.
    """
    for crate_dir in sorted(snapshot_iterdir(exercises_dir)):
        if (
            not snapshot_is_dir(crate_dir)
            or not crate_dir.name.startswith("ex-")
            or crate_dir.name in ("ex-ast-core", "ex-guard-kit", "ex-guard-audit")
        ):
            continue
        drills_dir = crate_dir / "drills"
        has_drills = snapshot_is_dir(drills_dir) and bool(snapshot_glob_files(drills_dir, "*.rs"))

        # 1. Learner `src/lib.rs` must stay free of drill contracts and self-test harnesses.
        lib_rs = crate_dir / "src" / "lib.rs"
        if snapshot_is_file(lib_rs):
            rel_lib = snapshot_rel_posix(lib_rs, repo_root)
            try:
                masked_lib = lex_rust2024_via_audit(snapshot_read_text(lib_rs)).masked_code
            except OSError as exc:
                errors.append(
                    f"{rel_lib}: unable to read src/lib.rs for drill-guard isolation check: {exc}"
                )
            else:
                leaked_symbols = sorted(
                    {m.group(1) for m in _FORBIDDEN_LEARNER_LIB_DRILL_SYMBOL_RE.finditer(masked_lib)}
                )
                if leaked_symbols:
                    joined = ", ".join(f"`{sym}`" for sym in leaked_symbols)
                    errors.append(
                        f"{rel_lib}: drill-harness-isolation lint: learner-edited `src/lib.rs` "
                        f"must not contain drill-guard contracts or self-test blocks ({joined}); "
                        "keep drill contracts and self-checks isolated under `tests/`"
                    )

        if not has_drills:
            continue

        # 2. Uniform `tests/` harness with `DrillSuite::assert_contract_self_checks`.
        if crate_dir.name == "ex-05-web-db":
            expected_harness_files = [
                crate_dir / "tests" / "drill_engine" / "mod.rs",
                crate_dir / "tests" / "drill_harness.rs",
            ]
        else:
            expected_harness_files = [crate_dir / "tests" / "drills.rs"]

        missing_harness_files = [p for p in expected_harness_files if not snapshot_is_file(p)]
        if missing_harness_files:
            missing_rels = ", ".join(
                f"`{snapshot_rel_posix(p, repo_root)}`" for p in missing_harness_files
            )
            errors.append(
                f"exercises/{crate_dir.name}: drill-harness-uniformity lint: missing required "
                f"drill test harness file(s) {missing_rels}"
            )
            continue

        combined_masked_parts: List[str] = []
        read_failed = False
        for harness_path in expected_harness_files:
            try:
                combined_masked_parts.append(
                    lex_rust2024_via_audit(snapshot_read_text(harness_path)).masked_code
                )
            except OSError as exc:
                rel_h = snapshot_rel_posix(harness_path, repo_root)
                errors.append(
                    f"{rel_h}: unable to read drill harness for self-check coverage lint: {exc}"
                )
                read_failed = True
        if read_failed:
            continue

        combined_masked = "\n".join(combined_masked_parts)
        harness_display = ", ".join(
            snapshot_rel_posix(p, repo_root) for p in expected_harness_files
        )
        has_drills_compile_and_pass = any(
            fn.name == "drills_compile_and_pass"
            for harness_path in expected_harness_files
            for fn in get_rust_symbol_index(harness_path).functions
        )
        if not has_drills_compile_and_pass:
            errors.append(
                f"exercises/{crate_dir.name}: drill-harness-uniformity lint: {harness_display} "
                "must define `fn drills_compile_and_pass()` under `tests/`"
            )
        if not _DRILL_SUITE_SELF_CHECK_CALL_RE.search(combined_masked):
            errors.append(
                f"exercises/{crate_dir.name}: drill-self-check-coverage lint: {harness_display} "
                "must invoke `DrillSuite::assert_contract_self_checks` so universal baseline "
                "bypass checks cannot be silently dropped"
            )


def _check_deprecated_fetch_update_guards(
    exercises_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject drill guards under `exercises/ex-*/tests/` that check `fetch_update` without also accepting `try_update`."""
    for crate_dir in sorted(snapshot_iterdir(exercises_dir)):
        if (
            not snapshot_is_dir(crate_dir)
            or not crate_dir.name.startswith("ex-")
            or crate_dir.name in ("ex-ast-core", "ex-guard-kit", "ex-guard-audit")
        ):
            continue
        tests_dir = crate_dir / "tests"
        if not snapshot_is_dir(tests_dir):
            continue
        for rel, rs_path in snapshot_iter_rs_entries(tests_dir, repo_root):
            rel_parts = pathlib.PurePosixPath(rel).parts
            if "target" in rel_parts or ".git" in rel_parts:
                continue
            try:
                raw_text = snapshot_read_text(rs_path)
            except OSError as exc:
                errors.append(
                    f"{rel}: unable to read drill guard for deprecated atomic API check: {exc}"
                )
                continue

            no_comments = _BLOCK_COMMENT_RE.sub(" ", strip_line_comments(raw_text))
            fetch_update_hits = len(_FETCH_UPDATE_GUARD_LITERAL_RE.findall(no_comments))
            if fetch_update_hits == 0:
                continue
            try_update_hits = len(_TRY_UPDATE_GUARD_LITERAL_RE.findall(no_comments))
            if try_update_hits < fetch_update_hits:
                errors.append(
                    f"{rel}: deprecated-atomic-guard lint: drill guard checks deprecated "
                    f"`fetch_update` ({fetch_update_hits} occurrence(s)) without accepting "
                    f"`try_update` ({try_update_hits} occurrence(s)); accept `try_update` "
                    "(Rust 1.99+/1.100+) alongside `fetch_update`"
                )


_API_KEY_ENCAPSULATED_TARGETS: Tuple[Tuple[str, bool], ...] = (
    ("examples/level-05-web-db/src/api_keys.rs", True),
    ("exercises/ex-05-web-db/src/api_keys.rs", False),
)


_API_KEY_ENCAPSULATED_STRUCTS: Tuple[str, ...] = (
    "ParsedApiKey",
    "ApiKeyRecord",
    "VerifiedApiKey",
)


def _check_api_key_struct_encapsulation(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Block public secret/digest/revocation/status fields on Level 5 API key structs and unbounded example stores."""
    for rel_posix, is_example in _API_KEY_ENCAPSULATED_TARGETS:
        target = repo_root / rel_posix
        if not snapshot_is_file(target):
            continue
        try:
            sym_idx = get_rust_symbol_index(target)
        except OSError as exc:
            errors.append(f"{rel_posix}: unable to read file for API key encapsulation check: {exc}")
            continue

        for struct_name in _API_KEY_ENCAPSULATED_STRUCTS:
            st = next(
                (
                    s
                    for s in sym_idx.structs
                    if s.name == struct_name
                    and s.visibility == "pub"
                    and s.kind == "named"
                    and not s.in_cfg_test
                    and not s.in_fn_body
                ),
                None,
            )
            if st is None:
                continue
            pub_fields = [
                f.name for f in st.fields if f.name and f.visibility.startswith("pub")
            ]
            if pub_fields:
                fields_fmt = ", ".join(f"`{name}`" for name in pub_fields)
                errors.append(
                    f"{rel_posix}:{st.start_line}: api-key-encapsulation lint: `pub struct {struct_name}` "
                    f"exposes public field(s) {fields_fmt}; keep all secret, digest, revocation, "
                    "and metadata fields private with read-only getters and `compile_fail,E0451` doctests"
                )

        store_st = next(
            (
                s
                for s in sym_idx.structs
                if s.name == "ApiKeyStore"
                and s.visibility == "pub"
                and s.kind == "named"
                and not s.in_cfg_test
                and not s.in_fn_body
            ),
            None,
        )
        if store_st is not None:
            store_line = store_st.start_line
            if is_example:
                has_ttl_store = any("KeyedTtlStore" in f.ty for f in store_st.fields)
                has_hashmap = any(re.search(r"\bHashMap\b", f.ty) for f in store_st.fields)
                if not has_ttl_store or has_hashmap:
                    errors.append(
                        f"{rel_posix}:{store_line}: api-key-encapsulation lint: `ApiKeyStore` in "
                        "`examples/level-05-web-db` must use bounded `KeyedTtlStore` instead of an unbounded `HashMap`"
                    )
            else:
                has_max_entries = any(
                    f.name == "max_entries" and f.ty.strip() == "usize"
                    for f in store_st.fields
                )
                if not has_max_entries:
                    errors.append(
                        f"{rel_posix}:{store_line}: api-key-encapsulation lint: `ApiKeyStore` in "
                        "`exercises/ex-05-web-db` must enforce capacity bounds via `max_entries: usize`"
                    )
                has_prune_expired = any(
                    fn.name == "prune_expired"
                    and fn.visibility == "pub"
                    and not fn.in_cfg_test
                    and not fn.in_fn_body
                    for fn in sym_idx.functions
                )
                if not has_prune_expired:
                    errors.append(
                        f"{rel_posix}:{store_line}: api-key-encapsulation lint: `ApiKeyStore` in "
                        "`exercises/ex-05-web-db` must expose `pub fn prune_expired`"
                    )
