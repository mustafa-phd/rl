"""CLI entrypoint (`main`) for the course verification suite."""

from __future__ import annotations

import contextlib
import multiprocessing
import os
import pathlib
import sys
import tempfile
from typing import Dict, List, Optional, Sequence, Set

from verifier.cargo_checks import CrateSymbolIndex, WorkspaceCargoCatalog
from verifier.cli.args import parse_cli_args
from verifier.core import Stats, extract_fenced_blocks, normalize_level_prefixes
from verifier.exercise_checks import collect_exercise_drill_prewarm_literals
from verifier.exercise_checks.embedded_drill_solutions import collect_ex10_doc_prewarm_snippets
from verifier.markdown_checks import parse_source_url_levels
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit.lex_rust2024_via import (
    detach_inherited_audit_workers,
    prewarm_extra_audit_inputs,
)
from verifier.snapshot import RepoSnapshot, snapshot_read_text, snapshot_rel_posix, snapshot_resolve, use_snapshot


def _matches_only_levels(
    file_path: pathlib.Path, repo_root: pathlib.Path, only_levels: Set[str]
) -> bool:
    rel = pathlib.PurePosixPath(snapshot_rel_posix(file_path, repo_root))
    if len(rel.parts) < 2:
        return False
    top = rel.parts[0].lower()
    return any(top == lv or top.startswith(lv + "-") for lv in only_levels)


def _collect_extra_ast_prewarm_requests(
    snapshot: RepoSnapshot,
) -> List[tuple[str, tuple[str, ...], bool, Optional[str]]]:
    """Collect extra `(source, checks, skip_cfg_test, crate_id)` requests not covered by default `.rs` batch."""
    reqs: List[tuple[str, tuple[str, ...], bool, Optional[str]]] = []
    for rs_path in snapshot.rs_files:
        rel = snapshot.rel_posix(rs_path) or ""
        text = snapshot_read_text(rs_path)
        checks_no_skip: List[str] = []
        parts = rel.split("/")
        if len(parts) >= 4 and parts[2] == "src":
            if parts[0] == "examples" or (
                parts[0] == "exercises"
                and parts[1].startswith("ex-")
                and not parts[1].startswith("ex-guard-")
                and parts[1] != "ex-ast-core"
            ):
                checks_no_skip.append("newtype_privacy")
        if (
            parts[0] == "exercises"
            and len(parts) >= 4
            and parts[1].startswith("ex-")
            and not parts[1].startswith("ex-guard-")
            and parts[1] != "ex-ast-core"
            and parts[2] in ("src", "tests")
            and "ui" not in parts
        ):
            checks_no_skip.append("api_guard_calls")
        if (
            (rs_path.name.startswith("allocation_budgets") and rs_path.name.endswith(".rs"))
            or "HEX" in text
            or "hex_nibble" in text
            or "global_allocator" in text
        ):
            checks_no_skip.append("primitives_boilerplate")
        if checks_no_skip:
            reqs.append((text, tuple(checks_no_skip), False, None))
        if "ZeroizeOnDrop" in text:
            reqs.append((text, ("generic_zeroize_on_drop",), True, None))
    return reqs


def _prewarm_standard_audit_cache(
    cli_mod: object,
    snapshot: RepoSnapshot,
    all_files: Sequence[pathlib.Path],
    repo_root: pathlib.Path,
    only_levels: Set[str],
    skip_compile: bool,
) -> None:
    prewarm_bodies: List[str] = []
    for md_file in all_files:
        md_text = snapshot_read_text(md_file)
        for blk in extract_fenced_blocks(md_file, md_text):
            if is_rust_fence_info(blk.info) and blk.body:
                prewarm_bodies.append(blk.body)
    scoped_crate_ids: Optional[List[str]] = None
    if only_levels:
        from verifier.cli.repo_phase import (
            _matching_example_crate_dirs,
            _matching_exercise_crate_dirs,
        )

        scoped_dirs = [
            *_matching_example_crate_dirs(repo_root, only_levels),
            *_matching_exercise_crate_dirs(repo_root, only_levels),
        ]
        scoped_crate_ids = [snapshot_rel_posix(d, repo_root) for d in scoped_dirs]
    extra_ast_reqs: List[tuple[str, tuple[str, ...], bool, Optional[str]]] = (
        _collect_extra_ast_prewarm_requests(snapshot) if not only_levels else []
    )
    ex10_doc_snips: List[str] = (
        collect_ex10_doc_prewarm_snippets(repo_root) if not only_levels else []
    )
    used_unified_extra = False
    try:
        cli_mod.prewarm_snapshot_snippets(  # type: ignore[attr-defined]
            snapshot,
            prewarm_bodies,
            include_security_checks=True,
            include_rs_files=(not only_levels) or bool(scoped_crate_ids),
            structural_only_snippets=ex10_doc_snips,
            rs_crate_ids=scoped_crate_ids,
            extra_ast_requests=extra_ast_reqs,
            prewarm_drill_literals_skip_compile=(skip_compile if not only_levels else None),
        )
        used_unified_extra = True
    except TypeError:
        cli_mod.prewarm_snapshot_snippets(  # type: ignore[attr-defined]
            snapshot,
            prewarm_bodies,
            include_security_checks=True,
            include_rs_files=(not only_levels) or bool(scoped_crate_ids),
            rs_crate_ids=scoped_crate_ids,
        )
    if not only_levels and not used_unified_extra:
        drill_literals = collect_exercise_drill_prewarm_literals(
            repo_root, skip_compile=skip_compile
        )
        prewarm_extra_audit_inputs(snapshot, drill_literals, extra_ast_reqs)


def main(argv: Optional[List[str]] = None) -> int:
    cli_mod = sys.modules["verifier.cli"]
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    args = parse_cli_args(raw_argv)
    if args.skip_compile and "--check-starter-fail" in raw_argv:
        print(
            "ERROR: flag conflict: `--check-starter-fail` cannot be combined with "
            "`--skip-compile` (starter-fail verification requires compiling and running "
            "exercise tests; pass `--no-check-starter-fail` or omit `--skip-compile`).",
            file=sys.stderr,
        )
        return 2
    repo_root = snapshot_resolve(args.root)
    snapshot = RepoSnapshot.build(repo_root)

    with use_snapshot(snapshot):
        doc_files = list(snapshot.doc_files)
        lesson_files = list(snapshot.lesson_files)
        policy_extra_files = list(snapshot.policy_extra_files)
        only_levels = (
            normalize_level_prefixes(parse_source_url_levels(args.only_level))
            if args.only_level
            else set()
        )
        if only_levels:
            from verifier.cli.scoped_level_phase import (
                _matching_example_crate_dirs,
                _matching_exercise_crate_dirs,
            )

            doc_files = [p for p in doc_files if _matches_only_levels(p, repo_root, only_levels)]
            lesson_files = [
                p for p in lesson_files if _matches_only_levels(p, repo_root, only_levels)
            ]
            scoped_crate_prefixes = tuple(
                f"{snapshot_rel_posix(d, repo_root)}/"
                for d in (
                    *_matching_example_crate_dirs(repo_root, only_levels),
                    *_matching_exercise_crate_dirs(repo_root, only_levels),
                )
            )
            policy_extra_files = [
                p
                for p in policy_extra_files
                if _matches_only_levels(p, repo_root, only_levels)
                or snapshot_rel_posix(p, repo_root).startswith(scoped_crate_prefixes)
            ]

        if not lesson_files and not doc_files:
            print(
                f"ERROR: no README.md or level-*/*.md files found under {repo_root}",
                file=sys.stderr,
            )
            return 1

        all_files: List[pathlib.Path] = [*doc_files, *lesson_files]
        lesson_set = set(lesson_files)
        source_url_levels = parse_source_url_levels(args.source_url_levels)

        stats = Stats(
            files_checked=len(all_files),
            policy_files_checked=len(all_files) + len(policy_extra_files),
        )
        errors: List[str] = []
        heading_cache: Dict[pathlib.Path, Set[str]] = {}
        exercise_symbol_cache: Dict[str, CrateSymbolIndex] = {}
        example_symbol_cache: Dict[str, CrateSymbolIndex] = {}
        run_standard = not args.miri_only
        run_miri = args.miri or args.miri_only
        crate_features_map = (
            cli_mod.collect_crate_features_map(repo_root) if run_standard else {}
        )
        ws_cargo_catalog = (
            cli_mod.collect_workspace_cargo_metadata(repo_root)
            if run_standard
            else WorkspaceCargoCatalog(by_name={}, by_workspace={}, manifest_to_workspace={})
        )

        with tempfile.TemporaryDirectory(prefix="verify_course_") as tmp:
            tmp_dir = pathlib.Path(tmp)
            miri_crate_dir = cli_mod.setup_miri_crate(tmp_dir) if run_miri else None

            if run_standard:
                _prewarm_standard_audit_cache(
                    cli_mod, snapshot, all_files, repo_root, only_levels, args.skip_compile
                )

            _run_verification_phases(
                cli_mod, snapshot, all_files, lesson_files, lesson_set, policy_extra_files,
                repo_root, tmp_dir, args, run_standard, run_miri, miri_crate_dir,
                source_url_levels, stats, errors, heading_cache, ws_cargo_catalog,
                crate_features_map, exercise_symbol_cache, example_symbol_cache, only_levels,
            )

    return cli_mod.print_summary_and_exit(
        stats, len(lesson_files), repo_root, args, run_standard, run_miri, errors
    )


def _run_verification_phases(
    cli_mod: object,
    snapshot: RepoSnapshot,
    all_files: List[pathlib.Path],
    lesson_files: List[pathlib.Path],
    lesson_set: Set[pathlib.Path],
    policy_extra_files: List[pathlib.Path],
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    args: argparse.Namespace,
    run_standard: bool,
    run_miri: bool,
    miri_crate_dir: Optional[pathlib.Path],
    source_url_levels: Set[str],
    stats: Stats,
    errors: List[str],
    heading_cache: Dict[pathlib.Path, Set[str]],
    ws_cargo_catalog: WorkspaceCargoCatalog,
    crate_features_map: Dict[str, Set[str]],
    exercise_symbol_cache: Dict[str, CrateSymbolIndex],
    example_symbol_cache: Dict[str, CrateSymbolIndex],
    only_levels: Set[str],
) -> None:
    cpu_workers = max(1, os.cpu_count() or 1)
    use_shared_pool = (
        run_standard
        and not run_miri
        and os.name == "posix"
        and cpu_workers > 1
        and (len(all_files) >= 8 or bool(only_levels))
    )
    prebuilt_repo_state = None
    pool_cm: contextlib.AbstractContextManager[object] = contextlib.nullcontext(None)
    if use_shared_pool:
        from verifier.cli.markdown_phase import (
            _prepopulate_pre_fork_caches,
            clear_fork_markdown_context,
            prepare_fork_markdown_context,
        )
        from verifier.cli.repo_phase import (
            clear_fork_repo_context,
            prepare_fork_repo_context,
        )
        from verifier.cli.scoped_level_phase import (
            clear_fork_scoped_guards_context,
            prepare_fork_scoped_guards_context,
        )

        _prepopulate_pre_fork_caches(
            snapshot, repo_root, heading_cache, exercise_symbol_cache, example_symbol_cache,
        )
        prepare_fork_markdown_context(
            lesson_set, repo_root, args, run_standard, source_url_levels, ws_cargo_catalog,
            crate_features_map, heading_cache, exercise_symbol_cache, example_symbol_cache, snapshot,
        )
        if not only_levels:
            prebuilt_repo_state = prepare_fork_repo_context(
                policy_extra_files, lesson_files, repo_root, tmp_dir, args,
                exercise_symbol_cache, example_symbol_cache, snapshot, all_files=all_files,
            )
        else:
            prepare_fork_scoped_guards_context(
                repo_root, only_levels, exercise_symbol_cache, example_symbol_cache,
            )
        pool_cm = multiprocessing.get_context("fork").Pool(
            processes=cpu_workers, initializer=detach_inherited_audit_workers,
        )

    try:
        with pool_cm as shared_pool:
            try:
                pending_rust_blocks = cli_mod.run_markdown_files_phase(  # type: ignore[attr-defined]
                    all_files, lesson_set, repo_root, args, run_standard, run_miri,
                    miri_crate_dir, source_url_levels, stats, errors, heading_cache,
                    ws_cargo_catalog, crate_features_map, exercise_symbol_cache,
                    example_symbol_cache, pool=shared_pool,
                )
            except TypeError:
                pending_rust_blocks = cli_mod.run_markdown_files_phase(  # type: ignore[attr-defined]
                    all_files, lesson_set, repo_root, args, run_standard, run_miri,
                    miri_crate_dir, source_url_levels, stats, errors, heading_cache,
                    ws_cargo_catalog, crate_features_map, exercise_symbol_cache,
                    example_symbol_cache,
                )

            if run_standard:
                try:
                    cli_mod.run_rust_compile_phase(  # type: ignore[attr-defined]
                        pending_rust_blocks, repo_root, tmp_dir, args, stats, errors,
                        only_levels=only_levels or None,
                    )
                except TypeError:
                    cli_mod.run_rust_compile_phase(  # type: ignore[attr-defined]
                        pending_rust_blocks, repo_root, tmp_dir, args, stats, errors
                    )
                if not only_levels:
                    try:
                        cli_mod.run_repo_wide_phase(  # type: ignore[attr-defined]
                            policy_extra_files, lesson_files, repo_root, tmp_dir, args,
                            stats, errors, exercise_symbol_cache, example_symbol_cache,
                            all_files=all_files, pool=shared_pool, prebuilt_fork_state=prebuilt_repo_state,
                        )
                    except TypeError:
                        try:
                            cli_mod.run_repo_wide_phase(  # type: ignore[attr-defined]
                                policy_extra_files, lesson_files, repo_root, tmp_dir, args,
                                stats, errors, exercise_symbol_cache, example_symbol_cache, all_files=all_files,
                            )
                        except TypeError:
                            cli_mod.run_repo_wide_phase(  # type: ignore[attr-defined]
                                policy_extra_files, lesson_files, repo_root, tmp_dir, args,
                                stats, errors, exercise_symbol_cache, example_symbol_cache,
                            )
                else:
                    try:
                        cli_mod.run_scoped_level_phase(  # type: ignore[attr-defined]
                            lesson_files, repo_root, args, errors, tmp_dir=tmp_dir, stats=stats,
                            only_levels=only_levels, policy_extra_files=policy_extra_files,
                            exercise_symbol_cache=exercise_symbol_cache, example_symbol_cache=example_symbol_cache,
                            pool=shared_pool,
                        )
                    except TypeError:
                        try:
                            cli_mod.run_scoped_level_phase(  # type: ignore[attr-defined]
                                lesson_files, repo_root, args, errors, tmp_dir=tmp_dir, stats=stats,
                                only_levels=only_levels, policy_extra_files=policy_extra_files,
                                exercise_symbol_cache=exercise_symbol_cache, example_symbol_cache=example_symbol_cache,
                            )
                        except TypeError:
                            cli_mod.run_scoped_level_phase(  # type: ignore[attr-defined]
                                lesson_files, repo_root, args, errors,
                                tmp_dir=tmp_dir, stats=stats, only_levels=only_levels,
                            )
    finally:
        if use_shared_pool:
            clear_fork_markdown_context()
            if not only_levels:
                clear_fork_repo_context()
            else:
                clear_fork_scoped_guards_context()
