"""CLI entrypoint (`main`) for the course verification suite."""

from __future__ import annotations

import pathlib
import sys
import tempfile
from typing import Dict, List, Optional, Set

from verifier.cargo_checks import (
    CrateSymbolIndex,
    WorkspaceCargoCatalog,
    collect_crate_features_map,
    collect_workspace_cargo_metadata,
    setup_miri_crate,
    verify_external_rust_blocks,
)
from verifier.cli.args import build_arg_parser, parse_cli_args
from verifier.cli.markdown_phase import run_markdown_files_phase
from verifier.cli.repo_phase import (
    print_summary_and_exit,
    run_repo_wide_phase,
    run_rust_compile_phase,
    run_scoped_level_phase,
)
from verifier.core import Stats, extract_fenced_blocks
from verifier.markdown_checks import parse_source_url_levels
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import prewarm_snapshot_snippets
from verifier.snapshot import RepoSnapshot, snapshot_read_text, use_snapshot


def _matches_only_levels(
    file_path: pathlib.Path, repo_root: pathlib.Path, only_levels: Set[str]
) -> bool:
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) < 2:
        return False
    top = rel.parts[0].lower()
    return any(top == lv or top.startswith(lv + "-") for lv in only_levels)


def main(argv: Optional[List[str]] = None) -> int:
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
    repo_root = args.root.resolve()
    snapshot = RepoSnapshot.build(repo_root)

    with use_snapshot(snapshot):
        doc_files = list(snapshot.doc_files)
        lesson_files = list(snapshot.lesson_files)
        policy_extra_files = list(snapshot.policy_extra_files)
        only_levels = parse_source_url_levels(args.only_level) if args.only_level else set()
        if only_levels:
            doc_files = [p for p in doc_files if _matches_only_levels(p, repo_root, only_levels)]
            lesson_files = [
                p for p in lesson_files if _matches_only_levels(p, repo_root, only_levels)
            ]
            policy_extra_files = []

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
        crate_features_map = collect_crate_features_map(repo_root) if run_standard else {}
        ws_cargo_catalog = (
            collect_workspace_cargo_metadata(repo_root)
            if run_standard
            else WorkspaceCargoCatalog(by_name={}, by_workspace={}, manifest_to_workspace={})
        )

        with tempfile.TemporaryDirectory(prefix="verify_course_") as tmp:
            tmp_dir = pathlib.Path(tmp)
            miri_crate_dir = setup_miri_crate(tmp_dir) if run_miri else None

            if run_standard:
                prewarm_bodies: List[str] = []
                for md_file in all_files:
                    md_text = snapshot_read_text(md_file)
                    for blk in extract_fenced_blocks(md_file, md_text):
                        if is_rust_fence_info(blk.info) and blk.body:
                            prewarm_bodies.append(blk.body)
                prewarm_snapshot_snippets(
                    snapshot, prewarm_bodies, include_security_checks=True
                )

            pending_rust_blocks = run_markdown_files_phase(
                all_files, lesson_set, repo_root, args, run_standard, run_miri,
                miri_crate_dir, source_url_levels, stats, errors, heading_cache,
                ws_cargo_catalog, crate_features_map, exercise_symbol_cache,
                example_symbol_cache,
            )

            if run_standard:
                run_rust_compile_phase(
                    pending_rust_blocks, repo_root, tmp_dir, args, stats, errors
                )
                if not only_levels:
                    run_repo_wide_phase(
                        policy_extra_files, lesson_files, repo_root, tmp_dir, args,
                        stats, errors, exercise_symbol_cache, example_symbol_cache,
                    )
                else:
                    run_scoped_level_phase(
                        lesson_files,
                        repo_root,
                        args,
                        errors,
                        tmp_dir=tmp_dir,
                        stats=stats,
                        only_levels=only_levels,
                    )

    return print_summary_and_exit(
        stats, len(lesson_files), repo_root, args, run_standard, run_miri, errors
    )


__all__ = [
    "build_arg_parser",
    "main",
    "parse_cli_args",
    "verify_external_rust_blocks",
]
