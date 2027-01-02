"""CLI argument parser construction for `verify_course`."""

from __future__ import annotations

import argparse
import pathlib
import sys
from typing import List, Optional

from verifier.core import (
    DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS,
    DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS,
    DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS,
    DEFAULT_MAX_CONSECUTIVE_RUST_LINES,
    DEFAULT_MAX_LESSON_BULLET_CHARS,
    DEFAULT_MAX_LESSON_PROSE_CHARS,
    DEFAULT_MAX_LESSON_TABLE_ROW_CHARS,
    DEFAULT_MAX_LIST_BLOCK_CHARS,
    DEFAULT_MAX_LIST_BLOCK_ITEMS,
    DEFAULT_MAX_README_TABLE_ROW_CHARS,
    DEFAULT_MAX_RUST_BLOCK_LINES,
    DEFAULT_MAX_RUST_LINE_CHARS,
    DEFAULT_MIN_INTERLEAVED_PROSE_LINES,
    DEFAULT_SOURCE_URL_LEVELS_STR,
)
from verifier.snapshot import snapshot_resolve


def _add_formatting_limit_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--max-rust-block-lines",
        type=int,
        default=DEFAULT_MAX_RUST_BLOCK_LINES,
        help=(
            "Maximum allowed non-blank body lines per fenced Rust block in lessons "
            f"(default: {DEFAULT_MAX_RUST_BLOCK_LINES}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-rust-line-chars",
        type=int,
        default=DEFAULT_MAX_RUST_LINE_CHARS,
        help=(
            "Maximum allowed code chars per line in fenced Rust blocks in lessons "
            f"(default: {DEFAULT_MAX_RUST_LINE_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-consecutive-rust-lines",
        type=int,
        default=DEFAULT_MAX_CONSECUTIVE_RUST_LINES,
        help=(
            "Maximum allowed combined body lines across consecutive fenced Rust blocks "
            "in lessons separated by fewer than --min-interleaved-prose-lines substantive "
            f"prose lines (default: {DEFAULT_MAX_CONSECUTIVE_RUST_LINES}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--min-interleaved-prose-lines",
        type=int,
        default=DEFAULT_MIN_INTERLEAVED_PROSE_LINES,
        help=(
            "Minimum substantive non-empty prose lines required between adjacent fenced "
            "Rust blocks to reset a consecutive-block run "
            f"(default: {DEFAULT_MIN_INTERLEAVED_PROSE_LINES})."
        ),
    )
    parser.add_argument(
        "--max-readme-table-row-chars",
        type=int,
        default=DEFAULT_MAX_README_TABLE_ROW_CHARS,
        help=(
            "Maximum allowed characters per Markdown table row in README.md, examples/README.md, "
            "exercises/README.md, and examples|exercises/*/README.md "
            f"(default: {DEFAULT_MAX_README_TABLE_ROW_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-lesson-table-row-chars",
        type=int,
        default=DEFAULT_MAX_LESSON_TABLE_ROW_CHARS,
        help=(
            "Maximum allowed characters per Markdown table row in level-*/*.md lessons and "
            f"level-*/README.md files (default: {DEFAULT_MAX_LESSON_TABLE_ROW_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-lesson-bullet-chars",
        type=int,
        default=DEFAULT_MAX_LESSON_BULLET_CHARS,
        help=(
            "Maximum allowed characters per logical list item (including indented continuations "
            "and quoted bullets) in lessons and READMEs "
            f"(default: {DEFAULT_MAX_LESSON_BULLET_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-list-block-chars",
        type=int,
        default=DEFAULT_MAX_LIST_BLOCK_CHARS,
        help=(
            "Maximum allowed total characters in an uninterrupted list block in lessons and READMEs "
            f"(default: {DEFAULT_MAX_LIST_BLOCK_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-list-block-items",
        type=int,
        default=DEFAULT_MAX_LIST_BLOCK_ITEMS,
        help=(
            "Maximum allowed items in an uninterrupted list block in lessons and READMEs "
            f"(default: {DEFAULT_MAX_LIST_BLOCK_ITEMS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-lesson-prose-chars",
        type=int,
        default=DEFAULT_MAX_LESSON_PROSE_CHARS,
        help=(
            "Maximum allowed characters per logical prose paragraph in lessons and READMEs "
            f"(default: {DEFAULT_MAX_LESSON_PROSE_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-blockquote-line-chars",
        type=int,
        default=DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS,
        help=(
            "Maximum allowed characters per non-fenced blockquote prose line in lessons and READMEs "
            f"(default: {DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-blockquote-block-chars",
        type=int,
        default=DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS,
        help=(
            "Maximum allowed characters per contiguous blockquote block in lessons and READMEs "
            f"(default: {DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-closing-takeaway-chars",
        type=int,
        default=DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS,
        help=(
            "Maximum allowed characters per closing takeaway bullet between the final '---' "
            f"and '**المصادر:**' in level-*/*.md lessons (default: {DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS}; 0 disables)."
        ),
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify Rust code blocks, relative links, and len structure across the course."
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=snapshot_resolve(pathlib.Path(__file__)).parents[3],
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--miri",
        action="store_true",
        help="Run Miri (cargo +nightly miri) on self-contained positive unsafe blocks.",
    )
    parser.add_argument(
        "--miri-only",
        action="store_true",
        help="Skip standard rustc/link/structure checks and run only Miri checks.",
    )
    parser.add_argument(
        "--strict-source-urls",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Require clickable https:// Markdown links in '**المصادر:**' across all level-* "
            "lessons (enabled by default; pass --no-strict-source-urls to disable)."
        ),
    )
    parser.add_argument(
        "--source-url-levels",
        default=DEFAULT_SOURCE_URL_LEVELS_STR,
        help=(
            "Comma-separated level prefixes or numbers to enforce clickable source URLs "
            f"(default: {DEFAULT_SOURCE_URL_LEVELS_STR})."
        ),
    )
    parser.add_argument(
        "--only-level",
        default=None,
        help=(
            "Comma-separated level prefixes or numbers (e.g. '6' or 'level-06') to scope "
            "Markdown lint, full Rust snippet compilation (standard + external), and "
            "level-scoped challenge parity, self-spoiler, walkthrough, duplicate-block, and "
            "workspace formatting checks to those levels without weakening -D warnings or dead_code."
        ),
    )
    _add_formatting_limit_args(parser)
    parser.add_argument(
        "--check-post-table-duplication",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Flag bullets within 4 lines below a Markdown table that duplicate preceding table "
            "rows (enabled by default; pass --no-check-post-table-duplication to disable)."
        ),
    )
    parser.add_argument(
        "--check-starter-fail",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Run starter crate tests in exercises/ and verify 0 passing tests with all starter "
            "tests failing (enabled by default; pass --no-check-starter-fail to disable)."
        ),
    )
    parser.add_argument(
        "--check-drill-stub-rejection",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Copy exercises/ to a temp dir, replace every drills/*.rs with an empty stub, "
            "and assert `cargo test -p <crate> drills_compile_and_pass` fails for every crate "
            "(enabled by default; pass --no-check-drill-stub-rejection to disable)."
        ),
    )
    parser.add_argument(
        "--strict-pedagogy-all",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Bypass the per-lesson pedagogy ratchet and report every remaining "
            "concept-first and short `fn main()` violation across all course levels "
            "(enabled by default; pass --no-strict-pedagogy-all to disable)."
        ),
    )
    parser.add_argument(
        "--skip-compile",
        action="store_true",
        help=(
            "Skip rustc compilation of Markdown blocks, drill compilation, starter-fail, and "
            "compile_fail doctests (useful with --check-drill-stub-rejection)."
        ),
    )
    parser.add_argument(
        "--skip-external-compile",
        action="store_true",
        help=(
            "Skip external-crate rustc compilation of workspace-eligible Markdown blocks "
            "against examples/ Cargo artifacts."
        ),
    )
    parser.add_argument(
        "--check-workspace-clippy",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Run `cargo clippy --locked --workspace --all-targets -- -D warnings` across "
            "examples/, exercises/, and capstones/ when compilation is enabled "
            "(enabled by default; pass --no-check-workspace-clippy to disable)."
        ),
    )
    parser.add_argument(
        "--check-exercises-clippy-matrix",
        action=argparse.BooleanOptionalAction,
        default=False,
        help=(
            "Run per-crate `--locked` Clippy across all exercises/ workspace members and "
            "`ex-ast-core` feature-matrix combinations using shared exercises/target "
            "(disabled by default)."
        ),
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print per-block verification results.",
    )
    return parser


def parse_cli_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    args = build_arg_parser().parse_args(raw_argv)
    if args.skip_compile and "--check-drill-stub-rejection" not in raw_argv:
        args.check_drill_stub_rejection = False
    return args
