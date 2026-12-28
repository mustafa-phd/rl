"""Lazy PEP 562 CLI entrypoint facade for `verifier.cli`."""

from __future__ import annotations

from typing import Dict, Tuple

from verifier.lazy_facade import make_lazy_facade

_EXPORTS: Dict[str, Tuple[str, ...]] = {
    '.entrypoint': ('_matches_only_levels', 'main'),
    '.args': ('build_arg_parser', 'parse_cli_args'),
    '.markdown_phase': ('run_markdown_files_phase',),
    '.repo_phase': (
        'print_summary_and_exit', 'run_repo_wide_phase', 'run_rust_compile_phase',
        'run_scoped_level_phase',
    ),
    'verifier.cargo_checks': (
        'CrateSymbolIndex', 'WorkspaceCargoCatalog', 'collect_crate_features_map',
        'collect_workspace_cargo_metadata', 'setup_miri_crate', 'verify_external_rust_blocks',
    ),
    'verifier.core': ('Stats', 'extract_fenced_blocks'),
    'verifier.markdown_checks': ('parse_source_url_levels',),
    'verifier.parsers': ('is_rust_fence_info',),
    'verifier.rust_audit': ('prewarm_snapshot_snippets',),
    'verifier.snapshot': ('RepoSnapshot', 'snapshot_read_text', 'use_snapshot'),
}
_STDLIB_EXPORTS = frozenset({'pathlib', 'sys', 'tempfile'})
_SYMBOL_TO_MODULE, __getattr__, __dir__ = make_lazy_facade(
    __name__, globals(), _EXPORTS, stdlib_exports=_STDLIB_EXPORTS
)

__all__ = [
    'build_arg_parser', 'main', 'parse_cli_args', 'verify_external_rust_blocks',
]
