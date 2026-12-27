"""Lazy PEP 562 CLI entrypoint facade for `verifier.cli`."""

from __future__ import annotations

import importlib
from typing import Any, Dict, List, Tuple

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
_SYMBOL_TO_MODULE: Dict[str, str] = {sym: mod for mod, syms in _EXPORTS.items() for sym in syms}
_STDLIB_EXPORTS = frozenset({'pathlib', 'sys', 'tempfile'})

__all__ = [
    'build_arg_parser', 'main', 'parse_cli_args', 'verify_external_rust_blocks',
]

def __getattr__(name: str) -> Any:
    mod_name = _SYMBOL_TO_MODULE.get(name)
    if mod_name is not None:
        mod = importlib.import_module(mod_name, __name__)
        val = getattr(mod, name)
        globals()[name] = val
        return val
    if name in _STDLIB_EXPORTS:
        val = importlib.import_module(name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

def __dir__() -> List[str]:
    return sorted(set(globals()) | set(_SYMBOL_TO_MODULE) | set(_STDLIB_EXPORTS))
