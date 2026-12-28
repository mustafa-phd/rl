"""Modular course verifier package (`scripts/verifier/`) with PEP 562 lazy subpackage loading."""

from __future__ import annotations

from .lazy_facade import make_lazy_facade

__all__ = [
    "cargo_checks",
    "cli",
    "core",
    "exercise_checks",
    "markdown_checks",
    "parsers",
    "rust_audit",
    "security_checks",
    "snapshot",
]
_LAZY_SUBMODULES = frozenset(__all__ + ["concept_manifest", "lazy_facade", "meta_lint"])
_, __getattr__, __dir__ = make_lazy_facade(__name__, globals(), submodules=_LAZY_SUBMODULES)
