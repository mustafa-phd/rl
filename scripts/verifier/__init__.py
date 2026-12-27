"""Modular course verifier package (`scripts/verifier/`) with PEP 562 lazy subpackage loading."""

from __future__ import annotations

import importlib
from typing import Any, List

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
_LAZY_SUBMODULES = frozenset(__all__ + ["concept_manifest", "meta_lint"])


def __getattr__(name: str) -> Any:
    if name in _LAZY_SUBMODULES:
        mod = importlib.import_module(f".{name}", __name__)
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> List[str]:
    return sorted(set(globals()) | set(_LAZY_SUBMODULES))
