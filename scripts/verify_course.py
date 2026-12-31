#!/usr/bin/env python3
"""Backward-compatible PEP 562 lazy CLI shim for the modular `scripts/verifier/` package.

Resolves public and internal symbols from `scripts/verifier/` on demand so
cold `import verify_course` stays fast while keeping CLI invocations, imports,
and `unittest.mock.patch` targets 100% compatible.
"""

from __future__ import annotations

import importlib
import pathlib
import subprocess  # noqa: F401 - re-exported for mock.patch("verify_course.subprocess.run")
import sys

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

_FACADE_MAP = None


def _load_facade_map():
    global _FACADE_MAP
    if _FACADE_MAP is None:
        _FACADE_MAP = importlib.import_module("verifier.facade_map")
    return _FACADE_MAP


def __getattr__(name: str):
    fmap = _load_facade_map()
    mod_name = fmap.VERIFY_COURSE_SYMBOL_TO_MODULE.get(name)
    if mod_name is not None:
        mod = importlib.import_module(mod_name)
        val = getattr(mod, name)
        globals()[name] = val
        return val
    alias_mod = fmap.VERIFY_COURSE_SUBPACKAGE_ALIASES.get(name)
    if alias_mod is not None:
        val = importlib.import_module(alias_mod)
        globals()[name] = val
        return val
    if name in fmap.VERIFY_COURSE_STDLIB_EXPORTS:
        val = importlib.import_module(name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    fmap = _load_facade_map()
    return sorted(
        set(globals())
        | set(fmap.VERIFY_COURSE_SYMBOL_TO_MODULE)
        | set(fmap.VERIFY_COURSE_SUBPACKAGE_ALIASES)
        | set(fmap.VERIFY_COURSE_STDLIB_EXPORTS)
    )


if __name__ == "__main__":
    sys.exit(importlib.import_module("verifier.cli").main())
