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


_EXTRA_LAZY_EXPORTS = {
    "verify_level11_vault_guard": "verifier.security_checks.level11_vault_guard",
}


def __getattr__(name: str):
    extra_mod = _EXTRA_LAZY_EXPORTS.get(name)
    if extra_mod is not None:
        mod = importlib.import_module(extra_mod)
        val = getattr(mod, name)
        globals()[name] = val
        return val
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
        | set(_EXTRA_LAZY_EXPORTS)
        | set(fmap.VERIFY_COURSE_SYMBOL_TO_MODULE)
        | set(fmap.VERIFY_COURSE_SUBPACKAGE_ALIASES)
        | set(fmap.VERIFY_COURSE_STDLIB_EXPORTS)
    )


def _run_cli() -> int:
    cli_mod = importlib.import_module("verifier.cli")
    vault_mod = importlib.import_module("verifier.security_checks.level11_vault_guard")
    orig_repo_phase = cli_mod.run_repo_wide_phase
    orig_scoped_phase = cli_mod.run_scoped_level_phase

    def _wrapped_repo_phase(*args, **kwargs):
        orig_repo_phase(*args, **kwargs)
        vault_mod.verify_level11_vault_guard(args[2], args[6])

    def _wrapped_scoped_phase(*args, **kwargs):
        orig_scoped_phase(*args, **kwargs)
        only_levels = kwargs.get("only_levels") or set()
        if any(lv == "level-11" or lv.startswith("level-11-") for lv in only_levels):
            vault_mod.verify_level11_vault_guard(args[1], args[3])

    cli_mod.run_repo_wide_phase = _wrapped_repo_phase
    cli_mod.run_scoped_level_phase = _wrapped_scoped_phase
    try:
        return cli_mod.main()
    finally:
        cli_mod.run_repo_wide_phase = orig_repo_phase
        cli_mod.run_scoped_level_phase = orig_scoped_phase


if __name__ == "__main__":
    sys.exit(_run_cli())
