#!/usr/bin/env python3
"""Backward-compatible thin CLI shim for the modular `scripts/verifier/` package.

Re-exports all public and internal symbols from `scripts/verifier/` so existing
CLI invocations, imports, and `unittest.mock.patch` targets remain 100% compatible.
"""

from __future__ import annotations

import pathlib
import subprocess  # noqa: F401 - re-exported for mock.patch("verify_course.subprocess.run")
import sys

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier import (  # noqa: E402
    cargo_checks as _cargo_checks,
    cli as _cli,
    core as _core,
    exercise_checks as _exercise_checks,
    markdown_checks as _markdown_checks,
    rust_audit as _rust_audit,
    security_checks as _security_checks,
    snapshot as _snapshot,
)
from verifier.cli import main  # noqa: E402,F401

_REEXPORT_MODULES = (
    _snapshot,
    _core,
    _rust_audit,
    _security_checks,
    _cargo_checks,
    _markdown_checks,
    _exercise_checks,
    _cli,
)

for _mod in _REEXPORT_MODULES:
    for _name, _value in vars(_mod).items():
        if _name.startswith("__") and _name.endswith("__"):
            continue
        globals()[_name] = _value

if __name__ == "__main__":
    sys.exit(main())
