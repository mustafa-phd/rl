"""Permanent parity gate between `capstones/mini-cms` starter and `capstones/mini-cms-reference`."""

from __future__ import annotations

import os
import pathlib
import re
from typing import Dict, List, Set

from verifier.rust_audit import strip_line_comments
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_iter_files, snapshot_read_text

_PUB_USE_STMT_RE = re.compile(r"\bpub\s+use\s+([^;]+);")
_REQUIRED_ROUTE_REEXPORTS: frozenset[str] = frozenset({"UNKNOWN_LOGIN_ACTOR_ID"})


def _expand_pub_use_symbols(rust_source: str) -> Set[str]:
    """Expand `pub use` statements into normalized exported leaf symbol names."""
    code = strip_line_comments(rust_source)
    symbols: Set[str] = set()
    for match in _PUB_USE_STMT_RE.finditer(code):
        stmt = " ".join(match.group(1).split())
        if "{" in stmt and "}" in stmt:
            prefix, rest = stmt.split("{", 1)
            prefix = prefix.strip().rstrip(":")
            inner = rest.rsplit("}", 1)[0]
            for item in inner.split(","):
                leaf = item.strip()
                if not leaf:
                    continue
                if " as " in leaf:
                    leaf = leaf.split(" as ", 1)[1].strip()
                symbols.add(f"{prefix}::{leaf}" if prefix else leaf)
        else:
            leaf = stmt.split(" as ", 1)[1].strip() if " as " in stmt else stmt
            if leaf:
                symbols.add(leaf)
    return symbols


def _collect_relative_files(base_dir: pathlib.Path) -> Dict[str, pathlib.Path]:
    """Return `{rel_posix: path}` for all regular files under `base_dir`."""
    files: Dict[str, pathlib.Path] = {}
    if not snapshot_is_dir(base_dir):
        return files
    for fp in snapshot_iter_files(base_dir, skip_hidden_dirs=True):
        rel = os.path.relpath(fp, base_dir).replace(os.sep, "/")
        files[rel] = fp
    return files


def verify_mini_cms_starter_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce `capstones/mini-cms` test-suite and `src/routes/mod.rs` re-export parity with reference."""
    starter_root = repo_root / "capstones" / "mini-cms"
    ref_root = repo_root / "capstones" / "mini-cms-reference"
    if not snapshot_is_dir(starter_root) or not snapshot_is_dir(ref_root):
        return

    starter_tests = _collect_relative_files(starter_root / "tests")
    ref_tests = _collect_relative_files(ref_root / "tests")
    for missing in sorted(set(ref_tests) - set(starter_tests)):
        errors.append(
            f"capstones/mini-cms/tests/{missing}: mini-cms-starter-parity lint: "
            f"missing integration test file present in `capstones/mini-cms-reference/tests/{missing}`"
        )
    for extra in sorted(set(starter_tests) - set(ref_tests)):
        errors.append(
            f"capstones/mini-cms/tests/{extra}: mini-cms-starter-parity lint: "
            "extra integration test file not present in `capstones/mini-cms-reference/tests/`"
        )
    for rel in sorted(set(ref_tests) & set(starter_tests)):
        if snapshot_read_text(starter_tests[rel]) != snapshot_read_text(ref_tests[rel]):
            errors.append(
                f"capstones/mini-cms/tests/{rel}: mini-cms-starter-parity lint: "
                f"starter test file drifted from `capstones/mini-cms-reference/tests/{rel}`"
            )

    starter_routes = starter_root / "src" / "routes" / "mod.rs"
    ref_routes = ref_root / "src" / "routes" / "mod.rs"
    if not snapshot_is_file(starter_routes) or not snapshot_is_file(ref_routes):
        errors.append(
            "capstones/mini-cms/src/routes/mod.rs: mini-cms-starter-parity lint: "
            "missing `src/routes/mod.rs` in starter or reference capstone"
        )
        return

    starter_reexports = _expand_pub_use_symbols(snapshot_read_text(starter_routes))
    ref_reexports = _expand_pub_use_symbols(snapshot_read_text(ref_routes))
    for sym in sorted(ref_reexports - starter_reexports):
        errors.append(
            f"capstones/mini-cms/src/routes/mod.rs: mini-cms-starter-parity lint: "
            f"missing public re-export `{sym}` present in `capstones/mini-cms-reference/src/routes/mod.rs`"
        )
    starter_leaves = {sym.rsplit("::", 1)[-1] for sym in starter_reexports}
    for req_sym in sorted(_REQUIRED_ROUTE_REEXPORTS - starter_leaves):
        errors.append(
            f"capstones/mini-cms/src/routes/mod.rs: mini-cms-starter-parity lint: "
            f"required public re-export `{req_sym}` is missing from starter `src/routes/mod.rs`"
        )

    starter_security = starter_root / "src" / "security.rs"
    if snapshot_is_file(starter_security) and "KeyedTtlStore" in snapshot_read_text(starter_security):
        errors.append(
            "capstones/mini-cms/src/security.rs: mini-cms-starter-parity lint: "
            "stale `KeyedTtlStore` reference; use `ttl_store::TtlStore` to match `capstones/mini-cms-reference`"
        )
