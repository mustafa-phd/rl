"""Cross-crate normalized 12-line clone-window audit for Rust workspaces.

Detects unapproved copy-paste duplication across different crates in `examples/`,
`exercises/`, and `capstones/` while permitting a narrow, explicitly bounded
allowlist of intentional starter-versus-solution skeleton pairs.
"""

from __future__ import annotations

import pathlib
from collections import defaultdict
from typing import Dict, List, Mapping, Optional, Tuple

from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_iter_rs_entries,
    snapshot_read_text,
)

CLONE_WINDOW_LINES: int = 12
MAX_CROSS_CRATE_CLONE_WINDOWS: int = 10

_TRIVIAL_STRUCTURAL_LINES = frozenset({"{", "}", "});", "};", "];", ");", "else {"})

# Narrow allowlist for intentional starter-versus-solution skeleton pairs.
# Keys are sorted `(rel_posix_a, rel_posix_b)` pairs; values are strict per-pair ceilings.
# Consolidated targets (`routes/mod.rs`, `level-09-fuzz`, `hal_tests.rs`, `sandbox_tests.rs`)
# are intentionally excluded so they can never regress above `MAX_CROSS_CRATE_CLONE_WINDOWS`.
STARTER_SOLUTION_CLONE_ALLOWLIST: Mapping[Tuple[str, str], int] = {
    (
        "capstones/mini-cms-reference/src/auth.rs",
        "capstones/mini-cms/src/auth.rs",
    ): 60,
    (
        "capstones/mini-cms-reference/src/lib.rs",
        "capstones/mini-cms/src/lib.rs",
    ): 36,
    (
        "capstones/mini-cms-reference/src/main.rs",
        "capstones/mini-cms/src/main.rs",
    ): 20,
    (
        "capstones/mini-cms-reference/src/routes/extractors.rs",
        "capstones/mini-cms/src/routes/extractors.rs",
    ): 15,
    (
        "examples/graphql-guard-primitives/src/tree.rs",
        "exercises/ex-05-web-db/src/graphql_guard.rs",
    ): 25,
    (
        "examples/level-05-web-db/src/grpc_web.rs",
        "exercises/ex-05-web-db/src/grpc_web.rs",
    ): 36,
    (
        "examples/level-05-web-db/src/rest_patterns_extra_tests.rs",
        "exercises/ex-05-web-db/src/rest_patterns/tests.rs",
    ): 26,
    (
        "examples/level-06-web-security/src/access_tests.rs",
        "exercises/ex-06-web-security/src/auth_access_tests.rs",
    ): 20,
    (
        "examples/level-06-web-security/src/modern_auth/recovery.rs",
        "exercises/ex-06-web-security/src/modern_auth/scoped_token.rs",
    ): 18,
    (
        "examples/level-06-web-security/src/modern_auth/webauthn.rs",
        "exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs",
    ): 60,
    (
        "examples/level-06-web-security/src/policy.rs",
        "exercises/ex-06-web-security/src/policy.rs",
    ): 110,
    (
        "examples/level-06-web-security/src/policy/rebac.rs",
        "exercises/ex-06-web-security/src/policy/rebac.rs",
    ): 65,
    (
        "examples/level-10-nostd/src/hal.rs",
        "exercises/ex-10-nostd-mmio/src/hal.rs",
    ): 45,
    (
        "examples/level-10-nostd/src/mmio.rs",
        "exercises/ex-10-nostd-mmio/src/mmio.rs",
    ): 26,
    (
        "examples/level-10-nostd/src/sandbox.rs",
        "exercises/ex-10-nostd-mmio/src/sandbox.rs",
    ): 36,
    (
        "examples/level-10-nostd/src/xdp.rs",
        "exercises/ex-10-nostd-mmio/src/xdp.rs",
    ): 16,
    (
        "examples/level-11-security/tests/abi_tests.rs",
        "exercises/ex-11-hardening/src/lib_tests.rs",
    ): 65,
    (
        "examples/level-11-security/tests/cgroup_tests.rs",
        "exercises/ex-11-hardening/src/lib_policy_tests.rs",
    ): 18,
    (
        "examples/level-11-security/tests/telemetry_tests.rs",
        "exercises/ex-11-hardening/src/lib_policy_tests.rs",
    ): 42,
    (
        "examples/level-12-verification/src/handshake.rs",
        "exercises/ex-12-invariants/src/handshake.rs",
    ): 42,
    (
        "examples/level-12-verification/src/tx.rs",
        "exercises/ex-12-invariants/src/lib.rs",
    ): 16,
    (
        "examples/stack-buf-primitives/src/raw_buf.rs",
        "exercises/ex-10-nostd-mmio/src/fixed_buf.rs",
    ): 20,
}


def normalize_rust_lines_for_clones(text: str) -> List[str]:
    """Strip line comments, collapse whitespace, and drop blank/brace-only lines."""
    normalized: List[str] = []
    for raw in text.splitlines():
        idx = raw.find("//")
        line = raw[:idx] if idx != -1 else raw
        line = " ".join(line.split())
        if not line or line in _TRIVIAL_STRUCTURAL_LINES:
            continue
        normalized.append(line)
    return normalized


def _crate_key_from_rel_posix(rel_posix: str) -> str:
    parts = rel_posix.split("/")
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def _collect_rs_files(repo_root: pathlib.Path) -> List[Tuple[str, str]]:
    """Return `(rel_posix, text)` pairs for all `.rs` files under Rust workspace roots."""
    entries: List[Tuple[str, str]] = []
    for ws in RUST_WORKSPACE_ROOTS:
        ws_dir = repo_root / ws
        if not snapshot_is_dir(ws_dir):
            continue
        for rel_posix, rs_path in snapshot_iter_rs_entries(ws_dir, repo_root):
            entries.append((rel_posix, snapshot_read_text(rs_path)))
    return entries


def find_cross_crate_clone_windows(
    repo_root: pathlib.Path,
    *,
    window_size: int = CLONE_WINDOW_LINES,
) -> Dict[Tuple[str, str], int]:
    """Compute shared unique normalized `window_size`-line windows across distinct crates."""
    win_index: Dict[Tuple[str, ...], List[Tuple[str, str]]] = defaultdict(list)
    for rel_posix, text in _collect_rs_files(repo_root):
        lines = normalize_rust_lines_for_clones(text)
        if len(lines) < window_size:
            continue
        crate_key = _crate_key_from_rel_posix(rel_posix)
        seen_in_file = set()
        for idx in range(len(lines) - window_size + 1):
            window = tuple(lines[idx : idx + window_size])
            if window not in seen_in_file:
                seen_in_file.add(window)
                win_index[window].append((crate_key, rel_posix))

    pair_counts: Dict[Tuple[str, str], int] = defaultdict(int)
    for postings in win_index.values():
        if len(postings) < 2:
            continue
        for i in range(len(postings)):
            c1, f1 = postings[i]
            for j in range(i + 1, len(postings)):
                c2, f2 = postings[j]
                if c1 == c2:
                    continue
                pair = (f1, f2) if f1 < f2 else (f2, f1)
                pair_counts[pair] += 1
    return dict(pair_counts)


def verify_cross_crate_clone_windows(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    window_size: int = CLONE_WINDOW_LINES,
    max_shared_windows: int = MAX_CROSS_CRATE_CLONE_WINDOWS,
    allowlist: Optional[Mapping[Tuple[str, str], int]] = None,
) -> None:
    """Flag cross-crate Rust file pairs sharing more than `max_shared_windows` normalized windows."""
    active_allowlist = STARTER_SOLUTION_CLONE_ALLOWLIST if allowlist is None else allowlist
    pair_counts = find_cross_crate_clone_windows(repo_root, window_size=window_size)
    for pair in sorted(pair_counts):
        count = pair_counts[pair]
        ceiling = active_allowlist.get(pair, max_shared_windows)
        if count > ceiling:
            f1, f2 = pair
            errors.append(
                f"{f1}:1: cross-crate-clone-window lint: shares {count} normalized "
                f"{window_size}-line windows with `{f2}` (ceiling: {ceiling}); "
                "extract shared code into a core/primitives/test-utils crate instead of copying across crates"
            )
