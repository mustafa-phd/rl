"""Anti-regression verifier guard for hot-path collection/map/string clones.

Enforces zero-regression invariants across the audit engine (`ex-ast-core`,
`ex-guard-audit`) and curriculum Raft / audit APIs (`level-04-tokio`,
`ex-04-atomics`, `ex-02-typestate`):
1. Rejects `bounded.clone()` and `.get_or_insert_with(|| self.clone())` in
   audit-engine and Raft hot paths (use scoped rollback stacks or parent-linked
   immutable scopes instead).
2. Rejects per-hop `type_name.to_owned()` / `current.clone()` inside
   `resolve_alias_root_name` in `policy_ttl/consumer.rs`.
3. Rejects reintroducing the duplicate `struct_arc_only` map in
   `non_clone_secret.rs`.
4. Rejects `.cloned()` copies in `level-04-tokio/src/raft_dst/node/replication.rs`
   (use explicit O(1) `Arc` sharing via `LogEntry::share` or slice windows).
5. Verifies borrowing accessors remain exposed on `RaftStorage` (`state_ref`)
   and `MemoryAuditSink` (`events`).

Legitimate O(1) reference-count increments (`Arc::clone`, `Rc::clone`,
`Bytes::clone`) are explicitly permitted and never flagged.
"""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.rust_audit import lex_rust2024_via_audit
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .rust_scan_utils import line_number_at

__all__ = ["verify_hot_clone_guard"]

_HOT_SCAN_DIRS = (
    "exercises/ex-ast-core/src",
    "exercises/ex-guard-audit/src",
    "examples/level-04-tokio/src/raft_dst/node",
)

_UNBOUNDED_CAPACITY_REL = "exercises/ex-guard-audit/src/security_audit/unbounded_capacity.rs"
_USE_ALIASES_REL = "exercises/ex-ast-core/src/index/use_aliases.rs"
_POLICY_TTL_CONSUMER_REL = (
    "exercises/ex-guard-audit/src/security_audit/extra_guards/policy_ttl/consumer.rs"
)
_NON_CLONE_SECRET_REL = "exercises/ex-guard-audit/src/security_audit/non_clone_secret.rs"
_RAFT_REPLICATION_REL = "examples/level-04-tokio/src/raft_dst/node/replication.rs"
_EX04_RAFT_REL = "exercises/ex-04-atomics/src/raft.rs"
_EX02_MILESTONE_REL = "exercises/ex-02-typestate/src/milestone.rs"

_BOUNDED_CLONE_RE = re.compile(r"\bbounded\s*\.\s*clone\s*\(\s*\)")
_SELF_CLONE_IN_GET_OR_INSERT_RE = re.compile(
    r"\.\s*get_or_insert_with\s*\(\s*\|\s*\|\s*self\s*\.\s*clone\s*\(\s*\)\s*\)",
    re.S,
)
_SELF_CLONE_RE = re.compile(r"\bself\s*\.\s*clone\s*\(\s*\)")
_PER_HOP_ALIAS_ALLOC_RE = re.compile(
    r"\b(?:type_name\s*\.\s*to_owned|current\s*\.\s*clone)\s*\(\s*\)"
)
_STRUCT_ARC_ONLY_RE = re.compile(r"\bstruct_arc_only\b")
_DOT_CLONED_RE = re.compile(r"\.\s*cloned\s*\(\s*\)")
_RAFT_STATE_REF_FN_RE = re.compile(r"\bfn\s+state_ref\s*\(")
_SINK_EVENTS_FN_RE = re.compile(r"\bpub\s+fn\s+events\s*\(")


def _extract_fn_block(masked: str, fn_name: str) -> tuple[int, str] | None:
    """Return `(start_offset, slice)` of `fn <fn_name> ... { ... }` in masked code."""
    match = re.search(rf"\bfn\s+{re.escape(fn_name)}\b", masked)
    if not match:
        return None
    brace_start = masked.find("{", match.end())
    if brace_start < 0:
        return None
    depth = 0
    for idx in range(brace_start, len(masked)):
        ch = masked[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return (brace_start, masked[brace_start : idx + 1])
    return (brace_start, masked[brace_start:])


def _check_hot_file_general(
    rel_posix: str,
    text: str,
    masked: str,
    errors: List[str],
) -> None:
    for match in _BOUNDED_CLONE_RE.finditer(masked):
        line_no = line_number_at(text, match.start())
        errors.append(
            f"{rel_posix}:{line_no}: hot-clone lint: forbidden `bounded.clone()` in hot path; "
            "use a scoped rollback stack (`ScopedBoundedSet::with_scope`) instead."
        )
    for match in _SELF_CLONE_IN_GET_OR_INSERT_RE.finditer(masked):
        line_no = line_number_at(text, match.start())
        errors.append(
            f"{rel_posix}:{line_no}: hot-clone lint: forbidden `get_or_insert_with(|| self.clone())` "
            "in hot scope extension; link child scopes to an immutable parent `Rc`/`Arc` instead."
        )


def _check_targeted_file_rules(
    rel_posix: str,
    text: str,
    masked: str,
    errors: List[str],
) -> None:
    if rel_posix == _USE_ALIASES_REL:
        fn_block = _extract_fn_block(masked, "extend_from_trees")
        if fn_block is not None:
            base_off, body = fn_block
            for match in _SELF_CLONE_RE.finditer(body):
                line_no = line_number_at(text, base_off + match.start())
                errors.append(
                    f"{rel_posix}:{line_no}: hot-clone lint: forbidden `self.clone()` inside "
                    "`extend_from_trees`; link nested scopes to an immutable parent reference."
                )

    elif rel_posix == _POLICY_TTL_CONSUMER_REL:
        fn_block = _extract_fn_block(masked, "resolve_alias_root_name")
        if fn_block is not None:
            base_off, body = fn_block
            for match in _PER_HOP_ALIAS_ALLOC_RE.finditer(body):
                line_no = line_number_at(text, base_off + match.start())
                errors.append(
                    f"{rel_posix}:{line_no}: hot-clone lint: forbidden `{match.group(0)}` inside "
                    "`resolve_alias_root_name`; walk borrowed `&str` slices without per-hop `String` allocations."
                )

    elif rel_posix == _NON_CLONE_SECRET_REL:
        for match in _STRUCT_ARC_ONLY_RE.finditer(masked):
            line_no = line_number_at(text, match.start())
            errors.append(
                f"{rel_posix}:{line_no}: hot-clone lint: forbidden duplicate `struct_arc_only` map; "
                "read `all_fields_arc_or_scalar` directly from `info_by_type`."
            )

    elif rel_posix == _RAFT_REPLICATION_REL:
        for match in _DOT_CLONED_RE.finditer(masked):
            line_no = line_number_at(text, match.start())
            errors.append(
                f"{rel_posix}:{line_no}: hot-clone lint: forbidden `.cloned()` in Raft replication/apply "
                "hot path; share immutable `LogEntry` entries via `LogEntry::share` / `Arc::clone`."
            )


def _check_borrowing_accessors(repo_root: pathlib.Path, errors: List[str]) -> None:
    raft_path = repo_root / _EX04_RAFT_REL
    if snapshot_is_file(raft_path):
        text = snapshot_read_text(raft_path)
        masked = lex_rust2024_via_audit(text).masked_code
        if not _RAFT_STATE_REF_FN_RE.search(masked):
            errors.append(
                f"{_EX04_RAFT_REL}: hot-clone lint: `RaftStorage` must expose borrowing "
                "`fn state_ref(&self) -> Option<PersistentStateRef<'_>>` alongside `load_state`."
            )

    milestone_path = repo_root / _EX02_MILESTONE_REL
    if snapshot_is_file(milestone_path):
        text = snapshot_read_text(milestone_path)
        masked = lex_rust2024_via_audit(text).masked_code
        if not _SINK_EVENTS_FN_RE.search(masked):
            errors.append(
                f"{_EX02_MILESTONE_REL}: hot-clone lint: `MemoryAuditSink` must expose borrowing "
                "`pub fn events(&self)` alongside `snapshot`."
            )


def verify_hot_clone_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Reject unapproved hot-path collection/map/string clones in audit-engine and Raft crates."""
    for rel_dir in _HOT_SCAN_DIRS:
        scan_dir = repo_root / rel_dir
        if not snapshot_is_dir(scan_dir):
            continue
        for rs_path in sorted(snapshot_iter_rs_files(scan_dir)):
            rel_posix = snapshot_rel_posix(rs_path, repo_root)
            text = snapshot_read_text(rs_path)
            is_targeted = rel_posix in {
                _UNBOUNDED_CAPACITY_REL,
                _USE_ALIASES_REL,
                _POLICY_TTL_CONSUMER_REL,
                _NON_CLONE_SECRET_REL,
                _RAFT_REPLICATION_REL,
            }
            if not is_targeted and "clone" not in text:
                continue
            masked = lex_rust2024_via_audit(text).masked_code
            _check_hot_file_general(rel_posix, text, masked, errors)
            if is_targeted:
                _check_targeted_file_rules(rel_posix, text, masked, errors)

    _check_borrowing_accessors(repo_root, errors)
