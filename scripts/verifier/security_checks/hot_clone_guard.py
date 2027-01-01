"""Anti-regression verifier guard for hot-path collection/map/string clones.

Enforces zero-regression invariants across the audit engine (`ex-ast-core`,
`ex-guard-audit`) and curriculum Raft / audit APIs (`level-04-tokio`,
`ex-04-atomics`, `ex-02-typestate`) via `ex-guard-audit` AST rules.
"""

from __future__ import annotations

import pathlib
from typing import List

from verifier.rust_audit import audit_ast_checks_via_audit, get_rust_symbol_index
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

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


def _check_borrowing_accessors(repo_root: pathlib.Path, errors: List[str]) -> None:
    raft_path = repo_root / _EX04_RAFT_REL
    if snapshot_is_file(raft_path):
        sym_idx = get_rust_symbol_index(raft_path)
        if not any(fn.name == "state_ref" for fn in sym_idx.functions):
            errors.append(
                f"{_EX04_RAFT_REL}: hot-clone lint: `RaftStorage` must expose borrowing "
                "`fn state_ref(&self) -> Option<PersistentStateRef<'_>>` alongside `load_state`."
            )

    milestone_path = repo_root / _EX02_MILESTONE_REL
    if snapshot_is_file(milestone_path):
        sym_idx = get_rust_symbol_index(milestone_path)
        if not any(fn.name == "events" and fn.visibility == "pub" for fn in sym_idx.functions):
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
            for finding in audit_ast_checks_via_audit(
                text, ("guard_hygiene_extra",), skip_cfg_test=False
            ):
                kind = str(finding.get("kind", ""))
                line_no = int(finding.get("line", 1))
                item = str(finding.get("item_name", ""))
                if kind == "bounded_clone":
                    errors.append(
                        f"{rel_posix}:{line_no}: hot-clone lint: forbidden `bounded.clone()` in hot path; "
                        "use a scoped rollback stack (`ScopedBoundedSet::with_scope`) instead."
                    )
                elif kind == "get_or_insert_with_self_clone":
                    errors.append(
                        f"{rel_posix}:{line_no}: hot-clone lint: forbidden `get_or_insert_with(|| self.clone())` "
                        "in hot scope extension; link child scopes to an immutable parent `Rc`/`Arc` instead."
                    )
                elif rel_posix == _USE_ALIASES_REL and kind == "self_clone_in_extend_from_trees":
                    errors.append(
                        f"{rel_posix}:{line_no}: hot-clone lint: forbidden `self.clone()` inside "
                        "`extend_from_trees`; link nested scopes to an immutable parent reference."
                    )
                elif rel_posix == _POLICY_TTL_CONSUMER_REL and kind == "per_hop_alias_alloc":
                    errors.append(
                        f"{rel_posix}:{line_no}: hot-clone lint: forbidden `{item}` inside "
                        "`resolve_alias_root_name`; walk borrowed `&str` slices without per-hop `String` allocations."
                    )
                elif rel_posix == _NON_CLONE_SECRET_REL and kind == "struct_arc_only_ident":
                    errors.append(
                        f"{rel_posix}:{line_no}: hot-clone lint: forbidden duplicate `struct_arc_only` map; "
                        "read `all_fields_arc_or_scalar` directly from `info_by_type`."
                    )
                elif rel_posix == _RAFT_REPLICATION_REL and kind == "dot_cloned":
                    errors.append(
                        f"{rel_posix}:{line_no}: hot-clone lint: forbidden `.cloned()` in Raft replication/apply "
                        "hot path; share immutable `LogEntry` entries via `LogEntry::share` / `Arc::clone`."
                    )

    _check_borrowing_accessors(repo_root, errors)
