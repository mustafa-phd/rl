"""Anti-regression verifier guard for hot-path collection/map/string clones.

Enforces zero-regression invariants across the audit engine (`ex-ast-core`,
`ex-guard-audit`) and curriculum Raft / audit APIs (`level-04-tokio`,
`ex-04-atomics`, `ex-02-typestate`) via `ex-guard-audit` AST rules.
"""

from __future__ import annotations

import pathlib
from typing import List

from verifier.rust_audit import (
    AstPrewarmContract,
    audit_ast_checks_via_audit,
    get_rust_symbol_index,
    register_ast_prewarm_contract,
)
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
_L02_AUDIT_REL = "examples/level-02-auth-fsm/src/audit.rs"
_L03_DERIVE_REL = "examples/level-03-derive/src/lib.rs"
_EX03_PROC_MACRO_REL = "exercises/ex-03-errors-and-macros/ex-03-proc-macro/src/lib.rs"
_L05_GRAPHQL_GUARD_REL = "examples/level-05-web-db/src/graphql_guard.rs"

_ALLOWED_HOT_CLONE_FNS = frozenset(
    {
        (_L02_AUDIT_REL, "events"),
        (_EX02_MILESTONE_REL, "snapshot"),
        ("exercises/ex-ast-core/src/ast/macro_index/matcher.rs", "replace_metavars_from_slice"),
        ("exercises/ex-ast-core/src/shared/type_resolver/subst.rs", "try_rewrite"),
    }
)

_MACRO_LOOP_TO_STRING_FILES = (
    _L03_DERIVE_REL,
    _EX03_PROC_MACRO_REL,
)

_OWNED_SNAPSHOT_AUDIT_FILES = (
    _L02_AUDIT_REL,
    _EX02_MILESTONE_REL,
)

_HOT_TARGETED_FILES = frozenset(
    {
        _UNBOUNDED_CAPACITY_REL,
        _USE_ALIASES_REL,
        _POLICY_TTL_CONSUMER_REL,
        _NON_CLONE_SECRET_REL,
        _RAFT_REPLICATION_REL,
    }
)

register_ast_prewarm_contract(
    AstPrewarmContract(
        name="guard_hygiene_extra:hot_clone_guard",
        checks=("guard_hygiene_extra",),
        skip_cfg_test=False,
        path_prefixes=tuple(f"{d}/" for d in _HOT_SCAN_DIRS),
        predicate=lambda rel, text: rel in _HOT_TARGETED_FILES or "clone" in text,
    )
)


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


def _check_chained_or_indexed_clone(
    rel_posix: str,
    kind: str,
    line_no: int,
    fn_name: str,
    errors: List[str],
) -> None:
    if (rel_posix, fn_name) in _ALLOWED_HOT_CLONE_FNS:
        return
    if kind == "chained_hot_clone":
        errors.append(
            f"{rel_posix}:{line_no}: hot-clone lint: forbidden chained `expr().clone()` in `{fn_name}`; "
            "borrow references or use an O(1) handle (`Arc::clone`, `Bytes`, `HeaderValue`)."
        )
    elif kind == "indexed_hot_clone":
        errors.append(
            f"{rel_posix}:{line_no}: hot-clone lint: forbidden indexed `slice[i].clone()` in `{fn_name}`; "
            "borrow `&slice[i]` instead of cloning indexed elements on the hot path."
        )


def _check_macro_and_dataloader_guards(repo_root: pathlib.Path, errors: List[str]) -> None:
    for rel_posix in _OWNED_SNAPSHOT_AUDIT_FILES:
        rs_path = repo_root / rel_posix
        if not snapshot_is_file(rs_path):
            continue
        text = snapshot_read_text(rs_path)
        if "clone" not in text:
            continue
        for finding in audit_ast_checks_via_audit(
            text, ("guard_hygiene_extra",), skip_cfg_test=True
        ):
            _check_chained_or_indexed_clone(
                rel_posix,
                str(finding.get("kind", "")),
                int(finding.get("line", 1)),
                str(finding.get("item_name", "")),
                errors,
            )

    for rel_posix in _MACRO_LOOP_TO_STRING_FILES:
        rs_path = repo_root / rel_posix
        if not snapshot_is_file(rs_path):
            continue
        text = snapshot_read_text(rs_path)
        if "to_string" not in text:
            continue
        for finding in audit_ast_checks_via_audit(
            text, ("guard_hygiene_extra",), skip_cfg_test=True
        ):
            if str(finding.get("kind", "")) == "loop_to_string":
                line_no = int(finding.get("line", 1))
                fn_name = str(finding.get("item_name", ""))
                errors.append(
                    f"{rel_posix}:{line_no}: hot-clone lint: forbidden `.to_string()` inside loop in "
                    f"`{fn_name}`; compare `syn::Ident` directly against `&str` or use a stack `core::fmt::Write` buffer."
                )

    gql_path = repo_root / _L05_GRAPHQL_GUARD_REL
    if snapshot_is_file(gql_path):
        text = snapshot_read_text(gql_path)
        for finding in audit_ast_checks_via_audit(
            text, ("guard_hygiene_extra",), skip_cfg_test=True
        ):
            kind = str(finding.get("kind", ""))
            line_no = int(finding.get("line", 1))
            detail = str(finding.get("detail", ""))
            if kind == "dataloader_cache_default_double_probe":
                errors.append(
                    f"{_L05_GRAPHQL_GUARD_REL}:{line_no}: hot-clone lint: `DataLoaderCache::get_or_insert_ref_with` "
                    "must be a required single-probe trait method without a default double-probing body."
                )
            elif kind == "dataloader_double_probe":
                errors.append(
                    f"{_L05_GRAPHQL_GUARD_REL}:{line_no}: hot-clone lint: forbidden `DataLoaderCache` "
                    f"double-probe sequence ({detail})."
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
                elif kind in ("chained_hot_clone", "indexed_hot_clone"):
                    _check_chained_or_indexed_clone(rel_posix, kind, line_no, item, errors)

    _check_macro_and_dataloader_guards(repo_root, errors)
    _check_borrowing_accessors(repo_root, errors)
