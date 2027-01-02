"""Anti-regression verifier guard for fail-closed bounded security maps across Levels 2, 4, 5, and 20."""

from __future__ import annotations

import pathlib
from typing import List, Optional, Set

from verifier.core.path_helpers import is_test_file_name
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    crate_id_for_rs_path,
    is_structural_only_rs_file,
    symbol_index_via_audit,
)
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .policy_runner import append_rust_parse_errors
from .rust_scan_utils import strip_comments_and_cfg_test

__all__ = ("verify_bounded_security_maps_guard",)

_L5_JWKS_REL = "examples/level-05-web-db/src/auth/jwks.rs"
_EX05_JWKS_REL = "exercises/ex-05-web-db/src/auth_tokens_jwks.rs"
_EX05_JWKS_TESTS_REL = "exercises/ex-05-web-db/src/auth_tokens_jwks_tests.rs"
_L2_AUTH_REL = "examples/level-02-auth-fsm/src/auth.rs"
_L2_DOMAIN_REL = "examples/level-02-auth-fsm/src/domain.rs"
_L2_INCIDENT_REL = "examples/level-02-auth-fsm/src/incident.rs"
_L4_BFT_TYPES_REL = "examples/level-04-tokio/src/bft_dst/types.rs"
_L4_BFT_REPLICA_REL = "examples/level-04-tokio/src/bft_dst/replica.rs"
_L4_ASYNC_INTERNALS_REL = "examples/level-04-tokio/src/async_internals.rs"
_L20_WARP_REL = "examples/level-20-network-edge/src/tls_pqc_tunnels.rs"

_ASSOCIATIVE_OR_QUEUE_TYPES = (
    "HashMap",
    "BTreeMap",
    "HashSet",
    "BTreeSet",
    "VecDeque",
    "BinaryHeap",
    "IndexMap",
    "IndexSet",
    "FxHashMap",
    "FxHashSet",
    "AHashMap",
    "AHashSet",
)
_STRUCT_FIELD_SKIP_CRATES = frozenset({"ex-ast-core", "ex-guard-audit", "ex-guard-kit"})
_STRUCT_FIELD_EXEMPT_FIXTURES = frozenset(
    {
        ("examples/level-04-tokio/src/raft_dst/cluster.rs", "SimCluster"),
        ("examples/level-04-tokio/src/raft_dst/node.rs", "RaftNode"),
        ("exercises/ex-04-atomics/src/async_locks.rs", "ChunkedStream"),
    }
)


def _has_struct_usize_field(sym_idx: object, field_name: str) -> bool:
    for st in getattr(sym_idx, "structs", ()):
        if st.in_cfg_test:
            continue
        for f in st.fields:
            if f.name == field_name and "".join(f.ty.split()) == "usize":
                return True
    return False


def _has_prod_fn(sym_idx: object, fn_name: str) -> bool:
    return any(not fn.in_cfg_test and fn.name == fn_name for fn in getattr(sym_idx, "functions", ()))


def _rs_path_matches_scoped_crates(
    rel_posix: str,
    scoped_crates: Optional[Set[str]],
) -> bool:
    if scoped_crates is None:
        return True
    parts = pathlib.PurePosixPath(rel_posix).parts
    return any(part in scoped_crates for part in parts)


def _needs_unbounded_capacity_ast_check(raw_text: str) -> bool:
    if (
        "with_capacity" in raw_text
        or ".reserve(" in raw_text
        or ".reserve_exact(" in raw_text
        or "::reserve(" in raw_text
        or "::reserve_exact(" in raw_text
        or "type " in raw_text
    ):
        return True
    if "struct " not in raw_text:
        return False
    return "Vec<" in raw_text or any(
        col_ty in raw_text for col_ty in _ASSOCIATIVE_OR_QUEUE_TYPES
    )


def _check_unbounded_with_capacity_ast(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    scoped_crates: Optional[Set[str]] = None,
) -> None:
    """Run AST-level `unbounded_capacity` check across all workspace crates and collection types."""
    for root_name in RUST_WORKSPACE_ROOTS:
        root_dir = repo_root / root_name
        if not snapshot_is_dir(root_dir):
            continue
        for rs_path in snapshot_iter_rs_files(root_dir):
            if is_test_file_name(rs_path.name):
                continue
            rel_posix = snapshot_rel_posix(rs_path, repo_root)
            if "/tests/" in f"/{rel_posix}" or "/benches/" in f"/{rel_posix}":
                continue
            if not _rs_path_matches_scoped_crates(rel_posix, scoped_crates):
                continue
            crate_id = crate_id_for_rs_path(rs_path, repo_root)
            if is_structural_only_rs_file(rel_posix, crate_id):
                continue
            raw_text = snapshot_read_text(rs_path)
            if not _needs_unbounded_capacity_ast_check(raw_text):
                continue
            findings = audit_ast_checks_via_audit(
                raw_text,
                ("unbounded_capacity",),
                skip_cfg_test=True,
                repo_root=repo_root,
            )
            append_rust_parse_errors(
                findings,
                rel_posix,
                errors,
                prefix="bounded-security-maps lint (parse_error): ",
            )
            for finding in findings:
                kind = finding.get("kind")
                item_name = str(finding.get("item_name", ""))
                if kind == "unbounded_with_capacity" or (
                    kind == "unbounded_struct_collection"
                    and crate_id not in _STRUCT_FIELD_SKIP_CRATES
                    and (rel_posix, item_name) not in _STRUCT_FIELD_EXEMPT_FIXTURES
                ):
                    line_no = int(finding.get("line", 1))
                    detail = str(finding.get("detail", ""))
                    errors.append(f"{rel_posix}:{line_no}: {detail}")


def _check_level05_jwks_bounds(repo_root: pathlib.Path, errors: List[str]) -> None:
    jwks_path = repo_root / _L5_JWKS_REL
    if not snapshot_is_file(jwks_path):
        return
    raw_text = snapshot_read_text(jwks_path)
    prod_code = strip_comments_and_cfg_test(raw_text)
    if "MAX_JWKS_KEYS" not in prod_code:
        errors.append(
            f"{_L5_JWKS_REL}:1: bounded-security-maps lint: missing `MAX_JWKS_KEYS` default ceiling constant"
        )
    if "TooManyKeys" not in prod_code:
        errors.append(
            f"{_L5_JWKS_REL}:1: bounded-security-maps lint: missing `JwksError::TooManyKeys` fail-closed variant"
        )
    sym_idx = symbol_index_via_audit(raw_text)
    if not _has_prod_fn(sym_idx, "build_validated_jwks_map"):
        errors.append(
            f"{_L5_JWKS_REL}:1: bounded-security-maps lint: missing `build_validated_jwks_map` helper"
        )
    else:
        findings = audit_ast_checks_via_audit(raw_text, ("parity_and_bounds",), skip_cfg_test=True)
        append_rust_parse_errors(
            findings, _L5_JWKS_REL, errors, prefix="bounded-security-maps lint (parse_error): "
        )
        if any(f.get("kind") == "jwks_build_missing_ceiling" for f in findings):
            errors.append(
                f"{_L5_JWKS_REL}:1: bounded-security-maps lint: `build_validated_jwks_map` must check "
                "`entries.len() > max_keys` before calling `HashMap::with_capacity(entries.len())`"
            )


def _check_ex05_jwks_cache_bounds(repo_root: pathlib.Path, errors: List[str]) -> None:
    jwks_path = repo_root / _EX05_JWKS_REL
    if snapshot_is_file(jwks_path):
        raw_text = snapshot_read_text(jwks_path)
        sym_idx = symbol_index_via_audit(raw_text)
        prod_code = strip_comments_and_cfg_test(raw_text)
        if not _has_struct_usize_field(sym_idx, "max_keys"):
            errors.append(
                f"{_EX05_JWKS_REL}:1: bounded-security-maps lint: `JwksCache` must define `max_keys: usize` ceiling field"
            )
        if "CapacityExceeded" not in prod_code and "TooManyKeys" not in prod_code:
            errors.append(
                f"{_EX05_JWKS_REL}:1: bounded-security-maps lint: `JwksResolveError` must define "
                "`CapacityExceeded` or `TooManyKeys` fail-closed variant"
            )

    tests_path = repo_root / _EX05_JWKS_TESTS_REL
    if snapshot_is_file(tests_path):
        tests_text = snapshot_read_text(tests_path)
        has_cap_test = "try_with_max_keys" in tests_text and (
            "CapacityExceeded" in tests_text or "TooManyKeys" in tests_text
        )
        has_cooldown_test = "refresh_calls" in tests_text and "UnknownKeyId" in tests_text
        if not has_cap_test:
            errors.append(
                f"{_EX05_JWKS_TESTS_REL}:1: bounded-security-maps lint: `JwksCache` tests must verify "
                "`max_keys` enforcement via `try_with_max_keys` and `CapacityExceeded`/`TooManyKeys`"
            )
        if not has_cooldown_test:
            errors.append(
                f"{_EX05_JWKS_TESTS_REL}:1: bounded-security-maps lint: `JwksCache` tests must verify "
                "cooldown throttling (`refresh_calls` / `UnknownKeyId`)"
            )


def _check_level02_auth_and_incident_bounds(repo_root: pathlib.Path, errors: List[str]) -> None:
    auth_path = repo_root / _L2_AUTH_REL
    domain_path = repo_root / _L2_DOMAIN_REL
    if snapshot_is_file(auth_path):
        raw = snapshot_read_text(auth_path)
        sym_idx = symbol_index_via_audit(raw)
        if not _has_struct_usize_field(sym_idx, "max_identities"):
            errors.append(
                f"{_L2_AUTH_REL}:1: bounded-security-maps lint: `AuthStore` must define `max_identities: usize`"
            )
        if _has_prod_fn(sym_idx, "register"):
            findings = audit_ast_checks_via_audit(raw, ("parity_and_bounds",), skip_cfg_test=True)
            append_rust_parse_errors(
                findings, _L2_AUTH_REL, errors, prefix="bounded-security-maps lint (parse_error): "
            )
            if any(f.get("kind") == "bounded_fn_ceiling_missing" and f.get("item_name") == "register" for f in findings):
                errors.append(
                    f"{_L2_AUTH_REL}:1: bounded-security-maps lint: `AuthStore::register` must check "
                    "`self.identities.len() >= self.max_identities` before inserting"
                )
    if snapshot_is_file(domain_path):
        domain_code = strip_comments_and_cfg_test(snapshot_read_text(domain_path))
        if "CapacityExceeded" not in domain_code:
            errors.append(
                f"{_L2_DOMAIN_REL}:1: bounded-security-maps lint: `AuthError` must define `CapacityExceeded`"
            )

    incident_path = repo_root / _L2_INCIDENT_REL
    if snapshot_is_file(incident_path):
        raw = snapshot_read_text(incident_path)
        sym_idx = symbol_index_via_audit(raw)
        inc_code = strip_comments_and_cfg_test(raw)
        if not _has_struct_usize_field(sym_idx, "max_incidents"):
            errors.append(
                f"{_L2_INCIDENT_REL}:1: bounded-security-maps lint: `IncidentStore` must define `max_incidents: usize`"
            )
        if "CapacityExceeded" not in inc_code:
            errors.append(
                f"{_L2_INCIDENT_REL}:1: bounded-security-maps lint: `IncidentError` must define `CapacityExceeded`"
            )
        if _has_prod_fn(sym_idx, "insert"):
            findings = audit_ast_checks_via_audit(raw, ("parity_and_bounds",), skip_cfg_test=True)
            append_rust_parse_errors(
                findings,
                _L2_INCIDENT_REL,
                errors,
                prefix="bounded-security-maps lint (parse_error): ",
            )
            if any(f.get("kind") == "bounded_fn_ceiling_missing" and f.get("item_name") == "insert" for f in findings):
                errors.append(
                    f"{_L2_INCIDENT_REL}:1: bounded-security-maps lint: `IncidentStore::insert` must check "
                    "`self.rows.len() >= self.max_incidents` before inserting into `rows`/`active_ids`"
                )


def _check_level04_bft_detector_bounds(repo_root: pathlib.Path, errors: List[str]) -> None:
    bft_path = repo_root / _L4_BFT_TYPES_REL
    if snapshot_is_file(bft_path):
        raw = snapshot_read_text(bft_path)
        sym_idx = symbol_index_via_audit(raw)
        if not _has_struct_usize_field(sym_idx, "max_seen_votes"):
            errors.append(
                f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: `EquivocationDetector` must define `max_seen_votes: usize`"
            )
        if not _has_struct_usize_field(sym_idx, "max_evidences"):
            errors.append(
                f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: `EquivocationDetector` must define `max_evidences: usize`"
            )
        if not _has_prod_fn(sym_idx, "prune_before_view"):
            errors.append(
                f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: `EquivocationDetector` must define `prune_before_view`"
            )
        if not _has_prod_fn(sym_idx, "observe"):
            errors.append(
                f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: missing `EquivocationDetector::observe`"
            )
        else:
            bft_findings = audit_ast_checks_via_audit(raw, ("parity_and_bounds",), skip_cfg_test=True)
            append_rust_parse_errors(
                bft_findings,
                _L4_BFT_TYPES_REL,
                errors,
                prefix="bounded-security-maps lint (parse_error): ",
            )
            missing = {
                str(f.get("item_name", ""))
                for f in bft_findings
                if f.get("kind") == "bounded_fn_ceiling_missing"
            }
            if "observe_seen_votes" in missing:
                errors.append(
                    f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: `EquivocationDetector::observe` must check "
                    "`self.seen_votes.len() >= self.max_seen_votes` before inserting"
                )
            if "observe_evidences" in missing:
                errors.append(
                    f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: `EquivocationDetector::observe` must check "
                    "`self.evidences.len() >= self.max_evidences` before pushing evidence"
                )
            if "observe_max_nodes" in missing:
                errors.append(
                    f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: `EquivocationDetector::observe` must bound "
                    "`flagged_byzantine` against `SignerSet::MAX_NODES`"
                )

    replica_path = repo_root / _L4_BFT_REPLICA_REL
    if snapshot_is_file(replica_path):
        raw = snapshot_read_text(replica_path)
        sym_idx = symbol_index_via_audit(raw)
        if not _has_struct_usize_field(sym_idx, "max_voted_in"):
            errors.append(
                f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: `BftReplica` must define `max_voted_in: usize`"
            )
        if not _has_struct_usize_field(sym_idx, "max_committed"):
            errors.append(
                f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: `BftReplica` must define `max_committed: usize`"
            )
        if not _has_prod_fn(sym_idx, "prune_before_view"):
            errors.append(
                f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: `BftReplica` must define `prune_before_view`"
            )
        rep_findings = audit_ast_checks_via_audit(raw, ("parity_and_bounds",), skip_cfg_test=True)
        append_rust_parse_errors(
            rep_findings,
            _L4_BFT_REPLICA_REL,
            errors,
            prefix="bounded-security-maps lint (parse_error): ",
        )
        missing = {
            str(f.get("item_name", ""))
            for f in rep_findings
            if f.get("kind") == "bounded_fn_ceiling_missing"
        }
        for fn_name in ("vote_prepare", "vote_commit"):
            if not _has_prod_fn(sym_idx, fn_name):
                errors.append(
                    f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: missing `BftReplica::{fn_name}`"
                )
            elif fn_name in missing:
                errors.append(
                    f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: `BftReplica::{fn_name}` must check "
                    "`self.voted_in.len() >= self.max_voted_in` before inserting into `voted_in`"
                )
        if not _has_prod_fn(sym_idx, "observe_commit_qc"):
            errors.append(
                f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: missing `BftReplica::observe_commit_qc`"
            )
        elif "observe_commit_qc" in missing:
            errors.append(
                f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: `BftReplica::observe_commit_qc` must check "
                "`self.committed.len() >= self.max_committed` before inserting into `committed`"
            )

    async_path = repo_root / _L4_ASYNC_INTERNALS_REL
    if snapshot_is_file(async_path):
        raw = snapshot_read_text(async_path)
        findings = audit_ast_checks_via_audit(raw, ("parity_and_bounds",), skip_cfg_test=True)
        append_rust_parse_errors(
            findings,
            _L4_ASYNC_INTERNALS_REL,
            errors,
            prefix="bounded-security-maps lint (parse_error): ",
        )
        if any(f.get("kind") == "unbounded_mpsc_channel" for f in findings):
            errors.append(
                f"{_L4_ASYNC_INTERNALS_REL}:1: bounded-security-maps lint: unbounded `mpsc::channel()` "
                "is forbidden in `async_internals.rs`; use bounded `sync_channel(1)` + `try_send(())` "
                "or `thread::park`/`unpark`"
            )


def _check_level20_warp_policy_bounds(repo_root: pathlib.Path, errors: List[str]) -> None:
    warp_path = repo_root / _L20_WARP_REL
    if not snapshot_is_file(warp_path):
        return
    raw = snapshot_read_text(warp_path)
    warp_code = strip_comments_and_cfg_test(raw)
    sym_idx = symbol_index_via_audit(raw)
    if "MAX_SPLIT_CIDRS" not in warp_code:
        errors.append(
            f"{_L20_WARP_REL}:1: bounded-security-maps lint: missing `MAX_SPLIT_CIDRS` ceiling constant"
        )
    if "TooManySplitCidrs" not in warp_code:
        errors.append(
            f"{_L20_WARP_REL}:1: bounded-security-maps lint: missing `TlsTunnelError::TooManySplitCidrs` variant"
        )
    if not _has_prod_fn(sym_idx, "try_new"):
        errors.append(
            f"{_L20_WARP_REL}:1: bounded-security-maps lint: `WarpEncapsulationPolicy` must provide fallible `try_new`"
        )
    if not _has_prod_fn(sym_idx, "try_from_cidrs"):
        errors.append(
            f"{_L20_WARP_REL}:1: bounded-security-maps lint: `Ipv4CidrSet` must define fallible `try_from_cidrs`"
        )
        return
    findings = audit_ast_checks_via_audit(raw, ("parity_and_bounds",), skip_cfg_test=True)
    append_rust_parse_errors(
        findings, _L20_WARP_REL, errors, prefix="bounded-security-maps lint (parse_error): "
    )
    if any(f.get("kind") == "bounded_fn_ceiling_missing" and f.get("item_name") == "try_from_cidrs" for f in findings):
        errors.append(
            f"{_L20_WARP_REL}:1: bounded-security-maps lint: `Ipv4CidrSet::try_from_cidrs` must check "
            "`cidrs.len() > max_cidrs` before allocating `HashSet` buckets"
        )


def verify_bounded_security_maps_guard(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    scoped_crates: Optional[Set[str]] = None,
) -> None:
    """Enforce fail-closed capacity bounds across workspace crates and security maps."""
    _check_unbounded_with_capacity_ast(repo_root, errors, scoped_crates=scoped_crates)
    if scoped_crates is None or "level-05-web-db" in scoped_crates:
        _check_level05_jwks_bounds(repo_root, errors)
    if scoped_crates is None or "ex-05-web-db" in scoped_crates:
        _check_ex05_jwks_cache_bounds(repo_root, errors)
    if scoped_crates is None or "level-02-auth-fsm" in scoped_crates:
        _check_level02_auth_and_incident_bounds(repo_root, errors)
    if scoped_crates is None or "level-04-tokio" in scoped_crates:
        _check_level04_bft_detector_bounds(repo_root, errors)
    if scoped_crates is None or "level-20-network-edge" in scoped_crates:
        _check_level20_warp_policy_bounds(repo_root, errors)
