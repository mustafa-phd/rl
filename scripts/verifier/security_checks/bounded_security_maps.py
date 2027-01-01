"""Anti-regression verifier guard for fail-closed bounded security maps across Levels 2 and 5:
1. `examples/level-05-web-db/src/auth/jwks.rs` (and `auth/`): require `MAX_JWKS_KEYS`,
   `JwksError::TooManyKeys`, and a preceding length ceiling check before `HashMap::with_capacity(<ident>.len())`.
2. `exercises/ex-05-web-db/src/auth_tokens_jwks.rs` (+ tests): require `max_keys: usize` on `JwksCache`,
   `CapacityExceeded`/`TooManyKeys` on `JwksResolveError`, and unit tests covering both cooldown throttling
   and `max_keys` enforcement.
3. `examples/level-02-auth-fsm/src/{auth.rs,domain.rs,incident.rs}`: require `max_identities: usize` +
   `AuthError::CapacityExceeded` checked before insert in `AuthStore::register`, and `max_incidents: usize` +
   `IncidentError::CapacityExceeded` checked before insert in `IncidentStore::insert`.
"""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Set

from verifier.core.path_helpers import is_test_file_name
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    crate_id_for_rs_path,
    extract_fn_body,
    is_structural_only_rs_file,
)
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .rust_scan_utils import strip_comments_and_cfg_test

__all__ = ("verify_bounded_security_maps_guard",)

_L5_JWKS_REL = "examples/level-05-web-db/src/auth/jwks.rs"
_L5_AUTH_DIR_REL = "examples/level-05-web-db/src/auth"
_EX05_JWKS_REL = "exercises/ex-05-web-db/src/auth_tokens_jwks.rs"
_EX05_JWKS_TESTS_REL = "exercises/ex-05-web-db/src/auth_tokens_jwks_tests.rs"
_L2_AUTH_REL = "examples/level-02-auth-fsm/src/auth.rs"
_L2_DOMAIN_REL = "examples/level-02-auth-fsm/src/domain.rs"
_L2_INCIDENT_REL = "examples/level-02-auth-fsm/src/incident.rs"
_L4_BFT_TYPES_REL = "examples/level-04-tokio/src/bft_dst/types.rs"
_L4_BFT_REPLICA_REL = "examples/level-04-tokio/src/bft_dst/replica.rs"
_L4_ASYNC_INTERNALS_REL = "examples/level-04-tokio/src/async_internals.rs"
_L20_WARP_REL = "examples/level-20-network-edge/src/tls_pqc_tunnels.rs"

_UNTRUSTED_WITH_CAPACITY_RE = re.compile(
    r"\bHashMap::with_capacity\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\.len\s*\(\s*\)\s*\)"
)
_MAX_KEYS_FIELD_RE = re.compile(r"\bmax_keys\s*:\s*usize\b")
_MAX_IDENTITIES_FIELD_RE = re.compile(r"\bmax_identities\s*:\s*usize\b")
_MAX_INCIDENTS_FIELD_RE = re.compile(r"\bmax_incidents\s*:\s*usize\b")
_MAX_SEEN_VOTES_FIELD_RE = re.compile(r"\bmax_seen_votes\s*:\s*usize\b")
_MAX_EVIDENCES_FIELD_RE = re.compile(r"\bmax_evidences\s*:\s*usize\b")
_MAX_VOTED_IN_FIELD_RE = re.compile(r"\bmax_voted_in\s*:\s*usize\b")
_MAX_COMMITTED_FIELD_RE = re.compile(r"\bmax_committed\s*:\s*usize\b")
_CAPACITY_VARIANT_RE = re.compile(r"\b(?:CapacityExceeded|TooManyKeys)\b")
_JWKS_CEILING_CHECK_RE = re.compile(r"\bentries\.len\s*\(\s*\)\s*>\s*(?:max_keys|MAX_JWKS_KEYS)\b")
_AUTH_CEILING_CHECK_RE = re.compile(
    r"\bself\.identities\.len\s*\(\s*\)\s*>=\s*self\.max_identities\b"
)
_INCIDENT_CEILING_CHECK_RE = re.compile(
    r"\bself\.rows\.len\s*\(\s*\)\s*>=\s*self\.max_incidents\b"
)
_BFT_SEEN_CEILING_RE = re.compile(
    r"\bself\.seen_votes\.len\s*\(\s*\)\s*>=\s*self\.max_seen_votes\b"
)
_BFT_EVID_CEILING_RE = re.compile(
    r"\bself\.evidences\.len\s*\(\s*\)\s*>=\s*self\.max_evidences\b"
)
_BFT_VOTED_CEILING_RE = re.compile(
    r"\bself\.voted_in\.len\s*\(\s*\)\s*>=\s*self\.max_voted_in\b"
)
_BFT_COMMITTED_CEILING_RE = re.compile(
    r"\bself\.committed\.len\s*\(\s*\)\s*>=\s*self\.max_committed\b"
)
_UNBOUNDED_MPSC_CHANNEL_RE = re.compile(
    r"\b(?:std::sync::mpsc|std_mpsc|mpsc)::channel\s*(?:::<[^>]*>)?\s*\(\s*\)"
)
_WARP_CIDR_CEILING_RE = re.compile(r"\bcidrs\.len\s*\(\s*\)\s*>\s*(?:max_cidrs|MAX_SPLIT_CIDRS)\b")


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
        # Pre-existing deterministic simulation testing (DST) harnesses in examples/
        ("examples/level-04-tokio/src/raft_dst/cluster.rs", "SimCluster"),
        ("examples/level-04-tokio/src/raft_dst/node.rs", "RaftNode"),
        # Pre-existing startup/admin policy & topology builders in examples/
        ("examples/graphql-guard-primitives/src/authz.rs", "FieldAuthzPolicy"),
        ("examples/level-20-network-edge/src/http_edge.rs", "L7LoadBalancer"),
        ("examples/level-20-network-edge/src/zero_trust_security/gateway.rs", "OutboundGateway"),
        # Deterministic in-memory mock stream fixture used to feed test chunks
        ("exercises/ex-04-atomics/src/async_locks.rs", "ChunkedStream"),
    }
)


def _rs_path_matches_scoped_crates(
    rel_posix: str,
    scoped_crates: Optional[Set[str]],
) -> bool:
    if scoped_crates is None:
        return True
    parts = pathlib.PurePosixPath(rel_posix).parts
    return any(part in scoped_crates for part in parts)


def _needs_unbounded_capacity_ast_check(raw_text: str) -> bool:
    if "with_capacity" in raw_text:
        return True
    return "struct " in raw_text and any(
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
    if snapshot_is_file(jwks_path):
        prod_code = strip_comments_and_cfg_test(snapshot_read_text(jwks_path))
        if "MAX_JWKS_KEYS" not in prod_code:
            errors.append(
                f"{_L5_JWKS_REL}:1: bounded-security-maps lint: missing `MAX_JWKS_KEYS` default ceiling constant"
            )
        if "TooManyKeys" not in prod_code:
            errors.append(
                f"{_L5_JWKS_REL}:1: bounded-security-maps lint: missing `JwksError::TooManyKeys` fail-closed variant"
            )
        fn_body = extract_fn_body(prod_code, "build_validated_jwks_map", already_masked=True)
        if fn_body is None:
            errors.append(
                f"{_L5_JWKS_REL}:1: bounded-security-maps lint: missing `build_validated_jwks_map` helper"
            )
        else:
            cap_match = _UNTRUSTED_WITH_CAPACITY_RE.search(fn_body)
            ceil_match = _JWKS_CEILING_CHECK_RE.search(fn_body)
            if ceil_match is None or (cap_match is not None and ceil_match.start() > cap_match.start()):
                errors.append(
                    f"{_L5_JWKS_REL}:1: bounded-security-maps lint: `build_validated_jwks_map` must check "
                    "`entries.len() > max_keys` before calling `HashMap::with_capacity(entries.len())`"
                )


def _check_ex05_jwks_cache_bounds(repo_root: pathlib.Path, errors: List[str]) -> None:
    jwks_path = repo_root / _EX05_JWKS_REL
    if snapshot_is_file(jwks_path):
        prod_code = strip_comments_and_cfg_test(snapshot_read_text(jwks_path))
        if _MAX_KEYS_FIELD_RE.search(prod_code) is None:
            errors.append(
                f"{_EX05_JWKS_REL}:1: bounded-security-maps lint: `JwksCache` must define `max_keys: usize` ceiling field"
            )
        if _CAPACITY_VARIANT_RE.search(prod_code) is None:
            errors.append(
                f"{_EX05_JWKS_REL}:1: bounded-security-maps lint: `JwksResolveError` must define "
                "`CapacityExceeded` or `TooManyKeys` fail-closed variant"
            )

    tests_path = repo_root / _EX05_JWKS_TESTS_REL
    if snapshot_is_file(tests_path):
        tests_text = snapshot_read_text(tests_path)
        has_cap_test = (
            "try_with_max_keys" in tests_text
            and _CAPACITY_VARIANT_RE.search(tests_text) is not None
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
        auth_code = strip_comments_and_cfg_test(snapshot_read_text(auth_path))
        if _MAX_IDENTITIES_FIELD_RE.search(auth_code) is None:
            errors.append(
                f"{_L2_AUTH_REL}:1: bounded-security-maps lint: `AuthStore` must define `max_identities: usize`"
            )
        reg_body = extract_fn_body(auth_code, "register", already_masked=True)
        if reg_body is not None:
            ceil_m = _AUTH_CEILING_CHECK_RE.search(reg_body)
            ins_idx = reg_body.find(".insert(")
            if ceil_m is None or (ins_idx != -1 and ceil_m.start() > ins_idx):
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
        inc_code = strip_comments_and_cfg_test(snapshot_read_text(incident_path))
        if _MAX_INCIDENTS_FIELD_RE.search(inc_code) is None:
            errors.append(
                f"{_L2_INCIDENT_REL}:1: bounded-security-maps lint: `IncidentStore` must define `max_incidents: usize`"
            )
        if "CapacityExceeded" not in inc_code:
            errors.append(
                f"{_L2_INCIDENT_REL}:1: bounded-security-maps lint: `IncidentError` must define `CapacityExceeded`"
            )
        ins_body = extract_fn_body(inc_code, "insert", already_masked=True)
        if ins_body is not None:
            ceil_m = _INCIDENT_CEILING_CHECK_RE.search(ins_body)
            ins_idx = ins_body.find(".insert(")
            if ceil_m is None or (ins_idx != -1 and ceil_m.start() > ins_idx):
                errors.append(
                    f"{_L2_INCIDENT_REL}:1: bounded-security-maps lint: `IncidentStore::insert` must check "
                    "`self.rows.len() >= self.max_incidents` before inserting into `rows`/`active_ids`"
                )


def _check_level04_bft_detector_bounds(repo_root: pathlib.Path, errors: List[str]) -> None:
    bft_path = repo_root / _L4_BFT_TYPES_REL
    if snapshot_is_file(bft_path):
        bft_code = strip_comments_and_cfg_test(snapshot_read_text(bft_path))
        if _MAX_SEEN_VOTES_FIELD_RE.search(bft_code) is None:
            errors.append(
                f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: `EquivocationDetector` must define `max_seen_votes: usize`"
            )
        if _MAX_EVIDENCES_FIELD_RE.search(bft_code) is None:
            errors.append(
                f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: `EquivocationDetector` must define `max_evidences: usize`"
            )
        if "fn prune_before_view" not in bft_code:
            errors.append(
                f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: `EquivocationDetector` must define `prune_before_view`"
            )
        obs_body = extract_fn_body(bft_code, "observe", already_masked=True)
        if obs_body is None:
            errors.append(
                f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: missing `EquivocationDetector::observe`"
            )
        else:
            seen_m = _BFT_SEEN_CEILING_RE.search(obs_body)
            seen_ins = obs_body.find("self.seen_votes.insert(")
            if seen_m is None or (seen_ins != -1 and seen_m.start() > seen_ins):
                errors.append(
                    f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: `EquivocationDetector::observe` must check "
                    "`self.seen_votes.len() >= self.max_seen_votes` before inserting"
                )
            evid_m = _BFT_EVID_CEILING_RE.search(obs_body)
            evid_push = obs_body.find("self.evidences.push(")
            if evid_m is None or (evid_push != -1 and evid_m.start() > evid_push):
                errors.append(
                    f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: `EquivocationDetector::observe` must check "
                    "`self.evidences.len() >= self.max_evidences` before pushing evidence"
                )
            if "SignerSet::MAX_NODES" not in obs_body:
                errors.append(
                    f"{_L4_BFT_TYPES_REL}:1: bounded-security-maps lint: `EquivocationDetector::observe` must bound "
                    "`flagged_byzantine` against `SignerSet::MAX_NODES`"
                )

    replica_path = repo_root / _L4_BFT_REPLICA_REL
    if snapshot_is_file(replica_path):
        rep_code = strip_comments_and_cfg_test(snapshot_read_text(replica_path))
        if _MAX_VOTED_IN_FIELD_RE.search(rep_code) is None:
            errors.append(
                f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: `BftReplica` must define `max_voted_in: usize`"
            )
        if _MAX_COMMITTED_FIELD_RE.search(rep_code) is None:
            errors.append(
                f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: `BftReplica` must define `max_committed: usize`"
            )
        if "fn prune_before_view" not in rep_code:
            errors.append(
                f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: `BftReplica` must define `prune_before_view`"
            )
        for fn_name in ("vote_prepare", "vote_commit"):
            fn_body = extract_fn_body(rep_code, fn_name, already_masked=True)
            if fn_body is None:
                errors.append(
                    f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: missing `BftReplica::{fn_name}`"
                )
                continue
            voted_m = _BFT_VOTED_CEILING_RE.search(fn_body)
            voted_ins = fn_body.find("self.voted_in.insert(")
            if voted_m is None or (voted_ins != -1 and voted_m.start() > voted_ins):
                errors.append(
                    f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: `BftReplica::{fn_name}` must check "
                    "`self.voted_in.len() >= self.max_voted_in` before inserting into `voted_in`"
                )
        obs_commit = extract_fn_body(rep_code, "observe_commit_qc", already_masked=True)
        if obs_commit is None:
            errors.append(
                f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: missing `BftReplica::observe_commit_qc`"
            )
        else:
            comm_m = _BFT_COMMITTED_CEILING_RE.search(obs_commit)
            comm_ins = obs_commit.find("self.committed.insert(")
            if comm_m is None or (comm_ins != -1 and comm_m.start() > comm_ins):
                errors.append(
                    f"{_L4_BFT_REPLICA_REL}:1: bounded-security-maps lint: `BftReplica::observe_commit_qc` must check "
                    "`self.committed.len() >= self.max_committed` before inserting into `committed`"
                )

    async_path = repo_root / _L4_ASYNC_INTERNALS_REL
    if snapshot_is_file(async_path):
        async_code = strip_comments_and_cfg_test(snapshot_read_text(async_path))
        if _UNBOUNDED_MPSC_CHANNEL_RE.search(async_code) is not None:
            errors.append(
                f"{_L4_ASYNC_INTERNALS_REL}:1: bounded-security-maps lint: unbounded `mpsc::channel()` "
                "is forbidden in `async_internals.rs`; use bounded `sync_channel(1)` + `try_send(())` "
                "or `thread::park`/`unpark`"
            )


def _check_level20_warp_policy_bounds(repo_root: pathlib.Path, errors: List[str]) -> None:
    warp_path = repo_root / _L20_WARP_REL
    if not snapshot_is_file(warp_path):
        return
    warp_code = strip_comments_and_cfg_test(snapshot_read_text(warp_path))
    if "MAX_SPLIT_CIDRS" not in warp_code:
        errors.append(
            f"{_L20_WARP_REL}:1: bounded-security-maps lint: missing `MAX_SPLIT_CIDRS` ceiling constant"
        )
    if "TooManySplitCidrs" not in warp_code:
        errors.append(
            f"{_L20_WARP_REL}:1: bounded-security-maps lint: missing `TlsTunnelError::TooManySplitCidrs` variant"
        )
    if "fn try_new(" not in warp_code:
        errors.append(
            f"{_L20_WARP_REL}:1: bounded-security-maps lint: `WarpEncapsulationPolicy` must provide fallible `try_new`"
        )
    cidr_body = extract_fn_body(warp_code, "try_from_cidrs", already_masked=True)
    if cidr_body is None:
        errors.append(
            f"{_L20_WARP_REL}:1: bounded-security-maps lint: `Ipv4CidrSet` must define fallible `try_from_cidrs`"
        )
        return
    ceil_m = _WARP_CIDR_CEILING_RE.search(cidr_body)
    alloc_idx = cidr_body.find("HashSet::new()")
    if ceil_m is None or (alloc_idx != -1 and ceil_m.start() > alloc_idx):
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
