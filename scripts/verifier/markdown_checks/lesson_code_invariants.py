"""AST-backed Lesson-Code Invariant Manifest and crate-to-lesson parity verifier.

Binds companion Rust modules under `examples/` and `capstones/` to their owning
teaching lessons using `ex-guard-audit`'s cached `syn 2` AST (`get_rust_symbol_index`
via `rust_public_api_ast`), verifying that:
1. Every crate under `examples/` and `capstones/` registers an explicit lesson
   owner or internal/test-harness exemption in `CRATE_LESSON_OWNERSHIP_MANIFEST`.
2. Every non-auxiliary public type, fallible constructor, inherent method, and
   public constant extracted from a mapped Rust module appears in its owning
   lesson prose or snippets.
3. Tracked code symbols exist in their reference files and stale removed symbols
   or forbidden claims are rejected.
"""

from __future__ import annotations

import dataclasses
import pathlib
import re
from typing import Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from verifier.snapshot import (
    get_parsed_markdown_view,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_manifests,
    snapshot_read_text,
    snapshot_rel_posix,
)
from verifier.snapshot_helpers import ParsedMarkdownDoc

from .crate_lesson_manifest import (
    CRATE_LESSON_OWNERSHIP_MANIFEST,
    CRATE_OWNERSHIP_BY_REL,
    CrateOwnershipEntry,
)
from .rust_public_api_ast import extract_file_public_api


@dataclasses.dataclass(frozen=True, slots=True)
class LessonCodeInvariant:
    """Declarative AST-backed binding between a companion Rust module and its owning lesson."""

    invariant_id: str
    lesson_rel: str
    reference_rel: str
    required_code_symbols: Tuple[str, ...] = ()
    required_lesson_terms: Tuple[str, ...] = ()
    forbidden_lesson_phrases: Tuple[Tuple[str, str], ...] = ()
    forbidden_any_phrases: Tuple[Tuple[str, str], ...] = ()
    enforce_ast_public_types: bool = False
    enforce_ast_fallible_constructors: bool = False
    enforce_ast_public_methods: bool = False
    enforce_ast_public_consts: bool = False
    auxiliary_symbols: FrozenSet[str] = frozenset()


LESSON_CODE_INVARIANTS: Tuple[LessonCodeInvariant, ...] = (
    # --- Existing complexity & policy invariants ---
    LessonCodeInvariant(
        invariant_id="nat-partitioned-ttl-stores",
        lesson_rel="level-20-network-edge-and-protocols/01-ip-link-and-addressing.md",
        reference_rel="examples/level-20-network-edge/src/ip_link/nat.rs",
        required_code_symbols=(
            "NatTable",
            "by_internal_tcp",
            "by_internal_udp",
            "by_external",
            "prune_expired_with",
        ),
        required_lesson_terms=(
            "by_internal_tcp",
            "by_internal_udp",
            "BoundedTtlStore",
            "prune_expired_with",
        ),
        forbidden_lesson_phrases=(
            (
                "بزمن خطي محصور",
                "NAT/DHCP reference stores use O(1) partitioned lookups rather than linear scans",
            ),
        ),
    ),
    LessonCodeInvariant(
        invariant_id="dhcp-partitioned-pools",
        lesson_rel="level-20-network-edge-and-protocols/01-ip-link-and-addressing.md",
        reference_rel="examples/level-20-network-edge/src/ip_link.rs",
        required_code_symbols=(
            "DhcpLeaseTable",
            "free_v4",
            "free_v6",
            "leases_v4",
            "leases_v6",
        ),
        required_lesson_terms=(
            "free_v4",
            "free_v6",
            "leases_v4",
            "leases_v6",
        ),
    ),
    LessonCodeInvariant(
        invariant_id="bft-view-first-split-off-pruning",
        lesson_rel="level-04-concurrency-and-tokio/06-distributed-consensus-and-dst.md",
        reference_rel="examples/level-04-tokio/src/bft_dst/types.rs",
        required_code_symbols=(
            "EquivocationDetector",
            "seen_votes",
            "prune_before_view",
            "split_off",
        ),
        required_lesson_terms=(
            "seen_votes",
            "(View, ReplicaId, Phase)",
            "split_off",
            "O(log N + K)",
            "prune_before_view",
        ),
    ),
    LessonCodeInvariant(
        invariant_id="mqtt-qos-horizon-guarded-pruning",
        lesson_rel="level-20-network-edge-and-protocols/07-rpc-grpc-xmlrpc-and-mqtt.md",
        reference_rel="examples/level-20-network-edge/src/rpc_mqtt.rs",
        required_code_symbols=(
            "MqttQosTracker",
            "prune_expired",
            "try_observe_with_horizon",
            "try_deadline",
        ),
        required_lesson_terms=(
            "try_observe_with_horizon",
            "try_deadline",
            "MonotonicWatermark",
            "prune_expired",
        ),
    ),
    LessonCodeInvariant(
        invariant_id="level05-jwt-unified-header-policy",
        lesson_rel="level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
        reference_rel="examples/token-primitives/src/jwt/policy.rs",
        required_code_symbols=(
            "MAX_VALIDATED_TYP_LEN",
            "validate_pinned_kid",
            "validate_jwt_header_for_policy",
        ),
        required_lesson_terms=(
            "jwt/policy.rs",
            "MAX_VALIDATED_TYP_LEN",
            "validate_pinned_kid",
            "validate_jwt_header_for_policy",
        ),
    ),
    LessonCodeInvariant(
        invariant_id="level09-jwt-unified-header-policy",
        lesson_rel="level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
        reference_rel="examples/token-primitives/src/jwt/policy.rs",
        required_code_symbols=(
            "MAX_VALIDATED_TYP_LEN",
            "validate_pinned_kid",
            "validate_jwt_header_for_policy",
        ),
        required_lesson_terms=(
            "jwt/policy.rs",
            "MAX_VALIDATED_TYP_LEN",
            "validate_pinned_kid",
            "validate_jwt_header_for_policy",
        ),
    ),
    # --- AST-backed crate-to-lesson parity bindings for the 8 drifted modules ---
    LessonCodeInvariant(
        invariant_id="level07-tagged-ptr-fallible-api",
        lesson_rel="level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md",
        reference_rel="examples/level-07-unsafe-miri/src/tagged_ptr.rs",
        required_lesson_terms=(
            "TaggedPtr::try_new",
            "try_with_tag",
            "TaggedRef::try_from_ref",
        ),
        enforce_ast_public_types=True,
        enforce_ast_fallible_constructors=True,
        enforce_ast_public_methods=True,
        auxiliary_symbols=frozenset({"as_ref", "untagged_ptr"}),
    ),
    LessonCodeInvariant(
        invariant_id="level20-grpc-envelope-bounded-payload",
        lesson_rel="level-20-network-edge-and-protocols/07-rpc-grpc-xmlrpc-and-mqtt.md",
        reference_rel="examples/level-20-network-edge/src/rpc_mqtt/grpc.rs",
        required_lesson_terms=(
            "GrpcEnvelope::try_new_with_max_payload",
            "MAX_GRPC_PAYLOAD_BYTES",
        ),
        enforce_ast_public_types=True,
        enforce_ast_fallible_constructors=True,
        enforce_ast_public_consts=True,
    ),
    LessonCodeInvariant(
        invariant_id="level05-graphql-authz-bounded-rules",
        lesson_rel="level-05-web-and-databases/01c-graphql-in-rust-and-security.md",
        reference_rel="examples/graphql-guard-primitives/src/authz.rs",
        required_lesson_terms=(
            "DEFAULT_MAX_AUTHZ_RULES",
            "with_max_rules",
            "try_register",
        ),
        enforce_ast_public_consts=True,
        enforce_ast_public_methods=True,
        auxiliary_symbols=frozenset(
            {
                "actor_id",
                "anonymous",
                "authenticate",
                "authenticate_at",
                "authorize_field",
                "has_scope",
                "is_admin",
                "is_empty",
                "len",
                "max_rules",
                "new",
                "owns_resource",
                "register",
                "role",
                "scopes",
            }
        ),
    ),
    LessonCodeInvariant(
        invariant_id="level06-remember-me-bounded-limits",
        lesson_rel="level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md",
        reference_rel="examples/level-06-web-security/src/modern_auth/remember_me.rs",
        required_lesson_terms=(
            "try_with_capacity",
            "try_with_limits",
            "max_sessions_per_user",
        ),
        enforce_ast_public_types=True,
        enforce_ast_fallible_constructors=True,
        enforce_ast_public_methods=True,
        auxiliary_symbols=frozenset(
            {
                "RememberMeError",
                "active_sessions_for_user",
                "active_sessions_for_user_at",
                "issue",
                "issue_at",
                "max_indexed_users",
                "prune_expired",
                "revoke_all_for_user",
                "verify_and_rotate",
                "verify_and_rotate_at",
            }
        ),
    ),
    LessonCodeInvariant(
        invariant_id="level05-api-keys-horizon-and-counter",
        lesson_rel="level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md",
        reference_rel="examples/ttl-store/src/clock.rs",
        required_code_symbols=(
            "CheckedMonotonicCounter",
            "try_stage_with_horizon",
            "try_commit_with_horizon",
        ),
        required_lesson_terms=(
            "try_stage_with_horizon",
            "try_commit_with_horizon",
            "CheckedMonotonicCounter",
        ),
        enforce_ast_public_types=True,
        enforce_ast_public_methods=True,
        auxiliary_symbols=frozenset(
            {
                "AtomicMonotonicWatermark",
                "Clock",
                "ClockError",
                "FailingClock",
                "FixedClock",
                "MonotonicWatermark",
                "PendingAtomicWatermarkGuard",
                "PendingWatermarkGuard",
                "SystemClock",
                "TickClock",
                "advance",
                "before_unix_epoch",
                "commit",
                "current",
                "effective_now",
                "new",
                "now",
                "observe",
                "set",
                "stage",
                "try_deadline",
                "try_expires_at_unix",
                "try_next",
                "try_observe_with_horizon",
                "try_observe_with_ttl",
                "unavailable",
                "with_initial",
            }
        ),
    ),
    LessonCodeInvariant(
        invariant_id="level05-api-keys-store-horizon-integration",
        lesson_rel="level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md",
        reference_rel="examples/level-05-web-db/src/api_keys.rs",
        required_code_symbols=(
            "ApiKeyStore",
            "try_stage_with_horizon",
            "try_commit_with_horizon",
        ),
        required_lesson_terms=(
            "try_stage_with_horizon",
            "try_commit_with_horizon",
        ),
        enforce_ast_fallible_constructors=True,
        auxiliary_symbols=frozenset({"parse", "try_with_capacity"}),
    ),
    LessonCodeInvariant(
        invariant_id="level04-bft-unconditional-justify-qc",
        lesson_rel="level-04-concurrency-and-tokio/06-distributed-consensus-and-dst.md",
        reference_rel="examples/level-04-tokio/src/bft_dst/replica.rs",
        required_code_symbols=(
            "vote_prepare",
            "justify_qc",
            "matches_cluster",
        ),
        required_lesson_terms=(
            "justify_qc",
            "vote_prepare",
            "matches_cluster",
        ),
        enforce_ast_public_methods=True,
        auxiliary_symbols=frozenset(
            {
                "as_slice",
                "behavior",
                "committed",
                "committed_len",
                "id",
                "locked_qc",
                "max_committed",
                "max_voted_in",
                "new",
                "node_count",
                "observe_commit_qc",
                "prune_before_view",
                "quorum_size",
                "try_new",
                "try_new_with_limits",
                "try_push",
                "vote_commit",
                "voted_in_len",
            }
        ),
    ),
    LessonCodeInvariant(
        invariant_id="level05-mini-cms-bounded-hooks",
        lesson_rel="level-05-web-and-databases/04-templates-uploads-and-sessions.md",
        reference_rel="capstones/mini-cms-core/src/hooks.rs",
        required_lesson_terms=(
            "with_max_hooks",
            "try_register",
        ),
        enforce_ast_public_types=True,
        enforce_ast_public_methods=True,
        auxiliary_symbols=frozenset(
            {
                "ForbiddenTermHook",
                "HookError",
                "PublishHookContext",
                "is_empty",
                "len",
                "max_hooks",
                "new",
                "register",
                "run_after_publish",
                "run_before_publish",
            }
        ),
    ),
    LessonCodeInvariant(
        invariant_id="level12-capstone-owned-box-frameslot",
        lesson_rel="level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md",
        reference_rel="examples/level-12-verification/src/slot_pool.rs",
        required_code_symbols=(
            "SlotPool",
            "FrameSlot",
            "FrameLease",
        ),
        required_lesson_terms=(
            "SlotPool",
            "FrameSlot",
            "FrameLease",
            "Box<FrameSlot>",
        ),
        forbidden_any_phrases=(
            (
                "pool.slab",
                "SlotPool now uses owned `Box<FrameSlot>` handles in `free_slots` rather than a `pool.slab` array",
            ),
        ),
        enforce_ast_public_types=True,
    ),
)


def _index_invariants_by_lesson(
    manifest: Sequence[LessonCodeInvariant],
) -> Dict[str, Tuple[LessonCodeInvariant, ...]]:
    grouped: Dict[str, List[LessonCodeInvariant]] = {}
    for entry in manifest:
        grouped.setdefault(entry.lesson_rel, []).append(entry)
    return {k: tuple(v) for k, v in grouped.items()}


_DEFAULT_INVARIANTS_BY_LESSON: Dict[str, Tuple[LessonCodeInvariant, ...]] = (
    _index_invariants_by_lesson(LESSON_CODE_INVARIANTS)
)


def _contains_rust_symbol(source: str, symbol: str) -> bool:
    return bool(re.search(rf"\b{re.escape(symbol)}\b", source))


def _check_ast_public_api_parity(
    entry: LessonCodeInvariant,
    ref_path: pathlib.Path,
    full_text: str,
    errors: List[str],
) -> None:
    if not (
        entry.enforce_ast_public_types
        or entry.enforce_ast_fallible_constructors
        or entry.enforce_ast_public_methods
        or entry.enforce_ast_public_consts
    ):
        return
    surface = extract_file_public_api(ref_path)
    required_by_sym: Dict[str, str] = {}
    if entry.enforce_ast_public_types:
        for sym in surface.types:
            required_by_sym.setdefault(sym, "public type")
    if entry.enforce_ast_public_consts:
        for sym in surface.consts:
            required_by_sym.setdefault(sym, "public constant")
    if entry.enforce_ast_fallible_constructors:
        for sym in surface.fallible_constructors:
            required_by_sym[sym] = "fallible constructor"
    if entry.enforce_ast_public_methods:
        for sym in surface.inherent_methods:
            required_by_sym.setdefault(sym, "public inherent method")

    for sym in sorted(required_by_sym):
        if sym in entry.auxiliary_symbols:
            continue
        if sym not in full_text:
            kind_label = required_by_sym[sym]
            errors.append(
                f"{entry.lesson_rel}: lesson-code-invariant lint [{entry.invariant_id}]: "
                f"AST-extracted {kind_label} `{sym}` from `{entry.reference_rel}` is missing "
                f"from owning lesson prose and snippets"
            )


def _check_single_invariant(
    entry: LessonCodeInvariant,
    prose: str,
    full_text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    ref_path = repo_root / entry.reference_rel
    if not snapshot_is_file(ref_path):
        errors.append(
            f"{entry.lesson_rel}: lesson-code-invariant lint [{entry.invariant_id}]: "
            f"tracked reference file `{entry.reference_rel}` is missing"
        )
    else:
        if entry.required_code_symbols:
            ref_source = snapshot_read_text(ref_path)
            for symbol in entry.required_code_symbols:
                if not _contains_rust_symbol(ref_source, symbol):
                    errors.append(
                        f"{entry.lesson_rel}: lesson-code-invariant lint [{entry.invariant_id}]: "
                        f"tracked Rust symbol `{symbol}` is missing from `{entry.reference_rel}`"
                    )
        _check_ast_public_api_parity(entry, ref_path, full_text, errors)

    for term in entry.required_lesson_terms:
        if term not in prose:
            errors.append(
                f"{entry.lesson_rel}: lesson-code-invariant lint [{entry.invariant_id}]: "
                f"lesson prose omits required invariant term `{term}` "
                f"(reference: `{entry.reference_rel}`)"
            )

    for phrase, rationale in entry.forbidden_lesson_phrases:
        if phrase in prose:
            errors.append(
                f"{entry.lesson_rel}: lesson-code-invariant lint [{entry.invariant_id}]: "
                f"lesson prose contains forbidden stale claim `{phrase}` ({rationale})"
            )

    for phrase, rationale in entry.forbidden_any_phrases:
        if phrase in full_text:
            errors.append(
                f"{entry.lesson_rel}: lesson-code-invariant lint [{entry.invariant_id}]: "
                f"lesson contains forbidden stale symbol/claim `{phrase}` ({rationale})"
            )


def verify_lesson_code_invariants(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
    manifest: Optional[Sequence[LessonCodeInvariant]] = None,
) -> None:
    """Verify that tracked reference Rust symbols and lesson invariants remain synchronized."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    if manifest is None:
        entries = _DEFAULT_INVARIANTS_BY_LESSON.get(rel, ())
    else:
        entries = tuple(e for e in manifest if e.lesson_rel == rel)
    if not entries:
        return

    parsed = doc if doc is not None else get_parsed_markdown_view(file_path, text)
    prose = "\n".join(line for _, line in parsed.non_fenced_lines)
    for entry in entries:
        _check_single_invariant(entry, prose, text, repo_root, errors)


def _discover_workspace_crate_rels(repo_root: pathlib.Path) -> List[str]:
    """Return sorted `examples/<crate>` and `capstones/<crate>` paths containing a `Cargo.toml`."""
    discovered: Set[str] = set()
    for parent_name in ("examples", "capstones"):
        parent_dir = repo_root / parent_name
        if not snapshot_is_dir(parent_dir):
            continue
        for manifest_path in snapshot_iter_manifests(parent_dir):
            rel = snapshot_rel_posix(manifest_path, repo_root)
            parts = rel.split("/")
            if len(parts) == 3 and parts[0] == parent_name and parts[2] == "Cargo.toml":
                discovered.add(f"{parts[0]}/{parts[1]}")
    return sorted(discovered)


def verify_crate_lesson_manifest_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    manifest: Optional[Sequence[CrateOwnershipEntry]] = None,
) -> None:
    """Ensure every crate under `examples/` and `capstones/` declares owning lessons or an exemption."""
    by_rel = (
        CRATE_OWNERSHIP_BY_REL
        if manifest is None
        else {entry.crate_rel: entry for entry in manifest}
    )
    for crate_rel in _discover_workspace_crate_rels(repo_root):
        entry = by_rel.get(crate_rel)
        if entry is None:
            errors.append(
                f"{crate_rel}/Cargo.toml: crate-lesson-manifest lint: unmapped crate `{crate_rel}` "
                f"has no entry in `CRATE_LESSON_OWNERSHIP_MANIFEST`; register owning lessons or "
                f"an explicit internal/test-harness exemption"
            )
            continue
        has_owners = bool(entry.owning_lessons)
        has_exemption = bool(entry.internal_exemption_reason.strip())
        if not has_owners and not has_exemption:
            errors.append(
                f"{crate_rel}/Cargo.toml: crate-lesson-manifest lint: manifest entry for "
                f"`{crate_rel}` must declare non-empty `owning_lessons` or `internal_exemption_reason`"
            )
            continue
        for lesson_rel in entry.owning_lessons:
            if not snapshot_is_file(repo_root / lesson_rel):
                errors.append(
                    f"{crate_rel}/Cargo.toml: crate-lesson-manifest lint: owning lesson "
                    f"`{lesson_rel}` declared for `{crate_rel}` does not exist"
                )
