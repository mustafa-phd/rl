"""Declarative Lesson-Code Invariant Manifest and drift verifier.

Binds refactored reference Rust modules under `examples/` and their key security
or complexity symbols to the teaching lessons that explain them, failing
verification when tracked Rust symbols disappear, required lesson invariants are
omitted, or forbidden stale claims reappear in lesson prose.
"""

from __future__ import annotations

import dataclasses
import pathlib
import re
from typing import Dict, List, Optional, Sequence, Tuple

from verifier.snapshot import (
    get_parsed_markdown_view,
    snapshot_is_file,
    snapshot_read_text,
    snapshot_rel_posix,
)
from verifier.snapshot_helpers import ParsedMarkdownDoc


@dataclasses.dataclass(frozen=True, slots=True)
class LessonCodeInvariant:
    """Declarative binding between a reference Rust module and its teaching lesson."""

    invariant_id: str
    lesson_rel: str
    reference_rel: str
    required_code_symbols: Tuple[str, ...]
    required_lesson_terms: Tuple[str, ...]
    forbidden_lesson_phrases: Tuple[Tuple[str, str], ...] = ()


LESSON_CODE_INVARIANTS: Tuple[LessonCodeInvariant, ...] = (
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


def _check_single_invariant(
    entry: LessonCodeInvariant,
    prose: str,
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
        ref_source = snapshot_read_text(ref_path)
        for symbol in entry.required_code_symbols:
            if not _contains_rust_symbol(ref_source, symbol):
                errors.append(
                    f"{entry.lesson_rel}: lesson-code-invariant lint [{entry.invariant_id}]: "
                    f"tracked Rust symbol `{symbol}` is missing from `{entry.reference_rel}`"
                )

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
        _check_single_invariant(entry, prose, repo_root, errors)
