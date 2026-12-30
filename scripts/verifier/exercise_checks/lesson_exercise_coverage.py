"""Enforce 100% lesson-to-starter-exercise coverage across all 12 course levels."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from verifier.core import LEVEL_DIR_NUM_RE

from .test_count_helpers import (
    _count_crate_test_functions_by_file,
    _resolve_effective_file_test_counts,
)
from verifier.snapshot import snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iterdir, get_active_snapshot, snapshot_rel_posix

# Numbered core lessons match `NN-...md` or `NNx-...md` (e.g. `02b-...md`).
# Appendices such as `advanced-hardening.md` and `README.md` are excluded.
_CORE_LESSON_FILE_RE = re.compile(r"^\d{2}[a-z]?-[a-z0-9-]+\.md$")

LESSON_EXERCISE_COVERAGE: Dict[str, Tuple[str, ...]] = {
    # Level 1
    "level-01-foundations/01-cargo-variables-and-types.md": (
        "exercises/ex-01-ownership/src/lesson_drills.rs",
    ),
    "level-01-foundations/02-functions-and-control-flow.md": (
        "exercises/ex-01-ownership/src/lesson_drills.rs",
    ),
    "level-01-foundations/03-memory-model-and-ownership.md": (
        "exercises/ex-01-ownership/src/lesson_drills.rs",
        "exercises/ex-01-ownership/src/lib.rs",
    ),
    "level-01-foundations/04-borrowing-and-slices.md": (
        "exercises/ex-01-ownership/src/lesson_drills.rs",
        "exercises/ex-01-ownership/src/lib.rs",
    ),
    "level-01-foundations/05-lifetimes.md": (
        "exercises/ex-01-ownership/src/lib.rs",
    ),
    "level-01-foundations/06-utf8-strings-and-os-paths.md": (
        "exercises/ex-01-ownership/src/lib.rs",
        "exercises/ex-01-ownership/src/redaction.rs",
    ),
    "level-01-foundations/07-day-one-tooling-and-debugging.md": (
        "exercises/ex-01-ownership/src/lib.rs",
        "exercises/ex-01-ownership/tests/drills.rs",
    ),
    "level-01-foundations/08-lifetime-variance.md": (
        "exercises/ex-01-ownership/src/lib.rs",
        "exercises/ex-01-ownership/tests/drills.rs",
    ),
    # Level 2
    "level-02-domain-and-abstractions/01-structs-enums-and-adts.md": (
        "exercises/ex-02-typestate/src/lib.rs",
    ),
    "level-02-domain-and-abstractions/02-generics-and-trait-bounds.md": (
        "exercises/ex-02-typestate/src/lib.rs",
    ),
    "level-02-domain-and-abstractions/03-associated-types-and-trait-objects.md": (
        "exercises/ex-02-typestate/src/lib.rs",
    ),
    "level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md": (
        "exercises/ex-02-typestate/src/lib.rs",
    ),
    "level-02-domain-and-abstractions/05-iterators-and-closures.md": (
        "exercises/ex-02-typestate/src/lib.rs",
    ),
    "level-02-domain-and-abstractions/06-typestate-and-invariants.md": (
        "exercises/ex-02-typestate/src/lib.rs",
    ),
    "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md": (
        "exercises/ex-02-typestate/src/lib.rs",
    ),
    "level-02-domain-and-abstractions/07-collections-complexity-and-hashing.md": (
        "exercises/ex-02-typestate/src/lib.rs",
    ),
    # Level 3
    "level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md": (
        "exercises/ex-03-errors-and-macros/src/lib.rs",
    ),
    "level-03-tooling-errors-testing-macros/02-error-engineering.md": (
        "exercises/ex-03-errors-and-macros/src/lib.rs",
    ),
    "level-03-tooling-errors-testing-macros/02b-panic-containment-and-diagnostics.md": (
        "exercises/ex-03-errors-and-macros/src/panic_containment.rs",
    ),
    "level-03-tooling-errors-testing-macros/03-testing-and-documentation.md": (
        "exercises/ex-03-errors-and-macros/src/lib.rs",
    ),
    "level-03-tooling-errors-testing-macros/04-declarative-macros.md": (
        "exercises/ex-03-errors-and-macros/src/lib.rs",
    ),
    "level-03-tooling-errors-testing-macros/04b-procedural-macros.md": (
        "exercises/ex-03-errors-and-macros/tests/ui_diagnostics.rs",
    ),
    "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md": (
        "exercises/ex-03-errors-and-macros/src/lib.rs",
    ),
    "level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md": (
        "exercises/ex-03-errors-and-macros/src/lib.rs",
        "exercises/ex-03-errors-and-macros/tests/semver_boundary.rs",
    ),
    # Level 4
    "level-04-concurrency-and-tokio/01-threads-channels-and-sync.md": (
        "exercises/ex-04-atomics/src/threads.rs",
    ),
    "level-04-concurrency-and-tokio/02-atomics-and-memory-ordering.md": (
        "exercises/ex-04-atomics/src/lib.rs",
    ),
    "level-04-concurrency-and-tokio/03-lock-free-patterns.md": (
        "exercises/ex-04-atomics/src/lock_free.rs",
    ),
    "level-04-concurrency-and-tokio/04-async-internals-pin-and-executors.md": (
        "exercises/ex-04-atomics/src/futures.rs",
    ),
    "level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md": (
        "exercises/ex-04-atomics/src/tokio_patterns.rs",
    ),
    "level-04-concurrency-and-tokio/05b-durable-queues-and-graceful-workers.md": (
        "exercises/ex-04-atomics/src/durable_queue.rs",
    ),
    "level-04-concurrency-and-tokio/06-distributed-consensus-and-dst.md": (
        "exercises/ex-04-atomics/src/raft.rs",
        "exercises/ex-04-atomics/src/consensus.rs",
    ),
    # Level 5
    "level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md": (
        "exercises/ex-05-web-db/src/http_probes.rs",
        "exercises/ex-05-web-db/src/rest_patterns.rs",
    ),
    "level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md": (
        "exercises/ex-05-web-db/src/retry.rs",
        "exercises/ex-05-web-db/src/grpc_web.rs",
    ),
    "level-05-web-and-databases/01c-graphql-in-rust-and-security.md": (
        "exercises/ex-05-web-db/src/graphql_guard.rs",
    ),
    "level-05-web-and-databases/02-databases-sqlx-libsql-diesel.md": (
        "exercises/ex-05-web-db/src/sql_pool.rs",
        "exercises/ex-05-web-db/src/db_tx.rs",
    ),
    "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md": (
        "exercises/ex-05-web-db/src/pkce_oidc.rs",
        "exercises/ex-05-web-db/src/auth_tokens.rs",
    ),
    "level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md": (
        "exercises/ex-05-web-db/src/api_keys.rs",
    ),
    "level-05-web-and-databases/04-templates-uploads-and-sessions.md": (
        "exercises/ex-05-web-db/src/web_forms.rs",
    ),
    # Level 6
    "level-06-web-and-application-security/01-authentication-identity-and-ato.md": (
        "exercises/ex-06-web-security/src/auth_access.rs",
    ),
    "level-06-web-and-application-security/01b-passkeys-argon2id-and-mfa-hardening.md": (
        "exercises/ex-06-web-security/src/modern_auth.rs",
    ),
    "level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md": (
        "exercises/ex-06-web-security/src/modern_auth.rs",
    ),
    "level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md": (
        "exercises/ex-06-web-security/src/auth_access.rs",
    ),
    "level-06-web-and-application-security/02b-rbac-abac-rebac-and-policy-engines.md": (
        "exercises/ex-06-web-security/src/policy.rs",
    ),
    "level-06-web-and-application-security/03-csrf-clickjacking-cors-and-cswsh.md": (
        "exercises/ex-06-web-security/src/injection_csrf.rs",
    ),
    "level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md": (
        "exercises/ex-06-web-security/src/injection_csrf.rs",
    ),
    "level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md": (
        "exercises/ex-06-web-security/src/protocol_dos.rs",
    ),
    "level-06-web-and-application-security/05b-cache-poisoning-and-race-conditions.md": (
        "exercises/ex-06-web-security/src/protocol_dos.rs",
    ),
    "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md": (
        "exercises/ex-06-web-security/src/protocol_dos.rs",
    ),
    "level-06-web-and-application-security/06-infrastructure-dos-and-patch-bypass.md": (
        "exercises/ex-06-web-security/src/protocol_dos.rs",
    ),
    "level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md": (
        "exercises/ex-06-web-security/src/milestone.rs",
    ),
    # Level 7
    "level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md": (
        "exercises/ex-07-unsafe-ffi/src/pointers.rs",
    ),
    "level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md": (
        "exercises/ex-07-unsafe-ffi/src/pointers.rs",
    ),
    "level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md": (
        "exercises/ex-07-unsafe-ffi/src/ffi.rs",
    ),
    "level-07-unsafe-ffi-and-miri/04-custom-allocators-and-miri.md": (
        "exercises/ex-07-unsafe-ffi/src/memory.rs",
    ),
    "level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md": (
        "exercises/ex-07-unsafe-ffi/src/observability.rs",
    ),
    "level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md": (
        "exercises/ex-07-unsafe-ffi/src/edition2024.rs",
    ),
    # Level 8
    "level-08-performance-profiling-simd/01-memory-layout-and-cache-locality.md": (
        "exercises/ex-08-perf-swar/src/layout.rs",
    ),
    "level-08-performance-profiling-simd/02-profiling-and-benchmarking.md": (
        "exercises/ex-08-perf-swar/src/layout.rs",
    ),
    "level-08-performance-profiling-simd/03-zero-allocation-and-hot-paths.md": (
        "exercises/ex-08-perf-swar/src/zero_copy.rs",
    ),
    "level-08-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md": (
        "exercises/ex-08-perf-swar/src/simd.rs",
    ),
    "level-08-performance-profiling-simd/05-simd-parsers-bitmasks-and-branchless-scanners.md": (
        "exercises/ex-08-perf-swar/src/swar_parsers.rs",
    ),
    # Level 9
    "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md": (
        "exercises/ex-09-constant-time/src/framing.rs",
    ),
    "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md": (
        "exercises/ex-09-constant-time/src/lib.rs",
    ),
    "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md": (
        "exercises/ex-09-constant-time/tests/tokens_cases/header_and_claims.rs",
        "exercises/ex-09-constant-time/tests/tokens_cases/time_and_precedence.rs",
    ),
    "level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md": (
        "exercises/ex-09-constant-time/src/pqc.rs",
    ),
    "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md": (
        "exercises/ex-09-constant-time/src/fuzzing.rs",
    ),
    "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md": (
        "exercises/ex-09-constant-time/src/binary_vm.rs",
    ),
    # Level 10
    "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md": (
        "exercises/ex-10-nostd-mmio/src/fixed_buf.rs",
    ),
    "level-10-os-nostd-and-ebpf/02-mmio-volatile-and-interrupts.md": (
        "exercises/ex-10-nostd-mmio/src/mmio.rs",
    ),
    "level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md": (
        "exercises/ex-10-nostd-mmio/src/hal.rs",
        "exercises/ex-10-nostd-mmio/tests/hal_tests.rs",
    ),
    "level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md": (
        "exercises/ex-10-nostd-mmio/src/sandbox.rs",
    ),
    "level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md": (
        "exercises/ex-10-nostd-mmio/tests/xdp_cases/ipv4_and_vlan.rs",
        "exercises/ex-10-nostd-mmio/tests/xdp_cases/ipv6_extensions.rs",
    ),
    # Level 11
    "level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md": (
        "exercises/ex-11-hardening/src/lib.rs",
    ),
    "level-11-reverse-engineering-and-hardening/02-memory-mitigations-and-side-channels.md": (
        "exercises/ex-11-hardening/src/lib.rs",
    ),
    "level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md": (
        "exercises/ex-11-hardening/src/hsm_transport.rs",
    ),
    "level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md": (
        "exercises/ex-11-hardening/src/lib.rs",
    ),
    "level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md": (
        "exercises/ex-11-hardening/src/lib.rs",
    ),
    # Level 12
    "level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md": (
        "exercises/ex-12-invariants/src/lib.rs",
    ),
    "level-12-formal-verification-and-capstone/02-bounded-model-checking-kani.md": (
        "exercises/ex-12-invariants/src/lib.rs",
    ),
    "level-12-formal-verification-and-capstone/03-deductive-verification-verus-creusot-prusti.md": (
        "exercises/ex-12-invariants/src/lib.rs",
    ),
    "level-12-formal-verification-and-capstone/04-proof-oriented-invariant-design.md": (
        "exercises/ex-12-invariants/src/lib.rs",
    ),
    "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md": (
        "exercises/ex-12-invariants/src/milestone.rs",
    ),
    # Level 20
    "level-20-network-edge-and-protocols/01-ip-link-and-addressing.md": (
        "exercises/ex-20-network-edge/src/ip_link.rs",
    ),
    "level-20-network-edge-and-protocols/02-routing-dns-and-edge.md": (
        "exercises/ex-20-network-edge/src/routing_dns_edge.rs",
    ),
    "level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md": (
        "exercises/ex-20-network-edge/src/transport.rs",
    ),
    "level-20-network-edge-and-protocols/04-http-proxies-and-load-balancing.md": (
        "exercises/ex-20-network-edge/src/http_edge.rs",
    ),
    "level-20-network-edge-and-protocols/05-tls-pqc-and-tunnels.md": (
        "exercises/ex-20-network-edge/src/tls_pqc_tunnels.rs",
    ),
    "level-20-network-edge-and-protocols/06-zero-trust-firewall-waf-and-gateway.md": (
        "exercises/ex-20-network-edge/src/zero_trust_security.rs",
    ),
    "level-20-network-edge-and-protocols/07-rpc-grpc-xmlrpc-and-mqtt.md": (
        "exercises/ex-20-network-edge/src/rpc_mqtt.rs",
    ),
    "level-20-network-edge-and-protocols/08-cloud-edge-queues-workflows-and-s3.md": (
        "exercises/ex-20-network-edge/src/cloud_primitives.rs",
        "exercises/ex-20-network-edge/src/milestone.rs",
    ),
}


def discover_non_appendix_lessons(repo_root: pathlib.Path) -> List[str]:
    """Return sorted repo-relative POSIX paths for all numbered core lessons across `level-NN-*`."""
    lessons: List[str] = []
    for entry in sorted(snapshot_iterdir(repo_root)):
        if not snapshot_is_dir(entry) or not LEVEL_DIR_NUM_RE.match(entry.name):
            continue
        for md_path in snapshot_glob_files(entry, "*.md"):
            if not snapshot_is_file(md_path):
                continue
            if _CORE_LESSON_FILE_RE.match(md_path.name):
                lessons.append((_s.rel_posix(md_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_path, repo_root)))
    return lessons


def _effective_tests_for_module(
    repo_root: pathlib.Path,
    module_rel: str,
    crate_cache: Dict[pathlib.Path, Tuple[Dict[str, int], Dict[str, set[int]]]],
) -> Tuple[bool, int]:
    """Return `(exists_on_disk, test_count)` for a starter module or test file."""
    target = repo_root / module_rel
    if not snapshot_is_file(target):
        return (False, 0)

    parts = pathlib.PurePosixPath(module_rel).parts
    if len(parts) < 3 or parts[0] != "exercises":
        return (True, 0)

    crate_dir = repo_root / parts[0] / parts[1]
    rel_in_crate = pathlib.PurePosixPath(*parts[2:]).as_posix()

    if crate_dir not in crate_cache:
        per_file = _count_crate_test_functions_by_file(crate_dir)
        effective = _resolve_effective_file_test_counts(crate_dir, per_file)
        crate_cache[crate_dir] = (per_file, effective)

    per_file, effective = crate_cache[crate_dir]
    effective_vals = effective.get(rel_in_crate)
    count = max(effective_vals) if effective_vals else 0

    # Include tests inside nested submodule directories (e.g. `src/modern_auth/tests_*.rs`).
    if rel_in_crate.startswith("src/") and rel_in_crate.endswith(".rs"):
        sub_prefix = rel_in_crate[:-3] + "/"
        count += sum(v for k, v in per_file.items() if k.startswith(sub_prefix))

    return (True, count)


def verify_lesson_exercise_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
    coverage_map: Optional[Mapping[str, Sequence[str]]] = None,
) -> None:
    """Verify every non-appendix lesson across all levels maps to starter exercise module(s) with tests."""
    if coverage_map is None and not snapshot_is_dir(repo_root / "exercises"):
        return
    mapping = LESSON_EXERCISE_COVERAGE if coverage_map is None else coverage_map
    discovered = discover_non_appendix_lessons(repo_root)
    if not discovered:
        return

    crate_cache: Dict[pathlib.Path, Tuple[Dict[str, int], Dict[str, set[int]]]] = {}
    present_levels = {pathlib.PurePosixPath(lesson).parts[0] for lesson in discovered}

    for lesson_rel in discovered:
        targets = mapping.get(lesson_rel)
        if not targets:
            errors.append(
                f"{lesson_rel}:1: lesson-exercise-coverage lint: non-appendix lesson has no "
                "mapped starter exercise module in LESSON_EXERCISE_COVERAGE"
            )
            continue

        total_tests = 0
        missing_targets: List[str] = []
        for mod_rel in targets:
            exists, count = _effective_tests_for_module(repo_root, mod_rel, crate_cache)
            if not exists:
                missing_targets.append(mod_rel)
            else:
                total_tests += count

        for missing in missing_targets:
            errors.append(
                f"{lesson_rel}:1: lesson-exercise-coverage lint: mapped starter exercise "
                f"module `{missing}` does not exist on disk"
            )
        if not missing_targets and total_tests == 0:
            joined = ", ".join(targets)
            errors.append(
                f"{lesson_rel}:1: lesson-exercise-coverage lint: mapped starter exercise "
                f"module(s) [{joined}] define 0 unit/integration tests"
            )

    discovered_set = set(discovered)
    for mapped_lesson in sorted(mapping.keys()):
        lvl_dir = pathlib.PurePosixPath(mapped_lesson).parts[0]
        if lvl_dir in present_levels and mapped_lesson not in discovered_set:
            errors.append(
                f"{mapped_lesson}:1: lesson-exercise-coverage lint: stale coverage mapping "
                "references a lesson file that does not exist on disk"
            )
