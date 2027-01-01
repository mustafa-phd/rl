"""Declarative crate-to-lesson ownership manifest for every crate under `examples/` and `capstones/`.

Ensures that 100% of companion crates and capstones register either explicit
owning teaching lessons or an explicit internal/test-harness exemption so new
crates cannot silently bypass crate-to-lesson parity verification.
"""

from __future__ import annotations

import dataclasses
from typing import Dict, Tuple


@dataclasses.dataclass(frozen=True, slots=True)
class CrateOwnershipEntry:
    """Ownership declaration for one workspace crate under `examples/` or `capstones/`."""

    crate_rel: str
    owning_lessons: Tuple[str, ...] = ()
    internal_exemption_reason: str = ""


CRATE_LESSON_OWNERSHIP_MANIFEST: Tuple[CrateOwnershipEntry, ...] = (
    # --- Level 01–04 companion crates ---
    CrateOwnershipEntry(
        crate_rel="examples/level-01-basics",
        owning_lessons=(
            "level-01-foundations/01-cargo-variables-and-types.md",
            "level-01-foundations/02-functions-and-control-flow.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-01-borrow-lab",
        owning_lessons=(
            "level-01-foundations/04-borrowing-and-slices.md",
            "level-01-foundations/05-lifetimes.md",
            "level-01-foundations/08-lifetime-variance.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-01-log-scanner",
        owning_lessons=(
            "level-01-foundations/03-memory-model-and-ownership.md",
            "level-01-foundations/06-utf8-strings-and-os-paths.md",
            "level-01-foundations/07-day-one-tooling-and-debugging.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-02-auth-fsm",
        owning_lessons=(
            "level-02-domain-and-abstractions/06-typestate-and-invariants.md",
            "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-03-cli",
        owning_lessons=(
            "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-03-core-lib",
        owning_lessons=(
            "level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md",
            "level-03-tooling-errors-testing-macros/02-error-engineering.md",
            "level-03-tooling-errors-testing-macros/03-testing-and-documentation.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-03-derive",
        owning_lessons=(
            "level-03-tooling-errors-testing-macros/04b-procedural-macros.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-04-loom",
        owning_lessons=(
            "level-04-concurrency-and-tokio/02-atomics-and-memory-ordering.md",
            "level-04-concurrency-and-tokio/03-lock-free-patterns.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-04-tokio",
        owning_lessons=(
            "level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md",
            "level-04-concurrency-and-tokio/05b-durable-queues-and-graceful-workers.md",
            "level-04-concurrency-and-tokio/06-distributed-consensus-and-dst.md",
        ),
    ),
    # --- Level 05–12 & 20 companion crates ---
    CrateOwnershipEntry(
        crate_rel="examples/level-05-web-db",
        owning_lessons=(
            "level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md",
            "level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md",
            "level-05-web-and-databases/01c-graphql-in-rust-and-security.md",
            "level-05-web-and-databases/02-databases-sqlx-libsql-diesel.md",
            "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
            "level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md",
            "level-05-web-and-databases/04-templates-uploads-and-sessions.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-06-web-security",
        owning_lessons=(
            "level-06-web-and-application-security/01-authentication-identity-and-ato.md",
            "level-06-web-and-application-security/01b-passkeys-argon2id-and-mfa-hardening.md",
            "level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md",
            "level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md",
            "level-06-web-and-application-security/02b-rbac-abac-rebac-and-policy-engines.md",
            "level-06-web-and-application-security/03-csrf-clickjacking-cors-and-cswsh.md",
            "level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md",
            "level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md",
            "level-06-web-and-application-security/05b-cache-poisoning-and-race-conditions.md",
            "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
            "level-06-web-and-application-security/06-infrastructure-dos-and-patch-bypass.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-07-unsafe-miri",
        owning_lessons=(
            "level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md",
            "level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md",
            "level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
            "level-07-unsafe-ffi-and-miri/04-custom-allocators-and-miri.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-08-performance",
        owning_lessons=(
            "level-08-performance-profiling-simd/01-memory-layout-and-cache-locality.md",
            "level-08-performance-profiling-simd/03-zero-allocation-and-hot-paths.md",
            "level-08-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md",
            "level-08-performance-profiling-simd/05-simd-parsers-bitmasks-and-branchless-scanners.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-09-crypto-pqc",
        owning_lessons=(
            "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
            "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
            "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
            "level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md",
            "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-09-fuzz",
        owning_lessons=(
            "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-10-nostd",
        owning_lessons=(
            "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md",
            "level-10-os-nostd-and-ebpf/02-mmio-volatile-and-interrupts.md",
            "level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md",
            "level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md",
            "level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-11-security",
        owning_lessons=(
            "level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md",
            "level-11-reverse-engineering-and-hardening/02-memory-mitigations-and-side-channels.md",
            "level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md",
            "level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md",
            "level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-12-verification",
        owning_lessons=(
            "level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md",
            "level-12-formal-verification-and-capstone/02-bounded-model-checking-kani.md",
            "level-12-formal-verification-and-capstone/04-proof-oriented-invariant-design.md",
            "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/level-20-network-edge",
        owning_lessons=(
            "level-20-network-edge-and-protocols/01-ip-link-and-addressing.md",
            "level-20-network-edge-and-protocols/02-routing-dns-and-edge.md",
            "level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md",
            "level-20-network-edge-and-protocols/04-http-proxies-and-load-balancing.md",
            "level-20-network-edge-and-protocols/05-tls-pqc-and-tunnels.md",
            "level-20-network-edge-and-protocols/06-zero-trust-firewall-waf-and-gateway.md",
            "level-20-network-edge-and-protocols/07-rpc-grpc-xmlrpc-and-mqtt.md",
            "level-20-network-edge-and-protocols/08-cloud-edge-queues-workflows-and-s3.md",
        ),
    ),
    # --- Shared primitives crates ---
    CrateOwnershipEntry(
        crate_rel="examples/authority-primitives",
        owning_lessons=(
            "level-06-web-and-application-security/02b-rbac-abac-rebac-and-policy-engines.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/bounded-io-primitives",
        owning_lessons=(
            "level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md",
            "level-06-web-and-application-security/06-infrastructure-dos-and-patch-bypass.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/checksum-primitives",
        owning_lessons=(
            "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/graphql-guard-primitives",
        owning_lessons=(
            "level-05-web-and-databases/01c-graphql-in-rust-and-security.md",
            "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/idempotency-primitives",
        owning_lessons=(
            "level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md",
            "level-06-web-and-application-security/05b-cache-poisoning-and-race-conditions.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/media-primitives",
        owning_lessons=(
            "level-05-web-and-databases/04-templates-uploads-and-sessions.md",
            "level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/quic-varint-primitives",
        owning_lessons=(
            "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
            "level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/redact-primitives",
        owning_lessons=(
            "level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/secret-primitives",
        owning_lessons=(
            "level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md",
            "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/session-primitives",
        owning_lessons=(
            "level-05-web-and-databases/04-templates-uploads-and-sessions.md",
            "level-06-web-and-application-security/01-authentication-identity-and-ato.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/stack-buf-primitives",
        owning_lessons=(
            "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/token-primitives",
        owning_lessons=(
            "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
            "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="examples/ttl-store",
        owning_lessons=(
            "level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md",
            "level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md",
        ),
    ),
    # --- Internal / test-harness exemptions under examples/ ---
    CrateOwnershipEntry(
        crate_rel="examples/rl-alloc-counter",
        internal_exemption_reason="Internal global allocation-counting test harness for ex-guard-audit and hot-path budgets",
    ),
    CrateOwnershipEntry(
        crate_rel="examples/rl-snippet-harness",
        internal_exemption_reason="Internal compile/run harness crate executing lesson snippets from snippets.toml",
    ),
    CrateOwnershipEntry(
        crate_rel="examples/rl-test-utils",
        internal_exemption_reason="Internal shared test utility helpers used across workspace integration tests",
    ),
    # --- Capstones ---
    CrateOwnershipEntry(
        crate_rel="capstones/mini-cms",
        owning_lessons=(
            "level-05-web-and-databases/04-templates-uploads-and-sessions.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="capstones/mini-cms-core",
        owning_lessons=(
            "level-05-web-and-databases/04-templates-uploads-and-sessions.md",
        ),
    ),
    CrateOwnershipEntry(
        crate_rel="capstones/mini-cms-reference",
        owning_lessons=(
            "level-05-web-and-databases/04-templates-uploads-and-sessions.md",
        ),
    ),
)

CRATE_OWNERSHIP_BY_REL: Dict[str, CrateOwnershipEntry] = {
    entry.crate_rel: entry for entry in CRATE_LESSON_OWNERSHIP_MANIFEST
}
