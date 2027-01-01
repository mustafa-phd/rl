"""Explicit, auditable non-host / external-runtime snippet manifest and fail-closed audit helpers."""

from __future__ import annotations

import dataclasses
from typing import Callable, Dict, List, Sequence, Set, Tuple

from verifier.rust_audit import symbol_index_via_audit

VALID_NON_HOST_CATEGORIES: frozenset[str] = frozenset(
    {
        "bare_metal",
        "external_runtime",
        "hardware_hsm",
        "isolated_external_crate",
        "kernel_ebpf",
        "nightly_feature",
    }
)


@dataclasses.dataclass(frozen=True)
class NonHostSnippetEntry:
    """Auditable exemption for a runnable lesson block that cannot execute in host `examples/` tests."""

    lesson_rel_path: str
    block_index: int
    category: str
    reason: str
    companion_test: str


# Canonical curriculum-wide manifest of genuinely non-host / external-runtime / lockfile-isolated
# runnable lesson blocks. Every entry MUST declare a non-empty valid category, a documented reason,
# and a real `#[test]` / `#[tokio::test]` companion test in the track's `tests/lesson_snippets` suite.
NON_HOST_SNIPPET_MANIFEST: Tuple[NonHostSnippetEntry, ...] = (
    NonHostSnippetEntry(
        lesson_rel_path="level-03-tooling-errors-testing-macros/02b-panic-containment-and-diagnostics.md",
        block_index=9,
        category="isolated_external_crate",
        reason=(
            "`color-eyre` pulls `backtrace`/`object 0.40` (exceeding `examples/Cargo.lock` 35-dup ceiling); "
            "compiled in `tools/rl-snippet-externs` and verified via companion host-side diagnostic test"
        ),
        companion_test="l32b_companion_color_eyre_diagnostic_suggestion_invariant",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-05-web-and-databases/02-databases-sqlx-libsql-diesel.md",
        block_index=6,
        category="external_runtime",
        reason="`sqlx::query!` compile-time macro requires a live Postgres `DATABASE_URL` or offline `.sqlx` cache",
        companion_test="l52_companion_sqlx_and_diesel_parameterized_schema_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-05-web-and-databases/02-databases-sqlx-libsql-diesel.md",
        block_index=8,
        category="external_runtime",
        reason="`diesel::table!` Postgres schema snippet requires `diesel`/`libpq` runtime isolated in `rl-snippet-externs`",
        companion_test="l52_companion_sqlx_and_diesel_parameterized_schema_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md",
        block_index=14,
        category="nightly_feature",
        reason="Requires unstable `#![feature(unsafe_pinned)]` (RFC 3467) unavailable on stable Rust 1.100.1",
        companion_test="l72_l73_companion_unsafe_pinned_and_bindgen_abi_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
        block_index=17,
        category="external_runtime",
        reason="`bindgen::Builder` `build.rs` snippet requires native `libclang` dynamic library on the host",
        companion_test="l72_l73_companion_unsafe_pinned_and_bindgen_abi_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-08-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md",
        block_index=2,
        category="nightly_feature",
        reason="Requires unstable `#![feature(portable_simd)]` (`std::simd`) unavailable on stable Rust 1.100.1",
        companion_test="l84_companion_portable_simd_wide_parity",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
        block_index=12,
        category="isolated_external_crate",
        reason=(
            "`jsonwebtoken` v10 pulls legacy `rand`/`hmac` versions violating `examples/Cargo.lock` zero-dup core policy; "
            "compiled in `tools/rl-snippet-externs` and verified via companion host-side JWT validation test"
        ),
        companion_test="l91_l92b_companion_host_invariants_for_external_zerocopy_and_jwt_blocks",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md",
        block_index=5,
        category="bare_metal",
        reason="Bare-metal `#![no_std]`/`#![no_main]` entry with `#[panic_handler]` conflicts with host `std` test harness",
        companion_test="l101_l102_companion_bare_metal_nostd_and_pac_mmio_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md",
        block_index=6,
        category="bare_metal",
        reason="Cortex-M `thumbv7m-none-eabi` snippet requires `cortex-m-rt` and `cortex-m-semihosting` bare-metal target",
        companion_test="l101_l102_companion_bare_metal_nostd_and_pac_mmio_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md",
        block_index=11,
        category="bare_metal",
        reason="Bare-metal `#![no_std]`/`#![no_main]` `#[panic_handler]` + `#[global_allocator]` binary cannot run inside host `std`",
        companion_test="l101_l102_companion_bare_metal_nostd_and_pac_mmio_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md",
        block_index=12,
        category="bare_metal",
        reason="Bare-metal `#![no_std]`/`#![no_main]` static linker section / `#[panic_handler]` snippet requires target `memory.x`",
        companion_test="l101_l102_companion_bare_metal_nostd_and_pac_mmio_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/02-mmio-volatile-and-interrupts.md",
        block_index=4,
        category="bare_metal",
        reason="`stm32f4` `svd2rust` Peripheral Access Crate targets ARM Cortex-M MMIO registers rather than host memory",
        companion_test="l101_l102_companion_bare_metal_nostd_and_pac_mmio_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md",
        block_index=1,
        category="kernel_ebpf",
        reason="Kernel-side `xdp-fw-ebpf` `packet_core.rs` requires `bpfel-unknown-none` target and `aya-ebpf`",
        companion_test="l104_companion_host_ebpf_xdp_and_ringbuf_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md",
        block_index=2,
        category="kernel_ebpf",
        reason="Kernel-side `xdp-fw-ebpf` `main.rs` requires `bpfel-unknown-none` target and `aya-ebpf` XDP entrypoint",
        companion_test="l104_companion_host_ebpf_xdp_and_ringbuf_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md",
        block_index=3,
        category="kernel_ebpf",
        reason="User-space `aya` XDP loader requires privileged Linux BPF syscalls (`CAP_BPF`/`CAP_NET_ADMIN`)",
        companion_test="l104_companion_host_ebpf_xdp_and_ringbuf_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md",
        block_index=4,
        category="kernel_ebpf",
        reason="Kernel-side `aya-ebpf` RingBuf event producer requires `bpfel-unknown-none` target",
        companion_test="l104_companion_host_ebpf_xdp_and_ringbuf_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md",
        block_index=5,
        category="kernel_ebpf",
        reason="Kernel-side `sched/sched_process_exec` tracepoint requires `bpfel-unknown-none` and `aya-ebpf`",
        companion_test="l104_companion_host_ebpf_xdp_and_ringbuf_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md",
        block_index=6,
        category="kernel_ebpf",
        reason="User-space `aya` RingBuf reader requires a loaded kernel BPF map and privileged Linux BPF syscalls",
        companion_test="l104_companion_host_ebpf_xdp_and_ringbuf_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md",
        block_index=9,
        category="kernel_ebpf",
        reason="Kernel-side `xdp-fw-ebpf` `parse_l2_l3` module compiles against `aya-ebpf` on `bpfel-unknown-none`",
        companion_test="l104_companion_host_ebpf_xdp_and_ringbuf_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md",
        block_index=10,
        category="kernel_ebpf",
        reason="Kernel-side `xdp-fw-ebpf` `parse_udp_port`/`parse_l4_port` module compiles against `aya-ebpf` on `bpfel-unknown-none`",
        companion_test="l104_companion_host_ebpf_xdp_and_ringbuf_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md",
        block_index=11,
        category="kernel_ebpf",
        reason="User-space `aya` + `tokio` XDP loader/RingBuf loop requires Linux BPF kernel capabilities",
        companion_test="l104_companion_host_ebpf_xdp_and_ringbuf_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md",
        block_index=5,
        category="hardware_hsm",
        reason="`cryptoki` PKCS#11 HSM signer requires a PKCS#11 shared library / hardware token slot at runtime",
        companion_test="l113_l114_l115_companion_hsm_uring_and_otel_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md",
        block_index=1,
        category="external_runtime",
        reason="`tokio-uring` requires Linux `io_uring` kernel syscalls (frequently blocked in sandboxed containers)",
        companion_test="l113_l114_l115_companion_hsm_uring_and_otel_invariants",
    ),
    NonHostSnippetEntry(
        lesson_rel_path="level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md",
        block_index=3,
        category="isolated_external_crate",
        reason=(
            "`tracing-opentelemetry` pulls duplicate `rand` violating `examples/Cargo.lock` zero-dup core policy; "
            "compiled in `tools/rl-snippet-externs` and verified via companion host-side telemetry redaction test"
        ),
        companion_test="l113_l114_l115_companion_hsm_uring_and_otel_invariants",
    ),
)


def _collect_test_fn_names(test_files_raw: Sequence[str]) -> Set[str]:
    """Return the set of all `#[test]` / `#[tokio::test]` function names in `test_files_raw`."""
    names: Set[str] = set()
    for raw_text in test_files_raw:
        sym_idx = symbol_index_via_audit(raw_text)
        for fn in sym_idx.functions:
            if fn.is_test:
                names.add(fn.name)
    return names


def audit_track_non_host_entries(
    track_name: str,
    test_rel: str,
    blocks_by_lesson: Dict[str, List[Tuple[str, bool]]],
    covered_by_lesson: Dict[str, Set[str]],
    test_files_raw: Sequence[str],
    manifest: Sequence[NonHostSnippetEntry],
    fingerprint_fn: Callable[[str], str],
    errors: List[str],
    *,
    strict_missing_lessons: bool = True,
) -> Dict[str, Set[str]]:
    """Audit all non-host manifest entries for `track_name`; return audited fingerprints by lesson."""
    audited_by_lesson: Dict[str, Set[str]] = {name: set() for name in blocks_by_lesson}
    prefix = f"{track_name}/"
    track_entries = [e for e in manifest if e.lesson_rel_path.startswith(prefix)]
    if not strict_missing_lessons:
        track_entries = [
            e for e in track_entries if e.lesson_rel_path[len(prefix) :] in blocks_by_lesson
        ]
    if not track_entries:
        return audited_by_lesson

    test_fn_names = _collect_test_fn_names(test_files_raw)
    seen_keys: Set[Tuple[str, int]] = set()
    for entry in track_entries:
        lesson_name = entry.lesson_rel_path[len(prefix) :]
        key = (entry.lesson_rel_path, entry.block_index)
        label = f"`{entry.lesson_rel_path}` blk#{entry.block_index}"
        if key in seen_keys:
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: duplicate non-host manifest entry for {label}"
            )
            continue
        seen_keys.add(key)

        entry_ok = True
        if not entry.category.strip() or entry.category not in VALID_NON_HOST_CATEGORIES:
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: non-host manifest entry {label} "
                f"has invalid or empty category `{entry.category}`"
            )
            entry_ok = False
        if not entry.reason.strip():
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: non-host manifest entry {label} "
                "must provide a non-empty documented `reason`"
            )
            entry_ok = False
        if not entry.companion_test.strip():
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: non-host manifest entry {label} "
                "must specify a non-empty `companion_test` function name"
            )
            entry_ok = False
        elif entry.companion_test not in test_fn_names:
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: non-host manifest entry {label} "
                f"references missing companion test `{entry.companion_test}` in `{test_rel}` suite"
            )
            entry_ok = False

        lesson_blocks = blocks_by_lesson.get(lesson_name)
        if lesson_blocks is None:
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: stale non-host manifest entry {label} "
                "points to a non-existent lesson file"
            )
            continue
        if entry.block_index < 0 or entry.block_index >= len(lesson_blocks):
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: stale non-host manifest entry {label} "
                f"is out of range (lesson has {len(lesson_blocks)} rust block(s))"
            )
            continue

        raw_block, is_runnable = lesson_blocks[entry.block_index]
        if not is_runnable:
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: stale non-host manifest entry {label} "
                "points to a non-runnable block"
            )
            continue

        fp = fingerprint_fn(raw_block)
        if fp in covered_by_lesson.get(lesson_name, set()):
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: stale non-host manifest entry {label} "
                "is already covered by an in-process `SnippetSpec` (remove the exemption)"
            )
            continue

        if entry_ok:
            audited_by_lesson[lesson_name].add(fp)

    return audited_by_lesson


def audit_orphan_non_host_entries(
    track_names: Set[str],
    manifest: Sequence[NonHostSnippetEntry],
    *,
    strict_all_tracks: bool,
    errors: List[str],
) -> None:
    """Fail closed if any manifest entry targets a missing track when auditing the full curriculum."""
    if not strict_all_tracks:
        return
    for entry in manifest:
        track_dir_name = entry.lesson_rel_path.split("/", 1)[0]
        if track_dir_name not in track_names:
            errors.append(
                f"examples/Cargo.toml:1: snippet-harness-coverage lint: stale non-host manifest entry "
                f"`{entry.lesson_rel_path}` blk#{entry.block_index} references unknown track `{track_dir_name}`"
            )


__all__ = [
    "NON_HOST_SNIPPET_MANIFEST",
    "NonHostSnippetEntry",
    "VALID_NON_HOST_CATEGORIES",
    "audit_orphan_non_host_entries",
    "audit_track_non_host_entries",
]
