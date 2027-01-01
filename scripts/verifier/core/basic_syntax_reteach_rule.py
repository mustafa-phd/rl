"""Submodule `basic_syntax_reteach_rule` for `verifier.core`."""

from __future__ import annotations

import dataclasses
import re
from typing import Dict, Tuple


EX05_OIDC_AZP_TEMPORAL_VECTORS = (
    "DEFAULT_JWT_MAX_TOKEN_AGE_SECS",
    "max_token_age_secs",
    "OidcError::MissingAuthorizedParty",
    "OidcError::InvalidAuthorizedParty",
    "OidcError::ExcessiveLeeway",
    "OidcError::InvalidTimeWindow",
    "OidcError::InvalidIssuedAt",
    "OidcError::TokenLifetimeExceeded",
    "iat: None",
)


EX09_TOKEN_LIFETIME_VECTORS = (
    "DEFAULT_MAX_TOKEN_AGE_SECS",
    "max_token_age_secs",
    "TokenLifetimeExceeded",
)


EX10_NOSTD_PARITY_VECTORS = (
    "FixedStr",
    "try_as_str",
    "AccessMode",
    "DriverError<SpiE, PinE>",
    "LandlockRelPath",
    "MAX_IPV6_EXT_HEADERS",
    "IPPROTO_FRAGMENT",
    "IPPROTO_ESP",
    "IPPROTO_AH",
    "ETH_P_8021AD",
    "'🦀'",
    "FixedStr::<3>",
)


EX11_HARDENING_PARITY_VECTORS = (
    "verify_pinned_fingerprint",
    "array_index_mask_nospec",
    "spectre_safe_get_with_mask",
    "SecretBuf([REDACTED])",
    "impl Drop for SecretBuf",
)


SECURITY_DRIFT_LINT_ALLOW_RE = re.compile(r"//\s*security-drift-lint:\s*allow(?!-|\s*\()\b")


SECURITY_DRIFT_LINT_ALLOW_RULE_RE = re.compile(
    r"//\s*security-drift-lint:\s*allow\(\s*([A-Za-z0-9_,\s-]+?)\s*\)"
)


SECURITY_DRIFT_LINT_ALLOW_FILE_RE = re.compile(r"//\s*security-drift-lint:\s*allow-file\b")


CARGO_TOML_PACKAGE_NAME_RE = re.compile(r'^\s*name\s*=\s*"([^"]+)"', re.M)


REQUIRED_WORKSPACE_EDITION = "2024"


REQUIRED_WORKSPACE_RUST_VERSION = "1.100.1"


REQUIRED_WORKSPACE_RESOLVER = "3"


DISALLOWED_BLOCK_EDITIONS = frozenset({"edition2015", "edition2018", "edition2021"})


REDUNDANT_BLOCK_EDITIONS = frozenset({"edition2024"})


ALLOWED_UNSAFE_OP_LINT_LEVELS = frozenset({"deny", "forbid"})


ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS = frozenset({"deny", "forbid"})


@dataclasses.dataclass(frozen=True)
class UnsafeCratePolicy:
    """Explicit per-crate unsafe-code governance policy."""

    allow_lib_root: bool = False
    allowed_submodules: frozenset[str] = frozenset()
    allow_empty_starter_stub: bool = False


UNSAFE_CRATE_POLICIES: Dict[str, UnsafeCratePolicy] = {
    "examples/level-04-loom": UnsafeCratePolicy(allow_lib_root=True),
    "examples/level-07-unsafe-miri": UnsafeCratePolicy(
        allowed_submodules=frozenset(
            {"c_bridge", "cell", "ffi", "pinned", "raw_box", "tagged_ptr", "uninit"}
        ),
    ),
    "examples/level-08-performance": UnsafeCratePolicy(
        allowed_submodules=frozenset({"arena", "simd_ops"}),
    ),
    "examples/level-10-nostd": UnsafeCratePolicy(
        allowed_submodules=frozenset({"mmio"}),
    ),
    # Holds the single audited `unsafe impl GlobalAlloc for CountingAllocator` dev-only harness.
    "examples/rl-alloc-counter": UnsafeCratePolicy(allow_lib_root=True),
    # Holds the audited `volatile_zeroize` and `FixedStr`/`FixedAscii` `from_utf8_unchecked` boundary.
    "examples/stack-buf-primitives": UnsafeCratePolicy(allow_lib_root=True),
    "exercises/ex-07-unsafe-ffi": UnsafeCratePolicy(
        allowed_submodules=frozenset(
            {"edition2024", "ffi", "memory", "milestone", "observability", "pointers"}
        ),
    ),
    "exercises/ex-08-perf-swar": UnsafeCratePolicy(
        allowed_submodules=frozenset({"simd"}),
    ),
    "exercises/ex-10-nostd-mmio": UnsafeCratePolicy(
        allowed_submodules=frozenset({"mmio"}),
        allow_empty_starter_stub=True,
    ),
}


ALLOWED_UNSAFE_CRATES = frozenset(UNSAFE_CRATE_POLICIES.keys())


FORBID_UNSAFE_CODE_RE = re.compile(r"#!\s*\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")


ZEROIZE_REQUIRED_CRYPTO_CRATES = (
    "aes-gcm",
    "blake2",
    "chacha20",
    "ed25519-dalek",
    "hmac",
    "ml-dsa",
    "ml-kem",
    "sha2",
)


# `hkdf 0.13` exposes no `zeroize` feature of its own (only `kdf`); its PRK/HMAC state
# zeroizes transitively through Cargo feature unification when `hmac` enables `zeroize`.
ZEROIZE_TRANSITIVE_CRYPTO_CRATES = {
    "hkdf": ("hmac",),
}


MIN_LEVEL12_DOCKER_RUST_VERSION = (1, 100)


RUST_BOOKWORM_IMAGE_RE = re.compile(r"\brust:(\d+)\.(\d+)-bookworm\b")


RUST_DOCKER_IMAGE_OVERRIDE_RE = re.compile(
    r'\bRUST_DOCKER_IMAGE\s*=\s*"\$\{RUST_DOCKER_IMAGE:-rust:\d+\.\d+-bookworm\}"'
)


TOOLCHAIN_MSRV_FALLBACK_RE = re.compile(
    r"(?:\*{0,2}\bMSRV\b\*{0,2}\s*(?:<|أقل\s+من|أقدم\s+من)\s*1\.(?:[0-9]{1,2}(?:\.\d+)?|100(?:\.0)?)\b"
    r"|توافق\s+\*{0,2}MSRV\*{0,2}\s+الأقدم"
    r"|للإصدارات\s+الأقدم\s*:"
    r"|للتوافق\s+مع\s+مترجمات\s+أقدم"
    r"|تدعم\s+إصدارات\s+Rust\s+أقدم)"
)


TOOLCHAIN_RESOLVER2_BASELINE_RE = re.compile(
    r'(?:لماذا\s+`?resolver\s*=\s*"2"`?\s+ضروري'
    r'|تحت\s+`?resolver\s*=\s*"2"`?'
    r'|الافتراضي\s+(?:هو\s+)?`?resolver\s*=\s*"2"`?'
    r'|`?resolver\s*=\s*"2"`?\s+(?:كأساس|as\s+the\s+baseline|is\s+required))'
)


TOOLCHAIN_STALE_RUSTC_PIN_RE = re.compile(
    r"\brustc\s+1\.[89]\d(?:\.\d+)?\+\s+--(?:release|profile|target)\b"
)


LEAKED_PROMPT_META_RE = re.compile(r"\(\s*من\s+سالب\s+المطلق\s*\)")


RUST2024_LEGACY_ADDR_OF_MACRO_RE = re.compile(r"\baddr_of(?:_mut)?\s*!")


TOOLCHAIN_POLICY_PROSE_RULES: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        TOOLCHAIN_MSRV_FALLBACK_RE,
        f"stale pre-{REQUIRED_WORKSPACE_RUST_VERSION} MSRV fallback advice",
    ),
    (
        TOOLCHAIN_RESOLVER2_BASELINE_RE,
        f'stale resolver = "2" baseline framing (use resolver = "{REQUIRED_WORKSPACE_RESOLVER}" for Rust {REQUIRED_WORKSPACE_EDITION})',
    ),
    (
        TOOLCHAIN_STALE_RUSTC_PIN_RE,
        f"stale pre-{REQUIRED_WORKSPACE_RUST_VERSION} rustc toolchain pin",
    ),
    (
        LEAKED_PROMPT_META_RE,
        "leaked internal prompt-meta label in learner-facing prose",
    ),
)


@dataclasses.dataclass(frozen=True)
class BasicSyntaxReteachRule:
    """Declarative rule forbidding dedicated re-teaching of early-level basic syntax in late levels."""

    topic_id: str
    display_name: str
    canonical_owners: Tuple[str, ...]
    owner_labels: Tuple[str, ...]
    heading_pattern: re.Pattern[str]
    teaching_prose_pattern: re.Pattern[str]
    min_enforced_level: int = 5
    multiline_teaching_min_lines: int = 2
    legacy_heading_exemptions: Tuple[Tuple[str, str], ...] = ()


@dataclasses.dataclass(frozen=True)
class CrossLevelTopicOwnershipRule:
    """Declarative single-owner boundary rule for overlapping security domains across Levels 5–12."""

    topic_id: str
    domain: str
    display_name: str
    canonical_owners: Tuple[str, ...]
    owner_labels: Tuple[str, ...]
    heading_pattern: re.Pattern[str]
    prose_signal_pattern: re.Pattern[str]
    min_enforced_level: int = 5
    max_non_owner_section_signal_lines: int = 3
    allowed_bridge_files: Tuple[str, ...] = ()
    allowed_heading_substrings: Tuple[Tuple[str, str], ...] = ()


BASIC_SYNTAX_RETEACH_RULES: Tuple[BasicSyntaxReteachRule, ...] = (
    BasicSyntaxReteachRule(
        topic_id="turbofish",
        display_name="Turbofish (`::<T>`)",
        canonical_owners=(
            "level-01-foundations/01-cargo-variables-and-types.md",
            "level-02-domain-and-abstractions/02-generics-and-trait-bounds.md",
        ),
        owner_labels=("L1.1", "L2.2"),
        heading_pattern=re.compile(
            r"\bturbofish\b|(?:عامل|صياغة|syntax|operator)\s+`?::<[A-Za-z_][^>]*>`?|::<[T_]>",
            re.I,
        ),
        teaching_prose_pattern=re.compile(
            r"\bturbofish\b|(?:عامل|صياغة)\s+(?:الـ\s*)?`?::<[T_A-Za-z][^>]*>`?",
            re.I,
        ),
        min_enforced_level=5,
        multiline_teaching_min_lines=2,
        legacy_heading_exemptions=(),
    ),
)
