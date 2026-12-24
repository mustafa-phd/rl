#!/usr/bin/env python3
"""Automated verification for the Arabic Rust Systems & Security course.

Checks:
1. Fenced `rust` code blocks in README.md, examples/README.md, exercises/README.md,
   and level-*/*.md:
   - Positive blocks compile and execute strictly with `rustc --edition 2024`
     (with `-W unsafe_op_in_unsafe_fn -D warnings`; legacy edition fence tags
     such as `edition2021`/`edition2018`/`edition2015` are rejected; `--test`
     for `#[test]` blocks without `fn main`; `--crate-type lib` for
     self-contained `#![no_std]` library blocks without `fn main`).
   - Near-miss blocks (`// ❌` or `compile_fail`) fail compilation (unless
     explicitly marked as runtime failures, which must compile and exit non-zero).
   - Tagged external-crate / tool-specific / nightly / bare-metal conceptual
     blocks are cleanly skipped.
2. Optional `--miri` mode runs `cargo +nightly miri` on self-contained positive
   `unsafe` blocks to catch undefined behavior.
3. Relative Markdown links and heading anchors in README.md, examples/README.md,
   exercises/README.md, and level-*/*.md resolve to existing files and headings.
4. Core `len` instructional structure is present in every lesson file.
5. Repo-wide policy exclusions (WebAssembly, Game Dev, Desktop GUI, `rusqlite`,
   Windows Internals, macOS XNU) are enforced across all lessons, READMEs,
   `مصادر.txt`, `Cargo.toml`, `examples/` and `exercises/` `.rs` files, `.sh`
   scripts, and `.github/workflows/*.yml`/`.yaml`.
"""

from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import dataclasses
import functools
import os
import json
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unicodedata
import urllib.parse
from typing import Dict, List, Optional, Sequence, Set, Tuple

_SCRIPTS_DIR = str(pathlib.Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from _verifier_parsers import (  # noqa: E402
    CargoWorkspaceResolver,
    FeatureActivation,
    YamlParseError,
    collect_all_declared_dep_extra_features,
    expand_feature_activations,
    extract_markdown_http_link_urls,
    find_balanced_angle_end,
    is_rust_fence_info,
    iter_rust_generic_struct_decls,
    iter_rust_impl_for_generic_struct,
    parse_fence_info_tokens,
    parse_rust_type_param_bounds,
    parse_yaml_workflow,
    split_rust_top_level_commas,
)


SKIP_COMMENT_PREFIXES = (
    "// [خارجي:",
    "// [أداة:",
    "// [ليلي:",
    "// [no_std:",
)

EXTERNAL_CODE_PATTERNS = (
    re.compile(r"\buse\s+(?:tokio|proptest|kani|vstd|creusot_contracts|prusti_contracts|aya|aya_ebpf|embedded_hal|libfuzzer_sys|criterion|thiserror|anyhow|ml_kem|ml_dsa|x25519_dalek|ed25519_dalek|chacha20poly1305|aes_gcm|blake2|base64ct|hmac|hkdf|sha2|serde_json|rustix|seccompiler|syn|quote|proc_macro2|subtle|zeroize|rustls|quinn|snow|io_uring|opentelemetry|tss_esapi|cryptoki|axum|axum_extra|hyper|reqwest|tonic|tower|tower_http|tower_cookies|sqlx|libsql|turso|diesel|redb|sled|jsonwebtoken|argon2|ammonia|cookie|ipnet|url|pasetors|rusty_paseto|oauth2|openidconnect)\b"),
    re.compile(r"\b(?:tokio|kani|proptest|creusot_contracts|prusti_contracts|aya|aya_ebpf|embedded_hal|libfuzzer_sys|criterion|thiserror|anyhow|ml_kem|ml_dsa|x25519_dalek|ed25519_dalek|chacha20poly1305|aes_gcm|blake2|base64ct|hmac|hkdf|sha2|serde_json|rustix|seccompiler|rustls|quinn|snow|io_uring|opentelemetry|tss_esapi|cryptoki|axum|axum_extra|hyper|reqwest|tonic|tower|tower_http|tower_cookies|sqlx|libsql|turso|diesel|redb|sled|jsonwebtoken|argon2|ammonia|cookie|ipnet|url|pasetors|rusty_paseto|oauth2|openidconnect)::"),
    re.compile(r"#\[\s*(?:tokio::main|tokio::test|kani::|creusot::|prusti::|proc_macro|sqlx::test|tonic::async_trait)"),
    re.compile(r"\b(?:proptest|verus|fuzz_target)!\s*[\{\(\[]"),
    re.compile(r"^\s*#!\[feature\(", re.M),
)

REQUIRED_LEN_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("**خريطة الدرس:**", re.compile(r"\*\*خريطة الدرس:\*\*")),
    ("## مثال عملي", re.compile(r"^##\s+مثال عملي", re.M)),
    ("### خطأ قريب", re.compile(r"^###\s+خطأ قريب", re.M)),
    ("## لماذا يعمل هكذا ومتى يتوقف؟", re.compile(r"^##\s+لماذا يعمل هكذا ومتى يتوقف؟", re.M)),
    ("## خطأ شائع", re.compile(r"^##\s+خطأ شائع", re.M)),
    ("## توقّع النتيجة", re.compile(r"^##\s+توقّع النتيجة", re.M)),
    ("## تحدي", re.compile(r"^##\s+تحدي", re.M)),
    ("<details>", re.compile(r"<details>")),
    ("**المصادر:**", re.compile(r"\*\*المصادر:\*\*")),
)

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
HTTPS_MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(https://[^)\s]+\)")
SOURCE_BOILERPLATE_RE = re.compile(r"[\s،,؛;·•/|:\-–—()\[\]«»\"'؟?!.+&`]+")
DEFAULT_MAX_UNLINKED_SOURCE_CHARS = 24
DEFAULT_SOURCE_URL_LEVELS = tuple(f"level-{n:02d}" for n in range(1, 13))
DEFAULT_SOURCE_URL_LEVELS_STR = ",".join(DEFAULT_SOURCE_URL_LEVELS)
ANTI_SPOILER_LEVEL_DIR_RE = re.compile(r"^level-(\d{2})-.+$")
ANTI_SPOILER_EXERCISE_DIR_RE = re.compile(r"^ex-(\d{2})-.+$")
DEFAULT_MAX_RUST_BLOCK_LINES = 100
DEFAULT_MAX_CONSECUTIVE_RUST_LINES = 100
DEFAULT_MIN_INTERLEAVED_PROSE_LINES = 3
DEFAULT_MAX_README_TABLE_ROW_CHARS = 600
DEFAULT_MAX_LESSON_TABLE_ROW_CHARS = 550
DEFAULT_MAX_LESSON_BULLET_CHARS = 500
DEFAULT_MAX_LIST_BLOCK_CHARS = 2200
DEFAULT_MAX_LIST_BLOCK_ITEMS = 12
DEFAULT_MAX_LESSON_PROSE_CHARS = 450
DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS = 450
DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS = 600
DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS = 400
MIN_CLOSING_TAKEAWAYS = 2
MAX_CLOSING_TAKEAWAYS = 4
LABELED_SUMMARY_HEADING_RE = re.compile(
    r"^#{1,6}\s+(?:الخلاصة|ملخص|Summary)\b",
    re.I,
)
DEFAULT_POST_TABLE_LOOKAHEAD_LINES = 4
DEFAULT_POST_TABLE_OVERLAP_THRESHOLD = 0.36
DEFAULT_POST_TABLE_MIN_SHARED_TOKENS = 10
DEFAULT_POST_TABLE_HIGH_OVERLAP_THRESHOLD = 0.55
DEFAULT_POST_TABLE_HIGH_MIN_SHARED_TOKENS = 5
MARKDOWN_HEADING_RE = re.compile(r"^#{1,6}\s+")
MARKDOWN_HR_RE = re.compile(r"^(?:---+|\*\*\*+|___+)$")
MARKDOWN_LIST_ITEM_RE = re.compile(r"^\s*(?:[-*+]|\d+\.)\s+")
BLOCKQUOTE_PREFIX_RE = re.compile(r"^\s*(?:>[ \t]?)+")
HTML_WRAPPER_LINE_RE = re.compile(r"^\s*</?[a-zA-Z][^>]*>")
MARKDOWN_TABLE_SEP_RE = re.compile(r"^\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?$")
OVERLAP_TOKEN_RE = re.compile(r"[a-zA-Z0-9_\u0600-\u06FF]+")
OVERLAP_STOPWORDS = frozenset(
    {
        "في", "من", "على", "إلى", "عن", "مع", "أو", "و", "أن", "إن", "لا", "ما", "هو", "هي",
        "هذا", "هذه", "التي", "الذي", "عند", "بين", "كل", "بعد", "قبل", "عبر", "دون", "حتى",
        "منها", "لها", "بها", "فيها", "عليه", "عليها", "يكون", "تكون", "يتم", "تتم", "فقط",
        "ال", "لـ", "بـ", "وـ", "كـ", "فـ",
        "the", "and", "for", "with", "from", "that", "this", "not", "are", "was", "has", "can",
    }
)
HTML_DETAILS_SUMMARY_RE = re.compile(r"^</?(?:details|summary)(?:\s[^>]*)?>(?:.*</summary>)?$", re.I)
README_TABLE_ROW_GUARDRAIL_PATHS = frozenset({"README.md", "examples/README.md", "exercises/README.md"})
OPENING_META_ANNOUNCEMENT_RE = re.compile(r"^\s*في هذا الدرس\b", re.M)
INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
ACTIVE_NO_STD_RE = re.compile(r"^\s*#!\[no_std\]", re.M)
UNSAFE_CODE_RE = re.compile(r"\bunsafe\s*(?:\{|fn\b|trait\b|impl\b|extern\b)")
INLINE_ASM_RE = re.compile(r"\b(?:global_)?asm!")
COURSE_FORBIDDEN_WASM_RE = re.compile(
    r"(?:wasm-bindgen|wasm32|\bwasi\b|webassembly|\bwasm-pack\b|\bwasmtime\b|\bwasmer\b|\bwasm-opt\b|\bwasm-tools\b)",
    re.I,
)
COURSE_FORBIDDEN_GAMEDEV_RE = re.compile(r"\b(?:bevy|wgpu|ggez|macroquad|fyrox)\b", re.I)
COURSE_FORBIDDEN_GUI_RE = re.compile(
    r"\b(?:tauri|gtk(?:-rs|4)?|relm4?|iced|egui|eframe|slint|fltk|dioxus-desktop)\b",
    re.I,
)
COURSE_FORBIDDEN_RUSQLITE_RE = re.compile(r"\brusqlite\b", re.I)
COURSE_FORBIDDEN_WINDOWS_INTERNALS_RE = re.compile(
    r"\b(?:windows\s+internals|ntdll|ntoskrnl|winapi|windows-sys|windows-rs)\b",
    re.I,
)
COURSE_FORBIDDEN_MACOS_XNU_RE = re.compile(
    r"\b(?:macos\s+(?:xnu|internals)|xnu|mach_msg|iokit|kext)\b",
    re.I,
)
COURSE_FORBIDDEN_ROADMAP_FRAMING_RE = re.compile(
    r"(?:"
    r"\b(?:roadmap[\s-]+only|not\s+a\s+standalone\s+course|study[\s-]+guide\s+only|companion\s+roadmap)\b"
    r"|خارطة\s+طريق\s+فقط"
    r"|مجر[ّ]?د\s+خارطة\s+طريق"
    r"|ليس(?:ت)?\s+(?:كورسًا|دورةً?|مرجعًا)\s+مستقل(?:ًا|ةً?)"
    r"|دليل\s+مذاكرة\s+فقط"
    r"|بديلًا?\s+عن\s+الكورس"
    r")",
    re.I,
)
README_OUT_OF_SCOPE_DISCLAIMER_RE = re.compile(
    r"^\s*-\s+\*\*خارج النطاق \(مستبعَد صراحةً\):\*\*"
)
LEVEL_DIR_NUM_RE = re.compile(r"^level-(\d+)(?:-|$)")
RUNTIME_MARKER_RE = re.compile(
    r"(?://\s*(?:\[?\s*runtime\b|❌\s*\[?\s*runtime\b|runtime-fail\b)|//\s*\[تشغيل:)",
    re.I,
)
TYPESTATE_LINT_ALLOW_RE = re.compile(r"//\s*typestate-lint:\s*allow\b")
TYPESTATE_LINT_ALLOW_FILE_RE = re.compile(r"//\s*typestate-lint:\s*allow-file\b")
MOD_DECL_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)\s*\{")
GENERIC_STRUCT_DECL_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z]\w*)\s*<([^>]+)>\s*\{"
)
SIMPLE_STRUCT_DECL_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z]\w*)\s*\{"
)
ZST_STRUCT_DECL_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z]\w*)\s*(?:;|\(\s*(?:\(\s*\))?\s*\)\s*;)"
)
PUB_UNIT_STRUCT_DECL_RE = re.compile(
    r"\bpub(?:\([^)]*\))?\s+struct\s+([A-Z]\w*)\s*"
    r"(?:;|\{\s*\}|\(\s*(?:pub(?:\([^)]*\))?\s+\(\s*\)\s*,?\s*)?\)\s*;)"
)
SEALED_IMPL_FOR_RE = re.compile(
    r"\bimpl\s+(?:(?:[A-Za-z_]\w*::)*(?:sealed|private)|super)::Sealed[A-Za-z0-9_]*\s+for\s+(?:[A-Za-z_]\w*::)*([A-Z]\w*)\s*\{"
)
UNQUALIFIED_SEALED_IMPL_FOR_RE = re.compile(
    r"\bimpl\s+Sealed[A-Za-z0-9_]*\s+for\s+(?:[A-Za-z_]\w*::)*([A-Z]\w*)\s*\{"
)
SEALED_MOD_TRAIT_DECL_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?trait\s+([A-Z][A-Za-z0-9_]*)\b"
)
WEBHOOK_NONCE_PARAM_RE = re.compile(r"\bnonce\s*:")
WEBHOOK_NONCE_IDENT_RE = re.compile(r"\bnonce\b")
WEBHOOK_MAC_CALL_RE = re.compile(
    r"\b(?:[A-Za-z_]\w*::)*([A-Za-z0-9_]*(?:webhook[A-Za-z0-9_]*(?:tag|mac|hmac)|(?:mac|tag)_for_webhook))\s*\("
)
WEBHOOK_MAC_UPDATE_CALL_RE = re.compile(r"\.\s*update\s*\(")
PHANTOM_DATA_START_RE = re.compile(r"\bPhantomData\s*<")
PUB_FIELD_RE = re.compile(r"(?:^|[,{])\s*pub(?:\([^)]*\))?\s+[A-Za-z_]\w*\s*:", re.M)
MAX_JWT_LEEWAY_SECS = 30
JWT_VALIDATION_NEW_RE = re.compile(r"\bValidation::new\s*\(")
JWT_LEEWAY_ASSIGN_RE = re.compile(r"\.\s*leeway\s*=\s*(\d[\d_]*)(?:_?(?:u64|usize))?\b")
JWT_VALIDATE_NBF_RE = re.compile(r"\.\s*validate_nbf\s*=\s*true\b")
JWT_NBF_EXP_WINDOW_GUARD_RE = re.compile(
    r"(?:\b(?:[A-Za-z_]\w*\.)*nbf\s*>=\s*(?:[A-Za-z_]\w*\.)*exp\b"
    r"|\b(?:[A-Za-z_]\w*\.)*exp\s*<=\s*(?:[A-Za-z_]\w*\.)*nbf\b"
    r"|\bvalidate_jwt_temporal_claims\b)"
)
JWT_LIFETIME_BOUND_GUARD_RE = re.compile(
    r"(?:\b(?:[A-Za-z_]\w*\.)*exp\s*(?:\.\s*(?:saturating_sub|checked_sub)\s*\([^)\n]+\)|-\s*(?:[A-Za-z_]\w*\.)*(?:iat|now(?:_unix)?)\b)\s*(?:>=?|<=?)\s*"
    r"|\bvalidate_jwt_temporal_claims\b)"
)
JWT_CASE_SENSITIVE_TYP_RE = re.compile(
    r'(?:\bheader\.typ\b[^\n;]*?(?:==|!=)\s*(?:Some\s*\(\s*)?"at\+jwt"|'
    r'(?:Some\s*\(\s*)?"at\+jwt"\s*\)?\s*(?:==|!=)\s*header\.typ\b)',
    re.I,
)
GRAPHQL_VALIDATE_FRAGMENT_GRAPH_RE = re.compile(r"\bfn\s+validate_fragment_graph\b")
GRAPHQL_RECURSIVE_DFS_RE = re.compile(r"\bfn\s+dfs\s*(?:<[^>]*>)?\s*\(")
CHECKED_ARITH_OPTION_ORD_RE = re.compile(
    r"(?:\.|::)\s*checked_(?:mul|add|sub)\s*\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*\)\s*<=?\s*Some\s*\("
)
REVOCATION_STORE_TRAIT_RE = re.compile(r"\btrait\s+RevocationStore\b[^{]*\{")
RETENTION_LEEWAY_FN_RE = re.compile(r"\bfn\s+retention_leeway_secs\s*\(")
JWT_CLAIMS_STRUCT_RE = re.compile(r"\bstruct\s+\w*Claims\w*\s*(?:<[^>]*>)?\s*\{")
JWT_CLAIMS_FIELD_RE = re.compile(r"\b(?:sub|iss|aud|exp|iat|nbf)\s*:")
JWT_AUD_STRING_RE = re.compile(r"\baud\s*:\s*(?:String|&\s*(?:'[A-Za-z_]\w*\s+)?str)\b")
JWT_TIMESTAMP_USIZE_RE = re.compile(r"\b(exp|iat|nbf)\s*:\s*usize\b")
PASETORS_IMPLICIT_ASSERTION_RE = re.compile(
    r"\bpasetors::(?:[\w:]*\bImplicitAssertion\b|\{[^}]*\bImplicitAssertion\b)"
)
SERDE_DERIVE_RE = re.compile(r"#\[\s*derive\s*\([^)]*\b(?:serde::)?(?:De)?[Ss]erialize\b")
EXTERNAL_HEADER_SERDE_RE = re.compile(r"\bserde\b", re.I)
CT_EQ_HELPER_NAME_RE = re.compile(
    r"^(?:[A-Za-z0-9_]+_)?(?:ct_eq(?:_[A-Za-z0-9_]+)?|constant_time_eq|verify_pinned_fingerprint)$"
)
CT_SELECT_SWAP_HELPER_NAME_RE = re.compile(
    r"^(?:ct_select|ct_swap|ct_lookup)(?:_[A-Za-z0-9_]+)?$|^array_index_mask_nospec$"
)
STD_HINT_BLACK_BOX_CALL_RE = re.compile(r"\b(?:std|core)::hint::black_box\s*\(")
IMPORTED_HINT_MOD_RE = re.compile(
    r"\buse\s+(?:std|core)::(?:"
    r"hint\s*;"
    r"|hint::\{[^}]*\bself\b[^}]*\}"
    r"|\{[^}]*\bhint\b(?!\s*::)[^}]*\}"
    r")"
)
HINT_BLACK_BOX_CALL_RE = re.compile(r"\bhint::black_box\s*\(")
IMPORTED_BLACK_BOX_RE = re.compile(
    r"\buse\s+(?:std|core)::hint::(?:\{[^}]*(?:\bblack_box\b|\*)[^}]*\}|black_box\b|\*)"
)
BARE_BLACK_BOX_CALL_RE = re.compile(r"\bblack_box\s*\(")
SUBTLE_CT_EQ_RE = re.compile(r"\bsubtle::ConstantTimeEq\b")
IMPORTED_SUBTLE_CT_EQ_RE = re.compile(
    r"\buse\s+subtle::(?:\{[^}]*(?:\bConstantTimeEq\b|\*)[^}]*\}|ConstantTimeEq\b|\*)"
)
METHOD_CT_EQ_CALL_RE = re.compile(r"\.\s*ct_eq\s*\(")
SUBTLE_CONDITIONAL_SELECT_RE = re.compile(
    r"\bsubtle::(?:ConditionallySelectable|\w+::conditional_(?:select|swap))\b"
)
IMPORTED_SUBTLE_SELECT_RE = re.compile(
    r"\buse\s+subtle::(?:\{[^}]*(?:\bConditionallySelectable\b|\*)[^}]*\}|ConditionallySelectable\b|\*)"
)
CONDITIONAL_SELECT_CALL_RE = re.compile(r"(?:\.|::)\s*conditional_(?:select|swap)\s*\(")
UNIMPLEMENTED_STUB_RE = re.compile(r"\b(?:todo|unimplemented)\s*!\s*[\(\[\{]")
IN_FILE_CT_DELEGATION_RE = re.compile(r"\b(?:self::)?(ct_eq|constant_time_eq)\s*\(")
TEST_ATTR_NAME_RE = re.compile(r"^\s*(?:[A-Za-z_]\w*::)*test\b")
CANONICAL_PORT_REJECTION_VECTORS = (":0443", ":00080", ":+443")
EX05_JWKS_COOLDOWN_VECTORS = (
    "SUPPORTED_JWKS_ALGORITHMS",
    "JwksResolveError::UnsupportedAlgorithm",
    'resolve_and_pin_alg("unknown-attacker"',
)
EX05_ALG_NONE_WHITESPACE_VECTORS = (
    '" none "',
    "JwtHeaderError::AlgNoneRejected",
)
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
EX05_PUB_MOD_RE = re.compile(r"^\s*pub\s+mod\s+([A-Za-z_]\w*)\s*;", re.M)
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
)
EX11_HARDENING_PARITY_VECTORS = (
    "verify_pinned_fingerprint",
    "array_index_mask_nospec",
    "spectre_safe_get_with_mask",
    "SecretBuf([REDACTED])",
    "impl Drop for SecretBuf",
)
SECURITY_DRIFT_LINT_ALLOW_RE = re.compile(r"//\s*security-drift-lint:\s*allow\b")
SECURITY_DRIFT_LINT_ALLOW_FILE_RE = re.compile(r"//\s*security-drift-lint:\s*allow-file\b")
CARGO_TOML_PACKAGE_NAME_RE = re.compile(r'^\s*name\s*=\s*"([^"]+)"', re.M)
REQUIRED_WORKSPACE_EDITION = "2024"
REQUIRED_WORKSPACE_RUST_VERSION = "1.100.1"
REQUIRED_WORKSPACE_RESOLVER = "3"
DISALLOWED_BLOCK_EDITIONS = frozenset({"edition2015", "edition2018", "edition2021"})
REDUNDANT_BLOCK_EDITIONS = frozenset({"edition2024"})
ALLOWED_UNSAFE_OP_LINT_LEVELS = frozenset({"deny", "forbid"})
ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS = frozenset({"deny", "forbid"})
ALLOWED_UNSAFE_CRATES = frozenset(
    {
        "examples/level-04-loom",
        "examples/level-07-unsafe-miri",
        "examples/level-08-performance",
        "examples/level-10-nostd",
        # Holds the single audited `unsafe impl GlobalAlloc for CountingAllocator` dev-only harness.
        "examples/rl-alloc-counter",
        "exercises/ex-04-atomics",
        "exercises/ex-07-unsafe-ffi",
        "exercises/ex-08-perf-swar",
        "exercises/ex-09-constant-time",
        "exercises/ex-10-nostd-mmio",
    }
)
FORBID_UNSAFE_CODE_RE = re.compile(r"#!\s*\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")
UNSAFE_BLOCK_RE = re.compile(r"\bunsafe\s*\{")
SAFETY_COMMENT_RE = re.compile(r"(?://|/\*)\s*SAFETY:")
ZEROIZE_REQUIRED_CRYPTO_CRATES = ("hmac", "sha2")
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
)


@dataclasses.dataclass
class CodeBlock:
    file_path: pathlib.Path
    line_no: int
    fence_len: int
    info: str
    body: str
    end_line: int = 0

    @property
    def info_tokens(self) -> List[str]:
        return parse_fence_info_tokens(self.info)


@dataclasses.dataclass
class Stats:
    files_checked: int = 0
    policy_files_checked: int = 0
    positive_ok: int = 0
    nostd_lib_ok: int = 0
    test_ok: int = 0
    nearmiss_ok: int = 0
    skipped: int = 0
    links_checked: int = 0
    drills_ok: int = 0
    compile_fail_doctests_ok: int = 0
    starter_tests_failed: int = 0
    starter_loom_tests_failed: int = 0
    miri_ok: int = 0
    miri_skipped: int = 0

    def merge(self, other: "Stats") -> None:
        self.files_checked += other.files_checked
        self.policy_files_checked += other.policy_files_checked
        self.positive_ok += other.positive_ok
        self.nostd_lib_ok += other.nostd_lib_ok
        self.test_ok += other.test_ok
        self.nearmiss_ok += other.nearmiss_ok
        self.skipped += other.skipped
        self.links_checked += other.links_checked
        self.drills_ok += other.drills_ok
        self.compile_fail_doctests_ok += other.compile_fail_doctests_ok
        self.starter_tests_failed += other.starter_tests_failed
        self.starter_loom_tests_failed += other.starter_loom_tests_failed
        self.miri_ok += other.miri_ok
        self.miri_skipped += other.miri_skipped


def _rustc_worker_count() -> int:
    return min(os.cpu_count() or 4, 8)


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _scan_raw_string_end(code: str, start: int) -> Optional[int]:
    """If `code[start:]` starts a Rust raw string (`r`, `br`, `cr`), return index after closing `\"###`, else None."""
    n = len(code)
    if start > 0 and _is_ident_char(code[start - 1]):
        return None
    pos = start
    if code[pos] in ("b", "c") and pos + 1 < n and code[pos + 1] == "r":
        pos += 2
    elif code[pos] == "r":
        pos += 1
    else:
        return None
    hash_count = 0
    while pos < n and code[pos] == "#":
        hash_count += 1
        pos += 1
    if pos >= n or code[pos] != '"':
        return None
    pos += 1
    closing = '"' + ("#" * hash_count)
    end_idx = code.find(closing, pos)
    if end_idx == -1:
        return n
    return end_idx + len(closing)


_NORMAL_STR_BODY_RE = re.compile(r'[^"\\]*(?:\\.[^"\\]*)*"', re.DOTALL)
_BLOCK_COMMENT_TOKEN_RE = re.compile(r"/\*|\*/")
_RUST_LEX_OUTER_RE = re.compile(r'//|/\*|(?:[bc]?r)#*"|[bc]?"|b?\'|#\[')
_RUST_LEX_IN_ATTR_RE = re.compile(r'//|/\*|(?:[bc]?r)#*"|[bc]?"|b?\'|[\[\]]')
_BRACE_SCAN_RE = re.compile(r'[{}]|(?:[bc]?r)#*"|[bc]?"|b?\'')
_FN_SIG_SCAN_RE = re.compile(r'[()\[\]<>;{]|(?:[bc]?r)#*"|[bc]?"|b?\'')


def _scan_normal_string_end(code: str, start: int) -> Optional[int]:
    """If `code[start:]` starts a Rust string (`\"`, `b\"`, `c\"`), return index after closing `\"`, else None."""
    n = len(code)
    pos = start
    if code[pos] in ("b", "c"):
        if start > 0 and _is_ident_char(code[start - 1]):
            return None
        if pos + 1 >= n or code[pos + 1] != '"':
            return None
        pos += 2
    elif code[pos] == '"':
        pos += 1
    else:
        return None
    m = _NORMAL_STR_BODY_RE.match(code, pos)
    return m.end() if m is not None else n


def _scan_char_literal_end(code: str, start: int) -> Optional[int]:
    """If `code[start:]` starts a Rust char/byte-char literal (not a lifetime), return index after closing `'`, else None."""
    n = len(code)
    pos = start
    if code[pos] == "b":
        if start > 0 and _is_ident_char(code[start - 1]):
            return None
        if pos + 1 >= n or code[pos + 1] != "'":
            return None
        pos += 1
    elif code[pos] != "'":
        return None

    # Now code[pos] == "'"
    if pos + 1 >= n:
        return None
    nxt = code[pos + 1]
    if nxt == "\\":
        # Escaped char literal like '\'', '\\', '\n', '\x7f', '\u{1234}'
        j = pos + 2
        if j < n:
            j += 1  # consume escaped char
        while j < n and code[j] not in ("'", "\n", "\r"):
            j += 1
        if j < n and code[j] == "'":
            return j + 1
        return None
    if pos + 2 < n and code[pos + 2] == "'" and nxt not in ("'", "\n", "\r"):
        return pos + 3
    return None


def _scan_block_comment_end(code: str, start: int) -> Optional[int]:
    """If `code[start:]` starts a Rust block comment `/* ... */` (supporting nesting), return end index."""
    n = len(code)
    if start + 1 >= n or code[start] != "/" or code[start + 1] != "*":
        return None
    pos = start + 2
    depth = 1
    while depth > 0:
        m = _BLOCK_COMMENT_TOKEN_RE.search(code, pos)
        if m is None:
            return n
        if code[m.start()] == "/":
            depth += 1
        else:
            depth -= 1
        pos = m.end()
    return pos


@dataclasses.dataclass(frozen=True)
class RustCommentSpan:
    """Authentic Rust comment span with synchronized offsets and 1-based line / 0-based col coordinates."""

    start: int
    end: int
    line_no: int
    col_start: int
    end_line_no: int
    col_end: int
    text: str
    is_block: bool = False
    in_attr: bool = False


@dataclasses.dataclass(frozen=True)
class RustLexResult:
    """Synchronized single-pass lexical views of Rust 2024 source code."""

    source: str
    masked_code: str
    comment_spans: Tuple[RustCommentSpan, ...]
    literal_spans: Tuple[Tuple[int, int], ...]
    attr_spans: Tuple[Tuple[int, int], ...]
    line_ranges: Tuple[Tuple[int, int], ...]


def _mask_segment_preserving_newlines(segment: str) -> str:
    """Replace non-newline characters in `segment` with spaces while preserving exact offsets."""
    if "\n" not in segment:
        return " " * len(segment)
    return "\n".join(" " * len(part) for part in segment.split("\n"))


@functools.lru_cache(maxsize=2048)
def _compute_line_ranges(code: str) -> Tuple[Tuple[int, int], ...]:
    """Return `(start, end)` character offsets for each line (excluding `\\n` / `\\r\\n`)."""
    ranges: List[Tuple[int, int]] = []
    n = len(code)
    start = 0
    while True:
        nl = code.find("\n", start)
        if nl == -1:
            end = n - 1 if n > start and code[n - 1] == "\r" else n
            ranges.append((start, end))
            break
        end = nl - 1 if nl > start and code[nl - 1] == "\r" else nl
        ranges.append((start, end))
        start = nl + 1
    return tuple(ranges)


@functools.lru_cache(maxsize=2048)
def _scan_rust2024_source(code: str) -> RustLexResult:
    """Single-pass Rust 2024 lexical scanner producing synchronized masked code and comment/literal/attr spans.

    Accurately handles:
      - Line comments (`// ...`) and nested block comments (`/* outer /* inner */ */`)
      - Raw strings (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`)
      - Normal, byte, and Rust 2024 C-string literals (`"..."`, `b"..."`, `c"..."`)
      - Char and byte-char literals (`'a'`, `'\\n'`, `'\\x7f'`, `'\\u{10FFFF}'`, `b'x'`)
        without confusing Rust lifetimes (`'a`, `'static`)
      - Outer attributes (`#[...]`, including nested brackets and multiline spans)
    """
    n = len(code)
    i = 0
    line_no = 1
    line_start = 0
    line_pos = 0

    masked_parts: List[str] = []
    comment_spans: List[RustCommentSpan] = []
    literal_spans: List[Tuple[int, int]] = []
    attr_spans: List[Tuple[int, int]] = []

    attr_start: Optional[int] = None
    attr_bracket_depth = 0
    code_seg_start = 0

    def _flush_code(end_pos: int) -> None:
        nonlocal code_seg_start
        if end_pos > code_seg_start:
            masked_parts.append(code[code_seg_start:end_pos])
            code_seg_start = end_pos

    def _advance_lines(seg_start: int, seg_end: int) -> Tuple[int, int, int, int]:
        nonlocal line_no, line_start, line_pos
        if seg_start > line_pos:
            nl_gap = code.count("\n", line_pos, seg_start)
            if nl_gap:
                line_no += nl_gap
                line_start = code.rfind("\n", line_pos, seg_start) + 1
        start_line = line_no
        start_col = seg_start - line_start
        nl_count = code.count("\n", seg_start, seg_end)
        if nl_count:
            line_no += nl_count
            line_start = code.rfind("\n", seg_start, seg_end) + 1
        line_pos = seg_end
        end_line = line_no
        end_col = seg_end - line_start
        return start_line, start_col, end_line, end_col

    outer_search = _RUST_LEX_OUTER_RE.search
    in_attr_search = _RUST_LEX_IN_ATTR_RE.search
    str_body_match = _NORMAL_STR_BODY_RE.match

    while i < n:
        m = outer_search(code, i) if attr_start is None else in_attr_search(code, i)
        if m is None:
            break
        tok_start = m.start()
        tok_end = m.end()
        ch = code[tok_start]

        # 1. Comments: // ... or nested /* ... */
        if ch == "/":
            _flush_code(tok_start)
            if code[tok_start + 1] == "/":
                end = code.find("\n", tok_start + 2)
                if end == -1:
                    end = n
                s_line, s_col, e_line, e_col = _advance_lines(tok_start, end)
                comment_spans.append(
                    RustCommentSpan(
                        start=tok_start,
                        end=end,
                        line_no=s_line,
                        col_start=s_col,
                        end_line_no=e_line,
                        col_end=e_col,
                        text=code[tok_start:end],
                        is_block=False,
                        in_attr=attr_start is not None,
                    )
                )
                masked_parts.append(" " * (end - tok_start))
            else:
                end = _scan_block_comment_end(code, tok_start)
                assert end is not None
                s_line, s_col, e_line, e_col = _advance_lines(tok_start, end)
                comment_spans.append(
                    RustCommentSpan(
                        start=tok_start,
                        end=end,
                        line_no=s_line,
                        col_start=s_col,
                        end_line_no=e_line,
                        col_end=e_col,
                        text=code[tok_start:end],
                        is_block=True,
                        in_attr=attr_start is not None,
                    )
                )
                masked_parts.append(_mask_segment_preserving_newlines(code[tok_start:end]))
            i = end
            code_seg_start = i
            continue

        # 2. Outer attribute start `#[` (only matched when attr_start is None)
        if ch == "#":
            attr_start = tok_start
            attr_bracket_depth = 1
            i = tok_end
            continue

        # 3. Attribute bracket tracking `[` / `]` (only matched when attr_start is not None)
        if ch == "[":
            attr_bracket_depth += 1
            i = tok_end
            continue
        if ch == "]":
            attr_bracket_depth -= 1
            if attr_bracket_depth == 0:
                assert attr_start is not None
                attr_spans.append((attr_start, tok_end))
                attr_start = None
            i = tok_end
            continue

        # 4. Normal unprefixed string `"..."`
        if ch == '"':
            str_m = str_body_match(code, tok_end)
            str_end = str_m.end() if str_m is not None else n
            _flush_code(tok_start)
            literal_spans.append((tok_start, str_end))
            masked_parts.append(_mask_segment_preserving_newlines(code[tok_start:str_end]))
            i = str_end
            code_seg_start = i
            continue

        # 5. Unprefixed char literal vs lifetime `'...`
        if ch == "'":
            char_end = _scan_char_literal_end(code, tok_start)
            if char_end is not None:
                _flush_code(tok_start)
                literal_spans.append((tok_start, char_end))
                masked_parts.append(_mask_segment_preserving_newlines(code[tok_start:char_end]))
                i = char_end
                code_seg_start = i
                continue
            i = tok_start + 1
            continue

        # 6. Prefixed literals: raw strings (r#*", br#*", cr#*"), byte/C strings (b", c"), byte-char (b')
        if tok_start > 0 and _is_ident_char(code[tok_start - 1]):
            i = tok_start + 1
            continue

        nxt = code[tok_start + 1]
        if nxt == "'":
            char_end = _scan_char_literal_end(code, tok_start)
            if char_end is not None:
                _flush_code(tok_start)
                literal_spans.append((tok_start, char_end))
                masked_parts.append(_mask_segment_preserving_newlines(code[tok_start:char_end]))
                i = char_end
                code_seg_start = i
                continue
            i = tok_start + 1
            continue

        if ch in ("b", "c") and nxt == '"':
            str_m = str_body_match(code, tok_end)
            str_end = str_m.end() if str_m is not None else n
            _flush_code(tok_start)
            literal_spans.append((tok_start, str_end))
            masked_parts.append(_mask_segment_preserving_newlines(code[tok_start:str_end]))
            i = str_end
            code_seg_start = i
            continue

        # Raw string: r#*", br#*", cr#*"
        prefix_len = 2 if ch in ("b", "c") else 1
        hash_count = (tok_end - 1) - (tok_start + prefix_len)
        closing = '"' + ("#" * hash_count)
        end_idx = code.find(closing, tok_end)
        raw_end = n if end_idx == -1 else end_idx + len(closing)
        _flush_code(tok_start)
        literal_spans.append((tok_start, raw_end))
        masked_parts.append(_mask_segment_preserving_newlines(code[tok_start:raw_end]))
        i = raw_end
        code_seg_start = i

    _flush_code(n)
    return RustLexResult(
        source=code,
        masked_code="".join(masked_parts),
        comment_spans=tuple(comment_spans),
        literal_spans=tuple(literal_spans),
        attr_spans=tuple(attr_spans),
        line_ranges=_compute_line_ranges(code),
    )


def strip_line_comments(code: str) -> str:
    """Strip Rust `//` line comments and nested `/* ... */` block comments outside string/char literals."""
    lex = _scan_rust2024_source(code)
    if not lex.comment_spans:
        return code
    out: List[str] = []
    pos = 0
    for cspan in lex.comment_spans:
        if cspan.start > pos:
            out.append(code[pos : cspan.start])
        if cspan.is_block:
            nl_count = cspan.text.count("\n")
            if nl_count:
                out.append("\n" * nl_count)
            else:
                out.append(" ")
        pos = cspan.end
    if pos < len(code):
        out.append(code[pos:])
    return "".join(out)


_FENCE_OPEN_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})([^\r\n]*)$")


def _parse_fence_open(line: str) -> Optional[Tuple[str, int, str]]:
    """Parse a CommonMark opening code fence line.

    Supports 3+ backticks or tildes with optional leading spaces/tabs (for
    list-indented fences). Per CommonMark, backtick fence info strings must not
    contain backticks. Returns `(fence_char, fence_len, info_str)` or None.
    """
    raw = line.rstrip("\r\n")
    m = _FENCE_OPEN_RE.match(raw)
    if not m:
        return None
    fence_seq = m.group(1)
    fence_char = fence_seq[0]
    info = m.group(2)
    if fence_char == "`" and "`" in info:
        return None
    return fence_char, len(fence_seq), info.strip()


def _is_fence_close(line: str, fence_char: str, fence_len: int) -> bool:
    """Return True if `line` is a valid CommonMark closing fence for `(fence_char, fence_len)`."""
    raw = line.rstrip("\r\n")
    stripped = raw.lstrip(" \t")
    if not stripped.startswith(fence_char * fence_len):
        return False
    rest = stripped.lstrip(fence_char)
    return rest.strip(" \t") == ""


def extract_fenced_blocks(
    file_path: pathlib.Path,
    text: str,
    errors: Optional[List[str]] = None,
    repo_root: Optional[pathlib.Path] = None,
) -> List[CodeBlock]:
    """Extract fenced code blocks supporting 3+ backticks or tildes (handles nested fences)."""
    blocks: List[CodeBlock] = []
    lines = text.splitlines(keepends=True)
    in_fence = False
    fence_char = ""
    fence_len = 0
    info = ""
    start_line = 0
    body_lines: List[str] = []

    for idx, line in enumerate(lines, 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, info = opened
                in_fence = True
                start_line = idx
                body_lines = []
        else:
            if _is_fence_close(line, fence_char, fence_len):
                blocks.append(
                    CodeBlock(
                        file_path=file_path,
                        line_no=start_line,
                        fence_len=fence_len,
                        info=info,
                        body="".join(body_lines),
                        end_line=idx,
                    )
                )
                in_fence = False
            else:
                body_lines.append(line)

    if in_fence and errors is not None:
        rel = file_path.relative_to(repo_root) if repo_root is not None else file_path
        errors.append(f"{rel}:{start_line}: unclosed fenced code block")

    return blocks


def should_skip_block(block: CodeBlock) -> Optional[str]:
    """Return a skip reason if the Rust block is conceptual / external-crate / tool-specific."""
    tokens = block.info_tokens
    if "ignore" in tokens:
        return "rust,ignore fence"

    first_nonempty = next((line.strip() for line in block.body.splitlines() if line.strip()), "")
    for prefix in SKIP_COMMENT_PREFIXES:
        if first_nonempty.startswith(prefix):
            return f"tagged conceptual block ({prefix}...)"

    code_no_comments = strip_line_comments(block.body)
    if not code_no_comments.strip():
        return "comment-only block"

    for pat in EXTERNAL_CODE_PATTERNS:
        if pat.search(code_no_comments):
            return f"external crate/tool/nightly feature ({pat.pattern[:32]})"

    return None


def classify_block(block: CodeBlock) -> Tuple[str, str]:
    """Classify a non-skipped Rust block.

    Returns (expectation, compile_mode):
      - expectation: 'positive' | 'positive_norun' | 'compile_fail' | 'runtime_fail'
      - compile_mode: 'bin' | 'test' | 'nostd_lib'
    """
    tokens = block.info_tokens
    code_no_comments = strip_line_comments(block.body)

    has_main = bool(re.search(r"\bfn\s+main\s*\(", code_no_comments))
    has_test = bool(re.search(r"#\[\s*test\s*\]", code_no_comments))
    is_nostd = bool(ACTIVE_NO_STD_RE.search(code_no_comments))

    if has_test and not has_main:
        compile_mode = "test"
    elif is_nostd and not has_main:
        compile_mode = "nostd_lib"
    else:
        compile_mode = "bin"

    is_nearmiss = ("// ❌" in block.body) or ("compile_fail" in tokens)
    is_runtime_marker = bool(RUNTIME_MARKER_RE.search(block.body)) or ("runtime_fail" in tokens)

    if is_nearmiss:
        if is_runtime_marker and "compile_fail" not in tokens:
            expectation = "runtime_fail"
        else:
            expectation = "compile_fail"
    elif "no_run" in tokens or compile_mode == "nostd_lib":
        expectation = "positive_norun"
    else:
        expectation = "positive"

    return expectation, compile_mode


def find_disallowed_block_editions(block: CodeBlock) -> List[str]:
    """Return any legacy Rust edition fence tags (2015/2018/2021) present on a code block."""
    return sorted(tok for tok in set(block.info_tokens) if tok in DISALLOWED_BLOCK_EDITIONS)


def find_redundant_block_editions(block: CodeBlock) -> List[str]:
    """Return any redundant `edition2024` fence tags present on a code block."""
    return sorted(tok for tok in set(block.info_tokens) if tok in REDUNDANT_BLOCK_EDITIONS)


def resolve_block_edition(block: CodeBlock) -> str:
    """Return the required Rust edition ("2024") for a Markdown code block.

    Legacy edition opt-outs (`edition2021`, `edition2018`, `edition2015`) and
    redundant `edition2024` fence tags are disallowed because the course targets
    Rust 2024 Edition exclusively.
    """
    disallowed = find_disallowed_block_editions(block)
    if disallowed:
        raise ValueError(
            f"legacy Rust edition tag(s) {disallowed} are disallowed; only Rust {REQUIRED_WORKSPACE_EDITION} is supported"
        )
    redundant = find_redundant_block_editions(block)
    if redundant:
        raise ValueError(
            f"redundant Rust edition tag(s) {redundant} are disallowed; use plain ```rust fences (Rust {REQUIRED_WORKSPACE_EDITION} is the sole course edition)"
        )
    return REQUIRED_WORKSPACE_EDITION


def _miri_manifest_text(edition: str = REQUIRED_WORKSPACE_EDITION) -> str:
    if edition != REQUIRED_WORKSPACE_EDITION:
        raise ValueError(
            f"Miri crate edition must be '{REQUIRED_WORKSPACE_EDITION}', got {edition!r}"
        )
    return (
        '[package]\n'
        'name = "miri_check"\n'
        'version = "0.1.0"\n'
        f'edition = "{edition}"\n'
        '\n'
        '[lints.rust]\n'
        'unsafe_op_in_unsafe_fn = "deny"\n'
    )


EXPECT_ERROR_COMMENT_RE = re.compile(r"//[^\n]*\bexpect_error\s*[:=]([^\n]*)", re.I)
EXPECT_ERROR_FENCE_RE = re.compile(r"\bexpect_error\s*[:=]\s*([^\s,]+)", re.I)


def extract_block_expected_error_codes(block: CodeBlock) -> List[str]:
    """Extract deduplicated `E####` codes from explicit annotations or inline `//` comments.

    Explicit `compile_fail,E####` / `expect_error` fence attributes and `// expect_error:`
    comments take precedence over general inline `//` comment scanning. String and char
    literals are masked before scanning comments so URLs or strings containing `//` are ignored.
    """
    codes: List[str] = []
    seen: Set[str] = set()

    def _add_codes(raw: str) -> None:
        for code in RUSTC_ERROR_CODE_RE.findall(raw.upper()):
            if code not in seen:
                seen.add(code)
                codes.append(code)

    # 1. Explicit fence info attributes: `compile_fail,E0382`, `expect_error=E0382`, `expect_error: E0382`
    for tok in block.info_tokens:
        upper = tok.upper()
        if re.fullmatch(r"E\d{4}", upper) and upper not in seen:
            seen.add(upper)
            codes.append(upper)
    for m in EXPECT_ERROR_FENCE_RE.finditer(block.info):
        _add_codes(m.group(1))

    masked_body = _mask_rust_literals(block.body)

    # 2. Explicit `// expect_error:` or `// expect_error=` comments (after masking literals)
    for line in masked_body.splitlines():
        comment_idx = line.find("//")
        if comment_idx == -1:
            continue
        m = EXPECT_ERROR_COMMENT_RE.search(line[comment_idx:])
        if m:
            _add_codes(m.group(1))

    if codes:
        return codes

    # 3. Fallback: general inline `//` comments mentioning `E####` codes
    for line in masked_body.splitlines():
        comment_idx = line.find("//")
        if comment_idx != -1:
            _add_codes(line[comment_idx + 2 :])

    return codes


def first_diagnostic_line(stderr: str) -> str:
    for line in stderr.splitlines():
        s = line.strip()
        if s:
            return s
    return "(no stderr output)"


def verify_rust_block(
    block: CodeBlock,
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool,
) -> None:
    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"

    disallowed_editions = find_disallowed_block_editions(block)
    if disallowed_editions:
        errors.append(
            f"{loc}: disallowed legacy Rust edition fence tag(s) {disallowed_editions}; "
            f"only Rust {REQUIRED_WORKSPACE_EDITION} is supported"
        )
        return

    redundant_editions = find_redundant_block_editions(block)
    if redundant_editions:
        errors.append(
            f"{loc}: redundant Rust edition fence tag(s) {redundant_editions}; "
            f"use plain ```rust fences because Rust {REQUIRED_WORKSPACE_EDITION} is the sole course edition"
        )
        return

    skip_reason = should_skip_block(block)
    if skip_reason is not None:
        stats.skipped += 1
        if verbose:
            print(f"  [SKIP] {loc} ({skip_reason})")
        return

    expectation, compile_mode = classify_block(block)

    src_path = tmp_dir / "snippet.rs"
    out_path = tmp_dir / ("libsnippet.rlib" if compile_mode == "nostd_lib" else "snippet_bin")
    src_path.write_text(block.body, encoding="utf-8")

    edition = resolve_block_edition(block)
    cmd = ["rustc", "--edition", edition, str(src_path), "-o", str(out_path)]
    if expectation in ("positive", "positive_norun"):
        cmd.extend(["-W", "unsafe_op_in_unsafe_fn", "-D", "warnings"])
    if compile_mode == "test":
        cmd.append("--test")
    elif compile_mode == "nostd_lib":
        cmd.extend(["--crate-type", "lib"])

    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: rustc timed out after 30s")
        return

    if expectation == "compile_fail":
        if comp.returncode != 0:
            expected_codes = extract_block_expected_error_codes(block)
            if expected_codes:
                emitted = sorted(set(RUSTC_EMITTED_ERROR_CODE_RE.findall(comp.stderr)))
                emitted_set = set(emitted)
                failed = False
                for expected_code in expected_codes:
                    if expected_code not in emitted_set:
                        observed = ", ".join(emitted) if emitted else "uncoded diagnostic"
                        errors.append(
                            f"{loc}: near-miss block expects {expected_code}, but "
                            f"rustc --edition {edition} emitted {observed} "
                            f"({first_diagnostic_line(comp.stderr)})"
                        )
                        failed = True
                if not failed:
                    stats.nearmiss_ok += 1
                    if verbose:
                        print(f"  [OK near-miss:{','.join(expected_codes)}] {loc}")
            else:
                stats.nearmiss_ok += 1
                if verbose:
                    print(f"  [OK near-miss] {loc}")
        else:
            errors.append(
                f"{loc}: near-miss block (// ❌ or compile_fail) unexpectedly compiled cleanly"
            )
        return

    if comp.returncode != 0:
        errors.append(
            f"{loc}: compilation failed ({compile_mode}): {first_diagnostic_line(comp.stderr)}"
        )
        return

    if expectation == "positive_norun":
        if compile_mode == "nostd_lib":
            stats.nostd_lib_ok += 1
        else:
            stats.positive_ok += 1
        if verbose:
            print(f"  [OK compile-only:{compile_mode}] {loc}")
        return

    try:
        run = subprocess.run([str(out_path)], capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: compiled binary timed out after 15s")
        return

    if expectation == "runtime_fail":
        if run.returncode != 0:
            stats.nearmiss_ok += 1
            if verbose:
                print(f"  [OK runtime-fail] {loc}")
        else:
            errors.append(
                f"{loc}: runtime near-miss block unexpectedly exited with status 0"
            )
        return

    if run.returncode != 0:
        detail = first_diagnostic_line(run.stderr or run.stdout)
        errors.append(f"{loc}: execution failed (exit {run.returncode}): {detail}")
        return

    if compile_mode == "test":
        stats.test_ok += 1
    else:
        stats.positive_ok += 1
    if verbose:
        print(f"  [OK {compile_mode}] {loc}")


@functools.lru_cache(maxsize=2048)
def _find_matching_brace(code: str, open_brace_idx: int) -> Optional[int]:
    """Return index of the matching `}` for `code[open_brace_idx] == '{'`, skipping string/char literals."""
    n = len(code)
    if open_brace_idx < 0 or open_brace_idx >= n or code[open_brace_idx] != "{":
        return None
    depth = 1
    pos = open_brace_idx + 1
    search = _BRACE_SCAN_RE.search
    str_body_match = _NORMAL_STR_BODY_RE.match
    while pos < n:
        m = search(code, pos)
        if m is None:
            return None
        tok_start = m.start()
        tok_end = m.end()
        ch = code[tok_start]
        if ch == "{":
            depth += 1
            pos = tok_end
            continue
        if ch == "}":
            depth -= 1
            if depth == 0:
                return tok_start
            pos = tok_end
            continue
        if ch == '"':
            str_m = str_body_match(code, tok_end)
            pos = str_m.end() if str_m is not None else n
            continue
        if ch == "'":
            char_end = _scan_char_literal_end(code, tok_start)
            pos = char_end if char_end is not None else tok_start + 1
            continue
        if tok_start > 0 and _is_ident_char(code[tok_start - 1]):
            pos = tok_start + 1
            continue
        nxt = code[tok_start + 1]
        if nxt == "'":
            char_end = _scan_char_literal_end(code, tok_start)
            pos = char_end if char_end is not None else tok_start + 1
            continue
        if ch in ("b", "c") and nxt == '"':
            str_m = str_body_match(code, tok_end)
            pos = str_m.end() if str_m is not None else n
            continue
        prefix_len = 2 if ch in ("b", "c") else 1
        hash_count = (tok_end - 1) - (tok_start + prefix_len)
        closing = '"' + ("#" * hash_count)
        end_idx = code.find(closing, tok_end)
        pos = n if end_idx == -1 else end_idx + len(closing)
    return None


def _extract_brace_span(code: str, open_brace_idx: int) -> int:
    """Return index immediately after the matching '}' for code[open_brace_idx] == '{'."""
    close_idx = _find_matching_brace(code, open_brace_idx)
    return close_idx + 1 if close_idx is not None else len(code)


def _find_mod_spans(code: str) -> List[Tuple[str, int, int]]:
    """Return (mod_name, brace_start, brace_end) for all inline `mod name { ... }` blocks."""
    spans: List[Tuple[str, int, int]] = []
    for m in MOD_DECL_RE.finditer(code):
        brace_start = m.end() - 1
        brace_end = _extract_brace_span(code, brace_start)
        spans.append((m.group(1), brace_start, brace_end))
    return spans


def _extract_phantom_data_inners(struct_body: str) -> List[str]:
    """Extract inner type arguments of `PhantomData<...>`, handling `->` and nested `<...>`."""
    inners: List[str] = []
    length = len(struct_body)
    for m in PHANTOM_DATA_START_RE.finditer(struct_body):
        depth = 1
        pos = m.end()
        while pos < length and depth > 0:
            ch = struct_body[pos]
            if ch == "<":
                depth += 1
            elif ch == ">":
                if pos > 0 and struct_body[pos - 1] == "-":
                    pass
                else:
                    depth -= 1
                    if depth == 0:
                        inners.append(struct_body[m.end() : pos].strip())
                        break
            pos += 1
    return inners


def _enclosing_non_sealed_mod(
    pos: int, mod_spans: List[Tuple[str, int, int]]
) -> Optional[Tuple[str, int, int]]:
    """Return the innermost non-`sealed` inline module span enclosing `pos`, if any."""
    candidates = [
        span for span in mod_spans if span[0] != "sealed" and span[1] <= pos < span[2]
    ]
    if not candidates:
        return None
    return min(candidates, key=lambda span: span[2] - span[1])


def _verify_typestate_code(
    code: str,
    loc: str,
    errors: List[str],
    *,
    require_inline_mod: bool = True,
    check_sealed_unit_markers: bool = False,
) -> None:
    """Shared typestate hardening checks for lesson Rust blocks and workspace `.rs` files."""
    code = _mask_rust_strings_and_comments(code)
    mod_spans = _find_mod_spans(code)
    zst_structs = set(ZST_STRUCT_DECL_RE.findall(code))
    has_generic_typestate_struct = False

    # 1. Generic typestate structs with PhantomData<...> (balanced generics + optional `where` clauses)
    for decl in iter_rust_generic_struct_decls(code):
        struct_name = decl.name
        body_start = decl.body_open_brace
        body_end = _extract_brace_span(code, body_start)
        struct_body = code[body_start + 1 : body_end - 1]

        phantom_inners = _extract_phantom_data_inners(struct_body)
        if not phantom_inners:
            continue

        type_params, all_param_names = parse_rust_type_param_bounds(
            decl.raw_params, decl.raw_where
        )
        if not type_params:
            continue

        phantom_params = [
            p
            for p in type_params
            if any(re.search(rf"\b{re.escape(p)}\b", inner) for inner in phantom_inners)
        ]
        if not phantom_params:
            continue

        # Detect whether this generic struct is a typestate machine
        has_concrete_state_impl = False
        for raw_impl_args in iter_rust_impl_for_generic_struct(code, struct_name):
            impl_args = [arg.strip() for arg in split_rust_top_level_commas(raw_impl_args)]
            for arg in impl_args:
                if arg.startswith("'"):
                    continue
                if re.match(r"^[A-Z]\w*$", arg) and arg not in all_param_names:
                    has_concrete_state_impl = True
                    break
            if has_concrete_state_impl:
                break

        has_trait_bound = any(type_params[p] is not None for p in phantom_params)

        has_state_param_signal = False
        for p in phantom_params:
            if p not in ("S", "State"):
                continue
            if any(inner == p for inner in phantom_inners):
                has_state_param_signal = True
                break
            if any(
                re.search(
                    rf"\b{re.escape(struct_name)}(?:::)?<\s*(?:'\w+\s*,\s*)?{re.escape(z)}\b",
                    code,
                )
                for z in zst_structs
            ):
                has_state_param_signal = True
                break

        if not (has_concrete_state_impl or has_trait_bound or has_state_param_signal):
            continue

        has_generic_typestate_struct = True

        enclosing_mod = _enclosing_non_sealed_mod(decl.start, mod_spans)
        if require_inline_mod and enclosing_mod is None:
            errors.append(
                f"{loc}: typestate struct '{struct_name}' must be encapsulated inside a `mod` boundary "
                "(or tag intentional demos with `// typestate-lint: allow`)"
            )

        if PUB_FIELD_RE.search(struct_body):
            errors.append(
                f"{loc}: typestate struct '{struct_name}' must not expose `pub` fields "
                "(or tag intentional demos with `// typestate-lint: allow`)"
            )

        for inner in phantom_inners:
            if any(re.search(rf"\b{re.escape(p)}\b", inner) for p in phantom_params):
                if not re.match(r"^fn\s*\([^)]*\)\s*->", inner):
                    errors.append(
                        f"{loc}: typestate struct '{struct_name}' uses `PhantomData<{inner}>` "
                        "instead of `PhantomData<fn() -> ...>` "
                        "(or tag intentional demos with `// typestate-lint: allow`)"
                    )

        sealed_mod_spans = [
            (name, start, end)
            for name, start, end in mod_spans
            if name in ("sealed", "private")
            and (
                enclosing_mod is None
                or (enclosing_mod[1] <= start and end <= enclosing_mod[2])
            )
        ]
        sealed_inner_pairs: Set[Tuple[str, str]] = set()
        for mod_name, start, end in sealed_mod_spans:
            mod_traits = SEALED_MOD_TRAIT_DECL_RE.findall(code[start:end])
            for tname in mod_traits:
                sealed_inner_pairs.add((mod_name, tname))

        has_resolved_sealed_bound = False
        if has_trait_bound and sealed_inner_pairs:
            mod_alt = "|".join(re.escape(m) for m in sorted({m for m, _ in sealed_inner_pairs}))
            inner_trait_alt = "|".join(
                re.escape(t) for t in sorted({t for _, t in sealed_inner_pairs})
            )
            direct_sealed_re = re.compile(
                rf"\b(?:(?:self|super|crate)::)*(?:{mod_alt})::(?:{inner_trait_alt})\b"
            )

            scope_start = enclosing_mod[1] if enclosing_mod is not None else 0
            scope_end = enclosing_mod[2] if enclosing_mod is not None else len(code)

            def _in_sealed_submod(abs_pos: int) -> bool:
                return any(s <= abs_pos < e for _, s, e in sealed_mod_spans)

            # Collect outer trait headers in the enclosing module scope
            outer_trait_headers: Dict[str, str] = {}
            for tm in SEALED_MOD_TRAIT_DECL_RE.finditer(code, scope_start, scope_end):
                if _in_sealed_submod(tm.start()):
                    continue
                tname = tm.group(1)
                tpos = tm.end()
                while tpos < scope_end and code[tpos].isspace():
                    tpos += 1
                if tpos < scope_end and code[tpos] == "<":
                    close_lt = find_balanced_angle_end(code, tpos)
                    if close_lt is None or close_lt >= scope_end:
                        continue
                    tpos = close_lt + 1
                brace_pos = code.find("{", tpos, scope_end)
                semi_pos = code.find(";", tpos, scope_end)
                if brace_pos == -1 or (semi_pos != -1 and semi_pos < brace_pos):
                    continue
                outer_trait_headers[tname] = code[tpos:brace_pos]

            sealed_traits: Set[str] = set()
            scope_text = code[scope_start:scope_end]
            for mod_name, tname in sealed_inner_pairs:
                if re.search(
                    rf"\buse\s+(?:self::)?{re.escape(mod_name)}::(?:\*|[^;]*\b{re.escape(tname)}\b)",
                    scope_text,
                ):
                    sealed_traits.add(tname)

            for tname, header in outer_trait_headers.items():
                if direct_sealed_re.search(header):
                    sealed_traits.add(tname)

            changed = True
            while changed and sealed_traits:
                changed = False
                sealed_alt = "|".join(re.escape(t) for t in sorted(sealed_traits))
                sealed_ref_re = re.compile(rf"\b(?:{sealed_alt})\b")
                for tname, header in outer_trait_headers.items():
                    if tname not in sealed_traits and sealed_ref_re.search(header):
                        sealed_traits.add(tname)
                        changed = True

            sealed_outer_re = (
                re.compile(
                    rf"\b(?:{'|'.join(re.escape(t) for t in sorted(sealed_traits))})\b"
                )
                if sealed_traits
                else None
            )
            for p in phantom_params:
                bound = type_params[p]
                if not bound:
                    continue
                if direct_sealed_re.search(bound) or (
                    sealed_outer_re is not None and sealed_outer_re.search(bound)
                ):
                    has_resolved_sealed_bound = True
                    break

        if not has_resolved_sealed_bound:
            errors.append(
                f"{loc}: typestate struct '{struct_name}' must bind its state parameter to a "
                "`mod sealed` state trait (or tag intentional demos with `// typestate-lint: allow`)"
            )

    # 2. Non-generic paired typestate structs (e.g. BootstrapPolicy::drop_privileges(self) -> WorkerPolicy)
    simple_structs: Dict[str, Tuple[int, str]] = {}
    for sm in SIMPLE_STRUCT_DECL_RE.finditer(code):
        sname = sm.group(1)
        bstart = sm.end() - 1
        bend = _extract_brace_span(code, bstart)
        simple_structs[sname] = (sm.start(), code[bstart + 1 : bend - 1])

    if len(simple_structs) >= 2:
        reported_transitions: Set[Tuple[str, str]] = set()
        for im in re.finditer(r"\bimpl\s+([A-Z]\w*)\s*\{", code):
            src = im.group(1)
            if src not in simple_structs:
                continue
            ib_start = im.end() - 1
            ib_end = _extract_brace_span(code, ib_start)
            impl_body = code[ib_start + 1 : ib_end - 1]
            for fm in re.finditer(
                r"\bfn\s+(\w+)\s*\(\s*(?:mut\s+)?self\b[^)]*\)\s*->\s*(?:(?:Result|Option)<\s*)?([A-Z]\w*)",
                impl_body,
            ):
                fn_name, dst = fm.group(1), fm.group(2)
                if dst not in simple_structs or dst == src:
                    continue
                if (src, dst) in reported_transitions:
                    continue
                reported_transitions.add((src, dst))

                if require_inline_mod:
                    src_mod = _enclosing_non_sealed_mod(simple_structs[src][0], mod_spans)
                    dst_mod = _enclosing_non_sealed_mod(simple_structs[dst][0], mod_spans)
                    if src_mod is None or dst_mod is None:
                        errors.append(
                            f"{loc}: typestate transition '{src}::{fn_name}(self) -> {dst}' must be "
                            "encapsulated inside a `mod` boundary "
                            "(or tag intentional demos with `// typestate-lint: allow`)"
                        )
                if PUB_FIELD_RE.search(simple_structs[dst][1]):
                    errors.append(
                        f"{loc}: typestate target struct '{dst}' must not expose `pub` fields "
                        "(or tag intentional demos with `// typestate-lint: allow`)"
                    )

    # 3. Sealed typestate marker structs must use private-field tuple `pub struct Name(());`
    if check_sealed_unit_markers and has_generic_typestate_struct:
        sealed_impl_types = set(SEALED_IMPL_FOR_RE.findall(code))
        discovered_sealed_traits: Set[str] = set()
        sealed_mod_bodies: List[str] = []
        for mod_name, brace_start, brace_end in mod_spans:
            if mod_name in ("sealed", "private"):
                mod_body = code[brace_start + 1 : brace_end - 1]
                sealed_mod_bodies.append(mod_body)
                sealed_impl_types.update(UNQUALIFIED_SEALED_IMPL_FOR_RE.findall(mod_body))
                discovered_sealed_traits.update(SEALED_MOD_TRAIT_DECL_RE.findall(mod_body))
        if discovered_sealed_traits:
            trait_alt = "|".join(re.escape(t) for t in sorted(discovered_sealed_traits))
            qual_re = re.compile(
                rf"\bimpl\s+(?:(?:[A-Za-z_]\w*::)*(?:sealed|private)|super)::(?:{trait_alt})\s+"
                r"for\s+(?:[A-Za-z_]\w*::)*([A-Z]\w*)\s*\{"
            )
            unqual_re = re.compile(
                rf"\bimpl\s+(?:{trait_alt})\s+for\s+(?:[A-Za-z_]\w*::)*([A-Z]\w*)\s*\{{"
            )
            sealed_impl_types.update(qual_re.findall(code))
            for mod_body in sealed_mod_bodies:
                sealed_impl_types.update(unqual_re.findall(mod_body))
        if sealed_impl_types:
            reported_markers: Set[str] = set()
            for um in PUB_UNIT_STRUCT_DECL_RE.finditer(code):
                marker_name = um.group(1)
                if marker_name in sealed_impl_types and marker_name not in reported_markers:
                    reported_markers.add(marker_name)
                    errors.append(
                        f"{loc}: sealed typestate marker '{marker_name}' uses a publicly constructible "
                        f"marker struct instead of a private-field "
                        f"zero-byte tuple struct (`pub struct {marker_name}(());`) "
                        "(or tag intentional demos with `// typestate-lint: allow`)"
                    )


def verify_typestate_compliance(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce typestate hardening rules on non-skipped lesson Rust blocks.

    Checks generic PhantomData typestate structs and non-generic affine
    struct-to-struct typestate transitions for:
      - Encapsulation inside a `mod` boundary (no top-level state structs).
      - Private struct fields (no `pub` fields on typestate structs).
      - `PhantomData<fn() -> ...>` (or `fn(...) -> ...`) instead of bare `PhantomData<S>`.
      - `mod sealed` and a trait-bounded state parameter for generic typestates.
      - Private-field zero-byte tuple markers (`pub struct Name(());`) instead of
        publicly constructible marker structs (`pub struct Name;`, `pub struct Name {}`,
        `pub struct Name();`, `pub struct Name(pub ());`) for `sealed::Sealed` /
        `private::Sealed` typestate markers.

    Intentional vulnerability or variance anti-pattern demos can opt out with
    `// typestate-lint: allow`.
    """
    if TYPESTATE_LINT_ALLOW_RE.search(block.body):
        return

    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"
    _verify_typestate_code(
        block.body,
        loc,
        errors,
        require_inline_mod=True,
        check_sealed_unit_markers=True,
    )


def verify_rust_file_typestate_compliance(
    rs_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce typestate hardening rules on workspace `.rs` files in `examples/` and `exercises/`.

    Treats each crate `.rs` file as an existing module boundary while enforcing
    private fields, `PhantomData<fn() -> ...>`, `mod sealed` state trait
    bounds, and private-field zero-byte tuple markers (`pub struct Name(());`)
    for sealed typestate markers. Preserves exemptions for `tests/ui/`
    fixtures, `compile_fail` doctests, `// typestate-lint: allow`, and
    `// typestate-lint: allow-file`.
    """
    rel = rs_file.relative_to(repo_root)
    if "tests" in rel.parts and "ui" in rel.parts:
        return
    if TYPESTATE_LINT_ALLOW_FILE_RE.search(text):
        return
    filtered_raw = _strip_rust_file_exemptions(text, allow_re=TYPESTATE_LINT_ALLOW_RE)
    _verify_typestate_code(
        filtered_raw,
        rel.as_posix(),
        errors,
        require_inline_mod=False,
        check_sealed_unit_markers=True,
    )


_FN_DECL_RE = re.compile(r"\bfn\s+([A-Za-z_]\w*)\b")
_FN_QUALIFIER_WORDS = ("pub", "const", "async", "unsafe", "default", "extern")


def _collect_rust_literal_ranges(code: str) -> List[Tuple[int, int]]:
    """Return `(start, end)` index spans of Rust string and char literals in `code`."""
    return list(_scan_rust2024_source(code).literal_spans)


def _mask_rust_literals(code: str) -> str:
    """Replace non-newline characters inside Rust string/char literals with spaces."""
    return _mask_spans(code, _collect_rust_literal_ranges(code))


def _has_test_attribute(
    code: str,
    decl_start: int,
    literal_ranges: List[Tuple[int, int]],
) -> bool:
    """Return True if the function declaration at `decl_start` is preceded by a `#[test]` attribute."""
    def _in_literal(pos: int) -> bool:
        for start, end in literal_ranges:
            if start <= pos < end:
                return True
            if start > pos:
                break
        return False

    idx = decl_start
    while idx > 0:
        while idx > 0 and code[idx - 1].isspace():
            idx -= 1
        if idx == 0:
            break

        if code[idx - 1] == "]":
            depth = 1
            scan = idx - 2
            while scan >= 0 and depth > 0:
                if not _in_literal(scan):
                    if code[scan] == "]":
                        depth += 1
                    elif code[scan] == "[":
                        depth -= 1
                scan -= 1
            if depth != 0:
                break
            open_bracket = scan + 1
            hash_pos = open_bracket - 1
            while hash_pos >= 0 and code[hash_pos].isspace():
                hash_pos -= 1
            if hash_pos < 0 or code[hash_pos] != "#":
                break
            attr_body = code[open_bracket + 1 : idx - 1]
            if TEST_ATTR_NAME_RE.match(attr_body):
                return True
            idx = hash_pos
            continue

        if code[idx - 1] == ")":
            depth = 1
            scan = idx - 2
            while scan >= 0 and depth > 0:
                if not _in_literal(scan):
                    if code[scan] == ")":
                        depth += 1
                    elif code[scan] == "(":
                        depth -= 1
                scan -= 1
            if depth != 0:
                break
            before_paren = scan + 1
            while before_paren > 0 and code[before_paren - 1].isspace():
                before_paren -= 1
            if (
                before_paren >= 3
                and code[before_paren - 3 : before_paren] == "pub"
                and (
                    before_paren == 3
                    or not (code[before_paren - 4].isalnum() or code[before_paren - 4] == "_")
                )
            ):
                idx = before_paren - 3
                continue
            break

        if code[idx - 1] == '"':
            matched_lit = None
            for start, end in literal_ranges:
                if end == idx:
                    matched_lit = start
                    break
            if matched_lit is not None:
                idx = matched_lit
                continue
            break

        matched_qual = False
        for kw in _FN_QUALIFIER_WORDS:
            kw_len = len(kw)
            if idx >= kw_len and code[idx - kw_len : idx] == kw:
                before = idx - kw_len - 1
                if before < 0 or not (code[before].isalnum() or code[before] == "_"):
                    idx -= kw_len
                    matched_qual = True
                    break
        if matched_qual:
            continue

        break

    return False


@functools.lru_cache(maxsize=2048)
def _extract_fn_decl_and_body_spans_cached(
    code: str,
) -> Tuple[Tuple[str, int, int, int], ...]:
    """Cached immutable implementation of `_extract_fn_decl_and_body_spans`."""
    literal_ranges = _scan_rust2024_source(code).literal_spans
    literal_starts = [start for start, _ in literal_ranges]
    n = len(code)
    sig_search = _FN_SIG_SCAN_RE.search
    str_body_match = _NORMAL_STR_BODY_RE.match

    def _in_literal(idx: int) -> bool:
        pos = bisect.bisect_right(literal_starts, idx) - 1
        return pos >= 0 and idx < literal_ranges[pos][1]

    spans: List[Tuple[str, int, int, int]] = []
    for m in _FN_DECL_RE.finditer(code):
        if _in_literal(m.start()):
            continue
        fn_name = m.group(1)
        scan = m.end()
        paren_depth = 0
        angle_depth = 0
        bracket_depth = 0
        saw_params = False
        brace_idx: Optional[int] = None
        while scan < n:
            sm = sig_search(code, scan)
            if sm is None:
                break
            tok_start = sm.start()
            tok_end = sm.end()
            ch = code[tok_start]
            if ch == "(":
                paren_depth += 1
                saw_params = True
                scan = tok_end
            elif ch == ")":
                if paren_depth > 0:
                    paren_depth -= 1
                scan = tok_end
            elif ch == "[":
                bracket_depth += 1
                scan = tok_end
            elif ch == "]":
                if bracket_depth > 0:
                    bracket_depth -= 1
                scan = tok_end
            elif ch == "<":
                if paren_depth == 0 and bracket_depth == 0:
                    angle_depth += 1
                scan = tok_end
            elif ch == ">":
                if paren_depth == 0 and bracket_depth == 0:
                    if tok_start > 0 and code[tok_start - 1] == "-":
                        pass
                    elif angle_depth > 0:
                        angle_depth -= 1
                scan = tok_end
            elif ch == ";":
                if paren_depth == 0 and bracket_depth == 0 and angle_depth == 0 and saw_params:
                    break
                scan = tok_end
            elif ch == "{":
                if paren_depth == 0 and bracket_depth == 0 and angle_depth == 0 and saw_params:
                    brace_idx = tok_start
                    break
                scan = tok_end
            elif ch == '"':
                str_m = str_body_match(code, tok_end)
                scan = str_m.end() if str_m is not None else n
            elif ch == "'":
                char_end = _scan_char_literal_end(code, tok_start)
                scan = char_end if char_end is not None else tok_start + 1
            else:
                if tok_start > 0 and _is_ident_char(code[tok_start - 1]):
                    scan = tok_start + 1
                    continue
                nxt = code[tok_start + 1]
                if nxt == "'":
                    char_end = _scan_char_literal_end(code, tok_start)
                    scan = char_end if char_end is not None else tok_start + 1
                elif ch in ("b", "c") and nxt == '"':
                    str_m = str_body_match(code, tok_end)
                    scan = str_m.end() if str_m is not None else n
                else:
                    prefix_len = 2 if ch in ("b", "c") else 1
                    hash_count = (tok_end - 1) - (tok_start + prefix_len)
                    closing = '"' + ("#" * hash_count)
                    end_idx = code.find(closing, tok_end)
                    scan = n if end_idx == -1 else end_idx + len(closing)
        if brace_idx is not None:
            close_idx = _find_matching_brace(code, brace_idx)
            if close_idx is not None:
                spans.append((fn_name, m.start(), brace_idx, close_idx + 1))
    return tuple(spans)


def _extract_fn_decl_and_body_spans(code: str) -> List[Tuple[str, int, int, int]]:
    """Extract `(fn_name, decl_start, body_start, body_end)` spans for Rust function definitions."""
    return list(_extract_fn_decl_and_body_spans_cached(code))


def _extract_fn_body_spans(code: str) -> List[Tuple[str, int, int]]:
    """Extract `(fn_name, body_start, body_end)` spans for Rust function definitions in comment-stripped code."""
    return [
        (fn_name, body_start, body_end)
        for fn_name, _, body_start, body_end in _extract_fn_decl_and_body_spans(code)
    ]


def _check_jwt_validation_scope(
    scope_code: str,
    loc: str,
    errors: List[str],
    fn_name: Optional[str] = None,
) -> None:
    """Validate JWT `Validation::new` guardrails within a single function or top-level scope."""
    scope_suffix = f" (in `fn {fn_name}`)" if fn_name else ""
    leeway_matches = list(JWT_LEEWAY_ASSIGN_RE.finditer(scope_code))
    if not leeway_matches:
        errors.append(
            f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) must explicitly set "
            f"`.leeway = <secs>` capped at <= {MAX_JWT_LEEWAY_SECS}s "
            "(jsonwebtoken defaults to 60s)"
        )
    else:
        for lm in leeway_matches:
            leeway_val = int(lm.group(1).replace("_", ""))
            if leeway_val > MAX_JWT_LEEWAY_SECS:
                errors.append(
                    f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) sets "
                    f"`.leeway = {leeway_val}` which exceeds the {MAX_JWT_LEEWAY_SECS}s cap"
                )
    if not JWT_VALIDATE_NBF_RE.search(scope_code):
        errors.append(
            f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) must enable "
            "`.validate_nbf = true`"
        )
    if not JWT_NBF_EXP_WINDOW_GUARD_RE.search(scope_code):
        errors.append(
            f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) must reject inverted or empty "
            "`nbf >= exp` windows (e.g., `if data.claims.nbf >= data.claims.exp`, "
            "`exp <= nbf`, or `validate_jwt_temporal_claims`)"
        )
    if not JWT_LIFETIME_BOUND_GUARD_RE.search(scope_code):
        errors.append(
            f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) must enforce a bounded token "
            "lifetime check (e.g., `exp.saturating_sub(iat) > ...`, `exp.saturating_sub(now) > ...`, "
            "`exp - iat > ...`, or `validate_jwt_temporal_claims`)"
        )


def _mask_spans(text: str, spans: List[Tuple[int, int]]) -> str:
    """Replace non-newline characters in the given `(start, end)` spans with spaces."""
    if not spans:
        return text
    masked = list(text)
    for start, end in spans:
        for idx in range(start, end):
            if masked[idx] != "\n":
                masked[idx] = " "
    return "".join(masked)


def _extract_paren_args(code: str, open_paren_idx: int) -> Optional[str]:
    """Return the substring inside balanced parentheses starting at `open_paren_idx`."""
    if open_paren_idx >= len(code) or code[open_paren_idx] != "(":
        return None
    depth = 0
    for idx in range(open_paren_idx, len(code)):
        ch = code[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return code[open_paren_idx + 1 : idx]
    return None


def _find_fn_params_open_paren(sig: str) -> int:
    """Locate the `(` starting a function's parameter list, skipping balanced `<...>` generics."""
    n = len(sig)
    scan = 0
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    while scan < n:
        ch = sig[scan]
        if ch in ("r", "b", "c"):
            raw_end = _scan_raw_string_end(sig, scan)
            if raw_end is not None:
                scan = raw_end
                continue
        if ch in ('"', "b", "c"):
            str_end = _scan_normal_string_end(sig, scan)
            if str_end is not None:
                scan = str_end
                continue
        if ch in ("'", "b"):
            char_end = _scan_char_literal_end(sig, scan)
            if char_end is not None:
                scan = char_end
                continue
        if ch == "(":
            if angle_depth == 0 and paren_depth == 0 and bracket_depth == 0:
                return scan
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif ch == "<" and paren_depth == 0 and bracket_depth == 0:
            angle_depth += 1
        elif ch == ">" and paren_depth == 0 and bracket_depth == 0:
            if scan > 0 and sig[scan - 1] == "-":
                pass
            elif angle_depth > 0:
                angle_depth -= 1
        scan += 1
    return -1


def _verify_webhook_nonce_mac_binding(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject positive `fn verify_webhook` accepting `nonce` when its MAC call omits `nonce`."""
    for fn_name, decl_start, body_start, body_end in _extract_fn_decl_and_body_spans(code):
        if fn_name != "verify_webhook":
            continue
        sig = code[decl_start:body_start]
        open_paren = _find_fn_params_open_paren(sig)
        if open_paren == -1:
            continue
        params = _extract_paren_args(sig, open_paren)
        if not params or not WEBHOOK_NONCE_PARAM_RE.search(params):
            continue

        fn_body = _mask_rust_literals(code[body_start:body_end])
        mac_calls = list(WEBHOOK_MAC_CALL_RE.finditer(fn_body))
        if mac_calls:
            for cm in mac_calls:
                args = _extract_paren_args(fn_body, cm.end() - 1)
                if args is not None and not WEBHOOK_NONCE_IDENT_RE.search(args):
                    errors.append(
                        f"{loc}: security-drift lint: `verify_webhook` accepts `nonce` but "
                        f"MAC call `{cm.group(1)}(...)` omits `nonce`; bind length-prefixed "
                        "`nonce` into the authenticated MAC input"
                    )
                    break
            continue

        update_calls = list(WEBHOOK_MAC_UPDATE_CALL_RE.finditer(fn_body))
        if update_calls:
            passed_nonce = False
            for um in update_calls:
                args = _extract_paren_args(fn_body, um.end() - 1)
                if args is not None and WEBHOOK_NONCE_IDENT_RE.search(args):
                    passed_nonce = True
                    break
            if not passed_nonce:
                errors.append(
                    f"{loc}: security-drift lint: `verify_webhook` accepts `nonce` but "
                    "its MAC `.update(...)` calls omit `nonce`; bind length-prefixed "
                    "`nonce` into the authenticated MAC input"
                )


def _verify_security_drift_code(
    raw_text: str,
    code: str,
    loc: str,
    errors: List[str],
    *,
    check_external_serde: bool = False,
) -> None:
    """Shared security-drift guardrail checks for Markdown Rust blocks and `.rs` files."""
    val_matches = list(JWT_VALIDATION_NEW_RE.finditer(code))
    if val_matches:
        fn_spans = _extract_fn_body_spans(code)
        checked_fn_spans: Set[Tuple[int, int]] = set()
        has_top_level_validation = False
        for vm in val_matches:
            enclosing = [
                span for span in fn_spans if span[1] <= vm.start() < span[2]
            ]
            if enclosing:
                innermost = min(enclosing, key=lambda s: s[2] - s[1])
                f_name, f_start, f_end = innermost
                span_key = (f_start, f_end)
                if span_key not in checked_fn_spans:
                    checked_fn_spans.add(span_key)
                    child_spans = [
                        (c_start - f_start, c_end - f_start)
                        for _, c_start, c_end in fn_spans
                        if f_start < c_start and c_end <= f_end
                    ]
                    scope_code = _mask_spans(code[f_start:f_end], child_spans)
                    _check_jwt_validation_scope(
                        scope_code,
                        loc,
                        errors,
                        fn_name=f_name,
                    )
            else:
                has_top_level_validation = True

        if has_top_level_validation:
            # Mask out function bodies so compliant functions cannot satisfy bare top-level snippets.
            top_level_code = _mask_spans(
                code, [(start, end) for _, start, end in fn_spans]
            )
            _check_jwt_validation_scope(top_level_code, loc, errors, fn_name=None)

    if JWT_CASE_SENSITIVE_TYP_RE.search(strip_line_comments(raw_text)):
        errors.append(
            f'{loc}: security-drift lint: header.typ must not be compared case-sensitively '
            'against "at+jwt"; normalize optional "application/" prefix and compare with '
            "`eq_ignore_ascii_case`"
        )

    if GRAPHQL_VALIDATE_FRAGMENT_GRAPH_RE.search(code) and GRAPHQL_RECURSIVE_DFS_RE.search(code):
        errors.append(
            f"{loc}: security-drift lint: `validate_fragment_graph` must not define recursive "
            "`fn dfs(...)`; use an explicit heap `Vec` stack with Enter/Exit frames"
        )

    if CHECKED_ARITH_OPTION_ORD_RE.search(raw_text):
        errors.append(
            f"{loc}: security-drift lint: checked arithmetic (`checked_mul`/`checked_add`/"
            "`checked_sub`) must not be compared with `<` or `<=` against `Some(...)` "
            "(`None < Some(_)` passes on overflow); use `.is_some_and(|v| v <= ...)` instead"
        )

    if PASETORS_IMPLICIT_ASSERTION_RE.search(code):
        errors.append(
            f"{loc}: security-drift lint: `pasetors::ImplicitAssertion` does not exist in "
            "`pasetors` 0.7; pass `Option<&[u8]>` (e.g., `Some(tenant_id.as_bytes())`) directly"
        )

    if check_external_serde:
        first_nonempty = next((line.strip() for line in raw_text.splitlines() if line.strip()), "")
        if (
            first_nonempty.startswith("// [خارجي:")
            and SERDE_DERIVE_RE.search(code)
            and not EXTERNAL_HEADER_SERDE_RE.search(first_nonempty)
        ):
            errors.append(
                f"{loc}: security-drift lint: skipped external block derives `serde::Deserialize`/"
                "`serde::Serialize` but omits `serde` from its `// [خارجي: ...]` crate header"
            )

    for tm in REVOCATION_STORE_TRAIT_RE.finditer(code):
        body = _extract_brace_body(code, tm.end() - 1)
        if body is not None and not RETENTION_LEEWAY_FN_RE.search(body):
            errors.append(
                f"{loc}: security-drift lint: `trait RevocationStore` must declare "
                "`fn retention_leeway_secs(&self) -> u64` to enforce fail-closed leeway checks"
            )

    verify_jwt_claims_guardrails(code, loc, errors)
    _verify_webhook_nonce_mac_binding(code, loc, errors)


def verify_constant_time_helper_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject positive Rust code defining `ct_eq*`/`constant_time_eq` or `ct_select*`/`ct_swap*` without `black_box` or `subtle`."""
    literal_ranges = _collect_rust_literal_ranges(code)
    code_no_literals = _mask_spans(code, literal_ranges)
    has_imported_hint_mod = bool(IMPORTED_HINT_MOD_RE.search(code_no_literals))
    has_imported_black_box = bool(IMPORTED_BLACK_BOX_RE.search(code_no_literals))
    has_imported_subtle = bool(IMPORTED_SUBTLE_CT_EQ_RE.search(code_no_literals))
    has_imported_subtle_select = bool(IMPORTED_SUBTLE_SELECT_RE.search(code_no_literals))

    fn_spans = _extract_fn_decl_and_body_spans(code)
    in_file_helper_counts: Dict[str, int] = {}
    is_test_fn: List[bool] = []
    for fn_name, decl_start, _start, _end in fn_spans:
        test_flag = _has_test_attribute(code, decl_start, literal_ranges)
        is_test_fn.append(test_flag)
        if not test_flag and CT_EQ_HELPER_NAME_RE.match(fn_name):
            in_file_helper_counts[fn_name] = in_file_helper_counts.get(fn_name, 0) + 1

    for (fn_name, _decl_start, start, end), test_flag in zip(fn_spans, is_test_fn):
        is_ct_eq = bool(CT_EQ_HELPER_NAME_RE.match(fn_name))
        is_ct_select_swap = bool(CT_SELECT_SWAP_HELPER_NAME_RE.match(fn_name))
        if test_flag or not (is_ct_eq or is_ct_select_swap):
            continue
        child_spans = [
            (c_start - start, c_end - start)
            for _, _, c_start, c_end in fn_spans
            if start < c_start and c_end <= end
        ]
        # Mask nested `fn` bodies so a compliant nested function cannot hide an unhardened outer helper.
        body = _mask_spans(code[start:end], child_spans)
        body_no_literals = _mask_rust_literals(body)
        if UNIMPLEMENTED_STUB_RE.search(body_no_literals):
            continue
        uses_black_box = (
            bool(STD_HINT_BLACK_BOX_CALL_RE.search(body_no_literals))
            or (has_imported_hint_mod and bool(HINT_BLACK_BOX_CALL_RE.search(body_no_literals)))
            or (has_imported_black_box and bool(BARE_BLACK_BOX_CALL_RE.search(body_no_literals)))
        )
        if is_ct_eq:
            uses_subtle = bool(SUBTLE_CT_EQ_RE.search(body_no_literals)) or (
                has_imported_subtle and bool(METHOD_CT_EQ_CALL_RE.search(body_no_literals))
            )
            delegates_to_in_file_helper = False
            if "^" not in body_no_literals:
                for dm in IN_FILE_CT_DELEGATION_RE.finditer(body_no_literals):
                    if body_no_literals[: dm.start()].rstrip().endswith("."):
                        continue
                    target = dm.group(1)
                    target_count = in_file_helper_counts.get(target, 0)
                    if (target != fn_name and target_count >= 1) or (
                        target == fn_name and target_count >= 2
                    ):
                        delegates_to_in_file_helper = True
                        break
            if not (uses_black_box or uses_subtle or delegates_to_in_file_helper):
                errors.append(
                    f"{loc}: security-drift lint: constant-time helper `fn {fn_name}` must use "
                    "`std::hint::black_box` (Lesson 9.2 pattern) or `subtle::ConstantTimeEq`"
                )
        else:
            uses_subtle_select = bool(SUBTLE_CONDITIONAL_SELECT_RE.search(body_no_literals)) or (
                has_imported_subtle_select
                and bool(CONDITIONAL_SELECT_CALL_RE.search(body_no_literals))
            )
            if not (uses_black_box or uses_subtle_select):
                errors.append(
                    f"{loc}: security-drift lint: constant-time helper `fn {fn_name}` must use "
                    "`std::hint::black_box` (Lesson 9.2 pattern) or `subtle::ConditionallySelectable`"
                )


def verify_duplicate_ct_eq_definitions(
    file_path: pathlib.Path,
    rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject Markdown lessons defining `ct_eq*`/`constant_time_eq` more than once across positive Rust blocks."""
    definitions: List[Tuple[str, int]] = []
    for block in rust_blocks:
        if ("// ❌" in block.body) or ("compile_fail" in block.info_tokens):
            continue
        code = strip_line_comments(block.body)
        literal_ranges = _collect_rust_literal_ranges(code)
        for fn_name, decl_start, _start, _end in _extract_fn_decl_and_body_spans(code):
            if _has_test_attribute(code, decl_start, literal_ranges):
                continue
            if CT_EQ_HELPER_NAME_RE.match(fn_name):
                definitions.append((fn_name, block.line_no))
    if len(definitions) > 1:
        rel = file_path.relative_to(repo_root)
        locs = ", ".join(f"`fn {name}` (line {line_no})" for name, line_no in definitions)
        errors.append(
            f"{rel}: security-drift lint: Markdown lesson defines constant-time equality helper "
            f"{len(definitions)} times across positive Rust blocks ({locs}); keep at most one "
            "definition per lesson and cross-reference Lesson 9.2"
        )


_ASYNC_FN_DECL_RE = re.compile(
    r"\basync\s+(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_SPAWN_BLOCKING_CALL_RE = re.compile(r"\bspawn_blocking\s*\(")
_BLOCKING_IN_ASYNC_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bstd\s*::\s*fs\s*::"), "std::fs::*"),
    (re.compile(r"\bstd\s*::\s*thread\s*::\s*sleep\b"), "std::thread::sleep"),
    (re.compile(r"\bstd\s*::\s*net\s*::\s*Tcp\w*\b"), "std::net::Tcp*"),
)


def _find_async_fn_body_open_brace(masked: str, start_idx: int) -> Optional[int]:
    """Scan past an `async fn` signature in masked Rust source and return its `{` index."""
    n = len(masked)
    pos = start_idx
    paren_depth = 0
    bracket_depth = 0
    angle_depth = 0
    while pos < n:
        ch = masked[pos]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif ch == "<" and paren_depth == 0 and bracket_depth == 0:
            angle_depth += 1
        elif ch == ">" and paren_depth == 0 and bracket_depth == 0:
            if pos > 0 and masked[pos - 1] == "-":
                # `->` return type arrow, not closing generic angle bracket.
                pass
            else:
                angle_depth = max(0, angle_depth - 1)
        elif paren_depth == 0 and bracket_depth == 0 and angle_depth == 0:
            if ch == "{":
                return pos
            if ch == ";":
                return None
        pos += 1
    return None


def _mask_spawn_blocking_calls(body: str) -> str:
    """Replace argument spans of `spawn_blocking(...)` calls with spaces."""
    spans: List[Tuple[int, int]] = []
    for m in _SPAWN_BLOCKING_CALL_RE.finditer(body):
        open_paren = m.end() - 1
        close_end = _skip_balanced(body, open_paren, "(", ")")
        if close_end > open_paren:
            spans.append((open_paren, close_end))
    if not spans:
        return body
    return _mask_spans(body, spans)


def verify_blocking_in_async_guardrails(
    raw_code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject blocking `std::fs::*`, `std::thread::sleep`, and `std::net::Tcp*` calls inside positive `async fn` bodies."""
    masked = _mask_rust_strings_and_comments(raw_code)
    for fn_match in _ASYNC_FN_DECL_RE.finditer(masked):
        fn_name = fn_match.group(1)
        open_brace = _find_async_fn_body_open_brace(masked, fn_match.end())
        if open_brace is None:
            continue
        body = _extract_brace_body(masked, open_brace)
        if body is None:
            continue
        sanitized_body = _mask_spawn_blocking_calls(body)
        for pattern, label in _BLOCKING_IN_ASYNC_PATTERNS:
            if pattern.search(sanitized_body):
                errors.append(
                    f"{loc}: security-drift lint: positive `async fn {fn_name}` calls blocking "
                    f"`{label}` directly on the async runtime; use async Tokio I/O (`tokio::fs` / "
                    "`tokio::time::sleep` / `tokio::net`) or offload via `tokio::task::spawn_blocking`"
                )


def verify_security_drift_guardrails(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject known auth/JWT, GraphQL, async blocking-I/O, and constant-time regressions in positive lesson blocks.

    Intentional negative demos tagged as near-miss blocks (`// ❌` or `compile_fail`)
    are exempt.
    """
    if ("// ❌" in block.body) or ("compile_fail" in block.info_tokens):
        return

    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"
    code = strip_line_comments(block.body)
    _verify_security_drift_code(block.body, code, loc, errors, check_external_serde=True)
    verify_blocking_in_async_guardrails(block.body, loc, errors)
    verify_constant_time_helper_guardrails(code, loc, errors)
    verify_auth_extractor_encapsulation_guardrails(code, loc, errors)
    verify_session_auth_security_drift_guardrails(code, loc, errors)


def _strip_rust_file_exemptions(
    text: str,
    *,
    allow_re: re.Pattern[str] = SECURITY_DRIFT_LINT_ALLOW_RE,
) -> str:
    """Remove intentional negative-test exemptions from a `.rs` file before lint scanning.

    Strips:
    - Fenced `compile_fail` doctest blocks inside `///` or `//!` doc comments.
    - Individual lines tagged with `// ❌` or matching `allow_re`.
    """
    out_lines: List[str] = []
    in_compile_fail_doc = False
    doc_fence_char = ""
    doc_fence_len = 0

    for line in text.splitlines():
        stripped = line.lstrip()
        doc_match = re.match(r"^(///|//!)(.*)$", stripped)
        if in_compile_fail_doc:
            if doc_match:
                doc_body = doc_match.group(2)
                if _is_fence_close(doc_body, doc_fence_char, doc_fence_len):
                    in_compile_fail_doc = False
                continue
            in_compile_fail_doc = False

        if doc_match:
            doc_body = doc_match.group(2)
            opened = _parse_fence_open(doc_body)
            if opened is not None:
                f_char, f_len, f_info = opened
                tokens = [
                    tok.strip().lower()
                    for tok in re.split(r"[,\s]+", f_info)
                    if tok.strip()
                ]
                if "compile_fail" in tokens:
                    in_compile_fail_doc = True
                    doc_fence_char = f_char
                    doc_fence_len = f_len
                    continue

        if "// ❌" in line or allow_re.search(line):
            continue

        out_lines.append(line)

    return "\n".join(out_lines)


FROM_REQUEST_PARTS_IMPL_RE = re.compile(
    r"\bimpl\b[^{};]*?\bFromRequestParts\b[^{};]*?\bfor\s+"
    r"(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)\b"
)
RUST_STRUCT_DECL_RE = re.compile(
    r"(?P<vis>\bpub(?:\s*\([^)]*\))?\s+)?\bstruct\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b"
)
SECURITY_STRUCT_PREFIX_RE = re.compile(
    r"^(?:Authenticated|Verified|Validated|Authorized)"
)
ACTOR_SECURITY_STRUCT_RE = re.compile(r"^(?:Actor|ActorContext)$")
SECURITY_TUPLE_STRUCT_PREFIX_RE = SECURITY_STRUCT_PREFIX_RE
PUB_FIELD_VIS_RE = re.compile(r"^\s*(?:#\[[^\]]*\]\s*)*pub(?:\s*\([^)]*\))?\b")
_AUTH_FN_SIG_RE = re.compile(
    r"\bfn\s+(?P<name>(?:authenticate|verify(?:_[a-z0-9_]+)?|login|sign_in|authorize(?:_[a-z0-9_]+)?))\s*(?:<[^>]*>)?\s*\("
)
_CALLER_EXPECTED_SECRET_PARAM_RE = re.compile(
    r"\b(_?expected_(?:token|secret|password|passphrase|credential|key|api_key|mac|hmac|signature))\s*:"
)
_SESSION_IMPL_HEADER_RE = re.compile(
    r"\bimpl(?:\s*<[^>]*>)?\s+(?:[A-Za-z_]\w*::)*Session(?:\s*<\s*(?P<state>[^>]+?)\s*>)?\s*(?:where\b[^{]*)?\{"
)
_SESSION_CTOR_FN_RE = re.compile(r"\bfn\s+(?P<name>new|new_unauthenticated|unauthenticated)\s*(?:<[^>]*>)?\s*\(")
_ROLE_PARAM_RE = re.compile(r"\b[A-Za-z_]\w*\s*:\s*(?:[A-Za-z_]\w*::)*(?:Role|ActorRole)\b")
_ACTOR_IMPL_HEADER_RE = re.compile(
    r"\bimpl(?:\s*<[^>]*>)?\s+(?:[A-Za-z_]\w*::)*(?P<type>ActorContext|Actor)\b(?:\s*<[^>]*>)?\s*(?:where\b[^{]*)?\{"
)
_ACTOR_PUB_FN_RE = re.compile(
    r"\bpub(?!\s*\()\s+(?:(?:const|async|unsafe)\s+)*fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)
_ACTOR_PRIVILEGED_CTOR_NAME_RE = re.compile(
    r"^(?:admin|member|moderator|superuser|staff|operator|as_admin|as_member|with_role|from_role|for_role)$"
)
_VERIFIER_PARAM_RE = re.compile(
    r"\b(?:SessionVerifier|AuthIssuer|CredentialVerifier|TokenVerifier|AuthVerifier)\b"
)
_SESSION_STRUCT_HEADER_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+(?P<name>(?:[A-Za-z0-9_]*Session))\b(?:\s*<[^>]*>)?\s*(?:where\b[^{;]*)?\{"
)
_REFCELL_VEC_STRING_RE = re.compile(
    r"\b(?:(?:std|core)::cell::)?RefCell\s*<\s*Vec\s*<\s*String\s*>\s*>"
)


def _skip_balanced_delims(code: str, start_idx: int, open_ch: str, close_ch: str) -> Optional[int]:
    """Return index immediately after matching `close_ch` for `open_ch` at `start_idx`, or None."""
    if start_idx >= len(code) or code[start_idx] != open_ch:
        return None
    depth = 0
    for idx in range(start_idx, len(code)):
        ch = code[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return idx + 1
    return None


def _split_top_level_commas(body: str) -> List[str]:
    """Split a struct field list by top-level commas (ignoring commas inside `<>`, `()`, `[]`, `{}`)."""
    parts: List[str] = []
    depth_angle = 0
    depth_paren = 0
    depth_bracket = 0
    depth_brace = 0
    start = 0
    for idx, ch in enumerate(body):
        if ch == "<":
            depth_angle += 1
        elif ch == ">" and depth_angle > 0:
            depth_angle -= 1
        elif ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]" and depth_bracket > 0:
            depth_bracket -= 1
        elif ch == "{":
            depth_brace += 1
        elif ch == "}" and depth_brace > 0:
            depth_brace -= 1
        elif (
            ch == ","
            and depth_angle == 0
            and depth_paren == 0
            and depth_bracket == 0
            and depth_brace == 0
        ):
            parts.append(body[start:idx])
            start = idx + 1
    parts.append(body[start:])
    return parts


def _struct_body_has_pub_field(body: str) -> bool:
    """Return True if any top-level field in a tuple or named struct body has `pub` visibility."""
    for raw_field in _split_top_level_commas(body):
        field = raw_field.strip()
        if not field:
            continue
        if PUB_FIELD_VIS_RE.match(field):
            return True
    return False


def verify_auth_extractor_encapsulation_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject `pub` fields on `FromRequestParts` extractors and all public security-prefixed structs
    (`Authenticated*`, `Verified*`, `Validated*`, `Authorized*`), both tuple and named-field."""
    code_no_literals = _mask_rust_literals(code)
    extractor_types = set(FROM_REQUEST_PARTS_IMPL_RE.findall(code_no_literals))

    for sm in RUST_STRUCT_DECL_RE.finditer(code_no_literals):
        vis = (sm.group("vis") or "").strip()
        is_public_struct = vis == "pub"
        name = sm.group("name")

        pos = sm.end()
        n = len(code_no_literals)
        while pos < n and code_no_literals[pos].isspace():
            pos += 1
        if pos < n and code_no_literals[pos] == "<":
            after_generics = _skip_balanced_delims(code_no_literals, pos, "<", ">")
            if after_generics is None:
                continue
            pos = after_generics
            while pos < n and code_no_literals[pos].isspace():
                pos += 1

        kind: Optional[str] = None
        body: Optional[str] = None
        if pos < n and code_no_literals[pos] == "(":
            end_paren = _skip_balanced_delims(code_no_literals, pos, "(", ")")
            if end_paren is None:
                continue
            kind = "tuple"
            body = code_no_literals[pos + 1 : end_paren - 1]
        else:
            # Skip optional `where ...` clause before `{` for named-field structs.
            if code_no_literals[pos:].startswith("where") and (
                pos + 5 == n or not (code_no_literals[pos + 5].isalnum() or code_no_literals[pos + 5] == "_")
            ):
                brace_pos = code_no_literals.find("{", pos)
                semi_pos = code_no_literals.find(";", pos)
                if brace_pos == -1 or (semi_pos != -1 and semi_pos < brace_pos):
                    continue
                pos = brace_pos
            if pos < n and code_no_literals[pos] == "{":
                body = _extract_brace_body(code_no_literals, pos)
                if body is None:
                    continue
                kind = "named"

        if kind is None or body is None:
            continue

        is_extractor = name in extractor_types
        is_security_pub_struct = is_public_struct and (
            bool(SECURITY_STRUCT_PREFIX_RE.match(name))
            or bool(ACTOR_SECURITY_STRUCT_RE.match(name))
        )
        if not (is_extractor or is_security_pub_struct):
            continue

        if _struct_body_has_pub_field(body):
            if is_extractor:
                errors.append(
                    f"{loc}: security-drift lint: `FromRequestParts` extractor struct `{name}` "
                    "must not expose `pub` fields; keep inner fields private and expose "
                    "read-only/consuming accessors instead"
                )
            else:
                errors.append(
                    f"{loc}: security-drift lint: public security struct `{name}` "
                    "must not expose `pub` fields; keep inner fields private to prevent "
                    "external forgery"
                )


def verify_session_auth_security_drift_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Detect caller-supplied expected secrets, unauthenticated caller-supplied Role arguments
    on Session constructors, and ephemeral `RefCell<Vec<String>>` audit log fields inside Session."""
    # 1. Caller-supplied expected secret parameters on auth/verify functions
    for fm in _AUTH_FN_SIG_RE.finditer(code):
        fn_name = fm.group("name")
        open_paren = fm.end() - 1
        close_paren = _skip_balanced_delims(code, open_paren, "(", ")")
        if close_paren is None:
            continue
        params = code[open_paren + 1 : close_paren - 1]
        pm = _CALLER_EXPECTED_SECRET_PARAM_RE.search(params)
        if pm is not None:
            param_name = pm.group(1)
            errors.append(
                f"{loc}: security-drift lint: auth/verify function `{fn_name}` must not accept "
                f"caller-supplied expected secret parameter `{param_name}`; verify credentials "
                "against an authoritative verifier/store instead"
            )

    # 2. Unauthenticated caller-supplied Role arguments on Session constructors
    for im in _SESSION_IMPL_HEADER_RE.finditer(code):
        state = (im.group("state") or "").strip()
        if state and "Authenticated" in state and "Unauthenticated" not in state:
            continue
        impl_body = _extract_brace_body(code, im.end() - 1)
        if impl_body is None:
            continue
        for cm in _SESSION_CTOR_FN_RE.finditer(impl_body):
            ctor_name = cm.group("name")
            open_paren = cm.end() - 1
            close_paren = _skip_balanced_delims(impl_body, open_paren, "(", ")")
            if close_paren is None:
                continue
            params = impl_body[open_paren + 1 : close_paren - 1]
            if _ROLE_PARAM_RE.search(params):
                errors.append(
                    f"{loc}: security-drift lint: unauthenticated `Session::{ctor_name}` "
                    "must not accept caller-supplied `Role`; assign authoritative roles only "
                    "after credential verification"
                )

    # 3. Ephemeral RefCell<Vec<String>> audit log fields inside Session structs
    for sm in _SESSION_STRUCT_HEADER_RE.finditer(code):
        struct_name = sm.group("name")
        body = _extract_brace_body(code, sm.end() - 1)
        if body is None:
            continue
        if _REFCELL_VEC_STRING_RE.search(body):
            errors.append(
                f"{loc}: security-drift lint: `{struct_name}` must not embed an ephemeral "
                "`RefCell<Vec<String>>` audit log field (makes Session `!Send + !Sync` and "
                "drops audit history on drop); use an external `AuditSink` instead"
            )

    # 4. Unauthenticated public constructors minting Role/ActorRole on Actor or ActorContext
    for aim in _ACTOR_IMPL_HEADER_RE.finditer(code):
        actor_type = aim.group("type")
        impl_body = _extract_brace_body(code, aim.end() - 1)
        if impl_body is None:
            continue
        for fm in _ACTOR_PUB_FN_RE.finditer(impl_body):
            fn_name = fm.group("name")
            open_paren = fm.end() - 1
            close_paren = _skip_balanced_delims(impl_body, open_paren, "(", ")")
            if close_paren is None:
                continue
            params = impl_body[open_paren + 1 : close_paren - 1]
            if _VERIFIER_PARAM_RE.search(params):
                continue
            if _ROLE_PARAM_RE.search(params) or _ACTOR_PRIVILEGED_CTOR_NAME_RE.match(fn_name):
                errors.append(
                    f"{loc}: security-drift lint: unauthenticated `{actor_type}::{fn_name}` "
                    "must not mint `Role`/`ActorRole` privileges publicly; mint authenticated "
                    "actors only through a sealed `SessionVerifier` or `AuthIssuer` boundary"
                )


_ATTR_STRUCT_HEADER_RE = re.compile(
    r"(?P<attrs>(?:#\s*\[[^\]]*\]\s*)+)"
    r"(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"(?:<[^{;]*>)?(?:\s*where\s+[^{;]+)?\s*\{"
)
_DERIVE_DESERIALIZE_RE = re.compile(r"\bderive\s*\([^)]*\bDeserialize\b")
_TRUSTED_BUILDER_FIELD_RE = re.compile(
    r"(?:^|[,\n\r{])\s*(?:(?:#\s*\[[^\]]*\]\s*)*)(?:pub(?:\s*\([^)]*\))?\s+)?trusted_builder\s*:"
)


def verify_no_self_attesting_provenance_structs(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject `#[derive(..., Deserialize, ...)]` structs in `examples/` defining `trusted_builder`.

    Embedding the expected trusted builder identity inside an attacker-deserializable
    provenance struct allows self-attesting forgery; trusted roots must live on a
    server-pinned, non-`Deserialize` policy type (e.g., `TrustedRootPolicy`).
    """
    for sm in _ATTR_STRUCT_HEADER_RE.finditer(code):
        attrs = sm.group("attrs")
        if not _DERIVE_DESERIALIZE_RE.search(attrs):
            continue
        body = _extract_brace_body(code, sm.end() - 1)
        if body is None:
            continue
        if _TRUSTED_BUILDER_FIELD_RE.search(body):
            struct_name = sm.group("name")
            errors.append(
                f"{loc}: security-drift lint: deserializable struct `{struct_name}` must not "
                "define a self-attesting `trusted_builder` field; pin the trusted builder "
                "identity and verifying key on a non-`Deserialize` server trust root"
            )


def verify_rust_file_security_drift_guardrails(
    rs_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Run security-drift guardrails on `.rs` files under `examples/` and `exercises/`.

    Preserves deliberate negative-test exemptions: `tests/ui/` trybuild compile-fail
    fixtures, `// security-drift-lint: allow-file`, `///`/`//!` `compile_fail` doctests,
    and lines tagged with `// ❌` or `// security-drift-lint: allow`.
    """
    rel = rs_file.relative_to(repo_root)
    if "tests" in rel.parts and "ui" in rel.parts:
        return
    if SECURITY_DRIFT_LINT_ALLOW_FILE_RE.search(text):
        return
    filtered_raw = _strip_rust_file_exemptions(text)
    code = _mask_rust_strings_and_comments(filtered_raw)
    _verify_security_drift_code(
        filtered_raw, code, rel.as_posix(), errors, check_external_serde=False
    )
    verify_constant_time_helper_guardrails(code, rel.as_posix(), errors)
    verify_auth_extractor_encapsulation_guardrails(code, rel.as_posix(), errors)
    verify_session_auth_security_drift_guardrails(code, rel.as_posix(), errors)
    if rel.parts and rel.parts[0] == "examples":
        verify_no_self_attesting_provenance_structs(code, rel.as_posix(), errors)


def verify_jwt_claims_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject single-string `aud` (`String`, `&str`, `&'a str`) and `usize` timestamps on JWT Claims structs."""
    for cm in JWT_CLAIMS_STRUCT_RE.finditer(code):
        body = _extract_brace_body(code, cm.end() - 1)
        if body is None:
            continue
        if len(set(JWT_CLAIMS_FIELD_RE.findall(body))) < 2:
            continue
        if JWT_AUD_STRING_RE.search(body):
            errors.append(
                f"{loc}: security-drift lint: JWT `Claims` struct must model `aud` as an "
                "RFC 7519 `Audience` enum (`Single`/`Multiple` or `One`/`Many`), not "
                "`aud: String`, `aud: &'a str`, or `aud: &str`"
            )
        usize_ts = sorted({m.group(1) for m in JWT_TIMESTAMP_USIZE_RE.finditer(body)})
        if usize_ts:
            fields = ", ".join(f"`{f}: usize`" for f in usize_ts)
            errors.append(
                f"{loc}: security-drift lint: JWT `Claims` struct must use `u64` for "
                f"Unix timestamps instead of {fields}"
            )


def _extract_brace_body(code: str, open_brace_idx: int) -> Optional[str]:
    """Return the substring inside balanced `{ ... }` starting at `open_brace_idx`."""
    close_idx = _find_matching_brace(code, open_brace_idx)
    if close_idx is None:
        return None
    return code[open_brace_idx + 1 : close_idx]


def _read_rs_tree_text(src_dir: pathlib.Path) -> Optional[str]:
    """Read and concatenate all `*.rs` files recursively under `src_dir`, or return None if missing/empty."""
    if not src_dir.is_dir():
        return None
    rs_files = [
        p
        for p in sorted(src_dir.rglob("*.rs"))
        if p.is_file() and not any(part in ("target", ".git") for part in p.parts)
    ]
    if not rs_files:
        return None
    return "\n".join(p.read_text(encoding="utf-8") for p in rs_files)


def verify_exercise_security_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify starter exercises keep parity with hardened companion-crate security vectors.

    Scans `exercises/ex-06-web-security/src`, `exercises/ex-05-web-db/src`,
    `exercises/ex-09-constant-time/src`, and `exercises/ex-11-hardening/src` recursively
    and fails closed if any source directory is missing or contains no `.rs` files.
    """
    ex06_src = repo_root / "exercises" / "ex-06-web-security" / "src"
    ex06_rel = ex06_src.relative_to(repo_root).as_posix()
    ex06_text = _read_rs_tree_text(ex06_src)
    if ex06_text is None:
        errors.append(
            f"{ex06_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        missing = [vec for vec in CANONICAL_PORT_REJECTION_VECTORS if vec not in ex06_text]
        if missing:
            joined = ", ".join(missing)
            errors.append(
                f"{ex06_rel}: security-parity lint: missing canonical decimal port rejection test "
                f"vector(s): {joined}"
            )

    ex05_src = repo_root / "exercises" / "ex-05-web-db" / "src"
    ex05_rel = ex05_src.relative_to(repo_root).as_posix()
    ex05_text = _read_rs_tree_text(ex05_src)
    if ex05_text is None:
        errors.append(
            f"{ex05_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        missing_cooldown = [vec for vec in EX05_JWKS_COOLDOWN_VECTORS if vec not in ex05_text]
        if missing_cooldown:
            joined = ", ".join(missing_cooldown)
            errors.append(
                f"{ex05_rel}: security-parity lint: missing JWKS unsupported-alg cooldown-burn "
                f"protection vector(s): {joined}"
            )
        missing_alg_none = [vec for vec in EX05_ALG_NONE_WHITESPACE_VECTORS if vec not in ex05_text]
        if missing_alg_none:
            joined = ", ".join(missing_alg_none)
            errors.append(
                f"{ex05_rel}: security-parity lint: missing whitespace `alg: none` rejection test "
                f"vector(s): {joined}"
            )
        missing_oidc = [vec for vec in EX05_OIDC_AZP_TEMPORAL_VECTORS if vec not in ex05_text]
        if missing_oidc:
            joined = ", ".join(missing_oidc)
            errors.append(
                f"{ex05_rel}: security-parity lint: missing OIDC `azp` / temporal bound parity "
                f"vector(s): {joined}"
            )

    ex09_src = repo_root / "exercises" / "ex-09-constant-time" / "src"
    ex09_rel = ex09_src.relative_to(repo_root).as_posix()
    ex09_text = _read_rs_tree_text(ex09_src)
    if ex09_text is None:
        errors.append(
            f"{ex09_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        missing_lifetime = [vec for vec in EX09_TOKEN_LIFETIME_VECTORS if vec not in ex09_text]
        if missing_lifetime:
            joined = ", ".join(missing_lifetime)
            errors.append(
                f"{ex09_rel}: security-parity lint: missing JWT token lifetime bound parity "
                f"vector(s): {joined}"
            )

    ex10_src = repo_root / "exercises" / "ex-10-nostd-mmio" / "src"
    ex10_rel = ex10_src.relative_to(repo_root).as_posix()
    ex10_text = _read_rs_tree_text(ex10_src)
    if ex10_text is None:
        errors.append(
            f"{ex10_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        missing_ex10 = [vec for vec in EX10_NOSTD_PARITY_VECTORS if vec not in ex10_text]
        if missing_ex10:
            joined = ", ".join(missing_ex10)
            errors.append(
                f"{ex10_rel}: security-parity lint: missing Level 10 no_std/MMIO/XDP parity "
                f"vector(s): {joined}"
            )

    ex11_src = repo_root / "exercises" / "ex-11-hardening" / "src"
    ex11_rel = ex11_src.relative_to(repo_root).as_posix()
    ex11_text = _read_rs_tree_text(ex11_src)
    if ex11_text is None:
        errors.append(
            f"{ex11_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        missing_ex11 = [vec for vec in EX11_HARDENING_PARITY_VECTORS if vec not in ex11_text]
        if missing_ex11:
            joined = ", ".join(missing_ex11)
            errors.append(
                f"{ex11_rel}: security-parity lint: missing Level 11 hardening parity "
                f"vector(s): {joined}"
            )


def _crate_package_name(crate_dir: pathlib.Path) -> str:
    """Return `[package] name` from `crate_dir/Cargo.toml`, falling back to `crate_dir.name`."""
    manifest = crate_dir / "Cargo.toml"
    if manifest.is_file():
        text = manifest.read_text(encoding="utf-8")
        pkg_section = re.search(r"(?ms)^\[package\]\s*(.*?)(?:^\[|\Z)", text)
        if pkg_section:
            m = CARGO_TOML_PACKAGE_NAME_RE.search(pkg_section.group(1))
            if m:
                return m.group(1)
    return crate_dir.name


def _parse_workspace_members(manifest_path: pathlib.Path) -> Optional[List[str]]:
    """Parse `[workspace] members = [...]` from a Cargo.toml manifest using stdlib regex."""
    if not manifest_path.is_file():
        return None
    text = manifest_path.read_text(encoding="utf-8")
    ws_section = re.search(r"(?ms)^\[workspace\]\s*(.*?)(?:^\[|\Z)", text)
    if not ws_section:
        return None
    members_m = re.search(r"(?s)\bmembers\s*=\s*\[(.*?)\]", ws_section.group(1))
    if not members_m:
        return None
    body = re.sub(r"#[^\n]*", "", members_m.group(1))
    return re.findall(r'"([^"]+)"', body)


def verify_index_and_manifest_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify disk lessons and workspace crates match README indexes and Cargo manifests."""
    # 1. Lessons on disk vs root README.md and level-*/README.md
    level_dirs = [
        d for d in sorted(repo_root.glob("level-*")) if d.is_dir()
    ]
    all_lessons: List[pathlib.Path] = []
    lessons_by_level: Dict[pathlib.Path, List[pathlib.Path]] = {}
    for ldir in level_dirs:
        lvl_lessons = [
            p for p in sorted(ldir.glob("*.md")) if p.is_file() and p.name != "README.md"
        ]
        lessons_by_level[ldir] = lvl_lessons
        all_lessons.extend(lvl_lessons)

    root_readme = repo_root / "README.md"
    if all_lessons and root_readme.is_file():
        root_text = root_readme.read_text(encoding="utf-8")
        for lesson in all_lessons:
            rel_posix = lesson.relative_to(repo_root).as_posix()
            if rel_posix not in root_text:
                errors.append(
                    f"README.md: index-parity lint: missing link to lesson '{rel_posix}'"
                )
        for m in re.finditer(r"(\d+)\s+درسًا", root_text):
            declared = int(m.group(1))
            if declared != len(all_lessons):
                errors.append(
                    f"README.md: index-parity lint: declared lesson count ({declared}) "
                    f"does not match lessons on disk ({len(all_lessons)})"
                )
                break

    for ldir, lvl_lessons in lessons_by_level.items():
        level_readme = ldir / "README.md"
        if not lvl_lessons or not level_readme.is_file():
            continue
        lvl_rel = level_readme.relative_to(repo_root).as_posix()
        lvl_text = level_readme.read_text(encoding="utf-8")
        for lesson in lvl_lessons:
            if lesson.name not in lvl_text:
                errors.append(
                    f"{lvl_rel}: index-parity lint: missing link to lesson '{lesson.name}'"
                )
        heading_m = re.search(
            r"^##\s+المنهج المرتّب\s*\((\d+)\s+(?:دروس|درسًا|درس)\)",
            lvl_text,
            re.M,
        )
        if heading_m:
            declared_lvl = int(heading_m.group(1))
            if declared_lvl != len(lvl_lessons):
                errors.append(
                    f"{lvl_rel}: index-parity lint: declared level lesson count ({declared_lvl}) "
                    f"does not match lessons on disk ({len(lvl_lessons)})"
                )

    # 2. Cargo workspace manifests vs disk crate directories and workspace READMEs
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        manifest = ws_dir / "Cargo.toml"
        members = _parse_workspace_members(manifest)
        if members is None:
            continue
        manifest_rel = f"{ws_name}/Cargo.toml"
        member_set = set(members)

        for member in members:
            member_manifest = ws_dir / member / "Cargo.toml"
            if not member_manifest.is_file():
                errors.append(
                    f"{manifest_rel}: manifest-parity lint: workspace member '{member}' "
                    f"is missing '{ws_name}/{member}/Cargo.toml'"
                )

        disk_crates = [
            child.name
            for child in sorted(ws_dir.iterdir())
            if child.is_dir()
            and child.name not in ("target", ".git")
            and (child / "Cargo.toml").is_file()
        ]
        for crate_name in disk_crates:
            if crate_name not in member_set:
                errors.append(
                    f"{manifest_rel}: manifest-parity lint: crate directory '{ws_name}/{crate_name}' "
                    "is not listed in [workspace] members"
                )

        ws_readme = ws_dir / "README.md"
        if ws_readme.is_file():
            ws_readme_rel = f"{ws_name}/README.md"
            ws_readme_text = ws_readme.read_text(encoding="utf-8")
            for member in members:
                if not re.search(rf"\b{re.escape(member)}\b", ws_readme_text):
                    errors.append(
                        f"{ws_readme_rel}: index-parity lint: workspace member '{member}' "
                        f"from {manifest_rel} is not listed in {ws_readme_rel}"
                    )
            count_m = re.search(
                r"(?:الحزم\s+الـ\s*(\d+)|\((\d+)\s+حزم(?:ة|)\))",
                ws_readme_text,
            )
            if count_m:
                declared_crates = int(count_m.group(1) or count_m.group(2))
                if declared_crates != len(members):
                    errors.append(
                        f"{ws_readme_rel}: index-parity lint: declared crate count ({declared_crates}) "
                        f"does not match [workspace] members in {manifest_rel} ({len(members)})"
                    )

    # 3. مصادر.txt header counts and level headings vs disk level-* dirs and lessons
    sources_file = repo_root / "مصادر.txt"
    if all_lessons and sources_file.is_file():
        sources_text = sources_file.read_text(encoding="utf-8")
        first_line = sources_text.splitlines()[0] if sources_text.splitlines() else ""
        header_m = re.search(
            r"\((\d+)\s+مستو(?:ى|يان|يين|يات)\s*[—–-]\s*(\d+)\s+(?:درسًا|دروس|درس)\)",
            first_line,
        )
        if not header_m:
            errors.append(
                "مصادر.txt:1: index-parity lint: header is missing '(N مستوى — M درسًا)' level/lesson summary"
            )
        else:
            declared_levels = int(header_m.group(1))
            declared_lessons = int(header_m.group(2))
            if declared_levels != len(level_dirs):
                errors.append(
                    f"مصادر.txt:1: index-parity lint: declared level count ({declared_levels}) "
                    f"does not match level-* directories on disk ({len(level_dirs)})"
                )
            if declared_lessons != len(all_lessons):
                errors.append(
                    f"مصادر.txt:1: index-parity lint: declared lesson count ({declared_lessons}) "
                    f"does not match lessons on disk ({len(all_lessons)})"
                )

        expected_level_nums: List[int] = []
        for ldir in level_dirs:
            lm = re.match(r"^level-(\d+)(?:-|$)", ldir.name)
            if lm:
                expected_level_nums.append(int(lm.group(1)))
        found_level_nums: List[int] = []
        seen_level_nums: Set[int] = set()
        for line_no, sline in enumerate(sources_text.splitlines(), start=1):
            hm = re.match(r"^##\s+المستوى\s+(\d+)\s*:", sline.strip())
            if not hm:
                continue
            lvl_num = int(hm.group(1))
            if lvl_num in seen_level_nums:
                errors.append(
                    f"مصادر.txt:{line_no}: index-parity lint: duplicate heading for '## المستوى {lvl_num}:'"
                )
            seen_level_nums.add(lvl_num)
            found_level_nums.append(lvl_num)

        expected_set = set(expected_level_nums)
        for lvl_num in expected_level_nums:
            if lvl_num not in seen_level_nums:
                errors.append(
                    f"مصادر.txt: index-parity lint: missing level heading '## المستوى {lvl_num}:'"
                )
        for lvl_num in found_level_nums:
            if lvl_num not in expected_set:
                errors.append(
                    f"مصادر.txt: index-parity lint: unexpected level heading '## المستوى {lvl_num}:' "
                    "has no matching level-* directory on disk"
                )

    # 4. ex-05-web-db `pub mod` declarations vs level-05-web-and-databases/README.md
    verify_ex05_module_readme_parity(repo_root, errors)


UNTRUSTED_MIRROR_DOMAINS: frozenset[str] = frozenset({"practice-rust.beatai.org"})
PLAIN_HTTP_URL_RE = re.compile(r"https?://[^\s<>)\]]+")
MARKDOWN_HTTP_LINK_URL_RE = re.compile(r"\[[^\]]+\]\((https?://[^)\s]+)\)")


def normalize_source_url(url: str) -> str:
    """Normalize a source URL: lowercase scheme & host, strip trailing FQDN dots, `#fragment`, and trailing path slashes."""
    parsed = urllib.parse.urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if hostname:
        host_part = f"[{hostname}]" if ":" in hostname else hostname
        userinfo = ""
        if parsed.username is not None:
            userinfo = parsed.username
            if parsed.password is not None:
                userinfo += f":{parsed.password}"
            userinfo += "@"
        port_part = f":{parsed.port}" if parsed.port is not None else ""
        netloc = f"{userinfo}{host_part}{port_part}"
    else:
        netloc = parsed.netloc.lower()
    path = parsed.path.rstrip("/")
    return urllib.parse.urlunsplit((scheme, netloc, path, parsed.query, ""))


def _untrusted_mirror_domain(url: str) -> Optional[str]:
    """Return the matched untrusted mirror domain if `url` references a disallowed mirror, else None."""
    host = (urllib.parse.urlsplit(url.strip()).hostname or "").lower().rstrip(".")
    for domain in UNTRUSTED_MIRROR_DOMAINS:
        if host == domain or host.endswith(f".{domain}"):
            return domain
    return None


def verify_bibliography_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every lesson `**المصادر:**` URL appears in `مصادر.txt` and reject untrusted mirror domains."""
    sources_file = repo_root / "مصادر.txt"
    has_sources_file = sources_file.is_file()
    bib_urls: Set[str] = set()

    if has_sources_file:
        sources_text = sources_file.read_text(encoding="utf-8")
        for line_no, line in enumerate(sources_text.splitlines(), start=1):
            for match in PLAIN_HTTP_URL_RE.finditer(line):
                raw_url = match.group(0).rstrip(".,;:")
                mirror = _untrusted_mirror_domain(raw_url)
                if mirror is not None:
                    errors.append(
                        f"مصادر.txt:{line_no}: bibliography-parity lint: untrusted mirror domain "
                        f"'{mirror}' in '{raw_url}'; replace with the official canonical URL"
                    )
                bib_urls.add(normalize_source_url(raw_url))

    for level_dir in sorted(repo_root.glob("level-*")):
        if not level_dir.is_dir():
            continue
        for md_file in sorted(level_dir.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            rel = md_file.relative_to(repo_root).as_posix()
            text = md_file.read_text(encoding="utf-8")
            for line_no, line in strip_fenced_blocks_for_links(text):
                if "**المصادر:**" not in line:
                    continue
                sources_segment = line.split("**المصادر:**", 1)[1]
                for raw_url in extract_markdown_http_link_urls(sources_segment):
                    mirror = _untrusted_mirror_domain(raw_url)
                    if mirror is not None:
                        errors.append(
                            f"{rel}:{line_no}: bibliography-parity lint: untrusted mirror domain "
                            f"'{mirror}' in '{raw_url}'; replace with the official canonical URL"
                        )
                    if has_sources_file and normalize_source_url(raw_url) not in bib_urls:
                        errors.append(
                            f"{rel}:{line_no}: bibliography-parity lint: lesson citation URL "
                            f"'{raw_url}' is missing from مصادر.txt"
                        )


ROOT_MANIFEST_PARENT_RE = re.compile(r"--manifest-path(?:\s+|=)\.\./")
PARENT_EXAMPLES_SCRIPT_RE = re.compile(r"(?:^|[\s`&;|(])\.\./examples/[^\s`'\")]+\.sh\b")
LEVEL_CD_INSTRUCTION_RE = re.compile(r"\bcd\s+level-\d{2}(?:-[A-Za-z0-9_-]+)?\b")
TEST_ATTR_LINE_RE = re.compile(r"^\s*#\[test\]", re.M)
ARABIC_EXERCISE_COUNT_RE = re.compile(r"(\d+)\s+(?:تمرينًا|تمارين|تمرين|اختبارًا|اختبارات|اختبار)")
ADDITIVE_AFTER_COUNT_RE = re.compile(
    r"^\s*\+\s*[^|)\n]*(?:\bdrills\b|\bmilestone\b)", re.IGNORECASE
)
ADDITIVE_CLAUSE_LINE_RE = re.compile(
    r"(?:(?:إضافةً|بالإضافة)\s+إلى[^\n]*(?:\bmilestone\b|\bdrills\b|مشروع المرحلة)"
    r"|الاختبارات\s+الـ\s*\d+\s+واختبارات\s+مشروع\s+المرحلة)",
    re.IGNORECASE,
)
ZERO_DEPENDENCY_CLAIM_RE = re.compile(
    r"(?:صفر\s+تبعيات|بدون\s+تبعيات|zero[- ]dependenc(?:y|ies))", re.IGNORECASE
)
ZERO_DEP_RUNTIME_SCOPE_RE = re.compile(
    r"(?:وقت\s+التشغيل|\[dependencies\]|runtime\s+(?:zero[- ]dependenc|dependenc|\[dependencies\])|zero\s+runtime\s+dependenc)",
    re.IGNORECASE,
)
ZERO_DEP_DEFAULT_SCOPE_RE = re.compile(
    r"(?:وقت\s+التشغيل|\[dependencies\]|runtime\s+(?:zero[- ]dependenc|dependenc|\[dependencies\])|zero\s+runtime\s+dependenc"
    r"|افتراضي|الوضع الافتراضي|default\s+(?:mode|build|offline)|cfg\(loom\)|--cfg(?:=|\s+)loom|\bloom\b)",
    re.IGNORECASE,
)
EX_CRATE_NAME_RE = re.compile(r"\bex-\d{2}-[A-Za-z0-9_-]+\b")
ALL_MILESTONE_COVERAGE_RE = re.compile(
    r"(?:جميع\s+(?:الحزم|المختبرات)|كل\s+(?:الحزم|المختبرات)|all\s+\d+\s+(?:exercise\s+)?crates)",
    re.IGNORECASE,
)
EX_CRATE_LEVEL_RE = re.compile(r"^ex-(\d{2})-")
CARGO_PACKAGE_ARG_RE = re.compile(r"(?:^|\s)(?:-p|--package)(?:\s+|=)([A-Za-z0-9_-]+)")
MARKDOWN_LINK_TARGET_SUB_RE = re.compile(r"\]\([^)]*\)")


def verify_root_manifest_paths(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject parent-relative `--manifest-path ../`, `../examples/*.sh`, and `cd level-NN-...` in level docs."""
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or not rel.parts[0].startswith("level-") or rel.suffix != ".md":
        return

    is_level_readme = rel.name == "README.md"
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line_no, line in enumerate(text.splitlines(), start=1):
        if in_fence:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
                fence_char = ""
                fence_len = 0
                continue
            if ROOT_MANIFEST_PARENT_RE.search(line):
                errors.append(
                    f"{rel}:{line_no}: root-path lint: parent-relative '--manifest-path ../' "
                    "is forbidden; use repository-root paths ('examples/Cargo.toml' or 'exercises/Cargo.toml')"
                )
            if PARENT_EXAMPLES_SCRIPT_RE.search(line):
                errors.append(
                    f"{rel}:{line_no}: root-path lint: parent-relative '../examples/*.sh' "
                    "script invocation is forbidden; use repository-root './examples/...' path"
                )
            if is_level_readme and LEVEL_CD_INSTRUCTION_RE.search(line):
                errors.append(
                    f"{rel}:{line_no}: root-path lint: 'cd level-NN-...' is forbidden in level READMEs; "
                    "document repository-root execution instead"
                )
            continue

        opened = _parse_fence_open(line)
        if opened is not None:
            in_fence = True
            fence_char, fence_len, _info = opened
            continue

        line_no_md_links = MARKDOWN_LINK_TARGET_SUB_RE.sub("]()", line)
        if ROOT_MANIFEST_PARENT_RE.search(line_no_md_links):
            errors.append(
                f"{rel}:{line_no}: root-path lint: parent-relative '--manifest-path ../' "
                "is forbidden; use repository-root paths ('examples/Cargo.toml' or 'exercises/Cargo.toml')"
            )
        if PARENT_EXAMPLES_SCRIPT_RE.search(line_no_md_links):
            errors.append(
                f"{rel}:{line_no}: root-path lint: parent-relative '../examples/*.sh' "
                "script invocation is forbidden; use repository-root './examples/...' path"
            )
        if is_level_readme and LEVEL_CD_INSTRUCTION_RE.search(line_no_md_links):
            errors.append(
                f"{rel}:{line_no}: root-path lint: 'cd level-NN-...' is forbidden in level READMEs; "
                "document repository-root execution instead"
            )


def verify_lesson_readme_backlink(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Require every lesson under `level-*/*.md` (when sibling `README.md` exists) to link to `./README.md` or `README.md`."""
    rel = file_path.relative_to(repo_root)
    if not _is_lesson_file(rel):
        return
    if not (file_path.parent / "README.md").is_file():
        return

    for _line_no, line in strip_fenced_blocks_for_links(text):
        cleaned = INLINE_CODE_RE.sub("", line)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            target = raw_target.split()[0].strip("<>")
            raw_path = target.split("#", 1)[0]
            if raw_path in ("./README.md", "README.md"):
                return

    errors.append(
        f"{rel}: nav-parity lint: lesson is missing a relative back-link to './README.md' "
        "(level syllabus guide)"
    )


def _count_crate_test_functions(crate_dir: pathlib.Path) -> int:
    """Count `#[test]` attributes across `.rs` files in `src/` and `tests/` of an exercise crate."""
    total = 0
    for subdir_name in ("src", "tests"):
        subdir = crate_dir / subdir_name
        if not subdir.is_dir():
            continue
        for rs_file in sorted(subdir.rglob("*.rs")):
            if not rs_file.is_file():
                continue
            rs_text = rs_file.read_text(encoding="utf-8")
            cleaned = _mask_rust_literals(strip_line_comments(rs_text))
            total += len(TEST_ATTR_LINE_RE.findall(cleaned))
    return total


CHECKLIST_TOTAL_COUNT_RE = re.compile(
    r"^\s*-\s*\[[ xX]\]\s+.*?\bجميع\s+(?:الاختبارات|التمارين)\s+الـ\s*(\d+)\b"
)
INLINE_CONTAINS_TOTAL_RE = re.compile(
    r"\bوتضم\s+(?:\*\*)?(\d+)\s+(?:تمرينًا|تمارين|تمرين|اختبارًا|اختبارات|اختبار)\b"
)
INLINE_SUM_TOTAL_RE = re.compile(r"\bالمجموع\s*:\s*(\d+)\b")
UNIT_INTEGRATION_SUBCOUNT_RE = re.compile(r"\(\s*(\d+)\s+وحدة\s+و\s*(\d+)\s+تكامل\s*\)")
PAREN_SUBCOUNT_TERM_RE = re.compile(
    r"^\s*(?:\*\*|`)?(\d+)(?:\*\*|`)?\s*(?:اختبارًا|اختبارات|اختبار|تمرينًا|تمارين|تمرين|قياسيًا|فحص|وحدة|تكامل)\b"
    r"|^\s*(?:التمارين|الاختبارات)\s+الـ\s*(\d+)\b"
)


def _extract_parenthetical_groups(line: str) -> List[str]:
    """Return top-level `(...)` inner substrings on a line."""
    groups: List[str] = []
    depth = 0
    start = -1
    for idx, ch in enumerate(line):
        if ch == "(":
            if depth == 0:
                start = idx + 1
            depth += 1
        elif ch == ")":
            if depth > 0:
                depth -= 1
                if depth == 0 and start != -1:
                    groups.append(line[start:idx])
                    start = -1
    return groups


def _parse_plus_subcount_terms(inner: str) -> Optional[List[int]]:
    """Parse explicit `+`-separated test sub-counts inside a parenthetical breakdown.

    Returns the list of term counts when every `+`-separated term resolves to either
    `drills_compile_and_pass` (1 test) or an explicit numeric test count; returns `None`
    when the parenthetical is not a complete numeric breakdown.
    """
    if "+" not in inner:
        return None
    parts = [part.strip() for part in inner.split("+")]
    if len(parts) < 2:
        return None
    counts: List[int] = []
    for part in parts:
        m = PAREN_SUBCOUNT_TERM_RE.match(part)
        if m:
            val_str = m.group(1) or m.group(2)
            if val_str is None:
                return None
            counts.append(int(val_str))
            continue
        if "drills_compile_and_pass" in part:
            counts.append(1)
            continue
        return None
    return counts


def verify_exercise_test_counts(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify declared exercise counts in `exercises/README.md` and `level-NN-*/README.md` match disk `#[test]` counts."""
    exercises_dir = repo_root / "exercises"
    members = _parse_workspace_members(exercises_dir / "Cargo.toml")
    if not members:
        return

    exercises_readme = exercises_dir / "README.md"
    exercises_readme_lines = (
        exercises_readme.read_text(encoding="utf-8").splitlines()
        if exercises_readme.is_file()
        else []
    )

    level_readmes_by_num: Dict[str, pathlib.Path] = {}
    for lvl_readme in sorted(repo_root.glob("level-*/README.md")):
        if not lvl_readme.is_file():
            continue
        m = LEVEL_DIR_NUM_RE.match(lvl_readme.parent.name)
        if m:
            level_readmes_by_num[f"{int(m.group(1)):02d}"] = lvl_readme

    for member in members:
        crate_dir = exercises_dir / member
        if not (crate_dir / "Cargo.toml").is_file():
            continue
        actual_count = _count_crate_test_functions(crate_dir)

        if exercises_readme_lines:
            crate_row = next(
                (
                    line
                    for line in exercises_readme_lines
                    if line.lstrip().startswith("|")
                    and re.search(rf"\b{re.escape(member)}\b", line)
                ),
                None,
            )
            if crate_row is not None:
                count_m = ARABIC_EXERCISE_COUNT_RE.search(crate_row)
                if not count_m:
                    errors.append(
                        f"exercises/README.md: exercise-count lint: missing declared test count "
                        f"for '{member}' (expected {actual_count})"
                    )
                else:
                    declared = int(count_m.group(1))
                    if declared != actual_count:
                        errors.append(
                            f"exercises/README.md: exercise-count lint: declared test count for "
                            f"'{member}' ({declared}) does not match #[test] count on disk ({actual_count})"
                        )
                    if ADDITIVE_AFTER_COUNT_RE.match(
                        crate_row[count_m.end() :]
                    ) or ADDITIVE_CLAUSE_LINE_RE.search(crate_row):
                        errors.append(
                            f"exercises/README.md: exercise-count lint: additive test-count phrasing for "
                            f"'{member}' implies tests beyond total ({declared}); state clearly that the "
                            "total includes drills and milestone tests"
                        )

        lvl_m = EX_CRATE_LEVEL_RE.match(member)
        if not lvl_m:
            continue
        lvl_readme = level_readmes_by_num.get(lvl_m.group(1))
        if lvl_readme is None:
            continue
        lvl_rel = lvl_readme.relative_to(repo_root).as_posix()
        lvl_text = lvl_readme.read_text(encoding="utf-8")
        heading_m = re.search(r"^###\s+مختبر البداية العملي[^\n]*", lvl_text, re.M)
        if not heading_m:
            errors.append(
                f"{lvl_rel}: exercise-count lint: missing '### مختبر البداية العملي' heading "
                f"for '{member}' (expected {actual_count})"
            )
            continue
        count_m = ARABIC_EXERCISE_COUNT_RE.search(heading_m.group(0))
        if not count_m:
            errors.append(
                f"{lvl_rel}: exercise-count lint: missing declared test count in exercises heading "
                f"for '{member}' (expected {actual_count})"
            )
        else:
            declared = int(count_m.group(1))
            if declared != actual_count:
                errors.append(
                    f"{lvl_rel}: exercise-count lint: declared test count for '{member}' "
                    f"({declared}) does not match #[test] count on disk ({actual_count})"
                )

        for line_no, line in strip_fenced_blocks_for_links(lvl_text):
            checklist_m = CHECKLIST_TOTAL_COUNT_RE.search(line)
            if checklist_m:
                checklist_declared = int(checklist_m.group(1))
                if checklist_declared != actual_count:
                    errors.append(
                        f"{lvl_rel}:{line_no}: exercise-count lint: checklist total for '{member}' "
                        f"({checklist_declared}) does not match #[test] count on disk ({actual_count})"
                    )

            mentions_member = bool(re.search(rf"\b{re.escape(member)}\b", line))
            if mentions_member:
                sum_m = INLINE_SUM_TOTAL_RE.search(line)
                if sum_m:
                    sum_declared = int(sum_m.group(1))
                    if sum_declared != actual_count:
                        errors.append(
                            f"{lvl_rel}:{line_no}: exercise-count lint: declared total for '{member}' "
                            f"({sum_declared}) does not match #[test] count on disk ({actual_count})"
                        )
                else:
                    contains_m = INLINE_CONTAINS_TOTAL_RE.search(line)
                    if contains_m:
                        inline_declared = int(contains_m.group(1))
                        if inline_declared != actual_count:
                            errors.append(
                                f"{lvl_rel}:{line_no}: exercise-count lint: declared body total for "
                                f"'{member}' ({inline_declared}) does not match #[test] count on disk "
                                f"({actual_count})"
                            )

                for unit_int_m in UNIT_INTEGRATION_SUBCOUNT_RE.finditer(line):
                    sub_total = int(unit_int_m.group(1)) + int(unit_int_m.group(2))
                    if sub_total != actual_count:
                        errors.append(
                            f"{lvl_rel}:{line_no}: exercise-count lint: parenthetical sub-count sum "
                            f"for '{member}' ({unit_int_m.group(1)} + {unit_int_m.group(2)} = {sub_total}) "
                            f"does not match #[test] count on disk ({actual_count})"
                        )

            if mentions_member or checklist_m:
                for inner in _extract_parenthetical_groups(line):
                    sub_terms = _parse_plus_subcount_terms(inner)
                    if sub_terms is not None and sum(sub_terms) != actual_count:
                        expr = " + ".join(str(v) for v in sub_terms)
                        errors.append(
                            f"{lvl_rel}:{line_no}: exercise-count lint: parenthetical sub-count sum "
                            f"for '{member}' ({expr} = {sum(sub_terms)}) does not match #[test] count "
                            f"on disk ({actual_count})"
                        )

            if not (
                mentions_member
                or "milestone.rs" in line
                or "drills/" in line
            ):
                continue
            has_additive_clause = bool(ADDITIVE_CLAUSE_LINE_RE.search(line))
            has_additive_after_total = any(
                int(m.group(1)) == actual_count
                and ADDITIVE_AFTER_COUNT_RE.match(line[m.end() :])
                for m in ARABIC_EXERCISE_COUNT_RE.finditer(line)
            )
            if has_additive_clause or has_additive_after_total:
                errors.append(
                    f"{lvl_rel}:{line_no}: exercise-count lint: additive test-count phrasing for "
                    f"'{member}' implies tests beyond total ({actual_count}); state clearly that the "
                    "total includes drills and milestone tests"
                )


CARGO_TEST_SUMMARY_RE = re.compile(
    r"^test result:\s+(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;",
    re.M,
)
CARGO_TEST_PASSING_LINE_RE = re.compile(
    r"^test\s+(\S+)(?:\s+-\s+should panic)?\s+\.\.\.\s+ok$", re.M
)
CARGO_COMPILE_ERROR_RE = re.compile(r"^error(?:\[E\d{4}\])?:\s+could not compile\b", re.M)


@dataclasses.dataclass(frozen=True)
class CargoTestSummary:
    summaries_found: int
    passed: int
    failed: int
    ignored: int
    passing_tests: Tuple[str, ...]
    compile_error: bool


def parse_cargo_test_output(stdout: str, stderr: str) -> CargoTestSummary:
    """Parse per-binary `test result:` summary lines and passing test names from `cargo test` output."""
    combined = stdout + "\n" + stderr
    summaries_found = 0
    total_passed = 0
    total_failed = 0
    total_ignored = 0
    for m in CARGO_TEST_SUMMARY_RE.finditer(combined):
        summaries_found += 1
        total_passed += int(m.group(1))
        total_failed += int(m.group(2))
        total_ignored += int(m.group(3))

    passing_tests = tuple(CARGO_TEST_PASSING_LINE_RE.findall(stdout))
    compile_error = bool(CARGO_COMPILE_ERROR_RE.search(stderr))
    return CargoTestSummary(
        summaries_found=summaries_found,
        passed=total_passed,
        failed=total_failed,
        ignored=total_ignored,
        passing_tests=passing_tests,
        compile_error=compile_error,
    )


def verify_starter_tests_fail(
    repo_root: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Verify every starter crate in `exercises/` compiles its tests and produces 0 passing tests,
    while running helper crates (`[package.metadata.rl] role = "helper"`) directly expecting exit 0."""
    exercises_dir = repo_root / "exercises"
    exercises_manifest = exercises_dir / "Cargo.toml"
    if not exercises_manifest.is_file():
        return

    helper_crates = discover_helper_exercise_crates(repo_root)
    has_lockfile = (exercises_dir / "Cargo.lock").is_file()

    for helper_pkg, _helper_manifest in helper_crates:
        helper_cmd = ["cargo", "test"]
        if has_lockfile:
            helper_cmd.append("--locked")
        helper_cmd.extend(
            [
                "--manifest-path",
                str(exercises_manifest),
                "-p",
                helper_pkg,
            ]
        )
        try:
            helper_comp = subprocess.run(
                helper_cmd, capture_output=True, text=True, timeout=300
            )
        except subprocess.TimeoutExpired:
            errors.append(
                f"exercises/Cargo.toml: helper-crate lint ({helper_pkg}): "
                "cargo test timed out after 300s"
            )
            continue
        if helper_comp.returncode != 0:
            detail = first_diagnostic_line(helper_comp.stderr or helper_comp.stdout)
            errors.append(
                f"exercises/Cargo.toml: helper-crate lint ({helper_pkg}): "
                f"helper crate tests failed (exit {helper_comp.returncode}: {detail})"
            )
        elif verbose:
            print(f"  [OK helper-crate] exercises/Cargo.toml ({helper_pkg}): tests passed")

    cmd = ["cargo", "test"]
    if has_lockfile:
        cmd.append("--locked")
    cmd.extend(
        [
            "--manifest-path",
            str(exercises_manifest),
            "--workspace",
            "--all-features",
            "--tests",
            "--no-fail-fast",
        ]
    )
    for helper_pkg, _helper_manifest in helper_crates:
        cmd.extend(["--exclude", helper_pkg])

    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        errors.append(
            "exercises/Cargo.toml: starter-fail lint: cargo test timed out after 300s"
        )
        return

    summary = parse_cargo_test_output(comp.stdout, comp.stderr)
    if summary.compile_error:
        detail = first_diagnostic_line(comp.stderr or comp.stdout)
        errors.append(
            f"exercises/Cargo.toml: starter-fail lint: starter test compilation failed ({detail})"
        )
        return

    if summary.summaries_found == 0 or (summary.passed + summary.failed) == 0:
        detail = first_diagnostic_line(comp.stderr or comp.stdout)
        errors.append(
            "exercises/Cargo.toml: starter-fail lint: zero starter tests discovered "
            f"({detail})"
        )
        return

    if summary.passed > 0 or summary.passing_tests:
        preview = ", ".join(summary.passing_tests[:10])
        if len(summary.passing_tests) > 10:
            preview += f", ... (+{len(summary.passing_tests) - 10} more)"
        names_note = f" [{preview}]" if preview else ""
        errors.append(
            f"exercises/Cargo.toml: starter-fail lint: expected 0 passing starter tests, "
            f"but {summary.passed} passed{names_note}"
        )
        return

    if comp.returncode == 0:
        errors.append(
            "exercises/Cargo.toml: starter-fail lint: cargo test unexpectedly exited with "
            "status 0 (expected all starter tests to fail)"
        )
        return

    stats.starter_tests_failed = summary.failed
    if verbose:
        print(
            f"  [OK starter-fail] exercises/Cargo.toml: "
            f"0 passed, {summary.failed} failed across {summary.summaries_found} test target(s)"
        )

    loom_crates = discover_loom_exercise_crates(repo_root)
    if not loom_crates:
        return

    base_rustflags = os.environ.get("RUSTFLAGS", "").strip()
    if re.search(r"(?:^|\s)--cfg(?:=|\s+)loom(?:\s|$)", base_rustflags):
        loom_rustflags = base_rustflags
    else:
        loom_rustflags = f"{base_rustflags} --cfg loom".strip()
    loom_env = dict(os.environ)
    loom_env["RUSTFLAGS"] = loom_rustflags

    total_loom_failed = 0
    for pkg_name, _manifest in loom_crates:
        loom_cmd = ["cargo", "test"]
        if (exercises_dir / "Cargo.lock").is_file():
            loom_cmd.append("--locked")
        loom_cmd.extend(
            [
                "--release",
                "--manifest-path",
                str(exercises_manifest),
                "-p",
                pkg_name,
                "--tests",
                "--no-fail-fast",
            ]
        )
        try:
            loom_comp = subprocess.run(
                loom_cmd,
                capture_output=True,
                text=True,
                timeout=300,
                env=loom_env,
            )
        except subprocess.TimeoutExpired:
            errors.append(
                f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                "cargo test --release timed out after 300s"
            )
            continue

        loom_summary = parse_cargo_test_output(loom_comp.stdout, loom_comp.stderr)
        if loom_summary.compile_error:
            detail = first_diagnostic_line(loom_comp.stderr or loom_comp.stdout)
            errors.append(
                f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                f"starter test compilation failed ({detail})"
            )
            continue

        if loom_summary.passed > 0 or loom_summary.passing_tests:
            preview = ", ".join(loom_summary.passing_tests[:10])
            if len(loom_summary.passing_tests) > 10:
                preview += f", ... (+{len(loom_summary.passing_tests) - 10} more)"
            names_note = f" [{preview}]" if preview else ""
            errors.append(
                f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                f"expected 0 passing cfg(loom) starter tests, but {loom_summary.passed} "
                f"passed{names_note}"
            )
            continue

        if loom_summary.summaries_found == 0 or (loom_summary.passed + loom_summary.failed) == 0:
            # Loom panicking inside `todo!()` unwind cleanup can abort the test runner
            # with SIGABRT before libtest prints a summary line. Discover the compiled
            # loom tests via `--list` and verify each fails individually via `--exact`.
            if loom_comp.returncode != 0:
                list_cmd = [*loom_cmd, "--", "--list"]
                try:
                    list_comp = subprocess.run(
                        list_cmd,
                        capture_output=True,
                        text=True,
                        timeout=120,
                        env=loom_env,
                    )
                except subprocess.TimeoutExpired:
                    errors.append(
                        f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                        "cargo test --release --list timed out after 120s"
                    )
                    continue
                listed_all = re.findall(r"^([^\s:][^\n]*?): test$", list_comp.stdout, re.MULTILINE)
                loom_test_names = [t for t in listed_all if "loom" in t.lower()] or listed_all
                if list_comp.returncode == 0 and loom_test_names:
                    pkg_failed = 0
                    pkg_passing: List[str] = []
                    for test_name in loom_test_names:
                        exact_cmd = [*loom_cmd, "--", "--exact", test_name]
                        try:
                            t_comp = subprocess.run(
                                exact_cmd,
                                capture_output=True,
                                text=True,
                                timeout=120,
                                env=loom_env,
                            )
                        except subprocess.TimeoutExpired:
                            errors.append(
                                f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                                f"test `{test_name}` timed out after 120s"
                            )
                            continue
                        t_summary = parse_cargo_test_output(t_comp.stdout, t_comp.stderr)
                        if t_comp.returncode == 0 or t_summary.passed > 0 or t_summary.passing_tests:
                            pkg_passing.append(test_name)
                        else:
                            pkg_failed += 1
                    if pkg_passing:
                        preview = ", ".join(pkg_passing[:10])
                        errors.append(
                            f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                            f"expected 0 passing cfg(loom) starter tests, but {len(pkg_passing)} "
                            f"passed [{preview}]"
                        )
                        continue
                    if pkg_failed > 0:
                        total_loom_failed += pkg_failed
                        if verbose:
                            print(
                                f"  [OK starter-fail cfg(loom)] exercises/Cargo.toml -p {pkg_name}: "
                                f"0 passed, {pkg_failed} failed (per-test verification)"
                            )
                        continue
            detail = first_diagnostic_line(loom_comp.stderr or loom_comp.stdout)
            errors.append(
                f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                f"zero cfg(loom) starter tests discovered ({detail})"
            )
            continue

        if loom_comp.returncode == 0:
            errors.append(
                f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                "cargo test --release unexpectedly exited with status 0 "
                "(expected all cfg(loom) starter tests to fail)"
            )
            continue

        total_loom_failed += loom_summary.failed
        if verbose:
            print(
                f"  [OK starter-fail cfg(loom)] exercises/Cargo.toml -p {pkg_name}: "
                f"0 passed, {loom_summary.failed} failed across "
                f"{loom_summary.summaries_found} test target(s)"
            )

    stats.starter_loom_tests_failed = total_loom_failed


def collect_crate_features_map(repo_root: pathlib.Path) -> Dict[str, bool]:
    """Map each workspace crate name in `examples/` and `exercises/` to whether it defines `[features]`."""
    features_map: Dict[str, bool] = {}
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        members = _parse_workspace_members(ws_dir / "Cargo.toml")
        if not members:
            continue
        for member in members:
            manifest = ws_dir / member / "Cargo.toml"
            if not manifest.is_file():
                continue
            try:
                data = tomllib.loads(manifest.read_text(encoding="utf-8"))
            except tomllib.TOMLDecodeError:
                continue
            pkg = data.get("package")
            pkg_name = pkg.get("name") if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) else member
            raw_features = data.get("features")
            has_features = isinstance(raw_features, dict) and len(raw_features) > 0
            features_map[pkg_name] = has_features
            features_map[member] = has_features
    return features_map


def _check_all_features_command(
    cmd_text: str,
    rel: pathlib.Path,
    line_no: int,
    crate_features_map: Dict[str, bool],
    errors: List[str],
) -> None:
    """Validate `--all-features` usage on individual command segments."""
    if "--all-features" not in cmd_text:
        return
    for segment in re.split(r"&&|\|\||;|\|", cmd_text):
        if "--all-features" not in segment:
            continue
        if "--workspace" in segment:
            continue
        pkgs = CARGO_PACKAGE_ARG_RE.findall(segment)
        known_pkgs = [p for p in pkgs if p in crate_features_map]
        if not known_pkgs:
            continue
        if not any(crate_features_map[p] for p in known_pkgs):
            joined = ", ".join(known_pkgs)
            errors.append(
                f"{rel}:{line_no}: all-features lint: '--all-features' passed to crate(s) "
                f"without a [features] table in Cargo.toml: {joined}"
            )


def verify_all_features_flag_usage(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    crate_features_map: Dict[str, bool],
    errors: List[str],
) -> None:
    """Reject `--all-features` on `-p <crate>` commands in Markdown when the crate defines no `[features]` section."""
    if not crate_features_map or "--all-features" not in text:
        return
    rel = file_path.relative_to(repo_root)
    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    buf = ""
    buf_start_line = 0

    for line_no, line in enumerate(lines, start=1):
        if in_fence:
            if _is_fence_close(line, fence_char, fence_len):
                if buf:
                    _check_all_features_command(buf, rel, buf_start_line, crate_features_map, errors)
                    buf = ""
                in_fence = False
                fence_char = ""
                fence_len = 0
                continue
            stripped = line.rstrip()
            if not buf:
                buf_start_line = line_no
            if stripped.endswith("\\"):
                buf += stripped[:-1] + " "
            else:
                buf += stripped
                _check_all_features_command(buf, rel, buf_start_line, crate_features_map, errors)
                buf = ""
            continue

        opened = _parse_fence_open(line)
        if opened is not None:
            in_fence = True
            fence_char, fence_len, _info = opened
            buf = ""
            continue

        for m in INLINE_CODE_RE.finditer(line):
            span = m.group(0).strip("`")
            _check_all_features_command(span, rel, line_no, crate_features_map, errors)


NON_SHELL_FENCE_LANGS = frozenset(
    {
        "rust",
        "rs",
        "toml",
        "json",
        "yaml",
        "yml",
        "c",
        "cpp",
        "c++",
        "h",
        "python",
        "py",
        "sql",
        "html",
        "xml",
        "http",
        "dockerfile",
        "docker",
        "asm",
        "x86asm",
        "nasm",
        "diff",
        "markdown",
        "md",
        "proto",
        "protobuf",
        "graphql",
        "text",
        "txt",
        "ini",
        "cfg",
    }
)
ENV_ASSIGN_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
CARGO_PLACEHOLDER_RE = re.compile(r"^(?:<[^>]+>|\.{3}|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)$")


@dataclasses.dataclass(frozen=True)
class WorkspaceCrateMeta:
    workspace: str
    manifest_path: str
    package_name: str
    member_dir: str
    bins: frozenset[str]
    examples: frozenset[str]
    features: frozenset[str]


@dataclasses.dataclass(frozen=True)
class WorkspaceCargoCatalog:
    by_name: Dict[str, WorkspaceCrateMeta]
    by_workspace: Dict[str, Dict[str, WorkspaceCrateMeta]]
    manifest_to_workspace: Dict[str, str]


def collect_workspace_cargo_metadata(repo_root: pathlib.Path) -> WorkspaceCargoCatalog:
    """Inspect `examples/Cargo.toml` and `exercises/Cargo.toml` members, targets, and features."""
    by_name: Dict[str, WorkspaceCrateMeta] = {}
    by_workspace: Dict[str, Dict[str, WorkspaceCrateMeta]] = {}
    manifest_to_workspace: Dict[str, str] = {}

    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        ws_manifest = ws_dir / "Cargo.toml"
        members = _parse_workspace_members(ws_manifest)
        if members is None:
            continue
        manifest_rel = f"{ws_name}/Cargo.toml"
        manifest_to_workspace[manifest_rel] = ws_name
        ws_crates: Dict[str, WorkspaceCrateMeta] = {}

        for member in members:
            crate_dir = ws_dir / member
            crate_manifest = crate_dir / "Cargo.toml"
            if not crate_manifest.is_file():
                continue
            try:
                data = tomllib.loads(crate_manifest.read_text(encoding="utf-8"))
            except tomllib.TOMLDecodeError:
                continue

            pkg = data.get("package")
            pkg_dict = pkg if isinstance(pkg, dict) else {}
            pkg_name = (
                pkg_dict.get("name")
                if isinstance(pkg_dict.get("name"), str)
                else member
            )

            features: Set[str] = set()
            raw_features = data.get("features")
            if isinstance(raw_features, dict):
                for feat_name in raw_features:
                    if isinstance(feat_name, str):
                        features.add(feat_name)
            for dep_table_key in ("dependencies", "dev-dependencies", "build-dependencies"):
                dep_table = data.get(dep_table_key)
                if isinstance(dep_table, dict):
                    for dep_name, dep_spec in dep_table.items():
                        if isinstance(dep_spec, dict) and dep_spec.get("optional") is True:
                            features.add(dep_name)

            bins: Set[str] = set()
            raw_bins = data.get("bin")
            if isinstance(raw_bins, list):
                for entry in raw_bins:
                    if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                        bins.add(entry["name"])
            if pkg_dict.get("autobins", True) is not False:
                if (crate_dir / "src" / "main.rs").is_file():
                    bins.add(pkg_name)
                src_bin_dir = crate_dir / "src" / "bin"
                if src_bin_dir.is_dir():
                    for child in src_bin_dir.iterdir():
                        if child.is_file() and child.suffix == ".rs":
                            bins.add(child.stem)
                        elif child.is_dir() and (child / "main.rs").is_file():
                            bins.add(child.name)

            examples: Set[str] = set()
            raw_examples = data.get("example")
            if isinstance(raw_examples, list):
                for entry in raw_examples:
                    if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                        examples.add(entry["name"])
            if pkg_dict.get("autoexamples", True) is not False:
                ex_dir = crate_dir / "examples"
                if ex_dir.is_dir():
                    for child in ex_dir.iterdir():
                        if child.is_file() and child.suffix == ".rs":
                            examples.add(child.stem)
                        elif child.is_dir() and (child / "main.rs").is_file():
                            examples.add(child.name)

            meta = WorkspaceCrateMeta(
                workspace=ws_name,
                manifest_path=manifest_rel,
                package_name=pkg_name,
                member_dir=member,
                bins=frozenset(bins),
                examples=frozenset(examples),
                features=frozenset(features),
            )
            by_name[pkg_name] = meta
            by_name[member] = meta
            ws_crates[pkg_name] = meta
            ws_crates[member] = meta

        by_workspace[ws_name] = ws_crates

    return WorkspaceCargoCatalog(
        by_name=by_name,
        by_workspace=by_workspace,
        manifest_to_workspace=manifest_to_workspace,
    )


def _strip_shell_comment(line: str) -> str:
    """Strip an unquoted `# ...` shell comment from a command line."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _tokenize_shell_segment(segment: str) -> List[str]:
    """Tokenize a shell command segment safely using `shlex` with an unbalanced-quote fallback."""
    cleaned = segment.strip()
    if not cleaned:
        return []
    try:
        return shlex.split(cleaned)
    except ValueError:
        stripped = cleaned.strip("\"'")
        try:
            return shlex.split(stripped)
        except ValueError:
            return [tok.strip("\"'") for tok in stripped.split() if tok.strip("\"'")]


def _normalize_manifest_path(raw: str) -> str:
    norm = raw.strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _is_placeholder_arg(val: str) -> bool:
    return bool(CARGO_PLACEHOLDER_RE.match(val)) or "<" in val or ">" in val


def _extract_cargo_tokens(tokens: List[str]) -> Optional[List[str]]:
    """Return tokens starting after `cargo` (skipping leading env vars and wrappers), or None."""
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("(", "{", "!"):
            idx += 1
            continue
        if ENV_ASSIGN_TOKEN_RE.match(tok):
            idx += 1
            continue
        if tok in ("env", "time", "sudo"):
            idx += 1
            continue
        if tok == "taskset":
            idx += 1
            while idx < len(tokens) and (tokens[idx].startswith("-") or tokens[idx].isdigit() or "," in tokens[idx]):
                if tokens[idx] in ("-c", "-p"):
                    idx += 2
                else:
                    idx += 1
            continue
        if tok == "cargo":
            return tokens[idx + 1 :]
        return None
    return None


def _split_shell_commands(cmd_line: str) -> List[Tuple[str, str]]:
    """Split a shell command line into quote-aware command segments and subshell boundary tokens.

    Returns a list of `(kind, value)` tuples where `kind` is one of:
      - `"subshell_open"` (`"("`)
      - `"subshell_close"` (`")"`)
      - `"segment"` (command text between unquoted `&&`, `||`, `;`, `|`, or subshell boundaries)

    Respects single quotes, double quotes, backslash escapes, and non-subshell parenthesized
    constructs such as command substitution `$(...)`, process substitution `<(...)`/`>(...)`,
    and array assignments `arr=(...)`.
    """
    tokens: List[Tuple[str, str]] = []
    buf: List[str] = []
    in_single = False
    in_double = False
    escaped = False
    paren_depth = 0
    n = len(cmd_line)
    i = 0

    def _flush() -> None:
        seg = "".join(buf).strip()
        if seg:
            tokens.append(("segment", seg))
        buf.clear()

    while i < n:
        ch = cmd_line[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        if not in_single and not in_double:
            if paren_depth > 0:
                if ch == "(":
                    paren_depth += 1
                elif ch == ")":
                    paren_depth -= 1
                buf.append(ch)
                i += 1
                continue

            if ch == "(":
                prev = cmd_line[i - 1] if i > 0 else ""
                buf_stripped = "".join(buf).strip()
                if prev in ("$", "<", ">") or (buf_stripped and buf_stripped != "!"):
                    paren_depth += 1
                    buf.append(ch)
                    i += 1
                    continue
                _flush()
                tokens.append(("subshell_open", "("))
                i += 1
                continue

            if ch == ")":
                _flush()
                tokens.append(("subshell_close", ")"))
                i += 1
                continue

            if ch == ";":
                _flush()
                i += 1
                continue

            if ch == "&" and i + 1 < n and cmd_line[i + 1] == "&":
                _flush()
                i += 2
                continue

            if ch == "|":
                _flush()
                if i + 1 < n and cmd_line[i + 1] == "|":
                    i += 2
                else:
                    i += 1
                continue

        buf.append(ch)
        i += 1

    _flush()
    return tokens


def _validate_cargo_segment(
    segment: str,
    rel: pathlib.Path,
    line_no: int,
    cwd_ws: Optional[str],
    catalog: WorkspaceCargoCatalog,
    errors: List[str],
) -> Optional[str]:
    """Validate one command segment and return updated `cwd_ws` if it executes `cd`."""
    raw_seg = segment.strip()
    if not raw_seg:
        return cwd_ws
    tokens = _tokenize_shell_segment(raw_seg)
    if not tokens:
        return cwd_ws

    if tokens[0] == "cd" and len(tokens) >= 2:
        target = tokens[1].rstrip("/")
        while target.startswith("./"):
            target = target[2:]
        if target in catalog.by_workspace:
            return target
        return None

    cargo_args = _extract_cargo_tokens(tokens)
    if not cargo_args:
        return cwd_ws

    manifest_path_raw: Optional[str] = None
    packages: List[str] = []
    examples: List[str] = []
    bins: List[str] = []
    features: List[str] = []

    idx = 0
    while idx < len(cargo_args):
        tok = cargo_args[idx]
        if tok == "--":
            break
        if tok == "--manifest-path" and idx + 1 < len(cargo_args):
            manifest_path_raw = cargo_args[idx + 1]
            idx += 2
            continue
        if tok.startswith("--manifest-path="):
            manifest_path_raw = tok.split("=", 1)[1]
            idx += 1
            continue
        if tok in ("-p", "--package") and idx + 1 < len(cargo_args):
            packages.append(cargo_args[idx + 1])
            idx += 2
            continue
        if tok.startswith("--package="):
            packages.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if tok == "--example" and idx + 1 < len(cargo_args):
            examples.append(cargo_args[idx + 1])
            idx += 2
            continue
        if tok.startswith("--example="):
            examples.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if tok == "--bin" and idx + 1 < len(cargo_args):
            bins.append(cargo_args[idx + 1])
            idx += 2
            continue
        if tok.startswith("--bin="):
            bins.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if tok in ("-F", "--features") and idx + 1 < len(cargo_args):
            features.extend(f for f in re.split(r"[,\s]+", cargo_args[idx + 1]) if f)
            idx += 2
            continue
        if tok.startswith("--features="):
            features.extend(f for f in re.split(r"[,\s]+", tok.split("=", 1)[1]) if f)
            idx += 1
            continue
        idx += 1

    norm_manifest = _normalize_manifest_path(manifest_path_raw) if manifest_path_raw else None
    manifest_ws = catalog.manifest_to_workspace.get(norm_manifest) if norm_manifest else None
    real_packages = [p for p in packages if not _is_placeholder_arg(p)]
    known_packages = [p for p in real_packages if p in catalog.by_name]

    has_ws_flags = bool(real_packages or examples or bins or features)
    if manifest_ws is None and not known_packages and not (cwd_ws is not None and has_ws_flags):
        return cwd_ws

    # 1. Check manifest path presence and workspace consistency
    if manifest_ws is None:
        for pkg in known_packages:
            meta = catalog.by_name[pkg]
            if cwd_ws != meta.workspace:
                errors.append(
                    f"{rel}:{line_no}: cargo-command lint: workspace crate '{pkg}' requires "
                    f"'--manifest-path {meta.manifest_path}' when run from the repository root"
                )
    active_ws = manifest_ws or cwd_ws

    resolved_metas: List[WorkspaceCrateMeta] = []
    if real_packages:
        for pkg in real_packages:
            if active_ws is not None:
                ws_crates = catalog.by_workspace.get(active_ws, {})
                if pkg in ws_crates:
                    resolved_metas.append(ws_crates[pkg])
                elif pkg in catalog.by_name:
                    expected = catalog.by_name[pkg].manifest_path
                    errors.append(
                        f"{rel}:{line_no}: cargo-command lint: package '{pkg}' belongs to "
                        f"'{expected}', not '{active_ws}/Cargo.toml'"
                    )
                else:
                    errors.append(
                        f"{rel}:{line_no}: cargo-command lint: unknown workspace package '{pkg}' "
                        f"for '{active_ws}/Cargo.toml'"
                    )
            elif pkg in catalog.by_name:
                resolved_metas.append(catalog.by_name[pkg])
    elif active_ws is not None:
        resolved_metas = list(catalog.by_workspace.get(active_ws, {}).values())

    if resolved_metas:
        allowed_examples: Set[str] = set()
        allowed_bins: Set[str] = set()
        allowed_features: Set[str] = set()
        for meta in resolved_metas:
            allowed_examples.update(meta.examples)
            allowed_bins.update(meta.bins)
            allowed_features.update(meta.features)

        scope_label = ", ".join(sorted({m.package_name for m in resolved_metas})) if real_packages else f"{active_ws}/Cargo.toml"

        for ex_name in examples:
            if _is_placeholder_arg(ex_name):
                continue
            if ex_name not in allowed_examples:
                errors.append(
                    f"{rel}:{line_no}: cargo-command lint: unknown '--example {ex_name}' "
                    f"for {scope_label}"
                )

        for bin_name in bins:
            if _is_placeholder_arg(bin_name):
                continue
            if bin_name not in allowed_bins:
                errors.append(
                    f"{rel}:{line_no}: cargo-command lint: unknown '--bin {bin_name}' "
                    f"for {scope_label}"
                )

        for feat_name in features:
            if _is_placeholder_arg(feat_name) or "/" in feat_name or feat_name.startswith("dep:"):
                continue
            if feat_name not in allowed_features:
                errors.append(
                    f"{rel}:{line_no}: cargo-command lint: unknown '--features {feat_name}' "
                    f"for {scope_label}"
                )

    return cwd_ws


def _validate_cargo_command_line(
    cmd_line: str,
    rel: pathlib.Path,
    line_no: int,
    cwd_ws: Optional[str],
    catalog: WorkspaceCargoCatalog,
    errors: List[str],
) -> Optional[str]:
    """Split a shell command line into segments and validate each `cargo` invocation."""
    cleaned = _strip_shell_comment(cmd_line).strip()
    if not cleaned:
        return cwd_ws
    cur_ws = cwd_ws
    subshell_stack: List[Optional[str]] = []
    for kind, value in _split_shell_commands(cleaned):
        if kind == "subshell_open":
            subshell_stack.append(cur_ws)
        elif kind == "subshell_close":
            if subshell_stack:
                cur_ws = subshell_stack.pop()
        else:
            cur_ws = _validate_cargo_segment(value, rel, line_no, cur_ws, catalog, errors)
    return cur_ws


def verify_workspace_cargo_commands(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    catalog: WorkspaceCargoCatalog,
    errors: List[str],
) -> None:
    """Validate documented workspace `cargo` commands (`--manifest-path`, `-p`, `--example`, `--bin`, `--features`)."""
    if not catalog.by_name and not catalog.by_workspace:
        return
    if "cargo" not in text:
        return

    rel = file_path.relative_to(repo_root)
    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_is_shell = False
    cwd_ws: Optional[str] = None
    buf = ""
    buf_start_line = 0

    for line_no, raw_line in enumerate(lines, start=1):
        bq_stripped = BLOCKQUOTE_PREFIX_RE.sub("", raw_line)
        if in_fence:
            if _is_fence_close(bq_stripped, fence_char, fence_len):
                if fence_is_shell and buf:
                    _validate_cargo_command_line(buf, rel, buf_start_line, cwd_ws, catalog, errors)
                    buf = ""
                in_fence = False
                fence_char = ""
                fence_len = 0
                fence_is_shell = False
                cwd_ws = None
                continue
            if not fence_is_shell:
                continue
            stripped = bq_stripped.rstrip()
            if not buf:
                buf_start_line = line_no
            if stripped.endswith("\\"):
                buf += stripped[:-1] + " "
            else:
                buf += stripped
                cwd_ws = _validate_cargo_command_line(buf, rel, buf_start_line, cwd_ws, catalog, errors)
                buf = ""
            continue

        opened = _parse_fence_open(bq_stripped)
        if opened is not None:
            in_fence = True
            fence_char, fence_len, info = opened
            lang = info.strip().split()[0].lower() if info.strip() else ""
            fence_is_shell = lang not in NON_SHELL_FENCE_LANGS
            cwd_ws = None
            buf = ""
            continue

        for m in INLINE_CODE_RE.finditer(raw_line):
            span = m.group(0).strip("`")
            if "cargo" in span:
                _validate_cargo_command_line(span, rel, line_no, None, catalog, errors)


def _extract_lint_level(lint_entry: object) -> Optional[str]:
    """Return the lint level string from a Cargo `[workspace.lints.*]` entry."""
    if isinstance(lint_entry, str):
        return lint_entry
    if isinstance(lint_entry, dict):
        level = lint_entry.get("level")
        if isinstance(level, str):
            return level
    return None


def _dep_enables_zeroize(
    dep_spec: object,
    ws_deps: Dict[str, object],
    crate_name: str,
) -> bool:
    """Return True if a Cargo dependency specification enables the `zeroize` feature."""
    if not isinstance(dep_spec, dict):
        return False
    features = dep_spec.get("features")
    if isinstance(features, list) and "zeroize" in features:
        return True
    if dep_spec.get("workspace") is True:
        ws_spec = ws_deps.get(crate_name)
        if isinstance(ws_spec, dict):
            ws_features = ws_spec.get("features")
            if isinstance(ws_features, list) and "zeroize" in ws_features:
                return True
    return False


def verify_workspace_manifest_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Rust 2024 edition, rust-version 1.100.1, resolver 3, workspace lint inheritance, crypto zeroize features, and Level 12 Docker pins."""
    checked_manifests: Set[pathlib.Path] = set()
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        manifest = ws_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        checked_manifests.add(manifest.resolve())
        manifest_rel = f"{ws_name}/Cargo.toml"
        try:
            data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"{manifest_rel}: manifest-hygiene lint: invalid TOML: {exc}")
            continue

        ws_table = data.get("workspace")
        if not isinstance(ws_table, dict):
            errors.append(f"{manifest_rel}: manifest-hygiene lint: missing [workspace] table")
            continue

        resolver = ws_table.get("resolver")
        if resolver != REQUIRED_WORKSPACE_RESOLVER:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace] resolver must be "
                f"'{REQUIRED_WORKSPACE_RESOLVER}', found {resolver!r}"
            )

        ws_pkg = ws_table.get("package")
        ws_edition = ws_pkg.get("edition") if isinstance(ws_pkg, dict) else None
        if ws_edition != REQUIRED_WORKSPACE_EDITION:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.package] edition must be "
                f"'{REQUIRED_WORKSPACE_EDITION}', found {ws_edition!r}"
            )

        ws_rust_version = ws_pkg.get("rust-version") if isinstance(ws_pkg, dict) else None
        if ws_rust_version != REQUIRED_WORKSPACE_RUST_VERSION:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.package] rust-version must be "
                f"'{REQUIRED_WORKSPACE_RUST_VERSION}', found {ws_rust_version!r}"
            )

        ws_lints = ws_table.get("lints")
        ws_rust_lints = ws_lints.get("rust") if isinstance(ws_lints, dict) else None
        unsafe_op_level = (
            _extract_lint_level(ws_rust_lints.get("unsafe_op_in_unsafe_fn"))
            if isinstance(ws_rust_lints, dict)
            else None
        )
        if unsafe_op_level not in ALLOWED_UNSAFE_OP_LINT_LEVELS:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.lints.rust] must set "
                f"unsafe_op_in_unsafe_fn to one of {sorted(ALLOWED_UNSAFE_OP_LINT_LEVELS)}, "
                f"found {unsafe_op_level!r}"
            )

        ws_clippy_lints = ws_lints.get("clippy") if isinstance(ws_lints, dict) else None
        undocumented_unsafe_level = (
            _extract_lint_level(ws_clippy_lints.get("undocumented_unsafe_blocks"))
            if isinstance(ws_clippy_lints, dict)
            else None
        )
        if undocumented_unsafe_level not in ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.lints.clippy] must set "
                f"undocumented_unsafe_blocks to one of "
                f"{sorted(ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS)}, "
                f"found {undocumented_unsafe_level!r}"
            )

        ws_deps_raw = ws_table.get("dependencies")
        ws_deps: Dict[str, object] = ws_deps_raw if isinstance(ws_deps_raw, dict) else {}

        members = ws_table.get("members")
        if not isinstance(members, list):
            continue
        for member in members:
            if not isinstance(member, str):
                continue
            member_manifest = ws_dir / member / "Cargo.toml"
            if not member_manifest.is_file():
                continue
            checked_manifests.add(member_manifest.resolve())
            member_rel = f"{ws_name}/{member}/Cargo.toml"
            try:
                mdata = tomllib.loads(member_manifest.read_text(encoding="utf-8"))
            except tomllib.TOMLDecodeError as exc:
                errors.append(f"{member_rel}: manifest-hygiene lint: invalid TOML: {exc}")
                continue

            mpkg = mdata.get("package")
            medition = mpkg.get("edition") if isinstance(mpkg, dict) else None
            valid_edition = medition == REQUIRED_WORKSPACE_EDITION or (
                isinstance(medition, dict) and medition.get("workspace") is True
            )
            if not valid_edition:
                errors.append(
                    f"{member_rel}: manifest-hygiene lint: [package] edition must inherit "
                    f"workspace or be '{REQUIRED_WORKSPACE_EDITION}', found {medition!r}"
                )

            mrust_version = mpkg.get("rust-version") if isinstance(mpkg, dict) else None
            valid_rust_version = mrust_version == REQUIRED_WORKSPACE_RUST_VERSION or (
                isinstance(mrust_version, dict) and mrust_version.get("workspace") is True
            )
            if not valid_rust_version:
                errors.append(
                    f"{member_rel}: manifest-hygiene lint: [package] rust-version must inherit "
                    f"workspace or be '{REQUIRED_WORKSPACE_RUST_VERSION}', found {mrust_version!r}"
                )

            mlints = mdata.get("lints")
            if not (isinstance(mlints, dict) and mlints.get("workspace") is True):
                errors.append(
                    f"{member_rel}: manifest-hygiene lint: missing '[lints] workspace = true' inheritance"
                )

            for dep_section in ("dependencies", "dev-dependencies"):
                deps = mdata.get(dep_section)
                if not isinstance(deps, dict):
                    continue
                for crypto_crate in ZEROIZE_REQUIRED_CRYPTO_CRATES:
                    if crypto_crate in deps and not _dep_enables_zeroize(
                        deps[crypto_crate], ws_deps, crypto_crate
                    ):
                        errors.append(
                            f"{member_rel}: manifest-hygiene lint: [{dep_section}] '{crypto_crate}' "
                            "must enable the 'zeroize' feature (directly or via [workspace.dependencies])"
                        )

    # Also enforce Rust 2024 on any standalone Cargo.toml outside the checked workspaces.
    for extra_manifest in sorted(repo_root.rglob("Cargo.toml")):
        if any(part in (".git", "target") for part in extra_manifest.parts):
            continue
        if extra_manifest.resolve() in checked_manifests:
            continue
        extra_rel = extra_manifest.relative_to(repo_root).as_posix()
        try:
            edata = tomllib.loads(extra_manifest.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"{extra_rel}: manifest-hygiene lint: invalid TOML: {exc}")
            continue
        epkg = edata.get("package")
        if isinstance(epkg, dict):
            eedition = epkg.get("edition")
            valid_extra_edition = eedition == REQUIRED_WORKSPACE_EDITION or (
                isinstance(eedition, dict) and eedition.get("workspace") is True
            )
            if not valid_extra_edition:
                errors.append(
                    f"{extra_rel}: manifest-hygiene lint: [package] edition must be "
                    f"'{REQUIRED_WORKSPACE_EDITION}' (or inherit workspace), found {eedition!r}"
                )

    # Level 12 Docker image pin hygiene
    l12_dir = repo_root / "examples" / "level-12-verification"
    l12_readme = l12_dir / "README.md"
    l12_script = l12_dir / "verify_formal.sh"
    pinned_tags_by_file: Dict[str, Set[str]] = {}
    for fpath in (l12_readme, l12_script):
        if not fpath.is_file():
            continue
        rel = fpath.relative_to(repo_root).as_posix()
        text = fpath.read_text(encoding="utf-8")
        matches = list(RUST_BOOKWORM_IMAGE_RE.finditer(text))
        if not matches:
            errors.append(
                f"{rel}: manifest-hygiene lint: missing pinned 'rust:<major>.<minor>-bookworm' "
                "Docker image tag"
            )
            continue
        tags: Set[str] = set()
        for m in matches:
            ver = (int(m.group(1)), int(m.group(2)))
            tag = m.group(0)
            tags.add(tag)
            if ver < MIN_LEVEL12_DOCKER_RUST_VERSION:
                errors.append(
                    f"{rel}: manifest-hygiene lint: stale Docker image pin '{tag}' "
                    f"(minimum supported is rust:{MIN_LEVEL12_DOCKER_RUST_VERSION[0]}."
                    f"{MIN_LEVEL12_DOCKER_RUST_VERSION[1]}-bookworm)"
                )
        pinned_tags_by_file[rel] = tags
        if fpath == l12_script and not RUST_DOCKER_IMAGE_OVERRIDE_RE.search(text):
            errors.append(
                f"{rel}: manifest-hygiene lint: verify_formal.sh must support optional "
                'RUST_DOCKER_IMAGE override (e.g. RUST_DOCKER_IMAGE="${RUST_DOCKER_IMAGE:-rust:1.100-bookworm}")'
            )

    if len(pinned_tags_by_file) == 2:
        tag_sets = list(pinned_tags_by_file.values())
        if tag_sets[0] != tag_sets[1]:
            errors.append(
                "examples/level-12-verification: manifest-hygiene lint: Docker image pin mismatch "
                f"between README.md ({sorted(tag_sets[0])}) and verify_formal.sh ({sorted(tag_sets[1])})"
            )


_SAFETY_WORD_RE = re.compile(r"\bSAFETY:")


def _span_containing_pos(
    spans: Sequence[Tuple[int, int]],
    ends: Sequence[int],
    pos: int,
) -> Optional[Tuple[int, int]]:
    """Return the `(start, end)` span containing `pos` (start <= pos < end), or None."""
    idx = bisect.bisect_right(ends, pos)
    if idx < len(spans):
        s, e = spans[idx]
        if s <= pos < e:
            return (s, e)
    return None


def _comment_containing_pos(
    comments: Sequence[RustCommentSpan],
    comment_ends: Sequence[int],
    pos: int,
) -> Optional[RustCommentSpan]:
    """Return the `RustCommentSpan` containing `pos` (start <= pos < end), or None."""
    idx = bisect.bisect_right(comment_ends, pos)
    if idx < len(comments):
        c = comments[idx]
        if c.start <= pos < c.end:
            return c
    return None


def _has_preceding_safety_comment(
    lex: RustLexResult,
    line_no: int,
    col: int,
) -> bool:
    """Return True if an `unsafe {` block at 1-based `line_no` / 0-based `col` has a preceding authentic `SAFETY:` comment.

    Inspects ONLY authentic comment spans from `_scan_rust2024_source` (never string literals),
    accepting same-line `/* SAFETY: ... */` comments, preceding-line `// SAFETY:` / `/* SAFETY: ... */`
    comments, and intervening `#[...]` attributes, while rejecting string-literal decoys (normal,
    raw, byte, C-string, and multiline).
    """
    if line_no < 1 or line_no > len(lex.line_ranges):
        return False

    cur_line_start, cur_line_end = lex.line_ranges[line_no - 1]
    unsafe_pos = min(cur_line_start + col, cur_line_end)

    auth_comments = [c for c in lex.comment_spans if not c.in_attr]
    comment_ends = [c.end for c in auth_comments]
    attr_spans = lex.attr_spans
    attr_ends = [e for _, e in attr_spans]
    lit_spans = lex.literal_spans
    lit_ends = [e for _, e in lit_spans]

    def _is_inside_attr(start: int, end: int) -> bool:
        idx = bisect.bisect_right(attr_ends, start)
        if idx < len(attr_spans):
            as_, ae = attr_spans[idx]
            return as_ <= start and end <= ae
        return False

    def _slice_has_literal_outside_attrs(a: int, b: int) -> bool:
        idx = bisect.bisect_right(lit_ends, a)
        while idx < len(lit_spans):
            ls, le = lit_spans[idx]
            if ls >= b:
                break
            if not _is_inside_attr(ls, le):
                return True
            idx += 1
        return False

    def _slice_has_code_outside_attrs(a: int, b: int) -> bool:
        # Check masked_code[a:b] excluding any sub-ranges covered by attr_spans.
        cur = a
        idx = bisect.bisect_right(attr_ends, a)
        while idx < len(attr_spans) and cur < b:
            as_, ae = attr_spans[idx]
            if as_ >= b:
                break
            if as_ > cur and lex.masked_code[cur:as_].strip():
                return True
            cur = max(cur, min(ae, b))
            idx += 1
        return cur < b and bool(lex.masked_code[cur:b].strip())

    def _slice_has_attr(a: int, b: int) -> bool:
        idx = bisect.bisect_right(attr_ends, a)
        return idx < len(attr_spans) and attr_spans[idx][0] < b

    # 1) Same-line authentic comment immediately preceding `unsafe` (e.g. `/* SAFETY: ... */ unsafe { ... }`).
    pos = unsafe_pos
    while pos > cur_line_start:
        if lex.source[pos - 1].isspace():
            pos -= 1
            continue
        attr = _span_containing_pos(attr_spans, attr_ends, pos - 1)
        if attr is not None:
            pos = max(cur_line_start, attr[0])
            continue
        cspan = _comment_containing_pos(auth_comments, comment_ends, pos - 1)
        if cspan is not None:
            if _SAFETY_WORD_RE.search(cspan.text):
                return True
            pos = max(cur_line_start, cspan.start)
            continue
        # Hit Code or Literal before `unsafe` on the same line.
        # Only allow falling through to preceding lines for a clean expression-opening
        # prefix (e.g. `let x =`, `return`, `Ok(`, `assert_eq!(`) with no literals,
        # prior statements (`;`), closed blocks (`}`), or earlier `unsafe` on the same line.
        if _slice_has_literal_outside_attrs(cur_line_start, pos):
            return False
        prefix_code = lex.masked_code[cur_line_start:pos].strip()
        if prefix_code:
            if ";" in prefix_code or "}" in prefix_code or re.search(r"\bunsafe\b", prefix_code):
                return False
            is_clean_opening = (
                prefix_code.endswith(("(", "[", "{", "|", "=>"))
                or (
                    prefix_code.endswith("=")
                    and not prefix_code.endswith(("==", "!=", "<=", ">="))
                )
                or bool(re.search(r"\b(?:return|else)\s*$", prefix_code))
            )
            if not is_clean_opening:
                return False
        break

    # 2) Contiguous preceding lines: allow only authentic comments, `#[...]` attributes,
    #    or a single pure assignment line ending with `=` immediately before `unsafe`.
    idx = line_no - 2
    while idx >= 0:
        line_start, line_end = lex.line_ranges[idx]
        if line_start == line_end or lex.source[line_start:line_end].isspace():
            return False

        if _slice_has_literal_outside_attrs(line_start, line_end):
            return False

        if _slice_has_code_outside_attrs(line_start, line_end):
            masked_s = lex.masked_code[line_start:line_end].strip()
            if (
                idx == line_no - 2
                and masked_s.endswith("=")
                and not masked_s.endswith(("==", "!=", "<=", ">="))
            ):
                # Check authentic comments on this assignment line itself before advancing upward
                # (e.g. `let val = // SAFETY: ...` or `let val = /* SAFETY: ... */`).
                c_idx = bisect.bisect_right(comment_ends, line_start)
                while c_idx < len(auth_comments):
                    cspan = auth_comments[c_idx]
                    if cspan.start >= line_end:
                        break
                    if _SAFETY_WORD_RE.search(cspan.text):
                        return True
                    c_idx += 1
                idx -= 1
                continue
            return False

        saw_comment_or_attr = _slice_has_attr(line_start, line_end)
        c_idx = bisect.bisect_right(comment_ends, line_start)
        while c_idx < len(auth_comments):
            cspan = auth_comments[c_idx]
            if cspan.start >= line_end:
                break
            saw_comment_or_attr = True
            if _SAFETY_WORD_RE.search(cspan.text):
                return True
            c_idx += 1

        if not saw_comment_or_attr:
            return False
        idx -= 1

    return False


def verify_unsafe_code_governance(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Cfg-agnostic static unsafe-code governance audit across `examples/` and `exercises/`.

    1. Every pure-safe crate root (`src/lib.rs`, `src/main.rs`, `src/bin/*.rs`) outside
       `ALLOWED_UNSAFE_CRATES` must declare `#![forbid(unsafe_code)]`.
    2. Every `unsafe { ... }` block across `examples/` and `exercises/` (excluding
       intentional negative-test `drills/` fixtures) must have a preceding `// SAFETY:`
       comment, regardless of `#[cfg(...)]` target or feature gating.
    """
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue

        members = _parse_workspace_members(ws_dir / "Cargo.toml")
        if members:
            crate_dirs = [ws_dir / m for m in members if (ws_dir / m).is_dir()]
        else:
            crate_dirs = [
                d
                for d in sorted(ws_dir.iterdir())
                if d.is_dir()
                and d.name not in ("target", ".git")
                and (d / "Cargo.toml").is_file()
            ]

        for crate_dir in crate_dirs:
            crate_rel = crate_dir.relative_to(repo_root).as_posix()
            if crate_rel in ALLOWED_UNSAFE_CRATES:
                continue
            src_dir = crate_dir / "src"
            root_files: List[pathlib.Path] = []
            for candidate in (src_dir / "lib.rs", src_dir / "main.rs"):
                if candidate.is_file():
                    root_files.append(candidate)
            bin_dir = src_dir / "bin"
            if bin_dir.is_dir():
                root_files.extend(sorted(bin_dir.glob("*.rs")))

            for root_file in root_files:
                raw_root = root_file.read_text(encoding="utf-8")
                masked_root = _mask_rust_strings_and_comments(raw_root)
                if not FORBID_UNSAFE_CODE_RE.search(masked_root):
                    root_rel = root_file.relative_to(repo_root).as_posix()
                    errors.append(
                        f"{root_rel}: unsafe-governance lint: pure-safe crate root must declare "
                        "'#![forbid(unsafe_code)]'"
                    )

        for rs_file in sorted(ws_dir.rglob("*.rs")):
            rel_path = rs_file.relative_to(repo_root)
            if any(part in (".git", "target", "drills") for part in rel_path.parts):
                continue
            raw = rs_file.read_text(encoding="utf-8")
            lex = _scan_rust2024_source(raw)
            masked = lex.masked_code
            if "unsafe" not in masked:
                continue
            for match in UNSAFE_BLOCK_RE.finditer(masked):
                line_no = raw.count("\n", 0, match.start()) + 1
                col = match.start() - (raw.rfind("\n", 0, match.start()) + 1)
                if not _has_preceding_safety_comment(lex, line_no, col):
                    errors.append(
                        f"{rel_path.as_posix()}:{line_no}: unsafe-governance lint: "
                        "unsafe block is missing a preceding '// SAFETY:' comment"
                    )


_LESSON_INLINE_UNCODED_MARKER_RE = re.compile(
    r"^//\s*verify:\s*uncoded-compile-fail\b",
    re.IGNORECASE,
)


def _has_lesson_uncoded_compile_fail_marker(
    text_lines: Sequence[str],
    block: CodeBlock,
) -> bool:
    """Return True if a lesson `compile_fail` block is explicitly exempted from E#### pinning."""
    # 1) HTML or plain `verify: uncoded-compile-fail` marker immediately above the opening fence.
    prev_idx = block.line_no - 2
    while prev_idx >= 0 and not text_lines[prev_idx].strip():
        prev_idx -= 1
    if prev_idx >= 0 and UNCODED_COMPILE_FAIL_MARKER_RE.fullmatch(text_lines[prev_idx].strip()):
        return True
    # 2) Leading `// verify: uncoded-compile-fail` comment inside the block body.
    first_nonempty = next((ln.strip() for ln in block.body.splitlines() if ln.strip()), "")
    return bool(_LESSON_INLINE_UNCODED_MARKER_RE.match(first_nonempty))


def verify_lesson_code_block_governance(
    md_file: pathlib.Path,
    text: str,
    rust_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce lesson Rust code block governance across all lessons:
    1. Every `rust,ignore` fence must carry an approved skip-reason tag from
       `SKIP_COMMENT_PREFIXES` on its first non-empty line.
    2. Every compiled positive Rust block containing `unsafe {` (detected via
       `_scan_rust2024_source`, ignoring comments/strings) must have a preceding
       `// SAFETY:` comment above each `unsafe {` block.
    3. Every `compile_fail` fence must pin an explicit `E####` error code unless
       exempted by an explicit `verify: uncoded-compile-fail` marker.
    """
    rel = md_file.relative_to(repo_root).as_posix()
    text_lines = text.splitlines()

    for block in rust_blocks:
        tokens = block.info_tokens
        if not tokens or tokens[0] != "rust":
            continue

        if "ignore" in tokens:
            first_nonempty = next(
                (line.strip() for line in block.body.splitlines() if line.strip()),
                "",
            )
            if not any(first_nonempty.startswith(prefix) for prefix in SKIP_COMMENT_PREFIXES):
                allowed = ", ".join(SKIP_COMMENT_PREFIXES)
                errors.append(
                    f"{rel}:{block.line_no}: lesson-governance lint: untagged `rust,ignore` "
                    f"fence must start with an approved skip-reason tag ({allowed})"
                )
            continue

        skip_reason = should_skip_block(block)
        expectation, _ = classify_block(block)
        if skip_reason is not None:
            first_nonempty = next(
                (line.strip() for line in block.body.splitlines() if line.strip()),
                "",
            )
            if first_nonempty.startswith("// [no_std:") and expectation in (
                "positive",
                "positive_norun",
            ):
                lex = _scan_rust2024_source(block.body)
                masked = lex.masked_code
                if "unsafe" in masked:
                    for match in UNSAFE_BLOCK_RE.finditer(masked):
                        inner_line = block.body.count("\n", 0, match.start()) + 1
                        col = match.start() - (block.body.rfind("\n", 0, match.start()) + 1)
                        if not _has_preceding_safety_comment(lex, inner_line, col):
                            errors.append(
                                f"{rel}:{block.line_no} (block line {inner_line}): "
                                "lesson-governance lint: conceptual `no_std` positive Rust block "
                                "contains `unsafe {` without a preceding '// SAFETY:' comment"
                            )
            continue

        if expectation in ("positive", "positive_norun"):
            lex = _scan_rust2024_source(block.body)
            masked = lex.masked_code
            if "unsafe" in masked:
                for match in UNSAFE_BLOCK_RE.finditer(masked):
                    inner_line = block.body.count("\n", 0, match.start()) + 1
                    col = match.start() - (block.body.rfind("\n", 0, match.start()) + 1)
                    if not _has_preceding_safety_comment(lex, inner_line, col):
                        errors.append(
                            f"{rel}:{block.line_no} (block line {inner_line}): "
                            "lesson-governance lint: compiled positive Rust block contains "
                            "`unsafe {` without a preceding '// SAFETY:' comment"
                        )

        if expectation == "compile_fail":
            expected_codes = extract_block_expected_error_codes(block)
            if not expected_codes and not _has_lesson_uncoded_compile_fail_marker(
                text_lines, block
            ):
                errors.append(
                    f"{rel}:{block.line_no}: lesson-governance lint: `compile_fail` block "
                    "must pin an explicit E#### error code (e.g. ```rust,compile_fail,E0308) "
                    "or declare `<!-- verify: uncoded-compile-fail -->` immediately above the fence"
                )


_FORBIDDEN_SECRET_DERIVES: frozenset[str] = frozenset(
    {"Debug", "PartialEq", "Eq", "Clone", "Copy"}
)
_BORROWED_SECRET_FORBIDDEN_DERIVES: frozenset[str] = frozenset(
    {"Debug", "PartialEq", "Eq"}
)
_REDACTED_SECRET_WRAPPERS: frozenset[str] = frozenset(
    {
        "Secret",
        "SecretKeyBytes",
        "SecretBuffer",
        "MinLenSecret",
        "SecretString",
        "CtDigest32",
        "Zeroizing",
        "SecretBox",
        "SecretSlice",
        "BlindedKey",
        "KeyBlinder",
    }
)
_PUB_VERIFIER_TRAIT_RE = re.compile(
    r"\bpub\s+trait\s+([A-Za-z_][A-Za-z0-9_]*Verifier)\b"
)
_IMPL_VERIFIER_FOR_RE = re.compile(
    r"\bimpl\s*(?:<[^>]*>\s*)?(?:[A-Za-z_]\w*::)*([A-Za-z_][A-Za-z0-9_]*Verifier)\b"
    r"(?:\s*<[^>]*>)?\s+for\s+(?:[A-Za-z_]\w*::)*([A-Z][A-Za-z0-9_]*)\b"
)
_DERIVE_CALL_RE = re.compile(r"\bderive\s*\(([^)]*)\)")
_STRUCT_DECL_WITH_ATTRS_RE = re.compile(
    r"((?:#\[[^\]]*\]\s*)+)(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z][A-Za-z0-9_]*)\b"
)
_RAW_SECRET_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "secret",
        "secret_key",
        "private_key",
        "signing_key",
        "hmac_key",
        "mac_key",
        "master_key",
        "session_secret",
        "password",
        "passwd",
        "passphrase",
        "pepper",
        "shared_secret",
        "bearer_token",
        "raw_secret",
        "key_bytes",
        "secret_bytes",
        "expected_password",
        "expected_otp",
        "expected_mac",
        "api_secret",
        "token_secret",
        "signing_secret",
    }
)
_SECRET_TUPLE_STRUCT_RE = re.compile(
    r"(?:^Secret|Secret$|SecretKey$|PrivateKey$|SigningKey$|MasterKey$|HmacKey$|"
    r"Password$|Passphrase$|Pepper$|Verifier$)"
)
_NON_SECRET_STRUCT_SUFFIXES: Tuple[str, ...] = (
    "PublicKey",
    "Error",
    "Scope",
    "Policy",
    "ParamSizes",
    "AuditFinding",
    "Verified",
    "ReplayGuard",
)
_OWNED_RAW_SECRET_TYPE_RE = re.compile(
    r"^(?:\[\s*u8\s*;\s*[^\]]+\]|(?:std::vec::|alloc::vec::)?Vec\s*<\s*u8\s*>|"
    r"(?:std::string::|alloc::string::)?String|"
    r"(?:std::boxed::|alloc::boxed::)?Box\s*<\s*(?:\[\s*u8\s*\]|str)\s*>)$"
)
_BORROWED_RAW_SECRET_TYPE_RE = re.compile(
    r"^&\s*(?:'[A-Za-z_]\w*\s+)?(?:mut\s+)?(?:str|\[\s*u8\s*\])$"
)


def _extract_derive_traits(attrs_text: str) -> Set[str]:
    """Extract unqualified trait names from `#[derive(...)]` and `#[cfg_attr(..., derive(...))]`."""
    traits: Set[str] = set()
    for m in _DERIVE_CALL_RE.finditer(attrs_text):
        for tok in m.group(1).split(","):
            name = tok.strip().split("::")[-1]
            if name:
                traits.add(name)
    return traits


def _type_is_redacted_or_phantom(ftype: str) -> bool:
    """Return True if a Rust field type is `PhantomData` or wrapped in a redacted secret wrapper."""
    if re.search(r"\bPhantomData\b", ftype):
        return True
    return any(re.search(rf"\b{w}\b", ftype) for w in _REDACTED_SECRET_WRAPPERS)


def _normalize_rust_type(ftype: str) -> str:
    return re.sub(r"\s+", " ", ftype).strip()


def _parse_struct_after_name(
    masked: str, name_end: int
) -> Optional[Tuple[str, str]]:
    """From `name_end` after `struct Name`, skip optional generics/`where` and return `(kind, body)`."""
    n = len(masked)
    pos = name_end
    while pos < n and masked[pos].isspace():
        pos += 1
    if pos < n and masked[pos] == "<":
        close_angle = find_balanced_angle_end(masked, pos)
        if close_angle is None:
            return None
        pos = close_angle + 1
        while pos < n and masked[pos].isspace():
            pos += 1
    if pos < n and masked[pos] == "(":
        depth = 1
        cur = pos + 1
        while cur < n and depth > 0:
            if masked[cur] == "(":
                depth += 1
            elif masked[cur] == ")":
                depth -= 1
            cur += 1
        if depth != 0:
            return None
        return "(", masked[pos + 1 : cur - 1]
    if pos < n and re.match(r"where\b", masked[pos:]):
        brace_idx = masked.find("{", pos)
        semi_idx = masked.find(";", pos)
        if brace_idx == -1 or (semi_idx != -1 and semi_idx < brace_idx):
            return None
        pos = brace_idx
    if pos < n and masked[pos] == "{":
        close_brace = _find_matching_brace(masked, pos)
        if close_brace is None:
            return None
        return "{", masked[pos + 1 : close_brace]
    return None


def _mask_cfg_test_items(masked: str) -> str:
    """Replace `#[cfg(test)]` modules (via `_collect_cfg_test_spans`) and item-level
    `#[cfg(test)]` declarations with spaces while preserving newlines for exact line numbers."""
    chars = list(masked)
    n = len(chars)

    def _blank_span(start: int, end: int) -> None:
        for idx in range(max(0, start), min(n, end)):
            if chars[idx] != "\n":
                chars[idx] = " "

    # 1) Mask `#[cfg(test)] mod ... { ... }` modules using `_collect_cfg_test_spans`.
    for brace_start, brace_end in _collect_cfg_test_spans(masked):
        _blank_span(brace_start, brace_end)
    for mod_match in _CFG_TEST_MOD_START_RE.finditer(masked):
        _blank_span(mod_match.start(), mod_match.end())

    # 2) Mask remaining item-level `#[cfg(test)]` items (e.g. `use`, `fn`, `struct`, `trait`, `impl`).
    intermediate = "".join(chars)
    cfg_test_attr_re = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
    for m in cfg_test_attr_re.finditer(intermediate):
        pos = m.end()
        # Skip whitespace and any stacked attributes `#[...]` on the same item.
        while pos < n:
            while pos < n and intermediate[pos].isspace():
                pos += 1
            if pos + 1 < n and intermediate[pos] == "#" and intermediate[pos + 1] == "[":
                after_attr = _skip_balanced(intermediate, pos + 1, "[", "]")
                if after_attr == -1:
                    break
                pos = after_attr
                continue
            break

        # Scan forward at top level to find the item's terminating `;` or `{ ... }` body.
        depth_paren = depth_bracket = depth_angle = 0
        item_end = pos
        i = pos
        while i < n:
            ch = intermediate[i]
            if ch == "(":
                depth_paren += 1
            elif ch == ")" and depth_paren > 0:
                depth_paren -= 1
            elif ch == "[":
                depth_bracket += 1
            elif ch == "]" and depth_bracket > 0:
                depth_bracket -= 1
            elif depth_paren == 0 and depth_bracket == 0:
                if ch == "<":
                    depth_angle += 1
                elif ch == ">":
                    if i > 0 and intermediate[i - 1] in ("-", "="):
                        pass
                    elif depth_angle > 0:
                        depth_angle -= 1
                elif depth_angle == 0:
                    if ch == ";":
                        item_end = i + 1
                        break
                    if ch == "{":
                        close_brace = _skip_balanced(intermediate, i, "{", "}")
                        item_end = close_brace if close_brace != -1 else n
                        break
            i += 1
        _blank_span(m.start(), item_end)

    return "".join(chars)


def verify_verifier_sealing_and_secret_derives(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Cross-level verifier sealing and secret-derive hygiene audit across `examples/` and `exercises/`:
    1. Every public `*Verifier` trait must be sealed via a `private::Sealed` or `sealed::Sealed`
       supertrait (prevents external crates from forging verifier implementations).
    2. Structs implementing `*Verifier` traits or holding raw (non-redacted) secret material must
       not derive `Debug`, `PartialEq`, `Eq`, `Clone`, or `Copy` (except explicitly redacted
       wrappers such as `MinLenSecret`/`SecretKeyBytes`/`Zeroizing` and borrowed view `Clone`/`Copy`).
    """
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        for rs_file in sorted(ws_dir.rglob("*.rs")):
            rel_in_ws = rs_file.relative_to(ws_dir)
            if any(
                part in ("target", ".git", "drills", "tests", "benches", "examples")
                for part in rel_in_ws.parts
            ):
                continue
            rel_path = rs_file.relative_to(repo_root).as_posix()
            raw = rs_file.read_text(encoding="utf-8")
            masked = _scan_rust2024_source(raw).masked_code

            # Mask `#[cfg(test)]` modules and item-level test declarations while preserving
            # newlines so production items after top-level `#[cfg(test)]` are 100% scanned.
            prod_masked = _mask_cfg_test_items(masked)

            # 1) Public `*Verifier` traits must be sealed via `private::Sealed` or `sealed::Sealed`.
            for m in _PUB_VERIFIER_TRAIT_RE.finditer(prod_masked):
                trait_name = m.group(1)
                pos = m.end()
                n = len(prod_masked)
                while pos < n and prod_masked[pos].isspace():
                    pos += 1
                if pos < n and prod_masked[pos] == "<":
                    close_angle = find_balanced_angle_end(prod_masked, pos)
                    if close_angle is not None:
                        pos = close_angle + 1
                brace_idx = prod_masked.find("{", pos)
                if brace_idx == -1:
                    continue
                header_tail = prod_masked[pos:brace_idx]
                is_sealed = bool(
                    re.search(r"\b(?:private|sealed)::Sealed\b", header_tail)
                )
                if not is_sealed:
                    line_no = raw.count("\n", 0, m.start()) + 1
                    errors.append(
                        f"{rel_path}:{line_no}: verifier-sealing lint: public trait "
                        f"`pub trait {trait_name}` must be sealed via a `private::Sealed` "
                        "or `sealed::Sealed` supertrait"
                    )

            # 2) Collect structs that implement any `*Verifier` trait in this file.
            verifier_impl_structs: Set[str] = {
                m.group(2) for m in _IMPL_VERIFIER_FOR_RE.finditer(prod_masked)
            }

            # 3) Inspect derived traits on verifier structs and secret-holding structs.
            for m in _STRUCT_DECL_WITH_ATTRS_RE.finditer(prod_masked):
                attrs_text = m.group(1)
                struct_name = m.group(2)
                derived = _extract_derive_traits(attrs_text)
                if not derived:
                    continue

                line_no = raw.count("\n", 0, m.start(2)) + 1

                # Case A: Struct implements a `*Verifier` trait -> forbid all 5 derives.
                if struct_name in verifier_impl_structs:
                    bad = sorted(derived & _FORBIDDEN_SECRET_DERIVES)
                    if bad:
                        errors.append(
                            f"{rel_path}:{line_no}: secret-derive lint: verifier struct "
                            f"`{struct_name}` must not derive {', '.join(bad)}"
                        )
                    continue

                parsed_body = _parse_struct_after_name(prod_masked, m.end())
                if parsed_body is None:
                    continue
                kind, body = parsed_body

                if kind == "{":
                    bad_owned: Set[str] = set()
                    bad_borrowed: Set[str] = set()
                    for raw_field in split_rust_top_level_commas(body):
                        field = raw_field.strip()
                        if ":" not in field:
                            continue
                        lhs, rhs = field.split(":", 1)
                        # Strip field attributes like `#[zeroize(skip)]`
                        lhs_clean = re.sub(r"#\[[^\]]*\]", " ", lhs).strip()
                        tokens = lhs_clean.split()
                        if not tokens:
                            continue
                        fname = tokens[-1].lower()
                        ftype = _normalize_rust_type(rhs)
                        if fname not in _RAW_SECRET_FIELD_NAMES:
                            continue
                        if _type_is_redacted_or_phantom(ftype):
                            continue
                        if _OWNED_RAW_SECRET_TYPE_RE.match(ftype):
                            bad_owned.update(derived & _FORBIDDEN_SECRET_DERIVES)
                        elif _BORROWED_RAW_SECRET_TYPE_RE.match(ftype):
                            bad_borrowed.update(derived & _BORROWED_SECRET_FORBIDDEN_DERIVES)
                    all_bad = sorted(bad_owned | bad_borrowed)
                    if all_bad:
                        errors.append(
                            f"{rel_path}:{line_no}: secret-derive lint: secret-holding struct "
                            f"`{struct_name}` has unredacted secret field(s) and must not derive "
                            f"{', '.join(all_bad)}"
                        )
                elif kind == "(":
                    if (
                        _SECRET_TUPLE_STRUCT_RE.search(struct_name)
                        and not struct_name.endswith(_NON_SECRET_STRUCT_SUFFIXES)
                    ):
                        inner_items = [
                            re.sub(r"^(?:pub(?:\([^)]*\))?\s+)", "", item.strip())
                            for item in split_rust_top_level_commas(body)
                            if item.strip()
                        ]
                        has_raw_owned = any(
                            not _type_is_redacted_or_phantom(t)
                            and _OWNED_RAW_SECRET_TYPE_RE.match(_normalize_rust_type(t))
                            for t in inner_items
                        )
                        has_raw_borrowed = any(
                            not _type_is_redacted_or_phantom(t)
                            and _BORROWED_RAW_SECRET_TYPE_RE.match(_normalize_rust_type(t))
                            for t in inner_items
                        )
                        all_bad_set: Set[str] = set()
                        if has_raw_owned:
                            all_bad_set.update(derived & _FORBIDDEN_SECRET_DERIVES)
                        if has_raw_borrowed:
                            all_bad_set.update(derived & _BORROWED_SECRET_FORBIDDEN_DERIVES)
                        if all_bad_set:
                            errors.append(
                                f"{rel_path}:{line_no}: secret-derive lint: secret tuple struct "
                                f"`{struct_name}` wraps raw secret data and must not derive "
                                f"{', '.join(sorted(all_bad_set))}"
                            )


def verify_no_duplicate_compile_fail_blocks(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
) -> None:
    """Ensure no two lessons across the curriculum share an identical `compile_fail` near-miss block."""
    if lesson_files is None:
        _, resolved_lessons = collect_markdown_files(repo_root)
    else:
        resolved_lessons = list(lesson_files)

    seen: Dict[str, Tuple[str, int]] = {}
    for md_file in resolved_lessons:
        if not md_file.is_file():
            continue
        rel = md_file.relative_to(repo_root).as_posix()
        text = md_file.read_text(encoding="utf-8")
        for block in extract_fenced_blocks(md_file, text):
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust":
                continue
            if should_skip_block(block) is not None:
                continue
            expectation, _ = classify_block(block)
            if expectation != "compile_fail":
                continue
            normalized = "\n".join(
                line.strip() for line in block.body.splitlines() if line.strip()
            )
            if not normalized:
                continue
            prev = seen.get(normalized)
            if prev is not None and prev[0] != rel:
                prev_rel, prev_line = prev
                errors.append(
                    f"{rel}:{block.line_no}: duplicate-nearmiss lint: identical `compile_fail` "
                    f"near-miss block duplicates {prev_rel}:{prev_line}; each lesson must "
                    "demonstrate a distinct near-miss"
                )
            elif prev is None:
                seen[normalized] = (rel, block.line_no)


_POSITIVE_BLOCK_TOKEN_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+|::|->|=>|&&|\|\||[{}()\[\];,.:=<>+\-*/!&|^%?]"
)


def verify_no_near_duplicate_positive_blocks(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
    *,
    min_lines: int = 10,
    min_tokens: int = 25,
    similarity_threshold: float = 0.65,
) -> None:
    """Detect copied or near-duplicate positive Rust lesson blocks across distinct lessons
    using comment/string-masked 5-gram token Jaccard similarity."""
    if lesson_files is None:
        _, resolved_lessons = collect_markdown_files(repo_root)
    else:
        resolved_lessons = list(lesson_files)

    indexed: List[Tuple[str, int, Set[Tuple[str, ...]]]] = []
    for md_file in resolved_lessons:
        if not md_file.is_file():
            continue
        rel = md_file.relative_to(repo_root).as_posix()
        text = md_file.read_text(encoding="utf-8")
        for block in extract_fenced_blocks(md_file, text):
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust" or "ignore" in tokens:
                continue
            if should_skip_block(block) is not None:
                continue
            expectation, _ = classify_block(block)
            if expectation not in ("positive", "positive_norun"):
                continue
            masked = _mask_rust_strings_and_comments(block.body)
            non_empty_lines = [ln.strip() for ln in masked.splitlines() if ln.strip()]
            if len(non_empty_lines) < min_lines:
                continue
            code_tokens = _POSITIVE_BLOCK_TOKEN_RE.findall(masked)
            if len(code_tokens) < min_tokens:
                continue
            shingles = {
                tuple(code_tokens[i : i + 5]) for i in range(len(code_tokens) - 4)
            }
            if not shingles:
                continue
            indexed.append((rel, block.line_no, shingles))

    for i in range(len(indexed)):
        rel_a, line_a, shingles_a = indexed[i]
        for j in range(i + 1, len(indexed)):
            rel_b, line_b, shingles_b = indexed[j]
            if rel_a == rel_b:
                continue
            inter = len(shingles_a & shingles_b)
            if inter == 0:
                continue
            union = len(shingles_a | shingles_b)
            sim = inter / union
            if sim >= similarity_threshold:
                errors.append(
                    f"{rel_b}:{line_b}: near-duplicate-positive lint: positive Rust block "
                    f"is {sim:.0%} similar to {rel_a}:{line_a}; deduplicate or differentiate "
                    "cross-lesson teaching examples to prevent security/pedagogical drift"
                )


# ---------------------------------------------------------------------------
# Wave 2 Permanent Anti-Regression Guardrails
# ---------------------------------------------------------------------------

_WAVE2_SEALED_MOD_RE = re.compile(r"\bmod\s+(?:sealed|private)\b")
_WAVE2_SEALED_TRAIT_RE = re.compile(
    r"\bpub\s+trait\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*<[^>{;]*>)?\s*:[^{;]*\bSealed\b"
)
_WAVE2_GENERIC_STRUCT_HEAD_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)\s*<"
)
_WAVE2_STATE_BOUND_RE = re.compile(
    r":\s*[^,>{;]*\b(?:[A-Za-z_][A-Za-z0-9_]*State|(?:sealed|private)::Sealed)\b"
)


def _find_matching_angle(code: str, open_lt_idx: int) -> Optional[int]:
    """Return index of matching `>` for `code[open_lt_idx] == '<'`, ignoring `->` arrows."""
    n = len(code)
    if open_lt_idx < 0 or open_lt_idx >= n or code[open_lt_idx] != "<":
        return None
    depth = 1
    i = open_lt_idx + 1
    while i < n:
        ch = code[i]
        if ch == "<":
            depth += 1
        elif ch == ">":
            if i > 0 and code[i - 1] == "-":
                i += 1
                continue
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _extract_typestate_symbols_in_source(masked_code: str) -> List[str]:
    """Return sorted typestate trait/struct names defined in `masked_code`.

    Detects:
      1. Sealed typestate / capability traits (`mod sealed`/`mod private` +
         `pub trait ...: ...Sealed`).
      2. Generic typestate state-machine structs (`struct Foo<..., S: ...State>`
         or `struct Foo<..., S: sealed::Sealed>` including `where`-clause bounds).
    """
    symbols: Set[str] = set()
    has_sealed_mod = bool(_WAVE2_SEALED_MOD_RE.search(masked_code))
    if has_sealed_mod:
        for m in _WAVE2_SEALED_TRAIT_RE.finditer(masked_code):
            symbols.add(m.group(1))

    for m in _WAVE2_GENERIC_STRUCT_HEAD_RE.finditer(masked_code):
        struct_name = m.group(1)
        lt_idx = m.end() - 1
        gt_idx = _find_matching_angle(masked_code, lt_idx)
        if gt_idx is None:
            continue
        generic_params = masked_code[lt_idx + 1 : gt_idx]
        # Scan up to the struct body delimiter (`{`, `;`, or `(`) to capture optional `where` clauses.
        tail_end = len(masked_code)
        for delim in ("{", ";", "("):
            idx = masked_code.find(delim, gt_idx + 1)
            if idx != -1 and idx < tail_end:
                tail_end = idx
        where_tail = masked_code[gt_idx + 1 : tail_end]
        if _WAVE2_STATE_BOUND_RE.search(generic_params) or _WAVE2_STATE_BOUND_RE.search(
            where_tail
        ):
            symbols.add(struct_name)

    return sorted(symbols)


def verify_exercise_typestate_compile_fail_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Require pinned `compile_fail,E####` doctests for every exercise typestate source file.

    Automatically discovers every `exercises/ex-*/src/**/*.rs` file defining a sealed
    typestate / capability trait (`mod sealed`/`mod private` + `pub trait ...: ...Sealed`)
    or generic typestate state-machine struct (`struct Foo<S: ...State>`), and verifies
    that the file (or its parent exercise crate's `src/lib.rs` public docs referencing
    the detected symbol) contains at least one pinned `compile_fail,E####` doctest.
    """
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    lib_doctest_cache: Dict[pathlib.Path, List[CompileFailDoctest]] = {}

    for rs_file in sorted(exercises_dir.glob("ex-*/src/**/*.rs")):
        if not rs_file.is_file():
            continue
        rel = rs_file.relative_to(repo_root)
        if any(part in ("target", ".git") for part in rel.parts):
            continue

        text = rs_file.read_text(encoding="utf-8")
        masked = _scan_rust2024_source(text).masked_code
        typestate_symbols = _extract_typestate_symbols_in_source(masked)
        if not typestate_symbols:
            continue

        file_coded = [
            dt for dt in extract_compile_fail_doctests(rs_file, text) if dt.expected_codes
        ]
        if file_coded:
            continue

        # Fallback: check parent exercise crate's `src/lib.rs` public docs for a pinned
        # `compile_fail,E####` doctest that references at least one detected symbol.
        crate_dir = repo_root / rel.parts[0] / rel.parts[1]
        lib_rs = crate_dir / "src" / "lib.rs"
        covered_in_lib = False
        if lib_rs.is_file() and lib_rs.resolve() != rs_file.resolve():
            if lib_rs not in lib_doctest_cache:
                lib_text = lib_rs.read_text(encoding="utf-8")
                lib_doctest_cache[lib_rs] = [
                    dt
                    for dt in extract_compile_fail_doctests(lib_rs, lib_text)
                    if dt.expected_codes
                ]
            sym_re = re.compile(
                r"\b(?:" + "|".join(re.escape(sym) for sym in typestate_symbols) + r")\b"
            )
            for dt in lib_doctest_cache[lib_rs]:
                if sym_re.search(dt.body):
                    covered_in_lib = True
                    break

        if not covered_in_lib:
            syms_fmt = ", ".join(f"`{sym}`" for sym in typestate_symbols)
            errors.append(
                f"{rel.as_posix()}:1: exercise-typestate-compile-fail lint: defines sealed "
                f"typestate/capability symbol(s) {syms_fmt} without any pinned "
                "`/// ```compile_fail,E####` doctest in this file (or referencing it in "
                "the crate's `src/lib.rs` docs); add at least one pinned `compile_fail,E####` "
                "doctest proving invalid transitions (`E0599`), encapsulation (`E0451`/`E0423`), "
                "or trait sealing (`E0277`)"
            )


_WAVE2_BUILDER_STRUCT_HEAD_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*Builder)\s*<"
)
_WAVE2_OPTION_FIELD_RE = re.compile(
    r":\s*(?:(?:std|core)::option::)?Option\s*<"
)
_WAVE2_PHANTOM_DATA_RE = re.compile(r"\bPhantomData\b")
_WAVE2_FN_BUILD_RE = re.compile(r"\bfn\s+build\s*(?:<[^>]*>)?\s*\(")
_WAVE2_UNWRAP_OR_DEFAULT_RE = re.compile(r"\.\s*unwrap_or_default\s*\(")


def _generics_has_type_param(generic_params: str) -> bool:
    """Return True if a Rust generic parameter list contains at least one type parameter."""
    depth = 0
    parts: List[str] = []
    start = 0
    for idx, ch in enumerate(generic_params):
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(generic_params[start:idx].strip())
            start = idx + 1
    tail = generic_params[start:].strip()
    if tail:
        parts.append(tail)

    for param in parts:
        if not param or param.startswith("'") or param.startswith("const "):
            continue
        return True
    return False


def _line_no_at_offset(code: str, offset: int) -> int:
    return code.count("\n", 0, offset) + 1


def _check_typestate_builder_option_antipattern(
    code: str,
    loc_path: str,
    errors: List[str],
    line_offset: int = 0,
) -> None:
    """Detect generic `*Builder<...>` structs using `Option<...>` + `fn build` `.unwrap_or_default()`."""
    if TYPESTATE_LINT_ALLOW_RE.search(code) or TYPESTATE_LINT_ALLOW_FILE_RE.search(code):
        return

    masked = _scan_rust2024_source(code).masked_code
    option_builders: Dict[str, int] = {}

    for m in _WAVE2_BUILDER_STRUCT_HEAD_RE.finditer(masked):
        builder_name = m.group(1)
        lt_idx = m.end() - 1
        gt_idx = _find_matching_angle(masked, lt_idx)
        if gt_idx is None:
            continue
        generic_params = masked[lt_idx + 1 : gt_idx]
        if not _generics_has_type_param(generic_params):
            continue

        # Locate the struct `{ ... }` body (skipping tuple/unit structs).
        semi_idx = masked.find(";", gt_idx + 1)
        brace_idx = masked.find("{", gt_idx + 1)
        if brace_idx == -1 or (semi_idx != -1 and semi_idx < brace_idx):
            continue
        close_brace = _find_matching_brace(masked, brace_idx)
        if close_brace is None:
            continue

        where_tail = masked[gt_idx + 1 : brace_idx]
        struct_body = masked[brace_idx + 1 : close_brace]
        has_state_signal = bool(
            _WAVE2_PHANTOM_DATA_RE.search(struct_body)
            or _WAVE2_STATE_BOUND_RE.search(generic_params)
            or _WAVE2_STATE_BOUND_RE.search(where_tail)
            or _generics_has_type_param(generic_params)
        )
        if has_state_signal and _WAVE2_OPTION_FIELD_RE.search(struct_body):
            option_builders[builder_name] = line_offset + _line_no_at_offset(masked, m.start())

    if not option_builders:
        return

    for builder_name, struct_line in sorted(option_builders.items()):
        impl_re = re.compile(
            r"\bimpl\b(?:\s*<)?[^{;]*\b" + re.escape(builder_name) + r"\b"
        )
        reported = False
        for impl_m in impl_re.finditer(masked):
            if reported:
                break
            search_pos = impl_m.end()
            # Skip optional `<...>` generic arguments right after the builder name.
            ws_pos = search_pos
            while ws_pos < len(masked) and masked[ws_pos].isspace():
                ws_pos += 1
            if ws_pos < len(masked) and masked[ws_pos] == "<":
                gt_idx = _find_matching_angle(masked, ws_pos)
                if gt_idx is not None:
                    search_pos = gt_idx + 1

            brace_idx = masked.find("{", search_pos)
            semi_idx = masked.find(";", search_pos)
            if brace_idx == -1 or (semi_idx != -1 and semi_idx < brace_idx):
                continue
            close_brace = _find_matching_brace(masked, brace_idx)
            if close_brace is None:
                continue

            impl_body = masked[brace_idx + 1 : close_brace]
            for fn_m in _WAVE2_FN_BUILD_RE.finditer(impl_body):
                fn_brace = impl_body.find("{", fn_m.end())
                fn_semi = impl_body.find(";", fn_m.end())
                if fn_brace == -1 or (fn_semi != -1 and fn_semi < fn_brace):
                    continue
                fn_close = _find_matching_brace(impl_body, fn_brace)
                if fn_close is None:
                    continue
                fn_body = impl_body[fn_brace + 1 : fn_close]
                uod_m = _WAVE2_UNWRAP_OR_DEFAULT_RE.search(fn_body)
                if uod_m is not None:
                    abs_offset = brace_idx + 1 + fn_brace + 1 + uod_m.start()
                    uod_line = line_offset + _line_no_at_offset(masked, abs_offset)
                    errors.append(
                        f"{loc_path}:{uod_line}: typestate-builder-option lint: generic typestate "
                        f"builder `{builder_name}` (defined at line {struct_line}) stores fields "
                        "in `Option<...>` and calls `.unwrap_or_default()` inside `fn build`; "
                        "carry field values directly in sealed `Set<T>(T)` state types instead "
                        "of `Option<T>` + `unwrap_or_default()`"
                    )
                    reported = True
                    break


def verify_no_option_unwrap_or_default_in_typestate_builders(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
) -> None:
    """Reject `Option<...>` + `fn build` `.unwrap_or_default()` in generic Typestate Builders.

    Scans all `examples/**/*.rs`, `exercises/**/*.rs`, and compiled Rust code blocks in
    `level-*/**/*.md`.
    """
    for root_name in ("examples", "exercises"):
        code_root = repo_root / root_name
        if not code_root.is_dir():
            continue
        for rs_file in sorted(code_root.rglob("*.rs")):
            if not rs_file.is_file():
                continue
            rel = rs_file.relative_to(repo_root)
            if any(part in ("target", ".git") for part in rel.parts):
                continue
            if "tests" in rel.parts and "ui" in rel.parts:
                continue
            text = rs_file.read_text(encoding="utf-8")
            _check_typestate_builder_option_antipattern(text, rel.as_posix(), errors)

    if lesson_files is None:
        md_files = sorted(
            path
            for path in repo_root.glob("level-*/**/*.md")
            if path.is_file()
        )
    else:
        md_files = list(lesson_files)

    for md_file in md_files:
        if not md_file.is_file():
            continue
        rel = md_file.relative_to(repo_root).as_posix()
        text = md_file.read_text(encoding="utf-8")
        for block in extract_fenced_blocks(md_file, text):
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust":
                continue
            if should_skip_block(block) is not None:
                continue
            expectation, _ = classify_block(block)
            if expectation in ("compile_fail", "runtime_fail"):
                continue
            _check_typestate_builder_option_antipattern(
                block.body,
                rel,
                errors,
                line_offset=block.line_no,
            )


_WAVE2_DRILL_GIVEAWAY_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"خطأ\s+مقصود|مقصود\s*:"),
        "explicit Arabic intentional-error giveaway marker (`خطأ مقصود` / `مقصود:`)",
    ),
    (
        re.compile(r"\b(?:TODO|FIXME)\s*:"),
        "explicit `TODO:` / `FIXME:` fix recipe marker",
    ),
)

_WAVE2_DRILL_FIX_SYNTAX_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bwhere\s+Self\s*:\s*Sized\b"),
        "verbatim Rust fix syntax `where Self: Sized`",
    ),
    (
        re.compile(r"\bPhantomData\s*<\s*fn\s*\("),
        "verbatim Rust fix syntax `PhantomData<fn(...)>`",
    ),
    (
        re.compile(r"\bfor\s*<\s*'[A-Za-z_][A-Za-z0-9_]*"),
        "verbatim HRTB fix syntax `for<'...>`",
    ),
    (
        re.compile(r"\bimpl\s+Iterator\b"),
        "verbatim Rust fix syntax `impl Iterator`",
    ),
    (
        re.compile(r"\bCow::Borrowed\b"),
        "verbatim Rust fix syntax `Cow::Borrowed`",
    ),
    (
        re.compile(r"\b(?:std::)?thread::scope\b"),
        "verbatim Rust fix syntax `thread::scope`",
    ),
    (
        re.compile(r"\b(?:std::)?pin::pin!\b"),
        "verbatim Rust fix syntax `pin::pin!`",
    ),
    (
        re.compile(r"\bread_unaligned\b|\baddr_of!\b"),
        "verbatim Rust fix syntax `read_unaligned` / `addr_of!`",
    ),
    (
        re.compile(r"\bimpl\s+From\s*<|\bFrom\s*<\s*ParseIntError\s*>"),
        "verbatim Rust fix syntax `impl From<...>`",
    ),
)

_WAVE2_DRILL_REPR_ATTR_RE = re.compile(r"#\[\s*repr\s*\([^)\]]*\)\s*\]|#\[\s*repr\s*\(")
_WAVE2_DRILL_UNSAFE_ATTR_RE = re.compile(r"#\[\s*unsafe\s*\([^)\]]*\)\s*\]|#\[\s*unsafe\s*\(")
_WAVE2_SAFETY_COMMENT_RE = re.compile(r"^//\s*SAFETY\s*:", re.IGNORECASE)
_WAVE2_SAFETY_DOC_HEADING_RE = re.compile(r"^///\s*#\s*Safety\b", re.IGNORECASE)
_WAVE2_DOC_HEADING_RE = re.compile(r"^///\s*#")


def _normalize_rust_attr(raw_attr: str) -> str:
    return re.sub(r"\s+", " ", raw_attr).strip()


def verify_drill_comment_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Scan authentic comment spans in `exercises/ex-*/drills/*.rs` for solution spoilers.

    Uses `_scan_rust2024_source(src).comment_spans` so string literals and code are never
    misclassified. Allows pinned `E####` error-code headers in `//!` comments, neutral
    problem goals/invariants, and `/// # Safety` / `// SAFETY:` comments, while rejecting
    explicit giveaway markers (`خطأ مقصود`, `مقصود:`, `TODO:`/`FIXME:`) and verbatim Rust
    fix syntax (`where Self: Sized`, `PhantomData<fn(...)>`, `for<'...>`, `impl Iterator`,
    `Cow::Borrowed`, unpresent `#[repr(...)]`/`#[unsafe(...)]`, etc.).
    """
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    for drill_path in sorted(exercises_dir.glob("ex-*/drills/*.rs")):
        if not drill_path.is_file():
            continue
        rel = drill_path.relative_to(repo_root).as_posix()
        src = drill_path.read_text(encoding="utf-8")
        lex = _scan_rust2024_source(src)

        code_attrs = {
            _normalize_rust_attr(src[s:e])
            for s, e in lex.attr_spans
        }

        in_safety_doc_section = False
        last_doc_line = -1

        for span in lex.comment_spans:
            text = span.text
            stripped = text.strip()
            is_inner_doc = stripped.startswith("//!")
            is_outer_doc = stripped.startswith("///") and not stripped.startswith("////")

            # Track contiguous `/// # Safety` documentation sections.
            if is_outer_doc:
                if span.line_no != last_doc_line + 1:
                    in_safety_doc_section = False
                if _WAVE2_SAFETY_DOC_HEADING_RE.match(stripped):
                    in_safety_doc_section = True
                elif _WAVE2_DOC_HEADING_RE.match(stripped):
                    in_safety_doc_section = False
                last_doc_line = span.line_no
            else:
                in_safety_doc_section = False
                last_doc_line = -1

            # 1. Explicit giveaway markers are forbidden in every comment span.
            giveaway_hit = False
            for pat, desc in _WAVE2_DRILL_GIVEAWAY_PATTERNS:
                if pat.search(text):
                    errors.append(
                        f"{rel}:{span.line_no}: drill-comment anti-spoiler lint: comment "
                        f"contains {desc}; state only the pinned E#### code and neutral "
                        "problem goal without giving away the bug location or fix recipe"
                    )
                    giveaway_hit = True
                    break
            if giveaway_hit:
                continue

            # Allow neutral `/// # Safety` doc sections and `// SAFETY:` justifications.
            if in_safety_doc_section or _WAVE2_SAFETY_COMMENT_RE.match(stripped):
                continue

            # 2. Verbatim Rust fix-syntax spoilers.
            syntax_hit = False
            for pat, desc in _WAVE2_DRILL_FIX_SYNTAX_PATTERNS:
                if pat.search(text):
                    errors.append(
                        f"{rel}:{span.line_no}: drill-comment anti-spoiler lint: comment "
                        f"prescribes {desc}; describe the requirement or invariant without "
                        "printing the verbatim Rust fix syntax"
                    )
                    syntax_hit = True
                    break
            if syntax_hit:
                continue

            # 3. Attribute fix syntax (`#[repr(...)]` / `#[unsafe(...)]`):
            #    allow mentioning an attribute in `//!` ONLY if that exact attribute is
            #    already present in the drill's starter code (describing the problem setup).
            for attr_re, label in (
                (_WAVE2_DRILL_REPR_ATTR_RE, "#[repr(...)]"),
                (_WAVE2_DRILL_UNSAFE_ATTR_RE, "#[unsafe(...)]"),
            ):
                for attr_m in attr_re.finditer(text):
                    norm = _normalize_rust_attr(attr_m.group(0))
                    if is_inner_doc and norm in code_attrs:
                        continue
                    errors.append(
                        f"{rel}:{span.line_no}: drill-comment anti-spoiler lint: comment "
                        f"prescribes verbatim attribute fix syntax `{label}`; describe the "
                        "ABI or Rust 2024 requirement without printing the exact attribute"
                    )
                    break


_TARGET_FEATURE_UNSAFE_FN_RE = re.compile(
    r"#\[\s*target_feature\s*\([^\]]*\)\s*\]"
    r"(?:\s*#\[[^\]]*\])*"
    r"\s*(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:const\s+)?(?:async\s+)?"
    r"\bunsafe\s+(?:extern\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)


def verify_examples_target_feature_safety(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject `#[target_feature(...)]` combined with `unsafe fn` across `examples/` under Rust 2024."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return
    for rs_file in sorted(examples_dir.rglob("*.rs")):
        rel_path = rs_file.relative_to(repo_root)
        if any(part in (".git", "target") for part in rel_path.parts):
            continue
        raw = rs_file.read_text(encoding="utf-8")
        masked = _mask_rust_strings_and_comments(raw)
        if "target_feature" not in masked or "unsafe" not in masked:
            continue
        for match in _TARGET_FEATURE_UNSAFE_FN_RE.finditer(masked):
            line_no = raw.count("\n", 0, match.start()) + 1
            fn_name = match.group(1)
            errors.append(
                f"{rel_path.as_posix()}:{line_no}: target-feature-safety lint: "
                f"`#[target_feature(...)]` function `{fn_name}` must be a safe `fn` under "
                "Rust 2024 (use capability tokens and scoped `unsafe` blocks with `// SAFETY:` "
                "instead of `unsafe fn`)"
            )


ALLOWED_GLOBAL_ALLOC_FILE = "examples/rl-alloc-counter/src/lib.rs"
_UNSAFE_IMPL_GLOBAL_ALLOC_RE = re.compile(
    r"\bunsafe\s+impl\b"
    r"(?:\s*<[^;{]*>)?"
    r"\s*(?:(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*)\bGlobalAlloc\b"
    r"\s+for\b"
)


_GLOBAL_ALLOCATOR_ATTR_RE = re.compile(r"#\s*\[\s*global_allocator\s*\]")
_INTEGRATION_TEST_ATTR_RE = re.compile(
    r"#\s*\[\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*test\s*(?:\([^)]*\))?\s*\]"
)
_PATH_ATTR_RE = re.compile(r"#\s*\[\s*path\s*=\s*[^\]]+\]")
_RL_ALLOC_COUNTER_PATH_RE = re.compile(r"rl[-_]alloc[-_]counter")


def verify_single_global_alloc_harness(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce single `GlobalAlloc` implementation and single-test dev-dependency harness hygiene in `examples/`."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return
    for rs_file in sorted(examples_dir.rglob("*.rs")):
        rel_path = rs_file.relative_to(repo_root)
        if any(part in (".git", "target") for part in rel_path.parts):
            continue
        rel_posix = rel_path.as_posix()
        if rel_posix == ALLOWED_GLOBAL_ALLOC_FILE:
            continue
        raw = rs_file.read_text(encoding="utf-8")
        masked = _mask_rust_strings_and_comments(raw)
        if "GlobalAlloc" in masked and "unsafe" in masked:
            for match in _UNSAFE_IMPL_GLOBAL_ALLOC_RE.finditer(masked):
                line_no = raw.count("\n", 0, match.start()) + 1
                errors.append(
                    f"{rel_posix}:{line_no}: global-alloc-harness lint: "
                    f"duplicate `unsafe impl GlobalAlloc` is forbidden outside "
                    f"`{ALLOWED_GLOBAL_ALLOC_FILE}` (reuse `rl_alloc_counter::CountingAllocator` instead)"
                )

        is_example_integration_test = (
            len(rel_path.parts) >= 4
            and rel_path.parts[0] == "examples"
            and rel_path.parts[2] == "tests"
        )
        if is_example_integration_test and _GLOBAL_ALLOCATOR_ATTR_RE.search(masked):
            if rel_path.parts[1] != "rl-alloc-counter":
                test_matches = list(_INTEGRATION_TEST_ATTR_RE.finditer(masked))
                if len(test_matches) > 1:
                    second_line = raw.count("\n", 0, test_matches[1].start()) + 1
                    errors.append(
                        f"{rel_posix}:{second_line}: global-alloc-harness lint: "
                        f"`#[global_allocator]` integration test binary defines {len(test_matches)} "
                        "`#[test]` functions; combine all allocation-budget checks into a single "
                        "sequential `#[test]` function so lock-free `CountingAllocator` counters "
                        "cannot race under parallel `cargo test`"
                    )
            for path_match in _PATH_ATTR_RE.finditer(masked):
                raw_attr = raw[path_match.start() : path_match.end()]
                if _RL_ALLOC_COUNTER_PATH_RE.search(raw_attr):
                    line_no = raw.count("\n", 0, path_match.start()) + 1
                    errors.append(
                        f"{rel_posix}:{line_no}: global-alloc-harness lint: "
                        "`#[global_allocator]` integration test must import `rl-alloc-counter` "
                        "via `[dev-dependencies]` in `Cargo.toml` instead of `#[path = ...]`"
                    )


_PUB_FN_START_RE = re.compile(
    r"\bpub\s+(?:async\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_IMPL_BLOCK_START_RE = re.compile(r"\bimpl\b")
_CFG_TEST_MOD_START_RE = re.compile(
    r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{"
)
_TOKEN_ISSUER_FN_NAME_RE = re.compile(
    r"^(?:"
    r"sign_(?:jws|jwt|paseto|token|cookie|csrf|session)(?:_[a-z0-9_]+)?"
    r"|seal_(?:paseto|token|cookie|session)(?:_[a-z0-9_]+)?"
    r"|(?:issue|mint|create|generate|rotate|verify_and_rotate)_(?:[a-z0-9_]*(?:token|jwt|jws|paseto|cookie|csrf|api_key|remember_me|session_id|recovery|bearer)[a-z0-9_]*)"
    r")$"
)
_TOKEN_ISSUER_IMPL_TYPE_RE = re.compile(
    r"(?:Token|Cookie|Csrf|RememberMe|ApiKey|Session|Recovery|Jwt|Jws|Paseto)",
    re.I,
)
_TOKEN_ISSUER_METHOD_NAME_RE = re.compile(
    r"^(?:issue|mint|generate|rotate|verify_and_rotate|sign|seal)(?:_[a-z0-9_]+)?$"
)
_RESULT_PREFIX_RE = re.compile(r"^(?:(?:std|core)\s*::\s*result\s*::\s*)?Result\s*<")
_RAW_STRING_TYPE_RE = re.compile(r"\bString\b")


def _skip_balanced(text: str, pos: int, open_ch: str, close_ch: str) -> int:
    """Return index immediately after matching `close_ch`, or -1 if unbalanced."""
    if pos >= len(text) or text[pos] != open_ch:
        return -1
    depth = 0
    i = pos
    while i < len(text):
        ch = text[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _collect_cfg_test_spans(masked: str) -> List[Tuple[int, int]]:
    spans: List[Tuple[int, int]] = []
    for match in _CFG_TEST_MOD_START_RE.finditer(masked):
        brace_idx = match.end() - 1
        end_idx = _skip_balanced(masked, brace_idx, "{", "}")
        if end_idx != -1:
            spans.append((brace_idx, end_idx))
    return spans


def _collect_impl_spans(masked: str) -> List[Tuple[int, int, str]]:
    spans: List[Tuple[int, int, str]] = []
    n = len(masked)
    for match in _IMPL_BLOCK_START_RE.finditer(masked):
        i = match.end()
        while i < n and masked[i].isspace():
            i += 1
        # Skip optional generic parameter list `impl<...>`
        if i < n and masked[i] == "<":
            next_i = _skip_balanced(masked, i, "<", ">")
            if next_i == -1:
                continue
            i = next_i
        # Scan header up to opening `{` (abort on `;`)
        header_start = i
        depth_angle = 0
        depth_paren = 0
        depth_bracket = 0
        brace_idx = -1
        while i < n:
            ch = masked[i]
            if ch == "<":
                depth_angle += 1
            elif ch == ">" and depth_angle > 0:
                depth_angle -= 1
            elif ch == "(":
                depth_paren += 1
            elif ch == ")" and depth_paren > 0:
                depth_paren -= 1
            elif ch == "[":
                depth_bracket += 1
            elif ch == "]" and depth_bracket > 0:
                depth_bracket -= 1
            elif depth_angle == 0 and depth_paren == 0 and depth_bracket == 0:
                if ch == "{":
                    brace_idx = i
                    break
                if ch == ";":
                    break
            i += 1
        if brace_idx == -1:
            continue
        end_idx = _skip_balanced(masked, brace_idx, "{", "}")
        if end_idx == -1:
            continue
        header = masked[header_start:brace_idx]
        # Strip `where ...` clause and trait prefix `Trait for Type`
        header = re.split(r"\bwhere\b", header, maxsplit=1)[0]
        for_parts = re.split(r"\bfor\b", header)
        target = for_parts[-1].strip()
        # Extract base type identifier before `<`
        base_type = re.split(r"[<\s]", target, maxsplit=1)[0].split("::")[-1]
        if base_type:
            spans.append((brace_idx, end_idx, base_type))
    return spans


def _extract_result_ok_type(return_type: str) -> str:
    """For `Result<OkTy, ErrTy>` return `OkTy` (recursively); otherwise return `return_type`."""
    stripped = return_type.strip()
    match = _RESULT_PREFIX_RE.match(stripped)
    if not match:
        return stripped
    i = match.end()
    depth_angle = 1
    depth_paren = 0
    depth_bracket = 0
    ok_start = i
    ok_end = -1
    while i < len(stripped):
        ch = stripped[i]
        if ch == "<":
            depth_angle += 1
        elif ch == ">":
            depth_angle -= 1
            if depth_angle == 0:
                ok_end = i
                break
        elif ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]" and depth_bracket > 0:
            depth_bracket -= 1
        elif ch == "," and depth_angle == 1 and depth_paren == 0 and depth_bracket == 0:
            ok_end = i
            break
        i += 1
    if ok_end == -1:
        return stripped
    return _extract_result_ok_type(stripped[ok_start:ok_end])


def _extract_pub_fn_return_type(masked: str, name_end: int) -> Optional[str]:
    """Parse optional generics, params, and `-> ReturnType` starting after fn name."""
    n = len(masked)
    i = name_end
    while i < n and masked[i].isspace():
        i += 1
    if i < n and masked[i] == "<":
        i = _skip_balanced(masked, i, "<", ">")
        if i == -1:
            return None
        while i < n and masked[i].isspace():
            i += 1
    if i >= n or masked[i] != "(":
        return None
    i = _skip_balanced(masked, i, "(", ")")
    if i == -1:
        return None
    while i < n and masked[i].isspace():
        i += 1
    if not masked.startswith("->", i):
        return None
    i += 2
    ret_start = i
    depth_angle = 0
    depth_paren = 0
    depth_bracket = 0
    while i < n:
        ch = masked[i]
        if ch == "<":
            depth_angle += 1
        elif ch == ">" and depth_angle > 0:
            depth_angle -= 1
        elif ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]" and depth_bracket > 0:
            depth_bracket -= 1
        elif depth_angle == 0 and depth_paren == 0 and depth_bracket == 0:
            if ch in "{;":
                return masked[ret_start:i].strip()
            if masked.startswith("where", i) and (
                i == ret_start or not (masked[i - 1].isalnum() or masked[i - 1] == "_")
            ):
                after_where = i + 5
                if after_where >= n or not (
                    masked[after_where].isalnum() or masked[after_where] == "_"
                ):
                    return masked[ret_start:i].strip()
        i += 1
    return None


def verify_token_issuer_secret_string_returns(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject public token, cookie, and CSRF issuer signatures in `examples/*/src/**/*.rs`
    that return raw `String` instead of `SecretString` (or an explicit `SecretString` newtype)."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return
    for crate_dir in sorted(p for p in examples_dir.iterdir() if p.is_dir()):
        src_dir = crate_dir / "src"
        if not src_dir.is_dir():
            continue
        for rs_file in sorted(src_dir.rglob("*.rs")):
            rel_path = rs_file.relative_to(repo_root)
            if any(part in (".git", "target") for part in rel_path.parts):
                continue
            rel_posix = rel_path.as_posix()
            raw = rs_file.read_text(encoding="utf-8")
            masked = _mask_rust_strings_and_comments(raw)
            if "String" not in masked or "pub " not in masked:
                continue

            cfg_test_spans = _collect_cfg_test_spans(masked)
            impl_spans = _collect_impl_spans(masked)

            for match in _PUB_FN_START_RE.finditer(masked):
                pos = match.start()
                if any(start <= pos < end for start, end in cfg_test_spans):
                    continue
                fn_name = match.group(1)
                enclosing_impl = None
                for start, end, impl_type in impl_spans:
                    if start < pos < end:
                        enclosing_impl = impl_type
                        break

                is_issuer = bool(_TOKEN_ISSUER_FN_NAME_RE.match(fn_name))
                if not is_issuer and enclosing_impl is not None:
                    is_issuer = bool(
                        _TOKEN_ISSUER_IMPL_TYPE_RE.search(enclosing_impl)
                        and _TOKEN_ISSUER_METHOD_NAME_RE.match(fn_name)
                    )
                if not is_issuer:
                    continue

                ret_type = _extract_pub_fn_return_type(masked, match.end())
                if not ret_type:
                    continue
                success_type = _extract_result_ok_type(ret_type)
                if _RAW_STRING_TYPE_RE.search(success_type):
                    line_no = raw.count("\n", 0, pos) + 1
                    qual_name = f"{enclosing_impl}::{fn_name}" if enclosing_impl else fn_name
                    ret_compact = re.sub(r"\s+", " ", ret_type)
                    errors.append(
                        f"{rel_posix}:{line_no}: token-issuer-secret-string lint: "
                        f"public issuer `{qual_name}` returns raw `String` (`{ret_compact}`); "
                        "wrap issued credentials in `SecretString` (or an explicit `SecretString` "
                        "newtype such as `IssuedApiKey`)"
                    )


_TTL_STORE_TRY_NEW_CALL_RE = re.compile(
    r"\b(KeyedTtlStore|KeyBlinder)(?:::<[^>]*>)?::try_new\s*\("
)
_TTL_STORE_PANIC_CHAIN_RE = re.compile(r"^\s*\.(expect|unwrap)\s*\(")
_TTL_STORE_CONSUMER_MARKER_RE = re.compile(
    r"\b(?:KeyedTtlStore|KeyBlinder)\b|ttl_store::keyed\b"
)
_MANUAL_EMPTY_ZEROIZE_ON_DROP_RE = re.compile(
    r"\bimpl\b[^{};]*\bZeroizeOnDrop\s+for\s+([A-Za-z_][A-Za-z0-9_]*)[^{};]*\{\s*\}"
)
_MANUAL_DROP_IMPL_RE = re.compile(
    r"\bimpl\b[^{};]*\bDrop\s+for\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_HASHED_KEY_INTO_STRING_PARAM_RE = re.compile(
    r"\b(key|state|selector|cred_id|credential_id|challenge|jti|nonce|idempotency_key|"
    r"client_ip|account|token_id|raw_token)\s*:\s*impl\s+"
    r"(?:[A-Za-z0-9_]+::)*Into\s*<\s*(?:[A-Za-z0-9_]+::)*String\s*>"
)


def _find_matching_paren_end(masked: str, open_paren_idx: int) -> Optional[int]:
    """Return index immediately after the matching `)` for `masked[open_paren_idx] == '('`."""
    depth = 0
    n = len(masked)
    i = open_paren_idx
    while i < n:
        ch = masked[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def verify_ttl_store_consumer_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce anti-regression invariants on `ttl-store` keyed consumers under `examples/`:
    1. Non-test code must not call `.expect(...)` / `.unwrap()` on `KeyedTtlStore::try_new`
       or `KeyBlinder::try_new` (propagate `RngUnavailable` instead).
    2. Consumer modules using `KeyedTtlStore` / `KeyBlinder` must not add empty manual
       `impl ZeroizeOnDrop for <Type> {}` without a matching `impl Drop for <Type>`
       (use `#[derive(ZeroizeOnDrop)]` instead).
    3. Public methods in `KeyedTtlStore` / `KeyBlinder` consumer modules must not accept
       `impl Into<String>` for hashed key parameters (borrow `&str` / `impl AsRef<str>` instead).
    """
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return
    for crate_dir in sorted(p for p in examples_dir.iterdir() if p.is_dir()):
        if crate_dir.name == "ttl-store":
            continue
        scan_dirs = [d for d in (crate_dir / "src", crate_dir / "examples") if d.is_dir()]
        for scan_dir in scan_dirs:
            for rs_file in sorted(scan_dir.rglob("*.rs")):
                rel_path = rs_file.relative_to(repo_root)
                if any(part in (".git", "target") for part in rel_path.parts):
                    continue
                rel_posix = rel_path.as_posix()
                raw = rs_file.read_text(encoding="utf-8")
                masked = _mask_rust_strings_and_comments(raw)
                cfg_test_spans = _collect_cfg_test_spans(masked)

                def _in_cfg_test(pos: int) -> bool:
                    return any(start <= pos < end for start, end in cfg_test_spans)

                # 1. Reject `.expect(...)` / `.unwrap()` on KeyedTtlStore::try_new / KeyBlinder::try_new
                for match in _TTL_STORE_TRY_NEW_CALL_RE.finditer(masked):
                    pos = match.start()
                    if _in_cfg_test(pos):
                        continue
                    close_end = _find_matching_paren_end(masked, match.end() - 1)
                    if close_end is None:
                        continue
                    chain = _TTL_STORE_PANIC_CHAIN_RE.match(masked[close_end:])
                    if chain:
                        line_no = raw.count("\n", 0, pos) + 1
                        errors.append(
                            f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
                            f"non-test code calls `.{chain.group(1)}(...)` on "
                            f"`{match.group(1)}::try_new(...)`; propagate `RngUnavailable` "
                            "via a fallible constructor instead"
                        )

                if not _TTL_STORE_CONSUMER_MARKER_RE.search(masked):
                    continue

                # 2. Reject empty manual `impl ZeroizeOnDrop for <Type> {}` without `impl Drop`
                manual_drop_types = {
                    m.group(1)
                    for m in _MANUAL_DROP_IMPL_RE.finditer(masked)
                    if not _in_cfg_test(m.start())
                }
                for match in _MANUAL_EMPTY_ZEROIZE_ON_DROP_RE.finditer(masked):
                    pos = match.start()
                    if _in_cfg_test(pos):
                        continue
                    type_name = match.group(1)
                    if type_name not in manual_drop_types:
                        line_no = raw.count("\n", 0, pos) + 1
                        errors.append(
                            f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
                            f"empty manual `impl ZeroizeOnDrop for {type_name} {{}}` without "
                            f"`impl Drop for {type_name}`; use `#[derive(ZeroizeOnDrop)]` instead"
                        )

                # 3. Reject `impl Into<String>` for hashed key parameters on public methods
                for match in _PUB_FN_START_RE.finditer(masked):
                    pos = match.start()
                    if _in_cfg_test(pos):
                        continue
                    fn_name = match.group(1)
                    # Skip optional generic parameter list `<...>` before `(`
                    i = match.end()
                    n = len(masked)
                    while i < n and masked[i].isspace():
                        i += 1
                    if i < n and masked[i] == "<":
                        angle = 0
                        while i < n:
                            if masked[i] == "<":
                                angle += 1
                            elif masked[i] == ">":
                                angle -= 1
                                if angle == 0:
                                    i += 1
                                    break
                            i += 1
                        while i < n and masked[i].isspace():
                            i += 1
                    if i >= n or masked[i] != "(":
                        continue
                    params_end = _find_matching_paren_end(masked, i)
                    if params_end is None:
                        continue
                    params_text = masked[i + 1 : params_end - 1]
                    for param_match in _HASHED_KEY_INTO_STRING_PARAM_RE.finditer(params_text):
                        param_pos = i + 1 + param_match.start()
                        line_no = raw.count("\n", 0, param_pos) + 1
                        errors.append(
                            f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
                            f"public function `{fn_name}` takes hashed key parameter "
                            f"`{param_match.group(1)}: impl Into<String>`; accept `&str` "
                            "(or `impl AsRef<str>`) to avoid unnecessary key heap allocations"
                        )


_PROTECTED_INVARIANT_SECRET_TYPES: frozenset[str] = frozenset(
    {
        "OutboundNonce",
        "MinLenSecret",
        "AesGcmNonceCounter",
        "KeyBlinder",
        "ScopedToken",
        "ConstantTimePasswordVerifier",
        "ConstantTimeOtpVerifier",
    }
)
_IMPL_ZEROIZE_FOR_RE = re.compile(
    r"\bimpl\b[^{};]*?(?:\bzeroize\s*::\s*)?\bZeroize\s+for\s+"
    r"(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*([A-Za-z_][A-Za-z0-9_]*)\b"
)
_TYPE_DECL_WITH_ATTRS_RE = re.compile(
    r"((?:#\[[^\]]*\]\s*)+)(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+([A-Z][A-Za-z0-9_]*)\b"
)


def verify_invariant_secret_zeroize_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce that invariant-bearing secret/nonce/verifier types under `examples/` and positive
    fenced Rust blocks across `level-*/*.md` lessons do not expose live-mutation `Zeroize`
    (`impl Zeroize` or `#[derive(Zeroize)]`), which would allow callers to zeroize a live value
    and violate construction invariants (such as nonce uniqueness, minimum secret length, CSPRNG
    blinder keys, or non-empty verifier/token material).
    Protected types must scrub memory via `Drop` and `ZeroizeOnDrop` instead.
    """
    examples_dir = repo_root / "examples"
    if examples_dir.is_dir():
        for crate_dir in sorted(p for p in examples_dir.iterdir() if p.is_dir()):
            scan_dirs = [d for d in (crate_dir / "src", crate_dir / "examples") if d.is_dir()]
            for scan_dir in scan_dirs:
                for rs_file in sorted(scan_dir.rglob("*.rs")):
                    rel_path = rs_file.relative_to(repo_root)
                    if any(part in (".git", "target") for part in rel_path.parts):
                        continue
                    rel_posix = rel_path.as_posix()
                    raw = rs_file.read_text(encoding="utf-8")
                    masked = _mask_rust_strings_and_comments(raw)
                    cfg_test_spans = _collect_cfg_test_spans(masked)

                    def _in_cfg_test(pos: int) -> bool:
                        return any(start <= pos < end for start, end in cfg_test_spans)

                    for match in _IMPL_ZEROIZE_FOR_RE.finditer(masked):
                        pos = match.start()
                        if _in_cfg_test(pos):
                            continue
                        type_name = match.group(1)
                        if type_name in _PROTECTED_INVARIANT_SECRET_TYPES:
                            line_no = raw.count("\n", 0, pos) + 1
                            errors.append(
                                f"{rel_posix}:{line_no}: invariant-zeroize-guard lint: "
                                f"protected invariant-bearing type `{type_name}` must not implement "
                                "`Zeroize` (live-mutation zeroing breaks construction invariants); "
                                "use `Drop` and `ZeroizeOnDrop` instead"
                            )

                    for match in _TYPE_DECL_WITH_ATTRS_RE.finditer(masked):
                        pos = match.start(2)
                        if _in_cfg_test(pos):
                            continue
                        type_name = match.group(2)
                        if type_name not in _PROTECTED_INVARIANT_SECRET_TYPES:
                            continue
                        derived = _extract_derive_traits(match.group(1))
                        if "Zeroize" in derived:
                            line_no = raw.count("\n", 0, pos) + 1
                            errors.append(
                                f"{rel_posix}:{line_no}: invariant-zeroize-guard lint: "
                                f"protected invariant-bearing type `{type_name}` must not derive "
                                "`Zeroize` (live-mutation zeroing breaks construction invariants); "
                                "use `Drop` and `ZeroizeOnDrop` instead"
                            )

    _, lesson_files = collect_markdown_files(repo_root)
    for md_file in lesson_files:
        if not md_file.is_file():
            continue
        rel_posix = md_file.relative_to(repo_root).as_posix()
        text = md_file.read_text(encoding="utf-8")
        for block in extract_fenced_blocks(md_file, text):
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust":
                continue
            if (
                ("// ❌" in block.body)
                or ("compile_fail" in tokens)
                or (classify_block(block)[0] == "compile_fail")
            ):
                continue
            masked = _mask_rust_strings_and_comments(block.body)
            for match in _IMPL_ZEROIZE_FOR_RE.finditer(masked):
                pos = match.start()
                type_name = match.group(1)
                if type_name in _PROTECTED_INVARIANT_SECRET_TYPES:
                    line_no = block.line_no + block.body.count("\n", 0, pos) + 1
                    errors.append(
                        f"{rel_posix}:{line_no}: invariant-zeroize-guard lint: "
                        f"protected invariant-bearing type `{type_name}` must not implement "
                        "`Zeroize` (live-mutation zeroing breaks construction invariants); "
                        "use `Drop` and `ZeroizeOnDrop` instead"
                    )
            for match in _TYPE_DECL_WITH_ATTRS_RE.finditer(masked):
                pos = match.start(2)
                type_name = match.group(2)
                if type_name not in _PROTECTED_INVARIANT_SECRET_TYPES:
                    continue
                derived = _extract_derive_traits(match.group(1))
                if "Zeroize" in derived:
                    line_no = block.line_no + block.body.count("\n", 0, pos) + 1
                    errors.append(
                        f"{rel_posix}:{line_no}: invariant-zeroize-guard lint: "
                        f"protected invariant-bearing type `{type_name}` must not derive "
                        "`Zeroize` (live-mutation zeroing breaks construction invariants); "
                        "use `Drop` and `ZeroizeOnDrop` instead"
                    )


def verify_ex05_module_readme_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every `pub mod <name>;` in `exercises/ex-05-web-db/src/lib.rs` is listed in `level-05-web-and-databases/README.md`."""
    ex05_lib = repo_root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
    lvl5_readme = repo_root / "level-05-web-and-databases" / "README.md"
    if not ex05_lib.is_file() or not lvl5_readme.is_file():
        return
    lib_code = _mask_rust_strings_and_comments(ex05_lib.read_text(encoding="utf-8"))
    readme_text = lvl5_readme.read_text(encoding="utf-8")
    for mod_name in EX05_PUB_MOD_RE.findall(lib_code):
        if not re.search(rf"\b{re.escape(mod_name)}\b", readme_text):
            errors.append(
                "level-05-web-and-databases/README.md: index-parity lint: module "
                f"'{mod_name}' from exercises/ex-05-web-db/src/lib.rs is not listed in "
                "level-05-web-and-databases/README.md"
            )


_TOP_LEVEL_PUB_FN_RE = re.compile(
    r"pub\s+(?:(?:const|async|unsafe)\s+)*(?:extern\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\b"
)
_FN_DEF_RE = re.compile(r"fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\b")
_TODO_MACRO_RE = re.compile(r"\b(?:todo|unimplemented)!\s*[\(\[\{]")
_PANIC_MACRO_RE = re.compile(r"\bpanic!\s*([\(\[\{])")
_PANIC_STUB_PHRASE_RE = re.compile(
    r"(?:غير\s+مُ?نفَّ?ذ\s+بعد|not\s+yet\s+implemented|\bunimplemented\b)",
    re.IGNORECASE,
)
_BROKEN_STUB_MARKER_RE = re.compile(
    r"(?://[^\n]*|/\*[\s\S]*?\*/)"
)
_BROKEN_STUB_PHRASE_RE = re.compile(
    r"(?:مكسور(?:ة)?\s+عمد(?:ًا|ا)|intentionally\s+broken|broken\s+stub)",
    re.IGNORECASE,
)
_IMPL_OR_TRAIT_RE = re.compile(r"\b(?:impl|trait)\b")
_TRAIT_DEF_RE = re.compile(r"trait\s+([a-zA-Z_][a-zA-Z0-9_]*)\b")


def _mask_rust_strings_and_comments(code: str) -> str:
    """Replace Rust comments, string literals, and char literals with spaces (preserving newlines)."""
    return _scan_rust2024_source(code).masked_code


def _is_unsolved_stub_body(masked_body: str, raw_body: str) -> bool:
    """Return True if a function/method body contains `todo!`, `unimplemented!`,
    an unimplemented-stub `panic!` (e.g. in `const fn`), or an explicit broken-stub comment."""
    if _TODO_MACRO_RE.search(masked_body):
        return True
    closing_for = {"(": ")", "[": "]", "{": "}"}
    for pm in _PANIC_MACRO_RE.finditer(masked_body):
        open_ch = pm.group(1)
        close_ch = closing_for[open_ch]
        depth = 0
        pos = pm.end() - 1
        end_pos = len(masked_body)
        while pos < len(masked_body):
            ch = masked_body[pos]
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    end_pos = pos + 1
                    break
            pos += 1
        if _PANIC_STUB_PHRASE_RE.search(raw_body[pm.start() : end_pos]):
            return True
    for cm in _BROKEN_STUB_MARKER_RE.finditer(raw_body):
        if _BROKEN_STUB_PHRASE_RE.search(cm.group(0)):
            return True
    return False


def _find_sig_body_brace(masked: str, start: int) -> Tuple[int, int]:
    """Scan a Rust function/impl/trait header starting at `start` for its `{` or `;`.

    Tracks `paren_depth`, `bracket_depth`, and `angle_depth` (ignoring `>` in `->` and `=>`,
    clamping all depths at 0) so `[T; N]` / `[u8; 32]` array types never terminate early on `;`.
    Returns `(brace_pos, end_pos)` where `brace_pos` is `-1` if terminated by `;` or EOF.
    """
    n = len(masked)
    j = start
    paren_depth = 0
    bracket_depth = 0
    angle_depth = 0
    while j < n:
        ch = masked[j]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif ch == "<":
            angle_depth += 1
        elif ch == ">":
            if j == 0 or masked[j - 1] not in ("-", "="):
                angle_depth = max(0, angle_depth - 1)
        elif paren_depth == 0 and bracket_depth == 0 and angle_depth == 0:
            if ch == "{":
                return j, j
            if ch == ";":
                return -1, j
        j += 1
    return -1, j


def collect_exercise_todo_free_fns(
    exercise_src_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[str, str]:
    """Collect top-level free `pub fn` stubs from `exercise_src_dir/*.rs`.

    Matches functions whose body contains `todo!(` or an explicit broken-stub comment marker.
    Ignores methods inside `impl`, `trait`, or nested `mod` blocks (brace depth > 0)
    as well as helper functions that are already implemented.
    Returns a mapping of `{fn_name: source_path_str}`.
    """
    stubs: Dict[str, str] = {}
    if not exercise_src_dir.is_dir():
        return stubs

    for rs_file in sorted(exercise_src_dir.glob("*.rs")):
        if not rs_file.is_file():
            continue
        rel = (
            rs_file.relative_to(repo_root).as_posix()
            if repo_root is not None
            else rs_file.as_posix()
        )
        raw_text = rs_file.read_text(encoding="utf-8")
        masked = _mask_rust_strings_and_comments(raw_text)
        n = len(masked)
        depth = 0
        i = 0
        while i < n:
            ch = masked[i]
            if depth == 0 and ch == "p" and (i == 0 or not _is_ident_char(masked[i - 1])):
                m = _TOP_LEVEL_PUB_FN_RE.match(masked, i)
                if m is not None:
                    fn_name = m.group(1)
                    brace_pos, sig_end = _find_sig_body_brace(masked, m.end())
                    if brace_pos == -1:
                        i = sig_end + 1
                        continue
                    b_depth = 0
                    k = brace_pos
                    while k < n:
                        if masked[k] == "{":
                            b_depth += 1
                        elif masked[k] == "}":
                            b_depth -= 1
                            if b_depth == 0:
                                break
                        k += 1
                    masked_body = masked[brace_pos : k + 1]
                    raw_body = raw_text[brace_pos : k + 1]
                    if _is_unsolved_stub_body(masked_body, raw_body):
                        stubs[fn_name] = rel
                    i = k + 1
                    continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
            i += 1
    return stubs


def extract_free_fn_definitions(code: str) -> Set[str]:
    """Extract free `fn <name>` definitions from Rust code, ignoring `impl`/`trait` methods."""
    masked = _mask_rust_strings_and_comments(code)
    n = len(masked)
    found: Set[str] = set()
    block_stack: List[str] = []
    pending_impl_or_trait = False
    in_fn_signature = False
    paren_depth = 0
    bracket_depth = 0
    angle_depth = 0
    i = 0
    while i < n:
        ch = masked[i]
        at_zero_delims = paren_depth == 0 and bracket_depth == 0 and angle_depth == 0
        if (
            not in_fn_signature
            and at_zero_delims
            and ch in ("i", "t")
            and (i == 0 or not _is_ident_char(masked[i - 1]))
        ):
            m_it = _IMPL_OR_TRAIT_RE.match(masked, i)
            if m_it is not None:
                pending_impl_or_trait = True
                i = m_it.end()
                continue
        if ch == "f" and (i == 0 or not _is_ident_char(masked[i - 1])):
            m_fn = _FN_DEF_RE.match(masked, i)
            if m_fn is not None:
                in_impl_or_trait = bool(block_stack) and block_stack[-1] == "impl_or_trait"
                if not in_impl_or_trait and at_zero_delims:
                    found.add(m_fn.group(1))
                in_fn_signature = True
                pending_impl_or_trait = False
                angle_depth = 0
                i = m_fn.end()
                continue
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif ch == "<" and (in_fn_signature or pending_impl_or_trait):
            angle_depth += 1
        elif ch == ">" and (in_fn_signature or pending_impl_or_trait):
            if i == 0 or masked[i - 1] not in ("-", "="):
                angle_depth = max(0, angle_depth - 1)
        elif ch == "{":
            if at_zero_delims:
                block_stack.append("impl_or_trait" if pending_impl_or_trait else "other")
                pending_impl_or_trait = False
                in_fn_signature = False
                angle_depth = 0
        elif ch == "}":
            if at_zero_delims:
                if block_stack:
                    block_stack.pop()
                pending_impl_or_trait = False
                in_fn_signature = False
                angle_depth = 0
        elif ch == ";":
            if at_zero_delims:
                pending_impl_or_trait = False
                in_fn_signature = False
                angle_depth = 0
        i += 1
    return found


def discover_anti_spoiler_level_mappings(
    repo_root: pathlib.Path,
    errors: Optional[List[str]] = None,
) -> List[Tuple[str, str]]:
    """Deterministically pair every `level-NN-*` directory with `exercises/ex-NN-*/src`.

    Reports an error (when `errors` is provided) if duplicate level numbers exist,
    if a `level-NN-*` directory has no matching `exercises/ex-NN-*` crate, if an
    `exercises/ex-NN-*` crate has no matching `level-NN-*` directory, or if a paired
    exercise crate lacks a `src/` directory.
    """
    level_dirs: Dict[str, List[pathlib.Path]] = {}
    for entry in sorted(repo_root.iterdir()):
        if not entry.is_dir():
            continue
        m = ANTI_SPOILER_LEVEL_DIR_RE.match(entry.name)
        if m is not None:
            level_dirs.setdefault(m.group(1), []).append(entry)

    exercise_dirs: Dict[str, List[pathlib.Path]] = {}
    exercises_root = repo_root / "exercises"
    if exercises_root.is_dir():
        for entry in sorted(exercises_root.iterdir()):
            if not entry.is_dir():
                continue
            m = ANTI_SPOILER_EXERCISE_DIR_RE.match(entry.name)
            if m is not None:
                exercise_dirs.setdefault(m.group(1), []).append(entry)

    all_nums = sorted(set(level_dirs.keys()) | set(exercise_dirs.keys()))
    mappings: List[Tuple[str, str]] = []
    for num in all_nums:
        lvl_list = level_dirs.get(num, [])
        ex_list = exercise_dirs.get(num, [])
        if len(lvl_list) > 1:
            if errors is not None:
                names = ", ".join(p.name for p in lvl_list)
                errors.append(
                    f"anti-spoiler lint: duplicate level-{num}-* directories found: {names}"
                )
            continue
        if len(ex_list) > 1:
            if errors is not None:
                names = ", ".join(f"exercises/{p.name}" for p in ex_list)
                errors.append(
                    f"anti-spoiler lint: duplicate exercises/ex-{num}-* directories found: {names}"
                )
            continue
        if lvl_list and not ex_list:
            if errors is not None:
                errors.append(
                    f"{lvl_list[0].name}: anti-spoiler lint: level directory has no matching "
                    f"exercises/ex-{num}-* crate"
                )
            continue
        if ex_list and not lvl_list:
            if errors is not None:
                errors.append(
                    f"exercises/{ex_list[0].name}: anti-spoiler lint: exercise crate has no matching "
                    f"level-{num}-* directory"
                )
            continue
        lvl_dir = lvl_list[0]
        ex_dir = ex_list[0]
        ex_src = ex_dir / "src"
        if not ex_src.is_dir():
            if errors is not None:
                errors.append(
                    f"exercises/{ex_dir.name}: anti-spoiler lint: paired exercise crate is missing "
                    "its src/ directory"
                )
            continue
        mappings.append((lvl_dir.name, f"exercises/{ex_dir.name}/src"))
    return mappings


def _is_impl_item_start(masked: str, pos: int) -> bool:
    """Return True if `impl` at `pos` starts an `impl` item rather than an `impl Trait` type."""
    j = pos - 1
    while j >= 0 and masked[j].isspace():
        j -= 1
    if j < 0:
        return True
    prev_ch = masked[j]
    if prev_ch in (";", "{", "}", "]"):
        return True
    if _is_ident_char(prev_ch):
        k = j
        while k >= 0 and _is_ident_char(masked[k]):
            k -= 1
        prev_word = masked[k + 1 : j + 1]
        if prev_word in ("unsafe", "default"):
            return True
    return False


def _split_impl_header_trait_and_target(header: str) -> Tuple[Optional[str], Optional[str]]:
    """Strip leading `<...>` generics and trailing `where ...` from an `impl` header,
    ignoring `>` in `->` and `=>`, and return `(trait_part, target_part)`.

    For inherent impls (`impl<...> Type`), returns `(None, target_part)`.
    For trait impls (`impl<...> Trait for Type`), returns `(trait_part, target_part)`.
    """
    s = header.strip()
    if not s:
        return None, None
    if s.startswith("<"):
        angle_depth = 0
        paren_depth = 0
        bracket_depth = 0
        idx = 0
        while idx < len(s):
            ch = s[idx]
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth = max(0, paren_depth - 1)
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == "<":
                angle_depth += 1
            elif ch == ">":
                if idx == 0 or s[idx - 1] not in ("-", "="):
                    angle_depth = max(0, angle_depth - 1)
                    if angle_depth == 0 and paren_depth == 0 and bracket_depth == 0:
                        s = s[idx + 1 :].strip()
                        break
            idx += 1
    s = re.split(r"\bwhere\b", s, maxsplit=1)[0].strip()
    if not s:
        return None, None
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    for_pos = -1
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif ch == "<":
            angle_depth += 1
        elif ch == ">":
            if i == 0 or s[i - 1] not in ("-", "="):
                angle_depth = max(0, angle_depth - 1)
        elif (
            angle_depth == 0
            and paren_depth == 0
            and bracket_depth == 0
            and s[i : i + 3] == "for"
        ):
            before_ok = i == 0 or not _is_ident_char(s[i - 1])
            after_ok = i + 3 == len(s) or not _is_ident_char(s[i + 3])
            if before_ok and after_ok:
                for_pos = i
                break
        i += 1
    if for_pos != -1:
        return s[:for_pos].strip(), s[for_pos + 3 :].strip()
    return None, s


def _parse_impl_target_type(header: str) -> Optional[str]:
    """Extract the target type identifier from an `impl` header (inherent or trait impl)."""
    _trait_part, target_part = _split_impl_header_trait_and_target(header)
    if not target_part:
        return None
    base = target_part.split("<", 1)[0].strip()
    idents = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", base)
    return idents[-1] if idents else None


def _parse_impl_trait_name(header: str) -> Optional[str]:
    """Extract the trait identifier from a trait `impl Trait for Type` header (None for inherent impls)."""
    trait_part, _target_part = _split_impl_header_trait_and_target(header)
    if not trait_part:
        return None
    base = trait_part.split("<", 1)[0].strip()
    idents = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", base)
    return idents[-1] if idents else None


def _scan_block_methods(
    masked_body: str,
    raw_body: str,
    owner_name: str,
    *,
    require_unsolved_stub: bool,
) -> Set[Tuple[str, str]]:
    """Scan the interior of an `impl` or `trait` block for `(owner_name, fn_name)` methods."""
    found: Set[Tuple[str, str]] = set()
    bn = len(masked_body)
    bi = 0
    bd = 0
    while bi < bn:
        bch = masked_body[bi]
        if bd == 0 and bch == "f" and (bi == 0 or not _is_ident_char(masked_body[bi - 1])):
            mf = _FN_DEF_RE.match(masked_body, bi)
            if mf is not None:
                fn_name = mf.group(1)
                fbrace, fsig_end = _find_sig_body_brace(masked_body, mf.end())
                if fbrace != -1:
                    fd = 0
                    fk = fbrace
                    while fk < bn:
                        if masked_body[fk] == "{":
                            fd += 1
                        elif masked_body[fk] == "}":
                            fd -= 1
                            if fd == 0:
                                break
                        fk += 1
                    f_masked_body = masked_body[fbrace : fk + 1]
                    f_raw_body = raw_body[fbrace : fk + 1]
                    if not require_unsolved_stub or _is_unsolved_stub_body(f_masked_body, f_raw_body):
                        found.add((owner_name, fn_name))
                    bi = fk + 1
                    continue
                bi = fsig_end + 1
                continue
        if bch == "{":
            bd += 1
        elif bch == "}":
            bd = max(0, bd - 1)
        bi += 1
    return found


def _scan_impl_methods_in_masked(
    masked: str,
    *,
    top_level_only: bool,
    require_todo: bool,
    raw_code: Optional[str] = None,
) -> Set[Tuple[str, str]]:
    """Scan masked Rust code for `(Type, method)` definitions inside `impl` blocks."""
    raw = raw_code if raw_code is not None else masked
    n = len(masked)
    found: Set[Tuple[str, str]] = set()
    depth = 0
    i = 0
    while i < n:
        ch = masked[i]
        if (
            (not top_level_only or depth == 0)
            and ch == "i"
            and (i == 0 or not _is_ident_char(masked[i - 1]))
            and masked[i : i + 4] == "impl"
            and (i + 4 == n or not _is_ident_char(masked[i + 4]))
            and _is_impl_item_start(masked, i)
        ):
            j, _ = _find_sig_body_brace(masked, i + 4)
            if j != -1:
                target_type = _parse_impl_target_type(masked[i + 4 : j])
                b_depth = 0
                k = j
                while k < n:
                    if masked[k] == "{":
                        b_depth += 1
                    elif masked[k] == "}":
                        b_depth -= 1
                        if b_depth == 0:
                            break
                    k += 1
                if target_type is not None:
                    found.update(
                        _scan_block_methods(
                            masked[j + 1 : k],
                            raw[j + 1 : k],
                            target_type,
                            require_unsolved_stub=require_todo,
                        )
                    )
                i = k + 1
                continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        i += 1
    return found


def _scan_trait_methods_in_masked(
    masked: str,
    *,
    top_level_only: bool,
    require_unsolved_stub: bool,
    include_trait_impls: bool,
    raw_code: Optional[str] = None,
) -> Set[Tuple[str, str]]:
    """Scan masked Rust code for `(TraitName, method)` definitions in `trait` blocks
    (and optionally `impl TraitName for Type` blocks).
    """
    raw = raw_code if raw_code is not None else masked
    n = len(masked)
    found: Set[Tuple[str, str]] = set()
    depth = 0
    i = 0
    while i < n:
        ch = masked[i]
        if (
            (not top_level_only or depth == 0)
            and ch == "t"
            and (i == 0 or not _is_ident_char(masked[i - 1]))
        ):
            mt = _TRAIT_DEF_RE.match(masked, i)
            if mt is not None:
                trait_name = mt.group(1)
                j, _ = _find_sig_body_brace(masked, mt.end())
                if j != -1:
                    b_depth = 0
                    k = j
                    while k < n:
                        if masked[k] == "{":
                            b_depth += 1
                        elif masked[k] == "}":
                            b_depth -= 1
                            if b_depth == 0:
                                break
                        k += 1
                    found.update(
                        _scan_block_methods(
                            masked[j + 1 : k],
                            raw[j + 1 : k],
                            trait_name,
                            require_unsolved_stub=require_unsolved_stub,
                        )
                    )
                    i = k + 1
                    continue
        if (
            include_trait_impls
            and (not top_level_only or depth == 0)
            and ch == "i"
            and (i == 0 or not _is_ident_char(masked[i - 1]))
            and masked[i : i + 4] == "impl"
            and (i + 4 == n or not _is_ident_char(masked[i + 4]))
            and _is_impl_item_start(masked, i)
        ):
            j, _ = _find_sig_body_brace(masked, i + 4)
            if j != -1:
                trait_name = _parse_impl_trait_name(masked[i + 4 : j])
                b_depth = 0
                k = j
                while k < n:
                    if masked[k] == "{":
                        b_depth += 1
                    elif masked[k] == "}":
                        b_depth -= 1
                        if b_depth == 0:
                            break
                    k += 1
                if trait_name is not None:
                    found.update(
                        _scan_block_methods(
                            masked[j + 1 : k],
                            raw[j + 1 : k],
                            trait_name,
                            require_unsolved_stub=require_unsolved_stub,
                        )
                    )
                i = k + 1
                continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        i += 1
    return found


def collect_exercise_todo_impl_methods(
    exercise_src_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[Tuple[str, str], str]:
    """Collect top-level `impl` method stubs containing `todo!(` or a broken-stub marker from `exercise_src_dir/*.rs`.

    Covers both inherent `impl Type` and trait `impl Trait for Type` blocks at brace depth 0.
    Returns a mapping of `{(TypeName, method_name): source_path_str}`.
    """
    stubs: Dict[Tuple[str, str], str] = {}
    if not exercise_src_dir.is_dir():
        return stubs

    for rs_file in sorted(exercise_src_dir.glob("*.rs")):
        if not rs_file.is_file():
            continue
        rel = (
            rs_file.relative_to(repo_root).as_posix()
            if repo_root is not None
            else rs_file.as_posix()
        )
        raw_text = rs_file.read_text(encoding="utf-8")
        masked = _mask_rust_strings_and_comments(raw_text)
        for pair in sorted(
            _scan_impl_methods_in_masked(
                masked, top_level_only=True, require_todo=True, raw_code=raw_text
            )
        ):
            stubs[pair] = rel
    return stubs


def extract_impl_method_definitions(code: str) -> Set[Tuple[str, str]]:
    """Extract `(TypeName, method_name)` definitions from `impl` blocks in Rust code."""
    masked = _mask_rust_strings_and_comments(code)
    return _scan_impl_methods_in_masked(masked, top_level_only=False, require_todo=False)


def collect_exercise_todo_trait_methods(
    exercise_src_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[Tuple[str, str], str]:
    """Collect top-level `trait` default method stubs containing `todo!(` or a broken-stub marker."""
    stubs: Dict[Tuple[str, str], str] = {}
    if not exercise_src_dir.is_dir():
        return stubs

    for rs_file in sorted(exercise_src_dir.glob("*.rs")):
        if not rs_file.is_file():
            continue
        rel = (
            rs_file.relative_to(repo_root).as_posix()
            if repo_root is not None
            else rs_file.as_posix()
        )
        raw_text = rs_file.read_text(encoding="utf-8")
        masked = _mask_rust_strings_and_comments(raw_text)
        for pair in sorted(
            _scan_trait_methods_in_masked(
                masked,
                top_level_only=True,
                require_unsolved_stub=True,
                include_trait_impls=False,
                raw_code=raw_text,
            )
        ):
            stubs[pair] = rel
    return stubs


def extract_trait_method_definitions(code: str) -> Set[Tuple[str, str]]:
    """Extract `(TraitName, method_name)` definitions from `trait` blocks and `impl Trait for Type` blocks."""
    masked = _mask_rust_strings_and_comments(code)
    return _scan_trait_methods_in_masked(
        masked,
        top_level_only=False,
        require_unsolved_stub=False,
        include_trait_impls=True,
    )


def verify_lesson_exercise_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
    level_mappings: Optional[Sequence[Tuple[str, str]]] = None,
) -> None:
    """Fail if any positive fenced `rust` block in level lessons defines an unsolved
    exercise stub (a top-level free `pub fn`, a type-qualified `impl` method, or a
    trait-qualified `trait` method containing `todo!(` or an explicit broken-stub marker)
    from that level's exercise crate.

    Auto-discovers all `level-NN-*` <-> `exercises/ex-NN-*/src` pairs when
    `level_mappings` is None, reporting any unpaired level or exercise crate.
    Exempts near-miss blocks (`compile_fail` / `runtime_fail`) and unrelated types/traits.
    """
    if level_mappings is None:
        resolved_mappings: Sequence[Tuple[str, str]] = discover_anti_spoiler_level_mappings(
            repo_root, errors
        )
    else:
        resolved_mappings = level_mappings

    for level_dir_rel, exercise_src_rel in resolved_mappings:
        level_dir = repo_root / level_dir_rel
        exercise_src_dir = repo_root / exercise_src_rel
        if not level_dir.is_dir() or not exercise_src_dir.is_dir():
            continue
        todo_free_stubs = collect_exercise_todo_free_fns(exercise_src_dir, repo_root=repo_root)
        todo_impl_stubs = collect_exercise_todo_impl_methods(exercise_src_dir, repo_root=repo_root)
        todo_trait_stubs = collect_exercise_todo_trait_methods(exercise_src_dir, repo_root=repo_root)
        if not todo_free_stubs and not todo_impl_stubs and not todo_trait_stubs:
            continue
        for md_file in sorted(level_dir.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = md_file.read_text(encoding="utf-8")
            rel_md = md_file.relative_to(repo_root).as_posix()
            for block in extract_fenced_blocks(md_file, text):
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                expectation, _ = classify_block(block)
                if expectation in ("compile_fail", "runtime_fail"):
                    continue
                if todo_free_stubs:
                    defined_fns = extract_free_fn_definitions(block.body)
                    for fn_name in sorted(defined_fns & todo_free_stubs.keys()):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: positive Rust block "
                            f"defines unsolved exercise stub 'fn {fn_name}' from "
                            f"{todo_free_stubs[fn_name]}"
                        )
                if todo_impl_stubs:
                    defined_impls = extract_impl_method_definitions(block.body)
                    for type_name, method_name in sorted(defined_impls & todo_impl_stubs.keys()):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: positive Rust block "
                            f"defines unsolved exercise impl stub 'impl {type_name}::{method_name}' "
                            f"from {todo_impl_stubs[(type_name, method_name)]}"
                        )
                if todo_trait_stubs:
                    defined_traits = extract_trait_method_definitions(block.body)
                    for trait_name, method_name in sorted(defined_traits & todo_trait_stubs.keys()):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: positive Rust block "
                            f"defines unsolved exercise trait stub 'trait {trait_name}::{method_name}' "
                            f"from {todo_trait_stubs[(trait_name, method_name)]}"
                        )


_CHALLENGE_HEADING_RE = re.compile(r"^##\s+تحدي\b")
_CHALLENGE_NEXT_SECTION_RE = re.compile(r"^(?:##\s+|---\s*$)")
_CHALLENGE_DETAILS_OPEN_RE = re.compile(r"<details\b", re.I)
_CHALLENGE_BACKTICK_RE = re.compile(r"`([^`\n]+)`")
_CHALLENGE_FN_PREFIX_RE = re.compile(
    r"^(?:#\[[^\]]+\]\s*)*"
    r"(?:pub(?:\([^)]*\))?\s+)?"
    r"(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?"
    r'(?:extern\s+"[^"]*"\s+)?'
    r"fn\s+([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)
_CHALLENGE_QUALIFIED_PREFIX_RE = re.compile(
    r"^([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?::([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)
_CHALLENGE_BARE_PREFIX_RE = re.compile(
    r"^([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)
_CHALLENGE_SELF_PARAM_RE = re.compile(
    r"^\s*(?:&\s*(?:'[a-z_][a-z0-9_]*\s+)?(?:mut\s+)?|mut\s+)?self\b"
)
_CHALLENGE_TYPED_PARAM_RE = re.compile(r"\b[a-z_][a-z0-9_]*\s*:\s*[^,\s]")
_CHALLENGE_IMPL_HEADER_RE = re.compile(
    r"^impl(?:\s*<[^>]*>)?\s+(?:([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?\s+for\s+)?([A-Z][A-Za-z0-9_]*)"
)
_CHALLENGE_TRAIT_INLINE_RE = re.compile(
    r"^trait\s+([A-Z][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\{(.*)\}\s*$"
)
_CHALLENGE_TYPE_IDENT_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+([A-Z][A-Za-z0-9_]*)\b"
    r"|^([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?(?:\s*[\{\(].*)?$"
)
_CHALLENGE_TRAIT_CTX_BEFORE_RE = re.compile(r"(?:سمة|لسمة|السمة|trait)\s*$", re.I)
_CHALLENGE_TYPE_CTX_BEFORE_RE = re.compile(
    r"(?:هيكلًا|هيكل|تعدادًا|تعداد|نوعًا|نوع|كتلة|إلى|على|فوق|لـ|لنوع|للهيكل|struct|enum|type|for)\s*$",
    re.I,
)
_CHALLENGE_TYPE_CTX_AFTER_RE = re.compile(r"^(?:يملك|تملك|يحوي|تحوي)\b")
_CHALLENGE_CREATE_FN_BEFORE_RE = re.compile(
    r"(?:اكتب|عرّف|أضف|نفّذ|طبّق|write|define|implement|add)\s+"
    r"(?:(?:دالة|function)(?:\s+(?:آمنة|مساعدة|عامة|مستقلة))*\s*)?$",
    re.I,
)
_CHALLENGE_BARE_IDENT_CREATE_RE = re.compile(
    r"(?:اكتب|عرّف|نفّذ|write|define|implement)\s+(?:دالة|function)\s*$",
    re.I,
)
_CHALLENGE_HELPER_BEFORE_RE = re.compile(
    r"(?:باستخدام|عبر|مثل|من|using|via)\s+(?:دالة\s+)?$",
    re.I,
)


def _split_balanced_parens(span: str, open_idx: int) -> Optional[Tuple[str, str]]:
    """Given `span[open_idx] == '('`, return `(inside_parens, after_close_paren)`."""
    depth = 0
    for idx in range(open_idx, len(span)):
        ch = span[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return span[open_idx + 1 : idx], span[idx + 1 :].strip()
    return None


def extract_lesson_challenge_prompt(text: str) -> Tuple[Optional[int], str]:
    """Locate `## تحدي` outside fenced code blocks and return `(line_no, prompt_before_details)`."""
    lines = text.splitlines(keepends=True)
    in_fence = False
    fence_char = ""
    fence_len = 0
    challenge_line: Optional[int] = None
    prompt_lines: List[str] = []

    for idx, line in enumerate(lines, 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                if challenge_line is not None:
                    prompt_lines.append(line)
                continue
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
            if challenge_line is not None:
                prompt_lines.append(line)
            continue

        if challenge_line is None:
            if _CHALLENGE_HEADING_RE.match(line):
                challenge_line = idx
        else:
            if _CHALLENGE_DETAILS_OPEN_RE.search(line) or _CHALLENGE_NEXT_SECTION_RE.match(line):
                break
            prompt_lines.append(line)

    if challenge_line is None:
        return None, ""
    return challenge_line, "".join(prompt_lines)


def extract_challenge_requested_symbols(
    prompt: str,
) -> Tuple[Set[str], Set[Tuple[str, str]], Set[Tuple[str, str]]]:
    """Parse a `## تحدي` prompt (before `<details>`) for requested free functions,
    `(TypeName, method_name)` impl methods, and `(TraitName, method_name)` trait methods."""
    free_fns: Set[str] = set()
    impl_methods: Set[Tuple[str, str]] = set()
    trait_methods: Set[Tuple[str, str]] = set()
    current_ctx: Optional[Tuple[str, ...]] = None

    def _record_signature(name: str, params: str, rest: str) -> None:
        if name == "main":
            return
        has_self = bool(_CHALLENGE_SELF_PARAM_RE.match(params))
        has_self_ret = bool(re.search(r"\bSelf\b", rest))
        if has_self or (has_self_ret and current_ctx is not None):
            if current_ctx is not None:
                if current_ctx[0] == "trait":
                    trait_methods.add((current_ctx[1], name))
                elif current_ctx[0] == "type":
                    impl_methods.add((current_ctx[1], name))
                elif current_ctx[0] == "impl_trait":
                    trait_methods.add((current_ctx[1], name))
                    impl_methods.add((current_ctx[2], name))
        else:
            free_fns.add(name)

    for m in _CHALLENGE_BACKTICK_RE.finditer(prompt):
        span = m.group(1).strip()
        before = prompt[max(0, m.start() - 60) : m.start()].rstrip()
        after = prompt[m.end() : min(len(prompt), m.end() + 30)].lstrip()

        m_trait = _CHALLENGE_TRAIT_INLINE_RE.match(span)
        if m_trait is not None:
            trait_name = m_trait.group(1)
            current_ctx = ("trait", trait_name)
            for m_fn in re.finditer(r"\bfn\s+([a-z_][a-z0-9_]*)\b", m_trait.group(2)):
                if m_fn.group(1) != "main":
                    trait_methods.add((trait_name, m_fn.group(1)))
            continue

        m_impl = _CHALLENGE_IMPL_HEADER_RE.match(span)
        if m_impl is not None:
            if m_impl.group(1):
                current_ctx = ("impl_trait", m_impl.group(1), m_impl.group(2))
            else:
                current_ctx = ("type", m_impl.group(2))
            continue

        m_type = _CHALLENGE_TYPE_IDENT_RE.match(span)
        if m_type is not None and "::" not in span and "(" not in span.split("{", 1)[0]:
            type_name = m_type.group(1) or m_type.group(2)
            if _CHALLENGE_TRAIT_CTX_BEFORE_RE.search(before):
                current_ctx = ("trait", type_name)
                continue
            if _CHALLENGE_TYPE_CTX_BEFORE_RE.search(before) or _CHALLENGE_TYPE_CTX_AFTER_RE.match(after):
                current_ctx = ("type", type_name)
                continue

        m_fn = _CHALLENGE_FN_PREFIX_RE.match(span)
        if m_fn is not None:
            split = _split_balanced_parens(span, m_fn.end() - 1)
            if split is not None:
                _record_signature(m_fn.group(1), split[0], split[1])
            continue

        m_qual = _CHALLENGE_QUALIFIED_PREFIX_RE.match(span)
        if m_qual is not None and not _CHALLENGE_HELPER_BEFORE_RE.search(before):
            split = _split_balanced_parens(span, m_qual.end() - 1)
            if split is not None:
                params, rest = split
                is_sig = (
                    bool(_CHALLENGE_SELF_PARAM_RE.match(params))
                    or bool(_CHALLENGE_TYPED_PARAM_RE.search(params))
                    or ("->" in rest)
                )
                if is_sig and m_qual.group(2) != "main":
                    impl_methods.add((m_qual.group(1), m_qual.group(2)))
            continue

        m_bare = _CHALLENGE_BARE_PREFIX_RE.match(span)
        if m_bare is not None and not _CHALLENGE_HELPER_BEFORE_RE.search(before):
            split = _split_balanced_parens(span, m_bare.end() - 1)
            if split is not None:
                params, rest = split
                has_self = bool(_CHALLENGE_SELF_PARAM_RE.match(params))
                has_typed = bool(_CHALLENGE_TYPED_PARAM_RE.search(params))
                has_arrow = "->" in rest
                is_empty_created = params.strip() == "" and bool(
                    _CHALLENGE_CREATE_FN_BEFORE_RE.search(before)
                )
                if has_self or has_typed or has_arrow or is_empty_created:
                    _record_signature(m_bare.group(1), params, rest)
            continue

        if re.match(r"^[a-z_][a-z0-9_]*$", span) and span != "main":
            if _CHALLENGE_BARE_IDENT_CREATE_RE.search(before):
                free_fns.add(span)

    return free_fns, impl_methods, trait_methods


def verify_lesson_challenge_self_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Fail if any earlier positive fenced `rust` block (before `## تحدي`) in a lesson
    already defines a free function, `impl` method, or `trait` method requested by that
    lesson's own `## تحدي` prompt.

    Scans all lesson files (`level-NN-*/*.md`, excluding `README.md`) across all 12 levels.
    Exempts near-miss blocks (`compile_fail` / `runtime_fail`) and blocks inside or after
    the `## تحدي` section (such as its `<details>` hidden solution).
    """
    for entry in sorted(repo_root.iterdir()):
        if not entry.is_dir() or ANTI_SPOILER_LEVEL_DIR_RE.match(entry.name) is None:
            continue
        for md_file in sorted(entry.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = md_file.read_text(encoding="utf-8")
            challenge_line_no, prompt = extract_lesson_challenge_prompt(text)
            if challenge_line_no is None or not prompt.strip():
                continue
            req_free_fns, req_impl_methods, req_trait_methods = (
                extract_challenge_requested_symbols(prompt)
            )
            if not req_free_fns and not req_impl_methods and not req_trait_methods:
                continue
            rel_md = md_file.relative_to(repo_root).as_posix()
            for block in extract_fenced_blocks(md_file, text):
                if block.line_no >= challenge_line_no:
                    continue
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                expectation, _ = classify_block(block)
                if expectation in ("compile_fail", "runtime_fail"):
                    continue
                if req_free_fns:
                    defined_fns = extract_free_fn_definitions(block.body)
                    for fn_name in sorted(defined_fns & req_free_fns):
                        errors.append(
                            f"{rel_md}:{block.line_no}: challenge self-spoiler lint: positive Rust "
                            f"block before '## تحدي' defines requested free function 'fn {fn_name}'"
                        )
                if req_impl_methods:
                    defined_impls = extract_impl_method_definitions(block.body)
                    for type_name, method_name in sorted(defined_impls & req_impl_methods):
                        errors.append(
                            f"{rel_md}:{block.line_no}: challenge self-spoiler lint: positive Rust "
                            f"block before '## تحدي' defines requested impl method "
                            f"'impl {type_name}::{method_name}'"
                        )
                if req_trait_methods:
                    defined_traits = extract_trait_method_definitions(block.body)
                    for trait_name, method_name in sorted(defined_traits & req_trait_methods):
                        errors.append(
                            f"{rel_md}:{block.line_no}: challenge self-spoiler lint: positive Rust "
                            f"block before '## تحدي' defines requested trait method "
                            f"'trait {trait_name}::{method_name}'"
                        )


_TRAIT_DEF_RE = re.compile(r"\btrait\s+([A-Z][A-Za-z0-9_]*)\b")
_CROSS_LEVEL_DRILL_IGNORED_TRAITS: frozenset[str] = frozenset({"Sealed"})
_CROSS_LEVEL_DRILL_IGNORED_FNS: frozenset[str] = frozenset({"main"})
_DRILL_TOP_LEVEL_TYPE_RE = re.compile(
    r"\b(?:struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_UNIFIED_DRILL_IGNORED_SYMBOLS: frozenset[str] = frozenset(
    {
        "main",
        "new",
        "get",
        "default",
        "from",
        "into",
        "fmt",
        "drop",
        "clone",
        "len",
        "byte_len",
        "Sealed",
        "Unverified",
        "run",
        "assert_send",
    }
)


def _extract_top_level_rust_symbols(code: str) -> Set[str]:
    """Extract top-level free `fn`, `struct`, `enum`, and `trait` names from Rust code.

    Ignores methods inside `impl`/`trait` blocks and comments/string literals.
    """
    masked = _scan_rust2024_source(code).masked_code
    free_fns = extract_free_fn_definitions(code)
    type_or_trait = {m.group(1) for m in _DRILL_TOP_LEVEL_TYPE_RE.finditer(masked)}
    return (free_fns | type_or_trait) - _UNIFIED_DRILL_IGNORED_SYMBOLS


def _collect_unified_drill_symbols(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
) -> Dict[str, str]:
    """Collect `{symbol: rel_drill_path}` for top-level items in `drills/*.rs` and `src/*drill*.rs`."""
    symbols: Dict[str, str] = {}
    drill_files: List[pathlib.Path] = []
    drills_dir = crate_dir / "drills"
    if drills_dir.is_dir():
        drill_files.extend(sorted(p for p in drills_dir.glob("*.rs") if p.is_file()))
    src_dir = crate_dir / "src"
    if src_dir.is_dir():
        drill_files.extend(
            sorted(
                p
                for p in src_dir.rglob("*.rs")
                if p.is_file() and "drill" in p.stem.lower()
            )
        )
    for drill_file in drill_files:
        rel_drill = drill_file.relative_to(repo_root).as_posix()
        drill_text = drill_file.read_text(encoding="utf-8")
        for sym in sorted(_extract_top_level_rust_symbols(drill_text)):
            symbols.setdefault(sym, rel_drill)
    return symbols


def verify_cross_level_drill_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
    level_mappings: Optional[Sequence[Tuple[str, str]]] = None,
) -> None:
    """Unified 12-level drill anti-spoiler gate.

    Dynamically extracts top-level drill symbols (`fn`, `struct`, `enum`, `trait`) from
    every level's `exercises/ex-*/drills/*.rs` (and any `exercises/ex-*/src/*drill*.rs`
    modules) and fails if any compilable (non-`compile_fail`/non-`runtime_fail`) Rust
    block in that level's lessons defines a colliding drill symbol.
    """
    if level_mappings is None:
        resolved_mappings: Sequence[Tuple[str, str]] = discover_anti_spoiler_level_mappings(
            repo_root, []
        )
    else:
        resolved_mappings = level_mappings

    for level_dir_rel, exercise_src_rel in resolved_mappings:
        level_dir = repo_root / level_dir_rel
        crate_dir = (repo_root / exercise_src_rel).parent
        if not level_dir.is_dir() or not crate_dir.is_dir():
            continue

        drill_symbols = _collect_unified_drill_symbols(crate_dir, repo_root)
        if not drill_symbols:
            continue

        for md_file in sorted(level_dir.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = md_file.read_text(encoding="utf-8")
            rel_md = md_file.relative_to(repo_root).as_posix()
            for block in extract_fenced_blocks(md_file, text):
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                expectation, _ = classify_block(block)
                if expectation in ("compile_fail", "runtime_fail"):
                    continue
                block_symbols = _extract_top_level_rust_symbols(block.body)
                if not block_symbols:
                    continue
                matched = sorted(block_symbols & drill_symbols.keys())
                if not matched:
                    continue
                by_drill: Dict[str, List[str]] = {}
                for sym in matched:
                    by_drill.setdefault(drill_symbols[sym], []).append(sym)
                for rel_drill, syms in sorted(by_drill.items()):
                    syms_str = ", ".join(f"`{s}`" for s in syms)
                    errors.append(
                        f"{rel_md}:{block.line_no}: cross-level drill anti-spoiler lint: "
                        f"compilable Rust block defines drill symbol(s) {syms_str} "
                        f"from {rel_drill}; refactor lesson example to an orthogonal domain"
                    )


_DRILL_HARNESS_DRIVER_RE = re.compile(
    r"\b(?:add_lib_with_driver|add_lib_with_driver_contract|compile_and_run_driver)\s*\("
)
_DRILL_LEGACY_SOURCE_GUARD_RE = re.compile(
    r"\b(?:with_source_guard|with_parsed_guard|add_with_contract)\s*\("
)
_DRILL_LEGACY_BINARY_RE = re.compile(
    r"\b(?:add_binary_contract|add_binary|binary_drills)\s*\(|\bDrillKind\s*::\s*Binary\b"
)
# Temporary allowlist for crates pending migration off legacy binary drill harnesses.
_DRILL_BINARY_HARNESS_ALLOWLIST = frozenset({"ex-10-nostd-mmio"})


def verify_drill_harness_guard_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every `exercises/ex-*` crate with `drills/*.rs` isolates behavioral assertions
    in an immutable crate-owned driver (`add_lib_with_driver(...)`,
    `add_lib_with_driver_contract(...)`, or `compile_and_run_driver(...)`) and rejects
    legacy self-hosted binary drill APIs (`add_binary_contract`, `add_binary`,
    `binary_drills`, `DrillKind::Binary`) outside `_DRILL_BINARY_HARNESS_ALLOWLIST`."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    for crate_dir in sorted(exercises_dir.iterdir()):
        if not crate_dir.is_dir() or not crate_dir.name.startswith("ex-"):
            continue
        drills_dir = crate_dir / "drills"
        if not drills_dir.is_dir():
            continue
        drill_files = [p for p in drills_dir.glob("*.rs") if p.is_file()]
        if not drill_files:
            continue

        is_allowlisted = crate_dir.name in _DRILL_BINARY_HARNESS_ALLOWLIST
        has_driver_guard = False
        has_legacy_source_guard = False
        legacy_binary_hits: List[str] = []

        for subdir_name in ("src", "tests"):
            subdir = crate_dir / subdir_name
            if not subdir.is_dir():
                continue
            for rs_file in sorted(subdir.rglob("*.rs")):
                if not rs_file.is_file():
                    continue
                masked = _mask_rust_strings_and_comments(rs_file.read_text(encoding="utf-8"))
                if _DRILL_HARNESS_DRIVER_RE.search(masked):
                    has_driver_guard = True
                if _DRILL_LEGACY_SOURCE_GUARD_RE.search(masked):
                    has_legacy_source_guard = True
                if not is_allowlisted:
                    match = _DRILL_LEGACY_BINARY_RE.search(masked)
                    if match:
                        rel_path = rs_file.relative_to(repo_root).as_posix()
                        legacy_binary_hits.append(f"{rel_path} ({match.group(0).strip()})")

        if is_allowlisted:
            if not (has_driver_guard or has_legacy_source_guard):
                errors.append(
                    f"exercises/{crate_dir.name}: drill-stub-guard lint: crate has drills/*.rs "
                    "without wiring `with_source_guard(...)`, `add_lib_with_driver(...)`, or a "
                    "test-owned driver harness (empty `fn main() {}` or `#![no_std]` stub could silently pass)"
                )
            continue

        if not has_driver_guard:
            errors.append(
                f"exercises/{crate_dir.name}: drill-stub-guard lint: crate has drills/*.rs "
                "without wiring a driver-isolated harness (`add_lib_with_driver(...)`, "
                "`add_lib_with_driver_contract(...)`, or `compile_and_run_driver(...)`); "
                "`with_source_guard(...)` alone does not prevent behavioral assertion tampering"
            )

        for hit in legacy_binary_hits:
            errors.append(
                f"exercises/{crate_dir.name}: drill-binary-harness lint: legacy binary drill API "
                f"found in {hit}; migrate drills to `add_lib_with_driver_contract(...)` so "
                "behavioral assertions live in an immutable crate-owned driver"
            )


_EXERCISE_TEST_FALLBACK_RE = re.compile(
    r"(?:\bmod\s+standalone_fallback\b|\bstandalone_fallback\s*::|#\s*\[\s*cfg\s*\(\s*not\s*\(\s*test\s*\)\s*\)\s*\])"
)


def verify_no_exercise_test_fallback_engines(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ban `standalone_fallback` modules and `#[cfg(not(test))]` engine branches in `exercises/ex-*/tests/`."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    for crate_dir in sorted(exercises_dir.iterdir()):
        if not crate_dir.is_dir() or not crate_dir.name.startswith("ex-"):
            continue
        tests_dir = crate_dir / "tests"
        if not tests_dir.is_dir():
            continue
        for rs_file in sorted(tests_dir.rglob("*.rs")):
            if not rs_file.is_file():
                continue
            masked = _mask_rust_strings_and_comments(rs_file.read_text(encoding="utf-8"))
            m = _EXERCISE_TEST_FALLBACK_RE.search(masked)
            if m is not None:
                rel = rs_file.relative_to(repo_root).as_posix()
                errors.append(
                    f"{rel}: exercise-test-fallback lint: forbidden `{m.group(0).strip()}` "
                    "dual/fallback test engine branch in `exercises/ex-*/tests/`; use a single "
                    "`ex_guard_kit::ParsedSource` verifier unconditionally"
                )


_DRILL_SUITE_FAILED_FILE_RE = re.compile(r"\[([^\[\]\s]+\.rs)\]")


def verify_drill_stub_rejection(
    repo_root: pathlib.Path,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Copy `exercises/` to a temp dir, pre-build test binaries once into a shared
    `--target-dir`, then stub ONE `drills/*.rs` file at a time (`fn main() {}` or
    `#![no_std]`), restore it in `try/finally`, and assert `cargo test -p <crate>
    drills_compile_and_pass` rejects that specific stubbed drill."""
    exercises_dir = repo_root / "exercises"
    if not (exercises_dir / "Cargo.toml").is_file():
        return

    with tempfile.TemporaryDirectory(prefix="verify_drill_stub_rejection_") as tmp:
        tmp_root = pathlib.Path(tmp)
        tmp_exercises = tmp_root / "exercises"
        shutil.copytree(
            exercises_dir,
            tmp_exercises,
            ignore=shutil.ignore_patterns("target"),
        )
        shared_target_dir = tmp_root / "target"
        tmp_manifest = tmp_exercises / "Cargo.toml"
        has_lockfile = (tmp_exercises / "Cargo.lock").is_file()

        crates_with_drills: List[Tuple[str, str, List[pathlib.Path]]] = []
        for crate_dir in sorted(tmp_exercises.iterdir()):
            if not crate_dir.is_dir() or not crate_dir.name.startswith("ex-"):
                continue
            drills_dir = crate_dir / "drills"
            if not drills_dir.is_dir():
                continue
            drill_files = sorted(p for p in drills_dir.glob("*.rs") if p.is_file())
            if not drill_files:
                continue

            pkg_name = crate_dir.name
            crate_manifest = crate_dir / "Cargo.toml"
            if crate_manifest.is_file():
                m = CARGO_TOML_PACKAGE_NAME_RE.search(crate_manifest.read_text(encoding="utf-8"))
                if m:
                    pkg_name = m.group(1)

            crates_with_drills.append((crate_dir.name, pkg_name, drill_files))

        if not crates_with_drills:
            return

        # Pre-build workspace test binaries once into the shared target-dir so the
        # per-drill stub loop only executes already-compiled test binaries.
        prebuild_cmd = ["cargo", "test"]
        if has_lockfile:
            prebuild_cmd.append("--locked")
        prebuild_cmd.extend(
            [
                "--manifest-path",
                str(tmp_manifest),
                "--target-dir",
                str(shared_target_dir),
                "--workspace",
                "--no-run",
            ]
        )
        try:
            subprocess.run(prebuild_cmd, capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            errors.append(
                "exercises: drill-stub-rejection lint: pre-building workspace test binaries "
                "with `cargo test --workspace --no-run` timed out after 600s"
            )
            return

        for crate_dir_name, pkg_name, drill_files in crates_with_drills:
            cmd = ["cargo", "test"]
            if has_lockfile:
                cmd.append("--locked")
            cmd.extend(
                [
                    "--manifest-path",
                    str(tmp_manifest),
                    "--target-dir",
                    str(shared_target_dir),
                    "-p",
                    pkg_name,
                    "drills_compile_and_pass",
                ]
            )
            for df in drill_files:
                original = df.read_text(encoding="utf-8")
                stub = "#![no_std]\n" if ACTIVE_NO_STD_RE.search(original) else "fn main() {}\n"
                try:
                    df.write_text(stub, encoding="utf-8")
                    try:
                        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
                    except subprocess.TimeoutExpired:
                        errors.append(
                            f"exercises/{crate_dir_name}/drills/{df.name}: drill-stub-rejection lint: "
                            "`cargo test drills_compile_and_pass` timed out after 300s"
                        )
                        continue

                    if comp.returncode == 0:
                        errors.append(
                            f"exercises/{crate_dir_name}/drills/{df.name}: drill-stub-rejection lint: "
                            f"`drills_compile_and_pass` unexpectedly passed when `{df.name}` was "
                            "replaced with an empty stub"
                        )
                        continue

                    combined_out = (comp.stdout or "") + "\n" + (comp.stderr or "")
                    reported_failed = set(_DRILL_SUITE_FAILED_FILE_RE.findall(combined_out))
                    if reported_failed and df.name not in reported_failed:
                        errors.append(
                            f"exercises/{crate_dir_name}/drills/{df.name}: drill-stub-rejection lint: "
                            f"unguarded sibling drill `{df.name}` was not rejected when replaced "
                            f"with an empty stub (only {sorted(reported_failed)} failed)"
                        )
                    elif verbose:
                        print(
                            f"  [OK drill-stub-rejection] exercises/{crate_dir_name}/drills/{df.name} "
                            f"({pkg_name}): empty stub rejected as expected"
                        )
                finally:
                    df.write_text(original, encoding="utf-8")


_HASH_DOS_LOOKUP_O_N2_RE = re.compile(
    r"(?:البحث|lookup)[^\n]{0,60}O\(\s*1\s*\)[^\n]{0,30}(?:إلى|to|->|→)[^\n]{0,20}O\(\s*n\s*(?:²|\^2)\s*\)",
    re.I,
)
_HASH_DOS_SINGLE_LOOKUP_ON_RE = re.compile(r"O\(\s*n\s*\)", re.I)
_NESTED_NICHE_HARDCODED_RE = re.compile(
    r"Option\s*<\s*Option\s*<\s*bool\s*>\s*>[^\n]*(?:(?:`?2`?[^\n]{0,40}`?3`?)|(?:discriminant[^\n]{0,25}\b[23]\b))",
    re.I,
)
_NICHE_UNSPECIFIED_DISCLAIMER_RE = re.compile(
    r"(?:unspecified|not\s+guaranteed|layout\s+guarantee|غير\s+مضمون|غير\s+محد[ّ]?د|لا\s+يضمن|دون\s+ضمان)",
    re.I,
)


def verify_scientific_claims(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    exempt_files: Optional[frozenset[str]] = None,
) -> None:
    """Reject scientifically inaccurate complexity and Rust layout claims in Markdown prose:
    1. HashDoS single-lookup O(n²) phrasing without distinguishing O(n) per lookup vs O(n²) total.
    2. Unverified hardcoded nested niche discriminant claims for `Option<Option<bool>>` without
       stating that exact niche discriminants are unspecified by Rust layout guarantees."""
    rel = file_path.relative_to(repo_root).as_posix()
    if exempt_files and rel in exempt_files:
        return

    for line_no, line in strip_fenced_blocks_for_links(text):
        if _HASH_DOS_LOOKUP_O_N2_RE.search(line) and not _HASH_DOS_SINGLE_LOOKUP_ON_RE.search(line):
            errors.append(
                f"{rel}:{line_no}: scientific-accuracy lint: inaccurate HashDoS complexity "
                "phrasing claims lookup degrades from O(1) to O(n²); distinguish O(n) per "
                "single lookup vs O(n²) total cost for n colliding keys"
            )
        if _NESTED_NICHE_HARDCODED_RE.search(line) and not _NICHE_UNSPECIFIED_DISCLAIMER_RE.search(
            line
        ):
            errors.append(
                f"{rel}:{line_no}: scientific-accuracy lint: unverified hardcoded nested niche "
                "discriminant claim for Option<Option<bool>>; state that exact niche "
                "discriminants are unspecified by Rust layout guarantees"
            )


_UNQUOTED_JSON_REDACTED_RE = re.compile(r'(?:\\"|")\s*:\s*\[REDACTED\]')
_UNREDACTED_SENSITIVE_OBJ_DESCENT_RE = re.compile(
    r"bytes\s*\[\s*val_start\s*\]\s*==\s*b'\{'[\s\S]{0,120}?idx\s*=\s*val_start\s*\+\s*1\s*;"
)
_AUTH_SCHEME_QUOTE_REJECT_RE = re.compile(
    r"fn\s+match_auth_scheme\b[\s\S]{0,700}?matches!\s*\(\s*next_ch\s*,[^)]*(?:'\"'|'\\'')",
)
_DUPLICATED_REDACT_HELPER_RE = re.compile(r"\bfn\s+(?:is_sensitive_key|match_auth_scheme)\s*\(")


def verify_json_redaction_validity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    exempt_files: Optional[frozenset[str]] = None,
) -> None:
    """Scan Rust sources in `examples/` and `exercises/` to ensure JSON format strings never emit
    unquoted `[REDACTED]` as a JSON value (e.g., `":[REDACTED]"` instead of `":"[REDACTED]"`)."""
    rel = file_path.relative_to(repo_root).as_posix()
    if not (rel.startswith("examples/") or rel.startswith("exercises/")):
        return
    if file_path.suffix != ".rs":
        return
    if exempt_files and rel in exempt_files:
        return

    lex = _scan_rust2024_source(text)
    for start, end in lex.literal_spans:
        literal = text[start:end]
        for match in _UNQUOTED_JSON_REDACTED_RE.finditer(literal):
            abs_pos = start + match.start()
            line_no = text.count("\n", 0, abs_pos) + 1
            errors.append(
                f"{rel}:{line_no}: json-redaction-validity lint: unquoted `[REDACTED]` JSON "
                'value in format string/literal; quote it as `"[REDACTED]"` for valid JSON'
            )


def verify_level1_redaction_hardening(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Anti-regression guardrail ensuring Level 1 redaction lives in `examples/redact-primitives`
    with balanced JSON container scanning, multiline JSON whitespace, quoted auth-scheme support,
    and no unredacted descent into sensitive JSON `{` objects."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return

    l1_crates = [
        examples_dir / "level-01-log-scanner",
        examples_dir / "level-01-borrow-lab",
    ]
    if not any(d.is_dir() for d in l1_crates):
        return

    prim_lib = examples_dir / "redact-primitives" / "src" / "lib.rs"
    if not prim_lib.is_file():
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "missing shared `redact-primitives` crate"
        )
        return

    prim_text = prim_lib.read_text(encoding="utf-8")
    if _UNREDACTED_SENSITIVE_OBJ_DESCENT_RE.search(prim_text):
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "must not descend unredacted into sensitive `{` JSON objects"
        )
    if "fn scan_json_value_end(" not in prim_text or "b'['" not in prim_text:
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "missing iterative balanced JSON container scanner `scan_json_value_end` covering `[`"
        )
    if "fn skip_json_ws(" not in prim_text:
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "missing RFC 8259 multiline JSON whitespace helper `skip_json_ws`"
        )
    if "fn match_auth_scheme(" not in prim_text or _AUTH_SCHEME_QUOTE_REJECT_RE.search(prim_text):
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "`match_auth_scheme` must support quoted credentials without rejecting quotes"
        )

    for crate_dir in l1_crates:
        src_dir = crate_dir / "src"
        if not src_dir.is_dir():
            continue
        for rs_file in sorted(src_dir.rglob("*.rs")):
            rel = rs_file.relative_to(repo_root).as_posix()
            text = rs_file.read_text(encoding="utf-8")
            if _UNREDACTED_SENSITIVE_OBJ_DESCENT_RE.search(text):
                errors.append(
                    f"{rel}: level1-redaction-hardening lint: "
                    "must not descend unredacted into sensitive `{` JSON objects"
                )
            if _DUPLICATED_REDACT_HELPER_RE.search(text):
                errors.append(
                    f"{rel}: level1-redaction-hardening lint: "
                    "duplicated redaction helper; delegate to `redact-primitives`"
                )


_PROSE_DRIFT_PUB_TYPE_RE = re.compile(
    r"^\s*pub\s+(?:struct|enum)\s+([A-Z][A-Za-z0-9_]*)\b",
    re.MULTILINE,
)
_PROSE_DRIFT_BACKTICK_SPAN_RE = re.compile(r"`([^`]+)`")
_PROSE_DRIFT_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_PROSE_DRIFT_LAB_MENTION_RE = re.compile(
    r"(?:Starter\s+Lab|المختبر|بالمختبر|مختبره|التمارين|تمرين|exercises/|examples/)",
    re.IGNORECASE,
)
_PROSE_DRIFT_NAV_LINE_RE = re.compile(r"^\*\*المصادر:\*\*")
_PROSE_DRIFT_CHALLENGE_HEADING_RE = re.compile(r"^##\s+تحد[يٍ]")
_PROSE_DRIFT_DETAILS_OPEN_RE = re.compile(r"<details\b", re.IGNORECASE)
_PROSE_DRIFT_DETAILS_CLOSE_RE = re.compile(r"</details>", re.IGNORECASE)

# Generic stdlib, trait, or common English/domain names that should never be
# flagged as crate-specific starter-lab symbols in lesson prose or diagrams.
PROSE_SYMBOL_DRIFT_GENERIC_EXEMPTIONS: frozenset[str] = frozenset(
    {
        "OutputPin",
        "SpiDevice",
        "Write",
        "Error",
        "Pool",
        "Secret",
        "Token",
        "Unauthenticated",
        "Committed",
        "Endianness",
    }
)


def _collect_exercise_public_types(
    exercise_src_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[str, str]:
    """Return `{TypeName: rel_path}` for `pub struct` / `pub enum` definitions in an
    exercise crate's `src/` tree, excluding generic stdlib/trait names and `*Error` types."""
    if not exercise_src_dir.is_dir():
        return {}
    exempt = _NON_CRATE_RUST_SYMBOLS | PROSE_SYMBOL_DRIFT_GENERIC_EXEMPTIONS
    result: Dict[str, str] = {}
    for rs_file in sorted(exercise_src_dir.rglob("*.rs")):
        if not rs_file.is_file():
            continue
        source = rs_file.read_text(encoding="utf-8")
        if repo_root is not None:
            try:
                rel_src = rs_file.relative_to(repo_root).as_posix()
            except ValueError:
                rel_src = rs_file.as_posix()
        else:
            rel_src = rs_file.as_posix()
        masked_source = _scan_rust2024_source(source).masked_code
        for match in _PROSE_DRIFT_PUB_TYPE_RE.finditer(masked_source):
            type_name = match.group(1)
            if type_name in exempt or type_name.endswith("Error"):
                continue
            result.setdefault(type_name, rel_src)
    return result


def _collect_prose_drift_exempt_lines(
    text: str,
    md_file: pathlib.Path,
    repo_root: pathlib.Path,
) -> Set[int]:
    """Return 1-indexed line numbers that are explicit `exercises/` or `examples/`
    callouts (including multi-line `Starter Lab` callouts and immediately continuing
    callout bullets) or lesson navigation/source footers."""
    raw_lines = text.splitlines()
    n = len(raw_lines)
    exempt_lines: Set[int] = set()
    for idx, line in enumerate(raw_lines):
        ex_crates, has_examples = _extract_linked_exercise_crates(line, md_file, repo_root)
        is_lab_callout = bool(
            ex_crates or has_examples or _STARTER_LAB_MARKER_RE.search(line)
        )
        if (
            is_lab_callout
            or _PROSE_DRIFT_LAB_MENTION_RE.search(line)
            or _PROSE_DRIFT_NAV_LINE_RE.match(line.strip())
        ):
            exempt_lines.add(idx + 1)
            if is_lab_callout:
                saw_continuation = False
                j = idx + 1
                while j < n:
                    sub_line = raw_lines[j]
                    sub_stripped = sub_line.strip()
                    if not sub_stripped:
                        if saw_continuation:
                            break
                        j += 1
                        continue
                    if (
                        MARKDOWN_HEADING_RE.match(sub_stripped)
                        or MARKDOWN_HR_RE.match(sub_stripped)
                        or HTML_DETAILS_SUMMARY_RE.match(sub_stripped)
                    ):
                        break
                    if not (
                        MARKDOWN_LIST_ITEM_RE.match(sub_line)
                        or BLOCKQUOTE_PREFIX_RE.match(sub_line)
                    ):
                        break
                    saw_continuation = True
                    exempt_lines.add(j + 1)
                    j += 1
    return exempt_lines


def verify_lesson_prose_symbol_drift(
    repo_root: pathlib.Path,
    errors: List[str],
    level_mappings: Optional[Sequence[Tuple[str, str]]] = None,
) -> None:
    """Flag exercise-crate type names and unsolved `todo!` function names that appear
    in lesson prose, Markdown tables, or `text` diagram fences when absent from the
    lesson's Rust code blocks and outside explicit `exercises/` or `examples/` callouts."""
    if level_mappings is None:
        resolved_mappings: Sequence[Tuple[str, str]] = discover_anti_spoiler_level_mappings(
            repo_root, errors
        )
    else:
        resolved_mappings = level_mappings

    generic_exempt = _NON_CRATE_RUST_SYMBOLS | PROSE_SYMBOL_DRIFT_GENERIC_EXEMPTIONS

    for level_dir_rel, exercise_src_rel in resolved_mappings:
        level_dir = repo_root / level_dir_rel
        exercise_src_dir = repo_root / exercise_src_rel
        if not level_dir.is_dir() or not exercise_src_dir.is_dir():
            continue

        todo_free_stubs = collect_exercise_todo_free_fns(exercise_src_dir, repo_root=repo_root)
        pub_types = _collect_exercise_public_types(exercise_src_dir, repo_root=repo_root)

        watched: Dict[str, Tuple[str, str]] = {}
        for fn_name, rel_src in todo_free_stubs.items():
            if fn_name not in generic_exempt:
                watched[fn_name] = ("unsolved exercise function", rel_src)
        for type_name, rel_src in pub_types.items():
            if type_name not in generic_exempt:
                watched.setdefault(type_name, ("exercise type", rel_src))
        if not watched:
            continue

        for md_file in sorted(level_dir.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = md_file.read_text(encoding="utf-8")
            rel_md = md_file.relative_to(repo_root).as_posix()
            blocks = extract_fenced_blocks(md_file, text)

            challenge_start_line: Optional[int] = None
            details_lines: Set[int] = set()
            in_details = False
            for idx_line, raw_line in enumerate(text.splitlines(), start=1):
                if challenge_start_line is None and _PROSE_DRIFT_CHALLENGE_HEADING_RE.match(
                    raw_line.strip()
                ):
                    challenge_start_line = idx_line
                if _PROSE_DRIFT_DETAILS_OPEN_RE.search(raw_line):
                    in_details = True
                if in_details:
                    details_lines.add(idx_line)
                if _PROSE_DRIFT_DETAILS_CLOSE_RE.search(raw_line):
                    in_details = False

            main_rust_idents: Set[str] = set()
            challenge_rust_idents: Set[str] = set()
            for block in blocks:
                if block.info_tokens and block.info_tokens[0] == "rust":
                    idents = _PROSE_DRIFT_IDENT_RE.findall(block.body)
                    if (
                        challenge_start_line is not None
                        and block.line_no >= challenge_start_line
                    ):
                        challenge_rust_idents.update(idents)
                    elif block.line_no not in details_lines:
                        main_rust_idents.update(idents)

            def _active_rust_idents(ln: int) -> Set[str]:
                if challenge_start_line is not None and ln >= challenge_start_line:
                    return challenge_rust_idents | main_rust_idents
                return main_rust_idents

            exempt_lines = _collect_prose_drift_exempt_lines(text, md_file, repo_root)

            # 1. Check backticked symbols in prose and Markdown tables.
            for line_no, line in strip_fenced_blocks_for_links(text):
                if line_no in exempt_lines or line_no in details_lines:
                    continue
                active_idents = _active_rust_idents(line_no)
                seen_on_line: Set[str] = set()
                for span in _PROSE_DRIFT_BACKTICK_SPAN_RE.findall(line):
                    for ident in _PROSE_DRIFT_IDENT_RE.findall(span):
                        if (
                            ident in seen_on_line
                            or ident not in watched
                            or ident in active_idents
                        ):
                            continue
                        seen_on_line.add(ident)
                        kind, rel_src = watched[ident]
                        errors.append(
                            f"{rel_md}:{line_no}: prose-symbol-drift lint: prose/table references "
                            f"{kind} `{ident}` (from {rel_src}) absent from lesson Rust blocks; "
                            f"align with the lesson snippet or move to an explicit exercises/examples callout"
                        )

            # 2. Check identifier tokens in `text` diagram fences.
            for block in blocks:
                if not block.info_tokens or block.info_tokens[0] != "text":
                    continue
                if block.line_no in details_lines:
                    continue
                active_idents = _active_rust_idents(block.line_no)
                for offset, bline in enumerate(block.body.splitlines(), start=1):
                    line_no = block.line_no + offset
                    if _PROSE_DRIFT_LAB_MENTION_RE.search(bline):
                        continue
                    seen_on_line = set()
                    for ident in _PROSE_DRIFT_IDENT_RE.findall(bline):
                        if (
                            ident in seen_on_line
                            or ident not in watched
                            or ident in active_idents
                        ):
                            continue
                        seen_on_line.add(ident)
                        kind, rel_src = watched[ident]
                        errors.append(
                            f"{rel_md}:{line_no}: prose-symbol-drift lint: `text` diagram references "
                            f"{kind} `{ident}` (from {rel_src}) absent from lesson Rust blocks; "
                            f"align with the lesson snippet or annotate as an exercises/examples diagram"
                        )


_L08_REPR_C_STRUCT_RE = re.compile(
    r"#\[repr\([^)]*\bC\b[^)]*\)\]\s*(?:#\[[^\]]*\]\s*)*pub\s+struct\s+([A-Z][A-Za-z0-9_]*)\b"
)
_L08_ANTI_SPOILER_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"#\[repr\(\s*align\s*\(\s*48\s*\)\s*\)\]"),
        "mirrors drills/01_cache_line_alignment.rs (`#[repr(align(48))]`)",
    ),
    (
        re.compile(r"\bstruct\s+WireHeader\b"),
        "mirrors drills/05_repr_packed_unaligned_read.rs (`WireHeader`)",
    ),
    (
        re.compile(r"\bstruct\s+CachePaddedCounter\b"),
        "mirrors exercises/ex-08-perf-swar/src/layout.rs (`CachePaddedSlot`)",
    ),
    (
        re.compile(r"\bstruct\s+(?:BadC|GoodC)\b"),
        "mirrors exercises/ex-08-perf-swar/src/layout.rs (`CompactRecord` reordering)",
    ),
    (
        re.compile(r"\bfn\s+bench_ns\b"),
        "mirrors exercises/ex-08-perf-swar/src/zero_copy.rs (`measure_ns_per_iter`)",
    ),
    (
        re.compile(r"\bfn\s+sanitize\b[\s\S]{0,200}'\\t'"),
        "mirrors exercises/ex-08-perf-swar/src/zero_copy.rs (`sanitize_tabs`)",
    ),
    (
        re.compile(r"\bfn\s+load_tail\b[\s\S]{0,120}from_le_bytes\s*\(\s*rem\s*\)"),
        "mirrors drills/03_slice_chunks_tail_handling.rs (`u64::from_le_bytes(rem)`)",
    ),
    (
        re.compile(r"\bfn\s+count_active_commas\b"),
        "mirrors exercises/ex-08-perf-swar/src/swar_parsers.rs (`count_structural_commas`)",
    ),
    (
        re.compile(r"\bfn\s+scan_structural\b"),
        "mirrors exercises/ex-08-perf-swar/src/zero_copy.rs (`scan_flat_tape`)",
    ),
)


def verify_level08_abi_and_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 8 compile-time `#[repr(C)]` ABI proof (`#[deny(improper_ctypes_definitions)]`
    + `extern \"C\" fn` + `offset_of!`) in `exercises/ex-08-perf-swar/src/layout.rs` and prevent
    Level 8 lessons from leaking `ex-08-perf-swar` exercise or drill solutions."""
    layout_rs = repo_root / "exercises" / "ex-08-perf-swar" / "src" / "layout.rs"
    if layout_rs.is_file():
        src = layout_rs.read_text(encoding="utf-8")
        masked_src = _mask_rust_strings_and_comments(src)
        cfg_test_match = re.search(r"#\[cfg\(\s*test\s*\)\]", masked_src)
        if cfg_test_match is not None:
            split_idx = cfg_test_match.start()
            prod_src = masked_src[:split_idx]
            test_src = masked_src[split_idx:]
            raw_test_src = src[split_idx:]
        else:
            prod_src = masked_src
            test_src = ""
            raw_test_src = ""
        rel_layout = layout_rs.relative_to(repo_root).as_posix()

        for match in _L08_REPR_C_STRUCT_RE.finditer(prod_src):
            struct_name = match.group(1)
            c_abi_guard_re = re.compile(
                rf"#\[deny\(\s*improper_ctypes_definitions\s*\)\]\s*"
                rf"(?:#\[[^\]]*\]\s*)*"
                rf"(?:pub\s+)?(?:unsafe\s+)?extern(\s+)fn\s+[A-Za-z_][A-Za-z0-9_]*\s*"
                rf"\([^)]*\b{re.escape(struct_name)}\b"
            )
            has_c_abi_guard = any(
                strip_line_comments(raw_test_src[cm.start(1) : cm.end(1)]).strip() == '"C"'
                for cm in c_abi_guard_re.finditer(test_src)
            )
            if not has_c_abi_guard:
                errors.append(
                    f"{rel_layout}: level-08 ABI guard lint: `#[repr(C)] pub struct {struct_name}` "
                    f"must have a `#[deny(improper_ctypes_definitions)] extern \"C\" fn` proof "
                    f"in `#[cfg(test)]`"
                )
            offset_of_re = re.compile(rf"\boffset_of!\s*\(\s*{re.escape(struct_name)}\s*,")
            if not offset_of_re.search(test_src):
                errors.append(
                    f"{rel_layout}: level-08 ABI guard lint: `#[repr(C)] pub struct {struct_name}` "
                    f"must verify field offsets via `offset_of!({struct_name}, ...)` in `#[cfg(test)]`"
                )

    level08_dir = repo_root / "level-08-performance-profiling-simd"
    if not level08_dir.is_dir():
        return

    for md_file in sorted(level08_dir.glob("*.md")):
        if not md_file.is_file() or md_file.name == "README.md":
            continue
        text = md_file.read_text(encoding="utf-8")
        rel_md = md_file.relative_to(repo_root).as_posix()
        for block in extract_fenced_blocks(md_file, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            for pattern, reason in _L08_ANTI_SPOILER_PATTERNS:
                if pattern.search(block.body):
                    errors.append(
                        f"{rel_md}:{block.line_no}: level-08 anti-spoiler lint: Rust block "
                        f"{reason}; keep lesson examples in an orthogonal domain"
                    )


_EMBEDDED_DRILL_SOLUTION_RE = re.compile(
    r"\b(?:let(?:\s+mut)?|const|static|for)\s+"
    r"(valid_(?:0\d+|drill[A-Za-z0-9_]*|solution[A-Za-z0-9_]*)"
    r"|(?:drill_?\d+[A-Za-z0-9_]*|[A-Za-z0-9_]*drill[A-Za-z0-9_]*)_(?:valid[A-Za-z0-9_]*|ok)"
    r"|(?:solution|answer|snippet|sample|fixture|case)_(?:valid|ok))\b"
)
_BINDING_START_RE = re.compile(
    r"\b(?:let(?:\s+mut)?|const|static|for)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_NEGATIVE_FIXTURE_BINDING_RE = re.compile(
    r"(?:bypass|tamper|invalid|missing|wrong|decoy|spoof|private|forged|broken|bad|unsafe)",
    re.I,
)
_EX05_SRC_DRILL_HARNESS_RE = re.compile(
    r"\bfn\s+(assert_drill_harness_self_checks|verify_drill_source_invariants)\b"
)
_RAW_DRILL_FN_MAIN_RE = re.compile(r"\bfn\s+main\s*\(")
_DRILL_DEFINED_ITEM_RE = re.compile(
    r"\b(?:fn|struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_DRILL_SYMBOL_IGNORED_NAMES: frozenset[str] = frozenset(
    {"main", "new", "get", "default", "from", "into", "fmt", "drop", "clone", "len", "byte_len"}
)


def _unescape_rust_string_body(inner: str) -> str:
    """Decode common Rust string literal escapes (`\\n`, `\\r`, `\\t`, `\\\"`, `\\\\`, `\\'`, line continuations)."""
    out: List[str] = []
    k = 0
    length = len(inner)
    while k < length:
        if inner[k] == "\\" and k + 1 < length:
            nxt = inner[k + 1]
            if nxt == "n":
                out.append("\n")
                k += 2
            elif nxt == "r":
                out.append("\r")
                k += 2
            elif nxt == "t":
                out.append("\t")
                k += 2
            elif nxt == '"':
                out.append('"')
                k += 2
            elif nxt == "\\":
                out.append("\\")
                k += 2
            elif nxt == "'":
                out.append("'")
                k += 2
            elif nxt == "0":
                out.append("\0")
                k += 2
            elif nxt == "\n":
                k += 2
                while k < length and inner[k] in " \t\r":
                    k += 1
            else:
                out.append(inner[k : k + 2])
                k += 2
        else:
            out.append(inner[k])
            k += 1
    return "".join(out)


def _skip_rust_ws_and_comments(code: str, pos: int) -> int:
    """Advance `pos` past ASCII whitespace, `//` line comments, and nested `/* */` block comments."""
    n = len(code)
    while pos < n:
        ch = code[pos]
        if ch.isspace():
            pos += 1
        elif ch == "/" and pos + 1 < n and code[pos + 1] == "/":
            pos += 2
            while pos < n and code[pos] != "\n":
                pos += 1
        elif ch == "/" and pos + 1 < n and code[pos + 1] == "*":
            pos += 2
            depth = 1
            while pos < n and depth > 0:
                if code[pos] == "/" and pos + 1 < n and code[pos + 1] == "*":
                    depth += 1
                    pos += 2
                elif code[pos] == "*" and pos + 1 < n and code[pos + 1] == "/":
                    depth -= 1
                    pos += 2
                else:
                    pos += 1
        else:
            break
    return pos


def _decode_rust_string_at(code: str, pos: int) -> Optional[Tuple[int, str, str]]:
    """Decode a normal (`\"...\"`) or raw (`r#\"...\"#`) Rust string starting at `pos`.

    Returns `(end_pos, kind, decoded_text)` where `kind` is `'raw'` or `'str'`, or `None`.
    """
    n = len(code)
    if pos >= n:
        return None
    ch = code[pos]
    if ch == "r":
        raw_end = _scan_raw_string_end(code, pos)
        if raw_end is not None:
            quote_pos = code.find('"', pos, raw_end)
            if quote_pos != -1:
                hash_count = quote_pos - (pos + 1)
                return raw_end, "raw", code[quote_pos + 1 : raw_end - 1 - hash_count]
    if ch == '"':
        str_end = _scan_normal_string_end(code, pos)
        if str_end is not None:
            return str_end, "str", _unescape_rust_string_body(code[pos + 1 : str_end - 1])
    return None


def _extract_drill_string_candidates(
    code: str,
) -> List[Tuple[int, str, str, Optional[str]]]:
    """Extract `(line_no, kind, decoded_text, binding_name)` for Rust string literals
    (single-line/multiline normal strings, raw strings, and folded `concat!(...)` macros),
    skipping `//` and nested `/* */` comments."""
    results: List[Tuple[int, str, str, Optional[str]]] = []
    n = len(code)
    i = 0
    current_binding: Optional[str] = None
    paren_depth = 0
    bracket_depth = 0

    while i < n:
        ch = code[i]
        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            i += 2
            while i < n and code[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            i += 2
            depth = 1
            while i < n and depth > 0:
                if code[i] == "/" and i + 1 < n and code[i + 1] == "*":
                    depth += 1
                    i += 2
                elif code[i] == "*" and i + 1 < n and code[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue

        # Track enclosing `let` / `const` / `static` / `for` binding names at top of statement.
        if (
            paren_depth == 0
            and bracket_depth == 0
            and ch in ("l", "c", "s", "f")
            and (i == 0 or not _is_ident_char(code[i - 1]))
        ):
            bm = _BINDING_START_RE.match(code, i)
            if bm is not None:
                current_binding = bm.group(1)
                i = bm.end()
                continue

        # Fold `concat!(...)` / `concat![...]` / `concat!{...}` string literal macros.
        if (
            ch == "c"
            and code[i : i + 6] == "concat"
            and (i == 0 or not _is_ident_char(code[i - 1]))
            and (i + 6 == n or not _is_ident_char(code[i + 6]))
        ):
            j = _skip_rust_ws_and_comments(code, i + 6)
            if j < n and code[j] == "!":
                j = _skip_rust_ws_and_comments(code, j + 1)
                if j < n and code[j] in ("(", "[", "{"):
                    close_ch = {"(": ")", "[": "]", "{": "}"}[code[j]]
                    j += 1
                    parts: List[str] = []
                    valid_concat = True
                    while j < n:
                        j = _skip_rust_ws_and_comments(code, j)
                        if j < n and code[j] == close_ch:
                            j += 1
                            break
                        decoded = _decode_rust_string_at(code, j)
                        if decoded is None:
                            valid_concat = False
                            break
                        j, _, txt = decoded
                        parts.append(txt)
                        j = _skip_rust_ws_and_comments(code, j)
                        if j < n and code[j] == ",":
                            j += 1
                        elif j < n and code[j] == close_ch:
                            j += 1
                            break
                        else:
                            valid_concat = False
                            break
                    if valid_concat and parts:
                        line_no = code.count("\n", 0, i) + 1
                        results.append((line_no, "concat", "".join(parts), current_binding))
                        i = j
                        continue

        if ch in ("r", "b", "c"):
            raw_end = _scan_raw_string_end(code, i)
            if raw_end is not None:
                if ch == "r":
                    decoded = _decode_rust_string_at(code, i)
                    if decoded is not None:
                        line_no = code.count("\n", 0, i) + 1
                        results.append((line_no, "raw", decoded[2], current_binding))
                i = raw_end
                continue
        if ch in ('"', "b", "c"):
            str_end = _scan_normal_string_end(code, i)
            if str_end is not None:
                if ch == '"':
                    decoded = _decode_rust_string_at(code, i)
                    if decoded is not None:
                        line_no = code.count("\n", 0, i) + 1
                        results.append((line_no, "str", decoded[2], current_binding))
                i = str_end
                continue
        if ch in ("'", "b"):
            char_end = _scan_char_literal_end(code, i)
            if char_end is not None:
                i = char_end
                continue

        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif ch in (";", "{", "}") and paren_depth == 0 and bracket_depth == 0:
            current_binding = None
        i += 1
    return results


def _extract_multiline_raw_strings(code: str) -> List[Tuple[int, str]]:
    """Extract `(line_no, inner_text)` for multiline Rust raw strings (`r#\"...\"#`), skipping comments."""
    return [
        (line_no, body)
        for line_no, kind, body, _ in _extract_drill_string_candidates(code)
        if kind == "raw" and "\n" in body
    ]


def _collect_crate_drill_metadata(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
) -> Tuple[Dict[str, str], Set[str], Dict[str, Set[str]]]:
    """Collect `(symbol_to_drill, lib_drill_paths, drill_to_symbols)` for `crate_dir/drills/*.rs`."""
    drills_dir = crate_dir / "drills"
    symbols: Dict[str, str] = {}
    lib_drills: Set[str] = set()
    drill_symbols: Dict[str, Set[str]] = {}
    if not drills_dir.is_dir():
        return symbols, lib_drills, drill_symbols
    for drill_file in sorted(drills_dir.glob("*.rs")):
        if not drill_file.is_file():
            continue
        rel_drill = drill_file.relative_to(repo_root).as_posix()
        raw_text = drill_file.read_text(encoding="utf-8")
        masked = _mask_rust_strings_and_comments(raw_text)
        if not _RAW_DRILL_FN_MAIN_RE.search(masked):
            lib_drills.add(rel_drill)
        file_syms: Set[str] = set()
        for match in _DRILL_DEFINED_ITEM_RE.finditer(masked):
            sym = match.group(1)
            if sym not in _DRILL_SYMBOL_IGNORED_NAMES:
                symbols.setdefault(sym, rel_drill)
                file_syms.add(sym)
        drill_symbols[rel_drill] = file_syms
    return symbols, lib_drills, drill_symbols


_SRC_TODO_FN_DECL_RE = re.compile(
    r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)
_SRC_DEFINED_FN_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\b")
# Pre-existing legacy positive fixture outside this PR's file lock; tracked for follow-up removal.
_LEGACY_SRC_TODO_TEST_FIXTURE_ALLOWLIST: frozenset[Tuple[str, str]] = frozenset(
    {
        ("exercises/ex-11-hardening/tests/hardening_structural.rs", "verify_pinned_fingerprint"),
    }
)


def _collect_crate_src_todo_functions(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
) -> Dict[str, str]:
    """Collect `{fn_name: rel_src_path}` for unsolved `todo!()`/`unimplemented!()` functions in `crate_dir/src/**/*.rs`."""
    src_dir = crate_dir / "src"
    todo_fns: Dict[str, str] = {}
    if not src_dir.is_dir():
        return todo_fns
    for rs_file in sorted(src_dir.rglob("*.rs")):
        if not rs_file.is_file():
            continue
        rel_src = rs_file.relative_to(repo_root).as_posix()
        masked = _mask_rust_strings_and_comments(rs_file.read_text(encoding="utf-8"))
        n = len(masked)
        for m in _SRC_TODO_FN_DECL_RE.finditer(masked):
            name = m.group(1)
            if name in _DRILL_SYMBOL_IGNORED_NAMES:
                continue
            pos = m.end() - 1
            pdepth = 0
            while pos < n:
                if masked[pos] == "(":
                    pdepth += 1
                elif masked[pos] == ")":
                    pdepth -= 1
                    if pdepth == 0:
                        pos += 1
                        break
                pos += 1
            bdepth = 0
            brace = -1
            while pos < n:
                ch = masked[pos]
                if ch == "[":
                    bdepth += 1
                elif ch == "]":
                    bdepth = max(0, bdepth - 1)
                elif bdepth == 0 and ch == ";":
                    break
                elif bdepth == 0 and ch == "{":
                    brace = pos
                    break
                pos += 1
            if brace == -1:
                continue
            depth = 1
            pos = brace + 1
            while pos < n and depth > 0:
                if masked[pos] == "{":
                    depth += 1
                elif masked[pos] == "}":
                    depth -= 1
                pos += 1
            body = masked[brace:pos]
            if "todo!" in body or "unimplemented!" in body:
                todo_fns.setdefault(name, rel_src)
    return todo_fns


def _collect_crate_drill_symbols(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
) -> Dict[str, str]:
    """Collect `{symbol: rel_drill_path}` for non-trivial items defined in `crate_dir/drills/*.rs`."""
    symbols, _, _ = _collect_crate_drill_metadata(crate_dir, repo_root)
    return symbols


_L05_ANTI_SPOILER_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bstruct\s+JwksCache\b"),
        "mirrors exercises/ex-05-web-db/src/lib.rs (`JwksCache`)",
    ),
    (
        re.compile(r"\bfn\s+is_safe_kid\b"),
        "mirrors exercises/ex-05-web-db/src/lib.rs (`validate_safe_kid`)",
    ),
    (
        re.compile(r"\bfn\s+resolve_with_refresh\b"),
        "mirrors exercises/ex-05-web-db/src/lib.rs (`JwksCache::resolve_and_pin_alg`)",
    ),
    (
        re.compile(r"\bstruct\s+RevocationStore\b"),
        "mirrors exercises/ex-05-web-db/src/lib.rs (`JtiRevocationStore`)",
    ),
)


def verify_embedded_drill_solutions_and_l05_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
    tmp_dir: Optional[pathlib.Path] = None,
    skip_compile: bool = False,
) -> None:
    """Reject embedded drill solution bindings (`valid_*` / `*_valid` / `*_ok` in drill
    contexts) across `exercises/*/{src,tests}/`, detect working `rustc --edition 2024`
    drill solutions embedded in single-line strings, raw strings, or `concat!(...)` macros
    (including `#![no_std]` library drills probed with `--crate-type lib`), ensure
    `exercises/ex-05-web-db/src/` stays free of the drill harness engine, and prevent
    Level 5 lessons from mirroring `ex-05-web-db` auth stubs or drill solutions."""
    exercises_dir = repo_root / "exercises"
    if exercises_dir.is_dir():
        owned_tmp: Optional[tempfile.TemporaryDirectory[str]] = None
        work_dir = tmp_dir
        if not skip_compile and work_dir is None:
            owned_tmp = tempfile.TemporaryDirectory(prefix="verify_raw_drills_")
            work_dir = pathlib.Path(owned_tmp.name)
        try:
            raw_probe_idx = 0
            pending_probes: List[Tuple[pathlib.Path, str, List[str], str]] = []
            for crate_dir in sorted(exercises_dir.iterdir()):
                if not crate_dir.is_dir() or not crate_dir.name.startswith("ex-"):
                    continue
                crate_drill_symbols, crate_lib_drills, drill_to_syms = _collect_crate_drill_metadata(
                    crate_dir, repo_root
                )
                crate_src_todo_fns = _collect_crate_src_todo_functions(crate_dir, repo_root)
                has_drills_dir = (crate_dir / "drills").is_dir()
                for subdir_name in ("src", "tests"):
                    subdir = crate_dir / subdir_name
                    if not subdir.is_dir():
                        continue
                    for rs_file in sorted(subdir.rglob("*.rs")):
                        if not rs_file.is_file():
                            continue
                        rel_rs = rs_file.relative_to(repo_root).as_posix()
                        content = rs_file.read_text(encoding="utf-8")
                        masked_content = _mask_rust_strings_and_comments(content)
                        if has_drills_dir:
                            for match in _EMBEDDED_DRILL_SOLUTION_RE.finditer(masked_content):
                                line_no = content.count("\n", 0, match.start()) + 1
                                errors.append(
                                    f"{rel_rs}:{line_no}: embedded-drill-solution lint: found "
                                    f"embedded drill solution binding `{match.group(1)}` inside "
                                    f"learner-accessible exercise crate; move reference solutions "
                                    f"to maintainer tests in scripts/test_verify_course.py"
                                )
                        if crate_dir.name == "ex-05-web-db" and subdir_name == "src":
                            for match in _EX05_SRC_DRILL_HARNESS_RE.finditer(masked_content):
                                line_no = content.count("\n", 0, match.start()) + 1
                                errors.append(
                                    f"{rel_rs}:{line_no}: drill-harness-isolation lint: "
                                    f"`fn {match.group(1)}` must not live in learner-facing "
                                    f"`exercises/ex-05-web-db/src/`; keep drill verification "
                                    f"under `exercises/ex-05-web-db/tests/`"
                                )
                        if not skip_compile and crate_drill_symbols and work_dir is not None:
                            for (
                                lit_line_no,
                                lit_kind,
                                lit_body,
                                binding_name,
                            ) in _extract_drill_string_candidates(content):
                                if binding_name and _NEGATIVE_FIXTURE_BINDING_RE.search(
                                    binding_name
                                ):
                                    continue
                                masked_lit = _mask_rust_strings_and_comments(lit_body)
                                defined_syms = {
                                    m.group(1)
                                    for m in _DRILL_DEFINED_ITEM_RE.finditer(masked_lit)
                                    if m.group(1) not in _DRILL_SYMBOL_IGNORED_NAMES
                                }
                                matched_syms = sorted(defined_syms & crate_drill_symbols.keys())
                                if not matched_syms:
                                    continue
                                has_main = bool(_RAW_DRILL_FN_MAIN_RE.search(masked_lit))
                                has_no_std = bool(ACTIVE_NO_STD_RE.search(lit_body))
                                if not has_main:
                                    matched_drills = {
                                        crate_drill_symbols[s] for s in matched_syms
                                    }
                                    matches_lib_drill = any(
                                        d in crate_lib_drills
                                        and (
                                            len(matched_syms) >= 2
                                            or len(drill_to_syms.get(d, set())) <= 1
                                        )
                                        for d in matched_drills
                                    )
                                    if not has_no_std and not matches_lib_drill:
                                        continue
                                raw_probe_idx += 1
                                probe_rs = work_dir / f"raw_drill_probe_{raw_probe_idx}.rs"
                                probe_out = work_dir / f"raw_drill_probe_{raw_probe_idx}"
                                rustc_cmd = [
                                    "rustc",
                                    "--edition",
                                    REQUIRED_WORKSPACE_EDITION,
                                ]
                                if not has_main:
                                    rustc_cmd.extend(["--crate-type", "lib"])
                                rustc_cmd.extend([str(probe_rs), "-o", str(probe_out)])
                                sym_preview = ", ".join(matched_syms[:5])
                                drill_refs = ", ".join(
                                    sorted({crate_drill_symbols[s] for s in matched_syms})
                                )
                                kind_label = {
                                    "concat": "`concat!(...)` string",
                                    "raw": "raw string",
                                    "str": "string literal",
                                }[lit_kind]
                                crate_mode = "" if has_main else " (`--crate-type lib`)"
                                err_msg = (
                                    f"{rel_rs}:{lit_line_no}: embedded-drill-solution lint: "
                                    f"{kind_label} compiles cleanly under "
                                    f"`rustc --edition {REQUIRED_WORKSPACE_EDITION}`{crate_mode} "
                                    f"and defines drill symbol(s) `{sym_preview}` from "
                                    f"{drill_refs}; remove embedded working drill solutions "
                                    "from learner-facing src/"
                                )
                                pending_probes.append((probe_rs, lit_body, rustc_cmd, err_msg))
                        if (
                            not skip_compile
                            and subdir_name == "tests"
                            and crate_src_todo_fns
                            and work_dir is not None
                        ):
                            for (
                                lit_line_no,
                                lit_kind,
                                lit_body,
                                binding_name,
                            ) in _extract_drill_string_candidates(content):
                                if binding_name and _NEGATIVE_FIXTURE_BINDING_RE.search(
                                    binding_name
                                ):
                                    continue
                                masked_lit = _mask_rust_strings_and_comments(lit_body)
                                defined_fns = {
                                    m.group(1)
                                    for m in _SRC_DEFINED_FN_RE.finditer(masked_lit)
                                    if m.group(1) not in _DRILL_SYMBOL_IGNORED_NAMES
                                }
                                matched_todo_fns = sorted(
                                    s
                                    for s in (defined_fns & crate_src_todo_fns.keys())
                                    if (rel_rs, s) not in _LEGACY_SRC_TODO_TEST_FIXTURE_ALLOWLIST
                                )
                                if not matched_todo_fns:
                                    continue
                                raw_probe_idx += 1
                                probe_rs = work_dir / f"raw_src_probe_{raw_probe_idx}.rs"
                                probe_out = work_dir / f"raw_src_probe_{raw_probe_idx}.rmeta"
                                rustc_cmd = [
                                    "rustc",
                                    "--edition",
                                    REQUIRED_WORKSPACE_EDITION,
                                    "--crate-type",
                                    "lib",
                                    "--emit=metadata",
                                    str(probe_rs),
                                    "-o",
                                    str(probe_out),
                                ]
                                sym_preview = ", ".join(matched_todo_fns[:5])
                                src_refs = ", ".join(
                                    sorted({crate_src_todo_fns[s] for s in matched_todo_fns})
                                )
                                kind_label = {
                                    "concat": "`concat!(...)` string",
                                    "raw": "raw string",
                                    "str": "string literal",
                                }[lit_kind]
                                err_msg = (
                                    f"{rel_rs}:{lit_line_no}: embedded-src-solution lint: "
                                    f"{kind_label} compiles cleanly under "
                                    f"`rustc --edition {REQUIRED_WORKSPACE_EDITION}` (`--crate-type lib`) "
                                    f"and defines unsolved `todo!()` function(s) `{sym_preview}` from "
                                    f"{src_refs}; replace with minimal non-compiling AST fragments"
                                )
                                pending_probes.append((probe_rs, lit_body, rustc_cmd, err_msg))

            if pending_probes:
                def _run_probe(
                    spec: Tuple[pathlib.Path, str, List[str], str],
                ) -> Optional[str]:
                    probe_rs, lit_body, rustc_cmd, err_msg = spec
                    probe_rs.write_text(lit_body, encoding="utf-8")
                    try:
                        comp = subprocess.run(
                            rustc_cmd,
                            capture_output=True,
                            text=True,
                            timeout=30,
                        )
                    except subprocess.TimeoutExpired:
                        return None
                    return err_msg if comp.returncode == 0 else None

                workers = min(_rustc_worker_count(), len(pending_probes))
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                    for probe_err in executor.map(_run_probe, pending_probes):
                        if probe_err is not None:
                            errors.append(probe_err)
        finally:
            if owned_tmp is not None:
                owned_tmp.cleanup()

    level05_dir = repo_root / "level-05-web-and-databases"
    if not level05_dir.is_dir():
        return
    for md_file in sorted(level05_dir.glob("*.md")):
        if not md_file.is_file() or md_file.name == "README.md":
            continue
        text = md_file.read_text(encoding="utf-8")
        rel_md = md_file.relative_to(repo_root).as_posix()
        for block in extract_fenced_blocks(md_file, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            for pattern, reason in _L05_ANTI_SPOILER_PATTERNS:
                if pattern.search(block.body):
                    errors.append(
                        f"{rel_md}:{block.line_no}: level-05 anti-spoiler lint: Rust block "
                        f"{reason}; keep lesson examples in an orthogonal domain"
                    )


_L09_ANTI_SPOILER_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(?:MAX_LEEWAY_SECS|DEFAULT_MAX_TOKEN_AGE_SECS)\b"),
        "mirrors exercises/ex-09-constant-time/src/tokens.rs constants",
    ),
    (
        re.compile(r"\b(?:struct|enum)\s+(?:JwtClaimsView|JwtPolicy|JwtAudienceView|AudienceView)\b"),
        "mirrors exercises/ex-09-constant-time/src/tokens.rs types",
    ),
    (
        re.compile(r"\bfn\s+validate_verified_claims\b"),
        "mirrors exercises/ex-09-constant-time/src/tokens.rs (`validate_jwt_claims`)",
    ),
    (
        re.compile(r"\bstruct\s+(?:Elf64Header|Elf64Summary)\b"),
        "mirrors exercises/ex-09-constant-time/src/binary_vm.rs (`Elf64Summary`)",
    ),
    (
        re.compile(r"\bfn\s+parse_elf64_(?:header|magic_and_class)\b"),
        "mirrors exercises/ex-09-constant-time/src/binary_vm.rs (`parse_elf64_magic_and_class`)",
    ),
)
_L09_SECRET_TUPLE_32_RE = re.compile(
    r"\bstruct\s+[A-Z][A-Za-z0-9_]*\s*\(\s*(?:pub(?:\([^)]*\))?\s+)?\[\s*u8\s*;\s*32\s*\]\s*\)"
)
_L09_DEBUG_IMPL_RE = re.compile(r"\bimpl\b[^\{]*\bDebug\s+for\b")


def verify_level09_structural_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Guard `level-09-networking-crypto-and-pqc/` lessons against structural mirrors
    of `exercises/ex-09-constant-time/src/{tokens,binary_vm}.rs` and `drills/*.rs`,
    even when functions or types are renamed."""
    level09_dir = repo_root / "level-09-networking-crypto-and-pqc"
    if not level09_dir.is_dir():
        return

    for md_file in sorted(level09_dir.glob("*.md")):
        if not md_file.is_file() or md_file.name == "README.md":
            continue
        text = md_file.read_text(encoding="utf-8")
        rel_md = md_file.relative_to(repo_root).as_posix()
        for block in extract_fenced_blocks(md_file, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            masked_body = _mask_rust_strings_and_comments(block.body)
            expectation, _ = classify_block(block)

            for pattern, reason in _L09_ANTI_SPOILER_PATTERNS:
                if pattern.search(masked_body):
                    errors.append(
                        f"{rel_md}:{block.line_no}: level-09 anti-spoiler lint: Rust block "
                        f"{reason}; keep lesson examples in an orthogonal domain"
                    )

            # Structural fingerprint for renamed tokens.rs claims validation:
            # mirrors (iss, aud, exp, nbf, iat) + (leeway_secs, max_token_age_secs).
            if (
                all(
                    re.search(rf"\b{field}\b", masked_body)
                    for field in ("iss", "aud", "exp", "nbf", "iat")
                )
                and re.search(r"\bleeway_secs\b", masked_body)
                and re.search(r"\bmax_token_age_secs\b", masked_body)
            ):
                errors.append(
                    f"{rel_md}:{block.line_no}: level-09 anti-spoiler lint: Rust block "
                    "structurally mirrors exercises/ex-09-constant-time/src/tokens.rs "
                    "(JWT claims fields `iss`/`aud`/`exp`/`nbf`/`iat` with `leeway_secs` and "
                    "`max_token_age_secs`); keep lesson examples in an orthogonal domain"
                )

            # Structural fingerprint for renamed binary_vm.rs ELF64 parser:
            # mirrors ELF64 header fields (phoff, phentsize, phnum) with e_type or \x7fELF.
            if (
                all(
                    re.search(rf"\b{field}\b", masked_body)
                    for field in ("phoff", "phentsize", "phnum")
                )
                and (
                    re.search(r"\be_type\b", masked_body)
                    or r"\x7fELF" in block.body
                    or re.search(r"\be_ehsize\b", masked_body)
                )
            ):
                errors.append(
                    f"{rel_md}:{block.line_no}: level-09 anti-spoiler lint: Rust block "
                    "structurally mirrors exercises/ex-09-constant-time/src/binary_vm.rs "
                    "(ELF64 header fields/offsets `phoff`/`phentsize`/`phnum`); keep lesson "
                    "examples in an orthogonal domain"
                )

            # Structural mirror of drills/03_zero_copy_tlv_lifetime.rs (compile_fail returning
            # borrowed slice from a local `.to_vec()` buffer).
            if expectation == "compile_fail" and re.search(r"\.to_vec\s*\(\s*\)", masked_body):
                errors.append(
                    f"{rel_md}:{block.line_no}: level-09 anti-spoiler lint: compile_fail Rust block "
                    "mirrors exercises/ex-09-constant-time/drills/03_zero_copy_tlv_lifetime.rs "
                    "(returning a slice from a local `.to_vec()`); use an orthogonal stack-array "
                    "example instead"
                )

            # Structural mirror of drills/04_secret_redaction_no_clone.rs (tuple struct wrapping
            # `[u8; 32]` with manual `fmt::Debug` redacting `[REDACTED]`).
            if (
                _L09_SECRET_TUPLE_32_RE.search(masked_body)
                and _L09_DEBUG_IMPL_RE.search(masked_body)
                and "[REDACTED]" in block.body
            ):
                errors.append(
                    f"{rel_md}:{block.line_no}: level-09 anti-spoiler lint: Rust block "
                    "mirrors exercises/ex-09-constant-time/drills/04_secret_redaction_no_clone.rs "
                    "(tuple struct `[u8; 32]` with manual `Debug` printing `[REDACTED]`); "
                    "use an orthogonal multi-field struct with `finish_non_exhaustive` instead"
                )


def verify_ci_example_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every `examples/*/src/main.rs`, `src/bin/*.rs`, `examples/*.rs`, `benches/*.rs`,
    and `counting_allocator` Miri target is executed by `.github/workflows/verify-lessons.yml`."""
    examples_root = repo_root / "examples"
    if not examples_root.is_dir():
        return

    binaries: List[Tuple[str, pathlib.Path]] = []
    named_bins: List[Tuple[str, str, pathlib.Path]] = []
    named_examples: List[Tuple[str, str, pathlib.Path]] = []
    benches: List[Tuple[str, str, pathlib.Path]] = []

    for crate_dir in sorted(examples_root.iterdir()):
        if not crate_dir.is_dir() or crate_dir.name in ("target", ".git"):
            continue
        pkg_name = _crate_package_name(crate_dir)
        main_rs = crate_dir / "src" / "main.rs"
        if main_rs.is_file():
            binaries.append((pkg_name, main_rs))
        bin_dir = crate_dir / "src" / "bin"
        if bin_dir.is_dir():
            for bin_file in sorted(bin_dir.glob("*.rs")):
                if bin_file.is_file():
                    named_bins.append((pkg_name, bin_file.stem, bin_file))
        ex_dir = crate_dir / "examples"
        if ex_dir.is_dir():
            for ex_file in sorted(ex_dir.glob("*.rs")):
                if ex_file.is_file():
                    named_examples.append((pkg_name, ex_file.stem, ex_file))
        bench_dir = crate_dir / "benches"
        if bench_dir.is_dir():
            for bench_file in sorted(bench_dir.glob("*.rs")):
                if bench_file.is_file():
                    benches.append((pkg_name, bench_file.stem, bench_file))

    counting_alloc_path = (
        examples_root / "level-07-unsafe-miri" / "examples" / "counting_allocator.rs"
    )
    has_counting_allocator = counting_alloc_path.is_file()

    if not binaries and not named_bins and not named_examples and not benches:
        return

    workflow_path = repo_root / ".github" / "workflows" / "verify-lessons.yml"
    workflow_rel = ".github/workflows/verify-lessons.yml"
    if not workflow_path.is_file():
        errors.append(
            f"{workflow_rel}: ci-parity lint: workflow file is missing while `examples/` defines "
            f"{len(binaries)} binary target(s), {len(named_bins)} named bin target(s), "
            f"{len(named_examples)} example target(s), and {len(benches)} bench target(s)"
        )
        return

    active_lines = [
        line
        for line in workflow_path.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    ]

    for pkg_name, main_rs in binaries:
        pkg_re = re.compile(rf"\bcargo\s+run\b[^\n]*?(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        found = any(
            pkg_re.search(line)
            and not re.search(r"--(?:example|bin)\s+", line)
            for line in active_lines
        )
        if not found:
            rel = main_rs.relative_to(repo_root).as_posix()
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `cargo run ... -p {pkg_name}` step for {rel}"
            )

    for pkg_name, bin_name, bin_file in named_bins:
        pkg_re = re.compile(rf"(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        bin_re = re.compile(rf"--bin\s+{re.escape(bin_name)}(?:\s|$)")
        found = any(
            re.search(r"\bcargo\s+run\b", line) and pkg_re.search(line) and bin_re.search(line)
            for line in active_lines
        )
        if not found:
            rel = bin_file.relative_to(repo_root).as_posix()
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `cargo run ... -p {pkg_name} "
                f"--bin {bin_name}` step for {rel}"
            )

    for pkg_name, ex_name, ex_file in named_examples:
        pkg_re = re.compile(rf"(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        ex_re = re.compile(rf"--example\s+{re.escape(ex_name)}(?:\s|$)")
        found = any(
            re.search(r"\bcargo\s+run\b", line) and pkg_re.search(line) and ex_re.search(line)
            for line in active_lines
        )
        if not found:
            rel = ex_file.relative_to(repo_root).as_posix()
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `cargo run ... -p {pkg_name} "
                f"--example {ex_name}` step for {rel}"
            )

    for pkg_name, bench_name, bench_file in benches:
        pkg_re = re.compile(rf"(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        bench_all_re = re.compile(r"(?:--benches(?:\s|$)|\bcargo\s+bench\b)")
        bench_one_re = re.compile(rf"--bench\s+{re.escape(bench_name)}(?:\s|$)")
        found = any(
            re.search(r"\bcargo\s+(?:test|bench)\b", line)
            and pkg_re.search(line)
            and (bench_all_re.search(line) or bench_one_re.search(line))
            for line in active_lines
        )
        if not found:
            rel = bench_file.relative_to(repo_root).as_posix()
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `cargo test ... -p {pkg_name} --benches` "
                f"(or `--bench {bench_name}`) step for {rel}"
            )

    if has_counting_allocator:
        miri_cmd_re = re.compile(
            r"\bcargo\s+\+nightly\s+miri\s+run\b[^\n]*?(?:-p|--package)\s+level-07-unsafe-miri\b[^\n]*?--example\s+counting_allocator(?:\s|$)"
        )
        # Group active lines into YAML step blocks so `env: MIRIFLAGS:` lines associate with their `run:`.
        step_blocks: List[str] = []
        current_step: List[str] = []
        for line in active_lines:
            if re.match(r"^\s*-\s+(?:name|run|uses|env):", line):
                if current_step:
                    step_blocks.append("\n".join(current_step))
                current_step = [line]
            else:
                current_step.append(line)
        if current_step:
            step_blocks.append("\n".join(current_step))

        has_default_miri = False
        has_tree_borrows_miri = False
        for step in step_blocks:
            if not miri_cmd_re.search(step):
                continue
            has_tb = "-Zmiri-tree-borrows" in step
            has_sp = "-Zmiri-strict-provenance" in step
            if has_tb and has_sp:
                has_tree_borrows_miri = True
            elif not has_tb:
                has_default_miri = True

        if not has_default_miri:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default Miri step "
                "`cargo +nightly miri run ... -p level-07-unsafe-miri --example counting_allocator`"
            )
        if not has_tree_borrows_miri:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing Tree Borrows + Strict Provenance Miri step "
                "`MIRIFLAGS=\"-Zmiri-tree-borrows -Zmiri-strict-provenance\"` for "
                "`level-07-unsafe-miri --example counting_allocator`"
            )


def _crate_has_cfg_loom_dev_deps(manifest_path: pathlib.Path) -> bool:
    """Return True if a crate Cargo.toml declares `[target.'cfg(loom)'.dev-dependencies]`."""
    if not manifest_path.is_file():
        return False
    try:
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError:
        return False
    targets = data.get("target")
    if not isinstance(targets, dict):
        return False
    for cfg_key, cfg_table in targets.items():
        if not isinstance(cfg_key, str) or not isinstance(cfg_table, dict):
            continue
        if re.search(r"\bcfg\s*\(\s*loom\s*\)", cfg_key):
            dev_deps = cfg_table.get("dev-dependencies")
            deps = cfg_table.get("dependencies")
            if (isinstance(dev_deps, dict) and dev_deps) or (
                isinstance(deps, dict) and deps
            ):
                return True
    return False


def _parse_yaml_env_value(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        return val[1:-1]
    hash_match = re.search(r"\s+#.*$", val)
    if hash_match:
        val = val[: hash_match.start()].rstrip()
    return val


def _parse_yaml_env_block(
    lines: List[str],
    start_idx: int,
    parent_indent: int,
) -> Tuple[Dict[str, str], int]:
    env_map: Dict[str, str] = {}
    i = start_idx
    while i < len(lines):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(lines[i]) - len(lines[i].lstrip(" "))
        if indent <= parent_indent:
            break
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$", stripped)
        if m:
            env_map[m.group(1)] = _parse_yaml_env_value(m.group(2))
        i += 1
    return env_map, i


def _parse_yaml_run_scalar(
    first_val: str,
    lines: List[str],
    next_idx: int,
    key_indent: int,
) -> Tuple[str, int]:
    raw = first_val.strip()
    if re.match(r"^[|>][+-]?\d*$", raw):
        is_folded = raw.startswith(">")
        block_lines: List[str] = []
        i = next_idx
        while i < len(lines):
            ln = lines[i]
            if ln.strip() == "":
                block_lines.append("")
                i += 1
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            if ind <= key_indent:
                break
            block_lines.append(ln)
            i += 1
        min_indent = min(
            (len(ln) - len(ln.lstrip(" ")) for ln in block_lines if ln.strip()),
            default=0,
        )
        dedented = [ln[min_indent:] if len(ln) >= min_indent else "" for ln in block_lines]
        if is_folded:
            paragraphs: List[str] = []
            current: List[str] = []
            for ln in dedented:
                if ln.strip() == "":
                    if current:
                        paragraphs.append(" ".join(current))
                        current = []
                else:
                    current.append(ln.strip())
            if current:
                paragraphs.append(" ".join(current))
            return "\n".join(paragraphs), i
        return "\n".join(dedented), i

    if len(raw) >= 2 and (
        (raw[0] == "'" and raw[-1] == "'" and raw.count("'") == 2)
        or (raw[0] == '"' and raw[-1] == '"' and raw.count('"') == 2)
    ):
        raw = raw[1:-1]

    parts = [raw] if raw else []
    i = next_idx
    while i < len(lines):
        ln = lines[i]
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        if ind <= key_indent:
            break
        if stripped.startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_-]*\s*:", stripped):
            break
        parts.append(stripped)
        i += 1
    return "\n".join(parts), i


def _extract_workflow_step_runs(workflow_text: str) -> List[Tuple[Dict[str, str], str]]:
    """Extract `(effective_env, run_script)` pairs for every `run:` step in a GitHub Actions workflow."""
    lines = workflow_text.splitlines()
    n = len(lines)
    workflow_env: Dict[str, str] = {}
    job_env: Dict[str, str] = {}
    jobs_indent: Optional[int] = None
    job_indent: Optional[int] = None
    steps_indent: Optional[int] = None
    results: List[Tuple[Dict[str, str], str]] = []

    i = 0
    while i < n:
        ln = lines[i]
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(ln) - len(ln.lstrip(" "))

        if jobs_indent is not None and indent <= jobs_indent:
            jobs_indent = None
            job_indent = None
            steps_indent = None
            job_env = {}
        if job_indent is not None and indent <= job_indent:
            job_env = {}
            steps_indent = None
        if steps_indent is not None and indent <= steps_indent and not stripped.startswith("-"):
            steps_indent = None

        # Top-level workflow `env:`
        if indent == 0 and re.match(r"^env\s*:\s*$", stripped):
            parsed_env, i = _parse_yaml_env_block(lines, i + 1, indent)
            workflow_env.update(parsed_env)
            continue

        # Top-level `jobs:`
        if indent == 0 and re.match(r"^jobs\s*:\s*$", stripped):
            jobs_indent = indent
            job_indent = None
            job_env = {}
            steps_indent = None
            i += 1
            continue

        # Job header under `jobs:`
        if jobs_indent is not None and steps_indent is None:
            if job_indent is None and indent > jobs_indent and re.match(r"^[A-Za-z0-9_-]+\s*:\s*$", stripped):
                job_indent = indent
                job_env = {}
                i += 1
                continue
            if job_indent is not None and indent == job_indent and re.match(r"^[A-Za-z0-9_-]+\s*:\s*$", stripped):
                job_env = {}
                i += 1
                continue

        # Job-level `env:`
        if (
            job_indent is not None
            and steps_indent is None
            and indent > job_indent
            and re.match(r"^env\s*:\s*$", stripped)
        ):
            parsed_env, i = _parse_yaml_env_block(lines, i + 1, indent)
            job_env.update(parsed_env)
            continue

        # `steps:` list (either inside a job or at top level in minimal test fixtures)
        if re.match(r"^steps\s*:\s*$", stripped):
            steps_indent = indent
            i += 1
            continue

        # Step item starting with `- `
        if steps_indent is not None and stripped.startswith("-") and indent >= steps_indent:
            step_dash_indent = indent
            step_env: Dict[str, str] = {}
            step_run: Optional[str] = None

            # Parse first key on the `- ` line if present
            after_dash = stripped[1:]
            dash_ws = len(after_dash) - len(after_dash.lstrip(" "))
            first_key_indent = step_dash_indent + 1 + max(dash_ws, 1)
            first_content = after_dash.strip()
            i += 1
            if first_content:
                m_env = re.match(r"^env\s*:\s*$", first_content)
                m_run = re.match(r"^run\s*:\s*(.*)$", first_content)
                if m_env:
                    parsed_env, i = _parse_yaml_env_block(lines, i, first_key_indent)
                    step_env.update(parsed_env)
                elif m_run:
                    step_run, i = _parse_yaml_run_scalar(m_run.group(1), lines, i, first_key_indent)

            # Parse remaining keys belonging to this step
            while i < n:
                sln = lines[i]
                s_stripped = sln.strip()
                if not s_stripped or s_stripped.startswith("#"):
                    i += 1
                    continue
                s_indent = len(sln) - len(sln.lstrip(" "))
                if s_indent <= step_dash_indent:
                    break
                m_env = re.match(r"^env\s*:\s*$", s_stripped)
                m_run = re.match(r"^run\s*:\s*(.*)$", s_stripped)
                if m_env:
                    parsed_env, i = _parse_yaml_env_block(lines, i + 1, s_indent)
                    step_env.update(parsed_env)
                elif m_run:
                    step_run, i = _parse_yaml_run_scalar(m_run.group(1), lines, i + 1, s_indent)
                else:
                    i += 1

            if step_run is not None:
                effective_env = dict(workflow_env)
                effective_env.update(job_env)
                effective_env.update(step_env)
                results.append((effective_env, step_run))
            continue

        i += 1

    return results


def _split_shell_logical_commands(script: str) -> List[str]:
    """Split a shell script into logical commands on newlines and unquoted shell operators."""
    commands: List[str] = []
    buf: List[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(script)

    def _flush() -> None:
        cmd = "".join(buf).strip()
        if cmd:
            commands.append(cmd)
        buf.clear()

    while i < n:
        ch = script[i]
        if in_single:
            if ch == "'":
                in_single = False
            buf.append(ch)
            i += 1
            continue

        if ch == "\\":
            if i + 1 < n and script[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and script[i + 1] == "\r" and script[i + 2] == "\n":
                i += 3
                continue
            if i + 1 < n:
                buf.append(ch)
                buf.append(script[i + 1])
                i += 2
                continue
            buf.append(ch)
            i += 1
            continue

        if in_double:
            if ch == '"':
                in_double = False
            buf.append(ch)
            i += 1
            continue

        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue

        if ch == "#" and (not buf or buf[-1].isspace()):
            while i < n and script[i] != "\n":
                i += 1
            continue

        if ch in ("\n", "\r", ";"):
            _flush()
            i += 1
            continue

        if ch in ("&", "|"):
            if i + 1 < n and script[i + 1] == ch:
                _flush()
                i += 2
                continue
            _flush()
            i += 1
            continue

        buf.append(ch)
        i += 1

    _flush()
    return commands


def _iter_step_cargo_commands_with_env(
    effective_env: Dict[str, str],
    run_script: str,
) -> List[Tuple[Dict[str, str], List[str]]]:
    """Return `(effective_env_dict, cargo_args_before_double_dash)` for each `cargo` command in a step."""
    active_env: Dict[str, str] = dict(effective_env)
    cargo_commands: List[Tuple[Dict[str, str], List[str]]] = []
    env_assign_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)

    for cmd in _split_shell_logical_commands(run_script):
        try:
            tokens = shlex.split(cmd, posix=True)
        except ValueError:
            tokens = cmd.split()
        if not tokens:
            continue

        if tokens[0] == "export":
            for tok in tokens[1:]:
                m = env_assign_re.match(tok)
                if m:
                    active_env[m.group(1)] = m.group(2)
            continue

        if tokens[0] == "unset":
            for tok in tokens[1:]:
                active_env.pop(tok, None)
            continue

        inline_env: Dict[str, str] = {}
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "env" and idx + 1 < len(tokens):
                idx += 1
                continue
            m = env_assign_re.match(tok)
            if m:
                inline_env[m.group(1)] = m.group(2)
                idx += 1
                continue
            break

        rest = tokens[idx:]
        if not rest or rest[0] != "cargo":
            continue

        if "--" in rest:
            cargo_args = rest[: rest.index("--")]
        else:
            cargo_args = rest

        cmd_env = dict(active_env)
        cmd_env.update(inline_env)
        cargo_commands.append((cmd_env, cargo_args))

    return cargo_commands


def _iter_step_cargo_commands(
    effective_env: Dict[str, str],
    run_script: str,
) -> List[Tuple[str, List[str]]]:
    """Return `(effective_rustflags, cargo_args_before_double_dash)` for each `cargo` command in a step."""
    return [
        (cmd_env.get("RUSTFLAGS", ""), cargo_args)
        for cmd_env, cargo_args in _iter_step_cargo_commands_with_env(effective_env, run_script)
    ]


def _cargo_args_has_option_value(
    args: List[str],
    flags: Tuple[str, ...],
    expected_value: str,
) -> bool:
    for idx, tok in enumerate(args):
        if tok in flags and idx + 1 < len(args) and args[idx + 1] == expected_value:
            return True
        for flag in flags:
            if tok == f"{flag}={expected_value}":
                return True
    return False


def _cargo_command_matches_loom_step(
    rustflags: str,
    cargo_args: List[str],
    pkg_name: str,
    subcommand: str,
    required_flag: str,
) -> bool:
    if not re.search(r"(?:^|\s)--cfg(?:=|\s+)loom(?:\s|$)", rustflags):
        return False
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != subcommand:
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    return (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), "exercises/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
        and required_flag in sub_args
    )


def discover_loom_exercise_crates(
    repo_root: pathlib.Path,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover all `exercises/*` crates declaring `[target.'cfg(loom)'.dev-dependencies]`
    (or `dependencies`), returning `[(package_name, manifest_path), ...]`."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return []

    members = _parse_workspace_members(exercises_dir / "Cargo.toml")
    candidate_dirs = (
        [exercises_dir / m for m in members]
        if members
        else [
            d
            for d in sorted(exercises_dir.iterdir())
            if d.is_dir() and d.name not in ("target", ".git")
        ]
    )

    loom_crates: List[Tuple[str, pathlib.Path]] = []
    for crate_dir in candidate_dirs:
        manifest = crate_dir / "Cargo.toml"
        if _crate_has_cfg_loom_dev_deps(manifest):
            loom_crates.append((_crate_package_name(crate_dir), manifest))
    return loom_crates


def verify_ci_exercise_loom_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every `exercises/*` crate declaring `[target.'cfg(loom)'.dev-dependencies]` has
    matching `RUSTFLAGS="--cfg loom"` compile (`--no-run`) and `cargo clippy` steps in CI."""
    loom_crates = discover_loom_exercise_crates(repo_root)
    if not loom_crates:
        return

    workflow_path = repo_root / ".github" / "workflows" / "verify-lessons.yml"
    workflow_rel = ".github/workflows/verify-lessons.yml"
    if not workflow_path.is_file():
        errors.append(
            f"{workflow_rel}: ci-parity lint: workflow file is missing while `exercises/` "
            f"declares cfg(loom) dev-dependencies in {', '.join(p for p, _ in loom_crates)}"
        )
        return

    step_runs = _extract_workflow_step_runs(workflow_path.read_text(encoding="utf-8"))
    all_cargo_commands: List[Tuple[str, List[str]]] = []
    for effective_env, run_script in step_runs:
        all_cargo_commands.extend(_iter_step_cargo_commands(effective_env, run_script))

    for pkg_name, manifest in loom_crates:
        has_compile = any(
            _cargo_command_matches_loom_step(rustflags, cargo_args, pkg_name, "test", "--no-run")
            for rustflags, cargo_args in all_cargo_commands
        )
        has_clippy = any(
            _cargo_command_matches_loom_step(
                rustflags, cargo_args, pkg_name, "clippy", "--all-targets"
            )
            for rustflags, cargo_args in all_cargo_commands
        )
        rel_manifest = manifest.relative_to(repo_root).as_posix()
        if not has_compile:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `RUSTFLAGS=\"--cfg loom\" cargo test "
                f"... --manifest-path exercises/Cargo.toml -p {pkg_name} --no-run` step for {rel_manifest}"
            )
        if not has_clippy:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `RUSTFLAGS=\"--cfg loom\" cargo clippy "
                f"... --manifest-path exercises/Cargo.toml -p {pkg_name} --all-targets ...` step for {rel_manifest}"
            )


NO_STD_ATTR_RE = re.compile(
    r"^\s*#!\s*\[\s*(?:no_std|cfg_attr\s*\([^[\]]*,\s*no_std\s*\))\s*\]",
    re.M,
)


def _load_crate_rl_metadata(manifest_path: pathlib.Path) -> Dict[str, object]:
    """Return `[package.metadata.rl]` from a crate `Cargo.toml`, or `{}` if absent."""
    if not manifest_path.is_file():
        return {}
    try:
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError:
        return {}
    pkg = data.get("package")
    if not isinstance(pkg, dict):
        return {}
    metadata = pkg.get("metadata")
    if not isinstance(metadata, dict):
        return {}
    rl_meta = metadata.get("rl")
    return rl_meta if isinstance(rl_meta, dict) else {}


def _crate_declares_features(manifest_path: pathlib.Path) -> bool:
    """Return True if a crate `Cargo.toml` declares a non-empty `[features]` table."""
    if not manifest_path.is_file():
        return False
    try:
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError:
        return False
    features = data.get("features")
    return isinstance(features, dict) and bool(features)


def discover_helper_exercise_crates(
    repo_root: pathlib.Path,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover all `exercises/*` crates declaring `[package.metadata.rl] role = "helper"`."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return []
    members = _parse_workspace_members(exercises_dir / "Cargo.toml")
    candidate_dirs = (
        [exercises_dir / m for m in members]
        if members
        else [
            d
            for d in sorted(exercises_dir.iterdir())
            if d.is_dir() and d.name not in ("target", ".git")
        ]
    )
    helpers: List[Tuple[str, pathlib.Path]] = []
    for crate_dir in candidate_dirs:
        manifest = crate_dir / "Cargo.toml"
        meta = _load_crate_rl_metadata(manifest)
        if meta.get("role") == "helper":
            helpers.append((_crate_package_name(crate_dir), manifest))
    return helpers


def discover_miri_eligible_unsafe_crates(
    repo_root: pathlib.Path,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover Miri-eligible `examples/*` unsafe crates from `ALLOWED_UNSAFE_CRATES`,
    skipping crates with `[package.metadata.rl] miri = false`."""
    miri_crates: List[Tuple[str, pathlib.Path]] = []
    for rel_crate in sorted(ALLOWED_UNSAFE_CRATES):
        if not rel_crate.startswith("examples/"):
            continue
        crate_dir = repo_root / rel_crate
        manifest = crate_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        meta = _load_crate_rl_metadata(manifest)
        if meta.get("miri") is False:
            continue
        miri_crates.append((_crate_package_name(crate_dir), manifest))
    return miri_crates


def discover_nostd_crates(
    repo_root: pathlib.Path,
) -> List[Tuple[str, str, pathlib.Path, bool]]:
    """Discover `no_std` crates across `examples/` and `exercises/` by scanning
    comment/string-stripped `src/lib.rs` for `#![no_std]` or `#![cfg_attr(..., no_std)]`.
    Returns `[(workspace_name, package_name, lib_rs_path, has_features), ...]`."""
    found: List[Tuple[str, str, pathlib.Path, bool]] = []
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        members = _parse_workspace_members(ws_dir / "Cargo.toml")
        candidate_dirs = (
            [ws_dir / m for m in members]
            if members
            else [
                d
                for d in sorted(ws_dir.iterdir())
                if d.is_dir() and d.name not in ("target", ".git")
            ]
        )
        for crate_dir in candidate_dirs:
            lib_rs = crate_dir / "src" / "lib.rs"
            manifest = crate_dir / "Cargo.toml"
            if not lib_rs.is_file() or not manifest.is_file():
                continue
            masked = _mask_rust_strings_and_comments(lib_rs.read_text(encoding="utf-8"))
            if NO_STD_ATTR_RE.search(masked):
                found.append(
                    (
                        ws_name,
                        _crate_package_name(crate_dir),
                        lib_rs,
                        _crate_declares_features(manifest),
                    )
                )
    return found


def _cargo_command_matches_helper_test(cargo_args: List[str], pkg_name: str) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--no-run" in sub_args or "--doc" in sub_args:
        return False
    return _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), "exercises/Cargo.toml"
    ) and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)


def _cargo_command_matches_miri_test(
    cmd_env: Dict[str, str],
    cargo_args: List[str],
    pkg_name: str,
    tree_borrows_strict_provenance: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if (
        len(cargo_args) <= subcmd_idx + 1
        or cargo_args[subcmd_idx] != "miri"
        or cargo_args[subcmd_idx + 1] != "test"
    ):
        return False
    sub_args = cargo_args[subcmd_idx + 2 :]
    if "--no-run" in sub_args or "--doc" in sub_args:
        return False
    if not (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), "examples/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
    ):
        return False
    miriflags = cmd_env.get("MIRIFLAGS", "")
    has_tb = "-Zmiri-tree-borrows" in miriflags
    has_sp = "-Zmiri-strict-provenance" in miriflags
    if tree_borrows_strict_provenance:
        return has_tb and has_sp
    return not has_tb


def _cargo_command_matches_nostd_check(
    cargo_args: List[str],
    ws_name: str,
    pkg_name: str,
    require_no_default_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "check":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if not (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), f"{ws_name}/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
    ):
        return False
    if require_no_default_features and "--no-default-features" not in sub_args:
        return False
    return True


def discover_featured_std_example_crates(
    repo_root: pathlib.Path,
    nostd_crates: Optional[Sequence[Tuple[str, str, pathlib.Path, bool]]] = None,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover non-`no_std` crates in `examples/` that declare a non-empty `[features]` table."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return []
    resolved_nostd = (
        discover_nostd_crates(repo_root) if nostd_crates is None else nostd_crates
    )
    nostd_example_pkgs = {pkg for ws, pkg, _, _ in resolved_nostd if ws == "examples"}
    members = _parse_workspace_members(examples_dir / "Cargo.toml")
    candidate_dirs = (
        [examples_dir / m for m in members]
        if members
        else [
            d
            for d in sorted(examples_dir.iterdir())
            if d.is_dir() and d.name not in ("target", ".git")
        ]
    )
    found: List[Tuple[str, pathlib.Path]] = []
    for crate_dir in candidate_dirs:
        manifest = crate_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        pkg_name = _crate_package_name(crate_dir)
        if pkg_name in nostd_example_pkgs:
            continue
        if _crate_declares_features(manifest):
            found.append((pkg_name, manifest))
    return found


def _cargo_command_matches_examples_workspace_test(
    cargo_args: List[str],
    *,
    all_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--no-run" in sub_args or "--doc" in sub_args:
        return False
    if not _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), "examples/Cargo.toml"
    ):
        return False
    if "--workspace" not in sub_args:
        return False
    if all_features:
        return "--all-features" in sub_args
    return (
        "--all-features" not in sub_args
        and "--no-default-features" not in sub_args
        and not any(a == "--features" or a.startswith("--features=") for a in sub_args)
    )


def _cargo_command_matches_no_default_features_test(
    cargo_args: List[str],
    pkg_name: str,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--no-run" in sub_args or "--doc" in sub_args:
        return False
    return (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), "examples/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
        and "--no-default-features" in sub_args
    )


def discover_featured_std_exercise_crates(
    repo_root: pathlib.Path,
    nostd_crates: Optional[Sequence[Tuple[str, str, pathlib.Path, bool]]] = None,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover non-`no_std` crates in `exercises/` that declare a non-empty `[features]` table."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return []
    resolved_nostd = (
        discover_nostd_crates(repo_root) if nostd_crates is None else nostd_crates
    )
    nostd_exercise_pkgs = {pkg for ws, pkg, _, _ in resolved_nostd if ws == "exercises"}
    members = _parse_workspace_members(exercises_dir / "Cargo.toml")
    candidate_dirs = (
        [exercises_dir / m for m in members]
        if members
        else [
            d
            for d in sorted(exercises_dir.iterdir())
            if d.is_dir() and d.name not in ("target", ".git")
        ]
    )
    found: List[Tuple[str, pathlib.Path]] = []
    for crate_dir in candidate_dirs:
        manifest = crate_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        pkg_name = _crate_package_name(crate_dir)
        if pkg_name in nostd_exercise_pkgs:
            continue
        if _crate_declares_features(manifest):
            found.append((pkg_name, manifest))
    return found


def _cargo_command_matches_fetch(cargo_args: List[str], manifest_path: str) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "fetch":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    return "--locked" in sub_args and _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), manifest_path
    )


def _cargo_command_matches_workspace_clippy(
    cargo_args: List[str],
    ws_name: str,
    *,
    all_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "clippy":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if not _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), f"{ws_name}/Cargo.toml"
    ):
        return False
    if "--workspace" not in sub_args:
        return False
    if all_features:
        return "--all-features" in sub_args
    return (
        "--all-features" not in sub_args
        and "--no-default-features" not in sub_args
        and not any(a == "--features" or a.startswith("--features=") for a in sub_args)
    )


def _cargo_command_matches_exercises_workspace_doc(
    cargo_args: List[str],
    *,
    all_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--doc" not in sub_args or "--no-run" in sub_args:
        return False
    if not _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), "exercises/Cargo.toml"
    ):
        return False
    if "--workspace" not in sub_args:
        return False
    if all_features:
        return "--all-features" in sub_args
    return (
        "--all-features" not in sub_args
        and "--no-default-features" not in sub_args
        and not any(a == "--features" or a.startswith("--features=") for a in sub_args)
    )


def _cargo_command_matches_exercise_no_default_features(
    cargo_args: List[str],
    pkg_name: str,
    mode: str,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx:
        return False
    subcmd = cargo_args[subcmd_idx]
    sub_args = cargo_args[subcmd_idx + 1 :]
    if not (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), "exercises/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
        and "--no-default-features" in sub_args
    ):
        return False
    if mode == "no_run":
        return subcmd == "test" and "--no-run" in sub_args and "--doc" not in sub_args
    if mode == "doc":
        return subcmd == "test" and "--doc" in sub_args and "--no-run" not in sub_args
    if mode == "clippy":
        return subcmd == "clippy"
    return False


def verify_ci_shared_crate_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure `.github/workflows/verify-lessons.yml` covers every discovered helper exercise crate,
    Miri-eligible unsafe example crate, `no_std` crate across `examples/` and `exercises/`,
    default + `--all-features` `examples/` workspace test steps, per-crate `--no-default-features`
    checks for featured non-`no_std` crates in both `examples/` and `exercises/`, pre-fetch ordering
    before unit tests, `--check-drill-stub-rejection`, default-feature Clippy for both workspaces,
    and default-feature `exercises/` doctests."""
    helper_crates = discover_helper_exercise_crates(repo_root)
    miri_crates = discover_miri_eligible_unsafe_crates(repo_root)
    nostd_crates = discover_nostd_crates(repo_root)
    featured_std_crates = discover_featured_std_example_crates(
        repo_root, nostd_crates=nostd_crates
    )
    featured_std_exercise_crates = discover_featured_std_exercise_crates(
        repo_root, nostd_crates=nostd_crates
    )
    has_examples_workspace = (repo_root / "examples" / "Cargo.toml").is_file()
    has_exercises_workspace = (repo_root / "exercises" / "Cargo.toml").is_file()

    if (
        not helper_crates
        and not miri_crates
        and not nostd_crates
        and not featured_std_crates
        and not featured_std_exercise_crates
        and not has_examples_workspace
        and not has_exercises_workspace
    ):
        return

    workflow_path = repo_root / ".github" / "workflows" / "verify-lessons.yml"
    workflow_rel = ".github/workflows/verify-lessons.yml"
    if not workflow_path.is_file():
        errors.append(
            f"{workflow_rel}: ci-parity lint: workflow file is missing while workspace defines "
            f"{len(helper_crates)} helper crate(s), {len(miri_crates)} Miri-eligible unsafe "
            f"crate(s), {len(nostd_crates)} no_std crate(s), "
            f"{len(featured_std_crates)} featured std example crate(s), and "
            f"{len(featured_std_exercise_crates)} featured std exercise crate(s)"
        )
        return

    step_runs = _extract_workflow_step_runs(workflow_path.read_text(encoding="utf-8"))
    all_cargo_commands: List[Tuple[Dict[str, str], List[str]]] = []
    indexed_cargo_commands: List[Tuple[int, Dict[str, str], List[str]]] = []
    unittest_step_indices: List[int] = []
    verify_course_runs: List[str] = []

    for step_idx, (effective_env, run_script) in enumerate(step_runs):
        step_cargo = _iter_step_cargo_commands_with_env(effective_env, run_script)
        all_cargo_commands.extend(step_cargo)
        for cmd_env, cargo_args in step_cargo:
            indexed_cargo_commands.append((step_idx, cmd_env, cargo_args))
        if re.search(r"\bunittest\b", run_script):
            unittest_step_indices.append(step_idx)
        for line in run_script.splitlines():
            stripped = line.strip()
            if "scripts/verify_course.py" in stripped and "--miri-only" not in stripped:
                verify_course_runs.append(stripped)

    if unittest_step_indices:
        first_unittest_idx = min(unittest_step_indices)
        if has_examples_workspace:
            has_prefetch_examples = any(
                step_idx < first_unittest_idx
                and _cargo_command_matches_fetch(cargo_args, "examples/Cargo.toml")
                for step_idx, _cmd_env, cargo_args in indexed_cargo_commands
            )
            if not has_prefetch_examples:
                errors.append(
                    f"{workflow_rel}: ci-parity lint: missing pre-fetch step "
                    "`cargo fetch --locked --manifest-path examples/Cargo.toml` before unit tests"
                )
        if has_exercises_workspace:
            has_prefetch_exercises = any(
                step_idx < first_unittest_idx
                and _cargo_command_matches_fetch(cargo_args, "exercises/Cargo.toml")
                for step_idx, _cmd_env, cargo_args in indexed_cargo_commands
            )
            if not has_prefetch_exercises:
                errors.append(
                    f"{workflow_rel}: ci-parity lint: missing pre-fetch step "
                    "`cargo fetch --locked --manifest-path exercises/Cargo.toml` before unit tests"
                )

    if verify_course_runs and (repo_root / "exercises").is_dir():
        if not any("--check-drill-stub-rejection" in cmd for cmd in verify_course_runs):
            errors.append(
                f"{workflow_rel}: ci-parity lint: `scripts/verify_course.py` step must pass "
                "`--check-drill-stub-rejection`"
            )

    if has_examples_workspace:
        has_default_ws_test = any(
            _cargo_command_matches_examples_workspace_test(cargo_args, all_features=False)
            for _cmd_env, cargo_args in all_cargo_commands
        )
        has_all_features_ws_test = any(
            _cargo_command_matches_examples_workspace_test(cargo_args, all_features=True)
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_default_ws_test:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default-features workspace test step "
                "`cargo test --locked --manifest-path examples/Cargo.toml --workspace`"
            )
        if not has_all_features_ws_test:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing all-features workspace test step "
                "`cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features`"
            )
        has_any_examples_clippy = any(
            (
                len(cargo_args) > (2 if cargo_args[1].startswith("+") else 1)
                and cargo_args[2 if cargo_args[1].startswith("+") else 1] == "clippy"
                and _cargo_args_has_option_value(
                    cargo_args[(3 if cargo_args[1].startswith("+") else 2) :],
                    ("--manifest-path",),
                    "examples/Cargo.toml",
                )
            )
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if has_exercises_workspace or has_any_examples_clippy:
            has_default_examples_clippy = any(
                _cargo_command_matches_workspace_clippy(
                    cargo_args, "examples", all_features=False
                )
                for _cmd_env, cargo_args in all_cargo_commands
            )
            if not has_default_examples_clippy:
                errors.append(
                    f"{workflow_rel}: ci-parity lint: missing default-features Clippy step "
                    "`cargo clippy --locked --manifest-path examples/Cargo.toml --workspace "
                    "--all-targets -- -D warnings`"
                )

    if has_exercises_workspace:
        has_default_exercises_clippy = any(
            _cargo_command_matches_workspace_clippy(
                cargo_args, "exercises", all_features=False
            )
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_default_exercises_clippy:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default-features Clippy step "
                "`cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace "
                "--all-targets -- -D warnings`"
            )
        has_default_exercises_doc = any(
            _cargo_command_matches_exercises_workspace_doc(cargo_args, all_features=False)
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_default_exercises_doc:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default-features exercises doctest step "
                "`cargo test --locked --manifest-path exercises/Cargo.toml --workspace --doc`"
            )

    for pkg_name, manifest in featured_std_crates:
        rel_manifest = manifest.relative_to(repo_root).as_posix()
        has_minimal_test = any(
            _cargo_command_matches_no_default_features_test(cargo_args, pkg_name)
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_minimal_test:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing minimal-features test step "
                f"`cargo test --locked --manifest-path examples/Cargo.toml -p {pkg_name} "
                f"--no-default-features` for {rel_manifest}"
            )

    for pkg_name, manifest in featured_std_exercise_crates:
        rel_manifest = manifest.relative_to(repo_root).as_posix()
        has_ex_no_run = any(
            _cargo_command_matches_exercise_no_default_features(cargo_args, pkg_name, "no_run")
            for _cmd_env, cargo_args in all_cargo_commands
        )
        has_ex_doc = any(
            _cargo_command_matches_exercise_no_default_features(cargo_args, pkg_name, "doc")
            for _cmd_env, cargo_args in all_cargo_commands
        )
        has_ex_clippy = any(
            _cargo_command_matches_exercise_no_default_features(cargo_args, pkg_name, "clippy")
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_ex_no_run:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing minimal-features compile step "
                f"`cargo test --locked --manifest-path exercises/Cargo.toml -p {pkg_name} "
                f"--no-default-features --no-run` for {rel_manifest}"
            )
        if not has_ex_doc:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing minimal-features doctest step "
                f"`cargo test --locked --manifest-path exercises/Cargo.toml -p {pkg_name} "
                f"--no-default-features --doc` for {rel_manifest}"
            )
        if not has_ex_clippy:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing minimal-features Clippy step "
                f"`cargo clippy --locked --manifest-path exercises/Cargo.toml -p {pkg_name} "
                f"--no-default-features --all-targets -- -D warnings` for {rel_manifest}"
            )

    for pkg_name, manifest in helper_crates:
        rel_manifest = manifest.relative_to(repo_root).as_posix()
        has_test = any(
            _cargo_command_matches_helper_test(cargo_args, pkg_name)
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_test:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing helper crate test step "
                f"`cargo test ... --manifest-path exercises/Cargo.toml -p {pkg_name}` for {rel_manifest}"
            )

    for pkg_name, manifest in miri_crates:
        rel_manifest = manifest.relative_to(repo_root).as_posix()
        has_default = any(
            _cargo_command_matches_miri_test(cmd_env, cargo_args, pkg_name, False)
            for cmd_env, cargo_args in all_cargo_commands
        )
        has_tb_sp = any(
            _cargo_command_matches_miri_test(cmd_env, cargo_args, pkg_name, True)
            for cmd_env, cargo_args in all_cargo_commands
        )
        if not has_default:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default Miri test step "
                f"`cargo +nightly miri test ... --manifest-path examples/Cargo.toml -p {pkg_name}` "
                f"for {rel_manifest}"
            )
        if not has_tb_sp:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing Tree Borrows + Strict Provenance Miri "
                f"test step (`MIRIFLAGS=\"-Zmiri-tree-borrows -Zmiri-strict-provenance\"`) for "
                f"`{pkg_name}` ({rel_manifest})"
            )

    for ws_name, pkg_name, lib_rs, has_features in nostd_crates:
        rel_lib = lib_rs.relative_to(repo_root).as_posix()
        has_check = any(
            _cargo_command_matches_nostd_check(cargo_args, ws_name, pkg_name, has_features)
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_check:
            extra_flag = " --no-default-features" if has_features else ""
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing no_std check step "
                f"`cargo check ... --manifest-path {ws_name}/Cargo.toml -p {pkg_name}{extra_flag}` "
                f"for {rel_lib}"
            )


def _strip_yaml_comment(raw: str) -> str:
    """Strip an unquoted trailing `# ...` YAML comment from a scalar line."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(raw):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or raw[idx - 1].isspace():
                return raw[:idx].rstrip()
    return raw.rstrip()


def _extract_yaml_on_triggers(workflow_text: str) -> Set[str]:
    """Structurally extract trigger event names from a GitHub Actions workflow `on:` section."""
    doc = parse_yaml_workflow(workflow_text)
    if "on" not in doc:
        return set()
    on_val = doc["on"]
    triggers: Set[str] = set()
    if isinstance(on_val, str):
        tok = on_val.strip()
        if tok:
            triggers.add(tok)
    elif isinstance(on_val, list):
        for item in on_val:
            if not isinstance(item, str) or not item.strip():
                raise YamlParseError(f"unsupported non-string trigger item in `on:` sequence: {item!r}")
            triggers.add(item.strip())
    elif isinstance(on_val, dict):
        for key in on_val.keys():
            if not isinstance(key, str) or not key.strip():
                raise YamlParseError(f"invalid trigger key in `on:` mapping: {key!r}")
            triggers.add(key.strip())
    elif on_val is not None:
        raise YamlParseError(f"unsupported `on:` value type: {type(on_val).__name__}")
    return triggers


def _normalize_yaml_permissions(raw_perms: object) -> Dict[str, str]:
    """Normalize a parsed YAML `permissions:` node into a `{scope: level}` dict."""
    if raw_perms is None:
        return {}
    if isinstance(raw_perms, str):
        val = raw_perms.strip()
        return {"__scalar__": val} if val else {}
    if isinstance(raw_perms, dict):
        perms: Dict[str, str] = {}
        for k, v in raw_perms.items():
            if v is None:
                continue
            if not isinstance(v, str):
                raise YamlParseError(f"invalid permission value for {k!r}: {v!r}")
            perms[str(k).strip()] = v.strip()
        return perms
    raise YamlParseError(f"unsupported `permissions:` value type: {type(raw_perms).__name__}")


def _extract_yaml_jobs_metadata(
    workflow_text: str,
) -> Dict[str, Dict[str, object]]:
    """Extract per-job `if` expression, `permissions` mapping, and step `run` scripts from a workflow."""
    doc = parse_yaml_workflow(workflow_text)
    workflow_perms = (
        _normalize_yaml_permissions(doc["permissions"]) if "permissions" in doc else {}
    )
    raw_jobs = doc.get("jobs")
    if raw_jobs is None:
        return {}
    if not isinstance(raw_jobs, dict):
        raise YamlParseError("workflow `jobs:` must be a YAML mapping")

    jobs: Dict[str, Dict[str, object]] = {}
    for job_name, job_cfg in raw_jobs.items():
        if not isinstance(job_cfg, dict):
            raise YamlParseError(f"job {job_name!r} definition must be a YAML mapping")
        raw_if = job_cfg.get("if", "")
        if raw_if is None:
            if_expr = ""
        elif isinstance(raw_if, str):
            if_expr = raw_if.strip()
        else:
            raise YamlParseError(f"job {job_name!r} `if:` must be a scalar expression")

        if "permissions" in job_cfg:
            job_perms = _normalize_yaml_permissions(job_cfg["permissions"])
        else:
            job_perms = dict(workflow_perms)

        run_scripts: List[str] = []
        raw_steps = job_cfg.get("steps")
        if raw_steps is not None:
            if not isinstance(raw_steps, list):
                raise YamlParseError(f"job {job_name!r} `steps:` must be a YAML sequence")
            for step in raw_steps:
                if not isinstance(step, dict):
                    raise YamlParseError(f"step in job {job_name!r} must be a YAML mapping")
                if "run" in step and step["run"] is not None:
                    if not isinstance(step["run"], str):
                        raise YamlParseError(f"step `run:` in job {job_name!r} must be a string")
                    run_scripts.append(step["run"])

        jobs[str(job_name)] = {
            "if": if_expr,
            "permissions": job_perms,
            "run_scripts": run_scripts,
        }
    return jobs


def verify_workflow_policy(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce GitHub Actions workflow policy invariants:
    1. `.github/workflows/verify-lessons.yml` stays `workflow_dispatch`-only (no `pull_request`,
       `push`, `pull_request_target`, `merge_group`, or `schedule` triggers).
    2. `.github/workflows/instant-merge.yml` exists, triggers on `pull_request`, and has at
       least one job that itself holds `contents: write` + `pull-requests: write`, guards against
       draft PRs and external forks, and invokes `gh pr merge` with `--match-head-commit`.
    """
    workflows_dir = repo_root / ".github" / "workflows"
    if not workflows_dir.is_dir():
        return

    verify_path = workflows_dir / "verify-lessons.yml"
    verify_rel = ".github/workflows/verify-lessons.yml"
    if not verify_path.is_file():
        errors.append(
            f"{verify_rel}: workflow-policy lint: required workflow file is missing"
        )
    else:
        verify_text = verify_path.read_text(encoding="utf-8")
        try:
            triggers = _extract_yaml_on_triggers(verify_text)
        except YamlParseError as exc:
            errors.append(
                f"{verify_rel}: workflow-policy lint: failed to parse YAML workflow ({exc})"
            )
            triggers = None
        if triggers is not None:
            if not triggers:
                errors.append(
                    f"{verify_rel}: workflow-policy lint: missing or unreadable `on:` trigger block"
                )
            else:
                if "workflow_dispatch" not in triggers:
                    errors.append(
                        f"{verify_rel}: workflow-policy lint: workflow must declare `workflow_dispatch`"
                    )
                disallowed = sorted(triggers - {"workflow_dispatch"})
                if disallowed:
                    errors.append(
                        f"{verify_rel}: workflow-policy lint: workflow must be `workflow_dispatch`-only, "
                        f"but also declares trigger(s): {', '.join(disallowed)}"
                    )

    merge_path = workflows_dir / "instant-merge.yml"
    merge_rel = ".github/workflows/instant-merge.yml"
    if not merge_path.is_file():
        errors.append(
            f"{merge_rel}: workflow-policy lint: required instant-merge workflow file is missing"
        )
        return

    merge_text = merge_path.read_text(encoding="utf-8")
    try:
        merge_triggers = _extract_yaml_on_triggers(merge_text)
        jobs_meta = _extract_yaml_jobs_metadata(merge_text)
    except YamlParseError as exc:
        errors.append(
            f"{merge_rel}: workflow-policy lint: failed to parse YAML workflow ({exc})"
        )
        return

    if "pull_request" not in merge_triggers:
        errors.append(
            f"{merge_rel}: workflow-policy lint: instant-merge workflow must trigger on `pull_request`"
        )
    if "pull_request_target" in merge_triggers:
        errors.append(
            f"{merge_rel}: workflow-policy lint: instant-merge workflow must not use unsafe "
            "`pull_request_target` trigger"
        )

    if not jobs_meta:
        errors.append(
            f"{merge_rel}: workflow-policy lint: instant-merge workflow defines no jobs"
        )
    else:
        has_write_perms = False
        gh_merge_cmd_count = 0
        unsafe_gh_merge_jobs: List[str] = []
        valid_merge_jobs: List[str] = []
        for job_name, meta in jobs_meta.items():
            if_expr = str(meta.get("if", ""))
            has_guard = (
                "!github.event.pull_request.draft" in if_expr
                and "github.event.pull_request.head.repo.full_name == github.repository" in if_expr
            )
            perms = meta.get("permissions")
            job_has_any_write = False
            job_has_merge_write_perms = False
            if isinstance(perms, dict):
                if perms.get("__scalar__") == "write-all":
                    job_has_any_write = True
                    job_has_merge_write_perms = True
                else:
                    if any(v == "write" for k, v in perms.items() if k != "__scalar__"):
                        job_has_any_write = True
                    if perms.get("contents") == "write" and perms.get("pull-requests") == "write":
                        job_has_merge_write_perms = True
            if job_has_merge_write_perms:
                has_write_perms = True

            run_scripts = meta.get("run_scripts", [])
            job_invokes_gh_merge = False
            job_has_unsafe_gh_merge = False
            if isinstance(run_scripts, list):
                for run_script in run_scripts:
                    for cmd in _split_shell_logical_commands(str(run_script)):
                        if re.search(r"\bgh\s+pr\s+merge\b", cmd):
                            job_invokes_gh_merge = True
                            gh_merge_cmd_count += 1
                            if not re.search(r"--match-head-commit\b", cmd):
                                job_has_unsafe_gh_merge = True

            if (job_has_any_write or job_invokes_gh_merge) and not has_guard:
                errors.append(
                    f"{merge_rel}: workflow-policy lint: job '{job_name}' holds write permissions "
                    "or invokes `gh pr merge` without guarding `if:` against draft PRs "
                    "(`!github.event.pull_request.draft`) and external forks "
                    "(`github.event.pull_request.head.repo.full_name == github.repository`)"
                )
            if job_has_unsafe_gh_merge:
                unsafe_gh_merge_jobs.append(job_name)
            if (
                job_has_merge_write_perms
                and has_guard
                and job_invokes_gh_merge
                and not job_has_unsafe_gh_merge
            ):
                valid_merge_jobs.append(job_name)

        if not has_write_perms:
            errors.append(
                f"{merge_rel}: workflow-policy lint: merge job must declare "
                "`contents: write` and `pull-requests: write` permissions"
            )
        if gh_merge_cmd_count == 0 or unsafe_gh_merge_jobs:
            errors.append(
                f"{merge_rel}: workflow-policy lint: instant-merge workflow must invoke "
                "`gh pr merge` with `--match-head-commit`"
            )
        if has_write_perms and gh_merge_cmd_count > 0 and not unsafe_gh_merge_jobs and not valid_merge_jobs:
            errors.append(
                f"{merge_rel}: workflow-policy lint: the same job must hold `contents: write` "
                "and `pull-requests: write`, guard against drafts and forks, and invoke "
                "`gh pr merge` with `--match-head-commit`"
            )


def verify_exercise_readme_inventory(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `exercises/README.md` documents every `exercises/*/tests/*.rs` integration test
    and accurately reflects `src/milestone.rs` coverage across all exercise crates."""
    exercises_dir = repo_root / "exercises"
    members = _parse_workspace_members(exercises_dir / "Cargo.toml")
    readme_path = exercises_dir / "README.md"
    if not members or not readme_path.is_file():
        return

    readme_text = readme_path.read_text(encoding="utf-8")

    # 1. Every integration test file under exercises/<member>/tests/*.rs must be documented
    for member in members:
        tests_dir = exercises_dir / member / "tests"
        if not tests_dir.is_dir():
            continue
        for test_file in sorted(tests_dir.glob("*.rs")):
            if not test_file.is_file():
                continue
            expected_rel = f"tests/{test_file.name}"
            expected_qualified = f"{member}/{expected_rel}"
            qualified_re = re.compile(
                rf"(?<![A-Za-z0-9_-]){re.escape(expected_qualified)}(?![A-Za-z0-9_-])"
            )
            if not qualified_re.search(readme_text):
                errors.append(
                    f"exercises/README.md: exercise-inventory lint: integration test "
                    f"'exercises/{member}/{expected_rel}' is not documented in exercises/README.md"
                )

    # 2. Every crate defining src/milestone.rs must be accurately documented
    milestone_members = [
        member
        for member in members
        if (exercises_dir / member / "src" / "milestone.rs").is_file()
    ]
    if not milestone_members:
        return

    milestone_lines = [
        line for line in readme_text.splitlines() if "src/milestone.rs" in line
    ]
    if not milestone_lines:
        errors.append(
            f"exercises/README.md: exercise-inventory lint: missing 'src/milestone.rs' "
            f"inventory documentation ({len(milestone_members)}/{len(members)} crates define src/milestone.rs)"
        )
        return

    if len(milestone_members) == len(members):
        states_all = any(
            ALL_MILESTONE_COVERAGE_RE.search(line) for line in milestone_lines
        )
        lists_every_member = all(
            any(re.search(rf"\b{re.escape(m)}\b", line) for line in milestone_lines)
            for m in milestone_members
        )
        if not (states_all or lists_every_member):
            errors.append(
                f"exercises/README.md: exercise-inventory lint: all {len(members)} exercise crates "
                "define 'src/milestone.rs', but exercises/README.md does not document full coverage "
                "across all crates"
            )
    else:
        for member in milestone_members:
            if not any(
                re.search(rf"\b{re.escape(member)}\b", line)
                for line in milestone_lines
            ):
                errors.append(
                    f"exercises/README.md: exercise-inventory lint: crate '{member}' defines "
                    "'src/milestone.rs' but is omitted from src/milestone.rs inventory in exercises/README.md"
                )


def _is_in_repo_zero_dep_path_dependency(
    manifest_path: pathlib.Path,
    spec: object,
    repo_root: Optional[pathlib.Path],
) -> bool:
    """Return True if a dependency entry points to an in-repo path crate with no active external deps."""
    if repo_root is None or not isinstance(spec, dict):
        return False
    rel_path = spec.get("path")
    if not isinstance(rel_path, str):
        return False
    if any(k in spec for k in ("version", "git", "registry")):
        return False
    try:
        dep_manifest = (manifest_path.parent / rel_path / "Cargo.toml").resolve()
        dep_manifest.relative_to(repo_root.resolve())
    except (OSError, ValueError):
        return False
    if not dep_manifest.is_file():
        return False
    try:
        dep_data = tomllib.loads(dep_manifest.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError:
        return False

    enabled_features: Set[str] = set()
    features_table = dep_data.get("features")
    if isinstance(features_table, dict):
        default_enabled = spec.get("default-features", True) is not False
        if default_enabled and isinstance(features_table.get("default"), list):
            enabled_features.update(
                f for f in features_table["default"] if isinstance(f, str)
            )
    if isinstance(spec.get("features"), list):
        enabled_features.update(f for f in spec["features"] if isinstance(f, str))

    deps = dep_data.get("dependencies")
    if isinstance(deps, dict):
        for dep_name, dep_spec in deps.items():
            is_optional = isinstance(dep_spec, dict) and dep_spec.get("optional") is True
            if (
                is_optional
                and dep_name not in enabled_features
                and f"dep:{dep_name}" not in enabled_features
            ):
                continue
            if not _is_in_repo_zero_dep_path_dependency(dep_manifest, dep_spec, repo_root):
                return False
    return True


def _find_workspace_manifest(
    manifest_path: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Optional[pathlib.Path]:
    """Walk up from a crate manifest to find the enclosing `[workspace]` Cargo.toml."""
    cur = manifest_path.resolve().parent
    stop = repo_root.resolve() if repo_root is not None else None
    while True:
        candidate = cur / "Cargo.toml"
        if candidate.is_file():
            try:
                data = tomllib.loads(candidate.read_text(encoding="utf-8"))
            except (tomllib.TOMLDecodeError, OSError):
                data = {}
            if isinstance(data.get("workspace"), dict):
                return candidate
        if (stop is not None and cur == stop) or cur.parent == cur:
            break
        cur = cur.parent
    return None


def _expand_enabled_features(
    dep_data: dict,
    spec: object,
    ws_spec: object = None,
) -> Set[str]:
    """Compute the transitive set of enabled features and `dep:<name>` tokens for a path dep."""
    return expand_feature_activations(dep_data, spec, ws_spec).enabled_features


def _crate_external_dependency_names(
    manifest_path: pathlib.Path,
    workspace_pkgs: Set[str],
    repo_root: Optional[pathlib.Path] = None,
    *,
    include_dev: bool = True,
    include_cfg_targets: bool = True,
    walk_workspace_members: bool = True,
    enabled_features: Optional[Set[str]] = None,
    _visited: Optional[Set[pathlib.Path]] = None,
    _workspace_root: Optional[pathlib.Path] = None,
    _workspace_deps: Optional[Dict[str, object]] = None,
    _workspace_member_manifests: Optional[Dict[str, pathlib.Path]] = None,
    _resolver: Optional[CargoWorkspaceResolver] = None,
    _feature_activation: Optional[FeatureActivation] = None,
) -> Set[str]:
    """Return external dependency names declared in a Cargo.toml (including transitive
    local `path` and `.workspace = true` workspace dependencies with cycle detection)."""
    if not manifest_path.is_file():
        return set()
    resolved = manifest_path.resolve()
    visited = set() if _visited is None else _visited
    if resolved in visited:
        return set()
    next_visited = visited | {resolved}

    try:
        data = tomllib.loads(resolved.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError):
        return set()

    resolver = _resolver if _resolver is not None else CargoWorkspaceResolver(repo_root)
    # Always re-resolve workspace context for `resolved` so cross-workspace path dependencies
    # (e.g. `exercises/*` -> `examples/*`) inherit from their own enclosing workspace.
    ws_ctx = resolver.get_workspace_context(resolved)

    dep_tables = resolver.iter_dep_tables(
        data,
        include_dev=include_dev,
        include_cfg_targets=include_cfg_targets,
    )

    if _feature_activation is not None:
        dep_extra_features = _feature_activation.dep_extra_features
        enabled_optional_deps = _feature_activation.enabled_optional_deps
    elif enabled_features is not None:
        dep_extra_features = {}
        enabled_optional_deps = set()
        for tok in enabled_features:
            if tok.startswith("dep:"):
                enabled_optional_deps.add(tok[4:].strip())
            elif "/" in tok:
                lhs, rhs = tok.split("/", 1)
                if lhs.endswith("?"):
                    dep_extra_features.setdefault(lhs[:-1].strip(), set()).add(rhs.strip())
                else:
                    enabled_optional_deps.add(lhs.strip())
                    dep_extra_features.setdefault(lhs.strip(), set()).add(rhs.strip())
            else:
                enabled_optional_deps.add(tok)
    else:
        dep_extra_features = collect_all_declared_dep_extra_features(data)
        enabled_optional_deps = set()

    ext: Set[str] = set()
    for table in dep_tables:
        for dep_name, spec in table.items():
            if _feature_activation is not None or enabled_features is not None:
                is_optional = isinstance(spec, dict) and spec.get("optional") is True
                if (
                    is_optional
                    and dep_name not in enabled_optional_deps
                    and (enabled_features is None or dep_name not in enabled_features)
                    and (enabled_features is None or f"dep:{dep_name}" not in enabled_features)
                ):
                    continue

            lookup_name = (
                spec.get("package")
                if isinstance(spec, dict) and isinstance(spec.get("package"), str)
                else dep_name
            )
            dep_manifest, matched_ws_spec = resolver.resolve_local_dep_manifest(
                resolved, dep_name, spec, ws_ctx
            )
            if dep_manifest is None:
                if lookup_name in workspace_pkgs:
                    if not walk_workspace_members:
                        continue
                    if lookup_name in ws_ctx.member_manifests:
                        dep_manifest = ws_ctx.member_manifests[lookup_name].resolve()
                    else:
                        continue
                else:
                    ext.add(dep_name)
                    continue

            if dep_manifest is not None:
                is_ws_member = lookup_name in workspace_pkgs or dep_name in workspace_pkgs
                if is_ws_member and not walk_workspace_members:
                    continue
                if repo_root is not None:
                    try:
                        dep_manifest.relative_to(repo_root.resolve())
                    except ValueError:
                        ext.add(dep_name)
                        continue
                if not dep_manifest.is_file():
                    ext.add(dep_name)
                    continue
                try:
                    dep_data = tomllib.loads(dep_manifest.read_text(encoding="utf-8"))
                except (tomllib.TOMLDecodeError, OSError):
                    ext.add(dep_name)
                    continue
                forwarded = dep_extra_features.get(dep_name, set())
                child_activation = expand_feature_activations(
                    dep_data, spec, matched_ws_spec, extra_features=forwarded
                )
                ext.update(
                    _crate_external_dependency_names(
                        dep_manifest,
                        workspace_pkgs,
                        repo_root,
                        include_dev=False,
                        include_cfg_targets=include_cfg_targets,
                        walk_workspace_members=walk_workspace_members,
                        enabled_features=child_activation.enabled_features,
                        _visited=next_visited,
                        _resolver=resolver,
                        _feature_activation=child_activation,
                    )
                )
    return ext


def _lockfile_has_external_packages(
    lock_path: pathlib.Path,
    workspace_pkgs: Set[str],
) -> bool:
    """Return True if a Cargo.lock contains any external (non-workspace) package entries."""
    if not lock_path.is_file():
        return False
    try:
        data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError:
        return False
    packages = data.get("package")
    if not isinstance(packages, list):
        return False
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        if pkg.get("source") is not None:
            return True
        if isinstance(name, str) and name not in workspace_pkgs:
            return True
    return False


def verify_exercise_zero_dependency_claims(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject blanket zero-dependency claims about `exercises/` (or any exercise crate that
    declares direct or transitive external dependencies).

    Crates with unconditional external dev-dependencies (including transitive workspace
    members such as `ex-guard-kit` -> `proc-macro2`/`quote`/`syn`) require explicit
    runtime scoping (e.g., runtime `[dependencies]` are empty) in READMEs rather than
    blanket zero-dependency or default-offline wording. Crates with only `cfg(...)`-gated
    external dependencies (such as `cfg(loom)`) may scope to default mode vs `cfg(loom)`."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    members = _parse_workspace_members(exercises_dir / "Cargo.toml")
    workspace_pkgs: Set[str] = set()
    crates_with_any_deps: Set[str] = set()
    crates_with_unconditional_deps: Set[str] = set()
    crates_with_direct_deps: Set[str] = set()

    for member in members:
        crate_dir = exercises_dir / member
        pkg_name = _crate_package_name(crate_dir)
        workspace_pkgs.add(pkg_name)
        workspace_pkgs.add(member)

    for member in members:
        crate_dir = exercises_dir / member
        manifest = crate_dir / "Cargo.toml"
        pkg_name = _crate_package_name(crate_dir)
        all_ext = _crate_external_dependency_names(
            manifest,
            workspace_pkgs,
            repo_root,
            include_dev=True,
            include_cfg_targets=True,
            walk_workspace_members=True,
        )
        if all_ext:
            crates_with_any_deps.add(member)
            crates_with_any_deps.add(pkg_name)
        uncond_ext = _crate_external_dependency_names(
            manifest,
            workspace_pkgs,
            repo_root,
            include_dev=True,
            include_cfg_targets=False,
            walk_workspace_members=True,
        )
        if uncond_ext:
            crates_with_unconditional_deps.add(member)
            crates_with_unconditional_deps.add(pkg_name)
        direct_ext = _crate_external_dependency_names(
            manifest,
            workspace_pkgs,
            repo_root,
            include_dev=True,
            include_cfg_targets=True,
            walk_workspace_members=False,
        )
        if direct_ext:
            crates_with_direct_deps.add(member)
            crates_with_direct_deps.add(pkg_name)

    lock_has_ext = _lockfile_has_external_packages(
        exercises_dir / "Cargo.lock", workspace_pkgs
    )
    if not crates_with_any_deps and not lock_has_ext:
        return

    workspace_has_unconditional_ext = bool(crates_with_unconditional_deps)
    doc_files, lesson_files = collect_markdown_files(repo_root)
    doc_file_set = set(doc_files)
    for md_file in [*doc_files, *lesson_files]:
        is_readme = md_file in doc_file_set
        rel = md_file.relative_to(repo_root)
        text = md_file.read_text(encoding="utf-8")
        for line_no, line in strip_fenced_blocks_for_links(text):
            if not ZERO_DEPENDENCY_CLAIM_RE.search(line):
                continue
            mentioned_crates = set(EX_CRATE_NAME_RE.findall(line))
            checked_crates = crates_with_any_deps if is_readme else crates_with_direct_deps
            applies_to_dep_crate = bool(mentioned_crates & checked_crates)
            applies_to_workspace = (not mentioned_crates) and (
                rel.as_posix() == "exercises/README.md"
                or bool(
                    re.search(
                        r"exercises/README\.md|exercises/|مختبرات البداية|جميع المختبرات",
                        line,
                    )
                )
            )
            if not (applies_to_dep_crate or applies_to_workspace):
                continue

            requires_runtime_scope = (
                bool(mentioned_crates & crates_with_unconditional_deps)
                if applies_to_dep_crate
                else workspace_has_unconditional_ext
            )
            if is_readme and requires_runtime_scope:
                if not ZERO_DEP_RUNTIME_SCOPE_RE.search(line):
                    errors.append(
                        f"{rel.as_posix()}:{line_no}: exercise-deps lint: blanket or offline "
                        "zero-dependency claim for `exercises/` (or crate with transitive "
                        "external dev-dependencies) must explicitly scope the claim to runtime "
                        "`[dependencies]`"
                    )
            elif not ZERO_DEP_DEFAULT_SCOPE_RE.search(line):
                errors.append(
                    f"{rel.as_posix()}:{line_no}: exercise-deps lint: blanket zero-dependency claim "
                    "for `exercises/` (or crate with external dependencies) must scope the claim to "
                    "runtime `[dependencies]` or default mode vs optional `cfg(loom)`"
                )


def is_miri_eligible(block: CodeBlock) -> Tuple[bool, Optional[str]]:
    """Determine whether a positive block has self-contained unsafe code suitable for Miri."""
    if should_skip_block(block) is not None:
        return False, None

    expectation, compile_mode = classify_block(block)
    code_no_comments = strip_line_comments(block.body)
    if not UNSAFE_CODE_RE.search(code_no_comments):
        return False, None

    if compile_mode == "nostd_lib" and expectation in ("positive", "positive_norun"):
        return False, "no_std library block"

    if expectation != "positive":
        return False, None

    if "miri-skip" in block.body:
        return False, "marked miri-skip"
    if 'extern "C"' in code_no_comments:
        return False, "FFI extern \"C\""
    if (
        "std::arch" in code_no_comments
        or "core::arch" in code_no_comments
        or "is_x86_feature_detected" in code_no_comments
    ):
        return False, "target-specific arch/SIMD intrinsics"
    if INLINE_ASM_RE.search(code_no_comments):
        return False, "inline assembly"

    return True, None


def verify_miri_block(
    block: CodeBlock,
    repo_root: pathlib.Path,
    miri_crate_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool,
) -> None:
    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"

    disallowed_editions = find_disallowed_block_editions(block)
    if disallowed_editions:
        errors.append(
            f"{loc}: disallowed legacy Rust edition fence tag(s) {disallowed_editions}; "
            f"only Rust {REQUIRED_WORKSPACE_EDITION} is supported"
        )
        return

    redundant_editions = find_redundant_block_editions(block)
    if redundant_editions:
        errors.append(
            f"{loc}: redundant Rust edition fence tag(s) {redundant_editions}; "
            f"use plain ```rust fences because Rust {REQUIRED_WORKSPACE_EDITION} is the sole course edition"
        )
        return

    eligible, skip_reason = is_miri_eligible(block)
    if not eligible:
        if skip_reason is not None:
            stats.miri_skipped += 1
            if verbose:
                print(f"  [MIRI SKIP] {loc} ({skip_reason})")
        return

    _, compile_mode = classify_block(block)
    edition = resolve_block_edition(block)
    (miri_crate_dir / "Cargo.toml").write_text(
        _miri_manifest_text(edition),
        encoding="utf-8",
    )
    (miri_crate_dir / "src" / "main.rs").write_text(block.body, encoding="utf-8")

    subcmd = "test" if compile_mode == "test" else "run"
    cmd = ["cargo", "+nightly", "miri", subcmd, "--quiet"]
    try:
        res = subprocess.run(
            cmd,
            cwd=miri_crate_dir,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: Miri timed out after 60s")
        return

    if res.returncode != 0:
        detail = first_diagnostic_line(res.stderr or res.stdout)
        errors.append(f"{loc}: Miri failed: {detail}")
    else:
        stats.miri_ok += 1
        if verbose:
            print(f"  [MIRI OK] {loc}")


def strip_fenced_blocks_for_links(text: str) -> List[Tuple[int, str]]:
    """Return (line_no, line_text) pairs outside fenced code blocks."""
    result: List[Tuple[int, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for idx, line in enumerate(text.splitlines(), 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
            result.append((idx, line))
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
    return result


HEADING_RE = re.compile(r"^\s{0,3}#{1,6}[ \t]+(.+?)(?:[ \t]+#+[ \t]*)?$")
HTML_TAG_RE = re.compile(r"<[^>]+>")


def slugify_heading(heading_text: str) -> str:
    """Convert a Markdown heading to a GitHub-compatible anchor slug.

    Preserves Unicode letters (including Arabic), digits, combining marks,
    hyphens, and underscores; converts spaces to hyphens and strips other
    punctuation/symbols.
    """
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", heading_text)
    cleaned = HTML_TAG_RE.sub("", cleaned).strip().lower()
    out: List[str] = []
    for ch in cleaned:
        if ch in (" ", "\t"):
            out.append("-")
            continue
        if ch in ("-", "_"):
            out.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cat[0] in ("L", "M", "N"):
            out.append(ch)
    return "".join(out)


def extract_markdown_heading_slugs(text: str) -> Set[str]:
    """Extract GitHub-compatible heading slugs outside fenced code blocks."""
    slugs: Set[str] = set()
    counts: Dict[str, int] = {}
    for _, line in strip_fenced_blocks_for_links(text):
        m = HEADING_RE.match(line)
        if not m:
            continue
        base = slugify_heading(m.group(1))
        if not base:
            continue
        if base not in counts:
            counts[base] = 0
            slug = base
        else:
            counts[base] += 1
            slug = f"{base}-{counts[base]}"
        while slug in slugs:
            counts[base] += 1
            slug = f"{base}-{counts[base]}"
        slugs.add(slug)
    return slugs


def _get_cached_heading_slugs(
    md_path: pathlib.Path,
    heading_cache: Dict[pathlib.Path, Set[str]],
    text: Optional[str] = None,
) -> Set[str]:
    resolved = md_path.resolve()
    cached = heading_cache.get(resolved)
    if cached is not None:
        return cached
    content = text if text is not None else resolved.read_text(encoding="utf-8")
    slugs = extract_markdown_heading_slugs(content)
    heading_cache[resolved] = slugs
    return slugs


def verify_relative_links(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    stats: Stats,
    errors: List[str],
    heading_cache: Optional[Dict[pathlib.Path, Set[str]]] = None,
) -> None:
    rel = file_path.relative_to(repo_root)
    cache = heading_cache if heading_cache is not None else {}
    for line_no, line in strip_fenced_blocks_for_links(text):
        cleaned = INLINE_CODE_RE.sub("", line)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            # Strip optional Markdown link title: (path "title")
            target = raw_target.split()[0].strip("<>")
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            if "#" in target:
                raw_path, raw_fragment = target.split("#", 1)
            else:
                raw_path, raw_fragment = target, None
            target_path = urllib.parse.unquote(raw_path)
            fragment = urllib.parse.unquote(raw_fragment) if raw_fragment is not None else None

            if not target_path:
                if fragment is None:
                    continue
                stats.links_checked += 1
                slugs = _get_cached_heading_slugs(file_path, cache, text=text)
                if not fragment or fragment.lower() not in slugs:
                    errors.append(f"{rel}:{line_no}: broken anchor link '{target}'")
                continue

            stats.links_checked += 1
            resolved = (file_path.parent / target_path).resolve()
            if not resolved.exists():
                errors.append(f"{rel}:{line_no}: broken relative link '{target}'")
                continue
            if fragment is not None and resolved.is_file() and resolved.suffix.lower() == ".md":
                target_slugs = _get_cached_heading_slugs(resolved, cache)
                if not fragment or fragment.lower() not in target_slugs:
                    errors.append(f"{rel}:{line_no}: broken anchor link '{target}'")


def format_level_label(dir_name: str) -> str:
    m = LEVEL_DIR_NUM_RE.match(dir_name)
    if m:
        return f"Level {int(m.group(1))}"
    return dir_name


def parse_source_url_levels(raw: str) -> Set[str]:
    levels: Set[str] = set()
    for part in raw.split(","):
        tok = part.strip().lower()
        if not tok:
            continue
        if tok.isdigit():
            levels.add(f"level-{int(tok):02d}")
        elif tok.startswith("level-"):
            levels.add(tok)
        else:
            levels.add(tok)
    return levels


def verify_source_urls(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    strict_all: bool = False,
    enforced_levels: Optional[Set[str]] = None,
) -> None:
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or not rel.parts[0].startswith("level-") or rel.suffix != ".md":
        return
    if not strict_all:
        active_levels = (
            enforced_levels if enforced_levels is not None else set(DEFAULT_SOURCE_URL_LEVELS)
        )
        if not any(rel.parts[0].startswith(prefix) for prefix in active_levels):
            return
    level_label = format_level_label(rel.parts[0])
    for line_no, line in strip_fenced_blocks_for_links(text):
        if "**المصادر:**" not in line:
            continue
        sources_segment = line.split("**المصادر:**", 1)[1].split("|", 1)[0]
        if not HTTPS_MARKDOWN_LINK_RE.search(sources_segment):
            errors.append(
                f"{rel}:{line_no}: {level_label} '**المصادر:**' line must include at least one clickable https:// Markdown link before '|'"
            )
            continue
        if strict_all:
            without_links = HTTPS_MARKDOWN_LINK_RE.sub(" ", sources_segment)
            remaining = SOURCE_BOILERPLATE_RE.sub(" ", without_links).strip()
            if len(remaining) > DEFAULT_MAX_UNLINKED_SOURCE_CHARS:
                errors.append(
                    f"{rel}:{line_no}: {level_label} '**المصادر:**' line has {len(remaining)} chars "
                    f"of unlinked citation text ('{remaining}') exceeding strict limit of "
                    f"{DEFAULT_MAX_UNLINKED_SOURCE_CHARS} chars; convert plain-text references into "
                    "clickable https:// Markdown links"
                )


def describe_exclusion_scope(rel: pathlib.Path) -> str:
    if (
        len(rel.parts) == 2
        and rel.parts[0].startswith("level-")
        and rel.suffix == ".md"
        and rel.name != "README.md"
    ):
        return f"{format_level_label(rel.parts[0])} lesson"
    return str(rel)


def verify_course_exclusions(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    rel = file_path.relative_to(repo_root)
    scope_label = describe_exclusion_scope(rel)
    is_root_readme = rel == pathlib.Path("README.md")

    for line_no, line in enumerate(text.splitlines(), 1):
        allow_readme_out_of_scope_disclaimer = is_root_readme and bool(
            README_OUT_OF_SCOPE_DISCLAIMER_RE.match(line)
        )
        for m_wasm in COURSE_FORBIDDEN_WASM_RE.finditer(line):
            if allow_readme_out_of_scope_disclaimer and m_wasm.group(0).lower() == "webassembly":
                continue
            errors.append(
                f"{rel}:{line_no}: forbidden WebAssembly reference '{m_wasm.group(0)}' in {scope_label}"
            )
        for m_game in COURSE_FORBIDDEN_GAMEDEV_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden Game Development reference '{m_game.group(0)}' in {scope_label}"
            )
        for m_gui in COURSE_FORBIDDEN_GUI_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden Desktop GUI reference '{m_gui.group(0)}' in {scope_label}"
            )
        for m_rusqlite in COURSE_FORBIDDEN_RUSQLITE_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden rusqlite reference '{m_rusqlite.group(0)}' in {scope_label}"
            )
        for m_win in COURSE_FORBIDDEN_WINDOWS_INTERNALS_RE.finditer(line):
            if (
                allow_readme_out_of_scope_disclaimer
                and re.sub(r"\s+", " ", m_win.group(0).lower()) == "windows internals"
            ):
                continue
            errors.append(
                f"{rel}:{line_no}: forbidden Windows Internals reference '{m_win.group(0)}' in {scope_label}"
            )
        for m_mac in COURSE_FORBIDDEN_MACOS_XNU_RE.finditer(line):
            if (
                allow_readme_out_of_scope_disclaimer
                and re.sub(r"\s+", " ", m_mac.group(0).lower()) == "macos xnu"
            ):
                continue
            errors.append(
                f"{rel}:{line_no}: forbidden macOS XNU reference '{m_mac.group(0)}' in {scope_label}"
            )


def verify_standalone_framing(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject roadmap-only or non-standalone framing phrases in lessons and READMEs."""
    rel = file_path.relative_to(repo_root)
    scope_label = describe_exclusion_scope(rel)
    for line_no, line in strip_fenced_blocks_for_links(text):
        for m in COURSE_FORBIDDEN_ROADMAP_FRAMING_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden non-standalone roadmap framing '{m.group(0)}' in {scope_label}"
            )


def verify_toolchain_policy_prose(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject stale pre-1.100.1 MSRV fallback advice, resolver = "2" baseline framing,
    and stale rustc 1.8x+/1.9x+ toolchain pins across Markdown prose and fenced code comments.
    """
    rel = file_path.relative_to(repo_root)
    scope_label = describe_exclusion_scope(rel)
    for line_no, line in enumerate(text.splitlines(), start=1):
        for pattern, reason in TOOLCHAIN_POLICY_PROSE_RULES:
            for m in pattern.finditer(line):
                errors.append(
                    f"{rel}:{line_no}: {reason} '{m.group(0)}' in {scope_label}"
                )


def verify_companion_crate_links(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Require every lesson under level-*/*.md (excluding README.md) to contain
    at least one valid relative Markdown link outside fenced code blocks whose
    resolved path exists inside examples/ or exercises/.
    """
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or not rel.parts[0].startswith("level-")
        or rel.suffix != ".md"
        or rel.name == "README.md"
    ):
        return

    resolved_root = repo_root.resolve()
    for _, line in strip_fenced_blocks_for_links(text):
        cleaned = INLINE_CODE_RE.sub("", line)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            target = raw_target.split()[0].strip("<>")
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            raw_path = target.split("#", 1)[0]
            target_path = urllib.parse.unquote(raw_path)
            if not target_path:
                continue
            resolved = (file_path.parent / target_path).resolve()
            if not resolved.exists():
                continue
            try:
                resolved_rel = resolved.relative_to(resolved_root)
            except ValueError:
                continue
            if resolved_rel.parts and resolved_rel.parts[0] in ("examples", "exercises"):
                return

    errors.append(
        f"{rel}: lesson must include at least one valid relative link to 'examples/' or 'exercises/' outside fenced code blocks"
    )


_RUST_IDENT_TOKEN_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_RUST_MACRO_DEF_RE = re.compile(r"\bmacro_rules!\s+([A-Za-z_][A-Za-z0-9_]*)")
_RUST_PROC_MACRO_DEF_RE = re.compile(
    r"#\[\s*proc_macro(?:_derive|_attribute)?\b[^\]]*\]\s*(?:pub\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_STARTER_LAB_MARKER_RE = re.compile(r"\bStarter Lab\b")
_EXERCISE_README_ROW_CRATE_RE = re.compile(r"`(ex-[a-z0-9-]+)`")
_EXAMPLE_README_ROW_CRATE_RE = re.compile(r"`([a-z][a-z0-9-]+)`")
_LEVEL_PREFIX_RE = re.compile(r"^level-(\d{2})-")
_CANDIDATE_MACRO_RE = re.compile(r"^([a-z_][a-z0-9_]*)!$")
_CANDIDATE_PATH_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)$")
_CANDIDATE_IDENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)$")
_GENERIC_ARGS_RE = re.compile(r"<[^<>]*>")
_MARKDOWN_LINK_SPAN_RE = re.compile(r"\[[^\]]*\]\([^)]*\)")

# Rust keywords, primitives, and stdlib/core/alloc/external-crate roots that may
# appear as standalone tokens OR as the root segment of a `::` path (e.g.
# `Error::source()`, `Path::components()`, `CStr::from_ptr`, `core::fmt::Write`).
_NON_CRATE_PATH_ROOTS = frozenset(
    {
        # Rust keywords & contextual keywords
        "as", "async", "await", "break", "const", "continue", "crate", "dyn",
        "else", "enum", "extern", "false", "fn", "for", "gen", "if", "impl",
        "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
        "return", "safe", "self", "Self", "static", "struct", "super", "trait",
        "true", "type", "unsafe", "use", "where", "while",
        # Primitives
        "bool", "char", "str", "i8", "i16", "i32", "i64", "i128", "isize",
        "u8", "u16", "u32", "u64", "u128", "usize", "f32", "f64",
        # Stdlib / core / alloc / prelude types, traits, modules, and variants
        "std", "core", "alloc", "String", "Vec", "Box", "Rc", "Arc", "Option",
        "Some", "None", "Result", "Ok", "Err", "Path", "PathBuf", "OsStr",
        "OsString", "RootDir", "Prefix", "ParentDir", "Display", "Debug",
        "Error", "From", "Into", "TryFrom", "TryInto", "AsRef", "AsMut",
        "Deref", "DerefMut", "Drop", "Copy", "Clone", "Default", "PartialEq",
        "Eq", "PartialOrd", "Ord", "Hash", "Send", "Sync", "Sized", "Unpin",
        "Pin", "Future", "Poll", "Wake", "Waker", "Context", "Iterator",
        "IntoIterator", "Fn", "FnMut", "FnOnce", "BufRead", "BufReader",
        "BufWriter", "Read", "Write", "Seek", "ParseIntError", "ExitCode",
        "Instant", "Duration", "Mutex", "MutexGuard", "RwLock", "UnsafeCell",
        "Cell", "RefCell", "Cow", "MaybeUninit", "NonNull", "PhantomData",
        "Ordering", "Release", "Acquire", "AcqRel", "SeqCst", "Relaxed",
        "BTreeMap", "BTreeSet", "HashMap", "HashSet", "VecDeque", "BinaryHeap",
        "AtomicUsize", "AtomicBool", "AtomicU64", "AtomicU32", "Command",
        "File", "IoError", "CStr", "CString", "mem", "ManuallyDrop",
        # External crate roots referenced in prose
        "loom", "subtle", "zeroize", "libsql", "redb", "tokio", "axum",
        "clap", "serde", "thiserror", "anyhow", "secrecy",
    }
)

# Standalone stdlib methods/macros and conceptual/protocol/lint tokens that
# frequently appear in backticks inside Starter Lab callouts and exercises/README.md.
_NON_CRATE_RUST_SYMBOLS = _NON_CRATE_PATH_ROOTS | frozenset(
    {
        # Common stdlib methods / functions
        "flush", "checked_add", "checked_sub", "checked_mul", "checked_div",
        "saturating_add", "saturating_sub", "wrapping_add", "compare_exchange",
        "compare_exchange_weak", "fetch_add", "fetch_sub", "fence",
        "black_box", "source", "components", "try_from", "unwrap", "expect",
        "clone", "drop", "into", "from", "default", "new",
        "read_unaligned", "write_unaligned", "addr", "with_addr", "map_addr",
        # Common stdlib macros (without trailing `!`)
        "panic", "todo", "unimplemented", "unreachable", "assert", "assert_eq",
        "assert_ne", "debug_assert", "debug_assert_eq", "debug_assert_ne",
        "format", "vec", "println", "eprintln", "print", "eprint", "write",
        "writeln", "cfg", "cfg_attr", "compile_error", "include_str",
        "include_bytes", "concat", "stringify", "matches",
        # Common conceptual / protocol / lint tokens (standalone only)
        "SemVer", "Typestate", "Newtype", "ADTs", "HRTB", "SLSA", "TLV",
        "AVX2", "NEON", "SWAR", "WAL", "ACID", "SQL", "JSON", "OWASP", "PKCE",
        "OIDC", "JWT", "PASETO", "PQC", "MMIO", "XDP", "ELF64", "ABI", "FFI",
        "CLI", "API", "URL", "HTTP", "CORS", "CSRF", "SSRF", "IDOR", "XSS",
        "TOTP", "MFA", "ATO", "DST", "BFT", "CAS", "UB", "SIMD", "LLVM",
        "Miri", "Cargo", "Rust", "Linux", "W3C", "NIST", "FIPS", "IPv4",
        "IPv6", "AoS", "SoA", "stdout", "stderr", "stdin", "tchar", "etagc",
        "AUDIT_ARCH", "traceparent", "unsafe_op_in_unsafe_fn",
        "static_mut_refs", "dead_code", "unused_variables",
        "private_interfaces", "missing_docs", "drills",
    }
)

# Additional conceptual, protocol, tool, and external-crate tokens that appear
# in backticks on lesson lines linking to `examples/<crate>` or inside
# `examples/README.md` without being symbols defined inside the local crate.
_NON_CRATE_EXAMPLE_PROSE_SYMBOLS = frozenset(
    {
        "Axum", "Tokio", "gRPC", "GraphQL", "DataLoader", "WebAuthn",
        "RememberMe", "CSV", "EXIF", "HTML", "ETag", "JWKS", "JWS", "PAE",
        "BLAKE2b", "Base64", "Base64url", "hex", "PE", "VM", "Landlock",
        "Noise_XX", "SBOM", "AAD", "ACK", "DLQ", "HPP", "KMS", "L3", "L4", "XOR",
        "OR", "T1", "T2", "COMMIT", "RESERVED", "INTERNAL",
        "DEADLINE_EXCEEDED", "RESOURCE_EXHAUSTED", "Clickjacking",
        "Heartbeat", "ReadIndex", "Graviton", "Verus", "Creusot", "creusot",
        "compile_fail", "rustdoc", "protoc", "seccomp", "simdjson", "fsync",
        "memcmp", "memoization", "busy_timeout", "exec", "public", "swap",
        "take", "replace", "set", "select", "proptest", "libc", "snow",
        "wide", "syn", "quote", "trybuild", "tonic", "tower", "criterion",
        "serde_json", "tracing", "GlobalAlloc", "catch_unwind",
        "ConditionallySelectable", "ConstantTimeEq", "ZeroizeOnDrop",
        "CancellationToken", "Semaphore", "mpsc", "oneshot", "broadcast",
        "watch", "spawn_blocking", "derive", "f32x8", "is_char_boundary",
        "char_indices", "len", "count", "chars", "UTF", "REST", "Kani",
        "safeNode", "escaped_mask", "ct_binding", "write_volatile", "rustc",
        "rustfmt", "Supertraits", "vtable", "FxHash", "AHash", "null", "azp",
        "leased", "n", "p", "bt",
    }
)

def _iter_local_workspace_path_deps(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
    *,
    include_dev: bool = True,
) -> List[pathlib.Path]:
    """Return resolved directories for sibling `examples/*` path and `workspace = true` deps."""
    manifest = crate_dir / "Cargo.toml"
    if not manifest.is_file():
        return []
    try:
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError):
        return []

    examples_root = (repo_root / "examples").resolve()
    resolver = CargoWorkspaceResolver(repo_root)
    ws_ctx = resolver.get_workspace_context(manifest)
    dep_tables = resolver.iter_dep_tables(
        data,
        include_dev=include_dev,
        include_cfg_targets=True,
    )

    resolved_deps: List[pathlib.Path] = []
    seen: Set[pathlib.Path] = set()
    for tbl in dep_tables:
        for dep_name, spec in tbl.items():
            dep_manifest, _ = resolver.resolve_local_dep_manifest(
                manifest, dep_name, spec, ws_ctx
            )
            if dep_manifest is None:
                continue
            dep_dir = dep_manifest.parent.resolve()
            if not dep_dir.is_dir() or dep_dir in seen:
                continue
            try:
                dep_dir.relative_to(examples_root)
            except ValueError:
                continue
            seen.add(dep_dir)
            resolved_deps.append(dep_dir)
    return resolved_deps


@dataclasses.dataclass
class CrateSymbolIndex:
    """Structured crate symbol index tracking visibility, deprecation, and enum variants."""

    all_tokens: Set[str] = dataclasses.field(default_factory=set)
    public_items: Set[str] = dataclasses.field(default_factory=set)
    private_items: Set[str] = dataclasses.field(default_factory=set)
    deprecated_items: Set[str] = dataclasses.field(default_factory=set)
    enum_variants: Dict[str, Set[str]] = dataclasses.field(default_factory=dict)

    def merge(self, other: "CrateSymbolIndex") -> None:
        self.all_tokens.update(other.all_tokens)
        self.public_items.update(other.public_items)
        self.private_items.update(other.private_items)
        self.deprecated_items.update(other.deprecated_items)
        for enum_name, variants in other.enum_variants.items():
            self.enum_variants.setdefault(enum_name, set()).update(variants)


_RUST_ITEM_WITH_ATTRS_RE = re.compile(
    r"(?P<attrs>(?:#\s*\[[^\]]*\]\s*)*)"
    r"(?P<vis>\bpub(?:\s*\([^)]*\))?\s+)?"
    r"(?:(?:default|const|async|unsafe)\s+)*"
    r"(?:extern\s+)?"
    r"(?P<kind>\b(?:fn|struct|enum|type|trait|const|static|mod)\b)\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b"
)
_RUST_PUB_USE_RE = re.compile(r"\bpub\s+use\s+(?P<tree>[^;]+);")
_RUST_ENUM_HEADER_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?enum\s+(?P<name>[A-Z][A-Za-z0-9_]*)\b(?:\s*<[^>]*>)?\s*(?:where\b[^{;]*)?\{"
)
_RUST_TRAIT_OR_TRAIT_IMPL_HEADER_RE = re.compile(
    r"(?:\bpub\s+(?:unsafe\s+)?trait\s+[A-Z][A-Za-z0-9_]*[^{;]*\{|\b(?:unsafe\s+)?impl(?:\s*<[^>]*>)?\s+[^{;]*?\bfor\s+[^{;]*\{)"
)
_RUST_CFG_TEST_MOD_RE = re.compile(
    r"#\s*\[\s*cfg\s*\(\s*(?:test|kani)\s*\)\s*\]\s*(?:#\s*\[[^\]]*\]\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{"
)
_RUST_DEPRECATED_ATTR_RE = re.compile(r"#\s*\[\s*deprecated\b")
_RUST_TARGET_FEATURE_ATTR_RE = re.compile(r"#\s*\[\s*target_feature\b")
_RUST_MACRO_EXPORT_RE = re.compile(
    r"(?P<attrs>(?:#\s*\[[^\]]*\]\s*)*)macro_rules!\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
)
_RUST_LEADING_ATTRS_RE = re.compile(r"^(?:\s*#\s*\[[^\]]*\]\s*)*")
_RUST_VARIANT_IDENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\b")


def _extract_pub_use_names(tree: str) -> Set[str]:
    """Extract exported symbol names from a `pub use ...;` tree."""
    names: Set[str] = set()
    cleaned = tree.strip()
    if not cleaned:
        return names
    # Handle nested braces `{A, B as C, inner::{D, self}}`
    if "{" in cleaned:
        open_idx = cleaned.find("{")
        close_idx = _skip_balanced_delims(cleaned, open_idx, "{", "}")
        if close_idx is not None:
            inner = cleaned[open_idx + 1 : close_idx - 1]
            for part in _split_top_level_commas(inner):
                part = part.strip()
                if not part:
                    continue
                if "{" in part:
                    names.update(_extract_pub_use_names(part))
                    continue
                if " as " in part:
                    alias = part.rsplit(" as ", 1)[1].strip()
                    if alias != "_" and _CANDIDATE_IDENT_RE.fullmatch(alias):
                        names.add(alias)
                    continue
                leaf = part.rsplit("::", 1)[-1].strip()
                if leaf == "self":
                    prefix = cleaned[:open_idx].rstrip(":").strip()
                    parent = prefix.rsplit("::", 1)[-1].strip()
                    if _CANDIDATE_IDENT_RE.fullmatch(parent):
                        names.add(parent)
                elif leaf != "*" and _CANDIDATE_IDENT_RE.fullmatch(leaf):
                    names.add(leaf)
        return names
    if " as " in cleaned:
        alias = cleaned.rsplit(" as ", 1)[1].strip()
        if alias != "_" and _CANDIDATE_IDENT_RE.fullmatch(alias):
            names.add(alias)
        return names
    leaf = cleaned.rsplit("::", 1)[-1].strip()
    if leaf != "*" and _CANDIDATE_IDENT_RE.fullmatch(leaf):
        names.add(leaf)
    return names


def _index_rust_source_into(
    masked: str,
    index: CrateSymbolIndex,
    *,
    track_visibility: bool,
) -> None:
    """Populate `CrateSymbolIndex` from comment/string-masked Rust source."""
    index.all_tokens.update(_RUST_IDENT_TOKEN_RE.findall(masked))
    for mm in _RUST_MACRO_EXPORT_RE.finditer(masked):
        macro_name = mm.group("name")
        macro_sym = f"{macro_name}!"
        index.all_tokens.add(macro_sym)
        attrs = mm.group("attrs") or ""
        if track_visibility:
            if _RUST_DEPRECATED_ATTR_RE.search(attrs):
                index.deprecated_items.add(macro_sym)
            if "macro_export" in attrs:
                index.public_items.add(macro_sym)
    for pm_name in _RUST_PROC_MACRO_DEF_RE.findall(masked):
        pm_sym = f"{pm_name}!"
        index.all_tokens.add(pm_sym)
        if track_visibility:
            index.public_items.add(pm_sym)

    # Extract enum variants for all enums in the file
    for em in _RUST_ENUM_HEADER_RE.finditer(masked):
        enum_name = em.group("name")
        body = _extract_brace_body(masked, em.end() - 1)
        if body is None:
            continue
        variants = index.enum_variants.setdefault(enum_name, set())
        for raw_entry in _split_top_level_commas(body):
            entry = _RUST_LEADING_ATTRS_RE.sub("", raw_entry).strip()
            if not entry:
                continue
            vm = _RUST_VARIANT_IDENT_RE.match(entry)
            if vm is not None:
                variants.add(vm.group(1))

    if not track_visibility:
        return

    # Find spans that should not contribute private-only items:
    # `#[cfg(test)] mod ... { ... }` and `pub trait ... { ... }` / `impl ... for ... { ... }`
    cfg_test_spans: List[Tuple[int, int]] = []
    for tm in _RUST_CFG_TEST_MOD_RE.finditer(masked):
        bstart = tm.end() - 1
        bend = _extract_brace_span(masked, bstart)
        cfg_test_spans.append((bstart, bend))

    trait_impl_spans: List[Tuple[int, int]] = []
    for tim in _RUST_TRAIT_OR_TRAIT_IMPL_HEADER_RE.finditer(masked):
        bstart = tim.end() - 1
        bend = _extract_brace_span(masked, bstart)
        trait_impl_spans.append((bstart, bend))

    def _in_spans(pos: int, spans: List[Tuple[int, int]]) -> bool:
        return any(s < pos < e for s, e in spans)

    # Track `pub use` re-exports
    for um in _RUST_PUB_USE_RE.finditer(masked):
        if _in_spans(um.start(), cfg_test_spans):
            continue
        index.public_items.update(_extract_pub_use_names(um.group("tree")))

    # Collect outer `fn` body spans so local helper items inside function bodies
    # (e.g. local RAII `struct DeallocGuard`) are not misclassified as module-level private items.
    fn_body_spans: List[Tuple[int, int]] = []
    for fm in re.finditer(r"\bfn\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:<[^>]*>)?\s*\(", masked):
        if _in_spans(fm.start(), fn_body_spans):
            continue
        open_paren = fm.end() - 1
        close_paren = _skip_balanced_delims(masked, open_paren, "(", ")")
        if close_paren is None:
            continue
        brace_pos = masked.find("{", close_paren)
        semi_pos = masked.find(";", close_paren)
        if brace_pos == -1 or (semi_pos != -1 and semi_pos < brace_pos):
            continue
        bend = _extract_brace_span(masked, brace_pos)
        fn_body_spans.append((brace_pos, bend))

    # Track item visibility and `#[deprecated]` attributes
    for im in _RUST_ITEM_WITH_ATTRS_RE.finditer(masked):
        pos = im.start("kind")
        if _in_spans(pos, cfg_test_spans) or _in_spans(pos, fn_body_spans):
            continue
        attrs = im.group("attrs") or ""
        vis = (im.group("vis") or "").strip()
        kind = im.group("kind")
        name = im.group("name")
        is_deprecated = bool(_RUST_DEPRECATED_ATTR_RE.search(attrs))
        is_pub = vis.startswith("pub")

        if is_deprecated:
            index.deprecated_items.add(name)
        if is_pub:
            index.public_items.add(name)
        elif kind in ("fn", "type", "const") and _in_spans(pos, trait_impl_spans):
            # Associated items inside `pub trait` or `impl Trait for Type` are public.
            index.public_items.add(name)
        elif kind == "mod":
            # Private internal submodules (e.g. `mod sync`) may be referenced as path prefixes.
            continue
        elif kind == "fn" and _RUST_TARGET_FEATURE_ATTR_RE.search(attrs):
            # Arch-specific `#[target_feature]` SIMD kernels are documented internal kernels.
            continue
        else:
            index.private_items.add(name)


def _collect_rust_dir_symbols(
    crate_dir: pathlib.Path,
    subdirs: Sequence[str],
) -> CrateSymbolIndex:
    index = CrateSymbolIndex()
    for subdir_name in subdirs:
        subdir = crate_dir / subdir_name
        if not subdir.is_dir():
            continue
        track_vis = subdir_name == "src"
        for rs_file in sorted(subdir.rglob("*.rs")):
            if not rs_file.is_file():
                continue
            if _CANDIDATE_IDENT_RE.fullmatch(rs_file.stem):
                index.all_tokens.add(rs_file.stem)
                if track_vis:
                    index.public_items.add(rs_file.stem)
            masked = _mask_rust_strings_and_comments(rs_file.read_text(encoding="utf-8"))
            _index_rust_source_into(masked, index, track_visibility=track_vis)
    return index


def collect_exercise_crate_symbols(crate_dir: pathlib.Path) -> CrateSymbolIndex:
    """Index Rust symbols from `src/**/*.rs` and `tests/**/*.rs` into a structured `CrateSymbolIndex`."""
    return _collect_rust_dir_symbols(crate_dir, ("src", "tests"))


def collect_example_crate_symbols(
    crate_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
    _visited: Optional[Set[pathlib.Path]] = None,
) -> CrateSymbolIndex:
    """Index Rust symbols across `src/`, `tests/`, `examples/`, `benches/`, and `formal/`
    plus transitively linked sibling `examples/*` workspace path dependencies."""
    resolved = crate_dir.resolve()
    visited = _visited if _visited is not None else set()
    if resolved in visited:
        return CrateSymbolIndex()
    visited.add(resolved)

    index = _collect_rust_dir_symbols(
        crate_dir, ("src", "tests", "examples", "benches", "formal")
    )
    crate_ident = crate_dir.name.replace("-", "_")
    if _CANDIDATE_IDENT_RE.fullmatch(crate_ident):
        index.all_tokens.add(crate_ident)
        index.public_items.add(crate_ident)
    if repo_root is not None:
        for dep_dir in _iter_local_workspace_path_deps(crate_dir, repo_root):
            index.merge(collect_example_crate_symbols(dep_dir, repo_root, visited))
    return index


def _get_exercise_crate_symbols(
    repo_root: pathlib.Path,
    crate_name: str,
    cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> CrateSymbolIndex:
    if cache is not None and crate_name in cache:
        return cache[crate_name]
    crate_dir = repo_root / "exercises" / crate_name
    syms = collect_exercise_crate_symbols(crate_dir) if crate_dir.is_dir() else CrateSymbolIndex()
    if cache is not None:
        cache[crate_name] = syms
    return syms


def _get_example_crate_symbols(
    repo_root: pathlib.Path,
    crate_name: str,
    cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> CrateSymbolIndex:
    if cache is not None and crate_name in cache:
        return cache[crate_name]
    crate_dir = repo_root / "examples" / crate_name
    syms = (
        collect_example_crate_symbols(crate_dir, repo_root=repo_root)
        if crate_dir.is_dir()
        else CrateSymbolIndex()
    )
    if cache is not None:
        cache[crate_name] = syms
    return syms


def _extract_candidate_rust_symbols(
    text: str,
    extra_non_crate: frozenset[str] = frozenset(),
) -> List[str]:
    """Extract crate-local candidate Rust symbols (`ident`, `macro!`, `Type::method`, `Type<T>`)
    from backticked spans outside Markdown links, filtering out CLI/stdlib/path/flag tokens."""
    non_crate = _NON_CRATE_RUST_SYMBOLS | extra_non_crate if extra_non_crate else _NON_CRATE_RUST_SYMBOLS
    non_crate_roots = _NON_CRATE_PATH_ROOTS | extra_non_crate if extra_non_crate else _NON_CRATE_PATH_ROOTS
    cleaned = _MARKDOWN_LINK_SPAN_RE.sub("", text)
    candidates: List[str] = []
    seen: Set[str] = set()

    for m in INLINE_CODE_RE.finditer(cleaned):
        raw = m.group(0)[1:-1].strip()
        if not raw or any(ch.isspace() for ch in raw):
            continue
        if not (raw[0].isalpha() or raw[0] == "_"):
            continue
        if any(ch in raw for ch in ("/", ".", "-", "*", "=", ",", ";")):
            continue

        token = raw
        if token.endswith("()"):
            token = token[:-2]

        # Strip generic parameter lists like `Connection<State>` or `BoundedFrame<'a>`
        while "<" in token and ">" in token:
            stripped = _GENERIC_ARGS_RE.sub("", token)
            if stripped == token:
                break
            token = stripped

        if not token or any(ch in token for ch in ("<", ">", "(", ")", "[", "]", "{", "}", "'", '"')):
            continue

        macro_m = _CANDIDATE_MACRO_RE.fullmatch(token)
        if macro_m is not None:
            macro_name = macro_m.group(1)
            if macro_name in non_crate:
                continue
            cand = f"{macro_name}!"
        elif _CANDIDATE_PATH_RE.fullmatch(token):
            parts = token.split("::")
            if parts[0] in non_crate_roots:
                continue
            cand = token
        elif _CANDIDATE_IDENT_RE.fullmatch(token):
            if token in non_crate:
                continue
            if len(token) == 1 and token.isupper():
                continue
            cand = token
        else:
            continue

        if cand not in seen:
            seen.add(cand)
            candidates.append(cand)

    return candidates


def _symbol_exists_in_crate(
    symbol: str,
    crate_symbols: CrateSymbolIndex,
    *,
    strict_visibility: bool = True,
) -> bool:
    def _is_rejected_visibility(name: str) -> bool:
        if not strict_visibility:
            return False
        if name in crate_symbols.deprecated_items:
            return True
        if name in crate_symbols.private_items and name not in crate_symbols.public_items:
            return True
        return False

    if symbol.endswith("!"):
        if symbol not in crate_symbols.all_tokens:
            return False
        return not _is_rejected_visibility(symbol)

    if "::" in symbol:
        parts = symbol.split("::")
        if not all(part in crate_symbols.all_tokens for part in parts):
            return False
        for lhs, rhs in zip(parts, parts[1:]):
            if lhs in crate_symbols.enum_variants:
                # Enforce strict variant ownership for UpperCamelCase variant names.
                if rhs and rhs[0].isupper() and not rhs.isupper():
                    if rhs not in crate_symbols.enum_variants[lhs]:
                        return False
        if strict_visibility:
            for idx, part in enumerate(parts):
                # Allow variant names on a known enum without requiring them in public_items
                if idx > 0 and parts[idx - 1] in crate_symbols.enum_variants:
                    if part in crate_symbols.enum_variants[parts[idx - 1]]:
                        continue
                if _is_rejected_visibility(part):
                    return False
        return True

    if symbol not in crate_symbols.all_tokens:
        return False
    return not _is_rejected_visibility(symbol)


def _extract_linked_exercise_crates(
    line: str,
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
) -> Tuple[List[str], bool]:
    """Return `(exercise_crate_names, has_examples_link)` for relative links on `line`."""
    resolved_root = repo_root.resolve()
    crates: List[str] = []
    has_examples = False
    for m in LINK_RE.finditer(line):
        raw_target = m.group(1).strip()
        if not raw_target:
            continue
        target = raw_target.split()[0].strip("<>")
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        raw_path = target.split("#", 1)[0]
        target_path = urllib.parse.unquote(raw_path)
        if not target_path:
            continue
        resolved = (file_path.parent / target_path).resolve()
        try:
            resolved_rel = resolved.relative_to(resolved_root)
        except ValueError:
            continue
        if not resolved_rel.parts:
            continue
        if resolved_rel.parts[0] == "examples":
            has_examples = True
        elif (
            resolved_rel.parts[0] == "exercises"
            and len(resolved_rel.parts) >= 2
            and (repo_root / "exercises" / resolved_rel.parts[1]).is_dir()
        ):
            crate_name = resolved_rel.parts[1]
            if crate_name not in crates:
                crates.append(crate_name)
    return crates, has_examples


def verify_starter_lab_symbol_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    crate_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Verify backticked crate-local Rust symbols in `Starter Lab` callouts exist in the
    linked `exercises/<crate>/` crate."""
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or not rel.parts[0].startswith("level-")
        or rel.suffix != ".md"
        or rel.name == "README.md"
    ):
        return

    lines = strip_fenced_blocks_for_links(text)
    n = len(lines)

    def _check_line_symbols(line_no: int, line_text: str, target_crates: Sequence[str]) -> None:
        if not target_crates:
            return
        union_syms = CrateSymbolIndex()
        for crate_name in target_crates:
            union_syms.merge(_get_exercise_crate_symbols(repo_root, crate_name, crate_symbols_cache))
        crate_label = ", ".join(target_crates)
        for sym in _extract_candidate_rust_symbols(line_text):
            if not _symbol_exists_in_crate(sym, union_syms, strict_visibility=False):
                errors.append(
                    f"{rel}:{line_no}: exercise-symbol-drift lint: Starter Lab references "
                    f"`{sym}` which was not found in linked exercise crate `{crate_label}`"
                )

    for idx, (line_no, line) in enumerate(lines):
        if not _STARTER_LAB_MARKER_RE.search(line):
            continue

        header_crates, _ = _extract_linked_exercise_crates(line, file_path, repo_root)
        if header_crates:
            _check_line_symbols(line_no, line, header_crates)

        stripped_end = line.rstrip()
        is_multiline_header = (
            not header_crates
            or stripped_end.endswith(":")
            or stripped_end.endswith(":**")
        )
        if not is_multiline_header:
            continue

        saw_continuation = False
        j = idx + 1
        while j < n:
            sub_line_no, sub_line = lines[j]
            sub_stripped = sub_line.strip()
            if not sub_stripped:
                if saw_continuation:
                    break
                j += 1
                continue
            if (
                MARKDOWN_HEADING_RE.match(sub_stripped)
                or MARKDOWN_HR_RE.match(sub_stripped)
                or HTML_DETAILS_SUMMARY_RE.match(sub_stripped)
            ):
                break
            is_bullet_or_quote = bool(
                MARKDOWN_LIST_ITEM_RE.match(sub_line)
                or BLOCKQUOTE_PREFIX_RE.match(sub_line)
            )
            if not is_bullet_or_quote:
                break
            saw_continuation = True
            sub_crates, sub_has_examples = _extract_linked_exercise_crates(
                sub_line, file_path, repo_root
            )
            if sub_crates:
                _check_line_symbols(sub_line_no, sub_line, sub_crates)
            elif header_crates and not sub_has_examples:
                _check_line_symbols(sub_line_no, sub_line, header_crates)
            j += 1


def verify_exercise_readme_symbol_parity(
    repo_root: pathlib.Path,
    errors: List[str],
    crate_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Verify backticked crate-local Rust symbols in the fix-list column of
    `exercises/README.md` exist in the corresponding exercise crate."""
    readme_path = repo_root / "exercises" / "README.md"
    if not readme_path.is_file():
        return

    text = readme_path.read_text(encoding="utf-8")
    for line_no, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if not stripped.startswith("|") or MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 4:
            continue
        crate_m = _EXERCISE_README_ROW_CRATE_RE.search(cells[0])
        if crate_m is None:
            continue
        crate_name = crate_m.group(1)
        if not (repo_root / "exercises" / crate_name).is_dir():
            continue
        crate_syms = _get_exercise_crate_symbols(repo_root, crate_name, crate_symbols_cache)
        fix_list_cell = cells[3]
        for sym in _extract_candidate_rust_symbols(fix_list_cell):
            if not _symbol_exists_in_crate(sym, crate_syms, strict_visibility=False):
                errors.append(
                    f"exercises/README.md:{line_no}: exercise-symbol-drift lint: fix-list column "
                    f"references `{sym}` which was not found in exercise crate `{crate_name}`"
                )


def _extract_linked_example_crates(
    line: str,
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
) -> List[str]:
    """Return `examples/<crate>` directory names linked via relative Markdown links on `line`."""
    resolved_root = repo_root.resolve()
    crates: List[str] = []
    for m in LINK_RE.finditer(line):
        raw_target = m.group(1).strip()
        if not raw_target:
            continue
        target = raw_target.split()[0].strip("<>")
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        raw_path = target.split("#", 1)[0]
        target_path = urllib.parse.unquote(raw_path)
        if not target_path:
            continue
        resolved = (file_path.parent / target_path).resolve()
        try:
            resolved_rel = resolved.relative_to(resolved_root)
        except ValueError:
            continue
        if (
            len(resolved_rel.parts) >= 2
            and resolved_rel.parts[0] == "examples"
            and (repo_root / "examples" / resolved_rel.parts[1]).is_dir()
        ):
            crate_name = resolved_rel.parts[1]
            if crate_name not in crates:
                crates.append(crate_name)
    return crates


def _collect_lesson_rust_block_symbols(text: str) -> Set[str]:
    """Collect Rust identifiers and macros defined inside a lesson's own fenced `rust` blocks."""
    symbols: Set[str] = set()
    in_rust = False
    fence_char = ""
    fence_len = 0
    buf: List[str] = []
    for raw_line in text.splitlines():
        if not in_rust:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fc, fl, info = opened
                tokens = info.strip().split()
                if tokens and tokens[0] == "rust":
                    in_rust = True
                    fence_char, fence_len = fc, fl
                    buf = []
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                masked = _mask_rust_strings_and_comments("\n".join(buf))
                symbols.update(_RUST_IDENT_TOKEN_RE.findall(masked))
                for macro_name in _RUST_MACRO_DEF_RE.findall(masked):
                    symbols.add(f"{macro_name}!")
                in_rust = False
                buf = []
            else:
                buf.append(raw_line)
    return symbols


def _extract_linked_example_formal_files(
    line: str,
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
) -> List[pathlib.Path]:
    """Return resolved `examples/<crate>/formal/*.rs` file paths linked via Markdown links on `line`."""
    resolved_root = repo_root.resolve()
    formal_files: List[pathlib.Path] = []
    for m in LINK_RE.finditer(line):
        raw_target = m.group(1).strip()
        if not raw_target:
            continue
        target = raw_target.split()[0].strip("<>")
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        raw_path = target.split("#", 1)[0]
        target_path = urllib.parse.unquote(raw_path)
        if not target_path:
            continue
        resolved = (file_path.parent / target_path).resolve()
        try:
            resolved_rel = resolved.relative_to(resolved_root)
        except ValueError:
            continue
        if (
            len(resolved_rel.parts) >= 4
            and resolved_rel.parts[0] == "examples"
            and resolved_rel.parts[2] == "formal"
            and resolved.suffix == ".rs"
            and resolved.is_file()
            and resolved not in formal_files
        ):
            formal_files.append(resolved)
    return formal_files


def _collect_formal_file_symbols(
    formal_file: pathlib.Path,
    cache: Optional[Dict[pathlib.Path, CrateSymbolIndex]] = None,
) -> CrateSymbolIndex:
    if cache is not None and formal_file in cache:
        return cache[formal_file]
    index = CrateSymbolIndex()
    if formal_file.is_file():
        if _CANDIDATE_IDENT_RE.fullmatch(formal_file.stem):
            index.all_tokens.add(formal_file.stem)
        masked = _mask_rust_strings_and_comments(formal_file.read_text(encoding="utf-8"))
        _index_rust_source_into(masked, index, track_visibility=False)
    if cache is not None:
        cache[formal_file] = index
    return index


_FORMAL_DECL_TYPE_RE = re.compile(
    r"\b(?:struct|enum|trait)\s+([A-Z][A-Za-z0-9_]*)\b"
)
_FORMAL_BLOCK_REF_RE = re.compile(
    r"(?:examples/[A-Za-z0-9_-]+/)?formal/([A-Za-z0-9_-]+\.rs)\b"
)


def verify_example_link_symbol_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    example_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
    exercise_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Verify backticked crate-local Rust symbols on lesson lines linking to `examples/<crate>`
    exist as non-deprecated public items in the linked example crate (including workspace path deps)
    or inline lesson Rust blocks. For lines or fenced blocks referencing `examples/<crate>/formal/*.rs`,
    validate symbols strictly against the linked formal `.rs` file(s) without masking drift via
    inline lesson blocks."""
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or not rel.parts[0].startswith("level-")
        or rel.suffix != ".md"
        or rel.name == "README.md"
    ):
        return

    lesson_rust_syms = _collect_lesson_rust_block_symbols(text)
    formal_file_cache: Dict[pathlib.Path, CrateSymbolIndex] = {}

    for line_no, line in strip_fenced_blocks_for_links(text):
        formal_files = _extract_linked_example_formal_files(line, file_path, repo_root)
        if formal_files:
            formal_syms = CrateSymbolIndex()
            for fpath in formal_files:
                formal_syms.merge(_collect_formal_file_symbols(fpath, formal_file_cache))
            formal_label = ", ".join(
                f.relative_to(repo_root.resolve()).as_posix() for f in formal_files
            )
            for sym in _extract_candidate_rust_symbols(
                line, extra_non_crate=_NON_CRATE_EXAMPLE_PROSE_SYMBOLS
            ):
                if not _symbol_exists_in_crate(sym, formal_syms, strict_visibility=False):
                    errors.append(
                        f"{rel}:{line_no}: example-symbol-drift lint: line references `{sym}` "
                        f"which was not found in linked formal verification file `{formal_label}`"
                    )
            cleaned_line = _MARKDOWN_LINK_SPAN_RE.sub("", line)
            for m in INLINE_CODE_RE.finditer(cleaned_line):
                span = m.group(0)[1:-1]
                for decl_type in _FORMAL_DECL_TYPE_RE.findall(span):
                    if decl_type not in formal_syms.all_tokens:
                        errors.append(
                            f"{rel}:{line_no}: example-symbol-drift lint: inline declaration "
                            f"references `{decl_type}` which was not found in linked formal "
                            f"verification file `{formal_label}`"
                        )
            continue

        example_crates = _extract_linked_example_crates(line, file_path, repo_root)
        if not example_crates:
            continue
        allowed_syms = CrateSymbolIndex()
        for crate_name in example_crates:
            allowed_syms.merge(
                _get_example_crate_symbols(repo_root, crate_name, example_symbols_cache)
            )
        exercise_crates, _ = _extract_linked_exercise_crates(line, file_path, repo_root)
        for ex_crate in exercise_crates:
            allowed_syms.merge(
                _get_exercise_crate_symbols(repo_root, ex_crate, exercise_symbols_cache)
            )
        # Inline lesson Rust blocks provide local symbols only when not private-only/deprecated in the crate.
        allowed_syms.all_tokens.update(lesson_rust_syms)
        crate_label = ", ".join(example_crates)
        for sym in _extract_candidate_rust_symbols(
            line, extra_non_crate=_NON_CRATE_EXAMPLE_PROSE_SYMBOLS
        ):
            if not _symbol_exists_in_crate(sym, allowed_syms, strict_visibility=True):
                errors.append(
                    f"{rel}:{line_no}: example-symbol-drift lint: line references `{sym}` "
                    f"which is missing, private-only, deprecated, or has an invalid enum variant "
                    f"in linked example crate `{crate_label}`"
                )

    # Also validate fenced Rust blocks whose header comment explicitly references `formal/<file>.rs`.
    examples_dir = repo_root / "examples"
    if examples_dir.is_dir():
        for block in extract_fenced_blocks(file_path, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            if ("// ❌" in block.body) or ("compile_fail" in block.info_tokens):
                continue
            first_nonempty = next(
                (ln.strip() for ln in block.body.splitlines() if ln.strip()), ""
            )
            if not first_nonempty.startswith("//"):
                continue
            fm = _FORMAL_BLOCK_REF_RE.search(first_nonempty)
            if fm is None:
                continue
            formal_filename = fm.group(1)
            matching_files = sorted(examples_dir.glob(f"*/formal/{formal_filename}"))
            if not matching_files:
                continue
            formal_syms = CrateSymbolIndex()
            for fpath in matching_files:
                formal_syms.merge(_collect_formal_file_symbols(fpath.resolve(), formal_file_cache))
            formal_label = ", ".join(
                f.relative_to(repo_root).as_posix() for f in matching_files
            )
            masked_body = _mask_rust_strings_and_comments(block.body)
            seen_types: Set[str] = set()
            for tm in _FORMAL_DECL_TYPE_RE.finditer(masked_body):
                decl_type = tm.group(1)
                if decl_type in seen_types:
                    continue
                seen_types.add(decl_type)
                if decl_type not in formal_syms.all_tokens:
                    line_no = block.line_no + block.body.count("\n", 0, tm.start(1)) + 1
                    errors.append(
                        f"{rel}:{line_no}: example-symbol-drift lint: formal snippet declares "
                        f"`{decl_type}` which was not found in `{formal_label}`"
                    )


def _crate_optional_non_default_features(crate_dir: pathlib.Path) -> List[str]:
    """Return optional non-default public features declared in `crate_dir/Cargo.toml` `[features]`."""
    manifest = crate_dir / "Cargo.toml"
    if not manifest.is_file():
        return []
    try:
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError):
        return []
    raw_features = data.get("features")
    if not isinstance(raw_features, dict):
        return []
    raw_default = raw_features.get("default")
    default_feats = set(raw_default) if isinstance(raw_default, list) else set()
    return [
        feat
        for feat in raw_features
        if feat != "default"
        and feat not in default_feats
        and not feat.startswith("test-")
    ]


def verify_examples_readme_symbol_parity(
    repo_root: pathlib.Path,
    errors: List[str],
    example_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Verify backticked crate-local Rust symbols in `examples/README.md` table rows exist
    as non-deprecated public items in the corresponding `examples/<crate>/` workspace member,
    and require `--all-features` in the milestone `cargo test` column when optional non-default
    features exist."""
    readme_path = repo_root / "examples" / "README.md"
    if not readme_path.is_file():
        return

    text = readme_path.read_text(encoding="utf-8")
    for line_no, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if not stripped.startswith("|") or MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 3:
            continue
        crate_m = _EXAMPLE_README_ROW_CRATE_RE.search(cells[0])
        if crate_m is None:
            continue
        crate_name = crate_m.group(1)
        crate_dir = repo_root / "examples" / crate_name
        if not crate_dir.is_dir():
            continue
        crate_syms = _get_example_crate_symbols(repo_root, crate_name, example_symbols_cache)
        desc_cell = cells[2]
        for sym in _extract_candidate_rust_symbols(
            desc_cell, extra_non_crate=_NON_CRATE_EXAMPLE_PROSE_SYMBOLS
        ):
            if not _symbol_exists_in_crate(sym, crate_syms, strict_visibility=True):
                errors.append(
                    f"examples/README.md:{line_no}: example-symbol-drift lint: table row "
                    f"references `{sym}` which is missing, private-only, deprecated, or has an "
                    f"invalid enum variant in example crate `{crate_name}`"
                )
        if len(cells) >= 4:
            cmd_cell = cells[3]
            opt_features = _crate_optional_non_default_features(crate_dir)
            if opt_features and "cargo test" in cmd_cell and "--all-features" not in cmd_cell:
                feat_list = ", ".join(sorted(opt_features))
                errors.append(
                    f"examples/README.md:{line_no}: example-features-drift lint: crate "
                    f"`{crate_name}` defines optional non-default feature(s) ({feat_list}) "
                    "but its milestone `cargo test` command omits `--all-features`"
                )


def verify_workspace_primitive_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every `examples/level-NN-*` runtime dependency on any shared (non-`level-NN-*`)
    workspace crate under `examples/` is documented in at least one Markdown file inside
    the corresponding `level-NN-*` directory."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return

    level_dirs_by_num: Dict[str, pathlib.Path] = {}
    for entry in sorted(repo_root.iterdir()):
        if not entry.is_dir():
            continue
        m = _LEVEL_PREFIX_RE.match(entry.name)
        if m is not None:
            level_dirs_by_num[m.group(1)] = entry

    level_text_cache: Dict[str, str] = {}
    for crate_dir in sorted(examples_dir.iterdir()):
        if not crate_dir.is_dir():
            continue
        m = _LEVEL_PREFIX_RE.match(crate_dir.name)
        if m is None:
            continue
        level_num = m.group(1)
        level_dir = level_dirs_by_num.get(level_num)
        if level_dir is None:
            continue

        for dep_dir in _iter_local_workspace_path_deps(
            crate_dir, repo_root, include_dev=False
        ):
            shared_name = dep_dir.name
            if _LEVEL_PREFIX_RE.match(shared_name) is not None:
                continue
            if level_num not in level_text_cache:
                level_text_cache[level_num] = "\n".join(
                    md.read_text(encoding="utf-8")
                    for md in sorted(level_dir.glob("*.md"))
                    if md.is_file()
                )
            combined = level_text_cache[level_num]
            shared_ident = shared_name.replace("-", "_")
            if shared_name not in combined and shared_ident not in combined:
                errors.append(
                    f"{level_dir.name}: workspace-primitive-coverage lint: example crate "
                    f"`examples/{crate_dir.name}` depends on `examples/{shared_name}` "
                    f"but no lesson/README in `{level_dir.name}/` documents `{shared_name}`"
                )


_AUTHORITY_RAW_ORIGIN_FIELD_RE = re.compile(r"\bexpected_origin\s*:\s*String\b")
_AUTHORITY_RAW_ISSUER_FIELD_RE = re.compile(r"\bexpected_issuer\s*:\s*String\b")
_AUTHORITY_HANDROLLED_DNS_RE = re.compile(r"\bdomain\.split\s*\(\s*'\.'\s*\)\s*\.all\s*\(")


def verify_authority_primitives_boundaries(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Anti-regression guardrail ensuring Levels 5 & 6 depend on `authority-primitives`
    and never regress to raw-string CORS origin, WebAuthn origin, OAuth issuer, or
    hand-rolled RFC 1035 DNS validation."""
    for crate_name in ("level-05-web-db", "level-06-web-security"):
        cargo_toml = repo_root / "examples" / crate_name / "Cargo.toml"
        if cargo_toml.is_file():
            dep_dirs = _iter_local_workspace_path_deps(
                cargo_toml.parent, repo_root, include_dev=False
            )
            if not any(d.name == "authority-primitives" for d in dep_dirs):
                errors.append(
                    f"examples/{crate_name}/Cargo.toml: authority-primitives-boundary lint: "
                    f"`examples/{crate_name}` must depend on `authority-primitives`"
                )

    l5_grpc_web = repo_root / "examples" / "level-05-web-db" / "src" / "grpc_web.rs"
    if l5_grpc_web.is_file():
        src = l5_grpc_web.read_text(encoding="utf-8")
        if "authority_primitives" not in src or "CorsAllowOrigin" not in src:
            errors.append(
                "examples/level-05-web-db/src/grpc_web.rs: authority-primitives-boundary lint: "
                "must validate gRPC-Web CORS origins via `authority_primitives::CorsAllowOrigin`"
            )

    l6_webauthn = (
        repo_root
        / "examples"
        / "level-06-web-security"
        / "src"
        / "modern_auth"
        / "webauthn.rs"
    )
    if l6_webauthn.is_file():
        src = l6_webauthn.read_text(encoding="utf-8")
        if "authority_primitives" not in src or "OwnedAuthority" not in src:
            errors.append(
                "examples/level-06-web-security/src/modern_auth/webauthn.rs: "
                "authority-primitives-boundary lint: WebAuthnVerifier must use "
                "`authority_primitives::OwnedAuthority<HttpOrigin>`"
            )
        if _AUTHORITY_RAW_ORIGIN_FIELD_RE.search(src):
            errors.append(
                "examples/level-06-web-security/src/modern_auth/webauthn.rs: "
                "authority-primitives-boundary lint: raw-string `expected_origin: String` "
                "detected; store `OwnedAuthority<HttpOrigin>` instead"
            )

    l6_oauth = (
        repo_root
        / "examples"
        / "level-06-web-security"
        / "src"
        / "modern_auth"
        / "oauth_mixup.rs"
    )
    if l6_oauth.is_file():
        src = l6_oauth.read_text(encoding="utf-8")
        if "authority_primitives" not in src or "HttpsIssuer" not in src:
            errors.append(
                "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs: "
                "authority-primitives-boundary lint: OAuthMixUpGuard must validate "
                "issuers via `authority_primitives::HttpsIssuer`"
            )
        if _AUTHORITY_RAW_ISSUER_FIELD_RE.search(src):
            errors.append(
                "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs: "
                "authority-primitives-boundary lint: raw-string `expected_issuer: String` "
                "detected; store `HttpsIssuer` instead"
            )

    l6_email = (
        repo_root / "examples" / "level-06-web-security" / "src" / "auth" / "email.rs"
    )
    if l6_email.is_file():
        src = l6_email.read_text(encoding="utf-8")
        if "is_valid_dns_name" not in src or _AUTHORITY_HANDROLLED_DNS_RE.search(src):
            errors.append(
                "examples/level-06-web-security/src/auth/email.rs: "
                "authority-primitives-boundary lint: CanonicalEmail::parse must delegate "
                "RFC 1035 DNS checks to `authority_primitives::is_valid_dns_name`"
            )

    ex05_grpc_web = repo_root / "exercises" / "ex-05-web-db" / "src" / "grpc_web.rs"
    if ex05_grpc_web.is_file():
        src = ex05_grpc_web.read_text(encoding="utf-8")
        if (
            "InvalidAllowOrigin" not in src
            or '"null"' not in src
            or "javascript:alert(1)" not in src
        ):
            errors.append(
                "exercises/ex-05-web-db/src/grpc_web.rs: authority-primitives-boundary lint: "
                "Level 5 exercise CORS contract must reject empty, \"null\", and "
                "\"javascript:alert(1)\" origins via `InvalidAllowOrigin`"
            )


_PAE_DEF_IN_RUST_RE = re.compile(r"\bfn\s+(?:pae|encode_pae|encode_kv_transcript)\s*\(")
_TOKEN_PRIM_CONST_RE = re.compile(
    r"\bpub\s+const\s+(DEFAULT_JWT_MAX_LEEWAY_SECS|DEFAULT_JWT_MAX_TOKEN_AGE_SECS)\s*:\s*u64\s*=\s*([0-9_]+)\s*;"
)
_LESSON_CONST_VAL_RE = re.compile(
    r"\b(DEFAULT_JWT_MAX_LEEWAY_SECS|DEFAULT_JWT_MAX_TOKEN_AGE_SECS)\s*=\s*([0-9_]+)\b"
)


def _extract_rust_block_bodies_with_lines(text: str) -> List[Tuple[int, str]]:
    blocks: List[Tuple[int, str]] = []
    in_rust = False
    fence_char = ""
    fence_len = 0
    start_line = 0
    buf: List[str] = []
    for idx, raw_line in enumerate(text.splitlines(), 1):
        if not in_rust:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fc, fl, info = opened
                if is_rust_fence_info(info):
                    in_rust = True
                    fence_char, fence_len = fc, fl
                    start_line = idx
                    buf = []
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                blocks.append((start_line, "\n".join(buf)))
                in_rust = False
                buf = []
            else:
                buf.append(raw_line)
    return blocks


_JWT_ATTACK_ALG_NONE_RE = re.compile(r"\balg\s*:\s*none\b", re.IGNORECASE)
_JWT_ATTACK_KID_RE = re.compile(r"\bkid\b", re.IGNORECASE)
_JWT_ATTACK_JKU_X5U_RE = re.compile(r"\b(?:jku|x5u)\b", re.IGNORECASE)
_JWKS_ROTATION_STAGE_RES = (
    re.compile(r"\bPublish\b"),
    re.compile(r"\bWait(?:\s+Cache)?\s+TTL\b"),
    re.compile(r"\bSwitch(?:\s+Signing)?\b"),
    re.compile(r"\bRetire\b"),
)
_OAUTH_STATE_RE = re.compile(r"\bstate\b")
_OAUTH_NONCE_RE = re.compile(r"\bnonce\b")
_OAUTH_STATE_NONCE_WALKTHROUGH_MARKERS = ("CSRF", "Login Mixing", "Replay", "مقابل", "vs")
_TRANSPORT_DEEP_DIVE_MARKERS = (
    "CertificateVerify",
    "Strike Registers",
    "KCI Resistance",
    "X25519MLKEM768",
    "OCSP Stapling",
)
_HSM_INTERNALS_MARKERS = (
    "CKA_EXTRACTABLE",
    "CKA_SENSITIVE",
    "PCR Sealing",
    "TPM2_Quote",
    "Signing Oracle",
    "C_GetAttributeValue",
    "C_Initialize",
)
_HSM_CANONICAL_REQUIRED_MARKERS = (
    "CKA_EXTRACTABLE",
    "CKA_SENSITIVE",
    "PCR Sealing",
    "TPM2_Quote",
    "Signing Oracle",
)


def _iter_markdown_tables(text: str) -> List[List[List[str]]]:
    tables: List[List[List[str]]] = []
    current: List[List[str]] = []
    for _, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if stripped.startswith("|"):
            if MARKDOWN_TABLE_SEP_RE.match(stripped):
                continue
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            current.append(cells)
        else:
            if current:
                tables.append(current)
                current = []
    if current:
        tables.append(current)
    return tables


def _has_jwt_vs_paseto_table(text: str) -> bool:
    for table in _iter_markdown_tables(text):
        for cells in table:
            if len(cells) >= 3:
                has_jwt = any("JWT" in c for c in cells)
                has_paseto = any("PASETO" in c for c in cells)
                if has_jwt and has_paseto:
                    return True
    return False


def _has_jwt_attack_matrix_table(text: str) -> bool:
    for table in _iter_markdown_tables(text):
        if len(table) < 4:
            continue
        header = table[0]
        if any("JWT" in c for c in header) and any("PASETO" in c for c in header):
            continue
        data_rows = [row for row in table[1:] if row]
        has_alg_none = any(
            any(_JWT_ATTACK_ALG_NONE_RE.search(cell) for cell in row)
            for row in data_rows
        )
        has_kid = any(
            any(_JWT_ATTACK_KID_RE.search(cell) for cell in row)
            for row in data_rows
        )
        has_jku_x5u = any(
            any(_JWT_ATTACK_JKU_X5U_RE.search(cell) for cell in row)
            for row in data_rows
        )
        if has_alg_none and has_kid and has_jku_x5u:
            return True
    return False


def _has_duplicated_jwks_rotation_walkthrough(prose: str) -> bool:
    matched_stages = sum(1 for pat in _JWKS_ROTATION_STAGE_RES if pat.search(prose))
    return matched_stages >= 3


def _has_duplicated_oauth_state_nonce_walkthrough(prose: str) -> bool:
    for line in prose.splitlines():
        if _OAUTH_STATE_RE.search(line) and _OAUTH_NONCE_RE.search(line):
            if any(marker in line for marker in _OAUTH_STATE_NONCE_WALKTHROUGH_MARKERS):
                return True
    return False


def _has_transport_comparison_table(text: str) -> bool:
    for table in _iter_markdown_tables(text):
        if len(table) < 4:
            continue
        data_rows = [row for row in table[1:] if row]
        has_tls_row = any(
            any("TLS 1.3" in cell and "QUIC" not in cell for cell in row)
            for row in data_rows
        )
        has_quic_row = any(
            any("QUIC" in cell and "TLS 1.3" not in cell for cell in row)
            for row in data_rows
        )
        has_noise_row = any(
            any("Noise" in cell and "TLS 1.3" not in cell and "QUIC" not in cell for cell in row)
            for row in data_rows
        )
        if has_tls_row and has_quic_row and has_noise_row:
            return True
    return False


def _extract_closing_takeaways_text(text: str) -> str:
    non_fenced = strip_fenced_blocks_for_links(text)
    sources_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        if "**المصادر:**" in raw_line:
            sources_line = line_no
    if sources_line is None:
        return ""
    last_hr_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        if line_no < sources_line and MARKDOWN_HR_RE.match(raw_line.strip()):
            last_hr_line = line_no
    if last_hr_line is None:
        return ""
    return "\n".join(
        raw_line for line_no, raw_line in non_fenced if last_hr_line < line_no < sources_line
    )


def verify_canonical_auth_ownership(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce canonical auth ownership boundaries, standalone anchors/cross-links,
    size budgets, and `token-primitives` constant parity across Lessons 5.3, 6.1, and 9.2b."""
    l53 = repo_root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
    l61 = repo_root / "level-06-web-and-application-security" / "01-authentication-identity-and-ato.md"
    l92b = (
        repo_root
        / "level-09-networking-crypto-and-pqc"
        / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
    )
    if not (l53.is_file() and l61.is_file() and l92b.is_file()):
        return

    t53 = l53.read_text(encoding="utf-8")
    t61 = l61.read_text(encoding="utf-8")
    t92b = l92b.read_text(encoding="utf-8")

    # 1. Runnable PAE framing code belongs only in Lesson 9.2b.
    for path, txt in ((l53, t53), (l61, t61)):
        rel = path.relative_to(repo_root)
        for start_line, body in _extract_rust_block_bodies_with_lines(txt):
            if _PAE_DEF_IN_RUST_RE.search(body):
                errors.append(
                    f"{rel}:{start_line}: auth-ownership lint: runnable PAE framing code "
                    "belongs canonically in Lesson 9.2b; keep only a conceptual anchor and link"
                )
    if not any(_PAE_DEF_IN_RUST_RE.search(body) for _, body in _extract_rust_block_bodies_with_lines(t92b)):
        errors.append(
            f"{l92b.relative_to(repo_root)}:1: auth-ownership lint: canonical owner Lesson 9.2b "
            "must include the runnable PAE framing implementation"
        )

    # 2. Full JWT vs PASETO v4 comparison table belongs only in Lesson 9.2b.
    for path, txt in ((l53, t53), (l61, t61)):
        if _has_jwt_vs_paseto_table(txt):
            errors.append(
                f"{path.relative_to(repo_root)}:1: auth-ownership lint: full JWT vs PASETO v4 "
                "comparison table belongs canonically in Lesson 9.2b; keep only a brief selection rule and link"
            )
    if not _has_jwt_vs_paseto_table(t92b):
        errors.append(
            f"{l92b.relative_to(repo_root)}:1: auth-ownership lint: canonical owner Lesson 9.2b "
            "must contain the JWT vs PASETO v4 comparison table"
        )

    # 2b. Multi-row JWT attack matrix belongs canonically in Lesson 6.1.
    for path, txt in ((l53, t53), (l92b, t92b)):
        if _has_jwt_attack_matrix_table(txt):
            errors.append(
                f"{path.relative_to(repo_root)}:1: auth-ownership lint: multi-row JWT attack matrix "
                "belongs canonically in Lesson 6.1; keep only a concise wire-security anchor and link"
            )
    if not _has_jwt_attack_matrix_table(t61):
        errors.append(
            f"{l61.relative_to(repo_root)}:1: auth-ownership lint: canonical owner Lesson 6.1 "
            "must contain the multi-row JWT attack matrix table"
        )

    # 3. 3-layer JWKS Cancel-Safety + Single-Flight runtime spec, 4-stage JWKS rotation,
    # and OAuth2 state/nonce walkthrough belong canonically in Lesson 5.3.
    for path, txt in ((l61, t61), (l92b, t92b)):
        prose = "\n".join(line for _, line in strip_fenced_blocks_for_links(txt))
        if "Cancel-Safety" in prose and any(
            marker in prose for marker in ("send_replace", "refresh_gate", "TimeoutLayer", "Pre-Lookup Gate")
        ):
            errors.append(
                f"{path.relative_to(repo_root)}:1: auth-ownership lint: 3-layer JWKS "
                "Cancel-Safety + Single-Flight runtime spec belongs canonically in Lesson 5.3"
            )
        if _has_duplicated_jwks_rotation_walkthrough(prose):
            errors.append(
                f"{path.relative_to(repo_root)}:1: auth-ownership lint: 4-stage JWKS rotation walkthrough "
                "belongs canonically in Lesson 5.3; keep only a brief standalone JWKS anchor and link"
            )
        if _has_duplicated_oauth_state_nonce_walkthrough(prose):
            errors.append(
                f"{path.relative_to(repo_root)}:1: auth-ownership lint: OAuth2 state/nonce walkthrough "
                "belongs canonically in Lesson 5.3; keep only cryptographic digest checks and link"
            )
    prose53 = "\n".join(line for _, line in strip_fenced_blocks_for_links(t53))
    if "Cancel-Safety" not in prose53 or "Single-Flight" not in prose53:
        errors.append(
            f"{l53.relative_to(repo_root)}:1: auth-ownership lint: canonical owner Lesson 5.3 "
            "must document the 3-layer JWKS Cancel-Safety + Single-Flight runtime spec"
        )

    # 4. Standalone conceptual anchors and cross-links between the three lessons.
    if "02b-cryptographic-token-security-jwt-paseto-oauth.md" not in t53 or "PAE" not in prose53:
        errors.append(
            f"{l53.relative_to(repo_root)}:1: auth-ownership lint: Lesson 5.3 must keep a "
            "standalone PAE conceptual anchor and cross-link to Lesson 9.2b"
        )
    if "01-authentication-identity-and-ato.md" not in t53:
        errors.append(
            f"{l53.relative_to(repo_root)}:1: auth-ownership lint: Lesson 5.3 must cross-link "
            "to Lesson 6.1 for the canonical JWT/OAuth/ATO attack matrix"
        )
    if "03-auth-oauth2-oidc-jwt-paseto.md" not in t92b or "JWKS" not in t92b:
        errors.append(
            f"{l92b.relative_to(repo_root)}:1: auth-ownership lint: Lesson 9.2b must keep a "
            "standalone JWKS summary anchor and cross-link to Lesson 5.3"
        )
    if "01-authentication-identity-and-ato.md" not in t92b:
        errors.append(
            f"{l92b.relative_to(repo_root)}:1: auth-ownership lint: Lesson 9.2b must cross-link "
            "to Lesson 6.1"
        )
    if (
        "03-auth-oauth2-oidc-jwt-paseto.md" not in t61
        or "02b-cryptographic-token-security-jwt-paseto-oauth.md" not in t61
    ):
        errors.append(
            f"{l61.relative_to(repo_root)}:1: auth-ownership lint: Lesson 6.1 must cross-link "
            "to Lessons 5.3 and 9.2b"
        )

    # 5. Size budgets: Lesson 5.3 < 600 lines; Lesson 9.2b < 550 lines;
    # every Rust block in L5.3 and L9.2b <= 70 lines.
    l53_lines = len(t53.splitlines())
    if l53_lines >= 600:
        errors.append(
            f"{l53.relative_to(repo_root)}:1: auth-ownership lint: Lesson 5.3 has {l53_lines} lines "
            "(must be < 600 lines)"
        )
    l92b_lines = len(t92b.splitlines())
    if l92b_lines >= 550:
        errors.append(
            f"{l92b.relative_to(repo_root)}:1: auth-ownership lint: Lesson 9.2b has {l92b_lines} lines "
            "(must be < 550 lines)"
        )
    for path, txt in ((l53, t53), (l92b, t92b)):
        rel = path.relative_to(repo_root)
        for start_line, body in _extract_rust_block_bodies_with_lines(txt):
            n_lines = len(body.splitlines())
            if n_lines > 70:
                errors.append(
                    f"{rel}:{start_line}: auth-ownership lint: Rust block has {n_lines} lines "
                    "(auth lesson budget is <= 70 lines)"
                )

    # 6. `token-primitives` constant parity across L5.3, L6.1, L9.2b.
    jwt_rs = repo_root / "examples" / "token-primitives" / "src" / "jwt.rs"
    if jwt_rs.is_file():
        jwt_src = jwt_rs.read_text(encoding="utf-8")
        expected_consts: Dict[str, int] = {
            m.group(1): int(m.group(2).replace("_", ""))
            for m in _TOKEN_PRIM_CONST_RE.finditer(jwt_src)
        }
        for path, txt in ((l53, t53), (l61, t61), (l92b, t92b)):
            rel = path.relative_to(repo_root)
            for line_no, line in enumerate(txt.splitlines(), 1):
                for m in _LESSON_CONST_VAL_RE.finditer(line):
                    cname = m.group(1)
                    if cname not in expected_consts:
                        continue
                    got_val = int(m.group(2).replace("_", ""))
                    if got_val != expected_consts[cname]:
                        errors.append(
                            f"{rel}:{line_no}: auth-ownership lint: `{cname} = {m.group(2)}` "
                            f"drifts from examples/token-primitives/src/jwt.rs "
                            f"(expected {expected_consts[cname]})"
                        )


def verify_canonical_transport_hsm_ownership(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce canonical ownership of secure transport (TLS 1.3/QUIC/Noise) and
    HSM/TPM/PKCS#11 internals in Lesson 11.3, standalone bridges in Lessons 9.1 and 9.2,
    and Session Pool / fork() caveat in Lesson 11.3 closing takeaways."""
    l91 = repo_root / "level-09-networking-crypto-and-pqc" / "01-binary-protocols-and-zero-copy.md"
    l92 = (
        repo_root
        / "level-09-networking-crypto-and-pqc"
        / "02-classical-crypto-constant-time-and-zeroize.md"
    )
    l113 = (
        repo_root
        / "level-11-reverse-engineering-and-hardening"
        / "03-secure-transport-and-hardware-keys.md"
    )
    if not (l91.is_file() and l92.is_file() and l113.is_file()):
        return

    t91 = l91.read_text(encoding="utf-8")
    t92 = l92.read_text(encoding="utf-8")
    t113 = l113.read_text(encoding="utf-8")
    prose91 = "\n".join(line for _, line in strip_fenced_blocks_for_links(t91))
    prose92 = "\n".join(line for _, line in strip_fenced_blocks_for_links(t92))
    prose113 = "\n".join(line for _, line in strip_fenced_blocks_for_links(t113))

    rel91 = l91.relative_to(repo_root)
    rel92 = l92.relative_to(repo_root)
    rel113 = l113.relative_to(repo_root)

    # 1. Lesson 9.1 must not duplicate transport comparison tables or deep-dive prose,
    # and must keep a standalone transport bridge + cross-link to Lesson 11.3.
    if _has_transport_comparison_table(t91):
        errors.append(
            f"{rel91}:1: transport-hsm-ownership lint: TLS 1.3/QUIC/Noise comparison table "
            "belongs canonically in Lesson 11.3; keep only a concise standalone bridge and link"
        )
    dup_transport = [m for m in _TRANSPORT_DEEP_DIVE_MARKERS if m in prose91]
    if dup_transport:
        errors.append(
            f"{rel91}:1: transport-hsm-ownership lint: duplicated transport deep-dive details "
            f"({', '.join(dup_transport)}) belong canonically in Lesson 11.3"
        )
    if (
        "03-secure-transport-and-hardware-keys.md" not in t91
        or not all(tok in prose91 for tok in ("TLS 1.3", "QUIC", "Noise"))
    ):
        errors.append(
            f"{rel91}:1: transport-hsm-ownership lint: Lesson 9.1 must keep a standalone "
            "TLS 1.3/QUIC/Noise bridge and cross-link to Lesson 11.3"
        )

    # 2. Lesson 9.2 must not duplicate HSM/TPM/PKCS#11 internals, and must keep a standalone
    # opaque-handle bridge + cross-link to Lesson 11.3 + Envelope Encryption.
    dup_hsm = [m for m in _HSM_INTERNALS_MARKERS if m in prose92]
    if dup_hsm:
        errors.append(
            f"{rel92}:1: transport-hsm-ownership lint: duplicated HSM/TPM/PKCS#11 internals "
            f"({', '.join(dup_hsm)}) belong canonically in Lesson 11.3"
        )
    if (
        "03-secure-transport-and-hardware-keys.md" not in t92
        or "HSM" not in prose92
        or "TPM" not in prose92
    ):
        errors.append(
            f"{rel92}:1: transport-hsm-ownership lint: Lesson 9.2 must keep a standalone "
            "HSM/TPM opaque-handle bridge and cross-link to Lesson 11.3"
        )
    if "Wrap-Before-Encrypt" not in t92 or "SealedEnvelope" not in t92:
        errors.append(
            f"{rel92}:1: transport-hsm-ownership lint: Lesson 9.2 must preserve AEAD "
            "Envelope Encryption (Wrap-Before-Encrypt / SealedEnvelope)"
        )

    # 3. Lesson 11.3 is the canonical owner of transport & HSM/TPM/PKCS#11, must cross-link
    # Lessons 9.1 and 9.2, and must pair Arc<Mutex<Session>> with Session Pool + fork() in takeaways.
    if not _has_transport_comparison_table(t113):
        errors.append(
            f"{rel113}:1: transport-hsm-ownership lint: canonical owner Lesson 11.3 "
            "must contain the TLS 1.3/QUIC/Noise comparison table"
        )
    missing_hsm = [m for m in _HSM_CANONICAL_REQUIRED_MARKERS if m not in prose113]
    if missing_hsm:
        errors.append(
            f"{rel113}:1: transport-hsm-ownership lint: canonical owner Lesson 11.3 "
            f"is missing HSM/TPM/PKCS#11 internals ({', '.join(missing_hsm)})"
        )
    if (
        "01-binary-protocols-and-zero-copy.md" not in t113
        or "02-classical-crypto-constant-time-and-zeroize.md" not in t113
    ):
        errors.append(
            f"{rel113}:1: transport-hsm-ownership lint: Lesson 11.3 must cross-link "
            "both Lesson 9.1 and Lesson 9.2"
        )
    takeaways113 = _extract_closing_takeaways_text(t113)
    if "Session Pool" not in takeaways113 or "fork()" not in takeaways113:
        errors.append(
            f"{rel113}:1: transport-hsm-ownership lint: Lesson 11.3 closing takeaways "
            "must explicitly pair Arc<Mutex<Session>> with the production Session Pool and fork() caveat"
        )


def verify_rust_block_length(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
    max_lines: int = DEFAULT_MAX_RUST_BLOCK_LINES,
) -> None:
    """Enforce the len code-wall guardrail on fenced Rust blocks in lessons."""
    if max_lines <= 0:
        return
    line_count = len(block.body.splitlines())
    if line_count > max_lines:
        rel = block.file_path.relative_to(repo_root)
        errors.append(
            f"{rel}:{block.line_no}: rust code block has {line_count} lines "
            f"(exceeds len guardrail limit of {max_lines} lines); split into smaller "
            "progressive chunks interleaved with explanations"
        )


def _count_substantive_prose_lines(
    lines: List[str],
    prev_end_line: int,
    next_start_line: int,
) -> int:
    """Count substantive non-empty prose lines strictly between two fenced blocks.

    Ignores blank lines, bare Markdown headings, horizontal rules, HTML
    <details>/<summary> wrappers, Markdown table delimiter rows, and lines
    inside non-Rust fenced code blocks.
    """
    if next_start_line <= prev_end_line + 1:
        return 0
    count = 0
    in_fence = False
    fence_char = ""
    fence_len = 0
    for raw_line in lines[prev_end_line : next_start_line - 1]:
        if not in_fence:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                in_fence = False
            continue
        stripped = raw_line.strip()
        if not stripped:
            continue
        if MARKDOWN_HEADING_RE.match(stripped):
            continue
        if MARKDOWN_HR_RE.match(stripped):
            continue
        if MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        if HTML_DETAILS_SUMMARY_RE.match(stripped):
            continue
        count += 1
    return count


def verify_consecutive_rust_block_walls(
    file_path: pathlib.Path,
    text: str,
    rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    max_lines: int = DEFAULT_MAX_CONSECUTIVE_RUST_LINES,
    min_prose_lines: int = DEFAULT_MIN_INTERLEAVED_PROSE_LINES,
) -> None:
    """Reject back-to-back fenced Rust blocks that form a stacked code wall.

    Adjacent Rust blocks separated by fewer than `min_prose_lines` substantive
    prose lines are grouped into a run. Any multi-block run whose combined body
    lines exceed `max_lines` fails verification.
    """
    if max_lines <= 0 or len(rust_blocks) < 2:
        return

    lines = text.splitlines()
    rel = file_path.relative_to(repo_root)

    def _block_end(block: CodeBlock) -> int:
        if block.end_line > 0:
            return block.end_line
        return block.line_no + len(block.body.splitlines()) + 1

    def _flush_run(run: List[CodeBlock]) -> None:
        if len(run) < 2:
            return
        total_lines = sum(len(b.body.splitlines()) for b in run)
        if total_lines > max_lines:
            run_start = run[0].line_no
            run_end = _block_end(run[-1])
            errors.append(
                f"{rel}:{run_start}-{run_end}: consecutive rust code blocks "
                f"({len(run)} blocks, {total_lines} lines) exceed len guardrail limit "
                f"of {max_lines} lines with fewer than {min_prose_lines} substantive "
                "prose lines between blocks; extract scaffolding to a companion crate "
                "or interleave mental-model checkpoints"
            )

    current_run: List[CodeBlock] = [rust_blocks[0]]
    for block in rust_blocks[1:]:
        prev_end = _block_end(current_run[-1])
        prose_count = _count_substantive_prose_lines(lines, prev_end, block.line_no)
        if prose_count < min_prose_lines:
            current_run.append(block)
        else:
            _flush_run(current_run)
            current_run = [block]
    _flush_run(current_run)


def _count_adjacent_block_separator_lines(
    lines: List[str],
    prev_end_line: int,
    next_start_line: int,
) -> int:
    """Count substantive prose or Markdown heading lines strictly between two fenced blocks."""
    if next_start_line <= prev_end_line + 1:
        return 0
    count = 0
    for raw_line in lines[prev_end_line : next_start_line - 1]:
        stripped = raw_line.strip()
        if not stripped:
            continue
        if MARKDOWN_HR_RE.match(stripped):
            continue
        if MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        if HTML_DETAILS_SUMMARY_RE.match(stripped):
            continue
        count += 1
    return count


def verify_adjacent_fenced_blocks(
    file_path: pathlib.Path,
    text: str,
    all_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject any pair of adjacent fenced code blocks (any language) in lessons
    that have zero substantive prose or heading lines between them.
    """
    if len(all_blocks) < 2:
        return

    lines = text.splitlines()
    rel = file_path.relative_to(repo_root).as_posix()

    def _block_end(block: CodeBlock) -> int:
        if block.end_line > 0:
            return block.end_line
        return block.line_no + len(block.body.splitlines()) + 1

    for prev_block, next_block in zip(all_blocks, all_blocks[1:]):
        prev_end = _block_end(prev_block)
        if _count_adjacent_block_separator_lines(lines, prev_end, next_block.line_no) == 0:
            prev_lang = prev_block.info_tokens[0] if prev_block.info_tokens else "plain"
            next_lang = next_block.info_tokens[0] if next_block.info_tokens else "plain"
            next_end = _block_end(next_block)
            errors.append(
                f"{rel}:{prev_block.line_no}-{next_end}: adjacent fenced code blocks "
                f"({prev_lang} -> {next_lang}) have zero substantive prose or heading lines "
                "between them; add a concise transition line explaining the next block"
            )


def _check_table_row_lengths(
    rel_posix: str,
    text: str,
    errors: List[str],
    max_chars: int,
    label: str,
) -> None:
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if not in_fence:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                in_fence = False
            continue
        stripped = raw_line.lstrip()
        if stripped.startswith("|") and len(raw_line) > max_chars:
            errors.append(
                f"{rel_posix}:{line_no}: {label} table row has {len(raw_line)} chars "
                f"(exceeds len guardrail limit of {max_chars} chars); condense cell content"
            )


def _is_readme_table_row_target(rel: pathlib.Path) -> bool:
    rel_posix = rel.as_posix()
    if rel_posix in README_TABLE_ROW_GUARDRAIL_PATHS:
        return True
    return (
        len(rel.parts) == 3
        and rel.parts[0] in ("examples", "exercises")
        and rel.name == "README.md"
    )


def verify_readme_table_row_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_README_TABLE_ROW_CHARS,
) -> None:
    """Enforce the len table-row width ceiling on top-level/workspace and sub-crate README files."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    if not _is_readme_table_row_target(rel):
        return
    _check_table_row_lengths(rel.as_posix(), text, errors, max_chars, "README")


def verify_lesson_table_row_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LESSON_TABLE_ROW_CHARS,
) -> None:
    """Enforce the len table-row width ceiling on all level-* lessons and level-*/README.md."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or not rel.parts[0].startswith("level-") or rel.suffix != ".md":
        return
    label = "level README" if rel.name == "README.md" else "lesson"
    _check_table_row_lengths(rel.as_posix(), text, errors, max_chars, label)


def _is_lesson_file(rel: pathlib.Path) -> bool:
    return (
        len(rel.parts) == 2
        and rel.parts[0].startswith("level-")
        and rel.suffix == ".md"
        and rel.name != "README.md"
    )


def _course_doc_label(rel: pathlib.Path) -> Optional[str]:
    if _is_lesson_file(rel):
        return "lesson"
    rel_posix = rel.as_posix()
    if rel_posix in README_TABLE_ROW_GUARDRAIL_PATHS:
        return "README"
    if len(rel.parts) == 2 and rel.parts[0].startswith("level-") and rel.name == "README.md":
        return "level README"
    if len(rel.parts) == 3 and rel.parts[0] in ("examples", "exercises") and rel.name == "README.md":
        return "README"
    return None


def _iter_logical_list_blocks(text: str) -> List[List[Tuple[int, int, str]]]:
    """Parse non-fenced Markdown lines into contiguous list blocks of logical list items.

    Indented continuation lines immediately following a list item are joined into
    that logical item. A contiguous list block is broken by fenced code blocks,
    headings, tables, horizontal rules, blockquotes, HTML wrapper lines,
    `**المصادر:**` lines, or non-indented prose lines.
    """
    blocks: List[List[Tuple[int, int, str]]] = []
    cur_block: List[Tuple[int, int, str]] = []
    cur_item: Optional[Tuple[int, int, List[str]]] = None
    prev_line_no: Optional[int] = None

    def _flush_item() -> None:
        nonlocal cur_item
        if cur_item is None:
            return
        start_ln, end_ln, parts = cur_item
        if len(parts) == 1:
            logical = parts[0]
        else:
            logical = parts[0].rstrip() + " " + " ".join(p.strip() for p in parts[1:])
        cur_block.append((start_ln, end_ln, logical))
        cur_item = None

    def _flush_block() -> None:
        nonlocal cur_block
        _flush_item()
        if cur_block:
            blocks.append(cur_block)
            cur_block = []

    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        if prev_line_no is not None and line_no > prev_line_no + 1:
            _flush_block()
        prev_line_no = line_no
        stripped = raw_line.strip()
        if not stripped:
            _flush_item()
            continue
        if (
            "**المصادر:**" in raw_line
            or stripped.startswith("|")
            or stripped.startswith(">")
            or MARKDOWN_HEADING_RE.match(stripped)
            or MARKDOWN_HR_RE.match(stripped)
            or HTML_WRAPPER_LINE_RE.match(raw_line)
        ):
            _flush_block()
            continue
        if MARKDOWN_LIST_ITEM_RE.match(raw_line):
            _flush_item()
            cur_item = (line_no, line_no, [raw_line])
        elif cur_item is not None and (raw_line.startswith(" ") or raw_line.startswith("\t")):
            start_ln, _, parts = cur_item
            parts.append(raw_line)
            cur_item = (start_ln, line_no, parts)
        else:
            _flush_block()

    _flush_block()
    return blocks


def verify_lesson_bullet_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LESSON_BULLET_CHARS,
) -> None:
    """Enforce the len bullet-length ceiling on logical list items in lessons and READMEs."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()
    for block in _iter_logical_list_blocks(text):
        for start_ln, end_ln, logical_item in block:
            char_len = len(logical_item)
            if char_len > max_chars:
                loc = f"{rel_posix}:{start_ln}" if start_ln == end_ln else f"{rel_posix}:{start_ln}-{end_ln}"
                errors.append(
                    f"{loc}: {label} bullet has {char_len} chars "
                    f"(exceeds len guardrail limit of {max_chars} chars); split into nested "
                    "sub-bullets with bold lead-ins or a concise table"
                )


def verify_list_block_limits(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LIST_BLOCK_CHARS,
    max_items: int = DEFAULT_MAX_LIST_BLOCK_ITEMS,
) -> None:
    """Enforce len volume and item-count ceilings on uninterrupted list blocks."""
    if max_chars <= 0 and max_items <= 0:
        return
    rel = file_path.relative_to(repo_root)
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()
    for block in _iter_logical_list_blocks(text):
        start_ln = block[0][0]
        end_ln = block[-1][1]
        loc = f"{rel_posix}:{start_ln}" if start_ln == end_ln else f"{rel_posix}:{start_ln}-{end_ln}"
        item_count = len(block)
        total_chars = sum(len(item_text) for _, _, item_text in block)
        if max_chars > 0 and total_chars > max_chars:
            errors.append(
                f"{loc}: {label} list block has {total_chars} chars across {item_count} items "
                f"(exceeds len guardrail limit of {max_chars} chars); break up with crisp "
                "subheadings, a comparison table, or a code checkpoint"
            )
        if max_items > 0 and item_count > max_items:
            errors.append(
                f"{loc}: {label} list block has {item_count} items "
                f"(exceeds len guardrail limit of {max_items} items); split into smaller "
                "grouped lists separated by subheadings or a table"
            )


def verify_lesson_prose_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LESSON_PROSE_CHARS,
) -> None:
    """Enforce the len prose-length ceiling on logical prose paragraphs in lessons and READMEs."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()

    para_lines: List[Tuple[int, str]] = []
    prev_line_no: Optional[int] = None

    def _flush_paragraph() -> None:
        nonlocal para_lines
        if not para_lines:
            return
        if len(para_lines) == 1:
            start_ln, raw = para_lines[0]
            char_len = len(raw)
            loc = f"{rel_posix}:{start_ln}"
        else:
            start_ln = para_lines[0][0]
            end_ln = para_lines[-1][0]
            joined = " ".join(line.strip() for _, line in para_lines)
            char_len = len(joined)
            loc = f"{rel_posix}:{start_ln}-{end_ln}"
        if char_len > max_chars:
            errors.append(
                f"{loc}: {label} prose paragraph has {char_len} chars "
                f"(exceeds len guardrail limit of {max_chars} chars); split into crisp "
                "2-3 sentence paragraphs or structured bullets"
            )
        para_lines = []

    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        stripped = raw_line.strip()
        is_excluded = (
            not stripped
            or "**المصادر:**" in raw_line
            or stripped.startswith("|")
            or stripped.startswith(">")
            or MARKDOWN_HEADING_RE.match(stripped)
            or MARKDOWN_HR_RE.match(stripped)
            or MARKDOWN_LIST_ITEM_RE.match(raw_line)
            or HTML_WRAPPER_LINE_RE.match(raw_line)
        )
        if is_excluded:
            _flush_paragraph()
            continue
        if para_lines and prev_line_no is not None and line_no != prev_line_no + 1:
            _flush_paragraph()
        para_lines.append((line_no, raw_line))
        prev_line_no = line_no
    _flush_paragraph()


def verify_blockquote_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_line_chars: int = DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS,
    max_bullet_chars: int = DEFAULT_MAX_LESSON_BULLET_CHARS,
    max_block_chars: int = DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS,
) -> None:
    """Enforce len ceilings on blockquote lines, quoted bullets, and contiguous blocks."""
    if max_line_chars <= 0 and max_bullet_chars <= 0 and max_block_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()

    block_parts: List[str] = []
    block_start_line: Optional[int] = None
    block_end_line: Optional[int] = None
    prev_bq_line: Optional[int] = None
    in_quoted_fence = False
    q_fence_char = ""
    q_fence_len = 0

    def _flush_block() -> None:
        nonlocal block_parts, block_start_line, block_end_line, in_quoted_fence, q_fence_char, q_fence_len
        if block_parts and max_block_chars > 0 and block_start_line is not None and block_end_line is not None:
            joined = " ".join(block_parts)
            if len(joined) > max_block_chars:
                loc = (
                    f"{rel_posix}:{block_start_line}"
                    if block_start_line == block_end_line
                    else f"{rel_posix}:{block_start_line}-{block_end_line}"
                )
                errors.append(
                    f"{loc}: {label} blockquote block has {len(joined)} chars "
                    f"(exceeds len guardrail limit of {max_block_chars} chars); shorten "
                    "callout or convert into structured bullets or a compact table"
                )
        block_parts = []
        block_start_line = None
        block_end_line = None
        in_quoted_fence = False
        q_fence_char = ""
        q_fence_len = 0

    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        stripped = raw_line.strip()
        if not stripped.startswith(">"):
            _flush_block()
            prev_bq_line = None
            continue

        if prev_bq_line is not None and line_no != prev_bq_line + 1:
            _flush_block()
        prev_bq_line = line_no

        inner = BLOCKQUOTE_PREFIX_RE.sub("", raw_line)
        inner_stripped = inner.strip()

        if in_quoted_fence:
            if _is_fence_close(inner, q_fence_char, q_fence_len):
                in_quoted_fence = False
                q_fence_char = ""
                q_fence_len = 0
            continue

        opened = _parse_fence_open(inner)
        if opened is not None:
            q_fence_char, q_fence_len, _ = opened
            in_quoted_fence = True
            continue

        if not inner_stripped:
            continue

        if (
            "**المصادر:**" in raw_line
            or inner_stripped.startswith("|")
            or MARKDOWN_HEADING_RE.match(inner_stripped)
            or MARKDOWN_HR_RE.match(inner_stripped)
            or HTML_WRAPPER_LINE_RE.match(inner)
        ):
            continue

        if MARKDOWN_LIST_ITEM_RE.match(inner):
            if max_bullet_chars > 0 and len(raw_line) > max_bullet_chars:
                errors.append(
                    f"{rel_posix}:{line_no}: {label} quoted bullet has {len(raw_line)} chars "
                    f"(exceeds len guardrail limit of {max_bullet_chars} chars); convert to "
                    "unquoted structured bullets or split into concise items"
                )
        else:
            if max_line_chars > 0 and len(raw_line) > max_line_chars:
                errors.append(
                    f"{rel_posix}:{line_no}: {label} blockquote line has {len(raw_line)} chars "
                    f"(exceeds len guardrail limit of {max_line_chars} chars); tighten callout "
                    "or convert multi-point note to bullets or a table"
                )

        if block_start_line is None:
            block_start_line = line_no
        block_end_line = line_no
        block_parts.append(inner_stripped)

    _flush_block()


def verify_closing_takeaway_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS,
) -> None:
    """Enforce the len closing-takeaway ceiling on bullets between the final `---` and `**المصادر:**`."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    if not _is_lesson_file(rel):
        return
    rel_posix = rel.as_posix()
    non_fenced = strip_fenced_blocks_for_links(text)
    sources_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        if "**المصادر:**" in raw_line:
            sources_line = line_no
    if sources_line is None:
        return
    last_hr_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        if line_no < sources_line and MARKDOWN_HR_RE.match(raw_line.strip()):
            last_hr_line = line_no
    if last_hr_line is None:
        return
    for line_no, raw_line in non_fenced:
        if not (last_hr_line < line_no < sources_line):
            continue
        if MARKDOWN_LIST_ITEM_RE.match(raw_line) and len(raw_line) > max_chars:
            errors.append(
                f"{rel_posix}:{line_no}: closing takeaway bullet has {len(raw_line)} chars "
                f"(exceeds len guardrail limit of {max_chars} chars); split into 2-4 crisp "
                "takeaways and place companion crate links in a callout above '---'"
            )


def _tokenize_for_overlap(line: str) -> Set[str]:
    """Extract normalized Arabic/Latin/alphanumeric tokens for table-to-bullet overlap checks."""
    cleaned = re.sub(r"\]\([^)]+\)", "]", line)
    return {
        tok.lower()
        for tok in OVERLAP_TOKEN_RE.findall(cleaned)
        if len(tok) >= 2 and tok.lower() not in OVERLAP_STOPWORDS
    }


def verify_post_table_duplication(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    enabled: bool = True,
    lookahead_lines: int = DEFAULT_POST_TABLE_LOOKAHEAD_LINES,
) -> None:
    """Flag bullets within `lookahead_lines` below a Markdown table that duplicate table rows."""
    if not enabled:
        return
    rel = file_path.relative_to(repo_root)
    if not _is_lesson_file(rel):
        return
    rel_posix = rel.as_posix()
    lines = text.splitlines()
    non_fenced_map: Dict[int, str] = dict(strip_fenced_blocks_for_links(text))
    n = len(lines)
    idx = 1
    while idx <= n:
        if idx in non_fenced_map and non_fenced_map[idx].lstrip().startswith("|"):
            tbl_rows: List[str] = []
            while idx <= n and idx in non_fenced_map and non_fenced_map[idx].lstrip().startswith("|"):
                row = non_fenced_map[idx]
                if not MARKDOWN_TABLE_SEP_RE.match(row.strip()):
                    tbl_rows.append(row)
                idx += 1
            tbl_end = idx - 1
            body_rows = tbl_rows[1:] if len(tbl_rows) > 1 else tbl_rows
            if not body_rows:
                continue
            table_tokens: Set[str] = set()
            for row in body_rows:
                table_tokens |= _tokenize_for_overlap(row)
            if not table_tokens:
                continue
            for b_idx in range(tbl_end + 1, min(n, tbl_end + lookahead_lines) + 1):
                if b_idx not in non_fenced_map:
                    break
                b_line = non_fenced_map[b_idx]
                b_stripped = b_line.strip()
                if MARKDOWN_HEADING_RE.match(b_stripped) or MARKDOWN_HR_RE.match(b_stripped):
                    break
                if not MARKDOWN_LIST_ITEM_RE.match(b_line):
                    continue
                bullet_tokens = _tokenize_for_overlap(b_line)
                if not bullet_tokens:
                    continue
                shared_count = len(bullet_tokens & table_tokens)
                overlap = shared_count / len(bullet_tokens)
                is_high_overlap = (
                    len(bullet_tokens) >= 8
                    and shared_count >= DEFAULT_POST_TABLE_HIGH_MIN_SHARED_TOKENS
                    and overlap >= DEFAULT_POST_TABLE_HIGH_OVERLAP_THRESHOLD
                )
                is_substantive_overlap = (
                    len(bullet_tokens) >= 12
                    and shared_count >= DEFAULT_POST_TABLE_MIN_SHARED_TOKENS
                    and overlap >= DEFAULT_POST_TABLE_OVERLAP_THRESHOLD
                )
                if is_high_overlap or is_substantive_overlap:
                    errors.append(
                        f"{rel_posix}:{b_idx}: post-table bullet duplicates preceding table "
                        f"({shared_count}/{len(bullet_tokens)} tokens, {overlap:.0%} overlap); "
                        "split dense table rows cleanly or reference an existing subsection "
                        "instead of repeating table cells"
                    )
        else:
            idx += 1


def verify_heading_table_spacing(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject any non-fenced Markdown heading immediately followed by a pipe-delimited table row."""
    rel_posix = file_path.relative_to(repo_root).as_posix()
    in_fence = False
    fence_char = ""
    fence_len = 0
    prev_was_heading = False
    prev_line_no = 0
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if not in_fence:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                prev_was_heading = False
                continue
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                in_fence = False
                prev_was_heading = False
            continue
        stripped = raw_line.lstrip()
        if prev_was_heading and stripped.startswith("|"):
            errors.append(
                f"{rel_posix}:{prev_line_no}-{line_no}: Markdown heading is immediately followed "
                "by a pipe-delimited table row with zero blank lines; insert a blank line between them"
            )
        prev_was_heading = bool(MARKDOWN_HEADING_RE.match(stripped))
        prev_line_no = line_no


def _is_commonmark_whitespace(ch: Optional[str]) -> bool:
    """Return True if ch is None (line boundary) or CommonMark 0.31.2 Unicode whitespace."""
    if ch is None:
        return True
    return ch in (" ", "\t", "\n", "\r", "\f") or unicodedata.category(ch) == "Zs"


def _is_commonmark_punctuation(ch: Optional[str]) -> bool:
    """Return True if ch is CommonMark 0.31.2 Unicode punctuation (P* or S* categories)."""
    if ch is None:
        return False
    return unicodedata.category(ch)[0] in ("P", "S")


def verify_markdown_bold_delimiters(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Detect glued bold delimiters that cannot open strong emphasis under CommonMark 0.31.2 §6.2.

    Under CommonMark §6.2, a `**` delimiter run followed by Unicode punctuation/symbol
    (such as a backtick, quote, or parenthesis) is only left-flanking when preceded by
    whitespace or punctuation. Gluing a letter directly before `**` (e.g. Arabic `و**`
    before `` `code` ``) prevents strong emphasis from opening and renders literal `**`.
    """
    rel = file_path.relative_to(repo_root).as_posix()
    for line_no, line in strip_fenced_blocks_for_links(text):
        n = len(line)
        i = 0
        in_bold = False
        while i < n:
            ch = line[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                tick_len = j - i
                pos = j
                found_close = -1
                while pos < n:
                    if line[pos] == "`":
                        k = pos
                        while k < n and line[k] == "`":
                            k += 1
                        if k - pos == tick_len:
                            found_close = k
                            break
                        pos = k
                    else:
                        pos += 1
                i = found_close if found_close != -1 else j
                continue
            if ch == "*":
                j = i
                while j < n and line[j] == "*":
                    j += 1
                run_len = j - i
                if run_len >= 2:
                    prev_ch = line[i - 1] if i > 0 else None
                    next_ch = line[j] if j < n else None
                    prev_ws = _is_commonmark_whitespace(prev_ch)
                    next_ws = _is_commonmark_whitespace(next_ch)
                    prev_punct = _is_commonmark_punctuation(prev_ch)
                    next_punct = _is_commonmark_punctuation(next_ch)
                    left_flanking = (not next_ws) and ((not next_punct) or prev_ws or prev_punct)
                    right_flanking = (not prev_ws) and ((not prev_punct) or next_ws or next_punct)
                    if not in_bold:
                        if left_flanking:
                            in_bold = True
                        elif (not prev_ws) and (not prev_punct) and next_punct:
                            snippet = line[max(0, i - 4) : min(n, j + 16)]
                            errors.append(
                                f"{rel}:{line_no}: glued bold delimiter '{snippet}' cannot open "
                                "strong emphasis under CommonMark 0.31.2 §6.2 "
                                "(insert a space before '**')"
                            )
                            # Track as opened so its paired closing '**' (even if followed by
                            # punctuation like '؛' or '،') resets state cleanly for later spans.
                            in_bold = True
                    else:
                        if right_flanking:
                            in_bold = False
                        elif left_flanking:
                            in_bold = True
                i = j
                continue
            i += 1


def verify_len_structure(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    strict_source_urls: bool = False,
    source_url_levels: Optional[Set[str]] = None,
) -> None:
    rel = file_path.relative_to(repo_root)
    for label, pattern in REQUIRED_LEN_PATTERNS:
        if not pattern.search(text):
            errors.append(f"{rel}: missing required len section '{label}'")
    roadmap_idx = text.find("**خريطة الدرس:**")
    if roadmap_idx != -1:
        opening_preamble = text[:roadmap_idx]
    else:
        first_h2 = re.search(r"^##\s+", text, re.M)
        opening_preamble = text[: first_h2.start()] if first_h2 else text
    if OPENING_META_ANNOUNCEMENT_RE.search(opening_preamble):
        errors.append(
            f"{rel}: opening meta-announcement 'في هذا الدرس' before lesson roadmap "
            "violates len direct-entry rule; start directly with the core concept or roadmap"
        )
    non_fenced = strip_fenced_blocks_for_links(text)
    sources_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        stripped = raw_line.strip()
        if LABELED_SUMMARY_HEADING_RE.match(stripped):
            errors.append(
                f"{rel}:{line_no}: labeled summary heading '{stripped}' violates len "
                "unlabeled closing-takeaways rule; use 2-4 crisp takeaways under '---' instead"
            )
        if "**المصادر:**" in raw_line:
            sources_line = line_no
    if sources_line is not None:
        last_hr_line: Optional[int] = None
        for line_no, raw_line in non_fenced:
            if line_no < sources_line and MARKDOWN_HR_RE.match(raw_line.strip()):
                last_hr_line = line_no
        if last_hr_line is None:
            errors.append(
                f"{rel}: missing closing '---' separator with {MIN_CLOSING_TAKEAWAYS}-"
                f"{MAX_CLOSING_TAKEAWAYS} takeaway bullets before '**المصادر:**'"
            )
        else:
            takeaway_count = sum(
                1
                for line_no, raw_line in non_fenced
                if last_hr_line < line_no < sources_line
                and MARKDOWN_LIST_ITEM_RE.match(raw_line)
            )
            if not (MIN_CLOSING_TAKEAWAYS <= takeaway_count <= MAX_CLOSING_TAKEAWAYS):
                errors.append(
                    f"{rel}: closing takeaways section between final '---' and '**المصادر:**' "
                    f"has {takeaway_count} bullet(s) (expected {MIN_CLOSING_TAKEAWAYS}-"
                    f"{MAX_CLOSING_TAKEAWAYS})"
                )
    verify_source_urls(
        file_path,
        text,
        repo_root,
        errors,
        strict_all=strict_source_urls,
        enforced_levels=source_url_levels,
    )


def collect_markdown_files(repo_root: pathlib.Path) -> Tuple[List[pathlib.Path], List[pathlib.Path]]:
    readme_candidates = (
        repo_root / "README.md",
        repo_root / "examples" / "README.md",
        repo_root / "exercises" / "README.md",
    )
    doc_files = [path for path in readme_candidates if path.is_file()]
    doc_files.extend(
        path for path in sorted(repo_root.glob("examples/*/README.md")) if path.is_file()
    )
    doc_files.extend(
        path for path in sorted(repo_root.glob("exercises/*/README.md")) if path.is_file()
    )
    doc_files.extend(
        path for path in sorted(repo_root.glob("level-*/README.md")) if path.is_file()
    )
    lessons = [
        path
        for path in sorted(repo_root.glob("level-*/*.md"))
        if path.is_file() and path.name != "README.md"
    ]
    return doc_files, lessons


def collect_policy_extra_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    extra: List[pathlib.Path] = []
    sources_file = repo_root / "مصادر.txt"
    if sources_file.is_file():
        extra.append(sources_file)
    for manifest in sorted(repo_root.rglob("Cargo.toml")):
        rel = manifest.relative_to(repo_root)
        if any(part in ("target", ".git") for part in rel.parts):
            continue
        extra.append(manifest)
    for code_root in (repo_root / "examples", repo_root / "exercises"):
        if not code_root.is_dir():
            continue
        for rs_file in sorted(code_root.rglob("*.rs")):
            rel = rs_file.relative_to(repo_root)
            if any(part in ("target", ".git") for part in rel.parts):
                continue
            extra.append(rs_file)
    for sh_file in sorted(repo_root.rglob("*.sh")):
        if not sh_file.is_file():
            continue
        rel = sh_file.relative_to(repo_root)
        if any(part in ("target", ".git") for part in rel.parts):
            continue
        extra.append(sh_file)
    workflows_dir = repo_root / ".github" / "workflows"
    if workflows_dir.is_dir():
        for workflow_file in sorted(
            path
            for path in workflows_dir.iterdir()
            if path.is_file() and path.suffix.lower() in (".yml", ".yaml")
        ):
            extra.append(workflow_file)
    return extra


RUSTC_ERROR_CODE_RE = re.compile(r"\bE\d{4}\b")
RUSTC_EMITTED_ERROR_CODE_RE = re.compile(r"error\[(E\d{4})\]")
DOCTEST_FN_MAIN_RE = re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+main\s*\(", re.M)
DOCTEST_CRATE_ATTR_RE = re.compile(r"^\s*#!\[")


UNCODED_COMPILE_FAIL_MARKER_RE = re.compile(
    r"^(?:<!--\s*)?verify:\s*uncoded-compile-fail(?:\s*-->)?$",
    re.IGNORECASE,
)


@dataclasses.dataclass(frozen=True)
class CompileFailDoctest:
    file_path: pathlib.Path
    line_no: int
    expected_codes: Tuple[str, ...]
    body: str
    allow_uncoded: bool = False


def extract_drill_header_error_codes(text: str) -> List[Tuple[int, str]]:
    """Return deduplicated (line_no, E0xxx) pairs cited in leading `//!` drill header comments."""
    claimed: List[Tuple[int, str]] = []
    seen: Set[str] = set()
    in_header = False
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("//!"):
            in_header = True
            for code in RUSTC_ERROR_CODE_RE.findall(stripped):
                if code not in seen:
                    seen.add(code)
                    claimed.append((line_no, code))
        elif not stripped:
            if in_header:
                break
        else:
            break
    return claimed


def collect_exercise_drill_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    """Return sorted `exercises/*/drills/*.rs` paths under `repo_root`."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return []
    return sorted(
        path
        for path in exercises_dir.glob("*/drills/*.rs")
        if path.is_file()
    )


_DRILL_HEADER_LITERAL_HINT_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bwhere\s+Self\s*:\s*Sized\b"),
        "literal solution bound `where Self: Sized`",
    ),
    (
        re.compile(
            r"\bfor\s*<\s*'[A-Za-z_][A-Za-z0-9_]*\s*>\s*[A-Za-z_][A-Za-z0-9_:]*\s*<\s*'[A-Za-z_][A-Za-z0-9_]*\s*>"
        ),
        "literal HRTB solution constraint `for<'a> Trait<'a>`",
    ),
)
_EX02_DRILL_HEADER_BARE_HRTB_RE = re.compile(r"\bfor\s*<\s*'[A-Za-z_][A-Za-z0-9_]*\s*>")


def _verify_drill_header_literal_hints(
    rel: str,
    text: str,
    errors: List[str],
) -> bool:
    """Reject literal solution bounds in leading `//!` drill header comments.

    Returns True if any literal hint violation was found.
    """
    is_ex02 = rel.startswith("exercises/ex-02-typestate/drills/")
    found_violation = False
    in_header = False
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("//!"):
            in_header = True
            matched_full = False
            for pattern, desc in _DRILL_HEADER_LITERAL_HINT_PATTERNS:
                if pattern.search(stripped):
                    errors.append(
                        f"{rel}:{line_no}: drill-header anti-spoiler lint: leading `//!` header "
                        f"must not reveal {desc}; describe the compiler error and goal without "
                        "printing the verbatim fix"
                    )
                    found_violation = True
                    matched_full = True
            if is_ex02 and not matched_full and _EX02_DRILL_HEADER_BARE_HRTB_RE.search(stripped):
                errors.append(
                    f"{rel}:{line_no}: drill-header anti-spoiler lint: Level 2 leading `//!` "
                    "header must not reveal literal HRTB syntax `for<'a>`; describe the "
                    "higher-ranked lifetime goal without printing the verbatim fix"
                )
                found_violation = True
        elif not stripped:
            if in_header:
                break
        else:
            break
    return found_violation


def verify_drill_file(
    drill_path: pathlib.Path,
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Compile a drill with `rustc --edition 2024 -D warnings` and verify claimed header codes."""
    rel = drill_path.relative_to(repo_root).as_posix()
    text = drill_path.read_text(encoding="utf-8")
    header_hint_failed = _verify_drill_header_literal_hints(rel, text, errors)
    claimed = extract_drill_header_error_codes(text)

    out_path = tmp_dir / "drill_bin"
    cmd = [
        "rustc",
        "--edition",
        REQUIRED_WORKSPACE_EDITION,
        "-D",
        "warnings",
        str(drill_path),
        "-o",
        str(out_path),
    ]
    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        errors.append(f"{rel}:1: rustc timed out after 30s while verifying drill")
        return

    if comp.returncode == 0:
        errors.append(
            f"{rel}:1: drill unexpectedly compiled cleanly under "
            f"rustc --edition {REQUIRED_WORKSPACE_EDITION} -D warnings"
        )
        return

    emitted = sorted(set(RUSTC_EMITTED_ERROR_CODE_RE.findall(comp.stderr)))
    emitted_set = set(emitted)
    failed = header_hint_failed
    if not claimed:
        primary_diag = first_diagnostic_line(comp.stderr)
        if RUSTC_EMITTED_ERROR_CODE_RE.search(primary_diag):
            observed = ", ".join(emitted)
            errors.append(
                f"{rel}:1: drill emits coded rustc error(s) {observed} without pinning "
                f"any E#### code in its leading //! header ({primary_diag})"
            )
            failed = True
    for line_no, expected_code in claimed:
        if expected_code not in emitted_set:
            observed = ", ".join(emitted) if emitted else "uncoded diagnostic"
            errors.append(
                f"{rel}:{line_no}: drill header cites {expected_code}, but "
                f"rustc --edition {REQUIRED_WORKSPACE_EDITION} emitted {observed} "
                f"({first_diagnostic_line(comp.stderr)})"
            )
            failed = True

    if not failed:
        stats.drills_ok += 1
        if verbose:
            print(f"  [OK drill] {rel}")


def verify_exercise_drills(
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Compile every `exercises/*/drills/*.rs` file and verify claimed diagnostic codes."""
    drill_files = collect_exercise_drill_files(repo_root)
    if not drill_files:
        return

    def _run_drill(task: Tuple[int, pathlib.Path]) -> Tuple[Stats, List[str]]:
        idx, drill_path = task
        drill_tmp = tmp_dir / f"drill_{idx}"
        drill_tmp.mkdir(parents=True, exist_ok=True)
        local_stats = Stats()
        local_errors: List[str] = []
        verify_drill_file(drill_path, repo_root, drill_tmp, local_stats, local_errors, verbose=verbose)
        return local_stats, local_errors

    workers = min(_rustc_worker_count(), len(drill_files))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        for local_stats, local_errors in executor.map(_run_drill, enumerate(drill_files)):
            stats.merge(local_stats)
            errors.extend(local_errors)


def extract_compile_fail_doctests(
    file_path: pathlib.Path,
    text: str,
) -> List[CompileFailDoctest]:
    """Extract `compile_fail` fenced doctests (coded and bare) from `///` and `//!` doc comments."""
    results: List[CompileFailDoctest] = []
    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_prefix = ""
    fence_start_line = 0
    expected_codes: List[str] = []
    allow_uncoded = False
    body_lines: List[str] = []
    pending_uncoded_prefix = ""

    def _reset() -> None:
        nonlocal in_fence, fence_char, fence_len, fence_prefix, fence_start_line
        nonlocal expected_codes, allow_uncoded, body_lines
        in_fence = False
        fence_char = ""
        fence_len = 0
        fence_prefix = ""
        fence_start_line = 0
        expected_codes = []
        allow_uncoded = False
        body_lines = []

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.lstrip()
        prefix = ""
        if stripped.startswith("///") and not stripped.startswith("////"):
            prefix = "///"
        elif stripped.startswith("//!"):
            prefix = "//!"

        if not prefix:
            pending_uncoded_prefix = ""
            if in_fence:
                _reset()
            continue

        if in_fence and prefix != fence_prefix:
            _reset()
            pending_uncoded_prefix = ""

        doc_line = stripped[3:]
        if doc_line.startswith(" "):
            doc_line = doc_line[1:]

        if in_fence:
            if _is_fence_close(doc_line, fence_char, fence_len):
                results.append(
                    CompileFailDoctest(
                        file_path=file_path,
                        line_no=fence_start_line,
                        expected_codes=tuple(expected_codes),
                        body="\n".join(body_lines) + "\n",
                        allow_uncoded=allow_uncoded,
                    )
                )
                _reset()
            else:
                body_lines.append(doc_line)
            pending_uncoded_prefix = ""
            continue

        if UNCODED_COMPILE_FAIL_MARKER_RE.fullmatch(doc_line.strip()):
            pending_uncoded_prefix = prefix
            continue

        opened = _parse_fence_open(doc_line)
        if opened is None:
            pending_uncoded_prefix = ""
            continue
        marker_matches = pending_uncoded_prefix == prefix
        pending_uncoded_prefix = ""
        f_char, f_len, info = opened
        tokens = [tok.strip() for tok in re.split(r"[,\s]+", info) if tok.strip()]
        lower_tokens = [tok.lower() for tok in tokens]
        if "compile_fail" in lower_tokens:
            codes = []
            for tok in tokens:
                upper = tok.upper()
                if re.fullmatch(r"E\d{4}", upper) and upper not in codes:
                    codes.append(upper)
            in_fence = True
            fence_char = f_char
            fence_len = f_len
            fence_prefix = prefix
            fence_start_line = line_no
            expected_codes = codes
            allow_uncoded = marker_matches
            body_lines = []

    return results


def prepare_doctest_source(body: str) -> str:
    """Apply rustdoc hidden-line stripping and `fn main()` wrapping to a doctest body."""
    unhidden_lines: List[str] = []
    for line in body.splitlines():
        if line == "#":
            unhidden_lines.append("")
        elif line.startswith("# "):
            unhidden_lines.append(line[2:])
        else:
            unhidden_lines.append(line)

    unhidden = "\n".join(unhidden_lines) + "\n"
    if DOCTEST_FN_MAIN_RE.search(unhidden):
        return unhidden

    crate_attrs: List[str] = []
    body_stmts: List[str] = []
    for line in unhidden_lines:
        if DOCTEST_CRATE_ATTR_RE.match(line):
            crate_attrs.append(line)
        else:
            body_stmts.append(line)

    parts: List[str] = []
    if crate_attrs:
        parts.append("\n".join(crate_attrs))
    parts.append("fn main() {")
    parts.extend(body_stmts)
    parts.append("}")
    return "\n".join(parts) + "\n"


def _find_owning_crate_and_workspace(
    rs_file: pathlib.Path,
    repo_root: pathlib.Path,
) -> Optional[Tuple[pathlib.Path, str, str]]:
    """Return `(manifest_path, package_name, lib_name)` for `rs_file`, or `None` if standalone."""
    resolved_root = repo_root.resolve()
    crate_manifest: Optional[pathlib.Path] = None
    package_name = ""
    lib_name = ""

    cur = rs_file.resolve().parent
    while True:
        candidate = cur / "Cargo.toml"
        if candidate.is_file():
            data = tomllib.loads(candidate.read_text(encoding="utf-8"))
            pkg = data.get("package")
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                crate_manifest = candidate
                package_name = pkg["name"]
                lib_cfg = data.get("lib")
                if isinstance(lib_cfg, dict) and isinstance(lib_cfg.get("name"), str):
                    lib_name = lib_cfg["name"].replace("-", "_")
                else:
                    lib_name = package_name.replace("-", "_")
                break
        if cur == resolved_root or cur.parent == cur:
            break
        cur = cur.parent

    if crate_manifest is None:
        return None

    workspace_manifest = crate_manifest
    cur = crate_manifest.parent.parent
    while True:
        candidate = cur / "Cargo.toml"
        if candidate.is_file():
            data = tomllib.loads(candidate.read_text(encoding="utf-8"))
            if isinstance(data.get("workspace"), dict):
                workspace_manifest = candidate
                break
        if cur == resolved_root or cur.parent == cur:
            break
        cur = cur.parent

    return (workspace_manifest, package_name, lib_name)


def _build_crate_metadata_for_doctests(
    manifest_path: pathlib.Path,
    package_names: List[str],
    target_dir: pathlib.Path,
) -> Tuple[Dict[str, pathlib.Path], Dict[str, Dict[str, pathlib.Path]], List[pathlib.Path], Optional[str]]:
    """Run `cargo check --lib --all-features` into `target_dir` and resolve direct non-build
    dependency extern artifacts via `cargo metadata --format-version 1`.

    Returns `({lib_name: artifact}, {pkg_name: {dep_crate_name: artifact}}, dep_dirs, err)`.
    """
    has_lockfile = (manifest_path.parent / "Cargo.lock").is_file()
    unique_pkgs = sorted(set(package_names))
    cmd = ["cargo", "check"]
    if has_lockfile:
        cmd.append("--locked")
    cmd.extend(
        [
            "--manifest-path",
            str(manifest_path),
            "--lib",
            "--all-features",
            "--message-format=json",
            "--target-dir",
            str(target_dir),
        ]
    )
    for pkg in unique_pkgs:
        cmd.extend(["-p", pkg])

    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return {}, {}, [], "cargo check timed out after 300s"

    if comp.returncode != 0:
        detail = first_diagnostic_line(comp.stderr or comp.stdout)
        return {}, {}, [], detail

    artifacts: Dict[str, pathlib.Path] = {}
    pkg_id_to_artifact: Dict[str, pathlib.Path] = {}
    dep_dirs: Set[pathlib.Path] = set()
    default_deps = target_dir / "debug" / "deps"
    if default_deps.is_dir():
        dep_dirs.add(default_deps)

    for line in comp.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        filenames = msg.get("filenames") or []
        for fname in filenames:
            parent = pathlib.Path(fname).parent
            if parent.is_dir():
                dep_dirs.add(parent)
        target = msg.get("target") or {}
        kinds = target.get("kind") or []
        if not any(k in ("lib", "rlib", "proc-macro") for k in kinds):
            continue
        chosen_artifact: Optional[pathlib.Path] = None
        if "proc-macro" in kinds:
            for fname in filenames:
                if fname.endswith((".so", ".dylib", ".dll")):
                    chosen_artifact = pathlib.Path(fname)
                    break
            if chosen_artifact is None and filenames:
                chosen_artifact = pathlib.Path(filenames[0])
        else:
            for fname in filenames:
                if fname.endswith((".rmeta", ".rlib")):
                    chosen_artifact = pathlib.Path(fname)
                    break
        if chosen_artifact is None:
            continue
        pkg_id = msg.get("package_id")
        if isinstance(pkg_id, str):
            pkg_id_to_artifact[pkg_id] = chosen_artifact
        name = target.get("name")
        if isinstance(name, str):
            lib_key = name.replace("-", "_")
            artifacts[lib_key] = chosen_artifact

    direct_dep_externs: Dict[str, Dict[str, pathlib.Path]] = {}
    meta_cmd = ["cargo", "metadata", "--format-version", "1", "--manifest-path", str(manifest_path)]
    if has_lockfile:
        meta_cmd.append("--locked")
    try:
        meta_comp = subprocess.run(meta_cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        meta_comp = None

    if meta_comp is not None and meta_comp.returncode == 0:
        try:
            metadata = json.loads(meta_comp.stdout)
        except json.JSONDecodeError:
            metadata = {}
        workspace_member_ids = set(metadata.get("workspace_members") or [])
        pkg_name_to_id: Dict[str, str] = {}
        for pkg in metadata.get("packages") or []:
            p_name = pkg.get("name")
            p_id = pkg.get("id")
            if isinstance(p_name, str) and isinstance(p_id, str):
                if p_id in workspace_member_ids or p_name not in pkg_name_to_id:
                    pkg_name_to_id[p_name] = p_id
        resolve_nodes = (metadata.get("resolve") or {}).get("nodes") or []
        node_by_id = {
            node["id"]: node
            for node in resolve_nodes
            if isinstance(node, dict) and isinstance(node.get("id"), str)
        }
        for pkg_name in unique_pkgs:
            pkg_id = pkg_name_to_id.get(pkg_name)
            if not pkg_id:
                continue
            node = node_by_id.get(pkg_id)
            if not node:
                continue
            dep_map: Dict[str, pathlib.Path] = {}
            for dep in node.get("deps") or []:
                dep_kinds = dep.get("dep_kinds") or []
                if dep_kinds and all(dk.get("kind") == "build" for dk in dep_kinds):
                    continue
                dep_crate_name = dep.get("name")
                dep_pkg_id = dep.get("pkg")
                if not isinstance(dep_crate_name, str) or not isinstance(dep_pkg_id, str):
                    continue
                dep_artifact = pkg_id_to_artifact.get(dep_pkg_id)
                if dep_artifact is not None:
                    dep_map.setdefault(dep_crate_name, dep_artifact)
            direct_dep_externs[pkg_name] = dep_map

    return artifacts, direct_dep_externs, sorted(dep_dirs), None


def verify_compile_fail_doctests(
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Verify `compile_fail,E....` doctests in `examples/` and `exercises/` with `rustc --edition 2024`."""
    doctests: List[CompileFailDoctest] = []
    for root_name in ("examples", "exercises"):
        code_root = repo_root / root_name
        if not code_root.is_dir():
            continue
        for rs_file in sorted(code_root.rglob("*.rs")):
            rel = rs_file.relative_to(repo_root)
            if any(part in ("target", ".git", "drills") for part in rel.parts):
                continue
            text = rs_file.read_text(encoding="utf-8")
            doctests.extend(extract_compile_fail_doctests(rs_file, text))

    if not doctests:
        return

    coded_doctests: List[CompileFailDoctest] = []
    for dt in doctests:
        rel = dt.file_path.relative_to(repo_root).as_posix()
        if not dt.expected_codes:
            if dt.allow_uncoded:
                if verbose:
                    print(f"  [OK uncoded compile_fail doctest] {rel}:{dt.line_no}")
            else:
                errors.append(
                    f"{rel}:{dt.line_no}: bare `compile_fail` doctest without pinned E#### error code; "
                    "pin the expected error code (e.g. ```compile_fail,E0277) or annotate an intentionally "
                    "uncoded diagnostic with `/// verify: uncoded-compile-fail` (or `//! verify: uncoded-compile-fail`) "
                    "immediately above the fence"
                )
            continue
        coded_doctests.append(dt)

    if not coded_doctests:
        return

    grouped: Dict[Optional[pathlib.Path], List[Tuple[CompileFailDoctest, Optional[Tuple[str, str]]]]] = {}
    for dt in coded_doctests:
        owner = _find_owning_crate_and_workspace(dt.file_path, repo_root)
        if owner is None:
            grouped.setdefault(None, []).append((dt, None))
        else:
            manifest_path, pkg_name, lib_name = owner
            grouped.setdefault(manifest_path, []).append((dt, (pkg_name, lib_name)))

    for ws_idx, (manifest_path, items) in enumerate(
        sorted(grouped.items(), key=lambda kv: "" if kv[0] is None else str(kv[0]))
    ):
        artifacts: Dict[str, pathlib.Path] = {}
        direct_dep_externs: Dict[str, Dict[str, pathlib.Path]] = {}
        dep_dirs: List[pathlib.Path] = []
        if manifest_path is not None:
            target_dir = tmp_dir / f"doctest_target_{ws_idx}"
            pkg_names = [owner[0] for _, owner in items if owner is not None]
            artifacts, direct_dep_externs, dep_dirs, build_err = _build_crate_metadata_for_doctests(
                manifest_path, pkg_names, target_dir
            )
            if build_err is not None:
                rel_manifest = manifest_path.relative_to(repo_root).as_posix()
                errors.append(
                    f"{rel_manifest}: failed to build library metadata for compile_fail doctests "
                    f"({build_err})"
                )
                continue

        def _run_doctest(
            task: Tuple[int, Tuple[CompileFailDoctest, Optional[Tuple[str, str]]]],
        ) -> Tuple[int, List[str], Optional[str]]:
            item_idx, (dt, owner) = task
            rel = dt.file_path.relative_to(repo_root).as_posix()
            local_errors: List[str] = []
            src_path = tmp_dir / f"doctest_check_{ws_idx}_{item_idx}.rs"
            out_path = tmp_dir / f"doctest_check_{ws_idx}_{item_idx}.rmeta"
            src_path.write_text(prepare_doctest_source(dt.body), encoding="utf-8")
            cmd = [
                "rustc",
                "--edition",
                REQUIRED_WORKSPACE_EDITION,
                "--emit=metadata",
                "--crate-type=bin",
                str(src_path),
                "-o",
                str(out_path),
            ]
            if owner is not None:
                pkg_name, lib_name = owner
                artifact = artifacts.get(lib_name)
                if artifact is None:
                    local_errors.append(
                        f"{rel}:{dt.line_no}: could not locate compiled library metadata for "
                        f"crate '{lib_name}'"
                    )
                    return 0, local_errors, None
                cmd.extend(["--extern", f"{lib_name}={artifact}"])
                for dep_name, dep_artifact in sorted(direct_dep_externs.get(pkg_name, {}).items()):
                    if dep_name == lib_name:
                        continue
                    cmd.extend(["--extern", f"{dep_name}={dep_artifact}"])
                for dep_dir in dep_dirs:
                    cmd.extend(["-L", f"dependency={dep_dir}"])

            try:
                comp = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            except subprocess.TimeoutExpired:
                local_errors.append(
                    f"{rel}:{dt.line_no}: rustc timed out after 30s while verifying compile_fail doctest"
                )
                return 0, local_errors, None

            if comp.returncode == 0:
                local_errors.append(
                    f"{rel}:{dt.line_no}: compile_fail doctest declaring "
                    f"{','.join(dt.expected_codes)} unexpectedly compiled cleanly"
                )
                return 0, local_errors, None

            emitted = sorted(set(RUSTC_EMITTED_ERROR_CODE_RE.findall(comp.stderr)))
            emitted_set = set(emitted)
            failed = False
            for expected_code in dt.expected_codes:
                if expected_code not in emitted_set:
                    observed = ", ".join(emitted) if emitted else "uncoded diagnostic"
                    local_errors.append(
                        f"{rel}:{dt.line_no}: compile_fail doctest declares {expected_code}, but "
                        f"rustc --edition {REQUIRED_WORKSPACE_EDITION} emitted {observed} "
                        f"({first_diagnostic_line(comp.stderr)})"
                    )
                    failed = True

            if not failed:
                msg = f"  [OK compile_fail doctest] {rel}:{dt.line_no}" if verbose else None
                return 1, local_errors, msg
            return 0, local_errors, None

        workers = min(_rustc_worker_count(), len(items))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            for ok_inc, local_errors, verbose_msg in executor.map(_run_doctest, enumerate(items)):
                stats.compile_fail_doctests_ok += ok_inc
                errors.extend(local_errors)
                if verbose_msg is not None:
                    print(verbose_msg)


def setup_miri_crate(tmp_dir: pathlib.Path) -> pathlib.Path:
    crate_dir = tmp_dir / "miri_check"
    (crate_dir / "src").mkdir(parents=True, exist_ok=True)
    (crate_dir / "Cargo.toml").write_text(
        _miri_manifest_text(REQUIRED_WORKSPACE_EDITION),
        encoding="utf-8",
    )
    return crate_dir


_FORBIDDEN_BODY_COMPACT_RE = re.compile(r"\bbody_compact\b")
_FORBIDDEN_RAW_COMMENT_STRIPPER_RE = re.compile(
    r"\bfn\s+(strip_rust_comments|strip_comments|strip_line_comments|enum_decl_has_variants)\b"
)
_VERIFIER_AUDIT_CALL_RE = re.compile(r"\baudit_parsed_verifiers\b")
_DRILL_SUITE_GUARD_CALL_RE = re.compile(r"\.\s*(with_source_guard|with_parsed_guard)\s*\(")
_PARSED_SOURCE_PARSE_CALL_RE = re.compile(r"\bParsedSource\s*::\s*parse\w*\s*\(")
_GUARD_CALLBACK_IDENT_RE = re.compile(r"^\s*(?:self::)?([A-Za-z_]\w*)\s*$")


def verify_exercise_guard_anti_regression(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce semantic AST guardrails across `exercises/`:

    1. Forbid any reference to the removed `body_compact` text-scanning helper.
    2. Forbid raw comment strippers / hand-rolled string AST parsers (e.g. `strip_rust_comments`,
       `enum_decl_has_variants`) in exercise crates.
    3. Forbid direct `ParsedSource::parse*` calls inside `DrillSuite` guard callbacks across
       learner exercise crates (excluding `ex-guard-kit`), enforcing single-pass parsing via
       `with_parsed_guard` or `ex_guard_kit::contract_backed_source_guard`.
    4. Require `ex-guard-kit` to wire `audit_parsed_verifiers` into both `src/drills.rs`
       (DrillSuite runtime execution) and `tests/guard_kit_tests.rs` (workspace audit).
    """
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    for rs_path in sorted(exercises_dir.rglob("*.rs")):
        rel_parts = rs_path.relative_to(exercises_dir).parts
        if "target" in rel_parts or ".git" in rel_parts:
            continue
        rel = rs_path.relative_to(repo_root).as_posix()
        try:
            raw_text = rs_path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"{rel}: unable to read Rust file for guard anti-regression check: {exc}")
            continue

        masked = _mask_rust_strings_and_comments(raw_text)
        if _FORBIDDEN_BODY_COMPACT_RE.search(masked):
            errors.append(
                f"{rel}: forbidden `body_compact` text-scanning reference detected; "
                "use semantic `syn` AST predicates on `ex_guard_kit::FnBody` instead"
            )
        for m in _FORBIDDEN_RAW_COMMENT_STRIPPER_RE.finditer(masked):
            errors.append(
                f"{rel}: forbidden raw comment stripper or string-based parser `fn {m.group(1)}` detected; "
                "use `ex_guard_kit::ParsedSource` semantic AST queries instead"
            )

        if rel_parts and rel_parts[0] != "ex-guard-kit":
            fn_bodies_by_name: Optional[Dict[str, List[str]]] = None
            for gm in _DRILL_SUITE_GUARD_CALL_RE.finditer(masked):
                method_name = gm.group(1)
                open_paren_idx = gm.end() - 1
                close_end = _find_matching_paren_end(masked, open_paren_idx)
                if close_end is None:
                    continue
                arg_text = masked[open_paren_idx + 1 : close_end - 1]
                if _PARSED_SOURCE_PARSE_CALL_RE.search(arg_text):
                    errors.append(
                        f"{rel}: DrillSuite `.{method_name}(...)` callback calls "
                        "`ParsedSource::parse*` directly; use `.with_parsed_guard(|_, _, parsed| ...)` "
                        "or `ex_guard_kit::contract_backed_source_guard` for single-pass AST parsing"
                    )
                    continue
                ident_m = _GUARD_CALLBACK_IDENT_RE.match(arg_text)
                if ident_m:
                    cb_name = ident_m.group(1)
                    if fn_bodies_by_name is None:
                        fn_bodies_by_name = {}
                        for fn_name, body_start, body_end in _extract_fn_body_spans(masked):
                            fn_bodies_by_name.setdefault(fn_name, []).append(
                                masked[body_start:body_end]
                            )
                    if any(
                        _PARSED_SOURCE_PARSE_CALL_RE.search(body)
                        for body in fn_bodies_by_name.get(cb_name, ())
                    ):
                        errors.append(
                            f"{rel}: DrillSuite `.{method_name}({cb_name})` callback helper "
                            f"`fn {cb_name}` calls `ParsedSource::parse*` directly; use "
                            "`.with_parsed_guard(|_, _, parsed| ...)` or "
                            "`ex_guard_kit::contract_backed_source_guard` for single-pass AST parsing"
                        )

    guard_kit_dir = exercises_dir / "ex-guard-kit"
    if guard_kit_dir.is_dir():
        required_wiring_files = [
            (
                guard_kit_dir / "src" / "drills.rs",
                "DrillSuite must wire `audit_parsed_verifiers` from `verifier_audit`",
            ),
            (
                guard_kit_dir / "tests" / "guard_kit_tests.rs",
                "ex-guard-kit test suite must execute `audit_parsed_verifiers` workspace audit",
            ),
        ]
        for target_path, reason in required_wiring_files:
            rel = target_path.relative_to(repo_root).as_posix()
            if not target_path.is_file():
                errors.append(f"{rel}: missing required verifier_audit wiring file ({reason})")
                continue
            masked = _mask_rust_strings_and_comments(target_path.read_text(encoding="utf-8"))
            if not _VERIFIER_AUDIT_CALL_RE.search(masked):
                errors.append(f"{rel}: missing `verifier_audit` wiring ({reason})")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Rust code blocks, relative links, and len structure across the course."
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--miri",
        action="store_true",
        help="Run Miri (cargo +nightly miri) on self-contained positive unsafe blocks.",
    )
    parser.add_argument(
        "--miri-only",
        action="store_true",
        help="Skip standard rustc/link/structure checks and run only Miri checks.",
    )
    parser.add_argument(
        "--strict-source-urls",
        action="store_true",
        help="Require clickable https:// Markdown links in '**المصادر:**' across all level-* lessons.",
    )
    parser.add_argument(
        "--source-url-levels",
        default=DEFAULT_SOURCE_URL_LEVELS_STR,
        help=(
            "Comma-separated level prefixes or numbers to enforce clickable source URLs "
            "(default: level-01 through level-12)."
        ),
    )
    parser.add_argument(
        "--max-rust-block-lines",
        type=int,
        default=DEFAULT_MAX_RUST_BLOCK_LINES,
        help=(
            "Maximum allowed body lines per fenced Rust block in lessons "
            f"(default: {DEFAULT_MAX_RUST_BLOCK_LINES}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-consecutive-rust-lines",
        type=int,
        default=DEFAULT_MAX_CONSECUTIVE_RUST_LINES,
        help=(
            "Maximum allowed combined body lines across consecutive fenced Rust blocks "
            "in lessons separated by fewer than --min-interleaved-prose-lines substantive "
            f"prose lines (default: {DEFAULT_MAX_CONSECUTIVE_RUST_LINES}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--min-interleaved-prose-lines",
        type=int,
        default=DEFAULT_MIN_INTERLEAVED_PROSE_LINES,
        help=(
            "Minimum substantive non-empty prose lines required between adjacent fenced "
            "Rust blocks to reset a consecutive-block run "
            f"(default: {DEFAULT_MIN_INTERLEAVED_PROSE_LINES})."
        ),
    )
    parser.add_argument(
        "--max-readme-table-row-chars",
        type=int,
        default=DEFAULT_MAX_README_TABLE_ROW_CHARS,
        help=(
            "Maximum allowed characters per Markdown table row in README.md, examples/README.md, "
            "exercises/README.md, and examples|exercises/*/README.md "
            f"(default: {DEFAULT_MAX_README_TABLE_ROW_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-lesson-table-row-chars",
        type=int,
        default=DEFAULT_MAX_LESSON_TABLE_ROW_CHARS,
        help=(
            "Maximum allowed characters per Markdown table row in level-*/*.md lessons and "
            f"level-*/README.md files (default: {DEFAULT_MAX_LESSON_TABLE_ROW_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-lesson-bullet-chars",
        type=int,
        default=DEFAULT_MAX_LESSON_BULLET_CHARS,
        help=(
            "Maximum allowed characters per logical list item (including indented continuations "
            "and quoted bullets) in lessons and READMEs "
            f"(default: {DEFAULT_MAX_LESSON_BULLET_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-list-block-chars",
        type=int,
        default=DEFAULT_MAX_LIST_BLOCK_CHARS,
        help=(
            "Maximum allowed total characters in an uninterrupted list block in lessons and READMEs "
            f"(default: {DEFAULT_MAX_LIST_BLOCK_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-list-block-items",
        type=int,
        default=DEFAULT_MAX_LIST_BLOCK_ITEMS,
        help=(
            "Maximum allowed items in an uninterrupted list block in lessons and READMEs "
            f"(default: {DEFAULT_MAX_LIST_BLOCK_ITEMS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-lesson-prose-chars",
        type=int,
        default=DEFAULT_MAX_LESSON_PROSE_CHARS,
        help=(
            "Maximum allowed characters per logical prose paragraph in lessons and READMEs "
            f"(default: {DEFAULT_MAX_LESSON_PROSE_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-blockquote-line-chars",
        type=int,
        default=DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS,
        help=(
            "Maximum allowed characters per non-fenced blockquote prose line in lessons and READMEs "
            f"(default: {DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-blockquote-block-chars",
        type=int,
        default=DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS,
        help=(
            "Maximum allowed characters per contiguous blockquote block in lessons and READMEs "
            f"(default: {DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-closing-takeaway-chars",
        type=int,
        default=DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS,
        help=(
            "Maximum allowed characters per closing takeaway bullet between the final '---' "
            f"and '**المصادر:**' in level-*/*.md lessons (default: {DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--check-post-table-duplication",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Flag bullets within 4 lines below a Markdown table that duplicate preceding table "
            "rows (enabled by default; pass --no-check-post-table-duplication to disable)."
        ),
    )
    parser.add_argument(
        "--check-starter-fail",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Run starter crate tests in exercises/ and verify 0 passing tests with all starter "
            "tests failing (enabled by default; pass --no-check-starter-fail to disable)."
        ),
    )
    parser.add_argument(
        "--check-drill-stub-rejection",
        action="store_true",
        help=(
            "Copy exercises/ to a temp dir, replace every drills/*.rs with an empty stub, "
            "and assert `cargo test -p <crate> drills_compile_and_pass` fails for every crate."
        ),
    )
    parser.add_argument(
        "--skip-compile",
        action="store_true",
        help=(
            "Skip rustc compilation of Markdown blocks, drill compilation, starter-fail, and "
            "compile_fail doctests (useful with --check-drill-stub-rejection)."
        ),
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print per-block verification results.",
    )
    args = parser.parse_args(argv)

    repo_root = args.root.resolve()
    doc_files, lesson_files = collect_markdown_files(repo_root)
    policy_extra_files = collect_policy_extra_files(repo_root)

    if not lesson_files and not doc_files:
        print(f"ERROR: no README.md or level-*/*.md files found under {repo_root}", file=sys.stderr)
        return 1

    all_files: List[pathlib.Path] = [*doc_files, *lesson_files]
    lesson_set = set(lesson_files)
    source_url_levels = parse_source_url_levels(args.source_url_levels)

    stats = Stats(
        files_checked=len(all_files),
        policy_files_checked=len(all_files) + len(policy_extra_files),
    )
    errors: List[str] = []
    heading_cache: Dict[pathlib.Path, Set[str]] = {}
    exercise_symbol_cache: Dict[str, CrateSymbolIndex] = {}
    example_symbol_cache: Dict[str, CrateSymbolIndex] = {}
    run_standard = not args.miri_only
    run_miri = args.miri or args.miri_only
    crate_features_map = collect_crate_features_map(repo_root) if run_standard else {}
    ws_cargo_catalog = (
        collect_workspace_cargo_metadata(repo_root)
        if run_standard
        else WorkspaceCargoCatalog(by_name={}, by_workspace={}, manifest_to_workspace={})
    )

    with tempfile.TemporaryDirectory(prefix="verify_course_") as tmp:
        tmp_dir = pathlib.Path(tmp)
        miri_crate_dir = setup_miri_crate(tmp_dir) if run_miri else None
        pending_rust_blocks: List[CodeBlock] = []

        for md_file in all_files:
            text = md_file.read_text(encoding="utf-8")
            is_lesson = md_file in lesson_set

            if run_standard:
                verify_relative_links(
                    md_file,
                    text,
                    repo_root,
                    stats,
                    errors,
                    heading_cache=heading_cache,
                )
                verify_course_exclusions(md_file, text, repo_root, errors)
                verify_scientific_claims(
                    md_file,
                    text,
                    repo_root,
                    errors,
                )
                verify_standalone_framing(md_file, text, repo_root, errors)
                verify_toolchain_policy_prose(md_file, text, repo_root, errors)
                verify_markdown_bold_delimiters(md_file, text, repo_root, errors)
                verify_heading_table_spacing(md_file, text, repo_root, errors)
                verify_root_manifest_paths(md_file, text, repo_root, errors)
                verify_workspace_cargo_commands(
                    md_file, text, repo_root, ws_cargo_catalog, errors
                )
                verify_all_features_flag_usage(
                    md_file, text, repo_root, crate_features_map, errors
                )
                verify_lesson_bullet_length(
                    md_file,
                    text,
                    repo_root,
                    errors,
                    max_chars=args.max_lesson_bullet_chars,
                )
                verify_list_block_limits(
                    md_file,
                    text,
                    repo_root,
                    errors,
                    max_chars=args.max_list_block_chars,
                    max_items=args.max_list_block_items,
                )
                verify_lesson_prose_length(
                    md_file,
                    text,
                    repo_root,
                    errors,
                    max_chars=args.max_lesson_prose_chars,
                )
                verify_blockquote_length(
                    md_file,
                    text,
                    repo_root,
                    errors,
                    max_line_chars=args.max_blockquote_line_chars,
                    max_bullet_chars=args.max_lesson_bullet_chars,
                    max_block_chars=args.max_blockquote_block_chars,
                )
                if is_lesson:
                    verify_lesson_readme_backlink(md_file, text, repo_root, errors)
                    verify_len_structure(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        strict_source_urls=args.strict_source_urls,
                        source_url_levels=source_url_levels,
                    )
                    verify_companion_crate_links(md_file, text, repo_root, errors)
                    verify_starter_lab_symbol_parity(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        crate_symbols_cache=exercise_symbol_cache,
                    )
                    verify_example_link_symbol_parity(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        example_symbols_cache=example_symbol_cache,
                        exercise_symbols_cache=exercise_symbol_cache,
                    )
                    verify_lesson_table_row_length(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        max_chars=args.max_lesson_table_row_chars,
                    )
                    verify_closing_takeaway_length(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        max_chars=args.max_closing_takeaway_chars,
                    )
                    verify_post_table_duplication(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        enabled=args.check_post_table_duplication,
                    )
                else:
                    verify_readme_table_row_length(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        max_chars=args.max_readme_table_row_chars,
                    )
                    verify_lesson_table_row_length(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        max_chars=args.max_lesson_table_row_chars,
                    )

            all_blocks = extract_fenced_blocks(md_file, text, errors=errors, repo_root=repo_root)
            rust_blocks: List[CodeBlock] = []
            for block in all_blocks:
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                rust_blocks.append(block)
                if run_standard:
                    if not args.skip_compile:
                        pending_rust_blocks.append(block)
                    else:
                        rel_block = block.file_path.relative_to(repo_root)
                        block_loc = f"{rel_block}:{block.line_no}"
                        disallowed_editions = find_disallowed_block_editions(block)
                        if disallowed_editions:
                            errors.append(
                                f"{block_loc}: disallowed legacy Rust edition fence tag(s) "
                                f"{disallowed_editions}; only Rust {REQUIRED_WORKSPACE_EDITION} is supported"
                            )
                        redundant_editions = find_redundant_block_editions(block)
                        if redundant_editions:
                            errors.append(
                                f"{block_loc}: redundant Rust edition fence tag(s) "
                                f"{redundant_editions}; use plain ```rust fences because "
                                f"Rust {REQUIRED_WORKSPACE_EDITION} is the sole course edition"
                            )
                    if is_lesson:
                        verify_rust_block_length(
                            block,
                            repo_root,
                            errors,
                            max_lines=args.max_rust_block_lines,
                        )
                        verify_typestate_compliance(block, repo_root, errors)
                        verify_security_drift_guardrails(block, repo_root, errors)
                if run_miri and miri_crate_dir is not None:
                    verify_miri_block(block, repo_root, miri_crate_dir, stats, errors, args.verbose)

            if run_standard and is_lesson:
                verify_lesson_code_block_governance(
                    md_file,
                    text,
                    rust_blocks,
                    repo_root,
                    errors,
                )
                verify_duplicate_ct_eq_definitions(
                    md_file,
                    rust_blocks,
                    repo_root,
                    errors,
                )
                verify_adjacent_fenced_blocks(
                    md_file,
                    text,
                    all_blocks,
                    repo_root,
                    errors,
                )
                verify_consecutive_rust_block_walls(
                    md_file,
                    text,
                    rust_blocks,
                    repo_root,
                    errors,
                    max_lines=args.max_consecutive_rust_lines,
                    min_prose_lines=args.min_interleaved_prose_lines,
                )

        if run_standard:
            if not args.skip_compile and pending_rust_blocks:
                def _run_rust_block(task: Tuple[int, CodeBlock]) -> Tuple[Stats, List[str]]:
                    idx, block = task
                    block_tmp = tmp_dir / f"snippet_{idx}"
                    block_tmp.mkdir(parents=True, exist_ok=True)
                    local_stats = Stats()
                    local_errors: List[str] = []
                    verify_rust_block(
                        block, repo_root, block_tmp, local_stats, local_errors, args.verbose
                    )
                    return local_stats, local_errors

                workers = min(_rustc_worker_count(), len(pending_rust_blocks))
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                    for local_stats, local_errors in executor.map(
                        _run_rust_block, enumerate(pending_rust_blocks)
                    ):
                        stats.merge(local_stats)
                        errors.extend(local_errors)

            for extra_file in policy_extra_files:
                extra_text = extra_file.read_text(encoding="utf-8")
                verify_course_exclusions(extra_file, extra_text, repo_root, errors)
                if extra_file.suffix == ".rs":
                    verify_rust_file_typestate_compliance(
                        extra_file, extra_text, repo_root, errors
                    )
                    verify_rust_file_security_drift_guardrails(
                        extra_file, extra_text, repo_root, errors
                    )
                    verify_json_redaction_validity(
                        extra_file,
                        extra_text,
                        repo_root,
                        errors,
                    )
            verify_level1_redaction_hardening(repo_root, errors)
            verify_lesson_challenge_self_spoilers(repo_root, errors)
            if (repo_root / "exercises").is_dir():
                verify_exercise_security_parity(repo_root, errors)
                verify_exercise_guard_anti_regression(repo_root, errors)
                verify_lesson_exercise_anti_spoilers(repo_root, errors)
                verify_cross_level_drill_anti_spoilers(repo_root, errors)
                verify_drill_harness_guard_coverage(repo_root, errors)
                verify_drill_comment_spoilers(repo_root, errors)
                verify_exercise_typestate_compile_fail_coverage(repo_root, errors)
                verify_no_exercise_test_fallback_engines(repo_root, errors)
                verify_embedded_drill_solutions_and_l05_anti_spoilers(
                    repo_root, errors, tmp_dir=tmp_dir, skip_compile=args.skip_compile
                )
                verify_level08_abi_and_anti_spoilers(repo_root, errors)
                verify_level09_structural_anti_spoilers(repo_root, errors)
                verify_lesson_prose_symbol_drift(repo_root, errors)
                if not args.skip_compile:
                    verify_exercise_drills(
                        repo_root, tmp_dir, stats, errors, verbose=args.verbose
                    )
                    if args.check_starter_fail:
                        verify_starter_tests_fail(repo_root, stats, errors, verbose=args.verbose)
                if args.check_drill_stub_rejection:
                    verify_drill_stub_rejection(repo_root, errors, verbose=args.verbose)
            if not args.skip_compile:
                verify_compile_fail_doctests(
                    repo_root, tmp_dir, stats, errors, verbose=args.verbose
                )
            verify_index_and_manifest_parity(repo_root, errors)
            verify_bibliography_parity(repo_root, errors)
            verify_exercise_test_counts(repo_root, errors)
            verify_exercise_readme_inventory(repo_root, errors)
            verify_exercise_readme_symbol_parity(
                repo_root,
                errors,
                crate_symbols_cache=exercise_symbol_cache,
            )
            verify_examples_readme_symbol_parity(
                repo_root,
                errors,
                example_symbols_cache=example_symbol_cache,
            )
            verify_workspace_primitive_coverage(repo_root, errors)
            verify_authority_primitives_boundaries(repo_root, errors)
            verify_canonical_auth_ownership(repo_root, errors)
            verify_canonical_transport_hsm_ownership(repo_root, errors)
            verify_exercise_zero_dependency_claims(repo_root, errors)
            verify_workspace_manifest_hygiene(repo_root, errors)
            verify_unsafe_code_governance(repo_root, errors)
            verify_verifier_sealing_and_secret_derives(repo_root, errors)
            verify_no_duplicate_compile_fail_blocks(
                repo_root, errors, lesson_files=lesson_files
            )
            verify_no_near_duplicate_positive_blocks(
                repo_root, errors, lesson_files=lesson_files
            )
            verify_no_option_unwrap_or_default_in_typestate_builders(repo_root, errors)
            verify_examples_target_feature_safety(repo_root, errors)
            verify_single_global_alloc_harness(repo_root, errors)
            verify_token_issuer_secret_string_returns(repo_root, errors)
            verify_ttl_store_consumer_hygiene(repo_root, errors)
            verify_invariant_secret_zeroize_guard(repo_root, errors)
            verify_ci_example_parity(repo_root, errors)
            verify_ci_exercise_loom_parity(repo_root, errors)
            verify_ci_shared_crate_parity(repo_root, errors)
            verify_workflow_policy(repo_root, errors)

    print("=== Course Verification Summary ===")
    print(f"Files scanned     : {stats.files_checked} ({len(lesson_files)} lessons)")
    if run_standard:
        print(
            f"Policy scanned    : {stats.policy_files_checked} files "
            "(Markdown + مصادر.txt + Cargo.toml + .rs + .sh + workflows)"
        )
        print(f"Positive blocks   : {stats.positive_ok} passed")
        print(f"Test blocks       : {stats.test_ok} passed")
        print(f"no_std lib blocks : {stats.nostd_lib_ok} passed")
        print(f"Near-miss blocks  : {stats.nearmiss_ok} failed as expected")
        print(f"Skipped blocks    : {stats.skipped} (external/tool/nightly/bare-metal)")
        print(f"Relative links    : {stats.links_checked} verified")
        print(f"Exercise drills   : {stats.drills_ok} verified")
        print(f"Doctest codes     : {stats.compile_fail_doctests_ok} verified")
        if (
            args.check_starter_fail
            and not args.skip_compile
            and (repo_root / "exercises" / "Cargo.toml").is_file()
        ):
            print(f"Starter tests     : 0 passed, {stats.starter_tests_failed} failed as expected")
            if stats.starter_loom_tests_failed > 0:
                print(
                    f"Loom starter tests: 0 passed, {stats.starter_loom_tests_failed} "
                    "failed as expected"
                )
    if run_miri:
        print(f"Miri unsafe blocks: {stats.miri_ok} passed ({stats.miri_skipped} skipped)")

    if errors:
        print(f"\nFAILED with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("PASSED: all course checks succeeded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
