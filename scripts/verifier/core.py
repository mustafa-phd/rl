"""Core constants, dataclasses, Rust 2024 lexer, and shared helpers for scripts/verifier/."""

from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import dataclasses
import difflib
import functools
import hashlib
import json
import os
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
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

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
from verifier.snapshot import (  # noqa: E402
    RepoSnapshot,
    get_active_snapshot,
    snapshot_iter_manifests,
    snapshot_iter_rs_files,
    snapshot_iter_sh_files,
    snapshot_read_text,
    use_snapshot,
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
        # Holds the audited `volatile_zeroize` and `FixedStr`/`FixedAscii` `from_utf8_unchecked` boundary.
        "examples/stack-buf-primitives",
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



_BLOCK_FN_MAIN_RE = re.compile(r"\bfn\s+main\s*\(")
_BLOCK_CRATE_ATTR_RE = re.compile(r"^\s*#!\[")


def prepare_rust_block_source(
    body: str,
    compile_mode: str = "bin",
    info_tokens: Sequence[str] = (),
) -> str:
    """Wrap a short Rust lesson snippet in `fn main() { ... }` when needed (like `rustdoc`).

    Skips wrapping when:
      - `compile_mode` is not `'bin'` (e.g. `'test'` or `'nostd_lib'`),
      - the fence info includes `'lib'` or `'ignore'`, or
      - the snippet already defines `fn main(` (outside comments/strings).

    Crate-level inner attributes (`#![...]`, including multi-line attributes) are kept
    outside `fn main()` at the top of the generated crate root, while `const`, `static`,
    `use`, `let`, expressions, and statements compile cleanly inside `fn main()`.
    """
    if compile_mode != "bin":
        return body
    lowered_tokens = {tok.lower() for tok in info_tokens}
    if "lib" in lowered_tokens or "ignore" in lowered_tokens:
        return body

    masked = _mask_rust_strings_and_comments(body)
    if _BLOCK_FN_MAIN_RE.search(masked):
        return body

    raw_lines = body.splitlines()
    masked_lines = masked.splitlines()
    crate_attrs: List[str] = []
    body_lines: List[str] = []
    in_crate_attr = False
    bracket_depth = 0

    for idx, raw_line in enumerate(raw_lines):
        masked_line = masked_lines[idx] if idx < len(masked_lines) else ""
        if in_crate_attr:
            crate_attrs.append(raw_line)
            bracket_depth += masked_line.count("[") - masked_line.count("]")
            if bracket_depth <= 0:
                in_crate_attr = False
                bracket_depth = 0
        elif _BLOCK_CRATE_ATTR_RE.match(masked_line):
            crate_attrs.append(raw_line)
            bracket_depth = masked_line.count("[") - masked_line.count("]")
            if bracket_depth > 0:
                in_crate_attr = True
        else:
            body_lines.append(raw_line)

    parts: List[str] = []
    if crate_attrs:
        parts.extend(crate_attrs)
    parts.append("fn main() {")
    parts.extend(body_lines)
    parts.append("}")
    return "\n".join(parts) + "\n"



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



def _extract_brace_body(code: str, open_brace_idx: int) -> Optional[str]:
    """Return the substring inside balanced `{ ... }` starting at `open_brace_idx`."""
    close_idx = _find_matching_brace(code, open_brace_idx)
    if close_idx is None:
        return None
    return code[open_brace_idx + 1 : close_idx]



def _crate_package_name(crate_dir: pathlib.Path) -> str:
    """Return `[package] name` from `crate_dir/Cargo.toml`, falling back to `crate_dir.name`."""
    manifest = crate_dir / "Cargo.toml"
    if manifest.is_file():
        text = snapshot_read_text(manifest)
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
    text = snapshot_read_text(manifest_path)
    ws_section = re.search(r"(?ms)^\[workspace\]\s*(.*?)(?:^\[|\Z)", text)
    if not ws_section:
        return None
    members_m = re.search(r"(?s)\bmembers\s*=\s*\[(.*?)\]", ws_section.group(1))
    if not members_m:
        return None
    body = re.sub(r"#[^\n]*", "", members_m.group(1))
    return re.findall(r'"([^"]+)"', body)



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



def _mask_rust_strings_and_comments(code: str) -> str:
    """Replace Rust comments, string literals, and char literals with spaces (preserving newlines)."""
    return _scan_rust2024_source(code).masked_code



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


def collect_markdown_files(repo_root: pathlib.Path) -> Tuple[List[pathlib.Path], List[pathlib.Path]]:
    snap = get_active_snapshot(repo_root)
    if snap is not None:
        return list(snap.doc_files), list(snap.lesson_files)
    snap = RepoSnapshot.build(repo_root)
    return list(snap.doc_files), list(snap.lesson_files)


def collect_policy_extra_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    snap = get_active_snapshot(repo_root)
    if snap is not None:
        return list(snap.policy_extra_files)
    snap = RepoSnapshot.build(repo_root)
    return list(snap.policy_extra_files)


__all__ = [
    "ACTIVE_NO_STD_RE",
    "ADDITIVE_AFTER_COUNT_RE",
    "ADDITIVE_CLAUSE_LINE_RE",
    "ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS",
    "ALLOWED_UNSAFE_CRATES",
    "ALLOWED_UNSAFE_OP_LINT_LEVELS",
    "ALL_MILESTONE_COVERAGE_RE",
    "ANTI_SPOILER_EXERCISE_DIR_RE",
    "ANTI_SPOILER_LEVEL_DIR_RE",
    "ARABIC_EXERCISE_COUNT_RE",
    "BARE_BLACK_BOX_CALL_RE",
    "BLOCKQUOTE_PREFIX_RE",
    "CANONICAL_PORT_REJECTION_VECTORS",
    "CARGO_PACKAGE_ARG_RE",
    "CARGO_TOML_PACKAGE_NAME_RE",
    "CHECKED_ARITH_OPTION_ORD_RE",
    "CONDITIONAL_SELECT_CALL_RE",
    "COURSE_FORBIDDEN_GAMEDEV_RE",
    "COURSE_FORBIDDEN_GUI_RE",
    "COURSE_FORBIDDEN_MACOS_XNU_RE",
    "COURSE_FORBIDDEN_ROADMAP_FRAMING_RE",
    "COURSE_FORBIDDEN_RUSQLITE_RE",
    "COURSE_FORBIDDEN_WASM_RE",
    "COURSE_FORBIDDEN_WINDOWS_INTERNALS_RE",
    "CT_EQ_HELPER_NAME_RE",
    "CT_SELECT_SWAP_HELPER_NAME_RE",
    "CodeBlock",
    "CompileFailDoctest",
    "DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS",
    "DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS",
    "DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS",
    "DEFAULT_MAX_CONSECUTIVE_RUST_LINES",
    "DEFAULT_MAX_LESSON_BULLET_CHARS",
    "DEFAULT_MAX_LESSON_PROSE_CHARS",
    "DEFAULT_MAX_LESSON_TABLE_ROW_CHARS",
    "DEFAULT_MAX_LIST_BLOCK_CHARS",
    "DEFAULT_MAX_LIST_BLOCK_ITEMS",
    "DEFAULT_MAX_README_TABLE_ROW_CHARS",
    "DEFAULT_MAX_RUST_BLOCK_LINES",
    "DEFAULT_MAX_UNLINKED_SOURCE_CHARS",
    "DEFAULT_MIN_INTERLEAVED_PROSE_LINES",
    "DEFAULT_POST_TABLE_HIGH_MIN_SHARED_TOKENS",
    "DEFAULT_POST_TABLE_HIGH_OVERLAP_THRESHOLD",
    "DEFAULT_POST_TABLE_LOOKAHEAD_LINES",
    "DEFAULT_POST_TABLE_MIN_SHARED_TOKENS",
    "DEFAULT_POST_TABLE_OVERLAP_THRESHOLD",
    "DEFAULT_SOURCE_URL_LEVELS",
    "DEFAULT_SOURCE_URL_LEVELS_STR",
    "DISALLOWED_BLOCK_EDITIONS",
    "DOCTEST_CRATE_ATTR_RE",
    "DOCTEST_FN_MAIN_RE",
    "EX05_ALG_NONE_WHITESPACE_VECTORS",
    "EX05_JWKS_COOLDOWN_VECTORS",
    "EX05_OIDC_AZP_TEMPORAL_VECTORS",
    "EX05_PUB_MOD_RE",
    "EX09_TOKEN_LIFETIME_VECTORS",
    "EX10_NOSTD_PARITY_VECTORS",
    "EX11_HARDENING_PARITY_VECTORS",
    "EXPECT_ERROR_COMMENT_RE",
    "EXPECT_ERROR_FENCE_RE",
    "EXTERNAL_CODE_PATTERNS",
    "EXTERNAL_HEADER_SERDE_RE",
    "EX_CRATE_LEVEL_RE",
    "EX_CRATE_NAME_RE",
    "FORBID_UNSAFE_CODE_RE",
    "GENERIC_STRUCT_DECL_RE",
    "GRAPHQL_RECURSIVE_DFS_RE",
    "GRAPHQL_VALIDATE_FRAGMENT_GRAPH_RE",
    "HINT_BLACK_BOX_CALL_RE",
    "HTML_DETAILS_SUMMARY_RE",
    "HTML_WRAPPER_LINE_RE",
    "HTTPS_MARKDOWN_LINK_RE",
    "IMPORTED_BLACK_BOX_RE",
    "IMPORTED_HINT_MOD_RE",
    "IMPORTED_SUBTLE_CT_EQ_RE",
    "IMPORTED_SUBTLE_SELECT_RE",
    "INLINE_ASM_RE",
    "INLINE_CODE_RE",
    "IN_FILE_CT_DELEGATION_RE",
    "JWT_AUD_STRING_RE",
    "JWT_CASE_SENSITIVE_TYP_RE",
    "JWT_CLAIMS_FIELD_RE",
    "JWT_CLAIMS_STRUCT_RE",
    "JWT_LEEWAY_ASSIGN_RE",
    "JWT_LIFETIME_BOUND_GUARD_RE",
    "JWT_NBF_EXP_WINDOW_GUARD_RE",
    "JWT_TIMESTAMP_USIZE_RE",
    "JWT_VALIDATE_NBF_RE",
    "JWT_VALIDATION_NEW_RE",
    "LABELED_SUMMARY_HEADING_RE",
    "LEVEL_CD_INSTRUCTION_RE",
    "LEVEL_DIR_NUM_RE",
    "LINK_RE",
    "MARKDOWN_HEADING_RE",
    "MARKDOWN_HR_RE",
    "MARKDOWN_LINK_TARGET_SUB_RE",
    "MARKDOWN_LIST_ITEM_RE",
    "MARKDOWN_TABLE_SEP_RE",
    "MAX_CLOSING_TAKEAWAYS",
    "MAX_JWT_LEEWAY_SECS",
    "METHOD_CT_EQ_CALL_RE",
    "MIN_CLOSING_TAKEAWAYS",
    "MIN_LEVEL12_DOCKER_RUST_VERSION",
    "MOD_DECL_RE",
    "OPENING_META_ANNOUNCEMENT_RE",
    "OVERLAP_STOPWORDS",
    "OVERLAP_TOKEN_RE",
    "PARENT_EXAMPLES_SCRIPT_RE",
    "PASETORS_IMPLICIT_ASSERTION_RE",
    "PHANTOM_DATA_START_RE",
    "PUB_FIELD_RE",
    "PUB_UNIT_STRUCT_DECL_RE",
    "README_OUT_OF_SCOPE_DISCLAIMER_RE",
    "README_TABLE_ROW_GUARDRAIL_PATHS",
    "REDUNDANT_BLOCK_EDITIONS",
    "REQUIRED_LEN_PATTERNS",
    "REQUIRED_WORKSPACE_EDITION",
    "REQUIRED_WORKSPACE_RESOLVER",
    "REQUIRED_WORKSPACE_RUST_VERSION",
    "RETENTION_LEEWAY_FN_RE",
    "REVOCATION_STORE_TRAIT_RE",
    "ROOT_MANIFEST_PARENT_RE",
    "RUNTIME_MARKER_RE",
    "RUSTC_EMITTED_ERROR_CODE_RE",
    "RUSTC_ERROR_CODE_RE",
    "RUST_BOOKWORM_IMAGE_RE",
    "RUST_DOCKER_IMAGE_OVERRIDE_RE",
    "RustCommentSpan",
    "RustLexResult",
    "SAFETY_COMMENT_RE",
    "SEALED_IMPL_FOR_RE",
    "SEALED_MOD_TRAIT_DECL_RE",
    "SECURITY_DRIFT_LINT_ALLOW_FILE_RE",
    "SECURITY_DRIFT_LINT_ALLOW_RE",
    "SERDE_DERIVE_RE",
    "SIMPLE_STRUCT_DECL_RE",
    "SKIP_COMMENT_PREFIXES",
    "SOURCE_BOILERPLATE_RE",
    "STD_HINT_BLACK_BOX_CALL_RE",
    "SUBTLE_CONDITIONAL_SELECT_RE",
    "SUBTLE_CT_EQ_RE",
    "Stats",
    "TEST_ATTR_LINE_RE",
    "TEST_ATTR_NAME_RE",
    "TOOLCHAIN_MSRV_FALLBACK_RE",
    "TOOLCHAIN_POLICY_PROSE_RULES",
    "TOOLCHAIN_RESOLVER2_BASELINE_RE",
    "TOOLCHAIN_STALE_RUSTC_PIN_RE",
    "TYPESTATE_LINT_ALLOW_FILE_RE",
    "TYPESTATE_LINT_ALLOW_RE",
    "UNCODED_COMPILE_FAIL_MARKER_RE",
    "UNIMPLEMENTED_STUB_RE",
    "UNQUALIFIED_SEALED_IMPL_FOR_RE",
    "UNSAFE_BLOCK_RE",
    "UNSAFE_CODE_RE",
    "WEBHOOK_MAC_CALL_RE",
    "WEBHOOK_MAC_UPDATE_CALL_RE",
    "WEBHOOK_NONCE_IDENT_RE",
    "WEBHOOK_NONCE_PARAM_RE",
    "ZEROIZE_REQUIRED_CRYPTO_CRATES",
    "ZERO_DEPENDENCY_CLAIM_RE",
    "ZERO_DEP_DEFAULT_SCOPE_RE",
    "ZERO_DEP_RUNTIME_SCOPE_RE",
    "ZST_STRUCT_DECL_RE",
    "_BLOCK_COMMENT_TOKEN_RE",
    "_BRACE_SCAN_RE",
    "_FENCE_OPEN_RE",
    "_FN_DECL_RE",
    "_FN_QUALIFIER_WORDS",
    "_FN_SIG_SCAN_RE",
    "_NORMAL_STR_BODY_RE",
    "_RUST_LEX_IN_ATTR_RE",
    "_RUST_LEX_OUTER_RE",
    "_WAVE2_STATE_BOUND_RE",
    "_collect_rust_literal_ranges",
    "_compute_line_ranges",
    "_crate_package_name",
    "_enclosing_non_sealed_mod",
    "_extract_brace_body",
    "_extract_brace_span",
    "_extract_fn_body_spans",
    "_extract_fn_decl_and_body_spans",
    "_extract_fn_decl_and_body_spans_cached",
    "_extract_phantom_data_inners",
    "_find_matching_angle",
    "_find_matching_brace",
    "_find_matching_paren_end",
    "_find_mod_spans",
    "_has_test_attribute",
    "_is_fence_close",
    "_is_ident_char",
    "_mask_rust_literals",
    "_mask_rust_strings_and_comments",
    "_mask_segment_preserving_newlines",
    "_mask_spans",
    "_miri_manifest_text",
    "_parse_fence_open",
    "_parse_workspace_members",
    "_rustc_worker_count",
    "_scan_block_comment_end",
    "_scan_char_literal_end",
    "_scan_normal_string_end",
    "_scan_raw_string_end",
    "_scan_rust2024_source",
    "_skip_balanced_delims",
    "_split_top_level_commas",
    "classify_block",
    "collect_markdown_files",
    "collect_policy_extra_files",
    "extract_block_expected_error_codes",
    "extract_fenced_blocks",
    "find_disallowed_block_editions",
    "find_redundant_block_editions",
    "first_diagnostic_line",
    "prepare_rust_block_source",
    "resolve_block_edition",
    "should_skip_block",
    "strip_fenced_blocks_for_links",
    "strip_line_comments",
]
