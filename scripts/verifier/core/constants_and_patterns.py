"""Submodule `constants_and_patterns` for `verifier.core`."""

from __future__ import annotations

import pathlib
import re
import sys
from typing import List, Tuple
from verifier.concept_manifest import LEVEL_DIR_NUM_RE
from verifier.snapshot import get_active_snapshot, is_course_track_dir, snapshot_is_dir, snapshot_resolve

from .shared_patterns import (
    CRATE_FEATURE_ATTR_RE,
    NONCE_WORD_RE,
    TYPESTATE_LINT_ALLOW_RE,
)


_SCRIPTS_DIR = snapshot_resolve(pathlib.Path(__file__)).parents[2]


if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))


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
    CRATE_FEATURE_ATTR_RE,
)


REQUIRED_LEN_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("**خريطة الدرس:**", re.compile(r"\*\*خريطة الدرس:\*\*")),
    ("## مثال عملي", re.compile(r"^##\s+(?:\d+\.\s+)?مثال عملي", re.M)),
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


DEFAULT_SOURCE_URL_LEVELS = (
    tuple(f"level-{n:02d}" for n in range(1, 13))
    + ("level-20", "principal-judgment")
)


DEFAULT_SOURCE_URL_LEVELS_STR = ",".join(DEFAULT_SOURCE_URL_LEVELS)


ANTI_SPOILER_LEVEL_DIR_RE = re.compile(r"^level-(\d{2})-.+$")


ANTI_SPOILER_EXERCISE_DIR_RE = re.compile(r"^ex-(\d{2})-.+$")


DEFAULT_MAX_RUST_BLOCK_LINES = 0


DEFAULT_MAX_RUST_LINE_CHARS = 140


STRICT_MAX_RUST_LINE_CHARS = 100


STRICT_MAX_NON_RUST_LINE_CHARS = 110


REBUILT_APPLIED_LEVELS = frozenset(
    {
        "level-05-web-and-databases",
        "level-06-web-and-application-security",
        "level-07-unsafe-ffi-and-miri",
        "level-08-performance-profiling-simd",
        "level-09-networking-crypto-and-pqc",
        "level-10-os-nostd-and-ebpf",
        "level-11-reverse-engineering-and-hardening",
        "level-12-formal-verification-and-capstone",
        "level-20-network-edge-and-protocols",
    }
)


REBUILT_WORKING_OPENING_LEVELS = REBUILT_APPLIED_LEVELS


REBUILT_APPENDIX_LEVELS = REBUILT_APPLIED_LEVELS


ALL_COURSE_LEVELS = frozenset(
    {
        "level-01-foundations",
        "level-02-domain-and-abstractions",
        "level-03-tooling-errors-testing-macros",
        "level-04-concurrency-and-tokio",
        "level-05-web-and-databases",
        "level-06-web-and-application-security",
        "level-07-unsafe-ffi-and-miri",
        "level-08-performance-profiling-simd",
        "level-09-networking-crypto-and-pqc",
        "level-10-os-nostd-and-ebpf",
        "level-11-reverse-engineering-and-hardening",
        "level-12-formal-verification-and-capstone",
        "level-20-network-edge-and-protocols",
    }
)


REBUILT_STRICT_RUST_LINE_LEVELS = ALL_COURSE_LEVELS | frozenset({"principal-judgment"})


REBUILT_STRICT_NON_RUST_LINE_LEVELS = ALL_COURSE_LEVELS | frozenset({"principal-judgment"})


HARDENING_APPENDIX_HEADING_RE = re.compile(
    r"^##\s+ملحق(?:\s+التحصين(?:\s+الإنتاجي)?)?\s*:",
    re.M,
)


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


WALKTHROUGH_MARKER_RE = re.compile(
    r"\*\*(?:ما يحدث خطوة خطوة|شرح خطوةً? بخطوة|خطوةً? بخطوة)\s*:\*\*"
)


WALKTHROUGH_OR_PITFALL_HEADING_RE = re.compile(
    rf"^(?:{WALKTHROUGH_MARKER_RE.pattern}|##\s+خطأ شائع\b)"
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


FN_MAIN_RE = re.compile(r"\bfn\s+main\s*\(")


DETAILS_OPEN_TAG_RE = re.compile(r"<details\b([^>]*)>", re.I)


PRACTICAL_EXAMPLE_H2_RE = re.compile(r"^##\s+(?:\d+\.\s+)?مثال\s+عملي\b", re.UNICODE)


NON_CORE_TEACHING_H2_RE = re.compile(
    r"^##\s+(?:"
    r"توقّ?ع\s+النتيجة"
    r"|لماذا\s+يعمل\s+هكذا"
    r"|تحدّ?[ٍّي]\b"
    r"|تمرين\b|تمارين\b"
    r"|ملحق\b"
    r"|قسم\s+متقدّ?م"
    r"|التحصين\s+المتقدّ?م"
    r"|قائمة\s+(?:التحقّ?ق|المراجعة|الإتقان)"
    r"|كيف\s+تشغّ?ل"
    r"|الخلاصة|خلاصة|ملخّ?ص"
    r"|المصادر|مراجع"
    r"|مختبر\s+البداية"
    r")",
    re.UNICODE,
)


def is_non_core_teaching_h2(heading: str, *, is_opening_section: bool = False) -> bool:
    """Return True if an H2 heading is a non-core-teaching section.

    Exempts `## مثال عملي` ONLY when `is_opening_section=True` (the opening
    working-program section of a lesson), never for mid-lesson practical examples.
    """
    stripped = heading.strip()
    if NON_CORE_TEACHING_H2_RE.match(stripped):
        return True
    if is_opening_section and PRACTICAL_EXAMPLE_H2_RE.match(stripped):
        return True
    return False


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
    r"\b(?:windows\s+internals|ntdll|ntoskrnl|winapi|windows-sys|windows-rs|IMAGE_DOS_HEADER|IMAGE_NT_HEADERS|pe_parser)\b",
    re.I,
)


COURSE_FORBIDDEN_MACOS_XNU_RE = re.compile(
    r"\b(?:macos\s+(?:xnu|internals)|xnu|mach_msg|iokit|kext|apple-darwin)\b",
    re.I,
)


COURSE_FORBIDDEN_WORDPRESS_RE = re.compile(
    r"\b(?:wordpress|wp-content|wp-admin|wp-login|wp-includes|woocommerce|wp-cli)\b",
    re.I,
)


LESSON_FORBIDDEN_WINDOWS_PE_RE = re.compile(
    r"(?:\bPE`?\s*/\s*`?COFF\b"
    r"|\bELF(?:64|32)?`?\s*/\s*`?PE\b"
    r"|\bPE`?\s*/\s*`?ELF(?:64|32)?\b"
    r"|\bELF(?:64|32)?`?\s+(?:و|and|or)\s+`?PE\b"
    r"|\bPE`?\s+(?:binary|binaries|header|headers|parser|format)\b"
    r"|\bWindows\s+Internals\b"
    r"|\bIMAGE_DOS_HEADER\b|\bIMAGE_NT_HEADERS\b|\bpe_parser\b"
    r"|\b(?:x86_64|aarch64|i686)-pc-windows-msvc\b|\bwindows-msvc\b|\bmsvc\b)",
    re.I,
)


LESSON_FORBIDDEN_MACOS_DARWIN_RE = re.compile(
    r"(?:\bapple-darwin\b|\bxnu\b|\bmach_header(?:_64)?\b|\bLC_SEGMENT(?:_64)?\b|\bfat_header\b|\bmacOS\b|\bkqueue\b)",
    re.I,
)


LESSON_MACHO_TERM_RE = re.compile(r"\bMach-O\b", re.I)


LESSON_INCIDENTAL_MACHO_RE = re.compile(r"\bELF\s*/\s*Mach-O\b", re.I)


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


RUNTIME_MARKER_RE = re.compile(
    r"(?://\s*(?:\[?\s*runtime\b|❌\s*\[?\s*runtime\b|runtime-fail\b)|//\s*\[تشغيل:)",
    re.I,
)


TYPESTATE_LINT_ALLOW_FILE_RE = re.compile(r"//\s*typestate-lint:\s*allow-file\b")


WEBHOOK_NONCE_PARAM_RE = re.compile(r"\bnonce\s*:")


WEBHOOK_NONCE_IDENT_RE = NONCE_WORD_RE


WEBHOOK_MAC_CALL_RE = re.compile(
    r"\b(?:[A-Za-z_]\w*::)*([A-Za-z0-9_]*(?:webhook[A-Za-z0-9_]*(?:tag|mac|hmac)|(?:mac|tag)_for_webhook))\s*\("
)


WEBHOOK_MAC_UPDATE_CALL_RE = re.compile(r"\.\s*update\s*\(")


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


PASETORS_IMPLICIT_ASSERTION_RE = re.compile(
    r"\bpasetors::(?:[\w:]*\bImplicitAssertion\b|\{[^}]*\bImplicitAssertion\b)"
)


SERDE_DERIVE_RE = re.compile(r"#\[\s*derive\s*\([^)]*\b(?:serde::)?(?:De)?[Ss]erialize\b")


EXTERNAL_HEADER_SERDE_RE = re.compile(r"\bserde\b", re.I)


CT_EQ_HELPER_NAME_RE = re.compile(
    r"^(?:[A-Za-z0-9_]+_)?(?:ct_eq(?:_[A-Za-z0-9_]+)?|constant_time_eq(?:_choice)?|verify_pinned_fingerprint)$"
)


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


def is_course_track_markdown_path(
    rel: pathlib.PurePath, *, include_readmes: bool = True
) -> bool:
    """Return True for any Markdown file recursively under a course track (`level-*` or `principal-judgment`)."""
    if len(rel.parts) < 2 or rel.suffix != ".md":
        return False
    if not is_course_track_dir(rel.parts[0]):
        return False
    if not include_readmes and rel.name == "README.md":
        return False
    return True


def iter_course_track_markdown_files(
    repo_root: pathlib.Path, *, include_readmes: bool = False
) -> List[pathlib.Path]:
    """Recursively return sorted Markdown files across all course tracks (`level-*`, `principal-judgment/**`)."""
    from verifier.snapshot import RepoSnapshot

    snap = get_active_snapshot(repo_root)
    if snap is None:
        if not snapshot_is_dir(repo_root):
            return []
        snap = RepoSnapshot.build(repo_root)
    out: List[pathlib.Path] = []
    for md in snap.md_files:
        rel_str = snap.rel_posix(md)
        if rel_str is None:
            continue
        if is_course_track_markdown_path(
            pathlib.PurePosixPath(rel_str), include_readmes=include_readmes
        ):
            out.append(md)
    return out
