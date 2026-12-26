"""Submodule `code_block` for `verifier.core`."""

from __future__ import annotations

import dataclasses
import os
import pathlib
import re
from typing import List, Optional, Tuple
from verifier.parsers import parse_fence_info_tokens
from verifier.rust_audit import compute_line_ranges, lex_rust2024_via_audit

from .basic_syntax_reteach_rule import CrossLevelTopicOwnershipRule


CROSS_LEVEL_TOPIC_OWNERS: Tuple[CrossLevelTopicOwnershipRule, ...] = (
    # 1. GraphQL: server architecture & DataLoader (L5.1c) vs offensive security & field auth (L6.5c)
    CrossLevelTopicOwnershipRule(
        topic_id="graphql_server_architecture",
        domain="graphql",
        display_name="GraphQL server architecture & DataLoader",
        canonical_owners=("level-05-web-and-databases/01c-graphql-in-rust-and-security.md",),
        owner_labels=("L5.1c",),
        heading_pattern=re.compile(
            r"\b(?:DataLoader|async-graphql)\b|(?:خادم|مخطط)\s+`?GraphQL`?",
            re.I,
        ),
        prose_signal_pattern=re.compile(
            r"\b(?:DataLoader|async-graphql|BatchLoader)\b|مشكلة\s+`?N\+1`?",
            re.I,
        ),
    ),
    CrossLevelTopicOwnershipRule(
        topic_id="graphql_offensive_security",
        domain="graphql",
        display_name="GraphQL fragment bombs, depth/complexity/alias abuse & field-level authorization",
        canonical_owners=(
            "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
        ),
        owner_labels=("L6.5c",),
        heading_pattern=re.compile(
            r"(?:Fragment\s*Bomb|Alias\s*Abuse|Field[- ]Level\s*Auth|قنابل\s+المقاطع|إساءة\s+الأسماء\s+المستعارة|تفويض\s+الحقول)",
            re.I,
        ),
        prose_signal_pattern=re.compile(
            r"(?:Fragment\s*Bomb|Alias\s*Abuse|Field[- ]Level\s*Authorization|IntrospectionPolicy|FieldSuggestionPolicy|max_expanded_nodes|قنابل\s+المقاطع|تكديس\s+الأسماء\s+المستعارة|تفويض\s+الحقول)",
            re.I,
        ),
    ),
    # 2. Supply Chain / SBOM / SLSA: build-time hygiene (L9.4) vs post-build attestation (L11.5); L6.7 index rows only
    CrossLevelTopicOwnershipRule(
        topic_id="supply_chain_build_hygiene",
        domain="supply_chain",
        display_name="Supply-chain build-time hygiene (`cargo-deny`/`cargo-audit`/`cargo-vet`/`cargo-fuzz`)",
        canonical_owners=(
            "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md",
        ),
        owner_labels=("L9.4",),
        heading_pattern=re.compile(
            r"\b(?:cargo-deny|cargo-audit|cargo-vet|cargo-fuzz|deny\.toml)\b",
            re.I,
        ),
        prose_signal_pattern=re.compile(
            r"\b(?:cargo-deny|cargo-vet|deny\.toml|supply-chain/audits\.toml|cargo-fuzz)\b",
            re.I,
        ),
        allowed_bridge_files=(
            "level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md",
        ),
    ),
    CrossLevelTopicOwnershipRule(
        topic_id="supply_chain_post_build_attestation",
        domain="supply_chain",
        display_name="Post-build supply-chain attestation (`SBOM`/`SLSA`/`Sigstore`/`cargo-auditable`)",
        canonical_owners=(
            "level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md",
        ),
        owner_labels=("L11.5",),
        heading_pattern=re.compile(
            r"\b(?:SBOM|SLSA|Sigstore|cosign|cargo-auditable|CycloneDX|SPDX)\b",
            re.I,
        ),
        prose_signal_pattern=re.compile(
            r"\b(?:SBOM|SLSA|Sigstore|cosign|cargo-auditable|CycloneDX|SPDX|Rekor|Fulcio|DSSE)\b",
            re.I,
        ),
        allowed_bridge_files=(
            "level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md",
        ),
    ),
    # 3. Linux Isolation: seccomp-bpf & Landlock (L10.3) vs io_uring, Namespaces & Cgroups v2 (L11.4)
    CrossLevelTopicOwnershipRule(
        topic_id="linux_isolation_syscall_sandboxing",
        domain="linux_isolation",
        display_name="Linux syscall & filesystem sandboxing (`seccomp-bpf` & `Landlock`)",
        canonical_owners=("level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md",),
        owner_labels=("L10.3",),
        heading_pattern=re.compile(r"\b(?:seccomp(?:-bpf)?|Landlock)\b", re.I),
        prose_signal_pattern=re.compile(
            r"\b(?:seccomp(?:-bpf)?|Landlock|SECCOMP_RET_|LANDLOCK_ACCESS_FS)\b",
            re.I,
        ),
    ),
    CrossLevelTopicOwnershipRule(
        topic_id="linux_isolation_containers_io_uring",
        domain="linux_isolation",
        display_name="Linux container isolation & async I/O (`io_uring`, `Namespaces`, `Cgroups v2`)",
        canonical_owners=(
            "level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md",
        ),
        owner_labels=("L11.4",),
        heading_pattern=re.compile(r"\b(?:io_uring|Cgroups?\s*v2|Namespaces)\b", re.I),
        prose_signal_pattern=re.compile(
            r"\b(?:io_uring|tokio-uring|Cgroups?\s*v2|pivot_root|unshare|CLONE_NEW)\b",
            re.I,
        ),
    ),
    # 4. Tokens & Auth: web flows & JWKS (L5.3) vs web ATO matrix (L6.1) vs wire crypto & PAE (L9.2b)
    CrossLevelTopicOwnershipRule(
        topic_id="auth_web_flows_jwks",
        domain="tokens_auth",
        display_name="Web auth flows & dynamic `JWKS` rotation",
        canonical_owners=("level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",),
        owner_labels=("L5.3",),
        heading_pattern=re.compile(
            r"\b(?:JWKS|OAuth\s*2\.0\s+مع\s+PKCE|OpenID\s+Connect)\b",
            re.I,
        ),
        prose_signal_pattern=re.compile(
            r"\b(?:JWKS|Single-Flight|Cancel-Safety|Pre-Lookup\s+Gate)\b",
            re.I,
        ),
    ),
    CrossLevelTopicOwnershipRule(
        topic_id="auth_web_ato_matrix",
        domain="tokens_auth",
        display_name="Web authentication ATO attack/defense matrix",
        canonical_owners=(
            "level-06-web-and-application-security/01-authentication-identity-and-ato.md",
        ),
        owner_labels=("L6.1",),
        heading_pattern=re.compile(
            r"(?:المصفوفة\s+القياسية\s+لهجمات\s+`?JWT`?|ATO\s+Matrix|Account\s+Takeover\s+Matrix)",
            re.I,
        ),
        prose_signal_pattern=re.compile(
            r"\b(?:Credential\s+Stuffing|Account\s+Takeover|Session\s+Fixation|Password\s+Spraying)\b",
            re.I,
        ),
    ),
    CrossLevelTopicOwnershipRule(
        topic_id="auth_wire_crypto_pae",
        domain="tokens_auth",
        display_name="Cryptographic token wire framing & `PAE` encoding",
        canonical_owners=(
            "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
        ),
        owner_labels=("L9.2b",),
        heading_pattern=re.compile(
            r"(?:\bPAE\b.*(?:Pre-Authentication|إلزامي|تصادم)|(?:تشريح|البنية\s+السلكية).*\b(?:JOSE|PASETO)\b)",
            re.I,
        ),
        prose_signal_pattern=re.compile(
            r"\b(?:Pre-Authentication\s+Encoding|PASETO\s+v4\.(?:local|public)|v4\.public\.|v4\.local\.)\b",
            re.I,
        ),
    ),
    # 5. Sealed traits: canonical intro in L2.6/L2.6b & L6.1; forbid duplicate dedicated teaching across L5–L12
    CrossLevelTopicOwnershipRule(
        topic_id="sealed_trait_pattern",
        domain="sealed_traits",
        display_name="Sealed trait pattern (`mod sealed` / `pub trait Sealed`)",
        canonical_owners=(
            "level-02-domain-and-abstractions/06-typestate-and-invariants.md",
            "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md",
            "level-06-web-and-application-security/01-authentication-identity-and-ato.md",
        ),
        owner_labels=("L2.6", "L2.6b", "L6.1"),
        heading_pattern=re.compile(
            r"(?:نمط\s+)?السم(?:ة|ات)\s+المختومة|\bSealed\s+Traits?\b"
            r"|Typestate[^\n]*المختومة|المختومة[^\n]*Typestate"
            r"|PhantomData<\s*fn\s*\(\s*\)\s*->",
            re.I,
        ),
        prose_signal_pattern=re.compile(
            r"(?:السم(?:ة|ات)\s+المختومة|\bSealed\s+Traits?\b|sealed::Sealed|pub\s+trait\s+Sealed)",
            re.I,
        ),
        allowed_heading_substrings=(
            ("level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md", "SecureFrame"),
            (
                "level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md",
                "بوابة تحقق",
            ),
            (
                "level-12-formal-verification-and-capstone/04-proof-oriented-invariant-design.md",
                "Typestate",
            ),
        ),
    ),
    # 6. Hardware keys & secure transport: HSM/TPM/PKCS#11 & TLS/QUIC/Noise (L11.3) vs AEAD/CMT-4 primitives (L9.2)
    CrossLevelTopicOwnershipRule(
        topic_id="hardware_keys_hsm_tpm",
        domain="hardware_keys_transport",
        display_name="Hardware key isolation, TPM 2.0 sealing, PKCS#11 session pooling & HSM/KMS lifecycle",
        canonical_owners=(
            "level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md",
        ),
        owner_labels=("L11.3",),
        heading_pattern=re.compile(
            r"\b(?:HSM|TPM\s*2\.0|PKCS#11|PCR\s+Sealing|Signing\s+Oracle|cryptoki|tss-esapi)\b"
            r"|المفاتيح\s+العتادية|مجمّع\s+جلسات\s+`?PKCS#11`?",
            re.I,
        ),
        prose_signal_pattern=re.compile(
            r"\b(?:PKCS#11|CKA_EXTRACTABLE|CKA_SENSITIVE|TPM2_Quote|PCR\s+Sealing"
            r"|Signing\s+Oracle|C_Initialize|Session\s+Pool|cryptoki|tss[-_]esapi)\b",
            re.I,
        ),
    ),
    CrossLevelTopicOwnershipRule(
        topic_id="secure_transport_protocols",
        domain="hardware_keys_transport",
        display_name="Secure transport protocols (`TLS 1.3`/`rustls`, `QUIC`/`quinn`, `Noise`/`snow`)",
        canonical_owners=(
            "level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md",
        ),
        owner_labels=("L11.3",),
        heading_pattern=re.compile(
            r"(?:بروتوكول(?:ا|َا|ات)?\s+النقل\s+الآمن|\b(?:rustls|quinn|Noise_XX|Noise\s+Protocol)\b)",
            re.I,
        ),
        prose_signal_pattern=re.compile(
            r"\b(?:rustls|quinn|Noise_XX|Noise_IK|Noise_NK|Transcript\s+Hash"
            r"|snow::Builder|ClientConfig::builder)\b",
            re.I,
        ),
    ),
    CrossLevelTopicOwnershipRule(
        topic_id="classical_aead_cmt4_envelope",
        domain="hardware_keys_transport",
        display_name="AEAD key-committing `CMT-4` derivation & `NonceSequence` construction",
        canonical_owners=(
            "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
        ),
        owner_labels=("L9.2",),
        heading_pattern=re.compile(
            r"\b(?:CMT-4|NonceSequence|AES-GCM-SIV)\b|الالتزام\s+الرباعي",
            re.I,
        ),
        prose_signal_pattern=re.compile(
            r"\b(?:CMT-4|NonceSequence|AES-GCM-SIV|AeadSealer|Key-Committing)\b",
            re.I,
        ),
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
    external_ok: int = 0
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
        self.external_ok += other.external_ok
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


_compute_line_ranges = compute_line_ranges


def strip_line_comments(code: str) -> str:
    """Strip Rust `//` line comments and nested `/* ... */` block comments outside string/char literals."""
    lex = lex_rust2024_via_audit(code)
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


_MIRI_COMPILE_ONLY_TOOL_TAG_RE = re.compile(
    r"^//\s*\[أداة:(?!.*\bbuild\.rs\b).*(?<![-/])\b(?:miri|asan|tsan|ub)\b(?![-/])",
    re.IGNORECASE,
)


_INLINE_UNCODED_COMPILE_FAIL_RE = re.compile(
    r"^//\s*verify:\s*uncoded-compile-fail\b",
    re.IGNORECASE,
)
