"""Generalized 12-level Markdown & Level 11 RE-lab anti-regression guards.

Enforces three accuracy & completeness guardrails from the Level 11 external review:
1. W3C `traceparent` non-zero spec guard (prose + non-vulnerable Rust blocks across all 12 levels):
   rejects claims that all four fields (or `version` / `trace-flags`) of `traceparent` must be
   non-zero, and rejects non-vulnerable Rust blocks that reject `version == "00"` or `flags == "00"`.
2. `!Sync` / `!Send` double-negation guard (prose across all 12 levels):
   rejects Arabic/English double-negation errors like "ليست `!Sync`" / "ليست !Sync" /
   "ليس `!Send`" / "is not `!Sync`" / "is not !Sync" / "is not `!Send`".
3. Level 11.1 Reverse Engineering & Stripped-Binary Lab regression guard:
   verifies Lesson 11.1 retains real verbatim `objdump` disassembly (`fast_xor`) and the
   stripped-binary lab reference (`re_vault_target`), and that the companion example files
   `examples/level-11-security/examples/fast_xor_demo.rs` and
   `examples/level-11-security/examples/re_vault_target.rs` exist.
"""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional

from verifier.parsers import is_rust_fence_info
from verifier.security_checks import (
    is_vulnerable_demo_block,
    verify_traceparent_rust_code_guard,
)
from verifier.snapshot import (
    ParsedMarkdownDoc,
    get_parsed_markdown_doc,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_entries,
    snapshot_read_text,
    snapshot_rel_posix,
)

# --- 1. W3C traceparent non-zero spec prose guard ---

_TRACEPARENT_PROSE_RE = re.compile(r"\btraceparent\b", re.IGNORECASE)

_ALL_FOUR_NONZERO_PROSE_RE = re.compile(
    r"(?:"
    r"(?:الأجزاء\s+الأربعة|4\s+أجزاء|أربعة\s+أجزاء|جميع\s+الأجزاء\s+الأربعة|كل\s+الأجزاء\s+الأربعة)"
    r"[^\n]{0,45}(?:غير\s+صفرية|لا\s+تساوي\s+صفر)"
    r"|\ball\s+(?:four|4)\s+(?:parts|fields|segments)\b[^\n]{0,45}\bnon[- ]?zero\b"
    r"|\bfour\s+(?:hex\s+)?(?:parts|fields|segments)\b[^\n]{0,35}\b(?:must\s+be\s+)?non[- ]?zero\b"
    r")",
    re.IGNORECASE,
)

_VERSION_OR_FLAGS_NONZERO_PROSE_RE = re.compile(
    r"(?:"
    r"(?:`?version`?|الإصدار|`?trace[-_]flags`?|رايات\s+التتبّ?ع)"
    r"[^\n]{0,40}(?:يجب\s+أن\s+يكون\s+غير\s+صفري|غير\s+صفري(?:ة)?\s+(?:إلزاميًا|دائمًا)|"
    r"لا\s+يُ?سمح\s+بأن\s+يكون\s+صفريًا|!=\s*`?\"?00\"?`?|"
    r"\bmust\s+be\s+non[- ]?zero\b|\bcannot\s+be\s+`?\"?00\"?`?|\bnon[- ]?zero\s+only\b)"
    r")",
    re.IGNORECASE,
)

_TRACEPARENT_PROSE_NEGATION_RE = re.compile(
    r"(?:خرافة|خطأ\s+شائع|غير\s+صحيح|ليس\s+صحيحًا|يُ?سمح\s+أن\s+يكون|"
    r"\bmyth\b|\bincorrect\b|\bnot\s+true\b|\bwrong\s+to\s+claim\b|"
    r"\b(?:is|that\s+is|claim\s+is|statement\s+is)\s+false\b|"
    r"\bfalse\s+(?:claim|assumption|myth|belief|statement)\b|"
    r"\ballowed\s+to\s+be\s+(?:zero|00)\b)",
    re.IGNORECASE,
)

# --- 2. !Sync / !Send double-negation guard ---

_DOUBLE_NEGATION_SYNC_SEND_RE = re.compile(
    r"(?:"
    r"(?:ليست|ليس)\s+(?:\*\*)?`?!(?:Sync|Send)`?(?:\*\*)?"
    r"|\b(?:is\s+not|isn't|are\s+not|aren't)\s+(?:\*\*)?`?!(?:Sync|Send)`?(?:\*\*)?"
    r")",
    re.IGNORECASE,
)

_CONTRASTIVE_AR_SYNC_SEND_RE = re.compile(
    r"(?:^|[^!`])`?(Sync|Send)`?[\s،,]+و?(?:ليست|ليس)\s+(?:\*\*)?`?!\1`?(?:\*\*)?",
    re.IGNORECASE,
)

# --- 3. Level 11.1 Reverse Engineering & Stripped-Binary Lab guard ---

_L11_01_REL = "level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md"
_L11_FAST_XOR_EXAMPLE_REL = "examples/level-11-security/examples/fast_xor_demo.rs"
_L11_RE_VAULT_EXAMPLE_REL = "examples/level-11-security/examples/re_vault_target.rs"

_OBJDUMP_FAST_XOR_SYMBOL_RE = re.compile(r"<[^>]*fast_xor[^>]*>:")
_X86_DISASM_INSN_RE = re.compile(r"\b(?:xor|rol|mov|cmp|jne|ret)\b")


def verify_w3c_traceparent_spec_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject W3C `traceparent` prose claiming all 4 parts (or `version`/`trace-flags`) must be
    non-zero, and reject non-vulnerable Rust blocks that reject `version == "00"` or `flags == "00"`."""
    if not _TRACEPARENT_PROSE_RE.search(text) and "trace_flags" not in text:
        return
    rel = (rel_posix or snapshot_rel_posix(file_path, repo_root))
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)

    heading_has_traceparent = False
    para_has_traceparent = False
    prev_line_no = 0
    for line_no, line in parsed.non_fenced_lines:
        if prev_line_no and line_no > prev_line_no + 1:
            para_has_traceparent = False
        prev_line_no = line_no
        stripped = line.strip()
        if not stripped:
            para_has_traceparent = False
            continue
        if stripped.startswith("#"):
            heading_has_traceparent = bool(_TRACEPARENT_PROSE_RE.search(line))
            para_has_traceparent = False
        elif _TRACEPARENT_PROSE_RE.search(line):
            para_has_traceparent = True
        if _TRACEPARENT_PROSE_NEGATION_RE.search(line):
            continue
        if (heading_has_traceparent or para_has_traceparent) and (
            _ALL_FOUR_NONZERO_PROSE_RE.search(line)
            or _VERSION_OR_FLAGS_NONZERO_PROSE_RE.search(line)
        ):
            errors.append(
                f"{rel}:{line_no}: w3c-traceparent-spec lint: prose inaccurately claims all four "
                "fields (or `version`/`trace-flags`) of W3C `traceparent` must be non-zero; "
                "per W3C Trace Context Level 1, `version` (`00`) and `trace-flags` (`00`) may be "
                "zero and ONLY `trace-id` and `parent-id` must be non-zero"
            )

    for block in parsed.rust_blocks:
        if is_vulnerable_demo_block(block):
            continue
        verify_traceparent_rust_code_guard(
            block.body,
            f"{rel}:{block.line_no}",
            errors,
        )


def verify_double_negation_sync_send_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject Arabic/English double-negation errors like `ليست !Sync` or `is not !Send`."""
    if "!Sync" not in text and "!Send" not in text:
        return
    rel = (rel_posix or snapshot_rel_posix(file_path, repo_root))
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for line_no, line in parsed.non_fenced_lines:
        match = _DOUBLE_NEGATION_SYNC_SEND_RE.search(line)
        if match and not _CONTRASTIVE_AR_SYNC_SEND_RE.search(line):
            errors.append(
                f"{rel}:{line_no}: double-negation-trait lint: double negation `{match.group(0)}` "
                "means the opposite of what was intended; write `ليست Sync (أي إنها !Sync)` / "
                "`is not Sync (i.e., !Sync)` instead"
            )


def verify_level11_re_lab_regression_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Verify Lesson 11.1 retains real verbatim `objdump` disassembly (`fast_xor`), the
    stripped-binary lab reference (`re_vault_target`), and both companion example files."""
    rel = (rel_posix or snapshot_rel_posix(file_path, repo_root))
    if rel != _L11_01_REL:
        return

    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    blocks = parsed.code_blocks
    has_objdump_disasm = "objdump" in text and any(
        _OBJDUMP_FAST_XOR_SYMBOL_RE.search(block.body)
        and len(_X86_DISASM_INSN_RE.findall(block.body)) >= 3
        for block in blocks
        if not is_rust_fence_info(block.info)
    )
    if not has_objdump_disasm:
        errors.append(
            f"{rel}: level11-01-regression lint: missing real verbatim `objdump` disassembly "
            "block for `fast_xor` (`<...fast_xor...>:` with x86_64 instructions)"
        )

    if "re_vault_target" not in text:
        errors.append(
            f"{rel}: level11-01-regression lint: missing stripped-binary reverse-engineering lab "
            "reference (`re_vault_target`)"
        )

    for example_rel in (_L11_FAST_XOR_EXAMPLE_REL, _L11_RE_VAULT_EXAMPLE_REL):
        if not snapshot_is_file(repo_root / example_rel):
            errors.append(
                f"{rel}: level11-01-regression lint: required companion example file "
                f"`{example_rel}` is missing"
            )


_L11_05_REL = "level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md"
_L20_README_REL = "level-20-network-edge-and-protocols/README.md"
_L20_SNIPPET_HARNESS_TEST_REL = "examples/level-20-network-edge/tests/lesson_snippets.rs"
_L20_REQUIRED_README_CRATES = (
    "level-20-network-edge",
    "ex-20-network-edge",
    "secret-primitives",
    "token-primitives",
    "ttl-store",
    "authority-primitives",
)
_L20_REQUIRED_CROSS_LINKS = (
    "level-12-formal-verification-and-capstone/README.md",
    "level-09-networking-crypto-and-pqc/README.md",
)
_L20_SNIPPET_TEST_PREFIXES = tuple(f"l20{i}_" for i in range(1, 9))


_DSSE_ENCODER_DEF_RE = re.compile(
    r"\bfn\s+(?:encode_canonical_fields|encode_policy_pae|encode_dsse_pae|frame_pair)\s*\("
)
_DSSE_HARDCODED_TYPE_LEN_RE = re.compile(r'DSSEv1\s+(\d+)\s+([^\s"\\]+)')
_DSSE_HAS_PAYLOAD_TYPE_RE = re.compile(
    r"DSSE_PAYLOAD_TYPE|payload_type|application/[^\s\"\\]+|DSSEv1\s+\d+\s+\S+"
)
_DSSE_FORMAT_TWO_LENS_RE = re.compile(
    r'"DSSEv1\s+(?:\{[^}]*\}|\d+)\s+\S+\s+(?:\{[^}]*\}|\d+)\s+"'
)
_DSSE_DYNAMIC_DECIMAL_LEN_RE = re.compile(
    r"\.len\(\)\.to_string\(\)|UsizeDecimal::new\("
)
_BARE_OTEL_LAYER_RE = re.compile(
    r"\btracing_opentelemetry::layer\s*\(\s*\)(?![^;]*\.with_tracer\s*\()"
)
_VERIFY_EDDSA_JWT_CRIT_PROSE_RE = re.compile(
    r"verify_eddsa_jwt[^\n]{0,120}(?:ترفض|يرفض|rejects?)[^\n]{0,40}`?crit`?",
    re.IGNORECASE,
)


def verify_level11_05_slsa_ed25519_dsse_pae_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce per-block big-endian DSSE PAE framing, OpenTelemetry tracer wiring, and JWT
    `crit` prose accuracy across all levels, plus Lesson 11.5 Ed25519 + `DSSEv1 ` retention."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    non_vuln_rust = [
        b for b in parsed.rust_blocks if not is_vulnerable_demo_block(b)
    ]

    # Per-block checks across all 12 levels:
    # 1. Every DSSE/canonical-fields encoder block (including `frame_pair` and any `DSSEv1` block)
    #    must use big-endian lengths (`to_be_bytes`), accurate payload-type byte lengths, and
    #    an ASCII decimal payload length before the body.
    # 2. Every `tracing_opentelemetry::layer()` call must chain `.with_tracer(...)`.
    for block in non_vuln_rust:
        loc = f"{rel}:{block.line_no}"
        is_dsse_encoder = bool(_DSSE_ENCODER_DEF_RE.search(block.body))
        has_dsse_v1 = "DSSEv1" in block.body

        if is_dsse_encoder or has_dsse_v1:
            if ".to_le_bytes()" in block.body:
                errors.append(
                    f"{loc}: level11-slsa-dsse lint: DSSE/canonical-fields encoder block uses "
                    "`to_le_bytes()`; use big-endian `u64::to_be_bytes()` inside `\"DSSEv1 \"` framing"
                )
            if 'b"DSSEv1 ' not in block.body and '"DSSEv1 ' not in block.body:
                errors.append(
                    f"{loc}: level11-slsa-dsse lint: DSSE/canonical-fields encoder block omits "
                    '`"DSSEv1 "` PAE framing'
                )
            for match in _DSSE_HARDCODED_TYPE_LEN_RE.finditer(block.body):
                claimed_len = int(match.group(1))
                payload_type = match.group(2)
                actual_len = len(payload_type.encode("utf-8"))
                if claimed_len != actual_len:
                    errors.append(
                        f"{loc}: level11-slsa-dsse lint: hardcoded DSSEv1 payload-type length "
                        f"`{claimed_len}` does not match actual byte length `{actual_len}` of "
                        f"`{payload_type}`"
                    )
            if (is_dsse_encoder or ("fn " in block.body and has_dsse_v1)) and (
                _DSSE_HAS_PAYLOAD_TYPE_RE.search(block.body)
            ):
                has_format_two_lens = bool(_DSSE_FORMAT_TWO_LENS_RE.search(block.body))
                has_dynamic_two_lens = (
                    len(_DSSE_DYNAMIC_DECIMAL_LEN_RE.findall(block.body)) >= 2
                )
                if not (has_format_two_lens or has_dynamic_two_lens):
                    errors.append(
                        f"{loc}: level11-slsa-dsse lint: DSSEv1 encoder block omits the ASCII "
                        "decimal payload length before the body (`DSSEv1 <len(type)> <type> "
                        "<len(body)> <body>`)"
                    )

        if _BARE_OTEL_LAYER_RE.search(block.body):
            errors.append(
                f"{loc}: level11-otel-noop-layer lint: bare `tracing_opentelemetry::layer()` "
                "without `.with_tracer(...)` installs a `NoopTracer` and drops all spans"
            )

    # Prose accuracy check across all 12 levels: never claim `verify_eddsa_jwt` (which uses
    # `jsonwebtoken::Header`) rejects `crit` headers directly.
    if "verify_eddsa_jwt" in text and "crit" in text:
        for line_no, line in parsed.non_fenced_lines:
            if _VERIFY_EDDSA_JWT_CRIT_PROSE_RE.search(line):
                errors.append(
                    f"{rel}:{line_no}: jwt-crit-prose lint: prose inaccurately claims "
                    "`verify_eddsa_jwt` rejects `crit` headers; `jsonwebtoken::Header` does not "
                    "expose `crit` and fail-closed `crit` rejection is enforced by `token-primitives`"
                )

    if rel != _L11_05_REL:
        return
    joined = "\n".join(b.body for b in non_vuln_rust)
    if "ed25519_dalek" not in joined or "verify_strict" not in joined:
        errors.append(
            f"{rel}:1: level11-slsa-dsse lint: Lesson 11.5 must retain cryptographic "
            "`ed25519_dalek` verification (`verify_strict`) in its SLSA attestation snippet"
        )
    if 'b"DSSEv1 "' not in joined:
        errors.append(
            f"{rel}:1: level11-slsa-dsse lint: Lesson 11.5 must frame SLSA payloads with "
            '`b"DSSEv1 "` DSSE PAE encoding before Ed25519 verification'
        )


def verify_level20_readme_and_snippet_harness_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Verify Level 20 README cross-links/crate parity and `rl-snippet-harness` lesson coverage."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    if rel != _L20_README_REL:
        return
    for crate_name in _L20_REQUIRED_README_CRATES:
        if crate_name not in text:
            errors.append(
                f"{rel}:1: level20-readme-parity lint: missing required crate reference `{crate_name}`"
            )
    for target in _L20_REQUIRED_CROSS_LINKS:
        if target not in text:
            errors.append(
                f"{rel}:1: level20-cross-link lint: missing required cross-level link to `{target}`"
            )
    harness_test = repo_root / _L20_SNIPPET_HARNESS_TEST_REL
    if not snapshot_is_file(harness_test):
        errors.append(
            f"{rel}:1: level20-snippet-harness lint: missing `{_L20_SNIPPET_HARNESS_TEST_REL}`"
        )
        return
    harness_text = snapshot_read_text(harness_test)
    if "lesson_snippets_gen.rs" not in harness_text:
        errors.append(
            f"{_L20_SNIPPET_HARNESS_TEST_REL}:1: level20-snippet-harness lint: must include "
            "`lesson_snippets_gen.rs` for in-process snippet verification"
        )
    combined_harness_text = harness_text
    sub_dir = harness_test.parent / "lesson_snippets"
    if snapshot_is_dir(sub_dir):
        parts = [harness_text]
        for _rel_rs, rs_file in snapshot_iter_rs_entries(sub_dir, sub_dir):
            if snapshot_is_file(rs_file):
                parts.append(snapshot_read_text(rs_file))
        combined_harness_text = "\n".join(parts)
    missing_lessons = [p for p in _L20_SNIPPET_TEST_PREFIXES if p not in combined_harness_text]
    if missing_lessons:
        errors.append(
            f"{_L20_SNIPPET_HARNESS_TEST_REL}:1: level20-snippet-harness lint: missing snippet "
            f"harness coverage for lesson prefix(es): {', '.join(missing_lessons)}"
        )
