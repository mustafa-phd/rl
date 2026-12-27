"""Generalized toolchain (UBSan / deny.toml) and Level 9 semantic anti-regression guards."""

from __future__ import annotations

import pathlib
import re
import tomllib
from typing import List

from verifier.core import CodeBlock, _is_fence_close, _parse_fence_open, extract_fenced_blocks
from verifier.rust_audit import lex_rust2024_via_audit

_Z_SANITIZER_UNDEFINED_RE = re.compile(r"-Z\s*sanitizer\s*=\s*undefined\b", re.IGNORECASE)
_UBSAN_MENTION_RE = re.compile(r"\b(?:UBSan|UndefinedBehaviorSanitizer)\b")
_UBSAN_CLARIFICATION_RE = re.compile(
    r"(?:لا يوفّ?ر|لا يدعم|يقتصر|غير مدعوم|does not (?:support|provide)|not supported|"
    r"doesn't support|CFLAGS|C/C\+\+|Clang|GCC|جهة\s+C|شيفرة\s+C)",
    re.IGNORECASE,
)
_DENY_TOML_SECTIONS = frozenset({"advisories", "licenses", "bans", "sources"})
_DENY_TOML_HINT_RE = re.compile(r"\bdeny\.toml\b", re.IGNORECASE)
_L09_01_REL = "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md"
_L09_05_REL = "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md"
_L09_DIR_PREFIX = "level-09-networking-crypto-and-pqc/"
_DECODE_QUIC_VARINT_FN_RE = re.compile(r"\bfn\s+decode_quic_varint\s*\(")
_NON_MINIMAL_REJECT_RE = re.compile(
    r"(?:\b(?:val|value)\s*<\s*min|\bNonCanonical\b|رفض\s+الترميز\s+غير\s+الأدنى)"
)
_RUN_SANDBOX_SIG_RE = re.compile(r"\bfn\s+run_sandbox\s*\(([^)]*)\)")
_FN_VALIDATE_EDDSA_HDR_RE = re.compile(r"\bfn\s+validate_eddsa_header\s*\(")
_CALL_VALIDATE_EDDSA_HDR_RE = re.compile(r"(?<!fn\s)\bvalidate_eddsa_header\s*\(")
_FN_VERIFY_EDDSA_JWT_RE = re.compile(r"\bfn\s+verify_eddsa_jwt\s*\(")
_FN_VALIDATE_ENVELOPE_PRE_KMS_RE = re.compile(r"\bfn\s+validate_envelope_pre_kms\s*\(")
_CALL_VALIDATE_ENVELOPE_PRE_KMS_RE = re.compile(r"(?<!fn\s)\bvalidate_envelope_pre_kms\s*\(")
_FN_OPEN_RECORD_RE = re.compile(r"\bfn\s+open_record\s*\(")
_CALL_UNWRAP_DEK_RE = re.compile(r"\bunwrap_dek\s*\(")
_UNGUARDED_BYTECODE_LOOP_RE = re.compile(r"\bwhile\s+ip\s*<\s*code\.len\(\)\s*&&\s*ip\s*<\s*\d+\b")
_EXPLICIT_CODE_LEN_REJECT_RE = re.compile(r"\bcode\.len\(\)\s*(?:>|<=)\s*\d+\b")
_FN_VERIFY_PRODUCER_RE = re.compile(r"\bfn\s+(verify_program|verify)\s*\(")
_VERIFIED_PROGRAM_CTOR_RE = re.compile(r"\bVerifiedProgram\s*[({]")
_VERIFY_LEN_CHECK_RE = re.compile(r"\.len\s*\(\s*\)")
_VERIFY_OPCODE_CHECK_RE = re.compile(r"\b(?:decode|match|while|for)\b|\.get\s*\(")
_UNWRAP_CALL_RE = re.compile(r"\.\s*unwrap\s*\(\s*\)")
_JWT_SATURATING_SUB_RE = re.compile(
    r"\b(?:[a-z_][a-z0-9_]*\.)?exp\s*\.\s*saturating_sub\s*\(\s*(?:[a-z_][a-z0-9_]*\.)?iat\s*\)"
)
_JWT_IAT_LT_EXP_RE = re.compile(
    r"\b(?:(?:[a-z_][a-z0-9_]*\.)?iat\s*(?:<|>=)\s*(?:[a-z_][a-z0-9_]*\.)?exp"
    r"|(?:[a-z_][a-z0-9_]*\.)?exp\s*(?:>|<=)\s*(?:[a-z_][a-z0-9_]*\.)?iat)\b"
)
_HKDF_TOML_ZEROIZE_RE = re.compile(r"\bhkdf\s*=\s*\{[^}\n]*\bzeroize\b", re.IGNORECASE)
_NINE_DEPS_ZEROIZE_RE = re.compile(r"التبعيات(?:\s+التشفيرية)?\s+التسع")
_HKDF_PROSE_ZEROIZE_CLAIM_RE = re.compile(
    r"(?:تفعيل\s+ميزة\s+`?zeroize`?[^\n]*`?hkdf`?|`?hkdf`?[^\n]*features\s*=\s*\[\s*\"zeroize\"\s*\])",
    re.IGNORECASE,
)
_HKDF_ZEROIZE_NEGATION_RE = re.compile(
    r"(?:لا\s+تعرّ?ف|لا\s+توفّ?ر|لا\s+تملك|أما\s+حزمة\s+`?hkdf`?|does\s+not\s+(?:define|have)|has\s+no)",
    re.IGNORECASE,
)
_COMPILE_FAIL_HINT_RE = re.compile(r"//\s*❌")
_FN_VALIDATE_LEASE_RE = re.compile(r"\bfn\s+validate_lease\b")
_CALL_CHECK_BOUNDS_RE = re.compile(r"(?<!fn\s)\bcheck_bounds\s*\(")
_LEASE_FIVE_GATES = ("Inverted", "Future", "Expired", "Inactive", "TtlCap")
_STRUCT_KEK_HANDLE_RE = re.compile(r"\bstruct\s+KekHandle\b")
_PUB_KEK_HANDLE_FIELD_RE = re.compile(
    r"\bpub(?:\s*\([^)]*\))?\s+(?:slot_id|key_version)\s*:(?!:)"
)
_CASE_SENSITIVE_APP_PREFIX_RE = re.compile(r'\.\s*strip_prefix\s*\(\s*"application/"\s*\)')
_ZEROIZE_ON_DROP_IMPL_PROSE_RE = re.compile(r"\bimpl\s+ZeroizeOnDrop\b")
_ZEROIZE_WIPING_CLAIM_RE = re.compile(
    r"(?:مسح|تصفير|\bwipes?\b|\bzeroizes?\b|\bclears?\b)",
    re.IGNORECASE,
)
_ZEROIZE_MARKER_CLARIFICATION_RE = re.compile(
    r"(?:علامية|marker\s+trait|لا\s+تولّ?د|does\s+not\s+generate|no\s+`?Drop`?)",
    re.IGNORECASE,
)


def _extract_fn_body(code: str, start_idx: int) -> str:
    """Return the braced body slice starting from the first '{' at or after start_idx."""
    masked = lex_rust2024_via_audit(code).masked_code
    brace_start = masked.find("{", start_idx)
    if brace_start == -1:
        return ""
    depth = 0
    for idx in range(brace_start, len(masked)):
        ch = masked[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return code[brace_start : idx + 1]
    return code[brace_start:]


_DOC_RUSTC_NO_UBSAN_RE = re.compile(
    r"(?:لا يوفّ?ر\s+`?rustc`?\s+الخيار\s+`?-Z\s*sanitizer=undefined`?|"
    r"rustc\s+does not (?:support|provide)\s+`?-Z\s*sanitizer=undefined`?|"
    r"يقتصر\s+`?UBSan`?\s+على\s+[^.\n]*(?:C/C\+\+|Clang|GCC|FFI))",
    re.IGNORECASE,
)


def verify_no_rustc_ubsan_recommendation(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ban recommending UBSan (`-Z sanitizer=undefined`) as a rustc sanitizer across all levels."""
    rel = md_file.relative_to(repo_root).as_posix()
    doc_clarifies_no_rustc_ubsan = bool(_DOC_RUSTC_NO_UBSAN_RE.search(text))
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_lang = ""

    for line_no, line in enumerate(text.splitlines(), start=1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                in_fence = True
                fence_char, fence_len, info = opened
                fence_lang = info.split()[0].lower() if info.split() else ""
                continue
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
                fence_lang = ""
                continue
            if _Z_SANITIZER_UNDEFINED_RE.search(line) and fence_lang not in {"c", "cpp", "c++"}:
                errors.append(
                    f"{rel}:{line_no}: rustc-ubsan-ban lint: `-Z sanitizer=undefined` is not "
                    "a supported rustc sanitizer flag; use Miri/ASan/MSan/LSan/TSan for Rust "
                    "and reserve UBSan for C/C++ FFI compiled with Clang/GCC"
                )
            continue

        if _Z_SANITIZER_UNDEFINED_RE.search(line) and not _UBSAN_CLARIFICATION_RE.search(line):
            errors.append(
                f"{rel}:{line_no}: rustc-ubsan-ban lint: prose mentions `-Z sanitizer=undefined` "
                "without clarifying that rustc does not provide UBSan"
            )
        elif (
            _UBSAN_MENTION_RE.search(line)
            and not doc_clarifies_no_rustc_ubsan
            and not _UBSAN_CLARIFICATION_RE.search(line)
        ):
            errors.append(
                f"{rel}:{line_no}: rustc-ubsan-ban lint: prose recommends UBSan without "
                "clarifying that rustc has no UBSan and UBSan applies only to C/C++ FFI"
            )


def verify_deny_toml_blocks(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Validate fenced `deny.toml` TOML blocks and reject removed `version = 2` key."""
    rel = md_file.relative_to(repo_root).as_posix()
    for block in extract_fenced_blocks(md_file, text, repo_root=repo_root):
        if not block.info_tokens or block.info_tokens[0].lower() != "toml":
            continue
        has_hint = bool(_DENY_TOML_HINT_RE.search(block.body))
        try:
            parsed = tomllib.loads(block.body)
        except tomllib.TOMLDecodeError as exc:
            if has_hint:
                errors.append(
                    f"{rel}:{block.line_no}: deny-toml-schema lint: invalid TOML syntax in "
                    f"deny.toml block: {exc}"
                )
            continue

        section_hits = _DENY_TOML_SECTIONS.intersection(parsed.keys())
        if not has_hint and len(section_hits) < 2:
            continue

        if parsed.get("version") == 2:
            errors.append(
                f"{rel}:{block.line_no}: deny-toml-schema lint: `version = 2` is deprecated/"
                "removed in modern cargo-deny (0.22.3+); omit `version = 2` from deny.toml"
            )


def verify_level09_quic_varint_and_vm_guards(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Guard RFC 9000 §16 QUIC varint accuracy in 9.1 and VerifiedProgram run_sandbox in 9.5."""
    rel = md_file.relative_to(repo_root).as_posix()
    if rel == _L09_01_REL:
        if "0x4025" not in text and "[0x40, 0x25]" not in text:
            errors.append(
                f"{rel}:1: level09-quic-varint lint: Lesson 9.1 must document RFC 9000 §16 "
                "non-minimal varint example `0x4025` / `[0x40, 0x25]` for value 37"
            )
        for block in extract_fenced_blocks(md_file, text, repo_root=repo_root):
            if not block.info_tokens or block.info_tokens[0].lower() != "rust":
                continue
            for match in _DECODE_QUIC_VARINT_FN_RE.finditer(block.body):
                body = _extract_fn_body(block.body, match.end())
                if _NON_MINIMAL_REJECT_RE.search(body):
                    errors.append(
                        f"{rel}:{block.line_no}: level09-quic-varint lint: `decode_quic_varint` "
                        "must accept non-minimal RFC 9000 §16 encodings (enforce minimal encoding "
                        "in `decode_quic_frame_type` instead)"
                    )
    elif rel == _L09_05_REL:
        for block in extract_fenced_blocks(md_file, text, repo_root=repo_root):
            if not block.info_tokens or block.info_tokens[0].lower() != "rust":
                continue
            for match in _RUN_SANDBOX_SIG_RE.finditer(block.body):
                params = match.group(1)
                if "VerifiedProgram" not in params:
                    errors.append(
                        f"{rel}:{block.line_no}: level09-vm-typestate lint: `run_sandbox` must "
                        "accept `&VerifiedProgram` rather than raw unverified `&[u8]` bytecode"
                    )


def _strip_verify_producer_bodies(code: str) -> str:
    """Mask bodies of `fn verify_program`/`fn verify` so legitimate VerifiedProgram ctors are exempt."""
    out = code
    for match in reversed(list(_FN_VERIFY_PRODUCER_RE.finditer(code))):
        body = _extract_fn_body(code, match.end())
        if body:
            brace_pos = code.find("{", match.end())
            out = out[:brace_pos] + " " * len(body) + out[brace_pos + len(body) :]
    return out


def _is_exempt_negative_block(block: CodeBlock) -> bool:
    """Return True only for explicit `compile_fail`/`runtime_fail` or leading Near-Miss blocks."""
    lowered = {tok.lower() for tok in block.info_tokens}
    if "compile_fail" in lowered or "runtime_fail" in lowered:
        return True
    first_non_empty = next((ln.strip() for ln in block.body.splitlines() if ln.strip()), "")
    return bool(_COMPILE_FAIL_HINT_RE.match(first_non_empty))


def _check_hkdf_zeroize_claims(rel: str, text: str, errors: List[str]) -> None:
    """Reject Level 9 claims that `hkdf 0.13` enables a `zeroize` Cargo feature."""
    if not rel.startswith(_L09_DIR_PREFIX):
        return
    for line_no, line in enumerate(text.splitlines(), start=1):
        if _HKDF_TOML_ZEROIZE_RE.search(line):
            errors.append(
                f"{rel}:{line_no}: level09-hkdf-zeroize lint: `hkdf 0.13` does not define a "
                "`zeroize` Cargo feature (only `kdf`); rely on `hmac` `zeroize` instead"
            )
            continue
        if _NINE_DEPS_ZEROIZE_RE.search(line) and "zeroize" in line.lower():
            errors.append(
                f"{rel}:{line_no}: level09-hkdf-zeroize lint: only 8 crates in `examples/Cargo.toml` "
                "enable `features = [\"zeroize\"]` (`hkdf 0.13` inherits zeroization via `hmac`)"
            )
            continue
        if _HKDF_PROSE_ZEROIZE_CLAIM_RE.search(line) and not _HKDF_ZEROIZE_NEGATION_RE.search(line):
            errors.append(
                f"{rel}:{line_no}: level09-hkdf-zeroize lint: `hkdf 0.13` does not define a "
                "`zeroize` Cargo feature; note that `hkdf` inherits zeroization through `hmac`"
            )


def _check_zeroize_on_drop_prose(rel: str, text: str, errors: List[str]) -> None:
    """Reject Level 9 prose claiming manual `impl ZeroizeOnDrop` wipes memory on drop."""
    if not rel.startswith(_L09_DIR_PREFIX):
        return
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                in_fence = True
                fence_char, fence_len, _ = opened
                continue
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
            continue
        if (
            _ZEROIZE_ON_DROP_IMPL_PROSE_RE.search(line)
            and _ZEROIZE_WIPING_CLAIM_RE.search(line)
            and not _ZEROIZE_MARKER_CLARIFICATION_RE.search(line)
        ):
            errors.append(
                f"{rel}:{line_no}: level09-zeroize-on-drop-prose lint: `ZeroizeOnDrop` is an "
                "empty marker trait that generates no `Drop` code; clarify that field types "
                "perform actual wiping in their own `Drop` implementations"
            )


def _check_lease_five_gates(
    rel: str,
    block: CodeBlock,
    code_only: str,
    errors: List[str],
) -> None:
    """Ensure `validate_lease` in Level 9 enforces all five temporal gates."""
    for match in _FN_VALIDATE_LEASE_RE.finditer(code_only):
        body = _extract_fn_body(code_only, match.end())
        required = (
            ("Inactive", "TtlCap")
            if _CALL_CHECK_BOUNDS_RE.search(body)
            else _LEASE_FIVE_GATES
        )
        missing = [gate for gate in required if not re.search(rf"\b{gate}\b", body)]
        if missing:
            errors.append(
                f"{rel}:{block.line_no}: level09-lease-gates lint: `validate_lease` must "
                f"enforce all five time gates (missing: {', '.join(missing)})"
            )


def _check_kek_handle_privacy(
    rel: str,
    block: CodeBlock,
    code_only: str,
    errors: List[str],
) -> None:
    """Ensure `KekHandle` keeps `slot_id` and `key_version` private in Level 9 snippets."""
    for match in _STRUCT_KEK_HANDLE_RE.finditer(code_only):
        body = _extract_fn_body(code_only, match.end())
        if _PUB_KEK_HANDLE_FIELD_RE.search(body):
            errors.append(
                f"{rel}:{block.line_no}: level09-kek-handle-privacy lint: `KekHandle` fields "
                "`slot_id` and `key_version` must remain private (construct via `KekHandle::new`)"
            )


def _check_typ_case_insensitive(rel: str, block: CodeBlock, errors: List[str]) -> None:
    """Reject case-sensitive `.strip_prefix(\"application/\")` in Level 9 RFC 9068 snippets."""
    for raw_line in block.body.splitlines():
        if raw_line.lstrip().startswith("//"):
            continue
        if _CASE_SENSITIVE_APP_PREFIX_RE.search(raw_line):
            errors.append(
                f"{rel}:{block.line_no}: level09-typ-case-insensitive lint: strip the optional "
                '`application/` prefix using ASCII case-insensitive matching per RFC 9068 §2.1'
            )
            return


def verify_level09_security_helper_and_vm_invariants(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Guard against uncalled security helpers, unguarded bytecode loops, no-op verify stubs,
    Level 9 `.unwrap()` calls, unguarded JWT `saturating_sub`, false `hkdf`/`ZeroizeOnDrop`
    claims, incomplete `validate_lease` gates, public `KekHandle` fields, and case-sensitive
    `application/` prefix stripping."""
    rel = md_file.relative_to(repo_root).as_posix()
    _check_hkdf_zeroize_claims(rel, text, errors)
    _check_zeroize_on_drop_prose(rel, text, errors)

    rust_blocks = [
        (block, lex_rust2024_via_audit(block.body).masked_code)
        for block in extract_fenced_blocks(md_file, text, repo_root=repo_root)
        if block.info_tokens
        and block.info_tokens[0].lower() == "rust"
        and not _is_exempt_negative_block(block)
    ]
    if not rust_blocks:
        return

    eddsa_def_block = next(
        (b for b, masked in rust_blocks if _FN_VALIDATE_EDDSA_HDR_RE.search(masked)), None
    )
    if eddsa_def_block is not None:
        if not any(_CALL_VALIDATE_EDDSA_HDR_RE.search(masked) for _, masked in rust_blocks):
            errors.append(
                f"{rel}:{eddsa_def_block.line_no}: level09-security-helper lint: "
                "`validate_eddsa_header` is defined but never called in any Rust snippet"
            )
        for block, masked in rust_blocks:
            for match in _FN_VERIFY_EDDSA_JWT_RE.finditer(masked):
                body = _extract_fn_body(masked, match.end())
                if not _CALL_VALIDATE_EDDSA_HDR_RE.search(body):
                    errors.append(
                        f"{rel}:{block.line_no}: level09-security-helper lint: "
                        "`verify_eddsa_jwt` must call `validate_eddsa_header(&data.header)?`"
                    )

    pre_kms_def_block = next(
        (b for b, masked in rust_blocks if _FN_VALIDATE_ENVELOPE_PRE_KMS_RE.search(masked)), None
    )
    if pre_kms_def_block is not None:
        if not any(_CALL_VALIDATE_ENVELOPE_PRE_KMS_RE.search(masked) for _, masked in rust_blocks):
            errors.append(
                f"{rel}:{pre_kms_def_block.line_no}: level09-security-helper lint: "
                "`validate_envelope_pre_kms` is defined but never called in any Rust snippet"
            )
        for block, masked in rust_blocks:
            for match in _FN_OPEN_RECORD_RE.finditer(masked):
                body = _extract_fn_body(masked, match.end())
                call_m = _CALL_VALIDATE_ENVELOPE_PRE_KMS_RE.search(body)
                unwrap_m = _CALL_UNWRAP_DEK_RE.search(body)
                if call_m is None or (unwrap_m is not None and call_m.start() > unwrap_m.start()):
                    errors.append(
                        f"{rel}:{block.line_no}: level09-security-helper lint: "
                        "`open_record` must call `validate_envelope_pre_kms(...)` before `unwrap_dek`"
                    )

    is_level09 = rel.startswith(_L09_DIR_PREFIX)
    for block, code_only in rust_blocks:
        if _UNGUARDED_BYTECODE_LOOP_RE.search(code_only) and not _EXPLICIT_CODE_LEN_REJECT_RE.search(
            code_only
        ):
            errors.append(
                f"{rel}:{block.line_no}: level09-vm-length-guard lint: "
                "`while ip < code.len() && ip < N` silently skips trailing bytecode without "
                "explicitly rejecting `code.len() > N`"
            )
        for match in _FN_VERIFY_PRODUCER_RE.finditer(code_only):
            fn_name = match.group(1)
            fn_body = _extract_fn_body(code_only, match.end())
            if _VERIFIED_PROGRAM_CTOR_RE.search(fn_body):
                if not (
                    _VERIFY_LEN_CHECK_RE.search(fn_body)
                    and _VERIFY_OPCODE_CHECK_RE.search(fn_body)
                ):
                    errors.append(
                        f"{rel}:{block.line_no}: level09-vm-typestate lint: no-op `{fn_name}` "
                        "stub constructs `VerifiedProgram` without opcode and length verification"
                    )
        outside_producers = _strip_verify_producer_bodies(code_only)
        if _VERIFIED_PROGRAM_CTOR_RE.search(outside_producers):
            errors.append(
                f"{rel}:{block.line_no}: level09-vm-typestate lint: direct `VerifiedProgram` "
                "construction bypasses static verification; obtain it from `verify_program`/`verify`"
            )
        if is_level09 and _UNWRAP_CALL_RE.search(code_only):
            errors.append(
                f"{rel}:{block.line_no}: level09-no-unwrap lint: `.unwrap()` is disallowed in "
                "non-`compile_fail` Level 9 Rust blocks; propagate errors or use `let ... else`"
            )
        if _JWT_SATURATING_SUB_RE.search(code_only) and not _JWT_IAT_LT_EXP_RE.search(code_only):
            errors.append(
                f"{rel}:{block.line_no}: level09-jwt-temporal lint: `exp.saturating_sub(iat)` "
                "lifetime check must explicitly enforce `iat < exp` to reject inverted tokens"
            )
        if is_level09:
            _check_lease_five_gates(rel, block, code_only, errors)
            _check_kek_handle_privacy(rel, block, code_only, errors)
            _check_typ_case_insensitive(rel, block, errors)

