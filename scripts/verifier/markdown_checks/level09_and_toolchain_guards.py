"""Generalized toolchain (UBSan / deny.toml) and Level 9 semantic anti-regression guards."""

from __future__ import annotations

import pathlib
from verifier.snapshot import (
    ParsedMarkdownDoc, TOMLDecodeError, get_parsed_markdown_doc, load_toml_text, snapshot_rel_posix,
)
import re
from typing import Dict, List, Sequence, Set, Tuple, Optional

from verifier.core.shared_patterns import FN_LOWER_NAME_RE
from verifier.core import (
    CodeBlock, UNWRAP_DEK_CALL_RE, find_matching_paren_end, skip_balanced_delims, split_top_level_commas,
)
from verifier.rust_audit import (
    extract_fn_body, extract_fn_decl_and_body_spans, lex_rust2024_via_audit, symbol_index_via_audit,
)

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
_NON_MINIMAL_REJECT_RE = re.compile(
    r"(?:\b(?:val|value)\s*<\s*min|\bNonCanonical\b|رفض\s+الترميز\s+غير\s+الأدنى)"
)
_FN_RUN_SANDBOX_NAME_RE = re.compile(r"\bfn\s+run_sandbox\b")
_CALL_VALIDATE_EDDSA_HDR_RE = re.compile(r"(?<!fn\s)\bvalidate_eddsa_header\s*(?:::<[^>]*>)?\s*\(")
_CALL_VALIDATE_ENVELOPE_PRE_KMS_RE = re.compile(r"(?<!fn\s)\bvalidate_envelope_pre_kms\s*(?:::<[^>]*>)?\s*\(")
_UNGUARDED_BYTECODE_LOOP_RE = re.compile(r"\bwhile\s+ip\s*<\s*code\.len\(\)\s*&&\s*ip\s*<\s*\d+\b")
_EXPLICIT_CODE_LEN_REJECT_RE = re.compile(r"\bcode\.len\(\)\s*(?:>|<=)\s*\d+\b")
_VP_IMPL_FALLBACK_RE = re.compile(r"\bimpl\b[^{;]*\bVerifiedProgram\b[^{;]*\{")
_VERIFIED_PROGRAM_CTOR_RE = re.compile(r"\bVerifiedProgram\s*[({]")
_VERIFY_LEN_CHECK_RE = re.compile(
    r"(?:\.len\s*\(\s*\)\s*(?:<=?|>=?)|(?:<=?|>=?)\s*[A-Za-z_][A-Za-z0-9_]*\.len\s*\(\s*\))"
)
_VERIFY_OPCODE_CHECK_RE = re.compile(r"\b(?:decode(?:_[A-Za-z0-9_]+)?|match|while|for)\b")
_VERIFY_SELF_CTOR_RE = re.compile(r"\bSelf\s*[({]")
_UNWRAP_OR_EXPECT_CALL_RE = re.compile(r"\.\s*(?:unwrap\s*\(\s*\)|expect\s*\()")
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
_EXEMPT_NEGATIVE_INFO_TOKENS = frozenset({"compile_fail", "runtime_fail", "ignore", "no_run"})
_FN_VALIDATE_LEASE_RE = re.compile(r"\bfn\s+validate_lease\b")
_CALL_CHECK_BOUNDS_RE = re.compile(r"(?<!fn\s)\bcheck_bounds\s*\(")
_LEASE_FIVE_GATES = ("Inverted", "Future", "Expired", "Inactive", "TtlCap")
_STRUCT_KEK_HANDLE_RE = re.compile(r"\bstruct\s+KekHandle\b")
_PUB_KEK_HANDLE_FIELD_RE = re.compile(
    r"\bpub(?:\s*\([^)]*\))?\s+(?:slot_id|key_version)\s*:(?!:)"
)
_CASE_SENSITIVE_APP_PREFIX_RE = re.compile(
    r'\.\s*strip_prefix\s*\(\s*"application/"\s*,?\s*\)', re.DOTALL
)
_ZEROIZE_ON_DROP_IMPL_PROSE_RE = re.compile(r"\bimpl\s+ZeroizeOnDrop\b")
_ZEROIZE_WIPING_CLAIM_RE = re.compile(
    r"(?:مسح|تصفير|\bwipes?\b|\bzeroizes?\b|\bclears?\b)",
    re.IGNORECASE,
)
_ZEROIZE_MARKER_CLARIFICATION_RE = re.compile(
    r"(?:علامية|marker\s+trait|لا\s+تولّ?د|does\s+not\s+generate|no\s+`?Drop`?)",
    re.IGNORECASE,
)
_CROSS_BLOCK_FN_DEF_RE = FN_LOWER_NAME_RE
_CROSS_BLOCK_SELF_PARAM_RE = re.compile(r"^(?:&\s*(?:mut\s+)?|mut\s+)?self(?:\s*:|$)")
_CROSS_BLOCK_SKIP_FN_NAMES: frozenset[str] = frozenset(
    {"main", "new", "default", "from", "try_from", "into", "fmt", "drop", "clone", "eq", "cmp", "hash"}
)


_DOC_RUSTC_NO_UBSAN_RE = re.compile(
    r"(?:لا يوفّ?ر\s+`?rustc`?\s+الخيار\s+`?-Z\s*sanitizer=undefined`?|"
    r"rustc\s+does not (?:support|provide)\s+`?-Z\s*sanitizer=undefined`?|"
    r"يقتصر\s+`?UBSan`?\s+على\s+[^.\n]*(?:C/C\+\+|Clang|GCC|FFI))",
    re.IGNORECASE,
)


def verify_no_rustc_ubsan_recommendation(
    md_file: pathlib.Path, text: str, repo_root: pathlib.Path, errors: List[str],
    *, rel_posix: Optional[str] = None, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Ban recommending UBSan (`-Z sanitizer=undefined`) as a rustc sanitizer across all levels."""
    rel = (rel_posix or snapshot_rel_posix(md_file, repo_root))
    doc_clarifies_no_rustc_ubsan = bool(_DOC_RUSTC_NO_UBSAN_RE.search(text))
    view = doc if doc is not None else get_parsed_markdown_doc(md_file, text)

    for start_line, _fence_len, info, body, _end_line in view.raw_fenced_blocks:
        fence_lang = info.split()[0].lower() if info.split() else ""
        if fence_lang in {"c", "cpp", "c++"}:
            continue
        for offset, line in enumerate(body.splitlines(), start=1):
            if _Z_SANITIZER_UNDEFINED_RE.search(line):
                errors.append(
                    f"{rel}:{start_line + offset}: rustc-ubsan-ban lint: `-Z sanitizer=undefined` is not "
                    "a supported rustc sanitizer flag; use Miri/ASan/MSan/LSan/TSan for Rust "
                    "and reserve UBSan for C/C++ FFI compiled with Clang/GCC"
                )

    for line_no, line in view.non_fenced_lines:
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
    md_file: pathlib.Path, text: str, repo_root: pathlib.Path, errors: List[str],
    *, rel_posix: Optional[str] = None, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Validate fenced `deny.toml` TOML blocks and reject removed `version = 2` key."""
    rel = (rel_posix or snapshot_rel_posix(md_file, repo_root))
    parsed = doc if doc is not None else get_parsed_markdown_doc(md_file, text)
    for block in parsed.code_blocks:
        if not block.info_tokens or block.info_tokens[0].lower() != "toml":
            continue
        has_hint = bool(_DENY_TOML_HINT_RE.search(block.body))
        try:
            parsed = load_toml_text(block.body)
        except TOMLDecodeError as exc:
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


def _run_sandbox_param_groups(raw_body: str, masked: str) -> List[Tuple[str, ...]]:
    """Return parameter-type tuples for each `run_sandbox` fn via AST symbols or balanced fallback."""
    sym_idx = symbol_index_via_audit(raw_body)
    if sym_idx.parse_ok:
        return [fn.param_types for fn in sym_idx.functions if fn.name == "run_sandbox"]
    groups: List[Tuple[str, ...]] = []
    for match in _FN_RUN_SANDBOX_NAME_RE.finditer(masked):
        pos = _skip_optional_generics(masked, match.end())
        close_idx = find_matching_paren_end(masked, pos) if pos < len(masked) and masked[pos] == "(" else None
        if close_idx is not None:
            groups.append((masked[pos + 1 : close_idx - 1],))
    return groups


def verify_level09_quic_varint_and_vm_guards(
    md_file: pathlib.Path, text: str, repo_root: pathlib.Path, errors: List[str],
    *, rel_posix: Optional[str] = None, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Guard RFC 9000 §16 QUIC varint accuracy in 9.1 and VerifiedProgram run_sandbox in 9.5."""
    rel = (rel_posix or snapshot_rel_posix(md_file, repo_root))
    if rel == _L09_01_REL:
        if "0x4025" not in text and "[0x40, 0x25]" not in text:
            errors.append(
                f"{rel}:1: level09-quic-varint lint: Lesson 9.1 must document RFC 9000 §16 "
                "non-minimal varint example `0x4025` / `[0x40, 0x25]` for value 37"
            )
        parsed = doc if doc is not None else get_parsed_markdown_doc(md_file, text)
        for block in parsed.rust_blocks:
            masked = lex_rust2024_via_audit(block.body).masked_code
            for fn_name, _ds, bs, be in extract_fn_decl_and_body_spans(masked, already_masked=True):
                if fn_name == "decode_quic_varint" and _NON_MINIMAL_REJECT_RE.search(masked[bs:be]):
                    errors.append(
                        f"{rel}:{block.line_no}: level09-quic-varint lint: `decode_quic_varint` must accept "
                        "non-minimal RFC 9000 §16 encodings (enforce minimal encoding in `decode_quic_frame_type` instead)"
                    )
    elif rel == _L09_05_REL:
        parsed = doc if doc is not None else get_parsed_markdown_doc(md_file, text)
        for block in parsed.rust_blocks:
            masked = lex_rust2024_via_audit(block.body).masked_code
            for param_types in _run_sandbox_param_groups(block.body, masked):
                if not any("VerifiedProgram" in pt for pt in param_types):
                    errors.append(
                        f"{rel}:{block.line_no}: level09-vm-typestate lint: `run_sandbox` must "
                        "accept `&VerifiedProgram` rather than raw unverified `&[u8]` bytecode"
                    )


def _strip_verify_producer_bodies(code: str, spans: Sequence[Tuple[str, int, int, int]]) -> str:
    """Mask bodies of `fn verify_program`/`fn verify` (preserving newlines) so valid ctors are exempt."""
    out = code
    for fn_name, _ds, bs, be in reversed(spans):
        if fn_name in ("verify_program", "verify"):
            out = out[:bs] + re.sub(r"[^\n]", " ", out[bs:be]) + out[be:]
    return out


def _has_self_ctor_in_vp_impl(outside_producers: str, raw_body: str) -> bool:
    """Return True if `Self(...)`/`Self { ... }` appears inside any `impl VerifiedProgram` block."""
    if "VerifiedProgram" not in outside_producers or not _VERIFY_SELF_CTOR_RE.search(outside_producers):
        return False
    sym_idx = symbol_index_via_audit(raw_body)
    if sym_idx.parse_ok:
        lines = outside_producers.splitlines()
        return any(
            im.self_ty == "VerifiedProgram"
            and _VERIFY_SELF_CTOR_RE.search("\n".join(lines[max(0, im.start_line - 1) : im.end_line]))
            for im in sym_idx.impls
        )
    for m in _VP_IMPL_FALLBACK_RE.finditer(outside_producers):
        end_after = skip_balanced_delims(outside_producers, m.end() - 1, "{", "}")
        if end_after is not None and _VERIFY_SELF_CTOR_RE.search(outside_producers[m.end() : end_after - 1]):
            return True
    return False


def _is_exempt_negative_block(block: CodeBlock) -> bool:
    """Return True only when fence info tokens mark a non-compiled or expected-fail block."""
    return bool(_EXEMPT_NEGATIVE_INFO_TOKENS.intersection(tok.lower() for tok in block.info_tokens))


def _check_hkdf_zeroize_claims(rel: str, lines: Tuple[str, ...], errors: List[str]) -> None:
    """Reject Level 9 claims that `hkdf 0.13` enables a `zeroize` Cargo feature."""
    if not rel.startswith(_L09_DIR_PREFIX):
        return
    for line_no, line in enumerate(lines, start=1):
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


_RETIRED_FOUR_STEP_PHRASING_RE = re.compile(
    r"(?:القالب\s+الرباعي\s+الصارم|النموذج\s+التعليمي\s+ذو\s+الأربع\s+خطوات|"
    r"rigid\s+4-step\s+template|mandatory\s+4-step\s+walkthrough)",
    re.IGNORECASE,
)
_RETIRED_15_LINE_CAP_RE = re.compile(r"(?:في\s+15\s+سطر[ًًا]+|15\s+سطر[ًًا]+|(?:hard\s+)?15-line\s+cap)", re.IGNORECASE)
_UNCHECKED_LEN_AS_U32_RE = re.compile(r"\.len\s*\(\s*\)\s+as\s+u32\b")


def _check_zeroize_on_drop_prose(rel: str, parsed: ParsedMarkdownDoc, errors: List[str]) -> None:
    """Reject retired 15-line cap framing in headings/maps, retired 4-step phrasing, and false ZeroizeOnDrop prose."""
    is_l09 = rel.startswith(_L09_DIR_PREFIX)
    for line_no, line in parsed.non_fenced_lines:
        s = line.lstrip()
        if (s.startswith("#") or "خريطة الدرس" in line) and _RETIRED_15_LINE_CAP_RE.search(line):
            errors.append(
                f"{rel}:{line_no}: level09-retired-15line-cap lint: retired 15-line cap framing "
                "is disallowed in lesson headings and opening maps"
            )
        if not is_l09:
            continue
        if _RETIRED_FOUR_STEP_PHRASING_RE.search(line):
            errors.append(
                f"{rel}:{line_no}: level09-retired-4step lint: retired rigid 4-step template "
                "phrasing is disallowed; explain concepts naturally"
            )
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
    rel: str, block: CodeBlock, code_only: str, errors: List[str],
) -> None:
    """Ensure `validate_lease` in Level 9 enforces all five temporal gates."""
    for match in _FN_VALIDATE_LEASE_RE.finditer(code_only):
        body = extract_fn_body(code_only, match.end(), already_masked=True)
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
    rel: str, block: CodeBlock, code_only: str, errors: List[str],
) -> None:
    """Ensure `KekHandle` keeps `slot_id` and `key_version` private in Level 9 snippets."""
    for match in _STRUCT_KEK_HANDLE_RE.finditer(code_only):
        body = extract_fn_body(code_only, match.end(), already_masked=True)
        if _PUB_KEK_HANDLE_FIELD_RE.search(body):
            errors.append(
                f"{rel}:{block.line_no}: level09-kek-handle-privacy lint: `KekHandle` fields "
                "`slot_id` and `key_version` must remain private (construct via `KekHandle::new`)"
            )


def _blank_comments_preserve_strings(body: str, comment_spans: Sequence[object]) -> str:
    """Replace lexed comment spans with spaces while keeping string literals intact."""
    if not comment_spans:
        return body
    chars = list(body)
    n = len(chars)
    for cspan in comment_spans:
        for idx in range(int(getattr(cspan, "start", 0)), min(int(getattr(cspan, "end", 0)), n)):
            if chars[idx] not in ("\n", "\r"):
                chars[idx] = " "
    return "".join(chars)


def _check_typ_case_insensitive(
    rel: str, block: CodeBlock, comment_spans: Sequence[object], errors: List[str]
) -> None:
    """Reject case-sensitive `.strip_prefix(\"application/\")` across single/multiline chains."""
    uncommented = _blank_comments_preserve_strings(block.body, comment_spans)
    if _CASE_SENSITIVE_APP_PREFIX_RE.search(uncommented):
        errors.append(
            f"{rel}:{block.line_no}: level09-typ-case-insensitive lint: strip the optional "
            '`application/` prefix using ASCII case-insensitive matching per RFC 9068 §2.1'
        )


def verify_level09_security_helper_and_vm_invariants(
    md_file: pathlib.Path, text: str, repo_root: pathlib.Path, errors: List[str],
    *, rel_posix: Optional[str] = None, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Guard against uncalled security helpers, unguarded bytecode loops, no-op verify stubs,
    Level 9 `.unwrap()` calls, unguarded JWT `saturating_sub`, false `hkdf`/`ZeroizeOnDrop`
    claims, incomplete `validate_lease` gates, public `KekHandle` fields, and case-sensitive
    `application/` prefix stripping."""
    rel = (rel_posix or snapshot_rel_posix(md_file, repo_root))
    parsed = doc if doc is not None else get_parsed_markdown_doc(md_file, text)
    _check_hkdf_zeroize_claims(rel, parsed.lines, errors)
    _check_zeroize_on_drop_prose(rel, parsed, errors)
    lexed_blocks = [
        (block, lex.masked_code, lex.comment_spans, extract_fn_decl_and_body_spans(lex.masked_code, already_masked=True))
        for block in parsed.rust_blocks
        if not _is_exempt_negative_block(block)
        for lex in (lex_rust2024_via_audit(block.body),)
    ]
    if not lexed_blocks:
        return

    eddsa_def_block = next(
        (b for b, _, _, spans in lexed_blocks if any(n == "validate_eddsa_header" for n, *_ in spans)), None
    )
    if eddsa_def_block is not None:
        if not any(_CALL_VALIDATE_EDDSA_HDR_RE.search(masked) for _, masked, _, _ in lexed_blocks):
            errors.append(
                f"{rel}:{eddsa_def_block.line_no}: level09-security-helper lint: "
                "`validate_eddsa_header` is defined but never called in any Rust snippet"
            )
        for block, masked, _, spans in lexed_blocks:
            for fn_name, _ds, bs, be in spans:
                if fn_name == "verify_eddsa_jwt" and not _CALL_VALIDATE_EDDSA_HDR_RE.search(masked[bs:be]):
                    errors.append(
                        f"{rel}:{block.line_no}: level09-security-helper lint: "
                        "`verify_eddsa_jwt` must call `validate_eddsa_header(&data.header)?`"
                    )

    pre_kms_def_block = next(
        (b for b, _, _, spans in lexed_blocks if any(n == "validate_envelope_pre_kms" for n, *_ in spans)), None
    )
    if pre_kms_def_block is not None:
        if not any(_CALL_VALIDATE_ENVELOPE_PRE_KMS_RE.search(masked) for _, masked, _, _ in lexed_blocks):
            errors.append(
                f"{rel}:{pre_kms_def_block.line_no}: level09-security-helper lint: "
                "`validate_envelope_pre_kms` is defined but never called in any Rust snippet"
            )
        for block, masked, _, spans in lexed_blocks:
            for fn_name, _ds, bs, be in spans:
                if fn_name != "open_record":
                    continue
                body = masked[bs:be]
                call_m = _CALL_VALIDATE_ENVELOPE_PRE_KMS_RE.search(body)
                unwrap_m = UNWRAP_DEK_CALL_RE.search(body)
                if call_m is None or (unwrap_m is not None and call_m.start() > unwrap_m.start()):
                    errors.append(
                        f"{rel}:{block.line_no}: level09-security-helper lint: "
                        "`open_record` must call `validate_envelope_pre_kms(...)` before `unwrap_dek`"
                    )

    is_level09 = rel.startswith(_L09_DIR_PREFIX)
    for block, code_only, comment_spans, spans in lexed_blocks:
        if _UNGUARDED_BYTECODE_LOOP_RE.search(code_only) and not _EXPLICIT_CODE_LEN_REJECT_RE.search(code_only):
            errors.append(
                f"{rel}:{block.line_no}: level09-vm-length-guard lint: `while ip < code.len() && ip < N` "
                "silently skips trailing bytecode without explicitly rejecting `code.len() > N`"
            )
        has_verified_prog = "VerifiedProgram" in code_only
        for fn_name, _ds, bs, be in spans:
            if fn_name not in ("verify_program", "verify"):
                continue
            fn_body = code_only[bs:be]
            constructs_vp = bool(_VERIFIED_PROGRAM_CTOR_RE.search(fn_body)) or (
                has_verified_prog and bool(_VERIFY_SELF_CTOR_RE.search(fn_body))
            )
            if constructs_vp and not (_VERIFY_LEN_CHECK_RE.search(fn_body) and _VERIFY_OPCODE_CHECK_RE.search(fn_body)):
                errors.append(
                    f"{rel}:{block.line_no}: level09-vm-typestate lint: no-op `{fn_name}` "
                    "stub constructs `VerifiedProgram` without opcode and length verification"
                )
        outside_producers = _strip_verify_producer_bodies(code_only, spans)
        if _VERIFIED_PROGRAM_CTOR_RE.search(outside_producers) or _has_self_ctor_in_vp_impl(outside_producers, block.body):
            errors.append(
                f"{rel}:{block.line_no}: level09-vm-typestate lint: direct `VerifiedProgram` "
                "construction bypasses static verification; obtain it from `verify_program`/`verify`"
            )
        if is_level09 and _UNWRAP_OR_EXPECT_CALL_RE.search(code_only):
            errors.append(
                f"{rel}:{block.line_no}: level09-no-unwrap lint: `.unwrap()` / `.expect(...)` is "
                "disallowed in compiled Level 9 Rust blocks; propagate errors or use `let ... else`"
            )
        if _JWT_SATURATING_SUB_RE.search(code_only) and not _JWT_IAT_LT_EXP_RE.search(code_only):
            errors.append(
                f"{rel}:{block.line_no}: level09-jwt-temporal lint: `exp.saturating_sub(iat)` "
                "lifetime check must explicitly enforce `iat < exp` to reject inverted tokens"
            )
        if is_level09:
            if _UNCHECKED_LEN_AS_U32_RE.search(code_only):
                errors.append(
                    f"{rel}:{block.line_no}: level09-checked-len-cast lint: unchecked `.len() as u32` "
                    "cast is disallowed in Level 9; use `u32::try_from(...len())` instead"
                )
            _check_lease_five_gates(rel, block, code_only, errors)
            _check_kek_handle_privacy(rel, block, code_only, errors)
            _check_typ_case_insensitive(rel, block, comment_spans, errors)


def _skip_optional_generics(code: str, pos: int) -> int:
    """Advance past whitespace and an optional `<...>` generic parameter list."""
    n = len(code)
    while pos < n and code[pos].isspace():
        pos += 1
    if pos < n and code[pos] == "<":
        depth = 0
        while pos < n:
            if code[pos] == "<":
                depth += 1
            elif code[pos] == ">" and not (pos > 0 and code[pos - 1] == "-"):
                depth -= 1
                if depth == 0:
                    pos += 1
                    break
            pos += 1
        while pos < n and code[pos].isspace():
            pos += 1
    return pos


def _extract_free_fn_arities(masked: str) -> Dict[str, int]:
    """Return `{fn_name: param_count}` for non-method `fn` definitions in `masked`."""
    arities: Dict[str, int] = {}
    for m in _CROSS_BLOCK_FN_DEF_RE.finditer(masked):
        fn_name = m.group(1)
        if fn_name in _CROSS_BLOCK_SKIP_FN_NAMES:
            continue
        pos = _skip_optional_generics(masked, m.end())
        if pos >= len(masked) or masked[pos] != "(":
            continue
        close_idx = find_matching_paren_end(masked, pos)
        if close_idx is None or close_idx <= pos + 1:
            continue
        params = [p.strip() for p in split_top_level_commas(masked[pos + 1 : close_idx - 1]) if p.strip()]
        if params and _CROSS_BLOCK_SELF_PARAM_RE.match(params[0]):
            continue
        arities[fn_name] = len(params)
    return arities


def _check_block_against_known_arities(
    rel: str,
    block: CodeBlock,
    masked: str,
    local_defs: Set[str],
    known_defs: Dict[str, Tuple[int, int]],
    errors: List[str],
) -> None:
    """Compare function-pointer params and direct free calls in `masked` against earlier `###` defs."""
    for fn_name, (def_arity, def_line) in known_defs.items():
        if fn_name in local_defs or fn_name not in masked:
            continue
        fp_re = re.compile(rf"\b{re.escape(fn_name)}\s*:\s*fn\s*\(")
        for fp_m in fp_re.finditer(masked):
            close_idx = find_matching_paren_end(masked, fp_m.end() - 1)
            if close_idx is None or close_idx <= fp_m.end():
                continue
            fp_params = [
                p.strip() for p in split_top_level_commas(masked[fp_m.end() : close_idx - 1]) if p.strip()
            ]
            if len(fp_params) != def_arity:
                errors.append(
                    f"{rel}:{block.line_no}: cross-block-signature-arity lint: function-pointer "
                    f"parameter `{fn_name}: fn(...)` expects {len(fp_params)} parameter(s), but "
                    f"`fn {fn_name}` defined at line {def_line} takes {def_arity} parameter(s)"
                )
        call_re = re.compile(rf"(?<![.\w:])\b{re.escape(fn_name)}\s*(?:::<[^>]*>)?\s*\(")
        for call_m in call_re.finditer(masked):
            prefix = masked[max(0, call_m.start() - 12) : call_m.start()]
            if re.search(r"\bfn\s+$", prefix):
                continue
            close_idx = find_matching_paren_end(masked, call_m.end() - 1)
            if close_idx is None or close_idx <= call_m.end():
                continue
            call_args = [
                a.strip() for a in split_top_level_commas(masked[call_m.end() : close_idx - 1]) if a.strip()
            ]
            if len(call_args) != def_arity:
                errors.append(
                    f"{rel}:{block.line_no}: cross-block-signature-arity lint: call `{fn_name}(...)` "
                    f"passes {len(call_args)} argument(s), but `fn {fn_name}` defined at line "
                    f"{def_line} takes {def_arity} parameter(s)"
                )


def verify_cross_block_signature_arity(
    md_file: pathlib.Path, text: str, repo_root: pathlib.Path, errors: List[str],
    *, rel_posix: Optional[str] = None, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Verify `fn name(...)` definitions match function-pointer parameters and direct free calls
    across consecutive Rust blocks within the same `###` section."""
    rel = (rel_posix or snapshot_rel_posix(md_file, repo_root))
    view = doc if doc is not None else get_parsed_markdown_doc(md_file, text)
    h3_ranges: List[Tuple[int, int]] = []
    headings = [
        (ln, raw.lstrip())
        for ln, raw in view.non_fenced_lines
        if raw.lstrip().startswith(("## ", "### "))
    ]
    total_lines = len(view.lines)
    for idx, (h_ln, h_txt) in enumerate(headings):
        if not h_txt.startswith("### "):
            continue
        end_ln = headings[idx + 1][0] if idx + 1 < len(headings) else total_lines + 1
        h3_ranges.append((h_ln, end_ln))
    if not h3_ranges:
        return

    rust_blocks = [b for b in view.rust_blocks if not _is_exempt_negative_block(b)]
    for sec_start, sec_end in h3_ranges:
        sec_blocks = [b for b in rust_blocks if sec_start < b.line_no < sec_end]
        if len(sec_blocks) < 2:
            continue
        known_defs: Dict[str, Tuple[int, int]] = {}
        for block in sec_blocks:
            masked = lex_rust2024_via_audit(block.body).masked_code
            local_arities = _extract_free_fn_arities(masked)
            if known_defs:
                _check_block_against_known_arities(
                    rel, block, masked, set(local_arities.keys()), known_defs, errors
                )
            for fn_name, arity in local_arities.items():
                known_defs[fn_name] = (arity, block.line_no)

