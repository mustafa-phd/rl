"""Generalized toolchain (UBSan / deny.toml) and Level 9 semantic anti-regression guards."""

from __future__ import annotations

import pathlib
import re
import tomllib
from typing import List

from verifier.core import _is_fence_close, _parse_fence_open, extract_fenced_blocks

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
_DECODE_QUIC_VARINT_FN_RE = re.compile(r"\bfn\s+decode_quic_varint\s*\(")
_NON_MINIMAL_REJECT_RE = re.compile(
    r"(?:\b(?:val|value)\s*<\s*min|\bNonCanonical\b|رفض\s+الترميز\s+غير\s+الأدنى)"
)
_RUN_SANDBOX_SIG_RE = re.compile(r"\bfn\s+run_sandbox\s*\(([^)]*)\)")


def _extract_fn_body(code: str, start_idx: int) -> str:
    """Return the braced body slice starting from the first '{' at or after start_idx."""
    brace_start = code.find("{", start_idx)
    if brace_start == -1:
        return ""
    depth = 0
    for idx in range(brace_start, len(code)):
        ch = code[idx]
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
