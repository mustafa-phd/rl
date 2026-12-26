"""Submodule `level10_parity_guardrails` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import List
from verifier.core import (
    COURSE_FORBIDDEN_WORDPRESS_RE, LESSON_FORBIDDEN_MACOS_DARWIN_RE,
    LESSON_FORBIDDEN_WINDOWS_PE_RE, LESSON_INCIDENTAL_MACHO_RE, LESSON_MACHO_TERM_RE,
    README_OUT_OF_SCOPE_DISCLAIMER_RE, _is_fence_close, _parse_fence_open,
    extract_fenced_blocks, strip_fenced_blocks_for_links, strip_line_comments,
)
from verifier.parsers import is_rust_fence_info
from verifier.snapshot import snapshot_read_text

from .let_underscore_drop import (
    _LEVEL_10_BIDI_RANGE_RE, _LEVEL_10_COMPILE_FAIL_DOC_RE, _LEVEL_10_DIR_NAME,
    _LEVEL_10_README_DOCTEST_COUNT_RE, _LEVEL_10_REQUIRED_BIDI_TOKENS,
)


def verify_level10_parity_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 10 Bidi list parity, XDP parity (`ICMP_MIN_HLEN = 8`, `seen_fragment`),
    and `level-10-os-nostd-and-ebpf/README.md` doc-test count parity."""
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.parts[0] != _LEVEL_10_DIR_NAME or rel.suffix != ".md":
        return

    if rel.name == "README.md":
        ex10_src = repo_root / "exercises" / "ex-10-nostd-mmio" / "src"
        if ex10_src.is_dir():
            actual_doctests = 0
            for rs_file in sorted(ex10_src.glob("*.rs")):
                actual_doctests += len(
                    _LEVEL_10_COMPILE_FAIL_DOC_RE.findall(snapshot_read_text(rs_file))
                )
            for line_no, raw_line in strip_fenced_blocks_for_links(text):
                for m in _LEVEL_10_README_DOCTEST_COUNT_RE.finditer(raw_line):
                    claimed = int(m.group(1) or m.group(2))
                    if claimed != actual_doctests:
                        errors.append(
                            f"{rel_posix}:{line_no}: level10-readme-doctest-parity lint: "
                            f"README claims {claimed} compile_fail doctests, but "
                            f"exercises/ex-10-nostd-mmio/src/ has {actual_doctests}"
                        )
        return

    # 1. Bidi control-character list parity (`U+061C`, `U+200E`, `U+200F`).
    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        if _LEVEL_10_BIDI_RANGE_RE.search(raw_line):
            missing_bidi = [
                tok for tok in _LEVEL_10_REQUIRED_BIDI_TOKENS if tok not in raw_line
            ]
            if missing_bidi:
                errors.append(
                    f"{rel_posix}:{line_no}: level10-bidi-parity lint: Bidi control-character "
                    f"list omits {', '.join(missing_bidi)}"
                )

    # 2. XDP parity in Lesson 10.4 (`ICMP_MIN_HLEN = 8`, `seen_fragment`, `is_more_fragments`).
    if rel.name == "04-ebpf-kernel-observability-aya.md":
        if "ICMP_MIN_HLEN = 8" not in text and "ICMP_MIN_HLEN: usize = 8" not in text:
            errors.append(
                f"{rel_posix}:1: level10-xdp-parity lint: missing `ICMP_MIN_HLEN = 8` parity"
            )
        if "seen_fragment" not in text:
            errors.append(
                f"{rel_posix}:1: level10-xdp-parity lint: missing `seen_fragment` duplicate-fragment guard"
            )
        if "is_more_fragments" not in text:
            errors.append(
                f"{rel_posix}:1: level10-xdp-parity lint: missing `is_more_fragments` UDP length guard"
            )
        for stale, label in (
            ("ICMP_MIN_HLEN = 4", "stale `ICMP_MIN_HLEN = 4`"),
            ("(8B/20B/4B)", "stale `(8B/20B/4B)` ICMP header size in diagram"),
            ("l4.len() >= 4", "stale `l4.len() >= 4` ICMP check"),
        ):
            if stale in text:
                errors.append(
                    f"{rel_posix}:1: level10-xdp-parity lint: contains {label} (expected 8 bytes)"
                )


_PRE_RUST_CONTRACT_FENCE_LANGS = frozenset({"protobuf", "proto"})


_L05_03_REL_POSIX = "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md"


_L08_02_REL_POSIX = "level-08-performance-profiling-simd/02-profiling-and-benchmarking.md"


_L08_04_REL_POSIX = "level-08-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md"


_NUMBERED_H2_RE = re.compile(r"^##\s+(\d+)\.\s+")


_UNIX_TS_TOKEN_RE = re.compile(r"\b1(?:_?\d){9}\b")


_EXPIRED_2023_2024_TS_MIN = 1_672_531_200  # 2023-01-01T00:00:00Z


_EXPIRED_2023_2024_TS_MAX = 1_735_689_599  # 2024-12-31T23:59:59Z


_TAUTOLOGICAL_ASSERT_TRUE_RE = re.compile(r"\bassert!\s*\(\s*true\s*\)")


_TAUTOLOGICAL_ASSERT_EQ_RE = re.compile(r"\bassert_eq!\s*\(\s*([^,;()]+?)\s*,\s*([^,;()]+?)\s*\)")


_TAUTOLOGICAL_SQLI_ASSERT_RE = re.compile(
    r"""\bassert!\s*\([^\n;]*\.contains\s*\(\s*"[^"]*(?:OR\s+1\s*=\s*1|'\s*OR\s*'1'\s*=\s*'1|UNION\s+SELECT)[^"]*"\s*\)""",
    re.I,
)


_L08_02_MACOS_PROFILER_RE = re.compile(
    r"\b(?:macOS|Apple|Xcode|Instruments|Time\s+Profiler|dtrace|xcrun|kdebug|apple-darwin)\b",
    re.I,
)


_L08_04_ADD_AVX2_FN_RE = re.compile(r"\bfn\s+(add_avx2|add_slices_i32_avx2)\s*\(")


_L08_04_NEXT_FN_RE = re.compile(r"\bfn\s+[A-Za-z_]\w*\s*(?:<[^>]*>)?\s*\(")


_L08_04_TAIL_HANDLING_RE = re.compile(
    r"\b(?:ar|a_rem|rem|tail|add_slices_i32_scalar)\b",
)


def verify_excluded_platform_domains(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject excluded Windows PE/COFF & MSVC, macOS/XNU/apple-darwin/Mach-O, and WordPress terms across lessons, READMEs, and مصادر.txt."""
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    is_root_readme = rel == pathlib.Path("README.md")

    in_fence = False
    fence_char = ""
    fence_len = 0
    for line_no, line in enumerate(text.splitlines(), 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
        elif _is_fence_close(line, fence_char, fence_len):
            in_fence = False
            continue

        allow_readme_out_of_scope_disclaimer = is_root_readme and bool(
            README_OUT_OF_SCOPE_DISCLAIMER_RE.match(line)
        )

        for m_win in LESSON_FORBIDDEN_WINDOWS_PE_RE.finditer(line):
            errors.append(
                f"{rel_posix}:{line_no}: excluded-platform-domain lint: forbidden Windows "
                f"PE/COFF or MSVC reference `{m_win.group(0)}` in {rel_posix}; keep binary analysis "
                "focused on Linux ELF / portable Rust"
            )
        for m_mac in LESSON_FORBIDDEN_MACOS_DARWIN_RE.finditer(line):
            if allow_readme_out_of_scope_disclaimer and m_mac.group(0).lower() == "xnu":
                continue
            errors.append(
                f"{rel_posix}:{line_no}: excluded-platform-domain lint: forbidden macOS/XNU/Darwin "
                f"reference `{m_mac.group(0)}` in {rel_posix}"
            )
        if LESSON_MACHO_TERM_RE.search(line):
            stripped = line.strip()
            is_incidental = (
                not in_fence
                and not stripped.startswith("#")
                and bool(LESSON_INCIDENTAL_MACHO_RE.search(line))
            )
            if not is_incidental:
                errors.append(
                    f"{rel_posix}:{line_no}: excluded-platform-domain lint: forbidden Mach-O "
                    f"teaching content in {rel_posix}; keep binary format instruction focused on Linux ELF"
                )
        for m_wp in COURSE_FORBIDDEN_WORDPRESS_RE.finditer(line):
            errors.append(
                f"{rel_posix}:{line_no}: excluded-platform-domain lint: forbidden WordPress "
                f"reference `{m_wp.group(0)}` in {rel_posix}"
            )


def verify_level05_03_regression_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Permanent anti-regression gate for Level 5.3 (`03-auth-oauth2-oidc-jwt-paseto.md`):
    1. Numbered H2 headings (`## N. ...`) must increment consecutively without skips.
    2. No hardcoded expired 2023/2024 Unix timestamps in non-test token examples.
    3. No tautological assertions or tautological SQLi string-containment assertions.
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if rel_posix != _L05_03_REL_POSIX:
        return

    # 1. Sequential numbered H2 headings (no skipped numbers)
    expected_num = 1
    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        m_h2 = _NUMBERED_H2_RE.match(raw_line.strip())
        if not m_h2:
            continue
        actual_num = int(m_h2.group(1))
        if actual_num != expected_num:
            errors.append(
                f"{rel_posix}:{line_no}: level05-03-regression lint: numbered H2 heading "
                f"`## {actual_num}.` breaks consecutive numbering (expected `## {expected_num}.`)"
            )
        expected_num = actual_num + 1

    # 2 & 3. Expired 2023/2024 Unix timestamps & tautological SQLi assertions in Rust blocks
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        tokens = block.info_tokens
        if "compile_fail" in tokens or "// ❌" in block.body:
            continue
        code_no_comments = strip_line_comments(block.body)
        if not code_no_comments.strip():
            continue

        is_det_test = (
            "deterministic-clock-test" in block.body
            or "#[test]" in code_no_comments
            or "#[cfg(test)]" in code_no_comments
        )
        if not is_det_test:
            for m_ts in _UNIX_TS_TOKEN_RE.finditer(code_no_comments):
                ts_val = int(m_ts.group(0).replace("_", ""))
                if _EXPIRED_2023_2024_TS_MIN <= ts_val <= _EXPIRED_2023_2024_TS_MAX:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level05-03-regression lint: hardcoded "
                        f"expired 2023/2024 Unix timestamp `{m_ts.group(0)}` in token example; "
                        "compute live timestamps via `SystemTime::now()`"
                    )
                    break

        if _TAUTOLOGICAL_ASSERT_TRUE_RE.search(code_no_comments):
            errors.append(
                f"{rel_posix}:{block.line_no}: level05-03-regression lint: tautological "
                "`assert!(true)` in Level 5.3 example"
            )
        for m_eq in _TAUTOLOGICAL_ASSERT_EQ_RE.finditer(code_no_comments):
            lhs = " ".join(m_eq.group(1).split())
            rhs = " ".join(m_eq.group(2).split())
            if lhs == rhs:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level05-03-regression lint: tautological "
                    f"`assert_eq!({lhs}, {rhs})` compares identical expressions"
                )
        m_sqli = _TAUTOLOGICAL_SQLI_ASSERT_RE.search(code_no_comments)
        if m_sqli:
            errors.append(
                f"{rel_posix}:{block.line_no}: level05-03-regression lint: tautological SQLi "
                "string-containment assertion; demonstrate parameterized binding instead"
            )
