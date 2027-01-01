"""Submodule `level10_parity_guardrails` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional
from verifier.core import (
    COURSE_FORBIDDEN_WORDPRESS_RE,
    LESSON_FORBIDDEN_MACOS_DARWIN_RE,
    LESSON_FORBIDDEN_WINDOWS_PE_RE,
    LESSON_INCIDENTAL_MACHO_RE,
    LESSON_MACHO_TERM_RE,
    README_OUT_OF_SCOPE_DISCLAIMER_RE,
    extract_braced_span,
    NUMBERED_H2_PREFIX_RE,
)
from verifier.core.shared_patterns import ARABIC_WORD_RE
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import lex_rust2024_via_audit, strip_line_comments
from verifier.snapshot import ParsedMarkdownDoc, snapshot_glob_files, snapshot_is_dir, snapshot_read_text, get_active_snapshot, snapshot_rel_posix, get_parsed_markdown_doc

from .let_underscore_drop import (
    _LEVEL_10_BIDI_RANGE_RE, _LEVEL_10_COMPILE_FAIL_DOC_RE, _LEVEL_10_DIR_NAME,
    _LEVEL_10_README_DOCTEST_COUNT_RE, _LEVEL_10_REQUIRED_BIDI_TOKENS,
)
from .level10_extra_guardrails import (
    _verify_level10_04_guardrails, verify_level10_01_qemu_workflow,
    verify_level10_01_unsafe_count, verify_level10_02b_delay_ns_guards,
    verify_level10_02b_mock_driver_invocations, verify_level10_02b_real_hal_mocks,
    verify_level10_common_code_hygiene,
)
from .level10_xdp_mmio_guardrails import (
    verify_level10_04_xdp_operational_safety,
    verify_level10_parity_extensions,
    verify_level10_repr_align_layout_guard,
)


def _verify_level10_01_guardrails(
    file_path: pathlib.Path, text: str, rel_posix: str, errors: List[str],
    *, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce Lesson 10.1 `FixedVec` stack-backed snippet and accurate `#[forbid(unsafe_code)]` scope."""
    has_headings = bool(re.search(r"^#+\s+", text, re.M))
    has_fixed_vec = False
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.code_blocks:
        if not is_rust_fence_info(block.info):
            continue
        code = strip_line_comments(block.body)
        if "struct FixedVec" in code and "fn push(" in code:
            has_fixed_vec = True
            break
    if has_headings and not has_fixed_vec:
        errors.append(
            f"{rel_posix}:1: level10-01-parity lint: Lesson 10.1 must include a `FixedVec` "
            "stack-backed snippet demonstrating fallible `push`"
        )

    has_scope_line = False
    for line_no, raw in parsed.non_fenced_lines:
        if "forbid(unsafe_code)" in raw and "level-10-nostd" in raw:
            has_scope_line = True
            for req_mod in ("fixed_buf", "frame", "hal", "sandbox", "xdp", "mmio"):
                if req_mod not in raw:
                    errors.append(
                        f"{rel_posix}:{line_no}: level10-01-unsafe-scope lint: `#[forbid(unsafe_code)]` "
                        f"scope summary for `level-10-nostd` must accurately mention `{req_mod}`"
                    )
    if has_headings and not has_scope_line:
        errors.append(
            f"{rel_posix}:1: level10-01-unsafe-scope lint: Lesson 10.1 must accurately document "
            "`#[forbid(unsafe_code)]` module scope on `level-10-nostd` (including `mmio` exclusion)"
        )


_L10_02_MMIO_COPY_RES = (
    re.compile(r"\bstruct\s+(MmioReg|HwCell)\s*<[^>]*\bT\s*:\s*(?:[^,>]*\+\s*)?Copy\b"),
    re.compile(r"\bstruct\s+(MmioReg|HwCell)\b[^{;]*\bwhere\b[^{;]*\bT\s*:\s*(?:[^,{;]*\+\s*)?Copy\b"),
    re.compile(r"\bimpl\s*<[^>]*\bT\s*:\s*(?:[^,>]*\+\s*)?Copy\b[^>]*>\s*(?:[A-Za-z_]\w*\s+for\s+)?(MmioReg|HwCell)\b"),
    re.compile(r"\bimpl\s*<[^>]*>\s*(?:[A-Za-z_]\w*\s+for\s+)?(MmioReg|HwCell)\b[^{]*\bwhere\b[^{]*\bT\s*:\s*(?:[^,{]*\+\s*)?Copy\b"),
)
_L10_02_HWCELL_STRUCT_RE = re.compile(r"\bstruct\s+HwCell\b")
_L10_02_HWCELL_REPR_RE = re.compile(
    r"#\[\s*repr\s*\(\s*transparent\s*\)\s*\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+HwCell\b"
)


def _verify_level10_02_guardrails(
    file_path: pathlib.Path, text: str, rel_posix: str, errors: List[str],
    *, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce Lesson 10.2 `HwReg` `load`/`store` parity, `MmioReg`/`HwCell` `MmioWord` bounds, Section 7 structure, and 1-based appendix numbering."""
    has_h2 = bool(re.search(r"^##\s+", text, re.M))
    found_hwreg_update = False
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.code_blocks:
        if not is_rust_fence_info(block.info):
            continue
        code = strip_line_comments(block.body)
        if "struct HwReg" in code and "fn update" in code:
            found_hwreg_update = True
            if ".into_inner()" in code:
                errors.append(f"{rel_posix}:{block.line_no}: level10-hwreg-parity lint: `HwReg` snippet uses `.into_inner()` instead of `ctrl.load()`")
            for req_tok, desc in (
                ("fn load(", "`fn load(&self)` helper"),
                ("fn store(", "`fn store(&mut self, ...)` helper"),
                ("self.load()", "`self.load()` inside `update`"),
                ("self.store(", "`self.store(...)` inside `update`"),
            ):
                if req_tok not in code:
                    errors.append(f"{rel_posix}:{block.line_no}: level10-hwreg-parity lint: `HwReg` `update` snippet is missing {desc}")
        if "compile_fail" not in block.info_tokens:
            code_clean = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
            seen_copy: set[str] = set()
            for pat in _L10_02_MMIO_COPY_RES:
                for m_copy in pat.finditer(code_clean):
                    if (name := m_copy.group(1)) not in seen_copy:
                        seen_copy.add(name)
                        errors.append(f"{rel_posix}:{block.line_no}: level10-mmio-bound lint: `{name}` must bind `T: MmioWord` instead of `T: Copy`")
            if _L10_02_HWCELL_STRUCT_RE.search(code_clean) and not _L10_02_HWCELL_REPR_RE.search(code_clean):
                errors.append(f"{rel_posix}:{block.line_no}: level10-mmio-bound lint: `HwCell` definition must carry `#[repr(transparent)]`")
    if has_h2 and not found_hwreg_update:
        errors.append(f"{rel_posix}:1: level10-hwreg-parity lint: Lesson 10.2 is missing required `struct HwReg` with `fn update` snippet")

    prose_lines = list(parsed.non_fenced_lines)
    sec7_start = next(
        (ln for ln, raw in prose_lines if re.match(r"^##\s+7\.\s+", raw.strip())),
        None,
    )
    if sec7_start is None and has_h2:
        errors.append(
            f"{rel_posix}:1: level10-sec7-structure lint: Lesson 10.2 is missing Section 7 (`## 7.`) anchor"
        )
    elif sec7_start is not None:
        sec7_end = next(
            (ln for ln, raw in prose_lines if ln > sec7_start and raw.strip().startswith("## ")),
            len(parsed.lines) + 1,
        )
        sec7_narrative = [
            raw.strip()
            for ln, raw in prose_lines
            if sec7_start < ln < sec7_end
            and raw.strip()
            and not raw.strip().startswith(("|", "#", "---"))
        ]
        sec7_prose = "\n".join(sec7_narrative)
        sec7_arabic_words = len(ARABIC_WORD_RE.findall(sec7_prose))
        has_problem_terms = "volatile" in sec7_prose and (
            "Atomic" in sec7_prose or "المقاطع" in sec7_prose or "ISR" in sec7_prose
        )
        if sec7_arabic_words < 20 or not has_problem_terms:
            errors.append(
                f"{rel_posix}:{sec7_start}: level10-sec7-structure lint: "
                "Section 7 must frame the `volatile` vs `Atomic`/interrupt problem in cohesive Arabic prose"
            )
        has_mental_model_and_limits = (
            any(tok in sec7_prose for tok in ("تخيّل", "تخيل", "تشبه", "ككاميرا", "كمثل", "مثل", "النموذج"))
            and any(tok in sec7_prose for tok in ("DMA", "D-Cache", "LLVM", "حدود", "لا تغني", "لا تمنع"))
        )
        if sec7_arabic_words < 35 or not has_mental_model_and_limits:
            errors.append(
                f"{rel_posix}:{sec7_start}: level10-sec7-structure lint: "
                "Section 7 must explain a concrete mental model and its hardware limits (`DMA`/`D-Cache`/`LLVM`) in natural Arabic prose"
            )

    appendix_start = next(
        (ln for ln, raw in prose_lines if raw.strip().startswith("## ملحق:")),
        None,
    )
    if appendix_start is None and has_h2:
        errors.append(
            f"{rel_posix}:1: level10-appendix-numbering lint: Lesson 10.2 is missing hardening appendix (`## ملحق:`) anchor"
        )
    elif appendix_start is not None:
        expected_h3 = 1
        for ln, raw in prose_lines:
            if ln <= appendix_start:
                continue
            m_h3 = re.match(r"^###\s+(\d+)\.\s+", raw.strip())
            if not m_h3:
                continue
            actual_h3 = int(m_h3.group(1))
            if actual_h3 != expected_h3:
                errors.append(
                    f"{rel_posix}:{ln}: level10-appendix-numbering lint: "
                    f"appendix heading `### {actual_h3}.` breaks 1-based consecutive "
                    f"numbering (expected `### {expected_h3}.`)"
                )
            expected_h3 = actual_h3 + 1


def _verify_level10_02b_guardrails(
    file_path: pathlib.Path, text: str, rel_posix: str, errors: List[str],
    *, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce Lesson 10.2b Section 3.ب `PressureGauge` mock continuity and `run_tx` explicit arms."""
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    prose_lines = list(parsed.non_fenced_lines)
    sec3_start = next(
        (ln for ln, raw in prose_lines if re.match(r"^##\s+3\.\s+", raw.strip())),
        None,
    )
    if sec3_start is None:
        errors.append(
            f"{rel_posix}:1: level10-hal-mock-parity lint: missing Section 3 (`## 3.`) anchor"
        )
    else:
        sec3_end = next(
            (ln for ln, raw in prose_lines if ln > sec3_start and raw.strip().startswith("## ")),
            len(parsed.lines) + 1,
        )
        sec3b_start = next(
            (
                ln
                for ln, raw in prose_lines
                if sec3_start < ln < sec3_end and raw.strip().startswith("### ب)")
            ),
            None,
        )
        if sec3b_start is None:
            errors.append(
                f"{rel_posix}:{sec3_start}: level10-hal-mock-parity lint: "
                "missing Section 3.ب (`### ب)`) `PressureGauge` mock subsection"
            )
        else:
            sec3b_end = next(
                (
                    ln
                    for ln, raw in prose_lines
                    if sec3b_start < ln < sec3_end and raw.strip().startswith("### ")
                ),
                sec3_end,
            )
            sec3b_blocks = [b for b in parsed.rust_blocks if sec3b_start < b.line_no < sec3b_end]
            if not sec3b_blocks:
                errors.append(f"{rel_posix}:{sec3b_start}: level10-hal-mock-parity lint: Section 3.ب has no Rust mock block for `PressureGauge`")
            else:
                sec3b_combined = "\n".join(strip_line_comments(b.body) for b in sec3b_blocks)
                for req_tok in ("PressureGauge", "GaugeError", "sample_and_flag", "MockSpi", "MockValve", "fn transfer("):
                    if req_tok not in sec3b_combined:
                        errors.append(f"{rel_posix}:{sec3b_blocks[0].line_no}: level10-hal-mock-parity lint: Section 3.ب mock block is missing `{req_tok}` continuity with Section 3.أ")
            for block in sec3b_blocks:
                blk_code = strip_line_comments(block.body)
                if "fn probe(" in blk_code:
                    errors.append(f"{rel_posix}:{block.line_no}: level10-hal-mock-parity lint: Section 3.ب uses disconnected standalone `fn probe(` instead of `PressureGauge::sample_and_flag`")
                if re.search(r"\bfn\s+sample_and_flag\s*\([^)]*PressureGauge\s*<\s*Mock", blk_code):
                    errors.append(f"{rel_posix}:{block.line_no}: level10-hal-mock-parity lint: Section 3.ب must keep `sample_and_flag` as a generic method on `impl<S: SpiDevice, P: OutputPin> PressureGauge<S, P>`, not a concrete-type free function")
        sec3c_start = next((ln for ln, raw in prose_lines if sec3_start < ln < sec3_end and raw.strip().startswith("### ج)")), None)
        if sec3c_start is None:
            errors.append(f"{rel_posix}:{sec3_start}: level10-hal-mock-parity lint: missing Section 3.ج (`### ج)`) fault-injection subsection for `PressureGauge`")
        else:
            sec3c_end = next((ln for ln, raw in prose_lines if sec3c_start < ln < sec3_end and raw.strip().startswith("### ")), sec3_end)
            sec3c_blocks = [b for b in parsed.rust_blocks if sec3c_start < b.line_no < sec3c_end]
            if not sec3c_blocks or not any(
                (masked := lex_rust2024_via_audit(b.body).masked_code) and "GaugeError::Spi" in masked and "GaugeError::Pin" in masked
                for b in sec3c_blocks
            ):
                errors.append(f"{rel_posix}:{sec3c_start}: level10-hal-mock-parity lint: Section 3.ج must test both `GaugeError::Spi` and `GaugeError::Pin` fault paths")

    has_sec5 = any(re.match(r"^##\s+5\.\s+", raw.strip()) for _, raw in prose_lines)
    found_spi_tx_anchor = False
    for block in parsed.code_blocks:
        if not is_rust_fence_info(block.info):
            continue
        code = strip_line_comments(block.body)
        if "fn run_tx(" in code or "fn transaction(" in code:
            found_spi_tx_anchor = True
        if "fn run_tx(" in code or (
            "fn transaction(" in code and ("match op" in code or "Operation::" in code)
        ):
            if re.search(r"_\s*=>\s*\"read\"", code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-hal-run-tx lint: "
                    "`run_tx` uses wildcard `_ => \"read\"` which misclassifies empty Write / zero DelayNs"
                )
            for arm_tok in ("Operation::Write(", "Operation::DelayNs(", "Operation::Read("):
                if arm_tok not in code:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level10-hal-run-tx lint: "
                        f"`run_tx` is missing explicit `{arm_tok}` match arm"
                    )
    if has_sec5 and not found_spi_tx_anchor:
        errors.append(
            f"{rel_posix}:1: level10-hal-run-tx lint: Section 5 is missing explicit "
            "`Operation::Write`/`DelayNs`/`Read` handler (`fn transaction(` or `fn run_tx(`)"
        )


def _verify_level10_03_guardrails(
    file_path: pathlib.Path, text: str, rel_posix: str, errors: List[str],
    *, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce Lesson 10.3 `mod sandbox` typestate encapsulation around `BootstrapPolicy`/`WorkerPolicy`."""
    has_h2 = bool(re.search(r"^##\s+", text, re.M))
    found_policy_block = False
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.code_blocks:
        if not is_rust_fence_info(block.info):
            continue
        code = lex_rust2024_via_audit(block.body).masked_code
        if "BootstrapPolicy" in code and "WorkerPolicy" in code:
            found_policy_block = True
            mod_m = re.search(r"\bmod\s+sandbox\s*\{", code)
            sandbox_body = extract_braced_span(code, mod_m.start()) if mod_m is not None else None
            if sandbox_body is None or not (
                re.search(r"\bstruct\s+BootstrapPolicy\b", sandbox_body)
                and re.search(r"\bstruct\s+WorkerPolicy\b", sandbox_body)
            ):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-sandbox-typestate lint: "
                    "`BootstrapPolicy`/`WorkerPolicy` must be encapsulated inside `mod sandbox`"
                )
            if re.search(
                r"\bstruct\s+(?:BootstrapPolicy|WorkerPolicy)\s*(?:\([^)]*\bpub\b|\{[^}]*\bpub\b)",
                code,
                re.S,
            ):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-sandbox-typestate lint: "
                    "`BootstrapPolicy`/`WorkerPolicy` fields must remain private so callers cannot forge policies"
                )
    if has_h2 and not found_policy_block:
        errors.append(
            f"{rel_posix}:1: level10-sandbox-typestate lint: Lesson 10.3 is missing required "
            "`BootstrapPolicy`/`WorkerPolicy` typestate block"
        )


def verify_level10_parity_guardrails(
    file_path: pathlib.Path, text: str, repo_root: pathlib.Path,
    errors: List[str], *, rel_posix: Optional[str] = None, doc: Optional[ParsedMarkdownDoc] = None) -> None:
    """Enforce Level 10 Bidi list parity, XDP parity, lesson-specific anti-regression guards,
    and `level-10-os-nostd-and-ebpf/README.md` doc-test count parity."""
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.parts[0] != _LEVEL_10_DIR_NAME or rel.suffix != ".md":
        return

    if rel.name == "README.md":
        ex10_src = repo_root / "exercises" / "ex-10-nostd-mmio" / "src"
        if snapshot_is_dir(ex10_src):
            actual_doctests = 0
            for rs_file in snapshot_glob_files(ex10_src, "*.rs"):
                actual_doctests += len(
                    _LEVEL_10_COMPILE_FAIL_DOC_RE.findall(snapshot_read_text(rs_file))
                )
            parsed_readme = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
            for line_no, raw_line in parsed_readme.non_fenced_lines:
                for m in _LEVEL_10_README_DOCTEST_COUNT_RE.finditer(raw_line):
                    claimed = int(m.group(1) or m.group(2))
                    if claimed != actual_doctests:
                        errors.append(
                            f"{rel_posix}:{line_no}: level10-readme-doctest-parity lint: "
                            f"README claims {claimed} compile_fail doctests, but "
                            f"exercises/ex-10-nostd-mmio/src/ has {actual_doctests}"
                        )
        return

    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    # 1. Bidi control-character list parity (`U+061C`, `U+200E`, `U+200F`).
    for line_no, raw_line in parsed.non_fenced_lines:
        if _LEVEL_10_BIDI_RANGE_RE.search(raw_line):
            missing_bidi = [
                tok for tok in _LEVEL_10_REQUIRED_BIDI_TOKENS if tok not in raw_line
            ]
            if missing_bidi:
                errors.append(
                    f"{rel_posix}:{line_no}: level10-bidi-parity lint: Bidi control-character "
                    f"list omits {', '.join(missing_bidi)}"
                )

    verify_level10_common_code_hygiene(file_path, text, rel_posix, errors, doc=parsed)
    verify_level10_repr_align_layout_guard(file_path, text, rel_posix, errors, doc=parsed)
    verify_level10_parity_extensions(file_path, text, rel_posix, rel.name, errors, doc=parsed)
    if rel.name == "01-no-std-and-alloc.md":
        _verify_level10_01_guardrails(file_path, text, rel_posix, errors, doc=parsed)
        verify_level10_01_unsafe_count(text, rel_posix, errors, doc=parsed)
        verify_level10_01_qemu_workflow(text, rel_posix, errors, file_path=file_path, doc=parsed)
    elif rel.name == "02-mmio-volatile-and-interrupts.md":
        _verify_level10_02_guardrails(file_path, text, rel_posix, errors, doc=parsed)
    elif rel.name == "02b-embedded-hal-drivers.md":
        _verify_level10_02b_guardrails(file_path, text, rel_posix, errors, doc=parsed)
        verify_level10_02b_real_hal_mocks(file_path, text, rel_posix, errors, doc=parsed)
        verify_level10_02b_delay_ns_guards(file_path, text, repo_root, rel_posix, errors, doc=parsed)
        verify_level10_02b_mock_driver_invocations(file_path, text, rel_posix, errors, doc=parsed)
    elif rel.name == "03-syscalls-and-sandboxing.md":
        _verify_level10_03_guardrails(file_path, text, rel_posix, errors, doc=parsed)
    elif rel.name == "04-ebpf-kernel-observability-aya.md":
        _verify_level10_04_guardrails(file_path, text, rel_posix, errors, doc=parsed)
        verify_level10_04_xdp_operational_safety(file_path, text, rel_posix, errors, repo_root=repo_root, doc=parsed)


_PRE_RUST_CONTRACT_FENCE_LANGS = frozenset({"protobuf", "proto"})
_L05_03_REL_POSIX = "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md"
_L08_02_REL_POSIX = "level-08-performance-profiling-simd/02-profiling-and-benchmarking.md"
_L08_04_REL_POSIX = "level-08-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md"
_UNIX_TS_TOKEN_RE = re.compile(r"\b1(?:_?\d){9}\b")
_EXPIRED_2023_2024_TS_MIN = 1_672_531_200
_EXPIRED_2023_2024_TS_MAX = 1_735_689_599
_TAUTOLOGICAL_ASSERT_TRUE_RE = re.compile(r"\bassert!\s*\(\s*true\s*\)")
_TAUTOLOGICAL_ASSERT_EQ_RE = re.compile(r"\bassert_eq!\s*\(\s*([^,;()]+?)\s*,\s*([^,;()]+?)\s*\)")
_TAUTOLOGICAL_SQLI_ASSERT_RE = re.compile(
    r"""\bassert!\s*\([^\n;]*\.contains\s*\(\s*"[^"]*(?:OR\s+1\s*=\s*1|'\s*OR\s*'1'\s*=\s*'1|UNION\s+SELECT)[^"]*"\s*\)""", re.I,
)
_L08_02_MACOS_PROFILER_RE = re.compile(r"\b(?:macOS|Apple|Xcode|Instruments|Time\s+Profiler|dtrace|xcrun|kdebug|apple-darwin)\b", re.I)
_L08_04_ADD_AVX2_FN_RE = re.compile(r"\bfn\s+(add_avx2|add_slices_i32_avx2)\s*\(")
_L08_04_NEXT_FN_RE = re.compile(r"\bfn\s+[A-Za-z_]\w*\s*(?:<[^>]*>)?\s*\(")
_L08_04_TAIL_HANDLING_RE = re.compile(r"\b(?:ar|a_rem|rem|tail|add_slices_i32_scalar)\b")


_EXCLUDED_PLATFORM_GROUPS = (
    (
        (
            "windows", "image_dos_header", "image_nt_headers", "pe_parser", "msvc",
            "coff", "pe/", "/pe", "`pe`", "pe`", "pe /",
            "pe binary", "pe binaries", "pe header", "pe headers", "pe parser", "pe format",
            "elf/", "elf /", "elf64", "elf32", "elf and", "elf or", "elf و", "elf`",
        ),
        LESSON_FORBIDDEN_WINDOWS_PE_RE,
    ),
    (("apple-darwin", "xnu", "mach_header", "lc_segment", "fat_header", "macos", "kqueue"), LESSON_FORBIDDEN_MACOS_DARWIN_RE),
    (("mach-o",), LESSON_MACHO_TERM_RE),
    (("wordpress", "wp-", "woocommerce"), COURSE_FORBIDDEN_WORDPRESS_RE),
)


def verify_excluded_platform_domains(
    file_path: pathlib.Path, text: str, repo_root: pathlib.Path,
    errors: List[str], *, rel_posix: Optional[str] = None, doc: Optional[ParsedMarkdownDoc] = None) -> None:
    """Reject excluded Windows PE/COFF & MSVC, macOS/XNU/apple-darwin/Mach-O, and WordPress terms across lessons, READMEs, and مصادر.txt."""
    low = text.lower()
    if not any(
        any(tok in low for tok in toks) and pat.search(text)
        for toks, pat in _EXCLUDED_PLATFORM_GROUPS
    ):
        return
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    rel_posix = rel.as_posix()
    is_root_readme = rel == pathlib.Path("README.md")

    if file_path.suffix.lower() == ".md":
        doc = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
        fenced_line_numbers = doc.fenced_line_numbers
        fence_delim_lines = doc.fence_delim_lines
        iter_lines = enumerate(doc.lines, 1)
    else:
        fenced_line_numbers = frozenset()
        fence_delim_lines = frozenset()
        iter_lines = enumerate(text.splitlines(), 1)
    is_md_file = file_path.suffix.lower() == ".md"
    for line_no, line in iter_lines:
        if line_no in fence_delim_lines:
            continue
        is_fenced = (line_no in fenced_line_numbers) if is_md_file else False

        line_low = line.lower()
        if not any(any(tok in line_low for tok in toks) for toks, _ in _EXCLUDED_PLATFORM_GROUPS):
            continue
        allow_readme_out_of_scope_disclaimer = is_root_readme and bool(
            README_OUT_OF_SCOPE_DISCLAIMER_RE.match(line)
        )

        for m_win in LESSON_FORBIDDEN_WINDOWS_PE_RE.finditer(line):
            matched_win = m_win.group(0).strip("`").lower()
            if allow_readme_out_of_scope_disclaimer and matched_win == "windows internals":
                continue
            errors.append(
                f"{rel_posix}:{line_no}: excluded-platform-domain lint: forbidden Windows "
                f"PE/COFF or MSVC reference `{m_win.group(0)}` in {rel_posix}; keep binary analysis "
                "focused on Linux ELF / portable Rust"
            )
        for m_mac in LESSON_FORBIDDEN_MACOS_DARWIN_RE.finditer(line):
            matched_lower = m_mac.group(0).lower()
            if allow_readme_out_of_scope_disclaimer and matched_lower in ("xnu", "macos"):
                continue
            if (
                rel_posix == "level-01-foundations/06-utf8-strings-and-os-paths.md"
                and not is_fenced
                and matched_lower == "macos"
                and "APFS" in line
            ):
                continue
            errors.append(
                f"{rel_posix}:{line_no}: excluded-platform-domain lint: forbidden macOS/XNU/Darwin "
                f"reference `{m_mac.group(0)}` in {rel_posix}"
            )
        if LESSON_MACHO_TERM_RE.search(line):
            stripped = line.strip()
            is_incidental = (
                not is_fenced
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
    file_path: pathlib.Path, text: str, repo_root: pathlib.Path, errors: List[str],
    *, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Permanent anti-regression gate for Level 5.3 (`03-auth-oauth2-oidc-jwt-paseto.md`):
    1. Numbered H2 headings (`## N. ...`) must increment consecutively without skips.
    2. No hardcoded expired 2023/2024 Unix timestamps in non-test token examples.
    3. No tautological assertions or tautological SQLi string-containment assertions.
    """
    rel = pathlib.PurePosixPath((_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root)))
    rel_posix = rel.as_posix()
    if rel_posix != _L05_03_REL_POSIX:
        return

    # 1. Sequential numbered H2 headings (no skipped numbers)
    expected_num = 1
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for line_no, raw_line in parsed.non_fenced_lines:
        m_h2 = NUMBERED_H2_PREFIX_RE.match(raw_line.strip())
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
    for block in parsed.code_blocks:
        if not is_rust_fence_info(block.info):
            continue
        tokens = block.info_tokens
        if "compile_fail" in tokens or "// ❌" in block.body:
            continue
        code_no_comments = strip_line_comments(block.body)
        if not code_no_comments.strip():
            continue

        is_det_test = any(
            tok in block.body or tok in code_no_comments
            for tok in ("deterministic-clock-test", "#[test]", "#[cfg(test)]")
        )
        if not is_det_test:
            for m_ts in _UNIX_TS_TOKEN_RE.finditer(code_no_comments):
                ts_val = int(m_ts.group(0).replace("_", ""))
                if _EXPIRED_2023_2024_TS_MIN <= ts_val <= _EXPIRED_2023_2024_TS_MAX:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level05-03-regression lint: hardcoded expired 2023/2024 Unix timestamp `{m_ts.group(0)}` in token example; compute live timestamps via `SystemTime::now()`"
                    )
                    break

        if _TAUTOLOGICAL_ASSERT_TRUE_RE.search(code_no_comments):
            errors.append(f"{rel_posix}:{block.line_no}: level05-03-regression lint: tautological `assert!(true)` in Level 5.3 example")
        for m_eq in _TAUTOLOGICAL_ASSERT_EQ_RE.finditer(code_no_comments):
            lhs, rhs = " ".join(m_eq.group(1).split()), " ".join(m_eq.group(2).split())
            if lhs == rhs:
                errors.append(f"{rel_posix}:{block.line_no}: level05-03-regression lint: tautological `assert_eq!({lhs}, {rhs})` compares identical expressions")
        if _TAUTOLOGICAL_SQLI_ASSERT_RE.search(code_no_comments):
            errors.append(f"{rel_posix}:{block.line_no}: level05-03-regression lint: tautological SQLi string-containment assertion; demonstrate parameterized binding instead")
