"""Additional Level 10 anti-regression guardrails (Wave 8B)."""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.core import extract_fenced_blocks, strip_fenced_blocks_for_links, strip_line_comments
from verifier.parsers import is_rust_fence_info
from verifier.snapshot import snapshot_read_text

_ORDERING_SHADOW_ALIAS_RE = re.compile(
    r"\buse\s+[^;]*\bOrdering\s+as\s+Ord\b"
    r"|\buse\s+[^;]*\bAtomicU(?:size|8|16|32|64)\s+as\s+(?:Au|A8|A16|A32|A64)\b"
)
_JAMMED_CLOSING_BRACES_RE = re.compile(r"\}[ \t]+\}[ \t]+\}")
_CODE_GOLF_SEL_RE = re.compile(r"\blet\s*\(\s*s\s*,\s*e\s*,\s*l\s*\)\s*=")
_CODE_GOLF_TAIL_RE = re.compile(r"\blet\s+t\s*=\s*self\.tail\b")
_CODE_GOLF_HT_RE = re.compile(r"\blet\s*\(\s*h\s*,\s*t\s*\)\s*=")
_IPV6_UNCONDITIONAL_FRAG_DROP_RE = re.compile(
    r"!\s*matches!\s*\(\s*next_hdr\s*,\s*44\s*\)|\bnext_hdr\s*==\s*44\s*\{\s*return\s+None\s*;\s*\}"
)
_STALE_SINGLE_UNSAFE_RE = re.compile(r"بحدّ\s*`?unsafe`?\s*واحد")
_EXACT_FIVE_UNSAFE_RE = re.compile(r"\b5\s+كتل\s+`?unsafe`?")
_IMPL_SPIDEVICE_MOCKSPI_RE = re.compile(r"\bimpl\s+SpiDevice\s+for\s+MockSpi\b")
_IMPL_OUTPUTPIN_MOCKVALVE_RE = re.compile(r"\bimpl\s+OutputPin\s+for\s+MockValve\b")
_H2_HEADING_RE = re.compile(r"^##\s+", re.M)
_DELAY_METHOD_DEF_RE = re.compile(r"\bfn\s+(delay_us|delay_ms)\s*\(")
_NEXT_RUST_ITEM_RE = re.compile(r"\n\s*(?:pub\s+)?(?:fn|trait|struct|enum|impl)\s+")
_DELAY_MS_10K_CALL_RE = re.compile(r"\.delay_ms\s*\(\s*10_000\s*\)")
_NON_IPV4_FAIL_CLOSED_RE = re.compile(r"!=\s*0x0800\s*\{[^}]*(?:Err\s*\(|XDP_DROP)", re.S)
_NON_IPV4_XDP_PASS_RE = re.compile(r"!=\s*0x0800\s*\{[^}]*XDP_PASS", re.S)
_NON_IPV4_OK_NONE_OR_PASS_RE = re.compile(
    r"!=\s*0x0800\s*\{[^}]*(?:Ok\s*\(\s*None\s*\)|XDP_PASS)", re.S
)
_WILDCARD_PROTO_FAIL_CLOSED_RE = re.compile(r"_\s*=>[^,}\n]*(?:Err\s*\(|XDP_DROP)")
_WILDCARD_PROTO_XDP_PASS_RE = re.compile(r"_\s*=>[^,}\n]*XDP_PASS")
_WILDCARD_PROTO_OK_NONE_OR_PASS_RE = re.compile(r"_\s*=>[^,}\n]*(?:Ok\s*\(\s*None\s*\)|XDP_PASS)")
_MAGIC_DROP_ONE_RE = re.compile(r"\{\s*1\s*\}\s*else|return\s+Ok\s*\(\s*1\s*\)")
_IPV4_VER_FAIL_CLOSED_RE = re.compile(r"(?:>>\s*4\s*\)?\s*!=\s*4|\bver(?:sion)?\s*!=\s*4)")
_IPV4_HL_FAIL_CLOSED_RE = re.compile(r"\b(?:hl|hdr_len|ipv4_hlen)\s*<\s*20\b|\bihl\s*<\s*5\b")
_IPV4_TOT_FAIL_CLOSED_RE = re.compile(r"\b(?:tot|total_len)\s*<\s*(?:hl|hdr_len|ipv4_hlen)\b")
_SHELL_FENCE_LANGS = frozenset({"bash", "sh", "shell", "zsh"})


def verify_level10_common_code_hygiene(
    file_path: pathlib.Path,
    text: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject `Ordering as Ord` / atomic alias shadowing and jammed `} } }` closing braces in Level 10."""
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        code = strip_line_comments(block.body)
        if _ORDERING_SHADOW_ALIAS_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level10-alias-shadowing lint: "
                "avoid aliasing `Ordering as Ord` or compact atomic aliases (`Au`/`A8`); "
                "use the canonical `Ordering` / `AtomicUsize` / `AtomicU8` names"
            )
        if _JAMMED_CLOSING_BRACES_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level10-jammed-braces lint: "
                "jammed closing braces `} } }` in Level 10 snippet; format each closing brace on its own line"
            )
        if _CODE_GOLF_SEL_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level10-identifier-hygiene lint: "
                "avoid single-letter destructuring `let (s, e, l)`; use descriptive `let (start, end, len)`"
            )
        if _CODE_GOLF_TAIL_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level10-identifier-hygiene lint: "
                "avoid single-letter `let t = self.tail`; use descriptive `let tail = self.tail`"
            )
        if _CODE_GOLF_HT_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level10-identifier-hygiene lint: "
                "avoid single-letter destructuring `let (h, t)`; use descriptive `let (head, tail)`"
            )


def verify_level10_04_parse_ipv6_parity(
    code: str,
    rel_posix: str,
    line_no: int,
    errors: List[str],
) -> None:
    """Verify `parse_ipv6` mutates `seen_fragment`, calls `parse_ipv6_frag`, and never unconditionally drops header 44."""
    if not re.search(r"\bmut\s+seen_fragment\b", code):
        errors.append(
            f"{rel_posix}:{line_no}: level10-xdp-parity lint: "
            "`parse_ipv6` must bind `seen_fragment` as mutable (`mut seen_fragment`)"
        )
    if "parse_ipv6_frag(" not in code or "&mut seen_fragment" not in code:
        errors.append(
            f"{rel_posix}:{line_no}: level10-xdp-parity lint: "
            "`parse_ipv6` must invoke `parse_ipv6_frag(..., &mut seen_fragment)` for extension header 44"
        )
    if _IPV6_UNCONDITIONAL_FRAG_DROP_RE.search(code):
        errors.append(
            f"{rel_posix}:{line_no}: level10-xdp-parity lint: "
            "`parse_ipv6` must not unconditionally drop `next_hdr == 44` instead of calling `parse_ipv6_frag`"
        )


def _verify_level10_04_guardrails(
    file_path: pathlib.Path,
    text: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Enforce Lesson 10.4 XDP parity, RFC 791 IPv4 `MF=1` alignment, and `parse_ipv6` fragment parity."""
    has_h2 = bool(_H2_HEADING_RE.search(text))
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
    found_parse_l2_l3 = False
    found_parse_ipv6 = False
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        code = strip_line_comments(block.body)
        if "fn parse_l2_l3(" in code:
            found_parse_l2_l3 = True
            has_mf_align = (
                bool(re.search(r"\brem\s*%\s*8\s*!=\s*0\b", code))
                or "rem.is_multiple_of(8)" in code
            )
            if not has_mf_align:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-parity lint: "
                    "`parse_l2_l3` is missing RFC 791 IPv4 `MF=1` 8-byte payload alignment check (`rem % 8 != 0`)"
                )
        if "fn parse_ipv6(" in code:
            found_parse_ipv6 = True
            verify_level10_04_parse_ipv6_parity(code, rel_posix, block.line_no, errors)
    if has_h2 and not found_parse_l2_l3:
        errors.append(
            f"{rel_posix}:1: level10-xdp-parity lint: Lesson 10.4 is missing required `fn parse_l2_l3(` snippet"
        )
    if ("## ملحق:" in text or "parse_ipv6" in text) and not found_parse_ipv6:
        errors.append(
            f"{rel_posix}:1: level10-xdp-parity lint: Lesson 10.4 is missing required `fn parse_ipv6(` snippet"
        )


def verify_level10_01_unsafe_count(
    text: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Enforce accurate `stack-buf-primitives` `unsafe` block count (5 blocks, never stale 1) in Lesson 10.1."""
    has_headings = bool(re.search(r"^#+\s+", text, re.M))
    require_five_count = "stack-buf-primitives" in text or "## ملحق:" in text
    found_five_count = False
    for line_no, raw in strip_fenced_blocks_for_links(text):
        if _STALE_SINGLE_UNSAFE_RE.search(raw):
            errors.append(
                f"{rel_posix}:{line_no}: level10-01-unsafe-count lint: "
                "stale claim of 1 `unsafe` block in `stack-buf-primitives`; "
                "document the actual 5 `unsafe` blocks accurately"
            )
        if "stack-buf-primitives" in raw and _EXACT_FIVE_UNSAFE_RE.search(raw):
            found_five_count = True
    if has_headings and require_five_count and not found_five_count:
        errors.append(
            f"{rel_posix}:1: level10-01-unsafe-count lint: "
            "Lesson 10.1 must document the 5 `unsafe` blocks in `stack-buf-primitives` accurately"
        )


def verify_level10_02b_real_hal_mocks(
    file_path: pathlib.Path,
    text: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Ensure Lesson 10.2b Section 3.ب and 3.ج implement real `SpiDevice`/`OutputPin` traits on mocks."""
    prose_lines = list(strip_fenced_blocks_for_links(text))
    sec3_start = next(
        (ln for ln, raw in prose_lines if re.match(r"^##\s+3\.\s+", raw.strip())),
        None,
    )
    if sec3_start is None:
        return
    sec3_end = next(
        (ln for ln, raw in prose_lines if ln > sec3_start and raw.strip().startswith("## ")),
        len(text.splitlines()) + 1,
    )
    sec3b_start = next(
        (
            ln
            for ln, raw in prose_lines
            if sec3_start < ln < sec3_end and raw.strip().startswith("### ب)")
        ),
        None,
    )
    sec3c_start = next(
        (
            ln
            for ln, raw in prose_lines
            if sec3_start < ln < sec3_end and raw.strip().startswith("### ج)")
        ),
        None,
    )

    rust_blocks = [
        b for b in extract_fenced_blocks(file_path, text) if is_rust_fence_info(b.info)
    ]

    if sec3b_start is not None:
        sec3b_end = next(
            (
                ln
                for ln, raw in prose_lines
                if sec3b_start < ln < sec3_end and raw.strip().startswith("### ")
            ),
            sec3_end,
        )
        for block in rust_blocks:
            if not (sec3b_start < block.line_no < sec3b_end):
                continue
            code = strip_line_comments(block.body)
            if not _IMPL_SPIDEVICE_MOCKSPI_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-hal-mock-trait lint: "
                    "Section 3.ب `MockSpi` must implement `impl SpiDevice for MockSpi`"
                )
            if not _IMPL_OUTPUTPIN_MOCKVALVE_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-hal-mock-trait lint: "
                    "Section 3.ب `MockValve` must implement `impl OutputPin for MockValve`"
                )

    if sec3c_start is not None:
        sec3c_end = next(
            (
                ln
                for ln, raw in prose_lines
                if sec3c_start < ln < sec3_end and raw.strip().startswith("### ")
            ),
            sec3_end,
        )
        for block in rust_blocks:
            if not (sec3c_start < block.line_no < sec3c_end):
                continue
            code = strip_line_comments(block.body)
            if "fn run_case(" in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-hal-mock-trait lint: "
                    "Section 3.ج must test `PressureGauge::sample_and_flag` via real `MockSpi`/`MockValve` "
                    "trait impls instead of a disconnected `fn run_case(` shortcut"
                )
            if not _IMPL_SPIDEVICE_MOCKSPI_RE.search(code) or not _IMPL_OUTPUTPIN_MOCKVALVE_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-hal-mock-trait lint: "
                    "Section 3.ج fault-injection block must implement `SpiDevice for MockSpi` "
                    "and `OutputPin for MockValve`"
                )


def verify_level10_01_qemu_workflow(
    text: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Ensure Lesson 10.1 retains reproducible bare-metal QEMU build & run instructions."""
    if not _H2_HEADING_RE.search(text) and "QEMU" not in text and "qemu-system-arm" not in text:
        return
    if "qemu-system-arm" not in text:
        errors.append(
            f"{rel_posix}:1: level10-01-qemu-workflow lint: Lesson 10.1 must include "
            "reproducible `qemu-system-arm` execution instructions"
        )
    if "thumbv7m-none-eabi" not in text and "thumbv7em-none-eabihf" not in text:
        errors.append(
            f"{rel_posix}:1: level10-01-qemu-workflow lint: Lesson 10.1 QEMU workflow must "
            "specify Cortex-M target `thumbv7m-none-eabi` or `thumbv7em-none-eabihf`"
        )
    if "lm3s6965evb" not in text and "mps2-an385" not in text:
        errors.append(
            f"{rel_posix}:1: level10-01-qemu-workflow lint: Lesson 10.1 QEMU workflow must "
            "specify machine `lm3s6965evb` or `mps2-an385`"
        )
    if "cargo run" not in text:
        errors.append(
            f"{rel_posix}:1: level10-01-qemu-workflow lint: Lesson 10.1 QEMU workflow must "
            "include a reproducible `cargo run` command"
        )


def _check_delay_ns_chunked_impl(
    code: str,
    source_label: str,
    line_no: int,
    errors: List[str],
) -> None:
    """Verify `DelayNs::delay_us` and `delay_ms` use chunked `while` loops without `saturating_mul`."""
    trait_idx = code.find("trait DelayNs")
    if trait_idx == -1:
        errors.append(
            f"{source_label}:{line_no}: level10-delay-ns-overflow lint: "
            "missing `trait DelayNs` definition"
        )
        return
    tail = code[trait_idx:]
    matches = list(_DELAY_METHOD_DEF_RE.finditer(tail))
    found_methods = {m.group(1) for m in matches}
    for req_method in ("delay_us", "delay_ms"):
        if req_method not in found_methods:
            errors.append(
                f"{source_label}:{line_no}: level10-delay-ns-overflow lint: "
                f"`trait DelayNs` is missing `{req_method}` implementation"
            )
    for idx, m in enumerate(matches):
        method_name = m.group(1)
        start = m.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(tail)
        next_item = _NEXT_RUST_ITEM_RE.search(tail, m.end(), end)
        if next_item is not None:
            end = next_item.start()
        body = tail[start:end]
        if "saturating_mul" in body:
            errors.append(
                f"{source_label}:{line_no}: level10-delay-ns-overflow lint: "
                f"`DelayNs::{method_name}` uses `saturating_mul` truncation on `u32` "
                "(silently caps `10_000` ms at ~4.29s); use a chunked `while` loop"
            )
        if not re.search(r"\bwhile\b", body) or "self.delay_ns(" not in body:
            errors.append(
                f"{source_label}:{line_no}: level10-delay-ns-overflow lint: "
                f"`DelayNs::{method_name}` must use a chunked `while` loop calling `self.delay_ns(...)`"
            )


def verify_level10_02b_delay_ns_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Enforce chunked `DelayNs` (no `saturating_mul`) and `delay_ms(10_000)` tests across Lesson 10.2b and HAL crates."""
    has_sec7 = bool(re.search(r"^##\s+7\.\s+", text, re.M))
    found_delay_block = False
    found_10k_in_lesson = False
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        code = strip_line_comments(block.body)
        if _DELAY_MS_10K_CALL_RE.search(code):
            found_10k_in_lesson = True
        if "trait DelayNs" in code:
            found_delay_block = True
            _check_delay_ns_chunked_impl(code, rel_posix, block.line_no, errors)

    if has_sec7 and not found_delay_block:
        errors.append(
            f"{rel_posix}:1: level10-delay-ns-overflow lint: Section 7 of Lesson 10.2b "
            "must include a `trait DelayNs` implementation with chunked `while` loops"
        )
    if (has_sec7 or found_delay_block) and not found_10k_in_lesson:
        errors.append(
            f"{rel_posix}:1: level10-delay-ns-overflow lint: Lesson 10.2b must test "
            "`delay_ms(10_000)` to prove delays above `u32::MAX` ns are not truncated"
        )

    for crate_rel in (
        "examples/level-10-nostd/src/hal.rs",
        "exercises/ex-10-nostd-mmio/src/hal.rs",
    ):
        rs_path = repo_root / crate_rel
        if rs_path.is_file():
            rs_code = strip_line_comments(snapshot_read_text(rs_path))
            _check_delay_ns_chunked_impl(rs_code, crate_rel, 1, errors)

    hal_tests_rel = "examples/level-10-nostd/tests/hal_tests.rs"
    hal_tests_path = repo_root / hal_tests_rel
    if hal_tests_path.is_file():
        tests_code = strip_line_comments(snapshot_read_text(hal_tests_path))
        if not _DELAY_MS_10K_CALL_RE.search(tests_code):
            errors.append(
                f"{hal_tests_rel}:1: level10-delay-ns-overflow lint: "
                "`examples/level-10-nostd/tests/hal_tests.rs` must test `delay_ms(10_000)`"
            )


def _has_function_call(code: str, fn_name: str) -> bool:
    """Return True if `fn_name(` is invoked outside its own `fn fn_name` definition."""
    non_def_lines = [
        line
        for line in code.splitlines()
        if not re.match(rf"^\s*(?:pub\s+)?fn\s+{re.escape(fn_name)}\b", line)
    ]
    return bool(re.search(rf"\b{re.escape(fn_name)}\s*\(", "\n".join(non_def_lines)))


def _find_h3_span(
    prose_lines: List[tuple[int, str]],
    h2_pattern: str,
    h3_prefix: str,
    total_lines: int,
) -> tuple[int, int] | None:
    """Return `(start_line, end_line)` for an `###` subsection inside a matching `##` section."""
    sec_start = next((ln for ln, raw in prose_lines if re.match(h2_pattern, raw.strip())), None)
    if sec_start is None:
        return None
    sec_end = next(
        (ln for ln, raw in prose_lines if ln > sec_start and raw.strip().startswith("## ")),
        total_lines + 1,
    )
    sub_start = next(
        (ln for ln, raw in prose_lines if sec_start < ln < sec_end and raw.strip().startswith(h3_prefix)),
        None,
    )
    if sub_start is None:
        return None
    sub_end = next(
        (ln for ln, raw in prose_lines if sub_start < ln < sec_end and raw.strip().startswith("### ")),
        sec_end,
    )
    return (sub_start, sub_end)


def verify_level10_02b_mock_driver_invocations(
    file_path: pathlib.Path, text: str, rel_posix: str, errors: List[str],
) -> None:
    """Verify SPI/I2C mock sections and `embedded-hal-mock` appendix invoke real drivers against trait mocks."""
    prose_lines = list(strip_fenced_blocks_for_links(text))
    total_lines = len(text.splitlines())
    rust_blocks = [b for b in extract_fenced_blocks(file_path, text) if is_rust_fence_info(b.info)]
    has_appendix = "## ملحق:" in text
    has_sec6 = bool(re.search(r"^##\s+6\.\s+", text, re.M))

    sec5b = _find_h3_span(prose_lines, r"^##\s+5\.\s+", "### ب)", total_lines)
    if sec5b is None and (has_appendix or has_sec6):
        errors.append(f"{rel_posix}:1: level10-hal-real-driver-mock lint: missing Section 5.ب (`### ب)`) SPI mock subsection")
    elif sec5b is not None:
        blocks_5b = [b for b in rust_blocks if sec5b[0] < b.line_no < sec5b[1]]
        if not blocks_5b:
            errors.append(f"{rel_posix}:{sec5b[0]}: level10-hal-real-driver-mock lint: Section 5.ب has no Rust mock block invoking `read_sensor_reg`")
        for block in blocks_5b:
            code = strip_line_comments(block.body)
            if not re.search(r"\bimpl\s+SpiDeviceTx\s+for\s+", code):
                errors.append(f"{rel_posix}:{block.line_no}: level10-hal-real-driver-mock lint: Section 5.ب SPI mock must implement `impl SpiDeviceTx for <Mock>`")
            if not _has_function_call(code, "read_sensor_reg"):
                errors.append(f"{rel_posix}:{block.line_no}: level10-hal-real-driver-mock lint: Section 5.ب SPI mock must invoke the real `read_sensor_reg(...)` driver")
            if "fn run_tx(" in code:
                errors.append(f"{rel_posix}:{block.line_no}: level10-hal-real-driver-mock lint: Section 5.ب must invoke `read_sensor_reg` instead of a duplicated parallel `fn run_tx(`")

    sec6b = _find_h3_span(prose_lines, r"^##\s+6\.\s+", "### ب)", total_lines)
    if sec6b is None and (has_appendix or has_sec6):
        errors.append(f"{rel_posix}:1: level10-hal-real-driver-mock lint: missing Section 6.ب (`### ب)`) I2C mock subsection")
    elif sec6b is not None:
        blocks_6b = [b for b in rust_blocks if sec6b[0] < b.line_no < sec6b[1]]
        if not blocks_6b:
            errors.append(f"{rel_posix}:{sec6b[0]}: level10-hal-real-driver-mock lint: Section 6.ب has no Rust mock block invoking `read_temp_raw`")
        for block in blocks_6b:
            code = strip_line_comments(block.body)
            if not re.search(r"\bimpl\s+I2c\s+for\s+", code):
                errors.append(f"{rel_posix}:{block.line_no}: level10-hal-real-driver-mock lint: Section 6.ب I2C mock must implement `impl I2c for <Mock>`")
            if not _has_function_call(code, "read_temp_raw"):
                errors.append(f"{rel_posix}:{block.line_no}: level10-hal-real-driver-mock lint: Section 6.ب I2C mock must invoke the real `read_temp_raw(...)` driver")

    found_eh_mock = False
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if "embedded_hal_mock" not in code:
            continue
        found_eh_mock = True
        if "#[test]" not in code or ".done()" not in code:
            errors.append(f"{rel_posix}:{block.line_no}: level10-hal-real-driver-mock lint: `embedded-hal-mock` test must include `#[test]` and call `.done()`")
            continue
        test_body = code.split("#[test]", 1)[1]
        if not re.search(r"\bfn\s+read_chip_id\b", code) or not _has_function_call(test_body, "read_chip_id"):
            errors.append(f"{rel_posix}:{block.line_no}: level10-hal-real-driver-mock lint: `embedded-hal-mock` `#[test]` must define and invoke the real `read_chip_id(...)` driver")
    if has_appendix and not found_eh_mock:
        errors.append(f"{rel_posix}:1: level10-hal-real-driver-mock lint: Lesson 10.2b appendix must include an `embedded_hal_mock` `#[test]` block")


def verify_level10_04_xdp_operational_safety(
    file_path: pathlib.Path, text: str, rel_posix: str, errors: List[str],
) -> None:
    """Enforce Lesson 10.4 XDP fail-open (`ARP`/`IPv6`/`ICMP`), fail-closed IPv4/TCP bounds, and `veth`/`bpf-linker`."""
    has_h2 = bool(_H2_HEADING_RE.search(text))
    found_try_xdp = False
    found_parse_l4 = False
    shell_bodies: List[str] = []

    for block in extract_fenced_blocks(file_path, text):
        lang = block.info_tokens[0].lower() if block.info_tokens else ""
        if lang in _SHELL_FENCE_LANGS:
            shell_bodies.append(block.body)
            continue
        if not is_rust_fence_info(block.info):
            continue
        code = strip_line_comments(block.body)

        if "fn try_xdp_firewall(" in code:
            found_try_xdp = True
            if _NON_IPV4_FAIL_CLOSED_RE.search(code) or not _NON_IPV4_XDP_PASS_RE.search(code):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `try_xdp_firewall` must fail-open (`XDP_PASS`) for non-IPv4 EtherTypes (`ARP`/`IPv6`), never `XDP_DROP`/`Err`")
            if _WILDCARD_PROTO_FAIL_CLOSED_RE.search(code) or not _WILDCARD_PROTO_XDP_PASS_RE.search(code):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `try_xdp_firewall` must fail-open (`XDP_PASS`) for non-TCP/UDP protocols (`ICMP`), never `XDP_DROP`/`Err`")
            if _MAGIC_DROP_ONE_RE.search(code):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `try_xdp_firewall` must use named `XDP_DROP` instead of magic numeric literal `1`")
            if not _IPV4_VER_FAIL_CLOSED_RE.search(code):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `try_xdp_firewall` must fail-closed (`Err(())`) on invalid IPv4 version (`!= 4`)")
            if not (_IPV4_HL_FAIL_CLOSED_RE.search(code) and _IPV4_TOT_FAIL_CLOSED_RE.search(code)):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `try_xdp_firewall` must validate fail-closed IPv4 header length (`hl < 20` / `ihl < 5`) and total length (`tot < hl`)")

        if "fn parse_l2_l3(" in code and ("0x0800" in code or has_h2):
            if _NON_IPV4_FAIL_CLOSED_RE.search(code) or not _NON_IPV4_OK_NONE_OR_PASS_RE.search(code):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `parse_l2_l3` must fail-open (`Ok(None)` / `XDP_PASS`) for non-IPv4 EtherTypes (`ARP`/`IPv6`)")

        if "fn parse_l4_port(" in code:
            found_parse_l4 = True
            if _WILDCARD_PROTO_FAIL_CLOSED_RE.search(code) or not _WILDCARD_PROTO_OK_NONE_OR_PASS_RE.search(code):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `parse_l4_port` must fail-open (`Ok(None)` / `XDP_PASS`) for non-TCP/UDP protocols (`ICMP`)")
            if "ptr_at::<[u8; 20]>" not in code:
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `parse_l4_port` must prove full 20-byte TCP header bounds via `ptr_at::<[u8; 20]>`")

    if has_h2:
        if not found_try_xdp:
            errors.append(f"{rel_posix}:1: level10-xdp-safety lint: Lesson 10.4 must include a fail-open `try_xdp_firewall` XDP handler")
        if not found_parse_l4:
            errors.append(f"{rel_posix}:1: level10-xdp-safety lint: Lesson 10.4 must include `parse_l4_port` with 20-byte TCP bounds proof")
        shell_text = "\n".join(shell_bodies)
        if "ip netns" not in shell_text or "veth" not in shell_text:
            errors.append(f"{rel_posix}:1: level10-xdp-safety lint: Lesson 10.4 must include safe isolated `veth` + `ip netns` testing commands in a shell block")
        if "bpf-linker" not in shell_text or ("aya-template" not in shell_text and "bpfel-unknown-none" not in shell_text):
            errors.append(f"{rel_posix}:1: level10-xdp-safety lint: Lesson 10.4 must include `aya` / `bpf-linker` build commands in a shell block")
