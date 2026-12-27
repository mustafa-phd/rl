"""Additional Level 10 anti-regression guardrails (Wave 8B)."""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.core import extract_fenced_blocks, strip_fenced_blocks_for_links, strip_line_comments
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import lex_rust2024_via_audit
from verifier.snapshot import snapshot_read_text

_ORDERING_SHADOW_ALIAS_RE = re.compile(
    r"\buse\s+[^;]*\bOrdering\s+as\s+Ord\b"
    r"|\buse\s+[^;]*\bAtomicU(?:size|8|16|32|64)\s+as\s+(?:Au|A8|A16|A32|A64)\b"
)
_JAMMED_CLOSING_BRACES_RE = re.compile(r"\}[ \t]+\}[ \t]+\}")
_CODE_GOLF_SEL_RE = re.compile(r"\blet\s*\(\s*s\s*,\s*e\s*,\s*l\s*\)\s*=")
_CODE_GOLF_TAIL_RE = re.compile(r"\blet\s+t\s*=\s*self\.tail\b")
_CODE_GOLF_HT_RE = re.compile(r"\blet\s*\(\s*h\s*,\s*t\s*\)\s*=")
_SINGLE_LETTER_MACRO_RE = re.compile(r"\bmacro_rules!\s+[a-z]\b")
_MAGIC_513_BOUND_RE = re.compile(r"\bn\s*<\s*513\b")
_STALE_FIXED_BUF_UNSAFE_LINK_RE = re.compile(r"stack-buf-primitives/src/fixed_buf\.rs")
_XDP_HELPER_FN_RE = re.compile(r"\b(?:pub\s+)?fn\s+(ptr_at|read_at)\s*(?:<[^>]*>)?\s*\([^)]*XdpContext")
_TRY_XDP_FN_SIG_RE = re.compile(r"\b(?:pub\s+)?fn\s+try_xdp_firewall\s*(?:<[^>]*>)?\s*\(([^)]*)\)")
_XDP_14_PLUS_TOT_RE = re.compile(r"\b14\s*\+\s*(?:tot|total_len)\b")
_SPI_TX_FN_SIG_RE = re.compile(r"\bfn\s+transaction\s*\(([^)]*)\)")
_SPI_TX_OPS_ITER_RE = re.compile(r"\bfor\s+\w+\s+in\s+ops\b|\bops\.(?:iter_mut|iter|into_iter)\s*\(")
_I2C_NACK_ASSERT_RE = re.compile(r"\bassert(?:_eq)?!\s*\([^\n;]*(?:nack|Nack)[^\n;]*\)")
_IPV6_UNCONDITIONAL_FRAG_DROP_RE = re.compile(
    r"!\s*matches!\s*\(\s*next_hdr\s*,\s*44\s*\)|\bnext_hdr\s*==\s*44\s*\{\s*return\s+None\s*;\s*\}"
)
_STALE_SINGLE_UNSAFE_RE = re.compile(r"بحدّ\s*`?unsafe`?\s*واحد")
_EXACT_FIVE_UNSAFE_RE = re.compile(r"\b5\s+كتل\s+`?unsafe`?")
_IMPL_SPIDEVICE_MOCKSPI_RE = re.compile(r"\bimpl\s+SpiDevice\s+for\s+MockSpi\b")
_IMPL_OUTPUTPIN_MOCKVALVE_RE = re.compile(r"\bimpl\s+OutputPin\s+for\s+MockValve\b")
_H2_HEADING_RE = re.compile(r"^##\s+", re.M)
_DELAY_METHOD_DEF_RE = re.compile(r"\bfn\s+(delay_us|delay_ms)\s*\(")
_DELAY_MS_10K_CALL_RE = re.compile(r"\.delay_ms\s*\(\s*10_000\s*\)")
_EX10_HAL_10K_TEST_RE = re.compile(
    r"\.delay_ms\s*\(\s*10_000\s*\)|\bpulse_reset_with_delay\s*\([^)]*\b10_000\b", re.S
)
_NON_IPV4_FAIL_CLOSED_RE = re.compile(r"!=\s*0x0800\s*\{[^}]*(?:Err\s*\(|XDP_DROP)", re.S)
_NON_IPV4_XDP_PASS_RE = re.compile(r"!=\s*0x0800\s*\{[^}]*XDP_PASS", re.S)
_NON_IPV4_OK_NONE_OR_PASS_RE = re.compile(
    r"!=\s*0x0800\s*\{[^}]*(?:Ok\s*\(\s*None\s*\)|XDP_PASS)", re.S
)
_WILDCARD_PROTO_FAIL_CLOSED_RE = re.compile(
    r"_\s*=>\s*(?:\{[^}]*(?:Err\s*\(|XDP_DROP)[^}]*\}|[^,}\n]*(?:Err\s*\(|XDP_DROP))", re.S
)
_WILDCARD_PROTO_XDP_PASS_RE = re.compile(
    r"_\s*=>\s*(?:\{[^}]*XDP_PASS[^}]*\}|[^,}\n]*XDP_PASS)", re.S
)
_WILDCARD_PROTO_OK_NONE_OR_PASS_RE = re.compile(
    r"_\s*=>\s*(?:\{[^}]*(?:Ok\s*\(\s*None\s*\)|XDP_PASS)[^}]*\}|[^,}\n]*(?:Ok\s*\(\s*None\s*\)|XDP_PASS))",
    re.S,
)
_MAGIC_DROP_ONE_RE = re.compile(r"\{\s*1\s*\}\s*else|return\s+Ok\s*\(\s*1\s*\)")
_IPV4_VER_FAIL_CLOSED_RE = re.compile(
    r"(?:>>\s*4\s*\)?\s*!=\s*4|\bver(?:sion)?\s*!=\s*4)[^{;]*\{[^}]*(?:Err\s*\(|XDP_DROP)", re.S
)
_IPV4_HL_FAIL_CLOSED_RE = re.compile(
    r"(?:\b(?:hl|hdr_len|ipv4_hlen)\s*<\s*20\b|\bihl\s*<\s*5\b)[^{;]*\{[^}]*(?:Err\s*\(|XDP_DROP)",
    re.S,
)
_IPV4_TOT_FAIL_CLOSED_RE = re.compile(
    r"\b(?:tot|total_len)\s*<\s*(?:hl|hdr_len|ipv4_hlen)\b[^{;]*\{[^}]*(?:Err\s*\(|XDP_DROP)", re.S
)
_UNSAFE_BLOCK_RE = re.compile(r"\bunsafe\s*\{")
_GET_PTR_CALL_RE = re.compile(r"\.\s*get_ptr\s*\(")
_UNSAFE_FN_GET_PTR_RE = re.compile(r"\bunsafe\s+fn\s+get_ptr\b")
_STALE_AMP_PORTS_RE = re.compile(r"\[\s*19\s*,\s*11211\s*\]")
_BLOCKED_23_2323_RE = re.compile(r"\[\s*23\s*,\s*2323\s*\]")
_SHELL_FENCE_LANGS = frozenset({"bash", "sh", "shell", "zsh"})
_QEMU_FENCE_LANGS = frozenset({"bash", "sh", "shell", "zsh", "toml"})


def _extract_braced_item(text: str, start: int) -> str | None:
    """Return the brace-balanced `{ ... }` block starting at or after `start`, or None."""
    brace_open = text.find("{", start)
    if brace_open == -1:
        return None
    depth = 0
    for idx in range(brace_open, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[brace_open : idx + 1]
    return None


def _has_unsafe_get_ptr(masked_code: str) -> bool:
    """Return True if any brace-balanced `unsafe { ... }` block calls `.get_ptr(`."""
    return any(
        (blk := _extract_braced_item(masked_code, m.start())) is not None
        and bool(_GET_PTR_CALL_RE.search(blk))
        for m in _UNSAFE_BLOCK_RE.finditer(masked_code)
    )


def _extract_fn_body(code: str, fn_name: str) -> str | None:
    """Extract `{ ... }` body of `fn <fn_name>(...)`, masking comments/strings and skipping `;` decls."""
    masked = lex_rust2024_via_audit(code).masked_code
    for m in re.finditer(rf"\bfn\s+{re.escape(fn_name)}\s*(?:<[^>]*>)?\s*\(", masked):
        p_depth = b_depth = 0
        for idx in range(m.start(), len(masked)):
            ch = masked[idx]
            if ch in "([":
                p_depth, b_depth = p_depth + (ch == "("), b_depth + (ch == "[")
            elif ch in ")]":
                p_depth, b_depth = max(0, p_depth - (ch == ")")), max(0, b_depth - (ch == "]"))
            elif p_depth == 0 and b_depth == 0 and ch in ";{":
                if ch == "{" and (body := _extract_braced_item(masked, idx)) is not None:
                    return body
                break
    return None


def verify_level10_common_code_hygiene(
    file_path: pathlib.Path, text: str, rel_posix: str, errors: List[str],
) -> None:
    """Reject `Ordering as Ord` / atomic alias shadowing and jammed `} } }` closing braces in Level 10."""
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        code = strip_line_comments(block.body)
        if _ORDERING_SHADOW_ALIAS_RE.search(code):
            errors.append(f"{rel_posix}:{block.line_no}: level10-alias-shadowing lint: avoid aliasing `Ordering as Ord` or compact atomic aliases (`Au`/`A8`); use canonical `Ordering` / `AtomicUsize` / `AtomicU8` names")
        if _JAMMED_CLOSING_BRACES_RE.search(code):
            errors.append(f"{rel_posix}:{block.line_no}: level10-jammed-braces lint: jammed closing braces `}} }} }}` in Level 10 snippet; format each closing brace on its own line")
        if _CODE_GOLF_SEL_RE.search(code):
            errors.append(f"{rel_posix}:{block.line_no}: level10-identifier-hygiene lint: avoid single-letter destructuring `let (s, e, l)`; use descriptive `let (start, end, len)`")
        if _CODE_GOLF_TAIL_RE.search(code):
            errors.append(f"{rel_posix}:{block.line_no}: level10-identifier-hygiene lint: avoid single-letter `let t = self.tail`; use descriptive `let tail = self.tail`")
        if _CODE_GOLF_HT_RE.search(code):
            errors.append(f"{rel_posix}:{block.line_no}: level10-identifier-hygiene lint: avoid single-letter destructuring `let (h, t)`; use descriptive `let (head, tail)`")
        if _SINGLE_LETTER_MACRO_RE.search(code):
            errors.append(f"{rel_posix}:{block.line_no}: level10-identifier-hygiene lint: avoid single-letter `macro_rules! s` alias; use explicit impls or a descriptive macro name")
        if _MAGIC_513_BOUND_RE.search(code):
            errors.append(f"{rel_posix}:{block.line_no}: level10-identifier-hygiene lint: avoid magic `n < 513` code-golf; use clear `n <= 512` capacity bound")


def verify_level10_04_parse_ipv6_parity(
    code: str, rel_posix: str, line_no: int, errors: List[str],
) -> None:
    """Verify `parse_ipv6` mutates `seen_fragment`, calls `parse_ipv6_frag`, never drops 44 unconditionally, and rejects trailing extensions."""
    body = _extract_fn_body(code, "parse_ipv6") or code
    if not re.search(r"\bmut\s+seen_fragment\b", body):
        errors.append(f"{rel_posix}:{line_no}: level10-xdp-parity lint: `parse_ipv6` must bind `seen_fragment` as mutable (`mut seen_fragment`)")
    if "parse_ipv6_frag(" not in body or "&mut seen_fragment" not in body:
        errors.append(f"{rel_posix}:{line_no}: level10-xdp-parity lint: `parse_ipv6` must invoke `parse_ipv6_frag(..., &mut seen_fragment)` for extension header 44")
    if _IPV6_UNCONDITIONAL_FRAG_DROP_RE.search(body):
        errors.append(f"{rel_posix}:{line_no}: level10-xdp-parity lint: `parse_ipv6` must not unconditionally drop `next_hdr == 44` instead of calling `parse_ipv6_frag`")
    for_m = re.search(r"\bfor\b", body)
    if for_m is not None:
        loop_blk = _extract_braced_item(body, for_m.start())
        post_loop = body[body.find(loop_blk, for_m.start()) + len(loop_blk) :] if loop_blk else ""
        if not re.search(r"(?:matches!\s*\([^)]*(?:0\s*\|\s*43|43\s*\|\s*44)|IPPROTO_HOPOPTS)", post_loop):
            errors.append(f"{rel_posix}:{line_no}: level10-xdp-parity lint: `parse_ipv6` must reject trailing IPv6 extension headers after the 4-iteration loop")


def _verify_level10_04_guardrails(
    file_path: pathlib.Path, text: str, rel_posix: str, errors: List[str],
) -> None:
    """Enforce Lesson 10.4 XDP parity, RFC 791 IPv4 `MF=1` alignment, `parse_ipv6` fragment/post-loop parity, and `validate_l4` port parity."""
    has_h2 = bool(_H2_HEADING_RE.search(text))
    for stale, label in (
        ("ICMP_MIN_HLEN = 4", "stale `ICMP_MIN_HLEN = 4`"),
        ("(8B/20B/4B)", "stale `(8B/20B/4B)` ICMP header size in diagram"),
        ("l4.len() >= 4", "stale `l4.len() >= 4` ICMP check"),
    ):
        if stale in text:
            errors.append(f"{rel_posix}:1: level10-xdp-parity lint: contains {label} (expected 8 bytes)")
    found_parse_l2_l3 = False
    found_parse_ipv6 = False
    rust_masked_blocks: List[str] = []
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        code = lex_rust2024_via_audit(block.body).masked_code
        rust_masked_blocks.append(code)
        l2_l3_body = _extract_fn_body(code, "parse_l2_l3")
        if l2_l3_body is not None:
            found_parse_l2_l3 = True
            if not (re.search(r"\brem\s*%\s*8\s*!=\s*0\b", l2_l3_body) or "rem.is_multiple_of(8)" in l2_l3_body):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-parity lint: `parse_l2_l3` is missing RFC 791 IPv4 `MF=1` 8-byte payload alignment check (`rem % 8 != 0`)")
        if _extract_fn_body(code, "parse_ipv6") is not None:
            found_parse_ipv6 = True
            verify_level10_04_parse_ipv6_parity(code, rel_posix, block.line_no, errors)
        val_l4_body = _extract_fn_body(code, "validate_l4")
        if val_l4_body is not None:
            if _STALE_AMP_PORTS_RE.search(code):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-parity lint: `validate_l4` uses stale `[19, 11211]` ports; align with `BLOCKED_PORTS = [23, 2323]`")
            if not (_BLOCKED_23_2323_RE.search(code) and "BLOCKED_PORTS" in val_l4_body):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-parity lint: `validate_l4` must enforce `BLOCKED_PORTS = [23, 2323]` parity with `examples/level-10-nostd/src/xdp.rs`")
    rust_combined = "\n".join(rust_masked_blocks)
    if "ICMP_MIN_HLEN = 8" not in rust_combined and "ICMP_MIN_HLEN: usize = 8" not in rust_combined:
        errors.append(f"{rel_posix}:1: level10-xdp-parity lint: missing `ICMP_MIN_HLEN = 8` parity in fenced Rust code")
    if "seen_fragment" not in rust_combined:
        errors.append(f"{rel_posix}:1: level10-xdp-parity lint: missing `seen_fragment` duplicate-fragment guard in fenced Rust code")
    if "is_more_fragments" not in rust_combined:
        errors.append(f"{rel_posix}:1: level10-xdp-parity lint: missing `is_more_fragments` UDP length guard in fenced Rust code")
    if has_h2 and not found_parse_l2_l3:
        errors.append(f"{rel_posix}:1: level10-xdp-parity lint: Lesson 10.4 is missing required `fn parse_l2_l3(` snippet")
    if ("## ملحق:" in text or "parse_ipv6" in text) and not found_parse_ipv6:
        errors.append(f"{rel_posix}:1: level10-xdp-parity lint: Lesson 10.4 is missing required `fn parse_ipv6(` snippet")


def verify_level10_01_unsafe_count(text: str, rel_posix: str, errors: List[str]) -> None:
    """Enforce accurate `stack-buf-primitives` `unsafe` block count (5 blocks, never stale 1) in Lesson 10.1."""
    has_headings = bool(re.search(r"^#+\s+", text, re.M))
    require_five_count = "stack-buf-primitives" in text or "## ملحق:" in text
    found_five_count = False
    for line_no, raw in strip_fenced_blocks_for_links(text):
        if _STALE_SINGLE_UNSAFE_RE.search(raw):
            errors.append(f"{rel_posix}:{line_no}: level10-01-unsafe-count lint: stale claim of 1 `unsafe` block in `stack-buf-primitives`; document the actual 5 `unsafe` blocks accurately")
        if _STALE_FIXED_BUF_UNSAFE_LINK_RE.search(raw) and ("unsafe" in raw or "5 كتل" in raw) and "stack-buf-primitives/src/lib.rs" not in raw:
            errors.append(f"{rel_posix}:{line_no}: level10-01-unsafe-count lint: `stack-buf-primitives` `unsafe` blocks live in `examples/stack-buf-primitives/src/lib.rs`, not `fixed_buf.rs`")
        if "stack-buf-primitives" in raw and _EXACT_FIVE_UNSAFE_RE.search(raw):
            found_five_count = True
    if has_headings and require_five_count and not found_five_count:
        errors.append(f"{rel_posix}:1: level10-01-unsafe-count lint: Lesson 10.1 must document the 5 `unsafe` blocks in `stack-buf-primitives` accurately")


def verify_level10_02b_real_hal_mocks(
    file_path: pathlib.Path, text: str, rel_posix: str, errors: List[str],
) -> None:
    """Ensure Lesson 10.2b Section 3.ب and 3.ج implement real `SpiDevice`/`OutputPin` traits on mocks."""
    prose_lines = list(strip_fenced_blocks_for_links(text))
    total_lines = len(text.splitlines())
    rust_blocks = [b for b in extract_fenced_blocks(file_path, text) if is_rust_fence_info(b.info)]
    sec3b = _find_h3_span(prose_lines, r"^##\s+3\.\s+", "### ب)", total_lines)
    if sec3b is not None:
        sec3b_blocks = [b for b in rust_blocks if sec3b[0] < b.line_no < sec3b[1]]
        if sec3b_blocks:
            sec3b_code = "\n".join(strip_line_comments(b.body) for b in sec3b_blocks)
            if not _IMPL_SPIDEVICE_MOCKSPI_RE.search(sec3b_code):
                errors.append(f"{rel_posix}:{sec3b_blocks[0].line_no}: level10-hal-mock-trait lint: Section 3.ب `MockSpi` must implement `impl SpiDevice for MockSpi`")
            if not _IMPL_OUTPUTPIN_MOCKVALVE_RE.search(sec3b_code):
                errors.append(f"{rel_posix}:{sec3b_blocks[0].line_no}: level10-hal-mock-trait lint: Section 3.ب `MockValve` must implement `impl OutputPin for MockValve`")
    sec3c = _find_h3_span(prose_lines, r"^##\s+3\.\s+", "### ج)", total_lines)
    if sec3c is not None:
        for block in rust_blocks:
            if not (sec3c[0] < block.line_no < sec3c[1]):
                continue
            code = strip_line_comments(block.body)
            if "fn run_case(" in code:
                errors.append(f"{rel_posix}:{block.line_no}: level10-hal-mock-trait lint: Section 3.ج must test `PressureGauge::sample_and_flag` via real `MockSpi`/`MockValve` trait impls instead of a disconnected `fn run_case(` shortcut")
            if not _IMPL_SPIDEVICE_MOCKSPI_RE.search(code) or not _IMPL_OUTPUTPIN_MOCKVALVE_RE.search(code):
                errors.append(f"{rel_posix}:{block.line_no}: level10-hal-mock-trait lint: Section 3.ج fault-injection block must implement `SpiDevice for MockSpi` and `OutputPin for MockValve`")


def verify_level10_01_qemu_workflow(
    text: str, rel_posix: str, errors: List[str], file_path: pathlib.Path | None = None,
) -> None:
    """Ensure Lesson 10.1 retains reproducible bare-metal QEMU build & run commands in fenced shell/toml blocks."""
    if not _H2_HEADING_RE.search(text) and "QEMU" not in text and "qemu-system-arm" not in text:
        return
    src_path = file_path or pathlib.Path(rel_posix)
    fenced_cmd = "\n".join(
        b.body for b in extract_fenced_blocks(src_path, text)
        if (b.info_tokens[0].lower() if b.info_tokens else "") in _QEMU_FENCE_LANGS
    )
    if "qemu-system-arm" not in fenced_cmd:
        errors.append(f"{rel_posix}:1: level10-01-qemu-workflow lint: Lesson 10.1 must include reproducible `qemu-system-arm` execution instructions in a fenced shell/toml block")
    if "thumbv7m-none-eabi" not in fenced_cmd and "thumbv7em-none-eabihf" not in fenced_cmd:
        errors.append(f"{rel_posix}:1: level10-01-qemu-workflow lint: Lesson 10.1 QEMU workflow must specify Cortex-M target `thumbv7m-none-eabi` or `thumbv7em-none-eabihf` in a fenced block")
    if "lm3s6965evb" not in fenced_cmd and "mps2-an385" not in fenced_cmd:
        errors.append(f"{rel_posix}:1: level10-01-qemu-workflow lint: Lesson 10.1 QEMU workflow must specify machine `lm3s6965evb` or `mps2-an385` in a fenced block")
    if "cargo run" not in fenced_cmd:
        errors.append(f"{rel_posix}:1: level10-01-qemu-workflow lint: Lesson 10.1 QEMU workflow must include a reproducible `cargo run` command in a fenced shell block")


def _check_delay_ns_chunked_impl(
    code: str, source_label: str, line_no: int, errors: List[str],
) -> None:
    """Verify `trait DelayNs { ... }` defines chunked `delay_us` and `delay_ms` without `saturating_mul`."""
    trait_m = re.search(r"\btrait\s+DelayNs\b", code)
    trait_body = _extract_braced_item(code, trait_m.start()) if trait_m is not None else None
    if trait_body is None:
        errors.append(f"{source_label}:{line_no}: level10-delay-ns-overflow lint: missing `trait DelayNs` definition")
        return
    matches = list(_DELAY_METHOD_DEF_RE.finditer(trait_body))
    found_methods = {m.group(1) for m in matches}
    for req_method in ("delay_us", "delay_ms"):
        if req_method not in found_methods:
            errors.append(f"{source_label}:{line_no}: level10-delay-ns-overflow lint: `trait DelayNs` is missing `{req_method}` implementation")
    for m in matches:
        method_name = m.group(1)
        body = _extract_braced_item(trait_body, m.start()) or ""
        if "saturating_mul" in body:
            errors.append(f"{source_label}:{line_no}: level10-delay-ns-overflow lint: `DelayNs::{method_name}` uses `saturating_mul` truncation on `u32` (silently caps `10_000` ms at ~4.29s); use a chunked `while` loop")
        if not re.search(r"\bwhile\b", body) or "self.delay_ns(" not in body:
            errors.append(f"{source_label}:{line_no}: level10-delay-ns-overflow lint: `DelayNs::{method_name}` must use a chunked `while` loop calling `self.delay_ns(...)`")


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
        code = lex_rust2024_via_audit(block.body).masked_code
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
            rs_code = lex_rust2024_via_audit(snapshot_read_text(rs_path)).masked_code
            _check_delay_ns_chunked_impl(rs_code, crate_rel, 1, errors)

    hal_tests_rel = "examples/level-10-nostd/tests/hal_tests.rs"
    hal_tests_path = repo_root / hal_tests_rel
    if hal_tests_path.is_file():
        tests_code = lex_rust2024_via_audit(snapshot_read_text(hal_tests_path)).masked_code
        if not _DELAY_MS_10K_CALL_RE.search(tests_code):
            errors.append(
                f"{hal_tests_rel}:1: level10-delay-ns-overflow lint: "
                "`examples/level-10-nostd/tests/hal_tests.rs` must test `delay_ms(10_000)`"
            )

    ex10_hal_candidates = [
        repo_root / rel
        for rel in (
            "exercises/ex-10-nostd-mmio/tests/hal_tests.rs",
            "exercises/ex-10-nostd-mmio/src/hal_tests.rs",
        )
        if (repo_root / rel).is_file()
    ]
    if ex10_hal_candidates:
        ex10_hal_code = "\n".join(
            lex_rust2024_via_audit(snapshot_read_text(p)).masked_code for p in ex10_hal_candidates
        )
        if not _EX10_HAL_10K_TEST_RE.search(ex10_hal_code):
            errors.append(
                "exercises/ex-10-nostd-mmio/tests/hal_tests.rs:1: level10-delay-ns-overflow lint: "
                "`ex-10-nostd-mmio` HAL tests must test a `10_000` ms delay (`delay_ms(10_000)` or `pulse_reset_with_delay(..., 10_000)`)"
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
            impl_spi_m = re.search(r"\bimpl\s+SpiDeviceTx\s+for\s+", code)
            impl_spi_body = _extract_braced_item(code, impl_spi_m.start()) if impl_spi_m is not None else None
            tx_sig = _SPI_TX_FN_SIG_RE.search(impl_spi_body) if impl_spi_body is not None else None
            tx_body = _extract_fn_body(impl_spi_body, "transaction") if impl_spi_body is not None else None
            if tx_sig is not None and tx_body is not None:
                params = tx_sig.group(1)
                if re.search(r",\s*_\w*\s*:", params) or not _SPI_TX_OPS_ITER_RE.search(tx_body):
                    errors.append(f"{rel_posix}:{block.line_no}: level10-hal-real-driver-mock lint: Section 5.ب `MockSpiTx::transaction` must iterate over `ops` rather than ignoring `ops` or hardcoding logs")

    sec6b = _find_h3_span(prose_lines, r"^##\s+6\.\s+", "### ب)", total_lines)
    if sec6b is None and (has_appendix or has_sec6):
        errors.append(f"{rel_posix}:1: level10-hal-real-driver-mock lint: missing Section 6.ب (`### ب)`) I2C mock subsection")
    elif sec6b is not None:
        blocks_6b = [b for b in rust_blocks if sec6b[0] < b.line_no < sec6b[1]]
        if not blocks_6b:
            errors.append(f"{rel_posix}:{sec6b[0]}: level10-hal-real-driver-mock lint: Section 6.ب has no Rust mock block invoking `read_temp_raw`")
        has_nack_assert = False
        for block in blocks_6b:
            code = strip_line_comments(block.body)
            if not re.search(r"\bimpl\s+I2c\s+for\s+", code):
                errors.append(f"{rel_posix}:{block.line_no}: level10-hal-real-driver-mock lint: Section 6.ب I2C mock must implement `impl I2c for <Mock>`")
            if not _has_function_call(code, "read_temp_raw"):
                errors.append(f"{rel_posix}:{block.line_no}: level10-hal-real-driver-mock lint: Section 6.ب I2C mock must invoke the real `read_temp_raw(...)` driver")
            if _I2C_NACK_ASSERT_RE.search(code):
                has_nack_assert = True
        if blocks_6b and not has_nack_assert:
            errors.append(f"{rel_posix}:{blocks_6b[0].line_no}: level10-hal-real-driver-mock lint: Section 6.ب I2C mock must assert an explicit `NACK` error (`Err(\"nack\")`) for a wrong address")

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
    file_path: pathlib.Path,
    text: str,
    rel_posix: str,
    errors: List[str],
    repo_root: pathlib.Path | None = None,
) -> None:
    """Enforce Lesson 10.4 XDP fail-open (`ARP`/`IPv6`/`ICMP`), fail-closed IPv4/TCP bounds, safe `get_ptr`, and `veth`/`bpf-linker`."""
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
        code = lex_rust2024_via_audit(block.body).masked_code

        if _has_unsafe_get_ptr(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: "
                "`HashMap::get_ptr` is safe in `aya-ebpf` 0.1; do not wrap `.get_ptr(...)` in `unsafe`"
            )

        if "// ❌" not in block.body and "compile_fail" not in block.info_tokens:
            for helper_m in _XDP_HELPER_FN_RE.finditer(code):
                prefix = code[max(0, helper_m.start() - 80) : helper_m.start()]
                if "#[inline(always)]" not in prefix:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: "
                        f"`fn {helper_m.group(1)}` packet-bounds helper must be annotated with `#[inline(always)]` for the eBPF verifier"
                    )

        xdp_entry_body = _extract_fn_body(code, "xdp_firewall")
        if xdp_entry_body is not None and not re.search(r"\btry_xdp_firewall\s*\(", xdp_entry_body):
            errors.append(
                f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: "
                "`#[xdp] pub fn xdp_firewall` must delegate packet parsing to `try_xdp_firewall(...)`"
            )

        try_sig = _TRY_XDP_FN_SIG_RE.search(code)
        try_body = _extract_fn_body(code, "try_xdp_firewall")
        if try_sig is not None and try_body is not None:
            first_param = try_sig.group(1).split(",", 1)[0].strip()
            if re.match(r"^_\w*\s*:", first_param) or not re.search(r"\bctx\b", try_body):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: "
                    "`try_xdp_firewall` must inspect `ctx` instead of acting as a hardcoded stub"
                )
        if try_body is not None and (
            "0x0800" in try_body or "XDP_" in try_body or "match" in try_body or "ip[" in try_body
        ):
            found_try_xdp = True
            if _NON_IPV4_FAIL_CLOSED_RE.search(try_body) or not _NON_IPV4_XDP_PASS_RE.search(try_body):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `try_xdp_firewall` must fail-open (`XDP_PASS`) for non-IPv4 EtherTypes (`ARP`/`IPv6`), never `XDP_DROP`/`Err`")
            if _WILDCARD_PROTO_FAIL_CLOSED_RE.search(try_body) or not _WILDCARD_PROTO_XDP_PASS_RE.search(try_body):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `try_xdp_firewall` must fail-open (`XDP_PASS`) for non-TCP/UDP protocols (`ICMP`), never `XDP_DROP`/`Err`")
            if _MAGIC_DROP_ONE_RE.search(try_body):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `try_xdp_firewall` must use named `XDP_DROP` instead of magic numeric literal `1`")
            if not _IPV4_VER_FAIL_CLOSED_RE.search(try_body):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `try_xdp_firewall` must fail-closed (`Err(())`) on invalid IPv4 version (`!= 4`)")
            if not (_IPV4_HL_FAIL_CLOSED_RE.search(try_body) and _IPV4_TOT_FAIL_CLOSED_RE.search(try_body)):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `try_xdp_firewall` must validate fail-closed IPv4 header length (`hl < 20` / `ihl < 5`) and total length (`tot < hl`)")
            if not _XDP_14_PLUS_TOT_RE.search(try_body):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `try_xdp_firewall` must validate `14 + tot` packet bounds against `ctx.data_end()`")

        inspect_body = _extract_fn_body(code, "inspect_l2_l4")
        if inspect_body is not None:
            for_m = re.search(r"\bfor\b", inspect_body)
            loop_blk = _extract_braced_item(inspect_body, for_m.start()) if for_m is not None else None
            post_loop = (
                inspect_body[inspect_body.find(loop_blk, for_m.start()) + len(loop_blk) :]
                if (for_m is not None and loop_blk is not None)
                else ""
            )
            if not re.search(r"(?:is_vlan\s*\(|0x8100)", post_loop):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-parity lint: "
                    "`inspect_l2_l4` must fail closed (`Drop`) on a third stacked VLAN tag after the 2-tag loop"
                )

        l2_body = _extract_fn_body(code, "parse_l2_l3")
        if l2_body is not None and ("0x0800" in l2_body or has_h2):
            if _NON_IPV4_FAIL_CLOSED_RE.search(l2_body) or not _NON_IPV4_OK_NONE_OR_PASS_RE.search(l2_body):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `parse_l2_l3` must fail-open (`Ok(None)` / `XDP_PASS`) for non-IPv4 EtherTypes (`ARP`/`IPv6`)")

        l4_body = _extract_fn_body(code, "parse_l4_port")
        if l4_body is not None:
            found_parse_l4 = True
            if _WILDCARD_PROTO_FAIL_CLOSED_RE.search(l4_body) or not _WILDCARD_PROTO_OK_NONE_OR_PASS_RE.search(l4_body):
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `parse_l4_port` must fail-open (`Ok(None)` / `XDP_PASS`) for non-TCP/UDP protocols (`ICMP`)")
            if "ptr_at::<[u8; 20]>" not in l4_body:
                errors.append(f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `parse_l4_port` must prove full 20-byte TCP header bounds via `ptr_at::<[u8; 20]>`")

    if repo_root is not None:
        aya_shim = repo_root / "tools" / "rl-snippet-externs" / "aya-ebpf" / "src" / "lib.rs"
        if aya_shim.is_file():
            shim_masked = lex_rust2024_via_audit(snapshot_read_text(aya_shim)).masked_code
            if _UNSAFE_FN_GET_PTR_RE.search(shim_masked):
                errors.append(
                    "tools/rl-snippet-externs/aya-ebpf/src/lib.rs:1: level10-xdp-safety lint: "
                    "`HashMap::get_ptr` in `aya-ebpf` host shim must be a safe `pub fn`, not `unsafe fn`"
                )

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
