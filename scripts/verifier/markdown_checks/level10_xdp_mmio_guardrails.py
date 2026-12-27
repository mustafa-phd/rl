"""Level 10 XDP operational safety, MMIO bitmask `+`, layout, and parity guardrails."""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.core import extract_fenced_blocks, split_top_level_commas
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import (
    classify_block,
    lex_rust2024_via_audit,
    symbol_index_via_audit,
)
from verifier.snapshot import snapshot_read_text

_H2_HEADING_RE = re.compile(r"^##\s+", re.M)
_XDP_HELPER_FN_RE = re.compile(r"\b(?:pub\s+)?fn\s+(ptr_at|read_at)\s*(?:<[^>]*>)?\s*\([^)]*XdpContext")
_XDP_14_PLUS_TOT_RE = re.compile(r"\b14\s*\+\s*(?:tot|total_len)\b")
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
_IPV4_FRAG_CHECK_RE = re.compile(
    r"(?:&\s*(?:0x1fff|0x3fff|0x1f|31)\b|\bfrag_(?:off|field)\b|\bis_more_fragments\b)",
    re.I,
)
_PROTO_CHECK_RE = re.compile(
    r"\bmatch\s+(?:ip\s*\[\s*9\s*\]|proto\b)|(?:\bip\s*\[\s*9\s*\]|\bproto\b)\s*(?:==|!=)\s*(?:6|17|IPPROTO_)",
)
_L4_READ_RE = re.compile(
    r"(?:\b(?:rd|read_at|ptr_at)\s*(?:::<[^>]*>)?\s*\([^)]*(?:16\s*\+\s*hl|14\s*\+\s*hl|l4_off|hl\s*\+\s*2)|\bptr_at\s*::<\s*\[\s*u8\s*;\s*20\s*\]\s*>)"
)
_UNSAFE_BLOCK_RE = re.compile(r"\bunsafe\s*\{")
_GET_PTR_CALL_RE = re.compile(r"\.\s*get_ptr\s*\(")
_UNSAFE_FN_GET_PTR_RE = re.compile(r"\bunsafe\s+fn\s+get_ptr\b")
_DROP_EVENT_STRUCT_RE = re.compile(r"\bstruct\s+DropEvent\b")
_DROP_EVENT_PAD_FIELD_RE = re.compile(r"\b_pad\s*:")
_SHELL_FENCE_LANGS = frozenset({"bash", "sh", "shell", "zsh"})

_WRITE_VOLATILE_CALL_RE = re.compile(r"\bwrite_volatile\s*\(")
_BITMASK_CONST_OR_FLAG_RE = re.compile(
    r"(?:\b[A-Z][A-Z0-9_]{2,}\b|\b(?:flag|flags|mask|bit|bits|irq|enable_\w+|ctrl_bit|status_bit)\b|1\s*<<|0b[01_]+|0x[0-9a-fA-F_]+)"
)
_ADD_OP_RE = re.compile(r"(?<!\+)\+(?![+=])")


def _extract_braced(text: str, start: int) -> str | None:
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


def _skip_balanced(text: str, pos: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for idx in range(pos, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch and not (close_ch == ">" and idx > 0 and text[idx - 1] == "-"):
            depth -= 1
            if depth == 0:
                return idx + 1
    return -1


def _extract_fn_sig_and_body(masked: str, fn_end: int) -> tuple[str | None, str | None]:
    n, idx = len(masked), fn_end
    while idx < n and masked[idx].isspace():
        idx += 1
    if idx < n and masked[idx] == "<":
        if (idx := _skip_balanced(masked, idx, "<", ">")) == -1:
            return None, None
        while idx < n and masked[idx].isspace():
            idx += 1
    if idx >= n or masked[idx] != "(" or (p_end := _skip_balanced(masked, idx, "(", ")")) == -1:
        return None, None
    params, p_d, b_d, a_d = masked[idx + 1 : p_end - 1], 0, 0, 0
    for cur in range(p_end, n):
        ch = masked[cur]
        if ch in "([<":
            p_d, b_d, a_d = p_d + (ch == "("), b_d + (ch == "["), a_d + (ch == "<")
        elif ch in ")]>" and not (ch == ">" and cur > 0 and masked[cur - 1] == "-"):
            p_d, b_d, a_d = max(0, p_d - (ch == ")")), max(0, b_d - (ch == "]")), max(0, a_d - (ch == ">"))
        elif p_d == 0 and b_d == 0 and a_d == 0 and ch in ";{":
            return params, (_extract_braced(masked, cur) if ch == "{" else None)
    return params, None


def _extract_all_fn_bodies(masked: str, fn_name: str) -> List[str]:
    return [
        b
        for m in re.finditer(rf"\bfn\s+{re.escape(fn_name)}\b", masked)
        if (b := _extract_fn_sig_and_body(masked, m.end())[1]) is not None
    ]


def _preceding_attr_lines(masked: str, pos: int) -> str:
    nl = masked.rfind("\n", 0, pos)
    same = masked[nl + 1 : pos]
    if (sep := max(same.rfind(";"), same.rfind("}"))) != -1:
        return same[sep + 1 :]
    lines = masked[:pos].splitlines()
    lines = lines[:-1] if (nl != pos - 1 and lines) else lines
    acc: List[str] = []
    for ln in reversed(lines):
        if not (s := ln.strip()):
            continue
        if (s.startswith(("#[", "]")) or acc) and not s.endswith((";", "}")):
            acc.append(s)
        else:
            break
    return "\n".join(reversed(acc)) + "\n" + same


def _has_unsafe_get_ptr(masked_code: str) -> bool:
    return any(
        (blk := _extract_braced(masked_code, m.start())) is not None
        and bool(_GET_PTR_CALL_RE.search(blk))
        for m in _UNSAFE_BLOCK_RE.finditer(masked_code)
    )


def _check_try_xdp_firewall(
    code: str, rel_posix: str, line_no: int, errors: List[str]
) -> bool:
    """Validate `try_xdp_firewall` operational safety; return True if a real handler was found."""
    found = False
    for try_m in re.finditer(r"\bfn\s+try_xdp_firewall\b", code):
        try_params, try_body = _extract_fn_sig_and_body(code, try_m.end())
        if try_params is None or try_body is None:
            continue
        first_param = try_params.split(",", 1)[0].strip()
        if re.match(r"^_\w*\s*:", first_param) or not re.search(r"\bctx\b", try_body):
            errors.append(
                f"{rel_posix}:{line_no}: level10-xdp-safety lint: `try_xdp_firewall` must inspect `ctx` instead of acting as a hardcoded stub"
            )
        if not ("0x0800" in try_body or "XDP_" in try_body or "match" in try_body or "ip[" in try_body):
            continue
        found = True
        if _NON_IPV4_FAIL_CLOSED_RE.search(try_body) or not _NON_IPV4_XDP_PASS_RE.search(try_body):
            errors.append(
                f"{rel_posix}:{line_no}: level10-xdp-safety lint: `try_xdp_firewall` must fail-open (`XDP_PASS`) for non-IPv4 EtherTypes (`ARP`/`IPv6`), never `XDP_DROP`/`Err`"
            )
        if _WILDCARD_PROTO_FAIL_CLOSED_RE.search(try_body) or not _WILDCARD_PROTO_XDP_PASS_RE.search(try_body):
            errors.append(
                f"{rel_posix}:{line_no}: level10-xdp-safety lint: `try_xdp_firewall` must fail-open (`XDP_PASS`) for non-TCP/UDP protocols (`ICMP`), never `XDP_DROP`/`Err`"
            )
        if _MAGIC_DROP_ONE_RE.search(try_body):
            errors.append(
                f"{rel_posix}:{line_no}: level10-xdp-safety lint: `try_xdp_firewall` must use named `XDP_DROP` instead of magic numeric literal `1`"
            )
        if not _IPV4_VER_FAIL_CLOSED_RE.search(try_body):
            errors.append(
                f"{rel_posix}:{line_no}: level10-xdp-safety lint: `try_xdp_firewall` must fail-closed (`Err(())`) on invalid IPv4 version (`!= 4`)"
            )
        if not (_IPV4_HL_FAIL_CLOSED_RE.search(try_body) and _IPV4_TOT_FAIL_CLOSED_RE.search(try_body)):
            errors.append(
                f"{rel_posix}:{line_no}: level10-xdp-safety lint: `try_xdp_firewall` must validate fail-closed IPv4 header length (`hl < 20` / `ihl < 5`) and total length (`tot < hl`)"
            )
        if not _XDP_14_PLUS_TOT_RE.search(try_body):
            errors.append(
                f"{rel_posix}:{line_no}: level10-xdp-safety lint: `try_xdp_firewall` must validate `14 + tot` packet bounds against `ctx.data_end()`"
            )
        if not _IPV4_FRAG_CHECK_RE.search(try_body):
            errors.append(
                f"{rel_posix}:{line_no}: level10-xdp-safety lint: `try_xdp_firewall` must reject non-initial IPv4 fragments (`(ip[6] & 0x1F) | ip[7] != 0` / `frag_off & 0x1FFF != 0`)"
            )
        proto_m = _PROTO_CHECK_RE.search(try_body)
        l4_m = _L4_READ_RE.search(try_body)
        if l4_m is not None and (proto_m is None or proto_m.start() > l4_m.start()):
            errors.append(
                f"{rel_posix}:{line_no}: level10-xdp-safety lint: `try_xdp_firewall` must check L4 protocol (`TCP`/`UDP`) before reading L4 header bytes"
            )
    return found


def verify_level10_04_xdp_operational_safety(
    file_path: pathlib.Path,
    text: str,
    rel_posix: str,
    errors: List[str],
    repo_root: pathlib.Path | None = None,
) -> None:
    """Enforce Lesson 10.4 XDP fail-open (`ARP`/`IPv6`/`ICMP`), fail-closed IPv4/TCP bounds,
    fragment and protocol ordering checks, `DropEvent._pad`, safe `get_ptr`, and `veth`/`bpf-linker`."""
    has_h2 = bool(_H2_HEADING_RE.search(text))
    found_try_xdp = found_parse_l4 = found_xdp_entry = False
    found_inspect_l2_l4 = found_parse_l2_l3 = False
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
                f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `HashMap::get_ptr` is safe in `aya-ebpf` 0.1; do not wrap `.get_ptr(...)` in `unsafe`"
            )

        if classify_block(block)[0] != "compile_fail":
            for helper_m in _XDP_HELPER_FN_RE.finditer(code):
                if "#[inline(always)]" not in _preceding_attr_lines(code, helper_m.start()):
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `fn {helper_m.group(1)}` packet-bounds helper must be annotated with `#[inline(always)]` for the eBPF verifier"
                    )
            for de_m in _DROP_EVENT_STRUCT_RE.finditer(code):
                de_body = _extract_braced(code, de_m.start())
                if de_body is not None and not _DROP_EVENT_PAD_FIELD_RE.search(de_body):
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `struct DropEvent` must include an explicit `_pad` field to prevent uninitialized padding leaks across eBPF ringbuf/perfbuf"
                    )

        for xdp_entry_body in _extract_all_fn_bodies(code, "xdp_firewall"):
            if "#[xdp]" in code:
                found_xdp_entry = True
            if not re.search(r"\btry_xdp_firewall\s*\(", xdp_entry_body):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `#[xdp] pub fn xdp_firewall` must delegate packet parsing to `try_xdp_firewall(...)`"
                )

        if _check_try_xdp_firewall(code, rel_posix, block.line_no, errors):
            found_try_xdp = True

        for inspect_body in _extract_all_fn_bodies(code, "inspect_l2_l4"):
            found_inspect_l2_l4 = True
            for_m = re.search(r"\bfor\b", inspect_body)
            loop_blk = _extract_braced(inspect_body, for_m.start()) if for_m is not None else None
            post_loop = inspect_body[inspect_body.find(loop_blk, for_m.start()) + len(loop_blk) :] if (for_m and loop_blk) else ""
            if not re.search(r"(?:is_vlan\s*\(|0x8100)[^{;]*\{[^}]*\bDrop\b", post_loop, re.S):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-parity lint: `inspect_l2_l4` must fail closed (`Drop`) on a third stacked VLAN tag after the 2-tag loop"
                )

        for l2_body in _extract_all_fn_bodies(code, "parse_l2_l3"):
            found_parse_l2_l3 = True
            if "0x0800" in l2_body or has_h2:
                if _NON_IPV4_FAIL_CLOSED_RE.search(l2_body) or not _NON_IPV4_OK_NONE_OR_PASS_RE.search(l2_body):
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `parse_l2_l3` must fail-open (`Ok(None)` / `XDP_PASS`) for non-IPv4 EtherTypes (`ARP`/`IPv6`)"
                    )

        for l4_body in _extract_all_fn_bodies(code, "parse_l4_port"):
            found_parse_l4 = True
            if _WILDCARD_PROTO_FAIL_CLOSED_RE.search(l4_body) or not _WILDCARD_PROTO_OK_NONE_OR_PASS_RE.search(l4_body):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `parse_l4_port` must fail-open (`Ok(None)` / `XDP_PASS`) for non-TCP/UDP protocols (`ICMP`)"
                )
            if "ptr_at::<[u8; 20]>" not in l4_body:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `parse_l4_port` must prove full 20-byte TCP header bounds via `ptr_at::<[u8; 20]>`"
                )

    if repo_root is not None:
        aya_shim = repo_root / "tools" / "rl-snippet-externs" / "aya-ebpf" / "src" / "lib.rs"
        if aya_shim.is_file() and _UNSAFE_FN_GET_PTR_RE.search(lex_rust2024_via_audit(snapshot_read_text(aya_shim)).masked_code):
            errors.append(
                "tools/rl-snippet-externs/aya-ebpf/src/lib.rs:1: level10-xdp-safety lint: `HashMap::get_ptr` in `aya-ebpf` host shim must be a safe `pub fn`, not `unsafe fn`"
            )

    if has_h2:
        if not found_try_xdp:
            errors.append(f"{rel_posix}:1: level10-xdp-safety lint: Lesson 10.4 must include a fail-open `try_xdp_firewall` XDP handler")
        if not found_xdp_entry and "## ملحق:" in text:
            errors.append(f"{rel_posix}:1: level10-xdp-safety lint: Lesson 10.4 must include `#[xdp] pub fn xdp_firewall` entry point")
        if not found_parse_l4:
            errors.append(f"{rel_posix}:1: level10-xdp-safety lint: Lesson 10.4 must include `parse_l4_port` with 20-byte TCP bounds proof")
        if not found_parse_l2_l3:
            errors.append(f"{rel_posix}:1: level10-xdp-safety lint: Lesson 10.4 must include `parse_l2_l3` fail-open L2/L3 parser")
        if "## ملحق:" in text and not found_inspect_l2_l4:
            errors.append(f"{rel_posix}:1: level10-xdp-safety lint: Lesson 10.4 must include `inspect_l2_l4` stacked-VLAN guard")
        shell_text = "\n".join(shell_bodies)
        if "ip netns" not in shell_text or "veth" not in shell_text:
            errors.append(f"{rel_posix}:1: level10-xdp-safety lint: Lesson 10.4 must include safe isolated `veth` + `ip netns` testing commands in a shell block")
        if "bpf-linker" not in shell_text or ("aya-template" not in shell_text and "bpfel-unknown-none" not in shell_text):
            errors.append(f"{rel_posix}:1: level10-xdp-safety lint: Lesson 10.4 must include `aya` / `bpf-linker` build commands in a shell block")


def verify_level10_mmio_bitmask_add_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Flag arithmetic `+` combining MMIO bitmask constants or bit-flag variables in the
    value argument of `ptr::write_volatile(dst, val)` (use bitwise OR `|` instead)."""
    if "write_volatile" not in text:
        return
    rel_posix = file_path.relative_to(repo_root).as_posix()
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        if classify_block(block)[0] == "compile_fail" or "// ❌" in block.body:
            continue
        if "write_volatile" not in block.body:
            continue
        masked = lex_rust2024_via_audit(block.body).masked_code
        for m in _WRITE_VOLATILE_CALL_RE.finditer(masked):
            open_paren = m.end() - 1
            close_end = _skip_balanced(masked, open_paren, "(", ")")
            if close_end == -1:
                continue
            args = split_top_level_commas(masked[open_paren + 1 : close_end - 1])
            if len(args) < 2:
                continue
            val_arg = args[1]
            if not _ADD_OP_RE.search(val_arg):
                continue
            if _BITMASK_CONST_OR_FLAG_RE.search(val_arg):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-mmio-bitmask-add lint: "
                    "`ptr::write_volatile` value argument combines bitmask/flag operand with arithmetic `+`; "
                    "use bitwise OR `|` to prevent carry-into-adjacent-bit corruption"
                )
                break


def verify_level10_repr_align_layout_guard(
    file_path: pathlib.Path,
    text: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject `#[repr(align(...))]` without `C` or `transparent` on multi-field structs in Level 10."""
    if "repr(" not in text or "align(" not in text:
        return
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        if classify_block(block)[0] == "compile_fail" or "// ❌" in block.body:
            continue
        if "align(" not in block.body:
            continue
        sym_idx = symbol_index_via_audit(block.body)
        if not sym_idx.parse_ok:
            continue
        for st in sym_idx.structs:
            if len(st.fields) < 2:
                continue
            reprs = set(getattr(st, "reprs", ()))
            if "align" in reprs and "C" not in reprs and "transparent" not in reprs:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-repr-align-layout lint: multi-field struct "
                    f"`{st.name}` uses `#[repr(align(...))]` without `C` or `transparent`; Rust may "
                    "reorder fields so field 0 is not guaranteed at offset 0 (use `#[repr(C, align(...))]`)"
                )


def verify_level10_parity_extensions(
    file_path: pathlib.Path,
    text: str,
    rel_posix: str,
    lesson_name: str,
    errors: List[str],
) -> None:
    """Additional Level 10.1 (`BumpSlab`), 10.2 (`BatchRing::drain_to`), and 10.3 (`SandboxPolicy::WORKER_STRICT.check`) checks."""
    rust_blocks = [b for b in extract_fenced_blocks(file_path, text) if is_rust_fence_info(b.info)]
    if lesson_name == "01-no-std-and-alloc.md":
        for block in rust_blocks:
            code = lex_rust2024_via_audit(block.body).masked_code
            if "struct BumpSlab" in code:
                if "is_power_of_two" not in code:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level10-01-bumpslab lint: `BumpSlab` must validate `align.is_power_of_two()`"
                    )
                if "checked_add" not in code:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level10-01-bumpslab lint: `BumpSlab` must compute aligned offset/end with overflow-safe `checked_add`"
                    )
    elif lesson_name == "02-mmio-volatile-and-interrupts.md":
        found_drain_to = False
        for block in rust_blocks:
            code = lex_rust2024_via_audit(block.body).masked_code
            for body in _extract_all_fn_bodies(code, "drain_to"):
                found_drain_to = True
                if "Release" not in body:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level10-02-batchring lint: `BatchRing::drain_to` must publish `head` with `Ordering::Release`"
                    )
        if ("BatchRing" in text or "## 5." in text or "## 6." in text) and not found_drain_to:
            errors.append(
                f"{rel_posix}:1: level10-02-batchring lint: Lesson 10.2 must include `BatchRing::drain_to` publishing `head` with `Release`"
            )
    elif lesson_name == "03-syscalls-and-sandboxing.md":
        has_h2 = bool(_H2_HEADING_RE.search(text))
        found_worker_strict_check = False
        for block in rust_blocks:
            code = lex_rust2024_via_audit(block.body).masked_code
            if "WORKER_STRICT" in code and (".check(" in code or "fn check(" in code):
                found_worker_strict_check = True
                break
        if has_h2 and not found_worker_strict_check:
            errors.append(
                f"{rel_posix}:1: level10-03-sandbox-policy lint: Lesson 10.3 must define and exercise `SandboxPolicy::WORKER_STRICT.check(...)`"
            )
