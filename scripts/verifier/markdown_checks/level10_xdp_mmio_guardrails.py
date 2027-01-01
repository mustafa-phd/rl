"""Level 10 XDP operational safety, MMIO bitmask `+`, layout, and parity guardrails."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional

from verifier.core import (
    H2_HEADING_PREFIX_RE,
    extract_all_fn_bodies,
    extract_braced_span,
    extract_fn_sig_and_body,
    has_leading_vulnerable_marker,
    skip_balanced,
    split_top_level_commas,
)
from verifier.core.shared_patterns import RUST_IDENT_WORD_RE
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import (
    classify_block,
    lex_rust2024_via_audit,
    symbol_index_via_audit,
)
from verifier.snapshot import ParsedMarkdownDoc, snapshot_is_file, snapshot_read_text, snapshot_rel_posix, get_parsed_markdown_doc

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
_RINGBUF_TUPLE_RESERVE_RE = re.compile(r"\.\s*reserve\s*::<\s*\([^)]*\)\s*>\s*\(")
_RINGBUF_PRIM_RESERVE_RE = re.compile(r"\.\s*reserve\s*::<\s*([iu](?:8|16|32|64|128|size))\s*>\s*\(")
_EBPF_MAP_STATIC_RE = re.compile(
    r"#\[\s*(?:[A-Za-z_]\w*::)*map(?:\s*\([^)]*\))?\s*\](?:\s*#\[[^\]]*\])*"
    r"\s*(?:pub(?:\s*\([^)]*\))?\s+)?static\s+(?:mut\s+)?([A-Za-z_]\w*)\b"
)
_SHADOW_TRY_XDP_RE = re.compile(r"\blet\s+(?:mut\s+)?try_xdp_firewall\s*=")
_SHELL_FENCE_LANGS = frozenset({"bash", "sh", "shell", "zsh"})

_WRITE_VOLATILE_CALL_RE = re.compile(r"\bwrite_volatile\s*\(")
_BITMASK_CONST_OR_FLAG_RE = re.compile(
    r"(?:\b[A-Z][A-Z0-9_]{2,}\b|\b(?:flag|flags|mask|bit|bits|irq|enable_\w+|ctrl_bit|status_bit)\b|1\s*<<|0b[01_]+|0x[0-9a-fA-F_]+)"
)
_ADD_OP_RE = re.compile(r"(?<!\+)\+(?![+=])")
_LET_BINDING_RE = re.compile(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)(?:\s*:[^=;]+)?\s*=\s*([^;]+);")
_IDENT_ONLY_RE = re.compile(r"^[A-Za-z_]\w*$")
_CTX_DATA_UNCHECKED_ADD_RE = re.compile(r"\bctx\s*\.\s*data\s*\(\s*\)\s*\+\s*([^;)\n,}>=<]+)")
_CTX_OFFSET_IGNORED_IDENTS = frozenset(
    {"as", "usize", "u8", "u16", "u32", "u64", "mem", "size_of", "core", "std"}
)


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
        (blk := extract_braced_span(masked_code, m.start())) is not None
        and bool(_GET_PTR_CALL_RE.search(blk))
        for m in _UNSAFE_BLOCK_RE.finditer(masked_code)
    )


def _check_try_xdp_firewall(
    code: str, rel_posix: str, line_no: int, errors: List[str]
) -> bool:
    """Validate `try_xdp_firewall` operational safety; return True if a real handler was found."""
    found = False
    for try_m in re.finditer(r"\bfn\s+try_xdp_firewall\b", code):
        try_params, try_body = extract_fn_sig_and_body(code, try_m.end())
        if try_params is None or try_body is None:
            continue
        first_param = try_params.split(",", 1)[0].strip()
        if re.match(r"^_\w*\s*:", first_param) or not re.search(r"\bctx\b", try_body):
            errors.append(
                f"{rel_posix}:{line_no}: level10-xdp-safety lint: `try_xdp_firewall` must inspect `ctx` instead of acting as a hardcoded stub"
            )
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
    *,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce Lesson 10.4 XDP fail-open (`ARP`/`IPv6`/`ICMP`), fail-closed IPv4/TCP bounds,
    fragment and protocol ordering checks, `DropEvent._pad`, safe `get_ptr`, and `veth`/`bpf-linker`."""
    has_h2 = bool(H2_HEADING_PREFIX_RE.search(text))
    found_try_xdp = found_parse_l4 = found_xdp_entry = False
    found_inspect_l2_l4 = found_parse_l2_l3 = has_drop_event = False
    seen_map_statics: dict[str, int] = {}
    prim_reserve_hits: List[tuple[int, str]] = []
    shell_bodies: List[str] = []

    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.code_blocks:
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
                has_drop_event = True
                de_body = extract_braced_span(code, de_m.start())
                if de_body is not None and not _DROP_EVENT_PAD_FIELD_RE.search(de_body):
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `struct DropEvent` must include an explicit `_pad` field to prevent uninitialized padding leaks across eBPF ringbuf/perfbuf"
                    )
            if _RINGBUF_TUPLE_RESERVE_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `RingBuf::reserve` must use a `#[repr(C)]` struct (e.g., `DropEvent`), never an ABI-unstable Rust tuple"
                )
            if not has_leading_vulnerable_marker(block.body):
                for map_m in _EBPF_MAP_STATIC_RE.finditer(code):
                    map_name = map_m.group(1)
                    if map_name in seen_map_statics:
                        errors.append(
                            f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: duplicate `#[map]` static `{map_name}` (already declared at line {seen_map_statics[map_name]}); define each eBPF map once"
                        )
                    else:
                        seen_map_statics[map_name] = block.line_no
                for prim_m in _RINGBUF_PRIM_RESERVE_RE.finditer(code):
                    prim_reserve_hits.append((block.line_no, prim_m.group(1)))

        for xdp_entry_body in extract_all_fn_bodies(code, "xdp_firewall"):
            if "#[xdp]" in code:
                found_xdp_entry = True
            if _SHADOW_TRY_XDP_RE.search(xdp_entry_body):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `#[xdp] pub fn xdp_firewall` must not shadow `try_xdp_firewall` with a local dummy closure; call the real `try_xdp_firewall(...)` directly"
                )
            elif not re.search(r"\btry_xdp_firewall\s*\(", xdp_entry_body):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `#[xdp] pub fn xdp_firewall` must delegate packet parsing to `try_xdp_firewall(...)`"
                )

        if _check_try_xdp_firewall(code, rel_posix, block.line_no, errors):
            found_try_xdp = True

        for inspect_body in extract_all_fn_bodies(code, "inspect_l2_l4"):
            found_inspect_l2_l4 = True
            for_m = re.search(r"\bfor\b", inspect_body)
            loop_blk = extract_braced_span(inspect_body, for_m.start()) if for_m is not None else None
            post_loop = inspect_body[inspect_body.find(loop_blk, for_m.start()) + len(loop_blk) :] if (for_m and loop_blk) else ""
            if not re.search(r"(?:is_vlan\s*\(|0x8100)[^{;]*\{[^}]*\bDrop\b", post_loop, re.S):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-parity lint: `inspect_l2_l4` must fail closed (`Drop`) on a third stacked VLAN tag after the 2-tag loop"
                )

        for l2_body in extract_all_fn_bodies(code, "parse_l2_l3"):
            found_parse_l2_l3 = True
            if "0x0800" in l2_body or has_h2:
                if _NON_IPV4_FAIL_CLOSED_RE.search(l2_body) or not _NON_IPV4_OK_NONE_OR_PASS_RE.search(l2_body):
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `parse_l2_l3` must fail-open (`Ok(None)` / `XDP_PASS`) for non-IPv4 EtherTypes (`ARP`/`IPv6`)"
                    )

        for l4_body in extract_all_fn_bodies(code, "parse_l4_port"):
            found_parse_l4 = True
            if _WILDCARD_PROTO_FAIL_CLOSED_RE.search(l4_body) or not _WILDCARD_PROTO_OK_NONE_OR_PASS_RE.search(l4_body):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `parse_l4_port` must fail-open (`Ok(None)` / `XDP_PASS`) for non-TCP/UDP protocols (`ICMP`)"
                )
            if "ptr_at::<[u8; 20]>" not in l4_body:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-xdp-safety lint: `parse_l4_port` must prove full 20-byte TCP header bounds via `ptr_at::<[u8; 20]>`"
                )

    if has_drop_event:
        for hit_line, prim_ty in prim_reserve_hits:
            errors.append(
                f"{rel_posix}:{hit_line}: level10-xdp-safety lint: `RingBuf::reserve::<{prim_ty}>` uses a primitive integer instead of `#[repr(C)] struct DropEvent`"
            )

    if repo_root is not None:
        aya_shim = repo_root / "tools" / "rl-snippet-externs" / "aya-ebpf" / "src" / "lib.rs"
        if snapshot_is_file(aya_shim) and _UNSAFE_FN_GET_PTR_RE.search(lex_rust2024_via_audit(snapshot_read_text(aya_shim)).masked_code):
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
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Flag arithmetic `+` combining MMIO bitmask constants or bit-flag variables in the
    value argument of `ptr::write_volatile(dst, val)` (use bitwise OR `|` instead)."""
    if "write_volatile" not in text:
        return
    rel_posix = (rel_posix or snapshot_rel_posix(file_path, repo_root))
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.code_blocks:
        if not is_rust_fence_info(block.info):
            continue
        if classify_block(block)[0] == "compile_fail" or has_leading_vulnerable_marker(block.body):
            continue
        if "write_volatile" not in block.body:
            continue
        masked = lex_rust2024_via_audit(block.body).masked_code
        local_bindings = {
            bm.group(1): bm.group(2)
            for bm in _LET_BINDING_RE.finditer(masked)
        }
        for m in _WRITE_VOLATILE_CALL_RE.finditer(masked):
            open_paren = m.end() - 1
            close_end = skip_balanced(masked, open_paren, "(", ")")
            if close_end == -1:
                continue
            args = split_top_level_commas(masked[open_paren + 1 : close_end - 1])
            if len(args) < 2:
                continue
            val_arg = args[1].strip()
            candidate_exprs = [val_arg]
            if _IDENT_ONLY_RE.match(val_arg) and val_arg in local_bindings:
                candidate_exprs.append(local_bindings[val_arg])
            if any(
                _ADD_OP_RE.search(expr) and _BITMASK_CONST_OR_FLAG_RE.search(expr)
                for expr in candidate_exprs
            ):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-mmio-bitmask-add lint: "
                    "`ptr::write_volatile` value argument combines bitmask/flag operand with arithmetic `+`; "
                    "use bitwise OR `|` to prevent carry-into-adjacent-bit corruption"
                )
                break


def _is_ctx_offset_ident_bounded(ident: str, masked: str) -> bool:
    """Return True if `ident` has an explicit upper bound or u8/u16 narrowing in `masked`."""
    esc = re.escape(ident)
    if re.search(
        rf"(?:^|[\s(|&!{{;,]){esc}\s*(?:>|>=|<|<=)\s*(?!ctx\s*\.\s*data_end\b)",
        masked,
        re.M,
    ):
        return True
    if re.search(rf"\blet\s+(?:mut\s+)?{esc}\b[^;]*=\s*(?:u8|u16)::", masked):
        return True
    if re.search(rf"\blet\s+(?:mut\s+)?{esc}\s*:\s*(?:u8|u16)\b", masked):
        return True
    return False


_EBPF_FN_DECL_RE = re.compile(r"\bfn\s+([A-Za-z_]\w*)\s*(?:<[^>{};]*>)?\s*\(")
_EBPF_FN_PTR_PARAM_RE = re.compile(r":\s*(?:unsafe\s+)?(?:extern\s+\"[^\"]*\"\s+)?fn\s*\(")
_EBPF_FN_PTR_ALIAS_RE = re.compile(r"\btype\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:<[^>]*>)?\s*=\s*(?:unsafe\s+)?(?:extern\s+\"[^\"]*\"\s+)?fn\s*\(")
_EBPF_INLINE_ALWAYS_RE = re.compile(r"#\[\s*inline\s*\(\s*always\s*\)\s*\]")
_EBPF_XDP_ENTRY_ATTR_RE = re.compile(r"#\[\s*(?:[A-Za-z_]\w*::)*xdp\b")
_EBPF_L10_04_REL = "level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md"


def _leading_attr_prefix(masked: str, fn_start: int) -> str:
    """Return the attribute/qualifier lines immediately preceding a `fn` keyword."""
    line_start = masked.rfind("\n", 0, fn_start) + 1
    lines_before = masked[:line_start].splitlines()
    collected: List[str] = [masked[line_start:fn_start]]
    for raw in reversed(lines_before):
        s = raw.strip()
        if not s:
            continue
        if s.startswith("#[") or s.endswith("]") or s in ("pub", "pub(crate)", "unsafe", "const", "async"):
            collected.append(s)
            continue
        break
    return "\n".join(reversed(collected))


def verify_ebpf_verifier_invariants(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject indirect `fn(...)` params and non-`#[inline(always)]` `XdpContext` helpers in eBPF blocks."""
    rel_posix = rel_posix or snapshot_rel_posix(file_path, repo_root)
    is_ebpf_lesson = rel_posix == _EBPF_L10_04_REL
    if "aya_ebpf" not in text and "XdpContext" not in text and not is_ebpf_lesson:
        return
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.code_blocks:
        if not is_rust_fence_info(block.info):
            continue
        if classify_block(block)[0] == "compile_fail" or has_leading_vulnerable_marker(block.body):
            continue
        has_ebpf_ctx = "aya_ebpf" in block.body or "XdpContext" in block.body
        if not has_ebpf_ctx and not is_ebpf_lesson:
            continue
        masked = lex_rust2024_via_audit(block.body).masked_code
        if _EBPF_FN_PTR_ALIAS_RE.search(masked):
            errors.append(
                f"{rel_posix}:{block.line_no}: ebpf-verifier-invariants lint: indirect function "
                "pointer type alias (`fn(...)`) is rejected by the eBPF verifier; call "
                "`#[inline(always)]` helpers directly instead"
            )
        for m in _EBPF_FN_DECL_RE.finditer(masked):
            fn_name = m.group(1)
            open_paren = m.end() - 1
            close_paren = skip_balanced(masked, open_paren, "(", ")")
            if close_paren is None:
                continue
            params = masked[open_paren + 1 : close_paren - 1]
            if _EBPF_FN_PTR_PARAM_RE.search(params):
                errors.append(
                    f"{rel_posix}:{block.line_no}: ebpf-verifier-invariants lint: eBPF/XDP helper "
                    f"`{fn_name}` accepts an indirect function pointer parameter (`fn(...)`); "
                    "replace with direct `#[inline(always)]` helper calls"
                )
            if "XdpContext" in params:
                prefix = _leading_attr_prefix(masked, m.start())
                if not _EBPF_XDP_ENTRY_ATTR_RE.search(prefix) and not _EBPF_INLINE_ALWAYS_RE.search(prefix):
                    errors.append(
                        f"{rel_posix}:{block.line_no}: ebpf-verifier-invariants lint: non-entry "
                        f"eBPF/XDP helper `{fn_name}` taking `XdpContext` must be annotated with "
                        "`#[inline(always)]`"
                    )


def verify_ebpf_unchecked_ctx_data_add_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Flag unchecked `ctx.data() + ...` pointer arithmetic in non-vulnerable Rust blocks."""
    if "ctx.data()" not in text:
        return
    rel_posix = rel_posix or snapshot_rel_posix(file_path, repo_root)
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.code_blocks:
        if not is_rust_fence_info(block.info):
            continue
        if classify_block(block)[0] == "compile_fail" or has_leading_vulnerable_marker(block.body):
            continue
        if "ctx.data()" not in block.body:
            continue
        masked = lex_rust2024_via_audit(block.body).masked_code
        for m in _CTX_DATA_UNCHECKED_ADD_RE.finditer(masked):
            rhs = m.group(1).strip()
            idents = [
                tok
                for tok in RUST_IDENT_WORD_RE.findall(rhs)
                if tok not in _CTX_OFFSET_IGNORED_IDENTS
            ]
            if not idents or any(not _is_ctx_offset_ident_bounded(tok, masked) for tok in idents):
                errors.append(
                    f"{rel_posix}:{block.line_no}: ebpf-unchecked-ctx-data-add lint: "
                    "unchecked `ctx.data() + ...` arithmetic can wrap on large offsets and bypass "
                    "`ctx.data_end()` bounds checks; use `ctx.data().checked_add(...)` or prove "
                    "explicit upper bounds on every offset operand"
                )
                break


def verify_level10_repr_align_layout_guard(
    file_path: pathlib.Path,
    text: str,
    rel_posix: str,
    errors: List[str],
    *,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject `#[repr(align(...))]` without `C` or `transparent` on multi-field structs in Level 10."""
    if "repr(" not in text or "align(" not in text:
        return
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.code_blocks:
        if not is_rust_fence_info(block.info):
            continue
        if classify_block(block)[0] == "compile_fail" or has_leading_vulnerable_marker(block.body):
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
    *,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Additional Level 10.1 (`BumpSlab`), 10.2 (`BatchRing::drain_to`), and 10.3 (`SandboxPolicy::WORKER_STRICT.check`) checks."""
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    rust_blocks = list(parsed.rust_blocks)
    if lesson_name == "01-no-std-and-alloc.md":
        require_bumpslab = (
            len(H2_HEADING_PREFIX_RE.findall(text)) >= 2
            or "BumpSlab" in text
            or "GlobalAlloc" in text
        )
        found_bumpslab = False
        for block in rust_blocks:
            if classify_block(block)[0] == "compile_fail":
                continue
            code = lex_rust2024_via_audit(block.body).masked_code
            if "struct BumpSlab" in code:
                found_bumpslab = True
                if "is_power_of_two" not in code:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level10-01-bumpslab lint: `BumpSlab` must validate `align.is_power_of_two()`"
                    )
                if "checked_add" not in code:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level10-01-bumpslab lint: `BumpSlab` must compute aligned offset/end with overflow-safe `checked_add`"
                    )
        if require_bumpslab and not found_bumpslab:
            errors.append(
                f"{rel_posix}:1: level10-01-bumpslab lint: Lesson 10.1 must include `struct BumpSlab` validating `is_power_of_two()` and `checked_add`"
            )
    elif lesson_name == "02-mmio-volatile-and-interrupts.md":
        found_drain_to = False
        for block in rust_blocks:
            code = lex_rust2024_via_audit(block.body).masked_code
            for body in extract_all_fn_bodies(code, "drain_to"):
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
        has_h2 = bool(H2_HEADING_PREFIX_RE.search(text))
        found_worker_strict_check = False
        for block in rust_blocks:
            if classify_block(block)[0] == "compile_fail":
                continue
            code = lex_rust2024_via_audit(block.body).masked_code
            if "WORKER_STRICT" in code and (".check(" in code or "fn check(" in code):
                found_worker_strict_check = True
                break
        if has_h2 and not found_worker_strict_check:
            errors.append(
                f"{rel_posix}:1: level10-03-sandbox-policy lint: Lesson 10.3 must define and exercise `SandboxPolicy::WORKER_STRICT.check(...)`"
            )
    elif lesson_name == "04-ebpf-kernel-observability-aya.md":
        if "fn parse_ipv6_frag" in text or len(H2_HEADING_PREFIX_RE.findall(text)) >= 3:
            if "parse_ipv6_frag" not in text or ("% 8" not in text and "& 7" not in text):
                errors.append(
                    f"{rel_posix}:1: level10-04-ipv6-frag lint: Lesson 10.4 must retain `parse_ipv6_frag` "
                    "validating 8-byte fragment payload alignment (`% 8` or `& 7`)"
                )
            if not re.search(r"\bparse_ipv6\s*\(", text):
                errors.append(
                    f"{rel_posix}:1: level10-04-ipv6-l4 lint: Lesson 10.4 must retain fail-closed "
                    "IPv6 L4 protocol filtering (`parse_ipv6`)"
                )
