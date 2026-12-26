"""Submodule `exercise_structural_and` for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Tuple
from verifier.core import _mask_rust_strings_and_comments
from verifier.rust_audit import (
    audit_ast_checks_via_audit, get_cfg_test_spans_via_audit, lex_rust2024_via_audit,
)
from verifier.snapshot import snapshot_iter_rs_files, snapshot_read_text

from .exercise_guard_anti import (
    _EX03_MUTATION_LAB_REQUIRED_SYMBOLS, _EX03_REQUIRED_PATHS,
    _EXERCISE_STRUCTURAL_GUARD_EXPECTATIONS, verify_ex01_level1_syntax_only,
)


def verify_exercise_structural_and_level3_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 3 mastery parity and cross-level `ex_guard_kit` structural/streaming guard coverage.

    1. Verifies `exercises/ex-03-errors-and-macros` retains `assert_non_exhaustive`,
       `assert_newtype_private`, `StreamingBudgetReader`, `build.rs`, `ex-03-proc-macro`,
       and mutation-testing lab coverage.
    2. Verifies exercise crates across Levels 1-12 retain their `ex_guard_kit`
       `assert_non_exhaustive` / `assert_newtype_private` / `StreamingBudgetReader` guards.
    """
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    masked_by_crate: Dict[str, str] = {}
    for crate_name, required_symbols in _EXERCISE_STRUCTURAL_GUARD_EXPECTATIONS:
        crate_dir = exercises_dir / crate_name
        if not crate_dir.is_dir():
            continue
        rs_files = [
            p
            for p in snapshot_iter_rs_files(crate_dir)
            if "target" not in p.relative_to(crate_dir).parts
            and ".git" not in p.relative_to(crate_dir).parts
        ]
        combined_masked = "\n".join(
            _mask_rust_strings_and_comments(snapshot_read_text(p)) for p in rs_files
        )
        masked_by_crate[crate_name] = combined_masked
        for sym in required_symbols:
            if not re.search(rf"\b{re.escape(sym)}\b", combined_masked):
                errors.append(
                    f"exercises/{crate_name}: exercise-guard-parity lint: missing required "
                    f"`ex_guard_kit` guard `{sym}` in `exercises/{crate_name}`"
                )

    ex03_dir = exercises_dir / "ex-03-errors-and-macros"
    if ex03_dir.is_dir():
        for rel_sub, description in _EX03_REQUIRED_PATHS:
            target = ex03_dir / rel_sub
            if not target.is_file():
                errors.append(
                    f"exercises/ex-03-errors-and-macros/{rel_sub}: level3-parity lint: "
                    f"missing required {description}"
                )
        mutation_lab = ex03_dir / "src" / "mutation_lab.rs"
        if mutation_lab.is_file():
            mut_masked = _mask_rust_strings_and_comments(snapshot_read_text(mutation_lab))
            for sym in _EX03_MUTATION_LAB_REQUIRED_SYMBOLS:
                if not re.search(rf"\b{re.escape(sym)}\b", mut_masked):
                    errors.append(
                        f"exercises/ex-03-errors-and-macros/src/mutation_lab.rs: level3-parity lint: "
                        f"mutation-testing lab must retain `{sym}`"
                    )
        ex03_lib = ex03_dir / "src" / "lib.rs"
        if ex03_lib.is_file():
            lib_masked = _mask_rust_strings_and_comments(snapshot_read_text(ex03_lib))
            if "assert_fault_catching_suite_kills_all_mutants" not in lib_masked:
                errors.append(
                    "exercises/ex-03-errors-and-macros/src/lib.rs: level3-parity lint: "
                    "lib test suite must invoke `mutation_lab::assert_fault_catching_suite_kills_all_mutants()`"
                )

    verify_ex01_level1_syntax_only(repo_root, errors)
    verify_exercise_newtype_privacy(repo_root, errors)


def verify_exercise_newtype_privacy(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Audit `exercises/ex-*/src/**/*.rs` and `examples/*/src/**/*.rs` via `ex-guard-audit`
    (`newtype_privacy`) so no public single-field tuple Newtype exposes its inner field."""
    crate_src_dirs: List[pathlib.Path] = []
    exercises_dir = repo_root / "exercises"
    if exercises_dir.is_dir():
        for crate_dir in sorted(exercises_dir.iterdir()):
            if not crate_dir.is_dir() or not crate_dir.name.startswith("ex-"):
                continue
            if crate_dir.name.startswith("ex-guard-"):
                continue
            src_dir = crate_dir / "src"
            if src_dir.is_dir():
                crate_src_dirs.append(src_dir)

    examples_dir = repo_root / "examples"
    if examples_dir.is_dir():
        for crate_dir in sorted(examples_dir.iterdir()):
            if not crate_dir.is_dir():
                continue
            src_dir = crate_dir / "src"
            if src_dir.is_dir():
                crate_src_dirs.append(src_dir)

    for src_dir in crate_src_dirs:
        for rs_path in snapshot_iter_rs_files(src_dir):
            if not rs_path.is_file():
                continue
            rel_posix = rs_path.relative_to(repo_root).as_posix()
            raw = snapshot_read_text(rs_path)
            for finding in audit_ast_checks_via_audit(raw, ("newtype_privacy",)):
                line_no = finding.get("line", 1)
                detail = str(finding.get("detail", ""))
                if detail:
                    errors.append(
                        f"{rel_posix}:{line_no}: newtype-privacy lint: {detail}"
                    )


_EX10_REQUIRED_NON_EXHAUSTIVE_ERROR_ENUMS: Tuple[Tuple[str, str], ...] = (
    ("sandbox.rs", "PathError"),
    ("milestone.rs", "GateError"),
    ("hal.rs", "DriverError"),
)


_EX10_NON_EXHAUSTIVE_ATTR_RE = re.compile(r"#\s*\[\s*non_exhaustive\s*\]")


_EX10_CLEAR_ZEROIZE_CALL_RE = re.compile(r"\.\s*clear_zeroize\s*\(\s*\)")


_EX10_LIB_REQUIRED_XDP_REEXPORTS: Tuple[str, ...] = (
    "ARP_MIN_HLEN",
    "TCP_MIN_HLEN",
    "UDP_MIN_HLEN",
)


_EX10_REQUIRED_XDP_CONSTS: Tuple[Tuple[str, int], ...] = (
    ("ARP_MIN_HLEN", 28),
    ("TCP_MIN_HLEN", 20),
    ("UDP_MIN_HLEN", 8),
)


def _has_ex10_lib_xdp_reexport(lib_prod: str, const_name: str) -> bool:
    """Return True if `lib_prod` re-exports `const_name` from `xdp` at the crate root."""
    pat = re.compile(
        rf"\bpub\s+use\s+(?:(?:self|crate)\s*::\s*)?xdp\s*::\s*"
        rf"(?:{re.escape(const_name)}\b|\*|\{{[^}}]*\b{re.escape(const_name)}\b[^}}]*\}})"
    )
    return bool(pat.search(lib_prod))


_EX10_VLAN_ETHERTYPE_RE = re.compile(r"\b(?:ETH_P_8021Q|ETH_P_8021AD|ETH_P_QINQ1)\b")


def _mask_cfg_test_for_ex10(raw: str, masked: str) -> str:
    """Replace `#[cfg(test)]` items (computed from `raw` via `ex-guard-audit`) with spaces while preserving offsets."""
    spans = get_cfg_test_spans_via_audit(raw)
    if not spans:
        return masked
    chars = list(masked)
    n = len(chars)
    for start, end in spans:
        for k in range(max(0, start), min(end, n)):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


def _extract_cfg_test_for_ex10(raw: str, masked: str) -> str:
    """Extract only `#[cfg(test)]` regions from `masked` using spans computed by `ex-guard-audit`."""
    spans = get_cfg_test_spans_via_audit(raw)
    if not spans:
        return ""
    n = len(masked)
    return "\n".join(masked[max(0, start) : min(end, n)] for start, end in spans)


def _resolve_ex10_builder_l3_offset(body: str, ethertype_const: str) -> int:
    """Determine the L3 header start offset in a packet builder body, supporting 0, 1, or N VLAN tags (802.1Q / QinQ)."""
    slice_re = re.compile(
        rf"\[\s*(\d+)\s*\.\.\s*(\d+)\s*\]\s*\.\s*copy_from_slice\s*\(\s*&\s*{re.escape(ethertype_const)}\s*\.\s*to_be_bytes\s*\(\s*\)\s*\)"
    )
    m = slice_re.search(body)
    if m is not None:
        et_lo = int(m.group(1))
        et_hi = int(m.group(2))
        if et_hi == et_lo + 2 and et_hi >= 14 and (et_hi - 14) % 4 == 0:
            return et_hi
    vlan_count = len(_EX10_VLAN_ETHERTYPE_RE.findall(body))
    return 14 + 4 * vlan_count


def _preceding_attr_block_has_non_exhaustive(masked: str, enum_start: int) -> bool:
    """Return True if the contiguous `#[...]` attribute lines immediately above `enum_start` include `#[non_exhaustive]`."""
    prefix_lines = masked[:enum_start].splitlines()
    # If `pub enum` is not at column 0, check the text on the same line before `pub enum` too.
    last_nl = masked.rfind("\n", 0, enum_start)
    same_line_prefix = masked[last_nl + 1 : enum_start]
    if _EX10_NON_EXHAUSTIVE_ATTR_RE.search(same_line_prefix):
        return True
    # Drop the partial current line from prefix_lines if enum_start wasn't right after '\n'.
    if last_nl != enum_start - 1 and prefix_lines:
        prefix_lines = prefix_lines[:-1]

    collected: List[str] = []
    for line in reversed(prefix_lines):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#[") or stripped.startswith("]"):
            collected.append(stripped)
            continue
        # Allow multi-line attribute continuations inside `#[ ... ]`.
        if collected and not stripped.endswith(";") and not stripped.endswith("}"):
            collected.append(stripped)
            continue
        break
    return bool(_EX10_NON_EXHAUSTIVE_ATTR_RE.search("\n".join(reversed(collected))))


_EX10_BUILDER_FN_RE = re.compile(r"\bfn\s+(build_[A-Za-z0-9_]+)\s*\(")


_EX10_INLINE_GUARD_BYPASS_TEST_RE = re.compile(r"\bassert_guard_rejects_bypasses\s*\(")


_EX10_PARSED_SOURCE_LITERAL_RE = re.compile(
    r"\bParsedSource\s*::\s*parse(?:_or_panic|_cached_or_panic)?\s*\(\s*(?:r#*\"|\")"
)


def _extract_braced_fn_body(text: str, fn_start: int) -> Optional[str]:
    """Extract the `{ ... }` body of a Rust function starting at `fn_start`."""
    brace_open = text.find("{", fn_start)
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


def _extract_be16_slice_write_value(body: str, start_idx: int, end_idx: int) -> Optional[int]:
    """Return the integer u16 literal written via big-endian slice copy into `[start_idx..end_idx]`, or None."""
    be_re = re.compile(
        rf"\[\s*{start_idx}\s*\.\.\s*{end_idx}\s*\]\s*\.\s*copy_from_slice\s*\(\s*&\s*\(?\s*"
        r"(0x[0-9A-Fa-f_]+|[0-9][0-9_]*)\s*(?:u16)?\s*\)?\s*\.\s*to_be_bytes\s*\(\s*\)\s*\)"
    )
    m = be_re.search(body)
    if m is not None:
        return int(m.group(1).replace("_", ""), 0)
    return None


def _has_nonzero_be16_slice_write(body: str, start_idx: int, end_idx: int) -> bool:
    """Return True if `body` writes a non-zero big-endian u16 into `[start_idx..end_idx]`."""
    val = _extract_be16_slice_write_value(body, start_idx, end_idx)
    if val is not None and val > 0:
        return True
    byte_re = re.compile(
        rf"\[\s*(?:{start_idx}|{start_idx + 1})\s*\]\s*=\s*"
        r"(?:0x[0-9A-Fa-f]*[1-9A-Fa-f][0-9A-Fa-f_]*|[1-9][0-9_]*)\b"
    )
    return bool(byte_re.search(body))


def _verify_ex10_milestone_builders(milestone_path: pathlib.Path, errors: List[str]) -> None:
    """Validate IPv4/IPv6 packet builders and audit-log tests in `ex-10-nostd-mmio/src/milestone.rs`."""
    ms_raw = snapshot_read_text(milestone_path)
    ms_masked = lex_rust2024_via_audit(ms_raw).masked_code
    for fm in _EX10_BUILDER_FN_RE.finditer(ms_masked):
        fn_name = fm.group(1)
        body = _extract_braced_fn_body(ms_masked, fm.start())
        if body is None:
            continue
        line_no = ms_raw.count("\n", 0, fm.start()) + 1
        if "ETH_P_IPV4" in body:
            l3_off = _resolve_ex10_builder_l3_offset(body, "ETH_P_IPV4")
            lo, hi = l3_off + 2, l3_off + 4
            if not _has_nonzero_be16_slice_write(body, lo, hi):
                errors.append(
                    f"exercises/ex-10-nostd-mmio/src/milestone.rs:{line_no}: ex10-parity lint: "
                    f"packet builder `{fn_name}` must populate a non-zero IPv4 `total_length` "
                    f"at bytes `[{lo}..{hi}]`"
                )
            else:
                tot_len = _extract_be16_slice_write_value(body, lo, hi)
                if tot_len is not None:
                    if "IPPROTO_TCP" in body and tot_len < 40:
                        errors.append(
                            f"exercises/ex-10-nostd-mmio/src/milestone.rs:{line_no}: ex10-parity lint: "
                            f"IPv4 TCP packet builder `{fn_name}` must set `total_length >= 40` "
                            f"(IPV4_MIN_HLEN + TCP_MIN_HLEN), found {tot_len}"
                        )
                    elif "IPPROTO_UDP" in body and tot_len < 28:
                        errors.append(
                            f"exercises/ex-10-nostd-mmio/src/milestone.rs:{line_no}: ex10-parity lint: "
                            f"IPv4 UDP packet builder `{fn_name}` must set `total_length >= 28` "
                            f"(IPV4_MIN_HLEN + UDP_MIN_HLEN), found {tot_len}"
                        )
        elif "ETH_P_IPV6" in body:
            l3_off = _resolve_ex10_builder_l3_offset(body, "ETH_P_IPV6")
            lo, hi = l3_off + 4, l3_off + 6
            if not _has_nonzero_be16_slice_write(body, lo, hi):
                errors.append(
                    f"exercises/ex-10-nostd-mmio/src/milestone.rs:{line_no}: ex10-parity lint: "
                    f"packet builder `{fn_name}` must populate a non-zero IPv6 `payload_length` "
                    f"at bytes `[{lo}..{hi}]`"
                )
            else:
                pay_len = _extract_be16_slice_write_value(body, lo, hi)
                if pay_len is not None:
                    ext_min = (
                        8
                        if any(
                            ext in body
                            for ext in (
                                "IPPROTO_HOPOPTS",
                                "IPPROTO_ROUTING",
                                "IPPROTO_DSTOPTS",
                                "IPPROTO_FRAGMENT",
                            )
                        )
                        else 0
                    )
                    if "IPPROTO_TCP" in body and pay_len < 20 + ext_min:
                        errors.append(
                            f"exercises/ex-10-nostd-mmio/src/milestone.rs:{line_no}: ex10-parity lint: "
                            f"IPv6 TCP packet builder `{fn_name}` must set `payload_length >= {20 + ext_min}` "
                            f"(TCP_MIN_HLEN{' + ext' if ext_min else ''}), found {pay_len}"
                        )
                    elif "IPPROTO_UDP" in body and pay_len < 8 + ext_min:
                        errors.append(
                            f"exercises/ex-10-nostd-mmio/src/milestone.rs:{line_no}: ex10-parity lint: "
                            f"IPv6 UDP packet builder `{fn_name}` must set `payload_length >= {8 + ext_min}` "
                            f"(UDP_MIN_HLEN{' + ext' if ext_min else ''}), found {pay_len}"
                        )
    if "#[cfg(test)]" in ms_masked and "PathError::ControlChar" not in ms_masked:
        errors.append(
            "exercises/ex-10-nostd-mmio/src/milestone.rs: ex10-parity lint: missing "
            "`PathError::ControlChar` audit-log injection test coverage in `milestone.rs`"
        )
