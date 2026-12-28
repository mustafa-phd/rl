"""Submodule `ex10_nostd_mmio` for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Set, Tuple
from verifier.core import extract_fenced_blocks
from verifier.rust_audit import get_rust_symbol_index, lex_rust2024_via_audit
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_read_text

from .exercise_structural_and import (
    _EX10_CLEAR_ZEROIZE_CALL_RE, _EX10_INLINE_GUARD_BYPASS_TEST_RE,
    _EX10_LIB_REQUIRED_XDP_REEXPORTS, _EX10_PARSED_SOURCE_LITERAL_RE,
    _EX10_REQUIRED_NON_EXHAUSTIVE_ERROR_ENUMS, _EX10_REQUIRED_XDP_CONSTS,
    _extract_cfg_test_for_ex10, _extract_ex10_reachable_test_fns,
    _resolve_ex10_cfg_test_modules, _verify_ex10_milestone_builders,
)


def _stmt_positively_asserts_action(stmt: str, action: str) -> bool:
    """Return True if `stmt` positively asserts `XdpAction::<action>` via `assert_eq!` or positive `assert!`."""
    if "XdpAction" not in stmt or action not in stmt:
        return False
    act = re.escape(action)
    neg_re = re.compile(
        rf"\bassert_ne!\s*\([^;]*\bXdpAction\s*::\s*{act}\b"
        rf"|!=\s*XdpAction\s*::\s*{act}\b"
        rf"|\bXdpAction\s*::\s*{act}\s*!="
        rf"|\bassert!\s*\(\s*!",
        re.DOTALL,
    )
    if neg_re.search(stmt):
        return False
    pos_re = re.compile(
        rf"\bassert_eq!\s*\([^;]*\bXdpAction\s*::\s*{act}\b"
        rf"|\bassert!\s*\(\s*(?!!)(?:[^;]*?(?<![!=])==\s*XdpAction\s*::\s*{act}\b"
        rf"|[^;]*?\bXdpAction\s*::\s*{act}\s*==(?!=)"
        rf"|[^;]*?\bmatches!\s*\([^;]*\bXdpAction\s*::\s*{act}\b)",
        re.DOTALL,
    )
    return bool(pos_re.search(stmt))


def _body_has_pattern_with_action(
    body: str, pat: re.Pattern[str], action: str = "Drop"
) -> bool:
    """Return True if `pat` matches in `body` and the same statement or immediately following
    statement in the same block positively asserts `XdpAction::<action>`."""
    for m in pat.finditer(body):
        cur_stmt_start = max(body.rfind(";", 0, m.end()), body.rfind("{", 0, m.end())) + 1
        after = body[m.end() : m.end() + 480]
        close_brace = after.find("}")
        if close_brace != -1:
            after = after[:close_brace]
        semi1 = after.find(";")
        if semi1 != -1:
            semi2 = after.find(";", semi1 + 1)
            if semi2 != -1:
                after = after[: semi2 + 1]
            stmt1 = body[cur_stmt_start : m.end() + semi1 + 1]
            stmt2 = after[semi1 + 1 :]
        else:
            stmt1 = body[cur_stmt_start : m.end() + len(after)]
            stmt2 = ""
        if _stmt_positively_asserts_action(stmt1, action) or _stmt_positively_asserts_action(
            stmt2, action
        ):
            return True
    return False


def _body_has_pattern_with_drop(body: str, pat: re.Pattern[str]) -> bool:
    """Return True if `pat` matches in `body` and positively asserts `XdpAction::Drop`."""
    return _body_has_pattern_with_action(body, pat, "Drop")


_EX10_XDP_TRUNC_ARP_RE = re.compile(r"ARP_MIN_HLEN\s*-\s*1")
_EX10_XDP_TRUNC_TCP_RE = re.compile(r"\bTCP_MIN_HLEN\s*-\s*1\b")
_EX10_XDP_TRUNC_UDP_RE = re.compile(r"\bUDP_MIN_HLEN\s*-\s*1\b")
_EX10_XDP_IPV4_FRAG_RE = re.compile(r"443\b[^;]{0,60};[^;]{0,200}0x2000(?:u16)?", re.DOTALL)
_EX10_XDP_IPV6_FRAG_RE = re.compile(r"IPPROTO_FRAGMENT\b[^;]{0,240};[^;]{0,240}443\b", re.DOTALL)
_EX10_XDP_TCP_DOFF_RE = re.compile(r"\+\s*12\s*\]\s*=\s*[^;\n]*<<\s*4")
_EX10_XDP_UDP_LEN_RE = re.compile(
    r"IPPROTO_UDP[^;]*;[^;]*\+\s*4\s*\.\.[^\]]*\+\s*6\s*\]\s*\.\s*copy_from_slice",
    re.DOTALL,
)
_EX10_XDP_RH0_RE = re.compile(
    r"\[\s*0(?:u8)?\s*,\s*0\s*,\s*0\s*,\s*1\b[^;]*;[^;]*\bIPPROTO_ROUTING\b"
    r"|\bIPPROTO_ROUTING\b[^;]*\[\s*0(?:u8)?\s*,\s*0\s*,\s*0\s*,\s*1\b",
    re.DOTALL,
)
_EX10_XDP_ACTIVE_NON_RH0_RE = re.compile(
    r"\[\s*0(?:u8)?\s*,\s*0\s*,\s*[1-9]\d*\s*,\s*[1-9]\d*\b[^;]*;[^;]*\bIPPROTO_ROUTING\b",
    re.DOTALL,
)
_EX10_XDP_INACTIVE_NON_RH0_RE = re.compile(
    r"\[\s*0(?:u8)?\s*,\s*0\s*,\s*[1-9]\d*\s*,\s*0\b[^;]*;[^;]*\bIPPROTO_ROUTING\b",
    re.DOTALL,
)
_EX10_XDP_OOO_HOPOPTS_RE = re.compile(
    r"\(\s*IPPROTO_DSTOPTS\s*,[^)]*\)\s*,\s*\(\s*IPPROTO_HOPOPTS\b"
)


def _collect_ex10_external_xdp_tests(xdp_path: pathlib.Path) -> Tuple[str, str]:
    """Collect masked Rust source from external XDP integration tests, keeping helper files
    (`tests/xdp_*.rs`) separate from case files (`tests/xdp_cases/*.rs`).

    Returns `(all_ext_masked, cases_masked)`.
    """
    ex10_tests_dir = xdp_path.parent.parent / "tests"
    if not snapshot_is_dir(ex10_tests_dir):
        return "", ""
    helper_files: List[pathlib.Path] = []
    case_files: List[pathlib.Path] = []
    for _rel_rs_file, rs_file in snapshot_iter_rs_entries(ex10_tests_dir, ex10_tests_dir):
        if not snapshot_is_file(rs_file):
            continue
        rel_parts = pathlib.PurePosixPath(_rel_rs_file).parts
        if len(rel_parts) == 1 and rel_parts[0].startswith("xdp_") and rel_parts[0].endswith(".rs"):
            helper_files.append(rs_file)
        elif len(rel_parts) >= 2 and rel_parts[0] == "xdp_cases":
            case_files.append(rs_file)
    if not helper_files and not case_files:
        return "", ""
    helper_chunks = [
        lex_rust2024_via_audit(snapshot_read_text(rs_file)).masked_code
        for rs_file in sorted(helper_files)
    ]
    case_chunks = [
        lex_rust2024_via_audit(snapshot_read_text(rs_file)).masked_code
        for rs_file in sorted(case_files)
    ]
    all_masked = "\n".join(helper_chunks + case_chunks)
    cases_masked = "\n".join(case_chunks)
    return all_masked, cases_masked


def _verify_ex10_xdp_module(xdp_path: pathlib.Path, errors: List[str]) -> None:
    """Validate required constants and RFC packet-edge-case tests in `ex-10-nostd-mmio/src/xdp.rs`
    (or external `tests/xdp_tests.rs` + `tests/xdp_cases/`)."""
    xdp_raw = snapshot_read_text(xdp_path)
    xdp_masked = lex_rust2024_via_audit(xdp_raw).masked_code
    xdp_sym = get_rust_symbol_index(xdp_path)
    for const_name, const_val in _EX10_REQUIRED_XDP_CONSTS:
        if not any(
            c.name == const_name
            and c.kind == "const"
            and c.visibility == "pub"
            and c.ty.strip() == "usize"
            and c.expr.strip() == str(const_val)
            and not c.in_cfg_test
            and not c.in_fn_body
            for c in xdp_sym.consts
        ):
            errors.append(
                "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                f"`pub const {const_name}: usize = {const_val};` in `xdp.rs`"
            )
    if "#[cfg(test)]" in xdp_masked:
        xdp_test = _extract_cfg_test_for_ex10(xdp_raw, xdp_masked)
        test_target = "exercises/ex-10-nostd-mmio/src/xdp.rs"
        test_scope = "inside `#[cfg(test)]` in `xdp.rs`"
        test_loc = "in `xdp.rs`"
    else:
        ext_masked, cases_masked = _collect_ex10_external_xdp_tests(xdp_path)
        if not ext_masked or "#[test]" not in ext_masked:
            errors.append(
                "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing `#[cfg(test)]` "
                "unit-test module in `xdp.rs` (and no external XDP tests in `tests/xdp_tests.rs` / `tests/xdp_cases/`)"
            )
            return
        xdp_test = cases_masked
        test_target = "exercises/ex-10-nostd-mmio/tests/xdp_cases/"
        test_scope = "in `tests/xdp_cases/`"
        test_loc = "in `tests/xdp_cases/`"
    direct_tests, reachable_fns = _extract_ex10_reachable_test_fns(xdp_test)
    if direct_tests == 0:
        errors.append(
            f"{test_target}: ex10-parity lint: missing `#[test]` functions {test_scope}"
        )
        return
    test_bodies = [body for _, body in reachable_fns]

    if not any(_body_has_pattern_with_drop(b, _EX10_XDP_TRUNC_ARP_RE) for b in test_bodies):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"truncated ARP (`ARP_MIN_HLEN - 1` -> `Drop`) test coverage {test_loc}"
        )
    if not any(_body_has_pattern_with_drop(b, _EX10_XDP_TRUNC_TCP_RE) for b in test_bodies):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"truncated TCP (`TCP_MIN_HLEN - 1` -> `Drop`) test coverage {test_loc}"
        )
    if not any(_body_has_pattern_with_drop(b, _EX10_XDP_TRUNC_UDP_RE) for b in test_bodies):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"truncated UDP (`UDP_MIN_HLEN - 1` -> `Drop`) test coverage {test_loc}"
        )
    if not any(_body_has_pattern_with_action(b, _EX10_XDP_IPV4_FRAG_RE, "Drop") for b in test_bodies):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"RFC 791 unaligned IPv4 initial-fragment (`0x2000` -> `Drop`) test coverage {test_loc}"
        )
    if not any(_body_has_pattern_with_action(b, _EX10_XDP_IPV6_FRAG_RE, "Drop") for b in test_bodies):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"RFC 8200 §4.5 unaligned IPv6 initial-fragment (`IPPROTO_FRAGMENT` -> `Drop`) "
            f"test coverage {test_loc}"
        )
    if not any(_body_has_pattern_with_drop(b, _EX10_XDP_RH0_RE) for b in test_bodies):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"RFC 5095 RH0 (`routing_type == 0, segments_left > 0` -> `Drop`) test coverage {test_loc}"
        )
    if not any(
        _body_has_pattern_with_action(b, _EX10_XDP_ACTIVE_NON_RH0_RE, "Drop") for b in test_bodies
    ):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"RFC 8200 §4.4 active non-RH0 routing header (`routing_type > 0, segments_left > 0` -> `Drop`) "
            f"test coverage {test_loc}"
        )
    if not any(
        _body_has_pattern_with_action(b, _EX10_XDP_INACTIVE_NON_RH0_RE, "Pass") for b in test_bodies
    ):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"RFC 8200 §4.4 inactive non-RH0 routing header (`routing_type > 0, segments_left == 0` -> `Pass`) "
            f"test coverage {test_loc}"
        )
    if not any(_body_has_pattern_with_action(b, _EX10_XDP_OOO_HOPOPTS_RE, "Drop") for b in test_bodies):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"RFC 8200 out-of-order `IPPROTO_HOPOPTS` test coverage {test_loc}"
        )
    if not any(_body_has_pattern_with_drop(b, _EX10_XDP_TCP_DOFF_RE) for b in test_bodies):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            "RFC 9293 §3.1 TCP `data_offset` (`byte[+12] = doff << 4` -> `Drop`) "
            f"test coverage {test_scope}"
        )
    if not any(_body_has_pattern_with_drop(b, _EX10_XDP_UDP_LEN_RE) for b in test_bodies):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            "RFC 768 UDP `udp_len` (`[+4..+6].copy_from_slice(...)` -> `Drop`) "
            f"test coverage {test_scope}"
        )


def _verify_ex10_src_enums_and_guards(
    ex10_src: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> Set[Tuple[str, str]]:
    """Verify `ex-10-nostd-mmio/src/` error enum attributes/traits and ban inline guard self-tests."""
    found_non_exhaustive: Set[Tuple[str, str]] = set()
    for _rel_rs_file, rs_file in snapshot_iter_rs_entries(ex10_src, repo_root):
        if not snapshot_is_file(rs_file):
            continue
        rel_posix = _rel_rs_file
        raw = snapshot_read_text(rs_file)
        masked = lex_rust2024_via_audit(raw).masked_code
        sym_idx = get_rust_symbol_index(rs_file)

        prod_impl_traits: Dict[str, Set[str]] = {}
        for imp in sym_idx.impls:
            if imp.in_cfg_test or imp.in_fn_body or not imp.trait_name or not imp.self_ty:
                continue
            prod_impl_traits.setdefault(imp.self_ty, set()).add(imp.trait_name)

        for en in sym_idx.enums:
            if (
                en.visibility != "pub"
                or en.in_cfg_test
                or en.in_fn_body
                or not (en.name and en.name[0].isupper() and en.name.endswith("Error"))
            ):
                continue
            if en.is_non_exhaustive:
                found_non_exhaustive.add((rs_file.name, en.name))
            else:
                errors.append(
                    f"{rel_posix}:{en.start_line}: ex10-parity lint: public error enum "
                    f"`{en.name}` in `ex-10-nostd-mmio` must retain `#[non_exhaustive]`"
                )
            impl_traits = prod_impl_traits.get(en.name, set())
            if "Display" not in impl_traits:
                errors.append(
                    f"{rel_posix}:{en.start_line}: ex10-parity lint: public error enum "
                    f"`{en.name}` in `ex-10-nostd-mmio` must implement `core::fmt::Display`"
                )
            if "Error" not in impl_traits:
                errors.append(
                    f"{rel_posix}:{en.start_line}: ex10-parity lint: public error enum "
                    f"`{en.name}` in `ex-10-nostd-mmio` must implement `core::error::Error`"
                )

        for bm in _EX10_INLINE_GUARD_BYPASS_TEST_RE.finditer(masked):
            line_no = raw.count("\n", 0, bm.start()) + 1
            errors.append(
                f"{rel_posix}:{line_no}: ex10-parity lint: inline AST guard self-test "
                "`assert_guard_rejects_bypasses(...)` belongs in `ex-guard-kit/tests/`, "
                "not in starter crate `exercises/ex-10-nostd-mmio/src/`"
            )
        for pm in _EX10_PARSED_SOURCE_LITERAL_RE.finditer(raw):
            if masked[pm.start() : pm.start() + 12] == "ParsedSource":
                line_no = raw.count("\n", 0, pm.start()) + 1
                errors.append(
                    f"{rel_posix}:{line_no}: ex10-parity lint: inline AST guard fixture "
                    "`ParsedSource::parse*(<string literal>)` belongs in `ex-guard-kit/tests/`, "
                    "not in starter crate `exercises/ex-10-nostd-mmio/src/`"
                )
    return found_non_exhaustive


def _verify_ex10_fixed_buf_and_sandbox(ex10_src: pathlib.Path, errors: List[str]) -> None:
    """Verify `fixed_buf.rs` (`clear_zeroize`) and `sandbox.rs` (`PathError::ControlChar`) parity."""
    fixed_buf_path = ex10_src / "fixed_buf.rs"
    if not snapshot_is_file(fixed_buf_path):
        errors.append(
            "exercises/ex-10-nostd-mmio/src/fixed_buf.rs: ex10-parity lint: missing required "
            "`fixed_buf.rs` module with `clear_zeroize` parity"
        )
    else:
        fb_sym = get_rust_symbol_index(fixed_buf_path)
        fn_defs = [
            fn for fn in fb_sym.functions
            if fn.name == "clear_zeroize" and fn.visibility == "pub" and not fn.in_cfg_test and not fn.in_fn_body
        ]
        if len(fn_defs) < 2:
            errors.append(
                "exercises/ex-10-nostd-mmio/src/fixed_buf.rs: ex10-parity lint: both `FixedBuf` "
                f"and `FixedStr` must define `pub fn clear_zeroize(&mut self)` (found {len(fn_defs)})"
            )
        fb_has_cfg, _, fb_test_fns = _resolve_ex10_cfg_test_modules(
            fixed_buf_path, errors, "exercises/ex-10-nostd-mmio/src/fixed_buf.rs"
        )
        if not fb_has_cfg or not any(_EX10_CLEAR_ZEROIZE_CALL_RE.search(body) for _, body in fb_test_fns):
            errors.append(
                "exercises/ex-10-nostd-mmio/src/fixed_buf.rs: ex10-parity lint: missing "
                "`clear_zeroize()` parity test coverage inside `#[cfg(test)]` `#[test]` functions in `fixed_buf.rs`"
            )

    sandbox_path = ex10_src / "sandbox.rs"
    if not snapshot_is_file(sandbox_path):
        errors.append(
            "exercises/ex-10-nostd-mmio/src/sandbox.rs: ex10-parity lint: missing required `sandbox.rs` module"
        )
        return
    sb_sym = get_rust_symbol_index(sandbox_path)
    has_control_char = any(
        en.name == "PathError" and "ControlChar" in en.variants and not en.in_cfg_test and not en.in_fn_body
        for en in sb_sym.enums
    )
    if not has_control_char:
        errors.append(
            "exercises/ex-10-nostd-mmio/src/sandbox.rs: ex10-parity lint: `PathError` must define the `ControlChar` variant"
        )
    sb_has_cfg, _, sb_test_fns = _resolve_ex10_cfg_test_modules(
        sandbox_path, errors, "exercises/ex-10-nostd-mmio/src/sandbox.rs"
    )
    if not sb_has_cfg:
        errors.append(
            "exercises/ex-10-nostd-mmio/src/sandbox.rs: ex10-parity lint: missing `#[cfg(test)]` unit-test module in `sandbox.rs`"
        )
    elif not any("PathError::ControlChar" in body for _, body in sb_test_fns):
        errors.append(
            "exercises/ex-10-nostd-mmio/src/sandbox.rs: ex10-parity lint: missing "
            "`PathError::ControlChar` test coverage inside `#[cfg(test)]` `#[test]` functions in `sandbox.rs`"
        )


def verify_ex10_nostd_mmio_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `exercises/ex-10-nostd-mmio` error enums retain `#[non_exhaustive]`,
    `fixed_buf.rs` retains `clear_zeroize` API and test parity, packet builders set
    non-zero L3 lengths, and starter `src/` modules contain no inline AST guard self-tests."""
    ex10_src = repo_root / "exercises" / "ex-10-nostd-mmio" / "src"
    if not snapshot_is_dir(ex10_src):
        return

    found_non_exhaustive = _verify_ex10_src_enums_and_guards(ex10_src, repo_root, errors)

    for fname, enum_name in _EX10_REQUIRED_NON_EXHAUSTIVE_ERROR_ENUMS:
        target = ex10_src / fname
        if not snapshot_is_file(target):
            errors.append(
                f"exercises/ex-10-nostd-mmio/src/{fname}: ex10-parity lint: missing required "
                f"source file defining `#[non_exhaustive] pub enum {enum_name}`"
            )
        elif (fname, enum_name) not in found_non_exhaustive:
            target_sym = get_rust_symbol_index(target)
            if not any(
                en.name == enum_name
                and en.visibility == "pub"
                and not en.in_cfg_test
                and not en.in_fn_body
                for en in target_sym.enums
            ):
                errors.append(
                    f"exercises/ex-10-nostd-mmio/src/{fname}: ex10-parity lint: missing required "
                    f"`#[non_exhaustive] pub enum {enum_name}`"
                )

    _verify_ex10_fixed_buf_and_sandbox(ex10_src, errors)

    lib_path = ex10_src / "lib.rs"
    if not snapshot_is_file(lib_path):
        errors.append(
            "exercises/ex-10-nostd-mmio/src/lib.rs: ex10-parity lint: missing required "
            "`lib.rs` crate root with XDP constant re-exports"
        )
    else:
        lib_sym = get_rust_symbol_index(lib_path)
        xdp_pub_uses = [
            u
            for u in lib_sym.uses
            if u.visibility == "pub"
            and not u.in_cfg_test
            and not u.in_fn_body
            and (
                u.tree.startswith("xdp::")
                or u.tree.startswith("self::xdp::")
                or u.tree.startswith("crate::xdp::")
            )
        ]
        for const_name in _EX10_LIB_REQUIRED_XDP_REEXPORTS:
            if not any(
                "*" in u.imported_names or "::*" in u.tree or const_name in u.imported_names
                for u in xdp_pub_uses
            ):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/lib.rs: ex10-parity lint: crate root must "
                    f"re-export `{const_name}` from `xdp` via `pub use xdp::{{..., {const_name}, ...}};`"
                )

    milestone_path = ex10_src / "milestone.rs"
    if not snapshot_is_file(milestone_path):
        errors.append(
            "exercises/ex-10-nostd-mmio/src/milestone.rs: ex10-parity lint: missing required `milestone.rs` module"
        )
    else:
        _verify_ex10_milestone_builders(milestone_path, errors)

    xdp_path = ex10_src / "xdp.rs"
    if not snapshot_is_file(xdp_path):
        errors.append(
            "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing required `xdp.rs` module"
        )
    else:
        _verify_ex10_xdp_module(xdp_path, errors)

    example_lib_path = repo_root / "examples" / "level-10-nostd" / "src" / "lib.rs"
    if snapshot_is_file(example_lib_path):
        ex_lib_raw = snapshot_read_text(example_lib_path)
        doc_lines: List[str] = []
        for raw_ln in ex_lib_raw.splitlines():
            st = raw_ln.lstrip()
            if st.startswith(("///", "//!")):
                body_ln = st[3:]
                doc_lines.append(body_ln[1:] if body_ln.startswith(" ") else body_ln)
        doc_code_chunks = [
            b.body for b in extract_fenced_blocks(example_lib_path, "\n".join(doc_lines))
            if not b.info_tokens or b.info_tokens[0].lower() in ("rust", "no_run", "ignore", "should_panic")
        ]
        masked_parts = [lex_rust2024_via_audit(ex_lib_raw).masked_code]
        masked_parts.extend(lex_rust2024_via_audit(chunk).masked_code for chunk in doc_code_chunks)
        masked_combined = "\n".join(masked_parts)
        if "v6_telnet" in masked_combined and not re.search(
            r"\bv6_telnet\s*\[\s*18\s*\.\.\s*20\s*\]\s*\.\s*copy_from_slice\s*\(\s*&\s*\(?\s*"
            r"(?:0x[0-9A-Fa-f]*[1-9A-Fa-f][0-9A-Fa-f_]*|[1-9][0-9_]*)\s*(?:u16)?\s*\)?\s*\.\s*to_be_bytes\s*\(\s*\)\s*\)",
            masked_combined,
        ):
            errors.append(
                "examples/level-10-nostd/src/lib.rs: ex10-parity lint: doctest packet `v6_telnet` "
                "must populate a non-zero IPv6 `payload_length` at bytes `[18..20]`"
            )
