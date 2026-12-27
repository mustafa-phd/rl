"""Submodule `ex10_nostd_mmio` for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Set, Tuple
from verifier.rust_audit import get_rust_symbol_index, lex_rust2024_via_audit
from verifier.snapshot import snapshot_iter_rs_files, snapshot_read_text

from .exercise_structural_and import (
    _EX10_CLEAR_ZEROIZE_CALL_RE, _EX10_INLINE_GUARD_BYPASS_TEST_RE,
    _EX10_LIB_REQUIRED_XDP_REEXPORTS, _EX10_PARSED_SOURCE_LITERAL_RE,
    _EX10_REQUIRED_NON_EXHAUSTIVE_ERROR_ENUMS, _EX10_REQUIRED_XDP_CONSTS,
    _extract_cfg_test_for_ex10, _verify_ex10_milestone_builders,
)


def _collect_ex10_external_xdp_tests(xdp_path: pathlib.Path) -> Tuple[str, str]:
    """Collect masked Rust source from external XDP integration tests, keeping helper files
    (`tests/xdp_*.rs`) separate from case files (`tests/xdp_cases/*.rs`).

    Returns `(all_ext_masked, cases_masked)`.
    """
    ex10_tests_dir = xdp_path.parent.parent / "tests"
    if not ex10_tests_dir.is_dir():
        return "", ""
    helper_files: List[pathlib.Path] = []
    case_files: List[pathlib.Path] = []
    for rs_file in snapshot_iter_rs_files(ex10_tests_dir):
        if not rs_file.is_file():
            continue
        rel_parts = rs_file.relative_to(ex10_tests_dir).parts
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
        test_corpus = xdp_masked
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
        test_corpus = cases_masked
        xdp_test = cases_masked
        test_target = "exercises/ex-10-nostd-mmio/tests/xdp_cases/"
        test_scope = "in `tests/xdp_cases/`"
        test_loc = "in `tests/xdp_cases/`"
    if not re.search(r"ARP_MIN_HLEN\s*-\s*1", test_corpus):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"truncated ARP (`ARP_MIN_HLEN - 1`) test coverage {test_loc}"
        )
    if not re.search(r"\bTCP_MIN_HLEN\s*-\s*1\b", test_corpus):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"truncated TCP (`TCP_MIN_HLEN - 1`) test coverage {test_loc}"
        )
    if not re.search(r"\bUDP_MIN_HLEN\s*-\s*1\b", test_corpus):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"truncated UDP (`UDP_MIN_HLEN - 1`) test coverage {test_loc}"
        )
    if not re.search(
        r"443\b[^;]{0,60};[^;]{0,200}0x2000(?:u16)?[^;]{0,80};[^;]{0,200}XdpAction\s*::\s*Drop",
        test_corpus,
        re.DOTALL,
    ):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"RFC 791 unaligned IPv4 initial-fragment (`0x2000` -> `Drop`) test coverage {test_loc}"
        )
    if not re.search(
        r"IPPROTO_FRAGMENT\b[^;]{0,240};[^;]{0,240}443\b[^;]{0,200};[^;]{0,200}XdpAction\s*::\s*Drop",
        test_corpus,
        re.DOTALL,
    ):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"RFC 8200 §4.5 unaligned IPv6 initial-fragment (`IPPROTO_FRAGMENT` -> `Drop`) "
            f"test coverage {test_loc}"
        )
    if not re.search(r"\bIPPROTO_ROUTING\b", test_corpus) or not re.search(
        r"\[\s*0(?:u8)?\s*,\s*0\s*,\s*0\s*,\s*1\b", test_corpus
    ):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"RFC 5095 RH0 (`routing_type == 0, segments_left > 0`) test coverage {test_loc}"
        )
    if not re.search(
        r"\[\s*0(?:u8)?\s*,\s*0\s*,\s*[1-9]\d*\s*,\s*[1-9]\d*\b[^;]*;"
        r"[^;]*\bIPPROTO_ROUTING\b[^;]*;[^;]*XdpAction\s*::\s*Drop",
        test_corpus,
        re.DOTALL,
    ):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"RFC 8200 §4.4 active non-RH0 routing header (`routing_type > 0, segments_left > 0` -> `Drop`) "
            f"test coverage {test_loc}"
        )
    if not re.search(
        r"\[\s*0(?:u8)?\s*,\s*0\s*,\s*[1-9]\d*\s*,\s*0\b[^;]*;"
        r"[^;]*\bIPPROTO_ROUTING\b[^;]*;[^;]*XdpAction\s*::\s*Pass",
        test_corpus,
        re.DOTALL,
    ):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"RFC 8200 §4.4 inactive non-RH0 routing header (`routing_type > 0, segments_left == 0` -> `Pass`) "
            f"test coverage {test_loc}"
        )
    if not re.search(
        r"\(\s*IPPROTO_DSTOPTS\s*,[^)]*\)\s*,\s*\(\s*IPPROTO_HOPOPTS\b",
        test_corpus,
    ):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            f"RFC 8200 out-of-order `IPPROTO_HOPOPTS` test coverage {test_loc}"
        )
    if not (
        re.search(r"\+\s*12\s*\]\s*=\s*[^;\n]*<<\s*4", xdp_test)
        and "XdpAction::Drop" in xdp_test
    ):
        errors.append(
            f"{test_target}: ex10-parity lint: missing "
            "RFC 9293 §3.1 TCP `data_offset` (`byte[+12] = doff << 4` -> `Drop`) "
            f"test coverage {test_scope}"
        )
    if not (
        re.search(
            r"\+\s*4\s*\.\.[^\]]*\+\s*6\s*\]\s*\.\s*copy_from_slice",
            xdp_test,
        )
        and "IPPROTO_UDP" in xdp_test
        and "XdpAction::Drop" in xdp_test
    ):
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
    for rs_file in snapshot_iter_rs_files(ex10_src):
        if not rs_file.is_file():
            continue
        rel_posix = rs_file.relative_to(repo_root).as_posix()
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


def verify_ex10_nostd_mmio_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `exercises/ex-10-nostd-mmio` error enums retain `#[non_exhaustive]`,
    `fixed_buf.rs` retains `clear_zeroize` API and test parity, packet builders set
    non-zero L3 lengths, and starter `src/` modules contain no inline AST guard self-tests."""
    ex10_src = repo_root / "exercises" / "ex-10-nostd-mmio" / "src"
    if not ex10_src.is_dir():
        return

    found_non_exhaustive = _verify_ex10_src_enums_and_guards(ex10_src, repo_root, errors)

    for fname, enum_name in _EX10_REQUIRED_NON_EXHAUSTIVE_ERROR_ENUMS:
        target = ex10_src / fname
        if not target.is_file():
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

    fixed_buf_path = ex10_src / "fixed_buf.rs"
    if not fixed_buf_path.is_file():
        errors.append(
            "exercises/ex-10-nostd-mmio/src/fixed_buf.rs: ex10-parity lint: missing required "
            "`fixed_buf.rs` module with `clear_zeroize` parity"
        )
    else:
        fb_raw = snapshot_read_text(fixed_buf_path)
        fb_masked = lex_rust2024_via_audit(fb_raw).masked_code
        fb_sym = get_rust_symbol_index(fixed_buf_path)
        fn_defs = [
            fn
            for fn in fb_sym.functions
            if fn.name == "clear_zeroize"
            and fn.visibility == "pub"
            and not fn.in_cfg_test
            and not fn.in_fn_body
        ]
        if len(fn_defs) < 2:
            errors.append(
                "exercises/ex-10-nostd-mmio/src/fixed_buf.rs: ex10-parity lint: both `FixedBuf` "
                "and `FixedStr` must define `pub fn clear_zeroize(&mut self)` "
                f"(found {len(fn_defs)})"
            )
        fb_test = _extract_cfg_test_for_ex10(fb_raw, fb_masked)
        if not _EX10_CLEAR_ZEROIZE_CALL_RE.search(fb_test):
            errors.append(
                "exercises/ex-10-nostd-mmio/src/fixed_buf.rs: ex10-parity lint: missing "
                "`clear_zeroize()` parity test coverage inside `#[cfg(test)]` in `fixed_buf.rs`"
            )

    lib_path = ex10_src / "lib.rs"
    if lib_path.is_file():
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
    if milestone_path.is_file():
        _verify_ex10_milestone_builders(milestone_path, errors)

    sandbox_path = ex10_src / "sandbox.rs"
    if sandbox_path.is_file():
        sb_raw = snapshot_read_text(sandbox_path)
        sb_masked = lex_rust2024_via_audit(sb_raw).masked_code
        sb_sym = get_rust_symbol_index(sandbox_path)
        has_control_char = any(
            en.name == "PathError"
            and "ControlChar" in en.variants
            and not en.in_cfg_test
            and not en.in_fn_body
            for en in sb_sym.enums
        )
        if not has_control_char:
            errors.append(
                "exercises/ex-10-nostd-mmio/src/sandbox.rs: ex10-parity lint: `PathError` "
                "must define the `ControlChar` variant"
            )
        if "#[cfg(test)]" not in sb_masked:
            errors.append(
                "exercises/ex-10-nostd-mmio/src/sandbox.rs: ex10-parity lint: missing "
                "`#[cfg(test)]` unit-test module in `sandbox.rs`"
            )
        else:
            sb_test = _extract_cfg_test_for_ex10(sb_raw, sb_masked)
            if "PathError::ControlChar" not in sb_test:
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/sandbox.rs: ex10-parity lint: missing "
                    "`PathError::ControlChar` test coverage inside `#[cfg(test)]` in `sandbox.rs`"
                )

    xdp_path = ex10_src / "xdp.rs"
    if xdp_path.is_file():
        _verify_ex10_xdp_module(xdp_path, errors)

    example_lib_path = repo_root / "examples" / "level-10-nostd" / "src" / "lib.rs"
    if example_lib_path.is_file():
        ex_lib_raw = snapshot_read_text(example_lib_path)
        if "v6_telnet" in ex_lib_raw and not re.search(
            r"\bv6_telnet\s*\[\s*18\s*\.\.\s*20\s*\]\s*\.\s*copy_from_slice\s*\(\s*&\s*\(?\s*"
            r"(?:0x[0-9A-Fa-f]*[1-9A-Fa-f][0-9A-Fa-f_]*|[1-9][0-9_]*)\s*(?:u16)?\s*\)?\s*\.\s*to_be_bytes\s*\(\s*\)\s*\)",
            ex_lib_raw,
        ):
            errors.append(
                "examples/level-10-nostd/src/lib.rs: ex10-parity lint: doctest packet `v6_telnet` "
                "must populate a non-zero IPv6 `payload_length` at bytes `[18..20]`"
            )
