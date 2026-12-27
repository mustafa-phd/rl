"""Submodule `from_request_parts` for `verifier.security_checks`."""

from __future__ import annotations

import ast
import os
import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import (
    _collect_rust_literal_ranges, _extract_fn_decl_and_body_spans, _find_matching_paren_end,
    _has_test_attribute,
)
from verifier.rust_audit import (
    RustSymbolIndex, audit_ast_checks_via_audit, get_rust_symbol_index,
    lex_rust2024_via_audit, symbol_index_via_audit,
)
from verifier.snapshot import snapshot_iter_rs_files, snapshot_read_text

from .constant_time_helper import _mask_cfg_test_using_audit, _strip_rust_file_exemptions


def verify_from_request_parts_raw_header_guardrails(
    raw_text: str,
    masked_code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject `impl FromRequestParts` blocks in `examples/` that trust raw `x-user-id` /
    `x-tenant-id` / `x-role` headers without calling `Actor::authenticate` / `AuthIssuer`
    verification. Negative tests outside `impl FromRequestParts` (e.g. asserting 401 on raw
    headers) remain permitted."""
    if "FromRequestParts" not in masked_code:
        return
    for finding in audit_ast_checks_via_audit(raw_text, ["from_request_parts"]):
        line_no = finding.get("line", 1)
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}:{line_no}: {detail}")


def verify_no_verifier_wildcard_imports(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Fail if any Python module under `scripts/verifier/` uses a wildcard `import *` statement."""
    verifier_dir = repo_root / "scripts" / "verifier"
    if not verifier_dir.is_dir():
        return
    py_files: List[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(verifier_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in ("__pycache__", ".pytest_cache"))
        for fname in sorted(filenames):
            if fname.endswith(".py"):
                py_files.append(pathlib.Path(dirpath) / fname)
    for py_file in sorted(py_files):
        if not py_file.is_file():
            continue
        rel_posix = py_file.relative_to(repo_root).as_posix()
        try:
            source = snapshot_read_text(py_file)
            tree = ast.parse(source, filename=rel_posix)
        except (OSError, SyntaxError) as exc:
            errors.append(
                f"{rel_posix}: wildcard-import lint: failed to parse verifier module ({exc})"
            )
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and any(
                alias.name == "*" for alias in node.names
            ):
                module_prefix = "." * node.level + (node.module or "")
                errors.append(
                    f"{rel_posix}:{node.lineno}: wildcard-import lint: forbidden wildcard import "
                    f"`from {module_prefix} import *` in `scripts/verifier/`; use explicit named "
                    "imports instead"
                )


_NON_VOLATILE_ZERO_FILL_RE = re.compile(r"\.\s*fill\s*\(\s*0(?:_?u8)?\s*\)")


_FROM_UTF8_CALL_RE = re.compile(r"\bfrom_utf8(?:_mut)?\s*\(")


_PANIC_CHAIN_CALL_RE = re.compile(r"^\s*\.\s*(expect|unwrap)\s*\(")


_UTF8_NO_PANIC_CRATES: Tuple[str, ...] = (
    "level-10-nostd",
    "level-11-security",
    "stack-buf-primitives",
)


def _exercise_module_forbids_unsafe(
    crate_dir: pathlib.Path,
    rs_file: pathlib.Path,
    file_sym_idx: RustSymbolIndex,
    lib_sym_cache: Dict[pathlib.Path, Optional[RustSymbolIndex]],
) -> bool:
    """Return True if an `exercises/` Rust file is protected by `forbid(unsafe_code)`
    either via `#![forbid(unsafe_code)]` in the file or crate root, or via
    `#[forbid(unsafe_code)]` attached to its `mod <stem>;` declaration in `src/lib.rs`."""
    if file_sym_idx.crate_attrs.forbid_unsafe_code:
        return True
    if crate_dir not in lib_sym_cache:
        lib_rs = crate_dir / "src" / "lib.rs"
        lib_sym_cache[crate_dir] = get_rust_symbol_index(lib_rs) if lib_rs.is_file() else None
    lib_idx = lib_sym_cache[crate_dir]
    if lib_idx is None:
        return False
    if lib_idx.crate_attrs.forbid_unsafe_code:
        return True
    try:
        rel_src = rs_file.relative_to(crate_dir / "src")
    except ValueError:
        return False
    if not rel_src.parts:
        return False
    mod_stem = rel_src.parts[0].removesuffix(".rs")
    if mod_stem == "lib":
        return False
    return any(
        mod.name == mod_stem and mod.forbids_unsafe and not mod.is_inline and not mod.in_cfg_test
        for mod in lib_idx.mods
    )


def verify_stack_buf_and_zeroization_guardrails(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce stack-buffer and zeroization anti-regression invariants in `examples/` and `exercises/`:
    1. Production `*zeroize*` functions (outside `#[cfg(test)]` / `tests/`) must not use
       non-volatile `.fill(0)` which LLVM can remove via Dead Store Elimination (DSE).
    2. Non-test code in `examples/level-10-nostd/src/**` and `examples/level-11-security/src/**`
       must not call `from_utf8(...).expect(...)` or `from_utf8(...).unwrap()`.
    3. Non-test code outside `stack-buf-primitives` must not define duplicate `struct StackBuf`;
       reuse `stack_buf_primitives::FixedBuf` instead.
    """
    lib_sym_cache: Dict[pathlib.Path, Optional[RustSymbolIndex]] = {}
    for workspace_name in ("examples", "exercises"):
        workspace_dir = repo_root / workspace_name
        if not workspace_dir.is_dir():
            continue

        for crate_dir in sorted(p for p in workspace_dir.iterdir() if p.is_dir()):
            scan_dirs = [d for d in (crate_dir / "src", crate_dir / "examples") if d.is_dir()]
            for scan_dir in scan_dirs:
                for rs_file in snapshot_iter_rs_files(scan_dir):
                    rel_path = rs_file.relative_to(repo_root)
                    if any(part in (".git", "target", "tests") for part in rel_path.parts):
                        continue
                    rel_posix = rel_path.as_posix()
                    raw = snapshot_read_text(rs_file)
                    filtered = _strip_rust_file_exemptions(raw, rule="stack_buf_zeroize")
                    sym_idx = symbol_index_via_audit(filtered)
                    masked = lex_rust2024_via_audit(filtered).masked_code
                    prod_masked = _mask_cfg_test_using_audit(filtered, masked)

                    if crate_dir.name != "stack-buf-primitives":
                        for st in sym_idx.structs:
                            if st.name == "StackBuf" and not st.in_cfg_test:
                                errors.append(
                                    f"{rel_posix}:{st.start_line}: stack-buf-duplication lint: duplicate "
                                    "`struct StackBuf` definition outside `examples/stack-buf-primitives`; "
                                    "reuse `stack_buf_primitives::FixedBuf` instead"
                                )

                    if workspace_name == "exercises" and _exercise_module_forbids_unsafe(
                        crate_dir, rs_file, sym_idx, lib_sym_cache
                    ):
                        continue

                    ast_zeroize_reported_lines: Set[int] = set()
                    prod_raw = _mask_cfg_test_using_audit(filtered, filtered)
                    for finding in audit_ast_checks_via_audit(
                        prod_raw, ["stack_buf_zeroize"], skip_cfg_test=True
                    ):
                        item_name = str(finding.get("item_name", ""))
                        if not any(
                            kw in item_name.lower()
                            for kw in ("zeroize", "wipe", "scrub", "zero_out", "burn_secret")
                        ):
                            continue
                        line_no = int(finding.get("line", 0) or 1)
                        detail = str(finding.get("detail", ""))
                        if detail:
                            ast_zeroize_reported_lines.add(line_no)
                            errors.append(
                                f"{rel_posix}:{line_no}: stack-buf-zeroize lint: "
                                f"production zeroization function `fn {item_name}`: {detail}"
                            )

                    if "zeroize" in prod_masked.lower() and "fill" in prod_masked:
                        literal_ranges = _collect_rust_literal_ranges(prod_masked)
                        for fn_name, decl_start, body_start, body_end in _extract_fn_decl_and_body_spans(
                            prod_masked
                        ):
                            if "zeroize" not in fn_name.lower():
                                continue
                            if _has_test_attribute(prod_masked, decl_start, literal_ranges):
                                continue
                            fn_body = prod_masked[body_start:body_end]
                            for fm in _NON_VOLATILE_ZERO_FILL_RE.finditer(fn_body):
                                abs_pos = body_start + fm.start()
                                line_no = filtered.count("\n", 0, abs_pos) + 1
                                fn_decl_line = filtered.count("\n", 0, decl_start) + 1
                                if line_no in ast_zeroize_reported_lines or fn_decl_line in ast_zeroize_reported_lines:
                                    continue
                                errors.append(
                                    f"{rel_posix}:{line_no}: stack-buf-zeroize lint: production "
                                    f"zeroization function `fn {fn_name}` uses non-volatile `.fill(0)` "
                                    "(vulnerable to Dead Store Elimination); use `volatile_zeroize` / "
                                    "`core::ptr::write_volatile` or `zeroize::Zeroize` instead"
                                )

                    if (
                        workspace_name == "examples"
                        and crate_dir.name in _UTF8_NO_PANIC_CRATES
                        and scan_dir.name == "src"
                        and "from_utf8" in prod_masked
                    ):
                        for um in _FROM_UTF8_CALL_RE.finditer(prod_masked):
                            close_end = _find_matching_paren_end(prod_masked, um.end() - 1)
                            if close_end is None:
                                continue
                            chain = _PANIC_CHAIN_CALL_RE.match(prod_masked[close_end:])
                            if chain:
                                line_no = filtered.count("\n", 0, um.start()) + 1
                                errors.append(
                                    f"{rel_posix}:{line_no}: nostd-utf8-panic lint: non-test code "
                                    f"calls `from_utf8(...).{chain.group(1)}(...)` in "
                                    f"`examples/{crate_dir.name}/src/`; propagate UTF-8 errors via "
                                    "`Result` / `try_as_str` instead of panicking"
                                )


_CANONICAL_ENCODER_FILES: Tuple[str, ...] = (
    "examples/level-11-security/src/policy/provenance/codec.rs",
    "examples/level-11-security/src/policy/provenance/mod.rs",
    "examples/level-11-security/src/policy/provenance/pae.rs",
    "examples/level-11-security/src/policy/provenance/types.rs",
    "examples/level-11-security/src/policy/provenance/verify.rs",
    "examples/level-09-crypto-pqc/src/framing.rs",
    "examples/level-09-crypto-pqc/src/framing/quic_varint.rs",
    "examples/level-09-crypto-pqc/src/tokens.rs",
    "examples/level-09-crypto-pqc/src/aead/envelope.rs",
    "examples/level-09-crypto-pqc/src/aead/session.rs",
    "examples/level-09-crypto-pqc/src/aead/session/opener.rs",
    "examples/level-09-crypto-pqc/src/binary_vm/bounds.rs",
    "examples/level-09-crypto-pqc/src/binary_vm/elf64.rs",
    "examples/level-09-crypto-pqc/src/binary_vm/vm.rs",
    "examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs",
    "examples/token-primitives/src/encoding.rs",
    "examples/token-primitives/src/hmac.rs",
    "examples/token-primitives/src/paseto.rs",
    "examples/token-primitives/src/jwt/claims.rs",
    "examples/token-primitives/src/jwt/claims_ref.rs",
    "examples/token-primitives/src/jwt/eddsa.rs",
    "examples/token-primitives/src/jwt/header.rs",
    "examples/token-primitives/src/jwt/policy.rs",
    "examples/token-primitives/src/jwt/verify.rs",
)

_CANONICAL_NO_PANIC_CRATE_SRC_DIRS: Tuple[str, ...] = (
    "examples/level-09-crypto-pqc/src",
    "examples/secret-primitives/src",
    "examples/token-primitives/src",
)


def verify_level04_tokio_no_production_panics(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject production `.expect()` and `assert_eq!` panics in `examples/level-04-tokio/src/`
    outside `#[cfg(test)]` items via `ex-guard-audit`."""
    del masked_code
    base_name = rel_posix.rsplit("/", 1)[-1]
    if base_name == "tests.rs" or base_name.endswith("_tests.rs") or base_name.startswith("tests_"):
        return
    for finding in audit_ast_checks_via_audit(
        filtered_raw, ["prod_panics"], skip_cfg_test=True
    ):
        kind = str(finding.get("kind", ""))
        item_name = str(finding.get("item_name", ""))
        if kind == "prod_expect":
            token = ".expect(...)"
        elif kind == "prod_panic_macro" and item_name == "assert_eq!":
            token = "assert_eq!(...)"
        else:
            continue
        line_no = int(finding.get("line", 1))
        errors.append(
            f"{rel_posix}:{line_no}: level04-tokio-no-panic lint: production code in "
            f"`examples/level-04-tokio/src/` calls `{token}` outside `#[cfg(test)]`; "
            "return a typed `Result` error instead of panicking"
        )


_FUZZ_ORACLE_CRATE_PREFIXES: Tuple[str, ...] = ("examples/level-09-fuzz/src/",)


def verify_examples_no_production_expect(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject production `.expect()` calls across all `examples/*/src/` crates
    outside `#[cfg(test)]` items via `ex-guard-audit` (excluding fuzz-oracle harnesses
    in `examples/level-09-fuzz/src/` and test modules)."""
    del masked_code
    if rel_posix.startswith(_FUZZ_ORACLE_CRATE_PREFIXES):
        return
    parts = rel_posix.split("/")
    if "tests" in parts:
        return
    base_name = parts[-1]
    if base_name == "tests.rs" or base_name.endswith("_tests.rs") or base_name.startswith("tests_"):
        return
    for finding in audit_ast_checks_via_audit(
        filtered_raw, ["prod_panics"], skip_cfg_test=True
    ):
        if str(finding.get("kind", "")) != "prod_expect":
            continue
        line_no = int(finding.get("line", 1))
        crate_prefix = "/".join(parts[:3]) if len(parts) >= 3 else rel_posix
        lint_label = (
            "level12-verification-no-expect lint"
            if rel_posix.startswith("examples/level-12-verification/src/")
            else "examples-no-prod-expect lint"
        )
        errors.append(
            f"{rel_posix}:{line_no}: {lint_label}: production code in "
            f"`{crate_prefix}/` calls `.expect(...)` outside `#[cfg(test)]`; "
            "return a typed `Result` error instead of panicking"
        )


def verify_level12_verification_no_production_expect(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject production `.expect()` calls in `examples/level-12-verification/src/`
    outside `#[cfg(test)]` items via `ex-guard-audit`."""
    verify_examples_no_production_expect(filtered_raw, masked_code, rel_posix, errors)


_TTL_STORE_DUP_HMAC_FNS: frozenset[str] = frozenset(
    {
        "init_hmac_sha256",
        "finalize_hmac_digest",
        "compute_hs256_mac_length_prefixed",
        "compute_hs256_mac_framed",
    }
)
