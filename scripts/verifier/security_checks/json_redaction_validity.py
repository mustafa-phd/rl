"""Submodule `json_redaction_validity` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import re
import sys
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.core import ALLOWED_UNSAFE_CRATES, FORBID_UNSAFE_CODE_RE, parse_workspace_members
from verifier.core.basic_syntax_reteach_rule import UNSAFE_CRATE_POLICIES, UnsafeCratePolicy
from verifier.rust_audit import (
    audit_ast_checks_via_audit, crate_id_for_rs_path, get_rust_symbol_index,
    is_internal_tooling_crate, lex_rust2024_via_audit, run_ex_guard_audit_files,
)
from verifier.snapshot import RUST_WORKSPACE_ROOTS, iter_rust_workspace_roots, snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix, snapshot_resolve

from .token_issuer_secret import (
    _AUTH_SCHEME_QUOTE_REJECT_RE, _DUPLICATED_REDACT_HELPER_RE, _UNQUOTED_JSON_REDACTED_RE,
    _UNREDACTED_SENSITIVE_OBJ_DESCENT_RE,
)


def verify_json_redaction_validity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    exempt_files: Optional[frozenset[str]] = None,
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Scan Rust sources in `examples/` and `exercises/` to ensure JSON format strings never emit
    unquoted `[REDACTED]` as a JSON value (e.g., `":[REDACTED]"` instead of `":"[REDACTED]"`)."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    if not any(rel.startswith(f"{root}/") for root in RUST_WORKSPACE_ROOTS):
        return
    if file_path.suffix != ".rs":
        return
    if exempt_files and rel in exempt_files:
        return

    lex = lex_rust2024_via_audit(text)
    for start, end in lex.literal_spans:
        literal = text[start:end]
        for match in _UNQUOTED_JSON_REDACTED_RE.finditer(literal):
            abs_pos = start + match.start()
            line_no = text.count("\n", 0, abs_pos) + 1
            errors.append(
                f"{rel}:{line_no}: json-redaction-validity lint: unquoted `[REDACTED]` JSON "
                'value in format string/literal; quote it as `"[REDACTED]"` for valid JSON'
            )


def verify_level1_redaction_hardening(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Anti-regression guardrail ensuring Level 1 redaction lives in `examples/redact-primitives`
    with balanced JSON container scanning, multiline JSON whitespace, quoted auth-scheme support,
    and no unredacted descent into sensitive JSON `{` objects."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return

    l1_crates = [
        examples_dir / "level-01-log-scanner",
        examples_dir / "level-01-borrow-lab",
    ]
    if not any(snapshot_is_dir(d) for d in l1_crates):
        return

    prim_lib = examples_dir / "redact-primitives" / "src" / "lib.rs"
    if not snapshot_is_file(prim_lib):
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "missing shared `redact-primitives` crate"
        )
        return

    prim_text = snapshot_read_text(prim_lib)
    if _UNREDACTED_SENSITIVE_OBJ_DESCENT_RE.search(prim_text):
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "must not descend unredacted into sensitive `{` JSON objects"
        )
    if "fn scan_json_value_end(" not in prim_text or "b'['" not in prim_text:
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "missing iterative balanced JSON container scanner `scan_json_value_end` covering `[`"
        )
    if "fn skip_json_ws(" not in prim_text:
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "missing RFC 8259 multiline JSON whitespace helper `skip_json_ws`"
        )
    if "fn match_auth_scheme(" not in prim_text or _AUTH_SCHEME_QUOTE_REJECT_RE.search(prim_text):
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "`match_auth_scheme` must support quoted credentials without rejecting quotes"
        )

    for crate_dir in l1_crates:
        src_dir = crate_dir / "src"
        if not snapshot_is_dir(src_dir):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(src_dir, repo_root):
            rel = _rel_rs_file
            text = snapshot_read_text(rs_file)
            if _UNREDACTED_SENSITIVE_OBJ_DESCENT_RE.search(text):
                errors.append(
                    f"{rel}: level1-redaction-hardening lint: "
                    "must not descend unredacted into sensitive `{` JSON objects"
                )
            if _DUPLICATED_REDACT_HELPER_RE.search(text):
                errors.append(
                    f"{rel}: level1-redaction-hardening lint: "
                    "duplicated redaction helper; delegate to `redact-primitives`"
                )


def run_ex_guard_audit(
    repo_root: pathlib.Path,
    files: Sequence[pathlib.Path],
    *,
    mode: str = "all",
) -> Dict[str, object]:
    """Invoke `ex-guard-audit` over `files` via the unified `rust_audit` bridge."""
    return run_ex_guard_audit_files(repo_root, files, mode=mode)


def _collect_safety_audit_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    """Collect `.rs` files under `examples/`, `exercises/`, and `capstones/` eligible for unsafe-governance audit."""
    audit_files: List[pathlib.Path] = []
    for _ws_name, ws_dir in iter_rust_workspace_roots(repo_root):
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(ws_dir, repo_root):
            rel_posix = _rel_rs_file
            if is_internal_tooling_crate(crate_id_for_rs_path(rs_file, repo_root)):
                continue
            if any(part in (".git", "target", "drills") for part in rel_posix.split("/")):
                continue
            raw = snapshot_read_text(rs_file)
            if "unsafe" not in raw:
                continue
            audit_files.append(rs_file)
    return audit_files


def _collect_verifier_audit_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    """Collect `.rs` files under `examples/`, `exercises/`, and `capstones/` eligible for verifier-sealing/secret-derive audit."""
    audit_files: List[pathlib.Path] = []
    for ws_name, ws_dir in iter_rust_workspace_roots(repo_root):
        ws_prefix = f"{ws_name}/"
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(ws_dir, repo_root):
            rel_posix = _rel_rs_file
            if is_internal_tooling_crate(crate_id_for_rs_path(rs_file, repo_root)):
                continue
            rel_in_ws = rel_posix[len(ws_prefix) :] if rel_posix.startswith(ws_prefix) else rel_posix
            if any(
                part in ("target", ".git", "drills", "tests", "benches", "examples")
                for part in rel_in_ws.split("/")
            ):
                continue
            audit_files.append(rs_file)
    return audit_files


ALLOWED_UNSAFE_SUBMODULES: Dict[str, frozenset[str]] = {
    crate: policy.allowed_submodules for crate, policy in UNSAFE_CRATE_POLICIES.items()
}

ALLOWED_UNSAFE_TARGETS: frozenset[str] = frozenset(
    {
        "examples/level-07-unsafe-miri/examples/c_ffi_boundary.rs",
    }
)

_ALLOWED_TEST_ONLY_FORBID_CFGS: frozenset[str] = frozenset(
    {"not(test)", "not(all(loom,test))", "not(all(test,loom))"}
)

_FORBIDDEN_SECRET_DERIVE_EXEMPTIONS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    # `LoginResponse` in capstone HTTP routes intentionally serializes `csrf_token` in
    # the `POST /auth/login` JSON response while zeroizing on `Drop` and redacting `Debug`.
    ("capstones/mini-cms/src/routes/mod.rs", "LoginResponse", ("Serialize",)),
    ("capstones/mini-cms-reference/src/routes/mod.rs", "LoginResponse", ("Serialize",)),
)

_MISSING_SECRET_DROP_EXEMPTIONS: Tuple[Tuple[str, str], ...] = (
    # Starter exercise stub whose `Drop` body is a learner TODO.
    ("exercises/ex-09-constant-time/src/lib.rs", "SecretBuf"),
)

_UNSAFE_KEYWORD_RE = re.compile(r"\bunsafe\b")
_SAFE_UNSAFE_FN_TRAMPOLINE_TAG = "[safe-unsafe-fn-trampoline]"


def _collect_crate_root_files(crate_dir: pathlib.Path) -> List[pathlib.Path]:
    """Collect all Cargo crate root `.rs` files (`src/lib.rs`, `src/main.rs`, `src/bin/*.rs`,
    `examples/*.rs`, `benches/*.rs`, and `build.rs`)."""
    src_dir = crate_dir / "src"
    root_files: List[pathlib.Path] = []
    for candidate in (src_dir / "lib.rs", src_dir / "main.rs", crate_dir / "build.rs"):
        if snapshot_is_file(candidate):
            root_files.append(candidate)
    for sub_dir in (src_dir / "bin", crate_dir / "examples", crate_dir / "benches"):
        if snapshot_is_dir(sub_dir):
            root_files.extend(snapshot_glob_files(sub_dir, "*.rs"))
    return root_files


def _resolve_external_mod_file(
    parent_file: pathlib.Path,
    mod_name: str,
    path_attr: Optional[str],
) -> Optional[pathlib.Path]:
    """Resolve an external `mod <name>;` declaration to its `.rs` file path if present."""
    if path_attr:
        candidate = parent_file.parent / path_attr
        return candidate if snapshot_is_file(candidate) else None
    if parent_file.name in ("lib.rs", "main.rs", "mod.rs"):
        base_dir = parent_file.parent
    else:
        base_dir = parent_file.with_suffix("")
    for candidate in (base_dir / f"{mod_name}.rs", base_dir / mod_name / "mod.rs"):
        if snapshot_is_file(candidate):
            return candidate
    return None


def _cfg_test_line_spans(sym_idx: object) -> List[Tuple[int, int]]:
    """Collect 1-based inclusive `(start_line, end_line)` spans of `#[cfg(test)]` items."""
    spans: List[Tuple[int, int]] = []
    for attr in ("mods", "functions", "impls", "traits", "structs", "enums", "consts"):
        for sym in getattr(sym_idx, attr, ()):
            if getattr(sym, "in_cfg_test", False):
                spans.append((sym.start_line, sym.end_line))
    return spans


def _verify_lib_root_has_no_unsafe(
    root_file: pathlib.Path,
    root_rel: str,
    crate_rel: str,
    sym_idx: object,
    errors: List[str],
) -> None:
    """Ensure `src/lib.rs` in an allowlisted crate with delegated unsafe submodules has zero `unsafe`."""
    reported_lines: Set[int] = set()
    for attr, label in (("functions", "unsafe fn"), ("impls", "unsafe impl"), ("traits", "unsafe trait")):
        for sym in getattr(sym_idx, attr, ()):
            if not sym.in_cfg_test and sym.is_unsafe:
                reported_lines.add(sym.start_line)
                item = f"{label} {sym.name}" if attr != "impls" else label
                errors.append(
                    f"{root_rel}:{sym.start_line}: unsafe-governance lint: allowlisted crate "
                    f"`{crate_rel}` delegates unsafe to submodules; `src/lib.rs` must not define `{item}`"
                )

    cfg_test_spans = _cfg_test_line_spans(sym_idx)
    masked_code = lex_rust2024_via_audit(snapshot_read_text(root_file)).masked_code
    for line_no, line in enumerate(masked_code.splitlines(), start=1):
        if line_no in reported_lines or any(s <= line_no <= e for s, e in cfg_test_spans):
            continue
        if _UNSAFE_KEYWORD_RE.search(line):
            errors.append(
                f"{root_rel}:{line_no}: unsafe-governance lint: allowlisted crate `{crate_rel}` "
                "delegates unsafe to submodules; `src/lib.rs` must not contain `unsafe` blocks, "
                "`unsafe extern`, or `#[unsafe(...)]` outside `#[cfg(test)]`"
            )


def _verify_mod_tree_forbid_unsafe(
    mod_file: pathlib.Path,
    mod_prefix: str,
    allowed_submodules: frozenset[str],
    crate_rel: str,
    repo_root: pathlib.Path,
    errors: List[str],
    visited: Set[pathlib.Path],
) -> None:
    """Recursively verify `#[forbid(unsafe_code)]` on inline and nested external submodules."""
    resolved = snapshot_resolve(mod_file)
    if resolved in visited:
        return
    visited.add(resolved)

    mod_rel = snapshot_rel_posix(mod_file, repo_root)
    sym_idx = get_rust_symbol_index(mod_file)
    if not sym_idx.parse_ok:
        errors.append(
            f"{mod_rel}: unsafe-governance lint: failed to parse module for "
            "submodule `#[forbid(unsafe_code)]` verification"
        )
        return
    if sym_idx.crate_attrs.forbid_unsafe_code:
        return

    for mod_sym in sym_idx.mods:
        if mod_sym.in_cfg_test or mod_sym.in_fn_body:
            continue
        qual_name = f"{mod_prefix}/{mod_sym.name}" if mod_prefix else mod_sym.name
        if qual_name in allowed_submodules or (not mod_prefix and mod_sym.name in allowed_submodules):
            continue
        if mod_sym.forbids_unsafe:
            continue
        if mod_sym.is_inline:
            errors.append(
                f"{mod_rel}:{mod_sym.start_line}: unsafe-governance lint: inline safe module "
                f"`{qual_name}` in allowlisted crate `{crate_rel}` must declare "
                "'#[forbid(unsafe_code)]'"
            )
            continue

        child_file = _resolve_external_mod_file(mod_file, mod_sym.name, mod_sym.path_attr)
        if child_file is not None:
            child_idx = get_rust_symbol_index(child_file)
            if child_idx.parse_ok and child_idx.crate_attrs.forbid_unsafe_code:
                continue
        errors.append(
            f"{mod_rel}:{mod_sym.start_line}: unsafe-governance lint: safe submodule "
            f"`{qual_name}` in allowlisted crate `{crate_rel}` must declare "
            "'#[forbid(unsafe_code)]'"
        )
        if child_file is not None:
            _verify_mod_tree_forbid_unsafe(
                child_file, qual_name, allowed_submodules, crate_rel, repo_root, errors, visited
            )


def _file_has_production_unsafe(rs_file: pathlib.Path, sym_idx: object) -> bool:
    """Return True if `rs_file` contains any `unsafe` item or keyword outside `#[cfg(test)]`."""
    for attr in ("functions", "impls", "traits"):
        for sym in getattr(sym_idx, attr, ()):
            if not sym.in_cfg_test and sym.is_unsafe:
                return True
    cfg_test_spans = _cfg_test_line_spans(sym_idx)
    masked_code = lex_rust2024_via_audit(snapshot_read_text(rs_file)).masked_code
    for line_no, line in enumerate(masked_code.splitlines(), start=1):
        if any(start <= line_no <= end for start, end in cfg_test_spans):
            continue
        if _UNSAFE_KEYWORD_RE.search(line):
            return True
    return False


def _crate_tree_has_production_unsafe(root_file: pathlib.Path, visited: Set[pathlib.Path]) -> bool:
    """Return True if `root_file` or any reachable non-test external submodule has production `unsafe`."""
    resolved = snapshot_resolve(root_file)
    if resolved in visited:
        return False
    visited.add(resolved)
    sym_idx = get_rust_symbol_index(root_file)
    if not sym_idx.parse_ok:
        return True
    if _file_has_production_unsafe(root_file, sym_idx):
        return True
    for mod_sym in sym_idx.mods:
        if mod_sym.in_cfg_test or mod_sym.in_fn_body or mod_sym.is_inline:
            continue
        child_file = _resolve_external_mod_file(root_file, mod_sym.name, mod_sym.path_attr)
        if child_file is not None and _crate_tree_has_production_unsafe(child_file, visited):
            return True
    return False


def _has_test_only_cfg_forbid_unsafe(sym_idx: object) -> bool:
    """Return True if crate attrs forbid `unsafe_code` outside `test` or `(loom, test)` harnesses."""
    for pred in getattr(sym_idx.crate_attrs, "cfg_attr_forbid_unsafe_code", ()):
        if "".join(pred.split()) in _ALLOWED_TEST_ONLY_FORBID_CFGS:
            return True
    return False


def _check_crate_root_forbid(
    root_file: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify a standalone Cargo crate root declares `#![forbid(unsafe_code)]` (or a test-only
    `#![cfg_attr(not(...), forbid(unsafe_code))]` with zero production `unsafe`)."""
    root_rel = snapshot_rel_posix(root_file, repo_root)
    if root_rel in ALLOWED_UNSAFE_TARGETS:
        return
    sym_idx = get_rust_symbol_index(root_file)
    has_forbid = (
        sym_idx.crate_attrs.forbid_unsafe_code
        if sym_idx.parse_ok
        else bool(FORBID_UNSAFE_CODE_RE.search(snapshot_read_text(root_file)))
    )
    if has_forbid:
        return
    if sym_idx.parse_ok and _has_test_only_cfg_forbid_unsafe(sym_idx):
        if not _crate_tree_has_production_unsafe(root_file, set()):
            return
        errors.append(
            f"{root_rel}: unsafe-governance lint: crate with test-only "
            "`cfg_attr(..., forbid(unsafe_code))` must contain zero production `unsafe`"
        )
        return
    errors.append(
        f"{root_rel}: unsafe-governance lint: pure-safe crate root must declare "
        "'#![forbid(unsafe_code)]'"
    )


def _verify_allowed_unsafe_crate_submodules(
    crate_dir: pathlib.Path,
    crate_rel: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce `#[forbid(unsafe_code)]` on every non-allowlisted submodule, inline module,
    nested external submodule, standalone target, root-unsafe policy, and dead-allowlist check."""
    policy: Optional[UnsafeCratePolicy] = UNSAFE_CRATE_POLICIES.get(crate_rel)
    if policy is None:
        errors.append(
            f"{crate_rel}: unsafe-governance lint: crate in `ALLOWED_UNSAFE_CRATES` is missing "
            "an entry in `UNSAFE_CRATE_POLICIES`"
        )
        return

    allowed_submodules = policy.allowed_submodules
    lib_file = crate_dir / "src" / "lib.rs"
    visited: Set[pathlib.Path] = set()
    for root_file in _collect_crate_root_files(crate_dir):
        if root_file != lib_file:
            _check_crate_root_forbid(root_file, repo_root, errors)
            continue

        root_rel = snapshot_rel_posix(root_file, repo_root)
        sym_idx = get_rust_symbol_index(root_file)
        if not sym_idx.parse_ok:
            errors.append(
                f"{root_rel}: unsafe-governance lint: failed to parse crate root for "
                "submodule `#[forbid(unsafe_code)]` verification"
            )
            continue
        if sym_idx.crate_attrs.forbid_unsafe_code:
            continue
        if not policy.allow_lib_root:
            _verify_lib_root_has_no_unsafe(root_file, root_rel, crate_rel, sym_idx, errors)
        _verify_mod_tree_forbid_unsafe(
            root_file, "", allowed_submodules, crate_rel, repo_root, errors, visited
        )

    if (
        not policy.allow_empty_starter_stub
        and snapshot_is_file(crate_dir / "Cargo.toml")
        and snapshot_is_file(lib_file)
        and not _crate_tree_has_production_unsafe(lib_file, set())
    ):
        errors.append(
            f"{crate_rel}: unsafe-governance lint: dead allowlist entry — crate in "
            "`UNSAFE_CRATE_POLICIES` contains zero production `unsafe` blocks; remove it "
            "from `UNSAFE_CRATE_POLICIES` and enforce `#![forbid(unsafe_code)]`"
        )


def verify_unsafe_code_governance(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Cfg-agnostic static unsafe-code governance audit across `examples/`, `exercises/`, and `capstones/`."""
    for _ws_name, ws_dir in iter_rust_workspace_roots(repo_root):

        members = parse_workspace_members(ws_dir / "Cargo.toml")
        if members:
            crate_dirs = [ws_dir / m for m in members if snapshot_is_dir(ws_dir / m)]
        else:
            crate_dirs = [
                d
                for d in sorted(snapshot_iterdir(ws_dir))
                if snapshot_is_dir(d)
                and d.name not in ("target", ".git")
                and snapshot_is_file(d / "Cargo.toml")
            ]

        for crate_dir in crate_dirs:
            crate_rel = snapshot_rel_posix(crate_dir, repo_root)
            if crate_rel in ALLOWED_UNSAFE_CRATES:
                _verify_allowed_unsafe_crate_submodules(
                    crate_dir, crate_rel, repo_root, errors
                )
                continue

            for root_file in _collect_crate_root_files(crate_dir):
                _check_crate_root_forbid(root_file, repo_root, errors)

    audit_files = _collect_safety_audit_files(repo_root)
    if not audit_files:
        return
    payload = sys.modules["verifier.security_checks"].run_ex_guard_audit(repo_root, audit_files, mode="safety")
    findings = payload.get("findings", [])

    for finding in findings:
        file_rel = finding.get("file", "<unknown>")
        line_no = finding.get("line", 1)
        kind = finding.get("kind", "")
        detail = str(finding.get("detail", ""))
        if _SAFE_UNSAFE_FN_TRAMPOLINE_TAG in detail:
            errors.append(
                f"{file_rel}:{line_no}: unsafe-governance lint: safe function accepts an "
                f"'unsafe fn' parameter (trampoline bypass): {detail}"
            )
        elif kind == "missing_safety_comment":
            errors.append(
                f"{file_rel}:{line_no}: unsafe-governance lint: "
                "unsafe block is missing a preceding '// SAFETY:' comment"
            )
        else:
            errors.append(
                f"{file_rel}:{line_no}: unsafe-governance lint: {detail or 'audit error'}"
            )


def verify_verifier_sealing_and_secret_derives(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Cross-level verifier sealing and secret-derive hygiene audit across `examples/` and `exercises/`."""
    audit_files = _collect_verifier_audit_files(repo_root)
    if not audit_files:
        return
    payload = sys.modules["verifier.security_checks"].run_ex_guard_audit(repo_root, audit_files, mode="verifier")
    findings = payload.get("findings", [])

    audited_rels = {snapshot_rel_posix(f, repo_root) for f in audit_files}
    used_derive_exemptions: Set[Tuple[str, str, Tuple[str, ...]]] = set()
    used_drop_exemptions: Set[Tuple[str, str]] = set()

    for finding in findings:
        file_rel = finding.get("file", "<unknown>")
        line_no = finding.get("line", 1)
        kind = finding.get("kind", "")
        item_name = finding.get("item_name", "")
        derives = finding.get("forbidden_derives") or []
        if kind == "unsealed_verifier_trait":
            errors.append(
                f"{file_rel}:{line_no}: verifier-sealing lint: public trait "
                f"`pub trait {item_name}` must be sealed via a private `Sealed` supertrait"
            )
        elif kind == "forbidden_secret_derive":
            derive_key = (file_rel, item_name, tuple(derives))
            if derive_key in _FORBIDDEN_SECRET_DERIVE_EXEMPTIONS:
                used_derive_exemptions.add(derive_key)
                continue
            derives_str = ", ".join(derives) if derives else "forbidden traits"
            errors.append(
                f"{file_rel}:{line_no}: secret-derive lint: secret/verifier struct "
                f"`{item_name}` must not derive {derives_str}"
            )
        elif kind == "forbidden_secret_trait_impl":
            detail = finding.get("detail", "")
            if derives:
                traits_str = ", ".join(derives)
                errors.append(
                    f"{file_rel}:{line_no}: secret-derive lint: secret/verifier struct "
                    f"`{item_name}` must not manually implement {traits_str}"
                )
            elif detail:
                errors.append(
                    f"{file_rel}:{line_no}: secret-derive lint: {detail}"
                )
            else:
                errors.append(
                    f"{file_rel}:{line_no}: secret-derive lint: secret/verifier struct "
                    f"`{item_name}` must not manually implement forbidden secret traits"
                )
        elif kind == "missing_secret_drop_scrubbing":
            drop_key = (file_rel, item_name)
            if drop_key in _MISSING_SECRET_DROP_EXEMPTIONS:
                used_drop_exemptions.add(drop_key)
                continue
            detail = finding.get("detail", "")
            suffix = f" ({detail})" if detail else ""
            errors.append(
                f"{file_rel}:{line_no}: secret-drop-scrubbing lint: secret type "
                f"`{item_name}` holds an owned unwrapped secret field without `Drop` or "
                f"`ZeroizeOnDrop`; wrap it in `secret-primitives` or scrub on drop{suffix}"
            )
        else:
            detail = finding.get("detail", "audit error")
            errors.append(
                f"{file_rel}:{line_no}: verifier-sealing lint: {detail}"
            )

    for ex_file, ex_item, ex_derives in _FORBIDDEN_SECRET_DERIVE_EXEMPTIONS:
        if ex_file in audited_rels and (ex_file, ex_item, ex_derives) not in used_derive_exemptions:
            errors.append(
                f"{ex_file}: secret-derive lint: stale exemption for `{ex_item}` "
                f"({', '.join(ex_derives)}) suppressed zero findings; remove it"
            )
    for ex_file, ex_item in _MISSING_SECRET_DROP_EXEMPTIONS:
        if ex_file in audited_rels and (ex_file, ex_item) not in used_drop_exemptions:
            errors.append(
                f"{ex_file}: secret-drop-scrubbing lint: stale exemption for `{ex_item}` "
                "suppressed zero findings; remove it"
            )
