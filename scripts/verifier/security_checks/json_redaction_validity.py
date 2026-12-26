"""Submodule `json_redaction_validity` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import sys
from typing import Dict, List, Optional, Sequence
from verifier.core import ALLOWED_UNSAFE_CRATES, FORBID_UNSAFE_CODE_RE, _parse_workspace_members
from verifier.rust_audit import (
    audit_ast_checks_via_audit, get_rust_symbol_index, lex_rust2024_via_audit,
    run_ex_guard_audit_files,
)
from verifier.snapshot import snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix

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
) -> None:
    """Scan Rust sources in `examples/` and `exercises/` to ensure JSON format strings never emit
    unquoted `[REDACTED]` as a JSON value (e.g., `":[REDACTED]"` instead of `":"[REDACTED]"`)."""
    rel = file_path.relative_to(repo_root).as_posix()
    if not (rel.startswith("examples/") or rel.startswith("exercises/")):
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
    if not examples_dir.is_dir():
        return

    l1_crates = [
        examples_dir / "level-01-log-scanner",
        examples_dir / "level-01-borrow-lab",
    ]
    if not any(d.is_dir() for d in l1_crates):
        return

    prim_lib = examples_dir / "redact-primitives" / "src" / "lib.rs"
    if not prim_lib.is_file():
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
        if not src_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(src_dir):
            rel = rs_file.relative_to(repo_root).as_posix()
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


def audit_rust_snippet_safety(
    repo_root: pathlib.Path,
    snippet: str,
) -> List[Dict[str, object]]:
    """Audit a Rust code snippet for undocumented `unsafe { ... }` blocks via `ex-guard-audit`."""
    return audit_ast_checks_via_audit(snippet, ["safety"], repo_root=repo_root)


def audit_rust_snippet_verifier(
    repo_root: pathlib.Path,
    snippet: str,
) -> List[Dict[str, object]]:
    """Audit a Rust code snippet for unsealed verifier traits / secret derives via `ex-guard-audit`."""
    return audit_ast_checks_via_audit(snippet, ["verifier"], repo_root=repo_root)


def _collect_safety_audit_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    """Collect `.rs` files under `examples/` and `exercises/` eligible for unsafe-governance audit."""
    audit_files: List[pathlib.Path] = []
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(ws_dir):
            rel_posix = snapshot_rel_posix(rs_file, repo_root)
            if any(part in (".git", "target", "drills") for part in rel_posix.split("/")):
                continue
            raw = snapshot_read_text(rs_file)
            if "unsafe" not in raw:
                continue
            audit_files.append(rs_file)
    return audit_files


def _collect_verifier_audit_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    """Collect `.rs` files under `examples/` and `exercises/` eligible for verifier-sealing/secret-derive audit."""
    audit_files: List[pathlib.Path] = []
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        ws_prefix = f"{ws_name}/"
        for rs_file in snapshot_iter_rs_files(ws_dir):
            rel_posix = snapshot_rel_posix(rs_file, repo_root)
            rel_in_ws = rel_posix[len(ws_prefix) :] if rel_posix.startswith(ws_prefix) else rel_posix
            if any(
                part in ("target", ".git", "drills", "tests", "benches", "examples")
                for part in rel_in_ws.split("/")
            ):
                continue
            audit_files.append(rs_file)
    return audit_files


ALLOWED_UNSAFE_SUBMODULES: Dict[str, frozenset[str]] = {
    "examples/level-04-loom": frozenset(),
    "examples/level-07-unsafe-miri": frozenset(
        {"c_bridge", "cell", "ffi", "pinned", "raw_box", "tagged_ptr", "uninit"}
    ),
    "examples/level-08-performance": frozenset({"arena", "simd_ops"}),
    "examples/level-10-nostd": frozenset({"mmio"}),
    "examples/rl-alloc-counter": frozenset(),
    "examples/stack-buf-primitives": frozenset(),
    "exercises/ex-04-atomics": frozenset(),
    "exercises/ex-07-unsafe-ffi": frozenset(
        {"edition2024", "ffi", "memory", "milestone", "observability", "pointers"}
    ),
    "exercises/ex-08-perf-swar": frozenset({"simd"}),
    "exercises/ex-09-constant-time": frozenset(),
    "exercises/ex-10-nostd-mmio": frozenset({"mmio"}),
}


def _collect_crate_root_files(crate_dir: pathlib.Path) -> List[pathlib.Path]:
    """Collect crate root `.rs` files (`src/lib.rs`, `src/main.rs`, `src/bin/*.rs`)."""
    src_dir = crate_dir / "src"
    root_files: List[pathlib.Path] = []
    for candidate in (src_dir / "lib.rs", src_dir / "main.rs"):
        if candidate.is_file():
            root_files.append(candidate)
    bin_dir = src_dir / "bin"
    if bin_dir.is_dir():
        root_files.extend(sorted(bin_dir.glob("*.rs")))
    return root_files


def _verify_allowed_unsafe_crate_submodules(
    crate_dir: pathlib.Path,
    crate_rel: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce `#[forbid(unsafe_code)]` on every non-allowlisted external submodule in an allowlisted crate."""
    if crate_rel not in ALLOWED_UNSAFE_SUBMODULES:
        errors.append(
            f"{crate_rel}: unsafe-governance lint: crate in `ALLOWED_UNSAFE_CRATES` is missing "
            "an entry in `ALLOWED_UNSAFE_SUBMODULES`"
        )
        return

    allowed_submodules = ALLOWED_UNSAFE_SUBMODULES[crate_rel]
    for root_file in _collect_crate_root_files(crate_dir):
        root_rel = root_file.relative_to(repo_root).as_posix()
        sym_idx = get_rust_symbol_index(root_file)
        if not sym_idx.parse_ok:
            errors.append(
                f"{root_rel}: unsafe-governance lint: failed to parse crate root for "
                "submodule `#[forbid(unsafe_code)]` verification"
            )
            continue
        if sym_idx.crate_attrs.forbid_unsafe_code:
            continue
        for mod_sym in sym_idx.mods:
            if mod_sym.in_cfg_test or mod_sym.in_fn_body or mod_sym.is_inline:
                continue
            if mod_sym.name in allowed_submodules:
                continue
            if not mod_sym.forbids_unsafe:
                errors.append(
                    f"{root_rel}:{mod_sym.start_line}: unsafe-governance lint: safe submodule "
                    f"`{mod_sym.name}` in allowlisted crate `{crate_rel}` must declare "
                    "'#[forbid(unsafe_code)]'"
                )


def verify_unsafe_code_governance(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Cfg-agnostic static unsafe-code governance audit across `examples/` and `exercises/`."""
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue

        members = _parse_workspace_members(ws_dir / "Cargo.toml")
        if members:
            crate_dirs = [ws_dir / m for m in members if (ws_dir / m).is_dir()]
        else:
            crate_dirs = [
                d
                for d in sorted(ws_dir.iterdir())
                if d.is_dir()
                and d.name not in ("target", ".git")
                and (d / "Cargo.toml").is_file()
            ]

        for crate_dir in crate_dirs:
            crate_rel = crate_dir.relative_to(repo_root).as_posix()
            if crate_rel in ALLOWED_UNSAFE_CRATES:
                _verify_allowed_unsafe_crate_submodules(
                    crate_dir, crate_rel, repo_root, errors
                )
                continue

            for root_file in _collect_crate_root_files(crate_dir):
                sym_idx = get_rust_symbol_index(root_file)
                has_forbid = (
                    sym_idx.crate_attrs.forbid_unsafe_code
                    if sym_idx.parse_ok
                    else bool(FORBID_UNSAFE_CODE_RE.search(snapshot_read_text(root_file)))
                )
                if not has_forbid:
                    root_rel = root_file.relative_to(repo_root).as_posix()
                    errors.append(
                        f"{root_rel}: unsafe-governance lint: pure-safe crate root must declare "
                        "'#![forbid(unsafe_code)]'"
                    )

    audit_files = _collect_safety_audit_files(repo_root)
    if not audit_files:
        return
    payload = sys.modules["verifier.security_checks"].run_ex_guard_audit(repo_root, audit_files, mode="safety")
    findings = payload.get("findings", [])

    for finding in findings:
        file_rel = finding.get("file", "<unknown>")
        line_no = finding.get("line", 1)
        kind = finding.get("kind", "")
        if kind == "missing_safety_comment":
            errors.append(
                f"{file_rel}:{line_no}: unsafe-governance lint: "
                "unsafe block is missing a preceding '// SAFETY:' comment"
            )
        else:
            detail = finding.get("detail", "audit error")
            errors.append(
                f"{file_rel}:{line_no}: unsafe-governance lint: {detail}"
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
        else:
            detail = finding.get("detail", "audit error")
            errors.append(
                f"{file_rel}:{line_no}: verifier-sealing lint: {detail}"
            )
