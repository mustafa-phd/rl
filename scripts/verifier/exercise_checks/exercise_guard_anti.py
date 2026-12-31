"""Submodule `exercise_guard_anti` for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import find_matching_paren_end
from verifier.core.shared_patterns import TRAIT_KEYWORD_RE
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    extract_fn_body_spans,
    get_cfg_test_spans_via_audit,
    get_rust_symbol_index,
    lex_rust2024_via_audit,
    run_ex_guard_audit_batch,
)
from verifier.snapshot import TOMLDecodeError, get_active_snapshot, load_manifest, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iter_rs_files, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix

from .exercise_zero_dependency import (
    _DRILL_SUITE_GUARD_CALL_RE, _FORBIDDEN_BODY_COMPACT_RE, _GUARD_CALLBACK_IDENT_RE,
    _PARSED_SOURCE_PARSE_CALL_RE, _VERIFIER_AUDIT_CALL_RE,
)
from .harness_and_api_key_guards import (
    _check_api_key_struct_encapsulation, _check_deprecated_fetch_update_guards,
    _check_guarded_crate_harness_isolation, _check_repeated_uncached_include_str_parses,
)
from .sloc_and_inline import verify_sloc_and_inline_test_guardrails


def verify_exercise_guard_anti_regression(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    scoped_crates: Optional[Set[str]] = None,
) -> None:
    """Enforce semantic AST guardrails across `exercises/`:

    1. Forbid any reference to the removed `body_compact` text-scanning helper.
    2. Forbid raw comment strippers / hand-rolled string AST parsers (e.g. `strip_rust_comments`,
       `enum_decl_has_variants`) in exercise crates.
    3. Forbid direct `ParsedSource::parse*` calls inside `DrillSuite` guard callbacks across
       learner exercise crates (excluding `ex-guard-kit`), enforcing single-pass parsing via
       `with_parsed_guard` or `ex_guard_kit::contract_backed_source_guard`.
    4. Require `ex-guard-kit` to wire `audit_parsed_verifiers` into both `src/drills.rs`
       (DrillSuite runtime execution) and `tests/guard_kit_tests.rs` (workspace audit).
    5. Reject repeated uncached `ParsedSource::parse*` calls on the same `include_str!` target
       across `exercises/ex-*/src/**` and `exercises/ex-*/tests/**` (excluding `ex-guard-kit`).
    6. Reject drill-guard contracts and self-test blocks inside learner `src/lib.rs` and require
       every guarded crate (`ex-01`..`ex-12` except `ex-04`) to maintain its `tests/` harness and
       invoke `DrillSuite::assert_contract_self_checks`.
    7. Block public secret, digest, revocation, or metadata fields on Level 5 API key structs
       and guard against unbounded `ApiKeyStore` regressions.
    """
    if scoped_crates is None or "ex-05-web-db" in scoped_crates:
        _check_api_key_struct_encapsulation(repo_root, errors)
    verify_sloc_and_inline_test_guardrails(repo_root, errors, scoped_crates=scoped_crates)

    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return

    for rel, rs_path in snapshot_iter_rs_entries(exercises_dir, repo_root):
        rel_sub = rel[len("exercises/"):] if rel.startswith("exercises/") else rel
        rel_parts = pathlib.PurePosixPath(rel_sub).parts
        if "target" in rel_parts or ".git" in rel_parts:
            continue
        if scoped_crates is not None and (not rel_parts or rel_parts[0] not in scoped_crates):
            continue
        try:
            raw_text = snapshot_read_text(rs_path)
        except OSError as exc:
            errors.append(f"{rel}: unable to read Rust file for guard anti-regression check: {exc}")
            continue

        masked = lex_rust2024_via_audit(raw_text).masked_code
        if _FORBIDDEN_BODY_COMPACT_RE.search(masked):
            errors.append(
                f"{rel}: forbidden `body_compact` text-scanning reference detected; "
                "use semantic `syn` AST predicates on `ex_guard_kit::FnBody` instead"
            )
        sym_idx = get_rust_symbol_index(rs_path)
        for fn in sym_idx.functions:
            if fn.name in (
                "strip_rust_comments",
                "strip_comments",
                "strip_line_comments",
                "enum_decl_has_variants",
            ):
                errors.append(
                    f"{rel}: forbidden raw comment stripper or string-based parser `fn {fn.name}` detected; "
                    "use `ex_guard_kit::ParsedSource` semantic AST queries instead"
                )

        if rel_parts and rel_parts[0] not in ("ex-guard-kit", "ex-ast-core"):
            fn_bodies_by_name: Optional[Dict[str, List[str]]] = None
            for gm in _DRILL_SUITE_GUARD_CALL_RE.finditer(masked):
                method_name = gm.group(1)
                open_paren_idx = gm.end() - 1
                close_end = find_matching_paren_end(masked, open_paren_idx)
                if close_end is None:
                    continue
                arg_text = masked[open_paren_idx + 1 : close_end - 1]
                if _PARSED_SOURCE_PARSE_CALL_RE.search(arg_text):
                    errors.append(
                        f"{rel}: DrillSuite `.{method_name}(...)` callback calls "
                        "`ParsedSource::parse*` directly; use `.with_parsed_guard(|_, _, parsed| ...)` "
                        "or `ex_guard_kit::contract_backed_source_guard` for single-pass AST parsing"
                    )
                    continue
                ident_m = _GUARD_CALLBACK_IDENT_RE.match(arg_text)
                if ident_m:
                    cb_name = ident_m.group(1)
                    if fn_bodies_by_name is None:
                        fn_bodies_by_name = {}
                        for fn_name, body_start, body_end in extract_fn_body_spans(masked):
                            fn_bodies_by_name.setdefault(fn_name, []).append(
                                masked[body_start:body_end]
                            )
                    if any(
                        _PARSED_SOURCE_PARSE_CALL_RE.search(body)
                        for body in fn_bodies_by_name.get(cb_name, ())
                    ):
                        errors.append(
                            f"{rel}: DrillSuite `.{method_name}({cb_name})` callback helper "
                            f"`fn {cb_name}` calls `ParsedSource::parse*` directly; use "
                            "`.with_parsed_guard(|_, _, parsed| ...)` or "
                            "`ex_guard_kit::contract_backed_source_guard` for single-pass AST parsing"
                        )

    guard_kit_dir = exercises_dir / "ex-guard-kit"
    if snapshot_is_dir(guard_kit_dir) and (scoped_crates is None or "ex-guard-kit" in scoped_crates):
        required_wiring_files = [
            (
                guard_kit_dir / "src" / "drills.rs",
                "DrillSuite must wire `audit_parsed_verifiers` from `verifier_audit`",
            ),
            (
                guard_kit_dir / "tests" / "guard_kit_tests.rs",
                "ex-guard-kit test suite must execute `audit_parsed_verifiers` workspace audit",
            ),
        ]
        for target_path, reason in required_wiring_files:
            rel = snapshot_rel_posix(target_path, repo_root)
            if not snapshot_is_file(target_path):
                errors.append(f"{rel}: missing required verifier_audit wiring file ({reason})")
                continue
            masked = lex_rust2024_via_audit(snapshot_read_text(target_path)).masked_code
            if not _VERIFIER_AUDIT_CALL_RE.search(masked):
                errors.append(f"{rel}: missing `verifier_audit` wiring ({reason})")

    sub_errors: List[str] = errors if scoped_crates is None else []
    _check_repeated_uncached_include_str_parses(exercises_dir, repo_root, sub_errors)
    _check_guarded_crate_harness_isolation(exercises_dir, repo_root, sub_errors)
    _check_deprecated_fetch_update_guards(exercises_dir, repo_root, sub_errors)
    _check_starter_guard_default_features(exercises_dir, repo_root, sub_errors)
    _check_non_exhaustive_enum_guards(exercises_dir, repo_root, sub_errors)
    if scoped_crates is not None:
        errors.extend(
            e for e in sub_errors if any(f"/{c}/" in e or f"/{c}:" in e for c in scoped_crates)
        )


_STARTER_LAB_CRATE_RE = re.compile(r"^ex-\d+-")
_CFG_FEATURE_ATTR_RE = re.compile(r"#\s*\[\s*cfg\s*\([^]]*\bfeature\s*=")
_QUOTED_STR_PREFIX_RE = re.compile(r'\s*"([^"]*)"')
_AST_GUARD_SYMBOL_RE = re.compile(
    r"\b(?:ex_guard_kit|DrillSuite|DrillContract|ParsedSource|src_guards)\b"
)


def _feature_token_references_guard_kit(token: str) -> bool:
    return (
        token == "ex-guard-kit"
        or token == "dep:ex-guard-kit"
        or token.startswith("ex-guard-kit/")
        or token.startswith("ex-guard-kit?/")
    )


def _extract_cfg_gated_slice(masked: str, attr_start: int) -> str:
    """Return the masked item/statement slice immediately gated by a `#[cfg(...)]` attribute."""
    # Advance past the `#[cfg(...)]` attribute and any stacked attributes like `#[test]`.
    idx = attr_start
    n = len(masked)
    while idx < n:
        while idx < n and masked[idx].isspace():
            idx += 1
        if idx < n and masked[idx] == "#":
            bracket = masked.find("[", idx)
            if bracket == -1:
                break
            depth = 0
            j = bracket
            while j < n:
                if masked[j] == "[":
                    depth += 1
                elif masked[j] == "]":
                    depth -= 1
                    if depth == 0:
                        j += 1
                        break
                j += 1
            idx = j
        else:
            break
    body_start = idx
    # Scan forward to either a terminating `;` (for `mod foo;`, `use ...;`, or a call stmt)
    # or the matching `}` of a braced item (`fn ... { ... }`, `mod ... { ... }`).
    brace_depth = 0
    seen_brace = False
    while idx < n:
        ch = masked[idx]
        if ch == "{":
            brace_depth += 1
            seen_brace = True
        elif ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
                if seen_brace and brace_depth == 0:
                    return masked[body_start : idx + 1]
        elif ch == ";" and not seen_brace:
            return masked[body_start : idx + 1]
        idx += 1
    return masked[body_start:]


def _check_starter_guard_default_features(
    exercises_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Fail if `ex-guard-kit` drops fail-closed defaults or any `ex-NN-*` disables/gates AST guards."""
    guard_kit_manifest = exercises_dir / "ex-guard-kit" / "Cargo.toml"
    if snapshot_is_file(guard_kit_manifest):
        gk_rel = snapshot_rel_posix(guard_kit_manifest, repo_root)
        try:
            gk_data = load_manifest(guard_kit_manifest)
        except (TOMLDecodeError, OSError) as exc:
            errors.append(f"{gk_rel}: unable to parse Cargo.toml for guard default-feature check: {exc}")
        else:
            gk_features = gk_data.get("features")
            default_feats = gk_features.get("default") if isinstance(gk_features, dict) else None
            default_set = {f for f in default_feats if isinstance(f, str)} if isinstance(default_feats, list) else set()
            for req_feat in ("taint", "verifier-audit"):
                if req_feat not in default_set:
                    errors.append(
                        f"{gk_rel}: starter-guard-defaults lint: `ex-guard-kit` `[features].default` "
                        f"must include `{req_feat}` so exercise guards fail closed by default"
                    )

    for crate_dir in sorted(snapshot_iterdir(exercises_dir)):
        if (
            not snapshot_is_dir(crate_dir)
            or not _STARTER_LAB_CRATE_RE.match(crate_dir.name)
        ):
            continue
        manifest = crate_dir / "Cargo.toml"
        if not snapshot_is_file(manifest):
            continue
        rel = snapshot_rel_posix(manifest, repo_root)
        try:
            data = load_manifest(manifest)
        except (TOMLDecodeError, OSError) as exc:
            errors.append(f"{rel}: unable to parse Cargo.toml for starter guard check: {exc}")
            continue

        deps = data.get("dependencies")
        if isinstance(deps, dict) and "ex-guard-kit" in deps:
            errors.append(
                f"{rel}: starter-guard-defaults lint: `ex-guard-kit` must be an unconditional "
                "`[dev-dependencies]` entry, not a runtime `[dependencies]` entry"
            )

        for dep_section in ("dependencies", "dev-dependencies"):
            sec = data.get(dep_section)
            gk_spec = sec.get("ex-guard-kit") if isinstance(sec, dict) else None
            if isinstance(gk_spec, dict) and (
                gk_spec.get("default-features") is False or gk_spec.get("default_features") is False
            ):
                errors.append(
                    f"{rel}: starter-guard-defaults lint: `ex-guard-kit` in `[{dep_section}]` "
                    "must not set `default-features = false`; keep fail-closed defaults enabled"
                )

        features = data.get("features")
        if isinstance(features, dict):
            for feat_name, feat_vals in features.items():
                refs_guard_kit = isinstance(feat_vals, list) and any(
                    isinstance(tok, str) and _feature_token_references_guard_kit(tok)
                    for tok in feat_vals
                )
                if refs_guard_kit or "guard" in feat_name.lower():
                    errors.append(
                        f"{rel}: starter-guard-defaults lint: feature-gated AST guard "
                        f"`{feat_name}` in `[features]` is forbidden; keep `ex-guard-kit` "
                        "unconditional in `[dev-dependencies]`"
                    )

        tests_meta = data.get("test")
        if isinstance(tests_meta, list):
            for entry in tests_meta:
                if not isinstance(entry, dict):
                    continue
                req_feats = entry.get("required-features")
                if not (isinstance(req_feats, list) and req_feats):
                    continue
                test_name = str(entry.get("name", "<unnamed>"))
                if (
                    "drill" in test_name.lower()
                    or "guard" in test_name.lower()
                    or any(
                        isinstance(f, str) and "guard" in f.lower()
                        for f in req_feats
                    )
                ):
                    errors.append(
                        f"{rel}: starter-guard-defaults lint: `[[test]]` target `{test_name}` "
                        "must not gate AST/drill guards behind `required-features`"
                    )

        tests_dir = crate_dir / "tests"
        if not snapshot_is_dir(tests_dir):
            continue
        for _rel_rs, rs_path in snapshot_iter_rs_entries(tests_dir, exercises_dir):
            rel_parts = pathlib.PurePosixPath(_rel_rs).parts
            if "target" in rel_parts or ".git" in rel_parts:
                continue
            try:
                raw_text = snapshot_read_text(rs_path)
            except OSError:
                continue
            masked = lex_rust2024_via_audit(raw_text).masked_code
            for m in _CFG_FEATURE_ATTR_RE.finditer(masked):
                # Read the feature name from raw_text immediately after `feature =` (masked blanks literals).
                raw_m = _QUOTED_STR_PREFIX_RE.match(raw_text, m.end())
                feat_label = raw_m.group(1) if raw_m else ""
                gated_slice = _extract_cfg_gated_slice(masked, m.start())
                if "guard" in feat_label.lower() or _AST_GUARD_SYMBOL_RE.search(gated_slice):
                    rs_rel = snapshot_rel_posix(rs_path, repo_root)
                    errors.append(
                        f"{rs_rel}: starter-guard-defaults lint: feature-gated AST guard "
                        f"`#[cfg(...feature = \"{feat_label}\"...)]` in `tests/` is forbidden; "
                        "run AST and drill guards unconditionally"
                    )
                    break


def _check_non_exhaustive_enum_guards(
    exercises_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Fail if any exercise crate leaves a production `#[non_exhaustive]` enum unguarded."""
    enums_by_crate: Dict[str, List[Tuple[pathlib.Path, str]]] = {}
    guard_reqs: List[dict[str, object]] = []
    req_to_crate: Dict[str, str] = {}
    for crate_dir in sorted(snapshot_iterdir(exercises_dir)):
        if (
            not snapshot_is_dir(crate_dir)
            or not crate_dir.name.startswith("ex-")
            or crate_dir.name in ("ex-ast-core", "ex-guard-kit", "ex-guard-audit")
        ):
            continue
        src_dir = crate_dir / "src"
        if not snapshot_is_dir(src_dir):
            continue

        non_exhaustive_enums: List[Tuple[pathlib.Path, str]] = []
        for _rel_rs_path, rs_path in snapshot_iter_rs_entries(src_dir, exercises_dir):
            rel_parts = pathlib.PurePosixPath(_rel_rs_path).parts
            if "target" in rel_parts or ".git" in rel_parts:
                continue
            sym_idx = get_rust_symbol_index(rs_path)
            for en in sym_idx.enums:
                if en.is_non_exhaustive and not en.in_cfg_test:
                    non_exhaustive_enums.append((rs_path, en.name))

        if not non_exhaustive_enums:
            continue
        enums_by_crate[crate_dir.name] = non_exhaustive_enums

        for sub_name in ("src", "tests"):
            sub_dir = crate_dir / sub_name
            if not snapshot_is_dir(sub_dir):
                continue
            for rel_rs_path, rs_path in snapshot_iter_rs_entries(sub_dir, repo_root):
                rel_parts = pathlib.PurePosixPath(rel_rs_path).parts
                if "target" in rel_parts or ".git" in rel_parts:
                    continue
                try:
                    raw_text = snapshot_read_text(rs_path)
                except OSError:
                    continue
                if "assert_non_exhaustive" in raw_text or "type_has_non_exhaustive" in raw_text:
                    guard_reqs.append(
                        {"id": rel_rs_path, "source": raw_text, "checks": ["api_guard_calls"], "options": {"skip_cfg_test": False}}
                    )
                    req_to_crate[rel_rs_path] = crate_dir.name

    guarded_by_crate: Dict[str, Set[str]] = {}
    if guard_reqs and get_active_snapshot(repo_root) is not None:
        for req in guard_reqs:
            cname = req_to_crate[str(req["id"])]
            for finding in audit_ast_checks_via_audit(
                str(req["source"]),
                ("api_guard_calls",),
                require_inline_mod=False,
                skip_cfg_test=False,
                repo_root=repo_root,
            ):
                if finding.get("kind") == "non_exhaustive":
                    guarded_by_crate.setdefault(cname, set()).add(str(finding.get("item_name", "")))
    elif guard_reqs:
        for rid, item_res in run_ex_guard_audit_batch(guard_reqs, repo_root=repo_root).items():
            cname = req_to_crate[rid]
            for finding in (item_res or {}).get("findings") or ():
                if finding.get("audit") == "api_guard_calls" and finding.get("kind") == "non_exhaustive":
                    guarded_by_crate.setdefault(cname, set()).add(str(finding.get("item_name", "")))

    for cname, non_exhaustive_enums in sorted(enums_by_crate.items()):
        guarded = guarded_by_crate.get(cname, set())
        for rs_path, enum_name in non_exhaustive_enums:
            if enum_name not in guarded:
                rel = snapshot_rel_posix(rs_path, repo_root)
                errors.append(
                    f"{rel}: non-exhaustive-guard lint: `#[non_exhaustive]` enum `{enum_name}` "
                    f"in `{cname}` is not guarded by `assert_non_exhaustive` or "
                    "`type_has_non_exhaustive`"
                )


_EXERCISE_STRUCTURAL_GUARD_EXPECTATIONS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("ex-02-typestate", ("assert_non_exhaustive", "assert_newtype_private")),
    (
        "ex-03-errors-and-macros",
        ("assert_non_exhaustive", "assert_newtype_private", "StreamingBudgetReader"),
    ),
    ("ex-04-atomics", ("assert_non_exhaustive",)),
    ("ex-05-web-db", ("assert_non_exhaustive", "assert_newtype_private")),
    ("ex-06-web-security", ("assert_non_exhaustive", "assert_newtype_private")),
    ("ex-07-unsafe-ffi", ("assert_non_exhaustive", "assert_newtype_private")),
    ("ex-08-perf-swar", ("assert_non_exhaustive",)),
    ("ex-09-constant-time", ("assert_non_exhaustive", "assert_newtype_private")),
    ("ex-10-nostd-mmio", ("assert_non_exhaustive", "assert_newtype_private")),
    ("ex-11-hardening", ("assert_non_exhaustive", "assert_newtype_private")),
    ("ex-12-invariants", ("assert_non_exhaustive", "assert_newtype_private")),
    ("ex-20-network-edge", ("assert_non_exhaustive", "assert_newtype_private")),
)


_EX01_FORBIDDEN_SYNTAX_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("struct", re.compile(r"\bstruct\b")),
    ("enum", re.compile(r"\benum\b")),
    ("impl", re.compile(r"\bimpl\b")),
    ("trait", TRAIT_KEYWORD_RE),
    ("RefCell", re.compile(r"\bRefCell\b")),
    ("Cell", re.compile(r"\bCell\b")),
)


_EX01_FN_GENERIC_HEAD_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*<")


_EX01_CLOSURE_RE = re.compile(
    r"\bmove\s*\|"
    r"|(?:[=(,;{\[]|\breturn\b)\s*\|\s*\|"
    r"|(?:[=(,;{\[]|\breturn\b)\s*\|\s*(?:mut\s+)?(?:[A-Za-z_][A-Za-z0-9_]*|\([^)]*\))"
    r"(?:\s*:\s*[^|,]+)?(?:\s*,\s*(?:mut\s+)?(?:[A-Za-z_][A-Za-z0-9_]*|\([^)]*\))"
    r"(?:\s*:\s*[^|,]+)?)*\s*,?\s*\|"
)


def _split_top_level_generic_params(param_list: str) -> List[str]:
    parts: List[str] = []
    depth_angle = 0
    depth_paren = 0
    depth_bracket = 0
    start = 0
    for idx, ch in enumerate(param_list):
        if ch == "<":
            depth_angle += 1
        elif ch == ">" and depth_angle > 0:
            depth_angle -= 1
        elif ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]" and depth_bracket > 0:
            depth_bracket -= 1
        elif ch == "," and depth_angle == 0 and depth_paren == 0 and depth_bracket == 0:
            part = param_list[start:idx].strip()
            if part:
                parts.append(part)
            start = idx + 1
    tail = param_list[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_balanced_angle_body(text: str, open_idx: int) -> Optional[str]:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx]
    return None


def verify_ex01_level1_syntax_only(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 1 syntax-only gate on `exercises/ex-01-ownership/{src,drills}` via `ex-guard-audit`.

    Forbids `struct`, `enum`, `impl`, `trait`, non-lifetime generic parameters on functions,
    closures, `RefCell`, and `Cell` outside `#[cfg(test)]`, comments, and string literals.
    """
    ex01_dir = repo_root / "exercises" / "ex-01-ownership"
    if not snapshot_is_dir(ex01_dir):
        return

    target_files: List[pathlib.Path] = []
    for sub in ("src", "drills"):
        sub_dir = ex01_dir / sub
        if snapshot_is_dir(sub_dir):
            target_files.extend(snapshot_iter_rs_files(sub_dir))

    for rs_path in target_files:
        raw = snapshot_read_text(rs_path)
        lex = lex_rust2024_via_audit(raw)
        chars = list(lex.masked_code)
        n = len(chars)
        for lit_start, lit_end in lex.literal_spans:
            for k in range(max(0, lit_start), min(lit_end, n)):
                if chars[k] != "\n":
                    chars[k] = "0"
        cfg_spans = get_cfg_test_spans_via_audit(raw)
        for start, end in cfg_spans:
            for k in range(max(0, start), min(end, n)):
                if chars[k] != "\n":
                    chars[k] = " "
        non_test = "".join(chars)

        rel = snapshot_rel_posix(rs_path, repo_root)
        for label, pattern in _EX01_FORBIDDEN_SYNTAX_PATTERNS:
            m = pattern.search(non_test)
            if m:
                line_no = non_test.count("\n", 0, m.start()) + 1
                errors.append(
                    f"{rel}:{line_no}: level1-syntax-gate: forbidden Level 2+ construct "
                    f"`{label}` in `ex-01-ownership`"
                )

        for m in _EX01_FN_GENERIC_HEAD_RE.finditer(non_test):
            fn_name = m.group(1)
            body = _extract_balanced_angle_body(non_test, m.end() - 1)
            if body is None:
                continue
            for param in _split_top_level_generic_params(body):
                if not param.startswith("'"):
                    line_no = non_test.count("\n", 0, m.start()) + 1
                    errors.append(
                        f"{rel}:{line_no}: level1-syntax-gate: forbidden generic type/const "
                        f"parameter `{param}` on `fn {fn_name}` in `ex-01-ownership`"
                    )
                    break

        cm = _EX01_CLOSURE_RE.search(non_test)
        if cm:
            line_no = non_test.count("\n", 0, cm.start()) + 1
            errors.append(
                f"{rel}:{line_no}: level1-syntax-gate: forbidden closure syntax "
                f"in `ex-01-ownership`"
            )


_EX03_REQUIRED_PATHS: Tuple[Tuple[str, str], ...] = (
    ("build.rs", "Level 3 build-script mastery lab (`build.rs`)"),
    ("ex-03-proc-macro/Cargo.toml", "Level 3 proc-macro companion crate manifest"),
    ("ex-03-proc-macro/src/lib.rs", "Level 3 proc-macro implementation"),
    ("src/mutation_lab.rs", "Level 3 mutation-testing lab module"),
)


_EX03_MUTATION_LAB_REQUIRED_SYMBOLS: Tuple[str, ...] = (
    "MUTANT_PARSERS",
    "assert_fault_catching_suite_kills_all_mutants",
)
