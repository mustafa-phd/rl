"""Submodule `level09_structural_anti` for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.core import (
    ALL_MILESTONE_COVERAGE_RE, EX_CRATE_LEVEL_RE, crate_package_name, find_matching_paren_end,
    parse_workspace_members, extract_fenced_blocks, skip_balanced_delims, split_top_level_commas,
)
from verifier.parsers import (
    CargoWorkspaceResolver, FeatureActivation, collect_all_declared_dep_extra_features,
    expand_feature_activations, get_shared_workspace_resolver,
)
from verifier.rust_audit import (
    classify_block, extract_fn_decl_and_body_spans, lex_rust2024_via_audit, symbol_index_via_audit,
)
from verifier.snapshot import TOMLDecodeError, load_manifest, snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_read_text, get_active_snapshot, snapshot_rel_posix, snapshot_resolve

from .embedded_drill_solutions import (
    _L09_ANTI_SPOILER_PATTERNS, _L09_DEBUG_IMPL_RE, _L09_SECRET_TUPLE_32_RE,
)


_L09_EXTRA_ANTI_SPOILER_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(?:struct\s+(?:FrameHeader|BoundedFrame)|enum\s+FrameError|fn\s+parse_bounded_frame)\b"),
        "mirrors exercises/ex-09-constant-time/src/framing.rs",
    ),
    (
        re.compile(
            r"\b(?:enum\s+(?:PqcScheme|HybridCombinerError|HybridPolicyError)"
            r"|struct\s+(?:PqcParamSizes|HybridPolicy)"
            r"|fn\s+(?:build_hybrid_kdf_input|fips_param_sizes|hybrid_x25519_mlkem768_fits_mtu)"
            r"|PqcDowngradeRejected|IncompleteHybridHandshake|SUITE_X25519_MLKEM768)\b"
        ),
        "mirrors exercises/ex-09-constant-time/src/pqc.rs",
    ),
    (
        re.compile(r"\b(?:MAX_TLV_RECORDS|struct\s+TlvRecord|enum\s+TlvError|fn\s+fuzz_parse_tlv)\b"),
        "mirrors exercises/ex-09-constant-time/src/fuzzing.rs",
    ),
    (
        re.compile(
            r"\b(?:struct\s+(?:HybridSessionContext|GatewayPolicy|VerifiedGatewayRequest)"
            r"|enum\s+GatewayError|fn\s+(?:verify_gateway_packet|compute_educational_gateway_tag))\b"
        ),
        "mirrors exercises/ex-09-constant-time/src/milestone.rs",
    ),
    (
        re.compile(r"\b(?:struct\s+(?:OneShotNonce|NonceCounter)|fn\s+(?:seal_record|seal_two_records))\b"),
        "mirrors exercises/ex-09-constant-time/drills/01_oneshot_nonce_move.rs",
    ),
    (
        re.compile(
            r"\b(?:mod\s+key_gate|struct\s+KeyEnvelope"
            r"|fn\s+(?:decrypt_with_verified|verify_and_decrypt|verified_key_material))\b"
        ),
        "mirrors exercises/ex-09-constant-time/drills/02_sealed_key_typestate.rs",
    ),
)

_L09_NONCE_TUPLE_12_RE = re.compile(
    r"\bstruct\s+[A-Z][A-Za-z0-9_]*\s*\(\s*(?:pub(?:\([^)]*\))?\s+)?\[\s*u8\s*;\s*12\s*\]\s*\)"
)
_L09_VP_IMPL_RE = re.compile(r"\bimpl\b[^{]*\bVerifiedProgram\b[^{]*\{")
_L09_VP_RESULT_RET_RE = re.compile(r"^(?:(?:core|std)\s*::\s*result\s*::\s*)?Result\s*<")
_L09_VP_CTOR_EXPR_RE = re.compile(r"\b(?:Self|VerifiedProgram)\s*[({]")
_L09_VP_CHECK_RE = re.compile(
    r"(?:\.len\s*\(\s*\)\s*(?:<=?|>=?)|(?:<=?|>=?)\s*[A-Za-z_]\w*\.len\s*\(\s*\)"
    r"|\b(?:decode(?:_\w+)?|match|while|for)\b)"
)
_L09_VP_FALLIBLE_EXIT_RE = re.compile(r"(?:\bErr\s*\(|\?)")


def _is_noop_vp_verify_body(fn_body: str) -> bool:
    """Return True when a `verify` body constructs `VerifiedProgram`/`Self` without real checks."""
    return bool(_L09_VP_CTOR_EXPR_RE.search(fn_body)) and not (
        _L09_VP_CHECK_RE.search(fn_body) and _L09_VP_FALLIBLE_EXIT_RE.search(fn_body)
    )


def _check_verified_program_constructors(
    rel_md: str, line_no: int, masked_body: str, errors: List[str], raw_body: Optional[str] = None,
) -> None:
    """Reject bypass constructors, trait-impl ctors, and no-op `verify` stubs on `VerifiedProgram`."""
    if "VerifiedProgram" not in masked_body:
        return
    def _record_bypass(fn_name: str) -> None:
        errors.append(
            f"{rel_md}:{line_no}: level-09 typestate-bypass lint: `VerifiedProgram::{fn_name}` "
            "must not bypass checked construction; expose only `pub fn verify(...) -> Result<Self, _>`"
        )
    def _record_noop() -> None:
        errors.append(
            f"{rel_md}:{line_no}: level-09 typestate-bypass lint: no-op `VerifiedProgram::verify` "
            "stub constructs `VerifiedProgram` without checked validation"
        )
    fn_spans = extract_fn_decl_and_body_spans(masked_body, already_masked=True)
    sym_idx = symbol_index_via_audit(raw_body if raw_body is not None else masked_body)
    if sym_idx.parse_ok:
        for fn in sym_idx.functions:
            if fn.kind != "impl" or fn.owner != "VerifiedProgram" or fn.has_self_receiver:
                continue
            if not fn.in_trait_impl and not fn.visibility.startswith("pub"):
                continue
            ret_type = (fn.return_type or "").strip()
            if not re.search(r"\b(?:Self|VerifiedProgram)\b", ret_type):
                continue
            if fn.in_trait_impl or fn.name != "verify" or not _L09_VP_RESULT_RET_RE.match(ret_type):
                _record_bypass(fn.name)
                continue
            for span_name, ds, bs, be in fn_spans:
                if span_name == fn.name and fn.start_line <= (masked_body.count("\n", 0, ds) + 1) <= fn.end_line:
                    if _is_noop_vp_verify_body(masked_body[bs:be]):
                        _record_noop()
                    break
        return
    for impl_m in _L09_VP_IMPL_RE.finditer(masked_body):
        impl_end = skip_balanced_delims(masked_body, impl_m.end() - 1, "{", "}")
        if impl_end is None:
            continue
        is_trait = bool(re.search(r"\bfor\b", masked_body[impl_m.start() : impl_m.end()]))
        impl_body = masked_body[impl_m.end() : impl_end - 1]
        for fn_name, ds, bs, be in extract_fn_decl_and_body_spans(impl_body, already_masked=True):
            if not is_trait and not re.search(r"\bpub(?:\s*\([^)]*\))?\b", impl_body[max(0, ds - 24) : ds]):
                continue
            open_p = impl_body.find("(", ds)
            close_p = find_matching_paren_end(impl_body, open_p) if open_p != -1 and open_p < bs else None
            if close_p is None:
                continue
            params = [p.strip() for p in split_top_level_commas(impl_body[open_p + 1 : close_p - 1]) if p.strip()]
            if params and params[0].split(":", 1)[0].replace("&", "").replace("mut", "").strip() == "self":
                continue
            sig_tail = impl_body[close_p:bs]
            if (arrow_idx := sig_tail.find("->")) == -1:
                continue
            ret_type = re.split(r"\bwhere\b", sig_tail[arrow_idx + 2 :], maxsplit=1)[0].strip()
            if not re.search(r"\b(?:Self|VerifiedProgram)\b", ret_type):
                continue
            if is_trait or fn_name != "verify" or not _L09_VP_RESULT_RET_RE.match(ret_type):
                _record_bypass(fn_name)
            elif _is_noop_vp_verify_body(impl_body[bs:be]):
                _record_noop()


def _check_level09_drill_structural_mirrors(
    rel_md: str, line_no: int, raw_body: str, masked_body: str, expectation: str, errors: List[str],
) -> None:
    """Check one fenced Rust block for renamed structural mirrors of Level 9 drills."""
    if _L09_NONCE_TUPLE_12_RE.search(masked_body) and all(re.search(rf"\b{sym}\b", masked_body) for sym in ("static_iv", "next_seq", "next_nonce")):
        errors.append(
            f"{rel_md}:{line_no}: level-09 anti-spoiler lint: Rust block mirrors exercises/ex-09-constant-time/drills/01_oneshot_nonce_move.rs "
            "(tuple struct `[u8; 12]` with `static_iv`/`next_seq`/`next_nonce`); keep lesson examples in an orthogonal domain"
        )
    if all(re.search(rf"\b{sym}\b", masked_body) for sym in ("verify_binding", "binding_tag", "Unverified", "Verified")):
        errors.append(
            f"{rel_md}:{line_no}: level-09 anti-spoiler lint: Rust block mirrors exercises/ex-09-constant-time/drills/02_sealed_key_typestate.rs "
            "(`Unverified` -> `Verified` typestate with `verify_binding`/`binding_tag`); keep lesson examples in an orthogonal domain"
        )
    if expectation == "compile_fail" and re.search(r"\.to_vec\s*\(\s*\)", masked_body):
        errors.append(
            f"{rel_md}:{line_no}: level-09 anti-spoiler lint: compile_fail Rust block mirrors exercises/ex-09-constant-time/drills/03_zero_copy_tlv_lifetime.rs "
            "(returning a slice from a local `.to_vec()`); use an orthogonal stack-array example instead"
        )
    if _L09_SECRET_TUPLE_32_RE.search(masked_body) and _L09_DEBUG_IMPL_RE.search(masked_body) and "[REDACTED]" in raw_body:
        errors.append(
            f"{rel_md}:{line_no}: level-09 anti-spoiler lint: Rust block mirrors exercises/ex-09-constant-time/drills/04_secret_redaction_no_clone.rs "
            "(tuple struct `[u8; 32]` with manual `Debug` printing `[REDACTED]`); use an orthogonal multi-field struct with `finish_non_exhaustive` instead"
        )


def _check_level09_block_structural_mirrors(
    rel_md: str, line_no: int, raw_body: str, masked_body: str, expectation: str, errors: List[str],
) -> None:
    """Check one fenced Rust block for renamed structural mirrors of Level 9 exercises."""
    if all(re.search(rf"\b{v}\b", masked_body) for v in ("Truncated", "UnsupportedVersion", "PayloadTooLarge")):
        errors.append(
            f"{rel_md}:{line_no}: level-09 anti-spoiler lint: Rust block structurally mirrors exercises/ex-09-constant-time/src/framing.rs "
            "(error variants `Truncated`/`UnsupportedVersion`/`PayloadTooLarge`); keep lesson examples in an orthogonal domain"
        )
    if (
        re.search(r"\bEmptySuiteLabel\b", masked_body) and re.search(r"\bLabelTooLong\b", masked_body)
        and any(re.search(rf"\b{v}\b", masked_body) for v in ("EmptyCiphertext", "CiphertextTooLarge", "ZeroSharedSecret"))
    ) or all(re.search(rf"\b{f}\b", masked_body) for f in ("suite_label", "classical_ss", "pqc_ss", "pqc_ciphertext")
    ) or all(re.search(rf"\b{f}\b", masked_body) for f in ("suite_id", "x25519_ok", "mlkem_ok", "require_pqc")):
        errors.append(
            f"{rel_md}:{line_no}: level-09 anti-spoiler lint: Rust block structurally mirrors exercises/ex-09-constant-time/src/pqc.rs "
            "(hybrid combiner or HybridPolicy fields/errors); keep lesson examples in an orthogonal domain"
        )

    # Typestate bypass guard: require checked `Result`-returning `verify` constructor on VerifiedProgram.
    _check_verified_program_constructors(rel_md, line_no, masked_body, errors, raw_body=raw_body)

    # Structural fingerprint for renamed fuzzing.rs TLV parser:
    # mirrors TlvError variants (Truncated, TooManyRecords) with big-endian u16 length decoding.
    if (
        re.search(r"\bTooManyRecords\b", masked_body)
        and re.search(r"\bTruncated\b", masked_body)
        and re.search(r"\bfrom_be_bytes\b", masked_body)
    ):
        errors.append(
            f"{rel_md}:{line_no}: level-09 anti-spoiler lint: Rust block "
            "structurally mirrors exercises/ex-09-constant-time/src/fuzzing.rs "
            "(TLV `Truncated`/`TooManyRecords` with big-endian length decoding); "
            "keep lesson examples in an orthogonal domain"
        )

    # Structural fingerprint for renamed milestone.rs gateway verifier:
    # mirrors TAG_MAC/TAG_JWT_ALG/TAG_PKCE_DIGEST or GatewayError variants.
    if all(
        re.search(rf"\b{sym}\b", masked_body)
        for sym in ("TAG_MAC", "TAG_JWT_ALG", "TAG_PKCE_DIGEST")
    ) or all(
        re.search(rf"\b{sym}\b", masked_body)
        for sym in ("AuthenticationFailed", "PkceMismatch", "TrailingBytes")
    ):
        errors.append(
            f"{rel_md}:{line_no}: level-09 anti-spoiler lint: Rust block "
            "structurally mirrors exercises/ex-09-constant-time/src/milestone.rs "
            "(gateway TLV tags or error variants); keep lesson examples in an orthogonal domain"
        )

    # Structural fingerprint for renamed tokens.rs claims validation:
    # mirrors (iss, aud, exp, nbf, iat) + (leeway_secs, max_token_age_secs).
    if (
        all(
            re.search(rf"\b{field}\b", masked_body)
            for field in ("iss", "aud", "exp", "nbf", "iat")
        )
        and re.search(r"\bleeway_secs\b", masked_body)
        and re.search(r"\bmax_token_age_secs\b", masked_body)
    ):
        errors.append(
            f"{rel_md}:{line_no}: level-09 anti-spoiler lint: Rust block "
            "structurally mirrors exercises/ex-09-constant-time/src/tokens.rs "
            "(JWT claims fields `iss`/`aud`/`exp`/`nbf`/`iat` with `leeway_secs` and "
            "`max_token_age_secs`); keep lesson examples in an orthogonal domain"
        )

    # Structural fingerprint for renamed binary_vm.rs ELF64 parser:
    # mirrors ELF64 header fields (phoff, phentsize, phnum) with e_type or \x7fELF.
    if (
        all(
            re.search(rf"\b{field}\b", masked_body)
            for field in ("phoff", "phentsize", "phnum")
        )
        and (
            re.search(r"\be_type\b", masked_body)
            or r"\x7fELF" in raw_body
            or re.search(r"\be_ehsize\b", masked_body)
        )
    ):
        errors.append(
            f"{rel_md}:{line_no}: level-09 anti-spoiler lint: Rust block "
            "structurally mirrors exercises/ex-09-constant-time/src/binary_vm.rs "
            "(ELF64 header fields/offsets `phoff`/`phentsize`/`phnum`); keep lesson "
            "examples in an orthogonal domain"
        )

    _check_level09_drill_structural_mirrors(
        rel_md, line_no, raw_body, masked_body, expectation, errors
    )


def verify_level09_structural_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Guard `level-09-networking-crypto-and-pqc/` lessons against structural mirrors
    of `exercises/ex-09-constant-time/src/{framing,pqc,fuzzing,tokens,binary_vm,milestone}.rs`
    and `drills/*.rs`, even when functions or types are renamed."""
    level09_dir = repo_root / "level-09-networking-crypto-and-pqc"
    if not snapshot_is_dir(level09_dir):
        return

    for md_file in snapshot_glob_files(level09_dir, "*.md"):
        if not snapshot_is_file(md_file) or md_file.name == "README.md":
            continue
        text = snapshot_read_text(md_file)
        rel_md = (_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root))
        for block in extract_fenced_blocks(md_file, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            masked_body = lex_rust2024_via_audit(block.body).masked_code
            expectation, _ = classify_block(block)

            for pattern, reason in (*_L09_ANTI_SPOILER_PATTERNS, *_L09_EXTRA_ANTI_SPOILER_PATTERNS):
                if pattern.search(masked_body):
                    errors.append(
                        f"{rel_md}:{block.line_no}: level-09 anti-spoiler lint: Rust block "
                        f"{reason}; keep lesson examples in an orthogonal domain"
                    )

            _check_level09_block_structural_mirrors(
                rel_md, block.line_no, block.body, masked_body, expectation, errors
            )


def verify_exercise_readme_inventory(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `exercises/README.md` documents every `exercises/*/tests/*.rs` integration test
    and accurately reflects `src/milestone.rs` coverage across all exercise crates."""
    exercises_dir = repo_root / "exercises"
    members = parse_workspace_members(exercises_dir / "Cargo.toml")
    readme_path = exercises_dir / "README.md"
    if not members or not snapshot_is_file(readme_path):
        return

    readme_text = snapshot_read_text(readme_path)

    # 1. Every integration test file under exercises/<member>/tests/*.rs must be documented
    for member in members:
        tests_dir = exercises_dir / member / "tests"
        if not snapshot_is_dir(tests_dir):
            continue
        for test_file in snapshot_glob_files(tests_dir, "*.rs"):
            if not snapshot_is_file(test_file):
                continue
            expected_rel = f"tests/{test_file.name}"
            expected_qualified = f"{member}/{expected_rel}"
            qualified_re = re.compile(
                rf"(?<![A-Za-z0-9_-]){re.escape(expected_qualified)}(?![A-Za-z0-9_-])"
            )
            if not qualified_re.search(readme_text):
                errors.append(
                    f"exercises/README.md: exercise-inventory lint: integration test "
                    f"'exercises/{member}/{expected_rel}' is not documented in exercises/README.md"
                )

    # 2. Every crate defining src/milestone.rs must be accurately documented
    milestone_members = [
        member
        for member in members
        if snapshot_is_file(exercises_dir / member / "src" / "milestone.rs")
    ]
    if not milestone_members:
        return

    milestone_lines = [
        line for line in readme_text.splitlines() if "src/milestone.rs" in line
    ]
    if not milestone_lines:
        errors.append(
            f"exercises/README.md: exercise-inventory lint: missing 'src/milestone.rs' "
            f"inventory documentation ({len(milestone_members)}/{len(members)} crates define src/milestone.rs)"
        )
        return

    if len(milestone_members) == len(members):
        states_all = any(
            ALL_MILESTONE_COVERAGE_RE.search(line) for line in milestone_lines
        )
        lists_every_member = all(
            any(re.search(rf"\b{re.escape(m)}\b", line) for line in milestone_lines)
            for m in milestone_members
        )
        if not (states_all or lists_every_member):
            errors.append(
                f"exercises/README.md: exercise-inventory lint: all {len(members)} exercise crates "
                "define 'src/milestone.rs', but exercises/README.md does not document full coverage "
                "across all crates"
            )
    else:
        for member in milestone_members:
            if not any(
                re.search(rf"\b{re.escape(member)}\b", line)
                for line in milestone_lines
            ):
                errors.append(
                    f"exercises/README.md: exercise-inventory lint: crate '{member}' defines "
                    "'src/milestone.rs' but is omitted from src/milestone.rs inventory in exercises/README.md"
                )


def _crate_external_dependency_names(
    manifest_path: pathlib.Path,
    workspace_pkgs: Set[str],
    repo_root: Optional[pathlib.Path] = None,
    *,
    include_dev: bool = True,
    include_cfg_targets: bool = True,
    walk_workspace_members: bool = True,
    enabled_features: Optional[Set[str]] = None,
    _visited: Optional[Set[pathlib.Path]] = None,
    _workspace_root: Optional[pathlib.Path] = None,
    _workspace_deps: Optional[Dict[str, object]] = None,
    _workspace_member_manifests: Optional[Dict[str, pathlib.Path]] = None,
    _resolver: Optional[CargoWorkspaceResolver] = None,
    _feature_activation: Optional[FeatureActivation] = None,
) -> Set[str]:
    """Return external dependency names declared in a Cargo.toml (including transitive
    local `path` and `.workspace = true` workspace dependencies with cycle detection)."""
    if not snapshot_is_file(manifest_path):
        return set()
    resolved = snapshot_resolve(manifest_path)
    visited = set() if _visited is None else _visited
    if resolved in visited:
        return set()
    next_visited = visited | {resolved}

    try:
        data = load_manifest(resolved)
    except (TOMLDecodeError, OSError):
        return set()

    resolver = _resolver if _resolver is not None else get_shared_workspace_resolver(repo_root)
    # Always re-resolve workspace context for `resolved` so cross-workspace path dependencies
    # (e.g. `exercises/*` -> `examples/*`) inherit from their own enclosing workspace.
    ws_ctx = resolver.get_workspace_context(resolved)

    dep_tables = resolver.iter_dep_tables(
        data,
        include_dev=include_dev,
        include_cfg_targets=include_cfg_targets,
    )

    if _feature_activation is not None:
        dep_extra_features = _feature_activation.dep_extra_features
        enabled_optional_deps = _feature_activation.enabled_optional_deps
    elif enabled_features is not None:
        dep_extra_features = {}
        enabled_optional_deps = set()
        for tok in enabled_features:
            if tok.startswith("dep:"):
                enabled_optional_deps.add(tok[4:].strip())
            elif "/" in tok:
                lhs, rhs = tok.split("/", 1)
                if lhs.endswith("?"):
                    dep_extra_features.setdefault(lhs[:-1].strip(), set()).add(rhs.strip())
                else:
                    enabled_optional_deps.add(lhs.strip())
                    dep_extra_features.setdefault(lhs.strip(), set()).add(rhs.strip())
            else:
                enabled_optional_deps.add(tok)
    else:
        dep_extra_features = collect_all_declared_dep_extra_features(data)
        enabled_optional_deps = set()

    ext: Set[str] = set()
    for table in dep_tables:
        for dep_name, spec in table.items():
            if _feature_activation is not None or enabled_features is not None:
                is_optional = isinstance(spec, dict) and spec.get("optional") is True
                if (
                    is_optional
                    and dep_name not in enabled_optional_deps
                    and (enabled_features is None or dep_name not in enabled_features)
                    and (enabled_features is None or f"dep:{dep_name}" not in enabled_features)
                ):
                    continue

            lookup_name = (
                spec.get("package")
                if isinstance(spec, dict) and isinstance(spec.get("package"), str)
                else dep_name
            )
            dep_manifest, matched_ws_spec = resolver.resolve_local_dep_manifest(
                resolved, dep_name, spec, ws_ctx
            )
            if dep_manifest is None:
                if lookup_name in workspace_pkgs:
                    if not walk_workspace_members:
                        continue
                    if lookup_name in ws_ctx.member_manifests:
                        dep_manifest = snapshot_resolve(ws_ctx.member_manifests[lookup_name])
                    else:
                        continue
                else:
                    ext.add(dep_name)
                    continue

            if dep_manifest is not None:
                is_ws_member = lookup_name in workspace_pkgs or dep_name in workspace_pkgs
                if is_ws_member and not walk_workspace_members:
                    continue
                if repo_root is not None:
                    try:
                        pathlib.PurePosixPath((_s.rel_posix(dep_manifest) if (_s := get_active_snapshot(snapshot_resolve(repo_root))) is not None else snapshot_rel_posix(dep_manifest, snapshot_resolve(repo_root))))
                    except ValueError:
                        ext.add(dep_name)
                        continue
                if not snapshot_is_file(dep_manifest):
                    ext.add(dep_name)
                    continue
                try:
                    dep_data = load_manifest(dep_manifest)
                except (TOMLDecodeError, OSError):
                    ext.add(dep_name)
                    continue
                forwarded = dep_extra_features.get(dep_name, set())
                child_activation = expand_feature_activations(
                    dep_data, spec, matched_ws_spec, extra_features=forwarded
                )
                ext.update(
                    _crate_external_dependency_names(
                        dep_manifest,
                        workspace_pkgs,
                        repo_root,
                        include_dev=False,
                        include_cfg_targets=include_cfg_targets,
                        walk_workspace_members=walk_workspace_members,
                        enabled_features=child_activation.enabled_features,
                        _visited=next_visited,
                        _resolver=resolver,
                        _feature_activation=child_activation,
                    )
                )
    return ext


def _lockfile_has_external_packages(
    lock_path: pathlib.Path,
    workspace_pkgs: Set[str],
) -> bool:
    """Return True if a Cargo.lock contains any external (non-workspace) package entries."""
    if not snapshot_is_file(lock_path):
        return False
    try:
        data = load_manifest(lock_path)
    except TOMLDecodeError:
        return False
    packages = data.get("package")
    if not isinstance(packages, list):
        return False
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        if pkg.get("source") is not None:
            return True
        if isinstance(name, str) and name not in workspace_pkgs:
            return True
    return False


def _classify_exercise_external_deps(
    exercises_dir: pathlib.Path,
    members: Sequence[str],
    helper_crates: Set[str],
    repo_root: pathlib.Path,
) -> Tuple[Set[str], Set[str], Set[str], Set[str], Set[str], Set[str]]:
    """Classify exercise workspace members by direct/transitive/runtime external dependencies."""
    workspace_pkgs: Set[str] = set()
    crates_with_any_deps: Set[str] = set()
    crates_with_unconditional_deps: Set[str] = set()
    crates_with_runtime_deps: Set[str] = set()
    exercise_crates_with_runtime_deps: Set[str] = set()
    crates_with_direct_deps: Set[str] = set()

    for member in members:
        pkg_name = crate_package_name(exercises_dir / member)
        workspace_pkgs.add(pkg_name)
        workspace_pkgs.add(member)

    for member in members:
        crate_dir = exercises_dir / member
        manifest = crate_dir / "Cargo.toml"
        pkg_name = crate_package_name(crate_dir)
        if _crate_external_dependency_names(
            manifest, workspace_pkgs, repo_root, include_dev=True, include_cfg_targets=True, walk_workspace_members=True
        ):
            crates_with_any_deps.update((member, pkg_name))
        if _crate_external_dependency_names(
            manifest, workspace_pkgs, repo_root, include_dev=True, include_cfg_targets=False, walk_workspace_members=True
        ):
            crates_with_unconditional_deps.update((member, pkg_name))
        if _crate_external_dependency_names(
            manifest, workspace_pkgs, repo_root, include_dev=False, include_cfg_targets=False, walk_workspace_members=True
        ):
            crates_with_runtime_deps.update((member, pkg_name))
            if EX_CRATE_LEVEL_RE.match(member) and member not in helper_crates and pkg_name not in helper_crates:
                exercise_crates_with_runtime_deps.add(pkg_name)
        if _crate_external_dependency_names(
            manifest, workspace_pkgs, repo_root, include_dev=True, include_cfg_targets=True, walk_workspace_members=False
        ):
            crates_with_direct_deps.update((member, pkg_name))

    return (
        workspace_pkgs, crates_with_any_deps, crates_with_unconditional_deps,
        crates_with_runtime_deps, exercise_crates_with_runtime_deps, crates_with_direct_deps,
    )
