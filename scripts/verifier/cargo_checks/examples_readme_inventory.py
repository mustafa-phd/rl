"""Submodule `examples_readme_inventory` for `verifier.cargo_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import (
    LEVEL_DIR_NUM_RE, MARKDOWN_TABLE_SEP_RE, TEST_ATTR_LINE_RE, parse_workspace_members,
    strip_fenced_blocks_for_links,
    BACKTICK_SLUG_RE,
)
from verifier.core.shared_patterns import NONCE_WORD_RE
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import lex_rust2024_via_audit, mask_rust_literals, strip_line_comments
from verifier.snapshot import (
    get_parsed_markdown_view_for_text, snapshot_glob_files, snapshot_is_dir,
    snapshot_is_file, snapshot_iter_rs_entries, snapshot_iter_rs_files,
    snapshot_iterdir, snapshot_read_text, snapshot_rel_posix, snapshot_resolve,
)

from .catalog_parity import (
    verify_examples_lesson_range_parity, verify_examples_reverse_pub_mod_coverage,
    verify_exercises_catalog_subcrate_parity,
)
from .miri_block import (
    CrateSymbolIndex, _LEVEL_PREFIX_RE,
    NON_CRATE_EXAMPLE_PROSE_SYMBOLS, _iter_local_workspace_path_deps,
)
from .collect_exercise_crate import (
    extract_candidate_rust_symbols, get_example_crate_symbols, symbol_exists_in_crate,
)
from .starter_lab_symbol import (
    _EXAMPLES_README_COUNT_HEADING_RE, _EXAMPLES_README_COUNT_PROSE_RE,
    _crate_optional_non_default_features,
)


def verify_examples_readme_inventory(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify exact 1-to-1 membership parity and crate count parity between `examples/Cargo.toml`
    and the inventory table / prose in `examples/README.md`."""
    manifest_path = repo_root / "examples" / "Cargo.toml"
    readme_path = repo_root / "examples" / "README.md"
    if not snapshot_is_file(manifest_path) or not snapshot_is_file(readme_path):
        return

    workspace_members = {
        member.strip().rstrip("/")
        for member in parse_workspace_members(manifest_path)
        if member.strip()
    }
    if not workspace_members:
        return

    text = snapshot_read_text(readme_path)
    readme_crates: Set[str] = set()
    seen_crates: Dict[str, int] = {}

    for line_no, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if stripped.startswith("|") and not MARKDOWN_TABLE_SEP_RE.match(stripped):
            cells = [cell.strip() for cell in stripped.strip("|").split("|")]
            if len(cells) >= 3:
                crate_m = BACKTICK_SLUG_RE.search(cells[0])
                if crate_m is not None:
                    crate_name = crate_m.group(1)
                    if crate_name in seen_crates:
                        errors.append(f"examples/README.md:{line_no}: examples-readme-inventory lint: duplicate table row for crate `{crate_name}` (first listed at line {seen_crates[crate_name]})")
                    else:
                        seen_crates[crate_name] = line_no
                    readme_crates.add(crate_name)

        for count_re in (_EXAMPLES_README_COUNT_HEADING_RE, _EXAMPLES_README_COUNT_PROSE_RE):
            for cm in count_re.finditer(line):
                claimed, actual = int(cm.group(1)), len(workspace_members)
                if claimed != actual:
                    errors.append(f"examples/README.md:{line_no}: examples-readme-inventory lint: README claims {claimed} example crates, but `examples/Cargo.toml` declares {actual} workspace member(s)")

    for missing in sorted(workspace_members - readme_crates):
        errors.append(f"examples/README.md: examples-readme-inventory lint: workspace member `{missing}` from `examples/Cargo.toml` is missing from the inventory table")
    for phantom in sorted(readme_crates - workspace_members):
        line_no = seen_crates.get(phantom, 1)
        errors.append(f"examples/README.md:{line_no}: examples-readme-inventory lint: table lists phantom crate `{phantom}` which is not a member of `examples/Cargo.toml`")
    verify_level_readme_example_test_counts(repo_root, errors)


def verify_examples_readme_symbol_parity(repo_root: pathlib.Path, errors: List[str], example_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None) -> None:
    """Verify backticked crate-local Rust symbols in `examples/README.md` table rows exist
    as non-deprecated public items in the corresponding `examples/<crate>/` workspace member,
    and require `--all-features` in the milestone `cargo test` column when optional non-default
    features exist."""
    readme_path = repo_root / "examples" / "README.md"
    if not snapshot_is_file(readme_path):
        return
    for line_no, line in strip_fenced_blocks_for_links(snapshot_read_text(readme_path)):
        stripped = line.strip()
        if not stripped.startswith("|") or MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 3:
            continue
        crate_m = BACKTICK_SLUG_RE.search(cells[0])
        if crate_m is None:
            continue
        crate_name = crate_m.group(1)
        crate_dir = repo_root / "examples" / crate_name
        if not snapshot_is_dir(crate_dir):
            continue
        crate_syms = get_example_crate_symbols(repo_root, crate_name, example_symbols_cache)
        for sym in extract_candidate_rust_symbols(cells[2], extra_non_crate=NON_CRATE_EXAMPLE_PROSE_SYMBOLS):
            if not symbol_exists_in_crate(sym, crate_syms, strict_visibility=True):
                errors.append(f"examples/README.md:{line_no}: example-symbol-drift lint: table row references `{sym}` which is missing, private-only, deprecated, or has an invalid enum variant in example crate `{crate_name}`")
        if len(cells) >= 4:
            cmd_cell = cells[3]
            opt_features = _crate_optional_non_default_features(crate_dir)
            if opt_features and "cargo test" in cmd_cell and "--all-features" not in cmd_cell:
                feat_list = ", ".join(sorted(opt_features))
                errors.append(
                    f"examples/README.md:{line_no}: example-features-drift lint: crate "
                    f"`{crate_name}` defines optional non-default feature(s) ({feat_list}) "
                    "but its milestone `cargo test` command omits `--all-features`"
                )


def verify_workspace_primitive_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every `examples/level-NN-*` runtime dependency on any shared (non-`level-NN-*`)
    workspace crate under `examples/` is documented in at least one Markdown file inside
    the corresponding `level-NN-*` directory."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return

    level_dirs_by_num: Dict[str, pathlib.Path] = {}
    for entry in sorted(snapshot_iterdir(repo_root)):
        if not snapshot_is_dir(entry):
            continue
        m = _LEVEL_PREFIX_RE.match(entry.name)
        if m is not None:
            level_dirs_by_num[m.group(1)] = entry

    level_text_cache: Dict[str, str] = {}
    for crate_dir in sorted(snapshot_iterdir(examples_dir)):
        if not snapshot_is_dir(crate_dir):
            continue
        m = _LEVEL_PREFIX_RE.match(crate_dir.name)
        if m is None:
            continue
        level_num = m.group(1)
        level_dir = level_dirs_by_num.get(level_num)
        if level_dir is None:
            continue

        for dep_dir in _iter_local_workspace_path_deps(
            crate_dir, repo_root, include_dev=False, include_build=False
        ):
            shared_name = dep_dir.name
            if _LEVEL_PREFIX_RE.match(shared_name) is not None or shared_name == "rl-snippet-harness":
                continue
            if level_num not in level_text_cache:
                level_text_cache[level_num] = "\n".join(
                    snapshot_read_text(md)
                    for md in snapshot_glob_files(level_dir, "*.md")
                )
            combined = level_text_cache[level_num]
            shared_ident = shared_name.replace("-", "_")
            if shared_name not in combined and shared_ident not in combined:
                errors.append(
                    f"{level_dir.name}: workspace-primitive-coverage lint: example crate "
                    f"`examples/{crate_dir.name}` depends on `examples/{shared_name}` "
                    f"but no lesson/README in `{level_dir.name}/` documents `{shared_name}`"
                )


_AUTHORITY_RAW_ORIGIN_FIELD_RE = re.compile(r"\bexpected_origin\s*:\s*String\b")
_AUTHORITY_RAW_ISSUER_FIELD_RE = re.compile(r"\bexpected_issuer\s*:\s*String\b")
_AUTHORITY_HANDROLLED_DNS_RE = re.compile(r"\bdomain\.split\s*\(([^)]*)\)\s*\.all\s*\(")


def verify_authority_primitives_boundaries(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Anti-regression guardrail ensuring Levels 5 & 6 depend on `authority-primitives`
    and never regress to raw-string CORS origin, WebAuthn origin, OAuth issuer, or
    hand-rolled RFC 1035 DNS validation."""
    for crate_name in ("level-05-web-db", "level-06-web-security"):
        cargo_toml = repo_root / "examples" / crate_name / "Cargo.toml"
        if snapshot_is_file(cargo_toml):
            dep_dirs = _iter_local_workspace_path_deps(
                cargo_toml.parent, repo_root, include_dev=False
            )
            if not any(d.name == "authority-primitives" for d in dep_dirs):
                errors.append(
                    f"examples/{crate_name}/Cargo.toml: authority-primitives-boundary lint: "
                    f"`examples/{crate_name}` must depend on `authority-primitives`"
                )

    l5_grpc_web = repo_root / "examples" / "level-05-web-db" / "src" / "grpc_web.rs"
    if snapshot_is_file(l5_grpc_web):
        masked = lex_rust2024_via_audit(snapshot_read_text(l5_grpc_web)).masked_code
        if "authority_primitives" not in masked or "CorsAllowOrigin" not in masked:
            errors.append(
                "examples/level-05-web-db/src/grpc_web.rs: authority-primitives-boundary lint: "
                "must validate gRPC-Web CORS origins via `authority_primitives::CorsAllowOrigin`"
            )

    l6_webauthn = repo_root / "examples" / "level-06-web-security" / "src" / "modern_auth" / "webauthn.rs"
    if snapshot_is_file(l6_webauthn):
        masked = lex_rust2024_via_audit(snapshot_read_text(l6_webauthn)).masked_code
        if "authority_primitives" not in masked or "OwnedAuthority" not in masked:
            errors.append(
                "examples/level-06-web-security/src/modern_auth/webauthn.rs: "
                "authority-primitives-boundary lint: WebAuthnVerifier must use "
                "`authority_primitives::OwnedAuthority<HttpOrigin>`"
            )
        if _AUTHORITY_RAW_ORIGIN_FIELD_RE.search(masked):
            errors.append(
                "examples/level-06-web-security/src/modern_auth/webauthn.rs: "
                "authority-primitives-boundary lint: raw-string `expected_origin: String` "
                "detected; store `OwnedAuthority<HttpOrigin>` instead"
            )

    l6_oauth = repo_root / "examples" / "level-06-web-security" / "src" / "modern_auth" / "oauth_mixup.rs"
    if snapshot_is_file(l6_oauth):
        masked = lex_rust2024_via_audit(snapshot_read_text(l6_oauth)).masked_code
        if "authority_primitives" not in masked or "HttpsIssuer" not in masked:
            errors.append(
                "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs: "
                "authority-primitives-boundary lint: OAuthMixUpGuard must validate "
                "issuers via `authority_primitives::HttpsIssuer`"
            )
        if _AUTHORITY_RAW_ISSUER_FIELD_RE.search(masked):
            errors.append(
                "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs: "
                "authority-primitives-boundary lint: raw-string `expected_issuer: String` "
                "detected; store `HttpsIssuer` instead"
            )

    l6_email = repo_root / "examples" / "level-06-web-security" / "src" / "auth" / "email.rs"
    if snapshot_is_file(l6_email):
        lex = lex_rust2024_via_audit(snapshot_read_text(l6_email))
        has_handrolled_dns = any(
            lex.source[m.start(1) : m.end(1)].strip() == "'.'"
            for m in _AUTHORITY_HANDROLLED_DNS_RE.finditer(lex.masked_code)
        )
        if "is_valid_dns_name" not in lex.masked_code or has_handrolled_dns:
            errors.append(
                "examples/level-06-web-security/src/auth/email.rs: "
                "authority-primitives-boundary lint: CanonicalEmail::parse must delegate "
                "RFC 1035 DNS checks to `authority_primitives::is_valid_dns_name`"
            )

    ex05_grpc_web = repo_root / "exercises" / "ex-05-web-db" / "src" / "grpc_web.rs"
    if snapshot_is_file(ex05_grpc_web):
        ex05_lexes = [lex_rust2024_via_audit(snapshot_read_text(ex05_grpc_web))]
        ex05_grpc_web_tests = ex05_grpc_web.with_name("grpc_web_tests.rs")
        if snapshot_is_file(ex05_grpc_web_tests):
            ex05_lexes.append(lex_rust2024_via_audit(snapshot_read_text(ex05_grpc_web_tests)))
        ex05_lits = [lx.source[s:e] for lx in ex05_lexes for s, e in lx.literal_spans]
        if (
            not any("InvalidAllowOrigin" in lx.masked_code for lx in ex05_lexes)
            or not any('"null"' in lit for lit in ex05_lits)
            or not any("javascript:alert(1)" in lit for lit in ex05_lits)
        ):
            errors.append(
                "exercises/ex-05-web-db/src/grpc_web.rs: authority-primitives-boundary lint: "
                "Level 5 exercise CORS contract must reject empty, \"null\", and "
                "\"javascript:alert(1)\" origins via `InvalidAllowOrigin`"
            )


_PAE_DEF_IN_RUST_RE = re.compile(r"\bfn\s+(?:pae|encode_pae|encode_kv_transcript)\s*\(")
_TOKEN_PRIM_CONST_RE = re.compile(
    r"\bpub\s+const\s+(DEFAULT_JWT_MAX_LEEWAY_SECS|DEFAULT_JWT_MAX_TOKEN_AGE_SECS)\s*:\s*u64\s*=\s*([0-9_]+)\s*;"
)
_LESSON_CONST_VAL_RE = re.compile(
    r"\b(DEFAULT_JWT_MAX_LEEWAY_SECS|DEFAULT_JWT_MAX_TOKEN_AGE_SECS)\s*=\s*([0-9_]+)\b"
)


def _extract_rust_block_bodies_with_lines(text: str) -> List[Tuple[int, str]]:
    view = get_parsed_markdown_view_for_text(text)
    return [
        (start_line, body.rstrip("\r\n"))
        for start_line, _fl, info, body, _end_line in view.raw_fenced_blocks
        if is_rust_fence_info(info)
    ]


_JWT_ATTACK_ALG_NONE_RE = re.compile(r"\balg\s*:\s*none\b", re.IGNORECASE)
_JWT_ATTACK_KID_RE = re.compile(r"\bkid\b", re.IGNORECASE)
_JWT_ATTACK_JKU_X5U_RE = re.compile(r"\b(?:jku|x5u)\b", re.IGNORECASE)
_JWKS_ROTATION_STAGE_RES = (
    re.compile(r"\bPublish\b"),
    re.compile(r"\bWait(?:\s+Cache)?\s+TTL\b"),
    re.compile(r"\bSwitch(?:\s+Signing)?\b"),
    re.compile(r"\bRetire\b"),
)
_OAUTH_STATE_RE = re.compile(r"\bstate\b")
_OAUTH_NONCE_RE = NONCE_WORD_RE
_OAUTH_STATE_NONCE_WALKTHROUGH_MARKERS = ("CSRF", "Login Mixing", "Replay", "مقابل", "vs")
_TRANSPORT_DEEP_DIVE_MARKERS = ("CertificateVerify", "Strike Registers", "KCI Resistance", "X25519MLKEM768", "OCSP Stapling")
_HSM_INTERNALS_MARKERS = (
    "CKA_EXTRACTABLE", "CKA_SENSITIVE", "PCR Sealing", "TPM2_Quote",
    "Signing Oracle", "C_GetAttributeValue", "C_Initialize",
)
_HSM_CANONICAL_REQUIRED_MARKERS = ("CKA_EXTRACTABLE", "CKA_SENSITIVE", "PCR Sealing", "TPM2_Quote", "Signing Oracle")


def _iter_markdown_tables(text: str) -> List[List[List[str]]]:
    tables: List[List[List[str]]] = []
    current: List[List[str]] = []
    for _, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if stripped.startswith("|"):
            if MARKDOWN_TABLE_SEP_RE.match(stripped):
                continue
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            current.append(cells)
        else:
            if current:
                tables.append(current)
                current = []
    if current:
        tables.append(current)
    return tables


def _has_jwt_vs_paseto_table(text: str) -> bool:
    for table in _iter_markdown_tables(text):
        for cells in table:
            if len(cells) >= 3:
                has_jwt = any("JWT" in c for c in cells)
                has_paseto = any("PASETO" in c for c in cells)
                if has_jwt and has_paseto:
                    return True
    return False


_DOC_COMMENT_FENCE_RE = re.compile(r"^\s*(?:///|//!)\s*([`~]{3,})(.*)$")
_DOC_COMMENT_PREFIX_RE = re.compile(r"^\s*(?:///|//!)")
_RUSTDOC_ATTR_TOKEN_RE = re.compile(
    r"^(?:rust|ignore|no_run|should_panic|compile_fail|edition\d{4}|E\d{4}|standalone_crate|test_harness|allow_fail)$",
    re.IGNORECASE,
)
_BUILD_RS_LESSONS_DIR_RE = re.compile(r'manifest_dir\.join\(\s*"([^"]+)"\s*\)')
_BUILD_RS_PATH_MOD_RE = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')
_BUILD_RS_SNIPPET_SPEC_RE = re.compile(
    r'SnippetSpec::new\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*&\[([^\]]*)\]\s*,?\s*\)([^;]*?)(?=\n\s*SnippetSpec::new|\n\s*\])',
    re.S,
)
_BUILD_RS_STANDALONE_RE = re.compile(r"\.with_standalone\(\s*(true|false)\s*\)")
_BARE_TEST_ATTR_LINE_RE = re.compile(r"^\s*#\[\s*test\s*\]")
_NO_STD_INNER_ATTR_RE = re.compile(r"#!\[\s*(?:no_std|cfg_attr\s*\([^]]*\bno_std\b[^]]*\))\s*\]")
_NO_MANGLE_ATTR_RE = re.compile(r"#\[\s*(?:unsafe\s*\(\s*no_mangle\s*\)|no_mangle)\s*\]")
_EXAMPLE_PATH_REF_RE = re.compile(r"examples/([A-Za-z0-9_-]+)(?:/|`|\)|\]|\s|$)")
_EXAMPLE_UNIT_DOCTEST_RE = re.compile(r"(?:\*\*)?(\d+)\s+(?:اختبارًا|اختبارات|اختبار)\s+و\s*(\d+)\s+(?:اختبار(?:ات|ًا)?\s+توثيق)")
_EXAMPLE_COMBINED_TOTAL_RE = re.compile(r"(?:بإجمالي|الإجمالي)\s+(?:\*\*)?(\d+)(?:\*\*)?\s+(?:اختبارًا|اختبارات|اختبار)")
_EXAMPLE_RS_FILE_COUNT_RE = re.compile(r"(?:\*\*)?(\d+)\s+ملف(?:ًا|ات)?\s+Rust")
_EXAMPLE_TESTS_THEN_FILES_RE = re.compile(r"(?:\*\*)?(\d+)\s+(?:اختبارًا|اختبارات|اختبار).*?(?:ضمن|في)\s+(?:\*\*)?(\d+)\s+ملف(?:ًا|ات)?\s+Rust")
_EXAMPLE_FILES_THEN_TESTS_RE = re.compile(r"(?:\*\*)?(\d+)\s+ملف(?:ًا|ات)?\s+Rust.*?(?:\*\*)?(\d+)\s+(?:اختبارًا|اختبارات|اختبار)")


def count_crate_doctests(crate_dir: pathlib.Path) -> int:
    """Count all Rustdoc doctest fences (`///` and `//!`) across `src/**/*.rs`."""
    src_dir = crate_dir / "src"
    if not snapshot_is_dir(src_dir):
        return 0
    total = 0
    for rs_file in snapshot_iter_rs_files(src_dir):
        if not snapshot_is_file(rs_file):
            continue
        in_fence, fence_char, fence_len = False, "", 0
        for line in snapshot_read_text(rs_file).splitlines():
            m = _DOC_COMMENT_FENCE_RE.match(line)
            if m:
                ch, flen, info = m.group(1)[0], len(m.group(1)), m.group(2).strip()
                if not in_fence:
                    in_fence, fence_char, fence_len = True, ch, flen
                    tokens = [t for t in re.split(r"[,\s]+", info) if t]
                    if not tokens or all(_RUSTDOC_ATTR_TOKEN_RE.match(t) for t in tokens):
                        total += 1
                elif ch == fence_char and flen >= fence_len and not info:
                    in_fence = False
            elif not _DOC_COMMENT_PREFIX_RE.match(line):
                in_fence = False
    return total


def _is_external_crate_snippet(raw_body: str) -> bool:
    """Mirror `rl_snippet_harness::attributes::is_external_crate_snippet`."""
    for line in raw_body.splitlines():
        trimmed = line.strip()
        if not trimmed or (trimmed.startswith("#![") and trimmed.endswith("]")):
            continue
        return trimmed.startswith("// [خارجي:")
    return False


def _count_emitted_snippet_tests(raw_body: str, standalone: Optional[bool]) -> int:
    """Count tests emitted by `rl-snippet-harness` for a non-`RawOnly` snippet."""
    masked = lex_rust2024_via_audit(raw_body).masked_code
    brace_depth = 0
    count = 0
    for line in masked.splitlines():
        if TEST_ATTR_LINE_RE.match(line) and not (brace_depth == 0 and _BARE_TEST_ATTR_LINE_RE.match(line)):
            count += 1
        brace_depth = max(0, brace_depth + line.count("{") - line.count("}"))
    if standalone is None:
        run_standalone = bool(_NO_STD_INNER_ATTR_RE.search(masked) or _NO_MANGLE_ATTR_RE.search(masked)) and not _is_external_crate_snippet(raw_body)
    else:
        run_standalone = standalone
    return count + (1 if run_standalone else 0)


def _count_build_rs_snippet_tests(crate_dir: pathlib.Path) -> int:
    """Count tests emitted into an example crate via `snippets.toml` or `build.rs`."""
    manifest_path = crate_dir / "snippets.toml"
    specs_items: List[Tuple[str, Tuple[str, ...], bool, Optional[bool]]] = []
    if snapshot_is_file(manifest_path):
        from verifier.snapshot import load_toml_text
        data = load_toml_text(snapshot_read_text(manifest_path))
        rel_dir = str(data.get("lessons_dir", ""))
        lessons_dir = snapshot_resolve(crate_dir / rel_dir) if rel_dir else crate_dir
        for e in data.get("snippet", []):
            if not isinstance(e, dict) or str(e.get("wrapper", "module")) == "raw_only" or not e.get("needles"):
                continue
            sa = e.get("standalone")
            specs_items.append((str(e.get("lesson", "")), tuple(str(n) for n in e.get("needles", [])), bool(e.get("first_match", False)), sa if isinstance(sa, bool) else None))
    else:
        build_rs = crate_dir / "build.rs"
        if not snapshot_is_file(build_rs):
            return 0
        build_text = snapshot_read_text(build_rs)
        dir_m = _BUILD_RS_LESSONS_DIR_RE.search(build_text)
        if dir_m is None:
            return 0
        lessons_dir = snapshot_resolve(crate_dir / dir_m.group(1))
        sources = [build_text] + [snapshot_read_text(crate_dir / pm.group(1)) for pm in _BUILD_RS_PATH_MOD_RE.finditer(build_text) if snapshot_is_file(crate_dir / pm.group(1))]
        for m in _BUILD_RS_SNIPPET_SPEC_RE.finditer("\n".join(sources)):
            chain = m.group(4)
            if ".with_raw_only(" in chain or "SnippetWrapper::RawOnly" in chain:
                continue
            nds = tuple(re.findall(r'"([^"]+)"', m.group(3)))
            if not nds:
                continue
            sa_m = _BUILD_RS_STANDALONE_RE.search(chain)
            specs_items.append((m.group(2), nds, ".with_first_match(" in chain, (sa_m.group(1) == "true") if sa_m else None))
    if not snapshot_is_dir(lessons_dir):
        return 0
    md_blocks: Dict[str, List[str]] = {}
    extra = 0
    for md_name, needles, first_match, standalone in specs_items:
        if md_name not in md_blocks:
            md_path = lessons_dir / md_name
            md_blocks[md_name] = [b for _, _, info, b, _ in get_parsed_markdown_view_for_text(snapshot_read_text(md_path)).raw_fenced_blocks if is_rust_fence_info(info)] if snapshot_is_file(md_path) else []
        matched = [b for b in md_blocks[md_name] if all(n in b for n in needles)]
        if not matched or (not first_match and len(matched) != 1):
            continue
        extra += _count_emitted_snippet_tests(matched[0], standalone)
    return extra


def count_example_crate_tests_static(crate_dir: pathlib.Path) -> Tuple[int, int]:
    """Return `(unit_and_integration_tests, doctests)` for an example crate statically."""
    unit_and_int = _count_build_rs_snippet_tests(crate_dir)
    for subdir_name in ("src", "tests"):
        subdir = crate_dir / subdir_name
        if not snapshot_is_dir(subdir):
            continue
        for _rel, rs_file in snapshot_iter_rs_entries(subdir, crate_dir):
            if snapshot_is_file(rs_file):
                cleaned = mask_rust_literals(strip_line_comments(snapshot_read_text(rs_file)))
                unit_and_int += len(TEST_ATTR_LINE_RE.findall(cleaned))
                if "allocation_budget_suite!" in cleaned and "harness_main" not in cleaned:
                    unit_and_int += 1
    return unit_and_int, count_crate_doctests(crate_dir)


def collect_claimed_example_crates(repo_root: pathlib.Path) -> List[str]:
    """Return sorted example workspace crates whose test counts are claimed in `level-NN-*/README.md`."""
    manifest = repo_root / "examples" / "Cargo.toml"
    if not snapshot_is_file(manifest):
        return []
    members = {m.strip().rstrip("/") for m in parse_workspace_members(manifest) if m.strip()}
    claimed: Set[str] = set()
    for entry in sorted(snapshot_iterdir(repo_root)):
        readme = entry / "README.md"
        if not (snapshot_is_dir(entry) and LEVEL_DIR_NUM_RE.match(entry.name) and snapshot_is_file(readme)):
            continue
        for _line_no, line in strip_fenced_blocks_for_links(snapshot_read_text(readme)):
            if _EXAMPLE_UNIT_DOCTEST_RE.search(line) or _EXAMPLE_COMBINED_TOTAL_RE.search(line):
                claimed.update(m.group(1) for m in _EXAMPLE_PATH_REF_RE.finditer(line) if m.group(1) in members)
    return sorted(claimed)


def count_example_crate_rs_files(crate_dir: pathlib.Path) -> int:
    """Count `.rs` files in an example crate directory, excluding `target/`."""
    if not snapshot_is_dir(crate_dir):
        return 0
    return sum(1 for p in snapshot_iter_rs_files(crate_dir) if "target" not in pathlib.PurePosixPath(snapshot_rel_posix(p, crate_dir)).parts)


def extract_example_file_and_test_counts(line: str) -> Tuple[Optional[int], Optional[int]]:
    """Extract `(stated_tests, stated_files)` from a README line regardless of Arabic clause order."""
    m = _EXAMPLE_TESTS_THEN_FILES_RE.search(line)
    if m:
        return int(m.group(1)), int(m.group(2))
    m = _EXAMPLE_FILES_THEN_TESTS_RE.search(line)
    if m:
        return int(m.group(2)), int(m.group(1))
    m = _EXAMPLE_RS_FILE_COUNT_RE.search(line)
    if m:
        return None, int(m.group(1))
    return None, None


def verify_level_readme_example_test_counts(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Verify claimed example crate `.rs` file and test/doctest/total counts in `level-NN-*/README.md`."""
    manifest = repo_root / "examples" / "Cargo.toml"
    if not snapshot_is_file(manifest):
        return
    members = {m.strip().rstrip("/") for m in parse_workspace_members(manifest) if m.strip()}
    cache: Dict[str, Tuple[int, int]] = {}
    file_cache: Dict[str, int] = {}
    for entry in sorted(snapshot_iterdir(repo_root)):
        readme = entry / "README.md"
        if not (snapshot_is_dir(entry) and LEVEL_DIR_NUM_RE.match(entry.name) and snapshot_is_file(readme)):
            continue
        lvl_rel = snapshot_rel_posix(readme, repo_root)
        checked_l4_tokio_counts = False
        for line_no, line in strip_fenced_blocks_for_links(snapshot_read_text(readme)):
            crates = [m.group(1) for m in _EXAMPLE_PATH_REF_RE.finditer(line) if m.group(1) in members]
            if len(set(crates)) != 1:
                continue
            crate_name = crates[0]
            crate_dir = repo_root / "examples" / crate_name
            unit_matches = list(_EXAMPLE_UNIT_DOCTEST_RE.finditer(line))
            total_matches = list(_EXAMPLE_COMBINED_TOTAL_RE.finditer(line))
            stated_tests, stated_files = extract_example_file_and_test_counts(line)
            if not (unit_matches or total_matches or stated_files is not None):
                continue
            actual_tests, actual_docs = cache.setdefault(crate_name, count_example_crate_tests_static(crate_dir))
            actual_total = actual_tests + actual_docs
            if crate_name == "level-04-tokio" and (unit_matches or total_matches or stated_tests is not None):
                checked_l4_tokio_counts = True
            if stated_files is not None:
                actual_files = file_cache.setdefault(crate_name, count_example_crate_rs_files(crate_dir))
                if stated_files != actual_files:
                    errors.append(f"{lvl_rel}:{line_no}: example-file-count lint: README claims {stated_files} Rust file(s) for `examples/{crate_name}`, but disk has {actual_files}")
                if not unit_matches and not total_matches and stated_tests is not None and stated_tests != actual_tests:
                    errors.append(f"{lvl_rel}:{line_no}: example-test-count lint: README claims {stated_tests} test(s) for `examples/{crate_name}`, but disk has {actual_tests}")
            for m in unit_matches:
                c_tests, c_docs = int(m.group(1)), int(m.group(2))
                if c_tests != actual_tests:
                    errors.append(f"{lvl_rel}:{line_no}: example-test-count lint: README claims {c_tests} test(s) for `examples/{crate_name}`, but disk has {actual_tests}")
                if c_docs != actual_docs:
                    errors.append(f"{lvl_rel}:{line_no}: example-test-count lint: README claims {c_docs} doctest(s) for `examples/{crate_name}`, but disk has {actual_docs}")
            for m in total_matches:
                c_total = int(m.group(1))
                if c_total != actual_total:
                    errors.append(f"{lvl_rel}:{line_no}: example-test-count lint: README claims {c_total} combined test(s) for `examples/{crate_name}`, but disk has {actual_total} ({actual_tests} + {actual_docs} doctests)")
        if entry.name == "level-04-concurrency-and-tokio" and "level-04-tokio" in members and not checked_l4_tokio_counts:
            actual_tests, actual_docs = cache.setdefault("level-04-tokio", count_example_crate_tests_static(repo_root / "examples" / "level-04-tokio"))
            errors.append(f"{lvl_rel}: example-test-count lint: README must declare exact test counts for `examples/level-04-tokio` (actual: {actual_tests} test(s), {actual_docs} doctest(s), {actual_tests + actual_docs} total)")

