"""Submodule `examples_readme_inventory` for `verifier.cargo_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import (
    MARKDOWN_TABLE_SEP_RE, _is_fence_close, _parse_fence_open, _parse_workspace_members,
    strip_fenced_blocks_for_links,
)
from verifier.parsers import is_rust_fence_info
from verifier.snapshot import snapshot_read_text

from .catalog_parity import (
    verify_examples_lesson_range_parity, verify_examples_reverse_pub_mod_coverage,
    verify_exercises_catalog_subcrate_parity,
)
from .miri_block import (
    CrateSymbolIndex, _EXAMPLE_README_ROW_CRATE_RE, _LEVEL_PREFIX_RE,
    _NON_CRATE_EXAMPLE_PROSE_SYMBOLS, _iter_local_workspace_path_deps,
)
from .collect_exercise_crate import (
    _extract_candidate_rust_symbols, _get_example_crate_symbols, _symbol_exists_in_crate,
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
    if not manifest_path.is_file() or not readme_path.is_file():
        return

    workspace_members = {
        member.strip().rstrip("/")
        for member in _parse_workspace_members(manifest_path)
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
                crate_m = _EXAMPLE_README_ROW_CRATE_RE.search(cells[0])
                if crate_m is not None:
                    crate_name = crate_m.group(1)
                    if crate_name in seen_crates:
                        errors.append(
                            f"examples/README.md:{line_no}: examples-readme-inventory lint: "
                            f"duplicate table row for crate `{crate_name}` "
                            f"(first listed at line {seen_crates[crate_name]})"
                        )
                    else:
                        seen_crates[crate_name] = line_no
                    readme_crates.add(crate_name)

        for count_re in (
            _EXAMPLES_README_COUNT_HEADING_RE,
            _EXAMPLES_README_COUNT_PROSE_RE,
        ):
            for cm in count_re.finditer(line):
                claimed = int(cm.group(1))
                actual = len(workspace_members)
                if claimed != actual:
                    errors.append(
                        f"examples/README.md:{line_no}: examples-readme-inventory lint: "
                        f"README claims {claimed} example crates, but `examples/Cargo.toml` "
                        f"declares {actual} workspace member(s)"
                    )

    for missing in sorted(workspace_members - readme_crates):
        errors.append(
            f"examples/README.md: examples-readme-inventory lint: workspace member "
            f"`{missing}` from `examples/Cargo.toml` is missing from the inventory table"
        )
    for phantom in sorted(readme_crates - workspace_members):
        line_no = seen_crates.get(phantom, 1)
        errors.append(
            f"examples/README.md:{line_no}: examples-readme-inventory lint: table lists "
            f"phantom crate `{phantom}` which is not a member of `examples/Cargo.toml`"
        )


def verify_examples_readme_symbol_parity(
    repo_root: pathlib.Path,
    errors: List[str],
    example_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Verify backticked crate-local Rust symbols in `examples/README.md` table rows exist
    as non-deprecated public items in the corresponding `examples/<crate>/` workspace member,
    and require `--all-features` in the milestone `cargo test` column when optional non-default
    features exist."""
    readme_path = repo_root / "examples" / "README.md"
    if not readme_path.is_file():
        return

    text = snapshot_read_text(readme_path)
    for line_no, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if not stripped.startswith("|") or MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 3:
            continue
        crate_m = _EXAMPLE_README_ROW_CRATE_RE.search(cells[0])
        if crate_m is None:
            continue
        crate_name = crate_m.group(1)
        crate_dir = repo_root / "examples" / crate_name
        if not crate_dir.is_dir():
            continue
        crate_syms = _get_example_crate_symbols(repo_root, crate_name, example_symbols_cache)
        desc_cell = cells[2]
        for sym in _extract_candidate_rust_symbols(
            desc_cell, extra_non_crate=_NON_CRATE_EXAMPLE_PROSE_SYMBOLS
        ):
            if not _symbol_exists_in_crate(sym, crate_syms, strict_visibility=True):
                errors.append(
                    f"examples/README.md:{line_no}: example-symbol-drift lint: table row "
                    f"references `{sym}` which is missing, private-only, deprecated, or has an "
                    f"invalid enum variant in example crate `{crate_name}`"
                )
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
    if not examples_dir.is_dir():
        return

    level_dirs_by_num: Dict[str, pathlib.Path] = {}
    for entry in sorted(repo_root.iterdir()):
        if not entry.is_dir():
            continue
        m = _LEVEL_PREFIX_RE.match(entry.name)
        if m is not None:
            level_dirs_by_num[m.group(1)] = entry

    level_text_cache: Dict[str, str] = {}
    for crate_dir in sorted(examples_dir.iterdir()):
        if not crate_dir.is_dir():
            continue
        m = _LEVEL_PREFIX_RE.match(crate_dir.name)
        if m is None:
            continue
        level_num = m.group(1)
        level_dir = level_dirs_by_num.get(level_num)
        if level_dir is None:
            continue

        for dep_dir in _iter_local_workspace_path_deps(
            crate_dir, repo_root, include_dev=False
        ):
            shared_name = dep_dir.name
            if _LEVEL_PREFIX_RE.match(shared_name) is not None:
                continue
            if level_num not in level_text_cache:
                level_text_cache[level_num] = "\n".join(
                    snapshot_read_text(md)
                    for md in sorted(level_dir.glob("*.md"))
                    if md.is_file()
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


_AUTHORITY_HANDROLLED_DNS_RE = re.compile(r"\bdomain\.split\s*\(\s*'\.'\s*\)\s*\.all\s*\(")


def verify_authority_primitives_boundaries(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Anti-regression guardrail ensuring Levels 5 & 6 depend on `authority-primitives`
    and never regress to raw-string CORS origin, WebAuthn origin, OAuth issuer, or
    hand-rolled RFC 1035 DNS validation."""
    for crate_name in ("level-05-web-db", "level-06-web-security"):
        cargo_toml = repo_root / "examples" / crate_name / "Cargo.toml"
        if cargo_toml.is_file():
            dep_dirs = _iter_local_workspace_path_deps(
                cargo_toml.parent, repo_root, include_dev=False
            )
            if not any(d.name == "authority-primitives" for d in dep_dirs):
                errors.append(
                    f"examples/{crate_name}/Cargo.toml: authority-primitives-boundary lint: "
                    f"`examples/{crate_name}` must depend on `authority-primitives`"
                )

    l5_grpc_web = repo_root / "examples" / "level-05-web-db" / "src" / "grpc_web.rs"
    if l5_grpc_web.is_file():
        src = snapshot_read_text(l5_grpc_web)
        if "authority_primitives" not in src or "CorsAllowOrigin" not in src:
            errors.append(
                "examples/level-05-web-db/src/grpc_web.rs: authority-primitives-boundary lint: "
                "must validate gRPC-Web CORS origins via `authority_primitives::CorsAllowOrigin`"
            )

    l6_webauthn = (
        repo_root
        / "examples"
        / "level-06-web-security"
        / "src"
        / "modern_auth"
        / "webauthn.rs"
    )
    if l6_webauthn.is_file():
        src = snapshot_read_text(l6_webauthn)
        if "authority_primitives" not in src or "OwnedAuthority" not in src:
            errors.append(
                "examples/level-06-web-security/src/modern_auth/webauthn.rs: "
                "authority-primitives-boundary lint: WebAuthnVerifier must use "
                "`authority_primitives::OwnedAuthority<HttpOrigin>`"
            )
        if _AUTHORITY_RAW_ORIGIN_FIELD_RE.search(src):
            errors.append(
                "examples/level-06-web-security/src/modern_auth/webauthn.rs: "
                "authority-primitives-boundary lint: raw-string `expected_origin: String` "
                "detected; store `OwnedAuthority<HttpOrigin>` instead"
            )

    l6_oauth = (
        repo_root
        / "examples"
        / "level-06-web-security"
        / "src"
        / "modern_auth"
        / "oauth_mixup.rs"
    )
    if l6_oauth.is_file():
        src = snapshot_read_text(l6_oauth)
        if "authority_primitives" not in src or "HttpsIssuer" not in src:
            errors.append(
                "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs: "
                "authority-primitives-boundary lint: OAuthMixUpGuard must validate "
                "issuers via `authority_primitives::HttpsIssuer`"
            )
        if _AUTHORITY_RAW_ISSUER_FIELD_RE.search(src):
            errors.append(
                "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs: "
                "authority-primitives-boundary lint: raw-string `expected_issuer: String` "
                "detected; store `HttpsIssuer` instead"
            )

    l6_email = (
        repo_root / "examples" / "level-06-web-security" / "src" / "auth" / "email.rs"
    )
    if l6_email.is_file():
        src = snapshot_read_text(l6_email)
        if "is_valid_dns_name" not in src or _AUTHORITY_HANDROLLED_DNS_RE.search(src):
            errors.append(
                "examples/level-06-web-security/src/auth/email.rs: "
                "authority-primitives-boundary lint: CanonicalEmail::parse must delegate "
                "RFC 1035 DNS checks to `authority_primitives::is_valid_dns_name`"
            )

    ex05_grpc_web = repo_root / "exercises" / "ex-05-web-db" / "src" / "grpc_web.rs"
    if ex05_grpc_web.is_file():
        src = snapshot_read_text(ex05_grpc_web)
        ex05_grpc_web_tests = ex05_grpc_web.with_name("grpc_web_tests.rs")
        if ex05_grpc_web_tests.is_file():
            src = f"{src}\n{snapshot_read_text(ex05_grpc_web_tests)}"
        if (
            "InvalidAllowOrigin" not in src
            or '"null"' not in src
            or "javascript:alert(1)" not in src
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
    blocks: List[Tuple[int, str]] = []
    in_rust = False
    fence_char = ""
    fence_len = 0
    start_line = 0
    buf: List[str] = []
    for idx, raw_line in enumerate(text.splitlines(), 1):
        if not in_rust:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fc, fl, info = opened
                if is_rust_fence_info(info):
                    in_rust = True
                    fence_char, fence_len = fc, fl
                    start_line = idx
                    buf = []
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                blocks.append((start_line, "\n".join(buf)))
                in_rust = False
                buf = []
            else:
                buf.append(raw_line)
    return blocks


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


_OAUTH_NONCE_RE = re.compile(r"\bnonce\b")


_OAUTH_STATE_NONCE_WALKTHROUGH_MARKERS = ("CSRF", "Login Mixing", "Replay", "مقابل", "vs")


_TRANSPORT_DEEP_DIVE_MARKERS = (
    "CertificateVerify",
    "Strike Registers",
    "KCI Resistance",
    "X25519MLKEM768",
    "OCSP Stapling",
)


_HSM_INTERNALS_MARKERS = (
    "CKA_EXTRACTABLE",
    "CKA_SENSITIVE",
    "PCR Sealing",
    "TPM2_Quote",
    "Signing Oracle",
    "C_GetAttributeValue",
    "C_Initialize",
)


_HSM_CANONICAL_REQUIRED_MARKERS = (
    "CKA_EXTRACTABLE",
    "CKA_SENSITIVE",
    "PCR Sealing",
    "TPM2_Quote",
    "Signing Oracle",
)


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
