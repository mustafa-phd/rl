"""Submodule `canonical_auth_ownership` for `verifier.cargo_checks`."""

from __future__ import annotations

import pathlib
from typing import Dict, List, Optional, Sequence, Tuple
from verifier.core import MARKDOWN_HR_RE, strip_fenced_blocks_for_links
from verifier.rust_audit import has_ast_fn
from verifier.snapshot import snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_read_text, snapshot_rel_posix

from .examples_readme_inventory import (
    _HSM_CANONICAL_REQUIRED_MARKERS, _HSM_INTERNALS_MARKERS, _JWKS_ROTATION_STAGE_RES,
    _JWT_ATTACK_ALG_NONE_RE, _JWT_ATTACK_JKU_X5U_RE, _JWT_ATTACK_KID_RE, _LESSON_CONST_VAL_RE,
    _OAUTH_NONCE_RE, _OAUTH_STATE_NONCE_WALKTHROUGH_MARKERS, _OAUTH_STATE_RE,
    _TOKEN_PRIM_CONST_RE, _TRANSPORT_DEEP_DIVE_MARKERS,
    _extract_rust_block_bodies_with_lines, _has_jwt_vs_paseto_table, _iter_markdown_tables,
)


def _has_jwt_attack_matrix_table(text: str) -> bool:
    for table in _iter_markdown_tables(text):
        if len(table) < 4:
            continue
        header = table[0]
        if any("JWT" in c for c in header) and any("PASETO" in c for c in header):
            continue
        data_rows = [row for row in table[1:] if row]
        has_alg_none = any(
            any(_JWT_ATTACK_ALG_NONE_RE.search(cell) for cell in row)
            for row in data_rows
        )
        has_kid = any(
            any(_JWT_ATTACK_KID_RE.search(cell) for cell in row)
            for row in data_rows
        )
        has_jku_x5u = any(
            any(_JWT_ATTACK_JKU_X5U_RE.search(cell) for cell in row)
            for row in data_rows
        )
        if has_alg_none and has_kid and has_jku_x5u:
            return True
    return False


def _has_duplicated_jwks_rotation_walkthrough(prose: str) -> bool:
    matched_stages = sum(1 for pat in _JWKS_ROTATION_STAGE_RES if pat.search(prose))
    return matched_stages >= 3


def _has_duplicated_oauth_state_nonce_walkthrough(prose: str) -> bool:
    for line in prose.splitlines():
        if _OAUTH_STATE_RE.search(line) and _OAUTH_NONCE_RE.search(line):
            if any(marker in line for marker in _OAUTH_STATE_NONCE_WALKTHROUGH_MARKERS):
                return True
    return False


def _has_transport_comparison_table(text: str) -> bool:
    for table in _iter_markdown_tables(text):
        if len(table) < 4:
            continue
        data_rows = [row for row in table[1:] if row]
        has_tls_row = any(
            any("TLS 1.3" in cell and "QUIC" not in cell for cell in row)
            for row in data_rows
        )
        has_quic_row = any(
            any("QUIC" in cell and "TLS 1.3" not in cell for cell in row)
            for row in data_rows
        )
        has_noise_row = any(
            any("Noise" in cell and "TLS 1.3" not in cell and "QUIC" not in cell for cell in row)
            for row in data_rows
        )
        if has_tls_row and has_quic_row and has_noise_row:
            return True
    return False


def _extract_closing_takeaways_text(text: str) -> str:
    non_fenced = strip_fenced_blocks_for_links(text)
    sources_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        if "**المصادر:**" in raw_line:
            sources_line = line_no
    if sources_line is None:
        return ""
    last_hr_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        if line_no < sources_line and MARKDOWN_HR_RE.match(raw_line.strip()):
            last_hr_line = line_no
    if last_hr_line is None:
        return ""
    return "\n".join(
        raw_line for line_no, raw_line in non_fenced if last_hr_line < line_no < sources_line
    )


def _verify_token_primitives_const_parity(
    repo_root: pathlib.Path,
    lessons: Sequence[Tuple[pathlib.Path, str]],
    errors: List[str],
) -> None:
    """Verify `token-primitives` JWT constant parity across Lessons 5.3, 6.1, and 9.2b."""
    jwt_dir = repo_root / "examples" / "token-primitives" / "src" / "jwt"
    if not snapshot_is_dir(jwt_dir):
        errors.append(
            "examples/token-primitives/src/jwt: auth-ownership lint: missing directory "
            "required for `token-primitives` constant-parity checks"
        )
        return
    expected_consts: Dict[str, int] = {}
    for rs_file in snapshot_glob_files(jwt_dir, "*.rs"):
        jwt_src = snapshot_read_text(rs_file)
        for m in _TOKEN_PRIM_CONST_RE.finditer(jwt_src):
            expected_consts[m.group(1)] = int(m.group(2).replace("_", ""))
    if not expected_consts:
        errors.append(
            "examples/token-primitives/src/jwt: auth-ownership lint: zero constants matched "
            "`_TOKEN_PRIM_CONST_RE` across `examples/token-primitives/src/jwt/*.rs`"
        )
        return
    for path, txt in lessons:
        rel = pathlib.PurePosixPath(snapshot_rel_posix(path, repo_root))
        for line_no, line in enumerate(txt.splitlines(), 1):
            for m in _LESSON_CONST_VAL_RE.finditer(line):
                cname = m.group(1)
                if cname not in expected_consts:
                    continue
                got_val = int(m.group(2).replace("_", ""))
                if got_val != expected_consts[cname]:
                    errors.append(
                        f"{rel}:{line_no}: auth-ownership lint: `{cname} = {m.group(2)}` "
                        f"drifts from examples/token-primitives/src/jwt/ "
                        f"(expected {expected_consts[cname]})"
                    )


def verify_canonical_auth_ownership(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce canonical auth ownership boundaries, standalone anchors/cross-links,
    size budgets, and `token-primitives` constant parity across Lessons 5.3, 6.1, and 9.2b."""
    l53 = repo_root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
    l61 = repo_root / "level-06-web-and-application-security" / "01-authentication-identity-and-ato.md"
    l92b = (
        repo_root
        / "level-09-networking-crypto-and-pqc"
        / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
    )
    if not (snapshot_is_file(l53) and snapshot_is_file(l61) and snapshot_is_file(l92b)):
        return

    t53 = snapshot_read_text(l53)
    t61 = snapshot_read_text(l61)
    t92b = snapshot_read_text(l92b)

    pae_fn_names = ("pae", "encode_pae", "encode_kv_transcript")
    for path, txt in ((l53, t53), (l61, t61)):
        rel = pathlib.PurePosixPath(snapshot_rel_posix(path, repo_root))
        for start_line, body in _extract_rust_block_bodies_with_lines(txt):
            if has_ast_fn(body, names=pae_fn_names):
                errors.append(
                    f"{rel}:{start_line}: auth-ownership lint: runnable PAE framing code "
                    "belongs canonically in Lesson 9.2b; keep only a conceptual anchor and link"
                )
    if not any(has_ast_fn(body, names=pae_fn_names) for _, body in _extract_rust_block_bodies_with_lines(t92b)):
        errors.append(
            f"{pathlib.PurePosixPath(snapshot_rel_posix(l92b, repo_root))}:1: auth-ownership lint: canonical owner Lesson 9.2b "
            "must include the runnable PAE framing implementation"
        )

    for path, txt in ((l53, t53), (l61, t61)):
        if _has_jwt_vs_paseto_table(txt):
            errors.append(
                f"{pathlib.PurePosixPath(snapshot_rel_posix(path, repo_root))}:1: auth-ownership lint: full JWT vs PASETO v4 "
                "comparison table belongs canonically in Lesson 9.2b; keep only a brief selection rule and link"
            )
    if not _has_jwt_vs_paseto_table(t92b):
        errors.append(
            f"{pathlib.PurePosixPath(snapshot_rel_posix(l92b, repo_root))}:1: auth-ownership lint: canonical owner Lesson 9.2b "
            "must contain the JWT vs PASETO v4 comparison table"
        )

    for path, txt in ((l53, t53), (l92b, t92b)):
        if _has_jwt_attack_matrix_table(txt):
            errors.append(
                f"{pathlib.PurePosixPath(snapshot_rel_posix(path, repo_root))}:1: auth-ownership lint: multi-row JWT attack matrix "
                "belongs canonically in Lesson 6.1; keep only a concise wire-security anchor and link"
            )
    if not _has_jwt_attack_matrix_table(t61):
        errors.append(
            f"{pathlib.PurePosixPath(snapshot_rel_posix(l61, repo_root))}:1: auth-ownership lint: canonical owner Lesson 6.1 "
            "must contain the multi-row JWT attack matrix table"
        )

    for path, txt in ((l61, t61), (l92b, t92b)):
        prose = "\n".join(line for _, line in strip_fenced_blocks_for_links(txt))
        if "Cancel-Safety" in prose and any(
            marker in prose for marker in ("send_replace", "refresh_gate", "TimeoutLayer", "Pre-Lookup Gate")
        ):
            errors.append(
                f"{pathlib.PurePosixPath(snapshot_rel_posix(path, repo_root))}:1: auth-ownership lint: 3-layer JWKS "
                "Cancel-Safety + Single-Flight runtime spec belongs canonically in Lesson 5.3"
            )
        if _has_duplicated_jwks_rotation_walkthrough(prose):
            errors.append(
                f"{pathlib.PurePosixPath(snapshot_rel_posix(path, repo_root))}:1: auth-ownership lint: 4-stage JWKS rotation walkthrough "
                "belongs canonically in Lesson 5.3; keep only a brief standalone JWKS anchor and link"
            )
        if _has_duplicated_oauth_state_nonce_walkthrough(prose):
            errors.append(
                f"{pathlib.PurePosixPath(snapshot_rel_posix(path, repo_root))}:1: auth-ownership lint: OAuth2 state/nonce walkthrough "
                "belongs canonically in Lesson 5.3; keep only cryptographic digest checks and link"
            )
    prose53 = "\n".join(line for _, line in strip_fenced_blocks_for_links(t53))
    if "Cancel-Safety" not in prose53 or "Single-Flight" not in prose53:
        errors.append(
            f"{pathlib.PurePosixPath(snapshot_rel_posix(l53, repo_root))}:1: auth-ownership lint: canonical owner Lesson 5.3 "
            "must document the 3-layer JWKS Cancel-Safety + Single-Flight runtime spec"
        )

    if "02b-cryptographic-token-security-jwt-paseto-oauth.md" not in t53 or "PAE" not in prose53:
        errors.append(
            f"{pathlib.PurePosixPath(snapshot_rel_posix(l53, repo_root))}:1: auth-ownership lint: Lesson 5.3 must keep a "
            "standalone PAE conceptual anchor and cross-link to Lesson 9.2b"
        )
    if "01-authentication-identity-and-ato.md" not in t53:
        errors.append(
            f"{pathlib.PurePosixPath(snapshot_rel_posix(l53, repo_root))}:1: auth-ownership lint: Lesson 5.3 must cross-link "
            "to Lesson 6.1 for the canonical JWT/OAuth/ATO attack matrix"
        )
    if "03-auth-oauth2-oidc-jwt-paseto.md" not in t92b or "JWKS" not in t92b:
        errors.append(
            f"{pathlib.PurePosixPath(snapshot_rel_posix(l92b, repo_root))}:1: auth-ownership lint: Lesson 9.2b must keep a "
            "standalone JWKS summary anchor and cross-link to Lesson 5.3"
        )
    if "01-authentication-identity-and-ato.md" not in t92b:
        errors.append(
            f"{pathlib.PurePosixPath(snapshot_rel_posix(l92b, repo_root))}:1: auth-ownership lint: Lesson 9.2b must cross-link "
            "to Lesson 6.1"
        )
    if "03-auth-oauth2-oidc-jwt-paseto.md" not in t61 or "02b-cryptographic-token-security-jwt-paseto-oauth.md" not in t61:
        errors.append(
            f"{pathlib.PurePosixPath(snapshot_rel_posix(l61, repo_root))}:1: auth-ownership lint: Lesson 6.1 must cross-link "
            "to Lessons 5.3 and 9.2b"
        )

    l53_lines = len(t53.splitlines())
    if l53_lines >= 600:
        errors.append(
            f"{pathlib.PurePosixPath(snapshot_rel_posix(l53, repo_root))}:1: auth-ownership lint: Lesson 5.3 has {l53_lines} lines "
            "(must be < 600 lines)"
        )
    l92b_lines = len(t92b.splitlines())
    if l92b_lines >= 550:
        errors.append(
            f"{pathlib.PurePosixPath(snapshot_rel_posix(l92b, repo_root))}:1: auth-ownership lint: Lesson 9.2b has {l92b_lines} lines "
            "(must be < 550 lines)"
        )
    for path, txt in ((l53, t53), (l92b, t92b)):
        rel = pathlib.PurePosixPath(snapshot_rel_posix(path, repo_root))
        for start_line, body in _extract_rust_block_bodies_with_lines(txt):
            n_lines = len(body.splitlines())
            if n_lines > 70:
                errors.append(
                    f"{rel}:{start_line}: auth-ownership lint: Rust block has {n_lines} lines "
                    "(auth lesson budget is <= 70 lines)"
                )

    _verify_token_primitives_const_parity(repo_root, ((l53, t53), (l61, t61), (l92b, t92b)), errors)


def verify_canonical_transport_hsm_ownership(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce canonical ownership of secure transport (TLS 1.3/QUIC/Noise) and
    HSM/TPM/PKCS#11 internals in Lesson 11.3, standalone bridges in Lessons 9.1 and 9.2,
    and Session Pool / fork() caveat in Lesson 11.3 closing takeaways."""
    l91 = repo_root / "level-09-networking-crypto-and-pqc" / "01-binary-protocols-and-zero-copy.md"
    l92 = (
        repo_root
        / "level-09-networking-crypto-and-pqc"
        / "02-classical-crypto-constant-time-and-zeroize.md"
    )
    l113 = (
        repo_root
        / "level-11-reverse-engineering-and-hardening"
        / "03-secure-transport-and-hardware-keys.md"
    )
    if not (snapshot_is_file(l91) and snapshot_is_file(l92) and snapshot_is_file(l113)):
        return

    t91 = snapshot_read_text(l91)
    t92 = snapshot_read_text(l92)
    t113 = snapshot_read_text(l113)
    prose91 = "\n".join(line for _, line in strip_fenced_blocks_for_links(t91))
    prose92 = "\n".join(line for _, line in strip_fenced_blocks_for_links(t92))
    prose113 = "\n".join(line for _, line in strip_fenced_blocks_for_links(t113))

    rel91 = pathlib.PurePosixPath(snapshot_rel_posix(l91, repo_root))
    rel92 = pathlib.PurePosixPath(snapshot_rel_posix(l92, repo_root))
    rel113 = pathlib.PurePosixPath(snapshot_rel_posix(l113, repo_root))

    # 1. Lesson 9.1 must not duplicate transport comparison tables or deep-dive prose,
    # and must keep a standalone transport bridge + cross-link to Lesson 11.3.
    if _has_transport_comparison_table(t91):
        errors.append(
            f"{rel91}:1: transport-hsm-ownership lint: TLS 1.3/QUIC/Noise comparison table "
            "belongs canonically in Lesson 11.3; keep only a concise standalone bridge and link"
        )
    dup_transport = [m for m in _TRANSPORT_DEEP_DIVE_MARKERS if m in prose91]
    if dup_transport:
        errors.append(
            f"{rel91}:1: transport-hsm-ownership lint: duplicated transport deep-dive details "
            f"({', '.join(dup_transport)}) belong canonically in Lesson 11.3"
        )
    if (
        "03-secure-transport-and-hardware-keys.md" not in t91
        or not all(tok in prose91 for tok in ("TLS 1.3", "QUIC", "Noise"))
    ):
        errors.append(
            f"{rel91}:1: transport-hsm-ownership lint: Lesson 9.1 must keep a standalone "
            "TLS 1.3/QUIC/Noise bridge and cross-link to Lesson 11.3"
        )

    # 2. Lesson 9.2 must not duplicate HSM/TPM/PKCS#11 internals, and must keep a standalone
    # opaque-handle bridge + cross-link to Lesson 11.3 + Envelope Encryption.
    dup_hsm = [m for m in _HSM_INTERNALS_MARKERS if m in prose92]
    if dup_hsm:
        errors.append(
            f"{rel92}:1: transport-hsm-ownership lint: duplicated HSM/TPM/PKCS#11 internals "
            f"({', '.join(dup_hsm)}) belong canonically in Lesson 11.3"
        )
    if (
        "03-secure-transport-and-hardware-keys.md" not in t92
        or "HSM" not in prose92
        or "TPM" not in prose92
    ):
        errors.append(
            f"{rel92}:1: transport-hsm-ownership lint: Lesson 9.2 must keep a standalone "
            "HSM/TPM opaque-handle bridge and cross-link to Lesson 11.3"
        )
    if "Wrap-Before-Encrypt" not in t92 or "SealedEnvelope" not in t92:
        errors.append(
            f"{rel92}:1: transport-hsm-ownership lint: Lesson 9.2 must preserve AEAD "
            "Envelope Encryption (Wrap-Before-Encrypt / SealedEnvelope)"
        )

    # 3. Lesson 11.3 is the canonical owner of transport & HSM/TPM/PKCS#11, must cross-link
    # Lessons 9.1 and 9.2, and must pair Arc<Mutex<Session>> with Session Pool + fork() in takeaways.
    if not _has_transport_comparison_table(t113):
        errors.append(
            f"{rel113}:1: transport-hsm-ownership lint: canonical owner Lesson 11.3 "
            "must contain the TLS 1.3/QUIC/Noise comparison table"
        )
    missing_hsm = [m for m in _HSM_CANONICAL_REQUIRED_MARKERS if m not in prose113]
    if missing_hsm:
        errors.append(
            f"{rel113}:1: transport-hsm-ownership lint: canonical owner Lesson 11.3 "
            f"is missing HSM/TPM/PKCS#11 internals ({', '.join(missing_hsm)})"
        )
    if (
        "01-binary-protocols-and-zero-copy.md" not in t113
        or "02-classical-crypto-constant-time-and-zeroize.md" not in t113
    ):
        errors.append(
            f"{rel113}:1: transport-hsm-ownership lint: Lesson 11.3 must cross-link "
            "both Lesson 9.1 and Lesson 9.2"
        )
    takeaways113 = _extract_closing_takeaways_text(t113)
    if "Session Pool" not in takeaways113 or "fork()" not in takeaways113:
        errors.append(
            f"{rel113}:1: transport-hsm-ownership lint: Lesson 11.3 closing takeaways "
            "must explicitly pair Arc<Mutex<Session>> with the production Session Pool and fork() caveat"
        )
