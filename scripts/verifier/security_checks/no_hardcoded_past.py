"""Submodule `no_hardcoded_past` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
from typing import List, Optional

from verifier.core import CodeBlock, extract_fenced_blocks, has_leading_vulnerable_marker
from verifier.rust_audit import audit_ast_checks_via_audit, get_rust_symbol_index
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    is_course_track_dir,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_read_text,
    snapshot_rel_posix,
)

_CONTRAST_MARKERS = (
    "per-route",
    "لكل مسار",
    "anti-pattern",
    "خادع",
    "server-wide",
    "على مستوى الخادم",
)


def _has_deterministic_clock_allow_comment(body: str) -> bool:
    for line in body.splitlines():
        if "//" not in line:
            continue
        comment = line.split("//", 1)[1].lstrip()
        if comment.startswith("deterministic-clock-test"):
            return True
    return False


def _has_per_route_contrast_comment(body: str) -> bool:
    low = body.lower()
    return any(m in low for m in _CONTRAST_MARKERS)


def _has_ident_word(text: str, word: str) -> bool:
    start = 0
    wlen = len(word)
    n = len(text)
    while True:
        idx = text.find(word, start)
        if idx == -1:
            return False
        before_ok = idx == 0 or not (text[idx - 1].isalnum() or text[idx - 1] == "_")
        after_idx = idx + wlen
        after_ok = after_idx >= n or not (text[after_idx].isalnum() or text[after_idx] == "_")
        if before_ok and after_ok:
            return True
        start = idx + 1


def _has_hardcoded_2023_in_markdown(text: str) -> bool:
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "1" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            j = i
            digits: List[str] = []
            while j < n and (text[j].isdigit() or text[j] == "_"):
                if text[j].isdigit():
                    digits.append(text[j])
                j += 1
            if j == n or not (text[j].isalnum() or text[j] == "_"):
                dstr = "".join(digits)
                if len(dstr) in (7, 10) and dstr.startswith("1700000"):
                    return True
            i = j
        else:
            i += 1
    return False


def _has_graphql_fragment(text: str) -> bool:
    tokens = text.split()
    for idx in range(len(tokens) - 3):
        if tokens[idx] == "fragment" and tokens[idx + 2] == "on":
            name = tokens[idx + 1]
            ty = tokens[idx + 3].rstrip("{")
            if name and (name[0].isalpha() or name[0] == "_") and ty and (ty[0].isalpha() or ty[0] == "_"):
                return True
    return False


def _has_server_wide_service_builder(text: str) -> bool:
    for stmt in text.split(";"):
        sb_idx = stmt.find("ServiceBuilder::new(")
        if sb_idx == -1:
            continue
        cl_idx = stmt.find("ConcurrencyLimitLayer", sb_idx)
        if cl_idx == -1:
            continue
        if ".service(" in stmt[cl_idx:]:
            return True
    return False


def verify_no_hardcoded_past_clock_timestamps(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Flag hardcoded 2023/past-clock Unix timestamps (`1_700_000_...` / `1700000...`)
    as current time in `level-*/*.md` auth/token code blocks outside deterministic tests.
    """
    rel_posix = block.rel_posix or snapshot_rel_posix(block.file_path, repo_root)
    rel_parts = rel_posix.split("/")
    rel_name = rel_parts[-1]
    if not rel_parts or not is_course_track_dir(rel_parts[0]) or rel_name == "README.md":
        return

    tokens = block.info_tokens
    if "compile_fail" in tokens or has_leading_vulnerable_marker(block.body):
        return
    if _has_deterministic_clock_allow_comment(block.body):
        return
    if not block.body.strip():
        return

    findings = audit_ast_checks_via_audit(
        block.body, ["hardcoded_past_and_router"], skip_cfg_test=False
    )
    kinds = {str(f.get("kind", "")) for f in findings}
    if "has_test_attr" in kinds:
        return

    is_auth_file = any(
        kw in rel_name.lower() for kw in ("auth", "token", "jwt", "paseto", "oauth", "api-key")
    )
    if not is_auth_file and "has_auth_context" not in kinds:
        return

    ts_finding = next((f for f in findings if f.get("kind") == "hardcoded_2023_timestamp"), None)
    if ts_finding is not None:
        loc = f"{rel_posix}:{block.line_no}"
        errors.append(
            f"{loc}: hardcoded-past-clock lint: hardcoded 2023 Unix timestamp "
            f"`{ts_finding.get('item_name', '')}` found in auth/token lesson block; use "
            "`SystemTime::now()` for runtime clocks (or isolate fixed clocks inside "
            "`#[test]` / `// deterministic-clock-test`)"
        )

    if "has_pagination_context" not in kinds and "unix_epoch_fail_open_zero" in kinds:
        loc = f"{rel_posix}:{block.line_no}"
        errors.append(
            f"{loc}: fail-open-clock-zero lint: `UNIX_EPOCH` clock error falls back to `0` "
            "in auth/token lesson block; propagate the clock error fail-closed "
            "(`.map_err(...)`) instead of silently treating pre-epoch clocks as timestamp `0`"
        )


def verify_concurrency_limit_per_route_guardrail(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Flag multi-route `Router::new().route(...).route(...).layer(...ConcurrencyLimitLayer...)`
    in non-near-miss lesson blocks unless explicitly contrasting per-route vs server-wide behavior.
    """
    rel_posix = block.rel_posix or snapshot_rel_posix(block.file_path, repo_root)
    rel_parts = rel_posix.split("/")
    if not rel_parts or not is_course_track_dir(rel_parts[0]) or rel_parts[-1] == "README.md":
        return

    tokens = block.info_tokens
    if "compile_fail" in tokens or "ignore" in tokens or has_leading_vulnerable_marker(block.body):
        return
    if _has_per_route_contrast_comment(block.body):
        return
    if "ConcurrencyLimitLayer" not in block.body or "Router::new" not in block.body:
        return

    findings = audit_ast_checks_via_audit(
        block.body, ["hardcoded_past_and_router"], skip_cfg_test=False
    )
    if any(f.get("kind") == "per_route_concurrency_limit" for f in findings):
        loc = f"{rel_posix}:{block.line_no}"
        errors.append(
            f"{loc}: concurrency-limit-per-route lint: multi-route `Router::new().route(...).route(...).layer(...ConcurrencyLimitLayer...)` "
            "applies concurrency limits per-route rather than server-wide in Axum; wrap the entire `Router` "
            "externally with `ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(...)).service(router)`"
        )


def verify_rust_file_concurrency_limit_per_route(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Flag multi-route `Router::new().route(...).route(...).layer(...ConcurrencyLimitLayer...)`
    in Rust source files under `examples/`, `exercises/`, and `capstones/`."""
    if file_path.suffix != ".rs":
        return
    rel_posix = rel_posix or snapshot_rel_posix(file_path, repo_root)
    rel_parts = rel_posix.split("/")
    if not rel_parts or rel_parts[0] not in RUST_WORKSPACE_ROOTS:
        return
    if any(part in ("tests", "benches", "drills") for part in rel_parts):
        return
    if "ConcurrencyLimitLayer" not in text or "Router::new" not in text:
        return

    findings = audit_ast_checks_via_audit(text, ["hardcoded_past_and_router"], skip_cfg_test=True)
    hit = next((f for f in findings if f.get("kind") == "per_route_concurrency_limit"), None)
    if hit is not None:
        line_no = int(hit.get("line", 1) or 1)
        errors.append(
            f"{rel_posix}:{line_no}: concurrency-limit-per-route lint: multi-route "
            "`Router::new().route(...).route(...).layer(...ConcurrencyLimitLayer...)` "
            "applies concurrency limits per-route rather than server-wide in Axum; wrap the entire `Router` "
            "externally with `ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(...)).service(router)`"
        )


def verify_level05_pedagogical_security_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify Level 5 lessons maintain their rebuilt pedagogical and security foundations."""
    l5_dir = repo_root / "level-05-web-and-databases"
    if not snapshot_is_dir(l5_dir):
        return

    p51 = l5_dir / "01-web-apis-axum-hyper-reqwest.md"
    if snapshot_is_file(p51):
        text = snapshot_read_text(p51)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(p51, repo_root))
        rust_blocks = [
            b
            for b in extract_fenced_blocks(p51, text)
            if b.info_tokens and b.info_tokens[0] == "rust"
        ]
        has_axum_main = False
        for b in rust_blocks:
            if "axum::" not in b.body:
                continue
            idx = get_rust_symbol_index(b.body)
            if any(fn.name == "main" for fn in idx.functions):
                has_axum_main = True
                break
        if not has_axum_main:
            errors.append(
                f"{rel}: level05-parity lint: must contain a complete `fn main` Axum server block"
            )
        if "reqwest::" not in text:
            errors.append(
                f"{rel}: level05-parity lint: must contain a `reqwest` HTTP client call"
            )

    p51b = l5_dir / "01b-grpc-tonic-and-tower-middleware.md"
    if snapshot_is_file(p51b):
        text = snapshot_read_text(p51b)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(p51b, repo_root))
        if 'syntax = "proto3"' not in text and 'syntax="proto3"' not in text:
            errors.append(
                f'{rel}: level05-parity lint: must contain a `syntax = "proto3"` .proto definition'
            )
        if not ("tower::Layer" in text and _has_ident_word(text, "PrefixLayer")):
            errors.append(
                f"{rel}: level05-parity lint: must teach real `tower::Layer` / `PrefixLayer`"
            )
        if not _has_server_wide_service_builder(text):
            errors.append(
                f"{rel}: level05-parity lint: must include server-wide `ServiceBuilder::new()...ConcurrencyLimitLayer...service(...)` guidance"
            )

    p51c = l5_dir / "01c-graphql-in-rust-and-security.md"
    if snapshot_is_file(p51c):
        text = snapshot_read_text(p51c)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(p51c, repo_root))
        if not _has_graphql_fragment(text):
            errors.append(
                f"{rel}: level05-parity lint: must teach GraphQL `fragment <Name> on <Type>` syntax"
            )
        if "circular fragments" not in text.lower() and "المقاطع الدائرية" not in text:
            errors.append(
                f"{rel}: level05-parity lint: must teach circular GraphQL fragments (`Circular Fragments`)"
            )

    p52 = l5_dir / "02-databases-sqlx-libsql-diesel.md"
    if snapshot_is_file(p52):
        text = snapshot_read_text(p52)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(p52, repo_root))
        if not _has_ident_word(text, "JOIN"):
            errors.append(f"{rel}: level05-parity lint: must teach SQL `JOIN`")
        if "EXPLAIN QUERY PLAN" not in text:
            errors.append(
                f"{rel}: level05-parity lint: must teach `EXPLAIN QUERY PLAN`"
            )
        if not ("Read Committed" in text and _has_ident_word(text, "Serializable")):
            errors.append(
                f"{rel}: level05-parity lint: must teach SQL isolation levels (`Read Committed` and `Serializable`)"
            )

    p53 = l5_dir / "03-auth-oauth2-oidc-jwt-paseto.md"
    if snapshot_is_file(p53):
        text = snapshot_read_text(p53)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(p53, repo_root))
        if "SystemTime::now(" not in text:
            errors.append(
                f"{rel}: level05-parity lint: must use `SystemTime::now()` for live clock verification"
            )
        if _has_hardcoded_2023_in_markdown(text):
            errors.append(
                f"{rel}: level05-parity lint: must have zero hardcoded 2023 (`1_700_000_...`) timestamps"
            )
        has_envelope = any(
            _has_ident_word(text, name) for name in ("TokenEnvelope", "SignedAuthToken", "Envelope")
        )
        if not ("mod sealed" in text and has_envelope and "fn verify" in text):
            errors.append(
                f"{rel}: level05-parity lint: must teach bound full-claim typestate verification (`mod sealed`, `TokenEnvelope`, `fn verify`)"
            )

    p53b = l5_dir / "03b-api-keys-and-modern-access-methods.md"
    if snapshot_is_file(p53b):
        text = snapshot_read_text(p53b)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(p53b, repo_root))
        if "MiniVault" in text and ("contains_key" not in text or "DuplicateKeyId" not in text):
            errors.append(
                f"{rel}: level05-parity lint: `MiniVault::issue` must reject duplicate key IDs "
                "fail-closed via `contains_key` returning `DuplicateKeyId`"
            )
