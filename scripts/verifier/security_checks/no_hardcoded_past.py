"""Submodule `no_hardcoded_past` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional
from verifier.core import (CodeBlock, FN_MAIN_RE, MOD_SEALED_RE, extract_fenced_blocks, has_leading_vulnerable_marker)
from verifier.rust_audit import lex_rust2024_via_audit, strip_cfg_test_via_audit, strip_line_comments
from verifier.snapshot import RUST_WORKSPACE_ROOTS, is_course_track_dir, snapshot_is_dir, snapshot_is_file, snapshot_read_text, snapshot_rel_posix

from .shared_primitive_deduplication import (
    _AUTH_TOKEN_CONTEXT_RE, _DETERMINISTIC_CLOCK_ALLOW_RE, _HARDCODED_2023_TIMESTAMP_RE,
    _UNIT_TEST_ATTR_RE,
)


_UNIX_EPOCH_FAIL_OPEN_ZERO_RE = re.compile(
    r"(?:duration_since\s*\([^)]*\bUNIX_EPOCH\b[^)]*\)|\bUNIX_EPOCH\s*\.\s*elapsed\s*\(\s*\))"
    r"\s*\.\s*(?:map_or\s*\(\s*0\b|unwrap_or\s*\(\s*0\b|unwrap_or_default\s*\(\s*\)|"
    r"unwrap_or_else\s*\([^)]*=>\s*(?:Duration::ZERO|0\b))",
    re.S,
)
_PAGINATION_CURSOR_CONTEXT_RE = re.compile(
    r"\b(?:next_cursor|page_cursor|pagination|decode_cursor|encode_cursor)\b",
    re.I,
)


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
    if _DETERMINISTIC_CLOCK_ALLOW_RE.search(block.body):
        return

    code_no_comments = strip_line_comments(block.body)
    if not code_no_comments.strip():
        return
    if _UNIT_TEST_ATTR_RE.search(code_no_comments) or "#[cfg(test)]" in code_no_comments:
        return

    is_auth_file = any(
        kw in rel_name.lower() for kw in ("auth", "token", "jwt", "paseto", "oauth", "api-key")
    )
    if not is_auth_file and not _AUTH_TOKEN_CONTEXT_RE.search(code_no_comments):
        return

    match = _HARDCODED_2023_TIMESTAMP_RE.search(code_no_comments)
    if match is not None:
        loc = f"{rel_posix}:{block.line_no}"
        errors.append(
            f"{loc}: hardcoded-past-clock lint: hardcoded 2023 Unix timestamp "
            f"`{match.group(0)}` found in auth/token lesson block; use "
            "`SystemTime::now()` for runtime clocks (or isolate fixed clocks inside "
            "`#[test]` / `// deterministic-clock-test`)"
        )

    if not _PAGINATION_CURSOR_CONTEXT_RE.search(code_no_comments):
        epoch_match = _UNIX_EPOCH_FAIL_OPEN_ZERO_RE.search(code_no_comments)
        if epoch_match is not None:
            loc = f"{rel_posix}:{block.line_no}"
            errors.append(
                f"{loc}: fail-open-clock-zero lint: `UNIX_EPOCH` clock error falls back to `0` "
                "in auth/token lesson block; propagate the clock error fail-closed "
                "(`.map_err(...)`) instead of silently treating pre-epoch clocks as timestamp `0`"
            )


_CONCURRENCY_LIMIT_LAYER_RE = re.compile(r"\bConcurrencyLimitLayer\b")


_ROUTER_NEW_RE = re.compile(r"\bRouter::new\s*\(")


_ROUTER_ROUTE_CALL_RE = re.compile(r"\.\s*route\s*\(")


_ROUTER_LAYER_CONCURRENCY_RE = re.compile(
    r"\.\s*layer\s*\([^;]*\bConcurrencyLimitLayer\b", re.S
)


_SERVER_WIDE_SERVICE_BUILDER_RE = re.compile(
    r"\bServiceBuilder::new\s*\([^;]*\bConcurrencyLimitLayer\b[^;]*\.\s*service\s*\(",
    re.S,
)


_PER_ROUTE_CONTRAST_COMMENT_RE = re.compile(
    r"(?:per-route|لكل\s+مسار|anti-pattern|خادع|server-wide|على\s+مستوى\s+الخادم)",
    re.I,
)


_SERVICE_BUILDER_NEW_RE = re.compile(r"\bServiceBuilder::new\s*\(")


def _find_per_route_concurrency_limit_offset(masked_code: str) -> Optional[int]:
    """Return char offset of a per-route `.layer(...ConcurrencyLimitLayer...)` on a multi-route `Router::new()` chain."""
    if not _CONCURRENCY_LIMIT_LAYER_RE.search(masked_code):
        return None
    offset = 0
    for stmt in masked_code.split(";"):
        stmt_len = len(stmt) + 1
        if _CONCURRENCY_LIMIT_LAYER_RE.search(stmt) and _ROUTER_NEW_RE.search(stmt):
            for router_match in _ROUTER_NEW_RE.finditer(stmt):
                seg_start = router_match.start()
                seg_end = len(stmt)
                depth = 0
                for idx in range(seg_start, len(stmt)):
                    ch = stmt[idx]
                    if ch == "{":
                        depth += 1
                    elif ch == "}":
                        if depth == 0:
                            seg_end = idx
                            break
                        depth -= 1
                sb_match = _SERVICE_BUILDER_NEW_RE.search(stmt, seg_start, seg_end)
                if sb_match is not None:
                    seg_end = sb_match.start()
                segment = stmt[seg_start:seg_end]
                if len(_ROUTER_ROUTE_CALL_RE.findall(segment)) < 2:
                    continue
                layer_match = _ROUTER_LAYER_CONCURRENCY_RE.search(segment)
                if layer_match is not None:
                    return offset + seg_start + layer_match.start()
        offset += stmt_len
    return None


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
    if _PER_ROUTE_CONTRAST_COMMENT_RE.search(block.body):
        return
    if "ConcurrencyLimitLayer" not in block.body or "Router::new" not in block.body:
        return

    masked_code = lex_rust2024_via_audit(block.body).masked_code
    if _find_per_route_concurrency_limit_offset(masked_code) is not None:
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

    prod_text = strip_cfg_test_via_audit(text)
    masked_code = lex_rust2024_via_audit(prod_text).masked_code
    hit_offset = _find_per_route_concurrency_limit_offset(masked_code)
    if hit_offset is not None:
        line_no = masked_code.count("\n", 0, hit_offset) + 1
        errors.append(
            f"{rel_posix}:{line_no}: concurrency-limit-per-route lint: multi-route "
            "`Router::new().route(...).route(...).layer(...ConcurrencyLimitLayer...)` "
            "applies concurrency limits per-route rather than server-wide in Axum; wrap the entire `Router` "
            "externally with `ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(...)).service(router)`"
        )


_L05_FN_MAIN_RE = FN_MAIN_RE


_L05_AXUM_RE = re.compile(r"\baxum::")


_L05_REQWEST_RE = re.compile(r"\breqwest::")


_L05_PROTO3_RE = re.compile(r'syntax\s*=\s*"proto3"')


_L05_TOWER_LAYER_RE = re.compile(r"\btower::Layer\b")


_L05_PREFIX_LAYER_RE = re.compile(r"\bPrefixLayer\b")


_L05_GRAPHQL_FRAGMENT_RE = re.compile(r"\bfragment\s+[A-Za-z_]\w*\s+on\s+[A-Za-z_]\w*")


_L05_GRAPHQL_CIRCULAR_RE = re.compile(r"(?:Circular\s+Fragments|المقاطع\s+الدائرية)", re.I)


_L05_SQL_JOIN_RE = re.compile(r"\bJOIN\b")


_L05_EXPLAIN_QUERY_PLAN_RE = re.compile(r"\bEXPLAIN\s+QUERY\s+PLAN\b")


_L05_READ_COMMITTED_RE = re.compile(r"\bRead\s+Committed\b")


_L05_SERIALIZABLE_RE = re.compile(r"\bSerializable\b")


_L05_SYSTEM_TIME_NOW_RE = re.compile(r"\bSystemTime::now\s*\(")




_L05_TYPESTATE_ENVELOPE_RE = re.compile(r"\b(?:TokenEnvelope|SignedAuthToken|Envelope)\b")


_L05_TYPESTATE_VERIFY_RE = re.compile(r"\bfn\s+verify\b")


def verify_level05_pedagogical_security_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify Level 5 lessons maintain their rebuilt pedagogical and security foundations."""
    l5_dir = repo_root / "level-05-web-and-databases"
    if not snapshot_is_dir(l5_dir):
        return

    # 5.1: complete fn main Axum server AND reqwest HTTP client call
    p51 = l5_dir / "01-web-apis-axum-hyper-reqwest.md"
    if snapshot_is_file(p51):
        text = snapshot_read_text(p51)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(p51, repo_root))
        rust_blocks = [
            b
            for b in extract_fenced_blocks(p51, text)
            if b.info_tokens and b.info_tokens[0] == "rust"
        ]
        has_axum_main = any(
            _L05_FN_MAIN_RE.search(b.body) and _L05_AXUM_RE.search(b.body)
            for b in rust_blocks
        )
        if not has_axum_main:
            errors.append(
                f"{rel}: level05-parity lint: must contain a complete `fn main` Axum server block"
            )
        if not _L05_REQWEST_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must contain a `reqwest` HTTP client call"
            )

    # 5.1b: proto3 definition, real tower::Layer / PrefixLayer, and server-wide ConcurrencyLimitLayer
    p51b = l5_dir / "01b-grpc-tonic-and-tower-middleware.md"
    if snapshot_is_file(p51b):
        text = snapshot_read_text(p51b)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(p51b, repo_root))
        if not _L05_PROTO3_RE.search(text):
            errors.append(
                f'{rel}: level05-parity lint: must contain a `syntax = "proto3"` .proto definition'
            )
        if not (_L05_TOWER_LAYER_RE.search(text) and _L05_PREFIX_LAYER_RE.search(text)):
            errors.append(
                f"{rel}: level05-parity lint: must teach real `tower::Layer` / `PrefixLayer`"
            )
        if not _SERVER_WIDE_SERVICE_BUILDER_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must include server-wide `ServiceBuilder::new()...ConcurrencyLimitLayer...service(...)` guidance"
            )

    # 5.1c: GraphQL fragment syntax including circular fragments
    p51c = l5_dir / "01c-graphql-in-rust-and-security.md"
    if snapshot_is_file(p51c):
        text = snapshot_read_text(p51c)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(p51c, repo_root))
        if not _L05_GRAPHQL_FRAGMENT_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must teach GraphQL `fragment <Name> on <Type>` syntax"
            )
        if not _L05_GRAPHQL_CIRCULAR_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must teach circular GraphQL fragments (`Circular Fragments`)"
            )

    # 5.2: JOIN, EXPLAIN QUERY PLAN, and SQL isolation levels (Read Committed, Serializable)
    p52 = l5_dir / "02-databases-sqlx-libsql-diesel.md"
    if snapshot_is_file(p52):
        text = snapshot_read_text(p52)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(p52, repo_root))
        if not _L05_SQL_JOIN_RE.search(text):
            errors.append(f"{rel}: level05-parity lint: must teach SQL `JOIN`")
        if not _L05_EXPLAIN_QUERY_PLAN_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must teach `EXPLAIN QUERY PLAN`"
            )
        if not (_L05_READ_COMMITTED_RE.search(text) and _L05_SERIALIZABLE_RE.search(text)):
            errors.append(
                f"{rel}: level05-parity lint: must teach SQL isolation levels (`Read Committed` and `Serializable`)"
            )

    # 5.3: SystemTime::now() (zero hardcoded 2023 clock) and bound full-claim typestate verification
    p53 = l5_dir / "03-auth-oauth2-oidc-jwt-paseto.md"
    if snapshot_is_file(p53):
        text = snapshot_read_text(p53)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(p53, repo_root))
        if not _L05_SYSTEM_TIME_NOW_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must use `SystemTime::now()` for live clock verification"
            )
        if _HARDCODED_2023_TIMESTAMP_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must have zero hardcoded 2023 (`1_700_000_...`) timestamps"
            )
        if not (
            MOD_SEALED_RE.search(text)
            and _L05_TYPESTATE_ENVELOPE_RE.search(text)
            and _L05_TYPESTATE_VERIFY_RE.search(text)
        ):
            errors.append(
                f"{rel}: level05-parity lint: must teach bound full-claim typestate verification (`mod sealed`, `TokenEnvelope`, `fn verify`)"
            )

    # 5.3b: MiniVault::issue must reject duplicate key IDs fail-closed (`contains_key` + `DuplicateKeyId`)
    p53b = l5_dir / "03b-api-keys-and-modern-access-methods.md"
    if snapshot_is_file(p53b):
        text = snapshot_read_text(p53b)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(p53b, repo_root))
        if "MiniVault" in text and (
            "contains_key" not in text or "DuplicateKeyId" not in text
        ):
            errors.append(
                f"{rel}: level05-parity lint: `MiniVault::issue` must reject duplicate key IDs "
                "fail-closed via `contains_key` returning `DuplicateKeyId`"
            )


_BFT_HARDCODED_SAFETY_FIELD_RE = re.compile(r"\bsafety_preserved\s*:\s*true\b")


_BFT_HARDCODED_SAFETY_LET_RE = re.compile(
    r"\blet\s+safety_preserved(?:\s*:\s*bool)?\s*=\s*true\s*;"
)
