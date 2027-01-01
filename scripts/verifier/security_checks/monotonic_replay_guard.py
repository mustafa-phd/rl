"""Anti-regression guard enforcing `MonotonicWatermark` and `MonotonicReplayStore` usage."""

from __future__ import annotations

import pathlib
import re
from typing import List, Tuple

from verifier.core import skip_balanced_delims
from verifier.rust_audit import (
    extract_fn_body,
    get_rust_symbol_index,
    lex_rust2024_via_audit,
    strip_cfg_test_via_audit,
)
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_read_text
from .horizon_prune_guard import verify_horizon_guarded_pruning_and_mqtt_ack_commits

_TTL_STORE_CLOCK_REL = "examples/ttl-store/src/clock.rs"
_TTL_STORE_REPLAY_REL = "examples/ttl-store/src/replay.rs"
_TTL_STORE_LIB_REL = "examples/ttl-store/src/lib.rs"
_LEVEL05_API_KEYS_REL = "examples/level-05-web-db/src/api_keys.rs"
_LEVEL05_REVOCATION_REL = "examples/level-05-web-db/src/auth/revocation.rs"
_LEVEL05_SESSIONS_REL = "examples/level-05-web-db/src/sessions.rs"
_SESSION_REGISTRY_REL = "examples/session-primitives/src/registry.rs"
_SESSION_COOKIE_REL = "examples/session-primitives/src/cookie.rs"

# Allowlist / active-TTL / replay-protection consumers MUST clamp clocks upward via
# MonotonicWatermark or MonotonicReplayStore (denylists are checked separately).
_REQUIRED_MONOTONIC_CONSUMERS: Tuple[Tuple[str, str], ...] = (
    ("examples/level-05-web-db/src/sessions.rs", "BlindedSessionRegistry"),
    ("examples/session-primitives/src/registry.rs", "MonotonicKeyedTtlStore"),
    ("examples/level-05-web-db/src/api_keys.rs", "AtomicMonotonicWatermark"),
    ("examples/level-06-web-security/src/protocol/webhook.rs", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/transport/quic.rs", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/zero_trust_security.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/zero_trust_security/gateway.rs", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/rpc_mqtt.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link/nat.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/http_edge/h2_reset.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/cloud_primitives.rs", "MonotonicWatermark"),
    ("examples/idempotency-primitives/src/lib.rs", "MonotonicWatermark"),
    ("exercises/ex-20-network-edge/src/transport.rs", "MonotonicReplayStore"),
)

_REQUIRED_MONOTONIC_STRUCTS: Tuple[Tuple[str, str, str], ...] = (
    ("examples/session-primitives/src/registry.rs", "BlindedSessionRegistry", "MonotonicKeyedTtlStore"),
    ("examples/level-05-web-db/src/api_keys.rs", "ApiKeyStore", "AtomicMonotonicWatermark"),
    ("examples/ttl-store/src/keyed/store.rs", "MonotonicKeyedTtlStore", "AtomicMonotonicWatermark"),
    ("examples/level-06-web-security/src/protocol/webhook.rs", "WebhookNonceState", "MonotonicReplayStore"),
    ("examples/idempotency-primitives/src/lib.rs", "IdempotencyTables", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/transport/quic.rs", "QuicConnection", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/transport/quic.rs", "QuicConnection", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs", "EdgeCache", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/zero_trust_security.rs", "StatefulFirewall", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/zero_trust_security/gateway.rs", "ZeroTrustVerifier", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/rpc_mqtt.rs", "MqttQosTracker", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link.rs", "NeighborCache", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link.rs", "DhcpLeaseTable", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link/nat.rs", "NatTable", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/http_edge/h2_reset.rs", "Http2ResetGuard", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/cloud_primitives.rs", "EdgeQueue", "MonotonicWatermark"),
)


def _sanitize_production_rust(text: str) -> str:
    """Strip `#[cfg(test)]` items, comments, and literals from Rust source."""
    return lex_rust2024_via_audit(strip_cfg_test_via_audit(text)).masked_code


def _extract_brace_block_from(text: str, start_idx: int) -> str | None:
    """Return the `{ ... }` body starting at or after `start_idx`, or None if absent."""
    brace_open = text.find("{", start_idx)
    if brace_open == -1:
        return None
    end_after = skip_balanced_delims(text, brace_open, "{", "}")
    if end_after is None:
        return None
    return text[brace_open:end_after]


def _extract_fn_body_by_name(raw: str, prod_code: str, fn_name: str) -> str | None:
    """Extract the `{ ... }` body of `fn_name` using `ex-guard-audit` function spans."""
    body = extract_fn_body(prod_code, fn_name, already_masked=True)
    if body is not None:
        return body
    sym_idx = get_rust_symbol_index(raw)
    if sym_idx.parse_ok:
        lines = prod_code.splitlines(keepends=True)
        for fn in sym_idx.functions:
            if not fn.in_cfg_test and fn.name == fn_name and fn.has_body:
                start_i = max(0, fn.start_line - 1)
                end_i = min(len(lines), fn.end_line)
                fn_slice = "".join(lines[start_i:end_i])
                return _extract_brace_block_from(fn_slice, 0)
    return None


_PHANTOM_DATA_START_RE = re.compile(r"\b(?:(?:core|std)::marker::)?PhantomData(?:\s*::)?\s*<")
_READONLY_WM_EXEMPT_METHODS = frozenset(
    {"watermark", "effective_now", "lookup", "active_lease", "translate_inbound", "leased_message"}
)


def _strip_phantom_data(text: str) -> str:
    """Replace `PhantomData<...>` / `PhantomData::<...>` type expressions with spaces."""
    cur = text
    while (m := _PHANTOM_DATA_START_RE.search(cur)) is not None:
        end_after = skip_balanced_delims(cur, m.end() - 1, "<", ">")
        if end_after is None:
            return cur
        cur = cur[: m.start()] + (" " * (end_after - m.start())) + cur[end_after:]
    return cur


def _file_uses_required_type(raw: str, prod_code: str, required_type: str) -> bool:
    """Return True if `required_type` is actually used in production code (not just in `use` imports or `PhantomData`)."""
    ident_re = re.compile(rf"\b{re.escape(required_type)}\b")
    sym_idx = get_rust_symbol_index(raw)
    if sym_idx.parse_ok:
        if any(not st.in_cfg_test and any(ident_re.search(_strip_phantom_data(f.ty)) for f in st.fields) for st in sym_idx.structs):
            return True
        if any(
            not fn.in_cfg_test and (
                any(ident_re.search(_strip_phantom_data(pt)) for pt in fn.param_types)
                or (fn.return_type and ident_re.search(_strip_phantom_data(fn.return_type)))
            )
            for fn in sym_idx.functions
        ):
            return True
        if any(
            not imp.in_cfg_test and (
                ident_re.search(_strip_phantom_data(imp.self_ty))
                or (imp.trait_name is not None and ident_re.search(_strip_phantom_data(imp.trait_name)))
            )
            for imp in sym_idx.impls
        ):
            return True
        if any(
            not cst.in_cfg_test and (
                ident_re.search(_strip_phantom_data(cst.ty)) or ident_re.search(_strip_phantom_data(cst.expr))
            )
            for cst in sym_idx.consts
        ):
            return True
        use_lines = {ln for u in sym_idx.uses for ln in range(u.start_line, u.end_line + 1)}
        non_use_code = "\n".join(line for idx, line in enumerate(prod_code.splitlines(), 1) if idx not in use_lines)
        return bool(ident_re.search(_strip_phantom_data(non_use_code)))
    non_use_code = re.sub(r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?use\b[^;]*;", "", prod_code, flags=re.MULTILINE)
    return bool(ident_re.search(_strip_phantom_data(non_use_code)))


def _verify_atomic_self_verification_watermark_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject security stores that check `&self` verification against non-atomic watermarks
    or fail to advance `ApiKeyStore::clock_watermark` in `verify` / `rotate_with_grace`."""
    full_workspace = snapshot_is_file(repo_root / "examples" / "Cargo.toml") or snapshot_is_file(
        repo_root / _TTL_STORE_LIB_REL
    )
    l5_crate_dir = repo_root / "examples" / "level-05-web-db"

    for rel_path, _ in _REQUIRED_MONOTONIC_CONSUMERS:
        target = repo_root / rel_path
        if not snapshot_is_file(target):
            continue
        code = _sanitize_production_rust(snapshot_read_text(target))
        self_methods = list(
            re.finditer(
                r"\bfn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(\s*&\s*(?:'[A-Za-z_]\w*\s+)?self\b", code
            )
        )
        if not self_methods:
            continue
        has_non_atomic_wm = bool(re.search(r":\s*(?:[A-Za-z_]\w*::)*MonotonicWatermark\b", code))
        wm_fields = {
            re.escape(f)
            for f in re.findall(
                r"\b([A-Za-z_]\w*)\s*:\s*(?:[A-Za-z_]\w*::)*(?:Atomic)?MonotonicWatermark\b", code
            )
        }
        readonly_wm_re = re.compile(
            rf"\b(?:{'|'.join(sorted(wm_fields | {'watermark', r'clock\w*'}))})\s*\.\s*(?:current|effective_now)\s*\("
        )
        reported_non_atomic = False
        for match in self_methods:
            fn_name = match.group(1)
            if fn_name in _READONLY_WM_EXEMPT_METHODS:
                continue
            body = _extract_brace_block_from(code, match.end())
            touches_readonly = body is not None and bool(readonly_wm_re.search(body)) and not re.search(
                r"\.\s*observe(?:_time)?\s*\(", body
            )
            if has_non_atomic_wm and not reported_non_atomic and (fn_name.startswith("verify") or touches_readonly):
                reported_non_atomic = True
                errors.append(
                    f"{rel_path}:1: monotonic-replay-guard lint: security store with `&self` "
                    "verification path must use `AtomicMonotonicWatermark` instead of non-atomic "
                    "`MonotonicWatermark` so read-only verification advances the watermark"
                )
            if touches_readonly:
                errors.append(
                    f"{rel_path}:1: monotonic-replay-guard lint: `&self` verification method "
                    "must advance `AtomicMonotonicWatermark` via `.observe(...)` instead of "
                    "read-only `.current()` / `.effective_now(...)`"
                )

    api_keys_path = repo_root / _LEVEL05_API_KEYS_REL
    if not snapshot_is_file(api_keys_path):
        if full_workspace or snapshot_is_file(l5_crate_dir / "Cargo.toml"):
            errors.append(
                f"{_LEVEL05_API_KEYS_REL}:1: monotonic-replay-guard lint: "
                "required API key store file is missing or renamed"
            )
        return

    api_keys_raw = snapshot_read_text(api_keys_path)
    api_keys_code = _sanitize_production_rust(api_keys_raw)

    verify_body = _extract_fn_body_by_name(api_keys_raw, api_keys_code, "verify")
    if verify_body is not None and (
        "clock_watermark.observe(" not in verify_body or ".current(" in verify_body
    ):
        errors.append(
            f"{_LEVEL05_API_KEYS_REL}:1: monotonic-replay-guard lint: `ApiKeyStore::verify` "
            "must advance `self.clock_watermark.observe(now_unix)` rather than reading `.current()`"
        )

    rotate_body = _extract_fn_body_by_name(api_keys_raw, api_keys_code, "rotate_with_grace")
    if rotate_body is not None:
        insert_body = _extract_fn_body_by_name(api_keys_raw, api_keys_code, "insert_new_key")
        if not _rotate_with_grace_has_guarded_watermark(rotate_body, insert_body):
            errors.append(
                f"{_LEVEL05_API_KEYS_REL}:1: monotonic-replay-guard lint: "
                "`ApiKeyStore::rotate_with_grace` must stage `clock_watermark.stage(...)` "
                "(or `clock_watermark.effective_now(...)`), validate `checked_add(...)` "
                "before committing or calling `clock_watermark.observe(...)`, and never read `.current()`"
            )


def _rotate_with_grace_has_guarded_watermark(rotate_body: str, insert_body: str | None) -> bool:
    if ".current(" in rotate_body:
        return False
    chk_pos = rotate_body.find("checked_add(")
    if chk_pos == -1:
        return False
    obs_pos = rotate_body.find("clock_watermark.observe(")
    eff_direct = rotate_body.find("clock_watermark.effective_now(")
    if eff_direct != -1 and obs_pos != -1 and eff_direct < chk_pos < obs_pos:
        return True
    stage_pos = rotate_body.find("clock_watermark.stage(")
    eff_staged = rotate_body.find(".effective_now(", stage_pos) if stage_pos != -1 else -1
    if stage_pos == -1 or not (stage_pos < eff_staged < chk_pos) or (obs_pos != -1 and obs_pos < chk_pos):
        return False
    if rotate_body.find(".commit(", chk_pos) > chk_pos:
        return True
    insert_commits = (
        insert_body is not None
        and ".current(" not in insert_body
        and "clock_watermark.stage(" in insert_body
        and ".commit(" in insert_body
    )
    return rotate_body.find("insert_new_key(", chk_pos) > chk_pos and insert_commits


def _extract_struct_body(text: str, struct_name: str) -> str | None:
    """Return the `{ ... }` or tuple `( ... )` field body of `[pub[(...)]] struct <struct_name>`, or None for unit/absent structs."""
    match = re.search(rf"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+{re.escape(struct_name)}\b", text)
    if match is None:
        return None
    n = len(text)
    angle_depth = paren_depth = bracket_depth = 0
    tuple_body: str | None = None
    idx = match.end()
    while idx < n:
        ch = text[idx]
        if ch == "<" and paren_depth == 0 and bracket_depth == 0:
            angle_depth += 1
        elif ch == ">" and paren_depth == 0 and bracket_depth == 0 and angle_depth > 0 and (idx == 0 or text[idx - 1] != "-"):
            angle_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif ch == "(":
            if angle_depth == 0 and paren_depth == 0 and bracket_depth == 0 and tuple_body is None:
                end_after = skip_balanced_delims(text, idx, "(", ")")
                if end_after is None:
                    return None
                tuple_body = text[idx:end_after]
                idx = end_after
                continue
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == ";" and angle_depth == 0 and paren_depth == 0 and bracket_depth == 0:
            return tuple_body
        elif ch == "{" and angle_depth == 0 and paren_depth == 0 and bracket_depth == 0:
            end_after = skip_balanced_delims(text, idx, "{", "}")
            return text[idx:end_after] if end_after is not None else None
        idx += 1
    return None


def _struct_embeds_field_type(raw: str, prod_code: str, struct_name: str, required_field_type: str) -> bool:
    """Return True if `struct_name` declares a real (non-`PhantomData`) field of `required_field_type`."""
    ident_re = re.compile(rf"\b{re.escape(required_field_type)}\b")
    sym_idx = get_rust_symbol_index(raw)
    if sym_idx.parse_ok:
        for st in sym_idx.structs:
            if not st.in_cfg_test and st.name == struct_name:
                if any(ident_re.search(_strip_phantom_data(f.ty)) for f in st.fields):
                    return True
        return False
    body = _extract_struct_body(prod_code, struct_name)
    return body is not None and bool(ident_re.search(_strip_phantom_data(body)))


def verify_revocation_tombstone_and_denylist_clock_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Anti-regression guard for Level 5 fail-closed revocation invariants."""
    full_workspace = snapshot_is_file(repo_root / "examples" / "Cargo.toml") or snapshot_is_file(repo_root / _TTL_STORE_LIB_REL)
    l5_crate_dir = repo_root / "examples" / "level-05-web-db"

    # 1) ApiKeyStore::revoke tombstone detachment guard.
    api_keys_path = repo_root / _LEVEL05_API_KEYS_REL
    if snapshot_is_file(api_keys_path):
        api_keys_raw = snapshot_read_text(api_keys_path)
        api_keys_code = _sanitize_production_rust(api_keys_raw)
        revoke_body = _extract_fn_body_by_name(api_keys_raw, api_keys_code, "revoke")
        if (
            revoke_body is None
            or "occupied_entry(" not in revoke_body
            or "ApiKeyStatus::Revoked" not in revoke_body
            or "update_expiry(None)" not in revoke_body
        ):
            errors.append(
                f"{_LEVEL05_API_KEYS_REL}:1: revocation-tombstone-guard lint: "
                "`ApiKeyStore::revoke` must acquire the record via `occupied_entry(...)`, set "
                "`ApiKeyStatus::Revoked`, and call `update_expiry(None)` so revoked keys remain "
                "permanent tombstones that `prune_expired` never evicts"
            )
    elif full_workspace or snapshot_is_file(l5_crate_dir / "Cargo.toml"):
        errors.append(
            f"{_LEVEL05_API_KEYS_REL}:1: revocation-tombstone-guard lint: "
            "required API key store file is missing or renamed"
        )

    # 2) RevocationList denylist non-clamping clock guard.
    revocation_path = repo_root / _LEVEL05_REVOCATION_REL
    if not snapshot_is_file(revocation_path):
        if full_workspace or snapshot_is_dir(l5_crate_dir):
            errors.append(
                f"{_LEVEL05_REVOCATION_REL}:1: revocation-denylist-clock-guard lint: "
                "required JWT revocation denylist file is missing or renamed"
            )
        return

    rev_raw = snapshot_read_text(revocation_path)
    rev_code = _sanitize_production_rust(rev_raw)
    if (
        "MonotonicWatermark" in rev_code
        or "observe_now(" in rev_code
        or "effective_now(" in rev_code
    ):
        errors.append(
            f"{_LEVEL05_REVOCATION_REL}:1: revocation-denylist-clock-guard lint: "
            "`RevocationList` is a denylist and must NOT clamp wall-clock timestamps upward "
            "with `MonotonicWatermark`/`observe_now`/`effective_now` (upward clamping causes "
            "fail-open revocation bypasses on clock rollback)"
        )

    is_revoked_body = _extract_fn_body_by_name(rev_raw, rev_code, "is_revoked_at")
    if (
        is_revoked_body is None
        or "get_live(" not in is_revoked_body
        or "now_unix" not in is_revoked_body
    ):
        errors.append(
            f"{_LEVEL05_REVOCATION_REL}:1: revocation-denylist-clock-guard lint: "
            "`RevocationList::is_revoked_at` must evaluate denylist liveness via `get_live` "
            "against unclamped `now_unix`"
        )


def verify_level05_session_watermark_and_cookie_prefix_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Anti-regression guard for Level 5 session verification and RFC 6265bis cookie prefixes."""
    full_workspace = snapshot_is_file(repo_root / "examples" / "Cargo.toml") or snapshot_is_file(repo_root / _TTL_STORE_LIB_REL)

    # 1) Lookup-before-watermark guard in BlindedSessionRegistry::verify_status_blinded.
    registry_path = repo_root / _SESSION_REGISTRY_REL
    if snapshot_is_file(registry_path):
        reg_raw = snapshot_read_text(registry_path)
        reg_code = _sanitize_production_rust(reg_raw)
        verify_body = _extract_fn_body_by_name(reg_raw, reg_code, "verify_status_blinded")
        if verify_body is None:
            errors.append(
                f"{_SESSION_REGISTRY_REL}:1: session-watermark-lookup-guard lint: "
                "`BlindedSessionRegistry::verify_status_blinded` is missing"
            )
        else:
            get_pos = verify_body.find(".get(")
            observe_pos = verify_body.find(".observe_time(")
            effective_pos = verify_body.find(".effective_now(")
            pre_lookup = (observe_pos != -1 and observe_pos < get_pos) or (
                effective_pos != -1 and effective_pos < get_pos
            )
            post_lookup = (
                get_pos != -1
                and (effective_pos > get_pos or observe_pos > get_pos)
                and ".current(" not in verify_body
                and ".watermark(" not in verify_body
            )
            if pre_lookup or not post_lookup:
                errors.append(
                    f"{_SESSION_REGISTRY_REL}:1: session-watermark-lookup-guard lint: "
                    "`BlindedSessionRegistry::verify_status_blinded` must call "
                    "`self.store.get(key)` BEFORE evaluating monotonic time via "
                    "`self.store.effective_now(now_unix)` (or post-lookup `.observe_time(...)`) "
                    "so unknown tokens cannot poison the monotonic watermark"
                )
    elif full_workspace:
        errors.append(
            f"{_SESSION_REGISTRY_REL}:1: session-watermark-lookup-guard lint: "
            "required session registry file is missing or renamed"
        )

    # 2) Shared RFC 6265bis ASCII case-insensitive __Host- / __Secure- guard in cookie.rs.
    cookie_path = repo_root / _SESSION_COOKIE_REL
    if snapshot_is_file(cookie_path):
        cookie_raw = snapshot_read_text(cookie_path)
        cookie_non_test = strip_cfg_test_via_audit(cookie_raw)
        cookie_code = _sanitize_production_rust(cookie_raw)
        helper_body = _extract_fn_body_by_name(
            cookie_raw, cookie_code, "validate_cookie_name_and_prefix"
        )
        format_body = _extract_fn_body_by_name(cookie_raw, cookie_code, "format_set_cookie_header")
        if (
            helper_body is None
            or (
                "eq_ignore_ascii_case" not in cookie_code
                and "to_ascii_lowercase" not in cookie_code
            )
            or '"__Host-"' not in cookie_non_test
            or '"__Secure-"' not in cookie_non_test
            or '.starts_with("__Host-")' in cookie_non_test
            or '.starts_with("__Secure-")' in cookie_non_test
        ):
            errors.append(
                f"{_SESSION_COOKIE_REL}:1: cookie-prefix-guard lint: "
                "`cookie.rs` must define `validate_cookie_name_and_prefix` using ASCII "
                "case-insensitive matching for both `__Host-` and `__Secure-` prefixes "
                "(no case-sensitive `.starts_with(\"__Host-\")`)"
            )
        if format_body is not None and "validate_cookie_name_and_prefix(" not in format_body:
            errors.append(
                f"{_SESSION_COOKIE_REL}:1: cookie-prefix-guard lint: "
                "`format_set_cookie_header` must delegate name/prefix validation to "
                "`validate_cookie_name_and_prefix`"
            )
    elif full_workspace:
        errors.append(
            f"{_SESSION_COOKIE_REL}:1: cookie-prefix-guard lint: "
            "required session cookie module is missing or renamed"
        )

    # 3) Level 5 sessions.rs must reuse shared validate_cookie_name_and_prefix helper.
    sessions_path = repo_root / _LEVEL05_SESSIONS_REL
    if snapshot_is_file(sessions_path):
        sess_raw = snapshot_read_text(sessions_path)
        sess_non_test = strip_cfg_test_via_audit(sess_raw)
        sess_code = _sanitize_production_rust(sess_raw)
        if (
            '.starts_with("__Host-")' in sess_non_test
            or '.starts_with("__Secure-")' in sess_non_test
        ):
            errors.append(
                f"{_LEVEL05_SESSIONS_REL}:1: cookie-prefix-guard lint: "
                "`sessions.rs` must not use case-sensitive `.starts_with(\"__Host-\")` / "
                "`.starts_with(\"__Secure-\")`; delegate to "
                "`session_primitives::validate_cookie_name_and_prefix`"
            )
        if "SessionCookieConfig" in sess_code:
            try_new_body = _extract_fn_body_by_name(sess_raw, sess_code, "try_new")
            if try_new_body is None or "validate_cookie_name_and_prefix(" not in try_new_body:
                errors.append(
                    f"{_LEVEL05_SESSIONS_REL}:1: cookie-prefix-guard lint: "
                    "`SessionCookieConfig::try_new` must call "
                    "`session_primitives::validate_cookie_name_and_prefix`"
                )


def verify_monotonic_replay_watermark_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Verify `ttl-store` provides `MonotonicWatermark`/`MonotonicReplayStore` and critical
    auth/replay/protocol consumers enforce monotonic watermark protection against clock rollback."""
    ttl_store_dir = repo_root / "examples" / "ttl-store"
    lib_path = repo_root / _TTL_STORE_LIB_REL
    full_workspace = snapshot_is_file(repo_root / "examples" / "Cargo.toml") or snapshot_is_file(lib_path)
    require_ttl_store_files = full_workspace or snapshot_is_file(ttl_store_dir / "Cargo.toml")

    ttl_module_specs: Tuple[Tuple[str, str, Tuple[Tuple[str, str], ...]], ...] = (
        (_TTL_STORE_CLOCK_REL, "clock module", (
            ("pub struct MonotonicWatermark", "`ttl-store` must define `pub struct MonotonicWatermark`"),
            ("pub struct AtomicMonotonicWatermark", "`ttl-store` must define `pub struct AtomicMonotonicWatermark`"),
        )),
        (_TTL_STORE_REPLAY_REL, "replay module", (
            ("pub struct MonotonicReplayStore", "`ttl-store` must define `pub struct MonotonicReplayStore` backed by `MonotonicWatermark`"),
            ("MonotonicWatermark", "`ttl-store` must define `pub struct MonotonicReplayStore` backed by `MonotonicWatermark`"),
        )),
        (_TTL_STORE_LIB_REL, "root lib file", (
            ("MonotonicWatermark", "`ttl-store` root must re-export `MonotonicWatermark`"),
            ("AtomicMonotonicWatermark", "`ttl-store` root must re-export `AtomicMonotonicWatermark`"),
            ("MonotonicReplayStore", "`ttl-store` root must re-export `MonotonicReplayStore`"),
        )),
    )
    for rel, label, checks in ttl_module_specs:
        mod_path = repo_root / rel
        if snapshot_is_file(mod_path):
            mod_text = _sanitize_production_rust(snapshot_read_text(mod_path))
            seen_msgs: set[str] = set()
            for needle, msg in checks:
                if needle not in mod_text and msg not in seen_msgs:
                    seen_msgs.add(msg)
                    errors.append(f"{rel}:1: monotonic-replay-guard lint: {msg}")
        elif require_ttl_store_files:
            errors.append(f"{rel}:1: monotonic-replay-guard lint: required `ttl-store` {label} is missing or renamed")

    for rel_path, required_type in _REQUIRED_MONOTONIC_CONSUMERS:
        target = repo_root / rel_path
        crate_dir = repo_root / pathlib.Path(rel_path).parts[0] / pathlib.Path(rel_path).parts[1]
        if not snapshot_is_file(target):
            if full_workspace or snapshot_is_dir(crate_dir):
                errors.append(f"{rel_path}:1: monotonic-replay-guard lint: required monotonic consumer file is missing or renamed (expected `{required_type}`)")
            continue
        raw = snapshot_read_text(target)
        text = _sanitize_production_rust(raw)
        if not _file_uses_required_type(raw, text, required_type):
            errors.append(f"{rel_path}:1: monotonic-replay-guard lint: must enforce monotonic clock protection via `{required_type}` instead of wall-clock-only or raw replay maps")

    for rel_path, struct_name, required_field_type in _REQUIRED_MONOTONIC_STRUCTS:
        target = repo_root / rel_path
        crate_dir = repo_root / pathlib.Path(rel_path).parts[0] / pathlib.Path(rel_path).parts[1]
        if not snapshot_is_file(target):
            if full_workspace or snapshot_is_dir(crate_dir):
                errors.append(f"{rel_path}:1: monotonic-replay-guard lint: required struct file for `{struct_name}` is missing or renamed")
            continue
        raw = snapshot_read_text(target)
        prod_code = _sanitize_production_rust(raw)
        if not _struct_embeds_field_type(raw, prod_code, struct_name, required_field_type):
            errors.append(f"{rel_path}:1: monotonic-replay-guard lint: `pub struct {struct_name}` must embed a `{required_field_type}` field to prevent clock-rollback resurrection")

    _verify_atomic_self_verification_watermark_guard(repo_root, errors)
    _verify_checked_clock_deadlines_guard(repo_root, errors)
    verify_horizon_guarded_pruning_and_mqtt_ack_commits(repo_root, _REQUIRED_MONOTONIC_CONSUMERS, errors)
    verify_revocation_tombstone_and_denylist_clock_guard(repo_root, errors)
    verify_level05_session_watermark_and_cookie_prefix_guard(repo_root, errors)


_FORBIDDEN_SATURATING_CLOCK_FN_RE = re.compile(r"\bfn\s+(?:observe_with_ttl|expires_at_unix)\b")
_FORBIDDEN_OBSERVE_WITH_TTL_CALL_RE = re.compile(r"\.\s*observe_with_ttl\s*\(")
_SATURATING_DEADLINE_RE = re.compile(
    r"(?:\b(?:expires_at\w*|visible_at|grace_exp|deadline\w*|expiry\w*|valid_until\w*)\s*=\s*[^;\n]*(?:\.|::)saturating_add\s*\("
    r"|(?:\b(?:now\w*|effective_now\w*|watermark\w*|candidate\w*|clock_now\w*|observed_now\w*|clamped\w*|timestamp\w*|ts)\b|(?:observe|effective_now|current)\s*\([^)]*\))\s*\.\s*saturating_add\s*\("
    r"|\b(?:u8|u16|u32|u64|u128|usize|i64|i128|Duration)\s*::\s*saturating_add\s*\(\s*(?:(?:self\.)?(?:now\w*|effective_now\w*|watermark\w*|candidate\w*|clock_now\w*|observed_now\w*|clamped\w*|timestamp\w*|ts)\b|[^,)]*(?:observe|effective_now|current)\s*\([^)]*\)|[^,)]*,\s*(?:self\.)?(?:ttl|idle_ttl|lease|grace|visibility_timeout|skew|window|valid_for|duration_secs)\w*)"
    r"|\.saturating_add\s*\(\s*(?:self\.)?(?:ttl|idle_ttl|lease|grace|visibility_timeout|skew|window|valid_for|duration_secs)\w*)"
)
_CLOCK_LOCAL_BIND_RE = re.compile(
    r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*[^;\n]*\.\s*(?:observe|effective_now|current)\s*\("
)


def _has_saturating_deadline(prod_code: str) -> bool:
    if _SATURATING_DEADLINE_RE.search(prod_code):
        return True
    return "saturating_add(" in prod_code and any(
        re.search(rf"(?:\b{re.escape(v)}\s*\.\s*saturating_add\s*\(|::\s*saturating_add\s*\([^)]*\b{re.escape(v)}\b)", prod_code)
        for v in _CLOCK_LOCAL_BIND_RE.findall(prod_code)
    )


def _verify_checked_clock_deadlines_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Forbid saturating clock helpers and saturating deadline arithmetic in monotonic consumers."""
    clock_path = repo_root / _TTL_STORE_CLOCK_REL
    if snapshot_is_file(clock_path) and _FORBIDDEN_SATURATING_CLOCK_FN_RE.search(_sanitize_production_rust(snapshot_read_text(clock_path))):
        errors.append(f"{_TTL_STORE_CLOCK_REL}:1: clock-overflow-guard lint: saturating `MonotonicWatermark::observe_with_ttl` / `expires_at_unix` helpers are forbidden; use checked `try_observe_with_ttl` / `try_expires_at_unix`")
    for rel_path, _ in _REQUIRED_MONOTONIC_CONSUMERS:
        target = repo_root / rel_path
        if not snapshot_is_file(target):
            continue
        prod_code = _sanitize_production_rust(snapshot_read_text(target))
        if _FORBIDDEN_OBSERVE_WITH_TTL_CALL_RE.search(prod_code):
            errors.append(f"{rel_path}:1: clock-overflow-guard lint: saturating `.observe_with_ttl(...)` is forbidden in production code; use checked `FutureDeadline::after` or `.try_observe_with_ttl(...)`")
        if _has_saturating_deadline(prod_code):
            errors.append(f"{rel_path}:1: clock-overflow-guard lint: saturating deadline arithmetic (`saturating_add`) is forbidden in monotonic clock consumers; validate `FutureDeadline::after` or `checked_add` before observing")
