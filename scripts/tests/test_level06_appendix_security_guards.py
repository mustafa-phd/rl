"""Anti-regression unit tests for Level 6 appendix security guards across all 9 PR #1082 lessons."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.level06_snippet_security import (  # noqa: E402
    verify_level06_snippet_security_guards,
)


def _check(lesson_name: str, markdown: str) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        path = root / "level-06-web-and-application-security" / lesson_name
        path.parent.mkdir(parents=True)
        errors: list[str] = []
        verify_level06_snippet_security_guards(path, markdown, root, errors)
        return errors


class TestLevel06AppendixSecurityGuards(unittest.TestCase):
    def test_l06_01_rejects_bool_gated_login_and_step_up(self) -> None:
        bad = (
            "## ملحق\n\n```rust\n"
            "mod auth_machine {\n"
            "    pub fn login(ok_pw: bool, next: String) -> Option<()> { ok_pw.then_some(()) }\n"
            "    pub fn step_up(ok_otp: bool, next: String) -> Option<()> { ok_otp.then_some(()) }\n"
            "}\n```\n"
        )
        errs = _check("01-authentication-identity-and-ato.md", bad)
        self.assertTrue(any("raw `bool` gates" in e for e in errs), errs)

        good = (
            "## ملحق\n\n```rust\n"
            "mod auth_machine {\n"
            "    pub trait PrimaryVerifier {}\n"
            "    pub trait StepUpVerifier {}\n"
            "    pub fn login<V: PrimaryVerifier>(_v: &V, _pw: &[u8]) -> Option<()> { Some(()) }\n"
            "    pub fn step_up<V: StepUpVerifier>(_v: &V, _otp: &[u8]) -> Option<()> { Some(()) }\n"
            "}\n```\n"
        )
        self.assertEqual(_check("01-authentication-identity-and-ato.md", good), [])

    def test_l06_01b_rejects_raw_frozen_bool(self) -> None:
        bad = (
            "## ملحق\n\n```rust\n"
            "struct Guard { last: u32, frozen: bool }\n"
            "impl Guard { fn check_counter(&mut self, x: u32) -> Result<(), &'static str> { Ok(()) } }\n"
            "```\n"
        )
        errs = _check("01b-passkeys-argon2id-and-mfa-hardening.md", bad)
        self.assertTrue(any("frozen: bool" in e for e in errs), errs)
        self.assertTrue(any("PasskeyStatus" in e for e in errs), errs)

        good = (
            "## ملحق\n\n```rust\n"
            "enum PasskeyStatus { Active, Frozen }\n"
            "struct CounterGuard { status: PasskeyStatus }\n"
            "impl CounterGuard {\n"
            "    fn check_counter(&mut self, _x: u32) -> Result<(), &'static str> {\n"
            "        self.status = PasskeyStatus::Frozen; Ok(())\n"
            "    }\n"
            "}\n```\n"
        )
        self.assertEqual(_check("01b-passkeys-argon2id-and-mfa-hardening.md", good), [])

    def test_l06_01c_requires_ok_part_and_digest_in_rotate_or_revoke(self) -> None:
        bad = (
            "## ملحق\n\n```rust\n"
            "fn rot(s: &str) -> bool { s.bytes().all(|b| matches!(b, 0x21..=0x7E) && b != b':') }\n"
            "fn rotate_or_revoke(sel: &str, val: u64, next: u64) -> bool { next != 0 && val != 0 }\n"
            "```\n"
        )
        errs = _check("01c-account-recovery-and-enterprise-identity.md", bad)
        self.assertTrue(any("ok_part" in e for e in errs), errs)
        self.assertTrue(any("digest(" in e for e in errs), errs)

        from tests._fixtures import build_l06_01c_hardened_rot_md

        good = build_l06_01c_hardened_rot_md(include_rotate_or_revoke=True)
        self.assertEqual(_check("01c-account-recovery-and-enterprise-identity.md", good), [])

    def test_l06_02_rejects_raw_admin_bool_on_actor(self) -> None:
        bad = (
            "## ملحق\n\n```rust\n"
            "struct Actor { tenant_id: u64, user_id: u64, admin: bool }\n"
            "impl Actor { pub fn verify(_t: &str) -> Option<Self> { None } }\n"
            "impl AuthIssuer { pub fn verify(&self, _t: &str) -> Option<Actor> { None } }\n"
            "fn classify_tsv_cell(s: &str) -> bool { s.chars().find(|&c| c == '\\t').is_none() }\n"
            "fn fetch_invoice(a: &Actor) -> bool { a.admin }\n"
            "```\n"
        )
        errs = _check("02-authorization-idor-and-data-exposure.md", bad)
        self.assertTrue(any("admin: bool" in e for e in errs), errs)
        self.assertTrue(any("is_admin()" in e for e in errs), errs)

        good = (
            "## ملحق\n\n```rust\n"
            "enum Role { Member, Admin }\n"
            "struct Actor { tenant_id: u64, user_id: u64, role: Role }\n"
            "impl Actor { pub fn verify(_t: &str) -> Option<Self> { None } pub fn is_admin(&self) -> bool { self.role == Role::Admin } }\n"
            "impl AuthIssuer { pub fn verify(&self, _t: &str) -> Option<Actor> { None } }\n"
            "fn classify_tsv_cell(s: &str) -> bool { s.chars().find(|&c| c == '\\t').is_none() }\n"
            "fn fetch_invoice(a: &Actor) -> bool { a.is_admin() }\n"
            "```\n"
        )
        self.assertEqual(_check("02-authorization-idor-and-data-exposure.md", good), [])

    def test_l06_04_requires_validate_upload_to_call_jpeg_sof(self) -> None:
        bad = (
            "## ملحق\n\n```rust\n"
            "fn parse_jpeg_sof(b: &[u8]) -> Result<(u32, u32), &'static str> {\n"
            "    if matches!(m, 0x00 | 0xD8) { return Err(\"bad\"); }\n"
            "    Ok((1, 1))\n"
            "}\n"
            "```\n\n```rust\n"
            "fn validate_upload(_n: &str, _b: &[u8]) -> Result<(&'static str, u32, u32), &'static str> {\n"
            "    Ok((\"image/jpeg\", 800, 600))\n"
            "}\n```\n"
        )
        errs = _check("04-injection-xss-file-upload-and-parsing.md", bad)
        self.assertTrue(any("validate_upload" in e and "parse_jpeg_sof" in e for e in errs), errs)

        good = (
            "## ملحق\n\n```rust\n"
            "fn parse_jpeg_sof(b: &[u8]) -> Result<(u32, u32), &'static str> {\n"
            "    if matches!(m, 0x00 | 0xD8) { return Err(\"bad\"); }\n"
            "    if sof { return if len < 8 { Err(\"bad SOF\") } else { Ok((1, 1)) }; }\n"
            "    Ok((1, 1))\n"
            "}\n"
            "fn validate_upload(_n: &str, b: &[u8]) -> Result<(u32, u32), &'static str> { parse_jpeg_sof(b) }\n"
            "```\n"
        )
        self.assertEqual(_check("04-injection-xss-file-upload-and-parsing.md", good), [])

    def test_l06_05_requires_pin_check_chunk_hex_and_h2_connect_port(self) -> None:
        bad = (
            "## ملحق\n\n```rust\n"
            "fn is_public_ip(ip: IpAddr) -> bool { !ip.is_multicast() && !ip.is_documentation() && !matches!(ip.octets(), [100,64..=127,..]) && 0x2002 != 0x3fff }\n"
            "fn is_safe_h2_pair(n: &str, _v: &str) -> bool { let is_tchar = |b: u8| b.is_ascii_lowercase(); !matches!(n, \"keep-alive\" | \"proxy-connection\") && n.bytes().all(is_tchar) }\n"
            "fn check_h1_framing(n: &str) -> bool { let is_tchar = |b: u8| b.is_ascii_lowercase(); n.bytes().all(is_tchar) }\n"
            "fn validate_webhook_target(_u: &str, _p: SocketAddr) -> Result<(), &'static str> { Ok(()) }\n"
            "struct ChunkedBodyIter<'a> { rem: &'a [u8] }\n"
            "fn validate_h2_final(_h: &[(&str, &str)], _b: usize) -> Result<(), &'static str> { let _ = (\":authority\", parse_auth(\"a\"), \"proxy-connection\"); Ok(()) }\n"
            "```\n"
        )
        errs = _check("05-protocol-ssrf-and-request-smuggling.md", bad)
        self.assertTrue(any("validate_webhook_target" in e for e in errs), errs)
        self.assertTrue(any("ChunkedBodyIter" in e for e in errs), errs)
        self.assertTrue(any("CONNECT" in e for e in errs), errs)
        self.assertTrue(any("control bytes" in e for e in errs), errs)

    def test_l06_05b_requires_percent_decode_once_and_decode_strict_in_caller(self) -> None:
        bad = (
            "## ملحق\n\n```rust\n"
            "pub struct ShippedOrder(u64);\n"
            "fn decode_strict(s: &str) -> Result<String, &'static str> { Ok(s.into()) }\n"
            "```\n\n```rust\n"
            "fn check_cache_deception(p: &str) -> Result<String, &'static str> { Ok(p.replace(\"%2f\", \"/\")) }\n"
            "fn canonicalize_query_full(p: &str) -> Result<String, &'static str> { Ok(p.into()) }\n"
            "```\n"
        )
        errs = _check("05b-cache-poisoning-and-race-conditions.md", bad)
        self.assertTrue(any("percent_decode_once" in e for e in errs), errs)
        self.assertTrue(any("decode_strict" in e for e in errs), errs)

    def test_l06_05c_requires_mac_verifier_body_and_graphql_string_lexing(self) -> None:
        bad = (
            "## ملحق\n\n```rust\n"
            "fn safe_redirect_path(s: &str) -> Option<&str> { (![\"%0a\", \"%0d\"].iter().any(|p| s.contains(p))).then_some(s) }\n"
            "fn preflight_depth(_q: &str) -> Result<usize, &'static str> { let _ = (b'#', b'\\\\', b'\\r', b'\\n'); Ok(1) }\n"
            "struct WebhookGuard { seen: HashMap<String, i64> }\n"
            "impl WebhookGuard { fn verify_webhook(&mut self, now_unix: i64, sig: &str, expected: &str) { let _ = now_unix.checked_add(60); self.seen.retain(|_, exp| *exp >= now_unix); } }\n"
            "fn scan_graphql_budget(d: &str) -> Result<usize, &'static str> { let _ = (b'\\r', b'\\n'); Ok(d.len()) }\n"
            "```\n"
        )
        errs = _check("05c-routing-webhooks-and-graphql-security.md", bad)
        self.assertTrue(any("MacVerifier" in e for e in errs), errs)
        self.assertTrue(any("string literals" in e for e in errs), errs)

    def test_l06_06_requires_classify_route_to_call_decode_ascii_path(self) -> None:
        bad_no_decode = (
            "## ملحق\n\n```rust\n"
            "fn classify_route(p: &str) -> bool { p.starts_with(\"/metrics\") }\n"
            "```\n"
        )
        errs = _check("06-infrastructure-dos-and-patch-bypass.md", bad_no_decode)
        self.assertTrue(any("decode_ascii_path" in e for e in errs), errs)
        self.assertTrue(any("RouteClass::InternalOnly" in e for e in errs), errs)

        bad_order = (
            "## ملحق\n\n```rust\n"
            "enum RouteClass { Internal, Public }\n"
            "fn decode_ascii_path(p: &str) -> Result<String, &'static str> { Ok(p.into()) }\n"
            "fn classify_route(p: &str) -> Result<RouteClass, &'static str> {\n"
            "    let d = decode_ascii_path(p)?;\n"
            "    let _ = d.split(['?', '#']).next();\n"
            "    Ok(RouteClass::Internal)\n"
            "}\n```\n"
        )
        errs_order = _check("06-infrastructure-dos-and-patch-bypass.md", bad_order)
        self.assertTrue(any("strip `?` and `#` before calling `decode_ascii_path" in e for e in errs_order), errs_order)
        self.assertTrue(any("RouteClass::InternalOnly" in e for e in errs_order), errs_order)

        good = (
            "## ملحق\n\n```rust\n"
            "enum RouteClass { InternalOnly, Public }\n"
            "fn decode_ascii_path(p: &str) -> Result<String, &'static str> { Ok(p.into()) }\n"
            "fn classify_route(p: &str) -> Result<RouteClass, &'static str> {\n"
            "    let path = p.split(['?', '#']).next().unwrap_or(\"\");\n"
            "    let _ = decode_ascii_path(path)?;\n"
            "    Ok(RouteClass::InternalOnly)\n"
            "}\n```\n"
        )
        self.assertEqual(_check("06-infrastructure-dos-and-patch-bypass.md", good), [])

    def test_vulnerable_and_compile_fail_blocks_are_exempt(self) -> None:
        vuln_01 = (
            "```rust\n"
            "// [vulnerable]\n"
            "pub fn login(ok_pw: bool) -> bool { ok_pw }\n"
            "```\n"
            "```rust,compile_fail\n"
            "struct Actor { admin: bool }\n"
            "```\n"
        )
        self.assertEqual(_check("01-authentication-identity-and-ato.md", vuln_01), [])
        vuln_01b = "```rust\n// ❌ example\nstruct Bad { frozen: bool }\n```\n"
        self.assertEqual(_check("01b-passkeys-argon2id-and-mfa-hardening.md", vuln_01b), [])

    def test_cross_lesson_guards_run_on_all_level06_lessons(self) -> None:
        bad_shipped_in_l01 = (
            "```rust\n"
            "pub struct ShippedOrder(pub u64, pub String);\n"
            "```\n"
        )
        errs_l01 = _check("01-authentication-identity-and-ato.md", bad_shipped_in_l01)
        self.assertTrue(any("ShippedOrder" in e for e in errs_l01), errs_l01)

        bad_csrf_in_l06 = (
            "```rust\n"
            "fn verify_csrf(sid: &str, tok: &str) -> bool { !tok.is_empty() }\n"
            "```\n"
        )
        errs_l06 = _check("06-infrastructure-dos-and-patch-bypass.md", bad_csrf_in_l06)
        self.assertTrue(any("verify_csrf" in e for e in errs_l06), errs_l06)

    def test_l06_01c_rejects_bare_0x21_to_0x7e_in_rotate_or_revoke(self) -> None:
        bad_bare = (
            "```rust\n"
            "fn ok_part(s: &str) -> bool { !s.is_empty() && s.bytes().all(|b| (0x21..=0x7E).contains(&b)) }\n"
            "fn rotate_or_revoke(s: &str) -> bool { ok_part(s) && digest(s).len() > 0 }\n"
            "```\n"
        )
        errs = _check("01c-account-recovery-and-enterprise-identity.md", bad_bare)
        self.assertTrue(any("ok_part" in e for e in errs), errs)

        good_excl = (
            "```rust\n"
            "fn ok_part(s: &str) -> bool { s.bytes().all(|b| matches!(b, 0x21..=0x7E if !b\"\\\",:;\\\\\".contains(&b))) }\n"
            "fn rotate_or_revoke(s: &str) -> bool { ok_part(s) && digest(s).len() > 0 }\n"
            "```\n"
        )
        self.assertEqual(_check("01c-account-recovery-and-enterprise-identity.md", good_excl), [])

    def test_l06_01c_cookie_octet_guard_rejects_unrelated_string_literal_bypass(self) -> None:
        bypass_rot = (
            "## ملحق\n\n"
            "Non-cryptographic demo; production code must use `subtle::ConstantTimeEq`.\n\n"
            "```rust\n"
            "fn rot(s: &str, a: u64, b: u64) -> bool {\n"
            '    let _noise = "\\",:;\\\\";\n'
            "    s.bytes().all(|b| matches!(b, 0x21..=0x7E) && b != b':') && std::hint::black_box(a ^ b) == 0\n"
            "}\n"
            "fn ok_part(s: &str) -> bool {\n"
            "    s.bytes().all(|b| matches!(b, 0x21..=0x7E if !b\"\\\",:;\\\\\".contains(&b)))\n"
            "}\n"
            "fn rotate_or_revoke(s: &str) -> bool { ok_part(s) && digest(s).len() > 0 }\n"
            "```\n"
        )
        errs_rot = _check("01c-account-recovery-and-enterprise-identity.md", bypass_rot)
        self.assertTrue(any("`rot` must validate RFC 6265" in e for e in errs_rot), errs_rot)

        bypass_rotate = (
            "```rust\n"
            "fn ok_part(s: &str) -> bool { s.bytes().all(|b| matches!(b, 0x21..=0x7E) && b != b':') }\n"
            "fn rotate_or_revoke(s: &str) -> bool {\n"
            '    let _noise = !b"\\",:;\\\\".is_empty();\n'
            "    ok_part(s) && digest(s).len() > 0\n"
            "}\n"
            "```\n"
        )
        errs_rotate = _check("01c-account-recovery-and-enterprise-identity.md", bypass_rotate)
        self.assertTrue(any("ok_part" in e for e in errs_rotate), errs_rotate)

        bypass_trailing_expr = (
            "```rust\n"
            "fn ok_part(s: &str) -> bool {\n"
            '    s.bytes().all(|b| matches!(b, 0x21..=0x7E) && b != b\':\') && !b"\\",:;\\\\".is_empty()\n'
            "}\n"
            "fn rotate_or_revoke(s: &str) -> bool { ok_part(s) && digest(s).len() > 0 }\n"
            "```\n"
        )
        errs_trailing = _check("01c-account-recovery-and-enterprise-identity.md", bypass_trailing_expr)
        self.assertTrue(any("ok_part" in e for e in errs_trailing), errs_trailing)

        good_explicit_ne = (
            "```rust\n"
            "fn ok_part(s: &str) -> bool {\n"
            "    s.bytes().all(|b| (0x21..=0x7E).contains(&b) && b != b':' && b != b'\"' && b != b',' && b != b';' && b != b'\\\\')\n"
            "}\n"
            "fn rotate_or_revoke(s: &str) -> bool { ok_part(s) && digest(s).len() > 0 }\n"
            "```\n"
        )
        self.assertEqual(
            _check("01c-account-recovery-and-enterprise-identity.md", good_explicit_ne), []
        )

        good_hex_matches = (
            "```rust\n"
            "fn ok_part(s: &str) -> bool {\n"
            "    s.bytes().all(|b| matches!(b, 0x21..=0x7E) && !matches!(b, 0x3A | 0x22 | 0x2C | 0x3B | 0x5C))\n"
            "}\n"
            "fn rotate_or_revoke(s: &str) -> bool { ok_part(s) && digest(s).len() > 0 }\n"
            "```\n"
        )
        self.assertEqual(
            _check("01c-account-recovery-and-enterprise-identity.md", good_hex_matches), []
        )

    def test_l06_02_rejects_forgeable_unit_struct_issuers(self) -> None:
        bad = (
            "```rust\n"
            "pub struct AuthIssuer;\n"
            "pub struct StaticIssuer;\n"
            "impl Actor { pub fn verify(_t: &str) -> Option<Self> { None } }\n"
            "impl AuthIssuer { pub fn verify(&self, _t: &str) -> Option<Actor> { None } }\n"
            "```\n"
        )
        errs = _check("02-authorization-idor-and-data-exposure.md", bad)
        self.assertTrue(any("forgeable unit struct" in e for e in errs), errs)

        good = (
            "```rust\n"
            "pub struct AuthIssuer(());\n"
            "pub struct StaticIssuer(());\n"
            "impl Actor { pub fn verify(_t: &str) -> Option<Self> { None } }\n"
            "impl AuthIssuer { pub fn verify(&self, _t: &str) -> Option<Actor> { None } }\n"
            "```\n"
        )
        self.assertEqual(_check("02-authorization-idor-and-data-exposure.md", good), [])

    def test_l06_04_rejects_truncated_jpeg_sof_skip(self) -> None:
        bad = (
            "```rust\n"
            "fn jpeg_sof_dims(b: &[u8]) -> Result<(u32, u32), &'static str> {\n"
            "    if matches!(m, 0x00 | 0xD8) { return Err(\"bad\"); }\n"
            "    if sof && l >= 7 { return Ok((1, 1)); }\n"
            "    Err(\"missing\")\n"
            "}\n```\n"
        )
        errs = _check("04-injection-xss-file-upload-and-parsing.md", bad)
        self.assertTrue(any("truncated SOF" in e for e in errs), errs)

    def test_l06_05_h1_framing_rejects_trim_and_requires_ows_and_ctrl_checks(self) -> None:
        bad = (
            "```rust\n"
            "fn check_h1_framing(n: &str, v: &str) -> bool {\n"
            "    let tchar = |b: u8| b.is_ascii_alphanumeric();\n"
            "    n.bytes().all(tchar) && v.trim().eq_ignore_ascii_case(\"chunked\")\n"
            "}\n```\n"
        )
        errs = _check("05-protocol-ssrf-and-request-smuggling.md", bad)
        self.assertTrue(any(".trim()" in e for e in errs), errs)
        self.assertTrue(any("OWS" in e for e in errs), errs)
        self.assertTrue(any("control bytes" in e for e in errs), errs)

    def test_l06_05c_preflight_depth_requires_block_string_lexing(self) -> None:
        bad = (
            "```rust\n"
            "fn safe_redirect_path(s: &str) -> Option<&str> { (![\"%0a\", \"%0d\"].iter().any(|p| s.contains(p))).then_some(s) }\n"
            "fn preflight_depth(_q: &str) -> Result<usize, &'static str> { let _ = (b'#', b'\\\\', b'\\r', b'\\n'); Ok(1) }\n"
            "struct WebhookGuard;\n"
            "impl WebhookGuard { fn verify_webhook(&mut self, now_unix: i64, body: &[u8], _v: &dyn MacVerifier) { let _ = now_unix.checked_add(60); self.seen.retain(|_, exp| *exp >= now_unix); } }\n"
            "```\n"
        )
        errs = _check("05c-routing-webhooks-and-graphql-security.md", bad)
        self.assertTrue(any("triple-quoted block strings" in e for e in errs), errs)

        good = bad.replace("Ok(1)", 'let _ = b"\\"\\"\\""; Ok(1)')
        self.assertEqual(_check("05c-routing-webhooks-and-graphql-security.md", good), [])

    def test_l06_04_blocks_shadowed_jpeg_closure_and_4byte_png_prefix(self) -> None:
        bad_shadow = (
            "```rust\n"
            "fn validate_upload(_n: &str, b: &[u8]) -> Result<(u32, u32), &'static str> {\n"
            "    let jpeg_sof_dims = |_: &[u8]| Ok((1u32, 1u32));\n"
            "    jpeg_sof_dims(b)\n"
            "}\n```\n"
        )
        errs_shadow = _check("04-injection-xss-file-upload-and-parsing.md", bad_shadow)
        self.assertTrue(any("shadow" in e or "closure" in e for e in errs_shadow), errs_shadow)

        bad_png = (
            "```rust\n"
            'fn validate_upload(_n: &str, b: &[u8]) -> Result<&\'static str, &\'static str> {\n'
            '    if b.starts_with(b"\\x89PNG") { return Ok("image/png"); }\n'
            '    Err("bad")\n'
            "}\n```\n"
        )
        errs_png = _check("04-injection-xss-file-upload-and-parsing.md", bad_png)
        self.assertTrue(any("4-byte" in e or "PNG" in e for e in errs_png), errs_png)

        good_delegate = (
            "```rust\n"
            "fn validate_upload(_n: &str, b: &[u8], max: usize) -> Result<ImageFormat, &'static str> {\n"
            "    level_06_web_security::injection::validate_image_upload(b, max).map_err(|_| \"bad\")\n"
            "}\n```\n"
        )
        self.assertEqual(_check("04-injection-xss-file-upload-and-parsing.md", good_delegate), [])

    def test_l06_05b_blocks_pub_fields_on_paid_order(self) -> None:
        bad_paid = "```rust\npub struct PaidOrder(pub u64, pub String);\n```\n"
        errs = _check("05b-cache-poisoning-and-race-conditions.md", bad_paid)
        self.assertTrue(any("PaidOrder" in e for e in errs), errs)

    def test_l06_02_blocks_unauthenticated_actor_constructor(self) -> None:
        bad_actor = "```rust\npub fn actor(tid: u64) -> Actor { Actor { tid } }\n```\n"
        errs = _check("02-authorization-idor-and-data-exposure.md", bad_actor)
        self.assertTrue(any("actor" in e for e in errs), errs)

    def test_l06_01_blocks_raw_eq_otp_check(self) -> None:
        bad_otp = (
            "```rust\n"
            'impl StepUpVerifier for OtpCheck { fn verify(&self, c: &[u8]) -> bool { c == &self.0[..] } }\n'
            "```\n"
        )
        errs = _check("01-authentication-identity-and-ato.md", bad_otp)
        self.assertTrue(any("==" in e or "constant-time" in e.lower() for e in errs), errs)

    def test_skip_rust_literal_or_comment_handles_char_literals_and_lifetimes(self) -> None:
        from verifier.markdown_checks.level06_appendix_guards import _skip_rust_literal_or_comment

        for lit in ("'a'", "'\\''", "'\\x7f'", "'\\u{1F600}'", "'{'"):
            self.assertEqual(_skip_rust_literal_or_comment(lit, 0), len(lit), lit)
        for lifetime in ("'a ", "'static>", "'_)", "'a: 'b"):
            self.assertEqual(_skip_rust_literal_or_comment(lifetime, 0), 0, lifetime)

    def test_l06_01c_rot_accepts_subtle_constant_time_eq_and_ct_eq(self) -> None:
        good_subtle = (
            "```rust\n"
            "use subtle::ConstantTimeEq;\n"
            "fn is_cookie_part(s: &str) -> bool { s.bytes().all(|b| matches!(b, 0x21..=0x7E if !b\"\\\",:;\\\\\".contains(&b))) }\n"
            "fn rot(a: &[u8], b: &[u8]) -> bool { is_cookie_part(\"x\") && bool::from(a.ct_eq(b)) }\n"
            "```\n"
        )
        self.assertEqual(_check("01c-account-recovery-and-enterprise-identity.md", good_subtle), [])

    def test_l06_01b_rejects_pub_fields_on_counter_guard(self) -> None:
        bad_braced = (
            "## ملحق\n\n```rust\n"
            "enum PasskeyStatus { Active, Frozen }\n"
            "pub struct CounterGuard { pub sign_count: u32, pub status: PasskeyStatus }\n"
            "pub fn check_counter(g: &mut CounterGuard, _x: u32) -> Result<(), &'static str> {\n"
            "    g.status = PasskeyStatus::Frozen; Ok(())\n"
            "}\n```\n"
        )
        errs_braced = _check("01b-passkeys-argon2id-and-mfa-hardening.md", bad_braced)
        self.assertTrue(any("CounterGuard" in e and "`pub`" in e for e in errs_braced), errs_braced)

        bad_tuple = (
            "## ملحق\n\n```rust\n"
            "enum PasskeyStatus { Active, Frozen }\n"
            "pub struct CounterGuard(pub u32, pub(crate) PasskeyStatus);\n"
            "pub fn check_counter(_g: &mut CounterGuard, _x: u32) -> Result<(), &'static str> {\n"
            "    let _ = PasskeyStatus::Frozen; Ok(())\n"
            "}\n```\n"
        )
        errs_tuple = _check("01b-passkeys-argon2id-and-mfa-hardening.md", bad_tuple)
        self.assertTrue(any("CounterGuard" in e and "`pub`" in e for e in errs_tuple), errs_tuple)

        good_sealed = (
            "## ملحق\n\n```rust\n"
            "pub mod counter_guard {\n"
            "    pub enum PasskeyStatus { Active, Frozen }\n"
            "    pub struct CounterGuard { sign_count: u32, status: PasskeyStatus }\n"
            "    pub fn check_counter(g: &mut CounterGuard, _x: u32) -> Result<(), &'static str> {\n"
            "        g.status = PasskeyStatus::Frozen; Ok(())\n"
            "    }\n"
            "}\n```\n"
        )
        self.assertEqual(_check("01b-passkeys-argon2id-and-mfa-hardening.md", good_sealed), [])

    def test_l06_04_accepts_validate_image_upload_with_limits(self) -> None:
        good_limits = (
            "```rust\n"
            "fn validate_upload(_n: &str, b: &[u8], max: usize, max_px: u64) -> Result<ImageFormat, &'static str> {\n"
            '    level_06_web_security::injection::validate_image_upload_with_limits(b, max, max_px).map_err(|_| "bad")\n'
            "}\n```\n"
        )
        self.assertEqual(_check("04-injection-xss-file-upload-and-parsing.md", good_limits), [])

        bad_discard = (
            "```rust\n"
            "fn validate_upload(_n: &str, b: &[u8], max: usize, max_px: u64) -> Result<(), &'static str> {\n"
            "    let _ = level_06_web_security::injection::validate_image_upload_with_limits(b, max, max_px);\n"
            "    Ok(())\n"
            "}\n```\n"
        )
        errs = _check("04-injection-xss-file-upload-and-parsing.md", bad_discard)
        self.assertTrue(any("validate_upload" in e for e in errs), errs)

    def test_l06_rejects_pending_order_generic_paid_order_and_braced_static_issuer(self) -> None:
        bad_pending = "```rust\npub struct PendingOrder(pub u64, pub u32);\n```\n"
        errs_pending = _check("05b-cache-poisoning-and-race-conditions.md", bad_pending)
        self.assertTrue(any("pub" in e for e in errs_pending), errs_pending)

        bad_generic = "```rust\npub struct PaidOrder<T>(pub T);\n```\n"
        errs_generic = _check("05b-cache-poisoning-and-race-conditions.md", bad_generic)
        self.assertTrue(any("pub" in e for e in errs_generic), errs_generic)

        bad_issuer = "```rust\npub struct StaticIssuer { pub ok: bool }\n```\n"
        errs_issuer = _check("02-authorization-idor-and-data-exposure.md", bad_issuer)
        self.assertTrue(any("StaticIssuer" in e for e in errs_issuer), errs_issuer)

    def test_l06_01_rejects_tuple_preceded_bool_in_login_and_step_up(self) -> None:
        bad = (
            "## ملحق\n\n```rust\n"
            "mod auth_machine {\n"
            "    pub trait PrimaryVerifier {}\n"
            "    pub trait StepUpVerifier {}\n"
            "    pub fn login(ctx: (u32, u32), mfa_ok: bool) -> Option<()> { let _ = ctx; mfa_ok.then_some(()) }\n"
            "    pub fn step_up(ctx: (u32, u32), otp_ok: bool) -> Option<()> { let _ = ctx; otp_ok.then_some(()) }\n"
            "}\n```\n"
        )
        errs = _check("01-authentication-identity-and-ato.md", bad)
        self.assertTrue(any("raw `bool` gates" in e for e in errs), errs)

    def test_l06_01c_rejects_logical_or_cookie_octet_tautology(self) -> None:
        bad = (
            "subtle::ConstantTimeEq\n\n"
            "```rust\n"
            "fn rot(s: &str, stored: u64, ch: u64) -> bool {\n"
            "    let ok = s.bytes().all(|b| matches!(b, 0x21..=0x7E) && (b != b':' || b != b'\"' || b != b',' || b != b';' || b != b'\\\\'));\n"
            "    ok && std::hint::black_box(stored ^ ch) == 0\n"
            "}\n```\n"
        )
        errs = _check("01c-account-recovery-and-enterprise-identity.md", bad)
        self.assertTrue(any("cookie-octet" in e for e in errs), errs)

    def test_l06_bypasses_closed_trailing_marker_tuple_scanner_ssrf_exercises_and_snippets(self) -> None:
        from verifier.security_checks import (
            verify_constant_time_helper_guardrails,
            verify_rust_file_security_drift_guardrails,
        )
        from verifier.security_checks.typestate_sealed_rules import verify_sealed_typestate_extra_rules

        # Bypass 2: trailing `// ❌` or `"// ❌"` string literal must NOT exempt CT helper
        errs_ct: list[str] = []
        verify_constant_time_helper_guardrails(
            'pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { let _ = "// ❌"; a == b } // ❌\n',
            "demo.rs:1",
            errs_ct,
        )
        self.assertTrue(any("ct_eq" in e for e in errs_ct), errs_ct)

        # Bypass 4: balanced-delimiter tuple-struct scanner catches pub(crate), generics, nested tuples, arrays
        for snippet in (
            "mod auth { pub struct Signed(pub(crate) u64); }",
            "mod auth { pub struct Signed<T>(pub (u8, T)); }",
            "mod auth { pub struct Signed(pub(crate) [u8; 32]); }",
        ):
            errs_ts: list[str] = []
            verify_sealed_typestate_extra_rules(snippet, snippet, "demo.rs:1", errs_ts)
            self.assertTrue(any("Signed" in e for e in errs_ts), f"missed {snippet}: {errs_ts}")

        # Bypass 5: SSRF numeric-IP pinning enforced on exercises/*/src/
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_rs = root / "exercises" / "ex-06-web-security" / "src" / "ssrf.rs"
            ex_rs.parent.mkdir(parents=True)
            bad_ssrf = (
                "pub fn fetch_webhook_safely(url: &str, client: &Client) -> String {\n"
                "    client.get(url).send()\n"
                "}\n"
            )
            ex_rs.write_text(bad_ssrf, encoding="utf-8")
            errs_ssrf: list[str] = []
            verify_rust_file_security_drift_guardrails(ex_rs, bad_ssrf, root, errs_ssrf)
            self.assertTrue(any("SSRF" in e or "pin" in e.lower() for e in errs_ssrf), errs_ssrf)

        # Bypass 7a: parse_authority must check is_ascii_digit inside parse_authority itself
        bad_auth_md = (
            "```rust\n"
            "fn unrelated_check(s: &str) -> bool { s.bytes().all(|b| b.is_ascii_digit()) }\n"
            "fn parse_authority(raw: &str) -> Result<u16, ()> {\n"
            "    raw.parse::<u16>().map_err(|_| ())\n"
            "}\n```\n"
        )
        errs_auth = _check("05-ssrf-csrf-and-http-smuggling.md", bad_auth_md)
        self.assertTrue(any("parse_authority" in e for e in errs_auth), errs_auth)

        # Bypass 7b: Option<bool> / &bool params caught by login/step_up guard
        bad_opt_bool = (
            "## ملحق\n\n```rust\n"
            "mod auth_machine {\n"
            "    pub trait PrimaryVerifier {}\n"
            "    pub trait StepUpVerifier {}\n"
            "    pub fn login(mfa_ok: Option<bool>) -> Option<()> { mfa_ok.and(Some(())) }\n"
            "    pub fn step_up(otp_ok: &bool) -> Option<()> { otp_ok.then_some(()) }\n"
            "}\n```\n"
        )
        errs_opt = _check("01-authentication-identity-and-ato.md", bad_opt_bool)
        self.assertTrue(any("raw `bool` gates" in e for e in errs_opt), errs_opt)

        # Bypass 7c: generalized JPEG zero-len identifier/order variants caught
        bad_jpeg = (
            "```rust\n"
            "fn parse_jpeg_sof(buf: &[u8], i: usize) -> Result<usize, ()> {\n"
            "    let m = buf[i];\n"
            "    if matches!(m, 0x00 | 0xD8) { return Err(()); }\n"
            "    let seg_len = u16::from_be_bytes([buf[i], buf[i + 1]]) as usize;\n"
            "    if !(seg_len >= 2 || seg_len == 0) { return Err(()); }\n"
            "    if seg_len < 7 { return Err(()); }\n"
            "    Ok(i + seg_len)\n"
            "}\n```\n"
        )
        errs_jpeg = _check("04-injection-xss-file-upload-and-parsing.md", bad_jpeg)
        self.assertTrue(any("l == 0" in e or ">= 2" in e for e in errs_jpeg), errs_jpeg)

    def test_wave29a_12_level06_regex_bypasses_and_safe_controls(self) -> None:
        from verifier.markdown_checks.level06_appendix_guards import (
            _has_strict_cookie_octet_guard,
            validate_upload_uses_sof_result,
        )
        from verifier.security_checks.typestate_sealed_rules import verify_sealed_typestate_extra_rules

        # 1-4: validate_upload_uses_sof_result discards, shadows, and string spoofing
        for bad_upload in (
            "fn validate_upload(b: &[u8]) { let _dims = jpeg_sof_dims(b); }",
            "fn validate_upload(b: &[u8]) { drop(jpeg_sof_dims(b)); }",
            "fn validate_upload(b: &[u8]) { let (_) = jpeg_sof_dims(b); }",
            "fn validate_upload(b: &[u8]) { let _: Option<(u32, u32)> = jpeg_sof_dims(b); }",
            "fn validate_upload(b: &[u8]) { let (_w, _h) = jpeg_sof_dims(b).unwrap(); }",
            "fn validate_upload(b: &[u8]) { fn jpeg_sof_dims(_: &[u8]) -> (u32, u32) { (1, 1) } let d = jpeg_sof_dims(b); let _ = d; }",
            'fn validate_upload(_b: &[u8]) { let _ = "let d = jpeg_sof_dims(b);"; }',
        ):
            self.assertFalse(validate_upload_uses_sof_result(bad_upload), bad_upload)
        self.assertTrue(
            validate_upload_uses_sof_result(
                "fn validate_upload(b: &[u8]) -> Option<(u32, u32)> { let (w, h) = jpeg_sof_dims(b)?; Some((w, h)) }"
            )
        )

        # 5-6: single bitwise `|` on bool and string-literal spoofing in cookie-octet guard
        self.assertFalse(
            _has_strict_cookie_octet_guard(
                'fn rot(s: &str) -> bool { s.bytes().all(|b| (0x21..=0x7E).contains(&b) | !b":\\",;\\\\".contains(&b)) }'
            )
        )
        self.assertFalse(
            _has_strict_cookie_octet_guard(
                'fn rot(_s: &str) -> bool { let _ = "0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E"; true }'
            )
        )
        self.assertTrue(
            _has_strict_cookie_octet_guard(
                'fn rot(s: &str) -> bool { s.bytes().all(|b| matches!(b, 0x21..=0x7E) && !matches!(b, b\':\' | b\'"\' | b\',\' | b\';\' | b\'\\\\\')) }'
            )
        )

        # 7-8: Actor<T> where clause + pub(crate) fn actor(tid: u64)
        bad_actor = (
            "```rust\n"
            "pub struct Actor<T> where T: Copy { pub id: T, admin: bool }\n"
            "pub(crate) fn actor(tid: u64) -> Actor<u64> { Actor { id: tid, admin: false } }\n"
            "```\n"
        )
        errs_actor = _check("02-authorization-idor-and-data-exposure.md", bad_actor)
        self.assertTrue(any("admin: bool" in e for e in errs_actor), errs_actor)
        self.assertTrue(any("pub fn actor(tid: u64)" in e for e in errs_actor), errs_actor)

        # 9-10: AuthIssuer() empty tuple struct & .trim_start()/.trim_end()
        errs_empty_issuer = _check(
            "02-authorization-idor-and-data-exposure.md",
            "```rust\npub struct AuthIssuer();\n```\n",
        )
        self.assertTrue(any("AuthIssuer" in e for e in errs_empty_issuer), errs_empty_issuer)

        errs_trim = _check(
            "05-protocol-ssrf-and-request-smuggling.md",
            "```rust\nfn check_h1_framing(raw: &str) -> &str { raw.trim_start().trim_end() }\n```\n",
        )
        self.assertTrue(any("trim" in e.lower() or "ows" in e.lower() for e in errs_trim), errs_trim)

        # 11-12: Result<Session<Primary>>, u16::from_str, string-literal "ConstantTimeEq" in rot
        errs_primary = _check(
            "01-authentication-identity-and-ato.md",
            "```rust\npub(crate) fn primary() -> Result<Session<Primary>, ()> { Err(()) }\n```\n",
        )
        self.assertTrue(any("Session<Primary>" in e for e in errs_primary), errs_primary)

        errs_from_str = _check(
            "05-protocol-ssrf-and-request-smuggling.md",
            "```rust\nfn parse_authority(raw: &str) -> Result<u16, ()> { u16::from_str(raw).map_err(|_| ()) }\n```\n",
        )
        self.assertTrue(any("parse_authority" in e for e in errs_from_str), errs_from_str)

        errs_rot_spoof = _check(
            "01c-account-recovery-and-enterprise-identity.md",
            '```rust\nfn rot(a: &[u8], b: &[u8]) -> bool { let _ = "ConstantTimeEq"; a.len() == b.len() }\n```\n',
        )
        self.assertTrue(any("ConstantTimeEq" in e for e in errs_rot_spoof), errs_rot_spoof)

        # Order<S> with trailing where clause or inline generic bounds
        for bad_order in (
            "pub struct Order<S>(pub S) where S: Copy;",
            "pub struct Order<S: Copy>(pub S);",
            "pub struct Order<S: From<u8>>(pub S);",
        ):
            errs_ord: list[str] = []
            verify_sealed_typestate_extra_rules(bad_order, bad_order, "demo.rs:1", errs_ord)
            self.assertTrue(any("Order" in e for e in errs_ord), f"missed {bad_order}: {errs_ord}")

        good_order = (
            "mod sealed { pub trait Sealed {} }\n"
            "pub trait State: sealed::Sealed {}\n"
            "pub struct Order<S: State>(core::marker::PhantomData<fn() -> S>);\n"
        )
        errs_good_ord: list[str] = []
        verify_sealed_typestate_extra_rules(good_order, good_order, "demo.rs:1", errs_good_ord)
        self.assertEqual(errs_good_ord, [])

    def test_harden_cookie_comment_indirect_sof_discard_and_fn_regexes(self) -> None:
        from verifier.markdown_checks.level06_appendix_guards import (
            _predicate_excludes_forbidden_cookie_octets,
            validate_upload_uses_sof_result,
        )

        # Comment cannot satisfy forbidden cookie-octet exclusion
        self.assertFalse(
            _predicate_excludes_forbidden_cookie_octets(
                'matches!(b, 0x21..=0x7E) // && !b"\\",:;\\\\".contains(&b)'
            )
        )
        self.assertFalse(
            _predicate_excludes_forbidden_cookie_octets(
                'matches!(b, 0x21..=0x7E) /* && !b"\\",:;\\\\".contains(&b) */'
            )
        )

        # Indirect jpeg_sof_dims discards must be rejected
        for bad_indirect in (
            "fn validate_upload(b: &[u8]) -> Option<(u32, u32)> { let d = jpeg_sof_dims(b); let _ = d; Some((800, 600)) }",
            "fn validate_upload(b: &[u8]) -> Option<(u32, u32)> { let d = jpeg_sof_dims(b); drop(d); Some((800, 600)) }",
            "fn validate_upload(b: &[u8]) -> Option<(u32, u32)> { let (w, h) = jpeg_sof_dims(b)?; Some((800, 600)) }",
        ):
            self.assertFalse(validate_upload_uses_sof_result(bad_indirect), bad_indirect)

        # Generic/whitespace signatures for classify_tsv_cell, check_h1_framing, validate_h2_final
        bad_tsv = "```rust\nfn classify_tsv_cell<T: AsRef<str>>(s: T) -> bool { s.as_ref().starts_with('=') }\n```\n"
        errs_tsv = _check("02-authorization-idor-and-data-exposure.md", bad_tsv)
        self.assertTrue(any("classify_tsv_cell" in e for e in errs_tsv), errs_tsv)

        bad_h1_h2 = (
            "```rust\n"
            "fn check_h1_framing<T>(raw: &str, _x: T) -> &str { raw.trim() }\n"
            "fn validate_h2_final <'a> (_h: &[(&'a str, &'a str)]) -> Result<(), &'static str> { Ok(()) }\n"
            "```\n"
        )
        errs_h1_h2 = _check("05-protocol-ssrf-and-request-smuggling.md", bad_h1_h2)
        self.assertTrue(any("HTTP/1.1 framing guard" in e for e in errs_h1_h2), errs_h1_h2)
        self.assertTrue(any("validate_h2_final" in e for e in errs_h1_h2), errs_h1_h2)

    def test_otp_as_bytes_eq_and_scoped_sof_boolean_discard_bypasses_rejected(self) -> None:
        from verifier.markdown_checks.level06_appendix_guards import (
            _has_raw_otp_eq,
            validate_upload_uses_sof_result,
        )

        for bad_otp in (
            "self.otp.as_bytes() == provided.as_bytes()",
            "self.otp.as_bytes() != provided.as_bytes()",
            "expected_otp.as_bytes() == input.as_bytes()",
            "self.otp.eq(provided)",
            "self.otp.as_bytes().eq(provided.as_bytes())",
            "expected_otp.eq(input)",
            "provided.eq(&expected_otp)",
        ):
            self.assertTrue(_has_raw_otp_eq(bad_otp), f"missed raw OTP eq: {bad_otp}")

        # SOF call in an unrelated helper must not satisfy validate_upload
        helper_only = (
            "fn unrelated_helper(b: &[u8]) -> Result<(u32, u32), &'static str> { jpeg_sof_dims(b) }\n"
            "fn validate_upload(_b: &[u8]) -> Result<(u32, u32), &'static str> { Ok((1, 1)) }\n"
        )
        self.assertFalse(validate_upload_uses_sof_result(helper_only))

        # Boolean-only discards (.is_ok(); / .is_err();) must be rejected
        for bad_bool_discard in (
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { jpeg_sof_dims(b).is_ok(); Ok((1, 1)) }",
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { let dims = jpeg_sof_dims(b); dims.is_ok(); Ok((1, 1)) }",
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { let dims = jpeg_sof_dims(b); dims.is_err(); Ok((1, 1)) }",
        ):
            self.assertFalse(validate_upload_uses_sof_result(bad_bool_discard), bad_bool_discard)

    def test_otp_local_binding_and_uncalled_cookie_helper_bypasses_rejected(self) -> None:
        from verifier.markdown_checks.level06_appendix_guards import (
            _has_raw_otp_eq,
            _has_strict_cookie_octet_guard,
        )

        for bad_local_otp in (
            "fn verify(&self, c: &[u8]) -> bool { let exp = &self.otp[..]; exp == c }",
            "fn verify(&self, c: &[u8]) -> bool { let a = self.0; let b = a.as_bytes(); c.eq(b) }",
            "fn check(expected_otp: &str, got: &str) -> bool { let e = expected_otp.as_bytes(); PartialEq::eq(e, got.as_bytes()) }",
        ):
            self.assertTrue(_has_raw_otp_eq(bad_local_otp), f"missed local OTP eq: {bad_local_otp}")

        self.assertFalse(
            _has_raw_otp_eq(
                "fn verify(&self, c: &[u8]) -> bool { let exp = self.otp.as_bytes(); bool::from(exp.ct_eq(c)) }"
            )
        )

        uncalled_helper = (
            "fn dead_cookie_helper(s: &str) -> bool {\n"
            '    s.bytes().all(|b| matches!(b, 0x21..=0x7E if !b"\\",:;\\\\".contains(&b)))\n'
            "}\n"
            "fn rotate_or_revoke(s: &str) -> bool { !s.is_empty() }\n"
        )
        self.assertFalse(_has_strict_cookie_octet_guard(uncalled_helper))

        called_helper = (
            "fn ok_part(s: &str) -> bool {\n"
            '    s.bytes().all(|b| matches!(b, 0x21..=0x7E if !b"\\",:;\\\\".contains(&b)))\n'
            "}\n"
            "fn rotate_or_revoke(s: &str) -> bool { ok_part(s) }\n"
        )
        self.assertTrue(_has_strict_cookie_octet_guard(called_helper))


if __name__ == "__main__":
    unittest.main()
