#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 09)."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402


class TestRustFileSecurityDriftGuardrailsPart2(unittest.TestCase):
    def test_rejects_caller_supplied_scope_slice_params_in_lessons_examples_and_exercises(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            def make_block(body: str, info: str = "rust,ignore") -> verify_course.CodeBlock:
                lesson = root / "level-05-web-and-databases" / "01c-graphql-in-rust-and-security.md"
                lesson.parent.mkdir(parents=True, exist_ok=True)
                return verify_course.CodeBlock(
                    file_path=lesson,
                    line_no=20,
                    fence_len=3,
                    info=info,
                    body=body,
                )

            # 1. Negative cases in examples/ and exercises/ `.rs` files
            bad_rs = """
pub fn authorize_field_with_scopes(
    field: &str,
    caller_scopes: &[&str],
) -> Result<(), ()> {
    let _ = (field, caller_scopes);
    Ok(())
}

pub fn require_field_scope(
    _field: &str,
    _required_scope: &str,
    _caller_scopes: &[&str],
) -> Result<(), ()> {
    Ok(())
}

pub fn authorize_admin(user_scopes: &[String], permissions: Vec<String>) -> bool {
    !user_scopes.is_empty() && !permissions.is_empty()
}

pub fn require_admin_scope<'a>(grants: &'a [&'a str]) -> bool {
    !grants.is_empty()
}
"""
            for rel in (
                "examples/graphql-guard-primitives/src/authz.rs",
                "exercises/ex-05-web-db/src/graphql_guard.rs",
            ):
                rs_file = root / rel
                rs_file.parent.mkdir(parents=True, exist_ok=True)
                errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, bad_rs, root, errors
                )
                self.assertTrue(
                    any("`authorize_field_with_scopes`" in e and "`caller_scopes`" in e for e in errors),
                    errors,
                )
                self.assertTrue(
                    any("`require_field_scope`" in e and "`_caller_scopes`" in e for e in errors),
                    errors,
                )
                self.assertTrue(
                    any("`authorize_admin`" in e and "`user_scopes`" in e for e in errors),
                    errors,
                )
                self.assertTrue(
                    any("`authorize_admin`" in e and "`permissions`" in e for e in errors),
                    errors,
                )
                self.assertTrue(
                    any("`require_admin_scope`" in e and "`grants`" in e for e in errors),
                    errors,
                )

            # 2. Negative case in a positive lesson markdown block
            bad_block = make_block(
                "pub fn require_field_scope(field: &str, scopes: &[&str]) -> bool {\n"
                "    !field.is_empty() && !scopes.is_empty()\n"
                "}\n",
            )
            block_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(bad_block, root, block_errors)
            self.assertEqual(len(block_errors), 1, block_errors)
            self.assertIn("`require_field_scope`", block_errors[0])
            self.assertIn("`scopes`", block_errors[0])

            # 3. Positive case: sealed ActorContext parameter passes cleanly
            good_rs = """
pub fn authorize_field(
    type_name: &str,
    field_name: &str,
    actor: &ActorContext<'_>,
) -> Result<(), ()> {
    let _ = (type_name, field_name, actor);
    Ok(())
}

pub fn require_field_scope(
    field: &str,
    required_scope: &str,
    actor: &ActorContext<'_>,
) -> Result<(), ()> {
    let _ = (field, required_scope, actor);
    Ok(())
}
"""
            good_rs_file = root / "examples" / "graphql-guard-primitives" / "src" / "authz.rs"
            good_rs_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                good_rs_file, good_rs, root, good_rs_errors
            )
            self.assertEqual(good_rs_errors, [])

            good_block = make_block(good_rs)
            good_block_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, good_block_errors)
            self.assertEqual(good_block_errors, [])

            # 4. Exemptions preserved: `// ❌`, `compile_fail`, `tests/ui/`, and `// security-drift-lint: allow`
            near_miss_block = make_block(
                "// ❌ intentional vulnerable demo\n"
                "pub fn require_field_scope(field: &str, caller_scopes: &[&str]) -> bool {\n"
                "    !field.is_empty() && !caller_scopes.is_empty()\n"
                "}\n",
            )
            compile_fail_block = make_block(
                "pub fn require_field_scope(field: &str, caller_scopes: &[&str]) -> bool { false }\n",
                info="rust,compile_fail",
            )
            exempt_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(near_miss_block, root, exempt_errors)
            verify_course.verify_security_drift_guardrails(compile_fail_block, root, exempt_errors)
            self.assertEqual(exempt_errors, [])

            ui_file = root / "examples" / "demo" / "tests" / "ui" / "forged_scopes.rs"
            ui_file.parent.mkdir(parents=True, exist_ok=True)
            verify_course.verify_rust_file_security_drift_guardrails(
                ui_file, bad_rs, root, exempt_errors
            )
            allow_rs = (
                "pub fn require_field_scope(\n"
                "    field: &str,\n"
                "    caller_scopes: &[&str], // security-drift-lint: allow\n"
                ") -> bool { !field.is_empty() && !caller_scopes.is_empty() }\n"
            )
            verify_course.verify_rust_file_security_drift_guardrails(
                good_rs_file, allow_rs, root, exempt_errors
            )
            self.assertEqual(exempt_errors, [])

    def test_typestate_structural_sealed_traits_reject_custom_and_arbitrary_unit_markers(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-09-crypto-pqc" / "src" / "custom_sealed.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            bad_custom_sealed = """
use std::marker::PhantomData;

mod sealed {
    pub trait SealedSessionState {}
    pub trait ArbitraryDomainMarker {}
}

pub trait SessionState: sealed::SealedSessionState {}
pub trait KeyDomain: sealed::ArbitraryDomainMarker {}

pub struct Active;
pub struct Hs256Domain;

impl sealed::SealedSessionState for Active {}
impl sealed::ArbitraryDomainMarker for Hs256Domain {}

pub struct SessionKey<S: SessionState> {
    _state: PhantomData<fn() -> S>,
}
"""
            bad_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, bad_custom_sealed, root, bad_errors
            )
            self.assertTrue(any("'Active'" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("'Hs256Domain'" in e for e in bad_errors), bad_errors)

            good_custom_sealed = bad_custom_sealed.replace(
                "pub struct Active;", "pub struct Active(());"
            ).replace("pub struct Hs256Domain;", "pub struct Hs256Domain(());")
            good_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, good_custom_sealed, root, good_errors
            )
            self.assertEqual(good_errors, [])

    def test_rs_file_masks_string_decoys_while_preserving_at_jwt_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-06-web-security" / "src" / "masked.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            safe_with_decoys = (
                "pub fn test_fixture() -> &'static str {\n"
                '    let _ = "use pasetors::ImplicitAssertion;";\n'
                '    let _ = r#"trait RevocationStore { fn is_revoked_at(&self) -> bool; }"#;\n'
                '    let _ = "pub struct VerifiedToken(pub String);";\n'
                '    /* if header.typ.as_deref() != Some("at+jwt") {} */\n'
                '    "ok"\n'
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, safe_with_decoys, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            with_real_at_jwt = (
                safe_with_decoys
                + '\npub fn bad_typ(header_typ: Option<&str>) -> bool { header.typ.as_deref() == Some("at+jwt") }\n'
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, with_real_at_jwt, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("header.typ", bad_errors[0])

class TestRecursiveFailClosedExerciseSecurityParity(unittest.TestCase):
    def test_recursive_submodules_satisfy_exercise_security_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex06_nested = root / "exercises" / "ex-06-web-security" / "src" / "cors" / "ports.rs"
            ex06_nested.parent.mkdir(parents=True, exist_ok=True)
            ex06_nested.write_text('let _ = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_jwks = root / "exercises" / "ex-05-web-db" / "src" / "auth" / "jwks.rs"
            ex05_jwks.parent.mkdir(parents=True, exist_ok=True)
            ex05_jwks.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n',
                encoding="utf-8",
            )
            ex05_jwt = root / "exercises" / "ex-05-web-db" / "src" / "auth" / "jwt.rs"
            ex05_jwt.write_text(
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )

            ex09_nested = root / "exercises" / "ex-09-constant-time" / "src" / "tokens" / "jwt.rs"
            ex09_nested.parent.mkdir(parents=True, exist_ok=True)
            ex09_text = (
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n"
            )
            ex09_nested.write_text(ex09_text, encoding="utf-8")
            ex09_tests = root / "exercises" / "ex-09-constant-time" / "tests" / "tokens.rs"
            ex09_tests.parent.mkdir(parents=True, exist_ok=True)
            ex09_tests.write_text(ex09_text, encoding="utf-8")

            ex10_nested = root / "exercises" / "ex-10-nostd-mmio" / "src" / "nostd" / "mod.rs"
            ex10_nested.parent.mkdir(parents=True, exist_ok=True)
            ex10_nested.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n"
                "pub const IPPROTO_AH: u8 = 51;\n"
                "pub const ETH_P_8021AD: u16 = 0x88A8;\n"
                "pub const ETH_P_QINQ1: u16 = 0x9100;\n"
                "pub const ETH_P_ARP: u16 = 0x0806;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "pub const ICMP_MIN_HLEN: usize = 4;\n"
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀', 0x8847u16, 0x8864u16, PathError::ControlChar); }\n",
                encoding="utf-8",
            )

            ex11_nested = root / "exercises" / "ex-11-hardening" / "src" / "hardening" / "mod.rs"
            ex11_nested.parent.mkdir(parents=True, exist_ok=True)
            ex11_nested.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )

            ex20_nested = root / "exercises" / "ex-20-network-edge" / "src" / "edge" / "mod.rs"
            ex20_nested.parent.mkdir(parents=True, exist_ok=True)
            ex20_nested.write_text(
                "pub fn is_rfc6598_cgnat() {}\n"
                "pub fn ipv4_prefix_contains() {}\n"
                "pub fn parse_icmp_frag_needed_mtu() {}\n"
                "pub fn parse_icmpv6_packet_too_big_mtu() {}\n"
                "pub fn allocate_cgnat_port() {}\n"
                "pub fn select_bgp_best_route() {}\n"
                "pub fn decode_dns_name_bounded() {}\n"
                "pub fn evaluate_cdn_cache_action() {}\n"
                "pub fn parse_quic_varint() {}\n"
                "pub fn check_udp_amplification() {}\n"
                "pub fn admit_quic_zero_rtt() {}\n"
                "pub fn validate_http1_framing() {}\n"
                "pub fn sanitize_forwarded_for() {}\n"
                "pub fn select_p2c_backend() {}\n"
                "pub fn check_tls13_downgrade_sentinel() {}\n"
                "pub fn lookup_wireguard_peer() {}\n"
                "pub fn compute_tunnel_inner_mtu() {}\n"
                "pub fn evaluate_stateful_egress() {}\n"
                "pub fn score_waf_anomaly() {}\n"
                "pub fn allow_gateway_egress() {}\n"
                "pub fn validate_xmlrpc_no_xxe() {}\n"
                "pub fn decode_proto_varint() {}\n"
                "pub fn mqtt_topic_matches() {}\n"
                "pub fn decide_queue_disposition() {}\n"
                "pub fn build_saga_compensation_plan() {}\n"
                "pub fn check_s3_presigned_scope() {}\n"
                "pub fn evaluate_edge_ingress() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, errors)
            self.assertEqual(errors, [])

            # Commented-out symbol in ex-20-network-edge must not satisfy lexed parity check.
            ex20_nested.write_text(
                ex20_nested.read_text(encoding="utf-8").replace(
                    "pub fn evaluate_edge_ingress() {}",
                    "// pub fn evaluate_edge_ingress() {}",
                ),
                encoding="utf-8",
            )
            comment_errors: list[str] = []
            verify_course.verify_exercise_security_parity(
                root, comment_errors, scoped_crates={"ex-20-network-edge"}
            )
            self.assertTrue(
                any("evaluate_edge_ingress" in e for e in comment_errors),
                comment_errors,
            )

    def test_missing_or_empty_exercise_src_dirs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, errors)
            self.assertEqual(len(errors), 7)
            self.assertTrue(any("ex-06-web-security/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-05-web-db/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-09-constant-time/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-09-constant-time/tests" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-10-nostd-mmio/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-11-hardening/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-20-network-edge/src" in e and "missing" in e for e in errors))

            # Empty src dirs (no .rs files) also fail closed.
            (root / "exercises" / "ex-06-web-security" / "src").mkdir(parents=True, exist_ok=True)
            (root / "exercises" / "ex-09-constant-time" / "src").mkdir(parents=True, exist_ok=True)
            (root / "exercises" / "ex-09-constant-time" / "tests").mkdir(parents=True, exist_ok=True)
            (root / "exercises" / "ex-10-nostd-mmio" / "src").mkdir(parents=True, exist_ok=True)
            (root / "exercises" / "ex-11-hardening" / "src").mkdir(parents=True, exist_ok=True)
            (root / "exercises" / "ex-20-network-edge" / "src").mkdir(parents=True, exist_ok=True)
            empty_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, empty_errors)
            self.assertEqual(len(empty_errors), 7)
            self.assertTrue(any("ex-06-web-security/src" in e for e in empty_errors))
            self.assertTrue(any("ex-09-constant-time/src" in e for e in empty_errors))
            self.assertTrue(any("ex-10-nostd-mmio/src" in e for e in empty_errors))
            self.assertTrue(any("ex-11-hardening/src" in e for e in empty_errors))
            self.assertTrue(any("ex-20-network-edge/src" in e for e in empty_errors))

class TestRustFileTypestateCompliance(unittest.TestCase):
    def test_compliant_crate_file_passes_without_inline_mod_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-02-auth-fsm" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            code = """
use std::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait State: sealed::Sealed {}
pub struct Locked(());
pub struct Unlocked(());
impl sealed::Sealed for Locked {}
impl sealed::Sealed for Unlocked {}
impl State for Locked {}
impl State for Unlocked {}
pub struct Door<S: State> {
    id: u64,
    _state: PhantomData<fn() -> S>,
}
impl Door<Locked> {
    pub fn unlock(self) -> Door<Unlocked> {
        Door { id: self.id, _state: PhantomData }
    }
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, code, root, errors)
            self.assertEqual(errors, [])

    def test_crate_file_rejects_pub_fields_bare_phantom_and_unsealed_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-02-typestate" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            bad_code = """
use std::marker::PhantomData;
pub struct Locked;
pub struct Unlocked;
pub struct Door<S> {
    pub id: u64,
    _state: PhantomData<S>,
}
impl Door<Locked> {
    pub fn unlock(self) -> Door<Unlocked> {
        Door { id: self.id, _state: PhantomData }
    }
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, bad_code, root, errors)
            self.assertEqual(len(errors), 3)
            self.assertTrue(any("must not expose `pub` fields" in e for e in errors))
            self.assertTrue(any("PhantomData<S>" in e for e in errors))
            self.assertTrue(any("`mod sealed` state trait" in e for e in errors))

    def test_crate_file_preserves_ui_and_allow_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_code = "pub struct A; pub struct B; pub struct M<S> { pub x: u8, _s: PhantomData<S> } impl M<A> {}\n"

            ui_file = root / "examples" / "level-03-derive" / "tests" / "ui" / "fail.rs"
            ui_file.parent.mkdir(parents=True)
            ui_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(ui_file, bad_code, root, ui_errors)
            self.assertEqual(ui_errors, [])

            allow_file = root / "examples" / "demo" / "src" / "lib.rs"
            allow_file.parent.mkdir(parents=True)
            allow_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                allow_file, f"// typestate-lint: allow-file\n{bad_code}", root, allow_errors
            )
            self.assertTrue(
                any("typestate-lint: allow-file" in e and "forbidden" in e for e in allow_errors),
                allow_errors,
            )

            doc_only = (
                "/// ```compile_fail\n"
                "/// pub struct M<S> { pub x: u8, _s: PhantomData<S> }\n"
                "/// impl M<A> {}\n"
                "/// ```\n"
                "pub fn ok() {}\n"
            )
            doc_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(allow_file, doc_only, root, doc_errors)
            self.assertEqual(doc_errors, [])

    def test_crate_file_single_line_allow_does_not_exempt_other_unhardened_structs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-02-auth-fsm" / "src" / "mixed.rs"
            rs_file.parent.mkdir(parents=True)
            mixed_code = """
use std::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait State: sealed::Sealed {}
pub struct Locked(());
pub struct Unlocked(());
impl sealed::Sealed for Locked {}
impl sealed::Sealed for Unlocked {}
impl State for Locked {}
impl State for Unlocked {}
pub struct ExemptedDoor<S: State> {
    pub id: u64, // typestate-lint: allow
    _state: PhantomData<fn() -> S>,
}
pub struct UnhardenedDoor<S> {
    pub id: u64,
    _state: PhantomData<S>,
}
impl UnhardenedDoor<Locked> {
    pub fn unlock(self) -> UnhardenedDoor<Unlocked> {
        UnhardenedDoor { id: self.id, _state: PhantomData }
    }
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, mixed_code, root, errors)
            self.assertEqual(len(errors), 3)
            self.assertTrue(all("UnhardenedDoor" in e for e in errors))
            self.assertFalse(any("ExemptedDoor" in e for e in errors))
            self.assertTrue(any("must not expose `pub` fields" in e for e in errors))
            self.assertTrue(any("PhantomData<S>" in e for e in errors))
            self.assertTrue(any("`mod sealed` state trait" in e for e in errors))

            allow_file_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, f"// typestate-lint: allow-file\n{mixed_code}", root, allow_file_errors
            )
            self.assertTrue(
                any("typestate-lint: allow-file" in e and "forbidden" in e for e in allow_file_errors),
                allow_file_errors,
            )

    def test_crate_file_ignores_marker_literals_and_rejects_block_comment_sealed_and_real_markers(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-02-typestate" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            code_with_literals = """
use std::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait State: sealed::Sealed {}
pub struct Locked(());
pub struct Unlocked(());
impl sealed::Sealed for Locked {}
impl sealed::Sealed for Unlocked {}
impl State for Locked {}
impl State for Unlocked {}
pub struct Door<'a, S: State> {
    label: &'a str,
    _state: PhantomData<fn() -> S>,
}
impl<'a> Door<'a, Locked> {
    pub fn check_fixtures() {
        let _s = "pub struct Unlocked(pub ());";
        let _r = r#"pub struct Locked;"#;
        let _b = b"pub struct Unlocked {}";
        let _br = br#"pub struct Locked();"#;
        let _c = c"pub struct Unlocked(pub ());";
        let _cr = cr#"pub struct Locked;"#;
        let _open = '{';
        let _close = '}';
    }
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, code_with_literals, root, errors
            )
            self.assertEqual(errors, [])

            # Block-commented `mod sealed` decoy must fail.
            block_comment_sealed = code_with_literals.replace(
                "mod sealed { pub trait Sealed {} }",
                "/* mod sealed { pub trait Sealed {} } */",
                1,
            )
            decoy_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, block_comment_sealed, root, decoy_errors
            )
            self.assertTrue(
                any("`mod sealed`" in e and "Door" in e for e in decoy_errors),
                decoy_errors,
            )

            # Real regression outside string literals must still fail.
            real_bad = code_with_literals.replace(
                "pub struct Unlocked(());", "pub struct Unlocked(pub ());", 1
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, real_bad, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("Unlocked", bad_errors[0])

if __name__ == "__main__":
    unittest.main()
