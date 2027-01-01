//! مسابر الخصوصية الخارجية (`E0451`) لحزمة `ex-09-constant-time`.

use ex_guard_kit::DrillSuite;

const VERIFIED_GATEWAY_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::milestone::VerifiedGatewayRequest;

pub fn forge_gateway_request() {
    let _forged = VerifiedGatewayRequest {
        flags: 0,
        kid: "forged-kid",
        issuer: "https://evil.example",
        command_payload: b"cmd",
        hybrid_transcript_len: 0,
    };
}
"#;

const SECRET_BUF_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::SecretBuf;

pub fn forge_secret_buf() {
    let _forged = SecretBuf { 0: [0xAA; 4] };
}
"#;

const PASETO_V4_FRAME_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::tokens::{PasetoV4Frame, PasetoV4Purpose};

pub fn forge_paseto_v4_frame() {
    let _forged = PasetoV4Frame {
        purpose: PasetoV4Purpose::Local,
        payload: "",
        footer: Some("bad=footer"),
    };
}
"#;

const PASETO_V4_FRAME_PURPOSE_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::tokens::PasetoV4Frame;

pub fn read_purpose(frame: &PasetoV4Frame<'_>) {
    let _ = &frame.purpose;
}
"#;

const PASETO_V4_FRAME_PAYLOAD_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::tokens::PasetoV4Frame;

pub fn read_payload(frame: &PasetoV4Frame<'_>) {
    let _ = &frame.payload;
}
"#;

const PASETO_V4_FRAME_FOOTER_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::tokens::PasetoV4Frame;

pub fn read_footer(frame: &PasetoV4Frame<'_>) {
    let _ = &frame.footer;
}
"#;

const JWT_POLICY_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::tokens::JwtPolicy;

pub fn forge_jwt_policy() {
    let _forged = JwtPolicy {
        expected_iss: "",
        expected_aud: "",
        now_unix: 0,
        leeway_secs: u64::MAX,
        max_token_age_secs: 0,
    };
}
"#;

const GATEWAY_POLICY_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::milestone::GatewayPolicy;
use ex_09_constant_time::tokens::JwtPolicy;

pub fn forge_gateway_policy(jwt_policy: JwtPolicy<'_>) {
    let _forged = GatewayPolicy {
        pinned_kid: "",
        jwt_policy,
        expected_pkce_digest: &[0u8; 32],
    };
}
"#;

const HYBRID_SESSION_CONTEXT_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::SecretBuf;
use ex_09_constant_time::milestone::HybridSessionContext;

pub fn forge_hybrid_session_context(
    classical_ss: &SecretBuf<32>,
    pqc_ss: &SecretBuf<32>,
    session_key: &SecretBuf<32>,
) {
    let _forged = HybridSessionContext {
        suite_label: b"forged",
        classical_ss,
        pqc_ss,
        pqc_ciphertext: b"ct",
        session_key,
    };
}
"#;

const HYBRID_POLICY_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::pqc::HybridPolicy;

pub fn forge_hybrid_policy() {
    let _forged = HybridPolicy {
        suite_id: 0,
        x25519_ok: false,
        mlkem_ok: false,
        require_pqc: false,
    };
}
"#;

const CHECKED_PROGRAM_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::binary_vm::{CheckedProgram, Op};

pub fn forge_checked_program() {
    let ops: &[Op] = &[];
    let _forged = CheckedProgram { 0: ops };
}
"#;

const FRAME_HEADER_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::framing::FrameHeader;

pub fn forge_frame_header() {
    let _forged = FrameHeader {
        version: 99,
        flags: 0xFF,
        payload_len: 2048,
    };
}
"#;

const BOUNDED_FRAME_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::framing::{BoundedFrame, FrameHeader};

pub fn forge_bounded_frame(header: FrameHeader) {
    let _forged = BoundedFrame {
        header,
        payload: b"extra",
    };
}
"#;

fn crate_privacy_probe_suite() -> DrillSuite {
    DrillSuite::new("ex_09_crate_privacy", env!("CARGO_MANIFEST_DIR"))
        .expect_external_compile_fail(
            "src/milestone.rs",
            "error[E0451]",
            "flags",
            VERIFIED_GATEWAY_PRIVACY_PROBE,
            "انتهاك تغليف VerifiedGatewayRequest (فشل فحص E0451): يجب أن تبقى جميع حقول VerifiedGatewayRequest خاصة لمنع التزوير الخارجي.",
        )
        .expect_external_compile_fail(
            "src/milestone.rs",
            "error[E0451]",
            "pinned_kid",
            GATEWAY_POLICY_PRIVACY_PROBE,
            "انتهاك تغليف GatewayPolicy (فشل فحص E0451): يجب أن تبقى جميع حقول GatewayPolicy خاصة لمنع تزوير سياسة البوابة.",
        )
        .expect_external_compile_fail(
            "src/milestone.rs",
            "error[E0451]",
            "suite_label",
            HYBRID_SESSION_CONTEXT_PRIVACY_PROBE,
            "انتهاك تغليف HybridSessionContext (فشل فحص E0451): يجب أن تبقى جميع حقول HybridSessionContext خاصة لمنع كشف أو تزوير سياق الجلسة الهجينة.",
        )
        .expect_external_compile_fail(
            "src/lib.rs",
            "error[E0451]",
            "SecretBuf",
            SECRET_BUF_PRIVACY_PROBE,
            "انتهاك تغليف SecretBuf (فشل فحص E0451): يجب أن يبقى الحقل الداخلي في SecretBuf خاصًا لمنع كشف البايتات مباشرة.",
        )
        .expect_external_compile_fail(
            "src/tokens.rs",
            "error[E0451]",
            "PasetoV4Frame",
            PASETO_V4_FRAME_PRIVACY_PROBE,
            "انتهاك تغليف PasetoV4Frame (فشل فحص E0451): يجب أن تبقى جميع حقول PasetoV4Frame خاصة لمنع تزوير إطار PASETO.",
        )
        .expect_external_compile_fail(
            "src/tokens.rs",
            "error[E0616]",
            "purpose",
            PASETO_V4_FRAME_PURPOSE_PROBE,
            "انتهاك تغليف PasetoV4Frame (فشل فحص E0616): يجب أن يبقى الحقل purpose في PasetoV4Frame خاصًا.",
        )
        .expect_external_compile_fail(
            "src/tokens.rs",
            "error[E0616]",
            "payload",
            PASETO_V4_FRAME_PAYLOAD_PROBE,
            "انتهاك تغليف PasetoV4Frame (فشل فحص E0616): يجب أن يبقى الحقل payload في PasetoV4Frame خاصًا.",
        )
        .expect_external_compile_fail(
            "src/tokens.rs",
            "error[E0616]",
            "footer",
            PASETO_V4_FRAME_FOOTER_PROBE,
            "انتهاك تغليف PasetoV4Frame (فشل فحص E0616): يجب أن يبقى الحقل footer في PasetoV4Frame خاصًا.",
        )
        .expect_external_compile_fail(
            "src/tokens.rs",
            "error[E0451]",
            "expected_iss",
            JWT_POLICY_PRIVACY_PROBE,
            "انتهاك تغليف JwtPolicy (فشل فحص E0451): يجب أن تبقى جميع حقول JwtPolicy خاصة لمنع تزوير سياسة JWT.",
        )
        .expect_external_compile_fail(
            "src/pqc.rs",
            "error[E0451]",
            "suite_id",
            HYBRID_POLICY_PRIVACY_PROBE,
            "انتهاك تغليف HybridPolicy (فشل فحص E0451): يجب أن تبقى جميع حقول HybridPolicy خاصة لمنع تزوير سياسة الهجين.",
        )
        .expect_external_compile_fail(
            "src/binary_vm.rs",
            "error[E0451]",
            "CheckedProgram",
            CHECKED_PROGRAM_PRIVACY_PROBE,
            "انتهاك تغليف CheckedProgram (فشل فحص E0451): يجب أن تبقى شريحة التعليمات الداخلية في CheckedProgram خاصة لمنع تجاوز التحقق السكوني.",
        )
        .expect_external_compile_fail(
            "src/framing.rs",
            "error[E0451]",
            "version",
            FRAME_HEADER_PRIVACY_PROBE,
            "انتهاك تغليف FrameHeader (فشل فحص E0451): يجب أن تبقى جميع حقول FrameHeader خاصة لمنع تزوير ترويسة غير محقَّقة.",
        )
        .expect_external_compile_fail(
            "src/framing.rs",
            "error[E0451]",
            "header",
            BOUNDED_FRAME_PRIVACY_PROBE,
            "انتهاك تغليف BoundedFrame (فشل فحص E0451): يجب أن تبقى جميع حقول BoundedFrame خاصة لمنع تزوير إطار غير محقَّق.",
        )
}

const EX09_PRIVATE_STUB: &str = r#"
pub struct SecretBuf<const N: usize>([u8; N]);
pub mod milestone {
    use crate::SecretBuf;
    use crate::tokens::JwtPolicy;
    pub struct VerifiedGatewayRequest<'a> {
        flags: u8,
        kid: &'a str,
        issuer: &'a str,
        command_payload: &'a [u8],
        hybrid_transcript_len: usize,
    }
    pub struct GatewayPolicy<'a> {
        pinned_kid: &'a str,
        jwt_policy: JwtPolicy<'a>,
        expected_pkce_digest: &'a [u8; 32],
    }
    pub struct HybridSessionContext<'a> {
        suite_label: &'a [u8],
        classical_ss: &'a SecretBuf<32>,
        pqc_ss: &'a SecretBuf<32>,
        pqc_ciphertext: &'a [u8],
        session_key: &'a SecretBuf<32>,
    }
}
pub mod tokens {
    pub enum PasetoV4Purpose { Local, Public }
    pub struct PasetoV4Frame<'a> {
        purpose: PasetoV4Purpose,
        payload: &'a str,
        footer: Option<&'a str>,
    }
    pub struct JwtPolicy<'a> {
        expected_iss: &'a str,
        expected_aud: &'a str,
        now_unix: u64,
        leeway_secs: u64,
        max_token_age_secs: u64,
    }
}
pub mod pqc {
    pub struct HybridPolicy {
        suite_id: u16,
        x25519_ok: bool,
        mlkem_ok: bool,
        require_pqc: bool,
    }
}
pub mod binary_vm {
    pub enum Op { Halt }
    pub struct CheckedProgram<'a>(&'a [Op]);
}
pub mod framing {
    pub struct FrameHeader {
        version: u8,
        flags: u8,
        payload_len: u16,
    }
    pub struct BoundedFrame<'a> {
        header: FrameHeader,
        payload: &'a [u8],
    }
}
"#;

fn apply_stub_replacements(replacements: &[(&str, &str)]) -> String {
    replacements
        .iter()
        .fold(EX09_PRIVATE_STUB.to_owned(), |acc, (from, to)| {
            acc.replace(from, to)
        })
}

fn exposed_field_probe_cases() -> Vec<(&'static str, String)> {
    const SPECS: &[(&str, &[(&str, &str)])] = &[
        (
            "VerifiedGatewayRequest",
            &[
                ("flags: u8,\n        kid:", "pub flags: u8,\n        kid:"),
                ("kid: &'a str,", "pub kid: &'a str,"),
                ("issuer: &'a str,", "pub issuer: &'a str,"),
                (
                    "command_payload: &'a [u8],",
                    "pub command_payload: &'a [u8],",
                ),
                (
                    "hybrid_transcript_len: usize,",
                    "pub hybrid_transcript_len: usize,",
                ),
            ],
        ),
        (
            "GatewayPolicy",
            &[
                ("pinned_kid: &'a str,", "pub pinned_kid: &'a str,"),
                (
                    "jwt_policy: JwtPolicy<'a>,",
                    "pub jwt_policy: JwtPolicy<'a>,",
                ),
                (
                    "expected_pkce_digest: &'a [u8; 32],",
                    "pub expected_pkce_digest: &'a [u8; 32],",
                ),
            ],
        ),
        (
            "HybridSessionContext",
            &[
                ("suite_label: &'a [u8],", "pub suite_label: &'a [u8],"),
                (
                    "classical_ss: &'a SecretBuf<32>,",
                    "pub classical_ss: &'a SecretBuf<32>,",
                ),
                (
                    "pqc_ss: &'a SecretBuf<32>,",
                    "pub pqc_ss: &'a SecretBuf<32>,",
                ),
                ("pqc_ciphertext: &'a [u8],", "pub pqc_ciphertext: &'a [u8],"),
                (
                    "session_key: &'a SecretBuf<32>,",
                    "pub session_key: &'a SecretBuf<32>,",
                ),
            ],
        ),
        ("SecretBuf", &[("([u8; N])", "(pub [u8; N])")]),
        (
            "PasetoV4Frame.purpose",
            &[("purpose: PasetoV4Purpose,", "pub purpose: PasetoV4Purpose,")],
        ),
        (
            "PasetoV4Frame.payload",
            &[("payload: &'a str,", "pub payload: &'a str,")],
        ),
        (
            "PasetoV4Frame.footer",
            &[("footer: Option<&'a str>,", "pub footer: Option<&'a str>,")],
        ),
        (
            "JwtPolicy",
            &[
                ("expected_iss: &'a str,", "pub expected_iss: &'a str,"),
                ("expected_aud: &'a str,", "pub expected_aud: &'a str,"),
                ("now_unix: u64,", "pub now_unix: u64,"),
                ("leeway_secs: u64,", "pub leeway_secs: u64,"),
                ("max_token_age_secs: u64,", "pub max_token_age_secs: u64,"),
            ],
        ),
        (
            "HybridPolicy",
            &[
                ("suite_id: u16,", "pub suite_id: u16,"),
                ("x25519_ok: bool,", "pub x25519_ok: bool,"),
                ("mlkem_ok: bool,", "pub mlkem_ok: bool,"),
                ("require_pqc: bool,", "pub require_pqc: bool,"),
            ],
        ),
        ("CheckedProgram", &[("(&'a [Op])", "(pub &'a [Op])")]),
        (
            "FrameHeader",
            &[
                ("version: u8,", "pub version: u8,"),
                (
                    "flags: u8,\n        payload_len:",
                    "pub flags: u8,\n        payload_len:",
                ),
                ("payload_len: u16,", "pub payload_len: u16,"),
            ],
        ),
        (
            "BoundedFrame",
            &[
                ("header: FrameHeader,", "pub header: FrameHeader,"),
                ("payload: &'a [u8],", "pub payload: &'a [u8],"),
            ],
        ),
    ];
    SPECS
        .iter()
        .map(|(name, repls)| (*name, apply_stub_replacements(repls)))
        .collect()
}

pub(crate) fn assert_crate_compile_fail_probes() {
    let suite = crate_privacy_probe_suite();
    let live_errs = suite.run_crate_probes("ex_09_constant_time", None);
    assert!(
        live_errs.is_empty(),
        "فشلت مسابر الخصوصية الخارجية لحزمة ex_09_constant_time:\n{}",
        live_errs.join("\n")
    );
    assert!(
        suite
            .run_crate_probes("ex_09_constant_time", Some(EX09_PRIVATE_STUB))
            .is_empty(),
        "self-check: private ex_09 stub must pass E0451 probes"
    );
    for (name, exposed_stub) in exposed_field_probe_cases() {
        assert!(
            !suite
                .run_crate_probes("ex_09_constant_time", Some(&exposed_stub))
                .is_empty(),
            "self-check: exposing {name} fields as pub must fail E0451 probe"
        );
    }
}
