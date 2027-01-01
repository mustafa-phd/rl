//! مسابير فشل الترجمة الخارجية ومواصفات التدريبات للمستوى 6 (`ex-06-web-security`).

use ex_guard_kit::{ExternalCompileFailSpec, LibDrillSpec};

const DRILL01_FORGE_MFA_MARKER_PROBE: &str = r#"
extern crate ex06_drill_01;

fn main() {
    let _ = ex06_drill_01::auth::MfaVerified(());
}
"#;

const DRILL01_FORGE_SESSION_PROBE: &str = r#"
extern crate ex06_drill_01;

fn main() {
    let _ = ex06_drill_01::auth::AuthSession::<ex06_drill_01::auth::MfaVerified> {
        session_id: String::from("forged"),
        _state: std::marker::PhantomData,
    };
}
"#;

const DRILL01_EXTERNAL_SESSION_STATE_PROBE: &str = r#"
extern crate ex06_drill_01;

struct ForgedState;
impl ex06_drill_01::auth::SessionState for ForgedState {}

fn main() {}
"#;

const DRILL01_EXTERNAL_PWD_VERIFIER_PROBE: &str = r#"
extern crate ex06_drill_01;

struct ForgedPwdVerifier;
impl ex06_drill_01::auth::PasswordVerifier for ForgedPwdVerifier {
    fn verify_password(&self, _password: &str) -> bool {
        todo!()
    }
}

fn main() {}
"#;

const DRILL01_EXTERNAL_MFA_VERIFIER_PROBE: &str = r#"
extern crate ex06_drill_01;

struct ForgedMfaVerifier;
impl ex06_drill_01::auth::MfaVerifier for ForgedMfaVerifier {
    fn verify_mfa(&self, _otp_code: &str) -> bool {
        todo!()
    }
}

fn main() {}
"#;

const DRILL01_INVALID_STATE_HANDOFF_PROBE: &str = r#"
extern crate ex06_drill_01;

fn require_mfa(_session: ex06_drill_01::auth::AuthSession<ex06_drill_01::auth::MfaVerified>) {}

fn main() {
    let unauthenticated =
        ex06_drill_01::auth::AuthSession::new("sess-1").expect("non-empty session id");
    require_mfa(unauthenticated);
}
"#;

const DRILL02_FORGE_ORIGIN_TUPLE_PROBE: &str = r#"
extern crate ex06_drill_02;

fn main() {
    let _ = ex06_drill_02::origin_gate::VerifiedOrigin(String::from("https://evil.example"));
}
"#;

const DRILL02_FORGE_ORIGIN_STRUCT_PROBE: &str = r#"
extern crate ex06_drill_02;

fn main() {
    let _ = ex06_drill_02::origin_gate::VerifiedOrigin {
        0: String::from("https://evil.example"),
    };
}
"#;

pub(crate) const LIB_DRILL_SPECS: &[LibDrillSpec] = &[
    LibDrillSpec::safe(
        "01_sealed_mfa_typestate.rs",
        "ex06_drill_01",
        include_str!("../drivers/drill_01.rs.tmpl"),
    ),
    LibDrillSpec::safe(
        "02_validated_origin_newtype.rs",
        "ex06_drill_02",
        include_str!("../drivers/drill_02.rs.tmpl"),
    ),
    LibDrillSpec::safe(
        "03_zero_copy_header_lifetime.rs",
        "ex06_drill_03",
        include_str!("../drivers/drill_03.rs.tmpl"),
    ),
];

pub(crate) const EXTERNAL_PROBES: &[ExternalCompileFailSpec] = &[
    ExternalCompileFailSpec::new(
        "01_sealed_mfa_typestate.rs",
        "error[E0603]",
        "MfaVerified",
        DRILL01_FORGE_MFA_MARKER_PROBE,
        "انتهاك تغليف علامة الحالة: نجح إنشاء `auth::MfaVerified(())` خارجيًا.",
    ),
    ExternalCompileFailSpec::new(
        "01_sealed_mfa_typestate.rs",
        "error[E0451]",
        "session_id",
        DRILL01_FORGE_SESSION_PROBE,
        "انتهاك خصوصية الحقول: نجح إنشاء `auth::AuthSession` مباشرًا خارجيًا.",
    ),
    ExternalCompileFailSpec::new(
        "01_sealed_mfa_typestate.rs",
        "error[E0277]",
        "Sealed",
        DRILL01_EXTERNAL_SESSION_STATE_PROBE,
        "انتهاك ختم `SessionState`: نجح تطبيق `auth::SessionState` لنوع خارجي.",
    ),
    ExternalCompileFailSpec::new(
        "01_sealed_mfa_typestate.rs",
        "error[E0277]",
        "Sealed",
        DRILL01_EXTERNAL_PWD_VERIFIER_PROBE,
        "انتهاك ختم `PasswordVerifier`: نجح تطبيق `auth::PasswordVerifier` لنوع خارجي.",
    ),
    ExternalCompileFailSpec::new(
        "01_sealed_mfa_typestate.rs",
        "error[E0277]",
        "Sealed",
        DRILL01_EXTERNAL_MFA_VERIFIER_PROBE,
        "انتهاك ختم `MfaVerifier`: نجح تطبيق `auth::MfaVerifier` لنوع خارجي.",
    ),
    ExternalCompileFailSpec::new(
        "01_sealed_mfa_typestate.rs",
        "error[E0308]",
        "MfaVerified",
        DRILL01_INVALID_STATE_HANDOFF_PROBE,
        "انتهاك آلة الحالة: نجح تمرير `AuthSession<Unauthenticated>` إلى دالة تتطلب `AuthSession<MfaVerified>`.",
    ),
    ExternalCompileFailSpec::new(
        "02_validated_origin_newtype.rs",
        "error[E0603]",
        "VerifiedOrigin",
        DRILL02_FORGE_ORIGIN_TUPLE_PROBE,
        "انتهاك تغليف `VerifiedOrigin`: نجح إنشاء `origin_gate::VerifiedOrigin(...)` خارجيًا.",
    ),
    ExternalCompileFailSpec::new(
        "02_validated_origin_newtype.rs",
        "error[E0451]",
        "VerifiedOrigin",
        DRILL02_FORGE_ORIGIN_STRUCT_PROBE,
        "انتهاك خصوصية حقل `VerifiedOrigin`: نجح إنشاء `origin_gate::VerifiedOrigin { 0: ... }` خارجيًا.",
    ),
];
