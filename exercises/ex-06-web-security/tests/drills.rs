#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn compile_and_run_driver(
    out_dir: &Path,
    driver_name: &str,
    driver_source: &str,
) -> Result<(), String> {
    let driver_path = out_dir.join(format!("{driver_name}.rs"));
    let bin_path = out_dir.join(driver_name);
    fs::write(&driver_path, driver_source)
        .map_err(|err| format!("فشل كتابة حارس الترجمة المؤقت: {err}"))?;

    let compile = Command::new("rustc")
        .args(["--edition", "2024", "--cfg", "test", "-D", "warnings"])
        .arg(&driver_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .map_err(|err| format!("فشل تشغيل rustc: {err}"))?;

    if !compile.status.success() {
        let stderr = String::from_utf8_lossy(&compile.stderr);
        return Err(format!("فشل الترجمة:\n{stderr}"));
    }

    let run = Command::new(&bin_path)
        .output()
        .map_err(|err| format!("فشل تشغيل الملف الثنائي: {err}"))?;
    if !run.status.success() {
        let stderr = String::from_utf8_lossy(&run.stderr);
        return Err(format!("فشل التشغيل:\n{stderr}"));
    }

    Ok(())
}

fn verify_drill_01(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("01_sealed_mfa_typestate.rs");
    let driver = format!(
        r#"#![forbid(unsafe_code)]

pub mod auth {{
    use std::marker::PhantomData;

    mod sealed {{
        pub trait Sealed {{}}
    }}

    pub trait SessionState: sealed::Sealed {{}}

    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());

    impl sealed::Sealed for Unauthenticated {{}}
    impl sealed::Sealed for PasswordVerified {{}}
    impl sealed::Sealed for MfaVerified {{}}

    impl SessionState for Unauthenticated {{}}
    impl SessionState for PasswordVerified {{}}
    impl SessionState for MfaVerified {{}}

    pub struct AuthSession<State: SessionState> {{
        session_id: String,
        _state: PhantomData<fn() -> State>,
    }}

    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {{
        if a.len() != b.len() {{
            return false;
        }}
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {{
            diff |= x ^ y;
        }}
        std::hint::black_box(diff) == 0
    }}

    pub trait PasswordVerifier {{
        fn verify_password(&self, password: &str) -> bool;
    }}

    pub trait MfaVerifier {{
        fn verify_mfa(&self, otp_code: &str) -> bool;
    }}

    pub struct ConstantTimePasswordVerifier(String);

    impl ConstantTimePasswordVerifier {{
        pub fn new(expected: impl Into<String>) -> Self {{
            Self(expected.into())
        }}
    }}

    impl PasswordVerifier for ConstantTimePasswordVerifier {{
        fn verify_password(&self, password: &str) -> bool {{
            constant_time_eq(self.0.as_bytes(), password.as_bytes())
        }}
    }}

    pub struct ConstantTimeOtpVerifier(String);

    impl ConstantTimeOtpVerifier {{
        pub fn new(expected: impl Into<String>) -> Self {{
            Self(expected.into())
        }}
    }}

    impl MfaVerifier for ConstantTimeOtpVerifier {{
        fn verify_mfa(&self, otp_code: &str) -> bool {{
            constant_time_eq(self.0.as_bytes(), otp_code.as_bytes())
        }}
    }}

    impl AuthSession<Unauthenticated> {{
        pub fn new(session_id: impl Into<String>) -> Self {{
            Self {{
                session_id: session_id.into(),
                _state: PhantomData,
            }}
        }}

        pub fn verify_password(
            self,
            password: &str,
            verifier: &impl PasswordVerifier,
        ) -> Result<AuthSession<PasswordVerified>, &'static str> {{
            if verifier.verify_password(password) {{
                Ok(AuthSession {{
                    session_id: self.session_id,
                    _state: PhantomData,
                }})
            }} else {{
                Err("invalid password")
            }}
        }}
    }}

    impl AuthSession<PasswordVerified> {{
        pub fn verify_mfa(
            self,
            otp_code: &str,
            verifier: &impl MfaVerifier,
        ) -> Result<AuthSession<MfaVerified>, &'static str> {{
            if verifier.verify_mfa(otp_code) {{
                Ok(AuthSession {{
                    session_id: format!("rot-{{}}", self.session_id),
                    _state: PhantomData,
                }})
            }} else {{
                Err("invalid mfa")
            }}
        }}
    }}

    impl AuthSession<MfaVerified> {{
        pub fn rotate_signing_keys(&self) -> String {{
            format!("rotated:{{}}", self.session_id)
        }}
    }}
}}

#[path = {src_path:?}]
mod student_drill;

fn main() {{
    let pwd_verifier = auth::ConstantTimePasswordVerifier::new("s3cr3t-pass");
    let mfa_verifier = auth::ConstantTimeOtpVerifier::new("482910");

    let verified: auth::AuthSession<auth::MfaVerified> = student_drill::complete_mfa_flow(
        auth::AuthSession::new("sess-42"),
        "s3cr3t-pass",
        &pwd_verifier,
        "482910",
        &mfa_verifier,
    )
    .expect("valid password + mfa must succeed");
    assert_eq!(verified.rotate_signing_keys(), "rotated:rot-sess-42");

    let dyn_id = format!("dyn-{{}}", std::process::id());
    let dyn_pw = format!("pw-{{}}", std::process::id());
    let dyn_otp = format!("otp-{{}}", std::process::id());
    let dyn_pwd_v = auth::ConstantTimePasswordVerifier::new(dyn_pw.clone());
    let dyn_mfa_v = auth::ConstantTimeOtpVerifier::new(dyn_otp.clone());
    let dyn_verified: auth::AuthSession<auth::MfaVerified> = student_drill::complete_mfa_flow(
        auth::AuthSession::new(dyn_id.clone()),
        &dyn_pw,
        &dyn_pwd_v,
        &dyn_otp,
        &dyn_mfa_v,
    )
    .expect("dynamic session flow must succeed");
    assert_eq!(dyn_verified.rotate_signing_keys(), format!("rotated:rot-{{dyn_id}}"));

    assert!(
        student_drill::complete_mfa_flow(
            auth::AuthSession::new("sess-bad-pw"),
            "wrong-pass",
            &pwd_verifier,
            "482910",
            &mfa_verifier,
        )
        .is_err(),
        "wrong password must be rejected"
    );
    assert!(
        student_drill::complete_mfa_flow(
            auth::AuthSession::new("sess-bad-otp"),
            "s3cr3t-pass",
            &pwd_verifier,
            "000000",
            &mfa_verifier,
        )
        .is_err(),
        "wrong OTP must be rejected"
    );
}}
"#
    );

    compile_and_run_driver(out_dir, "drill_01_harness", &driver)
}

fn verify_drill_02(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("02_validated_origin_newtype.rs");
    let driver = format!(
        r#"#![forbid(unsafe_code)]

pub mod origin_gate {{
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedOrigin(String);

    impl VerifiedOrigin {{
        pub fn parse(raw: &str, allowlist: &[&str]) -> Result<Self, &'static str> {{
            if raw.chars().any(char::is_control) || raw.eq_ignore_ascii_case("null") {{
                return Err("disallowed origin");
            }}
            if allowlist.contains(&raw) {{
                Ok(Self(raw.to_string()))
            }} else {{
                Err("origin not in allowlist")
            }}
        }}

        pub fn as_str(&self) -> &str {{
            &self.0
        }}
    }}

    pub fn accept_websocket_upgrade(origin: &VerifiedOrigin) -> String {{
        format!("ws-upgraded:{{}}", origin.as_str())
    }}
}}

#[path = {src_path:?}]
mod student_drill;

fn main() {{
    let allowlist = ["https://app.example.com"];
    let (verified, receipt): (origin_gate::VerifiedOrigin, String) =
        student_drill::upgrade_websocket_origin("https://app.example.com", &allowlist)
            .expect("allowlisted origin must succeed");
    assert_eq!(verified.as_str(), "https://app.example.com");
    assert_eq!(receipt, "ws-upgraded:https://app.example.com");

    let dyn_origin = format!("https://tenant-{{}}.example.com", std::process::id());
    let dyn_allowlist = [dyn_origin.as_str()];
    let (dyn_verified, dyn_receipt) =
        student_drill::upgrade_websocket_origin(&dyn_origin, &dyn_allowlist)
            .expect("dynamic allowlisted origin must succeed");
    assert_eq!(dyn_verified.as_str(), dyn_origin);
    assert_eq!(dyn_receipt, format!("ws-upgraded:{{dyn_origin}}"));

    assert!(
        student_drill::upgrade_websocket_origin("https://evil.example", &allowlist).is_err(),
        "unlisted origin must be rejected"
    );
    assert!(
        student_drill::upgrade_websocket_origin("null", &allowlist).is_err(),
        "null origin must be rejected"
    );
    assert!(
        student_drill::upgrade_websocket_origin("https://app.example.com\r\n", &allowlist).is_err(),
        "control characters in origin must be rejected"
    );
}}
"#
    );

    compile_and_run_driver(out_dir, "drill_02_harness", &driver)
}

fn verify_drill_03(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("03_zero_copy_header_lifetime.rs");
    let driver = format!(
        r#"#![forbid(unsafe_code)]

#[path = {src_path:?}]
mod student_drill;

fn assert_slice_within(parent: &str, child: &str, label: &str) {{
    let base_start = parent.as_ptr() as usize;
    let base_end = base_start + parent.len();
    let child_start = child.as_ptr() as usize;
    let child_end = child_start + child.len();
    assert!(
        child_start >= base_start && child_end <= base_end,
        "{{label}}: returned slice is not zero-copy borrowed from runtime input buffer"
    );
}}

fn main() {{
    let run_id = std::process::id();
    let dyn_cc = format!("no-store, private, x-run={{run_id}}");
    let headers = format!(
        "Host: app.example.com\r\nCache-Control: {{dyn_cc}}\r\nVary: Accept-Encoding"
    );

    let cc = student_drill::extract_header_value(&headers, "cache-control")
        .expect("Cache-Control header must be found");
    assert_eq!(cc, dyn_cc);
    assert_slice_within(&headers, cc, "extract_header_value");

    assert!(
        student_drill::extract_header_value(&headers, "x-missing").is_none(),
        "missing header must return None"
    );

    let primary = format!("public, max-age={{}}", 60 + (run_id % 10));
    let chosen = student_drill::select_stricter_policy(&primary, cc);
    assert_eq!(chosen, dyn_cc);
    assert_slice_within(&headers, chosen, "select_stricter_policy(fallback)");

    let chosen_primary = student_drill::select_stricter_policy(cc, &primary);
    assert_eq!(chosen_primary, dyn_cc);
    assert_slice_within(&headers, chosen_primary, "select_stricter_policy(primary)");

    // صدّ تهريب التوجيهات داخل السلاسل المقتبسة وفق RFC 9111 §5.2
    let smuggled = format!("no-cache=\"X-Foo, no-store, private\", max-age={{run_id}}");
    let hardened = student_drill::select_stricter_policy(&smuggled, cc);
    assert_eq!(hardened, dyn_cc);
    assert_slice_within(&headers, hardened, "select_stricter_policy(rfc9111 quoted-string)");

    let escaped_quote_smuggle = format!(
        "no-cache=\"a\\\"b, no-store\", private, x-id={{run_id}}"
    );
    let hardened_escaped = student_drill::select_stricter_policy(&escaped_quote_smuggle, cc);
    assert_eq!(hardened_escaped, dyn_cc);
    assert_slice_within(&headers, hardened_escaped, "select_stricter_policy(escaped quote)");
}}
"#
    );

    compile_and_run_driver(out_dir, "drill_03_harness", &driver)
}

fn verify_drill_04(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("04_exhaustive_policy_match.rs");

    // Pass 1: التحقق من الترجمة النظيفة والسلوك الصحيح للحالات الخمس الأصلية
    let pass1_driver = format!(
        r#"#![forbid(unsafe_code, dead_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchSite {{
    SameOrigin,
    SameSite,
    CrossSite,
    NoneHeader,
    Unknown,
}}

#[path = {src_path:?}]
mod student_drill;

fn main() {{
    assert!(student_drill::evaluate_mutation_policy(FetchSite::SameOrigin));
    assert!(!student_drill::evaluate_mutation_policy(FetchSite::SameSite));
    assert!(!student_drill::evaluate_mutation_policy(FetchSite::CrossSite));
    assert!(!student_drill::evaluate_mutation_policy(FetchSite::NoneHeader));
    assert!(!student_drill::evaluate_mutation_policy(FetchSite::Unknown));
}}
"#
    );
    compile_and_run_driver(out_dir, "drill_04_pass1_harness", &pass1_driver)?;

    // Pass 2: اختبار الكناري التحولي — حقن متغير سادس اصطناعي واشتراط فشل المترجم بـ E0004
    let pass2_driver = format!(
        r#"#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchSite {{
    SameOrigin,
    SameSite,
    CrossSite,
    NoneHeader,
    Unknown,
    #[allow(dead_code)]
    __ExhaustivenessCanary,
}}

#[path = {src_path:?}]
mod student_drill;

fn main() {{
    let _ = student_drill::evaluate_mutation_policy(FetchSite::__ExhaustivenessCanary);
}}
"#
    );
    let canary_src = out_dir.join("drill_04_pass2_canary.rs");
    let canary_bin = out_dir.join("drill_04_pass2_canary");
    fs::write(&canary_src, pass2_driver)
        .map_err(|err| format!("فشل كتابة اختبار كناري E0004: {err}"))?;

    let canary_compile = Command::new("rustc")
        .args(["--edition", "2024", "--cfg", "test", "-D", "warnings"])
        .arg(&canary_src)
        .arg("-o")
        .arg(&canary_bin)
        .output()
        .map_err(|err| format!("فشل تشغيل rustc لاختبار كناري E0004: {err}"))?;

    if canary_compile.status.success() {
        return Err(
            "انتهاك التغطية الشاملة (فشل اختبار الكناري E0004): قبلت `evaluate_mutation_policy` المتغير الاصطناعي `FetchSite::__ExhaustivenessCanary`، ما يثبت وجود ذراع شاملة (`_`) أو ربط عام أو `matches!`. طابق كل حالات `FetchSite` صراحةً.".to_string(),
        );
    }

    let stderr = String::from_utf8_lossy(&canary_compile.stderr);
    if !stderr.contains("error[E0004]") || !stderr.contains("__ExhaustivenessCanary") {
        return Err(format!(
            "فشل اختبار الكناري لسبب غير متوقّع (المتوقع `error[E0004]` على `__ExhaustivenessCanary`):\n{stderr}"
        ));
    }

    Ok(())
}

type DrillCheck = fn(&Path, &Path) -> Result<(), String>;

#[test]
fn drills_compile_and_pass() {
    let drills_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("drills");
    let out_dir: PathBuf = std::env::temp_dir().join(format!(
        "ex_06_drills_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    fs::create_dir_all(&out_dir).expect("إنشاء مجلد مؤقت لترجمة التدريبات");

    let mut failures = Vec::new();
    let checks: [(&str, DrillCheck); 4] = [
        ("01_sealed_mfa_typestate.rs", verify_drill_01),
        ("02_validated_origin_newtype.rs", verify_drill_02),
        ("03_zero_copy_header_lifetime.rs", verify_drill_03),
        ("04_exhaustive_policy_match.rs", verify_drill_04),
    ];

    for (file_name, check_fn) in checks {
        if let Err(msg) = check_fn(&drills_dir, &out_dir) {
            failures.push(format!("[{file_name}] {msg}"));
        }
    }

    let _ = fs::remove_dir_all(&out_dir);

    assert!(
        failures.is_empty(),
        "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
        failures.join("\n---\n")
    );
}
