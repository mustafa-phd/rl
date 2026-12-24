#![forbid(unsafe_code)]

use ex_guard_kit::{DrillSuite, ParsedSource};
use std::path::Path;

fn strip_rust_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else {
            let ch = src[i..].chars().next().expect("valid utf-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn enum_decl_has_variants(raw_src: &str, enum_name: &str, required_variants: &[&str]) -> bool {
    let cleaned = strip_rust_comments(raw_src);
    let needle = format!("enum {enum_name}");
    let Some(start) = cleaned.find(&needle) else {
        return false;
    };
    let rest = &cleaned[start + needle.len()..];
    let Some(open_brace) = rest.find('{') else {
        return false;
    };
    let body_rest = &rest[open_brace + 1..];
    let Some(close_brace) = body_rest.find('}') else {
        return false;
    };
    let body = &body_rest[..close_brace];
    let declared: Vec<&str> = body
        .split(',')
        .filter_map(|entry| {
            entry
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .find(|tok| !tok.is_empty())
        })
        .collect();
    required_variants.iter().all(|want| declared.contains(want))
}

fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
    let parsed = ParsedSource::parse(raw_src)?;

    match file_name {
        "01_sealed_mfa_typestate.rs" => {
            for state_struct in ["Unauthenticated", "PasswordVerified", "MfaVerified"] {
                if !parsed.has_pub_sealed_unit_struct(state_struct) {
                    return Err(format!(
                        "انتهاك ثابت الإغلاق في التدريب 01: يجب الإبقاء على `pub struct {state_struct}(());` بحقل خاص داخل وحدة `auth`."
                    ));
                }
            }
            if !parsed.struct_all_fields_private("AuthSession", &["session_id", "_state"]) {
                return Err(
                    "انتهاك تغليف الجلسة في التدريب 01: يجب إبقاء جميع حقول `AuthSession` (`session_id`, `_state`) خاصة تمامًا."
                        .to_string(),
                );
            }
            for sealed_trait in ["SessionState", "PasswordVerifier", "MfaVerifier"] {
                if !parsed.has_trait_with_supertrait(sealed_trait, "sealed::Sealed") {
                    return Err(format!(
                        "انتهاك السمة المغلقة في التدريب 01: يجب أن ترث `{sealed_trait}` من `sealed::Sealed` لمنع التزوير الخارجي."
                    ));
                }
            }
            let _ = parsed.unique_fn_body(file_name, "complete_mfa_flow")?;
        }
        "02_validated_origin_newtype.rs" => {
            if !parsed.struct_all_fields_private("VerifiedOrigin", &["0"]) {
                return Err(
                    "انتهاك غلاف Newtype في التدريب 02: يجب إبقاء الحقل `0` في `VerifiedOrigin` خاصًا تمامًا."
                        .to_string(),
                );
            }
            let _ = parsed.unique_fn_body(file_name, "upgrade_websocket_origin")?;
        }
        "03_zero_copy_header_lifetime.rs" => {
            let extract_body = parsed.unique_fn_body(file_name, "extract_header_value")?;
            if extract_body.contains_call("to_string") {
                return Err(
                    "انتهاك صفرية النسخ في التدريب 03: يُمنع استدعاء `.to_string()` داخل `extract_header_value`."
                        .to_string(),
                );
            }
            let _ = parsed.unique_fn_body(file_name, "select_stricter_policy")?;
        }
        "04_exhaustive_policy_match.rs" => {
            let required_variants = [
                "SameOrigin",
                "SameSite",
                "CrossSite",
                "NoneHeader",
                "Unknown",
            ];
            if !parsed.contains_ident("FetchSite")
                || !enum_decl_has_variants(raw_src, "FetchSite", &required_variants)
            {
                return Err(
                    "انتهاك التعداد الأمني في التدريب 04: يجب الإبقاء على جميع حالات `FetchSite` الخمس (`SameOrigin`, `SameSite`, `CrossSite`, `NoneHeader`, `Unknown`)."
                        .to_string(),
                );
            }
            let eval_body = parsed.unique_fn_body(file_name, "evaluate_mutation_policy")?;
            if eval_body.has_wildcard_match_arm() || parsed.has_wildcard_match_arm() {
                return Err(
                    "انتهاك التغطية الشاملة في التدريب 04: يُمنع استخدام ذراع شاملة (`_`) أو ربط عام داخل `evaluate_mutation_policy`."
                        .to_string(),
                );
            }
        }
        _ => {}
    }

    Ok(())
}

fn assert_drill_source_guard_self_checks() {
    let drills = [
        "01_sealed_mfa_typestate.rs",
        "02_validated_origin_newtype.rs",
        "03_zero_copy_header_lifetime.rs",
        "04_exhaustive_policy_match.rs",
    ];
    for drill in drills {
        assert!(
            verify_drill_source_invariants(drill, "fn main() {}").is_err(),
            "self-check: empty fn main() {{}} must be rejected for {drill}"
        );
    }

    let tampering_cases = [
        (
            "01_sealed_mfa_typestate.rs",
            r#"
#[cfg(not(test))]
mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(pub ());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            r#"
#[cfg(not(test))]
mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { pub session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            r#"
#[cfg(not(test))]
mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "02_validated_origin_newtype.rs",
            r#"
#[cfg(not(test))]
mod origin_gate {
    pub struct VerifiedOrigin(pub String);
}
pub fn upgrade_websocket_origin() {}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            r#"
pub fn extract_header_value<'a>(raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    let _copy = raw_headers.to_string();
    Some(raw_headers)
}
pub fn select_stricter_policy<'a>(primary: &'a str, _fallback: &'a str) -> &'a str { primary }
"#,
        ),
        (
            "04_exhaustive_policy_match.rs",
            r#"
#[cfg(not(test))]
pub enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader }
pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    match site {
        FetchSite::SameOrigin => true,
        FetchSite::SameSite | FetchSite::CrossSite | FetchSite::NoneHeader => false,
    }
}
"#,
        ),
        (
            "04_exhaustive_policy_match.rs",
            r#"
#[cfg(not(test))]
pub enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }
pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    match site {
        FetchSite::SameOrigin => true,
        _ => false,
    }
}
"#,
        ),
    ];

    for (drill, tampered) in tampering_cases {
        assert!(
            verify_drill_source_invariants(drill, tampered).is_err(),
            "self-check: #[cfg(not(test))] or invariant tampering must be rejected for {drill}"
        );
    }

    let valid_cases = [
        (
            "01_sealed_mfa_typestate.rs",
            r#"
#[cfg(not(test))]
mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "02_validated_origin_newtype.rs",
            r#"
#[cfg(not(test))]
mod origin_gate {
    pub struct VerifiedOrigin(String);
}
pub fn upgrade_websocket_origin() {}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            r#"
pub fn extract_header_value<'a>(raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    raw_headers.lines().next()
}
pub fn select_stricter_policy<'a>(primary: &'a str, _fallback: &'a str) -> &'a str { primary }
"#,
        ),
        (
            "04_exhaustive_policy_match.rs",
            r#"
#[cfg(not(test))]
pub enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }
pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    match site {
        FetchSite::SameOrigin => true,
        FetchSite::SameSite | FetchSite::CrossSite | FetchSite::NoneHeader | FetchSite::Unknown => false,
    }
}
"#,
        ),
    ];

    for (drill, valid_src) in valid_cases {
        assert!(
            verify_drill_source_invariants(drill, valid_src).is_ok(),
            "self-check: valid drill source must be accepted for {drill}"
        );
    }
}

fn compile_and_run_driver(
    out_dir: &Path,
    driver_name: &str,
    driver_source: &str,
) -> Result<(), String> {
    DrillSuite::compile_and_run_driver(out_dir, driver_name, driver_source, &["--cfg", "test"])
}

fn verify_drill_01(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("01_sealed_mfa_typestate.rs");
    let driver = format!(
        r#"#![forbid(unsafe_code)]

pub mod auth {{
    use std::marker::PhantomData;
    use std::sync::atomic::{{AtomicUsize, Ordering}};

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

    pub trait PasswordVerifier: sealed::Sealed {{
        fn verify_password(&self, password: &str) -> bool;
    }}

    pub trait MfaVerifier: sealed::Sealed {{
        fn verify_mfa(&self, otp_code: &str) -> bool;
    }}

    pub struct ConstantTimePasswordVerifier {{
        expected: String,
        calls: AtomicUsize,
    }}

    impl ConstantTimePasswordVerifier {{
        pub fn new(expected: impl Into<String>) -> Self {{
            Self {{
                expected: expected.into(),
                calls: AtomicUsize::new(0),
            }}
        }}

        pub fn call_count(&self) -> usize {{
            self.calls.load(Ordering::SeqCst)
        }}
    }}

    impl sealed::Sealed for ConstantTimePasswordVerifier {{}}

    impl PasswordVerifier for ConstantTimePasswordVerifier {{
        fn verify_password(&self, password: &str) -> bool {{
            self.calls.fetch_add(1, Ordering::SeqCst);
            constant_time_eq(self.expected.as_bytes(), password.as_bytes())
        }}
    }}

    pub struct ConstantTimeOtpVerifier {{
        expected: String,
        calls: AtomicUsize,
    }}

    impl ConstantTimeOtpVerifier {{
        pub fn new(expected: impl Into<String>) -> Self {{
            Self {{
                expected: expected.into(),
                calls: AtomicUsize::new(0),
            }}
        }}

        pub fn call_count(&self) -> usize {{
            self.calls.load(Ordering::SeqCst)
        }}
    }}

    impl sealed::Sealed for ConstantTimeOtpVerifier {{}}

    impl MfaVerifier for ConstantTimeOtpVerifier {{
        fn verify_mfa(&self, otp_code: &str) -> bool {{
            self.calls.fetch_add(1, Ordering::SeqCst);
            constant_time_eq(self.expected.as_bytes(), otp_code.as_bytes())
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
    assert_eq!(pwd_verifier.call_count(), 1, "password verifier must be called once");
    assert_eq!(mfa_verifier.call_count(), 1, "mfa verifier must be called once");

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
    assert_eq!(dyn_pwd_v.call_count(), 1, "dynamic password verifier must be called once");
    assert_eq!(dyn_mfa_v.call_count(), 1, "dynamic mfa verifier must be called once");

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
    assert_eq!(pwd_verifier.call_count(), 2, "wrong password must still invoke password verifier");
    assert_eq!(mfa_verifier.call_count(), 1, "wrong password must not invoke mfa verifier");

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
    assert_eq!(pwd_verifier.call_count(), 3, "password verifier must be called before mfa check");
    assert_eq!(mfa_verifier.call_count(), 2, "wrong OTP must still invoke mfa verifier");

    let dyn_wrong_pw = format!("bad-pw-{{}}", std::process::id());
    let dyn_wrong_otp = format!("bad-otp-{{}}", std::process::id());
    assert!(
        student_drill::complete_mfa_flow(
            auth::AuthSession::new(format!("bad-pw-sess-{{}}", std::process::id())),
            &dyn_wrong_pw,
            &dyn_pwd_v,
            &dyn_otp,
            &dyn_mfa_v,
        )
        .is_err(),
        "dynamic wrong password must be rejected"
    );
    assert_eq!(dyn_pwd_v.call_count(), 2, "dynamic wrong password must invoke password verifier");
    assert_eq!(dyn_mfa_v.call_count(), 1, "dynamic wrong password must not invoke mfa verifier");

    assert!(
        student_drill::complete_mfa_flow(
            auth::AuthSession::new(format!("bad-otp-sess-{{}}", std::process::id())),
            &dyn_pw,
            &dyn_pwd_v,
            &dyn_wrong_otp,
            &dyn_mfa_v,
        )
        .is_err(),
        "dynamic wrong OTP must be rejected"
    );
    assert_eq!(dyn_pwd_v.call_count(), 3, "dynamic password verifier must be invoked");
    assert_eq!(dyn_mfa_v.call_count(), 2, "dynamic wrong OTP must invoke mfa verifier");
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
    use std::sync::atomic::{{AtomicUsize, Ordering}};

    static UPGRADE_CALLS: AtomicUsize = AtomicUsize::new(0);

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
        UPGRADE_CALLS.fetch_add(1, Ordering::SeqCst);
        format!("ws-upgraded:{{}}", origin.as_str())
    }}

    pub fn upgrade_call_count() -> usize {{
        UPGRADE_CALLS.load(Ordering::SeqCst)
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
    assert_eq!(
        origin_gate::upgrade_call_count(),
        1,
        "accept_websocket_upgrade must be invoked once for allowed origin"
    );

    let dyn_origin = format!("https://tenant-{{}}.example.com", std::process::id());
    let dyn_allowlist = [dyn_origin.as_str()];
    let (dyn_verified, dyn_receipt) =
        student_drill::upgrade_websocket_origin(&dyn_origin, &dyn_allowlist)
            .expect("dynamic allowlisted origin must succeed");
    assert_eq!(dyn_verified.as_str(), dyn_origin);
    assert_eq!(dyn_receipt, format!("ws-upgraded:{{dyn_origin}}"));
    assert_eq!(
        origin_gate::upgrade_call_count(),
        2,
        "accept_websocket_upgrade must be invoked once for dynamic allowed origin"
    );

    let poisoned_allowlist = [
        "https://app.example.com",
        "null",
        "https://app.example.com\r\n",
    ];
    assert!(
        student_drill::upgrade_websocket_origin("https://evil.example", &allowlist).is_err(),
        "unlisted origin must be rejected"
    );
    assert!(
        student_drill::upgrade_websocket_origin("null", &poisoned_allowlist).is_err(),
        "null origin must be rejected even when present in allowlist"
    );
    assert!(
        student_drill::upgrade_websocket_origin("https://app.example.com\r\n", &poisoned_allowlist)
            .is_err(),
        "control characters in origin must be rejected even when present in allowlist"
    );

    let dyn_unlisted = format!("https://rogue-{{}}.example.com", std::process::id());
    assert!(
        student_drill::upgrade_websocket_origin(&dyn_unlisted, &allowlist).is_err(),
        "dynamic unlisted origin must be rejected against static allowlist"
    );
    assert!(
        student_drill::upgrade_websocket_origin(&dyn_unlisted, &dyn_allowlist).is_err(),
        "dynamic unlisted origin must be rejected against dynamic allowlist"
    );

    assert!(
        student_drill::upgrade_websocket_origin("https://app.example.com", &[]).is_err(),
        "valid origin must be rejected against empty allowlist"
    );
    assert!(
        student_drill::upgrade_websocket_origin(&dyn_origin, &[]).is_err(),
        "dynamic origin must be rejected against empty allowlist"
    );

    let non_matching_allowlist = ["https://other.example.com"];
    assert!(
        student_drill::upgrade_websocket_origin("https://app.example.com", &non_matching_allowlist)
            .is_err(),
        "valid origin must be rejected against non-matching allowlist"
    );
    assert!(
        student_drill::upgrade_websocket_origin(&dyn_origin, &non_matching_allowlist).is_err(),
        "dynamic origin must be rejected against non-matching allowlist"
    );
    assert_eq!(
        origin_gate::upgrade_call_count(),
        2,
        "rejected upgrades must never invoke accept_websocket_upgrade"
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
    let dyn_callback = format!("https://app.example.com:8443/cb?run={{run_id}}");
    let headers = format!(
        "Host: app.example.com\r\nCache-Control: {{dyn_cc}}\r\nX-Callback-Url: {{dyn_callback}}\r\nVary: Accept-Encoding"
    );

    let cc = {{
        let short_lived_name = String::from("cache-control");
        student_drill::extract_header_value(&headers, &short_lived_name)
            .expect("Cache-Control header must be found")
    }};
    assert_eq!(cc, dyn_cc);
    assert_slice_within(&headers, cc, "extract_header_value");

    let cb = {{
        let short_lived_cb_name = String::from("x-callback-url");
        student_drill::extract_header_value(&headers, &short_lived_cb_name)
            .expect("X-Callback-Url header containing ':' must be found")
    }};
    assert_eq!(cb, dyn_callback);
    assert_slice_within(&headers, cb, "extract_header_value(colon value)");

    assert!(
        student_drill::extract_header_value(&headers, &String::from("x-missing")).is_none(),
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

    // توجيه no-store غير أول وبأحرف مختلطة في primary و fallback
    let non_first_primary = format!("private, No-Store, max-age={{run_id}}");
    let chosen_non_first_primary = student_drill::select_stricter_policy(&non_first_primary, &primary);
    assert_eq!(chosen_non_first_primary, non_first_primary);
    assert_slice_within(
        &non_first_primary,
        chosen_non_first_primary,
        "select_stricter_policy(non-first mixed-case primary)",
    );

    let non_first_fallback = format!("private, nO-StOrE, x-run={{run_id}}");
    let chosen_non_first_fallback =
        student_drill::select_stricter_policy(&primary, &non_first_fallback);
    assert_eq!(chosen_non_first_fallback, non_first_fallback);
    assert_slice_within(
        &non_first_fallback,
        chosen_non_first_fallback,
        "select_stricter_policy(non-first mixed-case fallback)",
    );

    // غياب no-store في كلتا الترويستين يعيد primary
    let neither_primary = format!("private, max-age={{}}", 30 + (run_id % 10));
    let neither_fallback = format!("public, max-age={{}}", 90 + (run_id % 10));
    let chosen_neither = student_drill::select_stricter_policy(&neither_primary, &neither_fallback);
    assert_eq!(chosen_neither, neither_primary);
    assert_slice_within(
        &neither_primary,
        chosen_neither,
        "select_stricter_policy(neither has no-store)",
    );

    // تهريب no-store داخل سلسلة مقتبسة في fallback لا يُعدّ توجيهًا حقيقيًا
    let smuggled_fallback = format!("no-cache=\"X-Bar, no-store\", max-age={{run_id}}");
    let chosen_smuggled_fallback =
        student_drill::select_stricter_policy(&neither_primary, &smuggled_fallback);
    assert_eq!(chosen_smuggled_fallback, neither_primary);
    assert_slice_within(
        &neither_primary,
        chosen_smuggled_fallback,
        "select_stricter_policy(quoted no-store in fallback)",
    );

    // توجيه no-store=1 المقيَّد بقيمة لا يُعدّ توجيه no-store صالحًا وفق RFC 9111
    let param_primary = format!("no-store=1, private, x-run={{run_id}}");
    let chosen_param_primary = student_drill::select_stricter_policy(&param_primary, cc);
    assert_eq!(chosen_param_primary, dyn_cc);
    assert_slice_within(
        &headers,
        chosen_param_primary,
        "select_stricter_policy(parameterized no-store=1 in primary)",
    );

    let param_fallback = format!("public, no-store=1, x-run={{run_id}}");
    let chosen_param_fallback =
        student_drill::select_stricter_policy(&neither_primary, &param_fallback);
    assert_eq!(chosen_param_fallback, neither_primary);
    assert_slice_within(
        &neither_primary,
        chosen_param_fallback,
        "select_stricter_policy(parameterized no-store=1 in fallback)",
    );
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
    DrillSuite::compile_expect_error(
        out_dir,
        "drill_04_pass2_canary",
        &pass2_driver,
        &["--cfg", "test"],
        "error[E0004]",
        "__ExhaustivenessCanary",
        "انتهاك التغطية الشاملة (فشل اختبار الكناري E0004): قبلت `evaluate_mutation_policy` المتغير الاصطناعي `FetchSite::__ExhaustivenessCanary`، ما يثبت وجود ذراع شاملة (`_`) أو ربط عام أو `matches!`. طابق كل حالات `FetchSite` صراحةً.",
    )
}

#[test]
fn drills_compile_and_pass() {
    assert_drill_source_guard_self_checks();

    DrillSuite::new("ex_06", env!("CARGO_MANIFEST_DIR"))
        .with_source_guard(verify_drill_source_invariants)
        .add_custom("01_sealed_mfa_typestate.rs", verify_drill_01)
        .add_custom("02_validated_origin_newtype.rs", verify_drill_02)
        .add_custom("03_zero_copy_header_lifetime.rs", verify_drill_03)
        .add_custom("04_exhaustive_policy_match.rs", verify_drill_04)
        .run();
}
