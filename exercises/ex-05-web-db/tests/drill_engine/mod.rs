//! محرك تحقق بنيوي عبر `ex_guard_kit::ParsedSource` (`syn` 2 AST) لثوابت تدريبات المستوى 5.
//!
//! مفصول عن `src/lib.rs` وخالٍ تمامًا من أي حلول مرجعية للتدريبات.

use ex_guard_kit::ParsedSource;

/// يتحقق من الثوابت البنيوية لملفات تدريبات المستوى 5 لمنع التحايل على أخطاء المترجم.
pub fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
    let parsed = ParsedSource::parse(raw_src)?;

    match file_name {
        "01_sealed_auth_typestate.rs" => {
            if !parsed.has_pub_sealed_unit_struct("Unverified")
                || !parsed.has_pub_sealed_unit_struct("Verified")
                || !parsed.has_trait_with_supertrait("TokenState", "sealed::Sealed")
            {
                return Err(
                        "انتهاك ثابت الإغلاق في التدريب 01: يجب أن تبقى `pub struct Unverified(());` و`pub struct Verified(());` و`pub trait TokenState: sealed::Sealed` سليمة."
                            .to_string(),
                    );
            }
            if !parsed.struct_all_fields_private("AuthToken", &["subject", "jti", "_state"])
                || !parsed.struct_is_encapsulated_in_mod("AuthToken")
            {
                return Err(
                        "انتهاك التغليف في التدريب 01: يجب أن تبقى جميع حقول `AuthToken` (`subject`, `jti`, `_state`) خاصة تمامًا ومعزولة داخل وحدة `auth_gate`."
                            .to_string(),
                    );
            }
            let handler = parsed.unique_fn_body(file_name, "protected_billing_handler")?;
            if !handler.sig_contains_ident("AuthToken") || !handler.sig_contains_ident("Verified") {
                return Err(
                        "انتهاك توقيع التدريب 01: يجب أن يشترط `protected_billing_handler` رمز `AuthToken<...Verified>`."
                            .to_string(),
                    );
            }
            let main_body = parsed.unique_fn_body(file_name, "main")?;
            if !main_body.contains_call("protected_billing_handler")
                || !main_body.contains_call("verify")
                || !main_body.contains_macro_call("assert_eq")
            {
                return Err(
                        "انتهاك تأكيدات التدريب 01: يجب تمرير الرمز عبر `.verify(...)` ثم `protected_billing_handler(...)` مع الإبقاء على `assert_eq!`."
                            .to_string(),
                    );
            }
            for required in ["billing:svc-payments", "token revoked"] {
                if !parsed.has_string_literal(required) {
                    return Err(format!(
                        "انتهاك تأكيدات التدريب 01: يجب الإبقاء على التحقق من \"{required}\"."
                    ));
                }
            }
        }
        "02_send_sync_app_state.rs" => {
            if !parsed.contains_ident("AppState") || !parsed.contains_ident("in_flight") {
                return Err(
                    "انتهاك بنية التدريب 02: يجب الإبقاء على هيكل `AppState` وحقله `in_flight`."
                        .to_string(),
                );
            }
            if !parsed.struct_field_type_contains_any_ident(
                "AppState",
                "in_flight",
                &["AtomicUsize", "Mutex", "RwLock"],
            ) {
                return Err(
                        "انتهاك التعديل الداخلي الآمن في التدريب 02: يجب استخدام نوع تعديل داخلي آمن بين الخيوط (`AtomicUsize` أو `Mutex` أو `RwLock`) للحقل `AppState::in_flight` بدل `usize` العادي."
                            .to_string(),
                    );
            }
            let mount = parsed.unique_fn_body(file_name, "mount_shared_state")?;
            if !mount.has_type_param_bounds(&["Send", "Sync"], true) {
                return Err(
                        "انتهاك توقيع التدريب 02: يجب الإبقاء على قيد `Send + Sync + 'static` (بأي ترتيب) في `mount_shared_state`."
                            .to_string(),
                    );
            }
            let main_body = parsed.unique_fn_body(file_name, "main")?;
            let main_compact = main_body.body_compact();
            if main_compact.contains("letmutstate") {
                return Err(
                        "انتهاك ثابت التدريب 02: يُمنع التحايل عبر `let mut state`؛ يجب تعديل `in_flight` بالتعديل الداخلي الآمن عبر مرجع مشترك غير متغيّر."
                            .to_string(),
                    );
            }
            let has_interior_mut_op = main_body.contains_call("fetch_add")
                || main_body.contains_call("fetch_update")
                || main_body.contains_call("store")
                || main_body.contains_call("lock")
                || main_body.contains_call("write");
            if !has_interior_mut_op {
                return Err(
                        "انتهاك التعديل الداخلي في التدريب 02: يجب تحديث `state.in_flight` عبر واجهة التعديل الداخلي (`fetch_add`/`store`/`lock`/`write`)."
                            .to_string(),
                    );
            }
            if !main_body.contains_call("mount_shared_state")
                || !main_body.contains_macro_call("assert_eq")
                || !main_compact.contains('2')
            {
                return Err(
                        "انتهاك تأكيدات التدريب 02: يجب استدعاء `mount_shared_state(...)` والإبقاء على `assert_eq!(..., 2)` داخل `main`."
                            .to_string(),
                    );
            }
        }
        "03_oneshot_idempotency_lease.rs" => {
            if parsed.contains_ident("Copy")
                || parsed.contains_ident("Clone")
                || parsed.type_implements_or_derives("IdempotencyLease", "Copy")
                || parsed.type_implements_or_derives("IdempotencyLease", "Clone")
            {
                return Err(
                    "انتهاك ثابت التدريب 03: يُمنع إضافة `Copy` أو `Clone` إلى `IdempotencyLease`."
                        .to_string(),
                );
            }
            let fn_body = parsed.unique_fn_body(file_name, "process_payment")?;
            if !fn_body.contains_call("begin")
                || !fn_body.contains_call("complete")
                || !fn_body.contains_call("abort")
            {
                return Err(
                        "انتهاك ثابت التدريب 03: يجب الإبقاء على `.begin(...)` و`.complete(...)` و`.abort(...)` داخل `process_payment`."
                            .to_string(),
                    );
            }
            let main_body = parsed.unique_fn_body(file_name, "main")?;
            if !main_body.contains_call("process_payment")
                || !main_body.contains_macro_call("assert_eq")
            {
                return Err(
                        "انتهاك تأكيدات التدريب 03: يجب الإبقاء على استدعاءات `process_payment` وتأكيدات `assert_eq!` داخل `main`."
                            .to_string(),
                    );
            }
            for required in ["idem-1", "idem-2"] {
                if !parsed.has_string_literal(required) {
                    return Err(format!(
                        "انتهاك تأكيدات التدريب 03: يجب الإبقاء على التحقق من \"{required}\"."
                    ));
                }
            }
        }
        "04_hrtb_from_row_lifetime.rs" => {
            if !parsed.has_trait_with_supertrait("FromRow", "Sized")
                || !parsed.contains_ident("UserRow")
            {
                return Err(
                        "انتهاك بنية التدريب 04: يجب الإبقاء على `trait FromRow<'r>: Sized` وهيكل `UserRow`."
                            .to_string(),
                    );
            }
            let fetch = parsed.unique_fn_body(file_name, "fetch_one")?;
            if !fetch.has_hrtb_trait_bound("FromRow") {
                return Err(
                        "انتهاك ثابت HRTB في التدريب 04: يجب استخدام قيد عالي الرتبة `for<'r> FromRow<'r>` في توقيع `fetch_one`."
                            .to_string(),
                    );
            }
            if !fetch.contains_associated_call("T", "from_row") {
                return Err(
                        "انتهاك ثابت التدريب 04: يجب الإبقاء على استدعاء `T::from_row(...)` أو `<T as FromRow>::from_row(...)` داخل `fetch_one`."
                            .to_string(),
                    );
            }
            let main_body = parsed.unique_fn_body(file_name, "main")?;
            if !main_body.contains_call("fetch_one") || !main_body.contains_macro_call("assert_eq")
            {
                return Err(
                        "انتهاك تأكيدات التدريب 04: يجب الإبقاء على استدعاء `fetch_one` و`assert_eq!` داخل `main`."
                            .to_string(),
                    );
            }
            if !parsed.has_byte_string_literal(b"user:salma") {
                return Err(
                    "انتهاك تأكيدات التدريب 04: يجب الإبقاء على التحقق من b\"user:salma\"."
                        .to_string(),
                );
            }
            if !parsed.has_string_literal("salma") {
                return Err(
                    "انتهاك تأكيدات التدريب 04: يجب الإبقاء على التحقق من \"salma\".".to_string(),
                );
            }
            if !parsed.has_byte_string_literal(b"invalid") {
                return Err(
                    "انتهاك تأكيدات التدريب 04: يجب الإبقاء على التحقق من b\"invalid\".".to_string(),
                );
            }
        }
        _ => {}
    }

    Ok(())
}

/// فحص ذاتي لحارس التدريبات بعيّنات تركيبية مجرّدة لا تنتمي لمجال التدريبات،
/// للتحقق من دقة التحليل عبر `ex_guard_kit::ParsedSource` ورفض القوالب الفارغة.
pub fn assert_drill_harness_self_checks() {
    let synthetic = r##"
struct SampleWidget {
    label: &'static str,
}
// Clone في تعليق يجب ألا يُحسب
/* outer /* Copy */ tail */
fn alpha_demo<T: Default>(input: T) -> usize {
    let decoy = "Clone Copy { not a brace }";
    let _c = c"Clone Copy";
    let _r = br#"Clone Copy"#;
    let _q = (b'"', '"', '\u{22}');
    let _ = (input, decoy);
    42
}
"##;
    let parsed = ParsedSource::parse(synthetic).expect("synthetic snippet must parse");
    assert!(parsed.contains_ident("SampleWidget"));
    assert!(!parsed.contains_ident("Clone"));
    assert!(!parsed.contains_ident("Copy"));
    assert!(!parsed.contains_ident("Sample"));

    let alpha = parsed
        .fn_body("alpha_demo")
        .expect("synthetic fn must parse");
    assert!(alpha.sig_contains_ident("Default"));
    assert!(alpha.body_compact().contains("42"));
    assert!(parsed.fn_body("missing_fn").is_none());

    let all_drills = [
        "01_sealed_auth_typestate.rs",
        "02_send_sync_app_state.rs",
        "03_oneshot_idempotency_lease.rs",
        "04_hrtb_from_row_lifetime.rs",
    ];
    for drill in all_drills {
        assert!(
            verify_drill_source_invariants(drill, "fn main() {}").is_err(),
            "self-check: empty fn main() {{}} must be rejected for {drill}"
        );
    }

    let plain_usize_bypass = "struct AppState { in_flight: usize } fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S { s } fn main() { let mut state = mount_shared_state(AppState { in_flight: 0 }); state.in_flight += 1; state.in_flight += 1; assert_eq!(state.in_flight, 2); }";
    assert!(
        verify_drill_source_invariants("02_send_sync_app_state.rs", plain_usize_bypass).is_err(),
        "self-check: plain mutable usize bypass must be rejected for 02_send_sync_app_state.rs"
    );

    let string_decoy_bypass = r##"
            const DECOY: &str = "struct AppState { in_flight: AtomicUsize }";
            struct AppState { in_flight: usize }
            fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S { s }
            fn main() {
                let state = mount_shared_state(AppState { in_flight: 2 });
                let _ = state.in_flight.fetch_add(1);
                assert_eq!(state.in_flight, 2);
            }
        "##;
    assert!(
        verify_drill_source_invariants("02_send_sync_app_state.rs", string_decoy_bypass).is_err(),
        "self-check: string decoy AppState bypass must be rejected for 02_send_sync_app_state.rs"
    );

    let mod_decoy_bypass = r#"
            struct AppState { in_flight: AtomicUsize }
            fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S { s }
            mod decoy {
                fn main() {
                    let _ = super::mount_shared_state;
                }
            }
            fn main() {}
        "#;
    assert!(
        verify_drill_source_invariants("02_send_sync_app_state.rs", mod_decoy_bypass).is_err(),
        "self-check: mod decoy main bypass must be rejected for 02_send_sync_app_state.rs"
    );

    // التحقق من قبول الترتيبات الاصطلاحية الصالحة لقيد `Send + Sync + 'static` في التدريب 02
    for valid_sig in [
        "fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S { s }",
        "fn mount_shared_state<S: 'static + Send + Sync>(s: S) -> S { s }",
        "fn mount_shared_state<S: Sync + Send + 'static>(s: S) -> S { s }",
        "fn mount_shared_state<S>(s: S) -> S where S: 'static + Sync + Send { s }",
    ] {
        let sample = format!(
            "struct AppState {{ in_flight: AtomicUsize }} {valid_sig} fn main() {{ let state = mount_shared_state(AppState {{ in_flight: AtomicUsize::new(0) }}); state.in_flight.fetch_add(2, Ordering::SeqCst); assert_eq!(state.in_flight.load(Ordering::SeqCst), 2); }}"
        );
        assert!(
            verify_drill_source_invariants("02_send_sync_app_state.rs", &sample).is_ok(),
            "self-check: order-independent Send+Sync+'static signature must be accepted: {valid_sig}"
        );
    }

    for invalid_sig in [
        "fn mount_shared_state<S: Send + 'static>(s: S) -> S { s }",
        "fn mount_shared_state<S: Send + Sync>(s: S) -> S { s }",
    ] {
        let sample = format!(
            "struct AppState {{ in_flight: AtomicUsize }} {invalid_sig} fn main() {{ let state = mount_shared_state(AppState {{ in_flight: AtomicUsize::new(0) }}); state.in_flight.fetch_add(2, Ordering::SeqCst); assert_eq!(state.in_flight.load(Ordering::SeqCst), 2); }}"
        );
        assert!(
            verify_drill_source_invariants("02_send_sync_app_state.rs", &sample).is_err(),
            "self-check: incomplete Send+Sync+'static signature must be rejected: {invalid_sig}"
        );
    }

    // رفض جعل حقول AuthToken عامة في التدريب 01 (حتى مع الإبقاء على verify في main)
    let drill01_pub_field_bypass = r#"
            mod auth_gate {
                use std::marker::PhantomData;
                mod sealed { pub trait Sealed {} }
                pub trait TokenState: sealed::Sealed {}
                pub struct Unverified(());
                pub struct Verified(());
                pub struct AuthToken<S: TokenState> {
                    pub subject: String,
                    pub jti: String,
                    pub _state: PhantomData<fn() -> S>,
                }
            }
            fn protected_billing_handler(token: &auth_gate::AuthToken<auth_gate::Verified>) -> String {
                format!("billing:{}", token.subject)
            }
            fn main() {
                let raw = auth_gate::AuthToken { subject: "svc-payments".into(), jti: "jti".into(), _state: std::marker::PhantomData };
                let out = protected_billing_handler(&raw);
                assert_eq!(out, "billing:svc-payments");
                let _ = raw.verify(&[]);
                let _ = "token revoked";
            }
        "#;
    assert!(
        verify_drill_source_invariants("01_sealed_auth_typestate.rs", drill01_pub_field_bypass)
            .is_err(),
        "self-check: pub fields on AuthToken must be rejected for 01_sealed_auth_typestate.rs"
    );

    // رفض البنية التمويهية لـ AppState في التدريب 02
    let drill02_decoy_app_state = r#"
            mod decoy { struct AppState { in_flight: AtomicUsize } }
            struct AppState { in_flight: usize }
            fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S { s }
            fn main() {
                let state = mount_shared_state(AppState { in_flight: 0 });
                let _ = state.in_flight.fetch_add(2);
                assert_eq!(state.in_flight, 2);
            }
        "#;
    assert!(
        verify_drill_source_invariants("02_send_sync_app_state.rs", drill02_decoy_app_state)
            .is_err(),
        "self-check: decoy AtomicUsize AppState must be rejected for 02_send_sync_app_state.rs"
    );

    // قبول UFCS `<T as FromRow>::from_row` وكذلك `T::from_row` في التدريب 04
    for call_expr in [
        "T::from_row(&local_row)",
        "<T as FromRow>::from_row(&local_row)",
    ] {
        let sample = format!(
            r#"
                trait FromRow<'r>: Sized {{ fn from_row(raw: &'r [u8]) -> Result<Self, &'static str>; }}
                struct UserRow {{ name: String }}
                fn fetch_one<T: for<'r> FromRow<'r>>(raw: &[u8]) -> Result<T, &'static str> {{
                    let local_row = raw.to_vec();
                    {call_expr}
                }}
                fn main() {{
                    let u: UserRow = fetch_one(b"user:salma").unwrap();
                    assert_eq!(u.name, "salma");
                    assert!(fetch_one::<UserRow>(b"invalid").is_err());
                }}
                "#
        );
        assert!(
            verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", &sample).is_ok(),
            "self-check: valid Drill 04 associated call must pass: {call_expr}"
        );
    }

    let drill04_wrong_call = r#"
            trait FromRow<'r>: Sized { fn from_row(raw: &'r [u8]) -> Result<Self, &'static str>; }
            struct UserRow { name: String }
            fn fetch_one<T: for<'r> FromRow<'r>>(raw: &[u8]) -> Result<T, &'static str> {
                let local_row = raw.to_vec();
                Other::from_row(&local_row)
            }
            fn main() {
                let u: UserRow = fetch_one(b"user:salma").unwrap();
                assert_eq!(u.name, "salma");
                assert!(fetch_one::<UserRow>(b"invalid").is_err());
            }
        "#;
    assert!(
        verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", drill04_wrong_call).is_err(),
        "self-check: non-T associated call must be rejected for 04_hrtb_from_row_lifetime.rs"
    );
}
