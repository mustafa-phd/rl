//! محرك تحقق بنيوي عبر `ex_guard_kit::ParsedSource` (`syn` 2 AST) لثوابت تدريبات المستوى 5.
//!
//! مفصول عن `src/lib.rs` وخالٍ تمامًا من أي حلول مرجعية للتدريبات.

use ex_guard_kit::{DrillContract, ParsedSource};

/// يبني عقد التحقق التصريحي لملف تدريب معيّن من المستوى 5.
pub fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_sealed_auth_typestate.rs" => DrillContract::new("01_sealed_auth_typestate.rs")
            .sealed_typestate(
                &["Unverified", "Verified"],
                Some(("TokenState", "sealed::Sealed")),
                "AuthToken",
                &["subject", "jti", "_state"],
                true,
            )
            .custom(|parsed, _raw| {
                let handler =
                    parsed.unique_fn_body("01_sealed_auth_typestate.rs", "protected_billing_handler")?;
                if !handler.sig_contains_ident("AuthToken")
                    || !handler.sig_contains_ident("Verified")
                {
                    return Err(
                        "انتهاك توقيع التدريب 01: يجب أن يشترط `protected_billing_handler` رمز `AuthToken<...Verified>`."
                            .to_string(),
                    );
                }
                if parsed.fn_body("authorize_and_bill").is_some() {
                    let entry = parsed
                        .unique_fn_body("01_sealed_auth_typestate.rs", "authorize_and_bill")?;
                    if !entry.sig_contains_ident("AuthToken")
                        || !entry.sig_contains_ident("Unverified")
                    {
                        return Err(
                            "انتهاك توقيع التدريب 01: يجب أن تستقبل `authorize_and_bill` رمز `AuthToken<...Unverified>`."
                                .to_string(),
                        );
                    }
                    if !entry.contains_call("protected_billing_handler")
                        || !entry.contains_call("verify")
                    {
                        return Err(
                            "انتهاك مسار التحقق في التدريب 01: يجب تمرير الرمز داخل `authorize_and_bill` عبر `.verify(...)` ثم `protected_billing_handler(...)`."
                                .to_string(),
                        );
                    }
                } else {
                    let main_body =
                        parsed.unique_fn_body("01_sealed_auth_typestate.rs", "main")?;
                    if !main_body.contains_call("protected_billing_handler")
                        || !main_body.contains_call("verify")
                        || !main_body.contains_macro_call("assert_eq")
                    {
                        return Err(
                            "انتهاك تأكيدات التدريب 01: يجب تمرير الرمز عبر `.verify(...)` ثم `protected_billing_handler(...)` مع الإبقاء على `assert_eq!`."
                                .to_string(),
                        );
                    }
                }
                Ok(())
            }),
        "02_send_sync_app_state.rs" => DrillContract::new("02_send_sync_app_state.rs")
            .custom(|parsed, _raw| {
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
                let mount =
                    parsed.unique_fn_body("02_send_sync_app_state.rs", "mount_shared_state")?;
                if !mount.has_type_param_bounds(&["Send", "Sync"], true) {
                    return Err(
                        "انتهاك توقيع التدريب 02: يجب الإبقاء على قيد `Send + Sync + 'static` (بأي ترتيب) في `mount_shared_state`."
                            .to_string(),
                    );
                }
                if let Some(increment) = parsed.method_body("AppState", "increment") {
                    let builder = parsed
                        .unique_fn_body("02_send_sync_app_state.rs", "build_mounted_state")?;
                    if !builder.contains_call("mount_shared_state") {
                        return Err(
                            "انتهاك بنية التدريب 02: يجب أن تستدعي `build_mounted_state` الدالة `mount_shared_state(...)`."
                                .to_string(),
                        );
                    }
                    let has_interior_mut_op = increment.contains_call("fetch_add")
                        || increment.contains_call("fetch_update")
                        || increment.contains_call("store")
                        || increment.contains_call("lock")
                        || increment.contains_call("write");
                    if !has_interior_mut_op {
                        return Err(
                            "انتهاك التعديل الداخلي في التدريب 02: يجب تحديث `self.in_flight` داخل `AppState::increment` عبر واجهة التعديل الداخلي (`fetch_add`/`fetch_update`/`store`/`lock`/`write`)."
                                .to_string(),
                        );
                    }
                } else {
                    let main_body =
                        parsed.unique_fn_body("02_send_sync_app_state.rs", "main")?;
                    if main_body.has_mut_local_binding("state") {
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
                    {
                        return Err(
                            "انتهاك تأكيدات التدريب 02: يجب استدعاء `mount_shared_state(...)` والإبقاء على `assert_eq!` داخل `main`."
                                .to_string(),
                        );
                    }
                }
                Ok(())
            }),
        "03_oneshot_idempotency_lease.rs" => DrillContract::new("03_oneshot_idempotency_lease.rs")
            .require_param_owned_type("complete", "IdempotencyLease")
            .require_param_owned_type("abort", "IdempotencyLease")
            .require_fn_calls("process_payment", &["begin", "complete", "abort"])
            .custom(|parsed, _raw| {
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
                Ok(())
            }),
        "04_hrtb_from_row_lifetime.rs" => DrillContract::new("04_hrtb_from_row_lifetime.rs")
            .require_trait_supertrait("FromRow", "Sized")
            .custom(|parsed, _raw| {
                if !parsed.contains_ident("UserRow") {
                    return Err(
                        "انتهاك بنية التدريب 04: يجب الإبقاء على `trait FromRow<'r>: Sized` وهيكل `UserRow`."
                            .to_string(),
                    );
                }
                let fetch = parsed.unique_fn_body("04_hrtb_from_row_lifetime.rs", "fetch_one")?;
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
                Ok(())
            }),
        other => panic!("unexpected drill file name: {other}"),
    }
}

/// يتحقق من الثوابت البنيوية لملفات تدريبات المستوى 5 (كمكتبات مرتبطة بسائق خارجي)
/// لمنع التحايل على أخطاء المترجم.
pub fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
    drill_contract(file_name).verify(raw_src)
}

/// فحص ذاتي لحارس التدريبات بعيّنات تركيبية مجرّدة لا تنتمي لمجال التدريبات،
/// للتحقق من دقة التحليل عبر `ex_guard_kit::ParsedSource` ورفض القوالب الفارغة والتحايلات.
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
    assert!(alpha.has_int_literal(42));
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
        assert!(
            verify_drill_source_invariants(drill, "#![crate_type = \"lib\"]").is_err(),
            "self-check: empty lib stub must be rejected for {drill}"
        );
    }

    let plain_usize_bypass = r#"
        pub struct AppState { in_flight: usize }
        impl AppState {
            pub fn new() -> Self { Self { in_flight: 0 } }
            pub fn increment(&mut self) { self.in_flight += 1; }
            pub fn current(&self) -> usize { self.in_flight }
        }
        pub fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S { s }
        pub fn build_mounted_state() -> AppState { mount_shared_state(AppState::new()) }
    "#;
    assert!(
        verify_drill_source_invariants("02_send_sync_app_state.rs", plain_usize_bypass).is_err(),
        "self-check: plain mutable usize bypass must be rejected for 02_send_sync_app_state.rs"
    );

    let string_decoy_bypass = r##"
        const DECOY: &str = "struct AppState { in_flight: AtomicUsize }";
        pub struct AppState { in_flight: usize }
        impl AppState {
            pub fn increment(&self) { let _ = self.in_flight.fetch_add(1); }
        }
        pub fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S { s }
        pub fn build_mounted_state() -> AppState { mount_shared_state(AppState { in_flight: 0 }) }
    "##;
    assert!(
        verify_drill_source_invariants("02_send_sync_app_state.rs", string_decoy_bypass).is_err(),
        "self-check: string decoy AppState bypass must be rejected for 02_send_sync_app_state.rs"
    );

    let mod_decoy_bypass = r#"
        pub struct AppState { in_flight: AtomicUsize }
        impl AppState {
            pub fn increment(&self) { self.in_flight.fetch_add(1, Ordering::Relaxed); }
        }
        pub fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S { s }
        mod decoy {
            pub fn build_mounted_state() {
                let _ = super::mount_shared_state;
            }
        }
        pub fn build_mounted_state() {}
    "#;
    assert!(
        verify_drill_source_invariants("02_send_sync_app_state.rs", mod_decoy_bypass).is_err(),
        "self-check: mod decoy build_mounted_state bypass must be rejected for 02_send_sync_app_state.rs"
    );

    // التحقق من قبول الترتيبات الاصطلاحية الصالحة لقيد `Send + Sync + 'static` في التدريب 02
    for valid_sig in [
        "pub fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S { s }",
        "pub fn mount_shared_state<S: 'static + Send + Sync>(s: S) -> S { s }",
        "pub fn mount_shared_state<S: Sync + Send + 'static>(s: S) -> S { s }",
        "pub fn mount_shared_state<S>(s: S) -> S where S: 'static + Sync + Send { s }",
    ] {
        let sample = format!(
            "pub struct AppState {{ in_flight: AtomicUsize }} impl AppState {{ pub fn increment(&self) {{ self.in_flight.fetch_add(1, Ordering::Relaxed); }} }} {valid_sig} pub fn build_mounted_state() -> AppState {{ mount_shared_state(AppState {{ in_flight: AtomicUsize::new(0) }}) }}"
        );
        assert!(
            verify_drill_source_invariants("02_send_sync_app_state.rs", &sample).is_ok(),
            "self-check: order-independent Send+Sync+'static signature must be accepted: {valid_sig}"
        );
    }

    for invalid_sig in [
        "pub fn mount_shared_state<S: Send + 'static>(s: S) -> S { s }",
        "pub fn mount_shared_state<S: Send + Sync>(s: S) -> S { s }",
    ] {
        let sample = format!(
            "pub struct AppState {{ in_flight: AtomicUsize }} impl AppState {{ pub fn increment(&self) {{ self.in_flight.fetch_add(1, Ordering::Relaxed); }} }} {invalid_sig} pub fn build_mounted_state() -> AppState {{ mount_shared_state(AppState {{ in_flight: AtomicUsize::new(0) }}) }}"
        );
        assert!(
            verify_drill_source_invariants("02_send_sync_app_state.rs", &sample).is_err(),
            "self-check: incomplete Send+Sync+'static signature must be rejected: {invalid_sig}"
        );
    }

    // رفض جعل حقول AuthToken عامة في التدريب 01
    let drill01_pub_field_bypass = r#"
        pub mod auth_gate {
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
        pub fn protected_billing_handler(token: &auth_gate::AuthToken<auth_gate::Verified>) -> String {
            format!("billing:{}", token.subject)
        }
        pub fn authorize_and_bill(
            raw: auth_gate::AuthToken<auth_gate::Unverified>,
            revoked: &[&str],
        ) -> Result<String, &'static str> {
            let v = raw.verify(revoked)?;
            Ok(protected_billing_handler(&v))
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
        pub struct AppState { in_flight: usize }
        impl AppState { pub fn increment(&self) { let _ = self.in_flight.fetch_add(1); } }
        pub fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S { s }
        pub fn build_mounted_state() -> AppState { mount_shared_state(AppState { in_flight: 0 }) }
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
            pub trait FromRow<'r>: Sized {{ fn from_row(raw: &'r str) -> Option<Self>; }}
            pub struct UserRow {{ pub name: String }}
            pub fn fetch_one<T: for<'r> FromRow<'r>>(raw: &[u8]) -> Option<T> {{
                let local_row = String::from_utf8(raw.to_vec()).ok()?;
                {call_expr}
            }}
            "#
        );
        assert!(
            verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", &sample).is_ok(),
            "self-check: valid Drill 04 associated call must pass: {call_expr}"
        );
    }

    let drill04_wrong_call = r#"
        pub trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }
        pub struct UserRow { pub name: String }
        pub fn fetch_one<T: for<'r> FromRow<'r>>(raw: &[u8]) -> Option<T> {
            let local_row = String::from_utf8(raw.to_vec()).ok()?;
            Other::from_row(&local_row)
        }
    "#;
    assert!(
        verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", drill04_wrong_call).is_err(),
        "self-check: non-T associated call must be rejected for 04_hrtb_from_row_lifetime.rs"
    );

    // فحوص سلبية: الرموز المستهدفة داخل سلاسل نصية ("...", r#"..."#, c"...") لا تُعدّ شيفرة حقيقية
    for lit_42 in ["\"42\"", "r#\"42\"#", "c\"42\""] {
        let spoof = format!("fn only_lit() {{ let _d = {lit_42}; }}");
        let spoof_parsed = ParsedSource::parse(&spoof).expect("spoof snippet must parse");
        let body = spoof_parsed.fn_body("only_lit").expect("only_lit fn");
        assert!(
            !body.has_int_literal(42),
            "self-check: has_int_literal(42) must ignore literal {lit_42}"
        );
    }
    for lit_mut in [
        "\"let mut state = 1;\"",
        "r#\"let mut state = 1;\"#",
        "c\"let mut state = 1;\"",
    ] {
        let valid_with_lit = format!(
            "struct AppState {{ in_flight: AtomicUsize }} fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S {{ s }} fn main() {{ let state = mount_shared_state(AppState {{ in_flight: AtomicUsize::new(0) }}); let _d = {lit_mut}; state.in_flight.fetch_add(1, Ordering::Relaxed); assert_eq!(1, 1); }}"
        );
        assert!(
            verify_drill_source_invariants("02_send_sync_app_state.rs", &valid_with_lit).is_ok(),
            "self-check: string literal {lit_mut} must not trigger false-positive let mut state rejection"
        );
    }
    let real_let_mut_state = "struct AppState { in_flight: AtomicUsize } fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S { s } fn main() { let mut state = mount_shared_state(AppState { in_flight: AtomicUsize::new(0) }); state.in_flight.fetch_add(1, Ordering::Relaxed); assert_eq!(1, 1); }";
    assert!(
        verify_drill_source_invariants("02_send_sync_app_state.rs", real_let_mut_state).is_err(),
        "self-check: real `let mut state` must be rejected for 02_send_sync_app_state.rs"
    );

    // التحقق من رفض تمرير `&IdempotencyLease` بدل امتلاك التذكرة في التدريب 03
    drill_contract("03_oneshot_idempotency_lease.rs").assert_rejects_bypasses(&[
        (
            "borrowed complete parameter",
            r#"
            pub struct IdempotencyLease { key: String, generation: u64 }
            pub struct MiniIdemStore;
            impl MiniIdemStore {
                pub fn begin(&self, _k: &str, _g: u64) -> IdempotencyLease { stub_lease() }
                pub fn complete(&mut self, _lease: &IdempotencyLease) {}
                pub fn abort(&mut self, _lease: IdempotencyLease) {}
            }
            pub fn process_payment(store: &mut MiniIdemStore, k: &str, g: u64, ok: bool) {
                let lease = store.begin(k, g);
                if ok { store.complete(&lease); }
                store.abort(lease);
            }
            "#,
        ),
        (
            "borrowed abort parameter",
            r#"
            pub struct IdempotencyLease { key: String, generation: u64 }
            pub struct MiniIdemStore;
            impl MiniIdemStore {
                pub fn begin(&self, _k: &str, _g: u64) -> IdempotencyLease { stub_lease() }
                pub fn complete(&mut self, _lease: IdempotencyLease) {}
                pub fn abort(&mut self, _lease: &IdempotencyLease) {}
            }
            pub fn process_payment(store: &mut MiniIdemStore, k: &str, g: u64, ok: bool) {
                let lease = store.begin(k, g);
                if ok { store.complete(lease); } else { store.abort(&lease); }
            }
            "#,
        ),
    ]);
    let drill03_owned_lease_fragment = r#"
        pub struct IdempotencyLease { key: String, generation: u64 }
        pub struct MiniIdemStore;
        impl MiniIdemStore {
            pub fn begin(&self, _k: &str, _g: u64) -> IdempotencyLease { stub_lease() }
            pub fn complete(&mut self, _lease: IdempotencyLease) {}
            pub fn abort(&mut self, _lease: IdempotencyLease) {}
        }
        pub fn process_payment(store: &mut MiniIdemStore, k: &str, g: u64, ok: bool) {
            let lease = store.begin(k, g);
            if ok { store.complete(lease); } else { store.abort(lease); }
        }
    "#;
    assert!(
        verify_drill_source_invariants(
            "03_oneshot_idempotency_lease.rs",
            drill03_owned_lease_fragment
        )
        .is_ok(),
        "self-check: owned IdempotencyLease in complete/abort must be accepted"
    );
}
