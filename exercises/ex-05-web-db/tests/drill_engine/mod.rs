//! محرك تحقق بنيوي عبر `ex_guard_kit::ParsedSource` (`syn` 2 AST) لثوابت تدريبات المستوى 5.
//!
//! مفصول عن `src/lib.rs` وخالٍ تمامًا من أي حلول مرجعية للتدريبات.

use ex_guard_kit::{DrillContract, DrillSuite, ParsedSource};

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
                        || increment.contains_call("try_update")
                        || increment.contains_call("compare_exchange")
                        || increment.contains_call("compare_exchange_weak")
                        || increment.contains_call("fetch_update")
                        || increment.contains_call("store")
                        || increment.contains_call("lock")
                        || increment.contains_call("write");
                    if !has_interior_mut_op {
                        return Err(
                            "انتهاك التعديل الداخلي في التدريب 02: يجب تحديث `self.in_flight` داخل `AppState::increment` عبر واجهة التعديل الداخلي (`fetch_add`/`try_update`/`compare_exchange`/`store`/`lock`/`write`)."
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
                        || main_body.contains_call("try_update")
                        || main_body.contains_call("compare_exchange")
                        || main_body.contains_call("compare_exchange_weak")
                        || main_body.contains_call("fetch_update")
                        || main_body.contains_call("store")
                        || main_body.contains_call("lock")
                        || main_body.contains_call("write");
                    if !has_interior_mut_op {
                        return Err(
                            "انتهاك التعديل الداخلي في التدريب 02: يجب تحديث `state.in_flight` عبر واجهة التعديل الداخلي (`fetch_add`/`try_update`/`compare_exchange`/`store`/`lock`/`write`)."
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

/// غلاف توافق خلفي لاستدعاء الفحوصات الذاتية لعقود التدريبات من اختبارات الصيانة.
#[allow(dead_code)]
pub fn assert_drill_harness_self_checks() {
    let suite = DrillSuite::new("ex05_web_db_self_check", env!("CARGO_MANIFEST_DIR"))
        .add_lib_with_driver("01_sealed_auth_typestate.rs", "drill_01", true, "")
        .with_contract(drill_contract("01_sealed_auth_typestate.rs"))
        .add_lib_with_driver("02_send_sync_app_state.rs", "drill_02", true, "")
        .with_contract(drill_contract("02_send_sync_app_state.rs"))
        .add_lib_with_driver("03_oneshot_idempotency_lease.rs", "drill_03", true, "")
        .with_contract(drill_contract("03_oneshot_idempotency_lease.rs"))
        .add_lib_with_driver("04_hrtb_from_row_lifetime.rs", "drill_04", true, "")
        .with_contract(drill_contract("04_hrtb_from_row_lifetime.rs"));
    assert_drill_contract_self_checks(&suite);
}

/// فحص ذاتي لحارس التدريبات بعيّنات تركيبية مجرّدة لا تنتمي لمجال التدريبات،
/// للتحقق من دقة التحليل عبر `ex_guard_kit::ParsedSource` ورفض القوالب الفارغة والتحايلات.
pub fn assert_drill_contract_self_checks(suite: &DrillSuite) {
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

    suite.assert_contract_self_checks(&[
        (
            "01_sealed_auth_typestate.rs",
            "pub fields on AuthToken",
            r#"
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
        pub fn protected_billing_handler(_token: &auth_gate::AuthToken<auth_gate::Verified>) -> String {
            todo!()
        }
        pub fn authorize_and_bill(
            _raw: auth_gate::AuthToken<auth_gate::Unverified>,
            _revoked: &[&str],
        ) -> Result<String, &'static str> {
            todo!()
        }
    "#,
        ),
        (
            "02_send_sync_app_state.rs",
            "plain mutable usize bypass",
            r#"
        pub struct AppState { in_flight: usize }
        impl AppState {
            pub fn new() -> Self { todo!() }
            pub fn increment(&mut self) { todo!() }
            pub fn current(&self) -> usize { todo!() }
        }
        pub fn mount_shared_state<S: Send + Sync + 'static>(_s: S) -> S { todo!() }
        pub fn build_mounted_state() -> AppState { mount_shared_state(todo!()) }
    "#,
        ),
        (
            "02_send_sync_app_state.rs",
            "string decoy AppState bypass",
            r##"
        const DECOY: &str = "struct AppState { in_flight: AtomicUsize }";
        pub struct AppState { in_flight: usize }
        impl AppState {
            pub fn increment(&self) { let _ = self.in_flight.fetch_add(todo!()); }
        }
        pub fn mount_shared_state<S: Send + Sync + 'static>(_s: S) -> S { todo!() }
        pub fn build_mounted_state() -> AppState { mount_shared_state(todo!()) }
    "##,
        ),
        (
            "02_send_sync_app_state.rs",
            "mod decoy build_mounted_state bypass",
            r#"
        pub struct AppState { in_flight: AtomicUsize }
        impl AppState {
            pub fn increment(&self) { let _ = self.in_flight.fetch_add(todo!()); }
        }
        pub fn mount_shared_state<S: Send + Sync + 'static>(_s: S) -> S { todo!() }
        mod decoy {
            pub fn build_mounted_state() {
                let _ = super::mount_shared_state;
                todo!()
            }
        }
        pub fn build_mounted_state() {}
    "#,
        ),
        (
            "02_send_sync_app_state.rs",
            "decoy AtomicUsize AppState",
            r#"
        mod decoy { struct AppState { in_flight: AtomicUsize } }
        pub struct AppState { in_flight: usize }
        impl AppState { pub fn increment(&self) { let _ = self.in_flight.fetch_add(todo!()); } }
        pub fn mount_shared_state<S: Send + Sync + 'static>(_s: S) -> S { todo!() }
        pub fn build_mounted_state() -> AppState { mount_shared_state(todo!()) }
    "#,
        ),
        (
            "02_send_sync_app_state.rs",
            "real let mut state bypass",
            "struct AppState { in_flight: AtomicUsize } fn mount_shared_state<S: Send + Sync + 'static>(_s: S) -> S { todo!() } fn main() { let mut state: AppState = mount_shared_state(todo!()); let _ = state.in_flight.fetch_add(todo!()); assert_eq!(0, 0); }",
        ),
        (
            "03_oneshot_idempotency_lease.rs",
            "borrowed complete parameter",
            r#"
            pub struct IdempotencyLease;
            pub struct MiniIdemStore;
            impl MiniIdemStore {
                pub fn begin(&self) -> IdempotencyLease { todo!() }
                pub fn complete(&mut self, _lease: &IdempotencyLease) { todo!() }
                pub fn abort(&mut self, _lease: IdempotencyLease) { todo!() }
            }
            pub fn process_payment(store: &mut MiniIdemStore) {
                let _ = store.begin();
                store.complete(todo!());
                store.abort(todo!());
            }
            "#,
        ),
        (
            "03_oneshot_idempotency_lease.rs",
            "borrowed abort parameter",
            r#"
            pub struct IdempotencyLease;
            pub struct MiniIdemStore;
            impl MiniIdemStore {
                pub fn begin(&self) -> IdempotencyLease { todo!() }
                pub fn complete(&mut self, _lease: IdempotencyLease) { todo!() }
                pub fn abort(&mut self, _lease: &IdempotencyLease) { todo!() }
            }
            pub fn process_payment(store: &mut MiniIdemStore) {
                let _ = store.begin();
                store.complete(todo!());
                store.abort(todo!());
            }
            "#,
        ),
        (
            "04_hrtb_from_row_lifetime.rs",
            "non-T associated call",
            r#"
        pub trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }
        pub struct UserRow;
        pub fn fetch_one<T: for<'r> FromRow<'r>>(_raw: &[u8]) -> Option<T> {
            let _ = Other::from_row(todo!());
            todo!()
        }
    "#,
        ),
    ]);

    // التحقق من قبول الترتيبات الاصطلاحية الصالحة لقيد `Send + Sync + 'static` في التدريب 02
    for valid_sig in [
        "pub fn mount_shared_state<S: Send + Sync + 'static>(_s: S) -> S { todo!() }",
        "pub fn mount_shared_state<S: 'static + Send + Sync>(_s: S) -> S { todo!() }",
        "pub fn mount_shared_state<S: Sync + Send + 'static>(_s: S) -> S { todo!() }",
        "pub fn mount_shared_state<S>(_s: S) -> S where S: 'static + Sync + Send { todo!() }",
    ] {
        let sample = format!(
            "pub struct AppState {{ in_flight: AtomicUsize }} impl AppState {{ pub fn increment(&self) {{ let _ = self.in_flight.fetch_add(todo!()); }} }} {valid_sig} pub fn build_mounted_state() -> AppState {{ mount_shared_state(todo!()) }}"
        );
        assert!(
            verify_drill_source_invariants("02_send_sync_app_state.rs", &sample).is_ok(),
            "self-check: order-independent Send+Sync+'static signature must be accepted: {valid_sig}"
        );
    }

    for invalid_sig in [
        "pub fn mount_shared_state<S: Send + 'static>(_s: S) -> S { todo!() }",
        "pub fn mount_shared_state<S: Send + Sync>(_s: S) -> S { todo!() }",
    ] {
        let sample = format!(
            "pub struct AppState {{ in_flight: AtomicUsize }} impl AppState {{ pub fn increment(&self) {{ let _ = self.in_flight.fetch_add(todo!()); }} }} {invalid_sig} pub fn build_mounted_state() -> AppState {{ mount_shared_state(todo!()) }}"
        );
        assert!(
            verify_drill_source_invariants("02_send_sync_app_state.rs", &sample).is_err(),
            "self-check: incomplete Send+Sync+'static signature must be rejected: {invalid_sig}"
        );
    }

    for valid_atomic_op in [
        "self.in_flight.try_update(todo!())",
        "self.in_flight.compare_exchange(todo!())",
        "self.in_flight.compare_exchange_weak(todo!())",
    ] {
        let sample = format!(
            "pub struct AppState {{ in_flight: AtomicUsize }} impl AppState {{ pub fn increment(&self) {{ let _ = {valid_atomic_op}; todo!() }} }} pub fn mount_shared_state<S: Send + Sync + 'static>(_s: S) -> S {{ todo!() }} pub fn build_mounted_state() -> AppState {{ mount_shared_state(todo!()) }}"
        );
        assert!(
            verify_drill_source_invariants("02_send_sync_app_state.rs", &sample).is_ok(),
            "self-check: modern rustc 1.100.1 atomic API must be accepted in Drill 02: {valid_atomic_op}"
        );
    }

    // قبول UFCS `<T as FromRow>::from_row` وكذلك `T::from_row` في التدريب 04
    for call_expr in ["T::from_row(todo!())", "<T as FromRow>::from_row(todo!())"] {
        let sample = format!(
            r#"
            pub trait FromRow<'r>: Sized {{ fn from_row(raw: &'r str) -> Option<Self>; }}
            pub struct UserRow;
            pub fn fetch_one<T: for<'r> FromRow<'r>>(_raw: &[u8]) -> Option<T> {{
                let _ = {call_expr};
                todo!()
            }}
            "#
        );
        assert!(
            verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", &sample).is_ok(),
            "self-check: valid Drill 04 associated call must pass: {call_expr}"
        );
    }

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
            "struct AppState {{ in_flight: AtomicUsize }} fn mount_shared_state<S: Send + Sync + 'static>(_s: S) -> S {{ todo!() }} fn main() {{ let state: AppState = mount_shared_state(todo!()); let _d = {lit_mut}; let _ = state.in_flight.fetch_add(todo!()); assert_eq!(0, 0); }}"
        );
        assert!(
            verify_drill_source_invariants("02_send_sync_app_state.rs", &valid_with_lit).is_ok(),
            "self-check: string literal {lit_mut} must not trigger false-positive let mut state rejection"
        );
    }

    let drill03_owned_lease_fragment = r#"
        pub struct IdempotencyLease;
        pub struct MiniIdemStore;
        impl MiniIdemStore {
            pub fn begin(&self) -> IdempotencyLease { todo!() }
            pub fn complete(&mut self, _lease: IdempotencyLease) { todo!() }
            pub fn abort(&mut self, _lease: IdempotencyLease) { todo!() }
        }
        pub fn process_payment(store: &mut MiniIdemStore) {
            let _ = store.begin();
            store.complete(todo!());
            store.abort(todo!());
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
