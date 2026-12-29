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
            .require_fn_sig_idents("protected_billing_handler", &["AuthToken", "Verified"])
            .custom(|parsed, _raw| {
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
            .require_struct_field_type_any(
                "AppState",
                "in_flight",
                &["AtomicUsize", "Mutex", "RwLock"],
            )
            .require_type_param_bounds("mount_shared_state", &["Send", "Sync"], true)
            .custom(|parsed, _raw| {
                const INTERIOR_MUT_OPS: &[&str] = &[
                    "fetch_add",
                    "try_update",
                    "compare_exchange",
                    "compare_exchange_weak",
                    "fetch_update",
                    "store",
                    "lock",
                    "write",
                ];
                if let Some(increment) = parsed.method_body("AppState", "increment") {
                    let builder = parsed
                        .unique_fn_body("02_send_sync_app_state.rs", "build_mounted_state")?;
                    if !builder.contains_call("mount_shared_state") {
                        return Err(
                            "انتهاك بنية التدريب 02: يجب أن تستدعي `build_mounted_state` الدالة `mount_shared_state(...)`."
                                .to_string(),
                        );
                    }
                    if !INTERIOR_MUT_OPS.iter().any(|op| increment.contains_call(op)) {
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
                    if !INTERIOR_MUT_OPS.iter().any(|op| main_body.contains_call(op)) {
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
            .require_fn_calls("process_payment", &["begin", "complete"])
            .forbid_trait_on_type("IdempotencyLease", "Copy")
            .forbid_trait_on_type("IdempotencyLease", "Clone")
            .forbid_idents(&["Copy", "Clone"])
            .custom(|parsed, _raw| {
                let complete = parsed.method_body("IdempotencyLease", "complete").ok_or_else(
                    || {
                        "انتهاك عقد التدريب 03: يجب تعريف `IdempotencyLease::complete(mut self)` بالملكية."
                            .to_string()
                    },
                )?;
                let takes_owned_self = complete
                    .sig()
                    .and_then(|sig| sig.receiver())
                    .is_some_and(|recv| recv.reference.is_none());
                if !takes_owned_self {
                    return Err(
                        "انتهاك أحادية الاستهلاك في التدريب 03: يجب أن تستهلك `IdempotencyLease::complete` التذكرة بالملكية (`self`/`mut self`) لا بالاستعارة."
                            .to_string(),
                    );
                }
                if !parsed.has_trait_impl_for("Drop", "IdempotencyLease") {
                    return Err(
                        "انتهاك RAII في التدريب 03: يجب تطبيق `impl Drop for IdempotencyLease<'_>` للتراجع التلقائي عند الإسقاط."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "04_hrtb_from_row_lifetime.rs" => DrillContract::new("04_hrtb_from_row_lifetime.rs")
            .require_trait_supertrait("FromRow", "Sized")
            .require_ident("UserRow")
            .require_hrtb_bound("fetch_one", "FromRow")
            .require_fn_associated_call("fetch_one", "T", "from_row"),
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
    assert_synthetic_ast_checks();
    assert_negative_contract_bypasses(suite);
    assert_positive_and_literal_variants();
}

fn assert_synthetic_ast_checks() {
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
}

fn assert_negative_contract_bypasses(suite: &DrillSuite) {
    let drill01_base = r#"
        pub mod auth_gate {
            use std::marker::PhantomData;
            mod sealed { pub trait Sealed {} }
            pub trait TokenState: sealed::Sealed {}
            pub struct Unverified(());
            pub struct Verified(());
            pub struct AuthToken<S: TokenState> {
                subject: String,
                jti: String,
                _state: PhantomData<fn() -> S>,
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
    "#;
    let drill02_base = r#"
        pub struct AppState { in_flight: AtomicUsize }
        impl AppState {
            pub fn increment(&self) { let _ = self.in_flight.fetch_add(todo!()); }
        }
        pub fn mount_shared_state<S: Send + Sync + 'static>(_s: S) -> S { todo!() }
        pub fn build_mounted_state() -> AppState { mount_shared_state(todo!()) }
    "#;
    let drill03_base = r#"
        pub struct IdempotencyLease<'a>(&'a MiniIdemStore);
        impl IdempotencyLease<'_> {
            pub fn complete(mut self) { todo!() }
        }
        impl Drop for IdempotencyLease<'_> {
            fn drop(&mut self) {}
        }
        pub struct MiniIdemStore;
        impl MiniIdemStore {
            pub fn begin(&self) -> IdempotencyLease<'_> { todo!() }
        }
        pub fn process_payment(store: &MiniIdemStore) {
            let _ = store.begin();
            IdempotencyLease::complete(todo!());
        }
    "#;

    let mut mutated_cases =
        ex_guard_kit::BypassMutator::new("01_sealed_auth_typestate.rs", drill01_base)
            .pub_field("subject: String")
            .pub_sealed_mod("mod sealed")
            .build();
    ex_guard_kit::BypassMutator::new("02_send_sync_app_state.rs", drill02_base)
        .replace_with_decoy(
            "string decoy AppState bypass",
            "in_flight: AtomicUsize",
            "in_flight: usize",
            r#"const DECOY: &str = "struct AppState { in_flight: AtomicUsize }";"#,
        )
        .replace_with_decoy(
            "decoy AtomicUsize AppState",
            "in_flight: AtomicUsize",
            "in_flight: usize",
            "mod decoy { struct AppState { in_flight: AtomicUsize } }",
        )
        .extend_into(&mut mutated_cases);
    ex_guard_kit::BypassMutator::new("03_oneshot_idempotency_lease.rs", drill03_base)
        .replace(
            "borrowed complete receiver",
            "pub fn complete(mut self)",
            "pub fn complete(&mut self)",
        )
        .replace(
            "missing Drop impl",
            "impl Drop for IdempotencyLease<'_> {\n            fn drop(&mut self) {}\n        }",
            "",
        )
        .extend_into(&mut mutated_cases);

    suite.assert_contract_self_checks(&[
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
            "real let mut state bypass",
            "struct AppState { in_flight: AtomicUsize } fn mount_shared_state<S: Send + Sync + 'static>(_s: S) -> S { todo!() } fn main() { let mut state: AppState = mount_shared_state(todo!()); let _ = state.in_flight.fetch_add(todo!()); assert_eq!(0, 0); }",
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
    suite.assert_contract_bypasses(&mutated_cases);
}

fn assert_positive_and_literal_variants() {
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
        pub struct IdempotencyLease<'a>(&'a MiniIdemStore);
        impl IdempotencyLease<'_> {
            pub fn complete(mut self) { todo!() }
        }
        impl Drop for IdempotencyLease<'_> {
            fn drop(&mut self) {}
        }
        pub struct MiniIdemStore;
        impl MiniIdemStore {
            pub fn begin(&self) -> IdempotencyLease<'_> { todo!() }
        }
        pub fn process_payment(store: &MiniIdemStore) {
            let _ = store.begin();
            IdempotencyLease::complete(todo!());
        }
    "#;
    assert!(
        verify_drill_source_invariants(
            "03_oneshot_idempotency_lease.rs",
            drill03_owned_lease_fragment
        )
        .is_ok(),
        "self-check: owned IdempotencyLease::complete(mut self) with Drop must be accepted"
    );
}
