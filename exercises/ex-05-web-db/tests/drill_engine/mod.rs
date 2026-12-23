//! محرك تحقق بنيوي عبر `ex_guard_kit::ParsedSource` (`syn` 2 AST) لثوابت تدريبات المستوى 5.
//!
//! مفصول عن `src/lib.rs` وخالٍ تمامًا من أي حلول مرجعية للتدريبات.
//! ملاحظة: يُستخدم `ex_guard_kit::ParsedSource` في اختبارات Cargo (`#[cfg(test)]`)، بينما
//! يوفّر فرع `#[cfg(not(test))]` توافقًا خفيفًا مع محرّك الانحدار المستقل بـ `rustc` في
//! `scripts/test_verify_course.py` الذي يضمّن هذا الملف مباشرةً دون ربط حزم Cargo.

#[cfg(test)]
pub use ast_impl::{assert_drill_harness_self_checks, verify_drill_source_invariants};

#[cfg(not(test))]
pub use standalone_fallback::{assert_drill_harness_self_checks, verify_drill_source_invariants};

fn strip_comments_and_compact(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let b = src.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i + 1 < b.len() && depth > 0 {
                if b[i] == b'/' && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else {
            let ch = src[i..].chars().next().unwrap_or(' ');
            if !ch.is_whitespace() {
                out.push(ch);
            }
            i += ch.len_utf8();
        }
    }
    out
}

fn app_state_in_flight_is_thread_safe(raw_src: &str) -> bool {
    let c = strip_comments_and_compact(raw_src);
    let Some(start) = c.find("structAppState{") else {
        return false;
    };
    let rest = &c[start + "structAppState{".len()..];
    let Some(end) = rest.find('}') else {
        return false;
    };
    let struct_body = &rest[..end];
    let Some(field_idx) = struct_body.find("in_flight:") else {
        return false;
    };
    let after_colon = &struct_body[field_idx + "in_flight:".len()..];
    let field_ty = after_colon
        .split_once(',')
        .map_or(after_colon, |(ty, _)| ty);
    field_ty.contains("AtomicUsize") || field_ty.contains("Mutex") || field_ty.contains("RwLock")
}

#[cfg(not(test))]
mod standalone_fallback {
    use super::{app_state_in_flight_is_thread_safe, strip_comments_and_compact};

    pub fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        let c = strip_comments_and_compact(raw_src);
        match file_name {
            "01_sealed_auth_typestate.rs" => {
                for req in [
                    "pubstructUnverified(());",
                    "pubstructVerified(());",
                    "pubtraitTokenState:sealed::Sealed",
                    "fnprotected_billing_handler",
                    "billing:svc-payments",
                    "tokenrevoked",
                ] {
                    if !c.contains(req) {
                        return Err(format!("missing invariant `{req}` in {file_name}"));
                    }
                }
            }
            "02_send_sync_app_state.rs" => {
                for req in [
                    "AppState",
                    "in_flight",
                    "fnmount_shared_state",
                    "Send+Sync+'static",
                    "assert_eq!",
                ] {
                    if !c.contains(req) {
                        return Err(format!("missing invariant `{req}` in {file_name}"));
                    }
                }
                if !app_state_in_flight_is_thread_safe(raw_src) {
                    return Err(format!(
                        "missing thread-safe interior mutability (`AtomicUsize`/`Mutex`/`RwLock`) on `AppState::in_flight` in {file_name}"
                    ));
                }
                if c.contains("letmutstate") {
                    return Err(format!(
                        "forbidden plain mutable `let mut state` bypass in {file_name}"
                    ));
                }
            }
            "03_oneshot_idempotency_lease.rs" => {
                if c.contains("Clone") || c.contains("Copy") {
                    return Err(format!("forbidden Clone/Copy in {file_name}"));
                }
                for req in [
                    "fnprocess_payment",
                    ".begin(",
                    ".complete(",
                    ".abort(",
                    "idem-1",
                    "idem-2",
                ] {
                    if !c.contains(req) {
                        return Err(format!("missing invariant `{req}` in {file_name}"));
                    }
                }
            }
            "04_hrtb_from_row_lifetime.rs" => {
                for req in [
                    "FromRow<'r>:Sized",
                    "UserRow",
                    "fnfetch_one",
                    "for<'r>FromRow<'r>",
                    "T::from_row(",
                    "user:salma",
                    "invalid",
                ] {
                    if !c.contains(req) {
                        return Err(format!("missing invariant `{req}` in {file_name}"));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn assert_drill_harness_self_checks() {
        for drill in [
            "01_sealed_auth_typestate.rs",
            "02_send_sync_app_state.rs",
            "03_oneshot_idempotency_lease.rs",
            "04_hrtb_from_row_lifetime.rs",
        ] {
            assert!(verify_drill_source_invariants(drill, "fn main() {}").is_err());
        }
        let plain_usize_bypass = "struct AppState { in_flight: usize } fn mount_shared_state<S: Send + Sync + 'static>(s: S) -> S { s } fn main() { let mut state = mount_shared_state(AppState { in_flight: 0 }); state.in_flight += 2; assert_eq!(state.in_flight, 2); }";
        assert!(
            verify_drill_source_invariants("02_send_sync_app_state.rs", plain_usize_bypass)
                .is_err()
        );
    }
}

#[cfg(test)]
mod ast_impl {
    use super::app_state_in_flight_is_thread_safe;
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
                let Some(handler) = parsed.fn_body("protected_billing_handler") else {
                    return Err(
                        "انتهاك بنية التدريب 01: يجب الإبقاء على `fn protected_billing_handler`."
                            .to_string(),
                    );
                };
                if !handler.sig_contains_ident("AuthToken")
                    || !handler.sig_contains_ident("Verified")
                {
                    return Err(
                        "انتهاك توقيع التدريب 01: يجب أن يشترط `protected_billing_handler` رمز `AuthToken<...Verified>`."
                            .to_string(),
                    );
                }
                let Some(main_body) = parsed.fn_body("main") else {
                    return Err("انتهاك بنية التدريب 01: يجب الإبقاء على `fn main`.".to_string());
                };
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
                let has_sync_type = parsed.contains_ident("AtomicUsize")
                    || parsed.contains_ident("Mutex")
                    || parsed.contains_ident("RwLock");
                if !has_sync_type || !app_state_in_flight_is_thread_safe(raw_src) {
                    return Err(
                        "انتهاك التعديل الداخلي الآمن في التدريب 02: يجب استخدام نوع تعديل داخلي آمن بين الخيوط (`AtomicUsize` أو `Mutex` أو `RwLock`) للحقل `AppState::in_flight` بدل `usize` العادي."
                            .to_string(),
                    );
                }
                let Some(mount) = parsed.fn_body("mount_shared_state") else {
                    return Err(
                        "انتهاك بنية التدريب 02: يجب الإبقاء على `fn mount_shared_state`."
                            .to_string(),
                    );
                };
                if !mount.sig_compact().contains("Send+Sync+'static") {
                    return Err(
                        "انتهاك توقيع التدريب 02: يجب الإبقاء على قيد `Send + Sync + 'static` في `mount_shared_state`."
                            .to_string(),
                    );
                }
                let Some(main_body) = parsed.fn_body("main") else {
                    return Err("انتهاك بنية التدريب 02: يجب الإبقاء على `fn main`.".to_string());
                };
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
                if parsed.contains_ident("Copy") || parsed.contains_ident("Clone") {
                    return Err(
                        "انتهاك ثابت التدريب 03: يُمنع إضافة `Copy` أو `Clone` إلى `IdempotencyLease`."
                            .to_string(),
                    );
                }
                let Some(fn_body) = parsed.fn_body("process_payment") else {
                    return Err(
                        "انتهاك بنية التدريب 03: يجب الإبقاء على الدالة `fn process_payment` بجسم متوازن."
                            .to_string(),
                    );
                };
                if !fn_body.contains_call("begin")
                    || !fn_body.contains_call("complete")
                    || !fn_body.contains_call("abort")
                {
                    return Err(
                        "انتهاك ثابت التدريب 03: يجب الإبقاء على `.begin(...)` و`.complete(...)` و`.abort(...)` داخل `process_payment`."
                            .to_string(),
                    );
                }
                let Some(main_body) = parsed.fn_body("main") else {
                    return Err("انتهاك بنية التدريب 03: يجب الإبقاء على `fn main`.".to_string());
                };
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
                let Some(fetch) = parsed.fn_body("fetch_one") else {
                    return Err(
                        "انتهاك بنية التدريب 04: يجب الإبقاء على الدالة `fn fetch_one` بجسم متوازن."
                            .to_string(),
                    );
                };
                if !fetch.has_hrtb_trait_bound("FromRow") {
                    return Err(
                        "انتهاك ثابت HRTB في التدريب 04: يجب استخدام قيد عالي الرتبة `for<'r> FromRow<'r>` في توقيع `fetch_one`."
                            .to_string(),
                    );
                }
                if !fetch.contains_call("from_row") || !fetch.contains_path(&["T", "from_row"]) {
                    return Err(
                        "انتهاك ثابت التدريب 04: يجب الإبقاء على استدعاء `T::from_row(...)` داخل `fetch_one`."
                            .to_string(),
                    );
                }
                let Some(main_body) = parsed.fn_body("main") else {
                    return Err("انتهاك بنية التدريب 04: يجب الإبقاء على `fn main`.".to_string());
                };
                if !main_body.contains_call("fetch_one")
                    || !main_body.contains_macro_call("assert_eq")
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
                        "انتهاك تأكيدات التدريب 04: يجب الإبقاء على التحقق من \"salma\"."
                            .to_string(),
                    );
                }
                if !parsed.has_byte_string_literal(b"invalid") {
                    return Err(
                        "انتهاك تأكيدات التدريب 04: يجب الإبقاء على التحقق من b\"invalid\"."
                            .to_string(),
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
            verify_drill_source_invariants("02_send_sync_app_state.rs", plain_usize_bypass)
                .is_err(),
            "self-check: plain mutable usize bypass must be rejected for 02_send_sync_app_state.rs"
        );
    }
}
