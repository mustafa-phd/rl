//! حارس تدريبات المترجم للمستوى 4 (`exercises/ex-04-atomics/drills/*.rs`).
//!
//! مفصول عن `src/lib.rs` مع عقود `DrillContract` وفحوص ذاتية سلبية عبر
//! [`DrillSuite::assert_contract_self_checks`].

#![forbid(unsafe_code)]

mod drills_self_checks;

use ex_guard_kit::{DrillContract, DrillSuite};

const THREAD_SAFE_INTERIOR_MUT_TYPES: &[&str] = &[
    "Mutex",
    "RwLock",
    "AtomicU32",
    "AtomicU64",
    "AtomicUsize",
    "AtomicI32",
    "AtomicI64",
    "AtomicIsize",
    "AtomicU16",
    "AtomicU8",
    "AtomicBool",
];

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_rc_not_send.rs" => DrillContract::new("01_rc_not_send.rs")
            .require_unique_fn("share_label_across_thread")
            .custom(|parsed, _raw| {
                if parsed.contains_ident("Rc") {
                    return Err(
                        "انتهاك ثابت التدريب 01: يُمنع إبقاء `Rc`؛ استبدله بـ `std::sync::Arc` لمشاركة الملكية عبر الخيوط."
                            .to_string(),
                    );
                }
                if !parsed.contains_ident("Arc") {
                    return Err(
                        "انتهاك ثابت التدريب 01: يجب استخدام `Arc` لمشاركة نفس النص بين الخيطين دون استنساخه."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "02_refcell_not_sync.rs" => DrillContract::new("02_refcell_not_sync.rs")
            .require_unique_fn("concurrent_increment")
            .custom(|parsed, _raw| {
                if parsed.contains_ident("RefCell") {
                    return Err(
                        "انتهاك ثابت التدريب 02: يُمنع استخدام `RefCell` غير الآمن بين الخيوط (`!Sync`)."
                            .to_string(),
                    );
                }
                if !THREAD_SAFE_INTERIOR_MUT_TYPES
                    .iter()
                    .any(|ident| parsed.contains_ident(ident))
                {
                    return Err(
                        "انتهاك ثابت التدريب 02: يجب استخدام أداة تعديل داخلي آمنة بين الخيوط (`Mutex` أو `RwLock` أو نوع ذرّي مثل `AtomicU32`)."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "03_scoped_vs_static_lifetime.rs" => DrillContract::new("03_scoped_vs_static_lifetime.rs")
            .require_unique_fn("parallel_sum")
            .custom(|parsed, _raw| {
                if parsed.contains_ident("Arc") {
                    return Err(
                        "انتهاك ثابت التدريب 03: يُمنع التحايل باستخدام `Arc`؛ استعر الشريحة محليًا عبر `std::thread::scope`."
                            .to_string(),
                    );
                }
                let body = parsed.unique_fn_body(
                    "03_scoped_vs_static_lifetime.rs",
                    "parallel_sum",
                )?;
                let uses_thread_scope = body.contains_call("scope")
                    && (parsed.contains_path(&["thread", "scope"])
                        || parsed.has_use_path(&["std", "thread", "scope"])
                        || parsed.has_use_path(&["thread", "scope"]));
                if !uses_thread_scope {
                    return Err(
                        "انتهاك ثابت التدريب 03: يجب استخدام `std::thread::scope` داخل `parallel_sum` لجمع نصفي الشريحة بالتوازي."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "04_pin_unpin_self_ref.rs" => DrillContract::new("04_pin_unpin_self_ref.rs")
            .require_unique_fn("drive_pinned")
            .custom(|parsed, _raw| {
                let body = parsed.unique_fn_body("04_pin_unpin_self_ref.rs", "drive_pinned")?;
                if parsed.has_any_unsafe_code()
                    || body.is_unsafe_fn()
                    || body.has_unsafe_block()
                    || parsed.contains_call("new_unchecked")
                {
                    return Err(
                        "انتهاك الأمان في التدريب 04: يُمنع استخدام `unsafe` (في أي موضع بالملف) أو `Pin::new_unchecked`؛ ثبّت الـ `Future` على المكدّس بأمان عبر الماكرو `std::pin::pin!`."
                            .to_string(),
                    );
                }
                if parsed.contains_ident("Box") {
                    return Err(
                        "انتهاك التثبيت على المكدّس في التدريب 04: يُمنع التثبيت على الكومة عبر `Box::pin`؛ استخدم الماكرو `std::pin::pin!` للتثبيت الآمن على المكدّس."
                            .to_string(),
                    );
                }
                if !body.contains_macro_call("pin") {
                    return Err(
                        "انتهاك التثبيت على المكدّس في التدريب 04: يجب استدعاء الماكرو `pin!` (مثل `std::pin::pin!(fut)`) داخل `drive_pinned`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "05_mutex_guard_across_await.rs" => DrillContract::new("05_mutex_guard_across_await.rs")
            .require_unique_fn("record_and_yield")
            .require_unique_fn("assert_send")
            .custom(|parsed, _raw| {
                if !parsed.contains_call("assert_send") || !parsed.contains_call("record_and_yield")
                {
                    return Err(
                        "انتهاك ثابت التدريب 05: يجب الإبقاء على التحقق من `record_and_yield` عبر `assert_send` لضمان بقاء الـ `Future` محققًا لـ `Send`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "06_borrowed_permit_across_spawn.rs" => {
            DrillContract::new("06_borrowed_permit_across_spawn.rs")
                .require_unique_fn("spawn_with_owned_permit")
                .custom(|parsed, _raw| {
                    let body = parsed.unique_fn_body(
                        "06_borrowed_permit_across_spawn.rs",
                        "spawn_with_owned_permit",
                    )?;
                    if parsed.has_any_unsafe_code()
                        || body.is_unsafe_fn()
                        || body.has_unsafe_block()
                    {
                        return Err(
                            "انتهاك الأمان في التدريب 06: يُمنع استخدام `unsafe` (في أي موضع بالملف) لتمديد مدة الصلاحية؛ انقل ملكية `Arc<SpawnPermitPool>` إلى داخل `SpawnPermitGuard`."
                                .to_string(),
                        );
                    }
                    if !parsed.contains_ident("Arc") {
                        return Err(
                            "انتهاك ثابت التدريب 06: يجب استخدام `Arc<SpawnPermitPool>` لنقل ملكية التصريح عبر حدود الخيط."
                                .to_string(),
                        );
                    }
                    if !body.contains_call("spawn") {
                        return Err(
                            "انتهاك ثابت التدريب 06: يجب استدعاء `thread::spawn` داخل `spawn_with_owned_permit` مع نقل التصريح إلى داخل الإغلاق."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        other => panic!("unexpected drill file name: {other}"),
    }
}

fn assert_drill_contract_self_checks(suite: &DrillSuite) {
    suite.assert_contract_self_checks(drills_self_checks::NEGATIVE_AST_CASES);
    suite.assert_contract_bypasses(&drills_self_checks::mutated_bypass_cases());
    drills_self_checks::assert_extra_self_checks();
}

#[test]
fn drills_compile_and_pass() {
    let mut suite = DrillSuite::new("ex_04", env!("CARGO_MANIFEST_DIR"));
    for (file_name, crate_name, driver_src) in drills_self_checks::drivers::DRILL_SPECS {
        suite = suite.add_lib_with_driver_contract(
            drill_contract(file_name),
            crate_name,
            true,
            driver_src,
        );
    }
    assert_drill_contract_self_checks(&suite);
    suite.run();
}
