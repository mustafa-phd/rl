//! حارس تدريبات المترجم للمستوى 5 (`exercises/ex-05-web-db/drills/*.rs`).
//!
//! مفصول عن `src/lib.rs` حتى لا تتسرب أدوات التحليل أو أي حلول مرجعية إلى شيفرة المتعلم.
//! يُترجَم كل تدريب كمكتبة معزولة (`add_lib_with_driver`, `forbid_unsafe = true`) ثم يرتبط
//! بسائق خارجي غير قابل للتلاعب يتحقق من السلوك الفعلي وقت التشغيل إلى جانب الثوابت البنيوية.

#![forbid(unsafe_code)]

mod drill_engine;

#[test]
fn drills_compile_and_pass() {
    let drill_specs: &[(&str, &str, &str)] = &[
        (
            "01_sealed_auth_typestate.rs",
            "drill_01",
            r#"
fn main() {
    let revoked = ["jti-stolen-99", "jti-expired-77"];

    let valid_a = drill_01::auth_gate::AuthToken::from_raw("svc-payments", "jti-live-01");
    assert_eq!(
        drill_01::authorize_and_bill(valid_a, &revoked),
        Ok("billing:svc-payments".to_string()),
        "يجب أن ينجح الرمز السليم ويعيد نتيجة protected_billing_handler"
    );

    let valid_b = drill_01::auth_gate::AuthToken::from_raw("svc-ledger", "jti-live-02");
    assert_eq!(
        drill_01::authorize_and_bill(valid_b, &["jti-unrelated"]),
        Ok("billing:svc-ledger".to_string()),
        "يجب أن يعكس المخرج هوية subject الفعلية للرمز الموثَّق"
    );

    let stolen = drill_01::auth_gate::AuthToken::from_raw("attacker", "jti-stolen-99");
    assert_eq!(
        drill_01::authorize_and_bill(stolen, &revoked),
        Err("token revoked"),
        "يجب رفض الرمز المُلغى عبر قائمة الإلغاء"
    );

    let dynamically_revoked =
        drill_01::auth_gate::AuthToken::from_raw("svc-payments", "jti-live-01");
    assert_eq!(
        drill_01::authorize_and_bill(dynamically_revoked, &["jti-live-01"]),
        Err("token revoked"),
        "يجب فحص قائمة revoked الممرَّرة فعليًا لكل استدعاء"
    );

    let blank_jti = drill_01::auth_gate::AuthToken::from_raw("svc-payments", "   ");
    assert_eq!(
        drill_01::authorize_and_bill(blank_jti, &[]),
        Err("token revoked"),
        "يجب رفض الرمز ذي jti الفارغ"
    );

    let verified_direct = drill_01::auth_gate::AuthToken::from_raw("svc-direct", "jti-ok")
        .verify(&[])
        .expect("يجب أن ينجح التحقق لرمز سليم");
    assert_eq!(
        drill_01::protected_billing_handler(&verified_direct),
        "billing:svc-direct"
    );
}
"#,
        ),
        (
            "02_send_sync_app_state.rs",
            "drill_02",
            r#"
use std::sync::Arc;
use std::thread;

fn main() {
    let state = Arc::new(drill_02::mount_shared_state(drill_02::build_mounted_state()));
    assert_eq!(state.current(), 0, "يجب أن يبدأ العدّاد من 0");

    state.increment();
    state.increment();
    assert_eq!(state.current(), 2, "يجب أن يعكس العدّاد زيادتَين متتاليتَين");

    let mut handles = Vec::new();
    for _ in 0..4 {
        let shared = Arc::clone(&state);
        handles.push(thread::spawn(move || {
            for _ in 0..250 {
                shared.increment();
            }
        }));
    }

    for handle in handles {
        handle.join().expect("يجب ألا يذعر أي خيط عامل");
    }

    assert_eq!(
        state.current(),
        1002,
        "يجب أن تتراكم جميع زيادات الخيوط الأربعة (2 + 4 * 250 = 1002) دون فقدان"
    );
}
"#,
        ),
        (
            "03_oneshot_idempotency_lease.rs",
            "drill_03",
            r#"
fn main() {
    let mut store = drill_03::MiniIdemStore::default();

    drill_03::process_payment(&mut store, "idem-1", 1, true);
    assert_eq!(store.completed, vec![("idem-1".to_string(), 1)]);
    assert!(
        store.aborted.is_empty(),
        "المسار الناجح يجب أن يستهلك التذكرة في complete فقط دون abort"
    );

    drill_03::process_payment(&mut store, "idem-2", 2, false);
    assert_eq!(store.completed, vec![("idem-1".to_string(), 1)]);
    assert_eq!(store.aborted, vec![("idem-2".to_string(), 2)]);

    drill_03::process_payment(&mut store, "idem-3", 99, true);
    drill_03::process_payment(&mut store, "idem-4", 100, false);
    assert_eq!(
        store.completed,
        vec![("idem-1".to_string(), 1), ("idem-3".to_string(), 99)]
    );
    assert_eq!(
        store.aborted,
        vec![("idem-2".to_string(), 2), ("idem-4".to_string(), 100)]
    );

    let ok_lease = store.begin("manual-ok", 7);
    store.complete(ok_lease);
    let err_lease = store.begin("manual-err", 8);
    store.abort(err_lease);

    assert_eq!(store.completed.last(), Some(&("manual-ok".to_string(), 7)));
    assert_eq!(store.aborted.last(), Some(&("manual-err".to_string(), 8)));
}
"#,
        ),
        (
            "04_hrtb_from_row_lifetime.rs",
            "drill_04",
            r#"
#[derive(Debug, PartialEq, Eq)]
struct DriverRow(usize);

impl<'r> drill_04::FromRow<'r> for DriverRow {
    fn from_row(raw: &'r str) -> Option<Self> {
        raw.strip_prefix("id:")?.parse::<usize>().ok().map(Self)
    }
}

fn main() {
    let salma: Option<drill_04::UserRow> = drill_04::fetch_one(b"user:salma");
    assert_eq!(
        salma,
        Some(drill_04::UserRow {
            name: "salma".to_string(),
        })
    );

    let tariq: Option<drill_04::UserRow> = drill_04::fetch_one(b"user:tariq");
    assert_eq!(
        tariq,
        Some(drill_04::UserRow {
            name: "tariq".to_string(),
        })
    );

    assert_eq!(drill_04::fetch_one::<drill_04::UserRow>(b"invalid"), None);
    assert_eq!(
        drill_04::fetch_one::<drill_04::UserRow>(&[0xFF, 0xFE]),
        None,
        "يجب إعادة None عند فشل فك ترميز UTF-8"
    );

    assert_eq!(
        drill_04::fetch_one::<DriverRow>(b"id:42"),
        Some(DriverRow(42)),
        "يجب أن تعمل fetch_one مع أي نوع يطبّق for<'r> FromRow<'r>"
    );
    assert_eq!(drill_04::fetch_one::<DriverRow>(b"id:not-a-number"), None);
}
"#,
        ),
    ];

    let mut suite = ex_guard_kit::DrillSuite::new("ex05_web_db", env!("CARGO_MANIFEST_DIR"));
    for &(file_name, crate_name, driver_src) in drill_specs {
        suite = suite.add_lib_with_driver_contract(
            drill_engine::drill_contract(file_name),
            crate_name,
            true,
            driver_src,
        );
    }
    drill_engine::assert_drill_contract_self_checks(&suite);
    suite.run();
}
