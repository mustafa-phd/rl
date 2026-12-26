//! حارس تدريبات المترجم ونظافة الماكروز للمستوى 3 (`exercises/ex-03-errors-and-macros/drills/*.rs`).
//!
//! مفصول عن `src/lib.rs` مع فحوص ذاتية موحّدة عبر [`DrillSuite::assert_contract_self_checks`].

#![forbid(unsafe_code)]

mod drills_self_checks;

use ex_guard_kit::{DrillContract, DrillSuite};

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_macro_path_hygiene.rs" => DrillContract::new("01_macro_path_hygiene.rs")
            .require_unique_fn("render_metric")
            .require_fn_macro_calls("run", &["format_metric"])
            .forbid_call_in_fn("run", "render_metric")
            .custom(|parsed, _raw| {
                if !parsed.macro_rules_contains_tokens(
                    "format_metric",
                    &["$", "crate", ":", ":", "render_metric"],
                ) {
                    return Err(
                        "انتهاك نظافة المسارات في التدريب 01: يجب استدعاء `$crate::render_metric` داخل الماكرو المصدَّر `format_metric!`."
                            .to_string(),
                    );
                }
                if parsed.has_use_path(&["crate", "render_metric"])
                    || parsed.has_use_path(&["super", "render_metric"])
                {
                    return Err(
                        "انتهاك نظافة المسارات في التدريب 01: يُمنع استيراد `render_metric` داخل `mod caller`؛ أصلح المسار داخل الماكرو نفسه."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "02_tt_muncher_order.rs" => DrillContract::new("02_tt_muncher_order.rs")
            .require_fn_macro_calls("sample_schedule", &["cron_tasks"])
            .custom(|parsed, _raw| {
                if !parsed.macro_rules_arm_precedes_catchall(
                    "cron_tasks",
                    &["@", "munch"],
                    &["stringify", "!"],
                ) {
                    return Err(
                        "انتهاك ترتيب قواعد ملتهم الرموز في التدريب 02: يجب أن تسبق جميع قواعد `@munch` داخل `macro_rules! cron_tasks` القاعدة الشاملة `($($tokens:tt)*)` مع الإبقاء على `stringify!` داخل جسم إحدى قواعد `@munch`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "03_error_source_and_from.rs" => DrillContract::new("03_error_source_and_from.rs")
            .require_trait_impl_with_type_arg("From", "ParseIntError", "PortError")
            .require_trait_impl_for("Error", "PortError")
            .require_trait_impl_for("Display", "PortError")
            .require_fn_calls("load_port", &["parse"])
            .custom(|parsed, _raw| {
                if !parsed.type_has_non_exhaustive("PortError") {
                    return Err(
                        "انتهاك قابلية التطور في التدريب 03: يجب أن يحمل `PortError` السمة `#[non_exhaustive]`."
                            .to_string(),
                    );
                }
                let load_fn =
                    parsed.unique_fn_body("03_error_source_and_from.rs", "load_port")?;
                if !load_fn.has_try_operator() {
                    return Err(
                        "انتهاك التحويل التلقائي في التدريب 03: يجب استخدام `parse()` مع عامل `?` داخل `load_port`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "04_orphan_rule_newtype.rs" => {
            DrillContract::new("04_orphan_rule_newtype.rs").custom(|parsed, _raw| {
                if parsed.has_trait_impl_for("Display", "BTreeSet") {
                    return Err(
                        "انتهاك قاعدة اليتيم في التدريب 04: لا يجوز تطبيق `Display` مباشرةً على النوع الأجنبي `BTreeSet`."
                            .to_string(),
                    );
                }
                if !parsed.has_local_newtype_trait_impl("Display", "BTreeSet", "fmt") {
                    return Err(
                        "انتهاك قاعدة اليتيم في التدريب 04: يجب تطبيق `fmt::Display` (`fn fmt`) على بنية محلية تغلّف حقل `BTreeSet` وتقرأ `self` داخل `fn fmt`."
                            .to_string(),
                    );
                }
                let fmt_fn =
                    parsed.unique_fn_body("04_orphan_rule_newtype.rs", "format_tags")?;
                if !(fmt_fn.contains_call("to_string") || fmt_fn.contains_macro_call("format")) {
                    return Err(
                        "انتهاك التنسيق في التدريب 04: يجب تنسيق النوع المحلي داخل `format_tags` عبر `to_string()` أو `format!`."
                            .to_string(),
                    );
                }
                Ok(())
            })
        }
        "05_visibility_and_cfg_hygiene.rs" => {
            DrillContract::new("05_visibility_and_cfg_hygiene.rs")
                .require_inner_attr("#![deny(private_interfaces)]")
                .require_all_fields_private("RawKey", &["0"])
                .custom(|parsed, _raw| {
                    if parsed.has_allow_lint("private_interfaces") {
                        return Err(
                            "انتهاك نظافة الرؤية في التدريب 05: يجب الإبقاء على `#![deny(private_interfaces)]` ويُمنع إسكاتها بـ `allow`/`expect(private_interfaces)`."
                                .to_string(),
                        );
                    }
                    let issue_fn = parsed
                        .unique_fn_body("05_visibility_and_cfg_hygiene.rs", "issue_key")?;
                    let fp_fn = parsed
                        .unique_fn_body("05_visibility_and_cfg_hygiene.rs", "fingerprint")?;
                    if !issue_fn.sig_contains_ident("RawKey")
                        || !fp_fn.sig_contains_ident("RawKey")
                    {
                        return Err(
                            "انتهاك توقيع التدريب 05: يجب أن تستخدم `issue_key` و`fingerprint` النوع `RawKey`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        other => panic!("unexpected drill file name: {other}"),
    }
}

const DRILL01_DRIVER: &str = r#"
extern crate ex03_drill_01;

fn main() {
    assert_eq!(ex03_drill_01::caller::run(), "rps=42");

    let out = "driver_local";
    let rendered = ex03_drill_01::format_metric!("latency_ms", 128);
    assert_eq!(out, "driver_local");
    assert_eq!(rendered, "latency_ms=128");
}
"#;

const DRILL02_DRIVER: &str = r#"
extern crate ex03_drill_02;

fn main() {
    assert_eq!(
        ex03_drill_02::sample_schedule(),
        vec![("bootstrap", 0), ("heartbeat", 60)]
    );

    let custom = ex03_drill_02::cron_tasks! {
        once migrate;
        every 15 => healthcheck;
        every 300 => compact;
    };
    assert_eq!(
        custom,
        vec![("migrate", 0), ("healthcheck", 15), ("compact", 300)]
    );

    let empty = ex03_drill_02::cron_tasks! {};
    assert!(empty.is_empty());
}
"#;

const DRILL03_DRIVER: &str = r#"
extern crate ex03_drill_03;

use std::error::Error;
use std::num::ParseIntError;

fn assert_error_contract<E: Error + Send + Sync + 'static>(_: &E) {}

fn main() {
    assert_eq!(ex03_drill_03::load_port("PORT", "8080").unwrap(), 8080);
    assert_eq!(ex03_drill_03::load_port("TLS_PORT", " 443 ").unwrap(), 443);

    let (empty_err, parse_err) = {
        let field = String::from("APP_PORT");
        let empty = ex03_drill_03::load_port(&field, "   ").unwrap_err();
        let parse = ex03_drill_03::load_port(&field, "bad").unwrap_err();
        (empty, parse)
    };

    assert_error_contract(&empty_err);
    assert_error_contract(&parse_err);

    assert!(empty_err.source().is_none());
    assert!(empty_err.to_string().contains("APP_PORT"));

    let cause = parse_err.source().expect("يجب إرجاع السبب الأصلي");
    assert!(cause.downcast_ref::<ParseIntError>().is_some());
}
"#;

const DRILL03_NON_EXHAUSTIVE_PROBE: &str = r#"
extern crate ex03_drill_03;

fn main() {
    let err = ex03_drill_03::load_port("PORT", "bad").unwrap_err();
    match err {
        ex03_drill_03::PortError::Empty(_) => {}
        ex03_drill_03::PortError::Parse(_) => {}
    }
}
"#;

const DRILL04_DRIVER: &str = r#"
extern crate ex03_drill_04;

use std::collections::BTreeSet;

fn main() {
    let tags = BTreeSet::from(["gamma", "alpha", "beta"]);
    assert_eq!(ex03_drill_04::format_tags(tags), "alpha | beta | gamma");

    let custom = BTreeSet::from(["zebra", "delta"]);
    assert_eq!(ex03_drill_04::format_tags(custom), "delta | zebra");

    assert_eq!(ex03_drill_04::format_tags(BTreeSet::new()), "");
}
"#;

pub(crate) const DRILL05_DRIVER: &str = r#"
extern crate ex03_drill_05;

fn main() {
    let key = ex03_drill_05::vault::issue_key(0x00FF);
    assert_eq!(ex03_drill_05::vault::fingerprint(&key), 0xA55A);

    let key2 = ex03_drill_05::vault::issue_key(0x1234);
    assert_eq!(ex03_drill_05::vault::fingerprint(&key2), 0x1234 ^ 0xA5A5);
}
"#;

pub(crate) const DRILL05_PRIVATE_CONSTRUCTOR_PROBE: &str = r#"
extern crate ex03_drill_05;

fn main() {
    let _forged = ex03_drill_05::vault::RawKey(0x1234);
}
"#;

#[test]
fn drills_compile_and_pass() {
    let suite = DrillSuite::new("ex_03", env!("CARGO_MANIFEST_DIR"))
        .add_lib_with_driver_contract(
            drill_contract("01_macro_path_hygiene.rs"),
            "ex03_drill_01",
            true,
            DRILL01_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("02_tt_muncher_order.rs"),
            "ex03_drill_02",
            true,
            DRILL02_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("03_error_source_and_from.rs"),
            "ex03_drill_03",
            true,
            DRILL03_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("04_orphan_rule_newtype.rs"),
            "ex03_drill_04",
            true,
            DRILL04_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("05_visibility_and_cfg_hygiene.rs"),
            "ex03_drill_05",
            true,
            DRILL05_DRIVER,
        )
        .expect_external_compile_fail(
            "03_error_source_and_from.rs",
            "E0004",
            "PortError",
            DRILL03_NON_EXHAUSTIVE_PROBE,
            "انتهاك `#[non_exhaustive]`: نجحت المطابقة الشاملة خارجيًا على `PortError` بدون ذراع `_ =>`.",
        )
        .expect_external_compile_fail(
            "05_visibility_and_cfg_hygiene.rs",
            "E0603",
            "RawKey",
            DRILL05_PRIVATE_CONSTRUCTOR_PROBE,
            "انتهاك خصوصية الباني: تمكّن السائق الخارجي من بناء `vault::RawKey` مباشرةً.",
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard);

    suite.assert_contract_self_checks(drills_self_checks::NEGATIVE_AST_CASES);
    drills_self_checks::assert_extra_self_checks();
    suite.run();
}
