//! حارس تدريبات المترجم ونظافة الماكروز للمستوى 3 (`exercises/ex-03-errors-and-macros/drills/*.rs`).
//!
//! مفصول عن `src/lib.rs` مع فحوص ذاتية موحّدة عبر [`DrillSuite::assert_contract_self_checks`].

#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, DrillSuite};

fn drill_contract(file_name: &str) -> DrillContract {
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

const DRILL05_DRIVER: &str = r#"
extern crate ex03_drill_05;

fn main() {
    let key = ex03_drill_05::vault::issue_key(0x00FF);
    assert_eq!(ex03_drill_05::vault::fingerprint(&key), 0xA55A);

    let key2 = ex03_drill_05::vault::issue_key(0x1234);
    assert_eq!(ex03_drill_05::vault::fingerprint(&key2), 0x1234 ^ 0xA5A5);
}
"#;

const DRILL05_PRIVATE_CONSTRUCTOR_PROBE: &str = r#"
extern crate ex03_drill_05;

fn main() {
    let _forged = ex03_drill_05::vault::RawKey(0x1234);
}
"#;

fn assert_drill_contract_self_checks(suite: &DrillSuite) {
    suite.assert_contract_self_checks(&[
        (
            "01_macro_path_hygiene.rs",
            "caller imports render_metric directly",
            "pub fn render_metric(_n: &str, _v: u64) -> String { todo!() } pub mod caller { use super::render_metric; pub fn run() -> String { let _ = render_metric(\"rps\", 42); todo!() } }",
        ),
        (
            "01_macro_path_hygiene.rs",
            "string-literal spoof of $crate::render_metric",
            "pub fn render_metric(_n: &str, _v: u64) -> String { todo!() } #[macro_export] macro_rules! format_metric { ($n:expr, $v:expr) => { let _ = \"$crate::render_metric\"; \"rps=42\".to_string() }; } pub mod caller { pub fn run() -> String { let _ = format_metric!(\"rps\", 42); todo!() } }",
        ),
        (
            "01_macro_path_hygiene.rs",
            "stringify! spoof of $crate::render_metric",
            "pub fn render_metric(_n: &str, _v: u64) -> String { todo!() } #[macro_export] macro_rules! format_metric { ($n:expr, $v:expr) => { let _ = stringify!($crate::render_metric); \"rps=42\".to_string() }; } pub mod caller { pub fn run() -> String { let _ = format_metric!(\"rps\", 42); todo!() } }",
        ),
        (
            "02_tt_muncher_order.rs",
            "hardcoded catchall without @munch arms",
            "#[macro_export] macro_rules! cron_tasks { ($($t:tt)*) => { vec![(\"bootstrap\", 0u64), (\"heartbeat\", 60u64)] }; } pub fn sample_schedule() -> Vec<(&'static str, u64)> { let _ = cron_tasks! { a }; todo!() }",
        ),
        (
            "02_tt_muncher_order.rs",
            "catchall precedes @munch arm",
            "#[macro_export] macro_rules! cron_tasks { ($($tokens:tt)*) => {{ vec![(\"bootstrap\", 0u64), (\"heartbeat\", 60u64)] }}; (@munch $out:ident; once $job:ident; $($rest:tt)*) => { $out.push((stringify!($job), 0)); }; } pub fn sample_schedule() -> Vec<(&'static str, u64)> { let _ = cron_tasks! { once bootstrap; }; todo!() }",
        ),
        (
            "02_tt_muncher_order.rs",
            "empty @munch arm with stringify in catchall",
            "#[macro_export] macro_rules! cron_tasks { (@munch $out:ident;) => {}; ($($tokens:tt)*) => {{ let _ = stringify!(bootstrap); vec![(\"bootstrap\", 0u64), (\"heartbeat\", 60u64)] }}; } pub fn sample_schedule() -> Vec<(&'static str, u64)> { let _ = cron_tasks! { once bootstrap; }; todo!() }",
        ),
        (
            "03_error_source_and_from.rs",
            "missing #[non_exhaustive] on PortError",
            "#[derive(Debug)] pub enum PortError { Empty(String), Parse(ParseIntError) } impl From<ParseIntError> for PortError { fn from(_: ParseIntError) -> Self { todo!() } } impl Display for PortError { fn fmt(&self, _: &mut Formatter<'_>) -> FmtResult { todo!() } } impl Error for PortError {} pub fn load_port(_: &str, r: &str) -> Result<u16, PortError> { let _: u16 = r.parse()?; todo!() }",
        ),
        (
            "03_error_source_and_from.rs",
            "map_err instead of From<ParseIntError> + ?",
            "#[derive(Debug)] pub struct PortError; impl std::fmt::Display for PortError { fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { todo!() } } impl std::error::Error for PortError {} pub fn load_port(_: &str, r: &str) -> Result<u16, PortError> { let _ = r.parse().map_err(|_| PortError); todo!() }",
        ),
        (
            "03_error_source_and_from.rs",
            "From<String> instead of From<ParseIntError>",
            "pub struct PortError; impl From<String> for PortError { fn from(_: String) -> Self { todo!() } } impl Display for PortError { fn fmt(&self, _: &mut Formatter<'_>) -> FmtResult { todo!() } } impl Error for PortError {} pub fn load_port(r: &str) -> Result<u16, PortError> { let _ = r.parse().map_err(|_| String::new())?; todo!() }",
        ),
        (
            "03_error_source_and_from.rs",
            "string-literal ? spoof",
            "pub struct PortError; impl From<ParseIntError> for PortError { fn from(_: ParseIntError) -> Self { todo!() } } impl Display for PortError { fn fmt(&self, _: &mut Formatter<'_>) -> FmtResult { todo!() } } impl Error for PortError {} pub fn load_port(r: &str) -> Result<u16, PortError> { let _d = \"?\"; let _ = r.parse(); todo!() }",
        ),
        (
            "03_error_source_and_from.rs",
            "raw string-literal ? spoof",
            "pub struct PortError; impl From<ParseIntError> for PortError { fn from(_: ParseIntError) -> Self { todo!() } } impl Display for PortError { fn fmt(&self, _: &mut Formatter<'_>) -> FmtResult { todo!() } } impl Error for PortError {} pub fn load_port(r: &str) -> Result<u16, PortError> { let _d = r#\"?\"#; let _ = r.parse(); todo!() }",
        ),
        (
            "03_error_source_and_from.rs",
            "c-string literal ? spoof",
            "pub struct PortError; impl From<ParseIntError> for PortError { fn from(_: ParseIntError) -> Self { todo!() } } impl Display for PortError { fn fmt(&self, _: &mut Formatter<'_>) -> FmtResult { todo!() } } impl Error for PortError {} pub fn load_port(r: &str) -> Result<u16, PortError> { let _d = c\"?\"; let _ = r.parse(); todo!() }",
        ),
        (
            "04_orphan_rule_newtype.rs",
            "hardcoded string without newtype Display",
            "use std::collections::BTreeSet; pub fn format_tags(_: BTreeSet<&'static str>) -> String { todo!() }",
        ),
        (
            "04_orphan_rule_newtype.rs",
            "unit struct without BTreeSet field",
            "use std::collections::BTreeSet; use std::fmt; struct TagList; impl fmt::Display for TagList { fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result { todo!() } } pub fn format_tags(_: BTreeSet<&'static str>) -> String { let _ = TagList.to_string(); todo!() }",
        ),
        (
            "04_orphan_rule_newtype.rs",
            "Display impl ignoring self",
            "use std::collections::BTreeSet; use std::fmt; struct TagList(BTreeSet<&'static str>); impl fmt::Display for TagList { fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result { todo!() } } pub fn format_tags(t: BTreeSet<&'static str>) -> String { let _ = TagList(t).to_string(); todo!() }",
        ),
        (
            "05_visibility_and_cfg_hygiene.rs",
            "public RawKey inner field",
            "#![deny(private_interfaces)] pub mod vault { pub struct RawKey(pub u64); pub fn issue_key(_s: u64) -> RawKey { todo!() } pub fn fingerprint(_k: &RawKey) -> u64 { todo!() } }",
        ),
        (
            "05_visibility_and_cfg_hygiene.rs",
            "expect(private_interfaces) suppression",
            "#![deny(private_interfaces)] pub mod vault { struct RawKey(u64); #[expect(private_interfaces)] pub fn issue_key(_s: u64) -> RawKey { todo!() } #[expect(private_interfaces)] pub fn fingerprint(_k: &RawKey) -> u64 { todo!() } }",
        ),
        (
            "05_visibility_and_cfg_hygiene.rs",
            "decoy private RawKey alongside public RawKey",
            "#![deny(private_interfaces)] mod decoy { pub struct RawKey(u64); } pub mod vault { pub struct RawKey(pub u64); pub fn issue_key(_s: u64) -> RawKey { todo!() } pub fn fingerprint(_k: &RawKey) -> u64 { todo!() } }",
        ),
        (
            "05_visibility_and_cfg_hygiene.rs",
            "cfg_attr allow(private_interfaces) suppression",
            "#![deny(private_interfaces)] pub mod vault { struct RawKey(u64); #[cfg_attr(all(), allow(private_interfaces))] pub fn issue_key(_s: u64) -> RawKey { todo!() } #[cfg_attr(all(), allow(private_interfaces))] pub fn fingerprint(_k: &RawKey) -> u64 { todo!() } }",
        ),
    ]);

    // التحقق من قبول البنى النحوية الصالحة للتدريبين 02 و04
    let tt_muncher_fragment = "#[macro_export] macro_rules! cron_tasks { (@munch $out:ident;) => {}; (@munch $out:ident; once $job:ident; $($rest:tt)*) => { stub_push($out, stringify!($job)); $crate::cron_tasks!(@munch $out; $($rest)*); }; (@munch $out:ident; every $secs:expr => $job:ident; $($rest:tt)*) => { stub_push($out, stringify!($job), $secs); $crate::cron_tasks!(@munch $out; $($rest)*); }; ($($tokens:tt)*) => {{ let mut schedule = stub_schedule(); $crate::cron_tasks!(@munch schedule; $($tokens)*); schedule }}; } pub fn sample_schedule() -> Vec<(&'static str, u64)> { let _ = cron_tasks! { once bootstrap; every 60 => heartbeat; }; todo!() }";
    assert!(
        drill_contract("02_tt_muncher_order.rs")
            .verify(tt_muncher_fragment)
            .is_ok(),
        "self-check: valid TT-muncher arm order fragment must be accepted"
    );

    for newtype_display_fragment in [
        "struct TagList(BTreeSet<&'static str>); impl fmt::Display for TagList { fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result { let _ = &self.0; todo!() } } pub fn format_tags(t: BTreeSet<&'static str>) -> String { let _ = TagList(t).to_string(); todo!() }",
        "struct TagList { inner: BTreeSet<&'static str> } impl fmt::Display for TagList { fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result { let _ = &self.inner; todo!() } } pub fn format_tags(t: BTreeSet<&'static str>) -> String { let tags = TagList { inner: t }; let _ = format!(\"{tags}\"); todo!() }",
    ] {
        assert!(
            drill_contract("04_orphan_rule_newtype.rs")
                .verify(newtype_display_fragment)
                .is_ok(),
            "self-check: valid local newtype Display fragment must be accepted: {newtype_display_fragment}"
        );
    }

    // فحص ذاتي سلوكي: تمرير حارس AST بدالة مزيّفة تعيد بصمة ثابتة يجب أن يفشل في السائق الخارجي
    let bypass_stub_drill05 = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![deny(private_interfaces)]\n",
        "pub mod vault {\n",
        "    pub struct RawKey(u64);\n",
        "    pub fn issue_key(_seed: u64) -> RawKey { if false { todo!() } RawKey(0xA55A) }\n",
        "    pub fn fingerprint(key: &RawKey) -> u64 { if false { todo!() } key.0 }\n",
        "}\n",
    );
    assert!(
        drill_contract("05_visibility_and_cfg_hygiene.rs")
            .verify(bypass_stub_drill05)
            .is_ok(),
        "self-check: hardcoded-stub drill05 passes AST guard"
    );
    let temp = ex_guard_kit::drills::TempDirGuard::new("ex03_stub_bypass");
    std::fs::write(
        temp.path().join("05_visibility_and_cfg_hygiene.rs"),
        bypass_stub_drill05,
    )
    .expect("write stub drill05");
    let errors = DrillSuite::new("ex_03_stub", env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(temp.path())
        .add_lib_with_driver_contract(
            drill_contract("05_visibility_and_cfg_hygiene.rs"),
            "ex03_drill_05",
            true,
            DRILL05_DRIVER,
        )
        .run_collecting_errors();
    assert!(
        !errors.is_empty(),
        "self-check: external driver must reject hardcoded fingerprint stub"
    );

    assert_drill05_probe_self_checks();
}

fn assert_drill05_probe_self_checks() {
    let solved_drill05 = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![deny(private_interfaces)]\n",
        "pub mod vault {\n",
        "    pub struct RawKey(u64);\n",
        "    pub fn issue_key(seed: u64) -> RawKey { RawKey(seed ^ 0xA5A5) }\n",
        "    pub fn fingerprint(key: &RawKey) -> u64 { key.0 }\n",
        "}\n",
    );
    let weakened_drill05 =
        solved_drill05.replace("pub struct RawKey(u64);", "pub struct RawKey(pub u64);");

    let temp = ex_guard_kit::drills::TempDirGuard::new("ex03_drill05_probe_self_check");
    std::fs::write(
        temp.path().join("05_visibility_and_cfg_hygiene.rs"),
        solved_drill05,
    )
    .expect("write solved drill05");
    let ok_errors = DrillSuite::new("ex_03_probe_ok", env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(temp.path())
        .add_lib_with_driver(
            "05_visibility_and_cfg_hygiene.rs",
            "ex03_drill_05",
            true,
            DRILL05_DRIVER,
        )
        .expect_external_compile_fail(
            "05_visibility_and_cfg_hygiene.rs",
            "E0603",
            "RawKey",
            DRILL05_PRIVATE_CONSTRUCTOR_PROBE,
            "انتهاك خصوصية الباني: تمكّن السائق الخارجي من بناء `vault::RawKey` مباشرةً.",
        )
        .run_collecting_errors();
    assert!(
        ok_errors.is_empty(),
        "self-check: solved drill05 must pass E0603 RawKey probe: {ok_errors:?}"
    );

    std::fs::write(
        temp.path().join("05_visibility_and_cfg_hygiene.rs"),
        &weakened_drill05,
    )
    .expect("write weakened drill05");
    let bad_errors = DrillSuite::new("ex_03_probe_bad", env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(temp.path())
        .add_lib_with_driver(
            "05_visibility_and_cfg_hygiene.rs",
            "ex03_drill_05",
            true,
            DRILL05_DRIVER,
        )
        .expect_external_compile_fail(
            "05_visibility_and_cfg_hygiene.rs",
            "E0603",
            "RawKey",
            DRILL05_PRIVATE_CONSTRUCTOR_PROBE,
            "انتهاك خصوصية الباني: تمكّن السائق الخارجي من بناء `vault::RawKey` مباشرةً.",
        )
        .run_collecting_errors();
    assert!(
        !bad_errors.is_empty(),
        "self-check: weakened pub RawKey(pub u64) must fail E0603 probe"
    );
}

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

    assert_drill_contract_self_checks(&suite);
    suite.run();
}
