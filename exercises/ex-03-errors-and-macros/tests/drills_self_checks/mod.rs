//! الاختبارات الذاتية لعقود ومسابر تدريبات المستوى 3 (`ex-03-errors-and-macros`).

use ex_guard_kit::DrillSuite;

use super::{DRILL05_DRIVER, DRILL05_PRIVATE_CONSTRUCTOR_PROBE, drill_contract};

const DRILL05_PROBE_NOOP_DRIVER: &str = "extern crate ex03_drill_05;\nfn main() {}\n";

pub(crate) fn assert_extra_self_checks() {
    assert_positive_and_stub_bypass_checks();
    assert_drill05_probe_self_checks();
}

pub(crate) const NEGATIVE_AST_CASES: &[(&str, &str, &str)] = &[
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
];

fn assert_positive_and_stub_bypass_checks() {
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
}

fn assert_drill05_probe_self_checks() {
    let stub_drill05 = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![deny(private_interfaces)]\n",
        "pub mod vault {\n",
        "    pub struct RawKey(u64);\n",
        "    pub fn issue_key(_seed: u64) -> RawKey { todo!() }\n",
        "    pub fn fingerprint(key: &RawKey) -> u64 { let _ = key.0; todo!() }\n",
        "}\n",
    );
    let bad_drill05 =
        stub_drill05.replace("pub struct RawKey(u64);", "pub struct RawKey(pub u64);");

    let temp = ex_guard_kit::drills::TempDirGuard::new("ex03_drill05_probe_self_check");
    std::fs::write(
        temp.path().join("05_visibility_and_cfg_hygiene.rs"),
        stub_drill05,
    )
    .expect("write stub drill05");
    let ok_errors = DrillSuite::new("ex_03_probe_ok", env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(temp.path())
        .add_lib_with_driver(
            "05_visibility_and_cfg_hygiene.rs",
            "ex03_drill_05",
            true,
            DRILL05_PROBE_NOOP_DRIVER,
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
        "self-check: private RawKey stub must pass E0603 RawKey probe: {ok_errors:?}"
    );

    std::fs::write(
        temp.path().join("05_visibility_and_cfg_hygiene.rs"),
        &bad_drill05,
    )
    .expect("write weakened drill05");
    let bad_errors = DrillSuite::new("ex_03_probe_bad", env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(temp.path())
        .add_lib_with_driver(
            "05_visibility_and_cfg_hygiene.rs",
            "ex03_drill_05",
            true,
            DRILL05_PROBE_NOOP_DRIVER,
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
