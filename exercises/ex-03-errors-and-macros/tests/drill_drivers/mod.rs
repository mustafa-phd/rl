//! السائقون ومسابير فشل الترجمة الخارجية لتدريبات المستوى 3 (`ex-03-errors-and-macros`).

use ex_guard_kit::{ExternalCompileFailSpec, LibDrillSpec};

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

pub(crate) const DRILL_SPECS: &[LibDrillSpec] = &[
    LibDrillSpec::safe("01_macro_path_hygiene.rs", "ex03_drill_01", DRILL01_DRIVER),
    LibDrillSpec::safe("02_tt_muncher_order.rs", "ex03_drill_02", DRILL02_DRIVER),
    LibDrillSpec::safe(
        "03_error_source_and_from.rs",
        "ex03_drill_03",
        DRILL03_DRIVER,
    ),
    LibDrillSpec::safe("04_orphan_rule_newtype.rs", "ex03_drill_04", DRILL04_DRIVER),
    LibDrillSpec::safe(
        "05_visibility_and_cfg_hygiene.rs",
        "ex03_drill_05",
        DRILL05_DRIVER,
    ),
];

pub(crate) const EXTERNAL_PROBES: &[ExternalCompileFailSpec] = &[
    ExternalCompileFailSpec::new(
        "03_error_source_and_from.rs",
        "E0004",
        "PortError",
        DRILL03_NON_EXHAUSTIVE_PROBE,
        "انتهاك `#[non_exhaustive]`: نجحت المطابقة الشاملة خارجيًا على `PortError` بدون ذراع `_ =>`.",
    ),
    ExternalCompileFailSpec::new(
        "05_visibility_and_cfg_hygiene.rs",
        "E0603",
        "RawKey",
        DRILL05_PRIVATE_CONSTRUCTOR_PROBE,
        "انتهاك خصوصية الباني: تمكّن السائق الخارجي من بناء `vault::RawKey` مباشرةً.",
    ),
];
