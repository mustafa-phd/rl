#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, DrillSuite};

const DRILL01_DRIVER: &str = r#"
extern crate drill;
use drill::{allocate_shared_port, cgnat, format_port_label};

fn main() {
    assert_eq!(cgnat::SharedPort::new(80), None);
    assert_eq!(allocate_shared_port(80), None);
    assert_eq!(allocate_shared_port(40_000), Some(40_000));

    let p = cgnat::SharedPort::new(50_000).expect("valid dynamic port");
    assert_eq!(format_port_label(p), 50_000);
}
"#;

const DRILL02_DRIVER: &str = r#"
extern crate drill;
use drill::{announce_prefix, bgp};

fn main() {
    assert_eq!(core::mem::size_of::<bgp::RoaPermit>(), 0);
    assert_eq!(announce_prefix(64_512, 24, false), None);
    assert_eq!(announce_prefix(64_512, 24, true), Some((64_512, 24)));
}
"#;

const DRILL01_PRIVATE_CTOR_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::cgnat::SharedPort(80);
}
"#;

const DRILL02_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;

fn main() {
    let route = drill::bgp::BgpRoute::draft(64_512, 24);
    let _ = route.advertise();
}
"#;

const DRILL02_PRIVATE_PERMIT_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::bgp::RoaPermit(());
}
"#;

fn drill_contract(file_name: &'static str) -> DrillContract {
    match file_name {
        "01_cgnat_private_pool.rs" => DrillContract::new("01_cgnat_private_pool.rs")
            .require_encapsulated_in_mod("SharedPort")
            .require_fn_calls("allocate_shared_port", &["new"]),
        "02_bgp_rpki_typestate.rs" => DrillContract::new("02_bgp_rpki_typestate.rs")
            .require_encapsulated_in_mod("RoaPermit")
            .forbid_trait_on_type("RoaPermit", "Copy")
            .forbid_trait_on_type("RoaPermit", "Clone")
            .require_fn_calls("announce_prefix", &["verify_rpki"]),
        other => panic!("unexpected drill file name: {other}"),
    }
}

#[test]
fn drills_compile_and_pass() {
    let suite = DrillSuite::new("ex_20", env!("CARGO_MANIFEST_DIR"))
        .add_lib_with_driver_contract(
            drill_contract("01_cgnat_private_pool.rs"),
            "drill",
            true,
            DRILL01_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("02_bgp_rpki_typestate.rs"),
            "drill",
            true,
            DRILL02_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .expect_external_compile_fail(
            "01_cgnat_private_pool.rs",
            "E0603",
            "SharedPort",
            DRILL01_PRIVATE_CTOR_PROBE,
            "انتهاك بوابة الشاهد الخاص: تمكّن السائق الخارجي من بناء `cgnat::SharedPort` مباشرةً.",
        )
        .expect_external_compile_fail(
            "02_bgp_rpki_typestate.rs",
            "E0599",
            "advertise",
            DRILL02_INVALID_TRANSITION_PROBE,
            "انتهاك انتقال الحالة: تمكّن السائق الخارجي من إعلان مسار `BgpRoute<Unverified>` قبل `verify_rpki`.",
        )
        .expect_external_compile_fail(
            "02_bgp_rpki_typestate.rs",
            "E0603",
            "RoaPermit",
            DRILL02_PRIVATE_PERMIT_PROBE,
            "انتهاك تصريح ROA المختوم: تمكّن السائق الخارجي من بناء `bgp::RoaPermit(())` مباشرةً.",
        )
        .forbid_trait_compile_fail("02_bgp_rpki_typestate.rs", "bgp::RoaPermit", "Copy")
        .forbid_trait_compile_fail("02_bgp_rpki_typestate.rs", "bgp::RoaPermit", "Clone");

    let negative_cases = [
        (
            "01_cgnat_private_pool.rs",
            "exposing SharedPort field publicly must be rejected",
            "pub mod cgnat { pub struct SharedPort(pub u16); }\npub fn allocate_shared_port(_p: u16) -> Option<u16> { todo!() }",
        ),
        (
            "02_bgp_rpki_typestate.rs",
            "deriving Copy on RoaPermit must be rejected",
            "pub mod bgp { #[derive(Copy, Clone)] pub struct RoaPermit(()); }\npub fn announce_prefix(_a: u32, _p: u8, _v: bool) -> Option<(u32, u8)> { todo!() }",
        ),
    ];
    suite.assert_contract_self_checks(&negative_cases);
    suite.run();
}
