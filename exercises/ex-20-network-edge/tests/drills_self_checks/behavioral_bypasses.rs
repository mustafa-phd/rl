//! الاختبارات الذاتية السلوكية لرفض التطبيقات المزيفة التي تجتاز حارس `AST` في المستوى 20.

use ex_guard_kit::DrillSuite;

use super::super::drill_contract;
use super::fixtures::{DRILL01_DRIVER, DRILL02_DRIVER};

pub(super) fn assert_all() {
    let bypass_tmp = ex_guard_kit::drills::TempDirGuard::new("ex_20_behavioral_bypass");
    let bypass_drills = bypass_tmp.path().join("drills");
    std::fs::create_dir_all(&bypass_drills).expect("create temp drills dir");

    // تجاوز سلوكي للتدريب 01: قبول المنفذ 1023 (حد خاطئ >= 1000 بدل >= 1024) يجب أن يفشل أمام المشغّل
    let bypass_drill01_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod cgnat {\n",
        "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
        "    pub struct SharedPort(u16);\n",
        "    impl SharedPort {\n",
        "        pub const fn new(port: u16) -> Option<Self> {\n",
        "            if false { todo!() }\n",
        "            if port >= 1000 { Some(Self(port)) } else { None }\n",
        "        }\n",
        "        pub const fn value(self) -> u16 { if false { todo!() } self.0 }\n",
        "    }\n",
        "}\n",
        "pub fn format_port_label(port: cgnat::SharedPort) -> u16 {\n",
        "    if false { todo!() }\n",
        "    port.value()\n",
        "}\n",
        "pub fn allocate_shared_port(port: u16) -> Option<u16> {\n",
        "    if false { todo!() }\n",
        "    let valid = cgnat::SharedPort::new(port)?;\n",
        "    Some(format_port_label(valid))\n",
        "}\n",
    );
    std::fs::write(
        bypass_drills.join("01_cgnat_private_pool.rs"),
        bypass_drill01_stub,
    )
    .expect("write spoof drill 01");
    let errs01 = DrillSuite::new("ex_20_bypass_01", bypass_tmp.path())
        .add_lib_with_driver_contract(
            drill_contract("01_cgnat_private_pool.rs"),
            "drill",
            true,
            DRILL01_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .run_collecting_errors();
    assert!(
        !errs01.is_empty(),
        "يجب أن يرفض المشغّل الخارجي التطبيق المزيف الذي يقبل المنفذ 1023 في التدريب 01"
    );

    // تجاوز سلوكي للتدريب 02: إرجاع ثابت (64_512, 24) مع استدعاء شكلي للدوال يجب أن يفشل أمام المشغّل
    let bypass_drill02_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod bgp {\n",
        "    use core::marker::PhantomData;\n",
        "    mod sealed { pub trait Sealed {} }\n",
        "    pub trait RouteStage: sealed::Sealed {}\n",
        "    #[derive(Debug)] pub struct Unverified(());\n",
        "    #[derive(Debug)] pub struct RoaVerified(());\n",
        "    impl sealed::Sealed for Unverified {}\n",
        "    impl sealed::Sealed for RoaVerified {}\n",
        "    impl RouteStage for Unverified {}\n",
        "    impl RouteStage for RoaVerified {}\n",
        "    pub struct RoaPermit(());\n",
        "    pub fn issue_roa_permit(valid: bool) -> Option<RoaPermit> {\n",
        "        if false { todo!() }\n",
        "        if valid { Some(RoaPermit(())) } else { None }\n",
        "    }\n",
        "    pub struct BgpRoute<S: RouteStage> { asn: u32, prefix_len: u8, _stage: PhantomData<fn() -> S> }\n",
        "    impl BgpRoute<Unverified> {\n",
        "        pub const fn draft(asn: u32, prefix_len: u8) -> Self {\n",
        "            if false { todo!() }\n",
        "            Self { asn, prefix_len, _stage: PhantomData }\n",
        "        }\n",
        "        pub fn verify_rpki(self, permit: RoaPermit) -> BgpRoute<RoaVerified> {\n",
        "            if false { todo!() }\n",
        "            let _ = permit.0;\n",
        "            BgpRoute { asn: self.asn, prefix_len: self.prefix_len, _stage: PhantomData }\n",
        "        }\n",
        "    }\n",
        "    impl BgpRoute<RoaVerified> {\n",
        "        pub const fn advertise(self) -> (u32, u8) { if false { todo!() } (self.asn, self.prefix_len) }\n",
        "    }\n",
        "}\n",
        "pub fn announce_prefix(asn: u32, prefix_len: u8, roa_valid: bool) -> Option<(u32, u8)> {\n",
        "    if false { todo!() }\n",
        "    let permit = bgp::issue_roa_permit(roa_valid)?;\n",
        "    let _ = bgp::BgpRoute::draft(asn, prefix_len).verify_rpki(permit).advertise();\n",
        "    Some((64_512, 24))\n",
        "}\n",
    );
    std::fs::write(
        bypass_drills.join("02_bgp_rpki_typestate.rs"),
        bypass_drill02_stub,
    )
    .expect("write spoof drill 02");
    let errs02 = DrillSuite::new("ex_20_bypass_02", bypass_tmp.path())
        .add_lib_with_driver_contract(
            drill_contract("02_bgp_rpki_typestate.rs"),
            "drill",
            true,
            DRILL02_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .run_collecting_errors();
    assert!(
        !errs02.is_empty(),
        "يجب أن يرفض المشغّل الخارجي التطبيق المزيف ثابت الإرجاع في التدريب 02"
    );
}
