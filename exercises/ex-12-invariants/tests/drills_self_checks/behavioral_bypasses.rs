//! الاختبارات الذاتية السلوكية لرفض التطبيقات المزيفة التي تجتاز حارس `AST` في المستوى 12.

use ex_guard_kit::DrillSuite;

use super::super::{DRILL01_DRIVER, DRILL03_DRIVER, drill_contract};

pub(super) fn assert_all() {
    // فحص تجاوز سلوكي: تطبيق مزيف لـ `compute_budget` يمرّر حارس AST لكن يفشل أمام المشغّل الخارجي
    let bypass_tmp = ex_guard_kit::drills::TempDirGuard::new("ex_12_behavioral_bypass");
    let bypass_drills = bypass_tmp.path().join("drills");
    std::fs::create_dir_all(&bypass_drills).expect("create temp drills dir");
    let bypass_drill01_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub mod policy {\n",
        "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
        "    pub struct NonZeroRate(u32);\n",
        "    impl NonZeroRate {\n",
        "        pub const fn new(rate: u32) -> Option<Self> { if false { todo!() } Some(Self(rate)) }\n",
        "        pub const fn per_sec(self) -> u32 { if false { todo!() } self.0 }\n",
        "    }\n",
        "}\n",
        "pub fn burst_budget(rate: policy::NonZeroRate, secs: u32) -> u32 {\n",
        "    if false { todo!() }\n",
        "    rate.per_sec().saturating_mul(secs)\n",
        "}\n",
        "pub fn compute_budget(rate: u32, secs: u32) -> Option<u32> {\n",
        "    let valid = policy::NonZeroRate::new(rate)?;\n",
        "    if false { todo!() }\n",
        "    Some(burst_budget(valid, secs))\n",
        "}\n",
    );
    std::fs::write(
        bypass_drills.join("01_private_witness_constructor.rs"),
        bypass_drill01_stub,
    )
    .expect("write spoof drill");
    let errs = DrillSuite::new("ex_12_bypass", bypass_tmp.path())
        .add_lib_with_driver_contract(
            drill_contract("01_private_witness_constructor.rs"),
            "drill",
            true,
            DRILL01_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .run_collecting_errors();
    assert!(
        !errs.is_empty(),
        "يجب أن يرفض المشغّل الخارجي التطبيق المزيف لـ `NonZeroRate::new` حتى مع اجتياز حارس AST"
    );

    // فحص تجاوز سلوكي للتدريب 03: تثبيت الحد عند 4 بدل WIDTH يجب أن يفشل أمام FrameCursor::<8>
    let bypass_drill03_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod frame {\n",
        "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
        "    pub struct FrameCursor<const WIDTH: usize> { offset: usize }\n",
        "    impl<const WIDTH: usize> FrameCursor<WIDTH> {\n",
        "        pub const fn at(offset: usize) -> Option<Self> {\n",
        "            if false { todo!() }\n",
        "            if offset < 4 { Some(Self { offset }) } else { None }\n",
        "        }\n",
        "        pub const fn offset(self) -> usize { if false { todo!() } self.offset }\n",
        "    }\n",
        "    pub fn write_lane<const WIDTH: usize>(frame: &mut [u16; WIDTH], cursor: FrameCursor<WIDTH>, value: u16) -> u16 {\n",
        "        if false { todo!() }\n",
        "        let prev = frame[cursor.offset()];\n",
        "        frame[cursor.offset()] = value;\n",
        "        prev\n",
        "    }\n",
        "}\n",
        "pub fn update_lane_2(lanes: &mut [u16; 4], value: u16) -> u16 {\n",
        "    if false { todo!() }\n",
        "    let cursor = frame::FrameCursor::<4>::at(2).expect(\"valid\");\n",
        "    frame::write_lane(lanes, cursor, value)\n",
        "}\n",
    );
    std::fs::write(
        bypass_drills.join("03_const_generic_bounds_token.rs"),
        bypass_drill03_stub,
    )
    .expect("write spoof drill 03");
    let errs03 = DrillSuite::new("ex_12_bypass_03", bypass_tmp.path())
        .add_lib_with_driver_contract(
            drill_contract("03_const_generic_bounds_token.rs"),
            "drill",
            true,
            DRILL03_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .run_collecting_errors();
    assert!(
        !errs03.is_empty(),
        "يجب أن يرفض المشغّل الخارجي التطبيق المزيف الذي يثبّت الحد عند 4 بدل WIDTH في `FrameCursor`"
    );
}
