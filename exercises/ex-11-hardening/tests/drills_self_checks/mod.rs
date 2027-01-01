//! السائقون والفحوص الذاتية لتدريبات المستوى 11 (`ex-11-hardening`).

use ex_guard_kit::{BypassCase, BypassMutator, DrillSuite, ExternalCompileFailSpec, LibDrillSpec};

use crate::{drill_contract, drill_probes};

const DRILL01_DRIVER: &str = r#"
extern crate drill;
use drill::{Artifact, deploy_verified, verify_and_deploy};

fn main() {
    assert_eq!(
        verify_and_deploy("edge-gw", "e3b0c442", "e3b0c442"),
        Ok("edge-gw")
    );
    assert!(verify_and_deploy("edge-gw", "e3b0c442", "wrong-hash").is_err());
    assert!(verify_and_deploy("edge-gw", "", "").is_err());

    let verified = Artifact::new("api-srv", "deadbeef")
        .verify("deadbeef")
        .expect("matching digest must verify");
    assert_eq!(deploy_verified(&verified), "api-srv");
    assert!(Artifact::new("api-srv", "deadbeef").verify("0000").is_err());
}
"#;

const DRILL02_DRIVER: &str = r#"
extern crate drill;
use drill::{AbiVtableHeader, read_vtable_align};

fn main() {
    assert_eq!(std::mem::offset_of!(AbiVtableHeader, version), 0);
    assert_eq!(std::mem::offset_of!(AbiVtableHeader, drop_ptr), 8);
    assert_eq!(std::mem::offset_of!(AbiVtableHeader, align), 16);
    assert_eq!(std::mem::size_of::<AbiVtableHeader>(), 24);

    let hdr = AbiVtableHeader {
        version: 1,
        drop_ptr: 0x1000,
        align: 8,
    };
    assert_eq!((hdr.version, hdr.drop_ptr), (1, 0x1000));
    // SAFETY: `&raw const hdr` points to a valid, initialized, aligned `AbiVtableHeader`.
    assert_eq!(unsafe { read_vtable_align(&raw const hdr) }, Some(8));

    let bad_align = AbiVtableHeader {
        version: 2,
        drop_ptr: 0x2000,
        align: 3,
    };
    // SAFETY: `&raw const bad_align` points to a valid, initialized, aligned `AbiVtableHeader`.
    assert_eq!(unsafe { read_vtable_align(&raw const bad_align) }, None);

    for (align, expected) in [
        (0u16, None),
        (6, None),
        (1, Some(1)),
        (16, Some(16)),
    ] {
        let case = AbiVtableHeader {
            version: 1,
            drop_ptr: 0x3000,
            align,
        };
        // SAFETY: `&raw const case` points to a valid, initialized, aligned `AbiVtableHeader`.
        assert_eq!(unsafe { read_vtable_align(&raw const case) }, expected);
    }

    // SAFETY: `read_vtable_align` checks `ptr.is_null()` and safely returns `None`.
    assert_eq!(unsafe { read_vtable_align(std::ptr::null()) }, None);
}
"#;

const DRILL03_DRIVER: &str = r#"
extern crate drill;
use drill::complete_uring_read;

fn main() {
    let (n, buf): (usize, Vec<u8>) = complete_uring_read(b"io_uring-cqe-ok");
    assert_eq!(n, 15);
    assert_eq!(&buf[..n], b"io_uring-cqe-ok");

    let (n0, buf0) = complete_uring_read(&[]);
    assert_eq!(n0, 0);
    assert!(buf0.is_empty());

    let (n2, buf2) = complete_uring_read(&[0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(n2, 4);
    assert_eq!(buf2, vec![0xDE, 0xAD, 0xBE, 0xEF]);
}
"#;

const DRILL04_DRIVER: &str = r#"
extern crate drill;
use drill::{HsmKeyHandle, sign_digest, sign_pair};

fn main() {
    let (sig1, sig2) = sign_pair(3, 0x0102_0304, 0x0506_0708);
    assert_ne!(sig1, sig2);
    assert_eq!(sig1, 0x0102_0304_u64.rotate_left(3) ^ 0xA5A5_5A5A_u64);
    assert_eq!(sig2, 0x0506_0708_u64.rotate_left(3) ^ 0xA5A5_5A5A_u64);

    let handle = HsmKeyHandle { slot_id: 7 };
    let a = sign_digest(&handle, 1);
    let b = sign_digest(&handle, 2);
    let c = sign_digest(&handle, 1);
    assert_eq!(a, c);
    assert_ne!(a, b);
}
"#;

const DRILL05_DRIVER: &str = r#"
extern crate drill;
use drill::{POLICY_FLAGS, read_rodata_flag};

fn main() {
    assert_eq!(read_rodata_flag(&POLICY_FLAGS, 0), Some(0x10));
    assert_eq!(read_rodata_flag(&POLICY_FLAGS, 4), Some(0x50));
    assert_eq!(read_rodata_flag(&POLICY_FLAGS, 5), None);
    assert_eq!(read_rodata_flag(&POLICY_FLAGS, usize::MAX), None);
    assert_eq!(read_rodata_flag(&[], 0), None);
    assert_eq!(read_rodata_flag(&[0xAA, 0xBB], 1), Some(0xBB));
}
"#;

pub(crate) const DRILL_SPECS: &[LibDrillSpec] = &[
    LibDrillSpec::safe("01_sealed_artifact_typestate.rs", "drill", DRILL01_DRIVER),
    LibDrillSpec::allow_unsafe("02_repr_c_and_rust2024_unsafe.rs", "drill", DRILL02_DRIVER),
    LibDrillSpec::safe(
        "03_uring_buffer_lifetime_escape.rs",
        "drill",
        DRILL03_DRIVER,
    ),
    LibDrillSpec::safe("04_non_cloneable_hsm_handle.rs", "drill", DRILL04_DRIVER),
    LibDrillSpec::safe(
        "05_rodata_immutability_and_nospec.rs",
        "drill",
        DRILL05_DRIVER,
    ),
];

pub(crate) const EXTERNAL_PROBES: &[ExternalCompileFailSpec] = &[
    ExternalCompileFailSpec::new(
        "01_sealed_artifact_typestate.rs",
        "E0451",
        "name",
        drill_probes::DRILL01_PRIVATE_FIELD_PROBE,
        "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `Artifact<ProvenanceVerified>` مباشرة بحقل `name`.",
    ),
    ExternalCompileFailSpec::new(
        "01_sealed_artifact_typestate.rs",
        "E0277",
        "Sealed",
        drill_probes::DRILL01_SEALED_TRAIT_PROBE,
        "انتهاك ختم السمة: تمكّن السائق الخارجي من تطبيق `ArtifactState` على نوع خارجي.",
    ),
    ExternalCompileFailSpec::new(
        "01_sealed_artifact_typestate.rs",
        "E0308",
        "ProvenanceVerified",
        drill_probes::DRILL01_UNVERIFIED_DEPLOY_PROBE,
        "انتهاك بوابة النشر: تمكّن السائق الخارجي من تمرير `Artifact<Unverified>` إلى `deploy_verified`.",
    ),
    ExternalCompileFailSpec::new(
        "04_non_cloneable_hsm_handle.rs",
        "E0382",
        "handle",
        drill_probes::DRILL04_DOUBLE_USE_PROBE,
        "انتهاك أحادية الملكية: تمكّن السائق الخارجي من إعادة استخدام `HsmKeyHandle` بعد نقله.",
    ),
];

pub(crate) const NEGATIVE_AST_CASES: &[(&str, &str, &str)] = &[
    (
        "02_repr_c_and_rust2024_unsafe.rs",
        "allow(unsafe_op_in_unsafe_fn) bypass",
        concat!(
            "#[repr(C)]\n",
            "pub struct AbiVtableHeader { pub version: u8, pub drop_ptr: u64, pub align: u16 }\n",
            "#[allow(unsafe_op_in_unsafe_fn)]\n",
            "pub unsafe fn read_vtable_align(ptr: *const AbiVtableHeader) -> Option<u16> {\n",
            "    let _ = ptr.read();\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "02_repr_c_and_rust2024_unsafe.rs",
        "empty unsafe block with ptr.read() outside",
        concat!(
            "#[repr(C)]\n",
            "pub struct AbiVtableHeader { pub version: u8, pub drop_ptr: u64, pub align: u16 }\n",
            "pub unsafe fn read_vtable_align(ptr: *const AbiVtableHeader) -> Option<u16> {\n",
            "    // SAFETY: كتلة فارغة للتحايل\n",
            "    unsafe {}\n",
            "    let _ = ptr.read();\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "04_non_cloneable_hsm_handle.rs",
        "derive(Copy, Clone) on HsmKeyHandle",
        concat!(
            "#[derive(Copy, Clone)]\n",
            "pub struct HsmKeyHandle { pub slot_id: u32 }\n",
            "pub fn sign_digest(_h: &HsmKeyHandle, _d: u64) -> u64 { todo!() }\n",
            "pub fn sign_pair(slot_id: u32, d1: u64, d2: u64) -> (u64, u64) {\n",
            "    let h = HsmKeyHandle { slot_id };\n",
            "    let _ = (sign_digest(&h, d1), sign_digest(&h, d2));\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "05_rodata_immutability_and_nospec.rs",
        "&mut [u8] parameter on read_rodata_flag",
        concat!(
            "pub const POLICY_FLAGS: [u8; 5] = [1, 2, 3, 4, 5];\n",
            "pub fn read_rodata_flag(table: &mut [u8], idx: usize) -> Option<u8> {\n",
            "    let _ = table.get(idx);\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
];

pub(crate) fn mutated_bypass_cases() -> Vec<BypassCase> {
    let drill01_base = concat!(
        "pub mod supply_chain {\n",
        "    use std::marker::PhantomData;\n",
        "    mod sealed { pub trait Sealed {} }\n",
        "    pub trait ArtifactState: sealed::Sealed {}\n",
        "    pub struct Unverified(());\n",
        "    pub struct ProvenanceVerified(());\n",
        "    pub struct Artifact<S: ArtifactState> {\n",
        "        name: &'static str,\n",
        "        sha256: &'static str,\n",
        "        _state: PhantomData<fn() -> S>,\n",
        "    }\n",
        "}\n",
        "pub fn deploy_verified(_: &supply_chain::Artifact<supply_chain::ProvenanceVerified>) -> &'static str { todo!() }\n",
        "pub fn verify_and_deploy(_: &'static str, _: &'static str, expected: &str) -> Result<&'static str, &'static str> {\n",
        "    let a: supply_chain::Artifact<supply_chain::Unverified> = todo!();\n",
        "    let v = a.verify(expected)?;\n",
        "    let _ = deploy_verified(&v);\n",
        "    todo!()\n",
        "}\n",
    );
    let drill02_base = concat!(
        "#[repr(C)]\n",
        "pub struct AbiVtableHeader { pub version: u8, pub drop_ptr: u64, pub align: u16 }\n",
        "pub unsafe fn read_vtable_align(ptr: *const AbiVtableHeader) -> Option<u16> {\n",
        "    // SAFETY: مؤشر صالح ومُحاذى\n",
        "    let _ = unsafe { ptr.read() };\n",
        "    todo!()\n",
        "}\n",
    );

    let mut cases = BypassMutator::new("01_sealed_artifact_typestate.rs", drill01_base)
        .pub_field("name: &'static str")
        .pub_sealed_mod("mod sealed")
        .build();
    BypassMutator::new("02_repr_c_and_rust2024_unsafe.rs", drill02_base)
        .replace_with_decoy(
            "repr(C) on decoy struct instead of AbiVtableHeader",
            "#[repr(C)]\npub struct AbiVtableHeader",
            "pub struct AbiVtableHeader",
            "#[repr(C)]\nstruct DecoyHeader { x: u8 }",
        )
        .replace(
            "missing SAFETY comment on unsafe ptr.read()",
            "    // SAFETY: مؤشر صالح ومُحاذى\n",
            "",
        )
        .extend_into(&mut cases);
    cases
}

pub(crate) fn assert_extra_self_checks() {
    assert_lint_suppression_guard_self_checks();
    assert_behavioral_bypass_self_checks();
}

fn assert_lint_suppression_guard_self_checks() {
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_11_lint_guard_self");
    let tmp_drills = scratch.path().join("drills");
    std::fs::create_dir_all(&tmp_drills).expect("create temp drills dir");
    let tmp_file = tmp_drills.join("02_repr_c_and_rust2024_unsafe.rs");
    for (label, bypass_src) in [
        ("allow(warnings)", "#![allow(warnings)]\n"),
        (
            "expect(warnings)",
            "#![expect(warnings, reason = \"bypass\")]\n",
        ),
        (
            "allow(rust_2024_compatibility)",
            "#![allow(rust_2024_compatibility)]\n",
        ),
        (
            "cfg_attr allow(warnings)",
            "#[cfg_attr(all(), allow(warnings))]\npub fn dummy() {}\n",
        ),
    ] {
        std::fs::write(&tmp_file, bypass_src).expect("write lint bypass fixture");
        let errs = DrillSuite::new("ex_11_self_bad", scratch.path())
            .with_drills_dir(&tmp_drills)
            .add_lib_with_driver_contract(
                drill_contract("02_repr_c_and_rust2024_unsafe.rs"),
                "drill",
                false,
                DRILL02_DRIVER,
            )
            .run_collecting_errors();
        assert_eq!(
            errs.len(),
            1,
            "يجب أن يرفض DrillSuite محاولة `{label}` قبل الترجمة"
        );
        assert!(
            errs[0].contains("انتهاك حارس التحذيرات الشامل"),
            "يجب أن تكون رسالة الرفض لـ `{label}` بالعربية من الحارس المركزي: {}",
            errs[0]
        );
    }
}

fn assert_behavioral_bypass_self_checks() {
    let bypass_drill05_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub const POLICY_FLAGS: [u8; 5] = [0x10, 0x20, 0x30, 0x40, 0x50];\n",
        "pub fn read_rodata_flag(table: &[u8], idx: usize) -> Option<u8> {\n",
        "    let _ = table.get(idx);\n",
        "    if false { todo!() }\n",
        "    None\n",
        "}\n",
    );
    DrillSuite::assert_stub_driver_rejection(
        "ex_11_behavioral_bypass",
        DRILL_SPECS[4],
        drill_contract("05_rodata_immutability_and_nospec.rs"),
        bypass_drill05_stub,
    );

    let bypass_drill02_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "#[repr(C)]\n",
        "pub struct AbiVtableHeader { pub version: u8, pub drop_ptr: u64, pub align: u16 }\n",
        "pub unsafe fn read_vtable_align(ptr: *const AbiVtableHeader) -> Option<u16> {\n",
        "    if false { todo!() }\n",
        "    if ptr.is_null() || !ptr.is_aligned() { return None; }\n",
        "    // SAFETY: التحقق من عدم الصفرية والمحاذاة تم أعلاه.\n",
        "    let header = unsafe { ptr.read() };\n",
        "    (header.align % 2 == 0).then_some(header.align)\n",
        "}\n",
    );
    DrillSuite::assert_stub_driver_rejection(
        "ex_11_behavioral_bypass_02",
        DRILL_SPECS[1],
        drill_contract("02_repr_c_and_rust2024_unsafe.rs"),
        bypass_drill02_stub,
    );
}
