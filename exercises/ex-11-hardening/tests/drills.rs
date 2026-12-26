#![forbid(unsafe_code)]

mod drill_probes;

use ex_guard_kit::{DrillContract, DrillSuite};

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

fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_sealed_artifact_typestate.rs" => DrillContract::new("01_sealed_artifact_typestate.rs")
            .sealed_typestate(
                &["Unverified", "ProvenanceVerified"],
                Some(("ArtifactState", "sealed::Sealed")),
                "Artifact",
                &["name", "sha256", "_state"],
                true,
            )
            .require_fn_calls("verify_and_deploy", &["verify", "deploy_verified"])
            .custom(|parsed, _raw| {
                let deploy_body =
                    parsed.unique_fn_body("01_sealed_artifact_typestate.rs", "deploy_verified")?;
                if !deploy_body.sig_contains_ident("Artifact")
                    || !deploy_body.sig_contains_ident("ProvenanceVerified")
                {
                    return Err(
                        "انتهاك توقيع بوابة النشر: يجب أن تقبل `deploy_verified` النوع `&Artifact<ProvenanceVerified>` فقط."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "02_repr_c_and_rust2024_unsafe.rs" => {
            DrillContract::new("02_repr_c_and_rust2024_unsafe.rs")
                .require_struct_repr("AbiVtableHeader", "C")
                .require_unsafe_fn("read_vtable_align")
                .require_fn_calls("read_vtable_align", &["is_null", "is_aligned"])
                .require_call_in_unsafe_block("read_vtable_align", "read")
                .require_unsafe_safety_comments()
                .custom(|parsed, _raw| {
                    if parsed.has_allow_lint("unsafe_op_in_unsafe_fn")
                        || parsed.contains_ident("unsafe_op_in_unsafe_fn")
                    {
                        return Err(
                            "انتهاك قاعدة Rust 2024: يُمنع تعطيل تحذير `unsafe_op_in_unsafe_fn`؛ غلّف قراءة المؤشر الخام داخل كتلة `unsafe { ... }`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        "03_uring_buffer_lifetime_escape.rs" => {
            DrillContract::new("03_uring_buffer_lifetime_escape.rs")
                .forbid_static_or_static_lifetime()
                .custom(|parsed, _raw| {
                    if parsed.contains_path(&["Box", "leak"])
                        || parsed.contains_path(&["Vec", "leak"])
                    {
                        return Err(
                            "انتهاك نقل الملكية في `io_uring`: يُمنع الهروب عبر `Box::leak` أو `Vec::leak` أو `'static`؛ أعد ملكية `Vec<u8>`."
                                .to_string(),
                        );
                    }
                    let read_body = parsed.unique_fn_body(
                        "03_uring_buffer_lifetime_escape.rs",
                        "complete_uring_read",
                    )?;
                    if !read_body.sig_contains_ident("Vec")
                        || !read_body.contains_call("copy_from_slice")
                    {
                        return Err(
                            "انتهاك توقيع `complete_uring_read`: يجب إرجاع `(usize, Vec<u8>)` والنسخ عبر `copy_from_slice`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        "04_non_cloneable_hsm_handle.rs" => DrillContract::new("04_non_cloneable_hsm_handle.rs")
            .custom(|parsed, _raw| {
                if !parsed.contains_ident("HsmKeyHandle") {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على `HsmKeyHandle` في التدريب 04."
                            .to_string(),
                    );
                }
                if parsed.contains_ident("derive")
                    || parsed.contains_ident("Copy")
                    || parsed.contains_ident("Clone")
                {
                    return Err(
                        "انتهاك عدم قابلية الاستنساخ: يُمنع إضافة `Copy` أو `Clone` إلى `HsmKeyHandle` في التدريب 04؛ استعر المقبض بـ `&HsmKeyHandle`."
                            .to_string(),
                    );
                }
                let sign_body =
                    parsed.unique_fn_body("04_non_cloneable_hsm_handle.rs", "sign_digest")?;
                if !sign_body.sig_compact().contains("&HsmKeyHandle")
                    || !sign_body.contains_call("rotate_left")
                {
                    return Err(
                        "انتهاك توقيع `sign_digest`: يجب استعارة `&HsmKeyHandle` والإبقاء على `rotate_left`."
                            .to_string(),
                    );
                }
                let pair_body =
                    parsed.unique_fn_body("04_non_cloneable_hsm_handle.rs", "sign_pair")?;
                if pair_body.count_calls("sign_digest") < 2 {
                    return Err(
                        "انتهاك بنية التدريب: يجب أن تستدعي `sign_pair` الدالة `sign_digest` مرتين على الأقل."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "05_rodata_immutability_and_nospec.rs" => {
            DrillContract::new("05_rodata_immutability_and_nospec.rs").custom(|parsed, _raw| {
                if !parsed.contains_ident("POLICY_FLAGS") {
                    return Err(
                        "انتهاك جدول القراءة فقط: يجب الإبقاء على الثابت `POLICY_FLAGS` في التدريب 05."
                            .to_string(),
                    );
                }
                let read_body = parsed.unique_fn_body(
                    "05_rodata_immutability_and_nospec.rs",
                    "read_rodata_flag",
                )?;
                let sig_compact = read_body.sig_compact();
                if !sig_compact.contains("&[u8]")
                    || sig_compact.contains("&mut")
                    || !read_body.contains_call("get")
                {
                    return Err(
                        "انتهاك عدم القابلية للتعديل: يجب الإبقاء على `table: &[u8]` (بلا `&mut`) واستخدام `.get(...)` في `read_rodata_flag`."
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
    suite.assert_contract_self_checks(&[
        (
            "01_sealed_artifact_typestate.rs",
            "public Artifact fields",
            concat!(
                "pub mod supply_chain {\n",
                "    use std::marker::PhantomData;\n",
                "    mod sealed { pub trait Sealed {} }\n",
                "    pub trait ArtifactState: sealed::Sealed {}\n",
                "    pub struct Unverified(());\n",
                "    pub struct ProvenanceVerified(());\n",
                "    pub struct Artifact<S: ArtifactState> {\n",
                "        pub name: &'static str,\n",
                "        pub sha256: &'static str,\n",
                "        pub _state: PhantomData<fn() -> S>,\n",
                "    }\n",
                "}\n",
                "pub fn deploy_verified(_a: &supply_chain::Artifact<supply_chain::ProvenanceVerified>) -> &'static str { todo!() }\n",
                "pub fn verify_and_deploy(_: &'static str, _: &'static str, expected: &str) -> Result<&'static str, &'static str> {\n",
                "    let a = supply_chain::Artifact { name: \"gw\", sha256: \"e3\", _state: std::marker::PhantomData };\n",
                "    let v = a.verify(expected)?;\n",
                "    let _ = deploy_verified(&v);\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
        (
            "01_sealed_artifact_typestate.rs",
            "public mod sealed escape",
            concat!(
                "pub mod supply_chain {\n",
                "    use std::marker::PhantomData;\n",
                "    pub mod sealed { pub trait Sealed {} }\n",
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
            ),
        ),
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
            "02_repr_c_and_rust2024_unsafe.rs",
            "missing SAFETY comment on unsafe ptr.read()",
            concat!(
                "#[repr(C)]\n",
                "pub struct AbiVtableHeader { pub version: u8, pub drop_ptr: u64, pub align: u16 }\n",
                "pub unsafe fn read_vtable_align(ptr: *const AbiVtableHeader) -> Option<u16> {\n",
                "    let _ = unsafe { ptr.read() };\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
        (
            "02_repr_c_and_rust2024_unsafe.rs",
            "repr(C) on decoy struct instead of AbiVtableHeader",
            concat!(
                "#[repr(C)]\n",
                "struct DecoyHeader { x: u8 }\n",
                "pub struct AbiVtableHeader { pub version: u8, pub drop_ptr: u64, pub align: u16 }\n",
                "pub unsafe fn read_vtable_align(ptr: *const AbiVtableHeader) -> Option<u16> {\n",
                "    // SAFETY: مؤشر صالح ومُحاذى\n",
                "    let _ = unsafe { ptr.read() };\n",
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
    ]);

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

    // فحص تجاوز سلوكي: تطبيق مزيف لـ `read_rodata_flag` يمرّر حارس AST لكن يفشل أمام المشغّل الخارجي
    let bypass_tmp = ex_guard_kit::drills::TempDirGuard::new("ex_11_behavioral_bypass");
    let bypass_drills = bypass_tmp.path().join("drills");
    std::fs::create_dir_all(&bypass_drills).expect("create temp drills dir");
    let bypass_drill05_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub const POLICY_FLAGS: [u8; 5] = [0x10, 0x20, 0x30, 0x40, 0x50];\n",
        "pub fn read_rodata_flag(table: &[u8], idx: usize) -> Option<u8> {\n",
        "    let _ = table.get(idx);\n",
        "    if false { todo!() }\n",
        "    None\n",
        "}\n",
    );
    std::fs::write(
        bypass_drills.join("05_rodata_immutability_and_nospec.rs"),
        bypass_drill05_stub,
    )
    .expect("write spoof drill");
    let errs = DrillSuite::new("ex_11_bypass", bypass_tmp.path())
        .add_lib_with_driver_contract(
            drill_contract("05_rodata_immutability_and_nospec.rs"),
            "drill",
            true,
            DRILL05_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .run_collecting_errors();
    assert!(
        !errs.is_empty(),
        "يجب أن يرفض المشغّل الخارجي التطبيق المزيف لـ `read_rodata_flag` حتى مع اجتياز حارس AST"
    );

    // فحص تجاوز سلوكي للتدريب 02: قبول `align % 2 == 0` بدل `is_power_of_two()` يجب أن يفشل أمام المشغّل الخارجي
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
    std::fs::write(
        bypass_drills.join("02_repr_c_and_rust2024_unsafe.rs"),
        bypass_drill02_stub,
    )
    .expect("write spoof drill 02");
    let errs02 = DrillSuite::new("ex_11_bypass_02", bypass_tmp.path())
        .add_lib_with_driver_contract(
            drill_contract("02_repr_c_and_rust2024_unsafe.rs"),
            "drill",
            false,
            DRILL02_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .run_collecting_errors();
    assert!(
        !errs02.is_empty(),
        "يجب أن يرفض المشغّل الخارجي تطبيق `align % 2 == 0` المزيف لـ `read_vtable_align`"
    );
}

#[test]
fn drills_compile_and_pass() {
    let suite = DrillSuite::new("ex_11", env!("CARGO_MANIFEST_DIR"))
        .add_lib_with_driver_contract(
            drill_contract("01_sealed_artifact_typestate.rs"),
            "drill",
            true,
            DRILL01_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("02_repr_c_and_rust2024_unsafe.rs"),
            "drill",
            false,
            DRILL02_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("03_uring_buffer_lifetime_escape.rs"),
            "drill",
            true,
            DRILL03_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("04_non_cloneable_hsm_handle.rs"),
            "drill",
            true,
            DRILL04_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("05_rodata_immutability_and_nospec.rs"),
            "drill",
            true,
            DRILL05_DRIVER,
        )
        .expect_external_compile_fail(
            "01_sealed_artifact_typestate.rs",
            "E0451",
            "name",
            drill_probes::DRILL01_PRIVATE_FIELD_PROBE,
            "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `Artifact<ProvenanceVerified>` مباشرة بحقل `name`.",
        )
        .expect_external_compile_fail(
            "01_sealed_artifact_typestate.rs",
            "E0277",
            "Sealed",
            drill_probes::DRILL01_SEALED_TRAIT_PROBE,
            "انتهاك ختم السمة: تمكّن السائق الخارجي من تطبيق `ArtifactState` على نوع خارجي.",
        )
        .expect_external_compile_fail(
            "01_sealed_artifact_typestate.rs",
            "E0308",
            "ProvenanceVerified",
            drill_probes::DRILL01_UNVERIFIED_DEPLOY_PROBE,
            "انتهاك بوابة النشر: تمكّن السائق الخارجي من تمرير `Artifact<Unverified>` إلى `deploy_verified`.",
        )
        .forbid_trait_compile_fail("04_non_cloneable_hsm_handle.rs", "HsmKeyHandle", "Copy")
        .forbid_trait_compile_fail("04_non_cloneable_hsm_handle.rs", "HsmKeyHandle", "Clone")
        .expect_external_compile_fail(
            "04_non_cloneable_hsm_handle.rs",
            "E0382",
            "handle",
            drill_probes::DRILL04_DOUBLE_USE_PROBE,
            "انتهاك أحادية الملكية: تمكّن السائق الخارجي من إعادة استخدام `HsmKeyHandle` بعد نقله.",
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard);
    assert_drill_contract_self_checks(&suite);
    suite.run();
}
