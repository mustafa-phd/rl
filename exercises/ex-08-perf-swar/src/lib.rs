//! # مختبر المستوى 8: تخطيط الذاكرة، المسار الصفري التخصيص، `SIMD`، وماسحات `SWAR`/`2-LUT`
//!
//! الهدف: إتقان ركائز المستوى 8 الخمس (دروس `8.1` حتى `8.5`) عبر أربع وحدات أساسية
//! زائد 5 تدريبات تشخيص أخطاء مترجم في `drills/` ومشروع المرحلة غير المحلول في `milestone`
//! بصفر تبعيات خارجية:
//! 1. **وحدة [`layout`] (درس 8.1):** تقليص حشو `#[repr(C)]` في [`CompactRecord`]،
//!    عزل سطر الكاش في [`CachePaddedSlot`]، والتحويل إلى `SoA` عبر [`ParticleAos`]/[`ParticleSoa`]
//!    و[`update_positions_soa`].
//! 2. **وحدة [`zero_copy`] (دروس 8.2، 8.3، 8.5):** القياس الدقيق [`measure_ns_per_iter`]،
//!    إعادة استخدام المخازن [`format_kv_pairs_reuse`]، الاستعارة الصفرية [`sanitize_tabs`]،
//!    وفهرسة الشريط المسطّح الصفري النسخ [`scan_flat_tape`] ([`TokenKind`]، [`Token`]).
//! 3. **وحدة [`simd`] (درس 8.4):** مربع المسافة الإقليدية الصديق للتحويل التلقائي [`squared_l2_distance_auto_simd`]،
//!    والحد الأقصى الموقَّع للشرائح مع رفع فحص ميزة العتاد وقت التشغيل [`max_slices_i32_simd`].
//!    هذه هي الوحدة الوحيدة المسموح لها بـ `unsafe` المعزول خلف واجهة آمنة وتوثيق `// SAFETY:`.
//! 4. **وحدة [`swar_parsers`] (درس 8.5):** بدائيات `SWAR` المحمولة [`delim_pair_mask_u64`] و[`prefix_or_u8`]،
//!    عدّ الفواصل الهيكلية [`count_structural_commas`]، قناع نطاق التعليقات [`comment_span_mask_u64`]،
//!    وخطوة/مُحقِّق رموز `HTTP` (`RFC 9110`) بجدولَي Nibble ([`http_tchar_2lut_step`]، [`validate_http_token_2lut`]).
//! 5. **تدريبات تشخيص المترجم (`drills/`):** 5 ملفات مستقلة تفشل عمدًا على أخطاء المحاذاة و `#[target_feature]`
//!    وذيل الشرائح والتقاط `FnMut` و `#[repr(C, packed)]`، يُتحقّق منها عبر `drills_compile_and_pass`.
//! 6. **مشروع المرحلة (`milestone`):** محرّك فحص وتجميع قياسات صفري التخصيص في `src/milestone.rs`.
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar
//! ```

#[forbid(unsafe_code)]
pub mod layout;
#[forbid(unsafe_code)]
pub mod milestone;
pub mod simd;
#[forbid(unsafe_code)]
pub mod swar_parsers;
#[forbid(unsafe_code)]
pub mod zero_copy;

pub use layout::{CachePaddedSlot, CompactRecord, ParticleAos, ParticleSoa, update_positions_soa};
pub use milestone::{
    FrameError, FrameSummary, SampleAos, SampleBatchSoa, ShardMetrics, inspect_telemetry_frame,
};
pub use simd::{max_slices_i32_scalar, max_slices_i32_simd, squared_l2_distance_auto_simd};
pub use swar_parsers::{
    comment_span_mask_u64, count_structural_commas, delim_pair_mask_u64, http_tchar_2lut_step,
    prefix_or_u8, validate_http_token_2lut,
};
pub use zero_copy::{
    Tape, Token, TokenKind, format_kv_pairs_reuse, measure_ns_per_iter, sanitize_tabs,
    scan_flat_tape,
};

#[cfg(test)]
mod tests {
    use ex_guard_kit::DrillSuite;
    use ex_guard_kit::drills::TempDirGuard;

    const DRILL01_DRIVER: &str = r#"
extern crate drill;
use drill::ShardCounter;
use std::mem::{align_of, size_of};

fn main() {
    let shards = [
        ShardCounter::new(10),
        ShardCounter::new(20),
        ShardCounter::new(u64::MAX),
    ];
    assert_eq!(align_of::<ShardCounter>(), 64);
    assert_eq!(size_of::<ShardCounter>(), 64);

    let a0 = (&raw const shards[0]) as usize;
    let a1 = (&raw const shards[1]) as usize;
    let a2 = (&raw const shards[2]) as usize;
    assert_eq!(a0 % 64, 0);
    assert!(a1.saturating_sub(a0) >= 64);
    assert!(a2.saturating_sub(a1) >= 64);
    assert_eq!(shards[0].load(), 10);
    assert_eq!(shards[1].load(), 20);
    assert_eq!(shards[2].load(), u64::MAX);
}
"#;

    const DRILL02_DRIVER: &str = r#"
extern crate drill;
use drill::sum_u32_fast;

fn main() {
    let data = [1u32, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    assert_eq!(sum_u32_fast(&data), 55);
    assert_eq!(sum_u32_fast(&[]), 0);
    assert_eq!(sum_u32_fast(&[42]), 42);
    assert_eq!(sum_u32_fast(&[u32::MAX, 1]), 0);
}
"#;

    const DRILL03_DRIVER: &str = r#"
extern crate drill;
use drill::count_zero_bytes_tail;

fn main() {
    assert_eq!(count_zero_bytes_tail(&[]), 0);
    assert_eq!(count_zero_bytes_tail(b"abc"), 0);
    assert_eq!(count_zero_bytes_tail(&[0, b'x', 0]), 2);
    assert_eq!(count_zero_bytes_tail(&[1, 2, 3, 4, 5, 6, 0]), 1);
    assert_eq!(count_zero_bytes_tail(&[0]), 1);
    assert_eq!(count_zero_bytes_tail(&[0; 7]), 7);
}
"#;

    const DRILL04_DRIVER: &str = r#"
extern crate drill;
use drill::{measure_capture_sum, run_bench};

fn main() {
    let data: Vec<u64> = (1..=100).collect();
    assert_eq!(measure_capture_sum(data, 5), (5 * 5050, 100));
    assert_eq!(measure_capture_sum(vec![10, 20, 30], 3), (180, 3));
    assert_eq!(measure_capture_sum(vec![], 4), (0, 0));
    assert_eq!(measure_capture_sum(vec![7, 8], 0), (0, 2));

    let mut calls = 0u64;
    let total = run_bench(4, || {
        calls += 1;
        calls
    });
    assert_eq!(total, 10);
    assert_eq!(calls, 4);
}
"#;

    const DRILL05_DRIVER: &str = r#"
extern crate drill;
use drill::wire::PackedPayloadLen;
use drill::{WireFrameHeader, read_payload_len};
use std::mem::size_of;

fn main() {
    let hdr = WireFrameHeader {
        version: 2,
        payload_len: PackedPayloadLen::new(4096),
    };
    assert_eq!(size_of::<WireFrameHeader>(), 5);
    assert_eq!(hdr.version, 2);
    assert_eq!(read_payload_len(&hdr), 4096);

    let hdr2 = WireFrameHeader {
        version: 7,
        payload_len: PackedPayloadLen::new(0xDEAD_BEEF),
    };
    assert_eq!(hdr2.version, 7);
    assert_eq!(read_payload_len(&hdr2), 0xDEAD_BEEF);

    let hdr3 = WireFrameHeader {
        version: 0,
        payload_len: PackedPayloadLen::new(0),
    };
    assert_eq!(read_payload_len(&hdr3), 0);
}
"#;

    fn drill_contract(file_name: &str) -> ex_guard_kit::DrillContract {
        use ex_guard_kit::DrillContract;

        match file_name {
            "01_cache_line_alignment.rs" => DrillContract::new("01_cache_line_alignment.rs")
                .require_field_type_ident("ShardCounter", "AtomicU64")
                .custom(|parsed, _raw| {
                    if !parsed.struct_has_repr("ShardCounter", "align(64)") {
                        return Err(
                            "انتهاك بنية المحاذاة: يجب الإبقاء على `#[repr(align(64))]` فوق `ShardCounter` مع حقل `AtomicU64` في التدريب 01."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            "02_target_feature_unsafe_boundary.rs" => {
                DrillContract::new("02_target_feature_unsafe_boundary.rs")
                    .require_fn_macro_calls("sum_u32_fast", &["is_x86_feature_detected"])
                    .require_call_in_unsafe_block("sum_u32_fast", "sum_u32_kernel")
                    .require_unsafe_safety_comments()
                    .custom(|parsed, _raw| {
                        let kernels = parsed.fn_bodies("sum_u32_kernel");
                        if kernels.is_empty()
                            || !kernels.iter().all(|k| k.is_unsafe_fn())
                            || !kernels.iter().any(|k| k.has_attr_path("target_feature"))
                        {
                            return Err(
                                "انتهاك حد `unsafe`: يجب أن تبقى جميع تعريفات `sum_u32_kernel` دوال `unsafe fn` وأن يحمل تعريف العتاد `#[target_feature]`."
                                    .to_string(),
                            );
                        }
                        Ok(())
                    })
            }
            "03_slice_chunks_tail_handling.rs" => {
                DrillContract::new("03_slice_chunks_tail_handling.rs")
                    .require_fn_macro_calls("count_zero_bytes_tail", &["assert"])
                    .require_fn_calls("count_zero_bytes_tail", &["from_le_bytes", "count_ones"])
            }
            "04_fnmut_bench_capture_move.rs" => {
                DrillContract::new("04_fnmut_bench_capture_move.rs")
                    .forbid_call_in_fn("measure_capture_sum", "clone")
                    .forbid_call_in_fn("measure_capture_sum", "to_vec")
                    .forbid_call_in_fn("measure_capture_sum", "to_owned")
                    .forbid_call_in_fn("measure_capture_sum", "into_owned")
                    .require_fn_calls("measure_capture_sum", &["run_bench", "black_box"])
                    .custom(|parsed, _raw| {
                        let bench_body = parsed.unique_fn_body(
                            "04_fnmut_bench_capture_move.rs",
                            "run_bench",
                        )?;
                        if !bench_body.sig_contains_ident("FnMut") {
                            return Err(
                                "انتهاك توقيع القياس: يجب الإبقاء على قيد `FnMut` في توقيع `run_bench`."
                                    .to_string(),
                            );
                        }
                        Ok(())
                    })
            }
            "05_repr_packed_unaligned_read.rs" => {
                DrillContract::new("05_repr_packed_unaligned_read.rs")
                    .require_call_in_unsafe_block("read_payload_len", "read_unaligned")
                    .require_unsafe_safety_comments()
                    .custom(|parsed, _raw| {
                        if !parsed.struct_has_repr("WireFrameHeader", "C")
                            || !parsed.struct_has_repr("WireFrameHeader", "packed")
                            || !parsed.struct_has_repr("PackedPayloadLen", "transparent")
                        {
                            return Err(
                                "انتهاك التخطيط المضغوط: يجب الإبقاء على `#[repr(C, packed)]` فوق `WireFrameHeader` و`#[repr(transparent)]` فوق `PackedPayloadLen` في التدريب 05."
                                    .to_string(),
                            );
                        }
                        if parsed.type_implements_or_derives("WireFrameHeader", "Copy")
                            || parsed.type_implements_or_derives("WireFrameHeader", "Clone")
                            || parsed.type_implements_or_derives("PackedPayloadLen", "Copy")
                            || parsed.type_implements_or_derives("PackedPayloadLen", "Clone")
                        {
                            return Err(
                                "انتهاك قيد `!Copy`: يُمنع اشتقاق أو تطبيق `Copy`/`Clone` على `WireFrameHeader` أو `PackedPayloadLen` للتحايل على `E0793` في التدريب 05."
                                    .to_string(),
                            );
                        }
                        let read_body = parsed.unique_fn_body(
                            "05_repr_packed_unaligned_read.rs",
                            "read_payload_len",
                        )?;
                        if !read_body.has_raw_ref_const() {
                            return Err(
                                "انتهاك القراءة غير المحاذاة: يجب أن تستخدم `read_payload_len` المعامل `&raw const` مع `read_unaligned` داخل كتلة `unsafe { ... }`."
                                    .to_string(),
                            );
                        }
                        Ok(())
                    })
            }
            other => panic!("unexpected drill file name: {other}"),
        }
    }

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        drill_contract(file_name).verify(raw_src)
    }

    fn assert_drill_guard_self_tests() {
        let empty_stub = "#![crate_type = \"lib\"]";
        for drill in [
            "01_cache_line_alignment.rs",
            "02_target_feature_unsafe_boundary.rs",
            "03_slice_chunks_tail_handling.rs",
            "04_fnmut_bench_capture_move.rs",
            "05_repr_packed_unaligned_read.rs",
        ] {
            assert!(
                verify_drill_source_invariants(drill, empty_stub).is_err(),
                "يجب أن يرفض الحارس النموذج الفارغ للتدريب `{drill}`"
            );
        }

        let drill04_clone_bypass = concat!(
            "use std::hint::black_box;\n",
            "pub fn run_bench<F: FnMut() -> u64>(iters: u32, mut f: F) -> u64 {\n",
            "    let mut acc = 0u64;\n",
            "    for _ in 0..iters { acc = acc.wrapping_add(f()); }\n",
            "    acc\n",
            "}\n",
            "pub fn measure_capture_sum(data: Vec<u64>, iters: u32) -> (u64, usize) {\n",
            "    let total = run_bench(iters, || black_box(data.clone()).iter().sum());\n",
            "    (total, data.len())\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("04_fnmut_bench_capture_move.rs", drill04_clone_bypass)
                .is_err(),
            "يجب رفض التحايل عبر `data.clone()` في التدريب 04"
        );
        for alloc_method in ["to_vec", "to_owned"] {
            let bypass =
                drill04_clone_bypass.replace("data.clone()", &format!("data.{alloc_method}()"));
            assert!(
                verify_drill_source_invariants("04_fnmut_bench_capture_move.rs", &bypass).is_err(),
                "يجب رفض التحايل عبر `data.{alloc_method}()` في التدريب 04"
            );
        }

        // رفض وضع `#[target_feature]` على دالة وهمية بدل `sum_u32_kernel`
        let decoy_target_feature_bypass = concat!(
            "#[target_feature(enable = \"sse2\")] unsafe fn decoy() {}\n",
            "unsafe fn sum_u32_kernel(s: &[u32]) -> u32 { s.iter().copied().sum() }\n",
            "pub fn sum_u32_fast(s: &[u32]) -> u32 {\n",
            "    if std::arch::is_x86_feature_detected!(\"sse2\") {\n",
            "        // SAFETY: stub\n",
            "        unsafe { sum_u32_kernel(s) }\n",
            "    } else { 0 }\n",
            "}\n",
        );
        drill_contract("02_target_feature_unsafe_boundary.rs").assert_rejects_bypasses(&[(
            "decoy target_feature on wrong fn",
            decoy_target_feature_bypass,
        )]);

        let drill05_missing_safety = concat!(
            "#[repr(C, packed)]\n",
            "pub struct WireFrameHeader { pub version: u8, pub payload_len: PackedPayloadLen }\n",
            "#[repr(transparent)]\n",
            "pub struct PackedPayloadLen(u32);\n",
            "pub fn read_payload_len(hdr: &WireFrameHeader) -> u32 {\n",
            "    let ptr = &raw const hdr.payload_len;\n",
            "    unsafe { std::ptr::read_unaligned(ptr).0 }\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "05_repr_packed_unaligned_read.rs",
                drill05_missing_safety
            )
            .is_err(),
            "يجب رفض غياب تعليق `// SAFETY:` فوق كتلة `unsafe` في التدريب 05"
        );

        let drill01_wrong_repr_bypass = concat!(
            "use std::sync::atomic::AtomicU64;\n",
            "#[repr(C)]\n",
            "pub struct ShardCounter { hits: AtomicU64 }\n",
        );
        assert!(
            verify_drill_source_invariants("01_cache_line_alignment.rs", drill01_wrong_repr_bypass)
                .is_err(),
            "يجب رفض غياب `#[repr(align(64))]` عن `ShardCounter` في التدريب 01"
        );

        let drill05_cfg_attr_copy_bypass = concat!(
            "#[repr(C, packed)]\n",
            "pub struct WireFrameHeader { pub version: u8, pub payload_len: PackedPayloadLen }\n",
            "#[repr(transparent)]\n",
            "#[cfg_attr(all(), derive(Copy, Clone))]\n",
            "pub struct PackedPayloadLen(u32);\n",
            "pub fn read_payload_len(hdr: &WireFrameHeader) -> u32 {\n",
            "    let ptr = &raw const hdr.payload_len;\n",
            "    // SAFETY: مؤشر صالح لقراءة غير محاذاة\n",
            "    unsafe { std::ptr::read_unaligned(ptr).0 }\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "05_repr_packed_unaligned_read.rs",
                drill05_cfg_attr_copy_bypass
            )
            .is_err(),
            "يجب رفض `#[cfg_attr(all(), derive(Copy, Clone))]` على `PackedPayloadLen` في التدريب 05"
        );

        let drill05_helper_derive_fragment = concat!(
            "#[derive(Debug)]\n",
            "struct HelperMeta(u8);\n",
            "#[repr(C, packed)]\n",
            "pub struct WireFrameHeader { pub version: u8, pub payload_len: PackedPayloadLen }\n",
            "#[repr(transparent)]\n",
            "pub struct PackedPayloadLen(u32);\n",
            "pub fn read_payload_len(hdr: &WireFrameHeader) -> u32 {\n",
            "    let _h = HelperMeta(hdr.version);\n",
            "    let ptr = &raw const hdr.payload_len;\n",
            "    let _ = _ast_only_non_compilable_marker;\n",
            "    // SAFETY: مؤشر صالح لقراءة غير محاذاة\n",
            "    unsafe { std::ptr::read_unaligned(ptr).0 }\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "05_repr_packed_unaligned_read.rs",
                drill05_helper_derive_fragment
            )
            .is_ok(),
            "يجب قبول `#[derive(Debug)]` على بنية مساعدة في التدريب 05"
        );

        // فحص تجاوز سلوكي: تطبيق مزيف يمرر حارس AST لكن يفشل أمام المشغّل الخارجي غير القابل للتعديل
        let tmp = TempDirGuard::new("ex_08_behavioral_bypass");
        let drills_dir = tmp.path().join("drills");
        std::fs::create_dir_all(&drills_dir).expect("create temp drills dir");
        let bypass_drill03_stub = concat!(
            "#![crate_type = \"lib\"]\n",
            "pub fn count_zero_bytes_tail(rem: &[u8]) -> u32 {\n",
            "    assert!(rem.len() < 8);\n",
            "    let _ = u64::from_le_bytes([0u8; 8]).count_ones();\n",
            "    0\n",
            "}\n",
        );
        std::fs::write(
            drills_dir.join("03_slice_chunks_tail_handling.rs"),
            bypass_drill03_stub,
        )
        .expect("write spoof drill");
        let errs = DrillSuite::new("ex_08_bypass", tmp.path())
            .add_lib_with_driver_contract(
                drill_contract("03_slice_chunks_tail_handling.rs"),
                "drill",
                true,
                DRILL03_DRIVER,
            )
            .with_source_guard(ex_guard_kit::contract_backed_source_guard)
            .run_collecting_errors();
        assert!(
            !errs.is_empty(),
            "يجب أن يرفض المشغّل الخارجي التطبيق المزيف لـ `count_zero_bytes_tail` حتى مع اجتياز حارس AST"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn drills_compile_and_pass() {
        assert_drill_guard_self_tests();

        DrillSuite::new("ex_08", env!("CARGO_MANIFEST_DIR"))
            .add_lib_with_driver_contract(
                drill_contract("01_cache_line_alignment.rs"),
                "drill",
                true,
                DRILL01_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("02_target_feature_unsafe_boundary.rs"),
                "drill",
                false,
                DRILL02_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("03_slice_chunks_tail_handling.rs"),
                "drill",
                true,
                DRILL03_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("04_fnmut_bench_capture_move.rs"),
                "drill",
                true,
                DRILL04_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("05_repr_packed_unaligned_read.rs"),
                "drill",
                false,
                DRILL05_DRIVER,
            )
            .with_source_guard(ex_guard_kit::contract_backed_source_guard)
            .forbid_trait_compile_fail(
                "05_repr_packed_unaligned_read.rs",
                "WireFrameHeader",
                "Copy",
            )
            .forbid_trait_compile_fail(
                "05_repr_packed_unaligned_read.rs",
                "WireFrameHeader",
                "Clone",
            )
            .forbid_trait_compile_fail(
                "05_repr_packed_unaligned_read.rs",
                "PackedPayloadLen",
                "Copy",
            )
            .forbid_trait_compile_fail(
                "05_repr_packed_unaligned_read.rs",
                "PackedPayloadLen",
                "Clone",
            )
            .run();
    }
}
