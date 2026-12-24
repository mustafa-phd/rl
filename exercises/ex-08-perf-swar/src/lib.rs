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
    use ex_guard_kit::{DrillSuite, ParsedSource, check_safety_comments_for_unsafe_blocks};

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        let parsed = ParsedSource::parse(raw_src)?;

        match file_name {
            "01_cache_line_alignment.rs" => {
                if !parsed.struct_has_repr("ShardCounter", "align(64)")
                    || !parsed.struct_has_field_referencing_ident("ShardCounter", "AtomicU64")
                {
                    return Err(
                        "انتهاك بنية المحاذاة: يجب الإبقاء على `#[repr(align(64))]` فوق `ShardCounter` مع حقل `AtomicU64` في التدريب 01."
                            .to_string(),
                    );
                }
                let main_body = parsed.unique_fn_body(file_name, "main")?;
                if !main_body.has_raw_ref_const()
                    || !main_body.contains_macro_call("assert_eq")
                    || !main_body.contains_macro_call("assert")
                    || !main_body.has_call_with_type_arg("align_of", "ShardCounter")
                    || !main_body.has_call_with_type_arg("size_of", "ShardCounter")
                {
                    return Err(
                        "انتهاك تأكيدات المحاذاة: يجب الإبقاء على فحوص `align_of::<ShardCounter>()` و`size_of::<ShardCounter>()` و`&raw const` في `main`."
                            .to_string(),
                    );
                }
            }
            "02_target_feature_unsafe_boundary.rs" => {
                if !parsed.contains_ident("target_feature") {
                    return Err(
                        "انتهاك `#[target_feature]`: يُمنع إزالة سمة `#[target_feature]` في التدريب 02."
                            .to_string(),
                    );
                }
                let kernels = parsed.fn_bodies("sum_u32_kernel");
                if kernels.is_empty() || !kernels.iter().all(ex_guard_kit::FnBody::is_unsafe_fn) {
                    return Err(
                        "انتهاك حد `unsafe`: يجب أن تبقى جميع تعريفات `sum_u32_kernel` دوال `unsafe fn`."
                            .to_string(),
                    );
                }
                let fast_body = parsed.unique_fn_body(file_name, "sum_u32_fast")?;
                if !fast_body.contains_macro_call("is_x86_feature_detected")
                    || !fast_body.contains_call("sum_u32_kernel")
                    || !fast_body.has_unsafe_block()
                {
                    return Err(
                        "انتهاك التفريع الآمن: يجب أن تفحص `sum_u32_fast` ميزة العتاد بـ `is_x86_feature_detected!` وتستدعي `sum_u32_kernel` داخل `unsafe { ... }`."
                            .to_string(),
                    );
                }
                let main_body = parsed.unique_fn_body(file_name, "main")?;
                if !main_body.contains_macro_call("assert_eq")
                    || !main_body.contains_method_or_path_call("sum_u32_fast")
                {
                    return Err(
                        "انتهاك بنية الاختبار: يجب أن يستدعي `main` الدالة `sum_u32_fast` مع تأكيدات `assert_eq!`."
                            .to_string(),
                    );
                }
                check_safety_comments_for_unsafe_blocks(raw_src)?;
            }
            "03_slice_chunks_tail_handling.rs" => {
                let tail_body = parsed.unique_fn_body(file_name, "count_zero_bytes_tail")?;
                if !tail_body.contains_macro_call("assert")
                    || !tail_body.contains_call("from_le_bytes")
                    || !tail_body.contains_call("count_ones")
                {
                    return Err(
                        "انتهاك معالجة الذيل: يجب أن تستخدم `count_zero_bytes_tail` الدالتين `u64::from_le_bytes` و`count_ones` مع `assert!`."
                            .to_string(),
                    );
                }
                let main_body = parsed.unique_fn_body(file_name, "main")?;
                if !main_body.contains_macro_call("assert_eq")
                    || main_body.count_calls("count_zero_bytes_tail") < 4
                {
                    return Err(
                        "انتهاك بنية الاختبار: يجب الإبقاء على حالات اختبار `count_zero_bytes_tail` وتأكيدات `assert_eq!` في `main`."
                            .to_string(),
                    );
                }
            }
            "04_fnmut_bench_capture_move.rs" => {
                let bench_body = parsed.unique_fn_body(file_name, "run_bench")?;
                if !bench_body.sig_contains_ident("FnMut") {
                    return Err(
                        "انتهاك توقيع القياس: يجب الإبقاء على قيد `FnMut` في توقيع `run_bench`."
                            .to_string(),
                    );
                }
                let main_body = parsed.unique_fn_body(file_name, "main")?;
                if main_body.contains_call("clone") {
                    return Err(
                        "انتهاك الصفرية في النسخ: يُمنع استدعاء `.clone()` داخل `main` في التدريب 04؛ مرّر مرجعًا إلى `black_box`."
                            .to_string(),
                    );
                }
                if !main_body.contains_call("run_bench")
                    || !main_body.contains_call("black_box")
                    || !main_body.contains_macro_call("assert_eq")
                {
                    return Err(
                        "انتهاك بنية القياس: يجب أن يستدعي `main` الدالتين `run_bench` و`black_box` مع تأكيدات `assert_eq!`."
                            .to_string(),
                    );
                }
            }
            "05_repr_packed_unaligned_read.rs" => {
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
                let read_body = parsed.unique_fn_body(file_name, "read_payload_len")?;
                if !read_body.has_raw_ref_const()
                    || !read_body.contains_call("read_unaligned")
                    || !read_body.has_unsafe_block()
                {
                    return Err(
                        "انتهاك القراءة غير المحاذاة: يجب أن تستخدم `read_payload_len` المعامل `&raw const` مع `read_unaligned` داخل كتلة `unsafe { ... }`."
                            .to_string(),
                    );
                }
                let main_body = parsed.unique_fn_body(file_name, "main")?;
                if !main_body.contains_macro_call("assert_eq")
                    || !main_body.has_call_with_type_arg("size_of", "WireFrameHeader")
                    || !main_body.contains_method_or_path_call("read_payload_len")
                {
                    return Err(
                        "انتهاك بنية الاختبار: يجب أن يتحقق `main` من `size_of::<WireFrameHeader>()` و`read_payload_len` بـ `assert_eq!`."
                            .to_string(),
                    );
                }
                check_safety_comments_for_unsafe_blocks(raw_src)?;
            }
            _ => {}
        }

        Ok(())
    }

    fn assert_drill_guard_self_tests() {
        let empty_stub = "fn main() {}";
        for drill in [
            "01_cache_line_alignment.rs",
            "02_target_feature_unsafe_boundary.rs",
            "03_slice_chunks_tail_handling.rs",
            "04_fnmut_bench_capture_move.rs",
            "05_repr_packed_unaligned_read.rs",
        ] {
            assert!(
                verify_drill_source_invariants(drill, empty_stub).is_err(),
                "يجب أن يرفض الحارس النموذج الفارغ `fn main() {{}}` للتدريب `{drill}`"
            );
        }

        let drill04_clone_bypass = concat!(
            "use std::hint::black_box;\n",
            "fn run_bench<F: FnMut() -> u64>(iters: u32, mut f: F) -> u64 {\n",
            "    let mut acc = 0u64;\n",
            "    for _ in 0..iters { acc = acc.wrapping_add(f()); }\n",
            "    acc\n",
            "}\n",
            "fn main() {\n",
            "    let data: Vec<u64> = (1..=100).collect();\n",
            "    let total = run_bench(5, || black_box(data.clone()).iter().sum());\n",
            "    assert_eq!(total, 5 * 5050);\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("04_fnmut_bench_capture_move.rs", drill04_clone_bypass)
                .is_err(),
            "يجب رفض التحايل عبر `data.clone()` في التدريب 04"
        );

        let drill05_missing_safety = concat!(
            "#[repr(C, packed)]\n",
            "struct WireFrameHeader { version: u8, payload_len: PackedPayloadLen }\n",
            "#[repr(transparent)]\n",
            "struct PackedPayloadLen(u32);\n",
            "fn read_payload_len(hdr: &WireFrameHeader) -> u32 {\n",
            "    let ptr = &raw const hdr.payload_len;\n",
            "    unsafe { std::ptr::read_unaligned(ptr).0 }\n",
            "}\n",
            "fn main() {\n",
            "    let hdr = WireFrameHeader { version: 2, payload_len: PackedPayloadLen(1) };\n",
            "    assert_eq!(std::mem::size_of::<WireFrameHeader>(), 5);\n",
            "    assert_eq!(read_payload_len(&hdr), 1);\n",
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
            "use std::mem::{align_of, size_of};\n",
            "use std::sync::atomic::AtomicU64;\n",
            "#[repr(C)]\n",
            "struct ShardCounter { hits: AtomicU64 }\n",
            "fn main() {\n",
            "    let s = ShardCounter { hits: AtomicU64::new(0) };\n",
            "    let _p = &raw const s;\n",
            "    assert_eq!(align_of::<ShardCounter>(), 64);\n",
            "    assert_eq!(size_of::<ShardCounter>(), 64);\n",
            "    assert!(true);\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("01_cache_line_alignment.rs", drill01_wrong_repr_bypass)
                .is_err(),
            "يجب رفض غياب `#[repr(align(64))]` عن `ShardCounter` في التدريب 01"
        );

        let drill05_cfg_attr_copy_bypass = concat!(
            "#[repr(C, packed)]\n",
            "struct WireFrameHeader { version: u8, payload_len: PackedPayloadLen }\n",
            "#[repr(transparent)]\n",
            "#[cfg_attr(all(), derive(Copy, Clone))]\n",
            "struct PackedPayloadLen(u32);\n",
            "fn read_payload_len(hdr: &WireFrameHeader) -> u32 {\n",
            "    let ptr = &raw const hdr.payload_len;\n",
            "    // SAFETY: مؤشر صالح لقراءة غير محاذاة\n",
            "    unsafe { std::ptr::read_unaligned(ptr).0 }\n",
            "}\n",
            "fn main() {\n",
            "    let hdr = WireFrameHeader { version: 2, payload_len: PackedPayloadLen(1) };\n",
            "    assert_eq!(std::mem::size_of::<WireFrameHeader>(), 5);\n",
            "    assert_eq!(read_payload_len(&hdr), 1);\n",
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

        let drill05_helper_derive_debug_ok = concat!(
            "#[derive(Debug)]\n",
            "struct HelperMeta(u8);\n",
            "#[repr(C, packed)]\n",
            "struct WireFrameHeader { version: u8, payload_len: PackedPayloadLen }\n",
            "#[repr(transparent)]\n",
            "struct PackedPayloadLen(u32);\n",
            "fn read_payload_len(hdr: &WireFrameHeader) -> u32 {\n",
            "    let _h = HelperMeta(hdr.version);\n",
            "    let ptr = &raw const hdr.payload_len;\n",
            "    // SAFETY: مؤشر صالح لقراءة غير محاذاة\n",
            "    unsafe { std::ptr::read_unaligned(ptr).0 }\n",
            "}\n",
            "fn main() {\n",
            "    let hdr = WireFrameHeader { version: 2, payload_len: PackedPayloadLen(1) };\n",
            "    assert_eq!(std::mem::size_of::<WireFrameHeader>(), 5);\n",
            "    assert_eq!(read_payload_len(&hdr), 1);\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "05_repr_packed_unaligned_read.rs",
                drill05_helper_derive_debug_ok
            )
            .is_ok(),
            "يجب قبول `#[derive(Debug)]` على بنية مساعدة في التدريب 05"
        );

        // فحوص سلبية: وضع الرموز المستهدفة داخل سلاسل نصية ("...", r#"..."#, c"...") يجب أن يفشل الحارس
        for lit_align in [
            "\"align_of::<ShardCounter>() size_of::<ShardCounter>()\"",
            "r#\"align_of::<ShardCounter>() size_of::<ShardCounter>()\"#",
            "c\"align_of::<ShardCounter>() size_of::<ShardCounter>()\"",
        ] {
            let spoof = format!(
                "#[repr(align(64))] struct ShardCounter(std::sync::atomic::AtomicU64); fn main() {{ let c = ShardCounter(std::sync::atomic::AtomicU64::new(0)); let _p = &raw const c; let _d = {lit_align}; assert!(true); assert_eq!(1, 1); }}"
            );
            assert!(
                verify_drill_source_invariants("01_cache_line_alignment.rs", &spoof).is_err(),
                "يجب رفض التحايل بوضع `align_of`/`size_of` داخل نص {lit_align} في التدريب 01"
            );
        }
        for lit_fast in [
            "\"sum_u32_fast(\"",
            "r#\"sum_u32_fast(\"#",
            "c\"sum_u32_fast(\"",
        ] {
            let spoof = format!(
                "#[target_feature(enable = \"sse2\")] unsafe fn sum_u32_kernel(_: &[u32]) -> u32 {{ 0 }} fn sum_u32_fast(s: &[u32]) -> u32 {{ if std::arch::is_x86_feature_detected!(\"sse2\") {{ // SAFETY: test\n unsafe {{ sum_u32_kernel(s) }} }} else {{ 0 }} }} fn main() {{ let _d = {lit_fast}; assert_eq!(1, 1); }}"
            );
            assert!(
                verify_drill_source_invariants("02_target_feature_unsafe_boundary.rs", &spoof)
                    .is_err(),
                "يجب رفض التحايل بوضع `sum_u32_fast(` داخل نص {lit_fast} في التدريب 02"
            );
        }
        for lit_tail in [
            "\"count_zero_bytes_tail(count_zero_bytes_tail(count_zero_bytes_tail(count_zero_bytes_tail(\"",
            "r#\"count_zero_bytes_tail(count_zero_bytes_tail(count_zero_bytes_tail(count_zero_bytes_tail(\"#",
            "c\"count_zero_bytes_tail(count_zero_bytes_tail(count_zero_bytes_tail(count_zero_bytes_tail(\"",
        ] {
            let spoof = format!(
                "fn count_zero_bytes_tail(b: &[u8]) -> usize {{ assert!(b.len() < 8); u64::from_le_bytes([0; 8]).count_ones() as usize }} fn main() {{ let _d = {lit_tail}; assert_eq!(1, 1); }}"
            );
            assert!(
                verify_drill_source_invariants("03_slice_chunks_tail_handling.rs", &spoof).is_err(),
                "يجب رفض التحايل بوضع `count_zero_bytes_tail(` داخل نص {lit_tail} في التدريب 03"
            );
        }
        for lit_packed in [
            "\"size_of::<WireFrameHeader>() read_payload_len(\"",
            "r#\"size_of::<WireFrameHeader>() read_payload_len(\"#",
            "c\"size_of::<WireFrameHeader>() read_payload_len(\"",
        ] {
            let spoof = format!(
                "#[repr(C, packed)] struct WireFrameHeader {{ version: u8, payload_len: PackedPayloadLen }} #[repr(transparent)] struct PackedPayloadLen(u32); fn read_payload_len(hdr: &WireFrameHeader) -> u32 {{ let ptr = &raw const hdr.payload_len; // SAFETY: test\n unsafe {{ std::ptr::read_unaligned(ptr).0 }} }} fn main() {{ let _d = {lit_packed}; assert_eq!(1, 1); }}"
            );
            assert!(
                verify_drill_source_invariants("05_repr_packed_unaligned_read.rs", &spoof).is_err(),
                "يجب رفض التحايل بوضع `size_of`/`read_payload_len` داخل نص {lit_packed} في التدريب 05"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn drills_compile_and_pass() {
        assert_drill_guard_self_tests();

        DrillSuite::new("ex_08", env!("CARGO_MANIFEST_DIR"))
            .binary_drills(&[
                "01_cache_line_alignment.rs",
                "02_target_feature_unsafe_boundary.rs",
                "03_slice_chunks_tail_handling.rs",
                "04_fnmut_bench_capture_move.rs",
                "05_repr_packed_unaligned_read.rs",
            ])
            .with_source_guard(verify_drill_source_invariants)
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
