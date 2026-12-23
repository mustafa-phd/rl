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
    #[test]
    #[cfg_attr(miri, ignore)]
    fn drills_compile_and_pass() {
        use std::fs;
        use std::path::Path;
        use std::process::Command;

        let drills_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("drills");
        let expected_drills = [
            "01_cache_line_alignment.rs",
            "02_target_feature_unsafe_boundary.rs",
            "03_slice_chunks_tail_handling.rs",
            "04_fnmut_bench_capture_move.rs",
            "05_repr_packed_unaligned_read.rs",
        ];

        let out_dir = std::env::temp_dir().join(format!(
            "ex_08_drills_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&out_dir).expect("إنشاء مجلد مؤقت لترجمة التدريبات");

        let mut failures = Vec::new();
        for file_name in expected_drills {
            let src_path = drills_dir.join(file_name);
            let bin_name = file_name.trim_end_matches(".rs");
            let bin_path = out_dir.join(bin_name);

            let compile = Command::new("rustc")
                .args(["--edition", "2024", "-D", "warnings"])
                .arg(&src_path)
                .arg("-o")
                .arg(&bin_path)
                .output()
                .expect("فشل تشغيل rustc لترجمة ملف التدريب");

            if !compile.status.success() {
                let stderr = String::from_utf8_lossy(&compile.stderr);
                failures.push(format!("[{file_name}] فشل الترجمة:\n{stderr}"));
                continue;
            }

            let run = Command::new(&bin_path)
                .output()
                .expect("فشل تشغيل الملف الثنائي للتدريب");
            if !run.status.success() {
                let stderr = String::from_utf8_lossy(&run.stderr);
                failures.push(format!("[{file_name}] فشل التشغيل:\n{stderr}"));
            }
        }

        let _ = fs::remove_dir_all(&out_dir);

        assert!(
            failures.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            failures.join("\n---\n")
        );
    }
}
