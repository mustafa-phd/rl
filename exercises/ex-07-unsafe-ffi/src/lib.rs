//! # مختبر المستوى 7: تغليف `unsafe` وحدود FFI و Miri وإصدار Rust 2024
//!
//! الهدف: تطبيق جميع ركائز المستوى 7 بصفر تبعيات خارجية وبتوافق كامل مع **Miri**
//! وإصدار **Rust 2024** عبر الدروس `7.1` حتى `7.6`:
//! 1. **درسا 7.1 و 7.2 (`pointers`):** تقسيم شريحة بمؤشرات خام متباعدة (`split_at_mut_raw`)،
//!    التعديل الداخلي السليم عبر `UnsafeCell<u64>` (`SharedCounter`)، والكتابة/القراءة غير المحاذاة
//!    على هيكل `#[repr(C, packed)]` (`PackedHeader`, `write_packed_len`, `read_packed_len`)،
//!    ووسم المؤشّرات بـ **Strict Provenance** (`TaggedPtr`)، والهيكل ذاتي الإشارة المثبَّت (`PinnedSelfRef`).
//! 2. **درس 7.3 (`ffi`):** فحص حدود شريحة FFI (`safe_slice_from_ffi`)، وهيكل `#[repr(C)]`
//!    (`FfiInspectResult`) ودوال `extern "C"` تتحقق من `null` وتقرأ `CStr::from_ptr` وتلتقط
//!    الانهيار بـ `catch_unwind` (`ffi_inspect_cstr`, `ffi_guarded_div`)، وفك ترميز التعدادات بـ `TryFrom`
//!    (`FfiStatus`)، ومقبض الملكية المعتم `OpaqueHandle` (`NonNull` + `Drop` + NPO).
//! 3. **درس 7.4 (`memory`):** تهيئة مصفوفة بـ `MaybeUninit` (`init_array`)، والتهيئة العامة
//!    الآمنة ضد الانهيار مع تنظيف `Drop` الجزئي (`try_init_array_panic_safe`)، وغلاف الملكية
//!    الآمن `OwnedBox<T>` حول `NonNull<T>` و `PhantomData<T>`.
//! 4. **درس 7.5 (`observability`):** التحقق الآمن من الفيضان لشرائح FFI (`checked_ffi_slice`)
//!    وتسجيل مهيكَل يحجب الأسرار (`AuditSpan::record_redacted`).
//! 5. **درس 7.6 (`edition2024`):** قواعد `unsafe` و FFI في Rust 2024:
//!    `unsafe_op_in_unsafe_fn` (`swap_with_raw_ptrs`)، معاملا `&raw mut`/`&raw const`
//!    (`increment_via_raw_mut`)، قاعدة `static_mut_refs` (`bump_static_mut_counter`)،
//!    و `#[unsafe(no_mangle)]` مع `unsafe extern "C"` و `safe fn`.
//! 6. **تدريبات تشخيص المترجم (`drills/`):** 5 ملفات مستقلة تفشل عمدًا على أخطاء `unsafe`/FFI/Pin/Variance،
//!    يُتحقّق منها عبر الاختبار `drills_compile_and_pass`.
//! 7. **مشروع المرحلة (`milestone`):** بوابة إطارات FFI محصّنة (`src/milestone.rs`).
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi
//! ```
//! وعند توفر Miri تحقّق من انعدام UB وانتهاكات الترادف والتسريب:
//! ```text
//! cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi
//! ```

pub mod edition2024;
pub mod ffi;
pub mod memory;
pub mod milestone;
pub mod observability;
pub mod pointers;
#[cfg(test)]
pub(crate) mod test_guards;

pub use edition2024::{
    PackedCounter, PackedU64, bump_static_mut_counter, double_via_safe_extern_c,
    increment_via_raw_mut, rl_ed2024_double_wrapping, swap_with_raw_ptrs,
};
pub use ffi::{
    FFI_ERR_NULL, FFI_ERR_PANIC, FFI_OK, FfiError, FfiInspectResult, FfiStatus, OpaqueCContext,
    OpaqueHandle, ffi_guarded_div, ffi_inspect_cstr, safe_slice_from_ffi, sim_ctx_create,
    sim_ctx_destroy, sim_ctx_destroy_count,
};
pub use memory::{OwnedBox, init_array, try_init_array_panic_safe};
pub use milestone::{
    ChannelHandle, GATEWAY_ERR_LEN, GATEWAY_ERR_NULL, GATEWAY_ERR_PANIC, GATEWAY_OK, RawChannel,
    TaggedMeta, build_frame_batch, channel_close, channel_close_count, channel_open,
    rl_l7_milestone_gateway_decode,
};
pub use observability::{AuditSpan, checked_ffi_slice};
pub use pointers::{
    PackedHeader, PinnedSelfRef, SharedCounter, TaggedPtr, read_packed_len, split_at_mut_raw,
    write_packed_len,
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
            "01_unsafe_op_in_unsafe_fn.rs",
            "02_rust2024_extern_and_no_mangle.rs",
            "03_pin_unpin_bound.rs",
            "04_phantom_variance_lifetime.rs",
            "05_sealed_opaque_handle.rs",
        ];

        let out_dir = std::env::temp_dir().join(format!(
            "ex_07_drills_{}_{}",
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
