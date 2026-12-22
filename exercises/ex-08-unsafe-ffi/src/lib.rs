//! # مختبر المستوى 8: تغليف `unsafe` وحدود FFI و Miri وإصدار Rust 2024
//!
//! الهدف: تطبيق جميع ركائز المستوى 8 بصفر تبعيات خارجية وبتوافق كامل مع **Miri**
//! وإصدار **Rust 2024** عبر الدروس `8.1` حتى `8.6`:
//! 1. **درسا 8.1 و 8.2 (`pointers`):** تقسيم شريحة بمؤشرات خام متباعدة (`split_at_mut_raw`)،
//!    التعديل الداخلي السليم عبر `UnsafeCell<u64>` (`SharedCounter`)، والكتابة/القراءة غير المحاذاة
//!    على هيكل `#[repr(packed)]` (`PackedHeader`, `write_packed_len`, `read_packed_len`)،
//!    ووسم المؤشّرات بـ **Strict Provenance** (`TaggedPtr`)، والهيكل ذاتي الإشارة المثبَّت (`PinnedSelfRef`).
//! 2. **درس 8.3 (`ffi`):** فحص حدود شريحة FFI (`safe_slice_from_ffi`)، وهيكل `#[repr(C)]`
//!    (`FfiInspectResult`) ودوال `extern "C"` تتحقق من `null` وتقرأ `CStr::from_ptr` وتلتقط
//!    الانهيار بـ `catch_unwind` (`ffi_inspect_cstr`, `ffi_guarded_div`)، وفك ترميز التعدادات بـ `TryFrom`
//!    (`FfiStatus`)، ومقبض الملكية المعتم `OpaqueHandle` (`NonNull` + `Drop` + NPO) دون أي استدعاء `libc`.
//! 3. **درس 8.4 (`memory`):** تهيئة مصفوفة بـ `MaybeUninit` (`init_array`)، والتهيئة العامة
//!    الآمنة ضد الانهيار مع تنظيف `Drop` الجزئي (`try_init_array_panic_safe`)، وغلاف الملكية
//!    الآمن `OwnedBox<T>` حول `NonNull<T>` و `PhantomData<T>`.
//! 4. **درس 8.5 (`observability`):** التحقق الآمن من الفيضان لشرائح FFI عبر `checked_add`
//!    (`checked_ffi_slice`) وتسجيل مهيكَل يحجب الأسرار (`AuditSpan::record_redacted`).
//! 5. **درس 8.6 (`edition2024`):** ميزات Rust 2024: `unsafe_op_in_unsafe_fn` (`swap_with_raw_ptrs`)،
//!    معاملا `&raw mut`/`&raw const` (`increment_via_raw_mut`)، تهيئة `LazyLock`/`OnceLock`
//!    (`default_runtime_tag`, `init_once_port`)، والالتقاط الدقيق `impl Iterator + use<'a, T>`
//!    (`take_first_n`).
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-08-unsafe-ffi
//! ```
//! وعند توفر Miri تحقّق من انعدام UB وانتهاكات الترادف والتسريب:
//! ```text
//! cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-08-unsafe-ffi
//! ```

pub mod edition2024;
pub mod ffi;
pub mod memory;
pub mod observability;
pub mod pointers;

pub use edition2024::{
    default_runtime_tag, increment_via_raw_mut, init_once_port, swap_with_raw_ptrs, take_first_n,
};
pub use ffi::{
    FFI_ERR_NULL, FFI_ERR_PANIC, FFI_OK, FfiError, FfiInspectResult, FfiStatus, OpaqueCContext,
    OpaqueHandle, ffi_guarded_div, ffi_inspect_cstr, safe_slice_from_ffi, sim_ctx_create,
    sim_ctx_destroy, sim_ctx_destroy_count,
};
pub use memory::{OwnedBox, init_array, try_init_array_panic_safe};
pub use observability::{AuditSpan, checked_ffi_slice};
pub use pointers::{
    PackedHeader, PinnedSelfRef, SharedCounter, TaggedPtr, read_packed_len, split_at_mut_raw,
    write_packed_len,
};
