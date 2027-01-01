//! أمثلة واختبارات عملية للمستوى 7: البرمجة منخفضة المستوى (`unsafe`) والتحقق بـ **Miri**.
//!
//! يغطّي هذا الصندوق الأنماط الأساسية في دروس المستوى 7 مع التحقق الصارم من خلوّها من السلوك
//! غير المعرّف (UB) وتسريب الذاكرة تحت `cargo +nightly miri test`:
//! - تهيئة المصفوفات عبر [`MaybeUninit`](std::mem::MaybeUninit) مع حماية السقوط عند التوقّف الطارئ (`panic`).
//! - التخصيص اليدوي بـ `Layout` و `ptr::write` و `ptr::drop_in_place` عبر [`RawBox`].
//! - قواعد الترادف (`Stacked/Tree Borrows`) والتعديل الداخلي بـ [`UnsafeCell`](std::cell::UnsafeCell)
//!   عبر [`MiniCell`] وتقسيم الشرائح بالمؤشرات الخام عبر [`split_at_mut_raw`]، ووسم المؤشرات بـ
//!   **Strict Provenance** عبر [`TaggedPtr`] والمراجع الموسومة المقيدة بالعمر عبر [`TaggedRef`].
//! - التحقق الآمن من حدود شرائح FFI ضد فيضان الأعداد وقاعدة `(NULL, 0)` عبر [`checked_ffi_slice`]
//!   و [`is_valid_ffi_slice_len`] و [`with_ffi_bytes`].
//! - واجهة C ABI متوافقة مع **Miri** (`#[repr(C)]`، `extern "C"`، [`CStr`](std::ffi::CStr)،
//!   فك ترميز التعدادات بـ `TryFrom` و`bool` عبر [`FfiStatus`] و [`ffi_bool_from_u8`]،
//!   المقابض المعتمة و`#[repr(transparent)]` عبر [`OpaqueCContext`] و [`OpaqueHandle`]،
//!   ردود النداء القابلة للفراغ `Option<extern "C-unwind" fn(...)>` عبر [`ffi_invoke_callback`]،
//!   رفض المؤشرات الصفرية، الحساب المفحوص بمؤشر مخرج، واحتواء `panic!` عبر `catch_unwind`)
//!   عبر [`PacketStat`] و [`ffi_inspect_cstr`] و [`ffi_add_checked`] و [`ffi_guarded_div`].
//! - الهياكل ذاتية الإشارة المثبّتة داخل `Pin<Rc<Self>>` عبر [`PinnedSelfRef`].
//!
//! > ملاحظة: دوال Rust المصدَّرة بـ `extern "C"` في هذا الصندوق تعمل بالكامل تحت **Miri** لأنها
//! > لا تستدعي دوال C أجنبية. أما `#[global_allocator]` واستدعاءات `libc` الخارجية فتبقى معزولة
//! > في المثالين `examples/counting_allocator.rs` و `examples/c_ffi_boundary.rs`.

#![deny(unsafe_op_in_unsafe_fn)]

mod c_bridge;
mod cell;
mod ffi;
mod pinned;
mod raw_box;
mod tagged_ptr;
mod uninit;

pub use c_bridge::{
    CFrameHeader, RustFrameHeader, c_frame_header_checksum, c_frame_header_offset_flags,
    c_frame_header_offset_length, c_frame_header_size, c_sum_bytes, frame_header_checksum_via_c,
    sum_bytes_via_c,
};
pub use cell::{MiniCell, split_at_mut_raw};
pub use ffi::{
    FFI_ERR_NULL, FFI_ERR_OVERFLOW, FFI_ERR_PANIC, FFI_ERR_UNALIGNED, FFI_OK, FfiCallback,
    FfiSliceError, FfiStatus, OpaqueCContext, OpaqueHandle, PacketStat, checked_ffi_slice,
    checked_ffi_slice_mut, ffi_add_checked, ffi_bool_from_u8, ffi_ctx_create, ffi_ctx_destroy,
    ffi_ctx_destroy_count, ffi_guarded_div, ffi_inspect_cstr, ffi_invoke_callback,
    is_valid_ffi_slice_len, with_ffi_bytes,
};
pub use pinned::PinnedSelfRef;
pub use raw_box::RawBox;
pub use tagged_ptr::{TaggedPtr, TaggedPtrError, TaggedRef};
pub use uninit::init_array_with;
