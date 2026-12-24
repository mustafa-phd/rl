//! تدريب 05 — حدود السلامة (`Safety Boundary`) وحماية `OpaqueHandle` بحقل خاص (`E0451`).
//!
//! المهمة: يمنع الحقل الخاص داخل `ffi_boundary::OpaqueHandle` أي كود خارجي من تصنيع
//! مقبض غير مفحوص مباشرةً؛ أصلح `create_checked_handle` لاستخدام الباني العام المفحوص والاحتفاظ بـ RAII.
#![crate_type = "lib"]

pub mod ffi_boundary {
    use std::marker::{PhantomData, PhantomPinned};
    use std::ptr::NonNull;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[repr(C)]
    pub struct RawCtx {
        _data: [u8; 0],
        _marker: PhantomData<(*mut u8, PhantomPinned)>,
    }

    static DROPS: AtomicUsize = AtomicUsize::new(0);

    pub fn create_raw() -> *mut RawCtx {
        Box::into_raw(Box::new(0u64)).cast::<RawCtx>()
    }

    pub fn drop_count() -> usize {
        DROPS.load(Ordering::Relaxed)
    }

    #[repr(transparent)]
    pub struct OpaqueHandle {
        ptr: NonNull<RawCtx>,
    }

    impl OpaqueHandle {
        /// # Safety
        /// إذا لم يكن `raw` صفريًا، يجب أن يكون مقبضًا مملوكًا وحصريًا من `create_raw`.
        pub unsafe fn from_raw(raw: *mut RawCtx) -> Option<Self> {
            NonNull::new(raw).map(|ptr| Self { ptr })
        }

        pub const fn as_raw(&self) -> *mut RawCtx {
            self.ptr.as_ptr()
        }
    }

    impl Drop for OpaqueHandle {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
            // SAFETY: `self.ptr` أُنشئ عبر `create_raw` ويُحرّر هنا مرة واحدة فقط.
            unsafe {
                drop(Box::from_raw(self.ptr.as_ptr().cast::<u64>()));
            }
        }
    }
}

pub fn create_checked_handle() -> (*mut ffi_boundary::RawCtx, ffi_boundary::OpaqueHandle) {
    let raw = ffi_boundary::create_raw();
    let handle = ffi_boundary::OpaqueHandle {
        ptr: std::ptr::NonNull::new(raw).unwrap(),
    };
    (raw, handle)
}
