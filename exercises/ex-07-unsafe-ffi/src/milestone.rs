//! مشروع المرحلة للمستوى 7 (Standalone Milestone — غير محلول):
//! بوابة إطارات FFI محصّنة (`FfiFrameGateway`) تجمع ركائز المستوى 7 في غلاف واحد
//! متوافق مع **Rust 2024** و **Miri** (`Stacked/Tree Borrows` + `Strict Provenance`):
//!
//! 1. مقبض قناة معتم [`ChannelHandle`] (`#[repr(transparent)]` + `NonNull` + NPO + RAII `Drop` + `into_raw`).
//! 2. مؤشر بيانات وصفية موسوم [`TaggedMeta<T>`] يحافظ على **Strict Provenance**.
//! 3. بناء دفعة إطارات بـ `MaybeUninit<T>` آمن ضد `panic!` ([`build_frame_batch`]).
//! 4. حدّ C ABI محصّن ضد `NULL` والفيضان وعبور `panic!` ([`rl_l7_milestone_gateway_decode`]).

use std::ffi::c_int;
use std::marker::{PhantomData, PhantomPinned};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};

/// رمز نجاح بوابة FFI.
pub const GATEWAY_OK: c_int = 0;
/// رمز خطأ عند تمرير مؤشر صفري غير صالح.
pub const GATEWAY_ERR_NULL: c_int = -1;
/// رمز خطأ عند تجاوز الطول للحد القانوني (`isize::MAX`).
pub const GATEWAY_ERR_LEN: c_int = -2;
/// رمز خطأ عند التقاط `panic!` عبر حدّ `extern "C"`.
pub const GATEWAY_ERR_PANIC: c_int = -3;

/// نوع قناة C معتم (`Opaque Type`): حجمه `0` بايت، و `!Send` و `!Sync` و `!Unpin`.
#[repr(C)]
pub struct RawChannel {
    _data: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

static CHANNEL_CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);

/// محاكاة آمنة تحت Miri لفتح قناة C معتمة مملوكة.
pub extern "C" fn channel_open() -> *mut RawChannel {
    Box::into_raw(Box::new(0x55AA_u64)).cast::<RawChannel>()
}

/// محاكاة آمنة تحت Miri لإغلاق قناة C أُنشئت عبر [`channel_open`].
///
/// # Safety
/// إذا لم يكن `raw` صفريًا، يجب أن يكون مؤشرًا مملوكًا وحصريًا أُنشئ عبر [`channel_open`]
/// ولم يُحرَّر من قبل.
pub unsafe extern "C" fn channel_close(raw: *mut RawChannel) {
    if !raw.is_null() {
        CHANNEL_CLOSE_CALLS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `raw` أُنشئ عبر `Box::into_raw(Box::new(0x55AA_u64))` في `channel_open`.
        unsafe {
            drop(Box::from_raw(raw.cast::<u64>()));
        }
    }
}

/// إرجاع العدد التراكمي لمرات الإغلاق عبر [`channel_close`].
pub fn channel_close_count() -> usize {
    CHANNEL_CLOSE_CALLS.load(Ordering::Relaxed)
}

/// غلاف ملكية صفري التكلفة (**RAII** + **NPO**، `#[repr(transparent)]`) لقناة C معتمة.
///
/// محاولة بناء الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_07_unsafe_ffi::milestone::{ChannelHandle, RawChannel};
/// use std::ptr::NonNull;
///
/// fn forge() -> ChannelHandle {
///     ChannelHandle { 0: NonNull::<RawChannel>::dangling() }
/// }
/// ```
#[repr(transparent)]
#[derive(Debug)]
pub struct ChannelHandle(NonNull<RawChannel>);

impl ChannelHandle {
    /// تبنّي ملكية مؤشر قناة خام من [`channel_open`]، أو إعادة `None` عند `null`.
    ///
    /// # Safety
    /// إذا لم يكن `raw` صفريًا، يجب أن يكون مقبضًا مملوكًا وحصريًا من [`channel_open`].
    #[expect(unused_variables, reason = "غير مستخدم حتى إكمال مشروع المرحلة")]
    pub unsafe fn from_raw(raw: *mut RawChannel) -> Option<Self> {
        todo!("تبنَّ ملكية القناة المعتمة أو أعد None")
    }

    /// استعارة المؤشر الخام دون التخلي عن الملكية.
    pub const fn as_raw(&self) -> *mut RawChannel {
        panic!("غير مُنفَّذ بعد")
    }

    /// التخلّي عن الملكية وإرجاع المؤشر الخام دون تشغيل [`Drop`].
    pub fn into_raw(self) -> *mut RawChannel {
        todo!("انقل ملكية القناة للخارج دون تشغيل Drop")
    }
}

impl Drop for ChannelHandle {
    fn drop(&mut self) {
        // مكسور عمدًا في مشروع المرحلة: لا يُغلق القناة بعد.
    }
}

/// مؤشر بيانات وصفية موسوم يلتزم بقواعد **Strict Provenance** (بدون `usize -> *const T`).
///
/// - يتطلب `align_of::<T>() >= 4` (قناع لا يقل عن `0b11`)؛ وإلا تطلق [`Self::from_ref`]
///   ذعرًا برسالة تحتوي `"محاذاة البوابة غير كافية"`.
/// - يطلق ذعرًا برسالة تحتوي `"وسم البوابة خارج النطاق"` إذا تجاوز `tag` القناع المتاح.
#[derive(Debug)]
pub struct TaggedMeta<T> {
    #[expect(dead_code, reason = "غير مستخدم حتى إكمال مشروع المرحلة")]
    ptr: NonNull<T>,
}

impl<T> Copy for TaggedMeta<T> {}

impl<T> Clone for TaggedMeta<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> TaggedMeta<T> {
    /// القناع البتّي المتاح لبتّات الوسم في البتّات الدنيا لمؤشّر `T`.
    pub const fn tag_mask() -> usize {
        panic!("غير مُنفَّذ بعد")
    }

    /// بناء مؤشر موسوم من مرجع مشترك `&T` محاذٍ (بمحاذاة `>= 4`) ووسم صالح.
    #[expect(unused_variables, reason = "غير مستخدم حتى إكمال مشروع المرحلة")]
    pub fn from_ref(target: &T, tag: usize) -> Self {
        todo!("ابنِ المؤشر الموسوم مع حفظ Provenance وفحص المحاذاة والوسم")
    }

    /// استخراج بتّات الوسم دون كشف Provenance.
    pub fn tag(self) -> usize {
        todo!("استخرج بتّات الوسم")
    }

    /// تحديث الوسم مع الحفاظ التام على Provenance.
    #[expect(unused_variables, reason = "غير مستخدم حتى إكمال مشروع المرحلة")]
    pub fn with_tag(self, new_tag: usize) -> Self {
        todo!("حدّث بتّات الوسم مع الحفاظ على Provenance")
    }

    /// استعادة المؤشر الخام غير الموسوم مع الحفاظ على Provenance.
    pub fn untagged_ptr(self) -> *const T {
        todo!("أعد المؤشر الخام بعد مسح بتّات الوسم")
    }

    /// فك الإشارة إلى البيانات الوصفية بعد مسح بتّات الوسم.
    ///
    /// # Safety
    /// يجب أن تبقى القيمة المستهدفة حيّة ومهيّأة وغير متداخلة مع `&mut T` طوال `'a`.
    pub unsafe fn as_ref<'a>(self) -> &'a T {
        todo!("أعد المرجع المشترك بعد مسح بتّات الوسم داخل unsafe")
    }
}

/// بناء دفعة إطارات ثابتة الطول `[T; N]` بـ `MaybeUninit<T>` بأمان كامل ضد `panic!`.
///
/// إذا أطلق `init(k)` ذعرًا، يجب إسقاط العناصر المهيّأة `0..k` فقط دون تسريب ودون
/// إسقاط أي خانة غير مهيّأة `k..N`.
#[expect(
    unused_variables,
    unused_mut,
    reason = "غير مستخدم حتى إكمال مشروع المرحلة"
)]
pub fn build_frame_batch<T, const N: usize>(mut init: impl FnMut(usize) -> T) -> [T; N] {
    todo!("هيّئ الدفعة بـ MaybeUninit مع حارس Drop للبادئة المهيّأة")
}

#[cfg(test)]
thread_local! {
    static INJECT_GATEWAY_DECODE_PANIC: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// حساب مجموع تحقق FNV-1a للبايتات (تُستدعى داخل `catch_unwind` في
/// `rl_l7_milestone_gateway_decode` وتدعم حقن `panic!` اختباريًا).
#[allow(dead_code)]
fn gateway_compute_checksum(bytes: &[u8]) -> u32 {
    #[cfg(test)]
    if INJECT_GATEWAY_DECODE_PANIC.with(std::cell::Cell::get) {
        panic!("ذعر محقون اختباريًا داخل بوابة FFI");
    }
    let mut h: u32 = 0x811C_9DC5;
    for &b in bytes {
        h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    h
}

/// دالة C ABI لحساب مجموع تحقق حتمي لإطار بايتات قادم عبر FFI:
///
/// العقد المطلوب:
/// - إذا كان `out_checksum` صفريًا، أعد `GATEWAY_ERR_NULL` فورًا.
/// - إذا كان `len == 0` (حتى مع `ptr == null`)، اكتب القيمة الابتدائية `0x811C_9DC5u32`
///   في `out_checksum` وأعد `GATEWAY_OK`.
/// - إذا كان `ptr == null` مع `len > 0`، أعد `GATEWAY_ERR_NULL` دون تعديل `out_checksum`.
/// - إذا كان `len > isize::MAX as usize`، أعد `GATEWAY_ERR_LEN` دون تعديل `out_checksum`.
/// - خلاف ذلك، احسب مجموع التحقق داخل `catch_unwind` باستدعاء `gateway_compute_checksum`
///   (الذي يبدأ بـ `0x811C_9DC5u32` ويطبّق `(h ^ u32::from(b)).wrapping_mul(0x0100_0193)` لكل بايت
///   ويدعم حقن `panic!` اختباريًا للتحقق من مسار العزل)، ثم اكتب النتيجة عبر
///   `out_checksum.write(h)` وأعد `GATEWAY_OK` (أو `GATEWAY_ERR_PANIC` عند الذعر دون تعديل `out_checksum`).
///
/// # Safety
/// - إذا لم يكن `out_checksum` صفريًا، يجب أن يكون محاذًى وصالحًا للكتابة لـ `u32`.
/// - إذا كان `len > 0` ولم يكن `ptr` صفريًا، يجب أن يشير `ptr` إلى `len` بايت مهيّأ وصالح للقراءة
///   طوال الاستدعاء.
#[unsafe(no_mangle)]
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال مشروع المرحلة")]
pub unsafe extern "C" fn rl_l7_milestone_gateway_decode(
    ptr: *const u8,
    len: usize,
    out_checksum: *mut u32,
) -> c_int {
    // قيمة حارسة مكسورة عمدًا لتفادي SIGABRT الناتج عن panic داخل extern "C".
    -99
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Mutex, MutexGuard, PoisonError};

    static CHANNEL_CLOSE_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock_channel_close_counter() -> MutexGuard<'static, ()> {
        CHANNEL_CLOSE_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    #[repr(align(8))]
    struct FrameMeta {
        stream_id: u32,
        flags: u32,
    }

    struct DropSlot<'a>(&'a Cell<usize>, usize);
    impl Drop for DropSlot<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    fn expected_fnv1a(bytes: &[u8]) -> u32 {
        let mut h: u32 = 0x811C_9DC5;
        for &b in bytes {
            h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
        }
        h
    }

    #[test]
    fn milestone_channel_handle_npo_and_raii_drop() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
            .expect("milestone.rs must parse cleanly");
        ast.assert_newtype_private("src/milestone.rs", "ChannelHandle")
            .expect("حارس خصوصية الحقل الداخلي في ChannelHandle");

        assert_eq!(std::mem::size_of::<RawChannel>(), 0);
        assert_eq!(
            std::mem::size_of::<Option<ChannelHandle>>(),
            std::mem::size_of::<*mut RawChannel>()
        );

        let _guard = lock_channel_close_counter();
        let before = channel_close_count();
        // SAFETY: `null_mut()` يعيد `None` دون استدعاء `channel_close`.
        assert!(unsafe { ChannelHandle::from_raw(std::ptr::null_mut()) }.is_none());
        assert_eq!(channel_close_count(), before);

        let raw = channel_open();
        // SAFETY: `raw` قناة مملوكة من `channel_open`.
        let handle = unsafe { ChannelHandle::from_raw(raw) }.expect("قناة صالحة");
        assert_eq!(handle.as_raw(), raw);
        drop(handle);
        assert_eq!(channel_close_count(), before + 1);

        let raw2 = channel_open();
        // SAFETY: `raw2` قناة مملوكة من `channel_open`.
        let handle2 = unsafe { ChannelHandle::from_raw(raw2) }.expect("قناة صالحة");
        let leaked = handle2.into_raw();
        assert_eq!(leaked, raw2);
        assert_eq!(channel_close_count(), before + 1);
        // SAFETY: نحرّر المؤشر يدويًا بعد `into_raw` لمنع التسريب تحت Miri.
        unsafe { channel_close(leaked) };
        assert_eq!(channel_close_count(), before + 2);
    }

    #[test]
    fn milestone_tagged_meta_strict_provenance_roundtrip() {
        assert_eq!(TaggedMeta::<FrameMeta>::tag_mask(), 0b111);
        let meta = FrameMeta {
            stream_id: 7,
            flags: 0xAA,
        };
        let tagged = TaggedMeta::from_ref(&meta, 0b011);
        assert_eq!(tagged.tag(), 0b011);
        // SAFETY: `meta` حيّ بلا تداخل `&mut`.
        let r = unsafe { tagged.as_ref() };
        assert_eq!((r.stream_id, r.flags), (7, 0xAA));

        let updated = tagged.with_tag(0b110);
        assert_eq!(updated.tag(), 0b110);
        assert_eq!(updated.untagged_ptr(), std::ptr::from_ref(&meta));
        // SAFETY: `meta` حيّ والمؤشر حافظ على Provenance الأصلي.
        assert_eq!(unsafe { updated.as_ref() }.stream_id, 7);

        // فحص ثوابت المصدر: إلزام Strict Provenance ومنع تحويلات `as usize`/`as *const`/`as *mut` داخل `TaggedMeta`
        let parsed = ex_guard_kit::ParsedSource::parse_or_panic(include_str!("milestone.rs"));
        parsed.assert_strict_provenance("TaggedMeta");
    }

    #[test]
    #[should_panic(expected = "محاذاة البوابة غير كافية")]
    fn milestone_tagged_meta_rejects_align_one_u8() {
        let byte: u8 = 0xAB;
        let _ = TaggedMeta::from_ref(&byte, 0);
    }

    #[test]
    #[should_panic(expected = "محاذاة البوابة غير كافية")]
    fn milestone_tagged_meta_rejects_align_two_u16() {
        let half: u16 = 0x1234;
        let _ = TaggedMeta::from_ref(&half, 0);
    }

    #[test]
    #[should_panic(expected = "وسم البوابة خارج النطاق")]
    fn milestone_tagged_meta_from_ref_rejects_out_of_range_tag() {
        let meta = FrameMeta {
            stream_id: 7,
            flags: 0xAA,
        };
        let _ = TaggedMeta::from_ref(&meta, 0b1000);
    }

    #[test]
    #[should_panic(expected = "وسم البوابة خارج النطاق")]
    fn milestone_tagged_meta_with_tag_rejects_out_of_range_tag() {
        let meta = FrameMeta {
            stream_id: 7,
            flags: 0xAA,
        };
        let tagged = TaggedMeta::from_ref(&meta, 0b001);
        let _ = tagged.with_tag(0b1000);
    }

    #[test]
    fn milestone_build_frame_batch_panic_safe_drops_prefix_only() {
        let drops = Cell::new(0usize);
        {
            let batch: [DropSlot<'_>; 3] = build_frame_batch(|i| DropSlot(&drops, i + 10));
            assert_eq!(
                batch.iter().map(|s| s.1).collect::<Vec<_>>(),
                vec![10, 11, 12]
            );
            assert_eq!(drops.get(), 0);
        }
        assert_eq!(drops.get(), 3);

        let partial_drops = Cell::new(0usize);
        let res = catch_unwind(AssertUnwindSafe(|| {
            let _batch: [DropSlot<'_>; 5] = build_frame_batch(|i| {
                assert!(i != 3, "فشل متعمد عند الإطار 3");
                DropSlot(&partial_drops, i)
            });
        }));
        assert!(res.is_err());
        assert_eq!(
            partial_drops.get(),
            3,
            "يجب إسقاط الإطارات المهيّأة 0..3 فقط دون تسريب"
        );

        // فحص ثوابت المصدر: اشتراط استخدام `MaybeUninit` وحارس `Drop` مخصص ومنع الاختصار بـ `from_fn`
        let parsed = ex_guard_kit::ParsedSource::parse_or_panic(include_str!("milestone.rs"));
        let batch_body = parsed
            .fn_body("build_frame_batch")
            .expect("يجب أن تبقى الدالة build_frame_batch معرّفة في milestone.rs");
        assert!(
            !batch_body.contains_call("from_fn"),
            "لا يجوز تجاوز تمرين build_frame_batch باستدعاء `from_fn`؛ نفّذ التهيئة بـ `MaybeUninit` وحارس `Drop`"
        );
        assert!(
            parsed.contains_ident("MaybeUninit"),
            "يجب أن تعتمد الشيفرة الإنتاجية لـ build_frame_batch على `MaybeUninit` لتهيئة المصفوفة"
        );
        assert!(
            parsed.has_custom_drop_excluding("ChannelHandle"),
            "يجب تعريف تنفيذ `Drop` مخصص لحارس التهيئة الجزئية في الشيفرة الإنتاجية لـ milestone.rs"
        );
    }

    struct PanicInjectionGuard;

    impl PanicInjectionGuard {
        fn enable() -> Self {
            INJECT_GATEWAY_DECODE_PANIC.with(|flag| flag.set(true));
            Self
        }
    }

    impl Drop for PanicInjectionGuard {
        fn drop(&mut self) {
            INJECT_GATEWAY_DECODE_PANIC.with(|flag| flag.set(false));
        }
    }

    #[test]
    fn milestone_c_gateway_decode_validates_bounds_and_null() {
        let payload = b"level-07-gateway";
        assert_eq!(
            // SAFETY: اختبار رفض المؤشر الصفري للمخرج.
            unsafe {
                rl_l7_milestone_gateway_decode(
                    payload.as_ptr(),
                    payload.len(),
                    std::ptr::null_mut(),
                )
            },
            GATEWAY_ERR_NULL
        );

        let mut checksum = 0u32;
        assert_eq!(
            // SAFETY: `(NULL, 0)` إطار فارغ صالح ويجب أن يكتب البذرة الابتدائية.
            unsafe { rl_l7_milestone_gateway_decode(std::ptr::null(), 0, &raw mut checksum) },
            GATEWAY_OK
        );
        assert_eq!(checksum, expected_fnv1a(&[]));

        assert_eq!(
            // SAFETY: `(NULL, 4)` يجب رفضه دون تغيير `checksum`.
            unsafe { rl_l7_milestone_gateway_decode(std::ptr::null(), 4, &raw mut checksum) },
            GATEWAY_ERR_NULL
        );
        assert_eq!(checksum, expected_fnv1a(&[]));

        assert_eq!(
            // SAFETY: تجاوز `isize::MAX` يجب رفضه دون تغيير `checksum`.
            unsafe {
                rl_l7_milestone_gateway_decode(
                    payload.as_ptr(),
                    (isize::MAX as usize) + 1,
                    &raw mut checksum,
                )
            },
            GATEWAY_ERR_LEN
        );
        assert_eq!(checksum, expected_fnv1a(&[]));

        assert_eq!(
            // SAFETY: `payload` صالح ومهيّأ بطول `payload.len()`.
            unsafe {
                rl_l7_milestone_gateway_decode(payload.as_ptr(), payload.len(), &raw mut checksum)
            },
            GATEWAY_OK
        );
        assert_eq!(checksum, expected_fnv1a(payload));

        // فحص ثوابت المصدر قبل حقن الذعر لتفادي إجهاض العملية إذا أُغفل `catch_unwind`
        let parsed = ex_guard_kit::ParsedSource::parse_or_panic(include_str!("milestone.rs"));
        let decode_body = parsed
            .fn_body("rl_l7_milestone_gateway_decode")
            .expect("يجب أن تبقى الدالة rl_l7_milestone_gateway_decode معرّفة في milestone.rs");
        assert!(
            decode_body.contains_call("catch_unwind"),
            "يجب أن تغلّف rl_l7_milestone_gateway_decode مسار الفك بـ `catch_unwind` لمنع عبور الذعر عبر FFI"
        );
        assert!(
            decode_body.contains_ident("GATEWAY_ERR_PANIC"),
            "يجب أن تعيد rl_l7_milestone_gateway_decode الرمز `GATEWAY_ERR_PANIC` عند التقاط الذعر"
        );

        // حقن ذعر فعلي داخل دالة حساب المجموع للتأكد من عزله وعدم تعديل `out_checksum`
        let sentinel = 0x1357_2468u32;
        checksum = sentinel;
        let panic_rc = {
            let _inject = PanicInjectionGuard::enable();
            // SAFETY: `payload` صالح ومهيّأ و `&raw mut checksum` محاذٍ وصالح للكتابة.
            unsafe {
                rl_l7_milestone_gateway_decode(payload.as_ptr(), payload.len(), &raw mut checksum)
            }
        };
        assert_eq!(
            panic_rc, GATEWAY_ERR_PANIC,
            "يجب أن تلتقط rl_l7_milestone_gateway_decode الذعر المحقون داخل `gateway_compute_checksum` وتعيد `GATEWAY_ERR_PANIC`"
        );
        assert_eq!(
            checksum, sentinel,
            "لا يجوز تعديل `out_checksum` عند التقاط ذعر داخل rl_l7_milestone_gateway_decode"
        );
    }

    #[test]
    fn milestone_end_to_end_gateway_workflow() {
        let _guard = lock_channel_close_counter();
        let before = channel_close_count();
        let meta = FrameMeta {
            stream_id: 42,
            flags: 0x05,
        };
        let tagged = TaggedMeta::from_ref(&meta, 0b101);
        let payloads: [Vec<u8>; 2] = build_frame_batch(|i| format!("frame-{i}").into_bytes());

        {
            let raw = channel_open();
            // SAFETY: `raw` قناة مملوكة من `channel_open`.
            let _channel = unsafe { ChannelHandle::from_raw(raw) }.expect("قناة صالحة");
            let mut sum = 0u32;
            for frame in &payloads {
                // SAFETY: `frame` شريحة حيّة ومهيّأة و `&raw mut sum` صالح للكتابة.
                let rc = unsafe {
                    rl_l7_milestone_gateway_decode(frame.as_ptr(), frame.len(), &raw mut sum)
                };
                assert_eq!(rc, GATEWAY_OK);
                assert_eq!(sum, expected_fnv1a(frame));
            }
            // SAFETY: `meta` حيّ وبلا تداخل `&mut`.
            assert_eq!(unsafe { tagged.as_ref() }.stream_id, 42);
            assert_eq!(tagged.tag(), 0b101);
        }

        assert_eq!(channel_close_count(), before + 1);
    }
}
