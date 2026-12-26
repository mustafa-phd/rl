use super::*;
use std::cell::Cell;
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

fn parsed_milestone_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("milestone.rs"))
}

#[test]
fn milestone_channel_handle_npo_and_raii_drop() {
    let ast = parsed_milestone_source();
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
    assert_eq!(TaggedPtr::<FrameMeta>::tag_mask(), 0b111);
    let meta = FrameMeta {
        stream_id: 7,
        flags: 0xAA,
    };
    let tagged = tag_gateway_meta(&meta, 0b011);
    assert_eq!(tagged.tag(), 0b011);
    // SAFETY: `meta` حيّ بلا تداخل `&mut` طوال تنفيذ الإغلاق.
    let observed = unsafe { tagged.with_ref(|r| (r.stream_id, r.flags)) };
    assert_eq!(observed, (7, 0xAA));

    let updated = tagged.with_tag(0b110);
    assert_eq!(updated.tag(), 0b110);
    assert_eq!(updated.untagged_ptr(), std::ptr::from_ref(&meta));
    // SAFETY: `meta` حيّ والمؤشر حافظ على Provenance الأصلي طوال تنفيذ الإغلاق.
    assert_eq!(unsafe { updated.with_ref(|r| r.stream_id) }, 7);

    // فحص ثوابت المصدر: إعادة استخدام TaggedPtr ومنع مدد الصلاحية غير المقيدة في milestone.rs
    let parsed = parsed_milestone_source();
    assert!(
        ex_guard_kit::audit_unbounded_unsafe_lifetimes(&parsed).is_empty(),
        "لا يجوز تعريض أي دالة pub unsafe fn بمدة صلاحية غير مقيدة في src/milestone.rs"
    );
    let helper_body = parsed
        .fn_body("tag_gateway_meta")
        .expect("يجب أن تبقى الدالة tag_gateway_meta معرّفة في milestone.rs");
    assert!(
        helper_body.contains_ident("TaggedPtr"),
        "يجب أن تعيد tag_gateway_meta استخدام TaggedPtr بدل تكرار بنية مؤشر موسوم منفصلة"
    );
}

#[test]
fn milestone_tag_gateway_meta_accepts_align_four_u32() {
    let word: u32 = 0x1234_5678;
    assert_eq!(TaggedPtr::<u32>::tag_mask(), 0b11);
    let tagged = tag_gateway_meta(&word, 0b10);
    assert_eq!(tagged.tag(), 0b10);
    // SAFETY: `word` حيّ طوال تنفيذ الإغلاق ولا يوجد `&mut` متداخل.
    assert_eq!(unsafe { tagged.with_ref(|r| *r) }, 0x1234_5678);
}

#[test]
fn milestone_gateway_enforces_const_align_and_no_unbounded_lifetimes() {
    let parsed = parsed_milestone_source();
    assert!(
        ex_guard_kit::audit_unbounded_unsafe_lifetimes(&parsed).is_empty(),
        "لا يجوز تعريض أي دالة pub unsafe fn بمدة صلاحية غير مقيدة في src/milestone.rs"
    );
    let helper_body = parsed
        .fn_body("tag_gateway_meta")
        .expect("يجب أن تبقى الدالة tag_gateway_meta معرّفة في milestone.rs");
    assert!(
        helper_body.contains_ident("TaggedPtr"),
        "يجب أن تعيد tag_gateway_meta استخدام TaggedPtr بدل تكرار بنية مؤشر موسوم منفصلة"
    );
    assert!(
        helper_body.contains_ident("align_of"),
        "يجب أن تفرض tag_gateway_meta شرط المحاذاة `align_of::<T>() >= 4` في وقت الترجمة"
    );
    assert!(
        !parsed.contains_ident("TaggedMeta"),
        "يجب إزالة البنية المكررة TaggedMeta لصالح TaggedPtr الموحّد"
    );
}

#[test]
#[should_panic(expected = "tag خارج حدود القناع")]
fn milestone_tagged_meta_from_ref_rejects_out_of_range_tag() {
    let meta = FrameMeta {
        stream_id: 7,
        flags: 0xAA,
    };
    let _ = tag_gateway_meta(&meta, 0b1000);
}

#[test]
#[should_panic(expected = "tag خارج حدود القناع")]
fn milestone_tagged_meta_with_tag_rejects_out_of_range_tag() {
    let meta = FrameMeta {
        stream_id: 7,
        flags: 0xAA,
    };
    let tagged = tag_gateway_meta(&meta, 0b001);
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
    let parsed = parsed_milestone_source();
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
            rl_l7_milestone_gateway_decode(payload.as_ptr(), payload.len(), std::ptr::null_mut())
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
    let tagged = tag_gateway_meta(&meta, 0b101);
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
        // SAFETY: `meta` حيّ وبلا تداخل `&mut` طوال تنفيذ الإغلاق.
        assert_eq!(unsafe { tagged.with_ref(|r| r.stream_id) }, 42);
        assert_eq!(tagged.tag(), 0b101);
    }

    assert_eq!(channel_close_count(), before + 1);
}
