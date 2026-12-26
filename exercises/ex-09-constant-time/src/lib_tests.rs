use super::*;

#[test]
fn ct_eq_matches_standard_equality() {
    assert!(ct_eq(b"", b""));
    let secret = b"secret-token-123";
    assert!(ct_eq(secret, secret));
    // قلب كل بايت (البداية والداخل والنهاية) بالاتجاهين لمنع تمرير المقارنات الجزئية
    for idx in 0..secret.len() {
        let mut flipped = *secret;
        flipped[idx] ^= 0x01;
        assert!(
            !ct_eq(secret, &flipped),
            "expected mismatch when flipping byte {idx}"
        );
        assert!(
            !ct_eq(&flipped, secret),
            "expected symmetric mismatch when flipping byte {idx}"
        );
    }
    assert!(!ct_eq(b"short", b"longer"));
    // بادئة مطابقة بطول مختلف بالاتجاهين لمنع تمرير حلول zip بلا فحص طول
    assert!(!ct_eq(b"secret", b"secret-longer"));
    assert!(!ct_eq(b"secret-longer", b"secret"));
    assert!(!ct_eq(b"", b"x"));
    assert!(!ct_eq(b"x", b""));
}

#[test]
fn ct_select_picks_without_branching() {
    assert_eq!(ct_select(1, 0xAA, 0x55), 0xAA);
    assert_eq!(ct_select(0, 0xAA, 0x55), 0x55);
    assert_eq!(ct_select(1, 0, 255), 0);
    assert_eq!(ct_select(0, 0, 255), 255);
    // تقنيع البتّات العليا عبر (choice & 1): القيم الزوجية تختار b والفردية تختار a
    assert_eq!(ct_select(2, 0xAA, 0x55), 0x55);
    assert_eq!(ct_select(3, 0xAA, 0x55), 0xAA);
    assert_eq!(ct_select(0xFE, 0x12, 0x34), 0x34);
    assert_eq!(ct_select(0xFF, 0x12, 0x34), 0x12);
}

#[test]
fn zeroize_bytes_wipes_entire_slice() {
    let mut key = [0xDE, 0xAD, 0xBE, 0xEF, 0x42];
    zeroize_bytes(&mut key);
    assert_eq!(key, [0u8; 5]);
}

#[test]
fn secret_buf_redacts_debug_and_compares_in_constant_time() {
    let s1 = SecretBuf::new([0x11, 0x22, 0x33, 0x44]);
    let s2 = SecretBuf::new([0x11, 0x22, 0x33, 0x44]);
    let s3 = SecretBuf::new([0x11, 0x22, 0x33, 0x99]);

    assert_eq!(s1.as_bytes(), &[0x11, 0x22, 0x33, 0x44]);
    assert!(s1.constant_time_eq(&s2));
    assert!(!s1.constant_time_eq(&s3));

    let dbg = format!("{s1:?}");
    assert_eq!(dbg, "SecretBuf([REDACTED])");
    assert!(!dbg.contains("17")); // 0x11 == 17 لا يجب أن يظهر في المخرج

    // التحقق الحتمي من تصفير بايتات المخزن فعليًا عند Drop دون استخدام بعد التحرير (سليم تحت Miri)
    let mut slot = std::mem::MaybeUninit::new(SecretBuf::new([0xA5u8; 16]));
    // SAFETY: `slot` مُهيَّأ بقيمة `SecretBuf<16>` صالحة؛ نستدعي `drop_in_place` مرة واحدة،
    // وبما أن `SecretBuf<16>` مُوسَم بـ `#[repr(transparent)]` فوق `[u8; 16]` فلا توجد حشوة
    // غير مهيَّأة، وتبقى ذاكرة المكدس حيّة في `slot` لقراءة البايتات بـ `read_volatile` بعد الهدم.
    let wiped = unsafe {
        std::ptr::drop_in_place(slot.as_mut_ptr());
        std::ptr::read_volatile(slot.as_ptr().cast::<[u8; 16]>())
    };
    assert_eq!(
        wiped, [0u8; 16],
        "SecretBuf::drop يجب أن يصفّر جميع بايتات المخزن عند الهدم"
    );
}

#[test]
fn secret_buf_zeroizes_memory_during_panic_unwind() {
    let mut slot = std::mem::MaybeUninit::new(SecretBuf::new([0xA5u8; 16]));

    struct DropOnUnwind(*mut SecretBuf<16>);
    impl Drop for DropOnUnwind {
        fn drop(&mut self) {
            // SAFETY: `self.0` يشير إلى قيمة `SecretBuf<16>` مهيَّأة داخل `slot`،
            // ويُستدعى `drop_in_place` مرة واحدة بالضبط أثناء فك المكدس (`unwind`).
            unsafe {
                std::ptr::drop_in_place(self.0);
            }
        }
    }

    let slot_ptr = slot.as_mut_ptr();
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = DropOnUnwind(slot_ptr);
        panic!("محاكاة فزع متعمّد لاختبار تصفير SecretBuf أثناء فك المكدس");
    }));
    assert!(
        unwind.is_err(),
        "يجب التقاط حالة الفزع للتحقق من تصفير SecretBuf أثناء فك المكدس"
    );

    // SAFETY: `slot` هُدِم مرة واحدة أثناء فك المكدس عبر `DropOnUnwind::drop`،
    // وبما أن `SecretBuf<16>` مُوسَم بـ `#[repr(transparent)]` فوق `[u8; 16]` فلا توجد حشوة
    // غير مهيَّأة، وتبقى ذاكرة المكدس حيّة في `slot` لقراءة البايتات بـ `read_volatile`.
    let wiped = unsafe { std::ptr::read_volatile(slot.as_ptr().cast::<[u8; 16]>()) };
    assert_eq!(
        wiped, [0u8; 16],
        "SecretBuf::drop يجب أن يصفّر جميع بايتات المخزن حتى أثناء فك المكدس (unwind)"
    );
}
