use super::*;

fn parsed_edition2024_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("edition2024.rs"))
}

#[test]
fn swap_with_raw_ptrs_exchanges_values() {
    let ast = parsed_edition2024_source();
    ast.assert_newtype_private("src/edition2024.rs", "PackedU64")
        .expect("حارس خصوصية الحقل الداخلي في PackedU64");

    let mut a = String::from("left");
    let mut b = String::from("right");
    // SAFETY: `&raw mut a` و `&raw mut b` مؤشران صالحان ومحاذَيان لقيمتين مهيأتين متباعدتين.
    unsafe {
        swap_with_raw_ptrs(&raw mut a, &raw mut b);
    }
    assert_eq!(a, "right");
    assert_eq!(b, "left");

    // التبديل الذاتي (a == b) يجب أن يكون آمنًا تمامًا تحت Miri (بخلاف copy_nonoverlapping).
    let p = &raw mut a;
    // SAFETY: `p` مؤشر صالح ومحاذٍ لقيمة `String` مهيأة.
    unsafe {
        swap_with_raw_ptrs(p, p);
    }
    assert_eq!(a, "right");
}

#[test]
fn increment_via_raw_mut_updates_and_reads_value() {
    assert_eq!(std::mem::size_of::<PackedCounter>(), 9);
    assert_eq!(std::mem::align_of::<PackedCounter>(), 1);

    let mut counter = PackedCounter {
        tag: 7,
        total: PackedU64::new(10),
    };
    assert_eq!(increment_via_raw_mut(&mut counter, 0), 10);
    assert_eq!(increment_via_raw_mut(&mut counter, 5), 15);
    assert_eq!(increment_via_raw_mut(&mut counter, 27), 42);
    let tag = counter.tag;
    assert_eq!(tag, 7);
    // SAFETY: `&raw const counter.total` مؤشر صالح لقيمة `PackedU64` مهيأة تُقرأ دون محاذاة.
    let final_total = unsafe { (&raw const counter.total).read_unaligned() }.get();
    assert_eq!(final_total, 42);

    // فحص ثوابت المصدر: اشتراط `&raw mut` مع `write_unaligned` و `&raw const` مع `read_unaligned`
    let parsed = parsed_edition2024_source();
    let body = parsed
        .fn_body("increment_via_raw_mut")
        .expect("يجب أن تبقى الدالة increment_via_raw_mut معرّفة في edition2024.rs");
    assert!(
        body.has_raw_ref_mut(),
        "يجب أن تستخدم increment_via_raw_mut المؤشر الخام `&raw mut` بدل الإسناد المباشر للحقل المضغوط"
    );
    assert!(
        body.contains_call("write_unaligned"),
        "يجب أن تستخدم increment_via_raw_mut الدالة `write_unaligned` للكتابة غير المحاذاة عبر المؤشر الخام"
    );
    assert!(
        body.has_raw_ref_const(),
        "يجب أن تستخدم increment_via_raw_mut المؤشر الخام `&raw const` لقراءة الحقل المضغوط دون مرجع غير محاذٍ"
    );
    assert!(
        body.contains_call("read_unaligned"),
        "يجب أن تستخدم increment_via_raw_mut الدالة `read_unaligned` للقراءة غير المحاذاة عبر المؤشر الخام"
    );
}

#[test]
fn bump_static_mut_counter_uses_raw_ptrs_without_refs() {
    // SAFETY: هذا هو الاختبار الوحيد الذي يصل إلى `RAW_LAB_COUNTER`، لذا يظل الوصول
    // متسلسلًا وخاليًا من سباق البيانات حتى عند تشغيل اختبارات Cargo بالتوازي أو تحت Miri.
    unsafe {
        let first = bump_static_mut_counter(3);
        let second = bump_static_mut_counter(4);
        assert_eq!(first, 3);
        assert_eq!(second, 7);
        let wrapped = bump_static_mut_counter(u64::MAX);
        assert_eq!(wrapped, 6);
    }
}

#[test]
fn double_via_safe_extern_c_wraps_without_ub() {
    assert_eq!(double_via_safe_extern_c(0), 0);
    assert_eq!(double_via_safe_extern_c(21), 42);
    assert_eq!(double_via_safe_extern_c(-9), -18);
    assert_eq!(
        double_via_safe_extern_c(c_int::MAX),
        c_int::MAX.wrapping_mul(2)
    );
    assert_eq!(
        double_via_safe_extern_c(c_int::MIN),
        c_int::MIN.wrapping_mul(2)
    );
}
