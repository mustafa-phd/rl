use super::*;
#[test]
fn span_entry_layout_accessors_and_checked_slice_bounds() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!(std::mem::size_of::<SpanEntry<u8>>(), 24);

    let entry = SpanEntry::new(7u8, 2, 4);
    assert_eq!(entry.kind(), &7u8);
    assert_eq!(entry.pos(), 2);
    assert_eq!(entry.len(), 4);
    assert!(!entry.is_empty());

    // `SliceTapeSink` يستخدم `PhantomData<fn() -> K>` فلا يقيّد `Send`/`Sync` بالنوع `K` حتى لو كان `Rc<u8>`.
    rl_test_utils::assert_send_sync::<
        SliceTapeSink<
            'static,
            std::rc::Rc<u8>,
            u8,
            fn(&'static [u8], std::rc::Rc<u8>, usize, usize) -> u8,
        >,
    >();

    let empty = SpanEntry::new(0u8, 3, 0);
    assert!(empty.is_empty());
    assert_eq!(
        empty.checked_slice_with_offset(b"abcdef", 0),
        Some(&b""[..])
    );
    assert_eq!(empty.checked_slice_with_offset(b"abc", 0), Some(&b""[..]));
    assert_eq!(empty.checked_slice_with_offset(b"ab", 0), None);

    // قصّ صالح مع إزاحة ترويسة وصفر إزاحة
    assert_eq!(
        entry.checked_slice_with_offset(b"0123456789", 0),
        Some(&b"2345"[..])
    );
    assert_eq!(
        entry.checked_slice_with_offset(b"0123456789", 2),
        Some(&b"4567"[..])
    );

    // مدخل مبتور أو غير مطابق يرجع None دون panic
    assert_eq!(entry.checked_slice_with_offset(b"01234", 0), None);
    assert_eq!(entry.checked_slice_with_offset(b"0123456", 2), None);

    // فيضان pos + extra_offset وفيضان start + len يرجعان None دون panic
    let overflow_pos = SpanEntry::new(1u8, usize::MAX, 1);
    assert_eq!(overflow_pos.checked_slice_with_offset(b"abc", 1), None);
    assert_eq!(overflow_pos.checked_slice_with_offset(b"abc", 0), None);

    let overflow_end = SpanEntry::new(1u8, 2, usize::MAX);
    assert_eq!(overflow_end.checked_slice_with_offset(b"abcdef", 0), None);
    assert_eq!(overflow_end.checked_slice_with_offset(b"abcdef", 1), None);
}

#[test]
fn add_slices_i32_simd_mismatched_lengths_across_chunk_boundary() {
    // a.len() == 10 (1 chunk + 2 tail), b.len() == 16 (2 chunks + 0 tail):
    // بدون تقليم الشرائح قبل as_chunks::<8>() كان الذيل [8..10] سيُسقط بصمت!
    let a = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let b = [
        10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160,
    ];
    let sentinel = -999;

    // 1) a أقصر من b و out
    let mut out_simd = [sentinel; 16];
    let mut out_scalar = [sentinel; 16];
    add_slices_i32_simd(&a, &b, &mut out_simd);
    add_slices_i32_scalar(&a, &b, &mut out_scalar);
    assert_eq!(out_simd, out_scalar);
    assert_eq!(&out_simd[8..10], &[99, 110]);
    assert_eq!(&out_simd[10..], &[sentinel; 6]);

    // 2) b أقصر من a و out
    let mut out_simd = [sentinel; 16];
    let mut out_scalar = [sentinel; 16];
    add_slices_i32_simd(&b, &a, &mut out_simd);
    add_slices_i32_scalar(&b, &a, &mut out_scalar);
    assert_eq!(out_simd, out_scalar);
    assert_eq!(&out_simd[8..10], &[99, 110]);
    assert_eq!(&out_simd[10..], &[sentinel; 6]);

    // 3) out أقصر من a و b (عبور حدّ 8 عناصر)
    let mut out_short_simd = [sentinel; 10];
    let mut out_short_scalar = [sentinel; 10];
    add_slices_i32_simd(&b, &b, &mut out_short_simd);
    add_slices_i32_scalar(&b, &b, &mut out_short_scalar);
    assert_eq!(out_short_simd, out_short_scalar);
    assert_eq!(&out_short_simd[8..10], &[180, 200]);

    // 4) شرائح فرعية غير محاذية مع فيضان wrapping_add وأطوال متباينة
    let long_a = [
        0,
        i32::MAX,
        i32::MIN,
        3,
        4,
        5,
        6,
        7,
        8,
        9,
        10,
        11,
        12,
        13,
        14,
        15,
        16,
        17,
    ];
    let long_b = [
        0, 0, 1, -1, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160, 170,
    ];
    let mut unaligned_simd = [sentinel; 20];
    let mut unaligned_scalar = [sentinel; 20];
    add_slices_i32_simd(&long_a[1..11], &long_b[2..18], &mut unaligned_simd[3..19]);
    add_slices_i32_scalar(&long_a[1..11], &long_b[2..18], &mut unaligned_scalar[3..19]);
    assert_eq!(unaligned_simd, unaligned_scalar);
    assert_eq!(unaligned_simd[3], i32::MIN);
    assert_eq!(unaligned_simd[4], i32::MAX);
    assert_eq!(&unaligned_simd[..3], &[sentinel; 3]);
    assert_eq!(&unaligned_simd[13..], &[sentinel; 7]);
}
