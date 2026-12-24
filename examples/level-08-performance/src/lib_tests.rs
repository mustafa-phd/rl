use super::*;
#[test]
fn span_entry_layout_accessors_and_checked_slice_bounds() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!(std::mem::size_of::<SpanEntry<u8>>(), 24);

    let entry = SpanEntry::new(7u8, 2, 4);
    assert_eq!(entry.kind, 7u8);
    assert_eq!(entry.pos(), 2);
    assert_eq!(entry.len(), 4);
    assert!(!entry.is_empty());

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
