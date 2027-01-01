use super::*;
use std::ptr;

#[test]
fn tagged_ptr_round_trips_tags_under_strict_provenance() {
    #[repr(align(8))]
    struct Node {
        value: u64,
    }

    let node = Node { value: 0xDEAD_BEEF };
    assert_eq!(TaggedPtr::<Node>::tag_mask(), 0b111);

    let tagged = TaggedPtr::try_new(NonNull::from(&node), 0b101).expect("valid tag");
    assert_eq!(tagged.tag(), 0b101);
    assert_eq!(tagged.untagged_ptr(), ptr::from_ref(&node));
    // SAFETY: `node` حيّ طوال تنفيذ الإغلاق ولا توجد مراجع `&mut` متداخلة.
    assert_eq!(unsafe { tagged.with_ref(|n| n.value) }, 0xDEAD_BEEF);

    let updated = tagged.try_with_tag(0b011).expect("valid replacement tag");
    assert_eq!(updated.tag(), 0b011);
    assert_eq!(updated.untagged_ptr(), ptr::from_ref(&node));
    // SAFETY: `node` لا يزال حيًّا والمؤشر يحتفظ بالأصل المرجعي (`Provenance`) الأصلي.
    assert_eq!(unsafe { updated.with_ref(|n| n.value) }, 0xDEAD_BEEF);

    let cleared = updated.try_with_tag(0).expect("tag 0 is valid");
    assert_eq!(cleared.tag(), 0);
    // SAFETY: `node` لا يزال حيًّا.
    assert_eq!(unsafe { cleared.with_ref(|n| n.value) }, 0xDEAD_BEEF);
}

#[test]
fn tagged_ptr_rejects_tag_overflow_without_panicking() {
    let value: u64 = 7;
    assert_eq!(
        TaggedPtr::try_new(NonNull::from(&value), TaggedPtr::<u64>::tag_mask() + 1),
        Err(TaggedPtrError::TagOverflow)
    );
}

#[test]
fn tagged_ptr_fallible_apis_handle_valid_tags_overflow_and_unaligned_pointers() {
    let value: u64 = 0x1234_5678_9ABC_DEF0;
    let max_tag = TaggedPtr::<u64>::tag_mask();

    // `try_new` مع وسوم صالحة (0 والحد الأقصى للقناع).
    let p0 = TaggedPtr::try_new(NonNull::from(&value), 0).expect("tag 0 is valid");
    assert_eq!(p0.tag(), 0);
    // SAFETY: `value` حيّ ولا توجد مراجع `&mut` متداخلة.
    assert_eq!(unsafe { p0.with_ref(|v| *v) }, value);

    let p_max = TaggedPtr::try_new(NonNull::from(&value), max_tag).expect("max tag is valid");
    assert_eq!(p_max.tag(), max_tag);
    // SAFETY: `value` حيّ والمؤشر يحتفظ بالأصل المرجعي (`Provenance`) الأصلي.
    assert_eq!(unsafe { p_max.with_ref(|v| *v) }, value);

    // `try_with_tag` مع وسم صالح ووسم متجاوز.
    let p_updated = p_max.try_with_tag(0b010).expect("valid replacement tag");
    assert_eq!(p_updated.tag(), 0b010);
    // SAFETY: `value` لا يزال حيًّا.
    assert_eq!(unsafe { p_updated.with_ref(|v| *v) }, value);

    assert_eq!(
        p_updated.try_with_tag(max_tag + 1),
        Err(TaggedPtrError::TagOverflow)
    );
    assert_eq!(
        TaggedPtr::try_new(NonNull::from(&value), max_tag + 1),
        Err(TaggedPtrError::TagOverflow)
    );

    // `try_new` يرفض المؤشر غير المحاذى بخطأ `UnalignedPointer` دون UB.
    let buf = [0u64; 2];
    let unaligned_raw = NonNull::from(&buf)
        .cast::<u8>()
        .as_ptr()
        .wrapping_add(1)
        .cast::<u64>();
    let unaligned = NonNull::new(unaligned_raw).expect("offset pointer within buf is non-null");
    assert_eq!(
        TaggedPtr::try_new(unaligned, 0),
        Err(TaggedPtrError::UnalignedPointer)
    );

    // التحقق من `Display` و `std::error::Error` لـ `TaggedPtrError`.
    let overflow_err: &dyn std::error::Error = &TaggedPtrError::TagOverflow;
    let unaligned_err: &dyn std::error::Error = &TaggedPtrError::UnalignedPointer;
    assert!(!overflow_err.to_string().is_empty());
    assert!(!unaligned_err.to_string().is_empty());
}

#[test]
fn tagged_ref_safe_access_layout_and_npo_under_strict_provenance() {
    #[repr(align(8))]
    struct Node {
        value: u64,
    }

    assert_eq!(
        mem::size_of::<TaggedRef<'_, Node>>(),
        mem::size_of::<usize>()
    );
    assert_eq!(
        mem::size_of::<Option<TaggedRef<'_, Node>>>(),
        mem::size_of::<usize>()
    );
    assert_eq!(TaggedRef::<Node>::tag_mask(), 0b111);

    let node = Node { value: 0xFACE_B00C };
    let tagged = TaggedRef::try_from_ref(&node, 0b101).expect("valid tag");
    assert_eq!(tagged.tag(), 0b101);
    assert_eq!(tagged.as_ref().value, 0xFACE_B00C);
    assert_eq!(tagged.value, 0xFACE_B00C);

    let copied = tagged;
    assert_eq!(copied, tagged);

    let retagged = tagged.try_with_tag(0b011).expect("valid replacement tag");
    assert_eq!(retagged.tag(), 0b011);
    assert_eq!(retagged.value, 0xFACE_B00C);

    let fallible = TaggedRef::try_from_ref(&node, 0b111).expect("max tag is valid");
    assert_eq!(fallible.tag(), 0b111);
    assert_eq!(fallible.as_ref().value, 0xFACE_B00C);

    let updated = fallible.try_with_tag(0).expect("tag 0 is valid");
    assert_eq!(updated.tag(), 0);
    assert_eq!(updated.value, 0xFACE_B00C);

    assert_eq!(
        TaggedRef::try_from_ref(&node, TaggedRef::<Node>::tag_mask() + 1),
        Err(TaggedPtrError::TagOverflow)
    );
    assert_eq!(
        updated.try_with_tag(TaggedRef::<Node>::tag_mask() + 1),
        Err(TaggedPtrError::TagOverflow)
    );
}

#[test]
fn tagged_ref_send_and_sync_across_scoped_threads() {
    #[repr(align(8))]
    struct Node {
        value: u64,
    }

    rl_test_utils::assert_send_sync::<TaggedRef<'_, u64>>();
    rl_test_utils::assert_send_sync::<TaggedRef<'_, Node>>();

    let node = Node { value: 0xBEEF_CAFE };
    let tagged = TaggedRef::try_from_ref(&node, 0b101).expect("valid tag");

    let (moved_val, shared_val) = std::thread::scope(|s| {
        // التحقق من `Send`: نقل نسخة `TaggedRef<'_, Node>` إلى خيط عامل وقراءتها مع وسمها.
        let t_send = s.spawn(move || (tagged.tag(), tagged.value));
        // التحقق من `Sync`: مشاركة `&TaggedRef<'_, Node>` عبر خيطين متزامنين.
        let shared_ref = &tagged;
        let t_sync = s.spawn(move || (shared_ref.tag(), shared_ref.as_ref().value));

        let (tag1, val1) = t_send.join().expect("t_send must not panic");
        let (tag2, val2) = t_sync.join().expect("t_sync must not panic");
        assert_eq!(tag1, 0b101);
        assert_eq!(tag2, 0b101);
        (val1, val2)
    });

    assert_eq!(moved_val, 0xBEEF_CAFE);
    assert_eq!(shared_val, 0xBEEF_CAFE);
}
