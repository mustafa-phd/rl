use super::*;

fn parsed_pointers_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("pointers.rs"))
}

#[test]
fn split_at_mut_raw_splits_and_allows_disjoint_mutation() {
    let ast = parsed_pointers_source();
    ast.assert_newtype_private("src/pointers.rs", "PackedU32")
        .expect("حارس خصوصية الحقل الداخلي في PackedU32");
    assert!(
        ex_guard_kit::audit_unbounded_unsafe_lifetimes(&ast).is_empty(),
        "لا يجوز تعريض أي دالة pub unsafe fn بمدة صلاحية غير مقيدة في src/pointers.rs"
    );

    let mut data = [1, 2, 3, 4, 5];
    let (left, right) = split_at_mut_raw(&mut data, 2);
    left[0] = 10;
    right[2] = 50;
    assert_eq!(left, &[10, 2]);
    assert_eq!(right, &[3, 4, 50]);
    assert_eq!(data, [10, 2, 3, 4, 50]);

    let (empty_l, all_r) = split_at_mut_raw(&mut data, 0);
    assert!(empty_l.is_empty());
    assert_eq!(all_r.len(), 5);

    let (all_l, empty_r) = split_at_mut_raw(&mut data, 5);
    assert_eq!(all_l.len(), 5);
    assert!(empty_r.is_empty());

    let mut empty: [i32; 0] = [];
    let (el, er) = split_at_mut_raw(&mut empty, 0);
    assert!(el.is_empty() && er.is_empty());

    let mut owned = [String::from("a"), String::from("b"), String::from("c")];
    let (l_owned, r_owned) = split_at_mut_raw(&mut owned, 1);
    l_owned[0].push('!');
    r_owned[1].push('?');
    assert_eq!(owned, ["a!", "b", "c?"]);

    let mut zst = [(), (), (), ()];
    let (zl, zr) = split_at_mut_raw(&mut zst, 2);
    assert_eq!((zl.len(), zr.len()), (2, 2));
}

#[test]
#[should_panic(expected = "mid خارج حدود الشريحة")]
fn split_at_mut_raw_panics_when_mid_out_of_bounds() {
    let mut data = [1, 2, 3];
    let _ = split_at_mut_raw(&mut data, 4);
}

#[test]
fn shared_counter_increments_through_shared_ref() {
    let counter = SharedCounter::new(10);
    let r1 = &counter;
    let r2 = &counter;
    assert_eq!(r1.get(), 10);
    assert_eq!(r1.inc(), 11);
    assert_eq!(r2.inc(), 12);
    assert_eq!(r1.get(), 12);
    assert_eq!(r2.get(), 12);
}

#[test]
fn write_and_read_packed_len_without_ub() {
    assert_eq!(std::mem::size_of::<PackedHeader>(), 5);
    assert_eq!(std::mem::align_of::<PackedHeader>(), 1);

    let mut hdr = PackedHeader {
        tag: 7,
        len: PackedU32::new(100),
    };
    assert_eq!(read_packed_len(&hdr), 100);
    write_packed_len(&mut hdr, 0xDEAD_BEEF);
    let tag = hdr.tag;
    assert_eq!(tag, 7);
    assert_eq!(read_packed_len(&hdr), 0xDEAD_BEEF);

    write_packed_len(&mut hdr, 0);
    assert_eq!(read_packed_len(&hdr), 0);
    write_packed_len(&mut hdr, u32::MAX);
    assert_eq!(read_packed_len(&hdr), u32::MAX);

    // فحص ثوابت المصدر: اشتراط استخدام `&raw mut` و`write_unaligned` داخل `write_packed_len`
    let parsed = parsed_pointers_source();
    let write_body = parsed
        .fn_body("write_packed_len")
        .expect("يجب أن تبقى الدالة write_packed_len معرّفة في pointers.rs");
    assert!(
        write_body.has_raw_ref_mut(),
        "يجب أن تستخدم write_packed_len المؤشر الخام `&raw mut` بدل الإسناد المباشر للحقل المضغوط"
    );
    assert!(
        write_body.contains_call("write_unaligned"),
        "يجب أن تستخدم write_packed_len الدالة `write_unaligned` للكتابة غير المحاذاة عبر المؤشر الخام"
    );
}

#[repr(align(8))]
struct AlignedNode(u64);

#[test]
fn tagged_ptr_roundtrips_tag_and_preserves_strict_provenance() {
    assert_eq!(TaggedPtr::<AlignedNode>::tag_mask(), 0b111);

    let node = AlignedNode(0xCAFE_BABE);
    let zero_tagged = TaggedPtr::from_ref(&node, 0);
    assert_eq!(zero_tagged.tag(), 0);
    assert_eq!(zero_tagged.untagged_ptr(), std::ptr::from_ref(&node));

    let tagged = TaggedPtr::from_ref(&node, 0b101);
    assert_eq!(tagged.tag(), 0b101);
    // SAFETY: `node` حيّ طوال تنفيذ الإغلاق ولا يوجد `&mut` متداخل.
    assert_eq!(unsafe { tagged.with_ref(|r| r.0) }, 0xCAFE_BABE);

    let retagged = tagged.with_tag(0b111);
    assert_eq!(retagged.tag(), 0b111);
    assert_eq!(retagged.untagged_ptr(), std::ptr::from_ref(&node));
    // SAFETY: `node` حيّ والمؤشّر يحتفظ بـ Provenance الأصلي طوال تنفيذ الإغلاق.
    assert_eq!(unsafe { retagged.with_ref(|r| r.0) }, 0xCAFE_BABE);

    // فحص ثوابت المصدر: إلزام Strict Provenance ومنع تحويلات `as usize`/`as *const`/`as *mut` داخل `TaggedPtr`
    let parsed = parsed_pointers_source();
    parsed.assert_strict_provenance("TaggedPtr");
}

#[test]
#[should_panic(expected = "tag خارج حدود القناع")]
fn tagged_ptr_rejects_tag_exceeding_alignment_bits() {
    let node = AlignedNode(1);
    let _ = TaggedPtr::from_ref(&node, 0b1000);
}

#[test]
#[should_panic(expected = "tag خارج حدود القناع")]
fn tagged_ptr_with_tag_rejects_overflow() {
    let node = AlignedNode(7);
    let tagged = TaggedPtr::from_ref(&node, 0b001);
    let _ = tagged.with_tag(0b1000);
}

#[test]
#[should_panic(expected = "المؤشر غير محاذٍ")]
fn tagged_ptr_rejects_unaligned_nonnull() {
    let buf = [0u64; 2];
    let base = NonNull::from(&buf[0]).cast::<u8>();
    // SAFETY: الإزاحة بمقدار بايت واحد تقع ضمن حدود `[0u64; 2]` (16 بايت) وتُبقي المؤشر
    // غير صفري ومحافظًا على Provenance دون أي فك إشارة.
    let unaligned = unsafe { NonNull::new_unchecked(base.as_ptr().add(1)).cast::<AlignedNode>() };
    let _ = TaggedPtr::new(unaligned, 0);
}

fn assert_self_ref_ptr_points_to_buf(pinned: &Pin<Rc<PinnedSelfRef>>) {
    let expected = NonNull::from(&pinned.buf).cast::<u8>();
    assert_eq!(
        pinned.ptr.get(),
        expected,
        "يجب تهيئة المؤشّر الذاتي `ptr` ليشير مباشرةً إلى بداية المخزن الداخلي `buf`"
    );
}

#[test]
fn pinned_self_ref_initializes_and_reads_safely_under_pin_rc() {
    let empty = PinnedSelfRef::new(b"");
    assert_self_ref_ptr_points_to_buf(&empty);
    assert_eq!(empty.as_ref().as_bytes(), b"");

    let pinned = PinnedSelfRef::new(b"miri-pinned-drill");
    assert_self_ref_ptr_points_to_buf(&pinned);
    assert_eq!(pinned.as_ref().as_bytes(), b"miri-pinned-drill");

    let exact = [b'Z'; 32];
    let exact_pinned = PinnedSelfRef::new(&exact);
    assert_self_ref_ptr_points_to_buf(&exact_pinned);
    assert_eq!(exact_pinned.as_ref().as_bytes(), &exact);

    let long_input = [b'X'; 40];
    let truncated = PinnedSelfRef::new(&long_input);
    assert_self_ref_ptr_points_to_buf(&truncated);
    assert_eq!(truncated.as_ref().as_bytes(), &[b'X'; 32]);

    // فحص ثوابت المصدر: التحقق من بقاء `#[forbid(unsafe_code)]` وخلو جسم `PinnedSelfRef::new` من أي `unsafe`
    let parsed = parsed_pointers_source();
    let impl_blocks = parsed.inherent_impls("PinnedSelfRef");
    assert!(
        !impl_blocks.is_empty(),
        "يجب أن يبقى التطبيق `impl PinnedSelfRef` معرّفًا في pointers.rs"
    );
    let new_body = impl_blocks
        .iter()
        .find_map(|block| block.method_body("new"))
        .expect("يجب أن تبقى الدالة PinnedSelfRef::new معرّفة داخل impl PinnedSelfRef");
    assert!(
        new_body.has_attr("#[forbid(unsafe_code)]"),
        "يجب الإبقاء على السمة `#[forbid(unsafe_code)]` على `PinnedSelfRef::new` لضمان عقد انعدام `unsafe`"
    );
    assert!(
        !new_body.has_unsafe_block() && !new_body.is_unsafe_fn(),
        "لا يجوز استخدام أي كتلة أو رمز `unsafe` داخل `PinnedSelfRef::new`"
    );
}

#[test]
fn pinned_self_ref_move_swap_and_clone_are_miri_sound() {
    let mut a = PinnedSelfRef::new(b"miri-alpha");
    let mut b = PinnedSelfRef::new(b"miri-beta");
    std::mem::swap(&mut a, &mut b);
    assert_self_ref_ptr_points_to_buf(&a);
    assert_self_ref_ptr_points_to_buf(&b);
    assert_eq!(a.as_ref().as_bytes(), b"miri-beta");
    assert_eq!(b.as_ref().as_bytes(), b"miri-alpha");

    let cloned = a.clone();
    drop(a);
    assert_self_ref_ptr_points_to_buf(&cloned);
    assert_eq!(cloned.as_ref().as_bytes(), b"miri-beta");
}
