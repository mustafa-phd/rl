#![cfg(test)]

//! اختبارات شاملة لمخصّص الساحة [`BumpArena`]: التخصيصات المتزامنة، المحاذاة الحقيقية،
//! الأنواع عديمة الحجم (`ZST`)، رفض المحاذاة غير الصالحة، نفاد السعة، وإعادة الضبط (`reset`).

use level_08_performance::{ArenaError, BumpArena};

#[repr(align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CacheLineAligned {
    tag: u64,
    payload: [u8; 56],
}

#[repr(align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AlignedZst;

#[test]
fn multiple_simultaneous_mutable_allocations_are_disjoint() {
    let arena = BumpArena::try_with_capacity(128).expect("128B arena");

    let a = arena.alloc(10u64).expect("first u64");
    let b = arena.alloc(20u32).expect("second u32");
    let c = arena.alloc_bytes(b"hdr", 8).expect("third bytes");
    let d = arena.alloc(30u16).expect("fourth u16");

    // تعديل جميع المراجع المتزامنة بالتناوب يثبت عدم تداخلها وعدم إبطال أي منها
    *a += 5;
    *b *= 2;
    c[0] = b'H';
    *d += 7;

    assert_eq!(*a, 15);
    assert_eq!(*b, 40);
    assert_eq!(c, b"Hdr");
    assert_eq!(*d, 37);
}

#[test]
fn real_pointer_alignment_holds_across_mixed_types_and_bytes() {
    let arena = BumpArena::try_with_capacity(512).expect("512B arena");

    let b1 = arena.alloc(1u8).unwrap();
    let v16 = arena.alloc(0x1234u16).unwrap();
    let b2 = arena.alloc(2u8).unwrap();
    let v32 = arena.alloc(0x1234_5678u32).unwrap();
    let b3 = arena.alloc(3u8).unwrap();
    let v64 = arena.alloc(0xDEAD_BEEF_CAFE_BABEu64).unwrap();
    let b4 = arena.alloc(4u8).unwrap();
    let v128 = arena
        .alloc(0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210u128)
        .unwrap();
    let cl = arena
        .alloc(CacheLineAligned {
            tag: 99,
            payload: [7; 56],
        })
        .unwrap();
    let raw = arena.alloc_bytes(b"aligned-slice", 32).unwrap();

    assert_eq!((v16 as *const u16 as usize) % align_of::<u16>(), 0);
    assert_eq!((v32 as *const u32 as usize) % align_of::<u32>(), 0);
    assert_eq!((v64 as *const u64 as usize) % align_of::<u64>(), 0);
    assert_eq!((v128 as *const u128 as usize) % align_of::<u128>(), 0);
    assert_eq!(
        (cl as *const CacheLineAligned as usize) % align_of::<CacheLineAligned>(),
        0
    );
    assert_eq!((raw.as_ptr() as usize) % 32, 0);

    assert_eq!((*b1, *b2, *b3, *b4), (1, 2, 3, 4));
    assert_eq!(*v16, 0x1234);
    assert_eq!(*v32, 0x1234_5678);
    assert_eq!(*v64, 0xDEAD_BEEF_CAFE_BABE);
    assert_eq!(*v128, 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210);
    assert_eq!(cl.tag, 99);
    assert_eq!(raw, b"aligned-slice");
}

#[test]
fn invalid_and_overflowing_alignments_return_none_without_panicking() {
    let arena = BumpArena::try_with_capacity(64).expect("64B arena");
    let before = arena.used();

    assert!(arena.alloc_bytes(b"abc", 0).is_none());
    assert!(arena.alloc_bytes(b"abc", 3).is_none());
    assert!(arena.alloc_bytes(b"abc", 6).is_none());
    assert!(arena.alloc_bytes(b"abc", usize::MAX).is_none());
    assert!(arena.alloc_bytes(b"", 0).is_none());
    assert!(arena.alloc_bytes(b"", 5).is_none());
    // محاذاة ضخمة تتجاوز السعة المتاحة
    assert!(arena.alloc_bytes(b"x", 1usize << 62).is_none());

    assert_eq!(arena.used(), before);
}

#[test]
fn zst_and_empty_slices_consume_zero_bytes_and_respect_alignment() {
    // حتى مع سعة 0 يجب أن ينجح تخصيص ZST والشرائح الفارغة
    let empty_arena = BumpArena::try_with_capacity(0).expect("0B arena");
    let u = empty_arena.alloc(()).expect("unit ZST on 0-cap arena");
    let z = empty_arena
        .alloc(AlignedZst)
        .expect("aligned ZST on 0-cap arena");
    let empty_bytes = empty_arena
        .alloc_bytes(&[], 16)
        .expect("empty slice on 0-cap arena");

    assert_eq!(*u, ());
    assert_eq!(*z, AlignedZst);
    assert_eq!((z as *const AlignedZst as usize) % 64, 0);
    assert!(empty_bytes.is_empty());
    assert_eq!((empty_bytes.as_ptr() as usize) % 16, 0);
    assert_eq!(empty_arena.used(), 0);
    assert!(empty_arena.alloc(1u8).is_none());

    // وحتى عندما تكون الساحة ممتلئة بالكامل يجب أن ينجح تخصيص ZST
    let full = BumpArena::try_with_capacity(4).expect("4B arena");
    let _ = full.alloc_bytes(&[1, 2, 3, 4], 1).unwrap();
    assert_eq!(full.remaining(), 0);
    assert!(full.alloc(1u8).is_none());
    assert!(full.alloc(AlignedZst).is_some());
    assert!(full.alloc_bytes(&[], 8).is_some());
}

#[test]
fn capacity_exhaustion_and_reset_reuse_backing_storage() {
    let mut arena = BumpArena::try_with_capacity(16).expect("16B arena");
    assert_eq!(arena.capacity(), 16);
    assert_eq!(arena.used(), 0);
    assert_eq!(arena.remaining(), 16);

    let first_ptr = {
        let s1 = arena.alloc_bytes(&[0xAA; 10], 1).unwrap();
        let s2 = arena.alloc_bytes(&[0xBB; 6], 1).unwrap();
        assert_eq!(arena.used(), 16);
        assert_eq!(arena.remaining(), 0);
        assert!(arena.alloc(1u8).is_none());
        assert_eq!(s1, &[0xAA; 10]);
        assert_eq!(s2, &[0xBB; 6]);
        s1.as_ptr()
    };

    // بعد سقوط s1 و s2 يسمح مدقّق الاستعارة بـ reset(&mut self) ويعيد استخدام نفس الذاكرة
    arena.reset();
    assert_eq!(arena.used(), 0);
    assert_eq!(arena.remaining(), 16);

    let second = arena.alloc_bytes(b"reused-buffer!!", 1).unwrap();
    assert_eq!(second.as_ptr(), first_ptr);
    assert_eq!(second, b"reused-buffer!!");
}

#[test]
fn bump_arena_is_send() {
    rl_test_utils::assert_send::<BumpArena>();

    let arena = BumpArena::try_with_capacity(32).expect("32B arena");
    let moved_sum = std::thread::spawn(move || {
        let x = arena.alloc(21u64).unwrap();
        let y = arena.alloc(21u64).unwrap();
        *x + *y
    })
    .join()
    .unwrap();
    assert_eq!(moved_sum, 42);
}

#[test]
fn alloc_from_slice_supports_simultaneous_aligned_and_zst_allocations() {
    use level_08_performance::alloc_from;
    use std::mem::MaybeUninit;

    let mut raw = [MaybeUninit::<u8>::uninit(); 160];
    // ابدأ من إزاحة غير محاذية (1 بايت) لإثبات صحة حساب حشو المحاذاة عبر align_offset
    let rest = &mut raw[1..];
    let (a, rest) = alloc_from(rest, 42u64).expect("u64 slot");
    let (b, rest) = alloc_from(rest, 7u32).expect("u32 slot");
    let (z, rest) = alloc_from(rest, AlignedZst).expect("aligned ZST slot");
    let (cl, rest) = alloc_from(
        rest,
        CacheLineAligned {
            tag: 99,
            payload: [3; 56],
        },
    )
    .expect("64B aligned slot");

    *a += 8;
    *b *= 3;
    cl.tag += 1;

    assert_eq!((a as *const u64 as usize) % align_of::<u64>(), 0);
    assert_eq!((b as *const u32 as usize) % align_of::<u32>(), 0);
    assert_eq!(
        (z as *const AlignedZst as usize) % align_of::<AlignedZst>(),
        0
    );
    assert_eq!(
        (cl as *const CacheLineAligned as usize) % align_of::<CacheLineAligned>(),
        0
    );
    assert_eq!((*a, *b, *z, cl.tag), (50, 21, AlignedZst, 100));

    // نفاد السعة يعيد None بأمان، بينما ينجح ZST حتى على شريحة فارغة
    let mut tiny = [MaybeUninit::<u8>::uninit(); 3];
    assert!(alloc_from(&mut tiny, 1u32).is_none());
    let mut empty: [MaybeUninit<u8>; 0] = [];
    let (u, rem) = alloc_from(&mut empty, ()).expect("unit ZST on empty slice");
    assert_eq!(*u, ());
    assert!(rem.is_empty());
    assert!(rest.len() < 160);
}

#[test]
fn try_with_capacity_rejects_overflow_without_panicking() {
    let over_isize = (isize::MAX as usize) + 1;
    assert_eq!(
        BumpArena::try_with_capacity(over_isize).err(),
        Some(ArenaError::CapacityOverflow {
            requested: over_isize,
        })
    );
    assert_eq!(
        BumpArena::try_with_capacity(usize::MAX).err(),
        Some(ArenaError::CapacityOverflow {
            requested: usize::MAX,
        })
    );
    let err_msg = ArenaError::CapacityOverflow {
        requested: usize::MAX,
    }
    .to_string();
    assert!(!err_msg.is_empty());
}
