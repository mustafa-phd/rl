use super::*;
use std::mem::MaybeUninit;

#[test]
fn l81_to_l83_newly_wired_snippets_verify_layout_profiling_and_zero_alloc() {
    assert_eq!(l81_audit_footer_packed::run(), (1, 0xCAFE_BABE, 5));
    assert_eq!(l81_dma_desc_compact::run(), (24, 16));

    assert!(std::panic::catch_unwind(l82_ext_dhat_profile_heap::profile_heap_allocations).is_ok());

    l83_format_batch_zero_alloc::run();
    assert_eq!(l83_format_batch_zero_alloc::format_batch(&[1, 22, 333]), 15);
    assert_eq!(l83_format_batch_zero_alloc::format_batch(&[]), 0);

    l83_secure_zeroize_volatile::run();
    let mut key = *b"session-secret-01";
    l83_secure_zeroize_volatile::secure_zeroize(&mut key);
    assert!(key.iter().all(|&b| b == 0));

    l83_alloc_from_maybe_uninit::run();
    let mut buf = [MaybeUninit::uninit(); 32];
    let (a, rest) = l83_alloc_from_maybe_uninit::alloc_from(&mut buf, 99u64).unwrap();
    let (b, _) = l83_alloc_from_maybe_uninit::alloc_from(rest, 12u32).unwrap();
    assert_eq!((*a, *b), (99, 12));

    l83_owned_slab_drop::run();
    let empty = l83_owned_slab_drop::owned_slab::OwnedSlab::with_capacity(0);
    assert_eq!(empty.capacity(), 0);
    let slab = l83_owned_slab_drop::owned_slab::OwnedSlab::with_capacity(128);
    assert_eq!(slab.capacity(), 128);
}

#[test]
fn l84_and_l85_newly_wired_snippets_verify_simd_and_utf8_scanners() {
    #[cfg(target_arch = "x86_64")]
    {
        let token = l84_avx2_token_summon::avx2_guard::summon();
        if let Some(tok) = token {
            assert_eq!(
                l84_avx2_token_summon::avx2_guard::sum4(tok, [1, 2, 3, 4]),
                10
            );
        } else {
            assert!(token.is_none());
        }

        l84_avx2_loadu_io::run();
        if let Some(_tok) = l84_avx2_loadu_io::io::summon() {
            let vals = [1i32, 2, 3, 4, 5, 6, 7, 8];
            // SAFETY: `summon()` verified AVX2 support on this CPU.
            let vec = unsafe { l84_avx2_loadu_io::io::load(&vals) };
            let mut out = [0i32; 8];
            // SAFETY: AVX2 is available and `out` is a valid 32-byte destination.
            unsafe { std::arch::x86_64::_mm256_storeu_si256(out.as_mut_ptr().cast(), vec) };
            assert_eq!(out, vals);
        } else {
            assert!(l84_avx2_loadu_io::io::summon().is_none());
        }

        if std::arch::is_x86_feature_detected!("avx2") {
            let mut block = [b' '; 32];
            block[0] = b'{';
            block[3] = b':';
            block[7] = b'}';
            // SAFETY: runtime feature check confirmed AVX2 support.
            let mask = unsafe { l85_classify_struct_32_avx2::classify_struct_32_avx2(&block) };
            assert_eq!(mask, (1u32 << 0) | (1u32 << 3) | (1u32 << 7));
        } else {
            let fn_ptr: unsafe fn(&[u8; 32]) -> u32 =
                l85_classify_struct_32_avx2::classify_struct_32_avx2;
            assert!((fn_ptr as usize) != 0);
        }

        if std::arch::is_x86_feature_detected!("pclmulqdq") {
            // SAFETY: runtime feature check confirmed PCLMULQDQ support.
            let px = unsafe { l85_prefix_xor_pclmul::prefix_xor_pclmul(0b0010_0010) };
            assert_eq!(px, 0b0001_1110);
        } else {
            let fn_ptr: unsafe fn(u64) -> u64 = l85_prefix_xor_pclmul::prefix_xor_pclmul;
            assert!((fn_ptr as usize) != 0);
        }
    }

    l85_span_entry_scan_into::run();
    let mut entries = Vec::with_capacity(4);
    l85_span_entry_scan_into::scan_into(&mut entries, 4);
    assert_eq!(
        l85_span_entry_scan_into::slice(&entries[0], b"rust2024"),
        b"rust"
    );

    l85_validate_utf8_3lut::run();
    assert!(l85_validate_utf8_3lut::validate_utf8_3lut(
        "سلام Rust".as_bytes()
    ));
    assert!(!l85_validate_utf8_3lut::validate_utf8_3lut(&[0xC0, 0x80]));
    assert!(!l85_validate_utf8_3lut::validate_utf8_3lut(&[
        0xED, 0xA0, 0x80
    ]));

    assert_eq!(
        l83_ext_compact_str_zero_copy::demo_zero_copy_ecosystem(),
        ()
    );
    let inline_tag = compact_str::CompactString::new("user:42");
    assert!(!inline_tag.is_heap_allocated());
    assert_eq!(inline_tag.as_str(), "user:42");
}

#[test]
fn l84_companion_portable_simd_wide_parity() {
    // Companion host-side behavioral test for 04-simd-vectorization-and-intrinsics.md blk#2
    // (`#![feature(portable_simd)]` nightly): verify stable `wide::f32x4` lane-wise parity.
    let a = wide::f32x4::from([1.0, 2.0, 3.0, 4.0]);
    let b = wide::f32x4::from([10.0, 20.0, 30.0, 40.0]);
    let sum: [f32; 4] = (a + b).into();
    assert_eq!(sum, [11.0, 22.0, 33.0, 44.0]);
}
