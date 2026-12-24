use super::*;

#[cfg(target_arch = "x86_64")]
#[test]
fn x86_capability_tokens_are_zero_sized_and_roundtrip_i32x8() {
    assert_eq!(std::mem::size_of::<Avx2Token>(), 0);
    assert_eq!(std::mem::size_of::<PclmulToken>(), 0);
    assert_eq!(std::mem::size_of::<Avx2PclmulToken>(), 0);

    if let Some(_token) = Avx2Token::summon() {
        #[target_feature(enable = "avx2")]
        fn roundtrip(src: &[i32; 8]) -> [i32; 8] {
            let v = load_i32x8(src);
            let mut out = [0i32; 8];
            store_i32x8(&mut out, v);
            out
        }

        let input = [1, -2, 3, -4, i32::MAX, i32::MIN, 0, 42];
        // SAFETY: `_token: Avx2Token` يثبت توفر `avx2` وقت التشغيل.
        let got = unsafe { roundtrip(&input) };
        assert_eq!(got, input);

        #[target_feature(enable = "avx2")]
        fn broadcast_bytes(lane: &[u8; 16]) -> [u8; 32] {
            let v = broadcast_lut_128(lane);
            let mut out = [0i32; 8];
            store_i32x8(&mut out, v);
            let mut bytes = [0u8; 32];
            for (dst, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(out) {
                *dst = word.to_le_bytes();
            }
            bytes
        }

        let lane: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(11) ^ 0x5A);
        // SAFETY: `_token: Avx2Token` يثبت توفر `avx2` وقت التشغيل.
        let broadcast = unsafe { broadcast_bytes(&lane) };
        assert_eq!(&broadcast[..16], &lane);
        assert_eq!(&broadcast[16..], &lane);
    }

    if let Some(pclmul) = PclmulToken::summon() {
        for mask in [0u64, 1, u64::MAX, 0x0123_4567_89AB_CDEF, 1u64 << 63] {
            assert_eq!(
                pclmul.prefix_xor_u64(mask),
                crate::scanner::prefix_xor_u64(mask)
            );
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[test]
fn aarch64_capability_tokens_are_zero_sized_and_roundtrip_i32x8() {
    assert_eq!(std::mem::size_of::<NeonToken>(), 0);
    assert_eq!(std::mem::size_of::<NeonPmullToken>(), 0);

    if let Some(_token) = NeonToken::summon() {
        #[target_feature(enable = "neon")]
        fn roundtrip(src: &[i32; 8]) -> [i32; 8] {
            let v = load_i32x8(src);
            let mut out = [0i32; 8];
            store_i32x8(&mut out, v);
            out
        }

        let input = [1, -2, 3, -4, i32::MAX, i32::MIN, 0, 42];
        // SAFETY: `_token: NeonToken` يثبت توفر `neon` وقت التشغيل.
        let got = unsafe { roundtrip(&input) };
        assert_eq!(got, input);
    }
}
