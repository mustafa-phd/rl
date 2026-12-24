use level_09_crypto_pqc::{aead, binary_vm, framing, tokens};
use level_09_fuzz::*;

/// عينات عطل حدودية (تحاكي ملفات `fuzz/artifacts/crash-*`) تُحفظ كاختبار تراجع دائم.
mod common;
use common::RAW_REGRESSION_CORPUS;

/// عينات حدودية لمحلّلات الرموز (بايتات غير صالحة UTF-8، وتنسيقات JWS/PASETO/PKCE مشوّهة).
const TOKEN_REGRESSION_CORPUS: &[&[u8]] = &[
    &[],
    &[0xFF, 0xFE, b'.', 0x80, b'.', 0xC0],
    b"..",
    b"a.b",
    b"a.b.c.d",
    b"eyJhbGciOiJub25lIiwia2lkIjoiaHMifQ.e30.",
    b"v4.local.",
    b"v2.local.abc",
    b"v4.local.AAAA.BBBB",
    b"too-short:challenge",
    b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk:E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    b"https://[2001:db8::1]/jwks.json",
    b"https://[2001:db8::1]:8443/jwks.json",
    b"https://[2001:db8::1/jwks.json",
    b"443",
    b"0443",
    b"application/at+jwt",
    br#"{"alg":" none ","typ":"JWT"}"#,
    br#"{"alg":"","typ":"JWT"}"#,
    br#"{"alg":"EdDSA","typ":"at+jwt","kid":"key-1","jku":"https://[2001:db8::1]/jwks.json"}"#,
];

/// عينات حدودية لمحلّلات ELF64/PE وآلة البايت كود (تشمل الحلقات اللانهائية والفيضان).
const BINARY_AND_VM_CORPUS: &[&[u8]] = &[
    &[],
    b"\x7fELF",
    b"MZ\x00\x00",
    &[binary_vm::OP_HALT],
    &[binary_vm::OP_JMP, 0], // حلقة لا نهائية يوقفها سقف الوقود
    &[
        binary_vm::OP_PUSH_U8,
        10,
        binary_vm::OP_PUSH_U8,
        32,
        binary_vm::OP_ADD,
        binary_vm::OP_HALT,
    ],
    &[
        binary_vm::OP_PUSH_I64,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0x7F,
        binary_vm::OP_PUSH_U8,
        1,
        binary_vm::OP_ADD,
        binary_vm::OP_HALT,
    ],
    &[binary_vm::OP_PUSH_U8], // معامل مقطوع
    &[
        binary_vm::OP_PUSH_U8,
        42,
        binary_vm::OP_STORE,
        0,
        binary_vm::OP_LOAD,
        0,
        binary_vm::OP_HOST_EMIT,
        binary_vm::OP_LOAD,
        0,
        binary_vm::OP_HALT,
    ],
    &[binary_vm::OP_LOAD, 200, binary_vm::OP_HALT], // خارج حدود MAX_MEM
];

#[test]
fn raw_corpus_regression_never_panics() {
    for sample in RAW_REGRESSION_CORPUS {
        fuzz_parse_raw(sample);
        fuzz_frame_decoder(sample);
    }

    // إطاران ملتصقان صالحان لاختبار مسار فك التجميع التراكمي في FrameDecoder
    let mut coalesced = framing::encode_frame(framing::PROTOCOL_VERSION, 0x01, b"hi").unwrap();
    coalesced
        .extend_from_slice(&framing::encode_frame(framing::PROTOCOL_VERSION, 0x02, b"ok").unwrap());
    fuzz_frame_decoder(&coalesced);

    // اختبار تراجع للأعلام المحجوزة وفيضان الإطارات الفارغة في FrameDecoder
    fuzz_frame_decoder(&[framing::PROTOCOL_VERSION, 0x80, 0x00, 0x02, b'a', b'b']);
    let empty_frame = framing::encode_frame(framing::PROTOCOL_VERSION, 0x00, b"").unwrap();
    let mut empty_flood = Vec::new();
    for _ in 0..=framing::DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES {
        empty_flood.extend_from_slice(&empty_frame);
    }
    fuzz_frame_decoder(&empty_flood);

    for sample in TOKEN_REGRESSION_CORPUS {
        fuzz_tokens(sample);
        fuzz_aead_open(sample);
    }

    // عينات AEAD صالحة ومشوَّهة لاختبار مسار النجاح والفشل في fuzz_aead_open
    let mut aead_sealer = aead::AeadSealer::new(
        aead::SecretKey::new([0x42u8; 32]),
        aead::SecretKeyBytes::new([0x01u8; 12]),
    );
    let (valid_aead, _) = aead_sealer.seal(b"", b"hello").unwrap();
    fuzz_aead_open(&valid_aead);
    let mut tampered_aead = valid_aead;
    tampered_aead[0] ^= 0x01;
    fuzz_aead_open(&tampered_aead);

    // عينات رموز صالحة (JWS HS256 و PASETO v4.local) للتأكد من مسار النجاح في fuzz_tokens
    let jws_key = tokens::Hs256Key::new([0x5Au8; 32]);
    let claims = tokens::JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: tokens::JwtAudience::from("billing-api"),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
        jti: None,
    };
    let valid_jws =
        tokens::sign_jws_hs256_with_typ(&jws_key, "hs256-key-2026-q1", Some("at+jwt"), &claims)
            .unwrap();
    fuzz_tokens(valid_jws.as_bytes());

    let paseto_key = tokens::PasetoLocalKey::new([0x77u8; 32]);
    let valid_paseto = tokens::seal_paseto_v4_local(
        &paseto_key,
        tokens::PasetoLocalOutboundNonce::from_bytes([0x12u8; 32]),
        b"payload",
        b"footer",
        b"",
    )
    .unwrap();
    fuzz_tokens(valid_paseto.as_bytes());

    for sample in BINARY_AND_VM_CORPUS {
        fuzz_parse_binary(sample);
        fuzz_run_vm(sample);
    }

    // عينات ELF64 و PE/COFF صالحة ومشوَّهة للتأكد من تطابق الاختبار التفاضلي
    let mut valid_elf = vec![0u8; 120];
    valid_elf[0..4].copy_from_slice(b"\x7fELF");
    valid_elf[4] = 2;
    valid_elf[5] = 1;
    valid_elf[6] = 1;
    valid_elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    valid_elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    valid_elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    valid_elf[52..54].copy_from_slice(&(binary_vm::ELF64_HEADER_LEN as u16).to_le_bytes());
    valid_elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    valid_elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    fuzz_parse_binary(&valid_elf);

    let mut bad_elf_ver = valid_elf.clone();
    bad_elf_ver[6] = 0;
    fuzz_parse_binary(&bad_elf_ver);

    // عينة ELF64 يتداخل فيها e_phoff مع الترويسة الثابتة (< 64) يجب أن تتطابق مع المحلّل المرجعي
    let mut overlap_phoff_elf = valid_elf;
    overlap_phoff_elf[32..40].copy_from_slice(&8u64.to_le_bytes());
    assert_eq!(
        binary_vm::parse_elf64_header(&overlap_phoff_elf),
        Err(binary_vm::BinaryParseError::OverlappingHeaderRegion)
    );
    fuzz_parse_binary(&overlap_phoff_elf);

    let mut valid_pe = vec![0u8; 128];
    valid_pe[0..2].copy_from_slice(b"MZ");
    valid_pe[60..64].copy_from_slice(&80u32.to_le_bytes());
    valid_pe[80..84].copy_from_slice(b"PE\0\0");
    valid_pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
    fuzz_parse_binary(&valid_pe);
    fuzz_parse_binary(&valid_pe[..96]); // ترويسة COFF مقطوعة

    // عينة PE يتداخل فيها e_lfanew مع ترويسة DOS (< 64) يجب أن يرفضها المحلّل والمرجع معًا
    for bad_lfanew in [16usize, 63usize] {
        let mut overlap_pe = vec![0u8; 128];
        overlap_pe[0..2].copy_from_slice(b"MZ");
        overlap_pe[bad_lfanew..bad_lfanew + 4].copy_from_slice(b"PE\0\0");
        overlap_pe[60..64].copy_from_slice(&(bad_lfanew as u32).to_le_bytes());
        assert_eq!(
            binary_vm::parse_pe_coff_header(&overlap_pe),
            Err(binary_vm::BinaryParseError::OverlappingHeaderRegion)
        );
        fuzz_parse_binary(&overlap_pe);
    }
}

#[test]
fn structured_arbitrary_corpus_regression_is_deterministic_and_panic_free() {
    // توليد حتمي لـ 256 عينة بايتات (xorshift64 ثابت البذرة) لتشغيلها في cargo test العادي
    let mut seed: u64 = 0x5EED_CAFE_1234_5678;
    let mut buf = [0u8; 128];

    for case in 0..256usize {
        let len = case % buf.len();
        for byte in &mut buf[..len] {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *byte = (seed & 0xFF) as u8;
        }
        fuzz_parse_raw(&buf[..len]);
        fuzz_frame_decoder(&buf[..len]);
        fuzz_read_bounded_frame(&buf[..len]);
        fuzz_pqc_kdf(&buf[..len]);
        fuzz_tokens(&buf[..len]);
        fuzz_aead_open(&buf[..len]);
        fuzz_aead_roundtrip_mutation(&buf[..len]);
        fuzz_envelope_encryption(&buf[..len]);
        fuzz_nonce_sequence(&buf[..len]);
        if case < 4 {
            fuzz_ml_dsa_65(&buf[..len]);
        }
        fuzz_protocol_msg(&buf[..len]);
        fuzz_bounded_frame_spec(&buf[..len]);
        fuzz_parse_binary(&buf[..len]);
        fuzz_elf64_phdrs_structured(&buf[..len]);
        fuzz_pe_sections_structured(&buf[..len]);
        fuzz_run_vm(&buf[..len]);
        fuzz_vm_structured(&buf[..len]);
    }
}
