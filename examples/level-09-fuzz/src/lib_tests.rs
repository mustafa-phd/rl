use super::*;
use crate::tokens::fuzz_tokens_with_outcomes;
use crate::tokens::tests::{append_structured_claims, build_structured_jws_fuzz_input};
use level_09_crypto_pqc::{binary_vm, tokens};

#[test]
fn fuzz_envelope_aead_mutation_vm_structured_and_jti_regressions() {
    // 1) تغطية جميع طفرات التشفير المغلَّف (seal_record / open_record)
    for mut_variant in 0u8..=10u8 {
        let mut input = vec![0x42u8; 32]; // master_secret
        input.extend_from_slice(&7u32.to_le_bytes()); // slot_id
        input.extend_from_slice(&3u32.to_le_bytes()); // key_version
        input.push(mut_variant); // EnvelopeMutation variant
        input.push(6); // record_id len
        input.extend_from_slice(b"rec-01");
        input.push(11); // plaintext len
        input.extend_from_slice(b"secret-body");
        fuzz_envelope_encryption(&input);
    }

    // 2) تغطية جميع طفرات AEAD (نص مشفّر، وسم GCM، nonce، AAD، مفتاح خاطئ)
    for mut_variant in 0u8..=5u8 {
        let mut input = vec![0x24u8; 32]; // key_bytes
        input.extend_from_slice(&[0x11u8; 12]); // static_iv
        input.push(mut_variant); // AeadMutation variant
        input.extend_from_slice(&[0x03, 0x00, 0x05]); // index + mask bytes
        input.push(4); // aad len
        input.extend_from_slice(b"hdr1");
        input.push(10); // plaintext len
        input.extend_from_slice(b"hello-aead");
        fuzz_aead_roundtrip_mutation(&input);
    }

    // 3) تغطية تسلسلات VmInsn المهيكَلة (صالحة مع قفزات وعمليات حسابية، وخارجة عن حدود الذاكرة)
    let valid_insns = [
        VmInsn::PushU8(10),
        VmInsn::PushU8(32),
        VmInsn::Add,
        VmInsn::Store(0),
        VmInsn::Load(0),
        VmInsn::HostEmit,
        VmInsn::Load(0),
        VmInsn::Halt,
    ];
    let encoded_valid = encode_vm_program(&valid_insns, true, true);
    let prog = binary_vm::VerifiedProgram::verify(&encoded_valid).unwrap();
    let (top, out) = prog.execute(100, binary_vm::CAP_EMIT).unwrap();
    assert_eq!(top, 42);
    assert_eq!(out.as_slice(), &[42]);

    let oob_slot_insns = [VmInsn::PushU8(1), VmInsn::Store(99), VmInsn::Halt];
    let encoded_oob = encode_vm_program(&oob_slot_insns, true, false);
    assert_eq!(
        binary_vm::VerifiedProgram::verify(&encoded_oob),
        Err(binary_vm::VmError::MemoryOutOfBounds)
    );
    fuzz_vm_structured(&[1, 1, 8, 1, 5, 1, 7, 3, 10, 0, 11, 0, 12, 11, 0, 0]);
    fuzz_vm_structured(&[1, 0, 3, 1, 5, 10, 99, 0]);

    // 4) تغطية حقل jti مأهول في fuzz_tokens (إزالة jti: None الثابت)
    let mut jti_case = build_structured_jws_fuzz_input(
        0,
        1,
        1,
        0,
        0,
        0,
        1,
        true,
        false,
        1_750_000_100,
        true,
        15,
        false,
        true,
        15,
        true,
        true,
        3_600,
        true,
    );
    append_structured_claims(
        &mut jti_case,
        true,
        0,
        None,
        b"u-jti",
        Some(1_750_000_000),
        1_750_000_600,
        None,
    );
    jti_case.push(1); // jti = Some(...)
    jti_case.push(9); // len = 9
    jti_case.extend_from_slice(b"jti-42-ab");
    assert_eq!(
        fuzz_tokens_with_outcomes(&jti_case),
        Some(Ok(tokens::JwtClaims {
            sub: "u-jti".to_string(),
            iss: "https://auth.example.internal".to_string(),
            aud: tokens::JwtAudience::Single("billing-api".to_string()),
            iat: Some(1_750_000_000),
            exp: 1_750_000_600,
            nbf: None,
            jti: Some("jti-42-ab".to_string()),
        }))
    );

    // 5) تغطية حتمية لجميع متغيرات Elf64PhdrMutation الثمانية بترتيبَي Little-Endian و Big-Endian
    for variant in 0u8..8u8 {
        for endian_byte in [0u8, 1u8] {
            let mut seed = vec![variant, endian_byte];
            seed.extend_from_slice(&[0x01, 0x00, 0x02, 0x03, 0x01, 0x01, 0x00, 0x02, 0x01, 0x00]);
            seed.extend_from_slice(&[0x11; 48]);
            fuzz_elf64_phdrs_structured(&seed);
        }
    }
}

#[test]
fn fuzz_tokens_covers_hex_base64url_and_safe_jwt_header_regressions() {
    // 1) نص ست عشري صالح بطول 32 حرفًا (16 بايت) و64 حرفًا (32 بايت) + حروف غير ست عشرية
    fuzz_tokens(b"00112233445566778899aabbccddeeff");
    fuzz_tokens(b"00112233445566778899AABBCCDDEEFF0123456789abcdef0123456789ABCDEF");
    fuzz_tokens(b"not-hex-!@#$%^&*()");

    // 2) نص Base64url صالح ومشوَّه (مع حشو '=')
    fuzz_tokens(b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0xIn0");
    fuzz_tokens(b"YWJj=");

    // 3) مدخلات مهيكَلة (>= 36 بايت) تمرّن SafeJwtHeader::{with_typ, with_kid, try_from_header}
    //    بكل من المسارات الصالحة (HS256 + kid/typ صالحين) والمرفوضة (alg=none وjku/x5u/crit)
    for (alg_sel, flags) in [
        (0u8, 0x03u8), // HS256 + kid + typ
        (2u8, 0x03u8), // none + kid + typ
        (0u8, 0x07u8), // HS256 + jku
        (0u8, 0x1Fu8), // HS256 + kid + typ + jku + x5u + crit
    ] {
        let mut seed = vec![alg_sel, flags];
        // typ = "at+jwt", kid = "key-2026-01"
        seed.push(6);
        seed.extend_from_slice(b"at+jwt");
        seed.push(11);
        seed.extend_from_slice(b"key-2026-01");
        seed.extend_from_slice(&[b'a'; 32]);
        fuzz_tokens(&seed);
    }

    // 4) مسار ترويسة JSON مشفّرة بـ Base64url تفك عبر decode_jwt_header وتمرّر إلى try_from_header
    fuzz_tokens(b"{\"alg\":\"HS256\",\"kid\":\"key-01\",\"typ\":\"JWT\"}");
    fuzz_tokens(b"{\"alg\":\"none\",\"kid\":\"../../etc/passwd\"}");
}
