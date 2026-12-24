#![forbid(unsafe_code)]

//! الدرس 9.4: حزمة أهداف الاختبار العشوائي المستقلة للمستوى 9 (`level-09-fuzz`)
//!
//! تضم هذه الحزمة جميع أهداف الاختبار العشوائي الخام (`&[u8]`) والواعية بالبنية
//! (`#[derive(Arbitrary)]`) والأوراكل التفاضلية (`Differential Oracles`) واختبارات تراجع
//! الـ Corpus الحتمية التي تعمل تحت `cargo test` على Rust المستقر (`rustc 1.100.1+`)،
//! مفصولةً عن حزمة التشفير الإنتاجية [`level_09_crypto_pqc`] لإبقائها خاليةً من `arbitrary`.
//!
//! **ملاحظات تشغيلية لـ `cargo-fuzz`:**
//! - تُبنى أهداف `cargo-fuzz` افتراضيًا مع `overflow-checks = true` حتى في ملفات البناء المُحسَّنة،
//!   مما يحوّل أي فيضان عددي غير مقصود إلى `panic!` يُسجَّل فورًا كعطل.
//! - `cargo-fuzz` (المبني على `libFuzzer` و `ASan`) **لا يكتشف سباقات البيانات (`Data Races`)**؛
//!   لاكتشاف سباقات التزامن استخدم `TSan` (`-Z sanitizer=thread`) أو الفحص الشامل بـ `loom`.

use arbitrary::Unstructured;

pub mod aead;
pub mod binary_vm;
pub mod framing;
pub mod pqc;
pub mod tokens;

pub use aead::{
    AeadMutation, EnvelopeMutation, fuzz_aead_open, fuzz_aead_roundtrip_mutation,
    fuzz_envelope_encryption, fuzz_nonce_sequence,
};
pub use binary_vm::{
    Elf64PhdrMutation, PeSectionMutation, VmInsn, encode_vm_program, fuzz_differential_binary,
    fuzz_elf64_phdrs_structured, fuzz_parse_binary, fuzz_pe_sections_structured, fuzz_run_vm,
    fuzz_vm_structured,
};
pub use framing::{
    BoundedFrameSpec, Opcode, ProtocolError, ProtocolMsg, fuzz_bounded_frame_spec,
    fuzz_frame_decoder, fuzz_parse_raw, fuzz_protocol_msg, fuzz_read_bounded_frame,
    handle_protocol_msg,
};
pub use pqc::{fuzz_ml_dsa_65, fuzz_pqc_kdf};
pub use tokens::fuzz_tokens;

pub(crate) fn take_bounded_bytes<'a>(
    u: &mut Unstructured<'a>,
    max_len: usize,
) -> arbitrary::Result<&'a [u8]> {
    let bound = u.len().min(max_len);
    let len = u.int_in_range(0..=bound)?;
    u.bytes(len)
}

pub(crate) fn take_bounded_string(
    u: &mut Unstructured<'_>,
    max_len: usize,
) -> arbitrary::Result<String> {
    let raw = take_bounded_bytes(u, max_len)?;
    Ok(String::from_utf8_lossy(raw).into_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::tokens::fuzz_tokens_with_outcomes;
    use crate::tokens::tests::{append_structured_claims, build_structured_jws_fuzz_input};
    use level_09_crypto_pqc::{aead, binary_vm, framing, tokens};

    /// عينات عطل حدودية (تحاكي ملفات `fuzz/artifacts/crash-*`) تُحفظ كاختبار تراجع دائم.
    pub(crate) const RAW_REGRESSION_CORPUS: &[&[u8]] = &[
        &[],
        &[0x01],
        &[0x01, 0x00, 0x00],
        &[0x01, 0x00, 0x00, 0x05, 0xAA, 0xBB], // حمولة مقطوعة
        &[0x01, 0x00, 0x04, 0x01, 0xFF],       // طول 1025 > MAX_PAYLOAD
        &[0xFF, 0xFF, 0xFF, 0xFF],             // إصدار غير مدعوم + طول أقصى
        &[0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!'],
        &[0x0A, 0x02, 0xCA, 0xFE],
        // عينات QUIC Varint حدودية (قياسية، غير قياسية، ومقطوعة)
        &[0x00],
        &[0x3F],
        &[0x40, 0x40],
        &[0x7F, 0xFF],
        &[0x80, 0x00, 0x40, 0x00],
        &[0xC0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        &[0x40, 0x3F],                                     // غير قياسي (NonCanonical)
        &[0x80, 0x00, 0x3F, 0xFF],                         // غير قياسي (NonCanonical)
        &[0xC0, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF], // غير قياسي (NonCanonical)
        &[0x80, 0x01, 0x02],                               // مقطوع
    ];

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
        coalesced.extend_from_slice(
            &framing::encode_frame(framing::PROTOCOL_VERSION, 0x02, b"ok").unwrap(),
        );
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

        // 5) اختبار تفاضلي لمداخل مقاطع PE (صالح مع virtual_size == 0، W^X مرفوض، خارج حدود الملف،
        //    تصادم صفحي W^X مع virtual_size == 0، وفيضان تقريب 4 KiB عند 0xFFFF_F800)
        type PeSectionDesc<'a> = (&'a [u8; 8], u32, u32, u32, u32, u32);
        let build_pe_with_sections = |sections: &[PeSectionDesc<'_>]| -> Vec<u8> {
            let headers_end = 80 + 4 + 20 + 112;
            let section_table_end = headers_end + sections.len() * 40;
            let mut pe = vec![0u8; section_table_end + 128];
            pe[0..2].copy_from_slice(b"MZ");
            pe[60..64].copy_from_slice(&80u32.to_le_bytes());
            pe[80..84].copy_from_slice(b"PE\0\0");
            pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
            pe[86..88].copy_from_slice(&(sections.len() as u16).to_le_bytes());
            pe[100..102].copy_from_slice(&112u16.to_le_bytes());
            pe[104..106].copy_from_slice(&binary_vm::PE32_PLUS_OPTIONAL_MAGIC.to_le_bytes());
            pe[136..140].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
            pe[140..144].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
            pe[160..164].copy_from_slice(&0x1_0000u32.to_le_bytes()); // SizeOfImage
            pe[164..168].copy_from_slice(&(section_table_end as u32).to_le_bytes()); // SizeOfHeaders
            for (idx, &(name, vsize, vaddr, raw_size, raw_ptr, chars)) in
                sections.iter().enumerate()
            {
                let s = headers_end + idx * 40;
                pe[s..s + 8].copy_from_slice(name);
                pe[s + 8..s + 12].copy_from_slice(&vsize.to_le_bytes());
                pe[s + 12..s + 16].copy_from_slice(&vaddr.to_le_bytes());
                pe[s + 16..s + 20].copy_from_slice(&raw_size.to_le_bytes());
                pe[s + 20..s + 24].copy_from_slice(&raw_ptr.to_le_bytes());
                pe[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
            }
            pe
        };
        let build_pe_with_section =
            |vsize: u32, vaddr: u32, raw_ptr: u32, raw_size: u32, chars: u32| -> Vec<u8> {
                build_pe_with_sections(&[(b".text\0\0\0", vsize, vaddr, raw_size, raw_ptr, chars)])
            };

        let single_sec_end = (80 + 4 + 20 + 112 + 40) as u32;
        let valid_pe = build_pe_with_section(
            0,
            0x1000,
            single_sec_end,
            32,
            binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_EXECUTE,
        );
        let valid_coff = binary_vm::parse_pe_coff_header(&valid_pe).unwrap();
        assert_eq!(
            binary_vm::parse_pe_section_headers(&valid_pe, &valid_coff)
                .unwrap()
                .len(),
            1
        );
        fuzz_parse_binary(&valid_pe);

        // تداخل صفحة RVA الصفرية ومع SizeOfHeaders متعدد الصفحات يُرفض بـ VirtualHeaderOverlap
        let page0_overlap_pe = build_pe_with_section(
            0,
            0x0000,
            single_sec_end,
            32,
            binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_EXECUTE,
        );
        let page0_coff = binary_vm::parse_pe_coff_header(&page0_overlap_pe).unwrap();
        assert_eq!(
            binary_vm::parse_pe_section_headers(&page0_overlap_pe, &page0_coff),
            Err(binary_vm::PeSectionError::VirtualHeaderOverlap { index: 0 })
        );
        fuzz_parse_binary(&page0_overlap_pe);

        let mut multi_page_soh_pe = build_pe_with_section(
            64,
            0x1000,
            0x1800,
            32,
            binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_EXECUTE,
        );
        multi_page_soh_pe.resize(0x1800 + 128, 0);
        multi_page_soh_pe[164..168].copy_from_slice(&0x1800u32.to_le_bytes());
        let multi_page_coff = binary_vm::parse_pe_coff_header(&multi_page_soh_pe).unwrap();
        assert_eq!(
            binary_vm::parse_pe_section_headers(&multi_page_soh_pe, &multi_page_coff),
            Err(binary_vm::PeSectionError::VirtualHeaderOverlap { index: 0 })
        );
        fuzz_parse_binary(&multi_page_soh_pe);

        let rwx_pe = build_pe_with_section(
            0,
            0x1000,
            single_sec_end,
            32,
            binary_vm::IMAGE_SCN_MEM_READ
                | binary_vm::IMAGE_SCN_MEM_WRITE
                | binary_vm::IMAGE_SCN_MEM_EXECUTE,
        );
        let rwx_coff = binary_vm::parse_pe_coff_header(&rwx_pe).unwrap();
        assert_eq!(
            binary_vm::parse_pe_section_headers(&rwx_pe, &rwx_coff),
            Err(binary_vm::PeSectionError::WritableExecutableSection { index: 0 })
        );
        fuzz_parse_binary(&rwx_pe);

        let oob_pe = build_pe_with_section(
            0,
            0x1000,
            single_sec_end,
            256,
            binary_vm::IMAGE_SCN_MEM_READ,
        );
        let oob_coff = binary_vm::parse_pe_coff_header(&oob_pe).unwrap();
        assert_eq!(
            binary_vm::parse_pe_section_headers(&oob_pe, &oob_coff),
            Err(binary_vm::PeSectionError::SectionOutOfBounds { index: 0 })
        );
        fuzz_parse_binary(&oob_pe);

        let high_rva_pe = build_pe_with_section(
            0x100,
            0xFFFF_F800,
            single_sec_end,
            32,
            binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_EXECUTE,
        );
        let high_rva_coff = binary_vm::parse_pe_coff_header(&high_rva_pe).unwrap();
        assert_eq!(
            binary_vm::parse_pe_section_headers(&high_rva_pe, &high_rva_coff),
            Err(binary_vm::PeSectionError::VirtualAddressOverflow { index: 0 })
        );
        fuzz_parse_binary(&high_rva_pe);

        let two_sec_end = (80 + 4 + 20 + 112 + 80) as u32;
        let zero_vsize_wx_pe = build_pe_with_sections(&[
            (
                b".text\0\0\0",
                0,
                0x1000,
                32,
                two_sec_end,
                binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                0,
                0x1000,
                32,
                two_sec_end + 32,
                binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_WRITE,
            ),
        ]);
        let zero_vsize_coff = binary_vm::parse_pe_coff_header(&zero_vsize_wx_pe).unwrap();
        assert_eq!(
            binary_vm::parse_pe_section_headers(&zero_vsize_wx_pe, &zero_vsize_coff),
            Err(binary_vm::PeSectionError::OverlappingSections {
                first_index: 0,
                second_index: 1,
            })
        );
        fuzz_parse_binary(&zero_vsize_wx_pe);

        // 6) اختبارات تراجع fail-closed لترويسة PE الاختيارية (سحر تالف، أطوال مبتورة 1/2/95/111، و0 مقاطع)
        let build_pe_opt = |num_sections: u16, opt_size: u16, magic: Option<u16>| -> Vec<u8> {
            let opt_start = 80 + 4 + 20;
            let headers_end = opt_start + usize::from(opt_size);
            let section_table_end = headers_end + usize::from(num_sections) * 40;
            let mut pe = vec![0u8; section_table_end + 128];
            pe[0..2].copy_from_slice(b"MZ");
            pe[60..64].copy_from_slice(&80u32.to_le_bytes());
            pe[80..84].copy_from_slice(b"PE\0\0");
            pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
            pe[86..88].copy_from_slice(&num_sections.to_le_bytes());
            pe[100..102].copy_from_slice(&opt_size.to_le_bytes());
            if let Some(m) = magic
                && usize::from(opt_size) >= 2
            {
                pe[opt_start..opt_start + 2].copy_from_slice(&m.to_le_bytes());
            }
            if num_sections > 0 {
                let s = headers_end;
                pe[s..s + 8].copy_from_slice(b".text\0\0\0");
                pe[s + 8..s + 12].copy_from_slice(&64u32.to_le_bytes());
                pe[s + 12..s + 16].copy_from_slice(&0x2000u32.to_le_bytes());
                pe[s + 16..s + 20].copy_from_slice(&32u32.to_le_bytes());
                pe[s + 20..s + 24].copy_from_slice(&(section_table_end as u32).to_le_bytes());
                pe[s + 36..s + 40].copy_from_slice(
                    &(binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_EXECUTE)
                        .to_le_bytes(),
                );
            }
            pe
        };

        for num_sections in [0u16, 1u16] {
            let bad_magic_pe = build_pe_opt(num_sections, 112, Some(0x0107));
            let coff = binary_vm::parse_pe_coff_header(&bad_magic_pe).unwrap();
            assert_eq!(
                binary_vm::parse_pe_section_headers(&bad_magic_pe, &coff),
                Err(binary_vm::PeSectionError::Parse(
                    binary_vm::BinaryParseError::InvalidOptionalHeaderMagic(0x0107)
                ))
            );
            fuzz_parse_binary(&bad_magic_pe);

            for (opt_size, magic) in [
                (1u16, None),
                (2, Some(binary_vm::PE32_OPTIONAL_MAGIC)),
                (95, Some(binary_vm::PE32_OPTIONAL_MAGIC)),
                (111, Some(binary_vm::PE32_PLUS_OPTIONAL_MAGIC)),
            ] {
                let trunc_pe = build_pe_opt(num_sections, opt_size, magic);
                let coff = binary_vm::parse_pe_coff_header(&trunc_pe).unwrap();
                assert_eq!(
                    binary_vm::parse_pe_section_headers(&trunc_pe, &coff),
                    Err(binary_vm::PeSectionError::Parse(
                        binary_vm::BinaryParseError::Truncated
                    ))
                );
                fuzz_parse_binary(&trunc_pe);
            }
        }

        // 7) تغطية حتمية لجميع متغيرات Elf64PhdrMutation الثمانية بترتيبَي Little-Endian و Big-Endian
        for variant in 0u8..8u8 {
            for endian_byte in [0u8, 1u8] {
                let mut seed = vec![variant, endian_byte];
                seed.extend_from_slice(&[
                    0x01, 0x00, 0x02, 0x03, 0x01, 0x01, 0x00, 0x02, 0x01, 0x00,
                ]);
                seed.extend_from_slice(&[0x11; 48]);
                fuzz_elf64_phdrs_structured(&seed);
            }
        }
    }
}
