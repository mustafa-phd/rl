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
        for (idx, &(name, vsize, vaddr, raw_size, raw_ptr, chars)) in sections.iter().enumerate() {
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
                &(binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_EXECUTE).to_le_bytes(),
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
            seed.extend_from_slice(&[0x01, 0x00, 0x02, 0x03, 0x01, 0x01, 0x00, 0x02, 0x01, 0x00]);
            seed.extend_from_slice(&[0x11; 48]);
            fuzz_elf64_phdrs_structured(&seed);
        }
    }
}
