#![forbid(unsafe_code)]

use ex_09_constant_time::{
    DEFAULT_MAX_TOKEN_AGE_SECS, ElfError, Endianness, FrameError, JwtAudienceView, JwtClaimsView,
    JwtHeaderView, JwtPolicy, Op, PROTOCOL_VERSION, SecretBuf, TlvError, TokenValidationError, Vm,
    ct_eq, ct_select, ct_verify_pkce_s256_digest, fuzz_parse_tlv, parse_bounded_frame,
    parse_elf64_magic_and_class, validate_jwt_claims, validate_jwt_header, zeroize_bytes,
};
fn build_valid_elf64_header() -> [u8; 64] {
    let mut raw = [0u8; 64];
    raw[0..4].copy_from_slice(b"\x7fELF");
    raw[4] = 2; // 64-bit
    raw[5] = 1; // Little-Endian
    raw[6] = 1; // EI_VERSION
    raw[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    raw[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // x86_64
    raw[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT
    raw[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // entry_point
    raw[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize = 64
    raw
}

rl_alloc_counter::allocation_budget_suite! {
    test ex_09_constant_time_allocation_budgets {
    let eq_ok = ALLOC.assert_zero_allocs("ct_eq(equal)", || ct_eq(b"hmac-tag-1", b"hmac-tag-1"));
    assert!(eq_ok);

    let selected = ALLOC.assert_zero_allocs("ct_select", || ct_select(1, 0xAA, 0x55));
    assert_eq!(selected, 0xAA);

    let frame = [PROTOCOL_VERSION, 0x01, 0x00, 0x03, b'o', b'k', b'!'];
    let (parsed, rest) = ALLOC
        .assert_zero_allocs("parse_bounded_frame(valid)", || parse_bounded_frame(&frame))
        .expect("valid frame should parse");
    assert_eq!(parsed.payload(), b"ok!");
    assert!(rest.is_empty());

    let truncated = ALLOC.assert_zero_allocs("parse_bounded_frame(truncated)", || {
        parse_bounded_frame(&[PROTOCOL_VERSION, 0x00])
    });
    assert_eq!(truncated, Err(FrameError::Truncated));

    let valid_header = JwtHeaderView {
        alg: "HS256",
        kid: "key-2026.v1",
    };
    let header_ok = ALLOC.assert_zero_allocs("validate_jwt_header(valid)", || {
        validate_jwt_header(&valid_header, "key-2026.v1")
    });
    assert_eq!(header_ok, Ok(()));

    let bad_alg_header = JwtHeaderView {
        alg: "none",
        kid: "key-2026.v1",
    };
    let header_err = ALLOC.assert_zero_allocs("validate_jwt_header(error)", || {
        validate_jwt_header(&bad_alg_header, "key-2026.v1")
    });
    assert_eq!(header_err, Err(TokenValidationError::UnsupportedAlgorithm));

    let policy = JwtPolicy::try_new(
        "https://idp.internal",
        "orders-api",
        2_000,
        30,
        DEFAULT_MAX_TOKEN_AGE_SECS,
    )
    .expect("valid JwtPolicy");
    let valid_claims = JwtClaimsView {
        iss: "https://idp.internal",
        aud: JwtAudienceView::Single("orders-api"),
        exp: 2_100,
        nbf: Some(1_950),
        iat: Some(1_950),
    };
    let claims_ok = ALLOC.assert_zero_allocs("validate_jwt_claims(valid)", || {
        validate_jwt_claims(&valid_claims, &policy)
    });
    assert_eq!(claims_ok, Ok(()));

    let expired_claims = JwtClaimsView {
        exp: 1_900,
        nbf: Some(1_800),
        iat: Some(1_800),
        ..valid_claims
    };
    let claims_err = ALLOC.assert_zero_allocs("validate_jwt_claims(error)", || {
        validate_jwt_claims(&expired_claims, &policy)
    });
    assert_eq!(claims_err, Err(TokenValidationError::TokenExpired));

    let expected_digest = [0x42u8; 32];
    let wrong_digest = [0x24u8; 32];
    let pkce_ok = ALLOC.assert_zero_allocs("ct_verify_pkce_s256_digest(valid)", || {
        ct_verify_pkce_s256_digest(&expected_digest, &expected_digest)
    });
    assert!(pkce_ok);

    let pkce_err = ALLOC.assert_zero_allocs("ct_verify_pkce_s256_digest(error)", || {
        ct_verify_pkce_s256_digest(&wrong_digest, &expected_digest)
    });
    assert!(!pkce_err);

    let elf_raw = build_valid_elf64_header();
    let elf_summary = ALLOC
        .assert_zero_allocs("parse_elf64_magic_and_class(valid)", || {
            parse_elf64_magic_and_class(&elf_raw)
        })
        .expect("valid ELF64 header should parse");
    assert_eq!(elf_summary.endianness, Endianness::Little);

    let elf_err = ALLOC.assert_zero_allocs("parse_elf64_magic_and_class(error)", || {
        parse_elf64_magic_and_class(&[0x7f, b'E', b'L'])
    });
    assert_eq!(elf_err, Err(ElfError::Truncated));

    let tlv_empty = ALLOC.assert_zero_allocs("fuzz_parse_tlv(empty)", || fuzz_parse_tlv(b""));
    assert_eq!(tlv_empty, Ok(Vec::new()));

    let tlv_trunc = ALLOC.assert_zero_allocs("fuzz_parse_tlv(truncated)", || {
        fuzz_parse_tlv(&[0x01, 0x00])
    });
    assert_eq!(tlv_trunc, Err(TlvError::Truncated));

    let secret_a = SecretBuf::new([0xAAu8; 32]);
    let secret_b = SecretBuf::new([0xBBu8; 32]);
    let secret_eq = ALLOC.assert_zero_allocs("SecretBuf::constant_time_eq(equal)", || {
        secret_a.constant_time_eq(&secret_a)
    });
    assert!(secret_eq);
    let secret_neq = ALLOC.assert_zero_allocs("SecretBuf::constant_time_eq(diff)", || {
        secret_a.constant_time_eq(&secret_b)
    });
    assert!(!secret_neq);

    let mut scratch = [0x5Au8; 32];
    ALLOC.assert_zero_allocs("zeroize_bytes", || zeroize_bytes(&mut scratch));
    assert_eq!(scratch, [0u8; 32]);

    let mut vm = Vm::new();
    let vm_program = [Op::Push(19), Op::Push(23), Op::Add, Op::Halt];
    let vm_res = ALLOC.assert_zero_allocs("Vm::exec_bounded", || {
        vm.exec_bounded(&vm_program, 16)
    });
    assert_eq!(vm_res, Ok(42));
}
}
