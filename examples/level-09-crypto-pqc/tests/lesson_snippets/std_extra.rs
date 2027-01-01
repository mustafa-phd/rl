use super::*;

#[test]
fn l91_additional_std_snippets_exercise_wire_flags_mss_and_quic_initial() {
    l91_parse_wire::run();
    assert_eq!(
        l91_parse_wire::parse_wire(&[0x01, 0x02, 0x00, 0x02, b'a', b'b', 0xFF]),
        Some((0x01, 0x02, &b"ab"[..], &[0xFF][..]))
    );
    assert_eq!(l91_parse_wire::parse_wire(&[0x01, 0x02, 0x00, 0x05]), None);

    l91_check_flags::run();
    assert!(l91_check_flags::check_flags(0x0F));
    assert!(!l91_check_flags::check_flags(0x10));

    l91_effective_mss::run();
    assert_eq!(l91_effective_mss::effective_mss(1500, 20, 20), Some(1460));
    assert_eq!(l91_effective_mss::effective_mss(10, 20, 20), None);

    l91_valid_quic_initial::run();
    assert!(l91_valid_quic_initial::valid_quic_initial(
        1200, 1500, 40, 8, 1500
    ));
    assert!(!l91_valid_quic_initial::valid_quic_initial(
        1199, 1500, 40, 8, 1500
    ));
}

#[test]
fn l92b_l93_l94_l95_additional_std_snippets_enforce_security_invariants() {
    use l92b_pinned_alg::{KeyResolveError, PinnedAlg, resolve_key};
    assert_eq!(
        resolve_key(PinnedAlg::EdDsa, PinnedAlg::EdDsa, Some(PinnedAlg::EdDsa)),
        Ok(())
    );
    assert_eq!(
        resolve_key(PinnedAlg::Hs256, PinnedAlg::EdDsa, Some(PinnedAlg::EdDsa)),
        Err(KeyResolveError::AlgorithmMismatch)
    );
    assert_eq!(
        resolve_key(PinnedAlg::EdDsa, PinnedAlg::EdDsa, None),
        Err(KeyResolveError::UnknownKeyId)
    );
    assert_eq!(
        resolve_key(PinnedAlg::EdDsa, PinnedAlg::EdDsa, Some(PinnedAlg::Hs256)),
        Err(KeyResolveError::KeyAlgorithmConflict)
    );

    l93_hndl_urgent_today::run();
    assert!(l93_hndl_urgent_today::hndl_urgent_today(10, 5, 12));
    assert!(!l93_hndl_urgent_today::hndl_urgent_today(1, 2, 12));

    l93_accept_sig_coeffs::run();
    assert!(l93_accept_sig_coeffs::accept_sig_coeffs(
        &[0, 100, -100],
        1000,
        50
    ));
    assert!(!l93_accept_sig_coeffs::accept_sig_coeffs(&[950], 1000, 50));

    use l93_pqc_chain_budget::{CertSigKind, ChainBudgetError, validate_pqc_chain_budget};
    assert_eq!(
        validate_pqc_chain_budget(&[], 4_096),
        Err(ChainBudgetError::EmptyChain)
    );
    assert_eq!(
        validate_pqc_chain_budget(&[CertSigKind::Ed25519], 4_096),
        Err(ChainBudgetError::NoPostQuantumAnchor)
    );
    assert_eq!(
        validate_pqc_chain_budget(&[CertSigKind::MlDsa65, CertSigKind::Ed25519], 4_096),
        Ok(3_373)
    );
    assert_eq!(
        validate_pqc_chain_budget(&[CertSigKind::SlhDsa128s, CertSigKind::MlDsa65], 8_192),
        Err(ChainBudgetError::ExceedsHandshakeBudget {
            total: 11_165,
            limit: 8_192,
        })
    );

    l94_parse_tlv::run();
    assert_eq!(
        l94_parse_tlv::parse_tlv(&[0x0A, 2, 0xCA, 0xFE]),
        Some((0x0A, &[0xCA, 0xFE][..], &[][..]))
    );
    assert_eq!(l94_parse_tlv::parse_tlv(&[0x0A, 5, 0xCA]), None);

    use l95_arith_err::{ArithErr, checked_vm_div};
    let mut fuel = 3;
    assert_eq!(checked_vm_div(&mut fuel, 10, 2), Ok(5));
    assert_eq!(
        checked_vm_div(&mut fuel, i64::MIN, -1),
        Err(ArithErr::IntOverflow)
    );
    assert_eq!(
        checked_vm_div(&mut fuel, 10, 0),
        Err(ArithErr::DivisionByZero)
    );
    assert_eq!(checked_vm_div(&mut fuel, 10, 2), Err(ArithErr::OutOfFuel));

    l95_fuel_error::run();
    assert_eq!(l95_fuel_error::step_fuel(3, 3), Ok(3));
    assert_eq!(
        l95_fuel_error::step_fuel(4, 3),
        Err(l95_fuel_error::FuelError::OutOfFuel)
    );
}

#[test]
fn l95_extracted_parse_elf64_arch_validates_magic_class_endian_and_version() {
    l95_parse_elf64_arch::run();
    let mut elf = [0u8; 64];
    elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(l95_parse_elf64_arch::parse_elf64_arch(&elf), Some(0xB7));

    elf[20] = 2;
    assert_eq!(l95_parse_elf64_arch::parse_elf64_arch(&elf), None);
    assert_eq!(l95_parse_elf64_arch::parse_elf64_arch(&elf[..63]), None);
}

#[test]
fn l95_extracted_slice_phdrs_rejects_overlap_bad_size_and_overflow() {
    l95_slice_phdrs::run();
    let img = [0u8; 176];
    assert_eq!(l95_slice_phdrs::slice_phdrs(&img, 0, 56, 0), Some(&[][..]));
    assert_eq!(l95_slice_phdrs::slice_phdrs(&img, 63, 56, 1), None);
    assert_eq!(l95_slice_phdrs::slice_phdrs(&img, 64, 55, 1), None);
    assert_eq!(l95_slice_phdrs::slice_phdrs(&img, 64, 56, 3), None);
}

#[test]
fn l95_extracted_check_pt_load_enforces_wx_filesz_and_bounds() {
    l95_check_pt_load::run();
    assert!(l95_check_pt_load::check_pt_load(6, 0, 64, 128, 64));
    assert!(!l95_check_pt_load::check_pt_load(3, 0, 64, 64, 64));
    assert!(!l95_check_pt_load::check_pt_load(4, 0, 65, 64, 128));
    assert!(!l95_check_pt_load::check_pt_load(4, 100, 64, 64, 150));
}
