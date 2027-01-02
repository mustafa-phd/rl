//! اختبارات تكامل وتدقيق أمني للمستوى 9 (`ex-09-constant-time`):
//! 1. الاختبار التفاضلي (`Differential Testing`) لدالة `fuzz_parse_tlv` مقابل المحلّل المرجعي
//!    الخارجي `oracle_parse_tlv` (المُخرَج من `src/fuzzing.rs` حتى لا يبقى حل مرجعي داخل ملف المتعلّم).
//! 2. عقود `DrillContract` تصريحية لمكافحة الاختصارات غير الآمنة في `src/lib.rs` و`src/tokens.rs`
//!    و`src/milestone.rs` (الثبات الزمني، التصفير المتطاير، حماية فيضان `PAE`، وتدفق الأسرار).

#![cfg(test)]
#![forbid(unsafe_code)]

use ex_09_constant_time::{MAX_TLV_RECORDS, TlvError, fuzz_parse_tlv};
use std::fs;
use std::path::Path;

#[path = "tlv_differential/contracts.rs"]
mod contracts;
#[path = "tlv_differential/gateway_self_checks.rs"]
mod gateway_self_checks;

use self::contracts::{
    assert_contract_self_checks, assert_crate_compile_fail_probes, binary_vm_contract,
    framing_contract, fuzzing_contract, lib_contract, milestone_contract, pqc_contract,
    tokens_contract,
};
use self::gateway_self_checks::assert_gateway_contract_self_checks;

/// محلّل مرجعي خارجي (`Reference Oracle`) للاختبار التفاضلي لدالة `fuzz_parse_tlv`.
fn oracle_parse_tlv(input: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, TlvError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        if out.len() == MAX_TLV_RECORDS {
            return Err(TlvError::TooManyRecords);
        }
        let hdr_end = pos.checked_add(3).ok_or(TlvError::Truncated)?;
        if hdr_end > input.len() {
            return Err(TlvError::Truncated);
        }
        let tag = input[pos];
        let len = usize::from(u16::from_be_bytes([input[pos + 1], input[pos + 2]]));
        let val_end = hdr_end.checked_add(len).ok_or(TlvError::Truncated)?;
        if val_end > input.len() {
            return Err(TlvError::Truncated);
        }
        out.push((tag, input[hdr_end..val_end].to_vec()));
        pos = val_end;
    }
    Ok(out)
}

fn assert_fuzz_parse_tlv_matches_reference_oracle() {
    // محاكاة حتمية لـ xorshift64 بصفر تبعيات: تجمع بين بايتات عشوائية خام وتيارات TLV مهيكلة
    let mut state = 0x5EED_CAFE_1234_5678u64;
    let mut next_u8 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xFF) as u8
    };

    let mut saw_non_empty_ok = false;
    let mut saw_large_record = false;
    let mut saw_empty_value = false;
    let mut saw_truncated = false;
    let mut saw_too_many = false;

    let mut check_case = |buf: &[u8], label: &str| {
        let actual = fuzz_parse_tlv(buf).map(|recs| {
            recs.into_iter()
                .map(|r| (r.tag, r.value.to_vec()))
                .collect()
        });
        let expected = oracle_parse_tlv(buf);
        assert_eq!(actual, expected, "differential mismatch on {label}");
        match &expected {
            Ok(recs) if !recs.is_empty() => {
                saw_non_empty_ok = true;
                if recs.iter().any(|(_, v)| v.len() >= 256) {
                    saw_large_record = true;
                }
                if recs.iter().any(|(_, v)| v.is_empty()) {
                    saw_empty_value = true;
                }
            }
            Ok(_) => {}
            Err(TlvError::Truncated) => saw_truncated = true,
            Err(TlvError::TooManyRecords) => saw_too_many = true,
            Err(_) => {}
        }
    };

    // 1) 128 عينة عشوائية خام
    for case in 0..128 {
        let len = (case % 32) as usize;
        let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
        check_case(&buf, &format!("raw case {case}"));
    }

    // 2) 128 تيار TLV مهيكل يغطي Ok غير الفارغ (بما في ذلك len >= 256 وقيم فارغة) و Truncated و TooManyRecords
    for case in 0..128usize {
        let mut buf = Vec::new();
        let rec_count = match case % 8 {
            0 => MAX_TLV_RECORDS + 1 + (case % 3),
            _ => 1 + (case % 6),
        };
        for r in 0..rec_count {
            let tag = next_u8();
            let val_len: u16 = if case % 8 == 0 {
                u16::from(next_u8() % 4)
            } else if r == 0 && case % 4 == 1 {
                256 + u16::from(next_u8() % 64)
            } else if r % 2 == 1 {
                0
            } else {
                u16::from(next_u8() % 24)
            };
            buf.push(tag);
            buf.extend_from_slice(&val_len.to_be_bytes());
            for _ in 0..val_len {
                buf.push(next_u8());
            }
        }
        if case % 8 == 3 && !buf.is_empty() {
            let cut = 1 + (usize::from(next_u8()) % buf.len().min(7));
            buf.truncate(buf.len() - cut);
        }
        check_case(&buf, &format!("structured case {case}"));
    }

    assert!(saw_non_empty_ok, "corpus must exercise non-empty Ok parses");
    assert!(saw_large_record, "corpus must exercise len >= 256 records");
    assert!(saw_empty_value, "corpus must exercise empty-value records");
    assert!(saw_truncated, "corpus must exercise Truncated errors");
    assert!(saw_too_many, "corpus must exercise TooManyRecords errors");
}

#[test]
fn tlv_differential_matches_reference_oracle() {
    assert_fuzz_parse_tlv_matches_reference_oracle();
}

#[test]
fn anti_shortcut_invariants_hold() {
    assert_contract_self_checks();
    assert_crate_compile_fail_probes();

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let lib_raw = fs::read_to_string(manifest_dir.join("src/lib.rs"))
        .expect("قراءة src/lib.rs للفحص البنيوي");
    lib_contract()
        .verify(&lib_raw)
        .unwrap_or_else(|err| panic!("{err}"));

    let tokens_raw = fs::read_to_string(manifest_dir.join("src/tokens.rs"))
        .expect("قراءة src/tokens.rs للفحص البنيوي");
    tokens_contract()
        .verify(&tokens_raw)
        .unwrap_or_else(|err| panic!("{err}"));

    let milestone_raw = include_str!("../src/milestone.rs");
    milestone_contract()
        .verify(milestone_raw)
        .unwrap_or_else(|err| panic!("{err}"));

    let pqc_raw = fs::read_to_string(manifest_dir.join("src/pqc.rs"))
        .expect("قراءة src/pqc.rs للفحص البنيوي");
    pqc_contract()
        .verify(&pqc_raw)
        .unwrap_or_else(|err| panic!("{err}"));

    let framing_raw = fs::read_to_string(manifest_dir.join("src/framing.rs"))
        .expect("قراءة src/framing.rs للفحص البنيوي");
    framing_contract()
        .verify(&framing_raw)
        .unwrap_or_else(|err| panic!("{err}"));

    let fuzzing_raw = fs::read_to_string(manifest_dir.join("src/fuzzing.rs"))
        .expect("قراءة src/fuzzing.rs للفحص البنيوي");
    fuzzing_contract()
        .verify(&fuzzing_raw)
        .unwrap_or_else(|err| panic!("{err}"));

    let binary_vm_raw = fs::read_to_string(manifest_dir.join("src/binary_vm.rs"))
        .expect("قراءة src/binary_vm.rs للفحص البنيوي");
    binary_vm_contract()
        .verify(&binary_vm_raw)
        .unwrap_or_else(|err| panic!("{err}"));
}

#[test]
fn gateway_anti_shortcut_guard_handles_field_access_and_declaration_scope() {
    assert_gateway_contract_self_checks();

    let milestone_raw = include_str!("../src/milestone.rs");
    milestone_contract()
        .verify(milestone_raw)
        .unwrap_or_else(|err| panic!("{err}"));
}
