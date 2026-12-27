//! اختبارات انحدار تحصين محرّك التلوّث المشترك ومصارف المجموعات والفرز وفحص `ct_eq`.

#![forbid(unsafe_code)]

use ex_guard_kit::DrillContract;

fn ct_cmp_contract() -> DrillContract {
    DrillContract::new("src/lib.rs").require_ct_eq_fn("ct_eq")
}

#[test]
fn rejects_collection_and_ordering_short_circuit_bypasses_in_ct_eq() {
    let contract = ct_cmp_contract();

    contract.assert_self_checks(&[
        (
            "HashSet::from([a, b]).len() == 1 bypass",
            r#"
use std::collections::HashSet;
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut d = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    let _ = std::hint::black_box(d);
    HashSet::from([a, b]).len() == 1
}
"#,
        ),
        (
            "BTreeSet::from_iter([a, b]).len() == 1 bypass",
            r#"
use std::collections::BTreeSet;
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut d = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    let _ = std::hint::black_box(d);
    BTreeSet::from_iter([a, b]).len() == 1
}
"#,
        ),
        (
            "HashMap::from([(a, 1), (b, 2)]).len() == 1 bypass",
            r#"
use std::collections::HashMap;
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut d = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    let _ = std::hint::black_box(d);
    HashMap::from([(a, 1u8), (b, 2u8)]).len() == 1
}
"#,
        ),
        (
            "collect::<HashSet<_>>().len() == 1 bypass",
            r#"
use std::collections::HashSet;
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut d = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    let _ = std::hint::black_box(d);
    [a, b].into_iter().collect::<HashSet<_>>().len() == 1
}
"#,
        ),
        (
            "typed let HashSet = collect() + .len() == 1 bypass",
            r#"
use std::collections::HashSet;
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut d = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    let _ = std::hint::black_box(d);
    let set: HashSet<&[u8]> = [a, b].into_iter().collect();
    set.len() == 1
}
"#,
        ),
        (
            "HashSet::extend([a, b]) bypass",
            r#"
use std::collections::HashSet;
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut d = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    let _ = std::hint::black_box(d);
    let mut set = HashSet::new();
    set.extend([a, b]);
    set.len() == 1
}
"#,
        ),
        (
            "Vec::dedup() + .len() == 1 bypass",
            r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut d = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    let _ = std::hint::black_box(d);
    let mut v = vec![a, b];
    v.dedup();
    v.len() == 1
}
"#,
        ),
        (
            "Vec::dedup qualified call bypass",
            r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut d = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    let _ = std::hint::black_box(d);
    let mut v = vec![a, b];
    Vec::dedup(&mut v);
    v.len() == 1
}
"#,
        ),
        (
            "sort_unstable bypass",
            r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut d = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    let _ = std::hint::black_box(d);
    let mut v = a.to_vec();
    v.sort_unstable();
    std::hint::black_box(d) == 0
}
"#,
        ),
        (
            "select_nth_unstable bypass",
            r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut d = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    let mut v = a.to_vec();
    let _ = v.select_nth_unstable(0);
    std::hint::black_box(d) == 0
}
"#,
        ),
        (
            "untainted 0u8 ^ 0u8 | 0u8 decoy in ct_eq",
            r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let _ = 0u8 ^ 0u8 | 0u8;
    let _ = std::hint::black_box(a);
    let _ = std::hint::black_box(b);
    a.len() == b.len()
}
"#,
        ),
    ]);
}

#[test]
fn preserves_legitimate_ct_eq_length_check_and_non_map_from_collect() {
    let contract = ct_cmp_contract();

    let valid = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u16;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= u16::from(x ^ y);
    }
    std::hint::black_box(diff) == 0
}
"#;
    assert!(
        contract.verify(valid).is_ok(),
        "valid ct_eq with a.len() != b.len() and u16::from must pass: {:?}",
        contract.verify(valid)
    );
}
