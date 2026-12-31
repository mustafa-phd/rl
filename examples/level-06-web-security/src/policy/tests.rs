use super::*;

#[test]
fn subject_attributes_uses_constant_time_digest_and_zeroizes_on_drop() {
    rl_test_utils::assert_zeroize_on_drop::<SubjectAttributes>();
    let auth_a = PolicyAuthority::try_new("auth.example.com").unwrap();
    let auth_b = PolicyAuthority::try_new("auth.example.com").unwrap();
    let s1 = auth_a
        .issue_subject(
            7,
            10,
            PolicyRole::Admin,
            Classification::Restricted,
            MfaStatus::Verified,
        )
        .unwrap();
    let s2 = auth_a
        .issue_subject(
            7,
            10,
            PolicyRole::Admin,
            Classification::Restricted,
            MfaStatus::Verified,
        )
        .unwrap();
    let s_other = auth_b
        .issue_subject(
            7,
            10,
            PolicyRole::Admin,
            Classification::Restricted,
            MfaStatus::Verified,
        )
        .unwrap();
    assert_eq!(s1, s2);
    assert_ne!(s1, s_other);
    assert!(bool::from(s1.authority_tag.ct_eq(&s2.authority_tag)));
    assert!(!bool::from(s1.authority_tag.ct_eq(&s_other.authority_tag)));
}
