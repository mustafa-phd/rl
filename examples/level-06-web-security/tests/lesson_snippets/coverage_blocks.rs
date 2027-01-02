use super::*;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};

#[test]
fn l61_to_l62b_newly_wired_snippets_enforce_auth_and_policy_invariants() {
    l61_is_safe_redirect_compare::run();
    let attacker = "https://app.example.com/callback.evil.com/steal";
    let allowlist = ["https://app.example.com/callback"];
    assert!(l61_is_safe_redirect_compare::is_safe_naive(attacker));
    assert!(!l61_is_safe_redirect_compare::is_safe_strict(
        attacker, &allowlist
    ));
    assert!(l61_is_safe_redirect_compare::is_safe_strict(
        allowlist[0],
        &allowlist
    ));

    l61b_evaluate_sign_count::run();
    assert_eq!(
        l61b_evaluate_sign_count::evaluate_sign_count(0, 0),
        "allow_no_counter"
    );
    assert_eq!(
        l61b_evaluate_sign_count::evaluate_sign_count(5, 6),
        "allow_advance"
    );
    assert_eq!(
        l61b_evaluate_sign_count::evaluate_sign_count(6, 6),
        "freeze_cloned"
    );

    l61c_allow_buggy_vs_strict::run();
    let str_false = l61c_allow_buggy_vs_strict::JsonValue::Str("false");
    let bool_true = l61c_allow_buggy_vs_strict::JsonValue::Bool(true);
    assert!(l61c_allow_buggy_vs_strict::allow_buggy(None));
    assert!(!l61c_allow_buggy_vs_strict::allow_strict(None));
    assert!(l61c_allow_buggy_vs_strict::allow_buggy(Some(&str_false)));
    assert!(!l61c_allow_buggy_vs_strict::allow_strict(Some(&str_false)));
    assert!(l61c_allow_buggy_vs_strict::allow_strict(Some(&bool_true)));

    l62_is_public_asset_allowed::run();
    assert!(l62_is_public_asset_allowed::is_public_asset_allowed(
        "images/logo.png"
    ));
    assert!(!l62_is_public_asset_allowed::is_public_asset_allowed(
        ".git/HEAD"
    ));
    assert!(!l62_is_public_asset_allowed::is_public_asset_allowed(
        r"static\.git\HEAD"
    ));
    assert!(!l62_is_public_asset_allowed::is_public_asset_allowed(
        "downloads/db-backup.tar.gz"
    ));

    l62b_resolve_effects::run();
    assert_eq!(
        l62b_resolve_effects::resolve_effects(&[
            l62b_resolve_effects::Effect::Allow,
            l62b_resolve_effects::Effect::Deny
        ]),
        l62b_resolve_effects::Effect::Deny
    );
    assert_eq!(
        l62b_resolve_effects::resolve_effects(&[l62b_resolve_effects::Effect::Allow]),
        l62b_resolve_effects::Effect::Allow
    );
    assert_eq!(
        l62b_resolve_effects::resolve_effects(&[]),
        l62b_resolve_effects::Effect::Deny
    );
}

#[test]
fn l63_to_l67_newly_wired_snippets_enforce_web_ssrf_and_dos_defenses() {
    l63_is_cors_origin_allowed::run();
    assert!(l63_is_cors_origin_allowed::is_cors_origin_allowed(
        "https://app.example.com"
    ));
    assert!(!l63_is_cors_origin_allowed::is_cors_origin_allowed("null"));
    assert!(!l63_is_cors_origin_allowed::is_cors_origin_allowed(
        "https://app.example.com.evil.com"
    ));

    l64_safe_href::run();
    assert_eq!(
        l64_safe_href::safe_href("  https://example.com  "),
        Some("https://example.com")
    );
    assert_eq!(l64_safe_href::safe_href("javascript:alert(1)"), None);

    l65_is_public_ip_mini::run();
    let v4_mapped_imds = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe));
    assert!(!l65_is_public_ip_mini::is_public_ip_mini(v4_mapped_imds));
    assert!(!l65_is_public_ip_mini::is_public_ip_mini(
        "224.0.0.1".parse().unwrap()
    ));
    assert!(l65_is_public_ip_mini::is_public_ip_mini(
        "93.184.216.34".parse().unwrap()
    ));

    l65b_try_debit_atomic::run();
    let bal = AtomicU64::new(100);
    assert!(l65b_try_debit_atomic::try_debit(&bal, 40));
    assert!(l65b_try_debit_atomic::try_debit(&bal, 40));
    assert!(!l65b_try_debit_atomic::try_debit(&bal, 40));
    assert_eq!(bal.load(Ordering::Acquire), 20);

    l65c_is_safe_layer::run();
    assert!(l65c_is_safe_layer::is_safe_layer("/dashboard"));
    assert!(!l65c_is_safe_layer::is_safe_layer("//evil.com"));
    assert!(!l65c_is_safe_layer::is_safe_layer("/\\evil.com"));
    assert!(!l65c_is_safe_layer::is_safe_layer("/\tevil.com"));

    l66_safe_prealloc::run();
    let capped = l66_safe_prealloc::safe_prealloc(usize::MAX);
    assert_eq!(capped.capacity(), 64 * 1024);
    assert!(capped.is_empty());

    l67_check_policy_fail_closed::run();
    assert_eq!(
        l67_check_policy_fail_closed::check_policy(Ok(true)),
        l67_check_policy_fail_closed::AuthDecision::Allow
    );
    assert_eq!(
        l67_check_policy_fail_closed::check_policy(Ok(false)),
        l67_check_policy_fail_closed::AuthDecision::Deny
    );
    assert_eq!(
        l67_check_policy_fail_closed::check_policy(Err(
            l67_check_policy_fail_closed::PolicyDbError::Timeout
        )),
        l67_check_policy_fail_closed::AuthDecision::Deny
    );

    l67_parse_signed_frame::run();
    assert_eq!(
        l67_parse_signed_frame::parse_signed_frame(&[1u8, 4, b'a', b'u', b't', b'h']),
        Ok((1, &b"auth"[..]))
    );
    assert_eq!(
        l67_parse_signed_frame::parse_signed_frame(&[1u8, 99, b'x']),
        Err(l67_parse_signed_frame::PacketError::TruncatedPayload)
    );
    assert_eq!(
        l67_parse_signed_frame::parse_signed_frame(&[2u8, 0]),
        Err(l67_parse_signed_frame::PacketError::UnsupportedVersion)
    );
    assert_eq!(
        l67_parse_signed_frame::parse_signed_frame(&[]),
        Err(l67_parse_signed_frame::PacketError::TruncatedHeader)
    );
}
