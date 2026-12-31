use std::collections::{HashMap, HashSet};

use crate::{
    l61_backoff_secs, l61_constant_time_eq_demo, l61_is_registered_redirect, l61_redacted,
    l61b_burn_challenge, l61b_spray_detector, l61b_verify_flags_and_owner,
    l61b_verify_signed_origin_and_rp, l61c_mint_ticket, l61c_parse_remember_cookie,
    l61c_recovery_tickets, l61c_redeem_mfa_reset, l62_page_limit, l62b_check_action_context,
    l62b_check_tenant_and_clearance, l62b_require_capability,
};

#[test]
fn l61_and_l61b_omitted_security_snippets_behavioral_parity() {
    l61_constant_time_eq_demo::run();
    assert!(l61_constant_time_eq_demo::constant_time_eq_demo(
        b"abc", b"abc"
    ));
    assert!(!l61_constant_time_eq_demo::constant_time_eq_demo(
        b"abc", b"abd"
    ));
    assert!(!l61_constant_time_eq_demo::constant_time_eq_demo(
        b"abc", b"ab"
    ));

    l61_redacted::run();
    let wrapped = l61_redacted::Redacted::wrap("top-secret");
    assert_eq!(*wrapped.reveal(), "top-secret");
    assert_eq!(format!("{wrapped:?}"), "[REDACTED]");
    assert_eq!(format!("{wrapped}"), "[REDACTED]");

    l61_is_registered_redirect::run();
    let allow = ["https://app.example.com/callback"];
    assert!(l61_is_registered_redirect::is_registered_redirect(
        "https://app.example.com/callback",
        &allow
    ));
    assert!(!l61_is_registered_redirect::is_registered_redirect(
        "https://app.example.com/callback?next=//evil",
        &allow
    ));

    l61_backoff_secs::run();
    assert_eq!(l61_backoff_secs::backoff_secs(0), 0);
    assert_eq!(l61_backoff_secs::backoff_secs(1), 2);
    assert_eq!(l61_backoff_secs::backoff_secs(4), 16);
    assert_eq!(l61_backoff_secs::backoff_secs(u32::MAX), 120);

    l61b_burn_challenge::run();
    let mut pending = HashSet::from(["c-1"]);
    assert_eq!(
        l61b_burn_challenge::burn_challenge(&mut pending, "c-1"),
        Ok(())
    );
    assert_eq!(
        l61b_burn_challenge::burn_challenge(&mut pending, "c-1"),
        Err(l61b_burn_challenge::ChallengeError::UnknownOrReplayed)
    );

    l61b_verify_signed_origin_and_rp::run();
    let rp = [0x11; 32];
    let bad_rp = [0x22; 32];
    assert_eq!(
        l61b_verify_signed_origin_and_rp::verify_signed_origin_and_rp(
            "https://auth.example",
            "https://auth.example",
            &rp,
            &rp
        ),
        Ok(())
    );
    assert_eq!(
        l61b_verify_signed_origin_and_rp::verify_signed_origin_and_rp(
            "https://evil.example",
            "https://auth.example",
            &rp,
            &rp
        ),
        Err(l61b_verify_signed_origin_and_rp::OriginBindingError::OriginMismatch)
    );
    assert_eq!(
        l61b_verify_signed_origin_and_rp::verify_signed_origin_and_rp(
            "https://auth.example",
            "https://auth.example",
            &bad_rp,
            &rp
        ),
        Err(l61b_verify_signed_origin_and_rp::OriginBindingError::RpIdHashMismatch)
    );

    l61b_verify_flags_and_owner::run();
    assert_eq!(
        l61b_verify_flags_and_owner::verify_flags_and_owner(
            0x00,
            l61b_verify_flags_and_owner::UvRequirement::Optional,
            1,
            1
        ),
        Err(l61b_verify_flags_and_owner::AssertionPolicyError::UserPresenceMissing)
    );
    assert_eq!(
        l61b_verify_flags_and_owner::verify_flags_and_owner(
            l61b_verify_flags_and_owner::FLAG_USER_PRESENT,
            l61b_verify_flags_and_owner::UvRequirement::Required,
            1,
            1
        ),
        Err(l61b_verify_flags_and_owner::AssertionPolicyError::UserVerificationRequired)
    );

    l61b_spray_detector::run();
    let mut detector = l61b_spray_detector::SprayDetector::new(2);
    assert!(!detector.record_failed_attempt(1, 0xAA));
    assert!(!detector.record_failed_attempt(1, 0xAA));
    assert!(detector.record_failed_attempt(2, 0xAA));
}

#[test]
fn l61c_l62_and_l62b_omitted_security_snippets_behavioral_parity() {
    l61c_recovery_tickets::run();
    let inv = l61c_recovery_tickets::recovery_tickets::issue_invite(42);
    let mfa = l61c_recovery_tickets::recovery_tickets::issue_mfa_reset(42);
    assert_eq!(inv.account_id(), 42);
    assert_eq!(mfa.account_id(), 42);

    l61c_mint_ticket::run();
    let mut live = HashMap::new();
    let mut consumed = HashSet::new();
    assert_eq!(
        l61c_mint_ticket::mint_ticket(&mut live, &mut consumed, 1, "   "),
        Err(l61c_mint_ticket::MintError::EmptyNonce)
    );
    let t1 = l61c_mint_ticket::mint_ticket(&mut live, &mut consumed, 1, "n1").unwrap();
    let t2 = l61c_mint_ticket::mint_ticket(&mut live, &mut consumed, 1, "n2").unwrap();
    assert_ne!(t1, t2);
    assert!(consumed.contains(&t1));
    assert_eq!(
        l61c_mint_ticket::mint_ticket(&mut live, &mut consumed, 1, "n1"),
        Err(l61c_mint_ticket::MintError::ReplayedNonce)
    );

    l61c_redeem_mfa_reset::run();
    let mut live_mfa = HashMap::from([(10, "t-live".to_string())]);
    let mut consumed_mfa = HashSet::new();
    let mut epochs = HashMap::new();
    assert_eq!(
        l61c_redeem_mfa_reset::redeem_mfa_reset(
            &mut live_mfa,
            &mut consumed_mfa,
            &mut epochs,
            10,
            "t-unknown".to_string(),
        ),
        Err(l61c_redeem_mfa_reset::RedeemError::RevokedOrUnknown)
    );
    assert_eq!(
        l61c_redeem_mfa_reset::redeem_mfa_reset(
            &mut live_mfa,
            &mut consumed_mfa,
            &mut epochs,
            10,
            "t-live".to_string(),
        ),
        Ok(2)
    );
    assert_eq!(
        l61c_redeem_mfa_reset::redeem_mfa_reset(
            &mut live_mfa,
            &mut consumed_mfa,
            &mut epochs,
            10,
            "t-live".to_string(),
        ),
        Err(l61c_redeem_mfa_reset::RedeemError::AlreadyRedeemed)
    );

    l61c_parse_remember_cookie::run();
    assert_eq!(
        l61c_parse_remember_cookie::parse_remember_cookie("abc:def"),
        Some(("abc", "def"))
    );
    assert_eq!(
        l61c_parse_remember_cookie::parse_remember_cookie(":def"),
        None
    );
    assert_eq!(
        l61c_parse_remember_cookie::parse_remember_cookie("abc:d\"ef"),
        None
    );

    l62_page_limit::run();
    assert_eq!(
        l62_page_limit::PageLimit::try_new(0),
        Err(l62_page_limit::PageLimitError::ZeroNotAllowed)
    );
    assert_eq!(l62_page_limit::PageLimit::try_new(10).unwrap().value(), 10);
    assert_eq!(l62_page_limit::PageLimit::try_new(999).unwrap().value(), 50);

    l62b_require_capability::run();
    assert_eq!(
        l62b_require_capability::require_capability(
            l62b_require_capability::Role::SecurityOfficer,
            l62b_require_capability::Capability::RotateKeys,
        ),
        Ok(())
    );
    assert!(
        l62b_require_capability::require_capability(
            l62b_require_capability::Role::Observer,
            l62b_require_capability::Capability::RotateKeys,
        )
        .is_err()
    );

    l62b_check_tenant_and_clearance::run();
    assert_eq!(
        l62b_check_tenant_and_clearance::check_tenant_and_clearance(
            1,
            2,
            l62b_check_tenant_and_clearance::Classification::Restricted,
            l62b_check_tenant_and_clearance::Classification::Internal,
        ),
        Err(l62b_check_tenant_and_clearance::BaseDeny::CrossTenantAccess)
    );

    l62b_check_action_context::run();
    assert_eq!(
        l62b_check_action_context::check_action_context(
            l62b_check_action_context::Action::Deploy,
            l62b_check_action_context::EnvironmentTier::Production,
            l62b_check_action_context::MfaVerification::Verified,
            l62b_check_action_context::MaintenanceWindow::Open,
        ),
        Ok(())
    );
}
