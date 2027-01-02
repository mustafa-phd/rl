#![cfg(test)]
rl_alloc_counter::allocation_budget_suite! {
    modules {
        #[path = "allocation_budgets/jwt.rs"]
        mod jwt;
        #[path = "allocation_budgets/paseto_and_macs.rs"]
        mod paseto_and_macs;
    }
    /// Runs all token-primitives allocation budget assertions in a single test thread so the
    /// global `CountingAllocator` observes deterministic counts without parallel test noise.
    runner token_primitives_allocation_budgets {
        paseto_and_macs::assert_streaming_macs_zero_allocs,
        paseto_and_macs::assert_base64url_decode_fixed_zero_allocs,
        paseto_and_macs::assert_paseto_v4_local_constant_allocs,
        paseto_and_macs::assert_open_paseto_v4_local_pre_auth_zero_allocs,
        jwt::assert_sign_jwt_hs256_constant_allocs,
        jwt::assert_sign_jwt_eddsa_constant_allocs,
        jwt::assert_sign_jws_compact_single_output_alloc,
        jwt::assert_oversized_tokens_reject_with_zero_allocs,
        jwt::assert_verify_jwt_hs256_mac_first_and_valid_budgets,
        jwt::assert_decode_and_validate_jwt_claims_stack_decode_budget,
        jwt::assert_safe_jwt_header_try_from_owned_zero_allocs,
        jwt::assert_jwt_preauth_error_rejections_zero_allocs,
        jwt::assert_borrowed_claims_hook_zero_alloc_rejections,
        paseto_and_macs::assert_https_url_allowlist_zero_allocs,
        paseto_and_macs::assert_pkce_hex_and_base64url_len_zero_allocs,
    }
}
