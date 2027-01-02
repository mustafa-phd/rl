#![cfg(test)]
rl_alloc_counter::allocation_budget_suite! {
    modules {
        #[path = "allocation_budgets/auth_and_csrf.rs"]
        mod auth_and_csrf;
        #[path = "allocation_budgets/cache_and_redirect.rs"]
        mod cache_and_redirect;
        #[path = "allocation_budgets/graphql.rs"]
        mod graphql;
        #[path = "allocation_budgets/protocol_and_injection.rs"]
        mod protocol_and_injection;
    }
    /// Runs all protocol allocation budget assertions in a single test thread so the
    /// global `CountingAllocator` observes deterministic counts without parallel test noise.
    runner protocol_allocation_budgets {
        cache_and_redirect::assert_cache_response_headers_zero_allocs,
        cache_and_redirect::assert_safe_redirect_unencoded_zero_allocs,
        cache_and_redirect::assert_canonicalize_cache_key_budget,
        auth_and_csrf::assert_auth_issuers_verify_zero_allocs,
        graphql::assert_graphql_zero_per_identifier_allocs,
        graphql::assert_sanitize_graphql_error_zero_allocs,
        auth_and_csrf::assert_webhook_verifier_zero_key_allocs,
        auth_and_csrf::assert_reservation_guard_zero_key_allocs,
        auth_and_csrf::assert_login_rate_limiter_zero_key_allocs,
        auth_and_csrf::assert_canonical_email_single_allocation_budget,
        auth_and_csrf::assert_csrf_and_security_headers_allocation_budgets,
        auth_and_csrf::assert_oauth_mixup_verify_callback_zero_allocs,
        protocol_and_injection::assert_ssrf_host_checks_zero_allocs,
        auth_and_csrf::assert_remember_me_store_zero_alloc_hot_paths,
        protocol_and_injection::assert_injection_and_csv_zero_allocs,
        auth_and_csrf::assert_webauthn_verify_assertion_zero_allocs,
        protocol_and_injection::assert_h2_downgrade_and_chunked_budgets,
    }
}
