use rl_snippet_harness::SnippetSpec;

pub fn specs() -> Vec<SnippetSpec<'static>> {
    let mut out = l65_specs();
    out.extend(l65b_specs());
    out
}

fn l65_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l65_safe_webhook_preview",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["async fn safe_webhook_preview("],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn safe_webhook_preview(",
            "pub(crate) async fn safe_webhook_preview(",
        )]),
        SnippetSpec::new(
            "l65_is_safe_h2_pair",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["fn is_safe_h2_pair("],
        )
        .with_replacements(&[("fn is_safe_h2_pair(", "pub(crate) fn is_safe_h2_pair(")])
        .with_module_and_run_from("assert!(is_safe_h2_pair("),
        SnippetSpec::new(
            "l65_parse_authority",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["fn parse_authority("],
        )
        .with_replacements(&[
            (
                "struct ValidatedDnsName(String);",
                "pub(crate) struct ValidatedDnsName(String);",
            ),
            ("fn parse_authority(", "pub(crate) fn parse_authority("),
        ])
        .with_module_and_run_from("assert_eq!(\n    parse_authority("),
        SnippetSpec::new(
            "l65_is_public_ip",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["fn is_public_ipv4(", "fn is_public_ip("],
        )
        .with_first_match()
        .with_replacements(&[("fn is_public_ip(", "pub(crate) fn is_public_ip(")])
        .with_module_and_run_from("assert!(!is_public_ip("),
        SnippetSpec::new(
            "l65_pinned_public_endpoint",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["struct PinnedPublicEndpoint {"],
        )
        .with_replacements(&[
            (
                "struct PinnedPublicEndpoint {",
                "pub(crate) struct PinnedPublicEndpoint {",
            ),
            ("    fn try_new(", "    pub(crate) fn try_new("),
        ])
        .with_module_and_run_from("let socket_addr: SocketAddr ="),
        SnippetSpec::new(
            "l65_chunked_body_iter",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["struct ChunkedBodyIter"],
        )
        .with_replacements(&[
            (
                "enum ChunkParseError {",
                "pub(crate) enum ChunkParseError {",
            ),
            (
                "struct ChunkedBodyIter<'a> {",
                "pub(crate) struct ChunkedBodyIter<'a> {",
            ),
            ("    fn new(", "    pub(crate) fn new("),
            ("    fn next_chunk(", "    pub(crate) fn next_chunk("),
        ])
        .with_module_and_run_from("let mut valid = ChunkedBodyIter::new("),
        SnippetSpec::new(
            "l65_parse_strict_chunk_size",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["fn parse_strict_chunk_size("],
        )
        .with_replacements(&[
            ("enum ChunkSizeError {", "pub(crate) enum ChunkSizeError {"),
            (
                "fn parse_strict_chunk_size(",
                "pub(crate) fn parse_strict_chunk_size(",
            ),
        ])
        .with_module_and_run_from("assert_eq!(parse_strict_chunk_size("),
        SnippetSpec::new(
            "l65_check_h1_framing",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["fn check_h1_framing("],
        )
        .with_replacements(&[
            ("enum H1FramingError {", "pub(crate) enum H1FramingError {"),
            ("fn check_h1_framing(", "pub(crate) fn check_h1_framing("),
        ])
        .with_module_and_run_from("assert!(check_h1_framing("),
        SnippetSpec::new(
            "l65_send_pinned_https_request",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["async fn send_pinned_https_request("],
        )
        .with_replacements(&[
            (
                "use reqwest::{Client, Url, redirect::Policy};",
                "use super::protocol_ssrf_and_http::reqwest_stub::{Client, Url, redirect::Policy};",
            ),
            (
                "use url::Host;",
                "use super::protocol_ssrf_and_http::url_stub::Host;",
            ),
            (
                "async fn send_pinned_https_request(",
                "pub(crate) async fn send_pinned_https_request(",
            ),
        ]),
    ]
}

fn l65b_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l65b_safe_account_page",
            "05b-cache-poisoning-and-race-conditions.md",
            &["async fn safe_account_page("],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn safe_account_page(",
            "pub(crate) async fn safe_account_page(",
        )]),
        SnippetSpec::new(
            "l65b_canonicalize_query_full",
            "05b-cache-poisoning-and-race-conditions.md",
            &["fn canonicalize_query_full("],
        )
        .with_replacements(&[
            (
                "enum QueryCanonError {",
                "pub(crate) enum QueryCanonError {",
            ),
            (
                "fn canonicalize_query_full(",
                "pub(crate) fn canonicalize_query_full(",
            ),
        ])
        .with_module_and_run_from("let from_utf8 ="),
        SnippetSpec::new(
            "l65b_check_cache_deception",
            "05b-cache-poisoning-and-race-conditions.md",
            &["fn check_cache_deception("],
        )
        .with_replacements(&[
            ("enum CachePathError {", "pub(crate) enum CachePathError {"),
            (
                "fn check_cache_deception(",
                "pub(crate) fn check_cache_deception(",
            ),
        ])
        .with_module_and_run_from("let protected ="),
        SnippetSpec::new(
            "l65b_check_cache_entry",
            "05b-cache-poisoning-and-race-conditions.md",
            &["fn check_cache_entry("],
        )
        .with_replacements(&[
            (
                "enum CacheEntryError {",
                "pub(crate) enum CacheEntryError {",
            ),
            ("fn check_cache_entry(", "pub(crate) fn check_cache_entry("),
        ])
        .with_module_and_run_from("assert!(check_cache_entry("),
        SnippetSpec::new(
            "l65b_try_atomic_debit",
            "05b-cache-poisoning-and-race-conditions.md",
            &["fn try_atomic_debit("],
        )
        .with_replacements(&[
            ("enum DebitError {", "pub(crate) enum DebitError {"),
            ("fn try_atomic_debit(", "pub(crate) fn try_atomic_debit("),
        ])
        .with_module_and_run_from("let balance = AtomicU64::new(100);"),
        SnippetSpec::new(
            "l65b_split_quoted_csv",
            "05b-cache-poisoning-and-race-conditions.md",
            &["fn split_quoted_csv("],
        )
        .with_replacements(&[
            (
                "enum CacheControlParseError {",
                "pub(crate) enum CacheControlParseError {",
            ),
            ("fn split_quoted_csv(", "pub(crate) fn split_quoted_csv("),
        ])
        .with_module_and_run_from("let parsed = split_quoted_csv("),
        SnippetSpec::new(
            "l65b_order_flow",
            "05b-cache-poisoning-and-race-conditions.md",
            &["mod order_flow"],
        )
        .with_replacements(&[("mod order_flow {", "pub(crate) mod order_flow {")])
        .with_module_and_run_from("let pending = order_flow::PendingOrder::new("),
        SnippetSpec::new(
            "l65b_order_flow_raw",
            "05b-cache-poisoning-and-race-conditions.md",
            &["mod order_flow"],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l65b_compute_subtotal_cents",
            "05b-cache-poisoning-and-race-conditions.md",
            &["fn compute_subtotal_cents("],
        )
        .with_replacements(&[
            ("enum Currency {", "pub(crate) enum Currency {"),
            ("enum LineError {", "pub(crate) enum LineError {"),
            (
                "fn compute_subtotal_cents(",
                "pub(crate) fn compute_subtotal_cents(",
            ),
        ])
        .with_module_and_run_from("let qty = NonZeroU32::new(4).unwrap();"),
        SnippetSpec::new(
            "l65b_checkout",
            "05b-cache-poisoning-and-race-conditions.md",
            &["struct Checkout"],
        )
        .with_replacements(&[
            (
                "enum AppliedDiscount {",
                "pub(crate) enum AppliedDiscount {",
            ),
            ("enum DiscountError {", "pub(crate) enum DiscountError {"),
            ("struct Checkout {", "pub(crate) struct Checkout {"),
            ("    subtotal_cents:", "    pub(crate) subtotal_cents:"),
            ("    discount:", "    pub(crate) discount:"),
            (
                "    fn apply_discount(",
                "    pub(crate) fn apply_discount(",
            ),
            ("    fn payable_cents(", "    pub(crate) fn payable_cents("),
        ])
        .with_module_and_run_from("let mut checkout = Checkout"),
        SnippetSpec::new(
            "l65b_coupon_ledger",
            "05b-cache-poisoning-and-race-conditions.md",
            &["struct CouponLedger"],
        )
        .with_replacements(&[
            ("enum RedeemError {", "pub(crate) enum RedeemError {"),
            ("struct CouponLedger {", "pub(crate) struct CouponLedger {"),
            ("    fn new(", "    pub(crate) fn new("),
            ("    fn redeem(", "    pub(crate) fn redeem("),
        ])
        .with_module_and_run_from("let mut ledger = CouponLedger::new(1);"),
    ]
}
