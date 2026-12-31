pub mod auth_and_access;
pub mod csrf_xss_and_media;
pub mod external_and_totp;
pub mod protocol_ssrf_and_cache;
pub mod webhooks_graphql_and_infra;

use rl_snippet_harness::SnippetSpec;

pub fn all_specs() -> Vec<SnippetSpec<'static>> {
    let mut specs = auth_and_access::specs();
    specs.extend(csrf_xss_and_media::specs());
    specs.extend(external_and_totp::specs());
    specs.extend(protocol_ssrf_and_cache::specs());
    specs.extend(webhooks_graphql_and_infra::specs());
    specs
}
