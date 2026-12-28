use rl_alloc_counter::CountingAllocator;

#[global_allocator]
pub(crate) static ALLOC: CountingAllocator = CountingAllocator::new();

#[path = "allocation_budgets/auth_and_tokens.rs"]
mod auth_and_tokens;
#[path = "allocation_budgets/dataloader.rs"]
mod dataloader;
#[path = "allocation_budgets/grpc_and_prefix.rs"]
mod grpc_and_prefix;
#[path = "allocation_budgets/grpc_web.rs"]
mod grpc_web;
#[path = "allocation_budgets/stores_and_graphql.rs"]
mod stores_and_graphql;

/// Runs all level-05-web-db allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn grpc_web_allocation_budgets() {
    grpc_web::assert_content_type_parse_zero_allocs();
    grpc_web::assert_cors_validation_zero_allocs();
    grpc_web::assert_encode_grpc_web_frames_single_buffer();
    grpc_web::assert_grpc_web_frame_iter_zero_allocs();
    grpc_web::assert_decode_grpc_web_text_into_budgets();
    auth_and_tokens::assert_compute_api_key_mac_zero_allocs();
    auth_and_tokens::assert_sign_jwt_eddsa_constant_allocs();
    auth_and_tokens::assert_revocation_list_zero_key_allocs();
    stores_and_graphql::assert_idempotency_store_zero_key_allocs();
    stores_and_graphql::assert_graphql_selection_tree_zero_allocs();
    stores_and_graphql::assert_request_batch_loader_hit_first_zero_clone_budget();
    dataloader::assert_dataloader_borrowed_views_zero_allocs();
    stores_and_graphql::assert_graphql_nested_variable_document_budget();
    stores_and_graphql::assert_etag_cursor_and_api_key_zero_allocs();
    auth_and_tokens::assert_eddsa_oversized_rejects_with_zero_allocs();
    auth_and_tokens::assert_oidc_invalid_azp_zero_allocs();
    auth_and_tokens::assert_preauth_error_rejections_zero_allocs();
    grpc_and_prefix::assert_grpc_server_zero_alloc_rejections_and_single_box_dispatch();
    grpc_and_prefix::assert_grpc_status_error_zero_allocs();
    grpc_and_prefix::assert_prefix_service_bounded_single_buffer_allocs();
}
