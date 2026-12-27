"""Lazy PEP 562 facade for `verifier.security_checks`."""

from __future__ import annotations

import importlib
from typing import Any, Dict, List, Tuple

_EXPORTS: Dict[str, Tuple[str, ...]] = {
    'verifier.core': (
        'ALLOWED_UNSAFE_CRATES', 'CANONICAL_PORT_REJECTION_VECTORS',
        'CHECKED_ARITH_OPTION_ORD_RE', 'CT_EQ_HELPER_NAME_RE', 'CodeBlock',
        'EX05_ALG_NONE_WHITESPACE_VECTORS', 'EX05_JWKS_COOLDOWN_VECTORS',
        'EX05_OIDC_AZP_TEMPORAL_VECTORS', 'EX09_TOKEN_LIFETIME_VECTORS',
        'EX10_NOSTD_PARITY_VECTORS', 'EX11_HARDENING_PARITY_VECTORS', 'EXTERNAL_HEADER_SERDE_RE',
        'FORBID_UNSAFE_CODE_RE', 'GRAPHQL_RECURSIVE_DFS_RE',
        'GRAPHQL_VALIDATE_FRAGMENT_GRAPH_RE', 'JWT_CASE_SENSITIVE_TYP_RE',
        'JWT_LEEWAY_ASSIGN_RE', 'JWT_LIFETIME_BOUND_GUARD_RE', 'JWT_NBF_EXP_WINDOW_GUARD_RE',
        'JWT_VALIDATE_NBF_RE', 'JWT_VALIDATION_NEW_RE', 'MAX_JWT_LEEWAY_SECS',
        'PASETORS_IMPLICIT_ASSERTION_RE', 'RETENTION_LEEWAY_FN_RE', 'REVOCATION_STORE_TRAIT_RE',
        'RUST2024_LEGACY_ADDR_OF_MACRO_RE', 'SECURITY_DRIFT_LINT_ALLOW_FILE_RE',
        'SECURITY_DRIFT_LINT_ALLOW_RE', 'SERDE_DERIVE_RE', 'TYPESTATE_LINT_ALLOW_FILE_RE',
        'TYPESTATE_LINT_ALLOW_RE', 'WEBHOOK_MAC_CALL_RE', 'WEBHOOK_MAC_UPDATE_CALL_RE',
        'WEBHOOK_NONCE_IDENT_RE', 'WEBHOOK_NONCE_PARAM_RE', 'WAVE2_STATE_BOUND_RE',
        'find_matching_angle', 'find_matching_paren_end', 'has_test_attribute', 'is_fence_close',
        'mask_spans', 'parse_fence_open', 'parse_workspace_members', 'skip_balanced_delims',
        'split_top_level_commas', 'collect_markdown_files', 'extract_fenced_blocks',
    ),
    'verifier.parsers': (
        'CargoWorkspaceResolver', 'FeatureActivation', 'YamlParseError',
        'collect_all_declared_dep_extra_features', 'expand_feature_activations',
        'extract_markdown_http_link_urls', 'is_rust_fence_info', 'parse_fence_info_tokens',
        'parse_yaml_workflow',
    ),
    'verifier.rust_audit': (
        'RustSymbolIndex', 'audit_ast_checks_via_audit', 'classify_block',
        'collect_rust_literal_ranges', 'crate_id_for_rs_path', 'extract_brace_body',
        'extract_fn_body_spans', 'extract_fn_decl_and_body_spans', 'find_matching_brace',
        'get_cfg_test_spans_via_audit', 'get_rust_crate_attrs', 'get_rust_symbol_index',
        'lex_rust2024_via_audit', 'mask_rust_literals', 'resolve_ex_guard_audit_bin',
        'run_ex_guard_audit_files', 'should_skip_block', 'strip_cfg_test_via_audit',
        'strip_line_comments', 'symbol_index_via_audit',
    ),
    'verifier.snapshot': (
        'RepoSnapshot', 'get_active_snapshot', 'snapshot_iter_manifests',
        'snapshot_iter_rs_files', 'snapshot_read_text', 'snapshot_rel_posix', 'use_snapshot',
    ),
    '.typestate_compliance': (
        '_CT_EQ_HELPER_SUBSTRINGS', '_CT_HELPER_SUBSTRINGS', '_SCRIPTS_DIR',
        '_SNAPSHOT_CRATE_TYPESTATE_SOURCES_CACHE', '_check_jwt_validation_scope',
        '_collect_crate_typestate_siblings', '_extract_paren_args', '_find_fn_params_open_paren',
        '_verify_security_drift_code', '_verify_typestate_code',
        '_verify_webhook_nonce_mac_binding', 'verify_rust_file_typestate_compliance',
        'verify_typestate_compliance',
    ),
    '.constant_time_helper': (
        '_CLAWJACKED_RE', '_CVE_2026_28363_RE', '_CVE_2026_55075_RE', '_CVE_55075_FALSE_DESC_RE',
        '_DRIFTED_L6_AUTH_ISSUER_NEW_RE', '_DRIFTED_L6_STORED_PASSKEY_LITERAL_RE',
        '_EXTRA_AUTH_BOOL_BYPASS_FNS', '_EXTRA_SECURITY_STRUCT_NAMES',
        '_SSRF_FETCH_WEBHOOK_FN_RE', '_SSRF_HTTP_CLIENT_CTX_RE', '_SSRF_LEGACY_IPV4_GUARD_RE',
        '_SSRF_NUMERIC_IP_GUARD_RE', '_SSRF_RESOLVE_CALL_RE', '_SSRF_TODO_STUB_RE',
        '_SSRF_VALIDATE_PINNED_FN_RE', '_VULNERABLE_DEMO_MARKER_RE',
        '_find_async_fn_body_open_brace', 'is_vulnerable_demo_block',
        '_mask_cfg_test_using_audit', '_strip_rust_file_exemptions',
        'verify_blocking_in_async_guardrails', 'verify_constant_time_helper_guardrails',
        'verify_cve_factual_guardrails', 'verify_duplicate_ct_eq_definitions',
        'verify_h2_downgrade_guardrails', 'verify_security_drift_guardrails',
        'verify_ssrf_numeric_ip_pinning_guardrails',
    ),
    '.auth_extractor_encapsulation': (
        '_APP_STATE_STRUCT_RE', '_CACHE_KEY_POLICY_STRUCT_RE', '_CORS_CRED_FN_RE',
        '_EXPECT_CALL_RE', '_FORMAT_ORDER_BY_RE', '_GRAPHQL_POLICY_STRUCT_RE',
        '_GRAPHQL_SANITIZE_FN_RE', '_HTTPS_ISSUER_IMPL_RE', '_POST_AUTH_STORAGE_ERROR_ENUMS',
        '_PREAUTH_ERROR_ENUM_SUFFIXES', '_PREAUTH_GENERIC_HEAP_TYPES',
        '_PREAUTH_HEAP_PAYLOAD_TYPES', '_PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES',
        '_PRIMITIVE_RAW_BOOL_RE', '_PUB_AUTH_KEY_FIELD_RE',
        '_SECURITY_POLICY_STRUCT_CRATE_PREFIXES', '_SECURITY_POLICY_STRUCT_SUFFIXES',
        '_STRUCT_PUB_FIELD_RE', '_TOKEN_POLICY_STRUCT_RE', '_TOKEN_SPLIT_FN_RE',
        '_find_masked_params_open_paren', '_match_generic_arg',
        'is_unvalidated_pending_order_input', 'verify_app_state_and_order_by_guardrails',
        'verify_auth_extractor_encapsulation_guardrails',
        'verify_no_self_attesting_provenance_structs',
        'verify_primitive_security_policy_enums_and_issuer_guardrails',
        'verify_session_auth_security_drift_guardrails',
    ),
    '.preauth_error_zero': (
        '_EX10_FN_CALL_VECTORS', '_EX10_HARDENED_XDP_PARITY_VECTORS',
        '_EX10_MMIO_REQUIRED_GUARD_CALLS', '_find_heap_payload_offset_in_enum',
        '_has_rust_fn_call_site', '_read_rs_tree_text', 'verify_jwt_claims_guardrails',
        'verify_policy_struct_encapsulation_guardrails',
        'verify_preauth_error_zero_alloc_guardrails',
        'verify_rust_file_security_drift_guardrails',
    ),
    '.exercise_security_parity': (
        'ALLOWED_GLOBAL_ALLOC_FILE', '_DEFINED_AT_LINE_RE', '_PUB_FN_START_RE',
        '_RL_ALLOC_COUNTER_PATH_RE', '_check_typestate_builder_option_antipattern',
        'verify_examples_target_feature_safety', 'verify_exercise_security_parity',
        'verify_no_option_unwrap_or_default_in_typestate_builders',
        'verify_single_global_alloc_harness',
    ),
    '.token_issuer_secret': (
        '_AUTH_SCHEME_QUOTE_REJECT_RE', '_DUPLICATED_REDACT_HELPER_RE',
        '_HASHED_KEY_INTO_STRING_PARAM_RE', '_MANUAL_DROP_IMPL_RE',
        '_MANUAL_EMPTY_ZEROIZE_ON_DROP_RE', '_TTL_STORE_CONSUMER_MARKER_RE',
        '_TTL_STORE_PANIC_CHAIN_RE', '_TTL_STORE_TRY_NEW_CALL_RE', '_UNQUOTED_JSON_REDACTED_RE',
        '_UNREDACTED_SENSITIVE_OBJ_DESCENT_RE', 'verify_invariant_secret_zeroize_guard',
        'verify_token_issuer_secret_string_returns', 'verify_ttl_store_consumer_hygiene',
    ),
    '.json_redaction_validity': (
        '_collect_safety_audit_files', '_collect_verifier_audit_files', 'run_ex_guard_audit',
        'verify_json_redaction_validity', 'verify_level1_redaction_hardening',
        'verify_unsafe_code_governance', 'verify_verifier_sealing_and_secret_derives',
    ),
    '.from_request_parts': (
        '_CANONICAL_ENCODER_FILES', '_FROM_UTF8_CALL_RE', '_NON_VOLATILE_ZERO_FILL_RE',
        '_PANIC_CHAIN_CALL_RE', '_TTL_STORE_DUP_HMAC_FNS', '_UTF8_NO_PANIC_CRATES',
        '_exercise_module_forbids_unsafe', 'verify_examples_no_production_expect',
        'verify_from_request_parts_raw_header_guardrails',
        'verify_level04_tokio_no_production_panics', 'verify_no_verifier_wildcard_imports',
        'verify_stack_buf_and_zeroization_guardrails',
    ),
    '.shared_primitive_deduplication': (
        '_AUTH_TOKEN_CONTEXT_RE', '_DETERMINISTIC_CLOCK_ALLOW_RE',
        '_DISK_PERSISTENCE_PRIMITIVE_RE', '_DURABLE_DTO_NAME_RE', '_DURABLE_OPT_IN_RE',
        '_HARDCODED_2023_TIMESTAMP_RE', '_L09_AEAD_LESSON_REL', '_L09_ENVELOPE_AAD_LEN_CALL_RE',
        '_L09_FN_OPEN_IN_PLACE_RE', '_L09_FN_OPEN_RECORD_RE', '_L09_IMPL_AEAD_OPENER_RE',
        '_L09_IMPL_SEALED_ENVELOPE_RE', '_L09_INBOUND_NONCE_ZEROIZE_RE',
        '_L09_UNWRAP_DEK_CALL_RE', '_L09_VM_FN_RE', '_L09_VM_LESSON_REL',
        '_L09_VM_UNCHECKED_INDEX_RE', '_UNIT_TEST_ATTR_RE', '_extract_named_fn_body',
        'verify_canonical_encoder_no_panics', 'verify_durable_persistent_honesty',
        'verify_level09_security_parity', 'verify_shared_primitive_deduplication',
    ),
    '.no_hardcoded_past': (
        '_BFT_HARDCODED_SAFETY_FIELD_RE', '_BFT_HARDCODED_SAFETY_LET_RE',
        '_CONCURRENCY_LIMIT_LAYER_RE', '_L05_AXUM_RE', '_L05_EXPLAIN_QUERY_PLAN_RE',
        '_L05_FN_MAIN_RE', '_L05_GRAPHQL_CIRCULAR_RE', '_L05_GRAPHQL_FRAGMENT_RE',
        '_L05_PREFIX_LAYER_RE', '_L05_PROTO3_RE', '_L05_READ_COMMITTED_RE', '_L05_REQWEST_RE',
        '_L05_SERIALIZABLE_RE', '_L05_SQL_JOIN_RE', '_L05_SYSTEM_TIME_NOW_RE',
        '_L05_TOWER_LAYER_RE', '_L05_TYPESTATE_ENVELOPE_RE', '_L05_TYPESTATE_SEALED_RE',
        '_L05_TYPESTATE_VERIFY_RE', '_PER_ROUTE_CONTRAST_COMMENT_RE',
        '_ROUTER_LAYER_CONCURRENCY_RE', '_ROUTER_NEW_RE', '_ROUTER_ROUTE_CALL_RE',
        '_SERVER_WIDE_SERVICE_BUILDER_RE', 'verify_concurrency_limit_per_route_guardrail',
        'verify_level05_pedagogical_security_parity',
        'verify_no_hardcoded_past_clock_timestamps',
        'verify_rust_file_concurrency_limit_per_route',
    ),
    '.bft_no_hardcoded': ('verify_bft_no_hardcoded_safety_preserved',),
    '.plaintext_secret_guard': ('verify_plaintext_secret_and_forgeable_fingerprint_guardrails',),
    '.wave8c_guardrails': ('verify_canonical_ed25519_key_guardrails', 'verify_ffi_foreign_mod_guardrails'),
    '.level11_security_guards': (
        'verify_empty_rustls_signer_stub_guard', 'verify_level11_security_code_guardrails',
        'verify_reversible_vault_xor_and_slsa_gate_guard', 'verify_traceparent_rust_code_guard',
    ),
    '.safe_raw_ptr_write_guard': ('verify_safe_raw_ptr_write_code', 'verify_safe_raw_ptr_write_markdown_guard', 'verify_safe_raw_ptr_write_repo_guard'),
}
_SYMBOL_TO_MODULE: Dict[str, str] = {sym: mod for mod, syms in _EXPORTS.items() for sym in syms}
_STDLIB_EXPORTS = frozenset({'json', 'os', 'pathlib', 're', 'shutil', 'subprocess', 'sys', 'tempfile'})

def __getattr__(name: str) -> Any:
    mod_name = _SYMBOL_TO_MODULE.get(name)
    if mod_name is not None:
        mod = importlib.import_module(mod_name, __name__)
        val = getattr(mod, name)
        globals()[name] = val
        return val
    if name in _STDLIB_EXPORTS:
        val = importlib.import_module(name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

def __dir__() -> List[str]:
    return sorted(set(globals()) | set(_SYMBOL_TO_MODULE) | set(_STDLIB_EXPORTS))
