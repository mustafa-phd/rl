"""Lazy PEP 562 facade for `verifier.security_checks`."""

from __future__ import annotations

from typing import Dict, Tuple

from verifier.lazy_facade import make_lazy_facade

_EXPORTS: Dict[str, Tuple[str, ...]] = {
    'verifier.core': (
        'ALLOWED_UNSAFE_CRATES', 'CANONICAL_PORT_REJECTION_VECTORS',
        'CT_EQ_HELPER_NAME_RE', 'CodeBlock',
        'EX05_ALG_NONE_WHITESPACE_VECTORS', 'EX05_JWKS_COOLDOWN_VECTORS',
        'EX05_OIDC_AZP_TEMPORAL_VECTORS', 'EX09_TOKEN_LIFETIME_VECTORS',
        'EX10_NOSTD_PARITY_VECTORS', 'EX11_HARDENING_PARITY_VECTORS',
        'MAX_JWT_LEEWAY_SECS',
        'RUST2024_LEGACY_ADDR_OF_MACRO_RE', 'SECURITY_DRIFT_LINT_ALLOW_FILE_RE',
        'SECURITY_DRIFT_LINT_ALLOW_RE', 'TYPESTATE_LINT_ALLOW_FILE_RE',
        'TYPESTATE_LINT_ALLOW_RE',
        'WEBHOOK_NONCE_IDENT_RE', 'WAVE2_STATE_BOUND_RE',
        'find_matching_angle', 'find_matching_paren_end', 'is_fence_close',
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
        '_EXTRA_SECURITY_STRUCT_NAMES',
        'is_vulnerable_demo_block',
        '_strip_rust_file_exemptions',
        'verify_blocking_in_async_guardrails', 'verify_constant_time_helper_guardrails',
        'verify_cve_factual_guardrails', 'verify_duplicate_ct_eq_definitions',
        'verify_h2_downgrade_guardrails', 'verify_security_drift_guardrails',
        'verify_ssrf_numeric_ip_pinning_guardrails',
    ),
    '.auth_extractor_encapsulation': (
        '_POST_AUTH_STORAGE_ERROR_ENUMS',
        '_PREAUTH_ERROR_ENUM_SUFFIXES',
        '_PREAUTH_HEAP_PAYLOAD_TYPES', '_PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES',
        '_SECURITY_POLICY_STRUCT_CRATE_PREFIXES', '_SECURITY_POLICY_STRUCT_SUFFIXES',
        'is_unvalidated_pending_order_input', 'verify_app_state_and_order_by_guardrails',
        'verify_auth_extractor_encapsulation_guardrails',
        'verify_no_self_attesting_provenance_structs',
        'verify_primitive_security_policy_enums_and_issuer_guardrails',
        'verify_session_auth_security_drift_guardrails',
    ),
    '.preauth_error_zero': (
        '_EX10_FN_CALL_VECTORS', '_EX10_HARDENED_XDP_PARITY_VECTORS',
        '_EX10_MMIO_REQUIRED_GUARD_CALLS',
        '_has_rust_fn_call_site', '_read_rs_tree_text', 'verify_jwt_claims_guardrails',
        'verify_policy_struct_encapsulation_guardrails',
        'verify_preauth_error_zero_alloc_guardrails',
        'verify_rust_file_security_drift_guardrails',
    ),
    '.exercise_security_parity': (
        '_check_typestate_builder_option_antipattern',
        'verify_exercise_security_parity',
        'verify_no_option_unwrap_or_default_in_typestate_builders',
    ),
    '.exercise_parity_hygiene': (
        'ALLOWED_GLOBAL_ALLOC_FILE', 'REQUIRED_ALLOC_BUDGET_EXERCISES',
        'verify_examples_target_feature_safety', 'verify_no_contains_key_before_insert',
        'verify_single_global_alloc_harness',
    ),
    '.token_issuer_secret': (
        'verify_invariant_secret_zeroize_guard',
        'verify_token_issuer_secret_string_returns', 'verify_ttl_store_consumer_hygiene',
    ),
    '.monotonic_replay_guard': (
        'verify_monotonic_replay_watermark_guard',
    ),
    '.json_redaction_validity': (
        '_collect_safety_audit_files', '_collect_verifier_audit_files', 'run_ex_guard_audit',
        'verify_json_redaction_validity', 'verify_level1_redaction_hardening',
        'verify_unsafe_code_governance', 'verify_verifier_sealing_and_secret_derives',
    ),
    '.from_request_parts': (
        '_CANONICAL_ENCODER_FILES', '_TTL_STORE_DUP_HMAC_FNS', '_UTF8_NO_PANIC_CRATES',
        '_exercise_module_forbids_unsafe', 'verify_examples_no_production_expect',
        'verify_from_request_parts_raw_header_guardrails',
        'verify_level04_tokio_no_production_panics',
        'verify_stack_buf_and_zeroization_guardrails',
    ),
    '.shared_primitive_deduplication': (
        '_L09_AEAD_LESSON_REL', '_L09_VM_LESSON_REL',
        'verify_canonical_encoder_no_panics', 'verify_durable_persistent_honesty',
        'verify_level09_security_parity', 'verify_rust_fn_length_budget',
        'verify_shared_primitive_deduplication',
    ),
    '.no_hardcoded_past': (
        'verify_concurrency_limit_per_route_guardrail',
        'verify_level05_pedagogical_security_parity',
        'verify_no_hardcoded_past_clock_timestamps',
        'verify_rust_file_concurrency_limit_per_route',
    ),
    '.bft_no_hardcoded': ('verify_bft_no_hardcoded_safety_preserved',),
    '.plaintext_secret_guard': ('verify_plaintext_secret_and_forgeable_fingerprint_guardrails',),
    '.ffi_and_ed25519_guards': ('verify_canonical_ed25519_key_guardrails', 'verify_ffi_foreign_mod_guardrails'),
    '.level11_security_guards': (
        'verify_ebpf_unchecked_data_add_ast',
        'verify_empty_rustls_signer_stub_guard',
        'verify_extern_c_catch_unwind_ast',
        'verify_level11_security_code_guardrails',
        'verify_reversible_vault_xor_and_slsa_gate_guard',
        'verify_traceparent_rust_code_guard',
    ),
    '.safe_raw_ptr_write_guard': ('verify_safe_raw_ptr_write_code', 'verify_safe_raw_ptr_write_markdown_guard', 'verify_safe_raw_ptr_write_repo_guard'),
    '.primitive_facade_guard': ('verify_primitive_facade_guard',),
    '.primitives_boilerplate_guard': ('verify_primitives_boilerplate_guard',),
    '.shadowed_primitives_guard': ('CANONICAL_PRIMITIVE_OWNERS', 'verify_shadowed_primitives_guard'),
    '.level06_crate_hygiene': ('verify_level06_crate_hygiene',),
    '.level12_backpressure_guard': ('verify_level12_backpressure_guard',),
    '.level11_vault_guard': ('verify_level11_vault_guard',),
    '.level20_exercise_parity': ('verify_level20_exercise_security_parity',),
    '.fail_closed_clock_guard': ('verify_fail_closed_clock_and_instant_guard',),
    '.bounded_security_maps': ('verify_bounded_security_maps_guard',),
    '.csp_policy_guard': ('verify_csp_policy_guard',),
    '.panic_lint_suppression_guard': ('verify_panic_lint_suppression',),
    '.encapsulation_and_ctor_guard': ('verify_encapsulation_and_ctor_guard',),
    '.ast_policy_dispatcher': (
        'format_audit_finding',
        'get_registry_guard_fn',
        'get_registry_repo_guard_specs',
        'matches_audit_policy',
        'run_registry_audit_guard',
        'run_shared_ast_policy_pass',
        'run_shared_ast_policy_pass_by_guard',
    ),
    '.capstone_safety_guard': ('verify_capstone_safety_guard',),
    '.poisoned_lock_guard': ('verify_poisoned_lock_guard',),
    '.provenance_hygiene': ('check_provenance_hygiene',),
}
_STDLIB_EXPORTS = frozenset({'json', 'os', 'pathlib', 're', 'shutil', 'subprocess', 'sys', 'tempfile'})
_SYMBOL_TO_MODULE, _base_getattr, _base_dir = make_lazy_facade(
    __name__, globals(), _EXPORTS, stdlib_exports=_STDLIB_EXPORTS
)


def __getattr__(name: str):
    try:
        return _base_getattr(name)
    except AttributeError:
        from .ast_policy_dispatcher import get_registry_guard_fn

        fn = get_registry_guard_fn(name)
        if fn is not None:
            globals()[name] = fn
            return fn
        raise


def __dir__():
    from .ast_policy_dispatcher import get_registry_repo_guard_specs

    return sorted(set(_base_dir()) | set(get_registry_repo_guard_specs()))
