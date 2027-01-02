"""Lazy PEP 562 facade for `verifier.rust_audit`."""

from __future__ import annotations

from typing import Dict, Tuple

from verifier.lazy_facade import make_lazy_facade

_EXPORTS: Dict[str, Tuple[str, ...]] = {
    'verifier.snapshot': ('RepoSnapshot', 'get_active_snapshot', 'register_snapshot_close_hook'),
    '.rust_comment_span': (
        'RustCommentSpan', 'RustConstSymbol', 'RustCrateAttrs', 'RustEnumSymbol', 'RustFnSymbol',
        'RustImplSymbol', 'RustLexResult', 'RustMacroSymbol', 'RustModSymbol', 'RustStructField',
        'RustStructSymbol', 'RustSymbolIndex', 'RustTraitSymbol', 'RustTypeAliasSymbol',
        'RustUseSymbol', '_DEFAULT_REPO_ROOT', '_EMPTY_SYMBOL_INDEX',
        '_EX_GUARD_AUDIT_BIN_CACHE', '_EX_GUARD_AUDIT_BIN_ENV', '_REAL_SUBPROCESS_POPEN',
        '_REAL_SUBPROCESS_RUN', '_SNAPSHOT_AUDIT_BIN_CACHE',
        '_find_exercises_workspace_for_audit', '_is_ex_guard_audit_fresh', 'compute_line_ranges',
        'reset_ex_guard_audit_freshness_cache', 'resolve_ex_guard_audit_bin',
    ),
    '.close_snapshot_audit': (
        '_AuditWorker', '_FALLBACK_WORKERS', '_LIVE_WORKERS', '_SNAPSHOT_WORKERS',
        '_WORKERS_LOCK', '_decode_crate_attrs', '_decode_fn_symbols', '_decode_lex_result',
        '_decode_struct_symbols', '_decode_type_and_trait_symbols', '_get_fallback_worker',
        '_get_snapshot_worker', '_iter_dict_list', '_opt_str', '_should_use_persistent_worker',
        '_str_tuple', 'close_all_audit_workers', 'close_snapshot_audit_worker',
        'run_ex_guard_audit_batch',
    ),
    '.crate_id_for': (
        '_RS_BATCH_CHECKS', '_SNAPSHOT_AST_FINDINGS_CACHE', '_SNAPSHOT_CRATE_ID_CACHE',
        '_SNAPSHOT_EXERCISE_CACHE', '_SNAPSHOT_LEX_CACHE', '_SNAPSHOT_RS_BATCH_DONE',
        '_SNAPSHOT_SYMBOL_INDEX_CACHE', '_SNIPPET_SECURITY_CHECKS', '_adapt_lex_result',
        '_canonical_cache_key', '_decode_item_symbols', '_decode_symbol_index',
        '_ensure_snapshot_rs_batch', '_lex_rust2024_standalone', '_make_masked_self_lex',
        'crate_id_for_rs_path', 'prewarm_snapshot_snippets',
    ),
    '.lex_rust2024_via': (
        '_audit_ast_checks_standalone', '_filter_cached_findings',
        '_inspect_exercise_standalone', '_symbol_index_standalone', 'audit_ast_checks_via_audit',
        'cache_line_masked_lex', 'count_inline_cfg_test_lines_via_audit', 'get_cfg_test_spans_via_audit',
        'get_rust_crate_attrs', 'get_rust_symbol_index', 'inspect_exercise_via_audit',
        'lex_rust2024_via_audit', 'strip_cfg_test_via_audit', 'symbol_index_via_audit',
    ),
    '.lazy_variants': (
        'register_cfg_test_stripped_variant', 'register_comment_stripped_variant',
        'register_doc_exemption_variant',
    ),
    '.run_ex_guard': ('run_ex_guard_audit_files',),
    '.ast_cache': ('dump_audit_registry', 'dump_audit_registry_payload', 'registry_str_tuple'),
    '.ast_queries': (
        'extract_rust_type_decl_names', 'find_ast_enums', 'find_ast_fns', 'find_ast_impls',
        'find_ast_structs', 'has_ast_enum', 'has_ast_fn', 'has_ast_fn_main', 'has_ast_impl',
        'has_ast_item_decl', 'has_ast_struct', 'has_rust_item_keyword_token',
        'is_forgeable_pub_struct', 'normalize_rust_type',
    ),
    '.check_profiles': (
        'is_internal_tooling_crate', 'is_structural_only_rs_file',
        'projection_options_for_rs_request', 'projection_options_for_snippet',
    ),
    '.prewarm_registry': (
        'AstPrewarmContract', 'collect_prewarm_contract_requests',
        'collect_prewarm_lex_snippets', 'get_registered_ast_prewarm_contracts',
        'register_ast_prewarm_contract', 'register_lex_prewarm_collector',
    ),
    '.rust_exemption_index': (
        'RustExemptionIndex', 'compute_rust_exempted_lines', 'get_rust_exemption_index',
        'mask_typestate_allow_lines_unified', 'parse_compile_fail_doc_lines',
        'strip_rust_exemptions',
    ),
    '.clone_window_audit': (
        'CLONE_WINDOW_LINES', 'MAX_CROSS_CRATE_CLONE_WINDOWS',
        'STARTER_SOLUTION_CLONE_ALLOWLIST', 'find_cross_crate_clone_windows',
        'normalize_rust_lines_for_clones', 'verify_cross_crate_clone_windows',
    ),
    '.rust_code_helpers': (
        'classify_block', 'collect_rust_literal_ranges', 'extract_block_expected_error_codes',
        'extract_brace_body', 'extract_fn_body', 'extract_fn_body_spans',
        'extract_fn_decl_and_body_spans', 'find_matching_brace',
        'is_miri_compile_only_tool_block', 'mask_rust_literals', 'prepare_rust_block_source',
        'should_skip_block', 'strip_line_comments',
    ),
}
_STDLIB_EXPORTS = frozenset({'json', 'os', 'pathlib', 'subprocess'})
_SYMBOL_TO_MODULE, __getattr__, __dir__ = make_lazy_facade(
    __name__, globals(), _EXPORTS, stdlib_exports=_STDLIB_EXPORTS
)

__all__ = [
    'AstPrewarmContract', 'CLONE_WINDOW_LINES', 'MAX_CROSS_CRATE_CLONE_WINDOWS',
    'STARTER_SOLUTION_CLONE_ALLOWLIST',
    'RustCommentSpan', 'RustConstSymbol', 'RustCrateAttrs', 'RustEnumSymbol', 'RustExemptionIndex',
    'RustFnSymbol', 'RustImplSymbol', 'RustLexResult', 'RustMacroSymbol', 'RustModSymbol',
    'RustStructField', 'RustStructSymbol', 'RustSymbolIndex', 'RustTraitSymbol',
    'RustTypeAliasSymbol', 'RustUseSymbol', 'audit_ast_checks_via_audit', 'cache_line_masked_lex',
    'classify_block', 'close_all_audit_workers', 'close_snapshot_audit_worker',
    'collect_prewarm_contract_requests', 'collect_prewarm_lex_snippets',
    'collect_rust_literal_ranges', 'compute_line_ranges', 'compute_rust_exempted_lines',
    'count_inline_cfg_test_lines_via_audit', 'crate_id_for_rs_path', 'dump_audit_registry',
    'extract_block_expected_error_codes', 'extract_brace_body', 'extract_fn_body',
    'extract_fn_body_spans', 'extract_fn_decl_and_body_spans', 'find_matching_brace',
    'get_cfg_test_spans_via_audit', 'get_registered_ast_prewarm_contracts',
    'get_rust_crate_attrs', 'get_rust_exemption_index',
    'get_rust_symbol_index', 'inspect_exercise_via_audit', 'is_miri_compile_only_tool_block',
    'lex_rust2024_via_audit', 'mask_rust_literals', 'mask_typestate_allow_lines_unified',
    'parse_compile_fail_doc_lines', 'prepare_rust_block_source', 'prewarm_snapshot_snippets',
    'projection_options_for_rs_request', 'projection_options_for_snippet',
    'register_ast_prewarm_contract', 'register_lex_prewarm_collector',
    'reset_ex_guard_audit_freshness_cache', 'resolve_ex_guard_audit_bin',
    'run_ex_guard_audit_batch', 'run_ex_guard_audit_files', 'should_skip_block',
    'strip_cfg_test_via_audit', 'strip_line_comments', 'strip_rust_exemptions',
    'symbol_index_via_audit', 'find_cross_crate_clone_windows',
    'normalize_rust_lines_for_clones', 'verify_cross_crate_clone_windows',
]
