"""Lazy PEP 562 facade for `verifier.core`."""

from __future__ import annotations

import importlib
from typing import Any, Dict, List, Tuple

_EXPORTS: Dict[str, Tuple[str, ...]] = {
    'verifier.parsers': (
        'CargoWorkspaceResolver', 'FeatureActivation', 'YamlParseError',
        'collect_all_declared_dep_extra_features', 'expand_feature_activations',
        'extract_markdown_http_link_urls', 'is_rust_fence_info', 'parse_fence_info_tokens',
        'parse_yaml_workflow',
    ),
    'verifier.snapshot': (
        'RepoSnapshot', 'get_active_snapshot', 'snapshot_iter_manifests',
        'snapshot_iter_rs_files', 'snapshot_read_text', 'use_snapshot',
    ),
    '.basic_syntax_reteach_rule': (
        'ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS', 'ALLOWED_UNSAFE_CRATES',
        'ALLOWED_UNSAFE_OP_LINT_LEVELS', 'BASIC_SYNTAX_RETEACH_RULES', 'BasicSyntaxReteachRule',
        'CARGO_TOML_PACKAGE_NAME_RE', 'CrossLevelTopicOwnershipRule',
        'DISALLOWED_BLOCK_EDITIONS', 'EX05_OIDC_AZP_TEMPORAL_VECTORS',
        'EX09_TOKEN_LIFETIME_VECTORS', 'EX10_NOSTD_PARITY_VECTORS',
        'EX11_HARDENING_PARITY_VECTORS', 'FORBID_UNSAFE_CODE_RE', 'LEAKED_PROMPT_META_RE',
        'MIN_LEVEL12_DOCKER_RUST_VERSION', 'REDUNDANT_BLOCK_EDITIONS',
        'REQUIRED_WORKSPACE_EDITION', 'REQUIRED_WORKSPACE_RESOLVER',
        'REQUIRED_WORKSPACE_RUST_VERSION', 'RUST2024_LEGACY_ADDR_OF_MACRO_RE',
        'RUST_BOOKWORM_IMAGE_RE', 'RUST_DOCKER_IMAGE_OVERRIDE_RE',
        'SECURITY_DRIFT_LINT_ALLOW_FILE_RE', 'SECURITY_DRIFT_LINT_ALLOW_RE',
        'TOOLCHAIN_MSRV_FALLBACK_RE', 'TOOLCHAIN_POLICY_PROSE_RULES',
        'TOOLCHAIN_RESOLVER2_BASELINE_RE', 'TOOLCHAIN_STALE_RUSTC_PIN_RE',
        'ZEROIZE_REQUIRED_CRYPTO_CRATES',
    ),
    '.code_block': (
        'CROSS_LEVEL_TOPIC_OWNERS', 'CodeBlock', 'MIRI_COMPILE_ONLY_TOOL_TAG_RE', 'Stats',
        'extract_fenced_blocks', 'is_fence_close', 'parse_fence_open', 'rustc_worker_count',
    ),
    '.compile_fail_doctest': (
        'CompileFailDoctest', 'DOCTEST_CRATE_ATTR_RE', 'UNCODED_COMPILE_FAIL_MARKER_RE',
        'collect_markdown_files',
    ),
    '.constants_and_patterns': (
        'ACTIVE_NO_STD_RE', 'ALL_COURSE_LEVELS', 'ANTI_SPOILER_EXERCISE_DIR_RE',
        'ANTI_SPOILER_LEVEL_DIR_RE', 'BLOCKQUOTE_PREFIX_RE', 'CANONICAL_PORT_REJECTION_VECTORS',
        'CHECKED_ARITH_OPTION_ORD_RE', 'COURSE_FORBIDDEN_GAMEDEV_RE', 'COURSE_FORBIDDEN_GUI_RE',
        'COURSE_FORBIDDEN_MACOS_XNU_RE', 'COURSE_FORBIDDEN_ROADMAP_FRAMING_RE',
        'COURSE_FORBIDDEN_RUSQLITE_RE', 'COURSE_FORBIDDEN_WASM_RE',
        'COURSE_FORBIDDEN_WINDOWS_INTERNALS_RE', 'COURSE_FORBIDDEN_WORDPRESS_RE',
        'CT_EQ_HELPER_NAME_RE', 'DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS',
        'DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS', 'DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS',
        'DEFAULT_MAX_CONSECUTIVE_RUST_LINES', 'DEFAULT_MAX_LESSON_BULLET_CHARS',
        'DEFAULT_MAX_LESSON_PROSE_CHARS', 'DEFAULT_MAX_LESSON_TABLE_ROW_CHARS',
        'DEFAULT_MAX_LIST_BLOCK_CHARS', 'DEFAULT_MAX_LIST_BLOCK_ITEMS',
        'DEFAULT_MAX_README_TABLE_ROW_CHARS', 'DEFAULT_MAX_RUST_BLOCK_LINES',
        'DEFAULT_MAX_RUST_LINE_CHARS', 'DEFAULT_MAX_UNLINKED_SOURCE_CHARS',
        'DEFAULT_MIN_INTERLEAVED_PROSE_LINES', 'DEFAULT_POST_TABLE_HIGH_MIN_SHARED_TOKENS',
        'DEFAULT_POST_TABLE_HIGH_OVERLAP_THRESHOLD', 'DEFAULT_POST_TABLE_LOOKAHEAD_LINES',
        'DEFAULT_POST_TABLE_MIN_SHARED_TOKENS', 'DEFAULT_POST_TABLE_OVERLAP_THRESHOLD',
        'DEFAULT_SOURCE_URL_LEVELS', 'DEFAULT_SOURCE_URL_LEVELS_STR', 'DETAILS_OPEN_TAG_RE',
        'EX05_ALG_NONE_WHITESPACE_VECTORS', 'EX05_JWKS_COOLDOWN_VECTORS',
        'EXTERNAL_CODE_PATTERNS', 'EXTERNAL_HEADER_SERDE_RE', 'FN_MAIN_RE',
        'GRAPHQL_RECURSIVE_DFS_RE', 'GRAPHQL_VALIDATE_FRAGMENT_GRAPH_RE',
        'HARDENING_APPENDIX_HEADING_RE', 'HTML_DETAILS_SUMMARY_RE', 'HTML_WRAPPER_LINE_RE',
        'HTTPS_MARKDOWN_LINK_RE', 'INLINE_ASM_RE', 'INLINE_CODE_RE', 'JWT_CASE_SENSITIVE_TYP_RE',
        'JWT_LEEWAY_ASSIGN_RE', 'JWT_LIFETIME_BOUND_GUARD_RE', 'JWT_NBF_EXP_WINDOW_GUARD_RE',
        'JWT_VALIDATE_NBF_RE', 'JWT_VALIDATION_NEW_RE', 'LABELED_SUMMARY_HEADING_RE',
        'LESSON_FORBIDDEN_MACOS_DARWIN_RE', 'LESSON_FORBIDDEN_WINDOWS_PE_RE',
        'LESSON_INCIDENTAL_MACHO_RE', 'LESSON_MACHO_TERM_RE', 'LEVEL_DIR_NUM_RE', 'LINK_RE',
        'MARKDOWN_HEADING_RE', 'MARKDOWN_HR_RE', 'MARKDOWN_LIST_ITEM_RE',
        'MARKDOWN_TABLE_SEP_RE', 'MAX_CLOSING_TAKEAWAYS', 'MAX_JWT_LEEWAY_SECS',
        'MIN_CLOSING_TAKEAWAYS', 'NON_CORE_TEACHING_H2_RE', 'OPENING_META_ANNOUNCEMENT_RE',
        'OVERLAP_STOPWORDS', 'OVERLAP_TOKEN_RE', 'PASETORS_IMPLICIT_ASSERTION_RE',
        'PRACTICAL_EXAMPLE_H2_RE', 'README_OUT_OF_SCOPE_DISCLAIMER_RE',
        'README_TABLE_ROW_GUARDRAIL_PATHS', 'REBUILT_APPENDIX_LEVELS', 'REBUILT_APPLIED_LEVELS',
        'REBUILT_STRICT_NON_RUST_LINE_LEVELS', 'REBUILT_STRICT_RUST_LINE_LEVELS',
        'REBUILT_WORKING_OPENING_LEVELS', 'REQUIRED_LEN_PATTERNS', 'RETENTION_LEEWAY_FN_RE',
        'REVOCATION_STORE_TRAIT_RE', 'RUNTIME_MARKER_RE', 'SERDE_DERIVE_RE',
        'SKIP_COMMENT_PREFIXES', 'SOURCE_BOILERPLATE_RE', 'STRICT_MAX_NON_RUST_LINE_CHARS',
        'STRICT_MAX_RUST_LINE_CHARS', 'TEST_ATTR_NAME_RE', 'TYPESTATE_LINT_ALLOW_FILE_RE',
        'TYPESTATE_LINT_ALLOW_RE', 'UNSAFE_CODE_RE', 'WALKTHROUGH_MARKER_RE',
        'WEBHOOK_MAC_CALL_RE', 'WEBHOOK_MAC_UPDATE_CALL_RE', 'WEBHOOK_NONCE_IDENT_RE',
        'WEBHOOK_NONCE_PARAM_RE', 'is_course_track_markdown_path', 'is_non_core_teaching_h2',
        'iter_course_track_markdown_files',
    ),
    '.is_miri_compile': (
        'EXPECT_ERROR_COMMENT_RE', 'EXPECT_ERROR_FENCE_RE', 'FN_QUALIFIER_WORDS',
        'find_disallowed_block_editions', 'find_redundant_block_editions',
        'first_diagnostic_line', 'has_uncoded_compile_fail_marker', 'miri_manifest_text',
        'resolve_block_edition',
    ),
    '.rust_text_helpers': (
        'extract_all_fn_bodies', 'extract_braced_span',
        'extract_fn_sig_and_body', 'find_struct_pub_fields', 'has_leading_vulnerable_marker',
        'normalize_level_prefixes', 'skip_balanced', 'strip_leading_rust_attrs',
    ),
    '.shared_patterns': (
        'ARABIC_CHAR_RE', 'BACKTICK_SLUG_RE', 'BRACKETED_RS_FILE_RE', 'DETAILS_CLOSE_TAG_RE',
        'EXACT_ERROR_CODE_RE', 'FN_OPEN_RECORD_RE', 'H2_HEADING_PREFIX_RE',
        'HTTP_URL_STRIP_RE', 'INLINE_BACKTICK_SPAN_RE', 'MOD_SEALED_OR_PRIVATE_RE',
        'MOD_SEALED_RE', 'NUMBERED_H2_PREFIX_RE', 'NUMBERED_LIST_LINE_RE',
        'RUST_IDENT_CAPTURE_RE', 'RUST_IDENT_WORD_RE', 'UNWRAP_DEK_CALL_RE',
    ),
    '.strip_fenced_blocks': (
        'ADDITIVE_AFTER_COUNT_RE', 'ADDITIVE_CLAUSE_LINE_RE', 'ALL_MILESTONE_COVERAGE_RE',
        'ARABIC_EXERCISE_COUNT_RE', 'CARGO_PACKAGE_ARG_RE', 'DOCTEST_FN_MAIN_RE',
        'EX_CRATE_LEVEL_RE', 'EX_CRATE_NAME_RE', 'LEVEL_CD_INSTRUCTION_RE',
        'MARKDOWN_LINK_TARGET_SUB_RE', 'PARENT_EXAMPLES_SCRIPT_RE', 'ROOT_MANIFEST_PARENT_RE',
        'RUSTC_EMITTED_ERROR_CODE_RE', 'RUSTC_ERROR_CODE_RE', 'TEST_ATTR_LINE_RE',
        'WAVE2_STATE_BOUND_RE', 'ZERO_DEPENDENCY_CLAIM_RE', 'ZERO_DEP_DEFAULT_SCOPE_RE',
        'ZERO_DEP_RUNTIME_SCOPE_RE', 'crate_package_name', 'find_matching_angle',
        'find_matching_paren_end', 'flush_block_buffer', 'has_test_attribute', 'mask_spans',
        'parse_workspace_members', 'skip_balanced_delims', 'split_top_level_commas',
        'strip_fenced_blocks_for_links',
    ),
}
_SYMBOL_TO_MODULE: Dict[str, str] = {sym: mod for mod, syms in _EXPORTS.items() for sym in syms}

__all__ = sorted(_SYMBOL_TO_MODULE)

def __getattr__(name: str) -> Any:
    mod_name = _SYMBOL_TO_MODULE.get(name)
    if mod_name is not None:
        mod = importlib.import_module(mod_name, __name__)
        val = getattr(mod, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

def __dir__() -> List[str]:
    return sorted(set(globals()) | set(_SYMBOL_TO_MODULE))
