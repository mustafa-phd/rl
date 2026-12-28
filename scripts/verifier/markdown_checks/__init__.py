"""Lazy PEP 562 facade for `verifier.markdown_checks`."""

from __future__ import annotations

import importlib
from typing import Any, Dict, List, Tuple

_EXPORTS: Dict[str, Tuple[str, ...]] = {
    'verifier.core': (
        'BASIC_SYNTAX_RETEACH_RULES', 'BLOCKQUOTE_PREFIX_RE', 'BasicSyntaxReteachRule',
        'COURSE_FORBIDDEN_GAMEDEV_RE', 'COURSE_FORBIDDEN_GUI_RE',
        'COURSE_FORBIDDEN_MACOS_XNU_RE', 'COURSE_FORBIDDEN_ROADMAP_FRAMING_RE',
        'COURSE_FORBIDDEN_RUSQLITE_RE', 'COURSE_FORBIDDEN_WASM_RE',
        'COURSE_FORBIDDEN_WINDOWS_INTERNALS_RE', 'COURSE_FORBIDDEN_WORDPRESS_RE',
        'CROSS_LEVEL_TOPIC_OWNERS', 'CodeBlock', 'CrossLevelTopicOwnershipRule',
        'DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS', 'DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS',
        'DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS', 'DEFAULT_MAX_CONSECUTIVE_RUST_LINES',
        'DEFAULT_MAX_LESSON_BULLET_CHARS', 'DEFAULT_MAX_LESSON_PROSE_CHARS',
        'DEFAULT_MAX_LESSON_TABLE_ROW_CHARS', 'DEFAULT_MAX_LIST_BLOCK_CHARS',
        'DEFAULT_MAX_LIST_BLOCK_ITEMS', 'DEFAULT_MAX_README_TABLE_ROW_CHARS',
        'DEFAULT_MAX_RUST_BLOCK_LINES', 'DEFAULT_MAX_RUST_LINE_CHARS',
        'DEFAULT_MAX_UNLINKED_SOURCE_CHARS', 'DEFAULT_MIN_INTERLEAVED_PROSE_LINES',
        'DEFAULT_POST_TABLE_HIGH_MIN_SHARED_TOKENS', 'DEFAULT_POST_TABLE_HIGH_OVERLAP_THRESHOLD',
        'DEFAULT_POST_TABLE_LOOKAHEAD_LINES', 'DEFAULT_POST_TABLE_MIN_SHARED_TOKENS',
        'DEFAULT_POST_TABLE_OVERLAP_THRESHOLD', 'DEFAULT_SOURCE_URL_LEVELS',
        'HARDENING_APPENDIX_HEADING_RE', 'HTML_DETAILS_SUMMARY_RE', 'HTML_WRAPPER_LINE_RE',
        'HTTPS_MARKDOWN_LINK_RE', 'INLINE_CODE_RE', 'LABELED_SUMMARY_HEADING_RE',
        'LESSON_FORBIDDEN_MACOS_DARWIN_RE', 'LESSON_FORBIDDEN_WINDOWS_PE_RE',
        'LESSON_INCIDENTAL_MACHO_RE', 'LESSON_MACHO_TERM_RE', 'LEVEL_DIR_NUM_RE', 'LINK_RE',
        'MARKDOWN_HEADING_RE', 'MARKDOWN_HR_RE', 'MARKDOWN_LIST_ITEM_RE',
        'MARKDOWN_TABLE_SEP_RE', 'MAX_CLOSING_TAKEAWAYS', 'MIN_CLOSING_TAKEAWAYS',
        'OPENING_META_ANNOUNCEMENT_RE', 'OVERLAP_STOPWORDS', 'OVERLAP_TOKEN_RE',
        'README_OUT_OF_SCOPE_DISCLAIMER_RE', 'README_TABLE_ROW_GUARDRAIL_PATHS',
        'REBUILT_APPENDIX_LEVELS', 'REBUILT_STRICT_NON_RUST_LINE_LEVELS',
        'REBUILT_STRICT_RUST_LINE_LEVELS', 'REBUILT_WORKING_OPENING_LEVELS',
        'REQUIRED_LEN_PATTERNS', 'RUST2024_LEGACY_ADDR_OF_MACRO_RE', 'SKIP_COMMENT_PREFIXES',
        'SOURCE_BOILERPLATE_RE', 'STRICT_MAX_NON_RUST_LINE_CHARS', 'STRICT_MAX_RUST_LINE_CHARS',
        'Stats', 'TOOLCHAIN_POLICY_PROSE_RULES', 'UNCODED_COMPILE_FAIL_MARKER_RE',
        'is_fence_close', 'parse_fence_open', 'parse_workspace_members',
        'collect_markdown_files', 'extract_fenced_blocks', 'strip_fenced_blocks_for_links',
    ),
    'verifier.parsers': (
        'CargoWorkspaceResolver', 'FeatureActivation', 'YamlParseError',
        'collect_all_declared_dep_extra_features', 'expand_feature_activations',
        'extract_markdown_http_link_urls', 'is_rust_fence_info', 'parse_fence_info_tokens',
        'parse_yaml_workflow',
    ),
    'verifier.rust_audit': (
        'audit_ast_checks_via_audit', 'classify_block', 'extract_block_expected_error_codes',
        'get_rust_symbol_index', 'is_miri_compile_only_tool_block', 'should_skip_block',
        'strip_line_comments', 'symbol_index_via_audit',
    ),
    'verifier.snapshot': (
        'RepoSnapshot', 'get_active_snapshot', 'snapshot_iter_manifests',
        'snapshot_iter_rs_files', 'snapshot_read_text', 'use_snapshot',
    ),
    '.index_and_manifest': (
        'PLAIN_HTTP_URL_RE', 'UNTRUSTED_MIRROR_DOMAINS', '_SCRIPTS_DIR',
        '_untrusted_mirror_domain', '_verify_sources_file_parity',
        '_verify_workspace_manifest_parity', 'normalize_source_url',
        'verify_bibliography_parity', 'verify_index_and_manifest_parity',
    ),
    '.lesson_nav_chain': ('verify_lesson_nav_chain',),
    '.lesson_readme_backlink': (
        'DEFAULT_CROSS_LEVEL_DUP_MIN_LINES', 'DEFAULT_CROSS_LEVEL_DUP_SIMILARITY',
        '_LESSON_INLINE_UNCODED_MARKER_RE', '_POSITIVE_BLOCK_TOKEN_RE',
        '_append_lesson_safety_finding', '_check_basic_syntax_reteach',
        '_format_missing_safety_site', '_format_topic_owners',
        '_has_lesson_uncoded_compile_fail_marker', '_is_contextual_one_line_reminder',
        '_line_links_to_any_owner', '_split_non_fenced_sections', 'normalize_rust_block_lines',
        'verify_lesson_readme_backlink', 'verify_no_cross_level_duplicate_rust_blocks',
        'verify_no_duplicate_compile_fail_blocks', 'verify_no_near_duplicate_positive_blocks',
    ),
    '.cross_level_topic': (
        'HEADING_RE', 'HTML_TAG_RE', '_HASH_DOS_LOOKUP_O_N2_RE', '_HASH_DOS_SINGLE_LOOKUP_ON_RE',
        '_NESTED_NICHE_HARDCODED_RE', '_NICHE_UNSPECIFIED_DISCLAIMER_RE',
        '_check_domain_topic_ownership', '_get_cached_heading_slugs',
        'extract_markdown_heading_slugs', 'format_level_label', 'parse_source_url_levels',
        'slugify_heading', 'verify_cross_level_topic_ownership', 'verify_relative_links',
        'verify_scientific_claims',
    ),
    '.source_urls': (
        '_STARTER_LAB_FACADE_MARKER_RE', 'describe_exclusion_scope',
        'verify_companion_crate_links', 'verify_course_exclusions', 'verify_source_urls',
        'verify_standalone_framing', 'verify_starter_lab_no_facade_links',
        'verify_toolchain_policy_prose',
    ),
    '.rust_block_length': (
        'LEVEL_09_NO_SINGLE_LINE_GUARD_FILES', 'SINGLE_LINE_RETURN_GUARD_RE',
        '_HTML_COMMENT_INLINE_RE', '_MULTI_IMPL_DECL_RE', '_MULTI_PUB_FIELD_RE',
        '_count_adjacent_block_separator_lines', '_count_substantive_prose_lines',
        '_strip_trailing_rust_line_comment', 'verify_consecutive_rust_block_walls',
        'verify_lesson_rust_line_lengths', 'verify_rust_block_length',
        'verify_rust_block_line_length',
    ),
    '.adjacent_fenced_blocks': (
        '_check_table_row_lengths', '_course_doc_label', '_is_lesson_file',
        '_is_readme_table_row_target', '_iter_logical_list_blocks',
        'verify_adjacent_fenced_blocks', 'verify_lesson_bullet_length',
        'verify_lesson_prose_length', 'verify_lesson_table_row_length',
        'verify_list_block_limits', 'verify_readme_table_row_length',
    ),
    '.blockquote_length': (
        '_is_commonmark_punctuation', '_is_commonmark_whitespace', '_tokenize_for_overlap',
        'verify_blockquote_length', 'verify_closing_takeaway_length',
        'verify_heading_table_spacing', 'verify_post_table_duplication',
    ),
    '.markdown_bold_delimiters': (
        'DEFAULT_MAX_LESSON_LINES', 'LEGACY_MAX_LESSON_LINES_RATCHET',
        '_check_ignored_rust_block_governance', '_check_skipped_rust_block_governance',
        '_unsafe_fn_has_safety_doc', 'verify_len_structure', 'verify_lesson_line_count',
        'verify_markdown_bold_delimiters',
    ),
    '.lesson_code_block': (
        '_BINCODE_ADVISORY_RE', '_BINCODE_WORD_RE', '_EXTERNAL_ATTR_RE',
        '_EXTERNAL_CLOSURE_PARAM_RE', '_EXTERNAL_FN_DEF_RE', '_EXTERNAL_FREE_CALL_RE',
        '_EXTERNAL_ITEM_HEADER_START_RE', '_EXTERNAL_LET_BIND_RE', '_EXTERNAL_MACRO_RULES_RE',
        '_EXTERNAL_MULTIPART_CHUNK_RE', '_EXTERNAL_PARAM_RE', '_EXTERNAL_PATTERN_BIND_RE',
        '_EXTERNAL_RUST_KEYWORDS', '_EXTERNAL_SAFE_GLOB_USE_RE', '_EXTERNAL_STD_PRELUDE_FNS',
        '_EXTERNAL_TOPLEVEL_ITEM_START_RE', '_EXTERNAL_USE_STMT_RE',
        '_check_balanced_delimiters', '_strip_macro_rules_bodies',
        'verify_external_snippet_hygiene', 'verify_lesson_code_block_governance',
    ),
    '.bincode_ban_markdown': (
        'DEFAULT_LESSON_01_MAX_FIRST_BLOCK_LINES', 'DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES',
        '_CLAUSE_SPLIT_RE', '_CLIPPY_PEDANTIC_RE', '_CLIPPY_RESTRICTION_LINTS_RE',
        '_CLIPPY_RESTRICTION_QUALIFIER_RE', '_LESSON_01_TARGET_REL', '_LESSON_02_TARGET_REL',
        '_LESSON_03_TARGET_REL', '_LESSON_04_TARGET_REL', '_LESSON_05_TARGET_REL',
        '_LESSON_06_TARGET_REL', '_LESSON_07_TARGET_REL', '_LESSON_08_TARGET_REL',
        '_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE', '_LEVEL_01_README_REL', '_LessonPedagogySpec',
        '_PEDAGOGICAL_COMPOUND_ASSIGN_RE', '_PEDAGOGICAL_L1_1_ASSERT_RE',
        '_PEDAGOGICAL_L1_1_AS_CAST_RE', '_PEDAGOGICAL_L1_1_FN_MAIN_RE',
        '_PEDAGOGICAL_L1_1_FORBIDDEN_CODE_RE', '_PEDAGOGICAL_L1_1_FORBIDDEN_PROSE_RE',
        '_PEDAGOGICAL_L1_1_NUMERIC_SUFFIX_RE', '_PEDAGOGICAL_L1_1_OPTION_RESULT_RE',
        '_PEDAGOGICAL_L1_1_PREMATURE_CODE_TYPE_RE',
        '_PEDAGOGICAL_L1_1_PREMATURE_CONST_STATIC_RE',
        '_PEDAGOGICAL_L1_1_PREMATURE_PROSE_TYPE_RE', '_PEDAGOGICAL_L1_1_PREMATURE_TURBOFISH_RE',
        '_PEDAGOGICAL_L1_1_PRINTLN_RE', '_PEDAGOGICAL_L1_1_VISUAL_UNDERSCORE_RE',
        '_PEDAGOGICAL_L1_2_CLOSURE_RE', '_PEDAGOGICAL_L1_2_FORBIDDEN_CODE_RE',
        '_PEDAGOGICAL_L1_2_FOR_REF_RE', '_PEDAGOGICAL_L1_2_MATCH_RE',
        '_PEDAGOGICAL_L1_2_MUT_REF_RE', '_PEDAGOGICAL_L1_2_OPTION_RESULT_RE',
        '_PEDAGOGICAL_L1_2_STATIC_LIFETIME_RE', '_PEDAGOGICAL_L1_2_UNARY_DEREF_RE',
        '_PEDAGOGICAL_LEVEL_01_CHEAT_SHEET_HEADING_RE',
        '_PEDAGOGICAL_LEVEL_01_PREMATURE_L2_L7_RE',
        '_PEDAGOGICAL_LEVEL_01_README_CHEAT_SHEET_RE', '_PEDAGOGICAL_SHORT_FN_MAIN_RE',
        '_PREDICT_OUTPUT_HEADING_RE', '_PedagogyConstructRule', '_PedagogyGatedRule',
        '_PedagogySectionOrderRule', 'verify_bincode_ban_markdown',
        'verify_clippy_lint_group_accuracy',
    ),
    '.level01_02_pedagogy_tables': (
        'DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES', 'LEVEL_01_PEDAGOGY_TABLE',
        'LEVEL_02_PEDAGOGY_TABLE', 'LEVEL_03_PEDAGOGY_TABLE', 'LEVEL_04_PEDAGOGY_TABLE',
        'PEDAGOGY_TABLES', '_L2_01_REL', '_L2_02_REL', '_L2_03_REL',
        '_L2_04_REL', '_L2_05_REL', '_L2_06B_REL', '_L2_06_REL', '_L2_07_REL', '_L2_FORBID_DYN',
        '_L2_FORBID_PHANTOM', '_L2_FORBID_SMART_PTR', '_PEDAGOGICAL_L2_ASSOC_ERROR_RE',
        '_PEDAGOGICAL_L2_DERIVE_RE', '_PEDAGOGICAL_L2_DYN_RE', '_PEDAGOGICAL_L2_IMPL_FROM_RE',
        '_PEDAGOGICAL_L2_PHANTOM_RE', '_PEDAGOGICAL_L2_SMART_PTR_RE', '_PEDAGOGICAL_L2_TRAIT_RE',
        '_has_trailing_output_comment',
    ),
    '.pedagogical_ordering': (
        'CURRICULUM_PEDAGOGY_RATCHET', 'DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES',
        '_ALL_LEVEL_PREFIXES', '_FNV1A_BAN_RE',
        '_FNV1A_BENIGN_ALLOWLIST', '_JAMMED_MULTI_FN_RE', '_L10_CRATE_SRC_DIRS',
        '_L10_EXTERNAL_AND_KERNEL_SYMBOLS', '_L10_PROSE_BACKTICK_FN_RE', '_L10_RUST_IDENT_RE',
        '_L1_1_CARGO_CLOSING_HEADING_RE', '_L1_1_CAST_PITFALL_HEADING_RE',
        '_L1_1_CLEAN_CAST_HEADING_RE', '_L1_1_PREMATURE_CARGO_RE', '_LEVEL_10_DIR_NAME',
        '_LEVEL_QUALITY_ENFORCED_PREFIXES', '_POST_CODE_SYNTAX_BREAKDOWN_RE',
        '_PREDICT_SECTION_HEADING_RE', '_PRINTLN_MACRO_RE', '_SECURITY_DRIFT_ALLOW_PRAGMA_RE',
        '_SHORT_FN_MAIN_EXEMPT_FENCE_TOKENS', '_TYPESTATE_ALLOW_PRAGMA_RE',
        '_check_pedagogical_rust_blocks', '_scan_pedagogical_document',
        '_strip_html_comment_state', 'verify_pedagogical_ordering',
    ),
    '.concept_first_opening': (
        '_collect_level10_crate_fn_symbols', '_handle_concept_first_fence_open',
        'verify_concept_first_opening', 'verify_level10_prose_function_parity',
    ),
    '.short_fn_main': (
        '_HORIZONTAL_RULE_LINE_RE', '_LEVEL06_CURL_STEP_HEADING_RE',
        '_OPTIONAL_APPENDIX_HEADING_RE', '_REBUILT_OPENING_MAX_NON_EMPTY_LINES',
        '_TAXONOMY_TABLE_HEADING_RE', '_compute_details_line_flags',
        '_has_println_output_comment', '_is_jammed_multi_statement_line',
        '_is_substantive_prose_line', 'verify_level_quality_guardrails',
        'verify_opening_fn_main_guard', 'verify_rebuilt_non_rust_line_lengths',
        'verify_short_fn_main_wrappers',
    ),
    '.core_snippet_line': (
        'verify_appendix_snippet_guardrails', 'verify_core_snippet_line_cap',
        'verify_main_body_table_lead_ins', 'verify_per_section_four_step_flow',
        'verify_post_code_walkthroughs', 'verify_rebuilt_level_guardrails',
    ),
    '.curriculum_pedagogy': (
        '_AR_DROP_VERB_PAT', '_AR_IMMEDIATE_TIMING_PAT', '_EN_DROP_VERB_PAT',
        '_EN_IMMEDIATE_TIMING_PAT', '_LET_UNDERSCORE_CONTRAST_SPLIT_RE',
        '_LET_UNDERSCORE_DROP_CLAIM_RE', '_LET_UNDERSCORE_DROP_NEGATION_RE',
        '_LET_UNDERSCORE_IDENT_RE', '_LET_UNDERSCORE_OTHER_DROP_CONSTRUCT_RE',
        '_LET_UNDERSCORE_PURPOSE_SPLIT_RE', '_RUST_COMMENT_BULLET_RE', '_RUST_LINE_COMMENT_RE',
        '_check_let_underscore_drop_myth_line', '_iter_rust_comment_units',
        'verify_curriculum_pedagogy', 'verify_l10_l12_no_typestate_allow_pragmas',
    ),
    '.let_underscore_drop': (
        '_ARABIC_CALQUE_LEXICON', '_ARABIC_REACTOR_TERM_RE', '_GARBLED_ARABIC_RANDOMIZE_RE',
        '_LEVEL_09_CRATE_REF_RE', '_LEVEL_09_DIR_NAME', '_LEVEL_09_EXTERNAL_MARKER_RE',
        '_LEVEL_09_NON_CRATE_PROSE_SYMBOLS',
        '_LEVEL_09_REQUIRED_SECTIONS', '_LEVEL_09_STUB_IN_RUST_RE', '_LEVEL_10_BIDI_RANGE_RE',
        '_LEVEL_10_COMPILE_FAIL_DOC_RE', '_LEVEL_10_DIR_NAME',
        '_LEVEL_10_README_DOCTEST_COUNT_RE', '_LEVEL_10_REQUIRED_BIDI_TOKENS',
        '_check_arabic_terminology_text', '_collect_level09_self_contained_fn_defs',
        'verify_arabic_terminology_hygiene', 'verify_let_underscore_drop_myth',
        'verify_level09_crate_symbol_parity',
        'verify_level09_structure_and_anti_stub_guardrails',
    ),
    '.level10_parity_guardrails': (
        '_EXPIRED_2023_2024_TS_MAX', '_EXPIRED_2023_2024_TS_MIN', '_L05_03_REL_POSIX',
        '_L08_02_MACOS_PROFILER_RE', '_L08_02_REL_POSIX', '_L08_04_ADD_AVX2_FN_RE',
        '_L08_04_NEXT_FN_RE', '_L08_04_REL_POSIX', '_L08_04_TAIL_HANDLING_RE',
        '_PRE_RUST_CONTRACT_FENCE_LANGS', '_TAUTOLOGICAL_ASSERT_EQ_RE',
        '_TAUTOLOGICAL_ASSERT_TRUE_RE', '_TAUTOLOGICAL_SQLI_ASSERT_RE', '_UNIX_TS_TOKEN_RE',
        'verify_excluded_platform_domains', 'verify_level05_03_regression_guards',
        'verify_level10_parity_guardrails',
    ),
    '.level10_xdp_mmio_guardrails': ('verify_level10_mmio_bitmask_add_guard',),
    '.level05_wave2_guards': (
        'verify_256bit_atoms_myth',
        'verify_dataloader_new_caching_myth',
        'verify_level05_03_refresh_token_rotation_guard',
    ),
    '.level06_snippet_security': ('verify_level06_snippet_security_guards',),
    '.level07_regression_guards': ('verify_level07_regression_guards',),
    '.level08_regression_guards': ('verify_level08_regression_guards',),
    '.web_and_level09_guards': ('verify_axum_curl_response_parity', 'verify_level09_pedagogy_and_parity_guards', 'verify_opening_walkthrough_symbol_parity'),
    '.level09_and_toolchain_guards': (
        'verify_cross_block_signature_arity',
        'verify_deny_toml_blocks', 'verify_level09_quic_varint_and_vm_guards',
        'verify_level09_security_helper_and_vm_invariants',
        'verify_no_rustc_ubsan_recommendation',
    ),
    '.wave8c_pedagogy_guards': (
        'SHARED_PRIMITIVE_CRATES', 'verify_l5_l6_l11_analogy_and_walkthrough_guards',
        'verify_no_uncompiled_ignore_or_no_run_regressions',
        'verify_shared_primitive_crates_parity',
    ),
    '.readme_symbol_location': ('verify_level_readme_symbol_locations',),
    '.arabic_glossary_registry': (
        'CACHE_LOANWORD_RE', 'CONTEXT_AWARE_CALQUE_RULES', 'COOKIE_LOANWORD_RE',
        'PROSE_ACRONYM_EXEMPTIONS', 'TRACKED_GLOSSARY_TERMS', 'ContextAwareCalqueRule',
        'GlossaryTermSpec',
    ),
    '.arabic_term_glossing': ('verify_first_use_term_glossing', 'verify_glossary_registry_parity', 'verify_prose_acronym_coverage'),
    '.walkthrough_identifiers': ('verify_walkthrough_identifier_parity',),
    '.walkthrough_extra_checks': (
        'check_walkthrough_print_claim_parity',
        'verify_no_lines_map_while_result_ok',
    ),
    '.predict_spoiler_guard': (
        'verify_no_duplicate_pub_mod_in_challenge_solution',
        'verify_predict_section_no_comment_spoilers',
    ),
    '.level11_regression_guards': ('verify_double_negation_sync_send_guard', 'verify_level11_re_lab_regression_guard', 'verify_w3c_traceparent_spec_guard'),
    '.level08_level12_regression_guards': (
        'verify_level08_level12_markdown_regression_guards',
        'verify_level08_level12_repo_regression_guards',
        'verify_level12_capstone_solution_guard',
        'verify_level12_sealed_handshake_markdown_guard', 'verify_logical_blindness_code_guard',
        'verify_normalize_path_code_guard', 'verify_vfmadd231ps_accuracy_guard',
    ),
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
