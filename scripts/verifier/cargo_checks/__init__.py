"""Lazy PEP 562 facade for `verifier.cargo_checks`."""

from __future__ import annotations

import importlib
from typing import Any, Dict, List, Tuple

_EXPORTS: Dict[str, Tuple[str, ...]] = {
    'verifier.core': (
        'ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS', 'ALLOWED_UNSAFE_CRATES',
        'ALLOWED_UNSAFE_OP_LINT_LEVELS', 'BLOCKQUOTE_PREFIX_RE', 'CARGO_PACKAGE_ARG_RE',
        'CodeBlock', 'CompileFailDoctest', 'DOCTEST_CRATE_ATTR_RE', 'DOCTEST_FN_MAIN_RE',
        'HTML_DETAILS_SUMMARY_RE', 'INLINE_ASM_RE', 'INLINE_CODE_RE', 'LEVEL_CD_INSTRUCTION_RE',
        'LINK_RE', 'MARKDOWN_HEADING_RE', 'MARKDOWN_HR_RE', 'MARKDOWN_LINK_TARGET_SUB_RE',
        'MARKDOWN_LIST_ITEM_RE', 'MARKDOWN_TABLE_SEP_RE', 'MIN_LEVEL12_DOCKER_RUST_VERSION',
        'PARENT_EXAMPLES_SCRIPT_RE', 'REQUIRED_WORKSPACE_EDITION', 'REQUIRED_WORKSPACE_RESOLVER',
        'REQUIRED_WORKSPACE_RUST_VERSION', 'ROOT_MANIFEST_PARENT_RE',
        'RUSTC_EMITTED_ERROR_CODE_RE', 'RUST_BOOKWORM_IMAGE_RE', 'RUST_DOCKER_IMAGE_OVERRIDE_RE',
        'Stats', 'UNCODED_COMPILE_FAIL_MARKER_RE', 'UNSAFE_CODE_RE',
        'ZEROIZE_REQUIRED_CRYPTO_CRATES', 'crate_package_name', 'is_fence_close',
        'miri_manifest_text', 'parse_fence_open', 'parse_workspace_members',
        'rustc_worker_count', 'skip_balanced_delims', 'split_top_level_commas',
        'extract_fenced_blocks', 'find_disallowed_block_editions',
        'find_redundant_block_editions', 'first_diagnostic_line',
        'has_uncoded_compile_fail_marker', 'resolve_block_edition',
        'strip_fenced_blocks_for_links',
    ),
    'verifier.parsers': (
        'CargoWorkspaceResolver', 'FeatureActivation', 'YamlParseError',
        'collect_all_declared_dep_extra_features', 'expand_feature_activations',
        'extract_markdown_http_link_urls', 'is_rust_fence_info', 'parse_fence_info_tokens',
        'parse_yaml_workflow',
    ),
    'verifier.rust_audit': (
        'classify_block', 'extract_block_expected_error_codes', 'extract_brace_body',
        'get_cfg_test_spans_via_audit', 'get_rust_crate_attrs', 'get_rust_symbol_index',
        'is_miri_compile_only_tool_block', 'lex_rust2024_via_audit', 'prepare_rust_block_source',
        'should_skip_block', 'strip_line_comments', 'symbol_index_via_audit',
    ),
    'verifier.snapshot': (
        'RepoSnapshot', 'get_active_snapshot', 'snapshot_iter_manifests',
        'snapshot_iter_rs_files', 'snapshot_read_text', 'snapshot_resolved_root', 'use_snapshot',
    ),
    '.rust_block': (
        'HOST_IMPOSSIBLE_EXTERNAL_CRATES', 'LEVEL10_HOST_EXTERNAL_CRATES',
        'PREEXISTING_EXTERNAL_COMPILE_ALLOWLIST', '_CRATE_ROOT_ATTR_PATH_RE',
        '_CRATE_ROOT_EXTERN_CRATE_RE', '_CRATE_ROOT_IDENT_HEAD_RE', '_CRATE_ROOT_PATH_PREFIX_RE',
        '_CRATE_ROOT_USE_PREFIX_RE', '_CRATE_ROOT_USE_STMT_RE', '_EXAMPLES_EXTERNS_CACHE',
        '_EXAMPLES_EXTERNS_CACHE_LOCK', '_EXT_FN_MAIN_RE', '_EXT_IDENT_RE',
        '_EXT_NIGHTLY_FEATURE_RE', '_EXT_PKG_VER_RE', '_EXT_PROC_MACRO_RE',
        '_EXT_TOP_LEVEL_ITEM_RE', 'OPTIONAL_NON_WORKSPACE_CRATES',
        '_RUST_NON_CRATE_ROOT_KEYWORDS', '_SCRIPTS_DIR', '_collect_declared_examples_deps',
        '_extract_crate_root_refs', '_extract_use_tree_roots', '_has_unavailable_external_crate',
        '_snippet_sha256_prefix', 'verify_rust_block',
    ),
    '.classify_external_rust': (
        '_EXTERNAL_BIN_BLOCKING_RE', '_build_external_rustc_cmd', '_compile_one_external_block',
        '_should_execute_external_bin', 'classify_external_rust_block',
        'resolve_examples_workspace_externs',
    ),
    '.external_rust_blocks': (
        'CARGO_PLACEHOLDER_RE', 'ENV_ASSIGN_TOKEN_RE', 'NON_SHELL_FENCE_LANGS',
        'WorkspaceCargoCatalog', 'WorkspaceCrateMeta', '_check_all_features_command',
        'collect_crate_features_map', 'collect_workspace_cargo_metadata',
        'verify_all_features_flag_usage', 'verify_external_rust_blocks',
        'verify_root_manifest_paths',
    ),
    '.snippet_runner': ('run_snippet_subprocess', 'validate_snippet_block_editions'),
    '.cargo_command_validation': (
        '_extract_cargo_tokens', '_is_placeholder_arg', '_normalize_manifest_path',
        '_parse_cargo_segment_flags', '_split_shell_commands', '_strip_shell_comment',
        '_tokenize_shell_segment', '_validate_cargo_command_line', '_validate_cargo_segment',
    ),
    '.workspace_cargo_commands': (
        '_dep_enables_zeroize', '_extract_lint_level', '_verify_counting_allocator_miri_steps',
        '_verify_level12_docker_pin_hygiene', '_verify_workspace_member_manifest_hygiene',
        'verify_workspace_cargo_commands', 'verify_workspace_manifest_hygiene',
    ),
    '.ci_example_parity': (
        '_crate_has_cfg_loom_dev_deps', '_extract_workflow_step_runs', '_parse_yaml_env_block',
        '_parse_yaml_env_value', '_parse_yaml_run_scalar', 'verify_ci_capstone_parity',
        'verify_ci_example_parity',
    ),
    '.discover_loom_exercise': (
        '_cargo_args_has_option_value', '_cargo_command_matches_helper_test',
        '_cargo_command_matches_loom_step', '_cargo_command_matches_miri_test',
        '_crate_declares_features', '_iter_step_cargo_commands',
        '_iter_step_cargo_commands_with_env', '_load_crate_rl_metadata',
        '_split_shell_logical_commands', 'discover_helper_exercise_crates',
        'discover_loom_exercise_crates', 'discover_miri_eligible_unsafe_crates',
        'discover_nostd_crates', 'verify_ci_exercise_loom_parity',
    ),
    '.discover_featured_std': (
        '_cargo_command_matches_examples_workspace_test',
        '_cargo_command_matches_exercise_no_default_features',
        '_cargo_command_matches_exercises_workspace_doc', '_cargo_command_matches_fetch',
        '_cargo_command_matches_no_default_features_test', '_cargo_command_matches_nostd_check',
        '_cargo_command_matches_workspace_clippy', '_verify_ci_per_crate_matrix_parity',
        'discover_featured_std_example_crates', 'discover_featured_std_exercise_crates',
    ),
    '.ci_shared_crate': (
        '_extract_yaml_jobs_metadata', '_extract_yaml_on_triggers',
        '_normalize_yaml_permissions', 'is_miri_eligible', 'verify_ci_shared_crate_parity',
        'verify_workflow_policy',
    ),
    '.miri_block': (
        'CrateSymbolIndex', '_CANDIDATE_IDENT_RE', '_CANDIDATE_MACRO_RE', '_CANDIDATE_PATH_RE', '_EXERCISE_README_ROW_CRATE_RE',
        '_FALLBACK_RUST_FILE_SYMBOL_CACHE', '_FALLBACK_RUST_FILE_SYMBOL_CACHE_MAX_SIZE',
        '_GENERIC_ARGS_RE', '_LEVEL_PREFIX_RE', '_MARKDOWN_LINK_SPAN_RE',
        'NON_CRATE_EXAMPLE_PROSE_SYMBOLS', '_NON_CRATE_PATH_ROOTS', 'NON_CRATE_RUST_SYMBOLS',
        '_RUST_FILE_SYMBOL_CACHE_LOCK', '_RUST_MACRO_DEF_RE',
        '_SNAPSHOT_PATH_DEPS_CACHE', '_SNAPSHOT_RUST_FILE_SYMBOL_CACHE',
        '_SNAPSHOT_WORKSPACE_RESOLVER_CACHE', 'STARTER_LAB_MARKER_RE',
        '_build_rust_file_symbol_index', '_index_rust_source_into',
        '_iter_local_workspace_path_deps', 'verify_miri_block',
    ),
    '.collect_exercise_crate': (
        '_SNAPSHOT_CRATE_DIR_CACHE', '_SNAPSHOT_LINK_TARGET_CACHE', '_collect_rust_dir_symbols',
        '_crate_dir_exists', 'extract_candidate_rust_symbols', '_extract_line_linked_targets',
        'extract_linked_exercise_crates', 'get_example_crate_symbols',
        '_get_exercise_crate_symbols', '_index_rust_file_symbols',
        '_resolve_markdown_link_target', 'symbol_exists_in_crate',
        'collect_example_crate_symbols', 'collect_exercise_crate_symbols',
    ),
    '.starter_lab_symbol': (
        '_EXAMPLES_README_COUNT_HEADING_RE', '_EXAMPLES_README_COUNT_PROSE_RE',
        '_FORMAL_BLOCK_REF_RE', '_FORMAL_DECL_TYPE_RE', '_collect_formal_file_symbols',
        '_collect_lesson_rust_block_symbols', '_crate_optional_non_default_features',
        'verify_example_link_symbol_parity', 'verify_exercise_readme_symbol_parity',
        'verify_starter_lab_symbol_parity',
    ),
    '.examples_readme_inventory': (
        '_AUTHORITY_HANDROLLED_DNS_RE', '_AUTHORITY_RAW_ISSUER_FIELD_RE',
        '_AUTHORITY_RAW_ORIGIN_FIELD_RE', '_HSM_CANONICAL_REQUIRED_MARKERS',
        '_HSM_INTERNALS_MARKERS', '_JWKS_ROTATION_STAGE_RES', '_JWT_ATTACK_ALG_NONE_RE',
        '_JWT_ATTACK_JKU_X5U_RE', '_JWT_ATTACK_KID_RE', '_LESSON_CONST_VAL_RE',
        '_OAUTH_NONCE_RE', '_OAUTH_STATE_NONCE_WALKTHROUGH_MARKERS', '_OAUTH_STATE_RE',
        '_PAE_DEF_IN_RUST_RE', '_TOKEN_PRIM_CONST_RE', '_TRANSPORT_DEEP_DIVE_MARKERS',
        '_extract_rust_block_bodies_with_lines', '_has_jwt_vs_paseto_table',
        '_iter_markdown_tables', 'verify_authority_primitives_boundaries',
        'verify_examples_readme_inventory', 'verify_examples_readme_symbol_parity',
        'verify_workspace_primitive_coverage',
    ),
    '.canonical_auth_ownership': (
        '_extract_closing_takeaways_text', '_has_duplicated_jwks_rotation_walkthrough',
        '_has_duplicated_oauth_state_nonce_walkthrough', '_has_jwt_attack_matrix_table',
        '_has_transport_comparison_table', '_verify_token_primitives_const_parity',
        'verify_canonical_auth_ownership', 'verify_canonical_transport_hsm_ownership',
    ),
    '.extract_compile_fail': (
        'POST_MONOMORPHIZATION_DOCTEST_ERROR_CODES', '_build_crate_metadata_for_doctests',
        '_execute_compile_fail_doctest_task', '_find_owning_crate_and_workspace',
        'extract_compile_fail_doctests', 'prepare_doctest_source',
    ),
    '.compile_fail_doctests': (
        '_SPLIT_DEBUGINFO_ACTIVE_VALUES', '_TOML_DEBUG_KEY_RE', '_TOML_SECTION_HEADER_RE',
        '_TOML_SPLIT_DEBUGINFO_RE', '_check_profile_release_split_debuginfo',
        '_is_debug_enabled_value', '_iter_dep_tables', '_run_doctest_batch_for_workspace',
        'setup_miri_crate', 'verify_bincode_ban_manifests', 'verify_compile_fail_doctests',
    ),
    '.c_snippet': ('verify_fenced_c_blocks',),
    '.capstone_parity': ('verify_mini_cms_starter_parity',),
    '.exercise_clippy_matrix': (
        'build_exercises_clippy_matrix_commands',
        'verify_exercises_clippy_matrix',
    ),
    '.ffi_c_interop': ('verify_ffi_c_interop_crates',),
    '.toml_block_split': (
        '_COMPILE_FAIL_E0451_FENCE_RE', '_ENCAPSULATED_PROTOCOL_STRUCTS',
        '_extract_preceding_doc_block', 'verify_capstone_manifest_hygiene',
        'verify_manifest_split_debuginfo', 'verify_protocol_struct_encapsulation',
        'verify_toml_block_split_debuginfo', 'verify_workspace_formatting',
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
