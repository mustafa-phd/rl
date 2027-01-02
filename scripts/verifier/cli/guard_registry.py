"""Shared level-tagged repository guard registry for `repo_phase.py` and `scoped_level_phase.py`."""

from __future__ import annotations

import dataclasses
import pathlib
import threading
from typing import Callable, Dict, List, Mapping, Optional, Set, Tuple

from verifier.cargo_checks import (
    CrateSymbolIndex,
    verify_authority_primitives_boundaries,
    verify_bincode_ban_manifests,
    verify_canonical_auth_ownership,
    verify_canonical_transport_hsm_ownership,
    verify_capstone_manifest_hygiene,
    verify_capstone_readme_security,
    verify_ci_capstone_parity,
    verify_ci_example_parity,
    verify_ci_exercise_loom_parity,
    verify_ci_shared_crate_parity,
    verify_example_error_enums_non_exhaustive,
    verify_examples_readme_inventory,
    verify_examples_readme_symbol_parity,
    verify_exercise_readme_symbol_parity,
    verify_ffi_c_interop_crates,
    verify_manifest_split_debuginfo,
    verify_mini_cms_starter_parity,
    verify_protocol_struct_encapsulation,
    verify_workflow_policy,
    verify_workspace_manifest_hygiene,
    verify_workspace_primitive_coverage,
)
from verifier.cargo_checks.examples_readme_inventory import (
    verify_examples_lesson_range_parity,
    verify_examples_reverse_pub_mod_coverage,
    verify_exercises_catalog_subcrate_parity,
)
from verifier.exercise_checks import (
    check_sloc_ceilings_zero_slack,
    verify_cross_level_challenge_anti_spoilers,
    verify_cross_level_drill_anti_spoilers,
    verify_drill_comment_spoilers,
    verify_ex04_concurrency_completeness,
    verify_exercise_readme_inventory,
    verify_exercise_test_counts,
    verify_exercise_zero_dependency_claims,
    verify_lesson_exercise_anti_spoilers,
    verify_lesson_exercise_coverage,
    verify_lesson_prose_symbol_drift,
    verify_level08_abi_and_anti_spoilers,
)
from verifier.markdown_checks import (
    verify_curriculum_snippet_harness_coverage,
    verify_level08_level12_repo_regression_guards,
)
from verifier.markdown_checks.lesson_code_invariants import verify_crate_lesson_manifest_coverage
from verifier.markdown_checks.public_api_export_parity import verify_shared_crate_public_api_export_parity
from verifier.markdown_checks.readme_symbol_location import verify_level_readme_symbol_locations
from verifier.markdown_checks.structure_rules import (
    verify_shared_primitive_crates_parity,
    verify_workspace_production_module_parity,
)
from verifier.meta_lint import verify_verifier_meta_lint
from verifier.security_checks import (
    get_registry_repo_guard_specs,
    run_shared_ast_policy_pass_by_guard,
    verify_canonical_encoder_no_panics,
    verify_capstone_safety_guard,
    verify_durable_persistent_honesty,
    verify_encapsulation_and_ctor_guard,
    verify_examples_target_feature_safety,
    verify_fail_closed_clock_and_instant_guard,
    verify_invariant_secret_zeroize_guard,
    verify_level05_pedagogical_security_parity,
    verify_level06_crate_hygiene,
    verify_level11_vault_guard,
    verify_level12_backpressure_guard,
    verify_level1_redaction_hardening,
    verify_monotonic_replay_watermark_guard,
    verify_primitive_facade_guard,
    verify_primitives_boilerplate_guard,
    verify_single_global_alloc_harness,
    verify_stack_buf_and_zeroization_guardrails,
    verify_token_issuer_secret_string_returns,
    verify_ttl_store_consumer_hygiene,
    verify_unsafe_code_governance,
    verify_verifier_sealing_and_secret_derives,
)
from verifier.rust_audit.clone_window_audit import verify_cross_crate_clone_windows
from verifier.security_checks.capstone_duplication_guard import verify_capstone_duplication_guard
from verifier.security_checks.guard_stack_hygiene import verify_guard_stack_hygiene
from verifier.snapshot import snapshot_is_dir, snapshot_is_file

__all__ = [
    "REPO_GUARD_BY_NAME",
    "REPO_GUARD_REGISTRY",
    "RepoGuardSpec",
    "build_full_repo_guard_tasks",
    "iter_guards_for_levels",
    "run_scoped_registered_guards",
]

_L08_TO_L12: frozenset[str] = frozenset(
    {"level-08", "level-09", "level-10", "level-11", "level-12"}
)


@dataclasses.dataclass(frozen=True)
class RepoGuardSpec:
    """Declarative specification for a repository-wide verifier guard."""

    name: str
    fn: Callable[..., object]
    levels: Optional[frozenset[str]] = None
    requires_dir: Optional[str] = None
    requires_file: Optional[str] = None
    requires_scoped_crates: bool = False
    returns_errors: bool = False
    cache_kwarg: Optional[str] = None
    include_in_full_repo: bool = True
    include_in_scoped: bool = True
    from_rust_registry: bool = False

    def matches_scope(self, norm_levels: Set[str], scoped_crates: Set[str]) -> bool:
        """Return True if this guard should run for the requested `--only-level` scope."""
        if not self.include_in_scoped or (not norm_levels and not scoped_crates):
            return False
        if self.requires_scoped_crates and not scoped_crates and "level-06" not in norm_levels:
            return False
        if self.levels is None:
            return True
        return bool(norm_levels & self.levels)


_STATIC_REPO_GUARD_REGISTRY: Tuple[RepoGuardSpec, ...] = (
    RepoGuardSpec("verify_level1_redaction_hardening", verify_level1_redaction_hardening),
    RepoGuardSpec(
        "verify_level05_pedagogical_security_parity",
        verify_level05_pedagogical_security_parity,
        levels=frozenset({"level-05"}),
    ),
    RepoGuardSpec("verify_exercise_test_counts", verify_exercise_test_counts, requires_dir="exercises"),
    RepoGuardSpec("verify_lesson_exercise_coverage", verify_lesson_exercise_coverage, requires_dir="exercises"),
    RepoGuardSpec("verify_exercise_readme_inventory", verify_exercise_readme_inventory, requires_dir="exercises"),
    RepoGuardSpec(
        "verify_exercises_catalog_subcrate_parity",
        verify_exercises_catalog_subcrate_parity,
        requires_dir="exercises",
    ),
    RepoGuardSpec(
        "verify_exercise_readme_symbol_parity",
        verify_exercise_readme_symbol_parity,
        requires_dir="exercises",
        cache_kwarg="crate_symbols_cache",
    ),
    RepoGuardSpec("verify_examples_readme_inventory", verify_examples_readme_inventory, requires_dir="examples"),
    RepoGuardSpec(
        "verify_examples_reverse_pub_mod_coverage",
        verify_examples_reverse_pub_mod_coverage,
        requires_dir="examples",
    ),
    RepoGuardSpec(
        "verify_examples_lesson_range_parity",
        verify_examples_lesson_range_parity,
        requires_dir="examples",
    ),
    RepoGuardSpec(
        "verify_examples_readme_symbol_parity",
        verify_examples_readme_symbol_parity,
        requires_dir="examples",
        cache_kwarg="example_symbols_cache",
    ),
    RepoGuardSpec("verify_workspace_primitive_coverage", verify_workspace_primitive_coverage),
    RepoGuardSpec("verify_authority_primitives_boundaries", verify_authority_primitives_boundaries),
    RepoGuardSpec("verify_example_error_enums_non_exhaustive", verify_example_error_enums_non_exhaustive),
    RepoGuardSpec("verify_canonical_auth_ownership", verify_canonical_auth_ownership),
    RepoGuardSpec("verify_canonical_transport_hsm_ownership", verify_canonical_transport_hsm_ownership),
    RepoGuardSpec(
        "verify_exercise_zero_dependency_claims",
        verify_exercise_zero_dependency_claims,
        requires_dir="exercises",
        requires_file="exercises/Cargo.toml",
    ),
    RepoGuardSpec("verify_workspace_manifest_hygiene", verify_workspace_manifest_hygiene),
    RepoGuardSpec("verify_capstone_manifest_hygiene", verify_capstone_manifest_hygiene, requires_dir="capstones"),
    RepoGuardSpec("verify_capstone_readme_security", verify_capstone_readme_security, requires_dir="capstones"),
    RepoGuardSpec("verify_bincode_ban_manifests", verify_bincode_ban_manifests),
    RepoGuardSpec("verify_manifest_split_debuginfo", verify_manifest_split_debuginfo),
    RepoGuardSpec("verify_unsafe_code_governance", verify_unsafe_code_governance),
    RepoGuardSpec("verify_verifier_sealing_and_secret_derives", verify_verifier_sealing_and_secret_derives),
    RepoGuardSpec(
        "verify_examples_target_feature_safety",
        verify_examples_target_feature_safety,
        requires_dir="examples",
    ),
    RepoGuardSpec(
        "verify_single_global_alloc_harness",
        verify_single_global_alloc_harness,
        requires_file="examples/Cargo.toml",
        requires_scoped_crates=True,
    ),
    RepoGuardSpec("verify_token_issuer_secret_string_returns", verify_token_issuer_secret_string_returns),
    RepoGuardSpec("verify_encapsulation_and_ctor_guard", verify_encapsulation_and_ctor_guard),
    RepoGuardSpec("verify_ttl_store_consumer_hygiene", verify_ttl_store_consumer_hygiene),
    RepoGuardSpec("verify_monotonic_replay_watermark_guard", verify_monotonic_replay_watermark_guard),
    RepoGuardSpec("verify_fail_closed_clock_and_instant_guard", verify_fail_closed_clock_and_instant_guard),
    RepoGuardSpec("verify_invariant_secret_zeroize_guard", verify_invariant_secret_zeroize_guard),
    RepoGuardSpec("verify_verifier_meta_lint", verify_verifier_meta_lint),
    RepoGuardSpec("verify_stack_buf_and_zeroization_guardrails", verify_stack_buf_and_zeroization_guardrails),
    RepoGuardSpec("verify_protocol_struct_encapsulation", verify_protocol_struct_encapsulation),
    RepoGuardSpec("verify_canonical_encoder_no_panics", verify_canonical_encoder_no_panics),
    RepoGuardSpec("verify_durable_persistent_honesty", verify_durable_persistent_honesty),
    RepoGuardSpec("verify_guard_stack_hygiene", verify_guard_stack_hygiene),
    RepoGuardSpec("verify_capstone_duplication_guard", verify_capstone_duplication_guard, requires_dir="capstones"),
    RepoGuardSpec("verify_capstone_safety_guard", verify_capstone_safety_guard, requires_dir="capstones"),
    RepoGuardSpec("verify_cross_crate_clone_windows", verify_cross_crate_clone_windows),
    RepoGuardSpec("verify_primitive_facade_guard", verify_primitive_facade_guard),
    RepoGuardSpec("verify_primitives_boilerplate_guard", verify_primitives_boilerplate_guard),
    RepoGuardSpec("verify_level06_crate_hygiene", verify_level06_crate_hygiene, levels=frozenset({"level-06"})),
    RepoGuardSpec(
        "verify_level11_vault_guard",
        verify_level11_vault_guard,
        levels=frozenset({"level-11"}),
        include_in_scoped=False,
    ),
    RepoGuardSpec(
        "verify_level12_backpressure_guard",
        verify_level12_backpressure_guard,
        levels=frozenset({"level-12"}),
    ),
    RepoGuardSpec(
        "verify_level08_level12_repo_regression_guards",
        verify_level08_level12_repo_regression_guards,
        levels=_L08_TO_L12,
    ),
    RepoGuardSpec("verify_ci_example_parity", verify_ci_example_parity),
    RepoGuardSpec("verify_ci_capstone_parity", verify_ci_capstone_parity, requires_dir="capstones"),
    RepoGuardSpec("verify_mini_cms_starter_parity", verify_mini_cms_starter_parity, requires_dir="capstones"),
    RepoGuardSpec("verify_ffi_c_interop_crates", verify_ffi_c_interop_crates, levels=frozenset({"level-07"})),
    RepoGuardSpec(
        "verify_ci_exercise_loom_parity",
        verify_ci_exercise_loom_parity,
        levels=frozenset({"level-04"}),
    ),
    RepoGuardSpec("verify_ci_shared_crate_parity", verify_ci_shared_crate_parity),
    RepoGuardSpec("verify_workflow_policy", verify_workflow_policy),
    # Exercise-static & markdown-dispatcher guards shared with `--only-level` scoped mode:
    RepoGuardSpec(
        "check_sloc_ceilings_zero_slack",
        check_sloc_ceilings_zero_slack,
        requires_dir="exercises",
        returns_errors=True,
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_lesson_exercise_anti_spoilers",
        verify_lesson_exercise_anti_spoilers,
        requires_dir="exercises",
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_cross_level_challenge_anti_spoilers",
        verify_cross_level_challenge_anti_spoilers,
        requires_dir="exercises",
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_cross_level_drill_anti_spoilers",
        verify_cross_level_drill_anti_spoilers,
        requires_dir="exercises",
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_drill_comment_spoilers",
        verify_drill_comment_spoilers,
        requires_dir="exercises",
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_lesson_prose_symbol_drift",
        verify_lesson_prose_symbol_drift,
        requires_dir="exercises",
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_ex04_concurrency_completeness",
        verify_ex04_concurrency_completeness,
        levels=frozenset({"level-04"}),
        requires_dir="exercises",
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_level08_abi_and_anti_spoilers",
        verify_level08_abi_and_anti_spoilers,
        levels=frozenset({"level-08"}),
        requires_dir="exercises",
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_curriculum_snippet_harness_coverage",
        verify_curriculum_snippet_harness_coverage,
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_level_readme_symbol_locations",
        verify_level_readme_symbol_locations,
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_shared_crate_public_api_export_parity",
        verify_shared_crate_public_api_export_parity,
        requires_dir="examples",
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_crate_lesson_manifest_coverage",
        verify_crate_lesson_manifest_coverage,
        requires_dir="examples",
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_shared_primitive_crates_parity",
        verify_shared_primitive_crates_parity,
        requires_dir="examples",
        requires_file="README.md",
        include_in_full_repo=False,
    ),
    RepoGuardSpec(
        "verify_workspace_production_module_parity",
        verify_workspace_production_module_parity,
        include_in_full_repo=False,
    ),
)


def _build_rust_registry_guard_specs(
    existing_names: Set[str],
) -> Tuple[RepoGuardSpec, ...]:
    """Auto-generate `RepoGuardSpec` entries from declarative Rust `AUDIT_REGISTRY` metadata."""
    specs: List[RepoGuardSpec] = []
    for guard_name, (guard_fn, entry) in sorted(get_registry_repo_guard_specs().items()):
        if guard_name in existing_names:
            continue
        raw_levels = entry.get("level_tags")
        levels = (
            frozenset(str(lv) for lv in raw_levels if isinstance(lv, str))
            if isinstance(raw_levels, list) and raw_levels
            else None
        )
        req_dir_raw = entry.get("requires_dir")
        req_dir = str(req_dir_raw) if isinstance(req_dir_raw, str) and req_dir_raw else None
        specs.append(
            RepoGuardSpec(
                guard_name,
                guard_fn,
                levels=levels,
                requires_dir=req_dir,
                include_in_scoped=bool(entry.get("include_in_scoped", True)),
                from_rust_registry=True,
            )
        )
    return tuple(specs)


_STATIC_GUARD_NAMES: Set[str] = {spec.name for spec in _STATIC_REPO_GUARD_REGISTRY}
REPO_GUARD_REGISTRY: Tuple[RepoGuardSpec, ...] = (
    _STATIC_REPO_GUARD_REGISTRY + _build_rust_registry_guard_specs(_STATIC_GUARD_NAMES)
)
REPO_GUARD_BY_NAME: Dict[str, RepoGuardSpec] = {spec.name: spec for spec in REPO_GUARD_REGISTRY}


def _invoke_guard(
    spec: RepoGuardSpec,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    exercise_symbol_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
    example_symbol_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
    override_ns: Optional[Mapping[str, object]] = None,
) -> None:
    fn: Callable[..., object] = spec.fn
    if override_ns is not None:
        candidate = override_ns.get(spec.name)
        if callable(candidate):
            fn = candidate
    if spec.returns_errors:
        result = fn(repo_root)
        if isinstance(result, list):
            errors.extend(result)
        return
    if spec.cache_kwarg == "crate_symbols_cache":
        fn(repo_root, errors, crate_symbols_cache=exercise_symbol_cache)
    elif spec.cache_kwarg == "example_symbols_cache":
        fn(repo_root, errors, example_symbols_cache=example_symbol_cache)
    else:
        fn(repo_root, errors)


def iter_guards_for_levels(
    norm_levels: Set[str],
    scoped_crates: Set[str],
) -> Tuple[RepoGuardSpec, ...]:
    """Return all registered guards applicable to `norm_levels` / `scoped_crates`."""
    return tuple(spec for spec in REPO_GUARD_REGISTRY if spec.matches_scope(norm_levels, scoped_crates))


def build_full_repo_guard_tasks(
    repo_root: pathlib.Path,
    *,
    exercise_symbol_cache: Dict[str, CrateSymbolIndex],
    example_symbol_cache: Dict[str, CrateSymbolIndex],
    override_ns: Optional[Mapping[str, object]] = None,
) -> List[Callable[[List[str]], None]]:
    """Build full-repo readonly guard task callables from `REPO_GUARD_REGISTRY`."""
    tasks: List[Callable[[List[str]], None]] = []
    shared_registry_guards: List[str] = []
    eligible_specs: List[Tuple[RepoGuardSpec, bool]] = []
    for spec in REPO_GUARD_REGISTRY:
        if not spec.include_in_full_repo:
            continue
        if spec.requires_dir is not None and not snapshot_is_dir(repo_root / spec.requires_dir):
            continue
        if spec.requires_file is not None and not snapshot_is_file(repo_root / spec.requires_file):
            continue
        has_override = override_ns is not None and callable(override_ns.get(spec.name))
        use_shared = spec.from_rust_registry and not has_override
        if use_shared:
            shared_registry_guards.append(spec.name)
        eligible_specs.append((spec, use_shared))

    shared_lock = threading.Lock()
    shared_buckets: Optional[Dict[str, List[str]]] = None
    bound_shared_guards = tuple(shared_registry_guards)

    def _run_shared_guard(guard_name: str, errs: List[str]) -> None:
        nonlocal shared_buckets
        with shared_lock:
            if shared_buckets is None:
                shared_buckets = run_shared_ast_policy_pass_by_guard(
                    repo_root, guard_names=bound_shared_guards
                )
        errs.extend(shared_buckets.get(guard_name, ()))

    for spec, use_shared in eligible_specs:
        if use_shared:
            tasks.append(lambda errs, _name=spec.name: _run_shared_guard(_name, errs))
            continue

        def _make_task(bound_spec: RepoGuardSpec) -> Callable[[List[str]], None]:
            return lambda errs: _invoke_guard(
                bound_spec,
                repo_root,
                errs,
                exercise_symbol_cache=exercise_symbol_cache,
                example_symbol_cache=example_symbol_cache,
                override_ns=override_ns,
            )

        tasks.append(_make_task(spec))
    return tasks


def run_scoped_registered_guards(
    repo_root: pathlib.Path,
    norm_levels: Set[str],
    scoped_crates: Set[str],
    errors: List[str],
    *,
    exercise_symbol_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
    example_symbol_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
    override_ns: Optional[Mapping[str, object]] = None,
) -> None:
    """Execute all registered guards matching `norm_levels` / `scoped_crates`."""
    for spec in iter_guards_for_levels(norm_levels, scoped_crates):
        if spec.requires_dir is not None and not snapshot_is_dir(repo_root / spec.requires_dir):
            continue
        if spec.requires_file is not None and not snapshot_is_file(repo_root / spec.requires_file):
            continue
        _invoke_guard(
            spec,
            repo_root,
            errors,
            exercise_symbol_cache=exercise_symbol_cache,
            example_symbol_cache=example_symbol_cache,
            override_ns=override_ns,
        )
