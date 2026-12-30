"""Submodule `ci_shared_crate` for `verifier.cargo_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import CodeBlock, INLINE_ASM_RE, UNSAFE_CODE_RE
from verifier.rust_audit import classify_block, should_skip_block, strip_line_comments
from verifier.parsers import YamlParseError, parse_yaml_workflow
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_read_text

from .ci_example_parity import _extract_workflow_step_runs, _load_local_gate_commands
from .discover_loom_exercise import (
    _cargo_args_has_option_value, _iter_step_cargo_commands_with_env,
    _split_shell_logical_commands, discover_helper_exercise_crates,
    discover_miri_eligible_unsafe_crates, discover_nostd_crates,
)
from .discover_featured_std import (
    _cargo_command_matches_examples_workspace_test,
    _cargo_command_matches_exercises_workspace_doc, _cargo_command_matches_fetch,
    _cargo_command_matches_workspace_clippy, _verify_ci_per_crate_matrix_parity,
    discover_featured_std_example_crates, discover_featured_std_exercise_crates,
)
from .externs_features import RL_SNIPPET_EXTERNS_LEVEL_FEATURES


def verify_ci_shared_crate_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure `.github/workflows/verify-lessons.yml` covers discovered helper, Miri, no_std,
    featured, workspace Clippy/test/doctest, and pre-fetch steps."""
    helper_crates = discover_helper_exercise_crates(repo_root)
    miri_crates = discover_miri_eligible_unsafe_crates(repo_root)
    nostd_crates = discover_nostd_crates(repo_root)
    featured_std_crates = discover_featured_std_example_crates(
        repo_root, nostd_crates=nostd_crates
    )
    featured_std_exercise_crates = discover_featured_std_exercise_crates(
        repo_root, nostd_crates=nostd_crates
    )
    has_examples_workspace = snapshot_is_file(repo_root / "examples" / "Cargo.toml")
    has_exercises_workspace = snapshot_is_file(repo_root / "exercises" / "Cargo.toml")

    if not any((
        helper_crates, miri_crates, nostd_crates, featured_std_crates,
        featured_std_exercise_crates, has_examples_workspace, has_exercises_workspace,
    )):
        return

    workflow_path = repo_root / ".github" / "workflows" / "verify-lessons.yml"
    workflow_rel = ".github/workflows/verify-lessons.yml"
    if not snapshot_is_file(workflow_path):
        errors.append(
            f"{workflow_rel}: ci-parity lint: workflow file is missing while workspace defines "
            f"{len(helper_crates)} helper crate(s), {len(miri_crates)} Miri-eligible unsafe "
            f"crate(s), {len(nostd_crates)} no_std crate(s), "
            f"{len(featured_std_crates)} featured std example crate(s), and "
            f"{len(featured_std_exercise_crates)} featured std exercise crate(s)"
        )
        return

    step_runs = _extract_workflow_step_runs(snapshot_read_text(workflow_path))
    all_cargo_commands: List[Tuple[Dict[str, str], List[str]]] = []
    indexed_cargo_commands: List[Tuple[int, Dict[str, str], List[str]]] = []
    unittest_step_indices: List[int] = []
    verify_course_runs: List[str] = []

    for step_idx, (effective_env, run_script) in enumerate(step_runs):
        step_cargo = _iter_step_cargo_commands_with_env(effective_env, run_script)
        all_cargo_commands.extend(step_cargo)
        for cmd_env, cargo_args in step_cargo:
            indexed_cargo_commands.append((step_idx, cmd_env, cargo_args))
        if re.search(r"(?:\bunittest\b|run_verifier_tests\.py)", run_script):
            unittest_step_indices.append(step_idx)
        for line in run_script.splitlines():
            stripped = line.strip()
            if "scripts/verify_course.py" in stripped and "--miri-only" not in stripped:
                verify_course_runs.append(stripped)

    if unittest_step_indices:
        first_unittest_idx = min(unittest_step_indices)
        if has_examples_workspace and not any(
            step_idx < first_unittest_idx and _cargo_command_matches_fetch(cargo_args, "examples/Cargo.toml")
            for step_idx, _cmd_env, cargo_args in indexed_cargo_commands
        ):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing pre-fetch step "
                "`cargo fetch --locked --manifest-path examples/Cargo.toml` before unit tests"
            )
        if has_exercises_workspace and not any(
            step_idx < first_unittest_idx and _cargo_command_matches_fetch(cargo_args, "exercises/Cargo.toml")
            for step_idx, _cmd_env, cargo_args in indexed_cargo_commands
        ):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing pre-fetch step "
                "`cargo fetch --locked --manifest-path exercises/Cargo.toml` before unit tests"
            )

    if verify_course_runs and snapshot_is_dir(repo_root / "exercises"):
        if not any("--check-drill-stub-rejection" in cmd for cmd in verify_course_runs):
            errors.append(
                f"{workflow_rel}: ci-parity lint: `scripts/verify_course.py` step must pass "
                "`--check-drill-stub-rejection`"
            )

    if has_examples_workspace:
        if not any(_cargo_command_matches_examples_workspace_test(cargo_args, all_features=False) for _, cargo_args in all_cargo_commands):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default-features workspace test step "
                "`cargo test --locked --manifest-path examples/Cargo.toml --workspace`"
            )
        if not any(_cargo_command_matches_examples_workspace_test(cargo_args, all_features=True) for _, cargo_args in all_cargo_commands):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing all-features workspace test step "
                "`cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features`"
            )
        has_any_examples_clippy = any(
            len(cargo_args) > (2 if cargo_args[1].startswith("+") else 1)
            and cargo_args[2 if cargo_args[1].startswith("+") else 1] == "clippy"
            and _cargo_args_has_option_value(
                cargo_args[(3 if cargo_args[1].startswith("+") else 2) :],
                ("--manifest-path",),
                "examples/Cargo.toml",
            )
            for _, cargo_args in all_cargo_commands
        )
        if (has_exercises_workspace or has_any_examples_clippy) and not any(
            _cargo_command_matches_workspace_clippy(cargo_args, "examples", all_features=False)
            for _, cargo_args in all_cargo_commands
        ):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default-features Clippy step "
                "`cargo clippy --locked --manifest-path examples/Cargo.toml --workspace "
                "--all-targets -- -D warnings`"
            )

    if has_exercises_workspace:
        if not any(_cargo_command_matches_workspace_clippy(cargo_args, "exercises", all_features=False) for _, cargo_args in all_cargo_commands):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default-features Clippy step "
                "`cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace "
                "--all-targets -- -D warnings`"
            )
        if not any(_cargo_command_matches_exercises_workspace_doc(cargo_args, all_features=False) for _, cargo_args in all_cargo_commands):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default-features exercises doctest step "
                "`cargo test --locked --manifest-path exercises/Cargo.toml --workspace --doc`"
            )

    _verify_ci_per_crate_matrix_parity(
        repo_root, workflow_rel, all_cargo_commands,
        featured_std_crates, featured_std_exercise_crates,
        helper_crates, miri_crates, nostd_crates, errors,
    )
    _verify_externs_workspace_parity(repo_root, workflow_rel, all_cargo_commands, errors)
    _verify_local_gate_shared_crate_parity(
        repo_root, has_examples_workspace, has_exercises_workspace,
        featured_std_crates, featured_std_exercise_crates,
        helper_crates, miri_crates, nostd_crates, errors,
    )


def _verify_local_gate_shared_crate_parity(
    repo_root: pathlib.Path,
    has_examples_workspace: bool,
    has_exercises_workspace: bool,
    featured_std_crates: List[Tuple[str, pathlib.Path]],
    featured_std_exercise_crates: List[Tuple[str, pathlib.Path]],
    helper_crates: List[Tuple[str, pathlib.Path]],
    miri_crates: List[Tuple[str, pathlib.Path]],
    nostd_crates: List[Tuple[str, str, pathlib.Path, bool]],
    errors: List[str],
) -> None:
    """Validate `scripts/verify_local_gate.py` full-CI parity for shared/matrix crates."""
    loaded_gate = _load_local_gate_commands(repo_root / "scripts" / "verify_local_gate.py")
    if loaded_gate is None:
        return
    _, gate_cargo_commands = loaded_gate
    gate_rel = "scripts/verify_local_gate.py"
    if has_examples_workspace:
        if not any(_cargo_command_matches_examples_workspace_test(c, all_features=False) for _, c in gate_cargo_commands):
            errors.append(
                f"{gate_rel}: ci-parity lint: missing default-features workspace test step "
                "`cargo test --locked --manifest-path examples/Cargo.toml --workspace`"
            )
        if not any(_cargo_command_matches_examples_workspace_test(c, all_features=True) for _, c in gate_cargo_commands):
            errors.append(
                f"{gate_rel}: ci-parity lint: missing all-features workspace test step "
                "`cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features`"
            )
        if not any(_cargo_command_matches_workspace_clippy(c, "examples", all_features=False) for _, c in gate_cargo_commands):
            errors.append(
                f"{gate_rel}: ci-parity lint: missing default-features Clippy step "
                "`cargo clippy --locked --manifest-path examples/Cargo.toml --workspace --all-targets -- -D warnings`"
            )
    if has_exercises_workspace:
        if not any(_cargo_command_matches_workspace_clippy(c, "exercises", all_features=False) for _, c in gate_cargo_commands):
            errors.append(
                f"{gate_rel}: ci-parity lint: missing default-features Clippy step "
                "`cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace --all-targets -- -D warnings`"
            )
        if not any(_cargo_command_matches_exercises_workspace_doc(c, all_features=False) for _, c in gate_cargo_commands):
            errors.append(
                f"{gate_rel}: ci-parity lint: missing default-features exercises doctest step "
                "`cargo test --locked --manifest-path exercises/Cargo.toml --workspace --doc`"
            )
    _verify_ci_per_crate_matrix_parity(
        repo_root, gate_rel, gate_cargo_commands,
        featured_std_crates, featured_std_exercise_crates,
        helper_crates, miri_crates, nostd_crates, errors,
    )
    _verify_externs_workspace_parity(repo_root, gate_rel, gate_cargo_commands, errors)


def _verify_externs_workspace_parity(
    repo_root: pathlib.Path,
    source_rel: str,
    cargo_commands: List[Tuple[Dict[str, str], List[str]]],
    errors: List[str],
) -> None:
    """Require `tools/rl-snippet-externs/Cargo.toml` fmt/check/clippy/test steps to exist and cover all workspace members."""
    manifest_rel = "tools/rl-snippet-externs/Cargo.toml"
    if not snapshot_is_file(repo_root / manifest_rel):
        return
    has_fmt_all = False
    has_check_workspace = False
    has_check_no_default = False
    checked_level_features: Set[str] = set()
    has_clippy_workspace = False
    has_test_workspace = False

    for _, cargo_args in cargo_commands:
        subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
        if len(cargo_args) <= subcmd_idx:
            continue
        subcmd = cargo_args[subcmd_idx]
        sub_args = cargo_args[subcmd_idx + 1 :]
        if not _cargo_args_has_option_value(sub_args, ("--manifest-path",), manifest_rel):
            continue
        if subcmd == "check":
            if "--workspace" in sub_args:
                has_check_workspace = True
            if "--no-default-features" in sub_args:
                has_features_flag = any(
                    tok in ("--features", "-F")
                    or tok.startswith("--features=")
                    or tok.startswith("-F=")
                    for tok in sub_args
                )
                if not has_features_flag:
                    has_check_no_default = True
                else:
                    for level in RL_SNIPPET_EXTERNS_LEVEL_FEATURES:
                        if _cargo_args_has_option_value(sub_args, ("--features", "-F"), level):
                            checked_level_features.add(level)
            if "--workspace" not in sub_args and "--no-default-features" not in sub_args:
                errors.append(
                    f"{source_rel}: ci-parity lint: `cargo check --manifest-path {manifest_rel}` "
                    "must pass `--workspace` so every externs workspace member is checked"
                )
        elif subcmd in ("clippy", "test"):
            if "--workspace" in sub_args:
                if subcmd == "clippy":
                    has_clippy_workspace = True
                else:
                    has_test_workspace = True
            else:
                errors.append(
                    f"{source_rel}: ci-parity lint: `cargo {subcmd} --manifest-path {manifest_rel}` "
                    "must pass `--workspace` so every externs workspace member is checked"
                )
        elif subcmd == "fmt":
            if "--all" in sub_args:
                has_fmt_all = True
            else:
                errors.append(
                    f"{source_rel}: ci-parity lint: `cargo fmt --manifest-path {manifest_rel}` "
                    "must pass `--all` so every externs workspace member is checked"
                )

    required_steps = [
        (has_fmt_all, f"`cargo fmt --manifest-path {manifest_rel} --all -- --check`"),
        (has_check_workspace, f"`cargo check --locked --manifest-path {manifest_rel} --workspace`"),
        (has_check_no_default, f"`cargo check --locked --manifest-path {manifest_rel} --no-default-features`"),
        *(
            (
                level in checked_level_features,
                f"`cargo check --locked --manifest-path {manifest_rel} --no-default-features --features {level}`",
            )
            for level in sorted(RL_SNIPPET_EXTERNS_LEVEL_FEATURES)
        ),
        (has_clippy_workspace, f"`cargo clippy --locked --manifest-path {manifest_rel} --workspace --all-targets -- -D warnings`"),
        (has_test_workspace, f"`cargo test --locked --manifest-path {manifest_rel} --workspace`"),
    ]
    for present, expected_cmd in required_steps:
        if not present:
            errors.append(
                f"{source_rel}: ci-parity lint: missing required externs workspace step {expected_cmd}"
            )


def _extract_yaml_on_triggers(workflow_text: str) -> Set[str]:
    """Structurally extract trigger event names from a GitHub Actions workflow `on:` section."""
    doc = parse_yaml_workflow(workflow_text)
    if "on" not in doc:
        return set()
    on_val = doc["on"]
    triggers: Set[str] = set()
    if isinstance(on_val, str):
        tok = on_val.strip()
        if tok:
            triggers.add(tok)
    elif isinstance(on_val, list):
        for item in on_val:
            if not isinstance(item, str) or not item.strip():
                raise YamlParseError(f"unsupported non-string trigger item in `on:` sequence: {item!r}")
            triggers.add(item.strip())
    elif isinstance(on_val, dict):
        for key in on_val.keys():
            if not isinstance(key, str) or not key.strip():
                raise YamlParseError(f"invalid trigger key in `on:` mapping: {key!r}")
            triggers.add(key.strip())
    elif on_val is not None:
        raise YamlParseError(f"unsupported `on:` value type: {type(on_val).__name__}")
    return triggers


def _normalize_yaml_permissions(raw_perms: object) -> Dict[str, str]:
    """Normalize a parsed YAML `permissions:` node into a `{scope: level}` dict."""
    if raw_perms is None:
        return {}
    if isinstance(raw_perms, str):
        val = raw_perms.strip()
        return {"__scalar__": val} if val else {}
    if isinstance(raw_perms, dict):
        perms: Dict[str, str] = {}
        for k, v in raw_perms.items():
            if v is None:
                continue
            if not isinstance(v, str):
                raise YamlParseError(f"invalid permission value for {k!r}: {v!r}")
            perms[str(k).strip()] = v.strip()
        return perms
    raise YamlParseError(f"unsupported `permissions:` value type: {type(raw_perms).__name__}")


def _extract_yaml_jobs_metadata(
    workflow_text: str,
) -> Dict[str, Dict[str, object]]:
    """Extract per-job `if` expression, `permissions` mapping, and step `run` scripts from a workflow."""
    doc = parse_yaml_workflow(workflow_text)
    workflow_perms = (
        _normalize_yaml_permissions(doc["permissions"]) if "permissions" in doc else {}
    )
    raw_jobs = doc.get("jobs")
    if raw_jobs is None:
        return {}
    if not isinstance(raw_jobs, dict):
        raise YamlParseError("workflow `jobs:` must be a YAML mapping")

    jobs: Dict[str, Dict[str, object]] = {}
    for job_name, job_cfg in raw_jobs.items():
        if not isinstance(job_cfg, dict):
            raise YamlParseError(f"job {job_name!r} definition must be a YAML mapping")
        raw_if = job_cfg.get("if", "")
        if raw_if is None:
            if_expr = ""
        elif isinstance(raw_if, str):
            if_expr = raw_if.strip()
        else:
            raise YamlParseError(f"job {job_name!r} `if:` must be a scalar expression")

        if "permissions" in job_cfg:
            job_perms = _normalize_yaml_permissions(job_cfg["permissions"])
        else:
            job_perms = dict(workflow_perms)

        run_scripts: List[str] = []
        raw_steps = job_cfg.get("steps")
        if raw_steps is not None:
            if not isinstance(raw_steps, list):
                raise YamlParseError(f"job {job_name!r} `steps:` must be a YAML sequence")
            for step in raw_steps:
                if not isinstance(step, dict):
                    raise YamlParseError(f"step in job {job_name!r} must be a YAML mapping")
                if "run" in step and step["run"] is not None:
                    if not isinstance(step["run"], str):
                        raise YamlParseError(f"step `run:` in job {job_name!r} must be a string")
                    run_scripts.append(step["run"])

        jobs[str(job_name)] = {
            "if": if_expr,
            "permissions": job_perms,
            "run_scripts": run_scripts,
        }
    return jobs


def verify_workflow_policy(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce GitHub Actions workflow policy invariants:
    1. `.github/workflows/verify-lessons.yml` stays `workflow_dispatch`-only (no `pull_request`,
       `push`, `pull_request_target`, `merge_group`, or `schedule` triggers).
    2. `.github/workflows/instant-merge.yml` exists, triggers on `pull_request`, and has at
       least one job that itself holds `contents: write` + `pull-requests: write`, guards against
       draft PRs and external forks, and invokes `gh pr merge` with `--match-head-commit`.
    """
    workflows_dir = repo_root / ".github" / "workflows"
    if not snapshot_is_dir(workflows_dir):
        return

    verify_path = workflows_dir / "verify-lessons.yml"
    verify_rel = ".github/workflows/verify-lessons.yml"
    if not snapshot_is_file(verify_path):
        errors.append(
            f"{verify_rel}: workflow-policy lint: required workflow file is missing"
        )
    else:
        verify_text = snapshot_read_text(verify_path)
        try:
            triggers = _extract_yaml_on_triggers(verify_text)
        except YamlParseError as exc:
            errors.append(
                f"{verify_rel}: workflow-policy lint: failed to parse YAML workflow ({exc})"
            )
            triggers = None
        if triggers is not None:
            if not triggers:
                errors.append(
                    f"{verify_rel}: workflow-policy lint: missing or unreadable `on:` trigger block"
                )
            else:
                if "workflow_dispatch" not in triggers:
                    errors.append(
                        f"{verify_rel}: workflow-policy lint: workflow must declare `workflow_dispatch`"
                    )
                disallowed = sorted(triggers - {"workflow_dispatch"})
                if disallowed:
                    errors.append(
                        f"{verify_rel}: workflow-policy lint: workflow must be `workflow_dispatch`-only, "
                        f"but also declares trigger(s): {', '.join(disallowed)}"
                    )

    merge_path = workflows_dir / "instant-merge.yml"
    merge_rel = ".github/workflows/instant-merge.yml"
    if not snapshot_is_file(merge_path):
        errors.append(
            f"{merge_rel}: workflow-policy lint: required instant-merge workflow file is missing"
        )
        return

    merge_text = snapshot_read_text(merge_path)
    try:
        merge_triggers = _extract_yaml_on_triggers(merge_text)
        jobs_meta = _extract_yaml_jobs_metadata(merge_text)
    except YamlParseError as exc:
        errors.append(
            f"{merge_rel}: workflow-policy lint: failed to parse YAML workflow ({exc})"
        )
        return

    if "pull_request" not in merge_triggers:
        errors.append(
            f"{merge_rel}: workflow-policy lint: instant-merge workflow must trigger on `pull_request`"
        )
    if "pull_request_target" in merge_triggers:
        errors.append(
            f"{merge_rel}: workflow-policy lint: instant-merge workflow must not use unsafe "
            "`pull_request_target` trigger"
        )

    if not jobs_meta:
        errors.append(
            f"{merge_rel}: workflow-policy lint: instant-merge workflow defines no jobs"
        )
    else:
        has_write_perms = False
        gh_merge_cmd_count = 0
        unsafe_gh_merge_jobs: List[str] = []
        valid_merge_jobs: List[str] = []
        for job_name, meta in jobs_meta.items():
            if_expr = str(meta.get("if", ""))
            has_guard = (
                "!github.event.pull_request.draft" in if_expr
                and "github.event.pull_request.head.repo.full_name == github.repository" in if_expr
            )
            perms = meta.get("permissions")
            job_has_any_write = False
            job_has_merge_write_perms = False
            if isinstance(perms, dict):
                if perms.get("__scalar__") == "write-all":
                    job_has_any_write = True
                    job_has_merge_write_perms = True
                else:
                    if any(v == "write" for k, v in perms.items() if k != "__scalar__"):
                        job_has_any_write = True
                    if perms.get("contents") == "write" and perms.get("pull-requests") == "write":
                        job_has_merge_write_perms = True
            if job_has_merge_write_perms:
                has_write_perms = True

            run_scripts = meta.get("run_scripts", [])
            job_invokes_gh_merge = False
            job_has_unsafe_gh_merge = False
            if isinstance(run_scripts, list):
                for run_script in run_scripts:
                    for cmd in _split_shell_logical_commands(str(run_script)):
                        if re.search(r"\bgh\s+pr\s+merge\b", cmd):
                            job_invokes_gh_merge = True
                            gh_merge_cmd_count += 1
                            if not re.search(r"--match-head-commit\b", cmd):
                                job_has_unsafe_gh_merge = True

            if (job_has_any_write or job_invokes_gh_merge) and not has_guard:
                errors.append(
                    f"{merge_rel}: workflow-policy lint: job '{job_name}' holds write permissions "
                    "or invokes `gh pr merge` without guarding `if:` against draft PRs "
                    "(`!github.event.pull_request.draft`) and external forks "
                    "(`github.event.pull_request.head.repo.full_name == github.repository`)"
                )
            if job_has_unsafe_gh_merge:
                unsafe_gh_merge_jobs.append(job_name)
            if (
                job_has_merge_write_perms
                and has_guard
                and job_invokes_gh_merge
                and not job_has_unsafe_gh_merge
            ):
                valid_merge_jobs.append(job_name)

        if not has_write_perms:
            errors.append(
                f"{merge_rel}: workflow-policy lint: merge job must declare "
                "`contents: write` and `pull-requests: write` permissions"
            )
        if gh_merge_cmd_count == 0 or unsafe_gh_merge_jobs:
            errors.append(
                f"{merge_rel}: workflow-policy lint: instant-merge workflow must invoke "
                "`gh pr merge` with `--match-head-commit`"
            )
        if has_write_perms and gh_merge_cmd_count > 0 and not unsafe_gh_merge_jobs and not valid_merge_jobs:
            errors.append(
                f"{merge_rel}: workflow-policy lint: the same job must hold `contents: write` "
                "and `pull-requests: write`, guard against drafts and forks, and invoke "
                "`gh pr merge` with `--match-head-commit`"
            )


def is_miri_eligible(block: CodeBlock) -> Tuple[bool, Optional[str]]:
    """Determine whether a positive block has self-contained unsafe code suitable for Miri."""
    if should_skip_block(block) is not None:
        return False, None

    expectation, compile_mode = classify_block(block)
    code_no_comments = strip_line_comments(block.body)
    if not UNSAFE_CODE_RE.search(code_no_comments):
        return False, None

    if compile_mode in ("nostd_lib", "lib") and expectation in ("positive", "positive_norun"):
        return False, "library block" if compile_mode == "lib" else "no_std library block"

    if expectation != "positive":
        return False, None

    if "miri-skip" in block.body:
        return False, "marked miri-skip"
    if 'extern "C"' in code_no_comments:
        return False, "FFI extern \"C\""
    if (
        "std::arch" in code_no_comments
        or "core::arch" in code_no_comments
        or "is_x86_feature_detected" in code_no_comments
    ):
        return False, "target-specific arch/SIMD intrinsics"
    if INLINE_ASM_RE.search(code_no_comments):
        return False, "inline assembly"

    return True, None
