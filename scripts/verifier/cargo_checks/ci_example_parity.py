"""Submodule `ci_example_parity` for `verifier.cargo_checks`."""

from __future__ import annotations

import ast
import pathlib
import re
import sys
import types
from typing import Dict, List, Optional, Tuple
from verifier.core import crate_package_name
from verifier.snapshot import TOMLDecodeError, load_manifest, snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix

from .workspace_cargo_commands import _verify_counting_allocator_miri_steps


def _load_local_gate_commands(
    gate_path: pathlib.Path,
) -> Optional[Tuple[List[str], List[Tuple[Dict[str, str], List[str]]]]]:
    """Load `scripts/verify_local_gate.py` full-CI steps as `(active_lines, cargo_commands)`."""
    if not snapshot_is_file(gate_path):
        return None
    gate_text = snapshot_read_text(gate_path)
    if "def build_gate_steps(" not in gate_text:
        return None
    mod_name = "_verify_local_gate_parity"
    mod = types.ModuleType(mod_name)
    mod.__file__ = str(gate_path)
    sys.modules[mod_name] = mod
    try:
        exec(compile(gate_text, str(gate_path), "exec"), mod.__dict__)
        builder = getattr(mod, "build_gate_steps", None)
        if not callable(builder):
            return None
        steps = builder(python_exe="python3", full_ci=True)
    finally:
        sys.modules.pop(mod_name, None)
    active_lines: List[str] = []
    cargo_commands: List[Tuple[Dict[str, str], List[str]]] = []
    for step in steps:
        cmd = [str(a) for a in step.cmd]
        env_map = {str(k): str(v) for k, v in step.env}
        env_prefix = " ".join(f'{k}="{v}"' for k, v in env_map.items())
        line = f"{env_prefix} {' '.join(cmd)}".strip()
        active_lines.append(f"- name: {step.name}")
        active_lines.append(line)
        if cmd and cmd[0] == "cargo":
            cargo_commands.append((env_map, cmd))
        elif len(cmd) >= 3 and cmd[1] == "-c" and "cargo" in cmd[2]:
            for m in re.finditer(r"\['cargo'[^\]]+\]", cmd[2]):
                try:
                    sub_cmd = ast.literal_eval(m.group(0))
                except (SyntaxError, ValueError):
                    continue
                if isinstance(sub_cmd, list) and all(isinstance(x, str) for x in sub_cmd):
                    active_lines.append(" ".join(sub_cmd))
                    cargo_commands.append((env_map, sub_cmd))
    return active_lines, cargo_commands


def _verify_example_targets_in_lines(
    active_lines: List[str],
    source_rel: str,
    binaries: List[Tuple[str, pathlib.Path]],
    named_bins: List[Tuple[str, str, pathlib.Path]],
    named_examples: List[Tuple[str, str, pathlib.Path]],
    benches: List[Tuple[str, str, pathlib.Path]],
    has_counting_allocator: bool,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    for pkg_name, main_rs in binaries:
        pkg_re = re.compile(rf"\bcargo\s+run\b[^\n]*?(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        if not any(pkg_re.search(line) and not re.search(r"--(?:example|bin)\s+", line) for line in active_lines):
            rel = snapshot_rel_posix(main_rs, repo_root)
            errors.append(
                f"{source_rel}: ci-parity lint: missing `cargo run ... -p {pkg_name}` step for {rel}"
            )

    for pkg_name, bin_name, bin_file in named_bins:
        pkg_re = re.compile(rf"(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        bin_re = re.compile(rf"--bin\s+{re.escape(bin_name)}(?:\s|$)")
        if not any(re.search(r"\bcargo\s+run\b", line) and pkg_re.search(line) and bin_re.search(line) for line in active_lines):
            rel = snapshot_rel_posix(bin_file, repo_root)
            errors.append(
                f"{source_rel}: ci-parity lint: missing `cargo run ... -p {pkg_name} "
                f"--bin {bin_name}` step for {rel}"
            )

    for pkg_name, ex_name, ex_file in named_examples:
        pkg_re = re.compile(rf"(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        ex_re = re.compile(rf"--example\s+{re.escape(ex_name)}(?:\s|$)")
        if not any(re.search(r"\bcargo\s+run\b", line) and pkg_re.search(line) and ex_re.search(line) for line in active_lines):
            rel = snapshot_rel_posix(ex_file, repo_root)
            errors.append(
                f"{source_rel}: ci-parity lint: missing `cargo run ... -p {pkg_name} "
                f"--example {ex_name}` step for {rel}"
            )

    for pkg_name, bench_name, bench_file in benches:
        pkg_re = re.compile(rf"(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        bench_all_re = re.compile(r"(?:--benches(?:\s|$)|\bcargo\s+bench\b)")
        bench_one_re = re.compile(rf"--bench\s+{re.escape(bench_name)}(?:\s|$)")
        if not any(
            re.search(r"\bcargo\s+(?:test|bench)\b", line)
            and pkg_re.search(line)
            and (bench_all_re.search(line) or bench_one_re.search(line))
            for line in active_lines
        ):
            rel = snapshot_rel_posix(bench_file, repo_root)
            errors.append(
                f"{source_rel}: ci-parity lint: missing `cargo test ... -p {pkg_name} --benches` "
                f"(or `--bench {bench_name}`) step for {rel}"
            )

    if has_counting_allocator:
        _verify_counting_allocator_miri_steps(active_lines, source_rel, errors)


def verify_ci_example_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every `examples/*/src/main.rs`, `src/bin/*.rs`, `examples/*.rs`, `benches/*.rs`,
    and `counting_allocator` Miri target is executed by `.github/workflows/verify-lessons.yml`."""
    examples_root = repo_root / "examples"
    if not snapshot_is_dir(examples_root):
        return

    binaries: List[Tuple[str, pathlib.Path]] = []
    named_bins: List[Tuple[str, str, pathlib.Path]] = []
    named_examples: List[Tuple[str, str, pathlib.Path]] = []
    benches: List[Tuple[str, str, pathlib.Path]] = []

    for crate_dir in sorted(snapshot_iterdir(examples_root)):
        if not snapshot_is_dir(crate_dir) or crate_dir.name in ("target", ".git"):
            continue
        pkg_name = crate_package_name(crate_dir)
        main_rs = crate_dir / "src" / "main.rs"
        if snapshot_is_file(main_rs):
            binaries.append((pkg_name, main_rs))
        bin_dir = crate_dir / "src" / "bin"
        if snapshot_is_dir(bin_dir):
            for bin_file in snapshot_glob_files(bin_dir, "*.rs"):
                named_bins.append((pkg_name, bin_file.stem, bin_file))
        ex_dir = crate_dir / "examples"
        if snapshot_is_dir(ex_dir):
            for ex_file in snapshot_glob_files(ex_dir, "*.rs"):
                named_examples.append((pkg_name, ex_file.stem, ex_file))
        bench_dir = crate_dir / "benches"
        if snapshot_is_dir(bench_dir):
            for bench_file in snapshot_glob_files(bench_dir, "*.rs"):
                benches.append((pkg_name, bench_file.stem, bench_file))

    counting_alloc_path = (
        examples_root / "level-07-unsafe-miri" / "examples" / "counting_allocator.rs"
    )
    has_counting_allocator = snapshot_is_file(counting_alloc_path)

    if not binaries and not named_bins and not named_examples and not benches:
        return

    workflow_path = repo_root / ".github" / "workflows" / "verify-lessons.yml"
    workflow_rel = ".github/workflows/verify-lessons.yml"
    if not snapshot_is_file(workflow_path):
        errors.append(
            f"{workflow_rel}: ci-parity lint: workflow file is missing while `examples/` defines "
            f"{len(binaries)} binary target(s), {len(named_bins)} named bin target(s), "
            f"{len(named_examples)} example target(s), and {len(benches)} bench target(s)"
        )
        return

    active_lines = [
        line
        for line in snapshot_read_text(workflow_path).splitlines()
        if not line.lstrip().startswith("#")
    ]

    _verify_example_targets_in_lines(
        active_lines, workflow_rel, binaries, named_bins, named_examples,
        benches, has_counting_allocator, repo_root, errors,
    )

    gate_path = repo_root / "scripts" / "verify_local_gate.py"
    loaded_gate = _load_local_gate_commands(gate_path)
    if loaded_gate is not None:
        gate_lines, _ = loaded_gate
        _verify_example_targets_in_lines(
            gate_lines, "scripts/verify_local_gate.py", binaries, named_bins,
            named_examples, benches, has_counting_allocator, repo_root, errors,
        )


def verify_ci_capstone_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every standalone crate under `capstones/*` is checked by both
    `.github/workflows/verify-lessons.yml` and `scripts/verify_local_gate.py`."""
    capstones_root = repo_root / "capstones"
    if not snapshot_is_dir(capstones_root):
        return
    capstone_dirs = [
        d
        for d in sorted(snapshot_iterdir(capstones_root))
        if snapshot_is_dir(d) and d.name not in ("target", ".git") and snapshot_is_file(d / "Cargo.toml")
    ]
    if not capstone_dirs:
        return

    workflow_path = repo_root / ".github" / "workflows" / "verify-lessons.yml"
    workflow_rel = ".github/workflows/verify-lessons.yml"
    if not snapshot_is_file(workflow_path):
        errors.append(
            f"{workflow_rel}: ci-capstone-parity lint: workflow file is missing while "
            f"`capstones/` defines {len(capstone_dirs)} capstone crate(s)"
        )
    else:
        wf_active = "\n".join(
            line
            for line in snapshot_read_text(workflow_path).splitlines()
            if not line.lstrip().startswith("#")
        )
        for cdir in capstone_dirs:
            manifest_ref = f"capstones/{cdir.name}/Cargo.toml"
            if manifest_ref not in wf_active:
                errors.append(
                    f"{workflow_rel}: ci-capstone-parity lint: missing CI check referencing "
                    f"`{manifest_ref}`"
                )

    gate_path = repo_root / "scripts" / "verify_local_gate.py"
    gate_rel = "scripts/verify_local_gate.py"
    if snapshot_is_file(gate_path):
        gate_text = snapshot_read_text(gate_path)
        for cdir in capstone_dirs:
            manifest_ref = f"capstones/{cdir.name}/Cargo.toml"
            if manifest_ref not in gate_text and f'"{cdir.name}"' not in gate_text and f"'{cdir.name}'" not in gate_text:
                errors.append(
                    f"{gate_rel}: ci-capstone-parity lint: local verification gate does not "
                    f"cover capstone crate `capstones/{cdir.name}`"
                )


def _crate_has_cfg_loom_dev_deps(manifest_path: pathlib.Path) -> bool:
    """Return True if a crate Cargo.toml declares `[target.'cfg(loom)'.dev-dependencies]`."""
    if not snapshot_is_file(manifest_path):
        return False
    try:
        data = load_manifest(manifest_path)
    except TOMLDecodeError:
        return False
    targets = data.get("target")
    if not isinstance(targets, dict):
        return False
    for cfg_key, cfg_table in targets.items():
        if not isinstance(cfg_key, str) or not isinstance(cfg_table, dict):
            continue
        if re.search(r"\bcfg\s*\(\s*loom\s*\)", cfg_key):
            dev_deps = cfg_table.get("dev-dependencies")
            deps = cfg_table.get("dependencies")
            if (isinstance(dev_deps, dict) and dev_deps) or (
                isinstance(deps, dict) and deps
            ):
                return True
    return False


def _parse_yaml_env_value(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        return val[1:-1]
    hash_match = re.search(r"\s+#.*$", val)
    if hash_match:
        val = val[: hash_match.start()].rstrip()
    return val


def _parse_yaml_env_block(
    lines: List[str],
    start_idx: int,
    parent_indent: int,
) -> Tuple[Dict[str, str], int]:
    env_map: Dict[str, str] = {}
    i = start_idx
    while i < len(lines):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(lines[i]) - len(lines[i].lstrip(" "))
        if indent <= parent_indent:
            break
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$", stripped)
        if m:
            env_map[m.group(1)] = _parse_yaml_env_value(m.group(2))
        i += 1
    return env_map, i


def _parse_yaml_run_scalar(
    first_val: str,
    lines: List[str],
    next_idx: int,
    key_indent: int,
) -> Tuple[str, int]:
    raw = first_val.strip()
    if re.match(r"^[|>][+-]?\d*$", raw):
        is_folded = raw.startswith(">")
        block_lines: List[str] = []
        i = next_idx
        while i < len(lines):
            ln = lines[i]
            if ln.strip() == "":
                block_lines.append("")
                i += 1
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            if ind <= key_indent:
                break
            block_lines.append(ln)
            i += 1
        min_indent = min(
            (len(ln) - len(ln.lstrip(" ")) for ln in block_lines if ln.strip()),
            default=0,
        )
        dedented = [ln[min_indent:] if len(ln) >= min_indent else "" for ln in block_lines]
        if is_folded:
            paragraphs: List[str] = []
            current: List[str] = []
            for ln in dedented:
                if ln.strip() == "":
                    if current:
                        paragraphs.append(" ".join(current))
                        current = []
                else:
                    current.append(ln.strip())
            if current:
                paragraphs.append(" ".join(current))
            return "\n".join(paragraphs), i
        return "\n".join(dedented), i

    if len(raw) >= 2 and (
        (raw[0] == "'" and raw[-1] == "'" and raw.count("'") == 2)
        or (raw[0] == '"' and raw[-1] == '"' and raw.count('"') == 2)
    ):
        raw = raw[1:-1]

    parts = [raw] if raw else []
    i = next_idx
    while i < len(lines):
        ln = lines[i]
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        if ind <= key_indent:
            break
        if stripped.startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_-]*\s*:", stripped):
            break
        parts.append(stripped)
        i += 1
    return "\n".join(parts), i


def _extract_workflow_step_runs(workflow_text: str) -> List[Tuple[Dict[str, str], str]]:
    """Extract `(effective_env, run_script)` pairs for every `run:` step in a GitHub Actions workflow."""
    lines = workflow_text.splitlines()
    n = len(lines)
    workflow_env: Dict[str, str] = {}
    job_env: Dict[str, str] = {}
    jobs_indent: Optional[int] = None
    job_indent: Optional[int] = None
    steps_indent: Optional[int] = None
    results: List[Tuple[Dict[str, str], str]] = []

    i = 0
    while i < n:
        ln = lines[i]
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(ln) - len(ln.lstrip(" "))

        if jobs_indent is not None and indent <= jobs_indent:
            jobs_indent = None
            job_indent = None
            steps_indent = None
            job_env = {}
        if job_indent is not None and indent <= job_indent:
            job_env = {}
            steps_indent = None
        if steps_indent is not None and indent <= steps_indent and not stripped.startswith("-"):
            steps_indent = None

        # Top-level workflow `env:`
        if indent == 0 and re.match(r"^env\s*:\s*$", stripped):
            parsed_env, i = _parse_yaml_env_block(lines, i + 1, indent)
            workflow_env.update(parsed_env)
            continue

        # Top-level `jobs:`
        if indent == 0 and re.match(r"^jobs\s*:\s*$", stripped):
            jobs_indent = indent
            job_indent = None
            job_env = {}
            steps_indent = None
            i += 1
            continue

        # Job header under `jobs:`
        if jobs_indent is not None and steps_indent is None:
            if job_indent is None and indent > jobs_indent and re.match(r"^[A-Za-z0-9_-]+\s*:\s*$", stripped):
                job_indent = indent
                job_env = {}
                i += 1
                continue
            if job_indent is not None and indent == job_indent and re.match(r"^[A-Za-z0-9_-]+\s*:\s*$", stripped):
                job_env = {}
                i += 1
                continue

        # Job-level `env:`
        if (
            job_indent is not None
            and steps_indent is None
            and indent > job_indent
            and re.match(r"^env\s*:\s*$", stripped)
        ):
            parsed_env, i = _parse_yaml_env_block(lines, i + 1, indent)
            job_env.update(parsed_env)
            continue

        # `steps:` list (either inside a job or at top level in minimal test fixtures)
        if re.match(r"^steps\s*:\s*$", stripped):
            steps_indent = indent
            i += 1
            continue

        # Step item starting with `- `
        if steps_indent is not None and stripped.startswith("-") and indent >= steps_indent:
            step_dash_indent = indent
            step_env: Dict[str, str] = {}
            step_run: Optional[str] = None

            # Parse first key on the `- ` line if present
            after_dash = stripped[1:]
            dash_ws = len(after_dash) - len(after_dash.lstrip(" "))
            first_key_indent = step_dash_indent + 1 + max(dash_ws, 1)
            first_content = after_dash.strip()
            i += 1
            if first_content:
                m_env = re.match(r"^env\s*:\s*$", first_content)
                m_run = re.match(r"^run\s*:\s*(.*)$", first_content)
                if m_env:
                    parsed_env, i = _parse_yaml_env_block(lines, i, first_key_indent)
                    step_env.update(parsed_env)
                elif m_run:
                    step_run, i = _parse_yaml_run_scalar(m_run.group(1), lines, i, first_key_indent)

            # Parse remaining keys belonging to this step
            while i < n:
                sln = lines[i]
                s_stripped = sln.strip()
                if not s_stripped or s_stripped.startswith("#"):
                    i += 1
                    continue
                s_indent = len(sln) - len(sln.lstrip(" "))
                if s_indent <= step_dash_indent:
                    break
                m_env = re.match(r"^env\s*:\s*$", s_stripped)
                m_run = re.match(r"^run\s*:\s*(.*)$", s_stripped)
                if m_env:
                    parsed_env, i = _parse_yaml_env_block(lines, i + 1, s_indent)
                    step_env.update(parsed_env)
                elif m_run:
                    step_run, i = _parse_yaml_run_scalar(m_run.group(1), lines, i + 1, s_indent)
                else:
                    i += 1

            if step_run is not None:
                effective_env = dict(workflow_env)
                effective_env.update(job_env)
                effective_env.update(step_env)
                results.append((effective_env, step_run))
            continue

        i += 1

    return results
