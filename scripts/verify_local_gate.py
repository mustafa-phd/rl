#!/usr/bin/env python3
"""Unified local pre-PR verification gate for `mustafa-phd/rl`.

Runs the course verifier (`scripts/verify_course.py`) and both tiers of the
Python verifier test suite (`scripts/run_verifier_tests.py`) locally before
pushing or opening a PR, with optional `--cargo` / `--full-ci` parity checks
matching `.github/workflows/verify-lessons.yml`.

Usage:
  python3 scripts/verify_local_gate.py               # fast + slow tests + verify_course
  python3 scripts/verify_local_gate.py --fast-only   # fast tests + lint-only verify_course
  python3 scripts/verify_local_gate.py --cargo       # include examples/exercises Cargo checks
  python3 scripts/verify_local_gate.py --full-ci     # full verify-lessons.yml local parity
  python3 scripts/verify_local_gate.py --dry-run     # print planned commands and exit 0

Optional git hook installation:
  git config core.hooksPath .githooks
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import pathlib
import shlex
import subprocess
import sys
import time
from collections.abc import Sequence

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

_CI_FMT_MANIFESTS: tuple[tuple[str, str], ...] = (
    ("cargo-examples-fmt", "examples/Cargo.toml"),
    ("cargo-exercises-fmt", "exercises/Cargo.toml"),
)

_CI_EXAMPLES_NO_DEFAULT_TESTS: tuple[str, ...] = (
    "ttl-store",
    "secret-primitives",
    "token-primitives",
    "level-09-crypto-pqc",
    "level-03-core-lib",
)

# All 19 `cargo run` binary and example targets executed by verify-lessons.yml.
_CI_EXAMPLE_RUN_TARGETS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("cargo-run-level01-basics", ("-p", "level-01-basics")),
    ("cargo-run-level01-ownership-slices", ("-p", "level-01-basics", "--bin", "ownership_and_slices")),
    ("cargo-run-level01-lifetimes-utf8", ("-p", "level-01-basics", "--bin", "lifetimes_and_utf8")),
    ("cargo-run-level01-log-scanner", ("-p", "level-01-log-scanner")),
    ("cargo-run-level01-borrow-lab", ("-p", "level-01-borrow-lab")),
    ("cargo-run-level04-tasks-channels", ("-p", "level-04-tokio", "--example", "tasks_and_channels")),
    ("cargo-run-level04-select-shutdown", ("-p", "level-04-tokio", "--example", "select_and_shutdown")),
    ("cargo-run-level04-raft-dst-sim", ("-p", "level-04-tokio", "--example", "raft_dst_sim")),
    ("cargo-run-level04-durable-queue", ("-p", "level-04-tokio", "--example", "durable_queue_and_blocking")),
    ("cargo-run-level04-async-internals", ("-p", "level-04-tokio", "--example", "async_internals_and_cancel_safety")),
    ("cargo-run-level05-hello-server", ("-p", "level-05-web-db", "--example", "hello_server")),
    ("cargo-run-level06-web-security-demo", ("-p", "level-06-web-security", "--example", "web_security_demo")),
    ("cargo-run-level07-counting-allocator", ("-p", "level-07-unsafe-miri", "--example", "counting_allocator")),
    ("cargo-run-level07-tracing-spans", ("-p", "level-07-unsafe-miri", "--example", "tracing_spans")),
    ("cargo-run-level07-c-ffi-boundary", ("-p", "level-07-unsafe-miri", "--example", "c_ffi_boundary")),
    ("cargo-run-level08-profiling-workload", ("-p", "level-08-performance", "--profile", "profiling", "--example", "profiling_workload")),
    ("cargo-run-level09-secure-session", ("-p", "level-09-crypto-pqc", "--example", "secure_session")),
    ("cargo-run-level11-fast-xor-demo", ("-p", "level-11-security", "--example", "fast_xor_demo")),
    ("cargo-run-level11-re-vault-target", ("-p", "level-11-security", "--example", "re_vault_target", "--", "R5-Vault")),
    ("cargo-run-level12-capstone-system", ("-p", "level-12-verification", "--example", "capstone_system")),
)


@dataclasses.dataclass(frozen=True)
class GateStep:
    """Single command executed by the local pre-PR gate."""

    name: str
    cmd: tuple[str, ...]
    env: tuple[tuple[str, str], ...] = ()


@dataclasses.dataclass(frozen=True)
class StepResult:
    """Outcome of executing one `GateStep`."""

    name: str
    returncode: int
    duration_secs: float


def build_gate_steps(
    *,
    python_exe: str,
    fast_only: bool = False,
    skip_slow: bool = False,
    skip_course: bool = False,
    include_cargo: bool = False,
    full_ci: bool = False,
    workers: int | None = None,
    verbose: bool = False,
) -> list[GateStep]:
    """Build the ordered list of local verification steps."""
    steps: list[GateStep] = []

    worker_args: list[str] = []
    if workers is not None:
        worker_args = ["--workers", str(workers)]
    verbose_args: list[str] = ["-v"] if verbose else []

    if fast_only or skip_slow:
        steps.append(
            GateStep(
                name="verifier-tests-fast",
                cmd=(
                    python_exe,
                    "scripts/run_verifier_tests.py",
                    "--tier",
                    "fast",
                    *worker_args,
                    *verbose_args,
                ),
            )
        )
    else:
        steps.append(
            GateStep(
                name="verifier-tests-all",
                cmd=(
                    python_exe,
                    "scripts/run_verifier_tests.py",
                    "--tier",
                    "all",
                    *worker_args,
                    *verbose_args,
                ),
            )
        )

    if not skip_course:
        course_cmd = [
            python_exe,
            "scripts/verify_course.py",
            "--strict-source-urls",
            "--strict-pedagogy-all",
        ]
        if fast_only:
            course_cmd.extend(
                [
                    "--skip-compile",
                    "--skip-external-compile",
                    "--no-check-starter-fail",
                    "--no-check-drill-stub-rejection",
                ]
            )
        else:
            course_cmd.extend(["--check-drill-stub-rejection", "--check-starter-fail"])
            if include_cargo or full_ci:
                course_cmd.append("--check-exercises-clippy-matrix")
        if verbose:
            course_cmd.append("--verbose")
        steps.append(GateStep(name="verify-course", cmd=tuple(course_cmd)))

    if include_cargo or full_ci:
        steps.extend(
            [
                GateStep(
                    name="cargo-examples-test-all-features",
                    cmd=(
                        "cargo",
                        "test",
                        "--locked",
                        "--manifest-path",
                        "examples/Cargo.toml",
                        "--workspace",
                        "--all-features",
                    ),
                ),
                GateStep(
                    name="cargo-examples-clippy",
                    cmd=(
                        "cargo",
                        "clippy",
                        "--locked",
                        "--manifest-path",
                        "examples/Cargo.toml",
                        "--workspace",
                        "--all-targets",
                        "--all-features",
                        "--",
                        "-D",
                        "warnings",
                    ),
                ),
                GateStep(
                    name="cargo-exercises-doctests",
                    cmd=(
                        "cargo",
                        "test",
                        "--locked",
                        "--manifest-path",
                        "exercises/Cargo.toml",
                        "--workspace",
                        "--all-features",
                        "--doc",
                    ),
                ),
                GateStep(
                    name="cargo-exercises-clippy",
                    cmd=(
                        "cargo",
                        "clippy",
                        "--locked",
                        "--manifest-path",
                        "exercises/Cargo.toml",
                        "--workspace",
                        "--all-targets",
                        "--",
                        "-D",
                        "warnings",
                    ),
                ),
                GateStep(
                    name="cargo-mini-cms-reference-fmt",
                    cmd=(
                        "cargo",
                        "fmt",
                        "--manifest-path",
                        "capstones/mini-cms-reference/Cargo.toml",
                        "--check",
                    ),
                ),
                GateStep(
                    name="cargo-mini-cms-reference-clippy",
                    cmd=(
                        "cargo",
                        "clippy",
                        "--locked",
                        "--manifest-path",
                        "capstones/mini-cms-reference/Cargo.toml",
                        "--all-targets",
                        "--",
                        "-D",
                        "warnings",
                    ),
                ),
                GateStep(
                    name="cargo-mini-cms-reference-test",
                    cmd=(
                        "cargo",
                        "test",
                        "--locked",
                        "--manifest-path",
                        "capstones/mini-cms-reference/Cargo.toml",
                    ),
                ),
                GateStep(
                    name="cargo-mini-cms-starter-fmt",
                    cmd=(
                        "cargo",
                        "fmt",
                        "--manifest-path",
                        "capstones/mini-cms/Cargo.toml",
                        "--check",
                    ),
                ),
                GateStep(
                    name="cargo-mini-cms-starter-clippy",
                    cmd=(
                        "cargo",
                        "clippy",
                        "--locked",
                        "--manifest-path",
                        "capstones/mini-cms/Cargo.toml",
                        "--all-targets",
                        "--",
                        "-D",
                        "warnings",
                    ),
                ),
                GateStep(
                    name="cargo-mini-cms-starter-compile",
                    cmd=(
                        "cargo",
                        "test",
                        "--locked",
                        "--manifest-path",
                        "capstones/mini-cms/Cargo.toml",
                        "--no-run",
                    ),
                ),
                GateStep(
                    name="cargo-rl-snippet-externs-fmt",
                    cmd=(
                        "cargo",
                        "fmt",
                        "--manifest-path",
                        "tools/rl-snippet-externs/Cargo.toml",
                        "--check",
                    ),
                ),
                GateStep(
                    name="cargo-rl-snippet-externs-check",
                    cmd=(
                        "cargo",
                        "check",
                        "--locked",
                        "--manifest-path",
                        "tools/rl-snippet-externs/Cargo.toml",
                    ),
                ),
                GateStep(
                    name="cargo-rl-snippet-externs-clippy",
                    cmd=(
                        "cargo",
                        "clippy",
                        "--locked",
                        "--manifest-path",
                        "tools/rl-snippet-externs/Cargo.toml",
                        "--all-targets",
                        "--",
                        "-D",
                        "warnings",
                    ),
                ),
            ]
        )

    if full_ci:
        loom_env = (("RUSTFLAGS", "--cfg loom"),)
        steps.extend(
            [
                *(
                    GateStep(
                        name=name,
                        cmd=("cargo", "fmt", "--manifest-path", manifest, "--all", "--", "--check"),
                    )
                    for name, manifest in _CI_FMT_MANIFESTS
                ),
                GateStep(
                    name="cargo-examples-test-default",
                    cmd=(
                        "cargo", "test", "--locked", "--manifest-path", "examples/Cargo.toml",
                        "--workspace",
                    ),
                ),
                GateStep(
                    name="cargo-examples-clippy-default",
                    cmd=(
                        "cargo", "clippy", "--locked", "--manifest-path", "examples/Cargo.toml",
                        "--workspace", "--all-targets", "--", "-D", "warnings",
                    ),
                ),
                *(
                    GateStep(
                        name=f"cargo-examples-{pkg}-no-default",
                        cmd=(
                            "cargo", "test", "--locked", "--manifest-path", "examples/Cargo.toml",
                            "-p", pkg, "--no-default-features",
                        ),
                    )
                    for pkg in _CI_EXAMPLES_NO_DEFAULT_TESTS
                ),
                *(
                    GateStep(
                        name=name,
                        cmd=("cargo", "run", "--locked", "--manifest-path", "examples/Cargo.toml", *extra_args),
                    )
                    for name, extra_args in _CI_EXAMPLE_RUN_TARGETS
                ),
                GateStep(
                    name="cargo-run-level03-cli-json-smoke",
                    cmd=(
                        python_exe,
                        "-c",
                        "import json, subprocess; "
                        "p = subprocess.run("
                        "['cargo', 'run', '--locked', '--manifest-path', 'examples/Cargo.toml', "
                        "'-p', 'level-03-cli', '--', '--pattern', 'ERROR', '--json'], "
                        "input='INFO ok\\nERROR disk full\\nERROR timeout\\n', "
                        "text=True, capture_output=True, check=True); "
                        "data = json.loads(p.stdout); "
                        "assert data['matched'] == 2, f'unexpected report: {data}'",
                    ),
                ),
                GateStep(
                    name="cargo-examples-loom-test",
                    cmd=(
                        "cargo", "test", "--locked", "--release", "--manifest-path",
                        "examples/Cargo.toml", "-p", "level-04-loom",
                    ),
                    env=loom_env,
                ),
                GateStep(
                    name="cargo-examples-loom-clippy",
                    cmd=(
                        "cargo", "clippy", "--locked", "--manifest-path", "examples/Cargo.toml",
                        "-p", "level-04-loom", "--all-targets", "--", "-D", "warnings",
                    ),
                    env=loom_env,
                ),
                GateStep(
                    name="cargo-examples-level08-benches",
                    cmd=(
                        "cargo", "test", "--locked", "--manifest-path", "examples/Cargo.toml",
                        "-p", "level-08-performance", "--benches",
                    ),
                ),
                GateStep(
                    name="cargo-examples-nostd-check",
                    cmd=(
                        "cargo", "check", "--locked", "--manifest-path", "examples/Cargo.toml",
                        "-p", "stack-buf-primitives", "-p", "checksum-primitives",
                        "-p", "level-10-nostd",
                    ),
                ),
                GateStep(
                    name="cargo-examples-rl-test-utils-no-default",
                    cmd=(
                        "cargo", "check", "--locked", "--manifest-path", "examples/Cargo.toml",
                        "-p", "rl-test-utils", "--no-default-features",
                    ),
                ),
                GateStep(
                    name="cargo-exercises-nostd-mmio-check",
                    cmd=(
                        "cargo", "check", "--locked", "--manifest-path", "exercises/Cargo.toml",
                        "-p", "ex-10-nostd-mmio",
                    ),
                ),
                GateStep(
                    name="cargo-exercises-tooling-test",
                    cmd=(
                        "cargo", "test", "--locked", "--manifest-path", "exercises/Cargo.toml",
                        "-p", "ex-ast-core", "-p", "ex-guard-kit", "--all-features",
                    ),
                ),
                GateStep(
                    name="cargo-exercises-audit-test",
                    cmd=(
                        "cargo", "test", "--locked", "--manifest-path", "exercises/Cargo.toml",
                        "-p", "ex-guard-audit",
                    ),
                ),
                GateStep(
                    name="cargo-exercises-workspace-no-run",
                    cmd=(
                        "cargo", "test", "--locked", "--manifest-path", "exercises/Cargo.toml",
                        "--workspace", "--no-run",
                    ),
                ),
                GateStep(
                    name="cargo-exercises-workspace-all-features-no-run",
                    cmd=(
                        "cargo", "test", "--locked", "--manifest-path", "exercises/Cargo.toml",
                        "--workspace", "--all-features", "--no-run",
                    ),
                ),
                *(
                    step
                    for pkg in ("ex-ast-core", "ex-guard-kit", "ex-01-ownership", "ex-03-errors-and-macros")
                    for step in (
                        GateStep(
                            name=f"cargo-exercises-{pkg}-no-default-compile",
                            cmd=(
                                "cargo", "test", "--locked", "--manifest-path", "exercises/Cargo.toml",
                                "-p", pkg, "--no-default-features", "--no-run",
                            ),
                        ),
                        GateStep(
                            name=f"cargo-exercises-{pkg}-no-default-doctests",
                            cmd=(
                                "cargo", "test", "--locked", "--manifest-path", "exercises/Cargo.toml",
                                "-p", pkg, "--no-default-features", "--doc",
                            ),
                        ),
                        GateStep(
                            name=f"cargo-exercises-{pkg}-no-default-clippy",
                            cmd=(
                                "cargo", "clippy", "--locked", "--manifest-path", "exercises/Cargo.toml",
                                "-p", pkg, "--no-default-features", "--all-targets", "--", "-D", "warnings",
                            ),
                        ),
                    )
                ),
                GateStep(
                    name="cargo-exercises-ex-ast-core-default-clippy",
                    cmd=(
                        "cargo", "clippy", "--locked", "--manifest-path", "exercises/Cargo.toml",
                        "-p", "ex-ast-core", "--all-targets", "--", "-D", "warnings",
                    ),
                ),
                GateStep(
                    name="cargo-exercises-loom-compile",
                    cmd=(
                        "cargo", "test", "--locked", "--manifest-path", "exercises/Cargo.toml",
                        "-p", "ex-04-atomics", "--no-run",
                    ),
                    env=loom_env,
                ),
                GateStep(
                    name="cargo-exercises-loom-clippy",
                    cmd=(
                        "cargo", "clippy", "--locked", "--manifest-path", "exercises/Cargo.toml",
                        "-p", "ex-04-atomics", "--all-targets", "--", "-D", "warnings",
                    ),
                    env=loom_env,
                ),
                GateStep(
                    name="cargo-exercises-doctests-default",
                    cmd=(
                        "cargo", "test", "--locked", "--manifest-path", "exercises/Cargo.toml",
                        "--workspace", "--doc",
                    ),
                ),
                GateStep(
                    name="cargo-exercises-clippy-all-features",
                    cmd=(
                        "cargo", "clippy", "--locked", "--manifest-path", "exercises/Cargo.toml",
                        "--workspace", "--all-targets", "--all-features", "--", "-D", "warnings",
                    ),
                ),
            ]
        )

    return steps


def run_gate(
    steps: Sequence[GateStep],
    *,
    repo_root: pathlib.Path = REPO_ROOT,
    keep_going: bool = False,
) -> tuple[list[StepResult], float]:
    """Execute each `GateStep` sequentially with PYTHONDONTWRITEBYTECODE=1."""
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    results: list[StepResult] = []
    wall_start = time.monotonic()

    for idx, step in enumerate(steps, start=1):
        env_prefix = " ".join(f"{k}={shlex.quote(v)}" for k, v in step.env)
        cmd_str = f"{env_prefix} {shlex.join(step.cmd)}" if env_prefix else shlex.join(step.cmd)
        print(f"\n[{idx}/{len(steps)}] ==> {step.name}: {cmd_str}", flush=True)
        step_env = {**env, **dict(step.env)} if step.env else env
        started = time.monotonic()
        proc = subprocess.run(step.cmd, cwd=str(repo_root), env=step_env, check=False)
        elapsed = time.monotonic() - started
        results.append(StepResult(step.name, proc.returncode, elapsed))
        status = "OK" if proc.returncode == 0 else f"FAIL (rc={proc.returncode})"
        print(f"[{idx}/{len(steps)}] <== {step.name}: {status} in {elapsed:.2f}s", flush=True)
        if proc.returncode != 0 and not keep_going:
            break

    return results, time.monotonic() - wall_start


def format_gate_summary(results: Sequence[StepResult], wall_secs: float) -> str:
    """Format a concise per-step summary table."""
    lines = ["", "=== Local Pre-PR Gate Summary ==="]
    for res in results:
        tag = "OK  " if res.returncode == 0 else "FAIL"
        lines.append(f"  [{tag}] {res.duration_secs:7.2f}s  {res.name}")
    ok_count = sum(1 for r in results if r.returncode == 0)
    lines.append(f"  total: {ok_count}/{len(results)} step(s) OK | wall={wall_secs:.2f}s")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Unified local pre-PR verification gate for mustafa-phd/rl."
    )
    parser.add_argument(
        "--fast-only",
        action="store_true",
        help="Run only fast verifier tests and lint-only verify_course.py.",
    )
    parser.add_argument(
        "--skip-slow",
        action="store_true",
        help="Skip the slow verifier test tier.",
    )
    parser.add_argument(
        "--skip-course",
        action="store_true",
        help="Skip verify_course.py.",
    )
    parser.add_argument(
        "--cargo",
        action="store_true",
        help="Include examples/ and exercises/ Cargo test, doctest, clippy, and exercise Clippy matrix checks.",
    )
    parser.add_argument(
        "--full-ci",
        action="store_true",
        help="Run full verify-lessons.yml local parity (starter-fail, drill-stub, exercise Clippy matrix, Cargo checks).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=None,
        help="Forward --workers N to scripts/run_verifier_tests.py.",
    )
    parser.add_argument(
        "--keep-going",
        action="store_true",
        help="Continue running remaining steps after a failure.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned gate commands and exit 0 without executing them.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Pass verbose flags to child verification commands.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.workers is not None and args.workers < 1:
        print(f"error: --workers must be >= 1, got {args.workers}", file=sys.stderr)
        return 2

    steps = build_gate_steps(
        python_exe=sys.executable,
        fast_only=args.fast_only,
        skip_slow=args.skip_slow,
        skip_course=args.skip_course,
        include_cargo=args.cargo,
        full_ci=args.full_ci,
        workers=args.workers,
        verbose=args.verbose,
    )
    if not steps:
        print("error: no gate steps selected", file=sys.stderr)
        return 2

    if args.dry_run:
        for idx, step in enumerate(steps, start=1):
            env_prefix = " ".join(f"{k}={shlex.quote(v)}" for k, v in step.env)
            cmd_str = f"{env_prefix} {shlex.join(step.cmd)}" if env_prefix else shlex.join(step.cmd)
            print(f"[{idx}/{len(steps)}] {step.name}: {cmd_str}")
        return 0

    results, wall_secs = run_gate(steps, repo_root=REPO_ROOT, keep_going=args.keep_going)
    print(format_gate_summary(results, wall_secs))
    return 0 if all(r.returncode == 0 for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
