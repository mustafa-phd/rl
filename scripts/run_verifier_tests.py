#!/usr/bin/env python3
"""Parallel tiered test runner for `scripts/tests/`.

Declaratively partitions `scripts/tests/test_*.py` into two tiers without
modifying individual test modules:
  - `fast` (default): pure unit and guardrail tests that finish in < 15s in parallel.
  - `slow`: Cargo-backed, `rustc`-backed, and full-repo scan integration tests.
  - `all`: both tiers executed in parallel with per-tier summaries.

Usage:
  python3 scripts/run_verifier_tests.py                 # runs --tier fast
  python3 scripts/run_verifier_tests.py --tier fast
  python3 scripts/run_verifier_tests.py --tier slow
  python3 scripts/run_verifier_tests.py --tier all
  python3 scripts/run_verifier_tests.py --list
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import contextlib
import dataclasses
import io
import os
import pathlib
import re
import signal
import subprocess
import sys
import time
import unittest
from collections.abc import Mapping, Sequence

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
DEFAULT_TESTS_DIR = SCRIPTS_DIR / "tests"
VERIFIER_TESTS_DIR = SCRIPTS_DIR / "verifier" / "tests"

DEFAULT_FAST_TIMEOUT_SECS = 30.0
DEFAULT_SLOW_TIMEOUT_SECS = 300.0

# Declarative classification of slow Cargo-backed and rustc-backed test modules.
# Every other `test_*.py` module is automatically assigned to the `fast` tier.
SLOW_TEST_MODULES: dict[str, str] = {
    "test_cargo_checks_05.py": "cargo workspace verification (>15s)",
    "test_cargo_checks_09.py": "cargo external-crate compilation (>120s cold)",
    "test_cargo_checks_10.py": "cargo workspace/external verification",
    "test_ex06_reference_solution.py": "cargo test/doc verification for Level 6 reference solutions",
    "test_exercise_checks_01.py": "rustc/cargo drill and compile-fail doctest verification (48 subprocesses)",
    "test_exercise_checks_07.py": "exercise cargo/rustc verification (~40-60s)",
    "test_exercise_checks_13.py": "full-repo exercise SLOC/encapsulation scan (~30s)",
    "test_level10_wave9d_guardrails.py": "cargo Aya host compilation (~220s cold)",
    "test_real_repo_smoke.py": "consolidated full-repo snapshot smoke suite (~29s)",
    "test_security_checks_14.py": "full-repo stack-buf/zeroization audit (~26-30s)",
    "test_verifier_performance.py": "cargo build --release ex-guard-audit + nm symbol verification",
    "test_wave11_lex_cache_spans.py": "multi-snapshot full-repo lex batch parity (~21-30s)",
}

_RAN_TESTS_RE = re.compile(r"^Ran\s+(\d+)\s+tests?\s+in\s+", re.MULTILINE)


@dataclasses.dataclass(frozen=True)
class ModuleResult:
    """Execution outcome for a single unittest module."""

    module: str
    tier: str
    status: str  # "OK", "FAIL", or "TIMEOUT"
    returncode: int
    duration_secs: float
    tests_run: int
    output: str


def discover_test_modules(tests_dir: pathlib.Path) -> list[str]:
    """Return sorted `test_*.py` module identifiers inside `tests_dir` (and `scripts/verifier/tests/` when using default dir)."""
    if not tests_dir.is_dir():
        raise FileNotFoundError(f"Tests directory does not exist: {tests_dir}")
    modules = [p.name for p in tests_dir.glob("test_*.py") if p.is_file()]
    if tests_dir.resolve() == DEFAULT_TESTS_DIR.resolve() and VERIFIER_TESTS_DIR.is_dir():
        for p in VERIFIER_TESTS_DIR.glob("test_*.py"):
            if p.is_file():
                modules.append(p.relative_to(SCRIPTS_DIR).as_posix())
    return sorted(modules)


def _resolve_module_path(tests_dir: pathlib.Path, module_name: str) -> pathlib.Path:
    direct = (tests_dir / module_name).resolve()
    if direct.is_file():
        return direct
    if "/" in module_name:
        under_scripts = (SCRIPTS_DIR / module_name).resolve()
        if under_scripts.is_file():
            return under_scripts
    return direct


def _detect_prebuilt_ex_guard_audit_bin() -> pathlib.Path | None:
    """Return a fresh prebuilt `ex-guard-audit` binary path if present, without compiling."""
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    try:
        from verifier.rust_audit.rust_comment_span import find_prebuilt_ex_guard_audit_bin

        return find_prebuilt_ex_guard_audit_bin(REPO_ROOT)
    except Exception:
        return None


def _prebuild_ex_guard_audit_bin() -> None:
    """Pre-build `ex-guard-audit` once and export `RL_EX_GUARD_AUDIT_BIN` for worker processes."""
    if os.environ.get("RL_EX_GUARD_AUDIT_BIN"):
        return
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    try:
        from verifier.rust_audit import resolve_ex_guard_audit_bin

        bin_path = resolve_ex_guard_audit_bin(REPO_ROOT)
        os.environ["RL_EX_GUARD_AUDIT_BIN"] = str(bin_path)
    except Exception:
        # Leave unset if running outside a Rust-equipped checkout; individual tests handle resolution.
        pass


def validate_slow_modules(
    discovered: Sequence[str],
    slow_modules: Mapping[str, str],
) -> list[str]:
    """Return sorted list of declared slow modules missing from `discovered`."""
    discovered_set = set(discovered)
    return sorted(mod for mod in slow_modules if mod not in discovered_set)


_LIVE_REPO_ROOT_NAMES = frozenset({"REPO_ROOT", "_REPO_ROOT", "repo_root", "real_root", "ROOT"})

_REPO_SCAN_HELPER_EXACT = frozenset(
    {
        "check_sloc_ceilings_zero_slack",
        "discover_non_appendix_lessons",
        "discover_companion_crate_mappings",
    }
)


def _is_repo_scan_helper(func_name: str) -> bool:
    return (
        func_name.startswith("verify_")
        or func_name.startswith("scan_repo")
        or func_name.startswith("collect_repo")
        or func_name in _REPO_SCAN_HELPER_EXACT
    )


def _live_root_expr_label(expr: ast.AST, temp_roots: set[str]) -> str | None:
    if isinstance(expr, ast.Name) and expr.id in _LIVE_REPO_ROOT_NAMES and expr.id not in temp_roots:
        return expr.id
    if (
        isinstance(expr, ast.Attribute)
        and isinstance(expr.value, ast.Name)
        and expr.value.id == "self"
        and expr.attr in _LIVE_REPO_ROOT_NAMES
        and f"self.{expr.attr}" not in temp_roots
    ):
        return f"self.{expr.attr}"
    return None


def find_unguarded_live_repo_scans(
    tests_dir: pathlib.Path,
    fast_modules: Sequence[str],
) -> list[str]:
    """Reject unguarded live `REPO_ROOT` disk walks, snapshot builds, or `verify_*` calls in fast-tier tests."""
    violations: list[str] = []
    for mod in fast_modules:
        mod_path = _resolve_module_path(tests_dir, mod)
        if not mod_path.is_file():
            continue
        source = mod_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(mod_path))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.FunctionDef) and node.name.startswith("test_")):
                continue
            # Identify local temp-dir variable names (e.g., `repo_root = Path(tmp)`).
            temp_roots: set[str] = {"tmp", "td", "tmpdir", "tmp_dir", "tmp_path", "tempdir"}
            for sub in ast.walk(node):
                if isinstance(sub, ast.With):
                    for item in sub.items:
                        if isinstance(item.optional_vars, ast.Name):
                            temp_roots.add(item.optional_vars.id)
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assign):
                    rhs_names = {n.id for n in ast.walk(sub.value) if isinstance(n, ast.Name)}
                    if rhs_names & temp_roots:
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name):
                                temp_roots.add(tgt.id)
            for sub in ast.walk(node):
                if not isinstance(sub, ast.Call):
                    continue
                if isinstance(sub.func, ast.Attribute):
                    if (
                        sub.func.attr in ("glob", "rglob")
                        and isinstance(sub.func.value, ast.Name)
                        and sub.func.value.id in _LIVE_REPO_ROOT_NAMES
                        and sub.func.value.id not in temp_roots
                    ):
                        violations.append(
                            f"{mod}:{sub.lineno} ({node.name}): unguarded live "
                            f"`{sub.func.value.id}.{sub.func.attr}(...)` scan in fast-tier test; "
                            "move to `scripts/tests/test_real_repo_smoke.py`"
                        )
                        continue
                    if (
                        sub.func.attr == "build"
                        and isinstance(sub.func.value, ast.Name)
                        and sub.func.value.id == "RepoSnapshot"
                        and sub.args
                        and isinstance(sub.args[0], ast.Name)
                        and sub.args[0].id in _LIVE_REPO_ROOT_NAMES
                        and sub.args[0].id not in temp_roots
                    ):
                        violations.append(
                            f"{mod}:{sub.lineno} ({node.name}): unguarded live "
                            f"`RepoSnapshot.build({sub.args[0].id})` in fast-tier test; "
                            "move to `scripts/tests/test_real_repo_smoke.py`"
                        )
                        continue
                    func_name = sub.func.attr
                elif isinstance(sub.func, ast.Name):
                    func_name = sub.func.id
                else:
                    continue

                if not _is_repo_scan_helper(func_name):
                    continue
                live_arg_label: str | None = None
                for arg in sub.args:
                    live_arg_label = _live_root_expr_label(arg, temp_roots)
                    if live_arg_label is not None:
                        break
                if live_arg_label is None:
                    for kw in sub.keywords:
                        live_arg_label = _live_root_expr_label(kw.value, temp_roots)
                        if live_arg_label is not None:
                            break
                if live_arg_label is not None:
                    violations.append(
                        f"{mod}:{sub.lineno} ({node.name}): unguarded live "
                        f"`{func_name}(..., {live_arg_label}, ...)` call in fast-tier test; "
                        "move live-repo assertions to `scripts/tests/test_real_repo_smoke.py`"
                    )
    return violations


def partition_modules(
    discovered: Sequence[str],
    slow_modules: Mapping[str, str],
) -> tuple[list[str], list[str]]:
    """Partition `discovered` modules into `(fast_modules, slow_modules_list)`.

    Raises `ValueError` if any module in `slow_modules` is not in `discovered`.
    """
    unknown = validate_slow_modules(discovered, slow_modules)
    if unknown:
        raise ValueError(
            "Unknown module(s) listed in SLOW_TEST_MODULES: " + ", ".join(unknown)
        )
    slow_set = set(slow_modules)
    fast = [m for m in discovered if m not in slow_set]
    slow = [m for m in discovered if m in slow_set]
    return fast, slow


def _parse_tests_run(output: str) -> int:
    match = _RAN_TESTS_RE.search(output)
    return int(match.group(1)) if match else 0


def _resolve_command_and_cwd(
    tests_dir: pathlib.Path,
    module_name: str,
    verbose: bool,
) -> tuple[list[str], pathlib.Path]:
    module_path = _resolve_module_path(tests_dir, module_name)
    try:
        rel_to_repo = module_path.relative_to(REPO_ROOT)
        cwd = REPO_ROOT
        target = str(rel_to_repo)
    except ValueError:
        cwd = tests_dir.resolve()
        target = module_name
    cmd = [sys.executable, "-m", "unittest"]
    if verbose:
        cmd.append("-v")
    cmd.append(target)
    return cmd, cwd


def run_module(
    tests_dir: pathlib.Path,
    module_name: str,
    tier: str,
    timeout_secs: float,
    verbose: bool = False,
) -> ModuleResult:
    """Execute a single unittest module in a subprocess with timeout enforcement."""
    cmd, cwd = _resolve_command_and_cwd(tests_dir, module_name, verbose)
    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout_secs,
            check=False,
        )
        duration = time.monotonic() - started
        combined = proc.stdout + ("\n" if proc.stdout and proc.stderr else "") + proc.stderr
        tests_run = _parse_tests_run(combined)
        status = "OK" if proc.returncode == 0 else "FAIL"
        return ModuleResult(
            module=module_name,
            tier=tier,
            status=status,
            returncode=proc.returncode,
            duration_secs=duration,
            tests_run=tests_run,
            output=combined,
        )
    except subprocess.TimeoutExpired as exc:
        duration = time.monotonic() - started
        out_parts: list[str] = []
        if exc.stdout:
            out_parts.append(
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else exc.stdout
            )
        if exc.stderr:
            out_parts.append(
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else exc.stderr
            )
        out_parts.append(f"Timed out after {timeout_secs:.1f}s")
        return ModuleResult(
            module=module_name,
            tier=tier,
            status="TIMEOUT",
            returncode=124,
            duration_secs=duration,
            tests_run=0,
            output="\n".join(part for part in out_parts if part),
        )


class _ModuleTimeoutError(BaseException):
    """Raised via SIGALRM when an in-process fast-tier module exceeds timeout."""


def _run_fast_module_inprocess(
    tests_dir_str: str,
    module_name: str,
    timeout_secs: float,
    verbose: bool,
) -> ModuleResult:
    """Run a single fast-tier unittest module in-process inside a worker process."""
    tests_dir = pathlib.Path(tests_dir_str).resolve()
    scripts_dir = REPO_ROOT / "scripts"
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    if str(tests_dir) not in sys.path:
        sys.path.insert(0, str(tests_dir))

    started = time.monotonic()
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    use_alarm = hasattr(signal, "SIGALRM") and hasattr(signal, "setitimer")
    prev_handler = None

    def _on_alarm(_signum: int, _frame: object) -> None:
        raise _ModuleTimeoutError(f"Timed out after {timeout_secs:.1f}s")

    try:
        if use_alarm:
            prev_handler = signal.signal(signal.SIGALRM, _on_alarm)
            signal.setitimer(signal.ITIMER_REAL, timeout_secs)

        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            loader = unittest.TestLoader()
            module_path = _resolve_module_path(tests_dir, module_name)
            try:
                module_path.relative_to(scripts_dir)
                top_level_dir: str | None = str(scripts_dir)
            except ValueError:
                top_level_dir = str(tests_dir)
            suite = loader.discover(
                start_dir=str(module_path.parent),
                pattern=module_path.name,
                top_level_dir=top_level_dir,
            )
            runner = unittest.TextTestRunner(
                stream=err_buf,
                verbosity=2 if verbose else 1,
            )
            result = runner.run(suite)

        duration = time.monotonic() - started
        stdout_text = out_buf.getvalue()
        stderr_text = err_buf.getvalue()
        combined = stdout_text + ("\n" if stdout_text and stderr_text else "") + stderr_text
        ok = result.wasSuccessful() and result.testsRun > 0
        return ModuleResult(
            module=module_name,
            tier="fast",
            status="OK" if ok else "FAIL",
            returncode=0 if ok else 1,
            duration_secs=duration,
            tests_run=result.testsRun,
            output=combined,
        )
    except _ModuleTimeoutError as exc:
        duration = time.monotonic() - started
        parts = [out_buf.getvalue(), err_buf.getvalue(), str(exc)]
        return ModuleResult(
            module=module_name,
            tier="fast",
            status="TIMEOUT",
            returncode=124,
            duration_secs=duration,
            tests_run=0,
            output="\n".join(p for p in parts if p),
        )
    finally:
        if use_alarm:
            signal.setitimer(signal.ITIMER_REAL, 0.0)
            if prev_handler is not None:
                signal.signal(signal.SIGALRM, prev_handler)


def _is_daemon_process() -> bool:
    import multiprocessing

    return bool(multiprocessing.current_process().daemon)


def run_tier_plan(
    tests_dir: pathlib.Path,
    plan: Sequence[tuple[str, str]],
    workers: int,
    fast_timeout: float,
    slow_timeout: float,
    verbose: bool = False,
) -> tuple[list[ModuleResult], float]:
    """Execute `(module_name, tier)` pairs in parallel and return `(results, wall_secs)`."""
    wall_start = time.monotonic()
    if not plan:
        return [], 0.0

    fast_mods = sorted(mod for mod, tier in plan if tier == "fast")
    slow_mods = sorted(mod for mod, tier in plan if tier == "slow")
    results: list[ModuleResult] = []

    if fast_mods:
        if workers > 1 and len(fast_mods) > 1 and not _is_daemon_process():
            with concurrent.futures.ProcessPoolExecutor(
                max_workers=min(workers, len(fast_mods))
            ) as pool:
                futures = [
                    pool.submit(
                        _run_fast_module_inprocess,
                        str(tests_dir),
                        mod,
                        fast_timeout,
                        verbose,
                    )
                    for mod in fast_mods
                ]
                for fut in concurrent.futures.as_completed(futures):
                    results.append(fut.result())
        else:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(workers, len(fast_mods))
            ) as pool:
                futures = [
                    pool.submit(
                        run_module, tests_dir, mod, "fast", fast_timeout, verbose
                    )
                    for mod in fast_mods
                ]
                for fut in concurrent.futures.as_completed(futures):
                    results.append(fut.result())

    if slow_mods:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(workers, len(slow_mods))
        ) as pool:
            futures = [
                pool.submit(
                    run_module, tests_dir, mod, "slow", slow_timeout, verbose
                )
                for mod in slow_mods
            ]
            for fut in concurrent.futures.as_completed(futures):
                results.append(fut.result())

    wall_secs = time.monotonic() - wall_start
    results.sort(key=lambda r: (0 if r.tier == "fast" else 1, -r.duration_secs, r.module))
    return results, wall_secs


def format_summary(
    results: Sequence[ModuleResult],
    wall_secs: float,
    tiers_selected: Sequence[str],
    verbose: bool = False,
) -> str:
    """Format per-module timings, per-tier summary table, and failure details."""
    lines: list[str] = []
    for res in results:
        lines.append(
            f"  [{res.tier:4s}] {res.status:7s} {res.duration_secs:6.2f}s  "
            f"({res.tests_run:3d} tests)  {res.module}"
        )
        if verbose and res.status == "OK" and res.output.strip():
            lines.append(res.output.rstrip())

    lines.append("")
    lines.append("=== Tier Summary ===")
    for tier in tiers_selected:
        tier_res = [r for r in results if r.tier == tier]
        ok_cnt = sum(1 for r in tier_res if r.status == "OK")
        fail_cnt = sum(1 for r in tier_res if r.status == "FAIL")
        to_cnt = sum(1 for r in tier_res if r.status == "TIMEOUT")
        tests_cnt = sum(r.tests_run for r in tier_res)
        cum_secs = sum(r.duration_secs for r in tier_res)
        max_secs = max((r.duration_secs for r in tier_res), default=0.0)
        lines.append(
            f"  {tier:5s}: {ok_cnt}/{len(tier_res)} modules OK | "
            f"{fail_cnt} FAIL | {to_cnt} TIMEOUT | "
            f"{tests_cnt} tests | cpu={cum_secs:.2f}s | slowest={max_secs:.2f}s"
        )

    total_ok = sum(1 for r in results if r.status == "OK")
    total_fail = sum(1 for r in results if r.status == "FAIL")
    total_to = sum(1 for r in results if r.status == "TIMEOUT")
    total_tests = sum(r.tests_run for r in results)
    lines.append(
        f"  total: {total_ok}/{len(results)} modules OK | "
        f"{total_fail} FAIL | {total_to} TIMEOUT | "
        f"{total_tests} tests | wall={wall_secs:.2f}s"
    )

    failures = [r for r in results if r.status != "OK"]
    if failures:
        lines.append("")
        lines.append("=== Failures & Timeouts ===")
        for res in failures:
            lines.append(
                f"--- [{res.tier}] {res.module} ({res.status}, rc={res.returncode}, "
                f"{res.duration_secs:.2f}s) ---"
            )
            lines.append(res.output.rstrip() if res.output.strip() else "(no output)")

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    default_workers = max(1, min(8, os.cpu_count() or 4))
    parser = argparse.ArgumentParser(
        description="Parallel tiered unittest runner for scripts/tests/."
    )
    parser.add_argument(
        "--tier",
        choices=("fast", "slow", "all"),
        default="fast",
        help="Test tier to execute (default: fast).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=default_workers,
        help=f"Parallel worker count (default: {default_workers}).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help=(
            "Per-module timeout in seconds (overrides default "
            f"{DEFAULT_FAST_TIMEOUT_SECS:.0f}s fast / {DEFAULT_SLOW_TIMEOUT_SECS:.0f}s slow)."
        ),
    )
    parser.add_argument(
        "--tests-dir",
        type=pathlib.Path,
        default=DEFAULT_TESTS_DIR,
        help="Directory containing test_*.py modules (default: scripts/tests).",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List tier classification and exit without running tests.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Pass -v to unittest and print output for passing modules.",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    slow_modules: Mapping[str, str] | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.workers < 1:
        print(f"error: --workers must be >= 1, got {args.workers}", file=sys.stderr)
        return 2
    if args.timeout is not None and args.timeout <= 0:
        print(f"error: --timeout must be > 0, got {args.timeout}", file=sys.stderr)
        return 2

    active_slow = SLOW_TEST_MODULES if slow_modules is None else slow_modules
    try:
        discovered = discover_test_modules(args.tests_dir)
        fast_mods, slow_mods = partition_modules(discovered, active_slow)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not discovered:
        print(f"error: no test_*.py modules found in {args.tests_dir}", file=sys.stderr)
        return 2

    if args.list:
        print(f"Fast tier ({len(fast_mods)} modules):")
        for mod in fast_mods:
            print(f"  fast  {mod}")
        print(f"\nSlow tier ({len(slow_mods)} modules):")
        for mod in slow_mods:
            reason = active_slow.get(mod, "")
            print(f"  slow  {mod}  # {reason}")
        return 0

    plan: list[tuple[str, str]] = []
    tiers_selected: list[str] = []
    if args.tier in ("fast", "all"):
        tiers_selected.append("fast")
        plan.extend((mod, "fast") for mod in fast_mods)
    if args.tier in ("slow", "all"):
        tiers_selected.append("slow")
        plan.extend((mod, "slow") for mod in slow_mods)

    if "fast" in tiers_selected and fast_mods:
        live_scan_violations = find_unguarded_live_repo_scans(args.tests_dir, fast_mods)
        if live_scan_violations:
            print(
                "error: unguarded live-repository scan(s) detected in fast-tier test module(s):",
                file=sys.stderr,
            )
            for violation in live_scan_violations:
                print(f"  - {violation}", file=sys.stderr)
            return 1

    fast_timeout = args.timeout if args.timeout is not None else DEFAULT_FAST_TIMEOUT_SECS
    slow_timeout = args.timeout if args.timeout is not None else DEFAULT_SLOW_TIMEOUT_SECS

    is_default_dir = args.tests_dir.resolve() == DEFAULT_TESTS_DIR.resolve()
    needs_slow_prebuild = (
        is_default_dir
        and args.tier in ("slow", "all")
        and any(tier == "slow" for _, tier in plan)
    )
    prev_no_build = os.environ.get("RL_EX_GUARD_AUDIT_NO_BUILD")
    prev_bin_env = os.environ.get("RL_EX_GUARD_AUDIT_BIN")
    try:
        if needs_slow_prebuild:
            os.environ.pop("RL_EX_GUARD_AUDIT_NO_BUILD", None)
            _prebuild_ex_guard_audit_bin()
        elif is_default_dir and args.tier == "fast":
            prebuilt = _detect_prebuilt_ex_guard_audit_bin()
            if prebuilt is not None:
                os.environ["RL_EX_GUARD_AUDIT_BIN"] = str(prebuilt)
                os.environ.pop("RL_EX_GUARD_AUDIT_NO_BUILD", None)
            else:
                os.environ["RL_EX_GUARD_AUDIT_NO_BUILD"] = "1"

        print(
            f"Running {len(plan)} module(s) for tier={args.tier} "
            f"with {args.workers} worker(s)...",
            flush=True,
        )
        results, wall_secs = run_tier_plan(
            tests_dir=args.tests_dir,
            plan=plan,
            workers=args.workers,
            fast_timeout=fast_timeout,
            slow_timeout=slow_timeout,
            verbose=args.verbose,
        )
    finally:
        if prev_no_build is None:
            os.environ.pop("RL_EX_GUARD_AUDIT_NO_BUILD", None)
        else:
            os.environ["RL_EX_GUARD_AUDIT_NO_BUILD"] = prev_no_build
        if prev_bin_env is None:
            os.environ.pop("RL_EX_GUARD_AUDIT_BIN", None)
        else:
            os.environ["RL_EX_GUARD_AUDIT_BIN"] = prev_bin_env

    print(format_summary(results, wall_secs, tiers_selected, verbose=args.verbose))

    has_failure = any(r.status != "OK" for r in results)
    return 1 if has_failure else 0


if __name__ == "__main__":
    raise SystemExit(main())
