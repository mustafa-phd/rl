"""Unit tests for non-contiguous Level 20 discovery and verifier checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cli import _matches_only_levels  # noqa: E402
from verifier.core import (  # noqa: E402
    ALL_COURSE_LEVELS,
    DEFAULT_SOURCE_URL_LEVELS,
    REBUILT_APPLIED_LEVELS,
    Stats,
)
from verifier.exercise_checks import verify_starter_tests_fail  # noqa: E402
from verifier.markdown_checks import (  # noqa: E402
    parse_source_url_levels,
    verify_lesson_nav_chain,
    verify_opening_fn_main_guard,
    verify_short_fn_main_wrappers,
)
from verifier.snapshot import is_course_lesson_path, is_course_track_dir  # noqa: E402


class TestLevel20VerifierSupport(unittest.TestCase):
    def test_level20_registered_in_core_level_constants_and_path_helpers(self) -> None:
        self.assertIn("level-20", DEFAULT_SOURCE_URL_LEVELS)
        self.assertIn("level-20-network-edge-and-protocols", REBUILT_APPLIED_LEVELS)
        self.assertIn("level-20-network-edge-and-protocols", ALL_COURSE_LEVELS)
        self.assertEqual(parse_source_url_levels("20"), {"level-20"})
        self.assertTrue(is_course_track_dir("level-20-network-edge-and-protocols"))
        self.assertTrue(
            is_course_lesson_path(
                pathlib.PurePosixPath(
                    "level-20-network-edge-and-protocols/01-ip-link-and-addressing.md"
                )
            )
        )
        repo = pathlib.Path("/tmp/fake-repo")
        l20 = repo / "level-20-network-edge-and-protocols" / "01-ip-link-and-addressing.md"
        l12 = repo / "level-12-formal-verification-and-capstone" / "01-demo.md"
        self.assertTrue(_matches_only_levels(l20, repo, {"level-20"}))
        self.assertFalse(_matches_only_levels(l12, repo, {"level-20"}))

    def test_opening_fn_main_and_short_fn_main_enforced_on_level20(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                root
                / "level-20-network-edge-and-protocols"
                / "01-ip-link-and-addressing.md"
            )
            lesson.parent.mkdir(parents=True, exist_ok=True)
            good_md = (
                "# 20.1 الشبكات\n\n"
                "مقدمة تعليمية.\n\n"
                "```rust\n"
                "fn is_cgnat(ip: [u8; 4]) -> bool {\n"
                "    ip[0] == 100 && (ip[1] & 0xC0) == 64\n"
                "}\n"
                "fn main() {\n"
                "    println!(\"{}\", is_cgnat([100, 64, 0, 1]));\n"
                "    // true\n"
                "}\n"
                "```\n\n"
                "## قسم ثانٍ\n\n"
                "```rust\n"
                "let mask: u32 = !0u32 << 8;\n"
                "println!(\"{mask:08x}\");\n"
                "// ffffff00\n"
                "```\n"
            )
            lesson.write_text(good_md, encoding="utf-8")

            opening_errs: list[str] = []
            short_errs: list[str] = []
            verify_opening_fn_main_guard(lesson, good_md, root, opening_errs)
            verify_short_fn_main_wrappers(lesson, good_md, root, short_errs)
            self.assertEqual(opening_errs, [])
            self.assertEqual(short_errs, [])

    def test_nav_chain_partitions_non_contiguous_level20_independently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l12 = root / "level-12-formal-verification-and-capstone"
            l20 = root / "level-20-network-edge-and-protocols"
            l12.mkdir()
            l20.mkdir()
            (root / "README.md").write_text("# Root\n", encoding="utf-8")

            f12_1 = l12 / "01-a.md"
            f12_2 = l12 / "05-capstone-principal-systems-architecture.md"
            f20_1 = l20 / "01-ip-link-and-addressing.md"
            f20_2 = l20 / "02-routing-dns-and-edge.md"

            f12_1.write_text(
                "**التالي:** [12.5](./05-capstone-principal-systems-architecture.md)\n",
                encoding="utf-8",
            )
            f12_2.write_text(
                "**السابق:** [12.1](./01-a.md) | **التالي:** [20.1](../level-20-network-edge-and-protocols/01-ip-link-and-addressing.md)\n",
                encoding="utf-8",
            )
            f20_1.write_text(
                "**السابق:** [12.5](../level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md) | **التالي:** [20.2](./02-routing-dns-and-edge.md)\n",
                encoding="utf-8",
            )
            f20_2.write_text(
                "**السابق:** [20.1](./01-ip-link-and-addressing.md) | **التالي:** [الرئيسية](../README.md)\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_lesson_nav_chain(root, errors, lesson_files=[f12_1, f12_2, f20_1, f20_2])
            self.assertEqual(errors, [])

    def test_starter_tests_fail_scopes_to_ex20_when_only_levels_set(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            ex_dir.mkdir()
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-01-ownership", "ex-20-network-edge"]\n',
                encoding="utf-8",
            )
            captured_cmds: list[list[str]] = []

            def fake_run(cmd, **kwargs):
                captured_cmds.append(list(cmd))
                return mock.Mock(
                    returncode=101,
                    stdout="test result: FAILED. 0 passed; 4 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats = Stats()
            errors: list[str] = []
            with mock.patch("subprocess.run", side_effect=fake_run):
                verify_starter_tests_fail(root, stats, errors, only_levels={"level-20"})

            self.assertEqual(errors, [])
            self.assertEqual(stats.starter_tests_failed, 4)
            self.assertEqual(len(captured_cmds), 1)
            self.assertIn("-p", captured_cmds[0])
            self.assertIn("ex-20-network-edge", captured_cmds[0])
            self.assertNotIn("ex-01-ownership", captured_cmds[0])
            self.assertNotIn("--workspace", captured_cmds[0])
            self.assertEqual(
                captured_cmds[0][-3:],
                ["--", "--skip", "drill_harness_self_checks"],
            )

    def test_drill_stub_rejection_uses_deterministic_staging_and_test_drills_flag(self) -> None:
        from verifier.exercise_checks.cross_level_drill import (
            verify_drill_stub_rejection_for_crates,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate = ex_dir / "ex-20-network-edge"
            (crate / "drills").mkdir(parents=True)
            (crate / "tests").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-20-network-edge"]\n', encoding="utf-8"
            )
            (crate / "Cargo.toml").write_text(
                '[package]\nname = "ex-20-network-edge"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate / "tests" / "drills.rs").write_text(
                "#[test] fn drills_compile_and_pass() {}\n", encoding="utf-8"
            )
            (crate / "drills" / "01_demo.rs").write_text(
                "pub fn ok() -> u32 { 1 }\n", encoding="utf-8"
            )

            captured_cmds: list[list[str]] = []

            def fake_run(cmd, **kwargs):
                captured_cmds.append(list(cmd))
                if "--no-run" in cmd:
                    return mock.Mock(returncode=0, stdout="", stderr="")
                return mock.Mock(
                    returncode=101,
                    stdout="FAIL [01_demo.rs]: stub rejected\n",
                    stderr="",
                )

            errors: list[str] = []
            with mock.patch("subprocess.run", side_effect=fake_run):
                verify_drill_stub_rejection_for_crates(
                    root, errors, selected_crate_names={"ex-20-network-edge"}
                )

            self.assertEqual(errors, [])
            self.assertEqual(len(captured_cmds), 2)
            expected_manifest = str(
                root / "exercises" / "target" / "drill-stub-staging" / "exercises" / "Cargo.toml"
            )
            for cmd in captured_cmds:
                self.assertIn(expected_manifest, cmd)
                test_idx = cmd.index("--test")
                self.assertEqual(cmd[test_idx + 1], "drills")

    def test_scoped_registered_guards_parallel_pool_preserves_deterministic_order(self) -> None:
        from verifier.cli import scoped_level_phase
        from verifier.cli.guard_registry import RepoGuardSpec

        fake_specs = (
            RepoGuardSpec("g0", lambda _r, errs: errs.append("exercises/ex-20-network-edge/src/a.rs:1: err0")),
            RepoGuardSpec("g1", lambda _r, errs: errs.append("exercises/ex-20-network-edge/src/b.rs:1: err1")),
            RepoGuardSpec("g2", lambda _r, errs: errs.append("exercises/ex-20-network-edge/src/c.rs:1: err2")),
        )

        class ReverseFakePool:
            def imap_unordered(self, fn, iterable, chunksize=1):
                # Return results in reverse index order to prove deterministic reassembly.
                items = [fn(i) for i in iterable]
                return reversed(items)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seq_errors: list[str] = []
            par_errors: list[str] = []
            with (
                mock.patch.object(
                    scoped_level_phase,
                    "verify_no_option_unwrap_or_default_in_typestate_builders",
                ),
                mock.patch.object(scoped_level_phase, "_FORK_SCOPED_GUARD_SPECS", fake_specs),
                mock.patch.object(scoped_level_phase, "_FORK_SCOPED_GUARD_CTX", (root, {}, {})),
                mock.patch(
                    "verifier.cli.guard_registry.iter_guards_for_levels",
                    return_value=fake_specs,
                ),
            ):
                scoped_level_phase._run_scoped_level06_parity_guards(
                    root,
                    [],
                    {"level-20"},
                    {"ex-20-network-edge"},
                    seq_errors,
                    pool=None,
                )
                scoped_level_phase._run_scoped_level06_parity_guards(
                    root,
                    [],
                    {"level-20"},
                    {"ex-20-network-edge"},
                    par_errors,
                    pool=ReverseFakePool(),
                )
            self.assertEqual(par_errors, seq_errors)
            self.assertEqual(len(par_errors), 3)

    def test_drill_stub_rejection_under_active_snapshot_runs_self_checks_and_stubs(self) -> None:
        from verifier.exercise_checks.cross_level_drill import (
            verify_drill_stub_rejection_for_crates,
        )
        from verifier.snapshot import RepoSnapshot, use_snapshot

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            ex_dir = root / "exercises"
            crate = ex_dir / "ex-20-network-edge"
            (crate / "drills").mkdir(parents=True)
            (crate / "tests").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-20-network-edge"]\n', encoding="utf-8"
            )
            (crate / "Cargo.toml").write_text(
                '[package]\nname = "ex-20-network-edge"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate / "tests" / "drills.rs").write_text(
                "#[test] fn drills_compile_and_pass() {}\n"
                "#[test] fn drill_harness_self_checks() {}\n",
                encoding="utf-8",
            )
            (crate / "drills" / "01_cgnat.rs").write_text("pub fn a() -> u32 { 1 }\n", encoding="utf-8")
            (crate / "drills" / "02_bgp.rs").write_text("pub fn b() -> u32 { 2 }\n", encoding="utf-8")

            snap = RepoSnapshot.build(root)
            captured_cmds: list[list[str]] = []

            def fake_run_ok(cmd, **kwargs):
                captured_cmds.append(list(cmd))
                if "--no-run" in cmd:
                    return mock.Mock(returncode=0, stdout="ok\n", stderr="")
                if "drill_harness_self_checks" in cmd:
                    return mock.Mock(
                        returncode=0,
                        stdout="test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
                        stderr="",
                    )
                drill_name = kwargs["env"]["EX_GUARD_DRILL_FILTER"]
                return mock.Mock(returncode=101, stdout=f"FAIL [{drill_name}]: stub rejected\n", stderr="")

            errors: list[str] = []
            with use_snapshot(snap), mock.patch("subprocess.run", side_effect=fake_run_ok):
                verify_drill_stub_rejection_for_crates(
                    root, errors, selected_crate_names={"ex-20-network-edge"}
                )

            self.assertEqual(errors, [])
            self.assertEqual(len(captured_cmds), 4)
            self.assertIn("--no-run", captured_cmds[0])
            self.assertIn("drill_harness_self_checks", captured_cmds[1])
            self.assertEqual(captured_cmds[1][captured_cmds[1].index("--test") + 1], "drills")
            self.assertIn("drills_compile_and_pass", captured_cmds[2])
            self.assertIn("drills_compile_and_pass", captured_cmds[3])

            def fake_run_self_check_fail(cmd, **kwargs):
                if "--no-run" in cmd:
                    return mock.Mock(returncode=0, stdout="", stderr="")
                if "drill_harness_self_checks" in cmd:
                    return mock.Mock(returncode=101, stdout="self-check failed\n", stderr="")
                drill_name = kwargs["env"]["EX_GUARD_DRILL_FILTER"]
                return mock.Mock(returncode=101, stdout=f"FAIL [{drill_name}]\n", stderr="")

            fail_errors: list[str] = []
            with use_snapshot(snap), mock.patch("subprocess.run", side_effect=fake_run_self_check_fail):
                verify_drill_stub_rejection_for_crates(
                    root, fail_errors, selected_crate_names={"ex-20-network-edge"}
                )
            self.assertTrue(
                any("drill-harness-self-checks lint" in e for e in fail_errors), fail_errors
            )

    def test_drill_stub_rejection_fails_closed_on_empty_or_missed_discovery(self) -> None:
        from verifier.exercise_checks import cross_level_drill
        from verifier.snapshot import RepoSnapshot, use_snapshot

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            ex_dir = root / "exercises"
            crate = ex_dir / "ex-20-network-edge"
            (crate / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-20-network-edge"]\n', encoding="utf-8"
            )
            (crate / "Cargo.toml").write_text(
                '[package]\nname = "ex-20-network-edge"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )

            errors_empty: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                cross_level_drill.verify_drill_stub_rejection_for_crates(
                    root, errors_empty, selected_crate_names={"ex-20-network-edge"}
                )
            self.assertTrue(
                any("zero discovered drills" in e for e in errors_empty), errors_empty
            )

            (crate / "drills").mkdir(parents=True)
            (crate / "drills" / "01_demo.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            errors_missed: list[str] = []
            with (
                use_snapshot(RepoSnapshot.build(root)),
                mock.patch.object(cross_level_drill, "snapshot_glob_files", return_value=[]),
            ):
                cross_level_drill.verify_drill_stub_rejection_for_crates(
                    root, errors_missed, selected_crate_names=None
                )
            self.assertTrue(
                any("discovery missed" in e for e in errors_missed), errors_missed
            )


if __name__ == "__main__":
    unittest.main()
