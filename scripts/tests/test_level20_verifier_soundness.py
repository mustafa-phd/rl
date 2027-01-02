"""Regression unit tests for Level 20 verifier soundness, scoping, and doctest caching."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks import compile_fail_doctests  # noqa: E402
from verifier.cli import scoped_level_phase  # noqa: E402
from verifier.core import CompileFailDoctest, Stats  # noqa: E402
from verifier.exercise_checks import cross_level_drill  # noqa: E402
from verifier.security_checks import exercise_security_parity  # noqa: E402
from verifier.snapshot import (  # noqa: E402
    RepoSnapshot,
    snapshot_iter_manifests,
    snapshot_iter_rs_entries,
    use_snapshot,
)


_BAD_TYPESTATE_BUILDER = """\
pub struct DemoBuilder<S> {
    host: Option<String>,
    _state: core::marker::PhantomData<S>,
}

pub struct Ready;

impl DemoBuilder<Ready> {
    pub fn build(self) -> String {
        self.host.unwrap_or_default()
    }
}
"""


class TestLevel20VerifierSoundness(unittest.TestCase):
    def test_drill_self_checks_fail_closed_on_zero_passed_ignored_or_missing_summary(self) -> None:
        manifest = pathlib.Path("/tmp/fake/Cargo.toml")
        target_dir = pathlib.Path("/tmp/fake/target")
        cases = [
            ("zero passed", "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"),
            ("only ignored", "running 1 test\ntest drill_harness_self_checks ... ignored\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n"),
            ("passed plus ignored", "test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n"),
            ("missing summary", "ok\n"),
        ]
        for label, stdout in cases:
            errors: list[str] = []
            with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout=stdout, stderr="")):
                cross_level_drill._run_crate_drill_self_checks(
                    manifest, target_dir, False, "ex-20-network-edge", "ex-20-network-edge", "drills", errors
                )
            self.assertEqual(len(errors), 1, f"{label}: expected fail-closed error, got {errors}")
            self.assertIn("drill-harness-self-checks lint", errors[0])

        ok_errors: list[str] = []
        ok_stdout = (
            "running 1 test\n"
            "test drill_harness_self_checks ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        )
        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout=ok_stdout, stderr="")):
            cross_level_drill._run_crate_drill_self_checks(
                manifest, target_dir, False, "ex-20-network-edge", "ex-20-network-edge", "drills", ok_errors
            )
        self.assertEqual(ok_errors, [])

    def test_drill_self_checks_discovers_non_default_test_target(self) -> None:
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
            (crate / "tests" / "drill_harness.rs").write_text(
                "#[test] fn drills_compile_and_pass() {}\n"
                "#[test] fn drill_harness_self_checks() {}\n",
                encoding="utf-8",
            )
            (crate / "drills" / "01_demo.rs").write_text("pub fn a() -> u32 { 1 }\n", encoding="utf-8")

            captured_cmds: list[list[str]] = []

            def fake_run_ok(cmd, **kwargs):
                captured_cmds.append(list(cmd))
                if "--no-run" in cmd:
                    return mock.Mock(returncode=0, stdout="", stderr="")
                if "drill_harness_self_checks" in cmd:
                    return mock.Mock(
                        returncode=0,
                        stdout="test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
                        stderr="",
                    )
                drill_name = kwargs["env"]["EX_GUARD_DRILL_FILTER"]
                return mock.Mock(returncode=101, stdout=f"FAIL [{drill_name}]\n", stderr="")

            errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)), mock.patch("subprocess.run", side_effect=fake_run_ok):
                cross_level_drill.verify_drill_stub_rejection_for_crates(
                    root, errors, selected_crate_names={"ex-20-network-edge"}
                )
            self.assertEqual(errors, [])
            self_check_cmds = [c for c in captured_cmds if "drill_harness_self_checks" in c]
            self.assertEqual(len(self_check_cmds), 1)
            self.assertEqual(self_check_cmds[0][self_check_cmds[0].index("--test") + 1], "drill_harness")

            def fake_run_ignored(cmd, **kwargs):
                if "--no-run" in cmd:
                    return mock.Mock(returncode=0, stdout="", stderr="")
                if "drill_harness_self_checks" in cmd:
                    return mock.Mock(
                        returncode=0,
                        stdout="test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n",
                        stderr="",
                    )
                drill_name = kwargs["env"]["EX_GUARD_DRILL_FILTER"]
                return mock.Mock(returncode=101, stdout=f"FAIL [{drill_name}]\n", stderr="")

            ignored_errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)), mock.patch("subprocess.run", side_effect=fake_run_ignored):
                cross_level_drill.verify_drill_stub_rejection_for_crates(
                    root, ignored_errors, selected_crate_names={"ex-20-network-edge"}
                )
            self.assertTrue(
                any("tests/drill_harness.rs: drill-harness-self-checks lint" in e for e in ignored_errors),
                ignored_errors,
            )

    def test_snapshot_iter_rs_entries_and_manifests_fallback_on_skipped_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            staged_crate = root / "exercises" / "target" / "drill-stub-staging" / "ex-20-network-edge"
            (staged_crate / "src").mkdir(parents=True)
            manifest = staged_crate / "Cargo.toml"
            lib_rs = staged_crate / "src" / "lib.rs"
            manifest.write_text('[package]\nname = "ex-20-network-edge"\n', encoding="utf-8")
            lib_rs.write_text("pub fn ok() {}\n", encoding="utf-8")

            snap = RepoSnapshot.build(root)
            staging_root = root / "exercises" / "target" / "drill-stub-staging"
            with use_snapshot(snap):
                rs_entries = snapshot_iter_rs_entries(staging_root, root)
                manifests = snapshot_iter_manifests(staging_root)

            self.assertEqual(
                rs_entries,
                [("exercises/target/drill-stub-staging/ex-20-network-edge/src/lib.rs", lib_rs)],
            )
            self.assertEqual(manifests, [manifest])

    def test_typestate_allow_directives_uses_rust_lexing(self) -> None:
        literal_spoof = (
            'fn url_demo() {\n'
            '    let _a = "https://example.com typestate-lint: allow";\n'
            '    let _b = "https://example.com typestate-lint: allow-file";\n'
            '}\n'
        )
        allow_file, allow_lines = exercise_security_parity._typestate_allow_directives(literal_spoof)
        self.assertEqual(allow_file, [])
        self.assertEqual(allow_lines, set())

        trailing_after_url = (
            'fn trailing_demo() {\n'
            '    let _u = "https://example.com/path"; // typestate-lint: allow\n'
            '    let _v = "https://example.com/file"; // typestate-lint: allow-file\n'
            '}\n'
        )
        allow_file2, allow_lines2 = exercise_security_parity._typestate_allow_directives(trailing_after_url)
        self.assertEqual(allow_file2, [3])
        self.assertIn(2, allow_lines2)
        self.assertNotIn(3, allow_lines2)

    def test_scoped_typestate_builder_filters_cross_level_errors_and_skips_unrelated_crates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            l05_src = root / "examples" / "level-05-web-db" / "src"
            l20_src = root / "examples" / "level-20-network-edge" / "src"
            l05_src.mkdir(parents=True)
            l20_src.mkdir(parents=True)
            (l05_src / "bad_builder.rs").write_text(_BAD_TYPESTATE_BUILDER, encoding="utf-8")
            (l20_src / "ok.rs").write_text("pub fn ok() -> u32 { 1 }\n", encoding="utf-8")

            scoped_errs: list[str] = []
            exercise_security_parity.verify_no_option_unwrap_or_default_in_typestate_builders(
                root, scoped_errs, lesson_files=[], scoped_crates={"level-20-network-edge"}
            )
            self.assertEqual(scoped_errs, [])

            full_errs: list[str] = []
            exercise_security_parity.verify_no_option_unwrap_or_default_in_typestate_builders(
                root, full_errs, lesson_files=[]
            )
            self.assertTrue(
                any("examples/level-05-web-db/src/bad_builder.rs" in e for e in full_errs),
                full_errs,
            )

            routed_errs: list[str] = []
            with (
                mock.patch.object(
                    scoped_level_phase,
                    "verify_no_option_unwrap_or_default_in_typestate_builders",
                    side_effect=lambda _r, errs, **_kw: errs.extend([
                        "examples/level-05-web-db/src/bad_builder.rs:10: leaked l05 error",
                        "examples/level-20-network-edge/src/bad_builder.rs:10: scoped l20 error",
                    ]),
                ),
                mock.patch.object(scoped_level_phase, "run_scoped_registered_guards"),
            ):
                scoped_level_phase._run_scoped_level06_parity_guards(
                    root, [], {"level-20"}, {"level-20-network-edge", "ex-20-network-edge"}, routed_errs
                )
            self.assertEqual(
                routed_errs,
                ["examples/level-20-network-edge/src/bad_builder.rs:10: scoped l20 error"],
            )

    def test_compile_fail_doctest_batch_uses_persistent_workspace_target_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            ws_a = root / "examples" / "Cargo.toml"
            ws_b = root / "exercises" / "Cargo.toml"
            ws_a.parent.mkdir(parents=True)
            ws_b.parent.mkdir(parents=True)
            ws_a.write_text("[workspace]\n", encoding="utf-8")
            ws_b.write_text("[workspace]\n", encoding="utf-8")

            dt = CompileFailDoctest(
                file_path=root / "examples" / "level-20-network-edge" / "src" / "lib.rs",
                line_no=1,
                expected_codes=("E0277",),
                body="let _ = 1;\n",
                allow_uncoded=False,
            )
            tasks = [(0, (dt, ("level-20-network-edge", "level_20_network_edge")))]
            seen_targets: list[pathlib.Path] = []

            def fake_build(manifest_path, pkg_names, target_dir, require_mir=False):
                seen_targets.append(target_dir)
                return {}, {}, [], None

            def fake_exec(*args, **kwargs):
                return (1, [], None, False)

            with (
                mock.patch.object(compile_fail_doctests, "_build_crate_metadata_for_doctests", side_effect=fake_build),
                mock.patch.object(compile_fail_doctests, "_execute_compile_fail_doctest_task", side_effect=fake_exec),
            ):
                tmp_run_1 = root / "ephemeral_1"
                tmp_run_2 = root / "ephemeral_2"
                tmp_run_1.mkdir()
                tmp_run_2.mkdir()
                compile_fail_doctests._run_doctest_batch_for_workspace(
                    0, ws_a, tasks, root, tmp_run_1, Stats(), [], emit_mir=False, verbose=False
                )
                compile_fail_doctests._run_doctest_batch_for_workspace(
                    0, ws_a, tasks, root, tmp_run_2, Stats(), [], emit_mir=False, verbose=False
                )
                compile_fail_doctests._run_doctest_batch_for_workspace(
                    0, ws_a, tasks, root, tmp_run_1, Stats(), [], emit_mir=True, verbose=False
                )
                compile_fail_doctests._run_doctest_batch_for_workspace(
                    1, ws_b, tasks, root, tmp_run_1, Stats(), [], emit_mir=False, verbose=False
                )

            meta_1, meta_2, mir_a, meta_b = seen_targets
            self.assertEqual(meta_1, meta_2)
            self.assertNotEqual(meta_1, mir_a)
            self.assertNotEqual(meta_1, meta_b)
            self.assertFalse(meta_1.is_relative_to(tmp_run_1))
            self.assertFalse(meta_2.is_relative_to(tmp_run_2))
            self.assertTrue(meta_1.is_dir())
            self.assertTrue(mir_a.is_dir())
            self.assertTrue(meta_b.is_dir())


if __name__ == "__main__":
    unittest.main()
