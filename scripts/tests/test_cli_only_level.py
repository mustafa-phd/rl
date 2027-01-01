"""Unit tests for the `--only-level` CLI flag and level-scoped verification."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cli import _matches_only_levels, main  # noqa: E402
from verifier.cli.args import parse_cli_args  # noqa: E402
from verifier.markdown_checks import parse_source_url_levels  # noqa: E402


class TestCliOnlyLevel(unittest.TestCase):
    def test_parse_cli_args_accepts_only_level_single_and_csv(self) -> None:
        ns_single = parse_cli_args(["--only-level", "6"])
        self.assertEqual(ns_single.only_level, "6")
        self.assertEqual(parse_source_url_levels(ns_single.only_level), {"level-06"})

        ns_multi = parse_cli_args(["--only-level", "6,7"])
        self.assertEqual(parse_source_url_levels(ns_multi.only_level), {"level-06", "level-07"})

    def test_matches_only_levels_scopes_directories_accurately(self) -> None:
        repo = pathlib.Path("/tmp/fake-repo")
        l06 = repo / "level-06-web-and-application-security" / "01-auth.md"
        l10 = repo / "level-10-os-nostd-and-ebpf" / "01-nostd.md"
        ex = repo / "exercises" / "ex-06-web-security" / "README.md"
        root_readme = repo / "README.md"

        self.assertTrue(_matches_only_levels(l06, repo, {"level-06"}))
        self.assertFalse(_matches_only_levels(l10, repo, {"level-06"}))
        self.assertFalse(_matches_only_levels(ex, repo, {"level-06"}))
        self.assertFalse(_matches_only_levels(root_readme, repo, {"level-06"}))
        self.assertTrue(_matches_only_levels(l10, repo, {"level-06", "level-10"}))

    def test_only_level_skips_repo_wide_phase_and_keeps_strict_rust_compile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            l06_dir = repo / "level-06-web-and-application-security"
            l10_dir = repo / "level-10-os-nostd-and-ebpf"
            l06_dir.mkdir()
            l10_dir.mkdir()
            l06_file = l06_dir / "01-demo.md"
            l10_file = l10_dir / "01-other.md"
            l06_file.write_text("# Demo\n", encoding="utf-8")
            l10_file.write_text("# Other\n", encoding="utf-8")

            captured_all_files = []
            rust_phase_called = []

            def fake_md_phase(all_files, *args, **kwargs):
                captured_all_files.extend(all_files)
                return []

            def fake_rust_phase(*args, **kwargs):
                rust_phase_called.append(True)

            with (
                mock.patch("verifier.cli.run_markdown_files_phase", side_effect=fake_md_phase),
                mock.patch("verifier.cli.run_rust_compile_phase", side_effect=fake_rust_phase),
                mock.patch("verifier.cli.run_repo_wide_phase") as mock_repo_wide,
                mock.patch("verifier.cli.run_scoped_level_phase") as mock_scoped_phase,
                mock.patch("verifier.cli.collect_crate_features_map", return_value={}),
                mock.patch("verifier.cli.prewarm_snapshot_snippets"),
            ):
                rc = main(["--root", str(repo), "--only-level", "6", "--skip-external-compile"])

            self.assertEqual(rc, 0)
            self.assertEqual([p.resolve() for p in captured_all_files], [l06_file.resolve()])
            self.assertEqual(rust_phase_called, [True])
            mock_repo_wide.assert_not_called()
            mock_scoped_phase.assert_called_once()
            scoped_lessons = mock_scoped_phase.call_args.args[0]
            self.assertEqual([p.resolve() for p in scoped_lessons], [l06_file.resolve()])

    def test_only_level_scoped_phase_catches_selected_level_parity_and_ignores_other_levels(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            l06_dir = repo / "level-06-web-and-application-security"
            l10_dir = repo / "level-10-os-nostd-and-ebpf"
            l06_dir.mkdir()
            l10_dir.mkdir()

            bad_challenge_md = (
                "# Demo\n\n"
                "## تحدي\n\n"
                "اكتب دالة `check_item(a: &str, b: usize) -> bool`.\n\n"
                "<details><summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "fn check_item(a: &str) -> bool { !a.is_empty() }\n"
                "```\n\n"
                "</details>\n"
            )
            good_challenge_md = (
                "# Good\n\n"
                "## تحدي\n\n"
                "اكتب دالة `check_item(a: &str, b: usize) -> bool`.\n\n"
                "<details><summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "fn check_item(a: &str, b: usize) -> bool { a.len() <= b }\n"
                "```\n\n"
                "</details>\n"
            )
            (l06_dir / "01-demo.md").write_text(bad_challenge_md, encoding="utf-8")
            (l10_dir / "01-other.md").write_text(good_challenge_md, encoding="utf-8")

            with (
                mock.patch("verifier.cli.run_markdown_files_phase", return_value=[]),
                mock.patch("verifier.cli.run_rust_compile_phase"),
                mock.patch("verifier.cli.collect_crate_features_map", return_value={}),
                mock.patch("verifier.cli.prewarm_snapshot_snippets"),
            ):
                rc_l06 = main(["--root", str(repo), "--only-level", "6", "--skip-compile"])
                rc_l10 = main(["--root", str(repo), "--only-level", "10", "--skip-compile"])

            self.assertEqual(rc_l06, 1)
            self.assertEqual(rc_l10, 0)

    def test_only_level_scoped_phase_runs_workspace_formatting_unless_skip_compile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            l06_dir = repo / "level-06-web-and-application-security"
            l06_dir.mkdir()
            (l06_dir / "01-demo.md").write_text("# Demo\n", encoding="utf-8")

            with (
                mock.patch("verifier.cli.run_markdown_files_phase", return_value=[]),
                mock.patch("verifier.cli.run_rust_compile_phase"),
                mock.patch("verifier.cli.collect_crate_features_map", return_value={}),
                mock.patch("verifier.cli.prewarm_snapshot_snippets"),
                mock.patch("verifier.cli.repo_phase.verify_workspace_formatting") as mock_fmt,
            ):
                rc_compile = main(["--root", str(repo), "--only-level", "6", "--skip-external-compile"])
                self.assertEqual(rc_compile, 0)
                mock_fmt.assert_called_once()
                self.assertEqual(mock_fmt.call_args.kwargs.get("scoped_crates"), set())
                self.assertEqual(mock_fmt.call_args.kwargs.get("only_levels"), {"level-06"})

                mock_fmt.reset_mock()
                rc_skip = main(["--root", str(repo), "--only-level", "6", "--skip-compile"])
                self.assertEqual(rc_skip, 0)
                mock_fmt.assert_not_called()

    def test_only_level_9_ignores_unformatted_capstone_and_catches_unformatted_level_9_crate(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            l09_dir = repo / "level-09-networking-crypto-and-pqc"
            l09_dir.mkdir()
            (l09_dir / "01-demo.md").write_text("# Demo\n", encoding="utf-8")

            # Clean level-09 crate in examples/
            ex_ws = repo / "examples"
            ex_l09 = ex_ws / "level-09-crypto-pqc" / "src"
            ex_l09.mkdir(parents=True)
            (ex_ws / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-09-crypto-pqc"]\n',
                encoding="utf-8",
            )
            (ex_ws / "level-09-crypto-pqc" / "Cargo.toml").write_text(
                '[package]\nname = "level-09-crypto-pqc"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            l09_lib = ex_l09 / "lib.rs"
            l09_lib.write_text("pub fn clean() -> u32 {\n    42\n}\n", encoding="utf-8")

            # Intentionally unformatted capstone in capstones/mini-cms
            cap_src = repo / "capstones" / "mini-cms" / "src"
            cap_src.mkdir(parents=True)
            (repo / "capstones" / "mini-cms" / "Cargo.toml").write_text(
                '[package]\nname = "mini-cms"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (cap_src / "lib.rs").write_text(
                "pub fn messy(   a: u32,b: u32   ) -> u32 {a+b}\n", encoding="utf-8"
            )

            with (
                mock.patch("verifier.cli.run_markdown_files_phase", return_value=[]),
                mock.patch("verifier.cli.run_rust_compile_phase"),
                mock.patch("verifier.cli.collect_crate_features_map", return_value={}),
                mock.patch("verifier.cli.prewarm_snapshot_snippets"),
                mock.patch("verifier.cli.repo_phase._run_scoped_lockfile_freshness"),
                mock.patch("verifier.cli.repo_phase._run_scoped_markdown_repo_rules"),
                mock.patch("verifier.cli.repo_phase._run_scoped_level06_parity_guards"),
                mock.patch("verifier.cli.repo_phase.verify_compile_fail_doctests"),
                mock.patch("verifier.cli.repo_phase.verify_starter_tests_fail"),
            ):
                rc_clean_l09 = main(
                    ["--root", str(repo), "--only-level", "9", "--skip-external-compile"]
                )
                self.assertEqual(rc_clean_l09, 0)

                # Now break formatting inside the Level 9 crate itself: must fail.
                l09_lib.write_text("pub fn messy(  x: u32  ) -> u32 {x+1}\n", encoding="utf-8")
                rc_messy_l09 = main(
                    ["--root", str(repo), "--only-level", "9", "--skip-external-compile"]
                )
                self.assertEqual(rc_messy_l09, 1)

    def test_only_level_with_no_matching_files_returns_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc = main(["--root", tmp, "--only-level", "99", "--skip-external-compile"])
            self.assertEqual(rc, 1)

    def test_skip_compile_and_check_starter_fail_flag_conflict_exits_nonzero(self) -> None:
        import io
        from contextlib import redirect_stderr

        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc = main(["--only-level", "9", "--skip-compile", "--check-starter-fail"])
        self.assertNotEqual(rc, 0)
        self.assertIn("--check-starter-fail", err_buf.getvalue())
        self.assertIn("--skip-compile", err_buf.getvalue())

    def test_only_level_scopes_exercise_drills_stub_rejection_and_static_guards(self) -> None:
        from verifier.cli.repo_phase import _matching_exercise_crate_dirs, run_scoped_level_phase
        from verifier.core import Stats

        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            (repo / "exercises" / "ex-01-ownership" / "drills").mkdir(parents=True)
            (repo / "exercises" / "ex-01-ownership" / "src").mkdir(parents=True)
            (repo / "exercises" / "ex-02-domain" / "drills").mkdir(parents=True)
            (repo / "exercises" / "ex-02-domain" / "src").mkdir(parents=True)
            (repo / "exercises" / "ex-01-ownership" / "drills" / "01_a.rs").write_text(
                "//! drill\nfn main() {}\n", encoding="utf-8"
            )
            (repo / "exercises" / "ex-02-domain" / "drills" / "01_b.rs").write_text(
                "//! drill\nfn main() {}\n", encoding="utf-8"
            )
            (repo / "exercises" / "ex-01-ownership" / "src" / "lib.rs").write_text(
                "pub fn ok() {}\n", encoding="utf-8"
            )
            (repo / "exercises" / "ex-02-domain" / "src" / "lib.rs").write_text(
                "pub fn ok() {}\n", encoding="utf-8"
            )

            matched = _matching_exercise_crate_dirs(repo, {"level-01"})
            self.assertEqual([p.name for p in matched], ["ex-01-ownership"])

            args = parse_cli_args(["--root", str(repo), "--only-level", "1"])
            errors: list[str] = []
            stats = Stats()
            with (
                mock.patch("verifier.cli.repo_phase._run_scoped_exercise_static_guards") as mock_static,
                mock.patch("verifier.cli.repo_phase._run_scoped_exercise_drills") as mock_drills,
                mock.patch("verifier.cli.repo_phase.verify_starter_tests_fail") as mock_starter,
                mock.patch("verifier.cli.repo_phase._run_scoped_drill_stub_rejection") as mock_stub,
                mock.patch("verifier.cli.repo_phase.verify_workspace_formatting"),
            ):
                run_scoped_level_phase(
                    [],
                    repo,
                    args,
                    errors,
                    tmp_dir=repo,
                    stats=stats,
                    only_levels={"level-01"},
                )

            mock_static.assert_called_once()
            self.assertEqual([p.name for p in mock_static.call_args.args[1]], ["ex-01-ownership"])
            mock_drills.assert_called_once()
            self.assertEqual([p.name for p in mock_drills.call_args.args[1]], ["ex-01-ownership"])
            mock_starter.assert_called_once()
            self.assertEqual(mock_starter.call_args.kwargs["only_levels"], {"level-01"})
            mock_stub.assert_called_once()
            self.assertEqual([p.name for p in mock_stub.call_args.args[1]], ["ex-01-ownership"])

    def test_only_level_full_slug_normalizes_and_runs_examples_doctests_and_ex10_parity(self) -> None:
        from verifier.cli.args import parse_cli_args
        from verifier.cli.repo_phase import _matching_exercise_crate_dirs, run_scoped_level_phase
        from verifier.core import Stats, normalize_level_prefixes

        self.assertEqual(
            normalize_level_prefixes({"10", "level-10", "level-10-os-nostd-and-ebpf"}),
            {"level-10"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            (repo / "exercises" / "ex-10-nostd-mmio" / "src").mkdir(parents=True)
            (repo / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs").write_text(
                "pub fn ok() {}\n", encoding="utf-8"
            )
            (repo / "examples" / "level-10-nostd" / "src").mkdir(parents=True)
            (repo / "examples" / "level-10-nostd" / "src" / "lib.rs").write_text(
                "pub fn ok() {}\n", encoding="utf-8"
            )

            matched = _matching_exercise_crate_dirs(repo, {"level-10-os-nostd-and-ebpf"})
            self.assertEqual([p.name for p in matched], ["ex-10-nostd-mmio"])

            args = parse_cli_args(["--root", str(repo), "--only-level", "level-10-os-nostd-and-ebpf"])
            errors: list[str] = []
            stats = Stats()
            with (
                mock.patch("verifier.cli.repo_phase._run_scoped_exercise_static_guards") as mock_ex_static,
                mock.patch("verifier.cli.repo_phase._run_scoped_exercise_drills"),
                mock.patch("verifier.cli.repo_phase.verify_starter_tests_fail") as mock_starter,
                mock.patch("verifier.cli.repo_phase._run_scoped_drill_stub_rejection"),
                mock.patch("verifier.cli.repo_phase.verify_compile_fail_doctests") as mock_doctests,
                mock.patch("verifier.cli.repo_phase.verify_ex10_nostd_mmio_parity") as mock_ex10,
                mock.patch("verifier.cli.repo_phase.verify_workspace_formatting"),
            ):
                run_scoped_level_phase(
                    [],
                    repo,
                    args,
                    errors,
                    tmp_dir=repo,
                    stats=stats,
                    only_levels={"level-10-os-nostd-and-ebpf"},
                )

            self.assertGreaterEqual(mock_ex_static.call_count, 1)
            passed_names = [p.name for c in mock_ex_static.call_args_list for p in c.args[1]]
            self.assertIn("ex-10-nostd-mmio", passed_names)
            self.assertIn("level-10-nostd", passed_names)
            mock_starter.assert_called_once()
            mock_doctests.assert_called_once()
            self.assertEqual(mock_doctests.call_args.kwargs["only_levels"], {"level-10"})
            mock_ex10.assert_called_once()

    def test_only_level_06_includes_all_six_companion_crates_and_no_duplicate_runner(self) -> None:
        from verifier.cli import scoped_level_phase

        self.assertFalse(hasattr(scoped_level_phase, "run_scoped_level_phase"))
        expected_companions = (
            "authority-primitives",
            "graphql-guard-primitives",
            "media-primitives",
            "token-primitives",
            "ttl-store",
            "redact-primitives",
            "secret-primitives",
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            (repo / "examples" / "level-06-web-security").mkdir(parents=True)
            for name in expected_companions:
                (repo / "examples" / name / "src").mkdir(parents=True)
            (repo / "examples" / "level-07-unsafe-miri").mkdir(parents=True)
            (repo / "examples" / "media-primitives" / "src" / "lib.rs").write_text(
                "/// ```compile_fail,E0451\n/// let _ = media_primitives::ImageDims { width: 1, height: 1 };\n/// ```\n"
                "pub struct ImageDims { width: u32, height: u32 }\n",
                encoding="utf-8",
            )

            matched = scoped_level_phase._matching_example_crate_dirs(repo, {"6"})
            matched_names = [p.name for p in matched]
            self.assertIn("level-06-web-security", matched_names)
            for name in expected_companions:
                self.assertIn(name, matched_names)
                self.assertTrue(
                    scoped_level_phase._error_matches_scope(
                        f"examples/{name}/src/lib.rs:1: demo error", {"level-06"}, set()
                    ),
                    name,
                )
            self.assertNotIn("level-07-unsafe-miri", matched_names)

            from verifier.cargo_checks.compile_fail_doctests import (
                _collect_and_verify_compile_fail_doctest_pins,
            )

            dt_errors: list[str] = []
            scoped_dts = _collect_and_verify_compile_fail_doctest_pins(
                repo, dt_errors, only_levels={"level-06"}
            )
            self.assertEqual(dt_errors, [])
            self.assertEqual(len(scoped_dts), 1)
            self.assertIn("media-primitives", str(scoped_dts[0].file_path))

    def test_scoped_level06_parity_runs_crate_hygiene_facade_and_snippet_harness_guards(
        self,
    ) -> None:
        from verifier.cli import scoped_level_phase

        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            with (
                mock.patch.object(
                    scoped_level_phase,
                    "verify_level06_crate_hygiene",
                    side_effect=lambda _r, errs: errs.append(
                        "examples/level-06-web-security/src/modern_auth/recovery.rs:1: hygiene err"
                    ),
                ) as mock_hygiene,
                mock.patch.object(
                    scoped_level_phase,
                    "verify_primitive_facade_guard",
                    side_effect=lambda _r, errs: errs.append(
                        "examples/token-primitives/src/lib.rs:1: facade err"
                    ),
                ) as mock_facade,
                mock.patch.object(
                    scoped_level_phase,
                    "verify_curriculum_snippet_harness_coverage",
                    side_effect=lambda _r, errs: (
                        errs.append(
                            "examples/level-06-web-security/tests/lesson_snippets.rs:1: l06 harness err"
                        ),
                        errs.append(
                            "examples/level-10-nostd/tests/lesson_snippets.rs:1: l10 harness err"
                        ),
                    ),
                ) as mock_harness,
            ):
                errors: list[str] = []
                scoped_level_phase._run_scoped_level06_parity_guards(
                    repo,
                    lesson_files=[],
                    norm_levels={"level-06"},
                    scoped_crates={"level-06-web-security", "token-primitives"},
                    errors=errors,
                )
            mock_hygiene.assert_called_once()
            mock_facade.assert_called_once()
            mock_harness.assert_called_once()
            self.assertTrue(any("hygiene err" in e for e in errors), errors)
            self.assertTrue(any("facade err" in e for e in errors), errors)
            self.assertTrue(any("l06 harness err" in e for e in errors), errors)
            self.assertFalse(any("l10 harness err" in e for e in errors), errors)

    def test_only_level_runs_policy_extra_files_manifests_anti_spoilers_and_readme_parity(
        self,
    ) -> None:
        from verifier.cli import scoped_level_phase
        from verifier.cli.repo_phase import run_scoped_level_phase
        from verifier.core import Stats

        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            l06_ex = repo / "examples" / "level-06-web-security"
            l06_ex.mkdir(parents=True)
            (repo / "exercises").mkdir()
            cargo_toml = l06_ex / "Cargo.toml"
            cargo_toml.write_text(
                '[package]\nname = "level-06-web-security"\nversion = "0.1.0"\nedition = "2024"\n'
                '[dependencies]\nbincode = "1.3"\n',
                encoding="utf-8",
            )
            args = parse_cli_args(["--root", str(repo), "--only-level", "6", "--skip-compile"])
            errors: list[str] = []
            with (
                mock.patch("verifier.cli.repo_phase._run_scoped_lockfile_freshness"),
                mock.patch("verifier.cli.repo_phase._run_scoped_exercise_static_guards"),
                mock.patch("verifier.cli.repo_phase.verify_compile_fail_doctest_pins"),
                mock.patch.object(
                    scoped_level_phase,
                    "verify_bincode_ban_manifests",
                    side_effect=lambda _r, errs: errs.append(
                        "examples/level-06-web-security/Cargo.toml:5: bincode manifest ban"
                    ),
                ) as mock_bincode,
                mock.patch.object(
                    scoped_level_phase,
                    "verify_lesson_exercise_anti_spoilers",
                    side_effect=lambda _r, errs: errs.append(
                        "level-06-web-and-application-security/01.md:1: anti-spoiler err"
                    ),
                ) as mock_lesson_spoilers,
                mock.patch.object(
                    scoped_level_phase,
                    "verify_cross_level_challenge_anti_spoilers",
                ) as mock_chal_spoilers,
                mock.patch.object(
                    scoped_level_phase,
                    "verify_cross_level_drill_anti_spoilers",
                ) as mock_drill_spoilers,
                mock.patch.object(
                    scoped_level_phase,
                    "verify_exercise_readme_symbol_parity",
                    side_effect=lambda _r, errs, **_kw: (
                        errs.append(
                            "exercises/README.md:10: exercise-symbol-drift lint: in exercise crate `ex-06-web-security`"
                        ),
                        errs.append(
                            "exercises/README.md:20: exercise-symbol-drift lint: in exercise crate `ex-10-nostd-mmio`"
                        ),
                    ),
                ) as mock_ex_readme,
                mock.patch.object(
                    scoped_level_phase,
                    "verify_examples_readme_symbol_parity",
                    side_effect=lambda _r, errs, **_kw: errs.append(
                        "examples/README.md:12: example-symbol-drift lint: in example crate `level-06-web-security`"
                    ),
                ) as mock_examples_readme,
            ):
                run_scoped_level_phase(
                    [],
                    repo,
                    args,
                    errors,
                    tmp_dir=repo,
                    stats=Stats(),
                    only_levels={"level-06"},
                    policy_extra_files=[cargo_toml],
                    exercise_symbol_cache={},
                    example_symbol_cache={},
                )

            mock_bincode.assert_called_once()
            mock_lesson_spoilers.assert_called_once()
            mock_chal_spoilers.assert_called_once()
            mock_drill_spoilers.assert_called_once()
            mock_ex_readme.assert_called_once()
            mock_examples_readme.assert_called_once()
            self.assertTrue(any("bincode" in e for e in errors), errors)
            self.assertTrue(any("anti-spoiler err" in e for e in errors), errors)
            self.assertTrue(any("examples/README.md:12" in e for e in errors), errors)
            self.assertFalse(any("ex-10-nostd-mmio" in e for e in errors), errors)

    def test_only_level_dispatches_repo_markdown_rules_exercise_parity_and_live_inventory(
        self,
    ) -> None:
        from verifier.cli import scoped_level_phase
        from verifier.cli.repo_phase import run_scoped_level_phase
        from verifier.core import Stats

        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            (repo / "exercises" / "ex-06-web-security" / "src").mkdir(parents=True)
            (repo / "exercises" / "ex-06-web-security" / "src" / "lib.rs").write_text(
                "pub fn ok() {}\n", encoding="utf-8"
            )
            args = parse_cli_args(["--root", str(repo), "--only-level", "6"])
            errors: list[str] = []
            seen_rules: list[str] = []

            def fake_dispatch(_r, errs, *, all_files=None, lesson_files=None, rule_id=None):
                seen_rules.append(str(rule_id))
                if rule_id == "index_and_manifest_parity":
                    errs.append("README.md:10: missing link to level-06-web/01.md")
                    errs.append("README.md:20: missing link to level-02-ownership/01.md")
                elif rule_id == "no_zwnj_in_glossary_json":
                    errs.append("scripts/glossary.json:5: zwnj error")

            with (
                mock.patch("verifier.cli.repo_phase._run_scoped_lockfile_freshness"),
                mock.patch("verifier.cli.repo_phase._run_scoped_exercise_static_guards"),
                mock.patch("verifier.cli.repo_phase._run_scoped_level06_parity_guards"),
                mock.patch("verifier.cli.repo_phase._run_scoped_exercise_drills"),
                mock.patch("verifier.cli.repo_phase.verify_compile_fail_doctests"),
                mock.patch("verifier.cli.repo_phase.verify_workspace_formatting"),
                mock.patch("verifier.cli.repo_phase.verify_live_cargo_test_inventory") as mock_inv,
                mock.patch.object(scoped_level_phase, "dispatch_repo_markdown_rules", side_effect=fake_dispatch),
                mock.patch.object(
                    scoped_level_phase,
                    "verify_exercise_structural_and_level3_parity",
                    side_effect=lambda _r, errs: (
                        errs.append("exercises/ex-06-web-security/src/lib.rs:1: struct err"),
                        errs.append("exercises/ex-02-ownership/src/lib.rs:1: other struct err"),
                    ),
                ) as mock_struct,
                mock.patch.object(
                    scoped_level_phase,
                    "verify_embedded_drill_solutions_and_l05_anti_spoilers",
                    side_effect=lambda _r, errs: errs.append(
                        "exercises/ex-06-web-security/drills/d1.rs:1: drill spoiler"
                    ),
                ) as mock_drill_sol,
            ):
                run_scoped_level_phase(
                    [], repo, args, errors, tmp_dir=repo, stats=Stats(), only_levels={"level-06"}
                )

            from verifier.markdown_checks import MARKDOWN_REPO_RULE_REGISTRY

            self.assertEqual(
                seen_rules,
                [rule.rule_id for rule in MARKDOWN_REPO_RULE_REGISTRY],
            )
            mock_struct.assert_called_once()
            mock_drill_sol.assert_called_once()
            mock_inv.assert_called_once()
            self.assertIn("ex-06-web-security", mock_inv.call_args.kwargs["scoped_crates"])
            self.assertTrue(any("level-06-web/01.md" in e for e in errors), errors)
            self.assertTrue(any("scripts/glossary.json:5" in e for e in errors), errors)
            self.assertTrue(any("struct err" in e for e in errors), errors)
            self.assertTrue(any("drill spoiler" in e for e in errors), errors)
            self.assertFalse(any("level-02-ownership" in e for e in errors), errors)
            self.assertFalse(any("ex-02-ownership" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
