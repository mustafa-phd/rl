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
                mock.patch("verifier.cli.collect_crate_features_map", return_value={}),
                mock.patch("verifier.cli.prewarm_snapshot_snippets"),
            ):
                rc = main(["--root", str(repo), "--only-level", "6", "--skip-external-compile"])

            self.assertEqual(rc, 0)
            self.assertEqual([p.resolve() for p in captured_all_files], [l06_file.resolve()])
            self.assertEqual(rust_phase_called, [True])
            mock_repo_wide.assert_not_called()

    def test_only_level_with_no_matching_files_returns_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc = main(["--root", tmp, "--only-level", "99", "--skip-external-compile"])
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
