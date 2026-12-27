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


if __name__ == "__main__":
    unittest.main()
