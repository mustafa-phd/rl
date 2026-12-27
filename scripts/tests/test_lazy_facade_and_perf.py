#!/usr/bin/env python3
"""Unit tests for PEP 562 lazy facade, cold import performance, mock.patch, and ParsedMarkdownView."""

from __future__ import annotations

import importlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))


class LazyFacadeAndPerfTests(unittest.TestCase):
    def test_cold_import_verify_course_is_fast_and_lazy(self) -> None:
        code = (
            "import json, sys, time\n"
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r})\n"
            "t0 = time.perf_counter()\n"
            "import verify_course\n"
            "dt_ms = (time.perf_counter() - t0) * 1000.0\n"
            "vmods = sorted(m for m in sys.modules if m == 'verifier' or m.startswith('verifier.'))\n"
            "print(json.dumps({'import_ms': dt_ms, 'verifier_modules': len(vmods), 'mods': vmods}))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=True,
            env={"PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin"},
        )
        data = json.loads(proc.stdout.strip())
        self.assertLess(data["verifier_modules"], 15, data)
        self.assertEqual(data["verifier_modules"], 0, data)
        self.assertLess(data["import_ms"], 200.0, data)

    def test_all_dir_symbols_resolve_across_facade_and_subpackages(self) -> None:
        import verify_course

        for name in dir(verify_course):
            if name.startswith("__") and name.endswith("__"):
                continue
            self.assertIsNotNone(getattr(verify_course, name), f"verify_course.{name}")

        for pkg in (
            "parsers",
            "core",
            "rust_audit",
            "cargo_checks",
            "security_checks",
            "exercise_checks",
            "markdown_checks",
            "cli",
        ):
            mod = importlib.import_module(f"verifier.{pkg}")
            for name in dir(mod):
                if name.startswith("__") and name.endswith("__"):
                    continue
                self.assertIsNotNone(getattr(mod, name), f"verifier.{pkg}.{name}")

    def test_mock_patch_verify_course_symbols_works_lazily(self) -> None:
        import verify_course

        with mock.patch("verify_course.extract_fenced_blocks", return_value=[]) as mocked:
            self.assertEqual(verify_course.extract_fenced_blocks(pathlib.Path("a.md"), ""), [])
            mocked.assert_called_once()
        self.assertTrue(callable(verify_course.extract_fenced_blocks))

        with mock.patch("verify_course.subprocess.run") as mocked_run:
            mocked_run.return_value = mock.Mock(returncode=0)
            res = verify_course.subprocess.run(["true"])
            self.assertEqual(res.returncode, 0)

    def test_parsed_markdown_view_cached_on_snapshot(self) -> None:
        from verifier.core import extract_fenced_blocks, strip_fenced_blocks_for_links
        from verifier.snapshot import RepoSnapshot, use_snapshot

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-01-foundations" / "01-demo.md"
            md_path.parent.mkdir(parents=True)
            md_text = (
                "# عنوان\n\n"
                "## 1. مقدمة\n\n"
                "فقرة نصية.\n\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n"
            )
            md_path.write_text(md_text, encoding="utf-8")
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                view1 = snap.get_parsed_markdown(md_path)
                view2 = snap.get_parsed_markdown(md_path)
                self.assertIs(view1, view2)
                self.assertEqual(view1.headings, ((1, 1, "عنوان"), (3, 2, "1. مقدمة")))
                blocks = extract_fenced_blocks(md_path, md_text)
                self.assertEqual(len(blocks), 1)
                self.assertEqual(blocks[0].info, "rust")
                non_fenced = strip_fenced_blocks_for_links(md_text)
                self.assertTrue(any("فقرة نصية." in line for _, line in non_fenced))
                self.assertFalse(any("let x = 1;" in line for _, line in non_fenced))


if __name__ == "__main__":
    unittest.main()
