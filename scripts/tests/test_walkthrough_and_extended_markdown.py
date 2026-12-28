#!/usr/bin/env python3
"""Unit tests for strengthened post-code walkthroughs and extended teaching Markdown coverage."""

from __future__ import annotations

import argparse
import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks import WorkspaceCargoCatalog  # noqa: E402
from verifier.cli.markdown_phase import run_markdown_files_phase  # noqa: E402
from verifier.core import Stats  # noqa: E402
from verifier.markdown_checks.core_snippet_line import verify_post_code_walkthroughs  # noqa: E402
from verifier.snapshot import (  # noqa: E402
    is_course_lesson_path,
    is_extended_teaching_markdown_path,
)


def _write(path: pathlib.Path, content: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class TestWalkthroughAndExtendedMarkdown(unittest.TestCase):
    """Verify post-code walkthrough hardening and capstone/principal Markdown coverage."""

    def test_is_extended_teaching_markdown_path_preserves_lesson_path_semantics(self) -> None:
        self.assertTrue(is_course_lesson_path(pathlib.PurePosixPath("level-01-foundations/01-intro.md")))
        self.assertTrue(is_extended_teaching_markdown_path(pathlib.PurePosixPath("level-01-foundations/01-intro.md")))

        for ext_rel in (
            "capstones/mini-cms/README.md",
            "capstones/mini-cms-reference/README.md",
            "principal-judgment/exercises/01-high-scale-cms-spike.md",
            "principal-judgment/exercises/README.md",
        ):
            rel = pathlib.PurePosixPath(ext_rel)
            self.assertFalse(is_course_lesson_path(rel), ext_rel)
            self.assertTrue(is_extended_teaching_markdown_path(rel), ext_rel)

        for non_teaching in ("README.md", "GLOSSARY.md", "level-01-foundations/README.md", "examples/foo/README.md"):
            rel = pathlib.PurePosixPath(non_teaching)
            self.assertFalse(is_extended_teaching_markdown_path(rel), non_teaching)

    def test_post_code_walkthroughs_rejects_trivial_transition_before_bash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = _write(
                root / "level-07-unsafe-ffi-and-miri" / "05-sanitizers.md",
                "# الدرس\n\n"
                "```rust\n"
                "let mut buf = vec![10u8, 20, 30, 40];\n"
                "let ptr = buf.as_mut_ptr();\n"
                "unsafe { *ptr.add(4) = 0xFF; }\n"
                "```\n\n"
                "نفّذه على `nightly` بالأمر القابل للتكرار:\n\n"
                "```bash\n"
                "RUSTFLAGS=\"-Zsanitizer=address\" cargo +nightly run\n"
                "```\n",
            )
            errors: list[str] = []
            verify_post_code_walkthroughs(lesson, lesson.read_text(encoding="utf-8"), root, errors)
            self.assertTrue(any("post-code-walkthrough lint" in e for e in errors), errors)

    def test_post_code_walkthroughs_accepts_substantive_arabic_explanation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = _write(
                root / "level-07-unsafe-ffi-and-miri" / "05-sanitizers.md",
                "# الدرس\n\n"
                "```rust\n"
                "let mut buf = vec![10u8, 20, 30, 40];\n"
                "let ptr = buf.as_mut_ptr();\n"
                "unsafe { *ptr.add(4) = 0xFF; }\n"
                "```\n\n"
                "يحصل المقتطف على مؤشر خام عبر `as_mut_ptr` من المتجه `buf` ثم يكتب خارج الحدود عبر `ptr.add(4)` داخل `unsafe`.\n\n"
                "```bash\n"
                "RUSTFLAGS=\"-Zsanitizer=address\" cargo +nightly run\n"
                "```\n",
            )
            errors: list[str] = []
            verify_post_code_walkthroughs(lesson, lesson.read_text(encoding="utf-8"), root, errors)
            self.assertEqual(errors, [])

    def test_markdown_phase_enforces_walkthrough_on_capstones_and_principal_exercises(self) -> None:
        from verifier.cli.args import build_arg_parser

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cap = _write(
                root / "capstones" / "mini-cms" / "README.md",
                "# مشروع\n\n## البدء\n\nنشرح الفكرة المعمارية الأساسية لهذا المشروع في هذا القسم بوضوح.\n\n"
                "```rust\n"
                "fn check_role(ok: bool) -> bool { ok }\n"
                "```\n\n"
                "شغّل الأمر التالي:\n\n"
                "```bash\n"
                "cargo test\n"
                "```\n",
            )
            ex = _write(
                root / "principal-judgment" / "exercises" / "01-case.md",
                "# تمرين\n\n## السيناريو\n\nهذا وصف تمهيدي واضح للمشكلة المعمارية في هذا التمرين العملي.\n\n"
                "```rust\n"
                "fn main() { println!(\"ok\"); }\n"
                "```\n\n"
                "## التالي\n",
            )
            args = build_arg_parser().parse_args(["--skip-compile"])
            errors: list[str] = []
            run_markdown_files_phase(
                [cap, ex],
                set(),
                root,
                args,
                run_standard=True,
                run_miri=False,
                miri_crate_dir=None,
                source_url_levels=set(),
                stats=Stats(),
                errors=errors,
                heading_cache={},
                ws_cargo_catalog=WorkspaceCargoCatalog(by_name={}, by_workspace={}, manifest_to_workspace={}),
                crate_features_map={},
                exercise_symbol_cache={},
                example_symbol_cache={},
            )
            self.assertTrue(
                any("capstones/mini-cms/README.md" in e and "post-code-walkthrough lint" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("principal-judgment/exercises/01-case.md" in e and "post-code-walkthrough lint" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
