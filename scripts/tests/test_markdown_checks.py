#!/usr/bin/env python3
"""Domain-aligned unit tests for `scripts/verifier/` (Markdown & LEN guardrails)."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402


class TestHeadingSlugsAndAnchors(unittest.TestCase):
    def test_arabic_heading_slug_and_diacritics(self) -> None:
        text = (
            "# دورة هندسة الأنظمة\n\n"
            "## المصادر المعتمدة\n\n"
            "## توقّع النتيجة\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "```markdown\n"
            "## عنوان داخل كود لا يُحسب\n"
            "```\n"
        )
        slugs = verify_course.extract_markdown_heading_slugs(text)
        self.assertIn("المصادر-المعتمدة", slugs)
        self.assertIn("توقّع-النتيجة", slugs)
        self.assertIn("لماذا-يعمل-هكذا-ومتى-يتوقف", slugs)
        self.assertNotIn("عنوان-داخل-كود-لا-يُحسب", slugs)

    def test_duplicate_heading_slugs(self) -> None:
        text = (
            "## Overview\n\n"
            "## Overview\n\n"
            "## Overview\n\n"
            "## مثال عملي\n\n"
            "## مثال عملي\n"
        )
        slugs = verify_course.extract_markdown_heading_slugs(text)
        self.assertIn("overview", slugs)
        self.assertIn("overview-1", slugs)
        self.assertIn("overview-2", slugs)
        self.assertIn("مثال-عملي", slugs)
        self.assertIn("مثال-عملي-1", slugs)

    def test_same_file_and_cross_file_anchors_including_percent_encoding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target_md = root / "guide.md"
            target_md.write_text(
                "# Guide\n\n## Section\n\n## Section\n\n## المصادر المعتمدة\n",
                encoding="utf-8",
            )

            encoded_arabic = urllib.parse.quote("المصادر-المعتمدة")
            readme = root / "README.md"
            readme.write_text(
                "## المصادر المعتمدة\n\n"
                "- [Arabic same-file](#المصادر-المعتمدة)\n"
                f"- [Arabic percent-encoded](#{encoded_arabic})\n"
                "- [Cross-file duplicate](guide.md#section-1)\n"
                f"- [Cross-file Arabic encoded](guide.md#{encoded_arabic})\n",
                encoding="utf-8",
            )

            stats = verify_course.Stats()
            errors: list[str] = []
            cache: dict[pathlib.Path, set[str]] = {}
            verify_course.verify_relative_links(
                readme,
                readme.read_text(encoding="utf-8"),
                root,
                stats,
                errors,
                heading_cache=cache,
            )
            self.assertEqual(errors, [])
            self.assertEqual(stats.links_checked, 4)
            self.assertIn(readme.resolve(), cache)
            self.assertIn(target_md.resolve(), cache)

    def test_broken_same_file_and_cross_file_anchors_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            other = root / "other.md"
            other.write_text("# Other\n\n## Real Heading\n", encoding="utf-8")

            readme = root / "README.md"
            readme.write_text(
                "# Main\n\n"
                "- [Missing same-file](#does-not-exist)\n"
                "- [Missing cross-file](other.md#wrong-heading)\n"
                "- [Empty fragment](#)\n"
                "- [Missing file](missing.md#heading)\n",
                encoding="utf-8",
            )

            stats = verify_course.Stats()
            errors: list[str] = []
            verify_course.verify_relative_links(
                readme,
                readme.read_text(encoding="utf-8"),
                root,
                stats,
                errors,
            )
            self.assertEqual(len(errors), 4)
            self.assertTrue(any("broken anchor link '#does-not-exist'" in e for e in errors))
            self.assertTrue(any("broken anchor link 'other.md#wrong-heading'" in e for e in errors))
            self.assertTrue(any("broken anchor link '#'" in e for e in errors))
            self.assertTrue(any("broken relative link 'missing.md#heading'" in e for e in errors))



class TestUnclosedFencedBlocks(unittest.TestCase):
    def test_extract_fenced_blocks_reports_unclosed_fence_with_start_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "README.md"
            text = "# Title\n\nIntro line\n\n```rust\nfn main() {}\n"
            errors: list[str] = []

            blocks = verify_course.extract_fenced_blocks(md, text, errors=errors, repo_root=root)
            self.assertEqual(blocks, [])
            self.assertEqual(len(errors), 1)
            self.assertIn("README.md:5: unclosed fenced code block", errors[0])

    def test_main_fails_on_unclosed_fence_in_standard_and_miri_only_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "README.md"
            readme.write_text("# Title\n\n```rust\nfn main() {}\n", encoding="utf-8")

            stdout_std, stderr_std = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_std), contextlib.redirect_stderr(stderr_std):
                rc_standard = verify_course.main(["--root", str(root)])

            stdout_miri, stderr_miri = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_miri), contextlib.redirect_stderr(stderr_miri):
                rc_miri_only = verify_course.main(["--root", str(root), "--miri-only"])

            self.assertEqual(rc_standard, 1)
            self.assertEqual(rc_miri_only, 1)
            self.assertIn("README.md:3: unclosed fenced code block", stderr_std.getvalue())
            self.assertIn("README.md:3: unclosed fenced code block", stderr_miri.getvalue())



class TestPolicyScansAndRegexBoundaries(unittest.TestCase):
    def test_collect_policy_extra_files_includes_rs_and_workflows_excludes_target_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "مصادر.txt").write_text("- Source\n", encoding="utf-8")
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "demo" / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
            (root / "examples" / "demo" / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (root / "examples" / "target" / "debug").mkdir(parents=True)
            (root / "examples" / "target" / "debug" / "generated.rs").write_text("// target\n", encoding="utf-8")
            (root / "exercises" / "ex1" / "src").mkdir(parents=True)
            (root / "exercises" / "ex1" / "src" / "lib.rs").write_text("pub fn ex() {}\n", encoding="utf-8")
            (root / "exercises" / ".git").mkdir(parents=True)
            (root / "exercises" / ".git" / "ignored.rs").write_text("// git\n", encoding="utf-8")
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
            (root / ".github" / "workflows" / "extra.yaml").write_text("name: Extra\n", encoding="utf-8")

            extra = verify_course.collect_policy_extra_files(root)
            rels = {p.relative_to(root).as_posix() for p in extra}

            self.assertIn("مصادر.txt", rels)
            self.assertIn("examples/demo/Cargo.toml", rels)
            self.assertIn("examples/demo/src/lib.rs", rels)
            self.assertIn("exercises/ex1/src/lib.rs", rels)
            self.assertIn(".github/workflows/ci.yml", rels)
            self.assertIn(".github/workflows/extra.yaml", rels)
            self.assertNotIn("examples/target/debug/generated.rs", rels)
            self.assertNotIn("exercises/.git/ignored.rs", rels)

    def test_rs_and_workflow_policy_violations_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "demo" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_file.write_text(
                '#[cfg(target_os = "wasi")]\n'
                "pub fn bad_wasi() {}\n"
                "// use bevy::prelude::*;\n",
                encoding="utf-8",
            )

            wf_file = root / ".github" / "workflows" / "ci.yml"
            wf_file.parent.mkdir(parents=True)
            wf_file.write_text(
                "steps:\n"
                "  - run: rustup target add wasm32-wasi\n"
                "  - run: cargo check -p wgpu\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_course_exclusions(
                rs_file, rs_file.read_text(encoding="utf-8"), root, errors
            )
            verify_course.verify_course_exclusions(
                wf_file, wf_file.read_text(encoding="utf-8"), root, errors
            )

            self.assertTrue(any("examples/demo/src/lib.rs:1" in e and "wasi" in e for e in errors))
            self.assertTrue(any("examples/demo/src/lib.rs:3" in e and "bevy" in e for e in errors))
            self.assertTrue(any(".github/workflows/ci.yml:2" in e and "wasm32" in e for e in errors))
            self.assertTrue(any(".github/workflows/ci.yml:2" in e and "wasi" in e for e in errors))
            self.assertTrue(any(".github/workflows/ci.yml:3" in e and "wgpu" in e for e in errors))

    def test_benign_wasi_and_gamedev_substrings_do_not_trigger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "demo" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_file.write_text(
                "pub fn check_benign() {\n"
                "    let wasit_code = 1;\n"
                "    let kawasi = wasit_code + 1;\n"
                "    let swasiland_note = kawasi;\n"
                "    let _bevyish = swasiland_note;\n"
                "    let _wgpu_notes = _bevyish;\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_course_exclusions(
                rs_file, rs_file.read_text(encoding="utf-8"), root, errors
            )
            self.assertEqual(errors, [])

    def test_collect_markdown_files_includes_crate_readmes_in_doc_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text("# Root\n", encoding="utf-8")
            (root / "examples" / "README.md").parent.mkdir(parents=True)
            (root / "examples" / "README.md").write_text("# Examples\n", encoding="utf-8")
            (root / "examples" / "crate-b").mkdir(parents=True)
            (root / "examples" / "crate-b" / "README.md").write_text("# Crate B\n", encoding="utf-8")
            (root / "examples" / "crate-a").mkdir(parents=True)
            (root / "examples" / "crate-a" / "README.md").write_text("# Crate A\n", encoding="utf-8")
            (root / "exercises" / "ex-02").mkdir(parents=True)
            (root / "exercises" / "ex-02" / "README.md").write_text("# Ex 02\n", encoding="utf-8")
            (root / "exercises" / "ex-01").mkdir(parents=True)
            (root / "exercises" / "ex-01" / "README.md").write_text("# Ex 01\n", encoding="utf-8")
            (root / "level-01").mkdir(parents=True)
            (root / "level-01" / "README.md").write_text("# Level 1 Standalone\n", encoding="utf-8")
            (root / "level-01" / "01-intro.md").write_text("# Lesson 1\n", encoding="utf-8")

            doc_files, lessons = verify_course.collect_markdown_files(root)
            doc_rels = [p.relative_to(root).as_posix() for p in doc_files]
            lesson_rels = [p.relative_to(root).as_posix() for p in lessons]

            self.assertEqual(
                doc_rels,
                [
                    "README.md",
                    "examples/README.md",
                    "examples/crate-a/README.md",
                    "examples/crate-b/README.md",
                    "exercises/ex-01/README.md",
                    "exercises/ex-02/README.md",
                    "level-01/README.md",
                ],
            )
            self.assertEqual(lesson_rels, ["level-01/01-intro.md"])

    def test_level_readme_policy_and_relative_links_are_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            level_dir = root / "level-01-foundations"
            level_dir.mkdir(parents=True)
            (level_dir / "01-intro.md").write_text("# Intro\n", encoding="utf-8")
            level_readme = level_dir / "README.md"
            level_readme.write_text(
                "# Level 1\n"
                "- [Valid](./01-intro.md)\n"
                "- [Broken](./missing.md)\n"
                "Avoid rusqlite and wasm32 here.\n",
                encoding="utf-8",
            )

            stats = verify_course.Stats()
            errors: list[str] = []
            text = level_readme.read_text(encoding="utf-8")
            verify_course.verify_relative_links(level_readme, text, root, stats, errors)
            verify_course.verify_course_exclusions(level_readme, text, root, errors)

            self.assertEqual(stats.links_checked, 2)
            self.assertTrue(
                any("level-01-foundations/README.md:3: broken relative link './missing.md'" in e for e in errors)
            )
            self.assertTrue(
                any("level-01-foundations/README.md:4" in e and "rusqlite" in e for e in errors)
            )
            self.assertTrue(
                any("level-01-foundations/README.md:4" in e and "wasm32" in e for e in errors)
            )
            self.assertTrue(
                all("Level 1 lesson" not in e for e in errors)
            )

    def test_collect_policy_extra_files_includes_sh_and_excludes_target_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "scripts").mkdir(parents=True)
            (root / "scripts" / "check.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            (root / "examples" / "demo").mkdir(parents=True)
            (root / "examples" / "demo" / "verify_formal.sh").write_text(
                "#!/usr/bin/env bash\n", encoding="utf-8"
            )
            (root / "examples" / "target" / "debug").mkdir(parents=True)
            (root / "examples" / "target" / "debug" / "gen.sh").write_text(
                "#!/usr/bin/env bash\n", encoding="utf-8"
            )
            (root / ".git" / "hooks").mkdir(parents=True)
            (root / ".git" / "hooks" / "pre-commit.sh").write_text(
                "#!/usr/bin/env bash\n", encoding="utf-8"
            )

            extra = verify_course.collect_policy_extra_files(root)
            rels = {p.relative_to(root).as_posix() for p in extra}

            self.assertIn("scripts/check.sh", rels)
            self.assertIn("examples/demo/verify_formal.sh", rels)
            self.assertNotIn("examples/target/debug/gen.sh", rels)
            self.assertNotIn(".git/hooks/pre-commit.sh", rels)

    def test_sh_and_crate_readme_policy_violations_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sh_file = root / "examples" / "demo" / "verify.sh"
            sh_file.parent.mkdir(parents=True)
            sh_file.write_text(
                "#!/usr/bin/env bash\n"
                "rustup target add wasm32-unknown-unknown\n"
                "cargo run -p tauri-demo\n",
                encoding="utf-8",
            )

            crate_readme = root / "examples" / "demo" / "README.md"
            crate_readme.write_text(
                "# Demo Crate\n"
                "Do not use rusqlite or bevy here.\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_course_exclusions(
                sh_file, sh_file.read_text(encoding="utf-8"), root, errors
            )
            verify_course.verify_course_exclusions(
                crate_readme, crate_readme.read_text(encoding="utf-8"), root, errors
            )

            self.assertTrue(any("examples/demo/verify.sh:2" in e and "wasm32" in e for e in errors))
            self.assertTrue(any("examples/demo/verify.sh:3" in e and "tauri" in e for e in errors))
            self.assertTrue(
                any("examples/demo/README.md:2" in e and "rusqlite" in e for e in errors)
            )
            self.assertTrue(any("examples/demo/README.md:2" in e and "bevy" in e for e in errors))

    def test_windows_internals_and_macos_xnu_violations_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-10-os-nostd-and-ebpf" / "99-policy.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "# Policy Test\n"
                "Deep dive into Windows Internals, ntdll, and ntoskrnl.\n"
                "Crates: winapi, windows-sys, windows-rs.\n"
                "Kernel: macOS XNU, xnu, mach_msg, IOKit, kext, and macOS internals.\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_course_exclusions(
                lesson, lesson.read_text(encoding="utf-8"), root, errors
            )

            for term in (
                "Windows Internals",
                "ntdll",
                "ntoskrnl",
                "winapi",
                "windows-sys",
                "windows-rs",
            ):
                self.assertTrue(
                    any("forbidden Windows Internals reference" in e and term in e for e in errors),
                    f"expected Windows Internals violation for {term!r}, got: {errors}",
                )
            for term in ("macOS XNU", "xnu", "mach_msg", "IOKit", "kext", "macOS internals"):
                self.assertTrue(
                    any("forbidden macOS XNU reference" in e and term in e for e in errors),
                    f"expected macOS XNU violation for {term!r}, got: {errors}",
                )

    def test_benign_win32_pe_and_os_substrings_do_not_trigger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "06-utf8-strings-and-os-paths.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "# Path Notes\n"
                "On Windows, Win32 path parsing differs from POSIX.\n"
                "See [Microsoft PE/COFF spec](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).\n"
                "macOS uses Mach-O binaries; benign tokens: xnuish, kextless, my_iokit_note.\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_course_exclusions(
                lesson, lesson.read_text(encoding="utf-8"), root, errors
            )
            self.assertEqual(errors, [])

    def test_readme_out_of_scope_disclaimer_exempts_wasm_windows_and_macos_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "README.md"
            readme.write_text(
                "# Root\n"
                "- **خارج النطاق (مستبعَد صراحةً):** تطوير الويب عبر `WebAssembly`، وداخليات أنظمة `Windows Internals` و`macOS XNU`.\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_course_exclusions(
                readme, readme.read_text(encoding="utf-8"), root, errors
            )
            self.assertEqual(errors, [])

            readme_bad = root / "README.md"
            readme_bad.write_text(
                "# Root\n"
                "- **خارج النطاق (مستبعَد صراحةً):** `WebAssembly`، `Windows Internals`، `macOS XNU`، `ntdll`، `kext`.\n"
                "Body mentioning Windows Internals and macOS XNU outside disclaimer.\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_course_exclusions(
                readme_bad, readme_bad.read_text(encoding="utf-8"), root, bad_errors
            )
            self.assertTrue(any("README.md:2" in e and "ntdll" in e for e in bad_errors))
            self.assertTrue(any("README.md:2" in e and "kext" in e for e in bad_errors))
            self.assertTrue(any("README.md:3" in e and "Windows Internals" in e for e in bad_errors))
            self.assertTrue(any("README.md:3" in e and "macOS XNU" in e for e in bad_errors))



class TestCompanionCrateLinks(unittest.TestCase):
    def test_lesson_with_valid_examples_link_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "level-06-web-security" / "src" / "modern_auth.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-06-web-and-application-security" / "01b-modern-auth.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# 6.1ب\n\n"
                "راجع التنفيذ المرجعي في "
                "[`modern_auth.rs`](../examples/level-06-web-security/src/modern_auth.rs).\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_companion_crate_links(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_lesson_with_valid_exercises_link_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn starter() {}\n", encoding="utf-8")

            lesson = root / "level-06-web-and-application-security" / "01b-modern-auth.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# 6.1ب\n\n"
                "طبّق التمارين في "
                "[`modern_auth.rs`](../exercises/ex-06-web-security/src/modern_auth.rs).\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_companion_crate_links(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_lesson_without_companion_link_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            other = root / "level-06-web-and-application-security" / "01-auth.md"
            other.parent.mkdir(parents=True)
            other.write_text("# 6.1\n", encoding="utf-8")

            lesson = root / "level-06-web-and-application-security" / "01b-modern-auth.md"
            text = "# 6.1ب\n\nيُكمِّل هذا الدرس [الدرس 6.1](01-auth.md).\n"
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_companion_crate_links(lesson, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("level-06-web-and-application-security/01b-modern-auth.md", errors[0])
            self.assertIn("examples/", errors[0])
            self.assertIn("exercises/", errors[0])

    def test_lesson_with_examples_link_only_inside_fenced_code_block_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "level-06-web-security" / "src" / "modern_auth.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-06-web-and-application-security" / "01b-modern-auth.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# 6.1ب\n\n"
                "```markdown\n"
                "[`modern_auth.rs`](../examples/level-06-web-security/src/modern_auth.rs)\n"
                "```\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_companion_crate_links(lesson, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("outside fenced code blocks", errors[0])



class TestRustBlockLengthGuardrail(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, lines: list[str], start_line: int = 10) -> verify_course.CodeBlock:
        lesson = root / "level-05-web-and-databases" / "01c-graphql-in-rust-and-security.md"
        lesson.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=start_line,
            fence_len=3,
            info="rust",
            body="\n".join(lines),
        )

    def test_block_at_exact_limit_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lines = [f"let x_{i} = {i};" for i in range(verify_course.DEFAULT_MAX_RUST_BLOCK_LINES)]
            block = self._make_block(root, lines)
            errors: list[str] = []
            verify_course.verify_rust_block_length(block, root, errors)
            self.assertEqual(errors, [])

    def test_block_exceeding_limit_fails_with_file_and_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lines = [f"let x_{i} = {i};" for i in range(verify_course.DEFAULT_MAX_RUST_BLOCK_LINES + 1)]
            block = self._make_block(root, lines, start_line=42)
            errors: list[str] = []
            verify_course.verify_rust_block_length(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("level-05-web-and-databases/01c-graphql-in-rust-and-security.md:42", errors[0])
            self.assertEqual(verify_course.DEFAULT_MAX_RUST_BLOCK_LINES, 45)
            self.assertIn(f"{verify_course.DEFAULT_MAX_RUST_BLOCK_LINES + 1} lines", errors[0])
            self.assertIn(f"{verify_course.DEFAULT_MAX_RUST_BLOCK_LINES} lines", errors[0])

    def test_external_skipped_block_also_enforced_by_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            big_external = "\n".join(
                ["// [خارجي: يتطلب async-graphql]", "fn demo() {"]
                + [f"    let _v{i} = {i};" for i in range(103)]
                + ["}"]
            )
            lesson.write_text(
                "# 5.99\n\n"
                "> **خريطة الدرس:** خريطة موجزة.\n\n"
                "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                "## مثال عملي\n\n"
                "شرح تمهيدي قبل أول شيفرة.\n\n"
                "```rust\n"
                "let _intro = 1;\n"
                "```\n\n"
                "نلاحظ أن المتغير `_intro` يوضّح البنية الأساسية.\n\n"
                "### خطأ قريب\n\n"
                "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                "## خطأ شائع\n\n"
                "## توقّع النتيجة\n\n"
                "## تحدي\n\n"
                "<details><summary>الحل</summary>ok</details>\n\n"
                "## ملحق: تحصين\n\n"
                "فقرة أولى توضيحية.\n"
                "فقرة ثانية توضيحية.\n"
                "فقرة ثالثة توضيحية.\n\n"
                f"```rust\n{big_external}\n```\n\n"
                "شرح مختصر للمثال المطوّل.\n\n"
                "---\n\n"
                "- نقطة أولى.\n"
                "- نقطة ثانية.\n\n"
                "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n",
                encoding="utf-8",
            )
            rc_fail = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_fail, 1)
            rc_disabled = verify_course.main(["--root", str(root), "--max-rust-block-lines", "0"])
            self.assertEqual(rc_disabled, 0)



class TestConsecutiveRustBlockWallsGuardrail(unittest.TestCase):
    def _rust_block_lines(self, count: int, prefix: str = "x") -> str:
        body = "\n".join(f"    let _{prefix}{i} = {i};" for i in range(max(count - 2, 1)))
        return f"```rust\nfn main() {{\n{body}\n}}\n```"

    def _wrap_lesson(self, body: str) -> str:
        return (
            "# 5.99\n\n"
            "> **خريطة الدرس:** خريطة موجزة.\n\n"
            "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
            "## مثال عملي\n\n"
            f"{body}\n\n"
            "### خطأ قريب\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "## خطأ شائع\n\n"
            "## توقّع النتيجة\n\n"
            "## تحدي\n\n"
            "<details><summary>الحل</summary>ok</details>\n\n"
            "## ملحق: تحصين\n\n"
            "تفاصيل متقدّمة.\n\n"
            "---\n\n"
            "- نقطة أولى.\n"
            "- نقطة ثانية.\n\n"
            "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n"
        )

    def test_interleaved_substantive_prose_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                f"{self._rust_block_lines(60, 'a')}\n\n"
                "### نقطة فحص\n\n"
                "- **الثابت الأول:** يتحقق من الحد الأقصى قبل التخصيص.\n"
                "- **الثابت الثاني:** يرفض المدخلات الفارغة مبكرًا.\n"
                "- **متى يفشل؟** عند تجاوز الميزانية المحددة.\n\n"
                f"{self._rust_block_lines(60, 'b')}"
            )
            blocks = [
                b for b in verify_course.extract_fenced_blocks(lesson, text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_consecutive_rust_block_walls(lesson, text, blocks, root, errors)
            self.assertEqual(errors, [])

    def test_stacked_blocks_with_heading_and_short_prose_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                f"{self._rust_block_lines(60, 'a')}\n\n"
                "### الجزء الثاني\n\n"
                "جملة واحدة فقط لا تكفي لكسر جدار الكود.\n\n"
                f"{self._rust_block_lines(60, 'b')}"
            )
            blocks = [
                b for b in verify_course.extract_fenced_blocks(lesson, text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_consecutive_rust_block_walls(lesson, text, blocks, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("level-05-web-and-databases/99-demo.md:", errors[0])
            self.assertIn("2 blocks", errors[0])
            self.assertIn("120 lines", errors[0])
            self.assertIn("100 lines", errors[0])
            self.assertIn("3 substantive prose lines", errors[0])

    def test_non_rust_fence_and_table_separator_do_not_count_as_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                f"{self._rust_block_lines(55, 'a')}\n\n"
                "```text\nline 1\nline 2\nline 3\nline 4\n```\n\n"
                "| الحقل | القيمة |\n"
                "| --- | --- |\n"
                "| الحد | 100 |\n\n"
                f"{self._rust_block_lines(55, 'b')}"
            )
            blocks = [
                b for b in verify_course.extract_fenced_blocks(lesson, text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_consecutive_rust_block_walls(lesson, text, blocks, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("110 lines", errors[0])

    def test_stacked_blocks_at_exact_limit_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                f"{self._rust_block_lines(50, 'a')}\n\n"
                "### تابع\n\n"
                f"{self._rust_block_lines(50, 'b')}"
            )
            blocks = [
                b for b in verify_course.extract_fenced_blocks(lesson, text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_consecutive_rust_block_walls(lesson, text, blocks, root, errors)
            self.assertEqual(errors, [])

    def test_external_skipped_blocks_enforced_and_cli_disable_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            ext_a = "\n".join(
                ["// [خارجي: يتطلب axum]", "fn demo_a() {"]
                + [f"    let _a{i} = {i};" for i in range(53)]
                + ["}"]
            )
            ext_b = "\n".join(
                ["// [خارجي: يتطلب axum]", "fn demo_b() {"]
                + [f"    let _b{i} = {i};" for i in range(53)]
                + ["}"]
            )
            lesson.write_text(
                self._wrap_lesson(
                    "شرح تمهيدي قبل أول شيفرة.\n\n"
                    "```rust\n"
                    "let _intro = 1;\n"
                    "```\n\n"
                    "يبيّن هذا السطر التهيئة الأساسية.\n\n"
                    "## ملحق: مثال مطوّل\n\n"
                    "سطر تمهيدي أول.\n"
                    "سطر تمهيدي ثانٍ.\n"
                    "سطر تمهيدي ثالث.\n\n"
                    f"```rust\n{ext_a}\n```\n\n"
                    "شرح قصير لما ينفّذه الجزء الأول.\n\n"
                    "### متابعة\n\n"
                    "سطر واحد.\n\n"
                    f"```rust\n{ext_b}\n```\n\n"
                    "شرح قصير لما ينفّذه الجزء الثاني."
                ),
                encoding="utf-8",
            )

            rc_fail = verify_course.main(["--root", str(root), "--max-rust-block-lines", "0"])
            self.assertEqual(rc_fail, 1)

            rc_disabled = verify_course.main(
                [
                    "--root",
                    str(root),
                    "--max-rust-block-lines",
                    "0",
                    "--max-consecutive-rust-lines",
                    "0",
                ]
            )
            self.assertEqual(rc_disabled, 0)

            rc_relaxed_prose = verify_course.main(
                [
                    "--root",
                    str(root),
                    "--max-rust-block-lines",
                    "0",
                    "--min-interleaved-prose-lines",
                    "1",
                ]
            )
            self.assertEqual(rc_relaxed_prose, 0)



class TestLenMetaAndTableRowGuardrails(unittest.TestCase):
    def _minimal_lesson(self, preamble: str, body_extra: str = "") -> str:
        return (
            f"# 1.1\n\n{preamble}\n"
            "**خريطة الدرس:** خريطة موجزة.\n\n"
            f"## مثال عملي\n\n{body_extra}\n"
            "### خطأ قريب\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "## خطأ شائع\n\n"
            "## توقّع النتيجة\n\n"
            "## تحدي\n\n"
            "<details><summary>الحل</summary>ok</details>\n\n"
            "---\n\n"
            "- نقطة أولى.\n"
            "- نقطة ثانية.\n\n"
            "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n"
        )

    def test_opening_meta_announcement_before_roadmap_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._minimal_lesson("في هذا الدرس ستتعلّم كل شيء عن المتغيرات.\n")
            errors: list[str] = []
            verify_course.verify_len_structure(lesson, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("في هذا الدرس", errors[0])

    def test_direct_opening_and_body_phrase_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._minimal_lesson(
                "المتغير في Rust ثابت افتراضيًا.\n",
                body_extra="في هذا الدرس نستخدم هذا المثال فقط داخل المتن.\n",
            )
            errors: list[str] = []
            verify_course.verify_len_structure(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_readme_table_row_length_enforced_only_on_target_readmes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel_str in ("README.md", "examples/README.md", "exercises/README.md"):
                path = root / rel_str
                path.parent.mkdir(parents=True, exist_ok=True)
                exact = "| " + ("a" * (verify_course.DEFAULT_MAX_README_TABLE_ROW_CHARS - 4)) + " |"
                over = "| " + ("a" * (verify_course.DEFAULT_MAX_README_TABLE_ROW_CHARS - 3)) + " |"
                errors_ok: list[str] = []
                verify_course.verify_readme_table_row_length(path, f"{exact}\n", root, errors_ok)
                self.assertEqual(errors_ok, [])
                errors_fail: list[str] = []
                verify_course.verify_readme_table_row_length(path, f"{over}\n", root, errors_fail)
                self.assertEqual(len(errors_fail), 1)
                self.assertIn(f"{rel_str}:1", errors_fail[0])
                self.assertIn("601 chars", errors_fail[0])

            other = root / "level-01-foundations" / "README.md"
            other.parent.mkdir(parents=True, exist_ok=True)
            errors_other: list[str] = []
            verify_course.verify_readme_table_row_length(other, "| " + ("x" * 700) + " |\n", root, errors_other)
            self.assertEqual(errors_other, [])



class TestMarkdownBoldDelimiters(unittest.TestCase):
    def _check(self, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-09-networking-crypto-and-pqc" / "sample.md"
            md.parent.mkdir(parents=True, exist_ok=True)
            md.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_markdown_bold_delimiters(md, text, root, errors)
            return errors

    def test_glued_arabic_bold_before_backtick_quote_and_paren_fails(self) -> None:
        text = (
            "1. اعتمد **`sha2 0.11`** و**`hmac 0.13`**؛\n"
            '2. استخدم و**"قيمة"** هنا.\n'
            "3. تحقق من و**(شرط)** أيضًا.\n"
        )
        errors = self._check(text)
        self.assertEqual(len(errors), 3)
        self.assertIn(":1:", errors[0])
        self.assertIn("CommonMark 0.31.2 §6.2", errors[0])
        self.assertIn(":2:", errors[1])
        self.assertIn(":3:", errors[2])

    def test_valid_closing_bold_before_punctuation_passes(self) -> None:
        text = (
            "استخدم **نص**، ثم **foo**: وأيضًا **`code`**؛ و **\"مقتبس\"**.\n"
            "التحقق من **`sha2 0.11`** و **`hmac 0.13`**؛ و **`e_shstrndx < e_shnum`**.\n"
        )
        self.assertEqual(self._check(text), [])

    def test_inline_code_and_backslash_escapes_are_ignored(self) -> None:
        text = (
            "مثال داخل كود سطري: `و**foo**` وأيضًا ``و**`bar`**``.\n"
            "وهروب شرطة مائلة: و\\**`escaped`** و **`valid`**.\n"
        )
        self.assertEqual(self._check(text), [])

    def test_fenced_code_blocks_are_ignored(self) -> None:
        text = (
            "```markdown\n"
            "و**`hmac 0.13`**؛\n"
            "```\n"
            "نص عادي مع **`hmac 0.13`**؛\n"
        )
        self.assertEqual(self._check(text), [])

    def test_multiple_bold_spans_on_single_line_preserve_state(self) -> None:
        text = (
            "أولًا **`a`**؛ و**`b`**؛ و**`c`**، ثم **صحيح**: انتهى.\n"
        )
        errors = self._check(text)
        self.assertEqual(len(errors), 2)
        self.assertIn("`b`", errors[0])
        self.assertIn("`c`", errors[1])

    def test_main_enforces_glued_bold_lint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-09-networking-crypto-and-pqc" / "99-bold.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "# 9.99\n\n"
                "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                "## مثال عملي\n\n"
                "و**`hmac 0.13`**؛\n\n"
                "### خطأ قريب\n\n"
                "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                "## خطأ شائع\n\n"
                "## توقّع النتيجة\n\n"
                "## تحدي\n\n"
                "<details><summary>الحل</summary>ok</details>\n\n"
                "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n",
                encoding="utf-8",
            )
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(["--root", str(root)])
            self.assertEqual(rc, 1)
            self.assertIn("glued bold delimiter", stderr_buf.getvalue())



class TestDefaultAllLevelSourceUrls(unittest.TestCase):
    def test_verify_source_urls_defaults_to_all_12_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for level_num in range(1, 13):
                lesson = root / f"level-{level_num:02d}-topic" / "01-lesson.md"
                lesson.parent.mkdir(parents=True, exist_ok=True)
                text = "**المصادر:** Plain text without https link\n"
                lesson.write_text(text, encoding="utf-8")
                errors: list[str] = []
                verify_course.verify_source_urls(lesson, text, root, errors)
                self.assertEqual(
                    len(errors),
                    1,
                    f"expected default source URL enforcement for level-{level_num:02d}",
                )

    def test_main_enforces_level_12_source_urls_without_strict_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-12-formal-verification-and-capstone" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "# 12.1\n\n"
                "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                "## مثال عملي\n\n"
                "### خطأ قريب\n\n"
                "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                "## خطأ شائع\n\n"
                "## توقّع النتيجة\n\n"
                "## تحدي\n\n"
                "<details><summary>الحل</summary>ok</details>\n\n"
                "**المصادر:** The Rust Book (plain text)\n",
                encoding="utf-8",
            )
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(["--root", str(root)])
            self.assertEqual(rc, 1)
            self.assertIn("clickable https:// Markdown link", stderr_buf.getvalue())



class TestAdjacentFencedBlocksGuardrail(unittest.TestCase):
    def _wrap_lesson(self, body: str) -> str:
        return (
            "# 3.99\n\n"
            "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
            "## مثال عملي\n\n"
            f"{body}\n\n"
            "### خطأ قريب\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "## خطأ شائع\n\n"
            "## توقّع النتيجة\n\n"
            "## تحدي\n\n"
            "<details><summary>الحل</summary>ok</details>\n\n"
            "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n"
        )

    def test_zero_prose_pairs_across_languages_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                "```rust\nfn main() {}\n```\n\n"
                "```rust\nfn main() {}\n```\n\n"
                "جملة فاصلة واضحة.\n\n"
                "```toml\n[package]\nname = \"a\"\n```\n\n"
                "```toml\n[dependencies]\n```\n\n"
                "جملة فاصلة أخرى.\n\n"
                "```rust\nfn main() {}\n```\n\n"
                "```bash\ncargo test\n```"
            )
            blocks = verify_course.extract_fenced_blocks(lesson, text)
            errors: list[str] = []
            verify_course.verify_adjacent_fenced_blocks(lesson, text, blocks, root, errors)
            self.assertEqual(len(errors), 3)
            self.assertIn("(rust -> rust)", errors[0])
            self.assertIn("(toml -> toml)", errors[1])
            self.assertIn("(rust -> bash)", errors[2])

    def test_prose_or_heading_between_fenced_blocks_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling" / "02-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                "```rust\nfn main() {}\n```\n\n"
                "يشرح المقطع التالي أمر التشغيل:\n\n"
                "```bash\ncargo test\n```\n\n"
                "### تهيئة الاعتماديات\n\n"
                "```toml\n[dependencies]\n```"
            )
            blocks = verify_course.extract_fenced_blocks(lesson, text)
            errors: list[str] = []
            verify_course.verify_adjacent_fenced_blocks(lesson, text, blocks, root, errors)
            self.assertEqual(errors, [])

    def test_hr_or_details_wrapper_only_still_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling" / "03-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                "```toml\n[workspace]\n```\n\n"
                "---\n\n"
                "```bash\ncargo check\n```"
            )
            blocks = verify_course.extract_fenced_blocks(lesson, text)
            errors: list[str] = []
            verify_course.verify_adjacent_fenced_blocks(lesson, text, blocks, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("(toml -> bash)", errors[0])

    def test_main_enforces_adjacent_fenced_blocks_on_lessons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-03-tooling" / "04-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                self._wrap_lesson("```toml\n[package]\n```\n\n```bash\ncargo check\n```"),
                encoding="utf-8",
            )
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(["--root", str(root)])
            self.assertEqual(rc, 1)
            self.assertIn("adjacent fenced code blocks (toml -> bash)", stderr_buf.getvalue())



class TestLessonAndLevelReadmeTableRowGuardrail(unittest.TestCase):
    def test_lesson_and_level_readme_enforce_550_char_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel_str, expected_label in (
                ("level-06-web/01-auth.md", "lesson"),
                ("level-06-web/README.md", "level README"),
            ):
                path = root / rel_str
                path.parent.mkdir(parents=True, exist_ok=True)
                exact = "| " + ("a" * (verify_course.DEFAULT_MAX_LESSON_TABLE_ROW_CHARS - 4)) + " |"
                over = "| " + ("a" * (verify_course.DEFAULT_MAX_LESSON_TABLE_ROW_CHARS - 3)) + " |"

                errors_ok: list[str] = []
                verify_course.verify_lesson_table_row_length(path, f"{exact}\n", root, errors_ok)
                self.assertEqual(errors_ok, [])

                errors_fail: list[str] = []
                verify_course.verify_lesson_table_row_length(path, f"{over}\n", root, errors_fail)
                self.assertEqual(len(errors_fail), 1)
                self.assertIn(f"{rel_str}:1: {expected_label} table row has 551 chars", errors_fail[0])

    def test_fenced_pipe_lines_and_root_readme_ignored_by_lesson_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web" / "02-authz.md"
            lesson.parent.mkdir(parents=True)
            long_pipe = "| " + ("x" * 700) + " |"
            text = f"```markdown\n{long_pipe}\n```\n~~~\n{long_pipe}\n~~~\n"
            errors: list[str] = []
            verify_course.verify_lesson_table_row_length(lesson, text, root, errors)
            self.assertEqual(errors, [])

            root_readme = root / "README.md"
            verify_course.verify_lesson_table_row_length(root_readme, f"{long_pipe}\n", root, errors)
            self.assertEqual(errors, [])

    def test_closing_fence_with_trailing_whitespace_and_longer_fence_does_not_fail_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web" / "03-fence.md"
            lesson.parent.mkdir(parents=True)
            over = "| " + ("x" * 600) + " |"
            text = (
                "```rust\n"
                "fn main() {}\n"
                "```   \t\n"
                f"{over}\n"
                "~~~\n"
                "ignored\n"
                "~~~~  \n"
                f"{over}\n"
            )
            errors: list[str] = []
            verify_course.verify_lesson_table_row_length(lesson, text, root, errors)
            self.assertEqual(len(errors), 2)
            self.assertIn(":4:", errors[0])
            self.assertIn(":8:", errors[1])

    def test_main_enforces_lesson_and_level_readme_table_limits_and_cli_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            level_readme = root / "level-06-web" / "README.md"
            level_readme.parent.mkdir(parents=True)
            over_row = "| " + ("a" * 548) + " |"
            level_readme.write_text(
                f"# Level 6\n\n| Col |\n| --- |\n{over_row}\n",
                encoding="utf-8",
            )
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc_fail = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_fail, 1)
            self.assertIn("level-06-web/README.md:5: level README table row", stderr_buf.getvalue())

            stdout_ok, stderr_ok = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_ok), contextlib.redirect_stderr(stderr_ok):
                rc_relaxed = verify_course.main(
                    ["--root", str(root), "--max-lesson-table-row-chars", "600"]
                )
            self.assertEqual(rc_relaxed, 0)

            stdout_off, stderr_off = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_off), contextlib.redirect_stderr(stderr_off):
                rc_disabled = verify_course.main(
                    ["--root", str(root), "--max-lesson-table-row-chars", "0"]
                )
            self.assertEqual(rc_disabled, 0)



class TestHeadingTableSpacingGuardrail(unittest.TestCase):
    def test_heading_immediately_before_table_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-04-concurrency-and-tokio" / "05-demo.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "## المقارنة\n"
                "| العنصر | الوصف |\n"
                "| --- | --- |\n"
                "| A | B |\n"
            )
            errors: list[str] = []
            verify_course.verify_heading_table_spacing(lesson, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("level-04-concurrency-and-tokio/05-demo.md:1-2", errors[0])

    def test_blank_line_prose_and_fenced_blocks_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "README.md"
            text = (
                "## جدول صحيح\n\n"
                "| العنصر | الوصف |\n"
                "| --- | --- |\n"
                "| A | B |\n\n"
                "```markdown\n"
                "## عنوان داخل كود\n"
                "| عمود |\n"
                "```\n\n"
                "~~~markdown\n"
                "### عنوان داخل tilde\n"
                "| عمود |\n"
                "~~~\n"
            )
            errors: list[str] = []
            verify_course.verify_heading_table_spacing(readme, text, root, errors)
            self.assertEqual(errors, [])

    def test_main_enforces_heading_table_spacing_across_markdown_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "README.md"
            readme.write_text(
                "# Title\n\n"
                "## الجدول\n"
                "| عمود |\n"
                "| --- |\n"
                "| قيمة |\n",
                encoding="utf-8",
            )
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(["--root", str(root)])
            self.assertEqual(rc, 1)
            self.assertIn("README.md:3-4: Markdown heading is immediately followed", stderr_buf.getvalue())

    def test_closing_fence_with_trailing_spaces_tabs_and_longer_fence_still_detects_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-04-concurrency-and-tokio" / "06-fence.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "```rust\n"
                "fn main() {}\n"
                "```  \t \n"
                "## عنوان بعد السياج\n"
                "| عمود |\n"
                "~~~text\n"
                "## داخل سياج\n"
                "| صف |\n"
                "~~~~\t\n"
                "### عنوان ثانٍ\n"
                "| صف ثانٍ |\n"
            )
            errors: list[str] = []
            verify_course.verify_heading_table_spacing(lesson, text, root, errors)
            self.assertEqual(len(errors), 2)
            self.assertIn(":4-5:", errors[0])
            self.assertIn(":10-11:", errors[1])



class TestCommonMarkFenceAndCommentHelpers(unittest.TestCase):
    def test_parse_fence_open_and_close_commonmark_edge_cases(self) -> None:
        self.assertEqual(verify_course._parse_fence_open("   ```rust,no_run"), ("`", 3, "rust,no_run"))
        self.assertEqual(verify_course._parse_fence_open("~~~~markdown `ok`"), ("~", 4, "markdown `ok`"))
        # CommonMark forbids backticks in backtick fence info strings.
        self.assertIsNone(verify_course._parse_fence_open("```inline```"))
        self.assertTrue(verify_course._is_fence_close("```   \t", "`", 3))
        self.assertTrue(verify_course._is_fence_close("`````  ", "`", 3))
        self.assertFalse(verify_course._is_fence_close("``", "`", 3))
        self.assertFalse(verify_course._is_fence_close("``` extra", "`", 3))
        self.assertFalse(verify_course._is_fence_close("~~~", "`", 3))

    def test_strip_line_comments_preserves_strings_raw_strings_chars_lifetimes_and_strips_nested_blocks(self) -> None:
        code = (
            "fn demo<'a, 'static_like>(s: &'a str) {\n"
            '    let u1 = "https://example.com//path"; // real comment\n'
            '    let u2 = r#"https://raw.example.com/*not comment*/"#;\n'
            '    let u3 = br#"http://bytes//ok"#;\n'
            '    let u4 = cr#"http://cstr//ok"#;\n'
            '    let u5 = b"b//ok"; let u6 = c"c//ok";\n'
            "    let slash = '/'; let quote = '\\''; let bslash = b'/';\n"
            "    let x = 1 /* outer /* nested */ still comment */ + 2;\n"
            "}\n"
        )
        stripped = verify_course.strip_line_comments(code)
        self.assertIn('"https://example.com//path"', stripped)
        self.assertNotIn("real comment", stripped)
        self.assertIn('r#"https://raw.example.com/*not comment*/"#', stripped)
        self.assertIn('br#"http://bytes//ok"#', stripped)
        self.assertIn('cr#"http://cstr//ok"#', stripped)
        self.assertIn('b"b//ok"', stripped)
        self.assertIn('c"c//ok"', stripped)
        self.assertIn("'/'", stripped)
        self.assertIn("'\\''", stripped)
        self.assertIn("b'/'", stripped)
        self.assertIn("&'a str", stripped)
        self.assertNotIn("nested", stripped)
        self.assertNotIn("still comment", stripped)
        self.assertIn("let x = 1", stripped)
        self.assertIn("+ 2;", stripped)
        # Line count is preserved.
        self.assertEqual(len(stripped.splitlines()), len(code.splitlines()))



class TestCourseExclusionsAndStandaloneFraming(unittest.TestCase):
    def test_all_forbidden_policy_regexes_match_and_ignore_benign_words(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            forbidden_samples = [
                ("wasm-bindgen", "WebAssembly"),
                ("wasm32", "WebAssembly"),
                ("wasi", "WebAssembly"),
                ("WebAssembly", "WebAssembly"),
                ("wasm-pack", "WebAssembly"),
                ("wasmtime", "WebAssembly"),
                ("wasmer", "WebAssembly"),
                ("wasm-opt", "WebAssembly"),
                ("wasm-tools", "WebAssembly"),
                ("bevy", "Game Development"),
                ("wgpu", "Game Development"),
                ("ggez", "Game Development"),
                ("macroquad", "Game Development"),
                ("fyrox", "Game Development"),
                ("tauri", "Desktop GUI"),
                ("gtk4", "Desktop GUI"),
                ("relm4", "Desktop GUI"),
                ("iced", "Desktop GUI"),
                ("egui", "Desktop GUI"),
                ("eframe", "Desktop GUI"),
                ("slint", "Desktop GUI"),
                ("fltk", "Desktop GUI"),
                ("dioxus-desktop", "Desktop GUI"),
                ("rusqlite", "rusqlite"),
                ("Windows Internals", "Windows Internals"),
                ("ntdll", "Windows Internals"),
                ("ntoskrnl", "Windows Internals"),
                ("winapi", "Windows Internals"),
                ("windows-sys", "Windows Internals"),
                ("windows-rs", "Windows Internals"),
                ("macOS XNU", "macOS XNU"),
                ("xnu", "macOS XNU"),
                ("mach_msg", "macOS XNU"),
                ("iokit", "macOS XNU"),
                ("kext", "macOS XNU"),
            ]
            for term, expected_category in forbidden_samples:
                errors: list[str] = []
                verify_course.verify_course_exclusions(lesson, f"Use {term} here.\n", root, errors)
                self.assertEqual(len(errors), 1, f"expected 1 error for {term}, got {errors}")
                self.assertIn(expected_category, errors[0])

            benign = (
                "The sliced buffer noticed a splinter in wasit and linuxnu without fltk2.\n"
                "See The Rust Reference and The Rustonomicon for Linux syscalls.\n"
            )
            benign_errors: list[str] = []
            verify_course.verify_course_exclusions(lesson, benign, root, benign_errors)
            self.assertEqual(benign_errors, [])

    def test_root_readme_out_of_scope_disclaimer_exemption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "README.md"
            disclaimer = (
                "- **خارج النطاق (مستبعَد صراحةً):** تطوير الويب عبر `WebAssembly`، "
                "وداخليات أنظمة `Windows Internals` و`macOS XNU`.\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_course_exclusions(readme, disclaimer, root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Non-disclaimer line in root README must still fail.
            bad_errors: list[str] = []
            verify_course.verify_course_exclusions(readme, "We teach WebAssembly and wasmtime.\n", root, bad_errors)
            self.assertEqual(len(bad_errors), 2)

    def test_standalone_framing_rejects_roadmap_only_and_allows_reference_citations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "README.md"
            ok_text = (
                "مرجع هندسي مستقل بالعربية؛ تُدرَج المراجع الأولية الرسمية "
                "(*The Rust Reference*، *The Rustonomicon*، *Rust Atomics and Locks*).\n"
                "- **خارطة طريق مطوّر Rust البصرية (دون إنترنت):** ملف [`rust.pdf`](rust.pdf).\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_standalone_framing(readme, ok_text, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_text = (
                "This repo is roadmap-only and not a standalone course.\n"
                "هذا المستودع هو خارطة طريق فقط وليس كورسًا مستقلًا.\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_standalone_framing(readme, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 4)
            self.assertTrue(all("non-standalone roadmap framing" in e for e in bad_errors))



class TestIndexAndManifestParity(unittest.TestCase):
    def _create_valid_repo(self, root: pathlib.Path) -> None:
        (root / "level-01-foundations").mkdir(parents=True)
        (root / "level-01-foundations" / "01-intro.md").write_text("# 1.1\n", encoding="utf-8")
        (root / "level-01-foundations" / "README.md").write_text(
            "## المنهج المرتّب (1 درس)\n\n"
            "| 1.1 | [Intro](./01-intro.md) |\n",
            encoding="utf-8",
        )
        (root / "README.md").write_text(
            "مرجع في **1 درسًا**.\n"
            "1. [1.1](level-01-foundations/01-intro.md)\n",
            encoding="utf-8",
        )
        (root / "examples" / "demo-crate").mkdir(parents=True)
        (root / "examples" / "demo-crate" / "Cargo.toml").write_text(
            '[package]\nname = "demo-crate"\n', encoding="utf-8"
        )
        (root / "examples" / "Cargo.toml").write_text(
            '[workspace]\nmembers = [\n    "demo-crate",\n]\n', encoding="utf-8"
        )
        (root / "examples" / "README.md").write_text(
            "## محتوى مساحة العمل (1 حزمة)\n\n| **`demo-crate`** |\n", encoding="utf-8"
        )
        (root / "exercises" / "ex-01-demo").mkdir(parents=True)
        (root / "exercises" / "ex-01-demo" / "Cargo.toml").write_text(
            '[package]\nname = "ex-01-demo"\n', encoding="utf-8"
        )
        (root / "exercises" / "Cargo.toml").write_text(
            '[workspace]\nmembers = [\n    "ex-01-demo",\n]\n', encoding="utf-8"
        )
        (root / "exercises" / "README.md").write_text(
            "| **`ex-01-demo`** |\n", encoding="utf-8"
        )

    def test_valid_index_and_manifest_parity_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_repo(root)
            errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, errors)
            self.assertEqual(errors, [])

    def test_detects_missing_lesson_links_and_count_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_repo(root)
            (root / "level-01-foundations" / "02-extra.md").write_text("# 1.2\n", encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, errors)
            self.assertTrue(any("README.md: index-parity lint: missing link to lesson 'level-01-foundations/02-extra.md'" in e for e in errors))
            self.assertTrue(any("declared lesson count (1) does not match lessons on disk (2)" in e for e in errors))
            self.assertTrue(any("level-01-foundations/README.md: index-parity lint: missing link to lesson '02-extra.md'" in e for e in errors))
            self.assertTrue(any("declared level lesson count (1) does not match lessons on disk (2)" in e for e in errors))

    def test_detects_manifest_and_workspace_readme_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_repo(root)
            # Stray crate on disk not in examples/Cargo.toml
            (root / "examples" / "orphan-crate").mkdir(parents=True)
            (root / "examples" / "orphan-crate" / "Cargo.toml").write_text('[package]\nname = "orphan-crate"\n', encoding="utf-8")
            # Member in exercises/Cargo.toml missing from exercises/README.md
            (root / "exercises" / "ex-02-missing").mkdir(parents=True)
            (root / "exercises" / "ex-02-missing" / "Cargo.toml").write_text('[package]\nname = "ex-02-missing"\n', encoding="utf-8")
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nmembers = [\n    "ex-01-demo",\n    "ex-02-missing",\n]\n',
                encoding="utf-8",
            )
            # Wrong declared crate count in examples/README.md
            (root / "examples" / "README.md").write_text(
                "## محتوى مساحة العمل (99 حزمة)\n\n| **`demo-crate`** |\n", encoding="utf-8"
            )
            errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, errors)
            self.assertTrue(any("orphan-crate" in e and "[workspace] members" in e for e in errors))
            self.assertTrue(any("ex-02-missing" in e and "exercises/README.md" in e for e in errors))
            self.assertTrue(any("declared crate count (99)" in e for e in errors))

    def test_index_parity_enforces_rl_snippet_externs_in_examples_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_repo(root)
            (root / "examples" / "rl-snippet-externs").mkdir(parents=True)
            (root / "examples" / "rl-snippet-externs" / "Cargo.toml").write_text(
                '[package]\nname = "rl-snippet-externs"\n',
                encoding="utf-8",
            )
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = [\n    "demo-crate",\n    "rl-snippet-externs",\n]\n',
                encoding="utf-8",
            )
            # Omitting `rl-snippet-externs` from examples/README.md must fail parity & count checks.
            (root / "examples" / "README.md").write_text(
                "## محتوى مساحة العمل (1 حزمة)\n\n| **`demo-crate`** |\n",
                encoding="utf-8",
            )
            missing_errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, missing_errors)
            self.assertTrue(
                any("rl-snippet-externs" in e and "examples/README.md" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("declared crate count (1)" in e and "(2)" in e for e in missing_errors),
                missing_errors,
            )

            # Listing all members including `rl-snippet-externs` with count 2 passes cleanly.
            (root / "examples" / "README.md").write_text(
                "## محتوى مساحة العمل (2 حزمة)\n\n"
                "| **`demo-crate`** |\n"
                "| **`rl-snippet-externs`** |\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_valid_sources_txt_header_and_level_headings_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_repo(root)
            (root / "مصادر.txt").write_text(
                "# مصادر دورة هندسة الأنظمة والأمن بلغة Rust (1 مستوى — 1 درسًا)\n\n"
                "## المصادر العامة والمرجعية\n"
                "- The Rust Reference — https://doc.rust-lang.org/reference/\n\n"
                "## المستوى 1: الأساسيات\n"
                "- The Book — https://doc.rust-lang.org/book/\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, errors)
            self.assertEqual(errors, [])

    def test_detects_sources_txt_header_and_level_heading_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_repo(root)
            (root / "level-02-domain").mkdir(parents=True)
            (root / "level-02-domain" / "01-types.md").write_text("# 2.1\n", encoding="utf-8")
            (root / "level-02-domain" / "README.md").write_text(
                "## المنهج المرتّب (1 درس)\n\n| 2.1 | [Types](./01-types.md) |\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                "مرجع في **2 درسًا**.\n"
                "1. [1.1](level-01-foundations/01-intro.md)\n"
                "2. [2.1](level-02-domain/01-types.md)\n",
                encoding="utf-8",
            )
            (root / "مصادر.txt").write_text(
                "# مصادر دورة هندسة الأنظمة والأمن بلغة Rust (12 مستوى — 99 درسًا)\n\n"
                "## المستوى 1: الأساسيات\n"
                "## المستوى 1: مكرر\n"
                "## المستوى 9: غير موجود\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, errors)
            self.assertTrue(any("مصادر.txt:1: index-parity lint: declared level count (12)" in e for e in errors))
            self.assertTrue(any("مصادر.txt:1: index-parity lint: declared lesson count (99)" in e for e in errors))
            self.assertTrue(any("duplicate heading for '## المستوى 1:'" in e for e in errors))
            self.assertTrue(any("missing level heading '## المستوى 2:'" in e for e in errors))
            self.assertTrue(any("unexpected level heading '## المستوى 9:'" in e for e in errors))

    def test_ex05_module_readme_parity_ignores_string_and_block_comment_pub_mod(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex05_lib = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            lvl5_readme = root / "level-05-web-and-databases" / "README.md"
            ex05_lib.parent.mkdir(parents=True, exist_ok=True)
            lvl5_readme.parent.mkdir(parents=True, exist_ok=True)
            ex05_lib.write_text(
                "pub mod real_mod;\n"
                "/* pub mod block_comment_mod; */\n"
                'const DECOY: &str = "pub mod string_literal_mod;";\n'
                'const RAW_DECOY: &str = r#"pub mod raw_string_mod;"#;\n',
                encoding="utf-8",
            )
            lvl5_readme.write_text("Module: `real_mod`\n", encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_ex05_module_readme_parity(root, errors)
            self.assertEqual(errors, [])



class TestLenProseBulletTakeawayAndPostTableGuardrails(unittest.TestCase):
    def _minimal_lesson(self, body: str, closing: str = "- خلاصة قصيرة.\n") -> str:
        return (
            "# عنوان الدرس\n\n"
            "> **خريطة الدرس:** خريطة مختصرة.\n\n"
            f"{body}\n\n"
            "## مثال عملي\n\n"
            "شرح موجز للفكرة قبل المثال.\n\n"
            "```rust\n"
            "// [خارجي: مثال]\n"
            "fn demo() {}\n"
            "```\n\n"
            "نلاحظ في هذا المثال بنية الدالة الفارغة.\n\n"
            "### خطأ قريب\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "## خطأ شائع\n\n"
            "## توقّع النتيجة\n\n"
            "## تحدي\n\n"
            "<details>\n<summary>الحل</summary>\n\nالحل.\n\n</details>\n\n"
            "> **تطبيق عملي:** راجع [المثال](../examples/demo/README.md).\n\n"
            "---\n\n"
            f"{closing}\n"
            "**المصادر:** [Rust Reference](https://doc.rust-lang.org/reference/) | [الرئيسية](../README.md)\n"
        )

    def test_bullet_length_boundary_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-test.md"
            lesson.parent.mkdir(parents=True)

            exact_bullet = "- " + ("a" * 498)  # 500 chars
            over_bullet = "- " + ("b" * 499)   # 501 chars
            fenced_bullet = "```text\n- " + ("c" * 700) + "\n```"
            footer_line = "- **المصادر:** " + ("d" * 700)

            lesson.write_text(
                f"{exact_bullet}\n{fenced_bullet}\n{footer_line}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_lesson_bullet_length(lesson, lesson.read_text(encoding="utf-8"), root, errors)
            self.assertEqual(errors, [])

            lesson.write_text(f"{exact_bullet}\n{over_bullet}\n", encoding="utf-8")
            errors_over: list[str] = []
            verify_course.verify_lesson_bullet_length(
                lesson, lesson.read_text(encoding="utf-8"), root, errors_over
            )
            self.assertEqual(len(errors_over), 1)
            self.assertIn("level-01-foundations/01-test.md:2", errors_over[0])
            self.assertIn("501 chars", errors_over[0])

            # Disabled with max_chars=0
            errors_disabled: list[str] = []
            verify_course.verify_lesson_bullet_length(
                lesson, lesson.read_text(encoding="utf-8"), root, errors_disabled, max_chars=0
            )
            self.assertEqual(errors_disabled, [])

    def test_prose_length_boundary_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain" / "01-prose.md"
            lesson.parent.mkdir(parents=True)

            exact_prose = "x" * 450
            over_prose = "y" * 451
            short_blockquote = "> **خريطة الدرس:** " + ("q" * 100)
            long_table = "| " + ("t" * 500) + " |"
            long_heading = "## " + ("h" * 500)
            long_html = "<summary>" + ("s" * 500) + "</summary>"
            long_footer = "**المصادر:** [Doc](https://example.com/" + ("u" * 500) + ")"
            long_fenced = "```text\n" + ("f" * 600) + "\n```"

            lesson.write_text(
                "\n".join(
                    [
                        exact_prose,
                        short_blockquote,
                        long_table,
                        long_heading,
                        long_html,
                        long_footer,
                        long_fenced,
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_lesson_prose_length(lesson, lesson.read_text(encoding="utf-8"), root, errors)
            self.assertEqual(errors, [])

            lesson.write_text(f"{exact_prose}\n\n{over_prose}\n", encoding="utf-8")
            errors_over: list[str] = []
            verify_course.verify_lesson_prose_length(
                lesson, lesson.read_text(encoding="utf-8"), root, errors_over
            )
            self.assertEqual(len(errors_over), 1)
            self.assertIn("level-02-domain/01-prose.md:3", errors_over[0])
            self.assertIn("451 chars", errors_over[0])

    def test_wrapped_multiline_prose_paragraph_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-09-crypto" / "04-fuzzing.md"
            lesson.parent.mkdir(parents=True)

            # Two wrapped lines joining to exactly 450 chars (224 + 1 space + 225) -> OK
            ok_text = ("a" * 224) + "\n" + ("b" * 225) + "\n"
            errors_ok: list[str] = []
            verify_course.verify_lesson_prose_length(lesson, ok_text, root, errors_ok)
            self.assertEqual(errors_ok, [])

            # Two wrapped lines joining to 451 chars -> flagged with line range 1-2
            over_text = ("a" * 225) + "\n" + ("b" * 225) + "\n"
            errors_over: list[str] = []
            verify_course.verify_lesson_prose_length(lesson, over_text, root, errors_over)
            self.assertEqual(len(errors_over), 1)
            self.assertIn("level-09-crypto/04-fuzzing.md:1-2", errors_over[0])
            self.assertIn("451 chars", errors_over[0])

            # Separated by blank line or heading -> treated as separate paragraphs -> OK
            split_text = ("a" * 225) + "\n\n" + ("b" * 225) + "\n## Heading\n" + ("c" * 225) + "\n"
            errors_split: list[str] = []
            verify_course.verify_lesson_prose_length(lesson, split_text, root, errors_split)
            self.assertEqual(errors_split, [])

    def test_blockquote_line_bullet_block_caps_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-sec" / "01-auth.md"
            lesson.parent.mkdir(parents=True)

            # Boundary pass: 450-char blockquote line (2 prefix + 448 chars), excluded quoted fence/table/footer
            exact_bq_line = "> " + ("a" * 448)  # 450 raw chars, 448 inner chars
            quoted_fence = "> ```bash\n> " + ("f" * 700) + "\n> ```"
            quoted_table = "> | " + ("t" * 700) + " |"
            quoted_heading = "> ### " + ("h" * 700)
            quoted_html = "> <summary>" + ("s" * 700) + "</summary>"
            quoted_footer = "> **المصادر:** " + ("u" * 700)
            ok_text = "\n".join(
                [exact_bq_line, quoted_fence, quoted_table, quoted_heading, quoted_html, quoted_footer]
            ) + "\n"
            errors_ok: list[str] = []
            verify_course.verify_blockquote_length(lesson, ok_text, root, errors_ok)
            self.assertEqual(errors_ok, [])

            # Single blockquote line over 450 chars (451 raw chars, 449 inner chars -> only line error)
            over_bq_line = "> " + ("b" * 449) + "\n"
            errors_line: list[str] = []
            verify_course.verify_blockquote_length(lesson, over_bq_line, root, errors_line)
            self.assertEqual(len(errors_line), 1)
            self.assertIn("level-06-sec/01-auth.md:1", errors_line[0])
            self.assertIn("blockquote line has 451 chars", errors_line[0])

            # Quoted bullet boundary: 500 chars OK, 501 chars flagged
            exact_qbullet = "> - " + ("c" * 496) + "\n"  # 500 raw chars, 498 inner chars
            errors_qb_ok: list[str] = []
            verify_course.verify_blockquote_length(lesson, exact_qbullet, root, errors_qb_ok)
            self.assertEqual(errors_qb_ok, [])

            over_qbullet = "> - " + ("d" * 497) + "\n"  # 501 raw chars, 499 inner chars
            errors_qb_over: list[str] = []
            verify_course.verify_blockquote_length(lesson, over_qbullet, root, errors_qb_over)
            self.assertEqual(len(errors_qb_over), 1)
            self.assertIn("quoted bullet has 501 chars", errors_qb_over[0])

            # Contiguous blockquote block: two 301-char inner lines -> joined 603 chars -> block error only
            over_block = "> " + ("e" * 301) + "\n> " + ("f" * 301) + "\n"
            errors_block: list[str] = []
            verify_course.verify_blockquote_length(lesson, over_block, root, errors_block)
            self.assertEqual(len(errors_block), 1)
            self.assertIn("level-06-sec/01-auth.md:1-2", errors_block[0])
            self.assertIn("blockquote block has 603 chars", errors_block[0])

            # Zero disables individual caps independently
            errors_disabled: list[str] = []
            verify_course.verify_blockquote_length(
                lesson,
                over_bq_line + "\n" + over_qbullet + "\n" + over_block,
                root,
                errors_disabled,
                max_line_chars=0,
                max_bullet_chars=0,
                max_block_chars=0,
            )
            self.assertEqual(errors_disabled, [])

    def test_readme_prose_bullet_and_blockquote_enforcement_and_cli_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            root_readme = root / "README.md"
            level_readme = root / "level-01-foundations" / "README.md"
            level_readme.parent.mkdir(parents=True)

            root_readme.write_text(
                "# Course\n\n"
                + ("p" * 230)
                + "\n"
                + ("q" * 230)
                + "\n\n"
                + "- "
                + ("b" * 600)
                + "\n\n"
                + "> "
                + ("x" * 450)
                + "\n> "
                + ("y" * 200)
                + "\n",
                encoding="utf-8",
            )
            level_readme.write_text(
                "# Level 1\n\n> - " + ("z" * 598) + "\n",
                encoding="utf-8",
            )

            # Direct verifier checks on READMEs
            errors: list[str] = []
            root_text = root_readme.read_text(encoding="utf-8")
            verify_course.verify_lesson_prose_length(root_readme, root_text, root, errors)
            verify_course.verify_lesson_bullet_length(root_readme, root_text, root, errors)
            verify_course.verify_blockquote_length(root_readme, root_text, root, errors)
            verify_course.verify_blockquote_length(
                level_readme, level_readme.read_text(encoding="utf-8"), root, errors
            )
            self.assertTrue(any("README.md:3-4: README prose paragraph has 461 chars" in e for e in errors), errors)
            self.assertTrue(any("README.md:6: README bullet has 602 chars" in e for e in errors), errors)
            self.assertTrue(any("README.md:8: README blockquote line has 452 chars" in e for e in errors), errors)
            self.assertTrue(any("README.md:8-9: README blockquote block has 651 chars" in e for e in errors), errors)
            self.assertTrue(
                any("level-01-foundations/README.md:3: level README quoted bullet has 602 chars" in e for e in errors),
                errors,
            )

            # CLI flags --max-blockquote-line-chars=0 and --max-blockquote-block-chars=0 disable blockquote checks
            clean_root = root / "cli_check"
            clean_root.mkdir()
            (clean_root / "README.md").write_text(
                "# Clean\n\n> " + ("w" * 460) + "\n> " + ("v" * 200) + "\n",
                encoding="utf-8",
            )
            rc_fail = verify_course.main(["--root", str(clean_root)])
            self.assertEqual(rc_fail, 1)
            rc_pass = verify_course.main(
                [
                    "--root",
                    str(clean_root),
                    "--max-blockquote-line-chars",
                    "0",
                    "--max-blockquote-block-chars",
                    "0",
                ]
            )
            self.assertEqual(rc_pass, 0)

    def test_closing_takeaway_length_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "05-lifetimes.md"
            lesson.parent.mkdir(parents=True)

            body_bullet_500 = "- " + ("m" * 498)  # 500 chars above --- (allowed for body bullets)
            exact_takeaway = "- " + ("k" * 398)   # 400 chars below ---
            over_takeaway = "- " + ("z" * 399)    # 401 chars below ---

            text_ok = (
                f"{body_bullet_500}\n\n"
                "---\n\n"
                f"{exact_takeaway}\n\n"
                "**المصادر:** [Rust](https://doc.rust-lang.org/)\n"
            )
            errors_ok: list[str] = []
            verify_course.verify_closing_takeaway_length(lesson, text_ok, root, errors_ok)
            self.assertEqual(errors_ok, [])

            text_bad = (
                f"{body_bullet_500}\n\n"
                "---\n\n"
                f"{over_takeaway}\n\n"
                "**المصادر:** [Rust](https://doc.rust-lang.org/)\n"
            )
            errors_bad: list[str] = []
            verify_course.verify_closing_takeaway_length(lesson, text_bad, root, errors_bad)
            self.assertEqual(len(errors_bad), 1)
            self.assertIn("401 chars", errors_bad[0])

    def test_post_table_duplication_detection_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-sec" / "06-dos.md"
            lesson.parent.mkdir(parents=True)

            table = (
                "| الهجوم | الحماية |\n"
                "|---|---|\n"
                "| `AES-CBC` غير المصادَق وتفريغ `heapdump` | استبدال `AES-CBC` بـ `AEAD` (`AES-256-GCM`) وتعطيل `actuator` و `pprof` في الإنتاج |\n"
            )
            dup_bullet = (
                "- **حظر `AES-CBC` وتعطيل `heapdump`:** استبدل `AES-CBC` بـ `AEAD` (`AES-256-GCM`) "
                "وعطّل `actuator` و `pprof` في الإنتاج.\n"
            )
            non_dup_bullet = (
                "- **ملاحظة معمارية منفصلة:** راجع فصل مراقبة الأداء لاختيار أداة القياس المناسبة لبيئة الاختبار.\n"
            )

            # Duplicate within 4 lines below table -> flagged
            errors_dup: list[str] = []
            verify_course.verify_post_table_duplication(
                lesson, f"{table}\n{dup_bullet}", root, errors_dup
            )
            self.assertEqual(len(errors_dup), 1)
            self.assertIn("post-table bullet duplicates preceding table", errors_dup[0])

            # Non-duplicative bullet -> passes
            errors_clean: list[str] = []
            verify_course.verify_post_table_duplication(
                lesson, f"{table}\n{non_dup_bullet}", root, errors_clean
            )
            self.assertEqual(errors_clean, [])

            # Bullet separated by heading -> passes
            errors_heading: list[str] = []
            verify_course.verify_post_table_duplication(
                lesson, f"{table}\n### قسم جديد\n{dup_bullet}", root, errors_heading
            )
            self.assertEqual(errors_heading, [])

            # Bullet more than 4 lines below table -> passes
            errors_far: list[str] = []
            verify_course.verify_post_table_duplication(
                lesson, f"{table}\n\n\n\n\n{dup_bullet}", root, errors_far
            )
            self.assertEqual(errors_far, [])

            # Disabled -> passes
            errors_disabled: list[str] = []
            verify_course.verify_post_table_duplication(
                lesson, f"{table}\n{dup_bullet}", root, errors_disabled, enabled=False
            )
            self.assertEqual(errors_disabled, [])

    def test_cli_flags_enforce_by_default_and_disable_with_zero_or_no_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text(
                "# Course\n\n- [Demo](level-01-foundations/01-demo.md)\n",
                encoding="utf-8",
            )
            (root / "examples" / "demo").mkdir(parents=True)
            (root / "examples" / "demo" / "README.md").write_text("# Demo\n", encoding="utf-8")
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            body = (
                ("p" * 460) + "\n\n"
                "- " + ("b" * 610) + "\n\n"
                "| الهجوم | الحماية |\n"
                "|---|---|\n"
                "| `AES-CBC` غير المصادَق وتفريغ `heapdump` | استبدال `AES-CBC` بـ `AEAD` (`AES-256-GCM`) وتعطيل `actuator` و `pprof` في الإنتاج |\n\n"
                "- **حظر `AES-CBC` وتعطيل `heapdump`:** استبدل `AES-CBC` بـ `AEAD` (`AES-256-GCM`) وعطّل `actuator` و `pprof` في الإنتاج."
            )
            closing = "- " + ("t" * 410) + "\n- خلاصة ثانية قصيرة.\n"
            lesson.write_text(self._minimal_lesson(body, closing=closing), encoding="utf-8")

            stdout_def, stderr_def = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_def), contextlib.redirect_stderr(stderr_def):
                rc_def = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_def, 1)
            err_text = stderr_def.getvalue()
            self.assertIn("lesson prose paragraph has 460 chars", err_text)
            self.assertIn("lesson bullet has 612 chars", err_text)
            self.assertIn("closing takeaway bullet has 412 chars", err_text)
            self.assertIn("post-table bullet duplicates preceding table", err_text)

            stdout_off, stderr_off = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_off), contextlib.redirect_stderr(stderr_off):
                rc_off = verify_course.main(
                    [
                        "--root",
                        str(root),
                        "--max-lesson-bullet-chars",
                        "0",
                        "--max-lesson-prose-chars",
                        "0",
                        "--max-closing-takeaway-chars",
                        "0",
                        "--no-check-post-table-duplication",
                    ]
                )
            self.assertEqual(rc_off, 0, f"Unexpected errors: {stderr_off.getvalue()}")



class TestHardenedListLenAndSourceGuardrails(unittest.TestCase):
    def _valid_lesson(
        self,
        *,
        include_roadmap: bool = True,
        extra_section: str = "",
        takeaways: Optional[list[str]] = None,
        include_hr: bool = True,
        sources_line: str = "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n",
    ) -> str:
        roadmap = "> **خريطة الدرس:** خريطة موجزة.\n\n" if include_roadmap else ""
        if takeaways is None:
            takeaways = ["- نقطة أولى.", "- نقطة ثانية."]
        closing_block = ""
        if include_hr:
            closing_block = "---\n\n" + "\n".join(takeaways) + "\n\n"
        return (
            "# 1.1\n\n"
            f"{roadmap}"
            "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
            "## مثال عملي\n\n"
            "### خطأ قريب\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "## خطأ شائع\n\n"
            "## توقّع النتيجة\n\n"
            "## تحدي\n\n"
            "<details><summary>الحل</summary>ok</details>\n\n"
            f"{extra_section}"
            f"{closing_block}"
            f"{sources_line}"
        )

    def test_multiline_indented_bullet_joins_and_enforces_500_char_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain-and-abstractions" / "02b-typestate.md"
            lesson.parent.mkdir(parents=True)

            # Joined length = len("- " + "a"*250) + 1 + len("b"*247) = 252 + 1 + 247 = 500 -> OK
            ok_text = "- " + ("a" * 250) + "\n  " + ("b" * 247) + "\n"
            errors_ok: list[str] = []
            verify_course.verify_lesson_bullet_length(lesson, ok_text, root, errors_ok)
            self.assertEqual(errors_ok, [])

            # Joined length = 252 + 1 + 248 = 501 -> flagged with line range 1-2
            over_text = "- " + ("a" * 250) + "\n  " + ("b" * 248) + "\n"
            errors_over: list[str] = []
            verify_course.verify_lesson_bullet_length(lesson, over_text, root, errors_over)
            self.assertEqual(len(errors_over), 1)
            self.assertIn("level-02-domain-and-abstractions/02b-typestate.md:1-2", errors_over[0])
            self.assertIn("501 chars", errors_over[0])

    def test_list_block_volume_and_item_caps_and_breaks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "01c-demo.md"
            lesson.parent.mkdir(parents=True)

            # 12 short items -> passes item cap and char cap
            ok_12 = "\n".join(f"- item {i}" for i in range(12)) + "\n"
            errors_ok: list[str] = []
            verify_course.verify_list_block_limits(lesson, ok_12, root, errors_ok)
            self.assertEqual(errors_ok, [])

            # 13 short items -> fails item cap
            over_13 = "\n".join(f"- item {i}" for i in range(13)) + "\n"
            errors_items: list[str] = []
            verify_course.verify_list_block_limits(lesson, over_13, root, errors_items)
            self.assertEqual(len(errors_items), 1)
            self.assertIn("13 items", errors_items[0])

            # 13 items broken by a subheading, table, or fenced code block -> passes
            broken_heading = (
                "\n".join(f"- item {i}" for i in range(7))
                + "\n\n### قسم فرعي\n\n"
                + "\n".join(f"- item {i}" for i in range(7, 13))
                + "\n"
            )
            broken_table = (
                "\n".join(f"- item {i}" for i in range(7))
                + "\n\n| أ | ب |\n|---|---|\n| 1 | 2 |\n\n"
                + "\n".join(f"- item {i}" for i in range(7, 13))
                + "\n"
            )
            broken_fence = (
                "\n".join(f"- item {i}" for i in range(7))
                + "\n\n```text\ncheckpoint\n```\n\n"
                + "\n".join(f"- item {i}" for i in range(7, 13))
                + "\n"
            )
            for candidate in (broken_heading, broken_table, broken_fence):
                errs: list[str] = []
                verify_course.verify_list_block_limits(lesson, candidate, root, errs)
                self.assertEqual(errs, [])

            # 6 items * 380 chars = 2280 chars (> 2200) -> fails char cap only
            over_chars = "\n".join("- " + ("x" * 378) for _ in range(6)) + "\n"
            errors_chars: list[str] = []
            verify_course.verify_list_block_limits(lesson, over_chars, root, errors_chars)
            self.assertEqual(len(errors_chars), 1)
            self.assertIn("2280 chars", errors_chars[0])

            # Zero disables char and item caps independently
            errors_disabled: list[str] = []
            verify_course.verify_list_block_limits(
                lesson, over_13 + "\n### break\n" + over_chars, root, errors_disabled, max_chars=0, max_items=0
            )
            self.assertEqual(errors_disabled, [])

            # CLI flags --max-list-block-chars=0 and --max-list-block-items=0
            (root / "README.md").write_text(
                "# Course\n\n" + over_13 + "\n### break\n\n" + over_chars,
                encoding="utf-8",
            )
            rc_fail = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_fail, 1)
            rc_pass = verify_course.main(
                [
                    "--root",
                    str(root),
                    "--max-list-block-chars",
                    "0",
                    "--max-list-block-items",
                    "0",
                ]
            )
            self.assertEqual(rc_pass, 0)

    def test_verify_len_structure_roadmap_takeaways_and_summary_headings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # Valid baseline (2 takeaways, roadmap, no summary heading)
            errors_ok: list[str] = []
            verify_course.verify_len_structure(lesson, self._valid_lesson(), root, errors_ok)
            self.assertEqual(errors_ok, [])

            # Missing roadmap
            errors_no_map: list[str] = []
            verify_course.verify_len_structure(
                lesson, self._valid_lesson(include_roadmap=False), root, errors_no_map
            )
            self.assertTrue(any("**خريطة الدرس:**" in e for e in errors_no_map), errors_no_map)

            # Fewer than 2 takeaways (1) and more than 4 takeaways (5)
            errors_too_few: list[str] = []
            verify_course.verify_len_structure(
                lesson, self._valid_lesson(takeaways=["- نقطة واحدة فقط."]), root, errors_too_few
            )
            self.assertTrue(any("1 bullet(s)" in e for e in errors_too_few), errors_too_few)

            errors_too_many: list[str] = []
            verify_course.verify_len_structure(
                lesson,
                self._valid_lesson(takeaways=[f"- نقطة {i}." for i in range(5)]),
                root,
                errors_too_many,
            )
            self.assertTrue(any("5 bullet(s)" in e for e in errors_too_many), errors_too_many)

            # Labeled summary headings rejected (الخلاصة / ملخص / Summary)
            for heading in ("## الخلاصة\n\n", "### ملخص الدرس\n\n", "## Summary\n\n"):
                errors_sum: list[str] = []
                verify_course.verify_len_structure(
                    lesson, self._valid_lesson(extra_section=heading), root, errors_sum
                )
                self.assertTrue(
                    any("labeled summary heading" in e for e in errors_sum),
                    f"expected summary heading error for {heading!r}, got {errors_sum}",
                )

    def test_readme_table_row_length_checks_subcrate_readmes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel_str in (
                "examples/level-12-verification/README.md",
                "exercises/ex-01-ownership/README.md",
            ):
                readme = root / rel_str
                readme.parent.mkdir(parents=True, exist_ok=True)
                exact = "| " + ("a" * (verify_course.DEFAULT_MAX_README_TABLE_ROW_CHARS - 4)) + " |"
                over = "| " + ("a" * (verify_course.DEFAULT_MAX_README_TABLE_ROW_CHARS - 3)) + " |"

                errors_ok: list[str] = []
                verify_course.verify_readme_table_row_length(readme, f"{exact}\n", root, errors_ok)
                self.assertEqual(errors_ok, [])

                errors_fail: list[str] = []
                verify_course.verify_readme_table_row_length(readme, f"{over}\n", root, errors_fail)
                self.assertEqual(len(errors_fail), 1)
                self.assertIn(f"{rel_str}:1", errors_fail[0])

    def test_strict_source_urls_flags_unlinked_citation_text_above_24_chars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-08-performance-profiling-simd" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # Clean linked citations with Arabic separators -> passes strict mode
            clean_line = (
                "**المصادر:** [The Rust Performance Book](https://nnethercote.github.io/perf-book/)، "
                "و [Linux Kernel Docs](https://docs.kernel.org/) | **التالي:** [8.2](02.md)\n"
            )
            errors_clean: list[str] = []
            verify_course.verify_source_urls(lesson, clean_line, root, errors_clean, strict_all=True)
            self.assertEqual(errors_clean, [])

            # Unlinked citation text > 24 chars -> passes non-strict, fails strict
            mixed_line = (
                "**المصادر:** [The Rust Performance Book](https://nnethercote.github.io/perf-book/)، "
                "Brendan Gregg Systems Performance 2nd Edition | **التالي:** [8.2](02.md)\n"
            )
            errors_non_strict: list[str] = []
            verify_course.verify_source_urls(lesson, mixed_line, root, errors_non_strict, strict_all=False)
            self.assertEqual(errors_non_strict, [])

            errors_strict: list[str] = []
            verify_course.verify_source_urls(lesson, mixed_line, root, errors_strict, strict_all=True)
            self.assertEqual(len(errors_strict), 1)
            self.assertIn("unlinked citation text", errors_strict[0])



class TestToolchainPolicyProse(unittest.TestCase):
    def test_rejects_msrv_fallback_prose_and_fenced_code_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "02-functions-and-control-flow.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "- إذا كنت تدعم إصدارات Rust أقدم (**MSRV** أقل من 1.100) فاستخدم `Infallible`.\n"
                "> إذا كان مشروعك يستهدف إصدار MSRV أقدم من 1.87.0 فاستخدم `n % 7 == 0`.\n"
                "```rust\n"
                "fn check(n: u32) -> bool {\n"
                "    n.is_multiple_of(7) // مستقر منذ Rust 1.87.0 (للإصدارات الأقدم: n % 7 == 0)\n"
                "}\n"
                "```\n"
                "- وللتوافق مع مترجمات أقدم استخدم حلقة `is_char_boundary`.\n"
                "- مع `std::convert::Infallible` لتوافق MSRV الأقدم.\n"
                "- For MSRV < 1.91.0 use a manual loop.\n"
            )
            errors: list[str] = []
            verify_course.verify_toolchain_policy_prose(lesson, text, root, errors)
            self.assertGreaterEqual(len(errors), 6)
            for line_no in (1, 2, 5, 8, 9, 10):
                self.assertTrue(
                    any(f":{line_no}:" in e and "MSRV fallback advice" in e for e in errors),
                    f"Expected MSRV fallback error on line {line_no}, got: {errors}",
                )

    def test_rejects_resolver2_baseline_framing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "01-cargo-and-workspaces.md"
            lesson.parent.mkdir(parents=True)
            text = (
                '- **لماذا `resolver = "2"` ضروري (ومتى نرقّي إلى `"3"`)؟**\n'
                '- Feature Flags يجب أن تكون إضافية دائمًا تحت `resolver = "2"`.\n'
                '- Use `resolver = "2"` as the baseline in workspaces.\n'
            )
            errors: list[str] = []
            verify_course.verify_toolchain_policy_prose(lesson, text, root, errors)
            self.assertEqual(len(errors), 3)
            for line_no in (1, 2, 3):
                self.assertTrue(
                    any(f":{line_no}:" in e and 'resolver = "2"' in e for e in errors),
                    f"Expected resolver=2 baseline error on line {line_no}, got: {errors}",
                )

    def test_rejects_stale_rustc_18x_19x_toolchain_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-08-performance-profiling-simd" / "02-profiling-and-benchmarking.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "على معمارية Zen 4 (`rustc 1.88+ --release`) نقيس التسريع.\n"
                "اختبرنا البناء عبر `rustc 1.95+ --profile profiling`.\n"
                "تشغيل قياس `rustc 1.91.0+ --target x86_64-unknown-linux-gnu`.\n"
            )
            errors: list[str] = []
            verify_course.verify_toolchain_policy_prose(lesson, text, root, errors)
            self.assertEqual(len(errors), 3)
            for line_no in (1, 2, 3):
                self.assertTrue(
                    any(f":{line_no}:" in e and "rustc toolchain pin" in e for e in errors),
                    f"Expected stale rustc pin error on line {line_no}, got: {errors}",
                )

    def test_allows_legitimate_historical_comparisons_and_modern_toolchain_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-07-unsafe-ffi-and-miri" / "06-rust-2024-edition-features.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# مقارنة تاريخية ومرجعية\n\n"
                "| القاعدة | في Rust 2021 | في Rust 2024 |\n"
                "| --- | --- | --- |\n"
                "| `unsafe extern \"C\"` | `extern \"C\"` بلا `unsafe` | `unsafe extern \"C\"` |\n\n"
                "| المحلّل | الإصدار الافتراضي | متى تستخدمه؟ |\n"
                "| --- | --- | --- |\n"
                '| **`resolver = "2"`** | تاريخي (2021) | مرجعي تاريخيًا فقط قبل Edition 2024 |\n'
                '| **`resolver = "3"`** | **Edition 2024 (المعتمد)** | الخيار القياسي الموصى به |\n\n'
                "- النسخة الحديثة **`v0`** (الافتراضية في **`rustc 1.97+`**؛ بينما يولّد `rustc 1.85–1.96` بادئة `_ZN`).\n"
                "- التشويه التقليدي **`legacy`** (الافتراضي تاريخيًا حتى `rustc 1.96` ولا يزال يظهر في سلاسل الأدوات الأقدم).\n"
                "| **`a.as_chunks::<8>()`** (Rust 1.88+) | يحذف فحوصات الحدود |\n"
                "| **Rust 1.87+ و Edition 2024** | تعليمات القيم النقية آمنة داخل `#[target_feature]` |\n"
                "- قياسات المرجع على `rustc 1.100.1+ --release` مع `resolver = \"3\"`.\n"
                "- نختم بمحلّل التبعيات `resolver = \"3\"` مقابل `resolver = \"2\"`.\n"
            )
            errors: list[str] = []
            verify_course.verify_toolchain_policy_prose(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_rejects_leaked_prompt_meta_label_in_prose_and_headings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-12-formal-verification-and-capstone" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            bad_text = (
                "## التأسيس التدريجي (من سالب المطلق): التحويل الثنائي\n"
                "شرح ( من   سالب المطلق ) غير مرغوب فيه.\n"
            )
            errors: list[str] = []
            verify_course.verify_toolchain_policy_prose(lesson, bad_text, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("leaked internal prompt-meta label" in e for e in errors))

            clean_text = (
                "## التأسيس التدريجي: التحويل الثنائي\n"
                "نبني المفهوم خطوة بخطوة بوضوح.\n"
            )
            clean_errors: list[str] = []
            verify_course.verify_toolchain_policy_prose(lesson, clean_text, root, clean_errors)
            self.assertEqual(clean_errors, [])



class TestBibliographyParityAndMirrorGuard(unittest.TestCase):
    def test_normalize_source_url_handles_case_fragments_and_trailing_slashes(self) -> None:
        self.assertEqual(
            verify_course.normalize_source_url("HTTPS://Docs.RS/libsql/"),
            "https://docs.rs/libsql",
        )
        self.assertEqual(
            verify_course.normalize_source_url(
                "https://datatracker.ietf.org/doc/html/rfc8446#section-5.5"
            ),
            "https://datatracker.ietf.org/doc/html/rfc8446",
        )
        self.assertEqual(
            verify_course.normalize_source_url("https://docs.rs/libsql"),
            verify_course.normalize_source_url("https://docs.rs/libsql///#top"),
        )

    def test_valid_bibliography_parity_passes_with_normalization_and_general_refs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "مصادر.txt").write_text(
                "# مصادر دورة هندسة الأنظمة والأمن بلغة Rust (1 مستوى — 1 درسًا)\n\n"
                "## المصادر العامة والمرجعية\n"
                "- Rust By Practice — https://practice.course.rs/\n"
                "- Rust Playground — https://play.rust-lang.org/\n\n"
                "## المستوى 1: الأساسيات\n"
                "- RFC 8446 — https://datatracker.ietf.org/doc/html/rfc8446\n"
                "- libsql — https://docs.rs/libsql/\n",
                encoding="utf-8",
            )
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "**المصادر:** [TLS 1.3](https://DATATRACKER.IETF.ORG/doc/html/rfc8446#section-5.5)، "
                "[libsql](https://docs.rs/libsql) | **السابق:** [الدرس السابق](./00-prev.md)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_bibliography_parity(root, errors)
            self.assertEqual(errors, [])

    def test_detects_missing_lesson_citation_and_untrusted_mirrors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "مصادر.txt").write_text(
                "# مصادر دورة هندسة الأنظمة والأمن بلغة Rust (1 مستوى — 1 درسًا)\n\n"
                "## المصادر العامة والمرجعية\n"
                "- Rust By Practice — https://practice-rust.beatai.org/\n\n"
                "## المستوى 1: الأساسيات\n"
                "- The Book — https://doc.rust-lang.org/book/\n",
                encoding="utf-8",
            )
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "**المصادر:** [Uncited Spec](https://datatracker.ietf.org/doc/html/rfc9457)، "
                "[Mirror](https://practice-rust.beatai.org/variables.html)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_bibliography_parity(root, errors)
            self.assertTrue(
                any("مصادر.txt:4" in e and "practice-rust.beatai.org" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-demo.md:1" in e and "practice-rust.beatai.org" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-demo.md:1" in e and "rfc9457" in e and "missing from مصادر.txt" in e for e in errors),
                errors,
            )

    def test_skips_parity_gracefully_when_sources_file_absent_but_still_rejects_mirror_in_lesson(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "**المصادر:** [The Book](https://doc.rust-lang.org/book/)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_bibliography_parity(root, errors)
            self.assertEqual(errors, [])

            lesson.write_text(
                "**المصادر:** [Mirror](https://practice-rust.beatai.org/)\n",
                encoding="utf-8",
            )
            mirror_errors: list[str] = []
            verify_course.verify_bibliography_parity(root, mirror_errors)
            self.assertEqual(len(mirror_errors), 1)
            self.assertIn("practice-rust.beatai.org", mirror_errors[0])



class TestWaveBLessonGovernance(unittest.TestCase):
    def _run_governance(self, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / "level-07-unsafe-ffi-and-miri" / "01-demo.md"
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            blocks = verify_course.extract_fenced_blocks(md_file, md_body)
            rust_blocks = [b for b in blocks if b.info_tokens and b.info_tokens[0] == "rust"]
            errors: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                md_file, md_body, rust_blocks, root, errors
            )
            return errors

    def test_unsafe_block_requires_preceding_safety_comment_and_ignores_decoys(self) -> None:
        bad_md = (
            "# Demo\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 42u32;\n"
            "    let p = &x as *const u32;\n"
            '    let _decoy = "// SAFETY: decoy string literal";\n'
            "    let _v = unsafe { *p };\n"
            "}\n"
            "```\n"
        )
        errors = self._run_governance(bad_md)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("without a preceding '// SAFETY:' comment", errors[0])

        good_md = (
            "# Demo\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 42u32;\n"
            "    let p = &x as *const u32;\n"
            "    // SAFETY: `p` comes from a live aligned reference `x`.\n"
            "    let _v = unsafe { *p };\n"
            '    let _ignored_str = "unsafe { *p }";\n'
            "    // unsafe { *p }\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run_governance(good_md), [])

    def test_rust2024_rejects_legacy_addr_of_macros_and_allows_raw_borrows(self) -> None:
        bad_md = (
            "# Demo\n\n"
            "```rust\n"
            "use std::ptr::{addr_of, addr_of_mut};\n"
            "let mut x = 1u32;\n"
            "let _p1 = addr_of!(x);\n"
            "let _p2 = addr_of_mut!(x);\n"
            "```\n\n"
            "```rust\n"
            "// [no_std: bare-metal reset]\n"
            "// SAFETY: linker symbol address marker only.\n"
            "unsafe extern \"C\" { static mut _sdata: u8; }\n"
            "// SAFETY: address marker only.\n"
            "let _p = unsafe { core::ptr::addr_of_mut!(_sdata) };\n"
            "```\n"
        )
        errors = self._run_governance(bad_md)
        self.assertEqual(len(errors), 3, errors)
        self.assertTrue(any("`addr_of!`" in e for e in errors), errors)
        self.assertEqual(sum("`addr_of_mut!`" in e for e in errors), 2, errors)

        good_md = (
            "# Demo\n\n"
            "```rust\n"
            "let mut x = 1u32;\n"
            "let _p1 = &raw const x;\n"
            "let _p2 = &raw mut x;\n"
            "// addr_of!(x) and addr_of_mut!(x) in comments are ignored\n"
            'let _doc = "addr_of_mut!(x)";\n'
            "```\n"
        )
        self.assertEqual(self._run_governance(good_md), [])

    def test_rust_ignore_requires_approved_skip_tag(self) -> None:
        bad_md = (
            "# Demo\n\n"
            "```rust,ignore\n"
            "fn main() { println!(\"untagged\"); }\n"
            "```\n"
        )
        errors = self._run_governance(bad_md)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("untagged `rust,ignore`", errors[0])

        good_md = (
            "# Demo\n\n"
            "```rust,ignore\n"
            "// [أداة: يتطلب أداة خارجية]\n"
            "fn main() {}\n"
            "```\n"
        )
        self.assertEqual(self._run_governance(good_md), [])

    def test_compile_fail_fence_requires_pinned_error_code_or_verified_marker(self) -> None:
        bad_md = (
            "# Demo\n\n"
            "```rust,compile_fail\n"
            "fn main() { let x: u32 = \"oops\"; }\n"
            "```\n"
        )
        errors = self._run_governance(bad_md)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("must pin an explicit E#### error code", errors[0])

        pinned_md = (
            "# Demo\n\n"
            "```rust,compile_fail,E0308\n"
            "fn main() { let x: u32 = \"oops\"; }\n"
            "```\n"
        )
        self.assertEqual(self._run_governance(pinned_md), [])

        exempt_md = (
            "# Demo\n\n"
            "<!-- verify: uncoded-compile-fail -->\n"
            "```rust,compile_fail\n"
            "fn main() { compile_error!(\"intentional uncoded error\"); }\n"
            "```\n"
        )
        self.assertEqual(self._run_governance(exempt_md), [])

    def test_unsafe_snippet_parse_error_fails_closed_for_compiled_and_conceptual_nostd(self) -> None:
        compiled_malformed_md = (
            "# Demo\n\n"
            "```rust\n"
            "fn main() {\n"
            "    unsafe { let x = ; }\n"
            "}\n"
            "```\n"
        )
        compiled_errors = self._run_governance(compiled_malformed_md)
        self.assertEqual(len(compiled_errors), 1, compiled_errors)
        self.assertIn("parse_error", compiled_errors[0])

        conceptual_nostd_malformed_md = (
            "# Demo\n\n"
            "```rust\n"
            "// [no_std: يتطلب هدف مضمّن]\n"
            "fn mmio_write() {\n"
            "    unsafe { let reg = ; }\n"
            "}\n"
            "```\n"
        )
        nostd_errors = self._run_governance(conceptual_nostd_malformed_md)
        self.assertEqual(len(nostd_errors), 1, nostd_errors)
        self.assertIn("parse_error", nostd_errors[0])


class TestWave3MarkdownGuardrails(unittest.TestCase):
    def test_external_snippet_hygiene_accepts_valid_and_rejects_broken_snippets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "02-demo.md"
            lesson.parent.mkdir(parents=True)

            # Valid: balanced, items only, helper defined in labeled multi-part sibling chunk, plus pure ignore excerpt
            valid_md = (
                "# Demo\n\n"
                "```rust\n"
                "// [خارجي: يتطلب serde — الجزء 1/2]\n"
                "use serde::Deserialize;\n"
                "fn parse_helper(raw: &str) -> usize { raw.len() }\n"
                "```\n\n"
                "```rust\n"
                "// [خارجي: يتطلب serde — الجزء 2/2]\n"
                "pub fn run(input: &str) -> usize\n"
                "where\n"
                "    str: AsRef<str>,\n"
                "{\n"
                "    parse_helper(input)\n"
                "}\n"
                "```\n\n"
                "```rust,ignore\n"
                "// [خارجي: مقتطف من service.rs]\n"
                "let x = self.shared.notify();\n"
                "```\n"
            )
            blocks = [
                b
                for b in verify_course.extract_fenced_blocks(lesson, valid_md)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks, root, errors)
            self.assertEqual(errors, [])

            # Negative 1: unbalanced brace
            unbalanced_md = (
                "```rust\n"
                "// [خارجي: يتطلب tokio]\n"
                "async fn broken() {\n"
                "    let x = 1;\n"
                "```\n"
            )
            blocks_unbal = verify_course.extract_fenced_blocks(lesson, unbalanced_md)
            errors = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks_unbal, root, errors)
            self.assertTrue(any("unbalanced delimiters" in e for e in errors), errors)

            # Negative 2: bare top-level let statement outside fn
            toplevel_md = (
                "```rust\n"
                "// [خارجي: يتطلب serde]\n"
                "use serde::Deserialize;\n"
                "let cfg = load_cfg();\n"
                "```\n"
            )
            blocks_top = verify_course.extract_fenced_blocks(lesson, toplevel_md)
            errors = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks_top, root, errors)
            self.assertTrue(
                any("bare executable top-level statement" in e for e in errors), errors
            )

            # Negative 3: undefined local snake_case helper call
            undef_md = (
                "```rust\n"
                "// [خارجي: يتطلب tokio]\n"
                "async fn handle(req: &str) {\n"
                "    let _ = missing_local_helper(req);\n"
                "}\n"
                "```\n"
            )
            blocks_undef = verify_course.extract_fenced_blocks(lesson, undef_md)
            errors = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks_undef, root, errors)
            self.assertTrue(
                any("undefined local helper call(s)" in e and "missing_local_helper" in e for e in errors),
                errors,
            )

    def test_bincode_ban_markdown_allows_advisories_and_rejects_recommendations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "05-demo.md"
            lesson.parent.mkdir(parents=True)

            advisory_md = (
                "- تجنّب `bincode` (`RUSTSEC-2025-0141` — توقّف تطويره) واستخدم `postcard`.\n"
                "- Do not use `bincode` (archived/unmaintained); prefer `rkyv` or `borsh`.\n"
                "```toml\n"
                "# ❌ لا تستخدم هذه التبعية\n"
                'bincode = "1"\n'
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_bincode_ban_markdown(lesson, advisory_md, root, errors)
            self.assertEqual(errors, [])

            bad_md = (
                "- استخدم `bincode` للتسلسل الثنائي السريع.\n"
                "```toml\n"
                "[dependencies]\n"
                'bincode = "2"\n'
                "```\n"
            )
            errors = []
            verify_course.verify_bincode_ban_markdown(lesson, bad_md, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("RUSTSEC-2025-0141" in e for e in errors))

            # Also enforced on README.md
            readme = root / "README.md"
            errors = []
            verify_course.verify_bincode_ban_markdown(
                readme, "We use `bincode` for serialization.\n", root, errors
            )
            self.assertEqual(len(errors), 1, errors)

    def test_clippy_lint_group_accuracy_allows_restriction_and_rejects_pedantic_misclassification(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            good_md = (
                "- عند تفعيل `pedantic` مع `priority = -1`، تبقى قواعد مثل `unwrap_used` "
                "و `module_name_repetitions` ضمن `clippy::restriction`.\n"
                "- `unwrap_used` is not in `clippy::pedantic`; it belongs to `clippy::restriction`.\n"
            )
            errors: list[str] = []
            verify_course.verify_clippy_lint_group_accuracy(lesson, good_md, root, errors)
            self.assertEqual(errors, [])

            bad_md = (
                "- قاعدة `unwrap_used` تنتمي إلى مجموعة `clippy::pedantic`.\n"
                "- Enable `clippy::pedantic` to get `module_name_repetitions` automatically.\n"
            )
            errors = []
            verify_course.verify_clippy_lint_group_accuracy(lesson, bad_md, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertIn("unwrap_used", errors[0])
            self.assertIn("module_name_repetitions", errors[1])

    def test_pedagogical_ordering_l1_1_and_l1_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l1_dir = root / "level-01-foundations"
            l1_dir.mkdir(parents=True)
            l1_1 = l1_dir / "01-cargo-variables-and-types.md"
            l1_2 = l1_dir / "02-functions-and-control-flow.md"

            good_l1_1 = (
                "# 1.1 المتغيرات، الثبات، والأنواع الأساسية\n\n"
                "## الطباعة (`println!`)\n\n"
                "نستخدم ماكرو `println!` للطباعة.\n\n"
                "```rust\n"
                "println!(\"Hello, Rust!\");\n"
                "// Hello, Rust!\n"
                "```\n\n"
                "## المتغيرات والثبات\n\n"
                "```rust\n"
                "let mut retries = 3;\n"
                "retries = 2;\n"
                "println!(\"{retries}\");\n"
                "// 2\n"
                "```\n\n"
                "## الأنواع البدائية\n\n"
                "```rust\n"
                "let port: u16 = 8080;\n"
                "println!(\"{port}\");\n"
                "// 8080\n"
                "```\n\n"
                "### 2. اللواحق النوعية (`Type Suffixes`)\n\n"
                "```rust\n"
                "let port = 300u16;\n"
                "let max_conn: u16 = 4_096;\n"
                "println!(\"{port} {max_conn}\");\n"
                "// 300 4096\n"
                "```\n\n"
                "## الثوابت (`const` ثم `static`)\n\n"
                "```rust\n"
                "const MAX_CONN: u16 = 4_096;\n"
                "static TAG: &str = \"rx\";\n"
                "println!(\"{MAX_CONN} {TAG}\");\n"
                "// 4096 rx\n"
                "```\n\n"
                "## المصفوفات (`Arrays`)\n\n"
                "```rust\n"
                "let bytes: [u8; 3] = [65, 66, 67];\n"
                "println!(\"{bytes:?}\");\n"
                "// [65, 66, 67]\n"
                "```\n\n"
                "## الصفوف (`Tuples`)\n\n"
                "```rust\n"
                "let endpoint: (u16, bool) = (8080, true);\n"
                "println!(\"{endpoint:?}\");\n"
                "// (8080, true)\n"
                "```\n\n"
                "## صيغة Turbofish (`::<T>`)\n\n"
                "```rust\n"
                "let _ = std::mem::size_of::<u64>();\n"
                "let _ = std::mem::size_of::<(u8, u64, u8)>();\n"
                "let _ = std::mem::size_of::<[u8; 3]>();\n"
                "```\n\n"
                "## كيف تشغّل أول برنامج؟\n\n"
                "```rust\n"
                "fn main() {\n"
                "    let x = 5;\n"
                "    println!(\"x = {x}\");\n"
                "}\n"
                "// x = 5\n"
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_pedagogical_ordering(l1_1, good_l1_1, root, errors)
            self.assertEqual(errors, [])

            bad_order_l1_1 = (
                "# 1.1\n\n"
                "```rust\n"
                "println!(\"unexplained\");\n"
                "assert_eq!(1, 1);\n"
                "assert!(true);\n"
                "```\n\n"
                "## الصفوف (`Tuples`)\n"
                "## المصفوفات (`Arrays`)\n"
                "## الثوابت (`const` و `static`)\n"
            )
            errors = []
            verify_course.verify_pedagogical_ordering(l1_1, bad_order_l1_1, root, errors)
            self.assertTrue(any("`println!` used in code before" in e for e in errors), errors)
            self.assertTrue(any("trailing `// ...`" in e for e in errors), errors)
            self.assertTrue(any("`assert_eq!`" in e for e in errors), errors)
            self.assertTrue(any("`assert!`" in e for e in errors), errors)
            self.assertTrue(any("Arrays section must appear AFTER the const/static" in e for e in errors), errors)
            self.assertTrue(any("Tuples section must appear AFTER the Arrays" in e for e in errors), errors)

            bad_l1_1 = (
                "# 1.1 Cargo\n\n"
                "- القيم على Stack مثل `u16` و `[u8; 3]` و `300u16` و `4_096`.\n"
                "- للتزامن استخدم `AtomicUsize` أو `Mutex` أو `OnceLock` مع `*const u8`.\n\n"
                "```rust\n"
                "struct PacketMeta { a: u8 }\n"
                "const MAX_CONN: u16 = 4_096;\n"
                "mod net { pub const P: u16 = 80; }\n"
                "fn main() {\n"
                "    let mut retries = 3u8;\n"
                "    retries -= 1;\n"
                "    let _ = Vec::<u8>::new();\n"
                "    let _s = String::from(\"x\");\n"
                "}\n"
                "```\n\n"
                "## الأنواع البدائية\n"
                "```rust\n"
                "fn main() { let port = 300u16; let max_conn = 4_096; println!(\"{port} {max_conn}\"); }\n"
                "```\n"
                "### 2. اللواحق النوعية (`Type Suffixes`)\n"
                "## الثوابت (`const` و `static`)\n"
                "## صيغة Turbofish\n"
            )
            errors = []
            verify_course.verify_pedagogical_ordering(l1_1, bad_l1_1, root, errors)
            self.assertTrue(any("`u16`" in e for e in errors), errors)
            self.assertTrue(any("`300u16`" in e for e in errors), errors)
            self.assertTrue(any("`4_096`" in e for e in errors), errors)
            self.assertTrue(any("before the Suffixes section" in e for e in errors), errors)
            self.assertTrue(any("AtomicUsize" in e for e in errors), errors)
            self.assertTrue(any("struct PacketMeta" in e for e in errors), errors)
            self.assertTrue(any("`-=`" in e for e in errors), errors)
            self.assertTrue(any("mod net" in e for e in errors), errors)
            self.assertTrue(any("Vec::" in e for e in errors), errors)
            self.assertTrue(any("String" in e for e in errors), errors)
            self.assertTrue(any("`fn main()`" in e for e in errors), errors)

            bad_l1_2 = (
                "# 1.2 الدوال\n\n"
                "```rust\n"
                "enum Level { Info }\n"
                "fn main() {\n"
                "    let mut n = 1;\n"
                "    n += 2;\n"
                "    let _v = vec![1, 2];\n"
                "    let _ = [1, 2].iter().map(|x| x + 1);\n"
                "}\n"
                "```\n\n"
                "## العوامل الأساسية\n"
            )
            errors = []
            verify_course.verify_pedagogical_ordering(l1_2, bad_l1_2, root, errors)
            self.assertTrue(any("enum Level" in e for e in errors), errors)
            self.assertTrue(any("vec!" in e for e in errors), errors)
            self.assertTrue(any("`+=`" in e for e in errors), errors)
            self.assertTrue(any("closure syntax" in e for e in errors), errors)


class TestUnifiedLevel1PedagogicalOrdering(unittest.TestCase):
    def _run_check(
        self,
        md_body: str,
        rel_path: str = "level-01-foundations/01-cargo-variables-and-types.md",
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_pedagogical_ordering(md_file, md_body, root, errors)
            return errors

    def test_l1_1_accepts_minimal_absolute_zero_and_ignores_comments_and_strings(self) -> None:
        good_md = (
            "# 1.1\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "```rust\n"
            "let x = 5;\n"
            'println!("x = {x}");\n'
            "// x = 5\n"
            "```\n\n"
            "## الأنواع البدائية\n\n"
            "### 2. اللواحق النوعية (`Type Suffixes`)\n\n"
            "```rust\n"
            "let port = 300u16;\n"
            "let wide = port as u32;\n"
            "// struct/enum/Vec/Option/Result/!= in comment and string are ignored\n"
            'let _note = "struct Foo { x: Vec<u8> } Option Result != += -=";\n'
            'println!("{wide}");\n'
            "// 300\n"
            "```\n\n"
            "## توقّع النتيجة\n\n"
            "```rust\n"
            "let x = 10;\n"
            'println!("{x}");\n'
            "```\n\n"
            "### خطأ قريب\n\n"
            "```rust\n"
            "// ❌ خطأ متعمد\n"
            'println!("fail");\n'
            "```\n"
        )
        self.assertEqual(self._run_check(good_md), [])

    def test_l1_1_rejects_missing_suffix_heading_bypass(self) -> None:
        missing_suffix_heading = (
            "# 1.1\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "## الأنواع البدائية\n\n"
            "نستخدم `300u16` و `4_096` دون قسم للواحق.\n\n"
            "```rust\n"
            "let port = 300u16;\n"
            "let max_conn: u16 = 4_096;\n"
            'println!("{port} {max_conn}");\n'
            "// 300 4096\n"
            "```\n"
        )
        errors = self._run_check(missing_suffix_heading)
        self.assertTrue(any("300u16" in e and "Suffixes section" in e for e in errors), errors)
        self.assertTrue(any("4_096" in e and "Suffixes section" in e for e in errors), errors)

    def test_l1_1_rejects_missing_trailing_output_comment(self) -> None:
        missing_comment = (
            "# 1.1\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "```rust\n"
            "let x = 5;\n"
            'println!("x = {x}");\n'
            "```\n"
        )
        errors = self._run_check(missing_comment)
        self.assertTrue(any("trailing `// ...`" in e for e in errors), errors)

    def test_l1_1_rejects_option_result_try_from_checked_add_unwrap_or_and_neq(self) -> None:
        bad_md = (
            "# 1.1\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "## الأنواع البدائية\n\n"
            "لا تذكر `Option` أو `Result` أو `Some` أو `None` أو `Ok` أو `Err` أو `try_from` أو `checked_add` أو `unwrap_or` أو `NaN != NaN` هنا.\n\n"
            "### 2. اللواحق النوعية (`Type Suffixes`)\n\n"
            "```rust\n"
            "let _a: Option<u8> = Some(1);\n"
            "let _b: Option<u8> = None;\n"
            "let _c: Result<u8, u8> = Ok(1);\n"
            "let _d: Result<u8, u8> = Err(2);\n"
            "let _e = u8::try_from(300u16);\n"
            "let _f = 250u8.checked_add(10).unwrap_or(255);\n"
            "let _g = 1 != 2;\n"
            "```\n"
        )
        errors = self._run_check(bad_md)
        for token in (
            "`Option`",
            "`Result`",
            "`Some`",
            "`None`",
            "`Ok`",
            "`Err`",
            "`try_from`",
            "`checked_add`",
            "`unwrap_or`",
            "`!=`",
        ):
            self.assertTrue(
                any(token in e for e in errors),
                f"expected error mentioning {token}, got: {errors}",
            )

    def test_l1_1_rejects_oversized_first_block_fn_main_and_premature_as_cast(self) -> None:
        bad_first_md = (
            "# 1.1\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let a = 300u16;\n"
            "    let b = a as u8;\n"
            "    let c = 1;\n"
            "    let d = 2;\n"
            "    let e = 3;\n"
            "    let f = 4;\n"
            "    let g = 5;\n"
            "    let h = 6;\n"
            '    println!("{b} {c} {d} {e} {f} {g} {h}");\n'
            "}\n"
            "// 44 1 2 3 4 5 6\n"
            "```\n"
        )
        errors = self._run_check(bad_first_md)
        self.assertTrue(any("non-empty lines" in e for e in errors), errors)
        self.assertTrue(any("fn main()" in e for e in errors), errors)
        self.assertTrue(any("300u16" in e for e in errors), errors)
        self.assertTrue(any("uses `as` casting" in e for e in errors), errors)

    def test_l1_2_enforces_order_and_bans_lifetimes_borrows_deref_and_closures(self) -> None:
        good_l1_2 = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "```rust\n"
            "let mut x = 2u16;\n"
            "let prod = x * 3;\n"
            "let ok = (prod == 6) || (prod == 0);\n"
            "let bits = 0b01u8 | 0b10u8;\n"
            "x += 1;\n"
            "assert!(ok && bits == 3);\n"
            "```\n\n"
            "## مطابقة الأنماط بـ `match`\n\n"
            "```rust\n"
            "let p = 443u16;\n"
            "let ok = matches!(p, 80 | 443);\n"
            "let s = match p { 443 => \"HTTPS\", _ => \"other\" };\n"
            "assert!(ok && s == \"HTTPS\");\n"
            "```\n\n"
            "## `Option<T>` و `Result<T, E>`\n\n"
            "```rust\n"
            "let v = 250u8.checked_add(10).unwrap_or(255);\n"
            "let r: Result<u8, &str> = Some(v).ok_or(\"err\");\n"
            "assert_eq!(r, Ok(255));\n"
            "```\n\n"
            "## الحلقات المُسمّاة والكتل المُسمّاة\n\n"
            "```rust\n"
            "let res: Option<u8> = 'blk: { break 'blk Some(7); };\n"
            "assert_eq!(res, Some(7));\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(good_l1_2, "level-01-foundations/02-functions-and-control-flow.md"),
            [],
        )

        bad_l1_2 = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "## الحلقات المُسمّاة\n\n"
            "```rust\n"
            "let early: Option<u8> = Some(1);\n"
            "let _ = early.unwrap_or(0);\n"
            "let _ = early.ok_or(\"x\");\n"
            "let _ = match 1 { _ => 2 };\n"
            "```\n\n"
            "## `Option<T>` و `Result<T, E>`\n\n"
            "```rust\n"
            "fn f() -> &'static str { \"ok\" }\n"
            "fn g() {\n"
            "    let mut ports = [80u16, 443];\n"
            "    for p in &ports { if *p >= 443 {} }\n"
            "    for p in &mut ports { *p += 1; }\n"
            "    let _ = ports.iter().filter(|&&p| p > 80);\n"
            "}\n"
            "```\n\n"
            "## مطابقة الأنماط بـ `match`\n"
        )
        errors = self._run_check(
            bad_l1_2, "level-01-foundations/02-functions-and-control-flow.md"
        )
        self.assertTrue(any("`Option`/`Result` section must appear AFTER the `match`" in e for e in errors), errors)
        self.assertTrue(any("Named blocks section must appear AFTER the `Option`/`Result`" in e for e in errors), errors)
        self.assertTrue(any("before the `match` section" in e for e in errors), errors)
        self.assertTrue(any("before the `Option`/`Result` section" in e for e in errors), errors)
        self.assertTrue(any("'static" in e for e in errors), errors)
        self.assertTrue(any("&mut" in e for e in errors), errors)
        self.assertTrue(any("reference loop" in e for e in errors), errors)
        self.assertTrue(any("unary dereference" in e for e in errors), errors)
        self.assertTrue(any("closure syntax" in e for e in errors), errors)

    def test_l1_3_through_l1_8_ban_premature_l2_l7_constructs_cheat_sheets_and_short_fn_main(
        self,
    ) -> None:
        bad_constructs = (
            "# 1.x\n\n"
            "## تمهيد ذاتي: مفاتيح الصياغة\n\n"
            "```rust\n"
            "#[derive(Debug)]\n"
            "struct Guard(String);\n"
            "enum Mode { A }\n"
            "trait Runner {}\n"
            "impl Runner for Guard {}\n"
            "fn f(x: &dyn Runner, p: *const u8, _c: UnsafeCell<u8>, _ph: PhantomData<u8>) {\n"
            "    let _b = Box::new(1);\n"
            "    let _r = RefCell::new(1);\n"
            "    let _ = [1, 2].iter().map(|v| v + 1);\n"
            "}\n"
            "fn main() {\n"
            "    println!(\"wrapped\");\n"
            "}\n"
            "```\n"
        )
        for rel in (
            "level-01-foundations/03-memory-model-and-ownership.md",
            "level-01-foundations/04-borrowing-and-slices.md",
            "level-01-foundations/05-lifetimes.md",
            "level-01-foundations/06-utf8-strings-and-os-paths.md",
            "level-01-foundations/07-day-one-tooling-and-debugging.md",
            "level-01-foundations/08-lifetime-variance.md",
        ):
            errors = self._run_check(bad_constructs, rel)
            for tok in (
                "upfront patch cheat-sheet",
                "#[derive",
                "struct Guard",
                "enum Mode",
                "trait Runner",
                "impl",
                "dyn Runner",
                "*const u8",
                "UnsafeCell",
                "PhantomData",
                "Box::",
                "RefCell",
                "closure syntax",
                "wraps code in `fn main()`",
            ):
                self.assertTrue(
                    any(tok in e for e in errors),
                    f"{rel}: expected error mentioning {tok}, got: {errors}",
                )

    def test_l1_7_and_l1_8_accept_clean_unwrapped_snippets_and_exit_code_main(self) -> None:
        good_l1_7 = (
            "# 1.7 أدوات اليوم الأول\n\n"
            "```rust\n"
            "use std::process::ExitCode;\n"
            "fn main() -> ExitCode {\n"
            "    ExitCode::SUCCESS\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                good_l1_7, "level-01-foundations/07-day-one-tooling-and-debugging.md"
            ),
            [],
        )

        good_l1_8 = (
            "# 1.8 التباين\n\n"
            "```rust\n"
            "fn call_on_local(f: for<'a> fn(&'a str) -> usize) -> usize {\n"
            "    let local = String::from(\"ok\");\n"
            "    f(&local)\n"
            "}\n"
            "fn byte_len(s: &str) -> usize { s.len() }\n"
            "assert_eq!(call_on_local(byte_len), 2);\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                good_l1_8, "level-01-foundations/08-lifetime-variance.md"
            ),
            [],
        )

    def test_l1_readme_bans_cheat_sheet_references(self) -> None:
        bad_readme = (
            "# المستوى 1\n\n"
            "مع تمهيد `struct`/`trait` في `1.5`.\n"
        )
        errors = self._run_check(bad_readme, "level-01-foundations/README.md")
        self.assertTrue(any("upfront syntax cheat sheets" in e for e in errors), errors)

    def test_ignores_lessons_outside_table(self) -> None:
        other_md = (
            "# 3.1 Cargo ومساحات العمل\n\n"
            "```rust\n"
            "#[derive(Debug)]\n"
            "enum Mode { A }\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                other_md,
                rel_path="level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md",
            ),
            [],
        )


class TestConceptFirstOpening(unittest.TestCase):
    def _run(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_concept_first_opening(md_file, md_body, root, errors)
            return errors

    def test_accepts_concept_first_level_1_lesson(self) -> None:
        good_md = (
            "# 1.2 الدوال\n\n"
            "## مثال عملي\n\n"
            "شرح مبسّط للمفهوم قبل الكود.\n\n"
            "```rust\n"
            "fn main() { let x = 5; println!(\"{x}\"); }\n"
            "```\n"
        )
        self.assertEqual(
            self._run("level-01-foundations/02-functions-and-control-flow.md", good_md),
            [],
        )

    def test_rejects_zero_prose_and_post_code_breakdown(self) -> None:
        bad_md = (
            "# 1.2 الدوال\n\n"
            "## مثال عملي\n\n"
            "```rust\n"
            "fn main() {}\n"
            "```\n\n"
            "### تفكيك صياغة Rust من المبادئ الأولى\n"
        )
        errors = self._run("level-01-foundations/02-functions-and-control-flow.md", bad_md)
        self.assertTrue(any("zero preceding explanation" in e for e in errors), errors)
        self.assertTrue(any("post-code syntax breakdown" in e for e in errors), errors)

    def test_rejects_premature_cargo_and_pitfalls_before_cast_in_lesson_01(self) -> None:
        bad_l1_1 = (
            "# 1.1 المتغيرات\n\n"
            "## البدء\n\n"
            "ابدأ بتشغيل `cargo new hello` وتعديل `Cargo.toml`.\n\n"
            "```rust\n"
            "fn main() { let x = 5; println!(\"{x}\"); }\n"
            "```\n\n"
            "### فخاخ `as`\n\n"
            "### ما هو تحويل الأنواع\n"
        )
        errors = self._run("level-01-foundations/01-cargo-variables-and-types.md", bad_l1_1)
        self.assertTrue(any("cargo new" in e for e in errors), errors)
        self.assertTrue(any("casting pitfalls before teaching basic `as`" in e for e in errors), errors)

    def test_level_06_enforces_concept_first_tafkik_and_fnv1a_ban(self) -> None:
        bad_l6 = (
            "# 6.7 مصفوفة OWASP\n\n"
            "## مثال عملي\n\n"
            "```rust\n"
            "fn fnv1a_fingerprint(s: &str) -> u64 {\n"
            "    let mut h: u64 = 0xcbf29ce484222325;\n"
            "    for b in s.as_bytes() { h = (h ^ u64::from(*b)).wrapping_mul(0x100000001b3); }\n"
            "    h\n"
            "}\n"
            "assert!(fnv1a_fingerprint(\"a\") != 0);\n"
            "```\n\n"
            "### تفكيك صياغة Rust الأمنية\n"
        )
        errors = self._run(
            "level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md",
            bad_l6,
        )
        self.assertTrue(any("zero preceding explanation" in e for e in errors), errors)
        self.assertTrue(any("post-code syntax breakdown" in e for e in errors), errors)
        self.assertTrue(any("FNV-1a" in e for e in errors), errors)

    def test_level_06_accepts_concept_first_and_prose_fnv1a_warning(self) -> None:
        good_l6 = (
            "# 6.5ج الـ Webhooks\n\n"
            "## تشريح الهجوم\n\n"
            "لا تستخدم `FNV-1a` لتوقيع الـ Webhooks لأنها غير تشفيرية.\n\n"
            "```rust\n"
            "let ok = 1u64 + 1;\n"
            "assert_eq!(ok, 2);\n"
            "```\n"
        )
        self.assertEqual(
            self._run(
                "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
                good_l6,
            ),
            [],
        )

    def test_enforces_all_four_arabic_breakdown_headings_across_levels_2_to_12(self) -> None:
        cases = [
            (
                "level-02-domain-and-abstractions/01-structs-enums-and-adts.md",
                "### تفكيك صياغة Rust للتعدادات",
            ),
            (
                "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md",
                "### تشريح تراكيب Rust في بيئة no_std",
            ),
            (
                "level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md",
                "### تشريح سمات embedded-hal",
            ),
            (
                "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md",
                "## تفكيك التواقيع المعمارية",
            ),
        ]
        for rel_path, heading in cases:
            with self.subTest(rel_path=rel_path, heading=heading):
                bad_md = (
                    "# درس تجريبي\n\n"
                    "## المقدمة\n\n"
                    "شرح المفهوم قبل الكود.\n\n"
                    "```rust\n"
                    "let x = 42;\n"
                    "assert_eq!(x, 42);\n"
                    "```\n\n"
                    f"{heading}\n"
                )
                errors = self._run(rel_path, bad_md)
                self.assertTrue(
                    any("post-code syntax breakdown" in e for e in errors),
                    (rel_path, errors),
                )

    def test_enforces_zero_prose_and_opening_line_cap_across_levels_2_to_12(self) -> None:
        rel_path = "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md"
        body_16 = "\n".join(f"let v{i} = {i};" for i in range(16))
        bad_md = (
            "# 10.1 البرمجة بدون std\n\n"
            "## مثال عملي\n\n"
            "```rust\n"
            f"{body_16}\n"
            "```\n"
        )
        errors = self._run(rel_path, bad_md)
        self.assertTrue(any("zero preceding explanation" in e for e in errors), errors)
        self.assertTrue(any("exceeds limit of 15" in e for e in errors), errors)

        body_15 = "\n".join(f"let v{i} = {i};" for i in range(15))
        good_md = (
            "# 10.1 البرمجة بدون std\n\n"
            "## مثال عملي\n\n"
            "شرح الفكرة أولاً قبل أي شيفرة.\n\n"
            "```rust\n"
            f"{body_15}\n"
            "```\n"
        )
        self.assertEqual(self._run(rel_path, good_md), [])


class TestShortFnMainAndCurriculumRatchet(unittest.TestCase):
    def _run_short_fn_main(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_short_fn_main_wrappers(md_file, md_body, root, errors)
            return errors

    def _run_ratchet(
        self,
        rel_path: str,
        md_body: str,
        *,
        strict_all: bool = False,
        ratchet_table: dict[str, int] | None = None,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(
                md_file,
                md_body,
                root,
                errors,
                strict_all=strict_all,
                ratchet_table=ratchet_table,
            )
            return errors

    def test_flags_short_fn_main_across_levels_2_to_12_and_allows_long_blocks(self) -> None:
        rel_path = "level-08-performance-profiling-simd/02-profiling-and-benchmarking.md"
        short_md = (
            "# 8.2 التنميط\n\n"
            "## مثال\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 1 + 2;\n"
            "    assert_eq!(x, 3);\n"
            "}\n"
            "```\n"
        )
        errors = self._run_short_fn_main(rel_path, short_md)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("short-fn-main lint", errors[0])

        mid_body = "\n".join(f"    let v{i} = {i};" for i in range(43))
        mid_md = (
            "# 8.2 التنميط\n\n"
            "## مثال\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "fn main() {\n"
            f"{mid_body}\n"
            "}\n"
            "```\n"
        )
        mid_errors = self._run_short_fn_main(rel_path, mid_md)
        self.assertEqual(len(mid_errors), 1, mid_errors)
        self.assertIn("short-fn-main lint", mid_errors[0])

        long_body = "\n".join(f"    let v{i} = {i};" for i in range(44))
        long_md = (
            "# 8.2 التنميط\n\n"
            "## مثال\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "fn main() {\n"
            f"{long_body}\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run_short_fn_main(rel_path, long_md), [])

    def test_exempts_prepare_rust_block_source_modes_exit_code_and_l1_1_cargo_run(self) -> None:
        rel_l10 = "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md"
        exempt_md = (
            "# 10.1\n\n"
            "## أمثلة معفاة\n\n"
            "شرح.\n\n"
            "```rust\n"
            "#[test]\n"
            "fn demo_test() { assert_eq!(1 + 1, 2); }\n"
            "fn main() {}\n"
            "```\n\n"
            "```rust,test\n"
            "fn main() { let x = 1; assert_eq!(x, 1); }\n"
            "```\n\n"
            "```rust\n"
            "#![no_std]\n"
            "fn main() {}\n"
            "```\n\n"
            "```rust,nostd_lib\n"
            "fn main() {}\n"
            "```\n\n"
            "```rust,lib\n"
            "pub fn main() {}\n"
            "```\n\n"
            "```rust,ignore\n"
            "fn main() { let x = 1; }\n"
            "```\n\n"
            "```rust\n"
            "use std::process::ExitCode;\n"
            "fn main() -> ExitCode { ExitCode::SUCCESS }\n"
            "```\n\n"
            "```rust\n"
            "// fn main() { let x = 1; }\n"
            "let s = \"fn main() {}\";\n"
            "assert!(!s.is_empty());\n"
            "```\n"
        )
        self.assertEqual(self._run_short_fn_main(rel_l10, exempt_md), [])

        # Lesson 1.1 closing cargo_run section is exempt, while earlier blocks are flagged.
        l1_1_rel = "level-01-foundations/01-cargo-variables-and-types.md"
        l1_1_good = (
            "# 1.1 المتغيرات\n\n"
            "## كيف تشغّل أول برنامج\n\n"
            "شغّل البرنامج الكامل:\n\n"
            "```rust\n"
            "fn main() {\n"
            "    println!(\"Hello\");\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run_short_fn_main(l1_1_rel, l1_1_good), [])

        l1_1_bad = (
            "# 1.1 المتغيرات\n\n"
            "## البداية\n\n"
            "مثال مبكر:\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 1;\n"
            "}\n"
            "```\n\n"
            "## كيف تشغّل أول برنامج\n\n"
            "```rust\n"
            "fn main() {\n"
            "    println!(\"Hello\");\n"
            "}\n"
            "```\n"
        )
        l1_1_errors = self._run_short_fn_main(l1_1_rel, l1_1_bad)
        self.assertEqual(len(l1_1_errors), 1, l1_1_errors)

    def test_monotonic_ratchet_passes_exact_fails_growth_and_fails_stale_baseline(self) -> None:
        rel_path = "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md"
        one_violation_md = (
            "# 9.4 التشويش\n\n"
            "## مثال\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 1;\n"
            "    assert_eq!(x, 1);\n"
            "}\n"
            "```\n\n"
            "## ملحق: تحصين\n\n"
            "تفاصيل متقدّمة.\n"
        )
        two_violations_md = one_violation_md + "\n### تفكيك التواقيع\n"
        clean_md = (
            "# 9.4 التشويش\n\n"
            "## مثال\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "let x = 1;\n"
            "assert_eq!(x, 1);\n"
            "```\n\n"
            "## ملحق: تحصين\n\n"
            "تفاصيل متقدّمة.\n"
        )
        ratchet = {rel_path: 1}

        # Exact match passes.
        self.assertEqual(
            self._run_ratchet(rel_path, one_violation_md, ratchet_table=ratchet),
            [],
        )

        # Growth fails with both ratchet summary and underlying violations.
        growth_errors = self._run_ratchet(rel_path, two_violations_md, ratchet_table=ratchet)
        self.assertTrue(
            any("exceeds ratchet baseline of 1" in e for e in growth_errors),
            growth_errors,
        )
        self.assertTrue(any("short-fn-main lint" in e for e in growth_errors), growth_errors)
        self.assertTrue(
            any("post-code syntax breakdown" in e for e in growth_errors),
            growth_errors,
        )

        # Stale baseline fails prompting cleanup.
        stale_errors = self._run_ratchet(rel_path, clean_md, ratchet_table=ratchet)
        self.assertEqual(len(stale_errors), 1, stale_errors)
        self.assertIn("stale ratchet baseline", stale_errors[0])
        self.assertIn("remove its entry", stale_errors[0])

        # Partial improvement also fails prompting lowering the baseline.
        partial_stale = self._run_ratchet(
            rel_path, one_violation_md, ratchet_table={rel_path: 2}
        )
        self.assertEqual(len(partial_stale), 1, partial_stale)
        self.assertIn("stale ratchet baseline", partial_stale[0])
        self.assertIn("lower its baseline", partial_stale[0])

        # --strict-pedagogy-all bypasses ratchet and reports every violation.
        strict_errors = self._run_ratchet(
            rel_path, one_violation_md, strict_all=True, ratchet_table=ratchet
        )
        self.assertEqual(len(strict_errors), 1, strict_errors)
        self.assertIn("short-fn-main lint", strict_errors[0])

    def test_cli_strict_pedagogy_all_bypasses_ratchet_without_mutating_files(self) -> None:
        rel_path = "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md"
        lesson_md = (
            "# 9.4 التشويش\n\n"
            "> **خريطة الدرس:** خريطة موجزة.\n\n"
            "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
            "## 1. مثال عملي\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 1;\n"
            "    assert_eq!(x, 1);\n"
            "}\n"
            "```\n\n"
            "**شرح خطوةً بخطوة:**\n"
            "1. يتحقّق هذا المثال من قيمة `x` مباشرةً.\n\n"
            "### خطأ قريب\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "## خطأ شائع\n\n"
            "## توقّع النتيجة\n\n"
            "## تحدي\n\n"
            "<details><summary>الحل</summary>ok</details>\n\n"
            "## ملحق: تحصين\n\n"
            "تفاصيل متقدّمة.\n\n"
            "---\n\n"
            "- النقطة الأولى.\n"
            "- النقطة الثانية.\n"
            "- النقطة الثالثة.\n\n"
            "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n\n"
            "[العودة إلى فهرس المستوى](README.md)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")
            lesson_file = root / rel_path
            lesson_file.parent.mkdir(parents=True)
            lesson_file.write_text(lesson_md, encoding="utf-8")
            (lesson_file.parent / "README.md").write_text(
                f"# المستوى 9\n\n- [9.4]({lesson_file.name})\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                f"# الدورة\n\n- [9.4]({rel_path})\n",
                encoding="utf-8",
            )

            # With a simulated ratchet entry (rel_path baseline 1), CLI passes.
            with mock.patch.dict(
                verify_course.CURRICULUM_PEDAGOGY_RATCHET, {rel_path: 1}, clear=True
            ):
                rc_ratcheted = verify_course.main(
                    ["--root", str(root), "--skip-compile", "--no-check-starter-fail"]
                )
                self.assertEqual(rc_ratcheted, 0)

                # With --strict-pedagogy-all, CLI fails on the ratcheted violation and leaves file intact.
                rc_strict = verify_course.main(
                    [
                        "--root",
                        str(root),
                        "--skip-compile",
                        "--no-check-starter-fail",
                        "--strict-pedagogy-all",
                    ]
                )
                self.assertEqual(rc_strict, 1)
                self.assertEqual(lesson_file.read_text(encoding="utf-8"), lesson_md)

    def test_curriculum_pedagogy_ratchet_is_empty_and_all_80_lessons_pass_strict(self) -> None:
        self.assertEqual(verify_course.CURRICULUM_PEDAGOGY_RATCHET, {})
        self.assertEqual(verify_course.LEGACY_MAX_LESSON_LINES_RATCHET, {})
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        lessons = sorted(
            p for p in repo_root.glob("level-*/*.md") if p.name != "README.md"
        )
        self.assertEqual(len(lessons), 80)
        errors: list[str] = []
        for lesson in lessons:
            text = lesson.read_text(encoding="utf-8")
            verify_course.verify_curriculum_pedagogy(
                lesson, text, repo_root, errors, strict_all=True
            )
            verify_course.verify_lesson_line_count(lesson, text, repo_root, errors)
        self.assertEqual(errors, [])

    def test_classify_block_ignores_markers_in_block_comments_and_strings(self) -> None:
        dummy_path = pathlib.Path("level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md")

        def make_block(body: str, info: str = "rust") -> verify_course.CodeBlock:
            return verify_course.CodeBlock(
                file_path=dummy_path,
                line_no=1,
                info=info,
                body=body,
                fence_len=3,
            )

        # `fn main(` inside block comments or strings must NOT suppress test / nostd_lib modes.
        self.assertEqual(
            verify_course.classify_block(
                make_block("/* fn main() {} */\n#[test]\nfn ok() {}\n")
            ),
            ("positive", "test"),
        )
        self.assertEqual(
            verify_course.classify_block(
                make_block('#[test]\nfn ok() { let _s = "fn main() {}"; }\n')
            ),
            ("positive", "test"),
        )
        self.assertEqual(
            verify_course.classify_block(
                make_block("/* fn main() {} */\n#![no_std]\npub fn ok() {}\n")
            ),
            ("positive_norun", "nostd_lib"),
        )
        self.assertEqual(
            verify_course.classify_block(
                make_block('#![no_std]\npub fn ok() -> &\'static str { r#"fn main() {}"# }\n')
            ),
            ("positive_norun", "nostd_lib"),
        )

        # `#[test]` and `#![no_std]` inside block comments or strings must be ignored.
        self.assertEqual(
            verify_course.classify_block(make_block("/* #[test] */\nlet x = 1;\n")),
            ("positive", "bin"),
        )
        self.assertEqual(
            verify_course.classify_block(make_block('let s = "#[test]";\nassert!(!s.is_empty());\n')),
            ("positive", "bin"),
        )
        self.assertEqual(
            verify_course.classify_block(make_block("/*\n#![no_std]\n*/\nlet x = 1;\n")),
            ("positive", "bin"),
        )
        self.assertEqual(
            verify_course.classify_block(make_block('let s = "\n#![no_std]\n";\nassert!(!s.is_empty());\n')),
            ("positive", "bin"),
        )

        # Genuine `fn main()`, `#[test]`, and `#![no_std]` blocks are classified accurately.
        self.assertEqual(
            verify_course.classify_block(make_block("fn main() { let _ = 1; }\n")),
            ("positive", "bin"),
        )
        self.assertEqual(
            verify_course.classify_block(make_block("#[test]\nfn real_test() { assert_eq!(1, 1); }\n")),
            ("positive", "test"),
        )
        self.assertEqual(
            verify_course.classify_block(make_block("#![no_std]\npub fn real_nostd() {}\n")),
            ("positive_norun", "nostd_lib"),
        )

    def test_l10_l12_bans_typestate_lint_allow_pragma_in_rust_blocks_only(self) -> None:
        for rel_path in (
            "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md",
            "level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md",
            "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md",
        ):
            with self.subTest(rel_path=rel_path):
                bad_md = (
                    "# درس\n\n"
                    "## مثال\n\n"
                    "شرح.\n\n"
                    "```rust\n"
                    "// typestate-lint: allow (bypass)\n"
                    "struct S;\n"
                    "```\n"
                )
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    md_file = root / rel_path
                    md_file.parent.mkdir(parents=True)
                    md_file.write_text(bad_md, encoding="utf-8")
                    errors: list[str] = []
                    verify_course.verify_l10_l12_no_typestate_allow_pragmas(
                        md_file, bad_md, root, errors
                    )
                    self.assertEqual(len(errors), 1, errors)
                    self.assertIn("typestate-pragma lint", errors[0])

        # All 12 levels now ban both `// typestate-lint: allow` and `// security-drift-lint: allow`
        # (except the single verified educational demo in L2.6b for typestate-lint: allow).
        l2_rel = "level-02-domain-and-abstractions/06-typestate-and-invariants.md"
        l2_6b_rel = "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md"
        l10_prose_only = (
            "# 10.1\n\n"
            "لا تستخدم `// typestate-lint: allow` أو `// security-drift-lint: allow` في الكود.\n\n"
            "```rust\n"
            "let ok = 1;\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l2_file = root / l2_rel
            l2_file.parent.mkdir(parents=True)
            l2_md = (
                "```rust\n"
                "// typestate-lint: allow\n"
                "// security-drift-lint: allow\n"
                "struct S;\n"
                "```\n"
            )
            l2_file.write_text(l2_md, encoding="utf-8")
            errs_l2: list[str] = []
            verify_course.verify_l10_l12_no_typestate_allow_pragmas(
                l2_file, l2_md, root, errs_l2
            )
            self.assertEqual(len(errs_l2), 2, errs_l2)
            self.assertTrue(any("typestate-pragma lint" in e for e in errs_l2), errs_l2)
            self.assertTrue(any("security-drift-pragma lint" in e for e in errs_l2), errs_l2)

            # L2.6b educational demo still bans security-drift-lint: allow while exempting typestate-lint: allow
            l2_6b_file = root / l2_6b_rel
            l2_6b_md = "```rust\n// typestate-lint: allow\nstruct S;\n```\n"
            l2_6b_file.write_text(l2_6b_md, encoding="utf-8")
            errs_l2_6b: list[str] = []
            verify_course.verify_l10_l12_no_typestate_allow_pragmas(
                l2_6b_file, l2_6b_md, root, errs_l2_6b
            )
            self.assertEqual(errs_l2_6b, [])

            l10_file = root / "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md"
            l10_file.parent.mkdir(parents=True)
            l10_file.write_text(l10_prose_only, encoding="utf-8")
            errs_l10: list[str] = []
            verify_course.verify_l10_l12_no_typestate_allow_pragmas(
                l10_file, l10_prose_only, root, errs_l10
            )
            self.assertEqual(errs_l10, [])


class TestLevelQualityGuardrails(unittest.TestCase):
    def _run(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_level_quality_guardrails(md_file, md_body, root, errors)
            return errors

    def test_println_output_comment_rejects_missing_and_accepts_inline_trailing_and_exempt(
        self,
    ) -> None:
        rel = "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md"
        bad_md = (
            "# 10.1\n\n"
            "## مثال عملي\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "let x = 7;\n"
            "println!(\"x={x}\");\n"
            "```\n"
        )
        errors = self._run(rel, bad_md)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("println-output-comment lint", errors[0])

        good_md = (
            "# 10.1\n\n"
            "## مثال عملي\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "let x = 7;\n"
            "println!(\"x={x}\"); // x=7\n"
            "```\n\n"
            "```rust\n"
            "let y = 9;\n"
            "println!(\"y={y}\");\n"
            "// y=9\n"
            "```\n\n"
            "```rust,ignore\n"
            "// [خارجي: يتطلب Linux]\n"
            "eprintln!(\"warn\");\n"
            "println!(\"external\");\n"
            "```\n\n"
            "## توقّع النتيجة\n\n"
            "ماذا يطبع؟\n\n"
            "```rust\n"
            "let z = 3;\n"
            "println!(\"z={z}\");\n"
            "```\n"
        )
        self.assertEqual(self._run(rel, good_md), [])

    def test_empty_nearmiss_fn_main_stub_rejected_and_unwrapped_accepted(self) -> None:
        rel = "level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md"
        bad_md = (
            "# 10.2ب\n\n"
            "### خطأ قريب (Near-Miss)\n\n"
            "```rust\n"
            "// ❌ نسيان قيد السمة\n"
            "fn activate<P>(pin: &mut P) {\n"
            "    pin.set_high();\n"
            "}\n"
            "fn main() {}\n"
            "```\n"
        )
        errors = self._run(rel, bad_md)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("empty-nearmiss-stub lint", errors[0])

        good_md = (
            "# 10.2ب\n\n"
            "### خطأ قريب (Near-Miss)\n\n"
            "```rust\n"
            "// ❌ نسيان قيد السمة\n"
            "fn activate<P>(pin: &mut P) {\n"
            "    pin.set_high();\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run(rel, good_md), [])

    def test_jammed_multi_statement_lines_rejected_and_idiomatic_rust_accepted(self) -> None:
        rel = "level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md"
        bad_md = (
            "# 10.4\n\n"
            "## مثال\n\n"
            "شرح.\n\n"
            "```rust\n"
            "const A: u8 = 1; const B: u8 = 2;\n"
            "trait T { type E; fn run(&mut self); }\n"
            "fn step() -> Result<(), ()> { let x = 1; Ok(()) }\n"
            "struct S;\n"
            "impl S { fn a(&self) {} fn b(&self) {} }\n"
            "```\n"
        )
        errors = self._run(rel, bad_md)
        self.assertEqual(len(errors), 4, errors)
        for err in errors:
            self.assertIn("jammed-line lint", err)

        good_md = (
            "# 10.4\n\n"
            "## مثال\n\n"
            "شرح.\n\n"
            "```rust\n"
            "let buf = [0u8; 46];\n"
            "let Some(first) = buf.first() else { return; };\n"
            "if *first == 0 { return; }\n"
            "let s = \"a; b; c\";\n"
            "assert_eq!(s.len(), 7);\n"
            "```\n"
        )
        self.assertEqual(self._run(rel, good_md), [])

    def test_enforced_across_all_12_levels_and_balanced_nested_array_types(self) -> None:
        l8_rel = "level-08-performance-profiling-simd/02-profiling-and-benchmarking.md"
        noisy_md = (
            "# 8.2\n\n"
            "## مثال\n\n"
            "شرح.\n\n"
            "```rust\n"
            "let a = 1; let b = 2;\n"
            "println!(\"{a} {b}\");\n"
            "```\n"
        )
        errors = self._run(l8_rel, noisy_md)
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(any("jammed-line lint" in e for e in errors), errors)
        self.assertTrue(any("println-output-comment lint" in e for e in errors), errors)

        # Nested array types like `[&[u16]; 5]` and `[[0u8; 4]; 2]` must never false-positive.
        l12_rel = "level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md"
        nested_ok_md = (
            "# 12.1\n\n"
            "## مثال\n\n"
            "شرح.\n\n"
            "```rust\n"
            "let samples: [&[u16]; 5] = [&[], &[1], &[1, 2], &[3, 4], &[5]];\n"
            "let matrix: [[u8; 4]; 2] = [[0u8; 4]; 2];\n"
            "assert_eq!(samples.len() + matrix.len(), 7);\n"
            "```\n"
        )
        self.assertEqual(self._run(l12_rel, nested_ok_md), [])

    def test_numbered_breakdown_heading_mid_lesson_zero_prose_and_short_main_45(self) -> None:
        self.assertEqual(verify_course.DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES, 45)
        rel = "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md"
        bad_md = (
            "# 12.5\n\n"
            "## تمهيد\n\n"
            "شرح أولي واضح.\n\n"
            "```rust\n"
            "let x = 1;\n"
            "```\n\n"
            "### 5. تفكيك التواقيع (`Kani`)\n\n"
            "```rust,ignore\n"
            "// [أداة: يتطلب cargo-kani]\n"
            "let y = 2;\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel
            md_file.parent.mkdir(parents=True)
            md_file.write_text(bad_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_concept_first_opening(md_file, bad_md, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("post-code syntax breakdown" in e for e in errors), errors)
            self.assertTrue(any("zero preceding explanation" in e for e in errors), errors)

            # A 25-line fn main() wrapper (previously exempt under 20) is now flagged under 45,
            # while a 46-line fn main() wrapper remains above the short-wrapper threshold.
            body_25 = "\n".join(f"    let v{i} = {i};" for i in range(23))
            body_46 = "\n".join(f"    let w{i} = {i};" for i in range(44))
            main_md = (
                "# 12.5\n\n"
                "## مثال\n\n"
                "شرح.\n\n"
                "```rust\n"
                "fn main() {\n"
                f"{body_25}\n"
                "}\n"
                "```\n\n"
                "شرح إضافي.\n\n"
                "```rust\n"
                "fn main() {\n"
                f"{body_46}\n"
                "}\n"
                "```\n"
            )
            md_file.write_text(main_md, encoding="utf-8")
            main_errors: list[str] = []
            verify_course.verify_short_fn_main_wrappers(md_file, main_md, root, main_errors)
            self.assertEqual(len(main_errors), 1, main_errors)
            self.assertIn("short-fn-main lint", main_errors[0])
            self.assertIn("25 non-empty lines <= 45", main_errors[0])

    def test_verify_pedagogical_ordering_enforced_on_level_01_readme(self) -> None:
        rel = "level-01-foundations/README.md"
        bad_readme = (
            "# المستوى 1\n\n"
            "راجع مفاتيح الصياغة في الدرس الأول.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / rel
            readme.parent.mkdir(parents=True)
            readme.write_text(bad_readme, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_pedagogical_ordering(readme, bad_readme, root, errors)
            self.assertTrue(
                any("pedagogical-ordering lint" in e for e in errors),
                errors,
            )

            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(
                    ["--root", str(root), "--skip-compile", "--no-check-starter-fail"]
                )
            self.assertEqual(rc, 1)
            self.assertIn("pedagogical-ordering lint", stderr_buf.getvalue())


class TestCrossLevelDuplicateRustBlocks(unittest.TestCase):
    def _make_rust_engine(self, line_count: int, comment: str = "// engine", tweak_last: bool = False) -> str:
        body = [comment, "fn guard_engine(input: &[u64], limit: u64) -> Result<u64, &'static str> {"]
        inner = line_count - 4
        for idx in range(inner):
            if tweak_last and idx == inner - 1:
                body.append(f"    let acc_{idx} = input.get({idx}).copied().unwrap_or(99).saturating_add(7);")
            else:
                body.append(f"    let acc_{idx} = input.get({idx}).copied().unwrap_or({idx});")
        body.append(f"    let total = acc_{inner - 1}.saturating_add(limit);")
        body.append("    if total > 10_000 { Err(\"budget exceeded\") } else { Ok(total) }")
        body.append("}")
        return "\n".join(body)

    def test_catches_synthetic_40_line_exact_and_external_cross_level_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l5 = root / "level-05-web-and-databases" / "01c-demo.md"
            l6 = root / "level-06-web-and-application-security" / "05c-demo.md"
            l5.parent.mkdir(parents=True)
            l6.parent.mkdir(parents=True)

            code_l5 = self._make_rust_engine(40, comment="// [خارجي: يتطلب async-graphql = \"7\"]")
            code_l6 = self._make_rust_engine(40, comment="// different comment with extra   spaces")
            l5.write_text(f"# L5\n\n```rust\n{code_l5}\n```\n", encoding="utf-8")
            l6.write_text(f"# L6\n\n```rust\n\n{code_l6}\n\n```\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_no_cross_level_duplicate_rust_blocks(
                root, errors, lesson_files=[l5, l6]
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("cross-level-duplicate-rust lint", errors[0])
            self.assertIn("level-06-web-and-application-security/05c-demo.md", errors[0])
            self.assertIn("level-05-web-and-databases/01c-demo.md", errors[0])

    def test_catches_synthetic_40_line_near_duplicate_across_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l5 = root / "level-05-web-and-databases" / "03b-demo.md"
            l6 = root / "level-06-web-and-application-security" / "05c-demo.md"
            l5.parent.mkdir(parents=True)
            l6.parent.mkdir(parents=True)

            code_a = self._make_rust_engine(40, tweak_last=False)
            code_b = self._make_rust_engine(40, tweak_last=True)
            l5.write_text(f"# L5\n\n```rust\n{code_a}\n```\n", encoding="utf-8")
            l6.write_text(f"# L6\n\n```rust\n{code_b}\n```\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_no_cross_level_duplicate_rust_blocks(
                root, errors, lesson_files=[l5, l6]
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("cross-level-duplicate-rust lint", errors[0])

    def test_allows_short_idiomatic_snippets_under_25_lines_and_same_level_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l5_a = root / "level-05-web-and-databases" / "01c-demo.md"
            l5_b = root / "level-05-web-and-databases" / "03b-demo.md"
            l6 = root / "level-06-web-and-application-security" / "05c-demo.md"
            l5_a.parent.mkdir(parents=True)
            l6.parent.mkdir(parents=True)

            short_code = self._make_rust_engine(18)
            long_code = self._make_rust_engine(40)
            l5_a.write_text(
                f"# L5A\n\n```rust\n{short_code}\n```\n\n```rust\n{long_code}\n```\n",
                encoding="utf-8",
            )
            l5_b.write_text(f"# L5B\n\n```rust\n{long_code}\n```\n", encoding="utf-8")
            l6.write_text(f"# L6\n\n```rust\n{short_code}\n```\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_no_cross_level_duplicate_rust_blocks(
                root, errors, lesson_files=[l5_a, l5_b, l6]
            )
            self.assertEqual(errors, [])

    def test_real_repository_has_zero_cross_level_duplicate_rust_blocks(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_no_cross_level_duplicate_rust_blocks(repo_root, errors)
        self.assertEqual(errors, [])


class TestRustLineLengthAndJammedImplGuardrail(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, body: str) -> verify_course.CodeBlock:
        md = root / "level-04-concurrency-and-tokio" / "99-demo.md"
        md.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=md,
            line_no=10,
            info="rust",
            body=body,
            fence_len=3,
            end_line=10 + len(body.splitlines()) + 1,
        )

    def test_catches_150_char_jammed_rust_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            jammed = "let dst = " + "a" * 140 + ";"
            self.assertGreaterEqual(len(jammed), 150)
            block = self._make_block(root, f"{jammed}\n")
            errors: list[str] = []
            verify_course.verify_rust_block_line_length(block, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("jammed-rust-line lint", errors[0])
            self.assertIn("guardrail limit", errors[0])

    def test_catches_jammed_single_line_impl_and_struct(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            body = (
                "pub struct HwCell<T, M: CellMode = RwCell> { inner: UnsafeCell<T>, _mode: PhantomData<fn() -> M> }\n"
                "impl<T: Copy> HwCell<T, RoCell> { pub const fn new_ro(init: T) -> Self { Self::with_mode(init) } }\n"
            )
            block = self._make_block(root, body)
            errors: list[str] = []
            verify_course.verify_rust_block_line_length(block, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("single-line `impl`/`struct`" in e for e in errors))

    def test_allows_clean_multiline_code_empty_marker_impls_and_trailing_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            body = (
                "impl sealed::Sealed for RoCell {}\n"
                'let url = "https://example.com/ok"; // تعليق عربي مختصر\n'
                "struct Clean {\n"
                "    value: u32,\n"
                "}\n"
            )
            block = self._make_block(root, body)
            errors: list[str] = []
            verify_course.verify_rust_block_line_length(block, root, errors)
            self.assertEqual(errors, [])

    def test_catches_multi_impl_and_multi_pub_fields_without_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_body = (
                "impl A {} impl B {}\n"
                "unsafe impl Send for A {} unsafe impl Sync for A {}\n"
                "pub a: u8, pub b: u8,\n"
                "pub struct Packet { pub port: u16, pub(crate) proto: u8 }\n"
            )
            bad_block = self._make_block(root, bad_body)
            bad_errors: list[str] = []
            verify_course.verify_rust_block_line_length(bad_block, root, bad_errors)
            self.assertEqual(len(bad_errors), 4, bad_errors)
            self.assertIn("`impl` declarations", bad_errors[0])
            self.assertIn("`impl` declarations", bad_errors[1])
            self.assertIn("`pub` struct fields", bad_errors[2])
            self.assertIn("`pub` struct fields", bad_errors[3])

            ok_body = (
                "fn render(a: impl Display, b: impl Debug) -> impl Clone { a }\n"
                'let msg = "impl A {} impl B {} pub a: u8, pub b: u8";\n'
                "// impl A {} impl B {} pub a: u8, pub b: u8\n"
                "/* impl A {} impl B {} */ impl Single {}\n"
                "pub struct Clean {\n"
                "    pub port: u16,\n"
                "    pub(crate) proto: u8,\n"
                "}\n"
                "pub use crate::foo::bar;\n"
            )
            ok_block = self._make_block(root, ok_body)
            ok_errors: list[str] = []
            verify_course.verify_rust_block_line_length(ok_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_catches_jammed_single_line_return_guards_globally_and_in_level09(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            long_guard = (
                "if self.last_sync.is_some_and(|t| now.saturating_sub(t) < self.cooldown) "
                '{ return Err("cooldown"); }\n'
            )
            self.assertGreater(len(long_guard.strip()), 95)
            global_block = self._make_block(root, long_guard)
            global_errors: list[str] = []
            verify_course.verify_rust_block_line_length(global_block, root, global_errors)
            self.assertEqual(len(global_errors), 1, global_errors)
            self.assertIn("single-line `if ... { return ... }`", global_errors[0])

            short_guard = "if x == 0 { return None; }\n"
            other_ok_block = self._make_block(root, short_guard)
            other_ok_errors: list[str] = []
            verify_course.verify_rust_block_line_length(other_ok_block, root, other_ok_errors)
            self.assertEqual(other_ok_errors, [])

            for rel_str in (
                "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
                "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
                "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
            ):
                l9_path = root / rel_str
                l9_path.parent.mkdir(parents=True, exist_ok=True)
                l9_block = verify_course.CodeBlock(
                    file_path=l9_path,
                    line_no=10,
                    info="rust",
                    body=short_guard,
                    fence_len=3,
                    end_line=12,
                )
                l9_errors: list[str] = []
                verify_course.verify_rust_block_line_length(l9_block, root, l9_errors)
                self.assertEqual(len(l9_errors), 1, (rel_str, l9_errors))
                self.assertIn("Level 9 refactored lessons", l9_errors[0])

                clean_multiline = (
                    "if x == 0 {\n"
                    "    return None;\n"
                    "}\n"
                    'let s = "if x == 0 { return None; }";\n'
                )
                clean_block = verify_course.CodeBlock(
                    file_path=l9_path,
                    line_no=20,
                    info="rust",
                    body=clean_multiline,
                    fence_len=3,
                    end_line=25,
                )
                clean_errors: list[str] = []
                verify_course.verify_rust_block_line_length(clean_block, root, clean_errors)
                self.assertEqual(clean_errors, [], (rel_str, clean_errors))

            self.assertFalse(
                hasattr(verify_course, "TEMP_SKIP_SINGLE_LINE_RETURN_GUARD_FILES"),
                "TEMP_SKIP_SINGLE_LINE_RETURN_GUARD_FILES must be removed after Level 5 rebuild",
            )
            l5_path = root / "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md"
            l5_path.parent.mkdir(parents=True, exist_ok=True)
            l5_block = verify_course.CodeBlock(
                file_path=l5_path,
                line_no=30,
                info="rust",
                body=long_guard,
                fence_len=3,
                end_line=32,
            )
            l5_errors: list[str] = []
            verify_course.verify_rust_block_line_length(l5_block, root, l5_errors)
            self.assertEqual(len(l5_errors), 1, l5_errors)
            self.assertIn("single-line `if ... { return ... }`", l5_errors[0])

    def test_real_repository_passes_jammed_line_guardrail_and_level10_is_clean(self) -> None:
        self.assertFalse(
            hasattr(verify_course, "JAMMED_RUST_LINE_RATCHET"),
            "JAMMED_RUST_LINE_RATCHET must be deleted once all 77 lessons have zero jammed lines",
        )
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        for md in sorted(repo_root.glob("level-*/*.md")):
            if md.name == "README.md":
                continue
            text = md.read_text(encoding="utf-8")
            rust_blocks = [
                b
                for b in verify_course.extract_fenced_blocks(md, text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            verify_course.verify_lesson_rust_line_lengths(md, rust_blocks, repo_root, errors)
        self.assertEqual(errors, [])

    def test_prewarm_snapshot_snippets_normalizes_trailing_newlines_and_preserves_lex_len(
        self,
    ) -> None:
        from unittest import mock
        from verifier import rust_audit
        from verifier.snapshot import RepoSnapshot, use_snapshot

        body = 'fn sample() -> &\'static str { // note\n    "ok"\n}'
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                rust_audit.prewarm_snapshot_snippets(snap, [body], include_security_checks=True)
                with mock.patch.object(
                    rust_audit,
                    "run_ex_guard_audit_batch",
                    side_effect=AssertionError("unexpected subprocess spawn on cache hit"),
                ):
                    lex_nl = rust_audit.lex_rust2024_via_audit(body + "\n")
                    self.assertEqual(lex_nl.source, body + "\n")
                    self.assertEqual(len(lex_nl.masked_code), len(body + "\n"))
                    self.assertTrue(lex_nl.masked_code.endswith("\n"))
                    insp_nl = rust_audit.inspect_exercise_via_audit(body + "\n")
                    self.assertIsInstance(insp_nl, dict)
                    findings_nl = rust_audit.audit_ast_checks_via_audit(
                        body + "\n",
                        ["typestate"],
                        require_inline_mod=True,
                        check_sealed_unit_markers=True,
                        skip_cfg_test=False,
                    )
                    self.assertEqual(findings_nl, [])


class TestLetUnderscoreDropMythGuardrail(unittest.TestCase):
    def test_flags_arabic_and_english_drop_myth_claims_in_md_and_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-tokio" / "demo.md"
            md.parent.mkdir(parents=True)
            md_text = (
                "# Demo\n\n"
                "احذر من خطأ `let _ = permit;` (الذي يُسقط التصريح فورًا قبل تشغيل `work`).\n"
                "Writing `let _ = guard;` drops the mutex guard immediately.\n\n"
                "```rust\n"
                "let _ = lock; // releases the lock immediately\n"
                "```\n"
            )
            md.write_text(md_text, encoding="utf-8")
            md_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(md, md_text, root, md_errors)
            self.assertEqual(len(md_errors), 3, md_errors)
            self.assertTrue(all("let-underscore-drop-myth lint" in e for e in md_errors), md_errors)

            rs = root / "exercises" / "ex-04-atomics" / "src" / "demo.rs"
            rs.parent.mkdir(parents=True)
            rs_text = (
                "//! أو إسقاطه مبكرًا بـ `let _ = permit;`، حتى لا يتحرّر التصريح أثناء العمل\n"
                "/// `let _ = guard;` unlocks the mutex immediately.\n"
            )
            rs.write_text(rs_text, encoding="utf-8")
            rs_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(rs, rs_text, root, rs_errors)
            self.assertEqual(len(rs_errors), 2, rs_errors)

    def test_allows_accurate_negations_and_temporary_expressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-tokio" / "clean.md"
            md.parent.mkdir(parents=True)
            md_text = (
                "# Clean\n\n"
                "النمط `_` في `let _ = permit;` **لا ينقل ولا يُسقط** المتغير المحلي `permit` فورًا!\n"
                "بينما يُخطئ كثيرون في فهم سلوك `let _ = permit;` ويظنّون أنه يُسقط التصريح فورًا.\n"
                "`let _ = permit;` does NOT drop the permit immediately; use `drop(permit)` instead.\n"
                "`let _ = acquire_temp();` drops the temporary immediately at the semicolon.\n"
            )
            md.write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(md, md_text, root, errors)
            self.assertEqual(errors, [])

            rs = root / "examples" / "demo" / "src" / "lib.rs"
            rs.parent.mkdir(parents=True)
            rs_text = (
                "// `let _ = permit;` لا تُسقط `permit` فورًا؛ لتحرير فوري استدعِ `drop(permit)`\n"
                "// `let _ = permit;` must NOT release the semaphore permit immediately\n"
                "let _ = std::fs::remove_file(\"tmp\"); // drops result immediately\n"
            )
            rs.write_text(rs_text, encoding="utf-8")
            rs_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(rs, rs_text, root, rs_errors)
            self.assertEqual(rs_errors, [])

    def test_catches_previously_missed_level4_phrasings_and_multiline_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-tokio" / "missed.md"
            md.parent.mkdir(parents=True)
            md_text = (
                "# Missed Phrasings\n\n"
                "- **الفارق القاتل بين `let _permit = permit;` و `let _ = permit;`:** "
                "الربط باسمٍ (`_permit`) يبقي القيمة حيةً حتى نهاية النطاق، "
                "أمّا النمط المهمل `_` فيُسقط التصريح **فورًا عند الفاصلة المنقوطة** قبل بدء العمل الحاجب أصلًا!\n"
                "### خطأ قريب (Near-Miss): إسقاط التصريح (`let _ = permit;`) قبل بدء العمل الحاجب يكسر سقف التزامن\n"
                "**لماذا يفشل وقت التشغيل؟** النمط `let _ = permit;` لا ينشئ متغيرًا حيًا؛ "
                "بل ينقل `permit` ويُسقطه فورًا في نفس السطر قبل بدء العمل الحاجب.\n"
                "`let _ = permit;` تُسقط التصريح فورًا قبل تشغيل العمل.\n"
                "`let _ = tx;` releases the sender on the same line at the semicolon.\n\n"
                "```rust\n"
                "let _ = permit; // ❌ سقط التصريح هنا فورًا قبل الدخول إلى العمل الحاجب!\n"
                "// تجنّب كتابة `let _ = guard;` لأنه\n"
                "// يُسقط الحارس فورًا قبل بدء العمل\n"
                "```\n"
            )
            md.write_text(md_text, encoding="utf-8")
            md_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(md, md_text, root, md_errors)
            self.assertEqual(len(md_errors), 7, md_errors)
            self.assertTrue(all("let-underscore-drop-myth lint" in e for e in md_errors), md_errors)

            rs = root / "examples" / "level-04-tokio" / "src" / "missed.rs"
            rs.parent.mkdir(parents=True)
            rs_text = (
                "// إبقاء التصريح حيًا طوال مدة التنفيذ الحاجب (وليس `let _ = permit;` الذي يُسقطه فورًا!)\n"
                "/// احذر من `let _ = permit;` لأنه\n"
                "/// يُسقط التصريح فورًا قبل تشغيل `work`.\n"
                "/* Writing `let _ = lock;`\n"
                " * unlocks the mutex immediately at the semicolon. */\n"
            )
            rs.write_text(rs_text, encoding="utf-8")
            rs_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(rs, rs_text, root, rs_errors)
            self.assertEqual(len(rs_errors), 3, rs_errors)
            self.assertTrue(all("let-underscore-drop-myth lint" in e for e in rs_errors), rs_errors)

    def test_allows_accurate_three_way_contrast_prose_and_multiline_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-tokio" / "contrast.md"
            md.parent.mkdir(parents=True)
            md_text = (
                "# Contrast\n\n"
                "> **التصحيح:** احفظ تصريح `Semaphore` في متغير مسمّى (`let _permit = permit;`) "
                "لأن `let _ = expr;` يُسقط القيمة المؤقتة فورًا عند `;` "
                "بينما `let _ = permit;` لا يُسقط المتغير المحلي أصلًا!\n"
                "- ميّز بدقة بين `let _permit = permit;` (نقل وبقاء حتى نهاية المهمة) "
                "و `let _ = permit;` (لا يُسقط فورًا) "
                "و `let _ = sem.acquire().await;` (إسقاط فوري للمؤقت) "
                "و `drop(permit);` (إسقاط صريح فوري).\n"
                "1. وتذكّر أن `let _ = permit;` لا يُسقطه فورًا ولا ينقله للداخل، "
                "بينما `let _ = sem.acquire().await;` يُسقط المؤقت فورًا، و `drop(permit);` يحرّره صراحةً.\n"
                "Note: `let _ = permit;` does NOT drop immediately, whereas `let _ = sem.acquire().await;` "
                "drops the unnamed temporary immediately and `drop(permit);` drops immediately.\n"
            )
            md.write_text(md_text, encoding="utf-8")
            md_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(md, md_text, root, md_errors)
            self.assertEqual(md_errors, [])

            rs = root / "exercises" / "ex-04-atomics" / "src" / "contrast.rs"
            rs.parent.mkdir(parents=True)
            rs_text = (
                "/// - انتبه للتمييز الدقيق بين ثلاث صور:\n"
                "///   1. `let _ = permit;` في النطاق الخارجي **لا** تُسقط `permit` فورًا (بل تُبقيه حيًا حتى خروج\n"
                "///      النطاق الخارجي).\n"
                "///   2. `let _ = semaphore.acquire().await;` تُسقط القيمة المؤقتة غير المسمّاة فورًا عند الفاصلة المنقوطة.\n"
                "///   3. `drop(permit);` تُحرّره صراحةً وفورًا قبل تشغيل `work`.\n"
            )
            rs.write_text(rs_text, encoding="utf-8")
            rs_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(rs, rs_text, root, rs_errors)
            self.assertEqual(rs_errors, [])

    def test_real_repo_passes_let_underscore_drop_myth(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        for target in (
            repo_root / "level-04-concurrency-and-tokio" / "05-tokio-runtime-patterns-and-pitfalls.md",
            repo_root / "level-04-concurrency-and-tokio" / "05b-durable-queues-and-graceful-workers.md",
            repo_root / "examples" / "level-04-tokio" / "src" / "blocking_isolation.rs",
            repo_root / "exercises" / "ex-04-atomics" / "src" / "tokio_patterns.rs",
        ):
            verify_course.verify_let_underscore_drop_myth(
                target, target.read_text(encoding="utf-8"), repo_root, errors
            )
        self.assertEqual(errors, [])


class TestArabicTerminologyHygieneGuardrail(unittest.TestCase):
    def test_flags_garbled_randomize_and_arabic_reactor_in_level_md(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-tokio" / "05-demo.md"
            md.parent.mkdir(parents=True)
            md_text = (
                "# Demo\n\n"
                "افتراضيًا يُعشوائي `select!` ترتيب استطلاع الفروع.\n"
                "كما قد يعشوائي المجدول الاختيار.\n"
                "يشغّل وقت التشغيل مفاعل أحداث فوق epoll.\n"
                "لا تحجب المفاعل أثناء الإغلاق.\n"
                "كل وقت تشغيل يربط مهامه بمفاعله الخاص.\n"
            )
            md.write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_arabic_terminology_hygiene(md, md_text, root, errors)
            self.assertEqual(len(errors), 5, errors)
            self.assertTrue(all("arabic-terminology lint" in e for e in errors), errors)

    def test_allows_reactor_english_term_and_ignores_non_level_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-tokio" / "05-clean.md"
            md.parent.mkdir(parents=True)
            md_text = (
                "# Clean\n\n"
                "افتراضيًا يختار `select!` ترتيب استطلاع الفروع عشوائيًا.\n"
                "يتعاون `Executor` و `Reactor` عبر `Waker` دون حجب الـ `Reactor`.\n"
            )
            md.write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_arabic_terminology_hygiene(md, md_text, root, errors)
            self.assertEqual(errors, [])

            non_level = root / "README.md"
            non_level_text = (
                "مفاعل ومُعشوائي خارج مجلدات المستويات.\n\n"
                "```rust\n"
                "// مفاعل ومُعشوائي داخل كتلة كود لا تُحتسب\n"
                "let _ = 1;\n"
                "```\n"
            )
            non_level.write_text(non_level_text, encoding="utf-8")
            non_level_errors: list[str] = []
            verify_course.verify_arabic_terminology_hygiene(
                non_level, non_level_text, root, non_level_errors
            )
            self.assertEqual(len(non_level_errors), 4, non_level_errors)
            self.assertTrue(any("مُعشوائي" in e for e in non_level_errors), non_level_errors)
            self.assertTrue(any("مفاعل" in e for e in non_level_errors), non_level_errors)
            self.assertTrue(
                any("(in Rust comment)" in e for e in non_level_errors), non_level_errors
            )

    def test_real_repo_levels_pass_arabic_terminology_hygiene(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        for level_dir in sorted(repo_root.glob("level-*")):
            if not level_dir.is_dir():
                continue
            for md_file in sorted(level_dir.rglob("*.md")):
                verify_course.verify_arabic_terminology_hygiene(
                    md_file, md_file.read_text(encoding="utf-8"), repo_root, errors
                )
        self.assertEqual(errors, [])


class TestLevel02PedagogyTable(unittest.TestCase):
    def _run(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_pedagogical_ordering(md_file, md_body, root, errors)
            return errors

    def test_l2_01_rejects_premature_constructs_and_allows_structs_enums(self) -> None:
        rel = "level-02-domain-and-abstractions/01-structs-enums-and-adts.md"
        good_md = (
            "# 2.1 الهياكل والتعدادات\n\n"
            "```rust\n"
            "struct Port(u16);\n"
            "enum Mode { Read, Write }\n"
            "let p = Port(443);\n"
            "let m = Mode::Read;\n"
            "```\n"
        )
        self.assertEqual(self._run(rel, good_md), [])

        for bad_snippet, expected in (
            ("trait Greeter { fn hi(&self); }\n", "`trait`"),
            ("#[derive(Debug)]\nstruct S;\n", "`#[derive`"),
            ("impl From<u8> for u16 { fn from(x: u8) -> Self { x as u16 } }\n", "`impl From`"),
            ("let b = Box::new(1u8);\n", "`Box`"),
            ("let r: &dyn std::fmt::Display = &1;\n", "`dyn`"),
            ("struct Tag<T>(std::marker::PhantomData<T>);\n", "`PhantomData`"),
        ):
            errs = self._run(rel, f"# 2.1\n\n```rust\n{bad_snippet}```\n")
            self.assertTrue(errs, f"Expected error for {bad_snippet!r}")
            self.assertTrue(
                any("pedagogical-ordering lint" in e and expected in e for e in errs),
                errs,
            )

    def test_l2_02_and_03_enforce_progressive_gating(self) -> None:
        rel_02 = "level-02-domain-and-abstractions/02-generics-and-trait-bounds.md"
        good_02 = (
            "# 2.2\n\n```rust\n"
            "#[derive(Debug)]\nstruct Meter(u32);\n"
            "trait Measure { fn val(&self) -> u32; }\n"
            "impl Measure for Meter { fn val(&self) -> u32 { self.0 } }\n"
            "```\n"
        )
        self.assertEqual(self._run(rel_02, good_02), [])

        for bad_02 in (
            "let d: &dyn std::fmt::Debug = &1;\n",
            "impl TryFrom<u8> for S { type Error = &'static str; }\n",
            "let b = Box::new(1);\n",
            "struct P<T>(PhantomData<T>);\n",
        ):
            self.assertTrue(
                self._run(rel_02, f"# 2.2\n\n```rust\n{bad_02}```\n"),
                f"Lesson 2.2 should reject {bad_02!r}",
            )

        rel_03 = "level-02-domain-and-abstractions/03-associated-types-and-trait-objects.md"
        good_03 = (
            "# 2.3\n\n```rust\n"
            "trait Codec { type Error; }\n"
            "fn show(x: &dyn std::fmt::Debug) { let _ = x; }\n"
            "```\n"
        )
        self.assertEqual(self._run(rel_03, good_03), [])
        for bad_03 in ("let b = Box::new(1);\n", "struct P<T>(PhantomData<T>);\n"):
            self.assertTrue(
                self._run(rel_03, f"# 2.3\n\n```rust\n{bad_03}```\n"),
                f"Lesson 2.3 should reject {bad_03!r}",
            )

    def test_l2_04_05_reject_phantomdata_and_all_l2_reject_short_fn_main(self) -> None:
        for rel in (
            "level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md",
            "level-02-domain-and-abstractions/05-iterators-and-closures.md",
        ):
            errs = self._run(rel, "# L2\n\n```rust\nstruct S<T>(PhantomData<T>);\n```\n")
            self.assertTrue(any("PhantomData" in e for e in errs), errs)

        for rel in (
            "level-02-domain-and-abstractions/01-structs-enums-and-adts.md",
            "level-02-domain-and-abstractions/06-typestate-and-invariants.md",
            "level-02-domain-and-abstractions/07-collections-complexity-and-hashing.md",
        ):
            errs = self._run(
                rel,
                "# L2\n\n```rust\nfn main() {\n    let x = 1;\n    println!(\"{x}\");\n}\n```\n",
            )
            self.assertTrue(any("wraps code in `fn main()`" in e for e in errs), errs)

    def test_real_repo_level_02_passes_pedagogy_table(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        l2_dir = repo_root / "level-02-domain-and-abstractions"
        errors: list[str] = []
        for md_file in sorted(l2_dir.glob("*.md")):
            if md_file.name == "README.md":
                continue
            verify_course.verify_pedagogical_ordering(
                md_file, md_file.read_text(encoding="utf-8"), repo_root, errors
            )
        self.assertEqual(errors, [])


class TestCrossLevelConceptManifestAndFnv1aBan(unittest.TestCase):
    def _run_pedagogy(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_pedagogical_ordering(md_file, md_body, root, errors)
            return errors

    def _run_concept_first(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_concept_first_opening(md_file, md_body, root, errors)
            return errors

    def test_concept_manifest_rejects_premature_concepts_and_allows_at_introducing_level(
        self,
    ) -> None:
        # Level 2 rejects serde (L3), std::sync/Send/Sync/tokio (L4), and unsafe (L7)
        l2 = "level-02-domain-and-abstractions/06-typestate-and-invariants.md"
        for snippet, expected_lvl in (
            ("use serde::Deserialize;\n", "Level 3"),
            ("use std::sync::LazyLock;\n", "Level 4"),
            ("fn check<T: Send + Sync>() {}\n", "Level 4"),
            ("unsafe { let _ = 1; }\n", "Level 7"),
        ):
            errs = self._run_pedagogy(l2, f"# L2\n\n```rust\n{snippet}```\n")
            self.assertTrue(
                any("pedagogical-ordering lint" in e and expected_lvl in e for e in errs),
                (snippet, errs),
            )

        # Level 3 accepts serde, rejects Level 4 concurrency & Level 7 unsafe
        l3 = "level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md"
        self.assertEqual(
            self._run_pedagogy(l3, "# L3\n\n```rust\nuse serde::Serialize;\n```\n"),
            [],
        )
        for snippet, expected_lvl in (
            ("use std::sync::Arc;\n", "Level 4"),
            ("async fn fetch() { tokio::task::yield_now().await; }\n", "Level 4"),
            ("let p: *const u8 = std::ptr::null();\n", "Level 7"),
        ):
            errs = self._run_pedagogy(l3, f"# L3\n\n```rust\n{snippet}```\n")
            self.assertTrue(
                any("pedagogical-ordering lint" in e and expected_lvl in e for e in errs),
                (snippet, errs),
            )

        # Comments and string literals are masked so "unsafe path" does not trigger false positives
        l5 = "level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md"
        self.assertEqual(
            self._run_pedagogy(
                l5,
                '# L5\n\n```rust\n// unsafe comment\nlet msg = "unsafe path";\n```\n',
            ),
            [],
        )
        # Level 7 accepts unsafe and raw pointers
        l7 = "level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md"
        self.assertEqual(
            self._run_pedagogy(
                l7,
                "# L7\n\n```rust\nlet x = 1u8;\nlet p: *const u8 = &x;\nunsafe { let _ = *p; }\n```\n",
            ),
            [],
        )

    def test_12_level_fnv1a_ban_catches_64bit_and_32bit_and_allows_l2_7_and_prose(self) -> None:
        intro = "# عنوان\n\n## القسم\n\nشرح تمهيدي كافٍ قبل الكود.\n\n"
        for rel, snippet in (
            (
                "level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md",
                "fn fnv64(b: &[u8]) -> u64 { b.len() as u64 }\n",
            ),
            (
                "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
                "let h = 0xcbf29ce484222325u64.wrapping_mul(0x100000001b3);\n",
            ),
            (
                "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
                "let h32 = 0x811c9dc5u32.wrapping_mul(0x01000193);\n",
            ),
            (
                "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
                "fn fnv1a_tag(x: &[u8]) -> u32 { x.len() as u32 }\n",
            ),
        ):
            errs = self._run_concept_first(rel, f"{intro}```rust\n{snippet}```\n")
            self.assertTrue(
                any("non-cryptographic FNV-1a" in e for e in errs),
                (rel, errs),
            )

        # Benign Level 2.7 HashMap example is explicitly allowed
        l2_7 = "level-02-domain-and-abstractions/07-collections-complexity-and-hashing.md"
        self.assertEqual(
            self._run_concept_first(
                l2_7,
                f"{intro}```rust\nlet h = 0xcbf29ce484222325u64.wrapping_mul(0x100000001b3);\n```\n",
            ),
            [],
        )

        # Prose warnings about FNV-1a remain allowed
        l6_5c = "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md"
        self.assertEqual(
            self._run_concept_first(
                l6_5c,
                "# عنوان\n\n## تحذير\n\nلا تستخدم fnv1a أو 0xcbf29ce484222325 في الأمن.\n\n```rust\nlet ok = true;\n```\n",
            ),
            [],
        )

    def test_real_repo_passes_cross_level_concept_manifest(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        for md_file in sorted(repo_root.glob("level-*/*.md")):
            if md_file.name == "README.md":
                continue
            verify_course.verify_pedagogical_ordering(
                md_file, md_file.read_text(encoding="utf-8"), repo_root, errors
            )
        self.assertEqual(errors, [])


class TestStarterLabNoFacadeLinksAndZeroExemptions(unittest.TestCase):
    def test_rejects_zero_todo_facade_and_comment_only_todo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            facade = root / "exercises" / "ex-06-web-security" / "src" / "facade.rs"
            facade.parent.mkdir(parents=True)
            facade.write_text(
                "// Re-export facade; implement todo!() inside concrete submodules.\n"
                "pub mod submod;\n"
                "pub use submod::*;\n",
                encoding="utf-8",
            )
            lesson = root / "level-06-web-and-application-security" / "01b-demo.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# 6.1b\n\n"
                "- **مختبر البداية (`Starter Lab`):** طبّق التمرين في "
                "[`src/facade.rs`](../exercises/ex-06-web-security/src/facade.rs).\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_starter_lab_no_facade_links(lesson, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("starter-lab-facade lint", errors[0])
            self.assertIn("exercises/ex-06-web-security/src/facade.rs", errors[0])

    def test_rejects_multiline_starter_lab_facade_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            facade = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            facade.parent.mkdir(parents=True)
            facade.write_text("pub mod retry;\n", encoding="utf-8")
            lesson = root / "level-05-web-and-databases" / "02-demo.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# 5.2\n\n"
                "- **مختبر بداية عملي (`Starter Lab`):**\n"
                "  - طبّق التمرين في [`lib.rs`](../exercises/ex-05-web-db/src/lib.rs).\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_starter_lab_no_facade_links(lesson, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("exercises/ex-05-web-db/src/lib.rs", errors[0])

    def test_allows_submod_with_todo_and_drills_and_non_starter_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            submod = root / "exercises" / "ex-06-web-security" / "src" / "submod.rs"
            submod.parent.mkdir(parents=True)
            submod.write_text("pub fn solve() { todo!() }\n", encoding="utf-8")

            drill = root / "exercises" / "ex-06-web-security" / "drills" / "drill_01.rs"
            drill.parent.mkdir(parents=True)
            drill.write_text("fn main() {}\n", encoding="utf-8")

            lib_rs = root / "exercises" / "ex-06-web-security" / "src" / "lib.rs"
            lib_rs.write_text("#![cfg_attr(not(test), no_std)]\npub mod submod;\n", encoding="utf-8")

            lesson = root / "level-06-web-and-application-security" / "01b-demo.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# 6.1b\n\n"
                "- **مختبر البداية (`Starter Lab`):** طبّق `solve` في "
                "[`src/submod.rs`](../exercises/ex-06-web-security/src/submod.rs) "
                "والتدريب في [`drill_01.rs`](../exercises/ex-06-web-security/drills/drill_01.rs).\n\n"
                "- **ملاحظة بنية:** تستخدم [`lib.rs`](../exercises/ex-06-web-security/src/lib.rs) "
                "تنظيم الوحدات القياسي.\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_starter_lab_no_facade_links(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_universal_45_line_limit_and_zero_legacy_exemptions(self) -> None:
        self.assertFalse(hasattr(verify_course, "_LEGACY_RUST_BLOCK_MAX_LINES"))
        self.assertFalse(hasattr(verify_course, "_PARALLEL_LOCKED_PEDAGOGY_EXEMPT"))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel in (
                "level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md",
                "level-06-web-and-application-security/05b-cache-poisoning-and-race-conditions.md",
            ):
                lesson = root / rel
                lesson.parent.mkdir(parents=True, exist_ok=True)
                ok_block = verify_course.CodeBlock(
                    file_path=lesson,
                    line_no=10,
                    fence_len=3,
                    info="rust",
                    body="\n".join(f"let v_{i} = {i};" for i in range(45)),
                )
                ok_errors: list[str] = []
                verify_course.verify_rust_block_length(ok_block, root, ok_errors)
                self.assertEqual(ok_errors, [], rel)

                bad_block = verify_course.CodeBlock(
                    file_path=lesson,
                    line_no=10,
                    fence_len=3,
                    info="rust",
                    body="\n".join(f"let v_{i} = {i};" for i in range(46)),
                )
                bad_errors: list[str] = []
                verify_course.verify_rust_block_length(bad_block, root, bad_errors)
                self.assertEqual(len(bad_errors), 1, rel)
                self.assertIn("46 lines", bad_errors[0])
                self.assertIn("45 lines", bad_errors[0])

            # Former _PARALLEL_LOCKED_PEDAGOGY_EXEMPT lesson is now strictly enforced.
            l5_1b = root / "level-05-web-and-databases" / "01b-grpc-tonic-and-tower-middleware.md"
            l5_1b.parent.mkdir(parents=True, exist_ok=True)
            jammed_text = (
                "# 5.1b\n\n"
                "## قسم\n\n"
                "شرح تمهيدي كافٍ قبل الكود.\n\n"
                "```rust\n"
                "let a = 1; let b = 2;\n"
                "```\n"
            )
            l5_1b.write_text(jammed_text, encoding="utf-8")
            q_errors: list[str] = []
            verify_course.verify_level_quality_guardrails(l5_1b, jammed_text, root, q_errors)
            self.assertTrue(any("jammed-line lint" in e for e in q_errors), q_errors)

    def test_real_repo_passes_starter_lab_no_facade_links(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        for md_file in sorted(repo_root.glob("level-*/*.md")):
            if md_file.name == "README.md":
                continue
            verify_course.verify_starter_lab_no_facade_links(
                md_file, md_file.read_text(encoding="utf-8"), repo_root, errors
            )
        self.assertEqual(errors, [])

    def test_level10_concept_first_headings_for_all_fenced_blocks_and_readme(self) -> None:
        # Positive: all 6 real Level 10 Markdown files (including README.md) pass
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        for md_file in sorted((real_root / "level-10-os-nostd-and-ebpf").glob("*.md")):
            verify_course.verify_concept_first_opening(
                md_file, md_file.read_text(encoding="utf-8"), real_root, real_errors
            )
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l10_dir = root / "level-10-os-nostd-and-ebpf"
            l10_dir.mkdir(parents=True)

            # Positive synthetic Level 10 README.md with Arabic prose before fenced blocks
            readme = l10_dir / "README.md"
            good_readme = (
                "# المستوى 10\n\n"
                "مقدمة عربية واضحة للمستوى العاشر.\n\n"
                "## أوامر التحقق\n\n"
                "شغّل الأمر التالي للتحقق من نقاء البناء بدون مكتبة قياسية:\n\n"
                "```bash\n"
                "cargo check -p ex-10-nostd-mmio\n"
                "```\n"
            )
            readme.write_text(good_readme, encoding="utf-8")
            ok_readme_errors: list[str] = []
            verify_course.verify_concept_first_opening(readme, good_readme, root, ok_readme_errors)
            self.assertEqual(ok_readme_errors, [])

            # Negative: Level 10 README.md heading opens directly with a ```text diagram or ```bash block
            bad_readme = (
                "# المستوى 10\n\n"
                "## مخطط معماري\n\n"
                "```text\n"
                "[Ethernet] -> [IPv4] -> [UDP]\n"
                "```\n\n"
                "## أوامر التشغيل\n\n"
                "Run this command:\n\n"
                "```bash\n"
                "cargo test -p ex-10-nostd-mmio\n"
                "```\n"
            )
            readme.write_text(bad_readme, encoding="utf-8")
            bad_readme_errors: list[str] = []
            verify_course.verify_concept_first_opening(readme, bad_readme, root, bad_readme_errors)
            self.assertEqual(len(bad_readme_errors), 2, bad_readme_errors)
            self.assertTrue(any("fenced `text` block" in e for e in bad_readme_errors), bad_readme_errors)
            self.assertTrue(any("fenced `bash` block" in e for e in bad_readme_errors), bad_readme_errors)

            # Negative: Level 10 lesson heading opens directly with ASCII diagram (plain ``` and ```text)
            lesson = l10_dir / "04-ebpf-kernel-observability-aya.md"
            bad_lesson = (
                "# 10.4 eBPF\n\n"
                "## مسار الحزمة\n\n"
                "```\n"
                "NIC -> XDP -> PASS/DROP\n"
                "```\n\n"
                "### خطأ قريب (Near-Miss)\n\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n"
            )
            lesson.write_text(bad_lesson, encoding="utf-8")
            bad_lesson_errors: list[str] = []
            verify_course.verify_concept_first_opening(lesson, bad_lesson, root, bad_lesson_errors)
            self.assertEqual(len(bad_lesson_errors), 3, bad_lesson_errors)
            self.assertTrue(any("working-opening lint" in e for e in bad_lesson_errors), bad_lesson_errors)
            self.assertTrue(any("concept-first lint" in e and "fenced `diagram/code` block" in e for e in bad_lesson_errors), bad_lesson_errors)
            self.assertTrue(any("first Rust code block" in e for e in bad_lesson_errors), bad_lesson_errors)

            # All 12 levels' README.md files AND lessons enforce heading-to-fence Arabic prose,
            # even when separated by blank lines or HTML comments like `<!-- verify: ... -->`
            l04_readme = root / "level-04-concurrency-and-tokio" / "README.md"
            l04_readme.parent.mkdir(parents=True)
            l04_text = "## أوامر Miri\n\n```bash\ncargo +nightly miri test\n```\n"
            l04_readme.write_text(l04_text, encoding="utf-8")
            l04_errors: list[str] = []
            verify_course.verify_concept_first_opening(l04_readme, l04_text, root, l04_errors)
            self.assertEqual(len(l04_errors), 1, l04_errors)
            self.assertIn("fenced `bash` block", l04_errors[0])

            # Negative: HTML comment (even with Arabic text) does NOT satisfy heading prose guardrail
            l07_dir = root / "level-07-unsafe-ffi-and-miri"
            l07_dir.mkdir(parents=True)
            l07_lesson = l07_dir / "01-raw-pointers-and-soundness.md"
            l07_bad = (
                "# 7.1 المؤشرات الخام\n\n"
                "### خطأ قريب (Near-Miss): تقليص العمر\n\n"
                "<!-- verify: uncoded-compile-fail -->\n"
                "<!-- تعليق مخفي لا يُحتسَب شرحًا -->\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n"
            )
            l07_lesson.write_text(l07_bad, encoding="utf-8")
            l07_bad_errors: list[str] = []
            verify_course.verify_concept_first_opening(l07_lesson, l07_bad, root, l07_bad_errors)
            self.assertEqual(len(l07_bad_errors), 1, l07_bad_errors)
            self.assertIn("zero preceding explanation", l07_bad_errors[0])

            # Positive: visible Arabic prose before HTML comment passes cleanly
            l07_good = (
                "# 7.1 المؤشرات الخام\n\n"
                "### خطأ قريب (Near-Miss): تقليص العمر\n\n"
                "يشرح هذا المثال سبب رفض المترجم لتقليص العمر:\n\n"
                "<!-- verify: uncoded-compile-fail -->\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n"
            )
            l07_lesson.write_text(l07_good, encoding="utf-8")
            l07_good_errors: list[str] = []
            verify_course.verify_concept_first_opening(l07_lesson, l07_good, root, l07_good_errors)
            self.assertEqual(l07_good_errors, [])

            # Positive: all real Markdown files across all 12 levels (lessons + README.md) pass
            all_levels_errors: list[str] = []
            for md_file in sorted(real_root.glob("level-*/*.md")):
                verify_course.verify_concept_first_opening(
                    md_file, md_file.read_text(encoding="utf-8"), real_root, all_levels_errors
                )
            self.assertEqual(all_levels_errors, [])

    def test_level10_prose_function_symbol_parity(self) -> None:
        # Positive: all 5 real Level 10 lesson files pass
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        for md_file in sorted((real_root / "level-10-os-nostd-and-ebpf").glob("0*.md")):
            verify_course.verify_level10_prose_function_parity(
                md_file, md_file.read_text(encoding="utf-8"), real_root, real_errors
            )
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l10_dir = root / "level-10-os-nostd-and-ebpf"
            l10_dir.mkdir(parents=True)
            crate_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            crate_src.mkdir(parents=True)
            (crate_src / "xdp.rs").write_text(
                "pub fn xdp_filter_packet(_pkt: &[u8]) -> u8 { 0 }\n",
                encoding="utf-8",
            )

            lesson = l10_dir / "04-ebpf-kernel-observability-aya.md"
            good_md = (
                "# 10.4 eBPF\n\n"
                "تجمع الدالة `xdp_guard_udp_amp` بين `strip_vlan_tags()` و `xdp_filter_packet`، "
                "كما تتعامل النواة مع `sk_buff` و `bpf_loop` و `write_volatile`.\n\n"
                "```rust\n"
                "fn strip_vlan_tags(pkt: &[u8]) -> Option<usize> { Some(pkt.len()) }\n"
                "fn xdp_guard_udp_amp(pkt: &[u8]) -> bool { strip_vlan_tags(pkt).is_some() }\n"
                "```\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_level10_prose_function_parity(lesson, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative: prose promises `xdp_guard_udp_amp` and `missing_helper()`, while
            # `xdp_guard_udp_amp` only appears in a Rust comment inside the code block
            bad_md = (
                "# 10.4 eBPF\n\n"
                "تنفّذ الدالة `xdp_guard_udp_amp` الفحص الكامل وتستدعي `missing_helper()`.\n\n"
                "```rust\n"
                "// xdp_guard_udp_amp is only mentioned in a comment!\n"
                "fn xdp_guard_eth(pkt: &[u8]) -> bool { !pkt.is_empty() }\n"
                "```\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_level10_prose_function_parity(lesson, bad_md, root, bad_errors)
            self.assertEqual(len(bad_errors), 2, bad_errors)
            self.assertTrue(any("`xdp_guard_udp_amp`" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("`missing_helper`" in e for e in bad_errors), bad_errors)


class TestLevel09CrateSymbolParity(unittest.TestCase):
    def test_repo_level09_lessons_pass_crate_symbol_parity(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        l9_dir = repo_root / "level-09-networking-crypto-and-pqc"
        errors: list[str] = []
        cache: dict[str, object] = {}
        for lesson in sorted(l9_dir.glob("0*.md")):
            verify_course.verify_level09_crate_symbol_parity(
                lesson,
                lesson.read_text(encoding="utf-8"),
                repo_root,
                errors,
                example_symbols_cache=cache,
            )
        self.assertEqual(errors, [])

    def test_synthetic_level09_crate_symbol_parity_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            tok_src = root / "examples" / "token-primitives" / "src"
            tok_src.mkdir(parents=True)
            (tok_src / "lib.rs").write_text(
                "pub struct CanonicalEd25519Key;\n"
                "pub struct Hs256Key;\n"
                "pub struct PasetoLocalKey;\n"
                "pub struct SecretBuffer;\n",
                encoding="utf-8",
            )
            pqc_src = root / "examples" / "level-09-crypto-pqc" / "src"
            pqc_src.mkdir(parents=True)
            (pqc_src / "lib.rs").write_text(
                "pub struct AeadOpener;\n"
                "pub struct SealedEnvelope;\n"
                "pub fn envelope_aad_len(_a: usize, _b: usize) -> usize { 0 }\n"
                "fn internal_only_helper() {}\n",
                encoding="utf-8",
            )

            l9_dir = root / "level-09-networking-crypto-and-pqc"
            l9_dir.mkdir(parents=True)
            lesson = l9_dir / "02b-cryptographic-token-security-jwt-paseto-oauth.md"

            good_md = (
                "### 4. كيف تجمع `token-primitives` هذه الثوابت في الإنتاج؟\n\n"
                "- تستخدم `Hs256Key` و `PasetoLocalKey` و `CanonicalEd25519Key` و `SecretBuffer`.\n"
                "- وتوفّر `examples/level-09-crypto-pqc/src/lib.rs` كلًا من `AeadOpener` و `SealedEnvelope` و `envelope_aad_len`.\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_level09_crate_symbol_parity(lesson, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative 1: false VerifyingKey::verify_strict claim under token-primitives heading
            # even when an external inline snippet mentions VerifyingKey::verify_strict!
            bad_md = (
                "```rust\n"
                "// [خارجي: يتطلب ed25519-dalek]\n"
                "fn demo(k: VerifyingKey) { let _ = k.verify_strict(); }\n"
                "```\n\n"
                "### 4. كيف تجمع `token-primitives` هذه الثوابت في الإنتاج؟\n\n"
                "- تستخدم `Ed25519` دالة `VerifyingKey::verify_strict` وتخزن `MissingCrateType`.\n"
                "- وفي `examples/level-09-crypto-pqc/src/lib.rs` توجد `internal_only_helper` و `GhostEnvelope`.\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_level09_crate_symbol_parity(lesson, bad_md, root, bad_errors)
            self.assertTrue(
                any("VerifyingKey::verify_strict" in e and "level09-crate-symbol-parity" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("MissingCrateType" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("internal_only_helper" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("GhostEnvelope" in e for e in bad_errors),
                bad_errors,
            )


class TestLevel07RebuiltGuardrails(unittest.TestCase):
    def test_level07_rejects_table_or_diagram_before_opening_rust_program(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l7_dir = root / "level-07-unsafe-ffi-and-miri"
            l7_dir.mkdir(parents=True)
            lesson = l7_dir / "01-demo.md"

            table_first = (
                "# 7.1 عنوان تجريبي\n\n"
                "مقدمة عربية مختصرة.\n\n"
                "## مقارنة قبل الكود\n\n"
                "شرح تمهيدي للجدول.\n\n"
                "| العمود 1 | العمود 2 |\n"
                "| --- | --- |\n"
                "| أ | ب |\n\n"
                "## برنامج\n\n"
                "شرح قبل الكود.\n\n"
                "```rust\n"
                "let x = 1;\n"
                'println!("{x}");\n'
                "// 1\n"
                "```\n\n"
                "## ملحق: تحصين\n\n"
                "تفاصيل متقدمة.\n"
            )
            lesson.write_text(table_first, encoding="utf-8")
            table_errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(lesson, table_first, root, table_errors)
            self.assertTrue(
                any("working-opening lint" in e and "Markdown table" in e for e in table_errors),
                table_errors,
            )

            diagram_first = (
                "# 7.1 عنوان تجريبي\n\n"
                "مقدمة عربية مختصرة.\n\n"
                "## مخطط قبل الكود\n\n"
                "شرح للمخطط.\n\n"
                "```text\n"
                "[A] -> [B]\n"
                "```\n\n"
                "## برنامج\n\n"
                "شرح قبل الكود.\n\n"
                "```rust\n"
                "let x = 1;\n"
                'println!("{x}");\n'
                "// 1\n"
                "```\n\n"
                "## ملحق: تحصين\n\n"
                "تفاصيل متقدمة.\n"
            )
            lesson.write_text(diagram_first, encoding="utf-8")
            diagram_errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(lesson, diagram_first, root, diagram_errors)
            self.assertTrue(
                any("working-opening lint" in e and "fenced `text`" in e for e in diagram_errors),
                diagram_errors,
            )

            # Untouched level (e.g. Level 4) is NOT forced into the rebuilt working-opening rule
            l4_dir = root / "level-04-concurrency-and-tokio"
            l4_dir.mkdir(parents=True)
            l4_lesson = l4_dir / "01-demo.md"
            l4_lesson.write_text(table_first, encoding="utf-8")
            l4_errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(l4_lesson, table_first, root, l4_errors)
            self.assertEqual(l4_errors, [])

    def test_level07_requires_hardening_appendix_and_positive_opening_program(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l7_dir = root / "level-07-unsafe-ffi-and-miri"
            l7_dir.mkdir(parents=True)
            lesson = l7_dir / "02-demo.md"

            missing_appendix = (
                "# 7.2 عنوان تجريبي\n\n"
                "## برنامجك الأول\n\n"
                "شرح تمهيدي قبل البرنامج.\n\n"
                "```rust\n"
                "let x = 10;\n"
                'println!("x={x}");\n'
                "// x=10\n"
                "```\n"
            )
            lesson.write_text(missing_appendix, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(lesson, missing_appendix, root, errors)
            self.assertTrue(
                any("hardening-appendix lint" in e for e in errors),
                errors,
            )

            good_lesson = missing_appendix + "\n## ملحق: التحصين المتقدّم\n\nتفاصيل متقدّمة.\n"
            lesson.write_text(good_lesson, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(lesson, good_lesson, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_level07_enforces_100_char_limit_on_rust_code_and_safety_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l7_dir = root / "level-07-unsafe-ffi-and-miri"
            l7_dir.mkdir(parents=True)
            lesson = l7_dir / "04-demo.md"

            long_comment = "// SAFETY: " + ("أ" * 95)
            long_code = "let very_long_identifier_name = " + ("1 + " * 20) + "0;"
            md_body = (
                "# 7.4\n\n"
                "```rust\n"
                f"{long_comment}\n"
                f"{long_code}\n"
                "```\n"
            )
            lesson.write_text(md_body, encoding="utf-8")
            blocks = [
                b
                for b in verify_course.extract_fenced_blocks(lesson, md_body)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_lesson_rust_line_lengths(lesson, blocks, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("<= 100 chars" in e for e in errors), errors)

            # Level 8 is now also strictly enforced at <= 100 chars across all 12 levels
            l8_dir = root / "level-08-performance-profiling-simd"
            l8_dir.mkdir(parents=True)
            l8_lesson = l8_dir / "01-demo.md"
            l8_lesson.write_text(md_body, encoding="utf-8")
            l8_blocks = [
                b
                for b in verify_course.extract_fenced_blocks(l8_lesson, md_body)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            l8_errors: list[str] = []
            verify_course.verify_lesson_rust_line_lengths(l8_lesson, l8_blocks, root, l8_errors)
            self.assertEqual(len(l8_errors), 2, l8_errors)
            self.assertTrue(all("<= 100 chars" in e for e in l8_errors), l8_errors)

            # Non-lesson doc (README.md) keeps the 140-char default
            readme = root / "README.md"
            readme.write_text(md_body, encoding="utf-8")
            readme_blocks = [
                b
                for b in verify_course.extract_fenced_blocks(readme, md_body)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            readme_errors: list[str] = []
            verify_course.verify_lesson_rust_line_lengths(readme, readme_blocks, root, readme_errors)
            self.assertEqual(readme_errors, [])

    def test_real_level07_lessons_pass_all_rebuilt_guardrails(self) -> None:
        real_root = pathlib.Path(__file__).resolve().parents[2]
        l7_dir = real_root / "level-07-unsafe-ffi-and-miri"
        lessons = sorted(p for p in l7_dir.glob("0*.md"))
        self.assertEqual(len(lessons), 6)
        errors: list[str] = []
        for lesson in lessons:
            text = lesson.read_text(encoding="utf-8")
            verify_course.verify_curriculum_pedagogy(lesson, text, real_root, errors)
            rust_blocks = [
                b
                for b in verify_course.extract_fenced_blocks(lesson, text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            verify_course.verify_lesson_rust_line_lengths(lesson, rust_blocks, real_root, errors)
        self.assertEqual(errors, [])


class TestLevel04Guardrails(unittest.TestCase):
    """Regression tests for Level 4 intra-level tokio gating and lesson line-count cap."""

    def test_intra_level_tokio_gating_rejects_lessons_01_to_04_and_allows_05_and_05b(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l4_dir = root / "level-04-concurrency-and-tokio"
            l4_dir.mkdir(parents=True)

            tokio_md = (
                "# درس\n\n"
                "```rust\n"
                "async fn run() {\n"
                "    tokio::task::yield_now().await;\n"
                "}\n"
                "```\n"
            )
            for fname in (
                "01-threads-send-sync-and-channels.md",
                "02-atomics-and-memory-ordering.md",
                "03-lock-free-patterns.md",
                "04-async-internals-pin-and-executors.md",
            ):
                lesson = l4_dir / fname
                lesson.write_text(tokio_md, encoding="utf-8")
                errs: list[str] = []
                verify_course.verify_pedagogical_ordering(lesson, tokio_md, root, errs)
                self.assertTrue(
                    any("pedagogical-ordering lint" in e and "`tokio::`" in e for e in errs),
                    (fname, errs),
                )

            for fname in (
                "05-tokio-runtime-patterns-and-pitfalls.md",
                "05b-durable-queues-and-graceful-workers.md",
                "06-distributed-consensus-and-dst.md",
            ):
                lesson = l4_dir / fname
                lesson.write_text(tokio_md, encoding="utf-8")
                errs = []
                verify_course.verify_pedagogical_ordering(lesson, tokio_md, root, errs)
                self.assertEqual(errs, [], (fname, errs))

        # Real Level 4 lessons must pass intra-level pedagogical ordering.
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        for md_file in sorted((real_root / "level-04-concurrency-and-tokio").glob("0*.md")):
            verify_course.verify_pedagogical_ordering(
                md_file, md_file.read_text(encoding="utf-8"), real_root, real_errors
            )
        self.assertEqual(real_errors, [])

    def test_lesson_line_count_cap_rejects_over_700_lines_and_allows_450_and_real_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l4_dir = root / "level-04-concurrency-and-tokio"
            l4_dir.mkdir(parents=True)
            lesson = l4_dir / "05-tokio-runtime-patterns-and-pitfalls.md"

            ok_text = "\n".join(f"سطر {i}" for i in range(450)) + "\n"
            lesson.write_text(ok_text, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_lesson_line_count(lesson, ok_text, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_text = "\n".join(f"سطر {i}" for i in range(701)) + "\n"
            lesson.write_text(bad_text, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_lesson_line_count(lesson, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("lesson-bloat lint", bad_errors[0])
            self.assertIn("701 lines", bad_errors[0])

        # Real repository lessons must all pass the lesson line count cap / ratchet.
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        for md_file in sorted(real_root.glob("level-*/*.md")):
            if md_file.name == "README.md":
                continue
            verify_course.verify_lesson_line_count(
                md_file, md_file.read_text(encoding="utf-8"), real_root, real_errors
            )
        self.assertEqual(real_errors, [])


class TestExpandedRebuiltLevels5To12Guardrails(unittest.TestCase):
    """Verify expanded REBUILT_*_LEVELS enforcement across Levels 5-12."""

    def test_rebuilt_sets_cover_all_levels_5_to_12(self) -> None:
        expected_applied = {
            "level-05-web-and-databases",
            "level-06-web-and-application-security",
            "level-07-unsafe-ffi-and-miri",
            "level-08-performance-profiling-simd",
            "level-09-networking-crypto-and-pqc",
            "level-10-os-nostd-and-ebpf",
            "level-11-reverse-engineering-and-hardening",
            "level-12-formal-verification-and-capstone",
        }
        self.assertEqual(set(verify_course.REBUILT_WORKING_OPENING_LEVELS), expected_applied)
        self.assertEqual(set(verify_course.REBUILT_APPENDIX_LEVELS), expected_applied)
        expected_all_12 = {
            "level-01-foundations",
            "level-02-domain-and-abstractions",
            "level-03-tooling-errors-testing-macros",
            "level-04-concurrency-and-tokio",
            *expected_applied,
        }
        self.assertEqual(set(verify_course.ALL_COURSE_LEVELS), expected_all_12)
        self.assertEqual(set(verify_course.REBUILT_STRICT_RUST_LINE_LEVELS), expected_all_12)
        self.assertEqual(set(verify_course.REBUILT_STRICT_NON_RUST_LINE_LEVELS), expected_all_12)

    def test_working_opening_allows_protobuf_contract_and_rejects_diagram_across_l5_l12(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l5_dir = root / "level-05-web-and-databases"
            l5_dir.mkdir(parents=True)
            proto_lesson = l5_dir / "01b-grpc-demo.md"
            proto_md = (
                "# 5.1ب gRPC\n\n"
                "## 1. عقد الخدمة\n\n"
                "نبدأ بعقد `.proto` قبل الشيفرة المولّدة:\n\n"
                "```protobuf\n"
                'syntax = "proto3";\n'
                "package greeter;\n"
                "```\n\n"
                "ثم نشغّل `build.rs`:\n\n"
                "```rust\n"
                "let x = 1;\n"
                'println!("{x}");\n'
                "// 1\n"
                "```\n\n"
                "## ملحق: التحصين الإنتاجي\n\n"
                "تفاصيل.\n"
            )
            proto_lesson.write_text(proto_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(proto_lesson, proto_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

            l12_dir = root / "level-12-formal-verification-and-capstone"
            l12_dir.mkdir(parents=True)
            bad_lesson = l12_dir / "01-demo.md"
            bad_md = (
                "# 12.1 تحقق صوري\n\n"
                "## مخطط أولًا\n\n"
                "شرح للمخطط.\n\n"
                "```text\n"
                "A -> B\n"
                "```\n\n"
                "## برنامج\n\n"
                "شرح قبل الكود.\n\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n\n"
                "## ملحق: تحصين\n\n"
                "تفاصيل.\n"
            )
            bad_lesson.write_text(bad_md, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(bad_lesson, bad_md, root, bad_errors)
            self.assertTrue(
                any("working-opening lint" in e and "fenced `text`" in e for e in bad_errors),
                bad_errors,
            )

    def test_appendix_accepts_l8_arabic_heading_and_rejects_missing_appendix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l8_dir = root / "level-08-performance-profiling-simd"
            l8_dir.mkdir(parents=True)
            lesson = l8_dir / "01-demo.md"
            base = (
                "# 8.1 ذاكرة\n\n"
                "## برنامج أول\n\n"
                "شرح قبل الكود.\n\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n"
            )
            lesson.write_text(base, encoding="utf-8")
            missing_errs: list[str] = []
            verify_course.verify_curriculum_pedagogy(lesson, base, root, missing_errs)
            self.assertTrue(any("hardening-appendix lint" in e for e in missing_errs), missing_errs)

            with_l8_app = base + "\n## ملحق التحصين الإنتاجي: حدود الكاش\n\nتفاصيل.\n"
            lesson.write_text(with_l8_app, encoding="utf-8")
            ok_errs: list[str] = []
            verify_course.verify_curriculum_pedagogy(lesson, with_l8_app, root, ok_errs)
            self.assertEqual(ok_errs, [])

    def test_strict_non_rust_line_width_enforced_on_rebuilt_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l11_dir = root / "level-11-reverse-engineering-and-hardening"
            l11_dir.mkdir(parents=True)
            lesson = l11_dir / "01-demo.md"

            over_line = "a" * 111
            ok_line = "a" * 110
            bad_md = (
                "# 11.1 تحليل\n\n"
                "## برنامج\n\n"
                "شرح قبل الكود.\n\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n\n"
                "## مخطط\n\n"
                "شرح للمخطط.\n\n"
                "```text\n"
                f"{over_line}\n"
                "```\n\n"
                "## ملحق: تحصين\n\n"
                "تفاصيل.\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            bad_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(lesson, bad_md, root, bad_errs)
            self.assertTrue(
                any("strict-non-rust-line lint" in e and "111 chars" in e for e in bad_errs),
                bad_errs,
            )

            good_md = bad_md.replace(over_line, ok_line)
            lesson.write_text(good_md, encoding="utf-8")
            ok_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(lesson, good_md, root, ok_errs)
            self.assertEqual(ok_errs, [])

    def test_real_levels_5_to_12_pass_all_rebuilt_guardrails(self) -> None:
        real_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        lesson_count = 0
        for lvl_name in sorted(verify_course.REBUILT_APPLIED_LEVELS):
            lvl_dir = real_root / lvl_name
            for md_file in sorted(lvl_dir.glob("*.md")):
                if md_file.name == "README.md":
                    continue
                lesson_count += 1
                text = md_file.read_text(encoding="utf-8")
                verify_course.verify_curriculum_pedagogy(md_file, text, real_root, errors)
                rust_blocks = [
                    b
                    for b in verify_course.extract_fenced_blocks(md_file, text)
                    if b.info_tokens and b.info_tokens[0] == "rust"
                ]
                verify_course.verify_lesson_rust_line_lengths(md_file, rust_blocks, real_root, errors)
        self.assertGreaterEqual(lesson_count, 49)
        self.assertEqual(errors, [])

    def test_strict_line_widths_enforced_across_all_12_levels_including_l1_l5_l7_l8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rust_over = "let x = " + ("1" * 95) + ";"
            non_rust_over = "b" * 111
            for lvl_dir_name in (
                "level-01-foundations",
                "level-05-web-and-databases",
                "level-07-unsafe-ffi-and-miri",
                "level-08-performance-profiling-simd",
            ):
                lvl_dir = root / lvl_dir_name
                lvl_dir.mkdir(parents=True, exist_ok=True)
                lesson = lvl_dir / "01-demo.md"
                md = (
                    "# Demo\n\n"
                    "## برنامج\n\n"
                    "شرح قبل الكود.\n\n"
                    "```rust\n"
                    f"{rust_over}\n"
                    "```\n\n"
                    "```text\n"
                    f"{non_rust_over}\n"
                    "```\n\n"
                    "## ملحق: تحصين\n\n"
                    "تفاصيل.\n"
                )
                lesson.write_text(md, encoding="utf-8")
                rust_blocks = [
                    b
                    for b in verify_course.extract_fenced_blocks(lesson, md)
                    if b.info_tokens and b.info_tokens[0] == "rust"
                ]
                rust_errs: list[str] = []
                verify_course.verify_lesson_rust_line_lengths(lesson, rust_blocks, root, rust_errs)
                self.assertTrue(
                    any("strict rebuilt-level guardrail limit of 100 chars" in e for e in rust_errs),
                    (lvl_dir_name, rust_errs),
                )

                non_rust_errs: list[str] = []
                verify_course.verify_rebuilt_level_guardrails(lesson, md, root, non_rust_errs)
                self.assertTrue(
                    any("strict-non-rust-line lint" in e and "111 chars" in e for e in non_rust_errs),
                    (lvl_dir_name, non_rust_errs),
                )

    def test_compiled_opening_check_rejects_ignored_norun_and_uncompiled_skip_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l8_dir = root / "level-08-performance-profiling-simd"
            l8_dir.mkdir(parents=True)
            lesson = l8_dir / "01-demo.md"

            def _make_md(fence: str, body: str) -> str:
                return (
                    "# 8.1 Demo\n\n"
                    "## برنامج\n\n"
                    "شرح.\n\n"
                    f"```{fence}\n"
                    f"{body}\n"
                    "```\n\n"
                    "## ملحق: تحصين\n\n"
                    "تفاصيل.\n"
                )

            rejected_cases = [
                ("rust,ignore", "let x = 1;"),
                ("rust,no_run", "let x = 1;"),
                ("rust", "// [أداة: يتطلب cargo-asm]\nlet x = 1;"),
                ("rust", "// [ليلي: يتطلب nightly]\n#![feature(portable_simd)]\nfn main() {}"),
                ("rust", "// [no_std: مثال توضيحي]\nfn init() {}"),
                ("rust", "// فقط تعليق بلا شيفرة"),
                ("rust", "// [خارجي: يتطلب aya-ebpf]\nuse aya_ebpf::programs::XdpContext;\nfn broken( {"),
            ]
            for fence, body in rejected_cases:
                md = _make_md(fence, body)
                lesson.write_text(md, encoding="utf-8")
                errs: list[str] = []
                verify_course.verify_rebuilt_level_guardrails(lesson, md, root, errs)
                self.assertTrue(
                    any("working-opening lint" in e for e in errs),
                    f"Expected working-opening lint for ({fence!r}, {body!r}), got: {errs}",
                )

            accepted_cases = [
                ("rust", "let x = 42;\nprintln!(\"{x}\");\n// 42"),
                (
                    "rust",
                    '// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]\n'
                    "fn main() {}",
                ),
            ]
            for fence, body in accepted_cases:
                md = _make_md(fence, body)
                lesson.write_text(md, encoding="utf-8")
                errs = []
                verify_course.verify_rebuilt_level_guardrails(lesson, md, root, errs)
                self.assertEqual(errs, [], f"Unexpected errors for ({fence!r}, {body!r}): {errs}")


class TestExcludedPlatformDomainsGate(unittest.TestCase):
    """Verify permanent Windows PE/COFF & MSVC and macOS/XNU/apple-darwin/Mach-O lesson gate."""

    def test_rejects_windows_pe_and_macos_darwin_macho_teaching_across_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-11-reverse-engineering-and-hardening" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            bad_md = (
                "# 11.1 تحليل\n\n"
                "## تحليل Mach-O في macOS\n\n"
                "نقارن PE/COFF مع ELF عبر `IMAGE_DOS_HEADER` و`IMAGE_NT_HEADERS` و`pe_parser`.\n"
                "الهدف `x86_64-pc-windows-msvc` و`aarch64-apple-darwin` مع نواة `xnu`.\n\n"
                "```rust\n"
                "struct MyHeader { magic: u32 } // Mach-O LC_SEGMENT_64\n"
                "```\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_excluded_platform_domains(lesson, bad_md, root, errors)
            for token in (
                "PE/COFF",
                "IMAGE_DOS_HEADER",
                "IMAGE_NT_HEADERS",
                "pe_parser",
                "x86_64-pc-windows-msvc",
                "apple-darwin",
                "xnu",
                "LC_SEGMENT_64",
            ):
                self.assertTrue(
                    any("excluded-platform-domain lint" in e and token in e for e in errors),
                    f"expected violation for {token!r}, got: {errors}",
                )
            self.assertTrue(
                any("forbidden Mach-O teaching content" in e for e in errors),
                errors,
            )

    def test_allows_linux_elf_and_incidental_elf_macho_mention(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-07-unsafe-ffi-and-miri" / "06-rust-2024-edition-features.md"
            lesson.parent.mkdir(parents=True)
            clean_md = (
                "# 7.6 ميزات Rust 2024\n\n"
                "| السمة | الغرض |\n"
                "| --- | --- |\n"
                "| `#[unsafe(link_section)]` | منع أخطاء أقسام ELF/Mach-O |\n\n"
                "التحليل يركّز على ثنائيات Linux ELF (x86_64-unknown-linux-gnu).\n"
            )
            lesson.write_text(clean_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_excluded_platform_domains(lesson, clean_md, root, errors)
            self.assertEqual(errors, [])


class TestDeferredLevel0503AndLevel08RegressionGates(unittest.TestCase):
    """Verify permanent Level 5.3 auth and Level 8 profiling/SIMD markdown regression gates."""

    def test_level05_03_rejects_heading_skip_expired_timestamps_and_tautological_sqli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l53 = root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
            l53.parent.mkdir(parents=True)
            bad_md = (
                "# 5.3 المصادقة\n\n"
                "## 1. المصادقة\n\n"
                "## 3. قفزة في الترقيم\n\n"
                "```rust\n"
                "let exp: u64 = 1_715_000_000;\n"
                "assert!(true);\n"
                "assert_eq!(exp, exp);\n"
                'let sql = "SELECT * FROM users WHERE name = \' OR \'1\'=\'1";\n'
                'assert!(sql.contains("\' OR \'1\'=\'1"));\n'
                "```\n"
            )
            l53.write_text(bad_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_level05_03_regression_guards(l53, bad_md, root, errors)
            self.assertTrue(any("breaks consecutive numbering" in e for e in errors), errors)
            self.assertTrue(any("expired 2023/2024 Unix timestamp" in e for e in errors), errors)
            self.assertTrue(any("tautological `assert!(true)`" in e for e in errors), errors)
            self.assertTrue(any("compares identical expressions" in e for e in errors), errors)
            self.assertTrue(any("tautological SQLi" in e for e in errors), errors)

            good_md = (
                "# 5.3 المصادقة\n\n"
                "## 1. المصادقة\n\n"
                "## 2. التفويض\n\n"
                "```rust\n"
                "let exp = std::time::SystemTime::now()\n"
                "    .duration_since(std::time::UNIX_EPOCH)\n"
                "    .unwrap_or_default()\n"
                "    .as_secs() + 600;\n"
                "assert!(exp > 0);\n"
                "```\n\n"
                "```rust\n"
                "// deterministic-clock-test\n"
                "let fixed_exp = 1_700_000_000u64;\n"
                "assert_eq!(fixed_exp + 1, 1_700_000_001);\n"
                "```\n"
            )
            l53.write_text(good_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_level05_03_regression_guards(l53, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_level08_02_rejects_macos_apple_profiler_references(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l82 = root / "level-08-performance-profiling-simd" / "02-profiling-and-benchmarking.md"
            l82.parent.mkdir(parents=True)
            bad_md = (
                "# 8.2 التحليل\n\n"
                "يمكنك استخدام Xcode Instruments أو dtrace على macOS.\n"
            )
            l82.write_text(bad_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_level08_regression_guards(l82, bad_md, root, errors)
            self.assertTrue(any("Xcode" in e for e in errors), errors)
            self.assertTrue(any("Instruments" in e for e in errors), errors)
            self.assertTrue(any("dtrace" in e for e in errors), errors)
            self.assertTrue(any("macOS" in e for e in errors), errors)

            good_md = "# 8.2 التحليل\n\nنستخدم perf و samply و valgrind و llvm-mca على Linux.\n"
            l82.write_text(good_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_level08_regression_guards(l82, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_level08_04_rejects_broken_add_avx2_tail_skip_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l84 = root / "level-08-performance-profiling-simd" / "04-simd-vectorization-and-intrinsics.md"
            l84.parent.mkdir(parents=True)
            bad_md = (
                "# 8.4 SIMD\n\n"
                "```rust\n"
                "pub fn add_avx2(a: &[i32], b: &[i32], out: &mut [i32]) {\n"
                "    let ((ac, ar), (bc, br), (oc, or)) =\n"
                "        (a.as_chunks::<8>(), b.as_chunks::<8>(), out.as_chunks_mut::<8>());\n"
                "    for ((&x, &y), dst) in ar.iter().zip(br).zip(or) {\n"
                "        *dst = x.wrapping_add(y);\n"
                "    }\n"
                "}\n"
                "```\n"
            )
            l84.write_text(bad_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_level08_regression_guards(l84, bad_md, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level08-04-regression lint", errors[0])
            self.assertIn("add_avx2", errors[0])

            good_md = (
                "# 8.4 SIMD\n\n"
                "```rust\n"
                "pub fn add_avx2(a: &[i32], b: &[i32], out: &mut [i32]) {\n"
                "    let n = a.len().min(b.len()).min(out.len());\n"
                "    let (a, b, out) = (&a[..n], &b[..n], &mut out[..n]);\n"
                "    let ((ac, ar), (bc, br), (oc, or)) =\n"
                "        (a.as_chunks::<8>(), b.as_chunks::<8>(), out.as_chunks_mut::<8>());\n"
                "    for ((&x, &y), dst) in ar.iter().zip(br).zip(or) {\n"
                "        *dst = x.wrapping_add(y);\n"
                "    }\n"
                "}\n"
                "```\n"
            )
            l84.write_text(good_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_level08_regression_guards(l84, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])


class TestCrossLevelTopicOwnership(unittest.TestCase):
    def test_registry_declares_basic_syntax_and_all_four_security_domains(self) -> None:
        syntax_ids = {r.topic_id for r in verify_course.BASIC_SYNTAX_RETEACH_RULES}
        self.assertIn("turbofish", syntax_ids)
        for rule in verify_course.BASIC_SYNTAX_RETEACH_RULES:
            self.assertEqual(rule.legacy_heading_exemptions, ())

        domains = {r.domain for r in verify_course.CROSS_LEVEL_TOPIC_OWNERS}
        self.assertEqual(
            domains,
            {
                "graphql",
                "supply_chain",
                "linux_isolation",
                "tokens_auth",
                "sealed_traits",
                "hardware_keys_transport",
            },
        )

    def test_turbofish_heading_in_level_8_fails_with_file_line_and_owners(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l81 = root / "level-08-performance-profiling-simd" / "01-memory-layout-and-cache-locality.md"
            l81.parent.mkdir(parents=True)
            l81.write_text(
                "# 8.1 Memory Layout\n\n"
                "## مثال عملي\n\n"
                "### ما هو Turbofish (`::<T>`)؟\n\n"
                "نستخدم صياغة `::<T>` لتمرير النوع العام صراحةً عند استدعاء `size_of::<u64>()`.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l81])
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-08-performance-profiling-simd/01-memory-layout-and-cache-locality.md:5", errors[0])
            self.assertIn("cross-level-topic-ownership lint", errors[0])
            self.assertIn("Turbofish", errors[0])
            self.assertIn("level-01-foundations/01-cargo-variables-and-types.md (L1.1)", errors[0])
            self.assertIn("level-02-domain-and-abstractions/02-generics-and-trait-bounds.md (L2.2)", errors[0])

    def test_turbofish_multiline_teaching_block_in_level_11_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l11 = root / "level-11-reverse-engineering-and-hardening" / "01-reverse-engineering-and-assembly.md"
            l11.parent.mkdir(parents=True)
            l11.write_text(
                "# 11.1 Reverse Engineering\n\n"
                "## مثال عملي\n\n"
                "في Rust نستخدم عامل Turbofish (`::<T>`) لفك التباس `<` في موضع التعبير.\n"
                "نكتب النوع العام صراحةً بين `::<` و`>` عندما لا يستطيع المترجم استنتاجه.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l11])
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md:5", errors[0])
            self.assertIn("multi-line", errors[0])
            self.assertIn("Turbofish", errors[0])

    def test_turbofish_concise_one_line_reminder_and_concrete_api_heading_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l84 = root / "level-08-performance-profiling-simd" / "04-simd-vectorization-and-intrinsics.md"
            l84.parent.mkdir(parents=True)
            l84.write_text(
                "# 8.4 SIMD\n\n"
                "### لماذا يجب تقليم الشرائح قبل `as_chunks::<8>()`؟\n\n"
                "*(تذكير سريع: صياغة `::<T>` تمرّر النوع العام صراحةً؛ راجع [الدرس 1.1](../level-01-foundations/01-cargo-variables-and-types.md) و[الدرس 2.2](../level-02-domain-and-abstractions/02-generics-and-trait-bounds.md)).*\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l84])
            self.assertEqual(errors, [])

    def test_duplicating_slsa_sigstore_in_level_9_4_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l94 = root / "level-09-networking-crypto-and-pqc" / "04-fuzzing-and-supply-chain-hardening.md"
            l94.parent.mkdir(parents=True)
            l94.write_text(
                "# 9.4 Fuzzing & Supply Chain\n\n"
                "## بناء سلسلة التوريد\n\n"
                "توثّق شهادة `SLSA` مصدر البناء داخل بيئة `CI` معزولة.\n"
                "يستخدم `Sigstore` مع `cosign` توقيعًا بلا مفاتيح طويلة الأمد عبر `Fulcio`.\n"
                "يضغط `cargo-auditable` شجرة التبعيات بصيغة `SBOM` داخل الثنائي.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l94])
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md:5", errors[0])
            self.assertIn("supply_chain", errors[0])
            self.assertIn(
                "level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md (L11.5)",
                errors[0],
            )

    def test_duplicating_seccomp_landlock_in_level_11_4_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l114 = root / "level-11-reverse-engineering-and-hardening" / "04-advanced-linux-internals-io-uring-and-isolation.md"
            l114.parent.mkdir(parents=True)
            l114.write_text(
                "# 11.4 Advanced Linux Internals\n\n"
                "### أساسيات `seccomp-bpf` و`Landlock`\n\n"
                "تفاصيل مكررة عن تصفية استدعاءات النظام.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l114])
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md:3", errors[0])
            self.assertIn("linux_isolation", errors[0])
            self.assertIn(
                "level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md (L10.3)",
                errors[0],
            )

    def test_duplicating_graphql_fragment_bombs_and_field_auth_in_level_5_1c_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l51c = root / "level-05-web-and-databases" / "01c-graphql-in-rust-and-security.md"
            l51c.parent.mkdir(parents=True)
            l51c.write_text(
                "# 5.1c GraphQL\n\n"
                "## تحصين الاستعلامات\n\n"
                "### قنابل المقاطع (`Fragment Bombs`) وتفويض الحقول (`Field-Level Authorization`)\n\n"
                "شرح مطوّل لهجمات التضخيم وتكديس الأسماء المستعارة.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l51c])
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-05-web-and-databases/01c-graphql-in-rust-and-security.md:5", errors[0])
            self.assertIn("graphql", errors[0])
            self.assertIn(
                "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md (L6.5c)",
                errors[0],
            )

    def test_duplicating_pae_wire_framing_in_non_owner_lesson_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l62 = root / "level-06-web-and-application-security" / "02-authorization-and-access-control.md"
            l62.parent.mkdir(parents=True)
            l62.write_text(
                "# 6.2 Authorization\n\n"
                "### لماذا تأطير `PAE` (`Pre-Authentication Encoding`) إلزامي؟\n\n"
                "شرح تشريح `PASETO v4.public` بالتفصيل.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l62])
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("tokens_auth", errors[0])
            self.assertIn(
                "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md (L9.2b)",
                errors[0],
            )

    def test_valid_bridge_links_owasp_index_table_and_canonical_owners_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l67 = root / "level-06-web-and-application-security" / "07-owasp-2020-2026-matrix-and-rust-defenses.md"
            l67.parent.mkdir(parents=True)
            l67.write_text(
                "# 6.7 OWASP Matrix\n\n"
                "## مصفوفة سلسلة التوريد\n\n"
                "| البند | الأداة | الدرس المرجعي |\n"
                "| --- | --- | --- |\n"
                "| Build hygiene | `cargo-deny`, `cargo-audit`, `cargo-vet` | [9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md) |\n"
                "| Post-build attestation | `SBOM`, `SLSA`, `Sigstore`, `cargo-auditable` | [11.5](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md) |\n\n"
                "- راجع `SLSA` و`SBOM` و`Sigstore` بالتفصيل في [الدرس 11.5](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md).\n",
                encoding="utf-8",
            )
            l115 = root / "level-11-reverse-engineering-and-hardening" / "05-supply-chain-sbom-slsa-and-observability.md"
            l115.parent.mkdir(parents=True)
            l115.write_text(
                "# 11.5 SBOM & SLSA\n\n"
                "## 1. قوائم المكونات البرمجية (`SBOM`) وتضمينها بـ `cargo-auditable`\n\n"
                "## 2. مستويات `SLSA v1.2` والتوقيع عبر `Sigstore`\n\n"
                "يضغط `cargo-auditable` التبعيات بصيغة `CycloneDX`/`SPDX` ويوقّع `cosign` ظرف `DSSE`.\n",
                encoding="utf-8",
            )
            l11 = root / "level-01-foundations" / "01-cargo-variables-and-types.md"
            l11.parent.mkdir(parents=True)
            l11.write_text(
                "# 1.1 Foundations\n\n"
                "### عامل Turbofish (`::<T>`)\n\n"
                "في Rust نستخدم Turbofish لتمرير النوع العام صراحةً.\n"
                "مثال ذلك `size_of::<u64>()`.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(
                root, errors, lesson_files=[l67, l115, l11]
            )
            self.assertEqual(errors, [])

    def test_duplicating_sealed_traits_and_l9_l11_hardware_transport_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            l62 = root / "level-06-web-and-application-security" / "02-authorization-idor-and-data-exposure.md"
            l62.parent.mkdir(parents=True)
            l62.write_text(
                "# 6.2 Authorization\n\n"
                "## ما هو نمط السمة المختومة (`Sealed Trait`)؟\n\n"
                "شرح مكرر لـ `mod sealed`.\n",
                encoding="utf-8",
            )
            l62_errs: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, l62_errs, lesson_files=[l62])
            self.assertEqual(len(l62_errs), 1, l62_errs)
            self.assertIn("sealed_traits", l62_errs[0])
            self.assertIn("L6.1", l62_errs[0])

            l92 = root / "level-09-networking-crypto-and-pqc" / "02-classical-crypto-constant-time-and-zeroize.md"
            l92.parent.mkdir(parents=True)
            l92.write_text(
                "# 9.2 Classical Crypto\n\n"
                "### مجمّع جلسات `PKCS#11` و`TPM 2.0`\n\n"
                "شرح مكرر للعتاد.\n",
                encoding="utf-8",
            )
            l92_errs: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, l92_errs, lesson_files=[l92])
            self.assertEqual(len(l92_errs), 1, l92_errs)
            self.assertIn("hardware_keys_transport", l92_errs[0])
            self.assertIn("L11.3", l92_errs[0])

            l91 = root / "level-09-networking-crypto-and-pqc" / "01-binary-protocols-and-zero-copy.md"
            l91.write_text(
                "# 9.1 Binary Protocols\n\n"
                "## بروتوكولات النقل الآمن (`rustls` و`quinn`)\n\n"
                "شرح مكرر للنقل الآمن.\n",
                encoding="utf-8",
            )
            l91_errs: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, l91_errs, lesson_files=[l91])
            self.assertEqual(len(l91_errs), 1, l91_errs)
            self.assertIn("hardware_keys_transport", l91_errs[0])
            self.assertIn("L11.3", l91_errs[0])

            l113 = root / "level-11-reverse-engineering-and-hardening" / "03-secure-transport-and-hardware-keys.md"
            l113.parent.mkdir(parents=True)
            l113.write_text(
                "# 11.3 Secure Transport\n\n"
                "### اشتقاق الالتزام الرباعي `CMT-4` و`NonceSequence`\n\n"
                "شرح مكرر لـ AEAD.\n",
                encoding="utf-8",
            )
            l113_errs: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, l113_errs, lesson_files=[l113])
            self.assertEqual(len(l113_errs), 1, l113_errs)
            self.assertIn("hardware_keys_transport", l113_errs[0])
            self.assertIn("L9.2", l113_errs[0])

    def test_real_repository_passes_cross_level_topic_ownership(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        errors: list[str] = []
        verify_course.verify_cross_level_topic_ownership(repo_root, errors)
        self.assertEqual(errors, [])


class TestRustIgnorePositiveAstSafetyAudit(unittest.TestCase):
    """Verify AST-backed syntax & safety auditing for positive `rust,ignore` blocks."""

    def _run_governance(self, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-10-os-nostd-and-ebpf" / "04-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(md_body, encoding="utf-8")
            rust_blocks = [
                b
                for b in verify_course.extract_fenced_blocks(lesson, md_body)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                lesson, md_body, rust_blocks, root, errors
            )
            return errors

    def test_rejects_undocumented_unsafe_block_and_unsafe_fn_in_rust_ignore(self) -> None:
        md = (
            "# Demo\n\n"
            "```rust,ignore\n"
            "// [خارجي: يتطلب aya-ebpf]\n"
            "pub unsafe fn read_reg(p: *const u32) -> u32 {\n"
            "    unsafe { core::ptr::read_volatile(p) }\n"
            "}\n"
            "```\n"
        )
        errors = self._run_governance(md)
        self.assertTrue(
            any("positive `rust,ignore` block contains `unsafe {`" in e for e in errors),
            errors,
        )
        self.assertTrue(
            any("declares `unsafe fn read_reg`" in e for e in errors),
            errors,
        )

    def test_accepts_documented_unsafe_block_and_if_unsafe_and_unsafe_fn_in_rust_ignore(
        self,
    ) -> None:
        md = (
            "# Demo\n\n"
            "```rust,ignore\n"
            "// [خارجي: يتطلب aya-ebpf]\n"
            "/// # Safety\n"
            "/// Caller guarantees `p` is valid and aligned.\n"
            "pub unsafe fn check_reg(p: *const u32) -> bool {\n"
            "    // SAFETY: pointer validity is guaranteed by the function's safety contract.\n"
            "    if unsafe { core::ptr::read_volatile(p) } != 0 {\n"
            "        return true;\n"
            "    }\n"
            "    false\n"
            "}\n"
            "```\n"
        )
        errors = self._run_governance(md)
        self.assertEqual(errors, [])

    def test_rejects_invalid_rust_syntax_in_positive_rust_ignore(self) -> None:
        md = (
            "# Demo\n\n"
            "```rust,ignore\n"
            "// [خارجي: يتطلب aya-ebpf]\n"
            "pub fn broken( {\n"
            "}\n"
            "```\n"
        )
        errors = self._run_governance(md)
        self.assertTrue(
            any("failed `syn` 2 Rust syntax audit" in e for e in errors),
            errors,
        )


class TestPhase1VerifierHardening(unittest.TestCase):
    def test_allowed_bridge_files_honored_in_cross_level_topic_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bridge = root / "level-05-web-and-databases" / "03-bridge.md"
            non_bridge = root / "level-05-web-and-databases" / "04-other.md"
            bridge.parent.mkdir(parents=True)
            content = "## مقدمة عن TopicX\n\nشرح TopicX هنا.\n"
            bridge.write_text(content, encoding="utf-8")
            non_bridge.write_text(content, encoding="utf-8")

            rule = verify_course.CrossLevelTopicOwnershipRule(
                topic_id="demo-bridge-topic",
                domain="auth",
                display_name="TopicX",
                canonical_owners=("level-06-web-and-application-security/01-auth.md",),
                owner_labels=("Level 6.1",),
                heading_pattern=verify_course.re.compile(r"\bTopicX\b"),
                prose_signal_pattern=verify_course.re.compile(r"\bTopicX\b"),
                allowed_bridge_files=("level-05-web-and-databases/03-bridge.md",),
            )
            with mock.patch.object(
                verify_course._markdown_checks,
                "CROSS_LEVEL_TOPIC_OWNERS",
                (rule,),
            ):
                bridge_errors: list[str] = []
                verify_course.verify_cross_level_topic_ownership(
                    root, bridge_errors, lesson_files=[bridge]
                )
                self.assertEqual(bridge_errors, [])

                non_bridge_errors: list[str] = []
                verify_course.verify_cross_level_topic_ownership(
                    root, non_bridge_errors, lesson_files=[non_bridge]
                )
                self.assertEqual(len(non_bridge_errors), 1, non_bridge_errors)
                self.assertIn("TopicX", non_bridge_errors[0])

    def test_excluded_platform_domains_scans_sources_readme_and_wordpress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            # 1. مصادر.txt with excluded PE/COFF reference is flagged.
            sources = root / "مصادر.txt"
            sources.write_text("- Microsoft PE/COFF Format — https://example.com\n", encoding="utf-8")
            src_errors: list[str] = []
            verify_course.verify_excluded_platform_domains(
                sources, sources.read_text(encoding="utf-8"), root, src_errors
            )
            self.assertEqual(len(src_errors), 1, src_errors)
            self.assertIn("مصادر.txt:1", src_errors[0])

            # 2. Root README.md allows explicit out-of-scope disclaimer line, flags leaks elsewhere.
            readme = root / "README.md"
            readme_text = (
                "- **خارج النطاق (مستبعَد صراحةً):** داخليات أنظمة `Windows Internals` و`macOS XNU`.\n"
                "- شرح `WordPress` و `wp-admin` هنا.\n"
            )
            readme.write_text(readme_text, encoding="utf-8")
            readme_errors: list[str] = []
            verify_course.verify_excluded_platform_domains(
                readme, readme_text, root, readme_errors
            )
            self.assertEqual(len(readme_errors), 2, readme_errors)
            self.assertTrue(all("README.md:2" in e for e in readme_errors), readme_errors)
            self.assertTrue(any("WordPress" in e for e in readme_errors), readme_errors)
            self.assertTrue(any("wp-admin" in e for e in readme_errors), readme_errors)

            # 3. Level README with excluded Windows/WordPress term is flagged.
            lvl_readme = root / "level-06-web-and-application-security" / "README.md"
            lvl_readme.parent.mkdir(parents=True)
            lvl_text = "# Level 6\n\nفحص `wp-login.php` على خادم ويب.\n"
            lvl_readme.write_text(lvl_text, encoding="utf-8")
            lvl_errors: list[str] = []
            verify_course.verify_excluded_platform_domains(
                lvl_readme, lvl_text, root, lvl_errors
            )
            self.assertEqual(len(lvl_errors), 1, lvl_errors)
            self.assertIn("wp-login", lvl_errors[0])

    def test_short_fn_main_wrapper_detected_with_three_plus_doc_or_attr_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            md = (
                "# Demo\n\n"
                "```rust\n"
                "/// Doc line 1\n"
                "/// Doc line 2\n"
                "/// Doc line 3\n"
                "#[allow(unused)]\n"
                "fn main() {\n"
                "    let x = 1;\n"
                "    assert_eq!(x, 1);\n"
                "}\n"
                "```\n"
            )
            lesson.write_text(md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_short_fn_main_wrappers(lesson, md, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("short-fn-main lint", errors[0])

    def test_skipped_positive_external_blocks_audited_for_syntax_and_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-07-unsafe-ffi-and-miri" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # Broken syntax in skipped `// [خارجي:` block is rejected.
            bad_syntax = (
                "# Demo\n\n"
                "```rust\n"
                "// [خارجي: يتطلب aya-ebpf]\n"
                "pub fn broken( {\n"
                "}\n"
                "```\n"
            )
            blocks = verify_course.extract_fenced_blocks(lesson, bad_syntax)
            err_syntax: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                lesson, bad_syntax, blocks, root, err_syntax
            )
            self.assertTrue(
                any("failed `syn` 2 Rust syntax audit" in e for e in err_syntax),
                err_syntax,
            )

            # Undocumented `unsafe {` in skipped `// [خارجي:` block is rejected.
            bad_unsafe = (
                "# Demo\n\n"
                "```rust\n"
                "// [خارجي: يتطلب aya-ebpf]\n"
                "pub fn read_ptr(p: *const u32) -> u32 {\n"
                "    unsafe { core::ptr::read_volatile(p) }\n"
                "}\n"
                "```\n"
            )
            blocks_u = verify_course.extract_fenced_blocks(lesson, bad_unsafe)
            err_unsafe: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                lesson, bad_unsafe, blocks_u, root, err_unsafe
            )
            self.assertTrue(
                any("without a preceding '// SAFETY:' comment" in e for e in err_unsafe),
                err_unsafe,
            )

            # Verus DSL `// [أداة: يتطلب Verus` is exempted from `syn` 2 Rust parsing.
            verus_md = (
                "# Demo\n\n"
                "```rust\n"
                "// [أداة: يتطلب Verus]\n"
                "verus! {\n"
                "    spec fn ok(x: int) -> bool { x >= 0 }\n"
                "}\n"
                "```\n"
            )
            blocks_v = verify_course.extract_fenced_blocks(lesson, verus_md)
            err_verus: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                lesson, verus_md, blocks_v, root, err_verus
            )
            self.assertEqual(err_verus, [])


class TestWave2B1MarkdownGuardrails(unittest.TestCase):
    def test_rebuilt_opening_15_line_cap_and_4_step_structure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-07-unsafe-ffi-and-miri" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # Negative 1: > 15 non-empty lines in opening block
            lines_16 = "\n".join(f"let v{i} = {i};" for i in range(16))
            md_long = (
                "# 7.1 عنوان\n\n"
                "مقدمة عربية واضحة قبل الشفرة الافتتاحية.\n\n"
                f"```rust\n{lines_16}\n```\n"
            )
            errors: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(lesson, md_long, root, errors)
            self.assertTrue(any("limit of 15 lines" in e for e in errors), errors)

            # Negative 2: missing pre-opening Arabic prose and appendix before first block
            md_bad_struct = (
                "# 7.1 عنوان\n\n"
                "## ملحق: تفاصيل\n\n"
                "```rust\nlet x = 1;\n```\n"
            )
            errors2: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(
                lesson, md_bad_struct, root, errors2
            )
            self.assertTrue(any("Arabic prose" in e for e in errors2), errors2)
            self.assertTrue(any("`## ملحق:`" in e for e in errors2), errors2)

    def test_external_snippet_hygiene_rejects_unlabeled_sibling_call_and_arbitrary_glob(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "02-demo.md"
            lesson.parent.mkdir(parents=True)

            # Standalone chunks without `الجزء N/M` cannot call helpers from another block
            md_unlabeled = (
                "# Demo\n\n"
                "```rust\n"
                "// [خارجي: يتطلب serde]\n"
                "fn parse_helper(raw: &str) -> usize { raw.len() }\n"
                "```\n\n"
                "```rust\n"
                "// [خارجي: يتطلب serde]\n"
                "pub fn run(input: &str) -> usize {\n"
                "    parse_helper(input)\n"
                "}\n"
                "```\n"
            )
            blocks = verify_course.extract_fenced_blocks(lesson, md_unlabeled)
            errors: list[str] = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks, root, errors)
            self.assertTrue(any("parse_helper" in e for e in errors), errors)

            # Arbitrary glob `use foo::*;` no longer suppresses undefined helper check
            md_bad_glob = (
                "```rust\n"
                "// [خارجي: يتطلب serde]\n"
                "use custom_crate::*;\n"
                "pub fn run() { ghost_helper(); }\n"
                "```\n"
            )
            blocks_glob = verify_course.extract_fenced_blocks(lesson, md_bad_glob)
            err_glob: list[str] = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks_glob, root, err_glob)
            self.assertTrue(any("ghost_helper" in e for e in err_glob), err_glob)

            # Prelude glob `use custom_crate::prelude::*;` no longer suppresses unknown local helpers;
            # only explicitly allowlisted prelude helpers (e.g. `proptest::prelude::*` -> `any`) pass.
            md_prelude_bad = (
                "```rust\n"
                "// [خارجي: يتطلب serde]\n"
                "use custom_crate::prelude::*;\n"
                "pub fn run() { prelude_helper(); }\n"
                "```\n"
            )
            blocks_pre_bad = verify_course.extract_fenced_blocks(lesson, md_prelude_bad)
            err_pre_bad: list[str] = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks_pre_bad, root, err_pre_bad)
            self.assertTrue(any("prelude_helper" in e for e in err_pre_bad), err_pre_bad)

            md_prelude_ok = (
                "```rust\n"
                "// [خارجي: يتطلب proptest]\n"
                "use proptest::prelude::*;\n"
                "pub fn strat() -> impl Strategy<Value = u32> { any::<u32>() }\n"
                "```\n"
            )
            blocks_pre_ok = verify_course.extract_fenced_blocks(lesson, md_prelude_ok)
            err_pre_ok: list[str] = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks_pre_ok, root, err_pre_ok)
            self.assertEqual(err_pre_ok, [])

    def test_glued_closing_bold_delimiter_and_governance_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-07-unsafe-ffi-and-miri" / "02-demo.md"
            lesson.parent.mkdir(parents=True)

            # Glued closing `**` after punctuation followed by a word character
            bold_errors: list[str] = []
            verify_course.verify_markdown_bold_delimiters(
                lesson, "نص **مهم.**تابع\n", root, bold_errors
            )
            self.assertTrue(any("cannot close strong emphasis" in e for e in bold_errors), bold_errors)

            # `rust,ignore` + `// ❌` with syntax error caught by `syn` 2
            bad_neg = (
                "# Demo\n\n"
                "```rust,ignore\n"
                "// ❌ خطأ\n"
                "fn broken( {\n"
                "}\n"
                "```\n"
            )
            blocks_neg = verify_course.extract_fenced_blocks(lesson, bad_neg)
            err_neg: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                lesson, bad_neg, blocks_neg, root, err_neg
            )
            self.assertTrue(any("syn" in e for e in err_neg), err_neg)

            # Compiled positive `unsafe fn` without `/// # Safety` or `// SAFETY:` rejected
            bad_unsafe_fn = (
                "# Demo\n\n"
                "```rust\n"
                "unsafe fn raw_read(p: *const u8) -> u8 {\n"
                "    // SAFETY: caller guarantees valid pointer.\n"
                "    unsafe { *p }\n"
                "}\n"
                "```\n"
            )
            blocks_ufn = verify_course.extract_fenced_blocks(lesson, bad_unsafe_fn)
            err_ufn: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                lesson, bad_unsafe_fn, blocks_ufn, root, err_ufn
            )
            self.assertTrue(any("`unsafe fn raw_read`" in e for e in err_ufn), err_ufn)

    def test_excluded_platform_domains_scanned_in_code_and_workflows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "demo" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_file.write_text("// Target: x86_64-apple-darwin Mach-O\n", encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_excluded_platform_domains(
                rs_file, rs_file.read_text(encoding="utf-8"), root, errors
            )
            self.assertGreaterEqual(len(errors), 1, errors)
            self.assertTrue(any("apple-darwin" in e or "Mach-O" in e for e in errors), errors)


class TestWave2DPermanentRatchets(unittest.TestCase):
    REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

    def test_level09_no_single_line_guard_covers_all_six_lessons(self) -> None:
        from verifier.markdown_checks import LEVEL_09_NO_SINGLE_LINE_GUARD_FILES

        expected = {
            "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
            "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
            "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
            "level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md",
            "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md",
            "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
        }
        self.assertTrue(expected.issubset(LEVEL_09_NO_SINGLE_LINE_GUARD_FILES))

    def test_level09_crate_ref_re_covers_secret_primitives_and_level09_fuzz(self) -> None:
        from verifier.markdown_checks import _LEVEL_09_CRATE_REF_RE

        for crate in ("level-09-crypto-pqc", "token-primitives", "secret-primitives", "level-09-fuzz"):
            self.assertIsNotNone(_LEVEL_09_CRATE_REF_RE.search(f"examples/{crate}"))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for crate in ("secret-primitives", "level-09-fuzz"):
                src = root / "examples" / crate / "src"
                src.mkdir(parents=True)
                (src / "lib.rs").write_text("pub fn real_api() {}\n", encoding="utf-8")
            lesson = root / "level-09-networking-crypto-and-pqc" / "04-demo.md"
            lesson.parent.mkdir(parents=True)
            bad_md = (
                "راجع `NonExistentSecretType` في `examples/secret-primitives`.\n"
                "راجع `NonExistentFuzzHarness` في `examples/level-09-fuzz`.\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            errs: list[str] = []
            verify_course.verify_level09_crate_symbol_parity(lesson, bad_md, root, errs)
            self.assertTrue(any("NonExistentSecretType" in e for e in errs), errs)
            self.assertTrue(any("NonExistentFuzzHarness" in e for e in errs), errs)

    def test_level06_core_rust_block_15_line_budget_ratchet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lines_16 = "\n".join(f"let x{i} = {i};" for i in range(16))
            lines_15 = "\n".join(f"let x{i} = {i};" for i in range(15))
            bad_md = (
                "# 6.1 Demo\n\nشرح.\n\n"
                "```rust\nlet ok = 1;\n```\n\n"
                "## 1. مثال\n\nشرح.\n\n"
                f"```rust\n{lines_16}\n```\n\n"
                "## ملحق: تحصين\n\nتفاصيل.\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            bad_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(lesson, bad_md, root, bad_errs)
            self.assertTrue(any("level06-core-budget lint" in e for e in bad_errs), bad_errs)

            good_md = (
                "# 6.1 Demo\n\nشرح.\n\n"
                f"```rust\n{lines_15}\n```\n\n"
                "## ملحق: تحصين\n\n"
                f"```rust\n{lines_16}\n```\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            good_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(lesson, good_md, root, good_errs)
            self.assertFalse(any("level06-core-budget lint" in e for e in good_errs), good_errs)

    def test_level09_structure_sequential_headings_and_anti_stub_ratchet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-09-networking-crypto-and-pqc" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            bad_md = (
                "# 9.1 Demo\n\n"
                "## 1. أول\n\n"
                "```rust\nfn demo() { todo!() }\n```\n\n"
                "## 3. ثالث مفقود الثاني\n\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            errs: list[str] = []
            verify_course.verify_level09_structure_and_anti_stub_guardrails(
                lesson, bad_md, root, errs
            )
            self.assertTrue(any("level09-heading-sequence lint" in e for e in errs), errs)
            self.assertTrue(any("level09-4step-structure lint" in e for e in errs), errs)
            self.assertTrue(any("level09-anti-stub lint" in e for e in errs), errs)

            good_md = (
                "# 9.1 Demo\n\n"
                "## 1. أول\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "## 2. ثانٍ\n\n"
                "## مثال عملي: تجربة\n\n"
                "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                "## خطأ شائع\n\n"
                "## توقّع النتيجة\n\n"
                "## تحدي\n\n"
                "## ملحق: تحصين\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            ok_errs: list[str] = []
            verify_course.verify_level09_structure_and_anti_stub_guardrails(
                lesson, good_md, root, ok_errs
            )
            self.assertEqual(ok_errs, [])

    def test_level10_bidi_xdp_readme_doctest_and_rust2024_safety_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l10_dir = root / "level-10-os-nostd-and-ebpf"
            l10_dir.mkdir(parents=True)

            # 1) Bidi parity
            l10_01 = l10_dir / "01-no-std-and-alloc.md"
            bad_bidi = "تهريب Bidi: `U+202A..=U+202E` و`U+2066..=U+2069` فقط.\n"
            l10_01.write_text(bad_bidi, encoding="utf-8")
            bidi_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(l10_01, bad_bidi, root, bidi_errs)
            self.assertTrue(any("level10-bidi-parity lint" in e and "U+061C" in e for e in bidi_errs), bidi_errs)

            good_bidi = "تهريب Bidi: `U+061C` و`U+200E`/`U+200F` و`U+202A..=U+202E` و`U+2066..=U+2069`.\n"
            ok_bidi_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(l10_01, good_bidi, root, ok_bidi_errs)
            self.assertEqual(ok_bidi_errs, [])

            # 2) XDP parity
            l10_04 = l10_dir / "04-ebpf-kernel-observability-aya.md"
            bad_xdp = "ICMP_MIN_HLEN = 4 و (8B/20B/4B) و l4.len() >= 4\n"
            xdp_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(l10_04, bad_xdp, root, xdp_errs)
            self.assertTrue(any("ICMP_MIN_HLEN = 8" in e for e in xdp_errs), xdp_errs)
            self.assertTrue(any("seen_fragment" in e for e in xdp_errs), xdp_errs)
            self.assertTrue(any("ICMP_MIN_HLEN = 4" in e for e in xdp_errs), xdp_errs)

            good_xdp = "ICMP_MIN_HLEN = 8 و seen_fragment و is_more_fragments\n"
            ok_xdp_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(l10_04, good_xdp, root, ok_xdp_errs)
            self.assertEqual(ok_xdp_errs, [])

            # 3) README compile_fail doctest count parity
            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True)
            (ex10_src / "lib.rs").write_text(
                "/// ```compile_fail,E0451\n/// let _ = 1;\n/// ```\n"
                "/// ```rust,compile_fail\n/// let _ = 2;\n/// ```\n",
                encoding="utf-8",
            )
            readme = l10_dir / "README.md"
            bad_readme = "- **16 اختبار توثيق `compile_fail`**.\n"
            readme_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(readme, bad_readme, root, readme_errs)
            self.assertTrue(any("level10-readme-doctest-parity lint" in e for e in readme_errs), readme_errs)

            good_readme = "- **2 اختبار توثيق `compile_fail`**.\n"
            ok_readme_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(readme, good_readme, root, ok_readme_errs)
            self.assertEqual(ok_readme_errs, [])

            # 4) Accurate Rust 2024 #[unsafe(no_mangle)] and unsafe extern "C" SAFETY diagnostics
            r24_md = (
                "# Demo\n\n"
                "```rust\n"
                "#[unsafe(no_mangle)]\n"
                'pub extern "C" fn exported() {}\n'
                'unsafe extern "C" { fn ext_fn(); }\n'
                "```\n"
            )
            l10_02 = l10_dir / "02-mmio-volatile-and-interrupts.md"
            blocks = verify_course.extract_fenced_blocks(l10_02, r24_md)
            gov_errs: list[str] = []
            verify_course.verify_lesson_code_block_governance(l10_02, r24_md, blocks, root, gov_errs)
            self.assertTrue(any("`#[unsafe(...)]` attribute" in e for e in gov_errs), gov_errs)
            self.assertTrue(any("`unsafe extern` block" in e for e in gov_errs), gov_errs)
            self.assertFalse(any("`unsafe {`" in e for e in gov_errs), gov_errs)


class TestWave3BSeat2PedagogyAndHygieneHardening(unittest.TestCase):
    def test_wave2c_opening_bypass_helpers_deleted(self) -> None:
        from verifier import markdown_checks

        self.assertFalse(hasattr(markdown_checks, "_DEFERRED_WAVE2C_OPENING_CRATES_RE"))
        self.assertFalse(hasattr(markdown_checks, "is_deferred_l05_extern"))

    def test_tightened_has_pre_opening_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-05-web-and-databases" / "01-demo.md"
            md.parent.mkdir(parents=True)
            # Only heading + HTML comment + horizontal rule before first Rust block -> fails
            weak = (
                "# 5.1\n\n"
                "<!-- comment -->\n"
                "---\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "## ملحق: تحصين\n\n"
                "تفاصيل.\n"
            )
            weak_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(md, weak, root, weak_errs)
            self.assertTrue(
                any("opening-prose" in e or "Arabic prose" in e for e in weak_errs),
                weak_errs,
            )

            # Genuine Arabic prose sentence before first Rust block -> passes
            good = (
                "# 5.1\n\n"
                "يشرح هذا المثال كيف تحجز Rust الذاكرة بأمان قبل تشغيل البرنامج.\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "## ملحق: تحصين\n\n"
                "تفاصيل.\n"
            )
            good_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(md, good, root, good_errs)
            self.assertEqual(good_errs, [])

    def test_core_snippet_line_cap_enforces_main_body_and_exempts_appendix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-02-ownership-and-borrowing" / "01-demo.md"
            md.parent.mkdir(parents=True)
            long_snippet = "\n".join(f"let v{i} = {i};" for i in range(18))
            text = (
                "# 2.1\n\n"
                "## افتتاح\n\n"
                "شرح تمهيدي قبل الكود الأول.\n\n"
                "```rust\nlet a = 1;\n```\n\n"
                "شرح بعد الكود الأول.\n\n"
                "## قسم أساسي\n\n"
                "شرح تمهيدي قبل الكود الثاني.\n\n"
                f"```rust\n{long_snippet}\n```\n\n"
                "شرح بعد الكود الثاني.\n\n"
                "## ملحق: تفاصيل متقدمة\n\n"
                "شرح في الملحق.\n\n"
                f"```rust\n{long_snippet}\n```\n"
            )
            md.write_text(text, encoding="utf-8")
            errs: list[str] = []
            verify_course.verify_core_snippet_line_cap(md, text, root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("core-snippet-cap lint", errs[0])

    def test_post_code_walkthroughs_and_main_body_table_lead_ins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-03-types-and-traits" / "01-demo.md"
            md.parent.mkdir(parents=True)
            bad_text = (
                "# 3.1\n\n"
                "## القسم الأول\n\n"
                "شرح تمهيدي قبل الكود.\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "## جدول المقارنة\n\n"
                "| أ | ب |\n"
                "|---|---|\n"
                "| 1 | 2 |\n"
            )
            md.write_text(bad_text, encoding="utf-8")
            walk_errs: list[str] = []
            verify_course.verify_post_code_walkthroughs(md, bad_text, root, walk_errs)
            self.assertEqual(len(walk_errs), 1, walk_errs)
            self.assertIn("post-code-walkthrough lint", walk_errs[0])

            table_errs: list[str] = []
            verify_course.verify_main_body_table_lead_ins(md, bad_text, root, table_errs)
            self.assertEqual(len(table_errs), 1, table_errs)
            self.assertIn("table-lead-in lint", table_errs[0])

            good_text = (
                "# 3.1\n\n"
                "## القسم الأول\n\n"
                "شرح تمهيدي قبل الكود.\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "يوضّح هذا الكود تعريف المتغير `x`.\n\n"
                "## جدول المقارنة\n\n"
                "يُلخّص الجدول التالي الفروقات الأساسية:\n\n"
                "| أ | ب |\n"
                "|---|---|\n"
                "| 1 | 2 |\n"
            )
            ok_walk: list[str] = []
            ok_table: list[str] = []
            verify_course.verify_post_code_walkthroughs(md, good_text, root, ok_walk)
            verify_course.verify_main_body_table_lead_ins(md, good_text, root, ok_table)
            self.assertEqual(ok_walk, [])
            self.assertEqual(ok_table, [])

    def test_arabic_calque_lexicon_scans_prose_and_rust_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-09-networking-crypto-and-pqc" / "01-demo.md"
            md.parent.mkdir(parents=True)
            text = (
                "# 9.1\n\n"
                "نرسل البيانات على السلك دون تشفير.\n\n"
                "```rust\n"
                "// نرسل الإطار على السلك هنا\n"
                "let _ = 1;\n"
                "```\n"
            )
            md.write_text(text, encoding="utf-8")
            errs: list[str] = []
            verify_course.verify_arabic_terminology_hygiene(md, text, root, errs)
            self.assertEqual(len(errs), 2, errs)
            self.assertTrue(any("(in Rust comment)" in e for e in errs), errs)

    def test_core_snippet_line_cap_rejects_main_body_external_block_over_15_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-05-web-and-databases" / "01b-demo.md"
            md.parent.mkdir(parents=True)
            ext_16_lines = "\n".join(
                ["// [خارجي: يتطلب tonic = \"0.12\"]"]
                + [f"let v{i} = {i};" for i in range(15)]
            )
            text = (
                "# 5.1b\n\n"
                "## برنامجك الأول\n\n"
                "شرح تمهيدي.\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "## القسم الثاني\n\n"
                "شرح قبل الكود الخارجي.\n\n"
                f"```rust\n{ext_16_lines}\n```\n\n"
                "<details><summary>الحل</summary>\n\n"
                f"```rust\n{ext_16_lines}\n```\n\n"
                "</details>\n\n"
                "## ملحق: تفاصيل متقدمة\n\n"
                f"```rust\n{ext_16_lines}\n```\n"
            )
            md.write_text(text, encoding="utf-8")
            errs: list[str] = []
            verify_course.verify_core_snippet_line_cap(md, text, root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("core-snippet-cap lint", errs[0])

    def test_bincode_ban_covers_repo_wide_readmes_sources_scripts_and_workflows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            targets = [
                ("examples/README.md", "استخدم bincode للترميز السريع.\n"),
                ("exercises/README.md", "نعتمد bincode في التمرين.\n"),
                ("examples/demo/README.md", "Add bincode to Cargo.toml.\n"),
                ("مصادر.txt", "bincode documentation https://example.com\n"),
                ("scripts/demo.sh", "#!/usr/bin/env bash\necho bincode\n"),
                (".github/workflows/ci.yml", "name: ci\nrun: cargo test -p bincode\n"),
            ]
            for rel_str, content in targets:
                p = root / rel_str
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
                errs: list[str] = []
                verify_course.verify_bincode_ban_markdown(p, content, root, errs)
                self.assertEqual(len(errs), 1, f"{rel_str}: {errs}")
                self.assertIn("sunset-crate lint", errs[0])

            # Advisory/warning and anti-pattern framing remain allowed.
            allowed_cases = [
                ("examples/README.md", "تجنّب bincode (RUSTSEC-2025-0141) واستخدم postcard.\n"),
                ("scripts/demo.sh", "# ❌ bincode\n"),
                (
                    "exercises/README.md",
                    "```toml\n# ❌ لا تستخدم\nbincode = \"1\"\n```\n",
                ),
            ]
            for rel_str, content in allowed_cases:
                p = root / rel_str
                errs_ok: list[str] = []
                verify_course.verify_bincode_ban_markdown(p, content, root, errs_ok)
                self.assertEqual(errs_ok, [], f"{rel_str}: {errs_ok}")

    def test_external_snippet_hygiene_scopes_multipart_chunks_and_prelude_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-10-os-nostd-and-ebpf" / "04-demo.md"
            md.parent.mkdir(parents=True)

            # Unrelated block defines `unrelated_helper`; `الجزء 1/2` must NOT inherit it.
            unrelated = verify_course.CodeBlock(
                file_path=md, line_no=5, end_line=9, fence_len=3, info="rust",
                body="fn unrelated_helper() -> u32 { 1 }\n",
            )
            chunk1_bad = verify_course.CodeBlock(
                file_path=md, line_no=12, end_line=18, fence_len=3, info="rust,ignore",
                body=(
                    "// [خارجي: الجزء 1/2 من foo/src/main.rs]\n"
                    "fn part_one() -> u32 { unrelated_helper() }\n"
                ),
            )
            chunk2_ok = verify_course.CodeBlock(
                file_path=md, line_no=22, end_line=28, fence_len=3, info="rust,ignore",
                body=(
                    "// [خارجي: الجزء 2/2 من foo/src/main.rs]\n"
                    "fn part_two() -> u32 { part_one() }\n"
                ),
            )
            errs: list[str] = []
            verify_course.verify_external_snippet_hygiene(
                md, [unrelated, chunk1_bad, chunk2_ok], root, errs
            )
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("unrelated_helper", errs[0])

            # `::prelude::*` allows known prelude helpers (e.g. `any`) but flags unknown local helpers.
            prelude_ok = verify_course.CodeBlock(
                file_path=md, line_no=32, end_line=38, fence_len=3, info="rust",
                body=(
                    "// [خارجي: يتطلب proptest]\n"
                    "use proptest::prelude::*;\n"
                    "fn strat() -> impl Strategy<Value = u32> { any::<u32>() }\n"
                ),
            )
            prelude_bad = verify_course.CodeBlock(
                file_path=md, line_no=42, end_line=48, fence_len=3, info="rust",
                body=(
                    "// [خارجي: يتطلب proptest]\n"
                    "use proptest::prelude::*;\n"
                    "fn run() -> u32 { mystery_local_helper() }\n"
                ),
            )
            errs_prelude: list[str] = []
            verify_course.verify_external_snippet_hygiene(
                md, [prelude_ok, prelude_bad], root, errs_prelude
            )
            self.assertEqual(len(errs_prelude), 1, errs_prelude)
            self.assertIn("mystery_local_helper", errs_prelude[0])

    def test_arabic_terminology_hygiene_scans_rs_comments_under_examples_and_exercises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_ex = root / "examples" / "demo" / "src" / "lib.rs"
            bad_ex.parent.mkdir(parents=True)
            bad_ex_src = (
                "/// يشغّل المفاعل ويعشوائي اختيار المنفذ على السلك.\n"
                "pub fn demo() {}\n"
            )
            bad_ex.write_text(bad_ex_src, encoding="utf-8")
            errs: list[str] = []
            verify_course.verify_arabic_terminology_hygiene(bad_ex, bad_ex_src, root, errs)
            self.assertGreaterEqual(len(errs), 3, errs)
            self.assertTrue(all("(in Rust comment)" in e for e in errs), errs)

            clean_ex = root / "exercises" / "ex-demo" / "src" / "lib.rs"
            clean_ex.parent.mkdir(parents=True)
            clean_src = (
                "/// يشغّل Reactor ويختار عشوائيًا المنفذ عبر الشبكة.\n"
                "pub fn ok() {}\n"
            )
            clean_ex.write_text(clean_src, encoding="utf-8")
            ok_errs: list[str] = []
            verify_course.verify_arabic_terminology_hygiene(clean_ex, clean_src, root, ok_errs)
            self.assertEqual(ok_errs, [])

        from verifier.markdown_checks import let_underscore_drop

        self.assertFalse(
            hasattr(let_underscore_drop, "_PREEXISTING_RS_ARABIC_TERMINOLOGY_SITES"),
            "temporary .rs Arabic terminology allowlist must remain removed",
        )
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        real_errs: list[str] = []
        for sub in ("examples", "exercises"):
            for rs_file in sorted((repo_root / sub).rglob("*.rs")):
                if "target" in rs_file.parts:
                    continue
                verify_course.verify_arabic_terminology_hygiene(
                    rs_file, rs_file.read_text(encoding="utf-8"), repo_root, real_errs
                )
        self.assertEqual(real_errs, [])

    def test_l5_l6_opening_walkthrough_and_axum_curl_parity_guards(self) -> None:
        from verifier.markdown_checks import (
            verify_axum_curl_response_parity,
            verify_opening_walkthrough_symbol_parity,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-05-web-and-databases" / "01b-demo.md"
            md.parent.mkdir(parents=True)
            bad_wt = (
                "# 5.1b\n\n"
                "## برنامجك الأول\n\n"
                "شرح.\n\n"
                "```rust\n"
                "async fn call() { let _ = Endpoint::from_static(\"http://127.0.0.1\"); }\n"
                "```\n\n"
                "**ما يحدث خطوة خطوة:**\n"
                "1. يتصل `GreeterClient::connect` بالخادم.\n\n"
                "## 1. القسم الأول\n"
            )
            errs_wt: list[str] = []
            verify_opening_walkthrough_symbol_parity(md, bad_wt, root, errs_wt)
            self.assertGreaterEqual(len(errs_wt), 1, errs_wt)
            self.assertIn("opening-walkthrough-parity lint", errs_wt[0])

            good_wt = bad_wt.replace("GreeterClient::connect", "Endpoint::from_static")
            ok_wt: list[str] = []
            verify_opening_walkthrough_symbol_parity(md, good_wt, root, ok_wt)
            self.assertEqual(ok_wt, [])

            md6 = root / "level-06-web-and-application-security" / "04-demo.md"
            md6.parent.mkdir(parents=True)
            bad_axum = (
                "# 6.4\n\n"
                "```rust\n"
                "use axum::{Router, http::StatusCode, routing::get};\n"
                "async fn safe_webhook() -> StatusCode { StatusCode::OK }\n"
                "fn app() -> Router { Router::new().route(\"/w\", get(safe_webhook)) }\n"
                "```\n\n"
                "```bash\n"
                "curl -i http://127.0.0.1:3000/w\n"
                "# HTTP/1.1 200 OK\n"
                "# public target allowed\n"
                "```\n"
            )
            errs_axum: list[str] = []
            verify_axum_curl_response_parity(md6, bad_axum, root, errs_axum)
            self.assertEqual(len(errs_axum), 1, errs_axum)
            self.assertIn("axum-curl-parity lint", errs_axum[0])

            good_axum = bad_axum.replace(
                "-> StatusCode { StatusCode::OK }",
                "-> Result<&'static str, StatusCode> { Ok(\"public target allowed\") }",
            )
            ok_axum: list[str] = []
            verify_axum_curl_response_parity(md6, good_axum, root, ok_axum)
            self.assertEqual(ok_axum, [])

    def test_level09_pedagogy_terminology_and_open_record_guards(self) -> None:
        from verifier.markdown_checks import verify_level09_pedagogy_and_parity_guards

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02-classical-crypto-constant-time-and-zeroize.md"
            )
            md.parent.mkdir(parents=True)
            bad_l9 = (
                "# 9.2\n\n"
                "## 1. القسم الأول\n\n"
                "نرسل توكن للمصادقة دون مثال عملي أو شرح خطوة بخطوة.\n\n"
                "## ملحق: تحصين الإنتاج\n\n"
                "```rust\n"
                "pub fn open_record(id: &[u8]) -> Result<(), ()> { let _ = id; Ok(()) }\n"
                "```\n"
            )
            errs: list[str] = []
            verify_level09_pedagogy_and_parity_guards(md, bad_l9, root, errs)
            self.assertTrue(any("level09-terminology lint" in e for e in errs), errs)
            self.assertTrue(any("level09-section-snippet lint" in e for e in errs), errs)
            self.assertTrue(any("level09-section-walkthrough lint" in e for e in errs), errs)
            self.assertTrue(any("level09-open-record-parity lint" in e for e in errs), errs)

            good_l9 = (
                "# 9.2\n\n"
                "## 1. القسم الأول\n\n"
                "نستخدم رمز المصادقة (`Token`) بدلًا من توكن.\n\n"
                "```rust\n"
                "fn main() { println!(\"ok\"); }\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. يطبع البرنامج `ok`.\n\n"
                "## ملحق: تحصين الإنتاج\n\n"
                "```rust\n"
                "pub fn open_record(id: &[u8]) -> Result<(), &'static str> {\n"
                "    if id.len() > 64 { return Err(\"RecordIdTooLarge\"); }\n"
                "    Ok(())\n"
                "}\n"
                "```\n"
            )
            ok_errs: list[str] = []
            verify_level09_pedagogy_and_parity_guards(md, good_l9, root, ok_errs)
            self.assertEqual(ok_errs, [])


class TestWave5Seat1Level10GuardrailsAndOptionalCratesSync(unittest.TestCase):
    def test_level10_02_hwreg_sec7_and_appendix_numbering_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-10-os-nostd-and-ebpf" / "02-mmio-volatile-and-interrupts.md"
            md.parent.mkdir(parents=True)

            bad = (
                "# 10.2\n\n"
                "```rust\n"
                "use core::{cell::UnsafeCell, ptr};\n"
                "struct HwReg<T>(UnsafeCell<T>);\n"
                "impl<T: Copy> HwReg<T> {\n"
                "    fn update<F: FnOnce(T) -> T>(&mut self, f: F) {\n"
                "        let cur = unsafe { ptr::read_volatile(self.0.get()) };\n"
                "        unsafe { ptr::write_volatile(self.0.get(), f(cur)) };\n"
                "    }\n"
                "}\n"
                "let mut ctrl = HwReg(UnsafeCell::new(1u32));\n"
                'println!("{}", ctrl.0.into_inner());\n'
                "```\n\n"
                "## 7. مقارنة: `volatile` مقابل `Atomic`\n\n"
                "فقرة بدون مشكلة في جملة واحدة ولا تشبيه.\n\n"
                "## ملحق: التحصين المتقدّم\n\n"
                "### 0. بداية خاطئة\n\n"
                "### 1. عنوان ثانٍ\n"
            )
            errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(md, bad, root, errs)
            self.assertTrue(any("level10-hwreg-parity lint" in e and ".into_inner()" in e for e in errs), errs)
            self.assertTrue(any("level10-hwreg-parity lint" in e and "fn load(" in e for e in errs), errs)
            self.assertTrue(any("level10-hwreg-parity lint" in e and "fn store(" in e for e in errs), errs)
            self.assertTrue(any("level10-sec7-structure lint" in e and "المشكلة في جملة واحدة" in e for e in errs), errs)
            self.assertTrue(any("level10-sec7-structure lint" in e and "تشبيه ملموس وحدوده" in e for e in errs), errs)
            self.assertTrue(any("level10-appendix-numbering lint" in e and "### 0." in e for e in errs), errs)

            good = (
                "# 10.2\n\n"
                "```rust\n"
                "use core::{cell::UnsafeCell, ptr};\n"
                "struct HwReg<T>(UnsafeCell<T>);\n"
                "impl<T: Copy> HwReg<T> {\n"
                "    fn load(&self) -> T { unsafe { ptr::read_volatile(self.0.get()) } }\n"
                "    fn store(&mut self, v: T) { unsafe { ptr::write_volatile(self.0.get(), v) } }\n"
                "    fn update<F: FnOnce(T) -> T>(&mut self, f: F) { let n = f(self.load()); self.store(n); }\n"
                "}\n"
                "let mut ctrl = HwReg(UnsafeCell::new(1u32));\n"
                'println!("{}", ctrl.load());\n'
                "```\n\n"
                "## 7. مقارنة: `volatile` مقابل `Atomic`\n\n"
                "المشكلة في جملة واحدة: كيف تختار الآلية الصحيحة؟\n\n"
                "**تشبيه ملموس وحدوده:** تشبيه واضح. **أين ينكسر التشبيه؟** حدوده.\n\n"
                "## ملحق: التحصين المتقدّم\n\n"
                "### 1. عنوان أول\n\n"
                "### 2. عنوان ثانٍ\n"
            )
            ok_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(md, good, root, ok_errs)
            self.assertEqual(ok_errs, [])

    def test_level10_02b_hal_mock_continuity_and_run_tx_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-10-os-nostd-and-ebpf" / "02b-embedded-hal-drivers.md"
            md.parent.mkdir(parents=True)

            bad = (
                "# 10.2b\n\n"
                "## 3. مشغّل `PressureGauge`\n\n"
                "### ب) حقن الأعطال\n\n"
                "```rust\n"
                "trait SpiDevice { fn read(&mut self) -> Result<u8, &'static str>; }\n"
                "fn probe() {}\n"
                "```\n\n"
                "## 5. سمة `SpiDevice`\n\n"
                "```rust\n"
                "enum Operation<'a> { Write(&'a [u8]), Read(&'a mut [u8]), DelayNs(u32) }\n"
                "fn run_tx(ops: &mut [Operation<'_>]) -> Vec<&'static str> {\n"
                "    let mut ev = vec![];\n"
                "    for op in ops {\n"
                "        ev.push(match op { Operation::Write(w) if !w.is_empty() => \"write\", _ => \"read\" });\n"
                "    }\n"
                "    ev\n"
                "}\n"
                "```\n"
            )
            errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(md, bad, root, errs)
            self.assertTrue(any("level10-hal-mock-parity lint" in e and "PressureGauge" in e for e in errs), errs)
            self.assertTrue(any("level10-hal-mock-parity lint" in e and "fn probe(" in e for e in errs), errs)
            self.assertTrue(any("level10-hal-run-tx lint" in e and '_ => "read"' in e for e in errs), errs)
            self.assertTrue(any("level10-hal-run-tx lint" in e and "Operation::DelayNs(" in e for e in errs), errs)

            good = (
                "# 10.2b\n\n"
                "## 3. مشغّل `PressureGauge`\n\n"
                "### ب) حقن الأعطال\n\n"
                "```rust\n"
                "trait OutputPin { type Error; fn set_high(&mut self) -> Result<(), Self::Error>; }\n"
                "trait SpiDevice { type Error; fn transfer(&mut self, r: &mut [u8], w: &[u8]) -> Result<(), Self::Error>; }\n"
                "enum GaugeError<S, P> { Spi(S), Pin(P) }\n"
                "struct PressureGauge<S, P> { spi: S, valve: P }\n"
                "impl<S: SpiDevice, P: OutputPin> PressureGauge<S, P> {\n"
                "    fn sample_and_flag(&mut self, _m: u8) -> Result<u8, GaugeError<S::Error, P::Error>> { Ok(0) }\n"
                "}\n"
                "struct MockSpi; struct MockValve;\n"
                "```\n\n"
                "## 5. سمة `SpiDevice`\n\n"
                "```rust\n"
                "enum Operation<'a> { Write(&'a [u8]), Read(&'a mut [u8]), DelayNs(u32) }\n"
                "fn run_tx(ops: &mut [Operation<'_>]) -> Vec<&'static str> {\n"
                "    let mut ev = vec![];\n"
                "    for op in ops {\n"
                '        ev.push(match op { Operation::Write(_) => "write", Operation::DelayNs(_) => "delay", Operation::Read(_) => "read" });\n'
                "    }\n"
                "    ev\n"
                "}\n"
                "```\n"
            )
            ok_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(md, good, root, ok_errs)
            self.assertEqual(ok_errs, [])

    def test_level10_03_mod_sandbox_and_04_parse_l2_l3_mf_alignment_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md3 = root / "level-10-os-nostd-and-ebpf" / "03-syscalls-and-sandboxing.md"
            md3.parent.mkdir(parents=True)

            bad_l3_no_mod = (
                "```rust\n"
                "struct BootstrapPolicy(&'static [u8]);\n"
                "struct WorkerPolicy(&'static [u8]);\n"
                "```\n"
            )
            errs3a: list[str] = []
            verify_course.verify_level10_parity_guardrails(md3, bad_l3_no_mod, root, errs3a)
            self.assertTrue(any("level10-sandbox-typestate lint" in e and "mod sandbox" in e for e in errs3a), errs3a)

            bad_l3_pub_field = (
                "```rust\n"
                "mod sandbox {\n"
                "    pub struct BootstrapPolicy(&'static [u8]);\n"
                "    pub struct WorkerPolicy(pub &'static [u8]);\n"
                "}\n"
                "```\n"
            )
            errs3b: list[str] = []
            verify_course.verify_level10_parity_guardrails(md3, bad_l3_pub_field, root, errs3b)
            self.assertTrue(any("level10-sandbox-typestate lint" in e and "private" in e for e in errs3b), errs3b)

            good_l3 = (
                "```rust\n"
                "mod sandbox {\n"
                "    pub struct BootstrapPolicy(&'static [u8]);\n"
                "    pub struct WorkerPolicy(&'static [u8]);\n"
                "}\n"
                "```\n"
            )
            ok_errs3: list[str] = []
            verify_course.verify_level10_parity_guardrails(md3, good_l3, root, ok_errs3)
            self.assertEqual(ok_errs3, [])

            md4 = root / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md"
            bad_l4 = (
                "ICMP_MIN_HLEN = 8 و seen_fragment و is_more_fragments\n\n"
                "```rust,ignore\n"
                "fn parse_l2_l3(ctx: &XdpContext) -> Result<(u8, u16), ()> {\n"
                "    let rem = 12usize;\n"
                "    Ok((6, rem as u16))\n"
                "}\n"
                "```\n"
            )
            errs4: list[str] = []
            verify_course.verify_level10_parity_guardrails(md4, bad_l4, root, errs4)
            self.assertTrue(any("level10-xdp-parity lint" in e and "rem % 8 != 0" in e for e in errs4), errs4)

            good_l4 = (
                "ICMP_MIN_HLEN = 8 و seen_fragment و is_more_fragments\n\n"
                "```rust,ignore\n"
                "fn parse_l2_l3(ctx: &XdpContext) -> Result<(u8, u16), ()> {\n"
                "    let (mf, rem) = (true, 16usize);\n"
                "    if mf && (rem == 0 || rem % 8 != 0) { return Err(()); }\n"
                "    Ok((6, rem as u16))\n"
                "}\n"
                "```\n"
            )
            ok_errs4: list[str] = []
            verify_course.verify_level10_parity_guardrails(md4, good_l4, root, ok_errs4)
            self.assertEqual(ok_errs4, [])

    def test_core_snippet_line_syncs_optional_non_workspace_crates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-05-web-and-databases" / "01-demo.md"
            md.parent.mkdir(parents=True)

            # Positive: opening block using an optional non-workspace crate (`cookie`)
            # is recognized via `_OPTIONAL_NON_WORKSPACE_CRATES` without `working-opening lint`.
            good_opt = (
                "# 5.1\n\n"
                "يشرح هذا المثال إنشاء ملف تعريف ارتباط آمن عبر حزمة `cookie`.\n\n"
                "```rust\n"
                "// [خارجي: يتطلب حزمة cookie]\n"
                "use cookie::Cookie;\n"
                'let c = Cookie::new("sid", "ok");\n'
                'println!("{}", c.name());\n'
                "```\n\n"
                "## ملحق: تحصين الإنتاج\n\n"
                "تفاصيل.\n"
            )
            ok_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(md, good_opt, root, ok_errs)
            self.assertFalse(any("working-opening lint" in e for e in ok_errs), ok_errs)

            # Negative: opening block using a host-impossible crate (`kani`) is still flagged.
            bad_opt = (
                "# 5.1\n\n"
                "يشرح هذا المثال أداة تحقق رسمي لا تُبنى على المضيف القياسي.\n\n"
                "```rust\n"
                "// [خارجي: يتطلب حزمة kani]\n"
                "use kani::any;\n"
                "let x: u8 = any();\n"
                'println!("{x}");\n'
                "```\n\n"
                "## ملحق: تحصين الإنتاج\n\n"
                "تفاصيل.\n"
            )
            bad_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(md, bad_opt, root, bad_errs)
            self.assertTrue(any("working-opening lint" in e for e in bad_errs), bad_errs)


if __name__ == "__main__":
    unittest.main()
