#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 01)."""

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

            extra = list(verify_course.RepoSnapshot.build(root).policy_extra_files)
            rels = {p.relative_to(root.resolve()).as_posix() for p in extra}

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

            extra = list(verify_course.RepoSnapshot.build(root).policy_extra_files)
            rels = {p.relative_to(root.resolve()).as_posix() for p in extra}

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

    def test_gate1_auto_discovers_and_rejects_violations_in_learner_docs_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "GLOSSARY.md").write_text(
                "# Glossary\n\nالمفاعل (`Reactor`) يوقظ المهام.\n", encoding="utf-8"
            )
            (root / "capstones" / "mini-cms").mkdir(parents=True)
            (root / "capstones" / "mini-cms" / "README.md").write_text(
                "# Mini CMS\n\nمقارنة مع WordPress في الإنتاج.\n", encoding="utf-8"
            )
            (root / "principal-judgment").mkdir()
            (root / "principal-judgment" / "01-adr.md").write_text(
                "# ADR\n\nAvoid rusqlite in this design.\n", encoding="utf-8"
            )
            (root / "guides").mkdir()
            (root / "guides" / "new-guide.md").write_text(
                "# Guide\n\nDo not target wasm32 here.\n", encoding="utf-8"
            )
            # Internal maintainer docs intentionally mention excluded terms and must be skipped
            (root / "AGENTS.md").write_text("WordPress والمفاعل wasm32\n", encoding="utf-8")
            (root / ".github").mkdir()
            (root / ".github" / "PULL_REQUEST_TEMPLATE.md").write_text(
                "WordPress والمفاعل\n", encoding="utf-8"
            )
            (root / "scripts").mkdir()
            (root / "scripts" / "README.md").write_text("WordPress والمفاعل\n", encoding="utf-8")

            doc_files, lesson_files = verify_course.collect_markdown_files(root)
            doc_rels = [p.relative_to(root).as_posix() for p in doc_files]
            lesson_rels = [p.relative_to(root).as_posix() for p in lesson_files]
            self.assertEqual(
                doc_rels,
                [
                    "GLOSSARY.md",
                    "capstones/mini-cms/README.md",
                    "guides/new-guide.md",
                ],
            )
            self.assertEqual(lesson_rels, ["principal-judgment/01-adr.md"])

            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(
                    ["--root", str(root), "--skip-compile", "--skip-external-compile", "--no-check-starter-fail"]
                )
            stderr_out = stderr_buf.getvalue()
            self.assertEqual(rc, 1)
            self.assertIn("GLOSSARY.md:3", stderr_out)
            self.assertIn("capstones/mini-cms/README.md:3", stderr_out)
            self.assertIn("principal-judgment/01-adr.md:3", stderr_out)
            self.assertIn("guides/new-guide.md:3", stderr_out)
            self.assertNotIn("AGENTS.md", stderr_out)
            self.assertNotIn(".github/PULL_REQUEST_TEMPLATE.md", stderr_out)
            self.assertNotIn("scripts/README.md", stderr_out)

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

if __name__ == "__main__":
    unittest.main()
