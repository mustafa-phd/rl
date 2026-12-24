#!/usr/bin/env python3
"""Unit tests for scripts/verify_course.py."""

from __future__ import annotations

import contextlib
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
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


class TestTypestateComplianceLint(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, code: str, line_no: int = 10) -> verify_course.CodeBlock:
        lesson = root / "level-02-domain-and-abstractions" / "02-typestate-and-invariants.md"
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=line_no,
            fence_len=3,
            info="rust",
            body=code,
        )

    def test_compliant_generic_typestate_block_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    pub struct Authenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl sealed::Sealed for Authenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    impl SessionState for Authenticated {}\n"
                "    pub struct Session<S: SessionState> {\n"
                "        user: String,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl Session<Unauthenticated> {\n"
                "        pub fn new(user: &str) -> Self { Self { user: user.into(), _s: PhantomData } }\n"
                "    }\n"
                "}\n"
                "fn main() { let _ = auth::Session::new(\"alice\"); }\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(errors, [])

    def test_compliant_paired_policy_typestate_block_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod sandbox {\n"
                "    pub struct BootstrapPolicy { allowed: &'static [u8] }\n"
                "    pub struct WorkerPolicy { allowed: &'static [u8] }\n"
                "    impl BootstrapPolicy {\n"
                "        pub fn new() -> Self { Self { allowed: &[1, 2] } }\n"
                "        pub fn drop_privileges(self) -> WorkerPolicy {\n"
                "            WorkerPolicy { allowed: &[1] }\n"
                "        }\n"
                "    }\n"
                "}\n"
                "fn main() { let _ = sandbox::BootstrapPolicy::new().drop_privileges(); }\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(errors, [])

    def test_non_compliant_top_level_generic_typestate_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "use std::marker::PhantomData;\n"
                "struct Unauthenticated;\n"
                "struct Authenticated;\n"
                "struct Session<S> { user: String, _s: PhantomData<fn() -> S> }\n"
                "impl Session<Authenticated> { fn secret(&self) -> &str { &self.user } }\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertTrue(any("`mod` boundary" in e and "Session" in e for e in errors))
            self.assertTrue(any("`mod sealed`" in e and "Session" in e for e in errors))

    def test_non_compliant_top_level_worker_policy_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "struct BootstrapPolicy { allowed: &'static [u8] }\n"
                "struct WorkerPolicy { allowed: &'static [u8] }\n"
                "impl BootstrapPolicy {\n"
                "    fn drop_privileges(self) -> WorkerPolicy { WorkerPolicy { allowed: &[] } }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("BootstrapPolicy::drop_privileges(self) -> WorkerPolicy", errors[0])
            self.assertIn("`mod` boundary", errors[0])

    def test_phantom_data_ownership_leak_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    pub struct Session<S: SessionState> { _s: PhantomData<S> }\n"
                "    impl Session<Unauthenticated> { pub fn new() -> Self { Self { _s: PhantomData } } }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("PhantomData<S>", errors[0])
            self.assertIn("PhantomData<fn() -> ...>", errors[0])

    def test_tagged_anti_pattern_exemptions_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            leaky_code = (
                "// typestate-lint: allow (intentional !Send variance demo)\n"
                "use std::marker::PhantomData;\n"
                "struct LeakySession<State> { user: String, _state: PhantomData<State> }\n"
                "fn main() {}\n"
            )
            vulnerable_code = (
                "// typestate-lint: allow (intentional unsealed bypass demo)\n"
                "mod auth_vulnerable {\n"
                "    use std::marker::PhantomData;\n"
                "    pub trait OpenState {}\n"
                "    pub struct Authenticated;\n"
                "    impl OpenState for Authenticated {}\n"
                "    pub struct Session<S: OpenState> {\n"
                "        pub user: String,\n"
                "        pub _state: PhantomData<fn() -> S>,\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, leaky_code, line_no=99), root, errors
            )
            verify_course.verify_typestate_compliance(
                self._make_block(root, vulnerable_code, line_no=245), root, errors
            )
            self.assertEqual(errors, [])

    def test_non_typestate_phantom_data_blocks_do_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "use std::marker::PhantomData;\n"
                "struct Meters;\n"
                "struct VecN<Unit, const N: usize> { vals: [f64; N], _u: PhantomData<fn() -> Unit> }\n"
                "impl<Unit, const N: usize> VecN<Unit, N> {\n"
                "    fn new(vals: [f64; N]) -> Self { Self { vals, _u: PhantomData } }\n"
                "}\n"
                "struct OwnedBox<T> { ptr: *mut T, _marker: PhantomData<T> }\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(errors, [])

    def test_indented_first_pub_field_in_generic_typestate_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    pub struct Session<S: SessionState> {\n"
                "        pub user: String,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl Session<Unauthenticated> {\n"
                "        pub fn new(user: &str) -> Self { Self { user: user.into(), _s: PhantomData } }\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("Session", errors[0])
            self.assertIn("must not expose `pub` fields", errors[0])

    def test_single_line_pub_field_in_generic_typestate_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    pub struct Session<S: SessionState> { pub user: String, _s: PhantomData<fn() -> S> }\n"
                "    impl Session<Unauthenticated> {\n"
                "        pub fn new(user: &str) -> Self { Self { user: user.into(), _s: PhantomData } }\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("Session", errors[0])
            self.assertIn("must not expose `pub` fields", errors[0])

    def test_scoped_pub_visibilities_in_generic_typestate_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for vis in ("pub(crate)", "pub(super)"):
                with self.subTest(visibility=vis):
                    code = (
                        "mod auth {\n"
                        "    use std::marker::PhantomData;\n"
                        "    mod sealed { pub trait Sealed {} }\n"
                        "    pub trait SessionState: sealed::Sealed {}\n"
                        "    pub struct Unauthenticated(());\n"
                        "    impl sealed::Sealed for Unauthenticated {}\n"
                        "    impl SessionState for Unauthenticated {}\n"
                        "    pub struct Session<S: SessionState> {\n"
                        f"        {vis} user: String,\n"
                        "        _s: PhantomData<fn() -> S>,\n"
                        "    }\n"
                        "    impl Session<Unauthenticated> {\n"
                        "        pub fn new(user: &str) -> Self { Self { user: user.into(), _s: PhantomData } }\n"
                        "    }\n"
                        "}\n"
                        "fn main() {}\n"
                    )
                    errors: list[str] = []
                    verify_course.verify_typestate_compliance(
                        self._make_block(root, code), root, errors
                    )
                    self.assertEqual(len(errors), 1)
                    self.assertIn("Session", errors[0])
                    self.assertIn("must not expose `pub` fields", errors[0])

    def test_paired_target_struct_pub_field_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cases = [
                (
                    "indented",
                    "    pub struct WorkerPolicy {\n"
                    "        pub allowed: &'static [u8],\n"
                    "    }\n",
                ),
                (
                    "single_line",
                    "    pub struct WorkerPolicy { pub allowed: &'static [u8] }\n",
                ),
                (
                    "pub_crate",
                    "    pub struct WorkerPolicy {\n"
                    "        pub(crate) allowed: &'static [u8],\n"
                    "    }\n",
                ),
            ]
            for label, target_decl in cases:
                with self.subTest(case=label):
                    code = (
                        "mod sandbox {\n"
                        "    pub struct BootstrapPolicy { allowed: &'static [u8] }\n"
                        f"{target_decl}"
                        "    impl BootstrapPolicy {\n"
                        "        pub fn new() -> Self { Self { allowed: &[1, 2] } }\n"
                        "        pub fn drop_privileges(self) -> WorkerPolicy {\n"
                        "            WorkerPolicy { allowed: &[1] }\n"
                        "        }\n"
                        "    }\n"
                        "}\n"
                        "fn main() {}\n"
                    )
                    errors: list[str] = []
                    verify_course.verify_typestate_compliance(
                        self._make_block(root, code), root, errors
                    )
                    self.assertEqual(len(errors), 1)
                    self.assertIn("WorkerPolicy", errors[0])
                    self.assertIn("must not expose `pub` fields", errors[0])

    def test_pub_prefixed_private_fields_and_commented_pub_fields_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    pub struct Session<S: SessionState> {\n"
                "        // pub user: String,\n"
                "        public_key: [u8; 32],\n"
                "        pub_id: u64,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl Session<Unauthenticated> {\n"
                "        pub fn new(public_key: [u8; 32]) -> Self {\n"
                "            Self { public_key, pub_id: 1, _s: PhantomData }\n"
                "        }\n"
                "    }\n"
                "}\n"
                "mod sandbox {\n"
                "    pub struct BootstrapPolicy { public_rules: &'static [u8] }\n"
                "    pub struct WorkerPolicy {\n"
                "        // pub allowed: &'static [u8],\n"
                "        public_rules: &'static [u8],\n"
                "    }\n"
                "    impl BootstrapPolicy {\n"
                "        pub fn drop_privileges(self) -> WorkerPolicy {\n"
                "            WorkerPolicy { public_rules: self.public_rules }\n"
                "        }\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(errors, [])

    def test_sealed_public_unit_marker_struct_fails_in_lesson_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait AuthState: sealed::Sealed {}\n"
                "    pub struct PasswordVerified;\n"
                "    pub struct MfaVerified;\n"
                "    impl sealed::Sealed for PasswordVerified {}\n"
                "    impl sealed::Sealed for MfaVerified {}\n"
                "    impl AuthState for PasswordVerified {}\n"
                "    impl AuthState for MfaVerified {}\n"
                "    pub struct AuthSession<S: AuthState> {\n"
                "        user_id: u64,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(
                any("PasswordVerified" in e and "pub struct PasswordVerified(());" in e for e in errors)
            )
            self.assertTrue(
                any("MfaVerified" in e and "pub struct MfaVerified(());" in e for e in errors)
            )

    def test_sealed_public_unit_marker_allow_comment_and_workspace_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            allowed_lesson_code = (
                "// typestate-lint: allow (intentional unit marker demo)\n"
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait AuthState: sealed::Sealed {}\n"
                "    pub struct MfaVerified;\n"
                "    impl sealed::Sealed for MfaVerified {}\n"
                "    impl AuthState for MfaVerified {}\n"
                "    pub struct AuthSession<S: AuthState> { _s: PhantomData<fn() -> S> }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, allowed_lesson_code), root, errors
            )
            self.assertEqual(errors, [])

            # Workspace `.rs` files also enforce private-field tuple markers for sealed typestates
            rs_file = root / "examples" / "level-11-security" / "src" / "policy.rs"
            rs_file.parent.mkdir(parents=True)
            rs_code = (
                "use std::marker::PhantomData;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait ArtifactState: sealed::Sealed {}\n"
                "pub struct Unverified;\n"
                "impl sealed::Sealed for Unverified {}\n"
                "impl ArtifactState for Unverified {}\n"
                "pub struct Artifact<S: ArtifactState> { _s: PhantomData<fn() -> S> }\n"
            )
            rs_file.write_text(rs_code, encoding="utf-8")
            verify_course.verify_rust_file_typestate_compliance(rs_file, rs_code, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertTrue(
                any("Unverified" in e and "pub struct Unverified(());" in e for e in errors)
            )

            hardened_rs_code = rs_code.replace("pub struct Unverified;", "pub struct Unverified(());")
            hardened_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, hardened_rs_code, root, hardened_errors
            )
            self.assertEqual(hardened_errors, [])

            allow_file_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, f"// typestate-lint: allow-file\n{rs_code}", root, allow_file_errors
            )
            self.assertEqual(allow_file_errors, [])

    def test_sealed_alternate_constructible_marker_forms_fail_and_private_tuple_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait AuthState: sealed::Sealed {}\n"
                "    pub struct BraceMarker {}\n"
                "    pub struct EmptyTupleMarker();\n"
                "    pub struct PubUnitTupleMarker(pub ());\n"
                "    pub(crate) struct ScopedUnitMarker;\n"
                "    pub struct ScopedPubTupleMarker(pub(crate) ());\n"
                "    pub struct HardenedMarker(());\n"
                "    impl sealed::Sealed for BraceMarker {}\n"
                "    impl sealed::Sealed for EmptyTupleMarker {}\n"
                "    impl sealed::Sealed for PubUnitTupleMarker {}\n"
                "    impl sealed::Sealed for ScopedUnitMarker {}\n"
                "    impl sealed::Sealed for ScopedPubTupleMarker {}\n"
                "    impl sealed::Sealed for HardenedMarker {}\n"
                "    pub struct AuthSession<S: AuthState> { _s: PhantomData<fn() -> S> }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            expected_bad = [
                "BraceMarker",
                "EmptyTupleMarker",
                "PubUnitTupleMarker",
                "ScopedUnitMarker",
                "ScopedPubTupleMarker",
            ]
            self.assertEqual(len(errors), len(expected_bad))
            for name in expected_bad:
                self.assertTrue(
                    any(name in e and f"pub struct {name}(());" in e for e in errors),
                    f"Expected error for {name}, got: {errors}",
                )
            self.assertFalse(any("HardenedMarker" in e for e in errors))

    def test_private_sealed_and_scoped_paths_typestate_markers_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson_code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod private { pub trait Sealed {} }\n"
                "    pub trait SessionState: private::Sealed {}\n"
                "    pub struct Unauthenticated;\n"
                "    pub struct PasswordVerified {}\n"
                "    pub struct MfaVerified(pub ());\n"
                "    pub struct HardenedState(());\n"
                "    impl private::Sealed for Unauthenticated {}\n"
                "    impl super::private::Sealed for super::PasswordVerified {}\n"
                "    impl self::private::Sealed for self::MfaVerified {}\n"
                "    impl private::Sealed for HardenedState {}\n"
                "    pub struct AuthSession<S: SessionState> { _s: PhantomData<fn() -> S> }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, lesson_code), root, errors
            )
            for name in ("Unauthenticated", "PasswordVerified", "MfaVerified"):
                self.assertTrue(
                    any(name in e and f"pub struct {name}(());" in e for e in errors),
                    f"Expected error for {name}, got: {errors}",
                )
            self.assertEqual(len(errors), 3)
            self.assertFalse(any("HardenedState" in e for e in errors))

            rs_file = root / "exercises" / "ex-06-web-security" / "src" / "auth_access.rs"
            rs_file.parent.mkdir(parents=True)
            rs_code = (
                "use std::marker::PhantomData;\n"
                "mod private { pub trait Sealed {} }\n"
                "pub trait SessionState: private::Sealed {}\n"
                "pub struct MfaVerified();\n"
                "impl private::Sealed for MfaVerified {}\n"
                "impl SessionState for MfaVerified {}\n"
                "pub struct AuthSession<S: SessionState> { _s: PhantomData<fn() -> S> }\n"
            )
            rs_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, rs_code, root, rs_errors)
            self.assertEqual(len(rs_errors), 1)
            self.assertTrue(
                any("MfaVerified" in e and "pub struct MfaVerified(());" in e for e in rs_errors)
            )

    def test_non_sealed_private_trait_unit_struct_does_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod crypto_api {\n"
                "    mod private { pub trait Sealed {} }\n"
                "    pub trait HashAlg: private::Sealed { fn name(&self) -> &'static str; }\n"
                "    pub struct Sha256;\n"
                "    impl private::Sealed for Sha256 {}\n"
                "    impl HashAlg for Sha256 { fn name(&self) -> &'static str { \"SHA-256\" } }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(errors, [])

            rs_file = root / "examples" / "level-03-crypto" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_code = (
                "mod private { pub trait Sealed {} }\n"
                "pub trait HashAlg: private::Sealed { fn name(&self) -> &'static str; }\n"
                "pub struct Sha256;\n"
                "impl private::Sealed for Sha256 {}\n"
                "impl HashAlg for Sha256 { fn name(&self) -> &'static str { \"SHA-256\" } }\n"
            )
            rs_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, rs_code, root, rs_errors)
            self.assertEqual(rs_errors, [])

    def test_unqualified_sealed_impl_inside_sealed_and_private_mods_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson_code = (
                "mod workflow {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed {\n"
                "        pub trait Sealed {}\n"
                "        impl Sealed for super::Draft {}\n"
                "        impl Sealed for super::Hardened {}\n"
                "    }\n"
                "    mod private {\n"
                "        pub trait Sealed {}\n"
                "        impl Sealed for super::Active {}\n"
                "    }\n"
                "    mod other {\n"
                "        pub trait Sealed {}\n"
                "        impl Sealed for super::Unrelated {}\n"
                "    }\n"
                "    pub trait State: sealed::Sealed {}\n"
                "    pub struct Draft;\n"
                "    pub struct Active {}\n"
                "    pub struct Hardened(());\n"
                "    pub struct Unrelated;\n"
                "    pub struct Job<S: State> { _s: PhantomData<fn() -> S> }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, lesson_code), root, errors
            )
            self.assertEqual(len(errors), 2, f"Expected 2 errors, got: {errors}")
            for name in ("Draft", "Active"):
                self.assertTrue(
                    any(name in e and f"pub struct {name}(());" in e for e in errors),
                    f"Expected error for {name}, got: {errors}",
                )
            self.assertFalse(any("Hardened" in e for e in errors))
            self.assertFalse(any("Unrelated" in e for e in errors))

            # typestate-lint: allow opt-out stays intact
            allow_errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, "// typestate-lint: allow\n" + lesson_code),
                root,
                allow_errors,
            )
            self.assertEqual(allow_errors, [])

            # Workspace .rs file coverage
            rs_file = root / "examples" / "demo" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_code = (
                "use std::marker::PhantomData;\n"
                "mod sealed {\n"
                "    pub trait Sealed {}\n"
                "    impl Sealed for super::Draft {}\n"
                "}\n"
                "pub trait State: sealed::Sealed {}\n"
                "pub struct Draft;\n"
                "pub struct Job<S: State> { _s: PhantomData<fn() -> S> }\n"
            )
            rs_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, rs_code, root, rs_errors)
            self.assertEqual(len(rs_errors), 1)
            self.assertTrue(any("Draft" in e and "pub struct Draft(());" in e for e in rs_errors))

    def test_external_skipped_block_typestate_compliance_enforced_by_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-06-web-and-application-security" / "99-ext-typestate.md"
            lesson.parent.mkdir(parents=True)

            def write_lesson(extra_comment: str = "") -> None:
                lesson.write_text(
                    "# 6.99\n\n"
                    "> **خريطة الدرس:** خريطة موجزة.\n\n"
                    "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                    "## مثال عملي\n\n"
                    "```rust,ignore\n"
                    "// [خارجي: يتطلب axum]\n"
                    f"{extra_comment}"
                    "use std::marker::PhantomData;\n"
                    "struct Unauthenticated;\n"
                    "struct Authenticated;\n"
                    "struct Session<S> { user: String, _s: PhantomData<fn() -> S> }\n"
                    "impl Session<Authenticated> { fn secret(&self) -> &str { &self.user } }\n"
                    "```\n\n"
                    "### خطأ قريب\n\n"
                    "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                    "## خطأ شائع\n\n"
                    "## توقّع النتيجة\n\n"
                    "## تحدي\n\n"
                    "<details><summary>الحل</summary>ok</details>\n\n"
                    "---\n\n"
                    "- نقطة أولى.\n"
                    "- نقطة ثانية.\n\n"
                    "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n",
                    encoding="utf-8",
                )

            write_lesson()
            stdout_fail, stderr_fail = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_fail), contextlib.redirect_stderr(stderr_fail):
                rc_fail = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_fail, 1)
            self.assertIn("`mod` boundary", stderr_fail.getvalue())
            self.assertIn("`mod sealed`", stderr_fail.getvalue())

            write_lesson("// typestate-lint: allow (intentional demo)\n")
            stdout_ok, stderr_ok = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_ok), contextlib.redirect_stderr(stderr_ok):
                rc_ok = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_ok, 0)

    def test_masks_rust_literals_preserves_lifetimes_and_rejects_block_comment_sealed_decoy(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Compliant typestate block with string, raw-string, byte-string, C-string,
            # char-literal braces, and lifetimes ('a, 'static) — must pass with 0 errors.
            compliant = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    pub struct Authenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl sealed::Sealed for Authenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    impl SessionState for Authenticated {}\n"
                "    pub struct Session<'a, S: SessionState> {\n"
                "        user: &'a str,\n"
                "        tag: &'static str,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl<'a> Session<'a, Unauthenticated> {\n"
                "        pub fn new(user: &'a str) -> Self {\n"
                "            let _s1 = \"pub struct Authenticated(pub ());\";\n"
                "            let _s2 = r#\"pub struct Unauthenticated; pub struct Session<S> { pub user: u8, _s: PhantomData<S> }\"#;\n"
                "            let _b1 = b\"pub struct Authenticated {}\";\n"
                "            let _b2 = br#\"pub struct Unauthenticated();\"#;\n"
                "            let _c1 = c\"pub struct Authenticated;\";\n"
                "            let _c2 = cr#\"pub struct Authenticated(pub ());\"#;\n"
                "            let _ch_open = '{';\n"
                "            let _ch_close = '}';\n"
                "            let _bch = b'{';\n"
                "            Self { user, tag: \"ok\", _s: PhantomData }\n"
                "        }\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, compliant), root, errors
            )
            self.assertEqual(errors, [])

            # Block-comment `/* mod sealed { pub trait Sealed {} } */` decoy must NOT satisfy mod sealed.
            decoy_sealed = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    /* mod sealed { pub trait Sealed {} } */\n"
                "    pub trait SessionState {}\n"
                "    pub struct Authenticated(());\n"
                "    impl SessionState for Authenticated {}\n"
                "    pub struct Session<S: SessionState> {\n"
                "        user: String,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl Session<Authenticated> { pub fn user(&self) -> &str { &self.user } }\n"
                "}\n"
            )
            decoy_errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, decoy_sealed), root, decoy_errors
            )
            self.assertTrue(
                any("`mod sealed`" in e and "Session" in e for e in decoy_errors),
                decoy_errors,
            )

            # Real publicly constructible marker outside literals is still caught.
            real_regression = compliant.replace(
                "pub struct Authenticated(());", "pub struct Authenticated(pub ());", 1
            )
            reg_errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, real_regression), root, reg_errors
            )
            self.assertEqual(len(reg_errors), 1)
            self.assertIn("Authenticated", reg_errors[0])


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
            self.assertIn("101 lines", errors[0])
            self.assertIn("100 lines", errors[0])

    def test_external_skipped_block_also_enforced_by_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            big_external = "\n".join(
                ["// [خارجي: يتطلب async-graphql]"] + [f"let _v{i} = {i};" for i in range(105)]
            )
            lesson.write_text(
                "# 5.99\n\n"
                "> **خريطة الدرس:** خريطة موجزة.\n\n"
                "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                "## مثال عملي\n\n"
                f"```rust\n{big_external}\n```\n\n"
                "### خطأ قريب\n\n"
                "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                "## خطأ شائع\n\n"
                "## توقّع النتيجة\n\n"
                "## تحدي\n\n"
                "<details><summary>الحل</summary>ok</details>\n\n"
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
                ["// [خارجي: يتطلب axum]"] + [f"let _a{i} = {i};" for i in range(55)]
            )
            ext_b = "\n".join(
                ["// [خارجي: يتطلب axum]"] + [f"let _b{i} = {i};" for i in range(55)]
            )
            lesson.write_text(
                self._wrap_lesson(
                    f"```rust\n{ext_a}\n```\n\n"
                    "### متابعة\n\n"
                    "سطر واحد.\n\n"
                    f"```rust\n{ext_b}\n```"
                ),
                encoding="utf-8",
            )

            rc_fail = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_fail, 1)

            rc_disabled = verify_course.main(
                ["--root", str(root), "--max-consecutive-rust-lines", "0"]
            )
            self.assertEqual(rc_disabled, 0)

            rc_relaxed_prose = verify_course.main(
                ["--root", str(root), "--min-interleaved-prose-lines", "1"]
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


class TestSecurityDriftGuardrails(unittest.TestCase):
    def _make_block(
        self,
        root: pathlib.Path,
        body: str,
        info: str = "rust,ignore",
        rel_path: str = "level-06-web-and-application-security/01-auth.md",
        start_line: int = 20,
    ) -> verify_course.CodeBlock:
        lesson = root / rel_path
        lesson.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=start_line,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_hardened_jwt_and_iterative_graphql_blocks_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            jwt_block = self._make_block(
                root,
                """
let header = decode_header(token)?;
let norm = header.typ.as_deref().and_then(|t| t.strip_prefix("application/").or(Some(t)));
if !norm.is_some_and(|t| t.eq_ignore_ascii_case("at+jwt")) { return Err(err); }
let mut val = Validation::new(Algorithm::RS256);
val.leeway = 30;
val.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
            )
            gql_block = self._make_block(
                root,
                """
fn validate_fragment_graph<'a>(root: &'a str) -> Result<usize, &'static str> {
    enum Frame<'a> { Enter(&'a str), Exit(&'a str) }
    let mut stack = vec![Frame::Enter(root)];
    let _ = stack.pop();
    Ok(1)
}
""",
                info="rust",
                rel_path="level-06-web-and-application-security/05b-graphql.md",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(jwt_block, root, errors)
            verify_course.verify_security_drift_guardrails(gql_block, root, errors)
            self.assertEqual(errors, [])

    def test_missing_leeway_and_validate_nbf_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.validate_exp = true;
""",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(any("leeway" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))
            self.assertTrue(any("nbf >= exp" in e for e in errors))
            self.assertTrue(any("bounded token lifetime" in e for e in errors))

    def test_excessive_leeway_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.leeway = 60;
validation.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("60", errors[0])
            self.assertIn("30s", errors[0])

    def test_missing_nbf_exp_window_guard_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            missing_guard = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.leeway = 30;
validation.validate_nbf = true;
let data = decode::<Claims>(token, &key, &validation)?;
if data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
Ok(data.claims)
""",
            )
            strict_gt_only = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.leeway = 30;
validation.validate_nbf = true;
if data.claims.nbf > data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
            )
            for block in (missing_guard, strict_gt_only):
                errors: list[str] = []
                verify_course.verify_security_drift_guardrails(block, root, errors)
                self.assertEqual(len(errors), 1)
                self.assertIn("nbf >= exp", errors[0])

    def test_nbf_exp_window_guard_variants_and_nearmiss_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            variants = [
                """
let mut val = Validation::new(Algorithm::RS256);
val.leeway = 30;
val.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
                """
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
if data.claims.exp <= data.claims.nbf || data.claims.exp - data.claims.iat > 900 { return Err(err); }
""",
                """
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
if nbf >= exp || exp.saturating_sub(now) > 3_600 { return Err(err); }
""",
                """
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
if exp <= nbf || exp.saturating_sub(iat) > max_token_age_secs { return Err(err); }
""",
                """
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
token_primitives::validate_jwt_temporal_claims(temporal, policy)?;
""",
                """
// ❌ intentionally omits nbf >= exp check
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
""",
            ]
            for body in variants:
                block = self._make_block(root, body)
                errors: list[str] = []
                verify_course.verify_security_drift_guardrails(block, root, errors)
                self.assertEqual(errors, [], f"unexpected errors for variant:\n{body}")

    def test_missing_token_lifetime_bound_fails_and_variants_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            missing_lifetime = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30;
validation.validate_nbf = true;
let data = decode::<Claims>(token, &key, &validation)?;
if data.claims.nbf >= data.claims.exp { return Err(err); }
Ok(data.claims)
""",
            )
            bad_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(missing_lifetime, root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("bounded token lifetime", bad_errors[0])

            good_variants = [
                """
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30;
validation.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.leeway = 30;
validation.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(now) > 3_600 { return Err(err); }
""",
                """
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30;
validation.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp - data.claims.iat > 900 { return Err(err); }
""",
                """
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30;
validation.validate_nbf = true;
token_primitives::validate_jwt_temporal_claims(&temporal, &policy)?;
""",
            ]
            for body in good_variants:
                block = self._make_block(root, body)
                ok_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(block, root, ok_errors)
                self.assertEqual(ok_errors, [], f"unexpected errors for variant:\n{body}")

    def test_case_sensitive_header_typ_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
if header.typ.as_deref() != Some("at+jwt") {
    return Err(StatusCode::UNAUTHORIZED);
}
""",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("header.typ", errors[0])

    def test_recursive_dfs_inside_validate_fragment_graph_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
fn validate_fragment_graph<'a>(root: &'a str) -> Result<usize, &'static str> {
    fn dfs<'a>(name: &'a str) -> Result<usize, &'static str> {
        dfs(name)
    }
    dfs(root)
}
""",
                info="rust",
                rel_path="level-06-web-and-application-security/05b-graphql.md",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("validate_fragment_graph", errors[0])
            self.assertIn("fn dfs", errors[0])

    def test_checked_arith_is_some_and_passes_in_code_and_doc_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
/// # Safety
/// - `len.checked_mul(size_of::<T>()).is_some_and(|bytes| bytes <= isize::MAX as usize)`
fn ok(len: usize) -> bool {
    let a = len.checked_mul(8).is_some_and(|b| b <= isize::MAX as usize);
    let b = len.checked_add(1).is_some_and(|v| v < 1024);
    let c = len.checked_sub(1).is_some_and(|v| v <= 512);
    a && b && c
}
""",
                info="rust",
                rel_path="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(errors, [])

    def test_checked_arith_option_ord_in_doc_comment_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
/// # Safety
/// - `len.checked_mul(size_of::<T>()) <= Some(isize::MAX as usize)`
unsafe fn slice_from_c(ptr: *const u8, len: usize) -> *const u8 {
    let _ = len;
    ptr
}
""",
                info="rust",
                rel_path="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("checked_mul", errors[0])
            self.assertIn("is_some_and", errors[0])

    def test_checked_add_and_sub_option_ord_in_code_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for expr in (
                "let _ = a.checked_mul(size_of::<u64>()) < Some(limit);",
                "let _ = a.checked_add(b) <= Some(limit);",
                "let _ = a.checked_sub(b) < Some(limit);",
            ):
                block = self._make_block(
                    root,
                    f"fn bad(a: usize, b: usize, limit: usize) {{\n    {expr}\n}}\n",
                    info="rust",
                    rel_path="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
                )
                errors: list[str] = []
                verify_course.verify_security_drift_guardrails(block, root, errors)
                self.assertEqual(len(errors), 1, f"expected 1 error for {expr!r}, got {errors}")
                self.assertIn("is_some_and", errors[0])

    def test_revocation_store_requires_retention_leeway_secs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_block = self._make_block(
                root,
                """
trait RevocationStore: Send + Sync {
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool;
    fn retention_leeway_secs(&self) -> u64;
}
""",
            )
            bad_block = self._make_block(
                root,
                """
trait RevocationStore: Send + Sync {
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool;
}
""",
            )
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(bad_block, root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("retention_leeway_secs", bad_errors[0])

    def test_jwt_claims_rejects_string_aud_and_usize_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_block = self._make_block(
                root,
                """
#[serde(untagged)]
enum Audience { One(String), Many(Vec<String>) }
struct Claims {
    sub: String,
    iss: String,
    aud: Audience,
    iat: u64,
    exp: u64,
    nbf: u64,
}
""",
                rel_path="level-09-networking-crypto-and-pqc/02b-tokens.md",
            )
            bad_block = self._make_block(
                root,
                """
struct Claims {
    sub: String,
    iss: String,
    aud: String,
    iat: usize,
    exp: usize,
    nbf: usize,
}
""",
                rel_path="level-09-networking-crypto-and-pqc/02b-tokens.md",
            )
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(bad_block, root, bad_errors)
            self.assertEqual(len(bad_errors), 2)
            self.assertTrue(any("Audience" in e for e in bad_errors))
            self.assertTrue(any("u64" in e for e in bad_errors))

            borrowed_aud_block = self._make_block(
                root,
                """
struct JwtClaimsView<'a> {
    iss: &'a str,
    aud: &'a str,
    exp: u64,
}
""",
                rel_path="level-09-networking-crypto-and-pqc/02b-tokens.md",
            )
            borrowed_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(borrowed_aud_block, root, borrowed_errors)
            self.assertEqual(len(borrowed_errors), 1)
            self.assertIn("Audience", borrowed_errors[0])

    def test_rust_file_jwt_claims_guardrails_scans_examples_and_exercises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ok_rs = root / "examples" / "level-09-crypto-pqc" / "src" / "tokens.rs"
            ok_rs.parent.mkdir(parents=True, exist_ok=True)
            ok_text = """
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: JwtAudience,
    pub exp: u64,
}
"""
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(ok_rs, ok_text, root, ok_errors)
            self.assertEqual(ok_errors, [])

            ok_ex_rs = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ok_ex_rs.parent.mkdir(parents=True, exist_ok=True)
            ok_ex_text = """
pub struct JwtClaimsView<'a> {
    pub iss: &'a str,
    pub aud: JwtAudienceView<'a>,
    pub exp: u64,
}
"""
            ok_ex_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ok_ex_rs, ok_ex_text, root, ok_ex_errors
            )
            self.assertEqual(ok_ex_errors, [])

            for label, bad_text in [
                (
                    "owned String",
                    """
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub exp: u64,
}
""",
                ),
                (
                    "borrowed &'a str",
                    """
pub struct JwtClaimsView<'a> {
    pub iss: &'a str,
    pub aud: &'a str,
    pub exp: u64,
}
""",
                ),
                (
                    "borrowed &str",
                    """
pub struct JwtClaimsView {
    pub iss: &str,
    pub aud: &str,
    pub exp: u64,
}
""",
                ),
            ]:
                bad_errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    ok_rs, bad_text, root, bad_errors
                )
                self.assertEqual(len(bad_errors), 1, f"expected 1 error for {label}")
                self.assertIn("Audience", bad_errors[0])
            self.assertFalse(hasattr(verify_course, "verify_rust_file_jwt_claims_guardrails"))

    def test_exercise_cors_canonical_port_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )
            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )
            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n",
                encoding="utf-8",
            )
            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )

            csrf_file.write_text(
                'let bad = [":0443", ":00080", ":+443"];\n',
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            csrf_file.write_text(
                'let bad = [":0443"];\n',
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn(":00080", bad_errors[0])
            self.assertIn(":+443", bad_errors[0])

    def test_pasetors_implicit_assertion_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_block = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
use pasetors::{claims::ClaimsValidationRules, keys::SymmetricKey, local, version4::V4};
fn decrypt(key: &SymmetricKey<V4>, tenant_id: &str) {
    let _ = (key, Some(tenant_id.as_bytes()));
}
""",
                rel_path="level-05-web-and-databases/03-auth.md",
            )
            grouped_bad = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
use pasetors::{claims::ClaimsValidationRules, local, version4::V4, ImplicitAssertion};
let _ = ImplicitAssertion::from(b"tenant");
""",
                rel_path="level-05-web-and-databases/03-auth.md",
            )
            direct_bad = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
let _ = pasetors::ImplicitAssertion::from(b"tenant");
""",
                rel_path="level-05-web-and-databases/03-auth.md",
            )
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            grouped_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(grouped_bad, root, grouped_errors)
            self.assertEqual(len(grouped_errors), 1)
            self.assertIn("pasetors::ImplicitAssertion", grouped_errors[0])

            direct_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(direct_bad, root, direct_errors)
            self.assertEqual(len(direct_errors), 1)
            self.assertIn("pasetors::ImplicitAssertion", direct_errors[0])

    def test_external_header_requires_serde_when_deriving_serde_traits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_block = self._make_block(
                root,
                """
// [خارجي: يتطلب jsonwebtoken و subtle و serde (ميزة derive)]
#[derive(serde::Deserialize, serde::Serialize)]
struct Payload { id: u64 }
""",
                info="rust,ignore",
            )
            bad_qualified = self._make_block(
                root,
                """
// [خارجي: يتطلب jsonwebtoken و subtle]
#[derive(serde::Deserialize)]
struct Payload { id: u64 }
""",
                info="rust,ignore",
            )
            bad_unqualified = self._make_block(
                root,
                """
// [خارجي: يتطلب axum = "0.8"]
#[derive(Debug, Serialize)]
struct Payload { id: u64 }
""",
            )
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            for bad in (bad_qualified, bad_unqualified):
                bad_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(bad, root, bad_errors)
                self.assertEqual(len(bad_errors), 1)
                self.assertIn("serde", bad_errors[0])

    def test_verify_webhook_requires_nonce_in_mac_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_tag_block = self._make_block(
                root,
                """
fn webhook_tag(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> u64 {
    let _ = (secret, ts, nonce, raw_body);
    0
}
fn verify_webhook(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _expected = webhook_tag(secret, ts, nonce, raw_body);
    Ok(())
}
""",
            )
            good_mac_block = self._make_block(
                root,
                """
fn webhook_mac(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> u64 {
    let _ = (secret, timestamp, nonce, raw_body);
    0
}
fn verify_webhook(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _expected = webhook_mac(secret, timestamp, nonce, raw_body);
    Ok(())
}
""",
            )
            bad_tag_block = self._make_block(
                root,
                """
fn webhook_tag(secret: &[u8], ts: i64, raw_body: &[u8]) -> u64 {
    let _ = (secret, ts, raw_body);
    0
}
fn verify_webhook(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_tag(secret, ts, raw_body);
    Ok(())
}
""",
            )
            bad_mac_block = self._make_block(
                root,
                """
fn webhook_mac(secret: &[u8], timestamp: i64, raw_body: &[u8]) -> u64 {
    let _ = (secret, timestamp, raw_body);
    0
}
fn verify_webhook(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_mac(secret, timestamp, raw_body);
    Ok(())
}
""",
            )
            near_miss_block = self._make_block(
                root,
                """
// ❌ near-miss: omits nonce from MAC
fn verify_webhook(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_tag(secret, ts, raw_body);
    Ok(())
}
""",
            )
            compile_fail_block = self._make_block(
                root,
                """
fn verify_webhook(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_mac(secret, ts, raw_body);
    Ok(())
}
""",
                info="rust,compile_fail",
            )
            good_generic_mac_block = self._make_block(
                root,
                """
fn webhook_mac(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> u64 {
    let _ = (secret, timestamp, nonce, raw_body);
    0
}
fn verify_webhook<F: Fn(&[u8]) -> u64>(
    _hash: F,
    secret: &[u8],
    timestamp: i64,
    nonce: &str,
    raw_body: &[u8],
) -> Result<(), &'static str> {
    let _expected = webhook_mac(secret, timestamp, nonce, raw_body);
    Ok(())
}
""",
            )
            good_nested_generic_tag_block = self._make_block(
                root,
                """
fn webhook_tag(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> u64 {
    let _ = (secret, ts, nonce, raw_body);
    0
}
fn verify_webhook<'a, F: Fn(&'a [u8]) -> Result<u64, ()>>(
    _hash: F,
    secret: &'a [u8],
    ts: i64,
    nonce: &'a str,
    raw_body: &'a [u8],
) -> Result<(), &'static str> {
    let _expected = webhook_tag(secret, ts, nonce, raw_body);
    Ok(())
}
""",
            )
            good_generic_update_block = self._make_block(
                root,
                """
fn verify_webhook<'a, F: Fn(&'a [u8]) -> Result<u64, ()>>(
    _hash: F,
    mut mac: HmacSha256,
    nonce: &'a str,
    raw_body: &'a [u8],
) -> Result<(), &'static str> {
    mac.update(nonce.as_bytes());
    mac.update(raw_body);
    Ok(())
}
""",
            )
            bad_generic_mac_block = self._make_block(
                root,
                """
fn webhook_mac(secret: &[u8], timestamp: i64, raw_body: &[u8]) -> u64 {
    let _ = (secret, timestamp, raw_body);
    0
}
fn verify_webhook<F: Fn(&[u8]) -> u64>(
    _hash: F,
    secret: &[u8],
    timestamp: i64,
    nonce: &str,
    raw_body: &[u8],
) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_mac(secret, timestamp, raw_body);
    Ok(())
}
""",
            )
            bad_nested_generic_tag_block = self._make_block(
                root,
                """
fn webhook_tag(secret: &[u8], ts: i64, raw_body: &[u8]) -> u64 {
    let _ = (secret, ts, raw_body);
    0
}
fn verify_webhook<'a, F: Fn(&'a [u8]) -> Result<u64, ()>>(
    _hash: F,
    secret: &'a [u8],
    ts: i64,
    nonce: &'a str,
    raw_body: &'a [u8],
) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_tag(secret, ts, raw_body);
    Ok(())
}
""",
            )
            bad_generic_update_block = self._make_block(
                root,
                """
fn verify_webhook<'a, F: Fn(&'a [u8]) -> u64>(
    _hash: F,
    mut mac: HmacSha256,
    nonce: &'a str,
    raw_body: &'a [u8],
) -> Result<(), &'static str> {
    let _ = nonce;
    mac.update(raw_body);
    Ok(())
}
""",
            )

            self.assertEqual(
                verify_course._find_fn_params_open_paren(
                    "fn verify_webhook<F: Fn(&[u8]) -> u64(secret: &[u8], nonce: &str)"
                ),
                -1,
            )

            for good in (
                good_tag_block,
                good_mac_block,
                good_generic_mac_block,
                good_nested_generic_tag_block,
                good_generic_update_block,
                near_miss_block,
                compile_fail_block,
            ):
                ok_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(good, root, ok_errors)
                self.assertEqual(ok_errors, [], f"Unexpected errors: {ok_errors}")

            for bad in (
                bad_tag_block,
                bad_mac_block,
                bad_generic_mac_block,
                bad_nested_generic_tag_block,
                bad_generic_update_block,
            ):
                bad_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(bad, root, bad_errors)
                self.assertEqual(len(bad_errors), 1, f"Expected 1 error, got: {bad_errors}")
                self.assertIn("verify_webhook", bad_errors[0])
                self.assertIn("nonce", bad_errors[0])

    def test_exercise_ex05_jwks_and_alg_none_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text(
                'let bad = [":0443", ":00080", ":+443"];\n',
                encoding="utf-8",
            )
            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )
            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n",
                encoding="utf-8",
            )
            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )

            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n',
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(any("cooldown-burn" in e for e in bad_errors))
            self.assertTrue(any("alg: none" in e for e in bad_errors))
            self.assertTrue(any("OIDC `azp` / temporal bound" in e for e in bad_errors))

    def test_exercise_ex05_oidc_azp_temporal_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text('let bad = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )
            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n",
                encoding="utf-8",
            )
            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            base_ex05 = (
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
            )
            ex05_file.write_text(
                base_ex05
                + "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                + "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                + "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                + "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                + "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex05_file.write_text(base_ex05, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            for vec in verify_course.EX05_OIDC_AZP_TEMPORAL_VECTORS:
                self.assertIn(vec, bad_errors[0])

    def test_ex05_module_readme_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex05_lib = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_lib.parent.mkdir(parents=True, exist_ok=True)
            ex05_lib.write_text(
                "pub mod api_keys;\n"
                "pub mod db_tx;\n"
                "// pub mod commented_out;\n",
                encoding="utf-8",
            )
            lvl5_readme = root / "level-05-web-and-databases" / "README.md"
            lvl5_readme.parent.mkdir(parents=True, exist_ok=True)
            lvl5_readme.write_text(
                "# Level 5\n"
                "- `api_keys`\n"
                "- `db_tx`\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ex05_module_readme_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            lvl5_readme.write_text("# Level 5\n- `api_keys`\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_ex05_module_readme_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("db_tx", bad_errors[0])
            self.assertIn("level-05-web-and-databases/README.md", bad_errors[0])

    def test_exercise_ex09_token_lifetime_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text('let bad = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )

            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )
            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n",
                encoding="utf-8",
            )
            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex09_file.write_text("pub const MAX_LEEWAY_SECS: u64 = 30;\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("DEFAULT_MAX_TOKEN_AGE_SECS", bad_errors[0])
            self.assertIn("max_token_age_secs", bad_errors[0])
            self.assertIn("TokenLifetimeExceeded", bad_errors[0])

    def test_exercise_ex11_hardening_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text('let bad = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = JwksResolveError::UnsupportedAlgorithm;\n"
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )

            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )

            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n",
                encoding="utf-8",
            )

            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex11_file.write_text("pub fn rotl32(x: u32, n: u32) -> u32 { x.rotate_left(n) }\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            for vec in verify_course.EX11_HARDENING_PARITY_VECTORS:
                self.assertIn(vec, bad_errors[0])

    def test_exercise_ex10_nostd_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text('let bad = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = JwksResolveError::UnsupportedAlgorithm;\n"
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )

            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )

            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )

            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex10_file.write_text("pub struct FixedBuf<const N: usize>;\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            for vec in verify_course.EX10_NOSTD_PARITY_VECTORS:
                self.assertIn(vec, bad_errors[0])

    def test_nearmiss_blocks_are_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cross_mark_block = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
// ❌ intentionally weak demo
use pasetors::ImplicitAssertion;
#[derive(serde::Deserialize)]
struct BadPayload { id: u64 }
if header.typ.as_deref() != Some("at+jwt") {}
let _v = Validation::new(Algorithm::RS256);
fn validate_fragment_graph() { fn dfs() {} }
/// `len.checked_mul(size_of::<T>()) <= Some(isize::MAX as usize)`
let _bad = len.checked_add(1) < Some(limit);
trait RevocationStore { fn is_revoked_at(&self, jti: &str, now: u64) -> bool; }
struct Claims { sub: String, aud: String, exp: usize, nbf: usize }
""",
            )
            compile_fail_block = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
use pasetors::{local, ImplicitAssertion};
#[derive(Serialize)]
struct BadPayload { id: u64 }
if header.typ.as_deref() != Some("at+jwt") {}
let _v = Validation::new(Algorithm::RS256);
fn validate_fragment_graph() { fn dfs() {} }
/// `len.checked_mul(size_of::<T>()) <= Some(isize::MAX as usize)`
let _bad = len.checked_sub(1) <= Some(limit);
trait RevocationStore { fn is_revoked_at(&self, jti: &str, now: u64) -> bool; }
struct Claims { sub: String, aud: String, exp: usize, nbf: usize }
""",
                info="rust,compile_fail",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(cross_mark_block, root, errors)
            verify_course.verify_security_drift_guardrails(compile_fail_block, root, errors)
            self.assertEqual(errors, [])

    def test_constant_time_helper_with_black_box_or_subtle_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            canonical_black_box = self._make_block(
                root,
                """
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}
""",
            )
            imported_black_box = self._make_block(
                root,
                """
use std::hint::black_box;
fn ct_eq_u64(a: u64, b: u64) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.to_le_bytes().iter().zip(b.to_le_bytes().iter()) {
        diff |= black_box(x ^ y);
    }
    black_box(diff) == 0
}
""",
            )
            subtle_helper = self._make_block(
                root,
                """
// [خارجي: يتطلب subtle]
use subtle::ConstantTimeEq;
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
""",
            )
            errors: list[str] = []
            for blk in (canonical_black_box, imported_black_box, subtle_helper):
                verify_course.verify_security_drift_guardrails(blk, root, errors)
            self.assertEqual(errors, [])

    def test_bare_xor_constant_time_helpers_fail_and_near_miss_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_cases = [
                (
                    "ct_eq",
                    """
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }
    diff == 0
}
""",
                ),
                (
                    "ct_eq_32",
                    """
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b.iter()).fold(0u8, |d, (&x, &y)| d | (x ^ y)) == 0
}
""",
                ),
                (
                    "ct_eq_u64",
                    """
use std::hint::black_box;
fn ct_eq_u64(a: u64, b: u64) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.to_le_bytes().iter().zip(b.to_le_bytes().iter()) { diff |= x ^ y; }
    diff == 0
}
fn main() { black_box(ct_eq_u64(1, 1)); }
""",
                ),
                (
                    "constant_time_eq",
                    """
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |d, (&x, &y)| d | (x ^ y)) == 0
}
""",
                ),
            ]
            for fn_name, code in bad_cases:
                with self.subTest(fn_name=fn_name):
                    errors: list[str] = []
                    verify_course.verify_security_drift_guardrails(
                        self._make_block(root, code), root, errors
                    )
                    self.assertEqual(len(errors), 1, f"expected 1 error for {fn_name}, got: {errors}")
                    self.assertIn(f"fn {fn_name}", errors[0])
                    self.assertIn("std::hint::black_box", errors[0])

            near_miss = self._make_block(
                root,
                """
// ❌ bare XOR without black_box
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |d, (&x, &y)| d | (x ^ y)) == 0
}
""",
            )
            compile_fail = self._make_block(
                root,
                """
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |d, (&x, &y)| d | (x ^ y)) == 0
}
""",
                info="rust,compile_fail",
            )
            exempt_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(near_miss, root, exempt_errors)
            verify_course.verify_security_drift_guardrails(compile_fail, root, exempt_errors)
            self.assertEqual(exempt_errors, [])

    def test_constant_time_helper_enforced_on_rs_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_rs = root / "examples" / "demo" / "src" / "lib.rs"
            bad_rs.parent.mkdir(parents=True, exist_ok=True)
            bad_text = (
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() { return false; }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            bad_rs.write_text(bad_text, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(bad_rs, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("examples/demo/src/lib.rs", bad_errors[0])
            self.assertIn("fn constant_time_eq", bad_errors[0])

            good_text = (
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() { return false; }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }\n"
                "    std::hint::black_box(diff) == 0\n"
                "}\n"
            )
            good_rs = root / "examples" / "demo" / "src" / "good.rs"
            good_rs.write_text(good_text, encoding="utf-8")
            good_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(good_rs, good_text, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_constant_time_helper_masks_nested_fn_bodies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "demo" / "src" / "nested.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            text = (
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    fn decoy(x: u8) -> u8 { std::hint::black_box(x) }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    let _ = decoy;\n"
                "    diff == 0\n"
                "}\n"
            )
            rs_file.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("fn constant_time_eq", errors[0])

    def test_constant_time_helper_test_and_stub_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-09" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            exempt_text = (
                'pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n'
                'pub fn ct_eq_alt(_a: &[u8], _b: &[u8]) -> bool { unimplemented!("later") }\n'
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                '    #[should_panic(expected = "bad [0]")]\n'
                "    fn ct_eq_matches_standard_equality() {\n"
                "        assert!(super::ct_eq(b\"a\", b\"a\"));\n"
                "    }\n"
                "}\n"
            )
            rs_file.write_text(exempt_text, encoding="utf-8")
            exempt_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, exempt_text, root, exempt_errors)
            self.assertEqual(exempt_errors, [])

            # String literal or comment mentioning `todo!(` / `unimplemented!(` must NOT exempt a bare-XOR helper.
            string_literal_text = (
                "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                '    let _hint = "todo!() unimplemented!()";\n'
                "    // todo!()\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, string_literal_text, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("fn ct_eq", bad_errors[0])

            # `#[cfg(test)]` or a prior `#[test]` function must NOT exempt a non-test helper.
            cfg_test_text = (
                "#[test]\n"
                "fn unrelated_test() {}\n"
                "#[cfg(test)]\n"
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            cfg_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, cfg_test_text, root, cfg_errors
            )
            self.assertEqual(len(cfg_errors), 1)
            self.assertIn("fn constant_time_eq", cfg_errors[0])

    def test_prefixed_constant_time_helper_requires_black_box_or_subtle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            unhardened_prefixed = (
                "fn lab_ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() {\n"
                "        return false;\n"
                "    }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) {\n"
                "        diff |= x ^ y;\n"
                "    }\n"
                "    diff == 0\n"
                "}\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, unhardened_prefixed, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("fn lab_ct_eq", bad_errors[0])

            hardened_and_test = (
                "fn lab_ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() {\n"
                "        return false;\n"
                "    }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) {\n"
                "        diff |= std::hint::black_box(x ^ y);\n"
                "    }\n"
                "    std::hint::black_box(diff) == 0\n"
                "}\n"
                "#[test]\n"
                "fn test_lab_ct_eq() {\n"
                "    assert!(lab_ct_eq(b\"ok\", b\"ok\"));\n"
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, hardened_and_test, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

    def test_level11_hardening_helpers_require_black_box_or_subtle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            # Unhardened verify_pinned_fingerprint, array_index_mask_nospec, and ct_lookup must fail
            unhardened = (
                "pub fn verify_pinned_fingerprint(a: &[u8], b: &[u8]) -> bool {\n"
                "    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0\n"
                "}\n"
                "pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {\n"
                "    !((index | size.wrapping_sub(1).wrapping_sub(index)) as isize >> (usize::BITS - 1)) as usize\n"
                "}\n"
                "pub fn ct_lookup(table: &[u8; 4], secret_idx: usize) -> u8 {\n"
                "    table[secret_idx & 3]\n"
                "}\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, unhardened, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(any("fn verify_pinned_fingerprint" in e for e in bad_errors))
            self.assertTrue(any("fn array_index_mask_nospec" in e for e in bad_errors))
            self.assertTrue(any("fn ct_lookup" in e for e in bad_errors))

            # Hardened implementations with black_box or subtle pass; verify_pinned_key stays unaffected
            hardened = (
                "use std::hint::black_box;\n"
                "use subtle::{ConditionallySelectable, ConstantTimeEq};\n"
                "pub fn verify_pinned_fingerprint(a: &[u8; 32], b: &[u8; 32]) -> bool {\n"
                "    bool::from(a.ct_eq(b))\n"
                "}\n"
                "pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {\n"
                "    let index = black_box(index);\n"
                "    let size = black_box(size);\n"
                "    !((index | size.wrapping_sub(1).wrapping_sub(index)) as isize >> (usize::BITS - 1)) as usize\n"
                "}\n"
                "pub fn ct_lookup(table: &[u8; 4], secret_idx: usize) -> u8 {\n"
                "    let mut out = 0u8;\n"
                "    for (i, &v) in table.iter().enumerate() {\n"
                "        out = u8::conditional_select(&out, &v, (i as u64).ct_eq(&(secret_idx as u64)));\n"
                "    }\n"
                "    out\n"
                "}\n"
                "fn verify_pinned_key(expected: &[u8; 4], received: &[u8; 4]) -> bool {\n"
                "    expected.iter().zip(received).fold(0u8, |acc, (&a, &b)| acc | (a ^ b)) == 0\n"
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, hardened, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            # Starter todo!() stubs remain exempt
            starter_stubs = (
                'pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n'
                'pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!("implement") }\n'
                'pub fn ct_lookup(_t: &[u8; 4], _idx: usize) -> u8 { todo!("implement") }\n'
            )
            stub_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, starter_stubs, root, stub_errors
            )
            self.assertEqual(stub_errors, [])

    def test_constant_time_helper_thin_wrapper_delegation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-09" / "src" / "wrap.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            valid_wrapper = (
                'pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n'
                "pub struct SecretBuf([u8; 4]);\n"
                "impl SecretBuf {\n"
                "    pub fn constant_time_eq(&self, other: &Self) -> bool {\n"
                "        ct_eq(&self.0, &other.0)\n"
                "    }\n"
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, valid_wrapper, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            # Missing in-file target helper must fail.
            missing_target = (
                "pub struct SecretBuf([u8; 4]);\n"
                "impl SecretBuf {\n"
                "    pub fn constant_time_eq(&self, other: &Self) -> bool {\n"
                "        ct_eq(&self.0, &other.0)\n"
                "    }\n"
                "}\n"
            )
            missing_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, missing_target, root, missing_errors
            )
            self.assertEqual(len(missing_errors), 1)
            self.assertIn("fn constant_time_eq", missing_errors[0])

            # Wrapper containing a raw XOR loop must fail even if it also calls an in-file helper.
            xor_wrapper = (
                'pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n'
                "pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    let _ = ct_eq(&[], &[]);\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            xor_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, xor_wrapper, root, xor_errors
            )
            self.assertEqual(len(xor_errors), 1)
            self.assertIn("fn constant_time_eq", xor_errors[0])

            # Lone self-recursive function must not self-exempt.
            self_rec = (
                "pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    constant_time_eq(a, b)\n"
                "}\n"
            )
            self_rec_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, self_rec, root, self_rec_errors
            )
            self.assertEqual(len(self_rec_errors), 1)
            self.assertIn("fn constant_time_eq", self_rec_errors[0])

    def test_ct_select_and_ct_swap_with_black_box_or_subtle_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            canonical_select = self._make_block(
                root,
                """
fn ct_select(cond: bool, a: u32, b: u32) -> u32 {
    let mask = 0u32.wrapping_sub(std::hint::black_box(cond as u32));
    (a & mask) | (b & !mask)
}
""",
            )
            imported_swap = self._make_block(
                root,
                """
use std::hint;
fn ct_swap_u64(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(hint::black_box(cond as u64));
    *a ^= diff;
    *b ^= diff;
}
""",
            )
            subtle_select_and_swap = self._make_block(
                root,
                """
// [خارجي: يتطلب subtle]
use subtle::{Choice, ConditionallySelectable};
fn ct_select_u32(cond: u8, a: u32, b: u32) -> u32 {
    u32::conditional_select(&b, &a, Choice::from(cond & 1))
}
fn ct_swap(cond: u8, a: &mut u64, b: &mut u64) {
    u64::conditional_swap(a, b, Choice::from(cond & 1));
}
""",
            )
            errors: list[str] = []
            for blk in (canonical_select, imported_swap, subtle_select_and_swap):
                verify_course.verify_security_drift_guardrails(blk, root, errors)
            self.assertEqual(errors, [])

    def test_bare_ct_select_and_ct_swap_fail_and_near_miss_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_cases = [
                (
                    "ct_select",
                    """
fn ct_select(cond: bool, a: u32, b: u32) -> u32 {
    let mask = 0u32.wrapping_sub(cond as u32);
    (a & mask) | (b & !mask)
}
""",
                ),
                (
                    "ct_select_u8",
                    """
fn ct_select_u8(choice: u8, a: u8, b: u8) -> u8 {
    let mask = 0u8.wrapping_sub(choice & 1);
    (a & mask) | (b & !mask)
}
""",
                ),
                (
                    "ct_swap",
                    """
fn ct_swap(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(cond as u64);
    *a ^= diff;
    *b ^= diff;
}
""",
                ),
                (
                    "ct_swap_u32",
                    """
use std::hint::black_box;
fn ct_swap_u32(cond: bool, a: &mut u32, b: &mut u32) {
    let diff = (*a ^ *b) & 0u32.wrapping_sub(cond as u32);
    *a ^= diff;
    *b ^= diff;
}
fn main() { let (mut x, mut y) = (1, 2); ct_swap_u32(black_box(true), &mut x, &mut y); }
""",
                ),
            ]
            for fn_name, code in bad_cases:
                with self.subTest(fn_name=fn_name):
                    errors: list[str] = []
                    verify_course.verify_security_drift_guardrails(
                        self._make_block(root, code), root, errors
                    )
                    self.assertEqual(len(errors), 1, f"expected 1 error for {fn_name}, got: {errors}")
                    self.assertIn(f"fn {fn_name}", errors[0])
                    self.assertIn("subtle::ConditionallySelectable", errors[0])

            near_miss = self._make_block(
                root,
                """
// ❌ bare ct_select without black_box
fn ct_select(cond: bool, a: u32, b: u32) -> u32 {
    let mask = 0u32.wrapping_sub(cond as u32);
    (a & mask) | (b & !mask)
}
""",
            )
            compile_fail = self._make_block(
                root,
                """
fn ct_swap(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(cond as u64);
    *a ^= diff;
    *b ^= diff;
}
""",
                info="rust,compile_fail",
            )
            exempt_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(near_miss, root, exempt_errors)
            verify_course.verify_security_drift_guardrails(compile_fail, root, exempt_errors)
            self.assertEqual(exempt_errors, [])

    def test_duplicate_ct_eq_definitions_per_lesson_rejected_and_single_or_nearmiss_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "03-demo.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)

            good_ct_eq = (
                "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() { return false; }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }\n"
                "    std::hint::black_box(diff) == 0\n"
                "}\n"
            )
            good_constant_time_eq = (
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() { return false; }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }\n"
                "    std::hint::black_box(diff) == 0\n"
                "}\n"
            )
            near_miss_ct_eq = "// ❌ near-miss\n" + good_ct_eq

            # Single positive definition + near-miss definition -> passes
            blocks_ok = [
                verify_course.CodeBlock(lesson, 10, 3, "rust", good_ct_eq),
                verify_course.CodeBlock(lesson, 30, 3, "rust", near_miss_ct_eq),
                verify_course.CodeBlock(lesson, 50, 3, "rust,compile_fail", good_constant_time_eq),
            ]
            ok_errors: list[str] = []
            verify_course.verify_duplicate_ct_eq_definitions(lesson, blocks_ok, root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Duplicate `fn ct_eq` across two positive blocks -> fails
            blocks_dup_same = [
                verify_course.CodeBlock(lesson, 10, 3, "rust", good_ct_eq),
                verify_course.CodeBlock(lesson, 40, 3, "rust", good_ct_eq),
            ]
            dup_same_errors: list[str] = []
            verify_course.verify_duplicate_ct_eq_definitions(
                lesson, blocks_dup_same, root, dup_same_errors
            )
            self.assertEqual(len(dup_same_errors), 1)
            self.assertIn("level-06-web-and-application-security/03-demo.md", dup_same_errors[0])
            self.assertIn("2 times", dup_same_errors[0])
            self.assertIn("`fn ct_eq` (line 10)", dup_same_errors[0])
            self.assertIn("`fn ct_eq` (line 40)", dup_same_errors[0])

            # `fn ct_eq` + `fn constant_time_eq` across positive blocks -> fails
            blocks_dup_mixed = [
                verify_course.CodeBlock(lesson, 12, 3, "rust", good_ct_eq),
                verify_course.CodeBlock(lesson, 55, 3, "rust", good_constant_time_eq),
            ]
            dup_mixed_errors: list[str] = []
            verify_course.verify_duplicate_ct_eq_definitions(
                lesson, blocks_dup_mixed, root, dup_mixed_errors
            )
            self.assertEqual(len(dup_mixed_errors), 1)
            self.assertIn("`fn ct_eq` (line 12)", dup_mixed_errors[0])
            self.assertIn("`fn constant_time_eq` (line 55)", dup_mixed_errors[0])

    def test_constant_time_helper_hint_mod_and_subtle_glob_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "demo" / "src" / "imports.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            valid_cases = [
                (
                    "std_hint_mod",
                    "use std::hint;\n"
                    "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                    "    let mut diff = 0u8;\n"
                    "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= hint::black_box(x ^ y); }\n"
                    "    hint::black_box(diff) == 0\n"
                    "}\n",
                ),
                (
                    "core_hint_mod",
                    "use core::hint;\n"
                    "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                    "    let mut diff = 0u8;\n"
                    "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= hint::black_box(x ^ y); }\n"
                    "    hint::black_box(diff) == 0\n"
                    "}\n",
                ),
                (
                    "subtle_glob",
                    "use subtle::*;\n"
                    "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                    "    bool::from(a.ct_eq(b))\n"
                    "}\n",
                ),
            ]
            for name, text in valid_cases:
                with self.subTest(case=name):
                    errors: list[str] = []
                    verify_course.verify_rust_file_security_drift_guardrails(
                        rs_file, text, root, errors
                    )
                    self.assertEqual(errors, [])

            # `hint::black_box(` without `use std::hint;` / `use core::hint;` must fail.
            no_import = (
                "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= hint::black_box(x ^ y); }\n"
                "    hint::black_box(diff) == 0\n"
                "}\n"
            )
            no_import_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, no_import, root, no_import_errors
            )
            self.assertEqual(len(no_import_errors), 1)
            self.assertIn("fn ct_eq", no_import_errors[0])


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


class TestCiExampleParity(unittest.TestCase):
    def _setup_examples(self, root: pathlib.Path) -> None:
        bin_main = root / "examples" / "level-01-demo" / "src" / "main.rs"
        bin_main.parent.mkdir(parents=True, exist_ok=True)
        bin_main.write_text("fn main() {}\n", encoding="utf-8")

        ex_a = root / "examples" / "level-04-tokio" / "examples" / "tasks.rs"
        ex_a.parent.mkdir(parents=True, exist_ok=True)
        ex_a.write_text("fn main() {}\n", encoding="utf-8")

        ex_b = root / "examples" / "level-08-performance" / "examples" / "profiling_workload.rs"
        ex_b.parent.mkdir(parents=True, exist_ok=True)
        ex_b.write_text("fn main() {}\n", encoding="utf-8")

    def test_ci_parity_passes_when_all_binaries_and_examples_covered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._setup_examples(root)
            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(
                "steps:\n"
                "  - run: cargo run --locked --manifest-path examples/Cargo.toml -p level-01-demo\n"
                "  - run: cargo run --locked --manifest-path examples/Cargo.toml -p level-04-tokio --example tasks\n"
                "  - run: cargo run --locked --manifest-path examples/Cargo.toml -p level-08-performance --profile profiling --example profiling_workload\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_ci_example_parity(root, errors)
            self.assertEqual(errors, [])

    def test_ci_parity_fails_on_missing_or_commented_binary_and_example(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._setup_examples(root)
            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(
                "steps:\n"
                "  # - run: cargo run --locked --manifest-path examples/Cargo.toml -p level-01-demo\n"
                "  - run: cargo run --locked --manifest-path examples/Cargo.toml -p level-08-performance --profile profiling --example profiling_workload\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_ci_example_parity(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("level-01-demo" in e and "src/main.rs" in e for e in errors))
            self.assertTrue(any("--example tasks" in e for e in errors))

    def test_ci_parity_fails_closed_when_workflow_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._setup_examples(root)
            errors: list[str] = []
            verify_course.verify_ci_example_parity(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("workflow file is missing", errors[0])

    def test_ci_parity_checks_src_bin_and_benches_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            named_bin = root / "examples" / "level-03-cli" / "src" / "bin" / "audit_tool.rs"
            named_bin.parent.mkdir(parents=True, exist_ok=True)
            named_bin.write_text("fn main() {}\n", encoding="utf-8")

            bench_file = root / "examples" / "level-08-performance" / "benches" / "hot_path.rs"
            bench_file.parent.mkdir(parents=True, exist_ok=True)
            bench_file.write_text("fn main() {}\n", encoding="utf-8")

            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text("steps:\n  - run: cargo test --workspace\n", encoding="utf-8")

            missing_errors: list[str] = []
            verify_course.verify_ci_example_parity(root, missing_errors)
            self.assertEqual(len(missing_errors), 2)
            self.assertTrue(any("--bin audit_tool" in e for e in missing_errors))
            self.assertTrue(any("--benches" in e and "hot_path.rs" in e for e in missing_errors))

            wf.write_text(
                "steps:\n"
                "  - run: cargo run --locked --manifest-path examples/Cargo.toml -p level-03-cli --bin audit_tool\n"
                "  - run: cargo test --locked --manifest-path examples/Cargo.toml -p level-08-performance --benches\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_example_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_ci_parity_enforces_counting_allocator_miri_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ca = root / "examples" / "level-07-unsafe-miri" / "examples" / "counting_allocator.rs"
            ca.parent.mkdir(parents=True, exist_ok=True)
            ca.write_text("fn main() {}\n", encoding="utf-8")

            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(
                "steps:\n"
                "  - name: Run example\n"
                "    run: cargo run --locked --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator\n",
                encoding="utf-8",
            )
            both_missing: list[str] = []
            verify_course.verify_ci_example_parity(root, both_missing)
            self.assertEqual(len(both_missing), 2)
            self.assertTrue(any("default Miri step" in e for e in both_missing))
            self.assertTrue(any("Tree Borrows + Strict Provenance" in e for e in both_missing))

            wf.write_text(
                "steps:\n"
                "  - name: Run example\n"
                "    run: cargo run --locked --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator\n"
                "  - name: Default Miri\n"
                "    run: cargo +nightly miri run --locked --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator\n"
                "  - name: TB+SP Miri\n"
                "    env:\n"
                '      MIRIFLAGS: "-Zmiri-tree-borrows -Zmiri-strict-provenance"\n'
                "    run: cargo +nightly miri run --locked --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_example_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])


class TestRustFileSecurityDriftGuardrails(unittest.TestCase):
    def test_rs_file_detects_non_jwt_and_jwt_security_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_rs = root / "examples" / "level-06-web-security" / "src" / "bad.rs"
            bad_rs.parent.mkdir(parents=True, exist_ok=True)
            text = """
use pasetors::ImplicitAssertion;
pub fn check(header_typ: Option<&str>, len: usize, limit: usize) {
    let mut v = Validation::new(Algorithm::RS256);
    v.leeway = 60;
    if header.typ.as_deref() != Some("at+jwt") {}
    let _ = len.checked_mul(8) <= Some(limit);
}
fn validate_fragment_graph() {
    fn dfs() {}
    dfs();
}
trait RevocationStore {
    fn is_revoked_at(&self, jti: &str, now: u64) -> bool;
}
struct Claims {
    sub: String,
    aud: String,
    exp: usize,
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(bad_rs, text, root, errors)
            self.assertTrue(any("leeway = 60" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))
            self.assertTrue(any("nbf >= exp" in e for e in errors))
            self.assertTrue(any("bounded token lifetime" in e for e in errors))
            self.assertTrue(any("header.typ" in e for e in errors))
            self.assertTrue(any("validate_fragment_graph" in e for e in errors))
            self.assertTrue(any("checked_mul" in e for e in errors))
            self.assertTrue(any("pasetors::ImplicitAssertion" in e for e in errors))
            self.assertTrue(any("retention_leeway_secs" in e for e in errors))
            self.assertTrue(any("Audience" in e for e in errors))
            self.assertTrue(any("u64" in e for e in errors))

    def test_rs_file_exempts_compile_fail_doctests_and_tagged_lines_without_masking_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-06-web-security" / "src" / "auth.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            exempt_only = """
/// ```compile_fail
/// // ❌ intentional compile_fail doctest
/// let _v = Validation::new(Algorithm::RS256);
/// let _ = len.checked_mul(8) <= Some(limit);
/// ```
pub fn safe_fn(len: usize, limit: usize) -> bool {
    let _neg_test = len.checked_add(1) < Some(limit); // security-drift-lint: allow
    let _neg_test2 = header.typ.as_deref() == Some("at+jwt"); // ❌ intentional negative vector
    len.checked_mul(8).is_some_and(|v| v <= limit)
}
"""
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, exempt_only, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            # A compile_fail doctest with `// ❌` must NOT mask a real regression elsewhere in the file.
            mixed = exempt_only + '\npub fn real_bug() { if header.typ.as_deref() != Some("at+jwt") {} }\n'
            mixed_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, mixed, root, mixed_errors
            )
            self.assertEqual(len(mixed_errors), 1)
            self.assertIn("header.typ", mixed_errors[0])

            # Trybuild tests/ui compile-fail fixtures are exempt.
            ui_fixture = root / "examples" / "level-03-derive" / "tests" / "ui" / "bad.rs"
            ui_fixture.parent.mkdir(parents=True, exist_ok=True)
            ui_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ui_fixture, 'fn main() { let _ = Validation::new(Algorithm::RS256); }\n', root, ui_errors
            )
            self.assertEqual(ui_errors, [])

    def test_rs_file_scopes_jwt_validation_per_function_without_sibling_masking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "auth.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            text = """
pub fn compliant_verify(now: u64, nbf: u64, exp: u64) {
    let mut v = Validation::new(Algorithm::RS256);
    v.leeway = 30;
    v.validate_nbf = true;
    if nbf >= exp || exp.saturating_sub(now) > 3600 {
        return;
    }
}

pub fn insecure_sibling() {
    let _v = Validation::new(Algorithm::RS256);
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(all("insecure_sibling" in e for e in errors))
            self.assertTrue(any("leeway" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))
            self.assertTrue(any("nbf >= exp" in e for e in errors))
            self.assertTrue(any("bounded token lifetime" in e for e in errors))

    def test_rs_file_url_literals_before_validation_new_are_not_truncated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "urls.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            text = (
                'pub fn bad_std_str() { let _iss = "https://auth.example.com"; let _v = Validation::new(Algorithm::RS256); }\n'
                'pub fn bad_raw_str() { let _iss = r#"https://auth.example.com"#; let _v = Validation::new(Algorithm::RS256); }\n'
            )
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertTrue(any("bad_std_str" in e and "leeway" in e for e in errors))
            self.assertTrue(any("bad_raw_str" in e and "leeway" in e for e in errors))

    def test_bare_top_level_snippet_without_fn_still_enforces_jwt_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "03-auth.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=10,
                fence_len=3,
                info="rust",
                body='let _iss = "https://issuer.example"; let _v = Validation::new(Algorithm::RS256);\n',
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(any("leeway" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))

    def test_rs_file_compliant_nested_fn_does_not_mask_unhardened_outer_fn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "nested_auth.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            text = """
pub fn outer_unhardened() {
    fn inner_compliant(now: u64, nbf: u64, exp: u64) {
        let mut v = Validation::new(Algorithm::RS256);
        v.leeway = 30;
        v.validate_nbf = true;
        if nbf >= exp || exp.saturating_sub(now) > 3600 {
            return;
        }
    }
    let _v = Validation::new(Algorithm::RS256);
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(all("outer_unhardened" in e for e in errors))
            self.assertFalse(any("inner_compliant" in e for e in errors))
            self.assertTrue(any("leeway" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))
            self.assertTrue(any("nbf >= exp" in e for e in errors))
            self.assertTrue(any("bounded token lifetime" in e for e in errors))

    def test_rs_file_rejects_pub_fields_on_from_request_parts_and_security_tuple_structs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "extractors.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            bad_text = """
pub struct AuthenticatedUser(pub JwtClaims);

impl FromRequestParts<Arc<AppState>> for AuthenticatedUser {
    type Rejection = StatusCode;
}

pub struct SessionActor {
    pub user_id: u64,
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for SessionActor {
    type Rejection = StatusCode;
}

pub struct VerifiedToken(pub String);
pub struct ValidatedOrigin(pub String);
pub struct AuthorizedScope(pub String);
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, bad_text, root, errors)
            self.assertEqual(len(errors), 5)
            self.assertTrue(any("`AuthenticatedUser`" in e and "FromRequestParts" in e for e in errors))
            self.assertTrue(any("`SessionActor`" in e and "FromRequestParts" in e for e in errors))
            self.assertTrue(any("`VerifiedToken`" in e and "public security struct" in e for e in errors))
            self.assertTrue(any("`ValidatedOrigin`" in e and "public security struct" in e for e in errors))
            self.assertTrue(any("`AuthorizedScope`" in e and "public security struct" in e for e in errors))

            bad_named_text = """
pub struct VerifiedApiKey<'a> {
    pub key_id: &'a str,
    pub scopes: Vec<String>,
}

pub struct VerifiedGatewayRequest<'a> {
    pub tenant: &'a str,
}
"""
            named_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, bad_named_text, root, named_errors
            )
            self.assertEqual(len(named_errors), 2)
            self.assertTrue(any("`VerifiedApiKey`" in e and "public security struct" in e for e in named_errors))
            self.assertTrue(any("`VerifiedGatewayRequest`" in e and "public security struct" in e for e in named_errors))

    def test_rs_file_allows_private_extractors_non_extractor_results_and_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "safe_extractors.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            good_text = """
/// ```compile_fail,E0451
/// pub struct AuthenticatedForged(pub String);
/// ```
pub struct AuthenticatedUser(JwtClaims);

impl FromRequestParts<Arc<AppState>> for AuthenticatedUser {
    type Rejection = StatusCode;
}

struct LocalActor {
    user_id: u64,
}

impl<S: Send + Sync> FromRequestParts<S> for LocalActor {
    type Rejection = StatusCode;
}

pub struct Verified(());
pub struct VerifiedOrigin(String);

pub struct VerifiedApiKey<'a> {
    key_id: &'a str,
    scopes: Vec<String>,
}

pub struct VerifiedGatewayRequest<'a> {
    tenant: &'a str,
}

pub struct VerifiedExemptTuple(pub String); // security-drift-lint: allow

pub struct ExemptExtractor {
    pub claims: JwtClaims, // security-drift-lint: allow
}

impl FromRequestParts<Arc<AppState>> for ExemptExtractor {
    type Rejection = StatusCode;
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, good_text, root, errors)
            self.assertEqual(errors, [])

    def test_rs_file_security_drift_rejects_expected_secret_unauth_role_and_session_refcell_audit(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-02-auth-fsm" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            bad_text = """
use std::cell::RefCell;
use std::marker::PhantomData;

pub struct Session<S> {
    user_id: u64,
    audit_log: RefCell<Vec<String>>,
    _state: PhantomData<fn() -> S>,
}

impl Session<Unauthenticated> {
    pub fn new(user_id: u64, role: Role) -> Self {
        todo!()
    }

    pub fn authenticate(self, token: &str, expected_token: &str) -> Result<Session<Authenticated>, ()> {
        todo!()
    }
}

pub fn verify_api_key(presented: &[u8], expected_secret: &[u8]) -> bool {
    false
}
"""
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, bad_text, root, bad_errors)
            self.assertTrue(any("expected_token" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("expected_secret" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("Session::new" in e and "Role" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("RefCell<Vec<String>>" in e and "Session" in e for e in bad_errors), bad_errors)

            good_text = """
use std::cell::RefCell;
use std::marker::PhantomData;

pub struct AuditLog {
    entries: RefCell<Vec<String>>,
}

pub struct Session<S> {
    user_id: u64,
    _state: PhantomData<fn() -> S>,
}

impl Session<Unauthenticated> {
    pub fn new(user_id: u64, audit: &dyn AuditSink) -> Self {
        todo!()
    }

    pub fn authenticate(self, verifier: &impl CredentialVerifier, token: &[u8], audit: &dyn AuditSink) -> Result<Session<Authenticated>, ()> {
        todo!()
    }
}

pub fn verify_demo(token: &str, expected_token: &str) -> bool { // security-drift-lint: allow
    false
}
"""
            good_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, good_text, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_rs_file_rejects_public_actor_fields_and_unauthenticated_role_constructors(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-06-web-security" / "src" / "access.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            bad_text = """
pub struct Actor {
    pub tenant_id: u64,
    pub role: Role,
}

impl Actor {
    pub fn new(tenant_id: u64, role: Role) -> Self {
        Self { tenant_id, role }
    }
}

pub struct ActorContext<'a> {
    pub actor_id: Option<&'a str>,
    pub role: ActorRole,
}

impl<'a> ActorContext<'a> {
    pub fn try_new(actor_id: &'a str, role: ActorRole) -> Result<Self, ()> {
        Ok(Self { actor_id: Some(actor_id), role })
    }

    pub fn member(actor_id: &'a str) -> Result<Self, ()> {
        Self::try_new(actor_id, ActorRole::Member)
    }

    pub fn admin(actor_id: &'a str) -> Result<Self, ()> {
        Self::try_new(actor_id, ActorRole::Admin)
    }
}
"""
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, bad_text, root, bad_errors
            )
            self.assertTrue(
                any("`Actor`" in e and "public security struct" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("`ActorContext`" in e and "public security struct" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("Actor::new" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ActorContext::try_new" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ActorContext::member" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ActorContext::admin" in e for e in bad_errors),
                bad_errors,
            )

            good_text = """
/// ```compile_fail,E0451
/// pub struct Actor { pub role: Role }
/// ```
pub struct Actor {
    tenant_id: u64,
    user_id: u64,
    role: Role,
}

impl Actor {
    pub fn authenticate(session_token: &str, verifier: &impl SessionVerifier) -> Result<Self, ()> {
        verifier.verify_session(session_token)
    }

    pub const fn role(&self) -> Role {
        self.role
    }
}

pub struct ActorContext<'a> {
    actor_id: Option<&'a str>,
    role: ActorRole,
}

impl<'a> ActorContext<'a> {
    pub const fn anonymous() -> Self {
        Self { actor_id: None, role: ActorRole::Anonymous }
    }

    pub fn authenticate(session_token: &str, verifier: &'a impl SessionVerifier) -> Result<Self, ()> {
        verifier.verify_actor(session_token)
    }

    pub const fn role(&self) -> ActorRole {
        self.role
    }

    pub const fn is_admin(&self) -> bool {
        matches!(self.role, ActorRole::Admin)
    }
}
"""
            good_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, good_text, root, good_errors
            )
            self.assertEqual(good_errors, [])

    def test_typestate_structural_sealed_traits_reject_custom_and_arbitrary_unit_markers(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-09-crypto-pqc" / "src" / "custom_sealed.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            bad_custom_sealed = """
use std::marker::PhantomData;

mod sealed {
    pub trait SealedSessionState {}
    pub trait ArbitraryDomainMarker {}
}

pub trait SessionState: sealed::SealedSessionState {}
pub trait KeyDomain: sealed::ArbitraryDomainMarker {}

pub struct Active;
pub struct Hs256Domain;

impl sealed::SealedSessionState for Active {}
impl sealed::ArbitraryDomainMarker for Hs256Domain {}

pub struct SessionKey<S: SessionState> {
    _state: PhantomData<fn() -> S>,
}
"""
            bad_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, bad_custom_sealed, root, bad_errors
            )
            self.assertTrue(any("'Active'" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("'Hs256Domain'" in e for e in bad_errors), bad_errors)

            good_custom_sealed = bad_custom_sealed.replace(
                "pub struct Active;", "pub struct Active(());"
            ).replace("pub struct Hs256Domain;", "pub struct Hs256Domain(());")
            good_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, good_custom_sealed, root, good_errors
            )
            self.assertEqual(good_errors, [])

    def test_rs_file_masks_string_decoys_while_preserving_at_jwt_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-06-web-security" / "src" / "masked.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            safe_with_decoys = (
                "pub fn test_fixture() -> &'static str {\n"
                '    let _ = "use pasetors::ImplicitAssertion;";\n'
                '    let _ = r#"trait RevocationStore { fn is_revoked_at(&self) -> bool; }"#;\n'
                '    let _ = "pub struct VerifiedToken(pub String);";\n'
                '    /* if header.typ.as_deref() != Some("at+jwt") {} */\n'
                '    "ok"\n'
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, safe_with_decoys, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            with_real_at_jwt = (
                safe_with_decoys
                + '\npub fn bad_typ(header_typ: Option<&str>) -> bool { header.typ.as_deref() == Some("at+jwt") }\n'
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, with_real_at_jwt, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("header.typ", bad_errors[0])


class TestRecursiveFailClosedExerciseSecurityParity(unittest.TestCase):
    def test_recursive_submodules_satisfy_exercise_security_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex06_nested = root / "exercises" / "ex-06-web-security" / "src" / "cors" / "ports.rs"
            ex06_nested.parent.mkdir(parents=True, exist_ok=True)
            ex06_nested.write_text('let _ = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_jwks = root / "exercises" / "ex-05-web-db" / "src" / "auth" / "jwks.rs"
            ex05_jwks.parent.mkdir(parents=True, exist_ok=True)
            ex05_jwks.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n',
                encoding="utf-8",
            )
            ex05_jwt = root / "exercises" / "ex-05-web-db" / "src" / "auth" / "jwt.rs"
            ex05_jwt.write_text(
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )

            ex09_nested = root / "exercises" / "ex-09-constant-time" / "src" / "tokens" / "jwt.rs"
            ex09_nested.parent.mkdir(parents=True, exist_ok=True)
            ex09_nested.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )

            ex10_nested = root / "exercises" / "ex-10-nostd-mmio" / "src" / "nostd" / "mod.rs"
            ex10_nested.parent.mkdir(parents=True, exist_ok=True)
            ex10_nested.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n",
                encoding="utf-8",
            )

            ex11_nested = root / "exercises" / "ex-11-hardening" / "src" / "hardening" / "mod.rs"
            ex11_nested.parent.mkdir(parents=True, exist_ok=True)
            ex11_nested.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, errors)
            self.assertEqual(errors, [])

    def test_missing_or_empty_exercise_src_dirs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, errors)
            self.assertEqual(len(errors), 5)
            self.assertTrue(any("ex-06-web-security/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-05-web-db/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-09-constant-time/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-10-nostd-mmio/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-11-hardening/src" in e and "missing" in e for e in errors))

            # Empty src dirs (no .rs files) also fail closed.
            (root / "exercises" / "ex-06-web-security" / "src").mkdir(parents=True, exist_ok=True)
            (root / "exercises" / "ex-09-constant-time" / "src").mkdir(parents=True, exist_ok=True)
            (root / "exercises" / "ex-10-nostd-mmio" / "src").mkdir(parents=True, exist_ok=True)
            (root / "exercises" / "ex-11-hardening" / "src").mkdir(parents=True, exist_ok=True)
            empty_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, empty_errors)
            self.assertEqual(len(empty_errors), 5)
            self.assertTrue(any("ex-06-web-security/src" in e for e in empty_errors))
            self.assertTrue(any("ex-09-constant-time/src" in e for e in empty_errors))
            self.assertTrue(any("ex-10-nostd-mmio/src" in e for e in empty_errors))
            self.assertTrue(any("ex-11-hardening/src" in e for e in empty_errors))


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


class TestRustFileTypestateCompliance(unittest.TestCase):
    def test_compliant_crate_file_passes_without_inline_mod_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-02-auth-fsm" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            code = """
use std::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait State: sealed::Sealed {}
pub struct Locked(());
pub struct Unlocked(());
impl sealed::Sealed for Locked {}
impl sealed::Sealed for Unlocked {}
impl State for Locked {}
impl State for Unlocked {}
pub struct Door<S: State> {
    id: u64,
    _state: PhantomData<fn() -> S>,
}
impl Door<Locked> {
    pub fn unlock(self) -> Door<Unlocked> {
        Door { id: self.id, _state: PhantomData }
    }
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, code, root, errors)
            self.assertEqual(errors, [])

    def test_crate_file_rejects_pub_fields_bare_phantom_and_unsealed_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-02-typestate" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            bad_code = """
use std::marker::PhantomData;
pub struct Locked;
pub struct Unlocked;
pub struct Door<S> {
    pub id: u64,
    _state: PhantomData<S>,
}
impl Door<Locked> {
    pub fn unlock(self) -> Door<Unlocked> {
        Door { id: self.id, _state: PhantomData }
    }
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, bad_code, root, errors)
            self.assertEqual(len(errors), 3)
            self.assertTrue(any("must not expose `pub` fields" in e for e in errors))
            self.assertTrue(any("PhantomData<S>" in e for e in errors))
            self.assertTrue(any("`mod sealed` state trait" in e for e in errors))

    def test_crate_file_preserves_ui_and_allow_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_code = "pub struct A; pub struct B; pub struct M<S> { pub x: u8, _s: PhantomData<S> } impl M<A> {}\n"

            ui_file = root / "examples" / "level-03-derive" / "tests" / "ui" / "fail.rs"
            ui_file.parent.mkdir(parents=True)
            ui_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(ui_file, bad_code, root, ui_errors)
            self.assertEqual(ui_errors, [])

            allow_file = root / "examples" / "demo" / "src" / "lib.rs"
            allow_file.parent.mkdir(parents=True)
            allow_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                allow_file, f"// typestate-lint: allow-file\n{bad_code}", root, allow_errors
            )
            self.assertEqual(allow_errors, [])

            doc_only = (
                "/// ```compile_fail\n"
                "/// pub struct M<S> { pub x: u8, _s: PhantomData<S> }\n"
                "/// impl M<A> {}\n"
                "/// ```\n"
                "pub fn ok() {}\n"
            )
            doc_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(allow_file, doc_only, root, doc_errors)
            self.assertEqual(doc_errors, [])

    def test_crate_file_single_line_allow_does_not_exempt_other_unhardened_structs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-02-auth-fsm" / "src" / "mixed.rs"
            rs_file.parent.mkdir(parents=True)
            mixed_code = """
use std::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait State: sealed::Sealed {}
pub struct Locked(());
pub struct Unlocked(());
impl sealed::Sealed for Locked {}
impl sealed::Sealed for Unlocked {}
impl State for Locked {}
impl State for Unlocked {}
pub struct ExemptedDoor<S: State> {
    pub id: u64, // typestate-lint: allow
    _state: PhantomData<fn() -> S>,
}
pub struct UnhardenedDoor<S> {
    pub id: u64,
    _state: PhantomData<S>,
}
impl UnhardenedDoor<Locked> {
    pub fn unlock(self) -> UnhardenedDoor<Unlocked> {
        UnhardenedDoor { id: self.id, _state: PhantomData }
    }
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, mixed_code, root, errors)
            self.assertEqual(len(errors), 3)
            self.assertTrue(all("UnhardenedDoor" in e for e in errors))
            self.assertFalse(any("ExemptedDoor" in e for e in errors))
            self.assertTrue(any("must not expose `pub` fields" in e for e in errors))
            self.assertTrue(any("PhantomData<S>" in e for e in errors))
            self.assertTrue(any("`mod sealed` state trait" in e for e in errors))

            allow_file_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, f"// typestate-lint: allow-file\n{mixed_code}", root, allow_file_errors
            )
            self.assertEqual(allow_file_errors, [])

    def test_crate_file_ignores_marker_literals_and_rejects_block_comment_sealed_and_real_markers(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-02-typestate" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            code_with_literals = """
use std::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait State: sealed::Sealed {}
pub struct Locked(());
pub struct Unlocked(());
impl sealed::Sealed for Locked {}
impl sealed::Sealed for Unlocked {}
impl State for Locked {}
impl State for Unlocked {}
pub struct Door<'a, S: State> {
    label: &'a str,
    _state: PhantomData<fn() -> S>,
}
impl<'a> Door<'a, Locked> {
    pub fn check_fixtures() {
        let _s = "pub struct Unlocked(pub ());";
        let _r = r#"pub struct Locked;"#;
        let _b = b"pub struct Unlocked {}";
        let _br = br#"pub struct Locked();"#;
        let _c = c"pub struct Unlocked(pub ());";
        let _cr = cr#"pub struct Locked;"#;
        let _open = '{';
        let _close = '}';
    }
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, code_with_literals, root, errors
            )
            self.assertEqual(errors, [])

            # Block-commented `mod sealed` decoy must fail.
            block_comment_sealed = code_with_literals.replace(
                "mod sealed { pub trait Sealed {} }",
                "/* mod sealed { pub trait Sealed {} } */",
                1,
            )
            decoy_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, block_comment_sealed, root, decoy_errors
            )
            self.assertTrue(
                any("`mod sealed`" in e and "Door" in e for e in decoy_errors),
                decoy_errors,
            )

            # Real regression outside string literals must still fail.
            real_bad = code_with_literals.replace(
                "pub struct Unlocked(());", "pub struct Unlocked(pub ());", 1
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, real_bad, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("Unlocked", bad_errors[0])


class TestWorkspaceManifestHygiene(unittest.TestCase):
    def _create_compliant_workspaces(self, root: pathlib.Path) -> None:
        (root / "examples" / "sec-crate").mkdir(parents=True)
        (root / "examples" / "Cargo.toml").write_text(
            '[workspace]\n'
            'resolver = "3"\n'
            'members = ["sec-crate"]\n\n'
            '[workspace.package]\n'
            'edition = "2024"\n'
            'rust-version = "1.100.1"\n\n'
            '[workspace.dependencies]\n'
            'hmac = { version = "0.13", features = ["zeroize"] }\n'
            'sha2 = { version = "0.11", features = ["zeroize"] }\n\n'
            '[workspace.lints.rust]\n'
            'unsafe_op_in_unsafe_fn = "deny"\n\n'
            '[workspace.lints.clippy]\n'
            'undocumented_unsafe_blocks = "deny"\n',
            encoding="utf-8",
        )
        (root / "examples" / "sec-crate" / "Cargo.toml").write_text(
            '[package]\n'
            'name = "sec-crate"\n'
            'version = "0.1.0"\n'
            'edition.workspace = true\n'
            'rust-version.workspace = true\n\n'
            '[dependencies]\n'
            'hmac = { workspace = true }\n'
            'sha2 = { workspace = true }\n\n'
            '[lints]\n'
            'workspace = true\n',
            encoding="utf-8",
        )

        (root / "exercises" / "ex-01").mkdir(parents=True)
        (root / "exercises" / "Cargo.toml").write_text(
            '[workspace]\n'
            'resolver = "3"\n'
            'members = ["ex-01"]\n\n'
            '[workspace.package]\n'
            'edition = "2024"\n'
            'rust-version = "1.100.1"\n\n'
            '[workspace.lints.rust]\n'
            'unsafe_op_in_unsafe_fn = "deny"\n\n'
            '[workspace.lints.clippy]\n'
            'undocumented_unsafe_blocks = "deny"\n',
            encoding="utf-8",
        )
        (root / "exercises" / "ex-01" / "Cargo.toml").write_text(
            '[package]\n'
            'name = "ex-01"\n'
            'version = "0.1.0"\n'
            'edition.workspace = true\n'
            'rust-version.workspace = true\n\n'
            '[lints]\n'
            'workspace = true\n',
            encoding="utf-8",
        )

        l12_dir = root / "examples" / "level-12-verification"
        l12_dir.mkdir(parents=True)
        (l12_dir / "README.md").write_text(
            "```bash\ndocker run --rm -v \"$PWD:/work\" -w /work rust:1.100-bookworm bash -lc true\n```\n",
            encoding="utf-8",
        )
        (l12_dir / "verify_formal.sh").write_text(
            "#!/usr/bin/env bash\n"
            'RUST_DOCKER_IMAGE="${RUST_DOCKER_IMAGE:-rust:1.100-bookworm}"\n'
            'echo "docker run --rm -v \\"$PWD:/work\\" -w /work ${RUST_DOCKER_IMAGE} bash -lc true"\n',
            encoding="utf-8",
        )

    def test_compliant_workspaces_and_level12_docker_pin_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_compliant_workspaces(root)
            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_stale_edition_resolver_and_missing_unsafe_op_lint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_compliant_workspaces(root)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\n'
                'resolver = "2"\n'
                'members = ["sec-crate"]\n\n'
                '[workspace.package]\n'
                'edition = "2021"\n\n'
                '[workspace.dependencies]\n'
                'hmac = { version = "0.13", features = ["zeroize"] }\n'
                'sha2 = { version = "0.11", features = ["zeroize"] }\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-01" / "Cargo.toml").write_text(
                '[package]\n'
                'name = "ex-01"\n'
                'version = "0.1.0"\n'
                'edition = "2021"\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(any("examples/Cargo.toml" in e and "resolver must be '3'" in e for e in errors))
            self.assertTrue(any("examples/Cargo.toml" in e and "edition must be '2024'" in e for e in errors))
            self.assertTrue(
                any("examples/Cargo.toml" in e and "rust-version must be '1.100.1'" in e for e in errors)
            )
            self.assertTrue(any("examples/Cargo.toml" in e and "unsafe_op_in_unsafe_fn" in e for e in errors))
            self.assertTrue(
                any("examples/Cargo.toml" in e and "undocumented_unsafe_blocks" in e for e in errors)
            )
            self.assertTrue(any("exercises/ex-01/Cargo.toml" in e and "edition must inherit" in e for e in errors))
            self.assertTrue(
                any("exercises/ex-01/Cargo.toml" in e and "rust-version must inherit" in e for e in errors)
            )
            self.assertTrue(
                any("exercises/ex-01/Cargo.toml" in e and "[lints] workspace = true" in e for e in errors)
            )

    def test_rejects_missing_zeroize_feature_on_hmac_and_sha2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_compliant_workspaces(root)
            # Direct declarations without zeroize
            (root / "examples" / "sec-crate" / "Cargo.toml").write_text(
                '[package]\n'
                'name = "sec-crate"\n'
                'version = "0.1.0"\n'
                'edition.workspace = true\n\n'
                '[dependencies]\n'
                'hmac = "0.13"\n'
                'sha2 = { version = "0.11" }\n\n'
                '[lints]\n'
                'workspace = true\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(any("'hmac'" in e and "zeroize" in e for e in errors))
            self.assertTrue(any("'sha2'" in e and "zeroize" in e for e in errors))

            # Workspace-inherited declarations where workspace omits zeroize
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\n'
                'resolver = "3"\n'
                'members = ["sec-crate"]\n\n'
                '[workspace.package]\n'
                'edition = "2024"\n\n'
                '[workspace.dependencies]\n'
                'hmac = "0.13"\n'
                'sha2 = "0.11"\n\n'
                '[workspace.lints.rust]\n'
                'unsafe_op_in_unsafe_fn = "deny"\n\n'
                '[workspace.lints.clippy]\n'
                'undocumented_unsafe_blocks = "deny"\n',
                encoding="utf-8",
            )
            (root / "examples" / "sec-crate" / "Cargo.toml").write_text(
                '[package]\n'
                'name = "sec-crate"\n'
                'version = "0.1.0"\n'
                'edition.workspace = true\n\n'
                '[dependencies]\n'
                'hmac = { workspace = true }\n'
                'sha2 = { workspace = true }\n\n'
                '[lints]\n'
                'workspace = true\n',
                encoding="utf-8",
            )
            ws_errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, ws_errors)
            self.assertTrue(any("'hmac'" in e and "zeroize" in e for e in ws_errors))
            self.assertTrue(any("'sha2'" in e and "zeroize" in e for e in ws_errors))

    def test_rejects_stale_mismatched_or_non_overridable_level12_docker_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_compliant_workspaces(root)
            l12_dir = root / "examples" / "level-12-verification"
            (l12_dir / "README.md").write_text(
                "docker run --rm rust:1.85-bookworm bash\n",
                encoding="utf-8",
            )
            (l12_dir / "verify_formal.sh").write_text(
                "#!/usr/bin/env bash\n"
                "docker run --rm rust:1.90-bookworm bash\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(any("stale Docker image pin 'rust:1.85-bookworm'" in e for e in errors))
            self.assertTrue(any("RUST_DOCKER_IMAGE override" in e for e in errors))
            self.assertTrue(any("Docker image pin mismatch" in e for e in errors))


class TestLenProseBulletTakeawayAndPostTableGuardrails(unittest.TestCase):
    def _minimal_lesson(self, body: str, closing: str = "- خلاصة قصيرة.\n") -> str:
        return (
            "# عنوان الدرس\n\n"
            "> **خريطة الدرس:** خريطة مختصرة.\n\n"
            f"{body}\n\n"
            "## مثال عملي\n\n"
            "```rust\n"
            "// [خارجي: مثال]\n"
            "fn demo() {}\n"
            "```\n\n"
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


class TestMarkdownEditionAndMiriDefaults(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, info: str, body: str) -> verify_course.CodeBlock:
        return verify_course.CodeBlock(
            file_path=root / "level-01-foundations" / "01-demo.md",
            line_no=10,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_resolve_block_edition_enforces_2024_only(self) -> None:
        root = pathlib.Path("/tmp")
        self.assertEqual(
            verify_course.resolve_block_edition(self._make_block(root, "rust", "")),
            verify_course.REQUIRED_WORKSPACE_EDITION,
        )
        for disallowed_info in (
            "rust,edition2024",
            "rust,edition2021",
            "rust,edition2018",
            "rust,edition2015",
            "rust,edition2021,edition2024",
        ):
            with self.assertRaises(ValueError):
                verify_course.resolve_block_edition(self._make_block(root, disallowed_info, ""))

    def test_verify_rust_block_enforces_2024_only_and_unsafe_op_lint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            work = root / "work"
            work.mkdir()

            # Untagged block compiles with Rust 2024 (let chains stabilized in 2024).
            stats = verify_course.Stats()
            errors: list[str] = []
            block_2024_default = self._make_block(
                root,
                "rust",
                "fn main() {\n    if let Some(x) = Some(42) && x == 42 {\n        assert_eq!(x, 42);\n    }\n}\n",
            )
            verify_course.verify_rust_block(block_2024_default, root, work, stats, errors, False)
            self.assertEqual(errors, [])
            self.assertEqual(stats.positive_ok, 1)

            # Redundant edition2024 fence tag is rejected (Rust 2024 is the sole course edition).
            stats_explicit_2024 = verify_course.Stats()
            errors_explicit_2024: list[str] = []
            block_explicit_2024 = self._make_block(
                root,
                "rust,edition2024",
                "fn main() {\n    if let Some(x) = Some(7) && x == 7 {\n        assert_eq!(x, 7);\n    }\n}\n",
            )
            verify_course.verify_rust_block(
                block_explicit_2024, root, work, stats_explicit_2024, errors_explicit_2024, False
            )
            self.assertEqual(len(errors_explicit_2024), 1)
            self.assertIn("redundant Rust edition", errors_explicit_2024[0])
            self.assertEqual(stats_explicit_2024.positive_ok, 0)

            # Legacy edition2021 fence tag is rejected outright (Rust 2024 only).
            stats_2021 = verify_course.Stats()
            errors_2021: list[str] = []
            block_2021 = self._make_block(
                root,
                "rust,edition2021",
                "fn main() {\n    let gen = 7;\n    assert_eq!(gen, 7);\n}\n",
            )
            verify_course.verify_rust_block(block_2021, root, work, stats_2021, errors_2021, False)
            self.assertEqual(len(errors_2021), 1)
            self.assertIn("disallowed legacy Rust edition", errors_2021[0])
            self.assertEqual(stats_2021.positive_ok, 0)

            # Untagged `gen` identifier fails compilation under Rust 2024 (`gen` is reserved).
            stats_gen = verify_course.Stats()
            errors_gen: list[str] = []
            block_gen = self._make_block(
                root,
                "rust",
                "fn main() {\n    let gen = 7;\n    assert_eq!(gen, 7);\n}\n",
            )
            verify_course.verify_rust_block(block_gen, root, work, stats_gen, errors_gen, False)
            self.assertEqual(len(errors_gen), 1)
            self.assertEqual(stats_gen.positive_ok, 0)

            # Untagged positive block fails on `unsafe_op_in_unsafe_fn` violation.
            stats_unsafe = verify_course.Stats()
            errors_unsafe: list[str] = []
            block_unsafe_op = self._make_block(
                root,
                "rust",
                (
                    "unsafe fn read_ptr(p: *const i32) -> i32 {\n"
                    "    *p\n"
                    "}\n"
                    "fn main() {\n"
                    "    let x = 5;\n"
                    "    assert_eq!(unsafe { read_ptr(&x) }, 5);\n"
                    "}\n"
                ),
            )
            verify_course.verify_rust_block(
                block_unsafe_op, root, work, stats_unsafe, errors_unsafe, False
            )
            self.assertEqual(len(errors_unsafe), 1)
            self.assertIn("unsafe", errors_unsafe[0].lower())

            # `compile_fail` blocks must still omit `-D warnings` so warning-only code does not pass as a near-miss.
            stats_cf = verify_course.Stats()
            errors_cf: list[str] = []
            block_cf_warning_only = self._make_block(
                root,
                "rust,compile_fail",
                "// ❌\nfn main() {\n    let unused = 1;\n}\n",
            )
            verify_course.verify_rust_block(
                block_cf_warning_only, root, work, stats_cf, errors_cf, False
            )
            self.assertEqual(len(errors_cf), 1)
            self.assertIn("unexpectedly compiled cleanly", errors_cf[0])

    def test_setup_miri_crate_and_verify_miri_block_manifest_edition_and_lints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            miri_dir = verify_course.setup_miri_crate(root)
            manifest = (miri_dir / "Cargo.toml").read_text(encoding="utf-8")
            self.assertIn('edition = "2024"', manifest)
            self.assertIn("[lints.rust]", manifest)
            self.assertIn('unsafe_op_in_unsafe_fn = "deny"', manifest)

            fake_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
            with mock.patch("verify_course.subprocess.run", return_value=fake_ok):
                stats = verify_course.Stats()
                errors: list[str] = []
                untagged_unsafe = self._make_block(
                    root,
                    "rust",
                    "fn main() {\n    let x = 1;\n    let p: *const i32 = &x;\n    assert_eq!(unsafe { *p }, 1);\n}\n",
                )
                verify_course.verify_miri_block(untagged_unsafe, root, miri_dir, stats, errors, False)
                self.assertEqual(errors, [])
                self.assertEqual(stats.miri_ok, 1)
                manifest_default = (miri_dir / "Cargo.toml").read_text(encoding="utf-8")
                self.assertIn('edition = "2024"', manifest_default)
                self.assertIn("[lints.rust]", manifest_default)
                self.assertIn('unsafe_op_in_unsafe_fn = "deny"', manifest_default)

                legacy_unsafe = self._make_block(
                    root,
                    "rust,edition2021",
                    "fn main() {\n    let gen = 1;\n    let p: *const i32 = &gen;\n    assert_eq!(unsafe { *p }, 1);\n}\n",
                )
                verify_course.verify_miri_block(legacy_unsafe, root, miri_dir, stats, errors, False)
                self.assertEqual(len(errors), 1)
                self.assertIn("disallowed legacy Rust edition", errors[0])
                self.assertEqual(stats.miri_ok, 1)
                manifest_after = (miri_dir / "Cargo.toml").read_text(encoding="utf-8")
                self.assertIn('edition = "2024"', manifest_after)


class TestRootPathsBacklinksCountsAndFeaturesParity(unittest.TestCase):
    def test_root_manifest_paths_accepts_repo_root_and_md_links_rejects_parent_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            level_dir = root / "level-12-formal"
            level_dir.mkdir(parents=True)
            ok_readme = level_dir / "README.md"
            ok_text = (
                "# Level 12\n\n"
                "> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع.\n\n"
                "راجع [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh).\n\n"
                "```bash\n"
                "cargo test --manifest-path examples/Cargo.toml -p level-12-verification\n"
                "cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants\n"
                "./examples/level-12-verification/verify_formal.sh --strict\n"
                "```\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_root_manifest_paths(ok_readme, ok_text, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_text = (
                "# Level 12\n\n"
                "> تُنفَّذ الأوامر التالية من داخل مجلد هذا المستوى (`cd level-12-formal`).\n\n"
                "شغّل `cargo test --manifest-path ../exercises/Cargo.toml -p ex-12-invariants`.\n\n"
                "```bash\n"
                "cargo test --manifest-path ../examples/Cargo.toml -p level-12-verification\n"
                "../examples/level-12-verification/verify_formal.sh --strict\n"
                "```\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_root_manifest_paths(ok_readme, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 4)
            self.assertTrue(any("cd level-NN-..." in e for e in bad_errors))
            self.assertTrue(any("--manifest-path ../" in e for e in bad_errors))
            self.assertTrue(any("../examples/*.sh" in e for e in bad_errors))

            bad_lesson = level_dir / "01-demo.md"
            lesson_errors: list[str] = []
            verify_course.verify_root_manifest_paths(
                bad_lesson,
                "```bash\ncargo test --manifest-path ../exercises/Cargo.toml -p ex-12-invariants\n```\n",
                root,
                lesson_errors,
            )
            self.assertEqual(len(lesson_errors), 1)
            self.assertIn("--manifest-path ../", lesson_errors[0])

    def test_lesson_readme_backlink_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            level_dir = root / "level-01-foundations"
            level_dir.mkdir(parents=True)
            (level_dir / "README.md").write_text("# Level 1\n", encoding="utf-8")
            lesson = level_dir / "01-demo.md"

            ok_errors: list[str] = []
            verify_course.verify_lesson_readme_backlink(
                lesson,
                "**المصادر:** [Book](https://doc.rust-lang.org/book/) | **الدليل:** [دليل المستوى](./README.md)\n",
                root,
                ok_errors,
            )
            self.assertEqual(ok_errors, [])

            ok_plain_errors: list[str] = []
            verify_course.verify_lesson_readme_backlink(
                lesson,
                "راجع [دليل المستوى](README.md#المنهج).\n",
                root,
                ok_plain_errors,
            )
            self.assertEqual(ok_plain_errors, [])

            bad_errors: list[str] = []
            verify_course.verify_lesson_readme_backlink(
                lesson,
                "**المصادر:** [Book](https://doc.rust-lang.org/book/) | **التالي:** [الرئيسية](../README.md)\n",
                root,
                bad_errors,
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("missing a relative back-link to './README.md'", bad_errors[0])

    def test_exercise_test_counts_matches_and_catches_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-03-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "tests").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-03-demo"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                "#[test]\nfn t1() {}\n#[test]\nfn t2() {}\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "boundary.rs").write_text(
                "#[test]\nfn t3() {}\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n| **`ex-03-demo`** | تمارين (3 تمارين) |\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-03-demo"
            lvl_dir.mkdir(parents=True)
            (lvl_dir / "README.md").write_text(
                "# Level 3\n\n### مختبر البداية العملي (`exercises` — 3 تمارين فاشلة عمدًا)\n",
                encoding="utf-8",
            )

            ok_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Drift in both READMEs
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n| **`ex-03-demo`** | تمارين (5 تمارين) |\n",
                encoding="utf-8",
            )
            (lvl_dir / "README.md").write_text(
                "# Level 3\n\n### مختبر البداية العملي (`exercises`)\n",
                encoding="utf-8",
            )
            drift_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, drift_errors)
            self.assertEqual(len(drift_errors), 2)
            self.assertTrue(any("exercises/README.md" in e and "(5)" in e and "(3)" in e for e in drift_errors))
            self.assertTrue(any("level-03-demo/README.md" in e and "missing declared test count" in e for e in drift_errors))

    def test_count_crate_test_functions_ignores_comments_and_raw_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crate_dir = pathlib.Path(tmp) / "ex-03-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "src" / "lib.rs").write_text(
                'const FIXTURE: &str = r#"\n'
                "#[test]\n"
                "fn inside_raw_string() {}\n"
                '"#;\n'
                "// #[test]\n"
                "// fn inside_line_comment() {}\n"
                "/*\n"
                "#[test]\n"
                "fn inside_block_comment() {}\n"
                "*/\n"
                "#[test]\n"
                "fn real_test() {}\n",
                encoding="utf-8",
            )
            self.assertEqual(verify_course._count_crate_test_functions(crate_dir), 1)

    def test_all_features_flag_usage_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "examples"
            (ex_dir / "with-feat").mkdir(parents=True)
            (ex_dir / "no-feat").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["with-feat", "no-feat"]\n',
                encoding="utf-8",
            )
            (ex_dir / "with-feat" / "Cargo.toml").write_text(
                '[package]\nname = "with-feat"\nversion = "0.1.0"\n\n[features]\ndefault = []\nextra = []\n',
                encoding="utf-8",
            )
            (ex_dir / "no-feat" / "Cargo.toml").write_text(
                '[package]\nname = "no-feat"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            fmap = verify_course.collect_crate_features_map(root)
            self.assertTrue(fmap["with-feat"])
            self.assertFalse(fmap["no-feat"])

            doc = root / "README.md"
            ok_text = (
                "```bash\n"
                "cargo test --manifest-path examples/Cargo.toml -p with-feat --all-features\n"
                "cargo test --manifest-path examples/Cargo.toml -p with-feat -p no-feat --all-features\n"
                "cargo test --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "```\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_all_features_flag_usage(doc, ok_text, root, fmap, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_text = (
                "شغّل `cargo test -p no-feat --all-features`.\n\n"
                "```bash\n"
                "cargo clippy --manifest-path examples/Cargo.toml \\\n"
                "  -p no-feat --all-targets --all-features -- -D warnings\n"
                "```\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_all_features_flag_usage(doc, bad_text, root, fmap, bad_errors)
            self.assertEqual(len(bad_errors), 2)
            self.assertTrue(all("all-features lint" in e and "no-feat" in e for e in bad_errors))

    def test_main_wires_root_paths_backlinks_counts_and_all_features(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Minimal workspace with one example crate (no features) and one exercise crate (1 test)
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["demo"]\n\n'
                '[workspace.package]\nedition = "2024"\n\n'
                '[workspace.lints.rust]\nunsafe_op_in_unsafe_fn = "warn"\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo" / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\nedition.workspace = true\n\n[lints]\nworkspace = true\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo" / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (root / "examples" / "README.md").write_text(
                "# Examples\n\n- `demo`\n",
                encoding="utf-8",
            )

            (root / "exercises" / "ex-01-demo" / "src").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-01-demo"]\n\n'
                '[workspace.package]\nedition = "2024"\n\n'
                '[workspace.lints.rust]\nunsafe_op_in_unsafe_fn = "warn"\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-01-demo" / "Cargo.toml").write_text(
                '[package]\nname = "ex-01-demo"\nversion = "0.1.0"\nedition.workspace = true\n\n[lints]\nworkspace = true\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-01-demo" / "src" / "lib.rs").write_text(
                "#[test]\nfn t1() {}\n",
                encoding="utf-8",
            )
            (root / "exercises" / "README.md").write_text(
                "# Exercises\n\n| الحزمة | المفهوم |\n| --- | --- |\n| **`ex-01-demo`** | بدون عدد |\n",
                encoding="utf-8",
            )

            lvl_dir = root / "level-01-demo"
            lvl_dir.mkdir(parents=True)
            (lvl_dir / "README.md").write_text(
                "# Level 1\n\n"
                "## المنهج المرتّب (1 درس)\n\n"
                "- [1.1](./01-demo.md)\n\n"
                "```bash\n"
                "cargo test --manifest-path ../examples/Cargo.toml -p demo --all-features\n"
                "```\n\n"
                "### مختبر البداية العملي (`exercises`)\n",
                encoding="utf-8",
            )
            (lvl_dir / "01-demo.md").write_text(
                "# 1.1\n\n"
                "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                "## مثال عملي\n\n"
                "### خطأ قريب\n\n"
                "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                "## خطأ شائع\n\n"
                "## توقّع النتيجة\n\n"
                "## تحدي\n\n"
                "<details><summary>الحل</summary>ok</details>\n\n"
                "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                "# Course (1 درسًا)\n\n- [1.1](level-01-demo/01-demo.md)\n",
                encoding="utf-8",
            )

            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(["--root", str(root)])
            self.assertEqual(rc, 1)
            err_text = stderr_buf.getvalue()
            self.assertIn("root-path lint", err_text)
            self.assertIn("nav-parity lint", err_text)
            self.assertIn("exercise-count lint", err_text)
            self.assertIn("all-features lint", err_text)


class TestWorkspaceCargoCommandValidation(unittest.TestCase):
    def _create_workspaces(self, root: pathlib.Path) -> verify_course.WorkspaceCargoCatalog:
        ex_crate = root / "examples" / "demo-app"
        (ex_crate / "src").mkdir(parents=True)
        (ex_crate / "examples").mkdir(parents=True)
        (root / "examples" / "Cargo.toml").write_text(
            '[workspace]\nresolver = "3"\nmembers = ["demo-app"]\n',
            encoding="utf-8",
        )
        (ex_crate / "Cargo.toml").write_text(
            '[package]\nname = "demo-app"\nversion = "0.1.0"\n\n'
            '[features]\ndefault = []\nserde = []\n',
            encoding="utf-8",
        )
        (ex_crate / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
        (ex_crate / "examples" / "sim.rs").write_text("fn main() {}\n", encoding="utf-8")

        lab_crate = root / "exercises" / "ex-01-lab"
        (lab_crate / "src").mkdir(parents=True)
        (root / "exercises" / "Cargo.toml").write_text(
            '[workspace]\nresolver = "3"\nmembers = ["ex-01-lab"]\n',
            encoding="utf-8",
        )
        (lab_crate / "Cargo.toml").write_text(
            '[package]\nname = "ex-01-lab"\nversion = "0.1.0"\n\n'
            '[features]\ndefault = []\naudit-tags = []\n',
            encoding="utf-8",
        )
        (lab_crate / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
        return verify_course.collect_workspace_cargo_metadata(root)

    def test_valid_workspace_cargo_commands_and_scoped_cd_blocks_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                "cargo run --manifest-path examples/Cargo.toml -p demo-app --bin demo-app\n"
                "cargo run --manifest-path examples/Cargo.toml -p demo-app --example sim --features serde\n"
                "cargo test --manifest-path exercises/Cargo.toml -p ex-01-lab --features audit-tags\n"
                "# Generic illustrative snippets outside workspace must be ignored:\n"
                "cargo flamegraph --profile profiling --bin my-service\n"
                "RUSTFLAGS=\"-C force-frame-pointers=yes\" cargo build --profile profiling\n"
                "docker run --rm rust:1.100-bookworm bash -lc \"cargo test --manifest-path examples/Cargo.toml -p demo-app\"\n"
                "```\n\n"
                "```bash\n"
                "cd exercises\n"
                "cargo test -p ex-01-lab --features audit-tags\n"
                "```\n\n"
                "Inline: `cargo test --manifest-path exercises/Cargo.toml -p ex-01-lab` "
                "and `cargo test --manifest-path exercises/Cargo.toml -p <crate>`.\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(errors, [])

    def test_rejects_missing_manifest_path_outside_cd_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                "cargo asm --lib -p demo-app sum_squares\n"
                "```\n\n"
                "Inline: `cargo +nightly miri test -p ex-01-lab`.\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("demo-app" in e and "--manifest-path examples/Cargo.toml" in e for e in errors))
            self.assertTrue(any("ex-01-lab" in e and "--manifest-path exercises/Cargo.toml" in e for e in errors))

    def test_rejects_mismatched_manifest_and_unknown_package_target_feature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                "cargo test --manifest-path examples/Cargo.toml -p ex-01-lab\n"
                "cargo test --manifest-path examples/Cargo.toml -p nonexistent-crate\n"
                "cargo run --manifest-path examples/Cargo.toml -p demo-app --example missing_ex\n"
                "cargo run --manifest-path examples/Cargo.toml -p demo-app --bin missing_bin\n"
                "cargo test --manifest-path examples/Cargo.toml -p demo-app --features missing_feat\n"
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(len(errors), 5)
            self.assertTrue(any("belongs to 'exercises/Cargo.toml'" in e for e in errors))
            self.assertTrue(any("unknown workspace package 'nonexistent-crate'" in e for e in errors))
            self.assertTrue(any("unknown '--example missing_ex'" in e for e in errors))
            self.assertTrue(any("unknown '--bin missing_bin'" in e for e in errors))
            self.assertTrue(any("unknown '--features missing_feat'" in e for e in errors))

    def test_subshell_cd_does_not_leak_and_preserves_outer_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                "(cd examples && cargo test -p demo-app)\n"
                "cargo test -p demo-app\n"
                "```\n\n"
                "```bash\n"
                "cd exercises && (cd examples && cargo test -p demo-app) && cargo test -p ex-01-lab\n"
                "```\n\n"
                "```bash\n"
                "((cd examples && cargo test -p demo-app) && cargo test -p demo-app)\n"
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(all("demo-app" in e and "--manifest-path examples/Cargo.toml" in e for e in errors))

    def test_quoted_and_escaped_separators_substitutions_and_unmatched_parens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                'RUSTFLAGS="a;b" cargo test --manifest-path exercises/Cargo.toml -p nonexistent-pkg\n'
                "RUSTFLAGS='a && b | c' cargo test --manifest-path exercises/Cargo.toml -p missing-single\n"
                "FOO=a\\;b cargo test --manifest-path exercises/Cargo.toml -p missing-escaped\n"
                "echo $(pwd) && cargo test --manifest-path exercises/Cargo.toml -p missing-after-subst\n"
                "cargo test --manifest-path examples/Cargo.toml -p demo-app )\n"
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(any("nonexistent-pkg" in e for e in errors))
            self.assertTrue(any("missing-single" in e for e in errors))
            self.assertTrue(any("missing-escaped" in e for e in errors))
            self.assertTrue(any("missing-after-subst" in e for e in errors))


class TestDrillAndCompileFailDoctestVerification(unittest.TestCase):
    def test_drill_matching_error_code_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drill = root / "exercises" / "ex-demo" / "drills" / "01_move_in_fnmut.rs"
            drill.parent.mkdir(parents=True)
            drill.write_text(
                "//! تدريب: نقل قيمة مملوكة داخل `FnMut` (`E0507`).\n\n"
                "fn run<F: FnMut()>(mut f: F) { f(); }\n"
                "fn main() {\n"
                "    let s = String::from(\"ok\");\n"
                "    run(|| { let _moved = s; });\n"
                "}\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_exercise_drills(root, pathlib.Path(work), stats, errors)
            self.assertEqual(errors, [])
            self.assertEqual(stats.drills_ok, 1)

    def test_drill_mismatched_error_code_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drill = root / "exercises" / "ex-demo" / "drills" / "02_wrong_code.rs"
            drill.parent.mkdir(parents=True)
            drill.write_text(
                "//! تدريب: ادعاء خاطئ بالرمز (`E0525`).\n\n"
                "fn run<F: FnMut()>(mut f: F) { f(); }\n"
                "fn main() {\n"
                "    let s = String::from(\"ok\");\n"
                "    run(|| { let _moved = s; });\n"
                "}\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_exercise_drills(root, pathlib.Path(work), stats, errors)
            self.assertEqual(stats.drills_ok, 0)
            self.assertEqual(len(errors), 1)
            self.assertIn("exercises/ex-demo/drills/02_wrong_code.rs:1", errors[0])
            self.assertIn("E0525", errors[0])
            self.assertIn("E0507", errors[0])

    def test_drill_uncoded_diagnostic_passes_without_code_and_fails_with_fake_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drill_ok = root / "exercises" / "ex-demo" / "drills" / "03_uncoded_ok.rs"
            drill_bad = root / "exercises" / "ex-demo" / "drills" / "04_uncoded_fake.rs"
            drill_ok.parent.mkdir(parents=True)
            body = (
                "use std::marker::PhantomData;\n"
                "struct Inv<T>(PhantomData<*mut T>);\n"
                "fn shrink<'a>(x: Inv<&'static str>) -> Inv<&'a str> { x }\n"
                "fn main() { let _ = shrink(Inv(PhantomData)); }\n"
            )
            drill_ok.write_text(
                "//! تدريب: خطأ غير مرقّم (`lifetime may not live long enough`).\n\n" + body,
                encoding="utf-8",
            )
            drill_bad.write_text(
                "//! تدريب: ادعاء كاذب برمز (`E0597`).\n\n" + body,
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_exercise_drills(root, pathlib.Path(work), stats, errors)
            self.assertEqual(stats.drills_ok, 1)
            self.assertEqual(len(errors), 1)
            self.assertIn("04_uncoded_fake.rs:1", errors[0])
            self.assertIn("E0597", errors[0])
            self.assertIn("uncoded diagnostic", errors[0])

    def test_drill_unexpectedly_compiling_cleanly_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drill = root / "exercises" / "ex-demo" / "drills" / "05_clean.rs"
            drill.parent.mkdir(parents=True)
            drill.write_text("//! تدريب سليم بالخطأ.\nfn main() {}\n", encoding="utf-8")
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_exercise_drills(root, pathlib.Path(work), stats, errors)
            self.assertEqual(stats.drills_ok, 0)
            self.assertEqual(len(errors), 1)
            self.assertIn("unexpectedly compiled cleanly", errors[0])

    def test_drill_unpinned_coded_e0271_and_e0133_fails_until_pinned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drills_dir = root / "exercises" / "ex-demo" / "drills"
            drills_dir.mkdir(parents=True)

            e0133_drill = drills_dir / "06_unpinned_e0133.rs"
            e0133_drill.write_text(
                "//! تدريب بدون تثبيت الرمز.\n\n"
                "unsafe fn read_raw(p: *const u32) -> u32 {\n"
                "    core::ptr::read_volatile(p)\n"
                "}\n"
                "fn main() {\n"
                "    let x = 1u32;\n"
                "    let _ = unsafe { read_raw(&raw const x) };\n"
                "}\n",
                encoding="utf-8",
            )
            e0271_drill = drills_dir / "07_unpinned_e0271.rs"
            e0271_drill.write_text(
                "//! تدريب آخر بدون تثبيت الرمز.\n\n"
                "fn parse_u16(s: &str) -> Result<u16, &'static str> {\n"
                "    let v: u16 = s.parse()?;\n"
                "    Ok(v)\n"
                "}\n"
                "fn main() { let _ = parse_u16(\"42\"); }\n",
                encoding="utf-8",
            )

            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_exercise_drills(root, pathlib.Path(work), stats, errors)
            self.assertEqual(stats.drills_ok, 0)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("06_unpinned_e0133.rs:1" in e and "E0133" in e for e in errors))
            self.assertTrue(any("07_unpinned_e0271.rs:1" in e and "E0271" in e for e in errors))

    def test_compile_fail_doctests_distinguish_tuple_e0423_and_braced_e0451(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "mini-fsm"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "mini-fsm"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n',
                encoding="utf-8",
            )
            lib_rs = crate_dir / "src" / "lib.rs"
            lib_rs.write_text(
                "/// Tuple struct marker with private field.\n"
                "///\n"
                "/// ```compile_fail,E0423\n"
                "/// use mini_fsm::Committed;\n"
                "/// let _ = Committed(());\n"
                "/// ```\n"
                "pub struct Committed(());\n\n"
                "/// Braced struct with private field.\n"
                "///\n"
                "/// ```compile_fail,E0451\n"
                "/// use mini_fsm::Session;\n"
                "/// let _ = Session { secret: 1 };\n"
                "/// ```\n"
                "pub struct Session {\n"
                "    secret: u8,\n"
                "}\n\n"
                "impl Session {\n"
                "    pub fn new() -> Self { Self { secret: 0 } }\n"
                "    pub fn secret(&self) -> u8 { self.secret }\n"
                "}\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(root, pathlib.Path(work), stats, errors)
            self.assertEqual(errors, [])
            self.assertEqual(stats.compile_fail_doctests_ok, 2)

            # Now introduce a mismatched E0451 tag on the tuple struct and confirm failure.
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8").replace("compile_fail,E0423", "compile_fail,E0451", 1),
                encoding="utf-8",
            )
            stats_bad = verify_course.Stats()
            errors_bad: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(
                    root, pathlib.Path(work), stats_bad, errors_bad
                )
            self.assertEqual(stats_bad.compile_fail_doctests_ok, 1)
            self.assertEqual(len(errors_bad), 1)
            self.assertIn("examples/mini-fsm/src/lib.rs:3", errors_bad[0])
            self.assertIn("E0451", errors_bad[0])
            self.assertIn("E0423", errors_bad[0])

    def test_bare_compile_fail_doctest_fails_without_uncoded_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "bare-doctest"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "bare-doctest"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n',
                encoding="utf-8",
            )
            lib_rs = crate_dir / "src" / "lib.rs"
            lib_rs.write_text(
                "//! ```compile_fail\n"
                "//! let x: u32 = \"not a number\";\n"
                "//! ```\n"
                "pub struct Token;\n",
                encoding="utf-8",
            )
            extracted = verify_course.extract_compile_fail_doctests(
                lib_rs, lib_rs.read_text(encoding="utf-8")
            )
            self.assertEqual(len(extracted), 1)
            self.assertEqual(extracted[0].expected_codes, ())
            self.assertFalse(extracted[0].allow_uncoded)

            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(root, pathlib.Path(work), stats, errors)
            self.assertEqual(stats.compile_fail_doctests_ok, 0)
            self.assertEqual(len(errors), 1)
            self.assertIn("examples/bare-doctest/src/lib.rs:1", errors[0])
            self.assertIn("bare `compile_fail` doctest", errors[0])
            self.assertIn("verify: uncoded-compile-fail", errors[0])

    def test_uncoded_compile_fail_marker_allows_bare_fence_only_when_adjacent_and_matching_prefix(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "uncoded-doctest"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "uncoded-doctest"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n',
                encoding="utf-8",
            )
            lib_rs = crate_dir / "src" / "lib.rs"
            lib_rs.write_text(
                "//! verify: uncoded-compile-fail\n"
                "//! ```compile_fail\n"
                "//! use std::marker::PhantomData;\n"
                "//! struct Inv<T>(PhantomData<*mut T>);\n"
                "//! fn shrink<'a>(x: Inv<&'static str>) -> Inv<&'a str> { x }\n"
                "//! ```\n\n"
                "/// verify: uncoded-compile-fail\n"
                "/// ```compile_fail\n"
                "/// compile_error!(\"custom uncoded diagnostic\");\n"
                "/// ```\n"
                "pub struct Item;\n",
                encoding="utf-8",
            )
            extracted = verify_course.extract_compile_fail_doctests(
                lib_rs, lib_rs.read_text(encoding="utf-8")
            )
            self.assertEqual(len(extracted), 2)
            self.assertTrue(all(dt.expected_codes == () and dt.allow_uncoded for dt in extracted))

            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(root, pathlib.Path(work), stats, errors)
            self.assertEqual(errors, [])

            # Non-adjacent marker (intervening prose line) and mismatched prefix must both fail.
            lib_rs.write_text(
                "//! verify: uncoded-compile-fail\n"
                "//! intervening prose breaks adjacency\n"
                "//! ```compile_fail\n"
                "//! compile_error!(\"boom\");\n"
                "//! ```\n\n"
                "//! verify: uncoded-compile-fail\n"
                "/// ```compile_fail\n"
                "/// compile_error!(\"boom\");\n"
                "/// ```\n"
                "pub struct Item;\n",
                encoding="utf-8",
            )
            stats_bad = verify_course.Stats()
            errors_bad: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(
                    root, pathlib.Path(work), stats_bad, errors_bad
                )
            self.assertEqual(len(errors_bad), 2)
            self.assertTrue(any("lib.rs:3" in e for e in errors_bad))
            self.assertTrue(any("lib.rs:8" in e for e in errors_bad))

    def test_compile_fail_doctest_with_all_features_and_optional_path_dependency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ws_dir = root / "examples"
            dep_dir = ws_dir / "opt-dep"
            main_dir = ws_dir / "feat-store"
            (dep_dir / "src").mkdir(parents=True)
            (main_dir / "src").mkdir(parents=True)

            (ws_dir / "Cargo.toml").write_text(
                '[workspace]\n'
                'members = ["opt-dep", "feat-store"]\n'
                'resolver = "2"\n',
                encoding="utf-8",
            )
            (dep_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "opt-dep"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n',
                encoding="utf-8",
            )
            (dep_dir / "src" / "lib.rs").write_text(
                "pub struct SecretKey(pub [u8; 4]);\n"
                "pub trait Scrub { fn scrub(&mut self); }\n",
                encoding="utf-8",
            )
            (main_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "feat-store"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n\n'
                '[features]\n'
                'default = []\n'
                'keyed = ["dep:opt-dep"]\n\n'
                '[dependencies]\n'
                'opt-dep = { path = "../opt-dep", optional = true }\n',
                encoding="utf-8",
            )
            (main_dir / "src" / "lib.rs").write_text(
                '#[cfg(feature = "keyed")]\n'
                "pub mod keyed;\n",
                encoding="utf-8",
            )
            (main_dir / "src" / "keyed.rs").write_text(
                "/// Sealed wrapper that does not implement `Scrub`.\n"
                "///\n"
                "/// ```compile_fail,E0599\n"
                "/// use feat_store::keyed::Vault;\n"
                "/// use opt_dep::{Scrub, SecretKey};\n"
                "/// let mut v = Vault::new(SecretKey([1, 2, 3, 4]));\n"
                "/// v.scrub();\n"
                "/// ```\n"
                "pub struct Vault(opt_dep::SecretKey);\n\n"
                "impl Vault {\n"
                "    pub fn new(key: opt_dep::SecretKey) -> Self { Self(key) }\n"
                "    pub fn inner(&self) -> &opt_dep::SecretKey { &self.0 }\n"
                "}\n",
                encoding="utf-8",
            )

            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(root, pathlib.Path(work), stats, errors)
            self.assertEqual(errors, [])
            self.assertEqual(stats.compile_fail_doctests_ok, 1)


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


class TestStarterFailAndNearMissExpectError(unittest.TestCase):
    def test_parse_cargo_test_output_summaries_and_passing_names(self) -> None:
        stdout = (
            "\nrunning 3 tests\n"
            "test tests::alpha ... FAILED\n"
            "test tests::beta ... ok\n"
            "test tests::gamma ... FAILED\n\n"
            "test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\n"
            "running 1 test\n"
            "test integ_case ... FAILED\n\n"
            "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        )
        summary = verify_course.parse_cargo_test_output(stdout, "")
        self.assertEqual(summary.summaries_found, 2)
        self.assertEqual(summary.passed, 1)
        self.assertEqual(summary.failed, 3)
        self.assertEqual(summary.ignored, 0)
        self.assertEqual(summary.passing_tests, ("tests::beta",))
        self.assertFalse(summary.compile_error)

        compile_err = verify_course.parse_cargo_test_output(
            "",
            "error[E0425]: cannot find value `missing` in this scope\n"
            "error: could not compile `ex-demo` (lib test) due to 1 previous error\n",
        )
        self.assertTrue(compile_err.compile_error)
        self.assertEqual(compile_err.summaries_found, 0)

        # `#[should_panic]` passing lines include ` - should panic` before `... ok`
        panic_stdout = (
            "\nrunning 3 tests\n"
            "test tests::panics_ok - should panic ... ok\n"
            "test tests::panics_fail - should panic ... FAILED\n"
            "test tests::normal_ok ... ok\n\n"
            "test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        )
        panic_summary = verify_course.parse_cargo_test_output(panic_stdout, "")
        self.assertEqual(panic_summary.passed, 2)
        self.assertEqual(panic_summary.failed, 1)
        self.assertEqual(panic_summary.passing_tests, ("tests::panics_ok", "tests::normal_ok"))

    def test_verify_starter_tests_fail_detects_passing_zero_tests_and_clean_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-01-mini"
            (crate_dir / "src").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-01-mini"]\n\n'
                '[workspace.package]\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-01-mini"\nversion = "0.1.0"\nedition.workspace = true\n',
                encoding="utf-8",
            )
            lib_rs = crate_dir / "src" / "lib.rs"

            # 1. Clean unsolved starter (all tests fail) -> passes starter-fail check
            lib_rs.write_text(
                "#[cfg(test)]\nmod tests {\n"
                "    #[test]\n    fn unsolved_one() { todo!(\"implement me\") }\n"
                "    #[test]\n    fn unsolved_two() { todo!(\"implement me\") }\n"
                "}\n",
                encoding="utf-8",
            )
            stats_ok = verify_course.Stats()
            errors_ok: list[str] = []
            verify_course.verify_starter_tests_fail(root, stats_ok, errors_ok)
            self.assertEqual(errors_ok, [])
            self.assertEqual(stats_ok.starter_tests_failed, 2)

            # 2. Accidentally passing test -> fails starter-fail check and names the passing test
            lib_rs.write_text(
                "#[cfg(test)]\nmod tests {\n"
                "    #[test]\n    fn unsolved_one() { todo!(\"implement me\") }\n"
                "    #[test]\n    fn accidentally_passing() { assert_eq!(1 + 1, 2); }\n"
                "}\n",
                encoding="utf-8",
            )
            stats_pass = verify_course.Stats()
            errors_pass: list[str] = []
            verify_course.verify_starter_tests_fail(root, stats_pass, errors_pass)
            self.assertEqual(len(errors_pass), 1)
            self.assertIn("starter-fail lint", errors_pass[0])
            self.assertIn("1 passed", errors_pass[0])
            self.assertIn("tests::accidentally_passing", errors_pass[0])

            # 2b. Accidentally passing `#[should_panic]` test -> names the passing test
            lib_rs.write_text(
                "#[cfg(test)]\nmod tests {\n"
                "    #[test]\n    fn unsolved_one() { todo!(\"implement me\") }\n"
                "    #[test]\n    #[should_panic]\n    fn accidentally_passing_panic() { todo!(\"boom\") }\n"
                "}\n",
                encoding="utf-8",
            )
            stats_panic = verify_course.Stats()
            errors_panic: list[str] = []
            verify_course.verify_starter_tests_fail(root, stats_panic, errors_panic)
            self.assertEqual(len(errors_panic), 1)
            self.assertIn("starter-fail lint", errors_panic[0])
            self.assertIn("1 passed", errors_panic[0])
            self.assertIn("tests::accidentally_passing_panic", errors_panic[0])

            # 3. Zero tests discovered -> fails starter-fail check
            lib_rs.write_text("pub fn noop() {}\n", encoding="utf-8")
            stats_zero = verify_course.Stats()
            errors_zero: list[str] = []
            verify_course.verify_starter_tests_fail(root, stats_zero, errors_zero)
            self.assertEqual(len(errors_zero), 1)
            self.assertIn("zero starter tests discovered", errors_zero[0])

    def test_near_miss_expect_error_matches_and_rejects_mismatched_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # 1. Comment `// expect_error: E0382` matching E0382 -> passes
            ok_comment_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=10,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ expect_error: E0382\n"
                    "fn main() {\n"
                    "    let s = String::from(\"hi\");\n"
                    "    let _t = s;\n"
                    "    println!(\"{s}\");\n"
                    "}\n"
                ),
            )
            # 2. Fence attribute `rust,compile_fail,E0382` matching E0382 -> passes
            ok_fence_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=20,
                fence_len=3,
                info="rust,compile_fail,E0382",
                body=(
                    "fn main() {\n"
                    "    let s = String::from(\"hi\");\n"
                    "    let _t = s;\n"
                    "    println!(\"{s}\");\n"
                    "}\n"
                ),
            )
            # 3. `expect_error: E0382` failing with a syntax error instead of E0382 -> fails
            syntax_mismatch_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=30,
                fence_len=3,
                info="rust,compile_fail",
                body=(
                    "// expect_error: E0382\n"
                    "fn main( {\n"
                    "    let x = ;\n"
                    "}\n"
                ),
            )
            # 4. Fence `expect_error=E0507` emitting E0382 instead -> fails
            wrong_code_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=40,
                fence_len=3,
                info="rust,compile_fail,expect_error=E0507",
                body=(
                    "fn main() {\n"
                    "    let s = String::from(\"hi\");\n"
                    "    let _t = s;\n"
                    "    println!(\"{s}\");\n"
                    "}\n"
                ),
            )
            # 5. Unannotated near-miss remains backward-compatible -> passes
            unannotated_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=50,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ خطأ مقصود\n"
                    "fn main() {\n"
                    "    let x: u32 = \"not_a_number\";\n"
                    "}\n"
                ),
            )

            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                work_dir = pathlib.Path(work)
                for blk in (
                    ok_comment_block,
                    ok_fence_block,
                    syntax_mismatch_block,
                    wrong_code_block,
                    unannotated_block,
                ):
                    verify_course.verify_rust_block(blk, root, work_dir, stats, errors, False)

            self.assertEqual(stats.nearmiss_ok, 3)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any(":30:" in e and "expects E0382" in e for e in errors))
            self.assertTrue(any(":40:" in e and "expects E0507" in e and "E0382" in e for e in errors))

    def test_extract_inline_error_codes_precedence_and_string_literal_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "05-lifetimes.md"
            lesson.parent.mkdir(parents=True)

            # 1. Inline Arabic `//` comment without `expect_error:` extracts E0515
            inline_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=73,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ مرجع معلّق\n"
                    "fn dangling<'a>() -> &'a str {\n"
                    '    let s = String::from("temp");\n'
                    "    &s // خطأ ترجمة E0515: إرجاع مرجع لقيمة محلية\n"
                    "}\n"
                    "fn main() { let _ = dangling(); }\n"
                ),
            )
            self.assertEqual(
                verify_course.extract_block_expected_error_codes(inline_block),
                ["E0515"],
            )

            # 2. Explicit fence attribute takes precedence over general inline `//` comments
            fence_precedence = verify_course.CodeBlock(
                file_path=lesson,
                line_no=80,
                fence_len=3,
                info="rust,compile_fail,E0382",
                body=(
                    "// note: contrast with E0507\n"
                    "fn main() {\n"
                    '    let s = String::from("hi");\n'
                    "    let _t = s;\n"
                    '    println!("{s}");\n'
                    "}\n"
                ),
            )
            self.assertEqual(
                verify_course.extract_block_expected_error_codes(fence_precedence),
                ["E0382"],
            )

            # 3. Explicit `// expect_error:` takes precedence over general inline `//` comments
            comment_precedence = verify_course.CodeBlock(
                file_path=lesson,
                line_no=90,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ expect_error: E0382\n"
                    "// note: not E0507\n"
                    "fn main() {\n"
                    '    let s = String::from("hi");\n'
                    "    let _t = s;\n"
                    '    println!("{s}");\n'
                    "}\n"
                ),
            )
            self.assertEqual(
                verify_course.extract_block_expected_error_codes(comment_precedence),
                ["E0382"],
            )

            # 4. String literals containing `//` and `E####` are masked, while real trailing comments work
            literal_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=100,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ اختبار قناع النصوص\n"
                    "fn main() {\n"
                    '    let url = "https://example.com/E0999";\n'
                    '    let fake = "// expect_error: E0888";\n'
                    "    let _ = (url, fake);\n"
                    '    let s = String::from("hi");\n'
                    "    let _t = s;\n"
                    '    println!("{s}"); // خطأ E0382\n'
                    "}\n"
                ),
            )
            self.assertEqual(
                verify_course.extract_block_expected_error_codes(literal_block),
                ["E0382"],
            )

            # 5. End-to-end rustc --edition 2024 verification of inline E0515 and literal_block
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                work_dir = pathlib.Path(work)
                verify_course.verify_rust_block(inline_block, root, work_dir, stats, errors, False)
                verify_course.verify_rust_block(literal_block, root, work_dir, stats, errors, False)
            self.assertEqual(errors, [])
            self.assertEqual(stats.nearmiss_ok, 2)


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


class TestExerciseLoomCiAndInventoryParity(unittest.TestCase):
    def test_ci_exercise_loom_parity_requires_compile_and_clippy_steps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-04-atomics"
            (crate_dir / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-04-atomics"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[target.'cfg(loom)'.dev-dependencies]\n"
                'loom = "0.7"\n',
                encoding="utf-8",
            )

            # Missing workflow file fails closed
            missing_wf_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, missing_wf_errors)
            self.assertEqual(len(missing_wf_errors), 1)
            self.assertIn("workflow file is missing", missing_wf_errors[0])

            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(
                "steps:\n"
                "  - name: Compile exercises\n"
                "    run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --no-run\n"
                '  # - run: RUSTFLAGS="--cfg loom" cargo test --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n',
                encoding="utf-8",
            )
            missing_steps: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, missing_steps)
            self.assertEqual(len(missing_steps), 2)
            self.assertTrue(any("cargo test" in e and "ex-04-atomics" in e for e in missing_steps))
            self.assertTrue(any("cargo clippy" in e and "ex-04-atomics" in e for e in missing_steps))

            # Both inline RUSTFLAGS steps present -> passes
            wf.write_text(
                "steps:\n"
                "  - name: Verify ex-04-atomics compiles under cfg(loom)\n"
                '    run: RUSTFLAGS="--cfg loom" cargo test --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n'
                "  - name: Run Clippy on ex-04-atomics under cfg(loom)\n"
                '    run: RUSTFLAGS="--cfg loom" cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n',
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # YAML env: RUSTFLAGS form also passes
            wf.write_text(
                "steps:\n"
                "  - name: Compile loom\n"
                "    env:\n"
                '      RUSTFLAGS: "--cfg loom"\n'
                "    run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n"
                "  - name: Clippy loom\n"
                "    env:\n"
                '      RUSTFLAGS: "--cfg loom"\n'
                "    run: cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            env_ok_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, env_ok_errors)
            self.assertEqual(env_ok_errors, [])

            # Multi-line `run: |` where cargo test has inline RUSTFLAGS but cargo clippy omits it -> fails
            wf.write_text(
                "steps:\n"
                "  - name: Combined loom step\n"
                "    run: |\n"
                '      RUSTFLAGS="--cfg loom" cargo test --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n'
                "      cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            multiline_fail_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, multiline_fail_errors)
            self.assertEqual(len(multiline_fail_errors), 1)
            self.assertIn("cargo clippy", multiline_fail_errors[0])

            # Compound `&&` command where RUSTFLAGS is only on cargo test -> fails
            wf.write_text(
                "steps:\n"
                "  - name: Compound loom step\n"
                '    run: RUSTFLAGS="--cfg loom" cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run && cargo clippy --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets\n',
                encoding="utf-8",
            )
            compound_fail_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, compound_fail_errors)
            self.assertEqual(len(compound_fail_errors), 1)
            self.assertIn("cargo clippy", compound_fail_errors[0])

            # `export RUSTFLAGS` in multi-line `run: |` applies to subsequent commands -> passes
            wf.write_text(
                "steps:\n"
                "  - name: Exported loom step\n"
                "    run: |\n"
                '      export RUSTFLAGS="--cfg loom"\n'
                "      cargo test --locked \\\n"
                "        --manifest-path exercises/Cargo.toml \\\n"
                "        -p ex-04-atomics --no-run\n"
                "      cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            export_ok_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, export_ok_errors)
            self.assertEqual(export_ok_errors, [])

            # `unset RUSTFLAGS` clears exported RUSTFLAGS before cargo clippy -> fails
            wf.write_text(
                "steps:\n"
                "  - name: Export then unset loom\n"
                "    run: |\n"
                '      export RUSTFLAGS="--cfg loom"\n'
                "      cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n"
                "      unset RUSTFLAGS\n"
                "      cargo clippy --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets\n",
                encoding="utf-8",
            )
            unset_fail_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, unset_fail_errors)
            self.assertEqual(len(unset_fail_errors), 1)
            self.assertIn("cargo clippy", unset_fail_errors[0])

            # Job-level `env:` inheritance applies to all steps in that job (and folded `run: >` works)
            wf.write_text(
                "jobs:\n"
                "  loom-job:\n"
                "    runs-on: ubuntu-latest\n"
                "    env:\n"
                '      RUSTFLAGS: "--cfg loom"\n'
                "    steps:\n"
                "      - name: Compile loom\n"
                "        run: >\n"
                "          cargo test --locked\n"
                "          --manifest-path exercises/Cargo.toml\n"
                "          -p ex-04-atomics --no-run\n"
                "      - name: Clippy loom\n"
                "        run: cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            job_env_ok_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, job_env_ok_errors)
            self.assertEqual(job_env_ok_errors, [])

            # Job-level `env:` must NOT leak into a sibling job
            wf.write_text(
                "jobs:\n"
                "  loom-compile:\n"
                "    runs-on: ubuntu-latest\n"
                "    env:\n"
                '      RUSTFLAGS: "--cfg loom"\n'
                "    steps:\n"
                "      - name: Compile loom\n"
                "        run: cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n"
                "  plain-clippy:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - name: Clippy without loom\n"
                "        run: cargo clippy --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets\n",
                encoding="utf-8",
            )
            sibling_fail_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, sibling_fail_errors)
            self.assertEqual(len(sibling_fail_errors), 1)
            self.assertIn("cargo clippy", sibling_fail_errors[0])

    def test_exercise_readme_inventory_requires_integration_tests_and_milestone_coverage(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-03-demo" / "src").mkdir(parents=True)
            (ex_dir / "ex-03-demo" / "tests").mkdir(parents=True)
            (ex_dir / "ex-09-demo" / "src").mkdir(parents=True)
            (ex_dir / "ex-09-demo" / "tests").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-03-demo", "ex-09-demo"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-03-demo" / "src" / "milestone.rs").write_text("", encoding="utf-8")
            (ex_dir / "ex-09-demo" / "src" / "milestone.rs").write_text("", encoding="utf-8")
            (ex_dir / "ex-03-demo" / "tests" / "semver_boundary.rs").write_text(
                "", encoding="utf-8"
            )
            (ex_dir / "ex-09-demo" / "tests" / "tlv_differential.rs").write_text(
                "", encoding="utf-8"
            )

            # Missing tlv_differential.rs and missing src/milestone.rs coverage
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`ex-03-demo/tests/semver_boundary.rs`.\n",
                encoding="utf-8",
            )
            missing_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, missing_errors)
            self.assertEqual(len(missing_errors), 2)
            self.assertTrue(any("tlv_differential.rs" in e for e in missing_errors))
            self.assertTrue(any("src/milestone.rs" in e for e in missing_errors))

            # Partial src/milestone.rs mention without stating all crates -> fails
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`src/milestone.rs` في `ex-03-demo`.\n"
                "2. اختبارات التكامل: `ex-03-demo/tests/semver_boundary.rs` "
                "و`ex-09-demo/tests/tlv_differential.rs`.\n",
                encoding="utf-8",
            )
            partial_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, partial_errors)
            self.assertEqual(len(partial_errors), 1)
            self.assertIn("all 2 exercise crates", partial_errors[0])

            # Unqualified `tests/<name>` or partial crate-prefix collision (`foo-ex-03-demo/...`) -> fails
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`src/milestone.rs` (الموجود في جميع الحزم الـ 2، "
                "واختبارَي التكامل `foo-ex-03-demo/tests/semver_boundary.rs` "
                "و`tests/tlv_differential.rs`).\n",
                encoding="utf-8",
            )
            unqualified_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, unqualified_errors)
            self.assertEqual(len(unqualified_errors), 2)
            self.assertTrue(
                any("exercises/ex-03-demo/tests/semver_boundary.rs" in e for e in unqualified_errors)
            )
            self.assertTrue(
                any("exercises/ex-09-demo/tests/tlv_differential.rs" in e for e in unqualified_errors)
            )

            # Cross-crate filename collision: same `tests/smoke.rs` in both crates, only one documented -> fails
            (ex_dir / "ex-03-demo" / "tests" / "smoke.rs").write_text("", encoding="utf-8")
            (ex_dir / "ex-09-demo" / "tests" / "smoke.rs").write_text("", encoding="utf-8")
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`src/milestone.rs` (الموجود في جميع الحزم الـ 2، "
                "واختبارات التكامل `ex-03-demo/tests/semver_boundary.rs` "
                "و`ex-03-demo/tests/smoke.rs` "
                "و`ex-09-demo/tests/tlv_differential.rs`).\n",
                encoding="utf-8",
            )
            collision_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, collision_errors)
            self.assertEqual(len(collision_errors), 1)
            self.assertIn("exercises/ex-09-demo/tests/smoke.rs", collision_errors[0])

            # Complete crate-qualified inventory -> passes
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`src/milestone.rs` (الموجود في جميع الحزم الـ 2، "
                "واختبارات التكامل `ex-03-demo/tests/semver_boundary.rs` "
                "و`ex-03-demo/tests/smoke.rs` "
                "و`ex-09-demo/tests/tlv_differential.rs` "
                "و`ex-09-demo/tests/smoke.rs`).\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_exercise_zero_dependency_claims_requires_default_scope_when_deps_exist(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-04-atomics" / "src").mkdir(parents=True)
            (ex_dir / "ex-09-constant-time" / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-04-atomics", "ex-09-constant-time"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-04-atomics" / "Cargo.toml").write_text(
                '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[target.'cfg(loom)'.dev-dependencies]\n"
                'loom = "0.7"\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-09-constant-time" / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-constant-time"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples").mkdir(parents=True)
            (root / "level-04-demo").mkdir(parents=True)
            (root / "level-09-demo").mkdir(parents=True)

            # Blanket claims fail for workspace & ex-04-atomics, while dep-free ex-09 passes
            (ex_dir / "README.md").write_text(
                "مساحة عمل بصفر تبعيات خارجية.\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "> تصفّح مختبرات البداية (بصفر تبعيات خارجية) في [`../exercises/README.md`](../exercises/README.md).\n",
                encoding="utf-8",
            )
            (root / "level-04-demo" / "02-atomics.md").write_text(
                "- **مختبر البدء (بصفر تبعيات):** طبّق في `ex-04-atomics/src/lib.rs`.\n",
                encoding="utf-8",
            )
            (root / "level-09-demo" / "01-framing.md").write_text(
                "- **مختبر بداية:** طبّق بصفر تبعيات في `ex-09-constant-time/src/lib.rs` (راجع `exercises/README.md`).\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, bad_errors)
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(any("exercises/README.md:1:" in e for e in bad_errors))
            self.assertTrue(any("examples/README.md:1:" in e for e in bad_errors))
            self.assertTrue(any("level-04-demo/02-atomics.md:1:" in e for e in bad_errors))

            # Scoped claims pass cleanly
            (ex_dir / "README.md").write_text(
                'مساحة عمل بصفر تبعيات خارجية في الوضع الافتراضي، ومع `loom = "0.7"` اختياريًا تحت `cfg(loom)`.\n',
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "> تصفّح مختبرات البداية (بصفر تبعيات خارجية في الوضع الافتراضي، ومع `loom` اختياريًا تحت `cfg(loom)`) في `exercises/README.md`.\n",
                encoding="utf-8",
            )
            (root / "level-04-demo" / "02-atomics.md").write_text(
                "- **مختبر البدء (صفر تبعيات افتراضيًا، و`loom` اختياريًا تحت `cfg(loom)`):** طبّق في `ex-04-atomics/src/lib.rs`.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # An in-repo path dev-dependency with only disabled optional deps is not external
            (root / "examples" / "rl-test-utils" / "src").mkdir(parents=True)
            (root / "examples" / "rl-test-utils" / "Cargo.toml").write_text(
                '[package]\nname = "rl-test-utils"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\nzeroize = [\"dep:zeroize\"]\n\n"
                "[dependencies]\nzeroize = { version = \"1\", optional = true }\n",
                encoding="utf-8",
            )
            (ex_dir / "ex-09-constant-time" / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-constant-time"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dev-dependencies]\nrl-test-utils = { path = \"../../examples/rl-test-utils\" }\n",
                encoding="utf-8",
            )
            path_dep_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, path_dep_errors)
            self.assertEqual(path_dep_errors, [])

            # Enabling an optional external feature on the path dev-dependency must be flagged
            (ex_dir / "ex-09-constant-time" / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-constant-time"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dev-dependencies]\n"
                'rl-test-utils = { path = "../../examples/rl-test-utils", features = ["zeroize"] }\n',
                encoding="utf-8",
            )
            feat_dep_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, feat_dep_errors)
            self.assertEqual(len(feat_dep_errors), 3)
            self.assertTrue(any("level-09-demo/01-framing.md:1:" in e for e in feat_dep_errors))
            self.assertTrue(any("exercises/README.md:1:" in e for e in feat_dep_errors))
            self.assertTrue(any("examples/README.md:1:" in e for e in feat_dep_errors))

    def test_exercise_zero_dependency_claims_walks_transitive_workspace_dev_deps_and_cycles(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-05-web-db" / "src").mkdir(parents=True)
            (ex_dir / "ex-guard-kit" / "src").mkdir(parents=True)
            (ex_dir / "ex-cycle-a" / "src").mkdir(parents=True)
            (ex_dir / "ex-cycle-b" / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\n'
                'members = ["ex-05-web-db", "ex-guard-kit", "ex-cycle-a", "ex-cycle-b"]\n\n'
                '[workspace.dependencies]\n'
                'ex-guard-kit = { path = "ex-guard-kit" }\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-05-web-db" / "Cargo.toml").write_text(
                '[package]\nname = "ex-05-web-db"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dev-dependencies]\n"
                "ex-guard-kit.workspace = true\n",
                encoding="utf-8",
            )
            (ex_dir / "ex-guard-kit" / "Cargo.toml").write_text(
                '[package]\nname = "ex-guard-kit"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'proc-macro2 = "1"\n'
                'quote = "1"\n'
                'syn = "2"\n',
                encoding="utf-8",
            )
            # Mutual path cycle must terminate cleanly without infinite recursion
            (ex_dir / "ex-cycle-a" / "Cargo.toml").write_text(
                '[package]\nname = "ex-cycle-a"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'ex-cycle-b = { path = "../ex-cycle-b" }\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-cycle-b" / "Cargo.toml").write_text(
                '[package]\nname = "ex-cycle-b"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'ex-cycle-a = { path = "../ex-cycle-a" }\n',
                encoding="utf-8",
            )

            ws_pkgs = {"ex-05-web-db", "ex-guard-kit", "ex-cycle-a", "ex-cycle-b"}
            transitive_deps = verify_course._crate_external_dependency_names(
                ex_dir / "ex-05-web-db" / "Cargo.toml",
                ws_pkgs,
                root,
            )
            self.assertEqual(transitive_deps, {"proc-macro2", "quote", "syn"})
            cycle_deps = verify_course._crate_external_dependency_names(
                ex_dir / "ex-cycle-a" / "Cargo.toml",
                ws_pkgs,
                root,
            )
            self.assertEqual(cycle_deps, set())

            (root / "examples").mkdir(parents=True)
            lvl5 = root / "level-05-web-and-databases"
            lvl5.mkdir(parents=True)

            # Both blanket claims and default-offline claims must fail when transitive external dev-deps exist
            (lvl5 / "README.md").write_text(
                "الحزمة `ex-05-web-db` تبدأ فاشلة عمدًا بصفر تبعيات خارجية.\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "> تصفّح مختبرات البداية (بصفر تبعيات خارجية في الوضع الافتراضي دون إنترنت) في `exercises/README.md`.\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "مساحة عمل بصفر تبعيات خارجية في الوضع الافتراضي.\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, bad_errors)
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(any("level-05-web-and-databases/README.md:1:" in e for e in bad_errors))
            self.assertTrue(any("examples/README.md:1:" in e for e in bad_errors))
            self.assertTrue(any("exercises/README.md:1:" in e for e in bad_errors))

            # Explicit runtime scoping passes cleanly
            (lvl5 / "README.md").write_text(
                "الحزمة `ex-05-web-db` تبدأ فاشلة عمدًا بصفر تبعيات خارجية وقت التشغيل (`[dependencies]` فارغ).\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "> تصفّح مختبرات البداية (بصفر تبعيات خارجية وقت التشغيل، مع `ex-guard-kit` في `[dev-dependencies]`) في `exercises/README.md`.\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "مساحة عمل بصفر تبعيات خارجية وقت التشغيل (`[dependencies]` فارغ).\n",
                encoding="utf-8",
            )

            ok_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_exercise_test_counts_rejects_additive_phrasing_and_allows_inclusive_wording(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-09-demo"
            (crate_dir / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-09-demo"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                "#[test]\nfn t1() {}\n#[test]\nfn t2() {}\n#[test]\nfn t3() {}\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-09-demo`** | تمارين (3 تمرينًا + 1 `drills/` + `milestone`) |\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-09-demo"
            lvl_dir.mkdir(parents=True)
            (lvl_dir / "README.md").write_text(
                "# Level 9\n\n"
                "### مختبر البداية العملي (`exercises` — 3 تمارين فاشلة عمدًا)\n\n"
                "- الحزمة `ex-09-demo` وتضم **3 اختبارًا فاشلًا عمدًا**، إضافةً إلى مشروع المرحلة `src/milestone.rs`.\n"
                "- [ ] تجتاز جميع الاختبارات الـ 3 واختبارات مشروع المرحلة (`milestone.rs`) في `ex-09-demo`.\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, bad_errors)
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(
                any("exercises/README.md" in e and "additive test-count" in e for e in bad_errors)
            )
            self.assertTrue(
                any("level-09-demo/README.md:5:" in e and "additive test-count" in e for e in bad_errors)
            )
            self.assertTrue(
                any("level-09-demo/README.md:6:" in e and "additive test-count" in e for e in bad_errors)
            )

            # Inclusive wording passes
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-09-demo`** | تمارين (3 اختبارًا: تشمل 1 `drills/` و`milestone`) |\n",
                encoding="utf-8",
            )
            (lvl_dir / "README.md").write_text(
                "# Level 9\n\n"
                "### مختبر البداية العملي (`exercises` — 3 تمارين فاشلة عمدًا)\n\n"
                "- الحزمة `ex-09-demo` وتضم **3 اختبارًا فاشلًا عمدًا** (تشمل اختبارات `src/milestone.rs` و`drills/`).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 3 في `ex-09-demo` (بما فيها اختبارات `milestone.rs`).\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_verify_exercise_test_counts_rejects_checklist_and_parenthetical_subcount_drift(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ex_dir = root / "exercises"
            crate_src = ex_dir / "ex-07-demo" / "src"
            crate_src.mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-07-demo"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-07-demo" / "Cargo.toml").write_text(
                '[package]\nname = "ex-07-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_src / "lib.rs").write_text(
                "#[test]\nfn core_1() {}\n"
                "#[test]\nfn core_2() {}\n"
                "#[test]\nfn drills_compile_and_pass() {}\n"
                "#[test]\nfn milestone_1() {}\n"
                "#[test]\nfn milestone_2() {}\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-07-demo`** | تمارين (5 اختبارًا: التمارين + 5 `drills/` + `milestone`) |\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-07-demo"
            lvl_dir.mkdir(parents=True)
            lvl_readme = lvl_dir / "README.md"
            lvl_readme.write_text(
                "# Level 7\n\n"
                "### مختبر البداية العملي (`exercises` — 5 اختبارًا)\n\n"
                "- الحزمة `ex-07-demo` وتضم **7 اختبارًا** (4 اختبارًا للتمارين الأساسية + اختبار `drills_compile_and_pass` لـ **5 تدريبات تشخيص** في `drills/` + 2 اختبارات لمشروع المرحلة).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 7 في `ex-07-demo`.\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, bad_errors)
            self.assertTrue(any("declared body total" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("parenthetical sub-count sum" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("checklist total" in e for e in bad_errors), bad_errors)

            lvl_readme.write_text(
                "# Level 7\n\n"
                "### مختبر البداية العملي (`exercises` — 5 اختبارًا)\n\n"
                "- الحزمة `ex-07-demo` وتضم **5 اختبارًا** (2 اختبارًا للتمارين الأساسية + اختبار `drills_compile_and_pass` لـ **5 تدريبات تشخيص** في `drills/` + 2 اختبارات لمشروع المرحلة).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 5 في `ex-07-demo`.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])


class TestExerciseAntiSpoilerGuardrail(unittest.TestCase):
    def _seed_level_and_exercise(
        self,
        root: pathlib.Path,
        level_dir: str,
        exercise_src: str,
        exercise_rs: str,
        lesson_md: str,
        lesson_name: str = "01-lesson.md",
    ) -> None:
        ex_path = root / exercise_src / "lib.rs"
        ex_path.parent.mkdir(parents=True, exist_ok=True)
        ex_path.write_text(exercise_rs, encoding="utf-8")
        md_path = root / level_dir / lesson_name
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(lesson_md, encoding="utf-8")

    def test_detects_positive_spoilers_in_level4_and_level6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_level_and_exercise(
                root,
                "level-04-concurrency-and-tokio",
                "exercises/ex-04-atomics/src",
                "pub fn block_on_reactor<F: std::future::Future>(_f: F) -> F::Output {\n"
                '    todo!("implement")\n'
                "}\n",
                "# Lesson 4.4\n\n```rust\nfn block_on_reactor() {}\nfn main() {}\n```\n",
                lesson_name="04-async.md",
            )
            self._seed_level_and_exercise(
                root,
                "level-06-web-and-application-security",
                "exercises/ex-06-web-security/src",
                "pub fn escape_html(_s: &str) -> String {\n"
                '    todo!("implement")\n'
                "}\n",
                "# Lesson 6.4\n\n```rust\nfn escape_html(s: &str) -> String { s.into() }\nfn main() {}\n```\n",
                lesson_name="04-xss.md",
            )
            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(
                any("level-04-concurrency-and-tokio/04-async.md:3:" in e and "block_on_reactor" in e for e in errors)
            )
            self.assertTrue(
                any("level-06-web-and-application-security/04-xss.md:3:" in e and "escape_html" in e for e in errors)
            )

    def test_exempts_near_miss_blocks_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_level_and_exercise(
                root,
                "level-06-web-and-application-security",
                "exercises/ex-06-web-security/src",
                'pub fn is_admin_path(_p: &str) -> bool { todo!("implement") }\n',
                "# Lesson 6.6\n\n"
                "```rust\n// ❌ compile-fail near-miss\nfn is_admin_path(p: &str) -> bool { p == \"/admin\" }\nfn main() {}\n```\n\n"
                "```rust\n// ❌ [runtime] runtime near-miss\nfn is_admin_path(p: &str) -> bool { p == \"/admin\" }\nfn main() {}\n```\n\n"
                "```rust,compile_fail\nfn is_admin_path(p: &str) -> bool { p == \"/admin\" }\nfn main() {}\n```\n\n"
                "```rust\n// fn is_admin_path is only mentioned in a comment and string\n"
                "fn main() { let _s = \"fn is_admin_path() {}\"; }\n```\n",
                lesson_name="06-dos.md",
            )
            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_ignores_impl_methods_and_non_todo_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_level_and_exercise(
                root,
                "level-06-web-and-application-security",
                "exercises/ex-06-web-security/src",
                "pub struct Parser;\n"
                "impl Parser {\n"
                '    pub fn parse(_raw: &str) -> bool { todo!("method stub") }\n'
                "}\n\n"
                "pub fn helper_ready(x: usize) -> usize {\n"
                "    x + 1\n"
                "}\n\n"
                'pub fn sanitize_csv_cell(_cell: &str) -> String { todo!("free stub") }\n',
                "# Lesson 6.2\n\n"
                "```rust\n"
                "fn parse(raw: &str) -> bool { !raw.is_empty() }\n"
                "fn helper_ready(x: usize) -> usize { x + 1 }\n"
                "struct Demo;\n"
                "impl Demo {\n"
                "    fn sanitize_csv_cell(&self, s: &str) -> String { s.to_string() }\n"
                "}\n"
                "fn main() { let _ = (parse(\"ok\"), helper_ready(1), Demo.sanitize_csv_cell(\"x\")); }\n"
                "```\n",
                lesson_name="02-auth.md",
            )
            stubs = verify_course.collect_exercise_todo_free_fns(
                root / "exercises" / "ex-06-web-security" / "src",
                repo_root=root,
            )
            self.assertEqual(set(stubs.keys()), {"sanitize_csv_cell"})

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_auto_discovers_all_12_levels_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            expected: list[tuple[str, str]] = []
            for idx in range(1, 13):
                lvl = f"level-{idx:02d}-topic-{idx:02d}"
                ex = f"exercises/ex-{idx:02d}-crate-{idx:02d}/src"
                (root / lvl).mkdir(parents=True)
                (root / ex).mkdir(parents=True)
                expected.append((lvl, ex))
            errors: list[str] = []
            discovered = verify_course.discover_anti_spoiler_level_mappings(root, errors)
            self.assertEqual(errors, [])
            self.assertEqual(discovered, expected)

    def test_reports_orphan_level_and_orphan_exercise_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Paired level 01
            (root / "level-01-foundations").mkdir(parents=True)
            (root / "exercises" / "ex-01-ownership" / "src").mkdir(parents=True)
            # Orphan level 02 (no matching ex-02-*)
            (root / "level-02-orphan").mkdir(parents=True)
            # Orphan exercise crate 03 (no matching level-03-*)
            (root / "exercises" / "ex-03-orphan" / "src").mkdir(parents=True)
            # Paired level 04 missing src/
            (root / "level-04-missing-src").mkdir(parents=True)
            (root / "exercises" / "ex-04-missing-src").mkdir(parents=True)

            errors: list[str] = []
            discovered = verify_course.discover_anti_spoiler_level_mappings(root, errors)
            self.assertEqual(discovered, [("level-01-foundations", "exercises/ex-01-ownership/src")])
            self.assertEqual(len(errors), 3)
            self.assertTrue(any("level-02-orphan" in e and "ex-02-*" in e for e in errors))
            self.assertTrue(any("exercises/ex-03-orphan" in e and "level-03-*" in e for e in errors))
            self.assertTrue(any("exercises/ex-04-missing-src" in e and "src/" in e for e in errors))

    def test_detects_free_fn_spoilers_in_levels_9_to_12(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cases = [
                (
                    "level-09-networking-crypto-and-pqc",
                    "exercises/ex-09-constant-time/src",
                    "02-crypto.md",
                    "ct_eq",
                    'pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n',
                    "# L9\n\n```rust\nfn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }\nfn main() {}\n```\n",
                ),
                (
                    "level-10-os-nostd-and-ebpf",
                    "exercises/ex-10-nostd-mmio/src",
                    "03-seccomp.md",
                    "eval_seccomp_filter",
                    'pub fn eval_seccomp_filter(_arch: u32, _nr: u32) -> bool { todo!("implement") }\n',
                    "# L10\n\n```rust\nfn eval_seccomp_filter(a: u32, n: u32) -> bool { a == n }\nfn main() {}\n```\n",
                ),
                (
                    "level-11-reverse-engineering-and-hardening",
                    "exercises/ex-11-hardening/src",
                    "01-re.md",
                    "rotl32",
                    'pub fn rotl32(_x: u32, _n: u32) -> u32 { todo!("implement") }\n',
                    "# L11\n\n```rust\nfn rotl32(x: u32, n: u32) -> u32 { x.rotate_left(n) }\nfn main() {}\n```\n",
                ),
                (
                    "level-12-formal-verification-and-capstone",
                    "exercises/ex-12-invariants/src",
                    "02-kani.md",
                    "safe_midpoint",
                    'pub fn safe_midpoint(_a: u32, _b: u32) -> u32 { todo!("implement") }\n',
                    "# L12\n\n```rust\nfn safe_midpoint(a: u32, b: u32) -> u32 { a + (b - a) / 2 }\nfn main() {}\n```\n",
                ),
            ]
            for lvl, ex_src, lesson_name, _, ex_rs, lesson_md in cases:
                self._seed_level_and_exercise(root, lvl, ex_src, ex_rs, lesson_md, lesson_name=lesson_name)

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 4)
            for lvl, _, lesson_name, fn_name, _, _ in cases:
                self.assertTrue(
                    any(f"{lvl}/{lesson_name}:3:" in e and f"fn {fn_name}" in e for e in errors),
                    f"missing spoiler error for {fn_name} in {errors}",
                )

    def test_detects_type_qualified_impl_method_spoilers_and_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            exercise_rs = (
                "pub struct FixedBuf<const N: usize> { buf: [u8; N], len: usize }\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    pub const fn new() -> Self { Self { buf: [0; N], len: 0 } }\n"
                '    pub fn push_byte(&mut self, _b: u8) -> bool { todo!("implement") }\n'
                "}\n"
                "impl<const N: usize> core::fmt::Write for FixedBuf<N> {\n"
                '    fn write_str(&mut self, _s: &str) -> core::fmt::Result { todo!("implement") }\n'
                "}\n"
            )
            lesson_md = (
                "# Level 10.1\n\n"
                "```rust\n"
                "struct FixedBuf<const N: usize> { buf: [u8; N], len: usize }\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    fn new() -> Self { Self { buf: [0; N], len: 0 } }\n"
                "    fn push_byte(&mut self, b: u8) -> bool { self.buf[0] = b; true }\n"
                "}\n"
                "impl<const N: usize> core::fmt::Write for FixedBuf<N> {\n"
                "    fn write_str(&mut self, _s: &str) -> core::fmt::Result { Ok(()) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// Unrelated type sharing the same method names is allowed\n"
                "struct RingLog<const N: usize> { len: usize }\n"
                "impl<const N: usize> RingLog<N> {\n"
                "    fn push_byte(&mut self, _b: u8) -> bool { self.len += 1; true }\n"
                "}\n"
                "impl<const N: usize> core::fmt::Write for RingLog<N> {\n"
                "    fn write_str(&mut self, _s: &str) -> core::fmt::Result { Ok(()) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ compile-fail near-miss is exempt\n"
                "struct FixedBuf<const N: usize>;\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    fn push_byte(&mut self, _b: u8) -> bool { true }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ [runtime] runtime near-miss is exempt\n"
                "struct FixedBuf<const N: usize>;\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    fn push_byte(&mut self, _b: u8) -> bool { panic!() }\n"
                "}\n"
                "fn main() {}\n"
                "```\n"
            )
            self._seed_level_and_exercise(
                root,
                "level-10-os-nostd-and-ebpf",
                "exercises/ex-10-nostd-mmio/src",
                exercise_rs,
                lesson_md,
                lesson_name="01-no-std.md",
            )
            impl_stubs = verify_course.collect_exercise_todo_impl_methods(
                root / "exercises" / "ex-10-nostd-mmio" / "src",
                repo_root=root,
            )
            self.assertEqual(
                set(impl_stubs.keys()),
                {("FixedBuf", "push_byte"), ("FixedBuf", "write_str")},
            )

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("impl FixedBuf::push_byte" in e and "01-no-std.md:3:" in e for e in errors))
            self.assertTrue(any("impl FixedBuf::write_str" in e and "01-no-std.md:3:" in e for e in errors))

    def test_detects_array_typed_todo_stubs_with_semicolon_in_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            exercise_rs = (
                "pub fn ct_digest_eq(_a: &[u8; 32], _b: &[u8; 32]) -> bool {\n"
                '    todo!("implement")\n'
                "}\n\n"
                "pub fn read_slot<T: Copy, const N: usize>(_table: &[T; N], _idx: usize) -> T {\n"
                '    todo!("implement")\n'
                "}\n\n"
                "pub fn hash_block<const N: usize>(_input: &[u8])\n"
                "where\n"
                "    [u8; N]: Sized,\n"
                "{\n"
                '    todo!("implement")\n'
                "}\n\n"
                "pub struct CtDigest32([u8; 32]);\n"
                "impl CtDigest32 {\n"
                "    pub fn from_raw(_bytes: [u8; 32]) -> Self {\n"
                '        todo!("implement")\n'
                "    }\n"
                "}\n"
            )
            lesson_md = (
                "# Lesson 9.2\n\n"
                "```rust\n"
                "fn ct_digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool { a == b }\n"
                "fn read_slot<T: Copy, const N: usize>(table: &[T; N], idx: usize) -> T { table[idx] }\n"
                "fn hash_block<const N: usize>(_input: &[u8]) {}\n"
                "struct CtDigest32([u8; 32]);\n"
                "impl CtDigest32 {\n"
                "    fn from_raw(bytes: [u8; 32]) -> Self { Self(bytes) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n"
            )
            self._seed_level_and_exercise(
                root,
                "level-09-networking-crypto-and-pqc",
                "exercises/ex-09-constant-time/src",
                exercise_rs,
                lesson_md,
                lesson_name="02-crypto.md",
            )
            free_stubs = verify_course.collect_exercise_todo_free_fns(
                root / "exercises" / "ex-09-constant-time" / "src",
                repo_root=root,
            )
            self.assertEqual(set(free_stubs.keys()), {"ct_digest_eq", "read_slot", "hash_block"})

            impl_stubs = verify_course.collect_exercise_todo_impl_methods(
                root / "exercises" / "ex-09-constant-time" / "src",
                repo_root=root,
            )
            self.assertEqual(set(impl_stubs.keys()), {("CtDigest32", "from_raw")})

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 4)
            for needle in ("fn ct_digest_eq", "fn read_slot", "fn hash_block", "impl CtDigest32::from_raw"):
                self.assertTrue(any(needle in e for e in errors), f"missing {needle} in {errors}")

    def test_impl_trait_signatures_and_comparisons_do_not_hide_nested_fn_spoilers(self) -> None:
        code = (
            "fn wrapper<T>(x: impl AsRef<[u8; 32]>, _y: T) -> impl Iterator<Item = [u8; 4]>\n"
            "where\n"
            "    T: Clone,\n"
            "{\n"
            "    let a = 1;\n"
            "    let b = 2;\n"
            "    if a < b {\n"
            "        fn leaked_nested_fn(_z: &[u8; 32]) -> bool { true }\n"
            "        let _ = leaked_nested_fn(x.as_ref());\n"
            "    }\n"
            "    struct LocalHelper;\n"
            "    impl LocalHelper {\n"
            "        fn ignored_method(&self) -> usize { 0 }\n"
            "    }\n"
            "    std::iter::empty()\n"
            "}\n"
        )
        extracted = verify_course.extract_free_fn_definitions(code)
        self.assertIn("wrapper", extracted)
        self.assertIn("leaked_nested_fn", extracted)
        self.assertNotIn("ignored_method", extracted)

    def test_detects_trait_method_todo_stubs_and_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            exercise_rs = (
                "pub trait Metric {\n"
                "    fn name(&self) -> &str;\n"
                "    fn label(&self) -> String { self.name().to_string() }\n"
                "    fn tagged_label<U: std::fmt::Display>(&self, _unit: U) -> String\n"
                "    where\n"
                "        Self: Sized,\n"
                "    {\n"
                '        todo!("implement tagged_label")\n'
                "    }\n"
                "}\n"
            )
            lesson_md = (
                "# Lesson 2.4\n\n"
                "```rust\n"
                "trait Metric {\n"
                "    fn name(&self) -> &str;\n"
                "    fn tagged_label<U: std::fmt::Display>(&self, unit: U) -> String { format!(\"{}{}\", self.name(), unit) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "struct Counter;\n"
                "impl Metric for Counter {\n"
                "    fn tagged_label<U: std::fmt::Display>(&self, unit: U) -> String { format!(\"{unit}\") }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// Unrelated trait with same method name is allowed\n"
                "trait Gauge {\n"
                "    fn tagged_label(&self) -> String { String::new() }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ compile-fail near-miss is exempt\n"
                "trait Metric {\n"
                "    fn tagged_label(&self) -> String { String::new() }\n"
                "}\n"
                "fn main() {}\n"
                "```\n"
            )
            self._seed_level_and_exercise(
                root,
                "level-02-domain-and-abstractions",
                "exercises/ex-02-typestate/src",
                exercise_rs,
                lesson_md,
                lesson_name="04-traits.md",
            )
            trait_stubs = verify_course.collect_exercise_todo_trait_methods(
                root / "exercises" / "ex-02-typestate" / "src",
                repo_root=root,
            )
            self.assertEqual(set(trait_stubs.keys()), {("Metric", "tagged_label")})

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(all("trait Metric::tagged_label" in e for e in errors))

    def test_detects_non_todo_broken_stubs_without_common_name_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            exercise_rs = (
                "pub struct EnvSecret(String);\n"
                "impl EnvSecret {\n"
                "    pub fn from_non_empty(raw: &str) -> Option<Self> {\n"
                "        // ثابت مكسور عمدًا: يقبل الأسرار الفارغة أو المليئة بالمسافات دون تحقق! أصلحه.\n"
                "        Some(Self(raw.to_string()))\n"
                "    }\n"
                "    pub fn new(raw: &str) -> Self {\n"
                "        // intentionally broken stub\n"
                "        Self(raw.to_string())\n"
                "    }\n"
                "    pub fn len(&self) -> usize { self.0.len() }\n"
                "}\n\n"
                "pub fn zeroize_bytes(buf: &mut [u8]) {\n"
                "    // ثابت مكسور عمدًا: لا يصفّر البايتات!\n"
                "    let _ = buf;\n"
                "}\n"
            )
            lesson_md = (
                "# Lesson 5.1\n\n"
                "```rust\n"
                "struct EnvSecret(String);\n"
                "impl EnvSecret {\n"
                "    fn from_non_empty(raw: &str) -> Option<Self> { (!raw.trim().is_empty()).then(|| Self(raw.to_string())) }\n"
                "    fn len(&self) -> usize { self.0.len() }\n"
                "}\n"
                "fn zeroize_bytes(buf: &mut [u8]) { buf.fill(0); }\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// Unrelated type using common names `new` and `len` must NOT trigger false positives\n"
                "struct LocalToken(String);\n"
                "impl LocalToken {\n"
                "    fn new(raw: &str) -> Self { Self(raw.to_string()) }\n"
                "    fn len(&self) -> usize { self.0.len() }\n"
                "}\n"
                "fn main() { let t = LocalToken::new(\"ok\"); assert_eq!(t.len(), 2); }\n"
                "```\n\n"
                "```rust\n"
                "// ❌ [runtime] runtime near-miss is exempt\n"
                "struct EnvSecret(String);\n"
                "impl EnvSecret {\n"
                "    fn from_non_empty(raw: &str) -> Option<Self> { Some(Self(raw.to_string())) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n"
            )
            self._seed_level_and_exercise(
                root,
                "level-05-web-and-databases",
                "exercises/ex-05-web-db/src",
                exercise_rs,
                lesson_md,
                lesson_name="01-cloud.md",
            )
            free_stubs = verify_course.collect_exercise_todo_free_fns(
                root / "exercises" / "ex-05-web-db" / "src",
                repo_root=root,
            )
            self.assertEqual(set(free_stubs.keys()), {"zeroize_bytes"})

            impl_stubs = verify_course.collect_exercise_todo_impl_methods(
                root / "exercises" / "ex-05-web-db" / "src",
                repo_root=root,
            )
            self.assertEqual(set(impl_stubs.keys()), {("EnvSecret", "from_non_empty"), ("EnvSecret", "new")})

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("impl EnvSecret::from_non_empty" in e for e in errors))
            self.assertTrue(any("fn zeroize_bytes" in e for e in errors))


class TestExerciseSymbolDriftGuardrail(unittest.TestCase):
    def _seed_exercise_crate(
        self,
        root: pathlib.Path,
        crate_name: str,
        lib_rs: str,
        tests_rs: str | None = None,
    ) -> pathlib.Path:
        crate_dir = root / "exercises" / crate_name
        src_dir = crate_dir / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "lib.rs").write_text(lib_rs, encoding="utf-8")
        if tests_rs is not None:
            tests_dir = crate_dir / "tests"
            tests_dir.mkdir(parents=True, exist_ok=True)
            (tests_dir / "integration.rs").write_text(tests_rs, encoding="utf-8")
        return crate_dir

    def test_valid_starter_lab_symbols_and_ignored_non_crate_tokens_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_exercise_crate(
                root,
                "ex-03-errors-and-macros",
                "pub enum RetryBudgetError { MissingDuration }\n"
                "pub fn parse_retry_delay_ms(_raw: &str) -> Result<u32, RetryBudgetError> { todo!() }\n"
                "pub struct ReleaseVer;\n"
                "impl ReleaseVer { pub fn evaluate_upgrade(self) -> bool { todo!() } }\n"
                "pub struct Wrapper<T>(pub T);\n"
                "#[macro_export]\n"
                "macro_rules! header_rules { () => {}; }\n"
                "// deleted_in_comment_only should not be indexed\n"
                "const DOC_HINT: &str = \"deleted_in_string_only\";\n",
                tests_rs="fn helper_in_test() {}\n",
            )
            lesson_dir = root / "level-03-tooling-errors-testing-macros"
            lesson_dir.mkdir(parents=True)
            lesson = lesson_dir / "01-demo.md"
            text = (
                "# Lesson\n\n"
                "> **مختبر بداية عملي (`Starter Lab`):** طبّق `RetryBudgetError` "
                "(`Display` و `Error::source()` و `From<ParseIntError>`) و `parse_retry_delay_ms` "
                "و `ReleaseVer::evaluate_upgrade` و `Wrapper<State>` و `header_rules!` "
                "و `helper_in_test` مع `#[non_exhaustive]` و `audit-tags` و `>=1.0.0` "
                "و `tests/integration.rs` و `milestone::*` و `flush()` و `ExitCode` "
                "في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) "
                "عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_starter_lab_symbol_parity(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_starter_lab_reports_deleted_fn_type_macro_method_and_comment_only_symbols(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_exercise_crate(
                root,
                "ex-03-errors-and-macros",
                "pub struct ReleaseVer;\n"
                "impl ReleaseVer { pub fn evaluate_upgrade(self) -> bool { todo!() } }\n"
                "// ConfigError parse_port kv_pairs! old_only_in_comment\n"
                "const HINT: &str = \"old_only_in_string\";\n",
            )
            lesson_dir = root / "level-03-tooling-errors-testing-macros"
            lesson_dir.mkdir(parents=True)
            lesson = lesson_dir / "02-errors.md"
            text = (
                "# Lesson\n\n"
                "> **مختبر بداية عملي (`Starter Lab`):** طبّق `ConfigError` و `parse_port` "
                "و `kv_pairs!` و `SemVer::is_cargo_compatible` و `ReleaseVer::deleted_method` "
                "و `old_only_in_comment` و `old_only_in_string` "
                "في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs).\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_starter_lab_symbol_parity(lesson, text, root, errors)
            joined = "\n".join(errors)
            for missing in (
                "`ConfigError`",
                "`parse_port`",
                "`kv_pairs!`",
                "`SemVer::is_cargo_compatible`",
                "`ReleaseVer::deleted_method`",
                "`old_only_in_comment`",
                "`old_only_in_string`",
            ):
                self.assertIn(missing, joined)
            self.assertEqual(len(errors), 7)

    def test_exercise_readme_fix_list_column_detects_stale_symbols_and_accepts_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_exercise_crate(
                root,
                "ex-03-errors-and-macros",
                "pub mod milestone { pub fn validate_policy_stream() {} }\n"
                "pub fn parse_retry_delay_ms() {}\n"
                "#[macro_export]\n"
                "macro_rules! header_rules { () => {}; }\n",
            )
            readme = root / "exercises" / "README.md"
            readme.write_text(
                "| الحزمة | المستوى | المفهوم الأساسي | المطلوب إصلاحه | أمر الاختبار |\n"
                "| --- | --- | --- | --- | --- |\n"
                "| **`ex-03-errors-and-macros`** | المستوى 3 | الأخطاء | "
                "`parse_retry_delay_ms`/`header_rules!`/`milestone::validate_policy_stream`، "
                "5 `drills/`، و`milestone::*` | "
                "`cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros` |\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_readme_symbol_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            readme.write_text(
                "| الحزمة | المستوى | المفهوم الأساسي | المطلوب إصلاحه | أمر الاختبار |\n"
                "| --- | --- | --- | --- | --- |\n"
                "| **`ex-03-errors-and-macros`** | المستوى 3 | الأخطاء | "
                "`ConfigError`/`kv_pairs!`/`SemVer::is_cargo_compatible` | "
                "`cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros` |\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_readme_symbol_parity(root, bad_errors)
            joined = "\n".join(bad_errors)
            self.assertIn("`ConfigError`", joined)
            self.assertIn("`kv_pairs!`", joined)
            self.assertIn("`SemVer::is_cargo_compatible`", joined)
            self.assertEqual(len(bad_errors), 3)


class TestUnsafeCodeGovernance(unittest.TestCase):
    def test_rejects_warn_level_unsafe_op_and_missing_undocumented_unsafe_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples" / "demo").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\n'
                'resolver = "3"\n'
                'members = ["demo"]\n\n'
                '[workspace.package]\n'
                'edition = "2024"\n'
                'rust-version = "1.100.1"\n\n'
                '[workspace.lints.rust]\n'
                'unsafe_op_in_unsafe_fn = "warn"\n\n'
                '[workspace.lints.clippy]\n'
                'undocumented_unsafe_blocks = "warn"\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo" / "Cargo.toml").write_text(
                '[package]\n'
                'name = "demo"\n'
                'version = "0.1.0"\n'
                'edition.workspace = true\n'
                'rust-version.workspace = true\n\n'
                '[lints]\n'
                'workspace = true\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(
                any("unsafe_op_in_unsafe_fn" in e and "found 'warn'" in e for e in errors)
            )
            self.assertTrue(
                any("undocumented_unsafe_blocks" in e and "found 'warn'" in e for e in errors)
            )

    def test_enforces_forbid_unsafe_code_on_pure_safe_roots_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Pure-safe crate missing #![forbid(unsafe_code)]
            (root / "examples" / "level-03-cli" / "src").mkdir(parents=True)
            (root / "examples" / "level-03-cli" / "src" / "main.rs").write_text(
                "fn main() {}\n",
                encoding="utf-8",
            )
            # Pure-safe crate with #![forbid(unsafe_code)]
            (root / "examples" / "level-03-core-lib" / "src").mkdir(parents=True)
            (root / "examples" / "level-03-core-lib" / "src" / "lib.rs").write_text(
                "#![forbid(unsafe_code)]\npub fn ok() {}\n",
                encoding="utf-8",
            )
            # Allowlisted unsafe crate without #![forbid(unsafe_code)]
            (root / "examples" / "level-04-loom" / "src").mkdir(parents=True)
            (root / "examples" / "level-04-loom" / "src" / "lib.rs").write_text(
                "pub fn ok() {}\n",
                encoding="utf-8",
            )
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\n'
                'members = ["level-03-cli", "level-03-core-lib", "level-04-loom"]\n',
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("examples/level-03-cli/src/main.rs", errors[0])
            self.assertIn("#![forbid(unsafe_code)]", errors[0])

    def test_enforces_safety_comments_in_inactive_cfg_blocks_and_exempts_drills(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            loom_src = root / "examples" / "level-04-loom" / "src"
            loom_src.mkdir(parents=True)
            (loom_src / "lib.rs").write_text(
                "#[cfg(target_arch = \"aarch64\")]\n"
                "pub fn neon_bad(p: *const u8) -> u8 {\n"
                "    unsafe { *p }\n"
                "}\n\n"
                "#[cfg(loom)]\n"
                "pub fn loom_good(p: *const u8) -> u8 {\n"
                "    // SAFETY: pointer is valid for read.\n"
                "    unsafe { *p }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                encoding="utf-8",
            )

            drills_dir = root / "exercises" / "ex-07-unsafe-ffi" / "drills"
            drills_dir.mkdir(parents=True)
            (drills_dir / "bad_fixture.rs").write_text(
                "fn drill(p: *const u8) -> u8 { unsafe { *p } }\n",
                encoding="utf-8",
            )
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-07-unsafe-ffi"]\n',
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("examples/level-04-loom/src/lib.rs:3", errors[0])
            self.assertIn("// SAFETY:", errors[0])

    def test_example_link_symbol_parity_catches_stale_symbols_and_follows_workspace_path_deps(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            prim_src = root / "examples" / "token-primitives" / "src"
            prim_src.mkdir(parents=True)
            (root / "examples" / "token-primitives" / "Cargo.toml").write_text(
                '[package]\nname = "token-primitives"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (prim_src / "lib.rs").write_text(
                "pub struct JwtHeader;\npub fn pae_encode(_p: &[&[u8]]) -> Vec<u8> { Vec::new() }\n",
                encoding="utf-8",
            )

            app_src = root / "examples" / "level-09-crypto-pqc" / "src"
            app_src.mkdir(parents=True)
            (root / "examples" / "level-09-crypto-pqc" / "Cargo.toml").write_text(
                '[package]\nname = "level-09-crypto-pqc"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'token-primitives = { path = "../token-primitives" }\n',
                encoding="utf-8",
            )
            (app_src / "tokens.rs").write_text(
                "pub use token_primitives::{JwtHeader, pae_encode};\n",
                encoding="utf-8",
            )

            lesson_dir = root / "level-09-networking-crypto-and-pqc"
            lesson_dir.mkdir(parents=True)
            lesson = lesson_dir / "02b-tokens.md"

            # Valid line referencing re-exported workspace primitive + inline lesson struct
            good_text = (
                "```rust\nstruct LocalDemo;\nfn main() {}\n```\n\n"
                "راجع `JwtHeader` و`token_primitives::pae_encode` و`LocalDemo` في "
                "[`examples/level-09-crypto-pqc/src/tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs).\n"
            )
            good_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(lesson, good_text, root, good_errors)
            self.assertEqual(good_errors, [])

            # Drifted symbols `JwsHeader` and `AuthSession::from_password` must be flagged
            bad_text = (
                "راجع `JwsHeader` و`AuthSession::from_password` في "
                "[`examples/level-09-crypto-pqc/src/tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs).\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(lesson, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 2)
            self.assertTrue(any("JwsHeader" in e for e in bad_errors))
            self.assertTrue(any("AuthSession::from_password" in e for e in bad_errors))

    def test_examples_readme_symbol_parity_catches_drifted_symbols_and_indexes_proc_macros(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            derive_src = root / "examples" / "level-03-derive" / "src"
            derive_src.mkdir(parents=True)
            (derive_src / "lib.rs").write_text(
                "#[proc_macro]\npub fn route_table() {}\n",
                encoding="utf-8",
            )

            readme = root / "examples" / "README.md"
            readme.write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`level-03-derive`** | المستوى 3 | الماكرو الدالّي `route_table!` | `cargo test` |\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_examples_readme_symbol_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            readme.write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`level-03-derive`** | المستوى 3 | الماكرو `missing_macro!` و`GhostType` | `cargo test` |\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_examples_readme_symbol_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 2)
            self.assertTrue(any("missing_macro!" in e for e in bad_errors))
            self.assertTrue(any("GhostType" in e for e in bad_errors))

    def test_structured_symbol_index_rejects_enum_mismatch_private_deprecated_and_missing_all_features(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["secret-primitives", "ttl-store", "level-06-web-security"]\n',
                encoding="utf-8",
            )
            # 1. Shared crate with deprecated alias + public alias + test-only feature
            sp_dir = root / "examples" / "secret-primitives"
            (sp_dir / "src").mkdir(parents=True)
            (sp_dir / "Cargo.toml").write_text(
                '[package]\nname = "secret-primitives"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ntest-vectors = []\n",
                encoding="utf-8",
            )
            (sp_dir / "src" / "lib.rs").write_text(
                "pub struct CsrfOutboundNonce;\n"
                '#[deprecated(note = "use CsrfOutboundNonce")]\n'
                "pub type CsrfNonce = CsrfOutboundNonce;\n",
                encoding="utf-8",
            )

            # 2. Feature-gated crate with optional non-default feature `keyed`
            ttl_dir = root / "examples" / "ttl-store"
            (ttl_dir / "src").mkdir(parents=True)
            (ttl_dir / "Cargo.toml").write_text(
                '[package]\nname = "ttl-store"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\nkeyed = []\n",
                encoding="utf-8",
            )
            (ttl_dir / "src" / "lib.rs").write_text(
                "pub struct KeyedTtlStore;\n",
                encoding="utf-8",
            )

            # 3. Consumer crate with two enums, private helper, and pub use re-export
            l6_dir = root / "examples" / "level-06-web-security"
            (l6_dir / "src").mkdir(parents=True)
            (l6_dir / "Cargo.toml").write_text(
                '[package]\nname = "level-06-web-security"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[dependencies]\nsecret-primitives = { path = "../secret-primitives" }\n',
                encoding="utf-8",
            )
            (l6_dir / "src" / "lib.rs").write_text(
                "pub use secret_primitives::CsrfOutboundNonce;\n"
                "pub enum ProtocolError { SsrfBlocked }\n"
                "pub enum CacheError { CachePolicyViolation }\n"
                "fn parse_cache_control() {}\n"
                "pub fn validate_cache_response_headers() {}\n",
                encoding="utf-8",
            )

            # Lesson checks: invalid Enum::Variant, private fn, deprecated alias all rejected
            lesson = root / "level-06-web-and-application-security" / "05b-cache.md"
            lesson.parent.mkdir(parents=True)
            bad_lesson = (
                "راجع [`level-06-web-security`](../examples/level-06-web-security/src/lib.rs): "
                "`ProtocolError::CachePolicyViolation` و`parse_cache_control` و`CsrfNonce`.\n"
            )
            bad_lesson_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(
                lesson, bad_lesson, root, bad_lesson_errors
            )
            self.assertEqual(len(bad_lesson_errors), 3, bad_lesson_errors)
            self.assertTrue(any("ProtocolError::CachePolicyViolation" in e for e in bad_lesson_errors))
            self.assertTrue(any("parse_cache_control" in e for e in bad_lesson_errors))
            self.assertTrue(any("CsrfNonce" in e for e in bad_lesson_errors))

            # Clean lesson with valid Enum::Variant, pub fn, and pub use re-export passes
            good_lesson = (
                "راجع [`level-06-web-security`](../examples/level-06-web-security/src/lib.rs): "
                "`CacheError::CachePolicyViolation` و`validate_cache_response_headers` و`CsrfOutboundNonce`.\n"
            )
            good_lesson_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(
                lesson, good_lesson, root, good_lesson_errors
            )
            self.assertEqual(good_lesson_errors, [])

            # README checks: missing `--all-features` on `ttl-store` fails, `test-vectors` does not require it
            readme = root / "examples" / "README.md"
            readme.write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`secret-primitives`** | مشترك | `CsrfOutboundNonce` | `cargo test -p secret-primitives` |\n"
                "| **`ttl-store`** | مشترك | `KeyedTtlStore` | `cargo test -p ttl-store` |\n",
                encoding="utf-8",
            )
            missing_feat_errors: list[str] = []
            verify_course.verify_examples_readme_symbol_parity(root, missing_feat_errors)
            self.assertEqual(len(missing_feat_errors), 1, missing_feat_errors)
            self.assertIn("--all-features", missing_feat_errors[0])
            self.assertIn("ttl-store", missing_feat_errors[0])

            readme.write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`secret-primitives`** | مشترك | `CsrfOutboundNonce` | `cargo test -p secret-primitives` |\n"
                "| **`ttl-store`** | مشترك | `KeyedTtlStore` | `cargo test -p ttl-store --all-features` |\n",
                encoding="utf-8",
            )
            ok_readme_errors: list[str] = []
            verify_course.verify_examples_readme_symbol_parity(root, ok_readme_errors)
            self.assertEqual(ok_readme_errors, [])

    def test_workspace_primitive_coverage_enforces_all_shared_crates_without_exemptions(
        self,
    ) -> None:
        self.assertFalse(hasattr(verify_course, "WORKSPACE_PRIMITIVE_COVERAGE_EXEMPTIONS"))
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples" / "secret-primitives" / "src").mkdir(parents=True)
            (root / "examples" / "secret-primitives" / "Cargo.toml").write_text(
                '[package]\nname = "secret-primitives"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples" / "ttl-store" / "src").mkdir(parents=True)
            (root / "examples" / "ttl-store" / "Cargo.toml").write_text(
                '[package]\nname = "ttl-store"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples" / "rl-test-utils" / "src").mkdir(parents=True)
            (root / "examples" / "rl-test-utils" / "Cargo.toml").write_text(
                '[package]\nname = "rl-test-utils"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples" / "level-06-web-security" / "src").mkdir(parents=True)
            (root / "examples" / "level-06-web-security" / "Cargo.toml").write_text(
                '[package]\nname = "level-06-web-security"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'secret-primitives = { path = "../secret-primitives" }\n'
                'ttl-store = { path = "../ttl-store" }\n\n'
                "[dev-dependencies]\n"
                'rl-test-utils = { path = "../rl-test-utils" }\n',
                encoding="utf-8",
            )
            lvl6 = root / "level-06-web-and-application-security"
            lvl6.mkdir(parents=True)
            lesson = lvl6 / "02-authz.md"
            lesson.write_text("# 6.2\n\nNo mention yet.\n", encoding="utf-8")

            missing_errors: list[str] = []
            verify_course.verify_workspace_primitive_coverage(root, missing_errors)
            self.assertEqual(len(missing_errors), 2)
            self.assertTrue(any("secret-primitives" in e for e in missing_errors))
            self.assertTrue(any("ttl-store" in e for e in missing_errors))
            self.assertFalse(any("rl-test-utils" in e for e in missing_errors))

            # Documenting both runtime shared crates passes cleanly (dev-only rl-test-utils not required)
            lesson.write_text(
                "# 6.2\n\nUses `secret-primitives` and `ttl-store`.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_workspace_primitive_coverage(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_canonical_auth_ownership_enforces_boundaries_budgets_and_constant_parity(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            jwt_dir = root / "examples" / "token-primitives" / "src"
            jwt_dir.mkdir(parents=True)
            (jwt_dir / "jwt.rs").write_text(
                "pub const DEFAULT_JWT_MAX_LEEWAY_SECS: u64 = 30;\n"
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n",
                encoding="utf-8",
            )

            l53 = root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
            l61 = (
                root
                / "level-06-web-and-application-security"
                / "01-authentication-identity-and-ato.md"
            )
            l92b = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
            )
            for p in (l53, l61, l92b):
                p.parent.mkdir(parents=True, exist_ok=True)

            valid_l53 = (
                "# 5.3\n\n"
                "See [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) "
                "and [6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).\n\n"
                "PAE anchor and JWKS Single-Flight + Cancel-Safety runtime spec.\n"
                "Constants: `DEFAULT_JWT_MAX_LEEWAY_SECS = 30` and `DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`.\n"
            )
            valid_l61 = (
                "# 6.1\n\n"
                "See [5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) "
                "and [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).\n\n"
                "| Attack | Mechanism | Defense |\n"
                "| --- | --- | --- |\n"
                "| **`alg: none`** | Strip signature | Pin algorithm |\n"
                "| **`kid` injection** | Path traversal | Validate kid |\n"
                "| **`jku` / `x5u`** | SSRF key fetch | Reject untrusted URLs |\n"
            )
            valid_l92b = (
                "# 9.2b\n\n"
                "See [5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) "
                "and [6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).\n\n"
                "JWKS summary.\n\n"
                "```rust\nfn encode_kv_transcript(entries: &[(&[u8], &[u8])]) -> Option<Vec<u8>> { Some(Vec::new()) }\nfn main() {}\n```\n\n"
                "| Dimension | JWT | PASETO v4 |\n"
                "| --- | --- | --- |\n"
                "| Agility | Header `alg: none` risk | Fixed |\n"
                "| Header | `jku`, `x5u`, `kid` surface | Footer only |\n"
                "| Framing | Dot-delimited | PAE |\n"
            )
            l53.write_text(valid_l53, encoding="utf-8")
            l61.write_text(valid_l61, encoding="utf-8")
            l92b.write_text(valid_l92b, encoding="utf-8")

            ok_errors: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Inject violations: duplicated PAE + table + JWT attack matrix + drifted constant
            # + >70-line block in L5.3, missing JWT attack matrix in L6.1, and duplicated
            # 3-layer JWKS + JWT attack matrix + 4-stage JWKS rotation + OAuth2 state/nonce
            # + >=550 lines in L9.2b.
            dup_jwt_matrix = (
                "\n| Attack | Exploit | Defense |\n"
                "| --- | --- | --- |\n"
                "| `alg: none` | Unsigned | Pin alg |\n"
                "| `kid` injection | Traversal | Allowlist |\n"
                "| `jku` / `x5u` | SSRF | Reject |\n"
            )
            big_block = "```rust\n" + ("let _x = 1;\n" * 71) + "```\n"
            l53.write_text(
                valid_l53
                + "\n```rust\nfn pae(p: &[&[u8]]) -> Vec<u8> { Vec::new() }\n```\n"
                + "| Dim | JWT | PASETO v4 |\n| --- | --- | --- |\n| A | B | C |\n"
                + dup_jwt_matrix
                + "Drifted `DEFAULT_JWT_MAX_LEEWAY_SECS = 60`.\n"
                + big_block,
                encoding="utf-8",
            )
            l61.write_text(
                "# 6.1\n\n"
                "See [5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) "
                "and [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).\n",
                encoding="utf-8",
            )
            l92b.write_text(
                valid_l92b
                + "\nCancel-Safety with send_replace duplicated here.\n"
                + dup_jwt_matrix
                + "\n1. Publish\n2. Wait Cache TTL\n3. Switch Signing\n4. Retire\n"
                + "\n- `state` مقابل `nonce`: ضد CSRF و Replay.\n"
                + ("\n" * 550),
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, bad_errors)
            self.assertTrue(any("runnable PAE framing code" in e for e in bad_errors))
            self.assertTrue(any("JWT vs PASETO v4" in e for e in bad_errors))
            self.assertTrue(
                any("03-auth-oauth2-oidc-jwt-paseto.md" in e and "multi-row JWT attack matrix" in e for e in bad_errors)
            )
            self.assertTrue(
                any("02b-cryptographic-token-security-jwt-paseto-oauth.md" in e and "multi-row JWT attack matrix" in e for e in bad_errors)
            )
            self.assertTrue(
                any("01-authentication-identity-and-ato.md" in e and "must contain the multi-row JWT attack matrix" in e for e in bad_errors)
            )
            self.assertTrue(any("Cancel-Safety + Single-Flight" in e for e in bad_errors))
            self.assertTrue(any("4-stage JWKS rotation walkthrough" in e for e in bad_errors))
            self.assertTrue(any("OAuth2 state/nonce walkthrough" in e for e in bad_errors))
            self.assertTrue(any("Lesson 9.2b has" in e and "< 550 lines" in e for e in bad_errors))
            self.assertTrue(any("DEFAULT_JWT_MAX_LEEWAY_SECS = 60" in e for e in bad_errors))
            self.assertTrue(any("auth lesson budget is <= 70 lines" in e for e in bad_errors))

    def test_canonical_transport_hsm_ownership_passes_and_catches_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l91 = root / "level-09-networking-crypto-and-pqc" / "01-binary-protocols-and-zero-copy.md"
            l92 = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02-classical-crypto-constant-time-and-zeroize.md"
            )
            l113 = (
                root
                / "level-11-reverse-engineering-and-hardening"
                / "03-secure-transport-and-hardware-keys.md"
            )
            for p in (l91, l92, l113):
                p.parent.mkdir(parents=True, exist_ok=True)

            valid_l91 = (
                "# 9.1\n\n"
                "| Layer | Role | Impact |\n"
                "| --- | --- | --- |\n"
                "| **IP** | L3 | MTU |\n"
                "| **TLS 1.3 / QUIC / Noise** | Transport | Protects wire |\n"
                "| **Frame** | Framing | BE |\n\n"
                "Bridge: TLS 1.3, QUIC, and Noise belong in "
                "[11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).\n"
            )
            valid_l92 = (
                "# 9.2\n\n"
                "Opaque handle bridge for HSM and TPM; see "
                "[11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).\n"
                "Wrap-Before-Encrypt with `SealedEnvelope`.\n"
            )
            valid_l113 = (
                "# 11.3\n\n"
                "See [9.1](../level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md) "
                "and [9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md).\n\n"
                "| Tech | Role | Use |\n"
                "| --- | --- | --- |\n"
                "| **`rustls`** (**TLS 1.3**) | TCP | HTTPS |\n"
                "| **`quinn`** (**QUIC**) | UDP | HTTP/3 |\n"
                "| **`snow`** (**Noise Protocol**) | P2P | VPN |\n\n"
                "CKA_EXTRACTABLE, CKA_SENSITIVE, PCR Sealing, TPM2_Quote, Signing Oracle.\n\n"
                "---\n\n"
                "- Replace `Arc<Mutex<Session>>` with `Session Pool` in production and avoid `fork()`.\n\n"
                "**المصادر:** [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)\n"
            )
            l91.write_text(valid_l91, encoding="utf-8")
            l92.write_text(valid_l92, encoding="utf-8")
            l113.write_text(valid_l113, encoding="utf-8")

            ok_errors: list[str] = []
            verify_course.verify_canonical_transport_hsm_ownership(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Inject violations across L9.1, L9.2, and L11.3
            l91.write_text(
                "# 9.1\n\n"
                "CertificateVerify and Strike Registers duplicated here.\n\n"
                "| Protocol | Layer | Cost |\n"
                "| --- | --- | --- |\n"
                "| `TLS 1.3` | TCP | 1-RTT |\n"
                "| `QUIC` | UDP | 1-RTT |\n"
                "| `Noise` | Neutral | 1.5-RTT |\n",
                encoding="utf-8",
            )
            l92.write_text(
                "# 9.2\n\n"
                "CKA_EXTRACTABLE, CKA_SENSITIVE, PCR Sealing, TPM2_Quote, Signing Oracle.\n",
                encoding="utf-8",
            )
            l113.write_text(
                "# 11.3\n\n"
                "Missing cross-links, table, HSM internals, and Session Pool caveat.\n\n"
                "---\n\n"
                "- Use `Arc<Mutex<Session>>`.\n\n"
                "**المصادر:** [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_canonical_transport_hsm_ownership(root, bad_errors)
            self.assertTrue(any("TLS 1.3/QUIC/Noise comparison table" in e for e in bad_errors))
            self.assertTrue(any("duplicated transport deep-dive details" in e for e in bad_errors))
            self.assertTrue(any("Lesson 9.1 must keep a standalone" in e for e in bad_errors))
            self.assertTrue(any("duplicated HSM/TPM/PKCS#11 internals" in e for e in bad_errors))
            self.assertTrue(any("Lesson 9.2 must keep a standalone" in e for e in bad_errors))
            self.assertTrue(any("Lesson 9.2 must preserve AEAD" in e for e in bad_errors))
            self.assertTrue(any("Lesson 11.3 must contain the TLS 1.3/QUIC/Noise comparison table" in e for e in bad_errors))
            self.assertTrue(any("is missing HSM/TPM/PKCS#11 internals" in e for e in bad_errors))
            self.assertTrue(any("Lesson 11.3 must cross-link" in e for e in bad_errors))
            self.assertTrue(any("Session Pool and fork() caveat" in e for e in bad_errors))


class TestLessonProseSymbolDrift(unittest.TestCase):
    def _create_fixture(self, root: pathlib.Path, lesson_md: str) -> None:
        level_dir = root / "level-10-os-nostd-and-ebpf"
        ex_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
        ex_ref = root / "examples" / "level-10-nostd" / "src"
        level_dir.mkdir(parents=True, exist_ok=True)
        ex_src.mkdir(parents=True, exist_ok=True)
        ex_ref.mkdir(parents=True, exist_ok=True)

        (ex_src / "lib.rs").write_text(
            "pub trait OutputPin {}\n"
            "pub trait SpiDevice {}\n"
            "pub struct FixedBuf<const N: usize> { used: usize }\n"
            "pub struct TempSensor<SPI, PIN>(SPI, PIN);\n"
            "pub enum XdpAction { Pass, Drop }\n"
            "pub fn pulse_reset() { todo!() }\n"
            "pub fn xdp_filter_packet(_pkt: &[u8]) -> XdpAction { todo!() }\n",
            encoding="utf-8",
        )
        (ex_ref / "lib.rs").write_text("pub struct FixedBuf<const N: usize>(usize);\n", encoding="utf-8")
        (level_dir / "01-sample.md").write_text(lesson_md, encoding="utf-8")

    def test_detects_stale_exercise_type_and_todo_fn_in_prose_table_and_text_diagram(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                "# Sample Lesson\n\n"
                "```rust\n"
                "struct StackLog<const N: usize> { used: usize }\n"
                "fn strobe_latch() {}\n"
                "fn main() { let _ = StackLog::<8> { used: 0 }; strobe_latch(); }\n"
                "```\n\n"
                "Stale prose mentioning `FixedBuf<N>` and `pulse_reset`.\n\n"
                "| Component | Role |\n"
                "| --- | --- |\n"
                "| `TempSensor<SPI, PIN>` | Stale table row |\n\n"
                "```text\n"
                "[Packet] -> xdp_filter_packet -> XdpAction::Drop\n"
                "```\n"
            )
            self._create_fixture(root, lesson)
            errors: list[str] = []
            verify_course.verify_lesson_prose_symbol_drift(root, errors)

            self.assertTrue(
                any("01-sample.md:9:" in e and "`FixedBuf`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-sample.md:9:" in e and "`pulse_reset`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-sample.md:13:" in e and "`TempSensor`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-sample.md:16:" in e and "`xdp_filter_packet`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-sample.md:16:" in e and "`XdpAction`" in e for e in errors),
                errors,
            )

    def test_allows_symbols_present_in_lesson_rust_blocks_and_generic_traits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                "# Sample Lesson\n\n"
                "```rust\n"
                "struct FixedBuf<const N: usize> { used: usize }\n"
                "fn main() { let _ = FixedBuf::<8> { used: 0 }; }\n"
                "```\n\n"
                "Prose referencing `FixedBuf<N>`, `OutputPin`, `SpiDevice`, `Write`, and `Error`.\n"
            )
            self._create_fixture(root, lesson)
            errors: list[str] = []
            verify_course.verify_lesson_prose_symbol_drift(root, errors)
            self.assertEqual(errors, [])

    def test_exempts_exercises_and_examples_callouts_including_multiline_starter_lab(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                "# Sample Lesson\n\n"
                "```rust\n"
                "struct StackLog<const N: usize> { used: usize }\n"
                "fn main() { let _ = StackLog::<8> { used: 0 }; }\n"
                "```\n\n"
                "> **تطبيق مرجعي:** راجع `FixedBuf<N>` في [`examples/level-10-nostd/src/lib.rs`](../examples/level-10-nostd/src/lib.rs).\n\n"
                "> **مختبر بداية عملي (`Starter Lab`):**\n"
                "> - طبّق `TempSensor` و`pulse_reset` في [`exercises/ex-10-nostd-mmio/src/lib.rs`](../exercises/ex-10-nostd-mmio/src/lib.rs).\n"
                "> - وتحقق من `XdpAction` و`xdp_filter_packet` عبر الاختبارات.\n"
            )
            self._create_fixture(root, lesson)
            errors: list[str] = []
            verify_course.verify_lesson_prose_symbol_drift(root, errors)
            self.assertEqual(errors, [])

    def test_real_repo_level_10_has_zero_prose_symbol_drift_without_exemptions(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        errors: list[str] = []
        verify_course.verify_lesson_prose_symbol_drift(
            repo_root,
            errors,
            level_mappings=[("level-10-os-nostd-and-ebpf", "exercises/ex-10-nostd-mmio/src")],
        )
        self.assertEqual(errors, [])

    def test_real_repo_has_zero_prose_symbol_drift_and_no_legacy_allowlist(self) -> None:
        import inspect

        self.assertFalse(hasattr(verify_course, "PROSE_SYMBOL_DRIFT_LEGACY_EXEMPTIONS"))
        self.assertNotIn(
            "exempt_pairs",
            inspect.signature(verify_course.verify_lesson_prose_symbol_drift).parameters,
        )
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        errors: list[str] = []
        verify_course.verify_lesson_prose_symbol_drift(repo_root, errors)
        self.assertEqual(errors, [])


class TestLevel08AbiAndAntiSpoilers(unittest.TestCase):
    def _create_valid_fixture(self, root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
        layout_rs = root / "exercises" / "ex-08-perf-swar" / "src" / "layout.rs"
        drills_dir = root / "exercises" / "ex-08-perf-swar" / "drills"
        level08_dir = root / "level-08-performance-profiling-simd"
        layout_rs.parent.mkdir(parents=True, exist_ok=True)
        drills_dir.mkdir(parents=True, exist_ok=True)
        level08_dir.mkdir(parents=True, exist_ok=True)

        layout_rs.write_text(
            "#[repr(C)]\n"
            "pub struct CompactRecord { pub tag: u8, pub timestamp: u64, pub flags: u8 }\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    use std::mem::offset_of;\n"
            "    #[deny(improper_ctypes_definitions)]\n"
            '    extern "C" fn assert_c_abi(r: CompactRecord) -> CompactRecord { r }\n'
            "    #[test]\n"
            "    fn layout_check() {\n"
            "        let _ = offset_of!(CompactRecord, tag);\n"
            "        let _ = assert_c_abi;\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        (drills_dir / "04_fnmut_bench_capture_move.rs").write_text(
            "fn run_bench<F: FnMut() -> u64>(mut f: F) -> u64 { f() }\n"
            "fn main() {}\n",
            encoding="utf-8",
        )
        lesson = level08_dir / "01-memory-layout-and-cache-locality.md"
        lesson.write_text(
            "# Lesson 8.1\n\n"
            "```rust\n"
            "#[repr(C)]\n"
            "struct LooseRingDesc { flags: u16, dma_addr: u64, len: u32 }\n"
            "fn main() { let _ = std::mem::size_of::<LooseRingDesc>(); }\n"
            "```\n",
            encoding="utf-8",
        )
        return layout_rs, lesson

    def test_valid_level08_abi_guard_and_decoupled_lesson_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_fixture(root)
            errors: list[str] = []
            verify_course.verify_level08_abi_and_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_missing_improper_ctypes_guard_or_offset_of_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            layout_rs, _ = self._create_valid_fixture(root)
            layout_rs.write_text(
                "#[repr(C)]\n"
                "pub struct CompactRecord { pub tag: u8, pub timestamp: u64, pub flags: u8 }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn layout_check() { assert_eq!(std::mem::size_of::<CompactRecord>(), 16); }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_level08_abi_and_anti_spoilers(root, errors)
            self.assertTrue(any("improper_ctypes_definitions" in e for e in errors), errors)
            self.assertTrue(any("offset_of!(CompactRecord" in e for e in errors), errors)

    def test_commented_cfg_test_and_commented_or_non_c_abi_guards_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            layout_rs, _ = self._create_valid_fixture(root)
            # Commented-out #[cfg(test)] before struct definition must not hide the struct,
            # and commented-out guards inside #[cfg(test)] must not satisfy the check.
            layout_rs.write_text(
                "// #[cfg(test)]\n"
                "#[repr(C)]\n"
                "pub struct CompactRecord { pub tag: u8, pub timestamp: u64, pub flags: u8 }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    /* #[deny(improper_ctypes_definitions)]\n"
                '       extern "C" fn fake_c_abi(r: CompactRecord) -> CompactRecord { r }\n'
                "       let _ = offset_of!(CompactRecord, tag); */\n"
                '    const DECOY: &str = "#[deny(improper_ctypes_definitions)] extern \\"C\\" fn s(r: CompactRecord) {} offset_of!(CompactRecord, tag)";\n'
                "    #[deny(improper_ctypes_definitions)]\n"
                '    extern "Rust" fn wrong_abi(r: CompactRecord) -> CompactRecord { r }\n'
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_level08_abi_and_anti_spoilers(root, errors)
            self.assertTrue(any("improper_ctypes_definitions" in e for e in errors), errors)
            self.assertTrue(any("offset_of!(CompactRecord" in e for e in errors), errors)

    def test_reintroduced_level08_lesson_and_drill_spoilers_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _, lesson = self._create_valid_fixture(root)
            lesson.write_text(
                "# Lesson 8.1\n\n"
                "```rust\n"
                "#[repr(align(48))]\n"
                "struct BadAlign { x: u64 }\n"
                "struct WireHeader { tag: u8, len: u32 }\n"
                "struct CachePaddedCounter { val: u64 }\n"
                "struct BadC { a: u8, b: u32, c: u8 }\n"
                "fn run_bench() {}\n"
                "fn bench_ns() {}\n"
                "fn sanitize(s: &str) -> bool { s.contains('\\t') }\n"
                "fn load_tail(rem: &[u8]) -> u64 { u64::from_le_bytes(rem) }\n"
                "fn count_active_commas() {}\n"
                "fn scan_structural() {}\n"
                "fn main() {}\n"
                "```\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_level08_abi_and_anti_spoilers(root, errors)
            verify_course.verify_cross_level_drill_anti_spoilers(root, errors)
            for needle in (
                "#[repr(align(48))]",
                "WireHeader",
                "CachePaddedSlot",
                "CompactRecord",
                "measure_ns_per_iter",
                "sanitize_tabs",
                "u64::from_le_bytes(rem)",
                "count_structural_commas",
                "scan_flat_tape",
                "drill symbol(s) `run_bench`",
            ):
                self.assertTrue(
                    any(needle in e for e in errors),
                    f"expected {needle!r} in errors, got: {errors}",
                )

    def test_real_repo_level_08_passes_abi_anti_spoiler_and_prose_drift(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        abi_errors: list[str] = []
        verify_course.verify_level08_abi_and_anti_spoilers(repo_root, abi_errors)
        self.assertEqual(abi_errors, [])

        drift_errors: list[str] = []
        verify_course.verify_lesson_prose_symbol_drift(
            repo_root,
            drift_errors,
            level_mappings=[
                ("level-08-performance-profiling-simd", "exercises/ex-08-perf-swar/src")
            ],
        )
        self.assertEqual(drift_errors, [])


class Level05AntiSpoilerAndDrillHarnessRegressionTests(unittest.TestCase):
    """Verifier guardrails for embedded drill solutions, Lesson 5.3 auth decoupling,
    and maintainer-only regression checks for the 4 Level 5 compiler drills."""

    _REF_DRILL_01 = r"""
mod auth_gate {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait TokenState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Verified(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Verified {}
    impl TokenState for Unverified {}
    impl TokenState for Verified {}
    pub struct AuthToken<S: TokenState> { subject: String, jti: String, _state: PhantomData<fn() -> S> }
    impl AuthToken<Unverified> {
        pub fn from_raw(subject: &str, jti: &str) -> Self {
            Self { subject: subject.to_string(), jti: jti.to_string(), _state: PhantomData }
        }
        pub fn verify(self, revoked: &[&str]) -> Result<AuthToken<Verified>, &'static str> {
            if self.jti.trim().is_empty() || revoked.contains(&self.jti.as_str()) {
                return Err("token revoked");
            }
            Ok(AuthToken { subject: self.subject, jti: self.jti, _state: PhantomData })
        }
    }
    impl AuthToken<Verified> { pub fn subject(&self) -> &str { &self.subject } }
}
fn protected_billing_handler(token: &auth_gate::AuthToken<auth_gate::Verified>) -> String {
    format!("billing:{}", token.subject())
}
fn main() {
    let revoked = ["jti-stolen-99"];
    let raw = auth_gate::AuthToken::from_raw("svc-payments", "jti-live-01");
    let verified = raw.verify(&revoked).unwrap();
    let out = protected_billing_handler(&verified);
    assert_eq!(out, "billing:svc-payments");
    let stolen = auth_gate::AuthToken::from_raw("attacker", "jti-stolen-99");
    assert_eq!(stolen.verify(&revoked).err(), Some("token revoked"));
}
"""

    _REF_DRILL_02 = r"""
use std::sync::{Arc, Mutex};
struct AppState { in_flight: Arc<Mutex<usize>> }
fn mount_shared_state<S: Send + Sync + 'static>(state: S) -> S { state }
fn main() {
    let state = mount_shared_state(AppState { in_flight: Arc::new(Mutex::new(0)) });
    *state.in_flight.lock().unwrap() += 1;
    *state.in_flight.lock().unwrap() += 1;
    assert_eq!(*state.in_flight.lock().unwrap(), 2);
}
"""

    _REF_DRILL_03 = r"""
#[derive(Debug, PartialEq, Eq)]
struct IdempotencyLease { key: String, generation: u64 }
#[derive(Default)]
struct MiniIdemStore { completed: Vec<(String, u64)>, aborted: Vec<(String, u64)> }
impl MiniIdemStore {
    fn begin(&self, key: &str, generation: u64) -> IdempotencyLease {
        IdempotencyLease { key: key.to_string(), generation }
    }
    fn complete(&mut self, lease: IdempotencyLease) {
        self.completed.push((lease.key, lease.generation));
    }
    fn abort(&mut self, lease: IdempotencyLease) {
        self.aborted.push((lease.key, lease.generation));
    }
}
fn process_payment(store: &mut MiniIdemStore, key: &str, generation: u64, succeeded: bool) {
    let lease = store.begin(key, generation);
    if succeeded { store.complete(lease); } else { store.abort(lease); }
}
fn main() {
    let mut store = MiniIdemStore::default();
    process_payment(&mut store, "idem-1", 1, true);
    process_payment(&mut store, "idem-2", 2, false);
    assert_eq!(store.completed, vec![("idem-1".to_string(), 1)]);
    assert_eq!(store.aborted, vec![("idem-2".to_string(), 2)]);
}
"""

    _REF_DRILL_04 = r"""
trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }
#[derive(Debug, PartialEq, Eq)]
struct UserRow { name: String }
impl<'r> FromRow<'r> for UserRow {
    fn from_row(raw: &'r str) -> Option<Self> {
        raw.strip_prefix("user:").map(|name| Self { name: name.to_string() })
    }
}
fn fetch_one<T: for<'r> FromRow<'r>>(wire_bytes: &[u8]) -> Option<T> {
    let local_row = String::from_utf8(wire_bytes.to_vec()).ok()?;
    T::from_row(&local_row)
}
fn main() {
    let user: Option<UserRow> = fetch_one(b"user:salma");
    assert_eq!(user, Some(UserRow { name: "salma".to_string() }));
    assert_eq!(fetch_one::<UserRow>(b"invalid"), None);
}
"""

    def test_catches_embedded_drill_solutions_and_l05_auth_spoilers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex05_src = root / "exercises" / "ex-05-web-db" / "src"
            ex05_tests = root / "exercises" / "ex-05-web-db" / "tests"
            l05 = root / "level-05-web-and-databases"
            ex05_src.mkdir(parents=True)
            ex05_tests.mkdir(parents=True)
            l05.mkdir(parents=True)

            (ex05_src / "lib.rs").write_text(
                "fn assert_drill_harness_self_checks() {\n"
                '    let valid_01 = "spoiler";\n'
                "    let _ = valid_01;\n"
                "}\n",
                encoding="utf-8",
            )
            (ex05_tests / "drill_harness.rs").write_text(
                'const valid_02: &str = "spoiler";\n',
                encoding="utf-8",
            )
            ex05_drills = root / "exercises" / "ex-05-web-db" / "drills"
            ex05_drills.mkdir(parents=True, exist_ok=True)
            (ex05_drills / "01_sealed_auth_typestate.rs").write_text(
                "fn protected_billing_handler() {}\nfn main() {}\n",
                encoding="utf-8",
            )
            (ex05_drills / "02_send_sync_app_state.rs").write_text(
                "fn mount_shared_state() {}\nfn main() {}\n",
                encoding="utf-8",
            )
            (l05 / "03-auth-oauth2-oidc-jwt-paseto.md").write_text(
                "# Lesson 5.3\n\n"
                "```rust\n"
                "fn is_safe_kid(_k: &str) -> bool { true }\n"
                "struct JwksCache;\n"
                "impl JwksCache { fn resolve_with_refresh(&mut self) {} }\n"
                "struct RevocationStore;\n"
                "fn protected_billing_handler() {}\n"
                "fn mount_shared_state() {}\n"
                "fn main() {}\n"
                "```\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            verify_course.verify_cross_level_drill_anti_spoilers(root, errors)
            for needle in (
                "valid_01",
                "valid_02",
                "assert_drill_harness_self_checks",
                "`JwksCache`",
                "`validate_safe_kid`",
                "`JwksCache::resolve_and_pin_alg`",
                "`JtiRevocationStore`",
                "`protected_billing_handler`",
                "`mount_shared_state`",
            ):
                self.assertTrue(
                    any(needle in e for e in errors),
                    f"expected {needle!r} in errors, got: {errors}",
                )

    def test_real_repo_level_05_passes_anti_spoiler_and_l53_prose_drift(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        errors: list[str] = []
        verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(repo_root, errors)
        self.assertEqual(errors, [])

        drift_errors: list[str] = []
        verify_course.verify_lesson_prose_symbol_drift(
            repo_root,
            drift_errors,
            level_mappings=[
                ("level-05-web-and-databases", "exercises/ex-05-web-db/src")
            ],
        )
        self.assertEqual(drift_errors, [])

    def test_maintainer_level_05_drill_reference_solutions_compile_and_verify_harness(
        self,
    ) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        engine_path = (
            repo_root
            / "exercises"
            / "ex-05-web-db"
            / "tests"
            / "drill_engine"
            / "mod.rs"
        )
        self.assertTrue(engine_path.is_file(), f"missing drill engine at {engine_path}")

        refs = {
            "01_sealed_auth_typestate.rs": self._REF_DRILL_01,
            "02_send_sync_app_state.rs": self._REF_DRILL_02,
            "03_oneshot_idempotency_lease.rs": self._REF_DRILL_03,
            "04_hrtb_from_row_lifetime.rs": self._REF_DRILL_04,
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            # 1. Every reference solution compiles cleanly under Rust 2024 -D warnings and passes.
            for fname, src in refs.items():
                src_file = tmp_path / fname
                bin_file = tmp_path / fname.removesuffix(".rs")
                src_file.write_text(src, encoding="utf-8")
                comp = subprocess.run(
                    [
                        "rustc",
                        "--edition",
                        "2024",
                        "-D",
                        "warnings",
                        str(src_file),
                        "-o",
                        str(bin_file),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    comp.returncode,
                    0,
                    f"reference solution {fname} failed to compile:\n{comp.stderr}",
                )
                run = subprocess.run(
                    [str(bin_file)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    run.returncode,
                    0,
                    f"reference solution {fname} failed at runtime:\n{run.stderr}",
                )

            # 2. Verify drill_engine (single `ex_guard_kit::ParsedSource` AST verifier)
            #    via an offline, locked Cargo package on Rust 2024 sharing `exercises/target`.
            driver_pkg = tmp_path / "driver_pkg"
            (driver_pkg / "src").mkdir(parents=True)
            guard_kit_path = (repo_root / "exercises" / "ex-guard-kit").resolve()
            guard_kit_toml = str(guard_kit_path).replace("\\", "\\\\")
            (driver_pkg / "Cargo.toml").write_text(
                "[package]\n"
                'name = "ex-05-drill-regression-driver"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n\n'
                "[dependencies]\n"
                f'ex-guard-kit = {{ path = "{guard_kit_toml}" }}\n',
                encoding="utf-8",
            )

            # Derive a locked `Cargo.lock` from `exercises/Cargo.lock` containing the exact
            # reachable closure of `ex-guard-kit` plus the temporary driver package.
            ws_lock_path = repo_root / "exercises" / "Cargo.lock"
            self.assertTrue(ws_lock_path.is_file(), f"missing lockfile at {ws_lock_path}")
            ws_lock_data = verify_course.tomllib.loads(ws_lock_path.read_text(encoding="utf-8"))
            pkgs_by_name = {
                pkg["name"]: pkg
                for pkg in ws_lock_data.get("package", [])
                if isinstance(pkg, dict) and isinstance(pkg.get("name"), str)
            }
            reachable: dict[str, dict] = {}
            stack = ["ex-guard-kit"]
            while stack:
                cur = stack.pop()
                if cur in reachable or cur not in pkgs_by_name:
                    continue
                pkg_entry = pkgs_by_name[cur]
                reachable[cur] = pkg_entry
                for dep in pkg_entry.get("dependencies", []):
                    dep_name = dep.split()[0]
                    if dep_name not in reachable:
                        stack.append(dep_name)
            reachable["ex-05-drill-regression-driver"] = {
                "name": "ex-05-drill-regression-driver",
                "version": "0.1.0",
                "dependencies": ["ex-guard-kit"],
            }
            lock_lines = [
                "# This file is automatically @generated by Cargo.",
                "# It is not intended for manual editing.",
                f"version = {ws_lock_data.get('version', 4)}",
                "",
            ]
            for pkg_name in sorted(reachable):
                pkg_entry = reachable[pkg_name]
                lock_lines.append("[[package]]")
                lock_lines.append(f'name = "{pkg_entry["name"]}"')
                lock_lines.append(f'version = "{pkg_entry["version"]}"')
                if "source" in pkg_entry:
                    lock_lines.append(f'source = "{pkg_entry["source"]}"')
                if "checksum" in pkg_entry:
                    lock_lines.append(f'checksum = "{pkg_entry["checksum"]}"')
                if pkg_entry.get("dependencies"):
                    lock_lines.append("dependencies = [")
                    for dep in pkg_entry["dependencies"]:
                        lock_lines.append(f' "{dep}",')
                    lock_lines.append("]")
                lock_lines.append("")
            (driver_pkg / "Cargo.lock").write_text("\n".join(lock_lines), encoding="utf-8")

            engine_path_escaped = str(engine_path).replace("\\", "\\\\")
            (driver_pkg / "src" / "main.rs").write_text(
                f'#[path = "{engine_path_escaped}"]\n'
                "mod drill_engine;\n\n"
                "fn main() {\n"
                "    drill_engine::assert_drill_harness_self_checks();\n"
                f'    let r01 = r###"{self._REF_DRILL_01}"###;\n'
                f'    let r02 = r###"{self._REF_DRILL_02}"###;\n'
                f'    let r03 = r###"{self._REF_DRILL_03}"###;\n'
                f'    let r04 = r###"{self._REF_DRILL_04}"###;\n'
                '    assert!(drill_engine::verify_drill_source_invariants("01_sealed_auth_typestate.rs", r01).is_ok());\n'
                '    let b01 = r01.replace("pub struct Verified(());", "pub struct Verified(pub ());");\n'
                '    assert!(drill_engine::verify_drill_source_invariants("01_sealed_auth_typestate.rs", &b01).is_err());\n'
                '    assert!(drill_engine::verify_drill_source_invariants("02_send_sync_app_state.rs", r02).is_ok());\n'
                '    let b02 = r02.replace("S: Send + Sync + \'static", "S");\n'
                '    assert!(drill_engine::verify_drill_source_invariants("02_send_sync_app_state.rs", &b02).is_err());\n'
                '    assert!(drill_engine::verify_drill_source_invariants("03_oneshot_idempotency_lease.rs", r03).is_ok());\n'
                '    let b03 = r03.replace("#[derive(Debug, PartialEq, Eq)]", "#[derive(Debug, Clone, PartialEq, Eq)]");\n'
                '    assert!(drill_engine::verify_drill_source_invariants("03_oneshot_idempotency_lease.rs", &b03).is_err());\n'
                '    assert!(drill_engine::verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", r04).is_ok());\n'
                '    let b04 = r04.replace("fn fetch_one<T: for<\'r> FromRow<\'r>>(wire_bytes: &[u8]) -> Option<T>", "fn fetch_one<\'a, T: FromRow<\'a>>(wire_bytes: &[u8]) -> Option<T>");\n'
                '    assert!(drill_engine::verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", &b04).is_err());\n'
                "}\n",
                encoding="utf-8",
            )

            cargo_env = dict(verify_course.os.environ)
            cargo_env["CARGO_TARGET_DIR"] = str((repo_root / "exercises" / "target").resolve())
            cargo_env["RUSTFLAGS"] = "-D warnings"
            run_drv = subprocess.run(
                [
                    "cargo",
                    "run",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(driver_pkg / "Cargo.toml"),
                ],
                env=cargo_env,
                capture_output=True,
                text=True,
                check=False,
            )
            if run_drv.returncode != 0:
                stderr_lower = run_drv.stderr.lower()
                is_cold_cache_offline = any(
                    marker in stderr_lower
                    for marker in (
                        "no matching package named",
                        "attempting to make an http request, but --offline was specified",
                        "can't be built offline",
                        "failed to select a version",
                    )
                )
                if is_cold_cache_offline:
                    self.fail(
                        "offline locked Cargo harness regression driver failed due to a cold "
                        "Cargo cache. Pre-fetch locked workspace crates first by running:\n"
                        "  cargo fetch --locked --manifest-path exercises/Cargo.toml\n"
                        f"Original stderr:\n{run_drv.stderr}"
                    )
            self.assertEqual(
                run_drv.returncode,
                0,
                f"offline locked Cargo harness regression driver failed:\n{run_drv.stderr}",
            )

    def test_verify_no_exercise_test_fallback_engines_rejects_cfg_not_test_and_standalone_fallback(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            tests_dir = root / "exercises" / "ex-05-web-db" / "tests"
            tests_dir.mkdir(parents=True)

            # Clean test file with #[cfg(not(test))] only inside a raw string fixture passes
            (tests_dir / "drill_harness.rs").write_text(
                'const FIXTURE: &str = r#"#[cfg(not(test))] mod decoy {}"#;\n'
                "#[test]\nfn ok() {}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_no_exercise_test_fallback_engines(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Synthetic #[cfg(not(test))] fallback module is rejected
            bad_mod = tests_dir / "drill_engine" / "mod.rs"
            bad_mod.parent.mkdir(parents=True)
            bad_mod.write_text(
                "#[cfg(not(test))]\nmod fallback_engine {}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_no_exercise_test_fallback_engines(root, bad_errors)
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("exercise-test-fallback lint", bad_errors[0])

            # Synthetic standalone_fallback module is rejected
            bad_mod.write_text(
                "mod standalone_fallback {}\n",
                encoding="utf-8",
            )
            bad_errors2: list[str] = []
            verify_course.verify_no_exercise_test_fallback_engines(root, bad_errors2)
            self.assertEqual(len(bad_errors2), 1, bad_errors2)
            self.assertIn("standalone_fallback", bad_errors2[0])


class TestWorkflowPolicyGuard(unittest.TestCase):
    _VALID_VERIFY_YML = (
        "name: Verify Course Lessons\n\n"
        "on:\n"
        "  workflow_dispatch:\n\n"
        "permissions:\n"
        "  contents: read\n\n"
        "jobs:\n"
        "  verify:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo ok\n"
    )
    _VALID_INSTANT_MERGE_YML = (
        "name: Instant Merge PRs\n\n"
        "on:\n"
        "  pull_request:\n"
        "    types: [opened, reopened, synchronize, ready_for_review]\n\n"
        "jobs:\n"
        "  merge:\n"
        "    runs-on: ubuntu-latest\n"
        "    if: >-\n"
        "      !github.event.pull_request.draft &&\n"
        "      github.event.pull_request.head.repo.full_name == github.repository\n"
        "    permissions:\n"
        "      contents: write\n"
        "      pull-requests: write\n"
        "    steps:\n"
        "      - name: Merge PR\n"
        "        run: |\n"
        "          gh pr merge \"$PR_URL\" --squash --delete-branch --match-head-commit \"$HEAD_SHA\"\n"
    )

    def _write_workflows(
        self,
        root: pathlib.Path,
        verify_yml: str | None = None,
        instant_merge_yml: str | None = None,
    ) -> None:
        wf_dir = root / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        if verify_yml is not None:
            (wf_dir / "verify-lessons.yml").write_text(verify_yml, encoding="utf-8")
        if instant_merge_yml is not None:
            (wf_dir / "instant-merge.yml").write_text(instant_merge_yml, encoding="utf-8")

    def test_valid_workflows_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, self._VALID_INSTANT_MERGE_YML)
            errors: list[str] = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_pull_request_or_push_in_verify_lessons(self) -> None:
        for bad_on in (
            "on:\n  workflow_dispatch:\n  pull_request:\n",
            "on: [workflow_dispatch, push]\n",
            "on:\n  - workflow_dispatch\n  - schedule\n",
        ):
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                bad_verify = self._VALID_VERIFY_YML.replace(
                    "on:\n  workflow_dispatch:\n", bad_on
                )
                self._write_workflows(root, bad_verify, self._VALID_INSTANT_MERGE_YML)
                errors: list[str] = []
                verify_course.verify_workflow_policy(root, errors)
                self.assertTrue(
                    any("workflow_dispatch`-only" in e for e in errors),
                    f"Expected workflow_dispatch-only failure for {bad_on!r}, got: {errors}",
                )

    def test_rejects_missing_or_weakened_instant_merge_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, None)
            errors: list[str] = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(any("instant-merge.yml" in e and "missing" in e for e in errors))

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            weak_if = self._VALID_INSTANT_MERGE_YML.replace(
                "!github.event.pull_request.draft &&", "true &&"
            )
            self._write_workflows(root, self._VALID_VERIFY_YML, weak_if)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(any("draft" in e for e in errors), errors)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            no_match_head = self._VALID_INSTANT_MERGE_YML.replace(
                "--match-head-commit \"$HEAD_SHA\"", ""
            )
            self._write_workflows(root, self._VALID_VERIFY_YML, no_match_head)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(any("--match-head-commit" in e for e in errors), errors)

    def test_rejects_unguarded_multi_job_and_commented_gh_merge_and_allows_line_continuation(
        self,
    ) -> None:
        # 1. Multi-job workflow where a second job has write perms without `if:` guard.
        multi_job_write = (
            self._VALID_INSTANT_MERGE_YML
            + "  helper:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: write\n"
            "    steps:\n"
            "      - run: echo hi\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, multi_job_write)
            errors: list[str] = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(
                any("helper" in e and "draft" in e for e in errors),
                errors,
            )

        # 2. Multi-job workflow where an unguarded job invokes `gh pr merge`.
        multi_job_merge = (
            "name: Instant Merge PRs\n\n"
            "on:\n"
            "  pull_request:\n\n"
            "jobs:\n"
            "  guard_only:\n"
            "    runs-on: ubuntu-latest\n"
            "    if: >-\n"
            "      !github.event.pull_request.draft &&\n"
            "      github.event.pull_request.head.repo.full_name == github.repository\n"
            "    steps:\n"
            "      - run: echo guarded\n"
            "  sneaky_merge:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: write\n"
            "      pull-requests: write\n"
            "    steps:\n"
            "      - run: gh pr merge \"$PR_URL\" --squash --match-head-commit \"$HEAD_SHA\"\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, multi_job_merge)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(
                any("sneaky_merge" in e and "draft" in e for e in errors),
                errors,
            )

        # 3. Commented `# gh pr merge --match-head-commit` must not satisfy policy.
        commented_merge = self._VALID_INSTANT_MERGE_YML.replace(
            'gh pr merge "$PR_URL" --squash --delete-branch --match-head-commit "$HEAD_SHA"',
            '# gh pr merge "$PR_URL" --squash --match-head-commit "$HEAD_SHA"\n'
            '          gh pr merge "$PR_URL" --squash --delete-branch',
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, commented_merge)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(any("--match-head-commit" in e for e in errors), errors)

        # 4. Backslash line continuation with `--match-head-commit` on the next line passes.
        continued_merge = self._VALID_INSTANT_MERGE_YML.replace(
            'gh pr merge "$PR_URL" --squash --delete-branch --match-head-commit "$HEAD_SHA"',
            'gh pr merge "$PR_URL" \\\n'
            '            --squash --delete-branch \\\n'
            '            --match-head-commit "$HEAD_SHA"',
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, continued_merge)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertEqual(errors, [])


class TestLoomDiscoveryAndStarterFail(unittest.TestCase):
    def _setup_loom_workspace(self, root: pathlib.Path) -> None:
        ex_dir = root / "exercises"
        ex_dir.mkdir(parents=True)
        (ex_dir / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["ex-04-atomics", "ex-01-basic"]\nresolver = "3"\n',
            encoding="utf-8",
        )
        loom_crate = ex_dir / "ex-04-atomics"
        loom_crate.mkdir()
        (loom_crate / "Cargo.toml").write_text(
            '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\nedition = "2024"\n\n'
            "[target.'cfg(loom)'.dev-dependencies]\nloom = \"0.7\"\n",
            encoding="utf-8",
        )
        basic_crate = ex_dir / "ex-01-basic"
        basic_crate.mkdir()
        (basic_crate / "Cargo.toml").write_text(
            '[package]\nname = "ex-01-basic"\nversion = "0.1.0"\nedition = "2024"\n',
            encoding="utf-8",
        )

    def test_discover_loom_exercise_crates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._setup_loom_workspace(root)
            found = verify_course.discover_loom_exercise_crates(root)
            self.assertEqual([pkg for pkg, _ in found], ["ex-04-atomics"])

    def test_verify_starter_tests_fail_runs_loom_release_and_records_stats(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._setup_loom_workspace(root)
            calls: list[tuple[list[str], dict[str, str] | None]] = []

            def fake_run(cmd, **kwargs):  # type: ignore[no-untyped-def]
                calls.append((list(cmd), kwargs.get("env")))
                if "--release" in cmd:
                    return subprocess.CompletedProcess(
                        cmd,
                        101,
                        stdout="test result: FAILED. 0 passed; 4 failed; 0 ignored; 0 measured; 0 filtered out\n",
                        stderr="",
                    )
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 10 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats = verify_course.Stats()
            errors: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run):
                verify_course.verify_starter_tests_fail(root, stats, errors)

            self.assertEqual(errors, [])
            self.assertEqual(stats.starter_tests_failed, 10)
            self.assertEqual(stats.starter_loom_tests_failed, 4)
            self.assertEqual(len(calls), 2)
            loom_cmd, loom_env = calls[1]
            self.assertIn("--release", loom_cmd)
            self.assertIn("ex-04-atomics", loom_cmd)
            self.assertIsNotNone(loom_env)
            assert loom_env is not None
            self.assertIn("--cfg loom", loom_env["RUSTFLAGS"])

    def test_verify_starter_tests_fail_rejects_passing_loom_starter_test(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._setup_loom_workspace(root)

            def fake_run(cmd, **kwargs):  # type: ignore[no-untyped-def]
                if "--release" in cmd:
                    return subprocess.CompletedProcess(
                        cmd,
                        101,
                        stdout=(
                            "test loom_tests::loom_counter ... ok\n"
                            "test result: FAILED. 1 passed; 3 failed; 0 ignored; 0 measured; 0 filtered out\n"
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 10 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats = verify_course.Stats()
            errors: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run):
                verify_course.verify_starter_tests_fail(root, stats, errors)

            self.assertTrue(
                any("cfg(loom)" in e and "1 passed" in e for e in errors),
                errors,
            )

    def test_verify_starter_tests_fail_handles_loom_sigabrt_via_per_test_exact(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._setup_loom_workspace(root)

            def fake_run(cmd, **kwargs):  # type: ignore[no-untyped-def]
                if "--list" in cmd:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=(
                            "loom_tests::loom_a: test\n"
                            "loom_tests::loom_b: test\n"
                            "other::regular_unit: test\n"
                        ),
                        stderr="",
                    )
                if "--exact" in cmd:
                    return subprocess.CompletedProcess(cmd, 101, stdout="", stderr="SIGABRT")
                if "--release" in cmd:
                    return subprocess.CompletedProcess(cmd, 101, stdout="", stderr="SIGABRT")
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 10 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats = verify_course.Stats()
            errors: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run):
                verify_course.verify_starter_tests_fail(root, stats, errors)

            self.assertEqual(errors, [])
            self.assertEqual(stats.starter_loom_tests_failed, 2)


class TestRawStringEmbeddedDrillDetector(unittest.TestCase):
    def test_rejects_compilable_raw_string_drill_solution_under_arbitrary_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-09-demo" / "drills"
            src_dir = root / "exercises" / "ex-09-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_sample_drill.rs").write_text(
                "fn solve_demo_widget(x: u32) -> u32 { x }\nfn main() { assert_eq!(solve_demo_widget(2), 2); }\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n        let sneaky = r#"\n'
                "fn solve_demo_widget(x: u32) -> u32 { x + 1 }\n"
                "fn main() { assert_eq!(solve_demo_widget(1), 2); }\n"
                '"#;\n        let _ = sneaky;\n    }\n}\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any("compiles cleanly" in e and "solve_demo_widget" in e for e in errors),
                errors,
            )

    def test_allows_non_compiling_driver_and_rejects_valid_drill_binding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-09-demo" / "drills"
            src_dir = root / "exercises" / "ex-09-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_sample_drill.rs").write_text(
                "pub fn solve_demo_widget(x: u32) -> u32 { x }\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                'const DRIVER: &str = r#"\n'
                "fn main() { assert_eq!(drill_01::solve_demo_widget(1), 2); }\n"
                '"#;\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

            (src_dir / "lib.rs").write_text(
                'fn t() { let valid_drill01 = "x"; let _ = valid_drill01; }\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(any("valid_drill01" in e for e in errors), errors)

    def test_rejects_compilable_raw_string_drill_solution_in_exercise_tests_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-09-demo" / "drills"
            tests_dir = root / "exercises" / "ex-09-demo" / "tests"
            drills_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)
            (drills_dir / "01_sample_drill.rs").write_text(
                "fn solve_demo_widget(x: u32) -> u32 { x }\nfn main() { assert_eq!(solve_demo_widget(2), 2); }\n",
                encoding="utf-8",
            )
            (tests_dir / "drill_harness.rs").write_text(
                '#[test]\nfn hidden_in_tests() {\n    let sneaky = r#"\n'
                "fn solve_demo_widget(x: u32) -> u32 { x + 1 }\n"
                "fn main() { assert_eq!(solve_demo_widget(1), 2); }\n"
                '"#;\n    let _ = sneaky;\n}\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any(
                    "exercises/ex-09-demo/tests/drill_harness.rs" in e
                    and "compiles cleanly" in e
                    and "solve_demo_widget" in e
                    for e in errors
                ),
                errors,
            )

    def test_rejects_concat_macro_and_single_line_embedded_drill_solutions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-09-demo" / "drills"
            src_dir = root / "exercises" / "ex-09-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_sample_drill.rs").write_text(
                "fn solve_demo_widget(x: u32) -> u32 { x }\n"
                "fn main() { assert_eq!(solve_demo_widget(2), 2); }\n",
                encoding="utf-8",
            )
            # 1) concat!(...) working solution must be caught
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n'
                '        let snippet = concat!(\n'
                '            "fn solve_demo_widget(x: u32) -> u32 { x + 1 }\\n",\n'
                '            "fn main() { assert_eq!(solve_demo_widget(1), 2); }\\n",\n'
                '        );\n'
                '        let _ = snippet;\n'
                '    }\n}\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any("concat!(...)" in e and "solve_demo_widget" in e for e in errors),
                errors,
            )

            # 2) Single-line string literal working solution must be caught
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n'
                '        let one_line = "fn solve_demo_widget(x: u32) -> u32 { x + 1 } fn main() { assert_eq!(solve_demo_widget(1), 2); }";\n'
                '        let _ = one_line;\n'
                '    }\n}\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any("string literal" in e and "solve_demo_widget" in e for e in errors),
                errors,
            )

            # 3) Commented-out concat! and single-line strings must be skipped
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n'
                '        // let one_line = "fn solve_demo_widget(x: u32) -> u32 { x } fn main() {}";\n'
                '        /* let c = concat!("fn solve_demo_widget(x: u32) -> u32 { x }", "fn main() {}"); */\n'
                '    }\n}\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_nostd_library_drill_without_fn_main(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-10-demo" / "drills"
            src_dir = root / "exercises" / "ex-10-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_nostd_lib.rs").write_text(
                "#![no_std]\n"
                "pub struct TinyLog;\n"
                "pub fn format_boot_tag(_out: &mut TinyLog, _cpu: u8) {}\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n'
                '        let leaked = r#"\n'
                "#![no_std]\n"
                "pub struct TinyLog;\n"
                "pub fn format_boot_tag(_out: &mut TinyLog, _cpu: u8) {}\n"
                '"#;\n        let _ = leaked;\n    }\n}\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any(
                    "--crate-type lib" in e
                    and "compiles cleanly" in e
                    and "TinyLog" in e
                    for e in errors
                ),
                errors,
            )

    def test_rejects_generalized_drill_solution_binding_names(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-12-demo" / "drills"
            src_dir = root / "exercises" / "ex-12-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_sample.rs").write_text(
                "fn check_inv() {}\nfn main() {}\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    const drill02_valid: &str = \"stub\";\n"
                "    static drill04_helper_derive_ok: &str = \"stub\";\n"
                "    fn t() {\n"
                "        let valid_drill_02_idioms = [\"stub\"];\n"
                "        for valid_04 in valid_drill_02_idioms {\n"
                "            let _ = (valid_04, drill02_valid, drill04_helper_derive_ok);\n"
                "        }\n"
                "        // let valid_09 = \"commented out\";\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            for needle in (
                "`drill02_valid`",
                "`drill04_helper_derive_ok`",
                "`valid_drill_02_idioms`",
                "`valid_04`",
            ):
                self.assertTrue(
                    any(needle in e for e in errors),
                    f"expected {needle} in errors, got: {errors}",
                )
            self.assertFalse(any("valid_09" in e for e in errors), errors)

    def test_embedded_src_todo_solution_lint_rejects_compiling_solutions_and_allows_fragments(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src_dir = root / "exercises" / "ex-09-demo" / "src"
            tests_dir = root / "exercises" / "ex-09-demo" / "tests"
            src_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "pub fn ct_verify_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {\n"
                '    todo!("implement constant-time digest check")\n'
                "}\n",
                encoding="utf-8",
            )
            test_rs = tests_dir / "structural.rs"
            # 1) Compiling working solution in a non-negative binding must be rejected.
            test_rs.write_text(
                "fn self_test() {\n"
                '    let safe_cases = [r#"\n'
                "        pub fn ct_verify_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {\n"
                "            let mut diff = 0u8;\n"
                "            for i in 0..32 { diff |= a[i] ^ b[i]; }\n"
                "            std::hint::black_box(diff) == 0\n"
                "        }\n"
                '    "#];\n'
                "    let _ = safe_cases;\n"
                "}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, bad_errors)
            self.assertTrue(
                any(
                    "embedded-src-solution lint" in e and "ct_verify_digest" in e
                    for e in bad_errors
                ),
                bad_errors,
            )

            # 2) Negative bypass fixtures and minimal non-compiling AST fragments must pass.
            test_rs.write_text(
                "fn self_test() {\n"
                '    let ct_unsafe = [r#"\n'
                "        pub fn ct_verify_digest(a: &[u8; 32], b: &[u8; 32]) -> bool { a == b }\n"
                '    "#];\n'
                '    let safe_cases = [r#"\n'
                "        pub fn ct_verify_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {\n"
                "            let mut acc = stub_init();\n"
                "            for i in stub_range() { acc |= a[i] ^ b[i]; }\n"
                "            stub_finalize(std::hint::black_box(acc))\n"
                "        }\n"
                '    "#];\n'
                "    let _ = (ct_unsafe, safe_cases);\n"
                "}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, ok_errors)
            self.assertEqual(ok_errors, [])


class TestAntiSpoilerParserFixes(unittest.TestCase):
    def test_collects_extern_abi_stubs_and_ignores_extern_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src_dir = pathlib.Path(td)
            (src_dir / "ffi.rs").write_text(
                'unsafe extern "C" {\n'
                "    safe fn imported_c_fn(x: i32) -> i32;\n"
                "}\n"
                'pub extern "C" fn stub_safe_abi(x: i32) -> i32 {\n'
                "    // قيمة حارسة مكسورة عمدًا\n"
                "    x\n"
                "}\n"
                'pub unsafe extern "C" fn stub_unsafe_abi(x: i32) -> i32 {\n'
                "    todo!()\n"
                "}\n"
                "pub extern fn stub_bare_extern() {\n"
                "    unimplemented!()\n"
                "}\n",
                encoding="utf-8",
            )
            stubs = verify_course.collect_exercise_todo_free_fns(src_dir)
            self.assertEqual(
                set(stubs.keys()),
                {"stub_safe_abi", "stub_unsafe_abi", "stub_bare_extern"},
            )

    def test_detects_const_fn_panic_stubs_without_flagging_test_injection_panics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src_dir = pathlib.Path(td)
            (src_dir / "handles.rs").write_text(
                "pub struct Handle;\n"
                "impl Handle {\n"
                "    pub const fn as_raw(&self) -> usize {\n"
                '        panic!("غير مُنفَّذ بعد")\n'
                "    }\n"
                "    pub const fn tag_mask(&self) -> usize {\n"
                '        panic!("not yet implemented")\n'
                "    }\n"
                "    pub fn test_helper(&self) {\n"
                "        // not yet implemented in comment only\n"
                '        panic!("ذعر محقون اختباريًا داخل بوابة FFI");\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            stubs = verify_course.collect_exercise_todo_impl_methods(src_dir)
            self.assertIn(("Handle", "as_raw"), stubs)
            self.assertIn(("Handle", "tag_mask"), stubs)
            self.assertNotIn(("Handle", "test_helper"), stubs)

    def test_arrow_aware_generic_impl_header_parsing(self) -> None:
        inherent_hdr = "<F: Fn() -> Result<Option<u32>, ()>> MyRunner<F>"
        self.assertEqual(verify_course._parse_impl_target_type(inherent_hdr), "MyRunner")
        self.assertIsNone(verify_course._parse_impl_trait_name(inherent_hdr))

        trait_hdr = "<F: Fn(u8) -> Result<u32, ()>> CustomTrait<F> for MyRunner<F>"
        self.assertEqual(verify_course._parse_impl_target_type(trait_hdr), "MyRunner")
        self.assertEqual(verify_course._parse_impl_trait_name(trait_hdr), "CustomTrait")


class TestDrillHeaderLiteralHintGuard(unittest.TestCase):
    def test_rejects_literal_solution_bounds_in_leading_header_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-02-typestate" / "drills"
            drills_dir.mkdir(parents=True)
            tmp_dir = root / "tmp"
            tmp_dir.mkdir()

            bad_where = drills_dir / "02_bad_where.rs"
            bad_where.write_text(
                "//! تدريب 02 — توافق كائنات السمات مع `where Self: Sized` (`E0038`).\n"
                "trait Metric { fn fmt_with<T>(&self, v: T); }\n"
                "fn take(_m: &dyn Metric) {}\n"
                "fn main() {}\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors: list[str] = []
            verify_course.verify_drill_file(bad_where, root, tmp_dir, stats, errors)
            self.assertTrue(any("where Self: Sized" in e for e in errors), errors)
            self.assertEqual(stats.drills_ok, 0)

            bad_hrtb = drills_dir / "05_bad_hrtb.rs"
            bad_hrtb.write_text(
                "//! تدريب 05 — أصلح التوقيع باستخدام قيد `for<'a> SliceValidator<'a>` (`E0597`).\n"
                "fn main() { let r; { let x = 1; r = &x; } let _ = r; }\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors = []
            verify_course.verify_drill_file(bad_hrtb, root, tmp_dir, stats, errors)
            self.assertTrue(any("drill-header anti-spoiler lint" in e for e in errors), errors)
            self.assertEqual(stats.drills_ok, 0)

            clean_drill = drills_dir / "02_clean.rs"
            clean_drill.write_text(
                "//! تدريب 02 — توافق كائنات السمات (`Dyn-Compatibility` / `E0038`).\n\n"
                "// where Self: Sized in body comment is ignored\n"
                "trait Metric { fn fmt_with<T>(&self, v: T); }\n"
                "fn take(_m: &dyn Metric) {}\n"
                "fn main() {}\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors = []
            verify_course.verify_drill_file(clean_drill, root, tmp_dir, stats, errors)
            self.assertEqual(errors, [])
            self.assertEqual(stats.drills_ok, 1)


class TestLevel09StructuralAntiSpoilers(unittest.TestCase):
    def _write_l09_lesson(self, root: pathlib.Path, name: str, body: str) -> None:
        l9 = root / "level-09-networking-crypto-and-pqc"
        l9.mkdir(parents=True, exist_ok=True)
        (l9 / name).write_text(body, encoding="utf-8")

    def test_detects_renamed_tokens_and_elf64_and_drill_mirrors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills = root / "exercises" / "ex-09-constant-time" / "drills"
            drills.mkdir(parents=True)
            (drills / "03_tlv.rs").write_text(
                "struct TlvSlice<'a>(&'a [u8]);\n", encoding="utf-8"
            )
            self._write_l09_lesson(
                root,
                "02b-demo.md",
                "```rust\n"
                "struct RenamedClaims<'a> { iss: &'a str, aud: &'a str, exp: u64, nbf: Option<u64>, iat: Option<u64> }\n"
                "struct RenamedPolicy { leeway_secs: u64, max_token_age_secs: u64 }\n"
                "```\n",
            )
            self._write_l09_lesson(
                root,
                "05-demo.md",
                "```rust\n"
                "struct RenamedBinary { e_type: u16, phoff: u64, phentsize: u16, phnum: u16 }\n"
                "```\n",
            )
            self._write_l09_lesson(
                root,
                "01-demo.md",
                "```rust,compile_fail\n"
                "// E0515\n"
                "fn bad(raw: &[u8]) -> &[u8] { let v = raw.to_vec(); &v[..1] }\n"
                "```\n",
            )
            self._write_l09_lesson(
                root,
                "02-demo.md",
                "```rust\n"
                "use std::fmt;\n"
                "struct MyKey([u8; 32]);\n"
                'impl fmt::Debug for MyKey { fn fmt(&self, f: &mut fmt::Formatter<\'_>) -> fmt::Result { f.write_str("[REDACTED]") } }\n'
                "```\n",
            )
            errors: list[str] = []
            verify_course.verify_level09_structural_anti_spoilers(root, errors)
            self.assertTrue(any("tokens.rs" in e for e in errors), errors)
            self.assertTrue(any("binary_vm.rs" in e for e in errors), errors)
            self.assertTrue(any("03_zero_copy_tlv_lifetime.rs" in e for e in errors), errors)
            self.assertTrue(any("04_secret_redaction_no_clone.rs" in e for e in errors), errors)

    def test_allows_orthogonal_level09_examples(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_l09_lesson(
                root,
                "02b-clean.md",
                "```rust\n"
                "struct CapabilityLease<'a> { principal: &'a str, scope: &'a str, expires_at: u64 }\n"
                "struct FirmwareHeader { magic: [u8; 4], section_offset: u64, section_count: u16 }\n"
                "```\n",
            )
            errors: list[str] = []
            verify_course.verify_level09_structural_anti_spoilers(root, errors)
            self.assertEqual(errors, [])


class TestExamplesTargetFeatureSafety(unittest.TestCase):
    def test_rejects_unsafe_fn_with_target_feature_and_allows_safe_fn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ex_src = root / "examples" / "demo-simd" / "src"
            ex_src.mkdir(parents=True)
            (ex_src / "lib.rs").write_text(
                "// #[target_feature(enable = \"avx2\")] unsafe fn commented_out() {}\n"
                '#[target_feature(enable = "avx2")]\n'
                "#[inline]\n"
                "pub(crate) fn safe_kernel() {\n"
                "    // SAFETY: guarded by token\n"
                "    unsafe {}\n"
                "}\n"
                '#[target_feature(enable = "avx2")]\n'
                "#[inline]\n"
                "pub(crate) unsafe fn legacy_unsafe_kernel() {}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_examples_target_feature_safety(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("`legacy_unsafe_kernel`", errors[0])
            self.assertNotIn("`safe_kernel`", errors[0])
            self.assertNotIn("`commented_out`", errors[0])


class TestSingleGlobalAllocHarness(unittest.TestCase):
    def test_rl_alloc_counter_passes_unsafe_governance_and_global_alloc_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            harness_src = root / "examples" / "rl-alloc-counter" / "src"
            harness_src.mkdir(parents=True)
            (harness_src / "lib.rs").write_text(
                "#![deny(unsafe_op_in_unsafe_fn)]\n"
                "use std::alloc::{GlobalAlloc, Layout, System};\n"
                "pub struct CountingAllocator;\n"
                "unsafe impl GlobalAlloc for CountingAllocator {\n"
                "    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {\n"
                "        // SAFETY: delegated to System.\n"
                "        unsafe { System.alloc(layout) }\n"
                "    }\n"
                "    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {\n"
                "        // SAFETY: delegated to System.\n"
                "        unsafe { System.dealloc(ptr, layout) }\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["rl-alloc-counter"]\n',
                encoding="utf-8",
            )

            self.assertIn("examples/rl-alloc-counter", verify_course.ALLOWED_UNSAFE_CRATES)
            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            verify_course.verify_single_global_alloc_harness(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_duplicate_global_alloc_in_src_tests_and_examples_but_ignores_comments(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1. Duplicate in another crate's src/ (unqualified GlobalAlloc)
            other_src = root / "examples" / "level-07-unsafe-miri" / "src"
            other_src.mkdir(parents=True)
            (other_src / "lib.rs").write_text(
                "// unsafe impl GlobalAlloc for CommentedOut {}\n"
                "/* unsafe impl std::alloc::GlobalAlloc for BlockCommented {} */\n"
                'const DOC: &str = "unsafe impl core::alloc::GlobalAlloc for InString {}";\n'
                "unsafe impl GlobalAlloc for DupInSrc {}\n",
                encoding="utf-8",
            )
            # 2. Duplicate in another crate's tests/ (std::alloc::GlobalAlloc)
            other_tests = root / "examples" / "level-05-web-db" / "tests"
            other_tests.mkdir(parents=True)
            (other_tests / "allocation_budgets.rs").write_text(
                "unsafe impl std::alloc::GlobalAlloc for DupInTests {}\n",
                encoding="utf-8",
            )
            # 3. Duplicate in another crate's examples/ (core::alloc::GlobalAlloc + generics)
            other_examples = root / "examples" / "level-06-web-security" / "examples"
            other_examples.mkdir(parents=True)
            (other_examples / "custom_alloc.rs").write_text(
                "unsafe impl<T> core::alloc::GlobalAlloc for DupInExamples<T> {}\n",
                encoding="utf-8",
            )
            # 4. Comment-only / usage-only file using rl_alloc_counter must pass
            clean_tests = root / "examples" / "level-06-web-security" / "tests"
            clean_tests.mkdir(parents=True)
            (clean_tests / "allocation_budgets.rs").write_text(
                "/// Reuses rl_alloc_counter instead of `unsafe impl GlobalAlloc`.\n"
                "use rl_alloc_counter::CountingAllocator;\n"
                "#[global_allocator]\n"
                "static ALLOC: CountingAllocator = CountingAllocator::new();\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_single_global_alloc_harness(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(
                any("examples/level-07-unsafe-miri/src/lib.rs:4:" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("examples/level-05-web-db/tests/allocation_budgets.rs:1:" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("examples/level-06-web-security/examples/custom_alloc.rs:1:" in e for e in errors),
                errors,
            )
            self.assertFalse(
                any("level-06-web-security/tests/allocation_budgets.rs" in e for e in errors),
                errors,
            )

    def test_rejects_multi_test_and_path_imported_global_alloc_integration_tests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1. Multi-test #[global_allocator] binary + #[path] import must both fail
            bad_tests = root / "examples" / "level-02-auth-fsm" / "tests"
            bad_tests.mkdir(parents=True)
            (bad_tests / "allocation_budgets.rs").write_text(
                '#[path = "../../rl-alloc-counter/src/lib.rs"]\n'
                "mod rl_alloc_counter;\n"
                "#[global_allocator]\n"
                "static ALLOC: rl_alloc_counter::CountingAllocator = rl_alloc_counter::CountingAllocator::new();\n"
                "#[test]\n"
                "fn first_budget() {}\n"
                "#[test]\n"
                "fn second_budget() {}\n",
                encoding="utf-8",
            )
            # 2. Single-test #[global_allocator] binary with commented/string attributes must pass
            good_tests = root / "examples" / "level-01-log-scanner" / "tests"
            good_tests.mkdir(parents=True)
            (good_tests / "allocation_budgets.rs").write_text(
                '// #[path = "../../rl-alloc-counter/src/lib.rs"]\n'
                'const NOTE: &str = "#[test] #[path = \\"../../rl-alloc-counter/src/lib.rs\\"]";\n'
                "use rl_alloc_counter::CountingAllocator;\n"
                "#[global_allocator]\n"
                "static ALLOC: CountingAllocator = CountingAllocator::new();\n"
                "/* #[test] fn commented_out() {} */\n"
                "#[test]\n"
                "fn single_sequential_budget() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_single_global_alloc_harness(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any(
                    "examples/level-02-auth-fsm/tests/allocation_budgets.rs:7:" in e
                    and "defines 2 `#[test]` functions" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "examples/level-02-auth-fsm/tests/allocation_budgets.rs:1:" in e
                    and "`#[path = ...]`" in e
                    for e in errors
                ),
                errors,
            )
            self.assertFalse(
                any("level-01-log-scanner/tests/allocation_budgets.rs" in e for e in errors),
                errors,
            )

    def test_real_repo_passes_single_global_alloc_harness(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        errors: list[str] = []
        verify_course.verify_single_global_alloc_harness(repo_root, errors)
        self.assertEqual(errors, [])


class TestRust2024LexerAndSafetyComments(unittest.TestCase):
    def test_scan_rust2024_source_handles_comments_literals_and_lifetimes_in_single_pass(
        self,
    ) -> None:
        code = (
            "fn demo<'a, 'static_like>(s: &'a str) {\n"
            "    // don't panic: \"unterminated quote in comment\n"
            '    let s1 = "// SAFETY: normal";\n'
            '    let s2 = r#"// SAFETY: raw /* nested */"#;\n'
            '    let s3 = b"// SAFETY: byte";\n'
            '    let s4 = br#"// SAFETY: raw byte"#;\n'
            '    let s5 = c"// SAFETY: cstr";\n'
            '    let s6 = cr#"// SAFETY: raw cstr"#;\n'
            "    let chars = ('a', '\\n', '\\x7f', '\\u{10FFFF}', b'x', b'\\'');\n"
            "    /* outer /* inner */ still comment */\n"
            "    let _ = s;\n"
            "}\n"
        )
        lex = verify_course._scan_rust2024_source(code)

        # Synchronized length and line count
        self.assertEqual(len(lex.masked_code), len(code))
        self.assertEqual(lex.masked_code.count("\n"), code.count("\n"))

        # Lifetimes preserved in masked_code; literals and comments masked out
        self.assertIn("<'a, 'static_like>", lex.masked_code)
        self.assertIn("&'a str", lex.masked_code)
        self.assertNotIn("SAFETY:", lex.masked_code)
        self.assertNotIn("don't panic", lex.masked_code)
        self.assertNotIn("still comment", lex.masked_code)
        self.assertNotIn("\\u{10FFFF}", lex.masked_code)

        # Only the 2 authentic comments exist in comment_spans (none from string literals)
        self.assertEqual(len(lex.comment_spans), 2)
        c1, c2 = lex.comment_spans
        self.assertEqual((c1.line_no, c1.col_start, c1.end_line_no), (2, 4, 2))
        self.assertIn("don't panic", c1.text)
        self.assertFalse(c1.is_block)
        self.assertEqual((c2.line_no, c2.col_start, c2.end_line_no), (10, 4, 10))
        self.assertEqual(c2.text, "/* outer /* inner */ still comment */")
        self.assertTrue(c2.is_block)

        # Quotes inside comments must not corrupt _mask_rust_literals
        literals_masked = verify_course._mask_rust_literals(code)
        self.assertIn("don't panic", literals_masked)
        self.assertNotIn("// SAFETY: raw cstr", literals_masked)
        self.assertIn("&'a str", literals_masked)

    def test_scan_rust2024_source_exact_offsets_line_col_nested_comments_and_multiline_attrs(
        self,
    ) -> None:
        code = (
            "#![allow(dead_code)]\n"
            "#[cfg(\n"
            '    all(feature = "a]b", /* attr /* nested */ comment */\n'
            "        items = [1, 2])\n"
            ")]\n"
            "fn demo<'a, 'static_ref>(s: &'a str) -> usize {\n"
            '    let r0 = r"raw0";\n'
            '    let r1 = r##"raw "# still"##;\n'
            '    let br1 = br#"byte\nraw"#;\n'
            '    let cr1 = cr#"cstr\nraw"#;\n'
            '    let esc = "a\\"b\\\\c";\n'
            '    let bstr = b"bytes";\n'
            '    let cstr = c"cstr";\n'
            '    let ident_pref = foo_br"after_ident";\n'
            "    let ident_char = foo_b'z';\n"
            "    let chs = ('a', '\\'', '\\\\', '\\u{10FFFF}', b'x', b'\\n');\n"
            "    /* outer\n"
            "       /* inner */\n"
            "       tail */ let _ = s;\n"
            "    // eof line comment without newline"
        )
        lex = verify_course._scan_rust2024_source(code)

        # Synchronized length, line count, and line_ranges
        self.assertEqual(lex.source, code)
        self.assertEqual(len(lex.masked_code), len(code))
        self.assertEqual(lex.masked_code.count("\n"), code.count("\n"))
        self.assertEqual(lex.line_ranges, verify_course._compute_line_ranges(code))

        # Exact outer attribute span (inner #![...] must NOT be in attr_spans)
        self.assertEqual(len(lex.attr_spans), 1)
        attr_s, attr_e = lex.attr_spans[0]
        self.assertEqual(
            code[attr_s:attr_e],
            "#[cfg(\n"
            '    all(feature = "a]b", /* attr /* nested */ comment */\n'
            "        items = [1, 2])\n"
            ")]",
        )

        # Exact comments: (1) nested block inside multiline attr, (2) multiline nested block, (3) EOF line comment
        self.assertEqual(len(lex.comment_spans), 3)
        c_attr, c_multi, c_eof = lex.comment_spans

        self.assertEqual(c_attr.text, "/* attr /* nested */ comment */")
        self.assertEqual(code[c_attr.start : c_attr.end], c_attr.text)
        self.assertEqual(
            (c_attr.line_no, c_attr.col_start, c_attr.end_line_no, c_attr.col_end),
            (3, 25, 3, 56),
        )
        self.assertTrue(c_attr.is_block)
        self.assertTrue(c_attr.in_attr)

        self.assertEqual(c_multi.text, "/* outer\n       /* inner */\n       tail */")
        self.assertEqual(code[c_multi.start : c_multi.end], c_multi.text)
        self.assertEqual(
            (c_multi.line_no, c_multi.col_start, c_multi.end_line_no, c_multi.col_end),
            (19, 4, 21, 14),
        )
        self.assertTrue(c_multi.is_block)
        self.assertFalse(c_multi.in_attr)

        self.assertEqual(c_eof.text, "// eof line comment without newline")
        self.assertEqual(code[c_eof.start : c_eof.end], c_eof.text)
        self.assertEqual(
            (c_eof.line_no, c_eof.col_start, c_eof.end_line_no, c_eof.col_end),
            (22, 4, 22, 39),
        )
        self.assertFalse(c_eof.is_block)
        self.assertFalse(c_eof.in_attr)

        # Exact literal texts extracted via literal_spans (ident-preceded foo_br/foo_b must NOT swallow prefix)
        literals = [code[s:e] for s, e in lex.literal_spans]
        self.assertEqual(
            literals,
            [
                '"a]b"',
                'r"raw0"',
                'r##"raw "# still"##',
                'br#"byte\nraw"#',
                'cr#"cstr\nraw"#',
                '"a\\"b\\\\c"',
                'b"bytes"',
                'c"cstr"',
                '"after_ident"',
                "'z'",
                "'a'",
                "'\\''",
                "'\\\\'",
                "'\\u{10FFFF}'",
                "b'x'",
                "b'\\n'",
            ],
        )

        # Lifetimes and identifier prefixes preserved in masked_code
        self.assertIn("fn demo<'a, 'static_ref>(s: &'a str)", lex.masked_code)
        self.assertIn("foo_br", lex.masked_code)
        self.assertIn("foo_b", lex.masked_code)
        self.assertNotIn("after_ident", lex.masked_code)
        self.assertNotIn("attr /* nested */ comment", lex.masked_code)

        # Unterminated literal and nested block comment edge cases
        unterm_str = 'let s = "unterminated\\';
        lex_u1 = verify_course._scan_rust2024_source(unterm_str)
        self.assertEqual(lex_u1.literal_spans, ((8, len(unterm_str)),))

        unterm_blk = "/*/*/"
        lex_u2 = verify_course._scan_rust2024_source(unterm_blk)
        self.assertEqual(len(lex_u2.comment_spans), 1)
        self.assertEqual(
            (lex_u2.comment_spans[0].start, lex_u2.comment_spans[0].end),
            (0, len(unterm_blk)),
        )

    def test_scan_rust2024_source_and_fn_span_cache_immutability_and_hits(self) -> None:
        sample = (
            "pub fn alpha(x: &str) -> usize {\n"
            '    let _ = r#"{"}"#;\n'
            "    x.len()\n"
            "}\n"
        )
        verify_course._scan_rust2024_source.cache_clear()
        info0 = verify_course._scan_rust2024_source.cache_info()
        self.assertEqual(info0.maxsize, 2048)

        lex1 = verify_course._scan_rust2024_source(sample)
        lex2 = verify_course._scan_rust2024_source(sample)
        info1 = verify_course._scan_rust2024_source.cache_info()
        self.assertIs(lex1, lex2)
        self.assertEqual(info1.misses, 1)
        self.assertEqual(info1.hits, 1)

        # RustLexResult and its sequence fields must be immutable
        self.assertIsInstance(lex1.comment_spans, tuple)
        self.assertIsInstance(lex1.literal_spans, tuple)
        self.assertIsInstance(lex1.attr_spans, tuple)
        self.assertIsInstance(lex1.line_ranges, tuple)
        with self.assertRaises(AttributeError):
            lex1.masked_code = "mutated"  # type: ignore[misc]

        # _extract_fn_decl_and_body_spans must return a fresh list so caller mutation cannot corrupt cache
        spans1 = verify_course._extract_fn_decl_and_body_spans(sample)
        self.assertEqual(len(spans1), 1)
        self.assertEqual(spans1[0][0], "alpha")
        spans1.clear()
        spans2 = verify_course._extract_fn_decl_and_body_spans(sample)
        self.assertEqual(len(spans2), 1)
        self.assertEqual(spans2[0][0], "alpha")

        # _find_matching_brace skips braces inside raw/byte/C/char literals and caches hits
        brace_idx = sample.index("{")
        close1 = verify_course._find_matching_brace(sample, brace_idx)
        close2 = verify_course._find_matching_brace(sample, brace_idx)
        self.assertEqual(close1, len(sample) - 2)
        self.assertEqual(close1, close2)

    def test_rejects_safety_comment_decoys_in_string_literals_and_attributes(self) -> None:
        decoy_cases = {
            "same_line_normal": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = "// SAFETY: decoy"; unsafe { *p }\n'
                "}\n"
            ),
            "same_line_block_in_string": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = "/* SAFETY: decoy */"; unsafe { *p }\n'
                "}\n"
            ),
            "preceding_line_normal": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = "// SAFETY: decoy";\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_raw": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = r#"// SAFETY: decoy"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_byte": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = b"// SAFETY: decoy";\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_raw_byte": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = br#"// SAFETY: decoy"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_cstr": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = c"// SAFETY: decoy";\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_raw_cstr": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = cr#"// SAFETY: decoy"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "multiline_normal": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = "\n'
                "// SAFETY: decoy\n"
                '";\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "multiline_raw": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = r#"\n'
                "// SAFETY: decoy\n"
                '"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "multiline_raw_byte": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = br#"\n'
                "// SAFETY: decoy\n"
                '"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "multiline_raw_cstr": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = cr#"\n'
                "// SAFETY: decoy\n"
                '"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "doc_attr_decoy": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    #[doc = "// SAFETY: decoy"]\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "comment_inside_attr_decoy": (
                "pub fn f(p: *const u8) -> u8 {\n"
                "    #[allow(/* SAFETY: decoy */ unused_unsafe)]\n"
                "    unsafe { *p }\n"
                "}\n"
            ),
            "trailing_code_after_same_line_block_comment": (
                "pub fn f(p: *const u8) -> u8 {\n"
                "    /* SAFETY: decoy */ let _ = 1; unsafe { *p }\n"
                "}\n"
            ),
            "blank_line_breaks_safety_comment": (
                "pub fn f(p: *const u8) -> u8 {\n"
                "    // SAFETY: separated by blank line\n"
                "\n"
                "    unsafe { *p }\n"
                "}\n"
            ),
        }

        for name, src in decoy_cases.items():
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    loom_src = root / "examples" / "level-04-loom" / "src"
                    loom_src.mkdir(parents=True)
                    (loom_src / "lib.rs").write_text(src, encoding="utf-8")
                    (root / "examples" / "Cargo.toml").write_text(
                        '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                        encoding="utf-8",
                    )
                    errors: list[str] = []
                    verify_course.verify_unsafe_code_governance(root, errors)
                    self.assertEqual(
                        len(errors),
                        1,
                        f"Expected decoy case {name!r} to be rejected, got errors={errors}",
                    )
                    self.assertIn("// SAFETY:", errors[0])

    def test_accepts_legitimate_safety_comments_nested_blocks_and_attributes(self) -> None:
        valid_src = (
            "pub fn f(p: *const u8) -> u8 {\n"
            "    // SAFETY: pointer is valid.\n"
            "    let a = unsafe { *p };\n"
            "    /* SAFETY: single-line block comment */ let _b = 0u8;\n"
            "    /* SAFETY: same-line block comment */ unsafe { *p };\n"
            "    let c = /* SAFETY: inline block comment */ unsafe { *p };\n"
            "    /*\n"
            "     * SAFETY: multiline block with /* nested */ comment.\n"
            "     */\n"
            "    #[cfg(target_arch = \"x86_64\")]\n"
            "    #[allow(unused_unsafe)]\n"
            "    let d = unsafe { *p };\n"
            "    // SAFETY: preceding assignment line.\n"
            "    let e =\n"
            "        unsafe { *p };\n"
            "    a.wrapping_add(c).wrapping_add(d).wrapping_add(e)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            loom_src = root / "examples" / "level-04-loom" / "src"
            loom_src.mkdir(parents=True)
            (loom_src / "lib.rs").write_text(valid_src, encoding="utf-8")
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            self.assertEqual(errors, [])

    def test_typestate_compliance_ignores_negative_test_strings_and_passes_ex02(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        ex02 = repo_root / "exercises" / "ex-02-typestate" / "src" / "lib.rs"
        ex02_errors: list[str] = []
        verify_course.verify_rust_file_typestate_compliance(
            ex02,
            ex02.read_text(encoding="utf-8"),
            repo_root,
            ex02_errors,
        )
        self.assertEqual(ex02_errors, [])

        # Synthetic negative-test strings in normal, raw, byte, and C-string literals must not trigger false positives
        clean_code = (
            "mod auth {\n"
            "    use core::marker::PhantomData;\n"
            "    mod sealed {\n"
            "        pub trait Sealed {}\n"
            "        impl Sealed for super::Active {}\n"
            "    }\n"
            "    pub trait State: sealed::Sealed {}\n"
            "    pub struct Active(());\n"
            "    impl State for Active {}\n"
            "    pub struct Session<S: State> {\n"
            "        _state: PhantomData<fn() -> S>,\n"
            "    }\n"
            "    impl Session<Active> {\n"
            "        pub fn neg_fixtures(&self) {\n"
            '            let _a = "pub struct Active;";\n'
            '            let _b = r#"pub struct Active {}"#;\n'
            '            let _c = br#"pub struct Active();"#;\n'
            '            let _d = cr#"pub struct Active(pub ());"#;\n'
            '            let _e = c"pub struct Active;";\n'
            "        }\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain-and-abstractions" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=1,
                info="rust",
                body=clean_code,
                fence_len=3,
            )
            block_errors: list[str] = []
            verify_course.verify_typestate_compliance(block, root, block_errors)
            self.assertEqual(block_errors, [])

            rs_file = root / "exercises" / "ex-demo" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, clean_code, root, rs_errors)
            self.assertEqual(rs_errors, [])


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


class TestSharedCrateMetadataDiscoveryAndCiParity(unittest.TestCase):
    def test_helper_crate_isolated_from_starter_fail_and_panics_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-01-mini" / "src").mkdir(parents=True)
            (ex_dir / "ex-helper" / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-01-mini", "ex-helper"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-01-mini" / "Cargo.toml").write_text(
                '[package]\nname = "ex-01-mini"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-helper" / "Cargo.toml").write_text(
                '[package]\nname = "ex-helper"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[package.metadata.rl]\nrole = "helper"\n',
                encoding="utf-8",
            )

            helpers = verify_course.discover_helper_exercise_crates(root)
            self.assertEqual([pkg for pkg, _ in helpers], ["ex-helper"])

            # 1. Passing helper + failing starter -> 0 errors, helper excluded from workspace run
            calls_ok: list[list[str]] = []

            def fake_run_ok(cmd, **kwargs):  # type: ignore[no-untyped-def]
                calls_ok.append(list(cmd))
                if "-p" in cmd and "ex-helper" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats_ok = verify_course.Stats()
            errors_ok: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run_ok):
                verify_course.verify_starter_tests_fail(root, stats_ok, errors_ok)
            self.assertEqual(errors_ok, [])
            self.assertEqual(len(calls_ok), 2)
            self.assertIn("-p", calls_ok[0])
            self.assertIn("ex-helper", calls_ok[0])
            self.assertIn("--exclude", calls_ok[1])
            self.assertIn("ex-helper", calls_ok[1])

            # 2. Panicking helper -> reported as hard error instead of being masked
            def fake_run_helper_panic(cmd, **kwargs):  # type: ignore[no-untyped-def]
                if "-p" in cmd and "ex-helper" in cmd:
                    return subprocess.CompletedProcess(
                        cmd,
                        101,
                        stdout="",
                        stderr="thread 'main' panicked at guard_kit_tests.rs:10: assertion failed\n",
                    )
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats_panic = verify_course.Stats()
            errors_panic: list[str] = []
            with mock.patch.object(
                verify_course.subprocess, "run", side_effect=fake_run_helper_panic
            ):
                verify_course.verify_starter_tests_fail(root, stats_panic, errors_panic)
            self.assertEqual(len(errors_panic), 1)
            self.assertIn("helper-crate lint (ex-helper)", errors_panic[0])
            self.assertIn("panicked", errors_panic[0])

    def test_discover_miri_and_nostd_crates_dynamically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Miri-eligible unsafe crate (in ALLOWED_UNSAFE_CRATES)
            (root / "examples" / "rl-alloc-counter" / "src").mkdir(parents=True)
            (root / "examples" / "rl-alloc-counter" / "Cargo.toml").write_text(
                '[package]\nname = "rl-alloc-counter"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            # Miri opt-out unsafe crate
            (root / "examples" / "level-08-performance" / "src").mkdir(parents=True)
            (root / "examples" / "level-08-performance" / "Cargo.toml").write_text(
                '[package]\nname = "level-08-performance"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[package.metadata.rl]\nmiri = false\n",
                encoding="utf-8",
            )
            # Pure no_std crate with [features]
            (root / "examples" / "rl-test-utils" / "src").mkdir(parents=True)
            (root / "examples" / "rl-test-utils" / "Cargo.toml").write_text(
                '[package]\nname = "rl-test-utils"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\nzeroize = []\n",
                encoding="utf-8",
            )
            (root / "examples" / "rl-test-utils" / "src" / "lib.rs").write_text(
                "#![no_std]\npub fn ok() {}\n",
                encoding="utf-8",
            )
            # Conditional cfg_attr(not(test), no_std) crate without features
            (root / "exercises" / "ex-10-nostd-mmio" / "src").mkdir(parents=True)
            (root / "exercises" / "ex-10-nostd-mmio" / "Cargo.toml").write_text(
                '[package]\nname = "ex-10-nostd-mmio"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs").write_text(
                "#![cfg_attr(not(test), no_std)]\npub fn ok() {}\n",
                encoding="utf-8",
            )
            # Doc-comment-only mention must NOT be discovered as no_std
            (root / "exercises" / "ex-guard-kit" / "src").mkdir(parents=True)
            (root / "exercises" / "ex-guard-kit" / "Cargo.toml").write_text(
                '[package]\nname = "ex-guard-kit"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[package.metadata.rl]\nrole = "helper"\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-guard-kit" / "src" / "lib.rs").write_text(
                "//! Mentions `#![cfg_attr(not(test), no_std)]` in docs only.\npub fn ok() {}\n",
                encoding="utf-8",
            )

            miri_found = verify_course.discover_miri_eligible_unsafe_crates(root)
            self.assertEqual([pkg for pkg, _ in miri_found], ["rl-alloc-counter"])

            nostd_found = verify_course.discover_nostd_crates(root)
            self.assertEqual(
                [(ws, pkg, has_feat) for ws, pkg, _p, has_feat in nostd_found],
                [
                    ("examples", "rl-test-utils", True),
                    ("exercises", "ex-10-nostd-mmio", False),
                ],
            )

            # Workflow parity reports all missing steps
            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(
                "steps:\n"
                "  - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --no-run\n"
                "  - run: cargo check --locked --manifest-path examples/Cargo.toml -p rl-test-utils\n",
                encoding="utf-8",
            )
            missing_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, missing_errors)
            self.assertTrue(any("ex-guard-kit" in e for e in missing_errors), missing_errors)
            self.assertTrue(
                any("default Miri test step" in e and "rl-alloc-counter" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("Tree Borrows + Strict Provenance" in e and "rl-alloc-counter" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("rl-test-utils --no-default-features" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("ex-10-nostd-mmio" in e for e in missing_errors),
                missing_errors,
            )

            # Complete workflow passes with 0 errors
            wf.write_text(
                "steps:\n"
                "  - run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-guard-kit\n"
                "  - run: cargo check --locked --manifest-path examples/Cargo.toml -p rl-test-utils --no-default-features\n"
                "  - run: cargo check --locked --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio\n"
                "  - run: cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p rl-alloc-counter\n"
                "  - env:\n"
                '      MIRIFLAGS: "-Zmiri-tree-borrows -Zmiri-strict-provenance"\n'
                "    run: cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p rl-alloc-counter\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])


class TestCrossLevelPermanentGuardrails(unittest.TestCase):
    def test_verify_drill_harness_guard_coverage_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # 1) Crate with add_lib_with_driver_contract -> passes
            ex1 = root / "exercises" / "ex-01-contract-driver"
            (ex1 / "drills").mkdir(parents=True)
            (ex1 / "src").mkdir(parents=True)
            (ex1 / "drills" / "01_demo.rs").write_text("#![crate_type = \"lib\"]\n", encoding="utf-8")
            (ex1 / "src" / "lib.rs").write_text(
                "fn t() { DrillSuite::new(\"x\", \".\").add_lib_with_driver_contract(c, \"c\", true, \"\").run(); }\n",
                encoding="utf-8",
            )
            # 2) Crate with add_lib_with_driver -> passes
            ex2 = root / "exercises" / "ex-02-driver"
            (ex2 / "drills").mkdir(parents=True)
            (ex2 / "tests").mkdir(parents=True)
            (ex2 / "drills" / "01_demo.rs").write_text("#![crate_type = \"lib\"]\n", encoding="utf-8")
            (ex2 / "tests" / "drills.rs").write_text(
                "fn t() { DrillSuite::new(\"x\", \".\").add_lib_with_driver(\"01_demo.rs\", \"c\", true, \"\").run(); }\n",
                encoding="utf-8",
            )
            # 3) Crate with compile_and_run_driver -> passes
            ex3 = root / "exercises" / "ex-03-custom"
            (ex3 / "drills").mkdir(parents=True)
            (ex3 / "tests").mkdir(parents=True)
            (ex3 / "drills" / "01_demo.rs").write_text("#![crate_type = \"lib\"]\n", encoding="utf-8")
            (ex3 / "tests" / "drills.rs").write_text(
                "fn t() { let _ = DrillSuite::compile_and_run_driver(d, \"n\", \"\", &[]); }\n",
                encoding="utf-8",
            )
            # 4) Allowlisted ex-10-nostd-mmio with legacy with_source_guard + add_binary_contract -> passes
            ex10 = root / "exercises" / "ex-10-nostd-mmio"
            (ex10 / "drills").mkdir(parents=True)
            (ex10 / "src").mkdir(parents=True)
            (ex10 / "drills" / "01_demo.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex10 / "src" / "lib.rs").write_text(
                "fn t() { DrillSuite::new(\"x\", \".\").with_source_guard(g).add_binary_contract(c).run(); }\n",
                encoding="utf-8",
            )

            pass_errors: list[str] = []
            verify_course.verify_drill_harness_guard_coverage(root, pass_errors)
            self.assertEqual(pass_errors, [])

            # 5) Non-allowlisted crate with ONLY with_source_guard -> fails (no driver isolation)
            ex4 = root / "exercises" / "ex-04-source-guard-only"
            (ex4 / "drills").mkdir(parents=True)
            (ex4 / "src").mkdir(parents=True)
            (ex4 / "drills" / "01_demo.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex4 / "src" / "lib.rs").write_text(
                "fn t() { DrillSuite::new(\"x\", \".\").with_source_guard(g).run(); }\n",
                encoding="utf-8",
            )
            fail_source_guard_only: list[str] = []
            verify_course.verify_drill_harness_guard_coverage(root, fail_source_guard_only)
            self.assertEqual(len(fail_source_guard_only), 1)
            self.assertIn("exercises/ex-04-source-guard-only", fail_source_guard_only[0])
            self.assertIn("drill-stub-guard lint", fail_source_guard_only[0])

            # 6) Non-allowlisted crate mixing add_lib_with_driver_contract with add_binary_contract -> fails
            ex5 = root / "exercises" / "ex-05-mixed-binary"
            (ex5 / "drills").mkdir(parents=True)
            (ex5 / "src").mkdir(parents=True)
            (ex5 / "drills" / "01_demo.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex5 / "src" / "lib.rs").write_text(
                "fn t() {\n"
                "    DrillSuite::new(\"x\", \".\")\n"
                "        .add_lib_with_driver_contract(c1, \"c1\", true, \"\")\n"
                "        .add_binary_contract(c2)\n"
                "        .run();\n"
                "}\n",
                encoding="utf-8",
            )
            # 7) Non-allowlisted crate using DrillKind::Binary -> fails
            ex6 = root / "exercises" / "ex-06-drillkind-binary"
            (ex6 / "drills").mkdir(parents=True)
            (ex6 / "src").mkdir(parents=True)
            (ex6 / "drills" / "01_demo.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex6 / "src" / "lib.rs").write_text(
                "fn t() {\n"
                "    let _ = DrillKind::Binary;\n"
                "    DrillSuite::new(\"x\", \".\").add_lib_with_driver(\"01_demo.rs\", \"c\", true, \"\").run();\n"
                "}\n",
                encoding="utf-8",
            )
            # 8) Non-allowlisted crate with unguarded binary_drills (only comment mentioning driver) -> fails both checks
            ex7 = root / "exercises" / "ex-07-unguarded"
            (ex7 / "drills").mkdir(parents=True)
            (ex7 / "src").mkdir(parents=True)
            (ex7 / "drills" / "01_demo.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex7 / "src" / "lib.rs").write_text(
                "// add_lib_with_driver_contract(fake)\n"
                "fn t() { DrillSuite::new(\"x\", \".\").binary_drills(&[\"01_demo.rs\"]).run(); }\n",
                encoding="utf-8",
            )

            fail_errors: list[str] = []
            verify_course.verify_drill_harness_guard_coverage(root, fail_errors)
            self.assertTrue(
                any("exercises/ex-05-mixed-binary" in e and "drill-binary-harness lint" in e for e in fail_errors),
                fail_errors,
            )
            self.assertTrue(
                any("exercises/ex-06-drillkind-binary" in e and "drill-binary-harness lint" in e for e in fail_errors),
                fail_errors,
            )
            self.assertTrue(
                any("exercises/ex-07-unguarded" in e and "drill-stub-guard lint" in e for e in fail_errors),
                fail_errors,
            )
            self.assertTrue(
                any("exercises/ex-07-unguarded" in e and "drill-binary-harness lint" in e for e in fail_errors),
                fail_errors,
            )

    def test_verify_drill_stub_rejection_replaces_stubs_and_checks_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-05-sample"
            (crate_dir / "drills").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text('[workspace]\nmembers = ["ex-05-sample"]\n', encoding="utf-8")
            (crate_dir / "Cargo.toml").write_text('[package]\nname = "ex-05-sample"\n', encoding="utf-8")
            orig_bin = "fn main() { panic!(); }\n"
            orig_nostd = "#![no_std]\npub fn f() {}\n"
            (crate_dir / "drills" / "01_bin.rs").write_text(orig_bin, encoding="utf-8")
            (crate_dir / "drills" / "02_nostd.rs").write_text(orig_nostd, encoding="utf-8")

            prebuild_calls: list[list[str]] = []
            per_call_snapshots: list[dict[str, str]] = []

            def fake_run_fail(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                if "--no-run" in cmd:
                    prebuild_calls.append(list(cmd))
                    return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")
                manifest = pathlib.Path(cmd[cmd.index("--manifest-path") + 1])
                drills_dir = manifest.parent / "ex-05-sample" / "drills"
                snap = {
                    df.name: df.read_text(encoding="utf-8")
                    for df in sorted(drills_dir.glob("*.rs"))
                }
                per_call_snapshots.append(snap)
                return subprocess.CompletedProcess(cmd, returncode=101, stdout="", stderr="failed as expected")

            errors_ok: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run_fail):
                verify_course.verify_drill_stub_rejection(root, errors_ok)
            self.assertEqual(errors_ok, [])
            self.assertEqual(len(prebuild_calls), 1)
            self.assertEqual(len(per_call_snapshots), 2)
            # First run stubs ONLY 01_bin.rs; 02_nostd.rs remains original
            self.assertEqual(per_call_snapshots[0]["01_bin.rs"], "fn main() {}\n")
            self.assertEqual(per_call_snapshots[0]["02_nostd.rs"], orig_nostd)
            # Second run restores 01_bin.rs and stubs ONLY 02_nostd.rs
            self.assertEqual(per_call_snapshots[1]["01_bin.rs"], orig_bin)
            self.assertEqual(per_call_snapshots[1]["02_nostd.rs"], "#![no_std]\n")

            def fake_run_pass(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(cmd, returncode=0, stdout="ok", stderr="")

            errors_bad: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run_pass):
                verify_course.verify_drill_stub_rejection(root, errors_bad)
            self.assertEqual(len(errors_bad), 2)
            self.assertTrue(any("01_bin.rs" in e and "drill-stub-rejection lint" in e for e in errors_bad))
            self.assertTrue(any("02_nostd.rs" in e and "drill-stub-rejection lint" in e for e in errors_bad))

    def test_verify_drill_stub_rejection_detects_single_unguarded_sibling_drill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-05-sample"
            (crate_dir / "drills").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text('[workspace]\nmembers = ["ex-05-sample"]\n', encoding="utf-8")
            (crate_dir / "Cargo.toml").write_text('[package]\nname = "ex-05-sample"\n', encoding="utf-8")
            (crate_dir / "drills" / "01_guarded.rs").write_text("fn main() { panic!(); }\n", encoding="utf-8")
            (crate_dir / "drills" / "02_unguarded.rs").write_text("fn main() { panic!(); }\n", encoding="utf-8")

            def fake_run_sibling_masks_unguarded(
                cmd: list[str], **kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                if "--no-run" in cmd:
                    return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")
                # Simulate DrillSuite where 01_guarded.rs always fails, masking 02_unguarded.rs
                # when 02_unguarded.rs is stubbed with `fn main() {}` and silently passes.
                return subprocess.CompletedProcess(
                    cmd,
                    returncode=101,
                    stdout="توجد تدريبات غير مُصلَحة في drills/:\n\n[01_guarded.rs] rejected\n",
                    stderr="",
                )

            errors: list[str] = []
            with mock.patch.object(
                verify_course.subprocess,
                "run",
                side_effect=fake_run_sibling_masks_unguarded,
            ):
                verify_course.verify_drill_stub_rejection(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("02_unguarded.rs", errors[0])
            self.assertIn("unguarded sibling drill", errors[0])

    def test_verify_scientific_claims_hashdos_and_nested_niche(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_md = root / "level-06-web-and-application-security" / "demo.md"
            bad_md.parent.mkdir(parents=True)
            bad_md.write_text(
                "# Demo\n"
                "- **HashDoS:** يحوّل البحث من `O(1)` إلى `O(n²)` ويشلّ المعالج.\n"
                "- In `HashDoS`, lookup degrades from O(1) to O(n^2).\n"
                "- `Option<Option<bool>>` يستخدم `2` لـ `Some(None)` و `3` لـ `None`!\n"
                "- `Option<Option<bool>>` has guaranteed discriminant 2 for Some(None).\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_scientific_claims(
                bad_md, bad_md.read_text(encoding="utf-8"), root, bad_errors
            )
            self.assertEqual(len(bad_errors), 4, bad_errors)
            self.assertEqual(
                sum("inaccurate HashDoS complexity" in e for e in bad_errors), 2, bad_errors
            )
            self.assertEqual(
                sum("unverified hardcoded nested niche" in e for e in bad_errors), 2, bad_errors
            )

            good_md = root / "level-06-web-and-application-security" / "good.md"
            good_md.write_text(
                "# Good\n"
                "- **HashDoS:** يرفع كلفة البحث الواحد من `O(1)` إلى `O(n)` والتكلفة الإجمالية لإدراج `n` مفاتيح إلى `O(n²)`.\n"
                "- In `HashDoS`, a single lookup degrades from O(1) to O(n), making n colliding keys O(n²).\n"
                "- `Option<Option<bool>>` يظل بحجم 1 بايت باستخدام فجوات `2..=255` وقيمتها الدقيقة غير مضمونة في مواصفة التخطيط.\n"
                "- `Option<Option<bool>>` uses unused niche values (exact discriminant 2/3 is unspecified by Rust layout guarantees).\n",
                encoding="utf-8",
            )
            good_errors: list[str] = []
            verify_course.verify_scientific_claims(
                good_md, good_md.read_text(encoding="utf-8"), root, good_errors
            )
            self.assertEqual(good_errors, [])

    def test_verify_json_redaction_validity_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_rs = root / "exercises" / "ex-07-unsafe-ffi" / "src" / "obs.rs"
            bad_rs.parent.mkdir(parents=True)
            bad_rs.write_text(
                'pub fn bad1() -> String { format!("{{\\"secret\\":[REDACTED]}}") }\n'
                'pub fn bad2() -> &\'static str { r#"{"secret":[REDACTED]}"# }\n',
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_json_redaction_validity(
                bad_rs, bad_rs.read_text(encoding="utf-8"), root, bad_errors
            )
            self.assertEqual(len(bad_errors), 2, bad_errors)
            self.assertTrue(all("json-redaction-validity lint" in e for e in bad_errors))

            good_rs = root / "examples" / "demo" / "src" / "obs.rs"
            good_rs.parent.mkdir(parents=True)
            good_rs.write_text(
                '// comment "secret":[REDACTED] ignored\n'
                'pub fn ok1() -> String { format!("{{\\"secret\\":\\"[REDACTED]\\"}}") }\n'
                'pub fn ok2() -> &\'static str { "SecretBuffer([REDACTED])" }\n',
                encoding="utf-8",
            )
            good_errors: list[str] = []
            verify_course.verify_json_redaction_validity(
                good_rs, good_rs.read_text(encoding="utf-8"), root, good_errors
            )
            self.assertEqual(good_errors, [])
            self.assertFalse(hasattr(verify_course, "JSON_REDACTION_LEVEL1_PENDING_EXEMPTIONS"))

    def test_verify_level1_redaction_hardening_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            prim_lib = root / "examples" / "redact-primitives" / "src" / "lib.rs"
            scanner_main = root / "examples" / "level-01-log-scanner" / "src" / "main.rs"
            borrow_norm = root / "examples" / "level-01-borrow-lab" / "src" / "normalize.rs"
            for p in (prim_lib, scanner_main, borrow_norm):
                p.parent.mkdir(parents=True, exist_ok=True)

            prim_lib.write_text(
                "fn skip_json_ws(s: &str, i: usize) -> usize { i }\n"
                "fn scan_json_value_end(s: &str, i: usize) -> usize {\n"
                "    match s.as_bytes()[i] { b'{' | b'[' => s.len(), _ => i }\n"
                "}\n"
                "fn match_auth_scheme(s: &str, pos: usize) -> Option<usize> {\n"
                "    let next_ch = s[pos..].chars().next()?;\n"
                "    if !matches!(next_ch, '\\n' | '\\r' | ';') { Some(pos) } else { None }\n"
                "}\n",
                encoding="utf-8",
            )
            scanner_main.write_text("pub use redact_primitives::redact_secrets;\n", encoding="utf-8")
            borrow_norm.write_text("pub use redact_primitives::is_sensitive_key;\n", encoding="utf-8")

            ok_errors: list[str] = []
            verify_course.verify_level1_redaction_hardening(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Regress: unredacted descent into `{`, missing `skip_json_ws`, quote rejection, and duplication.
            prim_lib.write_text(
                "fn redact(bytes: &[u8], val_start: usize, mut idx: usize) {\n"
                "    if bytes[val_start] == b'{' {\n"
                "        idx = val_start + 1;\n"
                "    }\n"
                "}\n"
                "fn match_auth_scheme(s: &str, pos: usize) -> Option<usize> {\n"
                "    let next_ch = s[pos..].chars().next()?;\n"
                "    if !matches!(next_ch, '\\n' | '\"' | '\\'') { Some(pos) } else { None }\n"
                "}\n",
                encoding="utf-8",
            )
            scanner_main.write_text("fn is_sensitive_key(_k: &str) -> bool { false }\n", encoding="utf-8")

            bad_errors: list[str] = []
            verify_course.verify_level1_redaction_hardening(root, bad_errors)
            self.assertGreaterEqual(len(bad_errors), 4, bad_errors)
            self.assertTrue(all("level1-redaction-hardening lint" in e for e in bad_errors))

    def test_verify_cross_level_drill_anti_spoilers_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lvl_dir = root / "level-05-web-and-databases"
            ex_src = root / "exercises" / "ex-05-web-db" / "src"
            drills_dir = root / "exercises" / "ex-05-web-db" / "drills"
            lvl_dir.mkdir(parents=True)
            ex_src.mkdir(parents=True)
            drills_dir.mkdir(parents=True)

            (drills_dir / "04_hrtb_from_row_lifetime.rs").write_text(
                "trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }\n"
                "fn fetch_one<T: for<'r> FromRow<'r>>(b: &[u8]) -> Option<T> { None }\n"
                "fn main() {}\n",
                encoding="utf-8",
            )

            # Positive block with matching trait + fn pair -> fails
            spoiler_md = lvl_dir / "02-databases.md"
            spoiler_md.write_text(
                "# Lesson\n\n"
                "```rust\n"
                "trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }\n"
                "fn fetch_one<T: for<'r> FromRow<'r>>(_b: &[u8]) -> Option<T> { None }\n"
                "fn main() {}\n"
                "```\n",
                encoding="utf-8",
            )
            fail_errors: list[str] = []
            verify_course.verify_cross_level_drill_anti_spoilers(root, fail_errors)
            self.assertEqual(len(fail_errors), 1, fail_errors)
            self.assertIn("cross-level drill anti-spoiler lint", fail_errors[0])
            self.assertIn("FromRow", fail_errors[0])
            self.assertIn("fetch_one", fail_errors[0])

            # Distinct domain + compile_fail block -> passes
            spoiler_md.write_text(
                "# Lesson\n\n"
                "```rust\n"
                "trait DecodeHeader<'r>: Sized { fn decode(raw: &'r str) -> Option<Self>; }\n"
                "fn decode_header<T: for<'r> DecodeHeader<'r>>(_b: &[u8]) -> Option<T> { None }\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ compile_fail block may reference FromRow\n"
                "trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }\n"
                "fn fetch_one<'a, T: FromRow<'a>>(_b: &[u8]) -> Option<T> { None }\n"
                "fn main() {}\n"
                "```\n",
                encoding="utf-8",
            )
            pass_errors: list[str] = []
            verify_course.verify_cross_level_drill_anti_spoilers(root, pass_errors)
            self.assertEqual(pass_errors, [])


class LessonChallengeSelfSpoilerTests(unittest.TestCase):
    def _write_lesson(
        self,
        root: pathlib.Path,
        level_dir: str,
        lesson_name: str,
        content: str,
    ) -> pathlib.Path:
        md_path = root / level_dir / lesson_name
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(content, encoding="utf-8")
        return md_path

    def test_detects_self_spoiled_free_function_before_challenge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_lesson(
                root,
                "level-01-foundations",
                "04-borrowing-and-slices.md",
                "# Lesson 1.4\n\n"
                "```rust\n"
                "fn trim_bearer(s: &str) -> &str {\n"
                "    s.strip_prefix(\"Bearer \").unwrap_or(s)\n"
                "}\n"
                "fn main() { let _ = trim_bearer(\"Bearer abc\"); }\n"
                "```\n\n"
                "## تحدي\n\n"
                "اكتب دالة `trim_bearer(s: &str) -> &str` تعيد شريحة دون البادئة.\n\n"
                "<details>\n<summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "fn trim_bearer(s: &str) -> &str { s.strip_prefix(\"Bearer \").unwrap_or(s) }\n"
                "fn main() {}\n"
                "```\n\n"
                "</details>\n",
            )
            errors: list[str] = []
            verify_course.verify_lesson_challenge_self_spoilers(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-01-foundations/04-borrowing-and-slices.md:3:", errors[0])
            self.assertIn("challenge self-spoiler lint", errors[0])
            self.assertIn("fn trim_bearer", errors[0])

    def test_detects_self_spoiled_impl_methods_before_challenge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_lesson(
                root,
                "level-10-os-nostd-and-ebpf",
                "02-mmio-volatile-and-interrupts.md",
                "# Lesson 10.2\n\n"
                "```rust\n"
                "#![no_std]\n"
                "pub struct HwCell<T>(T);\n"
                "impl<T: Copy> HwCell<T> {\n"
                "    pub fn update<F: FnOnce(T) -> T>(&mut self, f: F) { self.0 = f(self.0); }\n"
                "}\n"
                "impl HwCell<u32> {\n"
                "    pub fn enable_mask(&mut self, mask: u32) { self.update(|v| v | mask); }\n"
                "    pub fn disable_mask(&mut self, mask: u32) { self.update(|v| v & !mask); }\n"
                "}\n"
                "```\n\n"
                "## تحدي\n\n"
                "باستخدام دالة `HwCell::update`، أضف كتلة `impl HwCell<u32>` بدالتين: "
                "`fn enable_mask(&mut self, mask: u32)` و `fn disable_mask(&mut self, mask: u32)`.\n\n"
                "<details>\n<summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "struct HwCell<T>(T);\n"
                "impl HwCell<u32> {\n"
                "    fn enable_mask(&mut self, mask: u32) { self.0 |= mask; }\n"
                "    fn disable_mask(&mut self, mask: u32) { self.0 &= !mask; }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "</details>\n",
            )
            errors: list[str] = []
            verify_course.verify_lesson_challenge_self_spoilers(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any(
                    "level-10-os-nostd-and-ebpf/02-mmio-volatile-and-interrupts.md:3:" in e
                    and "impl HwCell::enable_mask" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "level-10-os-nostd-and-ebpf/02-mmio-volatile-and-interrupts.md:3:" in e
                    and "impl HwCell::disable_mask" in e
                    for e in errors
                ),
                errors,
            )

    def test_detects_self_spoiled_trait_method_before_challenge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_lesson(
                root,
                "level-02-domain-and-abstractions",
                "03a-generics.md",
                "# Lesson 2.3a\n\n"
                "```rust\n"
                "trait Scorable {\n"
                "    fn raw(&self) -> u32;\n"
                "    fn passed(&self) -> bool { self.raw() >= 50 }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "## تحدي\n\n"
                "عرّف سمة `Scorable` بدالة `fn raw(&self) -> u32` ودالة افتراضية "
                "`fn passed(&self) -> bool { self.raw() >= 50 }`.\n",
            )
            errors: list[str] = []
            verify_course.verify_lesson_challenge_self_spoilers(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-02-domain-and-abstractions/03a-generics.md:3:", errors[0])
            self.assertIn("trait Scorable::passed", errors[0])

    def test_exempts_near_miss_blocks_and_challenge_solution_section(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_lesson(
                root,
                "level-10-os-nostd-and-ebpf",
                "02-mmio-near-miss.md",
                "# Lesson 10.2\n\n"
                "```rust\n"
                "// ❌ compile-fail near-miss\n"
                "struct HwCell<T>(T);\n"
                "impl HwCell<u32> {\n"
                "    fn enable_mask(&mut self, mask: u32) { self.0 |= mask; }\n"
                "}\n"
                "fn trim_bearer(s: &str) -> &str { s }\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ [runtime] runtime near-miss\n"
                "fn trim_bearer(s: &str) -> &str { s }\n"
                "fn main() { panic!(\"boom\"); }\n"
                "```\n\n"
                "```rust,compile_fail\n"
                "fn trim_bearer(s: &str) -> &str { s }\n"
                "fn main() {}\n"
                "```\n\n"
                "## تحدي\n\n"
                "اكتب دالة `trim_bearer(s: &str) -> &str` وأضف `impl HwCell<u32>` بدالة "
                "`fn enable_mask(&mut self, mask: u32)`.\n\n"
                "<details>\n<summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "struct HwCell<T>(T);\n"
                "impl HwCell<u32> {\n"
                "    fn enable_mask(&mut self, mask: u32) { self.0 |= mask; }\n"
                "}\n"
                "fn trim_bearer(s: &str) -> &str { s.strip_prefix(\"Bearer \").unwrap_or(s) }\n"
                "fn main() {}\n"
                "```\n\n"
                "</details>\n",
            )
            errors: list[str] = []
            verify_course.verify_lesson_challenge_self_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_allows_clean_lesson_with_helper_references(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_lesson(
                root,
                "level-10-os-nostd-and-ebpf",
                "02-mmio-clean.md",
                "# Lesson 10.2\n\n"
                "```rust\n"
                "#![no_std]\n"
                "pub struct HwCell<T>(T);\n"
                "impl<T: Copy> HwCell<T> {\n"
                "    pub const fn new(init: T) -> Self { Self(init) }\n"
                "    pub fn load(&self) -> T { self.0 }\n"
                "    pub fn store(&mut self, val: T) { self.0 = val; }\n"
                "    pub fn update<F: FnOnce(T) -> T>(&mut self, f: F) {\n"
                "        let next = f(self.load());\n"
                "        self.store(next);\n"
                "    }\n"
                "}\n"
                "```\n\n"
                "## تحدي\n\n"
                "باستخدام دالة `HwCell::update`، أضف كتلة `impl HwCell<u32>` بدالتين آمنتين: "
                "`fn enable_mask(&mut self, mask: u32)` و `fn disable_mask(&mut self, mask: u32)`، "
                "ثم اختبرهما في `main`.\n\n"
                "<details>\n<summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "struct HwCell<T>(T);\n"
                "impl HwCell<u32> {\n"
                "    fn enable_mask(&mut self, mask: u32) { self.0 |= mask; }\n"
                "    fn disable_mask(&mut self, mask: u32) { self.0 &= !mask; }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "</details>\n",
            )
            errors: list[str] = []
            verify_course.verify_lesson_challenge_self_spoilers(root, errors)
            self.assertEqual(errors, [])


class TokenIssuerSecretStringTests(unittest.TestCase):
    def _write_example_src(
        self, root: pathlib.Path, crate: str, rel_src: str, content: str
    ) -> pathlib.Path:
        path = root / "examples" / crate / "src" / rel_src
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_rejects_public_token_cookie_and_csrf_issuers_returning_raw_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "demo-auth",
                "lib.rs",
                "pub fn sign_jws_compact<const SIG_LEN: usize>() -> Result<String, JwtError> {\n"
                "    Ok(String::new())\n"
                "}\n\n"
                "pub fn sign_jwt_eddsa() -> Result<std::string::String, JwtError> {\n"
                "    Ok(String::new())\n"
                "}\n\n"
                "pub struct RememberMeStore;\n"
                "impl RememberMeStore {\n"
                "    pub fn issue(&mut self) -> Result<String, Err> { Ok(String::new()) }\n"
                "    pub fn verify_and_rotate(&mut self) -> Result<(u64, String), Err> {\n"
                "        Ok((1, String::new()))\n"
                "    }\n"
                "}\n\n"
                "pub struct CsrfTokenManager;\n"
                "impl CsrfTokenManager {\n"
                "    pub fn issue_token(&self) -> Result<String, Err> { Ok(String::new()) }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_course.verify_token_issuer_secret_string_returns(root, errors)
            self.assertEqual(len(errors), 5, errors)
            joined = "\n".join(errors)
            self.assertIn("`sign_jws_compact`", joined)
            self.assertIn("`sign_jwt_eddsa`", joined)
            self.assertIn("`RememberMeStore::issue`", joined)
            self.assertIn("`RememberMeStore::verify_and_rotate`", joined)
            self.assertIn("`CsrfTokenManager::issue_token`", joined)

    def test_allows_secret_string_and_explicit_newtypes_like_issued_api_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "demo-auth",
                "lib.rs",
                "pub struct IssuedApiKey(SecretString);\n\n"
                "pub fn sign_jws_compact<const SIG_LEN: usize>() -> Result<SecretString, JwtError> {\n"
                "    todo!()\n"
                "}\n\n"
                "pub fn sign_jwt_eddsa() -> Result<SecretString, String> {\n"
                "    todo!()\n"
                "}\n\n"
                "pub struct RememberMeStore;\n"
                "impl RememberMeStore {\n"
                "    pub fn issue(&mut self) -> Result<SecretString, Err> { todo!() }\n"
                "    pub fn verify_and_rotate(&mut self) -> Result<(u64, SecretString), Err> {\n"
                "        todo!()\n"
                "    }\n"
                "}\n\n"
                "pub struct CsrfTokenManager;\n"
                "impl CsrfTokenManager {\n"
                "    pub fn issue_token(&self) -> Result<SecretString, Err> { todo!() }\n"
                "}\n\n"
                "pub struct ApiKeyStore;\n"
                "impl ApiKeyStore {\n"
                "    pub fn issue(&mut self) -> Result<IssuedApiKey, Err> { todo!() }\n"
                "    pub fn rotate_with_grace(&mut self) -> Result<IssuedApiKey, Err> { todo!() }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_course.verify_token_issuer_secret_string_returns(root, errors)
            self.assertEqual(errors, [])


class TtlStoreConsumerHygieneTests(unittest.TestCase):
    def _write_example_src(
        self, root: pathlib.Path, crate: str, rel_file: str, content: str
    ) -> None:
        path = root / "examples" / crate / "src" / rel_file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_rejects_unwrap_expect_empty_zeroize_and_into_string_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "demo-consumer",
                "lib.rs",
                "use ttl_store::keyed::{KeyBlinder, KeyedTtlStore};\n"
                "use zeroize::ZeroizeOnDrop;\n\n"
                "pub struct BadStore {\n"
                "    store: KeyedTtlStore<Dom, u64>,\n"
                "    blinder: KeyBlinder<Dom>,\n"
                "}\n\n"
                "impl ZeroizeOnDrop for BadStore {}\n\n"
                "impl BadStore {\n"
                "    pub fn new() -> Self {\n"
                "        Self {\n"
                "            store: KeyedTtlStore::try_new(16, OverflowPolicy::RejectOnFull).expect(\"rng\"),\n"
                "            blinder: KeyBlinder::try_new().unwrap(),\n"
                "        }\n"
                "    }\n\n"
                "    pub fn insert_state(&mut self, state: impl Into<String>, value: u64) {}\n"
                "    pub fn insert_selector(&mut self, selector: impl std::convert::Into<String>) {}\n"
                "}\n",
            )
            errors: list[str] = []
            verify_course.verify_ttl_store_consumer_hygiene(root, errors)
            self.assertEqual(len(errors), 5, errors)
            joined = "\n".join(errors)
            self.assertIn("`KeyedTtlStore::try_new(...)`", joined)
            self.assertIn("`KeyBlinder::try_new(...)`", joined)
            self.assertIn("empty manual `impl ZeroizeOnDrop for BadStore {}`", joined)
            self.assertIn("`state: impl Into<String>`", joined)
            self.assertIn("`selector: impl Into<String>`", joined)

    def test_allows_fallible_derived_zeroize_manual_drop_borrowed_keys_and_cfg_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "demo-consumer",
                "lib.rs",
                "use ttl_store::keyed::{KeyBlinder, KeyedTtlStore};\n"
                "use zeroize::ZeroizeOnDrop;\n\n"
                "#[derive(ZeroizeOnDrop)]\n"
                "pub struct GoodDerivedStore {\n"
                "    store: KeyedTtlStore<Dom, u64>,\n"
                "}\n\n"
                "pub struct GoodManualDropStore {\n"
                "    blinder: KeyBlinder<Dom>,\n"
                "}\n"
                "impl Drop for GoodManualDropStore {\n"
                "    fn drop(&mut self) {}\n"
                "}\n"
                "impl ZeroizeOnDrop for GoodManualDropStore {}\n\n"
                "impl GoodDerivedStore {\n"
                "    pub fn try_new() -> Result<Self, Err> {\n"
                "        Ok(Self { store: KeyedTtlStore::try_new(16, OverflowPolicy::RejectOnFull)? })\n"
                "    }\n\n"
                "    pub fn start_flow(\n"
                "        &mut self,\n"
                "        state: &str,\n"
                "        session_id: impl Into<String>,\n"
                "        expected_issuer: impl Into<String>,\n"
                "    ) {}\n"
                "}\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    fn helper() {\n"
                "        let _ = KeyedTtlStore::<Dom, u64>::try_new(8, OverflowPolicy::RejectOnFull).unwrap();\n"
                "        let _ = KeyBlinder::<Dom>::try_new().expect(\"rng\");\n"
                "    }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_course.verify_ttl_store_consumer_hygiene(root, errors)
            self.assertEqual(errors, [])


class TestInvariantSecretZeroizeGuard(unittest.TestCase):
    def _write_example_src(
        self,
        root: pathlib.Path,
        crate: str,
        rel_src: str,
        content: str,
    ) -> None:
        path = root / "examples" / crate / "src" / rel_src
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_rejects_impl_and_derive_zeroize_on_protected_invariant_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "secret-primitives",
                "lib.rs",
                "use zeroize::{Zeroize, ZeroizeOnDrop};\n\n"
                "pub struct OutboundNonce<D>(D);\n"
                "impl<D: NonceDomain> Zeroize for OutboundNonce<D> {\n"
                "    fn zeroize(&mut self) {}\n"
                "}\n\n"
                "pub struct MinLenSecret<const MIN: usize>(Vec<u8>);\n"
                "impl<const MIN: usize> zeroize::Zeroize for MinLenSecret<MIN> {\n"
                "    fn zeroize(&mut self) {}\n"
                "}\n\n"
                "#[derive(Zeroize, ZeroizeOnDrop)]\n"
                "pub struct AesGcmNonceCounter { static_iv: [u8; 12] }\n",
            )
            self._write_example_src(
                root,
                "ttl-store",
                "keyed.rs",
                "use zeroize::{Zeroize, ZeroizeOnDrop};\n\n"
                "pub struct KeyBlinder<D>(D);\n"
                "impl<D: KeyDomain> Zeroize for KeyBlinder<D> {\n"
                "    fn zeroize(&mut self) {}\n"
                "}\n",
            )
            self._write_example_src(
                root,
                "level-06-web-security",
                "lib.rs",
                "#[derive(Zeroize, ZeroizeOnDrop)]\n"
                "pub struct ScopedToken<S>(S);\n\n"
                "#[cfg_attr(all(), derive(zeroize::Zeroize, ZeroizeOnDrop))]\n"
                "pub struct ConstantTimePasswordVerifier(String);\n",
            )
            errors: list[str] = []
            verify_course.verify_invariant_secret_zeroize_guard(root, errors)
            self.assertEqual(len(errors), 6, errors)
            joined = "\n".join(errors)
            for type_name in (
                "OutboundNonce",
                "MinLenSecret",
                "AesGcmNonceCounter",
                "KeyBlinder",
                "ScopedToken",
                "ConstantTimePasswordVerifier",
            ):
                self.assertIn(f"`{type_name}`", joined)

    def test_allows_zeroize_on_drop_and_plain_buffer_zeroize(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "secret-primitives",
                "lib.rs",
                "use zeroize::{Zeroize, ZeroizeOnDrop};\n\n"
                "#[derive(Zeroize, ZeroizeOnDrop)]\n"
                "pub struct SecretBuffer(Vec<u8>);\n\n"
                "#[derive(Zeroize, ZeroizeOnDrop)]\n"
                "pub struct SecretKeyBytes<const N: usize>([u8; N]);\n\n"
                "pub struct InboundNonce<D>(D);\n"
                "impl<D: NonceDomain> Zeroize for InboundNonce<D> {\n"
                "    fn zeroize(&mut self) {}\n"
                "}\n\n"
                "pub struct OutboundNonce<D>(D);\n"
                "impl<D: NonceDomain> Drop for OutboundNonce<D> {\n"
                "    fn drop(&mut self) {}\n"
                "}\n"
                "impl<D: NonceDomain> ZeroizeOnDrop for OutboundNonce<D> {}\n\n"
                "pub struct MinLenSecret<const MIN: usize>(Vec<u8>);\n"
                "impl<const MIN: usize> Drop for MinLenSecret<MIN> {\n"
                "    fn drop(&mut self) {}\n"
                "}\n"
                "impl<const MIN: usize> ZeroizeOnDrop for MinLenSecret<MIN> {}\n\n"
                "#[derive(ZeroizeOnDrop)]\n"
                "pub struct AesGcmNonceCounter { static_iv: [u8; 12] }\n\n"
                "#[derive(ZeroizeOnDrop)]\n"
                "pub struct ScopedToken<S>(S);\n",
            )
            errors: list[str] = []
            verify_course.verify_invariant_secret_zeroize_guard(root, errors)
            self.assertEqual(errors, [])


class TestConsolidatedStdlibParserGuardrails(unittest.TestCase):
    """Regression tests for all 6 consolidated stdlib-parser guardrail subsystems."""

    # --- Subsystem 1: Rust 2024 Safety Comments ---

    def test_safety_comment_on_assignment_line_passes_without_false_positive(self) -> None:
        src = (
            "pub fn ok(p: *const u8) -> u8 {\n"
            "    let a = // SAFETY: pointer is aligned and valid for read.\n"
            "        unsafe { *p };\n"
            "    let b = /* SAFETY: pointer is non-null and initialized. */\n"
            "        unsafe { *p };\n"
            "    a.wrapping_add(b)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            loom_src = root / "examples" / "level-04-loom" / "src"
            loom_src.mkdir(parents=True)
            (loom_src / "lib.rs").write_text(src, encoding="utf-8")
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            self.assertEqual(errors, [])

    def test_safety_comment_rejects_same_line_piggybacking_and_prior_literals(self) -> None:
        bypass_cases = {
            "two_unsafe_same_line_semicolon": (
                "pub fn f(p: *const u8, q: *const u8) -> u8 {\n"
                "    // SAFETY: first dereference is sound.\n"
                "    let a = unsafe { *p }; let b = unsafe { *q };\n"
                "    a.wrapping_add(b)\n"
                "}\n"
            ),
            "two_unsafe_same_line_tuple": (
                "pub fn f(p: *const u8, q: *const u8) -> (u8, u8) {\n"
                "    // SAFETY: first dereference is sound.\n"
                "    (unsafe { *p }, unsafe { *q })\n"
                "}\n"
            ),
            "prior_statement_same_line": (
                "pub fn f(p: *const u8) -> u8 {\n"
                "    // SAFETY: supposedly covers next line.\n"
                "    let _ = 1u8; unsafe { *p }\n"
                "}\n"
            ),
            "prior_string_literal_same_line": (
                "pub fn f(p: *const u8) -> usize {\n"
                "    // SAFETY: supposedly covers next line.\n"
                '    let _ = "abc".len() + unsafe { *p as usize };\n'
                "    0\n"
                "}\n"
            ),
        }
        for name, src in bypass_cases.items():
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    loom_src = root / "examples" / "level-04-loom" / "src"
                    loom_src.mkdir(parents=True)
                    (loom_src / "lib.rs").write_text(src, encoding="utf-8")
                    (root / "examples" / "Cargo.toml").write_text(
                        '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                        encoding="utf-8",
                    )
                    errors: list[str] = []
                    verify_course.verify_unsafe_code_governance(root, errors)
                    self.assertEqual(
                        len(errors),
                        1,
                        f"Expected piggybacking case {name!r} to report 1 error, got {errors}",
                    )
                    self.assertIn("// SAFETY:", errors[0])

    # --- Subsystem 2: Typestate `where` Clauses & Masked Public Types ---

    def test_typestate_where_clause_catches_bypass_and_accepts_sealed(self) -> None:
        bad_where_code = (
            "use core::marker::PhantomData;\n"
            "pub struct Draft;\n"
            "pub struct Session<S>\n"
            "where\n"
            "    S: Copy,\n"
            "{\n"
            "    pub secret: u32,\n"
            "    _state: PhantomData<S>,\n"
            "}\n"
            "impl Session<Draft> where Draft: Copy {\n"
            "    pub fn new() -> Self { Self { secret: 1, _state: PhantomData } }\n"
            "}\n"
        )
        bad_errors: list[str] = []
        verify_course._verify_typestate_code(
            bad_where_code,
            "level-02/demo.md:1",
            bad_errors,
            require_inline_mod=True,
            check_sealed_unit_markers=True,
        )
        self.assertTrue(any("`mod` boundary" in e for e in bad_errors), bad_errors)
        self.assertTrue(any("`pub` fields" in e for e in bad_errors), bad_errors)
        self.assertTrue(any("PhantomData<fn() ->" in e for e in bad_errors), bad_errors)
        self.assertTrue(any("`mod sealed`" in e for e in bad_errors), bad_errors)

        good_where_code = (
            "mod session {\n"
            "    use core::marker::PhantomData;\n"
            "    mod sealed {\n"
            "        pub trait Sealed {}\n"
            "        impl Sealed for super::Active {}\n"
            "    }\n"
            "    pub struct Active(());\n"
            "    pub struct Session<S>\n"
            "    where\n"
            "        S: sealed::Sealed,\n"
            "    {\n"
            "        secret: u32,\n"
            "        _state: PhantomData<fn() -> S>,\n"
            "    }\n"
            "    impl Session<Active> where Active: sealed::Sealed {\n"
            "        pub fn new() -> Self { Self { secret: 1, _state: PhantomData } }\n"
            "    }\n"
            "}\n"
        )
        good_errors: list[str] = []
        verify_course._verify_typestate_code(
            good_where_code,
            "level-02/demo.md:1",
            good_errors,
            require_inline_mod=True,
            check_sealed_unit_markers=True,
        )
        self.assertEqual(good_errors, [])

    def test_collect_exercise_public_types_scans_masked_rust2024_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-01-demo" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "// pub struct CommentGhost;\n"
                "/* outer /* pub enum NestedCommentGhost {} */ pub struct BlockGhost; */\n"
                'const S1: &str = "pub struct StringGhost;";\n'
                'const S2: &str = r#"pub enum RawStringGhost {}"#;\n'
                'const S3: &[u8] = b"pub struct ByteStringGhost;";\n'
                'const S4: &core::ffi::CStr = c"pub struct CStringGhost;";\n'
                "pub struct RealPublicStruct;\n"
                "pub enum RealPublicEnum { A }\n",
                encoding="utf-8",
            )
            found = verify_course._collect_exercise_public_types(src_dir, repo_root=root)
            self.assertEqual(set(found.keys()), {"RealPublicStruct", "RealPublicEnum"})

    # --- Subsystem 3: Markdown Fences, Tables & L6.1 Auth Ownership ---

    def test_comma_tagged_rust_fences_and_multi_column_tables_and_l61_walkthroughs(self) -> None:
        md_with_tagged_fences = (
            "```rust,no_run\n"
            "fn pae_encode(pieces: &[&[u8]]) -> Vec<u8> { Vec::new() }\n"
            "```\n"
            "```rust,ignore\n"
            "fn ignored_block() {}\n"
            "```\n"
        )
        blocks = verify_course._extract_rust_block_bodies_with_lines(md_with_tagged_fences)
        self.assertEqual(len(blocks), 2)
        self.assertIn("pae_encode", blocks[0][1])
        self.assertIn("ignored_block", blocks[1][1])

        jwt_matrix_non_first_col = (
            "| # | Attack Vector | Mitigation |\n"
            "|---|---|---|\n"
            "| 1 | `alg: none` bypass | Pin algorithm |\n"
            "| 2 | `kid` path traversal | Strict allowlist |\n"
            "| 3 | `jku` / `x5u` SSRF | Disable header URLs |\n"
        )
        self.assertTrue(verify_course._has_jwt_attack_matrix_table(jwt_matrix_non_first_col))

        transport_non_first_col = (
            "| # | Protocol | Handshake |\n"
            "|---|---|---|\n"
            "| 1 | TLS 1.3 | 1-RTT |\n"
            "| 2 | QUIC | 0/1-RTT UDP |\n"
            "| 3 | Noise | XX / IK |\n"
        )
        self.assertTrue(verify_course._has_transport_comparison_table(transport_non_first_col))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l53 = root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
            l61 = (
                root
                / "level-06-web-and-application-security"
                / "01-authentication-identity-and-ato.md"
            )
            l92b = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
            )
            for p in (l53, l61, l92b):
                p.parent.mkdir(parents=True, exist_ok=True)

            l53.write_text(
                "Cancel-Safety + Single-Flight\n"
                "PAE [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)\n"
                "[6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)\n",
                encoding="utf-8",
            )
            l61.write_text(
                jwt_matrix_non_first_col
                + "\n```rust,no_run\n"
                + "fn encode_pae(pieces: &[&[u8]]) -> Vec<u8> { Vec::new() }\n"
                + "```\n"
                + "JWKS rotation: Publish -> Wait Cache TTL -> Switch Signing -> Retire\n"
                + "OAuth2 state vs nonce prevents CSRF and Login Mixing.\n"
                + "[5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)\n"
                + "[9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)\n",
                encoding="utf-8",
            )
            l92b.write_text(
                "| Feature | JWT | PASETO |\n|---|---|---|\n| Alg | Header | Versioned |\n"
                "```rust,no_run\nfn encode_pae(pieces: &[&[u8]]) -> Vec<u8> { Vec::new() }\n```\n"
                "[5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)\n"
                "[6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, errors)
            self.assertTrue(
                any("01-authentication-identity-and-ato.md" in e and "PAE" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any(
                    "01-authentication-identity-and-ato.md" in e
                    and "4-stage JWKS rotation walkthrough" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "01-authentication-identity-and-ato.md" in e
                    and "OAuth2 state/nonce walkthrough" in e
                    for e in errors
                ),
                errors,
            )

    # --- Subsystem 4: Shared Cargo Workspace & Feature Resolver ---

    def test_cargo_resolver_default_features_override_dep_feat_cross_workspace_and_sibling_ws(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Workspace 1: examples/
            ex_ws = root / "examples"
            ex_ws.mkdir(parents=True)
            (ex_ws / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["shared-lib", "consumer", "leaf-opt"]\n\n'
                "[workspace.dependencies]\n"
                'shared-lib = { path = "shared-lib", default-features = false }\n'
                'leaf-opt = { path = "leaf-opt", default-features = false }\n'
                'serde = "1.0"\n'
                'tokio = "1.0"\n'
                'weak-ext = "1.0"\n',
                encoding="utf-8",
            )

            # leaf-opt has optional `tokio` enabled by feature `rt`, and optional `weak-ext` enabled by `w`
            leaf_dir = ex_ws / "leaf-opt"
            leaf_dir.mkdir()
            (leaf_dir / "Cargo.toml").write_text(
                '[package]\nname = "leaf-opt"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'tokio = { workspace = true, optional = true }\n'
                'weak-ext = { workspace = true, optional = true }\n\n'
                "[features]\n"
                'default = ["dep:tokio"]\n'
                'rt = ["tokio/full"]\n'
                'w = ["dep:weak-ext"]\n',
                encoding="utf-8",
            )

            # shared-lib has:
            # - default feature enabling `serde/derive` (dep/feat activates optional serde)
            # - feature `with-leaf-rt` activating `leaf-opt/rt` (strong dep/feat into path dep)
            # - feature `weak-only` activating `leaf-opt?/w` (weak dep?/feat does NOT enable optional leaf-opt)
            shared_dir = ex_ws / "shared-lib"
            shared_dir.mkdir()
            (shared_dir / "Cargo.toml").write_text(
                '[package]\nname = "shared-lib"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'serde = { workspace = true, optional = true }\n'
                'leaf-opt = { workspace = true, optional = true }\n\n'
                "[features]\n"
                'default = ["serde/derive"]\n'
                'with-leaf-rt = ["leaf-opt/rt"]\n'
                'weak-only = ["leaf-opt?/w"]\n',
                encoding="utf-8",
            )

            # consumer in examples/ uses `workspace = true` sibling dep
            consumer_dir = ex_ws / "consumer"
            consumer_dir.mkdir()
            (consumer_dir / "Cargo.toml").write_text(
                '[package]\nname = "consumer"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                "shared_alias = { package = \"shared-lib\", workspace = true, default-features = true }\n",
                encoding="utf-8",
            )

            # Workspace 2: exercises/ (cross-workspace boundary!)
            drill_ws = root / "exercises"
            drill_ws.mkdir(parents=True)
            (drill_ws / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-default-override", "ex-dep-feat", "ex-weak-only"]\n\n'
                "[workspace.dependencies]\n"
                'shared-lib = { path = "../examples/shared-lib", default-features = false }\n',
                encoding="utf-8",
            )

            # Case A: member `default-features = true` overrides workspace `default-features = false`
            # AND crosses into examples/ workspace where `serde.workspace = true` is defined!
            ex_a = drill_ws / "ex-default-override"
            ex_a.mkdir()
            (ex_a / "Cargo.toml").write_text(
                '[package]\nname = "ex-default-override"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                "shared-lib = { workspace = true, default-features = true }\n",
                encoding="utf-8",
            )

            # Case B: `with-leaf-rt` triggers `leaf-opt/rt` -> `tokio/full` across workspace boundary
            ex_b = drill_ws / "ex-dep-feat"
            ex_b.mkdir()
            (ex_b / "Cargo.toml").write_text(
                '[package]\nname = "ex-dep-feat"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'shared-lib = { workspace = true, features = ["with-leaf-rt"] }\n',
                encoding="utf-8",
            )

            # Case C: `weak-only` triggers `leaf-opt?/w`, which must NOT enable optional `leaf-opt`
            ex_c = drill_ws / "ex-weak-only"
            ex_c.mkdir()
            (ex_c / "Cargo.toml").write_text(
                '[package]\nname = "ex-weak-only"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'shared-lib = { workspace = true, features = ["weak-only"] }\n',
                encoding="utf-8",
            )

            # 1. Member `default-features = true` + `dep/feat` (`serde/derive`) + cross-workspace resolution
            ext_a = verify_course._crate_external_dependency_names(
                ex_a / "Cargo.toml", {"ex-default-override"}, root
            )
            self.assertEqual(ext_a, {"serde"})

            # 2. Transitive `dep/feat` forwarding (`leaf-opt/rt` -> `tokio/full`)
            ext_b = verify_course._crate_external_dependency_names(
                ex_b / "Cargo.toml", {"ex-dep-feat"}, root
            )
            self.assertEqual(ext_b, {"tokio"})

            # 3. Weak `dep?/feat` does NOT activate unenabled optional dep
            ext_c = verify_course._crate_external_dependency_names(
                ex_c / "Cargo.toml", {"ex-weak-only"}, root
            )
            self.assertEqual(ext_c, set())

            # 4. `_iter_local_workspace_path_deps` includes `workspace = true` sibling path deps
            sibling_deps = verify_course._iter_local_workspace_path_deps(consumer_dir, root)
            self.assertEqual(sibling_deps, [shared_dir.resolve()])

    # --- Subsystem 5: Miri Test Flag Parity & CommonMark Bibliography Links ---

    def test_miri_test_matcher_rejects_no_run_and_doc_flags(self) -> None:
        base_cmd = [
            "cargo",
            "+nightly",
            "miri",
            "test",
            "--locked",
            "--manifest-path",
            "examples/Cargo.toml",
            "-p",
            "level-07-unsafe-miri",
        ]
        tb_env = {"MIRIFLAGS": "-Zmiri-tree-borrows -Zmiri-strict-provenance"}
        self.assertTrue(
            verify_course._cargo_command_matches_miri_test({}, base_cmd, "level-07-unsafe-miri", False)
        )
        self.assertTrue(
            verify_course._cargo_command_matches_miri_test(tb_env, base_cmd, "level-07-unsafe-miri", True)
        )
        for bad_flag in ("--no-run", "--doc"):
            self.assertFalse(
                verify_course._cargo_command_matches_miri_test(
                    {}, [*base_cmd, bad_flag], "level-07-unsafe-miri", False
                )
            )
            self.assertFalse(
                verify_course._cargo_command_matches_miri_test(
                    tb_env, [*base_cmd, bad_flag], "level-07-unsafe-miri", True
                )
            )

    def test_commonmark_bibliography_links_fqdn_dots_and_post_pipe_citations(self) -> None:
        self.assertEqual(
            verify_course._untrusted_mirror_domain("https://practice-rust.beatai.org./ch1.html"),
            "practice-rust.beatai.org",
        )
        self.assertEqual(
            verify_course.normalize_source_url("https://Doc.Rust-Lang.org./book/#intro"),
            "https://doc.rust-lang.org/book",
        )

        self.assertEqual(
            verify_course.extract_markdown_http_link_urls(
                "[Wiki](https://en.wikipedia.org/wiki/Rust_(programming_language) 'Wiki')"
            ),
            ["https://en.wikipedia.org/wiki/Rust_(programming_language)"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "مصادر.txt").write_text(
                "- Official Book — https://doc.rust-lang.org/book/\n",
                encoding="utf-8",
            )
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                '**المصادر:** [Titled](https://practice-rust.beatai.org/ch1.html "Rust Mirror")، '
                "[Angle](<https://practice-rust.beatai.org./ch2.html>)، "
                "[Book](https://doc.rust-lang.org./book/ 'Official Book') | "
                "[PostPipe](https://unlisted.example.org/spec)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_bibliography_parity(root, errors)
            self.assertTrue(any("ch1.html" in e and "untrusted mirror" in e for e in errors), errors)
            self.assertTrue(any("ch2.html" in e and "untrusted mirror" in e for e in errors), errors)
            self.assertTrue(
                any("unlisted.example.org/spec" in e and "missing from مصادر.txt" in e for e in errors),
                errors,
            )
            # Valid titled link with trailing FQDN dot normalized against مصادر.txt must NOT fail
            self.assertFalse(any("doc.rust-lang.org" in e for e in errors), errors)

    # --- Subsystem 6: Fail-Closed Stdlib YAML Parser & Per-Job Policy Binding ---

    def test_yaml_workflow_flow_mappings_malformed_fail_closed_and_cross_job_split(self) -> None:
        valid_verify = (
            "name: Verify\n"
            "on:\n"
            "  workflow_dispatch:\n"
            "jobs:\n"
            "  verify:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo ok\n"
        )
        valid_merge_flow = (
            "name: Instant Merge PRs\n"
            "on: { pull_request: { types: [opened, synchronize] } }\n"
            "jobs:\n"
            "  merge:\n"
            "    runs-on: ubuntu-latest\n"
            "    if: >-\n"
            "      !github.event.pull_request.draft &&\n"
            "      github.event.pull_request.head.repo.full_name == github.repository\n"
            "    permissions: { contents: write, pull-requests: write }\n"
            "    steps:\n"
            '      - run: gh pr merge "$PR_URL" --squash --match-head-commit "$HEAD_SHA"\n'
        )

        # 1. Valid flow-mapping instant-merge workflow passes
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "verify-lessons.yml").write_text(valid_verify, encoding="utf-8")
            (wf_dir / "instant-merge.yml").write_text(valid_merge_flow, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertEqual(errors, [])

        # 2. Flow mapping `on: { workflow_dispatch: {}, pull_request: {} }` in verify-lessons.yml is rejected
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            bad_verify_flow = (
                "name: Verify\n"
                "on: { workflow_dispatch: {}, pull_request: {} }\n"
                "jobs:\n"
                "  verify:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: echo ok\n"
            )
            (wf_dir / "verify-lessons.yml").write_text(bad_verify_flow, encoding="utf-8")
            (wf_dir / "instant-merge.yml").write_text(valid_merge_flow, encoding="utf-8")
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(
                any("workflow_dispatch`-only" in e and "pull_request" in e for e in errors),
                errors,
            )

        # 3. Cross-job permission split bypass: job A has write perms + guard, job B has gh pr merge + guard
        cross_job_split = (
            "name: Instant Merge PRs\n"
            "on:\n"
            "  pull_request:\n"
            "jobs:\n"
            "  perms_holder:\n"
            "    runs-on: ubuntu-latest\n"
            "    if: >-\n"
            "      !github.event.pull_request.draft &&\n"
            "      github.event.pull_request.head.repo.full_name == github.repository\n"
            "    permissions: { contents: write, pull-requests: write }\n"
            "    steps:\n"
            "      - run: echo noop\n"
            "  merge_runner:\n"
            "    runs-on: ubuntu-latest\n"
            "    if: >-\n"
            "      !github.event.pull_request.draft &&\n"
            "      github.event.pull_request.head.repo.full_name == github.repository\n"
            "    permissions: { contents: read }\n"
            "    steps:\n"
            '      - run: gh pr merge "$PR_URL" --squash --match-head-commit "$HEAD_SHA"\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "verify-lessons.yml").write_text(valid_verify, encoding="utf-8")
            (wf_dir / "instant-merge.yml").write_text(cross_job_split, encoding="utf-8")
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(
                any("same job must hold" in e for e in errors),
                f"Expected cross-job permission split to be rejected, got {errors}",
            )

        # 4. Malformed / unsupported YAML constructs fail closed
        malformed_workflows = {
            "unterminated_flow": "on: { workflow_dispatch: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n",
            "tab_indent": "on:\n\tworkflow_dispatch:\n",
            "duplicate_key": "on:\n  workflow_dispatch:\non:\n  pull_request:\n",
            "yaml_anchor": "on: &trig\n  workflow_dispatch:\n",
            "yaml_merge_key": "on:\n  <<: *base\n  workflow_dispatch:\n",
        }
        for name, bad_yaml in malformed_workflows.items():
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    wf_dir = root / ".github" / "workflows"
                    wf_dir.mkdir(parents=True)
                    (wf_dir / "verify-lessons.yml").write_text(bad_yaml, encoding="utf-8")
                    (wf_dir / "instant-merge.yml").write_text(valid_merge_flow, encoding="utf-8")
                    errors = []
                    verify_course.verify_workflow_policy(root, errors)
                    self.assertTrue(
                        any("failed to parse YAML workflow" in e for e in errors),
                        f"Expected fail-closed parse error for {name!r}, got {errors}",
                    )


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


class TestWaveBUnified12LevelDrillAntiSpoilers(unittest.TestCase):
    def test_catches_colliding_drill_items_across_any_level_and_allows_orthogonal_domains(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Set up Level 9 and Level 12 drills + lessons
            for lvl, ex_crate, drill_name, drill_code in (
                (
                    "level-09-networking-crypto-and-pqc",
                    "ex-09-constant-time",
                    "01_nonce_counter.rs",
                    "pub fn next_nonce(counter: &mut u64) -> [u8; 12] { [0; 12] }\n"
                    "pub fn seal_record(buf: &[u8]) -> Vec<u8> { buf.to_vec() }\n"
                    "fn main() {}\n",
                ),
                (
                    "level-12-formal-verification-and-capstone",
                    "ex-12-invariants",
                    "02_sealed_tx.rs",
                    "pub struct TxEnvelope { pub amount: u64 }\n"
                    "pub fn verify_transition(_tx: &TxEnvelope) -> bool { true }\n"
                    "fn main() {}\n",
                ),
            ):
                (root / lvl).mkdir(parents=True)
                (root / "exercises" / ex_crate / "src").mkdir(parents=True)
                drills_dir = root / "exercises" / ex_crate / "drills"
                drills_dir.mkdir(parents=True)
                (drills_dir / drill_name).write_text(drill_code, encoding="utf-8")

            # Colliding definitions in L09 (previously exempted `next_nonce`/`seal_record`) and L12
            (root / "level-09-networking-crypto-and-pqc" / "02-crypto.md").write_text(
                "# L09\n\n```rust\nfn next_nonce() {}\nfn seal_record() {}\nfn main() {}\n```\n",
                encoding="utf-8",
            )
            (root / "level-12-formal-verification-and-capstone" / "04-proofs.md").write_text(
                "# L12\n\n```rust\nstruct TxEnvelope { amount: u64 }\nfn main() {}\n```\n",
                encoding="utf-8",
            )
            fail_errors: list[str] = []
            verify_course.verify_cross_level_drill_anti_spoilers(root, fail_errors)
            self.assertTrue(
                any("next_nonce" in e and "seal_record" in e for e in fail_errors),
                fail_errors,
            )
            self.assertTrue(any("TxEnvelope" in e for e in fail_errors), fail_errors)

            # Orthogonal domain definitions pass with 0 errors
            (root / "level-09-networking-crypto-and-pqc" / "02-crypto.md").write_text(
                "# L09\n\n```rust\nfn derive_epoch_iv() {}\nfn main() {}\n```\n",
                encoding="utf-8",
            )
            (root / "level-12-formal-verification-and-capstone" / "04-proofs.md").write_text(
                "# L12\n\n```rust\nstruct LedgerBatch { count: u64 }\nfn main() {}\n```\n",
                encoding="utf-8",
            )
            pass_errors: list[str] = []
            verify_course.verify_cross_level_drill_anti_spoilers(root, pass_errors)
            self.assertEqual(pass_errors, [])

    def test_real_repo_passes_unified_12_level_drill_anti_spoilers(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        errors: list[str] = []
        verify_course.verify_cross_level_drill_anti_spoilers(repo_root, errors)
        self.assertEqual(errors, [])


class TestWaveBCiFeatureParity(unittest.TestCase):
    def test_missing_default_workspace_and_no_default_features_steps_fail_and_complete_passes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ttl-store", "secret-primitives"]\n',
                encoding="utf-8",
            )
            for crate in ("ttl-store", "secret-primitives"):
                (root / "examples" / crate / "src").mkdir(parents=True)
                (root / "examples" / crate / "Cargo.toml").write_text(
                    f'[package]\nname = "{crate}"\nversion = "0.1.0"\nedition = "2024"\n\n'
                    "[features]\ndefault = []\nextra = []\n",
                    encoding="utf-8",
                )
                (root / "examples" / crate / "src" / "lib.rs").write_text(
                    "pub fn ok() {}\n", encoding="utf-8"
                )

            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True)
            # Only --all-features workspace test, missing default workspace test and per-crate --no-default-features
            wf.write_text(
                "on:\n  workflow_dispatch:\njobs:\n  verify:\n    steps:\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n",
                encoding="utf-8",
            )
            missing_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, missing_errors)
            self.assertTrue(
                any("missing default-features workspace test step" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("-p ttl-store --no-default-features" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("-p secret-primitives --no-default-features" in e for e in missing_errors),
                missing_errors,
            )

            # Complete workflow passes with 0 errors
            wf.write_text(
                "on:\n  workflow_dispatch:\njobs:\n  verify:\n    steps:\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml -p ttl-store --no-default-features\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml -p secret-primitives --no-default-features\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])


class TestWaveBVerifierSealingSecretDerivesAndDuplicateNearMiss(unittest.TestCase):
    def test_unsealed_verifier_trait_and_forbidden_secret_derives_fail_while_redacted_passes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo-sec" / "src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_text(
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait OpenAuthVerifier { fn check(&self) -> bool; }\n"
                "pub trait SealedAuthVerifier: sealed::Sealed { fn check(&self) -> bool; }\n"
                "#[derive(Debug, Clone)]\n"
                "pub struct BadVerifier { key: [u8; 32] }\n"
                "impl sealed::Sealed for BadVerifier {}\n"
                "impl SealedAuthVerifier for BadVerifier { fn check(&self) -> bool { true } }\n"
                "#[cfg_attr(all(), derive(PartialEq, Eq))]\n"
                "pub struct RawSecretHolder { secret_key: [u8; 32] }\n"
                "#[derive(Copy, Clone)]\n"
                "pub struct HmacKey([u8; 32]);\n"
                "#[derive(Debug)]\n"
                "pub struct SafeRedactedHolder { secret: MinLenSecret<32> }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_verifier_sealing_and_secret_derives(root, errors)
            self.assertTrue(
                any("pub trait OpenAuthVerifier" in e and "verifier-sealing lint" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("BadVerifier" in e and "Clone" in e and "Debug" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("RawSecretHolder" in e and "PartialEq" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("HmacKey" in e and "Copy" in e for e in errors),
                errors,
            )
            self.assertFalse(any("SafeRedactedHolder" in e for e in errors), errors)
            self.assertFalse(any("SealedAuthVerifier" in e for e in errors), errors)

    def test_duplicate_compile_fail_blocks_across_two_lessons_fail_and_distinct_pass(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l1 = root / "level-04-concurrency-and-tokio" / "03-lock-free.md"
            l2 = root / "level-07-unsafe-ffi-and-miri" / "02-aliasing.md"
            l1.parent.mkdir(parents=True)
            l2.parent.mkdir(parents=True)
            dup_block = (
                "# Lesson\n\n"
                "```rust,compile_fail,E0308\n"
                "fn main() {\n"
                '    let x: u32 = "bad";\n'
                "}\n"
                "```\n"
            )
            l1.write_text(dup_block, encoding="utf-8")
            l2.write_text(dup_block, encoding="utf-8")

            fail_errors: list[str] = []
            verify_course.verify_no_duplicate_compile_fail_blocks(
                root, fail_errors, lesson_files=[l1, l2]
            )
            self.assertEqual(len(fail_errors), 1, fail_errors)
            self.assertIn("duplicate-nearmiss lint", fail_errors[0])

            l2.write_text(
                "# Lesson\n\n"
                "```rust,compile_fail,E0382\n"
                "fn main() {\n"
                "    let s = String::new();\n"
                "    drop(s);\n"
                "    println!(\"{s}\");\n"
                "}\n"
                "```\n",
                encoding="utf-8",
            )
            pass_errors: list[str] = []
            verify_course.verify_no_duplicate_compile_fail_blocks(
                root, pass_errors, lesson_files=[l1, l2]
            )
            self.assertEqual(pass_errors, [])

    def test_real_repo_passes_verifier_sealing_secret_derives_and_duplicate_nearmiss(
        self,
    ) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        errors: list[str] = []
        verify_course.verify_verifier_sealing_and_secret_derives(repo_root, errors)
        verify_course.verify_no_duplicate_compile_fail_blocks(repo_root, errors)
        self.assertEqual(errors, [])


class TestWave2AntiRegressionGuardrails(unittest.TestCase):
    def test_exercise_typestate_compile_fail_coverage_negative_and_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-99-demo" / "src"
            src.mkdir(parents=True)

            # Negative 1: sealed trait without any compile_fail doctest.
            (src / "lib.rs").write_text(
                "pub mod fsm;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait GateState: sealed::Sealed {}\n"
                "pub struct Pending(());\n"
                "impl sealed::Sealed for Pending {}\n"
                "impl GateState for Pending {}\n",
                encoding="utf-8",
            )
            # Negative 2: generic typestate state-machine struct without any compile_fail doctest.
            (src / "fsm.rs").write_text(
                "use std::marker::PhantomData;\n"
                "pub trait PipeState {}\n"
                "pub struct Pipeline<S: PipeState> { _s: PhantomData<fn() -> S> }\n",
                encoding="utf-8",
            )

            neg_errors: list[str] = []
            verify_course.verify_exercise_typestate_compile_fail_coverage(root, neg_errors)
            self.assertEqual(len(neg_errors), 2, neg_errors)
            self.assertTrue(
                any(
                    "ex-99-demo/src/lib.rs" in e
                    and "GateState" in e
                    and "exercise-typestate-compile-fail lint" in e
                    for e in neg_errors
                ),
                neg_errors,
            )
            self.assertTrue(
                any(
                    "ex-99-demo/src/fsm.rs" in e
                    and "Pipeline" in e
                    and "exercise-typestate-compile-fail lint" in e
                    for e in neg_errors
                ),
                neg_errors,
            )

            # Negative 3: bare (unpinned) compile_fail doctest does NOT satisfy coverage,
            # and an unrelated pinned doctest in lib.rs does NOT cover fsm.rs.
            (src / "lib.rs").write_text(
                "pub mod fsm;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "/// ```compile_fail,E0277\n"
                "/// use ex_99_demo::GateState;\n"
                "/// struct Forged;\n"
                "/// impl GateState for Forged {}\n"
                "/// ```\n"
                "pub trait GateState: sealed::Sealed {}\n",
                encoding="utf-8",
            )
            (src / "fsm.rs").write_text(
                "use std::marker::PhantomData;\n"
                "/// ```compile_fail\n"
                "/// let _ = 1;\n"
                "/// ```\n"
                "pub struct Pipeline<S: PipeState> { _s: PhantomData<fn() -> S> }\n"
                "pub trait PipeState {}\n",
                encoding="utf-8",
            )
            partial_errors: list[str] = []
            verify_course.verify_exercise_typestate_compile_fail_coverage(root, partial_errors)
            self.assertEqual(len(partial_errors), 1, partial_errors)
            self.assertIn("ex-99-demo/src/fsm.rs", partial_errors[0])

            # Positive: parent crate lib.rs referencing Pipeline in a pinned compile_fail,E0451
            # doctest covers fsm.rs cleanly.
            (src / "lib.rs").write_text(
                "pub mod fsm;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "/// ```compile_fail,E0277\n"
                "/// use ex_99_demo::GateState;\n"
                "/// struct Forged;\n"
                "/// impl GateState for Forged {}\n"
                "/// ```\n"
                "pub trait GateState: sealed::Sealed {}\n"
                "/// ```compile_fail,E0451\n"
                "/// use ex_99_demo::fsm::Pipeline;\n"
                "/// let _ = Pipeline { _s: std::marker::PhantomData };\n"
                "/// ```\n"
                "pub fn doc_anchor() {}\n",
                encoding="utf-8",
            )
            pos_errors: list[str] = []
            verify_course.verify_exercise_typestate_compile_fail_coverage(root, pos_errors)
            self.assertEqual(pos_errors, [])

    def test_no_option_unwrap_or_default_in_typestate_builders_negative_and_positive(
        self,
    ) -> None:
        bad_builder = (
            "use std::marker::PhantomData;\n"
            "pub struct Unset;\n"
            "pub struct Set;\n"
            "pub struct Config { pub host: String }\n"
            "pub struct ConfigBuilder<H> {\n"
            "    host: Option<String>,\n"
            "    _state: PhantomData<fn() -> H>,\n"
            "}\n"
            "impl ConfigBuilder<Set> {\n"
            "    pub fn build(self) -> Config {\n"
            "        Config { host: self.host.unwrap_or_default() }\n"
            "    }\n"
            "}\n"
        )
        good_builder = (
            "pub struct Missing(());\n"
            "pub struct Set<T>(T);\n"
            "pub struct Config { pub host: String }\n"
            "pub struct ConfigBuilder<H> {\n"
            "    host: H,\n"
            "}\n"
            "impl ConfigBuilder<Set<String>> {\n"
            "    // Never use Option<T> + unwrap_or_default() here!\n"
            "    pub fn build(self) -> Config {\n"
            '        let _doc = "unwrap_or_default() is only in a string";\n'
            "        Config { host: self.host.0 }\n"
            "    }\n"
            "}\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_src = root / "examples" / "demo-builder" / "src"
            ex_src.mkdir(parents=True)
            (ex_src / "lib.rs").write_text(bad_builder, encoding="utf-8")

            exercise_src = root / "exercises" / "ex-02-demo" / "src"
            exercise_src.mkdir(parents=True)
            (exercise_src / "lib.rs").write_text(bad_builder, encoding="utf-8")

            lesson_dir = root / "level-02-domain-and-abstractions"
            lesson_dir.mkdir(parents=True)
            (lesson_dir / "02b-demo.md").write_text(
                "# Demo\n\n"
                "```rust\n"
                + bad_builder
                + "fn main() {}\n"
                "```\n\n"
                "```rust,compile_fail\n"
                + bad_builder
                + "fn main() {}\n"
                "```\n",
                encoding="utf-8",
            )

            neg_errors: list[str] = []
            verify_course.verify_no_option_unwrap_or_default_in_typestate_builders(
                root, neg_errors
            )
            self.assertEqual(len(neg_errors), 3, neg_errors)
            for expected_path in (
                "examples/demo-builder/src/lib.rs",
                "exercises/ex-02-demo/src/lib.rs",
                "level-02-domain-and-abstractions/02b-demo.md",
            ):
                self.assertTrue(
                    any(
                        expected_path in e
                        and "typestate-builder-option lint" in e
                        and "Set<T>(T)" in e
                        for e in neg_errors
                    ),
                    f"Missing expected error for {expected_path}: {neg_errors}",
                )

            # Replace all three with value-carrying Set<T>(T) builders -> 0 errors.
            (ex_src / "lib.rs").write_text(good_builder, encoding="utf-8")
            (exercise_src / "lib.rs").write_text(good_builder, encoding="utf-8")
            (lesson_dir / "02b-demo.md").write_text(
                "# Demo\n\n```rust\n" + good_builder + "fn main() {}\n```\n",
                encoding="utf-8",
            )
            pos_errors: list[str] = []
            verify_course.verify_no_option_unwrap_or_default_in_typestate_builders(
                root, pos_errors
            )
            self.assertEqual(pos_errors, [])

    def test_drill_comment_spoilers_negative_and_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drills_dir = root / "exercises" / "ex-99-demo" / "drills"
            drills_dir.mkdir(parents=True)

            # Negative: multiple spoiler classes across //! and // comments.
            (drills_dir / "01_spoilers.rs").write_text(
                "//! تدريب 01 — اختبار (`E0038`).\n"
                "//! أضف `where Self: Sized` واستخدم `PhantomData<fn() -> S>`.\n"
                "//! وأيضًا `for<'a>` و `impl Iterator` و `Cow::Borrowed` و `#[repr(C)]`.\n"
                "fn main() {\n"
                "    // خطأ مقصود: هذا السطر يفضح الحل\n"
                "    // TODO: fix by adding #[repr(C)]\n"
                "}\n",
                encoding="utf-8",
            )
            neg_errors: list[str] = []
            verify_course.verify_drill_comment_spoilers(root, neg_errors)
            self.assertGreaterEqual(len(neg_errors), 4, neg_errors)
            self.assertTrue(
                any("where Self: Sized" in e for e in neg_errors),
                neg_errors,
            )
            self.assertTrue(
                any("خطأ مقصود" in e for e in neg_errors),
                neg_errors,
            )
            self.assertTrue(
                any("TODO:" in e for e in neg_errors),
                neg_errors,
            )
            self.assertTrue(
                any("for<'...>" in e for e in neg_errors),
                neg_errors,
            )

            # Negative: standalone Cow::Borrowed, impl Iterator, PhantomData<fn(, and #[repr(C)].
            (drills_dir / "01_spoilers.rs").write_text(
                "//! تدريب 01 (`E0308`).\n"
                "// Use PhantomData<fn() -> S>\n"
                "// Return impl Iterator<Item = u8>\n"
                "// Return Cow::Borrowed(raw)\n"
                "// Add #[repr(C)]\n"
                "fn main() {}\n",
                encoding="utf-8",
            )
            neg2_errors: list[str] = []
            verify_course.verify_drill_comment_spoilers(root, neg2_errors)
            self.assertEqual(len(neg2_errors), 4, neg2_errors)

            # Positive: clean drill with E#### header, neutral goal, existing #[repr(C, packed)]
            # mentioned in //!, /// # Safety and // SAFETY: comments, and spoiler-like strings
            # inside string literals (must NOT trigger false positives).
            (drills_dir / "01_spoilers.rs").write_text(
                "//! تدريب 01 — قراءة حقل غير محاذٍ داخل `#[repr(C, packed)]` (`E0793`).\n"
                "//!\n"
                "//! الهدف: أصلح الدالة لتحقيق الثابت دون تكوين مرجع عادي غير محاذٍ.\n"
                "#[repr(C, packed)]\n"
                "struct Frame { len: u32 }\n"
                "/// # Safety\n"
                "/// Must pass a valid pointer (`read_unaligned` is documented in safety contract).\n"
                "unsafe fn read_len(p: *const u32) -> u32 {\n"
                "    // SAFETY: caller guarantees validity for read_unaligned\n"
                '    let _not_a_comment = "TODO: where Self: Sized خطأ مقصود Cow::Borrowed #[repr(C)]";\n'
                "    unsafe { p.read_unaligned() }\n"
                "}\n",
                encoding="utf-8",
            )
            pos_errors: list[str] = []
            verify_course.verify_drill_comment_spoilers(root, pos_errors)
            self.assertEqual(pos_errors, [])

    def test_real_repo_passes_wave2_anti_regression_guardrails(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        errors: list[str] = []
        verify_course.verify_exercise_typestate_compile_fail_coverage(repo_root, errors)
        verify_course.verify_no_option_unwrap_or_default_in_typestate_builders(repo_root, errors)
        verify_course.verify_drill_comment_spoilers(repo_root, errors)
        self.assertEqual(errors, [])


class TestExerciseGuardAntiRegression(unittest.TestCase):
    def _create_valid_guard_kit(self, root: pathlib.Path) -> None:
        drills_rs = root / "exercises" / "ex-guard-kit" / "src" / "drills.rs"
        drills_rs.parent.mkdir(parents=True, exist_ok=True)
        drills_rs.write_text(
            "pub fn run() { let _ = crate::verifier_audit::audit_parsed_verifiers(&parsed, \"a.rs\"); }\n",
            encoding="utf-8",
        )
        tests_rs = root / "exercises" / "ex-guard-kit" / "tests" / "guard_kit_tests.rs"
        tests_rs.parent.mkdir(parents=True, exist_ok=True)
        tests_rs.write_text(
            "fn test_ws() { let _ = ex_guard_kit::audit_parsed_verifiers(&parsed, \"a.rs\"); }\n",
            encoding="utf-8",
        )

    def test_rejects_body_compact_in_code_but_ignores_comments_and_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            crate_lib = root / "exercises" / "ex-01-demo" / "src" / "lib.rs"
            crate_lib.parent.mkdir(parents=True, exist_ok=True)
            crate_lib.write_text(
                "fn check(b: &FnBody) -> bool {\n"
                "    b.body_compact().contains(\"?\")\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("body_compact", errors[0])

            # Comments and string literals must not trigger false positives.
            crate_lib.write_text(
                "// body_compact was removed\n"
                "fn check() -> &'static str { \"body_compact\" }\n",
                encoding="utf-8",
            )
            clean_errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, clean_errors)
            self.assertEqual(clean_errors, [])

    def test_rejects_raw_comment_stripper_and_string_enum_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            drills_test = root / "exercises" / "ex-06-demo" / "tests" / "drills.rs"
            drills_test.parent.mkdir(parents=True, exist_ok=True)
            drills_test.write_text(
                "fn strip_rust_comments(src: &str) -> String { src.to_string() }\n"
                "fn enum_decl_has_variants(src: &str) -> bool { !src.is_empty() }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("strip_rust_comments" in e for e in errors), errors)
            self.assertTrue(any("enum_decl_has_variants" in e for e in errors), errors)

    def test_rejects_missing_verifier_audit_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drills_rs = root / "exercises" / "ex-guard-kit" / "src" / "drills.rs"
            drills_rs.parent.mkdir(parents=True, exist_ok=True)
            drills_rs.write_text("pub fn run() {}\n", encoding="utf-8")
            tests_rs = root / "exercises" / "ex-guard-kit" / "tests" / "guard_kit_tests.rs"
            tests_rs.parent.mkdir(parents=True, exist_ok=True)
            tests_rs.write_text("fn main() {}\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("src/drills.rs" in e and "verifier_audit" in e for e in errors), errors)
            self.assertTrue(
                any("tests/guard_kit_tests.rs" in e and "verifier_audit" in e for e in errors),
                errors,
            )

    def test_rejects_inline_parsed_source_parse_in_drill_suite_guard_callbacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            crate_lib = root / "exercises" / "ex-10-demo" / "src" / "lib.rs"
            crate_lib.parent.mkdir(parents=True, exist_ok=True)
            crate_lib.write_text(
                "fn run() {\n"
                "    let _ = DrillSuite::new()\n"
                "        .with_source_guard(|_, raw| {\n"
                "            let parsed = ParsedSource::parse(raw)?;\n"
                "            Ok(())\n"
                "        })\n"
                "        .with_parsed_guard(|_, raw, _parsed| {\n"
                "            let _ = ParsedSource::parse_or_panic(raw);\n"
                "            Ok(())\n"
                "        });\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any(".with_source_guard(...)" in e for e in errors), errors)
            self.assertTrue(any(".with_parsed_guard(...)" in e for e in errors), errors)

    def test_rejects_named_local_helper_calling_parsed_source_parse_in_drill_suite_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            crate_lib = root / "exercises" / "ex-10-demo" / "src" / "lib.rs"
            crate_lib.parent.mkdir(parents=True, exist_ok=True)
            crate_lib.write_text(
                "fn reparse_guard(_name: &str, raw: &str) -> Result<(), String> {\n"
                "    let _ = ParsedSource::parse(raw);\n"
                "    Ok(())\n"
                "}\n"
                "fn run() {\n"
                "    let _ = DrillSuite::new().with_source_guard(reparse_guard);\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("reparse_guard", errors[0])
            self.assertIn("ParsedSource::parse*", errors[0])

    def test_accepts_single_pass_drill_suite_guards_and_ignores_ex_guard_kit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            # ex-guard-kit's own tests may exercise with_source_guard + ParsedSource::parse directly.
            gk_tests = root / "exercises" / "ex-guard-kit" / "tests" / "guard_kit_tests.rs"
            gk_tests.write_text(
                "fn test_ws() {\n"
                "    let _ = ex_guard_kit::audit_parsed_verifiers(&parsed, \"a.rs\");\n"
                "    let _ = DrillSuite::new().with_source_guard(|_, raw| {\n"
                "        let _ = ParsedSource::parse(raw)?;\n"
                "        Ok(())\n"
                "    });\n"
                "}\n",
                encoding="utf-8",
            )
            # Learner crate using contract_backed_source_guard and single-pass with_parsed_guard.
            crate_lib = root / "exercises" / "ex-10-demo" / "src" / "lib.rs"
            crate_lib.parent.mkdir(parents=True, exist_ok=True)
            crate_lib.write_text(
                "fn run() {\n"
                "    let _ = DrillSuite::new()\n"
                "        .with_source_guard(ex_guard_kit::contract_backed_source_guard)\n"
                "        .with_parsed_guard(|_, _, parsed| {\n"
                "            let _ = parsed.find_fn(\"foo\");\n"
                "            Ok(())\n"
                "        });\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(errors, [])

    def test_real_repo_passes_exercise_guard_anti_regression(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        errors: list[str] = []
        verify_course.verify_exercise_guard_anti_regression(repo_root, errors)
        self.assertEqual(errors, [])


class TestVerifierRemediationBundleRegressions(unittest.TestCase):
    def test_parse_rust_type_param_bounds_strips_default_type_arguments(self) -> None:
        self.assertEqual(
            verify_course.parse_rust_type_param_bounds("S = Active"),
            ({"S": None}, {"S"}),
        )
        self.assertEqual(
            verify_course.parse_rust_type_param_bounds("S = crate::Active"),
            ({"S": None}, {"S"}),
        )
        self.assertEqual(
            verify_course.parse_rust_type_param_bounds("S: sealed::Sealed = Active"),
            ({"S": "sealed::Sealed"}, {"S"}),
        )
        self.assertEqual(
            verify_course.parse_rust_type_param_bounds(
                "'a, const N: usize, S: Foo<Item = u8> + Copy = crate::Bar<u8>"
            ),
            ({"S": "Foo<Item = u8> + Copy"}, {"'a", "N", "S"}),
        )

    def test_verify_typestate_code_rejects_default_param_and_decoy_copy_bound(self) -> None:
        # Unsealed typestate with default type argument `S = Active`
        unsealed_default = """
        use std::marker::PhantomData;
        pub mod sealer {
            use super::PhantomData;
            mod sealed { pub trait Sealed {} }
            pub struct Active(());
            pub struct AeadSealer<S = Active> {
                _state: PhantomData<fn() -> S>,
            }
            impl AeadSealer<Active> {}
        }
        """
        errors_default: list[str] = []
        verify_course._verify_typestate_code(unsealed_default, "lesson.md:10", errors_default)
        self.assertTrue(
            any("AeadSealer" in e and "mod sealed" in e for e in errors_default),
            errors_default,
        )

        # Decoy `S: Copy` next to an unused `mod sealed`
        decoy_bound = """
        use std::marker::PhantomData;
        pub mod sealer {
            use super::PhantomData;
            mod sealed { pub trait Sealed {} }
            #[derive(Copy, Clone)]
            pub struct Active(());
            pub struct AeadSealer<S: Copy = Active> {
                _state: PhantomData<fn() -> S>,
            }
            impl AeadSealer<Active> {}
        }
        """
        errors_decoy: list[str] = []
        verify_course._verify_typestate_code(decoy_bound, "lesson.md:20", errors_decoy)
        self.assertTrue(
            any("AeadSealer" in e and "mod sealed" in e for e in errors_decoy),
            errors_decoy,
        )

        # Properly sealed `S: SessionState = Active` passes
        sealed_ok = """
        use std::marker::PhantomData;
        pub mod sealer {
            use super::PhantomData;
            mod sealed { pub trait Sealed {} }
            pub trait SessionState: sealed::Sealed {}
            pub struct Active(());
            impl sealed::Sealed for Active {}
            impl SessionState for Active {}
            pub struct AeadSealer<S: SessionState = Active> {
                _state: PhantomData<fn() -> S>,
            }
            impl AeadSealer<Active> {}
        }
        """
        errors_ok: list[str] = []
        verify_course._verify_typestate_code(sealed_ok, "lesson.md:30", errors_ok)
        self.assertEqual(errors_ok, [])

    def test_verifier_sealing_and_secret_derives_scans_production_items_after_cfg_test(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo-cfg" / "src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_text(
                "#[cfg(test)]\n"
                "use std::collections::HashMap;\n\n"
                "#[cfg(test)]\n"
                "mod early_tests {\n"
                "    #[derive(Debug, Clone)]\n"
                "    pub struct TestOnlySecret { secret_key: [u8; 32] }\n"
                "}\n\n"
                "pub trait OpenLateVerifier { fn verify(&self) -> bool; }\n\n"
                "#[derive(Debug)]\n"
                "pub struct LateRawSecret {\n"
                "    secret_key: [u8; 32],\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_verifier_sealing_and_secret_derives(root, errors)
            self.assertTrue(
                any(
                    "examples/demo-cfg/src/lib.rs:10:" in e and "OpenLateVerifier" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "examples/demo-cfg/src/lib.rs:13:" in e and "LateRawSecret" in e
                    for e in errors
                ),
                errors,
            )
            self.assertFalse(
                any("TestOnlySecret" in e for e in errors),
                errors,
            )

    def test_security_drift_guardrails_catches_session_and_extractor_drift_in_markdown(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            body = (
                "pub struct AuthenticatedUser { pub user_id: String }\n"
                "impl<S> FromRequestParts<S> for AuthenticatedUser {}\n"
                "fn verify_token(provided: &str, expected_token: &str) -> bool { provided == expected_token }\n"
                "impl Session<Unauthenticated> {\n"
                "    pub fn new(role: Role) -> Self { todo!() }\n"
                "}\n"
            )
            block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=12,
                info="rust",
                body=body,
                fence_len=3,
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertTrue(
                any("FromRequestParts" in e and "AuthenticatedUser" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("expected_token" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("Session::new" in e and "Role" in e for e in errors),
                errors,
            )

    def test_stale_pending_exemptions_removed(self) -> None:
        self.assertFalse(hasattr(verify_course, "SCIENTIFIC_CLAIMS_LEVEL2_PENDING_EXEMPTIONS"))
        self.assertFalse(hasattr(verify_course, "JSON_REDACTION_LEVEL1_PENDING_EXEMPTIONS"))

    def test_ci_shared_crate_parity_enforces_prefetch_drill_stub_clippy_doctest_and_featured_exercises(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["demo-ex"]\n', encoding="utf-8"
            )
            (root / "examples" / "demo-ex" / "src").mkdir(parents=True)
            (root / "examples" / "demo-ex" / "Cargo.toml").write_text(
                '[package]\nname = "demo-ex"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo-ex" / "src" / "lib.rs").write_text(
                "pub fn ok() {}\n", encoding="utf-8"
            )

            (root / "exercises").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-03-errors-and-macros"]\n', encoding="utf-8"
            )
            ex_dir = root / "exercises" / "ex-03-errors-and-macros"
            (ex_dir / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-errors-and-macros"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\naudit-tags = []\n",
                encoding="utf-8",
            )
            (ex_dir / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True)

            # Missing prefetch before unittest, missing --check-drill-stub-rejection,
            # missing default-feature Clippy/doctests, and missing featured exercise checks.
            wf.write_text(
                "on:\n  workflow_dispatch:\njobs:\n  verify:\n    steps:\n"
                "      - run: python3 -m unittest discover -s scripts -p 'test_*.py'\n"
                "      - run: cargo fetch --locked --manifest-path examples/Cargo.toml\n"
                "      - run: cargo fetch --locked --manifest-path exercises/Cargo.toml\n"
                "      - run: python3 scripts/verify_course.py --strict-source-urls\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "      - run: cargo clippy --locked --manifest-path examples/Cargo.toml --workspace --all-targets --all-features -- -D warnings\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --all-features --doc\n"
                "      - run: cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace --all-targets --all-features -- -D warnings\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, bad_errors)
            self.assertTrue(
                any("cargo fetch --locked --manifest-path examples/Cargo.toml" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("cargo fetch --locked --manifest-path exercises/Cargo.toml" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("--check-drill-stub-rejection" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("examples/Cargo.toml --workspace --all-targets" in e and "Clippy" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/Cargo.toml --workspace --all-targets" in e and "Clippy" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/Cargo.toml --workspace --doc" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-03-errors-and-macros --no-default-features --no-run" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-03-errors-and-macros --no-default-features --doc" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-03-errors-and-macros --no-default-features --all-targets" in e for e in bad_errors),
                bad_errors,
            )

            # Complete workflow passes cleanly
            wf.write_text(
                "on:\n  workflow_dispatch:\njobs:\n  verify:\n    steps:\n"
                "      - run: cargo fetch --locked --manifest-path examples/Cargo.toml\n"
                "      - run: cargo fetch --locked --manifest-path exercises/Cargo.toml\n"
                "      - run: python3 -m unittest discover -s scripts -p 'test_*.py'\n"
                "      - run: python3 scripts/verify_course.py --strict-source-urls --check-drill-stub-rejection\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "      - run: cargo clippy --locked --manifest-path examples/Cargo.toml --workspace --all-targets -- -D warnings\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --no-default-features --no-run\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --no-default-features --doc\n"
                "      - run: cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --no-default-features --all-targets -- -D warnings\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --doc\n"
                "      - run: cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_lesson_governance_rejects_unpinned_plain_fence_nearmiss_and_nostd_unsafe(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / "level-10-os-nostd-and-ebpf" / "01-demo.md"
            md_file.parent.mkdir(parents=True)
            md_text = (
                "# Demo\n\n"
                "```rust\n"
                "fn main() {\n"
                "    let x: u32 = \"bad\"; // ❌ type mismatch\n"
                "}\n"
                "```\n\n"
                "```rust\n"
                "// [no_std: conceptual bare-metal snippet]\n"
                "fn write_reg(ptr: *mut u32, val: u32) {\n"
                "    unsafe { core::ptr::write_volatile(ptr, val); }\n"
                "}\n"
                "```\n"
            )
            md_file.write_text(md_text, encoding="utf-8")
            blocks = [
                b
                for b in verify_course.extract_fenced_blocks(md_file, md_text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                md_file, md_text, blocks, root, errors
            )
            self.assertTrue(
                any("E####" in e and "lesson-governance lint" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("no_std" in e and "// SAFETY:" in e for e in errors),
                errors,
            )

    def test_cross_lesson_near_duplicate_positive_block_detector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l1 = root / "level-05-web-and-databases" / "03b-demo.md"
            l2 = root / "level-06-web-and-application-security" / "05c-demo.md"
            l1.parent.mkdir(parents=True)
            l2.parent.mkdir(parents=True)

            shared_body = (
                "fn webhook_mac(secret: &[u8], ts: u64, nonce: &str, payload: &[u8]) -> u64 {\n"
                "    let mut h: u64 = 0xcbf29ce484222325;\n"
                "    for &b in secret { h ^= u64::from(b); h = h.wrapping_mul(0x100000001b3); }\n"
                "    for b in ts.to_be_bytes() { h ^= u64::from(b); h = h.wrapping_mul(0x100000001b3); }\n"
                "    for &b in nonce.as_bytes() { h ^= u64::from(b); h = h.wrapping_mul(0x100000001b3); }\n"
                "    for &b in payload { h ^= u64::from(b); h = h.wrapping_mul(0x100000001b3); }\n"
                "    h\n"
                "}\n"
                "fn main() {\n"
                "    let mac = webhook_mac(b\"k\", 1, \"n\", b\"p\");\n"
                "    assert_ne!(mac, 0);\n"
                "}\n"
            )
            l1.write_text(f"# L1\n\n```rust\n{shared_body}```\n", encoding="utf-8")
            l2.write_text(
                f"# L2\n\n```rust\n// slightly different comment\n{shared_body}```\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_no_near_duplicate_positive_blocks(
                root, errors, lesson_files=[l1, l2]
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("near-duplicate-positive lint", errors[0])

    def test_invariant_secret_zeroize_guard_checks_markdown_fences_and_allows_compile_fail(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-09-networking-crypto-and-pqc" / "02-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "# Demo\n\n"
                "```rust\n"
                "// [خارجي: يتطلب zeroize]\n"
                "#[derive(Zeroize, ZeroizeOnDrop)]\n"
                "struct OutboundNonce([u8; 12]);\n"
                "```\n\n"
                "```rust,compile_fail,E0599\n"
                "#[derive(Zeroize)]\n"
                "struct OutboundNonce([u8; 12]);\n"
                "```\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_invariant_secret_zeroize_guard(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("OutboundNonce", errors[0])
            self.assertIn("invariant-zeroize-guard lint", errors[0])

    def test_formal_file_prose_symbol_check_catches_channel_lease_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            formal_file = root / "examples" / "level-12-verification" / "formal" / "verus_ring_buffer.rs"
            formal_file.parent.mkdir(parents=True)
            formal_file.write_text(
                "pub mod ring_buffer {\n"
                "    pub tracked struct WritePermit { token: u64 }\n"
                "    pub struct BoundedRingBuffer { cap: usize }\n"
                "}\n",
                encoding="utf-8",
            )
            lesson = root / "level-12-formal-verification-and-capstone" / "03-demo.md"
            lesson.parent.mkdir(parents=True)
            bad_text = (
                "# Verus\n\n"
                "We define `ChannelLease` (`pub tracked struct ChannelLease { token: u64 }`) "
                "in [`formal/verus_ring_buffer.rs`](../examples/level-12-verification/formal/verus_ring_buffer.rs).\n\n"
                "```rust\n"
                "// [أداة: يتطلب مدقّق Verus — الملف الكامل في examples/level-12-verification/formal/verus_ring_buffer.rs]\n"
                "pub tracked struct ChannelLease { token: u64 }\n"
                "```\n"
            )
            lesson.write_text(bad_text, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(lesson, bad_text, root, bad_errors)
            self.assertTrue(
                any("ChannelLease" in e and "verus_ring_buffer.rs" in e for e in bad_errors),
                bad_errors,
            )

            good_text = bad_text.replace("ChannelLease", "WritePermit")
            lesson.write_text(good_text, encoding="utf-8")
            good_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(lesson, good_text, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_self_attesting_provenance_struct_guardrail_in_examples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            policy_rs = root / "examples" / "level-11-security" / "src" / "policy.rs"
            policy_rs.parent.mkdir(parents=True)

            bad_cases = [
                (
                    "direct_deserialize",
                    "#[derive(Debug, Clone, Deserialize)]\n"
                    "pub struct SlsaProvenance {\n"
                    "    pub artifact_name: String,\n"
                    "    pub trusted_builder: String,\n"
                    "}\n",
                ),
                (
                    "qualified_serde_deserialize_with_intermediate_attr",
                    "#[derive(Debug)]\n"
                    "#[derive(serde::Deserialize)]\n"
                    "#[serde(deny_unknown_fields)]\n"
                    "pub struct AttestationPayload {\n"
                    "    #[serde(rename = \"builder\")]\n"
                    "    pub trusted_builder: String,\n"
                    "}\n",
                ),
            ]
            for label, code in bad_cases:
                with self.subTest(case=label):
                    policy_rs.write_text(code, encoding="utf-8")
                    errors: list[str] = []
                    verify_course.verify_rust_file_security_drift_guardrails(
                        policy_rs, code, root, errors
                    )
                    self.assertEqual(len(errors), 1, errors)
                    self.assertIn("trusted_builder", errors[0])
                    self.assertIn("security-drift lint", errors[0])

            good_code = (
                "#[derive(Debug, Clone, PartialEq, Eq)]\n"
                "pub struct TrustedRootPolicy {\n"
                "    pub trusted_builder: String,\n"
                "}\n\n"
                "#[derive(Debug, Clone, Serialize, Deserialize)]\n"
                "pub struct SlsaProvenance {\n"
                "    pub artifact_name: String,\n"
                "    pub builder_id: String,\n"
                "    // trusted_builder: String,\n"
                "}\n"
            )
            policy_rs.write_text(good_code, encoding="utf-8")
            good_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                policy_rs, good_code, root, good_errors
            )
            self.assertEqual(good_errors, [])

            # Guardrail scopes to `examples/` (does not reject `exercises/`)
            ex_rs = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex_rs.parent.mkdir(parents=True)
            ex_code = (
                "#[derive(Deserialize)]\n"
                "pub struct SlsaProvenance {\n"
                "    pub trusted_builder: String,\n"
                "}\n"
            )
            ex_rs.write_text(ex_code, encoding="utf-8")
            ex_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ex_rs, ex_code, root, ex_errors
            )
            self.assertEqual(ex_errors, [])


class AuthorityPrimitivesBoundaryTests(unittest.TestCase):
    def _write(self, root: pathlib.Path, rel: str, content: str) -> pathlib.Path:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def _seed_valid_repo(self, root: pathlib.Path) -> None:
        self._write(
            root,
            "examples/authority-primitives/Cargo.toml",
            '[package]\nname = "authority-primitives"\nversion = "0.1.0"\nedition = "2024"\n',
        )
        self._write(
            root,
            "examples/level-05-web-db/Cargo.toml",
            '[package]\nname = "level-05-web-db"\nversion = "0.1.0"\n'
            '[dependencies]\nauthority-primitives = { path = "../authority-primitives" }\n',
        )
        self._write(
            root,
            "examples/level-06-web-security/Cargo.toml",
            '[package]\nname = "level-06-web-security"\nversion = "0.1.0"\n'
            '[dependencies]\nauthority-primitives = { path = "../authority-primitives" }\n',
        )
        self._write(
            root,
            "examples/level-05-web-db/src/grpc_web.rs",
            "use authority_primitives::CorsAllowOrigin;\n"
            "pub fn validate_grpc_web_cors() { let _ = CorsAllowOrigin::Wildcard; }\n",
        )
        self._write(
            root,
            "examples/level-06-web-security/src/modern_auth/webauthn.rs",
            "use authority_primitives::{HttpOrigin, OwnedAuthority};\n"
            "pub struct WebAuthnVerifier { expected_origin: OwnedAuthority<HttpOrigin> }\n",
        )
        self._write(
            root,
            "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs",
            "use authority_primitives::HttpsIssuer;\n"
            "struct PendingOAuthState { expected_issuer: Option<HttpsIssuer> }\n",
        )
        self._write(
            root,
            "examples/level-06-web-security/src/auth/email.rs",
            "pub fn parse(domain: &str) -> bool { authority_primitives::is_valid_dns_name(domain) }\n",
        )
        self._write(
            root,
            "exercises/ex-05-web-db/src/grpc_web.rs",
            'pub enum GrpcWebError { InvalidAllowOrigin(String) }\n'
            '// tests: "null", "javascript:alert(1)"\n',
        )

    def test_passes_when_all_boundaries_use_authority_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_valid_repo(root)
            errors: list[str] = []
            verify_course.verify_authority_primitives_boundaries(root, errors)
            self.assertEqual(errors, [])

    def test_detects_missing_dep_and_raw_string_origin_issuer_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_valid_repo(root)
            # 1. Missing authority-primitives dependency in level-05-web-db
            self._write(
                root,
                "examples/level-05-web-db/Cargo.toml",
                '[package]\nname = "level-05-web-db"\nversion = "0.1.0"\n[dependencies]\n',
            )
            # 2. Raw-string CORS check regression
            self._write(
                root,
                "examples/level-05-web-db/src/grpc_web.rs",
                'pub fn validate_grpc_web_cors(origin: &str) -> bool { origin.trim() != "*" }\n',
            )
            # 3. Raw-string WebAuthn expected_origin regression
            self._write(
                root,
                "examples/level-06-web-security/src/modern_auth/webauthn.rs",
                "pub struct WebAuthnVerifier { expected_origin: String }\n",
            )
            # 4. Raw-string OAuth expected_issuer regression
            self._write(
                root,
                "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs",
                "struct PendingOAuthState { expected_issuer: String }\n",
            )
            # 5. Hand-rolled DNS check regression in email.rs
            self._write(
                root,
                "examples/level-06-web-security/src/auth/email.rs",
                "pub fn parse(domain: &str) -> bool { domain.split('.').all(|l| !l.is_empty()) }\n",
            )
            # 6. Weak ex-05 CORS contract regression
            self._write(
                root,
                "exercises/ex-05-web-db/src/grpc_web.rs",
                "pub enum GrpcWebError { WildcardWithCredentials }\n",
            )

            errors: list[str] = []
            verify_course.verify_authority_primitives_boundaries(root, errors)
            joined = "\n".join(errors)
            self.assertIn("examples/level-05-web-db/Cargo.toml", joined)
            self.assertIn("examples/level-05-web-db/src/grpc_web.rs", joined)
            self.assertIn("examples/level-06-web-security/src/modern_auth/webauthn.rs", joined)
            self.assertIn("examples/level-06-web-security/src/modern_auth/oauth_mixup.rs", joined)
            self.assertIn("examples/level-06-web-security/src/auth/email.rs", joined)
            self.assertIn("exercises/ex-05-web-db/src/grpc_web.rs", joined)
            self.assertGreaterEqual(len(errors), 6, errors)


class TestBlockingInAsyncAndParallelRustc(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, info: str, body: str, line_no: int = 10) -> verify_course.CodeBlock:
        return verify_course.CodeBlock(
            file_path=root / "level-03-tooling-errors-testing-macros" / "02-error-engineering.md",
            line_no=line_no,
            info=info,
            body=body,
            fence_len=3,
        )

    def test_blocking_in_async_guardrails_rejects_blocking_and_allows_exemptions(self) -> None:
        root = pathlib.Path("/tmp")

        # 1. Positive external async fn calling std::fs::read_to_string must fail
        bad_fs = self._make_block(
            root,
            "rust",
            "// [خارجي: يتطلب حزم tokio]\n"
            "async fn load_policy() -> std::io::Result<String> {\n"
            '    std::fs::read_to_string("policy.toml")\n'
            "}\n",
        )
        errors: list[str] = []
        verify_course.verify_security_drift_guardrails(bad_fs, root, errors)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("std::fs::*", errors[0])

        # 2. Positive async fn calling std::thread::sleep and std::net::TcpListener must fail
        bad_sleep_tcp = self._make_block(
            root,
            "rust",
            "pub async fn bad_worker() {\n"
            "    std::thread::sleep(std::time::Duration::from_millis(5));\n"
            '    let _ = std::net::TcpListener::bind("127.0.0.1:0");\n'
            "}\n",
        )
        errors_multi: list[str] = []
        verify_course.verify_security_drift_guardrails(bad_sleep_tcp, root, errors_multi)
        self.assertEqual(len(errors_multi), 2, errors_multi)
        self.assertTrue(any("std::thread::sleep" in e for e in errors_multi), errors_multi)
        self.assertTrue(any("std::net::Tcp*" in e for e in errors_multi), errors_multi)

        # 3. Async Tokio equivalents (tokio::fs / tokio::net::TcpListener) must pass
        good_tokio = self._make_block(
            root,
            "rust",
            "// [خارجي: يتطلب حزم tokio]\n"
            "async fn serve_with_drain() -> std::io::Result<()> {\n"
            '    let _cfg = tokio::fs::read_to_string("policy.toml").await?;\n'
            '    let _listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;\n'
            "    Ok(())\n"
            "}\n",
        )
        errors_good: list[str] = []
        verify_course.verify_security_drift_guardrails(good_tokio, root, errors_good)
        self.assertEqual(errors_good, [])

        # 4. Blocking calls inside spawn_blocking closures must pass
        good_spawn_blocking = self._make_block(
            root,
            "rust",
            "// [خارجي: يتطلب حزم tokio]\n"
            "async fn load_in_pool() -> std::io::Result<String> {\n"
            "    tokio::task::spawn_blocking(|| {\n"
            "        std::thread::sleep(std::time::Duration::from_millis(1));\n"
            '        std::fs::read_to_string("policy.toml")\n'
            "    }).await.unwrap()\n"
            "}\n",
        )
        errors_pool: list[str] = []
        verify_course.verify_security_drift_guardrails(good_spawn_blocking, root, errors_pool)
        self.assertEqual(errors_pool, [])

        # 5. Intentional negative demos (// ❌ and compile_fail) must remain exempt
        neg_comment = self._make_block(
            root,
            "rust",
            "// ❌ حظر الخيط داخل async fn\n"
            "async fn bad_demo() {\n"
            "    std::thread::sleep(std::time::Duration::from_secs(1));\n"
            "}\n",
        )
        neg_compile_fail = self._make_block(
            root,
            "rust,compile_fail,E0308",
            "async fn bad_compile_fail() {\n"
            '    let _ = std::fs::read_to_string("policy.toml");\n'
            "}\n",
        )
        errors_exempt: list[str] = []
        verify_course.verify_security_drift_guardrails(neg_comment, root, errors_exempt)
        verify_course.verify_security_drift_guardrails(neg_compile_fail, root, errors_exempt)
        self.assertEqual(errors_exempt, [])

    def test_skip_compile_invokes_zero_rustc_subprocesses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # Minimal valid layout with an exercise crate that has a drill and a string literal
            drills_dir = root / "exercises" / "ex-01-demo" / "drills"
            src_dir = root / "exercises" / "ex-01-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_demo.rs").write_text(
                "//! E0382\nfn demo_drill_fn() { let s = String::new(); drop(s); println!(\"{s}\"); }\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                'pub const FIXTURE: &str = "fn demo_drill_fn() {} fn main() { demo_drill_fn(); }";\n',
                encoding="utf-8",
            )

            with unittest.mock.patch.object(verify_course.subprocess, "run") as mock_run:
                errors: list[str] = []
                verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(
                    root, errors, skip_compile=True
                )
                self.assertEqual(mock_run.call_count, 0)
                self.assertEqual(errors, [])

    def test_parallel_exercise_drills_preserve_deterministic_error_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            work = root / "work"
            work.mkdir()
            drills_dir = root / "exercises" / "ex-01-demo" / "drills"
            drills_dir.mkdir(parents=True)
            # Three drills that all unexpectedly compile cleanly so each produces an error
            for idx in (1, 2, 3):
                (drills_dir / f"0{idx}_clean.rs").write_text(
                    "//! E0382\nfn main() {}\n",
                    encoding="utf-8",
                )

            stats = verify_course.Stats()
            errors: list[str] = []
            verify_course.verify_exercise_drills(root, work, stats, errors, verbose=False)
            self.assertEqual(len(errors), 3, errors)
            self.assertIn("01_clean.rs:1:", errors[0])
            self.assertIn("02_clean.rs:1:", errors[1])
            self.assertIn("03_clean.rs:1:", errors[2])


if __name__ == "__main__":
    unittest.main()
