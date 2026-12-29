#!/usr/bin/env python3
"""Focused unit tests split from `test_cargo_checks.py` (part 08)."""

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


class TestRustSnippetAutoWrap(unittest.TestCase):
    def test_prepare_rust_block_source_wraps_unwrapped_snippets(self) -> None:
        snippet = 'let x = 5;\nprintln!("x = {x}");\n'
        wrapped = verify_course.prepare_rust_block_source(snippet)
        self.assertTrue(wrapped.startswith("fn main() {\n"))
        self.assertIn("let x = 5;\n", wrapped)
        self.assertIn('println!("x = {x}");\n', wrapped)
        self.assertTrue(wrapped.rstrip().endswith("}"))

    def test_prepare_rust_block_source_wraps_const_static_and_near_miss(self) -> None:
        const_snippet = (
            'const MAX_CONN: u16 = 4_096;\n'
            'static TAG: &str = "rx";\n'
            'println!("{MAX_CONN} {TAG}");\n'
        )
        wrapped_const = verify_course.prepare_rust_block_source(const_snippet)
        self.assertTrue(wrapped_const.startswith("fn main() {\n"))
        self.assertIn("const MAX_CONN: u16 = 4_096;\n", wrapped_const)
        self.assertIn('static TAG: &str = "rx";\n', wrapped_const)

        near_miss = '// ❌\nlet mut input = "42";\ninput = input.len(); // E0308\n'
        wrapped_nm = verify_course.prepare_rust_block_source(near_miss)
        self.assertTrue(wrapped_nm.startswith("fn main() {\n"))
        self.assertIn("input = input.len(); // E0308\n", wrapped_nm)

    def test_prepare_rust_block_source_hoists_crate_inner_attributes(self) -> None:
        snippet = (
            "#![allow(unused_variables)]\n"
            "#![allow(\n"
            "    dead_code,\n"
            ")]\n"
            "let x = 42;\n"
        )
        wrapped = verify_course.prepare_rust_block_source(snippet)
        main_idx = wrapped.index("fn main() {")
        attr1_idx = wrapped.index("#![allow(unused_variables)]")
        attr2_idx = wrapped.index("#![allow(")
        let_idx = wrapped.index("let x = 42;")
        self.assertLess(attr1_idx, main_idx)
        self.assertLess(attr2_idx, main_idx)
        self.assertLess(main_idx, let_idx)

    def test_prepare_rust_block_source_skips_existing_main_and_non_bin_modes(self) -> None:
        with_main = 'fn main() {\n    println!("hi");\n}\n'
        self.assertEqual(verify_course.prepare_rust_block_source(with_main), with_main)

        test_block = "#[test]\nfn works() { assert_eq!(2 + 2, 4); }\n"
        self.assertEqual(
            verify_course.prepare_rust_block_source(test_block, compile_mode="test"),
            test_block,
        )

        nostd_block = "#![no_std]\npub fn add(a: u32, b: u32) -> u32 { a + b }\n"
        self.assertEqual(
            verify_course.prepare_rust_block_source(nostd_block, compile_mode="nostd_lib"),
            nostd_block,
        )

        lib_block = "pub fn helper() -> u8 { 1 }\n"
        self.assertEqual(
            verify_course.prepare_rust_block_source(
                lib_block, compile_mode="bin", info_tokens=("rust", "lib")
            ),
            lib_block,
        )
        self.assertEqual(
            verify_course.prepare_rust_block_source(
                lib_block, compile_mode="bin", info_tokens=("rust", "ignore")
            ),
            lib_block,
        )

    def test_prepare_rust_block_source_ignores_fn_main_in_comments_and_strings(self) -> None:
        snippet = '// fn main() is taught later\nlet s = "fn main() {}";\nprintln!("{s}");\n'
        wrapped = verify_course.prepare_rust_block_source(snippet)
        self.assertTrue(wrapped.startswith("fn main() {\n"))

    def test_verify_rust_block_compiles_unwrapped_positive_const_attr_and_nearmiss(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            md_path = tmp_path / "lesson.md"
            md_text = (
                "```rust\n"
                "let x = 5;\n"
                'println!("x = {x}");\n'
                "```\n\n"
                "```rust\n"
                "#![allow(dead_code)]\n"
                "const MAX_CONN: u16 = 4_096;\n"
                'static TAG: &str = "rx";\n'
                'println!("{MAX_CONN} {TAG}");\n'
                "```\n\n"
                "```rust\n"
                "// ❌\n"
                'let mut input = "42";\n'
                "input = input.len(); // E0308\n"
                "```\n\n"
                "```rust\n"
                "fn main() {\n"
                "    let x = 5;\n"
                '    println!("x = {x}");\n'
                "}\n"
                "```\n"
            )
            md_path.write_text(md_text, encoding="utf-8")
            blocks = verify_course.extract_fenced_blocks(md_path, md_text)
            self.assertEqual(len(blocks), 4)

            stats = verify_course.Stats()
            errors: list[str] = []
            for block in blocks:
                verify_course.verify_rust_block(
                    block, tmp_path, tmp_path, stats, errors, verbose=False
                )
            self.assertEqual(errors, [])
            self.assertEqual(stats.positive_ok, 3)
            self.assertEqual(stats.nearmiss_ok, 1)

class TestWorkspaceFormatting(unittest.TestCase):
    def test_verify_workspace_formatting_passes_on_clean_workspaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for ws in ("examples", "exercises"):
                manifest = root / ws / "Cargo.toml"
                manifest.parent.mkdir(parents=True, exist_ok=True)
                manifest.write_text("[workspace]\nmembers = []\n", encoding="utf-8")

            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.subprocess.run", side_effect=fake_run):
                verify_course.verify_workspace_formatting(root, errors)

            self.assertEqual(errors, [])
            self.assertEqual(len(calls), 2)
            self.assertEqual(
                calls[0],
                [
                    "cargo",
                    "fmt",
                    "--manifest-path",
                    str(root / "examples" / "Cargo.toml"),
                    "--",
                    "--check",
                ],
            )
            self.assertEqual(
                calls[1],
                [
                    "cargo",
                    "fmt",
                    "--manifest-path",
                    str(root / "exercises" / "Cargo.toml"),
                    "--",
                    "--check",
                ],
            )

    def test_verify_workspace_formatting_reports_manifest_and_diff_summary_on_failure(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for ws in ("examples", "exercises"):
                manifest = root / ws / "Cargo.toml"
                manifest.parent.mkdir(parents=True, exist_ok=True)
                manifest.write_text("[workspace]\nmembers = []\n", encoding="utf-8")

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                if "exercises/Cargo.toml" in cmd[3]:
                    diff_out = (
                        f"Diff in {root.resolve()}/exercises/ex-guard-kit/src/lib.rs:59:\n"
                        "-    a, b,\n"
                        "+    a,\n"
                        f"Diff in {root.resolve()}/exercises/ex-09-constant-time/tests/tlv_differential.rs:358:\n"
                    )
                    return subprocess.CompletedProcess(cmd, 1, stdout=diff_out, stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.subprocess.run", side_effect=fake_run):
                verify_course.verify_workspace_formatting(root, errors)

            self.assertEqual(len(errors), 1, errors)
            self.assertIn("exercises/Cargo.toml", errors[0])
            self.assertIn("workspace-fmt lint", errors[0])
            self.assertIn("2 diff(s)", errors[0])
            self.assertIn("exercises/ex-guard-kit/src/lib.rs:59:", errors[0])
            self.assertIn("cargo fmt --manifest-path exercises/Cargo.toml", errors[0])
            self.assertNotIn("--all", errors[0])

    def test_verify_workspace_formatting_isolates_workspaces_without_all_flag(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for ws in ("examples", "exercises"):
                manifest = root / ws / "Cargo.toml"
                manifest.parent.mkdir(parents=True, exist_ok=True)
                manifest.write_text("[workspace]\nmembers = []\n", encoding="utf-8")

            seen_cmds: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_cmds.append(cmd)
                self.assertNotIn("--all", cmd)
                if "examples/Cargo.toml" in cmd[3]:
                    diff_out = (
                        f"Diff in {root.resolve()}/examples/level-06-web-security/src/lib.rs:10:\n"
                    )
                    return subprocess.CompletedProcess(cmd, 1, stdout=diff_out, stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.subprocess.run", side_effect=fake_run):
                verify_course.verify_workspace_formatting(root, errors)

            self.assertEqual(len(seen_cmds), 2)
            self.assertEqual(len(errors), 1, errors)
            self.assertTrue(errors[0].startswith("examples/Cargo.toml:"))
            self.assertNotIn("exercises/Cargo.toml", errors[0])
            self.assertIn("cargo fmt --manifest-path examples/Cargo.toml", errors[0])
            self.assertNotIn("--all", errors[0])

    def test_verify_workspace_formatting_handles_timeout_and_skips_missing_manifests(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.subprocess.run") as mock_run:
                verify_course.verify_workspace_formatting(root, errors)
                self.assertEqual(errors, [])
                mock_run.assert_not_called()

            manifest = root / "examples" / "Cargo.toml"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text("[workspace]\nmembers = []\n", encoding="utf-8")

            with mock.patch(
                "verifier.cargo_checks.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd=["cargo", "fmt"], timeout=60),
            ):
                verify_course.verify_workspace_formatting(root, errors)

            self.assertEqual(len(errors), 1, errors)
            self.assertIn("examples/Cargo.toml", errors[0])
            self.assertIn("timed out", errors[0])

    def test_verify_workspace_formatting_scopes_packages_and_nested_members(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_ws = root / "examples"
            (ex_ws / "level-03-core-lib").mkdir(parents=True)
            (ex_ws / "level-09-crypto-pqc").mkdir(parents=True)
            (ex_ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["level-03-core-lib", "level-09-crypto-pqc"]\n',
                encoding="utf-8",
            )
            (ex_ws / "level-03-core-lib" / "Cargo.toml").write_text(
                '[package]\nname = "level-03-core-lib"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (ex_ws / "level-09-crypto-pqc" / "Cargo.toml").write_text(
                '[package]\nname = "level-09-crypto-pqc"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            exer_ws = root / "exercises"
            (exer_ws / "ex-03-errors-and-macros" / "ex-03-proc-macro").mkdir(parents=True)
            (exer_ws / "ex-09-constant-time").mkdir(parents=True)
            (exer_ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = [\n'
                '  "ex-03-errors-and-macros",\n'
                '  "ex-03-errors-and-macros/ex-03-proc-macro",\n'
                '  "ex-09-constant-time",\n'
                ']\n',
                encoding="utf-8",
            )
            (exer_ws / "ex-03-errors-and-macros" / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-errors-and-macros"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (
                exer_ws / "ex-03-errors-and-macros" / "ex-03-proc-macro" / "Cargo.toml"
            ).write_text(
                '[package]\nname = "ex-03-proc-macro"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (exer_ws / "ex-09-constant-time" / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-constant-time"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            cap_dir = root / "capstones" / "mini-cms"
            cap_dir.mkdir(parents=True)
            (cap_dir / "Cargo.toml").write_text(
                '[package]\nname = "mini-cms"\nversion = "0.1.0"\n', encoding="utf-8"
            )
            tools_dir = root / "tools" / "rl-snippet-externs"
            tools_dir.mkdir(parents=True)
            (tools_dir / "Cargo.toml").write_text(
                '[package]\nname = "rl-snippet-externs"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.subprocess.run", side_effect=fake_run):
                verify_course.verify_workspace_formatting(
                    root,
                    errors,
                    scoped_crates={"level-03-core-lib", "ex-03-errors-and-macros"},
                    only_levels={"level-03"},
                )

            self.assertEqual(errors, [])
            self.assertEqual(len(calls), 2)
            self.assertEqual(
                calls[0],
                [
                    "cargo",
                    "fmt",
                    "--manifest-path",
                    str(ex_ws / "Cargo.toml"),
                    "-p",
                    "level-03-core-lib",
                    "--",
                    "--check",
                ],
            )
            self.assertEqual(
                calls[1],
                [
                    "cargo",
                    "fmt",
                    "--manifest-path",
                    str(exer_ws / "Cargo.toml"),
                    "-p",
                    "ex-03-errors-and-macros",
                    "-p",
                    "ex-03-proc-macro",
                    "--",
                    "--check",
                ],
            )

    def test_verify_workspace_formatting_skips_empty_matches_and_includes_level_12_capstones(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_ws = root / "examples"
            (ex_ws / "level-09-crypto-pqc").mkdir(parents=True)
            (ex_ws / "level-12-verification").mkdir(parents=True)
            (ex_ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["level-09-crypto-pqc", "level-12-verification"]\n',
                encoding="utf-8",
            )
            (ex_ws / "level-09-crypto-pqc" / "Cargo.toml").write_text(
                '[package]\nname = "level-09-crypto-pqc"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (ex_ws / "level-12-verification" / "Cargo.toml").write_text(
                '[package]\nname = "level-12-verification"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            exer_ws = root / "exercises"
            exer_ws.mkdir(parents=True)
            (exer_ws / "Cargo.toml").write_text("[workspace]\nmembers = []\n", encoding="utf-8")

            cap_dir = root / "capstones" / "mini-cms"
            cap_dir.mkdir(parents=True)
            (cap_dir / "Cargo.toml").write_text(
                '[package]\nname = "mini-cms"\nversion = "0.1.0"\n', encoding="utf-8"
            )
            tools_dir = root / "tools" / "rl-snippet-externs"
            tools_dir.mkdir(parents=True)
            (tools_dir / "Cargo.toml").write_text(
                '[package]\nname = "rl-snippet-externs"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.subprocess.run", side_effect=fake_run):
                verify_course.verify_workspace_formatting(
                    root,
                    errors,
                    scoped_crates={"level-09-crypto-pqc"},
                    only_levels={"level-09"},
                )

            self.assertEqual(errors, [])
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][3], str(ex_ws / "Cargo.toml"))
            self.assertIn("-p", calls[0])
            self.assertIn("level-09-crypto-pqc", calls[0])

            # Level 12 (capstone-owning) includes capstones/* and tools/rl-snippet-externs.
            calls.clear()
            with mock.patch("verifier.cargo_checks.subprocess.run", side_effect=fake_run):
                verify_course.verify_workspace_formatting(
                    root,
                    errors,
                    scoped_crates={"level-12-verification"},
                    only_levels={"level-12"},
                )

            self.assertEqual(errors, [])
            manifests_checked = [c[3] for c in calls]
            self.assertEqual(
                manifests_checked,
                [
                    str(ex_ws / "Cargo.toml"),
                    str(cap_dir / "Cargo.toml"),
                    str(tools_dir / "Cargo.toml"),
                ],
            )

if __name__ == "__main__":
    unittest.main()
