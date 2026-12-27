#!/usr/bin/env python3
"""Unit tests for Level 1 & Level 2 rules in `verifier.concept_manifest`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.pedagogical_ordering import (  # noqa: E402
    verify_pedagogical_ordering,
)


class TestConceptManifestL1L2(unittest.TestCase):
    """Verify cross-level and intra-level concept rules for Levels 1 and 2."""

    def _check(self, rel_posix: str, rust_code: str) -> list[str]:
        md_body = f"# Test\n\n```rust\n{rust_code}\n```\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_posix
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_pedagogical_ordering(md_file, md_body, root, errors)
            return errors

    def test_level_01_rejects_level_2_and_3_constructs(self) -> None:
        sample = "\n".join(
            [
                "use std::borrow::Cow;",
                "use std::fs::read_to_string;",
                "mod inner { pub fn f() {} }",
                "#[test]",
                "fn check() {",
                "    let o: Option<u32> = Some(1);",
                "    let r: Result<u32, u8> = Ok(o.unwrap_or(0));",
                "    let _ = r?;",
                "    let _c: Cow<str> = Cow::Borrowed(\"ok\");",
                "    let v = [1, 2];",
                "    let _s: Vec<_> = v.iter().map(|x| x).collect();",
                "    let _p = std::process::ExitCode::SUCCESS;",
                "    assert_eq!(1, 1);",
                "}",
            ]
        )
        errs = self._check("level-01-foundations/06-utf8-strings-and-os-paths.md", sample)
        for needle in (
            "`Option`",
            "`Some`",
            "`Result`",
            "`Ok`",
            "`.unwrap_or(`",
            "`?`",
            "`Cow`",
            "`.iter(`",
            "`.map(`",
            "`.collect(`",
            "`use`",
            "`pub`",
            "`assert_eq!`",
            "`mod inner`",
            "`#[test]`",
            "`std::process::`",
        ):
            self.assertTrue(
                any(needle in e for e in errs),
                f"Expected error mentioning {needle!r}, got: {errs}",
            )

    def test_level_02_allows_level_2_constructs_and_rejects_level_3(self) -> None:
        l2_ok = "\n".join(
            [
                "fn demo(xs: &[u32]) -> Result<Vec<u32>, u8> {",
                "    let _c: std::borrow::Cow<str> = std::borrow::Cow::Borrowed(\"ok\");",
                "    let out: Vec<u32> = xs.iter().copied().collect();",
                "    let v = Some(1u32).ok_or(0u8)?;",
                "    let msg = format!(\"v={v}\");",
                "    println!(\"{msg}\");",
                "    // v=1",
                "    Ok(out)",
                "}",
            ]
        )
        self.assertEqual(
            self._check("level-02-domain-and-abstractions/05-iterators-and-closures.md", l2_ok),
            [],
        )

        l2_bad_l3 = "\n".join(
            [
                "use std::borrow::Cow;",
                "pub fn helper() {}",
                "mod sealed { pub trait Sealed {} }",
                "#[test]",
                "fn t() {",
                "    let _ = std::io::stdin();",
                "    assert_eq!(1, 1);",
                "}",
            ]
        )
        errs = self._check(
            "level-02-domain-and-abstractions/05-iterators-and-closures.md", l2_bad_l3
        )
        for needle in (
            "`use`",
            "`pub`",
            "`assert_eq!`",
            "`mod sealed`",
            "`#[test]`",
            "`std::io::`",
        ):
            self.assertTrue(
                any(needle in e for e in errs),
                f"Expected Level 3 error mentioning {needle!r}, got: {errs}",
            )

        # Level 3 lesson 3.1 allows use, pub, mod, #[test], while rejecting assert_eq! (3.3) and std::io:: (3.5)
        l3_1_errs = self._check(
            "level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md", l2_bad_l3
        )
        self.assertTrue(any("`assert_eq!`" in e for e in l3_1_errs), l3_1_errs)
        self.assertTrue(any("`std::io::`" in e for e in l3_1_errs), l3_1_errs)
        for allowed_in_3_1 in ("`use`", "`pub`", "`mod sealed`", "`#[test]`"):
            self.assertFalse(
                any(allowed_in_3_1 in e for e in l3_1_errs),
                f"Did not expect {allowed_in_3_1!r} error in 3.1, got: {l3_1_errs}",
            )

        # Level 3 lesson 3.3 allows assert_eq! and still rejects std::io:: (introduced in 3.5)
        l3_3_errs = self._check(
            "level-03-tooling-errors-testing-macros/03-testing-and-documentation.md", l2_bad_l3
        )
        self.assertFalse(any("`assert_eq!`" in e for e in l3_3_errs), l3_3_errs)
        self.assertTrue(any("`std::io::`" in e for e in l3_3_errs), l3_3_errs)

        # Level 3 lesson 3.5 allows use, pub, assert_eq!, mod, #[test], and std::io::
        self.assertEqual(
            self._check(
                "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md",
                l2_bad_l3,
            ),
            [],
        )

    def test_level_01_rejects_format_and_lesson_1_1_rejects_compound_assignment(self) -> None:
        fmt_errs = self._check(
            "level-01-foundations/06-utf8-strings-and-os-paths.md",
            'let s = format!("v={}", 1);\nprintln!("{s}");\n// v=1\n',
        )
        self.assertTrue(any("`format!`" in e for e in fmt_errs), fmt_errs)

        l1_1_errs = self._check(
            "level-01-foundations/01-cargo-variables-and-types.md",
            "let mut x = 5u8;\nx += 1;\nx -= 1;\n",
        )
        self.assertTrue(any("`+=`" in e for e in l1_1_errs), l1_1_errs)
        self.assertTrue(any("`-=`" in e for e in l1_1_errs), l1_1_errs)

        self.assertEqual(
            self._check(
                "level-01-foundations/03-memory-model-and-ownership.md",
                "let mut x = 5u8;\nx += 1;\nx -= 1;\nprintln!(\"{x}\");\n// 5\n",
            ),
            [],
        )

    def test_level_02_intra_level_cow_iterators_and_closures(self) -> None:
        cow_code = "let _: std::borrow::Cow<str> = std::borrow::Cow::Borrowed(\"a\");\n"
        self.assertTrue(
            self._check(
                "level-02-domain-and-abstractions/03-associated-types-and-trait-objects.md",
                cow_code,
            )
        )
        self.assertEqual(
            self._check(
                "level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md",
                cow_code,
            ),
            [],
        )

        iter_and_closure = (
            "let xs = [1, 2];\n"
            "let _ = xs.iter().map(|x| x + 1).collect::<Vec<_>>();\n"
            "let f = |v: u32| v * 2;\n"
            "let _ = f(3);\n"
        )
        errs_l2_4 = self._check(
            "level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md",
            iter_and_closure,
        )
        self.assertTrue(any("iterator adapter" in e for e in errs_l2_4), errs_l2_4)
        self.assertTrue(any("closure syntax" in e for e in errs_l2_4), errs_l2_4)
        self.assertEqual(
            self._check(
                "level-02-domain-and-abstractions/05-iterators-and-closures.md",
                iter_and_closure,
            ),
            [],
        )

    def test_comments_and_strings_are_masked(self) -> None:
        safe_code = (
            "// Option, Result, Cow, mod sealed, #[test], use std::fs::read\n"
            'println!("debug={:?} Option Result mod", [1, 2]);\n'
            "// debug=[1, 2] Option Result mod\n"
        )
        self.assertEqual(
            self._check("level-01-foundations/02-functions-and-control-flow.md", safe_code),
            [],
        )


if __name__ == "__main__":
    unittest.main()
