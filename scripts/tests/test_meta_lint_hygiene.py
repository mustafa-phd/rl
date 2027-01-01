"""Isolated unit tests for `verifier.meta_lint_hygiene` anti-regression guards."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from verifier.meta_lint_hygiene import (
    MAX_LESSON_SNIPPETS_ROOT_LINES,
    MAX_TEST_FUNCTION_LINES,
    check_cross_subpackage_private_helpers,
    check_lesson_snippets_root_caps,
    check_python_test_function_line_caps,
    check_rust_test_function_line_caps,
)


class MetaLintHygieneTest(unittest.TestCase):
    def test_python_test_line_cap_accepts_short_and_rejects_oversized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            tests_dir = root / "scripts" / "tests"
            tests_dir.mkdir(parents=True)
            short_test = tests_dir / "test_ok.py"
            short_test.write_text("def test_short():\n    assert True\n", encoding="utf-8")

            errors: list[str] = []
            check_python_test_function_line_caps(root, errors)
            self.assertEqual(errors, [])

            oversized_body = "\n".join("    x = 1" for _ in range(MAX_TEST_FUNCTION_LINES + 5))
            (tests_dir / "test_big.py").write_text(
                f"def test_too_long():\n{oversized_body}\n",
                encoding="utf-8",
            )
            check_python_test_function_line_caps(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("test_too_long", errors[0])

    def test_rust_test_line_cap_accepts_short_and_rejects_oversized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "demo" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "ok.rs").write_text("#[test]\nfn short_test() {\n    assert_eq!(1, 1);\n}\n", encoding="utf-8")

            errors: list[str] = []
            check_rust_test_function_line_caps(root, errors)
            self.assertEqual(errors, [])

            body = "\n".join("    let _x = 1;" for _ in range(MAX_TEST_FUNCTION_LINES + 5))
            (src_dir / "big.rs").write_text(
                f"#[test]\nfn oversized_rust_test() {{\n{body}\n}}\n",
                encoding="utf-8",
            )
            check_rust_test_function_line_caps(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("oversized_rust_test", errors[0])

    def test_lesson_snippets_root_cap_enforces_100_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            tests_dir = root / "examples" / "level-09-demo" / "tests"
            tests_dir.mkdir(parents=True)
            root_file = tests_dir / "lesson_snippets.rs"
            root_file.write_text("mod sub;\n", encoding="utf-8")

            errors: list[str] = []
            check_lesson_snippets_root_caps(root, errors)
            self.assertEqual(errors, [])

            root_file.write_text(
                "\n".join("// line" for _ in range(MAX_LESSON_SNIPPETS_ROOT_LINES + 5)) + "\n",
                encoding="utf-8",
            )
            check_lesson_snippets_root_caps(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("lesson_snippets.rs", errors[0])

    def test_cross_subpackage_private_helper_guard_rejects_duplicates_and_reintroduction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vdir = root / "scripts" / "verifier"
            (vdir / "security_checks").mkdir(parents=True)
            (vdir / "markdown_checks").mkdir(parents=True)

            (vdir / "security_checks" / "a.py").write_text("def _unique_sec():\n    return 1\n", encoding="utf-8")
            (vdir / "markdown_checks" / "b.py").write_text("def _unique_md():\n    return 2\n", encoding="utf-8")
            errors: list[str] = []
            check_cross_subpackage_private_helpers(vdir, root, errors)
            self.assertEqual(errors, [])

            # Duplicate private helper across two subpackages
            (vdir / "security_checks" / "a.py").write_text("def _shared_ast_scan():\n    return 1\n", encoding="utf-8")
            (vdir / "markdown_checks" / "b.py").write_text("def _shared_ast_scan():\n    return 2\n", encoding="utf-8")
            check_cross_subpackage_private_helpers(vdir, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("_shared_ast_scan", errors[0])

            # Re-introducing a consolidated private helper name
            errors.clear()
            (vdir / "security_checks" / "a.py").write_text("def _has_copy_or_clone():\n    return False\n", encoding="utf-8")
            (vdir / "markdown_checks" / "b.py").write_text("def _unique_md():\n    return 2\n", encoding="utf-8")
            check_cross_subpackage_private_helpers(vdir, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("_has_copy_or_clone", errors[0])

    def test_python_test_line_cap_cache_cold_warm_and_invalidation(self) -> None:
        import ast
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cache_file = root / "meta_cache.json"
            tests_dir = root / "scripts" / "tests"
            vtests_dir = root / "scripts" / "verifier" / "tests"
            tests_dir.mkdir(parents=True)
            vtests_dir.mkdir(parents=True)

            ok_file = tests_dir / "test_ok.py"
            ok_file.write_text("def test_short():\n    assert True\n", encoding="utf-8")
            oversized_body = "\n".join("    x = 1" for _ in range(MAX_TEST_FUNCTION_LINES + 5))
            big_file = vtests_dir / "test_big.py"
            big_file.write_text(f"def test_too_long():\n{oversized_body}\n", encoding="utf-8")

            real_parse = ast.parse
            parse_calls: list[str] = []

            def counting_parse(source: str, *args, **kwargs):
                parse_calls.append(str(kwargs.get("filename", "")))
                return real_parse(source, *args, **kwargs)

            with mock.patch("verifier.meta_lint_hygiene.ast.parse", side_effect=counting_parse):
                cold_errors: list[str] = []
                check_python_test_function_line_caps(root, cold_errors, cache_path=cache_file)
                self.assertEqual(len(parse_calls), 2)
                self.assertEqual(len(cold_errors), 1)
                self.assertIn("test_too_long", cold_errors[0])

                parse_calls.clear()
                warm_errors: list[str] = []
                check_python_test_function_line_caps(root, warm_errors, cache_path=cache_file)
                self.assertEqual(parse_calls, [])
                self.assertEqual(warm_errors, cold_errors)

                big_file.write_text("def test_now_short():\n    assert True\n", encoding="utf-8")
                parse_calls.clear()
                fixed_errors: list[str] = []
                check_python_test_function_line_caps(root, fixed_errors, cache_path=cache_file)
                self.assertEqual(len(parse_calls), 1)
                self.assertEqual(fixed_errors, [])


if __name__ == "__main__":
    unittest.main()
