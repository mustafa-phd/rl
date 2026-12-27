"""Unit tests for `verifier.meta_lint.verify_verifier_meta_lint`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.meta_lint import verify_verifier_meta_lint  # noqa: E402


class VerifierMetaLintTests(unittest.TestCase):
    def test_real_repo_passes_verifier_meta_lint(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_verifier_meta_lint(repo_root, errors)
        self.assertEqual(errors, [])

    def test_rejects_unused_module_level_re_compile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vdir = root / "scripts" / "verifier"
            vdir.mkdir(parents=True)
            (vdir / "sample_check.py").write_text(
                "import re\n\n"
                "_USED_RE = re.compile(r'foo')\n"
                "_DEAD_REGEX_RE = re.compile(r'bar')\n\n"
                "def run(s: str) -> bool:\n"
                "    return bool(_USED_RE.search(s))\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("_DEAD_REGEX_RE", errors[0])
            self.assertIn("verifier-meta-lint", errors[0])

    def test_rejects_python_cfg_test_regex_and_brace_scanner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vdir = root / "scripts" / "verifier"
            vdir.mkdir(parents=True)
            (vdir / "bad_stripper.py").write_text(
                "import re\n\n"
                "_CFG_TEST_RE = re.compile(r'#\\s*\\[\\s*cfg\\s*\\(\\s*test\\s*\\)\\s*\\]')\n\n"
                "def _strip_cfg_test_items(src: str) -> str:\n"
                "    depth = 0\n"
                "    for m in _CFG_TEST_RE.finditer(src):\n"
                "        for ch in src[m.end():]:\n"
                "            if ch == '{':\n"
                "                depth += 1\n"
                "            elif ch == '}':\n"
                "                depth -= 1\n"
                "    return src\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            self.assertGreaterEqual(len(errors), 2, errors)
            self.assertTrue(
                any("regex scanner" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("brace-scanning helper" in e for e in errors),
                errors,
            )

    def test_rejects_new_mask_rust_strings_and_comments_syntax_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vdir = root / "scripts" / "verifier"
            vdir.mkdir(parents=True)
            (vdir / "new_parser.py").write_text(
                "import re\n"
                "from verifier.core import _mask_rust_strings_and_comments\n\n"
                "_FN_RE = re.compile(r'\\bfn\\s+([a-z_][a-z0-9_]*)\\b')\n\n"
                "def extract_fns_by_regex(src: str) -> list[str]:\n"
                "    masked = _mask_rust_strings_and_comments(src)\n"
                "    return _FN_RE.findall(masked)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("verifier-meta-lint", errors[0])
            self.assertIn("_mask_rust_strings_and_comments", errors[0])
            self.assertIn("extract_fns_by_regex", errors[0])

    def test_unused_regex_flagged_even_when_imported_without_load_and_allows_loaded_alias(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vdir = root / "scripts" / "verifier"
            vdir.mkdir(parents=True)
            (vdir / "core.py").write_text(
                "import re\n\n"
                "_DEAD_IMPORTED_RE = re.compile(r'dead')\n"
                "_USED_ALIASED_RE = re.compile(r'live')\n",
                encoding="utf-8",
            )
            (vdir / "consumer.py").write_text(
                "from verifier.core import (\n"
                "    _DEAD_IMPORTED_RE,\n"
                "    _USED_ALIASED_RE as _LIVE_RE,\n"
                ")\n\n"
                "def check(s: str) -> bool:\n"
                "    return bool(_LIVE_RE.search(s))\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("_DEAD_IMPORTED_RE", errors[0])
            self.assertNotIn("_USED_ALIASED_RE", errors[0])

    def test_rejects_stale_frozen_mask_rust_caller_allowlist_entry(self) -> None:
        from unittest import mock
        from verifier import meta_lint

        self.assertEqual(meta_lint._FROZEN_MASK_RUST_CALLERS, {})
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vdir = root / "scripts" / "verifier"
            vdir.mkdir(parents=True)
            mc_dir = vdir / "markdown_checks"
            mc_dir.mkdir(parents=True)
            (mc_dir / "concept_first_opening.py").write_text(
                "def verify_level10_prose_function_parity() -> None:\n"
                "    return None\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            with mock.patch.dict(
                meta_lint._FROZEN_MASK_RUST_CALLERS,
                {
                    "scripts/verifier/markdown_checks/concept_first_opening.py": frozenset(
                        {"verify_level10_prose_function_parity"}
                    )
                },
                clear=True,
            ):
                verify_verifier_meta_lint(root, errors)
            self.assertTrue(
                any(
                    "stale `_FROZEN_MASK_RUST_CALLERS` entry" in e
                    and "verify_level10_prose_function_parity" in e
                    for e in errors
                ),
                errors,
            )

    def test_rejects_oversized_verifier_module_and_function_via_ast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vdir = root / "scripts" / "verifier"
            vdir.mkdir(parents=True)
            # 1) Module > 600 lines
            (vdir / "huge_mod.py").write_text(
                "\n".join(f"X_{i} = {i}" for i in range(605)) + "\n",
                encoding="utf-8",
            )
            # 2) Sync and async functions > 150 lines
            big_fn_body = "\n".join(f"    v_{i} = {i}" for i in range(152))
            (vdir / "big_fn.py").write_text(
                f"def too_big() -> int:\n{big_fn_body}\n    return 0\n\n"
                f"async def async_too_big() -> int:\n{big_fn_body}\n    return 0\n",
                encoding="utf-8",
            )
            # 3) Clean module <= 600 lines with small function <= 150 lines
            (vdir / "clean_mod.py").write_text(
                "def ok() -> int:\n    return 1\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            self.assertTrue(
                any("huge_mod.py" in e and "exceeds max 600" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("big_fn.py" in e and "`too_big`" in e and "exceeds max 150" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any(
                    "big_fn.py" in e and "`async_too_big`" in e and "exceeds max 150" in e
                    for e in errors
                ),
                errors,
            )
            self.assertFalse(any("clean_mod.py" in e for e in errors), errors)

    def test_rejects_unused_private_constant_and_wrapper_reexported_via_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            pkg = root / "scripts" / "verifier" / "sample_pkg"
            pkg.mkdir(parents=True)
            (pkg / "mod.py").write_text(
                "import re\n\n"
                "_LIVE_RE = re.compile(r'ok')\n"
                "_DEAD_ALIAS_RE = _LIVE_RE\n"
                "_DEAD_SET: frozenset[str] = frozenset({'x'})\n\n"
                "def real_check(s: str) -> bool:\n"
                "    return bool(_LIVE_RE.search(s))\n\n"
                "def compat_wrapper(s: str) -> bool:\n"
                "    \"\"\"Thin forwarding wrapper.\"\"\"\n"
                "    return real_check(s)\n",
                encoding="utf-8",
            )
            (pkg / "__init__.py").write_text(
                "from .mod import _DEAD_ALIAS_RE, _DEAD_SET, compat_wrapper, real_check\n"
                "__all__ = ['_DEAD_ALIAS_RE', '_DEAD_SET', 'compat_wrapper', 'real_check']\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.sample_pkg import real_check\n\n"
                "def main() -> bool:\n"
                "    return real_check('ok')\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            joined = "\n".join(errors)
            self.assertIn("_DEAD_ALIAS_RE", joined)
            self.assertIn("_DEAD_SET", joined)
            self.assertIn("compat_wrapper", joined)
            self.assertNotIn("real_check", joined)


if __name__ == "__main__":
    unittest.main()
