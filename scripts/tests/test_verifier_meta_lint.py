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
            (root / "scripts" / "runner.py").write_text(
                "from verifier.sample_check import run\n"
                "run('foo')\n",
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
                "from .helpers import _mask_rust_strings_and_comments\n\n"
                "_FN_RE = re.compile(r'\\bfn\\s+([a-z_][a-z0-9_]*)\\b')\n\n"
                "def extract_fns_by_regex(src: str) -> list[str]:\n"
                "    masked = _mask_rust_strings_and_comments(src)\n"
                "    return _FN_RE.findall(masked)\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.new_parser import extract_fns_by_regex\n"
                "extract_fns_by_regex('')\n",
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
                "DEAD_IMPORTED_RE = re.compile(r'dead')\n"
                "USED_ALIASED_RE = re.compile(r'live')\n",
                encoding="utf-8",
            )
            (vdir / "consumer.py").write_text(
                "from verifier.core import (\n"
                "    DEAD_IMPORTED_RE,\n"
                "    USED_ALIASED_RE as LIVE_RE,\n"
                ")\n\n"
                "def check(s: str) -> bool:\n"
                "    return bool(LIVE_RE.search(s))\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.consumer import check\n"
                "check('live')\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("DEAD_IMPORTED_RE", errors[0])
            self.assertNotIn("USED_ALIASED_RE", errors[0])

    def test_rejects_stale_frozen_mask_rust_caller_allowlist_entry(self) -> None:
        from verifier import meta_lint

        self.assertFalse(hasattr(meta_lint, "_FROZEN_MASK_RUST_CALLERS"))
        self.assertFalse(hasattr(meta_lint, "_FROZEN_LEGACY_UNUSED_REGEXES"))
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vdir = root / "scripts" / "verifier"
            vdir.mkdir(parents=True)
            mc_dir = vdir / "markdown_checks"
            mc_dir.mkdir(parents=True)
            (mc_dir / "concept_first_opening.py").write_text(
                "def verify_level10_prose_function_parity(code: str) -> str:\n"
                "    return _mask_rust_strings_and_comments(code)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            self.assertTrue(
                any(
                    "forbidden new `_mask_rust_strings_and_comments` caller" in e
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
            (root / "scripts" / "runner.py").write_text(
                "from verifier.clean_mod import ok\n"
                "ok()\n",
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

    def test_rejects_unused_multiline_singleline_and_test_only_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            pkg = root / "scripts" / "verifier" / "core"
            pkg.mkdir(parents=True)
            (pkg / "helpers.py").write_text(
                "def _dead_single_line(ch: str) -> bool:\n"
                "    return ch.isalnum() or ch == '_'\n\n"
                "def _dead_multi_line(items: list[int]) -> int:\n"
                "    total = 0\n"
                "    for x in items:\n"
                "        total += x\n"
                "    return total\n\n"
                "def _test_only_helper() -> int:\n"
                "    return 42\n\n"
                "def active_helper() -> int:\n"
                "    return 1\n",
                encoding="utf-8",
            )
            tests_dir = root / "scripts" / "tests"
            tests_dir.mkdir(parents=True)
            (tests_dir / "test_helpers.py").write_text(
                "from verifier.core.helpers import _test_only_helper\n"
                "_test_only_helper()\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.core.helpers import active_helper\n"
                "active_helper()\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            joined = "\n".join(errors)
            self.assertIn("_dead_single_line", joined)
            self.assertIn("_dead_multi_line", joined)
            self.assertIn("_test_only_helper", joined)
            self.assertNotIn("active_helper", joined)

    def test_rejects_cross_package_private_import_layering_inversion_and_direct_tomllib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            core_dir = root / "scripts" / "verifier" / "core"
            mc_dir = root / "scripts" / "verifier" / "markdown_checks"
            core_dir.mkdir(parents=True)
            mc_dir.mkdir(parents=True)
            (core_dir / "bad_layer.py").write_text(
                "import tomllib\n"
                "from verifier.rust_audit import lex_rust2024_via_audit\n\n"
                "def run_core(s: str) -> object:\n"
                "    return (tomllib.loads(s), lex_rust2024_via_audit(s))\n",
                encoding="utf-8",
            )
            (mc_dir / "bad_priv.py").write_text(
                "from verifier.core import _private_helper\n\n"
                "def run_mc() -> object:\n"
                "    return _private_helper()\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.core.bad_layer import run_core\n"
                "from verifier.markdown_checks.bad_priv import run_mc\n"
                "run_core('')\n"
                "run_mc()\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            joined = "\n".join(errors)
            self.assertIn("direct `tomllib` import", joined)
            self.assertIn("layering inversion", joined)
            self.assertIn("cross-package private import `_private_helper`", joined)

    def test_rejects_ast_import_layering_inversion_and_relative_cross_package_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            core_dir = root / "scripts" / "verifier" / "core"
            mc_dir = root / "scripts" / "verifier" / "markdown_checks"
            core_dir.mkdir(parents=True)
            mc_dir.mkdir(parents=True)
            (core_dir / "bad_import.py").write_text(
                "import verifier.rust_audit\n"
                "from .. import markdown_checks\n\n"
                "def run_bad() -> object:\n"
                "    return (verifier.rust_audit, markdown_checks)\n",
                encoding="utf-8",
            )
            (mc_dir / "bad_rel_priv.py").write_text(
                "from ..core import _secret_helper\n\n"
                "def run_rel() -> object:\n"
                "    return _secret_helper()\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.core.bad_import import run_bad\n"
                "from verifier.markdown_checks.bad_rel_priv import run_rel\n"
                "run_bad()\n"
                "run_rel()\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            joined = "\n".join(errors)
            self.assertIn("must not import `verifier.rust_audit`", joined)
            self.assertIn("must not import `verifier.markdown_checks`", joined)
            self.assertIn("cross-package private import `_secret_helper`", joined)

    def test_rejects_eager_verify_course_facade_and_duplicate_core_regex_or_flush(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            mc_dir = root / "scripts" / "verifier" / "markdown_checks"
            mc_dir.mkdir(parents=True)
            (root / "scripts" / "verify_course.py").write_text(
                "from verifier import core\n"
                "for _n, _v in vars(core).items():\n"
                "    globals()[_n] = _v\n",
                encoding="utf-8",
            )
            (mc_dir / "dup_mod.py").write_text(
                "import re\n\n"
                "_DUP_MAIN_RE = re.compile(r'\\bfn\\s+main\\s*\\(')\n"
                "_DUP_DETAILS_RE = re.compile(r'<details\\b', re.I)\n\n"
                "def check_something(s: str) -> bool:\n"
                "    def _flush_block() -> None:\n"
                "        pass\n"
                "    _flush_block()\n"
                "    return bool(_DUP_MAIN_RE.search(s) or _DUP_DETAILS_RE.search(s))\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.markdown_checks.dup_mod import check_something\n"
                "check_something('')\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            joined = "\n".join(errors)
            self.assertIn("eager `from verifier` import in `scripts/verify_course.py`", joined)
            self.assertIn("eager `globals()` re-export loop in `scripts/verify_course.py`", joined)
            self.assertIn("duplicate canonical regex", joined)
            self.assertIn("FN_MAIN_RE", joined)
            self.assertIn("DETAILS_OPEN_TAG_RE", joined)
            self.assertIn("duplicate `_flush_block` helper", joined)

    def test_rejects_raw_relative_to_and_wildcard_imports_outside_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            mc_dir = root / "scripts" / "verifier" / "markdown_checks"
            mc_dir.mkdir(parents=True)
            (mc_dir / "bad_rel_and_star.py").write_text(
                "import pathlib\n"
                "from verifier.core import *\n\n"
                "def bad_rel(p: pathlib.Path, r: pathlib.Path) -> str:\n"
                "    return p.relative_to(r).as_posix()\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.markdown_checks.bad_rel_and_star import bad_rel\n"
                "bad_rel(None, None)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            joined = "\n".join(errors)
            self.assertIn("relative_to(", joined)
            self.assertIn("wildcard import", joined)

    def test_rejects_direct_parse_fence_open_outside_allowed_parsers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            mc_dir = root / "scripts" / "verifier" / "markdown_checks"
            mc_dir.mkdir(parents=True)
            (mc_dir / "manual_fence.py").write_text(
                "from verifier.core import parse_fence_open\n\n"
                "def scan_md(line: str):\n"
                "    return parse_fence_open(line)\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.markdown_checks.manual_fence import scan_md\n"
                "scan_md('```rust')\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors, cache_path=root / "meta_cache.json")
            joined = "\n".join(errors)
            self.assertIn("direct `parse_fence_open` call", joined)
            self.assertIn("get_parsed_markdown_view", joined)

    def test_content_hash_cache_skips_ast_parse_on_unchanged_and_invalidates_on_edit(self) -> None:
        import ast
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cache_file = root / "meta_cache.json"
            vdir = root / "scripts" / "verifier" / "markdown_checks"
            vdir.mkdir(parents=True)
            mod_file = vdir / "clean_check.py"
            mod_file.write_text(
                "def check_ok(val: int) -> int:\n    return val + 1\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.markdown_checks.clean_check import check_ok\n"
                "check_ok(1)\n",
                encoding="utf-8",
            )

            real_parse = ast.parse
            parse_calls: list[str] = []

            def counting_parse(source: str, *args, **kwargs):
                parse_calls.append(str(kwargs.get("filename", "")))
                return real_parse(source, *args, **kwargs)

            with mock.patch("verifier.meta_lint.ast.parse", side_effect=counting_parse):
                cold_errors: list[str] = []
                verify_verifier_meta_lint(root, cold_errors, cache_path=cache_file)
                self.assertEqual(cold_errors, [])
                self.assertEqual(len(parse_calls), 2)

                parse_calls.clear()
                warm_errors: list[str] = []
                verify_verifier_meta_lint(root, warm_errors, cache_path=cache_file)
                self.assertEqual(warm_errors, [])
                self.assertEqual(parse_calls, [])

                mod_file.write_text(
                    "import re\n"
                    "_DEAD_RE = re.compile(r'dead')\n"
                    "def check_ok(val: int) -> int:\n    return val + 2\n",
                    encoding="utf-8",
                )
                parse_calls.clear()
                edit_errors: list[str] = []
                verify_verifier_meta_lint(root, edit_errors, cache_path=cache_file)
                self.assertEqual(len(parse_calls), 1)
                self.assertTrue(any("_DEAD_RE" in e for e in edit_errors), edit_errors)

    def test_self_hygiene_rejects_wave_filenames_in_fence_extract_fenced_blocks_and_dup_line_number_at(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_pkg = root / "scripts" / "verifier" / "markdown_checks"
            sec_pkg = root / "scripts" / "verifier" / "security_checks"
            vtests = root / "scripts" / "verifier" / "tests"
            md_pkg.mkdir(parents=True)
            sec_pkg.mkdir(parents=True)
            vtests.mkdir(parents=True)

            # 1) Chronological *wave*.py filenames (both prod and verifier/tests)
            (md_pkg / "level09_wave99_guards.py").write_text(
                "def check_wave_bad() -> None:\n    pass\n",
                encoding="utf-8",
            )
            (vtests / "test_wave99_dummy.py").write_text(
                "def test_ok() -> None:\n    pass\n",
                encoding="utf-8",
            )
            # 2) Hand-rolled in_fence and direct extract_fenced_blocks in markdown_checks
            (md_pkg / "bad_md_check.py").write_text(
                "def scan_bad(text: str) -> list:\n"
                "    in_fence = False\n"
                "    if in_fence:\n"
                "        return []\n"
                "    return extract_fenced_blocks(text)\n",
                encoding="utf-8",
            )
            # 3) Duplicate _line_number_at in security_checks outside rust_scan_utils.py
            (sec_pkg / "rust_scan_utils.py").write_text(
                "def line_number_at(text: str, offset: int) -> int:\n"
                "    return text.count('\\n', 0, offset) + 1\n",
                encoding="utf-8",
            )
            (sec_pkg / "bad_sec_check.py").write_text(
                "def _line_number_at(text: str, offset: int) -> int:\n"
                "    return text.count('\\n', 0, offset) + 1\n"
                "def run_sec(text: str) -> int:\n"
                "    return _line_number_at(text, 0)\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.markdown_checks.level09_wave99_guards import check_wave_bad\n"
                "from verifier.markdown_checks.bad_md_check import scan_bad\n"
                "from verifier.security_checks.rust_scan_utils import line_number_at\n"
                "from verifier.security_checks.bad_sec_check import run_sec\n"
                "check_wave_bad(); scan_bad(''); line_number_at('', 0); run_sec('')\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            joined = "\n".join(errors)
            self.assertIn("level09_wave99_guards.py", joined)
            self.assertIn("test_wave99_dummy.py", joined)
            self.assertIn("hand-rolled `in_fence`", joined)
            self.assertIn("direct `extract_fenced_blocks(...)`", joined)
            self.assertIn("duplicate `_line_number_at`", joined)
            self.assertNotIn("rust_scan_utils.py", joined)

    def test_self_hygiene_accepts_clean_domain_modules_and_rust_scan_utils(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_pkg = root / "scripts" / "verifier" / "markdown_checks"
            sec_pkg = root / "scripts" / "verifier" / "security_checks"
            md_pkg.mkdir(parents=True)
            sec_pkg.mkdir(parents=True)
            (md_pkg / "pedagogy_rules.py").write_text(
                "def check_clean(doc_blocks: tuple) -> int:\n"
                "    return len(doc_blocks)\n",
                encoding="utf-8",
            )
            (sec_pkg / "rust_scan_utils.py").write_text(
                "def line_number_at(text: str, offset: int) -> int:\n"
                "    return text.count('\\n', 0, offset) + 1\n",
                encoding="utf-8",
            )
            (sec_pkg / "clean_sec.py").write_text(
                "from .rust_scan_utils import line_number_at\n"
                "def run_clean(text: str) -> int:\n"
                "    return line_number_at(text, 0)\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.markdown_checks.pedagogy_rules import check_clean\n"
                "from verifier.security_checks.clean_sec import run_clean\n"
                "check_clean(()); run_clean('')\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            self.assertEqual(errors, [])

    def test_ex_guard_audit_test_feature_gates_rejects_ungated_and_commented_tests(self) -> None:
        from verifier.meta_lint_hygiene import check_ex_guard_audit_test_feature_gates

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate = root / "exercises" / "ex-guard-audit"
            tests_dir = crate / "tests"
            tests_dir.mkdir(parents=True)
            (crate / "Cargo.toml").write_text(
                '[package]\nname = "ex-guard-audit"\nversion = "0.1.0"\n\n'
                '[[test]]\nname = "gated_in_manifest"\nrequired-features = ["cli"]\n',
                encoding="utf-8",
            )
            (tests_dir / "gated_in_manifest.rs").write_text(
                "#[test]\nfn ok() {}\n", encoding="utf-8"
            )
            (tests_dir / "gated_in_source.rs").write_text(
                '#! [cfg(feature = "cli")]\n#[test]\nfn ok() {}\n', encoding="utf-8"
            )
            (tests_dir / "missing_gate.rs").write_text(
                "#[test]\nfn oops() {}\n", encoding="utf-8"
            )
            (tests_dir / "commented_gate.rs").write_text(
                '// #![cfg(feature = "cli")]\n#[test]\nfn fake() {}\n', encoding="utf-8"
            )
            errors: list[str] = []
            check_ex_guard_audit_test_feature_gates(root, errors)
            joined = "\n".join(errors)
            self.assertIn("missing_gate.rs", joined)
            self.assertIn("commented_gate.rs", joined)
            self.assertNotIn("gated_in_manifest.rs", joined)
            self.assertNotIn("gated_in_source.rs", joined)

    def test_security_guard_wiring_detects_unwired_identically_cold_and_warm_with_zero_warm_parses(self) -> None:
        import ast
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cache_file = root / "meta_cache.json"
            sec_dir = root / "scripts" / "verifier" / "security_checks"
            cli_dir = root / "scripts" / "verifier" / "cli"
            tests_dir = root / "scripts" / "tests"
            sec_dir.mkdir(parents=True)
            cli_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)

            (sec_dir / "guards.py").write_text(
                "def verify_wired_guard() -> None:\n    pass\n\n"
                "def verify_orphan_guard() -> None:\n    pass\n",
                encoding="utf-8",
            )
            (sec_dir / "__init__.py").write_text(
                "from .guards import verify_wired_guard, verify_orphan_guard\n"
                "__all__ = ['verify_wired_guard', 'verify_orphan_guard']\n",
                encoding="utf-8",
            )
            (cli_dir / "runner.py").write_text(
                "from verifier.security_checks import verify_wired_guard\n\n"
                "def run_cli() -> None:\n"
                "    verify_wired_guard()\n",
                encoding="utf-8",
            )
            (root / "scripts" / "main.py").write_text(
                "from verifier.cli.runner import run_cli\n"
                "run_cli()\n",
                encoding="utf-8",
            )
            (tests_dir / "test_sample.py").write_text(
                "def test_ok() -> None:\n    assert True\n",
                encoding="utf-8",
            )

            real_parse = ast.parse
            parse_calls: list[str] = []

            def counting_parse(source: str, *args, **kwargs):
                parse_calls.append(str(kwargs.get("filename", "")))
                return real_parse(source, *args, **kwargs)

            with mock.patch("ast.parse", side_effect=counting_parse):
                cold_errors: list[str] = []
                verify_verifier_meta_lint(root, cold_errors, cache_path=cache_file)
                self.assertGreater(len(parse_calls), 0)
                self.assertTrue(
                    any("verify_orphan_guard" in e and "zero production call sites" in e for e in cold_errors),
                    cold_errors,
                )
                self.assertFalse(any("verify_wired_guard" in e for e in cold_errors), cold_errors)

                parse_calls.clear()
                warm_errors: list[str] = []
                verify_verifier_meta_lint(root, warm_errors, cache_path=cache_file)
                self.assertEqual(parse_calls, [])
                self.assertEqual(warm_errors, cold_errors)

    def test_rejects_uncached_ast_parse_and_exercise_checks_mask_rust_literals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sec_dir = root / "scripts" / "verifier" / "security_checks"
            ex_dir = root / "scripts" / "verifier" / "exercise_checks"
            sec_dir.mkdir(parents=True)
            ex_dir.mkdir(parents=True)

            (sec_dir / "bad_ast_caller.py").write_text(
                "import ast\n\n"
                "def parse_uncached(src: str) -> ast.Module:\n"
                "    return ast.parse(src)\n",
                encoding="utf-8",
            )
            (ex_dir / "bad_mask_caller.py").write_text(
                "from verifier.rust_audit import mask_rust_literals\n\n"
                "def mask_again(src: str) -> str:\n"
                "    return mask_rust_literals(src)\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.security_checks.bad_ast_caller import parse_uncached\n"
                "from verifier.exercise_checks.bad_mask_caller import mask_again\n"
                "parse_uncached(''); mask_again('')\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors, cache_path=root / "meta_cache.json")
            joined = "\n".join(errors)
            self.assertIn("direct uncached `ast.parse(...)`", joined)
            self.assertIn("direct `mask_rust_literals(...)`", joined)


if __name__ == "__main__":
    unittest.main()
