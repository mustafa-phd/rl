"""Permanent Python AST anti-regression audit enforcing zero regexes in `scripts/verifier/security_checks/`."""

from __future__ import annotations

import ast
import pathlib
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SECURITY_CHECKS_DIR = REPO_ROOT / "scripts" / "verifier" / "security_checks"


def audit_python_file_zero_regex(py_path: pathlib.Path, source: str) -> list[str]:
    """Reject `import re`, `from re import ...`, `re.compile(...)`, and `mask_spans` in a Python module."""
    tree = ast.parse(source, filename=str(py_path))
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "re" or alias.name.startswith("re."):
                    violations.append(
                        f"{py_path.name}:{node.lineno}: forbidden `import {alias.name}` in security_checks"
                    )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "re" or mod.startswith("re."):
                violations.append(
                    f"{py_path.name}:{node.lineno}: forbidden `from {mod} import ...` in security_checks"
                )
            for alias in node.names:
                if alias.name == "mask_spans":
                    violations.append(
                        f"{py_path.name}:{node.lineno}: forbidden `mask_spans` import in security_checks"
                    )
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                if fn.value.id == "re" and fn.attr in (
                    "compile",
                    "search",
                    "match",
                    "fullmatch",
                    "finditer",
                    "findall",
                    "sub",
                    "subn",
                    "split",
                ):
                    violations.append(
                        f"{py_path.name}:{node.lineno}: forbidden `re.{fn.attr}(...)` call in security_checks"
                    )
            elif isinstance(fn, ast.Name) and fn.id == "mask_spans":
                violations.append(
                    f"{py_path.name}:{node.lineno}: forbidden `mask_spans(...)` call in security_checks"
                )
    return violations


def audit_security_checks_dir(directory: pathlib.Path) -> list[str]:
    """Audit every `.py` file under `directory` for forbidden regex / `mask_spans` usage."""
    violations: list[str] = []
    for py_file in sorted(directory.rglob("*.py")):
        if "__pycache__" in py_file.parts:
            continue
        source = py_file.read_text(encoding="utf-8")
        violations.extend(audit_python_file_zero_regex(py_file, source))
    return violations


class TestSecurityChecksZeroRegexGuardrail(unittest.TestCase):
    def test_security_checks_directory_has_zero_regex_or_mask_spans(self) -> None:
        self.assertTrue(SECURITY_CHECKS_DIR.is_dir(), f"Missing {SECURITY_CHECKS_DIR}")
        py_files = [p for p in SECURITY_CHECKS_DIR.rglob("*.py") if "__pycache__" not in p.parts]
        self.assertGreaterEqual(len(py_files), 25, "Expected all security_checks submodules to be scanned")
        violations = audit_security_checks_dir(SECURITY_CHECKS_DIR)
        self.assertEqual(
            violations,
            [],
            "Zero-regex guardrail violated under scripts/verifier/security_checks/:\n"
            + "\n".join(violations),
        )

    def test_synthetic_regex_and_mask_spans_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_re = root / "bad_regex_check.py"
            bad_re.write_text(
                'import re\nPAT = re.compile(r"fn\\s+foo")\n',
                encoding="utf-8",
            )
            bad_mask = root / "bad_mask_check.py"
            bad_mask.write_text(
                "from verifier.core import mask_spans\n"
                "def check(s: str) -> str:\n"
                "    return mask_spans(s, [(0, 1)])\n",
                encoding="utf-8",
            )
            clean = root / "clean_check.py"
            clean.write_text(
                "def check(s: str) -> bool:\n"
                "    return 'ok' in s\n",
                encoding="utf-8",
            )
            re_hits = audit_python_file_zero_regex(bad_re, bad_re.read_text(encoding="utf-8"))
            self.assertTrue(any("import re" in h for h in re_hits), re_hits)
            self.assertTrue(any("re.compile" in h for h in re_hits), re_hits)

            mask_hits = audit_python_file_zero_regex(bad_mask, bad_mask.read_text(encoding="utf-8"))
            self.assertTrue(any("mask_spans" in h for h in mask_hits), mask_hits)

            clean_hits = audit_python_file_zero_regex(clean, clean.read_text(encoding="utf-8"))
            self.assertEqual(clean_hits, [])


if __name__ == "__main__":
    unittest.main()
