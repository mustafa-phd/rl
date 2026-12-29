"""Unit tests for Wave 38C permanent `.ident.to_string()` anti-regression check."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.guard_stack_hygiene import verify_guard_stack_hygiene

_REPO_ROOT = _SCRIPTS_DIR.parent


class StackIdentBufHygieneTests(unittest.TestCase):
    def test_rejects_ident_to_string_in_ast_core_and_guard_audit_src(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            allowed_ident = root / "exercises" / "ex-ast-core" / "src" / "shared" / "ident.rs"
            bad_core = root / "exercises" / "ex-ast-core" / "src" / "bad_core.rs"
            bad_scope = root / "exercises" / "ex-ast-core" / "src" / "ast" / "scope.rs"
            bad_audit = root / "exercises" / "ex-guard-audit" / "src" / "bad_audit.rs"
            allowed_test = root / "exercises" / "ex-ast-core" / "tests" / "ok_ident_test.rs"
            for p in (allowed_ident, bad_core, bad_scope, bad_audit, allowed_test):
                p.parent.mkdir(parents=True, exist_ok=True)

            allowed_ident.write_text(
                "pub fn ident_to_owned(x: &syn::Field) -> String { x.ident.to_string() }\n",
                encoding="utf-8",
            )
            bad_core.write_text(
                "fn check(f: &syn::ItemFn) -> String {\n"
                "    f.sig.ident.to_string()\n"
                "}\n",
                encoding="utf-8",
            )
            bad_scope.write_text(
                "fn enter_scope(&mut self) -> usize { 0 }\n"
                "fn bad(s: &syn::PathSegment) -> String { s.ident.to_string() }\n",
                encoding="utf-8",
            )
            bad_audit.write_text(
                "fn audit(st: &syn::ItemStruct) -> String {\n"
                "    st.ident.to_string()\n"
                "}\n",
                encoding="utf-8",
            )
            allowed_test.write_text(
                "#[test]\nfn t(st: &syn::ItemStruct) { let _ = st.ident.to_string(); }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(
                any("bad_core.rs:2:" in e and ".ident.to_string()" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("ast/scope.rs:2:" in e and ".ident.to_string()" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("bad_audit.rs:2:" in e and ".ident.to_string()" in e for e in errors),
                errors,
            )
            self.assertFalse(
                any(e.startswith("exercises/ex-ast-core/src/shared/ident.rs:") for e in errors),
                errors,
            )
            self.assertFalse(
                any("ok_ident_test.rs" in e for e in errors),
                errors,
            )

    def test_real_repo_has_zero_ident_to_string_violations(self) -> None:
        errors: list[str] = []
        verify_guard_stack_hygiene(_REPO_ROOT, errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
