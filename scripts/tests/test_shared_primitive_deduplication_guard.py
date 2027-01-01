"""Fast-tier unit tests for dynamic ex-guard-audit deduplication & single-pass guards."""

from __future__ import annotations

import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from verifier.security_checks import shared_primitive_deduplication as spd


class SharedPrimitiveDeduplicationGuardTest(unittest.TestCase):
    def test_no_regex_import_in_shared_primitive_deduplication(self) -> None:
        src = pathlib.Path(spd.__file__).read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "re")
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "re")

    def test_dynamic_index_includes_promoted_ex_ast_core_shared_helpers(self) -> None:
        fns = spd._ex_ast_core_shared_pub_fns()
        for expected in (
            "path_last_ident",
            "path_last_ident_eq",
            "type_mentions_ident",
            "type_is_ident_resolved",
            "unwrap_expr",
            "pat_single_ident",
            "has_derive_attr",
            "use_tree_mentions_ident",
            "format_tokens_display",
        ):
            self.assertIn(expected, fns, f"Expected `{expected}` in dynamic shared pub fn index")

    def test_rejects_duplicate_canonical_and_legacy_ast_helpers(self) -> None:
        for helper in ("path_last_ident", "type_mentions_ident", "path_last", "strip_parens"):
            src = f"fn {helper}() {{}}\n"
            errors: list[str] = []
            spd.verify_shared_primitive_deduplication(
                src,
                src,
                "exercises/ex-guard-audit/src/security_audit/sample.rs",
                errors,
            )
            self.assertTrue(
                any("shared-primitive-dedup lint" in e and helper in e for e in errors),
                f"Expected duplicate AST helper error for {helper}, got: {errors}",
            )

    def test_rejects_local_finding_builder_constructing_security_audit_finding(self) -> None:
        src = (
            "fn push_custom(out: &mut Vec<SecurityAuditFinding>, line: usize) {\n"
            "    out.push(SecurityAuditFinding {\n"
            '        audit: "sample",\n'
            '        kind: "bad",\n'
            "        line,\n"
            '        item_name: String::new(),\n'
            '        detail: String::new(),\n'
            "    });\n"
            "}\n"
        )
        errors: list[str] = []
        spd.verify_shared_primitive_deduplication(
            src,
            src,
            "exercises/ex-guard-audit/src/security_audit/sample.rs",
            errors,
        )
        self.assertTrue(
            any("local finding-builder" in e and "push_custom" in e for e in errors),
            f"Expected local finding-builder error, got: {errors}",
        )

    def test_allows_finding_sink_impl_push(self) -> None:
        src = (
            "impl FindingSink<'_> {\n"
            "    pub fn push(&mut self, kind: &'static str, line: usize, item_name: String, detail: String) {\n"
            "        self.findings.push(SecurityAuditFinding {\n"
            "            audit: self.audit,\n"
            "            kind,\n"
            "            line,\n"
            "            item_name,\n"
            "            detail,\n"
            "        });\n"
            "    }\n"
            "}\n"
        )
        errors: list[str] = []
        spd.verify_shared_primitive_deduplication(
            src,
            src,
            "exercises/ex-guard-audit/src/security_audit/mod.rs",
            errors,
        )
        self.assertEqual(errors, [], f"FindingSink::push should be allowed, got: {errors}")

    def test_rejects_to_token_stream_to_string(self) -> None:
        src = (
            "fn render(ty: &syn::Type) -> String {\n"
            "    ty.to_token_stream().to_string()\n"
            "}\n"
        )
        errors: list[str] = []
        spd.verify_shared_primitive_deduplication(
            src,
            src,
            "exercises/ex-guard-audit/src/security_audit/sample.rs",
            errors,
        )
        self.assertTrue(
            any("to_token_stream().to_string()" in e for e in errors),
            f"Expected to_token_stream().to_string() error, got: {errors}",
        )

    def test_rejects_unapproved_walk_file_in_migrated_module_and_allows_allowlisted(self) -> None:
        src = (
            "fn scan(file: &syn::File) {\n"
            "    walk_file_prunable(file, true, |_, _| WalkAction::Continue);\n"
            "}\n"
        )
        migrated_errors: list[str] = []
        spd.verify_shared_primitive_deduplication(
            src,
            src,
            "exercises/ex-guard-audit/src/security_audit/guard_hygiene_extra.rs",
            migrated_errors,
        )
        self.assertTrue(
            any("unapproved `walk_file*`" in e for e in migrated_errors),
            f"Expected unapproved walk_file* error for migrated module, got: {migrated_errors}",
        )

        allowed_errors: list[str] = []
        spd.verify_shared_primitive_deduplication(
            src,
            src,
            "exercises/ex-guard-audit/src/security_audit/clock_guards.rs",
            allowed_errors,
        )
        self.assertEqual(
            allowed_errors,
            [],
            f"Allowlisted non-migrated module should be permitted, got: {allowed_errors}",
        )


if __name__ == "__main__":
    unittest.main()
