"""Unit tests for consolidated security policy orchestration, dynamic registry, and 150-line budget."""

from __future__ import annotations

import pathlib
import sys
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.rust_audit import ast_cache, check_profiles, crate_id_for  # noqa: E402
from verifier.rust_audit.ast_cache import dump_audit_registry  # noqa: E402
from verifier.security_checks.auth_extractor_encapsulation import (  # noqa: E402
    verify_session_auth_security_drift_guardrails,
)
from verifier.security_checks.constant_time_helper import (  # noqa: E402
    verify_ssrf_numeric_ip_pinning_guardrails,
)
from verifier.security_checks.policy_alias_helpers import (  # noqa: E402
    collect_preauth_heap_aliases,
)
from verifier.security_checks.shared_primitive_deduplication import (  # noqa: E402
    _check_rust_fn_length_budget,
)


class SecurityPolicyConsolidationTests(unittest.TestCase):
    def test_registry_is_single_source_of_truth_and_legacy_map_is_gone(self) -> None:
        self.assertFalse(hasattr(ast_cache, "_LEGACY_SECURITY_CHECK_KINDS"))
        registry = dump_audit_registry()
        self.assertIn("fn_length_budget", registry)
        self.assertEqual(
            set(check_profiles._TEST_FILE_SECURITY_CHECKS),
            {k for k, v in registry.items() if v.get("in_test_file_profile") is True},
        )
        self.assertEqual(
            set(crate_id_for._SNIPPET_SECURITY_CHECKS),
            {k for k, v in registry.items() if v.get("in_snippet_profile") is True},
        )
        self.assertEqual(
            set(crate_id_for._RS_ONLY_AST_CHECKS),
            {
                k
                for k, v in registry.items()
                if v.get("in_rs_profile") is True and v.get("in_snippet_profile") is not True
            },
        )
        self.assertEqual(
            ast_cache._CRATE_CONTEXT_AST_CHECKS,
            frozenset(
                k for k, v in registry.items() if v.get("crate_context") not in (None, "none")
            ),
        )

    def test_fn_length_budget_enforced_across_exercises_examples_and_capstones(self) -> None:
        body = "\n".join(f"    let _v{i} = {i};" for i in range(155))
        src = f"pub fn oversized() {{\n{body}\n}}\n"
        for rel in (
            "exercises/ex-01-basics/src/lib.rs",
            "examples/level-01-basics/src/lib.rs",
            "capstones/mini-cms-core/src/lib.rs",
        ):
            errors: list[str] = []
            _check_rust_fn_length_budget(src, rel, errors)
            self.assertTrue(
                any("guard-fn-length-budget lint" in e and "oversized" in e for e in errors),
                f"Expected fn-length-budget error for {rel}, got: {errors}",
            )

    def test_ssrf_direct_diagnostics_and_exercise_todo_stub_exemption(self) -> None:
        stub_src = "pub fn validate_pinned_webhook_target(_u: &str) { todo!() }\n"
        ex_errors: list[str] = []
        verify_ssrf_numeric_ip_pinning_guardrails(
            stub_src, "exercises/ex-06-web-security/src/ssrf.rs", ex_errors
        )
        self.assertEqual(ex_errors, [])

        example_errors: list[str] = []
        verify_ssrf_numeric_ip_pinning_guardrails(
            stub_src, "examples/level-06-web-security/src/ssrf.rs", example_errors
        )
        self.assertGreaterEqual(len(example_errors), 4)

    def test_session_auth_no_duplicate_raw_bool_findings(self) -> None:
        src = "pub struct Session;\npub fn login(s: Session, ok: bool) -> Session { let _ = ok; s }\n"
        errors: list[str] = []
        verify_session_auth_security_drift_guardrails(
            src, "examples/level-06-web-security/src/auth.rs", errors
        )
        self.assertEqual(len(errors), 1, f"Expected single deduplicated finding, got: {errors}")

    def test_collect_preauth_heap_aliases_resolves_uses_and_type_aliases_via_ast(self) -> None:
        src = (
            "use std::string::String as OwnedText;\n"
            "type Payload = OwnedText;\n"
        )
        aliases = collect_preauth_heap_aliases(src, frozenset({"String"}))
        self.assertEqual(aliases, {"OwnedText": "String", "Payload": "String"})

    def test_security_checks_has_no_semicolon_splitting(self) -> None:
        sec_dir = _SCRIPTS_DIR / "verifier" / "security_checks"
        offenders = [
            p.name
            for p in sorted(sec_dir.glob("*.py"))
            if '.split(";")' in p.read_text(encoding="utf-8")
            or ".split(';')" in p.read_text(encoding="utf-8")
        ]
        self.assertEqual(offenders, [], f"Unexpected split(';') in security_checks: {offenders}")


if __name__ == "__main__":
    unittest.main()
