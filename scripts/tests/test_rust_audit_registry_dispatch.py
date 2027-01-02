"""Unit tests for Rust AUDIT_REGISTRY-driven prewarm, generic AST policy dispatcher,
auto-generated RepoGuardSpec/facade_map entries, AST query helpers, and meta-lint regex ratchet."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cli.guard_registry import REPO_GUARD_REGISTRY
from verifier.facade_map import VERIFY_COURSE_EXPORTS
from verifier.meta_lint_hygiene import check_no_new_rust_syntax_regexes
from verifier.rust_audit import (
    dump_audit_registry,
    dump_audit_registry_payload,
    extract_rust_type_decl_names,
    find_ast_structs,
    get_registered_ast_prewarm_contracts,
    has_ast_enum,
    has_ast_fn,
    has_ast_fn_main,
    has_ast_impl,
    has_ast_item_decl,
    has_ast_struct,
    is_forgeable_pub_struct,
)
from verifier.security_checks.ast_policy_dispatcher import (
    get_registry_guard_fn,
    get_registry_repo_guard_specs,
    run_registry_audit_guard,
    run_shared_ast_policy_pass,
)
from verifier.snapshot import RepoSnapshot, use_snapshot


class TestRustAuditRegistryDispatch(unittest.TestCase):
    def test_dump_registry_exposes_declarative_policy_and_prewarm_contracts(self) -> None:
        payload = dump_audit_registry_payload()
        self.assertIsInstance(payload.get("audits"), list)
        self.assertIsInstance(payload.get("prewarm_contracts"), list)
        self.assertGreaterEqual(len(payload["prewarm_contracts"]), 14)

        reg = dump_audit_registry()
        self.assertIn("poisoned_lock_guard", reg)
        plg = reg["poisoned_lock_guard"]
        self.assertEqual(plg.get("repo_guard_name"), "verify_poisoned_lock_guard")
        self.assertEqual(plg.get("path_prefixes"), ["examples/", "capstones/"])
        self.assertTrue(reg["hardcoded_past_and_router"].get("facade_export"))

        self.assertIn("csp_policy", reg)
        csp = reg["csp_policy"]
        self.assertEqual(csp.get("repo_guard_name"), "verify_csp_policy_guard")
        self.assertIn("content-security-policy", csp.get("source_any_substrings", ()))

        contracts = get_registered_ast_prewarm_contracts()
        contract_names = {c.name for c in contracts}
        self.assertIn("registry:poisoned_lock_guard", contract_names)
        self.assertIn("registry:csp_policy", contract_names)
        self.assertIn("registry:hardcoded_past_and_router", contract_names)

    def test_auto_generated_repo_guard_specs_and_facade_exports(self) -> None:
        reg_specs = get_registry_repo_guard_specs()
        reg_names = set(reg_specs.keys())
        self.assertIn("verify_poisoned_lock_guard", reg_names)
        self.assertIn("verify_csp_policy_guard", reg_names)
        self.assertIn("verify_bft_no_hardcoded_safety_preserved", reg_names)
        self.assertIn("verify_canonical_ed25519_key_guardrails", reg_names)

        by_name = {s.name: s for s in REPO_GUARD_REGISTRY}
        self.assertIn("verify_poisoned_lock_guard", by_name)
        self.assertIn("verify_csp_policy_guard", by_name)
        self.assertIsNone(by_name["verify_csp_policy_guard"].levels)
        self.assertIsNone(by_name["verify_poisoned_lock_guard"].levels)
        self.assertTrue(by_name["verify_poisoned_lock_guard"].from_rust_registry)
        self.assertTrue(by_name["verify_bft_no_hardcoded_safety_preserved"].from_rust_registry)

        sec_facade_exports = set(VERIFY_COURSE_EXPORTS["verifier.security_checks"])
        self.assertIn("verify_bft_no_hardcoded_safety_preserved", sec_facade_exports)

        guard_fn = get_registry_guard_fn("verify_poisoned_lock_guard")
        self.assertTrue(callable(guard_fn))

    def test_generic_dispatcher_and_shared_pass_detect_poisoned_lock_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo" / "src" / "lib.rs"
            src.parent.mkdir(parents=True)
            src.write_text(
                "use std::sync::Mutex;\n"
                "pub fn bad(m: &Mutex<u32>) -> u32 {\n"
                "    *m.lock().unwrap_or_else(|e| e.into_inner())\n"
                "}\n",
                encoding="utf-8",
            )
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                errors_single: list[str] = []
                run_registry_audit_guard("poisoned_lock_guard", root, errors_single)
                self.assertEqual(len(errors_single), 1)
                self.assertIn("poisoned-lock-guard lint", errors_single[0])

                errors_shared: list[str] = []
                run_shared_ast_policy_pass(root, errors_shared, guard_names=("verify_poisoned_lock_guard",))
                self.assertEqual(errors_shared, errors_single)

    def test_ast_queries_helpers_parse_rust_items_accurately(self) -> None:
        sample = (
            "pub struct Forgeable { pub flag: bool }\n"
            "pub struct Sealed { flag: bool }\n"
            "pub enum Role { Admin, Viewer }\n"
            "impl Sealed { pub fn check(&self) -> bool { self.flag } }\n"
            "fn main() {}\n"
        )
        self.assertTrue(has_ast_fn_main(sample))
        self.assertTrue(has_ast_fn(sample, name="check", owner="Sealed", public_only=True))
        self.assertFalse(has_ast_fn(sample, name="missing"))
        self.assertTrue(has_ast_struct(sample, name="Forgeable", public_only=True))
        self.assertTrue(has_ast_enum(sample, name="Role", public_only=True))
        self.assertTrue(has_ast_impl(sample, self_ty="Sealed"))
        self.assertTrue(has_ast_item_decl(sample))

        forgeable = find_ast_structs(sample, name="Forgeable")[0]
        sealed = find_ast_structs(sample, name="Sealed")[0]
        self.assertTrue(is_forgeable_pub_struct(forgeable))
        self.assertFalse(is_forgeable_pub_struct(sealed))

        decls = [name for _, name in extract_rust_type_decl_names(sample)]
        self.assertEqual(decls, ["Forgeable", "Sealed", "Role"])

    def test_meta_lint_rejects_new_rust_syntax_regexes(self) -> None:
        errors: list[str] = []
        check_no_new_rust_syntax_regexes(
            [
                ("scripts/verifier/security_checks/new_guard.py", [[r"\bfn\s+danger\b", 12]]),
                ("scripts/verifier/cargo_checks/new_check.py", [[r"\bstruct\s+Foo\b", 20]]),
                ("scripts/verifier/markdown_checks/new_md_rule.py", [[r"\bimpl\s+Drop\b", 7]]),
                ("scripts/verifier/exercise_checks/new_ex_rule.py", [[r"\benum\s+Err\b", 9]]),
                ("scripts/verifier/markdown_checks/prose_only.py", [[r"^##\s+Summary$", 3]]),
            ],
            errors,
        )
        self.assertEqual(len(errors), 4)
        self.assertTrue(any("security_checks/new_guard.py:12" in e and "`fn`" in e for e in errors))
        self.assertTrue(any("cargo_checks/new_check.py:20" in e and "`struct`" in e for e in errors))
        self.assertTrue(any("markdown_checks/new_md_rule.py:7" in e and "`impl`" in e for e in errors))
        self.assertTrue(any("exercise_checks/new_ex_rule.py:9" in e and "`enum`" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
