"""Isolated unit tests for Gate 1 guard registry unification, scoped parity, and CSP prefiltering."""

from __future__ import annotations

import inspect
import pathlib
import re
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks.discover_loom_exercise import discover_loom_exercise_crates  # noqa: E402
from verifier.cli import main  # noqa: E402
from verifier.cli.guard_registry import (  # noqa: E402
    REPO_GUARD_BY_NAME,
    REPO_GUARD_REGISTRY,
    build_full_repo_guard_tasks,
    iter_guards_for_levels,
)
from verifier.cli.scoped_level_phase import (  # noqa: E402
    _error_matches_scope,
    _run_scoped_level06_parity_guards,
)
from verifier.markdown_checks.rule_registry import dispatch_repo_markdown_rules  # noqa: E402
from verifier.markdown_checks.structure_rules import (  # noqa: E402
    verify_shared_primitive_crates_parity,
)
from verifier.rust_audit import audit_ast_checks_via_audit  # noqa: E402
from verifier.security_checks.csp_policy_guard import (  # noqa: E402
    _CSP_PREFILTER_MARKERS,
    verify_csp_policy_guard,
)
from verifier.security_checks.plaintext_secret_guard import (  # noqa: E402
    _NON_CLONE_DROP_SCRUB_TOKENS,
    verify_plaintext_secret_and_forgeable_fingerprint_guardrails,
)


def _extract_rust_const_str_array(rust_source: str, const_name: str) -> list[str]:
    m = re.search(rf"const\s+{re.escape(const_name)}\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];", rust_source, re.S)
    if not m:
        raise AssertionError(f"Could not locate Rust const array {const_name}")
    return re.findall(r'"([^"]+)"', m.group(1))


class TestGate1GuardRegistryAndScoping(unittest.TestCase):
    def test_workspace_module_parity_executes_once_in_repo_markdown_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text("# Course\n", encoding="utf-8")
            (root / "examples").mkdir()
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = []\n', encoding="utf-8"
            )
            ex_src = root / "exercises" / "ex-02-typestate" / "src"
            ex_src.mkdir(parents=True)
            (ex_src / "lib.rs").write_text("pub mod stray;\n", encoding="utf-8")
            (ex_src / "stray.rs").write_text("pub fn stray() {}\n", encoding="utf-8")

            lvl_dir = root / "level-02-domain-and-abstractions"
            lvl_dir.mkdir()
            (lvl_dir / "README.md").write_text(
                "# المستوى 2\nراجع [`lib.rs`](../exercises/ex-02-typestate/src/lib.rs).\n",
                encoding="utf-8",
            )

            # verify_shared_primitive_crates_parity alone must NOT invoke workspace module parity
            shared_errs: list[str] = []
            verify_shared_primitive_crates_parity(root, shared_errs)
            self.assertFalse(
                any("workspace-module-parity lint" in e for e in shared_errs),
                shared_errs,
            )

            # Full repo markdown rule dispatch must report stray.rs exactly once
            repo_errs: list[str] = []
            dispatch_repo_markdown_rules(root, repo_errs, all_files=[], lesson_files=[])
            parity_errs = [
                e
                for e in repo_errs
                if "workspace-module-parity lint" in e
                and "exercises/ex-02-typestate/src/stray.rs" in e
            ]
            self.assertEqual(len(parity_errs), 1, repo_errs)

    def test_only_level_catches_unreferenced_exercise_module_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_src = root / "exercises" / "ex-02-typestate" / "src"
            ex_src.mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-02-typestate"]\n', encoding="utf-8"
            )
            (root / "exercises" / "ex-02-typestate" / "Cargo.toml").write_text(
                '[package]\nname = "ex-02-typestate"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (ex_src / "lib.rs").write_text("pub mod stray;\n", encoding="utf-8")
            (ex_src / "stray.rs").write_text("pub fn stray() {}\n", encoding="utf-8")

            lvl02 = root / "level-02-domain-and-abstractions"
            lvl02.mkdir()
            (lvl02 / "README.md").write_text(
                "# المستوى 2\nراجع [`lib.rs`](../exercises/ex-02-typestate/src/lib.rs).\n",
                encoding="utf-8",
            )

            lvl03 = root / "level-03-tooling-errors-testing-macros"
            lvl03.mkdir()
            (lvl03 / "README.md").write_text("# المستوى 3\n", encoding="utf-8")

            errs_l02: list[str] = []
            _run_scoped_level06_parity_guards(
                root,
                [],
                {"level-02"},
                {"ex-02-typestate"},
                errs_l02,
            )
            parity_l02 = [
                e
                for e in errs_l02
                if "workspace-module-parity lint" in e
                and "exercises/ex-02-typestate/src/stray.rs" in e
            ]
            self.assertEqual(len(parity_l02), 1, errs_l02)

            # Unrelated level must NOT receive level-02's module parity error
            errs_l03: list[str] = []
            _run_scoped_level06_parity_guards(
                root,
                [],
                {"level-03"},
                set(),
                errs_l03,
            )
            self.assertFalse(
                any("ex-02-typestate/src/stray.rs" in e for e in errs_l03),
                errs_l03,
            )

            # Verify registry entry is marked include_in_full_repo=False so full runs don't duplicate
            spec = REPO_GUARD_BY_NAME["verify_workspace_production_module_parity"]
            self.assertFalse(spec.include_in_full_repo)
            self.assertTrue(spec.include_in_scoped)

    def test_error_matches_scope_handles_single_quoted_and_backticked_readme_errors(self) -> None:
        single_quoted_ex = (
            "exercises/README.md:62: exercise-count lint: declared test count for "
            "'ex-03-errors-and-macros' (28) does not match #[test] count on disk (31)"
        )
        backticked_ex = (
            "exercises/README.md:62: exercise-inventory lint: missing row for "
            "`ex-03-errors-and-macros`"
        )
        unrelated_ex = (
            "exercises/README.md:70: exercise-count lint: declared test count for "
            "'ex-11-hardening' (30) does not match #[test] count on disk (31)"
        )
        single_quoted_hint = (
            "examples/README.md:10: example-count lint: declared test count for "
            "'authority-primitives' (1) does not match #[test] count on disk (2)"
        )

        self.assertTrue(_error_matches_scope(single_quoted_ex, {"level-03"}, {"ex-03-errors-and-macros"}))
        self.assertTrue(_error_matches_scope(backticked_ex, {"level-03"}, {"ex-03-errors-and-macros"}))
        self.assertFalse(_error_matches_scope(unrelated_ex, {"level-03"}, {"ex-03-errors-and-macros"}))
        self.assertTrue(_error_matches_scope(single_quoted_hint, {"level-06"}, set()))
        self.assertFalse(_error_matches_scope(single_quoted_hint, {"level-03"}, set()))

    def test_only_level_3_catches_stale_exercises_readme_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_src = ex_dir / "ex-03-errors-and-macros" / "src"
            crate_src.mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-03-errors-and-macros"]\n', encoding="utf-8"
            )
            (ex_dir / "ex-03-errors-and-macros" / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-errors-and-macros"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_src / "lib.rs").write_text(
                "#[test] fn a() {}\n#[test] fn b() {}\n", encoding="utf-8"
            )
            (ex_dir / "README.md").write_text(
                "| الحزمة | الوصف |\n"
                "| --- | --- |\n"
                "| **`ex-03-errors-and-macros`** | وصف (99 اختبارًا) |\n",
                encoding="utf-8",
            )
            lvl03 = root / "level-03-tooling-errors-testing-macros"
            lvl03.mkdir()
            (lvl03 / "01-demo.md").write_text("# Demo\n", encoding="utf-8")

            import io
            from contextlib import redirect_stderr

            err_buf = io.StringIO()
            with (
                redirect_stderr(err_buf),
                mock.patch("verifier.cli.run_markdown_files_phase", return_value=[]),
                mock.patch("verifier.cli.run_rust_compile_phase"),
                mock.patch("verifier.cli.collect_crate_features_map", return_value={}),
                mock.patch("verifier.cli.prewarm_snapshot_snippets"),
            ):
                rc = main(["--root", str(root), "--only-level", "3", "--skip-compile"])
            self.assertEqual(rc, 1)
            self.assertIn(
                "exercises/README.md:3: exercise-count lint: declared test count for 'ex-03-errors-and-macros' (99)",
                err_buf.getvalue(),
            )

    def test_csp_prefilter_markers_align_with_rust_audit_tokens(self) -> None:
        rust_path = REPO_ROOT / "exercises" / "ex-guard-audit" / "src" / "security_audit" / "csp_policy.rs"
        rust_src = rust_path.read_text(encoding="utf-8")
        expected_tokens = set(_extract_rust_const_str_array(rust_src, "CSP_DIRECTIVE_MARKERS")) | set(
            _extract_rust_const_str_array(rust_src, "UNSAFE_CSP_TOKENS")
        )
        self.assertEqual(len(expected_tokens), 11, expected_tokens)
        missing = expected_tokens - set(_CSP_PREFILTER_MARKERS)
        self.assertEqual(missing, set(), f"Missing CSP prefilter markers: {sorted(missing)}")

        # Confirm each newly added token passes prefilter and invokes audit_ast_checks_via_audit
        newly_added = (
            "object-src",
            "base-uri",
            "connect-src",
            "img-src",
            "'unsafe-inline'",
            "'unsafe-eval'",
        )
        for token in newly_added:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                src = root / "examples" / "demo" / "src"
                src.mkdir(parents=True)
                (src / "lib.rs").write_text(f'pub const P: &str = "{token}";\n', encoding="utf-8")
                errs: list[str] = []
                with mock.patch(
                    "verifier.security_checks.csp_policy_guard.audit_ast_checks_via_audit",
                    return_value=[{"audit": "csp_policy", "line": 1, "detail": f"hit {token}"}],
                ) as mock_audit:
                    verify_csp_policy_guard(root, errs)
                mock_audit.assert_called_once()
                self.assertTrue(any(f"hit {token}" in e for e in errs), (token, errs))

    def test_build_full_repo_guard_tasks_enforces_requires_dir_and_requires_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Empty repo: specs with requires_dir or requires_file must be skipped
            expected_empty = sum(
                1
                for spec in REPO_GUARD_REGISTRY
                if spec.include_in_full_repo
                and spec.requires_dir is None
                and spec.requires_file is None
            )
            tasks_empty = build_full_repo_guard_tasks(
                root, exercise_symbol_cache={}, example_symbol_cache={}
            )
            self.assertEqual(len(tasks_empty), expected_empty)

            # Create exercises/ dir (without exercises/Cargo.toml): dir-only specs included, file specs still skipped
            (root / "exercises").mkdir()
            expected_with_ex_dir = sum(
                1
                for spec in REPO_GUARD_REGISTRY
                if spec.include_in_full_repo
                and (spec.requires_dir is None or spec.requires_dir == "exercises")
                and spec.requires_file is None
            )
            tasks_ex_dir = build_full_repo_guard_tasks(
                root, exercise_symbol_cache={}, example_symbol_cache={}
            )
            self.assertEqual(len(tasks_ex_dir), expected_with_ex_dir)
            self.assertGreater(len(tasks_ex_dir), len(tasks_empty))

            # Add exercises/Cargo.toml: verify_exercise_zero_dependency_claims (requires_dir+requires_file) now included
            (root / "exercises" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            tasks_ex_file = build_full_repo_guard_tasks(
                root, exercise_symbol_cache={}, example_symbol_cache={}
            )
            self.assertEqual(len(tasks_ex_file), len(tasks_ex_dir) + 1)

    def test_non_clone_secret_prefilter_markers_align_with_rust_audit_tokens(self) -> None:
        rust_path = (
            REPO_ROOT / "exercises" / "ex-guard-audit" / "src" / "security_audit" / "non_clone_secret.rs"
        )
        rust_src = rust_path.read_text(encoding="utf-8")
        expected_tokens = set(_extract_rust_const_str_array(rust_src, "DROP_SCRUB_CALL_TOKENS"))
        self.assertIn("write_volatile", expected_tokens)
        self.assertIn("zeroize", expected_tokens)
        missing = expected_tokens - set(_NON_CLONE_DROP_SCRUB_TOKENS)
        self.assertEqual(missing, set(), f"Missing non_clone_secret prefilter tokens: {sorted(missing)}")

        for token in sorted(expected_tokens):
            snippet = (
                "#[derive(Clone)]\n"
                "pub struct VolatileKey([u8; 32]);\n"
                "impl Drop for VolatileKey {\n"
                "    fn drop(&mut self) {\n"
                f"        let _ = {token}(&mut self.0, [0u8; 32]);\n"
                "    }\n"
                "}\n"
            )
            errs: list[str] = []
            with mock.patch(
                "verifier.security_checks.plaintext_secret_guard.audit_ast_checks_via_audit",
                return_value=[{"kind": "non_clone_secret", "detail": f"hit {token}"}],
            ) as mock_audit:
                verify_plaintext_secret_and_forgeable_fingerprint_guardrails(
                    snippet, "demo.rs", errs, skip_cfg_test=True
                )
            mock_audit.assert_called_once()
            self.assertTrue(any(f"hit {token}" in e for e in errs), (token, errs))

        real_errs: list[str] = []
        volatile_snippet = (
            "#[derive(Clone)]\n"
            "pub struct RawSecret([u8; 32]);\n"
            "impl Drop for RawSecret {\n"
            "    fn drop(&mut self) {\n"
            "        unsafe { core::ptr::write_volatile(&mut self.0, [0u8; 32]); }\n"
            "    }\n"
            "}\n"
        )
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(
            volatile_snippet, "demo.rs", real_errs, skip_cfg_test=True
        )
        self.assertTrue(any("non-clone-secret lint" in e for e in real_errs), real_errs)

    def test_level_scoped_registry_matches_guard_target_levels(self) -> None:
        level_pat = re.compile(r"\b(?:level|ex)-(\d{2})\b")
        self.assertEqual(
            REPO_GUARD_BY_NAME["verify_ffi_c_interop_crates"].levels,
            frozenset({"level-07"}),
        )
        for spec in REPO_GUARD_REGISTRY:
            if spec.levels is None:
                continue
            self.assertTrue(spec.levels, f"{spec.name} has empty levels set")
            fn_src = inspect.getsource(spec.fn)
            referenced = {f"level-{m}" for m in level_pat.findall(fn_src)}
            if not referenced:
                mod = inspect.getmodule(spec.fn)
                if mod is not None:
                    referenced = {f"level-{m}" for m in level_pat.findall(inspect.getsource(mod))}
            if not referenced and spec.name == "verify_ci_exercise_loom_parity":
                for pkg_name, _manifest in discover_loom_exercise_crates(REPO_ROOT):
                    referenced.update(f"level-{m}" for m in level_pat.findall(pkg_name))
            self.assertTrue(
                referenced,
                f"Could not determine inspected level paths for {spec.name}",
            )
            missing = referenced - set(spec.levels)
            self.assertEqual(
                missing,
                set(),
                f"{spec.name} inspects {sorted(referenced)} but declares levels={sorted(spec.levels)}",
            )

    def test_only_level_7_executes_ffi_c_interop_guard_and_reports_regressions(self) -> None:
        l07_names = {s.name for s in iter_guards_for_levels({"level-07"}, set())}
        l08_names = {s.name for s in iter_guards_for_levels({"level-08"}, set())}
        self.assertIn("verify_ffi_c_interop_crates", l07_names)
        self.assertNotIn("verify_ffi_c_interop_crates", l08_names)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "examples" / "level-07-unsafe-miri" / "examples"
            ex_dir.mkdir(parents=True)
            (ex_dir / "c_ffi_boundary.rs").write_text("fn main() {}\n", encoding="utf-8")
            ex07_src = root / "exercises" / "ex-07-unsafe-ffi" / "src"
            ex07_src.mkdir(parents=True)
            (ex07_src / "ffi.rs").write_text("pub fn noop() {}\n", encoding="utf-8")
            lvl07 = root / "level-07-unsafe-miri"
            lvl07.mkdir()
            (lvl07 / "01-demo.md").write_text("# Demo\n", encoding="utf-8")

            import io
            from contextlib import redirect_stderr

            err_buf = io.StringIO()
            with (
                redirect_stderr(err_buf),
                mock.patch("verifier.cli.run_markdown_files_phase", return_value=[]),
                mock.patch("verifier.cli.run_rust_compile_phase"),
                mock.patch("verifier.cli.collect_crate_features_map", return_value={}),
                mock.patch("verifier.cli.prewarm_snapshot_snippets"),
            ):
                rc = main(["--root", str(root), "--only-level", "7", "--skip-compile"])
            out = err_buf.getvalue()
            self.assertEqual(rc, 1, out)
            self.assertIn("ffi-c-interop lint", out)
            self.assertIn("examples/level-07-unsafe-miri", out)
            self.assertIn("exercises/ex-07-unsafe-ffi", out)

    def test_unbounded_capacity_adversarial_bypasses_fail_closed(self) -> None:
        bypasses = {
            "return_expr": (
                "use std::collections::HashMap;\n"
                "pub fn f(entries: &[u8]) -> Result<HashMap<u8, u8>, ()> {\n"
                "    return Ok(HashMap::with_capacity(entries.len()));\n"
                "}\n"
            ),
            "closure_expr": (
                "use std::collections::HashMap;\n"
                "pub fn f(entries: &[u8]) -> Result<HashMap<u8, u8>, ()> {\n"
                "    let build = || HashMap::with_capacity(entries.len());\n"
                "    Ok(build())\n"
                "}\n"
            ),
            "async_expr": (
                "use std::collections::HashMap;\n"
                "pub fn f(entries: &[u8]) -> Result<(), ()> {\n"
                "    let _fut = async { let _m: HashMap<u8, u8> = HashMap::with_capacity(entries.len()); };\n"
                "    Ok(())\n"
                "}\n"
            ),
            "for_loop_expr": (
                "use std::collections::HashMap;\n"
                "pub fn f(entries: &[u8]) -> Result<(), ()> {\n"
                "    for _ in 0..1 { let _m: HashMap<u8, u8> = HashMap::with_capacity(entries.len()); }\n"
                "    Ok(())\n"
                "}\n"
            ),
            "unrelated_try_call": (
                "use std::collections::HashMap;\n"
                "pub fn f(entries: &[u8]) -> Result<HashMap<u8, u8>, ()> {\n"
                "    log_metric(entries.len())?;\n"
                "    Ok(HashMap::with_capacity(entries.len()))\n"
                "}\n"
            ),
        }
        for label, src in bypasses.items():
            findings = audit_ast_checks_via_audit(src, ("unbounded_capacity",), skip_cfg_test=True)
            self.assertTrue(
                any(f.get("kind") == "unbounded_with_capacity" for f in findings),
                f"{label} must fail closed, got {findings}",
            )

        valid_try = (
            "use std::collections::HashMap;\n"
            "pub fn f(entries: &[u8], max_entries: usize) -> Result<HashMap<u8, u8>, ()> {\n"
            "    validate_len(entries.len())?;\n"
            "    ensure_within(entries.len(), max_entries)?;\n"
            "    Ok(HashMap::with_capacity(entries.len()))\n"
            "}\n"
        )
        self.assertEqual(
            audit_ast_checks_via_audit(valid_try, ("unbounded_capacity",), skip_cfg_test=True),
            [],
        )

        struct_src = (
            "use std::collections::HashMap;\n"
            "use std::sync::{Arc, Mutex};\n"
            "pub struct SharedStore { inner: Arc<Mutex<HashMap<String, u64>>> }\n"
            "impl SharedStore { pub fn put(&self, k: String, v: u64) { self.inner.lock().unwrap().insert(k, v); } }\n"
            "pub struct TupleStore(pub Arc<Mutex<HashMap<String, u64>>>);\n"
            "impl TupleStore { pub fn put(&self, k: String, v: u64) { self.0.lock().unwrap().insert(k, v); } }\n"
        )
        struct_findings = audit_ast_checks_via_audit(
            struct_src, ("unbounded_capacity",), skip_cfg_test=True
        )
        flagged_names = {
            f.get("item_name") for f in struct_findings if f.get("kind") == "unbounded_struct_collection"
        }
        self.assertEqual(flagged_names, {"SharedStore", "TupleStore"}, struct_findings)

    def test_csp_policy_and_non_clone_secret_adversarial_bypasses_fail_closed(self) -> None:
        csp_cases = [
            (
                "semicolon_decoy",
                "csp_unvalidated_nonce",
                "pub fn f(raw_nonce: &str) -> String {\n"
                "    let _sep = ';';\n"
                '    format!("default-src \'self\'; script-src \'nonce-{raw_nonce}\'")\n'
                "}\n",
            ),
            (
                "const_concat_unsafe",
                "csp_unsafe_directive",
                'pub const CSP: &str = concat!("default-src \'self\'; ", "script-src \'unsafe-inline\'");\n',
            ),
            (
                "static_hardcoded_nonce",
                "csp_static_nonce",
                'pub static CSP: &str = "default-src \'self\'; script-src \'nonce-deadbeef1234\'";\n',
            ),
            (
                "push_str_injection",
                "csp_directive_injection",
                "pub fn f(extra: &str) -> String {\n"
                '    let mut h = String::from("default-src \'self\'; script-src ");\n'
                "    h.push_str(extra);\n"
                "    h\n"
                "}\n",
            ),
            (
                "writeln_injection",
                "csp_directive_injection",
                "pub fn f(out: &mut String, extra: &str) {\n"
                '    writeln!(out, "default-src \'self\'; script-src {}", extra);\n'
                "}\n",
            ),
        ]
        for label, expected_kind, src in csp_cases:
            findings = audit_ast_checks_via_audit(src, ("csp_policy",), skip_cfg_test=True)
            self.assertTrue(
                any(f.get("kind") == expected_kind for f in findings),
                f"{label} must emit {expected_kind}, got {findings}",
            )

        csp_valid = (
            "pub fn f(raw_nonce: &str) -> Option<String> {\n"
            "    if raw_nonce.contains(';') || raw_nonce.contains('\\r') || raw_nonce.contains('\\n') { return None; }\n"
            '    Some(format!("default-src \'self\'; script-src \'nonce-{raw_nonce}\'"))\n'
            "}\n"
        )
        self.assertEqual(audit_ast_checks_via_audit(csp_valid, ("csp_policy",), skip_cfg_test=True), [])

        enum_decoy_src = (
            "use std::sync::Arc;\n"
            "#[derive(ZeroizeOnDrop)]\n"
            "pub enum SecretEnum { Handle(Arc<u8>), Raw([u8; 32]) }\n"
            "impl Clone for SecretEnum {\n"
            "    fn clone(&self) -> Self {\n"
            "        match self {\n"
            "            Self::Handle(h) => Self::Handle(Arc::clone(h)),\n"
            "            Self::Raw(b) => Self::Raw(*b),\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        enum_findings = audit_ast_checks_via_audit(
            enum_decoy_src, ("non_clone_secret",), skip_cfg_test=True
        )
        self.assertTrue(
            any(f.get("kind") == "non_clone_secret" and f.get("item_name") == "SecretEnum" for f in enum_findings),
            enum_findings,
        )

        unknown_type_src = (
            "use std::sync::Arc;\n"
            "impl ZeroizeOnDrop for ExternalSecret {}\n"
            "impl Clone for ExternalSecret {\n"
            "    fn clone(&self) -> Self { Self { h: Arc::clone(&self.h), raw: self.raw } }\n"
            "}\n"
        )
        unknown_findings = audit_ast_checks_via_audit(
            unknown_type_src, ("non_clone_secret",), skip_cfg_test=True
        )
        self.assertTrue(
            any(f.get("kind") == "non_clone_secret" and f.get("item_name") == "ExternalSecret" for f in unknown_findings),
            unknown_findings,
        )


if __name__ == "__main__":
    unittest.main()
