"""Unit tests for submodule-level `#[forbid(unsafe_code)]` governance in `json_redaction_validity.py`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.core import ALLOWED_UNSAFE_CRATES  # noqa: E402
from verifier.core.basic_syntax_reteach_rule import (  # noqa: E402
    UNSAFE_CRATE_POLICIES,
    UnsafeCratePolicy,
)
from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    verify_examples_target_feature_safety,
)
from verifier.security_checks import json_redaction_validity as jrv  # noqa: E402
from verifier.security_checks.json_redaction_validity import (  # noqa: E402
    ALLOWED_UNSAFE_SUBMODULES,
    ALLOWED_UNSAFE_TARGETS,
    verify_unsafe_code_governance,
    verify_verifier_sealing_and_secret_derives,
)


class SubmoduleUnsafeGovernanceTests(unittest.TestCase):
    def test_allowed_unsafe_submodules_covers_every_allowed_unsafe_crate(self) -> None:
        self.assertEqual(frozenset(ALLOWED_UNSAFE_SUBMODULES.keys()), ALLOWED_UNSAFE_CRATES)
        self.assertEqual(frozenset(UNSAFE_CRATE_POLICIES.keys()), ALLOWED_UNSAFE_CRATES)
        self.assertFalse(hasattr(UnsafeCratePolicy, "allow_lib_root"))
        self.assertEqual(
            UNSAFE_CRATE_POLICIES["examples/level-04-loom"].allowed_submodules,
            frozenset({"oneshot"}),
        )
        self.assertEqual(
            UNSAFE_CRATE_POLICIES["examples/rl-alloc-counter"].allowed_submodules,
            frozenset({"global_alloc"}),
        )
        self.assertEqual(
            UNSAFE_CRATE_POLICIES["examples/stack-buf-primitives"].allowed_submodules,
            frozenset({"raw_buf"}),
        )
        self.assertNotIn("exercises/ex-04-atomics", UNSAFE_CRATE_POLICIES)
        self.assertNotIn("exercises/ex-09-constant-time", UNSAFE_CRATE_POLICIES)
        ex10_policy = UNSAFE_CRATE_POLICIES["exercises/ex-10-nostd-mmio"]
        self.assertEqual(ex10_policy.allowed_submodules, frozenset({"mmio"}))
        self.assertTrue(ex10_policy.allow_empty_starter_stub)

    def test_empty_submodule_policy_still_rejects_lib_root_unsafe(self) -> None:
        synthetic_crate = "exercises/ex-synthetic-empty-submods"
        patched_policies = dict(UNSAFE_CRATE_POLICIES)
        patched_policies[synthetic_crate] = UnsafeCratePolicy(
            allowed_submodules=frozenset(),
            allow_empty_starter_stub=True,
        )
        patched_crates = frozenset(patched_policies.keys())
        with (
            mock.patch.object(jrv, "UNSAFE_CRATE_POLICIES", patched_policies),
            mock.patch.object(jrv, "ALLOWED_UNSAFE_CRATES", patched_crates),
            tempfile.TemporaryDirectory() as tmp,
        ):
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-synthetic-empty-submods" / "src"
            src_dir.mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-synthetic-empty-submods"]\n',
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                "pub fn bad(p: *const u8) -> u8 {\n"
                "    // SAFETY: synthetic root unsafe regression\n"
                "    unsafe { *p }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_unsafe_code_governance(root, errors)
            self.assertTrue(
                any("`src/lib.rs` must not contain `unsafe` blocks" in e for e in errors),
                errors,
            )

    def test_flags_injected_unsafe_in_ex09_and_ex10_lib_root_and_accepts_clean_cfg_attr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex04_src = root / "exercises" / "ex-04-atomics" / "src"
            ex09_src = root / "exercises" / "ex-09-constant-time" / "src"
            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            for d in (ex04_src, ex09_src, ex10_src):
                d.mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\n'
                'members = ["ex-04-atomics", "ex-09-constant-time", "ex-10-nostd-mmio"]\n',
                encoding="utf-8",
            )
            (ex04_src / "lib.rs").write_text(
                "#![cfg_attr(not(all(loom, test)), forbid(unsafe_code))]\n"
                "pub fn ok() {}\n"
                "#[cfg(all(loom, test))]\n"
                "mod loom_tests {\n"
                "    #[test]\n"
                "    fn t() {\n"
                "        let x = 1u8;\n"
                "        let p: *const u8 = &x;\n"
                "        // SAFETY: valid pointer\n"
                "        let _ = unsafe { *p };\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex09_src / "lib.rs").write_text(
                "#![cfg_attr(not(test), forbid(unsafe_code))]\n"
                "pub fn ok() {}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn t() {\n"
                "        let x = 1u8;\n"
                "        let p: *const u8 = &x;\n"
                "        // SAFETY: valid pointer\n"
                "        let _ = unsafe { *p };\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10_src / "lib.rs").write_text("pub mod mmio;\n", encoding="utf-8")
            (ex10_src / "mmio.rs").write_text("pub fn stub() {}\n", encoding="utf-8")

            clean_errors: list[str] = []
            verify_unsafe_code_governance(root, clean_errors)
            self.assertEqual(clean_errors, [])

            # Inject production unsafe into ex-09-constant-time/src/lib.rs and ex-10-nostd-mmio/src/lib.rs
            (ex09_src / "lib.rs").write_text(
                "#![cfg_attr(not(test), forbid(unsafe_code))]\n"
                "pub fn bad(p: *const u8) -> u8 {\n"
                "    // SAFETY: injected regression\n"
                "    unsafe { *p }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10_src / "lib.rs").write_text(
                "pub mod mmio;\n"
                "pub fn bad(p: *const u8) -> u8 {\n"
                "    // SAFETY: injected regression\n"
                "    unsafe { *p }\n"
                "}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_unsafe_code_governance(root, bad_errors)
            self.assertTrue(
                any("exercises/ex-09-constant-time/src/lib.rs" in e and "zero production `unsafe`" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/ex-10-nostd-mmio/src/lib.rs" in e and "`src/lib.rs` must not contain `unsafe` blocks" in e for e in bad_errors),
                bad_errors,
            )

    def test_dead_allowlist_fails_for_non_stub_crate_but_allows_starter_stub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Non-stub allowlisted crate with Cargo.toml and zero production unsafe -> must fail
            perf_dir = root / "examples" / "level-08-performance"
            (perf_dir / "src").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-08-performance"]\n',
                encoding="utf-8",
            )
            (perf_dir / "Cargo.toml").write_text(
                '[package]\nname = "level-08-performance"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (perf_dir / "src" / "lib.rs").write_text("pub mod arena;\n", encoding="utf-8")
            (perf_dir / "src" / "arena.rs").write_text(
                "pub fn safe_only() -> u32 { 42 }\n"
                "#[cfg(test)]\n"
                "mod tests { fn t(p: *const u8) -> u8 { // SAFETY: test\n unsafe { *p } } }\n",
                encoding="utf-8",
            )

            # Starter stub allowlisted crate with zero production unsafe -> allowed
            ex10_dir = root / "exercises" / "ex-10-nostd-mmio"
            (ex10_dir / "src").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-10-nostd-mmio"]\n',
                encoding="utf-8",
            )
            (ex10_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-10-nostd-mmio"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (ex10_dir / "src" / "lib.rs").write_text("pub mod mmio;\n", encoding="utf-8")
            (ex10_dir / "src" / "mmio.rs").write_text("pub fn todo_stub() {}\n", encoding="utf-8")

            errors: list[str] = []
            verify_unsafe_code_governance(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("examples/level-08-performance", errors[0])
            self.assertIn("dead allowlist entry", errors[0])

    def test_rejects_safe_submodule_without_forbid_in_level_08_performance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "level-08-performance" / "src"
            src_dir.mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-08-performance"]\n',
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                "pub mod arena;\n"
                "pub mod gigatoken;\n"
                "#[forbid(unsafe_code)]\n"
                "pub mod scanner;\n"
                "pub(crate) mod simd_ops;\n"
                "#[forbid(unsafe_code)]\n"
                "pub mod simdxml;\n"
                "pub mod utf8;\n"
                "#[cfg(test)]\n"
                "mod tests;\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_unsafe_code_governance(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("`gigatoken`" in e and "#[forbid(unsafe_code)]" in e for e in errors), errors)
            self.assertTrue(any("`utf8`" in e and "#[forbid(unsafe_code)]" in e for e in errors), errors)

    def test_rejects_safe_submodule_without_forbid_in_level_10_nostd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "level-10-nostd" / "src"
            src_dir.mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-10-nostd"]\n',
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                "pub mod fixed_buf;\n"
                "#[forbid(unsafe_code)]\n"
                "pub mod frame;\n"
                "#[forbid(unsafe_code)]\n"
                "pub mod hal;\n"
                "pub mod mmio;\n"
                "#[forbid(unsafe_code)]\n"
                "pub mod sandbox;\n"
                "#[forbid(unsafe_code)]\n"
                "pub mod xdp;\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_unsafe_code_governance(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("`fixed_buf`", errors[0])
            self.assertIn("#[forbid(unsafe_code)]", errors[0])

    def test_accepts_allowlisted_crate_when_all_safe_submodules_forbid_unsafe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "level-08-performance" / "src"
            src_dir.mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-08-performance"]\n',
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                "pub mod arena;\n"
                "#[forbid(unsafe_code)]\n"
                "pub mod gigatoken;\n"
                "#[forbid(unsafe_code)]\n"
                "pub mod scanner;\n"
                "pub(crate) mod simd_ops;\n"
                "#[forbid(unsafe_code)]\n"
                "pub mod simdxml;\n"
                "#[forbid(unsafe_code)]\n"
                "pub mod utf8;\n"
                "#[cfg(test)]\n"
                "mod tests;\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_unsafe_code_governance(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_missing_forbid_on_examples_benches_and_build_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "level-04-tokio"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "examples").mkdir(parents=True)
            (crate_dir / "benches").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-04-tokio"]\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text("#![forbid(unsafe_code)]\n", encoding="utf-8")
            (crate_dir / "examples" / "demo.rs").write_text("fn main() {}\n", encoding="utf-8")
            (crate_dir / "benches" / "bench.rs").write_text("fn main() {}\n", encoding="utf-8")
            (crate_dir / "build.rs").write_text("fn main() {}\n", encoding="utf-8")

            errors: list[str] = []
            verify_unsafe_code_governance(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(any("examples/demo.rs" in e for e in errors), errors)
            self.assertTrue(any("benches/bench.rs" in e for e in errors), errors)
            self.assertTrue(any("build.rs" in e for e in errors), errors)

    def test_allows_explicit_ffi_example_target_while_enforcing_siblings(self) -> None:
        self.assertIn(
            "examples/level-07-unsafe-miri/examples/c_ffi_boundary.rs",
            ALLOWED_UNSAFE_TARGETS,
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "level-07-unsafe-miri"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-07-unsafe-miri"]\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text("pub mod ffi;\n", encoding="utf-8")
            (crate_dir / "examples" / "c_ffi_boundary.rs").write_text(
                "fn main() {}\n", encoding="utf-8"
            )
            (crate_dir / "examples" / "other.rs").write_text("fn main() {}\n", encoding="utf-8")

            errors: list[str] = []
            verify_unsafe_code_governance(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("examples/other.rs", errors[0])

    def test_rejects_unguarded_inline_module_in_allowlisted_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "level-04-loom" / "src"
            src_dir.mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                "mod sync {\n    pub fn helper() {}\n}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_unsafe_code_governance(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("inline safe module `sync`", errors[0])

    def test_rejects_unguarded_nested_external_submodule_and_respects_guarded_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "level-08-performance" / "src"
            (src_dir / "outer").mkdir(parents=True)
            (src_dir / "guarded").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-08-performance"]\n',
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                "pub mod outer;\n"
                "#[forbid(unsafe_code)]\n"
                "pub mod guarded;\n",
                encoding="utf-8",
            )
            (src_dir / "outer" / "mod.rs").write_text("pub mod inner;\n", encoding="utf-8")
            (src_dir / "outer" / "inner.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (src_dir / "guarded" / "mod.rs").write_text("pub mod child;\n", encoding="utf-8")
            (src_dir / "guarded" / "child.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

            errors: list[str] = []
            verify_unsafe_code_governance(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("`outer`" in e for e in errors), errors)
            self.assertTrue(any("`outer/inner`" in e for e in errors), errors)
            self.assertFalse(any("guarded" in e for e in errors), errors)

    def test_rejects_unsafe_items_directly_in_allowlisted_lib_rs_body(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "level-08-performance" / "src"
            src_dir.mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-08-performance"]\n',
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                "pub mod arena;\n"
                "pub fn bad(p: *const u32) -> u32 {\n"
                "    // SAFETY: synthetic regression\n"
                "    unsafe { *p }\n"
                "}\n"
                "pub unsafe fn bad_fn() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_unsafe_code_governance(root, errors)
            self.assertTrue(any("`src/lib.rs` must not contain `unsafe` blocks" in e for e in errors), errors)
            self.assertTrue(any("`unsafe fn bad_fn`" in e for e in errors), errors)

    def test_rejects_safe_unsafe_fn_trampoline_in_both_verifiers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "level-08-performance" / "src"
            src_dir.mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-08-performance"]\n',
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text("pub(crate) mod simd_ops;\n", encoding="utf-8")
            (src_dir / "simd_ops.rs").write_text(
                "pub(crate) fn invoke_trampoline(f: unsafe fn(u32) -> u32, x: u32) -> u32 {\n"
                "    // SAFETY: synthetic trampoline bypass\n"
                "    unsafe { f(x) }\n"
                "}\n",
                encoding="utf-8",
            )

            gov_errors: list[str] = []
            verify_unsafe_code_governance(root, gov_errors)
            self.assertTrue(
                any("trampoline bypass" in e and "invoke_trampoline" in e for e in gov_errors),
                gov_errors,
            )

            tf_errors: list[str] = []
            verify_examples_target_feature_safety(root, tf_errors)
            self.assertTrue(
                any(
                    ("safe-unsafe-fn-trampoline" in e or "trampoline bypass" in e)
                    and "invoke_trampoline" in e
                    for e in tf_errors
                ),
                tf_errors,
            )


class VerifierEnumAndDropScrubbingTests(unittest.TestCase):
    def test_rejects_secret_enum_derives_transitive_struct_and_missing_drop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-05-web-db" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "milestone.rs").write_text(
                "#[derive(Debug, Clone, PartialEq, Eq)]\n"
                "pub enum GatewayAuth {\n"
                "    ApiKey { raw_key: String },\n"
                "    Bearer { mac: [u8; 32] },\n"
                "}\n"
                "#[derive(Clone, PartialEq, Eq)]\n"
                "pub struct GatewayRequest { pub auth: GatewayAuth }\n"
                "pub struct OtpVerifier { expected_code: String }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_sealing_and_secret_derives(root, errors)
            self.assertTrue(
                any("secret-derive lint" in e and "`GatewayAuth`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("secret-derive lint" in e and "`GatewayRequest`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("secret-drop-scrubbing lint" in e and "`GatewayAuth`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("secret-drop-scrubbing lint" in e and "`OtpVerifier`" in e for e in errors),
                errors,
            )

    def test_accepts_wrapped_secret_enum_and_drop_scrubbed_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-06-web-security" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "auth_access.rs").write_text(
                "pub enum SafeAuth {\n"
                "    ApiKey { raw_key: SecretString },\n"
                "    Bearer { mac: CtDigest32 },\n"
                "}\n"
                "pub struct SafeRequest { pub auth: SafeAuth }\n"
                "pub struct SafeOtpVerifier { expected_code: SecretString }\n"
                "#[derive(ZeroizeOnDrop)]\n"
                "pub struct ScrubbedKey { raw_key: String }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_sealing_and_secret_derives(root, errors)
            self.assertEqual(errors, [])

    def test_stale_secret_exemption_fails_when_audited_file_has_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            routes_dir = root / "capstones" / "mini-cms-core" / "src"
            routes_dir.mkdir(parents=True)
            (routes_dir / "routes.rs").write_text(
                "pub struct LoginResponse { pub ok: bool }\n",
                encoding="utf-8",
            )
            ex09_src = root / "exercises" / "ex-09-constant-time" / "src"
            ex09_src.mkdir(parents=True)
            (ex09_src / "lib.rs").write_text(
                "pub struct SecretBuf;\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_sealing_and_secret_derives(root, errors)
            self.assertTrue(
                any("stale exemption" in e and "`LoginResponse`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("stale exemption" in e and "`SecretBuf`" in e for e in errors),
                errors,
            )

    def test_mini_cms_auth_enforces_secret_derive_and_drop_scrubbing_without_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            auth_file = root / "capstones" / "mini-cms" / "src" / "auth.rs"
            auth_file.parent.mkdir(parents=True)
            auth_file.write_text(
                "#[derive(Debug, Clone)]\n"
                "pub struct SessionRecord { session_id: String }\n"
                "#[derive(Clone)]\n"
                "pub struct AuthenticatedActor { session_id: String }\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_verifier_sealing_and_secret_derives(root, bad_errors)
            self.assertTrue(
                any("secret-derive lint" in e and "`SessionRecord`" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("secret-derive lint" in e and "`AuthenticatedActor`" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("secret-drop-scrubbing lint" in e and "`SessionRecord`" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("secret-drop-scrubbing lint" in e and "`AuthenticatedActor`" in e for e in bad_errors),
                bad_errors,
            )

            auth_file.write_text(
                "pub struct SessionRecord { session_id: SecretString }\n"
                "pub struct AuthenticatedActor { session_id: SecretString }\n",
                encoding="utf-8",
            )
            clean_errors: list[str] = []
            verify_verifier_sealing_and_secret_derives(root, clean_errors)
            self.assertEqual(clean_errors, [])


if __name__ == "__main__":
    unittest.main()
