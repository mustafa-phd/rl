"""Unit tests for submodule-level `#[forbid(unsafe_code)]` governance in `json_redaction_validity.py`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.core import ALLOWED_UNSAFE_CRATES  # noqa: E402
from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    verify_examples_target_feature_safety,
)
from verifier.security_checks.json_redaction_validity import (  # noqa: E402
    ALLOWED_UNSAFE_SUBMODULES,
    ALLOWED_UNSAFE_TARGETS,
    verify_unsafe_code_governance,
    verify_verifier_sealing_and_secret_derives,
)


class SubmoduleUnsafeGovernanceTests(unittest.TestCase):
    def test_allowed_unsafe_submodules_covers_every_allowed_unsafe_crate(self) -> None:
        self.assertEqual(frozenset(ALLOWED_UNSAFE_SUBMODULES.keys()), ALLOWED_UNSAFE_CRATES)

    def test_real_workspace_passes_submodule_unsafe_governance(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_unsafe_code_governance(repo_root, errors)
        self.assertEqual(errors, [])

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
    def test_real_workspace_passes_verifier_sealing_and_drop_scrubbing(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_verifier_sealing_and_secret_derives(repo_root, errors)
        self.assertEqual(errors, [])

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


if __name__ == "__main__":
    unittest.main()
