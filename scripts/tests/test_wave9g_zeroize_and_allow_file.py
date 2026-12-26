"""Unit tests for Wave 9G Seat 2: crypto `zeroize` enforcement, removal of blanket `allow-file`,
rule-scoped `allow(<rule>)` exemptions, and workspace-wide `prod_panics` & `canonical_ed25519_key`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks import verify_workspace_manifest_hygiene  # noqa: E402
from verifier.core.basic_syntax_reteach_rule import (  # noqa: E402
    SECURITY_DRIFT_LINT_ALLOW_FILE_RE,
    SECURITY_DRIFT_LINT_ALLOW_RE,
    ZEROIZE_REQUIRED_CRYPTO_CRATES,
    ZEROIZE_TRANSITIVE_CRYPTO_CRATES,
)
from verifier.security_checks import (  # noqa: E402
    verify_canonical_ed25519_key_guardrails,
    verify_rust_file_security_drift_guardrails,
    verify_stack_buf_and_zeroization_guardrails,
)
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


def _write(path: pathlib.Path, content: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class TestWave9GZeroizeManifestHygiene(unittest.TestCase):
    """(a) Dropping `zeroize` on any workspace crypto crate fails manifest hygiene."""

    def test_all_nine_crypto_crates_are_guarded(self) -> None:
        guarded = set(ZEROIZE_REQUIRED_CRYPTO_CRATES) | set(ZEROIZE_TRANSITIVE_CRYPTO_CRATES)
        self.assertEqual(
            guarded,
            {
                "aes-gcm",
                "blake2",
                "chacha20",
                "ed25519-dalek",
                "hkdf",
                "hmac",
                "ml-dsa",
                "ml-kem",
                "sha2",
            },
        )

    def test_real_repo_passes_manifest_hygiene(self) -> None:
        errors: list[str] = []
        with use_snapshot(RepoSnapshot.build(REPO_ROOT)):
            verify_workspace_manifest_hygiene(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_dropping_zeroize_on_each_direct_crypto_crate_fails(self) -> None:
        for crate in ZEROIZE_REQUIRED_CRYPTO_CRATES:
            with self.subTest(crypto_crate=crate), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                _write(
                    root / "examples" / "Cargo.toml",
                    '[workspace]\n'
                    'resolver = "3"\n'
                    'members = ["demo-crypto"]\n\n'
                    '[workspace.package]\n'
                    'edition = "2024"\n'
                    'rust-version = "1.100.1"\n\n'
                    '[workspace.dependencies]\n'
                    f'{crate} = "1"\n\n'
                    '[workspace.lints.rust]\n'
                    'unsafe_op_in_unsafe_fn = "deny"\n\n'
                    '[workspace.lints.clippy]\n'
                    'undocumented_unsafe_blocks = "deny"\n',
                )
                _write(
                    root / "examples" / "demo-crypto" / "Cargo.toml",
                    '[package]\n'
                    'name = "demo-crypto"\n'
                    'version = "0.1.0"\n'
                    'edition.workspace = true\n'
                    'rust-version.workspace = true\n\n'
                    '[dependencies]\n'
                    f'{crate} = {{ workspace = true }}\n\n'
                    '[lints]\n'
                    'workspace = true\n',
                )
                errors: list[str] = []
                verify_workspace_manifest_hygiene(root, errors)
                self.assertTrue(
                    any(f"'{crate}'" in err and "zeroize" in err for err in errors),
                    f"expected missing zeroize error for {crate}, got: {errors}",
                )

    def test_hkdf_without_hmac_zeroize_fails_manifest_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root / "examples" / "Cargo.toml",
                '[workspace]\n'
                'resolver = "3"\n'
                'members = ["demo-hkdf"]\n\n'
                '[workspace.package]\n'
                'edition = "2024"\n'
                'rust-version = "1.100.1"\n\n'
                '[workspace.dependencies]\n'
                'hkdf = "0.13"\n\n'
                '[workspace.lints.rust]\n'
                'unsafe_op_in_unsafe_fn = "deny"\n\n'
                '[workspace.lints.clippy]\n'
                'undocumented_unsafe_blocks = "deny"\n',
            )
            _write(
                root / "examples" / "demo-hkdf" / "Cargo.toml",
                '[package]\n'
                'name = "demo-hkdf"\n'
                'version = "0.1.0"\n'
                'edition.workspace = true\n'
                'rust-version.workspace = true\n\n'
                '[dependencies]\n'
                'hkdf = { workspace = true }\n\n'
                '[lints]\n'
                'workspace = true\n',
            )
            errors: list[str] = []
            verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(
                any("'hkdf'" in err and "'hmac'" in err and "zeroize" in err for err in errors),
                f"expected transitive zeroize error for hkdf->hmac, got: {errors}",
            )


class TestWave9GAllowFileRemovalAndScopedAllow(unittest.TestCase):
    """(b) Mid-file `allow-file` cannot bypass lints while `allow(<rule>)` works narrowly."""

    def test_allow_regex_never_matches_allow_file(self) -> None:
        self.assertIsNone(SECURITY_DRIFT_LINT_ALLOW_RE.search("// security-drift-lint: allow-file"))
        self.assertIsNotNone(SECURITY_DRIFT_LINT_ALLOW_RE.search("// security-drift-lint: allow"))
        self.assertIsNotNone(
            SECURITY_DRIFT_LINT_ALLOW_RE.search("// security-drift-lint: allow(ct_helpers)")
        )

    def test_zero_allow_file_directives_in_examples_and_exercises(self) -> None:
        hits: list[str] = []
        for ws in ("examples", "exercises"):
            for rs_file in sorted((REPO_ROOT / ws).rglob("*.rs")):
                if "target" in rs_file.parts:
                    continue
                text = rs_file.read_text(encoding="utf-8")
                if SECURITY_DRIFT_LINT_ALLOW_FILE_RE.search(text):
                    hits.append(rs_file.relative_to(REPO_ROOT).as_posix())
        self.assertEqual(hits, [], f"unexpected allow-file directives remain: {hits}")

    def test_ex_guard_kit_contract_files_pass_with_scoped_exemptions(self) -> None:
        for rel in (
            "exercises/ex-guard-kit/src/contract/builders.rs",
            "exercises/ex-guard-kit/src/contract/security_rules.rs",
        ):
            rs_file = REPO_ROOT / rel
            text = rs_file.read_text(encoding="utf-8")
            errors: list[str] = []
            verify_rust_file_security_drift_guardrails(rs_file, text, REPO_ROOT, errors)
            self.assertEqual(errors, [], f"{rel} failed security-drift guardrails: {errors}")

    def test_mid_file_allow_file_cannot_bypass_security_drift_or_stack_buf_lints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = _write(
                root / "examples" / "demo-crate" / "src" / "lib.rs",
                "pub fn bad_ptr(x: &u8) -> *const u8 {\n"
                "    std::ptr::addr_of!(*x)\n"
                "}\n"
                "// security-drift-lint: allow-file\n"
                "pub fn bad_ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    a == b\n"
                "}\n"
                "pub fn bad_zeroize(buf: &mut [u8]) {\n"
                "    buf.fill(0);\n"
                "}\n",
            )
            text = rs_file.read_text(encoding="utf-8")
            drift_errors: list[str] = []
            verify_rust_file_security_drift_guardrails(rs_file, text, root, drift_errors)
            self.assertTrue(
                any("allow-file" in err for err in drift_errors),
                f"expected forbidden allow-file error, got: {drift_errors}",
            )
            self.assertTrue(
                any("rust2024-raw-borrow lint" in err for err in drift_errors),
                f"expected rust2024-raw-borrow error despite allow-file, got: {drift_errors}",
            )
            self.assertTrue(
                any("bad_ct_eq" in err for err in drift_errors),
                f"expected ct_helpers error despite allow-file, got: {drift_errors}",
            )

            stack_errors: list[str] = []
            verify_stack_buf_and_zeroization_guardrails(root, stack_errors)
            self.assertTrue(
                any("stack-buf-zeroize lint" in err for err in stack_errors),
                f"expected stack-buf-zeroize error despite allow-file, got: {stack_errors}",
            )

    def test_rule_scoped_allow_only_exempts_target_rule_and_item(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = _write(
                root / "examples" / "demo-crate" / "src" / "lib.rs",
                "// security-drift-lint: allow(ct_helpers)\n"
                "pub fn builder_ct_eq_rule(x: &u8) -> *const u8 {\n"
                "    std::ptr::addr_of!(*x)\n"
                "}\n"
                "pub fn unexempted_ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    a == b\n"
                "}\n"
                "pub fn line_scoped_expect(opt: Option<u8>) -> u8 {\n"
                "    let _ok = opt.expect(\"exempted\"); // security-drift-lint: allow(prod_panics)\n"
                "    opt.expect(\"still caught\")\n"
                "}\n",
            )
            text = rs_file.read_text(encoding="utf-8")
            errors: list[str] = []
            verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)

            # `builder_ct_eq_rule` is exempted from `ct_helpers`, NOT from `rust2024_raw_borrow`.
            self.assertFalse(
                any("builder_ct_eq_rule" in err for err in errors),
                f"builder_ct_eq_rule should be exempted from ct_helpers, got: {errors}",
            )
            self.assertTrue(
                any("rust2024-raw-borrow lint" in err and ":3:" in err for err in errors),
                f"allow(ct_helpers) must not exempt rust2024-raw-borrow on line 3, got: {errors}",
            )
            # Adjacent function `unexempted_ct_eq` must still be caught by `ct_helpers`.
            self.assertTrue(
                any("unexempted_ct_eq" in err for err in errors),
                f"adjacent function must remain checked by ct_helpers, got: {errors}",
            )
            # Line 9 is exempted from `prod_panics`, line 10 is still caught.
            prod_expect_errors = [err for err in errors if "examples-no-prod-expect lint" in err]
            self.assertEqual(len(prod_expect_errors), 1, prod_expect_errors)
            self.assertIn(":10:", prod_expect_errors[0])


class TestWave9GWorkspaceWideProdPanicsAndEd25519(unittest.TestCase):
    """(c) `prod_panics` and `canonical_ed25519_key` catch violations in arbitrary `examples/` crates."""

    def test_prod_panics_catches_arbitrary_examples_crate_and_preserves_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Arbitrary crate not on any old allowlist.
            prod_file = _write(
                root / "examples" / "arbitrary-service" / "src" / "handler.rs",
                "/// ```compile_fail\n"
                "/// let _ = Some(1).expect(\"doc compile_fail exempt\");\n"
                "/// ```\n"
                "pub fn handle(v: Option<u32>) -> u32 {\n"
                "    v.expect(\"must fail prod_panics\")\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn ok_in_test() {\n"
                "        let _ = Some(1).expect(\"allowed in cfg(test)\");\n"
                "    }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_rust_file_security_drift_guardrails(
                prod_file, prod_file.read_text(encoding="utf-8"), root, errors
            )
            prod_expect_errors = [e for e in errors if "examples-no-prod-expect lint" in e]
            self.assertEqual(len(prod_expect_errors), 1, errors)
            self.assertIn("examples/arbitrary-service/src/handler.rs:5:", prod_expect_errors[0])

            # `tests/ui/` trybuild fixture must remain exempt.
            ui_file = _write(
                root / "examples" / "arbitrary-service" / "tests" / "ui" / "fail_case.rs",
                "fn main() { let _ = Some(1).expect(\"ui fixture\"); }\n",
            )
            ui_errors: list[str] = []
            verify_rust_file_security_drift_guardrails(
                ui_file, ui_file.read_text(encoding="utf-8"), root, ui_errors
            )
            self.assertEqual(ui_errors, [])

    def test_canonical_ed25519_key_catches_arbitrary_examples_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root / "examples" / "arbitrary-auth-crate" / "src" / "verify.rs",
                "pub fn verify_eddsa_raw(key: &VerifyingKey, msg: &[u8]) -> bool {\n"
                "    let _ = (key, msg);\n"
                "    false\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn verify_eddsa_in_test(key: &VerifyingKey, msg: &[u8]) -> bool {\n"
                "        let _ = (key, msg);\n"
                "        false\n"
                "    }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_canonical_ed25519_key_guardrails(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("examples/arbitrary-auth-crate/src/verify.rs", errors[0])
            self.assertIn("verify_eddsa_raw", errors[0])

    def test_real_repo_passes_workspace_wide_prod_panics_and_ed25519(self) -> None:
        ed_errors: list[str] = []
        with use_snapshot(RepoSnapshot.build(REPO_ROOT)):
            verify_canonical_ed25519_key_guardrails(REPO_ROOT, ed_errors)
        self.assertEqual(ed_errors, [])

        arena_path = REPO_ROOT / "examples" / "level-08-performance" / "src" / "arena.rs"
        arena_errors: list[str] = []
        verify_rust_file_security_drift_guardrails(
            arena_path, arena_path.read_text(encoding="utf-8"), REPO_ROOT, arena_errors
        )
        self.assertEqual(arena_errors, [])


if __name__ == "__main__":
    unittest.main()
