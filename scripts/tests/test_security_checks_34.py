"""Consolidated security_checks verifier tests (test_security_checks_34.py).

Consolidated from: test_wave46_level11_vault_guards.py, test_wave38c_primitive_facade_guard.py, test_wave38b_guard_stack_hygiene.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
_REPO_ROOT = REPO_ROOT
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.security_checks.level11_vault_guard import verify_level11_vault_guard
from verifier.security_checks import verify_primitive_facade_guard
from verifier.security_checks.guard_stack_hygiene import verify_guard_stack_hygiene


_GOOD_VAULT_RS = """\
#[derive(Debug, PartialEq, Eq)]
pub struct VaultKeyRef {
    slot_id: u32,
    label: &'static str,
}

impl VaultKeyRef {
    const fn new(slot_id: u32, label: &'static str) -> Self {
        Self { slot_id, label }
    }
}

#[derive(ZeroizeOnDrop)]
pub struct HmacVault {
    #[zeroize(skip)]
    slot_id: u32,
    #[zeroize(skip)]
    label: &'static str,
    secret: SecretKeyBytes<32>,
}

impl HmacVault {
    pub fn provision(
        slot_id: u32,
        label: &'static str,
        secret: [u8; 32],
    ) -> Result<(Self, VaultKeyRef), VaultError> {
        let _ = __ast_fragment_only;
        Ok((Self { slot_id, label, secret: SecretKeyBytes::new(secret) }, VaultKeyRef::new(slot_id, label)))
    }
}

#[derive(Debug, ZeroizeOnDrop)]
pub struct RateLimitedVault {
    inner: HmacVault,
    #[zeroize(skip)]
    ops: u32,
    #[zeroize(skip)]
    max_ops: u32,
}
"""

_GOOD_HSM_TRANSPORT_RS = """\
#[derive(Debug, PartialEq, Eq)]
pub struct HsmKeyHandle {
    slot_id: u32,
    label: &'static str,
}

impl HsmKeyHandle {
    const fn new(slot_id: u32, label: &'static str) -> Self {
        Self { slot_id, label }
    }
}

#[derive(ZeroizeOnDrop)]
pub struct HsmQuotaVault {
    #[zeroize(skip)]
    slot_id: u32,
    #[zeroize(skip)]
    label: &'static str,
    secret: SecretKeyBytes<32>,
    #[zeroize(skip)]
    ops: u32,
    #[zeroize(skip)]
    max_ops: u32,
}

impl HsmQuotaVault {
    pub fn provision(
        slot_id: u32,
        label: &'static str,
        secret: [u8; 32],
        max_ops: u32,
    ) -> Result<(Self, HsmKeyHandle), HsmOracleError> {
        let _ = __ast_fragment_only;
        Ok((
            Self { slot_id, label, secret: SecretKeyBytes::new(secret), ops: 0, max_ops },
            HsmKeyHandle::new(slot_id, label),
        ))
    }
}
"""

def _write_fixture(root: pathlib.Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")

class Wave46Level11VaultGuardsTests(unittest.TestCase):
    def test_passes_on_valid_isolated_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_fixture(root, "examples/level-11-security/src/vault.rs", _GOOD_VAULT_RS)
            _write_fixture(
                root, "exercises/ex-11-hardening/src/hsm_transport.rs", _GOOD_HSM_TRANSPORT_RS
            )

            errors: list[str] = []
            verify_level11_vault_guard(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_pub_new_and_pub_const_new_on_handles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_vault = _GOOD_VAULT_RS.replace(
                "const fn new(slot_id: u32", "pub const fn new(slot_id: u32"
            )
            bad_hsm = _GOOD_HSM_TRANSPORT_RS.replace(
                "const fn new(slot_id: u32", "pub fn new(slot_id: u32"
            )
            _write_fixture(root, "examples/level-11-security/src/vault.rs", bad_vault)
            _write_fixture(root, "exercises/ex-11-hardening/src/hsm_transport.rs", bad_hsm)

            errors: list[str] = []
            verify_level11_vault_guard(root, errors)
            self.assertTrue(
                any("VaultKeyRef::new" in e and "module-private" in e for e in errors), errors
            )
            self.assertTrue(
                any("HsmKeyHandle::new" in e and "module-private" in e for e in errors), errors
            )

    def test_rejects_public_fields_on_handles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_vault = _GOOD_VAULT_RS.replace("    slot_id: u32,\n", "    pub slot_id: u32,\n", 1)
            bad_hsm = _GOOD_HSM_TRANSPORT_RS.replace(
                "    label: &'static str,\n", "    pub label: &'static str,\n", 1
            )
            _write_fixture(root, "examples/level-11-security/src/vault.rs", bad_vault)
            _write_fixture(root, "exercises/ex-11-hardening/src/hsm_transport.rs", bad_hsm)

            errors: list[str] = []
            verify_level11_vault_guard(root, errors)
            self.assertTrue(
                any("VaultKeyRef" in e and "public fields" in e for e in errors), errors
            )
            self.assertTrue(
                any("HsmKeyHandle" in e and "public fields" in e for e in errors), errors
            )

    def test_rejects_missing_zeroize_on_drop_on_rate_limited_and_hsm_quota_vaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_vault = _GOOD_VAULT_RS.replace("#[derive(Debug, ZeroizeOnDrop)]", "#[derive(Debug)]")
            bad_hsm = _GOOD_HSM_TRANSPORT_RS.replace("#[derive(ZeroizeOnDrop)]\n", "")
            _write_fixture(root, "examples/level-11-security/src/vault.rs", bad_vault)
            _write_fixture(root, "exercises/ex-11-hardening/src/hsm_transport.rs", bad_hsm)

            errors: list[str] = []
            verify_level11_vault_guard(root, errors)
            self.assertTrue(
                any("RateLimitedVault" in e and "ZeroizeOnDrop" in e for e in errors), errors
            )
            self.assertTrue(
                any("HsmQuotaVault" in e and "ZeroizeOnDrop" in e for e in errors), errors
            )

    def test_rejects_raw_secret_array_and_manual_drop_on_hsm_quota_vault(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_hsm = (
                _GOOD_HSM_TRANSPORT_RS.replace("secret: SecretKeyBytes<32>,", "secret: [u8; 32],")
                + "\nimpl Drop for HsmQuotaVault {\n"
                "    fn drop(&mut self) { let _ = __ast_fragment_only; }\n"
                "}\n"
            )
            _write_fixture(root, "examples/level-11-security/src/vault.rs", _GOOD_VAULT_RS)
            _write_fixture(root, "exercises/ex-11-hardening/src/hsm_transport.rs", bad_hsm)

            errors: list[str] = []
            verify_level11_vault_guard(root, errors)
            self.assertTrue(any("secret: [u8; 32]" in e for e in errors), errors)
            self.assertTrue(any("SecretKeyBytes<32>" in e for e in errors), errors)
            self.assertTrue(any("manual `impl Drop`" in e for e in errors), errors)

    def test_rejects_missing_provision_on_vaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_vault = _GOOD_VAULT_RS.replace("pub fn provision", "fn helper")
            bad_hsm = _GOOD_HSM_TRANSPORT_RS.replace("pub fn provision", "fn helper")
            _write_fixture(root, "examples/level-11-security/src/vault.rs", bad_vault)
            _write_fixture(root, "exercises/ex-11-hardening/src/hsm_transport.rs", bad_hsm)

            errors: list[str] = []
            verify_level11_vault_guard(root, errors)
            self.assertTrue(
                any("HmacVault" in e and "pub fn provision" in e for e in errors), errors
            )
            self.assertTrue(
                any("HsmQuotaVault" in e and "pub fn provision" in e for e in errors), errors
            )

    def test_ignores_comments_and_cfg_test_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vault_with_tests = (
                "// Previously used pub const fn new on VaultKeyRef\n"
                + _GOOD_VAULT_RS
                + "\n#[cfg(test)]\nmod tests {\n"
                "    struct Fake { secret: [u8; 32] }\n"
                "    impl VaultKeyRef { pub const fn new(_: u32, _: &'static str) -> Self { loop {} } }\n"
                "}\n"
            )
            hsm_with_tests = (
                "// Previously stored secret: [u8; 32] with impl Drop for HsmQuotaVault\n"
                + _GOOD_HSM_TRANSPORT_RS
                + "\n#[cfg(test)]\nmod tests {\n"
                "    impl Drop for HsmQuotaVault { fn drop(&mut self) {} }\n"
                "}\n"
            )
            _write_fixture(root, "examples/level-11-security/src/vault.rs", vault_with_tests)
            _write_fixture(root, "exercises/ex-11-hardening/src/hsm_transport.rs", hsm_with_tests)

            errors: list[str] = []
            verify_level11_vault_guard(root, errors)
            self.assertEqual(errors, [])

class PrimitiveFacadeGuardTests(unittest.TestCase):

    def test_rejects_mirrored_allowed_mime_enums_outside_media_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            uploads = root / "examples" / "level-05-web-db" / "src" / "uploads.rs"
            uploads.parent.mkdir(parents=True)
            uploads.write_text("pub enum AllowedMime { Png, Jpeg }\n", encoding="utf-8")

            media = root / "capstones" / "mini-cms" / "src" / "media.rs"
            media.parent.mkdir(parents=True)
            media.write_text("pub enum AllowedImageMime { Png, Webp }\n", encoding="utf-8")

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("enum AllowedMime" in e for e in errors))
            self.assertTrue(any("enum AllowedImageMime" in e for e in errors))

    def test_rejects_bespoke_bounded_ttl_store_session_maps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            auth = root / "capstones" / "mini-cms-reference" / "src" / "auth.rs"
            auth.parent.mkdir(parents=True)
            auth.write_text(
                "pub struct SessionManager {\n"
                "    sessions: RwLock<BoundedTtlStore<BlindedKey<D>, StoredSession>>,\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertTrue(len(errors) >= 1)
            self.assertTrue(any("BoundedTtlStore" in e for e in errors))

    def test_rejects_cms_error_internal_erasure_and_missing_typed_from_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sec = root / "capstones" / "mini-cms-reference" / "src" / "security.rs"
            sec.parent.mkdir(parents=True)
            sec.write_text(
                'fn f() -> Result<(), CmsError> {\n'
                '    Err(CmsError::Internal(Cow::Owned(format!("idempotency failed: {err}"))))\n'
                '}\n',
                encoding="utf-8",
            )
            err_rs = root / "capstones" / "mini-cms-reference" / "src" / "error.rs"
            err_rs.write_text(
                "pub enum CmsError { Internal(Cow<'static, str>) }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertTrue(any("must not erase" in e for e in errors))
            self.assertTrue(any("#[from] MediaValidationError" in e for e in errors))
            self.assertTrue(any("#[from] IdempotencyError" in e for e in errors))
            self.assertTrue(any("#[from] SessionRegistryError" in e for e in errors))

    def test_allows_canonical_primitives_and_non_primitive_internal_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # media-primitives and session-primitives are exempt from the consumer bans.
            media_prim = root / "examples" / "media-primitives" / "src" / "lib.rs"
            media_prim.parent.mkdir(parents=True)
            media_prim.write_text("pub enum AllowedMime { Png }\n", encoding="utf-8")

            session_prim = root / "examples" / "session-primitives" / "src" / "registry.rs"
            session_prim.parent.mkdir(parents=True)
            session_prim.write_text(
                "pub struct Registry { sessions: BoundedTtlStore<K, StoredSession> }\n",
                encoding="utf-8",
            )

            admin = root / "capstones" / "mini-cms-reference" / "src" / "routes" / "admin.rs"
            admin.parent.mkdir(parents=True)
            admin.write_text(
                'let _ = CmsError::Internal(Cow::Owned(format!("serialization failed: {err}")));\n',
                encoding="utf-8",
            )

            err_rs = root / "capstones" / "mini-cms-reference" / "src" / "error.rs"
            err_rs.write_text(
                "pub enum CmsError {\n"
                "    Media(#[from] MediaValidationError),\n"
                "    Idempotency(#[from] IdempotencyError),\n"
                "    Session(#[from] SessionRegistryError),\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_hs256_facades_and_missing_eddsa_or_paseto_public_reexports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            tokens_rs = root / "examples" / "level-09-crypto-pqc" / "src" / "tokens.rs"
            tokens_rs.parent.mkdir(parents=True)
            tokens_rs.write_text(
                "pub use token_primitives::{sign_jwt_hs256, verify_jwt_hs256};\n"
                "pub enum TokenError { Jwt(JwtError) }\n"
                "pub fn sign_jws_hs256() {}\n"
                "pub fn verify_jws_hs256_with_typ() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertTrue(any("sign_jws_hs256" in e for e in errors), errors)
            self.assertTrue(any("verify_jws_hs256_with_typ" in e for e in errors), errors)
            self.assertTrue(any("TokenError" in e for e in errors), errors)
            self.assertTrue(any("sign_jwt_eddsa" in e for e in errors), errors)
            self.assertTrue(any("sign_paseto_v4_public" in e for e in errors), errors)

    def test_allows_canonical_level09_tokens_reexports_without_facades(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            tokens_rs = root / "examples" / "level-09-crypto-pqc" / "src" / "tokens.rs"
            tokens_rs.parent.mkdir(parents=True)
            tokens_rs.write_text(
                "pub use token_primitives::{\n"
                "    HttpsUrl, JwtAudienceRef, JwtClaimsRef, JwtHeaderRef, ValidatedAuthority,\n"
                "    ValidatedJwtHeader, sign_jwt_eddsa, sign_jwt_eddsa_with_header,\n"
                "    sign_jwt_eddsa_with_kid, sign_paseto_v4_public, sign_paseto_v4_public_into,\n"
                "    verify_eddsa_signature_and_claims, verify_eddsa_signature_and_claims_with_hook,\n"
                "    verify_jwt_eddsa, verify_jwt_hs256_with_claims_hook,\n"
                "    verify_paseto_v4_public, verify_paseto_v4_public_into,\n"
                "};\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_multiline_format_erasure_ignores_block_comments_and_fails_closed_on_missing_error_rs(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "capstones" / "mini-cms" / "src").mkdir(parents=True)
            (root / "capstones" / "mini-cms" / "Cargo.toml").write_text(
                '[package]\nname = "mini-cms"\n', encoding="utf-8"
            )
            (root / "capstones" / "mini-cms" / "src" / "routes.rs").write_text(
                "/* pub enum AllowedMime { Png } */\n"
                "fn handler(err: &str) -> Result<(), CmsError> {\n"
                "    Err(CmsError::Internal(\n"
                "        Cow::Owned(\n"
                "            format!(\n"
                '                "session registry failed: {}",\n'
                "                err,\n"
                "            )\n"
                "        )\n"
                "    ))\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertFalse(any("AllowedMime" in e for e in errors), errors)
            self.assertTrue(any("routes.rs:3" in e and "must not erase" in e for e in errors), errors)
            self.assertTrue(
                any("capstones/mini-cms/src/error.rs" in e and "missing" in e for e in errors),
                errors,
            )

    def test_accepts_core_error_with_reexport_shims_and_fails_closed_when_core_missing_or_erased(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            core_err = root / "capstones" / "mini-cms-core" / "src" / "error.rs"
            core_err.parent.mkdir(parents=True)
            (root / "capstones" / "mini-cms-core" / "Cargo.toml").write_text(
                '[package]\nname = "mini-cms-core"\n', encoding="utf-8"
            )
            core_err.write_text(
                "pub enum CmsError {\n"
                "    Media(#[from] MediaValidationError),\n"
                "    Idempotency(#[from] IdempotencyError),\n"
                "    Session(#[from] SessionRegistryError),\n"
                "}\n",
                encoding="utf-8",
            )
            for crate in ("mini-cms", "mini-cms-reference"):
                shim = root / "capstones" / crate / "src" / "error.rs"
                shim.parent.mkdir(parents=True)
                shim.write_text(
                    "pub use mini_cms_core::error::CmsError;\n",
                    encoding="utf-8",
                )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertEqual(errors, [])

            # Erasing typed #[from] variants in mini-cms-core/src/error.rs must fail closed.
            core_err.write_text("pub enum CmsError { Internal }\n", encoding="utf-8")
            errors = []
            verify_primitive_facade_guard(root, errors)
            self.assertTrue(
                any("capstones/mini-cms-core/src/error.rs" in e and "MediaValidationError" in e for e in errors),
                errors,
            )

            # Deleting mini-cms-core/src/error.rs while shims re-export it must fail closed.
            core_err.unlink()
            errors = []
            verify_primitive_facade_guard(root, errors)
            self.assertTrue(
                any("capstones/mini-cms-core/src/error.rs" in e and "missing" in e for e in errors),
                errors,
            )

class GuardStackHygieneTests(unittest.TestCase):
    def test_rejects_wave_test_files_in_top_level_and_nested_test_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            top = root / "exercises" / "ex-ast-core" / "tests" / "wave42_new.rs"
            nested = root / "exercises" / "ex-guard-kit" / "tests" / "guard_kit" / "wave99_sub.rs"
            good = root / "exercises" / "ex-guard-audit" / "tests" / "topic_regressions.rs"
            for p in (top, nested, good):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("#[test]\nfn ok() {}\n", encoding="utf-8")

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("wave42_new.rs" in e for e in errors), errors)
            self.assertTrue(any("wave99_sub.rs" in e for e in errors), errors)

    def test_rejects_manual_enter_and_leave_scope_outside_scope_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            allowed = root / "exercises" / "ex-ast-core" / "src" / "ast" / "scope.rs"
            bad_src = root / "exercises" / "ex-guard-audit" / "src" / "bad_analyzer.rs"
            bad_test = root / "exercises" / "ex-guard-kit" / "tests" / "bad_scope_usage.rs"
            for p in (allowed, bad_src, bad_test):
                p.parent.mkdir(parents=True, exist_ok=True)

            allowed.write_text(
                "fn enter_scope(&mut self) -> usize { 0 }\n"
                "fn leave_scope(&mut self, _cp: usize) {}\n",
                encoding="utf-8",
            )
            bad_src.write_text(
                "fn f() {\n"
                "    let cp = stack.enter_scope();\n"
                "    stack.leave_scope(cp);\n"
                "}\n",
                encoding="utf-8",
            )
            bad_test.write_text(
                "#[test]\nfn t() { let _ = s.enter_scope(); }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(any("bad_analyzer.rs:2:" in e and "enter_scope" in e for e in errors), errors)
            self.assertTrue(any("bad_analyzer.rs:3:" in e and "leave_scope" in e for e in errors), errors)
            self.assertTrue(any("bad_scope_usage.rs:2:" in e and "enter_scope" in e for e in errors), errors)
            self.assertFalse(any("src/ast/scope.rs" in e and e.startswith("exercises/ex-ast-core/src/ast/scope.rs") for e in errors), errors)

    def test_rejects_nonexistent_repo_relative_paths_in_guard_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            existing = root / "examples" / "demo" / "src" / "lib.rs"
            existing.parent.mkdir(parents=True, exist_ok=True)
            existing.write_text("pub fn ok() {}\n", encoding="utf-8")

            test_file = root / "exercises" / "ex-guard-audit" / "tests" / "path_check.rs"
            test_file.parent.mkdir(parents=True, exist_ok=True)
            test_file.write_text(
                'const OK_PATH: &str = "examples/demo/src/lib.rs";\n'
                'const MISSING_RS: &str = "examples/demo/src/missing.rs";\n'
                'const MISSING_MD: &str = "level-06-web-security/99-ghost.md";\n'
                'const MISSING_TOML: &str = "capstones/ghost/Cargo.toml";\n',
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(
                any("path_check.rs:2:" in e and "examples/demo/src/missing.rs" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("path_check.rs:3:" in e and "level-06-web-security/99-ghost.md" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("path_check.rs:4:" in e and "capstones/ghost/Cargo.toml" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
