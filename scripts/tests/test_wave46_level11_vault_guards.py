"""Fast-tier fixture unit tests for Wave 46 Level 11 vault handle & zeroization guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.level11_vault_guard import verify_level11_vault_guard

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


if __name__ == "__main__":
    unittest.main()
