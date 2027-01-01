#!/usr/bin/env python3
"""Fast-tier unit tests for Level 5 & Level 6 starter shared-primitive parity gate."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    _verify_l5_l6_shared_primitives_parity,
)


def _write(root: pathlib.Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class TestStarterSharedPrimitivesParity(unittest.TestCase):
    """Verify `_verify_l5_l6_shared_primitives_parity` enforces shared primitives and fallible ctors."""

    def _seed_compliant_tree(self, root: pathlib.Path) -> None:
        _write(
            root,
            "exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs",
            (
                "use ttl_store::keyed::{BlindedKey, KeyBlinder};\n"
                "use ttl_store::BoundedTtlStore;\n"
                "use zeroize::ZeroizeOnDrop;\n"
                "pub enum ReservationError { RngUnavailable }\n"
                "struct GuardState { seen_keys: BoundedTtlStore<BlindedKey<D>, u64> }\n"
                "pub struct IdempotentReservationGuard { blinder: KeyBlinder<D>, state: GuardState }\n"
                "impl Drop for IdempotentReservationGuard { fn drop(&mut self) {} }\n"
                "impl ZeroizeOnDrop for IdempotentReservationGuard {}\n"
                "impl IdempotentReservationGuard {\n"
                "    pub fn try_new(_b: u64) -> Result<Self, ReservationError> { todo!() }\n"
                "    pub fn try_with_max_keys(_b: u64, _m: usize) -> Result<Self, ReservationError> { todo!() }\n"
                "}\n"
            ),
        )
        _write(
            root,
            "exercises/ex-05-web-db/src/api_keys.rs",
            (
                "use ttl_store::keyed::KeyedTtlStore;\n"
                "pub enum ApiKeyError { RngUnavailable }\n"
                "pub struct ApiKeyStore { records: KeyedTtlStore<ApiKeyDomain, ApiKeyRecord> }\n"
                "impl ApiKeyStore {\n"
                "    pub fn try_new(_p: ApiKeyPepper) -> Result<Self, ApiKeyError> { todo!() }\n"
                "    pub fn try_with_capacity(_p: ApiKeyPepper, _m: usize) -> Result<Self, ApiKeyError> { todo!() }\n"
                "}\n"
            ),
        )
        _write(
            root,
            "exercises/ex-05-web-db/src/auth_tokens_jwks.rs",
            (
                "use ttl_store::MonotonicWatermark;\n"
                "pub struct JwksCache { last_refresh_watermark: MonotonicWatermark, max_keys: usize }\n"
            ),
        )

    def test_compliant_starters_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_compliant_tree(root)
            errors: list[str] = []
            _verify_l5_l6_shared_primitives_parity(root, errors, None)
            self.assertEqual(errors, [])

    def test_rejects_raw_maps_plain_cooldown_and_unreachable_rng_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs",
                (
                    "pub enum ReservationError { RngUnavailable }\n"
                    "struct GuardState { seen_keys: HashMap<String, u64>, key_order: VecDeque<String> }\n"
                    "pub struct IdempotentReservationGuard { state: GuardState }\n"
                    "impl IdempotentReservationGuard {\n"
                    "    pub fn new(_b: u64) -> Self { todo!() }\n"
                    "    pub fn with_max_keys(_b: u64, _m: usize) -> Self { todo!() }\n"
                    "}\n"
                ),
            )
            _write(
                root,
                "exercises/ex-05-web-db/src/api_keys.rs",
                (
                    "pub enum ApiKeyError { CapacityExceeded }\n"
                    "pub struct ApiKeyStore { records: HashMap<Arc<str>, ApiKeyRecord> }\n"
                    "impl ApiKeyStore {\n"
                    "    pub fn new(_p: [u8; 32]) -> Self { todo!() }\n"
                    "    pub fn with_capacity(_p: [u8; 32], _m: usize) -> Self { todo!() }\n"
                    "}\n"
                ),
            )
            _write(
                root,
                "exercises/ex-05-web-db/src/auth_tokens_jwks.rs",
                (
                    "pub struct JwksCache { last_refresh_unix: Option<u64>, max_keys: usize }\n"
                ),
            )
            errors: list[str] = []
            _verify_l5_l6_shared_primitives_parity(root, errors, None)
            joined = "\n".join(errors)
            self.assertEqual(len(errors), 5, f"expected 5 parity errors, got: {errors}")
            self.assertIn("IdempotentReservationGuard", joined)
            self.assertIn("try_with_max_keys", joined)
            self.assertIn("KeyedTtlStore", joined)
            self.assertIn("try_with_capacity", joined)
            self.assertIn("MonotonicWatermark", joined)

    def test_scoped_crates_filters_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-05-web-db/src/auth_tokens_jwks.rs",
                "pub struct JwksCache { last_refresh_unix: Option<u64>, max_keys: usize }\n",
            )
            errors_ex06: list[str] = []
            _verify_l5_l6_shared_primitives_parity(root, errors_ex06, {"ex-06-web-security"})
            self.assertEqual(errors_ex06, [])

            errors_ex05: list[str] = []
            _verify_l5_l6_shared_primitives_parity(root, errors_ex05, {"ex-05-web-db"})
            self.assertEqual(len(errors_ex05), 1)
            self.assertIn("MonotonicWatermark", errors_ex05[0])

    def test_live_repository_passes_shared_primitives_parity(self) -> None:
        errors: list[str] = []
        _verify_l5_l6_shared_primitives_parity(REPO_ROOT, errors, None)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
