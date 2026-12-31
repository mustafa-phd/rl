"""Unit tests for AST-backed shared-crate public-API-export parity verification."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from verifier.markdown_checks.public_api_export_parity import (  # noqa: E402
    collect_crate_public_export_types,
    verify_shared_crate_public_api_export_parity,
)

_LEVEL06_INVENTORY = (
    "level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md"
)


def _seed_synthetic_workspace(root: pathlib.Path) -> None:
    """Create isolated synthetic `idempotency-primitives`, `ttl-store`, `README.md`, and Level 6 inventory."""
    idem_src = root / "examples" / "idempotency-primitives" / "src"
    idem_src.mkdir(parents=True)
    (idem_src / "lib.rs").write_text(
        "mod config;\n"
        "mod fingerprinted;\n"
        "mod lease;\n"
        "pub use self::config::{DEFAULT_TTL_SECS, IdempotencyConfig, IdempotencyError};\n"
        "pub use self::fingerprinted::FingerprintedIdempotencyStore;\n"
        "pub use self::lease::{IdempotencyDecision, IdempotencyLease, LeaseSettlementError};\n"
        "pub struct IdempotencyStore;\n",
        encoding="utf-8",
    )

    ttl_src = root / "examples" / "ttl-store" / "src"
    ttl_src.mkdir(parents=True)
    (ttl_src / "lib.rs").write_text(
        "mod clock;\n"
        "mod entry;\n"
        "pub mod keyed;\n"
        "pub mod rate_limit;\n"
        "mod replay;\n"
        "mod store;\n"
        "pub use crate::clock::{Clock, FixedClock, PendingWatermarkGuard, SystemClock, current_unix_secs};\n"
        "pub use crate::entry::{FutureDeadline, TtlEntry};\n"
        "pub use crate::replay::{MonotonicReplayStore, ReplayError};\n"
        "pub use crate::store::{BoundedTtlStore, OverflowPolicy};\n",
        encoding="utf-8",
    )
    (ttl_src / "keyed.rs").write_text(
        "pub use self::blinder::{DomainTag, KeyBlinder, KeyDomainSeal};\n"
        "pub use self::staged::StagedTtlOp;\n"
        "pub use self::store::{KeyedTtlStore, MonotonicKeyedTtlStore};\n"
        "pub use zeroize::ZeroizeOnDrop;\n",
        encoding="utf-8",
    )
    (ttl_src / "rate_limit.rs").write_text(
        "pub struct FixedWindowLimiter;\n"
        "pub struct LockoutPolicy;\n"
        "pub struct LockoutWindowState;\n"
        "pub struct SplitLockoutStore;\n"
        "pub enum RateLimitError { LimitExceeded }\n",
        encoding="utf-8",
    )

    (root / "README.md").write_text(
        "| الحزمة المشتركة | النطاق |\n"
        "| --- | --- |\n"
        "| [`idempotency-primitives`](examples/idempotency-primitives/) | "
        "`IdempotencyStore`، `FingerprintedIdempotencyStore`، `IdempotencyConfig`، "
        "`IdempotencyLease`، `IdempotencyDecision`، `LeaseSettlementError`، `IdempotencyError` |\n"
        "| [`ttl-store`](examples/ttl-store/) | "
        "`BoundedTtlStore`، `KeyedTtlStore`، `MonotonicKeyedTtlStore`، `MonotonicReplayStore`، "
        "`PendingWatermarkGuard`، `FixedWindowLimiter`، `SplitLockoutStore`، `KeyBlinder`، `OverflowPolicy` |\n",
        encoding="utf-8",
    )

    inv_path = root / _LEVEL06_INVENTORY
    inv_path.parent.mkdir(parents=True)
    inv_path.write_text(
        "- `Clock` `SystemClock` `FixedClock` `PendingWatermarkGuard` `TtlEntry` `FutureDeadline`\n"
        "- `BoundedTtlStore` `MonotonicReplayStore` `KeyBlinder` `DomainTag` "
        "`KeyedTtlStore` `MonotonicKeyedTtlStore` `StagedTtlOp`\n"
        "- `FixedWindowLimiter` `LockoutPolicy` `LockoutWindowState` `SplitLockoutStore`\n"
        "- `IdempotencyStore` `FingerprintedIdempotencyStore` `IdempotencyConfig` "
        "`IdempotencyError` `IdempotencyLease` `IdempotencyDecision` `LeaseSettlementError`\n",
        encoding="utf-8",
    )


class PublicApiExportParityTests(unittest.TestCase):
    def test_passing_parity_on_complete_synthetic_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_synthetic_workspace(root)
            errs: list[str] = []
            verify_shared_crate_public_api_export_parity(root, errs)
            self.assertEqual(errs, [])

    def test_removed_export_from_readme_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_synthetic_workspace(root)
            readme = root / "README.md"
            readme.write_text(
                readme.read_text(encoding="utf-8")
                .replace("`LeaseSettlementError`، ", "")
                .replace("`PendingWatermarkGuard`، ", ""),
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_shared_crate_public_api_export_parity(root, errs)
            self.assertEqual(len(errs), 2, errs)
            self.assertTrue(any("`LeaseSettlementError`" in e and "README.md" in e for e in errs), errs)
            self.assertTrue(any("`PendingWatermarkGuard`" in e and "README.md" in e for e in errs), errs)

    def test_removed_export_from_level06_inventory_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_synthetic_workspace(root)
            inv = root / _LEVEL06_INVENTORY
            inv.write_text(
                inv.read_text(encoding="utf-8")
                .replace("`FingerprintedIdempotencyStore` ", "")
                .replace("`MonotonicKeyedTtlStore` ", ""),
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_shared_crate_public_api_export_parity(root, errs)
            self.assertEqual(len(errs), 2, errs)
            self.assertTrue(
                any("`FingerprintedIdempotencyStore`" in e and _LEVEL06_INVENTORY in e for e in errs),
                errs,
            )
            self.assertTrue(
                any("`MonotonicKeyedTtlStore`" in e and _LEVEL06_INVENTORY in e for e in errs),
                errs,
            )

    def test_new_undocumented_rust_export_triggers_ast_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_synthetic_workspace(root)
            lib_rs = root / "examples" / "idempotency-primitives" / "src" / "lib.rs"
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8") + "pub struct FreshHardenedGuard;\n",
                encoding="utf-8",
            )
            rl_rs = root / "examples" / "ttl-store" / "src" / "rate_limit.rs"
            rl_rs.write_text(
                rl_rs.read_text(encoding="utf-8") + "pub struct TokenBucketLimiter;\n",
                encoding="utf-8",
            )
            self.assertIn(
                "FreshHardenedGuard",
                collect_crate_public_export_types(root / "examples" / "idempotency-primitives"),
            )
            self.assertIn(
                "TokenBucketLimiter",
                collect_crate_public_export_types(root / "examples" / "ttl-store"),
            )
            errs: list[str] = []
            verify_shared_crate_public_api_export_parity(root, errs)
            self.assertEqual(len(errs), 4, errs)
            self.assertTrue(any("`FreshHardenedGuard`" in e and "README.md" in e for e in errs), errs)
            self.assertTrue(
                any("`FreshHardenedGuard`" in e and _LEVEL06_INVENTORY in e for e in errs), errs
            )
            self.assertTrue(any("`TokenBucketLimiter`" in e and "README.md" in e for e in errs), errs)
            self.assertTrue(
                any("`TokenBucketLimiter`" in e and _LEVEL06_INVENTORY in e for e in errs), errs
            )


if __name__ == "__main__":
    unittest.main()
