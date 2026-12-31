"""Isolated fast-tier unit tests for `verify_fail_closed_clock_and_instant_guard`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks import verify_fail_closed_clock_and_instant_guard


class Wave50FailClosedClockGuardTests(unittest.TestCase):
    def test_flags_duration_since_unix_epoch_unwrap_or_default_in_examples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            clock_rs = root / "examples" / "demo-crate" / "src" / "clock.rs"
            clock_rs.parent.mkdir(parents=True)
            clock_rs.write_text(
                "use std::time::{SystemTime, UNIX_EPOCH};\n"
                "pub fn bad_now_ms() -> u64 {\n"
                "    SystemTime::now()\n"
                "        .duration_since(UNIX_EPOCH)\n"
                "        .unwrap_or_default()\n"
                "        .as_millis() as u64\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, errors)
            self.assertTrue(
                any(
                    "demo-crate/src/clock.rs" in e
                    and "fail-closed-clock-guard" in e
                    and "UNIX_EPOCH" in e
                    for e in errors
                ),
                f"expected UNIX_EPOCH fail-open lint error, got: {errors}",
            )

    def test_flags_unchecked_instant_add_in_durable_queue_and_wal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wal_rs = root / "examples" / "level-04-tokio" / "src" / "durable_queue" / "wal.rs"
            wal_rs.parent.mkdir(parents=True)
            wal_rs.write_text(
                "use std::time::Duration;\n"
                "use tokio::time::Instant;\n"
                "pub fn epoch_ms_to_instant(target_ms: u64, now_instant: Instant, now_ms: u64) -> Instant {\n"
                "    if target_ms > now_ms {\n"
                "        now_instant + Duration::from_millis(target_ms - now_ms)\n"
                "    } else {\n"
                "        now_instant\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            state_rs = root / "examples" / "level-04-tokio" / "src" / "durable_queue" / "state.rs"
            state_rs.write_text(
                "use std::time::Duration;\n"
                "use tokio::time::Instant;\n"
                "pub fn lease_end(now: Instant, lease_duration: Duration) -> Instant {\n"
                "    now + lease_duration\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, errors)
            self.assertTrue(
                any("wal.rs" in e and "Instant + Duration" in e for e in errors),
                f"expected unchecked Instant + Duration error for wal.rs, got: {errors}",
            )
            self.assertTrue(
                any("wal.rs" in e and "epoch_ms_to_instant" in e for e in errors),
                f"expected legacy epoch_ms_to_instant error for wal.rs, got: {errors}",
            )
            self.assertTrue(
                any("state.rs" in e and "Instant + Duration" in e for e in errors),
                f"expected unchecked Instant + Duration error for state.rs, got: {errors}",
            )

    def test_ignores_cfg_test_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wal_rs = root / "examples" / "level-04-tokio" / "src" / "durable_queue" / "wal.rs"
            wal_rs.parent.mkdir(parents=True)
            wal_rs.write_text(
                "use std::time::{Duration, SystemTime, UNIX_EPOCH};\n"
                "use tokio::time::Instant;\n"
                "// Never do: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()\n"
                "// Never do: now_instant + Duration::from_millis(10)\n"
                "pub fn try_now_epoch_ms() -> Result<u64, ()> {\n"
                "    let millis = SystemTime::now()\n"
                "        .duration_since(UNIX_EPOCH)\n"
                "        .map_err(|_| ())?\n"
                "        .as_millis();\n"
                "    u64::try_from(millis).map_err(|_| ())\n"
                "}\n"
                "pub fn try_epoch_ms_to_instant(target_ms: u64, now_instant: Instant, now_ms: u64) -> Result<Instant, ()> {\n"
                "    if target_ms <= now_ms { return Ok(now_instant); }\n"
                "    now_instant.checked_add(Duration::from_millis(target_ms - now_ms)).ok_or(())\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn test_only_helpers() {\n"
                "        let _ = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();\n"
                "        let _ = Instant::now() + Duration::from_millis(5);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, errors)
            self.assertEqual(errors, [])

    def test_flags_try_epoch_ms_to_instant_missing_checked_add(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wal_rs = root / "examples" / "level-04-tokio" / "src" / "durable_queue" / "wal.rs"
            wal_rs.parent.mkdir(parents=True)
            wal_rs.write_text(
                "use std::time::{SystemTime, UNIX_EPOCH};\n"
                "use tokio::time::Instant;\n"
                "pub fn try_now_epoch_ms() -> Result<u64, ()> {\n"
                "    let millis = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| ())?.as_millis();\n"
                "    u64::try_from(millis).map_err(|_| ())\n"
                "}\n"
                "pub fn try_epoch_ms_to_instant(_target_ms: u64, now_instant: Instant, _now_ms: u64) -> Result<Instant, ()> {\n"
                "    Ok(now_instant)\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, errors)
            self.assertTrue(
                any("try_epoch_ms_to_instant" in e and "checked_add" in e for e in errors),
                f"expected missing checked_add error, got: {errors}",
            )


if __name__ == "__main__":
    unittest.main()
