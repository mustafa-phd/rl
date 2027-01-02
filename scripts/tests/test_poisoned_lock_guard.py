"""Unit tests for the `poisoned_lock_guard` anti-regression verifier check."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.security_checks import verify_poisoned_lock_guard


class PoisonedLockGuardTests(unittest.TestCase):
    def test_repo_passes_poisoned_lock_guard(self) -> None:
        errors: list[str] = []
        verify_poisoned_lock_guard(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_rejects_production_poison_error_into_inner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_file = root / "examples" / "demo" / "src" / "lib.rs"
            bad_file.parent.mkdir(parents=True)
            bad_file.write_text(
                "use std::sync::{Mutex, PoisonError};\n"
                "pub fn bad(m: &Mutex<usize>) -> usize {\n"
                "    *m.lock().unwrap_or_else(PoisonError::into_inner)\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_poisoned_lock_guard(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("poisoned-lock-guard lint", errors[0])

    def test_allows_fail_closed_and_cfg_test_poison_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_file = root / "capstones" / "demo" / "src" / "lib.rs"
            good_file.parent.mkdir(parents=True)
            good_file.write_text(
                "use std::sync::{Mutex, PoisonError};\n"
                "pub enum DemoErr { StatePoisoned }\n"
                "pub fn good(m: &Mutex<usize>) -> Result<usize, DemoErr> {\n"
                "    let g = m.lock().map_err(|_| DemoErr::StatePoisoned)?;\n"
                "    Ok(*g)\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn ok_in_test() {\n"
                "        let m = Mutex::new(1usize);\n"
                "        let _g = m.lock().unwrap_or_else(PoisonError::into_inner);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_poisoned_lock_guard(root, errors)
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
