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
from verifier.security_checks.json_redaction_validity import (  # noqa: E402
    ALLOWED_UNSAFE_SUBMODULES,
    verify_unsafe_code_governance,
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


if __name__ == "__main__":
    unittest.main()
