"""Unit tests for `verify_capstone_duplication_guard`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.capstone_duplication_guard import (
    MAX_NON_STAGE_SHIM_SHARED_LINES,
    MAX_TOTAL_SHARED_INFRA_LINES,
    verify_capstone_duplication_guard,
)


class CapstoneDuplicationGuardTests(unittest.TestCase):
    def test_current_repo_passes_capstone_duplication_guard(self) -> None:
        repo_root = _SCRIPTS_DIR.parent
        errors: list[str] = []
        verify_capstone_duplication_guard(repo_root, errors)
        self.assertEqual(errors, [])

    def test_rejects_duplicated_non_stage_error_rs_and_missing_core_dependency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for crate in ("mini-cms", "mini-cms-reference"):
                src = root / "capstones" / crate / "src"
                src.mkdir(parents=True)
                (root / "capstones" / crate / "Cargo.toml").write_text(
                    f'[package]\nname = "{crate}"\n', encoding="utf-8"
                )
                duplicated_body = "\n".join(
                    f"pub const LINE_{i}: usize = {i};"
                    for i in range(MAX_NON_STAGE_SHIM_SHARED_LINES + 5)
                )
                (src / "error.rs").write_text(duplicated_body + "\n", encoding="utf-8")

            errors: list[str] = []
            verify_capstone_duplication_guard(root, errors)
            self.assertTrue(
                any("capstones/mini-cms/src/error.rs" in e and "verbatim lines" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("capstones/mini-cms/Cargo.toml" in e and "mini-cms-core" in e for e in errors),
                errors,
            )

    def test_rejects_total_infrastructure_duplication_above_ceiling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "capstones" / "mini-cms-core").mkdir(parents=True)
            (root / "capstones" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (root / "capstones" / "mini-cms-core" / "Cargo.toml").write_text(
                '[package]\nname = "mini-cms-core"\n', encoding="utf-8"
            )
            heavy_lib = "\n".join(
                f"pub fn shared_helper_{i}() -> usize {{ {i} }}"
                for i in range(MAX_TOTAL_SHARED_INFRA_LINES + 10)
            )
            for crate in ("mini-cms", "mini-cms-reference"):
                src = root / "capstones" / crate / "src"
                src.mkdir(parents=True)
                (root / "capstones" / crate / "Cargo.toml").write_text(
                    f'[package]\nname = "{crate}"\n[dependencies]\nmini-cms-core.workspace = true\n',
                    encoding="utf-8",
                )
                (src / "error.rs").write_text(
                    "pub use mini_cms_core::error::CmsError;\n", encoding="utf-8"
                )
                (src / "lib.rs").write_text(heavy_lib + "\n", encoding="utf-8")

            errors: list[str] = []
            verify_capstone_duplication_guard(root, errors)
            self.assertTrue(
                any("shared infrastructure files duplicate" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
