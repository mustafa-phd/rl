"""Unit tests for `# Safety` doc enforcement and `missing_safety_doc` manifest hygiene."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks.toml_block_split import verify_capstone_manifest_hygiene  # noqa: E402
from verifier.cargo_checks.workspace_cargo_commands import verify_workspace_manifest_hygiene  # noqa: E402
from verifier.security_checks.json_redaction_validity import verify_unsafe_code_governance  # noqa: E402


class SafetyDocGovernanceTests(unittest.TestCase):
    def test_rejects_undocumented_pub_unsafe_items_and_accepts_documented(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "level-07-unsafe-miri" / "src"
            src_dir.mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-07-unsafe-miri"]\n',
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text("pub mod c_bridge;\n", encoding="utf-8")
            (src_dir / "c_bridge.rs").write_text(
                "// SAFETY: matches C header.\n"
                'unsafe extern "C" {\n'
                "    pub safe fn c_header_size() -> usize;\n"
                "    pub unsafe fn c_checksum(ptr: *const u8) -> i32;\n"
                "}\n"
                "pub unsafe trait RawLayout {}\n"
                "pub unsafe fn raw_read(p: *const u8) -> u8 {\n"
                "    // SAFETY: caller guarantees pointer validity.\n"
                "    unsafe { *p }\n"
                "}\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_unsafe_code_governance(root, bad_errors)
            self.assertTrue(
                any("c_checksum" in e and "[missing-safety-doc]" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("RawLayout" in e and "[missing-safety-doc]" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("raw_read" in e and "[missing-safety-doc]" in e for e in bad_errors),
                bad_errors,
            )
            self.assertFalse(
                any("c_header_size" in e for e in bad_errors),
                bad_errors,
            )

            (src_dir / "c_bridge.rs").write_text(
                "// SAFETY: matches C header.\n"
                'unsafe extern "C" {\n'
                "    pub safe fn c_header_size() -> usize;\n"
                "    /// # Safety\n"
                "    /// `ptr` must be null or valid for reads.\n"
                "    pub unsafe fn c_checksum(ptr: *const u8) -> i32;\n"
                "}\n"
                "/// # Safety\n"
                "/// Implementors must guarantee `#[repr(C)]` layout.\n"
                "pub unsafe trait RawLayout {}\n"
                "/// # Safety\n"
                "/// `p` must be valid for reads.\n"
                "pub unsafe fn raw_read(p: *const u8) -> u8 {\n"
                "    // SAFETY: caller guarantees pointer validity.\n"
                "    unsafe { *p }\n"
                "}\n",
                encoding="utf-8",
            )

            ok_errors: list[str] = []
            verify_unsafe_code_governance(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_workspace_manifest_hygiene_requires_missing_safety_doc_deny(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples" / "demo").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\n'
                'resolver = "3"\n'
                'members = ["demo"]\n\n'
                '[workspace.package]\n'
                'edition = "2024"\n'
                'rust-version = "1.100.1"\n\n'
                '[workspace.lints.rust]\n'
                'unsafe_op_in_unsafe_fn = "deny"\n\n'
                '[workspace.lints.clippy]\n'
                'undocumented_unsafe_blocks = "deny"\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo" / "Cargo.toml").write_text(
                '[package]\n'
                'name = "demo"\n'
                'version = "0.1.0"\n'
                'edition.workspace = true\n'
                'rust-version.workspace = true\n\n'
                '[lints]\n'
                'workspace = true\n',
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_workspace_manifest_hygiene(root, bad_errors)
            self.assertTrue(
                any("missing_safety_doc" in e for e in bad_errors),
                bad_errors,
            )

            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\n'
                'resolver = "3"\n'
                'members = ["demo"]\n\n'
                '[workspace.package]\n'
                'edition = "2024"\n'
                'rust-version = "1.100.1"\n\n'
                '[workspace.lints.rust]\n'
                'unsafe_op_in_unsafe_fn = "deny"\n\n'
                '[workspace.lints.clippy]\n'
                'missing_safety_doc = "deny"\n'
                'undocumented_unsafe_blocks = "deny"\n'
                'unwrap_used = "deny"\n'
                'expect_used = "deny"\n'
                'panic = "deny"\n'
                'indexing_slicing = "deny"\n',
                encoding="utf-8",
            )
            (root / "examples" / "clippy.toml").write_text(
                "allow-unwrap-in-tests = true\n"
                "allow-expect-in-tests = true\n"
                "allow-panic-in-tests = true\n"
                "allow-indexing-slicing-in-tests = true\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_workspace_manifest_hygiene(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_capstone_manifest_hygiene_requires_missing_safety_doc_when_unsafe_not_forbidden(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "capstones" / "demo-cap"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "demo-cap"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n'
                'rust-version = "1.100.1"\n\n'
                '[lints.rust]\n'
                'unsafe_op_in_unsafe_fn = "deny"\n\n'
                '[lints.clippy]\n'
                'undocumented_unsafe_blocks = "deny"\n',
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_capstone_manifest_hygiene(root, bad_errors)
            self.assertTrue(
                any("missing_safety_doc" in e for e in bad_errors),
                bad_errors,
            )

            (crate_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "demo-cap"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n'
                'rust-version = "1.100.1"\n\n'
                '[lints.rust]\n'
                'unsafe_op_in_unsafe_fn = "deny"\n\n'
                '[lints.clippy]\n'
                'missing_safety_doc = "deny"\n'
                'undocumented_unsafe_blocks = "deny"\n',
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_capstone_manifest_hygiene(root, ok_errors)
            self.assertEqual(ok_errors, [])


if __name__ == "__main__":
    unittest.main()
