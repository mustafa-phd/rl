"""Regression tests for verifier routing, FFI masking, durability honesty, and CLI level normalization."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks.ffi_c_interop import verify_ffi_c_interop_crates
from verifier.cli import entrypoint
from verifier.cli.guard_registry import REPO_GUARD_BY_NAME, iter_guards_for_levels
from verifier.security_checks.shared_primitive_deduplication import verify_durable_persistent_honesty


class TestAstAndRoutingBypasses(unittest.TestCase):
    def test_ffi_guard_registered_under_level_07_not_level_08(self) -> None:
        spec = REPO_GUARD_BY_NAME["verify_ffi_c_interop_crates"]
        self.assertEqual(spec.levels, frozenset({"level-07"}))

        l07_names = {g.name for g in iter_guards_for_levels({"level-07"}, set())}
        l08_names = {g.name for g in iter_guards_for_levels({"level-08"}, set())}
        self.assertIn("verify_ffi_c_interop_crates", l07_names)
        self.assertNotIn("verify_ffi_c_interop_crates", l08_names)

    def test_ffi_c_interop_rejects_comment_and_string_extern_c(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex07 = root / "exercises" / "ex-07-unsafe-ffi"
            (ex07 / "src").mkdir(parents=True)
            (ex07 / "drills").mkdir(parents=True)

            # Only comment + raw string literal mention `extern "C"`.
            (ex07 / "src" / "ffi.rs").write_text(
                '#[repr(C)]\npub struct Pair { pub a: i32 }\n'
                '// extern "C" fn fake() {}\n'
                'pub const DOC: &str = r#"extern "C" { fn fake(); }"#;\n',
                encoding="utf-8",
            )
            (ex07 / "drills" / "01_fake.rs").write_text(
                '/* extern "C" fn fake_drill() {} */\n'
                'pub const NOTE: &str = r#"extern "C" fn nope() {}"#;\n',
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_ffi_c_interop_crates(root, errors)
            self.assertEqual(len(errors), 2, f"Expected 2 FFI errors, got: {errors}")
            self.assertTrue(any("src/ffi.rs" in e for e in errors))
            self.assertTrue(any("drills" in e for e in errors))

            # Real extern "C" in both src/ffi.rs and drills/ passes.
            (ex07 / "src" / "ffi.rs").write_text(
                '#[repr(C)]\npub struct Pair { pub a: i32 }\n'
                'pub extern "C" fn real_fn() {}\n',
                encoding="utf-8",
            )
            (ex07 / "drills" / "01_fake.rs").write_text(
                'unsafe extern "C" { fn real_sym(); }\n',
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_ffi_c_interop_crates(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_durable_honesty_rejects_non_fsync_and_unrelated_sibling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_src = root / "examples" / "demo-store" / "src"
            crate_src.mkdir(parents=True)
            (root / "examples" / "demo-store" / "Cargo.toml").write_text(
                '[package]\nname = "demo-store"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            # Unrelated sibling file has sync_all(), but fake_store.rs does NOT import it.
            (crate_src / "unrelated.rs").write_text(
                "pub fn flush(f: &std::fs::File) -> std::io::Result<()> { f.sync_all() }\n",
                encoding="utf-8",
            )
            # Non-fsync std::fs::write + OpenOptions must be rejected.
            (crate_src / "fake_store.rs").write_text(
                "use std::fs::OpenOptions;\n"
                "pub struct DurableCache;\n"
                "impl DurableCache {\n"
                "    pub fn save(&self) {\n"
                '        let _ = std::fs::write("/tmp/x", b"hi");\n'
                "        let _ = OpenOptions::new().write(true);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_durable_persistent_honesty(root, errors)
            self.assertEqual(len(errors), 1, f"Expected 1 durability error, got: {errors}")
            self.assertIn("DurableCache", errors[0])

    def test_durable_honesty_accepts_direct_imported_helper_and_durable_job_store_layout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            mod_dir = root / "examples" / "level-04-tokio" / "src" / "durable_queue"
            (mod_dir / "store").mkdir(parents=True)
            (root / "examples" / "level-04-tokio" / "Cargo.toml").write_text(
                '[package]\nname = "level-04-tokio"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (mod_dir / "wal.rs").write_text(
                "pub fn append_wal(f: &std::fs::File) -> std::io::Result<()> { f.sync_data() }\n",
                encoding="utf-8",
            )
            (mod_dir / "checkpoint.rs").write_text(
                "pub fn save_checkpoint(f: &std::fs::File) -> std::io::Result<()> { f.sync_all() }\n",
                encoding="utf-8",
            )
            (mod_dir / "store" / "persistence.rs").write_text(
                "use super::super::wal::append_wal;\n",
                encoding="utf-8",
            )
            (mod_dir / "store.rs").write_text(
                "use super::checkpoint::save_checkpoint;\n"
                "use super::wal::append_wal;\n"
                "mod persistence;\n"
                "pub struct DurableJobStore;\n"
                "impl DurableJobStore {\n"
                "    pub fn flush(&self, f: &std::fs::File) {\n"
                "        let _ = append_wal(f);\n"
                "        let _ = save_checkpoint(f);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_durable_persistent_honesty(root, errors)
            self.assertEqual(errors, [])

    def test_entrypoint_normalizes_unpadded_only_level_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lvl_dir = root / "level-01-foundations"
            lvl_dir.mkdir(parents=True)
            (lvl_dir / "01-intro.md").write_text("# Intro\n", encoding="utf-8")

            captured_only_levels: list[set[str]] = []

            def _fake_run_phases(*args: object, **kwargs: object) -> None:
                # only_levels is the last positional argument of _run_verification_phases.
                captured_only_levels.append(set(args[-1]))  # type: ignore[arg-type]

            with (
                mock.patch.object(entrypoint, "_prewarm_standard_audit_cache"),
                mock.patch.object(entrypoint, "_run_verification_phases", side_effect=_fake_run_phases),
            ):
                rc = entrypoint.main(["--root", str(root), "--only-level", "level-1", "--skip-compile"])

            self.assertEqual(rc, 0)
            self.assertEqual(captured_only_levels, [{"level-01"}])


if __name__ == "__main__":
    unittest.main()
