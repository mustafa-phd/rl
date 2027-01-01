"""Unit tests for AST-backed crate-to-lesson parity verification and manifest coverage."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SCRIPTS_DIR = _REPO_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.crate_lesson_manifest import (  # noqa: E402
    CRATE_LESSON_OWNERSHIP_MANIFEST,
    CrateOwnershipEntry,
)
from verifier.markdown_checks.lesson_code_invariants import (  # noqa: E402
    LessonCodeInvariant,
    verify_crate_lesson_manifest_coverage,
    verify_lesson_code_invariants,
)
from verifier.markdown_checks.public_api_export_parity import (  # noqa: E402
    collect_crate_public_export_types,
)
from verifier.markdown_checks.rule_registry import (  # noqa: E402
    MARKDOWN_REPO_RULE_REGISTRY,
    MARKDOWN_RULE_REGISTRY,
)
from verifier.markdown_checks.rust_public_api_ast import (  # noqa: E402
    collect_crate_public_api,
    extract_file_public_api,
)
from verifier.rust_audit import get_rust_symbol_index  # noqa: E402
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


_SAMPLE_RUST_MODULE = """\
pub const DEFAULT_MAX_ITEMS: usize = 64;
pub(crate) const INTERNAL_CAP: usize = 16;
const PRIVATE_CAP: usize = 8;

pub struct VaultError;

pub struct BoundedVault {
    max_items: usize,
}

impl BoundedVault {
    pub fn try_new() -> Result<Self, VaultError> {
        Ok(Self { max_items: DEFAULT_MAX_ITEMS })
    }

    pub fn try_with_limits(max_items: usize) -> Result<Self, VaultError> {
        if max_items == 0 {
            return Err(VaultError);
        }
        Ok(Self { max_items })
    }

    pub fn max_items(&self) -> usize {
        self.max_items
    }

    pub fn try_register(&mut self, _name: &str) -> Result<(), VaultError> {
        Ok(())
    }

    pub(crate) fn internal_helper(&self) -> usize {
        self.max_items
    }

    fn private_helper(&self) -> usize {
        self.max_items
    }
}

impl Default for BoundedVault {
    fn default() -> Self {
        Self { max_items: DEFAULT_MAX_ITEMS }
    }
}
"""


class AstCrateLessonParityTests(unittest.TestCase):
    def test_manifest_coverage_rule_is_registered(self) -> None:
        rule_ids = {rule.rule_id for rule in MARKDOWN_RULE_REGISTRY}
        repo_rule_ids = {rule.rule_id for rule in MARKDOWN_REPO_RULE_REGISTRY}
        self.assertIn("shared_crate_public_api_export_parity", repo_rule_ids)
        self.assertIn("lesson_code_invariants", rule_ids)

    def test_ast_extracts_public_types_constructors_methods_and_consts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo-vault" / "src" / "lib.rs"
            src.parent.mkdir(parents=True)
            src.write_text(_SAMPLE_RUST_MODULE, encoding="utf-8")

            index = get_rust_symbol_index(_SAMPLE_RUST_MODULE)
            self.assertEqual(
                tuple(sym.name for sym in index.public_consts()),
                ("DEFAULT_MAX_ITEMS",),
            )
            self.assertEqual(
                tuple(sorted(sym.name for sym in index.public_fallible_constructors())),
                ("try_new", "try_with_limits"),
            )
            self.assertEqual(
                tuple(sorted(sym.name for sym in index.public_inherent_methods())),
                ("max_items", "try_new", "try_register", "try_with_limits"),
            )
            self.assertEqual(
                tuple(sorted(index.public_types())),
                ("BoundedVault", "VaultError"),
            )

            surface = extract_file_public_api(_SAMPLE_RUST_MODULE)
            self.assertEqual(surface.types, frozenset({"BoundedVault", "VaultError"}))
            self.assertEqual(
                surface.fallible_constructors,
                frozenset({"try_new", "try_with_limits"}),
            )
            self.assertEqual(
                surface.inherent_methods,
                frozenset({"max_items", "try_new", "try_register", "try_with_limits"}),
            )
            self.assertEqual(surface.consts, frozenset({"DEFAULT_MAX_ITEMS"}))

    def test_ast_parity_fails_when_public_constructor_method_or_const_drifts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo-vault" / "src" / "vault.rs"
            src.parent.mkdir(parents=True)
            src.write_text(_SAMPLE_RUST_MODULE, encoding="utf-8")

            lesson = root / "level-05-demo" / "01-vault.md"
            lesson.parent.mkdir(parents=True)
            # Intentionally omit try_with_limits, try_register, and DEFAULT_MAX_ITEMS.
            lesson_text = (
                "يوفّر `BoundedVault` الباني `try_new` ويعيد `VaultError` "
                "مع قراءة السقف عبر `max_items`.\n"
            )
            lesson.write_text(lesson_text, encoding="utf-8")

            manifest = (
                LessonCodeInvariant(
                    invariant_id="demo-ast-vault",
                    lesson_rel="level-05-demo/01-vault.md",
                    reference_rel="examples/demo-vault/src/vault.rs",
                    enforce_ast_public_types=True,
                    enforce_ast_fallible_constructors=True,
                    enforce_ast_public_methods=True,
                    enforce_ast_public_consts=True,
                ),
            )
            errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                verify_lesson_code_invariants(
                    lesson,
                    lesson_text,
                    root,
                    errors,
                    rel_posix="level-05-demo/01-vault.md",
                    manifest=manifest,
                )
            joined = "\n".join(errors)
            self.assertIn("try_with_limits", joined)
            self.assertIn("try_register", joined)
            self.assertIn("DEFAULT_MAX_ITEMS", joined)
            self.assertNotIn("max_items", joined)
            self.assertNotIn("INTERNAL_CAP", joined)
            self.assertNotIn("private_helper", joined)

    def test_rejects_stale_symbol_inside_fenced_code_block_and_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo-pool" / "src" / "slot_pool.rs"
            src.parent.mkdir(parents=True)
            src.write_text("pub struct SlotPool;\npub struct FrameSlot;\n", encoding="utf-8")

            lesson = root / "level-12-demo" / "05-capstone.md"
            lesson.parent.mkdir(parents=True)
            lesson_text = (
                "يشرح الدرس `SlotPool` و`FrameSlot`.\n\n"
                "```rust\n"
                "let _ = pool.slab[0];\n"
                "```\n"
            )
            lesson.write_text(lesson_text, encoding="utf-8")

            manifest = (
                LessonCodeInvariant(
                    invariant_id="demo-pool-no-slab",
                    lesson_rel="level-12-demo/05-capstone.md",
                    reference_rel="examples/demo-pool/src/slot_pool.rs",
                    enforce_ast_public_types=True,
                    forbidden_any_phrases=(("pool.slab", "SlotPool uses owned Box<FrameSlot>"),),
                ),
            )
            errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                verify_lesson_code_invariants(
                    lesson,
                    lesson_text,
                    root,
                    errors,
                    rel_posix="level-12-demo/05-capstone.md",
                    manifest=manifest,
                )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("pool.slab", errors[0])

    def test_detects_unmapped_crate_under_examples_and_capstones(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel in ("examples/mapped-crate", "examples/unmapped-crate", "capstones/unmapped-cap"):
                crate_dir = root / rel
                (crate_dir / "src").mkdir(parents=True)
                (crate_dir / "Cargo.toml").write_text(
                    f'[package]\nname = "{crate_dir.name}"\nversion = "0.1.0"\nedition = "2024"\n',
                    encoding="utf-8",
                )
                (crate_dir / "src" / "lib.rs").write_text("pub struct Demo;\n", encoding="utf-8")

            lesson = root / "level-01-demo" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text("# Demo\n", encoding="utf-8")

            custom_manifest = (
                CrateOwnershipEntry(
                    crate_rel="examples/mapped-crate",
                    owning_lessons=("level-01-demo/01-demo.md",),
                ),
            )
            errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                verify_crate_lesson_manifest_coverage(root, errors, manifest=custom_manifest)

            joined = "\n".join(errors)
            self.assertIn("examples/unmapped-crate", joined)
            self.assertIn("capstones/unmapped-cap", joined)
            self.assertNotIn("examples/mapped-crate", joined)

    def test_public_api_export_parity_shares_ast_discovery_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "shared-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "shared-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(_SAMPLE_RUST_MODULE, encoding="utf-8")

            with use_snapshot(RepoSnapshot.build(root)):
                api_surface = collect_crate_public_api(crate_dir)
                export_types = collect_crate_public_export_types(crate_dir)
            self.assertEqual(export_types, api_surface.types)
            self.assertEqual(export_types, frozenset({"BoundedVault", "VaultError"}))

    def test_crate_lesson_manifest_entries_are_unique_and_well_formed(self) -> None:
        self.assertGreaterEqual(len(CRATE_LESSON_OWNERSHIP_MANIFEST), 35)
        seen: set[str] = set()
        for entry in CRATE_LESSON_OWNERSHIP_MANIFEST:
            self.assertNotIn(entry.crate_rel, seen)
            seen.add(entry.crate_rel)
            self.assertTrue(
                bool(entry.owning_lessons) or bool(entry.internal_exemption_reason),
                f"{entry.crate_rel} must declare owning_lessons or internal_exemption_reason",
            )


if __name__ == "__main__":
    unittest.main()
