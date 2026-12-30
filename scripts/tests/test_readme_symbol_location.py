"""Unit tests for AST-backed `level-*/README.md` file-to-symbol location verification."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from verifier.markdown_checks.readme_symbol_location import (  # noqa: E402
    verify_level_readme_symbol_locations,
)


def _seed_level11_split_crate(root: pathlib.Path) -> pathlib.Path:
    """Create a synthetic Level 11 crate where functions moved out of `lib.rs` but remain re-exported."""
    ex_src = root / "exercises" / "ex-11-hardening" / "src"
    ex_src.mkdir(parents=True)
    (root / "exercises" / "ex-11-hardening" / "Cargo.toml").write_text(
        '[package]\nname = "ex-11-hardening"\nversion = "0.1.0"\nedition = "2024"\n',
        encoding="utf-8",
    )
    (ex_src / "lib.rs").write_text(
        "mod cgroup;\n"
        "mod symbol_and_vtable;\n"
        "pub use cgroup::CgroupV2;\n"
        "pub use symbol_and_vtable::{classify_rust_symbol, parse_vtable_header, rotl32};\n"
        "pub fn spectre_safe_get(_buf: &[u8], _idx: usize) -> Option<u8> { None }\n",
        encoding="utf-8",
    )
    (ex_src / "symbol_and_vtable.rs").write_text(
        "pub fn rotl32(x: u32, n: u32) -> u32 { x.rotate_left(n) }\n"
        "pub fn classify_rust_symbol(_s: &str) -> u8 { 0 }\n"
        "pub fn parse_vtable_header(_b: &[u8]) -> Option<u64> { None }\n",
        encoding="utf-8",
    )
    (ex_src / "cgroup.rs").write_text(
        "pub struct CgroupV2;\n"
        "impl CgroupV2 {\n"
        "    pub fn try_admit(&mut self, _kb: u64, _pids: u32) -> Result<(), ()> { Ok(()) }\n"
        "}\n",
        encoding="utf-8",
    )
    lvl_dir = root / "level-11-reverse-engineering-and-hardening"
    lvl_dir.mkdir(parents=True)
    return lvl_dir / "README.md"


class ReadmeSymbolLocationTests(unittest.TestCase):
    def test_stale_lib_rs_attribution_fails_even_when_reexported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = _seed_level11_split_crate(root)
            readme.write_text(
                "# المستوى 11\n"
                "- في [`src/lib.rs`](../exercises/ex-11-hardening/src/lib.rs) "
                "(`rotl32`، `classify_rust_symbol`، `parse_vtable_header`، "
                "`CgroupV2::try_admit`، و`spectre_safe_get`).\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_symbol_locations(root, errs)
            self.assertEqual(len(errs), 4, errs)
            self.assertTrue(
                any("`rotl32`" in e and "symbol_and_vtable.rs" in e for e in errs), errs
            )
            self.assertTrue(
                any("`CgroupV2::try_admit`" in e and "cgroup.rs" in e for e in errs), errs
            )

    def test_accurate_split_file_attributions_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = _seed_level11_split_crate(root)
            readme.write_text(
                "# المستوى 11\n"
                "- في [`src/symbol_and_vtable.rs`](../exercises/ex-11-hardening/src/symbol_and_vtable.rs) "
                "(`rotl32`، `classify_rust_symbol`، `parse_vtable_header`) "
                "وفي [`src/cgroup.rs`](../exercises/ex-11-hardening/src/cgroup.rs) "
                "(`CgroupV2::try_admit`).\n"
                "- في [`src/lib.rs`](../exercises/ex-11-hardening/src/lib.rs) "
                "(`spectre_safe_get`).\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_symbol_locations(root, errs)
            self.assertEqual(errs, [])

    def test_nested_parens_attributions_are_audited_and_unbalanced_handled_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = _seed_level11_split_crate(root)
            readme.write_text(
                "# المستوى 11\n"
                "- في [`src/symbol_and_vtable.rs`](../exercises/ex-11-hardening/src/symbol_and_vtable.rs) "
                "(`rotl32()`، `NonExistentFn()`، `FakeSymbol`) "
                "وفي [`src/cgroup.rs`](../exercises/ex-11-hardening/src/cgroup.rs) "
                "(`CgroupV2::try_admit()`).\n"
                "- سطر غير متوازن [`src/lib.rs`](../exercises/ex-11-hardening/src/lib.rs) (`spectre_safe_get(\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_symbol_locations(root, errs)
            self.assertEqual(len(errs), 2, errs)
            self.assertTrue(any("`NonExistentFn`" in e for e in errs), errs)
            self.assertTrue(any("`FakeSymbol`" in e for e in errs), errs)
            self.assertFalse(any("`rotl32`" in e for e in errs), errs)
            self.assertFalse(any("`CgroupV2::try_admit`" in e for e in errs), errs)

    def test_associated_consts_and_types_in_impl_blocks_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = _seed_level11_split_crate(root)
            (root / "exercises" / "ex-11-hardening" / "src" / "assoc.rs").write_text(
                "pub struct Foo;\n"
                "impl Foo {\n"
                "    pub const BAR: usize = 42;\n"
                "}\n"
                "pub trait HasItem { type Item; }\n"
                "impl HasItem for Foo {\n"
                "    type Item = u32;\n"
                "}\n"
                "pub struct GenericFoo<T>(core::marker::PhantomData<T>);\n"
                "impl<T> GenericFoo<T> {\n"
                "    pub const LIMIT: usize = 8;\n"
                "}\n",
                encoding="utf-8",
            )
            readme.write_text(
                "# المستوى 11\n"
                "- في [`src/assoc.rs`](../exercises/ex-11-hardening/src/assoc.rs) "
                "(`Foo::BAR`، `Foo::Item`، `GenericFoo::LIMIT`).\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_symbol_locations(root, errs)
            self.assertEqual(errs, [])

            readme.write_text(
                "# المستوى 11\n"
                "- في [`src/assoc.rs`](../exercises/ex-11-hardening/src/assoc.rs) "
                "(`Foo::BAR`، `Foo::MISSING`).\n",
                encoding="utf-8",
            )
            errs_missing: list[str] = []
            verify_level_readme_symbol_locations(root, errs_missing)
            self.assertEqual(len(errs_missing), 1, errs_missing)
            self.assertIn("`Foo::MISSING`", errs_missing[0])

    def test_anchors_backticked_parens_milestone_plus_and_trait_assoc_items(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_src = root / "exercises" / "ex-10-demo" / "src"
            ex_src.mkdir(parents=True)
            (ex_src / "lib.rs").write_text(
                "pub trait Device {\n"
                "    type Output;\n"
                "    const MAX_LEN: usize = 64;\n"
                "    fn run(&self) -> Self::Output;\n"
                "}\n",
                encoding="utf-8",
            )
            (ex_src / "milestone.rs").write_text(
                "pub struct Gate;\n",
                encoding="utf-8",
            )
            (ex_src / "sibling.rs").write_text(
                "pub struct SiblingType;\n",
                encoding="utf-8",
            )
            lvl = root / "level-10-demo"
            lvl.mkdir()
            # 1) #L anchor + backticked parens + trait assoc type/const + valid milestone + sibling
            (lvl / "README.md").write_text(
                "- [lib.rs](../exercises/ex-10-demo/src/lib.rs#L1-L5) "
                "(`Device::Output`, `Device::MAX_LEN`, `run(self)`)\n"
                "- [milestone.rs](../exercises/ex-10-demo/src/milestone.rs) "
                "(`Gate` + `SiblingType`)\n",
                encoding="utf-8",
            )
            errs_ok: list[str] = []
            verify_level_readme_symbol_locations(root, errs_ok)
            self.assertEqual(errs_ok, [])

            # 2) Nonexistent symbol after `+` in milestone.rs must fail
            (lvl / "README.md").write_text(
                "- [milestone.rs](../exercises/ex-10-demo/src/milestone.rs) "
                "(`Gate` + `GhostSymbol`)\n",
                encoding="utf-8",
            )
            errs_bad: list[str] = []
            verify_level_readme_symbol_locations(root, errs_bad)
            self.assertEqual(len(errs_bad), 1, errs_bad)
            self.assertIn("`GhostSymbol`", errs_bad[0])

    def test_real_repo_level_readmes_pass(self) -> None:
        from verifier.markdown_checks import readme_symbol_location

        self.assertFalse(hasattr(readme_symbol_location, "_LEGACY_UNLOCKED_REEXPORT_ALLOWLIST"))
        errs: list[str] = []
        verify_level_readme_symbol_locations(REPO_ROOT, errs)
        self.assertEqual(errs, [])


if __name__ == "__main__":
    unittest.main()
