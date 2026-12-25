"""Unit tests for Phase 1 `ex-guard-audit` `symbol_index` AST queries and single-pass snapshot caching."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier import cargo_checks, exercise_checks, rust_audit, security_checks  # noqa: E402
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


class TestSymbolIndexAstQueries(unittest.TestCase):
    """Verify `symbol_index` AST accuracy, edge-case immunity, and single-pass caching."""

    def test_hrtb_and_multiline_generics_fn_extraction(self) -> None:
        source = """
pub trait FromRow<'r> {}

pub async fn fetch_one<
    T: for<'r> FromRow<'r> + Send,
    E,
>(query: &str) -> Result<T, E>
where
    E: core::fmt::Debug,
{
    todo!("implement query")
}

pub fn empty_stub() {}

pub fn real_impl(x: usize) -> usize {
    x + 1
}
"""
        idx = rust_audit.symbol_index_via_audit(source)
        self.assertTrue(idx.parse_ok)
        fns = {f.name: f for f in idx.functions}
        self.assertIn("fetch_one", fns)
        self.assertTrue(fns["fetch_one"].is_async)
        self.assertTrue(fns["fetch_one"].has_hrtb)
        self.assertEqual(fns["fetch_one"].generics, ("T", "E"))
        self.assertTrue(fns["fetch_one"].has_body)
        self.assertTrue(fns["fetch_one"].has_todo_or_unimplemented)
        self.assertTrue(fns["fetch_one"].is_stub_body)

        self.assertTrue(fns["empty_stub"].is_empty_body)
        self.assertTrue(fns["empty_stub"].is_stub_body)

        self.assertFalse(fns["real_impl"].is_stub_body)
        self.assertFalse(fns["real_impl"].has_todo_or_unimplemented)

    def test_crate_attrs_immune_to_comments_and_raw_strings(self) -> None:
        fake_attrs = r'''
// #![forbid(unsafe_code)]
/* #![no_std] */
pub const FAKE_1: &str = "#![forbid(unsafe_code)]";
pub const FAKE_2: &str = r#"#![no_std]"#;
pub fn ok() -> usize { 42 }
'''
        idx = rust_audit.symbol_index_via_audit(fake_attrs)
        self.assertTrue(idx.parse_ok)
        self.assertFalse(idx.crate_attrs.forbid_unsafe_code)
        self.assertFalse(idx.crate_attrs.cfg_attr_forbid_unsafe_code)
        self.assertFalse(idx.crate_attrs.no_std)
        self.assertFalse(idx.crate_attrs.cfg_attr_no_std)

        real_attrs = """
#![cfg_attr(not(test), forbid(unsafe_code))]
#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs, clippy::unwrap_used)]
"""
        idx_real = rust_audit.symbol_index_via_audit(real_attrs)
        self.assertTrue(idx_real.parse_ok)
        self.assertFalse(idx_real.crate_attrs.forbid_unsafe_code)
        self.assertTrue(idx_real.crate_attrs.cfg_attr_forbid_unsafe_code)
        self.assertFalse(idx_real.crate_attrs.no_std)
        self.assertTrue(idx_real.crate_attrs.cfg_attr_no_std)
        self.assertIn("missing_docs", idx_real.crate_attrs.deny)

    def test_struct_fields_with_attrs_where_clause_and_tuple_structs(self) -> None:
        source = """
#[derive(Debug, Clone)]
#[repr(C)]
pub struct GenericRecord<T>
where
    T: Clone,
{
    #[cfg(feature = "extra")]
    pub(crate) exposed: T,
    secret: [u8; 32],
}

pub struct TupleToken(pub String, u64);
pub struct UnitMarker;
"""
        idx = rust_audit.symbol_index_via_audit(source)
        self.assertTrue(idx.parse_ok)
        structs = {s.name: s for s in idx.structs}

        rec = structs["GenericRecord"]
        self.assertEqual(rec.kind, "named")
        self.assertEqual(rec.visibility, "pub")
        self.assertIn("C", rec.reprs)
        self.assertIn("Debug", rec.derives)
        self.assertEqual(len(rec.fields), 2)
        self.assertEqual(rec.fields[0].name, "exposed")
        self.assertEqual(rec.fields[0].visibility, "pub(crate)")
        self.assertEqual(rec.fields[1].name, "secret")
        self.assertEqual(rec.fields[1].visibility, "private")

        tup = structs["TupleToken"]
        self.assertEqual(tup.kind, "tuple")
        self.assertEqual(tup.fields[0].visibility, "pub")
        self.assertEqual(tup.fields[1].visibility, "private")

        self.assertEqual(structs["UnitMarker"].kind, "unit")

    def test_build_rust_file_symbol_index_ast_accuracy(self) -> None:
        source = """
pub use inner::{Alpha, Beta as RenamedBeta, nested::{Gamma, self}};

#[macro_export]
#[deprecated]
macro_rules! old_mac {
    () => {};
}

pub enum Status {
    #[allow(dead_code)]
    Ready,
    Failed(u8),
}

pub trait Runner {
    fn run(&self);
    type Output;
}

impl Runner for Status {
    fn run(&self) {}
    type Output = ();
}

pub fn entry() {
    struct LocalHelper;
    fn local_inner() {}
    let _ = LocalHelper;
    local_inner();
}

fn secret_helper() {}

#[cfg(test)]
mod tests {
    fn test_only_helper() {}
}
"""
        idx = cargo_checks._build_rust_file_symbol_index(
            pathlib.Path("demo.rs"), source, track_visibility=True
        )
        self.assertIn("Alpha", idx.public_items)
        self.assertIn("RenamedBeta", idx.public_items)
        self.assertIn("Gamma", idx.public_items)
        self.assertIn("nested", idx.public_items)
        self.assertIn("old_mac!", idx.public_items)
        self.assertIn("old_mac!", idx.deprecated_items)
        self.assertEqual(idx.enum_variants.get("Status"), {"Ready", "Failed"})
        self.assertIn("run", idx.public_items)
        self.assertIn("Output", idx.public_items)
        self.assertIn("secret_helper", idx.private_items)
        self.assertNotIn("LocalHelper", idx.private_items)
        self.assertNotIn("local_inner", idx.private_items)
        self.assertNotIn("test_only_helper", idx.private_items)

    def test_single_pass_snapshot_caches_symbol_index_with_at_most_one_worker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "demo-crate"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "demo-crate"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            lib_rs = crate_dir / "src" / "lib.rs"
            lib_rs.write_text(
                "#![forbid(unsafe_code)]\n#![no_std]\npub struct Demo { x: u8 }\n",
                encoding="utf-8",
            )

            snap = RepoSnapshot.build(root)
            spawn_count = 0
            real_popen = rust_audit.subprocess.Popen

            def counting_popen(*args, **kwargs):
                nonlocal spawn_count
                spawn_count += 1
                return real_popen(*args, **kwargs)

            with mock.patch.object(rust_audit.subprocess, "Popen", side_effect=counting_popen):
                with use_snapshot(snap):
                    idx1 = rust_audit.get_rust_symbol_index(lib_rs)
                    idx2 = rust_audit.get_rust_symbol_index(lib_rs)
                    attrs = rust_audit.get_rust_crate_attrs(lib_rs)
                    # Also ensure migrated security/cargo/exercise helpers reuse the cache
                    errors: list[str] = []
                    security_checks.verify_single_global_alloc_harness(root, errors)
                    exercise_checks._check_api_key_struct_encapsulation(root, errors)

            self.assertIs(idx1, idx2)
            self.assertTrue(attrs.forbid_unsafe_code)
            self.assertTrue(attrs.no_std)
            self.assertEqual(errors, [])
            self.assertLessEqual(spawn_count, 1)


if __name__ == "__main__":
    unittest.main()
