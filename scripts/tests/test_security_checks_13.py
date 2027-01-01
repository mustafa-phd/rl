#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 13)."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402


class TtlStoreConsumerHygieneTests(unittest.TestCase):
    def _write_example_src(
        self, root: pathlib.Path, crate: str, rel_file: str, content: str
    ) -> None:
        path = root / "examples" / crate / "src" / rel_file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_rejects_unwrap_expect_empty_zeroize_and_into_string_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "demo-consumer",
                "lib.rs",
                "use ttl_store::keyed::{KeyBlinder, KeyedTtlStore};\n"
                "use zeroize::ZeroizeOnDrop;\n\n"
                "pub struct BadStore {\n"
                "    store: KeyedTtlStore<Dom, u64>,\n"
                "    blinder: KeyBlinder<Dom>,\n"
                "}\n\n"
                "impl ZeroizeOnDrop for BadStore {}\n\n"
                "impl BadStore {\n"
                "    pub fn new() -> Self {\n"
                "        Self {\n"
                "            store: KeyedTtlStore::try_new(16, OverflowPolicy::RejectOnFull).expect(\"rng\"),\n"
                "            blinder: KeyBlinder::try_new().unwrap(),\n"
                "        }\n"
                "    }\n\n"
                "    pub fn insert_state(&mut self, state: impl Into<String>, value: u64) {}\n"
                "    pub fn insert_selector(&mut self, selector: impl std::convert::Into<String>) {}\n"
                "}\n",
            )
            errors: list[str] = []
            verify_course.verify_ttl_store_consumer_hygiene(root, errors)
            self.assertEqual(len(errors), 6, errors)
            joined = "\n".join(errors)
            self.assertIn("holds `KeyBlinder` without `ZeroizeOnDrop`/`Drop`", joined)
            self.assertIn("KeyedTtlStore::try_new", joined)
            self.assertIn("KeyBlinder::try_new", joined)
            self.assertIn("empty manual `impl ZeroizeOnDrop for BadStore {}`", joined)
            self.assertIn("`state`", joined)
            self.assertIn("`selector`", joined)

    def test_allows_fallible_derived_zeroize_manual_drop_borrowed_keys_and_cfg_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "demo-consumer",
                "lib.rs",
                "use ttl_store::keyed::{KeyBlinder, KeyedTtlStore};\n"
                "use zeroize::ZeroizeOnDrop;\n\n"
                "#[derive(ZeroizeOnDrop)]\n"
                "pub struct GoodDerivedStore {\n"
                "    store: KeyedTtlStore<Dom, u64>,\n"
                "}\n\n"
                "pub struct GoodManualDropStore {\n"
                "    blinder: KeyBlinder<Dom>,\n"
                "}\n"
                "impl Drop for GoodManualDropStore {\n"
                "    fn drop(&mut self) {}\n"
                "}\n"
                "impl ZeroizeOnDrop for GoodManualDropStore {}\n\n"
                "impl GoodDerivedStore {\n"
                "    pub fn try_new() -> Result<Self, Err> {\n"
                "        Ok(Self { store: KeyedTtlStore::try_new(16, OverflowPolicy::RejectOnFull)? })\n"
                "    }\n\n"
                "    pub fn start_flow(\n"
                "        &mut self,\n"
                "        state: &str,\n"
                "        session_id: impl Into<String>,\n"
                "        expected_issuer: impl Into<String>,\n"
                "    ) {}\n"
                "}\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    fn helper() {\n"
                "        let _ = KeyedTtlStore::<Dom, u64>::try_new(8, OverflowPolicy::RejectOnFull).unwrap();\n"
                "        let _ = KeyBlinder::<Dom>::try_new().expect(\"rng\");\n"
                "    }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_course.verify_ttl_store_consumer_hygiene(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_hand_rolled_expiry_heap_and_max_age_zero_clear_cookie(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "demo-net"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "demo-net"\n[dependencies]\nttl-store = { workspace = true }\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                "use std::cmp::Reverse;\n"
                "use std::collections::BinaryHeap;\n\n"
                "pub struct BadTable {\n"
                "    expiry_heap: BinaryHeap<Reverse<(u64, u64)>>,\n"
                "}\n\n"
                "impl BadTable {\n"
                "    fn compact_expiry_heap(&mut self) {}\n"
                "    pub fn clear_header() -> String {\n"
                '        format!("sid=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0")\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_ttl_store_consumer_hygiene(root, errors)
            joined = "\n".join(errors)
            self.assertIn("hand-rolls a `BinaryHeap` expiry queue/compaction loop", joined)
            self.assertIn("session-primitives-hygiene lint", joined)
            self.assertIn("format_clear_cookie_header", joined)

    def test_allows_non_expiry_binary_heap_and_session_primitives_clear_cookie(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            net_dir = root / "examples" / "demo-net"
            (net_dir / "src").mkdir(parents=True)
            (net_dir / "Cargo.toml").write_text(
                '[package]\nname = "demo-net"\n[dependencies]\nttl-store.workspace = true\n',
                encoding="utf-8",
            )
            (net_dir / "src" / "lib.rs").write_text(
                "use std::cmp::Reverse;\n"
                "use std::collections::BinaryHeap;\n\n"
                "/// Doc comment mentioning Max-Age=0 is allowed.\n"
                "pub struct ReadyQueue {\n"
                "    ready_heap: BinaryHeap<Reverse<(u64, u64)>>,\n"
                "}\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn test_clear() -> &'static str {\n"
                '        "sid=; Path=/; HttpOnly; Max-Age=0"\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            self._write_example_src(
                root,
                "session-primitives",
                "cookie.rs",
                "pub fn format_clear_cookie_header() -> &'static str {\n"
                '    "sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"\n'
                "}\n",
            )
            errors: list[str] = []
            verify_course.verify_ttl_store_consumer_hygiene(root, errors)
            self.assertEqual(errors, [])

class TestInvariantSecretZeroizeGuard(unittest.TestCase):
    def _write_example_src(
        self,
        root: pathlib.Path,
        crate: str,
        rel_src: str,
        content: str,
    ) -> None:
        path = root / "examples" / crate / "src" / rel_src
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_rejects_impl_and_derive_zeroize_on_protected_invariant_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "secret-primitives",
                "lib.rs",
                "use zeroize::{Zeroize, ZeroizeOnDrop};\n\n"
                "pub struct OutboundNonce<D>(D);\n"
                "impl<D: NonceDomain> Zeroize for OutboundNonce<D> {\n"
                "    fn zeroize(&mut self) {}\n"
                "}\n\n"
                "pub struct MinLenSecret<const MIN: usize>(Vec<u8>);\n"
                "impl<const MIN: usize> zeroize::Zeroize for MinLenSecret<MIN> {\n"
                "    fn zeroize(&mut self) {}\n"
                "}\n\n"
                "#[derive(Zeroize, ZeroizeOnDrop)]\n"
                "pub struct AesGcmNonceCounter { static_iv: [u8; 12] }\n",
            )
            self._write_example_src(
                root,
                "ttl-store",
                "keyed.rs",
                "use zeroize::{Zeroize, ZeroizeOnDrop};\n\n"
                "pub struct KeyBlinder<D>(D);\n"
                "impl<D: KeyDomain> Zeroize for KeyBlinder<D> {\n"
                "    fn zeroize(&mut self) {}\n"
                "}\n",
            )
            self._write_example_src(
                root,
                "level-06-web-security",
                "lib.rs",
                "#[derive(Zeroize, ZeroizeOnDrop)]\n"
                "pub struct ScopedToken<S>(S);\n\n"
                "#[cfg_attr(all(), derive(zeroize::Zeroize, ZeroizeOnDrop))]\n"
                "pub struct ConstantTimePasswordVerifier(String);\n",
            )
            errors: list[str] = []
            verify_course.verify_invariant_secret_zeroize_guard(root, errors)
            self.assertEqual(len(errors), 6, errors)
            joined = "\n".join(errors)
            for type_name in (
                "OutboundNonce",
                "MinLenSecret",
                "AesGcmNonceCounter",
                "KeyBlinder",
                "ScopedToken",
                "ConstantTimePasswordVerifier",
            ):
                self.assertIn(f"`{type_name}`", joined)

    def test_allows_zeroize_on_drop_and_plain_buffer_zeroize(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "secret-primitives",
                "lib.rs",
                "use zeroize::{Zeroize, ZeroizeOnDrop};\n\n"
                "#[derive(Zeroize, ZeroizeOnDrop)]\n"
                "pub struct SecretBuffer(Vec<u8>);\n\n"
                "#[derive(Zeroize, ZeroizeOnDrop)]\n"
                "pub struct SecretKeyBytes<const N: usize>([u8; N]);\n\n"
                "pub struct InboundNonce<D>(D);\n"
                "impl<D: NonceDomain> Zeroize for InboundNonce<D> {\n"
                "    fn zeroize(&mut self) {}\n"
                "}\n\n"
                "pub struct OutboundNonce<D>(D);\n"
                "impl<D: NonceDomain> Drop for OutboundNonce<D> {\n"
                "    fn drop(&mut self) {}\n"
                "}\n"
                "impl<D: NonceDomain> ZeroizeOnDrop for OutboundNonce<D> {}\n\n"
                "pub struct MinLenSecret<const MIN: usize>(Vec<u8>);\n"
                "impl<const MIN: usize> Drop for MinLenSecret<MIN> {\n"
                "    fn drop(&mut self) {}\n"
                "}\n"
                "impl<const MIN: usize> ZeroizeOnDrop for MinLenSecret<MIN> {}\n\n"
                "#[derive(ZeroizeOnDrop)]\n"
                "pub struct AesGcmNonceCounter { static_iv: [u8; 12] }\n\n"
                "#[derive(ZeroizeOnDrop)]\n"
                "pub struct ScopedToken<S>(S);\n",
            )
            errors: list[str] = []
            verify_course.verify_invariant_secret_zeroize_guard(root, errors)
            self.assertEqual(errors, [])

class TestWaveBVerifierSealingSecretDerivesAndDuplicateNearMiss(unittest.TestCase):
    def test_unsealed_verifier_trait_and_forbidden_secret_derives_fail_while_redacted_passes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo-sec" / "src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_text(
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait OpenAuthVerifier { fn check(&self) -> bool; }\n"
                "pub trait SealedAuthVerifier: sealed::Sealed { fn check(&self) -> bool; }\n"
                "#[derive(Debug, Clone)]\n"
                "pub struct BadVerifier { key: [u8; 32] }\n"
                "impl sealed::Sealed for BadVerifier {}\n"
                "impl SealedAuthVerifier for BadVerifier { fn check(&self) -> bool { true } }\n"
                "#[cfg_attr(all(), derive(PartialEq, Eq))]\n"
                "pub struct RawSecretHolder { secret_key: [u8; 32] }\n"
                "#[derive(Copy, Clone)]\n"
                "pub struct HmacKey([u8; 32]);\n"
                "#[derive(Debug)]\n"
                "pub struct SafeRedactedHolder { secret: MinLenSecret<32> }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_verifier_sealing_and_secret_derives(root, errors)
            self.assertTrue(
                any("pub trait OpenAuthVerifier" in e and "verifier-sealing lint" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("BadVerifier" in e and "Clone" in e and "Debug" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("RawSecretHolder" in e and "PartialEq" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("HmacKey" in e and "Copy" in e for e in errors),
                errors,
            )
            self.assertFalse(any("SafeRedactedHolder" in e for e in errors), errors)
            self.assertFalse(any("SealedAuthVerifier" in e for e in errors), errors)

    def test_duplicate_compile_fail_blocks_across_two_lessons_fail_and_distinct_pass(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l1 = root / "level-04-concurrency-and-tokio" / "03-lock-free.md"
            l2 = root / "level-07-unsafe-ffi-and-miri" / "02-aliasing.md"
            l1.parent.mkdir(parents=True)
            l2.parent.mkdir(parents=True)
            dup_block = (
                "# Lesson\n\n"
                "```rust,compile_fail,E0308\n"
                "fn main() {\n"
                '    let x: u32 = "bad";\n'
                "}\n"
                "```\n"
            )
            l1.write_text(dup_block, encoding="utf-8")
            l2.write_text(dup_block, encoding="utf-8")

            fail_errors: list[str] = []
            verify_course.verify_no_duplicate_compile_fail_blocks(
                root, fail_errors, lesson_files=[l1, l2]
            )
            self.assertEqual(len(fail_errors), 1, fail_errors)
            self.assertIn("duplicate-nearmiss lint", fail_errors[0])

            l2.write_text(
                "# Lesson\n\n"
                "```rust,compile_fail,E0382\n"
                "fn main() {\n"
                "    let s = String::new();\n"
                "    drop(s);\n"
                "    println!(\"{s}\");\n"
                "}\n"
                "```\n",
                encoding="utf-8",
            )
            pass_errors: list[str] = []
            verify_course.verify_no_duplicate_compile_fail_blocks(
                root, pass_errors, lesson_files=[l1, l2]
            )
            self.assertEqual(pass_errors, [])

class TestExGuardAuditContractAndInlineCfgTestRegression(unittest.TestCase):
    def test_ex_guard_audit_json_contract_and_inline_cfg_test_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "demo-inline" / "src"
            src_dir.mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["demo-inline"]\n',
                encoding="utf-8",
            )
            bad_rs = src_dir / "lib.rs"
            bad_rs.write_text(
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    pub fn test_only(p: *const u8) -> u8 {\n"
                "        unsafe { *p }\n"
                "    }\n"
                "    pub trait TestOnlyVerifier { fn ok(&self) -> bool; }\n"
                "}\n"
                "\n"
                "pub unsafe fn prod_after_cfg_test(p: *const u8) -> u8 {\n"
                "    unsafe { *p }\n"
                "}\n"
                "\n"
                "pub trait FakeVerifier {\n"
                "    fn verify(&self) -> bool;\n"
                "}\n",
                encoding="utf-8",
            )

            # 1) Direct JSON contract check on ex-guard-audit
            payload = verify_course.run_ex_guard_audit(root, [bad_rs], mode="all")
            self.assertEqual(payload["schema_version"], 1)
            self.assertEqual(payload["files_audited"], 1)
            findings = payload["findings"]
            self.assertEqual(len(findings), 4, findings)
            self.assertEqual(findings[0]["file"], "examples/demo-inline/src/lib.rs")
            self.assertEqual(findings[0]["line"], 4)
            self.assertEqual(findings[0]["kind"], "missing_safety_comment")
            self.assertEqual(findings[1]["file"], "examples/demo-inline/src/lib.rs")
            self.assertEqual(findings[1]["line"], 9)
            self.assertEqual(findings[1]["kind"], "missing_safety_doc")
            self.assertIn("prod_after_cfg_test", findings[1]["detail"])
            self.assertEqual(findings[2]["file"], "examples/demo-inline/src/lib.rs")
            self.assertEqual(findings[2]["line"], 10)
            self.assertEqual(findings[2]["kind"], "missing_safety_comment")
            self.assertEqual(findings[3]["file"], "examples/demo-inline/src/lib.rs")
            self.assertEqual(findings[3]["line"], 13)
            self.assertEqual(findings[3]["kind"], "unsealed_verifier_trait")
            self.assertEqual(findings[3]["item_name"], "FakeVerifier")

            # 2) End-to-end verify_unsafe_code_governance and verify_verifier_sealing_and_secret_derives
            safety_errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, safety_errors)
            self.assertTrue(
                any("examples/demo-inline/src/lib.rs:4" in e and "// SAFETY:" in e for e in safety_errors),
                safety_errors,
            )
            self.assertTrue(
                any("examples/demo-inline/src/lib.rs:10" in e and "// SAFETY:" in e for e in safety_errors),
                safety_errors,
            )

            verifier_errors: list[str] = []
            verify_course.verify_verifier_sealing_and_secret_derives(root, verifier_errors)
            self.assertEqual(len(verifier_errors), 1, verifier_errors)
            self.assertIn("examples/demo-inline/src/lib.rs:13", verifier_errors[0])
            self.assertIn("FakeVerifier", verifier_errors[0])

            # 3) Documented #[cfg(test)] and production unsafe passes ex-guard-audit safety mode
            bad_rs.write_text(
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    pub fn test_only(p: *const u8) -> u8 {\n"
                "        // SAFETY: test pointer is valid and aligned.\n"
                "        unsafe { *p }\n"
                "    }\n"
                "}\n"
                "\n"
                "/// # Safety\n"
                "/// Caller upholds pointer validity.\n"
                "pub unsafe fn prod_documented(p: *const u8) -> u8 {\n"
                "    // SAFETY: caller upholds pointer validity.\n"
                "    unsafe { *p }\n"
                "}\n",
                encoding="utf-8",
            )
            clean_payload = verify_course.run_ex_guard_audit(root, [bad_rs], mode="safety")
            self.assertEqual(clean_payload["schema_version"], 1)
            self.assertEqual(clean_payload["findings"], [])

    def test_verify_course_shim_is_thin_and_drops_duplicated_python_scanners(self) -> None:
        shim_path = pathlib.Path(__file__).resolve().parents[1] / "verify_course.py"
        shim_text = shim_path.read_text(encoding="utf-8")
        self.assertLess(len(shim_text.splitlines()), 120)
        self.assertNotIn("_has_preceding_safety_comment", shim_text)
        sec_dir = pathlib.Path(__file__).resolve().parents[1] / "verifier" / "security_checks"
        sec_text = "\n".join(
            p.read_text(encoding="utf-8") for p in sorted(sec_dir.rglob("*.py"))
        )
        self.assertNotIn("def _has_preceding_safety_comment", sec_text)
        self.assertNotIn("def _mask_cfg_test_items", sec_text)

if __name__ == "__main__":
    unittest.main()
