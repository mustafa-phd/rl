#!/usr/bin/env python3
"""Domain-aligned unit tests for `scripts/verifier/` (Security, typestate, and ex-guard-audit checks)."""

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


class TestTypestateComplianceLint(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, code: str, line_no: int = 10) -> verify_course.CodeBlock:
        lesson = root / "level-02-domain-and-abstractions" / "02-typestate-and-invariants.md"
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=line_no,
            fence_len=3,
            info="rust",
            body=code,
        )

    def test_compliant_generic_typestate_block_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    pub struct Authenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl sealed::Sealed for Authenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    impl SessionState for Authenticated {}\n"
                "    pub struct Session<S: SessionState> {\n"
                "        user: String,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl Session<Unauthenticated> {\n"
                "        pub fn new(user: &str) -> Self { Self { user: user.into(), _s: PhantomData } }\n"
                "    }\n"
                "}\n"
                "fn main() { let _ = auth::Session::new(\"alice\"); }\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(errors, [])

    def test_compliant_paired_policy_typestate_block_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod sandbox {\n"
                "    pub struct BootstrapPolicy { allowed: &'static [u8] }\n"
                "    pub struct WorkerPolicy { allowed: &'static [u8] }\n"
                "    impl BootstrapPolicy {\n"
                "        pub fn new() -> Self { Self { allowed: &[1, 2] } }\n"
                "        pub fn drop_privileges(self) -> WorkerPolicy {\n"
                "            WorkerPolicy { allowed: &[1] }\n"
                "        }\n"
                "    }\n"
                "}\n"
                "fn main() { let _ = sandbox::BootstrapPolicy::new().drop_privileges(); }\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(errors, [])

    def test_non_compliant_top_level_generic_typestate_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "use std::marker::PhantomData;\n"
                "struct Unauthenticated;\n"
                "struct Authenticated;\n"
                "struct Session<S> { user: String, _s: PhantomData<fn() -> S> }\n"
                "impl Session<Authenticated> { fn secret(&self) -> &str { &self.user } }\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertTrue(any("`mod` boundary" in e and "Session" in e for e in errors))
            self.assertTrue(any("`mod sealed`" in e and "Session" in e for e in errors))

    def test_non_compliant_top_level_worker_policy_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "struct BootstrapPolicy { allowed: &'static [u8] }\n"
                "struct WorkerPolicy { allowed: &'static [u8] }\n"
                "impl BootstrapPolicy {\n"
                "    fn drop_privileges(self) -> WorkerPolicy { WorkerPolicy { allowed: &[] } }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("BootstrapPolicy::drop_privileges(self) -> WorkerPolicy", errors[0])
            self.assertIn("`mod` boundary", errors[0])

    def test_phantom_data_ownership_leak_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    pub struct Session<S: SessionState> { _s: PhantomData<S> }\n"
                "    impl Session<Unauthenticated> { pub fn new() -> Self { Self { _s: PhantomData } } }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("PhantomData<S>", errors[0])
            self.assertIn("PhantomData<fn() -> ...>", errors[0])

    def test_compile_fail_blocks_skipped_while_normal_blocks_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain-and-abstractions" / "02-typestate-and-invariants.md"
            bad_code = (
                "use std::marker::PhantomData;\n"
                "struct Unauthenticated;\n"
                "struct Authenticated;\n"
                "struct Session<S> { user: String, _s: PhantomData<S> }\n"
                "impl Session<Authenticated> { fn secret(&self) -> &str { &self.user } }\n"
                "fn main() {}\n"
            )
            for info in ("rust,compile_fail", "rust,compile_fail,E0308"):
                cf_block = verify_course.CodeBlock(
                    file_path=lesson,
                    line_no=25,
                    fence_len=3,
                    info=info,
                    body=bad_code,
                )
                cf_errors: list[str] = []
                verify_course.verify_typestate_compliance(cf_block, root, cf_errors)
                self.assertEqual(cf_errors, [], info)

            normal_errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, bad_code), root, normal_errors
            )
            self.assertTrue(normal_errors)
            self.assertTrue(any("`mod` boundary" in e for e in normal_errors), normal_errors)

    def test_tagged_anti_pattern_exemptions_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            leaky_code = (
                "// typestate-lint: allow (intentional !Send variance demo)\n"
                "use std::marker::PhantomData;\n"
                "struct LeakySession<State> { user: String, _state: PhantomData<State> }\n"
                "fn main() {}\n"
            )
            vulnerable_code = (
                "// typestate-lint: allow (intentional unsealed bypass demo)\n"
                "mod auth_vulnerable {\n"
                "    use std::marker::PhantomData;\n"
                "    pub trait OpenState {}\n"
                "    pub struct Authenticated;\n"
                "    impl OpenState for Authenticated {}\n"
                "    pub struct Session<S: OpenState> {\n"
                "        pub user: String,\n"
                "        pub _state: PhantomData<fn() -> S>,\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, leaky_code, line_no=99), root, errors
            )
            verify_course.verify_typestate_compliance(
                self._make_block(root, vulnerable_code, line_no=245), root, errors
            )
            self.assertEqual(errors, [])

    def test_non_typestate_phantom_data_blocks_do_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "use std::marker::PhantomData;\n"
                "struct Meters;\n"
                "struct VecN<Unit, const N: usize> { vals: [f64; N], _u: PhantomData<fn() -> Unit> }\n"
                "impl<Unit, const N: usize> VecN<Unit, N> {\n"
                "    fn new(vals: [f64; N]) -> Self { Self { vals, _u: PhantomData } }\n"
                "}\n"
                "struct OwnedBox<T> { ptr: *mut T, _marker: PhantomData<T> }\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(errors, [])

    def test_indented_first_pub_field_in_generic_typestate_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    pub struct Session<S: SessionState> {\n"
                "        pub user: String,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl Session<Unauthenticated> {\n"
                "        pub fn new(user: &str) -> Self { Self { user: user.into(), _s: PhantomData } }\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("Session", errors[0])
            self.assertIn("must not expose `pub` fields", errors[0])

    def test_single_line_pub_field_in_generic_typestate_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    pub struct Session<S: SessionState> { pub user: String, _s: PhantomData<fn() -> S> }\n"
                "    impl Session<Unauthenticated> {\n"
                "        pub fn new(user: &str) -> Self { Self { user: user.into(), _s: PhantomData } }\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("Session", errors[0])
            self.assertIn("must not expose `pub` fields", errors[0])

    def test_scoped_pub_visibilities_in_generic_typestate_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for vis in ("pub(crate)", "pub(super)"):
                with self.subTest(visibility=vis):
                    code = (
                        "mod auth {\n"
                        "    use std::marker::PhantomData;\n"
                        "    mod sealed { pub trait Sealed {} }\n"
                        "    pub trait SessionState: sealed::Sealed {}\n"
                        "    pub struct Unauthenticated(());\n"
                        "    impl sealed::Sealed for Unauthenticated {}\n"
                        "    impl SessionState for Unauthenticated {}\n"
                        "    pub struct Session<S: SessionState> {\n"
                        f"        {vis} user: String,\n"
                        "        _s: PhantomData<fn() -> S>,\n"
                        "    }\n"
                        "    impl Session<Unauthenticated> {\n"
                        "        pub fn new(user: &str) -> Self { Self { user: user.into(), _s: PhantomData } }\n"
                        "    }\n"
                        "}\n"
                        "fn main() {}\n"
                    )
                    errors: list[str] = []
                    verify_course.verify_typestate_compliance(
                        self._make_block(root, code), root, errors
                    )
                    self.assertEqual(len(errors), 1)
                    self.assertIn("Session", errors[0])
                    self.assertIn("must not expose `pub` fields", errors[0])

    def test_paired_target_struct_pub_field_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cases = [
                (
                    "indented",
                    "    pub struct WorkerPolicy {\n"
                    "        pub allowed: &'static [u8],\n"
                    "    }\n",
                ),
                (
                    "single_line",
                    "    pub struct WorkerPolicy { pub allowed: &'static [u8] }\n",
                ),
                (
                    "pub_crate",
                    "    pub struct WorkerPolicy {\n"
                    "        pub(crate) allowed: &'static [u8],\n"
                    "    }\n",
                ),
            ]
            for label, target_decl in cases:
                with self.subTest(case=label):
                    code = (
                        "mod sandbox {\n"
                        "    pub struct BootstrapPolicy { allowed: &'static [u8] }\n"
                        f"{target_decl}"
                        "    impl BootstrapPolicy {\n"
                        "        pub fn new() -> Self { Self { allowed: &[1, 2] } }\n"
                        "        pub fn drop_privileges(self) -> WorkerPolicy {\n"
                        "            WorkerPolicy { allowed: &[1] }\n"
                        "        }\n"
                        "    }\n"
                        "}\n"
                        "fn main() {}\n"
                    )
                    errors: list[str] = []
                    verify_course.verify_typestate_compliance(
                        self._make_block(root, code), root, errors
                    )
                    self.assertEqual(len(errors), 1)
                    self.assertIn("WorkerPolicy", errors[0])
                    self.assertIn("must not expose `pub` fields", errors[0])

    def test_pub_prefixed_private_fields_and_commented_pub_fields_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    pub struct Session<S: SessionState> {\n"
                "        // pub user: String,\n"
                "        public_key: [u8; 32],\n"
                "        pub_id: u64,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl Session<Unauthenticated> {\n"
                "        pub fn new(public_key: [u8; 32]) -> Self {\n"
                "            Self { public_key, pub_id: 1, _s: PhantomData }\n"
                "        }\n"
                "    }\n"
                "}\n"
                "mod sandbox {\n"
                "    pub struct BootstrapPolicy { public_rules: &'static [u8] }\n"
                "    pub struct WorkerPolicy {\n"
                "        // pub allowed: &'static [u8],\n"
                "        public_rules: &'static [u8],\n"
                "    }\n"
                "    impl BootstrapPolicy {\n"
                "        pub fn drop_privileges(self) -> WorkerPolicy {\n"
                "            WorkerPolicy { public_rules: self.public_rules }\n"
                "        }\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(errors, [])

    def test_sealed_public_unit_marker_struct_fails_in_lesson_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait AuthState: sealed::Sealed {}\n"
                "    pub struct PasswordVerified;\n"
                "    pub struct MfaVerified;\n"
                "    impl sealed::Sealed for PasswordVerified {}\n"
                "    impl sealed::Sealed for MfaVerified {}\n"
                "    impl AuthState for PasswordVerified {}\n"
                "    impl AuthState for MfaVerified {}\n"
                "    pub struct AuthSession<S: AuthState> {\n"
                "        user_id: u64,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(
                any("PasswordVerified" in e and "pub struct PasswordVerified(());" in e for e in errors)
            )
            self.assertTrue(
                any("MfaVerified" in e and "pub struct MfaVerified(());" in e for e in errors)
            )

    def test_sealed_public_unit_marker_allow_comment_and_workspace_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            allowed_lesson_code = (
                "// typestate-lint: allow (intentional unit marker demo)\n"
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait AuthState: sealed::Sealed {}\n"
                "    pub struct MfaVerified;\n"
                "    impl sealed::Sealed for MfaVerified {}\n"
                "    impl AuthState for MfaVerified {}\n"
                "    pub struct AuthSession<S: AuthState> { _s: PhantomData<fn() -> S> }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, allowed_lesson_code), root, errors
            )
            self.assertEqual(errors, [])

            # Workspace `.rs` files also enforce private-field tuple markers for sealed typestates
            rs_file = root / "examples" / "level-11-security" / "src" / "policy.rs"
            rs_file.parent.mkdir(parents=True)
            rs_code = (
                "use std::marker::PhantomData;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait ArtifactState: sealed::Sealed {}\n"
                "pub struct Unverified;\n"
                "impl sealed::Sealed for Unverified {}\n"
                "impl ArtifactState for Unverified {}\n"
                "pub struct Artifact<S: ArtifactState> { _s: PhantomData<fn() -> S> }\n"
            )
            rs_file.write_text(rs_code, encoding="utf-8")
            verify_course.verify_rust_file_typestate_compliance(rs_file, rs_code, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertTrue(
                any("Unverified" in e and "pub struct Unverified(());" in e for e in errors)
            )

            hardened_rs_code = rs_code.replace("pub struct Unverified;", "pub struct Unverified(());")
            hardened_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, hardened_rs_code, root, hardened_errors
            )
            self.assertEqual(hardened_errors, [])

            allow_file_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, f"// typestate-lint: allow-file\n{rs_code}", root, allow_file_errors
            )
            self.assertEqual(allow_file_errors, [])

    def test_sealed_alternate_constructible_marker_forms_fail_and_private_tuple_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait AuthState: sealed::Sealed {}\n"
                "    pub struct BraceMarker {}\n"
                "    pub struct EmptyTupleMarker();\n"
                "    pub struct PubUnitTupleMarker(pub ());\n"
                "    pub(crate) struct ScopedUnitMarker;\n"
                "    pub struct ScopedPubTupleMarker(pub(crate) ());\n"
                "    pub struct HardenedMarker(());\n"
                "    impl sealed::Sealed for BraceMarker {}\n"
                "    impl sealed::Sealed for EmptyTupleMarker {}\n"
                "    impl sealed::Sealed for PubUnitTupleMarker {}\n"
                "    impl sealed::Sealed for ScopedUnitMarker {}\n"
                "    impl sealed::Sealed for ScopedPubTupleMarker {}\n"
                "    impl sealed::Sealed for HardenedMarker {}\n"
                "    pub struct AuthSession<S: AuthState> { _s: PhantomData<fn() -> S> }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            expected_bad = [
                "BraceMarker",
                "EmptyTupleMarker",
                "PubUnitTupleMarker",
                "ScopedUnitMarker",
                "ScopedPubTupleMarker",
            ]
            self.assertEqual(len(errors), len(expected_bad))
            for name in expected_bad:
                self.assertTrue(
                    any(name in e and f"pub struct {name}(());" in e for e in errors),
                    f"Expected error for {name}, got: {errors}",
                )
            self.assertFalse(any("HardenedMarker" in e for e in errors))

    def test_private_sealed_and_scoped_paths_typestate_markers_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson_code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod private { pub trait Sealed {} }\n"
                "    pub trait SessionState: private::Sealed {}\n"
                "    pub struct Unauthenticated;\n"
                "    pub struct PasswordVerified {}\n"
                "    pub struct MfaVerified(pub ());\n"
                "    pub struct HardenedState(());\n"
                "    impl private::Sealed for Unauthenticated {}\n"
                "    impl super::private::Sealed for super::PasswordVerified {}\n"
                "    impl self::private::Sealed for self::MfaVerified {}\n"
                "    impl private::Sealed for HardenedState {}\n"
                "    pub struct AuthSession<S: SessionState> { _s: PhantomData<fn() -> S> }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, lesson_code), root, errors
            )
            for name in ("Unauthenticated", "PasswordVerified", "MfaVerified"):
                self.assertTrue(
                    any(name in e and f"pub struct {name}(());" in e for e in errors),
                    f"Expected error for {name}, got: {errors}",
                )
            self.assertEqual(len(errors), 3)
            self.assertFalse(any("HardenedState" in e for e in errors))

            rs_file = root / "exercises" / "ex-06-web-security" / "src" / "auth_access.rs"
            rs_file.parent.mkdir(parents=True)
            rs_code = (
                "use std::marker::PhantomData;\n"
                "mod private { pub trait Sealed {} }\n"
                "pub trait SessionState: private::Sealed {}\n"
                "pub struct MfaVerified();\n"
                "impl private::Sealed for MfaVerified {}\n"
                "impl SessionState for MfaVerified {}\n"
                "pub struct AuthSession<S: SessionState> { _s: PhantomData<fn() -> S> }\n"
            )
            rs_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, rs_code, root, rs_errors)
            self.assertEqual(len(rs_errors), 1)
            self.assertTrue(
                any("MfaVerified" in e and "pub struct MfaVerified(());" in e for e in rs_errors)
            )

    def test_non_sealed_private_trait_unit_struct_does_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod crypto_api {\n"
                "    mod private { pub trait Sealed {} }\n"
                "    pub trait HashAlg: private::Sealed { fn name(&self) -> &'static str; }\n"
                "    pub struct Sha256;\n"
                "    impl private::Sealed for Sha256 {}\n"
                "    impl HashAlg for Sha256 { fn name(&self) -> &'static str { \"SHA-256\" } }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(errors, [])

            rs_file = root / "examples" / "level-03-crypto" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_code = (
                "mod private { pub trait Sealed {} }\n"
                "pub trait HashAlg: private::Sealed { fn name(&self) -> &'static str; }\n"
                "pub struct Sha256;\n"
                "impl private::Sealed for Sha256 {}\n"
                "impl HashAlg for Sha256 { fn name(&self) -> &'static str { \"SHA-256\" } }\n"
            )
            rs_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, rs_code, root, rs_errors)
            self.assertEqual(rs_errors, [])

    def test_unqualified_sealed_impl_inside_sealed_and_private_mods_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson_code = (
                "mod workflow {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed {\n"
                "        pub trait Sealed {}\n"
                "        impl Sealed for super::Draft {}\n"
                "        impl Sealed for super::Hardened {}\n"
                "    }\n"
                "    mod private {\n"
                "        pub trait Sealed {}\n"
                "        impl Sealed for super::Active {}\n"
                "    }\n"
                "    mod other {\n"
                "        pub trait Sealed {}\n"
                "        impl Sealed for super::Unrelated {}\n"
                "    }\n"
                "    pub trait State: sealed::Sealed {}\n"
                "    pub struct Draft;\n"
                "    pub struct Active {}\n"
                "    pub struct Hardened(());\n"
                "    pub struct Unrelated;\n"
                "    pub struct Job<S: State> { _s: PhantomData<fn() -> S> }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, lesson_code), root, errors
            )
            self.assertEqual(len(errors), 2, f"Expected 2 errors, got: {errors}")
            for name in ("Draft", "Active"):
                self.assertTrue(
                    any(name in e and f"pub struct {name}(());" in e for e in errors),
                    f"Expected error for {name}, got: {errors}",
                )
            self.assertFalse(any("Hardened" in e for e in errors))
            self.assertFalse(any("Unrelated" in e for e in errors))

            # typestate-lint: allow opt-out stays intact
            allow_errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, "// typestate-lint: allow\n" + lesson_code),
                root,
                allow_errors,
            )
            self.assertEqual(allow_errors, [])

            # Workspace .rs file coverage
            rs_file = root / "examples" / "demo" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_code = (
                "use std::marker::PhantomData;\n"
                "mod sealed {\n"
                "    pub trait Sealed {}\n"
                "    impl Sealed for super::Draft {}\n"
                "}\n"
                "pub trait State: sealed::Sealed {}\n"
                "pub struct Draft;\n"
                "pub struct Job<S: State> { _s: PhantomData<fn() -> S> }\n"
            )
            rs_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, rs_code, root, rs_errors)
            self.assertEqual(len(rs_errors), 1)
            self.assertTrue(any("Draft" in e and "pub struct Draft(());" in e for e in rs_errors))

    def test_external_skipped_block_typestate_compliance_enforced_by_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-06-web-and-application-security" / "99-ext-typestate.md"
            lesson.parent.mkdir(parents=True)

            def write_lesson(rust_body: str) -> None:
                lesson.write_text(
                    "# 6.99\n\n"
                    "> **خريطة الدرس:** خريطة موجزة.\n\n"
                    "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                    "## مثال عملي\n\n"
                    "شرح تمهيدي للنمط قبل الشيفرة.\n\n"
                    "```rust\n"
                    "let _opening = 1;\n"
                    "```\n\n"
                    "شرح إضافي للنمط الخارجي.\n\n"
                    "```rust,ignore\n"
                    "// [خارجي: يتطلب axum]\n"
                    f"{rust_body}"
                    "```\n\n"
                    "### خطأ قريب\n\n"
                    "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                    "## خطأ شائع\n\n"
                    "## توقّع النتيجة\n\n"
                    "## تحدي\n\n"
                    "<details><summary>الحل</summary>ok</details>\n\n"
                    "---\n\n"
                    "- نقطة أولى.\n"
                    "- نقطة ثانية.\n\n"
                    "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n",
                    encoding="utf-8",
                )

            non_compliant_body = (
                "use std::marker::PhantomData;\n"
                "struct Unauthenticated;\n"
                "struct Authenticated;\n"
                "struct Session<S> { user: String, _s: PhantomData<fn() -> S> }\n"
                "impl Session<Authenticated> { fn secret(&self) -> &str { &self.user } }\n"
            )
            write_lesson(non_compliant_body)
            stdout_fail, stderr_fail = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_fail), contextlib.redirect_stderr(stderr_fail):
                rc_fail = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_fail, 1)
            self.assertIn("`mod` boundary", stderr_fail.getvalue())
            self.assertIn("`mod sealed`", stderr_fail.getvalue())

            write_lesson("// typestate-lint: allow (intentional demo)\n" + non_compliant_body)
            stdout_ban, stderr_ban = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_ban), contextlib.redirect_stderr(stderr_ban):
                rc_ban = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_ban, 1)
            self.assertIn("typestate-pragma lint", stderr_ban.getvalue())

            compliant_body = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait State: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    pub struct Authenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl sealed::Sealed for Authenticated {}\n"
                "    impl State for Unauthenticated {}\n"
                "    impl State for Authenticated {}\n"
                "    pub struct Session<S: State> { user: String, _s: PhantomData<fn() -> S> }\n"
                "    impl Session<Authenticated> { pub fn secret(&self) -> &str { &self.user } }\n"
                "}\n"
            )
            write_lesson(compliant_body)
            stdout_ok, stderr_ok = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_ok), contextlib.redirect_stderr(stderr_ok):
                rc_ok = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_ok, 0, stderr_ok.getvalue())

    def test_masks_rust_literals_preserves_lifetimes_and_rejects_block_comment_sealed_decoy(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Compliant typestate block with string, raw-string, byte-string, C-string,
            # char-literal braces, and lifetimes ('a, 'static) — must pass with 0 errors.
            compliant = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    pub struct Authenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl sealed::Sealed for Authenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    impl SessionState for Authenticated {}\n"
                "    pub struct Session<'a, S: SessionState> {\n"
                "        user: &'a str,\n"
                "        tag: &'static str,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl<'a> Session<'a, Unauthenticated> {\n"
                "        pub fn new(user: &'a str) -> Self {\n"
                "            let _s1 = \"pub struct Authenticated(pub ());\";\n"
                "            let _s2 = r#\"pub struct Unauthenticated; pub struct Session<S> { pub user: u8, _s: PhantomData<S> }\"#;\n"
                "            let _b1 = b\"pub struct Authenticated {}\";\n"
                "            let _b2 = br#\"pub struct Unauthenticated();\"#;\n"
                "            let _c1 = c\"pub struct Authenticated;\";\n"
                "            let _c2 = cr#\"pub struct Authenticated(pub ());\"#;\n"
                "            let _ch_open = '{';\n"
                "            let _ch_close = '}';\n"
                "            let _bch = b'{';\n"
                "            Self { user, tag: \"ok\", _s: PhantomData }\n"
                "        }\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, compliant), root, errors
            )
            self.assertEqual(errors, [])

            # Block-comment `/* mod sealed { pub trait Sealed {} } */` decoy must NOT satisfy mod sealed.
            decoy_sealed = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    /* mod sealed { pub trait Sealed {} } */\n"
                "    pub trait SessionState {}\n"
                "    pub struct Authenticated(());\n"
                "    impl SessionState for Authenticated {}\n"
                "    pub struct Session<S: SessionState> {\n"
                "        user: String,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl Session<Authenticated> { pub fn user(&self) -> &str { &self.user } }\n"
                "}\n"
            )
            decoy_errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, decoy_sealed), root, decoy_errors
            )
            self.assertTrue(
                any("`mod sealed`" in e and "Session" in e for e in decoy_errors),
                decoy_errors,
            )

            # Real publicly constructible marker outside literals is still caught.
            real_regression = compliant.replace(
                "pub struct Authenticated(());", "pub struct Authenticated(pub ());", 1
            )
            reg_errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, real_regression), root, reg_errors
            )
            self.assertEqual(len(reg_errors), 1)
            self.assertIn("Authenticated", reg_errors[0])



class TestSecurityDriftGuardrails(unittest.TestCase):
    def _make_block(
        self,
        root: pathlib.Path,
        body: str,
        info: str = "rust,ignore",
        rel_path: str = "level-06-web-and-application-security/01-auth.md",
        start_line: int = 20,
    ) -> verify_course.CodeBlock:
        lesson = root / rel_path
        lesson.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=start_line,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_hardened_jwt_and_iterative_graphql_blocks_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            jwt_block = self._make_block(
                root,
                """
let header = decode_header(token)?;
let norm = header.typ.as_deref().and_then(|t| t.strip_prefix("application/").or(Some(t)));
if !norm.is_some_and(|t| t.eq_ignore_ascii_case("at+jwt")) { return Err(err); }
let mut val = Validation::new(Algorithm::RS256);
val.leeway = 30;
val.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
            )
            gql_block = self._make_block(
                root,
                """
fn validate_fragment_graph<'a>(root: &'a str) -> Result<usize, &'static str> {
    enum Frame<'a> { Enter(&'a str), Exit(&'a str) }
    let mut stack = vec![Frame::Enter(root)];
    let _ = stack.pop();
    Ok(1)
}
""",
                info="rust",
                rel_path="level-06-web-and-application-security/05b-graphql.md",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(jwt_block, root, errors)
            verify_course.verify_security_drift_guardrails(gql_block, root, errors)
            self.assertEqual(errors, [])

    def test_missing_leeway_and_validate_nbf_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.validate_exp = true;
""",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(any("leeway" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))
            self.assertTrue(any("nbf >= exp" in e for e in errors))
            self.assertTrue(any("bounded token lifetime" in e for e in errors))

    def test_excessive_leeway_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.leeway = 60;
validation.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("60", errors[0])
            self.assertIn("30s", errors[0])

    def test_missing_nbf_exp_window_guard_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            missing_guard = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.leeway = 30;
validation.validate_nbf = true;
let data = decode::<Claims>(token, &key, &validation)?;
if data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
Ok(data.claims)
""",
            )
            strict_gt_only = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.leeway = 30;
validation.validate_nbf = true;
if data.claims.nbf > data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
            )
            for block in (missing_guard, strict_gt_only):
                errors: list[str] = []
                verify_course.verify_security_drift_guardrails(block, root, errors)
                self.assertEqual(len(errors), 1)
                self.assertIn("nbf >= exp", errors[0])

    def test_nbf_exp_window_guard_variants_and_nearmiss_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            variants = [
                """
let mut val = Validation::new(Algorithm::RS256);
val.leeway = 30;
val.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
                """
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
if data.claims.exp <= data.claims.nbf || data.claims.exp - data.claims.iat > 900 { return Err(err); }
""",
                """
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
if nbf >= exp || exp.saturating_sub(now) > 3_600 { return Err(err); }
""",
                """
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
if exp <= nbf || exp.saturating_sub(iat) > max_token_age_secs { return Err(err); }
""",
                """
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
token_primitives::validate_jwt_temporal_claims(temporal, policy)?;
""",
                """
// ❌ intentionally omits nbf >= exp check
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
""",
            ]
            for body in variants:
                block = self._make_block(root, body)
                errors: list[str] = []
                verify_course.verify_security_drift_guardrails(block, root, errors)
                self.assertEqual(errors, [], f"unexpected errors for variant:\n{body}")

    def test_missing_token_lifetime_bound_fails_and_variants_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            missing_lifetime = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30;
validation.validate_nbf = true;
let data = decode::<Claims>(token, &key, &validation)?;
if data.claims.nbf >= data.claims.exp { return Err(err); }
Ok(data.claims)
""",
            )
            bad_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(missing_lifetime, root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("bounded token lifetime", bad_errors[0])

            good_variants = [
                """
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30;
validation.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.leeway = 30;
validation.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(now) > 3_600 { return Err(err); }
""",
                """
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30;
validation.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp - data.claims.iat > 900 { return Err(err); }
""",
                """
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30;
validation.validate_nbf = true;
token_primitives::validate_jwt_temporal_claims(&temporal, &policy)?;
""",
            ]
            for body in good_variants:
                block = self._make_block(root, body)
                ok_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(block, root, ok_errors)
                self.assertEqual(ok_errors, [], f"unexpected errors for variant:\n{body}")

    def test_case_sensitive_header_typ_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
if header.typ.as_deref() != Some("at+jwt") {
    return Err(StatusCode::UNAUTHORIZED);
}
""",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("header.typ", errors[0])

    def test_recursive_dfs_inside_validate_fragment_graph_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
fn validate_fragment_graph<'a>(root: &'a str) -> Result<usize, &'static str> {
    fn dfs<'a>(name: &'a str) -> Result<usize, &'static str> {
        dfs(name)
    }
    dfs(root)
}
""",
                info="rust",
                rel_path="level-06-web-and-application-security/05b-graphql.md",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("validate_fragment_graph", errors[0])
            self.assertIn("fn dfs", errors[0])

    def test_checked_arith_is_some_and_passes_in_code_and_doc_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
/// # Safety
/// - `len.checked_mul(size_of::<T>()).is_some_and(|bytes| bytes <= isize::MAX as usize)`
fn ok(len: usize) -> bool {
    let a = len.checked_mul(8).is_some_and(|b| b <= isize::MAX as usize);
    let b = len.checked_add(1).is_some_and(|v| v < 1024);
    let c = len.checked_sub(1).is_some_and(|v| v <= 512);
    a && b && c
}
""",
                info="rust",
                rel_path="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(errors, [])

    def test_checked_arith_option_ord_in_doc_comment_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
/// # Safety
/// - `len.checked_mul(size_of::<T>()) <= Some(isize::MAX as usize)`
unsafe fn slice_from_c(ptr: *const u8, len: usize) -> *const u8 {
    let _ = len;
    ptr
}
""",
                info="rust",
                rel_path="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("checked_mul", errors[0])
            self.assertIn("is_some_and", errors[0])

    def test_checked_add_and_sub_option_ord_in_code_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for expr in (
                "let _ = a.checked_mul(size_of::<u64>()) < Some(limit);",
                "let _ = a.checked_add(b) <= Some(limit);",
                "let _ = a.checked_sub(b) < Some(limit);",
            ):
                block = self._make_block(
                    root,
                    f"fn bad(a: usize, b: usize, limit: usize) {{\n    {expr}\n}}\n",
                    info="rust",
                    rel_path="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
                )
                errors: list[str] = []
                verify_course.verify_security_drift_guardrails(block, root, errors)
                self.assertEqual(len(errors), 1, f"expected 1 error for {expr!r}, got {errors}")
                self.assertIn("is_some_and", errors[0])

    def test_revocation_store_requires_retention_leeway_secs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_block = self._make_block(
                root,
                """
trait RevocationStore: Send + Sync {
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool;
    fn retention_leeway_secs(&self) -> u64;
}
""",
            )
            bad_block = self._make_block(
                root,
                """
trait RevocationStore: Send + Sync {
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool;
}
""",
            )
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(bad_block, root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("retention_leeway_secs", bad_errors[0])

    def test_jwt_claims_rejects_string_aud_and_usize_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_block = self._make_block(
                root,
                """
#[serde(untagged)]
enum Audience { One(String), Many(Vec<String>) }
struct Claims {
    sub: String,
    iss: String,
    aud: Audience,
    iat: u64,
    exp: u64,
    nbf: u64,
}
""",
                rel_path="level-09-networking-crypto-and-pqc/02b-tokens.md",
            )
            bad_block = self._make_block(
                root,
                """
struct Claims {
    sub: String,
    iss: String,
    aud: String,
    iat: usize,
    exp: usize,
    nbf: usize,
}
""",
                rel_path="level-09-networking-crypto-and-pqc/02b-tokens.md",
            )
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(bad_block, root, bad_errors)
            self.assertEqual(len(bad_errors), 2)
            self.assertTrue(any("Audience" in e for e in bad_errors))
            self.assertTrue(any("u64" in e for e in bad_errors))

            borrowed_aud_block = self._make_block(
                root,
                """
struct JwtClaimsView<'a> {
    iss: &'a str,
    aud: &'a str,
    exp: u64,
}
""",
                rel_path="level-09-networking-crypto-and-pqc/02b-tokens.md",
            )
            borrowed_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(borrowed_aud_block, root, borrowed_errors)
            self.assertEqual(len(borrowed_errors), 1)
            self.assertIn("Audience", borrowed_errors[0])

    def test_rust_file_jwt_claims_guardrails_scans_examples_and_exercises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ok_rs = root / "examples" / "level-09-crypto-pqc" / "src" / "tokens.rs"
            ok_rs.parent.mkdir(parents=True, exist_ok=True)
            ok_text = """
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: JwtAudience,
    pub exp: u64,
}
"""
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(ok_rs, ok_text, root, ok_errors)
            self.assertEqual(ok_errors, [])

            ok_ex_rs = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ok_ex_rs.parent.mkdir(parents=True, exist_ok=True)
            ok_ex_text = """
pub struct JwtClaimsView<'a> {
    pub iss: &'a str,
    pub aud: JwtAudienceView<'a>,
    pub exp: u64,
}
"""
            ok_ex_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ok_ex_rs, ok_ex_text, root, ok_ex_errors
            )
            self.assertEqual(ok_ex_errors, [])

            for label, bad_text in [
                (
                    "owned String",
                    """
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub exp: u64,
}
""",
                ),
                (
                    "borrowed &'a str",
                    """
pub struct JwtClaimsView<'a> {
    pub iss: &'a str,
    pub aud: &'a str,
    pub exp: u64,
}
""",
                ),
                (
                    "borrowed &str",
                    """
pub struct JwtClaimsView {
    pub iss: &str,
    pub aud: &str,
    pub exp: u64,
}
""",
                ),
            ]:
                bad_errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    ok_rs, bad_text, root, bad_errors
                )
                self.assertEqual(len(bad_errors), 1, f"expected 1 error for {label}")
                self.assertIn("Audience", bad_errors[0])
            self.assertFalse(hasattr(verify_course, "verify_rust_file_jwt_claims_guardrails"))

    def test_exercise_cors_canonical_port_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )
            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )
            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n"
                "pub const IPPROTO_AH: u8 = 51;\n"
                "pub const ETH_P_8021AD: u16 = 0x88A8;\n"
                "pub const ETH_P_QINQ1: u16 = 0x9100;\n"
                "pub const ETH_P_ARP: u16 = 0x0806;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "pub const ICMP_MIN_HLEN: usize = 4;\n"
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀', 0x8847u16, 0x8864u16, PathError::ControlChar); }\n",
                encoding="utf-8",
            )
            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )

            csrf_file.write_text(
                'let bad = [":0443", ":00080", ":+443"];\n',
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            csrf_file.write_text(
                'let bad = [":0443"];\n',
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn(":00080", bad_errors[0])
            self.assertIn(":+443", bad_errors[0])

    def test_pasetors_implicit_assertion_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_block = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
use pasetors::{claims::ClaimsValidationRules, keys::SymmetricKey, local, version4::V4};
fn decrypt(key: &SymmetricKey<V4>, tenant_id: &str) {
    let _ = (key, Some(tenant_id.as_bytes()));
}
""",
                rel_path="level-05-web-and-databases/03-auth.md",
            )
            grouped_bad = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
use pasetors::{claims::ClaimsValidationRules, local, version4::V4, ImplicitAssertion};
let _ = ImplicitAssertion::from(b"tenant");
""",
                rel_path="level-05-web-and-databases/03-auth.md",
            )
            direct_bad = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
let _ = pasetors::ImplicitAssertion::from(b"tenant");
""",
                rel_path="level-05-web-and-databases/03-auth.md",
            )
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            grouped_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(grouped_bad, root, grouped_errors)
            self.assertEqual(len(grouped_errors), 1)
            self.assertIn("pasetors::ImplicitAssertion", grouped_errors[0])

            direct_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(direct_bad, root, direct_errors)
            self.assertEqual(len(direct_errors), 1)
            self.assertIn("pasetors::ImplicitAssertion", direct_errors[0])

    def test_external_header_requires_serde_when_deriving_serde_traits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_block = self._make_block(
                root,
                """
// [خارجي: يتطلب jsonwebtoken و subtle و serde (ميزة derive)]
#[derive(serde::Deserialize, serde::Serialize)]
struct Payload { id: u64 }
""",
                info="rust,ignore",
            )
            bad_qualified = self._make_block(
                root,
                """
// [خارجي: يتطلب jsonwebtoken و subtle]
#[derive(serde::Deserialize)]
struct Payload { id: u64 }
""",
                info="rust,ignore",
            )
            bad_unqualified = self._make_block(
                root,
                """
// [خارجي: يتطلب axum = "0.8"]
#[derive(Debug, Serialize)]
struct Payload { id: u64 }
""",
            )
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            for bad in (bad_qualified, bad_unqualified):
                bad_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(bad, root, bad_errors)
                self.assertEqual(len(bad_errors), 1)
                self.assertIn("serde", bad_errors[0])

    def test_verify_webhook_requires_nonce_in_mac_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_tag_block = self._make_block(
                root,
                """
fn webhook_tag(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> u64 {
    let _ = (secret, ts, nonce, raw_body);
    0
}
fn verify_webhook(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _expected = webhook_tag(secret, ts, nonce, raw_body);
    Ok(())
}
""",
            )
            good_mac_block = self._make_block(
                root,
                """
fn webhook_mac(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> u64 {
    let _ = (secret, timestamp, nonce, raw_body);
    0
}
fn verify_webhook(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _expected = webhook_mac(secret, timestamp, nonce, raw_body);
    Ok(())
}
""",
            )
            bad_tag_block = self._make_block(
                root,
                """
fn webhook_tag(secret: &[u8], ts: i64, raw_body: &[u8]) -> u64 {
    let _ = (secret, ts, raw_body);
    0
}
fn verify_webhook(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_tag(secret, ts, raw_body);
    Ok(())
}
""",
            )
            bad_mac_block = self._make_block(
                root,
                """
fn webhook_mac(secret: &[u8], timestamp: i64, raw_body: &[u8]) -> u64 {
    let _ = (secret, timestamp, raw_body);
    0
}
fn verify_webhook(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_mac(secret, timestamp, raw_body);
    Ok(())
}
""",
            )
            near_miss_block = self._make_block(
                root,
                """
// ❌ near-miss: omits nonce from MAC
fn verify_webhook(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_tag(secret, ts, raw_body);
    Ok(())
}
""",
            )
            compile_fail_block = self._make_block(
                root,
                """
fn verify_webhook(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_mac(secret, ts, raw_body);
    Ok(())
}
""",
                info="rust,compile_fail",
            )
            good_generic_mac_block = self._make_block(
                root,
                """
fn webhook_mac(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> u64 {
    let _ = (secret, timestamp, nonce, raw_body);
    0
}
fn verify_webhook<F: Fn(&[u8]) -> u64>(
    _hash: F,
    secret: &[u8],
    timestamp: i64,
    nonce: &str,
    raw_body: &[u8],
) -> Result<(), &'static str> {
    let _expected = webhook_mac(secret, timestamp, nonce, raw_body);
    Ok(())
}
""",
            )
            good_nested_generic_tag_block = self._make_block(
                root,
                """
fn webhook_tag(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> u64 {
    let _ = (secret, ts, nonce, raw_body);
    0
}
fn verify_webhook<'a, F: Fn(&'a [u8]) -> Result<u64, ()>>(
    _hash: F,
    secret: &'a [u8],
    ts: i64,
    nonce: &'a str,
    raw_body: &'a [u8],
) -> Result<(), &'static str> {
    let _expected = webhook_tag(secret, ts, nonce, raw_body);
    Ok(())
}
""",
            )
            good_generic_update_block = self._make_block(
                root,
                """
fn verify_webhook<'a, F: Fn(&'a [u8]) -> Result<u64, ()>>(
    _hash: F,
    mut mac: HmacSha256,
    nonce: &'a str,
    raw_body: &'a [u8],
) -> Result<(), &'static str> {
    mac.update(nonce.as_bytes());
    mac.update(raw_body);
    Ok(())
}
""",
            )
            bad_generic_mac_block = self._make_block(
                root,
                """
fn webhook_mac(secret: &[u8], timestamp: i64, raw_body: &[u8]) -> u64 {
    let _ = (secret, timestamp, raw_body);
    0
}
fn verify_webhook<F: Fn(&[u8]) -> u64>(
    _hash: F,
    secret: &[u8],
    timestamp: i64,
    nonce: &str,
    raw_body: &[u8],
) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_mac(secret, timestamp, raw_body);
    Ok(())
}
""",
            )
            bad_nested_generic_tag_block = self._make_block(
                root,
                """
fn webhook_tag(secret: &[u8], ts: i64, raw_body: &[u8]) -> u64 {
    let _ = (secret, ts, raw_body);
    0
}
fn verify_webhook<'a, F: Fn(&'a [u8]) -> Result<u64, ()>>(
    _hash: F,
    secret: &'a [u8],
    ts: i64,
    nonce: &'a str,
    raw_body: &'a [u8],
) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_tag(secret, ts, raw_body);
    Ok(())
}
""",
            )
            bad_generic_update_block = self._make_block(
                root,
                """
fn verify_webhook<'a, F: Fn(&'a [u8]) -> u64>(
    _hash: F,
    mut mac: HmacSha256,
    nonce: &'a str,
    raw_body: &'a [u8],
) -> Result<(), &'static str> {
    let _ = nonce;
    mac.update(raw_body);
    Ok(())
}
""",
            )

            self.assertEqual(
                verify_course._find_fn_params_open_paren(
                    "fn verify_webhook<F: Fn(&[u8]) -> u64(secret: &[u8], nonce: &str)"
                ),
                -1,
            )

            for good in (
                good_tag_block,
                good_mac_block,
                good_generic_mac_block,
                good_nested_generic_tag_block,
                good_generic_update_block,
                near_miss_block,
                compile_fail_block,
            ):
                ok_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(good, root, ok_errors)
                self.assertEqual(ok_errors, [], f"Unexpected errors: {ok_errors}")

            for bad in (
                bad_tag_block,
                bad_mac_block,
                bad_generic_mac_block,
                bad_nested_generic_tag_block,
                bad_generic_update_block,
            ):
                bad_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(bad, root, bad_errors)
                self.assertEqual(len(bad_errors), 1, f"Expected 1 error, got: {bad_errors}")
                self.assertIn("verify_webhook", bad_errors[0])
                self.assertIn("nonce", bad_errors[0])

    def test_exercise_ex05_jwks_and_alg_none_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text(
                'let bad = [":0443", ":00080", ":+443"];\n',
                encoding="utf-8",
            )
            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )
            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n"
                "pub const IPPROTO_AH: u8 = 51;\n"
                "pub const ETH_P_8021AD: u16 = 0x88A8;\n"
                "pub const ETH_P_QINQ1: u16 = 0x9100;\n"
                "pub const ETH_P_ARP: u16 = 0x0806;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "pub const ICMP_MIN_HLEN: usize = 4;\n"
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀', 0x8847u16, 0x8864u16, PathError::ControlChar); }\n",
                encoding="utf-8",
            )
            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )

            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n',
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(any("cooldown-burn" in e for e in bad_errors))
            self.assertTrue(any("alg: none" in e for e in bad_errors))
            self.assertTrue(any("OIDC `azp` / temporal bound" in e for e in bad_errors))

    def test_exercise_ex05_oidc_azp_temporal_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text('let bad = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )
            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n"
                "pub const IPPROTO_AH: u8 = 51;\n"
                "pub const ETH_P_8021AD: u16 = 0x88A8;\n"
                "pub const ETH_P_QINQ1: u16 = 0x9100;\n"
                "pub const ETH_P_ARP: u16 = 0x0806;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "pub const ICMP_MIN_HLEN: usize = 4;\n"
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀', 0x8847u16, 0x8864u16, PathError::ControlChar); }\n",
                encoding="utf-8",
            )
            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            base_ex05 = (
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
            )
            ex05_file.write_text(
                base_ex05
                + "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                + "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                + "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                + "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                + "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex05_file.write_text(base_ex05, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            for vec in verify_course.EX05_OIDC_AZP_TEMPORAL_VECTORS:
                self.assertIn(vec, bad_errors[0])

    def test_ex05_module_readme_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex05_lib = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_lib.parent.mkdir(parents=True, exist_ok=True)
            ex05_lib.write_text(
                "pub mod api_keys;\n"
                "pub mod db_tx;\n"
                "// pub mod commented_out;\n",
                encoding="utf-8",
            )
            lvl5_readme = root / "level-05-web-and-databases" / "README.md"
            lvl5_readme.parent.mkdir(parents=True, exist_ok=True)
            lvl5_readme.write_text(
                "# Level 5\n"
                "- `api_keys`\n"
                "- `db_tx`\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ex05_module_readme_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            lvl5_readme.write_text("# Level 5\n- `api_keys`\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_ex05_module_readme_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("db_tx", bad_errors[0])
            self.assertIn("level-05-web-and-databases/README.md", bad_errors[0])

    def test_exercise_ex09_token_lifetime_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text('let bad = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )

            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )
            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n"
                "pub const IPPROTO_AH: u8 = 51;\n"
                "pub const ETH_P_8021AD: u16 = 0x88A8;\n"
                "pub const ETH_P_QINQ1: u16 = 0x9100;\n"
                "pub const ETH_P_ARP: u16 = 0x0806;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "pub const ICMP_MIN_HLEN: usize = 4;\n"
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀', 0x8847u16, 0x8864u16, PathError::ControlChar); }\n",
                encoding="utf-8",
            )
            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex09_file.write_text("pub const MAX_LEEWAY_SECS: u64 = 30;\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("DEFAULT_MAX_TOKEN_AGE_SECS", bad_errors[0])
            self.assertIn("max_token_age_secs", bad_errors[0])
            self.assertIn("TokenLifetimeExceeded", bad_errors[0])

    def test_exercise_ex11_hardening_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text('let bad = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = JwksResolveError::UnsupportedAlgorithm;\n"
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )

            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )

            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n"
                "pub const IPPROTO_AH: u8 = 51;\n"
                "pub const ETH_P_8021AD: u16 = 0x88A8;\n"
                "pub const ETH_P_QINQ1: u16 = 0x9100;\n"
                "pub const ETH_P_ARP: u16 = 0x0806;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "pub const ICMP_MIN_HLEN: usize = 4;\n"
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀', 0x8847u16, 0x8864u16, PathError::ControlChar); }\n",
                encoding="utf-8",
            )

            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex11_file.write_text("pub fn rotl32(x: u32, n: u32) -> u32 { x.rotate_left(n) }\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            for vec in verify_course.EX11_HARDENING_PARITY_VECTORS:
                self.assertIn(vec, bad_errors[0])

    def test_exercise_ex10_nostd_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text('let bad = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = JwksResolveError::UnsupportedAlgorithm;\n"
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )

            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )

            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )

            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n"
                "pub const IPPROTO_AH: u8 = 51;\n"
                "pub const ETH_P_8021AD: u16 = 0x88A8;\n"
                "pub const ETH_P_QINQ1: u16 = 0x9100;\n"
                "pub const ETH_P_ARP: u16 = 0x0806;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "pub const ICMP_MIN_HLEN: usize = 4;\n"
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀', 0x8847u16, 0x8864u16, PathError::ControlChar); }\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Comment-only mentions of hardened XDP vectors must NOT satisfy parity
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n"
                "pub const IPPROTO_AH: u8 = 51;\n"
                "pub const ETH_P_8021AD: u16 = 0x88A8;\n"
                "// ETH_P_QINQ1 0x9100 ETH_P_ARP 0x8847 0x8864 TCP_MIN_HLEN UDP_MIN_HLEN ICMP_MIN_HLEN ARP_MIN_HLEN PathError::ControlChar\n"
                "/* ETH_P_QINQ1 0x9100 /* nested 0x8847 TCP_MIN_HLEN UDP_MIN_HLEN ARP_MIN_HLEN */ ICMP_MIN_HLEN PathError::ControlChar */\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀'); }\n",
                encoding="utf-8",
            )
            comment_only_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, comment_only_errors)
            self.assertEqual(len(comment_only_errors), 1, comment_only_errors)
            for vec in (
                "ETH_P_QINQ1",
                "0x9100",
                "ETH_P_ARP",
                "0x8847",
                "0x8864",
                "TCP_MIN_HLEN",
                "UDP_MIN_HLEN",
                "ICMP_MIN_HLEN",
                "ARP_MIN_HLEN",
                "PathError::ControlChar",
            ):
                self.assertIn(vec, comment_only_errors[0])

            ex10_file.write_text("pub struct FixedBuf<const N: usize>;\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            for pinned in ("IPPROTO_AH", "ETH_P_8021AD", "'🦀'", "FixedStr::<3>"):
                self.assertIn(pinned, verify_course.EX10_NOSTD_PARITY_VECTORS)
            for vec in verify_course.EX10_NOSTD_PARITY_VECTORS:
                self.assertIn(vec, bad_errors[0])

    def test_nearmiss_blocks_are_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cross_mark_block = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
// ❌ intentionally weak demo
use pasetors::ImplicitAssertion;
#[derive(serde::Deserialize)]
struct BadPayload { id: u64 }
if header.typ.as_deref() != Some("at+jwt") {}
let _v = Validation::new(Algorithm::RS256);
fn validate_fragment_graph() { fn dfs() {} }
/// `len.checked_mul(size_of::<T>()) <= Some(isize::MAX as usize)`
let _bad = len.checked_add(1) < Some(limit);
trait RevocationStore { fn is_revoked_at(&self, jti: &str, now: u64) -> bool; }
struct Claims { sub: String, aud: String, exp: usize, nbf: usize }
""",
            )
            compile_fail_block = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
use pasetors::{local, ImplicitAssertion};
#[derive(Serialize)]
struct BadPayload { id: u64 }
if header.typ.as_deref() != Some("at+jwt") {}
let _v = Validation::new(Algorithm::RS256);
fn validate_fragment_graph() { fn dfs() {} }
/// `len.checked_mul(size_of::<T>()) <= Some(isize::MAX as usize)`
let _bad = len.checked_sub(1) <= Some(limit);
trait RevocationStore { fn is_revoked_at(&self, jti: &str, now: u64) -> bool; }
struct Claims { sub: String, aud: String, exp: usize, nbf: usize }
""",
                info="rust,compile_fail",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(cross_mark_block, root, errors)
            verify_course.verify_security_drift_guardrails(compile_fail_block, root, errors)
            self.assertEqual(errors, [])

    def test_constant_time_helper_with_black_box_or_subtle_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            canonical_black_box = self._make_block(
                root,
                """
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}
""",
            )
            imported_black_box = self._make_block(
                root,
                """
use std::hint::black_box;
fn ct_eq_u64(a: u64, b: u64) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.to_le_bytes().iter().zip(b.to_le_bytes().iter()) {
        diff |= black_box(x ^ y);
    }
    black_box(diff) == 0
}
""",
            )
            subtle_helper = self._make_block(
                root,
                """
// [خارجي: يتطلب subtle]
use subtle::ConstantTimeEq;
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
""",
            )
            errors: list[str] = []
            for blk in (canonical_black_box, imported_black_box, subtle_helper):
                verify_course.verify_security_drift_guardrails(blk, root, errors)
            self.assertEqual(errors, [])

    def test_bare_xor_constant_time_helpers_fail_and_near_miss_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_cases = [
                (
                    "ct_eq",
                    """
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }
    diff == 0
}
""",
                ),
                (
                    "ct_eq_32",
                    """
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b.iter()).fold(0u8, |d, (&x, &y)| d | (x ^ y)) == 0
}
""",
                ),
                (
                    "ct_eq_u64",
                    """
use std::hint::black_box;
fn ct_eq_u64(a: u64, b: u64) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.to_le_bytes().iter().zip(b.to_le_bytes().iter()) { diff |= x ^ y; }
    diff == 0
}
fn main() { black_box(ct_eq_u64(1, 1)); }
""",
                ),
                (
                    "constant_time_eq",
                    """
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |d, (&x, &y)| d | (x ^ y)) == 0
}
""",
                ),
            ]
            for fn_name, code in bad_cases:
                with self.subTest(fn_name=fn_name):
                    errors: list[str] = []
                    verify_course.verify_security_drift_guardrails(
                        self._make_block(root, code), root, errors
                    )
                    self.assertEqual(len(errors), 1, f"expected 1 error for {fn_name}, got: {errors}")
                    self.assertIn(f"fn {fn_name}", errors[0])
                    self.assertIn("std::hint::black_box", errors[0])

            near_miss = self._make_block(
                root,
                """
// ❌ bare XOR without black_box
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |d, (&x, &y)| d | (x ^ y)) == 0
}
""",
            )
            compile_fail = self._make_block(
                root,
                """
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |d, (&x, &y)| d | (x ^ y)) == 0
}
""",
                info="rust,compile_fail",
            )
            exempt_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(near_miss, root, exempt_errors)
            verify_course.verify_security_drift_guardrails(compile_fail, root, exempt_errors)
            self.assertEqual(exempt_errors, [])

    def test_constant_time_helper_enforced_on_rs_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_rs = root / "examples" / "demo" / "src" / "lib.rs"
            bad_rs.parent.mkdir(parents=True, exist_ok=True)
            bad_text = (
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() { return false; }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            bad_rs.write_text(bad_text, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(bad_rs, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("examples/demo/src/lib.rs", bad_errors[0])
            self.assertIn("fn constant_time_eq", bad_errors[0])

            good_text = (
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() { return false; }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }\n"
                "    std::hint::black_box(diff) == 0\n"
                "}\n"
            )
            good_rs = root / "examples" / "demo" / "src" / "good.rs"
            good_rs.write_text(good_text, encoding="utf-8")
            good_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(good_rs, good_text, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_constant_time_helper_masks_nested_fn_bodies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "demo" / "src" / "nested.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            text = (
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    fn decoy(x: u8) -> u8 { std::hint::black_box(x) }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    let _ = decoy;\n"
                "    diff == 0\n"
                "}\n"
            )
            rs_file.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("fn constant_time_eq", errors[0])

    def test_constant_time_helper_test_and_stub_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-09" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            exempt_text = (
                'pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n'
                'pub fn ct_eq_alt(_a: &[u8], _b: &[u8]) -> bool { unimplemented!("later") }\n'
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                '    #[should_panic(expected = "bad [0]")]\n'
                "    fn ct_eq_matches_standard_equality() {\n"
                "        assert!(super::ct_eq(b\"a\", b\"a\"));\n"
                "    }\n"
                "}\n"
            )
            rs_file.write_text(exempt_text, encoding="utf-8")
            exempt_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, exempt_text, root, exempt_errors)
            self.assertEqual(exempt_errors, [])

            # String literal or comment mentioning `todo!(` / `unimplemented!(` must NOT exempt a bare-XOR helper.
            string_literal_text = (
                "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                '    let _hint = "todo!() unimplemented!()";\n'
                "    // todo!()\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, string_literal_text, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("fn ct_eq", bad_errors[0])

            # `#[cfg(test)]` or a prior `#[test]` function must NOT exempt a non-test helper.
            cfg_test_text = (
                "#[test]\n"
                "fn unrelated_test() {}\n"
                "#[cfg(test)]\n"
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            cfg_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, cfg_test_text, root, cfg_errors
            )
            self.assertEqual(len(cfg_errors), 1)
            self.assertIn("fn constant_time_eq", cfg_errors[0])

    def test_prefixed_constant_time_helper_requires_black_box_or_subtle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            unhardened_prefixed = (
                "fn lab_ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() {\n"
                "        return false;\n"
                "    }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) {\n"
                "        diff |= x ^ y;\n"
                "    }\n"
                "    diff == 0\n"
                "}\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, unhardened_prefixed, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("fn lab_ct_eq", bad_errors[0])

            hardened_and_test = (
                "fn lab_ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() {\n"
                "        return false;\n"
                "    }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) {\n"
                "        diff |= std::hint::black_box(x ^ y);\n"
                "    }\n"
                "    std::hint::black_box(diff) == 0\n"
                "}\n"
                "#[test]\n"
                "fn test_lab_ct_eq() {\n"
                "    assert!(lab_ct_eq(b\"ok\", b\"ok\"));\n"
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, hardened_and_test, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

    def test_level11_hardening_helpers_require_black_box_or_subtle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            # Unhardened verify_pinned_fingerprint, array_index_mask_nospec, and ct_lookup must fail
            unhardened = (
                "pub fn verify_pinned_fingerprint(a: &[u8], b: &[u8]) -> bool {\n"
                "    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0\n"
                "}\n"
                "pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {\n"
                "    !((index | size.wrapping_sub(1).wrapping_sub(index)) as isize >> (usize::BITS - 1)) as usize\n"
                "}\n"
                "pub fn ct_lookup(table: &[u8; 4], secret_idx: usize) -> u8 {\n"
                "    table[secret_idx & 3]\n"
                "}\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, unhardened, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(any("fn verify_pinned_fingerprint" in e for e in bad_errors))
            self.assertTrue(any("fn array_index_mask_nospec" in e for e in bad_errors))
            self.assertTrue(any("fn ct_lookup" in e for e in bad_errors))

            # Hardened implementations with black_box or subtle pass; verify_pinned_key stays unaffected
            hardened = (
                "use std::hint::black_box;\n"
                "use subtle::{ConditionallySelectable, ConstantTimeEq};\n"
                "pub fn verify_pinned_fingerprint(a: &[u8; 32], b: &[u8; 32]) -> bool {\n"
                "    bool::from(a.ct_eq(b))\n"
                "}\n"
                "pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {\n"
                "    let index = black_box(index);\n"
                "    let size = black_box(size);\n"
                "    !((index | size.wrapping_sub(1).wrapping_sub(index)) as isize >> (usize::BITS - 1)) as usize\n"
                "}\n"
                "pub fn ct_lookup(table: &[u8; 4], secret_idx: usize) -> u8 {\n"
                "    let mut out = 0u8;\n"
                "    for (i, &v) in table.iter().enumerate() {\n"
                "        out = u8::conditional_select(&out, &v, (i as u64).ct_eq(&(secret_idx as u64)));\n"
                "    }\n"
                "    out\n"
                "}\n"
                "fn verify_pinned_key(expected: &[u8; 4], received: &[u8; 4]) -> bool {\n"
                "    expected.iter().zip(received).fold(0u8, |acc, (&a, &b)| acc | (a ^ b)) == 0\n"
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, hardened, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            # Starter todo!() stubs remain exempt
            starter_stubs = (
                'pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n'
                'pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!("implement") }\n'
                'pub fn ct_lookup(_t: &[u8; 4], _idx: usize) -> u8 { todo!("implement") }\n'
            )
            stub_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, starter_stubs, root, stub_errors
            )
            self.assertEqual(stub_errors, [])

    def test_constant_time_helper_thin_wrapper_delegation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-09" / "src" / "wrap.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            valid_wrapper = (
                'pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n'
                "pub struct SecretBuf([u8; 4]);\n"
                "impl SecretBuf {\n"
                "    pub fn constant_time_eq(&self, other: &Self) -> bool {\n"
                "        ct_eq(&self.0, &other.0)\n"
                "    }\n"
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, valid_wrapper, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            # Missing in-file target helper must fail.
            missing_target = (
                "pub struct SecretBuf([u8; 4]);\n"
                "impl SecretBuf {\n"
                "    pub fn constant_time_eq(&self, other: &Self) -> bool {\n"
                "        ct_eq(&self.0, &other.0)\n"
                "    }\n"
                "}\n"
            )
            missing_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, missing_target, root, missing_errors
            )
            self.assertEqual(len(missing_errors), 1)
            self.assertIn("fn constant_time_eq", missing_errors[0])

            # Wrapper containing a raw XOR loop must fail even if it also calls an in-file helper.
            xor_wrapper = (
                'pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n'
                "pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    let _ = ct_eq(&[], &[]);\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            xor_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, xor_wrapper, root, xor_errors
            )
            self.assertEqual(len(xor_errors), 1)
            self.assertIn("fn constant_time_eq", xor_errors[0])

            # Lone self-recursive function must not self-exempt.
            self_rec = (
                "pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    constant_time_eq(a, b)\n"
                "}\n"
            )
            self_rec_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, self_rec, root, self_rec_errors
            )
            self.assertEqual(len(self_rec_errors), 1)
            self.assertIn("fn constant_time_eq", self_rec_errors[0])

    def test_ct_select_and_ct_swap_with_black_box_or_subtle_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            canonical_select = self._make_block(
                root,
                """
fn ct_select(cond: bool, a: u32, b: u32) -> u32 {
    let mask = 0u32.wrapping_sub(std::hint::black_box(cond as u32));
    (a & mask) | (b & !mask)
}
""",
            )
            imported_swap = self._make_block(
                root,
                """
use std::hint;
fn ct_swap_u64(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(hint::black_box(cond as u64));
    *a ^= diff;
    *b ^= diff;
}
""",
            )
            subtle_select_and_swap = self._make_block(
                root,
                """
// [خارجي: يتطلب subtle]
use subtle::{Choice, ConditionallySelectable};
fn ct_select_u32(cond: u8, a: u32, b: u32) -> u32 {
    u32::conditional_select(&b, &a, Choice::from(cond & 1))
}
fn ct_swap(cond: u8, a: &mut u64, b: &mut u64) {
    u64::conditional_swap(a, b, Choice::from(cond & 1));
}
""",
            )
            errors: list[str] = []
            for blk in (canonical_select, imported_swap, subtle_select_and_swap):
                verify_course.verify_security_drift_guardrails(blk, root, errors)
            self.assertEqual(errors, [])

    def test_bare_ct_select_and_ct_swap_fail_and_near_miss_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_cases = [
                (
                    "ct_select",
                    """
fn ct_select(cond: bool, a: u32, b: u32) -> u32 {
    let mask = 0u32.wrapping_sub(cond as u32);
    (a & mask) | (b & !mask)
}
""",
                ),
                (
                    "ct_select_u8",
                    """
fn ct_select_u8(choice: u8, a: u8, b: u8) -> u8 {
    let mask = 0u8.wrapping_sub(choice & 1);
    (a & mask) | (b & !mask)
}
""",
                ),
                (
                    "ct_swap",
                    """
fn ct_swap(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(cond as u64);
    *a ^= diff;
    *b ^= diff;
}
""",
                ),
                (
                    "ct_swap_u32",
                    """
use std::hint::black_box;
fn ct_swap_u32(cond: bool, a: &mut u32, b: &mut u32) {
    let diff = (*a ^ *b) & 0u32.wrapping_sub(cond as u32);
    *a ^= diff;
    *b ^= diff;
}
fn main() { let (mut x, mut y) = (1, 2); ct_swap_u32(black_box(true), &mut x, &mut y); }
""",
                ),
            ]
            for fn_name, code in bad_cases:
                with self.subTest(fn_name=fn_name):
                    errors: list[str] = []
                    verify_course.verify_security_drift_guardrails(
                        self._make_block(root, code), root, errors
                    )
                    self.assertEqual(len(errors), 1, f"expected 1 error for {fn_name}, got: {errors}")
                    self.assertIn(f"fn {fn_name}", errors[0])
                    self.assertIn("subtle::ConditionallySelectable", errors[0])

            near_miss = self._make_block(
                root,
                """
// ❌ bare ct_select without black_box
fn ct_select(cond: bool, a: u32, b: u32) -> u32 {
    let mask = 0u32.wrapping_sub(cond as u32);
    (a & mask) | (b & !mask)
}
""",
            )
            compile_fail = self._make_block(
                root,
                """
fn ct_swap(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(cond as u64);
    *a ^= diff;
    *b ^= diff;
}
""",
                info="rust,compile_fail",
            )
            exempt_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(near_miss, root, exempt_errors)
            verify_course.verify_security_drift_guardrails(compile_fail, root, exempt_errors)
            self.assertEqual(exempt_errors, [])

    def test_duplicate_ct_eq_definitions_per_lesson_rejected_and_single_or_nearmiss_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "03-demo.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)

            good_ct_eq = (
                "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() { return false; }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }\n"
                "    std::hint::black_box(diff) == 0\n"
                "}\n"
            )
            good_constant_time_eq = (
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() { return false; }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }\n"
                "    std::hint::black_box(diff) == 0\n"
                "}\n"
            )
            near_miss_ct_eq = "// ❌ near-miss\n" + good_ct_eq

            # Single positive definition + near-miss definition -> passes
            blocks_ok = [
                verify_course.CodeBlock(lesson, 10, 3, "rust", good_ct_eq),
                verify_course.CodeBlock(lesson, 30, 3, "rust", near_miss_ct_eq),
                verify_course.CodeBlock(lesson, 50, 3, "rust,compile_fail", good_constant_time_eq),
            ]
            ok_errors: list[str] = []
            verify_course.verify_duplicate_ct_eq_definitions(lesson, blocks_ok, root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Duplicate `fn ct_eq` across two positive blocks -> fails
            blocks_dup_same = [
                verify_course.CodeBlock(lesson, 10, 3, "rust", good_ct_eq),
                verify_course.CodeBlock(lesson, 40, 3, "rust", good_ct_eq),
            ]
            dup_same_errors: list[str] = []
            verify_course.verify_duplicate_ct_eq_definitions(
                lesson, blocks_dup_same, root, dup_same_errors
            )
            self.assertEqual(len(dup_same_errors), 1)
            self.assertIn("level-06-web-and-application-security/03-demo.md", dup_same_errors[0])
            self.assertIn("2 times", dup_same_errors[0])
            self.assertIn("`fn ct_eq` (line 10)", dup_same_errors[0])
            self.assertIn("`fn ct_eq` (line 40)", dup_same_errors[0])

            # `fn ct_eq` + `fn constant_time_eq` across positive blocks -> fails
            blocks_dup_mixed = [
                verify_course.CodeBlock(lesson, 12, 3, "rust", good_ct_eq),
                verify_course.CodeBlock(lesson, 55, 3, "rust", good_constant_time_eq),
            ]
            dup_mixed_errors: list[str] = []
            verify_course.verify_duplicate_ct_eq_definitions(
                lesson, blocks_dup_mixed, root, dup_mixed_errors
            )
            self.assertEqual(len(dup_mixed_errors), 1)
            self.assertIn("`fn ct_eq` (line 12)", dup_mixed_errors[0])
            self.assertIn("`fn constant_time_eq` (line 55)", dup_mixed_errors[0])

    def test_constant_time_helper_hint_mod_and_subtle_glob_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "demo" / "src" / "imports.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            valid_cases = [
                (
                    "std_hint_mod",
                    "use std::hint;\n"
                    "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                    "    let mut diff = 0u8;\n"
                    "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= hint::black_box(x ^ y); }\n"
                    "    hint::black_box(diff) == 0\n"
                    "}\n",
                ),
                (
                    "core_hint_mod",
                    "use core::hint;\n"
                    "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                    "    let mut diff = 0u8;\n"
                    "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= hint::black_box(x ^ y); }\n"
                    "    hint::black_box(diff) == 0\n"
                    "}\n",
                ),
                (
                    "subtle_glob",
                    "use subtle::*;\n"
                    "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                    "    bool::from(a.ct_eq(b))\n"
                    "}\n",
                ),
            ]
            for name, text in valid_cases:
                with self.subTest(case=name):
                    errors: list[str] = []
                    verify_course.verify_rust_file_security_drift_guardrails(
                        rs_file, text, root, errors
                    )
                    self.assertEqual(errors, [])

            # `hint::black_box(` without `use std::hint;` / `use core::hint;` must fail.
            no_import = (
                "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= hint::black_box(x ^ y); }\n"
                "    hint::black_box(diff) == 0\n"
                "}\n"
            )
            no_import_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, no_import, root, no_import_errors
            )
            self.assertEqual(len(no_import_errors), 1)
            self.assertIn("fn ct_eq", no_import_errors[0])



class TestRustFileSecurityDriftGuardrails(unittest.TestCase):
    def test_rs_file_detects_non_jwt_and_jwt_security_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_rs = root / "examples" / "level-06-web-security" / "src" / "bad.rs"
            bad_rs.parent.mkdir(parents=True, exist_ok=True)
            text = """
use pasetors::ImplicitAssertion;
pub fn check(header_typ: Option<&str>, len: usize, limit: usize) {
    let mut v = Validation::new(Algorithm::RS256);
    v.leeway = 60;
    if header.typ.as_deref() != Some("at+jwt") {}
    let _ = len.checked_mul(8) <= Some(limit);
}
fn validate_fragment_graph() {
    fn dfs() {}
    dfs();
}
trait RevocationStore {
    fn is_revoked_at(&self, jti: &str, now: u64) -> bool;
}
struct Claims {
    sub: String,
    aud: String,
    exp: usize,
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(bad_rs, text, root, errors)
            self.assertTrue(any("leeway = 60" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))
            self.assertTrue(any("nbf >= exp" in e for e in errors))
            self.assertTrue(any("bounded token lifetime" in e for e in errors))
            self.assertTrue(any("header.typ" in e for e in errors))
            self.assertTrue(any("validate_fragment_graph" in e for e in errors))
            self.assertTrue(any("checked_mul" in e for e in errors))
            self.assertTrue(any("pasetors::ImplicitAssertion" in e for e in errors))
            self.assertTrue(any("retention_leeway_secs" in e for e in errors))
            self.assertTrue(any("Audience" in e for e in errors))
            self.assertTrue(any("u64" in e for e in errors))

    def test_rs_file_exempts_compile_fail_doctests_and_tagged_lines_without_masking_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-06-web-security" / "src" / "auth.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            exempt_only = """
/// ```compile_fail
/// // ❌ intentional compile_fail doctest
/// let _v = Validation::new(Algorithm::RS256);
/// let _ = len.checked_mul(8) <= Some(limit);
/// ```
pub fn safe_fn(len: usize, limit: usize) -> bool {
    let _neg_test = len.checked_add(1) < Some(limit); // security-drift-lint: allow
    let _neg_test2 = header.typ.as_deref() == Some("at+jwt"); // ❌ intentional negative vector
    len.checked_mul(8).is_some_and(|v| v <= limit)
}
"""
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, exempt_only, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            # A compile_fail doctest with `// ❌` must NOT mask a real regression elsewhere in the file.
            mixed = exempt_only + '\npub fn real_bug() { if header.typ.as_deref() != Some("at+jwt") {} }\n'
            mixed_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, mixed, root, mixed_errors
            )
            self.assertEqual(len(mixed_errors), 1)
            self.assertIn("header.typ", mixed_errors[0])

            # Trybuild tests/ui compile-fail fixtures are exempt.
            ui_fixture = root / "examples" / "level-03-derive" / "tests" / "ui" / "bad.rs"
            ui_fixture.parent.mkdir(parents=True, exist_ok=True)
            ui_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ui_fixture, 'fn main() { let _ = Validation::new(Algorithm::RS256); }\n', root, ui_errors
            )
            self.assertEqual(ui_errors, [])

    def test_rs_file_scopes_jwt_validation_per_function_without_sibling_masking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "auth.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            text = """
pub fn compliant_verify(now: u64, nbf: u64, exp: u64) {
    let mut v = Validation::new(Algorithm::RS256);
    v.leeway = 30;
    v.validate_nbf = true;
    if nbf >= exp || exp.saturating_sub(now) > 3600 {
        return;
    }
}

pub fn insecure_sibling() {
    let _v = Validation::new(Algorithm::RS256);
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(all("insecure_sibling" in e for e in errors))
            self.assertTrue(any("leeway" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))
            self.assertTrue(any("nbf >= exp" in e for e in errors))
            self.assertTrue(any("bounded token lifetime" in e for e in errors))

    def test_rs_file_url_literals_before_validation_new_are_not_truncated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "urls.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            text = (
                'pub fn bad_std_str() { let _iss = "https://auth.example.com"; let _v = Validation::new(Algorithm::RS256); }\n'
                'pub fn bad_raw_str() { let _iss = r#"https://auth.example.com"#; let _v = Validation::new(Algorithm::RS256); }\n'
            )
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertTrue(any("bad_std_str" in e and "leeway" in e for e in errors))
            self.assertTrue(any("bad_raw_str" in e and "leeway" in e for e in errors))

    def test_bare_top_level_snippet_without_fn_still_enforces_jwt_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "03-auth.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=10,
                fence_len=3,
                info="rust",
                body='let _iss = "https://issuer.example"; let _v = Validation::new(Algorithm::RS256);\n',
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(any("leeway" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))

    def test_rs_file_compliant_nested_fn_does_not_mask_unhardened_outer_fn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "nested_auth.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            text = """
pub fn outer_unhardened() {
    fn inner_compliant(now: u64, nbf: u64, exp: u64) {
        let mut v = Validation::new(Algorithm::RS256);
        v.leeway = 30;
        v.validate_nbf = true;
        if nbf >= exp || exp.saturating_sub(now) > 3600 {
            return;
        }
    }
    let _v = Validation::new(Algorithm::RS256);
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(all("outer_unhardened" in e for e in errors))
            self.assertFalse(any("inner_compliant" in e for e in errors))
            self.assertTrue(any("leeway" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))
            self.assertTrue(any("nbf >= exp" in e for e in errors))
            self.assertTrue(any("bounded token lifetime" in e for e in errors))

    def test_rs_file_rejects_pub_fields_on_from_request_parts_and_security_tuple_structs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "extractors.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            bad_text = """
pub struct AuthenticatedUser(pub JwtClaims);

impl FromRequestParts<Arc<AppState>> for AuthenticatedUser {
    type Rejection = StatusCode;
}

pub struct SessionActor {
    pub user_id: u64,
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for SessionActor {
    type Rejection = StatusCode;
}

pub struct VerifiedToken(pub String);
pub struct ValidatedOrigin(pub String);
pub struct AuthorizedScope(pub String);
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, bad_text, root, errors)
            self.assertEqual(len(errors), 5)
            self.assertTrue(any("`AuthenticatedUser`" in e and "FromRequestParts" in e for e in errors))
            self.assertTrue(any("`SessionActor`" in e and "FromRequestParts" in e for e in errors))
            self.assertTrue(any("`VerifiedToken`" in e and "public security struct" in e for e in errors))
            self.assertTrue(any("`ValidatedOrigin`" in e and "public security struct" in e for e in errors))
            self.assertTrue(any("`AuthorizedScope`" in e and "public security struct" in e for e in errors))

            bad_named_text = """
pub struct VerifiedApiKey<'a> {
    pub key_id: &'a str,
    pub scopes: Vec<String>,
}

pub struct VerifiedGatewayRequest<'a> {
    pub tenant: &'a str,
}
"""
            named_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, bad_named_text, root, named_errors
            )
            self.assertEqual(len(named_errors), 2)
            self.assertTrue(any("`VerifiedApiKey`" in e and "public security struct" in e for e in named_errors))
            self.assertTrue(any("`VerifiedGatewayRequest`" in e and "public security struct" in e for e in named_errors))

    def test_rs_file_allows_private_extractors_non_extractor_results_and_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "safe_extractors.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            good_text = """
/// ```compile_fail,E0451
/// pub struct AuthenticatedForged(pub String);
/// ```
pub struct AuthenticatedUser(JwtClaims);

impl FromRequestParts<Arc<AppState>> for AuthenticatedUser {
    type Rejection = StatusCode;
}

struct LocalActor {
    user_id: u64,
}

impl<S: Send + Sync> FromRequestParts<S> for LocalActor {
    type Rejection = StatusCode;
}

pub struct Verified(());
pub struct VerifiedOrigin(String);

pub struct VerifiedApiKey<'a> {
    key_id: &'a str,
    scopes: Vec<String>,
}

pub struct VerifiedGatewayRequest<'a> {
    tenant: &'a str,
}

pub struct VerifiedExemptTuple(pub String); // security-drift-lint: allow

pub struct ExemptExtractor {
    pub claims: JwtClaims, // security-drift-lint: allow
}

impl FromRequestParts<Arc<AppState>> for ExemptExtractor {
    type Rejection = StatusCode;
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, good_text, root, errors)
            self.assertEqual(errors, [])

    def test_rs_file_security_drift_rejects_expected_secret_unauth_role_and_session_refcell_audit(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-02-auth-fsm" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            bad_text = """
use std::cell::RefCell;
use std::marker::PhantomData;

pub struct Session<S> {
    user_id: u64,
    audit_log: RefCell<Vec<String>>,
    _state: PhantomData<fn() -> S>,
}

impl Session<Unauthenticated> {
    pub fn new(user_id: u64, role: Role) -> Self {
        todo!()
    }

    pub fn authenticate(self, token: &str, expected_token: &str) -> Result<Session<Authenticated>, ()> {
        todo!()
    }
}

pub fn verify_api_key(presented: &[u8], expected_secret: &[u8]) -> bool {
    false
}
"""
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, bad_text, root, bad_errors)
            self.assertTrue(any("expected_token" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("expected_secret" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("Session::new" in e and "Role" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("RefCell<Vec<String>>" in e and "Session" in e for e in bad_errors), bad_errors)

            good_text = """
use std::cell::RefCell;
use std::marker::PhantomData;

pub struct AuditLog {
    entries: RefCell<Vec<String>>,
}

pub struct Session<S> {
    user_id: u64,
    _state: PhantomData<fn() -> S>,
}

impl Session<Unauthenticated> {
    pub fn new(user_id: u64, audit: &dyn AuditSink) -> Self {
        todo!()
    }

    pub fn authenticate(self, verifier: &impl CredentialVerifier, token: &[u8], audit: &dyn AuditSink) -> Result<Session<Authenticated>, ()> {
        todo!()
    }
}

pub fn verify_demo(token: &str, expected_token: &str) -> bool { // security-drift-lint: allow
    false
}
"""
            good_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, good_text, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_rs_file_rejects_public_actor_fields_and_unauthenticated_role_constructors(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-06-web-security" / "src" / "access.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            bad_text = """
pub struct Actor {
    pub tenant_id: u64,
    pub role: Role,
}

impl Actor {
    pub fn new(tenant_id: u64, role: Role) -> Self {
        Self { tenant_id, role }
    }
}

pub struct ActorContext<'a> {
    pub actor_id: Option<&'a str>,
    pub role: ActorRole,
}

impl<'a> ActorContext<'a> {
    pub fn try_new(actor_id: &'a str, role: ActorRole) -> Result<Self, ()> {
        Ok(Self { actor_id: Some(actor_id), role })
    }

    pub fn member(actor_id: &'a str) -> Result<Self, ()> {
        Self::try_new(actor_id, ActorRole::Member)
    }

    pub fn admin(actor_id: &'a str) -> Result<Self, ()> {
        Self::try_new(actor_id, ActorRole::Admin)
    }
}
"""
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, bad_text, root, bad_errors
            )
            self.assertTrue(
                any("`Actor`" in e and "public security struct" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("`ActorContext`" in e and "public security struct" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("Actor::new" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ActorContext::try_new" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ActorContext::member" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ActorContext::admin" in e for e in bad_errors),
                bad_errors,
            )

            good_text = """
/// ```compile_fail,E0451
/// pub struct Actor { pub role: Role }
/// ```
pub struct Actor {
    tenant_id: u64,
    user_id: u64,
    role: Role,
}

impl Actor {
    pub fn authenticate(session_token: &str, verifier: &impl SessionVerifier) -> Result<Self, ()> {
        verifier.verify_session(session_token)
    }

    pub const fn role(&self) -> Role {
        self.role
    }
}

pub struct ActorContext<'a> {
    actor_id: Option<&'a str>,
    role: ActorRole,
}

impl<'a> ActorContext<'a> {
    pub const fn anonymous() -> Self {
        Self { actor_id: None, role: ActorRole::Anonymous }
    }

    pub fn authenticate(session_token: &str, verifier: &'a impl SessionVerifier) -> Result<Self, ()> {
        verifier.verify_actor(session_token)
    }

    pub const fn role(&self) -> ActorRole {
        self.role
    }

    pub const fn is_admin(&self) -> bool {
        matches!(self.role, ActorRole::Admin)
    }
}
"""
            good_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, good_text, root, good_errors
            )
            self.assertEqual(good_errors, [])

    def test_rejects_caller_supplied_scope_slice_params_in_lessons_examples_and_exercises(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            def make_block(body: str, info: str = "rust,ignore") -> verify_course.CodeBlock:
                lesson = root / "level-05-web-and-databases" / "01c-graphql-in-rust-and-security.md"
                lesson.parent.mkdir(parents=True, exist_ok=True)
                return verify_course.CodeBlock(
                    file_path=lesson,
                    line_no=20,
                    fence_len=3,
                    info=info,
                    body=body,
                )

            # 1. Negative cases in examples/ and exercises/ `.rs` files
            bad_rs = """
pub fn authorize_field_with_scopes(
    field: &str,
    caller_scopes: &[&str],
) -> Result<(), ()> {
    let _ = (field, caller_scopes);
    Ok(())
}

pub fn require_field_scope(
    _field: &str,
    _required_scope: &str,
    _caller_scopes: &[&str],
) -> Result<(), ()> {
    Ok(())
}

pub fn authorize_admin(user_scopes: &[String], permissions: Vec<String>) -> bool {
    !user_scopes.is_empty() && !permissions.is_empty()
}

pub fn require_admin_scope<'a>(grants: &'a [&'a str]) -> bool {
    !grants.is_empty()
}
"""
            for rel in (
                "examples/graphql-guard-primitives/src/authz.rs",
                "exercises/ex-05-web-db/src/graphql_guard.rs",
            ):
                rs_file = root / rel
                rs_file.parent.mkdir(parents=True, exist_ok=True)
                errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, bad_rs, root, errors
                )
                self.assertTrue(
                    any("`authorize_field_with_scopes`" in e and "`caller_scopes`" in e for e in errors),
                    errors,
                )
                self.assertTrue(
                    any("`require_field_scope`" in e and "`_caller_scopes`" in e for e in errors),
                    errors,
                )
                self.assertTrue(
                    any("`authorize_admin`" in e and "`user_scopes`" in e for e in errors),
                    errors,
                )
                self.assertTrue(
                    any("`authorize_admin`" in e and "`permissions`" in e for e in errors),
                    errors,
                )
                self.assertTrue(
                    any("`require_admin_scope`" in e and "`grants`" in e for e in errors),
                    errors,
                )

            # 2. Negative case in a positive lesson markdown block
            bad_block = make_block(
                "pub fn require_field_scope(field: &str, scopes: &[&str]) -> bool {\n"
                "    !field.is_empty() && !scopes.is_empty()\n"
                "}\n",
            )
            block_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(bad_block, root, block_errors)
            self.assertEqual(len(block_errors), 1, block_errors)
            self.assertIn("`require_field_scope`", block_errors[0])
            self.assertIn("`scopes`", block_errors[0])

            # 3. Positive case: sealed ActorContext parameter passes cleanly
            good_rs = """
pub fn authorize_field(
    type_name: &str,
    field_name: &str,
    actor: &ActorContext<'_>,
) -> Result<(), ()> {
    let _ = (type_name, field_name, actor);
    Ok(())
}

pub fn require_field_scope(
    field: &str,
    required_scope: &str,
    actor: &ActorContext<'_>,
) -> Result<(), ()> {
    let _ = (field, required_scope, actor);
    Ok(())
}
"""
            good_rs_file = root / "examples" / "graphql-guard-primitives" / "src" / "authz.rs"
            good_rs_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                good_rs_file, good_rs, root, good_rs_errors
            )
            self.assertEqual(good_rs_errors, [])

            good_block = make_block(good_rs)
            good_block_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, good_block_errors)
            self.assertEqual(good_block_errors, [])

            # 4. Exemptions preserved: `// ❌`, `compile_fail`, `tests/ui/`, and `// security-drift-lint: allow`
            near_miss_block = make_block(
                "// ❌ intentional vulnerable demo\n"
                "pub fn require_field_scope(field: &str, caller_scopes: &[&str]) -> bool {\n"
                "    !field.is_empty() && !caller_scopes.is_empty()\n"
                "}\n",
            )
            compile_fail_block = make_block(
                "pub fn require_field_scope(field: &str, caller_scopes: &[&str]) -> bool { false }\n",
                info="rust,compile_fail",
            )
            exempt_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(near_miss_block, root, exempt_errors)
            verify_course.verify_security_drift_guardrails(compile_fail_block, root, exempt_errors)
            self.assertEqual(exempt_errors, [])

            ui_file = root / "examples" / "demo" / "tests" / "ui" / "forged_scopes.rs"
            ui_file.parent.mkdir(parents=True, exist_ok=True)
            verify_course.verify_rust_file_security_drift_guardrails(
                ui_file, bad_rs, root, exempt_errors
            )
            allow_rs = (
                "pub fn require_field_scope(\n"
                "    field: &str,\n"
                "    caller_scopes: &[&str], // security-drift-lint: allow\n"
                ") -> bool { !field.is_empty() && !caller_scopes.is_empty() }\n"
            )
            verify_course.verify_rust_file_security_drift_guardrails(
                good_rs_file, allow_rs, root, exempt_errors
            )
            self.assertEqual(exempt_errors, [])

    def test_typestate_structural_sealed_traits_reject_custom_and_arbitrary_unit_markers(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-09-crypto-pqc" / "src" / "custom_sealed.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            bad_custom_sealed = """
use std::marker::PhantomData;

mod sealed {
    pub trait SealedSessionState {}
    pub trait ArbitraryDomainMarker {}
}

pub trait SessionState: sealed::SealedSessionState {}
pub trait KeyDomain: sealed::ArbitraryDomainMarker {}

pub struct Active;
pub struct Hs256Domain;

impl sealed::SealedSessionState for Active {}
impl sealed::ArbitraryDomainMarker for Hs256Domain {}

pub struct SessionKey<S: SessionState> {
    _state: PhantomData<fn() -> S>,
}
"""
            bad_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, bad_custom_sealed, root, bad_errors
            )
            self.assertTrue(any("'Active'" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("'Hs256Domain'" in e for e in bad_errors), bad_errors)

            good_custom_sealed = bad_custom_sealed.replace(
                "pub struct Active;", "pub struct Active(());"
            ).replace("pub struct Hs256Domain;", "pub struct Hs256Domain(());")
            good_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, good_custom_sealed, root, good_errors
            )
            self.assertEqual(good_errors, [])

    def test_rs_file_masks_string_decoys_while_preserving_at_jwt_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-06-web-security" / "src" / "masked.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            safe_with_decoys = (
                "pub fn test_fixture() -> &'static str {\n"
                '    let _ = "use pasetors::ImplicitAssertion;";\n'
                '    let _ = r#"trait RevocationStore { fn is_revoked_at(&self) -> bool; }"#;\n'
                '    let _ = "pub struct VerifiedToken(pub String);";\n'
                '    /* if header.typ.as_deref() != Some("at+jwt") {} */\n'
                '    "ok"\n'
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, safe_with_decoys, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            with_real_at_jwt = (
                safe_with_decoys
                + '\npub fn bad_typ(header_typ: Option<&str>) -> bool { header.typ.as_deref() == Some("at+jwt") }\n'
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, with_real_at_jwt, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("header.typ", bad_errors[0])



class TestRecursiveFailClosedExerciseSecurityParity(unittest.TestCase):
    def test_recursive_submodules_satisfy_exercise_security_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex06_nested = root / "exercises" / "ex-06-web-security" / "src" / "cors" / "ports.rs"
            ex06_nested.parent.mkdir(parents=True, exist_ok=True)
            ex06_nested.write_text('let _ = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_jwks = root / "exercises" / "ex-05-web-db" / "src" / "auth" / "jwks.rs"
            ex05_jwks.parent.mkdir(parents=True, exist_ok=True)
            ex05_jwks.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n',
                encoding="utf-8",
            )
            ex05_jwt = root / "exercises" / "ex-05-web-db" / "src" / "auth" / "jwt.rs"
            ex05_jwt.write_text(
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )

            ex09_nested = root / "exercises" / "ex-09-constant-time" / "src" / "tokens" / "jwt.rs"
            ex09_nested.parent.mkdir(parents=True, exist_ok=True)
            ex09_nested.write_text(
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n",
                encoding="utf-8",
            )

            ex10_nested = root / "exercises" / "ex-10-nostd-mmio" / "src" / "nostd" / "mod.rs"
            ex10_nested.parent.mkdir(parents=True, exist_ok=True)
            ex10_nested.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n"
                "pub const IPPROTO_AH: u8 = 51;\n"
                "pub const ETH_P_8021AD: u16 = 0x88A8;\n"
                "pub const ETH_P_QINQ1: u16 = 0x9100;\n"
                "pub const ETH_P_ARP: u16 = 0x0806;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "pub const ICMP_MIN_HLEN: usize = 4;\n"
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀', 0x8847u16, 0x8864u16, PathError::ControlChar); }\n",
                encoding="utf-8",
            )

            ex11_nested = root / "exercises" / "ex-11-hardening" / "src" / "hardening" / "mod.rs"
            ex11_nested.parent.mkdir(parents=True, exist_ok=True)
            ex11_nested.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, errors)
            self.assertEqual(errors, [])

    def test_missing_or_empty_exercise_src_dirs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, errors)
            self.assertEqual(len(errors), 5)
            self.assertTrue(any("ex-06-web-security/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-05-web-db/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-09-constant-time/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-10-nostd-mmio/src" in e and "missing" in e for e in errors))
            self.assertTrue(any("ex-11-hardening/src" in e and "missing" in e for e in errors))

            # Empty src dirs (no .rs files) also fail closed.
            (root / "exercises" / "ex-06-web-security" / "src").mkdir(parents=True, exist_ok=True)
            (root / "exercises" / "ex-09-constant-time" / "src").mkdir(parents=True, exist_ok=True)
            (root / "exercises" / "ex-10-nostd-mmio" / "src").mkdir(parents=True, exist_ok=True)
            (root / "exercises" / "ex-11-hardening" / "src").mkdir(parents=True, exist_ok=True)
            empty_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, empty_errors)
            self.assertEqual(len(empty_errors), 5)
            self.assertTrue(any("ex-06-web-security/src" in e for e in empty_errors))
            self.assertTrue(any("ex-09-constant-time/src" in e for e in empty_errors))
            self.assertTrue(any("ex-10-nostd-mmio/src" in e for e in empty_errors))
            self.assertTrue(any("ex-11-hardening/src" in e for e in empty_errors))



class TestRustFileTypestateCompliance(unittest.TestCase):
    def test_compliant_crate_file_passes_without_inline_mod_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-02-auth-fsm" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            code = """
use std::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait State: sealed::Sealed {}
pub struct Locked(());
pub struct Unlocked(());
impl sealed::Sealed for Locked {}
impl sealed::Sealed for Unlocked {}
impl State for Locked {}
impl State for Unlocked {}
pub struct Door<S: State> {
    id: u64,
    _state: PhantomData<fn() -> S>,
}
impl Door<Locked> {
    pub fn unlock(self) -> Door<Unlocked> {
        Door { id: self.id, _state: PhantomData }
    }
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, code, root, errors)
            self.assertEqual(errors, [])

    def test_crate_file_rejects_pub_fields_bare_phantom_and_unsealed_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-02-typestate" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            bad_code = """
use std::marker::PhantomData;
pub struct Locked;
pub struct Unlocked;
pub struct Door<S> {
    pub id: u64,
    _state: PhantomData<S>,
}
impl Door<Locked> {
    pub fn unlock(self) -> Door<Unlocked> {
        Door { id: self.id, _state: PhantomData }
    }
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, bad_code, root, errors)
            self.assertEqual(len(errors), 3)
            self.assertTrue(any("must not expose `pub` fields" in e for e in errors))
            self.assertTrue(any("PhantomData<S>" in e for e in errors))
            self.assertTrue(any("`mod sealed` state trait" in e for e in errors))

    def test_crate_file_preserves_ui_and_allow_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_code = "pub struct A; pub struct B; pub struct M<S> { pub x: u8, _s: PhantomData<S> } impl M<A> {}\n"

            ui_file = root / "examples" / "level-03-derive" / "tests" / "ui" / "fail.rs"
            ui_file.parent.mkdir(parents=True)
            ui_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(ui_file, bad_code, root, ui_errors)
            self.assertEqual(ui_errors, [])

            allow_file = root / "examples" / "demo" / "src" / "lib.rs"
            allow_file.parent.mkdir(parents=True)
            allow_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                allow_file, f"// typestate-lint: allow-file\n{bad_code}", root, allow_errors
            )
            self.assertEqual(allow_errors, [])

            doc_only = (
                "/// ```compile_fail\n"
                "/// pub struct M<S> { pub x: u8, _s: PhantomData<S> }\n"
                "/// impl M<A> {}\n"
                "/// ```\n"
                "pub fn ok() {}\n"
            )
            doc_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(allow_file, doc_only, root, doc_errors)
            self.assertEqual(doc_errors, [])

    def test_crate_file_single_line_allow_does_not_exempt_other_unhardened_structs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-02-auth-fsm" / "src" / "mixed.rs"
            rs_file.parent.mkdir(parents=True)
            mixed_code = """
use std::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait State: sealed::Sealed {}
pub struct Locked(());
pub struct Unlocked(());
impl sealed::Sealed for Locked {}
impl sealed::Sealed for Unlocked {}
impl State for Locked {}
impl State for Unlocked {}
pub struct ExemptedDoor<S: State> {
    pub id: u64, // typestate-lint: allow
    _state: PhantomData<fn() -> S>,
}
pub struct UnhardenedDoor<S> {
    pub id: u64,
    _state: PhantomData<S>,
}
impl UnhardenedDoor<Locked> {
    pub fn unlock(self) -> UnhardenedDoor<Unlocked> {
        UnhardenedDoor { id: self.id, _state: PhantomData }
    }
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, mixed_code, root, errors)
            self.assertEqual(len(errors), 3)
            self.assertTrue(all("UnhardenedDoor" in e for e in errors))
            self.assertFalse(any("ExemptedDoor" in e for e in errors))
            self.assertTrue(any("must not expose `pub` fields" in e for e in errors))
            self.assertTrue(any("PhantomData<S>" in e for e in errors))
            self.assertTrue(any("`mod sealed` state trait" in e for e in errors))

            allow_file_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, f"// typestate-lint: allow-file\n{mixed_code}", root, allow_file_errors
            )
            self.assertEqual(allow_file_errors, [])

    def test_crate_file_ignores_marker_literals_and_rejects_block_comment_sealed_and_real_markers(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-02-typestate" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            code_with_literals = """
use std::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait State: sealed::Sealed {}
pub struct Locked(());
pub struct Unlocked(());
impl sealed::Sealed for Locked {}
impl sealed::Sealed for Unlocked {}
impl State for Locked {}
impl State for Unlocked {}
pub struct Door<'a, S: State> {
    label: &'a str,
    _state: PhantomData<fn() -> S>,
}
impl<'a> Door<'a, Locked> {
    pub fn check_fixtures() {
        let _s = "pub struct Unlocked(pub ());";
        let _r = r#"pub struct Locked;"#;
        let _b = b"pub struct Unlocked {}";
        let _br = br#"pub struct Locked();"#;
        let _c = c"pub struct Unlocked(pub ());";
        let _cr = cr#"pub struct Locked;"#;
        let _open = '{';
        let _close = '}';
    }
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, code_with_literals, root, errors
            )
            self.assertEqual(errors, [])

            # Block-commented `mod sealed` decoy must fail.
            block_comment_sealed = code_with_literals.replace(
                "mod sealed { pub trait Sealed {} }",
                "/* mod sealed { pub trait Sealed {} } */",
                1,
            )
            decoy_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, block_comment_sealed, root, decoy_errors
            )
            self.assertTrue(
                any("`mod sealed`" in e and "Door" in e for e in decoy_errors),
                decoy_errors,
            )

            # Real regression outside string literals must still fail.
            real_bad = code_with_literals.replace(
                "pub struct Unlocked(());", "pub struct Unlocked(pub ());", 1
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_file, real_bad, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("Unlocked", bad_errors[0])



class TestUnsafeCodeGovernance(unittest.TestCase):
    def test_rejects_warn_level_unsafe_op_and_missing_undocumented_unsafe_blocks(self) -> None:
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
                'unsafe_op_in_unsafe_fn = "warn"\n\n'
                '[workspace.lints.clippy]\n'
                'undocumented_unsafe_blocks = "warn"\n',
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
            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(
                any("unsafe_op_in_unsafe_fn" in e and "found 'warn'" in e for e in errors)
            )
            self.assertTrue(
                any("undocumented_unsafe_blocks" in e and "found 'warn'" in e for e in errors)
            )

    def test_enforces_forbid_unsafe_code_on_pure_safe_roots_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Pure-safe crate missing #![forbid(unsafe_code)]
            (root / "examples" / "level-03-cli" / "src").mkdir(parents=True)
            (root / "examples" / "level-03-cli" / "src" / "main.rs").write_text(
                "fn main() {}\n",
                encoding="utf-8",
            )
            # Pure-safe crate with #![forbid(unsafe_code)]
            (root / "examples" / "level-03-core-lib" / "src").mkdir(parents=True)
            (root / "examples" / "level-03-core-lib" / "src" / "lib.rs").write_text(
                "#![forbid(unsafe_code)]\npub fn ok() {}\n",
                encoding="utf-8",
            )
            # Allowlisted unsafe crate without #![forbid(unsafe_code)]
            (root / "examples" / "level-04-loom" / "src").mkdir(parents=True)
            (root / "examples" / "level-04-loom" / "src" / "lib.rs").write_text(
                "pub fn ok() {}\n",
                encoding="utf-8",
            )
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\n'
                'members = ["level-03-cli", "level-03-core-lib", "level-04-loom"]\n',
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("examples/level-03-cli/src/main.rs", errors[0])
            self.assertIn("#![forbid(unsafe_code)]", errors[0])

    def test_enforces_safety_comments_in_inactive_cfg_blocks_and_exempts_drills(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            loom_src = root / "examples" / "level-04-loom" / "src"
            loom_src.mkdir(parents=True)
            (loom_src / "lib.rs").write_text(
                "#[cfg(target_arch = \"aarch64\")]\n"
                "pub fn neon_bad(p: *const u8) -> u8 {\n"
                "    unsafe { *p }\n"
                "}\n\n"
                "#[cfg(loom)]\n"
                "pub fn loom_good(p: *const u8) -> u8 {\n"
                "    // SAFETY: pointer is valid for read.\n"
                "    unsafe { *p }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                encoding="utf-8",
            )

            drills_dir = root / "exercises" / "ex-07-unsafe-ffi" / "drills"
            drills_dir.mkdir(parents=True)
            (drills_dir / "bad_fixture.rs").write_text(
                "fn drill(p: *const u8) -> u8 { unsafe { *p } }\n",
                encoding="utf-8",
            )
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-07-unsafe-ffi"]\n',
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("examples/level-04-loom/src/lib.rs:3", errors[0])
            self.assertIn("// SAFETY:", errors[0])

    def test_example_link_symbol_parity_catches_stale_symbols_and_follows_workspace_path_deps(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            prim_src = root / "examples" / "token-primitives" / "src"
            prim_src.mkdir(parents=True)
            (root / "examples" / "token-primitives" / "Cargo.toml").write_text(
                '[package]\nname = "token-primitives"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (prim_src / "lib.rs").write_text(
                "pub struct JwtHeader;\npub fn pae_encode(_p: &[&[u8]]) -> Vec<u8> { Vec::new() }\n",
                encoding="utf-8",
            )

            app_src = root / "examples" / "level-09-crypto-pqc" / "src"
            app_src.mkdir(parents=True)
            (root / "examples" / "level-09-crypto-pqc" / "Cargo.toml").write_text(
                '[package]\nname = "level-09-crypto-pqc"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'token-primitives = { path = "../token-primitives" }\n',
                encoding="utf-8",
            )
            (app_src / "tokens.rs").write_text(
                "pub use token_primitives::{JwtHeader, pae_encode};\n",
                encoding="utf-8",
            )

            lesson_dir = root / "level-09-networking-crypto-and-pqc"
            lesson_dir.mkdir(parents=True)
            lesson = lesson_dir / "02b-tokens.md"

            # Valid line referencing re-exported workspace primitive + inline lesson struct
            good_text = (
                "```rust\nstruct LocalDemo;\nfn main() {}\n```\n\n"
                "راجع `JwtHeader` و`token_primitives::pae_encode` و`LocalDemo` في "
                "[`examples/level-09-crypto-pqc/src/tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs).\n"
            )
            good_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(lesson, good_text, root, good_errors)
            self.assertEqual(good_errors, [])

            # Drifted symbols `JwsHeader` and `AuthSession::from_password` must be flagged
            bad_text = (
                "راجع `JwsHeader` و`AuthSession::from_password` في "
                "[`examples/level-09-crypto-pqc/src/tokens.rs`](../examples/level-09-crypto-pqc/src/tokens.rs).\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(lesson, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 2)
            self.assertTrue(any("JwsHeader" in e for e in bad_errors))
            self.assertTrue(any("AuthSession::from_password" in e for e in bad_errors))

    def test_examples_readme_symbol_parity_catches_drifted_symbols_and_indexes_proc_macros(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            derive_src = root / "examples" / "level-03-derive" / "src"
            derive_src.mkdir(parents=True)
            (derive_src / "lib.rs").write_text(
                "#[proc_macro]\npub fn route_table() {}\n",
                encoding="utf-8",
            )

            readme = root / "examples" / "README.md"
            readme.write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`level-03-derive`** | المستوى 3 | الماكرو الدالّي `route_table!` | `cargo test` |\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_examples_readme_symbol_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            readme.write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`level-03-derive`** | المستوى 3 | الماكرو `missing_macro!` و`GhostType` | `cargo test` |\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_examples_readme_symbol_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 2)
            self.assertTrue(any("missing_macro!" in e for e in bad_errors))
            self.assertTrue(any("GhostType" in e for e in bad_errors))

    def test_structured_symbol_index_rejects_enum_mismatch_private_deprecated_and_missing_all_features(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["secret-primitives", "ttl-store", "level-06-web-security"]\n',
                encoding="utf-8",
            )
            # 1. Shared crate with deprecated alias + public alias + test-only feature
            sp_dir = root / "examples" / "secret-primitives"
            (sp_dir / "src").mkdir(parents=True)
            (sp_dir / "Cargo.toml").write_text(
                '[package]\nname = "secret-primitives"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ntest-vectors = []\n",
                encoding="utf-8",
            )
            (sp_dir / "src" / "lib.rs").write_text(
                "pub struct CsrfOutboundNonce;\n"
                '#[deprecated(note = "use CsrfOutboundNonce")]\n'
                "pub type CsrfNonce = CsrfOutboundNonce;\n",
                encoding="utf-8",
            )

            # 2. Feature-gated crate with optional non-default feature `keyed`
            ttl_dir = root / "examples" / "ttl-store"
            (ttl_dir / "src").mkdir(parents=True)
            (ttl_dir / "Cargo.toml").write_text(
                '[package]\nname = "ttl-store"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\nkeyed = []\n",
                encoding="utf-8",
            )
            (ttl_dir / "src" / "lib.rs").write_text(
                "pub struct KeyedTtlStore;\n",
                encoding="utf-8",
            )

            # 3. Consumer crate with two enums, private helper, and pub use re-export
            l6_dir = root / "examples" / "level-06-web-security"
            (l6_dir / "src").mkdir(parents=True)
            (l6_dir / "Cargo.toml").write_text(
                '[package]\nname = "level-06-web-security"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[dependencies]\nsecret-primitives = { path = "../secret-primitives" }\n',
                encoding="utf-8",
            )
            (l6_dir / "src" / "lib.rs").write_text(
                "pub use secret_primitives::CsrfOutboundNonce;\n"
                "pub enum ProtocolError { SsrfBlocked }\n"
                "pub enum CacheError { CachePolicyViolation }\n"
                "fn parse_cache_control() {}\n"
                "pub fn validate_cache_response_headers() {}\n",
                encoding="utf-8",
            )

            # Lesson checks: invalid Enum::Variant, private fn, deprecated alias all rejected
            lesson = root / "level-06-web-and-application-security" / "05b-cache.md"
            lesson.parent.mkdir(parents=True)
            bad_lesson = (
                "راجع [`level-06-web-security`](../examples/level-06-web-security/src/lib.rs): "
                "`ProtocolError::CachePolicyViolation` و`parse_cache_control` و`CsrfNonce`.\n"
            )
            bad_lesson_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(
                lesson, bad_lesson, root, bad_lesson_errors
            )
            self.assertEqual(len(bad_lesson_errors), 3, bad_lesson_errors)
            self.assertTrue(any("ProtocolError::CachePolicyViolation" in e for e in bad_lesson_errors))
            self.assertTrue(any("parse_cache_control" in e for e in bad_lesson_errors))
            self.assertTrue(any("CsrfNonce" in e for e in bad_lesson_errors))

            # Clean lesson with valid Enum::Variant, pub fn, and pub use re-export passes
            good_lesson = (
                "راجع [`level-06-web-security`](../examples/level-06-web-security/src/lib.rs): "
                "`CacheError::CachePolicyViolation` و`validate_cache_response_headers` و`CsrfOutboundNonce`.\n"
            )
            good_lesson_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(
                lesson, good_lesson, root, good_lesson_errors
            )
            self.assertEqual(good_lesson_errors, [])

            # README checks: missing `--all-features` on `ttl-store` fails, `test-vectors` does not require it
            readme = root / "examples" / "README.md"
            readme.write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`secret-primitives`** | مشترك | `CsrfOutboundNonce` | `cargo test -p secret-primitives` |\n"
                "| **`ttl-store`** | مشترك | `KeyedTtlStore` | `cargo test -p ttl-store` |\n",
                encoding="utf-8",
            )
            missing_feat_errors: list[str] = []
            verify_course.verify_examples_readme_symbol_parity(root, missing_feat_errors)
            self.assertEqual(len(missing_feat_errors), 1, missing_feat_errors)
            self.assertIn("--all-features", missing_feat_errors[0])
            self.assertIn("ttl-store", missing_feat_errors[0])

            readme.write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`secret-primitives`** | مشترك | `CsrfOutboundNonce` | `cargo test -p secret-primitives` |\n"
                "| **`ttl-store`** | مشترك | `KeyedTtlStore` | `cargo test -p ttl-store --all-features` |\n",
                encoding="utf-8",
            )
            ok_readme_errors: list[str] = []
            verify_course.verify_examples_readme_symbol_parity(root, ok_readme_errors)
            self.assertEqual(ok_readme_errors, [])

    def test_shared_workspace_dependency_symbol_indexing_is_memoized_with_exact_parity(
        self,
    ) -> None:
        import verifier.cargo_checks as cargo_checks
        from verifier.snapshot import RepoSnapshot, use_snapshot

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["shared-dep", "crate-a", "crate-b"]\n',
                encoding="utf-8",
            )

            shared_dir = root / "examples" / "shared-dep"
            (shared_dir / "src").mkdir(parents=True)
            (shared_dir / "tests").mkdir(parents=True)
            (shared_dir / "Cargo.toml").write_text(
                '[package]\nname = "shared-dep"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (shared_dir / "src" / "lib.rs").write_text(
                "pub struct SharedToken;\n"
                "pub enum SharedError { Expired, Invalid }\n"
                "fn shared_private_helper() {}\n"
                '#[deprecated(note = "use SharedToken")]\n'
                "pub type LegacySharedToken = SharedToken;\n",
                encoding="utf-8",
            )
            (shared_dir / "tests" / "integration.rs").write_text(
                "fn shared_test_only_helper() {}\n",
                encoding="utf-8",
            )

            for crate_name, api_fn in (("crate-a", "crate_a_api"), ("crate-b", "crate_b_api")):
                cdir = root / "examples" / crate_name
                (cdir / "src").mkdir(parents=True)
                (cdir / "Cargo.toml").write_text(
                    f'[package]\nname = "{crate_name}"\nversion = "0.1.0"\nedition = "2024"\n\n'
                    '[dependencies]\nshared-dep = { path = "../shared-dep" }\n',
                    encoding="utf-8",
                )
                (cdir / "src" / "lib.rs").write_text(
                    f"pub use shared_dep::SharedToken;\npub fn {api_fn}() {{}}\n",
                    encoding="utf-8",
                )

            lesson = root / "level-06-web-and-application-security" / "09-shared-cache.md"
            lesson.parent.mkdir(parents=True)
            bad_lesson = (
                "راجع [`crate-a`](../examples/crate-a/src/lib.rs): "
                "`SharedError::MissingVariant` و`shared_private_helper` و`LegacySharedToken`.\n"
                "راجع [`crate-b`](../examples/crate-b/src/lib.rs): "
                "`SharedError::MissingVariant` و`shared_private_helper` و`LegacySharedToken`.\n"
            )
            good_lesson = (
                "راجع [`crate-a`](../examples/crate-a/src/lib.rs): "
                "`SharedToken` و`SharedError::Expired` و`crate_a_api`.\n"
                "راجع [`crate-b`](../examples/crate-b/src/lib.rs): "
                "`SharedToken` و`SharedError::Invalid` و`crate_b_api`.\n"
            )

            real_index_into = cargo_checks._index_rust_source_into
            index_calls: list[tuple[str, bool]] = []

            def counting_index_into(masked, index, *, track_visibility):
                index_calls.append((masked, track_visibility))
                return real_index_into(masked, index, track_visibility=track_visibility)

            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                with mock.patch.object(
                    cargo_checks, "_index_rust_source_into", side_effect=counting_index_into
                ):
                    syms_a = cargo_checks.collect_example_crate_symbols(
                        root / "examples" / "crate-a", repo_root=root
                    )
                    syms_b = cargo_checks.collect_example_crate_symbols(
                        root / "examples" / "crate-b", repo_root=root
                    )

                    shared_src_calls = [
                        (m, tv) for m, tv in index_calls if "SharedToken" in m and "crate_" not in m
                    ]
                    shared_test_calls = [
                        (m, tv) for m, tv in index_calls if "shared_test_only_helper" in m
                    ]
                    self.assertEqual(len(shared_src_calls), 1)
                    self.assertTrue(shared_src_calls[0][1])
                    self.assertEqual(len(shared_test_calls), 1)
                    self.assertFalse(shared_test_calls[0][1])

                    # Mutating a returned CrateSymbolIndex must not pollute cached per-file indexes
                    syms_a.public_items.add("MutatedSentinel")
                    syms_a.enum_variants["SharedError"].add("MutatedVariant")
                    syms_a_fresh = cargo_checks.collect_example_crate_symbols(
                        root / "examples" / "crate-a", repo_root=root
                    )
                    self.assertNotIn("MutatedSentinel", syms_a_fresh.public_items)
                    self.assertNotIn("MutatedVariant", syms_a_fresh.enum_variants["SharedError"])
                    self.assertEqual(syms_b.enum_variants["SharedError"], {"Expired", "Invalid"})
                    self.assertIn("SharedToken", syms_b.public_items)
                    self.assertIn("shared_private_helper", syms_b.private_items)
                    self.assertIn("LegacySharedToken", syms_b.deprecated_items)

                    # Symbol parity checks reuse the memoized per-file index with zero extra shared passes
                    calls_before_parity = len(index_calls)
                    bad_errors: list[str] = []
                    verify_course.verify_example_link_symbol_parity(
                        lesson, bad_lesson, root, bad_errors
                    )
                    good_errors: list[str] = []
                    verify_course.verify_example_link_symbol_parity(
                        lesson, good_lesson, root, good_errors
                    )
                    self.assertEqual(len(index_calls), calls_before_parity)
                    self.assertEqual(good_errors, [])
                    self.assertEqual(len(bad_errors), 6, bad_errors)
                    self.assertEqual(
                        sum("SharedError::MissingVariant" in e for e in bad_errors), 2
                    )
                    self.assertEqual(
                        sum("shared_private_helper" in e for e in bad_errors), 2
                    )
                    self.assertEqual(
                        sum("LegacySharedToken" in e for e in bad_errors), 2
                    )

                    # Visibility modes (True vs False) do not collide for the same file
                    no_vis = cargo_checks._index_rust_file_symbols(
                        shared_dir / "src" / "lib.rs", track_visibility=False
                    )
                    self.assertIn("SharedToken", no_vis.all_tokens)
                    self.assertEqual(no_vis.public_items, set())
                    self.assertEqual(no_vis.private_items, set())

            # Without an active snapshot, the bounded content-hash fallback cache also deduplicates
            cargo_checks._FALLBACK_RUST_FILE_SYMBOL_CACHE.clear()
            fallback_calls: list[tuple[str, bool]] = []

            def counting_fallback_index_into(masked, index, *, track_visibility):
                fallback_calls.append((masked, track_visibility))
                return real_index_into(masked, index, track_visibility=track_visibility)

            with mock.patch.object(
                cargo_checks, "_index_rust_source_into", side_effect=counting_fallback_index_into
            ):
                fb_a = cargo_checks.collect_example_crate_symbols(
                    root / "examples" / "crate-a", repo_root=root
                )
                fb_b = cargo_checks.collect_example_crate_symbols(
                    root / "examples" / "crate-b", repo_root=root
                )
            fb_shared_src_calls = [
                (m, tv) for m, tv in fallback_calls if "SharedToken" in m and "crate_" not in m
            ]
            self.assertEqual(len(fb_shared_src_calls), 1)
            self.assertEqual(fb_a, syms_a_fresh)
            self.assertEqual(fb_b, syms_b)

    def test_workspace_primitive_coverage_enforces_all_shared_crates_without_exemptions(
        self,
    ) -> None:
        self.assertFalse(hasattr(verify_course, "WORKSPACE_PRIMITIVE_COVERAGE_EXEMPTIONS"))
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples" / "secret-primitives" / "src").mkdir(parents=True)
            (root / "examples" / "secret-primitives" / "Cargo.toml").write_text(
                '[package]\nname = "secret-primitives"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples" / "ttl-store" / "src").mkdir(parents=True)
            (root / "examples" / "ttl-store" / "Cargo.toml").write_text(
                '[package]\nname = "ttl-store"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples" / "rl-test-utils" / "src").mkdir(parents=True)
            (root / "examples" / "rl-test-utils" / "Cargo.toml").write_text(
                '[package]\nname = "rl-test-utils"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples" / "level-06-web-security" / "src").mkdir(parents=True)
            (root / "examples" / "level-06-web-security" / "Cargo.toml").write_text(
                '[package]\nname = "level-06-web-security"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'secret-primitives = { path = "../secret-primitives" }\n'
                'ttl-store = { path = "../ttl-store" }\n\n'
                "[dev-dependencies]\n"
                'rl-test-utils = { path = "../rl-test-utils" }\n',
                encoding="utf-8",
            )
            lvl6 = root / "level-06-web-and-application-security"
            lvl6.mkdir(parents=True)
            lesson = lvl6 / "02-authz.md"
            lesson.write_text("# 6.2\n\nNo mention yet.\n", encoding="utf-8")

            missing_errors: list[str] = []
            verify_course.verify_workspace_primitive_coverage(root, missing_errors)
            self.assertEqual(len(missing_errors), 2)
            self.assertTrue(any("secret-primitives" in e for e in missing_errors))
            self.assertTrue(any("ttl-store" in e for e in missing_errors))
            self.assertFalse(any("rl-test-utils" in e for e in missing_errors))

            # Documenting both runtime shared crates passes cleanly (dev-only rl-test-utils not required)
            lesson.write_text(
                "# 6.2\n\nUses `secret-primitives` and `ttl-store`.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_workspace_primitive_coverage(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_canonical_auth_ownership_enforces_boundaries_budgets_and_constant_parity(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            jwt_dir = root / "examples" / "token-primitives" / "src" / "jwt"
            jwt_dir.mkdir(parents=True)
            (jwt_dir / "mod.rs").write_text(
                "pub const DEFAULT_JWT_MAX_LEEWAY_SECS: u64 = 30;\n"
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n",
                encoding="utf-8",
            )

            l53 = root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
            l61 = (
                root
                / "level-06-web-and-application-security"
                / "01-authentication-identity-and-ato.md"
            )
            l92b = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
            )
            for p in (l53, l61, l92b):
                p.parent.mkdir(parents=True, exist_ok=True)

            valid_l53 = (
                "# 5.3\n\n"
                "See [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) "
                "and [6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).\n\n"
                "PAE anchor and JWKS Single-Flight + Cancel-Safety runtime spec.\n"
                "Constants: `DEFAULT_JWT_MAX_LEEWAY_SECS = 30` and `DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`.\n"
            )
            valid_l61 = (
                "# 6.1\n\n"
                "See [5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) "
                "and [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).\n\n"
                "| Attack | Mechanism | Defense |\n"
                "| --- | --- | --- |\n"
                "| **`alg: none`** | Strip signature | Pin algorithm |\n"
                "| **`kid` injection** | Path traversal | Validate kid |\n"
                "| **`jku` / `x5u`** | SSRF key fetch | Reject untrusted URLs |\n"
            )
            valid_l92b = (
                "# 9.2b\n\n"
                "See [5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) "
                "and [6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).\n\n"
                "JWKS summary.\n\n"
                "```rust\nfn encode_kv_transcript(entries: &[(&[u8], &[u8])]) -> Option<Vec<u8>> { Some(Vec::new()) }\nfn main() {}\n```\n\n"
                "| Dimension | JWT | PASETO v4 |\n"
                "| --- | --- | --- |\n"
                "| Agility | Header `alg: none` risk | Fixed |\n"
                "| Header | `jku`, `x5u`, `kid` surface | Footer only |\n"
                "| Framing | Dot-delimited | PAE |\n"
            )
            l53.write_text(valid_l53, encoding="utf-8")
            l61.write_text(valid_l61, encoding="utf-8")
            l92b.write_text(valid_l92b, encoding="utf-8")

            ok_errors: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Inject violations: duplicated PAE + table + JWT attack matrix + drifted constant
            # + >70-line block in L5.3, missing JWT attack matrix in L6.1, and duplicated
            # 3-layer JWKS + JWT attack matrix + 4-stage JWKS rotation + OAuth2 state/nonce
            # + >=550 lines in L9.2b.
            dup_jwt_matrix = (
                "\n| Attack | Exploit | Defense |\n"
                "| --- | --- | --- |\n"
                "| `alg: none` | Unsigned | Pin alg |\n"
                "| `kid` injection | Traversal | Allowlist |\n"
                "| `jku` / `x5u` | SSRF | Reject |\n"
            )
            big_block = "```rust\n" + ("let _x = 1;\n" * 71) + "```\n"
            l53.write_text(
                valid_l53
                + "\n```rust\nfn pae(p: &[&[u8]]) -> Vec<u8> { Vec::new() }\n```\n"
                + "| Dim | JWT | PASETO v4 |\n| --- | --- | --- |\n| A | B | C |\n"
                + dup_jwt_matrix
                + "Drifted `DEFAULT_JWT_MAX_LEEWAY_SECS = 60`.\n"
                + big_block,
                encoding="utf-8",
            )
            l61.write_text(
                "# 6.1\n\n"
                "See [5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) "
                "and [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).\n",
                encoding="utf-8",
            )
            l92b.write_text(
                valid_l92b
                + "\nCancel-Safety with send_replace duplicated here.\n"
                + dup_jwt_matrix
                + "\n1. Publish\n2. Wait Cache TTL\n3. Switch Signing\n4. Retire\n"
                + "\n- `state` مقابل `nonce`: ضد CSRF و Replay.\n"
                + ("\n" * 550),
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, bad_errors)
            self.assertTrue(any("runnable PAE framing code" in e for e in bad_errors))
            self.assertTrue(any("JWT vs PASETO v4" in e for e in bad_errors))
            self.assertTrue(
                any("03-auth-oauth2-oidc-jwt-paseto.md" in e and "multi-row JWT attack matrix" in e for e in bad_errors)
            )
            self.assertTrue(
                any("02b-cryptographic-token-security-jwt-paseto-oauth.md" in e and "multi-row JWT attack matrix" in e for e in bad_errors)
            )
            self.assertTrue(
                any("01-authentication-identity-and-ato.md" in e and "must contain the multi-row JWT attack matrix" in e for e in bad_errors)
            )
            self.assertTrue(any("Cancel-Safety + Single-Flight" in e for e in bad_errors))
            self.assertTrue(any("4-stage JWKS rotation walkthrough" in e for e in bad_errors))
            self.assertTrue(any("OAuth2 state/nonce walkthrough" in e for e in bad_errors))
            self.assertTrue(any("Lesson 9.2b has" in e and "< 550 lines" in e for e in bad_errors))
            self.assertTrue(any("DEFAULT_JWT_MAX_LEEWAY_SECS = 60" in e for e in bad_errors))
            self.assertTrue(any("auth lesson budget is <= 70 lines" in e for e in bad_errors))

    def test_canonical_transport_hsm_ownership_passes_and_catches_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l91 = root / "level-09-networking-crypto-and-pqc" / "01-binary-protocols-and-zero-copy.md"
            l92 = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02-classical-crypto-constant-time-and-zeroize.md"
            )
            l113 = (
                root
                / "level-11-reverse-engineering-and-hardening"
                / "03-secure-transport-and-hardware-keys.md"
            )
            for p in (l91, l92, l113):
                p.parent.mkdir(parents=True, exist_ok=True)

            valid_l91 = (
                "# 9.1\n\n"
                "| Layer | Role | Impact |\n"
                "| --- | --- | --- |\n"
                "| **IP** | L3 | MTU |\n"
                "| **TLS 1.3 / QUIC / Noise** | Transport | Protects wire |\n"
                "| **Frame** | Framing | BE |\n\n"
                "Bridge: TLS 1.3, QUIC, and Noise belong in "
                "[11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).\n"
            )
            valid_l92 = (
                "# 9.2\n\n"
                "Opaque handle bridge for HSM and TPM; see "
                "[11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).\n"
                "Wrap-Before-Encrypt with `SealedEnvelope`.\n"
            )
            valid_l113 = (
                "# 11.3\n\n"
                "See [9.1](../level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md) "
                "and [9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md).\n\n"
                "| Tech | Role | Use |\n"
                "| --- | --- | --- |\n"
                "| **`rustls`** (**TLS 1.3**) | TCP | HTTPS |\n"
                "| **`quinn`** (**QUIC**) | UDP | HTTP/3 |\n"
                "| **`snow`** (**Noise Protocol**) | P2P | VPN |\n\n"
                "CKA_EXTRACTABLE, CKA_SENSITIVE, PCR Sealing, TPM2_Quote, Signing Oracle.\n\n"
                "---\n\n"
                "- Replace `Arc<Mutex<Session>>` with `Session Pool` in production and avoid `fork()`.\n\n"
                "**المصادر:** [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)\n"
            )
            l91.write_text(valid_l91, encoding="utf-8")
            l92.write_text(valid_l92, encoding="utf-8")
            l113.write_text(valid_l113, encoding="utf-8")

            ok_errors: list[str] = []
            verify_course.verify_canonical_transport_hsm_ownership(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Inject violations across L9.1, L9.2, and L11.3
            l91.write_text(
                "# 9.1\n\n"
                "CertificateVerify and Strike Registers duplicated here.\n\n"
                "| Protocol | Layer | Cost |\n"
                "| --- | --- | --- |\n"
                "| `TLS 1.3` | TCP | 1-RTT |\n"
                "| `QUIC` | UDP | 1-RTT |\n"
                "| `Noise` | Neutral | 1.5-RTT |\n",
                encoding="utf-8",
            )
            l92.write_text(
                "# 9.2\n\n"
                "CKA_EXTRACTABLE, CKA_SENSITIVE, PCR Sealing, TPM2_Quote, Signing Oracle.\n",
                encoding="utf-8",
            )
            l113.write_text(
                "# 11.3\n\n"
                "Missing cross-links, table, HSM internals, and Session Pool caveat.\n\n"
                "---\n\n"
                "- Use `Arc<Mutex<Session>>`.\n\n"
                "**المصادر:** [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_canonical_transport_hsm_ownership(root, bad_errors)
            self.assertTrue(any("TLS 1.3/QUIC/Noise comparison table" in e for e in bad_errors))
            self.assertTrue(any("duplicated transport deep-dive details" in e for e in bad_errors))
            self.assertTrue(any("Lesson 9.1 must keep a standalone" in e for e in bad_errors))
            self.assertTrue(any("duplicated HSM/TPM/PKCS#11 internals" in e for e in bad_errors))
            self.assertTrue(any("Lesson 9.2 must keep a standalone" in e for e in bad_errors))
            self.assertTrue(any("Lesson 9.2 must preserve AEAD" in e for e in bad_errors))
            self.assertTrue(any("Lesson 11.3 must contain the TLS 1.3/QUIC/Noise comparison table" in e for e in bad_errors))
            self.assertTrue(any("is missing HSM/TPM/PKCS#11 internals" in e for e in bad_errors))
            self.assertTrue(any("Lesson 11.3 must cross-link" in e for e in bad_errors))
            self.assertTrue(any("Session Pool and fork() caveat" in e for e in bad_errors))



class TestExamplesTargetFeatureSafety(unittest.TestCase):
    def test_rejects_unsafe_fn_with_target_feature_and_allows_safe_fn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ex_src = root / "examples" / "demo-simd" / "src"
            ex_src.mkdir(parents=True)
            (ex_src / "lib.rs").write_text(
                "// #[target_feature(enable = \"avx2\")] unsafe fn commented_out() {}\n"
                '#[target_feature(enable = "avx2")]\n'
                "#[inline]\n"
                "pub(crate) fn safe_kernel() {\n"
                "    // SAFETY: guarded by token\n"
                "    unsafe {}\n"
                "}\n"
                '#[target_feature(enable = "avx2")]\n'
                "#[inline]\n"
                "pub(crate) unsafe fn legacy_unsafe_kernel() {}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_examples_target_feature_safety(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("`legacy_unsafe_kernel`", errors[0])
            self.assertNotIn("`safe_kernel`", errors[0])
            self.assertNotIn("`commented_out`", errors[0])



class TestSingleGlobalAllocHarness(unittest.TestCase):
    def test_rl_alloc_counter_passes_unsafe_governance_and_global_alloc_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            harness_src = root / "examples" / "rl-alloc-counter" / "src"
            harness_src.mkdir(parents=True)
            (harness_src / "lib.rs").write_text(
                "#![deny(unsafe_op_in_unsafe_fn)]\n"
                "use std::alloc::{GlobalAlloc, Layout, System};\n"
                "pub struct CountingAllocator;\n"
                "// SAFETY: delegates all allocations and deallocations directly to std::alloc::System.\n"
                "unsafe impl GlobalAlloc for CountingAllocator {\n"
                "    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {\n"
                "        // SAFETY: delegated to System.\n"
                "        unsafe { System.alloc(layout) }\n"
                "    }\n"
                "    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {\n"
                "        // SAFETY: delegated to System.\n"
                "        unsafe { System.dealloc(ptr, layout) }\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["rl-alloc-counter"]\n',
                encoding="utf-8",
            )

            self.assertIn("examples/rl-alloc-counter", verify_course.ALLOWED_UNSAFE_CRATES)
            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            verify_course.verify_single_global_alloc_harness(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_duplicate_global_alloc_in_src_tests_and_examples_but_ignores_comments(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1. Duplicate in another crate's src/ (unqualified GlobalAlloc)
            other_src = root / "examples" / "level-07-unsafe-miri" / "src"
            other_src.mkdir(parents=True)
            (other_src / "lib.rs").write_text(
                "// unsafe impl GlobalAlloc for CommentedOut {}\n"
                "/* unsafe impl std::alloc::GlobalAlloc for BlockCommented {} */\n"
                'const DOC: &str = "unsafe impl core::alloc::GlobalAlloc for InString {}";\n'
                "unsafe impl GlobalAlloc for DupInSrc {}\n",
                encoding="utf-8",
            )
            # 2. Duplicate in another crate's tests/ (std::alloc::GlobalAlloc)
            other_tests = root / "examples" / "level-05-web-db" / "tests"
            other_tests.mkdir(parents=True)
            (other_tests / "allocation_budgets.rs").write_text(
                "unsafe impl std::alloc::GlobalAlloc for DupInTests {}\n",
                encoding="utf-8",
            )
            # 3. Duplicate in another crate's examples/ (core::alloc::GlobalAlloc + generics)
            other_examples = root / "examples" / "level-06-web-security" / "examples"
            other_examples.mkdir(parents=True)
            (other_examples / "custom_alloc.rs").write_text(
                "unsafe impl<T> core::alloc::GlobalAlloc for DupInExamples<T> {}\n",
                encoding="utf-8",
            )
            # 4. Comment-only / usage-only file using rl_alloc_counter must pass
            clean_tests = root / "examples" / "level-06-web-security" / "tests"
            clean_tests.mkdir(parents=True)
            (clean_tests / "allocation_budgets.rs").write_text(
                "/// Reuses rl_alloc_counter instead of `unsafe impl GlobalAlloc`.\n"
                "use rl_alloc_counter::CountingAllocator;\n"
                "#[global_allocator]\n"
                "static ALLOC: CountingAllocator = CountingAllocator::new();\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_single_global_alloc_harness(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(
                any("examples/level-07-unsafe-miri/src/lib.rs:4:" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("examples/level-05-web-db/tests/allocation_budgets.rs:1:" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("examples/level-06-web-security/examples/custom_alloc.rs:1:" in e for e in errors),
                errors,
            )
            self.assertFalse(
                any("level-06-web-security/tests/allocation_budgets.rs" in e for e in errors),
                errors,
            )

    def test_rejects_multi_test_and_path_imported_global_alloc_integration_tests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1. Multi-test #[global_allocator] binary + #[path] import must both fail
            bad_tests = root / "examples" / "level-02-auth-fsm" / "tests"
            bad_tests.mkdir(parents=True)
            (bad_tests / "allocation_budgets.rs").write_text(
                '#[path = "../../rl-alloc-counter/src/lib.rs"]\n'
                "mod rl_alloc_counter;\n"
                "#[global_allocator]\n"
                "static ALLOC: rl_alloc_counter::CountingAllocator = rl_alloc_counter::CountingAllocator::new();\n"
                "#[test]\n"
                "fn first_budget() {}\n"
                "#[test]\n"
                "fn second_budget() {}\n",
                encoding="utf-8",
            )
            # 2. Single-test #[global_allocator] binary with commented/string attributes must pass
            good_tests = root / "examples" / "level-01-log-scanner" / "tests"
            good_tests.mkdir(parents=True)
            (good_tests / "allocation_budgets.rs").write_text(
                '// #[path = "../../rl-alloc-counter/src/lib.rs"]\n'
                'const NOTE: &str = "#[test] #[path = \\"../../rl-alloc-counter/src/lib.rs\\"]";\n'
                "use rl_alloc_counter::CountingAllocator;\n"
                "#[global_allocator]\n"
                "static ALLOC: CountingAllocator = CountingAllocator::new();\n"
                "/* #[test] fn commented_out() {} */\n"
                "#[test]\n"
                "fn single_sequential_budget() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_single_global_alloc_harness(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any(
                    "examples/level-02-auth-fsm/tests/allocation_budgets.rs:7:" in e
                    and "defines 2 `#[test]` functions" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "examples/level-02-auth-fsm/tests/allocation_budgets.rs:1:" in e
                    and "`#[path = ...]`" in e
                    for e in errors
                ),
                errors,
            )
            self.assertFalse(
                any("level-01-log-scanner/tests/allocation_budgets.rs" in e for e in errors),
                errors,
            )

    def test_real_repo_passes_single_global_alloc_harness(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_single_global_alloc_harness(repo_root, errors)
        self.assertEqual(errors, [])



class TestRust2024LexerAndSafetyComments(unittest.TestCase):
    def test_scan_rust2024_source_handles_comments_literals_and_lifetimes_in_single_pass(
        self,
    ) -> None:
        code = (
            "fn demo<'a, 'static_like>(s: &'a str) {\n"
            "    // don't panic: \"unterminated quote in comment\n"
            '    let s1 = "// SAFETY: normal";\n'
            '    let s2 = r#"// SAFETY: raw /* nested */"#;\n'
            '    let s3 = b"// SAFETY: byte";\n'
            '    let s4 = br#"// SAFETY: raw byte"#;\n'
            '    let s5 = c"// SAFETY: cstr";\n'
            '    let s6 = cr#"// SAFETY: raw cstr"#;\n'
            "    let chars = ('a', '\\n', '\\x7f', '\\u{10FFFF}', b'x', b'\\'');\n"
            "    /* outer /* inner */ still comment */\n"
            "    let _ = s;\n"
            "}\n"
        )
        lex = verify_course.lex_rust2024_via_audit(code)

        # Synchronized length and line count
        self.assertEqual(len(lex.masked_code), len(code))
        self.assertEqual(lex.masked_code.count("\n"), code.count("\n"))

        # Lifetimes preserved in masked_code; literals and comments masked out
        self.assertIn("<'a, 'static_like>", lex.masked_code)
        self.assertIn("&'a str", lex.masked_code)
        self.assertNotIn("SAFETY:", lex.masked_code)
        self.assertNotIn("don't panic", lex.masked_code)
        self.assertNotIn("still comment", lex.masked_code)
        self.assertNotIn("\\u{10FFFF}", lex.masked_code)

        # Only the 2 authentic comments exist in comment_spans (none from string literals)
        self.assertEqual(len(lex.comment_spans), 2)
        c1, c2 = lex.comment_spans
        self.assertEqual((c1.line_no, c1.col_start, c1.end_line_no), (2, 4, 2))
        self.assertIn("don't panic", c1.text)
        self.assertFalse(c1.is_block)
        self.assertEqual((c2.line_no, c2.col_start, c2.end_line_no), (10, 4, 10))
        self.assertEqual(c2.text, "/* outer /* inner */ still comment */")
        self.assertTrue(c2.is_block)

        # Quotes inside comments must not corrupt _mask_rust_literals
        literals_masked = verify_course._mask_rust_literals(code)
        self.assertIn("don't panic", literals_masked)
        self.assertNotIn("// SAFETY: raw cstr", literals_masked)
        self.assertIn("&'a str", literals_masked)

    def test_scan_rust2024_source_exact_offsets_line_col_nested_comments_and_multiline_attrs(
        self,
    ) -> None:
        code = (
            "#![allow(dead_code)]\n"
            "#[cfg(\n"
            '    all(feature = "a]b", /* attr /* nested */ comment */\n'
            "        items = [1, 2])\n"
            ")]\n"
            "fn demo<'a, 'static_ref>(s: &'a str) -> usize {\n"
            '    let r0 = r"raw0";\n'
            '    let r1 = r##"raw "# still"##;\n'
            '    let br1 = br#"byte\nraw"#;\n'
            '    let cr1 = cr#"cstr\nraw"#;\n'
            '    let esc = "a\\"b\\\\c";\n'
            '    let bstr = b"bytes";\n'
            '    let cstr = c"cstr";\n'
            '    let ident_pref = foo_br"after_ident";\n'
            "    let ident_char = foo_b'z';\n"
            "    let chs = ('a', '\\'', '\\\\', '\\u{10FFFF}', b'x', b'\\n');\n"
            "    /* outer\n"
            "       /* inner */\n"
            "       tail */ let _ = s;\n"
            "    // eof line comment without newline"
        )
        lex = verify_course.lex_rust2024_via_audit(code)

        # Synchronized length, line count, and line_ranges
        self.assertEqual(lex.source, code)
        self.assertEqual(len(lex.masked_code), len(code))
        self.assertEqual(lex.masked_code.count("\n"), code.count("\n"))
        self.assertEqual(lex.line_ranges, verify_course._compute_line_ranges(code))

        # Exact outer attribute span (inner #![...] must NOT be in attr_spans)
        self.assertEqual(len(lex.attr_spans), 1)
        attr_s, attr_e = lex.attr_spans[0]
        self.assertEqual(
            code[attr_s:attr_e],
            "#[cfg(\n"
            '    all(feature = "a]b", /* attr /* nested */ comment */\n'
            "        items = [1, 2])\n"
            ")]",
        )

        # Exact comments: (1) nested block inside multiline attr, (2) multiline nested block, (3) EOF line comment
        self.assertEqual(len(lex.comment_spans), 3)
        c_attr, c_multi, c_eof = lex.comment_spans

        self.assertEqual(c_attr.text, "/* attr /* nested */ comment */")
        self.assertEqual(code[c_attr.start : c_attr.end], c_attr.text)
        self.assertEqual(
            (c_attr.line_no, c_attr.col_start, c_attr.end_line_no, c_attr.col_end),
            (3, 25, 3, 56),
        )
        self.assertTrue(c_attr.is_block)
        self.assertTrue(c_attr.in_attr)

        self.assertEqual(c_multi.text, "/* outer\n       /* inner */\n       tail */")
        self.assertEqual(code[c_multi.start : c_multi.end], c_multi.text)
        self.assertEqual(
            (c_multi.line_no, c_multi.col_start, c_multi.end_line_no, c_multi.col_end),
            (19, 4, 21, 14),
        )
        self.assertTrue(c_multi.is_block)
        self.assertFalse(c_multi.in_attr)

        self.assertEqual(c_eof.text, "// eof line comment without newline")
        self.assertEqual(code[c_eof.start : c_eof.end], c_eof.text)
        self.assertEqual(
            (c_eof.line_no, c_eof.col_start, c_eof.end_line_no, c_eof.col_end),
            (22, 4, 22, 39),
        )
        self.assertFalse(c_eof.is_block)
        self.assertFalse(c_eof.in_attr)

        # Exact literal texts extracted via literal_spans (ident-preceded foo_br/foo_b must NOT swallow prefix)
        literals = [code[s:e] for s, e in lex.literal_spans]
        self.assertEqual(
            literals,
            [
                '"a]b"',
                'r"raw0"',
                'r##"raw "# still"##',
                'br#"byte\nraw"#',
                'cr#"cstr\nraw"#',
                '"a\\"b\\\\c"',
                'b"bytes"',
                'c"cstr"',
                '"after_ident"',
                "'z'",
                "'a'",
                "'\\''",
                "'\\\\'",
                "'\\u{10FFFF}'",
                "b'x'",
                "b'\\n'",
            ],
        )

        # Lifetimes and identifier prefixes preserved in masked_code
        self.assertIn("fn demo<'a, 'static_ref>(s: &'a str)", lex.masked_code)
        self.assertIn("foo_br", lex.masked_code)
        self.assertIn("foo_b", lex.masked_code)
        self.assertNotIn("after_ident", lex.masked_code)
        self.assertNotIn("attr /* nested */ comment", lex.masked_code)

        # Unterminated literal and nested block comment edge cases
        unterm_str = 'let s = "unterminated\\';
        lex_u1 = verify_course.lex_rust2024_via_audit(unterm_str)
        self.assertEqual(lex_u1.literal_spans, ((8, len(unterm_str)),))

        unterm_blk = "/*/*/"
        lex_u2 = verify_course.lex_rust2024_via_audit(unterm_blk)
        self.assertEqual(len(lex_u2.comment_spans), 1)
        self.assertEqual(
            (lex_u2.comment_spans[0].start, lex_u2.comment_spans[0].end),
            (0, len(unterm_blk)),
        )

    def test_scan_rust2024_source_and_fn_span_cache_immutability_and_hits(self) -> None:
        from verifier import rust_audit

        sample = (
            "pub fn alpha(x: &str) -> usize {\n"
            '    let _ = r#"{"}"#;\n'
            "    x.len()\n"
            "}\n"
        )
        rust_audit._lex_rust2024_standalone.cache_clear()
        info0 = rust_audit._lex_rust2024_standalone.cache_info()
        self.assertEqual(info0.maxsize, 2048)

        lex1 = verify_course.lex_rust2024_via_audit(sample)
        lex2 = verify_course.lex_rust2024_via_audit(sample)
        info1 = rust_audit._lex_rust2024_standalone.cache_info()
        self.assertIs(lex1, lex2)
        self.assertEqual(info1.misses, 1)
        self.assertEqual(info1.hits, 1)

        # RustLexResult and its sequence fields must be immutable
        self.assertIsInstance(lex1.comment_spans, tuple)
        self.assertIsInstance(lex1.literal_spans, tuple)
        self.assertIsInstance(lex1.attr_spans, tuple)
        self.assertIsInstance(lex1.line_ranges, tuple)
        with self.assertRaises(AttributeError):
            lex1.masked_code = "mutated"  # type: ignore[misc]

        # _extract_fn_decl_and_body_spans must return a fresh list so caller mutation cannot corrupt cache
        spans1 = verify_course._extract_fn_decl_and_body_spans(sample)
        self.assertEqual(len(spans1), 1)
        self.assertEqual(spans1[0][0], "alpha")
        spans1.clear()
        spans2 = verify_course._extract_fn_decl_and_body_spans(sample)
        self.assertEqual(len(spans2), 1)
        self.assertEqual(spans2[0][0], "alpha")

        # _find_matching_brace skips braces inside raw/byte/C/char literals and caches hits
        brace_idx = sample.index("{")
        close1 = verify_course._find_matching_brace(sample, brace_idx)
        close2 = verify_course._find_matching_brace(sample, brace_idx)
        self.assertEqual(close1, len(sample) - 2)
        self.assertEqual(close1, close2)

    def test_rejects_safety_comment_decoys_in_string_literals_and_attributes(self) -> None:
        decoy_cases = {
            "same_line_normal": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = "// SAFETY: decoy"; unsafe { *p }\n'
                "}\n"
            ),
            "same_line_block_in_string": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = "/* SAFETY: decoy */"; unsafe { *p }\n'
                "}\n"
            ),
            "preceding_line_normal": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = "// SAFETY: decoy";\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_raw": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = r#"// SAFETY: decoy"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_byte": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = b"// SAFETY: decoy";\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_raw_byte": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = br#"// SAFETY: decoy"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_cstr": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = c"// SAFETY: decoy";\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_raw_cstr": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = cr#"// SAFETY: decoy"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "multiline_normal": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = "\n'
                "// SAFETY: decoy\n"
                '";\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "multiline_raw": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = r#"\n'
                "// SAFETY: decoy\n"
                '"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "multiline_raw_byte": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = br#"\n'
                "// SAFETY: decoy\n"
                '"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "multiline_raw_cstr": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = cr#"\n'
                "// SAFETY: decoy\n"
                '"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "doc_attr_decoy": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    #[doc = "// SAFETY: decoy"]\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "comment_inside_attr_decoy": (
                "pub fn f(p: *const u8) -> u8 {\n"
                "    #[allow(/* SAFETY: decoy */ unused_unsafe)]\n"
                "    unsafe { *p }\n"
                "}\n"
            ),
            "trailing_code_after_same_line_block_comment": (
                "pub fn f(p: *const u8) -> u8 {\n"
                "    /* SAFETY: decoy */ let _ = 1; unsafe { *p }\n"
                "}\n"
            ),
            "blank_line_breaks_safety_comment": (
                "pub fn f(p: *const u8) -> u8 {\n"
                "    // SAFETY: separated by blank line\n"
                "\n"
                "    unsafe { *p }\n"
                "}\n"
            ),
        }

        for name, src in decoy_cases.items():
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    loom_src = root / "examples" / "level-04-loom" / "src"
                    loom_src.mkdir(parents=True)
                    (loom_src / "lib.rs").write_text(src, encoding="utf-8")
                    (root / "examples" / "Cargo.toml").write_text(
                        '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                        encoding="utf-8",
                    )
                    errors: list[str] = []
                    verify_course.verify_unsafe_code_governance(root, errors)
                    self.assertEqual(
                        len(errors),
                        1,
                        f"Expected decoy case {name!r} to be rejected, got errors={errors}",
                    )
                    self.assertIn("// SAFETY:", errors[0])

    def test_accepts_legitimate_safety_comments_nested_blocks_and_attributes(self) -> None:
        valid_src = (
            "pub fn f(p: *const u8) -> u8 {\n"
            "    // SAFETY: pointer is valid.\n"
            "    let a = unsafe { *p };\n"
            "    /* SAFETY: single-line block comment */ let _b = 0u8;\n"
            "    /* SAFETY: same-line block comment */ unsafe { *p };\n"
            "    let c = /* SAFETY: inline block comment */ unsafe { *p };\n"
            "    /*\n"
            "     * SAFETY: multiline block with /* nested */ comment.\n"
            "     */\n"
            "    #[cfg(target_arch = \"x86_64\")]\n"
            "    #[allow(unused_unsafe)]\n"
            "    let d = unsafe { *p };\n"
            "    // SAFETY: preceding assignment line.\n"
            "    let e =\n"
            "        unsafe { *p };\n"
            "    a.wrapping_add(c).wrapping_add(d).wrapping_add(e)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            loom_src = root / "examples" / "level-04-loom" / "src"
            loom_src.mkdir(parents=True)
            (loom_src / "lib.rs").write_text(valid_src, encoding="utf-8")
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            self.assertEqual(errors, [])

    def test_typestate_compliance_ignores_negative_test_strings_and_passes_ex02(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        ex02 = repo_root / "exercises" / "ex-02-typestate" / "src" / "lib.rs"
        ex02_errors: list[str] = []
        verify_course.verify_rust_file_typestate_compliance(
            ex02,
            ex02.read_text(encoding="utf-8"),
            repo_root,
            ex02_errors,
        )
        self.assertEqual(ex02_errors, [])

        # Synthetic negative-test strings in normal, raw, byte, and C-string literals must not trigger false positives
        clean_code = (
            "mod auth {\n"
            "    use core::marker::PhantomData;\n"
            "    mod sealed {\n"
            "        pub trait Sealed {}\n"
            "        impl Sealed for super::Active {}\n"
            "    }\n"
            "    pub trait State: sealed::Sealed {}\n"
            "    pub struct Active(());\n"
            "    impl State for Active {}\n"
            "    pub struct Session<S: State> {\n"
            "        _state: PhantomData<fn() -> S>,\n"
            "    }\n"
            "    impl Session<Active> {\n"
            "        pub fn neg_fixtures(&self) {\n"
            '            let _a = "pub struct Active;";\n'
            '            let _b = r#"pub struct Active {}"#;\n'
            '            let _c = br#"pub struct Active();"#;\n'
            '            let _d = cr#"pub struct Active(pub ());"#;\n'
            '            let _e = c"pub struct Active;";\n'
            "        }\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain-and-abstractions" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=1,
                info="rust",
                body=clean_code,
                fence_len=3,
            )
            block_errors: list[str] = []
            verify_course.verify_typestate_compliance(block, root, block_errors)
            self.assertEqual(block_errors, [])

            rs_file = root / "exercises" / "ex-demo" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, clean_code, root, rs_errors)
            self.assertEqual(rs_errors, [])



class TokenIssuerSecretStringTests(unittest.TestCase):
    def _write_example_src(
        self, root: pathlib.Path, crate: str, rel_src: str, content: str
    ) -> pathlib.Path:
        path = root / "examples" / crate / "src" / rel_src
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_rejects_public_token_cookie_and_csrf_issuers_returning_raw_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "demo-auth",
                "lib.rs",
                "pub fn sign_jws_compact<const SIG_LEN: usize>() -> Result<String, JwtError> {\n"
                "    Ok(String::new())\n"
                "}\n\n"
                "pub fn sign_jwt_eddsa() -> Result<std::string::String, JwtError> {\n"
                "    Ok(String::new())\n"
                "}\n\n"
                "pub struct RememberMeStore;\n"
                "impl RememberMeStore {\n"
                "    pub fn issue(&mut self) -> Result<String, Err> { Ok(String::new()) }\n"
                "    pub fn verify_and_rotate(&mut self) -> Result<(u64, String), Err> {\n"
                "        Ok((1, String::new()))\n"
                "    }\n"
                "}\n\n"
                "pub struct CsrfTokenManager;\n"
                "impl CsrfTokenManager {\n"
                "    pub fn issue_token(&self) -> Result<String, Err> { Ok(String::new()) }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_course.verify_token_issuer_secret_string_returns(root, errors)
            self.assertEqual(len(errors), 5, errors)
            joined = "\n".join(errors)
            self.assertIn("`sign_jws_compact`", joined)
            self.assertIn("`sign_jwt_eddsa`", joined)
            self.assertIn("`RememberMeStore::issue`", joined)
            self.assertIn("`RememberMeStore::verify_and_rotate`", joined)
            self.assertIn("`CsrfTokenManager::issue_token`", joined)

    def test_allows_secret_string_and_explicit_newtypes_like_issued_api_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "demo-auth",
                "lib.rs",
                "pub struct IssuedApiKey(SecretString);\n\n"
                "pub fn sign_jws_compact<const SIG_LEN: usize>() -> Result<SecretString, JwtError> {\n"
                "    todo!()\n"
                "}\n\n"
                "pub fn sign_jwt_eddsa() -> Result<SecretString, String> {\n"
                "    todo!()\n"
                "}\n\n"
                "pub struct RememberMeStore;\n"
                "impl RememberMeStore {\n"
                "    pub fn issue(&mut self) -> Result<SecretString, Err> { todo!() }\n"
                "    pub fn verify_and_rotate(&mut self) -> Result<(u64, SecretString), Err> {\n"
                "        todo!()\n"
                "    }\n"
                "}\n\n"
                "pub struct CsrfTokenManager;\n"
                "impl CsrfTokenManager {\n"
                "    pub fn issue_token(&self) -> Result<SecretString, Err> { todo!() }\n"
                "}\n\n"
                "pub struct ApiKeyStore;\n"
                "impl ApiKeyStore {\n"
                "    pub fn issue(&mut self) -> Result<IssuedApiKey, Err> { todo!() }\n"
                "    pub fn rotate_with_grace(&mut self) -> Result<IssuedApiKey, Err> { todo!() }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_course.verify_token_issuer_secret_string_returns(root, errors)
            self.assertEqual(errors, [])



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
            self.assertEqual(len(errors), 5, errors)
            joined = "\n".join(errors)
            self.assertIn("`KeyedTtlStore::try_new(...)`", joined)
            self.assertIn("`KeyBlinder::try_new(...)`", joined)
            self.assertIn("empty manual `impl ZeroizeOnDrop for BadStore {}`", joined)
            self.assertIn("`state: impl Into<String>`", joined)
            self.assertIn("`selector: impl Into<String>`", joined)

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

    def test_real_repo_passes_verifier_sealing_secret_derives_and_duplicate_nearmiss(
        self,
    ) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_verifier_sealing_and_secret_derives(repo_root, errors)
        verify_course.verify_no_duplicate_compile_fail_blocks(repo_root, errors)
        self.assertEqual(errors, [])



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
            self.assertEqual(len(findings), 3, findings)
            self.assertEqual(findings[0]["file"], "examples/demo-inline/src/lib.rs")
            self.assertEqual(findings[0]["line"], 4)
            self.assertEqual(findings[0]["kind"], "missing_safety_comment")
            self.assertEqual(findings[1]["file"], "examples/demo-inline/src/lib.rs")
            self.assertEqual(findings[1]["line"], 10)
            self.assertEqual(findings[1]["kind"], "missing_safety_comment")
            self.assertEqual(findings[2]["file"], "examples/demo-inline/src/lib.rs")
            self.assertEqual(findings[2]["line"], 13)
            self.assertEqual(findings[2]["kind"], "unsealed_verifier_trait")
            self.assertEqual(findings[2]["item_name"], "FakeVerifier")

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


class TestWave3BlockingInAsyncExamplesGuardrail(unittest.TestCase):
    def test_examples_rs_rejects_blocking_fs_and_sleep_in_async_fn_and_exempts_cfg_test(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "demo-async" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)

            # Negative 1: direct std::fs and std::thread::sleep inside async fn
            bad_code = (
                "pub async fn load_cfg() -> String {\n"
                "    std::thread::sleep(std::time::Duration::from_millis(5));\n"
                '    std::fs::read_to_string("cfg.toml").unwrap_or_default()\n'
                "}\n"
            )
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, bad_code, root, errors
            )
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("std::fs::*" in e for e in errors))
            self.assertTrue(any("std::thread::sleep" in e for e in errors))

            # Negative 2: imported `use std::fs;` and `use std::thread;`
            bad_imported = (
                "use std::fs;\n"
                "use std::thread;\n"
                "pub async fn handle() {\n"
                "    thread::sleep(std::time::Duration::from_millis(1));\n"
                '    let _ = fs::read("a.bin");\n'
                "}\n"
            )
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, bad_imported, root, errors
            )
            self.assertEqual(len(errors), 2, errors)

            # Positive: spawn_blocking + #[cfg(test)] helper
            ok_code = (
                "pub async fn load_cfg() -> String {\n"
                "    tokio::task::spawn_blocking(|| {\n"
                '        std::fs::read_to_string("cfg.toml").unwrap_or_default()\n'
                "    }).await.unwrap_or_default()\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    async fn helper() {\n"
                '        let _ = std::fs::read_to_string("fixture.txt");\n'
                "        std::thread::sleep(std::time::Duration::from_millis(1));\n"
                "    }\n"
                "}\n"
            )
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, ok_code, root, errors
            )
            self.assertEqual(errors, [])

    def test_no_verifier_wildcard_imports_passes_real_repo_and_catches_reintroduction(
        self,
    ) -> None:
        # Positive: real repo has zero wildcard imports under scripts/verifier/
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_no_verifier_wildcard_imports(real_root, real_errors)
        self.assertEqual(real_errors, [])

        # Negative & positive synthetic repos
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vdir = root / "scripts" / "verifier"
            vdir.mkdir(parents=True)
            (vdir / "good.py").write_text(
                "from verifier.core import Stats, CodeBlock\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_no_verifier_wildcard_imports(root, errors)
            self.assertEqual(errors, [])

            (vdir / "bad.py").write_text(
                "from verifier.core import *\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_no_verifier_wildcard_imports(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("wildcard-import lint", errors[0])
            self.assertIn("scripts/verifier/bad.py:1", errors[0])

    def test_stack_buf_and_zeroization_guardrails_catch_non_volatile_fill_and_utf8_panics(
        self,
    ) -> None:
        # Positive: real repo passes
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_stack_buf_and_zeroization_guardrails(real_root, real_errors)
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            nostd_src = root / "examples" / "level-10-nostd" / "src"
            nostd_src.mkdir(parents=True)
            sec_src = root / "examples" / "level-11-security" / "src"
            sec_src.mkdir(parents=True)
            nostd_tests = root / "examples" / "level-10-nostd" / "tests"
            nostd_tests.mkdir(parents=True)

            # Negative: non-volatile .fill(0) in *zeroize* prod fn + from_utf8().expect()/unwrap()
            (nostd_src / "buf.rs").write_text(
                "pub fn clear_zeroize(buf: &mut [u8]) {\n"
                "    buf.fill(0);\n"
                "}\n"
                "pub fn as_str(b: &[u8]) -> &str {\n"
                '    core::str::from_utf8(b).expect("utf8")\n'
                "}\n",
                encoding="utf-8",
            )
            (sec_src / "telemetry.rs").write_text(
                "pub fn decode(b: &[u8]) -> &str {\n"
                "    std::str::from_utf8(b).unwrap()\n"
                "}\n",
                encoding="utf-8",
            )
            # Allowed: tests/ directory and #[cfg(test)] blocks
            (nostd_tests / "integration.rs").write_text(
                "pub fn test_zeroize(buf: &mut [u8]) { buf.fill(0); }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(any("stack-buf-zeroize lint" in e and "clear_zeroize" in e for e in errors))
            self.assertTrue(any("nostd-utf8-panic lint" in e and "level-10-nostd" in e for e in errors))
            self.assertTrue(any("nostd-utf8-panic lint" in e and "level-11-security" in e for e in errors))

            # Positive: volatile_zeroize + Result-returning from_utf8 + #[cfg(test)] exemptions
            (nostd_src / "buf.rs").write_text(
                "pub fn clear_zeroize(buf: &mut [u8]) {\n"
                "    volatile_zeroize(buf);\n"
                "}\n"
                "pub fn try_as_str(b: &[u8]) -> Result<&str, core::str::Utf8Error> {\n"
                "    core::str::from_utf8(b)\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn helper_zeroize(b: &mut [u8]) { b.fill(0); }\n"
                "    fn parse(b: &[u8]) -> &str { core::str::from_utf8(b).unwrap() }\n"
                "}\n",
                encoding="utf-8",
            )
            (sec_src / "telemetry.rs").write_text(
                "pub fn decode(b: &[u8]) -> Result<&str, core::str::Utf8Error> {\n"
                "    std::str::from_utf8(b)\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                '    fn ok(b: &[u8]) -> &str { std::str::from_utf8(b).expect("test utf8") }\n'
                "}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(root, errors)
            self.assertEqual(errors, [])

    def test_stack_buf_guardrails_reject_duplicate_struct_stack_buf_outside_primitives(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sec_src = root / "examples" / "level-11-security" / "src"
            sec_src.mkdir(parents=True)
            ex_src = root / "exercises" / "ex-11-hardening" / "src"
            ex_src.mkdir(parents=True)
            prim_src = root / "examples" / "stack-buf-primitives" / "src"
            prim_src.mkdir(parents=True)

            # Negative: duplicate `struct StackBuf` in examples/ and exercises/
            (sec_src / "provenance.rs").write_text(
                "struct StackBuf<const N: usize> { buf: [u8; N], len: usize }\n",
                encoding="utf-8",
            )
            (ex_src / "helper.rs").write_text(
                "pub struct StackBuf { data: [u8; 64] }\n",
                encoding="utf-8",
            )
            # Allowed: inside stack-buf-primitives itself
            (prim_src / "lib.rs").write_text(
                "pub struct StackBuf<const N: usize> { buf: [u8; N] }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any("stack-buf-duplication lint" in e and "level-11-security" in e for e in errors)
            )
            self.assertTrue(
                any("stack-buf-duplication lint" in e and "ex-11-hardening" in e for e in errors)
            )

            # Positive: reusing stack_buf_primitives::FixedBuf (and #[cfg(test)] mentions) passes
            (sec_src / "provenance.rs").write_text(
                "use stack_buf_primitives::FixedBuf;\n"
                "pub fn build() -> FixedBuf<64> { FixedBuf::new() }\n"
                "#[cfg(test)]\n"
                "mod tests { struct StackBuf { _x: u8 } }\n",
                encoding="utf-8",
            )
            (ex_src / "helper.rs").write_text(
                "use stack_buf_primitives::volatile_zeroize;\n"
                "pub fn wipe(b: &mut [u8]) { volatile_zeroize(b); }\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(root, errors)
            self.assertEqual(errors, [])

    def test_exercises_zeroization_guardrail_enforced_unless_forbid_unsafe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex_src.mkdir(parents=True)

            # `lib.rs` marks `fixed_buf` with `#[forbid(unsafe_code)]`, but NOT `mmio`.
            (ex_src / "lib.rs").write_text(
                "#[forbid(unsafe_code)]\npub mod fixed_buf;\npub mod mmio;\n",
                encoding="utf-8",
            )
            # Safe module protected by `#[forbid(unsafe_code)]` on `mod fixed_buf;`: exempted
            (ex_src / "fixed_buf.rs").write_text(
                "pub fn clear_zeroize(b: &mut [u8]) { b.fill(0); }\n",
                encoding="utf-8",
            )
            # Module without `forbid(unsafe_code)`: MUST be flagged for non-volatile `.fill(0)`
            (ex_src / "mmio.rs").write_text(
                "pub fn clear_zeroize(b: &mut [u8]) { b.fill(0); }\n",
                encoding="utf-8",
            )
            # Another crate with `#![forbid(unsafe_code)]` at file level: exempted
            ex_safe = root / "exercises" / "ex-11-hardening" / "src"
            ex_safe.mkdir(parents=True)
            (ex_safe / "lib.rs").write_text(
                "#![forbid(unsafe_code)]\npub fn wipe_zeroize(b: &mut [u8]) { b.fill(0); }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("exercises/ex-10-nostd-mmio/src/mmio.rs", errors[0])
            self.assertIn("stack-buf-zeroize lint", errors[0])

    def test_from_request_parts_rejects_raw_identity_headers_and_permits_negative_tests(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            snippet_file = (
                root / "examples" / "level-06-web-security" / "tests" / "lesson_snippets.rs"
            )
            snippet_file.parent.mkdir(parents=True)

            # Negative: impl FromRequestParts trusting raw x-user-id / x-tenant-id / x-role
            bad_code = (
                "struct AuthenticatedUser { user_id: u64, tenant_id: u64 }\n"
                "impl FromRequestParts<Arc<AppState>> for AuthenticatedUser {\n"
                "    type Rejection = StatusCode;\n"
                "    async fn from_request_parts(parts: &mut Parts, _state: &Arc<AppState>) -> Result<Self, Self::Rejection> {\n"
                '        let uid = parts.headers.get("x-user-id").ok_or(StatusCode::UNAUTHORIZED)?;\n'
                '        let tid = parts.headers.get("x-tenant-id").ok_or(StatusCode::UNAUTHORIZED)?;\n'
                '        let _role = parts.headers.get("x-role");\n'
                "        Ok(Self { user_id: 1, tenant_id: 2 })\n"
                "    }\n"
                "}\n"
            )
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                snippet_file, bad_code, root, errors
            )
            self.assertTrue(
                any("trusts raw identity header(s)" in e and "x-user-id" in e for e in errors),
                errors,
            )

            # Positive: impl FromRequestParts calls Actor::authenticate AND negative test sends raw headers
            ok_code = (
                "struct AuthenticatedUser { actor: Actor }\n"
                "impl FromRequestParts<Arc<AuthIssuer>> for AuthenticatedUser {\n"
                "    type Rejection = StatusCode;\n"
                "    async fn from_request_parts(parts: &mut Parts, state: &Arc<AuthIssuer>) -> Result<Self, Self::Rejection> {\n"
                '        let token = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).ok_or(StatusCode::UNAUTHORIZED)?;\n'
                "        let actor = Actor::authenticate(token, state.as_ref()).map_err(|_| StatusCode::UNAUTHORIZED)?;\n"
                "        Ok(Self { actor })\n"
                "    }\n"
                "}\n"
                "#[tokio::test]\n"
                "async fn rejects_raw_headers_with_401() {\n"
                '    let req = Request::builder().header("x-user-id", "42").header("x-tenant-id", "7").header("x-role", "admin");\n'
                "    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);\n"
                "}\n"
            )
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                snippet_file, ok_code, root, errors
            )
            self.assertEqual(errors, [])

    def test_canonical_encoder_no_panics_passes_real_repo_and_catches_prod_unwraps(
        self,
    ) -> None:
        # Positive: real repo L9/L11 canonical encoders have zero prod .expect()/.unwrap()
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_canonical_encoder_no_panics(real_root, real_errors)
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            prov = root / "examples" / "level-11-security" / "src" / "policy" / "provenance.rs"
            prov.parent.mkdir(parents=True)

            # Negative: production .expect() and .unwrap()
            prov.write_text(
                "fn encode_dsse_pae(payload: &[u8]) -> Vec<u8> {\n"
                '    let mut out = Vec::new();\n'
                '    write_len(&mut out, payload).expect("write");\n'
                "    write_len(&mut out, payload).unwrap();\n"
                "    out\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_canonical_encoder_no_panics(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("canonical-encoder-no-panic lint" in e for e in errors))

            # Positive: Result propagation in prod, expect/unwrap only inside #[cfg(test)]
            prov.write_text(
                "fn encode_dsse_pae<S: ByteSink>(sink: &mut S, payload: &[u8]) -> Result<(), S::Error> {\n"
                "    write_len(sink, payload)?;\n"
                "    Ok(())\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn roundtrip() {\n"
                '        let _ = serde_json::to_string(&1).expect("ok");\n'
                "        let _ = Some(1).unwrap();\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_canonical_encoder_no_panics(root, errors)
            self.assertEqual(errors, [])

    def test_typestate_aliased_phantom_data_triggers_all_four_violations(self) -> None:
        code = (
            "use std::marker::PhantomData as Pd;\n"
            "pub struct Active;\n"
            "pub struct Session<S> {\n"
            "    pub token: String,\n"
            "    _state: Pd<S>,\n"
            "}\n"
            "impl Session<Active> {\n"
            "    pub fn new(token: String) -> Self {\n"
            "        Self { token, _state: Pd }\n"
            "    }\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course._verify_typestate_code(code, "aliased_phantom.rs", errors)
        joined = "\n".join(errors)
        self.assertIn("encapsulated inside a `mod` boundary", joined, errors)
        self.assertIn("must not expose `pub` fields", joined, errors)
        self.assertIn("PhantomData<fn() -> ...>", joined, errors)
        self.assertIn("bind its state parameter to a `mod sealed` state trait", joined, errors)

    def test_jwt_claims_rejects_qualified_std_string_and_usize_exp(self) -> None:
        code = (
            "pub struct Claims {\n"
            "    pub sub: std::string::String,\n"
            "    pub iss: std::string::String,\n"
            "    pub aud: std::string::String,\n"
            "    pub exp: usize,\n"
            "    pub iat: u64,\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course.verify_jwt_claims_guardrails(code, "jwt.rs", errors)
        joined = "\n".join(errors)
        self.assertIn("`aud`", joined, errors)
        self.assertIn("`exp: usize`", joined, errors)

    def test_level04_tokio_no_production_panics_guardrail(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        # 1) Real examples/level-04-tokio/src/ files must pass with zero panic violations
        src_root = repo_root / "examples" / "level-04-tokio" / "src"
        real_errors: list[str] = []
        for rs_file in sorted(src_root.rglob("*.rs")):
            text = rs_file.read_text(encoding="utf-8")
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, text, repo_root, real_errors
            )
        panic_errors = [e for e in real_errors if "level04-tokio-no-panic lint" in e]
        self.assertEqual(panic_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "level-04-tokio" / "src" / "sample.rs"
            target.parent.mkdir(parents=True)

            # 2) Negative: production .expect() and assert_eq! must be rejected
            bad_code = (
                "pub fn bad_fn(x: Option<u32>, a: u32, b: u32) -> u32 {\n"
                '    assert_eq!(a, b, "conflict");\n'
                '    x.expect("must exist")\n'
                "}\n"
            )
            target.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                target, bad_code, root, errors
            )
            panic_hits = [e for e in errors if "level04-tokio-no-panic lint" in e]
            self.assertEqual(len(panic_hits), 2, panic_hits)
            self.assertTrue(any("assert_eq!(...)" in e for e in panic_hits))
            self.assertTrue(any(".expect(...)" in e for e in panic_hits))

            # 3) Positive: Result propagation in production, expect/assert_eq! only inside #[cfg(test)]
            good_code = (
                "pub fn good_fn(x: Option<u32>) -> Result<u32, &'static str> {\n"
                '    x.ok_or("missing")\n'
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn test_good() {\n"
                '        assert_eq!(good_fn(Some(7)).expect("ok"), 7);\n'
                "    }\n"
                "}\n"
            )
            target.write_text(good_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                target, good_code, root, errors
            )
            panic_hits = [e for e in errors if "level04-tokio-no-panic lint" in e]
            self.assertEqual(panic_hits, [])

    def test_level12_verification_no_production_expect_guardrail(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        # 1) Real examples/level-12-verification/src/ files must pass with zero production .expect() calls
        src_root = repo_root / "examples" / "level-12-verification" / "src"
        real_errors: list[str] = []
        for rs_file in sorted(src_root.rglob("*.rs")):
            text = rs_file.read_text(encoding="utf-8")
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, text, repo_root, real_errors
            )
        expect_errors = [
            e for e in real_errors if "level12-verification-no-expect lint" in e
        ]
        self.assertEqual(expect_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "level-12-verification" / "src" / "sample.rs"
            target.parent.mkdir(parents=True)

            # 2) Negative: production .expect() must be rejected
            bad_code = (
                "pub fn bad_decode(x: Option<usize>) -> usize {\n"
                '    x.expect("overflow")\n'
                "}\n"
            )
            target.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                target, bad_code, root, errors
            )
            expect_hits = [
                e for e in errors if "level12-verification-no-expect lint" in e
            ]
            self.assertEqual(len(expect_hits), 1, expect_hits)
            self.assertTrue(any(".expect(...)" in e for e in expect_hits))

            # 3) Positive: typed Result in production, .expect() only inside #[cfg(test)]
            good_code = (
                "pub fn good_decode(x: Option<usize>) -> Result<usize, &'static str> {\n"
                '    x.ok_or("overflow")\n'
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn test_good() {\n"
                '        assert_eq!(good_decode(Some(5)).expect("ok"), 5);\n'
                "    }\n"
                "}\n"
            )
            target.write_text(good_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                target, good_code, root, errors
            )
            expect_hits = [
                e for e in errors if "level12-verification-no-expect lint" in e
            ]
            self.assertEqual(expect_hits, [])

    def test_shared_primitive_deduplication_guardrails(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        # 1) Real workspace files must pass with zero deduplication lint errors
        for rel in (
            "examples/level-03-cli/src/main.rs",
            "examples/ttl-store/src/keyed.rs",
        ):
            path = repo_root / rel
            text = path.read_text(encoding="utf-8")
            real_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                path, text, repo_root, real_errors
            )
            dedup_errors = [e for e in real_errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(dedup_errors, [], f"Unexpected errors in {rel}: {dedup_errors}")

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            # 2) Negative: local `fn filter_lines_bounded` in level-03-cli/src/main.rs is rejected
            cli_main = root / "examples" / "level-03-cli" / "src" / "main.rs"
            cli_main.parent.mkdir(parents=True)
            bad_cli = "fn filter_lines_bounded() -> usize { 0 }\n"
            cli_main.write_text(bad_cli, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                cli_main, bad_cli, root, errors
            )
            dedup_hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(dedup_hits), 1, dedup_hits)
            self.assertIn("filter_lines_bounded", dedup_hits[0])

            # 3) Positive: delegating in level-03-cli/src/main.rs passes
            good_cli = (
                "use level_03_core_lib::filter_lines_bounded;\n"
                "fn run() { let _ = filter_lines_bounded; }\n"
            )
            cli_main.write_text(good_cli, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                cli_main, good_cli, root, errors
            )
            self.assertEqual(
                [e for e in errors if "shared-primitive-dedup lint" in e], []
            )

            # 4) Negative: duplicated HMAC framing helpers in ttl-store/src/keyed.rs are rejected
            ttl_keyed = root / "examples" / "ttl-store" / "src" / "keyed.rs"
            ttl_keyed.parent.mkdir(parents=True)
            bad_ttl = (
                "fn init_hmac_sha256(_key: &[u8]) {}\n"
                "fn compute_hs256_mac_framed(_key: &[u8], _p: &[u8], _parts: &[&[u8]]) {}\n"
            )
            ttl_keyed.write_text(bad_ttl, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ttl_keyed, bad_ttl, root, errors
            )
            dedup_hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(dedup_hits), 2, dedup_hits)
            self.assertTrue(any("init_hmac_sha256" in e for e in dedup_hits))
            self.assertTrue(any("compute_hs256_mac_framed" in e for e in dedup_hits))

            # 5) Positive: delegating to secret_primitives::hmac_framing passes
            good_ttl = (
                "use secret_primitives::hmac_framing::compute_hs256_mac_framed;\n"
                "fn derive() { let _ = compute_hs256_mac_framed; }\n"
            )
            ttl_keyed.write_text(good_ttl, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ttl_keyed, good_ttl, root, errors
            )
            self.assertEqual(
                [e for e in errors if "shared-primitive-dedup lint" in e], []
            )

    def test_ed25519_dedup_l6_drift_stack_buf_utf8_and_secret_trait_impl_guardrails(
        self,
    ) -> None:
        repo_root = SCRIPTS_DIR.parent

        # (a) Duplicate is_canonical_ed25519_y rejected outside examples/token-primitives/, allowed inside
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            dup_rs = root / "examples" / "level-05-web-db" / "src" / "auth" / "jwks.rs"
            dup_rs.parent.mkdir(parents=True)
            dup_code = "fn is_canonical_ed25519_y(b: &[u8; 32]) -> bool { b[0] < 0xed }\n"
            dup_rs.write_text(dup_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                dup_rs, dup_code, root, errors
            )
            ed_hits = [e for e in errors if "is_canonical_ed25519_y" in e]
            self.assertEqual(len(ed_hits), 1, errors)
            self.assertIn("CanonicalEd25519Key", ed_hits[0])

            canon_rs = root / "examples" / "token-primitives" / "src" / "ed25519.rs"
            canon_rs.parent.mkdir(parents=True)
            canon_rs.write_text(dup_code, encoding="utf-8")
            canon_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                canon_rs, dup_code, root, canon_errors
            )
            self.assertEqual(
                [e for e in canon_errors if "is_canonical_ed25519_y" in e], []
            )

            # (b) Drifted AuthIssuer::new() and StoredPasskey { ... } rejected in Level 6 lessons
            l6_lesson = (
                root
                / "level-06-web-and-application-security"
                / "01b-passkeys-argon2id-and-mfa-hardening.md"
            )
            l6_lesson.parent.mkdir(parents=True)
            drifted_block = verify_course.CodeBlock(
                file_path=l6_lesson,
                line_no=100,
                fence_len=3,
                info="rust,ignore",
                body=(
                    "let issuer = AuthIssuer::new();\n"
                    "let pk = StoredPasskey { owner_user_id: 1, frozen: false };\n"
                ),
            )
            l6_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(drifted_block, root, l6_errors)
            self.assertTrue(
                any("AuthIssuer::new()" in e and "AuthIssuer::try_new()" in e for e in l6_errors),
                l6_errors,
            )
            self.assertTrue(
                any("StoredPasskey" in e and "StoredPasskey::try_new" in e for e in l6_errors),
                l6_errors,
            )

            clean_block = verify_course.CodeBlock(
                file_path=l6_lesson,
                line_no=120,
                fence_len=3,
                info="rust,ignore",
                body=(
                    "let issuer = AuthIssuer::try_new()?;\n"
                    "let pk = StoredPasskey::try_new(1, key_bytes, 0, false)?;\n"
                ),
            )
            clean_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(clean_block, root, clean_errors)
            self.assertEqual(clean_errors, [])

            # (c) stack-buf-primitives in _UTF8_NO_PANIC_CRATES rejects from_utf8(...).unwrap()
            sb_rs = root / "examples" / "stack-buf-primitives" / "src" / "lib.rs"
            sb_rs.parent.mkdir(parents=True)
            sb_code = 'pub fn bad_str(b: &[u8]) -> &str { core::str::from_utf8(b).unwrap() }\n'
            sb_rs.write_text(sb_code, encoding="utf-8")
            sb_errors: list[str] = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(root, sb_errors)
            self.assertTrue(
                any("nostd-utf8-panic lint" in e and "stack-buf-primitives" in e for e in sb_errors),
                sb_errors,
            )

            # (d) forbidden_secret_trait_impl diagnostic formatting in verify_verifier_sealing_and_secret_derives
            mock_rs = root / "examples" / "level-06-web-security" / "src" / "secret.rs"
            mock_rs.parent.mkdir(parents=True)
            mock_rs.write_text("pub struct ApiSecret;\n", encoding="utf-8")
            fake_payload = {
                "findings": [
                    {
                        "audit": "verifier",
                        "file": "examples/level-06-web-security/src/secret.rs",
                        "line": 12,
                        "kind": "forbidden_secret_trait_impl",
                        "item_name": "ApiSecret",
                        "forbidden_derives": ["Serialize", "PartialEq"],
                    }
                ]
            }
            trait_errors: list[str] = []
            with mock.patch(
                "verifier.security_checks.run_ex_guard_audit",
                return_value=fake_payload,
            ):
                verify_course.verify_verifier_sealing_and_secret_derives(root, trait_errors)
            self.assertEqual(len(trait_errors), 1, trait_errors)
            self.assertIn("secret-derive lint", trait_errors[0])
            self.assertIn("ApiSecret", trait_errors[0])
            self.assertIn("manually implement Serialize, PartialEq", trait_errors[0])

        # Verify real workspace stack-buf-primitives passes UTF-8 no-panic guardrail
        real_sb_errors: list[str] = []
        verify_course.verify_stack_buf_and_zeroization_guardrails(repo_root, real_sb_errors)
        self.assertEqual(
            [e for e in real_sb_errors if "stack-buf-primitives" in e], []
        )

    def test_app_state_pub_auth_key_and_order_by_format_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            web_rs = root / "examples" / "level-05-web-db" / "src" / "web.rs"
            web_rs.parent.mkdir(parents=True, exist_ok=True)

            # 1) `pub auth_key` and `pub(crate) auth_key` on `struct AppState` must fail.
            for visibility in ("pub", "pub(crate)"):
                bad_state = (
                    "pub struct AppState {\n"
                    "    db: LibsqlStore,\n"
                    f"    {visibility} auth_key: Hs256Key,\n"
                    "}\n"
                )
                errs: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    web_rs, bad_state, root, errs
                )
                self.assertTrue(
                    any("pub auth_key" in e and "struct AppState" in e for e in errs),
                    f"expected pub auth_key failure for `{visibility}`, got {errs}",
                )

            # 2) Private `auth_key` on `struct AppState` passes.
            good_state = (
                "pub struct AppState {\n"
                "    db: LibsqlStore,\n"
                "    auth_key: Hs256Key,\n"
                "}\n"
            )
            ok_errs: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                web_rs, good_state, root, ok_errs
            )
            self.assertEqual(ok_errs, [])

            # 3) `format!("ORDER BY ..."` (single-line and multiline) in security modules must fail.
            inj_rs = root / "examples" / "level-06-web-security" / "src" / "injection.rs"
            inj_rs.parent.mkdir(parents=True, exist_ok=True)
            for bad_order in (
                'pub fn to_sql(col: &str) -> String { format!("ORDER BY {} ASC", col) }\n',
                'pub fn to_sql(col: &str) -> String {\n    format!(\n        "ORDER BY {} DESC",\n        col\n    )\n}\n',
            ):
                fmt_errs: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    inj_rs, bad_order, root, fmt_errs
                )
                self.assertTrue(
                    any('format!("ORDER BY ..."' in e for e in fmt_errs),
                    f"expected ORDER BY format! failure, got {fmt_errs}",
                )

            # 4) Zero-allocation `const fn to_sql -> &'static str` passes, and `#[cfg(test)]` / comments are exempt.
            good_order = (
                "// Do not use format!(\"ORDER BY {}\") here\n"
                "pub const fn to_sql(desc: bool) -> &'static str {\n"
                '    if desc { "ORDER BY id DESC" } else { "ORDER BY id ASC" }\n'
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn test_helper() {\n"
                '        let _ = format!("ORDER BY {} ASC", "id");\n'
                "    }\n"
                "}\n"
            )
            good_order_errs: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                inj_rs, good_order, root, good_order_errs
            )
            self.assertEqual(good_order_errs, [])

        # 5) Verify real workspace files pass the new guardrails.
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        for rel in (
            "examples/level-05-web-db/src/web.rs",
            "examples/level-06-web-security/src/injection.rs",
        ):
            target = repo_root / rel
            real_errs: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                target, target.read_text(encoding="utf-8"), repo_root, real_errs
            )
            self.assertEqual(real_errs, [], f"unexpected errors on {rel}: {real_errs}")

    def test_primitive_security_policy_enums_and_https_issuer_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            # 1) Negative: raw bool on all 5 targeted APIs must fail.
            token_policy_rs = root / "examples" / "token-primitives" / "src" / "jwt" / "policy.rs"
            token_policy_rs.parent.mkdir(parents=True, exist_ok=True)
            errs: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                token_policy_rs,
                "pub struct JwtHeaderPolicy<'a> { pub validate_kid_chars: bool, pub expected_typ: Option<&'a str> }\n",
                root,
                errs,
            )
            self.assertTrue(
                any("JwtHeaderPolicy" in e and "KidValidationMode" in e for e in errs),
                errs,
            )

            token_verify_rs = root / "examples" / "token-primitives" / "src" / "jwt" / "verify.rs"
            errs = []
            verify_course.verify_rust_file_security_drift_guardrails(
                token_verify_rs,
                "pub fn split_jwt_parts(token: &str, require_non_empty_sig: bool) -> Result<(), ()> { Ok(()) }\n",
                root,
                errs,
            )
            self.assertTrue(
                any("split_jwt_parts" in e and "SignatureRequirement" in e for e in errs),
                errs,
            )

            cors_rs = root / "examples" / "authority-primitives" / "src" / "cors.rs"
            cors_rs.parent.mkdir(parents=True, exist_ok=True)
            for fn_name in ("validate_with_credentials", "parse_with_credentials"):
                errs = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    cors_rs,
                    f"impl CorsAllowOrigin {{\n    pub fn {fn_name}(raw: &str, allow_credentials: bool) {{}}\n}}\n",
                    root,
                    errs,
                )
                self.assertTrue(
                    any(f"CorsAllowOrigin::{fn_name}" in e and "CorsCredentialsMode" in e for e in errs),
                    f"expected failure for {fn_name}, got {errs}",
                )

            gql_policy_rs = root / "examples" / "graphql-guard-primitives" / "src" / "policy.rs"
            gql_policy_rs.parent.mkdir(parents=True, exist_ok=True)
            errs = []
            verify_course.verify_rust_file_security_drift_guardrails(
                gql_policy_rs,
                "pub struct GraphQlGuardPolicy { pub allow_introspection: bool }\n",
                root,
                errs,
            )
            self.assertTrue(
                any("GraphQlGuardPolicy" in e and "IntrospectionPolicy" in e for e in errs),
                errs,
            )

            gql_doc_rs = root / "examples" / "graphql-guard-primitives" / "src" / "document.rs"
            errs = []
            verify_course.verify_rust_file_security_drift_guardrails(
                gql_doc_rs,
                "pub fn sanitize_graphql_error(message: &str, allow_field_suggestions: bool) -> &str { message }\n",
                root,
                errs,
            )
            self.assertTrue(
                any("sanitize_graphql_error" in e and "FieldSuggestionPolicy" in e for e in errs),
                errs,
            )

            # 2) Negative: `.expect(` inside `impl HttpsIssuer` must fail.
            issuer_rs = root / "examples" / "authority-primitives" / "src" / "issuer.rs"
            errs = []
            verify_course.verify_rust_file_security_drift_guardrails(
                issuer_rs,
                "impl HttpsIssuer {\n    pub fn authority(&self) -> &str { self.raw.split_once(\"://\").expect(\"valid\").1 }\n}\n",
                root,
                errs,
            )
            self.assertTrue(
                any("impl HttpsIssuer" in e and ".expect(" in e for e in errs),
                errs,
            )

            # 3) Positive + comment/string/#[cfg(test)] exclusions must pass with 0 errors.
            ok_issuer = (
                "// Previously used .expect(\"validated\") before caching offsets.\n"
                "impl HttpsIssuer {\n"
                "    pub fn authority(&self) -> &str { let _doc = \".expect(\"; &self.raw[8..] }\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn test_issuer() {\n"
                "        let _ = Some(1).expect(\"allowed in cfg(test)\");\n"
                "    }\n"
                "}\n"
            )
            errs = []
            verify_course.verify_rust_file_security_drift_guardrails(issuer_rs, ok_issuer, root, errs)
            self.assertEqual(errs, [])

            ok_token = (
                "// validate_kid_chars: bool replaced by KidValidationMode\n"
                "pub struct JwtHeaderPolicy<'a> { pub kid_validation: KidValidationMode, pub expected_typ: Option<&'a str> }\n"
                "pub fn split_jwt_parts(token: &str, signature_requirement: SignatureRequirement) -> Result<(), ()> { Ok(()) }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    pub struct JwtHeaderPolicy { pub flag: bool }\n"
                "    fn split_jwt_parts(_t: &str, _req: bool) {}\n"
                "}\n"
            )
            errs = []
            verify_course.verify_rust_file_security_drift_guardrails(token_policy_rs, ok_token, root, errs)
            self.assertEqual(errs, [])

        # 4) Verify all real workspace `.rs` files under the 3 primitive crates pass with 0 errors.
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        for crate in ("token-primitives", "authority-primitives", "graphql-guard-primitives"):
            src_dir = repo_root / "examples" / crate / "src"
            rs_files = sorted(src_dir.rglob("*.rs"))
            self.assertTrue(rs_files, f"expected .rs files under {src_dir}")
            for rs_file in rs_files:
                real_errs: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, rs_file.read_text(encoding="utf-8"), repo_root, real_errs
                )
                self.assertEqual(
                    real_errs,
                    [],
                    f"unexpected guardrail errors on {rs_file.relative_to(repo_root)}: {real_errs}",
                )

    def test_crate_aware_typestate_and_security_parity_fixes(self) -> None:
        from verifier.snapshot import RepoSnapshot, use_snapshot

        # 1) Real examples/authority-primitives/src/{authority,owned}.rs pass with 0 typestate errors
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        for fname in ("authority.rs", "owned.rs"):
            rs_path = repo_root / "examples" / "authority-primitives" / "src" / fname
            errs: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_path, rs_path.read_text(encoding="utf-8"), repo_root, errs
            )
            self.assertEqual(errs, [], f"unexpected typestate errors on {fname}: {errs}")

        # 2) Multi-file crate typestate: valid cross-file sealed trait passes, sibling bad marker fails
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "demo-authority" / "src"
            src_dir.mkdir(parents=True)
            (root / "examples" / "demo-authority" / "Cargo.toml").write_text(
                '[package]\nname = "demo-authority"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            policy_rs = src_dir / "policy.rs"
            authority_rs = src_dir / "authority.rs"
            bad_marker_rs = src_dir / "bad_marker.rs"
            policy_rs.write_text(
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait PolicyState: sealed::Sealed {}\n"
                "pub struct SafeState(());\n"
                "impl sealed::Sealed for SafeState {}\n"
                "impl PolicyState for SafeState {}\n",
                encoding="utf-8",
            )
            authority_rs.write_text(
                "use std::marker::PhantomData;\n"
                "use crate::policy::PolicyState;\n"
                "pub struct VerifiedAuthority<S: PolicyState> { _state: PhantomData<fn() -> S> }\n",
                encoding="utf-8",
            )
            bad_marker_rs.write_text(
                "pub struct BadMarker;\n"
                "impl crate::policy::sealed::Sealed for BadMarker {}\n",
                encoding="utf-8",
            )

            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                ok_errs: list[str] = []
                verify_course.verify_rust_file_typestate_compliance(
                    authority_rs, authority_rs.read_text(encoding="utf-8"), root, ok_errs
                )
                self.assertEqual(ok_errs, [], ok_errs)

                bad_errs: list[str] = []
                verify_course.verify_rust_file_typestate_compliance(
                    bad_marker_rs, bad_marker_rs.read_text(encoding="utf-8"), root, bad_errs
                )
                self.assertTrue(
                    any("BadMarker" in e for e in bad_errs),
                    f"expected BadMarker violation, got: {bad_errs}",
                )

            # 3) pub(crate) token issuer returning raw String is caught (no longer skipped by `"pub "`)
            issuer_rs = root / "examples" / "demo-issuer" / "src" / "lib.rs"
            issuer_rs.parent.mkdir(parents=True)
            issuer_rs.write_text(
                "pub(crate) fn issue_session_token() -> String { String::new() }\n",
                encoding="utf-8",
            )
            issuer_errs: list[str] = []
            verify_course.verify_token_issuer_secret_string_returns(root, issuer_errs)
            self.assertTrue(
                any("issue_session_token" in e for e in issuer_errs),
                f"expected pub(crate) issuer violation, got: {issuer_errs}",
            )

            # 4) exercises/*/src is scanned by verify_invariant_secret_zeroize_guard
            ex_rs = root / "exercises" / "ex-demo-sec" / "src" / "lib.rs"
            ex_rs.parent.mkdir(parents=True)
            ex_rs.write_text(
                "#[derive(Zeroize)]\n"
                "pub struct MinLenSecret(Vec<u8>);\n",
                encoding="utf-8",
            )
            zeroize_errs: list[str] = []
            verify_course.verify_invariant_secret_zeroize_guard(root, zeroize_errs)
            self.assertTrue(
                any("MinLenSecret" in e for e in zeroize_errs),
                f"expected exercises zeroize violation, got: {zeroize_errs}",
            )


class TestDurablePersistentHonestyGuardrail(unittest.TestCase):
    def test_flags_in_memory_only_durable_queue_and_allows_disk_backed_or_dto(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            # 1) Dishonest in-memory-only DurableQueue must be flagged
            bad_crate = root / "examples" / "fake-durable"
            (bad_crate / "src").mkdir(parents=True)
            (bad_crate / "Cargo.toml").write_text(
                '[package]\nname = "fake-durable"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (bad_crate / "src" / "lib.rs").write_text(
                "pub struct DurableQueue {\n    items: Vec<String>,\n}\n",
                encoding="utf-8",
            )

            # 2) Honest disk-backed DurableStore must pass
            good_crate = root / "examples" / "real-durable"
            (good_crate / "src").mkdir(parents=True)
            (good_crate / "Cargo.toml").write_text(
                '[package]\nname = "real-durable"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (good_crate / "src" / "lib.rs").write_text(
                "use std::fs::OpenOptions;\n"
                "pub struct DurableStore { path: String }\n"
                "impl DurableStore {\n"
                "    pub fn flush(&self) -> std::io::Result<()> {\n"
                "        let f = OpenOptions::new().create(true).write(true).open(&self.path)?;\n"
                "        f.sync_all()\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            # 3) Explicit DTO (`PersistentState`) and opted-in test double must pass
            dto_crate = root / "examples" / "dto-only"
            (dto_crate / "src").mkdir(parents=True)
            (dto_crate / "Cargo.toml").write_text(
                '[package]\nname = "dto-only"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (dto_crate / "src" / "lib.rs").write_text(
                "pub struct PersistentState { pub term: u64 }\n",
                encoding="utf-8",
            )
            (dto_crate / "src" / "double.rs").write_text(
                "// verify: in-memory-test-double\n"
                "pub struct DurableMockStore { pub rows: Vec<u8> }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_durable_persistent_honesty(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("DurableQueue", errors[0])
            self.assertIn("durable-naming-honesty lint", errors[0])

    def test_real_repo_passes_durable_persistent_honesty(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_durable_persistent_honesty(repo_root, errors)
        self.assertEqual(errors, [])

    def test_examples_readme_inventory_detects_missing_phantom_and_stale_count(self) -> None:
        from verifier.cargo_checks import verify_examples_readme_inventory

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            examples_dir = root / "examples"
            examples_dir.mkdir(parents=True)
            (examples_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crate-a", "crate-b"]\n',
                encoding="utf-8",
            )

            # 1) Valid 1-to-1 inventory and matching counts passes cleanly.
            (examples_dir / "README.md").write_text(
                "# مساحة العمل\n\n"
                "يوضّح الجدول أدناه الحزم الـ 2 وأمر التحقق.\n\n"
                "## محتوى مساحة العمل (2 حزمة)\n\n"
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`crate-a`** | 1 | وصف أ | `cargo test -p crate-a` |\n"
                "| **`crate-b`** | 2 | وصف ب | `cargo test -p crate-b` |\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_examples_readme_inventory(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # 2) Missing crate row + phantom crate row + stale counts all fail.
            (examples_dir / "README.md").write_text(
                "# مساحة العمل\n\n"
                "يوضّح الجدول أدناه الحزم الـ 9 وأمر التحقق.\n\n"
                "## محتوى مساحة العمل (8 حزمة)\n\n"
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`crate-a`** | 1 | وصف أ | `cargo test -p crate-a` |\n"
                "| **`phantom-z`** | 3 | وهمي | `cargo test -p phantom-z` |\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_examples_readme_inventory(root, bad_errors)
            self.assertTrue(any("crate-b" in e and "missing" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("phantom-z" in e and "phantom" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("claims 9" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("claims 8" in e for e in bad_errors), bad_errors)

    def test_real_repo_passes_examples_readme_inventory(self) -> None:
        from verifier.cargo_checks import verify_examples_readme_inventory

        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_examples_readme_inventory(repo_root, errors)
        self.assertEqual(errors, [])

    def test_rust_files_reject_legacy_addr_of_macros_and_allow_raw_borrows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel_path in (
                "examples/level-07-unsafe/src/lib.rs",
                "exercises/ex-07-unsafe/src/lib.rs",
            ):
                rs_file = root / rel_path
                rs_file.parent.mkdir(parents=True, exist_ok=True)
                bad_src = (
                    "pub fn bad(x: &mut u32) -> (*const u32, *mut u32) {\n"
                    "    let p1 = core::ptr::addr_of!(*x);\n"
                    "    let p2 = std::ptr::addr_of_mut!(*x);\n"
                    "    (p1, p2)\n"
                    "}\n"
                )
                bad_errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, bad_src, root, bad_errors
                )
                self.assertEqual(len(bad_errors), 2, bad_errors)
                self.assertTrue(any("`addr_of!`" in e for e in bad_errors), bad_errors)
                self.assertTrue(any("`addr_of_mut!`" in e for e in bad_errors), bad_errors)

                good_src = (
                    "pub fn good(x: &mut u32) -> (*const u32, *mut u32) {\n"
                    "    // addr_of!(*x) and addr_of_mut!(*x) in comments are ignored\n"
                    '    let _doc = "addr_of_mut!(*x)";\n'
                    "    (&raw const *x, &raw mut *x)\n"
                    "}\n"
                )
                good_errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, good_src, root, good_errors
                )
                self.assertEqual(good_errors, [])

    def test_ex10_security_parity_rejects_string_literal_spoofing_and_uninvoked_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Satisfy non-ex10 exercise parity fixtures so assertions isolate ex-10-nostd-mmio
            ex06_file = root / "exercises" / "ex-06-web-security" / "src" / "lib.rs"
            ex06_file.parent.mkdir(parents=True, exist_ok=True)
            ex06_file.write_text('const P: [&str; 3] = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'const A: &str = " none ";\n'
                'fn f() { resolve_and_pin_alg("unknown-attacker"); }\n'
                "const B: &str = \"SUPPORTED_JWKS_ALGORITHMS JwksResolveError::UnsupportedAlgorithm "
                "JwtHeaderError::AlgNoneRejected DEFAULT_JWT_MAX_TOKEN_AGE_SECS max_token_age_secs "
                "OidcError::MissingAuthorizedParty OidcError::InvalidAuthorizedParty "
                "OidcError::ExcessiveLeeway OidcError::InvalidTimeWindow "
                "OidcError::InvalidIssuedAt OidcError::TokenLifetimeExceeded iat: None\";\n",
                encoding="utf-8",
            )

            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "lib.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file.write_text(
                "const C: &str = \"DEFAULT_MAX_TOKEN_AGE_SECS max_token_age_secs TokenLifetimeExceeded\";\n",
                encoding="utf-8",
            )

            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint() {}\n"
                "pub fn array_index_mask_nospec() {}\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const R: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )

            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True, exist_ok=True)
            ex10_lib = ex10_src / "lib.rs"
            ex10_mmio = ex10_src / "mmio.rs"

            # Positive: real Rust tokens + invoked MMIO guard calls
            ex10_lib.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n"
                "pub const IPPROTO_AH: u8 = 51;\n"
                "pub const ETH_P_8021AD: u16 = 0x88A8;\n"
                "pub const ETH_P_QINQ1: u16 = 0x9100;\n"
                "pub const ETH_P_ARP: u16 = 0x0806;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "pub const ICMP_MIN_HLEN: usize = 4;\n"
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀', 0x8847u16, 0x8864u16, PathError::ControlChar); }\n",
                encoding="utf-8",
            )
            ex10_mmio.write_text(
                "#[cfg(test)] mod tests {\n"
                "    fn run_guards(parsed: &ParsedSource) {\n"
                '        let _ = ex_guard_kit::verify_volatile_read_write_guard("src/mmio.rs", parsed);\n'
                '        let _ = ex_guard_kit::verify_volatile_wait_ready_guard("src/mmio.rs", parsed);\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative 1: string-literal spoofing of ex-10 vectors & bare `try_as_str` identifier
            ex10_lib.write_text(
                'const SPOOF: &str = "FixedStr try_as_str() AccessMode DriverError<SpiE, PinE> '
                "LandlockRelPath MAX_IPV6_EXT_HEADERS IPPROTO_FRAGMENT IPPROTO_ESP IPPROTO_AH "
                "ETH_P_8021AD '🦀' FixedStr::<3> ETH_P_QINQ1 0x9100 ETH_P_ARP 0x8847 0x8864 "
                'TCP_MIN_HLEN UDP_MIN_HLEN ICMP_MIN_HLEN ARP_MIN_HLEN PathError::ControlChar";\n'
                "fn _bare() { let try_as_str = 42usize; let _ = try_as_str; }\n",
                encoding="utf-8",
            )
            # Negative 2: MMIO guards only present in string literals, comments, or unused fn defs
            ex10_mmio.write_text(
                "#[cfg(test)] mod tests {\n"
                '    const FAKE_GUARD: &str = "verify_volatile_read_write_guard() verify_volatile_wait_ready_guard()";\n'
                "    // verify_volatile_read_write_guard(x); verify_volatile_wait_ready_guard(x);\n"
                "    fn verify_volatile_read_write_guard() {}\n"
                "    fn verify_volatile_wait_ready_guard() {}\n"
                "}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 2, bad_errors)
            vector_err = next(e for e in bad_errors if "missing Level 10 no_std/MMIO/XDP parity" in e)
            for vec in ("ETH_P_QINQ1", "TCP_MIN_HLEN", "UDP_MIN_HLEN", "ARP_MIN_HLEN", "PathError::ControlChar", "try_as_str", "'🦀'"):
                self.assertIn(vec, vector_err)
            guard_err = next(e for e in bad_errors if "missing invoked MMIO guard call(s)" in e)
            self.assertIn("verify_volatile_read_write_guard(...)", guard_err)
            self.assertIn("verify_volatile_wait_ready_guard(...)", guard_err)


class TestLevel09SecurityParity(unittest.TestCase):
    def test_repo_level09_lessons_pass_security_parity(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        for name in (
            "02-classical-crypto-constant-time-and-zeroize.md",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
        ):
            lesson = repo_root / "level-09-networking-crypto-and-pqc" / name
            text = lesson.read_text(encoding="utf-8")
            for block in verify_course.extract_fenced_blocks(lesson, text):
                if not block.info_tokens or block.info_tokens[0] != "rust":
                    continue
                verify_course.verify_level09_security_parity(block, repo_root, errors)
        self.assertEqual(errors, [])

    def test_vm_unchecked_indexing_detected_and_near_miss_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "05-hardened-binary-parsers-and-bytecode-vms.md"
            )

            good_code = (
                "fn run_arith(code: &[u8]) -> Result<i64, ()> {\n"
                "    let (mut slots, sp) = ([0i64; 4], 0usize);\n"
                "    // slots[sp] in comment must not trigger false positive\n"
                "    *slots.get_mut(sp).ok_or(())? = 1;\n"
                "    Ok(*slots.get(sp).ok_or(())?)\n"
                "}\n"
            )
            good_block = verify_course.CodeBlock(lesson, 10, 3, "rust", good_code)
            ok_errors: list[str] = []
            verify_course.verify_level09_security_parity(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            for fn_name, bad_expr in (
                ("run_arith", "slots[sp] = 1;"),
                ("host_emit", "out[*olen] = st[top];"),
                ("run_sandbox", "st[sp] = mem[0];"),
            ):
                bad_code = f"fn {fn_name}() {{ {bad_expr} }}\n"
                bad_block = verify_course.CodeBlock(lesson, 20, 3, "rust", bad_code)
                bad_errors: list[str] = []
                verify_course.verify_level09_security_parity(bad_block, root, bad_errors)
                self.assertEqual(len(bad_errors), 1, (fn_name, bad_errors))
                self.assertIn("level09-vm-indexing-parity", bad_errors[0])
                self.assertIn(f"`{fn_name}`", bad_errors[0])

                # Near-miss exemptions: compile_fail, runtime_fail, and // ❌
                for info, body in (
                    ("rust,compile_fail", bad_code),
                    ("rust,runtime_fail", bad_code),
                    ("rust", f"// ❌ intentional panic demo\n{bad_code}"),
                ):
                    exempt_errors: list[str] = []
                    verify_course.verify_level09_security_parity(
                        verify_course.CodeBlock(lesson, 30, 3, info, body),
                        root,
                        exempt_errors,
                    )
                    self.assertEqual(exempt_errors, [], (info, exempt_errors))

    def test_aead_opener_nonce_zeroization_and_pre_kms_aad_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02-classical-crypto-constant-time-and-zeroize.md"
            )

            good_opener = (
                "use zeroize::Zeroizing;\n"
                "impl AeadOpener {\n"
                "    fn open_in_place(&mut self, seq: u64) -> Result<(), &'static str> {\n"
                "        let mut inbound = Zeroizing::new(*self.static_iv.as_bytes());\n"
                "        let _ = (seq, &mut inbound);\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_level09_security_parity(
                verify_course.CodeBlock(lesson, 420, 3, "rust", good_opener), root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            # Negative: `Zeroizing` imported at top, but `open_in_place` copies static_iv raw
            bad_opener = (
                "use zeroize::Zeroizing;\n"
                "impl AeadOpener {\n"
                "    fn open_in_place(&mut self, seq: u64) -> Result<(), &'static str> {\n"
                "        let mut inbound = *self.static_iv.as_bytes();\n"
                "        let _ = (seq, &mut inbound);\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
            )
            bad_opener_errors: list[str] = []
            verify_course.verify_level09_security_parity(
                verify_course.CodeBlock(lesson, 444, 3, "rust", bad_opener), root, bad_opener_errors
            )
            self.assertEqual(len(bad_opener_errors), 1, bad_opener_errors)
            self.assertIn("level09-aead-hygiene-parity", bad_opener_errors[0])
            self.assertIn("AeadOpener::open_in_place", bad_opener_errors[0])

            good_envelope = (
                "use crate::envelope_aad_len;\n"
                "impl SealedEnvelope {\n"
                "    fn open_record(&self) -> Result<(), ()> {\n"
                "        envelope_aad_len(record_id.len(), self.wrapped_dek.len())?;\n"
                "        let _dek = kms.unwrap_dek(kek, &self.wrapped_dek)?;\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
            )
            ok_env_errors: list[str] = []
            verify_course.verify_level09_security_parity(
                verify_course.CodeBlock(lesson, 800, 3, "rust", good_envelope), root, ok_env_errors
            )
            self.assertEqual(ok_env_errors, [])

            # Negative 1: missing envelope_aad_len call inside open_record (even if imported)
            missing_aad_envelope = (
                "use crate::envelope_aad_len;\n"
                "impl SealedEnvelope {\n"
                "    fn open_record(&self) -> Result<(), ()> {\n"
                "        let _dek = kms.unwrap_dek(kek, &self.wrapped_dek)?;\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
            )
            missing_aad_errors: list[str] = []
            verify_course.verify_level09_security_parity(
                verify_course.CodeBlock(lesson, 806, 3, "rust", missing_aad_envelope),
                root,
                missing_aad_errors,
            )
            self.assertEqual(len(missing_aad_errors), 1, missing_aad_errors)
            self.assertIn("level09-aead-hygiene-parity", missing_aad_errors[0])
            self.assertIn("envelope_aad_len", missing_aad_errors[0])

            # Negative 2: envelope_aad_len called AFTER kms.unwrap_dek
            late_aad_envelope = (
                "impl SealedEnvelope {\n"
                "    fn open_record(&self) -> Result<(), ()> {\n"
                "        let _dek = kms.unwrap_dek(kek, &self.wrapped_dek)?;\n"
                "        envelope_aad_len(record_id.len(), self.wrapped_dek.len())?;\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
            )
            late_aad_errors: list[str] = []
            verify_course.verify_level09_security_parity(
                verify_course.CodeBlock(lesson, 807, 3, "rust", late_aad_envelope),
                root,
                late_aad_errors,
            )
            self.assertEqual(len(late_aad_errors), 1, late_aad_errors)
            self.assertIn("after `unwrap_dek(...)`", late_aad_errors[0])


class TestHardcodedPastClockGuardrail(unittest.TestCase):
    def _make_block(
        self,
        root: pathlib.Path,
        body: str,
        rel_path: str = "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
        info: str = "rust",
    ) -> verify_course.CodeBlock:
        path = root / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=path,
            line_no=20,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_flags_hardcoded_2023_timestamps_in_auth_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for snippet in (
                "fn verify_token(exp: u64) -> bool {\n    let now = 1_700_000_000;\n    now < exp\n}\n",
                "fn verify_jwt(exp: u64) -> bool {\n    let now = 1700000123;\n    now < exp\n}\n",
            ):
                errors: list[str] = []
                verify_course.verify_no_hardcoded_past_clock_timestamps(
                    self._make_block(root, snippet), root, errors
                )
                self.assertEqual(len(errors), 1, (snippet, errors))
                self.assertIn("hardcoded-past-clock lint", errors[0])

    def test_allows_system_time_comments_unit_tests_and_nearmiss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            allowed_snippets = [
                "use std::time::{SystemTime, UNIX_EPOCH};\nlet now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();\n",
                "// e.g. 1_700_000_000 in 2023\nlet now = std::time::SystemTime::now();\n",
                "#[test]\nfn deterministic_expiry() {\n    let now = 1_700_000_000;\n    assert!(now < 1_700_000_300);\n}\n",
                "// deterministic-clock-test\nlet now = 1_700_000_000;\n",
                "// ❌ hardcoded past clock\nlet now = 1_700_000_000;\n",
            ]
            for snippet in allowed_snippets:
                errors: list[str] = []
                verify_course.verify_no_hardcoded_past_clock_timestamps(
                    self._make_block(root, snippet), root, errors
                )
                self.assertEqual(errors, [], (snippet, errors))


class TestConcurrencyLimitPerRouteGuardrail(unittest.TestCase):
    def _make_block(
        self,
        root: pathlib.Path,
        body: str,
        info: str = "rust",
    ) -> verify_course.CodeBlock:
        path = root / "level-05-web-and-databases" / "01b-grpc-tonic-and-tower-middleware.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=path,
            line_no=40,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_flags_multi_route_router_layer_concurrency_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad = (
                "let app = Router::new()\n"
                '    .route("/a", get(a))\n'
                '    .route("/b", get(b))\n'
                "    .layer(ConcurrencyLimitLayer::new(1));\n"
            )
            errors: list[str] = []
            verify_course.verify_concurrency_limit_per_route_guardrail(
                self._make_block(root, bad), root, errors
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("concurrency-limit-per-route lint", errors[0])

    def test_allows_server_wide_wrapping_single_route_and_explicit_contrast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            allowed = [
                (
                    "let router = Router::new().route(\"/a\", get(a)).route(\"/b\", get(b));\n"
                    "let app = ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(1)).service(router);\n"
                ),
                (
                    "let app = Router::new()\n"
                    '    .route("/upload", post(upload))\n'
                    "    .layer(ConcurrencyLimitLayer::new(64));\n"
                ),
                (
                    "let limits = ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(64));\n"
                    'let probes = Router::new().route("/healthz", get(ok)).route("/readyz", get(ok));\n'
                    'let api = Router::new().route("/items", get(items)).layer(limits);\n'
                    "let _app = probes.merge(api);\n"
                ),
                (
                    "// per-route contrast example\n"
                    "let app = Router::new().route(\"/a\", get(a)).route(\"/b\", get(b))\n"
                    "    .layer(ConcurrencyLimitLayer::new(1));\n"
                ),
                (
                    "// ❌ per-route trap\n"
                    "let app = Router::new().route(\"/a\", get(a)).route(\"/b\", get(b))\n"
                    "    .layer(ConcurrencyLimitLayer::new(1));\n"
                ),
            ]
            for snippet in allowed:
                errors: list[str] = []
                verify_course.verify_concurrency_limit_per_route_guardrail(
                    self._make_block(root, snippet), root, errors
                )
                self.assertEqual(errors, [], (snippet, errors))


class TestLevel05PedagogicalSecurityParity(unittest.TestCase):
    def test_real_repository_passes_level05_parity(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_level05_pedagogical_security_parity(repo_root, errors)
        self.assertEqual(errors, [])

    def test_catches_missing_foundations_in_each_level05_lesson(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l5 = root / "level-05-web-and-databases"
            l5.mkdir(parents=True, exist_ok=True)
            (l5 / "01-web-apis-axum-hyper-reqwest.md").write_text("# Empty\n", encoding="utf-8")
            (l5 / "01b-grpc-tonic-and-tower-middleware.md").write_text("# Empty\n", encoding="utf-8")
            (l5 / "01c-graphql-in-rust-and-security.md").write_text("# Empty\n", encoding="utf-8")
            (l5 / "02-databases-sqlx-libsql-diesel.md").write_text("# Empty\n", encoding="utf-8")
            (l5 / "03-auth-oauth2-oidc-jwt-paseto.md").write_text(
                "let now = 1_700_000_000;\n", encoding="utf-8"
            )
            errors: list[str] = []
            verify_course.verify_level05_pedagogical_security_parity(root, errors)
            joined = "\n".join(errors)
            self.assertIn("complete `fn main` Axum server", joined)
            self.assertIn("`reqwest` HTTP client", joined)
            self.assertIn('`syntax = "proto3"`', joined)
            self.assertIn("`tower::Layer` / `PrefixLayer`", joined)
            self.assertIn("server-wide `ServiceBuilder::new()", joined)
            self.assertIn("GraphQL `fragment", joined)
            self.assertIn("Circular Fragments", joined)
            self.assertIn("SQL `JOIN`", joined)
            self.assertIn("`EXPLAIN QUERY PLAN`", joined)
            self.assertIn("Read Committed", joined)
            self.assertIn("`SystemTime::now()`", joined)
            self.assertIn("zero hardcoded 2023", joined)
            self.assertIn("TokenEnvelope", joined)


class TestAntiRegressionGatesRulesAToD(unittest.TestCase):
    def _make_block(
        self,
        root: pathlib.Path,
        code: str,
        *,
        rel_path: str = "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
        info: str = "rust",
        line_no: int = 20,
    ) -> verify_course.CodeBlock:
        lesson = root / rel_path
        lesson.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=line_no,
            fence_len=3,
            info=info,
            body=code,
        )

    # --- Rule A: Raw-Boolean Auth/MFA Elevation ---

    def test_rule_a_catches_raw_bool_auth_mfa_transitions_in_markdown_and_examples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for method in (
                "pub fn pass_primary(self, ok: bool) -> Result<Self, &'static str> { if ok { Ok(self) } else { Err(\"no\") } }",
                "pub fn elevate(self, ok: bool) -> Result<Self, &'static str> { if ok { Ok(self) } else { Err(\"no\") } }",
                "pub fn verify_mfa(&self, ok: bool) -> bool { ok }",
                "pub fn grant_admin(&mut self, is_admin: bool) { let _ = is_admin; }",
                "pub fn authenticate(self, ok: bool) -> Result<Self, &'static str> { if ok { Ok(self) } else { Err(\"no\") } }",
            ):
                code = f"pub struct Session;\nimpl Session {{\n    {method}\n}}\n"
                md_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(
                    self._make_block(root, code), root, md_errors
                )
                self.assertTrue(
                    any("must not accept raw `bool` parameter" in e for e in md_errors),
                    (method, md_errors),
                )

                rs_file = root / "examples" / "demo" / "src" / "auth.rs"
                rs_file.parent.mkdir(parents=True, exist_ok=True)
                rs_errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, code, root, rs_errors
                )
                self.assertTrue(
                    any("must not accept raw `bool` parameter" in e for e in rs_errors),
                    (method, rs_errors),
                )

    def test_rule_a_allows_verifier_tokens_and_vulnerable_demo_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            safe_code = (
                "pub struct Session;\n"
                "pub struct VerifiedOtp;\n"
                "impl Session {\n"
                "    pub fn pass_primary(self, _cred: &str) -> Result<Self, &'static str> { Ok(self) }\n"
                "    pub fn elevate(self, _otp: VerifiedOtp) -> Result<Self, &'static str> { Ok(self) }\n"
                "    pub fn verify_mfa(&self, _code: &str) -> bool { true }\n"
                "}\n"
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(
                self._make_block(root, safe_code), root, errors
            )
            self.assertEqual(errors, [])

            for exempted_code, info in (
                (
                    "// [vulnerable]\n"
                    "pub struct Session;\n"
                    "impl Session { pub fn pass_primary(self, ok: bool) -> bool { ok } }\n",
                    "rust",
                ),
                (
                    "// ❌ Near-Miss: raw bool bypass\n"
                    "pub struct Session;\n"
                    "impl Session { pub fn elevate(self, ok: bool) -> bool { ok } }\n",
                    "rust",
                ),
                (
                    "pub struct Session;\n"
                    "impl Session { pub fn elevate(self, ok: bool) -> bool { ok } }\n",
                    "rust,compile_fail",
                ),
            ):
                ex_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(
                    self._make_block(root, exempted_code, info=info), root, ex_errors
                )
                self.assertEqual(ex_errors, [], (exempted_code, ex_errors))

    # --- Rule B: `pub` Fields on Security-Critical Gates/Tokens/Issuers ---

    def test_rule_b_catches_pub_fields_on_security_critical_structs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_structs = [
                "pub struct HardenedRelease { pub uid: u32 }",
                "pub struct LaunchGate { pub approved: bool }",
                "pub struct NonRootContainer(pub u32);",
                "pub struct AuthIssuer { pub secret: [u8; 32] }",
                "pub struct SessionIssuer { pub(crate) key: [u8; 32] }",
                "pub struct VerifiedToken { pub subject: String }",
                "pub struct ElevatedSession { pub tier: u8 }",
                "pub struct AuthenticatedUser { pub id: u64 }",
                "pub struct MfaSession { pub verified: bool }",
            ]
            for decl in bad_structs:
                md_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(
                    self._make_block(root, decl), root, md_errors
                )
                self.assertTrue(
                    any("must not expose `pub` fields" in e for e in md_errors),
                    (decl, md_errors),
                )

                rs_file = root / "examples" / "demo" / "src" / "gates.rs"
                rs_file.parent.mkdir(parents=True, exist_ok=True)
                rs_errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, decl, root, rs_errors
                )
                self.assertTrue(
                    any("must not expose `pub` fields" in e for e in rs_errors),
                    (decl, rs_errors),
                )

    def test_rule_b_allows_private_fields_and_vulnerable_demos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_code = (
                "pub struct HardenedRelease { uid: u32 }\n"
                "pub struct LaunchGate { approved: bool }\n"
                "pub struct NonRootContainer(u32);\n"
                "pub struct AuthIssuer { secret: [u8; 32] }\n"
                "pub struct SessionIssuer { key: [u8; 32] }\n"
                "pub struct VerifiedToken { subject: String }\n"
                "pub struct ElevatedSession { tier: u8 }\n"
                "pub struct AuthenticatedUser { id: u64 }\n"
                "pub struct MfaSession { verified: bool }\n"
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(
                self._make_block(root, good_code), root, errors
            )
            self.assertEqual(errors, [])

            vuln_code = "// [vulnerable]\npub struct HardenedRelease { pub uid: u32 }\n"
            vuln_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(
                self._make_block(root, vuln_code), root, vuln_errors
            )
            self.assertEqual(vuln_errors, [])

    # --- Rule C: SSRF Numeric-IP Literal Pinning Guard ---

    def test_rule_c_catches_ssrf_resolve_without_numeric_ip_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_ssrf = (
                "use reqwest::{redirect::Policy, Client};\n"
                "use std::net::{Ipv6Addr, SocketAddr};\n"
                "async fn fetch_webhook_safely(host: &str, pinned: SocketAddr) -> Result<String, ()> {\n"
                "    let _client = Client::builder()\n"
                "        .resolve(host, pinned)\n"
                "        .redirect(Policy::none())\n"
                "        .build()\n"
                "        .map_err(|_| ())?;\n"
                "    Ok(String::new())\n"
                "}\n"
            )
            md_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(
                self._make_block(root, bad_ssrf), root, md_errors
            )
            self.assertTrue(
                any("numeric IP literal" in e for e in md_errors),
                md_errors,
            )

            rs_file = root / "examples" / "demo" / "src" / "webhook.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            rs_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, bad_ssrf, root, rs_errors
            )
            self.assertTrue(
                any("numeric IP literal" in e for e in rs_errors),
                rs_errors,
            )

    def test_rule_c_allows_validated_ip_literals_and_non_ssrf_resolve_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_ssrf = (
                "use reqwest::{redirect::Policy, Client};\n"
                "use std::net::{IpAddr, SocketAddr};\n"
                "async fn fetch_webhook_safely(host: &str, pinned: SocketAddr) -> Result<String, ()> {\n"
                "    if host.trim_matches(&['[', ']'][..]).parse::<IpAddr>().is_ok() {\n"
                "        return Err(());\n"
                "    }\n"
                "    let _client = Client::builder()\n"
                "        .resolve(host, pinned)\n"
                "        .redirect(Policy::none())\n"
                "        .build()\n"
                "        .map_err(|_| ())?;\n"
                "    Ok(String::new())\n"
                "}\n"
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(
                self._make_block(root, good_ssrf), root, errors
            )
            self.assertEqual(errors, [])

            non_ssrf = (
                "fn resolve_incident(store: &mut Store, id: u64) {\n"
                "    let _ = store.resolve(id, \"mitigated\");\n"
                "}\n"
            )
            non_ssrf_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(
                self._make_block(root, non_ssrf), root, non_ssrf_errors
            )
            self.assertEqual(non_ssrf_errors, [])

    # --- Rule D: CVE Factual Guard ---

    def test_rule_d_catches_known_false_cve_descriptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson_a = root / "level-09-networking-crypto-and-pqc" / "01-test.md"
            lesson_a.parent.mkdir(parents=True, exist_ok=True)
            errors_a: list[str] = []
            verify_course.verify_cve_factual_guardrails(
                lesson_a,
                "See [NVD CVE-2026-28363 (`ClawJacked`)](https://nvd.nist.gov/vuln/detail/CVE-2026-28363).\n",
                root,
                errors_a,
            )
            self.assertTrue(
                any("CVE-2026-28363" in e and "ClawJacked" in e for e in errors_a),
                errors_a,
            )

            lesson_b = root / "level-05-web-and-databases" / "03-test.md"
            lesson_b.parent.mkdir(parents=True, exist_ok=True)
            errors_b: list[str] = []
            verify_course.verify_cve_factual_guardrails(
                lesson_b,
                "CVE-2026-55075 is caused by permissive type conversion of string \"false\" as truthy.\n",
                root,
                errors_b,
            )
            self.assertTrue(
                any("CVE-2026-55075" in e for e in errors_b),
                errors_b,
            )

    def test_rule_d_allows_accurate_cve_descriptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "03-accurate.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            errors: list[str] = []
            verify_course.verify_cve_factual_guardrails(
                lesson,
                (
                    "CVE-2026-55075 involves missing or non-boolean `email_verified` claims "
                    "combined with email-based account linking.\n"
                    "See also CVE-2026-28363 for the actual advisory.\n"
                ),
                root,
                errors,
            )
            self.assertEqual(errors, [])

    def test_rule_a_catches_raw_bool_auth_verifier_bypass(self) -> None:
        bad_code = (
            "pub fn verify_password(_user: &str, ok: bool) -> bool {\n"
            "    ok\n"
            "}\n"
            "pub fn verify_totp(_code: &str, valid: bool) -> bool {\n"
            "    valid\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course.verify_session_auth_security_drift_guardrails(
            bad_code, "exercises/ex-06-web-security/src/auth.rs", errors
        )
        self.assertTrue(
            any("verify_password" in e and "raw `bool`" in e for e in errors),
            errors,
        )
        self.assertTrue(
            any("verify_totp" in e and "raw `bool`" in e for e in errors),
            errors,
        )

        # Replacing with real credential inputs passes cleanly.
        good_code = (
            "pub fn verify_password(_hash: &str, _password: &str) -> bool {\n"
            "    false\n"
            "}\n"
        )
        ok_errors: list[str] = []
        verify_course.verify_session_auth_security_drift_guardrails(
            good_code, "exercises/ex-06-web-security/src/auth.rs", ok_errors
        )
        self.assertEqual(ok_errors, [])

    def test_rule_b_rejects_pinned_ip_only_ssrf_and_accepts_host_literal_check(self) -> None:
        bad_code = (
            "pub fn fetch_webhook_safely(raw: &str, pinned: std::net::SocketAddr) -> Result<(), ()> {\n"
            "    if !raw.starts_with(\"https://\") || raw.contains('@') {\n"
            "        return Err(());\n"
            "    }\n"
            "    if !is_public_ip(pinned.ip()) {\n"
            "        return Err(());\n"
            "    }\n"
            "    Ok(())\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course.verify_ssrf_numeric_ip_pinning_guardrails(
            bad_code, "exercises/ex-06-web-security/src/ssrf.rs", errors
        )
        self.assertTrue(
            any("numeric IP literal" in e for e in errors),
            errors,
        )

        # Adding explicit host-literal IP parsing passes cleanly.
        good_code = (
            "use std::net::IpAddr;\n"
            "pub fn fetch_webhook_safely(raw: &str) -> Result<(), ()> {\n"
            "    if !raw.starts_with(\"https://\") || raw.contains('@') {\n"
            "        return Err(());\n"
            "    }\n"
            "    if raw.parse::<IpAddr>().is_ok() {\n"
            "        return Err(());\n"
            "    }\n"
            "    Ok(())\n"
            "}\n"
        )
        ok_errors: list[str] = []
        verify_course.verify_ssrf_numeric_ip_pinning_guardrails(
            good_code, "exercises/ex-06-web-security/src/ssrf.rs", ok_errors
        )
        self.assertEqual(ok_errors, [])

    def test_rule_c_catches_pub_fields_on_added_security_structs(self) -> None:
        struct_names = (
            "AuthSession",
            "PinnedWebhookTarget",
            "ScopedToken",
            "StoredPasskey",
            "TenantScoped",
        )
        bad_code = (
            "\n".join(
                f"pub struct {name} {{ pub raw: String }}" for name in struct_names
            )
            + "\n"
        )
        errors: list[str] = []
        verify_course.verify_auth_extractor_encapsulation_guardrails(
            bad_code, "exercises/ex-06-web-security/src/models.rs", errors
        )
        for name in struct_names:
            self.assertTrue(
                any(name in e and "pub` fields" in e for e in errors),
                f"expected pub-field error for {name}, got {errors}",
            )

        # Private fields pass cleanly.
        good_code = (
            "\n".join(
                f"pub struct {name} {{ raw: String }}" for name in struct_names
            )
            + "\n"
        )
        ok_errors: list[str] = []
        verify_course.verify_auth_extractor_encapsulation_guardrails(
            good_code, "exercises/ex-06-web-security/src/models.rs", ok_errors
        )
        self.assertEqual(ok_errors, [])


class TestPreAuthErrorZeroAllocGuardrails(unittest.TestCase):
    def test_rejects_string_payloads_in_preauth_error_enums(self) -> None:
        cases = (
            (
                "examples/token-primitives/src/jwt/mod.rs",
                "JwtError",
                "pub enum JwtError {\n    AlgNoneForbidden(String),\n}\n",
            ),
            (
                "examples/token-primitives/src/jwt/mod.rs",
                "JwtError",
                "pub enum JwtError {\n    UnsupportedCriticalHeader(Vec<String>),\n}\n",
            ),
            (
                "examples/token-primitives/src/jwt/mod.rs",
                "JwtError",
                "pub enum JwtError {\n    InvalidTokenType { expected: InlineLabel, actual: Option<std::string::String> },\n}\n",
            ),
            (
                "examples/level-05-web-db/src/auth/jwks.rs",
                "JwksError",
                "pub enum JwksError {\n    UnknownKeyId(String),\n}\n",
            ),
            (
                "examples/level-05-web-db/src/auth/revocation.rs",
                "RevocationError",
                "pub enum RevocationError {\n    TokenRevoked(String),\n}\n",
            ),
            (
                "examples/level-05-web-db/src/grpc_web.rs",
                "GrpcWebError",
                "pub enum GrpcWebError {\n    MalformedTrailerLine(String),\n}\n",
            ),
            (
                "examples/graphql-guard-primitives/src/policy.rs",
                "GraphQlGuardError",
                "pub enum GraphQlGuardError {\n    CyclicFragment(String),\n}\n",
            ),
            (
                "examples/level-06-web-security/src/auth.rs",
                "CookieAuthError",
                "pub enum CookieAuthError {\n    InvalidCookie { reason: String },\n}\n",
            ),
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel_path, enum_name, code in cases:
                rs_file = root / rel_path
                rs_file.parent.mkdir(parents=True, exist_ok=True)
                rs_file.write_text(code, encoding="utf-8")
                errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, code, root, errors
                )
                self.assertTrue(
                    any(
                        "preauth-error-zero-alloc lint" in e and f"`{enum_name}`" in e
                        for e in errors
                    ),
                    f"expected preauth-error-zero-alloc lint for {rel_path} ({enum_name}), got {errors}",
                )

    def test_allows_inline_label_comments_attributes_and_cfg_test_enums(self) -> None:
        good_code = (
            "use stack_buf_primitives::InlineLabel;\n"
            "/// Never allocates a `String` on untrusted input.\n"
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n"
            "pub enum JwtError {\n"
            '    #[error("JWT algorithm String forbidden: {0}")]\n'
            "    AlgNoneForbidden(InlineLabel),\n"
            "    // String in comment must not trigger\n"
            "    InvalidTokenType {\n"
            "        expected: InlineLabel,\n"
            "        actual: Option<InlineLabel>,\n"
            "    },\n"
            "    ExcessiveLeeway { leeway_secs: u64 },\n"
            "    InvalidSignature,\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    enum TestHelperError {\n"
            "        Message(String),\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "token-primitives" / "src" / "jwt" / "mod.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            rs_file.write_text(good_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, good_code, root, errors
            )
            self.assertEqual(errors, [])

    def test_real_workspace_preauth_error_crates_pass(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        crate_dirs = (
            repo_root / "examples" / "token-primitives" / "src",
            repo_root / "examples" / "graphql-guard-primitives" / "src",
            repo_root / "examples" / "level-05-web-db" / "src",
            repo_root / "examples" / "level-06-web-security" / "src",
        )
        errors: list[str] = []
        for src_dir in crate_dirs:
            for rs_file in sorted(src_dir.rglob("*.rs")):
                rel_posix = rs_file.relative_to(repo_root).as_posix()
                text = rs_file.read_text(encoding="utf-8")
                verify_course.verify_preauth_error_zero_alloc_guardrails(
                    text, rel_posix, errors
                )
        self.assertEqual(errors, [])


class TestBftNoHardcodedSafetyPreservedGuardrail(unittest.TestCase):
    def test_rejects_hardcoded_safety_preserved_true_in_production_simulator(self) -> None:
        bad_code = (
            "pub struct ViewOutcome {\n"
            "    pub safety_preserved: bool,\n"
            "}\n"
            "pub struct BftCluster;\n"
            "impl BftCluster {\n"
            "    pub fn run_honest_view(&mut self) -> ViewOutcome {\n"
            "        ViewOutcome {\n"
            "            safety_preserved: true,\n"
            "        }\n"
            "    }\n"
            "    pub fn run_other_view(&mut self) -> ViewOutcome {\n"
            "        let safety_preserved = true;\n"
            "        ViewOutcome { safety_preserved }\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-04-tokio" / "src" / "bft_dst.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            rs_file.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_bft_no_hardcoded_safety_preserved(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("bft-safety-honesty lint" in e for e in errors), errors)

    def test_allows_computed_safety_check_and_ignores_tests_and_comments(self) -> None:
        good_code = (
            "pub struct ViewOutcome {\n"
            "    pub safety_preserved: bool,\n"
            "}\n"
            "pub struct BftCluster;\n"
            "impl BftCluster {\n"
            "    fn check_safety(&self, _qcs: &[u64]) -> bool { true }\n"
            "    pub fn run_honest_view(&mut self, commit_qcs: &[u64]) -> ViewOutcome {\n"
            "        // Do NOT hardcode safety_preserved: true here.\n"
            "        let _note = \"safety_preserved: true\";\n"
            "        let safety_preserved = self.check_safety(commit_qcs);\n"
            "        ViewOutcome {\n"
            "            safety_preserved,\n"
            "        }\n"
            "    }\n"
            "    pub fn run_inline_check(&mut self, commit_qcs: &[u64]) -> ViewOutcome {\n"
            "        ViewOutcome {\n"
            "            safety_preserved: self.check_safety(commit_qcs),\n"
            "        }\n"
            "    }\n"
            "    pub fn run_loop_check(&mut self, flags: &[bool]) -> ViewOutcome {\n"
            "        let mut safety_preserved = true;\n"
            "        for &ok in flags {\n"
            "            if !ok { safety_preserved = false; }\n"
            "        }\n"
            "        ViewOutcome { safety_preserved }\n"
            "    }\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::ViewOutcome;\n"
            "    #[test]\n"
            "    fn fixture_allows_literal_true() {\n"
            "        let expected = ViewOutcome { safety_preserved: true };\n"
            "        assert!(expected.safety_preserved);\n"
            "    }\n"
            "}\n"
        )
        test_fixture_code = (
            "pub fn make_expected() -> bool {\n"
            "    struct O { safety_preserved: bool }\n"
            "    O { safety_preserved: true }.safety_preserved\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            prod_file = root / "examples" / "level-04-tokio" / "src" / "bft_dst.rs"
            prod_file.parent.mkdir(parents=True, exist_ok=True)
            prod_file.write_text(good_code, encoding="utf-8")

            unit_tests_file = root / "examples" / "level-04-tokio" / "src" / "bft_dst_tests.rs"
            unit_tests_file.write_text(test_fixture_code, encoding="utf-8")

            integ_tests_file = root / "exercises" / "ex-04-atomics" / "tests" / "bft_sim.rs"
            integ_tests_file.parent.mkdir(parents=True, exist_ok=True)
            integ_tests_file.write_text(test_fixture_code, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_bft_no_hardcoded_safety_preserved(root, errors)
            self.assertEqual(errors, [])

    def test_real_repo_passes_bft_no_hardcoded_safety_preserved(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_bft_no_hardcoded_safety_preserved(repo_root, errors)
        self.assertEqual(errors, [])


class TestWave2B1SecurityGuardrails(unittest.TestCase):
    def test_cache_key_policy_rejects_raw_bool_field(self) -> None:
        code = (
            "pub struct CacheKeyPolicy {\n"
            "    pub trust_proxy: bool,\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course.verify_primitive_security_policy_enums_and_issuer_guardrails(
            code, "examples/level-06-web-security/src/cache_poisoning.rs", errors
        )
        self.assertTrue(
            any("CacheKeyPolicy" in e and "ProxyTrust" in e for e in errors),
            errors,
        )

    def test_preauth_zero_alloc_rejects_oidc_string_and_expanded_crates(self) -> None:
        samples = [
            (
                "examples/level-06-web-security/src/oidc.rs",
                "pub enum OidcError { BadIssuer(String) }\n",
            ),
            (
                "examples/authority-primitives/src/lib.rs",
                "pub enum HostRejection { Bad(Box<str>) }\n",
            ),
            (
                "examples/ttl-store/src/lib.rs",
                "pub enum QuotaViolation { Full(Vec<u8>) }\n",
            ),
        ]
        errors: list[str] = []
        for rel_posix, code in samples:
            verify_course.verify_preauth_error_zero_alloc_guardrails(
                code, rel_posix, errors
            )
        self.assertTrue(any("OidcError" in e for e in errors), errors)
        self.assertTrue(any("HostRejection" in e for e in errors), errors)
        self.assertTrue(any("QuotaViolation" in e for e in errors), errors)

    def test_ssrf_validate_pinned_webhook_target_requires_legacy_numeric_ipv4_check(self) -> None:
        code = (
            "pub fn validate_pinned_webhook_target(url: &str) -> Result<(), ()> {\n"
            "    let _ = url;\n"
            "    Ok(())\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course.verify_ssrf_numeric_ip_pinning_guardrails(
            code, "examples/level-06-web-security/src/ssrf.rs", errors
        )
        self.assertTrue(
            any(
                "validate_pinned_webhook_target" in e
                and "looks_like_legacy_numeric_ipv4" in e
                for e in errors
            ),
            errors,
        )


class TestWave3BSeat2SecurityHardening(unittest.TestCase):
    def test_preauth_zero_alloc_covers_ex06_and_expanded_heap_containers(self) -> None:
        from verifier.security_checks import _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES

        self.assertIn(
            "exercises/ex-06-web-security/src/",
            _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES,
        )
        containers = (
            "Box<str>",
            "Vec<u8>",
            "Arc<str>",
            "Rc<str>",
            "CString",
            "OsString",
            "PathBuf",
            "HashMap<u8, u8>",
            "BTreeMap<u8, u8>",
        )
        for ty in containers:
            with self.subTest(container=ty):
                code = f"pub enum AuthError {{ Bad({ty}) }}\n"
                errs: list[str] = []
                verify_course.verify_preauth_error_zero_alloc_guardrails(
                    code, "exercises/ex-06-web-security/src/auth.rs", errs
                )
                self.assertTrue(
                    any("AuthError" in e for e in errs),
                    f"Expected heap payload error for {ty}, got {errs}",
                )

    def test_policy_struct_encapsulation_rejects_pub_fields_and_ignores_cfg_test_and_data_structs(
        self,
    ) -> None:
        bad_code = (
            "pub struct RateLimits {\n"
            "    pub max_rpm: u32,\n"
            "}\n"
            "pub struct CorsPolicy {\n"
            "    max_age: u32,\n"
            "}\n"
            "pub struct JwtTemporalClaims {\n"
            "    pub exp: u64,\n"
            "}\n"
            "pub struct GraphQlStats {\n"
            "    pub depth: usize,\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    pub struct TestPolicy {\n"
            "        pub allow_all: bool,\n"
            "    }\n"
            "}\n"
        )
        errs: list[str] = []
        verify_course.verify_policy_struct_encapsulation_guardrails(
            bad_code, "exercises/ex-06-web-security/src/policy.rs", errs
        )
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("RateLimits", errs[0])
        self.assertIn("policy-struct-encapsulation lint", errs[0])


if __name__ == "__main__":
    unittest.main()
