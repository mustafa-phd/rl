#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 01)."""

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


class TestTypestateComplianceLintPart1(unittest.TestCase):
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
            self.assertTrue(
                any("typestate-lint: allow-file" in e and "forbidden" in e for e in allow_file_errors),
                allow_file_errors,
            )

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

if __name__ == "__main__":
    unittest.main()
