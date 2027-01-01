"""Unit tests for `verifier.security_checks.shadowed_primitives_guard`."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from verifier.security_checks.primitives_boilerplate_guard import verify_primitives_boilerplate_guard
from verifier.security_checks.shadowed_primitives_guard import verify_shadowed_primitives_guard


def _write(root: pathlib.Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class ShadowedPrimitivesGuardTests(unittest.TestCase):
    def test_allows_canonical_owners_and_reexports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "capstones/mini-cms-core/src/blocking.rs",
                "pub struct BoundedBlockingExecutor;\n",
            )
            _write(
                root,
                "capstones/mini-cms/src/blocking.rs",
                "pub use mini_cms_core::blocking::BoundedBlockingExecutor;\n",
            )
            _write(
                root,
                "examples/idempotency-primitives/src/lease.rs",
                "pub struct IdempotencyLease<'a>(&'a ());\n",
            )
            _write(
                root,
                "exercises/ex-05-web-db/src/rest_patterns/idempotency.rs",
                "pub type IdempotencyLease<'a> = idempotency_primitives::IdempotencyLease<'a, (), ()>;\n",
            )
            _write(
                root,
                "examples/secret-primitives/src/wrappers.rs",
                "pub struct Secret<T>(T);\n",
            )
            _write(
                root,
                "examples/secret-primitives/src/digest.rs",
                "pub struct CtDigest32 { bytes: [u8; 32] }\n",
            )
            _write(
                root,
                "exercises/ex-06-web-security/src/auth_access.rs",
                "pub use secret_primitives::Secret;\n",
            )
            _write(
                root,
                "examples/level-11-security/src/vault.rs",
                "pub use secret_primitives::CtDigest32;\n",
            )
            _write(
                root,
                "exercises/ex-05-web-db/drills/03_oneshot_idempotency_lease.rs",
                "pub struct IdempotencyLease<'a>(&'a ());\n",
            )

            errors: list[str] = []
            verify_shadowed_primitives_guard(root, errors)
            self.assertEqual(errors, [])

    def test_flags_shadowed_bounded_blocking_executor_idempotency_lease_and_secret(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "capstones/mini-cms/src/blocking.rs",
                "pub struct BoundedBlockingExecutor { n: usize }\n",
            )
            _write(
                root,
                "exercises/ex-05-web-db/src/rest_patterns/idempotency.rs",
                "pub struct IdempotencyLease<'a> { _p: &'a () }\n",
            )
            _write(
                root,
                "exercises/ex-06-web-security/src/auth_access.rs",
                "pub struct Secret<T>(T);\n",
            )
            _write(
                root,
                "examples/level-11-security/src/vault.rs",
                "pub struct CtDigest32([u8; 32]);\n",
            )

            errors: list[str] = []
            verify_shadowed_primitives_guard(root, errors)
            joined = "\n".join(errors)
            self.assertEqual(len(errors), 4, joined)
            self.assertIn("shadowed `struct BoundedBlockingExecutor`", joined)
            self.assertIn("shadowed `struct IdempotencyLease`", joined)
            self.assertIn("shadowed `struct Secret`", joined)
            self.assertIn("shadowed `struct CtDigest32`", joined)
            self.assertIn("secret_primitives::CtDigest32", joined)

    def test_flags_unsafe_derives_and_shadowed_ctdigest_in_markdown_lessons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md",
                (
                    "# Lesson 11.3\n\n"
                    "```rust\n"
                    "mod vault {\n"
                    "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n"
                    "    pub struct CtDigest32([u8; 32]);\n"
                    "}\n"
                    "```\n\n"
                    "```rust\n"
                    "#[derive(serde::Serialize, Debug)]\n"
                    "struct SecretToken(String);\n"
                    "let _t = SecretToken(String::new());\n"
                    "```\n"
                ),
            )

            errors: list[str] = []
            verify_shadowed_primitives_guard(root, errors)
            joined = "\n".join(errors)
            self.assertIn("shadowed `struct CtDigest32`", joined)
            self.assertIn("`struct CtDigest32` in lesson snippet must not derive unsafe traits", joined)
            self.assertIn("`struct SecretToken` in lesson snippet must not derive unsafe traits", joined)
            self.assertIn("Serialize", joined)
            self.assertIn("Debug", joined)

    def test_allows_vulnerable_and_compile_fail_demos_and_safe_teaching_structs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
                (
                    "# Lesson 9.2\n\n"
                    "```rust\n"
                    "struct SecretWord(u32);\n"
                    "let word = SecretWord(0xCAFE_BABE);\n"
                    "let _ = word.0;\n"
                    "```\n\n"
                    "```rust\n"
                    "#[derive(Zeroize, ZeroizeOnDrop)]\n"
                    "struct SecretKeyWords(Vec<u64>);\n"
                    "```\n\n"
                    "```rust\n"
                    "// ❌ unsafe derive demo\n"
                    "#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]\n"
                    "struct SecretLeak([u8; 32]);\n"
                    "```\n\n"
                    "```rust,compile_fail\n"
                    "#[derive(Debug, Clone)]\n"
                    "struct CtDigest32([u8; 32]);\n"
                    "```\n"
                ),
            )

            errors: list[str] = []
            verify_shadowed_primitives_guard(root, errors)
            self.assertEqual(errors, [])

    def test_wired_into_registered_primitives_boilerplate_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "examples/level-06-web-security/src/shadow.rs",
                "pub struct Secret<T>(T);\n",
            )
            errors: list[str] = []
            verify_primitives_boilerplate_guard(root, errors)
            self.assertTrue(
                any("shadowed-primitives-guard lint" in err and "Secret" in err for err in errors),
                errors,
            )

    def test_ignores_cfg_test_structs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "examples/level-05-web-db/src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    struct Secret(u8);\n}\n",
            )
            errors: list[str] = []
            verify_shadowed_primitives_guard(root, errors)
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
