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
                "exercises/ex-06-web-security/src/auth_access.rs",
                "pub use secret_primitives::Secret;\n",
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

            errors: list[str] = []
            verify_shadowed_primitives_guard(root, errors)
            joined = "\n".join(errors)
            self.assertEqual(len(errors), 3, joined)
            self.assertIn("shadowed `struct BoundedBlockingExecutor`", joined)
            self.assertIn("shadowed `struct IdempotencyLease`", joined)
            self.assertIn("shadowed `struct Secret`", joined)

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
