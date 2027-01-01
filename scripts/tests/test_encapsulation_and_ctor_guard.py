"""Fast-tier unit tests for `verify_encapsulation_and_ctor_guard`."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from verifier.cli.guard_registry import REPO_GUARD_BY_NAME
from verifier.security_checks import verify_encapsulation_and_ctor_guard


class EncapsulationAndCtorGuardTests(unittest.TestCase):
    """Verify detection of unsealed invariant structs and panicking constructors."""

    def _run_on_code(self, rel_path: str, code: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(code, encoding="utf-8")
            errors: list[str] = []
            verify_encapsulation_and_ctor_guard(root, errors)
            return errors

    def test_guard_is_registered_in_repo_registry(self) -> None:
        self.assertIn("verify_encapsulation_and_ctor_guard", REPO_GUARD_BY_NAME)

    def test_compliant_sealed_struct_and_fallible_ctor_pass(self) -> None:
        code = """
pub struct SafeEnvelope {
    key: String,
    payload: Vec<u8>,
}

impl SafeEnvelope {
    pub fn try_new(key: String, payload: Vec<u8>) -> Result<Self, &'static str> {
        if key.trim().is_empty() {
            return Err("blank key");
        }
        Ok(Self { key, payload })
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}
"""
        errors = self._run_on_code("examples/sample/src/lib.rs", code)
        self.assertEqual(errors, [])

    def test_rejects_pub_field_alongside_getter(self) -> None:
        code = """
pub struct LeakyHeader {
    pub alg: String,
}

impl LeakyHeader {
    pub fn alg(&self) -> &str {
        &self.alg
    }
}
"""
        errors = self._run_on_code("examples/sample/src/lib.rs", code)
        self.assertEqual(len(errors), 1)
        self.assertIn("LeakyHeader", errors[0])
        self.assertIn("alg", errors[0])

    def test_rejects_pub_field_alongside_try_new(self) -> None:
        code = """
pub struct BypassableEnvelope {
    pub service_method: String,
}

impl BypassableEnvelope {
    pub fn try_new(service_method: String) -> Result<Self, &'static str> {
        if service_method.is_empty() {
            return Err("empty");
        }
        Ok(Self { service_method })
    }
}
"""
        errors = self._run_on_code("examples/sample/src/lib.rs", code)
        self.assertEqual(len(errors), 1)
        self.assertIn("BypassableEnvelope", errors[0])
        self.assertIn("try_new", errors[0])

    def test_rejects_unsealed_named_library_struct(self) -> None:
        code = """
pub struct GrpcEnvelope {
    pub service_method: String,
}
"""
        errors = self._run_on_code("examples/sample/src/rpc_mqtt.rs", code)
        self.assertEqual(len(errors), 1)
        self.assertIn("GrpcEnvelope", errors[0])

    def test_rejects_explicit_panic_in_public_constructor(self) -> None:
        code = """
pub struct Arena {
    cap: usize,
}

impl Arena {
    pub fn with_capacity(cap: usize) -> Self {
        if cap > 1024 {
            panic!("capacity too large");
        }
        Self { cap }
    }
}
"""
        errors = self._run_on_code("examples/sample/src/arena.rs", code)
        self.assertEqual(len(errors), 1)
        self.assertIn("Arena::with_capacity", errors[0])
        self.assertIn("panic!", errors[0])

    def test_ignores_panic_inside_cfg_test_and_const_assert(self) -> None:
        code = """
pub struct Tagged<T>(core::marker::PhantomData<fn() -> T>);

impl<T> Tagged<T> {
    pub fn try_new() -> Result<Self, &'static str> {
        const { assert!(core::mem::align_of::<T>() >= 2); }
        Ok(Self(core::marker::PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    impl<T> Tagged<T> {
        pub fn new() -> Self {
            panic!("test helper only");
        }
    }
}
"""
        errors = self._run_on_code("examples/sample/src/tagged.rs", code)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
