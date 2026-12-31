"""Isolated fast-tier unit tests for inherent associated-function parity enforcement."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.exercise_checks.companion_api_parity import (  # noqa: E402
    COMPANION_INTERNAL_HELPER_OPT_OUT,
    check_lesson_method_signature_parity,
    collect_companion_public_api,
)
from verifier.exercise_checks.lesson_prose_symbol import (  # noqa: E402
    verify_lesson_prose_symbol_drift,
)


def _seed_workspace(
    root: pathlib.Path,
    *,
    level_dir: str,
    exercise_crate: str,
    example_crate: str,
    example_rs: str,
    lesson_md: str,
) -> None:
    (root / level_dir).mkdir(parents=True, exist_ok=True)
    (root / level_dir / "01-lesson.md").write_text(lesson_md, encoding="utf-8")
    (root / "exercises" / exercise_crate / "src").mkdir(parents=True, exist_ok=True)
    (root / "exercises" / exercise_crate / "src" / "lib.rs").write_text(
        "pub struct StarterPlaceholder;\n", encoding="utf-8"
    )
    (root / "examples" / example_crate / "src").mkdir(parents=True, exist_ok=True)
    (root / "examples" / example_crate / "src" / "lib.rs").write_text(
        example_rs, encoding="utf-8"
    )


class AssociatedFunctionParityTests(unittest.TestCase):
    def test_flags_missing_parameters_on_constructor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_workspace(
                root,
                level_dir="level-06-web-and-application-security",
                exercise_crate="ex-06-web-security",
                example_crate="level-06-web-security",
                example_rs=(
                    "pub struct TenantScoped<T> { tenant_id: u64, owner_id: u64, inner: T }\n"
                    "impl<T> TenantScoped<T> {\n"
                    "    pub fn new(tenant_id: u64, owner_id: u64, inner: T) -> Self {\n"
                    "        Self { tenant_id, owner_id, inner }\n"
                    "    }\n"
                    "}\n"
                ),
                lesson_md=(
                    "# IDOR Lesson\n\n"
                    "Uses `TenantScoped`.\n\n"
                    "```rust\n"
                    "struct TenantScoped<T> { tenant_id: u64, inner: T }\n"
                    "impl<T> TenantScoped<T> {\n"
                    "    pub fn new(tenant_id: u64, inner: T) -> Self {\n"
                    "        Self { tenant_id, inner }\n"
                    "    }\n"
                    "}\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("companion-signature-parity lint", errors[0])
            self.assertIn("associated function `TenantScoped::new(u64, T) -> Self`", errors[0])
            self.assertIn("`TenantScoped::new(u64, u64, T) -> Self`", errors[0])

    def test_flags_narrowed_trait_bound_on_associated_fn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_workspace(
                root,
                level_dir="level-05-web-and-databases",
                exercise_crate="ex-05-web-db",
                example_crate="level-05-web-db",
                example_rs=(
                    "pub enum PrefixError { InvalidByte }\n"
                    "pub struct PrefixLayer(String);\n"
                    "impl PrefixLayer {\n"
                    "    pub fn try_new(prefix: impl AsRef<str>) -> Result<Self, PrefixError> {\n"
                    "        Ok(Self(prefix.as_ref().to_string()))\n"
                    "    }\n"
                    "}\n"
                ),
                lesson_md=(
                    "# Middleware Lesson\n\n"
                    "Uses `PrefixLayer`.\n\n"
                    "```rust\n"
                    "struct PrefixError;\n"
                    "struct PrefixLayer(String);\n"
                    "impl PrefixLayer {\n"
                    "    fn try_new(raw: &str) -> Result<Self, PrefixError> {\n"
                    "        Ok(Self(raw.to_string()))\n"
                    "    }\n"
                    "}\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("associated function `PrefixLayer::try_new(&str) -> Result<Self, PrefixError>`", errors[0])
            self.assertIn("`PrefixLayer::try_new(impl AsRef<str>) -> Result<Self, PrefixError>`", errors[0])

    def test_flags_concrete_vs_generic_constructor_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_workspace(
                root,
                level_dir="level-11-reverse-engineering-and-hardening",
                exercise_crate="ex-11-hardening",
                example_crate="level-11-security",
                example_rs=(
                    "pub struct HmacVault;\n"
                    "pub struct RateLimitedVault { inner: HmacVault, max_ops: u32 }\n"
                    "impl RateLimitedVault {\n"
                    "    pub const fn new(inner: HmacVault, max_ops: u32) -> Self {\n"
                    "        Self { inner, max_ops }\n"
                    "    }\n"
                    "}\n"
                ),
                lesson_md=(
                    "# Vault Lesson\n\n"
                    "Uses `HmacVault` and `RateLimitedVault`.\n\n"
                    "```rust\n"
                    "struct HmacVault;\n"
                    "struct RateLimitedVault<V> { inner: V, max_ops: u32 }\n"
                    "impl<V> RateLimitedVault<V> {\n"
                    "    pub const fn new(inner: V, max_ops: u32) -> Self {\n"
                    "        Self { inner, max_ops }\n"
                    "    }\n"
                    "}\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("associated function `RateLimitedVault::new(V, u32) -> Self`", errors[0])
            self.assertIn("`RateLimitedVault::new(HmacVault, u32) -> Self`", errors[0])

    def test_flags_option_vs_result_return_mismatch_on_constructor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_workspace(
                root,
                level_dir="level-09-networking-crypto-and-pqc",
                exercise_crate="ex-09-crypto-pqc",
                example_crate="level-09-crypto-pqc",
                example_rs=(
                    "pub enum KekHandleError { ZeroSlotId, ZeroKeyVersion }\n"
                    "pub struct KekHandle { slot_id: u32, key_version: u32 }\n"
                    "impl KekHandle {\n"
                    "    pub const fn new(slot_id: u32, key_version: u32) -> Result<Self, KekHandleError> {\n"
                    "        if slot_id == 0 { return Err(KekHandleError::ZeroSlotId); }\n"
                    "        if key_version == 0 { return Err(KekHandleError::ZeroKeyVersion); }\n"
                    "        Ok(Self { slot_id, key_version })\n"
                    "    }\n"
                    "}\n"
                ),
                lesson_md=(
                    "# Envelope Lesson\n\n"
                    "Uses `KekHandle`.\n\n"
                    "```rust\n"
                    "struct KekHandle { slot_id: u32, key_version: u32 }\n"
                    "impl KekHandle {\n"
                    "    pub fn new(slot_id: u32, key_version: u32) -> Option<Self> {\n"
                    "        (slot_id > 0 && key_version > 0).then_some(Self { slot_id, key_version })\n"
                    "    }\n"
                    "}\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("associated function `KekHandle::new(u32, u32) -> Option<Self>`", errors[0])
            self.assertIn("`KekHandle::new(u32, u32) -> Result<Self, KekHandleError>`", errors[0])

    def test_matching_associated_functions_and_zero_arg_constructors_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_workspace(
                root,
                level_dir="level-20-network-edge-and-protocols",
                exercise_crate="ex-20-network-edge",
                example_crate="level-20-network-edge",
                example_rs=(
                    "pub struct TcpConnection { server_isn: u32, recv_window: u16 }\n"
                    "impl TcpConnection {\n"
                    "    pub const fn listen(server_isn: u32, recv_window: u16) -> Self {\n"
                    "        Self { server_isn, recv_window }\n"
                    "    }\n"
                    "    pub const fn default_listener() -> Self {\n"
                    "        Self { server_isn: 1, recv_window: 65_535 }\n"
                    "    }\n"
                    "}\n"
                ),
                lesson_md=(
                    "# TCP Lesson\n\n"
                    "Uses `TcpConnection`.\n\n"
                    "```rust\n"
                    "struct TcpConnection { server_isn: u32, recv_window: u16 }\n"
                    "impl TcpConnection {\n"
                    "    pub const fn listen(server_isn: u32, recv_window: u16) -> Self {\n"
                    "        Self { server_isn, recv_window }\n"
                    "    }\n"
                    "    pub const fn default_listener() -> Self {\n"
                    "        Self { server_isn: 1, recv_window: 65_535 }\n"
                    "    }\n"
                    "}\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            self.assertEqual(errors, [])

    def test_internal_helper_opt_out_never_exempts_security_constructors(self) -> None:
        domain_constructors = {
            "OidcValidationPolicy",
            "TenantScoped",
            "ChunkedBodyIter",
            "KekHandle",
            "TcpConnection",
            "CompactionPolicy",
            "PrefixLayer",
            "RateLimitedVault",
        }
        self.assertTrue(
            COMPANION_INTERNAL_HELPER_OPT_OUT.isdisjoint(domain_constructors),
            f"Security types must never be opted out: {COMPANION_INTERNAL_HELPER_OPT_OUT & domain_constructors}",
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo" / "src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_text(
                "pub struct InternalScratch;\n"
                "impl InternalScratch {\n"
                "    pub fn new() -> Self { Self }\n"
                "}\n"
                "pub struct PolicyGuard;\n"
                "impl PolicyGuard {\n"
                "    pub fn strict(max_ttl: u64) -> Self { let _ = max_ttl; Self }\n"
                "}\n",
                encoding="utf-8",
            )
            api = collect_companion_public_api("examples/demo/src", root, set())
            self.assertNotIn(("InternalScratch", "new"), api.methods)
            self.assertIn(("PolicyGuard", "strict"), api.methods)

            md = root / "01-demo.md"
            md_text = (
                "```rust\n"
                "struct PolicyGuard;\n"
                "impl PolicyGuard {\n"
                "    pub fn strict() -> Self { Self }\n"
                "}\n"
                "```\n"
            )
            md.write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            check_lesson_method_signature_parity([md], [md_text], root, api.methods, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("associated function `PolicyGuard::strict() -> Self`", errors[0])


if __name__ == "__main__":
    unittest.main()
