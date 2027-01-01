#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 10)."""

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


class TestUnsafeCodeGovernancePart1(unittest.TestCase):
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
                "mod oneshot;\n",
                encoding="utf-8",
            )
            (loom_src / "oneshot.rs").write_text(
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
            self.assertIn("examples/level-04-loom/src/oneshot.rs:3", errors[0])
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

    def _create_shared_dep_workspace(self, root: pathlib.Path) -> pathlib.Path:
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
        return shared_dir

    def test_shared_workspace_dependency_symbol_indexing_is_memoized_with_exact_parity(
        self,
    ) -> None:
        import verifier.cargo_checks as cargo_checks
        from verifier.snapshot import RepoSnapshot, use_snapshot

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            shared_dir = self._create_shared_dep_workspace(root)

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

if __name__ == "__main__":
    unittest.main()
