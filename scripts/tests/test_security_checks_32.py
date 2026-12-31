"""Consolidated security_checks verifier tests (test_security_checks_32.py).

Consolidated from: test_wave33c_perf_and_guards.py, test_wave38c_level06_crate_hygiene.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
import verify_local_gate  # noqa: E402

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
_REPO_ROOT = REPO_ROOT
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks import verify_capstone_readme_security  # noqa: E402
from verifier.exercise_checks import (  # noqa: E402
    LESSON_EXERCISE_COVERAGE,
    verify_untested_public_todo_starter_apis,
)
from verifier.markdown_checks import (  # noqa: E402
    verify_gfm_table_columns,
    verify_level03_macro_hygiene_and_route_table_parity,
    verify_level05_tower_middleware_ordering,
    verify_level09_security_helper_and_vm_invariants,
    verify_level11_05_slsa_ed25519_dsse_pae_guard,
    verify_level20_readme_and_snippet_harness_parity,
)
from verifier.rust_audit import (  # noqa: E402
    compute_rust_exempted_lines,
    dump_audit_registry,
    get_rust_exemption_index,
    lex_rust2024_via_audit,
    mask_typestate_allow_lines_unified,
    strip_rust_exemptions,
)
from verifier.security_checks import (  # noqa: E402
    verify_ebpf_unchecked_data_add_ast,
    verify_extern_c_catch_unwind_ast,
)
from verifier.snapshot import (  # noqa: E402
    RepoSnapshot,
    use_snapshot,
)
from verifier.security_checks import verify_level06_crate_hygiene


_VIRTUAL_ROOT = pathlib.Path("/virtual-repo")

class TestWave33CPerfAndSnapshot(unittest.TestCase):
    """Tests for Workstream 1: unified Rust exemption index and RepoSnapshot caching."""

    def test_unified_exemption_index_doc_fences_markers_and_allows(self) -> None:
        src = "\n".join(
            [
                "/// ```compile_fail",
                "/// let bad = unsafe_call();",
                "/// ```",
                "fn ok_line() {}",
                "// security-drift-lint: allow(jwt)",
                "let flagged_jwt = 1;",
                "// ❌ bad example",
                "let demo_bad = 2;",
                "//! ```compile_fail,E0382",
                "//! let inner_doc_bad = 3;",
                "//! ```",
                "// typestate-lint: allow",
                "let ts_allowed = 4;",
            ]
        ) + "\n"
        lex = lex_rust2024_via_audit(src)
        with tempfile.TemporaryDirectory() as tmp:
            snap = RepoSnapshot.build(pathlib.Path(tmp))
            with use_snapshot(snap):
                idx1 = get_rust_exemption_index(src, lex)
                idx2 = get_rust_exemption_index(src, lex)
                self.assertIs(idx1, idx2)
        self.assertEqual(idx1.compile_fail_doc_lines, frozenset({1, 2, 3, 9, 10, 11}))
        self.assertIn(7, idx1.cross_mark_comment_only_lines)
        self.assertEqual(idx1.scoped_rule_spans["jwt"][0], frozenset({5, 6}))
        self.assertIn(12, idx1.typestate_allow_lines)

        exempt_jwt, _ = compute_rust_exempted_lines(src, lex, rule="jwt")
        self.assertTrue({1, 2, 3, 5, 6, 7, 9, 10, 11}.issubset(exempt_jwt))
        self.assertNotIn(4, exempt_jwt)

        stripped = strip_rust_exemptions(src, lex, rule=None)
        self.assertEqual(len(stripped.splitlines()), len(src.splitlines()))
        self.assertNotIn("unsafe_call", stripped)
        self.assertIn("flagged_jwt", stripped)

        masked_ts = mask_typestate_allow_lines_unified(src)
        self.assertIsNotNone(masked_ts)
        self.assertIn("ok_line", masked_ts or "")

    def test_snapshot_dir_index_negative_cache_and_pruned_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "demo" / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (root / "target" / "debug").mkdir(parents=True)
            (root / "target" / "debug" / "artifact.txt").write_text("ok", encoding="utf-8")

            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                # Indexed directory hits path_to_rel without fallback
                self.assertTrue(snap.is_dir(root / "examples" / "demo"))
                self.assertEqual(snap.rel_posix(root / "examples" / "demo"), "examples/demo")
                # Negative lookup is cached
                missing = root / "examples" / "does-not-exist"
                self.assertFalse(snap.is_dir(missing))
                self.assertIn(missing, snap._rel_posix_cache)
                # Pruned directory (`target`) falls back cleanly to disk
                self.assertTrue(snap.is_dir(root / "target" / "debug"))
                self.assertTrue(snap.has_file(root / "target" / "debug" / "artifact.txt"))

class TestWave33CLocalGateAndRegistry(unittest.TestCase):
    """Tests for Workstream 2: local gate parity, AUDIT_REGISTRY, and capstone README security."""

    def test_local_gate_full_ci_parity(self) -> None:
        steps = verify_local_gate.build_gate_steps(
            python_exe=sys.executable,
            full_ci=True,
        )
        names = [s.name for s in steps]
        self.assertEqual(len(names), len(set(names)), "Duplicate step names in verify_local_gate")
        self.assertIn("cargo-examples-test-default", names)
        self.assertIn("cargo-examples-clippy-default", names)
        self.assertIn("cargo-exercises-nostd-mmio-check", names)
        run_steps = [n for n in names if n.startswith("cargo-run-")]
        self.assertGreaterEqual(len(run_steps), 19)

    def test_dump_audit_registry_contains_p0_audits(self) -> None:
        reg = dump_audit_registry(_REPO_ROOT)
        names = set(reg.keys())
        self.assertIn("ebpf_unchecked_data_add", names)
        self.assertIn("extern_c_catch_unwind", names)
        self.assertIn("anti_golfing", names)

    def test_capstone_readme_security_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cms = root / "capstones" / "mini-cms"
            cms.mkdir(parents=True)
            (cms / "README.md").write_text(
                "# Mini CMS\nUses `TempFileGuard` and `RequestBodyLimitLayer` for nonce-bearing HTML `/posts`.\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_capstone_readme_security(root, errs)
            joined = "\n".join(errs)
            self.assertIn("TempFileGuard", joined)
            self.assertIn("RequestBodyLimitLayer", joined)
            self.assertIn("Cache-Control: no-store", joined)

            (cms / "README.md").write_text(
                "# Mini CMS\nUses `FileCleanupGuard`, `DefaultBodyLimit`, and `Cache-Control: no-store` on nonce HTML.\n",
                encoding="utf-8",
            )
            ok_errs: list[str] = []
            verify_capstone_readme_security(root, ok_errs)
            self.assertEqual(ok_errs, [])

class TestWave33CAntiRegressionGuards(unittest.TestCase):
    """Tests for Workstream 3: GFM tables and L3/L5/L6/L9/L10-12/L20/starter-API guards."""

    def test_gfm_table_columns_guard(self) -> None:
        bad_md = (
            "| Col A | Col B | Col C |\n"
            "| --- | --- | --- |\n"
            "| `a || b` | ok | ok |\n"
            "```rust\n| not | a | table | row |\n```\n"
        )
        errs: list[str] = []
        verify_gfm_table_columns(
            _VIRTUAL_ROOT / "level-01-foundations/02-functions-and-control-flow.md",
            bad_md,
            _VIRTUAL_ROOT,
            errs,
        )
        self.assertEqual(len(errs), 1)
        self.assertIn("gfm-table-columns", errs[0])

        good_md = (
            "| Col A | Col B | Col C |\n"
            "| --- | --- | --- |\n"
            "| `a \\|\\| b` | ok | ok |\n"
        )
        ok_errs: list[str] = []
        verify_gfm_table_columns(
            _VIRTUAL_ROOT / "level-01-foundations/02-functions-and-control-flow.md",
            good_md,
            _VIRTUAL_ROOT,
            ok_errs,
        )
        self.assertEqual(ok_errs, [])

    def test_level03_macro_hygiene_and_route_table_parity(self) -> None:
        rel34 = "level-03-tooling-errors-testing-macros/04-declarative-macros.md"
        bad_kv = "```rust\nmacro_rules! kv_spec {\n    (@munch $out:ident; flag $k:ident;) => { kv_spec!(@munch $out;); };\n}\n```\n"
        errs: list[str] = []
        verify_level03_macro_hygiene_and_route_table_parity(_VIRTUAL_ROOT / rel34, bad_kv, _VIRTUAL_ROOT, errs, rel_posix=rel34)
        self.assertTrue(any("level03-macro-hygiene" in e for e in errs))

        rel34b = "level-03-tooling-errors-testing-macros/04b-procedural-macros.md"
        bad_rt = "```rust\npub fn route_table(input: TokenStream) -> TokenStream { quote! { Some(#handler) } }\n```\n"
        rt_errs: list[str] = []
        verify_level03_macro_hygiene_and_route_table_parity(_VIRTUAL_ROOT / rel34b, bad_rt, _VIRTUAL_ROOT, rt_errs, rel_posix=rel34b)
        self.assertTrue(any("level03-route-table-parity" in e for e in rt_errs))

    def test_level05_tower_middleware_ordering_guard(self) -> None:
        rel = "level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md"
        bad = (
            "Some text\n"
            "```rust\n"
            "let svc = ServiceBuilder::new().layer(TimeoutLayer::new(d)).layer(ConcurrencyLimitLayer::new(8));\n"
            "```\n"
        )
        errs: list[str] = []
        verify_level05_tower_middleware_ordering(_VIRTUAL_ROOT / rel, bad, _VIRTUAL_ROOT, errs, rel_posix=rel)
        self.assertGreaterEqual(len(errs), 3)

    def test_level06_02b_in_coverage(self) -> None:
        self.assertIn(
            "level-06-web-and-application-security/02b-rbac-abac-rebac-and-policy-engines.md",
            LESSON_EXERCISE_COVERAGE,
        )

    def test_level09_retired_four_step_guard(self) -> None:
        rel = "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md"
        errs: list[str] = []
        verify_level09_security_helper_and_vm_invariants(
            _VIRTUAL_ROOT / rel,
            "يتبع هذا الدرس القالب الرباعي الصارم في كل فقرة.\n",
            _VIRTUAL_ROOT,
            errs,
            rel_posix=rel,
        )
        self.assertTrue(any("level09-retired-4step" in e for e in errs))

    def test_p0_ebpf_and_extern_c_ast_guards(self) -> None:
        ebpf_errs: list[str] = []
        verify_ebpf_unchecked_data_add_ast(
            "fn f(ctx: &XdpContext, off: usize) -> usize { ctx.data() + off }",
            "test.rs",
            ebpf_errs,
        )
        self.assertTrue(ebpf_errs)

        ffi_errs: list[str] = []
        verify_extern_c_catch_unwind_ast(
            '#[unsafe(no_mangle)]\npub extern "C" fn danger(x: i32) -> i32 { x + 1 }',
            "test.rs",
            ffi_errs,
        )
        self.assertTrue(ffi_errs)

    def test_level11_slsa_and_level20_guards(self) -> None:
        rel11 = "level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md"
        errs11: list[str] = []
        verify_level11_05_slsa_ed25519_dsse_pae_guard(_VIRTUAL_ROOT / rel11, "```rust\nfn v() {}\n```\n", _VIRTUAL_ROOT, errs11, rel_posix=rel11)
        self.assertEqual(len(errs11), 2)

        rel20 = "level-20-network-edge-and-protocols/README.md"
        errs20: list[str] = []
        verify_level20_readme_and_snippet_harness_parity(_VIRTUAL_ROOT / rel20, "# Empty L20 README\n", _VIRTUAL_ROOT, errs20, rel_posix=rel20)
        self.assertTrue(any("level20-readme-parity" in e for e in errs20))
        self.assertTrue(any("level20-cross-link" in e for e in errs20))

    def test_untested_public_todo_starter_api_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex = root / "exercises"
            (ex / "ex-01-demo" / "src").mkdir(parents=True)
            (ex / "Cargo.toml").write_text('[workspace]\nmembers = ["ex-01-demo"]\n', encoding="utf-8")
            (ex / "ex-01-demo" / "Cargo.toml").write_text('[package]\nname = "ex-01-demo"\nversion = "0.1.0"\n', encoding="utf-8")
            (ex / "ex-01-demo" / "src" / "lib.rs").write_text(
                "pub fn tested_api() -> u32 { todo!() }\n"
                "pub fn forgotten_api() -> u32 { todo!() }\n"
                "#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() { let _ = tested_api(); }\n}\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_untested_public_todo_starter_apis(root, errs)
            self.assertEqual(len(errs), 1)
            self.assertIn("forgotten_api", errs[0])

class Level06CrateHygieneTests(unittest.TestCase):

    def test_rejects_plain_keyed_ttl_store_in_modern_auth_ttl_stores(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "examples" / "level-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)

            (modern_auth / "recovery.rs").write_text(
                "pub struct RecoveryService {\n"
                "    used_tokens: KeyedTtlStore<RecoveryUsedTokenDomain, Zeroizing<()>>,\n"
                "}\n",
                encoding="utf-8",
            )
            (modern_auth / "webauthn.rs").write_text(
                "pub struct WebAuthnVerifier {\n"
                "    pending_challenges: KeyedTtlStore<WebAuthnChallengeDomain, PendingChallenge>,\n"
                "    credentials: KeyedTtlStore<WebAuthnCredentialDomain, StoredPasskey>,\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("recovery.rs:2" in e and "MonotonicKeyedTtlStore" in e for e in errors))
            self.assertTrue(any("webauthn.rs:2" in e and "MonotonicKeyedTtlStore" in e for e in errors))

    def test_allows_monotonic_stores_and_permanent_webauthn_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "examples" / "level-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)

            (modern_auth / "remember_me.rs").write_text(
                "pub struct RememberMeStore {\n"
                "    records: MonotonicKeyedTtlStore<RememberMeSelectorDomain, RememberMeRecord>,\n"
                "}\n",
                encoding="utf-8",
            )
            (modern_auth / "webauthn.rs").write_text(
                "pub struct WebAuthnVerifier {\n"
                "    pending_challenges: MonotonicKeyedTtlStore<WebAuthnChallengeDomain, PendingChallenge>,\n"
                "    credentials: KeyedTtlStore<WebAuthnCredentialDomain, StoredPasskey>,\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_removed_jwt_validation_policy_strict_in_doctests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            eddsa = root / "examples" / "token-primitives" / "src" / "jwt" / "eddsa.rs"
            eddsa.parent.mkdir(parents=True)
            eddsa.write_text(
                "/// ```compile_fail,E0308\n"
                "/// let policy = JwtValidationPolicy::strict(\n"
                '///     "https://auth.example.internal",\n'
                '///     "billing-api",\n'
                "///     None, 1_750_000_100, 0, Some(300),\n"
                "/// );\n"
                "/// ```\n"
                "pub fn verify_jwt_eddsa() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("eddsa.rs:2", errors[0])
            self.assertIn("JwtValidationPolicy::try_strict", errors[0])

    def test_allows_jwt_validation_policy_try_strict_in_doctests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            eddsa = root / "examples" / "token-primitives" / "src" / "jwt" / "eddsa.rs"
            eddsa.parent.mkdir(parents=True)
            eddsa.write_text(
                "/// ```compile_fail,E0308\n"
                "/// let policy = JwtValidationPolicy::try_strict(\n"
                '///     "https://auth.example.internal",\n'
                '///     "billing-api",\n'
                "///     None, 1_750_000_100, 0, 300,\n"
                "/// ).unwrap();\n"
                "/// ```\n"
                "pub fn verify_jwt_eddsa() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_alias_ctor_same_line_webauthn_block_doc_attr_and_unconditional_zod(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "examples" / "level-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)
            (modern_auth / "recovery.rs").write_text(
                "use ttl_store::keyed::KeyedTtlStore as PlainStore;\n"
                "pub fn mk() { let _ = KeyedTtlStore::new(10); }\n",
                encoding="utf-8",
            )
            (modern_auth / "webauthn.rs").write_text(
                "pub struct WebAuthnVerifier {\n"
                "    credentials: KeyedTtlStore<WebAuthnCredentialDomain, StoredPasskey>, pending: KeyedTtlStore<WebAuthnChallengeDomain, PendingChallenge>,\n"
                "}\n",
                encoding="utf-8",
            )
            eddsa = root / "examples" / "token-primitives" / "src" / "jwt" / "eddsa.rs"
            eddsa.parent.mkdir(parents=True)
            eddsa.write_text(
                "/*!\n"
                "let _ = JwtValidationPolicy::strict();\n"
                "*/\n"
                "/**\n"
                "let _ = JwtValidationPolicy::strict();\n"
                "*/\n"
                '#[doc = "let _ = JwtValidationPolicy::strict();"]\n'
                "pub fn verify_jwt_eddsa() {}\n",
                encoding="utf-8",
            )
            fp = root / "examples" / "idempotency-primitives" / "src" / "fingerprinted.rs"
            fp.parent.mkdir(parents=True)
            fp.write_text(
                "impl<D: KeyDomain, V> ZeroizeOnDrop for FingerprintedIdempotencyStore<D, V> {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(any("recovery.rs:1" in e for e in errors), errors)
            self.assertTrue(any("recovery.rs:2" in e for e in errors), errors)
            self.assertTrue(any("webauthn.rs:2" in e for e in errors), errors)
            self.assertTrue(any("eddsa.rs:2" in e for e in errors), errors)
            self.assertTrue(any("eddsa.rs:5" in e for e in errors), errors)
            self.assertTrue(any("eddsa.rs:7" in e for e in errors), errors)
            self.assertTrue(
                any("fingerprinted.rs:1" in e and "V: ZeroizeOnDrop" in e for e in errors),
                errors,
            )

    def test_rejects_nested_generic_bounds_non_store_assoc_where_and_alt_ctors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "examples" / "level-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)
            (modern_auth / "oauth.rs").write_text(
                "pub fn mk() {\n"
                "    let _a = KeyedTtlStore::<OAuthDomain, String>::try_new(16, 60);\n"
                "    let _b = KeyedTtlStore::with_capacity(16);\n"
                "    let _c = KeyedTtlStore::default();\n"
                "}\n",
                encoding="utf-8",
            )
            (modern_auth / "webauthn.rs").write_text(
                "pub struct WebAuthnVerifier {\n"
                "    credentials: KeyedTtlStore<WebAuthnCredentialDomain, StoredPasskey>,\n"
                "}\n"
                "pub fn ok() {\n"
                "    let credentials: KeyedTtlStore::<WebAuthnCredentialDomain, StoredPasskey>::try_new(8, 60);\n"
                "    let bad = KeyedTtlStore::<OAuthDomain, String>::try_new(8, 60);\n"
                "}\n",
                encoding="utf-8",
            )
            cache = root / "examples" / "ttl-store" / "src" / "replay_cache.rs"
            cache.parent.mkdir(parents=True)
            cache.write_text(
                "struct ReplayCache<D, V>(std::marker::PhantomData<D>, V);\n"
                "impl<D: KeyDomain + std::borrow::Borrow<[u8]>, V> ZeroizeOnDrop for ReplayCache<D, V> {}\n"
                "struct AssocCache<D, V>(std::marker::PhantomData<D>, V);\n"
                "impl<D: KeyDomain, V: Holder> ZeroizeOnDrop for AssocCache<D, V> where V::Assoc: ZeroizeOnDrop {}\n"
                "struct GoodCache<D, V>(std::marker::PhantomData<D>, V);\n"
                "impl<D: KeyDomain + std::borrow::Borrow<[u8]>, V> ZeroizeOnDrop for GoodCache<D, V> where V: ZeroizeOnDrop {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(any("oauth.rs:2" in e for e in errors), errors)
            self.assertTrue(any("oauth.rs:3" in e for e in errors), errors)
            self.assertTrue(any("oauth.rs:4" in e for e in errors), errors)
            self.assertFalse(any("webauthn.rs:5" in e for e in errors), errors)
            self.assertTrue(any("webauthn.rs:6" in e for e in errors), errors)
            self.assertTrue(
                any("replay_cache.rs:2" in e and "ReplayCache" in e and "V: ZeroizeOnDrop" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("replay_cache.rs:4" in e and "AssocCache" in e and "V: ZeroizeOnDrop" in e for e in errors),
                errors,
            )
            self.assertFalse(any("GoodCache" in e for e in errors), errors)

    def test_fails_closed_when_modern_auth_dir_missing_in_full_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text('[workspace]\nmembers = []\n', encoding="utf-8")
            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(
                any("modern_auth" in e and "missing" in e for e in errors),
                errors,
            )

    def test_rejects_btreemap_btreeset_aliased_maps_and_non_decimal_u8_8_digests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex06_dir = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth"
            ex06_dir.mkdir(parents=True)
            (ex06_dir / "session_oauth.rs").write_text(
                "use std::collections::{BTreeMap, HashMap as RawMap};\n"
                "type SessionStore<K, V> = RawMap<K, V>;\n"
                "pub struct S {\n"
                "    ordered: BTreeMap<String, u64>,\n"
                "    aliased: SessionStore<String, u64>,\n"
                "    digest_hex: [u8; 0x8],\n"
                "    digest_suffix: [u8; 8usize],\n"
                "    digest_bin: [u8; 0b1000],\n"
                "    digest_oct: [u8; 0o10],\n"
                "    digest_ok: [u8; 0x20],\n"
                "}\n",
                encoding="utf-8",
            )
            (ex06_dir / "scoped_token.rs").write_text(
                "use std::collections::BTreeSet;\n"
                "pub struct T { revoked: BTreeSet<String> }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(any("session_oauth.rs:4" in e and "BTreeMap" in e for e in errors), errors)
            self.assertTrue(any("session_oauth.rs:5" in e and "aliases" in e for e in errors), errors)
            for line_no in (6, 7, 8, 9):
                self.assertTrue(
                    any(f"session_oauth.rs:{line_no}" in e and "[u8; 8]" in e for e in errors),
                    f"missed weak digest at line {line_no}: {errors}",
                )
            self.assertFalse(any("session_oauth.rs:10" in e for e in errors), errors)
            self.assertTrue(any("scoped_token.rs:2" in e and "BTreeSet" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
