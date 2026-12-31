"""Consolidated security_checks verifier tests (test_security_checks_29.py).

Consolidated from: test_wave9g_zeroize_and_allow_file.py, test_wave37a_anti_regression_guards.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
_REPO_ROOT = REPO_ROOT
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks import verify_workspace_manifest_hygiene  # noqa: E402
from verifier.core.basic_syntax_reteach_rule import (  # noqa: E402
    SECURITY_DRIFT_LINT_ALLOW_FILE_RE,
    SECURITY_DRIFT_LINT_ALLOW_RE,
    ZEROIZE_REQUIRED_CRYPTO_CRATES,
    ZEROIZE_TRANSITIVE_CRYPTO_CRATES,
)
from verifier.security_checks import (  # noqa: E402
    verify_canonical_ed25519_key_guardrails,
    verify_rust_file_security_drift_guardrails,
    verify_stack_buf_and_zeroization_guardrails,
)
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402
from verifier.core import CodeBlock
from verifier.markdown_checks import (
    verify_level03_macro_hygiene_and_route_table_parity,
    verify_level07_regression_guards,
    verify_level09_wave37_parity_and_glosses,
)
from verifier.markdown_checks.level10_xdp_mmio_guardrails import (
    verify_level10_parity_extensions,
)
from verifier.security_checks import (
    verify_level05_pedagogical_security_parity,
    verify_monotonic_replay_watermark_guard,
    verify_no_hardcoded_past_clock_timestamps,
)


def _write(path: pathlib.Path, content: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path

class TestWave9GZeroizeManifestHygiene(unittest.TestCase):
    """(a) Dropping `zeroize` on any workspace crypto crate fails manifest hygiene."""

    def test_all_nine_crypto_crates_are_guarded(self) -> None:
        guarded = set(ZEROIZE_REQUIRED_CRYPTO_CRATES) | set(ZEROIZE_TRANSITIVE_CRYPTO_CRATES)
        self.assertEqual(
            guarded,
            {
                "aes-gcm",
                "blake2",
                "chacha20",
                "ed25519-dalek",
                "hkdf",
                "hmac",
                "ml-dsa",
                "ml-kem",
                "sha2",
            },
        )

    def test_dropping_zeroize_on_each_direct_crypto_crate_fails(self) -> None:
        for crate in ZEROIZE_REQUIRED_CRYPTO_CRATES:
            with self.subTest(crypto_crate=crate), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                _write(
                    root / "examples" / "Cargo.toml",
                    '[workspace]\n'
                    'resolver = "3"\n'
                    'members = ["demo-crypto"]\n\n'
                    '[workspace.package]\n'
                    'edition = "2024"\n'
                    'rust-version = "1.100.1"\n\n'
                    '[workspace.dependencies]\n'
                    f'{crate} = "1"\n\n'
                    '[workspace.lints.rust]\n'
                    'unsafe_op_in_unsafe_fn = "deny"\n\n'
                    '[workspace.lints.clippy]\n'
                    'undocumented_unsafe_blocks = "deny"\n',
                )
                _write(
                    root / "examples" / "demo-crypto" / "Cargo.toml",
                    '[package]\n'
                    'name = "demo-crypto"\n'
                    'version = "0.1.0"\n'
                    'edition.workspace = true\n'
                    'rust-version.workspace = true\n\n'
                    '[dependencies]\n'
                    f'{crate} = {{ workspace = true }}\n\n'
                    '[lints]\n'
                    'workspace = true\n',
                )
                errors: list[str] = []
                verify_workspace_manifest_hygiene(root, errors)
                self.assertTrue(
                    any(f"'{crate}'" in err and "zeroize" in err for err in errors),
                    f"expected missing zeroize error for {crate}, got: {errors}",
                )

    def test_hkdf_without_hmac_zeroize_fails_manifest_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root / "examples" / "Cargo.toml",
                '[workspace]\n'
                'resolver = "3"\n'
                'members = ["demo-hkdf"]\n\n'
                '[workspace.package]\n'
                'edition = "2024"\n'
                'rust-version = "1.100.1"\n\n'
                '[workspace.dependencies]\n'
                'hkdf = "0.13"\n\n'
                '[workspace.lints.rust]\n'
                'unsafe_op_in_unsafe_fn = "deny"\n\n'
                '[workspace.lints.clippy]\n'
                'undocumented_unsafe_blocks = "deny"\n',
            )
            _write(
                root / "examples" / "demo-hkdf" / "Cargo.toml",
                '[package]\n'
                'name = "demo-hkdf"\n'
                'version = "0.1.0"\n'
                'edition.workspace = true\n'
                'rust-version.workspace = true\n\n'
                '[dependencies]\n'
                'hkdf = { workspace = true }\n\n'
                '[lints]\n'
                'workspace = true\n',
            )
            errors: list[str] = []
            verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(
                any("'hkdf'" in err and "'hmac'" in err and "zeroize" in err for err in errors),
                f"expected transitive zeroize error for hkdf->hmac, got: {errors}",
            )

class TestWave9GAllowFileRemovalAndScopedAllow(unittest.TestCase):
    """(b) Mid-file `allow-file` cannot bypass lints while `allow(<rule>)` works narrowly."""

    def test_allow_regex_never_matches_allow_file(self) -> None:
        self.assertIsNone(SECURITY_DRIFT_LINT_ALLOW_RE.search("// security-drift-lint: allow-file"))
        self.assertIsNotNone(SECURITY_DRIFT_LINT_ALLOW_RE.search("// security-drift-lint: allow"))
        self.assertIsNone(
            SECURITY_DRIFT_LINT_ALLOW_RE.search("// security-drift-lint: allow(ct_helpers)")
        )

    def test_zero_allow_file_directives_in_examples_and_exercises(self) -> None:
        hits: list[str] = []
        for ws in ("examples", "exercises"):
            for rs_file in sorted((REPO_ROOT / ws).rglob("*.rs")):
                if "target" in rs_file.parts:
                    continue
                text = rs_file.read_text(encoding="utf-8")
                if SECURITY_DRIFT_LINT_ALLOW_FILE_RE.search(text):
                    hits.append(rs_file.relative_to(REPO_ROOT).as_posix())
        self.assertEqual(hits, [], f"unexpected allow-file directives remain: {hits}")

    def test_mid_file_allow_file_cannot_bypass_security_drift_or_stack_buf_lints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = _write(
                root / "examples" / "demo-crate" / "src" / "lib.rs",
                "pub fn bad_ptr(x: &u8) -> *const u8 {\n"
                "    std::ptr::addr_of!(*x)\n"
                "}\n"
                "// security-drift-lint: allow-file\n"
                "pub fn bad_ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    a == b\n"
                "}\n"
                "pub fn bad_zeroize(buf: &mut [u8]) {\n"
                "    buf.fill(0);\n"
                "}\n",
            )
            text = rs_file.read_text(encoding="utf-8")
            drift_errors: list[str] = []
            verify_rust_file_security_drift_guardrails(rs_file, text, root, drift_errors)
            self.assertTrue(
                any("allow-file" in err for err in drift_errors),
                f"expected forbidden allow-file error, got: {drift_errors}",
            )
            self.assertTrue(
                any("rust2024-raw-borrow lint" in err for err in drift_errors),
                f"expected rust2024-raw-borrow error despite allow-file, got: {drift_errors}",
            )
            self.assertTrue(
                any("bad_ct_eq" in err for err in drift_errors),
                f"expected ct_helpers error despite allow-file, got: {drift_errors}",
            )

            stack_errors: list[str] = []
            verify_stack_buf_and_zeroization_guardrails(root, stack_errors)
            self.assertTrue(
                any("stack-buf-zeroize lint" in err for err in stack_errors),
                f"expected stack-buf-zeroize error despite allow-file, got: {stack_errors}",
            )

    def test_rule_scoped_allow_only_exempts_target_rule_and_item(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = _write(
                root / "examples" / "demo-crate" / "src" / "lib.rs",
                "// security-drift-lint: allow(ct_helpers)\n"
                "pub fn builder_ct_eq_rule(x: &u8) -> *const u8 {\n"
                "    std::ptr::addr_of!(*x)\n"
                "}\n"
                "pub fn unexempted_ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    a == b\n"
                "}\n"
                "pub fn line_scoped_expect(opt: Option<u8>) -> u8 {\n"
                "    let _ok = opt.expect(\"exempted\"); // security-drift-lint: allow(prod_panics)\n"
                "    opt.expect(\"still caught\")\n"
                "}\n",
            )
            text = rs_file.read_text(encoding="utf-8")
            errors: list[str] = []
            verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)

            # `builder_ct_eq_rule` is exempted from `ct_helpers`, NOT from `rust2024_raw_borrow`.
            self.assertFalse(
                any("builder_ct_eq_rule" in err for err in errors),
                f"builder_ct_eq_rule should be exempted from ct_helpers, got: {errors}",
            )
            self.assertTrue(
                any("rust2024-raw-borrow lint" in err and ":3:" in err for err in errors),
                f"allow(ct_helpers) must not exempt rust2024-raw-borrow on line 3, got: {errors}",
            )
            # Adjacent function `unexempted_ct_eq` must still be caught by `ct_helpers`.
            self.assertTrue(
                any("unexempted_ct_eq" in err for err in errors),
                f"adjacent function must remain checked by ct_helpers, got: {errors}",
            )
            # Line 9 is exempted from `prod_panics`, line 10 is still caught.
            prod_expect_errors = [err for err in errors if "examples-no-prod-expect lint" in err]
            self.assertEqual(len(prod_expect_errors), 1, prod_expect_errors)
            self.assertIn(":10:", prod_expect_errors[0])

class TestWave9GWorkspaceWideProdPanicsAndEd25519(unittest.TestCase):
    """(c) `prod_panics` and `canonical_ed25519_key` catch violations in arbitrary `examples/` crates."""

    def test_prod_panics_catches_arbitrary_examples_crate_and_preserves_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Arbitrary crate not on any old allowlist.
            prod_file = _write(
                root / "examples" / "arbitrary-service" / "src" / "handler.rs",
                "/// ```compile_fail\n"
                "/// let _ = Some(1).expect(\"doc compile_fail exempt\");\n"
                "/// ```\n"
                "pub fn handle(v: Option<u32>) -> u32 {\n"
                "    v.expect(\"must fail prod_panics\")\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn ok_in_test() {\n"
                "        let _ = Some(1).expect(\"allowed in cfg(test)\");\n"
                "    }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_rust_file_security_drift_guardrails(
                prod_file, prod_file.read_text(encoding="utf-8"), root, errors
            )
            prod_expect_errors = [e for e in errors if "examples-no-prod-expect lint" in e]
            self.assertEqual(len(prod_expect_errors), 1, errors)
            self.assertIn("examples/arbitrary-service/src/handler.rs:5:", prod_expect_errors[0])

            # `tests/ui/` trybuild fixture must remain exempt.
            ui_file = _write(
                root / "examples" / "arbitrary-service" / "tests" / "ui" / "fail_case.rs",
                "fn main() { let _ = Some(1).expect(\"ui fixture\"); }\n",
            )
            ui_errors: list[str] = []
            verify_rust_file_security_drift_guardrails(
                ui_file, ui_file.read_text(encoding="utf-8"), root, ui_errors
            )
            self.assertEqual(ui_errors, [])

    def test_canonical_ed25519_key_catches_arbitrary_examples_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root / "examples" / "arbitrary-auth-crate" / "src" / "verify.rs",
                "pub fn verify_eddsa_raw(key: &VerifyingKey, msg: &[u8]) -> bool {\n"
                "    let _ = (key, msg);\n"
                "    false\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn verify_eddsa_in_test(key: &VerifyingKey, msg: &[u8]) -> bool {\n"
                "        let _ = (key, msg);\n"
                "        false\n"
                "    }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_canonical_ed25519_key_guardrails(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("examples/arbitrary-auth-crate/src/verify.rs", errors[0])
            self.assertIn("verify_eddsa_raw", errors[0])

class Wave37AAntiRegressionGuardsTests(unittest.TestCase):
    def test_monotonic_replay_watermark_guard_passes_on_real_repo_and_flags_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # 1) Direct regression: sessions.rs drops BlindedSessionRegistry and api_keys.rs drops MonotonicWatermark.
            sessions = root / "examples" / "level-05-web-db" / "src" / "sessions.rs"
            sessions.parent.mkdir(parents=True)
            sessions.write_text("pub struct SessionStore;\n", encoding="utf-8")

            api_keys = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            api_keys.write_text("pub struct ApiKeyStore;\n", encoding="utf-8")

            # 2) Transitive regression: BlindedSessionRegistry drops MonotonicKeyedTtlStore.
            registry = root / "examples" / "session-primitives" / "src" / "registry.rs"
            registry.parent.mkdir(parents=True)
            registry.write_text(
                "pub struct BlindedSessionRegistry<D, C> { store: KeyedTtlStore<D, C> }\n",
                encoding="utf-8",
            )

            # 3) Transitive regression: MonotonicKeyedTtlStore drops AtomicMonotonicWatermark,
            #    and clock.rs drops AtomicMonotonicWatermark.
            keyed_store = root / "examples" / "ttl-store" / "src" / "keyed" / "store.rs"
            keyed_store.parent.mkdir(parents=True)
            keyed_store.write_text(
                "pub struct MonotonicKeyedTtlStore<D, V> { store: KeyedTtlStore<D, V> }\n",
                encoding="utf-8",
            )
            clock = root / "examples" / "ttl-store" / "src" / "clock.rs"
            clock.write_text("pub struct MonotonicWatermark;\n", encoding="utf-8")

            reg_errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, reg_errors)
            self.assertTrue(
                any(
                    "sessions.rs" in e
                    and "monotonic-replay-guard" in e
                    and "BlindedSessionRegistry" in e
                    for e in reg_errors
                ),
                f"expected direct sessions.rs BlindedSessionRegistry error, got: {reg_errors}",
            )
            self.assertTrue(
                any(
                    "api_keys.rs" in e
                    and "monotonic-replay-guard" in e
                    and "MonotonicWatermark" in e
                    for e in reg_errors
                ),
                f"expected direct api_keys.rs MonotonicWatermark error, got: {reg_errors}",
            )
            self.assertTrue(
                any(
                    "registry.rs" in e
                    and "monotonic-replay-guard" in e
                    and "MonotonicKeyedTtlStore" in e
                    for e in reg_errors
                ),
                f"expected transitive BlindedSessionRegistry -> MonotonicKeyedTtlStore error, got: {reg_errors}",
            )
            self.assertTrue(
                any(
                    "keyed/store.rs" in e
                    and "monotonic-replay-guard" in e
                    and "AtomicMonotonicWatermark" in e
                    for e in reg_errors
                ),
                f"expected transitive MonotonicKeyedTtlStore -> AtomicMonotonicWatermark error, got: {reg_errors}",
            )
            self.assertTrue(
                any(
                    "clock.rs" in e
                    and "monotonic-replay-guard" in e
                    and "AtomicMonotonicWatermark" in e
                    for e in reg_errors
                ),
                f"expected clock.rs AtomicMonotonicWatermark error, got: {reg_errors}",
            )

    def test_level03_route_table_duplicate_and_temp_file_guard_raii(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p34b = root / "level-03-tooling-errors-testing-macros" / "04b-procedural-macros.md"
            p34b.parent.mkdir(parents=True)
            text_34b = (
                "```rust\n"
                "pub fn route_table() {\n"
                "    let _ = quote!(::core::option::Option::Some(#handler()));\n"
                "    let _ = quote!(::core::option::Option::None);\n"
                "}\n"
                "```\n"
            )
            p34b.write_text(text_34b, encoding="utf-8")
            errs_34b: list[str] = []
            verify_level03_macro_hygiene_and_route_table_parity(p34b, text_34b, root, errs_34b)
            self.assertTrue(
                any("HashSet" in e for e in errs_34b),
                f"expected duplicate route HashSet error, got: {errs_34b}",
            )

            p35 = root / "level-03-tooling-errors-testing-macros" / "05-cli-streams-files-and-processes.md"
            text_35 = "# Lesson 3.5\n```rust\nfn main() {}\n```\n"
            p35.write_text(text_35, encoding="utf-8")
            errs_35: list[str] = []
            verify_level03_macro_hygiene_and_route_table_parity(p35, text_35, root, errs_35)
            self.assertTrue(
                any("TempFileGuard" in e for e in errs_35),
                f"expected TempFileGuard RAII error, got: {errs_35}",
            )

    def test_level07_03_checked_ffi_arithmetic_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p73 = root / "level-07-unsafe-ffi-and-miri" / "03-c-ffi-and-abi.md"
            p73.parent.mkdir(parents=True)
            text = "# Lesson 7.3\nbuild.rs\n```c\nint add(int a, int b) { return a + b; }\n```\n"
            p73.write_text(text, encoding="utf-8")
            errs: list[str] = []
            verify_level07_regression_guards(p73, text, root, errs)
            self.assertTrue(
                any("c_int::try_from" in e and "FFI_ERR_OVERFLOW" in e for e in errs),
                f"expected checked FFI arithmetic error, got: {errs}",
            )

    def test_level10_04_ipv6_frag_alignment_and_l4_filter_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p104 = root / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md"
            p104.parent.mkdir(parents=True)
            text = "## 1\n## 2\n## 3\n```rust\nfn parse_ipv6_frag(len: usize) -> bool { len > 0 }\n```\n"
            p104.write_text(text, encoding="utf-8")
            errs: list[str] = []
            verify_level10_parity_extensions(
                p104, text, "level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md", p104.name, errs
            )
            self.assertTrue(any("level10-04-ipv6-frag" in e for e in errs))
            self.assertTrue(any("level10-04-ipv6-l4" in e for e in errs))

    def test_level05_fail_open_unix_epoch_zero_and_pagination_exemption_and_minivault(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p53 = root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
            p53.parent.mkdir(parents=True)
            p53.write_text("", encoding="utf-8")

            bad_block = CodeBlock(
                file_path=p53,
                line_no=20,
                fence_len=3,
                info="rust",
                body=(
                    "fn now_unix() -> u64 {\n"
                    "    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())\n"
                    "}\n"
                ),
            )
            errs: list[str] = []
            verify_no_hardcoded_past_clock_timestamps(bad_block, root, errs)
            self.assertTrue(
                any("fail-open-clock-zero" in e for e in errs),
                f"expected fail-open-clock-zero error, got: {errs}",
            )

            # Lesson 5.1 pagination cursor helper must NOT trigger a false positive.
            p51 = root / "level-05-web-and-databases" / "01-web-apis-axum-hyper-reqwest.md"
            p51.write_text("", encoding="utf-8")
            cursor_block = CodeBlock(
                file_path=p51,
                line_no=30,
                fence_len=3,
                info="rust",
                body=(
                    "fn next_cursor(ts: SystemTime) -> u64 {\n"
                    "    ts.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())\n"
                    "}\n"
                ),
            )
            cursor_errs: list[str] = []
            verify_no_hardcoded_past_clock_timestamps(cursor_block, root, cursor_errs)
            self.assertEqual(cursor_errs, [])

            # Lesson 5.3b MiniVault without DuplicateKeyId must fail.
            p53b = root / "level-05-web-and-databases" / "03b-api-keys-and-modern-access-methods.md"
            p53b.write_text("struct MiniVault { keys: HashMap<String, Vec<u8>> }\n", encoding="utf-8")
            mv_errs: list[str] = []
            verify_level05_pedagogical_security_parity(root, mv_errs)
            self.assertTrue(
                any("DuplicateKeyId" in e for e in mv_errs),
                f"expected MiniVault DuplicateKeyId error, got: {mv_errs}",
            )

    def test_level09_wave37_api_parity_bindings_glosses_and_glossary_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l9 = root / "level-09-networking-crypto-and-pqc"
            l9.mkdir(parents=True)

            # 1. Arabic duplication in English glossary column
            readme = l9 / "README.md"
            readme_txt = (
                "| المصطلح الإنجليزي | المصطلح العربي | المعنى |\n"
                "| --- | --- | --- |\n"
                "| **التحليل الصفري (Zero-Copy)** | **التحليل الصفري** | شرح |\n"
            )
            readme.write_text(readme_txt, encoding="utf-8")
            r_errs: list[str] = []
            verify_level09_wave37_parity_and_glosses(readme, readme_txt, root, r_errs)
            self.assertTrue(any("glossary-english-col-arabic" in e for e in r_errs))

            # 2. Lesson 9.2b drifted SafeJwtHeader::eddsa("..."), stale single-letter binding,
            # and unglossed Arabic prose containing x5c (must fail even though surrounding text is Arabic).
            p92b = l9 / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
            txt_92b = (
                "يتجاهل الخادم الحقل `x5c` في الترويسة دون التحقق من سلسلة الثقة.\n\n"
                "```rust\n"
                'let header = SafeJwtHeader::eddsa("ed-2026");\n'
                "for p in pieces { let _ = p; }\n"
                "```\n"
            )
            p92b.write_text(txt_92b, encoding="utf-8")
            b_errs: list[str] = []
            verify_level09_wave37_parity_and_glosses(p92b, txt_92b, root, b_errs)
            self.assertTrue(any("level09-term-gloss" in e and "x5c" in e for e in b_errs), b_errs)
            self.assertTrue(any("level09-api-parity" in e for e in b_errs), b_errs)
            self.assertTrue(any("level09-binding-clarity" in e for e in b_errs), b_errs)

            # 3. Valid glossed Arabic prose including X.509 inside the parenthetical gloss must pass.
            glossed_txt = (
                "يرفض المدقّق **سلسلة شهادات `X.509` المضمّنة (`x5c` — *X.509 Certificate Chain*)** "
                "عند غياب الثقة المسبقة.\n"
            )
            p92b.write_text(glossed_txt, encoding="utf-8")
            ok_errs: list[str] = []
            verify_level09_wave37_parity_and_glosses(p92b, glossed_txt, root, ok_errs)
            self.assertEqual(ok_errs, [])


if __name__ == "__main__":
    unittest.main()
