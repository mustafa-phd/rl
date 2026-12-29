"""Unit tests for Wave 37A anti-regression verifier guards (Workstream 7)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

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

_REPO_ROOT = _SCRIPTS_DIR.parent


class Wave37AAntiRegressionGuardsTests(unittest.TestCase):
    def test_monotonic_replay_watermark_guard_passes_on_real_repo_and_flags_regression(self) -> None:
        errors: list[str] = []
        verify_monotonic_replay_watermark_guard(_REPO_ROOT, errors)
        self.assertEqual(errors, [])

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
