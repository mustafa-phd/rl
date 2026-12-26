"""Unit tests for Wave 7B Seat 3 anti-regression verifier guards and catalog parity."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.exercise_checks import verify_exercise_compile_fail_probe_parity  # noqa: E402
from verifier.markdown_checks import (  # noqa: E402
    verify_arabic_terminology_hygiene,
    verify_excluded_platform_domains,
    verify_index_and_manifest_parity,
    verify_level06_snippet_security_guards,
    verify_level09_pedagogy_and_parity_guards,
    verify_level10_parity_guardrails,
    verify_post_code_walkthroughs,
)
from verifier.security_checks import verify_auth_extractor_encapsulation_guardrails  # noqa: E402


class TestWave7BPlatformAndTitleParity(unittest.TestCase):
    def test_excluded_platform_domains_catches_pe_macos_kqueue_and_allows_readme_disclaimer(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            lesson = root / "level-04-concurrency-and-tokio" / "04-async.md"
            lesson.parent.mkdir(parents=True)
            errors: list[str] = []
            verify_excluded_platform_domains(
                lesson,
                "Reactor uses `epoll`/`kqueue` on Linux/macOS and parses `ELF64/PE` or `PE binary`.\n",
                root,
                errors,
            )
            self.assertTrue(any("kqueue" in e for e in errors), errors)
            self.assertTrue(any("macOS" in e for e in errors), errors)
            self.assertTrue(any("ELF64/PE" in e for e in errors), errors)
            self.assertTrue(any("PE binary" in e for e in errors), errors)

            # Root README.md out-of-scope disclaimer allows both `macOS` and `XNU`.
            readme = root / "README.md"
            ok_errors: list[str] = []
            verify_excluded_platform_domains(
                readme,
                "- **خارج النطاق (مستبعَد صراحةً):** وداخليات أنظمة `Windows Internals` و`macOS XNU`.\n",
                root,
                ok_errors,
            )
            self.assertEqual(ok_errors, [])

            # Level 1.6 APFS encoding note allows incidental macOS comparison.
            l16 = root / "level-01-foundations" / "06-utf8-strings-and-os-paths.md"
            l16.parent.mkdir(parents=True)
            apfs_errors: list[str] = []
            verify_excluded_platform_domains(
                l16,
                "- يفرض نظام ملفات macOS (`APFS`) ترميز `UTF-8`.\n",
                root,
                apfs_errors,
            )
            self.assertEqual(apfs_errors, [])

    def test_index_parity_detects_readme_to_h1_title_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lvl = root / "level-04-concurrency-and-tokio"
            lvl.mkdir(parents=True)
            (lvl / "03-lock-free.md").write_text(
                "# 4.3 الأنماط الخالية من الأقفال (`CAS`, ABA, و `SpinLock`)\n",
                encoding="utf-8",
            )
            (lvl / "README.md").write_text(
                "## المنهج المرتّب (1 درس)\n\n"
                "| 4.3 | [الأنماط الخالية من الأقفال (Lock-Free)](./03-lock-free.md) |\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                "مرجع في **1 درسًا**.\n"
                "1. [4.3 الأنماط الخالية من الأقفال (Lock-Free)](level-04-concurrency-and-tokio/03-lock-free.md)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_index_and_manifest_parity(root, errors)
            self.assertTrue(
                any("README.md:2: index-parity lint: link title" in e and "lock-free" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any(
                    "level-04-concurrency-and-tokio/README.md:3: index-parity lint: link title" in e
                    for e in errors
                ),
                errors,
            )

            # Synced titles (both full and clean prefix abbreviation) pass.
            (lvl / "README.md").write_text(
                "## المنهج المرتّب (1 درس)\n\n"
                "| 4.3 | [الأنماط الخالية من الأقفال](./03-lock-free.md) |\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                "مرجع في **1 درسًا**.\n"
                "1. [4.3 الأنماط الخالية من الأقفال (`CAS`, ABA, و `SpinLock`)](level-04-concurrency-and-tokio/03-lock-free.md)\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_index_and_manifest_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])


class TestWave7BSealedSplitJwtParts(unittest.TestCase):
    def test_split_jwt_parts_rejects_pub_fields_and_allows_private_fields(self) -> None:
        bad_code = "pub struct SplitJwtParts<'a> { pub header: &'a str, payload: &'a str }\n"
        bad_errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(bad_code, "verify.rs:1", bad_errors)
        self.assertTrue(any("SplitJwtParts" in e for e in bad_errors), bad_errors)

        good_code = (
            "pub struct SplitJwtParts<'a> { header: &'a str, payload: &'a str }\n"
            "impl<'a> SplitJwtParts<'a> { pub const fn header(&self) -> &'a str { self.header } }\n"
        )
        good_errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(good_code, "verify.rs:1", good_errors)
        self.assertEqual(good_errors, [])


class TestWave7BLevel06SnippetSecurity(unittest.TestCase):
    def test_level06_02_actor_and_issuer_verify_must_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p = root / "level-06-web-and-application-security" / "02-authorization-idor-and-data-exposure.md"
            p.parent.mkdir(parents=True)
            bad_md = (
                "```rust\n"
                "impl Actor { pub fn verify(t: &str) -> Self { let r = match t { \"a\" => Role::Admin, _ => Role::Member }; Self { r } } }\n"
                "impl AuthIssuer { pub fn verify(&self, t: &str) -> Actor { Actor } }\n"
                "```\n"
            )
            bad_errors: list[str] = []
            verify_level06_snippet_security_guards(p, bad_md, root, bad_errors)
            self.assertTrue(any("Result` or `Option" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("Role::Member" in e for e in bad_errors), bad_errors)

            good_md = (
                "```rust\n"
                "impl Actor { pub fn verify(t: &str) -> Result<Self, &'static str> { match t { \"a\" => Ok(Self), _ => Err(\"bad\") } } }\n"
                "impl AuthIssuer { pub fn verify(&self, t: &str) -> Option<Actor> { match t { \"a\" => Some(Actor), _ => None } } }\n"
                "```\n"
            )
            good_errors: list[str] = []
            verify_level06_snippet_security_guards(p, good_md, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_level06_05_ssrf_and_h2_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p = root / "level-06-web-and-application-security" / "05-protocol-ssrf-and-request-smuggling.md"
            p.parent.mkdir(parents=True)
            bad_md = (
                "```rust\n"
                "fn is_public_ip(ip: IpAddr) -> bool { true }\n"
                "fn is_safe_h2_pair(n: &str, v: &str) -> bool { n != \"connection\" }\n"
                "fn validate_h2_final(h: &[(&str, &str)], b: usize) -> Result<(), &'static str> { Ok(()) }\n"
                "```\n"
            )
            bad_errors: list[str] = []
            verify_level06_snippet_security_guards(p, bad_md, root, bad_errors)
            self.assertTrue(any("is_multicast()" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("tchar" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("proxy-connection" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("parse_auth" in e for e in bad_errors), bad_errors)

            good_md = (
                "```rust\n"
                "fn is_public_ip(ip: IpAddr) -> bool { !ip.is_multicast() && !ip.is_documentation() && !matches!(ip.octets(), [100,64..=127,..]) && 0x2002 != 0x3fff }\n"
                "fn is_safe_h2_pair(n: &str, v: &str) -> bool { let is_tchar = |b: u8| b.is_ascii_lowercase(); !matches!(n, \"keep-alive\" | \"proxy-connection\") && n.bytes().all(is_tchar) }\n"
                "fn validate_h2_final(h: &[(&str, &str)], b: usize) -> Result<(), &'static str> { let _ = (\":authority\", parse_auth(\"a\"), \"proxy-connection\", \"CONNECT\", !ap, 127u8, b < 32); Ok(()) }\n"
                "```\n"
            )
            good_errors: list[str] = []
            verify_level06_snippet_security_guards(p, good_md, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_level06_05c_redirect_preflight_and_webhook_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p = root / "level-06-web-and-application-security" / "05c-routing-webhooks-and-graphql-security.md"
            p.parent.mkdir(parents=True)
            bad_md = (
                "```rust\n"
                "fn safe_redirect_path(s: &str) -> Option<&str> { (!s.contains(\"%5c\")).then_some(s) }\n"
                "fn preflight_depth(q: &str, a: usize, b: usize) -> Result<usize, &'static str> { Ok(1) }\n"
                "struct WebhookGuard<M> { m: M }\n"
                "impl<M> WebhookGuard<M> { fn verify_webhook(&mut self, now_unix: i64) { self.seen.retain(|_, exp| *exp > now_unix); } }\n"
                "```\n"
            )
            bad_errors: list[str] = []
            verify_level06_snippet_security_guards(p, bad_md, root, bad_errors)
            self.assertTrue(any("%0a" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("%0d" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("GraphQL `#`" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("saturating_add" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("*exp >= now_unix" in e for e in bad_errors), bad_errors)

            good_md = (
                "```rust\n"
                "fn safe_redirect_path(s: &str) -> Option<&str> { (![\"%0a\", \"%0d\"].iter().any(|p| s.contains(p))).then_some(s) }\n"
                "fn preflight_depth(q: &str, a: usize, b: usize) -> Result<usize, &'static str> { let _ = (b'#', b'\\\\'); Ok(1) }\n"
                "trait MacVerifier { fn verify_hmac(&self, body: &[u8]) -> bool; }\n"
                "struct WebhookGuard<M> { m: M }\n"
                "impl<M: MacVerifier> WebhookGuard<M> { fn verify_webhook(&mut self, now_unix: i64, body: &[u8]) { let _ = (now_unix.saturating_add(60), self.m.verify_hmac(body)); self.seen.retain(|_, exp| *exp >= now_unix); } }\n"
                "```\n"
            )
            good_errors: list[str] = []
            verify_level06_snippet_security_guards(p, good_md, root, good_errors)
            self.assertEqual(good_errors, [])


class TestWave7BLevel09AndLevel10Guards(unittest.TestCase):
    def test_level09_technical_detail_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l9 = root / "level-09-networking-crypto-and-pqc"
            l9.mkdir(parents=True)

            # 9.1 missing QUIC RFC 9000 §14.1 overhead
            p1 = l9 / "01-binary-protocols-and-zero-copy.md"
            e1: list[str] = []
            verify_level09_pedagogy_and_parity_guards(p1, "# 9.1\n", root, e1)
            self.assertTrue(any("RFC 9000 §14.1" in e for e in e1), e1)

            # 9.2b stale StackScratch 51 KiB & missing alg-dependent widths
            p2b = l9 / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
            e2b: list[str] = []
            verify_level09_pedagogy_and_parity_guards(
                p2b, "# 9.2b\nStackScratch (`51 KiB`) and at_hash.\n", root, e2b
            )
            self.assertTrue(any("PasetoScratchBuf" in e for e in e2b), e2b)
            self.assertTrue(any("51 KiB" in e for e in e2b), e2b)
            self.assertTrue(any("192-bit" in e for e in e2b), e2b)

            # 9.3 short-circuiting && in assemble_hybrid_ikm rejected; bitwise | accepted
            p3 = l9 / "03-quantum-threats-and-post-quantum-crypto.md"
            bad3 = (
                "# 9.3\n```rust\n"
                "fn assemble_hybrid_ikm(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 64]> {\n"
                "    if is_all_zero(a) || is_all_zero(b) { return None; }\n"
                "    None\n"
                "}\n```\n"
            )
            e3_bad: list[str] = []
            verify_level09_pedagogy_and_parity_guards(p3, bad3, root, e3_bad)
            self.assertTrue(any("non-short-circuiting `|`" in e for e in e3_bad), e3_bad)

            good3 = bad3.replace("||", "|")
            e3_good: list[str] = []
            verify_level09_pedagogy_and_parity_guards(p3, good3, root, e3_good)
            self.assertFalse(any("level09-technical-parity" in e for e in e3_good), e3_good)

    def test_level10_01_and_02b_fail_closed_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l10 = root / "level-10-os-nostd-and-ebpf"
            l10.mkdir(parents=True)

            p1 = l10 / "01-no-std-and-alloc.md"
            e1_bad: list[str] = []
            verify_level10_parity_guardrails(p1, "# 10.1\n", root, e1_bad)
            self.assertTrue(any("FixedVec" in e for e in e1_bad), e1_bad)
            self.assertTrue(any("level10-01-unsafe-scope" in e for e in e1_bad), e1_bad)

            good1 = (
                "# 10.1\n```rust\nstruct FixedVec<const N: usize> { items: [u16; N] }\n"
                "impl<const N: usize> FixedVec<N> { fn push(&mut self, v: u16) -> Result<(), u16> { Ok(()) } }\n```\n"
                "تفرض `level-10-nostd` سمة `#[forbid(unsafe_code)]` على fixed_buf و frame و hal و sandbox و xdp وتستثني mmio.\n"
            )
            e1_good: list[str] = []
            verify_level10_parity_guardrails(p1, good1, root, e1_good)
            self.assertEqual(e1_good, [])

            # 10.2b missing Section 3 fails closed instead of silently passing
            p2b = l10 / "02b-embedded-hal-drivers.md"
            e2b_bad: list[str] = []
            verify_level10_parity_guardrails(p2b, "# 10.2b\n", root, e2b_bad)
            self.assertTrue(any("missing Section 3" in e for e in e2b_bad), e2b_bad)


class TestWave7BExerciseProbesAndClarityGuards(unittest.TestCase):
    def test_exercise_compile_fail_probe_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "exercises").mkdir()
            for crate in (
                "ex-02-typestate",
                "ex-05-web-db",
                "ex-06-web-security",
                "ex-09-constant-time",
                "ex-10-nostd-mmio",
                "ex-11-hardening",
            ):
                tdir = root / "exercises" / crate / "tests"
                tdir.mkdir(parents=True)
                (tdir / "drills.rs").write_text("fn main() {}\n", encoding="utf-8")

            bad_errors: list[str] = []
            verify_exercise_compile_fail_probe_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 8, bad_errors)

            # Populate required probes
            (root / "exercises" / "ex-02-typestate" / "tests" / "drills.rs").write_text(
                "fn t() { s" + ".expect_external_compile_fail(1)" * 3 + "; }\n", encoding="utf-8"
            )
            (root / "exercises" / "ex-05-web-db" / "tests" / "drills.rs").write_text(
                "fn t() { s"
                + ".expect_external_compile_fail(1)" * 4
                + ".forbid_trait_compile_fail(1)" * 2
                + "; }\n",
                encoding="utf-8",
            )
            (root / "exercises" / "ex-06-web-security" / "tests" / "drills.rs").write_text(
                "fn t() { s" + ".expect_external_compile_fail(1)" * 8 + "; }\n", encoding="utf-8"
            )
            (root / "exercises" / "ex-09-constant-time" / "tests" / "drills.rs").write_text(
                "fn t() { s" + ".forbid_trait_compile_fail(1)" * 4 + "; }\n", encoding="utf-8"
            )
            (root / "exercises" / "ex-10-nostd-mmio" / "tests" / "drills.rs").write_text(
                "fn t() { s" + ".expect_external_compile_fail(1)" * 4 + "; }\n", encoding="utf-8"
            )
            (root / "exercises" / "ex-11-hardening" / "tests" / "drills.rs").write_text(
                "fn t() { s"
                + ".expect_external_compile_fail(1)" * 4
                + ".forbid_trait_compile_fail(1)" * 2
                + "; }\n",
                encoding="utf-8",
            )
            good_errors: list[str] = []
            verify_exercise_compile_fail_probe_parity(root, good_errors)
            self.assertEqual(good_errors, [])

    def test_arabic_sandbox_calque_banned_and_appendix_walkthrough_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p = root / "level-09-networking-crypto-and-pqc" / "05-demo.md"
            p.parent.mkdir(parents=True)

            calque_errors: list[str] = []
            verify_arabic_terminology_hygiene(p, "تشبه صندوق رمل محدود.\n", root, calque_errors)
            self.assertTrue(any("صندوق رمل" in e and "بيئة معزولة" in e for e in calque_errors), calque_errors)

            clean_errors: list[str] = []
            verify_arabic_terminology_hygiene(p, "تشبه بيئة معزولة (`Sandbox`).\n", root, clean_errors)
            self.assertEqual(clean_errors, [])

            bad_appendix = (
                "# 9.5\n\n## ملحق: تحصين\n\n### 1. مثال\n\n"
                "```rust\nlet x = 1;\nassert_eq!(x, 1);\n```\n\n"
                "### 2. التالي\n"
            )
            app_bad_errors: list[str] = []
            verify_post_code_walkthroughs(p, bad_appendix, root, app_bad_errors)
            self.assertTrue(any("appendix Rust block" in e for e in app_bad_errors), app_bad_errors)

            good_appendix = (
                "# 9.5\n\n## ملحق: تحصين\n\n### 1. مثال\n\n"
                "```rust\nlet x = 1;\nassert_eq!(x, 1);\n```\n\n"
                "**شرح خطوةً بخطوة:**\n1. يثبّت المثال القيمة.\n\n"
                "### 2. التالي\n"
            )
            app_good_errors: list[str] = []
            verify_post_code_walkthroughs(p, good_appendix, root, app_good_errors)
            self.assertEqual(app_good_errors, [])


if __name__ == "__main__":
    unittest.main()
