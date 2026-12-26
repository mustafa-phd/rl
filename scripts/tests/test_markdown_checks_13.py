#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 13)."""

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


class TestExcludedPlatformDomainsGate(unittest.TestCase):
    """Verify permanent Windows PE/COFF & MSVC and macOS/XNU/apple-darwin/Mach-O lesson gate."""

    def test_rejects_windows_pe_and_macos_darwin_macho_teaching_across_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-11-reverse-engineering-and-hardening" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            bad_md = (
                "# 11.1 تحليل\n\n"
                "## تحليل Mach-O في macOS\n\n"
                "نقارن PE/COFF مع ELF عبر `IMAGE_DOS_HEADER` و`IMAGE_NT_HEADERS` و`pe_parser`.\n"
                "الهدف `x86_64-pc-windows-msvc` و`aarch64-apple-darwin` مع نواة `xnu`.\n\n"
                "```rust\n"
                "struct MyHeader { magic: u32 } // Mach-O LC_SEGMENT_64\n"
                "```\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_excluded_platform_domains(lesson, bad_md, root, errors)
            for token in (
                "PE/COFF",
                "IMAGE_DOS_HEADER",
                "IMAGE_NT_HEADERS",
                "pe_parser",
                "x86_64-pc-windows-msvc",
                "apple-darwin",
                "xnu",
                "LC_SEGMENT_64",
            ):
                self.assertTrue(
                    any("excluded-platform-domain lint" in e and token in e for e in errors),
                    f"expected violation for {token!r}, got: {errors}",
                )
            self.assertTrue(
                any("forbidden Mach-O teaching content" in e for e in errors),
                errors,
            )

    def test_allows_linux_elf_and_incidental_elf_macho_mention(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-07-unsafe-ffi-and-miri" / "06-rust-2024-edition-features.md"
            lesson.parent.mkdir(parents=True)
            clean_md = (
                "# 7.6 ميزات Rust 2024\n\n"
                "| السمة | الغرض |\n"
                "| --- | --- |\n"
                "| `#[unsafe(link_section)]` | منع أخطاء أقسام ELF/Mach-O |\n\n"
                "التحليل يركّز على ثنائيات Linux ELF (x86_64-unknown-linux-gnu).\n"
            )
            lesson.write_text(clean_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_excluded_platform_domains(lesson, clean_md, root, errors)
            self.assertEqual(errors, [])

class TestDeferredLevel0503AndLevel08RegressionGates(unittest.TestCase):
    """Verify permanent Level 5.3 auth and Level 8 profiling/SIMD markdown regression gates."""

    def test_level05_03_rejects_heading_skip_expired_timestamps_and_tautological_sqli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l53 = root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
            l53.parent.mkdir(parents=True)
            bad_md = (
                "# 5.3 المصادقة\n\n"
                "## 1. المصادقة\n\n"
                "## 3. قفزة في الترقيم\n\n"
                "```rust\n"
                "let exp: u64 = 1_715_000_000;\n"
                "assert!(true);\n"
                "assert_eq!(exp, exp);\n"
                'let sql = "SELECT * FROM users WHERE name = \' OR \'1\'=\'1";\n'
                'assert!(sql.contains("\' OR \'1\'=\'1"));\n'
                "```\n"
            )
            l53.write_text(bad_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_level05_03_regression_guards(l53, bad_md, root, errors)
            self.assertTrue(any("breaks consecutive numbering" in e for e in errors), errors)
            self.assertTrue(any("expired 2023/2024 Unix timestamp" in e for e in errors), errors)
            self.assertTrue(any("tautological `assert!(true)`" in e for e in errors), errors)
            self.assertTrue(any("compares identical expressions" in e for e in errors), errors)
            self.assertTrue(any("tautological SQLi" in e for e in errors), errors)

            good_md = (
                "# 5.3 المصادقة\n\n"
                "## 1. المصادقة\n\n"
                "## 2. التفويض\n\n"
                "```rust\n"
                "let exp = std::time::SystemTime::now()\n"
                "    .duration_since(std::time::UNIX_EPOCH)\n"
                "    .unwrap_or_default()\n"
                "    .as_secs() + 600;\n"
                "assert!(exp > 0);\n"
                "```\n\n"
                "```rust\n"
                "// deterministic-clock-test\n"
                "let fixed_exp = 1_700_000_000u64;\n"
                "assert_eq!(fixed_exp + 1, 1_700_000_001);\n"
                "```\n"
            )
            l53.write_text(good_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_level05_03_regression_guards(l53, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_level08_02_rejects_macos_apple_profiler_references(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l82 = root / "level-08-performance-profiling-simd" / "02-profiling-and-benchmarking.md"
            l82.parent.mkdir(parents=True)
            bad_md = (
                "# 8.2 التحليل\n\n"
                "يمكنك استخدام Xcode Instruments أو dtrace على macOS.\n"
            )
            l82.write_text(bad_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_level08_regression_guards(l82, bad_md, root, errors)
            self.assertTrue(any("Xcode" in e for e in errors), errors)
            self.assertTrue(any("Instruments" in e for e in errors), errors)
            self.assertTrue(any("dtrace" in e for e in errors), errors)
            self.assertTrue(any("macOS" in e for e in errors), errors)

            good_md = "# 8.2 التحليل\n\nنستخدم perf و samply و valgrind و llvm-mca على Linux.\n"
            l82.write_text(good_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_level08_regression_guards(l82, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_level08_04_rejects_broken_add_avx2_tail_skip_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l84 = root / "level-08-performance-profiling-simd" / "04-simd-vectorization-and-intrinsics.md"
            l84.parent.mkdir(parents=True)
            bad_md = (
                "# 8.4 SIMD\n\n"
                "```rust\n"
                "pub fn add_avx2(a: &[i32], b: &[i32], out: &mut [i32]) {\n"
                "    let ((ac, ar), (bc, br), (oc, or)) =\n"
                "        (a.as_chunks::<8>(), b.as_chunks::<8>(), out.as_chunks_mut::<8>());\n"
                "    for ((&x, &y), dst) in ar.iter().zip(br).zip(or) {\n"
                "        *dst = x.wrapping_add(y);\n"
                "    }\n"
                "}\n"
                "```\n"
            )
            l84.write_text(bad_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_level08_regression_guards(l84, bad_md, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level08-04-regression lint", errors[0])
            self.assertIn("add_avx2", errors[0])

            good_md = (
                "# 8.4 SIMD\n\n"
                "```rust\n"
                "pub fn add_avx2(a: &[i32], b: &[i32], out: &mut [i32]) {\n"
                "    let n = a.len().min(b.len()).min(out.len());\n"
                "    let (a, b, out) = (&a[..n], &b[..n], &mut out[..n]);\n"
                "    let ((ac, ar), (bc, br), (oc, or)) =\n"
                "        (a.as_chunks::<8>(), b.as_chunks::<8>(), out.as_chunks_mut::<8>());\n"
                "    for ((&x, &y), dst) in ar.iter().zip(br).zip(or) {\n"
                "        *dst = x.wrapping_add(y);\n"
                "    }\n"
                "}\n"
                "```\n"
            )
            l84.write_text(good_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_level08_regression_guards(l84, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

class TestCrossLevelTopicOwnership(unittest.TestCase):
    def test_registry_declares_basic_syntax_and_all_four_security_domains(self) -> None:
        syntax_ids = {r.topic_id for r in verify_course.BASIC_SYNTAX_RETEACH_RULES}
        self.assertIn("turbofish", syntax_ids)
        for rule in verify_course.BASIC_SYNTAX_RETEACH_RULES:
            self.assertEqual(rule.legacy_heading_exemptions, ())

        domains = {r.domain for r in verify_course.CROSS_LEVEL_TOPIC_OWNERS}
        self.assertEqual(
            domains,
            {
                "graphql",
                "supply_chain",
                "linux_isolation",
                "tokens_auth",
                "sealed_traits",
                "hardware_keys_transport",
            },
        )

    def test_turbofish_heading_in_level_8_fails_with_file_line_and_owners(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l81 = root / "level-08-performance-profiling-simd" / "01-memory-layout-and-cache-locality.md"
            l81.parent.mkdir(parents=True)
            l81.write_text(
                "# 8.1 Memory Layout\n\n"
                "## مثال عملي\n\n"
                "### ما هو Turbofish (`::<T>`)؟\n\n"
                "نستخدم صياغة `::<T>` لتمرير النوع العام صراحةً عند استدعاء `size_of::<u64>()`.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l81])
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-08-performance-profiling-simd/01-memory-layout-and-cache-locality.md:5", errors[0])
            self.assertIn("cross-level-topic-ownership lint", errors[0])
            self.assertIn("Turbofish", errors[0])
            self.assertIn("level-01-foundations/01-cargo-variables-and-types.md (L1.1)", errors[0])
            self.assertIn("level-02-domain-and-abstractions/02-generics-and-trait-bounds.md (L2.2)", errors[0])

    def test_turbofish_multiline_teaching_block_in_level_11_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l11 = root / "level-11-reverse-engineering-and-hardening" / "01-reverse-engineering-and-assembly.md"
            l11.parent.mkdir(parents=True)
            l11.write_text(
                "# 11.1 Reverse Engineering\n\n"
                "## مثال عملي\n\n"
                "في Rust نستخدم عامل Turbofish (`::<T>`) لفك التباس `<` في موضع التعبير.\n"
                "نكتب النوع العام صراحةً بين `::<` و`>` عندما لا يستطيع المترجم استنتاجه.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l11])
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md:5", errors[0])
            self.assertIn("multi-line", errors[0])
            self.assertIn("Turbofish", errors[0])

    def test_turbofish_concise_one_line_reminder_and_concrete_api_heading_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l84 = root / "level-08-performance-profiling-simd" / "04-simd-vectorization-and-intrinsics.md"
            l84.parent.mkdir(parents=True)
            l84.write_text(
                "# 8.4 SIMD\n\n"
                "### لماذا يجب تقليم الشرائح قبل `as_chunks::<8>()`؟\n\n"
                "*(تذكير سريع: صياغة `::<T>` تمرّر النوع العام صراحةً؛ راجع [الدرس 1.1](../level-01-foundations/01-cargo-variables-and-types.md) و[الدرس 2.2](../level-02-domain-and-abstractions/02-generics-and-trait-bounds.md)).*\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l84])
            self.assertEqual(errors, [])

    def test_duplicating_slsa_sigstore_in_level_9_4_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l94 = root / "level-09-networking-crypto-and-pqc" / "04-fuzzing-and-supply-chain-hardening.md"
            l94.parent.mkdir(parents=True)
            l94.write_text(
                "# 9.4 Fuzzing & Supply Chain\n\n"
                "## بناء سلسلة التوريد\n\n"
                "توثّق شهادة `SLSA` مصدر البناء داخل بيئة `CI` معزولة.\n"
                "يستخدم `Sigstore` مع `cosign` توقيعًا بلا مفاتيح طويلة الأمد عبر `Fulcio`.\n"
                "يضغط `cargo-auditable` شجرة التبعيات بصيغة `SBOM` داخل الثنائي.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l94])
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md:5", errors[0])
            self.assertIn("supply_chain", errors[0])
            self.assertIn(
                "level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md (L11.5)",
                errors[0],
            )

    def test_duplicating_seccomp_landlock_in_level_11_4_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l114 = root / "level-11-reverse-engineering-and-hardening" / "04-advanced-linux-internals-io-uring-and-isolation.md"
            l114.parent.mkdir(parents=True)
            l114.write_text(
                "# 11.4 Advanced Linux Internals\n\n"
                "### أساسيات `seccomp-bpf` و`Landlock`\n\n"
                "تفاصيل مكررة عن تصفية استدعاءات النظام.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l114])
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md:3", errors[0])
            self.assertIn("linux_isolation", errors[0])
            self.assertIn(
                "level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md (L10.3)",
                errors[0],
            )

    def test_duplicating_graphql_fragment_bombs_and_field_auth_in_level_5_1c_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l51c = root / "level-05-web-and-databases" / "01c-graphql-in-rust-and-security.md"
            l51c.parent.mkdir(parents=True)
            l51c.write_text(
                "# 5.1c GraphQL\n\n"
                "## تحصين الاستعلامات\n\n"
                "### قنابل المقاطع (`Fragment Bombs`) وتفويض الحقول (`Field-Level Authorization`)\n\n"
                "شرح مطوّل لهجمات التضخيم وتكديس الأسماء المستعارة.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l51c])
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-05-web-and-databases/01c-graphql-in-rust-and-security.md:5", errors[0])
            self.assertIn("graphql", errors[0])
            self.assertIn(
                "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md (L6.5c)",
                errors[0],
            )

    def test_duplicating_pae_wire_framing_in_non_owner_lesson_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l62 = root / "level-06-web-and-application-security" / "02-authorization-and-access-control.md"
            l62.parent.mkdir(parents=True)
            l62.write_text(
                "# 6.2 Authorization\n\n"
                "### لماذا تأطير `PAE` (`Pre-Authentication Encoding`) إلزامي؟\n\n"
                "شرح تشريح `PASETO v4.public` بالتفصيل.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, errors, lesson_files=[l62])
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("tokens_auth", errors[0])
            self.assertIn(
                "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md (L9.2b)",
                errors[0],
            )

    def test_valid_bridge_links_owasp_index_table_and_canonical_owners_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l67 = root / "level-06-web-and-application-security" / "07-owasp-2020-2026-matrix-and-rust-defenses.md"
            l67.parent.mkdir(parents=True)
            l67.write_text(
                "# 6.7 OWASP Matrix\n\n"
                "## مصفوفة سلسلة التوريد\n\n"
                "| البند | الأداة | الدرس المرجعي |\n"
                "| --- | --- | --- |\n"
                "| Build hygiene | `cargo-deny`, `cargo-audit`, `cargo-vet` | [9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md) |\n"
                "| Post-build attestation | `SBOM`, `SLSA`, `Sigstore`, `cargo-auditable` | [11.5](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md) |\n\n"
                "- راجع `SLSA` و`SBOM` و`Sigstore` بالتفصيل في [الدرس 11.5](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md).\n",
                encoding="utf-8",
            )
            l115 = root / "level-11-reverse-engineering-and-hardening" / "05-supply-chain-sbom-slsa-and-observability.md"
            l115.parent.mkdir(parents=True)
            l115.write_text(
                "# 11.5 SBOM & SLSA\n\n"
                "## 1. قوائم المكونات البرمجية (`SBOM`) وتضمينها بـ `cargo-auditable`\n\n"
                "## 2. مستويات `SLSA v1.2` والتوقيع عبر `Sigstore`\n\n"
                "يضغط `cargo-auditable` التبعيات بصيغة `CycloneDX`/`SPDX` ويوقّع `cosign` ظرف `DSSE`.\n",
                encoding="utf-8",
            )
            l11 = root / "level-01-foundations" / "01-cargo-variables-and-types.md"
            l11.parent.mkdir(parents=True)
            l11.write_text(
                "# 1.1 Foundations\n\n"
                "### عامل Turbofish (`::<T>`)\n\n"
                "في Rust نستخدم Turbofish لتمرير النوع العام صراحةً.\n"
                "مثال ذلك `size_of::<u64>()`.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_cross_level_topic_ownership(
                root, errors, lesson_files=[l67, l115, l11]
            )
            self.assertEqual(errors, [])

    def test_duplicating_sealed_traits_and_l9_l11_hardware_transport_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            l62 = root / "level-06-web-and-application-security" / "02-authorization-idor-and-data-exposure.md"
            l62.parent.mkdir(parents=True)
            l62.write_text(
                "# 6.2 Authorization\n\n"
                "## ما هو نمط السمة المختومة (`Sealed Trait`)؟\n\n"
                "شرح مكرر لـ `mod sealed`.\n",
                encoding="utf-8",
            )
            l62_errs: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, l62_errs, lesson_files=[l62])
            self.assertEqual(len(l62_errs), 1, l62_errs)
            self.assertIn("sealed_traits", l62_errs[0])
            self.assertIn("L6.1", l62_errs[0])

            l92 = root / "level-09-networking-crypto-and-pqc" / "02-classical-crypto-constant-time-and-zeroize.md"
            l92.parent.mkdir(parents=True)
            l92.write_text(
                "# 9.2 Classical Crypto\n\n"
                "### مجمّع جلسات `PKCS#11` و`TPM 2.0`\n\n"
                "شرح مكرر للعتاد.\n",
                encoding="utf-8",
            )
            l92_errs: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, l92_errs, lesson_files=[l92])
            self.assertEqual(len(l92_errs), 1, l92_errs)
            self.assertIn("hardware_keys_transport", l92_errs[0])
            self.assertIn("L11.3", l92_errs[0])

            l91 = root / "level-09-networking-crypto-and-pqc" / "01-binary-protocols-and-zero-copy.md"
            l91.write_text(
                "# 9.1 Binary Protocols\n\n"
                "## بروتوكولات النقل الآمن (`rustls` و`quinn`)\n\n"
                "شرح مكرر للنقل الآمن.\n",
                encoding="utf-8",
            )
            l91_errs: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, l91_errs, lesson_files=[l91])
            self.assertEqual(len(l91_errs), 1, l91_errs)
            self.assertIn("hardware_keys_transport", l91_errs[0])
            self.assertIn("L11.3", l91_errs[0])

            l113 = root / "level-11-reverse-engineering-and-hardening" / "03-secure-transport-and-hardware-keys.md"
            l113.parent.mkdir(parents=True)
            l113.write_text(
                "# 11.3 Secure Transport\n\n"
                "### اشتقاق الالتزام الرباعي `CMT-4` و`NonceSequence`\n\n"
                "شرح مكرر لـ AEAD.\n",
                encoding="utf-8",
            )
            l113_errs: list[str] = []
            verify_course.verify_cross_level_topic_ownership(root, l113_errs, lesson_files=[l113])
            self.assertEqual(len(l113_errs), 1, l113_errs)
            self.assertIn("hardware_keys_transport", l113_errs[0])
            self.assertIn("L9.2", l113_errs[0])

    def test_real_repository_passes_cross_level_topic_ownership(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        errors: list[str] = []
        verify_course.verify_cross_level_topic_ownership(repo_root, errors)
        self.assertEqual(errors, [])

class TestRustIgnorePositiveAstSafetyAudit(unittest.TestCase):
    """Verify AST-backed syntax & safety auditing for positive `rust,ignore` blocks."""

    def _run_governance(self, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-10-os-nostd-and-ebpf" / "04-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(md_body, encoding="utf-8")
            rust_blocks = [
                b
                for b in verify_course.extract_fenced_blocks(lesson, md_body)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                lesson, md_body, rust_blocks, root, errors
            )
            return errors

    def test_rejects_undocumented_unsafe_block_and_unsafe_fn_in_rust_ignore(self) -> None:
        md = (
            "# Demo\n\n"
            "```rust,ignore\n"
            "// [خارجي: يتطلب aya-ebpf]\n"
            "pub unsafe fn read_reg(p: *const u32) -> u32 {\n"
            "    unsafe { core::ptr::read_volatile(p) }\n"
            "}\n"
            "```\n"
        )
        errors = self._run_governance(md)
        self.assertTrue(
            any("positive `rust,ignore` block contains `unsafe {`" in e for e in errors),
            errors,
        )
        self.assertTrue(
            any("declares `unsafe fn read_reg`" in e for e in errors),
            errors,
        )

    def test_accepts_documented_unsafe_block_and_if_unsafe_and_unsafe_fn_in_rust_ignore(
        self,
    ) -> None:
        md = (
            "# Demo\n\n"
            "```rust,ignore\n"
            "// [خارجي: يتطلب aya-ebpf]\n"
            "/// # Safety\n"
            "/// Caller guarantees `p` is valid and aligned.\n"
            "pub unsafe fn check_reg(p: *const u32) -> bool {\n"
            "    // SAFETY: pointer validity is guaranteed by the function's safety contract.\n"
            "    if unsafe { core::ptr::read_volatile(p) } != 0 {\n"
            "        return true;\n"
            "    }\n"
            "    false\n"
            "}\n"
            "```\n"
        )
        errors = self._run_governance(md)
        self.assertEqual(errors, [])

    def test_rejects_invalid_rust_syntax_in_positive_rust_ignore(self) -> None:
        md = (
            "# Demo\n\n"
            "```rust,ignore\n"
            "// [خارجي: يتطلب aya-ebpf]\n"
            "pub fn broken( {\n"
            "}\n"
            "```\n"
        )
        errors = self._run_governance(md)
        self.assertTrue(
            any("failed `syn` 2 Rust syntax audit" in e for e in errors),
            errors,
        )

if __name__ == "__main__":
    unittest.main()
