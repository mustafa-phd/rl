#!/usr/bin/env python3
"""Regression and performance-guard tests for static verifier cache reuse and exclusion pre-filters."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier import markdown_checks, rust_audit, security_checks  # noqa: E402
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


class _NoSplitlinesStr(str):
    """String subclass that fails if `splitlines()` is invoked on a clean file."""

    def splitlines(self, keepends: bool = False) -> list[str]:
        raise AssertionError("splitlines() must not be called on clean files")


def _write(path: pathlib.Path, content: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class TestExemptionCacheReuse(unittest.TestCase):
    """Verify zero post-prewarm `ex-guard-audit` cache misses for exempted and cfg(test) files."""

    def test_doctest_and_cfg_test_files_trigger_zero_post_prewarm_audit_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            _write(
                root / "examples" / "demo-crate" / "Cargo.toml",
                '[package]\nname = "demo-crate"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            rs_file = _write(
                root / "examples" / "demo-crate" / "src" / "lib.rs",
                "/// ```compile_fail\n"
                "/// // ❌ intentionally invalid doctest\n"
                "/// pub struct Bad<S> { pub x: u8, _m: core::marker::PhantomData<S> }\n"
                "/// let _ = std::ptr::addr_of!(x);\n"
                "/// let _ = Some(1).expect(\"doctest\");\n"
                "/// ```\n"
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait State: sealed::Sealed {}\n"
                "pub struct Ready(());\n"
                "impl sealed::Sealed for Ready {}\n"
                "impl State for Ready {}\n"
                "pub struct Machine<S: State> {\n"
                "    _state: core::marker::PhantomData<fn() -> S>,\n"
                "}\n"
                "pub fn verify_eddsa_ok(key: &CanonicalEd25519Key, msg: &[u8]) -> bool {\n"
                "    let _ = (key, msg);\n"
                "    true\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn test_only() {\n"
                "        let _ = Some(1).expect(\"allowed in cfg(test)\");\n"
                "    }\n"
                "}\n",
            )

            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                rust_audit.prewarm_snapshot_snippets(snap, [])
                text = snap.read_text(rs_file)
                with mock.patch.object(
                    rust_audit,
                    "run_ex_guard_audit_batch",
                    wraps=rust_audit.run_ex_guard_audit_batch,
                ) as audit_spy:
                    ts_errors: list[str] = []
                    sd_errors: list[str] = []
                    ed_errors: list[str] = []
                    security_checks.verify_rust_file_typestate_compliance(
                        rs_file, text, root, ts_errors
                    )
                    security_checks.verify_rust_file_security_drift_guardrails(
                        rs_file, text, root, sd_errors
                    )
                    security_checks.verify_canonical_ed25519_key_guardrails(root, ed_errors)

                    stripped = rust_audit.strip_cfg_test_via_audit(text)
                    _ = rust_audit.lex_rust2024_via_audit(stripped)
                    _ = rust_audit.audit_ast_checks_via_audit(
                        stripped, ["stack_buf_zeroize"], skip_cfg_test=True
                    )

                    self.assertEqual(
                        audit_spy.call_count,
                        0,
                        f"Expected 0 post-prewarm audit calls, got {audit_spy.call_count}: {audit_spy.call_args_list}",
                    )
                self.assertEqual(ts_errors, [])
                self.assertEqual(sd_errors, [])
                self.assertEqual(ed_errors, [])

    def test_scoped_allow_masks_cached_lex_in_memory_and_preserves_line_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            _write(
                root / "examples" / "demo-crate" / "Cargo.toml",
                '[package]\nname = "demo-crate"\nversion = "0.1.0"\nedition = "2024"\n',
            )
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

            snap = RepoSnapshot.build(root)
            lex_post_calls = 0
            orig_batch = rust_audit.run_ex_guard_audit_batch

            def _counting_batch(reqs, *args, **kwargs):  # type: ignore[no-untyped-def]
                nonlocal lex_post_calls
                for req in reqs:
                    if "lex" in req.get("checks", []):
                        lex_post_calls += 1
                return orig_batch(reqs, *args, **kwargs)

            with use_snapshot(snap):
                rust_audit.prewarm_snapshot_snippets(snap, [])
                text = snap.read_text(rs_file)
                errors: list[str] = []
                with mock.patch.object(
                    rust_audit, "run_ex_guard_audit_batch", side_effect=_counting_batch
                ):
                    security_checks.verify_rust_file_security_drift_guardrails(
                        rs_file, text, root, errors
                    )

            self.assertEqual(lex_post_calls, 0, "Scoped allow rules must not re-invoke lex IPC")
            self.assertFalse(any("builder_ct_eq_rule" in e for e in errors), errors)
            self.assertTrue(
                any("rust2024-raw-borrow lint" in e and ":3:" in e for e in errors),
                errors,
            )
            self.assertTrue(any("unexempted_ct_eq" in e for e in errors), errors)
            prod_expect = [e for e in errors if "examples-no-prod-expect lint" in e]
            self.assertEqual(len(prod_expect), 1, errors)
            self.assertIn(":10:", prod_expect[0])

    def test_allow_file_remains_fail_closed_with_exact_line_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            rs_file = _write(
                root / "examples" / "demo-crate" / "src" / "lib.rs",
                "// security-drift-lint: allow-file\n"
                "pub fn bad_ptr(x: &u8) -> *const u8 {\n"
                "    std::ptr::addr_of!(*x)\n"
                "}\n",
            )
            text = rs_file.read_text(encoding="utf-8")
            errors: list[str] = []
            security_checks.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertTrue(any(":1:" in e and "allow-file" in e for e in errors), errors)
            self.assertTrue(any(":3:" in e and "rust2024-raw-borrow" in e for e in errors), errors)

    def test_typestate_single_line_allow_zero_ipc_and_field_allow_equivalence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            _write(
                root / "examples" / "ts-crate" / "Cargo.toml",
                '[package]\nname = "ts-crate"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            single_line_rs = _write(
                root / "examples" / "ts-crate" / "src" / "line_allow.rs",
                "pub struct OneLine<S> { pub x: u8, _m: core::marker::PhantomData<S> } // typestate-lint: allow\n",
            )
            field_allow_rs = _write(
                root / "examples" / "ts-crate" / "src" / "field_allow.rs",
                "use core::marker::PhantomData;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait State: sealed::Sealed {}\n"
                "pub struct Locked(());\n"
                "impl sealed::Sealed for Locked {}\n"
                "impl State for Locked {}\n"
                "pub struct ExemptedDoor<S: State> {\n"
                "    pub id: u64, // typestate-lint: allow\n"
                "    _state: PhantomData<fn() -> S>,\n"
                "}\n"
                "pub struct UnhardenedDoor<S> {\n"
                "    pub id: u64,\n"
                "    _state: PhantomData<S>,\n"
                "}\n",
            )
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                rust_audit.prewarm_snapshot_snippets(snap, [])
                with mock.patch.object(
                    rust_audit,
                    "run_ex_guard_audit_batch",
                    wraps=rust_audit.run_ex_guard_audit_batch,
                ) as audit_spy:
                    line_errs: list[str] = []
                    security_checks.verify_rust_file_typestate_compliance(
                        single_line_rs, snap.read_text(single_line_rs), root, line_errs
                    )
                    self.assertEqual(line_errs, [])
                    self.assertEqual(audit_spy.call_count, 0)

                field_errs: list[str] = []
                security_checks.verify_rust_file_typestate_compliance(
                    field_allow_rs, snap.read_text(field_allow_rs), root, field_errs
                )
                self.assertEqual(len(field_errs), 3, field_errs)
                self.assertTrue(all("UnhardenedDoor" in e for e in field_errs), field_errs)
                self.assertFalse(any("ExemptedDoor" in e for e in field_errs), field_errs)


class TestExclusionPrefilterParity(unittest.TestCase):
    """Verify whole-file pre-filters skip splitlines() on clean files with zero false negatives."""

    def test_excluded_platform_domains_skips_splitlines_on_clean_file(self) -> None:
        root = pathlib.Path("/tmp/fake-repo")
        lesson = root / "level-01-foundations" / "01-clean.md"
        clean_text = _NoSplitlinesStr(
            "# Clean Rust Lesson\n\n"
            "Focus on Linux ELF, `self`, `type`, `scope`, and portable Rust 2024.\n"
        )
        errors: list[str] = []
        markdown_checks.verify_excluded_platform_domains(lesson, clean_text, root, errors)
        self.assertEqual(errors, [])

    def test_excluded_platform_domains_catches_all_patterns_and_case_variants(self) -> None:
        root = pathlib.Path("/tmp/fake-repo")
        lesson = root / "level-11-reverse-engineering-and-hardening" / "01-test.md"
        samples = [
            ("pe_coff", "Compare `pe` / `COFF` headers.\n"),
            ("elf_ar_pe", "تنسيق ELF و PE هنا.\n"),
            ("pe_header", "Inspect the PE header layout.\n"),
            ("windows_internals", "See windows internals guide.\n"),
            ("image_dos", "struct image_dos_header {}\n"),
            ("msvc", "target x86_64-pc-windows-msvc\n"),
            ("apple_darwin", "target aarch64-apple-darwin\n"),
            ("xnu", "The XNU kernel syscall table.\n"),
            ("mach_header", "Use mach_header_64 directly.\n"),
            ("macos", "Running on macOS hosts.\n"),
            ("kqueue", "Polling via KQUEUE.\n"),
            ("macho_heading", "## Mach-O Binary Layout\n"),
            ("wordpress", "Deploy WordPress plugins.\n"),
            ("wp_admin", "Lock down /wp-admin endpoint.\n"),
        ]
        for label, text in samples:
            with self.subTest(pattern=label):
                errors: list[str] = []
                markdown_checks.verify_excluded_platform_domains(
                    lesson, f"Clean line 1\n{text}", root, errors
                )
                self.assertGreaterEqual(len(errors), 1, f"Missed {label}: {text!r}")
                self.assertTrue(any(":2:" in e for e in errors), errors)

        # Incidental ELF / Mach-O in prose remains allowed.
        incidental_errors: list[str] = []
        markdown_checks.verify_excluded_platform_domains(
            lesson, "Formats such as ELF / Mach-O exist in the wild.\n", root, incidental_errors
        )
        self.assertEqual(incidental_errors, [])

    def test_course_exclusions_skips_splitlines_on_clean_file(self) -> None:
        root = pathlib.Path("/tmp/fake-repo")
        lesson = root / "level-01-foundations" / "01-clean.md"
        clean_text = _NoSplitlinesStr(
            "# Clean Rust Lesson\n\n"
            "Portable Rust 2024 with libsql, Tokio, Axum, and formal verification.\n"
        )
        errors: list[str] = []
        markdown_checks.verify_course_exclusions(lesson, clean_text, root, errors)
        self.assertEqual(errors, [])

    def test_course_exclusions_catches_all_six_categories_and_readme_disclaimer(self) -> None:
        root = pathlib.Path("/tmp/fake-repo")
        lesson = root / "level-05-web-and-databases" / "02-db.md"
        samples = [
            ("wasm", "Compile to WASM32 target.\n", "WebAssembly"),
            ("webassembly", "Running WebAssembly modules.\n", "WebAssembly"),
            ("gamedev", "Build a game with Bevy.\n", "Game Development"),
            ("gui", "Desktop app using Tauri or egui.\n", "Desktop GUI"),
            ("rusqlite", "Use RUSQLITE for SQLite.\n", "rusqlite"),
            ("windows_internals", "Inspect NTDLL and Windows Internals.\n", "Windows Internals"),
            ("macos_xnu", "Call mach_msg on macOS XNU.\n", "macOS XNU"),
        ]
        for label, text, expected_tag in samples:
            with self.subTest(category=label):
                errors: list[str] = []
                markdown_checks.verify_course_exclusions(
                    lesson, f"Line 1\n{text}", root, errors
                )
                self.assertGreaterEqual(len(errors), 1, f"Missed {label}: {text!r}")
                self.assertTrue(
                    any(":2:" in e and expected_tag in e for e in errors),
                    errors,
                )

        # Root README out-of-scope disclaimer remains allowed.
        readme = root / "README.md"
        disclaimer = (
            "- **خارج النطاق (مستبعَد صراحةً):** تطوير الويب عبر `WebAssembly`، "
            "وداخليات أنظمة `Windows Internals` و`macOS XNU`.\n"
        )
        readme_errors: list[str] = []
        markdown_checks.verify_course_exclusions(readme, disclaimer, root, readme_errors)
        self.assertEqual(readme_errors, [])


class TestSnapshotFenceAndResolverCaches(unittest.TestCase):
    """Verify single-pass fence caching, shared CargoWorkspaceResolver, and 0 IPC misses in hot paths."""

    def test_fence_extractors_parse_once_per_unique_content_on_snapshot(self) -> None:
        from verifier.core import extract_fenced_blocks, strip_fenced_blocks_for_links
        from verifier.core import code_block as cb_mod
        from verifier.core import strip_fenced_blocks as sfb_mod

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            md = _write(
                root / "level-01-foundations" / "01-demo.md",
                "# Demo\n\nProse line.\n\n```rust\nfn main() {}\n```\n",
            )
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                text = snap.read_text(md)
                with mock.patch.object(
                    cb_mod, "parse_fence_open", wraps=cb_mod.parse_fence_open
                ) as extract_spy, mock.patch.object(
                    sfb_mod, "parse_fence_open", wraps=sfb_mod.parse_fence_open
                ) as strip_spy:
                    b1 = extract_fenced_blocks(md, text)
                    calls_after_first_extract = extract_spy.call_count
                    b2 = extract_fenced_blocks(md, text)
                    self.assertEqual(b1, b2)
                    self.assertEqual(
                        extract_spy.call_count,
                        calls_after_first_extract,
                        "extract_fenced_blocks must hit RepoSnapshot cache on repeat calls",
                    )

                    s1 = strip_fenced_blocks_for_links(text)
                    calls_after_first_strip = strip_spy.call_count
                    s2 = strip_fenced_blocks_for_links(text)
                    self.assertEqual(s1, s2)
                    self.assertEqual(
                        strip_spy.call_count,
                        calls_after_first_strip,
                        "strip_fenced_blocks_for_links must hit RepoSnapshot cache on repeat calls",
                    )

    def test_shared_workspace_resolver_reused_across_snapshot(self) -> None:
        from verifier.parsers import get_shared_workspace_resolver

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                r1 = get_shared_workspace_resolver(root)
                r2 = get_shared_workspace_resolver(root)
                self.assertIs(r1, r2)

    def test_duplicate_ct_eq_and_passthrough_wrapper_trigger_zero_post_prewarm_ipc(self) -> None:
        from verifier.core import extract_fenced_blocks

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            md = _write(
                root / "level-09-networking-crypto-and-pqc" / "02-ct.md",
                "# Demo\n\n```rust\n// comment\npub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }\n```\n",
            )
            rs = _write(
                root / "examples" / "demo-consumer" / "src" / "lib.rs",
                "pub fn verify_tok(tok: &str) -> bool {\n    token_primitives::verify_tok(tok)\n}\n",
            )
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                md_text = snap.read_text(md)
                blocks = extract_fenced_blocks(md, md_text)
                rust_audit.prewarm_snapshot_snippets(snap, [b.body for b in blocks])
                rs_text = snap.read_text(rs)
                masked = rust_audit.lex_rust2024_via_audit(rs_text).masked_code
                with mock.patch.object(
                    rust_audit,
                    "run_ex_guard_audit_batch",
                    wraps=rust_audit.run_ex_guard_audit_batch,
                ) as audit_spy:
                    errs1: list[str] = []
                    security_checks.verify_duplicate_ct_eq_definitions(md, blocks, root, errs1)
                    errs2: list[str] = []
                    security_checks.verify_shared_primitive_deduplication(
                        rs_text, masked, "examples/demo-consumer/src/lib.rs", errs2
                    )
                    self.assertEqual(
                        audit_spy.call_count,
                        0,
                        f"Expected 0 post-prewarm IPC calls, got {audit_spy.call_count}",
                    )
                    self.assertEqual(errs1, [])
                    self.assertTrue(any("pass-through wrapper" in e for e in errs2), errs2)

    def test_rust_lex_result_line_ranges_decoded_lazily(self) -> None:
        src = "fn alpha() {\n    let x = 1;\n}"
        res = rust_audit.lex_rust2024_via_audit(src)
        self.assertIsNone(res._line_ranges)
        ranges = res.line_ranges
        self.assertEqual(len(ranges), 3)
        self.assertEqual(src[ranges[0][0] : ranges[0][1]], "fn alpha() {")
        self.assertEqual(src[ranges[1][0] : ranges[1][1]], "    let x = 1;")
        self.assertEqual(src[ranges[2][0] : ranges[2][1]], "}")
        self.assertIs(res.line_ranges, ranges)

    def test_prefilters_preserve_positive_and_negative_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            md = _write(root / "level-01-foundations" / "01-demo.md", "نص عربي سليم بدون أخطاء.\n")
            errs_clean: list[str] = []
            markdown_checks.verify_arabic_terminology_hygiene(md, md.read_text(encoding="utf-8"), root, errs_clean)
            self.assertEqual(errs_clean, [])

            bad_ar = "نستخدم الكاش لتسريع الطلبات.\n"
            errs_bad: list[str] = []
            markdown_checks.verify_arabic_terminology_hygiene(md, bad_ar, root, errs_bad)
            self.assertTrue(any("cache-loanword" in e for e in errs_bad), errs_bad)

            errs_pe: list[str] = []
            markdown_checks.verify_excluded_platform_domains(
                md, "Comparison of ELF/PE headers.\n", root, errs_pe
            )
            self.assertTrue(any("PE/COFF" in e for e in errs_pe), errs_pe)

    def test_cross_level_topic_owner_prefilter_parity_all_rules(self) -> None:
        from verifier.core import CROSS_LEVEL_TOPIC_OWNERS
        from verifier.markdown_checks.cross_level_topic import (
            _check_domain_topic_ownership,
            _derive_prose_stems,
        )

        rel = "level-08-performance/01-test.md"
        gql_rule = next(r for r in CROSS_LEVEL_TOPIC_OWNERS if r.prose_signal_pattern.search("قنابل المقاطع"))
        gql_lines = [
            (2, "نمنع هجمات قنابل المقاطع في طبقة الاستعلام."),
            (3, "نحظر تكديس الأسماء المستعارة قبل التنفيذ."),
            (4, "نفرض تفويض الحقول بالحدود الثابتة."),
        ]
        gql_text = "\n".join(line for _, line in gql_lines)
        errs_gql: list[str] = []
        _check_domain_topic_ownership(
            rel, 8, [(1, 2, "مقدمة", gql_lines)], gql_rule, errs_gql,
            non_fenced_text=gql_text, headings_text="مقدمة", non_fenced_lower=gql_text.lower(),
        )
        self.assertEqual(len(errs_gql), 1, errs_gql)

        tpm_rule = next(r for r in CROSS_LEVEL_TOPIC_OWNERS if r.prose_signal_pattern.search("tss-esapi"))
        tpm_lines = [
            (2, "نستدعي tss-esapi لتوليد مفتاح."),
            (3, "نربط tss_esapi بعتاد الأمان."),
            (4, "نختبر tss-esapi في بيئة معزولة."),
        ]
        tpm_text = "\n".join(line for _, line in tpm_lines)
        errs_tpm: list[str] = []
        _check_domain_topic_ownership(
            rel, 8, [(1, 2, "مقدمة", tpm_lines)], tpm_rule, errs_tpm,
            non_fenced_text=tpm_text, headings_text="مقدمة", non_fenced_lower=tpm_text.lower(),
        )
        self.assertEqual(len(errs_tpm), 1, errs_tpm)

        self.assertGreaterEqual(len(CROSS_LEVEL_TOPIC_OWNERS), 13)
        for rule in CROSS_LEVEL_TOPIC_OWNERS:
            stems = _derive_prose_stems(rule.prose_signal_pattern)
            if stems is None:
                continue
            for stem in stems:
                self.assertEqual(stem, stem.lower())


if __name__ == "__main__":
    unittest.main()
