"""Unit tests for Level 6 prose, security, and uncited-CVE verifier guards."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from verifier.markdown_checks.let_underscore_drop import verify_arabic_terminology_hygiene
from verifier.markdown_checks.source_urls import verify_source_urls
from verifier.security_checks.from_request_parts import (
    verify_markdown_positive_handler_raw_auth_headers,
    verify_positive_handler_raw_auth_header_guardrails,
)


class TestTenantBleedCalqueGuard(unittest.TestCase):
    """Tests for the `tenant-bleed-calque` rule across Markdown prose and fenced blocks."""

    def test_rejects_tenant_bleed_calque_in_lesson_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "02-test.md"
            lesson.parent.mkdir(parents=True)
            text = "| **نزيف المستأجر في عمليات الدفعات** | سبب | حل |\n"
            lesson.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, text, root, errors)
            self.assertTrue(
                any("tenant-bleed-calque" in err for err in errors),
                f"expected tenant-bleed-calque error, got {errors}",
            )

    def test_accepts_natural_arabic_tenant_leakage_and_advisory_quote(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "02-test.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "| **تسرّب بيانات المستأجر في عمليات الدفعات** | سبب | حل |\n"
                "استخدم `تسرّب بيانات المستأجر` بدلًا من `نزيف المستأجر`.\n"
            )
            lesson.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, text, root, errors)
            self.assertEqual(errors, [])


class TestPositiveHandlerRawAuthHeaderGuard(unittest.TestCase):
    """Tests for rejecting raw `x-tenant-id`/`x-user-id`/`x-role` in positive Axum handlers."""

    def test_rejects_positive_axum_handler_reading_raw_x_tenant_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "07-test.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "### الإصلاح المعماري في `Axum`\n\n"
                "```rust\n"
                "use axum::http::{HeaderMap, StatusCode};\n"
                "async fn safe_tenant_gate(headers: HeaderMap) -> Result<String, StatusCode> {\n"
                '    let tenant = headers.get("x-tenant-id").ok_or(StatusCode::FORBIDDEN)?;\n'
                '    Ok(format!("{tenant:?}"))\n'
                "}\n"
                "```\n"
            )
            lesson.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_markdown_positive_handler_raw_auth_headers(lesson, text, root, errors)
            self.assertTrue(
                any("positive-handler-raw-auth-header" in err and "x-tenant-id" in err for err in errors),
                f"expected raw-header lint error, got {errors}",
            )

    def test_exempts_vulnerable_server_heading_and_vulnerable_markers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "07-test.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "### الخادم المصاب (`Vulnerable Server`)\n\n"
                "```rust\n"
                "use axum::http::HeaderMap;\n"
                "async fn vulnerable_gate(headers: HeaderMap) -> String {\n"
                '    let _ = headers.get("x-tenant-id");\n'
                '    "leaked".into()\n'
                "}\n"
                "```\n\n"
                "### مثال توضيحي\n\n"
                "```rust\n"
                "// [vulnerable]\n"
                "use axum::http::HeaderMap;\n"
                "async fn demo_bad(headers: HeaderMap) -> String {\n"
                '    let _ = headers.get("x-role");\n'
                '    "bad".into()\n'
                "}\n"
                "```\n\n"
                "```rust,compile_fail\n"
                "use axum::http::HeaderMap;\n"
                "async fn near_miss(headers: HeaderMap) -> String {\n"
                '    let _ = headers.get("x-user-id");\n'
                '    "bad".into()\n'
                "}\n"
                "```\n"
            )
            lesson.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_positive_handler_raw_auth_header_guardrails(root, errors)
            self.assertEqual(errors, [])

    def test_accepts_hmac_verified_from_request_parts_handler(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "07-test.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "### الإصلاح المعماري في `Axum`\n\n"
                "```rust\n"
                "use axum::http::{StatusCode, header, request::Parts};\n"
                "async fn safe_tenant_gate(tenant: VerifiedTenant) -> String {\n"
                '    format!("authorized tenant={}", tenant.tenant_id)\n'
                "}\n"
                "```\n"
            )
            lesson.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_positive_handler_raw_auth_header_guardrails(root, errors)
            self.assertEqual(errors, [])


class TestUncitedCveGuard(unittest.TestCase):
    """Tests for requiring `CVE-YYYY-NNNNN` citations in `**المصادر:**`."""

    def test_rejects_uncited_cve_and_non_https_cve_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "01c-test.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "## 4. ثغرة `CVE-2026-55075`\n\n"
                "تتطلب الثغرة التحقق من `email_verified`.\n\n"
                "**المصادر:** [OWASP ASVS](https://owasp.org/)، CVE-2026-55075 | **الدليل:** [README](./README.md)\n"
            )
            lesson.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_source_urls(lesson, text, root, errors)
            self.assertTrue(
                any("uncited-cve lint" in err and "CVE-2026-55075" in err for err in errors),
                f"expected uncited-cve lint error, got {errors}",
            )

    def test_accepts_cve_with_clickable_https_advisory_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "01c-test.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "## 4. ثغرة `CVE-2026-55075`\n\n"
                "تتطلب الثغرة التحقق من `email_verified`.\n\n"
                "**المصادر:** [NVD CVE-2026-55075](https://nvd.nist.gov/vuln/detail/CVE-2026-55075) | **الدليل:** [README](./README.md)\n"
            )
            lesson.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_source_urls(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_legacy_uncited_cve_allowlist_removed(self) -> None:
        from verifier.markdown_checks import source_urls

        self.assertFalse(hasattr(source_urls, "_LEGACY_UNCITED_CVE_ALLOWLIST"))
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "05-cli-streams-files-and-processes.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "ثغرة `CVE-2024-24576`.\n\n"
                "**المصادر:** [RustSec](https://rustsec.org/) | **الدليل:** [README](./README.md)\n"
            )
            lesson.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_source_urls(lesson, text, root, errors, strict_all=True)
            self.assertTrue(
                any("uncited-cve lint" in err and "CVE-2024-24576" in err for err in errors),
                f"expected uncited-cve lint error, got {errors}",
            )


if __name__ == "__main__":
    unittest.main()
