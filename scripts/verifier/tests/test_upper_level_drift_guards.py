"""Isolated fast-tier unit tests for roadmap symbol sync, Arabic heading sequence, and L5/L6 crate leaks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks import (  # noqa: E402
    verify_arabic_heading_sequence,
    verify_main_flow_internal_crate_leak,
    verify_roadmap_symbol_sync,
)


class TestUpperLevelDriftGuards(unittest.TestCase):
    """Positive and negative unit tests for the three permanent drift gates."""

    def test_roadmap_symbol_sync_catches_missing_and_accepts_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-02-domain-and-abstractions" / "06b-demo.md"
            md.parent.mkdir(parents=True, exist_ok=True)

            bad = (
                "# درس تجريبي\n\n"
                "**خريطة الدرس:** نبدأ بـ `SecretGate` ثم نختم بـ `constant_time_eq`.\n\n"
                "## 1. البوابة\n\n"
                "```rust\nstruct SecretGate;\n```\n"
            )
            errors: list[str] = []
            verify_roadmap_symbol_sync(md, bad, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("roadmap-symbol-sync lint", errors[0])
            self.assertIn("`constant_time_eq`", errors[0])

            good = (
                "# درس تجريبي\n\n"
                "**خريطة الدرس:** نبدأ بـ `SecretGate` و`subtle::ConstantTimeEq` في `HTTP`.\n\n"
                "## 1. البوابة\n\n"
                "نستخدم `SecretGate` و`subtle::ConstantTimeEq` هنا.\n"
            )
            errors_ok: list[str] = []
            verify_roadmap_symbol_sync(md, good, root, errors_ok)
            self.assertEqual(errors_ok, [])

    def test_arabic_heading_sequence_catches_orphaned_and_accepts_contiguous(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "principal-judgment" / "01-demo.md"
            md.parent.mkdir(parents=True, exist_ok=True)

            orphaned_scenario = (
                "# التمرين\n\n"
                "## مثال عملي\n\nنص.\n\n"
                "## السيناريو ب: إبطال الجلسات\n\nنص.\n"
            )
            errors_s: list[str] = []
            verify_arabic_heading_sequence(md, orphaned_scenario, root, errors_s)
            self.assertEqual(len(errors_s), 1, errors_s)
            self.assertIn("السيناريو ب", errors_s[0])
            self.assertIn("السيناريو أ", errors_s[0])

            orphaned_axis = (
                "# التمرين\n\n"
                "## مثال عملي\n\nنص.\n\n"
                "## المحور 2: الذاكرة\n\nنص.\n\n"
                "## المحور 3: الأمن\n\nنص.\n"
            )
            errors_a: list[str] = []
            verify_arabic_heading_sequence(md, orphaned_axis, root, errors_a)
            self.assertEqual(len(errors_a), 1, errors_a)
            self.assertIn("المحور 2", errors_a[0])
            self.assertIn("المحور 1", errors_a[0])

            contiguous = (
                "# التمرين\n\n"
                "## مثال عملي — السيناريو أ: قاعدة البيانات\n\nنص.\n\n"
                "## السيناريو ب: إبطال الجلسات\n\nنص.\n\n"
                "## مثال عملي — المحور 1: الاتساق\n\nنص.\n\n"
                "## المحور 2: الذاكرة\n\nنص.\n\n"
                "## المحور 3: الأمن\n\nنص.\n"
            )
            errors_ok: list[str] = []
            verify_arabic_heading_sequence(md, contiguous, root, errors_ok)
            self.assertEqual(errors_ok, [])

    def test_main_flow_internal_crate_leak_catches_main_and_allows_appendix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            strict_md = root / "level-06-web-and-application-security" / "01b-passkeys-argon2id-and-mfa-hardening.md"
            strict_md.parent.mkdir(parents=True, exist_ok=True)

            leaked = (
                "# درس 6.1ب\n\n"
                "## 5. حارس TOTP\n\n"
                "نستخدم `MonotonicKeyedTtlStore` و`StagedTtlOp` قبل المثال.\n\n"
                "## ملحق: التحصين المتقدّم\n\n"
                "تفاصيل `PendingWatermarkGuard` و`delegate_monotonic_ttl_store!`.\n"
            )
            errors: list[str] = []
            verify_main_flow_internal_crate_leak(strict_md, leaked, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("MonotonicKeyedTtlStore" in e for e in errors), errors)
            self.assertTrue(any("StagedTtlOp" in e for e in errors), errors)

            clean = (
                "# درس 6.1ب\n\n"
                "## 5. حارس TOTP\n\n"
                "نستخدم `high_water` و`abs_diff` أولًا ثم ننتقل للملحق.\n\n"
                "## ملحق: التحصين المتقدّم\n\n"
                "تفاصيل `MonotonicKeyedTtlStore` و`StagedTtlOp` و`PendingWatermarkGuard` و`delegate_monotonic_ttl_store!`.\n"
            )
            errors_ok: list[str] = []
            verify_main_flow_internal_crate_leak(strict_md, clean, root, errors_ok)
            self.assertEqual(errors_ok, [])

            appendix_file = root / "level-05-web-and-databases" / "advanced-hardening.md"
            appendix_file.parent.mkdir(parents=True, exist_ok=True)
            errors_app: list[str] = []
            verify_main_flow_internal_crate_leak(appendix_file, leaked, root, errors_app)
            self.assertEqual(errors_app, [])

            other_l5 = root / "level-05-web-and-databases" / "09-synthetic.md"
            dump_3 = (
                "# درس\n\n"
                "## 1. الجلسات\n\n"
                "`BlindedSessionRegistry` و`KeyBlinder` و`SessionAdapter` في المتن.\n"
            )
            errors_dump: list[str] = []
            verify_main_flow_internal_crate_leak(other_l5, dump_3, root, errors_dump)
            self.assertEqual(len(errors_dump), 1, errors_dump)
            self.assertIn("main-flow-internal-crate-leak lint", errors_dump[0])


if __name__ == "__main__":
    unittest.main()
