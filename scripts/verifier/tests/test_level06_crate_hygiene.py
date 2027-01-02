"""Isolated fast-tier unit tests for Level 6 lesson-parity anti-regression checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.level06_crate_hygiene import (  # noqa: E402
    verify_level06_crate_hygiene,
)

_L06_DIR = "level-06-web-and-application-security"


def _write_lesson(root: pathlib.Path, filename: str, content: str) -> None:
    target = root / _L06_DIR / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


class TestLevel06LessonParityHygiene(unittest.TestCase):
    """Positive, negative, and false-positive guard tests for Level 6 lesson parity."""

    def test_lesson05_rejects_blocklist_and_accepts_dns_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_lesson(
                root,
                "05-protocol-ssrf-and-request-smuggling.md",
                (
                    "# 6.5 SSRF\n\n"
                    "## 1. Guard\n\n"
                    "```rust\n"
                    "fn is_valid_host_for_ip(host: &str) -> bool {\n"
                    "    !host.bytes().any(|b| b\"@/\\\\?#:[]\".contains(&b))\n"
                    "}\n"
                    "```\n\n"
                    "```rust\n"
                    "fn is_safe_h2_pair(name: &str, value: &str) -> bool {\n"
                    "    let is_valid_authority = |a: &str| !a.bytes().any(|b| b\"@/?#\\\\\".contains(&b));\n"
                    "    is_valid_authority(value) && !name.is_empty()\n"
                    "}\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("level06-lesson-parity lint" in err for err in errors), errors)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_lesson(
                root,
                "05-protocol-ssrf-and-request-smuggling.md",
                (
                    "# 6.5 SSRF\n\n"
                    "## 1. Guard\n\n"
                    "```rust\n"
                    "fn is_valid_host_for_ip(host: &str) -> bool {\n"
                    "    host.split('.').all(|l| l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))\n"
                    "}\n"
                    "```\n"
                ),
            )
            errors_ok: list[str] = []
            verify_level06_crate_hygiene(root, errors_ok)
            self.assertEqual(errors_ok, [])

    def test_lesson01b_rejects_unbounded_skew_and_dead_blinding_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_lesson(
                root,
                "01b-passkeys-argon2id-and-mfa-hardening.md",
                (
                    "# 6.1b MFA\n\n"
                    "## 5. TOTP\n\n"
                    "```rust\n"
                    "struct TotpWindowGuard { blinding_key: [u8; 32] }\n"
                    "impl TotpWindowGuard {\n"
                    "    fn record_step(&mut self, clock_skew: u64) {\n"
                    "        let _ = self.blinding_key[0];\n"
                    "        let _ = clock_skew;\n"
                    "    }\n"
                    "}\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(any("TotpMaxSkew" in err for err in errors), errors)
            self.assertTrue(any("blinding_key" in err for err in errors), errors)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_lesson(
                root,
                "01b-passkeys-argon2id-and-mfa-hardening.md",
                (
                    "# 6.1b MFA\n\n"
                    "## 5. TOTP\n\n"
                    "```rust\n"
                    "const MAX_TOTP_SKEW_STEPS: u64 = 10;\n"
                    "struct TotpMaxSkew(u64);\n"
                    "struct TotpWindowGuard { blinding_key: [u8; 32] }\n"
                    "impl TotpWindowGuard {\n"
                    "    fn record_step(&mut self, max_skew: TotpMaxSkew) { let _ = max_skew; }\n"
                    "}\n"
                    "```\n"
                ),
            )
            errors_ok: list[str] = []
            verify_level06_crate_hygiene(root, errors_ok)
            self.assertEqual(errors_ok, [])

    def test_lesson05b_rejects_stale_path_norm_and_inverted_coupon_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_lesson(
                root,
                "05b-cache-poisoning-and-race-conditions.md",
                (
                    "# 6.5b Cache\n\n"
                    "حماية المسارات بعد فك الترميز وتطبيع المقاطع قبل الفحص.\n\n"
                    "كما يضمن `HashSet::insert` فحصًا وتسجيلًا قبل خصم العدّاد عبر `checked_sub(1)`.\n"
                ),
            )
            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("path normalization" in err for err in errors), errors)
            self.assertTrue(any("CouponLedger::redeem" in err for err in errors), errors)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_lesson(
                root,
                "05b-cache-poisoning-and-race-conditions.md",
                (
                    "# 6.5b Cache\n\n"
                    "حماية المسارات بعد فك الترميز ورفض المقاطع الفارغة والنقطية بفشل مغلق.\n\n"
                    "يلتزم `CouponLedger::redeem` بتسلسل `contains` ثم `checked_sub(1)` ثم `insert`.\n"
                ),
            )
            errors_ok: list[str] = []
            verify_level06_crate_hygiene(root, errors_ok)
            self.assertEqual(errors_ok, [])

    def test_lesson06_rejects_bare_route_class_internal_and_accepts_internal_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_lesson(
                root,
                "06-infrastructure-dos-and-patch-bypass.md",
                (
                    "# 6.6 DoS\n\n"
                    "## 6. classify_route\n\n"
                    "```rust\n"
                    "enum RouteClass { Internal, Public }\n"
                    "fn classify_route() -> RouteClass { RouteClass::Internal }\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("RouteClass::InternalOnly", errors[0])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_lesson(
                root,
                "06-infrastructure-dos-and-patch-bypass.md",
                (
                    "# 6.6 DoS\n\n"
                    "## 6. classify_route\n\n"
                    "```rust\n"
                    "enum RouteClass { InternalOnly, Public }\n"
                    "fn classify_route() -> RouteClass { RouteClass::InternalOnly }\n"
                    "```\n"
                ),
            )
            errors_ok: list[str] = []
            verify_level06_crate_hygiene(root, errors_ok)
            self.assertEqual(errors_ok, [])

    def test_near_miss_and_vulnerable_demo_blocks_are_not_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_lesson(
                root,
                "05-protocol-ssrf-and-request-smuggling.md",
                (
                    "# 6.5 SSRF\n\n"
                    "### خطأ قريب (`Near-Miss`): قائمة حظر ضعيفة\n\n"
                    "```rust\n"
                    "// ❌ demo\n"
                    "fn is_valid_host_for_ip(host: &str) -> bool {\n"
                    "    !host.bytes().any(|b| b\"@/\\\\?#:[]\".contains(&b))\n"
                    "}\n"
                    "```\n"
                ),
            )
            _write_lesson(
                root,
                "01b-passkeys-argon2id-and-mfa-hardening.md",
                (
                    "# 6.1b MFA\n\n"
                    "### الخادم المصاب (`Vulnerable Server`)\n\n"
                    "```rust\n"
                    "struct TotpWindowGuard { blinding_key: [u8; 32] }\n"
                    "impl TotpWindowGuard {\n"
                    "    fn record_step(&mut self, clock_skew: u64) {\n"
                    "        let _ = self.blinding_key[0];\n"
                    "        let _ = clock_skew;\n"
                    "    }\n"
                    "}\n"
                    "```\n"
                ),
            )
            _write_lesson(
                root,
                "06-infrastructure-dos-and-patch-bypass.md",
                (
                    "# 6.6 DoS\n\n"
                    "### خطأ قريب (`Near-Miss`)\n\n"
                    "```rust,compile_fail\n"
                    "fn demo() -> RouteClass { RouteClass::Internal }\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
