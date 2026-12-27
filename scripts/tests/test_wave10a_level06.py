"""Unit tests for Wave 10A Seat 2 permanent Level 6 & Level 5 security anti-regression guards."""

from __future__ import annotations

import pathlib
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.level06_snippet_security import (  # noqa: E402
    verify_level06_snippet_security_guards,
)


def _check(rel: str, md: str) -> list[str]:
    errors: list[str] = []
    verify_level06_snippet_security_guards(REPO_ROOT / rel, md, REPO_ROOT, errors)
    return errors


class TestWave10ALevel06Guards(unittest.TestCase):
    def test_rejects_plaintext_sha256_format(self) -> None:
        md = '```rust\nfn digest(v: &str) -> String { format!("sha256:{v}") }\n```\n'
        errs = _check("level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md", md)
        self.assertTrue(any('format!("sha256:...")' in e for e in errs), errs)

    def test_rejects_unauthenticated_primary_constructor(self) -> None:
        md = "```rust\nmod sess { pub fn primary(id: String) -> Option<Session<Primary>> { None } }\n```\n"
        errs = _check("level-06-web-and-application-security/01-authentication-identity-and-ato.md", md)
        self.assertTrue(any("pub fn primary" in e for e in errs), errs)

    def test_rejects_bash_loanwords(self) -> None:
        md = "```bash\n# طلب مع كوكي الضحية\ncurl http://127.0.0.1:3000\n```\n"
        errs = _check("level-06-web-and-application-security/03-csrf-clickjacking-cors-and-cswsh.md", md)
        self.assertTrue(any("loanword" in e for e in errs), errs)

    def test_rejects_caller_supplied_expected_secret(self) -> None:
        md = "```rust\nfn verify_and_rotate(old: &str, code: &[u8], expected: &[u8], next: &str) -> Option<String> { None }\n```\n"
        errs = _check("level-06-web-and-application-security/01-authentication-identity-and-ato.md", md)
        self.assertTrue(any("caller-supplied `expected`" in e for e in errs), errs)

    def test_rejects_unwarned_black_box_in_level6_and_level5(self) -> None:
        md = "```rust\nfn ct(a: u8, b: u8) -> bool { std::hint::black_box(a ^ b) == 0 }\n```\n"
        errs6 = _check("level-06-web-and-application-security/01-authentication-identity-and-ato.md", md)
        self.assertTrue(any("subtle::ConstantTimeEq" in e for e in errs6), errs6)
        errs5 = _check("level-05-web-and-databases/advanced-hardening.md", md)
        self.assertTrue(any("subtle::ConstantTimeEq" in e for e in errs5), errs5)

    def test_rejects_unwarned_hash_one_in_level6(self) -> None:
        md = "```rust\nfn h(m: &std::collections::HashMap<&str, u64>, v: &str) -> u64 { m.hasher().hash_one(v) }\n```\n"
        errs = _check("level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md", md)
        self.assertTrue(any("SipHash" in e for e in errs), errs)

    def test_rejects_crammed_braces(self) -> None:
        md = "```rust\nmod m {\n    fn f() {\n        if true {\n            let _ = 1;\n        } }\n}\n```\n"
        errs = _check("level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md", md)
        self.assertTrue(any("} }" in e for e in errs), errs)

    def test_rejects_raw_role_can_read_bypass(self) -> None:
        md = "```rust\nfn can_read(id: u64, role: Role, p: Option<FieldAuthzPolicy>, own: u64) -> bool { false }\n```\n"
        errs = _check("level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md", md)
        self.assertTrue(any("`can_read` must accept sealed" in e for e in errs), errs)

    def test_rejects_raw_uid_hardened_release_bypass(self) -> None:
        md = "```rust\nstruct HardenedRelease { uid: u32 }\nimpl HardenedRelease {\n    fn approve(tid: u64, s: &str, uid: u32) -> Option<Self> { None }\n}\n```\n"
        errs = _check("level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md", md)
        self.assertTrue(any("`HardenedRelease::approve` must require sealed" in e for e in errs), errs)

    def test_rejects_parse_authority_without_ascii_digit_check_before_parse(self) -> None:
        md = (
            "```rust\n"
            "fn parse_authority(val: &str) -> Option<u16> {\n"
            "    let (_, q) = val.split_once(':')?;\n"
            "    let p = q.parse().ok()?;\n"
            "    let _ = val.bytes().all(|b| b.is_ascii_digit());\n"
            "    Some(p)\n"
            "}\n"
            "```\n"
        )
        errs = _check("level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md", md)
        self.assertTrue(any("is_ascii_digit()" in e for e in errs), errs)

    def test_rejects_plain_ne_token_check_in_rot(self) -> None:
        md = (
            "```rust\n"
            "fn rot(stored: u64, ch: u64) -> Result<(), u8> {\n"
            "    if stored != ch { return Err(2); }\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        errs = _check("level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md", md)
        self.assertTrue(any("`rot` must compare token digests" in e for e in errs), errs)

    def test_rejects_dummy_black_box_with_expected_ne_actual_in_rot(self) -> None:
        md = (
            "subtle::ConstantTimeEq\n\n"
            "```rust\n"
            "fn rot(expected: u64, actual: u64) -> Result<(), u8> {\n"
            "    let _ = std::hint::black_box(0u8);\n"
            "    if expected != actual { return Err(2); }\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        errs = _check("level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md", md)
        self.assertTrue(any("`rot` must compare token digests" in e for e in errs), errs)

    def test_rejects_inline_cross_mark_bypass_in_is_vulnerable_demo_block(self) -> None:
        from verifier.core import CodeBlock
        from verifier.security_checks.constant_time_helper import is_vulnerable_demo_block

        inline_block = CodeBlock(
            file_path=REPO_ROOT / "level-06-web-and-application-security" / "01-authentication-identity-and-ato.md",
            line_no=10,
            info="rust",
            body="pub struct PendingOrder(pub u64);\n// ❌ inline note\n",
            fence_len=3,
            end_line=13,
        )
        self.assertFalse(is_vulnerable_demo_block(inline_block))

        top_block = CodeBlock(
            file_path=inline_block.file_path,
            line_no=20,
            info="rust",
            body="\n// ❌ vulnerable demo\npub struct PendingOrder(pub u64);\n",
            fence_len=3,
            end_line=24,
        )
        self.assertTrue(is_vulnerable_demo_block(top_block))

    def test_live_level6_and_level5_files_pass_all_guards(self) -> None:
        targets = sorted((REPO_ROOT / "level-06-web-and-application-security").glob("*.md")) + [
            REPO_ROOT / "level-05-web-and-databases" / "advanced-hardening.md",
            REPO_ROOT / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md",
        ]
        all_errors: list[str] = []
        for path in targets:
            verify_level06_snippet_security_guards(
                path, path.read_text(encoding="utf-8"), REPO_ROOT, all_errors
            )
        self.assertEqual(all_errors, [], "\n".join(all_errors))


if __name__ == "__main__":
    unittest.main()
