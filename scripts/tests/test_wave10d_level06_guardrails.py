"""Regression unit tests for Wave 10D Level 6 verifier guardrails, parity, glossary, and CI."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SCRIPTS_DIR = _REPO_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.exercise_checks.challenge_solution_parity import (  # noqa: E402
    _params_compatible,
    _return_types_compatible,
)
from verifier.markdown_checks.arabic_glossary_registry import (  # noqa: E402
    TRACKED_GLOSSARY_TERMS,
)
from verifier.markdown_checks.arabic_term_glossing import (  # noqa: E402
    verify_first_use_term_glossing,
)
from verifier.markdown_checks.let_underscore_drop import (  # noqa: E402
    verify_arabic_terminology_hygiene,
)
from verifier.markdown_checks.level06_snippet_security import (  # noqa: E402
    verify_level06_snippet_security_guards,
)
from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    verify_exercise_security_parity,
)
from verifier.security_checks.preauth_error_zero import (  # noqa: E402
    verify_policy_struct_encapsulation_guardrails,
    verify_preauth_error_zero_alloc_guardrails,
)


def _check_l06(lesson_name: str, markdown: str) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        path = root / "level-06-web-and-application-security" / lesson_name
        path.parent.mkdir(parents=True)
        errors: list[str] = []
        verify_level06_snippet_security_guards(path, markdown, root, errors)
        return errors


class TestLevel06SnippetSecurityBypasses(unittest.TestCase):
    def test_mid_block_cross_mark_does_not_exempt_block(self) -> None:
        md = (
            "```rust\n"
            "pub struct ShippedOrder(pub u64);\n"
            "// ❌ decoy marker mid-block\n"
            "```\n"
        )
        errs = _check_l06("05b-cache-poisoning-and-race-conditions.md", md)
        self.assertTrue(any("ShippedOrder" in e for e in errs), errs)

        first_line = (
            "```rust\n"
            "// ❌ intentional bad example\n"
            "pub struct ShippedOrder(pub u64);\n"
            "```\n"
        )
        self.assertEqual(_check_l06("05b-cache-poisoning-and-race-conditions.md", first_line), [])

    def test_generic_bool_gated_login_step_up_and_actor_admin(self) -> None:
        bad_01 = (
            "```rust\n"
            "pub fn login<T>(ok: bool, _ctx: T) -> Option<()> { ok.then_some(()) }\n"
            "pub fn step_up<T>(ok: bool, _ctx: T) -> Option<()> { ok.then_some(()) }\n"
            "```\n"
        )
        errs_01 = _check_l06("01-authentication-identity-and-ato.md", bad_01)
        self.assertTrue(any("raw `bool` gates" in e for e in errs_01), errs_01)

        bad_02 = (
            "```rust\n"
            "struct Actor<'a> { tenant: &'a str, admin: bool }\n"
            "impl Actor<'_> { pub fn verify(_t: &str) -> Option<Self> { None } }\n"
            "impl AuthIssuer { pub fn verify(&self, _t: &str) -> Option<Actor<'_>> { None } }\n"
            "```\n"
        )
        errs_02 = _check_l06("02-authorization-idor-and-data-exposure.md", bad_02)
        self.assertTrue(any("admin: bool" in e for e in errs_02), errs_02)

    def test_forgeable_braced_issuer_and_default_member_fallback(self) -> None:
        bad = (
            "```rust\n"
            "pub struct AuthIssuer {}\n"
            "pub struct StaticIssuer {}\n"
            "impl Actor { pub fn verify(_t: &str) -> Option<Self> { None } }\n"
            "impl AuthIssuer { pub fn verify(&self, _t: &str) -> Option<Actor> { None } }\n"
            "fn parse_role(s: &str) -> Option<Role> { match s { \"admin\" => Some(Role::Admin), _ => Some(Role::Member) } }\n"
            "```\n"
        )
        errs = _check_l06("02-authorization-idor-and-data-exposure.md", bad)
        self.assertTrue(any("forgeable unit struct" in e for e in errs), errs)
        self.assertTrue(any("Role::Member" in e for e in errs), errs)

    def test_is_pub_ip_requires_both_6to4_and_rfc9637(self) -> None:
        only_6to4 = (
            "```rust\n"
            "fn is_pub_ip(ip: IpAddr) -> bool {\n"
            "    !ip.is_multicast() && !ip.is_documentation() && !matches!(ip.octets(), [100, 64..=127, ..]) && 0x2002 != 0\n"
            "}\n```\n"
        )
        errs = _check_l06("05-protocol-ssrf-and-request-smuggling.md", only_6to4)
        self.assertTrue(any("0x2002" in e and "0x3fff" in e for e in errs), errs)

        only_9637 = only_6to4.replace("0x2002", "0x3fff")
        errs2 = _check_l06("05-protocol-ssrf-and-request-smuggling.md", only_9637)
        self.assertTrue(any("0x2002" in e and "0x3fff" in e for e in errs2), errs2)

    def test_h1_and_h2_final_reject_partial_ctrl_and_substring_bypass(self) -> None:
        bad = (
            "```rust\n"
            "fn check_h1_framing(n: &str, v: &str) -> bool {\n"
            "    let is_tchar = |b: u8| b.is_ascii_alphanumeric();\n"
            "    n.bytes().all(is_tchar) && !v.bytes().any(|b| b < 0x20) && v.trim_matches(|c| c == ' ' || c == '\\t').len() > 0\n"
            "}\n"
            "fn validate_h2_final(h: &[(&str, &str)], _b: usize) -> Result<(), &'static str> {\n"
            "    let _ = (\":authority\", parse_auth(\"127.0.0.1\"), \"proxy-connection\", \"CONNECT\", \"report\");\n"
            "    if h.is_empty() { return Err(\"empty\"); }\n"
            "    Ok(())\n"
            "}\n```\n"
        )
        errs = _check_l06("05-protocol-ssrf-and-request-smuggling.md", bad)
        self.assertTrue(any("HTTP/1.1 framing guard" in e and "control bytes" in e for e in errs), errs)
        self.assertTrue(any("validate_h2_final" in e and "CONNECT" in e for e in errs), errs)
        self.assertTrue(any("validate_h2_final" in e and "control bytes" in e for e in errs), errs)

    def test_rot_rejects_weak_cookie_octet_guard(self) -> None:
        bad = (
            "```rust\n"
            "fn rot(s: &str) -> bool { s.bytes().all(|b| matches!(b, 0x21..=0x7E) && b != b':') }\n"
            "```\n"
        )
        errs = _check_l06("01c-account-recovery-and-enterprise-identity.md", bad)
        self.assertTrue(any("rot" in e and "RFC 6265" in e for e in errs), errs)

    def test_validate_upload_rejects_discarded_sof_result(self) -> None:
        bad = (
            "```rust\n"
            "fn validate_upload(_n: &str, b: &[u8]) -> Result<(), &'static str> {\n"
            "    let _ = parse_jpeg_sof(b);\n"
            "    Ok(())\n"
            "}\n```\n"
        )
        errs = _check_l06("04-injection-xss-file-upload-and-parsing.md", bad)
        self.assertTrue(any("validate_upload" in e and "parse_jpeg_sof" in e for e in errs), errs)

        good = (
            "```rust\n"
            "fn validate_upload(_n: &str, b: &[u8]) -> Result<(u32, u32), &'static str> {\n"
            "    let (w, h) = parse_jpeg_sof(b)?;\n"
            "    Ok((w, h))\n"
            "}\n```\n"
        )
        self.assertEqual(_check_l06("04-injection-xss-file-upload-and-parsing.md", good), [])

    def test_l06_07_owasp_proof_struct_encapsulation_and_bool_gates(self) -> None:
        bad = (
            "```rust\n"
            "pub struct NonRootContainer { pub uid: u32 }\n"
            "pub struct TenantProof(pub u64);\n"
            "impl NonRootContainer {\n"
            "    pub fn verify(uid: u32, read_only: bool) -> Option<Self> { read_only.then_some(Self { uid }) }\n"
            "}\n```\n"
        )
        errs = _check_l06("07-owasp-2020-2026-matrix-and-rust-defenses.md", bad)
        self.assertTrue(any("NonRootContainer" in e and "private" in e for e in errs), errs)
        self.assertTrue(any("TenantProof" in e and "private" in e for e in errs), errs)
        self.assertTrue(any("NonRootContainer::verify" in e and "RootFsPolicy" in e for e in errs), errs)

        good = (
            "```rust\n"
            "pub enum RootFsPolicy { ReadOnly, ReadWrite }\n"
            "pub struct NonRootContainer { uid: u32 }\n"
            "pub struct TenantProof(u64);\n"
            "pub struct SupplyChainProof(u64);\n"
            "pub struct HardenedRelease { uid: u32 }\n"
            "impl NonRootContainer {\n"
            "    pub fn verify(uid: u32, p: RootFsPolicy) -> Option<Self> {\n"
            "        matches!(p, RootFsPolicy::ReadOnly).then_some(Self { uid })\n"
            "    }\n"
            "}\n```\n"
        )
        self.assertEqual(_check_l06("07-owasp-2020-2026-matrix-and-rust-defenses.md", good), [])


class TestPreauthAndPolicyEncapsulation(unittest.TestCase):
    def test_err_suffix_and_extra_heap_containers_rejected(self) -> None:
        rel_posix = "examples/level-06-web-security/src/lib.rs"
        for container in ("VecDeque<u8>", "HashSet<String>", "BTreeSet<u8>", "LinkedList<u8>"):
            errors: list[str] = []
            verify_preauth_error_zero_alloc_guardrails(
                f"pub enum AuthErr {{ Bad({container}) }}\n",
                rel_posix,
                errors,
            )
            self.assertTrue(any("AuthErr" in e for e in errors), (container, errors))

    def test_config_suffix_and_raw_ident_pub_field_rejected(self) -> None:
        rel_posix = "examples/level-06-web-security/src/lib.rs"
        errors: list[str] = []
        verify_policy_struct_encapsulation_guardrails(
            "pub struct CsrfConfig { pub r#type: u32 }\n"
            "pub struct SafeConfig { secret: u64 }\n",
            rel_posix,
            errors,
        )
        self.assertTrue(any("CsrfConfig" in e for e in errors), errors)
        self.assertFalse(any("SafeConfig" in e for e in errors), errors)


class TestExerciseParityAndChallengeSignatures(unittest.TestCase):
    def test_comment_masked_port_vectors_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-06-web-security" / "src" / "lib.rs"
            src.parent.mkdir(parents=True)
            src.write_text("// :0443 :00080 :+443\npub fn check() {}\n", encoding="utf-8")
            errors: list[str] = []
            verify_exercise_security_parity(root, errors)
            port_errs = [e for e in errors if "ex-06-web-security" in e]
            self.assertEqual(len(port_errs), 1, errors)
            for vec in (":0443", ":00080", ":+443"):
                self.assertIn(vec, port_errs[0])

            src.write_text(
                'pub const V: [&str; 3] = [":0443", ":00080", ":+443"];\n',
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_exercise_security_parity(root, ok_errors)
            ok_port_errs = [e for e in ok_errors if "ex-06-web-security" in e]
            self.assertEqual(ok_port_errs, [])

    def test_return_type_generic_wildcard_and_param_parity(self) -> None:
        self.assertFalse(_return_types_compatible("Result<String, _>", "Result<u64, Err>"))
        self.assertTrue(_return_types_compatible("Result<String, _>", "Result<String, Err>"))
        self.assertFalse(_params_compatible(("&str", "usize"), ("&str",)))
        self.assertFalse(_params_compatible(("&str", "usize"), ("&str", "u64")))
        self.assertTrue(_params_compatible(("&str",), ("&self", "&str")))


class TestArabicGlossaryCalquesDiscoveryAndCI(unittest.TestCase):
    def test_level06_glossary_acronyms_registered_and_enforced(self) -> None:
        expected = {
            "CSRF", "XSS", "CORS", "CSP", "IDOR", "BOLA", "SQLi",
            "OIDC", "PKCE", "SAML", "TOTP", "MFA", "ATO", "OWASP",
        }
        registered = {spec.term for spec in TRACKED_GLOSSARY_TERMS}
        self.assertTrue(expected.issubset(registered), expected - registered)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-06-web-and-application-security" / "01-test.md"
            md.parent.mkdir(parents=True)
            errors: list[str] = []
            verify_first_use_term_glossing(md, "هجوم CSRF و BOLA بدون شرح.\n", root, errors)
            self.assertTrue(any("CSRF" in e for e in errors), errors)
            self.assertTrue(any("BOLA" in e for e in errors), errors)

    def test_cookie_loanword_in_fenced_comments_and_arabic_backtick_calque(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-06-web-and-application-security" / "01-test.md"
            md.parent.mkdir(parents=True)
            content = (
                "نشرح `الكوكيز` هنا.\n\n"
                "```rust\n// تحقق من الكوكيز\nlet x = 1;\n```\n\n"
                "```bash\n# فحص الكوكيز\necho ok\n```\n"
            )
            errors: list[str] = []
            verify_arabic_terminology_hygiene(md, content, root, errors)
            cookie_errs = [e for e in errors if "cookie-loanword" in e]
            self.assertEqual(len(cookie_errs), 3, errors)

    def test_verify_course_test_runner_discovers_verifier_tests_and_ci_flag(self) -> None:
        runner_text = (_SCRIPTS_DIR / "test_verify_course.py").read_text(encoding="utf-8")
        self.assertIn("verifier", runner_text)
        self.assertIn("tests", runner_text)

        wf_text = (_REPO_ROOT / ".github" / "workflows" / "verify-lessons.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("--check-starter-fail", wf_text)


if __name__ == "__main__":
    unittest.main()
