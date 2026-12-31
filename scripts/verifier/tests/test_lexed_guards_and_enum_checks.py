"""Isolated temp-dir tests for lexed verifier guards, #[non_exhaustive] enum checks, and CLI help."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks import (
    verify_authority_primitives_boundaries,
    verify_example_error_enums_non_exhaustive,
)
from verifier.cli.args import build_arg_parser
from verifier.core import DEFAULT_SOURCE_URL_LEVELS_STR
from verifier.markdown_checks import (
    verify_curriculum_snippet_harness_coverage,
    verify_level09_quic_varint_and_vm_guards,
)
from verifier.markdown_checks.protocol_math_guards import verify_protocol_math_guards


def _write(root: pathlib.Path, rel: str, content: str) -> pathlib.Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class TestLexedAuthorityPrimitivesGuard(unittest.TestCase):
    def _seed_valid(self, root: pathlib.Path) -> None:
        _write(
            root,
            "examples/authority-primitives/Cargo.toml",
            '[package]\nname = "authority-primitives"\nversion = "0.1.0"\n',
        )
        for crate in ("level-05-web-db", "level-06-web-security"):
            _write(
                root,
                f"examples/{crate}/Cargo.toml",
                f'[package]\nname = "{crate}"\nversion = "0.1.0"\n'
                '[dependencies]\nauthority-primitives = { path = "../authority-primitives" }\n',
            )
        _write(
            root,
            "examples/level-05-web-db/src/grpc_web.rs",
            "use authority_primitives::CorsAllowOrigin;\n"
            "pub fn check() { let _ = CorsAllowOrigin::Wildcard; }\n",
        )
        _write(
            root,
            "examples/level-06-web-security/src/modern_auth/webauthn.rs",
            "use authority_primitives::{HttpOrigin, OwnedAuthority};\n"
            "// Avoid raw expected_origin: String fields.\n"
            "pub struct WebAuthnVerifier { expected_origin: OwnedAuthority<HttpOrigin> }\n",
        )
        _write(
            root,
            "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs",
            "use authority_primitives::HttpsIssuer;\n"
            "/* Never regress to expected_issuer: String */\n"
            "pub struct Guard { expected_issuer: HttpsIssuer }\n",
        )
        _write(
            root,
            "examples/level-06-web-security/src/auth/email.rs",
            "// Replaced old domain.split('.').all(|l| !l.is_empty()) check.\n"
            "pub fn parse(domain: &str) -> bool { authority_primitives::is_valid_dns_name(domain) }\n",
        )
        _write(
            root,
            "exercises/ex-05-web-db/src/grpc_web.rs",
            "pub enum GrpcWebError { InvalidAllowOrigin(String) }\n"
            'pub const BAD: &[&str] = &["", "null", "javascript:alert(1)"];\n',
        )

    def test_benign_comments_do_not_trigger_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_valid(root)
            errors: list[str] = []
            verify_authority_primitives_boundaries(root, errors)
            self.assertEqual(errors, [])

    def test_comment_only_tokens_and_literals_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_valid(root)
            _write(
                root,
                "examples/level-05-web-db/src/grpc_web.rs",
                "/* authority_primitives::CorsAllowOrigin */\npub fn check() {}\n",
            )
            _write(
                root,
                "exercises/ex-05-web-db/src/grpc_web.rs",
                "pub enum GrpcWebError { InvalidAllowOrigin(String) }\n"
                '// "null" "javascript:alert(1)"\n',
            )
            errors: list[str] = []
            verify_authority_primitives_boundaries(root, errors)
            joined = "\n".join(errors)
            self.assertIn("examples/level-05-web-db/src/grpc_web.rs", joined)
            self.assertIn("exercises/ex-05-web-db/src/grpc_web.rs", joined)


class TestLexedSnippetHarnessCoverageGuard(unittest.TestCase):
    def _seed_harness(self, root: pathlib.Path, test_rs: str) -> None:
        _write(root, "examples/Cargo.toml", "[workspace]\n")
        _write(
            root,
            "level-01-foundations/01-intro.md",
            "# Intro\n```rust\nfn demo() -> u32 { 42 }\n```\n",
        )
        _write(
            root,
            "examples/level-01-basics/build.rs",
            'fn main() {\n    let _ = [SnippetSpec::new("l01_demo", "01-intro.md", &["fn demo("])];\n}\n',
        )
        _write(root, "examples/level-01-basics/tests/lesson_snippets.rs", test_rs)

    def test_block_comment_bypasses_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_harness(
                root,
                "/* include!(concat!(env!(\"OUT_DIR\"), \"/lesson_snippets_gen.rs\")); */\n"
                "/* #[test] */\n"
                "/* use level_01_basics::demo; */\n"
                "fn not_a_test() {}\n",
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            joined = "\n".join(errors)
            self.assertIn("lesson_snippets_gen.rs", joined)
            self.assertIn("#[test]", joined)
            self.assertIn("decoupled from its companion crate", joined)

    def test_commented_forbidden_calls_and_stubs_cause_no_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_harness(
                root,
                "use level_01_basics::helper;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "/* Replaced compile_and_run_std_snippet and mod fake_stub; */\n"
                'const NOTE: &str = "compile_and_run_std_snippet mod fake_stub";\n'
                "#[test]\n"
                "fn l01_demo_ok() {\n"
                "    let _ = (helper, NOTE);\n"
                "    assert_eq!(l01_demo::demo(), 42);\n"
                "}\n",
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertEqual(errors, [])


class TestLexedProtocolMathAndLevel09Guards(unittest.TestCase):
    def test_fletcher16_and_mm1_ignore_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "examples/level-12-verification/src/protocol.rs",
                "/* pub fn fletcher16(data: &[u8]) -> u32 { 0 } */\n"
                "pub fn fletcher16(data: &[u8]) -> u16 { data.len() as u16 }\n",
            )
            l12_rel = "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md"
            l12_md = _write(root, l12_rel, "Wire: Fletcher-16 u16\n")
            errors: list[str] = []
            verify_protocol_math_guards(l12_md, "Wire: Fletcher-16 u16\n", root, errors, rel_posix=l12_rel)
            self.assertEqual(errors, [])

            pj_rel = "principal-judgment/07-capacity-planning-and-cms-scale-architecture.md"
            pj_ok = (
                "```rust\n"
                "/* fn little_mm1(lambda_rps: f64, service_s: f64, rho: f64) {} */\n"
                "fn little_mm1(lambda_rps: f64, service_s: f64) -> Option<f64> {\n"
                "    let rho = lambda_rps * service_s;\n"
                "    if !(0.0..1.0).contains(&rho) { return None; }\n"
                "    Some(rho)\n"
                "}\n"
                "/* let _ = little_mm1(2_000.0, 0.04); */\n"
                "let _ = little_mm1(10.0, 0.05);\n"
                "```\n"
            )
            pj_md = _write(root, pj_rel, pj_ok)
            errors_ok: list[str] = []
            verify_protocol_math_guards(pj_md, pj_ok, root, errors_ok, rel_posix=pj_rel)
            self.assertEqual(errors_ok, [])

            pj_bypass = (
                "```rust\n"
                "fn little_mm1(lambda_rps: f64, service_s: f64) -> Option<f64> {\n"
                "    // lambda_rps * service_s < 1.0\n"
                "    Some(0.5)\n"
                "}\n"
                "```\n"
            )
            errors_bad: list[str] = []
            verify_protocol_math_guards(pj_md, pj_bypass, root, errors_bad, rel_posix=pj_rel)
            self.assertEqual(len(errors_bad), 2, errors_bad)

    def test_level09_quic_varint_and_run_sandbox_ignore_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l09_01 = "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md"
            md01_text = (
                "Example `0x4025`.\n"
                "```rust\n"
                "/* fn decode_quic_varint(b: &[u8]) { if val < min { return; } } */\n"
                "fn decode_quic_varint(b: &[u8]) -> Option<u64> {\n"
                "    // Unlike frame types, we do NOT check val < min here.\n"
                "    Some(b.len() as u64)\n"
                "}\n"
                "```\n"
            )
            md01 = _write(root, l09_01, md01_text)
            errors01: list[str] = []
            verify_level09_quic_varint_and_vm_guards(md01, md01_text, root, errors01, rel_posix=l09_01)
            self.assertEqual(errors01, [])

            l09_05 = "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md"
            md05_text = (
                "```rust\n"
                "/* fn run_sandbox(code: &[u8]) -> Result<i64, ()> { Ok(0) } */\n"
                "fn run_sandbox(prog: &VerifiedProgram) -> Result<i64, ()> { Ok(0) }\n"
                "```\n"
            )
            md05 = _write(root, l09_05, md05_text)
            errors05: list[str] = []
            verify_level09_quic_varint_and_vm_guards(md05, md05_text, root, errors05, rel_posix=l09_05)
            self.assertEqual(errors05, [])


class TestExampleErrorEnumsAndCliHelp(unittest.TestCase):
    def test_example_error_enums_non_exhaustive_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "examples/demo-crate/src/lib.rs",
                "#[non_exhaustive]\n"
                "pub enum GoodError { A }\n"
                "#[non_exhaustive]\n"
                "pub enum GoodViolation { B }\n"
                "pub enum BadError { C }\n"
                "pub enum BadViolation { D }\n"
                "enum PrivateError { E }\n"
                "pub enum RegularStatus { Ok }\n"
                "fn helper() { pub enum LocalError { F } }\n"
                "#[cfg(test)]\n"
                "mod tests { pub enum TestOnlyError { G } }\n",
            )
            errors: list[str] = []
            verify_example_error_enums_non_exhaustive(root, errors)
            self.assertEqual(len(errors), 2, errors)
            joined = "\n".join(errors)
            self.assertIn("BadError", joined)
            self.assertIn("BadViolation", joined)
            self.assertNotIn("GoodError", joined)
            self.assertNotIn("PrivateError", joined)
            self.assertNotIn("TestOnlyError", joined)
            self.assertNotIn("LocalError", joined)

    def test_source_url_levels_help_includes_level20_and_principal_judgment(self) -> None:
        parser = build_arg_parser()
        action = next(a for a in parser._actions if "--source-url-levels" in a.option_strings)
        self.assertIsNotNone(action.help)
        assert action.help is not None
        self.assertIn("level-20", action.help)
        self.assertIn("principal-judgment", action.help)
        self.assertIn(DEFAULT_SOURCE_URL_LEVELS_STR, action.help)


if __name__ == "__main__":
    unittest.main()
