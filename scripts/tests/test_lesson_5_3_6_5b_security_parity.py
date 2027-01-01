"""Unit tests for Lesson 5.3 OIDC and Lesson 6.5b cache deception security parity checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import CodeBlock, extract_fenced_blocks  # noqa: E402
from verifier.security_checks.no_hardcoded_past import (  # noqa: E402
    verify_level05_pedagogical_security_parity,
    verify_no_hardcoded_past_clock_timestamps,
)

L53_REAL_PATH = REPO_ROOT / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
L65B_REAL_PATH = (
    REPO_ROOT
    / "level-06-web-and-application-security"
    / "05b-cache-poisoning-and-race-conditions.md"
)


def _write_l53_temp(root: pathlib.Path, text: str) -> pathlib.Path:
    lesson = root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
    lesson.parent.mkdir(parents=True, exist_ok=True)
    lesson.write_text(text, encoding="utf-8")
    return lesson


def _make_l65b_block(root: pathlib.Path, body: str) -> CodeBlock:
    lesson = (
        root
        / "level-06-web-and-application-security"
        / "05b-cache-poisoning-and-race-conditions.md"
    )
    lesson.parent.mkdir(parents=True, exist_ok=True)
    return CodeBlock(
        file_path=lesson,
        line_no=135,
        fence_len=3,
        info="rust",
        body=body,
        rel_posix="level-06-web-and-application-security/05b-cache-poisoning-and-race-conditions.md",
    )


class TestLesson53And65bSecurityParity(unittest.TestCase):
    """Positive and negative mutation tests for Lesson 5.3 and Lesson 6.5b parity guards."""

    def test_real_lesson_5_3_passes_oidc_parity_guard(self) -> None:
        real_text = L53_REAL_PATH.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_l53_temp(root, real_text)
            errors: list[str] = []
            verify_level05_pedagogical_security_parity(root, errors)
            self.assertEqual(errors, [], f"Real Lesson 5.3 failed parity check: {errors}")

    def test_lesson_5_3_rejects_missing_excessive_max_ttl_cap(self) -> None:
        real_text = L53_REAL_PATH.read_text(encoding="utf-8")
        mutated = real_text.replace(
            "(ttl, _) if ttl > MAX_ALLOWED_JWT_TOKEN_AGE_SECS => {\n"
            "                    return Err(OidcError::ExcessiveMaxTtl);\n"
            "                }",
            "",
        )
        self.assertNotEqual(mutated, real_text, "Mutation must alter Lesson 5.3 snippet")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_l53_temp(root, mutated)
            errors: list[str] = []
            verify_level05_pedagogical_security_parity(root, errors)
            self.assertTrue(
                any("ExcessiveMaxTtl" in err for err in errors),
                f"Expected ExcessiveMaxTtl parity error, got: {errors}",
            )

    def test_lesson_5_3_rejects_plain_eq_for_state_and_nonce(self) -> None:
        real_text = L53_REAL_PATH.read_text(encoding="utf-8")
        mutated_state = real_text.replace(
            "ct_eq_bytes(state.as_bytes(), self.expected_state.as_bytes())",
            "state == self.expected_state",
        )
        self.assertNotEqual(mutated_state, real_text)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_l53_temp(root, mutated_state)
            errors: list[str] = []
            verify_level05_pedagogical_security_parity(root, errors)
            self.assertTrue(
                any("`state`" in err and "plain `==`/`!=`" in err for err in errors),
                f"Expected plain == state error, got: {errors}",
            )

        mutated_nonce = real_text.replace(
            "ct_eq_bytes(nonce.as_bytes(), self.expected_nonce.as_bytes())",
            "nonce == self.expected_nonce",
        )
        self.assertNotEqual(mutated_nonce, real_text)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_l53_temp(root, mutated_nonce)
            errors = []
            verify_level05_pedagogical_security_parity(root, errors)
            self.assertTrue(
                any("`nonce`" in err and "plain `==`/`!=`" in err for err in errors),
                f"Expected plain == nonce error, got: {errors}",
            )

    def test_real_lesson_6_5b_passes_cache_deception_parity_guard(self) -> None:
        real_text = L65B_REAL_PATH.read_text(encoding="utf-8")
        blocks = [
            b
            for b in extract_fenced_blocks(L65B_REAL_PATH, real_text)
            if b.info_tokens and b.info_tokens[0] == "rust" and "fn check_cache_deception(" in b.body
        ]
        self.assertEqual(len(blocks), 1, "Expected exactly one check_cache_deception block")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = _make_l65b_block(root, blocks[0].body)
            errors: list[str] = []
            verify_no_hardcoded_past_clock_timestamps(block, root, errors)
            self.assertEqual(errors, [], f"Real Lesson 6.5b failed parity check: {errors}")

    def test_lesson_6_5b_rejects_missing_dot_delimiter_check(self) -> None:
        real_text = L65B_REAL_PATH.read_text(encoding="utf-8")
        target = next(
            b
            for b in extract_fenced_blocks(L65B_REAL_PATH, real_text)
            if b.info_tokens and b.info_tokens[0] == "rust" and "fn check_cache_deception(" in b.body
        )
        mutated = target.body.replace("b'/' | b'.' | b';'", "b'/'")
        self.assertNotEqual(mutated, target.body)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = _make_l65b_block(root, mutated)
            errors: list[str] = []
            verify_no_hardcoded_past_clock_timestamps(block, root, errors)
            self.assertTrue(
                any("b'.'" in err and "level06-parity lint" in err for err in errors),
                f"Expected missing b'.' delimiter error, got: {errors}",
            )

    def test_lesson_6_5b_rejects_silently_skipping_empty_and_dot_segments(self) -> None:
        real_text = L65B_REAL_PATH.read_text(encoding="utf-8")
        target = next(
            b
            for b in extract_fenced_blocks(L65B_REAL_PATH, real_text)
            if b.info_tokens and b.info_tokens[0] == "rust" and "fn check_cache_deception(" in b.body
        )
        mutated = target.body.replace(
            '"" => return Err(CachePathError::EmptySegment),\n'
            '                "." | ".." => return Err(CachePathError::DotSegment),',
            '"" | "." => continue,\n'
            '                ".." => return Err(CachePathError::DotSegment),',
        )
        self.assertNotEqual(mutated, target.body)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = _make_l65b_block(root, mutated)
            errors: list[str] = []
            verify_no_hardcoded_past_clock_timestamps(block, root, errors)
            self.assertTrue(
                any("empty" in err and "level06-parity lint" in err for err in errors),
                f"Expected silent empty/dot skip error, got: {errors}",
            )


if __name__ == "__main__":
    unittest.main()
