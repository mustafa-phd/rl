"""Unit tests for the declarative Lesson-Code Invariant Manifest and drift verifier."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SCRIPTS_DIR = _REPO_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.lesson_code_invariants import (  # noqa: E402
    LESSON_CODE_INVARIANTS,
    LessonCodeInvariant,
    verify_lesson_code_invariants,
)
from verifier.markdown_checks.rule_registry import MARKDOWN_RULE_REGISTRY  # noqa: E402
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


class LessonCodeInvariantsTests(unittest.TestCase):
    def test_rule_is_registered_in_markdown_rule_registry(self) -> None:
        rule_ids = {rule.rule_id for rule in MARKDOWN_RULE_REGISTRY}
        self.assertIn("lesson_code_invariants", rule_ids)

    def test_manifest_covers_all_five_refactored_lessons_and_passes_on_matching_fixture(
        self,
    ) -> None:
        lesson_rels = {entry.lesson_rel for entry in LESSON_CODE_INVARIANTS}
        self.assertGreaterEqual(len(lesson_rels), 5)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ref = root / "examples" / "demo" / "src" / "policy.rs"
            ref.parent.mkdir(parents=True)
            ref.write_text(
                "pub(crate) const MAX_VALIDATED_TYP_LEN: usize = 64;\n"
                "pub(crate) fn validate_pinned_kid() {}\n"
                "pub(crate) fn validate_jwt_header_for_policy() {}\n",
                encoding="utf-8",
            )
            lesson = root / "level-05-demo" / "03-auth.md"
            lesson.parent.mkdir(parents=True)
            lesson_text = (
                "توحّد `jwt/policy.rs` فحص الترويسة عبر `MAX_VALIDATED_TYP_LEN` "
                "و`validate_pinned_kid` و`validate_jwt_header_for_policy`.\n"
            )
            lesson.write_text(lesson_text, encoding="utf-8")

            manifest = (
                LessonCodeInvariant(
                    invariant_id="demo-jwt",
                    lesson_rel="level-05-demo/03-auth.md",
                    reference_rel="examples/demo/src/policy.rs",
                    required_code_symbols=(
                        "MAX_VALIDATED_TYP_LEN",
                        "validate_pinned_kid",
                        "validate_jwt_header_for_policy",
                    ),
                    required_lesson_terms=(
                        "jwt/policy.rs",
                        "MAX_VALIDATED_TYP_LEN",
                        "validate_pinned_kid",
                        "validate_jwt_header_for_policy",
                    ),
                ),
            )
            errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                verify_lesson_code_invariants(
                    lesson,
                    lesson_text,
                    root,
                    errors,
                    rel_posix="level-05-demo/03-auth.md",
                    manifest=manifest,
                )
            self.assertEqual(errors, [], errors)

    def test_flags_missing_tracked_rust_symbol(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ref = root / "examples" / "demo" / "src" / "nat.rs"
            ref.parent.mkdir(parents=True)
            ref.write_text("pub struct NatTable { by_internal_tcp: usize }\n", encoding="utf-8")
            lesson = root / "level-20-demo" / "01-nat.md"
            lesson.parent.mkdir(parents=True)
            lesson_text = "يشرح الدرس `by_internal_tcp` و`by_internal_udp`.\n"
            lesson.write_text(lesson_text, encoding="utf-8")

            manifest = (
                LessonCodeInvariant(
                    invariant_id="demo-nat",
                    lesson_rel="level-20-demo/01-nat.md",
                    reference_rel="examples/demo/src/nat.rs",
                    required_code_symbols=("by_internal_tcp", "by_internal_udp"),
                    required_lesson_terms=("by_internal_tcp", "by_internal_udp"),
                ),
            )
            errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                verify_lesson_code_invariants(
                    lesson,
                    lesson_text,
                    root,
                    errors,
                    rel_posix="level-20-demo/01-nat.md",
                    manifest=manifest,
                )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("by_internal_udp", errors[0])
            self.assertIn("examples/demo/src/nat.rs", errors[0])

    def test_flags_omitted_lesson_term_and_forbidden_stale_claim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ref = root / "examples" / "demo" / "src" / "nat.rs"
            ref.parent.mkdir(parents=True)
            ref.write_text(
                "pub struct NatTable { by_internal_tcp: usize, by_internal_udp: usize }\n",
                encoding="utf-8",
            )
            lesson = root / "level-20-demo" / "01-nat.md"
            lesson.parent.mkdir(parents=True)
            lesson_text = "يعمل الجدول بزمن خطي محصور عبر `by_internal_tcp`.\n"
            lesson.write_text(lesson_text, encoding="utf-8")

            manifest = (
                LessonCodeInvariant(
                    invariant_id="demo-nat",
                    lesson_rel="level-20-demo/01-nat.md",
                    reference_rel="examples/demo/src/nat.rs",
                    required_code_symbols=("by_internal_tcp", "by_internal_udp"),
                    required_lesson_terms=("by_internal_tcp", "by_internal_udp"),
                    forbidden_lesson_phrases=(("بزمن خطي محصور", "no linear scan"),),
                ),
            )
            errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                verify_lesson_code_invariants(
                    lesson,
                    lesson_text,
                    root,
                    errors,
                    rel_posix="level-20-demo/01-nat.md",
                    manifest=manifest,
                )
            joined = "\n".join(errors)
            self.assertIn("by_internal_udp", joined)
            self.assertIn("بزمن خطي محصور", joined)
            self.assertEqual(len(errors), 2, errors)

    def test_flags_missing_reference_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-04-demo" / "06-bft.md"
            lesson.parent.mkdir(parents=True)
            lesson_text = "يشرح `split_off`.\n"
            lesson.write_text(lesson_text, encoding="utf-8")

            manifest = (
                LessonCodeInvariant(
                    invariant_id="demo-bft",
                    lesson_rel="level-04-demo/06-bft.md",
                    reference_rel="examples/demo/src/missing.rs",
                    required_code_symbols=("split_off",),
                    required_lesson_terms=("split_off",),
                ),
            )
            errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                verify_lesson_code_invariants(
                    lesson,
                    lesson_text,
                    root,
                    errors,
                    rel_posix="level-04-demo/06-bft.md",
                    manifest=manifest,
                )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("examples/demo/src/missing.rs", errors[0])
            self.assertIn("missing", errors[0])


if __name__ == "__main__":
    unittest.main()
