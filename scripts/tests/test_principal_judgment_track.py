"""Anti-regression meta-tests and pedagogy/glossing/anti-leak unit tests for `principal-judgment/`."""

from __future__ import annotations

import ast
import pathlib
import sys
import tempfile
import unittest
from typing import List, Set

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks.starter_lab_symbol import (
    verify_challenge_details_starter_fn_leaks,
    verify_starter_lab_symbol_parity,
)
from verifier.core import extract_fenced_blocks
from verifier.markdown_checks import (
    verify_bibliography_parity,
    verify_companion_crate_links,
    verify_concept_first_opening,
    verify_core_snippet_line_cap,
    verify_curriculum_pedagogy,
    verify_first_use_term_glossing,
    verify_index_and_manifest_parity,
    verify_l5_l6_l11_analogy_and_walkthrough_guards,
    verify_main_body_table_lead_ins,
    verify_per_section_four_step_flow,
    verify_post_code_walkthroughs,
    verify_source_urls,
    verify_walkthrough_identifier_parity,
)
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit.crate_id_for import (
    _SNAPSHOT_RS_BATCH_DONE,
    prewarm_snapshot_snippets,
)
from verifier.snapshot import (
    RepoSnapshot,
    is_course_lesson_path,
    is_course_track_dir,
    is_course_track_readme,
    use_snapshot,
)

REPO_ROOT = _SCRIPTS_DIR.parent
VERIFIER_ROOT = _SCRIPTS_DIR / "verifier"

# Canonical track helper and explicitly scoped level-specific / parser modules.
_RAW_LEVEL_PREFIX_ALLOWLIST: Set[str] = {
    "snapshot.py",
    "markdown_checks/cross_level_topic.py",
    "markdown_checks/web_and_level09_guards.py",
    "cargo_checks/toml_block_split.py",
}


def find_raw_level_prefix_filters(verifier_root: pathlib.Path) -> List[str]:
    """Scan `verifier_root` via Python AST for raw `.startswith("level-")` track filters."""
    violations: List[str] = []
    for py_file in sorted(verifier_root.rglob("*.py")):
        rel_posix = py_file.relative_to(verifier_root).as_posix()
        if rel_posix in _RAW_LEVEL_PREFIX_ALLOWLIST or rel_posix.startswith("tests/"):
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "startswith"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and node.args[0].value == "level-"
            ):
                violations.append(f"{rel_posix}:{node.lineno}")
    return violations


class PrincipalJudgmentTrackTests(unittest.TestCase):
    def test_canonical_track_helpers_classify_levels_and_principal_judgment(self) -> None:
        self.assertTrue(is_course_track_dir("level-01-foundations"))
        self.assertTrue(is_course_track_dir("level-12-formal-verification-and-capstone"))
        self.assertTrue(is_course_track_dir("principal-judgment"))
        self.assertFalse(is_course_track_dir("exercises"))
        self.assertFalse(is_course_track_dir("examples"))

        self.assertTrue(is_course_lesson_path(pathlib.PurePath("level-01-foundations/01-intro.md")))
        self.assertTrue(is_course_lesson_path(pathlib.PurePath("principal-judgment/01-adr-writing.md")))
        self.assertFalse(is_course_lesson_path(pathlib.PurePath("principal-judgment/README.md")))
        self.assertFalse(
            is_course_lesson_path(
                pathlib.PurePath("principal-judgment/exercises/01-high-scale-cms-spike.md")
            )
        )

        self.assertTrue(is_course_track_readme(pathlib.PurePath("level-05-web-and-databases/README.md")))
        self.assertTrue(is_course_track_readme(pathlib.PurePath("principal-judgment/README.md")))
        self.assertFalse(
            is_course_track_readme(pathlib.PurePath("principal-judgment/exercises/README.md"))
        )

    def test_no_raw_level_prefix_filters_in_general_verifier_modules(self) -> None:
        violations = find_raw_level_prefix_filters(VERIFIER_ROOT)
        self.assertEqual(
            violations,
            [],
            f"Found raw startswith('level-') filters outside canonical helper: {violations}",
        )

    def test_meta_lint_rejects_new_raw_level_prefix_filter_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_mod = root / "markdown_checks" / "new_general_check.py"
            bad_mod.parent.mkdir(parents=True)
            bad_mod.write_text(
                'def check(rel):\n    if not rel.parts[0].startswith("level-"):\n        return\n',
                encoding="utf-8",
            )
            violations = find_raw_level_prefix_filters(root)
            self.assertEqual(violations, ["markdown_checks/new_general_check.py:2"])

    def test_natural_prose_without_rigid_analogy_or_walkthrough_headers_passes_in_principal_judgment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "principal-judgment" / "01-test.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# درس تجريبي\n\n"
                "## مثال عملي\n\n"
                "شرح مختصر قبل الكود يوضّح الثابت الهندسي دون قالب تشبيه جامد.\n\n"
                "```rust\n"
                "let x = 1 + 1;\n"
                "println!(\"{x}\");\n"
                "// 2\n"
                "```\n\n"
                "نستخدم هذا المثال للتحقق من الثابت قبل الانتقال إلى القسم التالي.\n\n"
                "## قسم تالٍ\n\n"
                "نهاية.\n"
            )
            lesson.write_text(text, encoding="utf-8")
            errors: List[str] = []
            verify_l5_l6_l11_analogy_and_walkthrough_guards(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_concept_first_violations_still_fail_in_principal_judgment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "principal-judgment" / "04-test.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# درس تجريبي\n\n"
                "## قالب\n\n"
                "```markdown\n"
                "# Template\n"
                "```\n\n"
                "## مثال عملي\n\n"
                "مقدمة قصيرة توضّح الهدف قبل الكود بلا سطر مشكلة جامد.\n\n"
                "```rust\n"
                "let ok = true;\n"
                "assert!(ok);\n"
                "```\n"
            )
            lesson.write_text(text, encoding="utf-8")
            errors: List[str] = []
            verify_concept_first_opening(lesson, text, root, errors)
            self.assertTrue(any("zero preceding Arabic prose" in e for e in errors), errors)
            self.assertFalse(any("missing Step 1 problem line" in e for e in errors), errors)

    def test_unglossed_acronyms_fail_in_principal_judgment_lessons_and_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            pj_dir = root / "principal-judgment"
            pj_dir.mkdir(parents=True)

            readme = pj_dir / "README.md"
            readme_text = "# الدليل\n\nكشف ثغرات `UB` في الشيفرة.\n"
            readme.write_text(readme_text, encoding="utf-8")
            readme_errors: List[str] = []
            verify_first_use_term_glossing(readme, readme_text, root, readme_errors)
            self.assertTrue(any("`UB`" in e for e in readme_errors), readme_errors)

            lesson = pj_dir / "02-test.md"
            lesson_text = "# درس\n\nيتطلب النظام معاملات `ACID` واتصال `gRPC` ورمز `JWT`.\n"
            lesson.write_text(lesson_text, encoding="utf-8")
            lesson_errors: List[str] = []
            verify_first_use_term_glossing(lesson, lesson_text, root, lesson_errors)
            for term in ("`ACID`", "`gRPC`", "`JWT`"):
                self.assertTrue(any(term in e for e in lesson_errors), lesson_errors)

    def test_details_starter_function_leak_fails_in_principal_judgment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            starter = root / "exercises" / "ex-05-web-db" / "src" / "retry.rs"
            starter.parent.mkdir(parents=True)
            starter.write_text(
                "pub fn backoff_ms(_attempt: u32, _base_ms: u64, _cap_ms: u64) -> u64 {\n"
                '    todo!("implement backoff_ms")\n'
                "}\n",
                encoding="utf-8",
            )
            lesson = root / "principal-judgment" / "04-incident-postmortem.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# التمرين 4\n\n"
                "## تحدي\n\n"
                "<details><summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "fn backoff_ms(attempt: u32, base_ms: u64, cap_ms: u64) -> u64 {\n"
                "    base_ms.saturating_mul(1u64 << attempt.min(30)).min(cap_ms)\n"
                "}\n"
                "assert_eq!(backoff_ms(0, 50, 2_000), 50);\n"
                "```\n"
                "</details>\n"
            )
            lesson.write_text(text, encoding="utf-8")
            errors: List[str] = []
            verify_challenge_details_starter_fn_leaks(lesson, text, root, errors)
            self.assertTrue(any("backoff_ms" in e and "anti-spoiler lint" in e for e in errors), errors)

            parity_errors: List[str] = []
            verify_starter_lab_symbol_parity(lesson, text, root, parity_errors)
            self.assertTrue(any("backoff_ms" in e for e in parity_errors), parity_errors)

    def test_real_principal_judgment_track_passes_all_checks(self) -> None:
        snap = RepoSnapshot.build(REPO_ROOT)
        errors: List[str] = []
        with use_snapshot(snap):
            readme = REPO_ROOT / "principal-judgment" / "README.md"
            verify_first_use_term_glossing(readme, snap.read_text(readme), REPO_ROOT, errors)
            pj_lessons = [
                md for md in snap.lesson_files if md.relative_to(REPO_ROOT).parts[0] == "principal-judgment"
            ]
            self.assertEqual(len(pj_lessons), 8)
            pj_snippets = [
                b.body
                for md in pj_lessons
                for b in extract_fenced_blocks(md, snap.read_text(md), repo_root=REPO_ROOT)
                if is_rust_fence_info(b.info)
            ]
            prewarm_snapshot_snippets(
                snap,
                pj_snippets,
                include_security_checks=True,
                include_rs_files=False,
            )
            _SNAPSHOT_RS_BATCH_DONE.add(snap)
            for md in pj_lessons:
                text = snap.read_text(md)
                verify_curriculum_pedagogy(md, text, REPO_ROOT, errors)
                verify_first_use_term_glossing(md, text, REPO_ROOT, errors)
                verify_l5_l6_l11_analogy_and_walkthrough_guards(md, text, REPO_ROOT, errors)
                verify_core_snippet_line_cap(md, text, REPO_ROOT, errors)
                verify_per_section_four_step_flow(md, text, REPO_ROOT, errors)
                verify_post_code_walkthroughs(md, text, REPO_ROOT, errors)
                verify_main_body_table_lead_ins(md, text, REPO_ROOT, errors)
                verify_companion_crate_links(md, text, REPO_ROOT, errors)
                verify_walkthrough_identifier_parity(md, text, REPO_ROOT, errors)
                verify_source_urls(md, text, REPO_ROOT, errors)
                verify_starter_lab_symbol_parity(md, text, REPO_ROOT, errors)

            verify_index_and_manifest_parity(REPO_ROOT, errors)
            verify_bibliography_parity(REPO_ROOT, errors)
            postmortem_text = snap.read_text(REPO_ROOT / "principal-judgment" / "04-incident-postmortem.md")
            self.assertNotIn("fn backoff_ms", postmortem_text)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_bibliography_parity_rejects_missing_url_and_untrusted_mirror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "مصادر.txt").write_text("https://doc.rust-lang.org/book/\n", encoding="utf-8")
            lvl_lesson = root / "level-01-foundations" / "01-intro.md"
            lvl_lesson.parent.mkdir(parents=True)
            lvl_lesson.write_text(
                "# مقدمة\n\n**المصادر:** [Missing Spec](https://example.org/missing-spec)\n",
                encoding="utf-8",
            )
            pj_lesson = root / "principal-judgment" / "01-adr.md"
            pj_lesson.parent.mkdir(parents=True)
            pj_lesson.write_text(
                "# كتابة ADR\n\n**المصادر:** [Bad Mirror](https://practice-rust.beatai.org/ch01)\n",
                encoding="utf-8",
            )
            errors: List[str] = []
            verify_bibliography_parity(root, errors)
            self.assertTrue(
                any("https://example.org/missing-spec" in e and "missing from مصادر.txt" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("practice-rust.beatai.org" in e and "untrusted mirror domain" in e for e in errors),
                errors,
            )

    def test_index_and_manifest_parity_rejects_mismatched_principal_judgment_link_title(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            pj_dir = root / "principal-judgment"
            pj_dir.mkdir(parents=True)
            (pj_dir / "01-adr-writing.md").write_text(
                "# كتابة سجلات القرارات المعمارية ADR\n",
                encoding="utf-8",
            )
            (pj_dir / "README.md").write_text(
                "# المسار\n\n- [عنوان مختلف تمامًا عن الدرس](01-adr-writing.md)\n",
                encoding="utf-8",
            )
            errors: List[str] = []
            verify_index_and_manifest_parity(root, errors)
            self.assertTrue(
                any("principal-judgment/README.md" in e and "01-adr-writing.md" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
