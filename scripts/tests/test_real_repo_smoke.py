"""Consolidated snapshot-backed real-repository smoke tests.

Builds `RepoSnapshot.build(REPO_ROOT)` once for the entire test class and keeps
each guardrail check isolated in its own test method so failures report the
exact guardrail name while avoiding redundant full-repo scans across modules.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier.cargo_checks import (  # noqa: E402
    verify_examples_readme_inventory,
    verify_workspace_manifest_hygiene,
)
from verifier.cargo_checks.catalog_parity import (  # noqa: E402
    verify_examples_lesson_range_parity,
    verify_examples_reverse_pub_mod_coverage,
    verify_exercises_catalog_subcrate_parity,
)
from verifier.exercise_checks.sloc_and_inline import (  # noqa: E402
    check_sloc_ceilings_zero_slack,
    verify_level04_readme_parity,
    verify_sloc_and_inline_test_guardrails,
)
from verifier.markdown_checks import (  # noqa: E402
    verify_shared_primitive_crates_parity,
)
from verifier.meta_lint import verify_verifier_meta_lint  # noqa: E402
from verifier.rust_audit import lex_rust2024_via_audit  # noqa: E402
from verifier.security_checks.preauth_error_zero import (  # noqa: E402
    verify_rust_file_security_drift_guardrails,
)
from verifier.security_checks.shared_primitive_deduplication import (  # noqa: E402
    verify_canonical_encoder_no_panics,
    verify_shared_primitive_deduplication,
)
from verifier.security_checks.ffi_and_ed25519_guards import (  # noqa: E402
    verify_canonical_ed25519_key_guardrails,
)
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


class TestRealRepoSmoke(unittest.TestCase):
    """Real-repository guardrail checks backed by a single shared `RepoSnapshot`."""

    _snapshot: RepoSnapshot
    _snapshot_ctx: object

    @classmethod
    def setUpClass(cls) -> None:
        cls._snapshot = RepoSnapshot.build(REPO_ROOT)
        cls._snapshot_ctx = use_snapshot(cls._snapshot)
        cls._snapshot_ctx.__enter__()  # type: ignore[attr-defined]

    @classmethod
    def tearDownClass(cls) -> None:
        cls._snapshot_ctx.__exit__(None, None, None)  # type: ignore[attr-defined]

    def test_real_repo_passes_wave2_anti_regression_guardrails(self) -> None:
        errors: list[str] = []
        verify_course.verify_exercise_typestate_compile_fail_coverage(REPO_ROOT, errors)
        verify_course.verify_no_option_unwrap_or_default_in_typestate_builders(REPO_ROOT, errors)
        verify_course.verify_drill_comment_spoilers(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_shared_primitive_crates_parity(self) -> None:
        errs: list[str] = []
        verify_shared_primitive_crates_parity(REPO_ROOT, errs)
        self.assertEqual(errs, [])

    def test_real_repo_passes_all_catalog_parity_checks(self) -> None:
        errs: list[str] = []
        verify_examples_reverse_pub_mod_coverage(REPO_ROOT, errs)
        verify_examples_lesson_range_parity(REPO_ROOT, errs)
        verify_exercises_catalog_subcrate_parity(REPO_ROOT, errs)
        self.assertEqual(errs, [])

    def test_real_repo_passes_unified_12_level_drill_anti_spoilers(self) -> None:
        errors: list[str] = []
        verify_course.verify_cross_level_drill_anti_spoilers(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_exercise_guard_anti_regression(self) -> None:
        errors: list[str] = []
        verify_course.verify_exercise_guard_anti_regression(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_structural_and_level3_parity(self) -> None:
        errors: list[str] = []
        verify_course.verify_exercise_structural_and_level3_parity(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_ex04_concurrency_completeness(self) -> None:
        errors: list[str] = []
        verify_course.verify_ex04_concurrency_completeness(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_cross_level_challenge_anti_spoilers(self) -> None:
        errors: list[str] = []
        verify_course.verify_cross_level_challenge_anti_spoilers(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_let_underscore_drop_myth(self) -> None:
        errors: list[str] = []
        for target in (
            REPO_ROOT / "level-04-concurrency-and-tokio" / "05-tokio-runtime-patterns-and-pitfalls.md",
            REPO_ROOT / "level-04-concurrency-and-tokio" / "05b-durable-queues-and-graceful-workers.md",
            REPO_ROOT / "examples" / "level-04-tokio" / "src" / "blocking_isolation.rs",
            REPO_ROOT / "exercises" / "ex-04-atomics" / "src" / "tokio_patterns.rs",
        ):
            verify_course.verify_let_underscore_drop_myth(
                target, self._snapshot.read_text(target), REPO_ROOT, errors
            )
        self.assertEqual(errors, [])

    def test_real_repo_passes_cross_level_concept_manifest(self) -> None:
        errors: list[str] = []
        for md_file in sorted(REPO_ROOT.glob("level-*/*.md")):
            if md_file.name == "README.md":
                continue
            verify_course.verify_pedagogical_ordering(
                md_file, self._snapshot.read_text(md_file), REPO_ROOT, errors
            )
        self.assertEqual(errors, [])

    def test_real_repo_passes_starter_lab_no_facade_links(self) -> None:
        errors: list[str] = []
        for md_file in sorted(REPO_ROOT.glob("level-*/*.md")):
            if md_file.name == "README.md":
                continue
            verify_course.verify_starter_lab_no_facade_links(
                md_file, self._snapshot.read_text(md_file), REPO_ROOT, errors
            )
        self.assertEqual(errors, [])

    def test_real_repo_passes_single_global_alloc_harness(self) -> None:
        errors: list[str] = []
        verify_course.verify_single_global_alloc_harness(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_verifier_sealing_secret_derives_and_duplicate_nearmiss(
        self,
    ) -> None:
        errors: list[str] = []
        verify_course.verify_verifier_sealing_and_secret_derives(REPO_ROOT, errors)
        verify_course.verify_no_duplicate_compile_fail_blocks(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_durable_persistent_honesty(self) -> None:
        errors: list[str] = []
        verify_course.verify_durable_persistent_honesty(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_examples_readme_inventory(self) -> None:
        errors: list[str] = []
        verify_examples_readme_inventory(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_bft_no_hardcoded_safety_preserved(self) -> None:
        errors: list[str] = []
        verify_course.verify_bft_no_hardcoded_safety_preserved(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_level04_readme_parity_and_strict_sloc_guardrails(self) -> None:
        errors: list[str] = []
        verify_level04_readme_parity(REPO_ROOT, errors)
        verify_sloc_and_inline_test_guardrails(REPO_ROOT, errors)
        errors.extend(check_sloc_ceilings_zero_slack(REPO_ROOT))
        self.assertEqual(errors, [])

    def test_real_repo_passes_verifier_meta_lint(self) -> None:
        errors: list[str] = []
        verify_verifier_meta_lint(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_canonical_encoder_no_panics(self) -> None:
        errors: list[str] = []
        verify_canonical_encoder_no_panics(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_wave10d_primitives_and_guard_budgets(self) -> None:
        budget_errors: list[str] = []
        for rs_file in sorted((REPO_ROOT / "exercises").rglob("*.rs")):
            rel_posix = rs_file.relative_to(REPO_ROOT).as_posix()
            if "/target/" in f"/{rel_posix}/":
                continue
            raw = rs_file.read_text(encoding="utf-8")
            verify_shared_primitive_deduplication(
                raw, lex_rust2024_via_audit(raw).masked_code, rel_posix, budget_errors
            )
        self.assertEqual(budget_errors, [], f"Guard fn budget errors: {budget_errors}")

        for rel in (
            "examples/authority-primitives/src/ssrf.rs",
            "examples/rl-test-utils/src/lib.rs",
            "examples/level-01-basics/src/lib.rs",
            "examples/level-01-borrow-lab/src/lib_tests.rs",
            "examples/level-06-web-security/src/protocol/ssrf.rs",
            "examples/level-06-web-security/tests/lesson_snippets/auth_and_access.rs",
            "examples/level-06-web-security/tests/lesson_snippets/cache_and_races.rs",
            "examples/level-06-web-security/tests/lesson_snippets/csrf_xss_and_media.rs",
            "examples/level-06-web-security/tests/lesson_snippets/protocol_ssrf_and_http.rs",
            "examples/level-06-web-security/tests/lesson_snippets/section0_axum_handlers.rs",
            "examples/level-06-web-security/tests/lesson_snippets/webhooks_graphql_and_infra.rs",
            "examples/level-07-unsafe-miri/src/raw_box_tests.rs",
            "examples/level-08-performance/tests/arena_tests.rs",
        ):
            path = REPO_ROOT / rel
            text = self._snapshot.read_text(path)
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(path, text, REPO_ROOT, errors)
            dedup_errors = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(dedup_errors, [], f"Unexpected dedup errors in {rel}: {dedup_errors}")

    def test_real_repo_passes_manifest_hygiene(self) -> None:
        errors: list[str] = []
        verify_workspace_manifest_hygiene(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_workspace_wide_prod_panics_and_ed25519(self) -> None:
        ed_errors: list[str] = []
        verify_canonical_ed25519_key_guardrails(REPO_ROOT, ed_errors)
        self.assertEqual(ed_errors, [])

        arena_path = REPO_ROOT / "examples" / "level-08-performance" / "src" / "arena.rs"
        arena_errors: list[str] = []
        verify_rust_file_security_drift_guardrails(
            arena_path, self._snapshot.read_text(arena_path), REPO_ROOT, arena_errors
        )
        self.assertEqual(arena_errors, [])

    def test_real_repo_passes_stack_buf_primitives_zeroization_guardrails(self) -> None:
        real_sb_errors: list[str] = []
        verify_course.verify_stack_buf_and_zeroization_guardrails(REPO_ROOT, real_sb_errors)
        self.assertEqual(
            [e for e in real_sb_errors if "stack-buf-primitives" in e], []
        )

    def test_real_repo_zero_ast_cache_misses_under_active_snapshot(self) -> None:
        from unittest import mock

        from verifier.rust_audit import crate_id_for, lex_rust2024_via
        from verifier.security_checks import verify_rust_file_typestate_compliance

        crate_id_for._ensure_snapshot_rs_batch(self._snapshot)
        misses: list[tuple[object, ...]] = []
        orig = lex_rust2024_via._audit_ast_checks_standalone

        def counting_standalone(*args: object, **kwargs: object):
            misses.append((args[1], args[2], args[3], args[4]))
            return orig(*args, **kwargs)

        with mock.patch.object(
            lex_rust2024_via, "_audit_ast_checks_standalone", side_effect=counting_standalone
        ):
            for rs_file in self._snapshot.rs_files:
                text = self._snapshot.read_text(rs_file)
                errs: list[str] = []
                verify_rust_file_security_drift_guardrails(rs_file, text, REPO_ROOT, errs)
                verify_rust_file_typestate_compliance(rs_file, text, REPO_ROOT, errs)
        self.assertEqual(misses, [], f"Expected 0 AST cache misses, got {len(misses)}: {misses[:5]}")

        # Non-vacuity check: deliberately mismatched skip_cfg_test=False on a cfg-sensitive check
        # must trigger a standalone fallback miss.
        sample_rs = REPO_ROOT / "examples" / "level-04-tokio" / "src" / "blocking_isolation.rs"
        sample_text = self._snapshot.read_text(sample_rs)
        mismatch_misses: list[tuple[object, ...]] = []
        with mock.patch.object(
            lex_rust2024_via,
            "_audit_ast_checks_standalone",
            side_effect=lambda *a, **kw: (mismatch_misses.append(a[1:5]), ())[1],
        ):
            lex_rust2024_via.audit_ast_checks_via_audit(
                sample_text, ["blocking_in_async"], skip_cfg_test=False
            )
        self.assertEqual(len(mismatch_misses), 1, mismatch_misses)

    def test_real_repo_zero_ast_misses_and_no_extra_batches_for_repo_wide_security_scanners(
        self,
    ) -> None:
        from unittest import mock

        from verifier.core import extract_fenced_blocks
        from verifier.parsers import is_rust_fence_info
        from verifier.rust_audit import close_snapshot_audit, crate_id_for
        from verifier.security_checks.exercise_security_parity import (
            verify_no_contains_key_before_insert,
        )
        from verifier.security_checks.safe_raw_ptr_write_guard import (
            verify_safe_raw_ptr_write_repo_guard,
        )

        prewarm_bodies = [
            blk.body
            for md_file in (*self._snapshot.doc_files, *self._snapshot.lesson_files)
            for blk in extract_fenced_blocks(md_file, self._snapshot.read_text(md_file))
            if is_rust_fence_info(blk.info) and blk.body
        ]
        crate_id_for.prewarm_snapshot_snippets(
            self._snapshot, prewarm_bodies, include_security_checks=True, include_rs_files=True
        )
        metrics = self._snapshot.get_cache("_audit_metrics")
        before_misses = int(metrics.get("standalone_ast_misses", 0))
        extra_batches: list[int] = []
        orig_batch = close_snapshot_audit.run_ex_guard_audit_batch

        def counting_batch(requests, *args, **kwargs):
            extra_batches.append(len(requests))
            return orig_batch(requests, *args, **kwargs)

        with mock.patch("verifier.rust_audit.run_ex_guard_audit_batch", side_effect=counting_batch):
            errs: list[str] = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(REPO_ROOT, errs)
            verify_safe_raw_ptr_write_repo_guard(REPO_ROOT, errs)
            verify_course.verify_invariant_secret_zeroize_guard(REPO_ROOT, errs)
            verify_no_contains_key_before_insert(REPO_ROOT, errs)
            verify_course.verify_no_option_unwrap_or_default_in_typestate_builders(REPO_ROOT, errs)
            verify_course.verify_verifier_sealing_and_secret_derives(REPO_ROOT, errs)
            self.assertEqual(errs, [])

        after_misses = int(metrics.get("standalone_ast_misses", 0))
        self.assertEqual(
            after_misses - before_misses,
            0,
            f"Expected 0 standalone AST misses across repo-wide security scanners, got {after_misses - before_misses}",
        )
        self.assertEqual(
            extra_batches,
            [],
            f"Expected 0 extra ex-guard-audit batches after prewarm, got {extra_batches}",
        )

    def test_real_repo_cross_level_duplicates_and_jammed_lines(self) -> None:
        from verifier import rust_audit

        self.assertFalse(
            hasattr(verify_course, "JAMMED_RUST_LINE_RATCHET"),
            "JAMMED_RUST_LINE_RATCHET must be deleted once all lessons have zero jammed lines",
        )
        dup_errors: list[str] = []
        verify_course.verify_no_cross_level_duplicate_rust_blocks(REPO_ROOT, dup_errors)
        self.assertEqual(dup_errors, [])

        jam_errors: list[str] = []
        lesson_blocks: list[tuple[pathlib.Path, list[verify_course.CodeBlock]]] = []
        all_bodies: list[str] = []
        for md in self._snapshot.lesson_files:
            rel_parts = self._snapshot.rel_posix(md).split("/")
            if not rel_parts or not rel_parts[0].startswith("level-"):
                continue
            text = self._snapshot.read_text(md)
            rust_blocks = [
                b
                for b in verify_course.extract_fenced_blocks(md, text, repo_root=REPO_ROOT)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            lesson_blocks.append((md, rust_blocks))
            all_bodies.extend(b.body for b in rust_blocks)
        rust_audit.prewarm_snapshot_snippets(
            self._snapshot, all_bodies, include_security_checks=True, include_rs_files=False
        )
        for md, rust_blocks in lesson_blocks:
            verify_course.verify_lesson_rust_line_lengths(md, rust_blocks, REPO_ROOT, jam_errors)
        self.assertEqual(jam_errors, [])

    def test_real_repo_strict_curriculum_pedagogy_and_rebuilt_levels(self) -> None:
        self.assertFalse(hasattr(verify_course, "CURRICULUM_PEDAGOGY_RATCHET"))
        self.assertFalse(hasattr(verify_course, "LEGACY_MAX_LESSON_LINES_RATCHET"))
        from verifier.markdown_checks.commonmark_spacing import verify_commonmark_spacing
        from verifier.markdown_checks import (
            verify_l5_l6_l11_analogy_and_walkthrough_guards,
        )

        lessons = [
            p
            for p in self._snapshot.lesson_files
            if self._snapshot.rel_posix(p).startswith("level-")
        ]
        self.assertGreaterEqual(len(lessons), 90)
        errors: list[str] = []
        for lesson in lessons:
            text = self._snapshot.read_text(lesson)
            verify_course.verify_curriculum_pedagogy(
                lesson, text, REPO_ROOT, errors, strict_all=True
            )
            verify_course.verify_lesson_line_count(lesson, text, REPO_ROOT, errors)
            verify_commonmark_spacing(lesson, text, REPO_ROOT, errors)
            verify_l5_l6_l11_analogy_and_walkthrough_guards(
                lesson, text, REPO_ROOT, errors
            )
        self.assertEqual(errors, [])

    def test_real_repo_passes_submodule_unsafe_governance(self) -> None:
        from verifier.security_checks import verify_unsafe_code_governance

        errors: list[str] = []
        verify_unsafe_code_governance(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_principal_judgment_track_passes_all_checks(self) -> None:
        from verifier.cargo_checks.starter_lab_symbol import verify_starter_lab_symbol_parity
        from verifier.markdown_checks import (
            verify_bibliography_parity,
            verify_companion_crate_links,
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

        errors: list[str] = []
        readme = REPO_ROOT / "principal-judgment" / "README.md"
        verify_first_use_term_glossing(readme, self._snapshot.read_text(readme), REPO_ROOT, errors)
        pj_lessons = [
            md
            for md in self._snapshot.lesson_files
            if self._snapshot.rel_posix(md).startswith("principal-judgment/")
        ]
        self.assertEqual(len(pj_lessons), 8)
        for md in pj_lessons:
            text = self._snapshot.read_text(md)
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
        postmortem_text = self._snapshot.read_text(
            REPO_ROOT / "principal-judgment" / "04-incident-postmortem.md"
        )
        self.assertNotIn("fn backoff_ms", postmortem_text)
        repo_doc_rels = {self._snapshot.rel_posix(p) for p in self._snapshot.doc_files}
        repo_lesson_rels = {self._snapshot.rel_posix(p) for p in self._snapshot.lesson_files}
        self.assertIn("GLOSSARY.md", repo_doc_rels)
        self.assertIn("capstones/mini-cms/README.md", repo_doc_rels)
        self.assertIn("principal-judgment/README.md", repo_doc_rels)
        for pj_name in (
            "principal-judgment/01-adr-writing.md",
            "principal-judgment/02-tradeoff-analysis.md",
            "principal-judgment/03-principal-code-review.md",
            "principal-judgment/04-incident-postmortem.md",
        ):
            self.assertIn(pj_name, repo_lesson_rels)
        self.assertNotIn("AGENTS.md", repo_doc_rels)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_real_repo_level09_parity_and_semantic_guards(self) -> None:
        from verifier.exercise_checks.level09_structural_anti import (
            verify_level09_structural_anti_spoilers,
        )
        from verifier.markdown_checks.level09_and_toolchain_guards import (
            verify_level09_security_helper_and_vm_invariants,
        )
        from verifier.security_checks.exercise_security_parity import (
            verify_exercise_security_parity,
        )

        errors: list[str] = []
        cache: dict[str, object] = {}
        l9_dir = REPO_ROOT / "level-09-networking-crypto-and-pqc"
        for lesson in sorted(l9_dir.glob("*.md")):
            text = self._snapshot.read_text(lesson)
            if lesson.name.startswith("0"):
                verify_course.verify_level09_crate_symbol_parity(
                    lesson, text, REPO_ROOT, errors, example_symbols_cache=cache
                )
            verify_level09_security_helper_and_vm_invariants(lesson, text, REPO_ROOT, errors)
        verify_level09_structural_anti_spoilers(REPO_ROOT, errors)
        verify_exercise_security_parity(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_prose_symbol_drift_and_level08_abi(self) -> None:
        import inspect

        self.assertFalse(hasattr(verify_course, "PROSE_SYMBOL_DRIFT_LEGACY_EXEMPTIONS"))
        self.assertNotIn(
            "exempt_pairs",
            inspect.signature(verify_course.verify_lesson_prose_symbol_drift).parameters,
        )
        errors: list[str] = []
        verify_course.verify_lesson_prose_symbol_drift(REPO_ROOT, errors)
        verify_course.verify_level08_abi_and_anti_spoilers(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_glossary_glossing_and_arabic_terminology(self) -> None:
        from verifier.markdown_checks.arabic_prose_coverage import verify_prose_acronym_coverage
        from verifier.markdown_checks.arabic_term_glossing import (
            verify_first_use_term_glossing,
            verify_glossary_registry_parity,
        )

        all_files = list(self._snapshot.md_files_under(REPO_ROOT))
        errors: list[str] = []
        verify_glossary_registry_parity(REPO_ROOT, errors)
        verify_prose_acronym_coverage(REPO_ROOT, all_files, errors)
        for md_file in all_files:
            text = self._snapshot.read_text(md_file)
            verify_first_use_term_glossing(md_file, text, REPO_ROOT, errors)
            rel = self._snapshot.rel_posix(md_file)
            if rel.startswith("level-"):
                verify_course.verify_arabic_terminology_hygiene(md_file, text, REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_lesson_coverage_starter_guards_and_topic_ownership(self) -> None:
        from verifier.exercise_checks.starter_tests_fail import (
            verify_exercise_compile_fail_probe_parity,
        )
        from verifier.exercise_checks.exercise_guard_anti import (
            _check_non_exhaustive_enum_guards,
            _check_starter_guard_default_features,
        )
        from verifier.markdown_checks import verify_opening_fn_main_guard

        lessons = verify_course.discover_non_appendix_lessons(REPO_ROOT)
        self.assertGreaterEqual(len(lessons), 80)
        self.assertNotIn("level-05-web-and-databases/advanced-hardening.md", lessons)

        errors: list[str] = []
        verify_course.verify_lesson_exercise_coverage(REPO_ROOT, errors)
        _check_starter_guard_default_features(REPO_ROOT / "exercises", REPO_ROOT, errors)
        _check_non_exhaustive_enum_guards(REPO_ROOT / "exercises", REPO_ROOT, errors)
        verify_course.verify_cross_level_topic_ownership(REPO_ROOT, errors)
        verify_exercise_compile_fail_probe_parity(REPO_ROOT, errors)
        for md_file in self._snapshot.lesson_files:
            rel = self._snapshot.rel_posix(md_file)
            text = self._snapshot.read_text(md_file)
            if rel.startswith("level-"):
                verify_course.verify_concept_first_opening(md_file, text, REPO_ROOT, errors)
                if rel.split("/")[0] in verify_course.REBUILT_WORKING_OPENING_LEVELS:
                    verify_opening_fn_main_guard(md_file, text, REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_real_repo_passes_capstone_ci_and_lockfile_hygiene(self) -> None:
        from verifier.cargo_checks.capstone_parity import (
            verify_borrowed_semaphore_spawn_blocking_guard,
            verify_mini_cms_starter_parity,
            verify_minicms_projection_and_credential_guards,
        )
        from verifier.cargo_checks.ci_example_parity import verify_ci_capstone_parity
        from verifier.cargo_checks.ci_shared_crate import verify_ci_shared_crate_parity
        from verifier.cargo_checks.lockfile_freshness import verify_offline_lockfile_drift
        from verifier.markdown_checks.snippet_harness_coverage import (
            verify_curriculum_snippet_harness_coverage,
        )
        from verifier.security_checks.capstone_duplication_guard import (
            verify_capstone_duplication_guard,
        )

        errors: list[str] = []
        verify_capstone_duplication_guard(REPO_ROOT, errors)
        verify_mini_cms_starter_parity(REPO_ROOT, errors)
        verify_ci_shared_crate_parity(REPO_ROOT, errors)
        verify_ci_capstone_parity(REPO_ROOT, errors)
        verify_offline_lockfile_drift(REPO_ROOT, errors)
        verify_borrowed_semaphore_spawn_blocking_guard(REPO_ROOT, errors)
        verify_minicms_projection_and_credential_guards(REPO_ROOT, errors)
        verify_curriculum_snippet_harness_coverage(REPO_ROOT, errors)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_real_repo_passes_exercise_and_authority_guardrails(self) -> None:
        from verifier.exercise_checks.exercise_structural_and import (
            verify_exercise_api_guard_coverage,
        )
        from verifier.exercise_checks.ex10_nostd_mmio import (
            verify_ex10_nostd_mmio_parity,
        )
        from verifier.security_checks.auth_extractor_encapsulation import (
            verify_starter_policy_struct_allowlist_paths,
        )
        from verifier.security_checks.guard_stack_hygiene import verify_guard_stack_hygiene
        from verifier.security_checks.level06_crate_hygiene import (
            verify_level06_crate_hygiene,
        )
        from verifier.security_checks.level12_backpressure_guard import (
            verify_level12_backpressure_guard,
        )
        from verifier.security_checks.monotonic_replay_guard import (
            verify_level05_session_watermark_and_cookie_prefix_guard,
            verify_monotonic_replay_watermark_guard,
        )
        from verifier.security_checks.primitive_facade_guard import (
            verify_primitive_facade_guard,
        )

        errors: list[str] = []
        verify_course.verify_authority_primitives_boundaries(REPO_ROOT, errors)
        verify_course.verify_protocol_struct_encapsulation(REPO_ROOT, errors)
        verify_exercise_api_guard_coverage(REPO_ROOT, errors)
        verify_monotonic_replay_watermark_guard(REPO_ROOT, errors)
        verify_level05_session_watermark_and_cookie_prefix_guard(REPO_ROOT, errors)
        verify_course.verify_level05_pedagogical_security_parity(REPO_ROOT, errors)
        verify_guard_stack_hygiene(REPO_ROOT, errors)
        verify_level06_crate_hygiene(REPO_ROOT, errors)
        verify_primitive_facade_guard(REPO_ROOT, errors)
        verify_starter_policy_struct_allowlist_paths(REPO_ROOT, errors)
        verify_level12_backpressure_guard(REPO_ROOT, errors)
        verify_ex10_nostd_mmio_parity(REPO_ROOT, errors)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_real_repo_passes_readme_symbols_glossary_and_rs_arabic_hygiene(self) -> None:
        from verifier.markdown_checks import readme_symbol_location
        from verifier.markdown_checks.readme_symbol_location import (
            verify_level_readme_symbol_locations,
        )
        from verifier.markdown_checks.stale_ttl_store_paths import (
            verify_stale_ttl_store_paths,
        )

        self.assertFalse(hasattr(readme_symbol_location, "_LEGACY_UNLOCKED_REEXPORT_ALLOWLIST"))
        errors: list[str] = []
        verify_level_readme_symbol_locations(REPO_ROOT, errors)

        glossary = REPO_ROOT / "GLOSSARY.md"
        glossary_text = self._snapshot.read_text(glossary)
        verify_course.verify_arabic_terminology_hygiene(glossary, glossary_text, REPO_ROOT, errors)
        for term in (
            "HRTB",
            "PhantomData",
            "Cow",
            "Cancel Safety",
            "libsql",
            "WebAuthn",
            "Argon2id",
            "DPoP",
            "Strict Provenance",
            "Tree Borrows",
            "CET",
            "PAC",
            "HSM",
            "TPM",
            "Noise",
            "XDP",
            "OTLP",
        ):
            self.assertIn(term, glossary_text, f"Expected flagship term `{term}` in GLOSSARY.md")

        examples_readme = REPO_ROOT / "examples" / "README.md"
        verify_course.verify_arabic_terminology_hygiene(
            examples_readme, self._snapshot.read_text(examples_readme), REPO_ROOT, errors
        )

        for rs_file in self._snapshot.rs_files:
            rel = self._snapshot.rel_posix(rs_file)
            if not rel.startswith(("examples/", "exercises/")):
                continue
            verify_course.verify_arabic_terminology_hygiene(
                rs_file, self._snapshot.read_text(rs_file), REPO_ROOT, errors
            )

        for rel in (
            "capstones/mini-cms/README.md",
            "capstones/mini-cms-reference/README.md",
            "level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md",
            "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
        ):
            path = REPO_ROOT / rel
            verify_stale_ttl_store_paths(
                path, self._snapshot.read_text(path), REPO_ROOT, errors, rel_posix=rel
            )
        self.assertEqual(errors, [], "\n".join(errors))

    def test_real_repo_passes_level01_through_level12_lesson_regression_guards(self) -> None:
        from verifier.core import extract_fenced_blocks
        from verifier.markdown_checks import (
            verify_level08_level12_markdown_regression_guards,
            verify_level11_re_lab_regression_guard,
            verify_vfmadd231ps_accuracy_guard,
        )
        from verifier.markdown_checks.commonmark_spacing import verify_commonmark_spacing
        from verifier.markdown_checks.level09_and_toolchain_guards import (
            verify_level09_quic_varint_and_vm_guards,
            verify_level09_security_helper_and_vm_invariants,
        )
        from verifier.markdown_checks.parity_rules import (
            verify_level09_wave37_parity_and_glosses,
        )
        from verifier.markdown_checks.level10_parity_guardrails import (
            verify_level10_parity_guardrails,
        )
        from verifier.markdown_checks.walkthrough_identifiers import (
            verify_walkthrough_identifier_parity,
        )
        from verifier.parsers import is_rust_fence_info
        from verifier.markdown_checks.level06_snippet_security import (
            verify_level06_snippet_security_guards,
        )

        errors: list[str] = []

        # Level 1 README and lessons
        l1_readme = REPO_ROOT / "level-01-foundations" / "README.md"
        verify_course.verify_pedagogical_ordering(
            l1_readme, self._snapshot.read_text(l1_readme), REPO_ROOT, errors
        )
        for md_file in self._snapshot.lesson_files:
            rel = self._snapshot.rel_posix(md_file)
            text = self._snapshot.read_text(md_file)
            if rel.startswith(("level-", "principal-judgment/")):
                verify_commonmark_spacing(md_file, text, REPO_ROOT, errors)
            if rel.startswith("level-01-foundations/"):
                verify_course.verify_pedagogical_ordering(md_file, text, REPO_ROOT, errors)
                verify_course.verify_concept_first_opening(md_file, text, REPO_ROOT, errors)
                verify_course.verify_short_fn_main_wrappers(md_file, text, REPO_ROOT, errors)
                verify_course.verify_level_quality_guardrails(md_file, text, REPO_ROOT, errors)
                verify_course.verify_len_structure(md_file, text, REPO_ROOT, errors)
                blocks = extract_fenced_blocks(md_file, text)
                rust_blocks = [b for b in blocks if b.info.strip().startswith("rust")]
                self.assertGreater(len(rust_blocks), 0, f"{rel} should have Rust blocks")

        # Level 5 & Level 6 snippet security guards
        l6_targets = [
            p
            for p in (*self._snapshot.lesson_files, *self._snapshot.doc_files)
            if self._snapshot.rel_posix(p).startswith("level-06-web-and-application-security/")
        ] + [
            REPO_ROOT / "level-05-web-and-databases" / "advanced-hardening.md",
            REPO_ROOT / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md",
        ]
        for path in l6_targets:
            verify_level06_snippet_security_guards(
                path, self._snapshot.read_text(path), REPO_ROOT, errors
            )

        # Level 8 & Level 12 regression guards
        l08_03 = REPO_ROOT / "level-08-performance-profiling-simd" / "03-zero-allocation-and-hot-paths.md"
        l08_04 = REPO_ROOT / "level-08-performance-profiling-simd" / "04-simd-vectorization-and-intrinsics.md"
        verify_vfmadd231ps_accuracy_guard(l08_04, self._snapshot.read_text(l08_04), REPO_ROOT, errors)
        verify_course.verify_short_fn_main_wrappers(l08_03, self._snapshot.read_text(l08_03), REPO_ROOT, errors)
        verify_course.verify_short_fn_main_wrappers(l08_04, self._snapshot.read_text(l08_04), REPO_ROOT, errors)
        for rel in (
            "level-12-formal-verification-and-capstone/04-proof-oriented-invariant-design.md",
            "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md",
        ):
            p = REPO_ROOT / rel
            verify_level08_level12_markdown_regression_guards(
                p, self._snapshot.read_text(p), REPO_ROOT, errors
            )

        # Level 9 lessons
        for md in self._snapshot.lesson_files:
            rel = self._snapshot.rel_posix(md)
            if not rel.startswith("level-09-networking-crypto-and-pqc/"):
                continue
            text = self._snapshot.read_text(md)
            verify_level09_wave37_parity_and_glosses(md, text, REPO_ROOT, errors)
            verify_level09_quic_varint_and_vm_guards(md, text, REPO_ROOT, errors)
            verify_level09_security_helper_and_vm_invariants(md, text, REPO_ROOT, errors)
            verify_walkthrough_identifier_parity(md, text, REPO_ROOT, errors)
            if md.name in (
                "02-classical-crypto-constant-time-and-zeroize.md",
                "05-hardened-binary-parsers-and-bytecode-vms.md",
            ):
                for block in extract_fenced_blocks(md, text):
                    if block.info_tokens and block.info_tokens[0] == "rust":
                        verify_course.verify_level09_security_parity(block, REPO_ROOT, errors)

        # Level 10 README and lessons
        for md in (*self._snapshot.lesson_files, *self._snapshot.doc_files):
            rel = self._snapshot.rel_posix(md)
            if not rel.startswith("level-10-os-nostd-and-ebpf/"):
                continue
            text = self._snapshot.read_text(md)
            verify_level10_parity_guardrails(md, text, REPO_ROOT, errors)
            verify_course.verify_concept_first_opening(md, text, REPO_ROOT, errors)
            if md.name.startswith("0"):
                verify_course.verify_level10_prose_function_parity(md, text, REPO_ROOT, errors)

        # Level 11 lesson 01
        l11_01 = REPO_ROOT / "level-11-reverse-engineering-and-hardening" / "01-reverse-engineering-and-assembly.md"
        verify_level11_re_lab_regression_guard(
            l11_01, self._snapshot.read_text(l11_01), REPO_ROOT, errors
        )

        # Wave 10c 12 lessons typestate & terminology hygiene
        for rel in (
            "level-02-domain-and-abstractions/06-typestate-and-invariants.md",
            "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md",
            "level-04-concurrency-and-tokio/02-atomics-and-memory-ordering.md",
            "level-04-concurrency-and-tokio/03-lock-free-patterns.md",
            "level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md",
            "level-05-web-and-databases/01c-graphql-in-rust-and-security.md",
            "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
            "level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
            "level-08-performance-profiling-simd/01-memory-layout-and-cache-locality.md",
            "level-08-performance-profiling-simd/02-profiling-and-benchmarking.md",
            "level-12-formal-verification-and-capstone/03-deductive-verification-verus-creusot-prusti.md",
            "level-12-formal-verification-and-capstone/04-proof-oriented-invariant-design.md",
        ):
            path = REPO_ROOT / rel
            text = self._snapshot.read_text(path)
            verify_course.verify_arabic_terminology_hygiene(path, text, REPO_ROOT, errors)
            for block in extract_fenced_blocks(path, text):
                if is_rust_fence_info(block.info):
                    verify_course.verify_typestate_compliance(block, REPO_ROOT, errors)

        self.assertEqual(errors, [], "\n".join(errors))

    def test_real_repo_passes_migrated_rust_file_security_and_typestate_guards(self) -> None:
        from verifier.security_checks.auth_extractor_encapsulation import (
            verify_auth_extractor_encapsulation_guardrails,
        )
        from verifier.security_checks.typestate_compliance import (
            verify_rust_file_typestate_compliance,
        )

        errors: list[str] = []
        for rel in (
            "examples/level-04-tokio/src/durable_queue/types.rs",
            "examples/level-20-network-edge/src/transport.rs",
            "examples/level-20-network-edge/src/transport/tcp.rs",
            "examples/level-20-network-edge/src/transport/quic.rs",
            "examples/level-20-network-edge/src/zero_trust_security.rs",
            "examples/level-20-network-edge/src/zero_trust_security/gateway.rs",
            "examples/level-20-network-edge/src/cloud_primitives/sigv4.rs",
            "exercises/ex-02-typestate/src/lib.rs",
            "examples/authority-primitives/src/authority.rs",
            "examples/authority-primitives/src/owned.rs",
        ):
            path = REPO_ROOT / rel
            verify_rust_file_typestate_compliance(
                path, self._snapshot.read_text(path), REPO_ROOT, errors, rel_posix=rel
            )

        for rel in (
            "capstones/mini-cms-reference/src/routes/admin.rs",
            "capstones/mini-cms-reference/src/routes/mod.rs",
            "capstones/mini-cms/src/routes/admin.rs",
            "capstones/mini-cms/src/routes/mod.rs",
        ):
            path = REPO_ROOT / rel
            verify_auth_extractor_encapsulation_guardrails(
                self._snapshot.read_text(path), rel, errors
            )

        for rel in (
            "examples/level-03-cli/src/main.rs",
            "examples/ttl-store/src/keyed.rs",
            "examples/level-05-web-db/src/web.rs",
            "examples/level-06-web-security/src/injection.rs",
            "exercises/ex-guard-kit/src/contract/builders.rs",
            "exercises/ex-guard-kit/src/contract/security_rules.rs",
        ):
            path = REPO_ROOT / rel
            verify_rust_file_security_drift_guardrails(
                path, self._snapshot.read_text(path), REPO_ROOT, errors
            )

        primitive_prefixes = (
            "examples/token-primitives/src/",
            "examples/authority-primitives/src/",
            "examples/graphql-guard-primitives/src/",
        )
        matched_prim = 0
        for rs_file in self._snapshot.rs_files:
            rel = self._snapshot.rel_posix(rs_file)
            if rel.startswith(primitive_prefixes):
                matched_prim += 1
                verify_rust_file_security_drift_guardrails(
                    rs_file, self._snapshot.read_text(rs_file), REPO_ROOT, errors
                )
        self.assertGreater(matched_prim, 0)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_real_repo_passes_wave46_level06_and_level09_guards(self) -> None:
        from verifier.markdown_checks import commonmark_spacing, snippet_harness_coverage
        from verifier.security_checks import verify_level06_crate_hygiene

        # Wave 46 Level 6 exercise auth hygiene check (migrated from test_wave46_level06_exercise_guards.py).
        l6_errors: list[str] = []
        verify_level06_crate_hygiene(REPO_ROOT, l6_errors)
        self.assertEqual(l6_errors, [])

        # Wave 46 Level 9 lesson 9.2 CommonMark spacing check (migrated from test_wave46_level09_guards.py).
        lesson_9_2 = (
            "level-09-networking-crypto-and-pqc/"
            "02-classical-crypto-constant-time-and-zeroize.md"
        )
        self.assertFalse(hasattr(commonmark_spacing, "_LEGACY_MD022_MD031_BUDGET"))
        lesson_path = REPO_ROOT / lesson_9_2
        spacing_errors: list[str] = []
        commonmark_spacing.verify_commonmark_spacing(
            lesson_path,
            self._snapshot.read_text(lesson_path),
            REPO_ROOT,
            spacing_errors,
            rel_posix=lesson_9_2,
        )
        self.assertEqual(spacing_errors, [])

        # Wave 46 Level 9 snippet coverage floor check (migrated from test_wave46_level09_guards.py).
        self.assertGreaterEqual(
            snippet_harness_coverage.MIN_TRACK_BLOCK_COVERAGE_RATIO["level-09"], 0.70
        )
        self.assertGreaterEqual(
            snippet_harness_coverage.MIN_LESSON_BLOCK_COVERAGE_RATIO["level-09"], 0.40
        )
        cov_errors: list[str] = []
        snippet_harness_coverage.verify_curriculum_snippet_harness_coverage(REPO_ROOT, cov_errors)
        level09_errors = [e for e in cov_errors if "level-09" in e]
        self.assertEqual(level09_errors, [])

    def test_real_repo_passes_clone_gate_and_routes_mod_under_threshold(self) -> None:
        from verifier.rust_audit.clone_window_audit import (
            CLONE_WINDOW_LINES,
            find_cross_crate_clone_windows,
            verify_cross_crate_clone_windows,
        )

        errors: list[str] = []
        verify_cross_crate_clone_windows(REPO_ROOT, errors)
        self.assertEqual(errors, [])

        counts = find_cross_crate_clone_windows(REPO_ROOT, window_size=CLONE_WINDOW_LINES)
        routes_pair = (
            "capstones/mini-cms-reference/src/routes/mod.rs",
            "capstones/mini-cms/src/routes/mod.rs",
        )
        self.assertLess(counts.get(routes_pair, 0), 10)

    def test_real_repo_passes_poisoned_lock_guard(self) -> None:
        from verifier.security_checks import verify_poisoned_lock_guard

        errors: list[str] = []
        verify_poisoned_lock_guard(REPO_ROOT, errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
