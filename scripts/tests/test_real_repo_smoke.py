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
from verifier.markdown_checks.wave8c_pedagogy_guards import (  # noqa: E402
    verify_shared_primitive_crates_parity,
)
from verifier.meta_lint import verify_verifier_meta_lint  # noqa: E402
from verifier.security_checks.preauth_error_zero import (  # noqa: E402
    verify_rust_file_security_drift_guardrails,
)
from verifier.security_checks.shared_primitive_deduplication import (  # noqa: E402
    verify_canonical_encoder_no_panics,
    verify_shared_primitive_deduplication,
)
from verifier.security_checks.wave8c_guardrails import (  # noqa: E402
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
            verify_shared_primitive_deduplication(raw, raw, rel_posix, budget_errors)
        self.assertEqual(budget_errors, [], f"Guard fn budget errors: {budget_errors}")

        for rel in (
            "examples/authority-primitives/src/ssrf.rs",
            "examples/rl-test-utils/src/lib.rs",
            "examples/level-01-basics/src/lib.rs",
            "examples/level-01-borrow-lab/src/lib_tests.rs",
            "examples/level-06-web-security/src/protocol/ssrf.rs",
            "examples/level-06-web-security/tests/lesson_snippets/h2_and_webhook_parity.rs",
            "examples/level-06-web-security/tests/lesson_snippets/hardening_guards.rs",
            "examples/level-06-web-security/tests/lesson_snippets/redteam_l65_parity.rs",
            "examples/level-06-web-security/tests/lesson_snippets/wave5_invariants.rs",
            "examples/level-06-web-security/tests/lesson_snippets/seven_bypass_guards.rs",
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


if __name__ == "__main__":
    unittest.main()
