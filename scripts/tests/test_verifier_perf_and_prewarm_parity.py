"""Isolated fast-tier anti-regression tests for verifier perf & prewarm parity."""

from __future__ import annotations

import pathlib
import re
import sys
import tempfile
import unittest
from types import MappingProxyType
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks import (
    CrateSymbolIndex,
    WorkspaceCargoCatalog,
    collect_exercise_crate,
    get_example_crate_symbols,
    get_exercise_crate_symbols,
)
from verifier.cli import entrypoint, markdown_phase
from verifier.cli.args import parse_cli_args
from verifier.core import Stats
from verifier.exercise_checks.companion_api_parity import (
    _WORD_TOKEN_RE,
    check_companion_public_api_coverage,
)
from verifier.markdown_checks.cross_level_topic import _get_cached_heading_slugs
from verifier.rust_audit import crate_id_for, lex_rust2024_via
from verifier.snapshot import RepoSnapshot, use_snapshot
import verifier.snapshot as snapshot_mod


class TokenizedCompanionApiParityTests(unittest.TestCase):
    """Verify tokenized check_companion_public_api_coverage matches regex word-boundary semantics."""

    def _build_fixture(self, tmp: str, rs_source: str) -> pathlib.Path:
        root = pathlib.Path(tmp)
        src_dir = root / "examples" / "demo-crate" / "src"
        src_dir.mkdir(parents=True)
        (src_dir / "lib.rs").write_text(rs_source, encoding="utf-8")
        (root / "level-01-demo").mkdir(parents=True)
        (root / "level-01-demo" / "01-lesson.md").write_text("# Demo\n", encoding="utf-8")
        return root

    def test_positive_and_negative_parity_including_word_boundaries_and_arabic_adjacency(
        self,
    ) -> None:
        rs_source = (
            "pub struct Token;\n"
            "pub struct SessionGuard;\n"
            "pub enum AuthMode { Strict }\n"
            "pub trait Verifier {}\n"
            "pub const MAX_RETRIES: usize = 3;\n"
            "pub const DEFAULT_TTL: u64 = 60;\n"
        )
        # Token appears inside TokenBucket and adjacent to Arabic (no word boundary) -> MUST fail.
        # SessionGuard appears in backticks -> MUST pass.
        # AuthMode appears in path AuthMode::Strict -> MUST pass.
        # Verifier omitted -> MUST fail.
        # MAX_RETRIES appears inside MAX_RETRIES_EXTRA -> MUST fail.
        # DEFAULT_TTL appears inside parens (DEFAULT_TTL) -> MUST pass.
        lesson_text = (
            "شرح مرحباToken و TokenBucket مع `SessionGuard` و AuthMode::Strict.\n"
            "الثابت MAX_RETRIES_EXTRA يختلف عن (DEFAULT_TTL).\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = self._build_fixture(tmp, rs_source)
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                errors: list[str] = []
                watched, _ = check_companion_public_api_coverage(
                    "level-01-demo",
                    ["examples/demo-crate/src"],
                    [lesson_text],
                    root,
                    set(),
                    errors,
                )
        self.assertIn("Token", watched)
        self.assertIn("SessionGuard", watched)
        self.assertEqual(len(errors), 3, errors)
        self.assertTrue(any("`Token`" in e and "public example type" in e for e in errors))
        self.assertTrue(any("`Verifier`" in e and "public example type" in e for e in errors))
        self.assertTrue(any("`MAX_RETRIES`" in e and "public constant" in e for e in errors))

        # Exact parity check against reference regex \b<sym>\b for every symbol.
        tokens = set(_WORD_TOKEN_RE.findall(lesson_text))
        for sym in ("Token", "SessionGuard", "AuthMode", "Verifier", "MAX_RETRIES", "DEFAULT_TTL"):
            self.assertEqual(
                sym in tokens,
                bool(re.search(rf"\b{re.escape(sym)}\b", lesson_text)),
                f"Token/regex mismatch for {sym}",
            )


class PreForkReadOnlyCacheTests(unittest.TestCase):
    """Verify pre-fork read-only cache sharing and zero redundant worker rebuilds."""

    def _build_temp_repo(self, tmp: str) -> tuple[pathlib.Path, list[pathlib.Path]]:
        root = pathlib.Path(tmp)
        (root / "examples" / "demo-ex" / "src").mkdir(parents=True)
        (root / "examples" / "demo-ex" / "Cargo.toml").write_text(
            '[package]\nname = "demo-ex"\nversion = "0.1.0"\nedition = "2024"\n',
            encoding="utf-8",
        )
        (root / "examples" / "demo-ex" / "src" / "lib.rs").write_text(
            "pub struct DemoItem;\npub fn demo_fn() -> u32 { 1 }\n",
            encoding="utf-8",
        )
        (root / "exercises" / "ex-01-demo" / "src").mkdir(parents=True)
        (root / "exercises" / "ex-01-demo" / "Cargo.toml").write_text(
            '[package]\nname = "ex-01-demo"\nversion = "0.1.0"\nedition = "2024"\n',
            encoding="utf-8",
        )
        (root / "exercises" / "ex-01-demo" / "src" / "lib.rs").write_text(
            "pub struct StarterItem;\n",
            encoding="utf-8",
        )
        level_dir = root / "level-01-demo"
        level_dir.mkdir(parents=True)
        md_files: list[pathlib.Path] = []
        for idx in range(1, 5):
            md_path = level_dir / f"0{idx}-demo.md"
            md_path.write_text(
                f"# Demo {idx}\n\n## Section\n\n"
                f"See [example](../examples/demo-ex/src/lib.rs) and `DemoItem` "
                f"and [starter](../exercises/ex-01-demo/src/lib.rs) and `StarterItem`.\n",
                encoding="utf-8",
            )
            md_files.append(md_path)
        return root, md_files

    def test_prepopulate_read_only_caches_prevents_worker_rebuilds_and_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, md_files = self._build_temp_repo(tmp)
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                crate_id_for._ensure_snapshot_rs_batch(snap)
                heading_cache: dict[pathlib.Path, set[str]] = {}
                exercise_cache: dict[str, CrateSymbolIndex] = {}
                example_cache: dict[str, CrateSymbolIndex] = {}

                markdown_phase._prepopulate_pre_fork_caches(
                    snap, root, heading_cache, exercise_cache, example_cache
                )

                self.assertIn("demo-ex", example_cache)
                self.assertIn("ex-01-demo", exercise_cache)
                for md_p in md_files:
                    self.assertIn(md_p, heading_cache)

                # All pre-fork symbol indexes must be decoded (no raw dict entries left).
                sym_cache = crate_id_for._SNAPSHOT_SYMBOL_INDEX_CACHE.get(snap, {})
                self.assertFalse(
                    any(isinstance(v, dict) for v in sym_cache.values()),
                    "Expected all raw symbol index dicts to be pre-decoded before fork",
                )

                ro_heading = MappingProxyType(heading_cache)
                ro_exercise = MappingProxyType(exercise_cache)
                ro_example = MappingProxyType(example_cache)

                # Read-only protection against mutation.
                with self.assertRaises(TypeError):
                    ro_heading[root / "other.md"] = set()  # type: ignore[index]
                with self.assertRaises(TypeError):
                    ro_example["new-crate"] = CrateSymbolIndex()  # type: ignore[index]

                # Misses on nonexistent keys must not crash with TypeError.
                self.assertEqual(
                    get_example_crate_symbols(root, "missing-crate", ro_example).all_tokens,  # type: ignore[arg-type]
                    set(),
                )
                self.assertEqual(
                    get_exercise_crate_symbols(root, "missing-ex", ro_exercise).all_tokens,  # type: ignore[arg-type]
                    set(),
                )
                self.assertEqual(
                    _get_cached_heading_slugs(root / "level-01-demo" / "01-demo.md", ro_heading),  # type: ignore[arg-type]
                    heading_cache[md_files[0]],
                )

                # Worker-style single-file verification must trigger 0 rebuilds / decodes / digests.
                args = parse_cli_args(["--skip-compile"])
                ws_cat = WorkspaceCargoCatalog(by_name={}, by_workspace={}, manifest_to_workspace={})
                with (
                    mock.patch.object(
                        collect_exercise_crate,
                        "collect_example_crate_symbols",
                        wraps=collect_exercise_crate.collect_example_crate_symbols,
                    ) as mock_eg_collect,
                    mock.patch.object(
                        collect_exercise_crate,
                        "_index_rust_file_symbols",
                        wraps=collect_exercise_crate._index_rust_file_symbols,
                    ) as mock_idx_rs,
                    mock.patch.object(
                        lex_rust2024_via,
                        "_decode_symbol_index",
                        wraps=lex_rust2024_via._decode_symbol_index,
                    ) as mock_dec_sym,
                    mock.patch.object(
                        snapshot_mod,
                        "digest_text",
                        wraps=snapshot_mod.digest_text,
                    ) as mock_digest,
                ):
                    for md_p in md_files:
                        markdown_phase._verify_single_markdown_file(
                            md_p,
                            set(md_files),
                            root,
                            args,
                            True,
                            False,
                            None,
                            set(),
                            Stats(),
                            [],
                            ro_heading,
                            ws_cat,
                            {},
                            ro_exercise,
                            ro_example,
                            snap,
                        )
                    self.assertEqual(mock_eg_collect.call_count, 0)
                    self.assertEqual(mock_idx_rs.call_count, 0)
                    self.assertEqual(mock_dec_sym.call_count, 0)
                    self.assertEqual(mock_digest.call_count, 0)

    def test_single_process_only_level_shares_mutable_caches_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, md_files = self._build_temp_repo(tmp)
            snap = RepoSnapshot.build(root)
            args = parse_cli_args(["--skip-compile", "--only-level", "1"])
            ws_cat = WorkspaceCargoCatalog(by_name={}, by_workspace={}, manifest_to_workspace={})
            heading_cache: dict[pathlib.Path, set[str]] = {}
            exercise_cache: dict[str, CrateSymbolIndex] = {}
            example_cache: dict[str, CrateSymbolIndex] = {}
            with use_snapshot(snap):
                markdown_phase.run_markdown_files_phase(
                    md_files,
                    set(md_files),
                    root,
                    args,
                    True,
                    False,
                    None,
                    set(),
                    Stats(),
                    [],
                    heading_cache,
                    ws_cat,
                    {},
                    exercise_cache,
                    example_cache,
                )
            self.assertIn("demo-ex", example_cache)
            self.assertIn("ex-01-demo", exercise_cache)


class UnifiedAstPrewarmBatchTests(unittest.TestCase):
    """Verify extra AST checks merge into one .rs prewarm batch with skip_cfg_test isolation."""

    def test_unified_batch_merges_extra_checks_and_preserves_skip_cfg_test_zero_misses(
        self,
    ) -> None:
        clean_src = (
            "use zeroize::ZeroizeOnDrop;\n"
            "#[derive(ZeroizeOnDrop)]\n"
            "pub struct CleanToken(u64);\n"
        )
        cfg_test_src = (
            "pub struct SecretKey(u64);\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn checks_guard() { let _ = super::SecretKey(1); }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples" / "demo-ex" / "src").mkdir(parents=True)
            (root / "examples" / "demo-ex" / "Cargo.toml").write_text(
                '[package]\nname = "demo-ex"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo-ex" / "src" / "clean.rs").write_text(
                clean_src, encoding="utf-8"
            )
            (root / "exercises" / "ex-01-demo" / "src").mkdir(parents=True)
            (root / "exercises" / "ex-01-demo" / "Cargo.toml").write_text(
                '[package]\nname = "ex-01-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-01-demo" / "src" / "with_tests.rs").write_text(
                cfg_test_src, encoding="utf-8"
            )

            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                extra_reqs = entrypoint._collect_extra_ast_prewarm_requests(snap)
                dispatched_batches: list[list[dict[str, object]]] = []
                real_batch = crate_id_for.run_ex_guard_audit_batch

                def spy_batch(reqs, **kw):
                    dispatched_batches.append(list(reqs))
                    return real_batch(reqs, **kw)

                with mock.patch("verifier.rust_audit.run_ex_guard_audit_batch", side_effect=spy_batch):
                    crate_id_for.prewarm_snapshot_snippets(
                        snap,
                        [],
                        include_security_checks=True,
                        include_rs_files=True,
                        extra_ast_requests=extra_reqs,
                    )

                # Must dispatch ONE unified batch, not two.
                self.assertEqual(len(dispatched_batches), 1)
                batch = dispatched_batches[0]

                def _req_text(req: dict[str, object]) -> str:
                    if "source" in req:
                        return str(req["source"])
                    return pathlib.Path(str(req["path"])).read_text(encoding="utf-8")

                # Clean file (no cfg(test)) must NOT produce an extra exast: request.
                clean_reqs = [r for r in batch if _req_text(r) == clean_src]
                self.assertEqual(len(clean_reqs), 1, clean_reqs)
                self.assertIn("newtype_privacy", clean_reqs[0]["checks"])  # type: ignore[operator]
                self.assertIn("generic_zeroize_on_drop", clean_reqs[0]["checks"])  # type: ignore[operator]

                # File with #[cfg(test)] merges into the single primary rs: request via options.check_skip_cfg_test (0 exast: duplicates).
                cfg_reqs = [r for r in batch if _req_text(r) == cfg_test_src]
                self.assertEqual(len(cfg_reqs), 1, cfg_reqs)
                self.assertTrue(str(cfg_reqs[0]["id"]).startswith("rs:"), cfg_reqs[0]["id"])
                cfg_overrides = cfg_reqs[0]["options"].get("check_skip_cfg_test", {})  # type: ignore[union-attr]
                self.assertEqual(cfg_overrides.get("newtype_privacy"), False)
                self.assertEqual(cfg_overrides.get("api_guard_calls"), False)

                # Querying all prewarmed checks must result in 0 standalone AST cache misses.
                with mock.patch.object(
                    lex_rust2024_via,
                    "_audit_ast_checks_standalone",
                    side_effect=AssertionError("Unexpected AST cache miss"),
                ):
                    lex_rust2024_via.audit_ast_checks_via_audit(
                        clean_src, ("newtype_privacy",), skip_cfg_test=False
                    )
                    lex_rust2024_via.audit_ast_checks_via_audit(
                        clean_src, ("generic_zeroize_on_drop",), skip_cfg_test=True
                    )
                    lex_rust2024_via.audit_ast_checks_via_audit(
                        cfg_test_src, ("newtype_privacy", "api_guard_calls"), skip_cfg_test=False
                    )

    def test_l06_upload_and_jwt_scope_reuse_parent_masked_code_with_zero_lex_fallbacks(self) -> None:
        from verifier.markdown_checks.level06_appendix_guards import verify_l06_04_upload_anti_regressions
        from verifier.security_checks.typestate_security_drift import _check_jwt_validation_scope

        upload_code = "fn upload(body: &[u8]) { let _ = body.len(); }"
        errors: list[str] = []
        with mock.patch(
            "verifier.markdown_checks.level06_appendix_guards.lex_rust2024_via_audit",
            side_effect=AssertionError("Unexpected lex fallback in verify_l06_04_upload_anti_regressions"),
        ):
            verify_l06_04_upload_anti_regressions(
                pathlib.Path("level-06/04-test.md"),
                1,
                upload_code,
                errors,
                masked_code=upload_code,
            )

        jwt_scope = "let mut v = Validation::new(Algorithm::EdDSA); v.set_audience(&[\"api\"]); v.set_issuer(&[\"auth\"]);"
        jwt_errors: list[str] = []
        with mock.patch(
            "verifier.security_checks.typestate_security_drift.lex_rust2024_via_audit",
            side_effect=AssertionError("Unexpected lex fallback in _check_jwt_validation_scope"),
        ):
            _check_jwt_validation_scope(
                jwt_scope,
                "test.rs",
                jwt_errors,
                masked_scope=jwt_scope,
            )
        self.assertTrue(any("leeway" in e for e in jwt_errors), jwt_errors)

    def test_repo_markdown_rules_split_by_rule_id_matches_full_dispatch(self) -> None:
        import dataclasses
        from verifier.markdown_checks.rule_registry import (
            MARKDOWN_REPO_RULE_REGISTRY,
            dispatch_repo_markdown_rules,
        )

        repo_root = pathlib.Path(__file__).resolve().parents[2]
        self.assertEqual(len(MARKDOWN_REPO_RULE_REGISTRY), 11)
        fake_rule_specs = []
        for spec in MARKDOWN_REPO_RULE_REGISTRY:
            rid = spec.rule_id
            fake_rule_specs.append(
                dataclasses.replace(
                    spec,
                    runner=lambda _root, errs, *_a, _r=rid, **_kw: errs.append(f"err:{_r}"),
                )
            )
        with mock.patch(
            "verifier.markdown_checks.rule_registry.MARKDOWN_REPO_RULE_REGISTRY",
            tuple(fake_rule_specs),
        ):
            full_errors: list[str] = []
            dispatch_repo_markdown_rules(repo_root, full_errors)
            split_errors: list[str] = []
            for spec in fake_rule_specs:
                dispatch_repo_markdown_rules(repo_root, split_errors, rule_id=spec.rule_id)
            self.assertEqual(split_errors, full_errors)


if __name__ == "__main__":
    unittest.main()
