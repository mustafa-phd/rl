"""Consolidated cargo_checks verifier tests (test_cargo_checks_11.py).

Consolidated from: test_wave26c_seat66_consolidation.py, test_wave38b_minicms_guards.py
"""

from __future__ import annotations

import ast
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier import rust_audit  # noqa: E402
from verifier.cargo_checks.ci_shared_crate import verify_ci_shared_crate_parity  # noqa: E402
from verifier.cargo_checks.lockfile_freshness import verify_offline_lockfile_drift  # noqa: E402
from verifier.cli.args import parse_cli_args  # noqa: E402
from verifier.cli.repo_phase import run_scoped_level_phase  # noqa: E402
from verifier.core import CROSS_LEVEL_TOPIC_OWNERS, CodeBlock  # noqa: E402
from verifier.markdown_checks.arabic_term_glossing import verify_prose_acronym_coverage  # noqa: E402
from verifier.markdown_checks.cross_level_topic import _derive_prose_stems  # noqa: E402
from verifier.markdown_checks.level06_snippet_security import (  # noqa: E402
    verify_level06_snippet_security_guards,
)
from verifier.markdown_checks.rust_block_length import (  # noqa: E402
    verify_lesson_rust_line_lengths,
    verify_rust_block_line_length,
)
from verifier.rust_audit.crate_id_for import _RS_ONLY_AST_CHECKS, _SNIPPET_SECURITY_CHECKS  # noqa: E402
from verifier.rust_audit.lex_rust2024_via import (  # noqa: E402
    _LEGACY_SECURITY_CHECK_KINDS,
    _filter_cached_findings,
)
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402
from verifier.cargo_checks.capstone_parity import (  # noqa: E402
    verify_borrowed_semaphore_spawn_blocking_guard,
    verify_minicms_projection_and_credential_guards,
)


class TestWave26CSeat66Consolidation(unittest.TestCase):
    def test_ast_self_audit_no_hardcoded_workspace_tuples_or_level_globs(self) -> None:
        verifier_root = SCRIPTS_DIR / "verifier"
        violations: list[str] = []
        for py_file in sorted(verifier_root.rglob("*.py")):
            if py_file.name == "snapshot.py":
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            rel = py_file.relative_to(REPO_ROOT).as_posix()
            for node in ast.walk(tree):
                if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
                    elts = [
                        e.value
                        for e in node.elts
                        if isinstance(e, ast.Constant) and isinstance(e.value, str)
                    ]
                    if set(elts) in (
                        {"examples", "exercises"},
                        {"examples", "exercises", "capstones"},
                    ):
                        violations.append(f"{rel}:{node.lineno}: hardcoded workspace tuple {elts}")
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("glob", "rglob")
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)
                    and node.args[0].value.startswith("level-")
                ):
                    violations.append(
                        f"{rel}:{node.lineno}: hardcoded {node.func.attr}({node.args[0].value!r})"
                    )
        self.assertEqual(violations, [], "\n".join(violations))

    def test_local_gate_dry_run_includes_rl_snippet_externs(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "verify_local_gate.py"), "--cargo", "--dry-run"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        combined = proc.stdout + proc.stderr
        self.assertIn("tools/rl-snippet-externs/Cargo.toml", combined)
        self.assertIn("cargo-rl-snippet-externs-clippy", combined)

    def test_ci_shared_crate_parity_enforces_run_verifier_tests_ordering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(
                "name: CI\njobs:\n  test:\n    steps:\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-guard-audit\n"
                "      - run: python3 scripts/run_verifier_tests.py --tier fast\n",
                encoding="utf-8",
            )
            (root / "examples").mkdir()
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["rl-test-utils"]\n', encoding="utf-8"
            )
            errors: list[str] = []
            verify_ci_shared_crate_parity(root, errors)
            self.assertTrue(any("before unit tests" in e for e in errors), errors)

    def test_prewarm_include_rs_files_false_then_rs_audit_lazily_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            rs = root / "examples" / "demo" / "src" / "lib.rs"
            rs.parent.mkdir(parents=True)
            (root / "examples" / "demo" / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            rs.write_text("pub fn demo_fn(x: u32) -> u32 { x + 1 }\n", encoding="utf-8")
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                rust_audit.prewarm_snapshot_snippets(
                    snap, ["fn a() -> u32 { 1 }"], include_security_checks=True, include_rs_files=False
                )
                sym = rust_audit.get_rust_symbol_index(rs)
                self.assertTrue(any(fn.name == "demo_fn" for fn in sym.functions))

    def test_offline_lockfile_drift_passes_live_and_catches_stale_member(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ws = root / "examples"
            (ws / "alpha").mkdir(parents=True)
            (ws / "Cargo.toml").write_text('[workspace]\nmembers = ["alpha"]\n', encoding="utf-8")
            (ws / "alpha" / "Cargo.toml").write_text(
                '[package]\nname = "alpha"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (ws / "Cargo.lock").write_text('version = 4\n', encoding="utf-8")
            errs: list[str] = []
            verify_offline_lockfile_drift(root, errs)
            self.assertTrue(any("alpha" in e and "lockfile-drift" in e for e in errs), errs)

    def test_topic_prose_stems_parity_for_all_13_cross_level_owners(self) -> None:
        samples = [
            ("async-tokio", "tokio::spawn runtime"),
            ("unsafe-ffi-miri", "unsafe ffi and miri"),
            ("simd-profiling", "simd vectorization"),
            ("pqc-ml-kem", "ml-kem post-quantum"),
            ("graphql", "عمق الاستعلام وتفجير الاستعلام وتضخيم الاستعلام و graphql"),
            ("csrf-cors", "cross-site request forgery csrf"),
            ("ssrf-smuggling", "http request smuggling and ssrf"),
            ("no-std-embedded", "no_std embedded hal"),
            ("ebpf-aya", "ebpf xdp aya"),
            ("formal-kani", "kani formal verification"),
            ("tpm-hsm", "tss-esapi and tss_esapi hardware key"),
            ("io-uring", "io_uring submission ring"),
            ("bft-consensus", "pbft raft consensus"),
        ]
        self.assertGreaterEqual(len(CROSS_LEVEL_TOPIC_OWNERS), 13)
        for rule in CROSS_LEVEL_TOPIC_OWNERS:
            stems = _derive_prose_stems(rule.prose_signal_pattern)
            if stems is None:
                continue
            for _label, probe in samples:
                if rule.prose_signal_pattern.search(probe):
                    low = probe.lower()
                    self.assertTrue(
                        any(s in low for s in stems),
                        f"owner={rule.owner_labels} matched {probe!r} but stems {stems} missed it",
                    )

    def test_anti_golfing_cached_after_prewarm_and_meta_lint_exported(self) -> None:
        self.assertTrue(callable(verify_course.verify_verifier_meta_lint))
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            md = root / "level-01-foundations" / "01-demo.md"
            md.parent.mkdir(parents=True)
            body = "fn ok(x: u32) -> u32 {\n    x + 1\n}\n"
            md.write_text(f"# Demo\n\n```rust\n{body}```\n", encoding="utf-8")
            block = CodeBlock(file_path=md, line_no=3, info="rust", body=body, fence_len=3, end_line=7)
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                rust_audit.prewarm_snapshot_snippets(
                    snap, [body], include_security_checks=True, include_rs_files=False
                )
                with mock.patch.object(
                    rust_audit, "run_ex_guard_audit_batch", wraps=rust_audit.run_ex_guard_audit_batch
                ) as spy:
                    errs: list[str] = []
                    verify_rust_block_line_length(block, root, errs)
                    self.assertEqual(errs, [])
                    self.assertEqual(spy.call_count, 0)

    def test_filter_cached_findings_covers_all_cached_ast_checks(self) -> None:
        all_checks = set(_SNIPPET_SECURITY_CHECKS) | set(_RS_ONLY_AST_CHECKS)
        self.assertIn("anti_golfing", all_checks)
        unrelated = {"audit": "__unrelated_audit__", "kind": "__unrelated_kind__"}
        for chk in sorted(all_checks):
            direct = {"audit": chk, "kind": f"synthetic_{chk}"}
            matched = _filter_cached_findings([direct, unrelated], [chk])
            self.assertEqual(
                matched,
                [direct],
                f"_filter_cached_findings dropped direct audit finding for check {chk!r}",
            )
            for legacy_kind in _LEGACY_SECURITY_CHECK_KINDS.get(chk, ()):
                legacy = {"audit": "security", "kind": legacy_kind}
                legacy_matched = _filter_cached_findings([legacy, unrelated], [chk])
                self.assertEqual(
                    legacy_matched,
                    [legacy],
                    f"_filter_cached_findings dropped legacy kind {legacy_kind!r} for {chk!r}",
                )

    def test_prewarmed_verify_lesson_rust_line_lengths_catches_anti_golfing_identically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            md = root / "level-01-foundations" / "01-demo.md"
            md.parent.mkdir(parents=True)
            body = "fn demo() -> u32 {\n    let (mut a, mut b) = (1, 2);\n    a += b;\n    a\n}\n"
            md.write_text(f"# Demo\n\n```rust\n{body}```\n", encoding="utf-8")
            block = CodeBlock(file_path=md, line_no=3, info="rust", body=body, fence_len=3, end_line=9)

            uncached_errs: list[str] = []
            verify_lesson_rust_line_lengths(md, [block], root, uncached_errs)
            self.assertTrue(
                any("anti-golfing" in e for e in uncached_errs),
                f"Expected anti-golfing error in uncached run, got: {uncached_errs}",
            )

            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                rust_audit.prewarm_snapshot_snippets(
                    snap, [body], include_security_checks=True, include_rs_files=False
                )
                with mock.patch.object(
                    rust_audit, "run_ex_guard_audit_batch", wraps=rust_audit.run_ex_guard_audit_batch
                ) as spy:
                    warm_errs: list[str] = []
                    verify_lesson_rust_line_lengths(md, [block], root, warm_errs)
                    self.assertEqual(warm_errs, uncached_errs)
                    self.assertEqual(spy.call_count, 0)

    def test_scoped_level_phase_does_not_leak_other_level_sloc_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            l06 = root / "level-06-web-and-application-security" / "01-demo.md"
            l06.parent.mkdir(parents=True)
            l06.write_text("# Demo\n", encoding="utf-8")
            ex06_src = root / "exercises" / "ex-06-web-security" / "src"
            ex06_src.mkdir(parents=True)
            (ex06_src / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            # Bloated Level 20 test file (> 600 SLOC) that must NOT leak into --only-level 6.
            l20_test = root / "examples" / "level-20-network-edge" / "tests" / "bloated.rs"
            l20_test.parent.mkdir(parents=True)
            l20_test.write_text("\n".join(f"const C_{i}: u32 = {i};" for i in range(650)) + "\n", encoding="utf-8")

            args = parse_cli_args(["--only-level", "6", "--skip-compile"])
            errors: list[str] = []
            run_scoped_level_phase([l06], root, args, errors, only_levels={"level-06"})
            self.assertFalse(
                any("level-20-network-edge" in e for e in errors),
                f"Level 20 SLOC leaked into --only-level 6: {errors}",
            )

    def test_level06_hardened_guards_catch_all_four_bypass_classes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l6 = root / "level-06-web-and-application-security"
            l6.mkdir()

            # 1. Generic/lifetime fn parse_authority<'a> and fn rot<'a>
            f05 = l6 / "05-protocol-ssrf-and-request-smuggling.md"
            txt05 = (
                "```rust\n"
                "fn parse_authority<'a>(s: &'a str) -> Option<u16> {\n"
                "    s.parse::<u16>().ok()\n"
                "}\n"
                "fn rot<'a>(a: &'a [u8], b: &'a [u8]) -> bool { a != b }\n"
                "```\n"
            )
            f05.write_text(txt05, encoding="utf-8")
            e05: list[str] = []
            verify_level06_snippet_security_guards(f05, txt05, root, e05)
            self.assertTrue(any("parse_authority" in e for e in e05), e05)
            self.assertTrue(any("`rot`" in e for e in e05), e05)

            # 2. Wrapped bool params (&'a bool, (bool, u8), [bool; 2]) and multiline struct
            f07 = l6 / "07-owasp-2020-2026-matrix-and-rust-defenses.md"
            txt07 = (
                "```rust\n"
                "pub struct\nNonRootContainer { pub uid: u32 }\n"
                "impl NonRootContainer {\n"
                "    pub fn verify(flags: (bool, u8)) -> bool { flags.0 }\n"
                "}\n"
                "```\n"
            )
            f07.write_text(txt07, encoding="utf-8")
            e07: list[str] = []
            verify_level06_snippet_security_guards(f07, txt07, root, e07)
            self.assertTrue(any("NonRootContainer" in e and "pub" in e for e in e07), e07)
            self.assertTrue(any("RootFsPolicy" in e for e in e07), e07)

            # 3. Renamed JPEG length var (`seg_len == 1`)
            f04 = l6 / "04-injection-xss-file-upload-and-parsing.md"
            txt04 = (
                "```rust\n"
                "fn scan_jpeg_sof(seg_len: usize) -> bool {\n"
                "    if seg_len == 1 { return false; }\n"
                "    true\n"
                "}\n"
                "```\n"
            )
            f04.write_text(txt04, encoding="utf-8")
            e04: list[str] = []
            verify_level06_snippet_security_guards(f04, txt04, root, e04)
            self.assertTrue(any("JPEG" in e or "segment" in e.lower() for e in e04), e04)

    def test_backtick_quoted_acronym_scanner_flags_untracked_acronym(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md1 = root / "level-01-foundations" / "01-demo.md"
            md2 = root / "level-01-foundations" / "02-demo.md"
            md1.parent.mkdir(parents=True)
            md1.write_text("# عنوان\n\nشرح تقنية جديدة (`XYZZY`) في هذا الدرس.\n", encoding="utf-8")
            md2.write_text("# عنوان\n\nتطبيق آخر (`XYZZY`) في هذا الدرس.\n", encoding="utf-8")
            errs: list[str] = []
            verify_prose_acronym_coverage(root, [md1, md2], errs)
            self.assertTrue(any("XYZZY" in e for e in errs), errs)

class Wave38BMiniCmsGuardsTests(unittest.TestCase):

    def test_flags_borrowed_semaphore_acquire_with_spawn_blocking_in_same_fn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_rs = root / "capstones" / "demo" / "src" / "routes.rs"
            bad_rs.parent.mkdir(parents=True, exist_ok=True)
            bad_rs.write_text(
                "async fn bad_offload(sem: &Semaphore) {\n"
                "    let _permit = sem.acquire().await.unwrap();\n"
                "    tokio::task::spawn_blocking(move || 42).await.unwrap();\n"
                "}\n",
                encoding="utf-8",
            )
            good_rs = root / "examples" / "demo" / "src" / "good.rs"
            good_rs.parent.mkdir(parents=True, exist_ok=True)
            good_rs.write_text(
                "async fn good_offload(sem: Arc<Semaphore>) {\n"
                "    let permit = sem.acquire_owned().await.unwrap();\n"
                "    tokio::task::spawn_blocking(move || { let _p = permit; 42 }).await.unwrap();\n"
                "}\n"
                "async fn separate_acquire(sem: &Semaphore) {\n"
                "    let _permit = sem.acquire().await.unwrap();\n"
                "}\n"
                "async fn separate_blocking() {\n"
                "    tokio::task::spawn_blocking(move || 1).await.unwrap();\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_borrowed_semaphore_spawn_blocking_guard(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("bad_offload", errors[0])
            self.assertIn("borrowed-permit-spawn-blocking lint", errors[0])

    def test_flags_non_login_password_hash_sql_and_wide_public_html_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ref_src = root / "capstones" / "mini-cms-reference" / "src"
            (ref_src / "db").mkdir(parents=True, exist_ok=True)
            (ref_src / "routes").mkdir(parents=True, exist_ok=True)
            (ref_src / "db" / "users_media.rs").write_text(
                "impl CmsStore {\n"
                "    pub async fn insert_user(&self) {\n"
                '        let _q = "INSERT INTO users (id, password_hash) VALUES (?1, ?2)";\n'
                "    }\n"
                "    pub async fn find_user_for_login(&self) {\n"
                '        let _q = "SELECT id, password_hash FROM users WHERE username = ?1";\n'
                "    }\n"
                "    pub async fn find_user_identity_by_id(&self) {\n"
                '        let _q = "SELECT id, username, password_hash FROM users WHERE id = ?1";\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ref_src / "routes" / "public.rs").write_text(
                "async fn list_public_posts_html(state: CmsAppState) {\n"
                "    let _ = state.store().list_published_contents(50).await;\n"
                "}\n"
                "async fn get_public_post_html(state: CmsAppState) {\n"
                "    let _ = state.store().lookup_public_by_slug(\"a\").await;\n"
                "    let _ = state.store().find_user_by_id(\"u1\").await;\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_minicms_projection_and_credential_guards(root, errors)
            self.assertTrue(
                any(
                    "find_user_identity_by_id" in e and "minicms-password-hash-projection lint" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "list_public_posts_html" in e and "list_published_contents" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any("get_public_post_html" in e and "find_user_by_id" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("get_public_post_html" in e and "lookup_public_by_slug" in e for e in errors),
                errors,
            )
            self.assertFalse(any("find_user_for_login" in e and "function `find_user_for_login`" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
