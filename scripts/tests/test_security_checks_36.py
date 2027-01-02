"""Consolidated security_checks verifier tests (test_security_checks_36.py).

Consolidated from: test_wave27b_verifier_guards.py, test_wave50_fail_closed_clock_guard.py, test_wave46_ex_guard_audit_hygiene.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.concept_manifest import verify_cross_level_concepts
from verifier.core import extract_fenced_blocks
from verifier.markdown_checks import (
    check_walkthrough_print_claim_parity,
    verify_core_snippet_line_cap,
    verify_lesson_code_block_governance,
    verify_no_duplicate_pub_mod_in_challenge_solution,
    verify_predict_section_no_comment_spoilers,
)
from verifier.rust_audit import lex_rust2024_via_audit
from verifier.security_checks import verify_level11_security_code_guardrails
from verifier.security_checks import verify_fail_closed_clock_and_instant_guard
from verifier.rust_audit import audit_ast_checks_via_audit
from verifier.security_checks.guard_stack_hygiene import verify_guard_stack_hygiene
from verifier.security_checks.level06_crate_hygiene import (
    _check_unconditional_generic_store_zeroize_on_drop,
)
from verifier.security_checks.primitives_boilerplate_guard import (
    verify_primitives_boilerplate_guard,
)


class TestWave27BVerifierGuards(unittest.TestCase):
    """Tests for walkthrough print parity, predict spoilers, L1 concepts, E0599, toml cap, pub mod."""

    def test_walkthrough_print_claim_parity_flags_missing_print_macro(self) -> None:
        errors: list[str] = []
        check_walkthrough_print_claim_parity(
            "level-01-foundations/01-intro.md",
            20,
            "1. تطبع `ready=true` على الشاشة.",
            "let ready = true;\nlet _ = ready;\n",
            "let ready = true;\nlet _ = ready;\n",
            False,
            False,
            errors,
        )
        self.assertTrue(any("walkthrough-print-claim-parity" in e for e in errors), errors)

        ok_errors: list[str] = []
        check_walkthrough_print_claim_parity(
            "level-01-foundations/01-intro.md",
            20,
            "1. تطبع `ready=true` على الشاشة.",
            'let ready = true;\nprintln!("ready={ready}");\n',
            'let ready = true;\nprintln!("ready={ready}");\n',
            False,
            False,
            ok_errors,
        )
        self.assertEqual(ok_errors, [])

    def test_predict_section_no_comment_spoilers_allows_strings_and_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "01-sample.md"
            lesson.parent.mkdir(parents=True)

            bad_md = (
                "# درس\n\n"
                "## توقّع النتيجة\n\n"
                "```rust\n"
                "let x = 42; // يطبع 42\n"
                "println!(\"{x}\");\n"
                "```\n\n"
                "<details><summary>الجواب</summary>\n\n"
                "```rust\n"
                "// تعليق داخل الجواب مسموح\n"
                "println!(\"42\");\n"
                "```\n\n"
                "</details>\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            errors: list[str] = []
            verify_predict_section_no_comment_spoilers(lesson, bad_md, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("predict-spoiler lint", errors[0])

            good_md = (
                "# درس\n\n"
                "## توقّع النتيجة\n\n"
                "```rust\n"
                'let url = "https://example.com//ok";\n'
                "// SAFETY: مؤشر صالح ومحاذٍ\n"
                "println!(\"{url}\");\n"
                "```\n\n"
                "<details><summary>الجواب</summary>\n\n"
                "الجواب هنا.\n"
                "</details>\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_predict_section_no_comment_spoilers(lesson, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_level1_forward_reference_manifest_catches_unwrap_vec_repeat_and_bin_hex_fmt(self) -> None:
        mask_fn = lambda s: lex_rust2024_via_audit(s).masked_code
        errors: list[str] = []
        verify_cross_level_concepts(
            "level-01-foundations/02-functions-and-control-flow.md",
            [
                (10, 'let n: i32 = "42".parse().unwrap();\n'),
                (20, "let buf = vec![0u8; 4];\n"),
                (30, 'println!("{n:#b} {n:#x}");\n'),
            ],
            mask_fn,
            errors,
        )
        joined = "\n".join(errors)
        self.assertIn(".unwrap()", joined)
        self.assertIn("vec![val; n]", joined)
        self.assertIn("binary/hex format specifier", joined)

    def test_non_tautological_e0599_rejects_undefined_custom_method(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain-and-abstractions" / "06-sample.md"
            lesson.parent.mkdir(parents=True)

            bad_md = (
                "# درس\n\n"
                "```rust,compile_fail,E0599\n"
                "struct Draft;\n"
                "let d = Draft;\n"
                "d.publish_now(); // ❌ E0599\n"
                "```\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            blocks = extract_fenced_blocks(lesson, bad_md)
            errors: list[str] = []
            verify_lesson_code_block_governance(lesson, bad_md, blocks, root, errors)
            self.assertTrue(any("tautological E0599" in e for e in errors), errors)

            good_md = (
                "# درس\n\n"
                "```rust,compile_fail,E0599\n"
                "struct Draft;\n"
                "struct Published;\n"
                "impl Published { fn publish_now(&self) {} }\n"
                "let d = Draft;\n"
                "d.publish_now(); // ❌ E0599\n"
                "```\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            good_blocks = extract_fenced_blocks(lesson, good_md)
            good_errors: list[str] = []
            verify_lesson_code_block_governance(lesson, good_md, good_blocks, root, good_errors)
            self.assertFalse(any("tautological E0599" in e for e in good_errors), good_errors)

    def test_toml_block_exceeding_explicit_cap_is_flagged_and_default_allows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "01-sample.md"
            lesson.parent.mkdir(parents=True)
            toml_lines = "\n".join(f'k{i} = "v{i}"' for i in range(16))
            md = f"# درس\n\n```toml\n{toml_lines}\n```\n"
            lesson.write_text(md, encoding="utf-8")
            default_errors: list[str] = []
            verify_core_snippet_line_cap(lesson, md, root, default_errors)
            self.assertEqual(default_errors, [])

            explicit_errors: list[str] = []
            verify_core_snippet_line_cap(lesson, md, root, explicit_errors, max_non_empty_lines=15)
            self.assertTrue(any("TOML block has 16 lines" in e for e in explicit_errors), explicit_errors)

    def test_duplicate_pub_mod_in_challenge_solution_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain-and-abstractions" / "06-sample.md"
            lesson.parent.mkdir(parents=True)
            md = (
                "# درس\n\n"
                "## تحدي عملي\n\n"
                "<details><summary>الحل</summary>\n\n"
                "```rust\n"
                "pub mod vault { pub struct Key; }\n"
                "```\n\n"
                "```rust\n"
                "pub mod vault { pub struct Token; }\n"
                "```\n\n"
                "</details>\n"
            )
            lesson.write_text(md, encoding="utf-8")
            errors: list[str] = []
            verify_no_duplicate_pub_mod_in_challenge_solution(lesson, md, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("challenge-duplicate-pub-mod lint", errors[0])

    def test_discarded_audit_log_wired_through_python_security_guard(self) -> None:
        errors: list[str] = []
        verify_level11_security_code_guardrails(
            'async fn handler(st: &State) { let _ = st.append_audit_log("ok").await; }\n',
            "examples/demo/src/lib.rs:1",
            errors,
            skip_cfg_test=True,
        )
        self.assertTrue(any("audit-log-discard lint" in e for e in errors), errors)

class Wave50FailClosedClockGuardTests(unittest.TestCase):
    def test_flags_duration_since_unix_epoch_unwrap_or_default_in_examples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            clock_rs = root / "examples" / "demo-crate" / "src" / "clock.rs"
            clock_rs.parent.mkdir(parents=True)
            clock_rs.write_text(
                "use std::time::{SystemTime, UNIX_EPOCH};\n"
                "pub fn bad_now_ms() -> u64 {\n"
                "    SystemTime::now()\n"
                "        .duration_since(UNIX_EPOCH)\n"
                "        .unwrap_or_default()\n"
                "        .as_millis() as u64\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, errors)
            self.assertTrue(
                any(
                    "demo-crate/src/clock.rs" in e
                    and "fail-closed-clock-guard" in e
                    and "UNIX_EPOCH" in e
                    for e in errors
                ),
                f"expected UNIX_EPOCH fail-open lint error, got: {errors}",
            )

    def test_flags_unchecked_instant_add_in_durable_queue_and_wal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wal_rs = root / "examples" / "level-04-tokio" / "src" / "durable_queue" / "wal.rs"
            wal_rs.parent.mkdir(parents=True)
            wal_rs.write_text(
                "use std::time::Duration;\n"
                "use tokio::time::Instant;\n"
                "pub fn epoch_ms_to_instant(target_ms: u64, now_instant: Instant, now_ms: u64) -> Instant {\n"
                "    if target_ms > now_ms {\n"
                "        now_instant + Duration::from_millis(target_ms - now_ms)\n"
                "    } else {\n"
                "        now_instant\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            state_rs = root / "examples" / "level-04-tokio" / "src" / "durable_queue" / "state.rs"
            state_rs.write_text(
                "use std::time::Duration;\n"
                "use tokio::time::Instant;\n"
                "pub fn lease_end(now: Instant, lease_duration: Duration) -> Instant {\n"
                "    now + lease_duration\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, errors)
            self.assertTrue(
                any("wal.rs" in e and "Instant + Duration" in e for e in errors),
                f"expected unchecked Instant + Duration error for wal.rs, got: {errors}",
            )
            self.assertTrue(
                any("wal.rs" in e and "epoch_ms_to_instant" in e for e in errors),
                f"expected legacy epoch_ms_to_instant error for wal.rs, got: {errors}",
            )
            self.assertTrue(
                any("state.rs" in e and "Instant + Duration" in e for e in errors),
                f"expected unchecked Instant + Duration error for state.rs, got: {errors}",
            )

    def test_ignores_cfg_test_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wal_rs = root / "examples" / "level-04-tokio" / "src" / "durable_queue" / "wal.rs"
            wal_rs.parent.mkdir(parents=True)
            wal_rs.write_text(
                "use std::time::{Duration, SystemTime, UNIX_EPOCH};\n"
                "use tokio::time::Instant;\n"
                "// Never do: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()\n"
                "// Never do: now_instant + Duration::from_millis(10)\n"
                "pub fn try_now_epoch_ms() -> Result<u64, ()> {\n"
                "    let millis = SystemTime::now()\n"
                "        .duration_since(UNIX_EPOCH)\n"
                "        .map_err(|_| ())?\n"
                "        .as_millis();\n"
                "    u64::try_from(millis).map_err(|_| ())\n"
                "}\n"
                "pub fn try_epoch_ms_to_instant(target_ms: u64, now_instant: Instant, now_ms: u64) -> Result<Instant, ()> {\n"
                "    if target_ms <= now_ms { return Ok(now_instant); }\n"
                "    now_instant.checked_add(Duration::from_millis(target_ms - now_ms)).ok_or(())\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn test_only_helpers() {\n"
                "        let _ = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();\n"
                "        let _ = Instant::now() + Duration::from_millis(5);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, errors)
            self.assertEqual(errors, [])

    def test_flags_try_epoch_ms_to_instant_missing_checked_add(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wal_rs = root / "examples" / "level-04-tokio" / "src" / "durable_queue" / "wal.rs"
            wal_rs.parent.mkdir(parents=True)
            wal_rs.write_text(
                "use std::time::{SystemTime, UNIX_EPOCH};\n"
                "use tokio::time::Instant;\n"
                "pub fn try_now_epoch_ms() -> Result<u64, ()> {\n"
                "    let millis = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| ())?.as_millis();\n"
                "    u64::try_from(millis).map_err(|_| ())\n"
                "}\n"
                "pub fn try_epoch_ms_to_instant(_target_ms: u64, now_instant: Instant, _now_ms: u64) -> Result<Instant, ()> {\n"
                "    Ok(now_instant)\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, errors)
            self.assertTrue(
                any("try_epoch_ms_to_instant" in e and "checked_add" in e for e in errors),
                f"expected missing checked_add error, got: {errors}",
            )

    def test_flags_saturating_and_wrapping_add_on_monotonic_counters_in_examples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_rs = root / "examples" / "demo-crate" / "src" / "counters.rs"
            bad_rs.parent.mkdir(parents=True)
            bad_rs.write_text(
                "pub fn bad(s: &mut S) {\n"
                "    s.wal_seq = s.wal_seq.saturating_add(1);\n"
                "    s.next_lease_token = s.next_lease_token.wrapping_add(1);\n"
                "    s.ack_seq = s.ack_seq.saturating_add(1);\n"
                "    s.next_seq = s.next_seq.wrapping_add(1);\n"
                "    s.current_term = u64::saturating_add(s.current_term, 1);\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn ignored(s: &mut S) { s.wal_seq = s.wal_seq.wrapping_add(1); }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, errors)
            self.assertEqual(len(errors), 5, f"expected 5 counter violations, got: {errors}")
            for name in ("wal_seq", "next_lease_token", "ack_seq", "next_seq", "current_term"):
                self.assertTrue(any(name in e for e in errors), f"missing {name} in {errors}")

            bad_rs.write_text(
                "pub fn ok(s: &mut S) -> Result<u64, ()> {\n"
                "    let _ = s.retry_count.saturating_add(1);\n"
                "    s.wal_seq.try_next().map_err(|_| ())\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn ignored(s: &mut S) { s.next_seq = s.next_seq.wrapping_add(1); }\n"
                "}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_wired_into_repo_phase_and_scoped_level_phase(self) -> None:
        from verifier.cli import repo_phase, scoped_level_phase

        repo_src = pathlib.Path(repo_phase.__file__).read_text(encoding="utf-8")
        scoped_src = pathlib.Path(scoped_level_phase.__file__).read_text(encoding="utf-8")
        self.assertIn("verify_fail_closed_clock_and_instant_guard(", repo_src)
        self.assertIn("verify_fail_closed_clock_and_instant_guard(", scoped_src)

    def test_meta_lint_rejects_unwired_security_checks_export_until_called_in_cli(self) -> None:
        from verifier.meta_lint import verify_verifier_meta_lint

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sec_dir = root / "scripts" / "verifier" / "security_checks"
            cli_dir = root / "scripts" / "verifier" / "cli"
            sec_dir.mkdir(parents=True)
            cli_dir.mkdir(parents=True)
            (sec_dir / "demo_guard.py").write_text(
                "def verify_demo_unwired_guard(root, errors) -> None:\n    pass\n",
                encoding="utf-8",
            )
            (sec_dir / "__init__.py").write_text(
                "from .demo_guard import verify_demo_unwired_guard\n"
                "__all__ = ['verify_demo_unwired_guard']\n",
                encoding="utf-8",
            )
            (cli_dir / "repo_phase.py").write_text(
                "def run_repo_phase() -> None:\n    pass\n",
                encoding="utf-8",
            )
            (root / "scripts" / "runner.py").write_text(
                "from verifier.cli.repo_phase import run_repo_phase\n"
                "run_repo_phase()\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            self.assertTrue(
                any("verify_demo_unwired_guard" in e and "zero production call sites" in e for e in errors),
                f"Expected unwired security guard meta-lint error, got: {errors}",
            )

            (cli_dir / "repo_phase.py").write_text(
                "from verifier.security_checks import verify_demo_unwired_guard\n"
                "def run_repo_phase() -> None:\n"
                "    verify_demo_unwired_guard(None, [])\n",
                encoding="utf-8",
            )
            errors_wired: list[str] = []
            verify_verifier_meta_lint(root, errors_wired)
            self.assertFalse(
                any("verify_demo_unwired_guard" in e for e in errors_wired),
                f"Expected wired security guard to pass meta-lint, got: {errors_wired}",
            )

class ExGuardAuditHygieneFastTests(unittest.TestCase):
    def test_guard_stack_hygiene_rejects_cfg_test_in_ex_guard_audit_src(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cargo_toml = root / "exercises" / "ex-guard-audit" / "Cargo.toml"
            cargo_toml.parent.mkdir(parents=True, exist_ok=True)
            cargo_toml.write_text(
                '[package]\nname = "ex-guard-audit"\nversion = "0.1.0"\n\n'
                "[lib]\ntest = false\n\n"
                '[[bin]]\nname = "ex-guard-audit"\npath = "src/bin/ex_guard_audit.rs"\ntest = false\n',
                encoding="utf-8",
            )
            lib_src = root / "exercises" / "ex-guard-audit" / "src" / "sample.rs"
            bin_src = root / "exercises" / "ex-guard-audit" / "src" / "bin" / "ex_guard_audit" / "reg.rs"
            doc_only = root / "exercises" / "ex-guard-audit" / "src" / "doc_only.rs"
            for path in (lib_src, bin_src, doc_only):
                path.parent.mkdir(parents=True, exist_ok=True)

            lib_src.write_text(
                "pub fn ok() {}\n\n#[cfg(test)]\nmod dead_lib_tests {\n    #[test]\n    fn dead() {}\n}\n",
                encoding="utf-8",
            )
            bin_src.write_text(
                "pub fn ok() {}\n\n#[cfg(test)]\nmod dead_bin_tests {\n    #[test]\n    fn dead() {}\n}\n",
                encoding="utf-8",
            )
            doc_only.write_text(
                "//! Mentions `#[cfg(test)]` only in documentation.\npub fn ok() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any("exercises/ex-guard-audit/src/sample.rs:3:" in e and "#[cfg(test)]" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-guard-audit/src/bin/ex_guard_audit/reg.rs:3:" in e
                    and "#[cfg(test)]" in e
                    for e in errors
                ),
                errors,
            )

    def test_guard_stack_hygiene_allows_cfg_test_when_cargo_enables_harness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cargo_toml = root / "exercises" / "ex-guard-audit" / "Cargo.toml"
            cargo_toml.parent.mkdir(parents=True, exist_ok=True)
            cargo_toml.write_text(
                '[package]\nname = "ex-guard-audit"\nversion = "0.1.0"\n\n'
                "[lib]\ntest = true\n\n"
                '[[bin]]\nname = "ex-guard-audit"\npath = "src/bin/ex_guard_audit.rs"\ntest = true\n',
                encoding="utf-8",
            )
            lib_src = root / "exercises" / "ex-guard-audit" / "src" / "sample.rs"
            lib_src.parent.mkdir(parents=True, exist_ok=True)
            lib_src.write_text(
                "#[cfg(test)]\nmod active_tests {\n    #[test]\n    fn ok() {}\n}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(errors, [])

    def test_guard_stack_hygiene_rejects_cfg_test_in_ex_guard_kit_and_synthetic_crates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            kit_toml = root / "exercises" / "ex-guard-kit" / "Cargo.toml"
            kit_src = root / "exercises" / "ex-guard-kit" / "src" / "presets.rs"
            synth_lib_toml = root / "exercises" / "ex-synthetic-lib" / "Cargo.toml"
            synth_lib_src = root / "exercises" / "ex-synthetic-lib" / "src" / "lib.rs"
            synth_bin_toml = root / "exercises" / "ex-synthetic-bin" / "Cargo.toml"
            synth_bin_src = root / "exercises" / "ex-synthetic-bin" / "src" / "main.rs"
            omitted_toml = root / "exercises" / "ex-default-tests" / "Cargo.toml"
            omitted_src = root / "exercises" / "ex-default-tests" / "src" / "lib.rs"

            for path in (
                kit_src,
                synth_lib_src,
                synth_bin_src,
                omitted_src,
            ):
                path.parent.mkdir(parents=True, exist_ok=True)

            kit_toml.write_text(
                '[package]\nname = "ex-guard-kit"\nversion = "0.1.0"\n\n[lib]\ntest = false\n',
                encoding="utf-8",
            )
            kit_src.write_text(
                "pub fn ok() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn dead() {}\n}\n",
                encoding="utf-8",
            )
            synth_lib_toml.write_text(
                '[package]\nname = "ex-synthetic-lib"\nversion = "0.1.0"\n\n[lib]\ntest = false\n',
                encoding="utf-8",
            )
            synth_lib_src.write_text(
                'pub fn ok() {}\n\n#[cfg(all(test, feature = "extra"))]\nmod dead_tests {\n    #[test]\n    fn dead() {}\n}\n',
                encoding="utf-8",
            )
            synth_bin_toml.write_text(
                '[package]\nname = "ex-synthetic-bin"\nversion = "0.1.0"\n\n'
                '[[bin]]\nname = "ex-synthetic-bin"\npath = "src/main.rs"\ntest = false\n',
                encoding="utf-8",
            )
            synth_bin_src.write_text(
                "fn main() {}\n\n#[cfg(test)]\nmod bin_tests {\n    #[test]\n    fn dead() {}\n}\n",
                encoding="utf-8",
            )
            omitted_toml.write_text(
                '[package]\nname = "ex-default-tests"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            omitted_src.write_text(
                "pub fn ok() {}\n\n#[cfg(test)]\nmod active_tests {\n    #[test]\n    fn ok_test() {}\n}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(
                any(
                    "exercises/ex-guard-kit/src/presets.rs:3:" in e
                    and "`exercises/ex-guard-kit/src/`" in e
                    and "`exercises/ex-guard-kit/Cargo.toml`" in e
                    and "`exercises/ex-guard-kit/tests/`" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-synthetic-lib/src/lib.rs:3:" in e
                    and "`exercises/ex-synthetic-lib/src/`" in e
                    and "`exercises/ex-synthetic-lib/Cargo.toml`" in e
                    and "`exercises/ex-synthetic-lib/tests/`" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-synthetic-bin/src/main.rs:3:" in e
                    and "`exercises/ex-synthetic-bin/src/`" in e
                    and "`exercises/ex-synthetic-bin/Cargo.toml`" in e
                    and "`exercises/ex-synthetic-bin/tests/`" in e
                    for e in errors
                ),
                errors,
            )
            self.assertFalse(
                any("ex-default-tests" in e for e in errors),
                errors,
            )

    def test_primitives_boilerplate_audit_skips_cfg_test_and_flags_impl_items(self) -> None:
        cfg_only = (
            "#[cfg(test)]\n"
            "mod tests {\n"
            '    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";\n'
            "    fn hex_nibble(_b: u8) -> Option<u8> { None }\n"
            "}\n"
        )
        prod_findings = audit_ast_checks_via_audit(
            cfg_only,
            ("primitives_boilerplate",),
            skip_cfg_test=True,
        )
        self.assertEqual(prod_findings, [])

        all_findings = audit_ast_checks_via_audit(
            cfg_only,
            ("primitives_boilerplate",),
            skip_cfg_test=False,
        )
        self.assertEqual(
            [f.get("kind") for f in all_findings],
            ["hand_rolled_hex_table", "hand_rolled_hex_nibble"],
        )

        impl_src = (
            "struct H;\n"
            "impl H {\n"
            '    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";\n'
            "    fn hex_nibble(_b: u8) -> Option<u8> { None }\n"
            "}\n"
        )
        impl_findings = audit_ast_checks_via_audit(
            impl_src,
            ("primitives_boilerplate",),
            skip_cfg_test=True,
        )
        self.assertEqual(
            [f.get("kind") for f in impl_findings],
            ["hand_rolled_hex_table", "hand_rolled_hex_nibble"],
        )

    def test_primitives_boilerplate_guard_fails_closed_on_parse_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            broken = root / "examples" / "demo" / "src" / "broken.rs"
            broken.parent.mkdir(parents=True, exist_ok=True)
            broken.write_text(
                'const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";\nfn broken( {\n',
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitives_boilerplate_guard(root, errors)
            self.assertTrue(
                any("broken.rs" in e and "parse_error" in e for e in errors),
                errors,
            )

    def test_generic_zeroize_on_drop_guard_fails_closed_on_parse_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            broken = root / "examples" / "demo" / "src" / "broken_zeroize.rs"
            broken.parent.mkdir(parents=True, exist_ok=True)
            broken.write_text(
                "impl<T> ZeroizeOnDrop for Store<T> {\n    fn broken( {\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            _check_unconditional_generic_store_zeroize_on_drop(root, errors)
            self.assertTrue(
                any("broken_zeroize.rs" in e and "parse_error" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
