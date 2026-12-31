"""Consolidated security_checks verifier tests (test_security_checks_22.py).

Consolidated from: test_wave36b_verifier_hardening.py, test_wave46_level06_exercise_guards.py
"""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import verify_local_gate

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course
from verifier.cargo_checks.capstone_parity import verify_mini_cms_starter_parity
from verifier.cargo_checks.ci_example_parity import verify_ci_example_parity
from verifier.cargo_checks.ci_shared_crate import verify_ci_shared_crate_parity
from verifier.cargo_checks.exercise_clippy_matrix import build_exercises_clippy_matrix_commands
from verifier.exercise_checks.starter_tests_fail import verify_untested_public_todo_starter_apis
from verifier.markdown_checks.curriculum_pedagogy import verify_readme_no_obsolete_line_cap
from verifier.markdown_checks.level06_snippet_security import verify_level06_snippet_security_guards
from verifier.security_checks.preauth_error_zero import (
    verify_policy_struct_encapsulation_guardrails,
    verify_rust_file_security_drift_guardrails,
)
from verifier.security_checks import verify_level06_crate_hygiene


def _check_l06(filename: str, text: str) -> list[str]:
    root = pathlib.Path("/tmp/fake-wave36b-repo")
    md_path = root / "level-06-web-and-application-security" / filename
    errors: list[str] = []
    verify_level06_snippet_security_guards(
        md_path, text, root, errors,
        rel_posix=f"level-06-web-and-application-security/{filename}",
    )
    return errors

class TestWave36BLocalGateAndCIParity(unittest.TestCase):
    def test_verify_lessons_and_local_gate_externs_workspace_and_miri_flags(self) -> None:
        wf_text = (REPO_ROOT / ".github" / "workflows" / "verify-lessons.yml").read_text(encoding="utf-8")
        self.assertIn("--manifest-path tools/rl-snippet-externs/Cargo.toml --workspace", wf_text)

        cargo_steps = {
            s.name: s for s in verify_local_gate.build_gate_steps(python_exe=sys.executable, include_cargo=True)
        }
        self.assertIn("--all", cargo_steps["cargo-rl-snippet-externs-fmt"].cmd)
        self.assertIn("--workspace", cargo_steps["cargo-rl-snippet-externs-check"].cmd)
        self.assertIn("--workspace", cargo_steps["cargo-rl-snippet-externs-clippy"].cmd)

        miri_only = [
            s for s in verify_local_gate.build_gate_steps(python_exe=sys.executable, include_miri=True)
            if s.name.startswith("miri-")
        ]
        self.assertEqual(len(miri_only), 14)
        full_ci = {
            s.name: s for s in verify_local_gate.build_gate_steps(python_exe=sys.executable, full_ci=True)
        }
        self.assertNotIn("cargo-exercises-ex-ast-core-default-clippy", full_ci)
        self.assertIn("miri-level-07-counting-allocator", full_ci)
        self.assertIn("miri-level-07-counting-allocator-tree-borrows", full_ci)

    def test_ci_example_and_shared_crate_parity_flags_stale_local_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text('[workspace]\nmembers = ["demo"]\n', encoding="utf-8")
            (root / "examples" / "demo" / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
            (root / "examples" / "demo" / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
            (root / "tools" / "rl-snippet-externs").mkdir(parents=True)
            (root / "tools" / "rl-snippet-externs" / "Cargo.toml").write_text('[workspace]\nmembers = []\n', encoding="utf-8")
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "verify-lessons.yml").write_text(
                "on:\n  workflow_dispatch:\njobs:\n  t:\n    steps:\n"
                "      - run: |\n"
                "          cargo run --locked --manifest-path examples/Cargo.toml -p demo\n"
                "          cargo test --locked --manifest-path examples/Cargo.toml --workspace\n"
                "          cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "          cargo clippy --locked --manifest-path examples/Cargo.toml --workspace --all-targets -- -D warnings\n"
                "          cargo check --locked --manifest-path tools/rl-snippet-externs/Cargo.toml --workspace\n",
                encoding="utf-8",
            )
            (root / "scripts").mkdir(parents=True)
            (root / "scripts" / "verify_local_gate.py").write_text(
                "import dataclasses\n"
                "@dataclasses.dataclass(frozen=True)\n"
                "class GateStep:\n"
                "    name: str\n"
                "    cmd: tuple[str, ...]\n"
                "    env: tuple[tuple[str, str], ...] = ()\n"
                "def build_gate_steps(*, python_exe='python3', full_ci=False):\n"
                "    return [GateStep('externs', ('cargo', 'check', '--manifest-path', 'tools/rl-snippet-externs/Cargo.toml'))]\n",
                encoding="utf-8",
            )
            ex_errs: list[str] = []
            verify_ci_example_parity(root, ex_errs)
            self.assertTrue(any("scripts/verify_local_gate.py" in e and "-p demo" in e for e in ex_errs), ex_errs)

            sh_errs: list[str] = []
            verify_ci_shared_crate_parity(root, sh_errs)
            self.assertTrue(any("scripts/verify_local_gate.py" in e and "--workspace" in e for e in sh_errs), sh_errs)

class TestWave36BScopedParityAndBypasses(unittest.TestCase):
    def test_scoped_exercises_clippy_matrix_filters_crates(self) -> None:
        cmds = build_exercises_clippy_matrix_commands(REPO_ROOT, scoped_crates={"ex-06-web-security"})
        self.assertTrue(cmds)
        self.assertTrue(all("ex-06-web-security" in cmd for _, cmd in cmds), cmds)

    def test_exercises_clippy_matrix_dynamically_discovers_optional_feature_crates(self) -> None:
        cmds = build_exercises_clippy_matrix_commands(REPO_ROOT)
        labels = [label for label, _ in cmds]
        for expected in (
            "ex-ast-core (--no-default-features)",
            "ex-ast-core (--all-features)",
            "ex-guard-audit (--no-default-features)",
            "ex-guard-audit (--all-features)",
            "ex-guard-kit (--no-default-features)",
            "ex-guard-kit (--all-features)",
            "ex-03-errors-and-macros (--no-default-features)",
            "ex-03-errors-and-macros (--all-features)",
        ):
            self.assertIn(expected, labels, f"Missing {expected} in {labels}")

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-99-future").mkdir(parents=True)
            (ex_dir / "ex-98-plain").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-99-future", "ex-98-plain"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-99-future" / "Cargo.toml").write_text(
                '[package]\nname = "ex-99-future"\nversion = "0.1.0"\n'
                '[features]\ndefault = []\nextra = []\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-98-plain" / "Cargo.toml").write_text(
                '[package]\nname = "ex-98-plain"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            syn_cmds = build_exercises_clippy_matrix_commands(root)
            syn_labels = [label for label, _ in syn_cmds]
            self.assertIn("ex-99-future (--no-default-features)", syn_labels)
            self.assertIn("ex-99-future (--all-features)", syn_labels)
            self.assertIn("ex-98-plain (default)", syn_labels)
            self.assertFalse(
                any("ex-98-plain" in l and "--" in l for l in syn_labels),
                syn_labels,
            )

    def test_l06_02b_bypasses_are_rejected(self) -> None:
        bad_delete = (
            "```rust\n"
            "// VerifiedPrincipal\n"
            'fn delete_deployment_safe(headers: HeaderMap) -> bool { headers.get("x-role").is_some() }\n'
            "```\n"
        )
        errs = _check_l06("02b-rbac-abac-rebac-and-policy-engines.md", bad_delete)
        self.assertTrue(any("delete_deployment_safe" in e for e in errs), errs)

        bad_second_export = (
            "```rust\n"
            "fn authorize_export(p: Policy) -> bool { true }\n"
            "fn authorize_export(bypass: bool) -> bool { bypass }\n"
            "```\n"
        )
        errs_exp = _check_l06("02b-rbac-abac-rebac-and-policy-engines.md", bad_second_export)
        self.assertTrue(any("authorize_export" in e for e in errs_exp), errs_exp)

        bad_bfs = (
            "```rust\n"
            "fn can_view_object(max_depth: usize) -> bool {\n"
            "    let _ = visited.contains(&1);\n"
            "    while let Some((n, depth)) = q.pop_front() {\n"
            "        if depth >= max_depth { return false; }\n"
            "    }\n"
            "    false\n"
            "}\n"
            "```\n"
        )
        errs_bfs = _check_l06("02b-rbac-abac-rebac-and-policy-engines.md", bad_bfs)
        self.assertTrue(any("can_view_object" in e for e in errs_bfs), errs_bfs)

    def test_l06_01_and_01c_bypasses_are_rejected(self) -> None:
        bad_otp = (
            "```rust\n"
            "impl OtpVerifier { fn check(&self, provided: &[u8]) -> bool { self.code == provided } }\n"
            "```\n"
        )
        errs_otp = _check_l06("01-authentication-identity-and-ato.md", bad_otp)
        self.assertTrue(any("constant-time" in e for e in errs_otp), errs_otp)

        bad_rot_plain_eq = (
            "```rust\n"
            "fn ok_part(s: &str) -> bool { s.bytes().all(|b| matches!(b, 0x21..=0x7E if !b\"\\\",:;\\\\\".contains(&b))) }\n"
            "fn rotate_or_revoke(stored: &[u8], provided: &[u8]) -> bool {\n"
            "    let _ = ok_part(\"a\"); let _ = digest(provided);\n"
            "    if stored == provided { return true; }\n"
            "    false\n"
            "}\n"
            "```\n"
        )
        errs_rot = _check_l06("01c-account-recovery-and-enterprise-identity.md", bad_rot_plain_eq)
        self.assertTrue(any("rotate_or_revoke" in e and "ConstantTimeEq" in e for e in errs_rot), errs_rot)

        bad_rot_comment_bypass = (
            "```rust\n"
            "// level_06_web_security::modern_auth::RememberMeStore\n"
            "fn rotate_or_revoke(s: &str) -> bool { !s.is_empty() }\n"
            "```\n"
        )
        errs_bypass = _check_l06("01c-account-recovery-and-enterprise-identity.md", bad_rot_comment_bypass)
        self.assertTrue(any("ok_part" in e for e in errs_bypass), errs_bypass)

    def test_rebac_check_access_and_web_security_demo_rust_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rebac_rs = root / "examples" / "level-06-web-security" / "src" / "policy" / "rebac.rs"
            rebac_rs.parent.mkdir(parents=True)
            bad_rebac = (
                "impl RebacGraph {\n"
                "    pub fn check_access(&self, max_depth: usize) -> Result<bool, RebacError> {\n"
                "        while let Some((cur, depth)) = queue.pop_front() {\n"
                "            for next_group in neighbors {\n"
                "                if depth >= effective_max_depth { return Err(RebacError::MaxDepthExceeded); }\n"
                "                if principal_depths.contains_key(next_group) { continue; }\n"
                "            }\n"
                "        }\n"
                "        Ok(false)\n"
                "    }\n"
                "}\n"
            )
            rebac_rs.write_text(bad_rebac, encoding="utf-8")
            errs_rebac: list[str] = []
            verify_rust_file_security_drift_guardrails(rebac_rs, bad_rebac, root, errs_rebac)
            self.assertTrue(any("RebacGraph::check_access" in e for e in errs_rebac), errs_rebac)

            good_entry_rebac = (
                "impl RebacGraph {\n"
                "    pub fn check_access(&self, max_depth: usize) -> Result<bool, RebacError> {\n"
                "        while let Some((cur, depth)) = queue.pop_front() {\n"
                "            for &next_group in neighbors {\n"
                "                match principal_depths.entry(next_group) {\n"
                "                    Entry::Occupied(_) => continue,\n"
                "                    Entry::Vacant(slot) => {\n"
                "                        if depth >= effective_max_depth { continue; }\n"
                "                        slot.insert(depth + 1);\n"
                "                    }\n"
                "                }\n"
                "            }\n"
                "        }\n"
                "        Ok(false)\n"
                "    }\n"
                "}\n"
            )
            rebac_rs.write_text(good_entry_rebac, encoding="utf-8")
            errs_good_entry: list[str] = []
            verify_rust_file_security_drift_guardrails(rebac_rs, good_entry_rebac, root, errs_good_entry)
            self.assertFalse(any("RebacGraph::check_access" in e for e in errs_good_entry), errs_good_entry)

            bad_entry_rebac = (
                "impl RebacGraph {\n"
                "    pub fn check_access(&self, max_depth: usize) -> Result<bool, RebacError> {\n"
                "        while let Some((cur, depth)) = queue.pop_front() {\n"
                "            for &next_group in neighbors {\n"
                "                if depth >= effective_max_depth { return Err(RebacError::MaxDepthExceeded); }\n"
                "                if let Entry::Vacant(slot) = principal_depths.entry(next_group) { slot.insert(depth + 1); }\n"
                "            }\n"
                "        }\n"
                "        Ok(false)\n"
                "    }\n"
                "}\n"
            )
            rebac_rs.write_text(bad_entry_rebac, encoding="utf-8")
            errs_bad_entry: list[str] = []
            verify_rust_file_security_drift_guardrails(rebac_rs, bad_entry_rebac, root, errs_bad_entry)
            self.assertTrue(any("RebacGraph::check_access" in e for e in errs_bad_entry), errs_bad_entry)

            demo_rs = root / "examples" / "level-06-web-security" / "examples" / "web_security_demo.rs"
            demo_rs.parent.mkdir(parents=True)
            demo_src = (
                "pub struct DemoPolicy { pub allow: bool }\n"
                "pub enum DemoAuthError { Bad(String) }\n"
                "fn run() { let _ = Some(1).expect(\"boom\"); }\n"
            )
            demo_rs.write_text(demo_src, encoding="utf-8")
            errs_enc: list[str] = []
            verify_policy_struct_encapsulation_guardrails(
                demo_src, "examples/level-06-web-security/examples/web_security_demo.rs", errs_enc
            )
            self.assertTrue(any("DemoPolicy" in e for e in errs_enc), errs_enc)

            errs_demo: list[str] = []
            verify_rust_file_security_drift_guardrails(demo_rs, demo_src, root, errs_demo)
            self.assertTrue(any("examples-no-prod-expect" in e for e in errs_demo), errs_demo)
            self.assertTrue(any("DemoAuthError" in e for e in errs_demo), errs_demo)

    def test_drill_stub_rejection_fail_closed_prebuild_empty_output_and_scoped(self) -> None:
        from verifier.cli.scoped_level_phase import _run_scoped_drill_stub_rejection

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-05-sample"
            (crate_dir / "drills").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text('[workspace]\nmembers = ["ex-05-sample"]\n', encoding="utf-8")
            (crate_dir / "Cargo.toml").write_text('[package]\nname = "ex-05-sample"\n', encoding="utf-8")
            (crate_dir / "drills" / "01_bin.rs").write_text("fn main() { panic!(); }\n", encoding="utf-8")

            def fake_prebuild_fail(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(cmd, returncode=101, stdout="", stderr="lockfile drift")

            errs_pre: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_prebuild_fail):
                verify_course.verify_drill_stub_rejection(root, errs_pre)
            self.assertEqual(len(errs_pre), 1)
            self.assertIn("pre-building test binaries", errs_pre[0])

            def fake_no_bracketed(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                if "--no-run" in cmd:
                    return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")
                return subprocess.CompletedProcess(cmd, returncode=101, stdout="", stderr="compile error")

            errs_unparsed: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_no_bracketed):
                verify_course.verify_drill_stub_rejection(root, errs_unparsed)
            self.assertEqual(len(errs_unparsed), 1)
            self.assertIn("fail-closed", errs_unparsed[0])

            errs_scoped: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_no_bracketed):
                _run_scoped_drill_stub_rejection(root, [crate_dir], errs_scoped)
            self.assertEqual(len(errs_scoped), 1)
            self.assertIn("fail-closed", errs_scoped[0])

class TestWave36BWorkstream3Guards(unittest.TestCase):
    def test_readme_no_obsolete_line_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "README.md"
            bad = "كل مقتطف تعليمي يجب أن يبقى <= 15 سطرًا فقط.\n"
            readme.write_text(bad, encoding="utf-8")
            errs: list[str] = []
            verify_readme_no_obsolete_line_cap(readme, bad, root, errs)
            self.assertEqual(len(errs), 1)
            self.assertIn("readme-line-cap lint", errs[0])

            good = "كل مقتطف تعليمي يجب أن يبقى <= 40 سطرًا.\n```md\n<= 15 lines\n```\n"
            errs_ok: list[str] = []
            verify_readme_no_obsolete_line_cap(readme, good, root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_mini_cms_starter_rejects_stale_keyed_ttl_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for base in ("mini-cms", "mini-cms-reference"):
                (root / "capstones" / base / "src" / "routes").mkdir(parents=True)
                (root / "capstones" / base / "tests").mkdir(parents=True)
                (root / "capstones" / base / "src" / "routes" / "mod.rs").write_text(
                    "pub use crate::auth::UNKNOWN_LOGIN_ACTOR_ID;\n", encoding="utf-8"
                )
            (root / "capstones" / "mini-cms" / "src" / "security.rs").write_text(
                "// TODO: wrap KeyedTtlStore\n", encoding="utf-8"
            )
            errs: list[str] = []
            verify_mini_cms_starter_parity(root, errs)
            self.assertTrue(any("KeyedTtlStore" in e for e in errs), errs)

    def test_starter_todo_doc_link_does_not_exempt_untested_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex = root / "exercises" / "ex-06-sample"
            (ex / "src").mkdir(parents=True)
            (ex / "tests").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text('[workspace]\nmembers = ["ex-06-sample"]\n', encoding="utf-8")
            (ex / "Cargo.toml").write_text('[package]\nname = "ex-06-sample"\n', encoding="utf-8")
            (ex / "src" / "lib.rs").write_text(
                "/// See [`untested_api`] for details.\n"
                "pub fn untested_api() -> bool { todo!() }\n",
                encoding="utf-8",
            )
            (ex / "tests" / "basic.rs").write_text("#[test]\nfn ok() { assert!(true); }\n", encoding="utf-8")
            errs: list[str] = []
            verify_untested_public_todo_starter_apis(root, errs)
            self.assertTrue(any("untested_api" in e for e in errs), errs)

    def test_l06_wave36_lesson_and_readme_guards(self) -> None:
        errs_05c = _check_l06(
            "05c-routing-webhooks-and-graphql-security.md",
            "```rust\nfn decode_percent_once(s: &str) -> Option<u8> { u8::from_str_radix(s, 16).ok() }\n```\n",
        )
        self.assertTrue(any("is_ascii_hexdigit" in e for e in errs_05c), errs_05c)

        errs_01b = _check_l06(
            "01b-passkeys-argon2id-and-mfa-hardening.md",
            "```rust\nfn hash_password_argon2id(p: &str, pepper_key: &[u8]) -> String { Some(p).expect(\"x\").into() }\n```\n",
        )
        self.assertTrue(any(".expect(" in e for e in errs_01b), errs_01b)
        self.assertTrue(any("pepper_key.len() < 32" in e for e in errs_01b), errs_01b)

        errs_02b = _check_l06(
            "02b-rbac-abac-rebac-and-policy-engines.md",
            "```rust\nimpl FromRequestParts<S> for VerifiedPrincipal {\n"
            "    async fn from_request_parts(p: &mut Parts, s: &S) -> Result<Self, StatusCode> {\n"
            "        let user_id: u64 = 1; Ok(Self { user_id })\n"
            "    }\n}\n```\n",
        )
        self.assertTrue(any("user_id == 0" in e for e in errs_02b), errs_02b)

        errs_06 = _check_l06(
            "06-infrastructure-dos-and-patch-bypass.md",
            "##\n\nاستخدم `ConcurrencyLimitLayer` هنا.\n",
        )
        self.assertTrue(any("empty `##`" in e for e in errs_06), errs_06)
        self.assertTrue(any("GlobalConcurrencyLimitLayer" in e for e in errs_06), errs_06)

        errs_readme = _check_l06("README.md", "يحتوي المختبر على 27 تمرينًا.\n")
        self.assertTrue(any("stale `27`" in e for e in errs_readme), errs_readme)

    def test_l06_appendix_otp_ne_partial_eq_as_str_and_ok_err_discards(self) -> None:
        from verifier.markdown_checks.level06_appendix_guards import (
            _has_raw_otp_eq,
            validate_upload_uses_sof_result,
        )

        for bad_otp in (
            "impl Otp { fn check(&self, p: &[u8]) -> bool { !self.code.ne(p) } }",
            "impl Otp { fn check(&self, p: &[u8]) -> bool { PartialEq::eq(&self.code, p) } }",
            "impl Otp { fn check(&self, p: &[u8]) -> bool { std::cmp::PartialEq::ne(p, &self.code) } }",
            "impl Otp { fn check(&self, p: &str) -> bool { self.code.as_str() == p } }",
            "impl Otp { fn check(&self, p: &str) -> bool { p.as_str().eq(expected_otp.as_str()) } }",
        ):
            self.assertTrue(_has_raw_otp_eq(bad_otp), bad_otp)

        for safe_otp in (
            "impl Otp { fn check(&self) -> bool { self.ready == true } }",
            "impl Otp { fn check(&self) -> bool { self.attempts != 0 } }",
            "impl Otp { fn check(&self, p: &[u8]) -> bool { self.code.ct_eq(p).into() } }",
        ):
            self.assertFalse(_has_raw_otp_eq(safe_otp), safe_otp)

        for bad_sof in (
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { let dims = jpeg_sof_dims(b); dims.ok(); Ok((1, 1)) }",
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { let dims = jpeg_sof_dims(b); dims.err(); Ok((1, 1)) }",
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { jpeg_sof_dims(b).err(); Ok((1, 1)) }",
        ):
            self.assertFalse(validate_upload_uses_sof_result(bad_sof), bad_sof)

class Wave46Level06ExerciseGuardsTests(unittest.TestCase):
    def test_rejects_64bit_auth_digest_in_ex06_modern_auth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)
            (modern_auth / "session_oauth.rs").write_text(
                "pub(super) struct RememberMeRecord {\n"
                "    pub(super) user_id: u64,\n"
                "    pub(super) validator_hash: [u8; 8],\n"
                "}\n",
                encoding="utf-8",
            )
            (modern_auth.parent / "modern_auth.rs").write_text(
                "pub(super) fn lab_hash_validator(_v: &str) -> [u8; 8] { [0; 8] }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("session_oauth.rs:3" in e and "[u8; 8]" in e for e in errors), errors)
            self.assertTrue(any("modern_auth.rs:1" in e and "[u8; 8]" in e for e in errors), errors)

    def test_rejects_unbounded_hashmap_hashset_and_adhoc_zeroize_in_ex06(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)
            (modern_auth / "session_oauth.rs").write_text(
                "fn zeroize(_s: &mut String) {}\n"
                "pub struct RememberMeStore {\n"
                "    records: HashMap<String, RememberMeRecord>,\n"
                "}\n",
                encoding="utf-8",
            )
            (modern_auth / "scoped_token.rs").write_text(
                "pub struct RecoveryService {\n"
                "    used_tokens: HashSet<String>,\n"
                "    active_email_verifies: HashMap<u64, String>,\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(any("session_oauth.rs:1" in e and "fn zeroize" in e for e in errors), errors)
            self.assertTrue(any("session_oauth.rs:3" in e and "MonotonicKeyedTtlStore" in e for e in errors), errors)
            self.assertTrue(any("scoped_token.rs:2" in e and "MonotonicKeyedTtlStore" in e for e in errors), errors)
            self.assertTrue(any("scoped_token.rs:3" in e and "MonotonicKeyedTtlStore" in e for e in errors), errors)

    def test_allows_hardened_primitives_and_ignores_cfg_test_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)
            (modern_auth / "session_oauth.rs").write_text(
                "// Previously used [u8; 8] and HashMap<String, RememberMeRecord>\n"
                "pub struct RememberMeRecord {\n"
                "    pub(super) validator_hash: CtDigest32,\n"
                "}\n"
                "pub struct RememberMeStore {\n"
                "    records: MonotonicKeyedTtlStore<RememberMeSelectorDomain, RememberMeRecord>,\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn _helper() { let _m: HashMap<String, [u8; 8]> = HashMap::new(); }\n"
                "}\n",
                encoding="utf-8",
            )
            (modern_auth / "scoped_token.rs").write_text(
                "pub struct ScopedToken<S> { token_id: SecretString, _s: PhantomData<S> }\n"
                "pub struct RecoveryService {\n"
                "    used_tokens: MonotonicKeyedTtlStore<RecoveryUsedTokenDomain, Zeroizing<()>>,\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(errors, [])

    def test_fails_closed_when_ex06_hardened_files_missing_in_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "exercises").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text('[workspace]\nmembers = []\n', encoding="utf-8")
            (root / "exercises" / "ex-06-web-security" / "src" / "modern_auth").mkdir(parents=True)

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(any("session_oauth.rs" in e and "missing" in e for e in errors), errors)
            self.assertTrue(any("scoped_token.rs" in e and "missing" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
