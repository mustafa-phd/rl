#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 07)."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402


class Level05AntiSpoilerAndDrillHarnessRegressionTests(unittest.TestCase):
    """Verifier guardrails for embedded drill solutions, Lesson 5.3 auth decoupling,
    and maintainer-only regression checks for the 4 Level 5 compiler drills."""

    _REF_DRILL_01 = r"""
mod auth_gate {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait TokenState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Verified(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Verified {}
    impl TokenState for Unverified {}
    impl TokenState for Verified {}
    pub struct AuthToken<S: TokenState> { subject: String, jti: String, _state: PhantomData<fn() -> S> }
    impl AuthToken<Unverified> {
        pub fn from_raw(subject: &str, jti: &str) -> Self {
            Self { subject: subject.to_string(), jti: jti.to_string(), _state: PhantomData }
        }
        pub fn verify(self, revoked: &[&str]) -> Result<AuthToken<Verified>, &'static str> {
            if self.jti.trim().is_empty() || revoked.contains(&self.jti.as_str()) {
                return Err("token revoked");
            }
            Ok(AuthToken { subject: self.subject, jti: self.jti, _state: PhantomData })
        }
    }
    impl AuthToken<Verified> { pub fn subject(&self) -> &str { &self.subject } }
}
fn protected_billing_handler(token: &auth_gate::AuthToken<auth_gate::Verified>) -> String {
    format!("billing:{}", token.subject())
}
fn main() {
    let revoked = ["jti-stolen-99"];
    let raw = auth_gate::AuthToken::from_raw("svc-payments", "jti-live-01");
    let verified = raw.verify(&revoked).unwrap();
    let out = protected_billing_handler(&verified);
    assert_eq!(out, "billing:svc-payments");
    let stolen = auth_gate::AuthToken::from_raw("attacker", "jti-stolen-99");
    assert_eq!(stolen.verify(&revoked).err(), Some("token revoked"));
}
"""

    _REF_DRILL_02 = r"""
use std::sync::{Arc, Mutex};
struct AppState { in_flight: Arc<Mutex<usize>> }
fn mount_shared_state<S: Send + Sync + 'static>(state: S) -> S { state }
fn main() {
    let state = mount_shared_state(AppState { in_flight: Arc::new(Mutex::new(0)) });
    *state.in_flight.lock().unwrap() += 1;
    *state.in_flight.lock().unwrap() += 1;
    assert_eq!(*state.in_flight.lock().unwrap(), 2);
}
"""

    _REF_DRILL_03 = r"""
use std::cell::RefCell;

#[derive(Debug)]
struct IdempotencyLease<'a> {
    store: &'a MiniIdemStore,
    key: String,
    generation: u64,
    settled: bool,
}

impl IdempotencyLease<'_> {
    fn complete(mut self) {
        self.settled = true;
        if let Ok(mut completed) = self.store.completed.try_borrow_mut() {
            completed.push((std::mem::take(&mut self.key), self.generation));
        }
    }
}

impl Drop for IdempotencyLease<'_> {
    fn drop(&mut self) {
        if !self.settled
            && let Ok(mut aborted) = self.store.aborted.try_borrow_mut()
        {
            aborted.push((std::mem::take(&mut self.key), self.generation));
        }
    }
}

#[derive(Debug, Default)]
struct MiniIdemStore {
    completed: RefCell<Vec<(String, u64)>>,
    aborted: RefCell<Vec<(String, u64)>>,
}

impl MiniIdemStore {
    fn begin(&self, key: &str, generation: u64) -> IdempotencyLease<'_> {
        IdempotencyLease {
            store: self,
            key: key.to_string(),
            generation,
            settled: false,
        }
    }

    fn completed(&self) -> Vec<(String, u64)> {
        self.completed.borrow().clone()
    }

    fn aborted(&self) -> Vec<(String, u64)> {
        self.aborted.borrow().clone()
    }
}

fn process_payment(store: &MiniIdemStore, key: &str, generation: u64, succeeded: bool) {
    let lease = store.begin(key, generation);
    if succeeded {
        lease.complete();
    }
}

fn main() {
    let store = MiniIdemStore::default();
    process_payment(&store, "idem-1", 1, true);
    process_payment(&store, "idem-2", 2, false);
    assert_eq!(store.completed(), vec![("idem-1".to_string(), 1)]);
    assert_eq!(store.aborted(), vec![("idem-2".to_string(), 2)]);
}
"""

    _REF_DRILL_04 = r"""
trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }
#[derive(Debug, PartialEq, Eq)]
struct UserRow { name: String }
impl<'r> FromRow<'r> for UserRow {
    fn from_row(raw: &'r str) -> Option<Self> {
        raw.strip_prefix("user:").map(|name| Self { name: name.to_string() })
    }
}
fn fetch_one<T: for<'r> FromRow<'r>>(wire_bytes: &[u8]) -> Option<T> {
    let local_row = String::from_utf8(wire_bytes.to_vec()).ok()?;
    T::from_row(&local_row)
}
fn main() {
    let user: Option<UserRow> = fetch_one(b"user:salma");
    assert_eq!(user, Some(UserRow { name: "salma".to_string() }));
    assert_eq!(fetch_one::<UserRow>(b"invalid"), None);
}
"""

    def test_catches_embedded_drill_solutions_and_l05_auth_spoilers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex05_src = root / "exercises" / "ex-05-web-db" / "src"
            ex05_tests = root / "exercises" / "ex-05-web-db" / "tests"
            l05 = root / "level-05-web-and-databases"
            ex05_src.mkdir(parents=True)
            ex05_tests.mkdir(parents=True)
            l05.mkdir(parents=True)

            (ex05_src / "lib.rs").write_text(
                "fn assert_drill_harness_self_checks() {\n"
                '    let valid_01 = "spoiler";\n'
                "    let _ = valid_01;\n"
                "}\n",
                encoding="utf-8",
            )
            (ex05_tests / "drill_harness.rs").write_text(
                'const valid_02: &str = "spoiler";\n',
                encoding="utf-8",
            )
            ex05_drills = root / "exercises" / "ex-05-web-db" / "drills"
            ex05_drills.mkdir(parents=True, exist_ok=True)
            (ex05_drills / "01_sealed_auth_typestate.rs").write_text(
                "fn protected_billing_handler() {}\nfn main() {}\n",
                encoding="utf-8",
            )
            (ex05_drills / "02_send_sync_app_state.rs").write_text(
                "fn mount_shared_state() {}\nfn main() {}\n",
                encoding="utf-8",
            )
            (l05 / "03-auth-oauth2-oidc-jwt-paseto.md").write_text(
                "# Lesson 5.3\n\n"
                "```rust\n"
                "fn is_safe_kid(_k: &str) -> bool { true }\n"
                "struct JwksCache;\n"
                "impl JwksCache { fn resolve_with_refresh(&mut self) {} }\n"
                "struct RevocationStore;\n"
                "fn protected_billing_handler() {}\n"
                "fn mount_shared_state() {}\n"
                "fn main() {}\n"
                "```\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            verify_course.verify_cross_level_drill_anti_spoilers(root, errors)
            for needle in (
                "valid_01",
                "valid_02",
                "assert_drill_harness_self_checks",
                "`JwksCache`",
                "`validate_safe_kid`",
                "`JwksCache::resolve_and_pin_alg`",
                "`JtiRevocationStore`",
                "`protected_billing_handler`",
                "`mount_shared_state`",
            ):
                self.assertTrue(
                    any(needle in e for e in errors),
                    f"expected {needle!r} in errors, got: {errors}",
                )

    def test_real_repo_level_05_passes_anti_spoiler_and_l53_prose_drift(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(repo_root, errors)
        self.assertEqual(errors, [])

        drift_errors: list[str] = []
        verify_course.verify_lesson_prose_symbol_drift(
            repo_root,
            drift_errors,
            level_mappings=[
                ("level-05-web-and-databases", "exercises/ex-05-web-db/src")
            ],
        )
        self.assertEqual(drift_errors, [])

    def test_canary_enum_fixture_allowed_while_real_drill_solution_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-06-demo" / "drills"
            tests_dir = root / "exercises" / "ex-06-demo" / "tests"
            drills_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)
            (drills_dir / "04_exhaustive_policy_match.rs").write_text(
                "#![crate_type = \"lib\"]\n"
                "pub enum FetchSite { SameOrigin, SameSite, CrossSite }\n"
                "pub fn evaluate_mutation_policy(site: FetchSite) -> bool {\n"
                "    match site { FetchSite::SameOrigin => true }\n"
                "}\n",
                encoding="utf-8",
            )
            # 1) Pure canary enum fixtures in tests/ must pass without false positives.
            (tests_dir / "drills.rs").write_text(
                "fn assert_canary_injector_edge_cases() {\n"
                "    let with_noise = concat!(\n"
                '        "/* enum FetchSite { InBlockComment } */\\r\\n",\n'
                '        "const S: &str = \\"enum FetchSite { InString }\\";\\r\\n",\n'
                '        "pub enum\\r\\n    FetchSite\\r\\n{\\r\\n    SameOrigin,\\r\\n}\\r\\n",\n'
                "    );\n"
                '    let decoy = "#[cfg(test)] enum FetchSite { Decoy }";\n'
                "    let _ = (with_noise, decoy);\n"
                "}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # 2) Real compilable drill solution defining FetchSite + evaluate_mutation_policy must fail.
            (tests_dir / "drills.rs").write_text(
                "fn leaked() {\n"
                '    let sol = r#"\n'
                "pub enum FetchSite { SameOrigin, SameSite, CrossSite }\n"
                "pub fn evaluate_mutation_policy(site: FetchSite) -> bool {\n"
                "    matches!(site, FetchSite::SameOrigin)\n"
                "}\n"
                '"#;\n'
                "    let _ = sol;\n"
                "}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, bad_errors)
            self.assertTrue(
                any("embedded-drill-solution lint" in e and "evaluate_mutation_policy" in e for e in bad_errors),
                bad_errors,
            )

    def _write_driver_lockfile(self, repo_root: pathlib.Path, driver_pkg: pathlib.Path) -> None:
        ws_lock_path = repo_root / "exercises" / "Cargo.lock"
        self.assertTrue(ws_lock_path.is_file(), f"missing lockfile at {ws_lock_path}")
        gen = subprocess.run(
            [
                "cargo",
                "generate-lockfile",
                "--offline",
                "--manifest-path",
                str(driver_pkg / "Cargo.toml"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            gen.returncode,
            0,
            f"cargo generate-lockfile --offline failed:\n{gen.stderr}",
        )

    def test_maintainer_level_05_drill_reference_solutions_compile_and_verify_harness(
        self,
    ) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        engine_path = (
            repo_root
            / "exercises"
            / "ex-05-web-db"
            / "tests"
            / "drill_engine"
            / "mod.rs"
        )
        self.assertTrue(engine_path.is_file(), f"missing drill engine at {engine_path}")

        refs = {
            "01_sealed_auth_typestate.rs": self._REF_DRILL_01,
            "02_send_sync_app_state.rs": self._REF_DRILL_02,
            "03_oneshot_idempotency_lease.rs": self._REF_DRILL_03,
            "04_hrtb_from_row_lifetime.rs": self._REF_DRILL_04,
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            # 1. Every reference solution compiles cleanly under Rust 2024 -D warnings and passes.
            for fname, src in refs.items():
                src_file = tmp_path / fname
                bin_file = tmp_path / fname.removesuffix(".rs")
                src_file.write_text(src, encoding="utf-8")
                comp = subprocess.run(
                    [
                        "rustc",
                        "--edition",
                        "2024",
                        "-D",
                        "warnings",
                        str(src_file),
                        "-o",
                        str(bin_file),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    comp.returncode,
                    0,
                    f"reference solution {fname} failed to compile:\n{comp.stderr}",
                )
                run = subprocess.run(
                    [str(bin_file)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    run.returncode,
                    0,
                    f"reference solution {fname} failed at runtime:\n{run.stderr}",
                )

            # 2. Verify drill_engine (single `ex_guard_kit::ParsedSource` AST verifier)
            #    via an offline, locked Cargo package on Rust 2024 sharing `exercises/target`.
            driver_pkg = tmp_path / "driver_pkg"
            (driver_pkg / "src").mkdir(parents=True)
            guard_kit_path = (repo_root / "exercises" / "ex-guard-kit").resolve()
            guard_kit_toml = str(guard_kit_path).replace("\\", "\\\\")
            (driver_pkg / "Cargo.toml").write_text(
                "[package]\n"
                'name = "ex-05-drill-regression-driver"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n\n'
                "[dependencies]\n"
                f'ex-guard-kit = {{ path = "{guard_kit_toml}" }}\n',
                encoding="utf-8",
            )

            engine_path_escaped = str(engine_path).replace("\\", "\\\\")
            (driver_pkg / "src" / "main.rs").write_text(
                f'#[path = "{engine_path_escaped}"]\n'
                "mod drill_engine;\n\n"
                "fn main() {\n"
                "    drill_engine::assert_drill_harness_self_checks();\n"
                f'    let r01 = r###"{self._REF_DRILL_01}"###;\n'
                f'    let r02 = r###"{self._REF_DRILL_02}"###;\n'
                f'    let r03 = r###"{self._REF_DRILL_03}"###;\n'
                f'    let r04 = r###"{self._REF_DRILL_04}"###;\n'
                '    assert!(drill_engine::verify_drill_source_invariants("01_sealed_auth_typestate.rs", r01).is_ok());\n'
                '    let b01 = r01.replace("pub struct Verified(());", "pub struct Verified(pub ());");\n'
                '    assert!(drill_engine::verify_drill_source_invariants("01_sealed_auth_typestate.rs", &b01).is_err());\n'
                '    assert!(drill_engine::verify_drill_source_invariants("02_send_sync_app_state.rs", r02).is_ok());\n'
                '    let b02 = r02.replace("S: Send + Sync + \'static", "S");\n'
                '    assert!(drill_engine::verify_drill_source_invariants("02_send_sync_app_state.rs", &b02).is_err());\n'
                '    assert!(drill_engine::verify_drill_source_invariants("03_oneshot_idempotency_lease.rs", r03).is_ok());\n'
                '    let b03 = r03.replace("#[derive(Debug)]", "#[derive(Debug, Clone)]");\n'
                '    assert_ne!(b03, r03);\n'
                '    assert!(drill_engine::verify_drill_source_invariants("03_oneshot_idempotency_lease.rs", &b03).is_err());\n'
                '    assert!(drill_engine::verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", r04).is_ok());\n'
                '    let b04 = r04.replace("fn fetch_one<T: for<\'r> FromRow<\'r>>(wire_bytes: &[u8]) -> Option<T>", "fn fetch_one<\'a, T: FromRow<\'a>>(wire_bytes: &[u8]) -> Option<T>");\n'
                '    assert!(drill_engine::verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", &b04).is_err());\n'
                "}\n",
                encoding="utf-8",
            )
            self._write_driver_lockfile(repo_root, driver_pkg)

            cargo_env = dict(verify_course.os.environ)
            cargo_env["CARGO_TARGET_DIR"] = str((repo_root / "exercises" / "target").resolve())
            cargo_env["RUSTFLAGS"] = "-D warnings"
            run_drv = subprocess.run(
                [
                    "cargo",
                    "run",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(driver_pkg / "Cargo.toml"),
                ],
                env=cargo_env,
                capture_output=True,
                text=True,
                check=False,
            )
            if run_drv.returncode != 0:
                stderr_lower = run_drv.stderr.lower()
                is_cold_cache_offline = any(
                    marker in stderr_lower
                    for marker in (
                        "no matching package named",
                        "attempting to make an http request, but --offline was specified",
                        "can't be built offline",
                        "failed to select a version",
                    )
                )
                if is_cold_cache_offline:
                    self.fail(
                        "offline locked Cargo harness regression driver failed due to a cold "
                        "Cargo cache. Pre-fetch locked workspace crates first by running:\n"
                        "  cargo fetch --locked --manifest-path exercises/Cargo.toml\n"
                        f"Original stderr:\n{run_drv.stderr}"
                    )
            self.assertEqual(
                run_drv.returncode,
                0,
                f"offline locked Cargo harness regression driver failed:\n{run_drv.stderr}",
            )

    def test_ex_guard_kit_feature_matrix_compiles_offline_locked(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        manifest = repo_root / "exercises" / "Cargo.toml"
        feature_combos = [
            ["--no-default-features"],
            ["--features", "safety,taint"],
            ["--all-features"],
        ]
        for flags in feature_combos:
            proc = subprocess.run(
                [
                    "cargo",
                    "test",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(manifest),
                    "--no-run",
                    "-p",
                    "ex-guard-kit",
                    *flags,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"ex-guard-kit failed to compile under {flags}:\n{proc.stderr}",
            )

    def test_verify_no_exercise_test_fallback_engines_rejects_cfg_not_test_and_standalone_fallback(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            tests_dir = root / "exercises" / "ex-05-web-db" / "tests"
            tests_dir.mkdir(parents=True)

            # Clean test file with #[cfg(not(test))] only inside a raw string fixture passes
            (tests_dir / "drill_harness.rs").write_text(
                'const FIXTURE: &str = r#"#[cfg(not(test))] mod decoy {}"#;\n'
                "#[test]\nfn ok() {}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_no_exercise_test_fallback_engines(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Synthetic #[cfg(not(test))] fallback module is rejected
            bad_mod = tests_dir / "drill_engine" / "mod.rs"
            bad_mod.parent.mkdir(parents=True)
            bad_mod.write_text(
                "#[cfg(not(test))]\nmod fallback_engine {}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_no_exercise_test_fallback_engines(root, bad_errors)
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("exercise-test-fallback lint", bad_errors[0])

            # Synthetic standalone_fallback module is rejected
            bad_mod.write_text(
                "mod standalone_fallback {}\n",
                encoding="utf-8",
            )
            bad_errors2: list[str] = []
            verify_course.verify_no_exercise_test_fallback_engines(root, bad_errors2)
            self.assertEqual(len(bad_errors2), 1, bad_errors2)
            self.assertIn("standalone_fallback", bad_errors2[0])

if __name__ == "__main__":
    unittest.main()
