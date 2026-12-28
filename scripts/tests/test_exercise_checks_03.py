#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 03)."""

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


class TestExerciseLoomCiAndInventoryParityPart1(unittest.TestCase):
    def _setup_loom_exercise_workspace(self, root: pathlib.Path) -> pathlib.Path:
        ex_dir = root / "exercises"
        crate_dir = ex_dir / "ex-04-atomics"
        (crate_dir / "src").mkdir(parents=True)
        (ex_dir / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["ex-04-atomics"]\n',
            encoding="utf-8",
        )
        (crate_dir / "Cargo.toml").write_text(
            '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\nedition = "2024"\n\n'
            "[target.'cfg(loom)'.dev-dependencies]\n"
            'loom = "0.7"\n',
            encoding="utf-8",
        )
        return root / ".github" / "workflows" / "verify-lessons.yml"

    def test_ci_exercise_loom_parity_requires_compile_and_clippy_steps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf = self._setup_loom_exercise_workspace(root)

            # Missing workflow file fails closed
            missing_wf_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, missing_wf_errors)
            self.assertEqual(len(missing_wf_errors), 1)
            self.assertIn("workflow file is missing", missing_wf_errors[0])

            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(
                "steps:\n"
                "  - name: Compile exercises\n"
                "    run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --no-run\n"
                '  # - run: RUSTFLAGS="--cfg loom" cargo test --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n',
                encoding="utf-8",
            )
            missing_steps: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, missing_steps)
            self.assertEqual(len(missing_steps), 2)
            self.assertTrue(any("cargo test" in e and "ex-04-atomics" in e for e in missing_steps))
            self.assertTrue(any("cargo clippy" in e and "ex-04-atomics" in e for e in missing_steps))

            # Both inline RUSTFLAGS steps present -> passes
            wf.write_text(
                "steps:\n"
                "  - name: Verify ex-04-atomics compiles under cfg(loom)\n"
                '    run: RUSTFLAGS="--cfg loom" cargo test --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n'
                "  - name: Run Clippy on ex-04-atomics under cfg(loom)\n"
                '    run: RUSTFLAGS="--cfg loom" cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n',
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # YAML env: RUSTFLAGS form also passes
            wf.write_text(
                "steps:\n"
                "  - name: Compile loom\n"
                "    env:\n"
                '      RUSTFLAGS: "--cfg loom"\n'
                "    run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n"
                "  - name: Clippy loom\n"
                "    env:\n"
                '      RUSTFLAGS: "--cfg loom"\n'
                "    run: cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            env_ok_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, env_ok_errors)
            self.assertEqual(env_ok_errors, [])

            # Multi-line `run: |` where cargo test has inline RUSTFLAGS but cargo clippy omits it -> fails
            wf.write_text(
                "steps:\n"
                "  - name: Combined loom step\n"
                "    run: |\n"
                '      RUSTFLAGS="--cfg loom" cargo test --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n'
                "      cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            multiline_fail_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, multiline_fail_errors)
            self.assertEqual(len(multiline_fail_errors), 1)
            self.assertIn("cargo clippy", multiline_fail_errors[0])

    def test_ci_exercise_loom_parity_env_scoping_and_shell_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf = self._setup_loom_exercise_workspace(root)
            wf.parent.mkdir(parents=True, exist_ok=True)

            # Compound `&&` command where RUSTFLAGS is only on cargo test -> fails
            wf.write_text(
                "steps:\n"
                "  - name: Compound loom step\n"
                '    run: RUSTFLAGS="--cfg loom" cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run && cargo clippy --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets\n',
                encoding="utf-8",
            )
            compound_fail_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, compound_fail_errors)
            self.assertEqual(len(compound_fail_errors), 1)
            self.assertIn("cargo clippy", compound_fail_errors[0])

            # `export RUSTFLAGS` in multi-line `run: |` applies to subsequent commands -> passes
            wf.write_text(
                "steps:\n"
                "  - name: Exported loom step\n"
                "    run: |\n"
                '      export RUSTFLAGS="--cfg loom"\n'
                "      cargo test --locked \\\n"
                "        --manifest-path exercises/Cargo.toml \\\n"
                "        -p ex-04-atomics --no-run\n"
                "      cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            export_ok_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, export_ok_errors)
            self.assertEqual(export_ok_errors, [])

            # `unset RUSTFLAGS` clears exported RUSTFLAGS before cargo clippy -> fails
            wf.write_text(
                "steps:\n"
                "  - name: Export then unset loom\n"
                "    run: |\n"
                '      export RUSTFLAGS="--cfg loom"\n'
                "      cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n"
                "      unset RUSTFLAGS\n"
                "      cargo clippy --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets\n",
                encoding="utf-8",
            )
            unset_fail_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, unset_fail_errors)
            self.assertEqual(len(unset_fail_errors), 1)
            self.assertIn("cargo clippy", unset_fail_errors[0])

            # Job-level `env:` inheritance applies to all steps in that job (and folded `run: >` works)
            wf.write_text(
                "jobs:\n"
                "  loom-job:\n"
                "    runs-on: ubuntu-latest\n"
                "    env:\n"
                '      RUSTFLAGS: "--cfg loom"\n'
                "    steps:\n"
                "      - name: Compile loom\n"
                "        run: >\n"
                "          cargo test --locked\n"
                "          --manifest-path exercises/Cargo.toml\n"
                "          -p ex-04-atomics --no-run\n"
                "      - name: Clippy loom\n"
                "        run: cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            job_env_ok_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, job_env_ok_errors)
            self.assertEqual(job_env_ok_errors, [])

            # Job-level `env:` must NOT leak into a sibling job
            wf.write_text(
                "jobs:\n"
                "  loom-compile:\n"
                "    runs-on: ubuntu-latest\n"
                "    env:\n"
                '      RUSTFLAGS: "--cfg loom"\n'
                "    steps:\n"
                "      - name: Compile loom\n"
                "        run: cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n"
                "  plain-clippy:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - name: Clippy without loom\n"
                "        run: cargo clippy --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets\n",
                encoding="utf-8",
            )
            sibling_fail_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, sibling_fail_errors)
            self.assertEqual(len(sibling_fail_errors), 1)
            self.assertIn("cargo clippy", sibling_fail_errors[0])

    def test_exercise_readme_inventory_requires_integration_tests_and_milestone_coverage(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-03-demo" / "src").mkdir(parents=True)
            (ex_dir / "ex-03-demo" / "tests").mkdir(parents=True)
            (ex_dir / "ex-09-demo" / "src").mkdir(parents=True)
            (ex_dir / "ex-09-demo" / "tests").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-03-demo", "ex-09-demo"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-03-demo" / "src" / "milestone.rs").write_text("", encoding="utf-8")
            (ex_dir / "ex-09-demo" / "src" / "milestone.rs").write_text("", encoding="utf-8")
            (ex_dir / "ex-03-demo" / "tests" / "semver_boundary.rs").write_text(
                "", encoding="utf-8"
            )
            (ex_dir / "ex-09-demo" / "tests" / "tlv_differential.rs").write_text(
                "", encoding="utf-8"
            )

            # Missing tlv_differential.rs and missing src/milestone.rs coverage
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`ex-03-demo/tests/semver_boundary.rs`.\n",
                encoding="utf-8",
            )
            missing_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, missing_errors)
            self.assertEqual(len(missing_errors), 2)
            self.assertTrue(any("tlv_differential.rs" in e for e in missing_errors))
            self.assertTrue(any("src/milestone.rs" in e for e in missing_errors))

            # Partial src/milestone.rs mention without stating all crates -> fails
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`src/milestone.rs` في `ex-03-demo`.\n"
                "2. اختبارات التكامل: `ex-03-demo/tests/semver_boundary.rs` "
                "و`ex-09-demo/tests/tlv_differential.rs`.\n",
                encoding="utf-8",
            )
            partial_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, partial_errors)
            self.assertEqual(len(partial_errors), 1)
            self.assertIn("all 2 exercise crates", partial_errors[0])

            # Unqualified `tests/<name>` or partial crate-prefix collision (`foo-ex-03-demo/...`) -> fails
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`src/milestone.rs` (الموجود في جميع الحزم الـ 2، "
                "واختبارَي التكامل `foo-ex-03-demo/tests/semver_boundary.rs` "
                "و`tests/tlv_differential.rs`).\n",
                encoding="utf-8",
            )
            unqualified_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, unqualified_errors)
            self.assertEqual(len(unqualified_errors), 2)
            self.assertTrue(
                any("exercises/ex-03-demo/tests/semver_boundary.rs" in e for e in unqualified_errors)
            )
            self.assertTrue(
                any("exercises/ex-09-demo/tests/tlv_differential.rs" in e for e in unqualified_errors)
            )

            # Cross-crate filename collision: same `tests/smoke.rs` in both crates, only one documented -> fails
            (ex_dir / "ex-03-demo" / "tests" / "smoke.rs").write_text("", encoding="utf-8")
            (ex_dir / "ex-09-demo" / "tests" / "smoke.rs").write_text("", encoding="utf-8")
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`src/milestone.rs` (الموجود في جميع الحزم الـ 2، "
                "واختبارات التكامل `ex-03-demo/tests/semver_boundary.rs` "
                "و`ex-03-demo/tests/smoke.rs` "
                "و`ex-09-demo/tests/tlv_differential.rs`).\n",
                encoding="utf-8",
            )
            collision_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, collision_errors)
            self.assertEqual(len(collision_errors), 1)
            self.assertIn("exercises/ex-09-demo/tests/smoke.rs", collision_errors[0])

            # Complete crate-qualified inventory -> passes
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`src/milestone.rs` (الموجود في جميع الحزم الـ 2، "
                "واختبارات التكامل `ex-03-demo/tests/semver_boundary.rs` "
                "و`ex-03-demo/tests/smoke.rs` "
                "و`ex-09-demo/tests/tlv_differential.rs` "
                "و`ex-09-demo/tests/smoke.rs`).\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_exercise_zero_dependency_claims_requires_default_scope_when_deps_exist(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-04-atomics" / "src").mkdir(parents=True)
            (ex_dir / "ex-09-constant-time" / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-04-atomics", "ex-09-constant-time"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-04-atomics" / "Cargo.toml").write_text(
                '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[target.'cfg(loom)'.dev-dependencies]\n"
                'loom = "0.7"\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-09-constant-time" / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-constant-time"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples").mkdir(parents=True)
            (root / "level-04-demo").mkdir(parents=True)
            (root / "level-09-demo").mkdir(parents=True)

            # Blanket claims fail for workspace & ex-04-atomics, while dep-free ex-09 passes
            (ex_dir / "README.md").write_text(
                "مساحة عمل بصفر تبعيات خارجية.\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "> تصفّح مختبرات البداية (بصفر تبعيات خارجية) في [`../exercises/README.md`](../exercises/README.md).\n",
                encoding="utf-8",
            )
            (root / "level-04-demo" / "02-atomics.md").write_text(
                "- **مختبر البدء (بصفر تبعيات):** طبّق في `ex-04-atomics/src/lib.rs`.\n",
                encoding="utf-8",
            )
            (root / "level-09-demo" / "01-framing.md").write_text(
                "- **مختبر بداية:** طبّق بصفر تبعيات في `ex-09-constant-time/src/lib.rs` (راجع `exercises/README.md`).\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, bad_errors)
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(any("exercises/README.md:1:" in e for e in bad_errors))
            self.assertTrue(any("examples/README.md:1:" in e for e in bad_errors))
            self.assertTrue(any("level-04-demo/02-atomics.md:1:" in e for e in bad_errors))

            # Scoped claims pass cleanly
            (ex_dir / "README.md").write_text(
                'مساحة عمل بصفر تبعيات خارجية في الوضع الافتراضي، ومع `loom = "0.7"` اختياريًا تحت `cfg(loom)`.\n',
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "> تصفّح مختبرات البداية (بصفر تبعيات خارجية في الوضع الافتراضي، ومع `loom` اختياريًا تحت `cfg(loom)`) في `exercises/README.md`.\n",
                encoding="utf-8",
            )
            (root / "level-04-demo" / "02-atomics.md").write_text(
                "- **مختبر البدء (صفر تبعيات افتراضيًا، و`loom` اختياريًا تحت `cfg(loom)`):** طبّق في `ex-04-atomics/src/lib.rs`.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # An in-repo path dev-dependency with only disabled optional deps is not external
            (root / "examples" / "rl-test-utils" / "src").mkdir(parents=True)
            (root / "examples" / "rl-test-utils" / "Cargo.toml").write_text(
                '[package]\nname = "rl-test-utils"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\nzeroize = [\"dep:zeroize\"]\n\n"
                "[dependencies]\nzeroize = { version = \"1\", optional = true }\n",
                encoding="utf-8",
            )
            (ex_dir / "ex-09-constant-time" / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-constant-time"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dev-dependencies]\nrl-test-utils = { path = \"../../examples/rl-test-utils\" }\n",
                encoding="utf-8",
            )
            path_dep_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, path_dep_errors)
            self.assertEqual(path_dep_errors, [])

            # Enabling an optional external feature on the path dev-dependency must be flagged
            (ex_dir / "ex-09-constant-time" / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-constant-time"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dev-dependencies]\n"
                'rl-test-utils = { path = "../../examples/rl-test-utils", features = ["zeroize"] }\n',
                encoding="utf-8",
            )
            feat_dep_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, feat_dep_errors)
            self.assertEqual(len(feat_dep_errors), 3)
            self.assertTrue(any("level-09-demo/01-framing.md:1:" in e for e in feat_dep_errors))
            self.assertTrue(any("exercises/README.md:1:" in e for e in feat_dep_errors))
            self.assertTrue(any("examples/README.md:1:" in e for e in feat_dep_errors))

    def test_exercise_zero_dependency_claims_walks_transitive_workspace_dev_deps_and_cycles(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-05-web-db" / "src").mkdir(parents=True)
            (ex_dir / "ex-guard-kit" / "src").mkdir(parents=True)
            (ex_dir / "ex-cycle-a" / "src").mkdir(parents=True)
            (ex_dir / "ex-cycle-b" / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\n'
                'members = ["ex-05-web-db", "ex-guard-kit", "ex-cycle-a", "ex-cycle-b"]\n\n'
                '[workspace.dependencies]\n'
                'ex-guard-kit = { path = "ex-guard-kit" }\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-05-web-db" / "Cargo.toml").write_text(
                '[package]\nname = "ex-05-web-db"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dev-dependencies]\n"
                "ex-guard-kit.workspace = true\n",
                encoding="utf-8",
            )
            (ex_dir / "ex-guard-kit" / "Cargo.toml").write_text(
                '[package]\nname = "ex-guard-kit"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'proc-macro2 = "1"\n'
                'quote = "1"\n'
                'syn = "2"\n',
                encoding="utf-8",
            )
            # Mutual path cycle must terminate cleanly without infinite recursion
            (ex_dir / "ex-cycle-a" / "Cargo.toml").write_text(
                '[package]\nname = "ex-cycle-a"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'ex-cycle-b = { path = "../ex-cycle-b" }\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-cycle-b" / "Cargo.toml").write_text(
                '[package]\nname = "ex-cycle-b"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'ex-cycle-a = { path = "../ex-cycle-a" }\n',
                encoding="utf-8",
            )

            ws_pkgs = {"ex-05-web-db", "ex-guard-kit", "ex-cycle-a", "ex-cycle-b"}
            transitive_deps = verify_course._exercise_checks._crate_external_dependency_names(
                ex_dir / "ex-05-web-db" / "Cargo.toml",
                ws_pkgs,
                root,
            )
            self.assertEqual(transitive_deps, {"proc-macro2", "quote", "syn"})
            cycle_deps = verify_course._exercise_checks._crate_external_dependency_names(
                ex_dir / "ex-cycle-a" / "Cargo.toml",
                ws_pkgs,
                root,
            )
            self.assertEqual(cycle_deps, set())

            (root / "examples").mkdir(parents=True)
            lvl5 = root / "level-05-web-and-databases"
            lvl5.mkdir(parents=True)

            # Both blanket claims and default-offline claims must fail when transitive external dev-deps exist
            (lvl5 / "README.md").write_text(
                "الحزمة `ex-05-web-db` تبدأ فاشلة عمدًا بصفر تبعيات خارجية.\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "> تصفّح مختبرات البداية (بصفر تبعيات خارجية في الوضع الافتراضي دون إنترنت) في `exercises/README.md`.\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "مساحة عمل بصفر تبعيات خارجية في الوضع الافتراضي.\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, bad_errors)
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(any("level-05-web-and-databases/README.md:1:" in e for e in bad_errors))
            self.assertTrue(any("examples/README.md:1:" in e for e in bad_errors))
            self.assertTrue(any("exercises/README.md:1:" in e for e in bad_errors))

            # Explicit runtime scoping passes cleanly
            (lvl5 / "README.md").write_text(
                "الحزمة `ex-05-web-db` تبدأ فاشلة عمدًا بصفر تبعيات خارجية وقت التشغيل (`[dependencies]` فارغ).\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "> تصفّح مختبرات البداية (بصفر تبعيات خارجية وقت التشغيل، مع `ex-guard-kit` في `[dev-dependencies]`) في `exercises/README.md`.\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "مساحة عمل بصفر تبعيات خارجية وقت التشغيل (`[dependencies]` فارغ).\n",
                encoding="utf-8",
            )

            ok_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, ok_errors)
            self.assertEqual(ok_errors, [])

if __name__ == "__main__":
    unittest.main()
