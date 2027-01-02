#!/usr/bin/env python3
"""Focused unit tests split from `test_cargo_checks.py` (part 01)."""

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


class TestCiExampleParity(unittest.TestCase):
    def _setup_examples(self, root: pathlib.Path) -> None:
        bin_main = root / "examples" / "level-01-demo" / "src" / "main.rs"
        bin_main.parent.mkdir(parents=True, exist_ok=True)
        bin_main.write_text("fn main() {}\n", encoding="utf-8")

        ex_a = root / "examples" / "level-04-tokio" / "examples" / "tasks.rs"
        ex_a.parent.mkdir(parents=True, exist_ok=True)
        ex_a.write_text("fn main() {}\n", encoding="utf-8")

        ex_b = root / "examples" / "level-08-performance" / "examples" / "profiling_workload.rs"
        ex_b.parent.mkdir(parents=True, exist_ok=True)
        ex_b.write_text("fn main() {}\n", encoding="utf-8")

    def test_ci_parity_passes_when_all_binaries_and_examples_covered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._setup_examples(root)
            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(
                "steps:\n"
                "  - run: cargo run --locked --manifest-path examples/Cargo.toml -p level-01-demo\n"
                "  - run: cargo run --locked --manifest-path examples/Cargo.toml -p level-04-tokio --example tasks\n"
                "  - run: cargo run --locked --manifest-path examples/Cargo.toml -p level-08-performance --profile profiling --example profiling_workload\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_ci_example_parity(root, errors)
            self.assertEqual(errors, [])

    def test_ci_parity_fails_on_missing_or_commented_binary_and_example(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._setup_examples(root)
            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(
                "steps:\n"
                "  # - run: cargo run --locked --manifest-path examples/Cargo.toml -p level-01-demo\n"
                "  - run: cargo run --locked --manifest-path examples/Cargo.toml -p level-08-performance --profile profiling --example profiling_workload\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_ci_example_parity(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("level-01-demo" in e and "src/main.rs" in e for e in errors))
            self.assertTrue(any("--example tasks" in e for e in errors))

    def test_ci_parity_fails_closed_when_workflow_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._setup_examples(root)
            errors: list[str] = []
            verify_course.verify_ci_example_parity(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("workflow file is missing", errors[0])

    def test_ci_parity_checks_src_bin_and_benches_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            named_bin = root / "examples" / "level-03-cli" / "src" / "bin" / "audit_tool.rs"
            named_bin.parent.mkdir(parents=True, exist_ok=True)
            named_bin.write_text("fn main() {}\n", encoding="utf-8")

            bench_file = root / "examples" / "level-08-performance" / "benches" / "hot_path.rs"
            bench_file.parent.mkdir(parents=True, exist_ok=True)
            bench_file.write_text("fn main() {}\n", encoding="utf-8")

            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text("steps:\n  - run: cargo test --workspace\n", encoding="utf-8")

            missing_errors: list[str] = []
            verify_course.verify_ci_example_parity(root, missing_errors)
            self.assertEqual(len(missing_errors), 2)
            self.assertTrue(any("--bin audit_tool" in e for e in missing_errors))
            self.assertTrue(any("--benches" in e and "hot_path.rs" in e for e in missing_errors))

            wf.write_text(
                "steps:\n"
                "  - run: cargo run --locked --manifest-path examples/Cargo.toml -p level-03-cli --bin audit_tool\n"
                "  - run: cargo test --locked --manifest-path examples/Cargo.toml -p level-08-performance --benches\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_example_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_ci_parity_enforces_counting_allocator_miri_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ca = root / "examples" / "level-07-unsafe-miri" / "examples" / "counting_allocator.rs"
            ca.parent.mkdir(parents=True, exist_ok=True)
            ca.write_text("fn main() {}\n", encoding="utf-8")

            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(
                "steps:\n"
                "  - name: Run example\n"
                "    run: cargo run --locked --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator\n",
                encoding="utf-8",
            )
            both_missing: list[str] = []
            verify_course.verify_ci_example_parity(root, both_missing)
            self.assertEqual(len(both_missing), 2)
            self.assertTrue(any("default Miri step" in e for e in both_missing))
            self.assertTrue(any("Tree Borrows + Strict Provenance" in e for e in both_missing))

            wf.write_text(
                "steps:\n"
                "  - name: Run example\n"
                "    run: cargo run --locked --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator\n"
                "  - name: Default Miri\n"
                "    run: cargo +nightly miri run --locked --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator\n"
                "  - name: TB+SP Miri\n"
                "    env:\n"
                '      MIRIFLAGS: "-Zmiri-tree-borrows -Zmiri-strict-provenance"\n'
                "    run: cargo +nightly miri run --locked --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_example_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

class TestWorkspaceManifestHygiene(unittest.TestCase):
    def _create_compliant_workspaces(self, root: pathlib.Path) -> None:
        (root / "examples" / "sec-crate").mkdir(parents=True)
        (root / "examples" / "Cargo.toml").write_text(
            '[workspace]\n'
            'resolver = "3"\n'
            'members = ["sec-crate"]\n\n'
            '[workspace.package]\n'
            'edition = "2024"\n'
            'rust-version = "1.100.1"\n\n'
            '[workspace.dependencies]\n'
            'hmac = { version = "0.13", features = ["zeroize"] }\n'
            'sha2 = { version = "0.11", features = ["zeroize"] }\n\n'
            '[workspace.lints.rust]\n'
            'unsafe_op_in_unsafe_fn = "deny"\n\n'
            '[workspace.lints.clippy]\n'
            'undocumented_unsafe_blocks = "deny"\n'
            'missing_safety_doc = "deny"\n'
            'unwrap_used = "deny"\n'
            'expect_used = "deny"\n'
            'panic = "deny"\n'
            'indexing_slicing = "deny"\n',
            encoding="utf-8",
        )
        (root / "examples" / "clippy.toml").write_text(
            "allow-unwrap-in-tests = true\n"
            "allow-expect-in-tests = true\n"
            "allow-panic-in-tests = true\n"
            "allow-indexing-slicing-in-tests = true\n",
            encoding="utf-8",
        )
        (root / "examples" / "sec-crate" / "Cargo.toml").write_text(
            '[package]\n'
            'name = "sec-crate"\n'
            'version = "0.1.0"\n'
            'edition.workspace = true\n'
            'rust-version.workspace = true\n\n'
            '[dependencies]\n'
            'hmac = { workspace = true }\n'
            'sha2 = { workspace = true }\n\n'
            '[lints]\n'
            'workspace = true\n',
            encoding="utf-8",
        )

        (root / "exercises" / "ex-01").mkdir(parents=True)
        (root / "exercises" / "Cargo.toml").write_text(
            '[workspace]\n'
            'resolver = "3"\n'
            'members = ["ex-01"]\n\n'
            '[workspace.package]\n'
            'edition = "2024"\n'
            'rust-version = "1.100.1"\n\n'
            '[workspace.lints.rust]\n'
            'unsafe_op_in_unsafe_fn = "deny"\n\n'
            '[workspace.lints.clippy]\n'
            'undocumented_unsafe_blocks = "deny"\n'
            'missing_safety_doc = "deny"\n'
            'unwrap_used = "deny"\n'
            'expect_used = "deny"\n'
            'panic = "deny"\n'
            'indexing_slicing = "deny"\n',
            encoding="utf-8",
        )
        (root / "exercises" / "clippy.toml").write_text(
            "allow-unwrap-in-tests = true\n"
            "allow-expect-in-tests = true\n"
            "allow-panic-in-tests = true\n"
            "allow-indexing-slicing-in-tests = true\n",
            encoding="utf-8",
        )
        (root / "exercises" / "ex-01" / "Cargo.toml").write_text(
            '[package]\n'
            'name = "ex-01"\n'
            'version = "0.1.0"\n'
            'edition.workspace = true\n'
            'rust-version.workspace = true\n\n'
            '[lints]\n'
            'workspace = true\n',
            encoding="utf-8",
        )

        l12_dir = root / "examples" / "level-12-verification"
        l12_dir.mkdir(parents=True)
        (l12_dir / "README.md").write_text(
            "```bash\ndocker run --rm -v \"$PWD:/work\" -w /work rust:1.100-bookworm bash -lc true\n```\n",
            encoding="utf-8",
        )
        (l12_dir / "verify_formal.sh").write_text(
            "#!/usr/bin/env bash\n"
            'RUST_DOCKER_IMAGE="${RUST_DOCKER_IMAGE:-rust:1.100-bookworm}"\n'
            'echo "docker run --rm -v \\"$PWD:/work\\" -w /work ${RUST_DOCKER_IMAGE} bash -lc true"\n',
            encoding="utf-8",
        )

    def test_compliant_workspaces_and_level12_docker_pin_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_compliant_workspaces(root)
            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_stale_edition_resolver_and_missing_unsafe_op_lint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_compliant_workspaces(root)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\n'
                'resolver = "2"\n'
                'members = ["sec-crate"]\n\n'
                '[workspace.package]\n'
                'edition = "2021"\n\n'
                '[workspace.dependencies]\n'
                'hmac = { version = "0.13", features = ["zeroize"] }\n'
                'sha2 = { version = "0.11", features = ["zeroize"] }\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-01" / "Cargo.toml").write_text(
                '[package]\n'
                'name = "ex-01"\n'
                'version = "0.1.0"\n'
                'edition = "2021"\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(any("examples/Cargo.toml" in e and "resolver must be '3'" in e for e in errors))
            self.assertTrue(any("examples/Cargo.toml" in e and "edition must be '2024'" in e for e in errors))
            self.assertTrue(
                any("examples/Cargo.toml" in e and "rust-version must be '1.100.1'" in e for e in errors)
            )
            self.assertTrue(any("examples/Cargo.toml" in e and "unsafe_op_in_unsafe_fn" in e for e in errors))
            self.assertTrue(
                any("examples/Cargo.toml" in e and "undocumented_unsafe_blocks" in e for e in errors)
            )
            self.assertTrue(any("exercises/ex-01/Cargo.toml" in e and "edition must inherit" in e for e in errors))
            self.assertTrue(
                any("exercises/ex-01/Cargo.toml" in e and "rust-version must inherit" in e for e in errors)
            )
            self.assertTrue(
                any("exercises/ex-01/Cargo.toml" in e and "[lints] workspace = true" in e for e in errors)
            )

    def test_rejects_missing_zeroize_feature_on_hmac_and_sha2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_compliant_workspaces(root)
            # Direct declarations without zeroize
            (root / "examples" / "sec-crate" / "Cargo.toml").write_text(
                '[package]\n'
                'name = "sec-crate"\n'
                'version = "0.1.0"\n'
                'edition.workspace = true\n\n'
                '[dependencies]\n'
                'hmac = "0.13"\n'
                'sha2 = { version = "0.11" }\n\n'
                '[lints]\n'
                'workspace = true\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(any("'hmac'" in e and "zeroize" in e for e in errors))
            self.assertTrue(any("'sha2'" in e and "zeroize" in e for e in errors))

            # Workspace-inherited declarations where workspace omits zeroize
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\n'
                'resolver = "3"\n'
                'members = ["sec-crate"]\n\n'
                '[workspace.package]\n'
                'edition = "2024"\n\n'
                '[workspace.dependencies]\n'
                'hmac = "0.13"\n'
                'sha2 = "0.11"\n\n'
                '[workspace.lints.rust]\n'
                'unsafe_op_in_unsafe_fn = "deny"\n\n'
                '[workspace.lints.clippy]\n'
                'undocumented_unsafe_blocks = "deny"\n',
                encoding="utf-8",
            )
            (root / "examples" / "sec-crate" / "Cargo.toml").write_text(
                '[package]\n'
                'name = "sec-crate"\n'
                'version = "0.1.0"\n'
                'edition.workspace = true\n\n'
                '[dependencies]\n'
                'hmac = { workspace = true }\n'
                'sha2 = { workspace = true }\n\n'
                '[lints]\n'
                'workspace = true\n',
                encoding="utf-8",
            )
            ws_errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, ws_errors)
            self.assertTrue(any("'hmac'" in e and "zeroize" in e for e in ws_errors))
            self.assertTrue(any("'sha2'" in e and "zeroize" in e for e in ws_errors))

    def test_rejects_stale_mismatched_or_non_overridable_level12_docker_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_compliant_workspaces(root)
            l12_dir = root / "examples" / "level-12-verification"
            (l12_dir / "README.md").write_text(
                "docker run --rm rust:1.85-bookworm bash\n",
                encoding="utf-8",
            )
            (l12_dir / "verify_formal.sh").write_text(
                "#!/usr/bin/env bash\n"
                "docker run --rm rust:1.90-bookworm bash\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(any("stale Docker image pin 'rust:1.85-bookworm'" in e for e in errors))
            self.assertTrue(any("RUST_DOCKER_IMAGE override" in e for e in errors))
            self.assertTrue(any("Docker image pin mismatch" in e for e in errors))

    def _write_duplicate_workspace_dep_fixtures(self, root: pathlib.Path, *, centralized: bool) -> None:
        serde_dep = "{ workspace = true }" if centralized else '"1.0"'
        only_here_dep = "{ workspace = true }" if centralized else '"0.1"'
        cc_dep = "{ workspace = true }" if centralized else '"1.0"'
        libc_dep = "{ workspace = true }" if centralized else '"0.2"'
        proptest_dep = "{ workspace = true }" if centralized else '"1.5"'
        (root / "examples" / "sec-crate" / "Cargo.toml").write_text(
            '[package]\n'
            'name = "sec-crate"\n'
            'version = "0.1.0"\n'
            'edition.workspace = true\n'
            'rust-version.workspace = true\n\n'
            '[dependencies]\n'
            'hmac = { workspace = true }\n'
            'sha2 = { workspace = true }\n'
            f'serde = {serde_dep}\n'
            f'only-here = {only_here_dep}\n\n'
            '[build-dependencies]\n'
            f'cc = {cc_dep}\n\n'
            "[target.'cfg(unix)'.dependencies]\n"
            f'libc = {libc_dep}\n\n'
            '[lints]\n'
            'workspace = true\n',
            encoding="utf-8",
        )
        (root / "examples" / "second-crate" / "Cargo.toml").write_text(
            '[package]\n'
            'name = "second-crate"\n'
            'version = "0.1.0"\n'
            'edition.workspace = true\n'
            'rust-version.workspace = true\n\n'
            '[dev-dependencies]\n'
            'serde = { workspace = true }\n\n'
            '[build-dependencies]\n'
            f'cc = {cc_dep}\n\n'
            "[target.'cfg(unix)'.dev-dependencies]\n"
            f'libc = {libc_dep}\n\n'
            '[lints]\n'
            'workspace = true\n',
            encoding="utf-8",
        )
        for ex_name in ("ex-01", "ex-02"):
            (root / "exercises" / ex_name / "Cargo.toml").write_text(
                '[package]\n'
                f'name = "{ex_name}"\n'
                'version = "0.1.0"\n'
                'edition.workspace = true\n'
                'rust-version.workspace = true\n\n'
                '[dev-dependencies]\n'
                f'proptest = {proptest_dep}\n\n'
                '[lints]\n'
                'workspace = true\n',
                encoding="utf-8",
            )

    def test_rejects_duplicate_non_workspace_dependencies_and_allows_centralized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_compliant_workspaces(root)
            (root / "examples" / "second-crate").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\n'
                'resolver = "3"\n'
                'members = ["sec-crate", "second-crate"]\n\n'
                '[workspace.package]\n'
                'edition = "2024"\n'
                'rust-version = "1.100.1"\n\n'
                '[workspace.dependencies]\n'
                'hmac = { version = "0.13", features = ["zeroize"] }\n'
                'sha2 = { version = "0.11", features = ["zeroize"] }\n'
                'serde = "1.0"\n'
                'only-here = "0.1"\n'
                'cc = "1.0"\n'
                'libc = "0.2"\n\n'
                '[workspace.lints.rust]\n'
                'unsafe_op_in_unsafe_fn = "deny"\n\n'
                '[workspace.lints.clippy]\n'
                'undocumented_unsafe_blocks = "deny"\n'
                'missing_safety_doc = "deny"\n'
                'unwrap_used = "deny"\n'
                'expect_used = "deny"\n'
                'panic = "deny"\n'
                'indexing_slicing = "deny"\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-02").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\n'
                'resolver = "3"\n'
                'members = ["ex-01", "ex-02"]\n\n'
                '[workspace.package]\n'
                'edition = "2024"\n'
                'rust-version = "1.100.1"\n\n'
                '[workspace.dependencies]\n'
                'proptest = "1.5"\n\n'
                '[workspace.lints.rust]\n'
                'unsafe_op_in_unsafe_fn = "deny"\n\n'
                '[workspace.lints.clippy]\n'
                'undocumented_unsafe_blocks = "deny"\n'
                'missing_safety_doc = "deny"\n'
                'unwrap_used = "deny"\n'
                'expect_used = "deny"\n'
                'panic = "deny"\n'
                'indexing_slicing = "deny"\n',
                encoding="utf-8",
            )
            self._write_duplicate_workspace_dep_fixtures(root, centralized=False)

            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(
                any("examples/sec-crate/Cargo.toml" in e and "'serde'" in e and "workspace = true" in e for e in errors),
                errors,
            )
            self.assertFalse(
                any("examples/second-crate/Cargo.toml" in e and "'serde'" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("examples/sec-crate/Cargo.toml" in e and "'only-here'" in e and "workspace = true" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("examples/sec-crate/Cargo.toml" in e and "[build-dependencies] 'cc'" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("examples/second-crate/Cargo.toml" in e and "[build-dependencies] 'cc'" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("examples/sec-crate/Cargo.toml" in e and "'libc'" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("examples/second-crate/Cargo.toml" in e and "'libc'" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("exercises/ex-01/Cargo.toml" in e and "'proptest'" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("exercises/ex-02/Cargo.toml" in e and "'proptest'" in e for e in errors),
                errors,
            )

            # Centralize all member dependencies via `workspace = true` -> zero errors.
            self._write_duplicate_workspace_dep_fixtures(root, centralized=True)
            ok_errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_enforces_examples_lockfile_duplicate_ceiling_and_core_crates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_compliant_workspaces(root)
            entries = []
            for idx in range(35):
                entries.append(f'[[package]]\nname = "dup-{idx}"\nversion = "1.0.0"\n')
                entries.append(f'[[package]]\nname = "dup-{idx}"\nversion = "2.0.0"\n')
            entries.append('[[package]]\nname = "axum"\nversion = "0.7.9"\n')
            entries.append('[[package]]\nname = "axum"\nversion = "0.8.9"\n')
            (root / "examples" / "Cargo.lock").write_text("\n".join(entries), encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(any("exceeding ceiling" in e for e in errors), errors)
            self.assertTrue(any("core crate 'axum'" in e for e in errors), errors)

            (root / "examples" / "Cargo.lock").write_text(
                '[[package]]\nname = "axum"\nversion = "0.8.9"\n',
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_forbids_adhoc_system_time_unix_epoch_outside_ttl_store_clock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_compliant_workspaces(root)
            (root / "examples" / "ttl-store" / "src").mkdir(parents=True)
            (root / "examples" / "ttl-store" / "src" / "clock.rs").write_text(
                "pub fn now() { let _ = SystemTime::now().duration_since(UNIX_EPOCH); }\n",
                encoding="utf-8",
            )
            (root / "examples" / "sec-crate" / "src").mkdir(parents=True)
            (root / "examples" / "sec-crate" / "src" / "lib.rs").write_text(
                "/// Doc mentioning SystemTime::now().duration_since(UNIX_EPOCH)\n"
                "pub fn ok() {}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn t() { let _ = SystemTime::now().duration_since(UNIX_EPOCH); }\n"
                "}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, ok_errors)
            self.assertEqual(ok_errors, [])

            (root / "examples" / "sec-crate" / "src" / "auth.rs").write_text(
                "pub fn bad() { let _ = SystemTime::now().duration_since(UNIX_EPOCH); }\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, bad_errors)
            self.assertTrue(
                any("examples/sec-crate/src/auth.rs" in e and "ttl_store::clock" in e for e in bad_errors),
                bad_errors,
            )

if __name__ == "__main__":
    unittest.main()
