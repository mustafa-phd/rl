#!/usr/bin/env python3
"""Domain-aligned unit tests for `scripts/verifier/` (Cargo, CI, and symbol parity checks)."""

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
            'undocumented_unsafe_blocks = "deny"\n',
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
            'undocumented_unsafe_blocks = "deny"\n',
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
                'cc = "1.0"\n'
                'libc = "0.2"\n\n'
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
                'edition.workspace = true\n'
                'rust-version.workspace = true\n\n'
                '[dependencies]\n'
                'hmac = { workspace = true }\n'
                'sha2 = { workspace = true }\n'
                'serde = "1.0"\n'
                'only-here = "0.1"\n\n'
                '[build-dependencies]\n'
                'cc = "1.0"\n\n'
                "[target.'cfg(unix)'.dependencies]\n"
                'libc = "0.2"\n\n'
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
                'cc = "1.0"\n\n'
                "[target.'cfg(unix)'.dev-dependencies]\n"
                'libc = "0.2"\n\n'
                '[lints]\n'
                'workspace = true\n',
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
                'undocumented_unsafe_blocks = "deny"\n',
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
                    'proptest = "1.5"\n\n'
                    '[lints]\n'
                    'workspace = true\n',
                    encoding="utf-8",
                )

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
            self.assertFalse(any("'only-here'" in e for e in errors), errors)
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

            # Centralize all shared dependencies via `workspace = true` -> zero errors.
            (root / "examples" / "sec-crate" / "Cargo.toml").write_text(
                '[package]\n'
                'name = "sec-crate"\n'
                'version = "0.1.0"\n'
                'edition.workspace = true\n'
                'rust-version.workspace = true\n\n'
                '[dependencies]\n'
                'hmac = { workspace = true }\n'
                'sha2 = { workspace = true }\n'
                'serde = { workspace = true }\n'
                'only-here = "0.1"\n\n'
                '[build-dependencies]\n'
                'cc = { workspace = true }\n\n'
                "[target.'cfg(unix)'.dependencies]\n"
                'libc = { workspace = true }\n\n'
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
                'cc = { workspace = true }\n\n'
                "[target.'cfg(unix)'.dev-dependencies]\n"
                'libc = { workspace = true }\n\n'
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
                    'proptest = { workspace = true }\n\n'
                    '[lints]\n'
                    'workspace = true\n',
                    encoding="utf-8",
                )
            ok_errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, ok_errors)
            self.assertEqual(ok_errors, [])



class TestMarkdownEditionAndMiriDefaults(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, info: str, body: str) -> verify_course.CodeBlock:
        return verify_course.CodeBlock(
            file_path=root / "level-01-foundations" / "01-demo.md",
            line_no=10,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_resolve_block_edition_enforces_2024_only(self) -> None:
        root = pathlib.Path("/tmp")
        self.assertEqual(
            verify_course.resolve_block_edition(self._make_block(root, "rust", "")),
            verify_course.REQUIRED_WORKSPACE_EDITION,
        )
        for disallowed_info in (
            "rust,edition2024",
            "rust,edition2021",
            "rust,edition2018",
            "rust,edition2015",
            "rust,edition2021,edition2024",
        ):
            with self.assertRaises(ValueError):
                verify_course.resolve_block_edition(self._make_block(root, disallowed_info, ""))

    def test_verify_rust_block_enforces_2024_only_and_unsafe_op_lint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            work = root / "work"
            work.mkdir()

            # Untagged block compiles with Rust 2024 (let chains stabilized in 2024).
            stats = verify_course.Stats()
            errors: list[str] = []
            block_2024_default = self._make_block(
                root,
                "rust",
                "fn main() {\n    if let Some(x) = Some(42) && x == 42 {\n        assert_eq!(x, 42);\n    }\n}\n",
            )
            verify_course.verify_rust_block(block_2024_default, root, work, stats, errors, False)
            self.assertEqual(errors, [])
            self.assertEqual(stats.positive_ok, 1)

            # Redundant edition2024 fence tag is rejected (Rust 2024 is the sole course edition).
            stats_explicit_2024 = verify_course.Stats()
            errors_explicit_2024: list[str] = []
            block_explicit_2024 = self._make_block(
                root,
                "rust,edition2024",
                "fn main() {\n    if let Some(x) = Some(7) && x == 7 {\n        assert_eq!(x, 7);\n    }\n}\n",
            )
            verify_course.verify_rust_block(
                block_explicit_2024, root, work, stats_explicit_2024, errors_explicit_2024, False
            )
            self.assertEqual(len(errors_explicit_2024), 1)
            self.assertIn("redundant Rust edition", errors_explicit_2024[0])
            self.assertEqual(stats_explicit_2024.positive_ok, 0)

            # Legacy edition2021 fence tag is rejected outright (Rust 2024 only).
            stats_2021 = verify_course.Stats()
            errors_2021: list[str] = []
            block_2021 = self._make_block(
                root,
                "rust,edition2021",
                "fn main() {\n    let gen = 7;\n    assert_eq!(gen, 7);\n}\n",
            )
            verify_course.verify_rust_block(block_2021, root, work, stats_2021, errors_2021, False)
            self.assertEqual(len(errors_2021), 1)
            self.assertIn("disallowed legacy Rust edition", errors_2021[0])
            self.assertEqual(stats_2021.positive_ok, 0)

            # Untagged `gen` identifier fails compilation under Rust 2024 (`gen` is reserved).
            stats_gen = verify_course.Stats()
            errors_gen: list[str] = []
            block_gen = self._make_block(
                root,
                "rust",
                "fn main() {\n    let gen = 7;\n    assert_eq!(gen, 7);\n}\n",
            )
            verify_course.verify_rust_block(block_gen, root, work, stats_gen, errors_gen, False)
            self.assertEqual(len(errors_gen), 1)
            self.assertEqual(stats_gen.positive_ok, 0)

            # Untagged positive block fails on `unsafe_op_in_unsafe_fn` violation.
            stats_unsafe = verify_course.Stats()
            errors_unsafe: list[str] = []
            block_unsafe_op = self._make_block(
                root,
                "rust",
                (
                    "unsafe fn read_ptr(p: *const i32) -> i32 {\n"
                    "    *p\n"
                    "}\n"
                    "fn main() {\n"
                    "    let x = 5;\n"
                    "    assert_eq!(unsafe { read_ptr(&x) }, 5);\n"
                    "}\n"
                ),
            )
            verify_course.verify_rust_block(
                block_unsafe_op, root, work, stats_unsafe, errors_unsafe, False
            )
            self.assertEqual(len(errors_unsafe), 1)
            self.assertIn("unsafe", errors_unsafe[0].lower())

            # `compile_fail` blocks must still omit `-D warnings` so warning-only code does not pass as a near-miss.
            stats_cf = verify_course.Stats()
            errors_cf: list[str] = []
            block_cf_warning_only = self._make_block(
                root,
                "rust,compile_fail",
                "// ❌\nfn main() {\n    let unused = 1;\n}\n",
            )
            verify_course.verify_rust_block(
                block_cf_warning_only, root, work, stats_cf, errors_cf, False
            )
            self.assertEqual(len(errors_cf), 1)
            self.assertIn("unexpectedly compiled cleanly", errors_cf[0])

    def test_setup_miri_crate_and_verify_miri_block_manifest_edition_and_lints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            miri_dir = verify_course.setup_miri_crate(root)
            manifest = (miri_dir / "Cargo.toml").read_text(encoding="utf-8")
            self.assertIn('edition = "2024"', manifest)
            self.assertIn("[lints.rust]", manifest)
            self.assertIn('unsafe_op_in_unsafe_fn = "deny"', manifest)

            fake_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
            with mock.patch("verify_course.subprocess.run", return_value=fake_ok):
                stats = verify_course.Stats()
                errors: list[str] = []
                untagged_unsafe = self._make_block(
                    root,
                    "rust",
                    "fn main() {\n    let x = 1;\n    let p: *const i32 = &x;\n    assert_eq!(unsafe { *p }, 1);\n}\n",
                )
                verify_course.verify_miri_block(untagged_unsafe, root, miri_dir, stats, errors, False)
                self.assertEqual(errors, [])
                self.assertEqual(stats.miri_ok, 1)
                manifest_default = (miri_dir / "Cargo.toml").read_text(encoding="utf-8")
                self.assertIn('edition = "2024"', manifest_default)
                self.assertIn("[lints.rust]", manifest_default)
                self.assertIn('unsafe_op_in_unsafe_fn = "deny"', manifest_default)

                legacy_unsafe = self._make_block(
                    root,
                    "rust,edition2021",
                    "fn main() {\n    let gen = 1;\n    let p: *const i32 = &gen;\n    assert_eq!(unsafe { *p }, 1);\n}\n",
                )
                verify_course.verify_miri_block(legacy_unsafe, root, miri_dir, stats, errors, False)
                self.assertEqual(len(errors), 1)
                self.assertIn("disallowed legacy Rust edition", errors[0])
                self.assertEqual(stats.miri_ok, 1)
                manifest_after = (miri_dir / "Cargo.toml").read_text(encoding="utf-8")
                self.assertIn('edition = "2024"', manifest_after)



class TestRootPathsBacklinksCountsAndFeaturesParity(unittest.TestCase):
    def test_root_manifest_paths_accepts_repo_root_and_md_links_rejects_parent_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            level_dir = root / "level-12-formal"
            level_dir.mkdir(parents=True)
            ok_readme = level_dir / "README.md"
            ok_text = (
                "# Level 12\n\n"
                "> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع.\n\n"
                "راجع [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh).\n\n"
                "```bash\n"
                "cargo test --manifest-path examples/Cargo.toml -p level-12-verification\n"
                "cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants\n"
                "./examples/level-12-verification/verify_formal.sh --strict\n"
                "```\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_root_manifest_paths(ok_readme, ok_text, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_text = (
                "# Level 12\n\n"
                "> تُنفَّذ الأوامر التالية من داخل مجلد هذا المستوى (`cd level-12-formal`).\n\n"
                "شغّل `cargo test --manifest-path ../exercises/Cargo.toml -p ex-12-invariants`.\n\n"
                "```bash\n"
                "cargo test --manifest-path ../examples/Cargo.toml -p level-12-verification\n"
                "../examples/level-12-verification/verify_formal.sh --strict\n"
                "```\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_root_manifest_paths(ok_readme, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 4)
            self.assertTrue(any("cd level-NN-..." in e for e in bad_errors))
            self.assertTrue(any("--manifest-path ../" in e for e in bad_errors))
            self.assertTrue(any("../examples/*.sh" in e for e in bad_errors))

            bad_lesson = level_dir / "01-demo.md"
            lesson_errors: list[str] = []
            verify_course.verify_root_manifest_paths(
                bad_lesson,
                "```bash\ncargo test --manifest-path ../exercises/Cargo.toml -p ex-12-invariants\n```\n",
                root,
                lesson_errors,
            )
            self.assertEqual(len(lesson_errors), 1)
            self.assertIn("--manifest-path ../", lesson_errors[0])

    def test_lesson_readme_backlink_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            level_dir = root / "level-01-foundations"
            level_dir.mkdir(parents=True)
            (level_dir / "README.md").write_text("# Level 1\n", encoding="utf-8")
            lesson = level_dir / "01-demo.md"

            ok_errors: list[str] = []
            verify_course.verify_lesson_readme_backlink(
                lesson,
                "**المصادر:** [Book](https://doc.rust-lang.org/book/) | **الدليل:** [دليل المستوى](./README.md)\n",
                root,
                ok_errors,
            )
            self.assertEqual(ok_errors, [])

            ok_plain_errors: list[str] = []
            verify_course.verify_lesson_readme_backlink(
                lesson,
                "راجع [دليل المستوى](README.md#المنهج).\n",
                root,
                ok_plain_errors,
            )
            self.assertEqual(ok_plain_errors, [])

            bad_errors: list[str] = []
            verify_course.verify_lesson_readme_backlink(
                lesson,
                "**المصادر:** [Book](https://doc.rust-lang.org/book/) | **التالي:** [الرئيسية](../README.md)\n",
                root,
                bad_errors,
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("missing a relative back-link to './README.md'", bad_errors[0])

    def test_exercise_test_counts_matches_and_catches_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-03-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "tests").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-03-demo"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                "#[test]\nfn t1() {}\n#[test]\nfn t2() {}\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "boundary.rs").write_text(
                "#[test]\nfn t3() {}\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n| **`ex-03-demo`** | تمارين (3 تمارين) |\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-03-demo"
            lvl_dir.mkdir(parents=True)
            (lvl_dir / "README.md").write_text(
                "# Level 3\n\n### مختبر البداية العملي (`exercises` — 3 تمارين فاشلة عمدًا)\n",
                encoding="utf-8",
            )

            ok_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Drift in both READMEs
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n| **`ex-03-demo`** | تمارين (5 تمارين) |\n",
                encoding="utf-8",
            )
            (lvl_dir / "README.md").write_text(
                "# Level 3\n\n### مختبر البداية العملي (`exercises`)\n",
                encoding="utf-8",
            )
            drift_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, drift_errors)
            self.assertEqual(len(drift_errors), 2)
            self.assertTrue(any("exercises/README.md" in e and "(5)" in e and "(3)" in e for e in drift_errors))
            self.assertTrue(any("level-03-demo/README.md" in e and "missing declared test count" in e for e in drift_errors))

    def test_count_crate_test_functions_ignores_comments_and_raw_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crate_dir = pathlib.Path(tmp) / "ex-03-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "src" / "lib.rs").write_text(
                'const FIXTURE: &str = r#"\n'
                "#[test]\n"
                "fn inside_raw_string() {}\n"
                '"#;\n'
                "// #[test]\n"
                "// fn inside_line_comment() {}\n"
                "/*\n"
                "#[test]\n"
                "fn inside_block_comment() {}\n"
                "*/\n"
                "#[test]\n"
                "fn real_test() {}\n",
                encoding="utf-8",
            )
            self.assertEqual(verify_course._count_crate_test_functions(crate_dir), 1)

    def test_count_crate_test_functions_handles_tokio_test_and_excludes_cfg_attrs(self) -> None:
        from verifier import exercise_checks

        with tempfile.TemporaryDirectory() as tmp:
            crate_dir = pathlib.Path(tmp) / "ex-04-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "tests").mkdir(parents=True)
            (crate_dir / "src" / "lib.rs").write_text(
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[cfg_attr(not(test), expect(dead_code))]\n"
                "    #[cfg_attr(feature = \"extra\", test)]\n"
                "    #[test]\n"
                "    fn sync_unit() {}\n"
                "}\n",
                encoding="utf-8",
            )
            (crate_dir / "src" / "tokio_patterns.rs").write_text(
                'const RAW: &str = r#"\n'
                "#[tokio::test]\n"
                "async fn ignored_raw() {}\n"
                '"#;\n'
                "// #[tokio::test]\n"
                "/*\n"
                "#[tokio::test(flavor = \"multi_thread\", worker_threads = 2)]\n"
                "async fn ignored_block() {}\n"
                "*/\n"
                "#[cfg(all(test, not(loom)))]\n"
                "mod tests {\n"
                "    #[tokio::test]\n"
                "    async fn async_single() {}\n\n"
                '    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]\n'
                "    async fn async_multi_a() {}\n\n"
                '    #[::tokio::test(flavor = "multi_thread", worker_threads = 2)]\n'
                "    async fn async_multi_b() {}\n"
                "}\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "drills.rs").write_text(
                "#[test]\nfn drills_compile_and_pass() {}\n",
                encoding="utf-8",
            )
            per_file = exercise_checks._count_crate_test_functions_by_file(crate_dir)
            self.assertEqual(
                per_file,
                {
                    "src/lib.rs": 1,
                    "src/tokio_patterns.rs": 3,
                    "tests/drills.rs": 1,
                },
            )
            self.assertEqual(verify_course._count_crate_test_functions(crate_dir), 5)

    def test_all_features_flag_usage_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "examples"
            (ex_dir / "with-feat").mkdir(parents=True)
            (ex_dir / "no-feat").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["with-feat", "no-feat"]\n',
                encoding="utf-8",
            )
            (ex_dir / "with-feat" / "Cargo.toml").write_text(
                '[package]\nname = "with-feat"\nversion = "0.1.0"\n\n[features]\ndefault = []\nextra = []\n',
                encoding="utf-8",
            )
            (ex_dir / "no-feat" / "Cargo.toml").write_text(
                '[package]\nname = "no-feat"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            fmap = verify_course.collect_crate_features_map(root)
            self.assertTrue(fmap["with-feat"])
            self.assertFalse(fmap["no-feat"])

            doc = root / "README.md"
            ok_text = (
                "```bash\n"
                "cargo test --manifest-path examples/Cargo.toml -p with-feat --all-features\n"
                "cargo test --manifest-path examples/Cargo.toml -p with-feat -p no-feat --all-features\n"
                "cargo test --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "```\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_all_features_flag_usage(doc, ok_text, root, fmap, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_text = (
                "شغّل `cargo test -p no-feat --all-features`.\n\n"
                "```bash\n"
                "cargo clippy --manifest-path examples/Cargo.toml \\\n"
                "  -p no-feat --all-targets --all-features -- -D warnings\n"
                "```\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_all_features_flag_usage(doc, bad_text, root, fmap, bad_errors)
            self.assertEqual(len(bad_errors), 2)
            self.assertTrue(all("all-features lint" in e and "no-feat" in e for e in bad_errors))

    def test_main_wires_root_paths_backlinks_counts_and_all_features(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Minimal workspace with one example crate (no features) and one exercise crate (1 test)
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["demo"]\n\n'
                '[workspace.package]\nedition = "2024"\n\n'
                '[workspace.lints.rust]\nunsafe_op_in_unsafe_fn = "warn"\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo" / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\nedition.workspace = true\n\n[lints]\nworkspace = true\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo" / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (root / "examples" / "README.md").write_text(
                "# Examples\n\n- `demo`\n",
                encoding="utf-8",
            )

            (root / "exercises" / "ex-01-demo" / "src").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-01-demo"]\n\n'
                '[workspace.package]\nedition = "2024"\n\n'
                '[workspace.lints.rust]\nunsafe_op_in_unsafe_fn = "warn"\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-01-demo" / "Cargo.toml").write_text(
                '[package]\nname = "ex-01-demo"\nversion = "0.1.0"\nedition.workspace = true\n\n[lints]\nworkspace = true\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-01-demo" / "src" / "lib.rs").write_text(
                "#[test]\nfn t1() {}\n",
                encoding="utf-8",
            )
            (root / "exercises" / "README.md").write_text(
                "# Exercises\n\n| الحزمة | المفهوم |\n| --- | --- |\n| **`ex-01-demo`** | بدون عدد |\n",
                encoding="utf-8",
            )

            lvl_dir = root / "level-01-demo"
            lvl_dir.mkdir(parents=True)
            (lvl_dir / "README.md").write_text(
                "# Level 1\n\n"
                "## المنهج المرتّب (1 درس)\n\n"
                "- [1.1](./01-demo.md)\n\n"
                "```bash\n"
                "cargo test --manifest-path ../examples/Cargo.toml -p demo --all-features\n"
                "```\n\n"
                "### مختبر البداية العملي (`exercises`)\n",
                encoding="utf-8",
            )
            (lvl_dir / "01-demo.md").write_text(
                "# 1.1\n\n"
                "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                "## مثال عملي\n\n"
                "### خطأ قريب\n\n"
                "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                "## خطأ شائع\n\n"
                "## توقّع النتيجة\n\n"
                "## تحدي\n\n"
                "<details><summary>الحل</summary>ok</details>\n\n"
                "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                "# Course (1 درسًا)\n\n- [1.1](level-01-demo/01-demo.md)\n",
                encoding="utf-8",
            )

            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(["--root", str(root)])
            self.assertEqual(rc, 1)
            err_text = stderr_buf.getvalue()
            self.assertIn("root-path lint", err_text)
            self.assertIn("nav-parity lint", err_text)
            self.assertIn("exercise-count lint", err_text)
            self.assertIn("all-features lint", err_text)



class TestWorkspaceCargoCommandValidation(unittest.TestCase):
    def _create_workspaces(self, root: pathlib.Path) -> verify_course.WorkspaceCargoCatalog:
        ex_crate = root / "examples" / "demo-app"
        (ex_crate / "src").mkdir(parents=True)
        (ex_crate / "examples").mkdir(parents=True)
        (root / "examples" / "Cargo.toml").write_text(
            '[workspace]\nresolver = "3"\nmembers = ["demo-app"]\n',
            encoding="utf-8",
        )
        (ex_crate / "Cargo.toml").write_text(
            '[package]\nname = "demo-app"\nversion = "0.1.0"\n\n'
            '[features]\ndefault = []\nserde = []\n',
            encoding="utf-8",
        )
        (ex_crate / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
        (ex_crate / "examples" / "sim.rs").write_text("fn main() {}\n", encoding="utf-8")

        lab_crate = root / "exercises" / "ex-01-lab"
        (lab_crate / "src").mkdir(parents=True)
        (root / "exercises" / "Cargo.toml").write_text(
            '[workspace]\nresolver = "3"\nmembers = ["ex-01-lab"]\n',
            encoding="utf-8",
        )
        (lab_crate / "Cargo.toml").write_text(
            '[package]\nname = "ex-01-lab"\nversion = "0.1.0"\n\n'
            '[features]\ndefault = []\naudit-tags = []\n',
            encoding="utf-8",
        )
        (lab_crate / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
        return verify_course.collect_workspace_cargo_metadata(root)

    def test_valid_workspace_cargo_commands_and_scoped_cd_blocks_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                "cargo run --manifest-path examples/Cargo.toml -p demo-app --bin demo-app\n"
                "cargo run --manifest-path examples/Cargo.toml -p demo-app --example sim --features serde\n"
                "cargo test --manifest-path exercises/Cargo.toml -p ex-01-lab --features audit-tags\n"
                "# Generic illustrative snippets outside workspace must be ignored:\n"
                "cargo flamegraph --profile profiling --bin my-service\n"
                "RUSTFLAGS=\"-C force-frame-pointers=yes\" cargo build --profile profiling\n"
                "docker run --rm rust:1.100-bookworm bash -lc \"cargo test --manifest-path examples/Cargo.toml -p demo-app\"\n"
                "```\n\n"
                "```bash\n"
                "cd exercises\n"
                "cargo test -p ex-01-lab --features audit-tags\n"
                "```\n\n"
                "Inline: `cargo test --manifest-path exercises/Cargo.toml -p ex-01-lab` "
                "and `cargo test --manifest-path exercises/Cargo.toml -p <crate>`.\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(errors, [])

    def test_rejects_missing_manifest_path_outside_cd_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                "cargo asm --lib -p demo-app sum_squares\n"
                "```\n\n"
                "Inline: `cargo +nightly miri test -p ex-01-lab`.\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("demo-app" in e and "--manifest-path examples/Cargo.toml" in e for e in errors))
            self.assertTrue(any("ex-01-lab" in e and "--manifest-path exercises/Cargo.toml" in e for e in errors))

    def test_rejects_mismatched_manifest_and_unknown_package_target_feature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                "cargo test --manifest-path examples/Cargo.toml -p ex-01-lab\n"
                "cargo test --manifest-path examples/Cargo.toml -p nonexistent-crate\n"
                "cargo run --manifest-path examples/Cargo.toml -p demo-app --example missing_ex\n"
                "cargo run --manifest-path examples/Cargo.toml -p demo-app --bin missing_bin\n"
                "cargo test --manifest-path examples/Cargo.toml -p demo-app --features missing_feat\n"
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(len(errors), 5)
            self.assertTrue(any("belongs to 'exercises/Cargo.toml'" in e for e in errors))
            self.assertTrue(any("unknown workspace package 'nonexistent-crate'" in e for e in errors))
            self.assertTrue(any("unknown '--example missing_ex'" in e for e in errors))
            self.assertTrue(any("unknown '--bin missing_bin'" in e for e in errors))
            self.assertTrue(any("unknown '--features missing_feat'" in e for e in errors))

    def test_subshell_cd_does_not_leak_and_preserves_outer_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                "(cd examples && cargo test -p demo-app)\n"
                "cargo test -p demo-app\n"
                "```\n\n"
                "```bash\n"
                "cd exercises && (cd examples && cargo test -p demo-app) && cargo test -p ex-01-lab\n"
                "```\n\n"
                "```bash\n"
                "((cd examples && cargo test -p demo-app) && cargo test -p demo-app)\n"
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(all("demo-app" in e and "--manifest-path examples/Cargo.toml" in e for e in errors))

    def test_quoted_and_escaped_separators_substitutions_and_unmatched_parens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                'RUSTFLAGS="a;b" cargo test --manifest-path exercises/Cargo.toml -p nonexistent-pkg\n'
                "RUSTFLAGS='a && b | c' cargo test --manifest-path exercises/Cargo.toml -p missing-single\n"
                "FOO=a\\;b cargo test --manifest-path exercises/Cargo.toml -p missing-escaped\n"
                "echo $(pwd) && cargo test --manifest-path exercises/Cargo.toml -p missing-after-subst\n"
                "cargo test --manifest-path examples/Cargo.toml -p demo-app )\n"
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(any("nonexistent-pkg" in e for e in errors))
            self.assertTrue(any("missing-single" in e for e in errors))
            self.assertTrue(any("missing-escaped" in e for e in errors))
            self.assertTrue(any("missing-after-subst" in e for e in errors))



class TestWorkflowPolicyGuard(unittest.TestCase):
    _VALID_VERIFY_YML = (
        "name: Verify Course Lessons\n\n"
        "on:\n"
        "  workflow_dispatch:\n\n"
        "permissions:\n"
        "  contents: read\n\n"
        "jobs:\n"
        "  verify:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo ok\n"
    )
    _VALID_INSTANT_MERGE_YML = (
        "name: Instant Merge PRs\n\n"
        "on:\n"
        "  pull_request:\n"
        "    types: [opened, reopened, synchronize, ready_for_review]\n\n"
        "jobs:\n"
        "  merge:\n"
        "    runs-on: ubuntu-latest\n"
        "    if: >-\n"
        "      !github.event.pull_request.draft &&\n"
        "      github.event.pull_request.head.repo.full_name == github.repository\n"
        "    permissions:\n"
        "      contents: write\n"
        "      pull-requests: write\n"
        "    steps:\n"
        "      - name: Merge PR\n"
        "        run: |\n"
        "          gh pr merge \"$PR_URL\" --squash --delete-branch --match-head-commit \"$HEAD_SHA\"\n"
    )

    def _write_workflows(
        self,
        root: pathlib.Path,
        verify_yml: str | None = None,
        instant_merge_yml: str | None = None,
    ) -> None:
        wf_dir = root / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        if verify_yml is not None:
            (wf_dir / "verify-lessons.yml").write_text(verify_yml, encoding="utf-8")
        if instant_merge_yml is not None:
            (wf_dir / "instant-merge.yml").write_text(instant_merge_yml, encoding="utf-8")

    def test_valid_workflows_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, self._VALID_INSTANT_MERGE_YML)
            errors: list[str] = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_pull_request_or_push_in_verify_lessons(self) -> None:
        for bad_on in (
            "on:\n  workflow_dispatch:\n  pull_request:\n",
            "on: [workflow_dispatch, push]\n",
            "on:\n  - workflow_dispatch\n  - schedule\n",
        ):
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                bad_verify = self._VALID_VERIFY_YML.replace(
                    "on:\n  workflow_dispatch:\n", bad_on
                )
                self._write_workflows(root, bad_verify, self._VALID_INSTANT_MERGE_YML)
                errors: list[str] = []
                verify_course.verify_workflow_policy(root, errors)
                self.assertTrue(
                    any("workflow_dispatch`-only" in e for e in errors),
                    f"Expected workflow_dispatch-only failure for {bad_on!r}, got: {errors}",
                )

    def test_rejects_missing_or_weakened_instant_merge_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, None)
            errors: list[str] = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(any("instant-merge.yml" in e and "missing" in e for e in errors))

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            weak_if = self._VALID_INSTANT_MERGE_YML.replace(
                "!github.event.pull_request.draft &&", "true &&"
            )
            self._write_workflows(root, self._VALID_VERIFY_YML, weak_if)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(any("draft" in e for e in errors), errors)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            no_match_head = self._VALID_INSTANT_MERGE_YML.replace(
                "--match-head-commit \"$HEAD_SHA\"", ""
            )
            self._write_workflows(root, self._VALID_VERIFY_YML, no_match_head)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(any("--match-head-commit" in e for e in errors), errors)

    def test_rejects_unguarded_multi_job_and_commented_gh_merge_and_allows_line_continuation(
        self,
    ) -> None:
        # 1. Multi-job workflow where a second job has write perms without `if:` guard.
        multi_job_write = (
            self._VALID_INSTANT_MERGE_YML
            + "  helper:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: write\n"
            "    steps:\n"
            "      - run: echo hi\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, multi_job_write)
            errors: list[str] = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(
                any("helper" in e and "draft" in e for e in errors),
                errors,
            )

        # 2. Multi-job workflow where an unguarded job invokes `gh pr merge`.
        multi_job_merge = (
            "name: Instant Merge PRs\n\n"
            "on:\n"
            "  pull_request:\n\n"
            "jobs:\n"
            "  guard_only:\n"
            "    runs-on: ubuntu-latest\n"
            "    if: >-\n"
            "      !github.event.pull_request.draft &&\n"
            "      github.event.pull_request.head.repo.full_name == github.repository\n"
            "    steps:\n"
            "      - run: echo guarded\n"
            "  sneaky_merge:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: write\n"
            "      pull-requests: write\n"
            "    steps:\n"
            "      - run: gh pr merge \"$PR_URL\" --squash --match-head-commit \"$HEAD_SHA\"\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, multi_job_merge)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(
                any("sneaky_merge" in e and "draft" in e for e in errors),
                errors,
            )

        # 3. Commented `# gh pr merge --match-head-commit` must not satisfy policy.
        commented_merge = self._VALID_INSTANT_MERGE_YML.replace(
            'gh pr merge "$PR_URL" --squash --delete-branch --match-head-commit "$HEAD_SHA"',
            '# gh pr merge "$PR_URL" --squash --match-head-commit "$HEAD_SHA"\n'
            '          gh pr merge "$PR_URL" --squash --delete-branch',
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, commented_merge)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(any("--match-head-commit" in e for e in errors), errors)

        # 4. Backslash line continuation with `--match-head-commit` on the next line passes.
        continued_merge = self._VALID_INSTANT_MERGE_YML.replace(
            'gh pr merge "$PR_URL" --squash --delete-branch --match-head-commit "$HEAD_SHA"',
            'gh pr merge "$PR_URL" \\\n'
            '            --squash --delete-branch \\\n'
            '            --match-head-commit "$HEAD_SHA"',
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, continued_merge)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertEqual(errors, [])



class TestSharedCrateMetadataDiscoveryAndCiParity(unittest.TestCase):
    def test_helper_crate_isolated_from_starter_fail_and_panics_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-01-mini" / "src").mkdir(parents=True)
            (ex_dir / "ex-helper" / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-01-mini", "ex-helper"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-01-mini" / "Cargo.toml").write_text(
                '[package]\nname = "ex-01-mini"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-helper" / "Cargo.toml").write_text(
                '[package]\nname = "ex-helper"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[package.metadata.rl]\nrole = "helper"\n',
                encoding="utf-8",
            )

            helpers = verify_course.discover_helper_exercise_crates(root)
            self.assertEqual([pkg for pkg, _ in helpers], ["ex-helper"])

            # 1. Passing helper + failing starter -> 0 errors, helper excluded from workspace run
            calls_ok: list[list[str]] = []

            def fake_run_ok(cmd, **kwargs):  # type: ignore[no-untyped-def]
                calls_ok.append(list(cmd))
                if "-p" in cmd and "ex-helper" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats_ok = verify_course.Stats()
            errors_ok: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run_ok):
                verify_course.verify_starter_tests_fail(root, stats_ok, errors_ok)
            self.assertEqual(errors_ok, [])
            self.assertEqual(len(calls_ok), 2)
            self.assertIn("-p", calls_ok[0])
            self.assertIn("ex-helper", calls_ok[0])
            self.assertIn("--exclude", calls_ok[1])
            self.assertIn("ex-helper", calls_ok[1])

            # 2. Panicking helper -> reported as hard error instead of being masked
            def fake_run_helper_panic(cmd, **kwargs):  # type: ignore[no-untyped-def]
                if "-p" in cmd and "ex-helper" in cmd:
                    return subprocess.CompletedProcess(
                        cmd,
                        101,
                        stdout="",
                        stderr="thread 'main' panicked at guard_kit_tests.rs:10: assertion failed\n",
                    )
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats_panic = verify_course.Stats()
            errors_panic: list[str] = []
            with mock.patch.object(
                verify_course.subprocess, "run", side_effect=fake_run_helper_panic
            ):
                verify_course.verify_starter_tests_fail(root, stats_panic, errors_panic)
            self.assertEqual(len(errors_panic), 1)
            self.assertIn("helper-crate lint (ex-helper)", errors_panic[0])
            self.assertIn("panicked", errors_panic[0])

    def test_discover_miri_and_nostd_crates_dynamically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Miri-eligible unsafe crate (in ALLOWED_UNSAFE_CRATES)
            (root / "examples" / "rl-alloc-counter" / "src").mkdir(parents=True)
            (root / "examples" / "rl-alloc-counter" / "Cargo.toml").write_text(
                '[package]\nname = "rl-alloc-counter"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            # Miri opt-out unsafe crate
            (root / "examples" / "level-08-performance" / "src").mkdir(parents=True)
            (root / "examples" / "level-08-performance" / "Cargo.toml").write_text(
                '[package]\nname = "level-08-performance"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[package.metadata.rl]\nmiri = false\n",
                encoding="utf-8",
            )
            # Pure no_std crate with [features]
            (root / "examples" / "rl-test-utils" / "src").mkdir(parents=True)
            (root / "examples" / "rl-test-utils" / "Cargo.toml").write_text(
                '[package]\nname = "rl-test-utils"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\nzeroize = []\n",
                encoding="utf-8",
            )
            (root / "examples" / "rl-test-utils" / "src" / "lib.rs").write_text(
                "#![no_std]\npub fn ok() {}\n",
                encoding="utf-8",
            )
            # Conditional cfg_attr(not(test), no_std) crate without features
            (root / "exercises" / "ex-10-nostd-mmio" / "src").mkdir(parents=True)
            (root / "exercises" / "ex-10-nostd-mmio" / "Cargo.toml").write_text(
                '[package]\nname = "ex-10-nostd-mmio"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs").write_text(
                "#![cfg_attr(not(test), no_std)]\npub fn ok() {}\n",
                encoding="utf-8",
            )
            # Doc-comment-only mention must NOT be discovered as no_std
            (root / "exercises" / "ex-guard-kit" / "src").mkdir(parents=True)
            (root / "exercises" / "ex-guard-kit" / "Cargo.toml").write_text(
                '[package]\nname = "ex-guard-kit"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[package.metadata.rl]\nrole = "helper"\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-guard-kit" / "src" / "lib.rs").write_text(
                "//! Mentions `#![cfg_attr(not(test), no_std)]` in docs only.\npub fn ok() {}\n",
                encoding="utf-8",
            )

            miri_found = verify_course.discover_miri_eligible_unsafe_crates(root)
            self.assertEqual([pkg for pkg, _ in miri_found], ["rl-alloc-counter"])

            nostd_found = verify_course.discover_nostd_crates(root)
            self.assertEqual(
                [(ws, pkg, has_feat) for ws, pkg, _p, has_feat in nostd_found],
                [
                    ("examples", "rl-test-utils", True),
                    ("exercises", "ex-10-nostd-mmio", False),
                ],
            )

            # Workflow parity reports all missing steps
            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(
                "steps:\n"
                "  - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --no-run\n"
                "  - run: cargo check --locked --manifest-path examples/Cargo.toml -p rl-test-utils\n",
                encoding="utf-8",
            )
            missing_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, missing_errors)
            self.assertTrue(any("ex-guard-kit" in e for e in missing_errors), missing_errors)
            self.assertTrue(
                any("default Miri test step" in e and "rl-alloc-counter" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("Tree Borrows + Strict Provenance" in e and "rl-alloc-counter" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("rl-test-utils --no-default-features" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("ex-10-nostd-mmio" in e for e in missing_errors),
                missing_errors,
            )

            # Complete workflow passes with 0 errors
            wf.write_text(
                "steps:\n"
                "  - run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-guard-kit\n"
                "  - run: cargo check --locked --manifest-path examples/Cargo.toml -p rl-test-utils --no-default-features\n"
                "  - run: cargo check --locked --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio\n"
                "  - run: cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p rl-alloc-counter\n"
                "  - env:\n"
                '      MIRIFLAGS: "-Zmiri-tree-borrows -Zmiri-strict-provenance"\n'
                "    run: cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p rl-alloc-counter\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])



class TestConsolidatedStdlibParserGuardrails(unittest.TestCase):
    """Regression tests for all 6 consolidated stdlib-parser guardrail subsystems."""

    # --- Subsystem 1: Rust 2024 Safety Comments ---

    def test_safety_comment_on_assignment_line_passes_without_false_positive(self) -> None:
        src = (
            "pub fn ok(p: *const u8) -> u8 {\n"
            "    let a = // SAFETY: pointer is aligned and valid for read.\n"
            "        unsafe { *p };\n"
            "    let b = /* SAFETY: pointer is non-null and initialized. */\n"
            "        unsafe { *p };\n"
            "    a.wrapping_add(b)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            loom_src = root / "examples" / "level-04-loom" / "src"
            loom_src.mkdir(parents=True)
            (loom_src / "lib.rs").write_text(src, encoding="utf-8")
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            self.assertEqual(errors, [])

    def test_safety_comment_rejects_same_line_piggybacking_and_prior_literals(self) -> None:
        bypass_cases = {
            "two_unsafe_same_line_semicolon": (
                "pub fn f(p: *const u8, q: *const u8) -> u8 {\n"
                "    // SAFETY: first dereference is sound.\n"
                "    let a = unsafe { *p }; let b = unsafe { *q };\n"
                "    a.wrapping_add(b)\n"
                "}\n"
            ),
            "two_unsafe_same_line_tuple": (
                "pub fn f(p: *const u8, q: *const u8) -> (u8, u8) {\n"
                "    // SAFETY: first dereference is sound.\n"
                "    (unsafe { *p }, unsafe { *q })\n"
                "}\n"
            ),
            "prior_statement_same_line": (
                "pub fn f(p: *const u8) -> u8 {\n"
                "    // SAFETY: supposedly covers next line.\n"
                "    let _ = 1u8; unsafe { *p }\n"
                "}\n"
            ),
            "prior_string_literal_same_line": (
                "pub fn f(p: *const u8) -> usize {\n"
                "    // SAFETY: supposedly covers next line.\n"
                '    let _ = "abc".len() + unsafe { *p as usize };\n'
                "    0\n"
                "}\n"
            ),
        }
        for name, src in bypass_cases.items():
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    loom_src = root / "examples" / "level-04-loom" / "src"
                    loom_src.mkdir(parents=True)
                    (loom_src / "lib.rs").write_text(src, encoding="utf-8")
                    (root / "examples" / "Cargo.toml").write_text(
                        '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                        encoding="utf-8",
                    )
                    errors: list[str] = []
                    verify_course.verify_unsafe_code_governance(root, errors)
                    self.assertEqual(
                        len(errors),
                        1,
                        f"Expected piggybacking case {name!r} to report 1 error, got {errors}",
                    )
                    self.assertIn("// SAFETY:", errors[0])

    # --- Subsystem 2: Typestate `where` Clauses & Masked Public Types ---

    def test_typestate_where_clause_catches_bypass_and_accepts_sealed(self) -> None:
        bad_where_code = (
            "use core::marker::PhantomData;\n"
            "pub struct Draft;\n"
            "pub struct Session<S>\n"
            "where\n"
            "    S: Copy,\n"
            "{\n"
            "    pub secret: u32,\n"
            "    _state: PhantomData<S>,\n"
            "}\n"
            "impl Session<Draft> where Draft: Copy {\n"
            "    pub fn new() -> Self { Self { secret: 1, _state: PhantomData } }\n"
            "}\n"
        )
        bad_errors: list[str] = []
        verify_course._verify_typestate_code(
            bad_where_code,
            "level-02/demo.md:1",
            bad_errors,
            require_inline_mod=True,
            check_sealed_unit_markers=True,
        )
        self.assertTrue(any("`mod` boundary" in e for e in bad_errors), bad_errors)
        self.assertTrue(any("`pub` fields" in e for e in bad_errors), bad_errors)
        self.assertTrue(any("PhantomData<fn() ->" in e for e in bad_errors), bad_errors)
        self.assertTrue(any("`mod sealed`" in e for e in bad_errors), bad_errors)

        good_where_code = (
            "mod session {\n"
            "    use core::marker::PhantomData;\n"
            "    mod sealed {\n"
            "        pub trait Sealed {}\n"
            "        impl Sealed for super::Active {}\n"
            "    }\n"
            "    pub struct Active(());\n"
            "    pub struct Session<S>\n"
            "    where\n"
            "        S: sealed::Sealed,\n"
            "    {\n"
            "        secret: u32,\n"
            "        _state: PhantomData<fn() -> S>,\n"
            "    }\n"
            "    impl Session<Active> where Active: sealed::Sealed {\n"
            "        pub fn new() -> Self { Self { secret: 1, _state: PhantomData } }\n"
            "    }\n"
            "}\n"
        )
        good_errors: list[str] = []
        verify_course._verify_typestate_code(
            good_where_code,
            "level-02/demo.md:1",
            good_errors,
            require_inline_mod=True,
            check_sealed_unit_markers=True,
        )
        self.assertEqual(good_errors, [])

    def test_collect_exercise_public_types_scans_masked_rust2024_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-01-demo" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "// pub struct CommentGhost;\n"
                "/* outer /* pub enum NestedCommentGhost {} */ pub struct BlockGhost; */\n"
                'const S1: &str = "pub struct StringGhost;";\n'
                'const S2: &str = r#"pub enum RawStringGhost {}"#;\n'
                'const S3: &[u8] = b"pub struct ByteStringGhost;";\n'
                'const S4: &core::ffi::CStr = c"pub struct CStringGhost;";\n'
                "pub struct RealPublicStruct;\n"
                "pub enum RealPublicEnum { A }\n",
                encoding="utf-8",
            )
            found = verify_course._collect_exercise_public_types(src_dir, repo_root=root)
            self.assertEqual(set(found.keys()), {"RealPublicStruct", "RealPublicEnum"})

    # --- Subsystem 3: Markdown Fences, Tables & L6.1 Auth Ownership ---

    def test_comma_tagged_rust_fences_and_multi_column_tables_and_l61_walkthroughs(self) -> None:
        md_with_tagged_fences = (
            "```rust,no_run\n"
            "fn pae_encode(pieces: &[&[u8]]) -> Vec<u8> { Vec::new() }\n"
            "```\n"
            "```rust,ignore\n"
            "fn ignored_block() {}\n"
            "```\n"
        )
        blocks = verify_course._extract_rust_block_bodies_with_lines(md_with_tagged_fences)
        self.assertEqual(len(blocks), 2)
        self.assertIn("pae_encode", blocks[0][1])
        self.assertIn("ignored_block", blocks[1][1])

        jwt_matrix_non_first_col = (
            "| # | Attack Vector | Mitigation |\n"
            "|---|---|---|\n"
            "| 1 | `alg: none` bypass | Pin algorithm |\n"
            "| 2 | `kid` path traversal | Strict allowlist |\n"
            "| 3 | `jku` / `x5u` SSRF | Disable header URLs |\n"
        )
        self.assertTrue(verify_course._has_jwt_attack_matrix_table(jwt_matrix_non_first_col))

        transport_non_first_col = (
            "| # | Protocol | Handshake |\n"
            "|---|---|---|\n"
            "| 1 | TLS 1.3 | 1-RTT |\n"
            "| 2 | QUIC | 0/1-RTT UDP |\n"
            "| 3 | Noise | XX / IK |\n"
        )
        self.assertTrue(verify_course._has_transport_comparison_table(transport_non_first_col))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l53 = root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
            l61 = (
                root
                / "level-06-web-and-application-security"
                / "01-authentication-identity-and-ato.md"
            )
            l92b = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
            )
            for p in (l53, l61, l92b):
                p.parent.mkdir(parents=True, exist_ok=True)

            l53.write_text(
                "Cancel-Safety + Single-Flight\n"
                "PAE [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)\n"
                "[6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)\n",
                encoding="utf-8",
            )
            l61.write_text(
                jwt_matrix_non_first_col
                + "\n```rust,no_run\n"
                + "fn encode_pae(pieces: &[&[u8]]) -> Vec<u8> { Vec::new() }\n"
                + "```\n"
                + "JWKS rotation: Publish -> Wait Cache TTL -> Switch Signing -> Retire\n"
                + "OAuth2 state vs nonce prevents CSRF and Login Mixing.\n"
                + "[5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)\n"
                + "[9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)\n",
                encoding="utf-8",
            )
            l92b.write_text(
                "| Feature | JWT | PASETO |\n|---|---|---|\n| Alg | Header | Versioned |\n"
                "```rust,no_run\nfn encode_pae(pieces: &[&[u8]]) -> Vec<u8> { Vec::new() }\n```\n"
                "[5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)\n"
                "[6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, errors)
            self.assertTrue(
                any("01-authentication-identity-and-ato.md" in e and "PAE" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any(
                    "01-authentication-identity-and-ato.md" in e
                    and "4-stage JWKS rotation walkthrough" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "01-authentication-identity-and-ato.md" in e
                    and "OAuth2 state/nonce walkthrough" in e
                    for e in errors
                ),
                errors,
            )

    # --- Subsystem 4: Shared Cargo Workspace & Feature Resolver ---

    def test_cargo_resolver_default_features_override_dep_feat_cross_workspace_and_sibling_ws(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Workspace 1: examples/
            ex_ws = root / "examples"
            ex_ws.mkdir(parents=True)
            (ex_ws / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["shared-lib", "consumer", "leaf-opt"]\n\n'
                "[workspace.dependencies]\n"
                'shared-lib = { path = "shared-lib", default-features = false }\n'
                'leaf-opt = { path = "leaf-opt", default-features = false }\n'
                'serde = "1.0"\n'
                'tokio = "1.0"\n'
                'weak-ext = "1.0"\n',
                encoding="utf-8",
            )

            # leaf-opt has optional `tokio` enabled by feature `rt`, and optional `weak-ext` enabled by `w`
            leaf_dir = ex_ws / "leaf-opt"
            leaf_dir.mkdir()
            (leaf_dir / "Cargo.toml").write_text(
                '[package]\nname = "leaf-opt"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'tokio = { workspace = true, optional = true }\n'
                'weak-ext = { workspace = true, optional = true }\n\n'
                "[features]\n"
                'default = ["dep:tokio"]\n'
                'rt = ["tokio/full"]\n'
                'w = ["dep:weak-ext"]\n',
                encoding="utf-8",
            )

            # shared-lib has:
            # - default feature enabling `serde/derive` (dep/feat activates optional serde)
            # - feature `with-leaf-rt` activating `leaf-opt/rt` (strong dep/feat into path dep)
            # - feature `weak-only` activating `leaf-opt?/w` (weak dep?/feat does NOT enable optional leaf-opt)
            shared_dir = ex_ws / "shared-lib"
            shared_dir.mkdir()
            (shared_dir / "Cargo.toml").write_text(
                '[package]\nname = "shared-lib"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'serde = { workspace = true, optional = true }\n'
                'leaf-opt = { workspace = true, optional = true }\n\n'
                "[features]\n"
                'default = ["serde/derive"]\n'
                'with-leaf-rt = ["leaf-opt/rt"]\n'
                'weak-only = ["leaf-opt?/w"]\n',
                encoding="utf-8",
            )

            # consumer in examples/ uses `workspace = true` sibling dep
            consumer_dir = ex_ws / "consumer"
            consumer_dir.mkdir()
            (consumer_dir / "Cargo.toml").write_text(
                '[package]\nname = "consumer"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                "shared_alias = { package = \"shared-lib\", workspace = true, default-features = true }\n",
                encoding="utf-8",
            )

            # Workspace 2: exercises/ (cross-workspace boundary!)
            drill_ws = root / "exercises"
            drill_ws.mkdir(parents=True)
            (drill_ws / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-default-override", "ex-dep-feat", "ex-weak-only"]\n\n'
                "[workspace.dependencies]\n"
                'shared-lib = { path = "../examples/shared-lib", default-features = false }\n',
                encoding="utf-8",
            )

            # Case A: member `default-features = true` overrides workspace `default-features = false`
            # AND crosses into examples/ workspace where `serde.workspace = true` is defined!
            ex_a = drill_ws / "ex-default-override"
            ex_a.mkdir()
            (ex_a / "Cargo.toml").write_text(
                '[package]\nname = "ex-default-override"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                "shared-lib = { workspace = true, default-features = true }\n",
                encoding="utf-8",
            )

            # Case B: `with-leaf-rt` triggers `leaf-opt/rt` -> `tokio/full` across workspace boundary
            ex_b = drill_ws / "ex-dep-feat"
            ex_b.mkdir()
            (ex_b / "Cargo.toml").write_text(
                '[package]\nname = "ex-dep-feat"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'shared-lib = { workspace = true, features = ["with-leaf-rt"] }\n',
                encoding="utf-8",
            )

            # Case C: `weak-only` triggers `leaf-opt?/w`, which must NOT enable optional `leaf-opt`
            ex_c = drill_ws / "ex-weak-only"
            ex_c.mkdir()
            (ex_c / "Cargo.toml").write_text(
                '[package]\nname = "ex-weak-only"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'shared-lib = { workspace = true, features = ["weak-only"] }\n',
                encoding="utf-8",
            )

            # 1. Member `default-features = true` + `dep/feat` (`serde/derive`) + cross-workspace resolution
            ext_a = verify_course._crate_external_dependency_names(
                ex_a / "Cargo.toml", {"ex-default-override"}, root
            )
            self.assertEqual(ext_a, {"serde"})

            # 2. Transitive `dep/feat` forwarding (`leaf-opt/rt` -> `tokio/full`)
            ext_b = verify_course._crate_external_dependency_names(
                ex_b / "Cargo.toml", {"ex-dep-feat"}, root
            )
            self.assertEqual(ext_b, {"tokio"})

            # 3. Weak `dep?/feat` does NOT activate unenabled optional dep
            ext_c = verify_course._crate_external_dependency_names(
                ex_c / "Cargo.toml", {"ex-weak-only"}, root
            )
            self.assertEqual(ext_c, set())

            # 4. `_iter_local_workspace_path_deps` includes `workspace = true` sibling path deps
            sibling_deps = verify_course._iter_local_workspace_path_deps(consumer_dir, root)
            self.assertEqual(sibling_deps, [shared_dir.resolve()])

    # --- Subsystem 5: Miri Test Flag Parity & CommonMark Bibliography Links ---

    def test_miri_test_matcher_rejects_no_run_and_doc_flags(self) -> None:
        base_cmd = [
            "cargo",
            "+nightly",
            "miri",
            "test",
            "--locked",
            "--manifest-path",
            "examples/Cargo.toml",
            "-p",
            "level-07-unsafe-miri",
        ]
        tb_env = {"MIRIFLAGS": "-Zmiri-tree-borrows -Zmiri-strict-provenance"}
        self.assertTrue(
            verify_course._cargo_command_matches_miri_test({}, base_cmd, "level-07-unsafe-miri", False)
        )
        self.assertTrue(
            verify_course._cargo_command_matches_miri_test(tb_env, base_cmd, "level-07-unsafe-miri", True)
        )
        for bad_flag in ("--no-run", "--doc"):
            self.assertFalse(
                verify_course._cargo_command_matches_miri_test(
                    {}, [*base_cmd, bad_flag], "level-07-unsafe-miri", False
                )
            )
            self.assertFalse(
                verify_course._cargo_command_matches_miri_test(
                    tb_env, [*base_cmd, bad_flag], "level-07-unsafe-miri", True
                )
            )

    def test_commonmark_bibliography_links_fqdn_dots_and_post_pipe_citations(self) -> None:
        self.assertEqual(
            verify_course._untrusted_mirror_domain("https://practice-rust.beatai.org./ch1.html"),
            "practice-rust.beatai.org",
        )
        self.assertEqual(
            verify_course.normalize_source_url("https://Doc.Rust-Lang.org./book/#intro"),
            "https://doc.rust-lang.org/book",
        )

        self.assertEqual(
            verify_course.extract_markdown_http_link_urls(
                "[Wiki](https://en.wikipedia.org/wiki/Rust_(programming_language) 'Wiki')"
            ),
            ["https://en.wikipedia.org/wiki/Rust_(programming_language)"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "مصادر.txt").write_text(
                "- Official Book — https://doc.rust-lang.org/book/\n",
                encoding="utf-8",
            )
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                '**المصادر:** [Titled](https://practice-rust.beatai.org/ch1.html "Rust Mirror")، '
                "[Angle](<https://practice-rust.beatai.org./ch2.html>)، "
                "[Book](https://doc.rust-lang.org./book/ 'Official Book') | "
                "[PostPipe](https://unlisted.example.org/spec)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_bibliography_parity(root, errors)
            self.assertTrue(any("ch1.html" in e and "untrusted mirror" in e for e in errors), errors)
            self.assertTrue(any("ch2.html" in e and "untrusted mirror" in e for e in errors), errors)
            self.assertTrue(
                any("unlisted.example.org/spec" in e and "missing from مصادر.txt" in e for e in errors),
                errors,
            )
            # Valid titled link with trailing FQDN dot normalized against مصادر.txt must NOT fail
            self.assertFalse(any("doc.rust-lang.org" in e for e in errors), errors)

    # --- Subsystem 6: Fail-Closed Stdlib YAML Parser & Per-Job Policy Binding ---

    def test_yaml_workflow_flow_mappings_malformed_fail_closed_and_cross_job_split(self) -> None:
        valid_verify = (
            "name: Verify\n"
            "on:\n"
            "  workflow_dispatch:\n"
            "jobs:\n"
            "  verify:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo ok\n"
        )
        valid_merge_flow = (
            "name: Instant Merge PRs\n"
            "on: { pull_request: { types: [opened, synchronize] } }\n"
            "jobs:\n"
            "  merge:\n"
            "    runs-on: ubuntu-latest\n"
            "    if: >-\n"
            "      !github.event.pull_request.draft &&\n"
            "      github.event.pull_request.head.repo.full_name == github.repository\n"
            "    permissions: { contents: write, pull-requests: write }\n"
            "    steps:\n"
            '      - run: gh pr merge "$PR_URL" --squash --match-head-commit "$HEAD_SHA"\n'
        )

        # 1. Valid flow-mapping instant-merge workflow passes
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "verify-lessons.yml").write_text(valid_verify, encoding="utf-8")
            (wf_dir / "instant-merge.yml").write_text(valid_merge_flow, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertEqual(errors, [])

        # 2. Flow mapping `on: { workflow_dispatch: {}, pull_request: {} }` in verify-lessons.yml is rejected
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            bad_verify_flow = (
                "name: Verify\n"
                "on: { workflow_dispatch: {}, pull_request: {} }\n"
                "jobs:\n"
                "  verify:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: echo ok\n"
            )
            (wf_dir / "verify-lessons.yml").write_text(bad_verify_flow, encoding="utf-8")
            (wf_dir / "instant-merge.yml").write_text(valid_merge_flow, encoding="utf-8")
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(
                any("workflow_dispatch`-only" in e and "pull_request" in e for e in errors),
                errors,
            )

        # 3. Cross-job permission split bypass: job A has write perms + guard, job B has gh pr merge + guard
        cross_job_split = (
            "name: Instant Merge PRs\n"
            "on:\n"
            "  pull_request:\n"
            "jobs:\n"
            "  perms_holder:\n"
            "    runs-on: ubuntu-latest\n"
            "    if: >-\n"
            "      !github.event.pull_request.draft &&\n"
            "      github.event.pull_request.head.repo.full_name == github.repository\n"
            "    permissions: { contents: write, pull-requests: write }\n"
            "    steps:\n"
            "      - run: echo noop\n"
            "  merge_runner:\n"
            "    runs-on: ubuntu-latest\n"
            "    if: >-\n"
            "      !github.event.pull_request.draft &&\n"
            "      github.event.pull_request.head.repo.full_name == github.repository\n"
            "    permissions: { contents: read }\n"
            "    steps:\n"
            '      - run: gh pr merge "$PR_URL" --squash --match-head-commit "$HEAD_SHA"\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "verify-lessons.yml").write_text(valid_verify, encoding="utf-8")
            (wf_dir / "instant-merge.yml").write_text(cross_job_split, encoding="utf-8")
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(
                any("same job must hold" in e for e in errors),
                f"Expected cross-job permission split to be rejected, got {errors}",
            )

        # 4. Malformed / unsupported YAML constructs fail closed
        malformed_workflows = {
            "unterminated_flow": "on: { workflow_dispatch: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n",
            "tab_indent": "on:\n\tworkflow_dispatch:\n",
            "duplicate_key": "on:\n  workflow_dispatch:\non:\n  pull_request:\n",
            "yaml_anchor": "on: &trig\n  workflow_dispatch:\n",
            "yaml_merge_key": "on:\n  <<: *base\n  workflow_dispatch:\n",
        }
        for name, bad_yaml in malformed_workflows.items():
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    wf_dir = root / ".github" / "workflows"
                    wf_dir.mkdir(parents=True)
                    (wf_dir / "verify-lessons.yml").write_text(bad_yaml, encoding="utf-8")
                    (wf_dir / "instant-merge.yml").write_text(valid_merge_flow, encoding="utf-8")
                    errors = []
                    verify_course.verify_workflow_policy(root, errors)
                    self.assertTrue(
                        any("failed to parse YAML workflow" in e for e in errors),
                        f"Expected fail-closed parse error for {name!r}, got {errors}",
                    )



class TestWaveBCiFeatureParity(unittest.TestCase):
    def test_missing_default_workspace_and_no_default_features_steps_fail_and_complete_passes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ttl-store", "secret-primitives"]\n',
                encoding="utf-8",
            )
            for crate in ("ttl-store", "secret-primitives"):
                (root / "examples" / crate / "src").mkdir(parents=True)
                (root / "examples" / crate / "Cargo.toml").write_text(
                    f'[package]\nname = "{crate}"\nversion = "0.1.0"\nedition = "2024"\n\n'
                    "[features]\ndefault = []\nextra = []\n",
                    encoding="utf-8",
                )
                (root / "examples" / crate / "src" / "lib.rs").write_text(
                    "pub fn ok() {}\n", encoding="utf-8"
                )

            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True)
            # Only --all-features workspace test, missing default workspace test and per-crate --no-default-features
            wf.write_text(
                "on:\n  workflow_dispatch:\njobs:\n  verify:\n    steps:\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n",
                encoding="utf-8",
            )
            missing_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, missing_errors)
            self.assertTrue(
                any("missing default-features workspace test step" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("-p ttl-store --no-default-features" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("-p secret-primitives --no-default-features" in e for e in missing_errors),
                missing_errors,
            )

            # Complete workflow passes with 0 errors
            wf.write_text(
                "on:\n  workflow_dispatch:\njobs:\n  verify:\n    steps:\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml -p ttl-store --no-default-features\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml -p secret-primitives --no-default-features\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])



class TestWave2AntiRegressionGuardrails(unittest.TestCase):
    def test_exercise_typestate_compile_fail_coverage_negative_and_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-99-demo" / "src"
            src.mkdir(parents=True)

            # Negative 1: sealed trait without any compile_fail doctest.
            (src / "lib.rs").write_text(
                "pub mod fsm;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait GateState: sealed::Sealed {}\n"
                "pub struct Pending(());\n"
                "impl sealed::Sealed for Pending {}\n"
                "impl GateState for Pending {}\n",
                encoding="utf-8",
            )
            # Negative 2: generic typestate state-machine struct without any compile_fail doctest.
            (src / "fsm.rs").write_text(
                "use std::marker::PhantomData;\n"
                "pub trait PipeState {}\n"
                "pub struct Pipeline<S: PipeState> { _s: PhantomData<fn() -> S> }\n",
                encoding="utf-8",
            )

            neg_errors: list[str] = []
            verify_course.verify_exercise_typestate_compile_fail_coverage(root, neg_errors)
            self.assertEqual(len(neg_errors), 2, neg_errors)
            self.assertTrue(
                any(
                    "ex-99-demo/src/lib.rs" in e
                    and "GateState" in e
                    and "exercise-typestate-compile-fail lint" in e
                    for e in neg_errors
                ),
                neg_errors,
            )
            self.assertTrue(
                any(
                    "ex-99-demo/src/fsm.rs" in e
                    and "Pipeline" in e
                    and "exercise-typestate-compile-fail lint" in e
                    for e in neg_errors
                ),
                neg_errors,
            )

            # Negative 3: bare (unpinned) compile_fail doctest does NOT satisfy coverage,
            # and an unrelated pinned doctest in lib.rs does NOT cover fsm.rs.
            (src / "lib.rs").write_text(
                "pub mod fsm;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "/// ```compile_fail,E0277\n"
                "/// use ex_99_demo::GateState;\n"
                "/// struct Forged;\n"
                "/// impl GateState for Forged {}\n"
                "/// ```\n"
                "pub trait GateState: sealed::Sealed {}\n",
                encoding="utf-8",
            )
            (src / "fsm.rs").write_text(
                "use std::marker::PhantomData;\n"
                "/// ```compile_fail\n"
                "/// let _ = 1;\n"
                "/// ```\n"
                "pub struct Pipeline<S: PipeState> { _s: PhantomData<fn() -> S> }\n"
                "pub trait PipeState {}\n",
                encoding="utf-8",
            )
            partial_errors: list[str] = []
            verify_course.verify_exercise_typestate_compile_fail_coverage(root, partial_errors)
            self.assertEqual(len(partial_errors), 1, partial_errors)
            self.assertIn("ex-99-demo/src/fsm.rs", partial_errors[0])

            # Positive: parent crate lib.rs referencing Pipeline in a pinned compile_fail,E0451
            # doctest covers fsm.rs cleanly.
            (src / "lib.rs").write_text(
                "pub mod fsm;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "/// ```compile_fail,E0277\n"
                "/// use ex_99_demo::GateState;\n"
                "/// struct Forged;\n"
                "/// impl GateState for Forged {}\n"
                "/// ```\n"
                "pub trait GateState: sealed::Sealed {}\n"
                "/// ```compile_fail,E0451\n"
                "/// use ex_99_demo::fsm::Pipeline;\n"
                "/// let _ = Pipeline { _s: std::marker::PhantomData };\n"
                "/// ```\n"
                "pub fn doc_anchor() {}\n",
                encoding="utf-8",
            )
            pos_errors: list[str] = []
            verify_course.verify_exercise_typestate_compile_fail_coverage(root, pos_errors)
            self.assertEqual(pos_errors, [])

    def test_no_option_unwrap_or_default_in_typestate_builders_negative_and_positive(
        self,
    ) -> None:
        bad_builder = (
            "use std::marker::PhantomData;\n"
            "pub struct Unset;\n"
            "pub struct Set;\n"
            "pub struct Config { pub host: String }\n"
            "pub struct ConfigBuilder<H> {\n"
            "    host: Option<String>,\n"
            "    _state: PhantomData<fn() -> H>,\n"
            "}\n"
            "impl ConfigBuilder<Set> {\n"
            "    pub fn build(self) -> Config {\n"
            "        Config { host: self.host.unwrap_or_default() }\n"
            "    }\n"
            "}\n"
        )
        good_builder = (
            "pub struct Missing(());\n"
            "pub struct Set<T>(T);\n"
            "pub struct Config { pub host: String }\n"
            "pub struct ConfigBuilder<H> {\n"
            "    host: H,\n"
            "}\n"
            "impl ConfigBuilder<Set<String>> {\n"
            "    // Never use Option<T> + unwrap_or_default() here!\n"
            "    pub fn build(self) -> Config {\n"
            '        let _doc = "unwrap_or_default() is only in a string";\n'
            "        Config { host: self.host.0 }\n"
            "    }\n"
            "}\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_src = root / "examples" / "demo-builder" / "src"
            ex_src.mkdir(parents=True)
            (ex_src / "lib.rs").write_text(bad_builder, encoding="utf-8")

            exercise_src = root / "exercises" / "ex-02-demo" / "src"
            exercise_src.mkdir(parents=True)
            (exercise_src / "lib.rs").write_text(bad_builder, encoding="utf-8")

            lesson_dir = root / "level-02-domain-and-abstractions"
            lesson_dir.mkdir(parents=True)
            (lesson_dir / "02b-demo.md").write_text(
                "# Demo\n\n"
                "```rust\n"
                + bad_builder
                + "fn main() {}\n"
                "```\n\n"
                "```rust,compile_fail\n"
                + bad_builder
                + "fn main() {}\n"
                "```\n",
                encoding="utf-8",
            )

            neg_errors: list[str] = []
            verify_course.verify_no_option_unwrap_or_default_in_typestate_builders(
                root, neg_errors
            )
            self.assertEqual(len(neg_errors), 3, neg_errors)
            for expected_path in (
                "examples/demo-builder/src/lib.rs",
                "exercises/ex-02-demo/src/lib.rs",
                "level-02-domain-and-abstractions/02b-demo.md",
            ):
                self.assertTrue(
                    any(
                        expected_path in e
                        and "typestate-builder-option lint" in e
                        and "Set<T>(T)" in e
                        for e in neg_errors
                    ),
                    f"Missing expected error for {expected_path}: {neg_errors}",
                )

            # Replace all three with value-carrying Set<T>(T) builders -> 0 errors.
            (ex_src / "lib.rs").write_text(good_builder, encoding="utf-8")
            (exercise_src / "lib.rs").write_text(good_builder, encoding="utf-8")
            (lesson_dir / "02b-demo.md").write_text(
                "# Demo\n\n```rust\n" + good_builder + "fn main() {}\n```\n",
                encoding="utf-8",
            )
            pos_errors: list[str] = []
            verify_course.verify_no_option_unwrap_or_default_in_typestate_builders(
                root, pos_errors
            )
            self.assertEqual(pos_errors, [])

    def test_drill_comment_spoilers_negative_and_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drills_dir = root / "exercises" / "ex-99-demo" / "drills"
            drills_dir.mkdir(parents=True)

            # Negative: multiple spoiler classes across //! and // comments.
            (drills_dir / "01_spoilers.rs").write_text(
                "//! تدريب 01 — اختبار (`E0038`).\n"
                "//! أضف `where Self: Sized` واستخدم `PhantomData<fn() -> S>`.\n"
                "//! وأيضًا `for<'a>` و `impl Iterator` و `Cow::Borrowed` و `#[repr(C)]`.\n"
                "fn main() {\n"
                "    // خطأ مقصود: هذا السطر يفضح الحل\n"
                "    // TODO: fix by adding #[repr(C)]\n"
                "}\n",
                encoding="utf-8",
            )
            neg_errors: list[str] = []
            verify_course.verify_drill_comment_spoilers(root, neg_errors)
            self.assertGreaterEqual(len(neg_errors), 4, neg_errors)
            self.assertTrue(
                any("where Self: Sized" in e for e in neg_errors),
                neg_errors,
            )
            self.assertTrue(
                any("خطأ مقصود" in e for e in neg_errors),
                neg_errors,
            )
            self.assertTrue(
                any("TODO:" in e for e in neg_errors),
                neg_errors,
            )
            self.assertTrue(
                any("for<'...>" in e for e in neg_errors),
                neg_errors,
            )

            # Negative: standalone Cow::Borrowed, impl Iterator, PhantomData<fn(, and #[repr(C)].
            (drills_dir / "01_spoilers.rs").write_text(
                "//! تدريب 01 (`E0308`).\n"
                "// Use PhantomData<fn() -> S>\n"
                "// Return impl Iterator<Item = u8>\n"
                "// Return Cow::Borrowed(raw)\n"
                "// Add #[repr(C)]\n"
                "fn main() {}\n",
                encoding="utf-8",
            )
            neg2_errors: list[str] = []
            verify_course.verify_drill_comment_spoilers(root, neg2_errors)
            self.assertEqual(len(neg2_errors), 4, neg2_errors)

            # Positive: clean drill with E#### header, neutral goal, existing #[repr(C, packed)]
            # mentioned in //!, /// # Safety and // SAFETY: comments, and spoiler-like strings
            # inside string literals (must NOT trigger false positives).
            (drills_dir / "01_spoilers.rs").write_text(
                "//! تدريب 01 — قراءة حقل غير محاذٍ داخل `#[repr(C, packed)]` (`E0793`).\n"
                "//!\n"
                "//! الهدف: أصلح الدالة لتحقيق الثابت دون تكوين مرجع عادي غير محاذٍ.\n"
                "#[repr(C, packed)]\n"
                "struct Frame { len: u32 }\n"
                "/// # Safety\n"
                "/// Must pass a valid pointer (`read_unaligned` is documented in safety contract).\n"
                "unsafe fn read_len(p: *const u32) -> u32 {\n"
                "    // SAFETY: caller guarantees validity for read_unaligned\n"
                '    let _not_a_comment = "TODO: where Self: Sized خطأ مقصود Cow::Borrowed #[repr(C)]";\n'
                "    unsafe { p.read_unaligned() }\n"
                "}\n",
                encoding="utf-8",
            )
            pos_errors: list[str] = []
            verify_course.verify_drill_comment_spoilers(root, pos_errors)
            self.assertEqual(pos_errors, [])

    def test_real_repo_passes_wave2_anti_regression_guardrails(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_exercise_typestate_compile_fail_coverage(repo_root, errors)
        verify_course.verify_no_option_unwrap_or_default_in_typestate_builders(repo_root, errors)
        verify_course.verify_drill_comment_spoilers(repo_root, errors)
        self.assertEqual(errors, [])



class TestVerifierRemediationBundleRegressions(unittest.TestCase):
    def test_parse_rust_type_param_bounds_strips_default_type_arguments(self) -> None:
        for param_decl, expect_unsealed in (
            ("S = Active", True),
            ("S = crate::Active", True),
            ("S: sealed::Sealed = Active", False),
            ("'a, const N: usize, S: sealed::Sealed + Copy = Active", False),
        ):
            code = (
                "pub mod sealer {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    #[derive(Copy, Clone)]\n"
                "    pub struct Active;\n"
                "    impl sealed::Sealed for Active {}\n"
                f"    pub struct AeadSealer<{param_decl}> {{\n"
                "        _state: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl AeadSealer<Active> {}\n"
                "}\n"
            )
            errors: list[str] = []
            verify_course._verify_typestate_code(code, "default_param.rs", errors)
            has_unsealed = any("mod sealed" in e for e in errors)
            self.assertEqual(has_unsealed, expect_unsealed, (param_decl, errors))

    def test_verify_typestate_code_rejects_default_param_and_decoy_copy_bound(self) -> None:
        # Unsealed typestate with default type argument `S = Active`
        unsealed_default = """
        use std::marker::PhantomData;
        pub mod sealer {
            use super::PhantomData;
            mod sealed { pub trait Sealed {} }
            pub struct Active(());
            pub struct AeadSealer<S = Active> {
                _state: PhantomData<fn() -> S>,
            }
            impl AeadSealer<Active> {}
        }
        """
        errors_default: list[str] = []
        verify_course._verify_typestate_code(unsealed_default, "lesson.md:10", errors_default)
        self.assertTrue(
            any("AeadSealer" in e and "mod sealed" in e for e in errors_default),
            errors_default,
        )

        # Decoy `S: Copy` next to an unused `mod sealed`
        decoy_bound = """
        use std::marker::PhantomData;
        pub mod sealer {
            use super::PhantomData;
            mod sealed { pub trait Sealed {} }
            #[derive(Copy, Clone)]
            pub struct Active(());
            pub struct AeadSealer<S: Copy = Active> {
                _state: PhantomData<fn() -> S>,
            }
            impl AeadSealer<Active> {}
        }
        """
        errors_decoy: list[str] = []
        verify_course._verify_typestate_code(decoy_bound, "lesson.md:20", errors_decoy)
        self.assertTrue(
            any("AeadSealer" in e and "mod sealed" in e for e in errors_decoy),
            errors_decoy,
        )

        # Properly sealed `S: SessionState = Active` passes
        sealed_ok = """
        use std::marker::PhantomData;
        pub mod sealer {
            use super::PhantomData;
            mod sealed { pub trait Sealed {} }
            pub trait SessionState: sealed::Sealed {}
            pub struct Active(());
            impl sealed::Sealed for Active {}
            impl SessionState for Active {}
            pub struct AeadSealer<S: SessionState = Active> {
                _state: PhantomData<fn() -> S>,
            }
            impl AeadSealer<Active> {}
        }
        """
        errors_ok: list[str] = []
        verify_course._verify_typestate_code(sealed_ok, "lesson.md:30", errors_ok)
        self.assertEqual(errors_ok, [])

    def test_verifier_sealing_and_secret_derives_scans_production_items_after_cfg_test(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo-cfg" / "src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_text(
                "#[cfg(test)]\n"
                "use std::collections::HashMap;\n\n"
                "#[cfg(test)]\n"
                "mod early_tests {\n"
                "    #[derive(Debug, Clone)]\n"
                "    pub struct TestOnlySecret { secret_key: [u8; 32] }\n"
                "}\n\n"
                "pub trait OpenLateVerifier { fn verify(&self) -> bool; }\n\n"
                "#[derive(Debug)]\n"
                "pub struct LateRawSecret {\n"
                "    secret_key: [u8; 32],\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_verifier_sealing_and_secret_derives(root, errors)
            self.assertTrue(
                any(
                    "examples/demo-cfg/src/lib.rs:10:" in e and "OpenLateVerifier" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "examples/demo-cfg/src/lib.rs:13:" in e and "LateRawSecret" in e
                    for e in errors
                ),
                errors,
            )
            self.assertFalse(
                any("TestOnlySecret" in e for e in errors),
                errors,
            )

    def test_security_drift_guardrails_catches_session_and_extractor_drift_in_markdown(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            body = (
                "pub struct AuthenticatedUser { pub user_id: String }\n"
                "impl<S> FromRequestParts<S> for AuthenticatedUser {}\n"
                "fn verify_token(provided: &str, expected_token: &str) -> bool { provided == expected_token }\n"
                "impl Session<Unauthenticated> {\n"
                "    pub fn new(role: Role) -> Self { todo!() }\n"
                "}\n"
            )
            block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=12,
                info="rust",
                body=body,
                fence_len=3,
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertTrue(
                any("FromRequestParts" in e and "AuthenticatedUser" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("expected_token" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("Session::new" in e and "Role" in e for e in errors),
                errors,
            )

    def test_stale_pending_exemptions_removed(self) -> None:
        self.assertFalse(hasattr(verify_course, "SCIENTIFIC_CLAIMS_LEVEL2_PENDING_EXEMPTIONS"))
        self.assertFalse(hasattr(verify_course, "JSON_REDACTION_LEVEL1_PENDING_EXEMPTIONS"))

    def test_ci_shared_crate_parity_enforces_prefetch_drill_stub_clippy_doctest_and_featured_exercises(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["demo-ex"]\n', encoding="utf-8"
            )
            (root / "examples" / "demo-ex" / "src").mkdir(parents=True)
            (root / "examples" / "demo-ex" / "Cargo.toml").write_text(
                '[package]\nname = "demo-ex"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo-ex" / "src" / "lib.rs").write_text(
                "pub fn ok() {}\n", encoding="utf-8"
            )

            (root / "exercises").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-03-errors-and-macros"]\n', encoding="utf-8"
            )
            ex_dir = root / "exercises" / "ex-03-errors-and-macros"
            (ex_dir / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-errors-and-macros"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\naudit-tags = []\n",
                encoding="utf-8",
            )
            (ex_dir / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True)

            # Missing prefetch before unittest, missing --check-drill-stub-rejection,
            # missing default-feature Clippy/doctests, and missing featured exercise checks.
            wf.write_text(
                "on:\n  workflow_dispatch:\njobs:\n  verify:\n    steps:\n"
                "      - run: python3 -m unittest discover -s scripts -p 'test_*.py'\n"
                "      - run: cargo fetch --locked --manifest-path examples/Cargo.toml\n"
                "      - run: cargo fetch --locked --manifest-path exercises/Cargo.toml\n"
                "      - run: python3 scripts/verify_course.py --strict-source-urls\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "      - run: cargo clippy --locked --manifest-path examples/Cargo.toml --workspace --all-targets --all-features -- -D warnings\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --all-features --doc\n"
                "      - run: cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace --all-targets --all-features -- -D warnings\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, bad_errors)
            self.assertTrue(
                any("cargo fetch --locked --manifest-path examples/Cargo.toml" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("cargo fetch --locked --manifest-path exercises/Cargo.toml" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("--check-drill-stub-rejection" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("examples/Cargo.toml --workspace --all-targets" in e and "Clippy" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/Cargo.toml --workspace --all-targets" in e and "Clippy" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/Cargo.toml --workspace --doc" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-03-errors-and-macros --no-default-features --no-run" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-03-errors-and-macros --no-default-features --doc" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-03-errors-and-macros --no-default-features --all-targets" in e for e in bad_errors),
                bad_errors,
            )

            # Complete workflow passes cleanly
            wf.write_text(
                "on:\n  workflow_dispatch:\njobs:\n  verify:\n    steps:\n"
                "      - run: cargo fetch --locked --manifest-path examples/Cargo.toml\n"
                "      - run: cargo fetch --locked --manifest-path exercises/Cargo.toml\n"
                "      - run: python3 -m unittest discover -s scripts -p 'test_*.py'\n"
                "      - run: python3 scripts/verify_course.py --strict-source-urls --check-drill-stub-rejection\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "      - run: cargo clippy --locked --manifest-path examples/Cargo.toml --workspace --all-targets -- -D warnings\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --no-default-features --no-run\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --no-default-features --doc\n"
                "      - run: cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --no-default-features --all-targets -- -D warnings\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --doc\n"
                "      - run: cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_lesson_governance_rejects_unpinned_plain_fence_nearmiss_and_nostd_unsafe(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / "level-10-os-nostd-and-ebpf" / "01-demo.md"
            md_file.parent.mkdir(parents=True)
            md_text = (
                "# Demo\n\n"
                "```rust\n"
                "fn main() {\n"
                "    let x: u32 = \"bad\"; // ❌ type mismatch\n"
                "}\n"
                "```\n\n"
                "```rust\n"
                "// [no_std: conceptual bare-metal snippet]\n"
                "fn write_reg(ptr: *mut u32, val: u32) {\n"
                "    unsafe { core::ptr::write_volatile(ptr, val); }\n"
                "}\n"
                "```\n"
            )
            md_file.write_text(md_text, encoding="utf-8")
            blocks = [
                b
                for b in verify_course.extract_fenced_blocks(md_file, md_text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                md_file, md_text, blocks, root, errors
            )
            self.assertTrue(
                any("E####" in e and "lesson-governance lint" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("no_std" in e and "// SAFETY:" in e for e in errors),
                errors,
            )

    def test_cross_lesson_near_duplicate_positive_block_detector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l1 = root / "level-05-web-and-databases" / "03b-demo.md"
            l2 = root / "level-06-web-and-application-security" / "05c-demo.md"
            l1.parent.mkdir(parents=True)
            l2.parent.mkdir(parents=True)

            shared_body = (
                "fn webhook_mac(secret: &[u8], ts: u64, nonce: &str, payload: &[u8]) -> u64 {\n"
                "    let mut h: u64 = 0xcbf29ce484222325;\n"
                "    for &b in secret { h ^= u64::from(b); h = h.wrapping_mul(0x100000001b3); }\n"
                "    for b in ts.to_be_bytes() { h ^= u64::from(b); h = h.wrapping_mul(0x100000001b3); }\n"
                "    for &b in nonce.as_bytes() { h ^= u64::from(b); h = h.wrapping_mul(0x100000001b3); }\n"
                "    for &b in payload { h ^= u64::from(b); h = h.wrapping_mul(0x100000001b3); }\n"
                "    h\n"
                "}\n"
                "fn main() {\n"
                "    let mac = webhook_mac(b\"k\", 1, \"n\", b\"p\");\n"
                "    assert_ne!(mac, 0);\n"
                "}\n"
            )
            l1.write_text(f"# L1\n\n```rust\n{shared_body}```\n", encoding="utf-8")
            l2.write_text(
                f"# L2\n\n```rust\n// slightly different comment\n{shared_body}```\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_no_near_duplicate_positive_blocks(
                root, errors, lesson_files=[l1, l2]
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("near-duplicate-positive lint", errors[0])

    def test_invariant_secret_zeroize_guard_checks_markdown_fences_and_allows_compile_fail(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-09-networking-crypto-and-pqc" / "02-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "# Demo\n\n"
                "```rust\n"
                "// [خارجي: يتطلب zeroize]\n"
                "#[derive(Zeroize, ZeroizeOnDrop)]\n"
                "struct OutboundNonce([u8; 12]);\n"
                "```\n\n"
                "```rust,compile_fail,E0599\n"
                "#[derive(Zeroize)]\n"
                "struct OutboundNonce([u8; 12]);\n"
                "```\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_invariant_secret_zeroize_guard(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("OutboundNonce", errors[0])
            self.assertIn("invariant-zeroize-guard lint", errors[0])

    def test_formal_file_prose_symbol_check_catches_channel_lease_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            formal_file = root / "examples" / "level-12-verification" / "formal" / "verus_ring_buffer.rs"
            formal_file.parent.mkdir(parents=True)
            formal_file.write_text(
                "pub mod ring_buffer {\n"
                "    pub tracked struct WritePermit { token: u64 }\n"
                "    pub struct BoundedRingBuffer { cap: usize }\n"
                "}\n",
                encoding="utf-8",
            )
            lesson = root / "level-12-formal-verification-and-capstone" / "03-demo.md"
            lesson.parent.mkdir(parents=True)
            bad_text = (
                "# Verus\n\n"
                "We define `ChannelLease` (`pub tracked struct ChannelLease { token: u64 }`) "
                "in [`formal/verus_ring_buffer.rs`](../examples/level-12-verification/formal/verus_ring_buffer.rs).\n\n"
                "```rust\n"
                "// [أداة: يتطلب مدقّق Verus — الملف الكامل في examples/level-12-verification/formal/verus_ring_buffer.rs]\n"
                "pub tracked struct ChannelLease { token: u64 }\n"
                "```\n"
            )
            lesson.write_text(bad_text, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(lesson, bad_text, root, bad_errors)
            self.assertTrue(
                any("ChannelLease" in e and "verus_ring_buffer.rs" in e for e in bad_errors),
                bad_errors,
            )

            good_text = bad_text.replace("ChannelLease", "WritePermit")
            lesson.write_text(good_text, encoding="utf-8")
            good_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(lesson, good_text, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_self_attesting_provenance_struct_guardrail_in_examples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            policy_rs = root / "examples" / "level-11-security" / "src" / "policy.rs"
            policy_rs.parent.mkdir(parents=True)

            bad_cases = [
                (
                    "direct_deserialize",
                    "#[derive(Debug, Clone, Deserialize)]\n"
                    "pub struct SlsaProvenance {\n"
                    "    pub artifact_name: String,\n"
                    "    pub trusted_builder: String,\n"
                    "}\n",
                ),
                (
                    "qualified_serde_deserialize_with_intermediate_attr",
                    "#[derive(Debug)]\n"
                    "#[derive(serde::Deserialize)]\n"
                    "#[serde(deny_unknown_fields)]\n"
                    "pub struct AttestationPayload {\n"
                    "    #[serde(rename = \"builder\")]\n"
                    "    pub trusted_builder: String,\n"
                    "}\n",
                ),
            ]
            for label, code in bad_cases:
                with self.subTest(case=label):
                    policy_rs.write_text(code, encoding="utf-8")
                    errors: list[str] = []
                    verify_course.verify_rust_file_security_drift_guardrails(
                        policy_rs, code, root, errors
                    )
                    self.assertEqual(len(errors), 1, errors)
                    self.assertIn("trusted_builder", errors[0])
                    self.assertIn("security-drift lint", errors[0])

            good_code = (
                "#[derive(Debug, Clone, PartialEq, Eq)]\n"
                "pub struct TrustedRootPolicy {\n"
                "    pub trusted_builder: String,\n"
                "}\n\n"
                "#[derive(Debug, Clone, Serialize, Deserialize)]\n"
                "pub struct SlsaProvenance {\n"
                "    pub artifact_name: String,\n"
                "    pub builder_id: String,\n"
                "    // trusted_builder: String,\n"
                "}\n"
            )
            policy_rs.write_text(good_code, encoding="utf-8")
            good_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                policy_rs, good_code, root, good_errors
            )
            self.assertEqual(good_errors, [])

            # Guardrail scopes to `examples/` (does not reject `exercises/`)
            ex_rs = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex_rs.parent.mkdir(parents=True)
            ex_code = (
                "#[derive(Deserialize)]\n"
                "pub struct SlsaProvenance {\n"
                "    pub trusted_builder: String,\n"
                "}\n"
            )
            ex_rs.write_text(ex_code, encoding="utf-8")
            ex_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ex_rs, ex_code, root, ex_errors
            )
            self.assertEqual(ex_errors, [])



class AuthorityPrimitivesBoundaryTests(unittest.TestCase):
    def _write(self, root: pathlib.Path, rel: str, content: str) -> pathlib.Path:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def _seed_valid_repo(self, root: pathlib.Path) -> None:
        self._write(
            root,
            "examples/authority-primitives/Cargo.toml",
            '[package]\nname = "authority-primitives"\nversion = "0.1.0"\nedition = "2024"\n',
        )
        self._write(
            root,
            "examples/level-05-web-db/Cargo.toml",
            '[package]\nname = "level-05-web-db"\nversion = "0.1.0"\n'
            '[dependencies]\nauthority-primitives = { path = "../authority-primitives" }\n',
        )
        self._write(
            root,
            "examples/level-06-web-security/Cargo.toml",
            '[package]\nname = "level-06-web-security"\nversion = "0.1.0"\n'
            '[dependencies]\nauthority-primitives = { path = "../authority-primitives" }\n',
        )
        self._write(
            root,
            "examples/level-05-web-db/src/grpc_web.rs",
            "use authority_primitives::CorsAllowOrigin;\n"
            "pub fn validate_grpc_web_cors() { let _ = CorsAllowOrigin::Wildcard; }\n",
        )
        self._write(
            root,
            "examples/level-06-web-security/src/modern_auth/webauthn.rs",
            "use authority_primitives::{HttpOrigin, OwnedAuthority};\n"
            "pub struct WebAuthnVerifier { expected_origin: OwnedAuthority<HttpOrigin> }\n",
        )
        self._write(
            root,
            "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs",
            "use authority_primitives::HttpsIssuer;\n"
            "struct PendingOAuthState { expected_issuer: Option<HttpsIssuer> }\n",
        )
        self._write(
            root,
            "examples/level-06-web-security/src/auth/email.rs",
            "pub fn parse(domain: &str) -> bool { authority_primitives::is_valid_dns_name(domain) }\n",
        )
        self._write(
            root,
            "exercises/ex-05-web-db/src/grpc_web.rs",
            'pub enum GrpcWebError { InvalidAllowOrigin(String) }\n'
            '// tests: "null", "javascript:alert(1)"\n',
        )

    def test_passes_when_all_boundaries_use_authority_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_valid_repo(root)
            errors: list[str] = []
            verify_course.verify_authority_primitives_boundaries(root, errors)
            self.assertEqual(errors, [])

    def test_detects_missing_dep_and_raw_string_origin_issuer_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_valid_repo(root)
            # 1. Missing authority-primitives dependency in level-05-web-db
            self._write(
                root,
                "examples/level-05-web-db/Cargo.toml",
                '[package]\nname = "level-05-web-db"\nversion = "0.1.0"\n[dependencies]\n',
            )
            # 2. Raw-string CORS check regression
            self._write(
                root,
                "examples/level-05-web-db/src/grpc_web.rs",
                'pub fn validate_grpc_web_cors(origin: &str) -> bool { origin.trim() != "*" }\n',
            )
            # 3. Raw-string WebAuthn expected_origin regression
            self._write(
                root,
                "examples/level-06-web-security/src/modern_auth/webauthn.rs",
                "pub struct WebAuthnVerifier { expected_origin: String }\n",
            )
            # 4. Raw-string OAuth expected_issuer regression
            self._write(
                root,
                "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs",
                "struct PendingOAuthState { expected_issuer: String }\n",
            )
            # 5. Hand-rolled DNS check regression in email.rs
            self._write(
                root,
                "examples/level-06-web-security/src/auth/email.rs",
                "pub fn parse(domain: &str) -> bool { domain.split('.').all(|l| !l.is_empty()) }\n",
            )
            # 6. Weak ex-05 CORS contract regression
            self._write(
                root,
                "exercises/ex-05-web-db/src/grpc_web.rs",
                "pub enum GrpcWebError { WildcardWithCredentials }\n",
            )

            errors: list[str] = []
            verify_course.verify_authority_primitives_boundaries(root, errors)
            joined = "\n".join(errors)
            self.assertIn("examples/level-05-web-db/Cargo.toml", joined)
            self.assertIn("examples/level-05-web-db/src/grpc_web.rs", joined)
            self.assertIn("examples/level-06-web-security/src/modern_auth/webauthn.rs", joined)
            self.assertIn("examples/level-06-web-security/src/modern_auth/oauth_mixup.rs", joined)
            self.assertIn("examples/level-06-web-security/src/auth/email.rs", joined)
            self.assertIn("exercises/ex-05-web-db/src/grpc_web.rs", joined)
            self.assertGreaterEqual(len(errors), 6, errors)



class TestBlockingInAsyncAndParallelRustc(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, info: str, body: str, line_no: int = 10) -> verify_course.CodeBlock:
        return verify_course.CodeBlock(
            file_path=root / "level-03-tooling-errors-testing-macros" / "02-error-engineering.md",
            line_no=line_no,
            info=info,
            body=body,
            fence_len=3,
        )

    def test_blocking_in_async_guardrails_rejects_blocking_and_allows_exemptions(self) -> None:
        root = pathlib.Path("/tmp")

        # 1. Positive external async fn calling std::fs::read_to_string must fail
        bad_fs = self._make_block(
            root,
            "rust",
            "// [خارجي: يتطلب حزم tokio]\n"
            "async fn load_policy() -> std::io::Result<String> {\n"
            '    std::fs::read_to_string("policy.toml")\n'
            "}\n",
        )
        errors: list[str] = []
        verify_course.verify_security_drift_guardrails(bad_fs, root, errors)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("std::fs::*", errors[0])

        # 2. Positive async fn calling std::thread::sleep and std::net::TcpListener must fail
        bad_sleep_tcp = self._make_block(
            root,
            "rust",
            "pub async fn bad_worker() {\n"
            "    std::thread::sleep(std::time::Duration::from_millis(5));\n"
            '    let _ = std::net::TcpListener::bind("127.0.0.1:0");\n'
            "}\n",
        )
        errors_multi: list[str] = []
        verify_course.verify_security_drift_guardrails(bad_sleep_tcp, root, errors_multi)
        self.assertEqual(len(errors_multi), 2, errors_multi)
        self.assertTrue(any("std::thread::sleep" in e for e in errors_multi), errors_multi)
        self.assertTrue(any("std::net::Tcp*" in e for e in errors_multi), errors_multi)

        # 3. Async Tokio equivalents (tokio::fs / tokio::net::TcpListener) must pass
        good_tokio = self._make_block(
            root,
            "rust",
            "// [خارجي: يتطلب حزم tokio]\n"
            "async fn serve_with_drain() -> std::io::Result<()> {\n"
            '    let _cfg = tokio::fs::read_to_string("policy.toml").await?;\n'
            '    let _listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;\n'
            "    Ok(())\n"
            "}\n",
        )
        errors_good: list[str] = []
        verify_course.verify_security_drift_guardrails(good_tokio, root, errors_good)
        self.assertEqual(errors_good, [])

        # 4. Blocking calls inside spawn_blocking closures must pass
        good_spawn_blocking = self._make_block(
            root,
            "rust",
            "// [خارجي: يتطلب حزم tokio]\n"
            "async fn load_in_pool() -> std::io::Result<String> {\n"
            "    tokio::task::spawn_blocking(|| {\n"
            "        std::thread::sleep(std::time::Duration::from_millis(1));\n"
            '        std::fs::read_to_string("policy.toml")\n'
            "    }).await.unwrap()\n"
            "}\n",
        )
        errors_pool: list[str] = []
        verify_course.verify_security_drift_guardrails(good_spawn_blocking, root, errors_pool)
        self.assertEqual(errors_pool, [])

        # 5. Intentional negative demos (// ❌ and compile_fail) must remain exempt
        neg_comment = self._make_block(
            root,
            "rust",
            "// ❌ حظر الخيط داخل async fn\n"
            "async fn bad_demo() {\n"
            "    std::thread::sleep(std::time::Duration::from_secs(1));\n"
            "}\n",
        )
        neg_compile_fail = self._make_block(
            root,
            "rust,compile_fail,E0308",
            "async fn bad_compile_fail() {\n"
            '    let _ = std::fs::read_to_string("policy.toml");\n'
            "}\n",
        )
        errors_exempt: list[str] = []
        verify_course.verify_security_drift_guardrails(neg_comment, root, errors_exempt)
        verify_course.verify_security_drift_guardrails(neg_compile_fail, root, errors_exempt)
        self.assertEqual(errors_exempt, [])

    def test_skip_compile_invokes_zero_rustc_subprocesses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # Minimal valid layout with an exercise crate that has a drill and a string literal
            drills_dir = root / "exercises" / "ex-01-demo" / "drills"
            src_dir = root / "exercises" / "ex-01-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_demo.rs").write_text(
                "//! E0382\nfn demo_drill_fn() { let s = String::new(); drop(s); println!(\"{s}\"); }\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                'pub const FIXTURE: &str = "fn demo_drill_fn() {} fn main() { demo_drill_fn(); }";\n',
                encoding="utf-8",
            )

            real_run = verify_course.subprocess.run
            invoked_bins: list[str] = []

            def spy_run(cmd, *args, **kwargs):
                if isinstance(cmd, (list, tuple)) and cmd:
                    invoked_bins.append(pathlib.Path(str(cmd[0])).name)
                return real_run(cmd, *args, **kwargs)

            with unittest.mock.patch.object(
                verify_course.subprocess, "run", side_effect=spy_run
            ):
                errors: list[str] = []
                verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(
                    root, errors, skip_compile=True
                )
                rustc_calls = [b for b in invoked_bins if b in ("rustc", "cargo")]
                self.assertEqual(rustc_calls, [], invoked_bins)
                self.assertEqual(errors, [])

    def test_parallel_exercise_drills_preserve_deterministic_error_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            work = root / "work"
            work.mkdir()
            drills_dir = root / "exercises" / "ex-01-demo" / "drills"
            drills_dir.mkdir(parents=True)
            # Three drills that all unexpectedly compile cleanly so each produces an error
            for idx in (1, 2, 3):
                (drills_dir / f"0{idx}_clean.rs").write_text(
                    "//! E0382\nfn main() {}\n",
                    encoding="utf-8",
                )

            stats = verify_course.Stats()
            errors: list[str] = []
            verify_course.verify_exercise_drills(root, work, stats, errors, verbose=False)
            self.assertEqual(len(errors), 3, errors)
            self.assertIn("01_clean.rs:1:", errors[0])
            self.assertIn("02_clean.rs:1:", errors[1])
            self.assertIn("03_clean.rs:1:", errors[2])


class TestWave3CargoGuardrails(unittest.TestCase):
    def test_bincode_ban_manifests_rejects_direct_and_renamed_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ok_manifest = root / "examples" / "demo-ok" / "Cargo.toml"
            ok_manifest.parent.mkdir(parents=True)
            ok_manifest.write_text(
                '[package]\nname = "demo-ok"\nversion = "0.1.0"\n\n'
                '[dependencies]\npostcard = "1"\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_bincode_ban_manifests(root, errors)
            self.assertEqual(errors, [])

            bad_ex = root / "examples" / "demo-bad" / "Cargo.toml"
            bad_ex.parent.mkdir(parents=True)
            bad_ex.write_text(
                '[package]\nname = "demo-bad"\nversion = "0.1.0"\n\n'
                '[dependencies]\nbincode = "1.3"\n',
                encoding="utf-8",
            )
            bad_exercise = root / "exercises" / "ex-demo" / "Cargo.toml"
            bad_exercise.parent.mkdir(parents=True)
            bad_exercise.write_text(
                '[package]\nname = "ex-demo"\nversion = "0.1.0"\n\n'
                '[dev-dependencies]\nlegacy = { package = "bincode", version = "2" }\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_bincode_ban_manifests(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("examples/demo-bad/Cargo.toml" in e for e in errors))
            self.assertTrue(any("exercises/ex-demo/Cargo.toml" in e for e in errors))

    def test_split_debuginfo_requires_debug_in_toml_blocks_and_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            lesson = root / "level-03-tooling-errors-testing-macros" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # Positive: debug = true + split-debuginfo = "packed", plus commented alternative and anti-pattern
            good_md = (
                "```toml\n"
                "[profile.release]\n"
                "debug = true\n"
                'split-debuginfo = "packed"\n'
                "```\n\n"
                "```toml\n"
                "[profile.release]\n"
                '# split-debuginfo = "packed"\n'
                "```\n\n"
                "```toml\n"
                "# ❌ مثال خاطئ مقصود\n"
                "[profile.release]\n"
                'split-debuginfo = "packed"\n'
                "```\n"
            )
            blocks = verify_course.extract_fenced_blocks(lesson, good_md)
            errors: list[str] = []
            verify_course.verify_toml_block_split_debuginfo(lesson, blocks, root, errors)
            self.assertEqual(errors, [])

            # Negative: packed without debug, and unpacked with debug = false
            bad_md = (
                "```toml\n"
                "[profile.release]\n"
                'lto = "thin"\n'
                'split-debuginfo = "packed"\n'
                "```\n\n"
                "```toml\n"
                "[profile.release]\n"
                "debug = false\n"
                'split-debuginfo = "unpacked"\n'
                "```\n"
            )
            bad_blocks = verify_course.extract_fenced_blocks(lesson, bad_md)
            errors = []
            verify_course.verify_toml_block_split_debuginfo(lesson, bad_blocks, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("split-debuginfo" in e for e in errors))

            # Manifest check: missing debug fails, adding debug = "line-tables-only" passes
            ws_manifest = root / "examples" / "Cargo.toml"
            ws_manifest.parent.mkdir(parents=True)
            ws_manifest.write_text(
                "[workspace]\nmembers = []\n\n"
                "[profile.release]\n"
                'split-debuginfo = "packed"\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_manifest_split_debuginfo(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("examples/Cargo.toml", errors[0])

            ws_manifest.write_text(
                "[workspace]\nmembers = []\n\n"
                "[profile.release]\n"
                'debug = "line-tables-only"\n'
                'split-debuginfo = "packed"\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_manifest_split_debuginfo(root, errors)
            self.assertEqual(errors, [])

    def test_protocol_struct_encapsulation_passes_real_repo_and_catches_regressions(
        self,
    ) -> None:
        # Positive: real repo passes for EntityTag, EntityTagRef, JwkEntry, StoredPasskey, GrpcWebCorsPolicy
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_protocol_struct_encapsulation(real_root, real_errors)
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rest = root / "examples" / "level-05-web-db" / "src" / "rest_patterns.rs"
            jwks = root / "examples" / "level-05-web-db" / "src" / "auth" / "jwks.rs"
            grpc = root / "examples" / "level-05-web-db" / "src" / "grpc_web.rs"
            webauthn = (
                root / "examples" / "level-06-web-security" / "src" / "modern_auth" / "webauthn.rs"
            )
            for p in (rest, jwks, grpc, webauthn):
                p.parent.mkdir(parents=True, exist_ok=True)

            # Positive synthetic structs with private fields + compile_fail,E0451 doctests
            rest.write_text(
                "/// ```compile_fail,E0451\n"
                "/// let _ = EntityTag { weak: false, tag: String::new() };\n"
                "/// ```\n"
                "#[derive(Debug)]\n"
                "pub struct EntityTag { weak: bool, tag: String }\n\n"
                "/// ```compile_fail,E0451\n"
                '/// let _ = EntityTagRef { weak: false, tag: "" };\n'
                "/// ```\n"
                "#[derive(Debug)]\n"
                "pub struct EntityTagRef<'a> { weak: bool, tag: &'a str }\n",
                encoding="utf-8",
            )
            jwks.write_text(
                "/// ```compile_fail,E0451\n"
                "/// let _ = JwkEntry { kid: String::new() };\n"
                "/// ```\n"
                "pub struct JwkEntry { kid: String }\n",
                encoding="utf-8",
            )
            grpc.write_text(
                "/// ```compile_fail,E0451\n"
                "/// let _ = GrpcWebCorsPolicy { allow_credentials: false };\n"
                "/// ```\n"
                "pub struct GrpcWebCorsPolicy { allow_credentials: bool }\n",
                encoding="utf-8",
            )
            webauthn.write_text(
                "/// ```compile_fail,E0451\n"
                "/// let _ = StoredPasskey { owner_user_id: 1 };\n"
                "/// ```\n"
                "pub struct StoredPasskey { owner_user_id: u64 }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_protocol_struct_encapsulation(root, errors)
            self.assertEqual(errors, [])

            # Negative: expose `pub` field on JwkEntry and drop compile_fail,E0451 doctest on StoredPasskey
            jwks.write_text(
                "/// ```compile_fail,E0451\n"
                "/// let _ = JwkEntry { kid: String::new() };\n"
                "/// ```\n"
                "pub struct JwkEntry { pub kid: String }\n",
                encoding="utf-8",
            )
            webauthn.write_text(
                "/// Plain doc without E0451 doctest.\n"
                "pub struct StoredPasskey { owner_user_id: u64 }\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_protocol_struct_encapsulation(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any("JwkEntry" in e and "fields private" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("StoredPasskey" in e and "compile_fail,E0451" in e for e in errors),
                errors,
            )


class TestRustSnippetAutoWrap(unittest.TestCase):
    def test_prepare_rust_block_source_wraps_unwrapped_snippets(self) -> None:
        snippet = 'let x = 5;\nprintln!("x = {x}");\n'
        wrapped = verify_course.prepare_rust_block_source(snippet)
        self.assertTrue(wrapped.startswith("fn main() {\n"))
        self.assertIn("let x = 5;\n", wrapped)
        self.assertIn('println!("x = {x}");\n', wrapped)
        self.assertTrue(wrapped.rstrip().endswith("}"))

    def test_prepare_rust_block_source_wraps_const_static_and_near_miss(self) -> None:
        const_snippet = (
            'const MAX_CONN: u16 = 4_096;\n'
            'static TAG: &str = "rx";\n'
            'println!("{MAX_CONN} {TAG}");\n'
        )
        wrapped_const = verify_course.prepare_rust_block_source(const_snippet)
        self.assertTrue(wrapped_const.startswith("fn main() {\n"))
        self.assertIn("const MAX_CONN: u16 = 4_096;\n", wrapped_const)
        self.assertIn('static TAG: &str = "rx";\n', wrapped_const)

        near_miss = '// ❌\nlet mut input = "42";\ninput = input.len(); // E0308\n'
        wrapped_nm = verify_course.prepare_rust_block_source(near_miss)
        self.assertTrue(wrapped_nm.startswith("fn main() {\n"))
        self.assertIn("input = input.len(); // E0308\n", wrapped_nm)

    def test_prepare_rust_block_source_hoists_crate_inner_attributes(self) -> None:
        snippet = (
            "#![allow(unused_variables)]\n"
            "#![allow(\n"
            "    dead_code,\n"
            ")]\n"
            "let x = 42;\n"
        )
        wrapped = verify_course.prepare_rust_block_source(snippet)
        main_idx = wrapped.index("fn main() {")
        attr1_idx = wrapped.index("#![allow(unused_variables)]")
        attr2_idx = wrapped.index("#![allow(")
        let_idx = wrapped.index("let x = 42;")
        self.assertLess(attr1_idx, main_idx)
        self.assertLess(attr2_idx, main_idx)
        self.assertLess(main_idx, let_idx)

    def test_prepare_rust_block_source_skips_existing_main_and_non_bin_modes(self) -> None:
        with_main = 'fn main() {\n    println!("hi");\n}\n'
        self.assertEqual(verify_course.prepare_rust_block_source(with_main), with_main)

        test_block = "#[test]\nfn works() { assert_eq!(2 + 2, 4); }\n"
        self.assertEqual(
            verify_course.prepare_rust_block_source(test_block, compile_mode="test"),
            test_block,
        )

        nostd_block = "#![no_std]\npub fn add(a: u32, b: u32) -> u32 { a + b }\n"
        self.assertEqual(
            verify_course.prepare_rust_block_source(nostd_block, compile_mode="nostd_lib"),
            nostd_block,
        )

        lib_block = "pub fn helper() -> u8 { 1 }\n"
        self.assertEqual(
            verify_course.prepare_rust_block_source(
                lib_block, compile_mode="bin", info_tokens=("rust", "lib")
            ),
            lib_block,
        )
        self.assertEqual(
            verify_course.prepare_rust_block_source(
                lib_block, compile_mode="bin", info_tokens=("rust", "ignore")
            ),
            lib_block,
        )

    def test_prepare_rust_block_source_ignores_fn_main_in_comments_and_strings(self) -> None:
        snippet = '// fn main() is taught later\nlet s = "fn main() {}";\nprintln!("{s}");\n'
        wrapped = verify_course.prepare_rust_block_source(snippet)
        self.assertTrue(wrapped.startswith("fn main() {\n"))

    def test_verify_rust_block_compiles_unwrapped_positive_const_attr_and_nearmiss(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            md_path = tmp_path / "lesson.md"
            md_text = (
                "```rust\n"
                "let x = 5;\n"
                'println!("x = {x}");\n'
                "```\n\n"
                "```rust\n"
                "#![allow(dead_code)]\n"
                "const MAX_CONN: u16 = 4_096;\n"
                'static TAG: &str = "rx";\n'
                'println!("{MAX_CONN} {TAG}");\n'
                "```\n\n"
                "```rust\n"
                "// ❌\n"
                'let mut input = "42";\n'
                "input = input.len(); // E0308\n"
                "```\n\n"
                "```rust\n"
                "fn main() {\n"
                "    let x = 5;\n"
                '    println!("x = {x}");\n'
                "}\n"
                "```\n"
            )
            md_path.write_text(md_text, encoding="utf-8")
            blocks = verify_course.extract_fenced_blocks(md_path, md_text)
            self.assertEqual(len(blocks), 4)

            stats = verify_course.Stats()
            errors: list[str] = []
            for block in blocks:
                verify_course.verify_rust_block(
                    block, tmp_path, tmp_path, stats, errors, verbose=False
                )
            self.assertEqual(errors, [])
            self.assertEqual(stats.positive_ok, 3)
            self.assertEqual(stats.nearmiss_ok, 1)


class TestWorkspaceFormatting(unittest.TestCase):
    def test_verify_workspace_formatting_passes_on_clean_workspaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for ws in ("examples", "exercises"):
                manifest = root / ws / "Cargo.toml"
                manifest.parent.mkdir(parents=True, exist_ok=True)
                manifest.write_text("[workspace]\nmembers = []\n", encoding="utf-8")

            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.subprocess.run", side_effect=fake_run):
                verify_course.verify_workspace_formatting(root, errors)

            self.assertEqual(errors, [])
            self.assertEqual(len(calls), 2)
            self.assertEqual(
                calls[0],
                [
                    "cargo",
                    "fmt",
                    "--manifest-path",
                    str(root / "examples" / "Cargo.toml"),
                    "--all",
                    "--",
                    "--check",
                ],
            )
            self.assertEqual(
                calls[1],
                [
                    "cargo",
                    "fmt",
                    "--manifest-path",
                    str(root / "exercises" / "Cargo.toml"),
                    "--all",
                    "--",
                    "--check",
                ],
            )

    def test_verify_workspace_formatting_reports_manifest_and_diff_summary_on_failure(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for ws in ("examples", "exercises"):
                manifest = root / ws / "Cargo.toml"
                manifest.parent.mkdir(parents=True, exist_ok=True)
                manifest.write_text("[workspace]\nmembers = []\n", encoding="utf-8")

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                if "exercises/Cargo.toml" in cmd[3]:
                    diff_out = (
                        f"Diff in {root.resolve()}/exercises/ex-guard-kit/src/lib.rs:59:\n"
                        "-    a, b,\n"
                        "+    a,\n"
                        f"Diff in {root.resolve()}/exercises/ex-09-constant-time/tests/tlv_differential.rs:358:\n"
                    )
                    return subprocess.CompletedProcess(cmd, 1, stdout=diff_out, stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.subprocess.run", side_effect=fake_run):
                verify_course.verify_workspace_formatting(root, errors)

            self.assertEqual(len(errors), 1, errors)
            self.assertIn("exercises/Cargo.toml", errors[0])
            self.assertIn("workspace-fmt lint", errors[0])
            self.assertIn("2 diff(s)", errors[0])
            self.assertIn("exercises/ex-guard-kit/src/lib.rs:59:", errors[0])
            self.assertIn("cargo fmt --manifest-path exercises/Cargo.toml --all", errors[0])

    def test_verify_workspace_formatting_handles_timeout_and_skips_missing_manifests(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.subprocess.run") as mock_run:
                verify_course.verify_workspace_formatting(root, errors)
                self.assertEqual(errors, [])
                mock_run.assert_not_called()

            manifest = root / "examples" / "Cargo.toml"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text("[workspace]\nmembers = []\n", encoding="utf-8")

            with mock.patch(
                "verifier.cargo_checks.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd=["cargo", "fmt"], timeout=60),
            ):
                verify_course.verify_workspace_formatting(root, errors)

            self.assertEqual(len(errors), 1, errors)
            self.assertIn("examples/Cargo.toml", errors[0])
            self.assertIn("timed out", errors[0])


class TestExternalCrateCompilation(unittest.TestCase):
    REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

    def _make_block(
        self,
        body: str,
        rel_path: str = "level-05-web-and-databases/99-test-ext.md",
        info: str = "rust",
        line_no: int = 10,
    ) -> verify_course.CodeBlock:
        return verify_course.CodeBlock(
            file_path=self.REPO_ROOT / rel_path,
            line_no=line_no,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_positive_bin_with_tokio_main_compiles_as_shown(self) -> None:
        code = (
            '// [خارجي: يتطلب axum = "0.8" و tokio = "1"]\n'
            "use axum::{routing::get, Router};\n"
            "#[tokio::main]\n"
            "async fn main() {\n"
            '    let _app: Router = Router::new().route("/health", get(|| async { "ok" }));\n'
            "}\n"
        )
        block = self._make_block(code)
        self.assertEqual(verify_course.classify_external_rust_block(block), "bin")
        stats = verify_course.Stats()
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [block], self.REPO_ROOT, pathlib.Path(tmp), stats, errors
            )
        self.assertEqual(errors, [])
        self.assertEqual(stats.external_ok, 1)

    def test_positive_lib_with_axum_and_serde_compiles_as_shown(self) -> None:
        code = (
            '// [خارجي: يتطلب axum = "0.8" و serde = "1"]\n'
            "use axum::Json;\n"
            "use serde::Deserialize;\n"
            "#[derive(Deserialize)]\n"
            "pub struct CreateItem { pub name: String }\n"
            "pub async fn create(Json(item): Json<CreateItem>) -> String {\n"
            "    item.name\n"
            "}\n"
        )
        block = self._make_block(code)
        self.assertEqual(verify_course.classify_external_rust_block(block), "lib")
        stats = verify_course.Stats()
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [block], self.REPO_ROOT, pathlib.Path(tmp), stats, errors
            )
        self.assertEqual(errors, [])
        self.assertEqual(stats.external_ok, 1)

    def test_failing_external_snippet_caught_with_real_rustc_error(self) -> None:
        broken_code = (
            '// [خارجي: يتطلب axum = "0.8"]\n'
            "use axum::Router;\n"
            "pub fn broken() -> Router {\n"
            "    let x: u32 = Router::new();\n"
            "    let _ = x;\n"
            "    Router::new()\n"
            "}\n"
        )
        block = self._make_block(broken_code)
        stats = verify_course.Stats()
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [block], self.REPO_ROOT, pathlib.Path(tmp), stats, errors
            )
        self.assertEqual(stats.external_ok, 0)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("external-crate compilation failed (lib)", errors[0])
        self.assertIn("E0308", errors[0])

    def test_non_workspace_crates_and_ignored_blocks_cleanly_skipped(self) -> None:
        skipped_samples = [
            ('// [خارجي: يتطلب sled]\nuse sled::Db;\nfn f(_db: Db) {}\n', "rust"),
            ('// [خارجي: يتطلب aya-ebpf]\nuse aya_ebpf::programs::XdpContext;\nfn f(_c: XdpContext) {}\n', "rust"),
            ('// [أداة: kani]\n#[kani::proof]\nfn p() {}\n', "rust"),
            ('// [أداة: verus]\nuse vstd::prelude::*;\nfn v() {}\n', "rust"),
            ('// [ليلي: nightly]\n#![feature(never_type)]\nfn f() {}\n', "rust"),
            ('// [خارجي: يتطلب axum]\nuse axum::Router;\nfn f() -> Router { Router::new() }\n', "rust,ignore"),
        ]
        blocks = [self._make_block(body, info=info) for body, info in skipped_samples]
        for blk in blocks:
            self.assertIsNone(verify_course.classify_external_rust_block(blk))
        stats = verify_course.Stats()
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                blocks, self.REPO_ROOT, pathlib.Path(tmp), stats, errors
            )
        self.assertEqual(errors, [])
        self.assertEqual(stats.external_ok, 0)

    def test_host_external_crates_enabled_in_verifier_harness(self) -> None:
        from verifier.cargo_checks import NON_WORKSPACE_EXTERNAL_CRATE_RE

        for enabled_crate in (
            "async_graphql",
            "async_graphql_axum",
            "tonic_build",
            "tonic::transport",
            "sqlx",
            "diesel",
            "bindgen",
            "cryptoki",
        ):
            self.assertIsNone(
                NON_WORKSPACE_EXTERNAL_CRATE_RE.search(enabled_crate),
                f"{enabled_crate} should not be excluded by NON_WORKSPACE_EXTERNAL_CRATE_RE",
            )
        for excluded_crate in (
            "aya_ebpf",
            "tokio_uring",
            "kani",
            "verus",
            "creusot",
            "prusti_contracts",
        ):
            self.assertIsNotNone(
                NON_WORKSPACE_EXTERNAL_CRATE_RE.search(excluded_crate),
                f"{excluded_crate} should remain excluded by NON_WORKSPACE_EXTERNAL_CRATE_RE",
            )

        enabled_samples = [
            '// [خارجي: يتطلب async-graphql = "7"]\nuse async_graphql::Object;\nstruct Q;\n',
            '// [خارجي: يتطلب async-graphql-axum = "7"]\nuse async_graphql_axum::GraphQLRequest;\nfn h(_r: GraphQLRequest) {}\n',
            '// [خارجي: يتطلب tonic-build = "0.12"]\nfn build() { let _ = tonic_build::compile_protos("a.proto"); }\n',
            '// [خارجي: يتطلب tonic = "0.12"]\nuse tonic::transport::Server;\nfn s() { let _ = Server::builder(); }\n',
            '// [خارجي: يتطلب sqlx]\nuse sqlx::PgPool;\nasync fn q(_p: &PgPool) {}\n',
            '// [خارجي: يتطلب diesel]\nuse diesel::PgConnection;\nfn d(_c: &mut PgConnection) {}\n',
            '// [خارجي: يتطلب bindgen]\nfn g() { let _ = bindgen::Builder::default(); }\n',
            '// [خارجي: يتطلب cryptoki]\nuse cryptoki::object::ObjectHandle;\nfn k(_h: ObjectHandle) {}\n',
        ]
        for body in enabled_samples:
            blk = self._make_block(body, info="rust")
            self.assertEqual(verify_course.classify_external_rust_block(blk), "lib")

    def test_preexisting_external_compile_allowlist_is_empty(self) -> None:
        from verifier.cargo_checks import PREEXISTING_EXTERNAL_COMPILE_ALLOWLIST

        self.assertEqual(PREEXISTING_EXTERNAL_COMPILE_ALLOWLIST, frozenset())

    def test_skip_external_compile_cli_flag_skips_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "README.md"
            readme.write_text("# Course\n\n```rust\nfn main() {}\n```\n", encoding="utf-8")
            with mock.patch("verifier.cli.verify_external_rust_blocks") as mock_ext:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    verify_course.main(
                        ["--root", str(root), "--no-check-starter-fail", "--skip-external-compile"]
                    )
                mock_ext.assert_not_called()

    def test_rust_lib_and_cfg_attr_nostd_classification_and_compilation(self) -> None:
        lib_code = "pub fn add(a: u32, b: u32) -> u32 { a + b }\n"
        lib_block = self._make_block(lib_code, info="rust,lib")
        self.assertEqual(verify_course.classify_block(lib_block), ("positive_norun", "lib"))
        self.assertEqual(
            verify_course.prepare_rust_block_source(lib_code, "lib", lib_block.info_tokens),
            lib_code,
        )

        cfg_nostd_code = (
            '#! [cfg_attr(not(feature = "std"), no_std)]\n'.replace("#! [", "#![")
            + "use core::fmt;\n"
            + "pub fn write_tag(out: &mut impl fmt::Write, tag: &str) -> fmt::Result {\n"
            + "    out.write_str(tag)\n"
            + "}\n"
        )
        cfg_block = self._make_block(
            cfg_nostd_code,
            rel_path="level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md",
            info="rust",
        )
        self.assertEqual(
            verify_course.classify_block(cfg_block), ("positive_norun", "nostd_lib")
        )
        self.assertEqual(
            verify_course.prepare_rust_block_source(
                cfg_nostd_code, "nostd_lib", cfg_block.info_tokens
            ),
            cfg_nostd_code,
        )

        stats = verify_course.Stats()
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "lib").mkdir(parents=True, exist_ok=True)
            verify_course.verify_rust_block(
                lib_block, self.REPO_ROOT, pathlib.Path(tmp) / "lib", stats, errors, False
            )
            (pathlib.Path(tmp) / "cfg").mkdir(parents=True, exist_ok=True)
            verify_course.verify_rust_block(
                cfg_block, self.REPO_ROOT, pathlib.Path(tmp) / "cfg", stats, errors, False
            )
        self.assertEqual(errors, [])
        self.assertEqual(stats.positive_ok, 1)
        self.assertEqual(stats.nostd_lib_ok, 1)

    def test_level10_host_external_crates_scoped_to_locked_workspace(self) -> None:
        from verifier.cargo_checks import LEVEL10_HOST_EXTERNAL_CRATES

        self.assertTrue(
            {
                "embedded_hal",
                "embedded_hal_mock",
                "seccompiler",
                "landlock",
                "cap_std",
                "rustix",
                "aya",
                "tokio",
                "critical_section",
                "stm32f4",
            }.issubset(LEVEL10_HOST_EXTERNAL_CRATES)
        )

        tokio_l10 = self._make_block(
            '// [خارجي: يتطلب tokio = "1"]\n'
            "#[tokio::main]\n"
            "async fn main() {\n"
            "    tokio::task::yield_now().await;\n"
            "}\n",
            rel_path="level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md",
        )
        self.assertEqual(
            verify_course.classify_external_rust_block(
                tokio_l10, available_externs={"tokio"}
            ),
            "bin",
        )
        self.assertIsNone(
            verify_course.classify_external_rust_block(
                tokio_l10, available_externs=set()
            )
        )

        unvendored_l10 = self._make_block(
            '// [خارجي: يتطلب embedded-hal = "1.0"]\n'
            "use embedded_hal::digital::OutputPin;\n"
            "pub fn blink<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> {\n"
            "    pin.set_high()\n"
            "}\n",
            rel_path="level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md",
        )
        # When embedded_hal is not in the locked extern_map, cleanly skipped.
        self.assertIsNone(
            verify_course.classify_external_rust_block(
                unvendored_l10, available_externs={"tokio", "rustix"}
            )
        )
        # When embedded_hal IS present in available_externs, classified as 'lib'.
        self.assertEqual(
            verify_course.classify_external_rust_block(
                unvendored_l10, available_externs={"embedded_hal"}
            ),
            "lib",
        )

    def test_classify_masks_string_literals_supports_test_and_l10_host_ignore(self) -> None:
        # String literal "cookie" must not trigger unavailable-crate skipping for `cookie`.
        axum_with_cookie_str = self._make_block(
            '// [خارجي: يتطلب axum = "0.8"]\n'
            "use axum::http::header;\n"
            'pub fn header_name() -> &\'static str { let _ = header::COOKIE; "cookie" }\n',
            rel_path="level-06-web-and-application-security/03-csrf-clickjacking-cors-and-cswsh.md",
        )
        self.assertEqual(
            verify_course.classify_external_rust_block(
                axum_with_cookie_str, available_externs={"axum"}
            ),
            "lib",
        )

        # `#[test]` external block must classify as `"test"` so rustc uses `--test`.
        test_block = self._make_block(
            '// [خارجي: يتطلب serde = "1"]\n'
            "#[test]\n"
            "fn checks_serde_roundtrip() {\n"
            "    assert_eq!(1 + 1, 2);\n"
            "}\n",
            rel_path="level-06-web-and-application-security/01-authentication-identity-and-ato.md",
        )
        self.assertEqual(
            verify_course.classify_external_rust_block(
                test_block, available_externs={"serde"}
            ),
            "test",
        )

        # Level 10 `rust,ignore` block with `// [خارجي:` compiles when its crate is available.
        l10_ignore_host = verify_course.CodeBlock(
            file_path=pathlib.Path("level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md"),
            line_no=161,
            fence_len=3,
            info="rust,ignore",
            body=(
                '// [خارجي: يتطلب rustix = "1"]\n'
                "fn main() {\n"
                "    let _ = rustix::process::getpid();\n"
                "}\n"
            ),
        )
        self.assertEqual(
            verify_course.classify_external_rust_block(
                l10_ignore_host, available_externs={"rustix"}
            ),
            "bin",
        )
        self.assertIsNone(
            verify_course.classify_external_rust_block(
                l10_ignore_host, available_externs={"tokio"}
            )
        )

    def test_verify_external_rust_blocks_enforces_test_and_warning_lints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # 1. Broken `#[test]` body must fail compilation under `--test`.
            broken_test_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=10,
                fence_len=3,
                info="rust",
                body=(
                    '// [خارجي: يتطلب serde = "1"]\n'
                    "#[test]\n"
                    "fn broken_test() {\n"
                    '    let x: u32 = "not_a_u32";\n'
                    "    assert_eq!(x, 1);\n"
                    "}\n"
                ),
            )
            # 2. Unused variable warning in `lib` block must fail under `-D warnings`.
            warning_lib_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=30,
                fence_len=3,
                info="rust",
                body=(
                    '// [خارجي: يتطلب serde = "1"]\n'
                    "pub fn has_unused_var() -> u32 {\n"
                    "    let unused_val = 42;\n"
                    "    1\n"
                    "}\n"
                ),
            )

            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = []\n', encoding="utf-8"
            )
            tmp_dir = root / "tmp_build"
            tmp_dir.mkdir(parents=True)

            stats = verify_course.Stats()
            errors: list[str] = []
            with mock.patch.object(
                verify_course._cargo_checks,
                "resolve_examples_workspace_externs",
                return_value=({"serde": root / "libserde.rlib"}, []),
            ):
                verify_course.verify_external_rust_blocks(
                    [broken_test_block, warning_lib_block],
                    root,
                    tmp_dir,
                    stats,
                    errors,
                )

            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any("01-demo.md:10" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-demo.md:30" in e for e in errors),
                errors,
            )

    def test_rl_snippet_externs_resolves_all_level10_host_crates_locked(self) -> None:
        from verifier.cargo_checks import (
            LEVEL10_HOST_EXTERNAL_CRATES,
            resolve_examples_workspace_externs,
        )

        extern_map, _dep_dirs = resolve_examples_workspace_externs(self.REPO_ROOT)
        missing = sorted(LEVEL10_HOST_EXTERNAL_CRATES - set(extern_map.keys()))
        self.assertEqual(missing, [], f"missing Level 10 host crates in locked extern_map: {missing}")

    def test_header_comment_mentioning_cortex_m_does_not_skip_critical_section(self) -> None:
        code = (
            "// [خارجي: يتطلب حزمة critical-section مع تفعيل تنفيذ العتاد مثل cortex-m]\n"
            "use core::cell::RefCell;\n"
            "use critical_section::Mutex;\n"
            "static FLAGS: Mutex<RefCell<u32>> = Mutex::new(RefCell::new(0));\n"
            "pub fn set_flag(bit: u32) {\n"
            "    critical_section::with(|cs| { *FLAGS.borrow(cs).borrow_mut() |= bit; });\n"
            "}\n"
        )
        block = self._make_block(
            code,
            rel_path="level-10-os-nostd-and-ebpf/02-mmio-volatile-and-interrupts.md",
        )
        self.assertEqual(
            verify_course.classify_external_rust_block(
                block, available_externs={"critical_section"}
            ),
            "lib",
        )
        stats = verify_course.Stats()
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [block], self.REPO_ROOT, pathlib.Path(tmp), stats, errors
            )
        self.assertEqual(errors, [])
        self.assertEqual(stats.external_ok, 1)

    def test_tower_http_cors_and_harness_crates_compile_verbatim(self) -> None:
        cors_block = self._make_block(
            '// [خارجي: يتطلب axum و tower_http = { version = "0.6", features = ["cors"] }]\n'
            "use axum::{http::{HeaderValue, Method}, Router};\n"
            "use tower_http::cors::CorsLayer;\n"
            "pub fn with_cors(app: Router) -> Router {\n"
            "    let origin = HeaderValue::from_static(\"https://app.example\");\n"
            "    app.layer(CorsLayer::new().allow_origin(origin).allow_methods([Method::GET]))\n"
            "}\n",
            rel_path="level-06-web-and-application-security/03-csrf-clickjacking-cors-and-cswsh.md",
        )
        eh_mock_test_block = self._make_block(
            '// [خارجي: يتطلب embedded-hal-mock = "0.11" في dev-dependencies]\n'
            "use embedded_hal::spi::SpiDevice;\n"
            "use embedded_hal_mock::eh1::spi::{Mock as SpiMock, Transaction as SpiTx};\n"
            "#[test]\n"
            "fn mock_spi_transfer() {\n"
            "    let exp = [SpiTx::transaction_start(), SpiTx::transfer(vec![1], vec![2]), SpiTx::transaction_end()];\n"
            "    let mut spi = SpiMock::new(&exp);\n"
            "    let mut rx = [0u8; 1];\n"
            "    spi.transfer(&mut rx, &[1]).unwrap();\n"
            "    assert_eq!(rx[0], 2);\n"
            "    spi.done();\n"
            "}\n",
            rel_path="level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md",
        )
        compact_str_block = self._make_block(
            "// [خارجي: يتطلب حزمة compact_str]\n"
            "use compact_str::CompactString;\n"
            "pub fn make_tag() -> CompactString { CompactString::new(\"user:42\") }\n",
            rel_path="level-08-performance-profiling-simd/03-zero-allocation-and-hot-paths.md",
        )
        self.assertEqual(verify_course.classify_external_rust_block(cors_block), "lib")
        self.assertEqual(
            verify_course.classify_external_rust_block(
                eh_mock_test_block, available_externs={"embedded_hal", "embedded_hal_mock"}
            ),
            "test",
        )
        self.assertEqual(verify_course.classify_external_rust_block(compact_str_block), "lib")

        stats = verify_course.Stats()
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [cors_block, eh_mock_test_block, compact_str_block],
                self.REPO_ROOT,
                pathlib.Path(tmp),
                stats,
                errors,
            )
        self.assertEqual(errors, [])
        self.assertEqual(stats.external_ok, 3)

    def test_examples_readme_inventory_enforces_rl_snippet_externs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["demo-crate", "rl-snippet-externs"]\n',
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "## محتوى مساحة العمل (1 حزمة)\n\n"
                "| الحزمة | المستوى | الوصف |\n"
                "| --- | --- | --- |\n"
                "| `demo-crate` | 1 | Demo |\n",
                encoding="utf-8",
            )
            missing_errors: list[str] = []
            verify_course.verify_examples_readme_inventory(root, missing_errors)
            self.assertTrue(
                any("rl-snippet-externs" in e and "missing from the inventory table" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("claims 1 example crates" in e and "declares 2 workspace member(s)" in e for e in missing_errors),
                missing_errors,
            )

            (root / "examples" / "README.md").write_text(
                "## محتوى مساحة العمل (2 حزمة)\n\n"
                "| الحزمة | المستوى | الوصف |\n"
                "| --- | --- | --- |\n"
                "| `demo-crate` | 1 | Demo |\n"
                "| `rl-snippet-externs` | internal | Harness |\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_examples_readme_inventory(root, ok_errors)
            self.assertEqual(ok_errors, [])


class TestWave2B1ExternalExecutionAndCompileFail(unittest.TestCase):
    REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

    def test_external_test_executes_assertions_and_decrements_skipped(self) -> None:
        pass_block = verify_course.CodeBlock(
            file_path=self.REPO_ROOT / "level-08-performance-simd-and-profiling" / "05-demo.md",
            line_no=10,
            fence_len=3,
            info="rust",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "use compact_str::CompactString;\n\n"
                "#[test]\n"
                "fn compact_inline_ok() {\n"
                '    let s = CompactString::new("rust");\n'
                "    assert_eq!(s.len(), 4);\n"
                "}\n"
            ),
        )
        fail_block = verify_course.CodeBlock(
            file_path=self.REPO_ROOT / "level-08-performance-simd-and-profiling" / "05-demo.md",
            line_no=25,
            fence_len=3,
            info="rust",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "use compact_str::CompactString;\n\n"
                "#[test]\n"
                "fn compact_assertion_fails() {\n"
                '    let s = CompactString::new("rust");\n'
                "    assert_eq!(s.len(), 999);\n"
                "}\n"
            ),
        )
        stats = verify_course.Stats(skipped=1)
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [pass_block],
                self.REPO_ROOT,
                pathlib.Path(tmp),
                stats,
                errors,
            )
        self.assertEqual(errors, [])
        self.assertEqual(stats.external_ok, 1)
        self.assertEqual(stats.skipped, 0)

        fail_stats = verify_course.Stats(skipped=1)
        fail_errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [fail_block],
                self.REPO_ROOT,
                pathlib.Path(tmp),
                fail_stats,
                fail_errors,
            )
        self.assertTrue(
            any("test execution failed" in e for e in fail_errors),
            fail_errors,
        )

    def test_external_compile_fail_enforces_expected_error_code(self) -> None:
        good_cf = verify_course.CodeBlock(
            file_path=self.REPO_ROOT / "level-08-performance-simd-and-profiling" / "05-demo.md",
            line_no=40,
            fence_len=3,
            info="rust,compile_fail",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "// ❌ E0308\n"
                "use compact_str::CompactString;\n"
                'pub fn bad() -> u32 { CompactString::new("x") }\n'
            ),
        )
        bad_cf = verify_course.CodeBlock(
            file_path=self.REPO_ROOT / "level-08-performance-simd-and-profiling" / "05-demo.md",
            line_no=50,
            fence_len=3,
            info="rust,compile_fail",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "// ❌ E0308\n"
                "use compact_str::CompactString;\n"
                'pub fn actually_ok() -> usize { CompactString::new("x").len() }\n'
            ),
        )
        stats = verify_course.Stats(skipped=1)
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [good_cf],
                self.REPO_ROOT,
                pathlib.Path(tmp),
                stats,
                errors,
            )
        self.assertEqual(errors, [])
        self.assertEqual(stats.external_ok, 1)
        self.assertEqual(stats.skipped, 0)

        bad_stats = verify_course.Stats(skipped=1)
        bad_errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [bad_cf],
                self.REPO_ROOT,
                pathlib.Path(tmp),
                bad_stats,
                bad_errors,
            )
        self.assertTrue(
            any("unexpectedly compiled" in e for e in bad_errors),
            bad_errors,
        )


class TestWave2DVerifierHardening(unittest.TestCase):
    REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

    def _seed_auth_lessons(self, root: pathlib.Path, const_val: int = 30) -> None:
        l53 = root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
        l61 = root / "level-06-web-and-application-security" / "01-authentication-identity-and-ato.md"
        l92b = (
            root
            / "level-09-networking-crypto-and-pqc"
            / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
        )
        for p in (l53, l61, l92b):
            p.parent.mkdir(parents=True, exist_ok=True)
        l53.write_text(
            f"Cancel-Safety + Single-Flight\nDEFAULT_JWT_MAX_LEEWAY_SECS = {const_val}\n"
            "PAE [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)\n"
            "[6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)\n",
            encoding="utf-8",
        )
        l61.write_text(
            "| Attack | Mitigation |\n|---|---|\n| alg=none | pin alg |\n| kid | allowlist |\n| jku | https |\n"
            "[5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)\n"
            "[9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)\n",
            encoding="utf-8",
        )
        l92b.write_text(
            "| Feature | JWT | PASETO |\n|---|---|---|\n| Alg | Header | Versioned |\n"
            "```rust,no_run\nfn encode_pae(pieces: &[&[u8]]) -> Vec<u8> { Vec::new() }\n```\n"
            "[5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)\n"
            "[6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)\n",
            encoding="utf-8",
        )

    def test_canonical_auth_ownership_scans_jwt_dir_and_fails_loud_when_missing_or_empty(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_auth_lessons(root, const_val=30)

            # 1) Missing examples/token-primitives/src/jwt/ fails loud.
            missing_errs: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, missing_errs)
            self.assertTrue(
                any("missing directory" in e for e in missing_errs),
                missing_errs,
            )

            # 2) Directory exists but zero constants match _TOKEN_PRIM_CONST_RE fails loud.
            jwt_dir = root / "examples" / "token-primitives" / "src" / "jwt"
            jwt_dir.mkdir(parents=True)
            (jwt_dir / "mod.rs").write_text("// no constants here\n", encoding="utf-8")
            empty_errs: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, empty_errs)
            self.assertTrue(
                any("zero constants matched" in e for e in empty_errs),
                empty_errs,
            )

            # 3) Matching constant across split files passes; drifted value fails.
            (jwt_dir / "mod.rs").write_text(
                "pub const DEFAULT_JWT_MAX_LEEWAY_SECS: u64 = 30;\n",
                encoding="utf-8",
            )
            ok_errs: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, ok_errs)
            self.assertFalse(
                any("drifts from" in e or "missing directory" in e or "zero constants" in e for e in ok_errs),
                ok_errs,
            )

            self._seed_auth_lessons(root, const_val=99)
            drift_errs: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, drift_errs)
            self.assertTrue(
                any("drifts from examples/token-primitives/src/jwt/" in e for e in drift_errs),
                drift_errs,
            )

    def test_external_bin_execution_helper_skips_servers_trybuild_and_allowlist(self) -> None:
        from verifier.cargo_checks import (
            _EXT_IDENT_RE,
            _mask_rust_strings_and_comments,
            _should_execute_external_bin,
        )

        def _check(body: str) -> bool:
            block = verify_course.CodeBlock(
                file_path=self.REPO_ROOT / "level-09-networking-crypto-and-pqc" / "02-demo.md",
                line_no=10,
                fence_len=3,
                info="rust",
                body=body,
            )
            masked = _mask_rust_strings_and_comments(body)
            idents = set(_EXT_IDENT_RE.findall(masked))
            return _should_execute_external_bin(
                block, "level-09-networking-crypto-and-pqc/02-demo.md", masked, idents
            )

        self.assertTrue(_check("use subtle::ConstantTimeEq;\nfn main() { assert!(bool::from(1u8.ct_eq(&1u8))); }\n"))
        self.assertFalse(_check("fn main() { let _ = tokio::net::TcpListener::bind(\"127.0.0.1:0\"); }\n"))
        self.assertFalse(_check("fn main() { axum::serve(listener, app); }\n"))
        self.assertFalse(_check("fn main() { Server::builder().serve(addr); }\n"))
        self.assertFalse(_check("use trybuild::TestCases;\nfn main() { let _ = TestCases::new(); }\n"))

    def test_external_bin_execution_runs_and_catches_runtime_panic(self) -> None:
        ok_bin = verify_course.CodeBlock(
            file_path=self.REPO_ROOT / "level-09-networking-crypto-and-pqc" / "02-demo.md",
            line_no=18,
            fence_len=3,
            info="rust",
            body=(
                "// [خارجي: يتطلب subtle]\n"
                "use subtle::ConstantTimeEq;\n"
                "fn main() { assert!(bool::from(b\"ok\".ct_eq(b\"ok\"))); }\n"
            ),
        )
        panic_bin = verify_course.CodeBlock(
            file_path=self.REPO_ROOT / "level-09-networking-crypto-and-pqc" / "02-demo.md",
            line_no=30,
            fence_len=3,
            info="rust",
            body=(
                "// [خارجي: يتطلب subtle]\n"
                "use subtle::ConstantTimeEq;\n"
                "fn main() { assert!(bool::from(b\"a\".ct_eq(b\"b\"))); }\n"
            ),
        )
        ok_stats = verify_course.Stats(skipped=1)
        ok_errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [ok_bin], self.REPO_ROOT, pathlib.Path(tmp), ok_stats, ok_errors
            )
        self.assertEqual(ok_errors, [])
        self.assertEqual(ok_stats.external_ok, 1)

        bad_stats = verify_course.Stats(skipped=1)
        bad_errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [panic_bin], self.REPO_ROOT, pathlib.Path(tmp), bad_stats, bad_errors
            )
        self.assertTrue(
            any("external-crate bin execution failed" in e for e in bad_errors),
            bad_errors,
        )


class TestWave3BSeat2CargoHardening(unittest.TestCase):
    def test_ast_crate_root_detection_avoids_submodule_and_local_var_false_positives(self) -> None:
        from verifier.cargo_checks import _has_unavailable_external_crate

        # Workspace submodule paths (aead::*, hkdf::Prk) must not be treated as unavailable crates
        ws_submod = (
            "use level_09_crypto_pqc::{aead::*, hkdf::Prk};\n"
            "fn demo() { let _ = 1; }\n"
        )
        self.assertFalse(
            _has_unavailable_external_crate(
                ws_submod, available_externs={"level_09_crypto_pqc"}
            )
        )

        # Local identifier named `cookie` must not trigger external-crate skipping
        local_var = "fn demo() { let cookie = 1; let _ = cookie; }\n"
        self.assertFalse(
            _has_unavailable_external_crate(local_var, available_externs=set())
        )

        # Dynamic `tokio_uring`: skipped when absent, compiled when available
        uring_code = "use tokio_uring::fs::File;\nfn demo() {}\n"
        self.assertTrue(
            _has_unavailable_external_crate(uring_code, available_externs=set())
        )
        self.assertFalse(
            _has_unavailable_external_crate(
                uring_code, available_externs={"tokio_uring"}
            )
        )

        # Host-impossible crates are always skipped
        ebpf_code = "use aya_ebpf::macros::xdp;\nfn demo() {}\n"
        self.assertTrue(
            _has_unavailable_external_crate(ebpf_code, available_externs={"aya_ebpf"})
        )

    def test_external_compile_fail_requires_error_code_unless_uncoded_marker_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-06-web-and-application-security" / "01-demo.md"
            md.parent.mkdir(parents=True)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = []\n', encoding="utf-8"
            )
            tmp_dir = root / "build"
            tmp_dir.mkdir()

            uncoded_no_marker = verify_course.CodeBlock(
                file_path=md,
                line_no=10,
                end_line=15,
                fence_len=3,
                info="rust",
                body=(
                    '// [خارجي: يتطلب serde = "1"]\n'
                    "// ❌ يجب أن يفشل في وقت الترجمة\n"
                    "fn demo() { let x: i32 = \"bad\"; }\n"
                ),
            )
            uncoded_with_marker = verify_course.CodeBlock(
                file_path=md,
                line_no=20,
                end_line=26,
                fence_len=3,
                info="rust",
                body=(
                    "<!-- verify: uncoded-compile-fail -->\n"
                    '// [خارجي: يتطلب serde = "1"]\n'
                    "// ❌ يجب أن يفشل في وقت الترجمة\n"
                    "fn demo() { let x: i32 = \"bad\"; }\n"
                ),
            )
            stats = verify_course.Stats(skipped=2)
            errors: list[str] = []
            with mock.patch.object(
                verify_course._cargo_checks,
                "resolve_examples_workspace_externs",
                return_value=({"serde": root / "libserde.rlib"}, []),
            ):
                verify_course.verify_external_rust_blocks(
                    [uncoded_no_marker, uncoded_with_marker],
                    root,
                    tmp_dir,
                    stats,
                    errors,
                )
            self.assertTrue(
                any("01-demo.md:10" in e and "E0xxx" in e for e in errors),
                errors,
            )
            self.assertFalse(any("01-demo.md:20" in e for e in errors), errors)

    def test_level07_miri_pure_stdlib_ub_demo_compiles_positive_norun(self) -> None:
        md = pathlib.Path("level-07-unsafe-ffi-and-memory-model/04-custom-allocators-and-miri.md")
        block = verify_course.CodeBlock(
            file_path=md,
            line_no=12,
            end_line=20,
            fence_len=3,
            info="rust",
            body=(
                "// [أداة: يتطلب Miri (cargo +nightly miri run)]\n"
                "fn main() {\n"
                "    // ❌ UB يكتشفه Miri عند التشغيل\n"
                "    let mut x = 10;\n"
                "    let p: *mut i32 = &mut x;\n"
                "    unsafe { *p = 20; }\n"
                "}\n"
            ),
        )
        self.assertTrue(verify_course.is_miri_compile_only_tool_block(block))
        self.assertFalse(verify_course.should_skip_block(block))
        expectation, crate_kind = verify_course.classify_block(block)
        self.assertEqual(expectation, "positive_norun")
        self.assertEqual(crate_kind, "bin")

    def test_external_rust_blocks_pass1_includes_optional_non_workspace_crates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-09-networking-crypto-and-pqc" / "02-demo.md"
            md.parent.mkdir(parents=True)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = []\n', encoding="utf-8"
            )
            tmp_dir = root / "build"
            tmp_dir.mkdir()

            hkdf_block = verify_course.CodeBlock(
                file_path=md,
                line_no=10,
                end_line=15,
                fence_len=3,
                info="rust",
                body=(
                    '// [خارجي: يتطلب hkdf = "0.12"]\n'
                    "use hkdf::Hkdf;\n"
                    "pub fn demo() { let _ = core::mem::size_of::<Hkdf<u8>>(); }\n"
                ),
            )
            stats = verify_course.Stats(skipped=1)
            errors: list[str] = []
            with (
                mock.patch.object(
                    verify_course._cargo_checks,
                    "resolve_examples_workspace_externs",
                    return_value=({"hkdf": str(root / "libhkdf.rlib")}, ()),
                ) as mock_resolve,
                mock.patch(
                    "verifier.cargo_checks.external_rust_blocks._compile_one_external_block",
                    return_value=(1, None, None),
                ) as mock_compile,
            ):
                verify_course.verify_external_rust_blocks(
                    [hkdf_block],
                    root,
                    tmp_dir,
                    stats,
                    errors,
                )
            self.assertEqual(errors, [])
            self.assertTrue(mock_resolve.called)
            self.assertTrue(mock_compile.called)
            self.assertEqual(stats.external_ok, 1)


if __name__ == "__main__":
    unittest.main()
