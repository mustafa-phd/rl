#!/usr/bin/env python3
"""Unit tests for the single-pass immutable `RepoSnapshot` in `scripts/verifier/snapshot.py`."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock
import weakref

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.snapshot import (  # noqa: E402
    RepoSnapshot,
    get_active_snapshot,
    snapshot_glob_dirs,
    snapshot_glob_files,
    snapshot_iter_files,
    snapshot_iter_manifests,
    snapshot_iter_rs_files,
    snapshot_read_text,
    use_snapshot,
)


class TestRepoSnapshot(unittest.TestCase):
    def test_single_pass_walk_caches_files_skips_target_and_git_and_is_immutable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "README.md").write_text("# Course\n", encoding="utf-8")
            (root / "مصادر.txt").write_text("source\n", encoding="utf-8")
            (root / "level-01-foundations").mkdir()
            (root / "level-01-foundations" / "README.md").write_text("# L1\n", encoding="utf-8")
            (root / "level-01-foundations" / "01-intro.md").write_text("# Intro\n", encoding="utf-8")
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (root / "examples" / "demo" / "Cargo.toml").write_text('[package]\nname="demo"\n', encoding="utf-8")
            (root / "examples" / "demo" / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (root / "examples" / "target" / "debug").mkdir(parents=True)
            (root / "examples" / "target" / "debug" / "ignored.rs").write_text("fn bad() {}\n", encoding="utf-8")
            (root / ".git").mkdir()
            (root / ".git" / "ignored.rs").write_text("fn git_bad() {}\n", encoding="utf-8")
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
            (root / "tools").mkdir()
            (root / "tools" / "check.sh").write_text("#!/bin/sh\n", encoding="utf-8")

            real_walk = os.walk
            walk_calls = 0

            def counting_walk(*args, **kwargs):
                nonlocal walk_calls
                walk_calls += 1
                return real_walk(*args, **kwargs)

            with mock.patch("verifier.snapshot.os.walk", side_effect=counting_walk):
                snap = RepoSnapshot.build(root)

            self.assertEqual(walk_calls, 1)
            self.assertEqual(snap.lesson_files, (root / "level-01-foundations" / "01-intro.md",))
            self.assertEqual(
                snap.doc_files,
                (root / "README.md", root / "level-01-foundations" / "README.md"),
            )
            self.assertEqual(snap.rs_files, (root / "examples" / "demo" / "src" / "lib.rs",))
            self.assertEqual(
                snap.cargo_manifests,
                (root / "examples" / "Cargo.toml", root / "examples" / "demo" / "Cargo.toml"),
            )
            self.assertEqual(snap.sh_files, (root / "tools" / "check.sh",))
            self.assertEqual(snap.workflow_files, (root / ".github" / "workflows" / "ci.yml",))

            # Immutability: cannot mutate dataclass attributes or text_by_rel mapping
            with self.assertRaises(AttributeError):
                snap.repo_root = root  # type: ignore[misc]
            with self.assertRaises(TypeError):
                snap.text_by_rel["README.md"] = "mutated"  # type: ignore[index]

            # Active snapshot serves reads and directory listings from memory without touching disk
            with use_snapshot(snap):
                self.assertIs(get_active_snapshot(root), snap)
                with mock.patch.object(pathlib.Path, "read_text", side_effect=AssertionError("disk read")):
                    self.assertEqual(snapshot_read_text(root / "README.md"), "# Course\n")
                    self.assertEqual(
                        snapshot_read_text(root / "examples" / "demo" / "src" / "lib.rs"),
                        "pub fn ok() {}\n",
                    )
                with mock.patch("verifier.snapshot.os.walk", side_effect=AssertionError("disk walk")):
                    self.assertEqual(
                        snapshot_iter_rs_files(root / "examples"),
                        [root / "examples" / "demo" / "src" / "lib.rs"],
                    )
                    self.assertEqual(
                        snapshot_iter_manifests(root / "examples"),
                        [root / "examples" / "Cargo.toml", root / "examples" / "demo" / "Cargo.toml"],
                    )
                    self.assertEqual(
                        list(snap.sh_files_under(root)),
                        [root / "tools" / "check.sh"],
                    )
            self.assertIsNone(get_active_snapshot(root))

    def test_check_modules_do_not_call_rglob_or_read_text_directly(self) -> None:
        verifier_dir = SCRIPTS_DIR / "verifier"
        for pkg_name in (
            "core",
            "markdown_checks",
            "cargo_checks",
            "security_checks",
            "exercise_checks",
            "cli",
        ):
            for py_file in sorted((verifier_dir / pkg_name).rglob("*.py")):
                rel_name = py_file.relative_to(verifier_dir).as_posix()
                text = py_file.read_text(encoding="utf-8")
                self.assertNotIn(".rglob(", text, f"{rel_name} should use RepoSnapshot helpers")
                self.assertNotIn(".read_text(", text, f"{rel_name} should use snapshot_read_text")

    def test_under_queries_skip_relative_to_on_cached_entries_and_avoid_double_rel_posix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside_tmp:
            root = pathlib.Path(tmp).resolve()
            outside = pathlib.Path(outside_tmp).resolve()

            (root / "README.md").write_text("# Root\n", encoding="utf-8")
            (root / "tools").mkdir()
            (root / "tools" / "root.sh").write_text("#!/bin/sh\n", encoding="utf-8")

            for crate in ("demo", "demo-extra", "demo_2"):
                (root / "examples" / crate / "src" / "sub").mkdir(parents=True)
                (root / "examples" / crate / "Cargo.toml").write_text(
                    f'[package]\nname = "{crate}"\n', encoding="utf-8"
                )
                (root / "examples" / crate / "src" / "lib.rs").write_text("pub fn a() {}\n", encoding="utf-8")
                (root / "examples" / crate / "src" / "sub" / "mod.rs").write_text("pub fn b() {}\n", encoding="utf-8")
                (root / "examples" / crate / "README.md").write_text(f"# {crate}\n", encoding="utf-8")
                (root / "examples" / crate / "run.sh").write_text("#!/bin/sh\n", encoding="utf-8")

            (outside / "ext.rs").write_text("pub fn ext() {}\n", encoding="utf-8")
            (outside / "Cargo.toml").write_text('[package]\nname = "ext"\n', encoding="utf-8")
            (outside / "ext.sh").write_text("#!/bin/sh\n", encoding="utf-8")

            snap = RepoSnapshot.build(root)
            cached_entries = set(snap.rs_files) | set(snap.cargo_manifests) | set(snap.sh_files) | set(snap.md_files)

            real_relative_to = pathlib.Path.relative_to
            relative_to_targets: list[pathlib.Path] = []

            def tracking_relative_to(self_path: pathlib.Path, *args, **kwargs):
                relative_to_targets.append(self_path)
                return real_relative_to(self_path, *args, **kwargs)

            demo_dir = root / "examples" / "demo"
            demo_extra_dir = root / "examples" / "demo-extra"
            with mock.patch.object(pathlib.Path, "relative_to", autospec=True, side_effect=tracking_relative_to):
                self.assertEqual(
                    snap.rs_files_under(demo_dir),
                    (demo_dir / "src" / "lib.rs", demo_dir / "src" / "sub" / "mod.rs"),
                )
                self.assertEqual(
                    snap.rs_files_under(demo_extra_dir),
                    (demo_extra_dir / "src" / "lib.rs", demo_extra_dir / "src" / "sub" / "mod.rs"),
                )
                self.assertEqual(snap.rs_files_under(root), snap.rs_files)
                self.assertEqual(snap.rs_files_under(outside), ())

                self.assertEqual(snap.manifests_under(demo_dir), (demo_dir / "Cargo.toml",))
                self.assertEqual(snap.manifests_under(root), snap.cargo_manifests)
                self.assertEqual(snap.sh_files_under(demo_dir), (demo_dir / "run.sh",))
                self.assertEqual(snap.sh_files_under(root), snap.sh_files)
                self.assertEqual(snap.md_files_under(demo_dir), (demo_dir / "README.md",))
                self.assertEqual(snap.md_files_under(root), snap.md_files)

            # Zero Path.relative_to calls on any cached entry path
            self.assertEqual(
                [p for p in relative_to_targets if p in cached_entries],
                [],
            )

            # snapshot_iter_* calls _rel_posix once per query (not twice) and preserves fallbacks
            with use_snapshot(snap):
                with mock.patch.object(RepoSnapshot, "_rel_posix", wraps=snap._rel_posix) as rel_spy:
                    self.assertEqual(
                        snapshot_iter_rs_files(demo_dir),
                        [demo_dir / "src" / "lib.rs", demo_dir / "src" / "sub" / "mod.rs"],
                    )
                    self.assertEqual(rel_spy.call_count, 1)
                    rel_spy.reset_mock()

                    self.assertEqual(snapshot_iter_manifests(demo_dir), [demo_dir / "Cargo.toml"])
                    self.assertEqual(rel_spy.call_count, 1)
                    rel_spy.reset_mock()

                    self.assertEqual(list(snap.sh_files_under(demo_dir)), [demo_dir / "run.sh"])
                    self.assertEqual(rel_spy.call_count, 1)

                # Outside repo_root falls back to disk walk
                self.assertEqual(snapshot_iter_rs_files(outside), [outside / "ext.rs"])
                self.assertEqual(snapshot_iter_manifests(outside), [outside / "Cargo.toml"])
                self.assertEqual(list(snap.sh_files_under(outside)), [])

            # Without active snapshot, falls back to disk walk
            self.assertEqual(
                snapshot_iter_rs_files(demo_dir),
                [demo_dir / "src" / "lib.rs", demo_dir / "src" / "sub" / "mod.rs"],
            )

            # RepoSnapshot is usable as a WeakKeyDictionary key and GC-friendly
            wk: weakref.WeakKeyDictionary[RepoSnapshot, str] = weakref.WeakKeyDictionary()
            wk[snap] = "cached"
            self.assertEqual(wk[snap], "cached")

    def test_auto_discovers_learner_markdown_docs_and_excludes_internal_paths(self) -> None:
        from tests._fixtures import seed_learner_doc_snapshot_layout

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            seed_learner_doc_snapshot_layout(root)

            snap = RepoSnapshot.build(root)
            doc_rels = [p.relative_to(root).as_posix() for p in snap.doc_files]
            lesson_rels = [p.relative_to(root).as_posix() for p in snap.lesson_files]

            self.assertEqual(
                doc_rels,
                [
                    "GLOSSARY.md",
                    "README.md",
                    "capstones/mini-cms/README.md",
                    "guides/onboarding.md",
                    "level-01-foundations/README.md",
                    "principal-judgment/README.md",
                ],
            )
            self.assertEqual(
                lesson_rels,
                [
                    "level-01-foundations/01-intro.md",
                    "principal-judgment/03-principal-code-review.md",
                ],
            )
            self.assertNotIn("AGENTS.md", doc_rels)
            self.assertNotIn(".github/PULL_REQUEST_TEMPLATE.md", doc_rels)
            self.assertNotIn("scripts/README.md", doc_rels)
            self.assertNotIn("scripts/verifier/NOTES.md", doc_rels)

    def test_parsed_markdown_doc_ir_single_pass_fields_and_immutability(self) -> None:
        from verifier.snapshot import get_parsed_markdown_doc

        md = (
            "# Title\n"
            "Intro prose.\n"
            "<details>\n"
            "<summary>Click me</summary>\n"
            "```rust\n"
            "fn main() {}\n"
            "```\n"
            "</details>\n"
            "## Section Two\n"
            "```bash\n"
            "echo hi\n"
            "```\n"
            "Closing prose.\n"
        )
        doc = get_parsed_markdown_doc(pathlib.Path("demo.md"), md)
        self.assertEqual(len(doc.code_blocks), 2)
        self.assertEqual(len(doc.rust_blocks), 1)
        self.assertEqual(doc.rust_blocks[0].line_no, 5)
        self.assertEqual(doc.rust_blocks[0].end_line, 7)
        self.assertEqual(doc.code_blocks[1].info, "bash")
        self.assertEqual(doc.heading_spans, ((1, 8, 1, "Title"), (9, 13, 2, "Section Two")))
        self.assertEqual(doc.summary_tag_positions, ((4, "both"),))
        self.assertEqual(doc.non_fence_prose_ranges, ((1, 4), (8, 9), (13, 13)))
        self.assertEqual(doc.fence_delim_lines, frozenset({5, 7, 10, 12}))
        self.assertEqual(doc.fenced_line_numbers, frozenset({6, 11}))
        with self.assertRaises(AttributeError):
            doc.text = "mutated"  # type: ignore[misc]

    def test_skip_dir_names_paths_fall_back_to_disk_under_active_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "demo" / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

            staging = root / "exercises" / "target" / "drill-stub-staging" / "exercises" / "ex-20"
            drills_dir = staging / "drills"
            sub_dir = drills_dir / "nested"
            sub_dir.mkdir(parents=True)
            f1 = drills_dir / "01_demo.rs"
            f1.write_text("pub fn a() {}\n", encoding="utf-8")
            note = drills_dir / "notes.txt"
            note.write_text("info\n", encoding="utf-8")
            nested_rs = sub_dir / "extra.rs"
            nested_rs.write_text("pub fn b() {}\n", encoding="utf-8")

            snap = RepoSnapshot.build(root)
            f2 = drills_dir / "02_after_snapshot.rs"
            f2.write_text("pub fn c() {}\n", encoding="utf-8")

            with use_snapshot(snap):
                self.assertEqual(snapshot_glob_files(drills_dir, "*.rs"), [f1, f2])
                self.assertEqual(snapshot_glob_dirs(staging, "*"), [drills_dir])
                self.assertEqual(snapshot_iter_files(drills_dir), [f1, f2, nested_rs, note])
                self.assertEqual(snapshot_iter_rs_files(drills_dir), [f1, f2, nested_rs])

                with mock.patch("verifier.snapshot_helpers.os.walk", side_effect=AssertionError("disk walk")):
                    self.assertEqual(
                        snapshot_glob_files(root / "examples", "**/*.rs"),
                        [root / "examples" / "demo" / "src" / "lib.rs"],
                    )
                    self.assertEqual(
                        snapshot_glob_dirs(root / "examples", "*"),
                        [root / "examples" / "demo"],
                    )
                    self.assertEqual(
                        snapshot_iter_files(root / "examples", suffix=".rs"),
                        [root / "examples" / "demo" / "src" / "lib.rs"],
                    )
                    self.assertEqual(
                        snapshot_iter_rs_files(root / "examples"),
                        [root / "examples" / "demo" / "src" / "lib.rs"],
                    )


if __name__ == "__main__":
    unittest.main()
