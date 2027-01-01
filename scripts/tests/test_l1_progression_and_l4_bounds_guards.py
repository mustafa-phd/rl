#!/usr/bin/env python3
"""Dedicated unit tests for L1 progression and L4 state-bounds anti-regression verifier guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks.examples_readme_inventory import (  # noqa: E402
    verify_level_readme_example_test_counts,
)
from verifier.exercise_checks.cross_level_drill import (  # noqa: E402
    verify_level01_drill_pure_syntax,
)
from verifier.markdown_checks.pedagogical_ordering import (  # noqa: E402
    verify_pedagogical_ordering,
)
from verifier.security_checks.bounded_security_maps import (  # noqa: E402
    verify_bounded_security_maps_guard,
)


def _write(root: pathlib.Path, rel: str, content: str) -> pathlib.Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class TestL1ProgressionAndL4BoundsGuards(unittest.TestCase):
    """Verify permanent anti-regression rules for Level 1 progression and Level 4 bounds."""

    def test_level01_drill_pure_syntax_rejects_option_some_if_let_and_accepts_pure_l1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-01-ownership/drills/03_write_lifetimes.rs",
                (
                    "pub fn take_prefix(input: &mut &str, sep: char) -> &str {\n"
                    "    if let Some((h, t)) = input.split_once(sep) { *input = t; h } else { \"\" }\n"
                    "}\n"
                ),
            )
            errs: list[str] = []
            verify_level01_drill_pure_syntax(root, errs)
            self.assertTrue(any("if let" in e for e in errs), errs)
            self.assertTrue(any("Some" in e for e in errs), errs)

            _write(
                root,
                "exercises/ex-01-ownership/drills/03_write_lifetimes.rs",
                (
                    "// Comments mentioning Option or if let are ignored\n"
                    "pub fn take_prefix(input: &mut &str, sep: char) -> &str {\n"
                    "    let source = *input;\n"
                    "    for (idx, ch) in source.char_indices() {\n"
                    "        if ch == sep {\n"
                    "            let (head, rest) = source.split_at(idx);\n"
                    "            *input = &rest[ch.len_utf8()..];\n"
                    "            return head;\n"
                    "        }\n"
                    "    }\n"
                    "    *input = \"\";\n"
                    "    source\n"
                    "}\n"
                ),
            )
            ok_errs: list[str] = []
            verify_level01_drill_pure_syntax(root, ok_errs)
            self.assertEqual(ok_errs, [])

    def test_lesson_1_1_gates_stack_prose_before_section_7(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rel = "level-01-foundations/01-cargo-variables-and-types.md"
            bad_md = (
                "# 1.1 المتغيرات\n\n"
                "المتغير المحلي يعيش على المكدّس (`Stack`).\n\n"
                "## 7. أين تعيش القيم في الذاكرة؟ (`Stack` مقابل `Heap`)\n\n"
                "المكدّس (`Stack`) سريع.\n"
            )
            md_path = _write(root, rel, bad_md)
            errs: list[str] = []
            verify_pedagogical_ordering(md_path, bad_md, root, errs)
            self.assertTrue(
                any("before Section 7 introduces Stack vs Heap" in e for e in errs),
                errs,
            )

            good_md = (
                "# 1.1 المتغيرات\n\n"
                "المتغير المحلي يعيش داخل نطاقه.\n\n"
                "## 7. أين تعيش القيم في الذاكرة؟ (`Stack` مقابل `Heap`)\n\n"
                "المكدّس (`Stack`) سريع.\n"
            )
            _write(root, rel, good_md)
            ok_errs: list[str] = []
            verify_pedagogical_ordering(md_path, good_md, root, ok_errs)
            self.assertFalse(
                any("before Section 7 introduces Stack vs Heap" in e for e in ok_errs),
                ok_errs,
            )

    def test_lesson_1_2_requires_pattern_or_explanation_before_matches_macro(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rel = "level-01-foundations/02-functions-and-control-flow.md"
            bad_md = (
                "# 1.2 الدوال\n\n"
                "## العوامل الأساسية\n\n"
                "| البتّية | `\\|` | بتّات |\n\n"
                "## 3. مطابقة الأنماط بـ `match` و`matches!`\n\n"
                "يفحص `matches!` تطابق النمط ويعيد `bool`:\n\n"
                "```rust\n"
                "let port: u16 = 443;\n"
                "let is_web = matches!(port, 80 | 443);\n"
                "println!(\"{is_web}\");\n"
                "// true\n"
                "```\n"
            )
            md_path = _write(root, rel, bad_md)
            errs: list[str] = []
            verify_pedagogical_ordering(md_path, bad_md, root, errs)
            self.assertTrue(
                any("pattern-OR `|` before pattern-OR is explained" in e for e in errs),
                errs,
            )

            good_md = (
                "# 1.2 الدوال\n\n"
                "## العوامل الأساسية\n\n"
                "| البتّية | `\\|` | بتّات |\n\n"
                "## 3. مطابقة الأنماط بـ `match` و`matches!`\n\n"
                "يدعم نمط الاختيار (`Pattern OR`) الرمز `|` لدمج أكثر من نمط، بخلاف المعامل البتّي `|`:\n\n"
                "```rust\n"
                "let port: u16 = 443;\n"
                "let is_web = matches!(port, 80 | 443);\n"
                "println!(\"{is_web}\");\n"
                "// true\n"
                "```\n"
            )
            _write(root, rel, good_md)
            ok_errs: list[str] = []
            verify_pedagogical_ordering(md_path, good_md, root, ok_errs)
            self.assertEqual(ok_errs, [])

    def test_level_01_readme_allows_honest_scope_disclaimer_but_bans_summary_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rel = "level-01-foundations/README.md"
            good_md = (
                "# المستوى 1\n\n"
                "> **توضيح صادق للنطاق:** تستخدم الحزم المرجعية `struct` و`Option` و`Result` و`?` و`Cow` و`HashMap`.\n"
            )
            md_path = _write(root, rel, good_md)
            ok_errs: list[str] = []
            verify_pedagogical_ordering(md_path, good_md, root, ok_errs)
            self.assertEqual(ok_errs, [])

            bad_md = (
                "# المستوى 1\n\n"
                "- سنتعلم `Option` و`HashMap` في الدرس 1.1.\n"
            )
            _write(root, rel, bad_md)
            bad_errs: list[str] = []
            verify_pedagogical_ordering(md_path, bad_md, root, bad_errs)
            self.assertTrue(any("Option" in e for e in bad_errs), bad_errs)
            self.assertTrue(any("HashMap" in e for e in bad_errs), bad_errs)

    def test_bft_replica_bounds_and_async_internals_unbounded_channel_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "examples/level-04-tokio/src/bft_dst/replica.rs",
                (
                    "pub struct BftReplica {\n"
                    "    voted_in: BTreeMap<u64, u64>,\n"
                    "    committed: BTreeMap<u64, u64>,\n"
                    "}\n"
                    "impl BftReplica {\n"
                    "    pub fn vote_prepare(&mut self, k: u64, v: u64) { self.voted_in.insert(k, v); }\n"
                    "    pub fn vote_commit(&mut self, k: u64, v: u64) { self.voted_in.insert(k, v); }\n"
                    "    pub fn observe_commit_qc(&mut self, k: u64, v: u64) { self.committed.insert(k, v); }\n"
                    "}\n"
                ),
            )
            _write(
                root,
                "examples/level-04-tokio/src/async_internals.rs",
                (
                    "pub fn block_on_reactor() {\n"
                    "    let (tx, rx) = std_mpsc::channel();\n"
                    "    let _ = (tx, rx);\n"
                    "}\n"
                ),
            )
            errs: list[str] = []
            verify_bounded_security_maps_guard(root, errs, scoped_crates={"level-04-tokio"})
            self.assertTrue(any("max_voted_in" in e for e in errs), errs)
            self.assertTrue(any("max_committed" in e for e in errs), errs)
            self.assertTrue(any("prune_before_view" in e for e in errs), errs)
            self.assertTrue(any("vote_prepare" in e for e in errs), errs)
            self.assertTrue(any("vote_commit" in e for e in errs), errs)
            self.assertTrue(any("observe_commit_qc" in e for e in errs), errs)
            self.assertTrue(any("mpsc::channel()" in e for e in errs), errs)

            # Compliant versions pass
            _write(
                root,
                "examples/level-04-tokio/src/bft_dst/replica.rs",
                (
                    "pub struct BftReplica {\n"
                    "    voted_in: BTreeMap<u64, u64>,\n"
                    "    committed: BTreeMap<u64, u64>,\n"
                    "    max_voted_in: usize,\n"
                    "    max_committed: usize,\n"
                    "}\n"
                    "impl BftReplica {\n"
                    "    pub fn prune_before_view(&mut self, _v: u64) -> usize { 0 }\n"
                    "    pub fn vote_prepare(&mut self, k: u64, v: u64) {\n"
                    "        if self.voted_in.len() >= self.max_voted_in { return; }\n"
                    "        self.voted_in.insert(k, v);\n"
                    "    }\n"
                    "    pub fn vote_commit(&mut self, k: u64, v: u64) {\n"
                    "        if self.voted_in.len() >= self.max_voted_in { return; }\n"
                    "        self.voted_in.insert(k, v);\n"
                    "    }\n"
                    "    pub fn observe_commit_qc(&mut self, k: u64, v: u64) {\n"
                    "        if self.committed.len() >= self.max_committed { return; }\n"
                    "        self.committed.insert(k, v);\n"
                    "    }\n"
                    "}\n"
                ),
            )
            _write(
                root,
                "examples/level-04-tokio/src/async_internals.rs",
                (
                    "pub fn block_on_reactor() {\n"
                    "    let (tx, rx) = std_mpsc::sync_channel(1);\n"
                    "    let _ = (tx, rx);\n"
                    "}\n"
                ),
            )
            ok_errs: list[str] = []
            verify_bounded_security_maps_guard(root, ok_errs, scoped_crates={"level-04-tokio"})
            self.assertEqual(ok_errs, [])

    def test_level04_readme_missing_test_count_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(root, "examples/Cargo.toml", '[workspace]\nmembers = ["level-04-tokio"]\n')
            _write(
                root,
                "examples/level-04-tokio/src/lib.rs",
                "#[test]\nfn t1() {}\n",
            )
            _write(
                root,
                "level-04-concurrency-and-tokio/README.md",
                "- مرجع: [`../examples/level-04-tokio/`](../examples/level-04-tokio/)\n",
            )
            errs: list[str] = []
            verify_level_readme_example_test_counts(root, errs)
            self.assertTrue(
                any("must declare exact test counts for `examples/level-04-tokio`" in e for e in errs),
                errs,
            )


if __name__ == "__main__":
    unittest.main()
