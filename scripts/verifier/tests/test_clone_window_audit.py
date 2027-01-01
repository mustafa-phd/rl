"""Fast-tier unit tests for the cross-crate 12-line clone-window audit."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.rust_audit.clone_window_audit import (  # noqa: E402
    CLONE_WINDOW_LINES,
    MAX_CROSS_CRATE_CLONE_WINDOWS,
    find_cross_crate_clone_windows,
    normalize_rust_lines_for_clones,
    verify_cross_crate_clone_windows,
)


def _sample_block(prefix: str, count: int) -> str:
    lines = [f"pub fn {prefix}_demo(x: u64) -> u64 {{"]
    for i in range(count):
        lines.append(f"    let v_{i} = x.wrapping_add({i + 1});")
    lines.append(f"    v_{count - 1}")
    lines.append("}")
    return "\n".join(lines) + "\n"


class TestCrossCrateCloneWindowAudit(unittest.TestCase):
    def test_distinct_crates_without_shared_windows_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            a = root / "examples" / "crate-a" / "src" / "lib.rs"
            b = root / "examples" / "crate-b" / "src" / "lib.rs"
            a.parent.mkdir(parents=True)
            b.parent.mkdir(parents=True)
            a.write_text(_sample_block("alpha", 25), encoding="utf-8")
            b.write_text(
                "\n".join(f"pub const C_{i}: usize = {i * 3};" for i in range(25)),
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_cross_crate_clone_windows(root, errors)
            self.assertEqual(errors, [])

    def test_new_cross_crate_clone_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            a = root / "examples" / "crate-a" / "src" / "lib.rs"
            b = root / "examples" / "crate-b" / "src" / "lib.rs"
            a.parent.mkdir(parents=True)
            b.parent.mkdir(parents=True)
            cloned = _sample_block("shared", 26)
            a.write_text(cloned, encoding="utf-8")
            # Even with different comments and extra spaces, normalized windows match.
            b.write_text("// copied with comment\n" + cloned.replace(" = ", "  =  "), encoding="utf-8")

            errors: list[str] = []
            verify_cross_crate_clone_windows(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("cross-crate-clone-window lint", errors[0])
            self.assertIn("examples/crate-a/src/lib.rs", errors[0])
            self.assertIn("examples/crate-b/src/lib.rs", errors[0])

    def test_same_crate_duplication_is_not_flagged_as_cross_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            a = root / "examples" / "crate-a" / "src" / "one.rs"
            b = root / "examples" / "crate-a" / "src" / "two.rs"
            a.parent.mkdir(parents=True)
            cloned = _sample_block("same_crate", 26)
            a.write_text(cloned, encoding="utf-8")
            b.write_text(cloned, encoding="utf-8")

            errors: list[str] = []
            verify_cross_crate_clone_windows(root, errors)
            self.assertEqual(errors, [])

    def test_allowlist_honors_bounded_pair_and_rejects_overflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            a = root / "examples" / "level-99" / "src" / "lib.rs"
            b = root / "exercises" / "ex-99" / "src" / "lib.rs"
            a.parent.mkdir(parents=True)
            b.parent.mkdir(parents=True)
            cloned = _sample_block("skeleton", 26)
            a.write_text(cloned, encoding="utf-8")
            b.write_text(cloned, encoding="utf-8")

            pair = ("examples/level-99/src/lib.rs", "exercises/ex-99/src/lib.rs")
            counts = find_cross_crate_clone_windows(root)
            self.assertGreater(counts[pair], MAX_CROSS_CRATE_CLONE_WINDOWS)

            ok_errors: list[str] = []
            verify_cross_crate_clone_windows(root, ok_errors, allowlist={pair: counts[pair]})
            self.assertEqual(ok_errors, [])

            fail_errors: list[str] = []
            verify_cross_crate_clone_windows(root, fail_errors, allowlist={pair: counts[pair] - 1})
            self.assertEqual(len(fail_errors), 1)
            self.assertIn("cross-crate-clone-window lint", fail_errors[0])

    def test_normalization_strips_comments_and_brace_only_lines(self) -> None:
        lines = normalize_rust_lines_for_clones(
            """
            // comment
            fn f() {
                let x = 1; // inline
            }
            """
        )
        self.assertEqual(lines, ["fn f() {", "let x = 1;"])

    def test_real_repo_passes_clone_gate_and_routes_mod_under_threshold(self) -> None:
        errors: list[str] = []
        verify_cross_crate_clone_windows(REPO_ROOT, errors)
        self.assertEqual(errors, [])

        counts = find_cross_crate_clone_windows(REPO_ROOT, window_size=CLONE_WINDOW_LINES)
        routes_pair = (
            "capstones/mini-cms-reference/src/routes/mod.rs",
            "capstones/mini-cms/src/routes/mod.rs",
        )
        self.assertLess(counts.get(routes_pair, 0), 10)


if __name__ == "__main__":
    unittest.main()
