"""Isolated unit tests for the auditable non-host snippet manifest and 1.00 floor ratchet."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.snippet_harness_coverage import (
    MIN_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO,
    MIN_LESSON_BLOCK_COVERAGE_RATIO,
    MIN_OVERALL_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO,
    MIN_TRACK_BLOCK_COVERAGE_RATIO,
    verify_curriculum_snippet_harness_coverage,
)
from verifier.markdown_checks.helpers.snippet_non_host_manifest import NonHostSnippetEntry


def _seed_level10_fixture(
    root: pathlib.Path,
    *,
    include_companion_test: bool = True,
    companion_is_test_attr: bool = True,
    cover_second_block: bool = False,
) -> None:
    track = root / "level-10-os-nostd-and-ebpf"
    track.mkdir(parents=True)
    (track / "04-ebpf-demo.md").write_text(
        "# eBPF\n"
        "```rust\n"
        "pub fn host_filter(port: u16) -> bool { port != 23 }\n"
        "```\n"
        "```rust\n"
        "// [خارجي: يتطلب هدف bpfel-unknown-none + aya-ebpf]\n"
        "pub fn xdp_kernel_probe() -> u32 { 2 }\n"
        "```\n",
        encoding="utf-8",
    )
    ex = root / "examples" / "level-10-nostd"
    (ex / "tests").mkdir(parents=True)
    (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")

    specs = ['SnippetSpec::new("l104_host_filter", "04-ebpf-demo.md", &["fn host_filter("])']
    test_body = "    assert!(l104_host_filter::host_filter(443));\n"
    if cover_second_block:
        specs.append(
            'SnippetSpec::new("l104_xdp_probe", "04-ebpf-demo.md", &["fn xdp_kernel_probe("])'
        )
        test_body += "    assert_eq!(l104_xdp_probe::xdp_kernel_probe(), 2);\n"

    (ex / "build.rs").write_text(
        "fn main() {\n    let _ = [\n        " + ",\n        ".join(specs) + ",\n    ];\n}\n",
        encoding="utf-8",
    )
    companion_src = ""
    if include_companion_test:
        attr = "#[test]\n" if companion_is_test_attr else ""
        companion_src = (
            f"\n{attr}fn companion_ebpf_host_check() {{\n"
            "    assert!(level_10_nostd::xdp::XdpAction::Pass != level_10_nostd::xdp::XdpAction::Drop);\n"
            "}\n"
        )
    (ex / "tests" / "lesson_snippets.rs").write_text(
        "use level_10_nostd::xdp;\n"
        'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
        "#[test]\nfn run_host_snippets() {\n"
        "    let _ = xdp::XdpAction::Pass;\n"
        f"{test_body}"
        "}\n"
        f"{companion_src}",
        encoding="utf-8",
    )


class NonHostSnippetManifestTests(unittest.TestCase):
    def test_all_coverage_floors_are_ratcheted_to_one_hundred_percent(self) -> None:
        self.assertTrue(all(v == 1.00 for v in MIN_TRACK_BLOCK_COVERAGE_RATIO.values()))
        self.assertTrue(all(v == 1.00 for v in MIN_LESSON_BLOCK_COVERAGE_RATIO.values()))
        self.assertTrue(all(v == 1.00 for v in MIN_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO.values()))
        self.assertEqual(MIN_OVERALL_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO, 1.00)

    def test_uncovered_host_runnable_block_fails_under_100_percent_floor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_level10_fixture(root)
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors, non_host_manifest=())
            self.assertTrue(
                any("below required floor 100.0%" in e for e in errors),
                f"expected 100% track floor error, got: {errors}",
            )
            self.assertTrue(
                any("below required per-lesson floor 100.0%" in e for e in errors),
                f"expected 100% per-lesson floor error, got: {errors}",
            )
            self.assertTrue(
                any("below required external floor 100.0%" in e for e in errors),
                f"expected 100% external floor error, got: {errors}",
            )

    def test_valid_audited_non_host_entry_passes_with_companion_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_level10_fixture(root)
            manifest = (
                NonHostSnippetEntry(
                    lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-demo.md",
                    block_index=1,
                    category="kernel_ebpf",
                    reason="Requires bpfel-unknown-none target and aya-ebpf kernel runtime",
                    companion_test="companion_ebpf_host_check",
                ),
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors, non_host_manifest=manifest)
            self.assertEqual(errors, [])

    def test_empty_reason_or_invalid_category_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_level10_fixture(root)
            manifest = (
                NonHostSnippetEntry(
                    lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-demo.md",
                    block_index=1,
                    category="unknown_cat",
                    reason="   ",
                    companion_test="companion_ebpf_host_check",
                ),
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors, non_host_manifest=manifest)
            self.assertTrue(
                any("invalid or empty category" in e for e in errors),
                f"expected invalid category error, got: {errors}",
            )
            self.assertTrue(
                any("non-empty documented `reason`" in e for e in errors),
                f"expected empty reason error, got: {errors}",
            )

    def test_missing_or_non_test_companion_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_level10_fixture(root, include_companion_test=False)
            manifest = (
                NonHostSnippetEntry(
                    lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-demo.md",
                    block_index=1,
                    category="kernel_ebpf",
                    reason="Requires bpfel-unknown-none target",
                    companion_test="companion_ebpf_host_check",
                ),
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors, non_host_manifest=manifest)
            self.assertTrue(
                any("missing companion test `companion_ebpf_host_check`" in e for e in errors),
                f"expected missing companion test error, got: {errors}",
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_level10_fixture(root, include_companion_test=True, companion_is_test_attr=False)
            errors = []
            verify_curriculum_snippet_harness_coverage(root, errors, non_host_manifest=manifest)
            self.assertTrue(
                any("missing companion test `companion_ebpf_host_check`" in e for e in errors),
                f"expected non-#[test] helper to be rejected, got: {errors}",
            )

    def test_stale_already_covered_or_nonexistent_manifest_entry_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_level10_fixture(root, cover_second_block=True)
            manifest = (
                NonHostSnippetEntry(
                    lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-demo.md",
                    block_index=1,
                    category="kernel_ebpf",
                    reason="Stale exemption for already covered block",
                    companion_test="companion_ebpf_host_check",
                ),
                NonHostSnippetEntry(
                    lesson_rel_path="level-10-os-nostd-and-ebpf/04-ebpf-demo.md",
                    block_index=99,
                    category="kernel_ebpf",
                    reason="Out-of-range block index",
                    companion_test="companion_ebpf_host_check",
                ),
                NonHostSnippetEntry(
                    lesson_rel_path="level-10-os-nostd-and-ebpf/99-ghost.md",
                    block_index=0,
                    category="kernel_ebpf",
                    reason="Non-existent lesson",
                    companion_test="companion_ebpf_host_check",
                ),
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors, non_host_manifest=manifest)
            self.assertTrue(
                any("already covered by an in-process `SnippetSpec`" in e for e in errors),
                f"expected stale covered-block error, got: {errors}",
            )
            self.assertTrue(
                any("out of range" in e for e in errors),
                f"expected out-of-range block error, got: {errors}",
            )
            self.assertTrue(
                any("non-existent lesson file" in e for e in errors),
                f"expected non-existent lesson error, got: {errors}",
            )


if __name__ == "__main__":
    unittest.main()
