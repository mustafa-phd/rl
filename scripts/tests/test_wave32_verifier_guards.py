"""Fast-tier synthetic unit tests for consolidated verifier guard Groups 1-5."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks import (
    verify_external_rust_blocks,
    verify_offline_lockfile_drift,
)
from verifier.cargo_checks.artifact_graph import (
    extract_cargo_json_error_detail,
    select_required_workspace_packages,
)
from verifier.cargo_checks.classify_external_rust import _collect_cargo_artifacts
from verifier.cli.repo_phase import run_scoped_level_phase
from verifier.core import CodeBlock, Stats
from verifier.exercise_checks import verify_exercise_test_counts
from verifier.exercise_checks.test_count_helpers import (
    _check_level_readme_compile_fail_counts,
)
from verifier.markdown_checks import (
    verify_arabic_terminology_hygiene,
    verify_ebpf_unchecked_ctx_data_add_guard,
    verify_prose_acronym_coverage,
    verify_rust_block_line_length,
)
from verifier.markdown_checks.arabic_glossary_registry import GlossaryTermSpec
from verifier.markdown_checks.arabic_prose_coverage import (
    _build_combined_glossary_regex,
    _strip_prose_for_acronym_scan,
)


def _write(path: pathlib.Path, text: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class TestGroup1LockfileFreshness(unittest.TestCase):
    """Group 1: Cargo 1.100+ lockfile drift, general non-zero errors, and --only-level wiring."""

    def _make_minimal_ws(self, root: pathlib.Path) -> pathlib.Path:
        _write(
            root / "examples" / "Cargo.toml",
            '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"\n',
        )
        _write(
            root / "examples" / "Cargo.lock",
            'version = 4\n\n[[package]]\nname = "demo"\nversion = "0.1.0"\n',
        )
        return root

    def test_cargo_1100_cannot_update_lockfile_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_minimal_ws(pathlib.Path(tmp))
            fake_proc = subprocess.CompletedProcess(
                args=["cargo"],
                returncode=101,
                stdout="",
                stderr="error: cannot update the lock file /tmp/Cargo.lock because --locked was passed to prevent this\n",
            )
            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.lockfile_freshness.shutil.which", return_value="/usr/bin/cargo"), \
                 mock.patch("verifier.cargo_checks.lockfile_freshness.subprocess.run", return_value=fake_proc):
                verify_offline_lockfile_drift(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("Cargo.lock is out of sync", errors[0])

    def test_non_zero_generic_stderr_surfaces_first_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_minimal_ws(pathlib.Path(tmp))
            fake_proc = subprocess.CompletedProcess(
                args=["cargo"],
                returncode=101,
                stdout="",
                stderr="\nerror: failed to parse manifest at examples/Cargo.toml\nCaused by: bad key\n",
            )
            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.lockfile_freshness.shutil.which", return_value="/usr/bin/cargo"), \
                 mock.patch("verifier.cargo_checks.lockfile_freshness.subprocess.run", return_value=fake_proc):
                verify_offline_lockfile_drift(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("failed to parse manifest at examples/Cargo.toml", errors[0])

    def test_failed_to_parse_lockfile_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_minimal_ws(pathlib.Path(tmp))
            fake_proc = subprocess.CompletedProcess(
                args=["cargo"],
                returncode=101,
                stdout="",
                stderr="error: failed to parse lock file at: /tmp/examples/Cargo.lock\n",
            )
            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.lockfile_freshness.shutil.which", return_value="/usr/bin/cargo"), \
                 mock.patch("verifier.cargo_checks.lockfile_freshness.subprocess.run", return_value=fake_proc):
                verify_offline_lockfile_drift(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("Cargo.lock is out of sync", errors[0])

    def test_offline_registry_cache_misses_do_not_false_fail(self) -> None:
        cache_miss_stderrs = (
            "error: failed to download `anstyle-wincon v3.0.12`\n"
            "Caused by:\n"
            "  attempting to make an HTTP request, but --offline was specified\n",
            "error: no matching package named `ammonia` found\n"
            "location searched: crates.io index\n"
            "note: offline mode (via `--offline`) can sometimes cause surprising resolution failures\n",
            "error: no matching package named `argon2` found\n",
        )
        for stderr in cache_miss_stderrs:
            with self.subTest(stderr=stderr.splitlines()[0]), tempfile.TemporaryDirectory() as tmp:
                root = self._make_minimal_ws(pathlib.Path(tmp))
                fake_proc = subprocess.CompletedProcess(
                    args=["cargo"],
                    returncode=101,
                    stdout="",
                    stderr=stderr,
                )
                errors: list[str] = []
                with mock.patch("verifier.cargo_checks.lockfile_freshness.shutil.which", return_value="/usr/bin/cargo"), \
                     mock.patch("verifier.cargo_checks.lockfile_freshness.subprocess.run", return_value=fake_proc):
                    verify_offline_lockfile_drift(root, errors)
                self.assertEqual(errors, [], f"Expected offline cache miss to pass, got: {errors}")

    def test_stale_dependency_caught_even_when_offline_cache_is_cold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root / "examples" / "Cargo.toml",
                '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"\n'
                '[dependencies]\nserde = "1"\n',
            )
            _write(
                root / "examples" / "Cargo.lock",
                'version = 4\n\n[[package]]\nname = "demo"\nversion = "0.1.0"\n',
            )
            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.lockfile_freshness.subprocess.run") as run_mock:
                verify_offline_lockfile_drift(root, errors)
            self.assertEqual(run_mock.call_count, 0)
            self.assertTrue(any("serde" in e and "lockfile-drift" in e for e in errors), errors)

    def test_clean_exit_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_minimal_ws(pathlib.Path(tmp))
            fake_proc = subprocess.CompletedProcess(args=["cargo"], returncode=0, stdout="{}", stderr="")
            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.lockfile_freshness.shutil.which", return_value="/usr/bin/cargo"), \
                 mock.patch("verifier.cargo_checks.lockfile_freshness.subprocess.run", return_value=fake_proc):
                verify_offline_lockfile_drift(root, errors)
            self.assertEqual(errors, [])

    def test_scoped_level_phase_invokes_lockfile_freshness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_minimal_ws(pathlib.Path(tmp))
            lesson = _write(root / "level-09-demo" / "01-intro.md", "# Title\n\nProse.\n")
            args = argparse.Namespace(
                skip_compile=True,
                check_starter_fail=False,
                check_drill_stub_rejection=False,
                verbose=False,
            )
            fake_proc = subprocess.CompletedProcess(
                args=["cargo"],
                returncode=101,
                stdout="",
                stderr="error: cannot update the lock file because --locked was passed\n",
            )
            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.lockfile_freshness.shutil.which", return_value="/usr/bin/cargo"), \
                 mock.patch("verifier.cargo_checks.lockfile_freshness.subprocess.run", return_value=fake_proc):
                run_scoped_level_phase([lesson], root, args, errors, only_levels={"level-09"})
            self.assertTrue(any("lockfile-drift lint" in e for e in errors), errors)


class TestGroup2ExternalRustScopingAndJsonErrors(unittest.TestCase):
    """Group 2: JSON compiler error extraction and minimal --package scoping."""

    def test_extract_cargo_json_error_detail_prefers_structured_error(self) -> None:
        stdout = "\n".join([
            json.dumps({"reason": "compiler-message", "message": {"level": "warning", "message": "unused var"}}),
            json.dumps({
                "reason": "compiler-message",
                "message": {
                    "level": "error",
                    "code": {"code": "E0425"},
                    "message": "cannot find value `missing_sym` in this scope",
                },
            }),
        ])
        detail = extract_cargo_json_error_detail(stdout, "error: could not compile `pkg`")
        self.assertEqual(detail, "error[E0425]: cannot find value `missing_sym` in this scope")

    def test_extract_cargo_json_error_detail_falls_back_to_stderr(self) -> None:
        detail = extract_cargo_json_error_detail("not json", "error: lock file needs to be updated")
        self.assertIn("lock file needs to be updated", detail)

    def test_select_required_workspace_packages_minimal_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(root / "examples" / "Cargo.toml", '[workspace]\nmembers = ["pkg-a", "pkg-b"]\n')
            _write(
                root / "examples" / "pkg-a" / "Cargo.toml",
                '[package]\nname = "pkg-a"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1"\n',
            )
            _write(
                root / "examples" / "pkg-b" / "Cargo.toml",
                '[package]\nname = "pkg-b"\nversion = "0.1.0"\n\n[dependencies]\ntokio = "1"\n',
            )
            _write(
                root / "tools" / "rl-snippet-externs" / "Cargo.toml",
                '[package]\nname = "rl-snippet-externs"\nversion = "0.1.0"\n\n[dependencies]\nsqlx = "0.8"\n',
            )
            self.assertEqual(select_required_workspace_packages(root, {"serde"}), ("pkg-a",))
            self.assertEqual(select_required_workspace_packages(root, {"pkg_a"}), ("pkg-a",))
            self.assertEqual(select_required_workspace_packages(root, {"sqlx"}), ())
            self.assertIsNone(select_required_workspace_packages(root, {"unknown_transitive"}))

    def test_collect_cargo_artifacts_passes_package_flags_and_json_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = _write(pathlib.Path(tmp) / "examples" / "Cargo.toml", '[workspace]\nmembers = []\n')
            json_err = json.dumps({
                "reason": "compiler-message",
                "message": {"level": "error", "code": {"code": "E0308"}, "message": "mismatched types"},
            })
            captured_cmds: list[list[str]] = []

            def fake_run(cmd, **_kwargs):
                captured_cmds.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 101, stdout=json_err, stderr="generic stderr")

            with mock.patch("verifier.cargo_checks.subprocess.run", side_effect=fake_run):
                with self.assertRaises(RuntimeError) as ctx:
                    _collect_cargo_artifacts(
                        manifest, need_rlib=False, ws_priority=1, dep_dirs=set(),
                        candidates={}, packages=("pkg-a",),
                    )
            self.assertIn("--package", captured_cmds[0])
            self.assertIn("pkg-a", captured_cmds[0])
            self.assertIn("error[E0308]: mismatched types", str(ctx.exception))

    def test_verify_external_rust_blocks_passes_selected_packages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(root / "examples" / "Cargo.toml", '[workspace]\nmembers = ["pkg-a", "pkg-b"]\n')
            _write(
                root / "examples" / "pkg-a" / "Cargo.toml",
                '[package]\nname = "pkg-a"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1"\n',
            )
            _write(
                root / "examples" / "pkg-b" / "Cargo.toml",
                '[package]\nname = "pkg-b"\nversion = "0.1.0"\n\n[dependencies]\ntokio = "1"\n',
            )
            md = _write(root / "level-01-demo" / "01-demo.md", "# Demo\n")
            block = CodeBlock(
                file_path=md,
                line_no=5,
                info="rust",
                body="// [خارجي: serde]\nuse serde::Serialize;\npub struct Foo;\n",
                fence_len=3,
            )
            seen_kwargs: dict[str, object] = {}

            def fake_resolver(_repo_root, *, need_rlib=False, packages=None):
                seen_kwargs["need_rlib"] = need_rlib
                seen_kwargs["packages"] = packages
                return {}, ()

            errors: list[str] = []
            with mock.patch("verifier.cargo_checks.resolve_examples_workspace_externs", side_effect=fake_resolver), \
                 mock.patch("verifier.cargo_checks.external_rust_blocks._compile_one_external_block", return_value=(1, None, None)):
                verify_external_rust_blocks([block], root, root / "tmp", Stats(), errors)
            self.assertEqual(errors, [])
            self.assertEqual(seen_kwargs.get("packages"), ("pkg-a",))


class TestGroup3ExerciseCompileFailAndCrateReadme(unittest.TestCase):
    """Group 3: Arabic post-posed `الـ <N>` compile_fail regex and exercises/ex-*/README.md audit."""

    def test_postposed_arabic_compile_fail_count_detected(self) -> None:
        errors: list[str] = []
        _check_level_readme_compile_fail_counts(
            "ex-01-ownership",
            2,
            "level-01/README.md",
            "تتضمن الحزمة اختبارات `compile_fail` التوثيقية الـ 5 للتحقق من الرفض.\n",
            errors,
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("claims 5 `compile_fail`", errors[0])

        ok_errors: list[str] = []
        _check_level_readme_compile_fail_counts(
            "ex-01-ownership",
            2,
            "level-01/README.md",
            "تتضمن الحزمة اختبارات `compile_fail` الـ 2 للتحقق من الرفض.\n",
            ok_errors,
        )
        self.assertEqual(ok_errors, [])

    def test_crate_readme_total_per_file_and_compile_fail_audited(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(root / "exercises" / "Cargo.toml", '[workspace]\nmembers = ["ex-01-demo"]\n')
            _write(
                root / "exercises" / "ex-01-demo" / "Cargo.toml",
                '[package]\nname = "ex-01-demo"\nversion = "0.1.0"\n',
            )
            _write(
                root / "exercises" / "ex-01-demo" / "src" / "lib.rs",
                "/// ```compile_fail\n/// let x: u32 = \"no\";\n/// ```\n"
                "pub fn f() {}\n"
                "#[test]\nfn t1() {}\n#[test]\nfn t2() {}\n",
            )
            readme = _write(
                root / "exercises" / "ex-01-demo" / "README.md",
                "## خريطة المسار التدرّجي (5 اختبارات)\n"
                "### 1. الأساسيات (`src/lib.rs` — 4 اختبارات)\n"
                "ويشمل اختبارات `compile_fail` الـ 3.\n",
            )
            errors: list[str] = []
            verify_exercise_test_counts(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(any("heading total" in e for e in errors))
            self.assertTrue(any("per-file test count" in e for e in errors))
            self.assertTrue(any("exercise-compile-fail-count lint" in e for e in errors))

            readme.write_text(
                "## خريطة المسار التدرّجي (2 اختبار)\n"
                "### 1. الأساسيات (`src/lib.rs` — 2 اختبار)\n"
                "ويشمل اختبارات `compile_fail` الـ 1.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])


class TestGroup4AssertsGlossaryAndSlashAcronyms(unittest.TestCase):
    """Group 4: bracketed/braced asserts, longest-first glossary regex, slash-joined acronyms."""

    def test_bracketed_and_braced_chained_asserts_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-01-demo" / "01-demo.md"
            bad = CodeBlock(
                file_path=md,
                line_no=10,
                info="rust",
                body="fn main() {\n    assert![a == 1 && b == 2 && c == 3];\n    debug_assert!{a && b && c};\n}\n",
                fence_len=3,
            )
            errors: list[str] = []
            verify_rust_block_line_length(bad, root, errors)
            self.assertEqual(len(errors), 2, errors)

            good = CodeBlock(
                file_path=md,
                line_no=10,
                info="rust",
                body="fn main() {\n    assert![a == 1 && b == 2];\n    debug_assert!{c == 2};\n}\n",
                fence_len=3,
            )
            ok_errors: list[str] = []
            verify_rust_block_line_length(good, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_longest_first_glossary_regex_across_by_first_and_fallback(self) -> None:
        specs = (
            GlossaryTermSpec(
                "HMAC",
                re.compile(r"(?<![A-Za-z0-9_-])(?:HMAC)(?![A-Za-z0-9_-])"),
                ("توقيع",),
                "",
            ),
            GlossaryTermSpec(
                "HMAC-SHA256",
                re.compile(r"(?<![A-Za-z0-9_])HMAC-SHA256(?![A-Za-z0-9_])"),
                ("توقيع",),
                "",
            ),
        )
        combo = _build_combined_glossary_regex(specs)
        m = combo.search("يستخدم توقيع HMAC-SHA256 هنا.")
        self.assertIsNotNone(m)
        assert m is not None
        self.assertEqual(m.group(0), "HMAC-SHA256")
        self.assertEqual(m.lastgroup, "g1")

    def test_slash_joined_acronyms_split_and_unknown_flagged(self) -> None:
        cleaned = _strip_prose_for_acronym_scan(
            "الحماية من XSS/CSRF عبر HTTP/HTTPS و TCP/UDP و ML-KEM/ML-DSA في src/lib.rs."
        )
        for tok in ("XSS", "CSRF", "HTTP", "HTTPS", "TCP", "UDP", "ML-KEM", "ML-DSA"):
            self.assertIn(tok, cleaned)
        self.assertNotIn("src/lib.rs", cleaned)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = _write(
                root / "level-01-demo" / "01-intro.md",
                "# Demo\n\nبروتوكول HTTP/XYZZY غير معرّف هنا.\n",
            )
            errors: list[str] = []
            verify_prose_acronym_coverage(
                root, [md], errors, include_mixed_case=False, include_single_word=False,
                tracked_terms={"HTTP"},
            )
            self.assertTrue(any("`XYZZY`" in e for e in errors), errors)


class TestGroup5EbpfCtxDataAddAndArabicCalque(unittest.TestCase):
    """Group 5: unchecked eBPF ctx.data() + guard and `هلع الإزاحة المفرطة` calque."""

    def test_ebpf_unchecked_ctx_data_add_flags_unbounded_and_allows_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-10-os-nostd-and-ebpf" / "04-ebpf.md"
            bad_text = (
                "```rust\n"
                "fn bad(ctx: &XdpContext, offset: usize) -> Result<*const u8, ()> {\n"
                "    if ctx.data() + offset + 8 > ctx.data_end() { return Err(()); }\n"
                "    Ok((ctx.data() + offset) as *const u8)\n"
                "}\n"
                "```\n"
            )
            errors: list[str] = []
            verify_ebpf_unchecked_ctx_data_add_guard(md, bad_text, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("ebpf-unchecked-ctx-data-add lint", errors[0])

            good_text = (
                "```rust\n"
                "fn bounded(ctx: &XdpContext, offset: usize) -> Result<*const u8, ()> {\n"
                "    if offset > 14 + 0xFFFF || ctx.data() + offset > ctx.data_end() { return Err(()); }\n"
                "    Ok((ctx.data() + offset) as *const u8)\n"
                "}\n"
                "```\n\n"
                "```rust\n"
                "fn checked(ctx: &XdpContext, offset: usize) -> Result<*const u8, ()> {\n"
                "    let end = ctx.data().checked_add(offset).ok_or(())?;\n"
                "    if end > ctx.data_end() { return Err(()); }\n"
                "    Ok(end as *const u8)\n"
                "}\n"
                "```\n\n"
                "```rust\n"
                "// [vulnerable]\n"
                "fn vuln(ctx: &XdpContext, offset: usize) -> usize { ctx.data() + offset }\n"
                "```\n"
            )
            ok_errors: list[str] = []
            verify_ebpf_unchecked_ctx_data_add_guard(md, good_text, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_arabic_calque_offset_panic_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-01-demo" / "01-intro.md"
            errors: list[str] = []
            verify_arabic_terminology_hygiene(
                md, "يؤدي هذا إلى هلع الإزاحة المفرطة عند التشغيل.\n", root, errors
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("هلع الإزاحة المفرطة", errors[0])

            ok_errors: list[str] = []
            verify_arabic_terminology_hygiene(
                md, "يؤدي هذا إلى تجاوز حدود الإزاحة عند التشغيل.\n", root, ok_errors
            )
            self.assertEqual(ok_errors, [])


if __name__ == "__main__":
    unittest.main()
