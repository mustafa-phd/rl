#!/usr/bin/env python3
"""Focused unit tests split from `test_cargo_checks.py` (part 09)."""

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


class TestExternalCrateCompilationPart1(unittest.TestCase):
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
            ('// [خارجي: يتطلب cortex-m]\nuse cortex_m::asm;\nfn f() { asm::nop(); }\n', "rust"),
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
        from verifier import cargo_checks
        from verifier.cargo_checks import rust_block as cargo_rust_block

        self.assertFalse(hasattr(cargo_checks, "NON_WORKSPACE_EXTERNAL_CRATE_RE"))
        self.assertFalse(hasattr(cargo_rust_block, "NON_WORKSPACE_EXTERNAL_CRATE_RE"))

        excluded_sets = (
            cargo_rust_block.HOST_IMPOSSIBLE_EXTERNAL_CRATES
            | cargo_rust_block._OPTIONAL_NON_WORKSPACE_CRATES
        )
        for enabled_crate in (
            "async_graphql",
            "async_graphql_axum",
            "tonic_build",
            "tonic",
            "sqlx",
            "diesel",
            "bindgen",
            "cryptoki",
        ):
            self.assertNotIn(
                enabled_crate,
                excluded_sets,
                f"{enabled_crate} should not be excluded from host external compilation",
            )
        for excluded_crate in (
            "tokio_uring",
            "kani",
            "verus",
            "creusot",
            "prusti_contracts",
        ):
            self.assertIn(
                excluded_crate,
                excluded_sets,
                f"{excluded_crate} should remain excluded from host external compilation",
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

class TestExternalCrateCompilationPart2(unittest.TestCase):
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

if __name__ == "__main__":
    unittest.main()
