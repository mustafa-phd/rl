"""Unit tests for dynamic Cargo-graph shared-crate and production-module parity checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from verifier.markdown_checks.wave8c_pedagogy_guards import (  # noqa: E402
    SHARED_PRIMITIVE_CRATES,
    verify_shared_primitive_crates_parity,
    verify_workspace_production_module_parity,
)


def _seed_minimal_workspace(root: pathlib.Path) -> pathlib.Path:
    """Create a minimal synthetic repo with all shared crates and root README."""
    ex_dir = root / "examples"
    ex_dir.mkdir()
    for crate in SHARED_PRIMITIVE_CRATES:
        cdir = ex_dir / crate
        cdir.mkdir()
        (cdir / "Cargo.toml").write_text(f'[package]\nname = "{crate}"\n', encoding="utf-8")
    members_toml = ", ".join(f'"{c}"' for c in SHARED_PRIMITIVE_CRATES)
    (ex_dir / "Cargo.toml").write_text(
        f"[workspace]\nmembers = [{members_toml}]\n", encoding="utf-8"
    )
    readme_lines = [
        f"توفّر مساحة عمل `examples/` **{len(SHARED_PRIMITIVE_CRATES)} حزمة بدائيات مشتركة**:",
        *[f"- [`{c}`](examples/{c}/)" for c in SHARED_PRIMITIVE_CRATES],
    ]
    (root / "README.md").write_text("\n".join(readme_lines) + "\n", encoding="utf-8")
    return ex_dir


class CargoGraphModuleParityTests(unittest.TestCase):
    def test_dynamic_workspace_discovery_rejects_undocumented_non_level_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = _seed_minimal_workspace(root)
            extra = ex_dir / "wire-codec-primitives"
            extra.mkdir()
            (extra / "Cargo.toml").write_text(
                '[package]\nname = "wire-codec-primitives"\n', encoding="utf-8"
            )
            members_toml = ", ".join(
                f'"{c}"' for c in (*SHARED_PRIMITIVE_CRATES, "wire-codec-primitives")
            )
            (ex_dir / "Cargo.toml").write_text(
                f"[workspace]\nmembers = [{members_toml}]\n", encoding="utf-8"
            )

            errs: list[str] = []
            verify_shared_primitive_crates_parity(root, errs)
            self.assertTrue(
                any("wire-codec-primitives" in e and "not referenced in root" in e for e in errs),
                errs,
            )
    def test_unreferenced_shared_crate_dependency_fails_and_referenced_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = _seed_minimal_workspace(root)

            lvl_ex = ex_dir / "level-05-web-db"
            (lvl_ex / "src").mkdir(parents=True)
            (lvl_ex / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (lvl_ex / "Cargo.toml").write_text(
                '[package]\nname = "level-05-web-db"\n'
                '[dependencies]\nttl-store = { path = "../ttl-store" }\n'
                '[dev-dependencies]\n'
                'rl-alloc-counter = { path = "../rl-alloc-counter" }\n'
                'rl-test-utils = { path = "../rl-test-utils" }\n',
                encoding="utf-8",
            )

            lvl_dir = root / "level-05-web-and-databases"
            lvl_dir.mkdir()
            lesson = lvl_dir / "01-intro.md"
            lesson.write_text(
                "# الدرس\nراجع [`lib.rs`](../examples/level-05-web-db/src/lib.rs).\n",
                encoding="utf-8",
            )

            errs: list[str] = []
            verify_shared_primitive_crates_parity(root, errs)
            self.assertTrue(any("ttl-store" in e for e in errs), errs)
            self.assertFalse(any("rl-alloc-counter" in e for e in errs), errs)
            self.assertFalse(any("rl-test-utils" in e for e in errs), errs)

            lesson.write_text(
                "# الدرس\n"
                "راجع [`lib.rs`](../examples/level-05-web-db/src/lib.rs) "
                "و[`ttl-store`](../examples/ttl-store/src/lib.rs).\n",
                encoding="utf-8",
            )
            errs_ok: list[str] = []
            verify_shared_primitive_crates_parity(root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_unreferenced_production_module_fails_while_test_files_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = _seed_minimal_workspace(root)

            lvl_ex = ex_dir / "level-02-auth-fsm"
            src = lvl_ex / "src"
            (src / "sub").mkdir(parents=True)
            (src / "tests").mkdir(parents=True)
            (lvl_ex / "Cargo.toml").write_text(
                '[package]\nname = "level-02-auth-fsm"\n', encoding="utf-8"
            )
            (src / "lib.rs").write_text("pub mod sub;\n", encoding="utf-8")
            (src / "sub" / "session.rs").write_text("pub struct Session;\n", encoding="utf-8")
            # Test-only files that must be excluded from mandatory lesson coverage
            (src / "session_tests.rs").write_text("#[test] fn t1() {}\n", encoding="utf-8")
            (src / "tests_extra.rs").write_text("#[test] fn t2() {}\n", encoding="utf-8")
            (src / "tests.rs").write_text("#[test] fn t3() {}\n", encoding="utf-8")
            (src / "unit_tests.rs").write_text("#[test] fn t4() {}\n", encoding="utf-8")
            (src / "tests" / "helper.rs").write_text("pub fn helper() {}\n", encoding="utf-8")

            lvl_dir = root / "level-02-domain-and-abstractions"
            lvl_dir.mkdir()
            lesson = lvl_dir / "06-typestate.md"
            lesson.write_text(
                "# الدرس\nراجع [`lib.rs`](../examples/level-02-auth-fsm/src/lib.rs).\n",
                encoding="utf-8",
            )

            errs: list[str] = []
            verify_workspace_production_module_parity(root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("examples/level-02-auth-fsm/src/sub/session.rs", errs[0])

            lesson.write_text(
                "# الدرس\nراجع [`lib.rs`](../examples/level-02-auth-fsm/src/lib.rs) "
                "و[`session.rs`](../examples/level-02-auth-fsm/src/sub/session.rs).\n",
                encoding="utf-8",
            )
            errs_ok: list[str] = []
            verify_workspace_production_module_parity(root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_exercise_module_parity_and_harness_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_minimal_workspace(root)

            ex_src = root / "exercises" / "ex-06-web-security" / "src"
            (ex_src / "tests").mkdir(parents=True)
            (ex_src / "lib.rs").write_text("pub mod modern_auth;\n", encoding="utf-8")
            (ex_src / "modern_auth.rs").write_text("pub fn check() {}\n", encoding="utf-8")
            (ex_src / "modern_auth_tests.rs").write_text("#[test] fn t() {}\n", encoding="utf-8")
            (ex_src / "tests" / "helper.rs").write_text("pub fn h() {}\n", encoding="utf-8")

            # Internal harness crates must be excluded
            for harness in ("ex-guard-kit", "ex-guard-audit"):
                h_src = root / "exercises" / harness / "src"
                h_src.mkdir(parents=True)
                (h_src / "lib.rs").write_text("pub fn internal() {}\n", encoding="utf-8")

            lvl_dir = root / "level-06-web-and-application-security"
            lvl_dir.mkdir()
            readme = lvl_dir / "README.md"
            readme.write_text(
                "# المستوى 6\nراجع [`lib.rs`](../exercises/ex-06-web-security/src/lib.rs).\n",
                encoding="utf-8",
            )

            errs: list[str] = []
            verify_workspace_production_module_parity(root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("exercises/ex-06-web-security/src/modern_auth.rs", errs[0])

            readme.write_text(
                "# المستوى 6\nراجع [`lib.rs`](../exercises/ex-06-web-security/src/lib.rs) "
                "و[`modern_auth.rs`](../exercises/ex-06-web-security/src/modern_auth.rs).\n",
                encoding="utf-8",
            )
            errs_ok: list[str] = []
            verify_workspace_production_module_parity(root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_shared_primitive_submodule_parity_fails_then_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = _seed_minimal_workspace(root)

            prim_src = ex_dir / "authority-primitives" / "src"
            prim_src.mkdir(parents=True)
            (prim_src / "lib.rs").write_text("pub mod ssrf;\n", encoding="utf-8")
            (prim_src / "ssrf.rs").write_text("pub fn is_safe_ssrf_ip() -> bool { true }\n", encoding="utf-8")
            (prim_src / "ssrf_tests.rs").write_text("#[test] fn t() {}\n", encoding="utf-8")

            util_src = ex_dir / "rl-test-utils" / "src"
            util_src.mkdir(parents=True)
            (util_src / "elf64.rs").write_text("pub fn build_le_elf64() {}\n", encoding="utf-8")

            lvl_dir = root / "level-06-web-and-application-security"
            lvl_dir.mkdir()
            lesson = lvl_dir / "05b-ssrf.md"
            lesson.write_text(
                "# الدرس\nراجع [`lib.rs`](../examples/authority-primitives/src/lib.rs).\n",
                encoding="utf-8",
            )

            errs: list[str] = []
            verify_workspace_production_module_parity(root, errs)
            self.assertEqual(len(errs), 2, errs)
            self.assertTrue(any("authority-primitives/src/ssrf.rs" in e for e in errs), errs)
            self.assertTrue(any("rl-test-utils/src/elf64.rs" in e for e in errs), errs)

            lesson.write_text(
                "# الدرس\n"
                "راجع [`lib.rs`](../examples/authority-primitives/src/lib.rs) "
                "و[`ssrf.rs`](../examples/authority-primitives/src/ssrf.rs) "
                "و[`elf64.rs`](../examples/rl-test-utils/src/elf64.rs).\n",
                encoding="utf-8",
            )
            errs_ok: list[str] = []
            verify_workspace_production_module_parity(root, errs_ok)
            self.assertEqual(errs_ok, [])


if __name__ == "__main__":
    unittest.main()
