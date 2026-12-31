"""Isolated fast-tier tests for declarative `snippets.toml` manifests and anti-regression gates."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks import verify_curriculum_snippet_harness_coverage


def _write_minimal_track(root: pathlib.Path) -> pathlib.Path:
    track = root / "level-05-web-and-databases"
    track.mkdir(parents=True)
    (track / "01-web.md").write_text("# Web\n```rust\nfn ok() {}\n```\n", encoding="utf-8")
    ex = root / "examples" / "level-05-web-db"
    (ex / "tests").mkdir(parents=True)
    (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
    (ex / "build.rs").write_text(
        'fn main() {\n'
        '    rl_snippet_harness::emit_snippet_modules_from_manifest(\n'
        '        std::path::Path::new("."),\n'
        '        std::path::Path::new("snippets.toml"),\n'
        '        std::path::Path::new("out"),\n'
        '    );\n'
        '}\n',
        encoding="utf-8",
    )
    (ex / "tests" / "lesson_snippets.rs").write_text(
        "use level_05_web_db::auth;\n"
        'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
        "#[test]\nfn ok() { let _ = auth::TokenError::Expired; assert_eq!(l51_ok::ok(), ()); }\n",
        encoding="utf-8",
    )
    return ex


class DeclarativeSnippetManifestTests(unittest.TestCase):
    def test_valid_declarative_manifest_with_auto_pub_crate_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex = _write_minimal_track(root)
            (ex / "snippets.toml").write_text(
                'lessons_dir = "../../level-05-web-and-databases"\n\n'
                "[[snippet]]\n"
                'module = "l51_ok"\n'
                'lesson = "01-web.md"\n'
                'needles = ["fn ok()"]\n'
                "auto_pub_crate = true\n"
                'replacements = [["#[tokio::main]", ""]]\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertEqual(errors, [])

    def test_manifest_rejects_manual_pub_crate_semantic_mutation_import_delete_and_strip_tokio(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex = _write_minimal_track(root)
            (ex / "snippets.toml").write_text(
                'lessons_dir = "../../level-05-web-and-databases"\n\n'
                "[[snippet]]\n"
                'module = "l51_ok"\n'
                'lesson = "01-web.md"\n'
                'needles = ["fn ok()"]\n'
                "strip_tokio_main = true\n"
                "replacements = [\n"
                '  ["fn ok()", "pub(crate) fn ok()"],\n'
                '  ["result.ok()", "result.as_ref().ok()"],\n'
                '  ["use axum::Router;\\n", ""],\n'
                "]\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(any("strip_tokio_main = true" in e for e in errors), errors)
            self.assertTrue(any("auto_pub_crate = true" in e for e in errors), errors)
            self.assertTrue(
                any("semantic expression or code mutation" in e for e in errors), errors
            )
            self.assertTrue(any("import deletion or mutation" in e for e in errors), errors)

    def test_overlong_function_in_build_rs_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex = _write_minimal_track(root)
            (ex / "snippets.toml").write_text(
                'lessons_dir = "../../level-05-web-and-databases"\n\n'
                "[[snippet]]\n"
                'module = "l51_ok"\n'
                'lesson = "01-web.md"\n'
                'needles = ["fn ok()"]\n'
                "auto_pub_crate = true\n",
                encoding="utf-8",
            )
            body = "\n".join(f"    let _x{i} = {i};" for i in range(155))
            (ex / "build.rs").write_text(
                f"fn main() {{\n    giant_helper();\n}}\nfn giant_helper() {{\n{body}\n}}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("giant_helper" in e and "limit 150" in e for e in errors),
                f"expected overlong build.rs function error, got: {errors}",
            )


if __name__ == "__main__":
    unittest.main()
