"""Consolidated markdown_checks verifier tests (test_markdown_checks_20.py).

Consolidated from: test_wave47_clarity_cohesion_glossary.py, test_wave38c_concept_ordering_and_structural_guards.py, test_wave47_feature_gate_and_registry.py
"""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
import argparse

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.arabic_glossary_registry import verify_glossary_acronym_completeness
from verifier.markdown_checks.parity_rules import verify_global_binding_clarity
from verifier.markdown_checks.rust_block_length import verify_rust_block_cohesion
from verifier.core import DEFAULT_MAX_RUST_BLOCK_LINES  # noqa: E402
from verifier.markdown_checks import (  # noqa: E402
    verify_opening_concept_ordering_guard,
    verify_structural_multi_responsibility_guard,
)
from verifier.core import Stats
from verifier.markdown_checks.rule_registry import (
    MARKDOWN_HELPER_MODULES,
    MARKDOWN_REPO_RULE_REGISTRY,
    MARKDOWN_RULE_REGISTRY,
    MarkdownRuleContext,
    dispatch_markdown_rules,
)
from verifier.meta_lint_cache import check_markdown_rule_registry_completeness
from verifier.snapshot import get_parsed_markdown_doc


class GlobalBindingClarityTests(unittest.TestCase):
    """Verify `verify_global_binding_clarity` across bindings, params, closures, and exemptions."""

    def _run(self, rel_path: str, markdown: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(markdown, encoding="utf-8")
            errors: list[str] = []
            verify_global_binding_clarity(target, markdown, root, errors)
            return errors

    def test_rejects_single_letter_let_fn_param_destructure_and_closure(self) -> None:
        md = (
            "# Lesson\n\n"
            "```rust\n"
            "fn compute(a: u32, b: u32) -> u32 {\n"
            "    let x = a + b;\n"
            "    let (p, q) = (x, x + 1);\n"
            "    let f = |v: u32| v + p + q;\n"
            "    f(x)\n"
            "}\n"
            "```\n"
        )
        errs = self._run("level-01-foundations/01-demo.md", md)
        self.assertEqual(len(errs), 1)
        for ident in ("`a`", "`b`", "`x`", "`p`", "`q`", "`f`", "`v`"):
            self.assertIn(ident, errs[0])

    def test_rejects_if_let_and_for_non_index_binding(self) -> None:
        md = (
            "# Lesson\n\n"
            "```rust\n"
            "let items = [Some(1u8), None];\n"
            "for e in items {\n"
            "    if let Some(v) = e {\n"
            "        println!(\"{v}\");\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        errs = self._run("level-05-web-and-databases/01-demo.md", md)
        self.assertEqual(len(errs), 1)
        self.assertIn("`e`", errs[0])
        self.assertIn("`v`", errs[0])

    def test_allows_fmt_formatter_and_loop_indices_i_j_k(self) -> None:
        md = (
            "# Lesson\n\n"
            "```rust\n"
            "use std::fmt;\n"
            "struct Point(usize, usize);\n"
            "impl fmt::Display for Point {\n"
            "    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {\n"
            "        write!(f, \"{},{}\", self.0, self.1)\n"
            "    }\n"
            "}\n"
            "for i in 0..3 {\n"
            "    for j in 0..2 {\n"
            "        for k in 0..1 {\n"
            "            println!(\"{}\", Point(i + j, k));\n"
            "        }\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        errs = self._run("level-02-ownership-types-generics/01-demo.md", md)
        self.assertEqual(errs, [])

    def test_allows_descriptive_bindings_and_checks_compile_fail_while_ignoring_non_lesson(self) -> None:
        md = (
            "# Lesson\n\n"
            "```rust,compile_fail\n"
            "let x = 1;\n"
            "```\n\n"
            "```rust\n"
            "fn add_pair(lhs: u32, rhs: u32) -> u32 {\n"
            "    let total = lhs + rhs;\n"
            "    total\n"
            "}\n"
            "```\n"
        )
        errs = self._run("level-04-concurrency-and-async/01-demo.md", md)
        self.assertEqual(len(errs), 1)
        self.assertIn("`x`", errs[0])
        self.assertEqual(self._run("README.md", "```rust\nlet x = 1;\n```\n"), [])

class RustBlockCohesionTests(unittest.TestCase):
    """Verify `verify_rust_block_cohesion` flags >60L monoliths without imposing a 15-line cap."""

    def _run(self, rel_path: str, markdown: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(markdown, encoding="utf-8")
            errors: list[str] = []
            verify_rust_block_cohesion(target, markdown, root, errors)
            return errors

    def _monolith_rust_body(self) -> str:
        padding = "\n".join(f"    let step_{idx} = value + {idx};" for idx in range(52))
        return (
            "struct Alpha(u32);\n"
            "struct Beta(u32);\n"
            "impl Alpha {\n"
            "    fn read(&self) -> u32 { self.0 }\n"
            "}\n"
            "impl Beta {\n"
            "    fn read(&self) -> u32 { self.0 }\n"
            "}\n"
            "fn driver(value: u32) -> u32 {\n"
            f"{padding}\n"
            "    step_0 + Alpha(value).read() + Beta(value).read()\n"
            "}\n"
        )

    def test_flags_over_60_line_main_body_monolith(self) -> None:
        md = f"# Lesson\n\n## Section 1\n\n```rust\n{self._monolith_rust_body()}```\n"
        errs = self._run("level-06-web-and-application-security/01-demo.md", md)
        self.assertEqual(len(errs), 1)
        self.assertIn("rust-block-cohesion", errs[0].lower())

    def test_allows_45_line_main_body_fence_with_no_15_line_cap(self) -> None:
        lines = ["fn focused_flow(input: u32) -> u32 {"]
        lines.extend(f"    let val_{idx} = input.wrapping_add({idx});" for idx in range(42))
        lines.append("    val_0")
        lines.append("}")
        md = "# Lesson\n\n## Section 1\n\n```rust\n" + "\n".join(lines) + "\n```\n"
        errs = self._run("level-06-web-and-application-security/01-demo.md", md)
        self.assertEqual(errs, [])

    def test_exempts_details_and_compile_fail_while_checking_appendix_blocks(self) -> None:
        body = self._monolith_rust_body()
        md = (
            "# Lesson\n\n"
            "<details><summary>Full code</summary>\n\n"
            f"```rust\n{body}```\n\n"
            "</details>\n\n"
            f"```rust,compile_fail\n{body}```\n\n"
            "## ملحق: التنفيذ الكامل\n\n"
            f"```rust\n{body}```\n"
        )
        errs = self._run("level-11-reverse-engineering-and-hardening/01-demo.md", md)
        self.assertEqual(len(errs), 1)
        self.assertIn("rust-block-cohesion", errs[0].lower())

class GlossaryAcronymCompletenessTests(unittest.TestCase):
    """Verify `verify_glossary_acronym_completeness` catches undocumented uppercase acronyms."""

    def test_flags_missing_acronym_and_passes_when_documented(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            glossary_path = root / "glossary.json"
            lesson = root / "level-09-networking-crypto-and-pqc/01-demo.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            lesson.write_text(
                "# Lesson\n\nنستخدم بروتوكول VOPR للتحقق من محاكاة الأعطال.\n",
                encoding="utf-8",
            )

            glossary_path.write_text(
                json.dumps(
                    {
                        "tracked_terms": [
                            {
                                "term": "QUIC",
                                "arabic": "بروتوكول نقل سريع",
                                "definition": "بروتوكول نقل حديث.",
                                "markers": ["نقل"],
                            }
                        ]
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            missing_errs: list[str] = []
            verify_glossary_acronym_completeness(
                root, [lesson], missing_errs, manifest_path=glossary_path
            )
            self.assertEqual(len(missing_errs), 1)
            self.assertIn("`VOPR`", missing_errs[0])

            glossary_path.write_text(
                json.dumps(
                    {
                        "tracked_terms": [
                            {
                                "term": "VOPR",
                                "arabic": "محرّك اختبار المحاكاة الحتمية",
                                "definition": "محرّك لاختبار الأعطال الحتمية.",
                                "markers": ["محاكاة"],
                            }
                        ]
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            ok_errs: list[str] = []
            verify_glossary_acronym_completeness(
                root, [lesson], ok_errs, manifest_path=glossary_path
            )
            self.assertEqual(ok_errs, [])

def _make_mega_block(num_types: int = 4, num_asserts: int = 5, filler_lines: int = 35) -> str:
    parts = []
    for i in range(num_types):
        parts.append(f"struct Model{i} {{\n    value: u64,\n}}")
    parts.append("impl Model0 {\n    fn score(&self) -> u64 {\n        self.value\n    }\n}")
    filler = "\n".join(f"    let step_{i} = {i}u64;" for i in range(filler_lines))
    asserts = "\n".join(f"    assert_eq!(m.score(), {i} - {i} + 7);" for i in range(num_asserts))
    parts.append(f"fn check_all(m: &Model0) {{\n{filler}\n{asserts}\n}}")
    return "\n\n".join(parts)

class Wave38CConceptOrderingAndStructuralGuardsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.virtual_root = pathlib.Path("/tmp/fake-repo")
        self.l05_path = self.virtual_root / "level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md"
        self.l06_path = self.virtual_root / "level-06-web-and-application-security/02b-rbac-abac-rebac-and-policy-engines.md"

    def test_default_max_rust_block_lines_remains_disabled_no_15_line_cap(self) -> None:
        self.assertEqual(
            DEFAULT_MAX_RUST_BLOCK_LINES,
            0,
            "Hard 15-line cap must remain disabled (DEFAULT_MAX_RUST_BLOCK_LINES == 0)",
        )

    def test_opening_guard_flags_tower_service_and_pin_box_future_before_heading(self) -> None:
        text = (
            "# 5.1ب خدمات gRPC\n\n"
            "## أول خادم tonic\n\n"
            "نشغّل مثالًا سريعًا:\n\n"
            "```rust\n"
            "type BoxFut = Pin<Box<dyn Future<Output = Result<(), ()>> + Send>>;\n"
            "struct GreeterServer;\n"
            "impl Service<Request> for GreeterServer {\n"
            "    type Response = ();\n"
            "    fn call(&mut self, _req: Request) -> BoxFut {\n"
            "        Box::pin(async { Ok(()) })\n"
            "    }\n"
            "}\n"
            "```\n\n"
            "## 3. ما هي سمة `tower::Service` و `tower::Layer`؟\n\n"
            "هنا نبدأ شرح `tower::Service`.\n"
        )
        errors: list[str] = []
        verify_opening_concept_ordering_guard(
            self.l05_path,
            text,
            self.virtual_root,
            errors,
            rel_posix="level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md",
        )
        self.assertEqual(len(errors), 2, errors)
        joined = "\n".join(errors)
        self.assertIn("concept-ordering lint", joined)
        self.assertIn("tower::Service", joined)
        self.assertIn("Pin<Box<dyn Future>>", joined)

    def test_opening_guard_allows_clean_tonic_opening_and_deferred_tower_service(self) -> None:
        text = (
            "# 5.1ب خدمات gRPC\n\n"
            "## 1. عقد `.proto` وأول طلب واستجابة `tonic`\n\n"
            "نعرّف الرسالة ونستدعي المعالج مباشرةً:\n\n"
            "```rust\n"
            "struct HelloRequest { name: String }\n"
            "struct HelloReply { message: String }\n"
            "async fn say_hello(req: HelloRequest) -> HelloReply {\n"
            "    HelloReply { message: format!(\"Hello, {}!\", req.name) }\n"
            "}\n"
            "```\n\n"
            "## 3. ما هي سمة `tower::Service` و `tower::Layer`؟\n\n"
            "الآن نبني تنفيذًا يدويًا لسمة `tower::Service`:\n\n"
            "```rust\n"
            "impl Service<Request> for GreeterServer {\n"
            "    fn call(&mut self, _req: Request) -> Pin<Box<dyn Future<Output = ()>>> {\n"
            "        Box::pin(async {})\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        errors: list[str] = []
        verify_opening_concept_ordering_guard(
            self.l05_path,
            text,
            self.virtual_root,
            errors,
            rel_posix="level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md",
        )
        self.assertEqual(errors, [])

    def test_structural_guard_flags_mixed_multi_responsibility_main_body_block(self) -> None:
        mega = _make_mega_block(num_types=4, num_asserts=5, filler_lines=38)
        text = (
            "# 6.2ب التفويض\n\n"
            "## 2. نموذج ABAC\n\n"
            "شرح الفكرة:\n\n"
            f"```rust\n{mega}\n```\n"
        )
        errors: list[str] = []
        verify_structural_multi_responsibility_guard(
            self.l06_path,
            text,
            self.virtual_root,
            errors,
            rel_posix="level-06-web-and-application-security/02b-rbac-abac-rebac-and-policy-engines.md",
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("structural-complexity lint", errors[0])

    def test_structural_guard_allows_readable_35_line_block_and_exempts_details_and_appendix(
        self,
    ) -> None:
        # 35-line single-concern block must pass freely (no 15-line cap).
        focused_lines = "\n".join(f"let item_{i} = {i}u64;" for i in range(30))
        mega = _make_mega_block(num_types=4, num_asserts=5, filler_lines=40)
        text = (
            "# 6.2ب التفويض\n\n"
            "## 1. نموذج مركّز\n\n"
            "مقتطف مركّز يوضّح فكرة واحدة:\n\n"
            "```rust\n"
            "struct Policy { max_depth: usize }\n"
            f"{focused_lines}\n"
            "assert_eq!(Policy { max_depth: 4 }.max_depth, 4);\n"
            "```\n\n"
            "<details><summary>المرجع المجمّع</summary>\n\n"
            f"```rust\n{mega}\n```\n\n"
            "</details>\n\n"
            "## ملحق: التحصين المتقدّم للإنتاج\n\n"
            "نسخة الملحق الكاملة:\n\n"
            f"```rust\n{mega}\n```\n"
        )
        errors: list[str] = []
        verify_structural_multi_responsibility_guard(
            self.l06_path,
            text,
            self.virtual_root,
            errors,
            rel_posix="level-06-web-and-application-security/02b-rbac-abac-rebac-and-policy-engines.md",
        )
        self.assertEqual(errors, [])

    def test_opening_guard_flags_second_pre_h2_block_and_missing_introducing_heading(self) -> None:
        text = (
            "# 5.1ب خدمات gRPC\n\n"
            "مقتطف تمهيدي أول:\n\n"
            "```rust\n"
            "let x = 1u64;\n"
            "```\n\n"
            "مقتطف تمهيدي ثانٍ قبل أول عنوان:\n\n"
            "```rust\n"
            "type BoxFut = Pin<Box<dyn Future<Output = ()>>>;\n"
            "```\n\n"
            "## 1. الخلاصة\n\n"
            "لا يوجد عنوان يقدّم التثبيت أو الخدمة هنا.\n"
        )
        errors: list[str] = []
        verify_opening_concept_ordering_guard(
            self.l05_path,
            text,
            self.virtual_root,
            errors,
            rel_posix="level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md",
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("Pin<Box<dyn Future>>", errors[0])
        self.assertIn("without an earlier introducing heading", errors[0])

class TestMarkdownRuleRegistryCompleteness(unittest.TestCase):
    """Isolated temp-dir tests for `check_markdown_rule_registry_completeness`."""

    def _make_synthetic_verifier(
        self,
        root: pathlib.Path,
        *,
        registry_src: str,
        modules: dict[str, str],
    ) -> pathlib.Path:
        verifier_dir = root / "scripts" / "verifier"
        md_dir = verifier_dir / "markdown_checks"
        md_dir.mkdir(parents=True, exist_ok=True)
        (md_dir / "__init__.py").write_text("", encoding="utf-8")
        (md_dir / "rule_registry.py").write_text(registry_src, encoding="utf-8")
        for mod_name, src in modules.items():
            (md_dir / f"{mod_name}.py").write_text(src, encoding="utf-8")
        return verifier_dir

    def test_accepts_fully_registered_and_helper_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            verifier_dir = self._make_synthetic_verifier(
                root,
                registry_src=(
                    "from .alpha_check import verify_alpha\n"
                    "MARKDOWN_HELPER_MODULES = {'shared_tables': 'alpha_check'}\n"
                ),
                modules={
                    "alpha_check": "def verify_alpha(): pass\n",
                    "shared_tables": "ITEMS = ('a',)\n",
                },
            )
            errors: list[str] = []
            check_markdown_rule_registry_completeness(verifier_dir, root, errors)
            self.assertEqual(errors, [])

    def test_rejects_unregistered_markdown_check_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            verifier_dir = self._make_synthetic_verifier(
                root,
                registry_src=(
                    "from .alpha_check import verify_alpha\n"
                    "MARKDOWN_HELPER_MODULES = {}\n"
                ),
                modules={
                    "alpha_check": "def verify_alpha(): pass\n",
                    "orphan_check": "def verify_orphan(): pass\n",
                },
            )
            errors: list[str] = []
            check_markdown_rule_registry_completeness(verifier_dir, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("unregistered Markdown check module `orphan_check`", errors[0])

    def test_rejects_stale_helper_module_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            verifier_dir = self._make_synthetic_verifier(
                root,
                registry_src=(
                    "from .alpha_check import verify_alpha\n"
                    "MARKDOWN_HELPER_MODULES = {'deleted_helper': 'alpha_check'}\n"
                ),
                modules={"alpha_check": "def verify_alpha(): pass\n"},
            )
            errors: list[str] = []
            check_markdown_rule_registry_completeness(verifier_dir, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("stale `MARKDOWN_HELPER_MODULES` entry `deleted_helper`", errors[0])

    def test_registry_has_unique_rule_ids_and_block_dispatch(self) -> None:
        rule_ids = [r.rule_id for r in MARKDOWN_RULE_REGISTRY]
        self.assertEqual(len(rule_ids), len(set(rule_ids)))
        repo_ids = [r.rule_id for r in MARKDOWN_REPO_RULE_REGISTRY]
        self.assertEqual(len(repo_ids), len(set(repo_ids)))
        self.assertGreaterEqual(len(MARKDOWN_HELPER_MODULES), 1)
        self.assertIn("rust_block_length", rule_ids)
        self.assertIn("external_snippet_hygiene", rule_ids)
        self.assertIn("commonmark_spacing", rule_ids)
        self.assertIn("level08_regression_guards", rule_ids)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "README.md"
            text = "# Demo\n\n```rust\nlet x = 1;\n```\n"
            md_path.write_text(text, encoding="utf-8")
            doc = get_parsed_markdown_doc(md_path, text)
            args = argparse.Namespace(
                max_lesson_bullet_chars=500,
                max_list_block_chars=2200,
                max_list_block_items=20,
                max_lesson_prose_chars=450,
                max_blockquote_line_chars=400,
                max_blockquote_block_chars=800,
                strict_pedagogy_all=False,
                strict_source_urls=False,
                max_lesson_table_row_chars=600,
                max_closing_takeaway_chars=400,
                check_post_table_duplication=False,
                max_rust_block_lines=0,
                max_readme_table_row_chars=600,
                max_consecutive_rust_lines=100,
                min_interleaved_prose_lines=3,
                max_rust_line_chars=100,
            )
            errors: list[str] = []
            ctx = MarkdownRuleContext(
                doc=doc,
                md_file=md_path,
                text=text,
                rel_md_posix="README.md",
                is_lesson=False,
                is_extended_teaching=False,
                repo_root=root,
                args=args,
                source_url_levels=set(),
                stats=Stats(),
                errors=errors,
                heading_cache={},
                ws_cargo_catalog=None,  # type: ignore[arg-type]
                crate_features_map={},
                exercise_symbol_cache={},
                example_symbol_cache={},
            )
            # Only verify block-scoped rule invocation works without raising on synthetic context
            block_rules = [r for r in MARKDOWN_RULE_REGISTRY if r.scope == "block_common"]
            self.assertTrue(block_rules)
            for rule in block_rules:
                rule.runner(ctx)
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
