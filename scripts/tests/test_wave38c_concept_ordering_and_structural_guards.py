"""Regression unit tests for Wave 38C concept-ordering and structural complexity guards."""

from __future__ import annotations

import pathlib
import sys
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.core import DEFAULT_MAX_RUST_BLOCK_LINES  # noqa: E402
from verifier.markdown_checks import (  # noqa: E402
    verify_opening_concept_ordering_guard,
    verify_structural_multi_responsibility_guard,
)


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


if __name__ == "__main__":
    unittest.main()
