"""Permanent anti-regression guards for verifier test organization, canonical helpers, and registry dispatch."""

from __future__ import annotations

import ast
import inspect
import pathlib
import sys
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import (  # noqa: E402
    ASSERT_MACRO_RE,
    CFG_FEATURE_ATTR_RE,
    CHALLENGE_H2_HEADING_RE,
    CHALLENGE_HEADING_RE,
    DETAILS_CLOSE_LINE_RE,
    DETAILS_CLOSE_ONLY_LINE_RE,
    DETAILS_OPEN_LINE_RE,
    DETAILS_OPEN_SEARCH_RE,
    LEVEL_DIR_NUM_RE,
    RUST_LINE_COMMENT_FULL_RE,
    RUST_LINE_COMMENT_TAIL_RE,
    WALKTHROUGH_BOLD_HEADING_RE,
    WALKTHROUGH_OR_PITFALL_HEADING_RE,
    split_top_level_commas,
    split_top_level_commas_paired,
)
from verifier.markdown_checks.level06_inline_guard_rules import (  # noqa: E402
    verify_level06_inline_guard_rules,
)
from verifier.markdown_checks.level06_snippet_security import (  # noqa: E402
    verify_level06_snippet_security_guards,
)
from verifier.markdown_checks.level07_regression_guards import (  # noqa: E402
    verify_level07_regression_guards,
)
from verifier.markdown_checks.level08_level12_regression_guards import (  # noqa: E402
    verify_level08_level12_markdown_regression_guards,
)
from verifier.markdown_checks.level08_regression_guards import (  # noqa: E402
    verify_level08_regression_guards,
)
from verifier.markdown_checks.level09_and_toolchain_guards import (  # noqa: E402
    verify_cross_block_signature_arity,
    verify_deny_toml_blocks,
    verify_level09_quic_varint_and_vm_guards,
    verify_level09_security_helper_and_vm_invariants,
    verify_no_rustc_ubsan_recommendation,
)
from verifier.markdown_checks.level10_parity_guardrails import (  # noqa: E402
    verify_excluded_platform_domains,
    verify_level10_parity_guardrails,
)
from verifier.markdown_checks.level10_xdp_mmio_guardrails import (  # noqa: E402
    verify_ebpf_unchecked_ctx_data_add_guard,
    verify_ebpf_verifier_invariants,
    verify_level10_mmio_bitmask_add_guard,
)
from verifier.markdown_checks.level11_regression_guards import (  # noqa: E402
    verify_double_negation_sync_send_guard,
    verify_level11_05_slsa_ed25519_dsse_pae_guard,
    verify_level11_re_lab_regression_guard,
    verify_w3c_traceparent_spec_guard,
)
from verifier.markdown_checks.rule_registry import MARKDOWN_RULE_REGISTRY  # noqa: E402
from verifier.markdown_checks.web_and_level09_guards import (  # noqa: E402
    verify_axum_curl_response_parity,
    verify_level09_pedagogy_and_parity_guards,
    verify_opening_walkthrough_symbol_parity,
)

VERIFIER_DIR = SCRIPTS_DIR / "verifier"
TESTS_DIR = SCRIPTS_DIR / "tests"

_FORBIDDEN_DUPLICATE_REGEX_NAMES = frozenset(
    {
        "_DETAILS_OPEN_RE",
        "_DETAILS_CLOSE_RE",
        "_CHALLENGE_HEADING_RE",
        "_WALKTHROUGH_HEADING_RE",
        "_CFG_FEATURE_ATTR_RE",
        "_ASSERT_MACRO_RE",
        "_RUST_LINE_COMMENT_RE",
    }
)


def _is_re_compile_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "compile"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "re"
    )


class TestCoreHygieneAntiRegression(unittest.TestCase):
    """Permanent fast-tier guards preventing wave-test sprawl and helper/regex duplication."""

    def test_no_wave_named_test_files_exist(self) -> None:
        offenders: list[str] = []
        for directory in (TESTS_DIR, VERIFIER_DIR / "tests"):
            if not directory.is_dir():
                continue
            for py_file in sorted(directory.glob("*.py")):
                if "wave" in py_file.name.lower():
                    offenders.append(py_file.relative_to(REPO_ROOT).as_posix())
        self.assertEqual(
            offenders,
            [],
            f"Wave-named test files are forbidden; place tests in domain-owned modules: {offenders}",
        )

    def test_no_duplicate_split_top_level_commas_definitions(self) -> None:
        offenders: list[str] = []
        for py_file in sorted(VERIFIER_DIR.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef) and node.name == "_split_top_level_commas":
                    offenders.append(f"{py_file.relative_to(REPO_ROOT).as_posix()}:{node.lineno}")
        self.assertEqual(
            offenders,
            [],
            f"Use canonical `verifier.core.split_top_level_commas` instead of local duplicates: {offenders}",
        )

    def test_no_duplicate_canonical_regex_compilations(self) -> None:
        offenders: list[str] = []
        for py_file in sorted(VERIFIER_DIR.rglob("*.py")):
            rel = py_file.relative_to(REPO_ROOT).as_posix()
            if rel.startswith("scripts/verifier/core/"):
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in tree.body:
                if isinstance(node, ast.Assign) and _is_re_compile_call(node.value):
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id in _FORBIDDEN_DUPLICATE_REGEX_NAMES:
                            offenders.append(f"{rel}:{node.lineno} ({target.id})")
                elif (
                    isinstance(node, ast.AnnAssign)
                    and node.value is not None
                    and _is_re_compile_call(node.value)
                    and isinstance(node.target, ast.Name)
                    and node.target.id in _FORBIDDEN_DUPLICATE_REGEX_NAMES
                ):
                    offenders.append(f"{rel}:{node.lineno} ({node.target.id})")
        self.assertEqual(
            offenders,
            [],
            f"Import canonical regex constants from `verifier.core` instead of redefining: {offenders}",
        )

    def test_canonical_regex_exports_are_compiled_patterns(self) -> None:
        canonical = (
            DETAILS_OPEN_LINE_RE,
            DETAILS_CLOSE_LINE_RE,
            DETAILS_CLOSE_ONLY_LINE_RE,
            DETAILS_OPEN_SEARCH_RE,
            LEVEL_DIR_NUM_RE,
            CHALLENGE_H2_HEADING_RE,
            CHALLENGE_HEADING_RE,
            WALKTHROUGH_BOLD_HEADING_RE,
            WALKTHROUGH_OR_PITFALL_HEADING_RE,
            CFG_FEATURE_ATTR_RE,
            ASSERT_MACRO_RE,
            RUST_LINE_COMMENT_FULL_RE,
            RUST_LINE_COMMENT_TAIL_RE,
        )
        for pat in canonical:
            self.assertTrue(hasattr(pat, "search") and hasattr(pat, "pattern"))

    def test_canonical_split_top_level_commas_handles_generics_and_arrows(self) -> None:
        sig = "a: fn(i32, i32) -> Result<Vec<(u8, u8)>, Error>, b: [u8; 4], c: (i32, i32)"
        self.assertEqual(
            [part.strip() for part in split_top_level_commas(sig)],
            [
                "a: fn(i32, i32) -> Result<Vec<(u8, u8)>, Error>",
                "b: [u8; 4]",
                "c: (i32, i32)",
            ],
        )
        raw_args = 'a < b, f(1, 2), "x,y"'
        masked_args = "a < b, f(1, 2),      "
        paired = split_top_level_commas_paired(raw_args, masked_args)
        self.assertEqual(len(paired), 3)
        self.assertEqual(paired[0][0].strip(), "a < b")
        self.assertEqual(paired[1][0].strip(), "f(1, 2)")
        self.assertEqual(paired[2][0].strip(), '"x,y"')

    def test_level_guard_rules_accept_parsed_markdown_doc_and_are_registered(self) -> None:
        level_guard_fns = (
            verify_level06_inline_guard_rules,
            verify_level06_snippet_security_guards,
            verify_level07_regression_guards,
            verify_level08_level12_markdown_regression_guards,
            verify_level08_regression_guards,
            verify_cross_block_signature_arity,
            verify_deny_toml_blocks,
            verify_level09_quic_varint_and_vm_guards,
            verify_level09_security_helper_and_vm_invariants,
            verify_no_rustc_ubsan_recommendation,
            verify_excluded_platform_domains,
            verify_level10_parity_guardrails,
            verify_ebpf_unchecked_ctx_data_add_guard,
            verify_ebpf_verifier_invariants,
            verify_level10_mmio_bitmask_add_guard,
            verify_double_negation_sync_send_guard,
            verify_level11_05_slsa_ed25519_dsse_pae_guard,
            verify_level11_re_lab_regression_guard,
            verify_w3c_traceparent_spec_guard,
            verify_axum_curl_response_parity,
            verify_level09_pedagogy_and_parity_guards,
            verify_opening_walkthrough_symbol_parity,
        )
        for fn in level_guard_fns:
            params = inspect.signature(fn).parameters
            self.assertIn(
                "doc",
                params,
                f"{fn.__module__}.{fn.__name__} must accept `doc: Optional[ParsedMarkdownDoc] = None`",
            )

        rule_ids = {r.rule_id for r in MARKDOWN_RULE_REGISTRY}
        for expected_id in (
            "level06_inline_guard_rules",
            "level06_snippet_security",
            "level07_regression_guards",
            "level08_level12_markdown_regression",
            "level08_regression_guards",
            "level09_quic_varint_and_vm",
            "level09_security_helper_and_vm",
            "level10_parity_guardrails",
            "ebpf_verifier_invariants",
            "level11_re_lab_regression",
            "level11_05_slsa_ed25519_dsse_pae",
            "axum_curl_response_parity",
        ):
            self.assertIn(expected_id, rule_ids)


if __name__ == "__main__":
    unittest.main()
