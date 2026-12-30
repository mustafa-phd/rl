"""Unit tests for `verifier.markdown_checks.protocol_math_guards`."""

from __future__ import annotations

import pathlib
import sys
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
_REPO_ROOT = _SCRIPTS_DIR.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.protocol_math_guards import (  # noqa: E402
    verify_protocol_math_guards,
)

_L06_REL = "level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md"
_L12_REL = "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md"
_PJ07_REL = "principal-judgment/07-capacity-planning-and-cms-scale-architecture.md"


class ProtocolMathGuardsTests(unittest.TestCase):
    def _run_guard(self, rel_posix: str, text: str) -> list[str]:
        errors: list[str] = []
        verify_protocol_math_guards(
            _REPO_ROOT / rel_posix,
            text,
            _REPO_ROOT,
            errors,
            rel_posix=rel_posix,
        )
        return errors

    def test_http_smuggling_accepts_exact_cl_te_47_and_te_cl_4(self) -> None:
        text = (
            "```text\n"
            "  Attacker sends 1 HTTP/1.1 request with BOTH Content-Length & Transfer-Encoding:\n"
            "    POST / HTTP/1.1 | Content-Length: 47 | Transfer-Encoding: chunked\n"
            "    Body: 0\\r\\n\\r\\nDELETE /admin HTTP/1.1\\r\\nHost: internal\\r\\n\\r\\n\n"
            "  Front-End Proxy (uses Content-Length: 47)\n"
            "  | Forwards all 47 bytes on Keep-Alive |\n"
            "```\n\n"
            "| **`TE.CL`** | `Content-Length: 4` مع `Transfer-Encoding: chunked` وجسم `1d\\r\\nDELETE /admin ...` | ok |\n"
        )
        self.assertEqual(self._run_guard(_L06_REL, text), [])

    def test_http_smuggling_rejects_wrong_cl_te_and_te_cl_lengths(self) -> None:
        text = (
            "```text\n"
            "    POST / HTTP/1.1 | Content-Length: 43 | Transfer-Encoding: chunked\n"
            "    Body: 0\\r\\n\\r\\nDELETE /admin HTTP/1.1\\r\\nHost: internal\\r\\n\\r\\n\n"
            "  | Forwards all 43 bytes on Keep-Alive |\n"
            "```\n\n"
            "| **`TE.CL`** | `Content-Length: 3` مع `Transfer-Encoding: chunked` وجسم `1d\\r\\nDELETE /admin ...` | ok |\n"
        )
        errors = self._run_guard(_L06_REL, text)
        self.assertEqual(len(errors), 3, errors)
        self.assertTrue(any("Content-Length: 43" in e and "47 bytes" in e for e in errors))
        self.assertTrue(any("'43 bytes'" in e and "47 bytes" in e for e in errors))
        self.assertTrue(any("Content-Length: 3" in e and "4 bytes" in e for e in errors))

    def test_fletcher16_accepts_u16_and_rejects_u32(self) -> None:
        ok_text = "│ MAGIC(\"RL\") | ver | kind | seq | len | Fletcher-16 u16│\n"
        self.assertEqual(self._run_guard(_L12_REL, ok_text), [])

        bad_text = "│ MAGIC(\"RL\") | ver | kind | seq | len | Fletcher-16 u32│\n"
        errors = self._run_guard(_L12_REL, bad_text)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("`u32`", errors[0])
        self.assertIn("-> u16", errors[0])

    def test_mm1_accepts_derived_rho_and_stable_calls(self) -> None:
        ok_text = (
            "```rust\n"
            "fn little_mm1(lambda_rps: f64, service_s: f64) -> Option<(f64, f64, f64, f64)> {\n"
            "    let rho = lambda_rps * service_s;\n"
            "    if !(0.0..1.0).contains(&rho) { return None; }\n"
            "    let w_q = service_s * (rho / (1.0 - rho));\n"
            "    let w = w_q + service_s;\n"
            "    Some((rho, w_q, w, lambda_rps * w))\n"
            "}\n"
            "let _ = little_mm1(15.0, 0.04).unwrap();\n"
            "assert!(little_mm1(2_000.0, 0.04).is_none());\n"
            "```\n"
        )
        self.assertEqual(self._run_guard(_PJ07_REL, ok_text), [])

    def test_mm1_rejects_independent_rho_param_and_unstable_call(self) -> None:
        bad_text = (
            "```rust\n"
            "fn little_mm1(lambda_rps: f64, service_s: f64, rho: f64) -> (f64, f64, f64) {\n"
            "    let w_q = service_s * (rho / (1.0 - rho));\n"
            "    let w = w_q + service_s;\n"
            "    (w_q, w, lambda_rps * w)\n"
            "}\n"
            "let _ = little_mm1(2_000.0, 0.04, 0.60);\n"
            "```\n"
        )
        errors = self._run_guard(_PJ07_REL, bad_text)
        self.assertTrue(any("derive `rho = lambda_rps * service_s`" in e for e in errors), errors)
        self.assertTrue(any("3 argument(s)" in e for e in errors), errors)

        unstable_call = (
            "```rust\n"
            "fn little_mm1(lambda_rps: f64, service_s: f64) -> Option<(f64, f64, f64, f64)> {\n"
            "    let rho = lambda_rps * service_s;\n"
            "    if rho >= 1.0 || rho < 0.0 { return None; }\n"
            "    let w_q = service_s * (rho / (1.0 - rho));\n"
            "    let w = w_q + service_s;\n"
            "    Some((rho, w_q, w, lambda_rps * w))\n"
            "}\n"
            "let _ = little_mm1(2_000.0, 0.04).unwrap();\n"
            "```\n"
        )
        errors2 = self._run_guard(_PJ07_REL, unstable_call)
        self.assertTrue(any("unstable M/M/1 call" in e for e in errors2), errors2)

    def test_real_repo_lessons_pass_protocol_math_guards(self) -> None:
        for rel in (_L06_REL, _L12_REL, _PJ07_REL):
            path = _REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            errors = self._run_guard(rel, text)
            self.assertEqual(errors, [], f"Unexpected errors in {rel}: {errors}")


if __name__ == "__main__":
    unittest.main()
