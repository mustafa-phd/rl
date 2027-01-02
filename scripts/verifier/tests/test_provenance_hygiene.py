"""Isolated fast-tier tests for `verifier.security_checks.provenance_hygiene`."""

from __future__ import annotations

import ast
import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.provenance_hygiene import (  # noqa: E402
    check_provenance_hygiene,
    verify_provenance_hygiene,
)


class TestProvenanceHygieneGuard(unittest.TestCase):
    """Positive, negative, and zero-regex tests for the AST provenance hygiene guard."""

    def test_module_has_zero_re_imports(self) -> None:
        mod_path = _SCRIPTS_DIR / "verifier" / "security_checks" / "provenance_hygiene.py"
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "re")
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "re")

    def test_rejects_symmetric_verifying_key_and_leaky_secret_derives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-demo" / "src" / "provenance.rs"
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_text(
                "\n".join(
                    [
                        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
                        "pub struct VerifyingKey([u8; 32]);",
                        "",
                        "#[derive(Debug, Copy, PartialEq)]",
                        "pub struct HmacSecretKey([u8; 32]);",
                    ]
                ),
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_provenance_hygiene(root, errors)
            self.assertEqual(len(errors), 2, errors)
            joined = "\n".join(errors)
            self.assertIn("VerifyingKey", joined)
            self.assertIn("HmacSecretKey", joined)

    def test_accepts_asymmetric_ed25519_trusted_root_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-demo" / "src" / "provenance.rs"
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_text(
                "\n".join(
                    [
                        "use ed25519_dalek::VerifyingKey;",
                        "use zeroize::ZeroizeOnDrop;",
                        "",
                        "#[derive(Debug, Clone, PartialEq, Eq)]",
                        "pub struct TrustedRootPolicy {",
                        "    trusted_builder: String,",
                        "    verifying_key: VerifyingKey,",
                        "}",
                        "",
                        "#[derive(ZeroizeOnDrop)]",
                        "pub struct HmacSecretKey([u8; 32]);",
                    ]
                ),
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_provenance_hygiene(root, errors)
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
