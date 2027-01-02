"""Unit tests for Lesson 11.5 DSSEv1 PAE framing and OpenTelemetry tracer wiring guards."""

from __future__ import annotations

import pathlib
import sys
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
_VIRTUAL_ROOT = pathlib.Path("/virtual-repo")
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.level11_regression_guards import (  # noqa: E402
    verify_level11_05_slsa_ed25519_dsse_pae_guard,
)

_LESSON_REL = "level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md"
_OTHER_REL = "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md"


class TestLevel11DsseAndOtelGuard(unittest.TestCase):
    """Tests for DSSEv1 PAE length framing and bare `tracing_opentelemetry::layer()` checks."""

    def test_rejects_wrong_hardcoded_dsse_type_length_and_missing_body_length(self) -> None:
        bad_md = (
            "```rust\n"
            "fn frame_pair(artifact_name: &str, issuer: &str) -> Vec<u8> {\n"
            "    let mut out = Vec::new();\n"
            '    out.extend_from_slice(b"DSSEv1 29 application/vnd.in-toto+json ");\n'
            "    for field in [artifact_name, issuer] {\n"
            "        out.extend_from_slice(&(field.len() as u64).to_be_bytes());\n"
            "        out.extend_from_slice(field.as_bytes());\n"
            "    }\n"
            "    out\n"
            "}\n"
            "```\n"
        )
        errors: list[str] = []
        verify_level11_05_slsa_ed25519_dsse_pae_guard(
            _VIRTUAL_ROOT / _OTHER_REL,
            bad_md,
            _VIRTUAL_ROOT,
            errors,
            rel_posix=_OTHER_REL,
        )
        self.assertTrue(
            any("hardcoded DSSEv1 payload-type length `29`" in e and "`28`" in e for e in errors),
            f"expected wrong type-length error, got {errors}",
        )
        self.assertTrue(
            any("omits the ASCII decimal payload length" in e for e in errors),
            f"expected missing payload-length error, got {errors}",
        )

    def test_rejects_correct_type_length_when_body_length_is_omitted(self) -> None:
        bad_md = (
            "```rust\n"
            "fn frame_pair(a: &str, b: &str) -> Vec<u8> {\n"
            "    let mut out = Vec::new();\n"
            '    out.extend_from_slice(b"DSSEv1 28 application/vnd.in-toto+json ");\n'
            "    out.extend_from_slice(&(a.len() as u64).to_be_bytes());\n"
            "    out.extend_from_slice(a.as_bytes());\n"
            "    out.extend_from_slice(&(b.len() as u64).to_be_bytes());\n"
            "    out.extend_from_slice(b.as_bytes());\n"
            "    out\n"
            "}\n"
            "```\n"
        )
        errors: list[str] = []
        verify_level11_05_slsa_ed25519_dsse_pae_guard(
            _VIRTUAL_ROOT / _OTHER_REL,
            bad_md,
            _VIRTUAL_ROOT,
            errors,
            rel_posix=_OTHER_REL,
        )
        self.assertEqual(len(errors), 1, f"expected exactly 1 error, got {errors}")
        self.assertIn("omits the ASCII decimal payload length", errors[0])

    def test_rejects_bare_tracing_opentelemetry_layer(self) -> None:
        bad_md = (
            "```rust\n"
            "use tracing_subscriber::prelude::*;\n"
            "fn init_telemetry() {\n"
            "    let layer = tracing_opentelemetry::layer();\n"
            "    tracing_subscriber::registry().with(layer).init();\n"
            "}\n"
            "```\n"
        )
        errors: list[str] = []
        verify_level11_05_slsa_ed25519_dsse_pae_guard(
            _VIRTUAL_ROOT / _OTHER_REL,
            bad_md,
            _VIRTUAL_ROOT,
            errors,
            rel_posix=_OTHER_REL,
        )
        self.assertEqual(len(errors), 1, f"expected 1 otel error, got {errors}")
        self.assertIn("level11-otel-noop-layer lint", errors[0])

    def test_accepts_wired_otel_tracer_and_valid_dsse_frame_pair(self) -> None:
        good_md = (
            "```rust\n"
            "use opentelemetry_sdk::trace::Tracer;\n"
            "use tracing_subscriber::prelude::*;\n"
            "fn init_telemetry(tracer: Tracer) {\n"
            "    let layer = tracing_opentelemetry::layer().with_tracer(tracer);\n"
            "    tracing_subscriber::registry().with(layer).init();\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            'const DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";\n'
            "fn frame_pair(artifact_name: &str, issuer: &str) -> Vec<u8> {\n"
            "    let mut payload = Vec::new();\n"
            "    for field in [artifact_name, issuer] {\n"
            "        payload.extend_from_slice(&(field.len() as u64).to_be_bytes());\n"
            "        payload.extend_from_slice(field.as_bytes());\n"
            "    }\n"
            '    let header = format!("DSSEv1 {} {DSSE_PAYLOAD_TYPE} {} ", DSSE_PAYLOAD_TYPE.len(), payload.len());\n'
            "    let mut pae = header.into_bytes();\n"
            "    pae.extend_from_slice(&payload);\n"
            "    pae\n"
            "}\n"
            "```\n"
        )
        errors: list[str] = []
        verify_level11_05_slsa_ed25519_dsse_pae_guard(
            _VIRTUAL_ROOT / _OTHER_REL,
            good_md,
            _VIRTUAL_ROOT,
            errors,
            rel_posix=_OTHER_REL,
        )
        self.assertEqual(errors, [])

    def test_passes_on_fixed_lesson_11_05_blocks(self) -> None:
        fixed_l11_05 = (
            "```rust\n"
            "use ed25519_dalek::{Signature, VerifyingKey};\n"
            'const DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";\n'
            "fn encode_dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {\n"
            '    let hdr = format!("DSSEv1 {} {payload_type} {} ", payload_type.len(), payload.len());\n'
            "    let mut pae = hdr.into_bytes();\n"
            "    pae.extend_from_slice(payload);\n"
            "    pae\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "use opentelemetry_sdk::trace::Tracer;\n"
            "use tracing_subscriber::prelude::*;\n"
            "fn init_telemetry(tracer: Tracer) {\n"
            "    let layer = tracing_opentelemetry::layer().with_tracer(tracer);\n"
            "    tracing_subscriber::registry().with(layer).init();\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "use ed25519_dalek::{Signature, VerifyingKey};\n"
            'const DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";\n'
            "fn encode_dsse_pae(payload: &[u8]) -> Vec<u8> {\n"
            "    let mut pae = Vec::new();\n"
            '    pae.extend_from_slice(b"DSSEv1 ");\n'
            "    pae.extend_from_slice(DSSE_PAYLOAD_TYPE.len().to_string().as_bytes());\n"
            "    pae.push(b' ');\n"
            "    pae.extend_from_slice(DSSE_PAYLOAD_TYPE.as_bytes());\n"
            "    pae.push(b' ');\n"
            "    pae.extend_from_slice(payload.len().to_string().as_bytes());\n"
            "    pae.push(b' ');\n"
            "    pae.extend_from_slice(payload);\n"
            "    pae\n"
            "}\n"
            "fn verify(vk: &VerifyingKey, payload: &[u8], sig: &Signature) -> bool {\n"
            "    vk.verify_strict(&encode_dsse_pae(payload), sig).is_ok()\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "use ed25519_dalek::{Signature, VerifyingKey};\n"
            'const DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";\n'
            "fn frame_pair(artifact_name: &str, issuer: &str) -> Vec<u8> {\n"
            "    let mut payload = Vec::new();\n"
            "    for field in [artifact_name, issuer] {\n"
            "        payload.extend_from_slice(&(field.len() as u64).to_be_bytes());\n"
            "        payload.extend_from_slice(field.as_bytes());\n"
            "    }\n"
            '    let header = format!("DSSEv1 {} {DSSE_PAYLOAD_TYPE} {} ", DSSE_PAYLOAD_TYPE.len(), payload.len());\n'
            "    let mut pae = header.into_bytes();\n"
            "    pae.extend_from_slice(&payload);\n"
            "    pae\n"
            "}\n"
            "```\n"
        )
        errors: list[str] = []
        verify_level11_05_slsa_ed25519_dsse_pae_guard(
            _VIRTUAL_ROOT / _LESSON_REL,
            fixed_l11_05,
            _VIRTUAL_ROOT,
            errors,
            rel_posix=_LESSON_REL,
        )
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
