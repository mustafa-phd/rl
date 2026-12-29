"""Fast-tier unit tests for Wave 34B verifier fixes and anti-regression guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks.artifact_graph import (  # noqa: E402
    _CargoArtifactCandidate,
    select_coherent_workspace_externs,
)
from verifier.cargo_checks.examples_readme_inventory import (  # noqa: E402
    verify_workspace_primitive_coverage,
)
from verifier.core import CT_EQ_HELPER_NAME_RE, LEVEL06_SHARED_CRATE_HINTS  # noqa: E402
from verifier.markdown_checks import (  # noqa: E402
    verify_ebpf_verifier_invariants,
    verify_level06_snippet_security_guards,
    verify_level09_security_helper_and_vm_invariants,
    verify_predict_section_no_comment_spoilers,
)
from verifier.parsers import CargoWorkspaceResolver  # noqa: E402
from verifier.security_checks.auth_extractor_encapsulation import (  # noqa: E402
    _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES,
)
from verifier.security_checks.constant_time_helper import (  # noqa: E402
    verify_constant_time_helper_guardrails,
)


def _write(path: pathlib.Path, text: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class TestWorkstream1ArtifactGraphCoherence(unittest.TestCase):
    """Directed dep_fingerprints coherence and distinct proc-macro host vs target graphs."""

    def test_directed_dep_fingerprints_beats_higher_ws_priority_host_graph(self) -> None:
        pm2_host_fp = 0xAAAA_0001
        pm2_target_fp = 0xBBBB_0001
        quote_host_fp = 0xAAAA_0002
        quote_target_fp = 0xBBBB_0002
        syn_host_fp = 0xAAAA_0003
        syn_target_fp = 0xBBBB_0003
        helper_host_fp = 0xAAAA_0004
        derive_fp = 0xAAAA_0005

        candidates = {
            "proc_macro2": [
                _CargoArtifactCandidate(
                    ws_priority=1, ver_tuple=(1, 0, 107), preferred_ext=True,
                    has_debuginfo=0, feat_count=2, artifact_path="/ex/pm2_host.rlib",
                    crate_name="proc_macro2", fingerprint_hash=pm2_host_fp,
                ),
                _CargoArtifactCandidate(
                    ws_priority=0, ver_tuple=(1, 0, 107), preferred_ext=True,
                    has_debuginfo=2, feat_count=2, artifact_path="/harness/pm2_target.rlib",
                    crate_name="proc_macro2", fingerprint_hash=pm2_target_fp,
                ),
            ],
            "quote": [
                _CargoArtifactCandidate(
                    ws_priority=1, ver_tuple=(1, 0, 47), preferred_ext=True,
                    has_debuginfo=0, feat_count=2, artifact_path="/ex/quote_host.rlib",
                    crate_name="quote", fingerprint_hash=quote_host_fp,
                    dep_fingerprints=(("proc_macro2", pm2_host_fp),),
                ),
                _CargoArtifactCandidate(
                    ws_priority=0, ver_tuple=(1, 0, 47), preferred_ext=True,
                    has_debuginfo=2, feat_count=2, artifact_path="/harness/quote_target.rlib",
                    crate_name="quote", fingerprint_hash=quote_target_fp,
                    dep_fingerprints=(("proc_macro2", pm2_target_fp),),
                ),
            ],
            "syn": [
                _CargoArtifactCandidate(
                    ws_priority=1, ver_tuple=(2, 0, 119), preferred_ext=True,
                    has_debuginfo=0, feat_count=8, artifact_path="/ex/syn_host.rlib",
                    crate_name="syn", fingerprint_hash=syn_host_fp,
                    dep_fingerprints=(("quote", quote_host_fp), ("proc_macro2", pm2_host_fp)),
                ),
                _CargoArtifactCandidate(
                    ws_priority=0, ver_tuple=(2, 0, 119), preferred_ext=True,
                    has_debuginfo=2, feat_count=4, artifact_path="/harness/syn_target.rlib",
                    crate_name="syn", fingerprint_hash=syn_target_fp,
                    dep_fingerprints=(("quote", quote_target_fp), ("proc_macro2", pm2_target_fp)),
                ),
            ],
            "darling_core": [
                _CargoArtifactCandidate(
                    ws_priority=1, ver_tuple=(0, 20, 10), preferred_ext=True,
                    has_debuginfo=0, feat_count=1, artifact_path="/ex/darling_core.rlib",
                    crate_name="darling_core", fingerprint_hash=helper_host_fp,
                    dep_fingerprints=(("syn", syn_host_fp), ("quote", quote_host_fp)),
                ),
            ],
            "serde_derive": [
                _CargoArtifactCandidate(
                    ws_priority=1, ver_tuple=(1, 0, 228), preferred_ext=True,
                    has_debuginfo=0, feat_count=1, artifact_path="/ex/serde_derive.so",
                    crate_name="serde_derive", is_proc_macro=True, fingerprint_hash=derive_fp,
                    dep_fingerprints=(("darling_core", helper_host_fp), ("syn", syn_host_fp)),
                ),
            ],
        }
        extern_map = select_coherent_workspace_externs(
            candidates, {"syn": (2,), "quote": (1,), "proc_macro2": (1,)}
        )
        self.assertEqual(extern_map["syn"], "/harness/syn_target.rlib")
        self.assertEqual(extern_map["quote"], "/harness/quote_target.rlib")
        self.assertEqual(extern_map["proc_macro2"], "/harness/pm2_target.rlib")


class TestWorkstream2ConstantTimeShortCircuit(unittest.TestCase):
    """Constant-time choice helper recognition and boolean short-circuit detection."""

    def test_constant_time_eq_choice_regex_and_bitwise_composition_pass(self) -> None:
        self.assertIsNotNone(CT_EQ_HELPER_NAME_RE.match("constant_time_eq_choice"))
        self.assertIsNone(CT_EQ_HELPER_NAME_RE.match("constant_time_eq_demo"))
        code = (
            "use subtle::Choice;\n"
            "pub fn verify_mac(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {\n"
            "    bool::from(constant_time_eq_choice(a, b) & constant_time_eq_choice(c, d))\n"
            "}\n"
        )
        errors: list[str] = []
        verify_constant_time_helper_guardrails(code, "demo.rs:1", errors)
        self.assertEqual(errors, [])

    def test_boolean_short_circuit_between_two_ct_calls_fails(self) -> None:
        for op in ("&&", "||"):
            code = (
                "pub fn verify_mac(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {\n"
                f"    constant_time_eq(a, b) {op} constant_time_eq(c, d)\n"
                "}\n"
            )
            errors: list[str] = []
            verify_constant_time_helper_guardrails(code, "demo.rs:1", errors)
            self.assertTrue(
                any("mac-verifier-ct lint" in e and "short-circuit" in e for e in errors),
                (op, errors),
            )

    def test_mac_first_expiry_check_passes(self) -> None:
        code = (
            "pub fn verify_hmac(tag: &[u8], expected: &[u8], now_unix: u64, expires_at: u64) -> bool {\n"
            "    constant_time_eq(tag, expected) && now_unix < expires_at\n"
            "}\n"
        )
        errors: list[str] = []
        verify_constant_time_helper_guardrails(code, "demo.rs:1", errors)
        self.assertEqual(errors, [])


class TestWorkstream3EbpfVerifierInvariants(unittest.TestCase):
    """Static aya_ebpf verifier invariants: no indirect fn(...) params and #[inline(always)] on XdpContext helpers."""

    def test_rejects_indirect_fn_ptr_and_missing_inline_always(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = _write(
                root / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md",
                "```rust,lib\n"
                "use aya_ebpf::programs::XdpContext;\n"
                "fn parse_pkt(ctx: &XdpContext, next: fn(&[u8]) -> u32) -> u32 {\n"
                "    let _ = (ctx, next);\n"
                "    0\n"
                "}\n"
                "```\n",
            )
            errors: list[str] = []
            verify_ebpf_verifier_invariants(md, md.read_text(encoding="utf-8"), root, errors)
            self.assertTrue(any("indirect function pointer" in e for e in errors), errors)
            self.assertTrue(any("#[inline(always)]" in e for e in errors), errors)

    def test_compliant_inline_always_and_xdp_entrypoint_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = _write(
                root / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md",
                "```rust,lib\n"
                "use aya_ebpf::macros::xdp;\n"
                "use aya_ebpf::programs::XdpContext;\n\n"
                "#[inline(always)]\n"
                "fn parse_pkt(ctx: &XdpContext) -> u32 {\n"
                "    let _ = ctx;\n"
                "    0\n"
                "}\n\n"
                "#[xdp]\n"
                "pub fn xdp_entry(ctx: XdpContext) -> u32 {\n"
                "    parse_pkt(&ctx)\n"
                "}\n"
                "```\n",
            )
            errors: list[str] = []
            verify_ebpf_verifier_invariants(md, md.read_text(encoding="utf-8"), root, errors)
            self.assertEqual(errors, [])


class TestWorkstream4Level062bAndScopedCompanions(unittest.TestCase):
    """Level 6.2b security guards, centralized companion hints, preauth prefixes, and include_build=False."""

    def test_l06_02b_rejects_raw_x_role_3bool_export_and_bfs_depth_before_visited(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = _write(
                root / "level-06-web-and-application-security" / "02b-rbac-abac-rebac-and-policy-engines.md",
                "```rust\n"
                "async fn delete_deployment_safe(headers: HeaderMap) -> Result<String, StatusCode> {\n"
                '    let role = headers.get("x-role").unwrap();\n'
                "    Ok(format!(\"{role:?}\"))\n"
                "}\n"
                "fn authorize_export(same_tenant: bool, has_cap: bool, mfa_ok: bool) -> bool {\n"
                "    same_tenant && has_cap && mfa_ok\n"
                "}\n"
                "fn can_view_object(max_depth: usize) -> Result<bool, ()> {\n"
                "    while let Some((cur, depth)) = queue.pop_front() {\n"
                "        if depth >= max_depth { return Err(()); }\n"
                "        if visited.contains(cur) { continue; }\n"
                "    }\n"
                "    Ok(false)\n"
                "}\n"
                "```\n",
            )
            errors: list[str] = []
            verify_level06_snippet_security_guards(md, md.read_text(encoding="utf-8"), root, errors)
            self.assertTrue(any("x-role" in e for e in errors), errors)
            self.assertTrue(any("authorize_export" in e for e in errors), errors)
            self.assertTrue(any("depth >= max_depth" in e for e in errors), errors)

    def test_centralized_hints_preauth_prefixes_and_include_build_false(self) -> None:
        self.assertIn("media-primitives", LEVEL06_SHARED_CRATE_HINTS)
        self.assertIn("examples/media-primitives/src/", _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES)
        self.assertIn("examples/redact-primitives/src/", _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES)

        parsed = {
            "dependencies": {"a": "1"},
            "dev-dependencies": {"b": "1"},
            "build-dependencies": {"c": "1"},
        }
        self.assertEqual(
            CargoWorkspaceResolver.iter_dep_tables(parsed, include_dev=False, include_build=False),
            [{"a": "1"}],
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(root / "examples" / "Cargo.toml", '[workspace]\nmembers = ["level-06-demo", "build-tool"]\n')
            _write(
                root / "examples" / "level-06-demo" / "Cargo.toml",
                '[package]\nname = "level-06-demo"\nversion = "0.1.0"\nedition = "2024"\n'
                '[build-dependencies]\nbuild-tool = { path = "../build-tool" }\n',
            )
            _write(
                root / "examples" / "build-tool" / "Cargo.toml",
                '[package]\nname = "build-tool"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            _write(root / "level-06-demo" / "01-intro.md", "# Demo\n")
            errors: list[str] = []
            verify_workspace_primitive_coverage(root, errors)
            self.assertEqual(errors, [])


class TestWorkstream5Level09AndLevel20Guards(unittest.TestCase):
    """Level 9 retired 15-line cap / .len() as u32 and Level 20 quiz spoiler / RFC 9110 q= guards."""

    def test_level09_rejects_15line_cap_and_unchecked_len_as_u32(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = _write(
                root / "level-09-networking-crypto-and-pqc" / "02-demo.md",
                "**خريطة الدرس:** تحليل ترويسة في 15 سطرًا ← بقية الدرس.\n\n"
                "## نظرة أولى عملية: تحليل ترويسة في 15 سطرًا\n\n"
                "```rust\n"
                "fn encode_len(buf: &[u8]) -> [u8; 4] {\n"
                "    (buf.len() as u32).to_be_bytes()\n"
                "}\n"
                "```\n",
            )
            errors: list[str] = []
            verify_level09_security_helper_and_vm_invariants(
                md, md.read_text(encoding="utf-8"), root, errors
            )
            self.assertTrue(any("level09-retired-15line-cap" in e for e in errors), errors)
            self.assertTrue(any("level09-checked-len-cast" in e for e in errors), errors)

    def test_level20_rejects_quiz_spoilers_and_rfc9110_spaced_q_claim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = _write(
                root / "level-20-network-edge-and-protocols" / "04-http-proxies-and-load-balancing.md",
                "# 20.4\n\n"
                "تُقبَل المسافات الاختيارية حول `=` (`br ; q = 0.8`) وفق `RFC 9110`.\n\n"
                "## توقّع النتيجة\n\n"
                "```rust\n"
                "fn pick_p2c(a: u32, b: u32) -> u32 { a.min(b) }\n"
                "fn allows_sys_subscription(f: &str) -> bool { !f.starts_with('#') }\n"
                "```\n\n"
                "<details><summary>التفسير</summary>\n</details>\n",
            )
            errors: list[str] = []
            verify_predict_section_no_comment_spoilers(
                md, md.read_text(encoding="utf-8"), root, errors
            )
            self.assertTrue(any("level20-rfc9110-qvalue" in e for e in errors), errors)
            self.assertTrue(any("pick_p2c" in e for e in errors), errors)
            self.assertTrue(any("allows_sys_subscription" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
