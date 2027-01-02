"""Permanent anti-regression gate for visible, unified Level 6 security guards."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from verifier.core import CodeBlock, DETAILS_CLOSE_LINE_RE, DETAILS_OPEN_LINE_RE
from verifier.core.shared_patterns import VULNERABLE_DEMO_MARKER_RE
from verifier.rust_audit import lex_rust2024_via_audit, symbol_index_via_audit
from verifier.snapshot import ParsedMarkdownDoc, get_parsed_markdown_doc, snapshot_rel_posix

from .short_fn_main import _compute_details_line_flags

_LEVEL_06_DIR = "level-06-web-and-application-security"
_SUMMARY_RE = re.compile(r"<summary\b[^>]*>(.*?)</summary>", re.IGNORECASE | re.DOTALL)
_ALLOWED_SPOILER_SUMMARY_RE = re.compile(r"(?:تحقق من توقعك|الحل المقترح)")
_FALSE_SUBTLE_CLAIM_RE = re.compile(
    r"(?:مقارنة\s+ثابتة\s+الزمن[^.\n]*مكافئة\s+لـ\s*`?subtle::ConstantTimeEq"
    r"|black_box[^.\n]*مكافئة\s+لـ\s*`?subtle::ConstantTimeEq)"
)

_VISIBLE_GUARD_SPECS: Dict[str, Tuple[Tuple[str, Tuple[str, ...]], ...]] = {
    "01-authentication-identity-and-ato.md": (
        ("mod auth_flow", ("mod auth_flow", "issue_primary", "upgrade_to_step_up", "perform_key_rotation")),
    ),
    "02b-rbac-abac-rebac-and-policy-engines.md": (
        ("VerifiedPrincipal + delete_deployment_safe", ("VerifiedPrincipal", "FromRequestParts", "delete_deployment_safe")),
        ("can_view_object", ("fn can_view_object", "visited.contains(")),
    ),
    "03-csrf-clickjacking-cors-and-cswsh.md": (
        ("CsrfGuard + frame_csrf_payload", ("struct CsrfGuard", "frame_csrf_payload(")),
    ),
    "05-protocol-ssrf-and-request-smuggling.md": (
        ("send_pinned_https_request", ("fn send_pinned_https_request", "is_public_ip(", "is_numeric_or_ip_host(")),
    ),
    "05b-cache-poisoning-and-race-conditions.md": (
        ("check_cache_deception", ("fn check_cache_deception", "percent_decode_once(", "DoubleEncoding")),
        ("canonicalize_query_full", ("fn canonicalize_query_full", "decode_strict(", "BTreeMap")),
    ),
    "05c-routing-webhooks-and-graphql-security.md": (
        ("safe_redirect_path + build_reset_link", ("fn safe_redirect_path", "fn build_reset_link")),
        ("preflight_depth", ("fn preflight_depth", "skip_graphql_string(")),
    ),
    "06-infrastructure-dos-and-patch-bypass.md": (
        ("classify_route", ("fn classify_route", "decode_ascii_path(")),
    ),
    "07-owasp-2020-2026-matrix-and-rust-defenses.md": (
        ("mod release_proofs", ("mod release_proofs", "NonRootContainer", "TenantProof", "SupplyChainProof", "HardenedRelease")),
    ),
}


def _is_positive_block(block: CodeBlock) -> bool:
    if any(tok in ("compile_fail", "runtime_fail") for tok in block.info_tokens):
        return False
    for line in block.body.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        return not bool(VULNERABLE_DEMO_MARKER_RE.match(stripped))
    return True


def _extract_details_sections(lines: Sequence[str]) -> List[Tuple[int, int, str]]:
    sections: List[Tuple[int, int, str]] = []
    open_stack: List[int] = []
    for idx, line in enumerate(lines, start=1):
        if DETAILS_OPEN_LINE_RE.match(line):
            open_stack.append(idx)
        elif DETAILS_CLOSE_LINE_RE.match(line) and open_stack:
            start_line = open_stack.pop()
            if not open_stack:
                chunk = "\n".join(lines[start_line - 1 : idx])
                match = _SUMMARY_RE.search(chunk)
                summary = match.group(1).strip() if match else ""
                sections.append((start_line, idx, summary))
    return sections


def _non_trivial_code_lines(body: str) -> Set[str]:
    result: Set[str] = set()
    for line in body.splitlines():
        stripped = line.strip()
        if len(stripped) < 24 or stripped.startswith("//") or stripped.startswith("use "):
            continue
        result.add(stripped)
    return result


def _ast_defined_symbols(code: str) -> Set[str]:
    sym = symbol_index_via_audit(code)
    return (
        {fn.name for fn in sym.functions}
        | {st.name for st in sym.structs}
        | {en.name for en in sym.enums}
        | {m.name for m in sym.mods}
    )


def _check_details_rust_blocks(
    rel_posix: str,
    lines: Sequence[str],
    rust_blocks: Sequence[CodeBlock],
    visible_positive: Sequence[CodeBlock],
    errors: List[str],
) -> None:
    visible_symbols: Set[str] = set()
    visible_lines: Set[str] = set()
    for blk in visible_positive:
        visible_symbols.update(_ast_defined_symbols(blk.body))
        visible_lines.update(_non_trivial_code_lines(blk.body))

    for start_line, end_line, summary in _extract_details_sections(lines):
        nested_rust = [blk for blk in rust_blocks if start_line <= blk.line_no <= end_line]
        if not nested_rust:
            continue
        if not _ALLOWED_SPOILER_SUMMARY_RE.search(summary):
            errors.append(
                f"{rel_posix}:{start_line}: level06-inline-guard lint: collapsed <details> block "
                "wraps Rust code without an allowed spoiler summary (تحقق من توقعك / الحل المقترح); "
                "inline the complete security guard in the main body instead"
            )
            continue
        for blk in nested_rust:
            shared_syms = visible_symbols.intersection(_ast_defined_symbols(blk.body))
            shared_lines = visible_lines.intersection(_non_trivial_code_lines(blk.body))
            if len(shared_syms) >= 2 or len(shared_lines) >= 3:
                errors.append(
                    f"{rel_posix}:{blk.line_no}: level06-inline-guard lint: collapsed <details> "
                    "Rust block duplicates visible main-body code; remove the redundant collapsed copy"
                )


def _check_visible_unified_guards(
    lesson_name: str,
    rel_posix: str,
    text: str,
    visible_positive: Sequence[CodeBlock],
    errors: List[str],
) -> None:
    if lesson_name == "01-authentication-identity-and-ato.md" and _FALSE_SUBTLE_CLAIM_RE.search(text):
        errors.append(
            f"{rel_posix}:1: level06-inline-guard lint: do not claim `black_box` is equivalent to "
            "`subtle::ConstantTimeEq`; describe it as a teaching demo and direct production callers to `subtle::ConstantTimeEq`"
        )
    specs = _VISIBLE_GUARD_SPECS.get(lesson_name)
    if not specs:
        return
    visible_codes = [lex_rust2024_via_audit(blk.body).masked_code for blk in visible_positive]
    for label, needles in specs:
        if not any(all(needle in code for needle in needles) for code in visible_codes):
            errors.append(
                f"{rel_posix}:1: level06-inline-guard lint: missing complete visible (non-<details>) "
                f"security guard `{label}` requiring {', '.join(needles)}"
            )


def verify_level06_inline_guard_rules(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce visible unified Level 6 security guards and ban collapsed combined-code <details>."""
    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(file_path, repo_root))
    if len(rel.parts) != 2 or rel.parts[0] != _LEVEL_06_DIR or rel.suffix != ".md":
        return
    if rel.name == "README.md":
        return
    rel_str = rel.as_posix()
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    in_details = _compute_details_line_flags(parsed.lines)
    visible_positive = [
        blk for blk in parsed.rust_blocks
        if not in_details.get(blk.line_no, False) and _is_positive_block(blk)
    ]
    _check_details_rust_blocks(rel_str, parsed.lines, parsed.rust_blocks, visible_positive, errors)
    if any(line.startswith("#") and " " in line for line in parsed.lines):
        _check_visible_unified_guards(rel.name, rel_str, text, visible_positive, errors)
