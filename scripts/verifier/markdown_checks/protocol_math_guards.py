"""Submodule `protocol_math_guards` for `verifier.markdown_checks`.

Anti-regression guards for protocol framing byte counts, wire-format checksum
widths, and queueing-theory equations across course lessons:
- Level 6 lesson 05: HTTP/1.1 CL.TE & TE.CL smuggling Content-Length byte counts.
- Level 12 lesson 05: Fletcher-16 wire-diagram width parity with `protocol.rs`.
- Principal Judgment lesson 07: M/M/1 `rho = lambda * S < 1` consistency.
"""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional

from verifier.rust_audit import find_ast_fns, lex_rust2024_via_audit, normalize_rust_type
from verifier.snapshot import (
    get_active_snapshot,
    get_parsed_markdown_doc,
    snapshot_is_file,
    snapshot_read_text,
    snapshot_rel_posix,
)

_L06_SMUGGLING_REL = "level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md"
_L12_CAPSTONE_REL = "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md"
_PJ_CAPACITY_REL = "principal-judgment/07-capacity-planning-and-cms-scale-architecture.md"

_CONTENT_LENGTH_RE = re.compile(r"Content-Length:\s*(\d+)")
_BYTES_COUNT_RE = re.compile(r"\b(\d+)\s+bytes\b")
_BODY_LINE_RE = re.compile(r"^\s*Body:\s*(.+?)\s*$")
_TE_CL_CHUNK_PREFIX_RE = re.compile(r"`([0-9a-fA-F]+\\r\\n)")

_FLETCHER16_DIAGRAM_TYPE_RE = re.compile(r"Fletcher-16\s+([ui]\d+)", re.IGNORECASE)

_LITTLE_MM1_CALL_RE = re.compile(r"\blittle_mm1\s*\(([^)]*)\)")
_RUST_FLOAT_LIT_RE = re.compile(r"^\s*([0-9][0-9_]*(?:\.[0-9_]+)?)\s*$")


def _unescape_wire_crlf(raw: str) -> bytes:
    """Convert literal `\\r` and `\\n` diagram escapes to wire CRLF bytes."""
    return raw.replace("\\r", "\r").replace("\\n", "\n").encode("utf-8")


def _check_http_smuggling_byte_counts(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    rel: str,
    errors: List[str],
) -> None:
    blocks = get_parsed_markdown_doc(file_path, text).code_blocks
    for block in blocks:
        if not block.info_tokens or block.info_tokens[0].lower() != "text":
            continue
        if "Transfer-Encoding: chunked" not in block.body or "Body:" not in block.body:
            continue
        body_raw: Optional[str] = None
        for raw_line in block.body.splitlines():
            m_body = _BODY_LINE_RE.match(raw_line)
            if m_body:
                body_raw = m_body.group(1)
                break
        if body_raw is None:
            continue
        actual_bytes = len(_unescape_wire_crlf(body_raw))
        for offset, raw_line in enumerate(block.body.splitlines(), start=1):
            line_no = block.line_no + offset
            for m_cl in _CONTENT_LENGTH_RE.finditer(raw_line):
                declared = int(m_cl.group(1))
                if declared != actual_bytes:
                    errors.append(
                        f"{rel}:{line_no}: protocol-math lint: CL.TE diagram states "
                        f"Content-Length: {declared} but wire body '{body_raw}' is "
                        f"{actual_bytes} bytes"
                    )
            for m_bytes in _BYTES_COUNT_RE.finditer(raw_line):
                declared = int(m_bytes.group(1))
                if declared != actual_bytes:
                    errors.append(
                        f"{rel}:{line_no}: protocol-math lint: CL.TE diagram states "
                        f"'{declared} bytes' but wire body '{body_raw}' is "
                        f"{actual_bytes} bytes"
                    )

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if "`TE.CL`" not in raw_line or "Content-Length:" not in raw_line:
            continue
        m_cl = _CONTENT_LENGTH_RE.search(raw_line)
        m_prefix = _TE_CL_CHUNK_PREFIX_RE.search(raw_line)
        if m_cl and m_prefix:
            declared = int(m_cl.group(1))
            prefix_raw = m_prefix.group(1)
            actual_prefix_bytes = len(_unescape_wire_crlf(prefix_raw))
            if declared != actual_prefix_bytes:
                errors.append(
                    f"{rel}:{line_no}: protocol-math lint: TE.CL row states "
                    f"Content-Length: {declared} but chunk prefix '{prefix_raw}' is "
                    f"{actual_prefix_bytes} bytes"
                )


def _check_fletcher16_wire_width(
    text: str,
    repo_root: pathlib.Path,
    rel: str,
    errors: List[str],
) -> None:
    expected_type = "u16"
    protocol_rs = repo_root / "examples" / "level-12-verification" / "src" / "protocol.rs"
    if snapshot_is_file(protocol_rs):
        fns = find_ast_fns(snapshot_read_text(protocol_rs), name="fletcher16", public_only=True)
        if fns and fns[0].return_type:
            ret = normalize_rust_type(fns[0].return_type)
            if len(ret) >= 2 and ret[0] in ("u", "i") and ret[1:].isdigit():
                expected_type = ret

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        for m in _FLETCHER16_DIAGRAM_TYPE_RE.finditer(raw_line):
            found_type = m.group(1)
            if found_type != expected_type:
                errors.append(
                    f"{rel}:{line_no}: protocol-math lint: Fletcher-16 width is written as "
                    f"`{found_type}` but `examples/level-12-verification/src/protocol.rs` "
                    f"defines `fletcher16(...) -> {expected_type}`"
                )


def _parse_rust_float(expr: str) -> Optional[float]:
    m = _RUST_FLOAT_LIT_RE.match(expr)
    if not m:
        return None
    try:
        return float(m.group(1).replace("_", ""))
    except ValueError:
        return None


def _check_mm1_queueing_math(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    rel: str,
    errors: List[str],
) -> None:
    blocks = get_parsed_markdown_doc(file_path, text).code_blocks
    for block in blocks:
        if not block.info_tokens or block.info_tokens[0].lower() != "rust":
            continue
        masked_body = lex_rust2024_via_audit(block.body).masked_code
        if "little_mm1" not in masked_body:
            continue

        def_lines: set[int] = set()
        raw_lines = masked_body.splitlines()
        for fn in find_ast_fns(block.body, name="little_mm1"):
            def_lines.add(fn.start_line)
            sig_window = "\n".join(raw_lines[max(0, fn.start_line - 1) : min(len(raw_lines), fn.start_line + 2)])
            m_paren = _LITTLE_MM1_CALL_RE.search(sig_window)
            raw_params = m_paren.group(1).strip() if m_paren else ", ".join(fn.param_types)
            param_names = [p.split(":", 1)[0].strip() for p in raw_params.split(",") if p.strip()]
            if "rho" in param_names or len(fn.param_types) != 2:
                errors.append(
                    f"{rel}:{block.line_no}: protocol-math lint: `little_mm1` must take "
                    "`(lambda_rps, service_s)` and derive `rho = lambda_rps * service_s` "
                    f"(found parameters: `{raw_params}`)"
                )
            if "lambda_rps * service_s" not in masked_body:
                errors.append(
                    f"{rel}:{block.line_no}: protocol-math lint: `little_mm1` must derive "
                    "`rho = lambda_rps * service_s`"
                )
            if "< 1.0" not in masked_body and "0.0..1.0" not in masked_body:
                errors.append(
                    f"{rel}:{block.line_no}: protocol-math lint: `little_mm1` must enforce "
                    "the M/M/1 stability invariant `rho < 1.0`"
                )

        for offset, raw_line in enumerate(raw_lines, start=1):
            if offset in def_lines:
                continue
            line_no = block.line_no + offset
            expects_unstable = ".is_none()" in raw_line or ".is_err()" in raw_line
            for m_call in _LITTLE_MM1_CALL_RE.finditer(raw_line):
                args = [a.strip() for a in m_call.group(1).split(",") if a.strip()]
                if len(args) != 2:
                    errors.append(
                        f"{rel}:{line_no}: protocol-math lint: `little_mm1` call passes "
                        f"{len(args)} argument(s) (expected 2: `(lambda_rps, service_s)`)"
                    )
                    continue
                lam = _parse_rust_float(args[0])
                svc = _parse_rust_float(args[1])
                if lam is None or svc is None:
                    continue
                rho = lam * svc
                if not expects_unstable and not (0.0 <= rho < 1.0):
                    errors.append(
                        f"{rel}:{line_no}: protocol-math lint: unstable M/M/1 call "
                        f"`little_mm1({args[0]}, {args[1]})` yields rho={rho:.4g} >= 1.0 "
                        "(single-server M/M/1 requires lambda * S < 1.0)"
                    )


def verify_protocol_math_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Enforce protocol framing byte counts, Fletcher-16 width, and M/M/1 queueing math."""
    rel = rel_posix or (
        _s.rel_posix(file_path)
        if (_s := get_active_snapshot(repo_root)) is not None
        else snapshot_rel_posix(file_path, repo_root)
    )
    if rel == _L06_SMUGGLING_REL:
        _check_http_smuggling_byte_counts(file_path, text, repo_root, rel, errors)
    elif rel == _L12_CAPSTONE_REL:
        _check_fletcher16_wire_width(text, repo_root, rel, errors)
    elif rel == _PJ_CAPACITY_REL:
        _check_mm1_queueing_math(file_path, text, repo_root, rel, errors)
