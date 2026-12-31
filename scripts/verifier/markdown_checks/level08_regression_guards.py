"""Submodule `level08_regression_guards` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
from typing import List, Optional
from verifier.rust_audit import strip_line_comments

from .level10_parity_guardrails import (
    _L08_02_MACOS_PROFILER_RE, _L08_02_REL_POSIX, _L08_04_ADD_AVX2_FN_RE, _L08_04_NEXT_FN_RE,
    _L08_04_REL_POSIX, _L08_04_TAIL_HANDLING_RE,
)
from verifier.snapshot import ParsedMarkdownDoc, get_active_snapshot, get_parsed_markdown_doc, snapshot_rel_posix


def verify_level08_regression_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Permanent anti-regression gate for Level 8 SIMD & profiling lessons:
    1. L8.2 (`02-profiling-and-benchmarking.md`): no macOS/Apple profiler references.
    2. L8.4 (`04-simd-vectorization-and-intrinsics.md`): no broken `add_avx2` tail-skip pattern.
    """
    rel = pathlib.PurePosixPath(rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root)))
    rel_posix = rel.as_posix()

    if rel_posix == _L08_02_REL_POSIX:
        parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
        for line_no, line in enumerate(parsed.lines, 1):
            for m_mac in _L08_02_MACOS_PROFILER_RE.finditer(line):
                errors.append(
                    f"{rel_posix}:{line_no}: level08-02-regression lint: forbidden macOS/Apple "
                    f"profiler reference `{m_mac.group(0)}` in Level 8.2; keep profiling tools "
                    "focused on Linux (`perf`, `samply`, `valgrind`, `llvm-mca`)"
                )
        return

    if rel_posix == _L08_04_REL_POSIX:
        parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
        for block in parsed.rust_blocks:
            tokens = block.info_tokens
            if "compile_fail" in tokens or "// ❌" in block.body:
                continue
            code = strip_line_comments(block.body)
            for m_fn in _L08_04_ADD_AVX2_FN_RE.finditer(code):
                fn_name = m_fn.group(1)
                after_sig = code[m_fn.end() :]
                next_fn = _L08_04_NEXT_FN_RE.search(after_sig)
                fn_slice = after_sig[: next_fn.start()] if next_fn else after_sig
                chunks_pos = fn_slice.find("as_chunks")
                if chunks_pos == -1:
                    continue
                pre_chunks = fn_slice[:chunks_pos]
                post_chunks = fn_slice[chunks_pos:]
                has_three_slice_clamp = pre_chunks.count(".min(") >= 2
                has_tail_handling = bool(_L08_04_TAIL_HANDLING_RE.search(post_chunks))
                if not has_three_slice_clamp or not has_tail_handling:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level08-04-regression lint: `{fn_name}` "
                        "uses `as_chunks` without clamping all three slices via "
                        "`a.len().min(b.len()).min(out.len())` and handling the remainder tail "
                        "(prevents silent tail-skip bug on mismatched slice lengths)"
                    )
