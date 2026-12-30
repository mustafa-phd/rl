"""Prediction-section spoiler guard and duplicate challenge `pub mod` guard."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Set, Optional

from verifier.core import (
    DETAILS_CLOSE_TAG_RE,
    DETAILS_OPEN_TAG_RE,
    SKIP_COMMENT_PREFIXES,
)
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import lex_rust2024_via_audit
from verifier.snapshot import is_extended_teaching_markdown_path, snapshot_rel_posix, get_parsed_markdown_doc

_PREDICT_HEADING_RE = re.compile(r"^#{2,3}\s+توقّ?ع\s+النتيجة\b")
_CHALLENGE_HEADING_RE = re.compile(r"^#{2,3}\s+تحد")
_H1_OR_H2_RE = re.compile(r"^#{1,2}\s+")
_SAFETY_COMMENT_START_RE = re.compile(r"^(?://\s*SAFETY\s*:|///\s*#\s*Safety\b)", re.I)
_PUB_MOD_DECL_RE = re.compile(r"\bpub\s+mod\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_L20_DIR_PREFIX = "level-20-network-edge-and-protocols/"
_L20_QUIZ_SPOILER_FN_RE = re.compile(r"\bfn\s+(pick_p2c|allows_sys_subscription)\b")
_L20_SPACED_Q_VALID_RE = re.compile(
    r"(?:تُ?قبَل\s+المسافات(?:\s+الاختيارية)?\s+حول\s+(?:علامة\s+)?`?=`?|"
    r"المسافات(?:\s+الاختيارية)?\s+حول\s+`?;`?\s+و`?=`?\s+مسموح|"
    r"(?:optional\s+)?whitespace\s+around\s+`?=`?\s+(?:in\s+`?q=`?\s+)?is\s+(?:valid|allowed))",
    re.I,
)


def _allowed_safety_comment_lines(body_lines: List[str], comment_lines: Set[int]) -> Set[int]:
    """Return 1-based line numbers belonging to `// SAFETY:` or `/// # Safety` comment blocks."""
    allowed: Set[int] = set()
    in_safety_block = False
    for idx, raw in enumerate(body_lines, 1):
        stripped = raw.strip()
        if idx not in comment_lines:
            in_safety_block = False
            continue
        if _SAFETY_COMMENT_START_RE.match(stripped):
            allowed.add(idx)
            in_safety_block = True
        elif idx == 1 and any(stripped.startswith(pref) for pref in SKIP_COMMENT_PREFIXES):
            allowed.add(idx)
            in_safety_block = False
        elif in_safety_block and stripped.startswith("//"):
            allowed.add(idx)
        else:
            in_safety_block = False
    return allowed


def verify_predict_section_no_comment_spoilers(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject inline `//` spoiler comments in prediction prompt Rust blocks before `<details>`.

    Uses `lex_rust2024_via_audit` so `"//"` inside string literals is never flagged,
    and explicitly allows `// SAFETY:` / `/// # Safety` safety comment blocks.
    """
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    if not is_extended_teaching_markdown_path(rel):
        return
    lines = text.splitlines()
    prompt_lines: Set[int] = set()
    in_predict = False
    details_depth = 0
    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        if _PREDICT_HEADING_RE.match(s):
            in_predict = True
            details_depth = 0
        elif in_predict and _H1_OR_H2_RE.match(s):
            in_predict = False
            details_depth = 0
        if not in_predict:
            continue
        if DETAILS_OPEN_TAG_RE.search(s):
            details_depth += 1
        if details_depth == 0:
            prompt_lines.add(idx)
        if DETAILS_CLOSE_TAG_RE.search(s):
            details_depth = max(0, details_depth - 1)

    rel_posix = rel.as_posix()
    is_l20 = rel_posix.startswith(_L20_DIR_PREFIX)
    if is_l20:
        for idx, raw in enumerate(lines, 1):
            if _L20_SPACED_Q_VALID_RE.search(raw):
                errors.append(
                    f"{rel_posix}:{idx}: level20-rfc9110-qvalue lint: RFC 9110 §12.4.2 "
                    "(`weight = OWS \";\" OWS \"q=\" qvalue`) forbids whitespace around `=` in `q=`; "
                    "do not claim spaced `q =` syntax is valid"
                )

    if not prompt_lines:
        return

    for block in get_parsed_markdown_doc(file_path, text).code_blocks:
        if block.line_no not in prompt_lines:
            continue
        if is_rust_fence_info(block.info):
            if is_l20 or "//" in block.body or "/*" in block.body:
                lex = lex_rust2024_via_audit(block.body)
            else:
                continue
            if is_l20:
                for spoiler_m in _L20_QUIZ_SPOILER_FN_RE.finditer(lex.masked_code):
                    errors.append(
                        f"{rel_posix}:{block.line_no}: predict-spoiler lint: Level 20 prediction "
                        f"prompt must not leak starter exercise implementation `{spoiler_m.group(1)}`"
                    )
            if "//" not in block.body and "/*" not in block.body:
                continue
            comment_lines: Set[int] = set()
            for span in lex.comment_spans:
                comment_text = block.body[span.start : span.end]
                if comment_text.startswith("//") or comment_text.startswith("/*"):
                    line_no = block.body.count("\n", 0, span.start) + 1
                    comment_lines.add(line_no)
            if not comment_lines:
                continue
            body_lines = block.body.splitlines()
            allowed = _allowed_safety_comment_lines(body_lines, comment_lines)
            for inner_ln in sorted(comment_lines - allowed):
                errors.append(
                    f"{rel_posix}:{block.line_no + inner_ln}: predict-spoiler lint: "
                    "prediction prompt Rust block before `<details>` contains an inline comment "
                    "spoiler (`//` or `/* ... */`); remove the comment or move the explanation inside `<details>`"
                )
        else:
            for inner_ln, raw_ln in enumerate(block.body.splitlines(), 1):
                if re.search(r"(?:^|\s)(?://|/\*|#)", raw_ln):
                    errors.append(
                        f"{rel_posix}:{block.line_no + inner_ln}: predict-spoiler lint: "
                        "prediction prompt code block before `<details>` contains an inline comment "
                        "spoiler; remove the comment or move the explanation inside `<details>`"
                    )


def verify_no_duplicate_pub_mod_in_challenge_solution(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject duplicate `pub mod <name>` declarations inside the same challenge solution."""
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    if not is_extended_teaching_markdown_path(rel):
        return
    lines = text.splitlines()
    solution_group_by_line: Dict[int, int] = {}
    in_challenge = False
    details_depth = 0
    current_group = 0
    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        if _CHALLENGE_HEADING_RE.match(s):
            in_challenge = True
            details_depth = 0
        elif in_challenge and _H1_OR_H2_RE.match(s):
            in_challenge = False
            details_depth = 0
        if not in_challenge:
            continue
        if DETAILS_OPEN_TAG_RE.search(s):
            if details_depth == 0:
                current_group += 1
            details_depth += 1
        if details_depth > 0:
            solution_group_by_line[idx] = current_group
        if DETAILS_CLOSE_TAG_RE.search(s):
            details_depth = max(0, details_depth - 1)

    if not solution_group_by_line:
        return

    rel_posix = rel.as_posix()
    seen_by_group: Dict[int, Dict[str, int]] = {}
    for block in get_parsed_markdown_doc(file_path, text).code_blocks:
        grp = solution_group_by_line.get(block.line_no)
        if grp is None or not is_rust_fence_info(block.info):
            continue
        masked = lex_rust2024_via_audit(block.body).masked_code
        seen = seen_by_group.setdefault(grp, {})
        for m in _PUB_MOD_DECL_RE.finditer(masked):
            mod_name = m.group(1)
            abs_line = block.line_no + masked.count("\n", 0, m.start()) + 1
            prev_line = seen.get(mod_name)
            if prev_line is not None:
                errors.append(
                    f"{rel_posix}:{abs_line}: challenge-duplicate-pub-mod lint: "
                    f"duplicate `pub mod {mod_name}` in the same challenge solution section "
                    f"(first declared at line {prev_line})"
                )
            else:
                seen[mod_name] = abs_line
