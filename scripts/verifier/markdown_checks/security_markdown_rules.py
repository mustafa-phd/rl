"""Domain rule pack: Level 5 and Level 6 Markdown security snippet and prose guards."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Sequence

from verifier.core import (
    CodeBlock,
    DETAILS_CLOSE_TAG_RE,
    extract_all_fn_bodies,
    skip_balanced_delims,
)
from verifier.rust_audit import lex_rust2024_via_audit, strip_line_comments
from verifier.security_checks import is_vulnerable_demo_block
from verifier.snapshot import ParsedMarkdownDoc, get_parsed_markdown_doc, snapshot_rel_posix

_L05_03_REL = "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md"
_ROTATE_USED_CONTAINS_RE = re.compile(r"\bused\s*\.\s*contains\s*\(")
_ROTATE_CURRENT_CHECK_RE = re.compile(
    r"(?:\b[a-z_]\w*\s*!=\s*cur\b|\bcur\s*!=\s*[a-z_]\w*\b|\b[a-z_]\w*\s*==\s*cur\b)"
)
_INVALID_TOKEN_LIT_RE = re.compile(r'"invalid_token"')

_L05_TOWER_LESSONS = frozenset(
    {
        "level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md",
        "level-05-web-and-databases/advanced-hardening.md",
    }
)
_L05_DIR_PREFIX = "level-05-web-and-databases/"
_TIMEOUT_BUFFER_CONCURRENCY_PROSE_RE = re.compile(
    r"TimeoutLayer[^\n]{0,30}BufferLayer[^\n]{0,30}ConcurrencyLimitLayer"
)
_LOADSHED_CONCURRENCY_TIMEOUT_PROSE_RE = re.compile(
    r"LoadShedLayer[^\n]{0,30}ConcurrencyLimitLayer[^\n]{0,30}TimeoutLayer"
)
_UNBUFFERED_TIMEOUT_CONCURRENCY_CHAIN_RE = re.compile(
    r"\.\s*layer\s*\(\s*TimeoutLayer\s*::\s*new\s*\([^)]*\)\s*\)\s*\.\s*layer\s*\(\s*ConcurrencyLimitLayer\s*::\s*new\b",
    re.S,
)
_INNER_TIMEOUT_ALWAYS_BUG_RE = re.compile(
    r"(?:TimeoutLayer[^\n]{0,40}ConcurrencyLimitLayer[^\n]{0,40}(?:دائمًا\s+خطأ|خطأ\s+دائمًا|always\s+a\s+bug))",
    re.IGNORECASE,
)

_LEVEL_05_DIR = "level-05-web-and-databases"
_L05_BLACK_BOX_FILES = frozenset(
    {
        "advanced-hardening.md",
        "03-auth-oauth2-oidc-jwt-paseto.md",
    }
)
_PLAINTEXT_SHA256_FORMAT_RE = re.compile(r'format!\s*\(\s*"sha256:[^"]*"')
_UNAUTH_PRIMARY_CTOR_RE = re.compile(
    r"\bpub(?:\s*\([^)]*\))?\s+fn\s+primary\s*(?:<[^>]*>)?\s*\([^)]*\)\s*->\s*(?:(?:Option|Result)\s*<\s*)?Session\s*<\s*Primary\s*>"
)
_PORT_PARSE_RE = re.compile(r"(?:\.parse\b|\bu16\s*::\s*from_str\b|::\s*from_str\b)")
_BASH_LOANWORD_RE = re.compile(r"(?:كوكي|بكوكي|الكاش)")
_CALLER_SUPPLIED_EXPECTED_RE = re.compile(
    r"\bfn\s+(?:verify_and_rotate|verify_otp|verify_token)\s*\([^)]*\bexpected\s*:"
)
_RAW_ROLE_CAN_READ_RE = re.compile(r"\bfn\s+can_read\s*\([^)]*\brole\s*:\s*Role\b")
_RAW_UID_APPROVE_RE = re.compile(r"\bfn\s+approve\s*\([^)]*\buid\s*:\s*u32\b")
_DIGEST_VAR_PAT = (
    r"(?:stored(?:_hash|_digest)?|expected(?:_hash|_digest)?|actual(?:_hash|_digest)?|"
    r"ch|nh|cur_hash|next_hash|computed(?:_hash|_digest)?|candidate(?:_hash|_digest)?|digest)"
)
_PLAIN_NE_TOKEN_CHECK_RE = re.compile(
    rf"\b{_DIGEST_VAR_PAT}\s*(?:!=|==)\s*{_DIGEST_VAR_PAT}\b"
)
_BLACK_BOX_CALL_RE = re.compile(r"\bblack_box\s*\(")
_BLACK_BOX_CT_OP_RE = re.compile(r"(?:\^|==|!=|\bct_eq\s*\()")
_STRING_LITERAL_RE = re.compile(r'r#*"[^"]*"#*|"(?:\\.|[^"\\])*"')
_LOCAL_HEADING_BOUNDARY_RE = re.compile(r"^\s{0,3}#{1,6}\s+")
_DETAILS_OPEN_RE = re.compile(r"<\s*details\b", re.I)

_L06_02B_DELETE_SAFE_RE = re.compile(r"\bfn\s+delete_deployment_safe\s*(?:<[^>]*>)?\s*\(")
_L06_02B_AUTH_EXPORT_RE = re.compile(r"\bfn\s+authorize_export\s*(?:<[^>]*>)?\s*\(")
_L06_02B_BOOL_PARAM_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\s*:\s*bool\b")
_L06_02B_CAN_VIEW_RE = re.compile(r"\bfn\s+can_view_object\b")
_L06_02B_LOOP_HEADER_RE = re.compile(r"\b(?:while|loop|for)\b")
_L06_02B_DEPTH_CHECK_RE = re.compile(r"\bdepth\s*>=\s*max_depth\b")
_L06_02B_VISITED_CHECK_RE = re.compile(r"\b(?:visited[A-Za-z0-9_]*|reachable_subjects)\s*\.\s*contains\s*\(")
_L06_02B_RAW_HEADER_LOOKUP_RE = re.compile(
    r'(?:"x-role"|\bheaders\s*\.\s*get\s*\(|\bHeaderMap\b)', re.I
)
_IF_PLAIN_IDENT_CMP_RE = re.compile(
    r"\bif\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:==|!=)\s*([A-Za-z_][A-Za-z0-9_]*)\b"
)

_EMPTY_H2_RE = re.compile(r"^##\s*$")
_STALE_CONCURRENCY_LIMIT_RE = re.compile(r"(?<!Global)\bConcurrencyLimitLayer\b")
_STALE_27_EXERCISES_RE = re.compile(
    r"(?:\b27\b[^\n]{0,30}(?:تمرين|تمارين|\bexercises?\b)|(?:تمرين|تمارين|\bexercises?\b)[^\n]{0,30}\b27\b)",
    re.IGNORECASE,
)
_PEPPER_MIN_LEN_RE = re.compile(r"\bpepper_key\s*\.\s*len\s*\(\s*\)\s*(?:<\s*32|>=\s*32)")
_USER_ID_ZERO_RE = re.compile(r"\buser_id\s*==\s*0\b|\b0\s*==\s*user_id\b|\bNonZeroU64\b")
_CHECK_ACTION_CONTEXT_FN_START_RE = re.compile(r"\bfn\s+check_action_context\b")
_BOOL_REF_PREFIX = r"&\s*(?:'(?:[A-Za-z_]\w*|_)\s+)?(?:mut\s+)?"
_ACTION_CONTEXT_BOOL_PARAM_RE = re.compile(
    rf":\s*(?:{_BOOL_REF_PREFIX})*(?:(?:(?:core|std)::option::)?Option\s*<\s*(?:{_BOOL_REF_PREFIX})*bool\s*>|bool\b)"
)


def verify_level05_03_refresh_token_rotation_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject refresh-token rotation snippets accepting forged tokens without checking `p != cur`."""
    if "used.contains" not in text and "rotate" not in text:
        return
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.rust_blocks:
        if is_vulnerable_demo_block(block):
            continue
        code = strip_line_comments(block.body)
        if not (
            _ROTATE_USED_CONTAINS_RE.search(code)
            and '"rotated"' in code
            and ("cur" in code or rel == _L05_03_REL)
        ):
            continue
        if not (_ROTATE_CURRENT_CHECK_RE.search(code) and _INVALID_TOKEN_LIT_RE.search(code)):
            errors.append(
                f"{rel}:{block.line_no}: level05-refresh-rotation lint: refresh-token rotation "
                "must reject forged tokens with an explicit `p != cur` guard returning "
                '`"invalid_token"` before rotating `cur`'
            )


def verify_level05_tower_middleware_ordering(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Guard Level 5 Tower middleware ordering patterns."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    if not rel.startswith(_L05_DIR_PREFIX):
        return
    if rel in _L05_TOWER_LESSONS:
        if not _TIMEOUT_BUFFER_CONCURRENCY_PROSE_RE.search(text):
            errors.append(
                f"{rel}:1: level05-tower-middleware lint: missing canonical bounded-queue "
                "pattern `TimeoutLayer -> BufferLayer -> ConcurrencyLimitLayer`"
            )
        if not _LOADSHED_CONCURRENCY_TIMEOUT_PROSE_RE.search(text):
            errors.append(
                f"{rel}:1: level05-tower-middleware lint: missing canonical load-shedding "
                "pattern `LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer`"
            )
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for line_no, line in parsed.non_fenced_lines:
        if _INNER_TIMEOUT_ALWAYS_BUG_RE.search(line) and "LoadShedLayer" not in line:
            errors.append(
                f"{rel}:{line_no}: level05-tower-middleware lint: inner `TimeoutLayer` is valid "
                "under `LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer`; do not claim it "
                "is always a bug"
            )
    for block in parsed.rust_blocks:
        if is_vulnerable_demo_block(block):
            continue
        code = strip_line_comments(block.body)
        if _UNBUFFERED_TIMEOUT_CONCURRENCY_CHAIN_RE.search(code):
            errors.append(
                f"{rel}:{block.line_no}: level05-tower-middleware lint: direct "
                "`.layer(TimeoutLayer::new(...)).layer(ConcurrencyLimitLayer::new(...))` without "
                "an intervening `BufferLayer` leaves permit waiting untimed"
            )


def has_local_black_box_disclaimer(text: str, block: CodeBlock) -> bool:
    """Return True if `block` has a local non-cryptographic `subtle::ConstantTimeEq` disclaimer."""
    lines = text.splitlines()
    n = len(lines)
    start_idx = max(0, block.line_no - 1)
    end_idx = min(n, block.end_line)
    before: List[str] = []
    for idx in range(start_idx - 1, max(-1, start_idx - 19), -1):
        ln = lines[idx]
        if DETAILS_CLOSE_TAG_RE.search(ln) or _LOCAL_HEADING_BOUNDARY_RE.match(ln):
            break
        before.append(ln)
        if _DETAILS_OPEN_RE.search(ln):
            break
    after: List[str] = []
    for idx in range(end_idx, min(n, end_idx + 18)):
        ln = lines[idx]
        if _DETAILS_OPEN_RE.search(ln) or _LOCAL_HEADING_BOUNDARY_RE.match(ln):
            break
        after.append(ln)
        if DETAILS_CLOSE_TAG_RE.search(ln):
            break
    local_ctx = "\n".join(reversed(before)) + "\n" + block.body + "\n" + "\n".join(after)
    if "subtle::ConstantTimeEq" in local_ctx:
        return True
    if "subtle::Choice" in local_ctx and "subtle::ConstantTimeEq" in text:
        return True
    return False


def _has_black_box_ct_expr(code: str) -> bool:
    n = len(code)
    for m in _BLACK_BOX_CALL_RE.finditer(code):
        depth, pos = 1, m.end()
        while pos < n and depth > 0:
            if code[pos] == "(":
                depth += 1
            elif code[pos] == ")":
                depth -= 1
            pos += 1
        if _BLACK_BOX_CT_OP_RE.search(code[m.end() : max(m.end(), pos - 1)]):
            return True
    return False


def is_l05_black_box_target(rel: pathlib.PurePath) -> bool:
    """Return True if `rel` is one of the Level 5 files requiring `black_box` disclaimers."""
    return len(rel.parts) == 2 and rel.parts[0] == _LEVEL_05_DIR and rel.name in _L05_BLACK_BOX_FILES


def verify_l05_black_box_disclaimer(
    rel_posix: str,
    text: str,
    rust_blocks: Sequence[CodeBlock],
    errors: List[str],
) -> None:
    """Ensure every Level 5 `black_box` comparison block has a local `subtle::ConstantTimeEq` disclaimer."""
    for block in rust_blocks:
        if "black_box(" in strip_line_comments(block.body) and not has_local_black_box_disclaimer(text, block):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`std::hint::black_box` comparison requires an explicit local non-cryptographic "
                "disclaimer pointing to `subtle::ConstantTimeEq`"
            )


def _has_crammed_multi_close_braces(code: str) -> bool:
    for line in code.splitlines():
        stripped = _STRING_LITERAL_RE.sub('""', line)
        if "} }" in stripped and stripped.count("}") > stripped.count("{"):
            return True
    return False


def _extract_balanced_parens(code: str, open_paren_end: int) -> str:
    depth, pos, n = 1, open_paren_end, len(code)
    while pos < n and depth > 0:
        depth += 1 if code[pos] == "(" else (-1 if code[pos] == ")" else 0)
        pos += 1
    return code[open_paren_end : max(open_paren_end, pos - 1)]


def verify_l06_02b_policy_and_rebac(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    has_headings: bool,
    errors: List[str],
) -> None:
    """Enforce Level 6.2b `delete_deployment_safe`, `authorize_export`, and ReBAC BFS invariants."""
    found_delete_safe = found_can_view = found_auth_export = False
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        masked = lex_rust2024_via_audit(block.body).masked_code
        del_matches = list(_L06_02B_DELETE_SAFE_RE.finditer(masked))
        if del_matches:
            found_delete_safe = True
            for m_del in del_matches:
                if "VerifiedPrincipal" not in _extract_balanced_parens(masked, m_del.end()):
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        "`delete_deployment_safe` must require `VerifiedPrincipal` in its parameter list"
                    )
            for body in extract_all_fn_bodies(code, "delete_deployment_safe"):
                if _L06_02B_RAW_HEADER_LOOKUP_RE.search(body):
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        "`delete_deployment_safe` must not authorize via raw header lookup (`x-role`/`headers.get`); "
                        "extract a cryptographically verified `VerifiedPrincipal`"
                    )
        for m_exp in _L06_02B_AUTH_EXPORT_RE.finditer(masked):
            found_auth_export = True
            if _L06_02B_BOOL_PARAM_RE.search(_extract_balanced_parens(masked, m_exp.end())):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`authorize_export` must use typed domain enums/structs rather than raw `bool` parameters"
                )
        if _L06_02B_CAN_VIEW_RE.search(masked):
            found_can_view = True
            for body in extract_all_fn_bodies(masked, "can_view_object"):
                depth_matches = list(_L06_02B_DEPTH_CHECK_RE.finditer(body))
                if not depth_matches:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        "`can_view_object` must enforce `depth >= max_depth` bound"
                    )
                    continue
                for dm in depth_matches:
                    loop_matches = list(_L06_02B_LOOP_HEADER_RE.finditer(body, 0, dm.start()))
                    loop_start = loop_matches[-1].start() if loop_matches else 0
                    if not _L06_02B_VISITED_CHECK_RE.search(body[loop_start : dm.start()]):
                        errors.append(
                            f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                            "`can_view_object` must check `visited`/`reachable_subjects.contains(...)` "
                            "before `depth >= max_depth` so cyclic edges do not trigger false `DepthLimitExceeded`"
                        )
                        break
    if has_headings and not found_delete_safe:
        errors.append(f"{rel_posix}:1: level06-snippet-security lint: missing hardened `delete_deployment_safe` snippet")
    if has_headings and not found_can_view:
        errors.append(f"{rel_posix}:1: level06-snippet-security lint: missing hardened `can_view_object` ReBAC BFS snippet")
    if has_headings and not found_auth_export:
        errors.append(f"{rel_posix}:1: level06-snippet-security lint: missing typed `authorize_export` snippet")


def verify_l06_wave10a_guards(
    rel_posix: str,
    file_path: pathlib.Path,
    text: str,
    rust_blocks: Sequence[CodeBlock],
    errors: List[str],
    *,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce permanent Level 6 auth/security snippet anti-regression guards."""
    has_siphash_disclaimer = "SipHash" in text and ("SHA-256" in text or "HMAC-SHA256" in text)
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.code_blocks:
        if block.info.strip().lower() in ("bash", "sh", "shell") and _BASH_LOANWORD_RE.search(block.body):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "bash snippet contains Arabic loanword (`كوكي`/`بكوكي`/`الكاش`); "
                "use `ملف تعريف الارتباط` or `الذاكرة المخبأة`"
            )
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if _PLAINTEXT_SHA256_FORMAT_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "must not simulate cryptographic hashing with plaintext `format!(\"sha256:...\")`"
            )
        if _UNAUTH_PRIMARY_CTOR_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`Session<Primary>` must not expose an unauthenticated `pub fn primary(...)` constructor"
            )
        if _CALLER_SUPPLIED_EXPECTED_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "auth verification function must not accept caller-supplied `expected` secret parameter"
            )
        if "black_box(" in code and not has_local_black_box_disclaimer(text, block):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`std::hint::black_box` comparison requires an explicit local non-cryptographic "
                "disclaimer pointing to `subtle::ConstantTimeEq`"
            )
        if ".hash_one(" in code and not has_siphash_disclaimer:
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`.hash_one(...)` token hashing requires an explicit SipHash non-cryptographic "
                "disclaimer pointing to `SHA-256`/`HMAC-SHA256`"
            )
        if _has_crammed_multi_close_braces(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "positive Rust snippet must not cram multiple closing braces (`} }`) onto one line"
            )
        if _RAW_ROLE_CAN_READ_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`can_read` must accept sealed `&ActorContext` rather than raw `role: Role`"
            )
        if "HardenedRelease" in code and _RAW_UID_APPROVE_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`HardenedRelease::approve` must require sealed `NonRootContainer` rather than raw `uid: u32`"
            )
        if re.search(r"\bfn\s+parse_authority\b", code) and _PORT_PARSE_RE.search(code):
            masked_block = lex_rust2024_via_audit(block.body).masked_code
            for pa_body in extract_all_fn_bodies(masked_block, "parse_authority"):
                parse_m = _PORT_PARSE_RE.search(pa_body)
                if parse_m is None:
                    continue
                digit_pos = pa_body.find("is_ascii_digit")
                if digit_pos == -1 or digit_pos > parse_m.start():
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        "`parse_authority` must validate `is_ascii_digit()` before `.parse()` / `from_str()` to reject `+443`"
                    )
                    break
        if re.search(r"\bfn\s+(?:rot|rotate_or_revoke)\b", code):
            masked_rot = lex_rust2024_via_audit(block.body).masked_code
            for fn_name in ("rot", "rotate_or_revoke"):
                for fn_body in extract_all_fn_bodies(masked_rot, fn_name):
                    has_ct_rot = (
                        _has_black_box_ct_expr(fn_body)
                        or "subtle::ConstantTimeEq" in fn_body
                        or "ConstantTimeEq" in fn_body
                        or "ct_eq(" in fn_body
                    )
                    has_plain_cmp = bool(_PLAIN_NE_TOKEN_CHECK_RE.search(fn_body)) or any(
                        m.group(1) not in ("owner_id", "user_id", "uid")
                        and m.group(2) not in ("owner_id", "user_id", "uid", "true", "false")
                        for m in _IF_PLAIN_IDENT_CMP_RE.finditer(fn_body)
                    )
                    needs_ct_check = has_plain_cmp or bool(
                        re.search(r"(?:==|!=|\.eq\s*\(|\.cmp\s*\(|\bstored\b|\bexpected\b|\bvalidator\b|\bmatch\b)", fn_body)
                    )
                    if has_plain_cmp or (needs_ct_check and not has_ct_rot):
                        errors.append(
                            f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                            f"`{fn_name}` must compare token digests with `subtle::ConstantTimeEq`, `ct_eq(`, "
                            "or `std::hint::black_box` rather than plain `==`/`!=`"
                        )
                        break


def _iter_check_action_context_params(masked_code: str) -> List[str]:
    params_list: List[str] = []
    n = len(masked_code)
    for match in _CHECK_ACTION_CONTEXT_FN_START_RE.finditer(masked_code):
        pos, angle_depth, open_paren = match.end(), 0, None
        while pos < n:
            ch = masked_code[pos]
            if ch == "<":
                angle_depth += 1
            elif ch == ">" and angle_depth > 0:
                if pos == 0 or masked_code[pos - 1] != "-":
                    angle_depth -= 1
            elif angle_depth == 0:
                if ch == "(":
                    open_paren = pos
                    break
                if ch in "{;":
                    break
            pos += 1
        if open_paren is None:
            continue
        close_after = skip_balanced_delims(masked_code, open_paren, "(", ")")
        if close_after is not None:
            params_list.append(masked_code[open_paren + 1 : close_after - 1])
    return params_list


def verify_l06_wave36_guards(
    rel_name: str,
    rel_posix: str,
    text: str,
    rust_blocks: Sequence[CodeBlock],
    errors: List[str],
    *,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce Level 6 lesson/README spacing, heading, exercise-count, and snippet security guards."""
    parsed = doc if doc is not None else get_parsed_markdown_doc(pathlib.Path(rel_posix), text)
    lines = parsed.lines
    for block in parsed.code_blocks:
        prev_idx = block.line_no - 2
        if 0 <= prev_idx < len(lines) and lines[prev_idx].strip().endswith("</summary>"):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "insert a blank line between `</summary>` and opening fenced code blocks so CommonMark/GFM renders the code fence"
            )
    if parsed.unclosed_fence_start is not None:
        prev_idx = parsed.unclosed_fence_start - 2
        if 0 <= prev_idx < len(lines) and lines[prev_idx].strip().endswith("</summary>"):
            errors.append(
                f"{rel_posix}:{parsed.unclosed_fence_start}: level06-snippet-security lint: "
                "insert a blank line between `</summary>` and opening fenced code blocks so CommonMark/GFM renders the code fence"
            )

    for line_no, line in parsed.non_fenced_lines:
        stripped = line.lstrip()
        if rel_name != "README.md" and _EMPTY_H2_RE.match(stripped):
            errors.append(
                f"{rel_posix}:{line_no}: level06-snippet-security lint: "
                "empty `##` heading is forbidden in Level 6 lessons"
            )
        if rel_name in ("README.md", "07-owasp-2020-2026-matrix-and-rust-defenses.md") and _STALE_27_EXERCISES_RE.search(line):
            errors.append(
                f"{rel_posix}:{line_no}: level06-snippet-security lint: "
                "stale `27` exercise count; `ex-06-web-security` defines 30 exercises"
            )
        if rel_name in (
            "06-infrastructure-dos-and-patch-bypass.md",
            "07-owasp-2020-2026-matrix-and-rust-defenses.md",
        ):
            if _STALE_CONCURRENCY_LIMIT_RE.search(line) and "GlobalConcurrencyLimitLayer" not in line:
                errors.append(
                    f"{rel_posix}:{line_no}: level06-snippet-security lint: "
                    "use `GlobalConcurrencyLimitLayer` instead of per-service `ConcurrencyLimitLayer`"
                )

    if rel_name == "README.md":
        return

    for block in rust_blocks:
        code = lex_rust2024_via_audit(block.body).masked_code
        if rel_name == "05c-routing-webhooks-and-graphql-security.md":
            for body in extract_all_fn_bodies(code, "decode_percent_once"):
                if "u8::from_str_radix" in body and "is_ascii_hexdigit()" not in body:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        "`decode_percent_once` must validate hex digits with `is_ascii_hexdigit()` before `u8::from_str_radix`"
                    )
        elif rel_name == "01b-passkeys-argon2id-and-mfa-hardening.md":
            for body in extract_all_fn_bodies(code, "hash_password_argon2id"):
                if ".expect(" in body:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        "`hash_password_argon2id` must return `Result` instead of panicking with `.expect(...)`"
                    )
                if not _PEPPER_MIN_LEN_RE.search(body):
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        "`hash_password_argon2id` must reject `pepper_key.len() < 32`"
                    )
        elif rel_name == "02b-rbac-abac-rebac-and-policy-engines.md":
            for params in _iter_check_action_context_params(code):
                if _ACTION_CONTEXT_BOOL_PARAM_RE.search(params):
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        "`check_action_context` must use typed domain enums (`MfaVerification`, `MaintenanceWindow`) instead of raw `bool` parameters"
                    )
            if "FromRequestParts" in code:
                for body in extract_all_fn_bodies(code, "from_request_parts"):
                    if "user_id" in body and not _USER_ID_ZERO_RE.search(body):
                        errors.append(
                            f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                            "`FromRequestParts` for `VerifiedPrincipal` must reject `user_id == 0`"
                        )
        elif rel_name in (
            "06-infrastructure-dos-and-patch-bypass.md",
            "07-owasp-2020-2026-matrix-and-rust-defenses.md",
        ):
            if _STALE_CONCURRENCY_LIMIT_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "use `GlobalConcurrencyLimitLayer` instead of per-service `ConcurrencyLimitLayer`"
                )
