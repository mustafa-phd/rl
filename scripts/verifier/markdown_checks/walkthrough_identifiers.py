"""Walkthrough-identifier parity check across all lesson step-by-step walkthroughs."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Set, Tuple
from verifier.core import (
    CodeBlock, INLINE_CODE_RE, extract_fenced_blocks, is_non_core_teaching_h2,
    strip_fenced_blocks_for_links,
    BACKTICK_SLUG_RE, EXACT_ERROR_CODE_RE, NUMBERED_LIST_LINE_RE, RUST_IDENT_CAPTURE_RE,
)
from verifier.parsers import is_rust_fence_info
from verifier.snapshot import get_active_snapshot, is_course_lesson_path, snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix

from .walkthrough_extra_checks import (
    check_walkthrough_assertion_claim_parity, check_walkthrough_binding_and_assertion_parity,
    check_walkthrough_print_claim_parity, verify_challenge_solution_parity,
    verify_no_duplicate_walkthrough_headings,
)
from .walkthrough_intro_and_single_word import (
    check_single_word_walkthrough_ident_parity,
    verify_intro_paragraph_symbol_parity,
)


_WALKTHROUGH_HEADING_RE = re.compile(
    r"^\*\*(?:شرح\s+(?:الكود\s+)?خطوةً?\s+بخطوة|ما\s+يحدث\s+خطوةً?\s+خطوة|خطوةً?\s+بخطوة)\s*:\*\*"
)


_COMPANION_PATH_RE = re.compile(r"(?:\.\./)?((?:examples|exercises)/[A-Za-z0-9_./-]+)")
_QUALIFIED_PATH_SPAN_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+(?:\([^)]*\))?$"
)
_SNAKE_IDENT_SPAN_RE = re.compile(r"^[a-z][a-z0-9]*_[a-z0-9_]+(?:\([^)]*\))?$")
_SELF_FIELD_SPAN_RE = re.compile(r"^self\.([a-z_][a-z0-9_]*|\d+)$")
_BARE_CALL_SPAN_RE = re.compile(r"^([a-z][a-z0-9_]*)\(([^)]*)\)$")
_MACRO_CALL_SPAN_RE = re.compile(r"^(println|eprintln|assert_eq|assert_ne|assert)!$")
_PASCAL_TYPE_SPAN_RE = re.compile(r"^[A-Z][a-z0-9]+[A-Z][A-Za-z0-9]*$")
_LOCAL_METHOD_CALL_NAMES: frozenset[str] = frozenset({"as_str"})
_IGNORED_PASCAL_WALKTHROUGH_TERMS: frozenset[str] = frozenset(
    {
        "BigEndian", "LittleEndian", "CamelCase", "PascalCase", "SnakeCase",
        "JavaScript", "TypeScript", "GraphQL", "WebSocket", "WebAuthn",
        "PostgreSQL", "OpenTelemetry", "CycloneDX", "HashDoS", "DataLoader",
        "SipHash", "StackCanary", "ShadowStack", "RootDir", "ParentDir",
        "CanonicalSubjectId", "ClientKeyShare",
        "PartiallyEnforced", "O4B", "ZeroCopy", "UseAfterFree", "DoubleFree",
        "TypeState", "Typestate", "NewType", "Newtype", "FastPath", "HotPath",
        "ColdPath", "ReadOnly", "WriteOnly", "FailClosed", "FailOpen",
        "MutexGuard", "AppendEntries", "NoCache", "CertificateVerify",
        "SigningKey", "DomainHmacVerifier", "ZeroizeOnDrop", "QinQ",
        "BuildPolicy", "FrameDecoder", "HwCell",
    }
)
_IGNORED_CALL_HELPER_NAMES: frozenset[str] = frozenset({"advance", "skip"})
_RECEIVER_CALL_SPAN_RE = re.compile(r"^([a-z][a-z0-9_]*)\.([a-z][a-z0-9_]*)\((.*)\)$")
_UPPER_CONST_SPAN_RE = re.compile(r"^[A-Z][A-Z0-9]*_[A-Z0-9_]+$")
_ARITH_HELPER_IDENTS: frozenset[str] = frozenset(
    {"checked_add", "checked_sub", "saturating_add", "saturating_sub"}
)
_QUOTED_ERROR_LITERAL_RE = re.compile(r'^"([a-z][a-z0-9_-]*[a-z0-9])"$')
_ERR_QUOTED_ERROR_LITERAL_RE = re.compile(r'^Err\(\s*"([a-z][a-z0-9_ -]*[a-z0-9])"\s*\)$')
_STR_ERROR_RESULT_RE = re.compile(r'(?:Err|ok_or|ok_or_else|map_err)\s*\([^)]*"')
_EXAMPLE_PREFIX_RE = re.compile(r"(?:مثل|كـ|e\.g\.)\s*:?\s*$")
_EXPLICIT_COMPANION_REF_RE = re.compile(
    r"(?:examples/|exercises/|\.rs\b|في\s+التنفيذ\s+الكامل|الحزمة\s+المرافقة|في\s+الملحق)"
)
_IGNORED_PROTOCOL_CONSTS: frozenset[str] = frozenset({
    "PT_LOAD", "ET_REL", "SHN_XINDEX", "PN_XNUM", "MAX_PAYLOAD", "DEFAULT_MAX_MESSAGES",
    "MAX_TLV_RECORDS", "FFI_ERR_NULL", "FFI_ERR_PANIC", "SECCOMP_FILTER_FLAG_TSYNC",
    "SECCOMP_RET_LOG", "KILL_PROCESS", "PTR_TO_PACKET", "XDP_DROP", "XDP_PASS",
    "RUST_BACKTRACE", "RUST_LOG", "RUST_LIB_BACKTRACE",
})
_FILE_EXT_RE = re.compile(r"\.(?:rs|toml|c|h|md|sh|yml|yaml|json|txt|py|sql|html|css|js|ts|so|a|o)$", re.I)


_STD_OR_EXTERNAL_PATH_ROOTS: frozenset[str] = frozenset(
    {
        "std", "core", "alloc", "proc_macro", "ptr", "fmt", "mem", "ops", "cmp",
        "sync", "thread", "time", "io", "fs", "net", "env", "ffi", "os", "pin",
        "marker", "cell", "hint", "slice", "str", "iter", "convert", "future",
        "task", "Option", "Result", "Vec", "String", "Box", "Arc", "Rc", "Cell",
        "RefCell", "Mutex", "RwLock", "OnceLock", "LazyLock", "Pin", "Poll",
        "ManuallyDrop", "MaybeUninit", "UnsafeCell", "NonNull", "Error", "Cow",
        "Duration", "Instant", "SystemTime", "HashMap", "HashSet", "BTreeMap",
        "BTreeSet", "VecDeque", "Ordering", "AtomicBool", "AtomicU8", "AtomicU16",
        "AtomicU32", "AtomicU64", "AtomicUsize",
        "u8", "u16", "u32", "u64", "u128", "usize",
        "i8", "i16", "i32", "i64", "i128", "isize", "f32", "f64", "bool", "char",
        "tokio", "bytes", "subtle", "kani", "verus", "creusot", "loom", "proptest",
        "axum", "tower", "tower_http", "hyper", "reqwest", "sqlx", "diesel",
        "tonic", "prost", "rayon", "crossbeam", "parking_lot", "futures",
        "tracing", "anyhow", "thiserror", "clap", "rand", "sha2", "hmac", "argon2",
        "serde", "zeroize", "heapless", "critical_section", "embedded_hal",
        "aya", "aya_ebpf", "seccompiler", "landlock", "cap_std", "rustix",
    }
)


_IGNORED_WALKTHROUGH_IDENTS: frozenset[str] = frozenset(
    {
        # Rust keywords, primitive types, prelude & stdlib items
        "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else",
        "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop",
        "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self", "static",
        "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while",
        "bool", "char", "str", "usize", "isize", "u8", "u16", "u32", "u64", "u128",
        "i8", "i16", "i32", "i64", "i128", "f32", "f64",
        "Option", "Result", "Some", "None", "Ok", "Err", "String", "Vec", "Box",
        "Arc", "Rc", "Cell", "RefCell", "Mutex", "RwLock", "OnceLock", "LazyLock",
        "Pin", "PhantomData", "NonNull", "NonZero", "NonZeroU8", "NonZeroU16",
        "NonZeroU32", "NonZeroU64", "NonZeroUsize", "Drop", "Copy", "Clone",
        "Default", "Debug", "Display", "From", "Into", "TryFrom", "TryInto",
        "FromStr", "AsRef", "AsMut", "Deref", "DerefMut", "Ord", "PartialOrd",
        "Eq", "PartialEq", "Hash", "Send", "Sync", "Unpin", "Sized", "Fn", "FnMut",
        "FnOnce", "Iterator", "IntoIterator", "Future", "Read", "Write", "Error",
        # Common stdlib methods, lints, compiler features & OS/arch/protocol terms
        "drop", "clone", "unwrap", "expect", "unwrap_or_default", "is_some", "is_none",
        "is_ok", "is_err", "to_string", "into_iter", "iter", "iter_mut", "as_ref",
        "as_bytes", "as_str", "as_slice", "as_ptr", "as_mut_ptr", "from_utf8",
        "from_be_bytes", "from_le_bytes", "from_ne_bytes", "to_be_bytes", "to_le_bytes",
        "wrapping_add", "wrapping_sub", "black_box", "read_volatile", "write_volatile",
        "is_power_of_two", "spawn_blocking", "trim_end_matches", "compare_exchange",
        "set_read_timeout",
        "catch_unwind", "align_offset", "compiler_fence", "size_of", "align_of",
        "size_of_val", "align_of_val", "panic_hook", "c_char", "x86_64", "aarch64",
        "no_std", "no_mangle", "no_main", "dead_code", "non_exhaustive", "must_use",
        "generic_const_exprs", "unexpected_cfgs", "unsafe_op_in_unsafe_fn",
        "static_mut_refs", "prop_assert_eq", "rt_sigreturn", "handled_access_fs",
        "e_machine", "at_hash", "c_hash", "commit_index",
        "dma_wmb", "dma_rmb", "dma_alloc_coherent", "panic_bounds_check",
        # Conceptual / security / HTTP / OAuth snake_case terms
        "cargo_test", "cargo_run", "cargo_clippy", "cargo_miri", "cargo_asm",
        "snake_case", "camel_case", "zero_copy", "use_after_free", "double_free",
        "out_of_bounds", "null_ptr", "data_race", "race_condition", "stack_overflow",
        "heap_overflow", "buffer_overflow", "integer_overflow", "time_of_check",
        "time_of_use", "constant_time", "side_channel", "timing_attack", "sql_injection",
        "command_injection", "path_traversal", "open_redirect", "rate_limit",
        "access_token", "refresh_token", "id_token", "client_id", "client_secret",
        "redirect_uri", "grant_type", "response_type", "code_verifier", "code_challenge",
        "user_id", "tenant_id", "session_id", "request_id", "trace_id", "span_id",
        "api_key", "key_id", "content_type", "content_length", "transfer_encoding",
        "set_cookie", "cache_control", "strict_transport_security", "max_age",
        "http_only", "same_site", "run_as_non_root", "read_only_root_filesystem",
    }
)


def _extract_walkthrough_identifiers(span: str) -> List[str]:
    """Extract concrete Rust identifiers (qualified paths and snake_case symbols) from
    an inline backtick span in a step-by-step walkthrough."""
    s = span.strip()
    if not s or any(ch in s for ch in ('"', "'", "/", "?", "=", "-", " ", "\n", "{", "}", "[", "]")):
        return []
    if _FILE_EXT_RE.search(s):
        return []
    cleaned = re.sub(r"<[^>]*>", "", s.rstrip("?!;,."))
    is_qualified = bool(_QUALIFIED_PATH_SPAN_RE.match(cleaned))
    if not (is_qualified or _SNAKE_IDENT_SPAN_RE.match(cleaned)):
        return []
    no_args = re.sub(r"\([^)]*\)", "", cleaned)
    tokens = RUST_IDENT_CAPTURE_RE.findall(no_args)
    if is_qualified and tokens and tokens[0] in _STD_OR_EXTERNAL_PATH_ROOTS:
        return []
    out: List[str] = []
    for ident in tokens:
        if (
            len(ident) <= 1
            or ident in _IGNORED_WALKTHROUGH_IDENTS
            or EXACT_ERROR_CODE_RE.match(ident)
        ):
            continue
        if ident not in out:
            out.append(ident)
    return out


_COMPANION_IDENTS_CACHE: Dict[Tuple[int, pathlib.Path], Set[str]] = {}


def _read_rs_idents_cached(rs_file: pathlib.Path, snap_id: int) -> Set[str]:
    if snap_id:
        key = (snap_id, rs_file)
        cached = _COMPANION_IDENTS_CACHE.get(key)
        if cached is not None:
            return cached
        if len(_COMPANION_IDENTS_CACHE) > 4096:
            _COMPANION_IDENTS_CACHE.clear()
    try:
        idents = set(RUST_IDENT_CAPTURE_RE.findall(snapshot_read_text(rs_file)))
    except OSError:
        idents = set()
    if snap_id:
        _COMPANION_IDENTS_CACHE[(snap_id, rs_file)] = idents
    return idents


def _collect_lesson_companion_idents(
    text: str,
    repo_root: pathlib.Path,
) -> Set[str]:
    """Collect identifiers from companion `.rs` files or crate directories referenced in `text`."""
    snap = get_active_snapshot(repo_root)
    snap_id = id(snap) if snap is not None else 0
    idents: Set[str] = set()
    seen_targets: Set[pathlib.Path] = set()
    candidate_targets: List[pathlib.Path] = []
    for m in _COMPANION_PATH_RE.finditer(text):
        rel_str = m.group(1).rstrip(").,;:`'\"")
        candidate_targets.append(repo_root / rel_str)
    for m in BACKTICK_SLUG_RE.finditer(text):
        crate_dir = repo_root / "examples" / m.group(1)
        if crate_dir.is_dir():
            candidate_targets.append(crate_dir)
    for target in candidate_targets:
        if target in seen_targets:
            continue
        seen_targets.add(target)
        if target.is_file() and target.suffix == ".rs":
            idents.update(_read_rs_idents_cached(target, snap_id))
        elif target.is_dir():
            for rs_file in snapshot_iter_rs_files(target):
                idents.update(_read_rs_idents_cached(rs_file, snap_id))
    return idents


def _find_walkthrough_ranges(lines: List[str]) -> List[Tuple[int, int]]:
    """Return `(header_line_no, end_line_no_exclusive)` 1-indexed ranges for step-by-step walkthroughs."""
    ranges: List[Tuple[int, int]] = []
    i = 0
    n = len(lines)
    while i < n:
        if _WALKTHROUGH_HEADING_RE.match(lines[i].strip()):
            start_ln = i + 1
            j = i + 1
            while j < n:
                raw = lines[j]
                if not raw.strip():
                    j += 1
                    continue
                if NUMBERED_LIST_LINE_RE.match(raw):
                    j += 1
                    continue
                break
            if j > i + 1:
                ranges.append((start_ln, j + 1))
            i = j
        else:
            i += 1
    return ranges


def _check_call_and_receiver_local_parity(
    rel_posix: str,
    ln_no: int,
    raw: str,
    s: str,
    match_start: int,
    preceding_body: str,
    preceding_idents: Set[str],
    preceding_lower: Set[str],
    last_rust_idents: Set[str],
    wt_has_comp_ref: bool,
    is_level09: bool,
    errors: List[str],
) -> bool:
    """Check bare `fn(...)` and `recv.method(...)` walkthrough spans against preceding snippet."""
    m_call = _BARE_CALL_SPAN_RE.match(s)
    if m_call:
        fn_name, call_args = m_call.group(1), m_call.group(2).strip()
        is_sig_hint = "self" in call_args or "," in call_args or ":" in call_args
        check_local = fn_name in _LOCAL_METHOD_CALL_NAMES or (
            fn_name not in _IGNORED_WALKTHROUGH_IDENTS
            and fn_name not in _ARITH_HELPER_IDENTS
            and fn_name not in _IGNORED_CALL_HELPER_NAMES
            and fn_name != "main"
            and not is_sig_hint
        )
        if (
            check_local
            and not _EXAMPLE_PREFIX_RE.search(raw[:match_start])
            and not re.search(rf"\b{re.escape(fn_name)}\s*\(", preceding_body)
        ):
            errors.append(
                f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
                f"walkthrough cites `{s}` but `{fn_name}(...)` is neither defined nor called "
                "in the immediately preceding Rust snippet"
            )
        return True

    m_recv = _RECEIVER_CALL_SPAN_RE.match(s)
    if m_recv:
        recv, meth, args = m_recv.group(1), m_recv.group(2), m_recv.group(3)
        if (
            meth in _ARITH_HELPER_IDENTS
            and (is_level09 or not wt_has_comp_ref)
            and meth not in last_rust_idents
        ):
            errors.append(
                f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
                f"walkthrough cites `{s}` whose arithmetic method `{meth}` is absent from the "
                "immediately preceding Rust snippet"
            )
            return True
        if re.search(rf"\.\s*{re.escape(meth)}\s*\(", preceding_body):
            if (
                recv != "self"
                and recv not in _IGNORED_WALKTHROUGH_IDENTS
                and recv not in preceding_idents
                and recv not in preceding_lower
            ):
                errors.append(
                    f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
                    f"walkthrough cites `{s}` whose receiver `{recv}` is absent from the "
                    "immediately preceding Rust snippet"
                )
            for arg_tok in RUST_IDENT_CAPTURE_RE.findall(args):
                if (
                    len(arg_tok) >= 3
                    and arg_tok.islower()
                    and arg_tok not in _IGNORED_WALKTHROUGH_IDENTS
                    and arg_tok not in preceding_idents
                ):
                    errors.append(
                        f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
                        f"walkthrough cites `{s}` whose argument `{arg_tok}` is absent from the "
                        "immediately preceding Rust snippet"
                    )
        return True
    return False


def _check_preceding_snippet_local_parity(
    rel_posix: str, ln_no: int, raw: str, span: str, match_start: int,
    preceding_body: str, preceding_idents: Set[str], preceding_lower: Set[str],
    last_rust_body: str, last_rust_idents: Set[str], has_companion_ref: bool,
    wt_has_comp_ref: bool, is_level09: bool, errors: List[str],
) -> None:
    """Verify local `self.field`, `fn()`, `recv.method(...)`, `CONST`, arithmetic helpers,
    and quoted error literals directly against the immediately preceding Rust snippet."""
    s = span.strip()
    m_self = _SELF_FIELD_SPAN_RE.match(s)
    if m_self:
        field = m_self.group(1)
        has_self_field = bool(
            re.search(rf"\bself\s*\.\s*{re.escape(field)}\b", preceding_body)
            or re.search(rf"\b{re.escape(field)}\s*:", preceding_body)
        )
        if not has_self_field:
            errors.append(
                f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
                f"walkthrough references `self.{field}` which is absent from the "
                "immediately preceding Rust snippet"
            )
        return

    if has_companion_ref:
        return

    if (
        _MACRO_CALL_SPAN_RE.match(s)
        and not wt_has_comp_ref
        and not _EXAMPLE_PREFIX_RE.search(raw[:match_start])
        and s not in preceding_body
    ):
        errors.append(
            f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
            f"walkthrough cites `{s}` which is absent from the immediately preceding Rust snippet"
        )
        return

    if (
        _PASCAL_TYPE_SPAN_RE.match(s)
        and not wt_has_comp_ref
        and not _EXAMPLE_PREFIX_RE.search(raw[:match_start])
        and s not in _STD_OR_EXTERNAL_PATH_ROOTS
        and s not in _IGNORED_WALKTHROUGH_IDENTS
        and s not in _IGNORED_PASCAL_WALKTHROUGH_TERMS
        and s not in preceding_idents
        and re.search(r"\b(?:struct|enum|trait)\s+[A-Z]", preceding_body)
    ):
        errors.append(
            f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
            f"walkthrough references type `{s}` which is absent from the "
            "immediately preceding Rust snippet"
        )
        return

    m_qerr = _QUOTED_ERROR_LITERAL_RE.match(s) or (
        _ERR_QUOTED_ERROR_LITERAL_RE.match(s)
        if (is_level09 or "assert" in raw or "الاختبار" in raw or "يؤكد" in raw or "تؤكد" in raw)
        else None
    )
    if (
        m_qerr
        and _STR_ERROR_RESULT_RE.search(last_rust_body)
        and not _EXAMPLE_PREFIX_RE.search(raw[:match_start])
    ):
        lit = m_qerr.group(1)
        if f'"{lit}"' not in last_rust_body:
            errors.append(
                f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
                f'walkthrough cites quoted error literal `"{lit}"` which is absent from the '
                "immediately preceding Rust snippet"
            )
        return

    if _check_call_and_receiver_local_parity(
        rel_posix, ln_no, raw, s, match_start, preceding_body, preceding_idents,
        preceding_lower, last_rust_idents, wt_has_comp_ref, is_level09, errors,
    ):
        return

    if (
        _UPPER_CONST_SPAN_RE.match(s)
        and not wt_has_comp_ref
        and not _EXAMPLE_PREFIX_RE.search(raw[:match_start])
        and s not in _IGNORED_PROTOCOL_CONSTS
        and s not in preceding_idents
    ):
        errors.append(
            f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
            f"walkthrough references constant `{s}` which is absent from the "
            "immediately preceding Rust snippet"
        )


def _verify_core_h2_walkthrough_presence(
    rel_posix: str,
    text: str,
    total_lines: int,
    rust_blocks: List[CodeBlock],
    wt_ranges: List[Tuple[int, int]],
    errors: List[str],
) -> None:
    """Require every core H2 teaching section containing Rust code to include a Step 4 walkthrough."""
    h2_sections = [
        (ln, raw.strip())
        for ln, raw in strip_fenced_blocks_for_links(text)
        if raw.startswith("## ")
    ]
    first_rust_ln = rust_blocks[0].line_no if rust_blocks else None
    for idx, (h_ln, h_txt) in enumerate(h2_sections):
        next_ln = h2_sections[idx + 1][0] if idx + 1 < len(h2_sections) else total_lines + 1
        is_opening_section = first_rust_ln is not None and h_ln < first_rust_ln < next_ln
        if is_non_core_teaching_h2(h_txt, is_opening_section=is_opening_section):
            continue
        sec_rust = [b for b in rust_blocks if h_ln < b.line_no < next_ln]
        if not sec_rust:
            continue
        first_rust_ln = sec_rust[0].line_no
        has_wt = any(first_rust_ln < wt_start < next_ln for wt_start, _ in wt_ranges)
        if not has_wt:
            errors.append(
                f"{rel_posix}:{h_ln}: walkthrough-identifier-parity lint: core H2 section "
                f"`{h_txt}` contains Rust code (line {first_rust_ln}) but is missing a "
                "Step 4 walkthrough (`**ما يحدث خطوة خطوة:**` / `**شرح خطوةً بخطوة:**`)"
            )


def verify_walkthrough_identifier_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Flag backticked code identifiers in step-by-step walkthroughs absent from the
    preceding Rust snippet(s), lesson code blocks, or referenced companion `.rs` files."""
    rel = pathlib.PurePosixPath(snapshot_rel_posix(file_path, repo_root))
    if not is_course_lesson_path(rel):
        return

    rel_posix = rel.as_posix()
    lines = text.splitlines()
    blocks = extract_fenced_blocks(file_path, text)
    rust_blocks = [b for b in blocks if is_rust_fence_info(b.info)]
    if not rust_blocks:
        return

    wt_ranges = _find_walkthrough_ranges(lines)
    verify_no_duplicate_walkthrough_headings(rel_posix, wt_ranges, blocks, lines, errors)
    _verify_core_h2_walkthrough_presence(rel_posix, text, len(lines), rust_blocks, wt_ranges, errors)
    verify_challenge_solution_parity(
        file_path, rel_posix, lines, _STD_OR_EXTERNAL_PATH_ROOTS,
        _IGNORED_WALKTHROUGH_IDENTS, _IGNORED_PASCAL_WALKTHROUGH_TERMS,
        _EXPLICIT_COMPANION_REF_RE, errors,
    )
    lesson_code_idents: Set[str] = {
        tok for blk in blocks for tok in RUST_IDENT_CAPTURE_RE.findall(blk.body)
    }
    companion_idents = _collect_lesson_companion_idents(text, repo_root)
    lesson_and_companion_idents = lesson_code_idents | companion_idents
    verify_intro_paragraph_symbol_parity(
        rel_posix, lines, rust_blocks, lesson_and_companion_idents,
        _STD_OR_EXTERNAL_PATH_ROOTS, _IGNORED_WALKTHROUGH_IDENTS,
        _EXPLICIT_COMPANION_REF_RE, errors,
    )
    if not wt_ranges:
        return
    is_level09 = rel.parts[0] == "level-09-networking-crypto-and-pqc"

    for wt_header_ln, wt_end_ln in wt_ranges:
        sec_start_ln = 1
        h2_start_ln = 1
        for ln_no in range(wt_header_ln - 1, 0, -1):
            stripped = lines[ln_no - 1].lstrip()
            if stripped.startswith("### ") and sec_start_ln == 1:
                sec_start_ln = ln_no
            elif stripped.startswith("## "):
                h2_start_ln = ln_no
                if sec_start_ln == 1:
                    sec_start_ln = ln_no
                break

        preceding_rust = [b for b in rust_blocks if sec_start_ln <= b.line_no < wt_header_ln]
        if not preceding_rust:
            preceding_rust = [b for b in rust_blocks if h2_start_ln <= b.line_no < wt_header_ln]
        if not preceding_rust:
            continue
        preceding_all = [b for b in blocks if sec_start_ln <= b.line_no < wt_header_ln]
        if not preceding_all:
            preceding_all = [b for b in blocks if h2_start_ln <= b.line_no < wt_header_ln]
        preceding_body = "\n".join(b.body for b in preceding_all)
        preceding_idents: Set[str] = set(RUST_IDENT_CAPTURE_RE.findall("\n".join(b.body for b in preceding_rust)))
        preceding_lower: Set[str] = {tok.lower() for tok in preceding_idents}
        last_rust_body = preceding_rust[-1].body
        last_rust_idents: Set[str] = set(RUST_IDENT_CAPTURE_RE.findall(last_rust_body))
        wt_has_comp_ref = any(
            bool(_EXPLICIT_COMPANION_REF_RE.search(lines[ln - 1]))
            for ln in range(wt_header_ln + 1, wt_end_ln) if NUMBERED_LIST_LINE_RE.match(lines[ln - 1])
        )

        for ln_no in range(wt_header_ln + 1, wt_end_ln):
            raw = lines[ln_no - 1]
            if not NUMBERED_LIST_LINE_RE.match(raw):
                continue
            has_comp_ref = bool(_EXPLICIT_COMPANION_REF_RE.search(raw))
            check_walkthrough_assertion_claim_parity(
                rel_posix, ln_no, raw, last_rust_body, preceding_body, has_comp_ref, wt_has_comp_ref, errors,
            )
            check_walkthrough_print_claim_parity(
                rel_posix, ln_no, raw, last_rust_body, preceding_body, has_comp_ref, wt_has_comp_ref, errors,
            )
            for m in INLINE_CODE_RE.finditer(raw):
                span = m.group(0).strip("`")
                check_walkthrough_binding_and_assertion_parity(
                    rel_posix, ln_no, raw, span, m.start(), last_rust_body,
                    preceding_body, last_rust_idents, preceding_idents,
                    has_comp_ref, wt_has_comp_ref, _EXAMPLE_PREFIX_RE, errors,
                    ignored_idents=_IGNORED_WALKTHROUGH_IDENTS,
                )
                check_single_word_walkthrough_ident_parity(
                    rel_posix, ln_no, raw, span, m.start(), last_rust_idents,
                    preceding_idents, _IGNORED_WALKTHROUGH_IDENTS,
                    has_comp_ref, wt_has_comp_ref, _EXAMPLE_PREFIX_RE, errors,
                )
                _check_preceding_snippet_local_parity(
                    rel_posix, ln_no, raw, span, m.start(), preceding_body, preceding_idents,
                    preceding_lower, last_rust_body, last_rust_idents, has_comp_ref,
                    wt_has_comp_ref, is_level09, errors,
                )
                for sym in _extract_walkthrough_identifiers(span):
                    if (
                        sym in _ARITH_HELPER_IDENTS
                        and not has_comp_ref
                        and (is_level09 or not wt_has_comp_ref)
                        and sym not in last_rust_idents
                    ):
                        errors.append(
                            f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
                            f"walkthrough references `{sym}` (from `{span}`) which is absent "
                            "from the immediately preceding Rust snippet"
                        )
                    elif (
                        is_level09
                        and not has_comp_ref
                        and "::" not in span
                        and sym not in preceding_idents
                        and sym in companion_idents
                    ):
                        errors.append(
                            f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
                            f"walkthrough references `{sym}` (from `{span}`) which is absent "
                            "from the immediately preceding Rust snippet (companion fallback disallowed)"
                        )
                    elif sym not in lesson_and_companion_idents:
                        errors.append(
                            f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
                            f"walkthrough references `{sym}` (from `{span}`) which is absent "
                            "from the preceding Rust snippet and referenced companion files"
                        )
