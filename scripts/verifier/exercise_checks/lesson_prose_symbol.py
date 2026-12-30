"""Submodule `lesson_prose_symbol` for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.cargo_checks import NON_CRATE_RUST_SYMBOLS
from verifier.core import (ANTI_SPOILER_LEVEL_DIR_RE, DETAILS_CLOSE_TAG_RE, FN_MAIN_RE, RUST_IDENT_WORD_RE, extract_fenced_blocks, strip_fenced_blocks_for_links)
from verifier.rust_audit import (
    get_cfg_test_spans_via_audit, get_rust_symbol_index, inspect_exercise_via_audit,
    lex_rust2024_via_audit,
)
from verifier.snapshot import snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iterdir, snapshot_read_text, get_active_snapshot, snapshot_rel_posix

from .drill_comment_spoilers import (
    collect_exercise_todo_free_fns, discover_anti_spoiler_level_mappings,
)
from .cross_level_drill import (
    PROSE_SYMBOL_DRIFT_GENERIC_EXEMPTIONS, _PROSE_DRIFT_BACKTICK_SPAN_RE,
    _PROSE_DRIFT_CHALLENGE_HEADING_RE, _PROSE_DRIFT_DETAILS_CLOSE_RE,
    _PROSE_DRIFT_DETAILS_OPEN_RE, _PROSE_DRIFT_LAB_MENTION_RE,
    _collect_exercise_public_types, _collect_prose_drift_exempt_lines,
)


# Curated opt-out list strictly for internal helper structs in companion crates so
# bidirectional domain-type coverage stays high-signal across all 12 levels.
COMPANION_INTERNAL_HELPER_OPT_OUT: frozenset[str] = frozenset(
    {
        "AppStateParts",
        "ContentRecordParts",
        "InternalScratch",
        "TokenFuzzScratch",
        "FuzzKms",
        "StarterComponents",
    }
)

# Core public domain types tracked across mapped companion crates (`exercises/`, `examples/`,
# `capstones/`) for bidirectional lesson coverage verification.
_CURATED_COMPANION_DOMAIN_TYPES: Dict[str, Tuple[str, ...]] = {
    "level-01-basics": (),
    "level-01-borrow-lab": (),
    "level-01-log-scanner": ("LogRecord", "RedactedPreview"),
    "level-02-auth-fsm": ("AuditLog", "AuthStore", "Authenticated", "Revoked", "Session"),
    "level-03-cli": (),
    "level-03-core-lib": (),
    "level-03-derive": (),
    "level-04-loom": ("BoundedCounter",),
    "level-04-tokio": ("LeasedJob", "JobDelivery", "CompactionPolicy"),
    "ex-05-web-db": ("AcidWriteTx", "LockGuard", "PoolGuard"),
    "level-05-web-db": ("ApiKeyRecord", "AuthenticatedUser", "DataLoader"),
    "level-06-web-security": ("Actor", "AtomicQuotaGuard", "CacheKeyPolicy"),
    "mini-cms-core": ("PublicPostView", "UserAuthRecord", "EditScope"),
    "mini-cms": ("BoundedBlockingExecutor",),
    "level-07-unsafe-miri": ("CFrameHeader", "OpaqueHandle"),
    "level-08-performance": ("BumpArena", "CachePaddedCounters", "ParticlesSoa"),
    "level-09-crypto-pqc": ("AeadOpener", "HybridKeyBinding"),
    "level-09-fuzz": ("BoundedFrameSpec", "EnvelopeMutation"),
    "level-10-nostd": ("SeccompVerdict", "SecureFrame", "TempSensor"),
    "level-11-security": ("HmacVault", "IsolationPolicy"),
    "level-12-verification": ("FrameLease", "HandshakeVerifier"),
    "level-20-network-edge": ("BoundedRingAuditSink", "EdgeQueue"),
}

_CAPSTONE_LEVEL_CRATES: Dict[str, Tuple[str, ...]] = {
    "05": ("mini-cms-core", "mini-cms"),
    "06": ("mini-cms-core", "mini-cms"),
}


def discover_companion_crate_mappings(
    repo_root: pathlib.Path,
    errors: Optional[List[str]] = None,
) -> List[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]]]:
    """Pair each `level-NN-*` directory with its `exercises/ex-NN-*/src`, mapped
    `examples/level-NN-*/src` crates, and mapped `capstones/*/src` crates."""
    base_mappings = discover_anti_spoiler_level_mappings(repo_root, errors)
    examples_by_num: Dict[str, List[str]] = {}
    examples_root = repo_root / "examples"
    if snapshot_is_dir(examples_root):
        for entry in sorted(snapshot_iterdir(examples_root)):
            if not snapshot_is_dir(entry):
                continue
            match = ANTI_SPOILER_LEVEL_DIR_RE.match(entry.name)
            if match is not None and snapshot_is_dir(entry / "src"):
                examples_by_num.setdefault(match.group(1), []).append(
                    f"examples/{entry.name}/src"
                )

    result: List[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]]] = []
    for level_dir_rel, exercise_src_rel in base_mappings:
        match = ANTI_SPOILER_LEVEL_DIR_RE.match(level_dir_rel)
        num = match.group(1) if match is not None else ""
        ex_examples = tuple(examples_by_num.get(num, ()))
        cap_srcs: List[str] = []
        for cap_name in _CAPSTONE_LEVEL_CRATES.get(num, ()):
            if snapshot_is_dir(repo_root / "capstones" / cap_name / "src"):
                cap_srcs.append(f"capstones/{cap_name}/src")
        result.append((level_dir_rel, exercise_src_rel, ex_examples, tuple(cap_srcs)))
    return result


def _collect_tracked_companion_types(
    src_rel: str,
    repo_root: pathlib.Path,
    generic_exempt: Set[str],
) -> Dict[str, str]:
    """Return `{TypeName: rel_src}` for core public domain types in a companion crate."""
    src_dir = repo_root / src_rel
    if not snapshot_is_dir(src_dir):
        return {}
    discovered = _collect_exercise_public_types(src_dir, repo_root=repo_root)
    crate_name = pathlib.PurePosixPath(src_rel).parts[1] if len(pathlib.PurePosixPath(src_rel).parts) >= 2 else ""
    curated = _CURATED_COMPANION_DOMAIN_TYPES.get(crate_name)
    tracked: Dict[str, str] = {}
    for type_name, rel_src in discovered.items():
        if type_name in generic_exempt or type_name in COMPANION_INTERNAL_HELPER_OPT_OUT:
            continue
        if curated is not None and type_name not in curated:
            continue
        tracked[type_name] = rel_src
    return tracked


def _check_companion_domain_coverage(
    level_dir_rel: str,
    companion_srcs: Sequence[str],
    level_texts: Sequence[str],
    repo_root: pathlib.Path,
    generic_exempt: Set[str],
    errors: List[str],
) -> Dict[str, Tuple[str, str]]:
    """Verify core public domain types from mapped companion crates appear in the level's
    lessons and return the tracked companion symbol map for prose-drift checks."""
    combined_level_text = "\n".join(level_texts)
    companion_watched: Dict[str, Tuple[str, str]] = {}
    for src_rel in companion_srcs:
        tracked = _collect_tracked_companion_types(src_rel, repo_root, generic_exempt)
        kind = "capstone type" if src_rel.startswith("capstones/") else "example type"
        if src_rel.startswith("exercises/"):
            kind = "exercise type"
        for type_name, rel_src in sorted(tracked.items()):
            companion_watched.setdefault(type_name, (kind, rel_src))
            if not re.search(rf"\b{re.escape(type_name)}\b", combined_level_text):
                errors.append(
                    f"{level_dir_rel}: companion-symbol-coverage lint: core domain {kind} "
                    f"`{type_name}` (from {rel_src}) is omitted from all lessons in "
                    f"`{level_dir_rel}`"
                )
    return companion_watched


def _check_single_lesson_prose_drift(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    watched: Dict[str, Tuple[str, str]],
    companion_watched: Dict[str, Tuple[str, str]],
    level_rust_idents: Set[str],
    errors: List[str],
) -> None:
    rel_md = (_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root))
    blocks = extract_fenced_blocks(md_file, text)

    challenge_start_line: Optional[int] = None
    details_lines: Set[int] = set()
    in_details = False
    for idx_line, raw_line in enumerate(text.splitlines(), start=1):
        if challenge_start_line is None and _PROSE_DRIFT_CHALLENGE_HEADING_RE.match(raw_line.strip()):
            challenge_start_line = idx_line
        if _PROSE_DRIFT_DETAILS_OPEN_RE.search(raw_line):
            in_details = True
        if in_details:
            details_lines.add(idx_line)
        if _PROSE_DRIFT_DETAILS_CLOSE_RE.search(raw_line):
            in_details = False

    main_rust_idents: Set[str] = set()
    challenge_rust_idents: Set[str] = set()
    for block in blocks:
        if block.info_tokens and block.info_tokens[0] == "rust":
            idents = RUST_IDENT_WORD_RE.findall(block.body)
            if challenge_start_line is not None and block.line_no >= challenge_start_line:
                challenge_rust_idents.update(idents)
            elif block.line_no not in details_lines:
                main_rust_idents.update(idents)

    def _active_rust_idents(ln: int) -> Set[str]:
        if challenge_start_line is not None and ln >= challenge_start_line:
            return challenge_rust_idents | main_rust_idents
        return main_rust_idents

    exempt_lines = _collect_prose_drift_exempt_lines(text, md_file, repo_root)

    # 1. Check backticked symbols in prose and Markdown tables.
    for line_no, line in strip_fenced_blocks_for_links(text):
        if line_no in exempt_lines or line_no in details_lines or "capstones/" in line:
            continue
        active_idents = _active_rust_idents(line_no)
        seen_on_line: Set[str] = set()
        for span in _PROSE_DRIFT_BACKTICK_SPAN_RE.findall(line):
            for ident in RUST_IDENT_WORD_RE.findall(span):
                if ident in seen_on_line:
                    continue
                if ident in watched and ident not in active_idents:
                    seen_on_line.add(ident)
                    kind, rel_src = watched[ident]
                    errors.append(
                        f"{rel_md}:{line_no}: prose-symbol-drift lint: prose/table references "
                        f"{kind} `{ident}` (from {rel_src}) absent from lesson Rust blocks; "
                        f"align with the lesson snippet or move to an explicit exercises/examples callout"
                    )
                elif ident in companion_watched and ident not in level_rust_idents:
                    seen_on_line.add(ident)
                    kind, rel_src = companion_watched[ident]
                    errors.append(
                        f"{rel_md}:{line_no}: prose-symbol-drift lint: prose/table references "
                        f"{kind} `{ident}` (from {rel_src}) absent from level Rust blocks; "
                        f"align with a Rust snippet or move to an explicit exercises/examples/capstones callout"
                    )

    # 2. Check identifier tokens in `text` diagram fences.
    for block in blocks:
        if not block.info_tokens or block.info_tokens[0] != "text" or block.line_no in details_lines:
            continue
        active_idents = _active_rust_idents(block.line_no)
        for offset, bline in enumerate(block.body.splitlines(), start=1):
            line_no = block.line_no + offset
            if _PROSE_DRIFT_LAB_MENTION_RE.search(bline):
                continue
            seen_on_line = set()
            for ident in RUST_IDENT_WORD_RE.findall(bline):
                if ident in seen_on_line or ident not in watched or ident in active_idents:
                    continue
                seen_on_line.add(ident)
                kind, rel_src = watched[ident]
                errors.append(
                    f"{rel_md}:{line_no}: prose-symbol-drift lint: `text` diagram references "
                    f"{kind} `{ident}` (from {rel_src}) absent from lesson Rust blocks; "
                    f"align with the lesson snippet or annotate as an exercises/examples diagram"
                )


def verify_lesson_prose_symbol_drift(
    repo_root: pathlib.Path,
    errors: List[str],
    level_mappings: Optional[Sequence[Tuple[str, str]]] = None,
) -> None:
    """Verify bidirectional alignment between lessons and companion crates (`exercises/`,
    `examples/`, and `capstones/`): flag prose/table/`text`-diagram references absent from
    lesson Rust blocks, and flag core public domain types omitted from a level's lessons."""
    if level_mappings is None:
        unified_mappings = discover_companion_crate_mappings(repo_root, errors)
    else:
        unified_mappings = [
            (lvl_rel, ex_src_rel, (), ()) for lvl_rel, ex_src_rel in level_mappings
        ]

    generic_exempt = NON_CRATE_RUST_SYMBOLS | PROSE_SYMBOL_DRIFT_GENERIC_EXEMPTIONS

    for level_dir_rel, exercise_src_rel, example_srcs, capstone_srcs in unified_mappings:
        level_dir = repo_root / level_dir_rel
        exercise_src_dir = repo_root / exercise_src_rel
        if not snapshot_is_dir(level_dir) or not snapshot_is_dir(exercise_src_dir):
            continue

        todo_free_stubs = collect_exercise_todo_free_fns(exercise_src_dir, repo_root=repo_root)
        pub_types = _collect_exercise_public_types(exercise_src_dir, repo_root=repo_root)

        watched: Dict[str, Tuple[str, str]] = {}
        for fn_name, rel_src in todo_free_stubs.items():
            if fn_name not in generic_exempt:
                watched[fn_name] = ("unsolved exercise function", rel_src)
        for type_name, rel_src in pub_types.items():
            if type_name not in generic_exempt:
                watched.setdefault(type_name, ("exercise type", rel_src))

        md_files = [
            md_file
            for md_file in snapshot_glob_files(level_dir, "*.md")
            if snapshot_is_file(md_file) and md_file.name != "README.md"
        ]
        level_texts = [snapshot_read_text(md_file) for md_file in md_files]

        companion_srcs: List[str] = [*example_srcs, *capstone_srcs]
        if pathlib.PurePosixPath(exercise_src_rel).parts[1] in _CURATED_COMPANION_DOMAIN_TYPES:
            companion_srcs.insert(0, exercise_src_rel)
        companion_watched = _check_companion_domain_coverage(
            level_dir_rel,
            companion_srcs,
            level_texts,
            repo_root,
            generic_exempt,
            errors,
        )
        if not watched and not companion_watched:
            continue

        level_rust_idents: Set[str] = set()
        for md_file, text in zip(md_files, level_texts):
            for block in extract_fenced_blocks(md_file, text):
                if block.info_tokens and block.info_tokens[0] == "rust":
                    level_rust_idents.update(RUST_IDENT_WORD_RE.findall(block.body))

        for md_file, text in zip(md_files, level_texts):
            _check_single_lesson_prose_drift(
                md_file,
                text,
                repo_root,
                watched,
                companion_watched,
                level_rust_idents,
                errors,
            )


_L08_ANTI_SPOILER_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"#\[repr\(\s*align\s*\(\s*48\s*\)\s*\)\]"),
        "mirrors drills/01_cache_line_alignment.rs (`#[repr(align(48))]`)",
    ),
    (
        re.compile(r"\bstruct\s+WireHeader\b"),
        "mirrors drills/05_repr_packed_unaligned_read.rs (`WireHeader`)",
    ),
    (
        re.compile(r"\bstruct\s+CachePaddedCounter\b"),
        "mirrors exercises/ex-08-perf-swar/src/layout.rs (`CachePaddedSlot`)",
    ),
    (
        re.compile(r"\bstruct\s+(?:BadC|GoodC)\b"),
        "mirrors exercises/ex-08-perf-swar/src/layout.rs (`CompactRecord` reordering)",
    ),
    (
        re.compile(r"\bfn\s+bench_ns\b"),
        "mirrors exercises/ex-08-perf-swar/src/zero_copy.rs (`measure_ns_per_iter`)",
    ),
    (
        re.compile(r"\bfn\s+sanitize\b[\s\S]{0,200}'\\t'"),
        "mirrors exercises/ex-08-perf-swar/src/zero_copy.rs (`sanitize_tabs`)",
    ),
    (
        re.compile(r"\bfn\s+load_tail\b[\s\S]{0,120}from_le_bytes\s*\(\s*rem\s*\)"),
        "mirrors drills/03_slice_chunks_tail_handling.rs (`u64::from_le_bytes(rem)`)",
    ),
    (
        re.compile(r"\bfn\s+count_active_commas\b"),
        "mirrors exercises/ex-08-perf-swar/src/swar_parsers.rs (`count_structural_commas`)",
    ),
    (
        re.compile(r"\bfn\s+scan_structural\b"),
        "mirrors exercises/ex-08-perf-swar/src/zero_copy.rs (`scan_flat_tape`)",
    ),
)


def verify_level08_abi_and_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 8 compile-time `#[repr(C)]` ABI proof (`#[deny(improper_ctypes_definitions)]`
    + `extern \"C\" fn` + `offset_of!`) in `exercises/ex-08-perf-swar/src/layout.rs` and prevent
    Level 8 lessons from leaking `ex-08-perf-swar` exercise or drill solutions."""
    layout_rs = repo_root / "exercises" / "ex-08-perf-swar" / "src" / "layout.rs"
    if snapshot_is_file(layout_rs):
        src = snapshot_read_text(layout_rs)
        src_lines = src.splitlines()
        masked_src = lex_rust2024_via_audit(src).masked_code
        cfg_spans = get_cfg_test_spans_via_audit(src)
        test_src = masked_src[cfg_spans[0][0] :] if cfg_spans else ""
        rel_layout = (_s.rel_posix(layout_rs) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(layout_rs, repo_root))
        layout_sym = get_rust_symbol_index(layout_rs)

        repr_c_structs = [
            st.name
            for st in layout_sym.structs
            if st.visibility == "pub"
            and "C" in st.reprs
            and not st.in_cfg_test
            and not st.in_fn_body
        ]
        c_abi_test_fns = [
            fn
            for fn in layout_sym.functions
            if fn.in_cfg_test
            and fn.has_deny_improper_ctypes
            and fn.is_extern
            and fn.abi == "C"
        ]
        for struct_name in repr_c_structs:
            struct_word_re = re.compile(rf"\b{re.escape(struct_name)}\b")
            has_c_abi_guard = any(
                struct_word_re.search(
                    "\n".join(src_lines[max(0, fn.start_line - 1) : fn.end_line])
                )
                for fn in c_abi_test_fns
            )
            if not has_c_abi_guard:
                errors.append(
                    f"{rel_layout}: level-08 ABI guard lint: `#[repr(C)] pub struct {struct_name}` "
                    f"must have a `#[deny(improper_ctypes_definitions)] extern \"C\" fn` proof "
                    f"in `#[cfg(test)]`"
                )
            offset_of_re = re.compile(rf"\boffset_of!\s*\(\s*{re.escape(struct_name)}\s*,")
            if not offset_of_re.search(test_src):
                errors.append(
                    f"{rel_layout}: level-08 ABI guard lint: `#[repr(C)] pub struct {struct_name}` "
                    f"must verify field offsets via `offset_of!({struct_name}, ...)` in `#[cfg(test)]`"
                )

    level08_dir = repo_root / "level-08-performance-profiling-simd"
    if not snapshot_is_dir(level08_dir):
        return

    for md_file in snapshot_glob_files(level08_dir, "*.md"):
        if not snapshot_is_file(md_file) or md_file.name == "README.md":
            continue
        text = snapshot_read_text(md_file)
        rel_md = (_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root))
        for block in extract_fenced_blocks(md_file, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            for pattern, reason in _L08_ANTI_SPOILER_PATTERNS:
                if pattern.search(block.body):
                    errors.append(
                        f"{rel_md}:{block.line_no}: level-08 anti-spoiler lint: Rust block "
                        f"{reason}; keep lesson examples in an orthogonal domain"
                    )


_EMBEDDED_DRILL_SOLUTION_RE = re.compile(
    r"\b(?:let(?:\s+mut)?|const|static|for)\s+"
    r"(valid_(?:0\d+|drill[A-Za-z0-9_]*|solution[A-Za-z0-9_]*)"
    r"|(?:drill_?\d+[A-Za-z0-9_]*|[A-Za-z0-9_]*drill[A-Za-z0-9_]*)_(?:valid[A-Za-z0-9_]*|ok)"
    r"|(?:solution|answer|snippet|sample|fixture|case)_(?:valid|ok))\b"
)


_NEGATIVE_FIXTURE_BINDING_RE = re.compile(
    r"(?:negative|bypass|tamper|invalid|missing|wrong|decoy|spoof|private|forged|broken|bad|unsafe)",
    re.I,
)


_RAW_DRILL_FN_MAIN_RE = FN_MAIN_RE


_DRILL_DEFINED_ITEM_RE = re.compile(
    r"\b(?:fn|struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)


_DRILL_SYMBOL_IGNORED_NAMES: frozenset[str] = frozenset(
    {"main", "new", "get", "default", "from", "into", "fmt", "drop", "clone", "len", "byte_len"}
)


def _extract_drill_string_candidates(
    code: str,
) -> List[Tuple[int, str, str, Optional[str]]]:
    """Extract `(line_no, kind, decoded_text, binding_name)` for Rust string literals
    (single-line/multiline normal strings, raw strings, folded `concat!(...)`, and
    `format!(...)` templates) via `ex-guard-audit` AST inspection."""
    insp = inspect_exercise_via_audit(code)
    raw_cands = insp.get("string_candidates", [])
    results: List[Tuple[int, str, str, Optional[str]]] = []
    if isinstance(raw_cands, list):
        for entry in raw_cands:
            if not isinstance(entry, dict):
                continue
            line_no = int(entry.get("line", 1))
            kind = str(entry.get("kind", "str"))
            text = str(entry.get("value", ""))
            binding = entry.get("binding")
            results.append(
                (line_no, kind, text, str(binding) if isinstance(binding, str) else None)
            )
    return results


def _collect_crate_drill_metadata(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
) -> Tuple[Dict[str, str], Set[str], Dict[str, Set[str]]]:
    """Collect `(symbol_to_drill, lib_drill_paths, drill_to_symbols)` for `crate_dir/drills/*.rs`."""
    drills_dir = crate_dir / "drills"
    symbols: Dict[str, str] = {}
    lib_drills: Set[str] = set()
    drill_symbols: Dict[str, Set[str]] = {}
    if not snapshot_is_dir(drills_dir):
        return symbols, lib_drills, drill_symbols
    for drill_file in snapshot_glob_files(drills_dir, "*.rs"):
        rel_drill = (_s.rel_posix(drill_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(drill_file, repo_root))
        sym_idx = get_rust_symbol_index(drill_file)
        if not any(fn.name == "main" and not fn.in_fn_body for fn in sym_idx.functions):
            lib_drills.add(rel_drill)
        file_syms: Set[str] = set()
        for item in (*sym_idx.functions, *sym_idx.structs, *sym_idx.enums, *sym_idx.traits):
            sym = item.name
            if sym not in _DRILL_SYMBOL_IGNORED_NAMES:
                symbols.setdefault(sym, rel_drill)
                file_syms.add(sym)
        drill_symbols[rel_drill] = file_syms
    return symbols, lib_drills, drill_symbols


_DRILL_EXTERNAL_DRIVER_RE = re.compile(r"#\[\s*path\s*=|\bdrill_\d+::")


def _collect_crate_drill_functions(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
) -> Dict[str, str]:
    """Collect `{fn_name: rel_drill_path}` for functions defined in `crate_dir/drills/*.rs`."""
    drills_dir = crate_dir / "drills"
    fns: Dict[str, str] = {}
    if not snapshot_is_dir(drills_dir):
        return fns
    for drill_file in snapshot_glob_files(drills_dir, "*.rs"):
        rel_drill = (_s.rel_posix(drill_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(drill_file, repo_root))
        sym_idx = get_rust_symbol_index(drill_file)
        for fn in sym_idx.functions:
            if fn.has_body and fn.name not in _DRILL_SYMBOL_IGNORED_NAMES:
                fns.setdefault(fn.name, rel_drill)
    return fns


def _collect_crate_src_todo_functions(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
) -> Dict[str, str]:
    """Collect `{fn_name: rel_src_path}` for unsolved `todo!()`/`unimplemented!()` functions in `crate_dir/src/**/*.rs`."""
    src_dir = crate_dir / "src"
    todo_fns: Dict[str, str] = {}
    if not snapshot_is_dir(src_dir):
        return todo_fns
    for _rel_rs_file, rs_file in snapshot_iter_rs_entries(src_dir, repo_root):
        if not snapshot_is_file(rs_file):
            continue
        rel_src = _rel_rs_file
        sym_idx = get_rust_symbol_index(rs_file)
        for fn in sym_idx.functions:
            if (
                fn.has_body
                and fn.has_todo_or_unimplemented
                and fn.name not in _DRILL_SYMBOL_IGNORED_NAMES
            ):
                todo_fns.setdefault(fn.name, rel_src)
    return todo_fns


_DRILL_RUST_HINT_RE = re.compile(r"\b(?:fn|struct|enum|trait|impl|mod)\b|#!?\[|drill_\d+::")


_L05_ANTI_SPOILER_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bstruct\s+JwksCache\b"),
        "mirrors exercises/ex-05-web-db/src/lib.rs (`JwksCache`)",
    ),
    (
        re.compile(r"\bfn\s+is_safe_kid\b"),
        "mirrors exercises/ex-05-web-db/src/lib.rs (`validate_safe_kid`)",
    ),
    (
        re.compile(r"\bfn\s+resolve_with_refresh\b"),
        "mirrors exercises/ex-05-web-db/src/lib.rs (`JwksCache::resolve_and_pin_alg`)",
    ),
    (
        re.compile(r"\bstruct\s+RevocationStore\b"),
        "mirrors exercises/ex-05-web-db/src/lib.rs (`JtiRevocationStore`)",
    ),
)
