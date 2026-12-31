"""Curriculum-wide `rl-snippet-harness` in-process behavioral test coverage gate."""

from __future__ import annotations

import dataclasses
import hashlib
import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple

from verifier.rust_audit import lex_rust2024_via_audit
from verifier.snapshot import (
    get_parsed_markdown_doc,
    is_course_track_dir,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iterdir,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .snippet_assertion_gate import verify_snippet_assertions
from .snippet_replacement_gate import verify_snippet_replacements

# Canonical mapping from curriculum track prefix to its behavioral snippet harness crate.
CURRICULUM_SNIPPET_HARNESS_MAP: Dict[str, str] = {
    "level-01": "examples/level-01-basics",
    "level-02": "examples/level-02-auth-fsm",
    "level-03": "examples/level-03-core-lib",
    "level-04": "examples/level-04-tokio",
    "level-05": "examples/level-05-web-db",
    "level-06": "examples/level-06-web-security",
    "level-07": "examples/level-07-unsafe-miri",
    "level-08": "examples/level-08-performance",
    "level-09": "examples/level-09-crypto-pqc",
    "level-10": "examples/level-10-nostd",
    "level-11": "examples/level-11-security",
    "level-12": "examples/level-12-verification",
    "level-20": "examples/level-20-network-edge",
    "principal-judgment": "examples/level-03-core-lib",
}

# Minimum fraction of runnable ```rust / ```rust,lib lesson blocks covered by
# build-time SnippetSpec declarations per curriculum track (anti-regression floor).
MIN_TRACK_BLOCK_COVERAGE_RATIO: Dict[str, float] = {
    "level-01": 0.70,
    "level-02": 0.70,
    "level-03": 0.70,
    "level-04": 0.68,
    "level-05": 0.68,
    "level-06": 0.65,
    "level-07": 0.70,
    "level-08": 0.70,
    "level-09": 0.80,
    "level-10": 0.72,
    "level-11": 0.70,
    "level-12": 0.75,
    "level-20": 0.75,
    "principal-judgment": 0.70,
}

# Mandatory minimum fraction of runnable ```rust / ```rust,lib blocks covered per individual
# lesson file across all 14 curriculum tracks (prevents single-lesson blind spots).
MIN_LESSON_BLOCK_COVERAGE_RATIO: Dict[str, float] = {
    "level-01": 0.50,
    "level-02": 0.60,
    "level-03": 0.50,
    "level-04": 0.55,
    "level-05": 0.50,
    "level-06": 0.45,
    "level-07": 0.55,
    "level-08": 0.65,
    "level-09": 0.70,
    "level-10": 0.40,
    "level-11": 0.50,
    "level-12": 0.65,
    "level-20": 0.60,
    "principal-judgment": 0.50,
}

# Mandatory minimum fraction of runnable external-crate (`// [خارجي:`) blocks covered
# in-process per track (100% on security-critical Level 6, >=90% on Level 5 host-runnable).
MIN_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO: Dict[str, float] = {
    "level-01": 0.80,
    "level-02": 0.80,
    "level-03": 0.75,
    "level-04": 1.00,
    "level-05": 0.90,
    "level-06": 1.00,
    "level-07": 0.50,
    "level-08": 0.65,
    "level-09": 0.90,
    "level-10": 0.55,
    "level-11": 0.80,
    "level-12": 1.00,
    "level-20": 0.80,
    "principal-judgment": 1.00,
}
MIN_OVERALL_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO: float = 0.85

_FORBIDDEN_SUBPROCESS_RE = re.compile(
    r"\b(?:compile_and_run_std_snippet|compile_and_run_cargo_snippet|"
    r"compile_and_run_lib_consumer|compile_and_run_l06_\w+)\b"
)
_FORBIDDEN_STUB_RE = re.compile(
    r"(?:\bmod\s+([A-Za-z0-9_]+_stub)\b|\b([A-Za-z0-9_]+_stub)\s*::|\bcrate::([A-Za-z0-9_]+_stub)\b)"
)
_SNIPPET_SPEC_CALL_RE = re.compile(r"\bSnippetSpec::new\s*\(")
_TEST_ATTR_RE = re.compile(r"#\[(?:tokio::)?test\]")


@dataclasses.dataclass(frozen=True)
class _ParsedSnippetSpec:
    name: str
    lesson_arg: str
    needles: Tuple[str, ...]
    first_match: bool
    raw_only: bool


def _parse_rust_string_literal(src: str, pos: int) -> Tuple[Optional[str], int]:
    """Parse a standard or raw Rust string literal starting at `pos`."""
    n = len(src)
    while pos < n and src[pos].isspace():
        pos += 1
    if pos >= n:
        return None, pos
    if src[pos] == '"':
        pos += 1
        out: List[str] = []
        escapes = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'", "0": "\0"}
        while pos < n:
            ch = src[pos]
            if ch == "\\" and pos + 1 < n:
                nxt = src[pos + 1]
                out.append(escapes.get(nxt, nxt))
                pos += 2
                continue
            if ch == '"':
                return "".join(out), pos + 1
            out.append(ch)
            pos += 1
        return None, pos
    if src[pos] == "r":
        j = pos + 1
        hashes = 0
        while j < n and src[j] == "#":
            hashes += 1
            j += 1
        if j < n and src[j] == '"':
            j += 1
            closing = '"' + ("#" * hashes)
            end = src.find(closing, j)
            if end != -1:
                return src[j:end], end + len(closing)
    return None, pos


def _scan_spec_chain_end(src: str, pos: int) -> int:
    """Advance past chained builder methods on `SnippetSpec::new(...)` to the delimiting `,`, `;`, or `]`."""
    n = len(src)
    depth_p = 0
    depth_b = 0
    while pos < n:
        ch = src[pos]
        if ch == '"' or (ch == "r" and pos + 1 < n and src[pos + 1] in ('"', "#")):
            lit, next_pos = _parse_rust_string_literal(src, pos)
            if lit is not None:
                pos = next_pos
                continue
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            if depth_p == 0:
                break
            depth_p -= 1
        elif ch == "[":
            depth_b += 1
        elif ch == "]":
            if depth_b == 0:
                break
            depth_b -= 1
        elif ch in ",;" and depth_p == 0 and depth_b == 0:
            break
        pos += 1
    return pos


def _parse_snippet_specs(build_text: str) -> List[_ParsedSnippetSpec]:
    """Parse `SnippetSpec::new(name, lesson_file, &[needles...])` and chained flags from `build.rs`."""
    specs: List[_ParsedSnippetSpec] = []
    n = len(build_text)
    for match in _SNIPPET_SPEC_CALL_RE.finditer(build_text):
        pos = match.end()
        name, pos = _parse_rust_string_literal(build_text, pos)
        if not name:
            continue
        while pos < n and build_text[pos] in " \t\r\n,":
            pos += 1
        lesson_arg, pos = _parse_rust_string_literal(build_text, pos)
        if not lesson_arg:
            continue
        while pos < n and build_text[pos] in " \t\r\n,":
            pos += 1
        needles: List[str] = []
        if pos < n and build_text[pos] == "&":
            pos += 1
        while pos < n and build_text[pos].isspace():
            pos += 1
        if pos < n and build_text[pos] == "[":
            pos += 1
            while pos < n:
                while pos < n and build_text[pos] in " \t\r\n,":
                    pos += 1
                if pos < n and build_text[pos] == "]":
                    pos += 1
                    break
                lit, next_pos = _parse_rust_string_literal(build_text, pos)
                if lit is None:
                    break
                needles.append(lit)
                pos = next_pos
        while pos < n and build_text[pos] != ")":
            pos += 1
        pos = min(pos + 1, n)
        chain_end = _scan_spec_chain_end(build_text, pos)
        chain = build_text[pos:chain_end]
        specs.append(
            _ParsedSnippetSpec(
                name=name,
                lesson_arg=lesson_arg,
                needles=tuple(needles),
                first_match=".with_first_match(" in chain,
                raw_only=".with_raw_only(" in chain or name.endswith("_raw"),
            )
        )
    return specs


def _snippet_fingerprint(raw_block: str) -> str:
    """Compute a fast 64-bit hex fingerprint for deduplicating covered lesson snippet blocks."""
    return hashlib.blake2b(raw_block.encode("utf-8"), digest_size=8).hexdigest()


def _first_effective_line(lines: List[str]) -> Optional[str]:
    """Return the first non-empty line after skipping leading `#![...]` crate attributes."""
    for ln in lines:
        st = ln.strip()
        if not st:
            continue
        if st.startswith("#![") and st.endswith("]"):
            continue
        return st
    return None


def _is_runnable_block(first_effective: Optional[str]) -> bool:
    if first_effective is None:
        return True
    if first_effective.startswith(("// ❌", "// [أداة:")):
        return False
    return not (
        first_effective.startswith("// [خارجي:")
        and ("proc-macro" in first_effective or "trybuild" in first_effective)
    )


def _is_external_crate_block(raw_block: str) -> bool:
    first_effective = _first_effective_line(raw_block.splitlines())
    return first_effective is not None and first_effective.startswith("// [خارجي:")


def _extract_rust_blocks(md_text: str, md_file: Optional[pathlib.Path] = None) -> List[Tuple[str, bool]]:
    """Extract `(raw_block_text, is_runnable)` pairs for every ```rust / ```rust,lib block."""
    if md_file is not None:
        blocks: List[Tuple[str, bool]] = []
        for blk in get_parsed_markdown_doc(md_file, md_text).code_blocks:
            if blk.info.strip() not in ("rust", "rust,lib"):
                continue
            first_effective = _first_effective_line(blk.body.splitlines())
            raw_block = blk.body if (not blk.body or blk.body.endswith("\n")) else (blk.body + "\n")
            blocks.append((raw_block, _is_runnable_block(first_effective)))
        return blocks
    blocks = []
    in_rust = False
    buf: List[str] = []
    for line in md_text.splitlines():
        stripped = line.strip()
        if not in_rust:
            if stripped in ("```rust", "```rust,lib"):
                in_rust = True
                buf = []
        elif stripped == "```":
            in_rust = False
            raw_block = "\n".join(buf) + ("\n" if buf else "")
            blocks.append((raw_block, _is_runnable_block(_first_effective_line(buf))))
        else:
            buf.append(line)
    return blocks


def _resolve_covered_block_fingerprints(
    specs: List[_ParsedSnippetSpec],
    blocks_by_lesson: Dict[str, List[Tuple[str, bool]]],
) -> Dict[str, Set[str]]:
    """Map each lesson filename to the set of unique runnable block fingerprints covered by `specs`."""
    covered_by_lesson: Dict[str, Set[str]] = {name: set() for name in blocks_by_lesson}
    for spec in specs:
        if spec.raw_only or not spec.needles:
            continue
        lesson_name = pathlib.PurePosixPath(spec.lesson_arg).name
        lesson_blocks = blocks_by_lesson.get(lesson_name)
        if not lesson_blocks:
            continue
        matches = [
            (raw_block, is_runnable)
            for raw_block, is_runnable in lesson_blocks
            if all(needle in raw_block for needle in spec.needles)
        ]
        if not matches:
            continue
        selected = matches[0] if spec.first_match else (matches[0] if len(matches) == 1 else None)
        if selected is None or not selected[1]:
            continue
        covered_by_lesson[lesson_name].add(_snippet_fingerprint(selected[0]))
    return covered_by_lesson


def _strip_rust_comments(code: str) -> str:
    """Blank all `//` and `/* ... */` comments via `lex_rust2024_via_audit`, preserving string literals."""
    lex = lex_rust2024_via_audit(code)
    if not lex.comment_spans:
        return code
    chars = list(code)
    for span in lex.comment_spans:
        for idx in range(span.start, span.end):
            if chars[idx] not in ("\n", "\r"):
                chars[idx] = " "
    return "".join(chars)


def _read_harness_sources(crate_dir: pathlib.Path) -> Tuple[str, List[str], str]:
    """Return `(comment_stripped_build_rs_text, test_file_raw_texts, test_rel_posix)` for an example crate."""
    build_parts: List[str] = []
    build_rs = crate_dir / "build.rs"
    if snapshot_is_file(build_rs):
        build_parts.append(_strip_rust_comments(snapshot_read_text(build_rs)))
    build_specs_dir = crate_dir / "build_specs"
    if snapshot_is_dir(build_specs_dir):
        for child in sorted(snapshot_iterdir(build_specs_dir)):
            if snapshot_is_file(child) and child.suffix == ".rs":
                build_parts.append(_strip_rust_comments(snapshot_read_text(child)))

    test_rs = crate_dir / "tests" / "lesson_snippets.rs"
    test_parts: List[str] = []
    if snapshot_is_file(test_rs):
        test_parts.append(snapshot_read_text(test_rs))
    sub_dir = crate_dir / "tests" / "lesson_snippets"
    if snapshot_is_dir(sub_dir):
        for child in sorted(snapshot_iterdir(sub_dir)):
            if snapshot_is_file(child) and child.suffix == ".rs":
                test_parts.append(snapshot_read_text(child))
    return "\n".join(build_parts), test_parts, test_rs.as_posix()


def _track_key_for_dir(track_name: str) -> str:
    if track_name == "principal-judgment":
        return "principal-judgment"
    return track_name[:8]


def _check_crate_harness_invariants(
    crate_rel: str,
    test_rel: str,
    build_masked: str,
    test_masked: str,
    includes_gen: bool,
    test_files_raw: List[str],
    parsed_specs: List[_ParsedSnippetSpec],
    errors: List[str],
) -> None:
    """Enforce in-process `lesson_snippets_gen.rs` usage, assertion depth, and ban subprocess calls."""
    if not includes_gen:
        errors.append(
            f"{test_rel}:1: snippet-harness-coverage lint: must include generated "
            "`lesson_snippets_gen.rs` from `OUT_DIR` for in-process snippet compilation"
        )
    forbidden = sorted(set(_FORBIDDEN_SUBPROCESS_RE.findall(test_masked)))
    if forbidden:
        errors.append(
            f"{test_rel}:1: snippet-harness-coverage lint: runnable snippets must compile "
            f"in-process via `lesson_snippets_gen.rs` (remove subprocess call(s): "
            f"{', '.join(forbidden)}; only `assert_std_snippet_compile_fails` may spawn rustc)"
        )
    if not _TEST_ATTR_RE.search(test_masked):
        errors.append(
            f"{test_rel}:1: snippet-harness-coverage lint: must define at least one "
            "`#[test]` or `#[tokio::test]` exercising extracted lesson snippets"
        )
    declared_non_raw = sorted({spec.name for spec in parsed_specs if not spec.raw_only})
    declared_raw = sorted({spec.name for spec in parsed_specs if spec.raw_only})
    if includes_gen:
        verify_snippet_assertions(
            crate_rel, test_rel, test_files_raw, declared_non_raw, declared_raw, errors
        )
    elif declared_non_raw or declared_raw:
        all_declared = sorted(set(declared_non_raw) | set(declared_raw))
        errors.append(
            f"{test_rel}:1: snippet-harness-coverage lint: extracted snippet(s) "
            f"from `{crate_rel}/build.rs` are not included/tested in `{test_rel}`: "
            f"{', '.join(all_declared)}"
        )
    stub_hits = sorted(
        {
            next(g for g in m.groups() if g is not None)
            for src in (build_masked, test_masked)
            for m in _FORBIDDEN_STUB_RE.finditer(src)
        }
    )
    if stub_hits:
        errors.append(
            f"{test_rel}:1: snippet-harness-coverage lint: no-op `*_stub` module or "
            f"import replacement is forbidden in snippet harnesses (found: "
            f"{', '.join(stub_hits)}; test against real crates instead)"
        )
    verify_snippet_replacements(crate_rel, test_rel, build_masked, errors)
    crate_ident = pathlib.PurePosixPath(crate_rel).name.replace("-", "_")
    escaped_ident = re.escape(crate_ident)
    imports_companion = bool(
        re.search(rf"\b{escaped_ident}\s*::", test_masked)
        or re.search(rf"\buse\s+{escaped_ident}\b", test_masked)
    )
    if not imports_companion:
        errors.append(
            f"{test_rel}:1: snippet-harness-coverage lint: snippet harness `{test_rel}` "
            f"is decoupled from its companion crate `{crate_ident}` (import `{crate_ident}` "
            "and assert behavioral parity with the companion library)"
        )


def verify_curriculum_snippet_harness_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce in-process `rl-snippet-harness` coverage across Levels 1-12, Level 20, and `principal-judgment/`."""
    if not snapshot_is_file(repo_root / "examples" / "Cargo.toml"):
        return
    track_dirs = sorted(
        p
        for p in snapshot_iterdir(repo_root)
        if snapshot_is_dir(p) and is_course_track_dir(p.name)
    )
    if not track_dirs:
        return

    checked_crates: set[str] = set()
    total_ext_runnable = 0
    total_ext_covered = 0
    for track_dir in track_dirs:
        track_key = _track_key_for_dir(track_dir.name)
        crate_rel = CURRICULUM_SNIPPET_HARNESS_MAP.get(track_key)
        if crate_rel is None:
            errors.append(
                f"{track_dir.name}:1: snippet-harness-coverage lint: curriculum track "
                f"`{track_dir.name}` has no registered `rl-snippet-harness` example crate"
            )
            continue

        crate_dir = repo_root / crate_rel
        test_rs = crate_dir / "tests" / "lesson_snippets.rs"
        test_rel = f"{crate_rel}/tests/lesson_snippets.rs"
        if not snapshot_is_file(test_rs):
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: missing behavioral snippet "
                f"harness test file for `{track_dir.name}`"
            )
            continue

        build_text, test_files_raw, _ = _read_harness_sources(crate_dir)
        test_lexes = [lex_rust2024_via_audit(part) for part in test_files_raw]
        test_masked = "\n".join(lx.masked_code for lx in test_lexes)
        includes_gen = any(
            "lesson_snippets_gen.rs" in lx.source[s:e]
            for lx in test_lexes
            for s, e in lx.literal_spans
        )
        parsed_specs = _parse_snippet_specs(build_text)
        if crate_rel not in checked_crates:
            checked_crates.add(crate_rel)
            _check_crate_harness_invariants(
                crate_rel,
                test_rel,
                build_text,
                test_masked,
                includes_gen,
                test_files_raw,
                parsed_specs,
                errors,
            )

        spec_lesson_names = {
            pathlib.PurePosixPath(spec.lesson_arg).name for spec in parsed_specs
        }
        lesson_files = sorted(
            p
            for p in snapshot_iterdir(track_dir)
            if snapshot_is_file(p) and p.suffix == ".md" and p.name != "README.md"
        )
        missing_lessons = [
            snapshot_rel_posix(lf, repo_root)
            for lf in lesson_files
            if lf.name not in spec_lesson_names
        ]
        if missing_lessons:
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: track `{track_dir.name}` has "
                f"lesson(s) without `rl-snippet-harness` coverage: {', '.join(missing_lessons)}"
            )

        blocks_by_lesson = {
            lf.name: _extract_rust_blocks(snapshot_read_text(lf), md_file=lf)
            for lf in lesson_files
        }
        runnable_by_lesson = {
            name: sum(1 for _, is_runnable in blocks if is_runnable)
            for name, blocks in blocks_by_lesson.items()
        }
        total_runnable = sum(runnable_by_lesson.values())
        covered_by_lesson = _resolve_covered_block_fingerprints(
            parsed_specs, blocks_by_lesson
        )
        covered_blocks = sum(len(fps) for fps in covered_by_lesson.values())
        min_ratio = MIN_TRACK_BLOCK_COVERAGE_RATIO.get(track_key, 0.08)
        if total_runnable > 0 and (covered_blocks / total_runnable) < min_ratio:
            actual_pct = (covered_blocks / total_runnable) * 100.0
            min_pct = min_ratio * 100.0
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: track `{track_dir.name}` "
                f"block-level snippet coverage {covered_blocks}/{total_runnable} "
                f"({actual_pct:.1f}%) is below required floor {min_pct:.1f}%"
            )

        min_lesson_ratio = MIN_LESSON_BLOCK_COVERAGE_RATIO.get(track_key)
        if min_lesson_ratio is not None:
            for lf in lesson_files:
                lesson_runnable = runnable_by_lesson[lf.name]
                if lesson_runnable == 0:
                    continue
                lesson_covered = len(covered_by_lesson[lf.name])
                if (lesson_covered / lesson_runnable) < min_lesson_ratio:
                    actual_pct = (lesson_covered / lesson_runnable) * 100.0
                    min_pct = min_lesson_ratio * 100.0
                    lesson_rel = snapshot_rel_posix(lf, repo_root)
                    errors.append(
                        f"{test_rel}:1: snippet-harness-coverage lint: lesson `{lesson_rel}` "
                        f"block-level snippet coverage {lesson_covered}/{lesson_runnable} "
                        f"({actual_pct:.1f}%) is below required per-lesson floor {min_pct:.1f}%"
                    )

        ext_runnable = 0
        ext_covered = 0
        for name, blocks in blocks_by_lesson.items():
            cov_fps = covered_by_lesson[name]
            for raw_block, is_runnable in blocks:
                if is_runnable and _is_external_crate_block(raw_block):
                    ext_runnable += 1
                    if _snippet_fingerprint(raw_block) in cov_fps:
                        ext_covered += 1
        total_ext_runnable += ext_runnable
        total_ext_covered += ext_covered
        min_ext_ratio = MIN_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO.get(track_key)
        if min_ext_ratio is not None and ext_runnable > 0 and (ext_covered / ext_runnable) < min_ext_ratio:
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: track `{track_dir.name}` "
                f"external-crate (`// [خارجي:`) snippet coverage {ext_covered}/{ext_runnable} "
                f"({(ext_covered / ext_runnable) * 100.0:.1f}%) is below required external floor "
                f"{min_ext_ratio * 100.0:.1f}%"
            )

    if (
        len(track_dirs) >= 2
        and total_ext_runnable > 0
        and (total_ext_covered / total_ext_runnable) < MIN_OVERALL_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO
    ):
        errors.append(
            f"examples/Cargo.toml:1: snippet-harness-coverage lint: overall external-crate "
            f"(`// [خارجي:`) snippet coverage {total_ext_covered}/{total_ext_runnable} "
            f"({(total_ext_covered / total_ext_runnable) * 100.0:.1f}%) is below required "
            f"curriculum floor {MIN_OVERALL_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO * 100.0:.1f}%"
        )
