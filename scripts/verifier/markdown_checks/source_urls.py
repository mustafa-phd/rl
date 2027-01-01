"""Submodule `source_urls` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
import urllib.parse
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import (
    BLOCKQUOTE_PREFIX_RE, COURSE_FORBIDDEN_GAMEDEV_RE, COURSE_FORBIDDEN_GUI_RE,
    COURSE_FORBIDDEN_MACOS_XNU_RE, COURSE_FORBIDDEN_ROADMAP_FRAMING_RE,
    COURSE_FORBIDDEN_RUSQLITE_RE, COURSE_FORBIDDEN_WASM_RE,
    COURSE_FORBIDDEN_WINDOWS_INTERNALS_RE, DEFAULT_MAX_UNLINKED_SOURCE_CHARS,
    DEFAULT_SOURCE_URL_LEVELS, HTML_DETAILS_SUMMARY_RE, HTTPS_MARKDOWN_LINK_RE, INLINE_CODE_RE,
    LINK_RE, MARKDOWN_HEADING_RE, MARKDOWN_HR_RE, MARKDOWN_LIST_ITEM_RE,
    README_OUT_OF_SCOPE_DISCLAIMER_RE, SOURCE_BOILERPLATE_RE, TOOLCHAIN_POLICY_PROSE_RULES,
    strip_fenced_blocks_for_links,
)
from verifier.rust_audit import get_rust_symbol_index
from verifier.snapshot import (
    ParsedMarkdownDoc,
    RUST_WORKSPACE_ROOTS,
    get_active_snapshot,
    is_course_lesson_path,
    is_course_track_readme,
    snapshot_exists,
    snapshot_is_file,
    snapshot_rel_posix,
    snapshot_resolve,
)

from .cross_level_topic import format_level_label


_CVE_IDENTIFIER_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_HTTPS_MARKDOWN_LINK_CAPTURE_RE = re.compile(r"\[([^\]]+)\]\((https://[^)\s]+)\)")
_LEGACY_UNCITED_CVE_ALLOWLIST: Dict[str, frozenset[str]] = {
    "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md": frozenset(
        {"CVE-2024-24576"}
    ),
    "level-08-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md": frozenset(
        {"CVE-2022-40982"}
    ),
}


def _verify_uncited_cves(
    rel: pathlib.PurePosixPath,
    prose_lines: List[Tuple[int, str]],
    errors: List[str],
) -> None:
    """Require every `CVE-YYYY-NNNNN` referenced in lesson prose to appear in a clickable
    `https://` NVD or advisory link inside `**المصادر:**`."""
    if not is_course_lesson_path(rel):
        return
    body_cves: Dict[str, int] = {}
    cited_cves: Set[str] = set()
    for line_no, line in prose_lines:
        if "**المصادر:**" in line:
            sources_segment = line.split("**المصادر:**", 1)[1].split("|", 1)[0]
            for label, url in _HTTPS_MARKDOWN_LINK_CAPTURE_RE.findall(sources_segment):
                for match in _CVE_IDENTIFIER_RE.findall(f"{label} {url}"):
                    cited_cves.add(match.upper())
            continue
        for match in _CVE_IDENTIFIER_RE.findall(line):
            body_cves.setdefault(match.upper(), line_no)
    if not body_cves:
        return
    allowlisted = _LEGACY_UNCITED_CVE_ALLOWLIST.get(rel.as_posix(), frozenset())
    for cve_id, first_line_no in sorted(body_cves.items()):
        if cve_id in cited_cves or cve_id in allowlisted:
            continue
        errors.append(
            f"{rel}:{first_line_no}: uncited-cve lint: `{cve_id}` is referenced in lesson prose "
            "without a clickable `https://` NVD or advisory link in `**المصادر:**`"
        )


def verify_source_urls(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    strict_all: bool = False,
    enforced_levels: Optional[Set[str]] = None,
    *,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    rel = pathlib.PurePosixPath((_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root)))
    if not (is_course_lesson_path(rel) or is_course_track_readme(rel)):
        return
    if not strict_all:
        active_levels = (
            enforced_levels if enforced_levels is not None else set(DEFAULT_SOURCE_URL_LEVELS)
        )
        if not any(rel.parts[0].startswith(prefix) for prefix in active_levels):
            return
    level_label = format_level_label(rel.parts[0])
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, line in prose_lines:
        if "**المصادر:**" not in line:
            continue
        sources_segment = line.split("**المصادر:**", 1)[1].split("|", 1)[0]
        if not HTTPS_MARKDOWN_LINK_RE.search(sources_segment):
            errors.append(
                f"{rel}:{line_no}: {level_label} '**المصادر:**' line must include at least one clickable https:// Markdown link before '|'"
            )
            continue
        if strict_all:
            without_links = HTTPS_MARKDOWN_LINK_RE.sub(" ", sources_segment)
            remaining = SOURCE_BOILERPLATE_RE.sub(" ", without_links).strip()
            if len(remaining) > DEFAULT_MAX_UNLINKED_SOURCE_CHARS:
                errors.append(
                    f"{rel}:{line_no}: {level_label} '**المصادر:**' line has {len(remaining)} chars "
                    f"of unlinked citation text ('{remaining}') exceeding strict limit of "
                    f"{DEFAULT_MAX_UNLINKED_SOURCE_CHARS} chars; convert plain-text references into "
                    "clickable https:// Markdown links"
                )
    _verify_uncited_cves(rel, prose_lines, errors)


def describe_exclusion_scope(rel: pathlib.Path) -> str:
    if is_course_lesson_path(rel):
        return f"{format_level_label(rel.parts[0])} lesson"
    return str(rel)


_COURSE_EXCLUSION_GROUPS = (
    (("wasm", "wasi", "webassembly"), COURSE_FORBIDDEN_WASM_RE),
    (("bevy", "wgpu", "ggez", "macroquad", "fyrox"), COURSE_FORBIDDEN_GAMEDEV_RE),
    (("tauri", "gtk", "relm", "iced", "egui", "eframe", "slint", "fltk", "dioxus-desktop"), COURSE_FORBIDDEN_GUI_RE),
    (("rusqlite",), COURSE_FORBIDDEN_RUSQLITE_RE),
    (("windows", "ntdll", "ntoskrnl", "winapi", "image_dos_header", "image_nt_headers", "pe_parser"), COURSE_FORBIDDEN_WINDOWS_INTERNALS_RE),
    (("macos", "xnu", "mach_msg", "iokit", "kext", "apple-darwin"), COURSE_FORBIDDEN_MACOS_XNU_RE),
)


def verify_course_exclusions(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    low = text.lower()
    if not any(
        any(tok in low for tok in toks) and pat.search(text)
        for toks, pat in _COURSE_EXCLUSION_GROUPS
    ):
        return
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    scope_label = describe_exclusion_scope(rel)
    is_root_readme = rel == pathlib.Path("README.md")

    lines = doc.lines if doc is not None else text.splitlines()
    for line_no, line in enumerate(lines, 1):
        allow_readme_out_of_scope_disclaimer = is_root_readme and bool(
            README_OUT_OF_SCOPE_DISCLAIMER_RE.match(line)
        )
        for m_wasm in COURSE_FORBIDDEN_WASM_RE.finditer(line):
            if allow_readme_out_of_scope_disclaimer and m_wasm.group(0).lower() == "webassembly":
                continue
            errors.append(
                f"{rel}:{line_no}: forbidden WebAssembly reference '{m_wasm.group(0)}' in {scope_label}"
            )
        for m_game in COURSE_FORBIDDEN_GAMEDEV_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden Game Development reference '{m_game.group(0)}' in {scope_label}"
            )
        for m_gui in COURSE_FORBIDDEN_GUI_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden Desktop GUI reference '{m_gui.group(0)}' in {scope_label}"
            )
        for m_rusqlite in COURSE_FORBIDDEN_RUSQLITE_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden rusqlite reference '{m_rusqlite.group(0)}' in {scope_label}"
            )
        for m_win in COURSE_FORBIDDEN_WINDOWS_INTERNALS_RE.finditer(line):
            if (
                allow_readme_out_of_scope_disclaimer
                and re.sub(r"\s+", " ", m_win.group(0).lower()) == "windows internals"
            ):
                continue
            errors.append(
                f"{rel}:{line_no}: forbidden Windows Internals reference '{m_win.group(0)}' in {scope_label}"
            )
        for m_mac in COURSE_FORBIDDEN_MACOS_XNU_RE.finditer(line):
            if (
                allow_readme_out_of_scope_disclaimer
                and re.sub(r"\s+", " ", m_mac.group(0).lower()) == "macos xnu"
            ):
                continue
            errors.append(
                f"{rel}:{line_no}: forbidden macOS XNU reference '{m_mac.group(0)}' in {scope_label}"
            )


def verify_standalone_framing(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject roadmap-only or non-standalone framing phrases in lessons and READMEs."""
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    scope_label = describe_exclusion_scope(rel)
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, line in prose_lines:
        for m in COURSE_FORBIDDEN_ROADMAP_FRAMING_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden non-standalone roadmap framing '{m.group(0)}' in {scope_label}"
            )


def verify_toolchain_policy_prose(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject stale pre-1.100.1 MSRV fallback advice, resolver = "2" baseline framing,
    stale rustc 1.8x+/1.9x+ toolchain pins, and leaked prompt-meta labels across
    Markdown prose and fenced code comments.
    """
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    scope_label = describe_exclusion_scope(rel)
    lines = doc.lines if doc is not None else text.splitlines()
    for line_no, line in enumerate(lines, start=1):
        for pattern, reason in TOOLCHAIN_POLICY_PROSE_RULES:
            for m in pattern.finditer(line):
                errors.append(
                    f"{rel}:{line_no}: {reason} '{m.group(0)}' in {scope_label}"
                )


def verify_companion_crate_links(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Require every lesson under level-*/*.md (excluding README.md) to contain
    at least one valid relative Markdown link outside fenced code blocks whose
    resolved path exists inside examples/ or exercises/.
    """
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    if not is_course_lesson_path(rel):
        return

    resolved_root = snapshot_resolve(repo_root)
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for _, line in prose_lines:
        cleaned = INLINE_CODE_RE.sub("", line)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            target = raw_target.split()[0].strip("<>")
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            raw_path = target.split("#", 1)[0]
            target_path = urllib.parse.unquote(raw_path)
            if not target_path:
                continue
            resolved = snapshot_resolve(file_path.parent / target_path)
            if not snapshot_exists(resolved):
                continue
            try:
                resolved_rel = pathlib.PurePosixPath((_s.rel_posix(resolved) if (_s := get_active_snapshot(resolved_root)) is not None else snapshot_rel_posix(resolved, resolved_root)))
            except ValueError:
                continue
            if resolved_rel.parts and (
                resolved_rel.parts[0] in RUST_WORKSPACE_ROOTS
                or (
                    rel.parts[0] == "principal-judgment"
                    and len(resolved_rel.parts) >= 2
                    and resolved_rel.parts[0] == "principal-judgment"
                    and resolved_rel.parts[1] == "exercises"
                )
            ):
                return

    errors.append(
        f"{rel}: lesson must include at least one valid relative link to 'examples/' or 'exercises/' outside fenced code blocks"
    )


_STARTER_LAB_FACADE_MARKER_RE = re.compile(r"(?:\bStarter Lab\b|مختبر)")


def verify_starter_lab_no_facade_links(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject Starter Lab links targeting zero-`todo!()` `exercises/.../src/*.rs` facades.

    Inspects Starter Lab callouts/bullets (`Starter Lab` or `مختبر`, including multi-line
    bullet/blockquote continuations) across all 12 levels. Explicitly allows `drills/*.rs`
    and any `exercises/.../src/.../*.rs` file that contains at least one `todo!()` stub.
    """
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    if not is_course_lesson_path(rel):
        return

    resolved_root = snapshot_resolve(repo_root)
    lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    n = len(lines)
    reported: Set[Tuple[int, str]] = set()
    todo_cache: Dict[pathlib.Path, bool] = {}

    def _has_todo_stub(rs_path: pathlib.Path) -> bool:
        cached = todo_cache.get(rs_path)
        if cached is not None:
            return cached
        sym_idx = get_rust_symbol_index(rs_path)
        result = any(fn.has_todo_or_unimplemented for fn in sym_idx.functions)
        todo_cache[rs_path] = result
        return result

    def _check_line(line_no: int, line_text: str) -> bool:
        found_exercise_link = False
        cleaned = INLINE_CODE_RE.sub("", line_text)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            target = raw_target.split()[0].strip("<>")
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            raw_path = target.split("#", 1)[0]
            target_path = urllib.parse.unquote(raw_path)
            if not target_path:
                continue
            resolved = snapshot_resolve(file_path.parent / target_path)
            if not snapshot_is_file(resolved):
                continue
            try:
                resolved_rel = pathlib.PurePosixPath((_s.rel_posix(resolved) if (_s := get_active_snapshot(resolved_root)) is not None else snapshot_rel_posix(resolved, resolved_root)))
            except ValueError:
                continue
            parts = resolved_rel.parts
            if not parts or parts[0] != "exercises":
                continue
            found_exercise_link = True
            if "drills" in parts:
                continue
            if len(parts) < 4 or parts[2] != "src" or resolved_rel.suffix != ".rs":
                continue
            if not _has_todo_stub(resolved):
                rel_target = resolved_rel.as_posix()
                key = (line_no, rel_target)
                if key not in reported:
                    reported.add(key)
                    errors.append(
                        f"{rel}:{line_no}: starter-lab-facade lint: Starter Lab links to "
                        f"`{rel_target}` which contains zero `todo!()` stubs (module re-export "
                        "facade); link directly to the concrete exercise submodule containing "
                        "`todo!()` stubs"
                    )
        return found_exercise_link

    for idx, (line_no, line) in enumerate(lines):
        if not _STARTER_LAB_FACADE_MARKER_RE.search(line):
            continue
        has_inline_ex = _check_line(line_no, line)
        stripped_end = line.rstrip()
        is_multiline_header = (
            not has_inline_ex
            or stripped_end.endswith(":")
            or stripped_end.endswith(":**")
        )
        if not is_multiline_header:
            continue

        saw_continuation = False
        j = idx + 1
        while j < n:
            sub_line_no, sub_line = lines[j]
            sub_stripped = sub_line.strip()
            if not sub_stripped:
                if saw_continuation:
                    break
                j += 1
                continue
            if (
                MARKDOWN_HEADING_RE.match(sub_stripped)
                or MARKDOWN_HR_RE.match(sub_stripped)
                or HTML_DETAILS_SUMMARY_RE.match(sub_stripped)
            ):
                break
            is_bullet_or_quote = bool(
                MARKDOWN_LIST_ITEM_RE.match(sub_line)
                or BLOCKQUOTE_PREFIX_RE.match(sub_line)
            )
            if not is_bullet_or_quote:
                break
            saw_continuation = True
            _check_line(sub_line_no, sub_line)
            j += 1
