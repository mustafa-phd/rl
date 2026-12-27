"""Reverse `pub mod`, lesson-range, and exercise sub-crate catalog parity checks."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Set, Tuple
from verifier.core import (
    MARKDOWN_TABLE_SEP_RE, _parse_workspace_members, strip_fenced_blocks_for_links,
)
from verifier.rust_audit import symbol_index_via_audit
from verifier.snapshot import snapshot_read_text

from .miri_block import (
    _EXAMPLE_README_ROW_CRATE_RE, _EXERCISE_README_ROW_CRATE_RE, _LEVEL_PREFIX_RE,
)

_LESSON_FILE_NUM_RE = re.compile(r"^(\d{2})([a-z])?-")
_LESSON_ID_RE = re.compile(r"(?<!\d)(\d{1,2})\.(\d+)([بجد]?)(?!\d)")
_LESSON_RANGE_RE = re.compile(
    r"(?<!\d)(\d{1,2})\.(\d+)([بجد]?)\s*[–-]\s*(?:\d{1,2}\.)?(\d+)([بجد]?)(?!\d)"
)
_PROC_MACRO_TRUE_RE = re.compile(r"(?m)^\s*proc-macro\s*=\s*true\b")
_ARABIC_SUFFIX_MAP = {"b": "ب", "c": "ج", "d": "د"}
_LEVEL_README_MOD_SUMMARY_EXEMPTIONS: Dict[str, frozenset[str]] = {
    "level-04-tokio": frozenset({"async_internals", "bft_dst", "blocking_isolation", "raft_dst"}),
}


def _extract_crate_pub_mods(lib_rs: pathlib.Path) -> Set[str]:
    """Return exported `pub mod` names in `lib.rs` (excluding private, `pub(crate)`, and `#[cfg(test)]`)."""
    if not lib_rs.is_file():
        return set()
    sym_idx = symbol_index_via_audit(snapshot_read_text(lib_rs))
    return {
        m.name
        for m in sym_idx.mods
        if m.visibility == "pub"
        and not m.in_cfg_test
        and not m.in_fn_body
        and not m.is_deprecated
    }


def _collect_level_dirs(repo_root: pathlib.Path) -> Dict[str, pathlib.Path]:
    out: Dict[str, pathlib.Path] = {}
    for entry in sorted(repo_root.iterdir()):
        if entry.is_dir():
            m = _LEVEL_PREFIX_RE.match(entry.name)
            if m is not None:
                out[m.group(1)] = entry
    return out


def verify_examples_reverse_pub_mod_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every exported `pub mod` in `examples/level-*/src/lib.rs` is listed in
    `examples/README.md` and its matching `level-*/README.md`."""
    examples_dir = repo_root / "examples"
    readme_path = examples_dir / "README.md"
    if not examples_dir.is_dir() or not readme_path.is_file():
        return

    row_map: Dict[str, Tuple[int, str, str]] = {}
    for line_no, line in strip_fenced_blocks_for_links(snapshot_read_text(readme_path)):
        stripped = line.strip()
        if stripped.startswith("|") and not MARKDOWN_TABLE_SEP_RE.match(stripped):
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if len(cells) >= 3:
                cm = _EXAMPLE_README_ROW_CRATE_RE.search(cells[0])
                if cm is not None:
                    row_map[cm.group(1)] = (line_no, cells[1], cells[2])

    level_dirs = _collect_level_dirs(repo_root)
    for crate_dir in sorted(examples_dir.iterdir()):
        if not crate_dir.is_dir():
            continue
        lm = _LEVEL_PREFIX_RE.match(crate_dir.name)
        if lm is None:
            continue
        crate_name, level_num = crate_dir.name, lm.group(1)
        pub_mods = _extract_crate_pub_mods(crate_dir / "src" / "lib.rs")
        if not pub_mods:
            continue

        row_info = row_map.get(crate_name)
        if row_info is not None:
            line_no, level_cell, desc_cell = row_info
            for mod_name in sorted(pub_mods):
                if not re.search(rf"\b{re.escape(mod_name)}\b", desc_cell):
                    errors.append(
                        f"examples/README.md:{line_no}: example-reverse-mod-parity lint: "
                        f"exported `pub mod {mod_name}` in `examples/{crate_name}/src/lib.rs` "
                        f"is missing from the `{crate_name}` table row"
                    )
            if "عابر للمستويات" in level_cell:
                continue

        level_dir = level_dirs.get(level_num)
        lvl_readme = level_dir / "README.md" if level_dir is not None else None
        if lvl_readme is not None and lvl_readme.is_file():
            lvl_text = snapshot_read_text(lvl_readme)
            lvl_rel = lvl_readme.relative_to(repo_root).as_posix()
            exempt = _LEVEL_README_MOD_SUMMARY_EXEMPTIONS.get(crate_name, frozenset())
            for mod_name in sorted(pub_mods - exempt):
                if not re.search(rf"\b{re.escape(mod_name)}\b", lvl_text):
                    errors.append(
                        f"{lvl_rel}: example-reverse-mod-parity lint: exported "
                        f"`pub mod {mod_name}` in `examples/{crate_name}/src/lib.rs` "
                        f"is missing from `{lvl_rel}`"
                    )


def verify_examples_lesson_range_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Validate lesson numbers and ranges in `examples/README.md` against actual lesson files,
    single-crate level spans, crate docstrings, and `proc-macro = true` attribution."""
    examples_dir = repo_root / "examples"
    readme_path = examples_dir / "README.md"
    if not examples_dir.is_dir() or not readme_path.is_file():
        return

    level_dirs = _collect_level_dirs(repo_root)
    level_lessons: Dict[int, Dict[str, str]] = {}
    for level_num, ldir in level_dirs.items():
        lvl_int = int(level_num)
        lmap: Dict[str, str] = {}
        for md in sorted(ldir.glob("*.md")):
            if md.name == "README.md":
                continue
            fm = _LESSON_FILE_NUM_RE.match(md.name)
            if fm is not None:
                suf = _ARABIC_SUFFIX_MAP.get(fm.group(2) or "", "")
                lmap[f"{lvl_int}.{int(fm.group(1))}{suf}"] = md.name
        level_lessons[lvl_int] = lmap

    level_crates: Dict[str, List[str]] = {}
    for entry in sorted(examples_dir.iterdir()):
        if entry.is_dir():
            lm = _LEVEL_PREFIX_RE.match(entry.name)
            if lm is not None:
                level_crates.setdefault(lm.group(1), []).append(entry.name)

    for line_no, line in strip_fenced_blocks_for_links(snapshot_read_text(readme_path)):
        stripped = line.strip()
        if not stripped.startswith("|") or MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 3:
            continue
        cm = _EXAMPLE_README_ROW_CRATE_RE.search(cells[0])
        if cm is None:
            continue
        crate_name = cm.group(1)
        lm = _LEVEL_PREFIX_RE.match(crate_name)
        if lm is None or "عابر للمستويات" in cells[1]:
            continue
        level_num, lvl_int = lm.group(1), int(lm.group(1))
        lessons_map = level_lessons.get(lvl_int, {})
        if not lessons_map:
            continue

        refs = [
            f"{lvl_int}.{m.group(2)}{m.group(3)}"
            for m in _LESSON_ID_RE.finditer(cells[1])
            if int(m.group(1)) == lvl_int
        ]
        for lid in refs:
            if lid not in lessons_map:
                errors.append(
                    f"examples/README.md:{line_no}: example-lesson-range-parity lint: "
                    f"crate `{crate_name}` references non-existent lesson `{lid}`"
                )

        if len(level_crates.get(level_num, [])) == 1 and refs:
            disk_bases = {int(k.split(".")[1].rstrip("بجد")) for k in lessons_map}
            ref_bases = {int(r.split(".")[1].rstrip("بجد")) for r in refs}
            if max(ref_bases) != max(disk_bases) or min(ref_bases) != min(disk_bases):
                errors.append(
                    f"examples/README.md:{line_no}: example-lesson-range-parity lint: "
                    f"sole crate `{crate_name}` maps lessons {min(ref_bases)}–{max(ref_bases)} "
                    f"but level {lvl_int} has lessons {min(disk_bases)}–{max(disk_bases)}"
                )

        crate_dir = examples_dir / crate_name
        lib_rs = crate_dir / "src" / "lib.rs"
        if lib_rs.is_file() and refs:
            ref_bases = {int(r.split(".")[1].rstrip("بجد")) for r in refs}
            doc_lines = "\n".join(
                ln for ln in snapshot_read_text(lib_rs).splitlines() if ln.lstrip().startswith("//!")
            )
            for rm in _LESSON_RANGE_RE.finditer(doc_lines):
                if int(rm.group(1)) != lvl_int:
                    continue
                start_base, end_base = int(rm.group(2)), int(rm.group(4))
                if start_base < min(ref_bases) or end_base > max(ref_bases):
                    start_id = f"{lvl_int}.{rm.group(2)}{rm.group(3)}"
                    end_id = f"{lvl_int}.{rm.group(4)}{rm.group(5)}"
                    errors.append(
                        f"examples/README.md:{line_no}: example-lesson-range-parity lint: "
                        f"crate `{crate_name}` docstring declares lessons `{start_id}–{end_id}` "
                        f"which extends outside `examples/README.md` (`{cells[1]}`)"
                    )

        cargo_toml = crate_dir / "Cargo.toml"
        if cargo_toml.is_file() and _PROC_MACRO_TRUE_RE.search(snapshot_read_text(cargo_toml)):
            proc_lids = {k for k, fn in lessons_map.items() if "procedural" in fn}
            if proc_lids and not (set(refs) & proc_lids):
                expected = ", ".join(sorted(proc_lids))
                errors.append(
                    f"examples/README.md:{line_no}: example-lesson-range-parity lint: "
                    f"`proc-macro = true` crate `{crate_name}` must map to procedural-macro "
                    f"lesson ({expected}), not `{cells[1]}`"
                )


def verify_exercises_catalog_subcrate_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify nested workspace sub-crates in `exercises/Cargo.toml` and core lab modules
    (`src/mutation_lab.rs`, `tests/ui_diagnostics.rs`) appear in `exercises/README.md` rows."""
    exercises_dir = repo_root / "exercises"
    manifest_path = exercises_dir / "Cargo.toml"
    readme_path = exercises_dir / "README.md"
    if not manifest_path.is_file() or not readme_path.is_file():
        return

    members = [m.strip().rstrip("/") for m in _parse_workspace_members(manifest_path) if m.strip()]
    rows: Dict[str, Tuple[int, str]] = {}
    for line_no, line in strip_fenced_blocks_for_links(snapshot_read_text(readme_path)):
        stripped = line.strip()
        if stripped.startswith("|") and not MARKDOWN_TABLE_SEP_RE.match(stripped):
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if len(cells) >= 4:
                cm = _EXERCISE_README_ROW_CRATE_RE.search(cells[0])
                if cm is not None:
                    rows[cm.group(1)] = (line_no, line)

    for member in members:
        if "/" in member:
            parent, sub = member.split("/", 1)[0], member.rsplit("/", 1)[-1]
            if parent in rows and sub not in rows[parent][1]:
                errors.append(
                    f"exercises/README.md:{rows[parent][0]}: exercise-subcrate-parity lint: "
                    f"workspace sub-crate `{member}` from `exercises/Cargo.toml` is missing "
                    f"from the `{parent}` table row"
                )
        elif member in rows:
            line_no, row_text = rows[member]
            for rel_core in ("src/mutation_lab.rs", "tests/ui_diagnostics.rs"):
                if (exercises_dir / member / rel_core).is_file() and rel_core not in row_text:
                    errors.append(
                        f"exercises/README.md:{line_no}: exercise-subcrate-parity lint: "
                        f"core lab file `{rel_core}` in `exercises/{member}` is missing "
                        f"from the `{member}` table row"
                    )
