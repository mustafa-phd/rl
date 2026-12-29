"""Wave 8C Markdown pedagogy, uncompiled-snippet, and shared-primitive parity guardrails."""

from __future__ import annotations

import os
import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from verifier.core import (
    CodeBlock,
    parse_workspace_members,
    strip_fenced_blocks_for_links,
)
from verifier.snapshot import TOMLDecodeError, is_course_lesson_path, is_course_track_dir, load_manifest, snapshot_glob_dirs, snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iterdir, snapshot_read_text, get_active_snapshot, snapshot_rel_posix

SHARED_PRIMITIVE_CRATES: Tuple[str, ...] = (
    "authority-primitives",
    "bounded-io-primitives",
    "checksum-primitives",
    "graphql-guard-primitives",
    "idempotency-primitives",
    "media-primitives",
    "quic-varint-primitives",
    "redact-primitives",
    "rl-alloc-counter",
    "rl-snippet-harness",
    "rl-test-utils",
    "secret-primitives",
    "session-primitives",
    "stack-buf-primitives",
    "token-primitives",
    "ttl-store",
)

_SHARED_PRIMITIVE_COUNT_RE = re.compile(r"(\d+)\s+حزمة\s+بدائيات\s+مشتركة")

_EXAMPLE_PRIMITIVE_REF_RE = re.compile(
    r"examples/(?!level-\d+-)([a-z0-9][a-z0-9-]+)(?:[/`)\s]|$)"
)

_LEVEL_PREFIX_RE = re.compile(r"^(level-\d+)-")

_EXERCISE_LEVEL_RE = re.compile(r"^ex-(\d+)-")

_CORE_LEVEL_SHARED_DEP_CRATES: frozenset[str] = frozenset(
    {
        "authority-primitives",
        "bounded-io-primitives",
        "checksum-primitives",
        "graphql-guard-primitives",
        "media-primitives",
        "quic-varint-primitives",
        "redact-primitives",
        "rl-alloc-counter",
        "rl-test-utils",
        "secret-primitives",
        "stack-buf-primitives",
        "token-primitives",
        "ttl-store",
    }
)

_INTERNAL_HARNESS_CRATES: frozenset[str] = frozenset({"rl-snippet-harness"})

_EXCLUDED_EXERCISE_CRATES: frozenset[str] = frozenset({"ex-guard-kit", "ex-guard-audit"})

_EXCLUDED_TEST_RS_NAMES: frozenset[str] = frozenset({"tests.rs", "unit_tests.rs"})


def _discover_shared_primitive_crates(
    examples_dir: pathlib.Path,
) -> Tuple[Tuple[str, ...], Set[str]]:
    """Derive non-`level-*` shared crates dynamically from `examples/Cargo.toml`."""
    manifest = examples_dir / "Cargo.toml"
    ws_members = parse_workspace_members(manifest) or []
    ws_member_set = set(ws_members)
    dynamic = tuple(
        sorted(member for member in ws_member_set if _extract_level_key(member) is None)
    )
    if dynamic:
        return dynamic, ws_member_set
    return SHARED_PRIMITIVE_CRATES, ws_member_set


def verify_l5_l6_l11_analogy_and_walkthrough_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Compatibility hook retained after relaxing rigid 4-step walkthrough/analogy templates.

    Lessons are free to explain *why* and the security/design invariant in cohesive Arabic
    prose without mandatory `**التشبيه:**` or `**ما يحدث خطوة خطوة:**` / `**شرح خطوةً بخطوة:**`
    mechanical templates. Post-code prose presence is still enforced by
    `verify_post_code_walkthroughs`, and identifier parity for any explicit walkthrough is
    still enforced by `verify_walkthrough_identifier_parity`.
    """
    _ = (file_path, text, repo_root, errors)


def verify_no_uncompiled_ignore_or_no_run_regressions(
    file_path: pathlib.Path,
    rust_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Prevent new `rust,ignore` or `rust,no_run` regressions on host-compilable lesson snippets."""
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    if not is_course_lesson_path(rel):
        return
    rel_posix = rel.as_posix()
    for block in rust_blocks:
        lowered = {tok.lower() for tok in block.info_tokens}
        if "ignore" in lowered or "no_run" in lowered:
            bad_tags = ", ".join(sorted(lowered & {"ignore", "no_run"}))
            errors.append(
                f"{rel_posix}:{block.line_no}: uncompiled-snippet lint: lesson Rust fence uses "
                f"disallowed `{bad_tags}` tag (`{block.info}`); host-compilable snippets "
                "(including Aya eBPF via `aya_ebpf` shim and runnable `build.rs`) must compile "
                "without `ignore`/`no_run`"
            )


def verify_shared_primitive_crates_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify all non-`level-*` shared crates in `examples/Cargo.toml` exist under `examples/`,
    match root `README.md`, and resolve every `examples/<shared-crate>` reference across docs."""
    examples_dir = repo_root / "examples"
    root_readme = repo_root / "README.md"
    if not snapshot_is_dir(examples_dir) or not snapshot_is_file(root_readme):
        return

    manifest = examples_dir / "Cargo.toml"
    expected_shared_crates, ws_members = _discover_shared_primitive_crates(examples_dir)
    readme_text = snapshot_read_text(root_readme)

    check_full_inventory = snapshot_is_file(manifest) and (
        "بدائيات مشتركة" in readme_text
        or any(snapshot_is_file(examples_dir / c / "Cargo.toml") for c in expected_shared_crates)
    )
    if check_full_inventory:
        for crate_name in expected_shared_crates:
            crate_manifest = examples_dir / crate_name / "Cargo.toml"
            if not snapshot_is_file(crate_manifest):
                errors.append(
                    f"examples/{crate_name}/Cargo.toml: shared-primitive-parity lint: required "
                    f"shared primitive crate `{crate_name}` is missing under `examples/`"
                )
            if ws_members and crate_name not in ws_members:
                errors.append(
                    f"examples/Cargo.toml: shared-primitive-parity lint: required shared primitive "
                    f"crate `{crate_name}` is missing from `[workspace] members`"
                )
            if f"examples/{crate_name}" not in readme_text:
                errors.append(
                    f"README.md: shared-primitive-parity lint: required shared primitive crate "
                    f"`examples/{crate_name}/` is not referenced in root `README.md`"
                )

    count_m = _SHARED_PRIMITIVE_COUNT_RE.search(readme_text)
    if count_m:
        declared = int(count_m.group(1))
        if declared != len(expected_shared_crates):
            errors.append(
                f"README.md: shared-primitive-parity lint: declared shared primitive crate count "
                f"({declared}) does not match expected {len(expected_shared_crates)} crates"
            )

    # Verify every shared-primitive reference in root README.md and track dirs exists on disk
    # when an `examples/Cargo.toml` workspace is present.
    if snapshot_is_file(manifest):
        docs_to_scan: List[pathlib.Path] = [root_readme]
        for level_dir in sorted(p for p in snapshot_iterdir(repo_root) if snapshot_is_dir(p) and is_course_track_dir(p.name)):
            for md_file in snapshot_glob_files(level_dir, "*.md"):
                docs_to_scan.append(md_file)

        for doc in docs_to_scan:
            rel_posix = (_s.rel_posix(doc) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(doc, repo_root))
            doc_text = snapshot_read_text(doc)
            seen_missing: set[str] = set()
            for line_no, raw_line in strip_fenced_blocks_for_links(doc_text):
                for m in _EXAMPLE_PRIMITIVE_REF_RE.finditer(raw_line):
                    ref_crate = m.group(1)
                    if ref_crate in seen_missing:
                        continue
                    if not snapshot_is_file(examples_dir / ref_crate / "Cargo.toml"):
                        seen_missing.add(ref_crate)
                        errors.append(
                            f"{rel_posix}:{line_no}: shared-primitive-parity lint: referenced "
                            f"shared primitive crate `examples/{ref_crate}` does not exist under `examples/`"
                        )

    level_prose = _collect_level_lesson_prose(repo_root)
    _verify_level_cargo_shared_crate_parity(examples_dir, level_prose, errors)
    verify_workspace_production_module_parity(repo_root, errors, _level_prose=level_prose)


def _extract_level_key(dir_name: str) -> Optional[str]:
    m = _LEVEL_PREFIX_RE.match(dir_name)
    return m.group(1) if m else None


def _collect_level_lesson_prose(repo_root: pathlib.Path) -> Dict[str, Tuple[str, str]]:
    """Map each `level-XX` key to `(level_dir_name, combined_non_fenced_lesson_text)`."""
    level_prose: Dict[str, Tuple[str, str]] = {}
    for level_dir in sorted(p for p in snapshot_iterdir(repo_root) if snapshot_is_dir(p) and is_course_track_dir(p.name)):
        lvl_key = _extract_level_key(level_dir.name)
        if not lvl_key:
            continue
        chunks: List[str] = []
        for md_file in snapshot_glob_files(level_dir, "*.md"):
            if md_file.name == "README.md":
                continue
            raw_text = snapshot_read_text(md_file)
            chunks.append("\n".join(line for _, line in strip_fenced_blocks_for_links(raw_text)))
        level_prose[lvl_key] = (level_dir.name, "\n".join(chunks))
    return level_prose


def _parse_cargo_shared_deps(manifest_path: pathlib.Path) -> Set[str]:
    """Return shared primitive crates declared in `[dependencies]` or `[dev-dependencies]`."""
    try:
        parsed = load_manifest(manifest_path)
    except (OSError, TOMLDecodeError):
        return set()
    found: Set[str] = set()
    for section in ("dependencies", "dev-dependencies"):
        table = parsed.get(section)
        if not isinstance(table, dict):
            continue
        for dep_key, dep_spec in table.items():
            pkg_name = (
                dep_spec.get("package", dep_key) if isinstance(dep_spec, dict) else dep_key
            )
            if pkg_name in _CORE_LEVEL_SHARED_DEP_CRATES:
                found.add(pkg_name)
            elif dep_key in _CORE_LEVEL_SHARED_DEP_CRATES:
                found.add(dep_key)
    return found


def _verify_level_cargo_shared_crate_parity(
    examples_dir: pathlib.Path,
    level_prose: Dict[str, Tuple[str, str]],
    errors: List[str],
) -> None:
    """Require each level's lessons to reference every shared primitive crate its examples depend on."""
    required_by_level: Dict[str, Dict[str, List[str]]] = {}
    for ex_dir in sorted(p for p in snapshot_iterdir(examples_dir) if snapshot_is_dir(p) and _extract_level_key(p.name) is not None):
        manifest = ex_dir / "Cargo.toml"
        lvl_key = _extract_level_key(ex_dir.name)
        if not snapshot_is_file(manifest) or not lvl_key:
            continue
        for shared_crate in sorted(_parse_cargo_shared_deps(manifest)):
            required_by_level.setdefault(lvl_key, {}).setdefault(shared_crate, []).append(
                ex_dir.name
            )

    for lvl_key, crate_map in sorted(required_by_level.items()):
        lvl_name, prose = level_prose.get(lvl_key, (lvl_key, ""))
        for shared_crate, ex_crates in sorted(crate_map.items()):
            if f"examples/{shared_crate}" not in prose:
                dep_list = ", ".join(ex_crates)
                errors.append(
                    f"{lvl_name}/: shared-primitive-parity lint: `{dep_list}` depends on "
                    f"shared crate `{shared_crate}`, but no lesson in `{lvl_name}/` references "
                    f"`examples/{shared_crate}`"
                )


def _is_excluded_test_rs(rel_src_parts: Tuple[str, ...], filename: str) -> bool:
    """Return True for test-only Rust files under `examples/level-*/src/`."""
    if "tests" in rel_src_parts:
        return True
    return (
        filename in _EXCLUDED_TEST_RS_NAMES
        or filename.endswith("_tests.rs")
        or filename.startswith("tests_")
    )


def _iter_non_test_rs_files(src_dir: pathlib.Path, repo_root: pathlib.Path) -> List[str]:
    """Return sorted repo-relative POSIX paths of non-test `.rs` files under `src_dir`."""
    results: List[str] = []
    src_rel = (_s.rel_posix(src_dir) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(src_dir, repo_root))
    src_prefix = f"{src_rel}/" if src_rel and src_rel != "." else ""
    for rel_posix, rs_path in snapshot_iter_rs_entries(src_dir, repo_root):
        sub_rel = rel_posix[len(src_prefix):] if src_prefix and rel_posix.startswith(src_prefix) else rel_posix
        sub_parts = pathlib.PurePosixPath(sub_rel).parts
        if "tests" in sub_parts or _is_excluded_test_rs(sub_parts, rs_path.name):
            continue
        results.append(rel_posix)
    return results


def _collect_level_with_readme_and_guides_prose(
    repo_root: pathlib.Path,
    level_prose: Dict[str, Tuple[str, str]],
) -> Tuple[Dict[str, Tuple[str, str]], str]:
    """Return `(level_with_readme_prose, all_docs_prose)` combining lessons, level READMEs,
    and shared architecture guides."""
    level_with_readme: Dict[str, Tuple[str, str]] = {}
    all_chunks: List[str] = []
    for lvl_key, (lvl_name, lesson_text) in level_prose.items():
        chunks = [lesson_text]
        readme = repo_root / lvl_name / "README.md"
        if snapshot_is_file(readme):
            readme_text = "\n".join(
                line for _, line in strip_fenced_blocks_for_links(snapshot_read_text(readme))
            )
            chunks.append(readme_text)
        joined = "\n".join(chunks)
        level_with_readme[lvl_key] = (lvl_name, joined)
        all_chunks.append(joined)
    for guide_dir_name in ("principal-judgment", "capstones"):
        guide_dir = repo_root / guide_dir_name
        if not snapshot_is_dir(guide_dir):
            continue
        for md_file in snapshot_glob_files(guide_dir, "*.md"):
            all_chunks.append(
                "\n".join(
                        line
                        for _, line in strip_fenced_blocks_for_links(snapshot_read_text(md_file))
                    )
                )
    return level_with_readme, "\n".join(all_chunks)


def verify_workspace_production_module_parity(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    _level_prose: Optional[Dict[str, Tuple[str, str]]] = None,
) -> None:
    """Require every non-test `.rs` module under `examples/level-*/src/`,
    `exercises/ex-01..12/src/`, and shared primitive crates under `examples/` to be
    referenced in its owning level lessons/README or consuming architecture docs."""
    examples_dir = repo_root / "examples"
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(examples_dir) and not snapshot_is_dir(exercises_dir):
        return

    level_prose = _level_prose if _level_prose is not None else _collect_level_lesson_prose(repo_root)
    level_with_readme, all_docs_prose = _collect_level_with_readme_and_guides_prose(repo_root, level_prose)

    if snapshot_is_dir(examples_dir):
        for ex_dir in sorted(p for p in snapshot_iterdir(examples_dir) if snapshot_is_dir(p) and _extract_level_key(p.name) is not None):
            src_dir = ex_dir / "src"
            lvl_key = _extract_level_key(ex_dir.name)
            if not snapshot_is_dir(src_dir) or not lvl_key:
                continue
            lvl_name, prose = level_prose.get(lvl_key, (lvl_key, ""))
            for rel_posix in _iter_non_test_rs_files(src_dir, repo_root):
                if rel_posix not in prose:
                    errors.append(
                        f"{rel_posix}: workspace-module-parity lint: non-test production module "
                        f"`{rel_posix}` is not referenced in any lesson under `{lvl_name}/`"
                    )

        discovered_shared, _ = _discover_shared_primitive_crates(examples_dir)
        primitive_dirs: Set[pathlib.Path] = {
            examples_dir / c
            for c in discovered_shared
            if c not in _INTERNAL_HARNESS_CRATES and snapshot_is_dir(examples_dir / c)
        }
        primitive_dirs.update(snapshot_glob_dirs(examples_dir, "*-primitives"))
        for prim_dir in sorted(primitive_dirs):
            src_dir = prim_dir / "src"
            if not snapshot_is_dir(src_dir):
                continue
            for rel_posix in _iter_non_test_rs_files(src_dir, repo_root):
                if rel_posix not in all_docs_prose:
                    errors.append(
                        f"{rel_posix}: workspace-module-parity lint: shared primitive submodule "
                        f"`{rel_posix}` is not referenced in any consuming level lesson or "
                        "architecture guide"
                    )

    if snapshot_is_dir(exercises_dir):
        for ex_dir in snapshot_glob_dirs(exercises_dir, "ex-*"):
            if ex_dir.name in _EXCLUDED_EXERCISE_CRATES:
                continue
            m = _EXERCISE_LEVEL_RE.match(ex_dir.name)
            src_dir = ex_dir / "src"
            if not m or not snapshot_is_dir(src_dir):
                continue
            lvl_key = f"level-{m.group(1)}"
            lvl_name, prose = level_with_readme.get(lvl_key, (lvl_key, ""))
            for rel_posix in _iter_non_test_rs_files(src_dir, repo_root):
                if rel_posix not in prose:
                    errors.append(
                        f"{rel_posix}: workspace-module-parity lint: non-test exercise module "
                        f"`{rel_posix}` is not referenced in `{lvl_name}/` lessons or `README.md`"
                    )
