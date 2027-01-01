"""Submodule `starter_tests_fail` for `verifier.exercise_checks`."""

from __future__ import annotations

import dataclasses
import pathlib
import re
import subprocess
from typing import Dict, List, Optional, Set, Tuple, Union
from verifier.cargo_checks import (
    discover_helper_exercise_crates, discover_loom_exercise_crates,
    extract_compile_fail_doctests,
)
from verifier.core import (
    EX_CRATE_LEVEL_RE,
    CompileFailDoctest, Stats, WAVE2_STATE_BOUND_RE, find_matching_angle,
    first_diagnostic_line, normalize_level_prefixes, parse_workspace_members,
    MOD_SEALED_OR_PRIVATE_RE,
)
from verifier.core.shared_patterns import WHERE_SELF_SIZED_RE
from verifier.rust_audit import lex_rust2024_via_audit, symbol_index_via_audit
from verifier.snapshot import snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix, snapshot_resolve

from .companion_api_parity import _WORD_TOKEN_RE
from .exercise_test_counts import _verify_loom_starter_tests_fail, parse_cargo_test_output


def verify_starter_tests_fail(
    repo_root: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
    only_levels: Optional[Set[str]] = None,
) -> None:
    """Verify every starter crate in `exercises/` compiles its tests and produces 0 passing tests,
    while running helper crates (`[package.metadata.rl] role = "helper"`) directly expecting exit 0."""
    exercises_dir = repo_root / "exercises"
    exercises_manifest = exercises_dir / "Cargo.toml"
    if not snapshot_is_file(exercises_manifest):
        return

    helper_crates = discover_helper_exercise_crates(repo_root)
    has_lockfile = snapshot_is_file(exercises_dir / "Cargo.lock")

    scoped_packages: Optional[List[str]] = None
    if only_levels is not None:
        norm_levels = normalize_level_prefixes(only_levels)
        members = parse_workspace_members(exercises_manifest) or []
        helper_names = {pkg for pkg, _ in helper_crates}
        scoped_packages = []
        for member in members:
            if "/" in member or member in helper_names:
                continue
            m = EX_CRATE_LEVEL_RE.match(member)
            if m and f"level-{int(m.group(1)):02d}" in norm_levels:
                scoped_packages.append(member)
        if not scoped_packages:
            return
    else:
        for helper_pkg, _helper_manifest in helper_crates:
            for feat_label, extra_flags in (
                ("default-features", ()),
                ("all-features", ("--all-features",)),
            ):
                helper_cmd = ["cargo", "test"]
                if has_lockfile:
                    helper_cmd.append("--locked")
                helper_cmd.extend(
                    [
                        "--manifest-path",
                        str(exercises_manifest),
                        "-p",
                        helper_pkg,
                        *extra_flags,
                    ]
                )
                try:
                    helper_comp = subprocess.run(
                        helper_cmd, capture_output=True, text=True, timeout=300
                    )
                except subprocess.TimeoutExpired:
                    errors.append(
                        f"exercises/Cargo.toml: helper-crate lint ({helper_pkg}): "
                        f"[{feat_label}] cargo test timed out after 300s"
                    )
                    break
                if helper_comp.returncode != 0:
                    detail = first_diagnostic_line(helper_comp.stderr or helper_comp.stdout)
                    errors.append(
                        f"exercises/Cargo.toml: helper-crate lint ({helper_pkg}): "
                        f"[{feat_label}] helper crate tests failed (exit {helper_comp.returncode}: {detail})"
                    )
                    break
                if verbose:
                    print(
                        f"  [OK helper-crate] exercises/Cargo.toml ({helper_pkg}, {feat_label}): tests passed"
                    )

    cmd = ["cargo", "test"]
    if has_lockfile:
        cmd.append("--locked")
    cmd.extend(["--manifest-path", str(exercises_manifest)])
    if scoped_packages is not None:
        for pkg in scoped_packages:
            cmd.extend(["-p", pkg])
    else:
        cmd.append("--workspace")
    cmd.extend(["--all-features", "--tests", "--no-fail-fast"])
    if scoped_packages is None:
        for helper_pkg, _helper_manifest in helper_crates:
            cmd.extend(["--exclude", helper_pkg])
    cmd.extend(["--", "--skip", "drill_harness_self_checks"])

    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        errors.append(
            "exercises/Cargo.toml: starter-fail lint: cargo test timed out after 300s"
        )
        return

    summary = parse_cargo_test_output(comp.stdout, comp.stderr)
    if summary.compile_error:
        detail = first_diagnostic_line(comp.stderr or comp.stdout)
        errors.append(
            f"exercises/Cargo.toml: starter-fail lint: starter test compilation failed ({detail})"
        )
        return

    if summary.summaries_found == 0 or (summary.passed + summary.failed) == 0:
        detail = first_diagnostic_line(comp.stderr or comp.stdout)
        errors.append(
            "exercises/Cargo.toml: starter-fail lint: zero starter tests discovered "
            f"({detail})"
        )
        return

    if summary.passed > 0 or summary.passing_tests:
        preview = ", ".join(summary.passing_tests[:10])
        if len(summary.passing_tests) > 10:
            preview += f", ... (+{len(summary.passing_tests) - 10} more)"
        names_note = f" [{preview}]" if preview else ""
        errors.append(
            f"exercises/Cargo.toml: starter-fail lint: expected 0 passing starter tests, "
            f"but {summary.passed} passed{names_note}"
        )
        return

    if comp.returncode == 0:
        errors.append(
            "exercises/Cargo.toml: starter-fail lint: cargo test unexpectedly exited with "
            "status 0 (expected all starter tests to fail)"
        )
        return

    stats.starter_tests_failed = summary.failed
    if verbose:
        print(
            f"  [OK starter-fail] exercises/Cargo.toml: "
            f"0 passed, {summary.failed} failed across {summary.summaries_found} test target(s)"
        )

    loom_crates = discover_loom_exercise_crates(repo_root)
    if scoped_packages is not None:
        scoped_set = set(scoped_packages)
        loom_crates = [(pkg, path) for pkg, path in loom_crates if pkg in scoped_set]
    if loom_crates:
        _verify_loom_starter_tests_fail(
            exercises_dir, exercises_manifest, loom_crates, stats, errors, verbose
        )


# ---------------------------------------------------------------------------
# Wave 2 Permanent Anti-Regression Guardrails
# ---------------------------------------------------------------------------



_WAVE2_SEALED_TRAIT_RE = re.compile(
    r"\bpub\s+trait\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*<[^>{;]*>)?\s*:[^{;]*\bSealed\b"
)


_WAVE2_GENERIC_STRUCT_HEAD_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)\s*<"
)


def _extract_typestate_symbols_in_source(masked_code: str) -> List[str]:
    """Return sorted typestate trait/struct names defined in `masked_code`.

    Detects:
      1. Sealed typestate / capability traits (`mod sealed`/`mod private` +
         `pub trait ...: ...Sealed`).
      2. Generic typestate state-machine structs (`struct Foo<..., S: ...State>`
         or `struct Foo<..., S: sealed::Sealed>` including `where`-clause bounds).
    """
    symbols: Set[str] = set()
    has_sealed_mod = bool(MOD_SEALED_OR_PRIVATE_RE.search(masked_code))
    if has_sealed_mod:
        for m in _WAVE2_SEALED_TRAIT_RE.finditer(masked_code):
            symbols.add(m.group(1))

    for m in _WAVE2_GENERIC_STRUCT_HEAD_RE.finditer(masked_code):
        struct_name = m.group(1)
        lt_idx = m.end() - 1
        gt_idx = find_matching_angle(masked_code, lt_idx)
        if gt_idx is None:
            continue
        generic_params = masked_code[lt_idx + 1 : gt_idx]
        # Scan up to the struct body delimiter (`{`, `;`, or `(`) to capture optional `where` clauses.
        tail_end = len(masked_code)
        for delim in ("{", ";", "("):
            idx = masked_code.find(delim, gt_idx + 1)
            if idx != -1 and idx < tail_end:
                tail_end = idx
        where_tail = masked_code[gt_idx + 1 : tail_end]
        if WAVE2_STATE_BOUND_RE.search(generic_params) or WAVE2_STATE_BOUND_RE.search(
            where_tail
        ):
            symbols.add(struct_name)

    return sorted(symbols)


def verify_exercise_typestate_compile_fail_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    scoped_crates: Optional[Set[str]] = None,
) -> None:
    """Require pinned `compile_fail,E####` doctests for every exercise typestate source file.

    Automatically discovers every `exercises/ex-*/src/**/*.rs` file defining a sealed
    typestate / capability trait (`mod sealed`/`mod private` + `pub trait ...: ...Sealed`)
    or generic typestate state-machine struct (`struct Foo<S: ...State>`), and verifies
    that the file (or its parent exercise crate's `src/lib.rs` public docs referencing
    the detected symbol) contains at least one pinned `compile_fail,E####` doctest.
    """
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return

    lib_doctest_cache: Dict[pathlib.Path, List[CompileFailDoctest]] = {}

    for rel_posix, rs_file in snapshot_iter_rs_entries(exercises_dir, repo_root):
        rel = pathlib.PurePosixPath(rel_posix)
        if len(rel.parts) < 4 or not rel.parts[1].startswith("ex-") or rel.parts[2] != "src":
            continue
        if any(part in ("target", ".git") for part in rel.parts):
            continue
        if scoped_crates is not None and rel.parts[1] not in scoped_crates:
            continue

        text = snapshot_read_text(rs_file)
        masked = lex_rust2024_via_audit(text).masked_code
        typestate_symbols = _extract_typestate_symbols_in_source(masked)
        if not typestate_symbols:
            continue

        allow_plain_compile_fail = len(rel.parts) >= 2 and rel.parts[1] == "ex-02-typestate"
        file_coded = [
            dt
            for dt in extract_compile_fail_doctests(rs_file, text)
            if dt.expected_codes or allow_plain_compile_fail
        ]
        if file_coded:
            continue

        # Fallback: check parent exercise crate's `src/lib.rs` public docs for a pinned
        # `compile_fail,E####` doctest (or plain `compile_fail` for `ex-02-typestate`)
        # that references at least one detected symbol.
        crate_dir = repo_root / rel.parts[0] / rel.parts[1]
        lib_rs = crate_dir / "src" / "lib.rs"
        covered_in_lib = False
        if snapshot_is_file(lib_rs) and snapshot_resolve(lib_rs) != snapshot_resolve(rs_file):
            if lib_rs not in lib_doctest_cache:
                lib_text = snapshot_read_text(lib_rs)
                lib_doctest_cache[lib_rs] = [
                    dt
                    for dt in extract_compile_fail_doctests(lib_rs, lib_text)
                    if dt.expected_codes or allow_plain_compile_fail
                ]
            sym_re = re.compile(
                r"\b(?:" + "|".join(re.escape(sym) for sym in typestate_symbols) + r")\b"
            )
            for dt in lib_doctest_cache[lib_rs]:
                if sym_re.search(dt.body):
                    covered_in_lib = True
                    break

        if not covered_in_lib:
            syms_fmt = ", ".join(f"`{sym}`" for sym in typestate_symbols)
            errors.append(
                f"{rel.as_posix()}:1: exercise-typestate-compile-fail lint: defines sealed "
                f"typestate/capability symbol(s) {syms_fmt} without any pinned "
                "`/// ```compile_fail,E####` doctest in this file (or referencing it in "
                "the crate's `src/lib.rs` docs); add at least one pinned `compile_fail,E####` "
                "doctest proving invalid transitions (`E0599`), encapsulation (`E0451`/`E0423`), "
                "or trait sealing (`E0277`)"
            )


_WAVE2_DRILL_GIVEAWAY_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"خطأ\s+مقصود|مقصود\s*:"),
        "explicit Arabic intentional-error giveaway marker (`خطأ مقصود` / `مقصود:`)",
    ),
    (
        re.compile(r"\b(?:TODO|FIXME)\s*:"),
        "explicit `TODO:` / `FIXME:` fix recipe marker",
    ),
)


_WAVE2_DRILL_FIX_SYNTAX_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        WHERE_SELF_SIZED_RE,
        "verbatim Rust fix syntax `where Self: Sized`",
    ),
    (
        re.compile(r"\bPhantomData\s*<\s*fn\s*\("),
        "verbatim Rust fix syntax `PhantomData<fn(...)>`",
    ),
    (
        re.compile(r"\bfor\s*<\s*'[A-Za-z_][A-Za-z0-9_]*"),
        "verbatim HRTB fix syntax `for<'...>`",
    ),
    (
        re.compile(r"\bimpl\s+Iterator\b"),
        "verbatim Rust fix syntax `impl Iterator`",
    ),
    (
        re.compile(r"\bCow::Borrowed\b"),
        "verbatim Rust fix syntax `Cow::Borrowed`",
    ),
    (
        re.compile(r"\b(?:std::)?thread::scope\b"),
        "verbatim Rust fix syntax `thread::scope`",
    ),
    (
        re.compile(r"\b(?:std::)?pin::pin!\b"),
        "verbatim Rust fix syntax `pin::pin!`",
    ),
    (
        re.compile(r"\bread_unaligned\b|\baddr_of!\b"),
        "verbatim Rust fix syntax `read_unaligned` / `addr_of!`",
    ),
    (
        re.compile(r"\bimpl\s+From\s*<|\bFrom\s*<\s*ParseIntError\s*>"),
        "verbatim Rust fix syntax `impl From<...>`",
    ),
)


_WAVE2_DRILL_REPR_ATTR_RE = re.compile(r"#\[\s*repr\s*\([^)\]]*\)\s*\]|#\[\s*repr\s*\(")


_WAVE2_DRILL_UNSAFE_ATTR_RE = re.compile(r"#\[\s*unsafe\s*\([^)\]]*\)\s*\]|#\[\s*unsafe\s*\(")


_WAVE2_SAFETY_COMMENT_RE = re.compile(r"^//\s*SAFETY\s*:", re.IGNORECASE)


_WAVE2_SAFETY_DOC_HEADING_RE = re.compile(r"^///\s*#\s*Safety\b", re.IGNORECASE)


_WAVE2_DOC_HEADING_RE = re.compile(r"^///\s*#")


def _normalize_rust_attr(raw_attr: str) -> str:
    return re.sub(r"\s+", " ", raw_attr).strip()


_REQUIRED_COMPILE_FAIL_PROBE_CRATES: Tuple[Tuple[str, int, int], ...] = (
    ("ex-02-typestate", 3, 0),
    ("ex-03-errors-and-macros", 4, 0),
    ("ex-04-atomics", 4, 2),
    ("ex-05-web-db", 4, 2),
    ("ex-06-web-security", 8, 0),
    ("ex-07-unsafe-ffi", 2, 4),
    ("ex-08-perf-swar", 0, 4),
    ("ex-09-constant-time", 2, 4),
    ("ex-10-nostd-mmio", 4, 0),
    ("ex-11-hardening", 4, 2),
    ("ex-12-invariants", 8, 2),
    ("ex-20-network-edge", 31, 31),
)

_EXPECT_EXTERNAL_COMPILE_FAIL_RE = re.compile(r"\.\s*expect_external_compile_fail\s*\(")
_EXTERNAL_COMPILE_FAIL_SPEC_RE = re.compile(r"\bExternalCompileFailSpec\s*::\s*new\s*\(")
_FORBID_TRAIT_COMPILE_FAIL_RE = re.compile(r"\.\s*forbid_trait_compile_fail\s*\(")
_FORBID_TRAITS_COMPILE_FAIL_RE = re.compile(
    r"\.\s*forbid_traits_compile_fail\s*\([^;]*?&\s*\[([^\]]*)\]",
    re.DOTALL,
)
_FORBID_LINEAR_TRAITS_COMPILE_FAIL_RE = re.compile(
    r"\.\s*forbid_linear_traits_compile_fail\s*\([^;]*?&\s*\[([^\]]*)\]",
    re.DOTALL,
)


def _count_slice_items(slice_body: str) -> int:
    return sum(1 for item in slice_body.split(",") if item.strip())


def verify_exercise_compile_fail_probe_parity(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    scoped_crates: Optional[Set[str]] = None,
) -> None:
    """Ensure all 12 guarded exercise crates retain their negative `rustc` compile-fail probes in `tests/`."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return

    for crate_name, min_external, min_forbid_trait in _REQUIRED_COMPILE_FAIL_PROBE_CRATES:
        if scoped_crates is not None and crate_name not in scoped_crates:
            continue
        tests_dir = exercises_dir / crate_name / "tests"
        if not snapshot_is_dir(tests_dir):
            errors.append(
                f"exercises/{crate_name}/tests: exercise-compile-fail-probe lint: "
                "missing `tests/` directory for negative `rustc` compile-fail probes"
            )
            continue
        ext_count = 0
        forbid_count = 0
        for rel_rs, rs_file in snapshot_iter_rs_entries(tests_dir, tests_dir):
            rel_parts = pathlib.PurePosixPath(rel_rs).parts
            if len(rel_parts) >= 2 and rel_parts[-2] == "drills_self_checks" and rel_parts[-1] == "probe_checks.rs":
                continue
            if not snapshot_is_file(rs_file):
                continue
            raw_text = snapshot_read_text(rs_file)
            masked = lex_rust2024_via_audit(raw_text).masked_code
            ext_count += len(_EXPECT_EXTERNAL_COMPILE_FAIL_RE.findall(masked))
            ext_count += len(_EXTERNAL_COMPILE_FAIL_SPEC_RE.findall(masked))
            forbid_count += len(_FORBID_TRAIT_COMPILE_FAIL_RE.findall(masked))
            for m in _FORBID_TRAITS_COMPILE_FAIL_RE.finditer(masked):
                forbid_count += _count_slice_items(raw_text[m.start(1) : m.end(1)])
            for m in _FORBID_LINEAR_TRAITS_COMPILE_FAIL_RE.finditer(masked):
                forbid_count += 3 * _count_slice_items(raw_text[m.start(1) : m.end(1)])
        if ext_count < min_external:
            errors.append(
                f"exercises/{crate_name}/tests: exercise-compile-fail-probe lint: "
                f"found {ext_count} `expect_external_compile_fail` probe(s) "
                f"(expected at least {min_external})"
            )
        if forbid_count < min_forbid_trait:
            errors.append(
                f"exercises/{crate_name}/tests: exercise-compile-fail-probe lint: "
                f"found {forbid_count} `forbid_trait_compile_fail` probe(s) "
                f"(expected at least {min_forbid_trait})"
            )


@dataclasses.dataclass(frozen=True)
class _CrateTestTokenIndex:
    """Pre-tokenized per-crate identifier index for O(1) starter API coverage checks."""

    file_tokens: Dict[str, frozenset[str]]
    token_file_counts: Dict[str, int]
    cfg_test_tokens: Dict[str, frozenset[str]]


def _build_crate_test_token_index(
    test_corpus: List[Tuple[str, str]],
) -> _CrateTestTokenIndex:
    """Build full-file and post-`#[cfg(test)]` identifier token sets once per crate."""
    per_file_sets: Dict[str, Set[str]] = {}
    per_file_cfg_sets: Dict[str, Set[str]] = {}
    for rel_t, t_txt in test_corpus:
        per_file_sets.setdefault(rel_t, set()).update(_WORD_TOKEN_RE.findall(t_txt))
        pos = t_txt.find("#[cfg(test)]")
        if pos != -1:
            per_file_cfg_sets.setdefault(rel_t, set()).update(_WORD_TOKEN_RE.findall(t_txt[pos:]))
    file_tokens: Dict[str, frozenset[str]] = {}
    token_file_counts: Dict[str, int] = {}
    for rel_t, toks in per_file_sets.items():
        frozen = frozenset(toks)
        file_tokens[rel_t] = frozen
        for tok in frozen:
            token_file_counts[tok] = token_file_counts.get(tok, 0) + 1
    cfg_test_tokens = {rel_t: frozenset(toks) for rel_t, toks in per_file_cfg_sets.items()}
    return _CrateTestTokenIndex(
        file_tokens=file_tokens,
        token_file_counts=token_file_counts,
        cfg_test_tokens=cfg_test_tokens,
    )


def _is_starter_api_tested(
    fn_name: str,
    owner: Optional[str],
    rel_rs: str,
    rs_text: str,
    test_corpus: Union[_CrateTestTokenIndex, List[Tuple[str, str]]],
) -> bool:
    """Return True if a public `todo!()` starter API is referenced by crate tests
    or a tested trait impl on the same owner."""
    idx = (
        test_corpus
        if isinstance(test_corpus, _CrateTestTokenIndex)
        else _build_crate_test_token_index(test_corpus)
    )
    self_tokens = idx.file_tokens.get(rel_rs)
    fn_in_other = idx.token_file_counts.get(fn_name, 0) - (
        1 if (self_tokens is not None and fn_name in self_tokens) else 0
    )
    if fn_in_other > 0:
        return True
    self_cfg_tokens = idx.cfg_test_tokens.get(rel_rs)
    if self_cfg_tokens is not None and fn_name in self_cfg_tokens:
        return True
    if owner is not None and f"self.{fn_name}(" in rs_text:
        owner_in_other = idx.token_file_counts.get(owner, 0) - (
            1 if (self_tokens is not None and owner in self_tokens) else 0
        )
        if owner_in_other > 0:
            return True
    return False


def verify_untested_public_todo_starter_apis(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    scoped_crates: Optional[Set[str]] = None,
) -> None:
    """AST-backed guard ensuring every public `todo!()` starter API in `exercises/ex-*`
    has direct or delegated unit test coverage."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return
    for member in parse_workspace_members(exercises_dir / "Cargo.toml") or ():
        if "/" in member or not EX_CRATE_LEVEL_RE.match(member):
            continue
        if scoped_crates is not None and member not in scoped_crates:
            continue
        crate_dir = exercises_dir / member
        src_dir = crate_dir / "src"
        if not snapshot_is_dir(src_dir):
            continue
        test_corpus: List[Tuple[str, str]] = []
        tests_dir = crate_dir / "tests"
        for base_dir in (src_dir, tests_dir):
            if not snapshot_is_dir(base_dir):
                continue
            for rel_p, p in snapshot_iter_rs_entries(base_dir, repo_root):
                txt = snapshot_read_text(p)
                if (
                    base_dir == tests_dir
                    or p.name.endswith("_tests.rs")
                    or "#[test]" in txt
                    or "#[cfg(test)]" in txt
                ):
                    test_corpus.append((rel_p, txt))
        token_index = _build_crate_test_token_index(test_corpus)
        for rel_rs, rs_file in snapshot_iter_rs_entries(src_dir, repo_root):
            if rs_file.name.endswith("_tests.rs"):
                continue
            rs_text = snapshot_read_text(rs_file)
            idx = symbol_index_via_audit(rs_text)
            for fn in idx.functions:
                if (
                    fn.visibility != "pub"
                    or fn.in_cfg_test
                    or fn.is_test
                    or fn.in_trait_impl
                    or fn.name.startswith("__")
                    or not fn.has_todo_or_unimplemented
                ):
                    continue
                if not _is_starter_api_tested(fn.name, fn.owner, rel_rs, rs_text, token_index):
                    qual = f"{fn.owner}::{fn.name}" if fn.owner else fn.name
                    errors.append(
                        f"{rel_rs}:{fn.start_line}: starter-api-test-coverage lint: public "
                        f"`todo!()` starter API `{qual}` has no test coverage in `{member}`"
                    )
