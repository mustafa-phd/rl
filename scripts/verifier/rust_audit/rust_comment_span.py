"""Submodule `rust_comment_span` for `verifier.rust_audit`."""

from __future__ import annotations

import dataclasses
import os
import pathlib
import stat
import subprocess
import weakref
from typing import Dict, List, Optional, Tuple
from verifier.snapshot import get_active_snapshot, snapshot_iter_rs_files

from .symbol_public_api import (
    index_public_consts, index_public_fallible_constructors, index_public_free_functions,
    index_public_inherent_methods, index_public_types, param_is_self_receiver,
    return_type_is_fallible_self,
)


_EX_GUARD_AUDIT_BIN_ENV = "RL_EX_GUARD_AUDIT_BIN"


_EX_GUARD_AUDIT_NO_BUILD_ENV = "RL_EX_GUARD_AUDIT_NO_BUILD"


_REAL_SUBPROCESS_RUN = subprocess.run


_REAL_SUBPROCESS_POPEN = subprocess.Popen


_EX_GUARD_AUDIT_BIN_CACHE: Dict[pathlib.Path, pathlib.Path] = {}


_EX_GUARD_AUDIT_SRC_MAX_MTIME_NS_CACHE: Dict[pathlib.Path, int] = {}


_SNAPSHOT_AUDIT_BIN_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[Tuple[pathlib.Path, str], pathlib.Path]]" = (
    weakref.WeakKeyDictionary()
)


_DEFAULT_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]


@dataclasses.dataclass(frozen=True)
class RustCommentSpan:
    """Single Rust comment (`// ...` or nested `/* ... */`) with char-index offsets."""

    start: int
    end: int
    line_no: int
    col_start: int
    end_line_no: int
    col_end: int
    text: str
    is_block: bool
    in_attr: bool


@dataclasses.dataclass(frozen=True)
class RustLexResult:
    """Immutable Rust 2024 lexical analysis produced by `ex-guard-audit`."""

    source: str
    masked_code: str
    comment_spans: Tuple[RustCommentSpan, ...]
    literal_spans: Tuple[Tuple[int, int], ...]
    attr_spans: Tuple[Tuple[int, int], ...]
    _line_ranges: Optional[Tuple[Tuple[int, int], ...]] = dataclasses.field(
        default=None, repr=False, compare=False
    )

    @property
    def line_ranges(self) -> Tuple[Tuple[int, int], ...]:
        cached = self._line_ranges
        if cached is None:
            cached = compute_line_ranges(self.source)
            object.__setattr__(self, "_line_ranges", cached)
        return cached


@dataclasses.dataclass(frozen=True)
class RustCrateAttrs:
    """Crate-level inner attributes (`#![...]`) extracted from `syn` 2 AST."""

    forbid_unsafe_code: bool = False
    cfg_attr_forbid_unsafe_code: Tuple[str, ...] = ()
    no_std: bool = False
    cfg_attr_no_std: bool = False
    forbid: Tuple[str, ...] = ()
    deny: Tuple[str, ...] = ()
    allow: Tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class RustFnSymbol:
    """Function or method (`fn`) AST fact extracted by `ex-guard-audit`."""

    name: str
    kind: str
    owner: Optional[str]
    in_trait_impl: bool
    visibility: str
    start_line: int
    end_line: int
    is_unsafe: bool
    is_async: bool
    is_const: bool
    is_extern: bool
    abi: Optional[str]
    has_body: bool
    is_empty_body: bool
    has_todo_or_unimplemented: bool
    is_stub_body: bool
    has_hrtb: bool
    generics: Tuple[str, ...]
    is_test: bool
    is_proc_macro: bool
    is_deprecated: bool
    has_target_feature: bool
    has_deny_improper_ctypes: bool
    in_cfg_test: bool
    in_fn_body: bool
    param_types: Tuple[str, ...] = ()
    return_type: Optional[str] = None
    is_infallible_result_main: bool = False

    @property
    def is_public_inherent(self) -> bool:
        return (
            self.kind == "impl"
            and not self.in_trait_impl
            and self.visibility == "pub"
            and not self.in_cfg_test
            and not self.in_fn_body
            and not self.is_deprecated
        )

    @property
    def has_self_receiver(self) -> bool:
        return bool(self.param_types) and param_is_self_receiver(self.param_types[0])

    @property
    def is_fallible_constructor(self) -> bool:
        return (
            self.is_public_inherent
            and not self.has_self_receiver
            and bool(self.return_type)
            and return_type_is_fallible_self(self.return_type, self.owner)
        )

    @property
    def qualified_name(self) -> str:
        return f"{self.owner}::{self.name}" if self.owner else self.name


@dataclasses.dataclass(frozen=True)
class RustStructField:
    """Named or tuple struct field fact."""

    name: Optional[str]
    visibility: str
    ty: str


@dataclasses.dataclass(frozen=True)
class RustStructSymbol:
    """Struct declaration AST fact."""

    name: str
    visibility: str
    start_line: int
    end_line: int
    kind: str
    fields: Tuple[RustStructField, ...]
    derives: Tuple[str, ...]
    serde_attrs: Tuple[str, ...]
    reprs: Tuple[str, ...]
    is_non_exhaustive: bool
    is_deprecated: bool
    in_cfg_test: bool
    in_fn_body: bool


@dataclasses.dataclass(frozen=True)
class RustEnumSymbol:
    """Enum declaration AST fact."""

    name: str
    visibility: str
    start_line: int
    end_line: int
    variants: Tuple[str, ...]
    is_non_exhaustive: bool
    is_deprecated: bool
    in_cfg_test: bool
    in_fn_body: bool


@dataclasses.dataclass(frozen=True)
class RustTraitSymbol:
    """Trait declaration AST fact."""

    name: str
    visibility: str
    start_line: int
    end_line: int
    is_unsafe: bool
    is_deprecated: bool
    in_cfg_test: bool
    in_fn_body: bool


@dataclasses.dataclass(frozen=True)
class RustImplSymbol:
    """`impl` block AST fact."""

    self_ty: str
    trait_name: Optional[str]
    is_unsafe: bool
    start_line: int
    end_line: int
    in_cfg_test: bool
    in_fn_body: bool


@dataclasses.dataclass(frozen=True)
class RustTypeAliasSymbol:
    """`type` alias AST fact."""

    name: str
    visibility: str
    start_line: int
    end_line: int
    is_deprecated: bool
    in_cfg_test: bool
    in_fn_body: bool
    in_trait_or_trait_impl: bool


@dataclasses.dataclass(frozen=True)
class RustConstSymbol:
    """`const` or `static` item AST fact."""

    name: str
    kind: str
    visibility: str
    ty: str
    expr: str
    start_line: int
    end_line: int
    is_deprecated: bool
    has_global_allocator: bool
    in_cfg_test: bool
    in_fn_body: bool
    in_trait_or_trait_impl: bool

    @property
    def is_public_const(self) -> bool:
        return (
            self.kind == "const"
            and self.visibility == "pub"
            and not self.in_cfg_test
            and not self.in_fn_body
            and not self.is_deprecated
            and not self.in_trait_or_trait_impl
        )


@dataclasses.dataclass(frozen=True)
class RustModSymbol:
    """`mod` declaration AST fact."""

    name: str
    visibility: str
    start_line: int
    end_line: int
    is_inline: bool
    forbids_unsafe: bool
    path_attr: Optional[str]
    has_cfg_not_test: bool
    is_deprecated: bool
    in_cfg_test: bool
    in_fn_body: bool


@dataclasses.dataclass(frozen=True)
class RustUseSymbol:
    """`use` import AST fact."""

    visibility: str
    start_line: int
    end_line: int
    tree: str
    imported_names: Tuple[str, ...]
    in_cfg_test: bool
    in_fn_body: bool


@dataclasses.dataclass(frozen=True)
class RustMacroSymbol:
    """`macro_rules!` definition AST fact."""

    name: str
    start_line: int
    end_line: int
    is_exported: bool
    is_deprecated: bool
    in_cfg_test: bool
    in_fn_body: bool


@dataclasses.dataclass(frozen=True)
class RustSymbolIndex:
    """Structured `syn` 2 AST symbol and attribute index for a single Rust file or snippet."""

    parse_ok: bool = False
    crate_attrs: RustCrateAttrs = RustCrateAttrs()
    functions: Tuple[RustFnSymbol, ...] = ()
    structs: Tuple[RustStructSymbol, ...] = ()
    enums: Tuple[RustEnumSymbol, ...] = ()
    traits: Tuple[RustTraitSymbol, ...] = ()
    impls: Tuple[RustImplSymbol, ...] = ()
    type_aliases: Tuple[RustTypeAliasSymbol, ...] = ()
    consts: Tuple[RustConstSymbol, ...] = ()
    mods: Tuple[RustModSymbol, ...] = ()
    uses: Tuple[RustUseSymbol, ...] = ()
    macros: Tuple[RustMacroSymbol, ...] = ()

    def public_inherent_methods(self) -> Tuple[RustFnSymbol, ...]:
        return index_public_inherent_methods(self)

    def public_fallible_constructors(self) -> Tuple[RustFnSymbol, ...]:
        return index_public_fallible_constructors(self)

    def public_consts(self) -> Tuple[RustConstSymbol, ...]:
        return index_public_consts(self)

    def public_free_functions(self) -> Tuple[RustFnSymbol, ...]:
        return index_public_free_functions(self)

    def public_types(self) -> Tuple[str, ...]:
        return index_public_types(self)


_EMPTY_SYMBOL_INDEX = RustSymbolIndex()


def compute_line_ranges(code: str) -> Tuple[Tuple[int, int], ...]:
    """Compute `(start_offset, end_offset)` (excluding trailing `\\r`/`\\n`) for each line."""
    ranges: List[Tuple[int, int]] = []
    n = len(code)
    start = 0
    while True:
        nl = code.find("\n", start)
        if nl == -1:
            end = n - 1 if n > start and code[n - 1] == "\r" else n
            ranges.append((start, end))
            break
        end = nl - 1 if nl > start and code[nl - 1] == "\r" else nl
        ranges.append((start, end))
        start = nl + 1
    return tuple(ranges)


def _find_exercises_workspace_for_audit(repo_root: pathlib.Path) -> pathlib.Path:
    """Locate the `exercises/` workspace containing `ex-guard-audit`."""
    candidate = repo_root / "exercises"
    if (candidate / "ex-guard-audit" / "Cargo.toml").is_file():
        return candidate
    fallback = _DEFAULT_REPO_ROOT / "exercises"
    if (fallback / "ex-guard-audit" / "Cargo.toml").is_file():
        return fallback
    raise RuntimeError(
        f"ex-guard-audit crate not found under {candidate} or {fallback}; "
        "cannot run ex-guard-audit"
    )


def _compute_ex_guard_audit_src_max_mtime_ns(exercises_dir: pathlib.Path) -> int:
    """Walk `ex-ast-core`, `ex-guard-kit`, and `ex-guard-audit` sources and return max `st_mtime_ns`."""
    tracked = [exercises_dir / "Cargo.toml"]
    for crate_name in ("ex-ast-core", "ex-guard-kit", "ex-guard-audit"):
        crate_dir = exercises_dir / crate_name
        tracked.append(crate_dir / "Cargo.toml")
        src_dir = crate_dir / "src"
        if src_dir.is_dir():
            tracked.extend(snapshot_iter_rs_files(src_dir))
    max_mtime_ns = 0
    for src_file in tracked:
        try:
            st = src_file.stat()
            if stat.S_ISREG(st.st_mode) and st.st_mtime_ns > max_mtime_ns:
                max_mtime_ns = st.st_mtime_ns
        except OSError:
            continue
    return max_mtime_ns


def _get_cached_ex_guard_audit_src_max_mtime_ns(exercises_dir: pathlib.Path) -> int:
    """Return cached source-tree max `st_mtime_ns` for `exercises_dir` (computed once per process)."""
    resolved = exercises_dir.resolve()
    cached = _EX_GUARD_AUDIT_SRC_MAX_MTIME_NS_CACHE.get(resolved)
    if cached is not None:
        return cached
    max_mtime_ns = _compute_ex_guard_audit_src_max_mtime_ns(resolved)
    _EX_GUARD_AUDIT_SRC_MAX_MTIME_NS_CACHE[resolved] = max_mtime_ns
    return max_mtime_ns


def _is_bin_fresh_against_src_mtime(bin_path: pathlib.Path, src_max_mtime_ns: int) -> bool:
    """Validate candidate binary freshness against `src_max_mtime_ns` using a single `stat` call."""
    try:
        st = bin_path.stat()
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_mtime_ns >= src_max_mtime_ns


def reset_ex_guard_audit_freshness_cache(
    exercises_dir: Optional[pathlib.Path] = None,
) -> None:
    """Clear cached audit source mtime fingerprints and binary paths (all or for one `exercises_dir`)."""
    if exercises_dir is None:
        _EX_GUARD_AUDIT_SRC_MAX_MTIME_NS_CACHE.clear()
        _EX_GUARD_AUDIT_BIN_CACHE.clear()
        return
    resolved = exercises_dir.resolve()
    _EX_GUARD_AUDIT_SRC_MAX_MTIME_NS_CACHE.pop(resolved, None)
    _EX_GUARD_AUDIT_BIN_CACHE.pop(resolved, None)


def _is_ex_guard_audit_fresh(
    bin_path: pathlib.Path,
    exercises_dir: pathlib.Path,
    *,
    src_max_mtime_ns: Optional[int] = None,
) -> bool:
    if src_max_mtime_ns is None:
        src_max_mtime_ns = _compute_ex_guard_audit_src_max_mtime_ns(exercises_dir)
    return _is_bin_fresh_against_src_mtime(bin_path, src_max_mtime_ns)


def find_prebuilt_ex_guard_audit_bin(
    repo_root: Optional[pathlib.Path] = None,
) -> Optional[pathlib.Path]:
    """Return path to a fresh prebuilt `ex-guard-audit` binary without invoking `cargo build`."""
    snap = get_active_snapshot(repo_root)
    env_override = os.environ.get(_EX_GUARD_AUDIT_BIN_ENV, "").strip()
    base_root = (
        snap.resolved_root
        if (snap is not None and repo_root is None)
        else (repo_root if repo_root is not None else _DEFAULT_REPO_ROOT)
    )
    exercises_dir = _find_exercises_workspace_for_audit(base_root).resolve()
    src_max_mtime_ns = _get_cached_ex_guard_audit_src_max_mtime_ns(exercises_dir)

    if env_override:
        override_path = pathlib.Path(env_override).expanduser()
        if _is_ex_guard_audit_fresh(override_path, exercises_dir, src_max_mtime_ns=src_max_mtime_ns):
            return override_path

    cached = _EX_GUARD_AUDIT_BIN_CACHE.get(exercises_dir)
    if cached is not None and _is_ex_guard_audit_fresh(cached, exercises_dir, src_max_mtime_ns=src_max_mtime_ns):
        return cached

    exe_name = "ex-guard-audit.exe" if os.name == "nt" else "ex-guard-audit"
    bin_path = exercises_dir / "target" / "release" / exe_name
    if _is_ex_guard_audit_fresh(bin_path, exercises_dir, src_max_mtime_ns=src_max_mtime_ns):
        _EX_GUARD_AUDIT_BIN_CACHE[exercises_dir] = bin_path
        return bin_path
    return None


def resolve_ex_guard_audit_bin(
    repo_root: Optional[pathlib.Path] = None,
) -> pathlib.Path:
    """Return path to an up-to-date `ex-guard-audit` binary, building it if missing or stale."""
    snap = get_active_snapshot(repo_root)
    env_override = os.environ.get(_EX_GUARD_AUDIT_BIN_ENV, "").strip()
    snap_cache_key: Optional[Tuple[pathlib.Path, str]] = None
    if snap is not None:
        snap_cache_key = (snap.resolved_root, env_override)
        cached_snap_bin = _SNAPSHOT_AUDIT_BIN_CACHE.get(snap, {}).get(snap_cache_key)
        if cached_snap_bin is not None:
            return cached_snap_bin

    base_root = (
        snap.resolved_root
        if (snap is not None and repo_root is None)
        else (repo_root if repo_root is not None else _DEFAULT_REPO_ROOT)
    )
    exercises_dir = _find_exercises_workspace_for_audit(base_root).resolve()
    src_max_mtime_ns = _get_cached_ex_guard_audit_src_max_mtime_ns(exercises_dir)

    resolved_bin: Optional[pathlib.Path] = None
    if env_override:
        override_path = pathlib.Path(env_override).expanduser()
        if _is_ex_guard_audit_fresh(override_path, exercises_dir, src_max_mtime_ns=src_max_mtime_ns):
            resolved_bin = override_path

    if resolved_bin is None:
        cached = _EX_GUARD_AUDIT_BIN_CACHE.get(exercises_dir)
        if cached is not None and _is_ex_guard_audit_fresh(cached, exercises_dir, src_max_mtime_ns=src_max_mtime_ns):
            resolved_bin = cached

    if resolved_bin is None:
        exe_name = "ex-guard-audit.exe" if os.name == "nt" else "ex-guard-audit"
        bin_path = exercises_dir / "target" / "release" / exe_name
        if not _is_ex_guard_audit_fresh(bin_path, exercises_dir, src_max_mtime_ns=src_max_mtime_ns):
            if os.environ.get(_EX_GUARD_AUDIT_NO_BUILD_ENV, "").strip().lower() in (
                "1",
                "true",
                "yes",
            ):
                import unittest

                raise unittest.SkipTest(
                    "ex-guard-audit release binary is not prebuilt and "
                    f"{_EX_GUARD_AUDIT_NO_BUILD_ENV}=1 is set; run `--tier slow` or `--tier all` "
                    "to build and execute Rust-audit-backed tests"
                )
            manifest = exercises_dir / "Cargo.toml"
            proc = subprocess.run(
                [
                    "cargo",
                    "build",
                    "--release",
                    "--locked",
                    "--manifest-path",
                    str(manifest),
                    "-p",
                    "ex-guard-audit",
                    "--bin",
                    "ex-guard-audit",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not bin_path.is_file():
                detail = (proc.stderr or proc.stdout or "").strip()
                raise RuntimeError(
                    f"failed to build ex-guard-audit binary (exit {proc.returncode}): {detail}"
                )
            reset_ex_guard_audit_freshness_cache(exercises_dir)

        _EX_GUARD_AUDIT_BIN_CACHE[exercises_dir] = bin_path
        resolved_bin = bin_path

    if snap is not None and snap_cache_key is not None:
        _SNAPSHOT_AUDIT_BIN_CACHE.setdefault(snap, {})[snap_cache_key] = resolved_bin
    return resolved_bin


def _reconstruct_masked_code(
    code: str,
    comment_spans: Sequence[RustCommentSpan],
    literal_spans: Sequence[Tuple[int, int]],
) -> str:
    if not comment_spans and not literal_spans:
        return code
    chars = list(code)
    n = len(chars)
    for cs in comment_spans:
        for i in range(max(0, cs.start), min(cs.end, n)):
            if chars[i] != "\n":
                chars[i] = " "
    for s, e in literal_spans:
        for i in range(max(0, s), min(e, n)):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def _decode_lex_result(code: str, raw_lex: Mapping[str, object]) -> RustLexResult:
    raw_comments = raw_lex.get("comment_spans", [])
    comment_spans: List[RustCommentSpan] = []
    if isinstance(raw_comments, list):
        for entry in raw_comments:
            if isinstance(entry, list) and len(entry) >= 8:
                s, e = int(entry[0]), int(entry[1])
                comment_spans.append(
                    RustCommentSpan(
                        start=s,
                        end=e,
                        line_no=int(entry[2]),
                        col_start=int(entry[3]),
                        end_line_no=int(entry[4]),
                        col_end=int(entry[5]),
                        text=code[s:e],
                        is_block=bool(entry[6]),
                        in_attr=bool(entry[7]),
                    )
                )
    raw_lits = raw_lex.get("literal_spans", [])
    literal_spans = tuple(
        (int(pair[0]), int(pair[1]))
        for pair in raw_lits
        if isinstance(pair, list) and len(pair) >= 2
    )
    raw_attrs = raw_lex.get("attr_spans", [])
    attr_spans = tuple(
        (int(pair[0]), int(pair[1]))
        for pair in raw_attrs
        if isinstance(pair, list) and len(pair) >= 2
    )
    raw_masked = raw_lex.get("masked_code")
    masked_code = (
        str(raw_masked)
        if isinstance(raw_masked, str)
        else _reconstruct_masked_code(code, comment_spans, literal_spans)
    )
    return RustLexResult(
        source=code,
        masked_code=masked_code,
        comment_spans=tuple(comment_spans),
        literal_spans=literal_spans,
        attr_spans=attr_spans,
    )
