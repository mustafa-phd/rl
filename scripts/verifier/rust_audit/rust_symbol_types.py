"""Pure AST/lex data model types and lex-decoding helpers for `verifier.rust_audit`."""

from __future__ import annotations

import dataclasses
from typing import List, Mapping, Optional, Sequence, Tuple

from .symbol_public_api import (
    index_public_consts,
    index_public_fallible_constructors,
    index_public_free_functions,
    index_public_inherent_methods,
    index_public_types,
    param_is_self_receiver,
    return_type_is_fallible_self,
)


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
