"""Automated companion-crate public API discovery and method signature-parity checks."""

from __future__ import annotations

import dataclasses
import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from verifier.concept_manifest import LEVEL_DIR_NUM_RE
from verifier.core import extract_fenced_blocks
from verifier.rust_audit import get_rust_symbol_index
from verifier.snapshot import (
    get_active_snapshot,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_entries,
    snapshot_iterdir,
    snapshot_rel_posix,
)

# Strictly bounded opt-out list documented exclusively for internal plumbing helpers
# in companion crates that should not be surfaced as learner-facing domain APIs.
COMPANION_INTERNAL_HELPER_OPT_OUT: frozenset[str] = frozenset(
    {
        "AppStateParts",
        "CmsRouteHandlers",
        "ContentRecordParts",
        "ExtractAuthorizedActor",
        "ExtractCsrfActor",
        "ExtractCsrfAuthorizedActor",
        "InternalScratch",
        "TokenFuzzScratch",
        "FuzzKms",
        "StarterComponents",
        "StarterJsonValidator",
        "ValidateJsonPayload",
    }
)

_WHITESPACE_RE = re.compile(r"\s+")
_WORD_TOKEN_RE = re.compile(r"\w+")
_REF_LIFETIME_RE = re.compile(r"&\s*'(?!static\b)[A-Za-z_][A-Za-z0-9_]*\s+")
_GENERIC_LIFETIME_ONLY_RE = re.compile(r"<\s*'(?!static\b)[A-Za-z_][A-Za-z0-9_]*\s*>")
_LEADING_GENERIC_LIFETIME_RE = re.compile(r"<\s*'(?!static\b)[A-Za-z_][A-Za-z0-9_]*\s*,\s*")

# Tightly bounded allowlist for pre-existing out-of-scope starter/reference drift
# in levels not yet migrated to full parity. Levels 01-04, 06, 10-12 have zero entries.
STARTER_REFERENCE_LEGACY_SIG_ALLOWLIST: frozenset[Tuple[str, str, str]] = frozenset(
    {
        # GraphQL guard primitives (`examples/graphql-guard-primitives/src`):
        # starter `exercises/ex-05-web-db/src/graphql_guard.rs` uses simplified
        # concrete types (`QueryGuardConfig`, `&HashMap<String, Vec<String>>`,
        # `GraphqlGuardError`) while reference uses `GraphQlGuardPolicy`,
        # generic `&HashMap<K, V, S>`, and `GraphQlGuardError`.
        ("level-05", "", "detect_cyclic_fragments"),
        ("level-05", "", "paginate_keyset"),
        ("level-05", "", "require_field_scope"),
        ("level-05", "", "validate_fragment_graph"),
        ("level-05", "", "validate_selection_tree"),
        ("level-05", "ApiKeyStore", "issue"),
        ("level-05", "ApiKeyStore", "rotate_with_grace"),
        ("level-05", "AuthToken", "from_raw"),
        ("level-05", "EntityTag", "try_new"),
        ("level-05", "GrpcWebCorsPolicy", "allow_credentials"),
        ("level-05", "GrpcWebCorsPolicy", "allow_origin"),
        ("level-05", "GrpcWebCorsPolicy", "try_new"),
        ("level-05", "KeysetCursor", "encode"),
        ("level-05", "RequestBatchLoader", "load_many"),
        ("level-07", "", "ffi_inspect_cstr"),
        ("level-07", "", "with_ffi_bytes"),
        ("level-08", "", "update_positions_soa"),
    }
)

STARTER_REFERENCE_NON_CLONE_WITNESSES: frozenset[str] = frozenset(
    {
        "PolicyAuthority",
    }
)


@dataclasses.dataclass(frozen=True)
class CompanionMethodSignature:
    """Normalized public inherent method or free `pub fn` signature from a companion crate."""

    owner: str
    name: str
    param_types: Tuple[str, ...]
    return_type: str
    rel_src: str

    def format_params(self) -> str:
        return ", ".join(self.param_types)

    def format_signature(self) -> str:
        prefix = f"{self.owner}::" if self.owner else ""
        return f"{prefix}{self.name}({self.format_params()}) -> {self.return_type}"


@dataclasses.dataclass(frozen=True)
class CompanionPublicApi:
    """Structured public API surface discovered via `get_rust_symbol_index`."""

    types: Dict[str, Tuple[str, str]]
    consts: Dict[str, str]
    methods: Dict[Tuple[str, str], Tuple[CompanionMethodSignature, ...]]


def normalize_type_expr(raw: Optional[str]) -> str:
    """Normalize a Rust parameter or return type string for signature-parity comparison."""
    if not raw:
        return "()"
    compact = _WHITESPACE_RE.sub(" ", raw.strip())
    if not compact:
        return "()"
    compact = _REF_LIFETIME_RE.sub("&", compact)
    compact = _GENERIC_LIFETIME_ONLY_RE.sub("", compact)
    compact = _LEADING_GENERIC_LIFETIME_RE.sub("<", compact)
    compact = compact.replace("& mut ", "&mut ")
    return compact


def normalize_method_param_types(param_types: Sequence[str]) -> Tuple[str, ...]:
    """Normalize receiver and parameter type strings for signature-parity comparison.

    Preserves receiver mutability distinctions (`&self` vs `&mut self` vs `self`),
    normalizing by-value binding modifier `mut self` to `self`.
    """
    normalized: List[str] = []
    for raw in param_types:
        compact = normalize_type_expr(raw)
        if compact == "mut self":
            compact = "self"
        normalized.append(compact)
    return tuple(normalized)


def should_enforce_strict_public_api_parity(
    level_dir_rel: str,
    level_dir: pathlib.Path,
) -> bool:
    """Return True unconditionally: all 13 curriculum levels enforce strict public API parity."""
    _ = (level_dir_rel, level_dir)
    return True


def collect_companion_public_api(
    src_rel: str,
    repo_root: pathlib.Path,
    generic_exempt: Set[str],
) -> CompanionPublicApi:
    """Discover all non-exempt public types (`struct`/`enum`/`trait`), `pub const`
    symbols, public inherent method and associated function signatures, and free
    `pub fn` signatures from a companion crate using `get_rust_symbol_index`."""
    src_dir = repo_root / src_rel
    if not snapshot_is_dir(src_dir):
        return CompanionPublicApi(types={}, consts={}, methods={})

    kind_prefix = "capstone" if src_rel.startswith("capstones/") else "example"
    if src_rel.startswith("exercises/"):
        kind_prefix = "exercise"

    types: Dict[str, Tuple[str, str]] = {}
    consts: Dict[str, str] = {}
    methods_mut: Dict[Tuple[str, str], List[CompanionMethodSignature]] = {}

    for rel_src, rs_file in snapshot_iter_rs_entries(src_dir, repo_root):
        if not snapshot_is_file(rs_file):
            continue
        sym_idx = get_rust_symbol_index(rs_file)

        for item in (*sym_idx.structs, *sym_idx.enums, *sym_idx.traits):
            if (
                item.visibility != "pub"
                or item.in_cfg_test
                or item.in_fn_body
                or item.is_deprecated
            ):
                continue
            name = item.name
            if (
                name in generic_exempt
                or name in COMPANION_INTERNAL_HELPER_OPT_OUT
                or name.endswith("Error")
                or name == "Sealed"
            ):
                continue
            types.setdefault(name, (f"{kind_prefix} type", rel_src))

        for const_item in sym_idx.consts:
            if (
                const_item.kind != "const"
                or const_item.visibility != "pub"
                or const_item.in_cfg_test
                or const_item.in_fn_body
                or const_item.in_trait_or_trait_impl
                or const_item.is_deprecated
            ):
                continue
            if (
                const_item.name in generic_exempt
                or const_item.name in COMPANION_INTERNAL_HELPER_OPT_OUT
            ):
                continue
            consts.setdefault(const_item.name, rel_src)

        for fn in sym_idx.functions:
            if (
                fn.visibility != "pub"
                or fn.in_trait_impl
                or fn.in_cfg_test
                or fn.in_fn_body
                or fn.is_deprecated
            ):
                continue
            if fn.kind == "impl":
                if not fn.owner:
                    continue
                if (
                    fn.owner in generic_exempt
                    or fn.owner in COMPANION_INTERNAL_HELPER_OPT_OUT
                    or fn.owner.endswith("Error")
                ):
                    continue
                norm_params = normalize_method_param_types(fn.param_types)
                owner = fn.owner
            elif fn.kind == "free":
                if (
                    fn.name == "main"
                    or fn.name in generic_exempt
                    or fn.name in COMPANION_INTERNAL_HELPER_OPT_OUT
                ):
                    continue
                norm_params = normalize_method_param_types(fn.param_types)
                owner = ""
            else:
                continue
            sig = CompanionMethodSignature(
                owner=owner,
                name=fn.name,
                param_types=norm_params,
                return_type=normalize_type_expr(fn.return_type),
                rel_src=rel_src,
            )
            bucket = methods_mut.setdefault((owner, fn.name), [])
            if sig not in bucket:
                bucket.append(sig)

    methods: Dict[Tuple[str, str], Tuple[CompanionMethodSignature, ...]] = {
        key: tuple(sigs) for key, sigs in methods_mut.items()
    }
    return CompanionPublicApi(types=types, consts=consts, methods=methods)


def check_companion_public_api_coverage(
    level_dir_rel: str,
    companion_srcs: Sequence[str],
    level_texts: Sequence[str],
    repo_root: pathlib.Path,
    generic_exempt: Set[str],
    errors: List[str],
) -> Tuple[Dict[str, Tuple[str, str]], Dict[Tuple[str, str], Tuple[CompanionMethodSignature, ...]]]:
    """Verify every non-exempt public type and `pub const` in mapped companion crates
    appears in the level's lessons, returning watched types and method signatures."""
    combined_level_text = "\n".join(level_texts)
    level_tokens: Set[str] = set(_WORD_TOKEN_RE.findall(combined_level_text))
    companion_watched: Dict[str, Tuple[str, str]] = {}
    companion_methods: Dict[Tuple[str, str], List[CompanionMethodSignature]] = {}

    for src_rel in companion_srcs:
        api = collect_companion_public_api(src_rel, repo_root, generic_exempt)
        is_primitives_crate = src_rel.startswith("examples/") and src_rel.endswith("-primitives/src")
        for type_name, (kind, rel_src) in sorted(api.types.items()):
            companion_watched.setdefault(type_name, (kind, rel_src))
            if (
                not is_primitives_crate
                and type_name not in level_tokens
                and (
                    _WORD_TOKEN_RE.fullmatch(type_name)
                    or not re.search(rf"\b{re.escape(type_name)}\b", combined_level_text)
                )
            ):
                errors.append(
                    f"{level_dir_rel}: companion-symbol-coverage lint: public {kind} "
                    f"`{type_name}` (from {rel_src}) is omitted from all lessons in "
                    f"`{level_dir_rel}`"
                )
        for const_name, rel_src in sorted(api.consts.items()):
            if (
                not is_primitives_crate
                and const_name not in level_tokens
                and (
                    _WORD_TOKEN_RE.fullmatch(const_name)
                    or not re.search(rf"\b{re.escape(const_name)}\b", combined_level_text)
                )
            ):
                errors.append(
                    f"{level_dir_rel}: companion-symbol-coverage lint: public constant "
                    f"`{const_name}` (from {rel_src}) is omitted from all lessons in "
                    f"`{level_dir_rel}`"
                )
        for method_key, sigs in api.methods.items():
            bucket = companion_methods.setdefault(method_key, [])
            for sig in sigs:
                if sig not in bucket:
                    bucket.append(sig)

    _run_starter_reference_parity_for_level(
        level_dir_rel, companion_srcs, repo_root, errors
    )

    frozen_methods = {k: tuple(v) for k, v in companion_methods.items()}
    return companion_watched, frozen_methods


def check_lesson_method_signature_parity(
    md_files: Sequence[pathlib.Path],
    level_texts: Sequence[str],
    repo_root: pathlib.Path,
    companion_methods: Dict[Tuple[str, str], Tuple[CompanionMethodSignature, ...]],
    errors: List[str],
) -> None:
    """Compare inherent method, associated function, and free function signatures
    shown in lesson Rust blocks against companion crate public definitions (name,
    receiver mutability, parameter types, and normalized return type)."""
    if not companion_methods:
        return

    active_snap = get_active_snapshot(repo_root)
    for md_file, text in zip(md_files, level_texts):
        rel_md = (
            active_snap.rel_posix(md_file)
            if active_snap is not None
            else snapshot_rel_posix(md_file, repo_root)
        )
        for block in extract_fenced_blocks(md_file, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            if any(tok in ("compile_fail", "ignore") for tok in block.info_tokens[1:]):
                continue
            block_sym = get_rust_symbol_index(block.body)
            for fn in block_sym.functions:
                if fn.in_trait_impl or fn.in_cfg_test:
                    continue
                actual_params = normalize_method_param_types(fn.param_types)
                if fn.kind == "impl" and fn.owner:
                    key = (fn.owner, fn.name)
                    label_prefix = f"{fn.owner}::"
                    has_receiver = bool(
                        actual_params
                        and actual_params[0] in {"self", "&self", "&mut self"}
                    )
                    fn_kind_label = "method" if has_receiver else "associated function"
                elif fn.kind == "free" and fn.name != "main":
                    key = ("", fn.name)
                    label_prefix = ""
                    fn_kind_label = "function"
                else:
                    continue
                expected_sigs = companion_methods.get(key)
                if not expected_sigs:
                    continue
                actual_return = normalize_type_expr(fn.return_type)
                if any(
                    sig.param_types == actual_params and sig.return_type == actual_return
                    for sig in expected_sigs
                ):
                    continue
                expected_desc = " | ".join(
                    f"`{sig.format_signature()}` ({sig.rel_src})"
                    for sig in expected_sigs
                )
                actual_desc = f"{label_prefix}{fn.name}({', '.join(actual_params)}) -> {actual_return}"
                errors.append(
                    f"{rel_md}:{block.line_no}: companion-signature-parity lint: "
                    f"lesson {fn_kind_label} `{actual_desc}` diverges from "
                    f"companion crate signature {expected_desc}"
                )


def _collect_crate_parity_surface(
    src_rel: str,
    repo_root: pathlib.Path,
) -> Tuple[
    Dict[Tuple[str, str], List[CompanionMethodSignature]],
    Dict[str, Tuple[Tuple[Tuple[Optional[str], str], ...], Tuple[str, ...], str]],
    Dict[str, str],
]:
    """Collect public free/impl/associated signatures and struct/enum visibility facts."""
    src_dir = repo_root / src_rel
    if not snapshot_is_dir(src_dir):
        return {}, {}, {}

    fns: Dict[Tuple[str, str], List[CompanionMethodSignature]] = {}
    structs: Dict[str, Tuple[Tuple[Tuple[Optional[str], str], ...], Tuple[str, ...], str]] = {}
    enums: Dict[str, str] = {}

    for rel_src, rs_file in snapshot_iter_rs_entries(src_dir, repo_root):
        if not snapshot_is_file(rs_file):
            continue
        sym_idx = get_rust_symbol_index(rs_file)
        for fn in sym_idx.functions:
            if (
                fn.visibility != "pub"
                or fn.in_trait_impl
                or fn.in_cfg_test
                or fn.in_fn_body
                or fn.is_deprecated
            ):
                continue
            if fn.kind == "impl" and fn.owner:
                owner = fn.owner
            elif fn.kind == "free" and fn.name != "main":
                owner = ""
            else:
                continue
            sig = CompanionMethodSignature(
                owner=owner,
                name=fn.name,
                param_types=normalize_method_param_types(fn.param_types),
                return_type=normalize_type_expr(fn.return_type),
                rel_src=rel_src,
            )
            bucket = fns.setdefault((owner, fn.name), [])
            if sig not in bucket:
                bucket.append(sig)

        for st in sym_idx.structs:
            if st.visibility != "pub" or st.in_cfg_test or st.in_fn_body or st.is_deprecated:
                continue
            fields_vis = tuple((f.name, f.visibility) for f in st.fields)
            structs[st.name] = (fields_vis, st.derives, rel_src)

        for en in sym_idx.enums:
            if en.visibility != "pub" or en.in_cfg_test or en.in_fn_body or en.is_deprecated:
                continue
            enums[en.name] = rel_src

    return fns, structs, enums


def check_starter_to_reference_api_parity(
    level_dir_rel: str,
    exercise_src_rel: str,
    reference_srcs: Sequence[str],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce starter-to-reference public signature and witness-visibility parity."""
    m = LEVEL_DIR_NUM_RE.match(level_dir_rel)
    level_prefix = f"level-{m.group(1)}" if m else level_dir_rel

    ex_fns, ex_structs, ex_enums = _collect_crate_parity_surface(exercise_src_rel, repo_root)
    ref_fns: Dict[Tuple[str, str], List[CompanionMethodSignature]] = {}
    ref_structs: Dict[str, Tuple[Tuple[Tuple[Optional[str], str], ...], Tuple[str, ...], str]] = {}
    for ref_src in reference_srcs:
        r_fns, r_structs, _ = _collect_crate_parity_surface(ref_src, repo_root)
        for key, sigs in r_fns.items():
            bucket = ref_fns.setdefault(key, [])
            for sig in sigs:
                if sig not in bucket:
                    bucket.append(sig)
        ref_structs.update(r_structs)

    for (owner, name), ex_sigs in sorted(ex_fns.items()):
        expected_sigs = ref_fns.get((owner, name))
        if not expected_sigs:
            continue
        if (level_prefix, owner, name) in STARTER_REFERENCE_LEGACY_SIG_ALLOWLIST:
            continue
        for ex_sig in ex_sigs:
            if any(
                ex_sig.param_types == r.param_types and ex_sig.return_type == r.return_type
                for r in expected_sigs
            ):
                continue
            expected_desc = " | ".join(
                f"`{r.format_signature()}` ({r.rel_src})" for r in expected_sigs
            )
            errors.append(
                f"{ex_sig.rel_src}: starter-reference-signature-parity lint: "
                f"starter `{ex_sig.format_signature()}` diverges from reference {expected_desc}"
            )

    for name, (ref_fields, _ref_derives, ref_rel) in sorted(ref_structs.items()):
        if not ref_fields or not all(vis != "pub" for _, vis in ref_fields):
            continue
        if name in ex_structs:
            ex_fields, ex_derives, ex_rel = ex_structs[name]
            pub_fields = [fname or "<tuple>" for fname, vis in ex_fields if vis == "pub"]
            if pub_fields:
                errors.append(
                    f"{ex_rel}: starter-witness-visibility-parity lint: starter struct `{name}` "
                    f"exposes public fields {pub_fields} while reference ({ref_rel}) keeps all fields private"
                )
            if name in STARTER_REFERENCE_NON_CLONE_WITNESSES and any(
                d in ("Copy", "Clone") for d in ex_derives
            ):
                errors.append(
                    f"{ex_rel}: starter-witness-visibility-parity lint: starter authority `{name}` "
                    f"must not derive Copy/Clone (found {list(ex_derives)})"
                )
        elif name in ex_enums:
            ex_rel = ex_enums[name]
            errors.append(
                f"{ex_rel}: starter-witness-visibility-parity lint: starter defines `{name}` as "
                f"`pub enum` while reference ({ref_rel}) encapsulates it as a private-field struct"
            )


def _run_starter_reference_parity_for_level(
    level_dir_rel: str,
    companion_srcs: Sequence[str],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Locate the paired `exercises/ex-NN-*/src` crate for `level_dir_rel` and run parity checks."""
    m = LEVEL_DIR_NUM_RE.match(level_dir_rel)
    if not m:
        return
    ref_srcs = [s for s in companion_srcs if s.startswith("examples/")]
    if not ref_srcs:
        return
    exercises_root = repo_root / "exercises"
    if not snapshot_is_dir(exercises_root):
        return
    prefix = f"ex-{m.group(1)}-"
    for entry in sorted(snapshot_iterdir(exercises_root)):
        if not snapshot_is_dir(entry) or not entry.name.startswith(prefix):
            continue
        ex_src = entry / "src"
        if snapshot_is_dir(ex_src):
            check_starter_to_reference_api_parity(
                level_dir_rel, f"exercises/{entry.name}/src", ref_srcs, repo_root, errors
            )
