"""Submodule `miri_block` for `verifier.cargo_checks`."""

from __future__ import annotations

import dataclasses
import pathlib
import re
import subprocess
import sys
import threading
import tomllib
import weakref
from collections import OrderedDict
from typing import Dict, List, Set
from verifier.core import (
    CodeBlock, REQUIRED_WORKSPACE_EDITION, Stats, _miri_manifest_text, classify_block,
    find_disallowed_block_editions, find_redundant_block_editions, first_diagnostic_line,
    prepare_rust_block_source, resolve_block_edition,
)
from verifier.parsers import CargoWorkspaceResolver
from verifier.rust_audit import lex_rust2024_via_audit, symbol_index_via_audit
from verifier.snapshot import get_active_snapshot, snapshot_read_text

from .ci_shared_crate import is_miri_eligible


def verify_miri_block(
    block: CodeBlock,
    repo_root: pathlib.Path,
    miri_crate_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool,
) -> None:
    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"

    disallowed_editions = find_disallowed_block_editions(block)
    if disallowed_editions:
        errors.append(
            f"{loc}: disallowed legacy Rust edition fence tag(s) {disallowed_editions}; "
            f"only Rust {REQUIRED_WORKSPACE_EDITION} is supported"
        )
        return

    redundant_editions = find_redundant_block_editions(block)
    if redundant_editions:
        errors.append(
            f"{loc}: redundant Rust edition fence tag(s) {redundant_editions}; "
            f"use plain ```rust fences because Rust {REQUIRED_WORKSPACE_EDITION} is the sole course edition"
        )
        return

    eligible, skip_reason = is_miri_eligible(block)
    if not eligible:
        if skip_reason is not None:
            stats.miri_skipped += 1
            if verbose:
                print(f"  [MIRI SKIP] {loc} ({skip_reason})")
        return

    _, compile_mode = classify_block(block)
    edition = resolve_block_edition(block)
    (miri_crate_dir / "Cargo.toml").write_text(
        _miri_manifest_text(edition),
        encoding="utf-8",
    )
    prepared_src = prepare_rust_block_source(block.body, compile_mode, block.info_tokens)
    (miri_crate_dir / "src" / "main.rs").write_text(prepared_src, encoding="utf-8")

    subcmd = "test" if compile_mode == "test" else "run"
    cmd = ["cargo", "+nightly", "miri", subcmd, "--quiet"]
    try:
        res = sys.modules["verifier.cargo_checks"].subprocess.run(
            cmd,
            cwd=miri_crate_dir,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: Miri timed out after 60s")
        return

    if res.returncode != 0:
        detail = first_diagnostic_line(res.stderr or res.stdout)
        errors.append(f"{loc}: Miri failed: {detail}")
    else:
        stats.miri_ok += 1
        if verbose:
            print(f"  [MIRI OK] {loc}")


_RUST_IDENT_TOKEN_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")


_RUST_MACRO_DEF_RE = re.compile(r"\bmacro_rules!\s+([A-Za-z_][A-Za-z0-9_]*)")


_STARTER_LAB_MARKER_RE = re.compile(r"\bStarter Lab\b")


_EXERCISE_README_ROW_CRATE_RE = re.compile(r"`(ex-[a-z0-9-]+)`")


_EXAMPLE_README_ROW_CRATE_RE = re.compile(r"`([a-z][a-z0-9-]+)`")


_LEVEL_PREFIX_RE = re.compile(r"^level-(\d{2})-")


_CANDIDATE_MACRO_RE = re.compile(r"^([a-z_][a-z0-9_]*)!$")


_CANDIDATE_PATH_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)$")


_CANDIDATE_IDENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)$")


_GENERIC_ARGS_RE = re.compile(r"<[^<>]*>")


_MARKDOWN_LINK_SPAN_RE = re.compile(r"\[[^\]]*\]\([^)]*\)")


# Rust keywords, primitives, and stdlib/core/alloc/external-crate roots that may
# appear as standalone tokens OR as the root segment of a `::` path (e.g.
# `Error::source()`, `Path::components()`, `CStr::from_ptr`, `core::fmt::Write`).
_NON_CRATE_PATH_ROOTS = frozenset(
    {
        # Rust keywords & contextual keywords
        "as", "async", "await", "break", "const", "continue", "crate", "dyn",
        "else", "enum", "extern", "false", "fn", "for", "gen", "if", "impl",
        "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
        "return", "safe", "self", "Self", "static", "struct", "super", "trait",
        "true", "type", "unsafe", "use", "where", "while",
        # Primitives
        "bool", "char", "str", "i8", "i16", "i32", "i64", "i128", "isize",
        "u8", "u16", "u32", "u64", "u128", "usize", "f32", "f64",
        # Stdlib / core / alloc / prelude types, traits, modules, and variants
        "std", "core", "alloc", "String", "Vec", "Box", "Rc", "Arc", "Option",
        "Some", "None", "Result", "Ok", "Err", "Path", "PathBuf", "OsStr",
        "OsString", "RootDir", "Prefix", "ParentDir", "Display", "Debug",
        "Error", "From", "Into", "TryFrom", "TryInto", "AsRef", "AsMut",
        "Deref", "DerefMut", "Drop", "Copy", "Clone", "Default", "PartialEq",
        "Eq", "PartialOrd", "Ord", "Hash", "Send", "Sync", "Sized", "Unpin",
        "Pin", "Future", "Poll", "Wake", "Waker", "Context", "Iterator",
        "IntoIterator", "Fn", "FnMut", "FnOnce", "BufRead", "BufReader",
        "BufWriter", "Read", "Write", "Seek", "ParseIntError", "ExitCode",
        "Instant", "Duration", "Mutex", "MutexGuard", "RwLock", "UnsafeCell",
        "Cell", "RefCell", "Cow", "MaybeUninit", "NonNull", "PhantomData",
        "Ordering", "Release", "Acquire", "AcqRel", "SeqCst", "Relaxed",
        "BTreeMap", "BTreeSet", "HashMap", "HashSet", "VecDeque", "BinaryHeap",
        "AtomicUsize", "AtomicBool", "AtomicU64", "AtomicU32", "Command",
        "File", "IoError", "CStr", "CString", "mem", "ManuallyDrop",
        # External crate roots referenced in prose
        "loom", "subtle", "zeroize", "libsql", "redb", "tokio", "axum",
        "clap", "serde", "thiserror", "anyhow", "secrecy",
    }
)


# Standalone stdlib methods/macros and conceptual/protocol/lint tokens that
# frequently appear in backticks inside Starter Lab callouts and exercises/README.md.
_NON_CRATE_RUST_SYMBOLS = _NON_CRATE_PATH_ROOTS | frozenset(
    {
        # Common stdlib methods / functions
        "flush", "checked_add", "checked_sub", "checked_mul", "checked_div",
        "saturating_add", "saturating_sub", "wrapping_add", "compare_exchange",
        "compare_exchange_weak", "fetch_add", "fetch_sub", "fence",
        "black_box", "source", "components", "try_from", "unwrap", "expect",
        "clone", "drop", "into", "from", "default", "new",
        "read_unaligned", "write_unaligned", "addr", "with_addr", "map_addr",
        # Common stdlib macros (without trailing `!`)
        "panic", "todo", "unimplemented", "unreachable", "assert", "assert_eq",
        "assert_ne", "debug_assert", "debug_assert_eq", "debug_assert_ne",
        "format", "vec", "println", "eprintln", "print", "eprint", "write",
        "writeln", "cfg", "cfg_attr", "compile_error", "include_str",
        "include_bytes", "concat", "stringify", "matches",
        # Common conceptual / protocol / lint tokens (standalone only)
        "SemVer", "Typestate", "Newtype", "ADTs", "HRTB", "SLSA", "TLV",
        "AVX2", "NEON", "SWAR", "WAL", "ACID", "SQL", "JSON", "OWASP", "PKCE",
        "OIDC", "JWT", "PASETO", "PQC", "MMIO", "XDP", "ELF64", "ABI", "FFI",
        "CLI", "API", "URL", "HTTP", "CORS", "CSRF", "SSRF", "IDOR", "XSS",
        "TOTP", "MFA", "ATO", "DST", "BFT", "CAS", "UB", "SIMD", "LLVM",
        "Miri", "Cargo", "Rust", "Linux", "W3C", "NIST", "FIPS", "IPv4",
        "IPv6", "AoS", "SoA", "stdout", "stderr", "stdin", "tchar", "etagc",
        "AUDIT_ARCH", "traceparent", "unsafe_op_in_unsafe_fn",
        "static_mut_refs", "dead_code", "unused_variables",
        "private_interfaces", "missing_docs", "drills",
    }
)


# Additional conceptual, protocol, tool, and external-crate tokens that appear
# in backticks on lesson lines linking to `examples/<crate>` or inside
# `examples/README.md` without being symbols defined inside the local crate.
_NON_CRATE_EXAMPLE_PROSE_SYMBOLS = frozenset(
    {
        "Axum", "Tokio", "gRPC", "GraphQL", "DataLoader", "WebAuthn",
        "RememberMe", "CSV", "EXIF", "HTML", "ETag", "JWKS", "JWS", "PAE",
        "BLAKE2b", "Base64", "Base64url", "hex", "PE", "VM", "Landlock",
        "Noise_XX", "SBOM", "AAD", "ACK", "DLQ", "HPP", "KMS", "L3", "L4", "XOR",
        "OR", "T1", "T2", "COMMIT", "RESERVED", "INTERNAL",
        "DEADLINE_EXCEEDED", "RESOURCE_EXHAUSTED", "Clickjacking",
        "Heartbeat", "ReadIndex", "Graviton", "Verus", "Creusot", "creusot",
        "compile_fail", "rustdoc", "protoc", "seccomp", "simdjson", "fsync",
        "memcmp", "memoization", "busy_timeout", "exec", "public", "swap",
        "take", "replace", "set", "select", "proptest", "libc", "snow",
        "wide", "syn", "quote", "trybuild", "tonic", "tower", "criterion",
        "serde_json", "tracing", "GlobalAlloc", "catch_unwind",
        "ConditionallySelectable", "ConstantTimeEq", "ZeroizeOnDrop",
        "CancellationToken", "Semaphore", "mpsc", "oneshot", "broadcast",
        "watch", "spawn_blocking", "derive", "f32x8", "is_char_boundary",
        "char_indices", "len", "count", "chars", "UTF", "REST", "Kani",
        "safeNode", "escaped_mask", "ct_binding", "write_volatile", "rustc",
        "rustfmt", "Supertraits", "vtable", "FxHash", "AHash", "null", "azp",
        "leased", "n", "p", "bt",
    }
)


_SNAPSHOT_WORKSPACE_RESOLVER_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, CargoWorkspaceResolver]" = (
    weakref.WeakKeyDictionary()
)


_SNAPSHOT_PATH_DEPS_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[Tuple[pathlib.Path, bool], Tuple[pathlib.Path, ...]]]" = (
    weakref.WeakKeyDictionary()
)


def _iter_local_workspace_path_deps(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
    *,
    include_dev: bool = True,
) -> List[pathlib.Path]:
    """Return resolved directories for sibling `examples/*` path and `workspace = true` deps."""
    snap = get_active_snapshot(repo_root)
    if snap is not None:
        deps_cache = _SNAPSHOT_PATH_DEPS_CACHE.setdefault(snap, {})
        cache_key = (crate_dir, include_dev)
        cached = deps_cache.get(cache_key)
        if cached is not None:
            return list(cached)

    manifest = crate_dir / "Cargo.toml"
    if snap is not None:
        if not snap.has_file(manifest):
            _SNAPSHOT_PATH_DEPS_CACHE.setdefault(snap, {})[(crate_dir, include_dev)] = ()
            return []
    elif not manifest.is_file():
        return []
    try:
        data = tomllib.loads(snapshot_read_text(manifest))
    except (tomllib.TOMLDecodeError, OSError):
        return []

    examples_root = (
        snap.resolved_root / "examples"
        if snap is not None
        else (repo_root / "examples").resolve()
    )
    if snap is not None:
        resolver = _SNAPSHOT_WORKSPACE_RESOLVER_CACHE.get(snap)
        if resolver is None:
            resolver = CargoWorkspaceResolver(snap.resolved_root)
            _SNAPSHOT_WORKSPACE_RESOLVER_CACHE[snap] = resolver
    else:
        resolver = CargoWorkspaceResolver(repo_root)
    ws_ctx = resolver.get_workspace_context(manifest)
    dep_tables = resolver.iter_dep_tables(
        data,
        include_dev=include_dev,
        include_cfg_targets=True,
    )

    resolved_deps: List[pathlib.Path] = []
    seen: Set[pathlib.Path] = set()
    for tbl in dep_tables:
        for dep_name, spec in tbl.items():
            dep_manifest, _ = resolver.resolve_local_dep_manifest(
                manifest, dep_name, spec, ws_ctx
            )
            if dep_manifest is None:
                continue
            dep_dir = dep_manifest.parent.resolve()
            if not dep_dir.is_dir() or dep_dir in seen:
                continue
            if snap is not None:
                dep_rel = snap._rel_posix(dep_dir)
                if not dep_rel or not (dep_rel == "examples" or dep_rel.startswith("examples/")):
                    continue
            else:
                try:
                    dep_dir.relative_to(examples_root)
                except ValueError:
                    continue
            seen.add(dep_dir)
            resolved_deps.append(dep_dir)
    if snap is not None:
        _SNAPSHOT_PATH_DEPS_CACHE.setdefault(snap, {})[(crate_dir, include_dev)] = tuple(
            resolved_deps
        )
    return resolved_deps


@dataclasses.dataclass
class CrateSymbolIndex:
    """Structured crate symbol index tracking visibility, deprecation, and enum variants."""

    all_tokens: Set[str] = dataclasses.field(default_factory=set)
    public_items: Set[str] = dataclasses.field(default_factory=set)
    private_items: Set[str] = dataclasses.field(default_factory=set)
    deprecated_items: Set[str] = dataclasses.field(default_factory=set)
    enum_variants: Dict[str, Set[str]] = dataclasses.field(default_factory=dict)

    def merge(self, other: "CrateSymbolIndex") -> None:
        self.all_tokens.update(other.all_tokens)
        self.public_items.update(other.public_items)
        self.private_items.update(other.private_items)
        self.deprecated_items.update(other.deprecated_items)
        for enum_name, variants in other.enum_variants.items():
            self.enum_variants.setdefault(enum_name, set()).update(variants)


def _index_rust_source_into(
    source: str,
    index: CrateSymbolIndex,
    *,
    track_visibility: bool,
) -> None:
    """Populate `CrateSymbolIndex` from Rust source via `ex-guard-audit` lexer and AST `symbol_index`."""
    lexed = lex_rust2024_via_audit(source)
    index.all_tokens.update(_RUST_IDENT_TOKEN_RE.findall(lexed.masked_code))

    sym_idx = symbol_index_via_audit(source)
    for mac in sym_idx.macros:
        macro_sym = f"{mac.name}!"
        index.all_tokens.add(macro_sym)
        if track_visibility:
            if mac.is_deprecated:
                index.deprecated_items.add(macro_sym)
            if mac.is_exported:
                index.public_items.add(macro_sym)
    for fn in sym_idx.functions:
        if fn.is_proc_macro:
            pm_sym = f"{fn.name}!"
            index.all_tokens.add(pm_sym)
            if track_visibility:
                index.public_items.add(pm_sym)

    for en in sym_idx.enums:
        variants = index.enum_variants.setdefault(en.name, set())
        variants.update(en.variants)

    if not track_visibility:
        return

    pub_trait_names = {
        tr.name
        for tr in sym_idx.traits
        if tr.visibility.startswith("pub") and not tr.in_cfg_test and not tr.in_fn_body
    }

    for use_item in sym_idx.uses:
        if use_item.in_cfg_test or use_item.in_fn_body:
            continue
        if use_item.visibility.startswith("pub"):
            for exported in use_item.imported_names:
                if exported != "_" and _CANDIDATE_IDENT_RE.fullmatch(exported):
                    index.public_items.add(exported)

    for fn in sym_idx.functions:
        if fn.in_cfg_test or fn.in_fn_body:
            continue
        if fn.is_deprecated:
            index.deprecated_items.add(fn.name)
        if fn.visibility.startswith("pub"):
            index.public_items.add(fn.name)
        elif fn.in_trait_impl or (fn.kind == "trait_method" and fn.owner in pub_trait_names):
            index.public_items.add(fn.name)
        elif fn.has_target_feature:
            continue
        else:
            index.private_items.add(fn.name)

    for item in (*sym_idx.structs, *sym_idx.enums, *sym_idx.traits):
        if item.in_cfg_test or item.in_fn_body:
            continue
        if item.is_deprecated:
            index.deprecated_items.add(item.name)
        if item.visibility.startswith("pub"):
            index.public_items.add(item.name)
        else:
            index.private_items.add(item.name)

    for item in (*sym_idx.type_aliases, *sym_idx.consts):
        if item.in_cfg_test or item.in_fn_body:
            continue
        if item.is_deprecated:
            index.deprecated_items.add(item.name)
        if item.visibility.startswith("pub"):
            index.public_items.add(item.name)
        elif item.in_trait_or_trait_impl:
            index.public_items.add(item.name)
        else:
            index.private_items.add(item.name)

    for mod_item in sym_idx.mods:
        if mod_item.in_cfg_test or mod_item.in_fn_body:
            continue
        if mod_item.is_deprecated:
            index.deprecated_items.add(mod_item.name)
        if mod_item.visibility.startswith("pub"):
            index.public_items.add(mod_item.name)


_RUST_FILE_SYMBOL_CACHE_LOCK = threading.Lock()


_SNAPSHOT_RUST_FILE_SYMBOL_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[Tuple[str, bool], CrateSymbolIndex]]" = (
    weakref.WeakKeyDictionary()
)


_FALLBACK_RUST_FILE_SYMBOL_CACHE_MAX_SIZE = 1024


_FALLBACK_RUST_FILE_SYMBOL_CACHE: "OrderedDict[Tuple[str, str, bool], CrateSymbolIndex]" = OrderedDict()


def _build_rust_file_symbol_index(
    rs_file: pathlib.Path,
    source: str,
    *,
    track_visibility: bool,
) -> CrateSymbolIndex:
    file_index = CrateSymbolIndex()
    if _CANDIDATE_IDENT_RE.fullmatch(rs_file.stem):
        file_index.all_tokens.add(rs_file.stem)
        if track_visibility:
            file_index.public_items.add(rs_file.stem)
    sys.modules["verifier.cargo_checks"]._index_rust_source_into(source, file_index, track_visibility=track_visibility)
    return file_index
