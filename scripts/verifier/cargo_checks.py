"""Cargo workspace, rustc/Miri execution, CI parity, and symbol parity checks."""

from __future__ import annotations

import argparse
import bisect
from collections import OrderedDict
import concurrent.futures
import dataclasses
import difflib
import functools
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import tomllib
import unicodedata
import urllib.parse
import weakref
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.parsers import (  # noqa: E402
    CargoWorkspaceResolver,
    FeatureActivation,
    YamlParseError,
    collect_all_declared_dep_extra_features,
    expand_feature_activations,
    extract_markdown_http_link_urls,
    is_rust_fence_info,
    parse_fence_info_tokens,
    parse_yaml_workflow,
)
from verifier.rust_audit import (  # noqa: E402
    get_cfg_test_spans_via_audit,
    get_rust_crate_attrs,
    get_rust_symbol_index,
    lex_rust2024_via_audit,
    symbol_index_via_audit,
)
from verifier.snapshot import (  # noqa: E402
    RepoSnapshot,
    get_active_snapshot,
    snapshot_iter_manifests,
    snapshot_iter_rs_files,
    snapshot_iter_sh_files,
    snapshot_read_text,
    snapshot_resolved_root,
    use_snapshot,
)
from verifier.core import (  # noqa: E402
    ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS,
    ALLOWED_UNSAFE_CRATES,
    ALLOWED_UNSAFE_OP_LINT_LEVELS,
    BLOCKQUOTE_PREFIX_RE,
    CARGO_PACKAGE_ARG_RE,
    CodeBlock,
    CompileFailDoctest,
    DOCTEST_CRATE_ATTR_RE,
    DOCTEST_FN_MAIN_RE,
    HTML_DETAILS_SUMMARY_RE,
    INLINE_ASM_RE,
    INLINE_CODE_RE,
    LEVEL_CD_INSTRUCTION_RE,
    LINK_RE,
    MARKDOWN_HEADING_RE,
    MARKDOWN_HR_RE,
    MARKDOWN_LINK_TARGET_SUB_RE,
    MARKDOWN_LIST_ITEM_RE,
    MARKDOWN_TABLE_SEP_RE,
    MIN_LEVEL12_DOCKER_RUST_VERSION,
    PARENT_EXAMPLES_SCRIPT_RE,
    REQUIRED_WORKSPACE_EDITION,
    REQUIRED_WORKSPACE_RESOLVER,
    REQUIRED_WORKSPACE_RUST_VERSION,
    ROOT_MANIFEST_PARENT_RE,
    RUSTC_EMITTED_ERROR_CODE_RE,
    RUST_BOOKWORM_IMAGE_RE,
    RUST_DOCKER_IMAGE_OVERRIDE_RE,
    Stats,
    UNCODED_COMPILE_FAIL_MARKER_RE,
    UNSAFE_CODE_RE,
    ZEROIZE_REQUIRED_CRYPTO_CRATES,
    _crate_package_name,
    _extract_brace_body,
    _extract_brace_span,
    _is_fence_close,
    _mask_rust_strings_and_comments,
    _miri_manifest_text,
    _parse_fence_open,
    _parse_workspace_members,
    _rustc_worker_count,
    _skip_balanced_delims,
    _split_top_level_commas,
    classify_block,
    extract_block_expected_error_codes,
    extract_fenced_blocks,
    find_disallowed_block_editions,
    find_redundant_block_editions,
    first_diagnostic_line,
    prepare_rust_block_source,
    resolve_block_edition,
    should_skip_block,
    strip_fenced_blocks_for_links,
    strip_line_comments,
)



def verify_rust_block(
    block: CodeBlock,
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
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

    skip_reason = should_skip_block(block)
    if skip_reason is not None:
        stats.skipped += 1
        if verbose:
            print(f"  [SKIP] {loc} ({skip_reason})")
        return

    expectation, compile_mode = classify_block(block)

    src_path = tmp_dir / "snippet.rs"
    is_lib_mode = compile_mode in ("nostd_lib", "lib")
    out_path = tmp_dir / ("libsnippet.rlib" if is_lib_mode else "snippet_bin")
    prepared_src = prepare_rust_block_source(block.body, compile_mode, block.info_tokens)
    src_path.write_text(prepared_src, encoding="utf-8")

    edition = resolve_block_edition(block)
    cmd = ["rustc", "--edition", edition, str(src_path), "-o", str(out_path)]
    if expectation in ("positive", "positive_norun"):
        cmd.extend(["-W", "unsafe_op_in_unsafe_fn", "-D", "warnings"])
    if compile_mode == "test":
        cmd.append("--test")
    elif is_lib_mode:
        cmd.extend(["--crate-type", "lib"])

    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: rustc timed out after 30s")
        return

    if expectation == "compile_fail":
        if comp.returncode != 0:
            expected_codes = extract_block_expected_error_codes(block)
            if expected_codes:
                emitted = sorted(set(RUSTC_EMITTED_ERROR_CODE_RE.findall(comp.stderr)))
                emitted_set = set(emitted)
                failed = False
                for expected_code in expected_codes:
                    if expected_code not in emitted_set:
                        observed = ", ".join(emitted) if emitted else "uncoded diagnostic"
                        errors.append(
                            f"{loc}: near-miss block expects {expected_code}, but "
                            f"rustc --edition {edition} emitted {observed} "
                            f"({first_diagnostic_line(comp.stderr)})"
                        )
                        failed = True
                if not failed:
                    stats.nearmiss_ok += 1
                    if verbose:
                        print(f"  [OK near-miss:{','.join(expected_codes)}] {loc}")
            else:
                stats.nearmiss_ok += 1
                if verbose:
                    print(f"  [OK near-miss] {loc}")
        else:
            errors.append(
                f"{loc}: near-miss block (// ❌ or compile_fail) unexpectedly compiled cleanly"
            )
        return

    if comp.returncode != 0:
        errors.append(
            f"{loc}: compilation failed ({compile_mode}): {first_diagnostic_line(comp.stderr)}"
        )
        return

    if expectation == "positive_norun":
        if compile_mode == "nostd_lib":
            stats.nostd_lib_ok += 1
        else:
            stats.positive_ok += 1
        if verbose:
            print(f"  [OK compile-only:{compile_mode}] {loc}")
        return

    try:
        run = subprocess.run([str(out_path)], capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: compiled binary timed out after 15s")
        return

    if expectation == "runtime_fail":
        if run.returncode != 0:
            stats.nearmiss_ok += 1
            if verbose:
                print(f"  [OK runtime-fail] {loc}")
        else:
            errors.append(
                f"{loc}: runtime near-miss block unexpectedly exited with status 0"
            )
        return

    if run.returncode != 0:
        detail = first_diagnostic_line(run.stderr or run.stdout)
        errors.append(f"{loc}: execution failed (exit {run.returncode}): {detail}")
        return

    if compile_mode == "test":
        stats.test_ok += 1
    else:
        stats.positive_ok += 1
    if verbose:
        print(f"  [OK {compile_mode}] {loc}")


# Host-oriented Level 10 external crates referenced across Level 10 lessons.
# Any crate in this set that is present in the locked workspace `extern_map`
# compiles verbatim with zero network access; crates absent from the locked
# workspace are cleanly skipped without breaking `--locked` builds.
LEVEL10_HOST_EXTERNAL_CRATES: frozenset[str] = frozenset(
    {
        "embedded_hal",
        "embedded_hal_mock",
        "seccompiler",
        "landlock",
        "cap_std",
        "rustix",
        "aya",
        "tokio",
        "critical_section",
        "stm32f4",
    }
)

# Internal host-only verifier harness crate(s) under `examples/` that are not
# learner-facing example crates listed in `examples/README.md`.
INTERNAL_VERIFIER_HARNESS_CRATES: frozenset[str] = frozenset({"rl-snippet-externs"})

# Non-workspace crates, codegen/build-script macros, and platform/prover crates that
# cannot be compiled against `examples/Cargo.toml` alone.
NON_WORKSPACE_EXTERNAL_CRATE_RE = re.compile(
    r"\b(?:"
    r"kani|vstd|verus|creusot_contracts|creusot|prusti_contracts|"
    r"aya_ebpf|libfuzzer_sys|"
    r"quinn|io_uring|tokio_uring|"
    r"tss_esapi|pasetors|"
    r"rusty_paseto|oauth2|openidconnect|tower_cookies|axum_extra|sled|"
    r"cookie|ipnet|x25519_dalek|hkdf|cortex_m|rtic|embassy|esp_hal|"
    r"defmt|probe_rs|cargo_fuzz|bolero|shuttle|loom"
    r")\b"
)

_EXT_NIGHTLY_FEATURE_RE = re.compile(r"^\s*#!\[feature\(", re.M)
_EXT_FN_MAIN_RE = re.compile(r"\bfn\s+main\s*\(")
_EXT_PROC_MACRO_RE = re.compile(
    r"#\[\s*proc_macro(?:_derive|_attribute)?\b|\buse\s+proc_macro\b"
)
_EXT_TOP_LEVEL_ITEM_RE = re.compile(
    r"\b(?:fn|struct|enum|trait|impl|const|static|type|mod|macro_rules!)\b"
)
_EXT_IDENT_RE = re.compile(r"\b([a-z][a-z0-9_]*)\b")
_EXT_PKG_VER_RE = re.compile(r"@(\d+)\.(\d+)\.(\d+)")

# Empty baseline allowlist: all workspace-eligible external-crate snippets across
# all 12 levels must compile cleanly as-shown (zero allowlisted failures).
PREEXISTING_EXTERNAL_COMPILE_ALLOWLIST: frozenset[Tuple[str, str]] = frozenset()

_EXAMPLES_EXTERNS_CACHE_LOCK = threading.Lock()
_EXAMPLES_EXTERNS_CACHE: Dict[
    Tuple[str, int, bool], Tuple[Dict[str, str], Tuple[str, ...]]
] = {}


def _snippet_sha256_prefix(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


def _has_unavailable_external_crate(
    text: str,
    available_externs: Optional[Set[str]] = None,
) -> bool:
    """Return True if `text` references a non-workspace crate not present in `available_externs`."""
    for match in NON_WORKSPACE_EXTERNAL_CRATE_RE.finditer(text):
        crate = match.group(0)
        if available_externs is not None and crate in LEVEL10_HOST_EXTERNAL_CRATES and crate in available_externs:
            continue
        return True
    if available_externs is not None:
        for ident in _EXT_IDENT_RE.findall(text):
            if ident in LEVEL10_HOST_EXTERNAL_CRATES and ident not in available_externs:
                return True
    return False


def _collect_declared_examples_deps(repo_root: pathlib.Path) -> Set[str]:
    """Return normalized crate names declared directly in `examples/Cargo.toml` or member manifests."""
    declared: Set[str] = set()
    examples_dir = repo_root / "examples"
    root_manifest = examples_dir / "Cargo.toml"
    if not root_manifest.is_file():
        return declared
    manifests = [root_manifest]
    for member in _parse_workspace_members(root_manifest):
        m_path = examples_dir / member / "Cargo.toml"
        if m_path.is_file():
            manifests.append(m_path)
    for manifest in manifests:
        try:
            data = tomllib.loads(snapshot_read_text(manifest))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        for section in (
            data.get("workspace", {}).get("dependencies", {}),
            data.get("dependencies", {}),
            data.get("dev-dependencies", {}),
            data.get("build-dependencies", {}),
        ):
            if isinstance(section, dict):
                for dep_name in section:
                    declared.add(str(dep_name).replace("-", "_"))
    return declared


def classify_external_rust_block(
    block: CodeBlock,
    *,
    available_externs: Optional[Set[str]] = None,
) -> Optional[str]:
    """Return `'test'`, `'bin'`, `'lib'`, `'proc-macro'`, or `'compile_fail'` if a skipped Rust block
    should be compiled against the `examples/` workspace, or `None` if genuinely non-compilable.

    When `available_externs` is supplied (from `resolve_examples_workspace_externs`),
    host-available Level 10 crates present in the locked workspace are accepted while
    crates absent from the lockfile are cleanly skipped.
    """
    tokens = block.info_tokens
    if not tokens or tokens[0] != "rust":
        return None
    if should_skip_block(block) is None:
        return None

    is_compile_fail = "compile_fail" in tokens or "// ❌" in block.body
    if is_compile_fail and "ignore" in tokens:
        return None

    first_nonempty = next(
        (line.strip() for line in block.body.splitlines() if line.strip()), ""
    )
    if first_nonempty.startswith(("// [أداة:", "// [ليلي:", "// [no_std:")):
        return None

    masked = _mask_rust_strings_and_comments(block.body)
    if not masked.strip():
        return None
    if _EXT_NIGHTLY_FEATURE_RE.search(masked):
        return None
    if _has_unavailable_external_crate(masked, available_externs):
        return None

    if is_compile_fail:
        return "compile_fail"

    if "ignore" in tokens:
        # Allow host-compilable Level 10 external blocks tagged `rust,ignore` when their
        # Level 10 host crate(s) are explicitly present in `available_externs`.
        if available_externs is None or not first_nonempty.startswith("// [خارجي:"):
            return None
        masked_idents = set(_EXT_IDENT_RE.findall(masked))
        if not (masked_idents & (LEVEL10_HOST_EXTERNAL_CRATES & available_externs)):
            return None

    sym_idx = symbol_index_via_audit(block.body)
    if sym_idx.parse_ok:
        if any(fn.is_test for fn in sym_idx.functions):
            return "test"
        if any(fn.name == "main" and not fn.in_fn_body for fn in sym_idx.functions):
            return "bin"
        if any(fn.is_proc_macro for fn in sym_idx.functions):
            return "proc-macro"
        if (
            sym_idx.functions
            or sym_idx.structs
            or sym_idx.enums
            or sym_idx.traits
            or sym_idx.impls
            or sym_idx.type_aliases
            or sym_idx.consts
            or sym_idx.mods
            or sym_idx.uses
            or sym_idx.macros
        ):
            return "lib"
        return None

    if "#[test]" in masked or "::test]" in masked:
        return "test"
    if _EXT_FN_MAIN_RE.search(masked):
        return "bin"
    if _EXT_PROC_MACRO_RE.search(masked):
        return "proc-macro"
    if _EXT_TOP_LEVEL_ITEM_RE.search(masked):
        return "lib"
    return None


def resolve_examples_workspace_externs(
    repo_root: pathlib.Path,
    *,
    need_rlib: bool = False,
) -> Tuple[Dict[str, str], Tuple[str, ...]]:
    """Build/check `examples/` workspace artifacts once and return `(extern_map, dep_dirs)`.

    When `need_rlib=True`, runs `cargo build --locked` so linkable `.rlib` artifacts are
    produced for runtime execution of external `#[test]` binaries. Otherwise runs fast
    `cargo check --locked` for `.rmeta` metadata-only checking.

    Results are cached per `(examples/Cargo.toml, examples/Cargo.lock mtime, need_rlib)`
    so repeated invocations within the same process incur zero extra Cargo overhead.
    """
    manifest = (repo_root / "examples" / "Cargo.toml").resolve()
    lockfile = manifest.parent / "Cargo.lock"
    lock_mtime = lockfile.stat().st_mtime_ns if lockfile.is_file() else 0
    cache_key = (str(manifest), lock_mtime, bool(need_rlib))

    with _EXAMPLES_EXTERNS_CACHE_LOCK:
        cached = _EXAMPLES_EXTERNS_CACHE.get(cache_key)
        if cached is not None:
            return cached

    ws_dep_versions: Dict[str, Tuple[int, ...]] = {}
    try:
        ws_data = tomllib.loads(snapshot_read_text(manifest))
        for dep_name, dep_spec in (
            ws_data.get("workspace", {}).get("dependencies", {}).items()
        ):
            cname = dep_name.replace("-", "_")
            ver_str = (
                dep_spec
                if isinstance(dep_spec, str)
                else (dep_spec.get("version") if isinstance(dep_spec, dict) else None)
            )
            if isinstance(ver_str, str):
                parts = tuple(int(p) for p in re.findall(r"\d+", ver_str))
                if parts:
                    ws_dep_versions[cname] = parts
    except (OSError, tomllib.TOMLDecodeError):
        pass

    cargo_subcmd = "build" if need_rlib else "check"
    cmd = [
        "cargo",
        cargo_subcmd,
        "--locked",
        "--manifest-path",
        str(manifest),
        "--all-targets",
        "--message-format=json",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if res.returncode != 0:
        detail = first_diagnostic_line(res.stderr or res.stdout)
        raise RuntimeError(f"failed to build examples/ workspace artifacts: {detail}")

    dep_dirs: Set[str] = set()
    candidates: Dict[str, List[Tuple[Tuple[int, int, int], bool, str]]] = {}
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target") or {}
        kinds = target.get("kind") or []
        if not any(k in ("lib", "rlib", "proc-macro") for k in kinds):
            continue
        raw_name = target.get("name")
        if not isinstance(raw_name, str):
            continue
        crate_name = raw_name.replace("-", "_")
        is_proc_macro = "proc-macro" in kinds
        allowed_exts = (".so", ".dylib") if is_proc_macro else (".rmeta", ".rlib")
        raw_filenames = [
            fn
            for fn in (msg.get("filenames") or [])
            if isinstance(fn, str) and fn.endswith(allowed_exts)
        ]
        if not raw_filenames:
            continue
        if is_proc_macro:
            artifact_path = raw_filenames[0]
        elif need_rlib:
            rlibs = [fn for fn in raw_filenames if fn.endswith(".rlib")]
            artifact_path = rlibs[0] if rlibs else raw_filenames[0]
        else:
            rmetas = [fn for fn in raw_filenames if fn.endswith(".rmeta")]
            artifact_path = rmetas[0] if rmetas else raw_filenames[0]
        dep_dirs.add(str(pathlib.Path(artifact_path).parent))
        ver_match = _EXT_PKG_VER_RE.search(str(msg.get("package_id") or ""))
        ver_tuple = (
            (int(ver_match.group(1)), int(ver_match.group(2)), int(ver_match.group(3)))
            if ver_match
            else (0, 0, 0)
        )
        preferred_ext = (
            artifact_path.endswith((".so", ".dylib"))
            if is_proc_macro
            else (artifact_path.endswith(".rlib") if need_rlib else artifact_path.endswith(".rmeta"))
        )
        candidates.setdefault(crate_name, []).append(
            (ver_tuple, preferred_ext, artifact_path)
        )

    extern_map: Dict[str, str] = {}
    for crate_name, cands in candidates.items():
        pref = ws_dep_versions.get(crate_name)

        def _sort_key(
            item: Tuple[Tuple[int, int, int], bool, str],
            _pref: Optional[Tuple[int, ...]] = pref,
        ) -> Tuple[int, Tuple[int, int, int], int]:
            vt, is_preferred_ext, _ = item
            matches_pref = 1 if (_pref is not None and vt[: len(_pref)] == _pref) else 0
            return (matches_pref, vt, 1 if is_preferred_ext else 0)

        cands.sort(key=_sort_key, reverse=True)
        extern_map[crate_name] = cands[0][2]

    result = (extern_map, tuple(sorted(dep_dirs)))
    with _EXAMPLES_EXTERNS_CACHE_LOCK:
        _EXAMPLES_EXTERNS_CACHE[cache_key] = result
    return result


_EXTERNAL_BIN_BLOCKING_RE = re.compile(
    r"\b(?:TcpListener|UdpSocket|UnixListener|axum::serve|Server::builder|"
    r"hyper::server|tonic::transport::Server)\b|\.serve\s*\(|\.bind\s*\(|std::io::stdin"
)


def _should_execute_external_bin(
    block: CodeBlock,
    rel_posix: str,
    masked: str,
    used_idents: Set[str],
) -> bool:
    """Return True when an external `bin` snippet is safe to link and run (not allowlisted,
    not `trybuild`, and not a blocking network server/listener or stdin reader)."""
    if (rel_posix, _snippet_sha256_prefix(block.body)) in PREEXISTING_EXTERNAL_COMPILE_ALLOWLIST:
        return False
    if "trybuild" in used_idents:
        return False
    if _EXTERNAL_BIN_BLOCKING_RE.search(masked):
        return False
    return True


def verify_external_rust_blocks(
    blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Compile workspace-eligible external-crate Rust blocks as the reader sees them
    (zero hidden wrapping): executes `#[test]` and runnable `EXT:bin` binaries against
    `.rlib` artifacts, verifies host-crate `compile_fail` blocks fail with expected codes,
    and decrements `stats.skipped` for every external block that succeeds.
    """
    manifest = repo_root / "examples" / "Cargo.toml"
    if not manifest.is_file():
        return

    prospective_with_types = [
        (block, ctype)
        for block in blocks
        if (
            ctype := classify_external_rust_block(
                block, available_externs=set(LEVEL10_HOST_EXTERNAL_CRATES)
            )
        )
        is not None
    ]
    if not prospective_with_types:
        return

    has_runnable_blocks = False
    for block, ctype in prospective_with_types:
        if ctype == "test":
            has_runnable_blocks = True
            break
        if ctype == "bin":
            rel_posix = block.file_path.relative_to(repo_root).as_posix()
            masked = _mask_rust_strings_and_comments(block.body)
            used_idents = set(_EXT_IDENT_RE.findall(masked))
            if _should_execute_external_bin(block, rel_posix, masked, used_idents):
                has_runnable_blocks = True
                break
    try:
        extern_map, dep_dirs = resolve_examples_workspace_externs(
            repo_root, need_rlib=has_runnable_blocks
        )
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
        errors.append(f"examples/Cargo.toml: external-crate compile setup failed: {exc}")
        return

    declared_deps = _collect_declared_examples_deps(repo_root)
    available_externs = set(extern_map.keys()) - (
        LEVEL10_HOST_EXTERNAL_CRATES - declared_deps
    )
    eligible: List[Tuple[CodeBlock, str]] = []
    for block, _ in prospective_with_types:
        crate_type = classify_external_rust_block(
            block, available_externs=available_externs
        )
        if crate_type is not None:
            eligible.append((block, crate_type))
    if not eligible:
        return

    dep_flags: List[str] = []
    for dep_dir in dep_dirs:
        dep_flags.extend(["-L", f"dependency={dep_dir}"])

    base_env = dict(os.environ)
    base_env.setdefault("CARGO_PKG_VERSION", "0.1.0")
    base_env.setdefault("CARGO_PKG_NAME", "snippet")
    harness_dir = (repo_root / "examples" / "rl-snippet-externs").resolve()
    if (harness_dir / ".sqlx").is_dir():
        base_env.setdefault("SQLX_OFFLINE", "true")
        base_env.setdefault("CARGO_MANIFEST_DIR", str(harness_dir))

    def _compile_one(
        task: Tuple[int, Tuple[CodeBlock, str]],
    ) -> Tuple[int, Optional[str], Optional[str]]:
        idx, (block, crate_type) = task
        rel = block.file_path.relative_to(repo_root)
        rel_posix = rel.as_posix()
        loc = f"{rel}:{block.line_no}"
        block_tmp = tmp_dir / f"ext_snippet_{idx}"
        block_tmp.mkdir(parents=True, exist_ok=True)
        src_path = block_tmp / "snippet.rs"
        src_path.write_text(block.body, encoding="utf-8")

        masked = _mask_rust_strings_and_comments(block.body)
        used_idents = set(_EXT_IDENT_RE.findall(masked))
        # `trybuild` invokes `cargo` in cwd looking for a package `Cargo.toml`,
        # so standalone snippet binaries using `trybuild` are compile-checked only.
        run_test_binary = crate_type == "test" and "trybuild" not in used_idents
        run_bin_binary = crate_type == "bin" and _should_execute_external_bin(
            block, rel_posix, masked, used_idents
        )

        if run_test_binary:
            out_path = block_tmp / "snippet_test_bin"
            cmd = [
                "rustc",
                "--edition",
                REQUIRED_WORKSPACE_EDITION,
                "--test",
                "-W",
                "unsafe_op_in_unsafe_fn",
                "-A",
                "dead_code",
                "-D",
                "warnings",
                "-o",
                str(out_path),
                str(src_path),
            ]
        elif run_bin_binary:
            out_path = block_tmp / "snippet_bin"
            cmd = [
                "rustc",
                "--edition",
                REQUIRED_WORKSPACE_EDITION,
                "--crate-type",
                "bin",
                "-W",
                "unsafe_op_in_unsafe_fn",
                "-A",
                "dead_code",
                "-D",
                "warnings",
                "-o",
                str(out_path),
                str(src_path),
            ]
        elif crate_type == "test":
            out_path = block_tmp / "libsnippet.rmeta"
            cmd = [
                "rustc",
                "--edition",
                REQUIRED_WORKSPACE_EDITION,
                "--emit=metadata",
                "--test",
                "-W",
                "unsafe_op_in_unsafe_fn",
                "-A",
                "dead_code",
                "-D",
                "warnings",
                "-o",
                str(out_path),
                str(src_path),
            ]
        elif crate_type == "compile_fail":
            out_path = block_tmp / "libsnippet.rmeta"
            cmd = [
                "rustc",
                "--edition",
                REQUIRED_WORKSPACE_EDITION,
                "--emit=metadata",
                "-o",
                str(out_path),
                str(src_path),
            ]
            if "#[test]" in masked or "::test]" in masked:
                cmd.append("--test")
            elif _EXT_FN_MAIN_RE.search(masked):
                cmd.extend(["--crate-type", "bin"])
            else:
                cmd.extend(["--crate-type", "lib"])
        else:
            out_path = block_tmp / "libsnippet.rmeta"
            cmd = [
                "rustc",
                "--edition",
                REQUIRED_WORKSPACE_EDITION,
                "--emit=metadata",
                "-W",
                "unsafe_op_in_unsafe_fn",
                "-A",
                "dead_code",
                "-D",
                "warnings",
                "-o",
                str(out_path),
                str(src_path),
                "--crate-type",
                crate_type,
            ]
            if crate_type == "proc-macro":
                cmd.extend(["--extern", "proc_macro"])

        cmd.extend(dep_flags)

        for ident in sorted(used_idents):
            if ident in extern_map:
                cmd.extend(["--extern", f"{ident}={extern_map[ident]}"])

        try:
            comp = subprocess.run(
                cmd, capture_output=True, text=True, timeout=30, env=base_env
            )
        except subprocess.TimeoutExpired:
            return 0, f"{loc}: external-crate rustc timed out after 30s", None

        if crate_type == "compile_fail":
            if comp.returncode == 0:
                return (
                    0,
                    f"{loc}: external-crate compile_fail block unexpectedly compiled",
                    None,
                )
            expected_codes = extract_block_expected_error_codes(block)
            missing_codes = [c for c in expected_codes if c not in comp.stderr]
            if missing_codes:
                detail = first_diagnostic_line(comp.stderr)
                return (
                    0,
                    f"{loc}: external-crate compile_fail missing expected error code(s) "
                    f"{', '.join(missing_codes)} (got: {detail})",
                    None,
                )
            note = f"  [OK external:compile_fail] {loc}" if verbose else None
            return 1, None, note

        if comp.returncode == 0:
            if run_test_binary or run_bin_binary:
                exec_timeout = 30 if run_test_binary else 15
                exec_kind = "test" if run_test_binary else "bin"
                try:
                    run_res = subprocess.run(
                        [str(out_path)],
                        capture_output=True,
                        text=True,
                        timeout=exec_timeout,
                        env=base_env,
                    )
                except subprocess.TimeoutExpired:
                    return (
                        0,
                        f"{loc}: external-crate {exec_kind} binary timed out after {exec_timeout}s",
                        None,
                    )
                if run_res.returncode != 0:
                    detail = first_diagnostic_line(run_res.stderr or run_res.stdout)
                    return (
                        0,
                        f"{loc}: external-crate {exec_kind} execution failed: {detail}",
                        None,
                    )
            note = f"  [OK external:{crate_type}] {loc}" if verbose else None
            return 1, None, note

        snippet_hash = _snippet_sha256_prefix(block.body)
        if (rel_posix, snippet_hash) in PREEXISTING_EXTERNAL_COMPILE_ALLOWLIST:
            note = (
                f"  [ALLOWLIST external:{crate_type}] {loc} ({snippet_hash})"
                if verbose
                else None
            )
            return 0, None, note

        detail = first_diagnostic_line(comp.stderr)
        return (
            0,
            f"{loc}: external-crate compilation failed ({crate_type}): {detail}",
            None,
        )

    workers = min(_rustc_worker_count(), len(eligible))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        for ok_inc, err_msg, verbose_note in executor.map(
            _compile_one, enumerate(eligible)
        ):
            stats.external_ok += ok_inc
            if ok_inc > 0 and stats.skipped > 0:
                stats.skipped = max(0, stats.skipped - ok_inc)
            if err_msg is not None:
                errors.append(err_msg)
            if verbose_note is not None:
                print(verbose_note)



def verify_root_manifest_paths(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject parent-relative `--manifest-path ../`, `../examples/*.sh`, and `cd level-NN-...` in level docs."""
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or not rel.parts[0].startswith("level-") or rel.suffix != ".md":
        return

    is_level_readme = rel.name == "README.md"
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line_no, line in enumerate(text.splitlines(), start=1):
        if in_fence:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
                fence_char = ""
                fence_len = 0
                continue
            if ROOT_MANIFEST_PARENT_RE.search(line):
                errors.append(
                    f"{rel}:{line_no}: root-path lint: parent-relative '--manifest-path ../' "
                    "is forbidden; use repository-root paths ('examples/Cargo.toml' or 'exercises/Cargo.toml')"
                )
            if PARENT_EXAMPLES_SCRIPT_RE.search(line):
                errors.append(
                    f"{rel}:{line_no}: root-path lint: parent-relative '../examples/*.sh' "
                    "script invocation is forbidden; use repository-root './examples/...' path"
                )
            if is_level_readme and LEVEL_CD_INSTRUCTION_RE.search(line):
                errors.append(
                    f"{rel}:{line_no}: root-path lint: 'cd level-NN-...' is forbidden in level READMEs; "
                    "document repository-root execution instead"
                )
            continue

        opened = _parse_fence_open(line)
        if opened is not None:
            in_fence = True
            fence_char, fence_len, _info = opened
            continue

        line_no_md_links = MARKDOWN_LINK_TARGET_SUB_RE.sub("]()", line)
        if ROOT_MANIFEST_PARENT_RE.search(line_no_md_links):
            errors.append(
                f"{rel}:{line_no}: root-path lint: parent-relative '--manifest-path ../' "
                "is forbidden; use repository-root paths ('examples/Cargo.toml' or 'exercises/Cargo.toml')"
            )
        if PARENT_EXAMPLES_SCRIPT_RE.search(line_no_md_links):
            errors.append(
                f"{rel}:{line_no}: root-path lint: parent-relative '../examples/*.sh' "
                "script invocation is forbidden; use repository-root './examples/...' path"
            )
        if is_level_readme and LEVEL_CD_INSTRUCTION_RE.search(line_no_md_links):
            errors.append(
                f"{rel}:{line_no}: root-path lint: 'cd level-NN-...' is forbidden in level READMEs; "
                "document repository-root execution instead"
            )



def collect_crate_features_map(repo_root: pathlib.Path) -> Dict[str, bool]:
    """Map each workspace crate name in `examples/` and `exercises/` to whether it defines `[features]`."""
    features_map: Dict[str, bool] = {}
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        members = _parse_workspace_members(ws_dir / "Cargo.toml")
        if not members:
            continue
        for member in members:
            manifest = ws_dir / member / "Cargo.toml"
            if not manifest.is_file():
                continue
            try:
                data = tomllib.loads(snapshot_read_text(manifest))
            except tomllib.TOMLDecodeError:
                continue
            pkg = data.get("package")
            pkg_name = pkg.get("name") if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) else member
            raw_features = data.get("features")
            has_features = isinstance(raw_features, dict) and len(raw_features) > 0
            features_map[pkg_name] = has_features
            features_map[member] = has_features
    return features_map



def _check_all_features_command(
    cmd_text: str,
    rel: pathlib.Path,
    line_no: int,
    crate_features_map: Dict[str, bool],
    errors: List[str],
) -> None:
    """Validate `--all-features` usage on individual command segments."""
    if "--all-features" not in cmd_text:
        return
    for segment in re.split(r"&&|\|\||;|\|", cmd_text):
        if "--all-features" not in segment:
            continue
        if "--workspace" in segment:
            continue
        pkgs = CARGO_PACKAGE_ARG_RE.findall(segment)
        known_pkgs = [p for p in pkgs if p in crate_features_map]
        if not known_pkgs:
            continue
        if not any(crate_features_map[p] for p in known_pkgs):
            joined = ", ".join(known_pkgs)
            errors.append(
                f"{rel}:{line_no}: all-features lint: '--all-features' passed to crate(s) "
                f"without a [features] table in Cargo.toml: {joined}"
            )



def verify_all_features_flag_usage(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    crate_features_map: Dict[str, bool],
    errors: List[str],
) -> None:
    """Reject `--all-features` on `-p <crate>` commands in Markdown when the crate defines no `[features]` section."""
    if not crate_features_map or "--all-features" not in text:
        return
    rel = file_path.relative_to(repo_root)
    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    buf = ""
    buf_start_line = 0

    for line_no, line in enumerate(lines, start=1):
        if in_fence:
            if _is_fence_close(line, fence_char, fence_len):
                if buf:
                    _check_all_features_command(buf, rel, buf_start_line, crate_features_map, errors)
                    buf = ""
                in_fence = False
                fence_char = ""
                fence_len = 0
                continue
            stripped = line.rstrip()
            if not buf:
                buf_start_line = line_no
            if stripped.endswith("\\"):
                buf += stripped[:-1] + " "
            else:
                buf += stripped
                _check_all_features_command(buf, rel, buf_start_line, crate_features_map, errors)
                buf = ""
            continue

        opened = _parse_fence_open(line)
        if opened is not None:
            in_fence = True
            fence_char, fence_len, _info = opened
            buf = ""
            continue

        for m in INLINE_CODE_RE.finditer(line):
            span = m.group(0).strip("`")
            _check_all_features_command(span, rel, line_no, crate_features_map, errors)



NON_SHELL_FENCE_LANGS = frozenset(
    {
        "rust",
        "rs",
        "toml",
        "json",
        "yaml",
        "yml",
        "c",
        "cpp",
        "c++",
        "h",
        "python",
        "py",
        "sql",
        "html",
        "xml",
        "http",
        "dockerfile",
        "docker",
        "asm",
        "x86asm",
        "nasm",
        "diff",
        "markdown",
        "md",
        "proto",
        "protobuf",
        "graphql",
        "text",
        "txt",
        "ini",
        "cfg",
    }
)

ENV_ASSIGN_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")

CARGO_PLACEHOLDER_RE = re.compile(r"^(?:<[^>]+>|\.{3}|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)$")



@dataclasses.dataclass(frozen=True)
class WorkspaceCrateMeta:
    workspace: str
    manifest_path: str
    package_name: str
    member_dir: str
    bins: frozenset[str]
    examples: frozenset[str]
    features: frozenset[str]



@dataclasses.dataclass(frozen=True)
class WorkspaceCargoCatalog:
    by_name: Dict[str, WorkspaceCrateMeta]
    by_workspace: Dict[str, Dict[str, WorkspaceCrateMeta]]
    manifest_to_workspace: Dict[str, str]



def collect_workspace_cargo_metadata(repo_root: pathlib.Path) -> WorkspaceCargoCatalog:
    """Inspect `examples/Cargo.toml` and `exercises/Cargo.toml` members, targets, and features."""
    by_name: Dict[str, WorkspaceCrateMeta] = {}
    by_workspace: Dict[str, Dict[str, WorkspaceCrateMeta]] = {}
    manifest_to_workspace: Dict[str, str] = {}

    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        ws_manifest = ws_dir / "Cargo.toml"
        members = _parse_workspace_members(ws_manifest)
        if members is None:
            continue
        manifest_rel = f"{ws_name}/Cargo.toml"
        manifest_to_workspace[manifest_rel] = ws_name
        ws_crates: Dict[str, WorkspaceCrateMeta] = {}

        for member in members:
            crate_dir = ws_dir / member
            crate_manifest = crate_dir / "Cargo.toml"
            if not crate_manifest.is_file():
                continue
            try:
                data = tomllib.loads(snapshot_read_text(crate_manifest))
            except tomllib.TOMLDecodeError:
                continue

            pkg = data.get("package")
            pkg_dict = pkg if isinstance(pkg, dict) else {}
            pkg_name = (
                pkg_dict.get("name")
                if isinstance(pkg_dict.get("name"), str)
                else member
            )

            features: Set[str] = set()
            raw_features = data.get("features")
            if isinstance(raw_features, dict):
                for feat_name in raw_features:
                    if isinstance(feat_name, str):
                        features.add(feat_name)
            for dep_table_key in ("dependencies", "dev-dependencies", "build-dependencies"):
                dep_table = data.get(dep_table_key)
                if isinstance(dep_table, dict):
                    for dep_name, dep_spec in dep_table.items():
                        if isinstance(dep_spec, dict) and dep_spec.get("optional") is True:
                            features.add(dep_name)

            bins: Set[str] = set()
            raw_bins = data.get("bin")
            if isinstance(raw_bins, list):
                for entry in raw_bins:
                    if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                        bins.add(entry["name"])
            if pkg_dict.get("autobins", True) is not False:
                if (crate_dir / "src" / "main.rs").is_file():
                    bins.add(pkg_name)
                src_bin_dir = crate_dir / "src" / "bin"
                if src_bin_dir.is_dir():
                    for child in src_bin_dir.iterdir():
                        if child.is_file() and child.suffix == ".rs":
                            bins.add(child.stem)
                        elif child.is_dir() and (child / "main.rs").is_file():
                            bins.add(child.name)

            examples: Set[str] = set()
            raw_examples = data.get("example")
            if isinstance(raw_examples, list):
                for entry in raw_examples:
                    if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                        examples.add(entry["name"])
            if pkg_dict.get("autoexamples", True) is not False:
                ex_dir = crate_dir / "examples"
                if ex_dir.is_dir():
                    for child in ex_dir.iterdir():
                        if child.is_file() and child.suffix == ".rs":
                            examples.add(child.stem)
                        elif child.is_dir() and (child / "main.rs").is_file():
                            examples.add(child.name)

            meta = WorkspaceCrateMeta(
                workspace=ws_name,
                manifest_path=manifest_rel,
                package_name=pkg_name,
                member_dir=member,
                bins=frozenset(bins),
                examples=frozenset(examples),
                features=frozenset(features),
            )
            by_name[pkg_name] = meta
            by_name[member] = meta
            ws_crates[pkg_name] = meta
            ws_crates[member] = meta

        by_workspace[ws_name] = ws_crates

    return WorkspaceCargoCatalog(
        by_name=by_name,
        by_workspace=by_workspace,
        manifest_to_workspace=manifest_to_workspace,
    )



def _strip_shell_comment(line: str) -> str:
    """Strip an unquoted `# ...` shell comment from a command line."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line



def _tokenize_shell_segment(segment: str) -> List[str]:
    """Tokenize a shell command segment safely using `shlex` with an unbalanced-quote fallback."""
    cleaned = segment.strip()
    if not cleaned:
        return []
    try:
        return shlex.split(cleaned)
    except ValueError:
        stripped = cleaned.strip("\"'")
        try:
            return shlex.split(stripped)
        except ValueError:
            return [tok.strip("\"'") for tok in stripped.split() if tok.strip("\"'")]



def _normalize_manifest_path(raw: str) -> str:
    norm = raw.strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm



def _is_placeholder_arg(val: str) -> bool:
    return bool(CARGO_PLACEHOLDER_RE.match(val)) or "<" in val or ">" in val



def _extract_cargo_tokens(tokens: List[str]) -> Optional[List[str]]:
    """Return tokens starting after `cargo` (skipping leading env vars and wrappers), or None."""
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("(", "{", "!"):
            idx += 1
            continue
        if ENV_ASSIGN_TOKEN_RE.match(tok):
            idx += 1
            continue
        if tok in ("env", "time", "sudo"):
            idx += 1
            continue
        if tok == "taskset":
            idx += 1
            while idx < len(tokens) and (tokens[idx].startswith("-") or tokens[idx].isdigit() or "," in tokens[idx]):
                if tokens[idx] in ("-c", "-p"):
                    idx += 2
                else:
                    idx += 1
            continue
        if tok == "cargo":
            return tokens[idx + 1 :]
        return None
    return None



def _split_shell_commands(cmd_line: str) -> List[Tuple[str, str]]:
    """Split a shell command line into quote-aware command segments and subshell boundary tokens.

    Returns a list of `(kind, value)` tuples where `kind` is one of:
      - `"subshell_open"` (`"("`)
      - `"subshell_close"` (`")"`)
      - `"segment"` (command text between unquoted `&&`, `||`, `;`, `|`, or subshell boundaries)

    Respects single quotes, double quotes, backslash escapes, and non-subshell parenthesized
    constructs such as command substitution `$(...)`, process substitution `<(...)`/`>(...)`,
    and array assignments `arr=(...)`.
    """
    tokens: List[Tuple[str, str]] = []
    buf: List[str] = []
    in_single = False
    in_double = False
    escaped = False
    paren_depth = 0
    n = len(cmd_line)
    i = 0

    def _flush() -> None:
        seg = "".join(buf).strip()
        if seg:
            tokens.append(("segment", seg))
        buf.clear()

    while i < n:
        ch = cmd_line[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        if not in_single and not in_double:
            if paren_depth > 0:
                if ch == "(":
                    paren_depth += 1
                elif ch == ")":
                    paren_depth -= 1
                buf.append(ch)
                i += 1
                continue

            if ch == "(":
                prev = cmd_line[i - 1] if i > 0 else ""
                buf_stripped = "".join(buf).strip()
                if prev in ("$", "<", ">") or (buf_stripped and buf_stripped != "!"):
                    paren_depth += 1
                    buf.append(ch)
                    i += 1
                    continue
                _flush()
                tokens.append(("subshell_open", "("))
                i += 1
                continue

            if ch == ")":
                _flush()
                tokens.append(("subshell_close", ")"))
                i += 1
                continue

            if ch == ";":
                _flush()
                i += 1
                continue

            if ch == "&" and i + 1 < n and cmd_line[i + 1] == "&":
                _flush()
                i += 2
                continue

            if ch == "|":
                _flush()
                if i + 1 < n and cmd_line[i + 1] == "|":
                    i += 2
                else:
                    i += 1
                continue

        buf.append(ch)
        i += 1

    _flush()
    return tokens



def _validate_cargo_segment(
    segment: str,
    rel: pathlib.Path,
    line_no: int,
    cwd_ws: Optional[str],
    catalog: WorkspaceCargoCatalog,
    errors: List[str],
) -> Optional[str]:
    """Validate one command segment and return updated `cwd_ws` if it executes `cd`."""
    raw_seg = segment.strip()
    if not raw_seg:
        return cwd_ws
    tokens = _tokenize_shell_segment(raw_seg)
    if not tokens:
        return cwd_ws

    if tokens[0] == "cd" and len(tokens) >= 2:
        target = tokens[1].rstrip("/")
        while target.startswith("./"):
            target = target[2:]
        if target in catalog.by_workspace:
            return target
        return None

    cargo_args = _extract_cargo_tokens(tokens)
    if not cargo_args:
        return cwd_ws

    manifest_path_raw: Optional[str] = None
    packages: List[str] = []
    examples: List[str] = []
    bins: List[str] = []
    features: List[str] = []

    idx = 0
    while idx < len(cargo_args):
        tok = cargo_args[idx]
        if tok == "--":
            break
        if tok == "--manifest-path" and idx + 1 < len(cargo_args):
            manifest_path_raw = cargo_args[idx + 1]
            idx += 2
            continue
        if tok.startswith("--manifest-path="):
            manifest_path_raw = tok.split("=", 1)[1]
            idx += 1
            continue
        if tok in ("-p", "--package") and idx + 1 < len(cargo_args):
            packages.append(cargo_args[idx + 1])
            idx += 2
            continue
        if tok.startswith("--package="):
            packages.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if tok == "--example" and idx + 1 < len(cargo_args):
            examples.append(cargo_args[idx + 1])
            idx += 2
            continue
        if tok.startswith("--example="):
            examples.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if tok == "--bin" and idx + 1 < len(cargo_args):
            bins.append(cargo_args[idx + 1])
            idx += 2
            continue
        if tok.startswith("--bin="):
            bins.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if tok in ("-F", "--features") and idx + 1 < len(cargo_args):
            features.extend(f for f in re.split(r"[,\s]+", cargo_args[idx + 1]) if f)
            idx += 2
            continue
        if tok.startswith("--features="):
            features.extend(f for f in re.split(r"[,\s]+", tok.split("=", 1)[1]) if f)
            idx += 1
            continue
        idx += 1

    norm_manifest = _normalize_manifest_path(manifest_path_raw) if manifest_path_raw else None
    manifest_ws = catalog.manifest_to_workspace.get(norm_manifest) if norm_manifest else None
    real_packages = [p for p in packages if not _is_placeholder_arg(p)]
    known_packages = [p for p in real_packages if p in catalog.by_name]

    has_ws_flags = bool(real_packages or examples or bins or features)
    if manifest_ws is None and not known_packages and not (cwd_ws is not None and has_ws_flags):
        return cwd_ws

    # 1. Check manifest path presence and workspace consistency
    if manifest_ws is None:
        for pkg in known_packages:
            meta = catalog.by_name[pkg]
            if cwd_ws != meta.workspace:
                errors.append(
                    f"{rel}:{line_no}: cargo-command lint: workspace crate '{pkg}' requires "
                    f"'--manifest-path {meta.manifest_path}' when run from the repository root"
                )
    active_ws = manifest_ws or cwd_ws

    resolved_metas: List[WorkspaceCrateMeta] = []
    if real_packages:
        for pkg in real_packages:
            if active_ws is not None:
                ws_crates = catalog.by_workspace.get(active_ws, {})
                if pkg in ws_crates:
                    resolved_metas.append(ws_crates[pkg])
                elif pkg in catalog.by_name:
                    expected = catalog.by_name[pkg].manifest_path
                    errors.append(
                        f"{rel}:{line_no}: cargo-command lint: package '{pkg}' belongs to "
                        f"'{expected}', not '{active_ws}/Cargo.toml'"
                    )
                else:
                    errors.append(
                        f"{rel}:{line_no}: cargo-command lint: unknown workspace package '{pkg}' "
                        f"for '{active_ws}/Cargo.toml'"
                    )
            elif pkg in catalog.by_name:
                resolved_metas.append(catalog.by_name[pkg])
    elif active_ws is not None:
        resolved_metas = list(catalog.by_workspace.get(active_ws, {}).values())

    if resolved_metas:
        allowed_examples: Set[str] = set()
        allowed_bins: Set[str] = set()
        allowed_features: Set[str] = set()
        for meta in resolved_metas:
            allowed_examples.update(meta.examples)
            allowed_bins.update(meta.bins)
            allowed_features.update(meta.features)

        scope_label = ", ".join(sorted({m.package_name for m in resolved_metas})) if real_packages else f"{active_ws}/Cargo.toml"

        for ex_name in examples:
            if _is_placeholder_arg(ex_name):
                continue
            if ex_name not in allowed_examples:
                errors.append(
                    f"{rel}:{line_no}: cargo-command lint: unknown '--example {ex_name}' "
                    f"for {scope_label}"
                )

        for bin_name in bins:
            if _is_placeholder_arg(bin_name):
                continue
            if bin_name not in allowed_bins:
                errors.append(
                    f"{rel}:{line_no}: cargo-command lint: unknown '--bin {bin_name}' "
                    f"for {scope_label}"
                )

        for feat_name in features:
            if _is_placeholder_arg(feat_name) or "/" in feat_name or feat_name.startswith("dep:"):
                continue
            if feat_name not in allowed_features:
                errors.append(
                    f"{rel}:{line_no}: cargo-command lint: unknown '--features {feat_name}' "
                    f"for {scope_label}"
                )

    return cwd_ws



def _validate_cargo_command_line(
    cmd_line: str,
    rel: pathlib.Path,
    line_no: int,
    cwd_ws: Optional[str],
    catalog: WorkspaceCargoCatalog,
    errors: List[str],
) -> Optional[str]:
    """Split a shell command line into segments and validate each `cargo` invocation."""
    cleaned = _strip_shell_comment(cmd_line).strip()
    if not cleaned:
        return cwd_ws
    cur_ws = cwd_ws
    subshell_stack: List[Optional[str]] = []
    for kind, value in _split_shell_commands(cleaned):
        if kind == "subshell_open":
            subshell_stack.append(cur_ws)
        elif kind == "subshell_close":
            if subshell_stack:
                cur_ws = subshell_stack.pop()
        else:
            cur_ws = _validate_cargo_segment(value, rel, line_no, cur_ws, catalog, errors)
    return cur_ws



def verify_workspace_cargo_commands(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    catalog: WorkspaceCargoCatalog,
    errors: List[str],
) -> None:
    """Validate documented workspace `cargo` commands (`--manifest-path`, `-p`, `--example`, `--bin`, `--features`)."""
    if not catalog.by_name and not catalog.by_workspace:
        return
    if "cargo" not in text:
        return

    rel = file_path.relative_to(repo_root)
    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_is_shell = False
    cwd_ws: Optional[str] = None
    buf = ""
    buf_start_line = 0

    for line_no, raw_line in enumerate(lines, start=1):
        bq_stripped = BLOCKQUOTE_PREFIX_RE.sub("", raw_line)
        if in_fence:
            if _is_fence_close(bq_stripped, fence_char, fence_len):
                if fence_is_shell and buf:
                    _validate_cargo_command_line(buf, rel, buf_start_line, cwd_ws, catalog, errors)
                    buf = ""
                in_fence = False
                fence_char = ""
                fence_len = 0
                fence_is_shell = False
                cwd_ws = None
                continue
            if not fence_is_shell:
                continue
            stripped = bq_stripped.rstrip()
            if not buf:
                buf_start_line = line_no
            if stripped.endswith("\\"):
                buf += stripped[:-1] + " "
            else:
                buf += stripped
                cwd_ws = _validate_cargo_command_line(buf, rel, buf_start_line, cwd_ws, catalog, errors)
                buf = ""
            continue

        opened = _parse_fence_open(bq_stripped)
        if opened is not None:
            in_fence = True
            fence_char, fence_len, info = opened
            lang = info.strip().split()[0].lower() if info.strip() else ""
            fence_is_shell = lang not in NON_SHELL_FENCE_LANGS
            cwd_ws = None
            buf = ""
            continue

        for m in INLINE_CODE_RE.finditer(raw_line):
            span = m.group(0).strip("`")
            if "cargo" in span:
                _validate_cargo_command_line(span, rel, line_no, None, catalog, errors)



def _extract_lint_level(lint_entry: object) -> Optional[str]:
    """Return the lint level string from a Cargo `[workspace.lints.*]` entry."""
    if isinstance(lint_entry, str):
        return lint_entry
    if isinstance(lint_entry, dict):
        level = lint_entry.get("level")
        if isinstance(level, str):
            return level
    return None



def _dep_enables_zeroize(
    dep_spec: object,
    ws_deps: Dict[str, object],
    crate_name: str,
) -> bool:
    """Return True if a Cargo dependency specification enables the `zeroize` feature."""
    if not isinstance(dep_spec, dict):
        return False
    features = dep_spec.get("features")
    if isinstance(features, list) and "zeroize" in features:
        return True
    if dep_spec.get("workspace") is True:
        ws_spec = ws_deps.get(crate_name)
        if isinstance(ws_spec, dict):
            ws_features = ws_spec.get("features")
            if isinstance(ws_features, list) and "zeroize" in ws_features:
                return True
    return False



def verify_workspace_manifest_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Rust 2024 edition, rust-version 1.100.1, resolver 3, workspace lint inheritance, crypto zeroize features, and Level 12 Docker pins."""
    checked_manifests: Set[pathlib.Path] = set()
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        manifest = ws_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        checked_manifests.add(manifest.resolve())
        manifest_rel = f"{ws_name}/Cargo.toml"
        try:
            data = tomllib.loads(snapshot_read_text(manifest))
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"{manifest_rel}: manifest-hygiene lint: invalid TOML: {exc}")
            continue

        ws_table = data.get("workspace")
        if not isinstance(ws_table, dict):
            errors.append(f"{manifest_rel}: manifest-hygiene lint: missing [workspace] table")
            continue

        resolver = ws_table.get("resolver")
        if resolver != REQUIRED_WORKSPACE_RESOLVER:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace] resolver must be "
                f"'{REQUIRED_WORKSPACE_RESOLVER}', found {resolver!r}"
            )

        ws_pkg = ws_table.get("package")
        ws_edition = ws_pkg.get("edition") if isinstance(ws_pkg, dict) else None
        if ws_edition != REQUIRED_WORKSPACE_EDITION:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.package] edition must be "
                f"'{REQUIRED_WORKSPACE_EDITION}', found {ws_edition!r}"
            )

        ws_rust_version = ws_pkg.get("rust-version") if isinstance(ws_pkg, dict) else None
        if ws_rust_version != REQUIRED_WORKSPACE_RUST_VERSION:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.package] rust-version must be "
                f"'{REQUIRED_WORKSPACE_RUST_VERSION}', found {ws_rust_version!r}"
            )

        ws_lints = ws_table.get("lints")
        ws_rust_lints = ws_lints.get("rust") if isinstance(ws_lints, dict) else None
        unsafe_op_level = (
            _extract_lint_level(ws_rust_lints.get("unsafe_op_in_unsafe_fn"))
            if isinstance(ws_rust_lints, dict)
            else None
        )
        if unsafe_op_level not in ALLOWED_UNSAFE_OP_LINT_LEVELS:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.lints.rust] must set "
                f"unsafe_op_in_unsafe_fn to one of {sorted(ALLOWED_UNSAFE_OP_LINT_LEVELS)}, "
                f"found {unsafe_op_level!r}"
            )

        ws_clippy_lints = ws_lints.get("clippy") if isinstance(ws_lints, dict) else None
        undocumented_unsafe_level = (
            _extract_lint_level(ws_clippy_lints.get("undocumented_unsafe_blocks"))
            if isinstance(ws_clippy_lints, dict)
            else None
        )
        if undocumented_unsafe_level not in ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.lints.clippy] must set "
                f"undocumented_unsafe_blocks to one of "
                f"{sorted(ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS)}, "
                f"found {undocumented_unsafe_level!r}"
            )

        ws_deps_raw = ws_table.get("dependencies")
        ws_deps: Dict[str, object] = ws_deps_raw if isinstance(ws_deps_raw, dict) else {}

        members = ws_table.get("members")
        if not isinstance(members, list):
            continue
        for member in members:
            if not isinstance(member, str):
                continue
            member_manifest = ws_dir / member / "Cargo.toml"
            if not member_manifest.is_file():
                continue
            checked_manifests.add(member_manifest.resolve())
            member_rel = f"{ws_name}/{member}/Cargo.toml"
            try:
                mdata = tomllib.loads(snapshot_read_text(member_manifest))
            except tomllib.TOMLDecodeError as exc:
                errors.append(f"{member_rel}: manifest-hygiene lint: invalid TOML: {exc}")
                continue

            mpkg = mdata.get("package")
            medition = mpkg.get("edition") if isinstance(mpkg, dict) else None
            valid_edition = medition == REQUIRED_WORKSPACE_EDITION or (
                isinstance(medition, dict) and medition.get("workspace") is True
            )
            if not valid_edition:
                errors.append(
                    f"{member_rel}: manifest-hygiene lint: [package] edition must inherit "
                    f"workspace or be '{REQUIRED_WORKSPACE_EDITION}', found {medition!r}"
                )

            mrust_version = mpkg.get("rust-version") if isinstance(mpkg, dict) else None
            valid_rust_version = mrust_version == REQUIRED_WORKSPACE_RUST_VERSION or (
                isinstance(mrust_version, dict) and mrust_version.get("workspace") is True
            )
            if not valid_rust_version:
                errors.append(
                    f"{member_rel}: manifest-hygiene lint: [package] rust-version must inherit "
                    f"workspace or be '{REQUIRED_WORKSPACE_RUST_VERSION}', found {mrust_version!r}"
                )

            mlints = mdata.get("lints")
            if not (isinstance(mlints, dict) and mlints.get("workspace") is True):
                errors.append(
                    f"{member_rel}: manifest-hygiene lint: missing '[lints] workspace = true' inheritance"
                )

            for dep_section in ("dependencies", "dev-dependencies"):
                deps = mdata.get(dep_section)
                if not isinstance(deps, dict):
                    continue
                for crypto_crate in ZEROIZE_REQUIRED_CRYPTO_CRATES:
                    if crypto_crate in deps and not _dep_enables_zeroize(
                        deps[crypto_crate], ws_deps, crypto_crate
                    ):
                        errors.append(
                            f"{member_rel}: manifest-hygiene lint: [{dep_section}] '{crypto_crate}' "
                            "must enable the 'zeroize' feature (directly or via [workspace.dependencies])"
                        )

    # Also enforce Rust 2024 on any standalone Cargo.toml outside the checked workspaces.
    for extra_manifest in snapshot_iter_manifests(repo_root):
        if any(part in (".git", "target") for part in extra_manifest.parts):
            continue
        if extra_manifest.resolve() in checked_manifests:
            continue
        extra_rel = extra_manifest.relative_to(repo_root).as_posix()
        try:
            edata = tomllib.loads(snapshot_read_text(extra_manifest))
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"{extra_rel}: manifest-hygiene lint: invalid TOML: {exc}")
            continue
        epkg = edata.get("package")
        if isinstance(epkg, dict):
            eedition = epkg.get("edition")
            valid_extra_edition = eedition == REQUIRED_WORKSPACE_EDITION or (
                isinstance(eedition, dict) and eedition.get("workspace") is True
            )
            if not valid_extra_edition:
                errors.append(
                    f"{extra_rel}: manifest-hygiene lint: [package] edition must be "
                    f"'{REQUIRED_WORKSPACE_EDITION}' (or inherit workspace), found {eedition!r}"
                )

    # Level 12 Docker image pin hygiene
    l12_dir = repo_root / "examples" / "level-12-verification"
    l12_readme = l12_dir / "README.md"
    l12_script = l12_dir / "verify_formal.sh"
    pinned_tags_by_file: Dict[str, Set[str]] = {}
    for fpath in (l12_readme, l12_script):
        if not fpath.is_file():
            continue
        rel = fpath.relative_to(repo_root).as_posix()
        text = snapshot_read_text(fpath)
        matches = list(RUST_BOOKWORM_IMAGE_RE.finditer(text))
        if not matches:
            errors.append(
                f"{rel}: manifest-hygiene lint: missing pinned 'rust:<major>.<minor>-bookworm' "
                "Docker image tag"
            )
            continue
        tags: Set[str] = set()
        for m in matches:
            ver = (int(m.group(1)), int(m.group(2)))
            tag = m.group(0)
            tags.add(tag)
            if ver < MIN_LEVEL12_DOCKER_RUST_VERSION:
                errors.append(
                    f"{rel}: manifest-hygiene lint: stale Docker image pin '{tag}' "
                    f"(minimum supported is rust:{MIN_LEVEL12_DOCKER_RUST_VERSION[0]}."
                    f"{MIN_LEVEL12_DOCKER_RUST_VERSION[1]}-bookworm)"
                )
        pinned_tags_by_file[rel] = tags
        if fpath == l12_script and not RUST_DOCKER_IMAGE_OVERRIDE_RE.search(text):
            errors.append(
                f"{rel}: manifest-hygiene lint: verify_formal.sh must support optional "
                'RUST_DOCKER_IMAGE override (e.g. RUST_DOCKER_IMAGE="${RUST_DOCKER_IMAGE:-rust:1.100-bookworm}")'
            )

    if len(pinned_tags_by_file) == 2:
        tag_sets = list(pinned_tags_by_file.values())
        if tag_sets[0] != tag_sets[1]:
            errors.append(
                "examples/level-12-verification: manifest-hygiene lint: Docker image pin mismatch "
                f"between README.md ({sorted(tag_sets[0])}) and verify_formal.sh ({sorted(tag_sets[1])})"
            )



def verify_ci_example_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every `examples/*/src/main.rs`, `src/bin/*.rs`, `examples/*.rs`, `benches/*.rs`,
    and `counting_allocator` Miri target is executed by `.github/workflows/verify-lessons.yml`."""
    examples_root = repo_root / "examples"
    if not examples_root.is_dir():
        return

    binaries: List[Tuple[str, pathlib.Path]] = []
    named_bins: List[Tuple[str, str, pathlib.Path]] = []
    named_examples: List[Tuple[str, str, pathlib.Path]] = []
    benches: List[Tuple[str, str, pathlib.Path]] = []

    for crate_dir in sorted(examples_root.iterdir()):
        if not crate_dir.is_dir() or crate_dir.name in ("target", ".git"):
            continue
        pkg_name = _crate_package_name(crate_dir)
        main_rs = crate_dir / "src" / "main.rs"
        if main_rs.is_file():
            binaries.append((pkg_name, main_rs))
        bin_dir = crate_dir / "src" / "bin"
        if bin_dir.is_dir():
            for bin_file in sorted(bin_dir.glob("*.rs")):
                if bin_file.is_file():
                    named_bins.append((pkg_name, bin_file.stem, bin_file))
        ex_dir = crate_dir / "examples"
        if ex_dir.is_dir():
            for ex_file in sorted(ex_dir.glob("*.rs")):
                if ex_file.is_file():
                    named_examples.append((pkg_name, ex_file.stem, ex_file))
        bench_dir = crate_dir / "benches"
        if bench_dir.is_dir():
            for bench_file in sorted(bench_dir.glob("*.rs")):
                if bench_file.is_file():
                    benches.append((pkg_name, bench_file.stem, bench_file))

    counting_alloc_path = (
        examples_root / "level-07-unsafe-miri" / "examples" / "counting_allocator.rs"
    )
    has_counting_allocator = counting_alloc_path.is_file()

    if not binaries and not named_bins and not named_examples and not benches:
        return

    workflow_path = repo_root / ".github" / "workflows" / "verify-lessons.yml"
    workflow_rel = ".github/workflows/verify-lessons.yml"
    if not workflow_path.is_file():
        errors.append(
            f"{workflow_rel}: ci-parity lint: workflow file is missing while `examples/` defines "
            f"{len(binaries)} binary target(s), {len(named_bins)} named bin target(s), "
            f"{len(named_examples)} example target(s), and {len(benches)} bench target(s)"
        )
        return

    active_lines = [
        line
        for line in snapshot_read_text(workflow_path).splitlines()
        if not line.lstrip().startswith("#")
    ]

    for pkg_name, main_rs in binaries:
        pkg_re = re.compile(rf"\bcargo\s+run\b[^\n]*?(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        found = any(
            pkg_re.search(line)
            and not re.search(r"--(?:example|bin)\s+", line)
            for line in active_lines
        )
        if not found:
            rel = main_rs.relative_to(repo_root).as_posix()
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `cargo run ... -p {pkg_name}` step for {rel}"
            )

    for pkg_name, bin_name, bin_file in named_bins:
        pkg_re = re.compile(rf"(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        bin_re = re.compile(rf"--bin\s+{re.escape(bin_name)}(?:\s|$)")
        found = any(
            re.search(r"\bcargo\s+run\b", line) and pkg_re.search(line) and bin_re.search(line)
            for line in active_lines
        )
        if not found:
            rel = bin_file.relative_to(repo_root).as_posix()
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `cargo run ... -p {pkg_name} "
                f"--bin {bin_name}` step for {rel}"
            )

    for pkg_name, ex_name, ex_file in named_examples:
        pkg_re = re.compile(rf"(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        ex_re = re.compile(rf"--example\s+{re.escape(ex_name)}(?:\s|$)")
        found = any(
            re.search(r"\bcargo\s+run\b", line) and pkg_re.search(line) and ex_re.search(line)
            for line in active_lines
        )
        if not found:
            rel = ex_file.relative_to(repo_root).as_posix()
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `cargo run ... -p {pkg_name} "
                f"--example {ex_name}` step for {rel}"
            )

    for pkg_name, bench_name, bench_file in benches:
        pkg_re = re.compile(rf"(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        bench_all_re = re.compile(r"(?:--benches(?:\s|$)|\bcargo\s+bench\b)")
        bench_one_re = re.compile(rf"--bench\s+{re.escape(bench_name)}(?:\s|$)")
        found = any(
            re.search(r"\bcargo\s+(?:test|bench)\b", line)
            and pkg_re.search(line)
            and (bench_all_re.search(line) or bench_one_re.search(line))
            for line in active_lines
        )
        if not found:
            rel = bench_file.relative_to(repo_root).as_posix()
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `cargo test ... -p {pkg_name} --benches` "
                f"(or `--bench {bench_name}`) step for {rel}"
            )

    if has_counting_allocator:
        miri_cmd_re = re.compile(
            r"\bcargo\s+\+nightly\s+miri\s+run\b[^\n]*?(?:-p|--package)\s+level-07-unsafe-miri\b[^\n]*?--example\s+counting_allocator(?:\s|$)"
        )
        # Group active lines into YAML step blocks so `env: MIRIFLAGS:` lines associate with their `run:`.
        step_blocks: List[str] = []
        current_step: List[str] = []
        for line in active_lines:
            if re.match(r"^\s*-\s+(?:name|run|uses|env):", line):
                if current_step:
                    step_blocks.append("\n".join(current_step))
                current_step = [line]
            else:
                current_step.append(line)
        if current_step:
            step_blocks.append("\n".join(current_step))

        has_default_miri = False
        has_tree_borrows_miri = False
        for step in step_blocks:
            if not miri_cmd_re.search(step):
                continue
            has_tb = "-Zmiri-tree-borrows" in step
            has_sp = "-Zmiri-strict-provenance" in step
            if has_tb and has_sp:
                has_tree_borrows_miri = True
            elif not has_tb:
                has_default_miri = True

        if not has_default_miri:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default Miri step "
                "`cargo +nightly miri run ... -p level-07-unsafe-miri --example counting_allocator`"
            )
        if not has_tree_borrows_miri:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing Tree Borrows + Strict Provenance Miri step "
                "`MIRIFLAGS=\"-Zmiri-tree-borrows -Zmiri-strict-provenance\"` for "
                "`level-07-unsafe-miri --example counting_allocator`"
            )



def _crate_has_cfg_loom_dev_deps(manifest_path: pathlib.Path) -> bool:
    """Return True if a crate Cargo.toml declares `[target.'cfg(loom)'.dev-dependencies]`."""
    if not manifest_path.is_file():
        return False
    try:
        data = tomllib.loads(snapshot_read_text(manifest_path))
    except tomllib.TOMLDecodeError:
        return False
    targets = data.get("target")
    if not isinstance(targets, dict):
        return False
    for cfg_key, cfg_table in targets.items():
        if not isinstance(cfg_key, str) or not isinstance(cfg_table, dict):
            continue
        if re.search(r"\bcfg\s*\(\s*loom\s*\)", cfg_key):
            dev_deps = cfg_table.get("dev-dependencies")
            deps = cfg_table.get("dependencies")
            if (isinstance(dev_deps, dict) and dev_deps) or (
                isinstance(deps, dict) and deps
            ):
                return True
    return False



def _parse_yaml_env_value(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        return val[1:-1]
    hash_match = re.search(r"\s+#.*$", val)
    if hash_match:
        val = val[: hash_match.start()].rstrip()
    return val



def _parse_yaml_env_block(
    lines: List[str],
    start_idx: int,
    parent_indent: int,
) -> Tuple[Dict[str, str], int]:
    env_map: Dict[str, str] = {}
    i = start_idx
    while i < len(lines):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(lines[i]) - len(lines[i].lstrip(" "))
        if indent <= parent_indent:
            break
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$", stripped)
        if m:
            env_map[m.group(1)] = _parse_yaml_env_value(m.group(2))
        i += 1
    return env_map, i



def _parse_yaml_run_scalar(
    first_val: str,
    lines: List[str],
    next_idx: int,
    key_indent: int,
) -> Tuple[str, int]:
    raw = first_val.strip()
    if re.match(r"^[|>][+-]?\d*$", raw):
        is_folded = raw.startswith(">")
        block_lines: List[str] = []
        i = next_idx
        while i < len(lines):
            ln = lines[i]
            if ln.strip() == "":
                block_lines.append("")
                i += 1
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            if ind <= key_indent:
                break
            block_lines.append(ln)
            i += 1
        min_indent = min(
            (len(ln) - len(ln.lstrip(" ")) for ln in block_lines if ln.strip()),
            default=0,
        )
        dedented = [ln[min_indent:] if len(ln) >= min_indent else "" for ln in block_lines]
        if is_folded:
            paragraphs: List[str] = []
            current: List[str] = []
            for ln in dedented:
                if ln.strip() == "":
                    if current:
                        paragraphs.append(" ".join(current))
                        current = []
                else:
                    current.append(ln.strip())
            if current:
                paragraphs.append(" ".join(current))
            return "\n".join(paragraphs), i
        return "\n".join(dedented), i

    if len(raw) >= 2 and (
        (raw[0] == "'" and raw[-1] == "'" and raw.count("'") == 2)
        or (raw[0] == '"' and raw[-1] == '"' and raw.count('"') == 2)
    ):
        raw = raw[1:-1]

    parts = [raw] if raw else []
    i = next_idx
    while i < len(lines):
        ln = lines[i]
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        if ind <= key_indent:
            break
        if stripped.startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_-]*\s*:", stripped):
            break
        parts.append(stripped)
        i += 1
    return "\n".join(parts), i



def _extract_workflow_step_runs(workflow_text: str) -> List[Tuple[Dict[str, str], str]]:
    """Extract `(effective_env, run_script)` pairs for every `run:` step in a GitHub Actions workflow."""
    lines = workflow_text.splitlines()
    n = len(lines)
    workflow_env: Dict[str, str] = {}
    job_env: Dict[str, str] = {}
    jobs_indent: Optional[int] = None
    job_indent: Optional[int] = None
    steps_indent: Optional[int] = None
    results: List[Tuple[Dict[str, str], str]] = []

    i = 0
    while i < n:
        ln = lines[i]
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(ln) - len(ln.lstrip(" "))

        if jobs_indent is not None and indent <= jobs_indent:
            jobs_indent = None
            job_indent = None
            steps_indent = None
            job_env = {}
        if job_indent is not None and indent <= job_indent:
            job_env = {}
            steps_indent = None
        if steps_indent is not None and indent <= steps_indent and not stripped.startswith("-"):
            steps_indent = None

        # Top-level workflow `env:`
        if indent == 0 and re.match(r"^env\s*:\s*$", stripped):
            parsed_env, i = _parse_yaml_env_block(lines, i + 1, indent)
            workflow_env.update(parsed_env)
            continue

        # Top-level `jobs:`
        if indent == 0 and re.match(r"^jobs\s*:\s*$", stripped):
            jobs_indent = indent
            job_indent = None
            job_env = {}
            steps_indent = None
            i += 1
            continue

        # Job header under `jobs:`
        if jobs_indent is not None and steps_indent is None:
            if job_indent is None and indent > jobs_indent and re.match(r"^[A-Za-z0-9_-]+\s*:\s*$", stripped):
                job_indent = indent
                job_env = {}
                i += 1
                continue
            if job_indent is not None and indent == job_indent and re.match(r"^[A-Za-z0-9_-]+\s*:\s*$", stripped):
                job_env = {}
                i += 1
                continue

        # Job-level `env:`
        if (
            job_indent is not None
            and steps_indent is None
            and indent > job_indent
            and re.match(r"^env\s*:\s*$", stripped)
        ):
            parsed_env, i = _parse_yaml_env_block(lines, i + 1, indent)
            job_env.update(parsed_env)
            continue

        # `steps:` list (either inside a job or at top level in minimal test fixtures)
        if re.match(r"^steps\s*:\s*$", stripped):
            steps_indent = indent
            i += 1
            continue

        # Step item starting with `- `
        if steps_indent is not None and stripped.startswith("-") and indent >= steps_indent:
            step_dash_indent = indent
            step_env: Dict[str, str] = {}
            step_run: Optional[str] = None

            # Parse first key on the `- ` line if present
            after_dash = stripped[1:]
            dash_ws = len(after_dash) - len(after_dash.lstrip(" "))
            first_key_indent = step_dash_indent + 1 + max(dash_ws, 1)
            first_content = after_dash.strip()
            i += 1
            if first_content:
                m_env = re.match(r"^env\s*:\s*$", first_content)
                m_run = re.match(r"^run\s*:\s*(.*)$", first_content)
                if m_env:
                    parsed_env, i = _parse_yaml_env_block(lines, i, first_key_indent)
                    step_env.update(parsed_env)
                elif m_run:
                    step_run, i = _parse_yaml_run_scalar(m_run.group(1), lines, i, first_key_indent)

            # Parse remaining keys belonging to this step
            while i < n:
                sln = lines[i]
                s_stripped = sln.strip()
                if not s_stripped or s_stripped.startswith("#"):
                    i += 1
                    continue
                s_indent = len(sln) - len(sln.lstrip(" "))
                if s_indent <= step_dash_indent:
                    break
                m_env = re.match(r"^env\s*:\s*$", s_stripped)
                m_run = re.match(r"^run\s*:\s*(.*)$", s_stripped)
                if m_env:
                    parsed_env, i = _parse_yaml_env_block(lines, i + 1, s_indent)
                    step_env.update(parsed_env)
                elif m_run:
                    step_run, i = _parse_yaml_run_scalar(m_run.group(1), lines, i + 1, s_indent)
                else:
                    i += 1

            if step_run is not None:
                effective_env = dict(workflow_env)
                effective_env.update(job_env)
                effective_env.update(step_env)
                results.append((effective_env, step_run))
            continue

        i += 1

    return results



def _split_shell_logical_commands(script: str) -> List[str]:
    """Split a shell script into logical commands on newlines and unquoted shell operators."""
    commands: List[str] = []
    buf: List[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(script)

    def _flush() -> None:
        cmd = "".join(buf).strip()
        if cmd:
            commands.append(cmd)
        buf.clear()

    while i < n:
        ch = script[i]
        if in_single:
            if ch == "'":
                in_single = False
            buf.append(ch)
            i += 1
            continue

        if ch == "\\":
            if i + 1 < n and script[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and script[i + 1] == "\r" and script[i + 2] == "\n":
                i += 3
                continue
            if i + 1 < n:
                buf.append(ch)
                buf.append(script[i + 1])
                i += 2
                continue
            buf.append(ch)
            i += 1
            continue

        if in_double:
            if ch == '"':
                in_double = False
            buf.append(ch)
            i += 1
            continue

        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue

        if ch == "#" and (not buf or buf[-1].isspace()):
            while i < n and script[i] != "\n":
                i += 1
            continue

        if ch in ("\n", "\r", ";"):
            _flush()
            i += 1
            continue

        if ch in ("&", "|"):
            if i + 1 < n and script[i + 1] == ch:
                _flush()
                i += 2
                continue
            _flush()
            i += 1
            continue

        buf.append(ch)
        i += 1

    _flush()
    return commands



def _iter_step_cargo_commands_with_env(
    effective_env: Dict[str, str],
    run_script: str,
) -> List[Tuple[Dict[str, str], List[str]]]:
    """Return `(effective_env_dict, cargo_args_before_double_dash)` for each `cargo` command in a step."""
    active_env: Dict[str, str] = dict(effective_env)
    cargo_commands: List[Tuple[Dict[str, str], List[str]]] = []
    env_assign_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)

    for cmd in _split_shell_logical_commands(run_script):
        try:
            tokens = shlex.split(cmd, posix=True)
        except ValueError:
            tokens = cmd.split()
        if not tokens:
            continue

        if tokens[0] == "export":
            for tok in tokens[1:]:
                m = env_assign_re.match(tok)
                if m:
                    active_env[m.group(1)] = m.group(2)
            continue

        if tokens[0] == "unset":
            for tok in tokens[1:]:
                active_env.pop(tok, None)
            continue

        inline_env: Dict[str, str] = {}
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "env" and idx + 1 < len(tokens):
                idx += 1
                continue
            m = env_assign_re.match(tok)
            if m:
                inline_env[m.group(1)] = m.group(2)
                idx += 1
                continue
            break

        rest = tokens[idx:]
        if not rest or rest[0] != "cargo":
            continue

        if "--" in rest:
            cargo_args = rest[: rest.index("--")]
        else:
            cargo_args = rest

        cmd_env = dict(active_env)
        cmd_env.update(inline_env)
        cargo_commands.append((cmd_env, cargo_args))

    return cargo_commands



def _iter_step_cargo_commands(
    effective_env: Dict[str, str],
    run_script: str,
) -> List[Tuple[str, List[str]]]:
    """Return `(effective_rustflags, cargo_args_before_double_dash)` for each `cargo` command in a step."""
    return [
        (cmd_env.get("RUSTFLAGS", ""), cargo_args)
        for cmd_env, cargo_args in _iter_step_cargo_commands_with_env(effective_env, run_script)
    ]



def _cargo_args_has_option_value(
    args: List[str],
    flags: Tuple[str, ...],
    expected_value: str,
) -> bool:
    for idx, tok in enumerate(args):
        if tok in flags and idx + 1 < len(args) and args[idx + 1] == expected_value:
            return True
        for flag in flags:
            if tok == f"{flag}={expected_value}":
                return True
    return False



def _cargo_command_matches_loom_step(
    rustflags: str,
    cargo_args: List[str],
    pkg_name: str,
    subcommand: str,
    required_flag: str,
) -> bool:
    if not re.search(r"(?:^|\s)--cfg(?:=|\s+)loom(?:\s|$)", rustflags):
        return False
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != subcommand:
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    return (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), "exercises/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
        and required_flag in sub_args
    )



def discover_loom_exercise_crates(
    repo_root: pathlib.Path,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover all `exercises/*` crates declaring `[target.'cfg(loom)'.dev-dependencies]`
    (or `dependencies`), returning `[(package_name, manifest_path), ...]`."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return []

    members = _parse_workspace_members(exercises_dir / "Cargo.toml")
    candidate_dirs = (
        [exercises_dir / m for m in members]
        if members
        else [
            d
            for d in sorted(exercises_dir.iterdir())
            if d.is_dir() and d.name not in ("target", ".git")
        ]
    )

    loom_crates: List[Tuple[str, pathlib.Path]] = []
    for crate_dir in candidate_dirs:
        manifest = crate_dir / "Cargo.toml"
        if _crate_has_cfg_loom_dev_deps(manifest):
            loom_crates.append((_crate_package_name(crate_dir), manifest))
    return loom_crates



def verify_ci_exercise_loom_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every `exercises/*` crate declaring `[target.'cfg(loom)'.dev-dependencies]` has
    matching `RUSTFLAGS="--cfg loom"` compile (`--no-run`) and `cargo clippy` steps in CI."""
    loom_crates = discover_loom_exercise_crates(repo_root)
    if not loom_crates:
        return

    workflow_path = repo_root / ".github" / "workflows" / "verify-lessons.yml"
    workflow_rel = ".github/workflows/verify-lessons.yml"
    if not workflow_path.is_file():
        errors.append(
            f"{workflow_rel}: ci-parity lint: workflow file is missing while `exercises/` "
            f"declares cfg(loom) dev-dependencies in {', '.join(p for p, _ in loom_crates)}"
        )
        return

    step_runs = _extract_workflow_step_runs(snapshot_read_text(workflow_path))
    all_cargo_commands: List[Tuple[str, List[str]]] = []
    for effective_env, run_script in step_runs:
        all_cargo_commands.extend(_iter_step_cargo_commands(effective_env, run_script))

    for pkg_name, manifest in loom_crates:
        has_compile = any(
            _cargo_command_matches_loom_step(rustflags, cargo_args, pkg_name, "test", "--no-run")
            for rustflags, cargo_args in all_cargo_commands
        )
        has_clippy = any(
            _cargo_command_matches_loom_step(
                rustflags, cargo_args, pkg_name, "clippy", "--all-targets"
            )
            for rustflags, cargo_args in all_cargo_commands
        )
        rel_manifest = manifest.relative_to(repo_root).as_posix()
        if not has_compile:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `RUSTFLAGS=\"--cfg loom\" cargo test "
                f"... --manifest-path exercises/Cargo.toml -p {pkg_name} --no-run` step for {rel_manifest}"
            )
        if not has_clippy:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `RUSTFLAGS=\"--cfg loom\" cargo clippy "
                f"... --manifest-path exercises/Cargo.toml -p {pkg_name} --all-targets ...` step for {rel_manifest}"
            )



def _load_crate_rl_metadata(manifest_path: pathlib.Path) -> Dict[str, object]:
    """Return `[package.metadata.rl]` from a crate `Cargo.toml`, or `{}` if absent."""
    if not manifest_path.is_file():
        return {}
    try:
        data = tomllib.loads(snapshot_read_text(manifest_path))
    except tomllib.TOMLDecodeError:
        return {}
    pkg = data.get("package")
    if not isinstance(pkg, dict):
        return {}
    metadata = pkg.get("metadata")
    if not isinstance(metadata, dict):
        return {}
    rl_meta = metadata.get("rl")
    return rl_meta if isinstance(rl_meta, dict) else {}



def _crate_declares_features(manifest_path: pathlib.Path) -> bool:
    """Return True if a crate `Cargo.toml` declares a non-empty `[features]` table."""
    if not manifest_path.is_file():
        return False
    try:
        data = tomllib.loads(snapshot_read_text(manifest_path))
    except tomllib.TOMLDecodeError:
        return False
    features = data.get("features")
    return isinstance(features, dict) and bool(features)



def discover_helper_exercise_crates(
    repo_root: pathlib.Path,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover all `exercises/*` crates declaring `[package.metadata.rl] role = "helper"`."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return []
    members = _parse_workspace_members(exercises_dir / "Cargo.toml")
    candidate_dirs = (
        [exercises_dir / m for m in members]
        if members
        else [
            d
            for d in sorted(exercises_dir.iterdir())
            if d.is_dir() and d.name not in ("target", ".git")
        ]
    )
    helpers: List[Tuple[str, pathlib.Path]] = []
    for crate_dir in candidate_dirs:
        manifest = crate_dir / "Cargo.toml"
        meta = _load_crate_rl_metadata(manifest)
        if meta.get("role") == "helper":
            helpers.append((_crate_package_name(crate_dir), manifest))
    return helpers



def discover_miri_eligible_unsafe_crates(
    repo_root: pathlib.Path,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover Miri-eligible `examples/*` unsafe crates from `ALLOWED_UNSAFE_CRATES`,
    skipping crates with `[package.metadata.rl] miri = false`."""
    miri_crates: List[Tuple[str, pathlib.Path]] = []
    for rel_crate in sorted(ALLOWED_UNSAFE_CRATES):
        if not rel_crate.startswith("examples/"):
            continue
        crate_dir = repo_root / rel_crate
        manifest = crate_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        meta = _load_crate_rl_metadata(manifest)
        if meta.get("miri") is False:
            continue
        miri_crates.append((_crate_package_name(crate_dir), manifest))
    return miri_crates



def discover_nostd_crates(
    repo_root: pathlib.Path,
) -> List[Tuple[str, str, pathlib.Path, bool]]:
    """Discover `no_std` crates across `examples/` and `exercises/` by scanning
    comment/string-stripped `src/lib.rs` for `#![no_std]` or `#![cfg_attr(..., no_std)]`.
    Returns `[(workspace_name, package_name, lib_rs_path, has_features), ...]`."""
    found: List[Tuple[str, str, pathlib.Path, bool]] = []
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        members = _parse_workspace_members(ws_dir / "Cargo.toml")
        candidate_dirs = (
            [ws_dir / m for m in members]
            if members
            else [
                d
                for d in sorted(ws_dir.iterdir())
                if d.is_dir() and d.name not in ("target", ".git")
            ]
        )
        for crate_dir in candidate_dirs:
            lib_rs = crate_dir / "src" / "lib.rs"
            manifest = crate_dir / "Cargo.toml"
            if not lib_rs.is_file() or not manifest.is_file():
                continue
            crate_attrs = get_rust_crate_attrs(lib_rs)
            if crate_attrs.no_std or crate_attrs.cfg_attr_no_std:
                found.append(
                    (
                        ws_name,
                        _crate_package_name(crate_dir),
                        lib_rs,
                        _crate_declares_features(manifest),
                    )
                )
    return found



def _cargo_command_matches_helper_test(cargo_args: List[str], pkg_name: str) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--no-run" in sub_args or "--doc" in sub_args:
        return False
    return _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), "exercises/Cargo.toml"
    ) and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)



def _cargo_command_matches_miri_test(
    cmd_env: Dict[str, str],
    cargo_args: List[str],
    pkg_name: str,
    tree_borrows_strict_provenance: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if (
        len(cargo_args) <= subcmd_idx + 1
        or cargo_args[subcmd_idx] != "miri"
        or cargo_args[subcmd_idx + 1] != "test"
    ):
        return False
    sub_args = cargo_args[subcmd_idx + 2 :]
    if "--no-run" in sub_args or "--doc" in sub_args:
        return False
    if not (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), "examples/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
    ):
        return False
    miriflags = cmd_env.get("MIRIFLAGS", "")
    has_tb = "-Zmiri-tree-borrows" in miriflags
    has_sp = "-Zmiri-strict-provenance" in miriflags
    if tree_borrows_strict_provenance:
        return has_tb and has_sp
    return not has_tb



def _cargo_command_matches_nostd_check(
    cargo_args: List[str],
    ws_name: str,
    pkg_name: str,
    require_no_default_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "check":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if not (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), f"{ws_name}/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
    ):
        return False
    if require_no_default_features and "--no-default-features" not in sub_args:
        return False
    return True



def discover_featured_std_example_crates(
    repo_root: pathlib.Path,
    nostd_crates: Optional[Sequence[Tuple[str, str, pathlib.Path, bool]]] = None,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover non-`no_std` crates in `examples/` that declare a non-empty `[features]` table."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return []
    resolved_nostd = (
        discover_nostd_crates(repo_root) if nostd_crates is None else nostd_crates
    )
    nostd_example_pkgs = {pkg for ws, pkg, _, _ in resolved_nostd if ws == "examples"}
    members = _parse_workspace_members(examples_dir / "Cargo.toml")
    candidate_dirs = (
        [examples_dir / m for m in members]
        if members
        else [
            d
            for d in sorted(examples_dir.iterdir())
            if d.is_dir() and d.name not in ("target", ".git")
        ]
    )
    found: List[Tuple[str, pathlib.Path]] = []
    for crate_dir in candidate_dirs:
        manifest = crate_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        pkg_name = _crate_package_name(crate_dir)
        if pkg_name in nostd_example_pkgs:
            continue
        if _crate_declares_features(manifest):
            found.append((pkg_name, manifest))
    return found



def _cargo_command_matches_examples_workspace_test(
    cargo_args: List[str],
    *,
    all_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--no-run" in sub_args or "--doc" in sub_args:
        return False
    if not _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), "examples/Cargo.toml"
    ):
        return False
    if "--workspace" not in sub_args:
        return False
    if all_features:
        return "--all-features" in sub_args
    return (
        "--all-features" not in sub_args
        and "--no-default-features" not in sub_args
        and not any(a == "--features" or a.startswith("--features=") for a in sub_args)
    )



def _cargo_command_matches_no_default_features_test(
    cargo_args: List[str],
    pkg_name: str,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--no-run" in sub_args or "--doc" in sub_args:
        return False
    return (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), "examples/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
        and "--no-default-features" in sub_args
    )



def discover_featured_std_exercise_crates(
    repo_root: pathlib.Path,
    nostd_crates: Optional[Sequence[Tuple[str, str, pathlib.Path, bool]]] = None,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover non-`no_std` crates in `exercises/` that declare a non-empty `[features]` table."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return []
    resolved_nostd = (
        discover_nostd_crates(repo_root) if nostd_crates is None else nostd_crates
    )
    nostd_exercise_pkgs = {pkg for ws, pkg, _, _ in resolved_nostd if ws == "exercises"}
    members = _parse_workspace_members(exercises_dir / "Cargo.toml")
    candidate_dirs = (
        [exercises_dir / m for m in members]
        if members
        else [
            d
            for d in sorted(exercises_dir.iterdir())
            if d.is_dir() and d.name not in ("target", ".git")
        ]
    )
    found: List[Tuple[str, pathlib.Path]] = []
    for crate_dir in candidate_dirs:
        manifest = crate_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        pkg_name = _crate_package_name(crate_dir)
        if pkg_name in nostd_exercise_pkgs:
            continue
        if _crate_declares_features(manifest):
            found.append((pkg_name, manifest))
    return found



def _cargo_command_matches_fetch(cargo_args: List[str], manifest_path: str) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "fetch":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    return "--locked" in sub_args and _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), manifest_path
    )



def _cargo_command_matches_workspace_clippy(
    cargo_args: List[str],
    ws_name: str,
    *,
    all_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "clippy":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if not _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), f"{ws_name}/Cargo.toml"
    ):
        return False
    if "--workspace" not in sub_args:
        return False
    if all_features:
        return "--all-features" in sub_args
    return (
        "--all-features" not in sub_args
        and "--no-default-features" not in sub_args
        and not any(a == "--features" or a.startswith("--features=") for a in sub_args)
    )



def _cargo_command_matches_exercises_workspace_doc(
    cargo_args: List[str],
    *,
    all_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--doc" not in sub_args or "--no-run" in sub_args:
        return False
    if not _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), "exercises/Cargo.toml"
    ):
        return False
    if "--workspace" not in sub_args:
        return False
    if all_features:
        return "--all-features" in sub_args
    return (
        "--all-features" not in sub_args
        and "--no-default-features" not in sub_args
        and not any(a == "--features" or a.startswith("--features=") for a in sub_args)
    )



def _cargo_command_matches_exercise_no_default_features(
    cargo_args: List[str],
    pkg_name: str,
    mode: str,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx:
        return False
    subcmd = cargo_args[subcmd_idx]
    sub_args = cargo_args[subcmd_idx + 1 :]
    if not (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), "exercises/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
        and "--no-default-features" in sub_args
    ):
        return False
    if mode == "no_run":
        return subcmd == "test" and "--no-run" in sub_args and "--doc" not in sub_args
    if mode == "doc":
        return subcmd == "test" and "--doc" in sub_args and "--no-run" not in sub_args
    if mode == "clippy":
        return subcmd == "clippy"
    return False



def verify_ci_shared_crate_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure `.github/workflows/verify-lessons.yml` covers every discovered helper exercise crate,
    Miri-eligible unsafe example crate, `no_std` crate across `examples/` and `exercises/`,
    default + `--all-features` `examples/` workspace test steps, per-crate `--no-default-features`
    checks for featured non-`no_std` crates in both `examples/` and `exercises/`, pre-fetch ordering
    before unit tests, `--check-drill-stub-rejection`, default-feature Clippy for both workspaces,
    and default-feature `exercises/` doctests."""
    helper_crates = discover_helper_exercise_crates(repo_root)
    miri_crates = discover_miri_eligible_unsafe_crates(repo_root)
    nostd_crates = discover_nostd_crates(repo_root)
    featured_std_crates = discover_featured_std_example_crates(
        repo_root, nostd_crates=nostd_crates
    )
    featured_std_exercise_crates = discover_featured_std_exercise_crates(
        repo_root, nostd_crates=nostd_crates
    )
    has_examples_workspace = (repo_root / "examples" / "Cargo.toml").is_file()
    has_exercises_workspace = (repo_root / "exercises" / "Cargo.toml").is_file()

    if (
        not helper_crates
        and not miri_crates
        and not nostd_crates
        and not featured_std_crates
        and not featured_std_exercise_crates
        and not has_examples_workspace
        and not has_exercises_workspace
    ):
        return

    workflow_path = repo_root / ".github" / "workflows" / "verify-lessons.yml"
    workflow_rel = ".github/workflows/verify-lessons.yml"
    if not workflow_path.is_file():
        errors.append(
            f"{workflow_rel}: ci-parity lint: workflow file is missing while workspace defines "
            f"{len(helper_crates)} helper crate(s), {len(miri_crates)} Miri-eligible unsafe "
            f"crate(s), {len(nostd_crates)} no_std crate(s), "
            f"{len(featured_std_crates)} featured std example crate(s), and "
            f"{len(featured_std_exercise_crates)} featured std exercise crate(s)"
        )
        return

    step_runs = _extract_workflow_step_runs(snapshot_read_text(workflow_path))
    all_cargo_commands: List[Tuple[Dict[str, str], List[str]]] = []
    indexed_cargo_commands: List[Tuple[int, Dict[str, str], List[str]]] = []
    unittest_step_indices: List[int] = []
    verify_course_runs: List[str] = []

    for step_idx, (effective_env, run_script) in enumerate(step_runs):
        step_cargo = _iter_step_cargo_commands_with_env(effective_env, run_script)
        all_cargo_commands.extend(step_cargo)
        for cmd_env, cargo_args in step_cargo:
            indexed_cargo_commands.append((step_idx, cmd_env, cargo_args))
        if re.search(r"\bunittest\b", run_script):
            unittest_step_indices.append(step_idx)
        for line in run_script.splitlines():
            stripped = line.strip()
            if "scripts/verify_course.py" in stripped and "--miri-only" not in stripped:
                verify_course_runs.append(stripped)

    if unittest_step_indices:
        first_unittest_idx = min(unittest_step_indices)
        if has_examples_workspace:
            has_prefetch_examples = any(
                step_idx < first_unittest_idx
                and _cargo_command_matches_fetch(cargo_args, "examples/Cargo.toml")
                for step_idx, _cmd_env, cargo_args in indexed_cargo_commands
            )
            if not has_prefetch_examples:
                errors.append(
                    f"{workflow_rel}: ci-parity lint: missing pre-fetch step "
                    "`cargo fetch --locked --manifest-path examples/Cargo.toml` before unit tests"
                )
        if has_exercises_workspace:
            has_prefetch_exercises = any(
                step_idx < first_unittest_idx
                and _cargo_command_matches_fetch(cargo_args, "exercises/Cargo.toml")
                for step_idx, _cmd_env, cargo_args in indexed_cargo_commands
            )
            if not has_prefetch_exercises:
                errors.append(
                    f"{workflow_rel}: ci-parity lint: missing pre-fetch step "
                    "`cargo fetch --locked --manifest-path exercises/Cargo.toml` before unit tests"
                )

    if verify_course_runs and (repo_root / "exercises").is_dir():
        if not any("--check-drill-stub-rejection" in cmd for cmd in verify_course_runs):
            errors.append(
                f"{workflow_rel}: ci-parity lint: `scripts/verify_course.py` step must pass "
                "`--check-drill-stub-rejection`"
            )

    if has_examples_workspace:
        has_default_ws_test = any(
            _cargo_command_matches_examples_workspace_test(cargo_args, all_features=False)
            for _cmd_env, cargo_args in all_cargo_commands
        )
        has_all_features_ws_test = any(
            _cargo_command_matches_examples_workspace_test(cargo_args, all_features=True)
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_default_ws_test:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default-features workspace test step "
                "`cargo test --locked --manifest-path examples/Cargo.toml --workspace`"
            )
        if not has_all_features_ws_test:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing all-features workspace test step "
                "`cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features`"
            )
        has_any_examples_clippy = any(
            (
                len(cargo_args) > (2 if cargo_args[1].startswith("+") else 1)
                and cargo_args[2 if cargo_args[1].startswith("+") else 1] == "clippy"
                and _cargo_args_has_option_value(
                    cargo_args[(3 if cargo_args[1].startswith("+") else 2) :],
                    ("--manifest-path",),
                    "examples/Cargo.toml",
                )
            )
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if has_exercises_workspace or has_any_examples_clippy:
            has_default_examples_clippy = any(
                _cargo_command_matches_workspace_clippy(
                    cargo_args, "examples", all_features=False
                )
                for _cmd_env, cargo_args in all_cargo_commands
            )
            if not has_default_examples_clippy:
                errors.append(
                    f"{workflow_rel}: ci-parity lint: missing default-features Clippy step "
                    "`cargo clippy --locked --manifest-path examples/Cargo.toml --workspace "
                    "--all-targets -- -D warnings`"
                )

    if has_exercises_workspace:
        has_default_exercises_clippy = any(
            _cargo_command_matches_workspace_clippy(
                cargo_args, "exercises", all_features=False
            )
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_default_exercises_clippy:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default-features Clippy step "
                "`cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace "
                "--all-targets -- -D warnings`"
            )
        has_default_exercises_doc = any(
            _cargo_command_matches_exercises_workspace_doc(cargo_args, all_features=False)
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_default_exercises_doc:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default-features exercises doctest step "
                "`cargo test --locked --manifest-path exercises/Cargo.toml --workspace --doc`"
            )

    for pkg_name, manifest in featured_std_crates:
        rel_manifest = manifest.relative_to(repo_root).as_posix()
        has_minimal_test = any(
            _cargo_command_matches_no_default_features_test(cargo_args, pkg_name)
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_minimal_test:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing minimal-features test step "
                f"`cargo test --locked --manifest-path examples/Cargo.toml -p {pkg_name} "
                f"--no-default-features` for {rel_manifest}"
            )

    for pkg_name, manifest in featured_std_exercise_crates:
        rel_manifest = manifest.relative_to(repo_root).as_posix()
        has_ex_no_run = any(
            _cargo_command_matches_exercise_no_default_features(cargo_args, pkg_name, "no_run")
            for _cmd_env, cargo_args in all_cargo_commands
        )
        has_ex_doc = any(
            _cargo_command_matches_exercise_no_default_features(cargo_args, pkg_name, "doc")
            for _cmd_env, cargo_args in all_cargo_commands
        )
        has_ex_clippy = any(
            _cargo_command_matches_exercise_no_default_features(cargo_args, pkg_name, "clippy")
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_ex_no_run:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing minimal-features compile step "
                f"`cargo test --locked --manifest-path exercises/Cargo.toml -p {pkg_name} "
                f"--no-default-features --no-run` for {rel_manifest}"
            )
        if not has_ex_doc:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing minimal-features doctest step "
                f"`cargo test --locked --manifest-path exercises/Cargo.toml -p {pkg_name} "
                f"--no-default-features --doc` for {rel_manifest}"
            )
        if not has_ex_clippy:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing minimal-features Clippy step "
                f"`cargo clippy --locked --manifest-path exercises/Cargo.toml -p {pkg_name} "
                f"--no-default-features --all-targets -- -D warnings` for {rel_manifest}"
            )

    for pkg_name, manifest in helper_crates:
        rel_manifest = manifest.relative_to(repo_root).as_posix()
        has_test = any(
            _cargo_command_matches_helper_test(cargo_args, pkg_name)
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_test:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing helper crate test step "
                f"`cargo test ... --manifest-path exercises/Cargo.toml -p {pkg_name}` for {rel_manifest}"
            )

    for pkg_name, manifest in miri_crates:
        rel_manifest = manifest.relative_to(repo_root).as_posix()
        has_default = any(
            _cargo_command_matches_miri_test(cmd_env, cargo_args, pkg_name, False)
            for cmd_env, cargo_args in all_cargo_commands
        )
        has_tb_sp = any(
            _cargo_command_matches_miri_test(cmd_env, cargo_args, pkg_name, True)
            for cmd_env, cargo_args in all_cargo_commands
        )
        if not has_default:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default Miri test step "
                f"`cargo +nightly miri test ... --manifest-path examples/Cargo.toml -p {pkg_name}` "
                f"for {rel_manifest}"
            )
        if not has_tb_sp:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing Tree Borrows + Strict Provenance Miri "
                f"test step (`MIRIFLAGS=\"-Zmiri-tree-borrows -Zmiri-strict-provenance\"`) for "
                f"`{pkg_name}` ({rel_manifest})"
            )

    for ws_name, pkg_name, lib_rs, has_features in nostd_crates:
        rel_lib = lib_rs.relative_to(repo_root).as_posix()
        has_check = any(
            _cargo_command_matches_nostd_check(cargo_args, ws_name, pkg_name, has_features)
            for _cmd_env, cargo_args in all_cargo_commands
        )
        if not has_check:
            extra_flag = " --no-default-features" if has_features else ""
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing no_std check step "
                f"`cargo check ... --manifest-path {ws_name}/Cargo.toml -p {pkg_name}{extra_flag}` "
                f"for {rel_lib}"
            )



def _extract_yaml_on_triggers(workflow_text: str) -> Set[str]:
    """Structurally extract trigger event names from a GitHub Actions workflow `on:` section."""
    doc = parse_yaml_workflow(workflow_text)
    if "on" not in doc:
        return set()
    on_val = doc["on"]
    triggers: Set[str] = set()
    if isinstance(on_val, str):
        tok = on_val.strip()
        if tok:
            triggers.add(tok)
    elif isinstance(on_val, list):
        for item in on_val:
            if not isinstance(item, str) or not item.strip():
                raise YamlParseError(f"unsupported non-string trigger item in `on:` sequence: {item!r}")
            triggers.add(item.strip())
    elif isinstance(on_val, dict):
        for key in on_val.keys():
            if not isinstance(key, str) or not key.strip():
                raise YamlParseError(f"invalid trigger key in `on:` mapping: {key!r}")
            triggers.add(key.strip())
    elif on_val is not None:
        raise YamlParseError(f"unsupported `on:` value type: {type(on_val).__name__}")
    return triggers



def _normalize_yaml_permissions(raw_perms: object) -> Dict[str, str]:
    """Normalize a parsed YAML `permissions:` node into a `{scope: level}` dict."""
    if raw_perms is None:
        return {}
    if isinstance(raw_perms, str):
        val = raw_perms.strip()
        return {"__scalar__": val} if val else {}
    if isinstance(raw_perms, dict):
        perms: Dict[str, str] = {}
        for k, v in raw_perms.items():
            if v is None:
                continue
            if not isinstance(v, str):
                raise YamlParseError(f"invalid permission value for {k!r}: {v!r}")
            perms[str(k).strip()] = v.strip()
        return perms
    raise YamlParseError(f"unsupported `permissions:` value type: {type(raw_perms).__name__}")



def _extract_yaml_jobs_metadata(
    workflow_text: str,
) -> Dict[str, Dict[str, object]]:
    """Extract per-job `if` expression, `permissions` mapping, and step `run` scripts from a workflow."""
    doc = parse_yaml_workflow(workflow_text)
    workflow_perms = (
        _normalize_yaml_permissions(doc["permissions"]) if "permissions" in doc else {}
    )
    raw_jobs = doc.get("jobs")
    if raw_jobs is None:
        return {}
    if not isinstance(raw_jobs, dict):
        raise YamlParseError("workflow `jobs:` must be a YAML mapping")

    jobs: Dict[str, Dict[str, object]] = {}
    for job_name, job_cfg in raw_jobs.items():
        if not isinstance(job_cfg, dict):
            raise YamlParseError(f"job {job_name!r} definition must be a YAML mapping")
        raw_if = job_cfg.get("if", "")
        if raw_if is None:
            if_expr = ""
        elif isinstance(raw_if, str):
            if_expr = raw_if.strip()
        else:
            raise YamlParseError(f"job {job_name!r} `if:` must be a scalar expression")

        if "permissions" in job_cfg:
            job_perms = _normalize_yaml_permissions(job_cfg["permissions"])
        else:
            job_perms = dict(workflow_perms)

        run_scripts: List[str] = []
        raw_steps = job_cfg.get("steps")
        if raw_steps is not None:
            if not isinstance(raw_steps, list):
                raise YamlParseError(f"job {job_name!r} `steps:` must be a YAML sequence")
            for step in raw_steps:
                if not isinstance(step, dict):
                    raise YamlParseError(f"step in job {job_name!r} must be a YAML mapping")
                if "run" in step and step["run"] is not None:
                    if not isinstance(step["run"], str):
                        raise YamlParseError(f"step `run:` in job {job_name!r} must be a string")
                    run_scripts.append(step["run"])

        jobs[str(job_name)] = {
            "if": if_expr,
            "permissions": job_perms,
            "run_scripts": run_scripts,
        }
    return jobs



def verify_workflow_policy(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce GitHub Actions workflow policy invariants:
    1. `.github/workflows/verify-lessons.yml` stays `workflow_dispatch`-only (no `pull_request`,
       `push`, `pull_request_target`, `merge_group`, or `schedule` triggers).
    2. `.github/workflows/instant-merge.yml` exists, triggers on `pull_request`, and has at
       least one job that itself holds `contents: write` + `pull-requests: write`, guards against
       draft PRs and external forks, and invokes `gh pr merge` with `--match-head-commit`.
    """
    workflows_dir = repo_root / ".github" / "workflows"
    if not workflows_dir.is_dir():
        return

    verify_path = workflows_dir / "verify-lessons.yml"
    verify_rel = ".github/workflows/verify-lessons.yml"
    if not verify_path.is_file():
        errors.append(
            f"{verify_rel}: workflow-policy lint: required workflow file is missing"
        )
    else:
        verify_text = snapshot_read_text(verify_path)
        try:
            triggers = _extract_yaml_on_triggers(verify_text)
        except YamlParseError as exc:
            errors.append(
                f"{verify_rel}: workflow-policy lint: failed to parse YAML workflow ({exc})"
            )
            triggers = None
        if triggers is not None:
            if not triggers:
                errors.append(
                    f"{verify_rel}: workflow-policy lint: missing or unreadable `on:` trigger block"
                )
            else:
                if "workflow_dispatch" not in triggers:
                    errors.append(
                        f"{verify_rel}: workflow-policy lint: workflow must declare `workflow_dispatch`"
                    )
                disallowed = sorted(triggers - {"workflow_dispatch"})
                if disallowed:
                    errors.append(
                        f"{verify_rel}: workflow-policy lint: workflow must be `workflow_dispatch`-only, "
                        f"but also declares trigger(s): {', '.join(disallowed)}"
                    )

    merge_path = workflows_dir / "instant-merge.yml"
    merge_rel = ".github/workflows/instant-merge.yml"
    if not merge_path.is_file():
        errors.append(
            f"{merge_rel}: workflow-policy lint: required instant-merge workflow file is missing"
        )
        return

    merge_text = snapshot_read_text(merge_path)
    try:
        merge_triggers = _extract_yaml_on_triggers(merge_text)
        jobs_meta = _extract_yaml_jobs_metadata(merge_text)
    except YamlParseError as exc:
        errors.append(
            f"{merge_rel}: workflow-policy lint: failed to parse YAML workflow ({exc})"
        )
        return

    if "pull_request" not in merge_triggers:
        errors.append(
            f"{merge_rel}: workflow-policy lint: instant-merge workflow must trigger on `pull_request`"
        )
    if "pull_request_target" in merge_triggers:
        errors.append(
            f"{merge_rel}: workflow-policy lint: instant-merge workflow must not use unsafe "
            "`pull_request_target` trigger"
        )

    if not jobs_meta:
        errors.append(
            f"{merge_rel}: workflow-policy lint: instant-merge workflow defines no jobs"
        )
    else:
        has_write_perms = False
        gh_merge_cmd_count = 0
        unsafe_gh_merge_jobs: List[str] = []
        valid_merge_jobs: List[str] = []
        for job_name, meta in jobs_meta.items():
            if_expr = str(meta.get("if", ""))
            has_guard = (
                "!github.event.pull_request.draft" in if_expr
                and "github.event.pull_request.head.repo.full_name == github.repository" in if_expr
            )
            perms = meta.get("permissions")
            job_has_any_write = False
            job_has_merge_write_perms = False
            if isinstance(perms, dict):
                if perms.get("__scalar__") == "write-all":
                    job_has_any_write = True
                    job_has_merge_write_perms = True
                else:
                    if any(v == "write" for k, v in perms.items() if k != "__scalar__"):
                        job_has_any_write = True
                    if perms.get("contents") == "write" and perms.get("pull-requests") == "write":
                        job_has_merge_write_perms = True
            if job_has_merge_write_perms:
                has_write_perms = True

            run_scripts = meta.get("run_scripts", [])
            job_invokes_gh_merge = False
            job_has_unsafe_gh_merge = False
            if isinstance(run_scripts, list):
                for run_script in run_scripts:
                    for cmd in _split_shell_logical_commands(str(run_script)):
                        if re.search(r"\bgh\s+pr\s+merge\b", cmd):
                            job_invokes_gh_merge = True
                            gh_merge_cmd_count += 1
                            if not re.search(r"--match-head-commit\b", cmd):
                                job_has_unsafe_gh_merge = True

            if (job_has_any_write or job_invokes_gh_merge) and not has_guard:
                errors.append(
                    f"{merge_rel}: workflow-policy lint: job '{job_name}' holds write permissions "
                    "or invokes `gh pr merge` without guarding `if:` against draft PRs "
                    "(`!github.event.pull_request.draft`) and external forks "
                    "(`github.event.pull_request.head.repo.full_name == github.repository`)"
                )
            if job_has_unsafe_gh_merge:
                unsafe_gh_merge_jobs.append(job_name)
            if (
                job_has_merge_write_perms
                and has_guard
                and job_invokes_gh_merge
                and not job_has_unsafe_gh_merge
            ):
                valid_merge_jobs.append(job_name)

        if not has_write_perms:
            errors.append(
                f"{merge_rel}: workflow-policy lint: merge job must declare "
                "`contents: write` and `pull-requests: write` permissions"
            )
        if gh_merge_cmd_count == 0 or unsafe_gh_merge_jobs:
            errors.append(
                f"{merge_rel}: workflow-policy lint: instant-merge workflow must invoke "
                "`gh pr merge` with `--match-head-commit`"
            )
        if has_write_perms and gh_merge_cmd_count > 0 and not unsafe_gh_merge_jobs and not valid_merge_jobs:
            errors.append(
                f"{merge_rel}: workflow-policy lint: the same job must hold `contents: write` "
                "and `pull-requests: write`, guard against drafts and forks, and invoke "
                "`gh pr merge` with `--match-head-commit`"
            )



def is_miri_eligible(block: CodeBlock) -> Tuple[bool, Optional[str]]:
    """Determine whether a positive block has self-contained unsafe code suitable for Miri."""
    if should_skip_block(block) is not None:
        return False, None

    expectation, compile_mode = classify_block(block)
    code_no_comments = strip_line_comments(block.body)
    if not UNSAFE_CODE_RE.search(code_no_comments):
        return False, None

    if compile_mode in ("nostd_lib", "lib") and expectation in ("positive", "positive_norun"):
        return False, "library block" if compile_mode == "lib" else "no_std library block"

    if expectation != "positive":
        return False, None

    if "miri-skip" in block.body:
        return False, "marked miri-skip"
    if 'extern "C"' in code_no_comments:
        return False, "FFI extern \"C\""
    if (
        "std::arch" in code_no_comments
        or "core::arch" in code_no_comments
        or "is_x86_feature_detected" in code_no_comments
    ):
        return False, "target-specific arch/SIMD intrinsics"
    if INLINE_ASM_RE.search(code_no_comments):
        return False, "inline assembly"

    return True, None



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
        res = subprocess.run(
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
    _index_rust_source_into(source, file_index, track_visibility=track_visibility)
    return file_index


def _index_rust_file_symbols(
    rs_file: pathlib.Path,
    *,
    track_visibility: bool,
) -> CrateSymbolIndex:
    """Mask and index a single `.rs` file once per `(file, track_visibility)` using memoization.

    When an active `RepoSnapshot` covers `rs_file`, cache entries live in a
    `WeakKeyDictionary` keyed by the snapshot and `(rel_posix, track_visibility)`.
    Otherwise, fall back to a bounded LRU cache keyed by
    `(resolved_path, content_hash, track_visibility)`. Callers must treat the
    returned `CrateSymbolIndex` as read-only and merge it into a fresh index.
    """
    snap = get_active_snapshot()
    if snap is not None:
        rel_posix = snap._rel_posix(rs_file)
        if rel_posix is not None:
            cached_text = snap.text_by_rel.get(rel_posix)
            if cached_text is not None:
                snap_key = (rel_posix, track_visibility)
                with _RUST_FILE_SYMBOL_CACHE_LOCK:
                    snap_cache = _SNAPSHOT_RUST_FILE_SYMBOL_CACHE.get(snap)
                    if snap_cache is not None:
                        hit = snap_cache.get(snap_key)
                        if hit is not None:
                            return hit
                file_index = _build_rust_file_symbol_index(
                    rs_file, cached_text, track_visibility=track_visibility
                )
                with _RUST_FILE_SYMBOL_CACHE_LOCK:
                    snap_cache = _SNAPSHOT_RUST_FILE_SYMBOL_CACHE.get(snap)
                    if snap_cache is None:
                        snap_cache = {}
                        _SNAPSHOT_RUST_FILE_SYMBOL_CACHE[snap] = snap_cache
                    snap_cache[snap_key] = file_index
                return file_index

    source = snapshot_read_text(rs_file)
    content_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    fallback_key = (str(rs_file.resolve()), content_hash, track_visibility)
    with _RUST_FILE_SYMBOL_CACHE_LOCK:
        hit = _FALLBACK_RUST_FILE_SYMBOL_CACHE.get(fallback_key)
        if hit is not None:
            _FALLBACK_RUST_FILE_SYMBOL_CACHE.move_to_end(fallback_key)
            return hit

    file_index = _build_rust_file_symbol_index(
        rs_file, source, track_visibility=track_visibility
    )
    with _RUST_FILE_SYMBOL_CACHE_LOCK:
        _FALLBACK_RUST_FILE_SYMBOL_CACHE[fallback_key] = file_index
        _FALLBACK_RUST_FILE_SYMBOL_CACHE.move_to_end(fallback_key)
        while len(_FALLBACK_RUST_FILE_SYMBOL_CACHE) > _FALLBACK_RUST_FILE_SYMBOL_CACHE_MAX_SIZE:
            _FALLBACK_RUST_FILE_SYMBOL_CACHE.popitem(last=False)
    return file_index


def _collect_rust_dir_symbols(
    crate_dir: pathlib.Path,
    subdirs: Sequence[str],
) -> CrateSymbolIndex:
    index = CrateSymbolIndex()
    for subdir_name in subdirs:
        subdir = crate_dir / subdir_name
        if not subdir.is_dir():
            continue
        track_vis = subdir_name == "src"
        for rs_file in snapshot_iter_rs_files(subdir):
            if not rs_file.is_file():
                continue
            index.merge(_index_rust_file_symbols(rs_file, track_visibility=track_vis))
    return index



def collect_exercise_crate_symbols(crate_dir: pathlib.Path) -> CrateSymbolIndex:
    """Index Rust symbols from `src/**/*.rs` and `tests/**/*.rs` into a structured `CrateSymbolIndex`."""
    return _collect_rust_dir_symbols(crate_dir, ("src", "tests"))



def collect_example_crate_symbols(
    crate_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
    _visited: Optional[Set[pathlib.Path]] = None,
) -> CrateSymbolIndex:
    """Index Rust symbols across `src/`, `tests/`, `examples/`, `benches/`, and `formal/`
    plus transitively linked sibling `examples/*` workspace path dependencies."""
    resolved = crate_dir.resolve()
    visited = _visited if _visited is not None else set()
    if resolved in visited:
        return CrateSymbolIndex()
    visited.add(resolved)

    index = _collect_rust_dir_symbols(
        crate_dir, ("src", "tests", "examples", "benches", "formal")
    )
    crate_ident = crate_dir.name.replace("-", "_")
    if _CANDIDATE_IDENT_RE.fullmatch(crate_ident):
        index.all_tokens.add(crate_ident)
        index.public_items.add(crate_ident)
    if repo_root is not None:
        for dep_dir in _iter_local_workspace_path_deps(crate_dir, repo_root):
            index.merge(collect_example_crate_symbols(dep_dir, repo_root, visited))
    return index



def _get_exercise_crate_symbols(
    repo_root: pathlib.Path,
    crate_name: str,
    cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> CrateSymbolIndex:
    if cache is not None and crate_name in cache:
        return cache[crate_name]
    crate_dir = repo_root / "exercises" / crate_name
    syms = collect_exercise_crate_symbols(crate_dir) if crate_dir.is_dir() else CrateSymbolIndex()
    if cache is not None:
        cache[crate_name] = syms
    return syms



def _get_example_crate_symbols(
    repo_root: pathlib.Path,
    crate_name: str,
    cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> CrateSymbolIndex:
    if cache is not None and crate_name in cache:
        return cache[crate_name]
    crate_dir = repo_root / "examples" / crate_name
    syms = (
        collect_example_crate_symbols(crate_dir, repo_root=repo_root)
        if crate_dir.is_dir()
        else CrateSymbolIndex()
    )
    if cache is not None:
        cache[crate_name] = syms
    return syms



def _extract_candidate_rust_symbols(
    text: str,
    extra_non_crate: frozenset[str] = frozenset(),
) -> List[str]:
    """Extract crate-local candidate Rust symbols (`ident`, `macro!`, `Type::method`, `Type<T>`)
    from backticked spans outside Markdown links, filtering out CLI/stdlib/path/flag tokens."""
    non_crate = _NON_CRATE_RUST_SYMBOLS | extra_non_crate if extra_non_crate else _NON_CRATE_RUST_SYMBOLS
    non_crate_roots = _NON_CRATE_PATH_ROOTS | extra_non_crate if extra_non_crate else _NON_CRATE_PATH_ROOTS
    cleaned = _MARKDOWN_LINK_SPAN_RE.sub("", text)
    candidates: List[str] = []
    seen: Set[str] = set()

    for m in INLINE_CODE_RE.finditer(cleaned):
        raw = m.group(0)[1:-1].strip()
        if not raw or any(ch.isspace() for ch in raw):
            continue
        if not (raw[0].isalpha() or raw[0] == "_"):
            continue
        if any(ch in raw for ch in ("/", ".", "-", "*", "=", ",", ";")):
            continue

        token = raw
        if token.endswith("()"):
            token = token[:-2]

        # Strip generic parameter lists like `Connection<State>` or `BoundedFrame<'a>`
        while "<" in token and ">" in token:
            stripped = _GENERIC_ARGS_RE.sub("", token)
            if stripped == token:
                break
            token = stripped

        if not token or any(ch in token for ch in ("<", ">", "(", ")", "[", "]", "{", "}", "'", '"')):
            continue

        macro_m = _CANDIDATE_MACRO_RE.fullmatch(token)
        if macro_m is not None:
            macro_name = macro_m.group(1)
            if macro_name in non_crate:
                continue
            cand = f"{macro_name}!"
        elif _CANDIDATE_PATH_RE.fullmatch(token):
            parts = token.split("::")
            if parts[0] in non_crate_roots:
                continue
            cand = token
        elif _CANDIDATE_IDENT_RE.fullmatch(token):
            if token in non_crate:
                continue
            if len(token) == 1 and token.isupper():
                continue
            cand = token
        else:
            continue

        if cand not in seen:
            seen.add(cand)
            candidates.append(cand)

    return candidates



def _symbol_exists_in_crate(
    symbol: str,
    crate_symbols: CrateSymbolIndex,
    *,
    strict_visibility: bool = True,
) -> bool:
    def _is_rejected_visibility(name: str) -> bool:
        if not strict_visibility:
            return False
        if name in crate_symbols.deprecated_items:
            return True
        if name in crate_symbols.private_items and name not in crate_symbols.public_items:
            return True
        return False

    if symbol.endswith("!"):
        if symbol not in crate_symbols.all_tokens:
            return False
        return not _is_rejected_visibility(symbol)

    if "::" in symbol:
        parts = symbol.split("::")
        if not all(part in crate_symbols.all_tokens for part in parts):
            return False
        for lhs, rhs in zip(parts, parts[1:]):
            if lhs in crate_symbols.enum_variants:
                # Enforce strict variant ownership for UpperCamelCase variant names.
                if rhs and rhs[0].isupper() and not rhs.isupper():
                    if rhs not in crate_symbols.enum_variants[lhs]:
                        return False
        if strict_visibility:
            for idx, part in enumerate(parts):
                # Allow variant names on a known enum without requiring them in public_items
                if idx > 0 and parts[idx - 1] in crate_symbols.enum_variants:
                    if part in crate_symbols.enum_variants[parts[idx - 1]]:
                        continue
                if _is_rejected_visibility(part):
                    return False
        return True

    if symbol not in crate_symbols.all_tokens:
        return False
    return not _is_rejected_visibility(symbol)



_SNAPSHOT_LINK_TARGET_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[Tuple[pathlib.Path, str], Optional[Tuple[pathlib.Path, Tuple[str, ...]]]]]" = (
    weakref.WeakKeyDictionary()
)
_SNAPSHOT_CRATE_DIR_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[Tuple[str, str], bool]]" = (
    weakref.WeakKeyDictionary()
)


def _resolve_markdown_link_target(
    parent_dir: pathlib.Path,
    target_path: str,
    resolved_root: pathlib.Path,
    snap: Optional[RepoSnapshot],
) -> Optional[Tuple[pathlib.Path, Tuple[str, ...]]]:
    """Resolve `(parent_dir, target_path)` to `(resolved_path, rel_parts)`, memoized per snapshot."""
    if snap is not None:
        cache = _SNAPSHOT_LINK_TARGET_CACHE.setdefault(snap, {})
        key = (parent_dir, target_path)
        if key in cache:
            return cache[key]
        resolved = (parent_dir / target_path).resolve()
        rel_posix = snap._rel_posix(resolved)
        entry: Optional[Tuple[pathlib.Path, Tuple[str, ...]]] = (
            (resolved, tuple(rel_posix.split("/")))
            if rel_posix and rel_posix != "."
            else None
        )
        cache[key] = entry
        return entry
    resolved = (parent_dir / target_path).resolve()
    try:
        rel_parts = resolved.relative_to(resolved_root).parts
    except ValueError:
        return None
    return (resolved, rel_parts) if rel_parts else None


def _crate_dir_exists(
    repo_root: pathlib.Path,
    workspace_dir: str,
    crate_name: str,
    snap: Optional[RepoSnapshot],
) -> bool:
    if snap is not None:
        cache = _SNAPSHOT_CRATE_DIR_CACHE.setdefault(snap, {})
        key = (workspace_dir, crate_name)
        cached = cache.get(key)
        if cached is not None:
            return cached
        exists = (snap.resolved_root / workspace_dir / crate_name).is_dir()
        cache[key] = exists
        return exists
    return (repo_root / workspace_dir / crate_name).is_dir()


def _extract_line_linked_targets(
    line: str,
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
    *,
    resolved_root: Optional[pathlib.Path] = None,
    snap: Optional[RepoSnapshot] = None,
) -> Tuple[List[pathlib.Path], List[str], List[str], bool]:
    """Single-pass Markdown link target extractor for a line.

    Returns `(formal_files, example_crates, exercise_crates, has_examples_link)`.
    """
    if "](" not in line:
        return [], [], [], False
    if snap is None:
        snap = get_active_snapshot(repo_root)
    if resolved_root is None:
        resolved_root = snap.resolved_root if snap is not None else snapshot_resolved_root(repo_root)

    parent_dir = file_path.parent
    formal_files: List[pathlib.Path] = []
    example_crates: List[str] = []
    exercise_crates: List[str] = []
    has_examples = False

    for m in LINK_RE.finditer(line):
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
        resolved_entry = _resolve_markdown_link_target(
            parent_dir, target_path, resolved_root, snap
        )
        if resolved_entry is None:
            continue
        resolved, rel_parts = resolved_entry
        top = rel_parts[0]
        if top == "examples":
            has_examples = True
            if len(rel_parts) >= 2:
                crate_name = rel_parts[1]
                if (
                    crate_name not in example_crates
                    and _crate_dir_exists(repo_root, "examples", crate_name, snap)
                ):
                    example_crates.append(crate_name)
                if (
                    len(rel_parts) >= 4
                    and rel_parts[2] == "formal"
                    and resolved.suffix == ".rs"
                    and (snap.has_file(resolved) if snap is not None else resolved.is_file())
                    and resolved not in formal_files
                ):
                    formal_files.append(resolved)
        elif (
            top == "exercises"
            and len(rel_parts) >= 2
            and _crate_dir_exists(repo_root, "exercises", rel_parts[1], snap)
        ):
            crate_name = rel_parts[1]
            if crate_name not in exercise_crates:
                exercise_crates.append(crate_name)

    return formal_files, example_crates, exercise_crates, has_examples


def _extract_linked_exercise_crates(
    line: str,
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
    *,
    resolved_root: Optional[pathlib.Path] = None,
) -> Tuple[List[str], bool]:
    """Return `(exercise_crate_names, has_examples_link)` for relative links on `line`."""
    _, _, exercise_crates, has_examples = _extract_line_linked_targets(
        line, file_path, repo_root, resolved_root=resolved_root
    )
    return exercise_crates, has_examples



def verify_starter_lab_symbol_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    crate_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Verify backticked crate-local Rust symbols in `Starter Lab` callouts exist in the
    linked `exercises/<crate>/` crate."""
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or not rel.parts[0].startswith("level-")
        or rel.suffix != ".md"
        or rel.name == "README.md"
    ):
        return

    lines = strip_fenced_blocks_for_links(text)
    n = len(lines)
    resolved_root = snapshot_resolved_root(repo_root)

    def _check_line_symbols(line_no: int, line_text: str, target_crates: Sequence[str]) -> None:
        if not target_crates:
            return
        union_syms = CrateSymbolIndex()
        for crate_name in target_crates:
            union_syms.merge(_get_exercise_crate_symbols(repo_root, crate_name, crate_symbols_cache))
        crate_label = ", ".join(target_crates)
        for sym in _extract_candidate_rust_symbols(line_text):
            if not _symbol_exists_in_crate(sym, union_syms, strict_visibility=False):
                errors.append(
                    f"{rel}:{line_no}: exercise-symbol-drift lint: Starter Lab references "
                    f"`{sym}` which was not found in linked exercise crate `{crate_label}`"
                )

    for idx, (line_no, line) in enumerate(lines):
        if not _STARTER_LAB_MARKER_RE.search(line):
            continue

        header_crates, _ = _extract_linked_exercise_crates(
            line, file_path, repo_root, resolved_root=resolved_root
        )
        if header_crates:
            _check_line_symbols(line_no, line, header_crates)

        stripped_end = line.rstrip()
        is_multiline_header = (
            not header_crates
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
            sub_crates, sub_has_examples = _extract_linked_exercise_crates(
                sub_line, file_path, repo_root, resolved_root=resolved_root
            )
            if sub_crates:
                _check_line_symbols(sub_line_no, sub_line, sub_crates)
            elif header_crates and not sub_has_examples:
                _check_line_symbols(sub_line_no, sub_line, header_crates)
            j += 1



def verify_exercise_readme_symbol_parity(
    repo_root: pathlib.Path,
    errors: List[str],
    crate_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Verify backticked crate-local Rust symbols in the fix-list column of
    `exercises/README.md` exist in the corresponding exercise crate."""
    readme_path = repo_root / "exercises" / "README.md"
    if not readme_path.is_file():
        return

    text = snapshot_read_text(readme_path)
    for line_no, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if not stripped.startswith("|") or MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 4:
            continue
        crate_m = _EXERCISE_README_ROW_CRATE_RE.search(cells[0])
        if crate_m is None:
            continue
        crate_name = crate_m.group(1)
        if not (repo_root / "exercises" / crate_name).is_dir():
            continue
        crate_syms = _get_exercise_crate_symbols(repo_root, crate_name, crate_symbols_cache)
        fix_list_cell = cells[3]
        for sym in _extract_candidate_rust_symbols(fix_list_cell):
            if not _symbol_exists_in_crate(sym, crate_syms, strict_visibility=False):
                errors.append(
                    f"exercises/README.md:{line_no}: exercise-symbol-drift lint: fix-list column "
                    f"references `{sym}` which was not found in exercise crate `{crate_name}`"
                )



def _extract_linked_example_crates(
    line: str,
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
    *,
    resolved_root: Optional[pathlib.Path] = None,
) -> List[str]:
    """Return `examples/<crate>` directory names linked via relative Markdown links on `line`."""
    _, example_crates, _, _ = _extract_line_linked_targets(
        line, file_path, repo_root, resolved_root=resolved_root
    )
    return example_crates



def _collect_lesson_rust_block_symbols(text: str) -> Set[str]:
    """Collect Rust identifiers and macros defined inside a lesson's own fenced `rust` blocks."""
    symbols: Set[str] = set()
    in_rust = False
    fence_char = ""
    fence_len = 0
    buf: List[str] = []
    for raw_line in text.splitlines():
        if not in_rust:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fc, fl, info = opened
                tokens = info.strip().split()
                if tokens and tokens[0] == "rust":
                    in_rust = True
                    fence_char, fence_len = fc, fl
                    buf = []
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                masked = _mask_rust_strings_and_comments("\n".join(buf))
                symbols.update(_RUST_IDENT_TOKEN_RE.findall(masked))
                for macro_name in _RUST_MACRO_DEF_RE.findall(masked):
                    symbols.add(f"{macro_name}!")
                in_rust = False
                buf = []
            else:
                buf.append(raw_line)
    return symbols



def _extract_linked_example_formal_files(
    line: str,
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
    *,
    resolved_root: Optional[pathlib.Path] = None,
) -> List[pathlib.Path]:
    """Return resolved `examples/<crate>/formal/*.rs` file paths linked via Markdown links on `line`."""
    formal_files, _, _, _ = _extract_line_linked_targets(
        line, file_path, repo_root, resolved_root=resolved_root
    )
    return formal_files



def _collect_formal_file_symbols(
    formal_file: pathlib.Path,
    cache: Optional[Dict[pathlib.Path, CrateSymbolIndex]] = None,
) -> CrateSymbolIndex:
    if cache is not None and formal_file in cache:
        return cache[formal_file]
    index = CrateSymbolIndex()
    if formal_file.is_file():
        index.merge(_index_rust_file_symbols(formal_file, track_visibility=False))
    if cache is not None:
        cache[formal_file] = index
    return index



_FORMAL_DECL_TYPE_RE = re.compile(
    r"\b(?:struct|enum|trait)\s+([A-Z][A-Za-z0-9_]*)\b"
)

_FORMAL_BLOCK_REF_RE = re.compile(
    r"(?:examples/[A-Za-z0-9_-]+/)?formal/([A-Za-z0-9_-]+\.rs)\b"
)



def verify_example_link_symbol_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    example_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
    exercise_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Verify backticked crate-local Rust symbols on lesson lines linking to `examples/<crate>`
    exist as non-deprecated public items in the linked example crate (including workspace path deps)
    or inline lesson Rust blocks. For lines or fenced blocks referencing `examples/<crate>/formal/*.rs`,
    validate symbols strictly against the linked formal `.rs` file(s) without masking drift via
    inline lesson blocks."""
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or not rel.parts[0].startswith("level-")
        or rel.suffix != ".md"
        or rel.name == "README.md"
    ):
        return

    lesson_rust_syms = _collect_lesson_rust_block_symbols(text)
    formal_file_cache: Dict[pathlib.Path, CrateSymbolIndex] = {}
    snap = get_active_snapshot(repo_root)
    resolved_root = snap.resolved_root if snap is not None else snapshot_resolved_root(repo_root)

    for line_no, line in strip_fenced_blocks_for_links(text):
        formal_files, example_crates, exercise_crates, _ = _extract_line_linked_targets(
            line, file_path, repo_root, resolved_root=resolved_root, snap=snap
        )
        if formal_files:
            formal_syms = CrateSymbolIndex()
            for fpath in formal_files:
                formal_syms.merge(_collect_formal_file_symbols(fpath, formal_file_cache))
            formal_label = ", ".join(
                (snap._rel_posix(f) if snap is not None else None)
                or f.relative_to(resolved_root).as_posix()
                for f in formal_files
            )
            for sym in _extract_candidate_rust_symbols(
                line, extra_non_crate=_NON_CRATE_EXAMPLE_PROSE_SYMBOLS
            ):
                if not _symbol_exists_in_crate(sym, formal_syms, strict_visibility=False):
                    errors.append(
                        f"{rel}:{line_no}: example-symbol-drift lint: line references `{sym}` "
                        f"which was not found in linked formal verification file `{formal_label}`"
                    )
            cleaned_line = _MARKDOWN_LINK_SPAN_RE.sub("", line)
            for m in INLINE_CODE_RE.finditer(cleaned_line):
                span = m.group(0)[1:-1]
                for decl_type in _FORMAL_DECL_TYPE_RE.findall(span):
                    if decl_type not in formal_syms.all_tokens:
                        errors.append(
                            f"{rel}:{line_no}: example-symbol-drift lint: inline declaration "
                            f"references `{decl_type}` which was not found in linked formal "
                            f"verification file `{formal_label}`"
                        )
            continue

        if not example_crates:
            continue
        allowed_syms = CrateSymbolIndex()
        for crate_name in example_crates:
            allowed_syms.merge(
                _get_example_crate_symbols(repo_root, crate_name, example_symbols_cache)
            )
        for ex_crate in exercise_crates:
            allowed_syms.merge(
                _get_exercise_crate_symbols(repo_root, ex_crate, exercise_symbols_cache)
            )
        # Inline lesson Rust blocks provide local symbols only when not private-only/deprecated in the crate.
        allowed_syms.all_tokens.update(lesson_rust_syms)
        crate_label = ", ".join(example_crates)
        for sym in _extract_candidate_rust_symbols(
            line, extra_non_crate=_NON_CRATE_EXAMPLE_PROSE_SYMBOLS
        ):
            if not _symbol_exists_in_crate(sym, allowed_syms, strict_visibility=True):
                errors.append(
                    f"{rel}:{line_no}: example-symbol-drift lint: line references `{sym}` "
                    f"which is missing, private-only, deprecated, or has an invalid enum variant "
                    f"in linked example crate `{crate_label}`"
                )

    # Also validate fenced Rust blocks whose header comment explicitly references `formal/<file>.rs`.
    examples_dir = repo_root / "examples"
    if examples_dir.is_dir():
        for block in extract_fenced_blocks(file_path, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            if ("// ❌" in block.body) or ("compile_fail" in block.info_tokens):
                continue
            first_nonempty = next(
                (ln.strip() for ln in block.body.splitlines() if ln.strip()), ""
            )
            if not first_nonempty.startswith("//"):
                continue
            fm = _FORMAL_BLOCK_REF_RE.search(first_nonempty)
            if fm is None:
                continue
            formal_filename = fm.group(1)
            matching_files = sorted(examples_dir.glob(f"*/formal/{formal_filename}"))
            if not matching_files:
                continue
            formal_syms = CrateSymbolIndex()
            for fpath in matching_files:
                formal_syms.merge(_collect_formal_file_symbols(fpath.resolve(), formal_file_cache))
            formal_label = ", ".join(
                f.relative_to(repo_root).as_posix() for f in matching_files
            )
            sym_idx = symbol_index_via_audit(block.body)
            seen_types: Set[str] = set()
            if sym_idx.parse_ok:
                declared_items = sorted(
                    (
                        (item.start_line, item.name)
                        for item in (*sym_idx.structs, *sym_idx.enums, *sym_idx.traits)
                        if item.name and item.name[0].isupper()
                    ),
                    key=lambda pair: pair[0],
                )
                for start_line, decl_type in declared_items:
                    if decl_type in seen_types:
                        continue
                    seen_types.add(decl_type)
                    if decl_type not in formal_syms.all_tokens:
                        line_no = block.line_no + start_line
                        errors.append(
                            f"{rel}:{line_no}: example-symbol-drift lint: formal snippet declares "
                            f"`{decl_type}` which was not found in `{formal_label}`"
                        )
            else:
                masked_body = _mask_rust_strings_and_comments(block.body)
                for tm in _FORMAL_DECL_TYPE_RE.finditer(masked_body):
                    decl_type = tm.group(1)
                    if decl_type in seen_types:
                        continue
                    seen_types.add(decl_type)
                    if decl_type not in formal_syms.all_tokens:
                        line_no = block.line_no + block.body.count("\n", 0, tm.start(1)) + 1
                        errors.append(
                            f"{rel}:{line_no}: example-symbol-drift lint: formal snippet declares "
                            f"`{decl_type}` which was not found in `{formal_label}`"
                        )



def _crate_optional_non_default_features(crate_dir: pathlib.Path) -> List[str]:
    """Return optional non-default public features declared in `crate_dir/Cargo.toml` `[features]`."""
    manifest = crate_dir / "Cargo.toml"
    if not manifest.is_file():
        return []
    try:
        data = tomllib.loads(snapshot_read_text(manifest))
    except (tomllib.TOMLDecodeError, OSError):
        return []
    raw_features = data.get("features")
    if not isinstance(raw_features, dict):
        return []
    raw_default = raw_features.get("default")
    default_feats = set(raw_default) if isinstance(raw_default, list) else set()
    return [
        feat
        for feat in raw_features
        if feat != "default"
        and feat not in default_feats
        and not feat.startswith("test-")
    ]



_EXAMPLES_README_COUNT_HEADING_RE = re.compile(r"\(\s*(\d+)\s*حزمة\s*\)")
_EXAMPLES_README_COUNT_PROSE_RE = re.compile(r"الحزم\s+الـ\s*(\d+)")


def verify_examples_readme_inventory(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify exact 1-to-1 membership parity and crate count parity between `examples/Cargo.toml`
    and the inventory table / prose in `examples/README.md`."""
    manifest_path = repo_root / "examples" / "Cargo.toml"
    readme_path = repo_root / "examples" / "README.md"
    if not manifest_path.is_file() or not readme_path.is_file():
        return

    workspace_members = {
        member.strip().rstrip("/")
        for member in _parse_workspace_members(manifest_path)
        if member.strip() and member.strip().rstrip("/") not in INTERNAL_VERIFIER_HARNESS_CRATES
    }
    if not workspace_members:
        return

    text = snapshot_read_text(readme_path)
    readme_crates: Set[str] = set()
    seen_crates: Dict[str, int] = {}

    for line_no, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if stripped.startswith("|") and not MARKDOWN_TABLE_SEP_RE.match(stripped):
            cells = [cell.strip() for cell in stripped.strip("|").split("|")]
            if len(cells) >= 3:
                crate_m = _EXAMPLE_README_ROW_CRATE_RE.search(cells[0])
                if crate_m is not None:
                    crate_name = crate_m.group(1)
                    if crate_name in seen_crates:
                        errors.append(
                            f"examples/README.md:{line_no}: examples-readme-inventory lint: "
                            f"duplicate table row for crate `{crate_name}` "
                            f"(first listed at line {seen_crates[crate_name]})"
                        )
                    else:
                        seen_crates[crate_name] = line_no
                    readme_crates.add(crate_name)

        for count_re in (
            _EXAMPLES_README_COUNT_HEADING_RE,
            _EXAMPLES_README_COUNT_PROSE_RE,
        ):
            for cm in count_re.finditer(line):
                claimed = int(cm.group(1))
                actual = len(workspace_members)
                if claimed != actual:
                    errors.append(
                        f"examples/README.md:{line_no}: examples-readme-inventory lint: "
                        f"README claims {claimed} example crates, but `examples/Cargo.toml` "
                        f"declares {actual} workspace member(s)"
                    )

    for missing in sorted(workspace_members - readme_crates):
        errors.append(
            f"examples/README.md: examples-readme-inventory lint: workspace member "
            f"`{missing}` from `examples/Cargo.toml` is missing from the inventory table"
        )
    for phantom in sorted(readme_crates - workspace_members):
        line_no = seen_crates.get(phantom, 1)
        errors.append(
            f"examples/README.md:{line_no}: examples-readme-inventory lint: table lists "
            f"phantom crate `{phantom}` which is not a member of `examples/Cargo.toml`"
        )


def verify_examples_readme_symbol_parity(
    repo_root: pathlib.Path,
    errors: List[str],
    example_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Verify backticked crate-local Rust symbols in `examples/README.md` table rows exist
    as non-deprecated public items in the corresponding `examples/<crate>/` workspace member,
    and require `--all-features` in the milestone `cargo test` column when optional non-default
    features exist."""
    readme_path = repo_root / "examples" / "README.md"
    if not readme_path.is_file():
        return

    text = snapshot_read_text(readme_path)
    for line_no, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if not stripped.startswith("|") or MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 3:
            continue
        crate_m = _EXAMPLE_README_ROW_CRATE_RE.search(cells[0])
        if crate_m is None:
            continue
        crate_name = crate_m.group(1)
        crate_dir = repo_root / "examples" / crate_name
        if not crate_dir.is_dir():
            continue
        crate_syms = _get_example_crate_symbols(repo_root, crate_name, example_symbols_cache)
        desc_cell = cells[2]
        for sym in _extract_candidate_rust_symbols(
            desc_cell, extra_non_crate=_NON_CRATE_EXAMPLE_PROSE_SYMBOLS
        ):
            if not _symbol_exists_in_crate(sym, crate_syms, strict_visibility=True):
                errors.append(
                    f"examples/README.md:{line_no}: example-symbol-drift lint: table row "
                    f"references `{sym}` which is missing, private-only, deprecated, or has an "
                    f"invalid enum variant in example crate `{crate_name}`"
                )
        if len(cells) >= 4:
            cmd_cell = cells[3]
            opt_features = _crate_optional_non_default_features(crate_dir)
            if opt_features and "cargo test" in cmd_cell and "--all-features" not in cmd_cell:
                feat_list = ", ".join(sorted(opt_features))
                errors.append(
                    f"examples/README.md:{line_no}: example-features-drift lint: crate "
                    f"`{crate_name}` defines optional non-default feature(s) ({feat_list}) "
                    "but its milestone `cargo test` command omits `--all-features`"
                )



def verify_workspace_primitive_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every `examples/level-NN-*` runtime dependency on any shared (non-`level-NN-*`)
    workspace crate under `examples/` is documented in at least one Markdown file inside
    the corresponding `level-NN-*` directory."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return

    level_dirs_by_num: Dict[str, pathlib.Path] = {}
    for entry in sorted(repo_root.iterdir()):
        if not entry.is_dir():
            continue
        m = _LEVEL_PREFIX_RE.match(entry.name)
        if m is not None:
            level_dirs_by_num[m.group(1)] = entry

    level_text_cache: Dict[str, str] = {}
    for crate_dir in sorted(examples_dir.iterdir()):
        if not crate_dir.is_dir():
            continue
        m = _LEVEL_PREFIX_RE.match(crate_dir.name)
        if m is None:
            continue
        level_num = m.group(1)
        level_dir = level_dirs_by_num.get(level_num)
        if level_dir is None:
            continue

        for dep_dir in _iter_local_workspace_path_deps(
            crate_dir, repo_root, include_dev=False
        ):
            shared_name = dep_dir.name
            if _LEVEL_PREFIX_RE.match(shared_name) is not None:
                continue
            if level_num not in level_text_cache:
                level_text_cache[level_num] = "\n".join(
                    snapshot_read_text(md)
                    for md in sorted(level_dir.glob("*.md"))
                    if md.is_file()
                )
            combined = level_text_cache[level_num]
            shared_ident = shared_name.replace("-", "_")
            if shared_name not in combined and shared_ident not in combined:
                errors.append(
                    f"{level_dir.name}: workspace-primitive-coverage lint: example crate "
                    f"`examples/{crate_dir.name}` depends on `examples/{shared_name}` "
                    f"but no lesson/README in `{level_dir.name}/` documents `{shared_name}`"
                )



_AUTHORITY_RAW_ORIGIN_FIELD_RE = re.compile(r"\bexpected_origin\s*:\s*String\b")

_AUTHORITY_RAW_ISSUER_FIELD_RE = re.compile(r"\bexpected_issuer\s*:\s*String\b")

_AUTHORITY_HANDROLLED_DNS_RE = re.compile(r"\bdomain\.split\s*\(\s*'\.'\s*\)\s*\.all\s*\(")



def verify_authority_primitives_boundaries(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Anti-regression guardrail ensuring Levels 5 & 6 depend on `authority-primitives`
    and never regress to raw-string CORS origin, WebAuthn origin, OAuth issuer, or
    hand-rolled RFC 1035 DNS validation."""
    for crate_name in ("level-05-web-db", "level-06-web-security"):
        cargo_toml = repo_root / "examples" / crate_name / "Cargo.toml"
        if cargo_toml.is_file():
            dep_dirs = _iter_local_workspace_path_deps(
                cargo_toml.parent, repo_root, include_dev=False
            )
            if not any(d.name == "authority-primitives" for d in dep_dirs):
                errors.append(
                    f"examples/{crate_name}/Cargo.toml: authority-primitives-boundary lint: "
                    f"`examples/{crate_name}` must depend on `authority-primitives`"
                )

    l5_grpc_web = repo_root / "examples" / "level-05-web-db" / "src" / "grpc_web.rs"
    if l5_grpc_web.is_file():
        src = snapshot_read_text(l5_grpc_web)
        if "authority_primitives" not in src or "CorsAllowOrigin" not in src:
            errors.append(
                "examples/level-05-web-db/src/grpc_web.rs: authority-primitives-boundary lint: "
                "must validate gRPC-Web CORS origins via `authority_primitives::CorsAllowOrigin`"
            )

    l6_webauthn = (
        repo_root
        / "examples"
        / "level-06-web-security"
        / "src"
        / "modern_auth"
        / "webauthn.rs"
    )
    if l6_webauthn.is_file():
        src = snapshot_read_text(l6_webauthn)
        if "authority_primitives" not in src or "OwnedAuthority" not in src:
            errors.append(
                "examples/level-06-web-security/src/modern_auth/webauthn.rs: "
                "authority-primitives-boundary lint: WebAuthnVerifier must use "
                "`authority_primitives::OwnedAuthority<HttpOrigin>`"
            )
        if _AUTHORITY_RAW_ORIGIN_FIELD_RE.search(src):
            errors.append(
                "examples/level-06-web-security/src/modern_auth/webauthn.rs: "
                "authority-primitives-boundary lint: raw-string `expected_origin: String` "
                "detected; store `OwnedAuthority<HttpOrigin>` instead"
            )

    l6_oauth = (
        repo_root
        / "examples"
        / "level-06-web-security"
        / "src"
        / "modern_auth"
        / "oauth_mixup.rs"
    )
    if l6_oauth.is_file():
        src = snapshot_read_text(l6_oauth)
        if "authority_primitives" not in src or "HttpsIssuer" not in src:
            errors.append(
                "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs: "
                "authority-primitives-boundary lint: OAuthMixUpGuard must validate "
                "issuers via `authority_primitives::HttpsIssuer`"
            )
        if _AUTHORITY_RAW_ISSUER_FIELD_RE.search(src):
            errors.append(
                "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs: "
                "authority-primitives-boundary lint: raw-string `expected_issuer: String` "
                "detected; store `HttpsIssuer` instead"
            )

    l6_email = (
        repo_root / "examples" / "level-06-web-security" / "src" / "auth" / "email.rs"
    )
    if l6_email.is_file():
        src = snapshot_read_text(l6_email)
        if "is_valid_dns_name" not in src or _AUTHORITY_HANDROLLED_DNS_RE.search(src):
            errors.append(
                "examples/level-06-web-security/src/auth/email.rs: "
                "authority-primitives-boundary lint: CanonicalEmail::parse must delegate "
                "RFC 1035 DNS checks to `authority_primitives::is_valid_dns_name`"
            )

    ex05_grpc_web = repo_root / "exercises" / "ex-05-web-db" / "src" / "grpc_web.rs"
    if ex05_grpc_web.is_file():
        src = snapshot_read_text(ex05_grpc_web)
        if (
            "InvalidAllowOrigin" not in src
            or '"null"' not in src
            or "javascript:alert(1)" not in src
        ):
            errors.append(
                "exercises/ex-05-web-db/src/grpc_web.rs: authority-primitives-boundary lint: "
                "Level 5 exercise CORS contract must reject empty, \"null\", and "
                "\"javascript:alert(1)\" origins via `InvalidAllowOrigin`"
            )



_PAE_DEF_IN_RUST_RE = re.compile(r"\bfn\s+(?:pae|encode_pae|encode_kv_transcript)\s*\(")

_TOKEN_PRIM_CONST_RE = re.compile(
    r"\bpub\s+const\s+(DEFAULT_JWT_MAX_LEEWAY_SECS|DEFAULT_JWT_MAX_TOKEN_AGE_SECS)\s*:\s*u64\s*=\s*([0-9_]+)\s*;"
)

_LESSON_CONST_VAL_RE = re.compile(
    r"\b(DEFAULT_JWT_MAX_LEEWAY_SECS|DEFAULT_JWT_MAX_TOKEN_AGE_SECS)\s*=\s*([0-9_]+)\b"
)



def _extract_rust_block_bodies_with_lines(text: str) -> List[Tuple[int, str]]:
    blocks: List[Tuple[int, str]] = []
    in_rust = False
    fence_char = ""
    fence_len = 0
    start_line = 0
    buf: List[str] = []
    for idx, raw_line in enumerate(text.splitlines(), 1):
        if not in_rust:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fc, fl, info = opened
                if is_rust_fence_info(info):
                    in_rust = True
                    fence_char, fence_len = fc, fl
                    start_line = idx
                    buf = []
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                blocks.append((start_line, "\n".join(buf)))
                in_rust = False
                buf = []
            else:
                buf.append(raw_line)
    return blocks



_JWT_ATTACK_ALG_NONE_RE = re.compile(r"\balg\s*:\s*none\b", re.IGNORECASE)

_JWT_ATTACK_KID_RE = re.compile(r"\bkid\b", re.IGNORECASE)

_JWT_ATTACK_JKU_X5U_RE = re.compile(r"\b(?:jku|x5u)\b", re.IGNORECASE)

_JWKS_ROTATION_STAGE_RES = (
    re.compile(r"\bPublish\b"),
    re.compile(r"\bWait(?:\s+Cache)?\s+TTL\b"),
    re.compile(r"\bSwitch(?:\s+Signing)?\b"),
    re.compile(r"\bRetire\b"),
)

_OAUTH_STATE_RE = re.compile(r"\bstate\b")

_OAUTH_NONCE_RE = re.compile(r"\bnonce\b")

_OAUTH_STATE_NONCE_WALKTHROUGH_MARKERS = ("CSRF", "Login Mixing", "Replay", "مقابل", "vs")

_TRANSPORT_DEEP_DIVE_MARKERS = (
    "CertificateVerify",
    "Strike Registers",
    "KCI Resistance",
    "X25519MLKEM768",
    "OCSP Stapling",
)

_HSM_INTERNALS_MARKERS = (
    "CKA_EXTRACTABLE",
    "CKA_SENSITIVE",
    "PCR Sealing",
    "TPM2_Quote",
    "Signing Oracle",
    "C_GetAttributeValue",
    "C_Initialize",
)

_HSM_CANONICAL_REQUIRED_MARKERS = (
    "CKA_EXTRACTABLE",
    "CKA_SENSITIVE",
    "PCR Sealing",
    "TPM2_Quote",
    "Signing Oracle",
)



def _iter_markdown_tables(text: str) -> List[List[List[str]]]:
    tables: List[List[List[str]]] = []
    current: List[List[str]] = []
    for _, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if stripped.startswith("|"):
            if MARKDOWN_TABLE_SEP_RE.match(stripped):
                continue
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            current.append(cells)
        else:
            if current:
                tables.append(current)
                current = []
    if current:
        tables.append(current)
    return tables



def _has_jwt_vs_paseto_table(text: str) -> bool:
    for table in _iter_markdown_tables(text):
        for cells in table:
            if len(cells) >= 3:
                has_jwt = any("JWT" in c for c in cells)
                has_paseto = any("PASETO" in c for c in cells)
                if has_jwt and has_paseto:
                    return True
    return False



def _has_jwt_attack_matrix_table(text: str) -> bool:
    for table in _iter_markdown_tables(text):
        if len(table) < 4:
            continue
        header = table[0]
        if any("JWT" in c for c in header) and any("PASETO" in c for c in header):
            continue
        data_rows = [row for row in table[1:] if row]
        has_alg_none = any(
            any(_JWT_ATTACK_ALG_NONE_RE.search(cell) for cell in row)
            for row in data_rows
        )
        has_kid = any(
            any(_JWT_ATTACK_KID_RE.search(cell) for cell in row)
            for row in data_rows
        )
        has_jku_x5u = any(
            any(_JWT_ATTACK_JKU_X5U_RE.search(cell) for cell in row)
            for row in data_rows
        )
        if has_alg_none and has_kid and has_jku_x5u:
            return True
    return False



def _has_duplicated_jwks_rotation_walkthrough(prose: str) -> bool:
    matched_stages = sum(1 for pat in _JWKS_ROTATION_STAGE_RES if pat.search(prose))
    return matched_stages >= 3



def _has_duplicated_oauth_state_nonce_walkthrough(prose: str) -> bool:
    for line in prose.splitlines():
        if _OAUTH_STATE_RE.search(line) and _OAUTH_NONCE_RE.search(line):
            if any(marker in line for marker in _OAUTH_STATE_NONCE_WALKTHROUGH_MARKERS):
                return True
    return False



def _has_transport_comparison_table(text: str) -> bool:
    for table in _iter_markdown_tables(text):
        if len(table) < 4:
            continue
        data_rows = [row for row in table[1:] if row]
        has_tls_row = any(
            any("TLS 1.3" in cell and "QUIC" not in cell for cell in row)
            for row in data_rows
        )
        has_quic_row = any(
            any("QUIC" in cell and "TLS 1.3" not in cell for cell in row)
            for row in data_rows
        )
        has_noise_row = any(
            any("Noise" in cell and "TLS 1.3" not in cell and "QUIC" not in cell for cell in row)
            for row in data_rows
        )
        if has_tls_row and has_quic_row and has_noise_row:
            return True
    return False



def _extract_closing_takeaways_text(text: str) -> str:
    non_fenced = strip_fenced_blocks_for_links(text)
    sources_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        if "**المصادر:**" in raw_line:
            sources_line = line_no
    if sources_line is None:
        return ""
    last_hr_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        if line_no < sources_line and MARKDOWN_HR_RE.match(raw_line.strip()):
            last_hr_line = line_no
    if last_hr_line is None:
        return ""
    return "\n".join(
        raw_line for line_no, raw_line in non_fenced if last_hr_line < line_no < sources_line
    )



def verify_canonical_auth_ownership(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce canonical auth ownership boundaries, standalone anchors/cross-links,
    size budgets, and `token-primitives` constant parity across Lessons 5.3, 6.1, and 9.2b."""
    l53 = repo_root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
    l61 = repo_root / "level-06-web-and-application-security" / "01-authentication-identity-and-ato.md"
    l92b = (
        repo_root
        / "level-09-networking-crypto-and-pqc"
        / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
    )
    if not (l53.is_file() and l61.is_file() and l92b.is_file()):
        return

    t53 = snapshot_read_text(l53)
    t61 = snapshot_read_text(l61)
    t92b = snapshot_read_text(l92b)

    # 1. Runnable PAE framing code belongs only in Lesson 9.2b.
    for path, txt in ((l53, t53), (l61, t61)):
        rel = path.relative_to(repo_root)
        for start_line, body in _extract_rust_block_bodies_with_lines(txt):
            if _PAE_DEF_IN_RUST_RE.search(body):
                errors.append(
                    f"{rel}:{start_line}: auth-ownership lint: runnable PAE framing code "
                    "belongs canonically in Lesson 9.2b; keep only a conceptual anchor and link"
                )
    if not any(_PAE_DEF_IN_RUST_RE.search(body) for _, body in _extract_rust_block_bodies_with_lines(t92b)):
        errors.append(
            f"{l92b.relative_to(repo_root)}:1: auth-ownership lint: canonical owner Lesson 9.2b "
            "must include the runnable PAE framing implementation"
        )

    # 2. Full JWT vs PASETO v4 comparison table belongs only in Lesson 9.2b.
    for path, txt in ((l53, t53), (l61, t61)):
        if _has_jwt_vs_paseto_table(txt):
            errors.append(
                f"{path.relative_to(repo_root)}:1: auth-ownership lint: full JWT vs PASETO v4 "
                "comparison table belongs canonically in Lesson 9.2b; keep only a brief selection rule and link"
            )
    if not _has_jwt_vs_paseto_table(t92b):
        errors.append(
            f"{l92b.relative_to(repo_root)}:1: auth-ownership lint: canonical owner Lesson 9.2b "
            "must contain the JWT vs PASETO v4 comparison table"
        )

    # 2b. Multi-row JWT attack matrix belongs canonically in Lesson 6.1.
    for path, txt in ((l53, t53), (l92b, t92b)):
        if _has_jwt_attack_matrix_table(txt):
            errors.append(
                f"{path.relative_to(repo_root)}:1: auth-ownership lint: multi-row JWT attack matrix "
                "belongs canonically in Lesson 6.1; keep only a concise wire-security anchor and link"
            )
    if not _has_jwt_attack_matrix_table(t61):
        errors.append(
            f"{l61.relative_to(repo_root)}:1: auth-ownership lint: canonical owner Lesson 6.1 "
            "must contain the multi-row JWT attack matrix table"
        )

    # 3. 3-layer JWKS Cancel-Safety + Single-Flight runtime spec, 4-stage JWKS rotation,
    # and OAuth2 state/nonce walkthrough belong canonically in Lesson 5.3.
    for path, txt in ((l61, t61), (l92b, t92b)):
        prose = "\n".join(line for _, line in strip_fenced_blocks_for_links(txt))
        if "Cancel-Safety" in prose and any(
            marker in prose for marker in ("send_replace", "refresh_gate", "TimeoutLayer", "Pre-Lookup Gate")
        ):
            errors.append(
                f"{path.relative_to(repo_root)}:1: auth-ownership lint: 3-layer JWKS "
                "Cancel-Safety + Single-Flight runtime spec belongs canonically in Lesson 5.3"
            )
        if _has_duplicated_jwks_rotation_walkthrough(prose):
            errors.append(
                f"{path.relative_to(repo_root)}:1: auth-ownership lint: 4-stage JWKS rotation walkthrough "
                "belongs canonically in Lesson 5.3; keep only a brief standalone JWKS anchor and link"
            )
        if _has_duplicated_oauth_state_nonce_walkthrough(prose):
            errors.append(
                f"{path.relative_to(repo_root)}:1: auth-ownership lint: OAuth2 state/nonce walkthrough "
                "belongs canonically in Lesson 5.3; keep only cryptographic digest checks and link"
            )
    prose53 = "\n".join(line for _, line in strip_fenced_blocks_for_links(t53))
    if "Cancel-Safety" not in prose53 or "Single-Flight" not in prose53:
        errors.append(
            f"{l53.relative_to(repo_root)}:1: auth-ownership lint: canonical owner Lesson 5.3 "
            "must document the 3-layer JWKS Cancel-Safety + Single-Flight runtime spec"
        )

    # 4. Standalone conceptual anchors and cross-links between the three lessons.
    if "02b-cryptographic-token-security-jwt-paseto-oauth.md" not in t53 or "PAE" not in prose53:
        errors.append(
            f"{l53.relative_to(repo_root)}:1: auth-ownership lint: Lesson 5.3 must keep a "
            "standalone PAE conceptual anchor and cross-link to Lesson 9.2b"
        )
    if "01-authentication-identity-and-ato.md" not in t53:
        errors.append(
            f"{l53.relative_to(repo_root)}:1: auth-ownership lint: Lesson 5.3 must cross-link "
            "to Lesson 6.1 for the canonical JWT/OAuth/ATO attack matrix"
        )
    if "03-auth-oauth2-oidc-jwt-paseto.md" not in t92b or "JWKS" not in t92b:
        errors.append(
            f"{l92b.relative_to(repo_root)}:1: auth-ownership lint: Lesson 9.2b must keep a "
            "standalone JWKS summary anchor and cross-link to Lesson 5.3"
        )
    if "01-authentication-identity-and-ato.md" not in t92b:
        errors.append(
            f"{l92b.relative_to(repo_root)}:1: auth-ownership lint: Lesson 9.2b must cross-link "
            "to Lesson 6.1"
        )
    if (
        "03-auth-oauth2-oidc-jwt-paseto.md" not in t61
        or "02b-cryptographic-token-security-jwt-paseto-oauth.md" not in t61
    ):
        errors.append(
            f"{l61.relative_to(repo_root)}:1: auth-ownership lint: Lesson 6.1 must cross-link "
            "to Lessons 5.3 and 9.2b"
        )

    # 5. Size budgets: Lesson 5.3 < 600 lines; Lesson 9.2b < 550 lines;
    # every Rust block in L5.3 and L9.2b <= 70 lines.
    l53_lines = len(t53.splitlines())
    if l53_lines >= 600:
        errors.append(
            f"{l53.relative_to(repo_root)}:1: auth-ownership lint: Lesson 5.3 has {l53_lines} lines "
            "(must be < 600 lines)"
        )
    l92b_lines = len(t92b.splitlines())
    if l92b_lines >= 550:
        errors.append(
            f"{l92b.relative_to(repo_root)}:1: auth-ownership lint: Lesson 9.2b has {l92b_lines} lines "
            "(must be < 550 lines)"
        )
    for path, txt in ((l53, t53), (l92b, t92b)):
        rel = path.relative_to(repo_root)
        for start_line, body in _extract_rust_block_bodies_with_lines(txt):
            n_lines = len(body.splitlines())
            if n_lines > 70:
                errors.append(
                    f"{rel}:{start_line}: auth-ownership lint: Rust block has {n_lines} lines "
                    "(auth lesson budget is <= 70 lines)"
                )

    # 6. `token-primitives` constant parity across L5.3, L6.1, L9.2b.
    jwt_dir = repo_root / "examples" / "token-primitives" / "src" / "jwt"
    if not jwt_dir.is_dir():
        errors.append(
            "examples/token-primitives/src/jwt: auth-ownership lint: missing directory "
            "required for `token-primitives` constant-parity checks"
        )
        return
    jwt_rs_files = sorted(jwt_dir.glob("*.rs"))
    expected_consts: Dict[str, int] = {}
    for rs_file in jwt_rs_files:
        jwt_src = snapshot_read_text(rs_file)
        for m in _TOKEN_PRIM_CONST_RE.finditer(jwt_src):
            expected_consts[m.group(1)] = int(m.group(2).replace("_", ""))
    if not expected_consts:
        errors.append(
            "examples/token-primitives/src/jwt: auth-ownership lint: zero constants matched "
            "`_TOKEN_PRIM_CONST_RE` across `examples/token-primitives/src/jwt/*.rs`"
        )
        return
    for path, txt in ((l53, t53), (l61, t61), (l92b, t92b)):
        rel = path.relative_to(repo_root)
        for line_no, line in enumerate(txt.splitlines(), 1):
            for m in _LESSON_CONST_VAL_RE.finditer(line):
                cname = m.group(1)
                if cname not in expected_consts:
                    continue
                got_val = int(m.group(2).replace("_", ""))
                if got_val != expected_consts[cname]:
                    errors.append(
                        f"{rel}:{line_no}: auth-ownership lint: `{cname} = {m.group(2)}` "
                        f"drifts from examples/token-primitives/src/jwt/ "
                        f"(expected {expected_consts[cname]})"
                    )



def verify_canonical_transport_hsm_ownership(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce canonical ownership of secure transport (TLS 1.3/QUIC/Noise) and
    HSM/TPM/PKCS#11 internals in Lesson 11.3, standalone bridges in Lessons 9.1 and 9.2,
    and Session Pool / fork() caveat in Lesson 11.3 closing takeaways."""
    l91 = repo_root / "level-09-networking-crypto-and-pqc" / "01-binary-protocols-and-zero-copy.md"
    l92 = (
        repo_root
        / "level-09-networking-crypto-and-pqc"
        / "02-classical-crypto-constant-time-and-zeroize.md"
    )
    l113 = (
        repo_root
        / "level-11-reverse-engineering-and-hardening"
        / "03-secure-transport-and-hardware-keys.md"
    )
    if not (l91.is_file() and l92.is_file() and l113.is_file()):
        return

    t91 = snapshot_read_text(l91)
    t92 = snapshot_read_text(l92)
    t113 = snapshot_read_text(l113)
    prose91 = "\n".join(line for _, line in strip_fenced_blocks_for_links(t91))
    prose92 = "\n".join(line for _, line in strip_fenced_blocks_for_links(t92))
    prose113 = "\n".join(line for _, line in strip_fenced_blocks_for_links(t113))

    rel91 = l91.relative_to(repo_root)
    rel92 = l92.relative_to(repo_root)
    rel113 = l113.relative_to(repo_root)

    # 1. Lesson 9.1 must not duplicate transport comparison tables or deep-dive prose,
    # and must keep a standalone transport bridge + cross-link to Lesson 11.3.
    if _has_transport_comparison_table(t91):
        errors.append(
            f"{rel91}:1: transport-hsm-ownership lint: TLS 1.3/QUIC/Noise comparison table "
            "belongs canonically in Lesson 11.3; keep only a concise standalone bridge and link"
        )
    dup_transport = [m for m in _TRANSPORT_DEEP_DIVE_MARKERS if m in prose91]
    if dup_transport:
        errors.append(
            f"{rel91}:1: transport-hsm-ownership lint: duplicated transport deep-dive details "
            f"({', '.join(dup_transport)}) belong canonically in Lesson 11.3"
        )
    if (
        "03-secure-transport-and-hardware-keys.md" not in t91
        or not all(tok in prose91 for tok in ("TLS 1.3", "QUIC", "Noise"))
    ):
        errors.append(
            f"{rel91}:1: transport-hsm-ownership lint: Lesson 9.1 must keep a standalone "
            "TLS 1.3/QUIC/Noise bridge and cross-link to Lesson 11.3"
        )

    # 2. Lesson 9.2 must not duplicate HSM/TPM/PKCS#11 internals, and must keep a standalone
    # opaque-handle bridge + cross-link to Lesson 11.3 + Envelope Encryption.
    dup_hsm = [m for m in _HSM_INTERNALS_MARKERS if m in prose92]
    if dup_hsm:
        errors.append(
            f"{rel92}:1: transport-hsm-ownership lint: duplicated HSM/TPM/PKCS#11 internals "
            f"({', '.join(dup_hsm)}) belong canonically in Lesson 11.3"
        )
    if (
        "03-secure-transport-and-hardware-keys.md" not in t92
        or "HSM" not in prose92
        or "TPM" not in prose92
    ):
        errors.append(
            f"{rel92}:1: transport-hsm-ownership lint: Lesson 9.2 must keep a standalone "
            "HSM/TPM opaque-handle bridge and cross-link to Lesson 11.3"
        )
    if "Wrap-Before-Encrypt" not in t92 or "SealedEnvelope" not in t92:
        errors.append(
            f"{rel92}:1: transport-hsm-ownership lint: Lesson 9.2 must preserve AEAD "
            "Envelope Encryption (Wrap-Before-Encrypt / SealedEnvelope)"
        )

    # 3. Lesson 11.3 is the canonical owner of transport & HSM/TPM/PKCS#11, must cross-link
    # Lessons 9.1 and 9.2, and must pair Arc<Mutex<Session>> with Session Pool + fork() in takeaways.
    if not _has_transport_comparison_table(t113):
        errors.append(
            f"{rel113}:1: transport-hsm-ownership lint: canonical owner Lesson 11.3 "
            "must contain the TLS 1.3/QUIC/Noise comparison table"
        )
    missing_hsm = [m for m in _HSM_CANONICAL_REQUIRED_MARKERS if m not in prose113]
    if missing_hsm:
        errors.append(
            f"{rel113}:1: transport-hsm-ownership lint: canonical owner Lesson 11.3 "
            f"is missing HSM/TPM/PKCS#11 internals ({', '.join(missing_hsm)})"
        )
    if (
        "01-binary-protocols-and-zero-copy.md" not in t113
        or "02-classical-crypto-constant-time-and-zeroize.md" not in t113
    ):
        errors.append(
            f"{rel113}:1: transport-hsm-ownership lint: Lesson 11.3 must cross-link "
            "both Lesson 9.1 and Lesson 9.2"
        )
    takeaways113 = _extract_closing_takeaways_text(t113)
    if "Session Pool" not in takeaways113 or "fork()" not in takeaways113:
        errors.append(
            f"{rel113}:1: transport-hsm-ownership lint: Lesson 11.3 closing takeaways "
            "must explicitly pair Arc<Mutex<Session>> with the production Session Pool and fork() caveat"
        )



def extract_compile_fail_doctests(
    file_path: pathlib.Path,
    text: str,
) -> List[CompileFailDoctest]:
    """Extract `compile_fail` fenced doctests (coded and bare) from `///` and `//!` doc comments."""
    results: List[CompileFailDoctest] = []
    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_prefix = ""
    fence_start_line = 0
    expected_codes: List[str] = []
    allow_uncoded = False
    body_lines: List[str] = []
    pending_uncoded_prefix = ""

    def _reset() -> None:
        nonlocal in_fence, fence_char, fence_len, fence_prefix, fence_start_line
        nonlocal expected_codes, allow_uncoded, body_lines
        in_fence = False
        fence_char = ""
        fence_len = 0
        fence_prefix = ""
        fence_start_line = 0
        expected_codes = []
        allow_uncoded = False
        body_lines = []

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.lstrip()
        prefix = ""
        if stripped.startswith("///") and not stripped.startswith("////"):
            prefix = "///"
        elif stripped.startswith("//!"):
            prefix = "//!"

        if not prefix:
            pending_uncoded_prefix = ""
            if in_fence:
                _reset()
            continue

        if in_fence and prefix != fence_prefix:
            _reset()
            pending_uncoded_prefix = ""

        doc_line = stripped[3:]
        if doc_line.startswith(" "):
            doc_line = doc_line[1:]

        if in_fence:
            if _is_fence_close(doc_line, fence_char, fence_len):
                results.append(
                    CompileFailDoctest(
                        file_path=file_path,
                        line_no=fence_start_line,
                        expected_codes=tuple(expected_codes),
                        body="\n".join(body_lines) + "\n",
                        allow_uncoded=allow_uncoded,
                    )
                )
                _reset()
            else:
                body_lines.append(doc_line)
            pending_uncoded_prefix = ""
            continue

        if UNCODED_COMPILE_FAIL_MARKER_RE.fullmatch(doc_line.strip()):
            pending_uncoded_prefix = prefix
            continue

        opened = _parse_fence_open(doc_line)
        if opened is None:
            pending_uncoded_prefix = ""
            continue
        marker_matches = pending_uncoded_prefix == prefix
        pending_uncoded_prefix = ""
        f_char, f_len, info = opened
        tokens = [tok.strip() for tok in re.split(r"[,\s]+", info) if tok.strip()]
        lower_tokens = [tok.lower() for tok in tokens]
        if "compile_fail" in lower_tokens:
            codes = []
            for tok in tokens:
                upper = tok.upper()
                if re.fullmatch(r"E\d{4}", upper) and upper not in codes:
                    codes.append(upper)
            in_fence = True
            fence_char = f_char
            fence_len = f_len
            fence_prefix = prefix
            fence_start_line = line_no
            expected_codes = codes
            allow_uncoded = marker_matches
            body_lines = []

    return results



def prepare_doctest_source(body: str) -> str:
    """Apply rustdoc hidden-line stripping and `fn main()` wrapping to a doctest body."""
    unhidden_lines: List[str] = []
    for line in body.splitlines():
        if line == "#":
            unhidden_lines.append("")
        elif line.startswith("# "):
            unhidden_lines.append(line[2:])
        else:
            unhidden_lines.append(line)

    unhidden = "\n".join(unhidden_lines) + "\n"
    if DOCTEST_FN_MAIN_RE.search(unhidden):
        return unhidden

    crate_attrs: List[str] = []
    body_stmts: List[str] = []
    for line in unhidden_lines:
        if DOCTEST_CRATE_ATTR_RE.match(line):
            crate_attrs.append(line)
        else:
            body_stmts.append(line)

    parts: List[str] = []
    if crate_attrs:
        parts.append("\n".join(crate_attrs))
    parts.append("fn main() {")
    parts.extend(body_stmts)
    parts.append("}")
    return "\n".join(parts) + "\n"



def _find_owning_crate_and_workspace(
    rs_file: pathlib.Path,
    repo_root: pathlib.Path,
) -> Optional[Tuple[pathlib.Path, str, str]]:
    """Return `(manifest_path, package_name, lib_name)` for `rs_file`, or `None` if standalone."""
    resolved_root = repo_root.resolve()
    crate_manifest: Optional[pathlib.Path] = None
    package_name = ""
    lib_name = ""

    cur = rs_file.resolve().parent
    while True:
        candidate = cur / "Cargo.toml"
        if candidate.is_file():
            data = tomllib.loads(snapshot_read_text(candidate))
            pkg = data.get("package")
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                crate_manifest = candidate
                package_name = pkg["name"]
                lib_cfg = data.get("lib")
                if isinstance(lib_cfg, dict) and isinstance(lib_cfg.get("name"), str):
                    lib_name = lib_cfg["name"].replace("-", "_")
                else:
                    lib_name = package_name.replace("-", "_")
                break
        if cur == resolved_root or cur.parent == cur:
            break
        cur = cur.parent

    if crate_manifest is None:
        return None

    workspace_manifest = crate_manifest
    cur = crate_manifest.parent.parent
    while True:
        candidate = cur / "Cargo.toml"
        if candidate.is_file():
            data = tomllib.loads(snapshot_read_text(candidate))
            if isinstance(data.get("workspace"), dict):
                workspace_manifest = candidate
                break
        if cur == resolved_root or cur.parent == cur:
            break
        cur = cur.parent

    return (workspace_manifest, package_name, lib_name)



POST_MONOMORPHIZATION_DOCTEST_ERROR_CODES = frozenset({"E0080"})


def _build_crate_metadata_for_doctests(
    manifest_path: pathlib.Path,
    package_names: List[str],
    target_dir: pathlib.Path,
    require_mir: bool = False,
) -> Tuple[Dict[str, pathlib.Path], Dict[str, Dict[str, pathlib.Path]], List[pathlib.Path], Optional[str]]:
    """Run `cargo check` (or `cargo build` when `require_mir=True`) `--lib --all-features` into
    `target_dir` and resolve direct non-build dependency extern artifacts via
    `cargo metadata --format-version 1`.

    Returns `({lib_name: artifact}, {pkg_name: {dep_crate_name: artifact}}, dep_dirs, err)`.
    """
    has_lockfile = (manifest_path.parent / "Cargo.lock").is_file()
    unique_pkgs = sorted(set(package_names))
    cargo_subcmd = "build" if require_mir else "check"
    cmd = ["cargo", cargo_subcmd]
    if has_lockfile:
        cmd.append("--locked")
    cmd.extend(
        [
            "--manifest-path",
            str(manifest_path),
            "--lib",
            "--all-features",
            "--message-format=json",
            "--target-dir",
            str(target_dir),
        ]
    )
    for pkg in unique_pkgs:
        cmd.extend(["-p", pkg])

    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return {}, {}, [], f"cargo {cargo_subcmd} timed out after 300s"

    if comp.returncode != 0:
        detail = first_diagnostic_line(comp.stderr or comp.stdout)
        return {}, {}, [], detail

    artifacts: Dict[str, pathlib.Path] = {}
    pkg_id_to_artifact: Dict[str, pathlib.Path] = {}
    dep_dirs: Set[pathlib.Path] = set()
    default_deps = target_dir / "debug" / "deps"
    if default_deps.is_dir():
        dep_dirs.add(default_deps)

    for line in comp.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        filenames = msg.get("filenames") or []
        for fname in filenames:
            parent = pathlib.Path(fname).parent
            if parent.is_dir():
                dep_dirs.add(parent)
        target = msg.get("target") or {}
        kinds = target.get("kind") or []
        if not any(k in ("lib", "rlib", "proc-macro") for k in kinds):
            continue
        chosen_artifact: Optional[pathlib.Path] = None
        if "proc-macro" in kinds:
            for fname in filenames:
                if fname.endswith((".so", ".dylib", ".dll")):
                    chosen_artifact = pathlib.Path(fname)
                    break
            if chosen_artifact is None and filenames:
                chosen_artifact = pathlib.Path(filenames[0])
        elif require_mir:
            for ext in (".rlib", ".rmeta"):
                for fname in filenames:
                    if fname.endswith(ext):
                        chosen_artifact = pathlib.Path(fname)
                        break
                if chosen_artifact is not None:
                    break
        else:
            for fname in filenames:
                if fname.endswith((".rmeta", ".rlib")):
                    chosen_artifact = pathlib.Path(fname)
                    break
        if chosen_artifact is None:
            continue
        pkg_id = msg.get("package_id")
        if isinstance(pkg_id, str):
            pkg_id_to_artifact[pkg_id] = chosen_artifact
        name = target.get("name")
        if isinstance(name, str):
            lib_key = name.replace("-", "_")
            artifacts[lib_key] = chosen_artifact

    direct_dep_externs: Dict[str, Dict[str, pathlib.Path]] = {}
    meta_cmd = ["cargo", "metadata", "--format-version", "1", "--manifest-path", str(manifest_path)]
    if has_lockfile:
        meta_cmd.append("--locked")
    try:
        meta_comp = subprocess.run(meta_cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        meta_comp = None

    if meta_comp is not None and meta_comp.returncode == 0:
        try:
            metadata = json.loads(meta_comp.stdout)
        except json.JSONDecodeError:
            metadata = {}
        workspace_member_ids = set(metadata.get("workspace_members") or [])
        pkg_name_to_id: Dict[str, str] = {}
        for pkg in metadata.get("packages") or []:
            p_name = pkg.get("name")
            p_id = pkg.get("id")
            if isinstance(p_name, str) and isinstance(p_id, str):
                if p_id in workspace_member_ids or p_name not in pkg_name_to_id:
                    pkg_name_to_id[p_name] = p_id
        resolve_nodes = (metadata.get("resolve") or {}).get("nodes") or []
        node_by_id = {
            node["id"]: node
            for node in resolve_nodes
            if isinstance(node, dict) and isinstance(node.get("id"), str)
        }
        for pkg_name in unique_pkgs:
            pkg_id = pkg_name_to_id.get(pkg_name)
            if not pkg_id:
                continue
            node = node_by_id.get(pkg_id)
            if not node:
                continue
            dep_map: Dict[str, pathlib.Path] = {}
            for dep in node.get("deps") or []:
                dep_kinds = dep.get("dep_kinds") or []
                if dep_kinds and all(dk.get("kind") == "build" for dk in dep_kinds):
                    continue
                dep_crate_name = dep.get("name")
                dep_pkg_id = dep.get("pkg")
                if not isinstance(dep_crate_name, str) or not isinstance(dep_pkg_id, str):
                    continue
                dep_artifact = pkg_id_to_artifact.get(dep_pkg_id)
                if dep_artifact is not None:
                    dep_map.setdefault(dep_crate_name, dep_artifact)
            direct_dep_externs[pkg_name] = dep_map

    return artifacts, direct_dep_externs, sorted(dep_dirs), None



def verify_compile_fail_doctests(
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Verify `compile_fail,E....` doctests in `examples/` and `exercises/` with `rustc --edition 2024`."""
    doctests: List[CompileFailDoctest] = []
    for root_name in ("examples", "exercises"):
        code_root = repo_root / root_name
        if not code_root.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(code_root):
            rel = rs_file.relative_to(repo_root)
            if any(part in ("target", ".git", "drills") for part in rel.parts):
                continue
            text = snapshot_read_text(rs_file)
            doctests.extend(extract_compile_fail_doctests(rs_file, text))

    if not doctests:
        return

    coded_doctests: List[CompileFailDoctest] = []
    for dt in doctests:
        rel = dt.file_path.relative_to(repo_root).as_posix()
        if not dt.expected_codes:
            if dt.allow_uncoded:
                if verbose:
                    print(f"  [OK uncoded compile_fail doctest] {rel}:{dt.line_no}")
            else:
                errors.append(
                    f"{rel}:{dt.line_no}: bare `compile_fail` doctest without pinned E#### error code; "
                    "pin the expected error code (e.g. ```compile_fail,E0277) or annotate an intentionally "
                    "uncoded diagnostic with `/// verify: uncoded-compile-fail` (or `//! verify: uncoded-compile-fail`) "
                    "immediately above the fence"
                )
            continue
        coded_doctests.append(dt)

    if not coded_doctests:
        return

    grouped: Dict[Optional[pathlib.Path], List[Tuple[CompileFailDoctest, Optional[Tuple[str, str]]]]] = {}
    for dt in coded_doctests:
        owner = _find_owning_crate_and_workspace(dt.file_path, repo_root)
        if owner is None:
            grouped.setdefault(None, []).append((dt, None))
        else:
            manifest_path, pkg_name, lib_name = owner
            grouped.setdefault(manifest_path, []).append((dt, (pkg_name, lib_name)))

    def _needs_mir(dt: CompileFailDoctest) -> bool:
        return any(code in POST_MONOMORPHIZATION_DOCTEST_ERROR_CODES for code in dt.expected_codes)

    for ws_idx, (manifest_path, items) in enumerate(
        sorted(grouped.items(), key=lambda kv: "" if kv[0] is None else str(kv[0]))
    ):
        indexed_items = list(enumerate(items))
        meta_tasks = [(idx, item) for idx, item in indexed_items if not _needs_mir(item[0])]
        mir_tasks = [(idx, item) for idx, item in indexed_items if _needs_mir(item[0])]

        def _execute_doctest(
            task: Tuple[int, Tuple[CompileFailDoctest, Optional[Tuple[str, str]]]],
            *,
            emit_mir: bool,
            artifacts: Dict[str, pathlib.Path],
            direct_dep_externs: Dict[str, Dict[str, pathlib.Path]],
            dep_dirs: List[pathlib.Path],
        ) -> Tuple[int, List[str], Optional[str], bool]:
            item_idx, (dt, owner) = task
            rel = dt.file_path.relative_to(repo_root).as_posix()
            local_errors: List[str] = []
            suffix = "_mir" if emit_mir else ""
            src_path = tmp_dir / f"doctest_check_{ws_idx}_{item_idx}{suffix}.rs"
            out_ext = "mir" if emit_mir else "rmeta"
            out_path = tmp_dir / f"doctest_check_{ws_idx}_{item_idx}{suffix}.{out_ext}"
            src_path.write_text(prepare_doctest_source(dt.body), encoding="utf-8")
            cmd = [
                "rustc",
                "--edition",
                REQUIRED_WORKSPACE_EDITION,
                "--emit=mir" if emit_mir else "--emit=metadata",
                "--crate-type=bin",
                str(src_path),
                "-o",
                str(out_path),
            ]
            if owner is not None:
                pkg_name, lib_name = owner
                artifact = artifacts.get(lib_name)
                if artifact is None:
                    local_errors.append(
                        f"{rel}:{dt.line_no}: could not locate compiled library metadata for "
                        f"crate '{lib_name}'"
                    )
                    return 0, local_errors, None, False
                cmd.extend(["--extern", f"{lib_name}={artifact}"])
                for dep_name, dep_artifact in sorted(direct_dep_externs.get(pkg_name, {}).items()):
                    if dep_name == lib_name:
                        continue
                    cmd.extend(["--extern", f"{dep_name}={dep_artifact}"])
                for dep_dir in dep_dirs:
                    cmd.extend(["-L", f"dependency={dep_dir}"])

            try:
                comp = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            except subprocess.TimeoutExpired:
                local_errors.append(
                    f"{rel}:{dt.line_no}: rustc timed out after 30s while verifying compile_fail doctest"
                )
                return 0, local_errors, None, False

            if comp.returncode == 0:
                if not emit_mir:
                    return 0, [], None, True
                local_errors.append(
                    f"{rel}:{dt.line_no}: compile_fail doctest declaring "
                    f"{','.join(dt.expected_codes)} unexpectedly compiled cleanly"
                )
                return 0, local_errors, None, False

            emitted = sorted(set(RUSTC_EMITTED_ERROR_CODE_RE.findall(comp.stderr)))
            emitted_set = set(emitted)
            failed = False
            for expected_code in dt.expected_codes:
                if expected_code not in emitted_set:
                    observed = ", ".join(emitted) if emitted else "uncoded diagnostic"
                    local_errors.append(
                        f"{rel}:{dt.line_no}: compile_fail doctest declares {expected_code}, but "
                        f"rustc --edition {REQUIRED_WORKSPACE_EDITION} emitted {observed} "
                        f"({first_diagnostic_line(comp.stderr)})"
                    )
                    failed = True

            if not failed:
                msg = f"  [OK compile_fail doctest] {rel}:{dt.line_no}" if verbose else None
                return 1, local_errors, msg, False
            return 0, local_errors, None, False

        escalated_tasks: List[Tuple[int, Tuple[CompileFailDoctest, Optional[Tuple[str, str]]]]] = []

        if meta_tasks:
            meta_artifacts: Dict[str, pathlib.Path] = {}
            meta_direct_dep_externs: Dict[str, Dict[str, pathlib.Path]] = {}
            meta_dep_dirs: List[pathlib.Path] = []
            meta_build_ok = True
            if manifest_path is not None:
                target_dir = tmp_dir / f"doctest_target_{ws_idx}"
                meta_pkg_names = [owner[0] for _, (_, owner) in meta_tasks if owner is not None]
                (
                    meta_artifacts,
                    meta_direct_dep_externs,
                    meta_dep_dirs,
                    build_err,
                ) = _build_crate_metadata_for_doctests(
                    manifest_path, meta_pkg_names, target_dir, require_mir=False
                )
                if build_err is not None:
                    rel_manifest = manifest_path.relative_to(repo_root).as_posix()
                    errors.append(
                        f"{rel_manifest}: failed to build library metadata for compile_fail doctests "
                        f"({build_err})"
                    )
                    meta_build_ok = False

            if meta_build_ok:
                workers = min(_rustc_worker_count(), len(meta_tasks))
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                    meta_results = list(
                        executor.map(
                            lambda task: (
                                task,
                                _execute_doctest(
                                    task,
                                    emit_mir=False,
                                    artifacts=meta_artifacts,
                                    direct_dep_externs=meta_direct_dep_externs,
                                    dep_dirs=meta_dep_dirs,
                                ),
                            ),
                            meta_tasks,
                        )
                    )
                for task, (ok_inc, local_errors, verbose_msg, needs_escalation) in meta_results:
                    if needs_escalation:
                        escalated_tasks.append(task)
                        continue
                    stats.compile_fail_doctests_ok += ok_inc
                    errors.extend(local_errors)
                    if verbose_msg is not None:
                        print(verbose_msg)

        all_mir_tasks = mir_tasks + escalated_tasks
        if all_mir_tasks:
            mir_artifacts: Dict[str, pathlib.Path] = {}
            mir_direct_dep_externs: Dict[str, Dict[str, pathlib.Path]] = {}
            mir_dep_dirs: List[pathlib.Path] = []
            mir_build_ok = True
            if manifest_path is not None:
                mir_target_dir = tmp_dir / f"doctest_target_{ws_idx}_mir"
                mir_pkg_names = [owner[0] for _, (_, owner) in all_mir_tasks if owner is not None]
                (
                    mir_artifacts,
                    mir_direct_dep_externs,
                    mir_dep_dirs,
                    build_err,
                ) = _build_crate_metadata_for_doctests(
                    manifest_path, mir_pkg_names, mir_target_dir, require_mir=True
                )
                if build_err is not None:
                    rel_manifest = manifest_path.relative_to(repo_root).as_posix()
                    errors.append(
                        f"{rel_manifest}: failed to build library rlib artifacts for MIR compile_fail doctests "
                        f"({build_err})"
                    )
                    mir_build_ok = False

            if mir_build_ok:
                workers = min(_rustc_worker_count(), len(all_mir_tasks))
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                    mir_results = list(
                        executor.map(
                            lambda task: _execute_doctest(
                                task,
                                emit_mir=True,
                                artifacts=mir_artifacts,
                                direct_dep_externs=mir_direct_dep_externs,
                                dep_dirs=mir_dep_dirs,
                            ),
                            all_mir_tasks,
                        )
                    )
                for ok_inc, local_errors, verbose_msg, _ in mir_results:
                    stats.compile_fail_doctests_ok += ok_inc
                    errors.extend(local_errors)
                    if verbose_msg is not None:
                        print(verbose_msg)



def setup_miri_crate(tmp_dir: pathlib.Path) -> pathlib.Path:
    crate_dir = tmp_dir / "miri_check"
    (crate_dir / "src").mkdir(parents=True, exist_ok=True)
    (crate_dir / "Cargo.toml").write_text(
        _miri_manifest_text(REQUIRED_WORKSPACE_EDITION),
        encoding="utf-8",
    )
    return crate_dir


def _iter_dep_tables(data: Dict[str, object]) -> Iterable[Tuple[str, Dict[str, object]]]:
    """Yield `(section_name, dep_table)` pairs from a parsed `Cargo.toml` dict."""
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        tbl = data.get(key)
        if isinstance(tbl, dict):
            yield key, tbl
    ws = data.get("workspace")
    if isinstance(ws, dict):
        ws_deps = ws.get("dependencies")
        if isinstance(ws_deps, dict):
            yield "workspace.dependencies", ws_deps
    targets = data.get("target")
    if isinstance(targets, dict):
        for target_cfg, target_tbl in targets.items():
            if not isinstance(target_tbl, dict):
                continue
            for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                tbl = target_tbl.get(key)
                if isinstance(tbl, dict):
                    yield f"target.{target_cfg}.{key}", tbl


def verify_bincode_ban_manifests(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject any `bincode` dependency in `examples/**/Cargo.toml` or `exercises/**/Cargo.toml`."""
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        for manifest in snapshot_iter_manifests(ws_dir):
            rel = manifest.relative_to(repo_root).as_posix()
            text = snapshot_read_text(manifest)
            if "bincode" not in text.lower():
                continue
            try:
                data = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
            for section, dep_tbl in _iter_dep_tables(data):
                for dep_name, dep_spec in dep_tbl.items():
                    pkg_name = (
                        dep_spec.get("package")
                        if isinstance(dep_spec, dict)
                        else None
                    )
                    if dep_name.lower() == "bincode" or (
                        isinstance(pkg_name, str) and pkg_name.lower() == "bincode"
                    ):
                        errors.append(
                            f"{rel}: sunset-crate lint: forbidden dependency `bincode` in "
                            f"[{section}] (RUSTSEC-2025-0141); use `postcard`, `rkyv`, or `borsh`"
                        )


_SPLIT_DEBUGINFO_ACTIVE_VALUES = frozenset({"packed", "unpacked"})
_TOML_SECTION_HEADER_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_TOML_SPLIT_DEBUGINFO_RE = re.compile(
    r'^\s*split-debuginfo\s*=\s*"(packed|unpacked)"'
)
_TOML_DEBUG_KEY_RE = re.compile(r"^\s*debug\s*=\s*(.+)$")


def _is_debug_enabled_value(val: object) -> bool:
    if val is None or val is False or val == 0:
        return False
    if isinstance(val, str):
        return val.strip().strip('"').strip("'").lower() not in ("", "none", "false", "0")
    return True


def _check_profile_release_split_debuginfo(
    toml_text: str,
    loc: str,
    errors: List[str],
) -> None:
    """Verify `[profile.release]` setting `split-debuginfo = "packed"|"unpacked"` also sets `debug`."""
    if "split-debuginfo" not in toml_text:
        return

    try:
        data = tomllib.loads(toml_text)
    except tomllib.TOMLDecodeError:
        # Fallback section-aware line parser for partial Markdown TOML snippets (e.g. with `...`).
        in_profile_release = False
        split_val: Optional[str] = None
        debug_val: Optional[str] = None
        for raw_line in toml_text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            sec_m = _TOML_SECTION_HEADER_RE.match(line)
            if sec_m:
                in_profile_release = sec_m.group(1).strip() == "profile.release"
                continue
            if not in_profile_release:
                continue
            sd_m = _TOML_SPLIT_DEBUGINFO_RE.match(line)
            if sd_m:
                split_val = sd_m.group(1)
            dbg_m = _TOML_DEBUG_KEY_RE.match(line)
            if dbg_m:
                debug_val = dbg_m.group(1).strip()
        if split_val in _SPLIT_DEBUGINFO_ACTIVE_VALUES and not _is_debug_enabled_value(debug_val):
            errors.append(
                f"{loc}: profile-release lint: `[profile.release]` sets "
                f'`split-debuginfo = "{split_val}"` without enabling `debug = ...` '
                '(e.g. `debug = true` or `debug = "line-tables-only"`); Cargo release profile '
                "defaults to `debug = false` and emits no split debuginfo file"
            )
        return

    profile = data.get("profile")
    if not isinstance(profile, dict):
        return
    release = profile.get("release")
    if not isinstance(release, dict):
        return
    split_val_parsed = release.get("split-debuginfo")
    if (
        isinstance(split_val_parsed, str)
        and split_val_parsed in _SPLIT_DEBUGINFO_ACTIVE_VALUES
        and not _is_debug_enabled_value(release.get("debug"))
    ):
        errors.append(
            f"{loc}: profile-release lint: `[profile.release]` sets "
            f'`split-debuginfo = "{split_val_parsed}"` without enabling `debug = ...` '
            '(e.g. `debug = true` or `debug = "line-tables-only"`); Cargo release profile '
            "defaults to `debug = false` and emits no split debuginfo file"
        )


def verify_toml_block_split_debuginfo(
    md_file: pathlib.Path,
    all_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Scan `toml` blocks in `level-*/**/*.md` for `[profile.release]` `split-debuginfo` without `debug`."""
    rel = md_file.relative_to(repo_root)
    if not (rel.parts and rel.parts[0].startswith("level-") and rel.suffix == ".md"):
        return
    for block in all_blocks:
        if not block.info_tokens or block.info_tokens[0].lower() != "toml":
            continue
        if "# ❌" in block.body or "// ❌" in block.body:
            continue
        _check_profile_release_split_debuginfo(block.body, f"{rel}:{block.line_no}", errors)


def verify_manifest_split_debuginfo(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Scan workspace `Cargo.toml` files for `[profile.release]` `split-debuginfo` without `debug`."""
    manifests: List[pathlib.Path] = []
    root_manifest = repo_root / "Cargo.toml"
    if root_manifest.is_file():
        manifests.append(root_manifest)
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if ws_dir.is_dir():
            manifests.extend(snapshot_iter_manifests(ws_dir))
    for manifest in manifests:
        rel = manifest.relative_to(repo_root).as_posix()
        _check_profile_release_split_debuginfo(snapshot_read_text(manifest), rel, errors)


_ENCAPSULATED_PROTOCOL_STRUCTS: Tuple[Tuple[str, str], ...] = (
    ("examples/level-05-web-db/src/rest_patterns.rs", "EntityTag"),
    ("examples/level-05-web-db/src/rest_patterns.rs", "EntityTagRef"),
    ("examples/level-05-web-db/src/auth/jwks.rs", "JwkEntry"),
    ("examples/level-06-web-security/src/modern_auth/webauthn.rs", "StoredPasskey"),
    ("examples/level-05-web-db/src/grpc_web.rs", "GrpcWebCorsPolicy"),
)

_COMPILE_FAIL_E0451_FENCE_RE = re.compile(
    r"^\s*///\s*`{3,}\s*(?:rust\s*,\s*)?compile_fail\s*,\s*E0451\b"
)


def _extract_preceding_doc_block(raw_text: str, decl_offset: int) -> str:
    """Collect the contiguous `///` doc-comment block above a struct declaration (skipping attributes and blank lines)."""
    prefix = raw_text[:decl_offset]
    lines = prefix.splitlines()
    last_nl = raw_text.rfind("\n", 0, decl_offset)
    if last_nl != decl_offset - 1 and lines:
        lines = lines[:-1]

    doc_lines: List[str] = []
    seen_doc = False
    for line in reversed(lines):
        stripped = line.strip()
        if not stripped:
            if seen_doc:
                break
            continue
        if stripped.startswith("///"):
            seen_doc = True
            doc_lines.append(line)
            continue
        if not seen_doc and (stripped.startswith("#[") or stripped.startswith("]")):
            continue
        if not seen_doc and not stripped.endswith(";") and not stripped.endswith("}"):
            # Multi-line attribute continuation above the struct declaration.
            continue
        break
    return "\n".join(reversed(doc_lines))


def verify_protocol_struct_encapsulation(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify encapsulated L5/L6 protocol structs (`EntityTag`, `EntityTagRef`, `JwkEntry`,
    `StoredPasskey`, `GrpcWebCorsPolicy`) keep exclusively private fields and retain a
    `compile_fail,E0451` doctest guarding against direct struct-literal forgery."""
    for rel_posix, struct_name in _ENCAPSULATED_PROTOCOL_STRUCTS:
        rel_path = pathlib.Path(rel_posix)
        crate_dir = repo_root / rel_path.parts[0] / rel_path.parts[1]
        if not crate_dir.is_dir():
            continue
        target_file = repo_root / rel_path
        if not target_file.is_file():
            errors.append(
                f"{rel_posix}: protocol-encapsulation lint: missing required source file "
                f"defining encapsulated struct `{struct_name}`"
            )
            continue

        raw = snapshot_read_text(target_file)
        sym_idx = get_rust_symbol_index(target_file)
        st = next(
            (
                s
                for s in sym_idx.structs
                if s.name == struct_name
                and s.visibility == "pub"
                and not s.in_cfg_test
                and not s.in_fn_body
            ),
            None,
        )
        if st is None:
            errors.append(
                f"{rel_posix}: protocol-encapsulation lint: missing required public struct "
                f"`{struct_name}`"
            )
            continue

        # Locate the exact `pub struct <Name>` line inside the item's span
        # (syn's item span starts at the first `///` doc comment or `#[...]` attribute).
        raw_lines = raw.splitlines(keepends=True)
        decl_line_no = st.start_line
        decl_offset = 0
        running_offset = 0
        for idx, raw_line in enumerate(raw_lines, start=1):
            if idx == st.start_line:
                decl_offset = running_offset
            if st.start_line <= idx <= st.end_line:
                stripped_line = raw_line.lstrip()
                if not stripped_line.startswith(("///", "//!", "#[")) and re.search(
                    rf"\bpub\s+struct\s+{re.escape(struct_name)}\b", raw_line
                ):
                    decl_line_no = idx
                    decl_offset = running_offset
                    break
            running_offset += len(raw_line)

        if st.kind == "unit":
            errors.append(
                f"{rel_posix}:{decl_line_no}: protocol-encapsulation lint: could not parse fields "
                f"of `{struct_name}`"
            )
            continue

        has_pub_field = any(f.visibility.startswith("pub") for f in st.fields)
        if has_pub_field:
            errors.append(
                f"{rel_posix}:{decl_line_no}: protocol-encapsulation lint: `{struct_name}` must keep "
                "all fields private to prevent invariant bypass"
            )

        doc_block = _extract_preceding_doc_block(raw, decl_offset)
        has_e0451_doctest = bool(
            any(_COMPILE_FAIL_E0451_FENCE_RE.match(ln) for ln in doc_block.splitlines())
            and re.search(rf"\b{re.escape(struct_name)}\b", doc_block)
        )
        if not has_e0451_doctest:
            errors.append(
                f"{rel_posix}:{decl_line_no}: protocol-encapsulation lint: `{struct_name}` must "
                "retain a `compile_fail,E0451` doctest guarding its private fields"
            )


def verify_workspace_formatting(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `examples/` and `exercises/` workspaces pass `cargo fmt --all -- --check`."""
    root_prefix = str(repo_root.resolve()) + os.sep
    for rel_manifest in ("examples/Cargo.toml", "exercises/Cargo.toml"):
        manifest_path = repo_root / rel_manifest
        if not manifest_path.is_file():
            continue

        cmd = [
            "cargo",
            "fmt",
            "--manifest-path",
            str(manifest_path),
            "--all",
            "--",
            "--check",
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            errors.append(
                f"{rel_manifest}: workspace-fmt lint: `cargo fmt --all -- --check` timed out after 60s"
            )
            continue
        except FileNotFoundError as exc:
            errors.append(
                f"{rel_manifest}: workspace-fmt lint: failed to invoke `cargo fmt`: {exc}"
            )
            continue

        if res.returncode != 0:
            diff_headers = [
                line.strip().replace(root_prefix, "")
                for line in res.stdout.splitlines()
                if line.startswith("Diff in ")
            ]
            if diff_headers:
                preview = "; ".join(diff_headers[:5])
                if len(diff_headers) > 5:
                    preview += f" (+{len(diff_headers) - 5} more)"
                summary = f"{len(diff_headers)} diff(s): {preview}"
            else:
                summary = first_diagnostic_line(res.stderr or res.stdout) or f"exit {res.returncode}"
            errors.append(
                f"{rel_manifest}: workspace-fmt lint: unformatted Rust code detected ({summary}); "
                f"run `cargo fmt --manifest-path {rel_manifest} --all`"
            )


