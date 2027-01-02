"""Submodule `rust_block` for `verifier.cargo_checks`."""

from __future__ import annotations

import hashlib
import pathlib
import re
import sys
import threading
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import (
    CodeBlock, FN_MAIN_RE, RUSTC_EMITTED_ERROR_CODE_RE, Stats, first_diagnostic_line,
    parse_workspace_members, resolve_block_edition, split_top_level_commas,
)
from verifier.core.shared_patterns import CRATE_FEATURE_ATTR_RE
from verifier.rust_audit import (
    classify_block, extract_block_expected_error_codes, is_miri_compile_only_tool_block,
    prepare_rust_block_source, should_skip_block, strip_line_comments, symbol_index_via_audit,
)
from verifier.snapshot import TOMLDecodeError, load_manifest, snapshot_is_file, snapshot_read_text, snapshot_resolve

from .snippet_runner import (
    run_snippet_subprocess, validate_snippet_block_editions, verify_lib_block_stdout_coverage,
)


_SCRIPTS_DIR = snapshot_resolve(pathlib.Path(__file__)).parents[2]


if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))


_NONDETERMINISTIC_STDOUT_HTML_RE = re.compile(
    r"^<!--\s*verify:\s*nondeterministic-stdout\s*-->$",
    re.IGNORECASE,
)


_NONDETERMINISTIC_STDOUT_INLINE_RE = re.compile(
    r"^\s*//\s*verify:\s*nondeterministic-stdout\b",
    re.IGNORECASE,
)


_STDOUT_PRINTLN_CALL_RE = re.compile(r"\bprintln!\s*([(\[{])")


_STDOUT_LABEL_PREFIX_RE = re.compile(
    r"^(?:الناتج(?:\s+المتوقّ?ع)?|المخرج|output)\s*:\s*",
    re.IGNORECASE,
)


_STDOUT_NON_OUTPUT_COMMENT_PREFIXES: Tuple[str, ...] = (
    "❌",
    "SAFETY:",
    "verify:",
    "[خارجي:",
    "[أداة:",
    "[توضيحي:",
    "[no_std:",
)


def has_nondeterministic_stdout_marker(block: CodeBlock) -> bool:
    """Return True if `block` opts out of deterministic stdout comparison via
    `<!-- verify: nondeterministic-stdout -->` above the fence or
    `// verify: nondeterministic-stdout` inside the block."""
    for ln in block.body.splitlines():
        if _NONDETERMINISTIC_STDOUT_INLINE_RE.match(ln):
            return True
    if snapshot_is_file(block.file_path) and block.line_no >= 2:
        try:
            text_lines = snapshot_read_text(block.file_path).splitlines()
        except OSError:
            return False
        prev_idx = block.line_no - 2
        while 0 <= prev_idx < len(text_lines) and not text_lines[prev_idx].strip():
            prev_idx -= 1
        if (
            0 <= prev_idx < len(text_lines)
            and _NONDETERMINISTIC_STDOUT_HTML_RE.fullmatch(text_lines[prev_idx].strip())
        ):
            return True
    return False


def _clean_expected_stdout_comment(raw_comment: str) -> Optional[str]:
    text = raw_comment.strip()
    if not text:
        return None
    for prefix in _STDOUT_NON_OUTPUT_COMMENT_PREFIXES:
        if text.startswith(prefix):
            return None
    text = _STDOUT_LABEL_PREFIX_RE.sub("", text)
    return text if text else None


def _find_macro_call_end_line(lines: List[str], start_idx: int, open_col: int) -> int:
    """Scan forward from `println!`'s opening delimiter, skipping Rust literals and comments."""
    src = "\n".join(lines[start_idx:])
    n, i, depth = len(src), open_col, 0
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i + 2)
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            cd, i = 1, i + 2
            while i < n and cd > 0:
                if src[i : i + 2] in ("/*", "*/"):
                    cd, i = cd + (1 if src[i] == "/" else -1), i + 2
                else:
                    i += 1
            continue
        prev_id = i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_")
        if not prev_id and ch in ("r", "b", "c"):
            p = i + (1 if ch in ("b", "c") else 0)
            if p < n and src[p] == "r":
                q = p + 1
                while q < n and src[q] == "#":
                    q += 1
                if q < n and src[q] == '"':
                    end = src.find('"' + "#" * (q - p - 1), q + 1)
                    i = n if end < 0 else end + 1 + (q - p - 1)
                    continue
            if ch in ("b", "c") and i + 1 < n and src[i + 1] == '"':
                i += 1
                ch = '"'
            elif ch == "b" and i + 1 < n and src[i + 1] == "'":
                i += 1
                ch = "'"
        if ch == '"':
            i += 1
            while i < n and src[i] != '"':
                i += 2 if src[i] == "\\" else 1
            i += 1
            continue
        if ch == "'":
            if i + 1 < n and src[i + 1] == "\\":
                q = src.find("'", i + 3)
                if q >= 0 and "\n" not in src[i:q]:
                    i = q + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                i += 3
                continue
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return start_idx + src[:i].count("\n")
        i += 1
    return start_idx


def extract_expected_stdout_lines(body: str) -> List[str]:
    """Extract expected stdout lines from standalone `// ...` comments immediately below
    `println!` statements (preferred) or inline `// ...` comments on `println!` lines."""
    lines = body.splitlines()
    expected: List[str] = []
    idx = 0
    while idx < len(lines):
        code_part = strip_line_comments(lines[idx])
        match = _STDOUT_PRINTLN_CALL_RE.search(code_part)
        if not match:
            idx += 1
            continue
        open_col = match.end() - 1
        end_idx = _find_macro_call_end_line(lines, idx, open_col)
        # Skip non-taken error branches that immediately call `process::exit(...)`.
        branch_tail = "\n".join(lines[end_idx + 1 : min(len(lines), end_idx + 4)])
        if "process::exit(" in branch_tail and lines[idx].startswith((" ", "\t")):
            idx = end_idx + 1
            continue
        # Prefer standalone `// ...` output comments directly underneath `println!`.
        next_idx = end_idx + 1
        while next_idx < len(lines) and not lines[next_idx].strip():
            next_idx += 1
        below_comments: List[str] = []
        scan_idx = next_idx
        while scan_idx < len(lines):
            stripped = lines[scan_idx].strip()
            if not stripped.startswith("//"):
                break
            cleaned = _clean_expected_stdout_comment(stripped[2:])
            if cleaned is not None:
                below_comments.append(cleaned)
            scan_idx += 1
        if below_comments:
            expected.extend(below_comments)
            idx = scan_idx
            continue
        end_line = lines[end_idx]
        end_code = strip_line_comments(end_line)
        inline_pos = end_line.find("//", len(end_code.rstrip()))
        if inline_pos != -1:
            cleaned = _clean_expected_stdout_comment(end_line[inline_pos + 2 :])
            if cleaned is not None:
                expected.append(cleaned)
        idx = end_idx + 1
    return expected


def verify_captured_stdout(block: CodeBlock, actual_stdout: str, loc: str) -> Optional[str]:
    """Compare captured binary stdout against expected `// ...` output comments in `block`.

    Returns an error string on mismatch, or `None` when matching, opted out via
    `nondeterministic-stdout`, or when the block declares no expected stdout comments.
    """
    if has_nondeterministic_stdout_marker(block):
        return None
    expected = extract_expected_stdout_lines(block.body)
    if not expected:
        return None
    actual = [ln.strip() for ln in actual_stdout.splitlines()]
    if actual == expected:
        return None
    # When `impl Drop` emits additional lines outside direct `println!` statements,
    # require every expected line to match in order as a subsequence of `actual`.
    if "impl Drop for" in block.body:
        act_iter = iter(actual)
        if all(any(act_ln == exp_ln for act_ln in act_iter) for exp_ln in expected):
            return None
    for i, (exp_ln, act_ln) in enumerate(zip(expected, actual), 1):
        if exp_ln != act_ln:
            return (
                f"{loc}: stdout mismatch at line {i}: "
                f"expected {exp_ln!r}, got {act_ln!r}"
            )
    return (
        f"{loc}: stdout line count mismatch: "
        f"expected {len(expected)} line(s) {expected!r}, "
        f"got {len(actual)} line(s) {actual!r}"
    )


def verify_rust_block(
    block: CodeBlock,
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool,
) -> None:
    loc = validate_snippet_block_editions(block, repo_root, errors)
    if loc is None:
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
        if is_miri_compile_only_tool_block(block):
            cmd.extend(["-A", "dead_code"])
    if compile_mode == "test":
        cmd.append("--test")
    elif is_lib_mode:
        cmd.extend(["--crate-type", "lib"])

    comp = run_snippet_subprocess(
        cmd,
        loc=loc,
        timeout=30,
        timeout_label="rustc",
        errors=errors,
    )
    if comp is None:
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
        if compile_mode == "lib" and not has_nondeterministic_stdout_marker(block):
            expected_out = extract_expected_stdout_lines(block.body)
            if expected_out:
                cov_err = verify_lib_block_stdout_coverage(block, repo_root, loc, expected_out)
                if cov_err is not None:
                    errors.append(cov_err)
                    return
        if compile_mode == "nostd_lib":
            stats.nostd_lib_ok += 1
        else:
            stats.positive_ok += 1
        if verbose:
            print(f"  [OK compile-only:{compile_mode}] {loc}")
        return

    run = run_snippet_subprocess(
        [str(out_path)],
        loc=loc,
        timeout=15,
        timeout_label="compiled binary",
        errors=errors,
    )
    if run is None:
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

    if compile_mode == "bin":
        stdout_err = verify_captured_stdout(block, run.stdout, loc)
        if stdout_err is not None:
            errors.append(stdout_err)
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
        "aya_ebpf",
        "tokio",
        "critical_section",
        "stm32f4",
    }
)


# Strict explicit allowlist of provably host-impossible external crates (formal provers,
# eBPF kernel crates, fuzzers, concurrency model checkers, and embedded/bare-metal targets).
HOST_IMPOSSIBLE_EXTERNAL_CRATES: frozenset[str] = frozenset(
    {
        "kani", "vstd", "verus", "creusot_contracts", "creusot", "prusti_contracts",
        "libfuzzer_sys", "cargo_fuzz", "bolero", "shuttle", "loom", "io_uring",
        "cortex_m", "cortex_m_rt", "cortex_m_semihosting", "panic_halt",
        "rtic", "embassy", "esp_hal", "defmt", "probe_rs",
    }
)


# Optional external crates not guaranteed to be present in `examples/Cargo.toml` on all hosts.
# When `available_externs` is supplied, these are checked dynamically against `available_externs`.
OPTIONAL_NON_WORKSPACE_CRATES: frozenset[str] = frozenset({"tokio_uring"})


_RUST_NON_CRATE_ROOT_KEYWORDS: frozenset[str] = frozenset(
    {"self", "super", "crate", "std", "core", "alloc", "pub", "as", "in"}
)


_CRATE_ROOT_USE_STMT_RE = re.compile(r"\buse\s+[^;]*;")


_CRATE_ROOT_USE_PREFIX_RE = re.compile(r"\buse\s+(?:::\s*)?([a-z][a-z0-9_]*)\s*::")


_CRATE_ROOT_EXTERN_CRATE_RE = re.compile(r"\bextern\s+crate\s+([a-z][a-z0-9_]*)\b")


_CRATE_ROOT_ATTR_PATH_RE = re.compile(r"#\[\s*([a-z][a-z0-9_]*)\s*::")


_CRATE_ROOT_PATH_PREFIX_RE = re.compile(r"(?<![:.\w])([a-z][a-z0-9_]*)\s*::")


_CRATE_ROOT_IDENT_HEAD_RE = re.compile(r"^\s*(?:::\s*)?([a-z][a-z0-9_]*)")


_EXT_NIGHTLY_FEATURE_RE = CRATE_FEATURE_ATTR_RE


_EXT_FN_MAIN_RE = FN_MAIN_RE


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


def _extract_use_tree_roots(tree_str: str) -> Set[str]:
    """Extract top-level crate-root identifiers from a `syn`-formatted `use` tree string."""
    roots: Set[str] = set()
    stripped = tree_str.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        inner = stripped[1:-1]
        for part in split_top_level_commas(inner):
            roots.update(_extract_use_tree_roots(part))
        return roots
    m = _CRATE_ROOT_IDENT_HEAD_RE.match(stripped)
    if m:
        ident = m.group(1)
        if ident not in _RUST_NON_CRATE_ROOT_KEYWORDS:
            roots.add(ident)
    return roots


def _extract_crate_root_refs(code: str, masked: str) -> Set[str]:
    """Extract crate-root identifiers from `use` trees (via `symbol_index_via_audit`),
    `extern crate`, attribute paths, and root-anchored `<crate>::` prefixes.

    Never matches nested submodule names (e.g. `level_09_crypto_pqc::{hkdf::Prk}`) or
    plain local variables (e.g. `let cookie = 1;`).
    """
    roots: Set[str] = set()
    sym_idx = symbol_index_via_audit(code)
    if sym_idx.parse_ok:
        for use_sym in sym_idx.uses:
            roots.update(_extract_use_tree_roots(use_sym.tree))
        # Scan non-`use` code for `extern crate`, `#[crate::...]`, and root-anchored `crate::...`
        non_use_masked = _CRATE_ROOT_USE_STMT_RE.sub(" ", masked)
        for pat in (_CRATE_ROOT_EXTERN_CRATE_RE, _CRATE_ROOT_ATTR_PATH_RE, _CRATE_ROOT_PATH_PREFIX_RE):
            for m in pat.finditer(non_use_masked):
                ident = m.group(1)
                if ident not in _RUST_NON_CRATE_ROOT_KEYWORDS:
                    roots.add(ident)
        return roots

    # Fallback for unparseable fragments: syntax-anchored crate-root patterns only.
    for m in _CRATE_ROOT_USE_PREFIX_RE.finditer(masked):
        ident = m.group(1)
        if ident not in _RUST_NON_CRATE_ROOT_KEYWORDS:
            roots.add(ident)
    non_use_masked = _CRATE_ROOT_USE_STMT_RE.sub(" ", masked)
    for pat in (_CRATE_ROOT_EXTERN_CRATE_RE, _CRATE_ROOT_ATTR_PATH_RE, _CRATE_ROOT_PATH_PREFIX_RE):
        for m in pat.finditer(non_use_masked):
            ident = m.group(1)
            if ident not in _RUST_NON_CRATE_ROOT_KEYWORDS:
                roots.add(ident)
    return roots


def _has_unavailable_external_crate(
    text: str,
    available_externs: Optional[Set[str]] = None,
    *,
    raw_code: Optional[str] = None,
) -> bool:
    """Return True if `text` references a crate root not compilable against `available_externs`."""
    root_crates = _extract_crate_root_refs(
        raw_code if raw_code is not None else text, text
    )
    for crate in root_crates:
        if crate in HOST_IMPOSSIBLE_EXTERNAL_CRATES:
            if (
                available_externs is not None
                and crate in LEVEL10_HOST_EXTERNAL_CRATES
                and crate in available_externs
            ):
                continue
            return True
        if crate in OPTIONAL_NON_WORKSPACE_CRATES:
            if available_externs is not None and crate in available_externs:
                continue
            return True
        if (
            available_externs is not None
            and crate in LEVEL10_HOST_EXTERNAL_CRATES
            and crate not in available_externs
        ):
            return True
    return False


def _collect_declared_examples_deps(repo_root: pathlib.Path) -> Set[str]:
    """Return normalized crate names declared directly in `examples/Cargo.toml` or member manifests."""
    declared: Set[str] = set()
    examples_dir = repo_root / "examples"
    root_manifest = examples_dir / "Cargo.toml"
    if not snapshot_is_file(root_manifest):
        return declared
    manifests = [root_manifest]
    for member in parse_workspace_members(root_manifest):
        m_path = examples_dir / member / "Cargo.toml"
        if snapshot_is_file(m_path):
            manifests.append(m_path)
    harness_manifest = repo_root / "tools" / "rl-snippet-externs" / "Cargo.toml"
    if snapshot_is_file(harness_manifest):
        manifests.append(harness_manifest)
    for manifest in manifests:
        try:
            data = load_manifest(manifest)
        except (OSError, TOMLDecodeError):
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
