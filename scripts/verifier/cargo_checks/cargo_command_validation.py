"""Submodule `cargo_command_validation` for `verifier.cargo_checks`."""

from __future__ import annotations

import pathlib
import re
import shlex
from typing import List, Optional, Sequence, Set, Tuple

from .external_rust_blocks import (
    CARGO_PLACEHOLDER_RE, ENV_ASSIGN_TOKEN_RE, WorkspaceCargoCatalog, WorkspaceCrateMeta,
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


def _parse_cargo_segment_flags(
    cargo_args: Sequence[str],
) -> Tuple[Optional[str], List[str], List[str], List[str], List[str]]:
    """Parse `--manifest-path`, `-p`, `--example`, `--bin`, and `--features` from cargo args."""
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
    return manifest_path_raw, packages, examples, bins, features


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

    manifest_path_raw, packages, examples, bins, features = _parse_cargo_segment_flags(cargo_args)
    norm_manifest = _normalize_manifest_path(manifest_path_raw) if manifest_path_raw else None
    manifest_ws = catalog.manifest_to_workspace.get(norm_manifest) if norm_manifest else None
    real_packages = [p for p in packages if not _is_placeholder_arg(p)]
    known_packages = [p for p in real_packages if p in catalog.by_name]

    has_ws_flags = bool(real_packages or examples or bins or features)
    if manifest_ws is None and not known_packages and not (cwd_ws is not None and has_ws_flags):
        return cwd_ws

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
            if not _is_placeholder_arg(ex_name) and ex_name not in allowed_examples:
                errors.append(
                    f"{rel}:{line_no}: cargo-command lint: unknown '--example {ex_name}' "
                    f"for {scope_label}"
                )
        for bin_name in bins:
            if not _is_placeholder_arg(bin_name) and bin_name not in allowed_bins:
                errors.append(
                    f"{rel}:{line_no}: cargo-command lint: unknown '--bin {bin_name}' "
                    f"for {scope_label}"
                )
        for feat_name in features:
            if (
                not _is_placeholder_arg(feat_name)
                and "/" not in feat_name
                and not feat_name.startswith("dep:")
                and feat_name not in allowed_features
            ):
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
