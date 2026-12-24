"""Shared Python 3.12 stdlib-only parsers for scripts/verify_course.py.

Provides fail-closed structural parsers with zero external dependencies:
  1. Markdown fence info-string tokenization (handles comma-tagged Rust fences).
  2. CommonMark inline HTTP(S) link destination parser (handles titles,
     angle-bracketed destinations, balanced parentheses, and escaped brackets).
  3. Rust 2024 balanced generic parameter & `where` clause parser (operates on
     `_scan_rust2024_source` masked code).
  4. Shared Cargo workspace & feature resolver (honors member `default-features`
     overrides, `dep/feat` & `dep?/feat` activations, cross-workspace boundary
     re-resolution, and `workspace = true` sibling path dependencies).
  5. Fail-closed YAML 1.2 subset parser for GitHub Actions workflows (supports
     block mappings/sequences/scalars, flow mappings/sequences, and rejects
     malformed or unsupported constructs rather than failing open).
"""

from __future__ import annotations

import dataclasses
import pathlib
import re
import tomllib
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


# ---------------------------------------------------------------------------
# 1. Markdown Fence Info Parser
# ---------------------------------------------------------------------------

_FENCE_INFO_SPLIT_RE = re.compile(r"[,\s]+")


def parse_fence_info_tokens(info: str) -> List[str]:
    """Tokenize a Markdown code fence info string on commas and whitespace."""
    return [tok.strip().lower() for tok in _FENCE_INFO_SPLIT_RE.split(info) if tok.strip()]


def is_rust_fence_info(info: str) -> bool:
    """Return True if a Markdown code fence info string denotes a Rust block."""
    tokens = parse_fence_info_tokens(info)
    return bool(tokens and tokens[0] == "rust")


# ---------------------------------------------------------------------------
# 2. CommonMark Inline HTTP(S) Link Destination Parser
# ---------------------------------------------------------------------------

_HTTP_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)


def _skip_inline_code_span(text: str, pos: int) -> int:
    """Advance past a CommonMark backtick code span starting at `pos`."""
    n = len(text)
    tick_end = pos
    while tick_end < n and text[tick_end] == "`":
        tick_end += 1
    tick_len = tick_end - pos
    i = tick_end
    while i < n:
        if text[i] == "`":
            run_end = i
            while run_end < n and text[run_end] == "`":
                run_end += 1
            if run_end - i == tick_len:
                return run_end
            i = run_end
            continue
        i += 1
    return tick_end


def _parse_commonmark_link_text_end(text: str, open_bracket: int) -> Optional[int]:
    """Return index of matching `]` for `[` at `open_bracket`, handling escapes/nesting/code."""
    n = len(text)
    if open_bracket >= n or text[open_bracket] != "[":
        return None
    depth = 1
    i = open_bracket + 1
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "`":
            i = _skip_inline_code_span(text, i)
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _parse_commonmark_link_destination(
    text: str, open_paren: int
) -> Optional[Tuple[str, int]]:
    """Parse `(destination [title])` starting at `open_paren`.

    Returns `(destination, index_after_closing_paren)` or None if malformed.
    """
    n = len(text)
    if open_paren >= n or text[open_paren] != "(":
        return None
    i = open_paren + 1
    while i < n and text[i] in " \t\r\n":
        i += 1
    if i >= n:
        return None

    if text[i] == "<":
        # Angle-bracketed destination: <...> (no unescaped newlines or `<`/`>`)
        i += 1
        dest_chars: List[str] = []
        closed = False
        while i < n:
            ch = text[i]
            if ch in "\r\n":
                return None
            if ch == "\\" and i + 1 < n:
                dest_chars.append(text[i + 1])
                i += 2
                continue
            if ch == ">":
                i += 1
                closed = True
                break
            if ch == "<":
                return None
            dest_chars.append(ch)
            i += 1
        if not closed:
            return None
        dest = "".join(dest_chars).strip()
    else:
        # Unbracketed destination with balanced parentheses
        dest_chars = []
        paren_depth = 0
        while i < n:
            ch = text[i]
            if ch in " \t\r\n":
                break
            if ch == "\\" and i + 1 < n:
                dest_chars.append(text[i + 1])
                i += 2
                continue
            if ch == "(":
                paren_depth += 1
                dest_chars.append(ch)
                i += 1
                continue
            if ch == ")":
                if paren_depth == 0:
                    break
                paren_depth -= 1
                dest_chars.append(ch)
                i += 1
                continue
            dest_chars.append(ch)
            i += 1
        if paren_depth != 0:
            return None
        dest = "".join(dest_chars)

    # Skip whitespace after destination
    ws_start = i
    while i < n and text[i] in " \t\r\n":
        i += 1
    if i >= n:
        return None

    if text[i] == ")":
        return dest, i + 1

    # Optional CommonMark link title requires preceding whitespace
    if i == ws_start:
        return None
    quote = text[i]
    if quote in ('"', "'"):
        i += 1
        while i < n:
            ch = text[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                i += 1
                break
            i += 1
        else:
            return None
    elif quote == "(":
        i += 1
        while i < n:
            ch = text[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "(":
                return None
            if ch == ")":
                i += 1
                break
            i += 1
        else:
            return None
    else:
        return None

    while i < n and text[i] in " \t\r\n":
        i += 1
    if i < n and text[i] == ")":
        return dest, i + 1
    return None


def extract_markdown_http_link_urls(text: str) -> List[str]:
    """Extract all CommonMark inline `[text](http(s)://... [title])` link URLs."""
    urls: List[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "`":
            i = _skip_inline_code_span(text, i)
            continue
        if ch == "[":
            close_bracket = _parse_commonmark_link_text_end(text, i)
            if close_bracket is not None and close_bracket + 1 < n and text[close_bracket + 1] == "(":
                parsed = _parse_commonmark_link_destination(text, close_bracket + 1)
                if parsed is not None:
                    dest, after_paren = parsed
                    if _HTTP_SCHEME_RE.match(dest):
                        urls.append(dest)
                    i = after_paren
                    continue
        i += 1
    return urls


# ---------------------------------------------------------------------------
# 3. Rust 2024 Balanced Generics & `where` Clause Parser (on masked code)
# ---------------------------------------------------------------------------

_STRUCT_GENERIC_START_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z]\w*)\s*<"
)
_IMPL_START_RE = re.compile(r"\bimpl\b")


@dataclasses.dataclass(frozen=True)
class RustGenericStructDecl:
    start: int
    name: str
    raw_params: str
    raw_where: str
    body_open_brace: int


def find_balanced_angle_end(code: str, open_idx: int) -> Optional[int]:
    """Return index of matching `>` for `<` at `open_idx`, ignoring `->` and tracking nesting."""
    n = len(code)
    if open_idx < 0 or open_idx >= n or code[open_idx] != "<":
        return None
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    pos = open_idx
    while pos < n:
        ch = code[pos]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth = max(0, brace_depth - 1)
        elif paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            if ch == "<":
                angle_depth += 1
            elif ch == ">":
                if pos > 0 and code[pos - 1] in ("-", "="):
                    pass
                else:
                    angle_depth -= 1
                    if angle_depth == 0:
                        return pos
        pos += 1
    return None


def split_rust_top_level_commas(text: str) -> List[str]:
    """Split `text` on commas at nesting depth 0 (respecting `<>`, `()`, `[]`, `{}`)."""
    parts: List[str] = []
    angle = paren = bracket = brace = 0
    start = 0
    for i, ch in enumerate(text):
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif paren == 0 and bracket == 0 and brace == 0:
            if ch == "<":
                angle += 1
            elif ch == ">":
                if i > 0 and text[i - 1] in ("-", "="):
                    pass
                else:
                    angle = max(0, angle - 1)
            elif ch == "," and angle == 0:
                parts.append(text[start:i])
                start = i + 1
    parts.append(text[start:])
    return parts


def _scan_optional_where_to_brace(code: str, pos: int) -> Optional[Tuple[str, int]]:
    """From `pos` (after `>`), parse optional `where ...` clause up to `{`.

    Returns `(raw_where_text, open_brace_idx)` or None if no braced body follows.
    """
    n = len(code)
    while pos < n and code[pos].isspace():
        pos += 1
    if pos >= n:
        return None
    if code[pos] == "{":
        return "", pos
    where_m = re.match(r"where\b", code[pos:])
    if where_m is None:
        return None
    where_start = pos + where_m.end()
    cur = where_start
    angle = paren = bracket = 0
    while cur < n:
        ch = code[cur]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif paren == 0 and bracket == 0:
            if ch == "<":
                angle += 1
            elif ch == ">":
                if cur > 0 and code[cur - 1] in ("-", "="):
                    pass
                else:
                    angle = max(0, angle - 1)
            elif angle == 0:
                if ch == "{":
                    return code[where_start:cur].strip(), cur
                if ch == ";":
                    return None
        cur += 1
    return None


def iter_rust_generic_struct_decls(masked_code: str) -> List[RustGenericStructDecl]:
    """Parse braced generic struct declarations with optional `where` clauses over masked Rust code."""
    decls: List[RustGenericStructDecl] = []
    for m in _STRUCT_GENERIC_START_RE.finditer(masked_code):
        struct_name = m.group(1)
        open_angle = m.end() - 1
        close_angle = find_balanced_angle_end(masked_code, open_angle)
        if close_angle is None:
            continue
        where_res = _scan_optional_where_to_brace(masked_code, close_angle + 1)
        if where_res is None:
            continue
        raw_where, open_brace = where_res
        decls.append(
            RustGenericStructDecl(
                start=m.start(),
                name=struct_name,
                raw_params=masked_code[open_angle + 1 : close_angle],
                raw_where=raw_where,
                body_open_brace=open_brace,
            )
        )
    return decls


def iter_rust_impl_for_generic_struct(masked_code: str, struct_name: str) -> List[str]:
    """Return raw generic arg strings from `impl[<...>] StructName<...> [where ...] {` blocks."""
    results: List[str] = []
    n = len(masked_code)
    name_re = re.compile(rf"(?:[A-Za-z_]\w*::)*{re.escape(struct_name)}\s*<")
    for m in _IMPL_START_RE.finditer(masked_code):
        pos = m.end()
        while pos < n and masked_code[pos].isspace():
            pos += 1
        if pos < n and masked_code[pos] == "<":
            close_impl_gen = find_balanced_angle_end(masked_code, pos)
            if close_impl_gen is None:
                continue
            pos = close_impl_gen + 1
            while pos < n and masked_code[pos].isspace():
                pos += 1
        nm = name_re.match(masked_code, pos)
        if nm is None:
            continue
        open_angle = nm.end() - 1
        close_angle = find_balanced_angle_end(masked_code, open_angle)
        if close_angle is None:
            continue
        where_res = _scan_optional_where_to_brace(masked_code, close_angle + 1)
        if where_res is None:
            continue
        results.append(masked_code[open_angle + 1 : close_angle])
    return results


def _find_rust_top_level_char(text: str, target: str) -> Optional[int]:
    """Find the first top-level occurrence of single-char `target` (`=` or `:`) outside
    nested `<...>`, `(...)`, `[...]`, ignoring `::` for `:` and `==`/`!=`/`<=`/`>=`/`=>` for `=`."""
    angle = paren = bracket = 0
    n = len(text)
    for idx, ch in enumerate(text):
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif paren == 0 and bracket == 0:
            if ch == "<":
                angle += 1
            elif ch == ">":
                if idx > 0 and text[idx - 1] in ("-", "="):
                    pass
                else:
                    angle = max(0, angle - 1)
            elif angle == 0 and ch == target:
                if target == ":":
                    prev_colon = idx > 0 and text[idx - 1] == ":"
                    next_colon = idx + 1 < n and text[idx + 1] == ":"
                    if not prev_colon and not next_colon:
                        return idx
                elif target == "=":
                    prev_ch = text[idx - 1] if idx > 0 else ""
                    next_ch = text[idx + 1] if idx + 1 < n else ""
                    if prev_ch not in ("=", "!", "<", ">") and next_ch not in ("=", ">"):
                        return idx
                else:
                    return idx
    return None


def parse_rust_type_param_bounds(
    raw_params: str,
    raw_where: str = "",
) -> Tuple[Dict[str, Optional[str]], Set[str]]:
    """Parse Rust generic parameters and optional `where` predicates into `(type_params, all_param_names)`."""
    type_params: Dict[str, Optional[str]] = {}
    all_param_names: Set[str] = set()

    for raw_param in split_rust_top_level_commas(raw_params):
        tok = raw_param.strip()
        if not tok:
            continue
        if tok.startswith("'"):
            all_param_names.add(tok.split(":", 1)[0].strip())
            continue
        if tok.startswith("const "):
            const_name = tok[len("const ") :].split(":", 1)[0].strip()
            all_param_names.add(const_name)
            continue
        eq_idx = _find_rust_top_level_char(tok, "=")
        if eq_idx is not None:
            tok = tok[:eq_idx].strip()
        colon_idx = _find_rust_top_level_char(tok, ":")
        if colon_idx is not None:
            pname = tok[:colon_idx].strip()
            pbound: Optional[str] = tok[colon_idx + 1 :].strip() or None
        else:
            pname, pbound = tok, None
        if pname:
            type_params[pname] = pbound
            all_param_names.add(pname)

    if raw_where:
        for pred in split_rust_top_level_commas(raw_where):
            pred = pred.strip()
            if not pred:
                continue
            # Skip higher-ranked lifetime prefix `for<'a>` if present
            if pred.startswith("for"):
                fm = re.match(r"^for\s*<", pred)
                if fm is not None:
                    close_for = find_balanced_angle_end(pred, fm.end() - 1)
                    if close_for is not None:
                        pred = pred[close_for + 1 :].strip()
            # Split on single `:` (not `::`) at top level
            angle = paren = bracket = 0
            colon_idx: Optional[int] = None
            for idx, ch in enumerate(pred):
                if ch == "(":
                    paren += 1
                elif ch == ")":
                    paren = max(0, paren - 1)
                elif ch == "[":
                    bracket += 1
                elif ch == "]":
                    bracket = max(0, bracket - 1)
                elif paren == 0 and bracket == 0:
                    if ch == "<":
                        angle += 1
                    elif ch == ">":
                        if idx > 0 and pred[idx - 1] in ("-", "="):
                            pass
                        else:
                            angle = max(0, angle - 1)
                    elif angle == 0 and ch == ":":
                        prev_colon = idx > 0 and pred[idx - 1] == ":"
                        next_colon = idx + 1 < len(pred) and pred[idx + 1] == ":"
                        if not prev_colon and not next_colon:
                            colon_idx = idx
                            break
            if colon_idx is not None:
                target = pred[:colon_idx].strip()
                bound = pred[colon_idx + 1 :].strip()
                if target in type_params and bound:
                    existing = type_params[target]
                    type_params[target] = f"{existing} + {bound}" if existing else bound

    return type_params, all_param_names


# ---------------------------------------------------------------------------
# 4. Shared Cargo Workspace & Feature Resolver
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class FeatureActivation:
    """Resolved feature & dependency activation state for a Cargo crate."""

    enabled_features: Set[str]
    enabled_optional_deps: Set[str]
    dep_extra_features: Dict[str, Set[str]]


def expand_feature_activations(
    dep_data: dict,
    spec: object,
    ws_spec: object = None,
    extra_features: Optional[Iterable[str]] = None,
) -> FeatureActivation:
    """Compute transitive enabled features, optional dep activations, and forwarded `dep/feat` / `dep?/feat`."""
    default_enabled = True
    if isinstance(ws_spec, dict) and ws_spec.get("default-features") is False:
        default_enabled = False
    if isinstance(spec, dict) and "default-features" in spec:
        member_default = spec.get("default-features")
        if member_default is False:
            default_enabled = False
        elif member_default is True:
            default_enabled = True

    enabled: Set[str] = set()
    features_table = dep_data.get("features")
    if isinstance(features_table, dict) and default_enabled:
        default_list = features_table.get("default")
        if isinstance(default_list, list):
            enabled.update(f for f in default_list if isinstance(f, str))

    for src in (ws_spec, spec):
        if isinstance(src, dict) and isinstance(src.get("features"), list):
            enabled.update(f for f in src["features"] if isinstance(f, str))

    if extra_features is not None:
        enabled.update(f for f in extra_features if isinstance(f, str))

    enabled_optional_deps: Set[str] = set()
    dep_extra_features: Dict[str, Set[str]] = {}

    queue: List[str] = list(enabled)
    processed: Set[str] = set()
    while queue:
        item = queue.pop()
        if item in processed:
            continue
        processed.add(item)

        if isinstance(features_table, dict):
            targets = features_table.get(item)
            if isinstance(targets, list):
                for target in targets:
                    if isinstance(target, str):
                        if target not in enabled:
                            enabled.add(target)
                        if target not in processed:
                            queue.append(target)

        if item.startswith("dep:"):
            dep_key = item[4:].strip()
            if dep_key:
                enabled_optional_deps.add(dep_key)
        elif "/" in item:
            lhs, rhs = item.split("/", 1)
            lhs = lhs.strip()
            rhs = rhs.strip()
            if lhs.endswith("?"):
                # Weak dependency feature (`dep?/feat`): forwards `feat` only if `dep` is enabled.
                dep_key = lhs[:-1].strip()
                if dep_key and rhs:
                    dep_extra_features.setdefault(dep_key, set()).add(rhs)
            else:
                # Strong dependency feature (`dep/feat`): activates optional `dep` AND forwards `feat`.
                dep_key = lhs
                if dep_key:
                    enabled_optional_deps.add(dep_key)
                    enabled.add(f"dep:{dep_key}")
                    if rhs:
                        dep_extra_features.setdefault(dep_key, set()).add(rhs)
        else:
            enabled_optional_deps.add(item)

    return FeatureActivation(
        enabled_features=enabled,
        enabled_optional_deps=enabled_optional_deps,
        dep_extra_features=dep_extra_features,
    )


def collect_all_declared_dep_extra_features(dep_data: dict) -> Dict[str, Set[str]]:
    """Extract all `dep/feat` and `dep?/feat` targets declared anywhere in `[features]`."""
    dep_extra: Dict[str, Set[str]] = {}
    features_table = dep_data.get("features")
    if not isinstance(features_table, dict):
        return dep_extra
    for targets in features_table.values():
        if not isinstance(targets, list):
            continue
        for item in targets:
            if not isinstance(item, str) or "/" not in item:
                continue
            lhs, rhs = item.split("/", 1)
            dep_key = lhs[:-1].strip() if lhs.endswith("?") else lhs.strip()
            rhs = rhs.strip()
            if dep_key and rhs:
                dep_extra.setdefault(dep_key, set()).add(rhs)
    return dep_extra


@dataclasses.dataclass(frozen=True)
class CargoWorkspaceContext:
    """Parsed `[workspace]` metadata for a single Cargo workspace root."""

    workspace_root: Optional[pathlib.Path]
    workspace_deps: Dict[str, object]
    member_manifests: Dict[str, pathlib.Path]


class CargoWorkspaceResolver:
    """Cached Cargo workspace & local dependency resolver supporting cross-workspace boundaries."""

    def __init__(self, repo_root: Optional[pathlib.Path] = None) -> None:
        self.repo_root = repo_root.resolve() if repo_root is not None else None
        self._dir_to_ws_manifest: Dict[pathlib.Path, Optional[pathlib.Path]] = {}
        self._ws_cache: Dict[pathlib.Path, CargoWorkspaceContext] = {}
        self._empty_ctx = CargoWorkspaceContext(
            workspace_root=None,
            workspace_deps={},
            member_manifests={},
        )

    def find_workspace_manifest(self, manifest_path: pathlib.Path) -> Optional[pathlib.Path]:
        """Walk up from `manifest_path` to find the enclosing `[workspace]` Cargo.toml."""
        cur = manifest_path.resolve().parent
        visited_dirs: List[pathlib.Path] = []
        found: Optional[pathlib.Path] = None

        while True:
            if cur in self._dir_to_ws_manifest:
                found = self._dir_to_ws_manifest[cur]
                break
            visited_dirs.append(cur)
            candidate = cur / "Cargo.toml"
            if candidate.is_file():
                try:
                    data = tomllib.loads(candidate.read_text(encoding="utf-8"))
                except (tomllib.TOMLDecodeError, OSError):
                    data = {}
                if isinstance(data.get("workspace"), dict):
                    found = candidate.resolve()
                    break
            if (self.repo_root is not None and cur == self.repo_root) or cur.parent == cur:
                break
            cur = cur.parent

        for d in visited_dirs:
            self._dir_to_ws_manifest[d] = found
        return found

    def get_workspace_context(self, manifest_path: pathlib.Path) -> CargoWorkspaceContext:
        """Return the enclosing `CargoWorkspaceContext` for `manifest_path`."""
        ws_manifest = self.find_workspace_manifest(manifest_path)
        if ws_manifest is None:
            return self._empty_ctx
        if ws_manifest in self._ws_cache:
            return self._ws_cache[ws_manifest]

        ws_root = ws_manifest.parent
        try:
            ws_data = tomllib.loads(ws_manifest.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, OSError):
            ws_data = {}
        ws_section = ws_data.get("workspace")
        raw_ws_deps = ws_section.get("dependencies") if isinstance(ws_section, dict) else None
        ws_deps: Dict[str, object] = dict(raw_ws_deps) if isinstance(raw_ws_deps, dict) else {}

        member_manifests: Dict[str, pathlib.Path] = {}
        raw_members = ws_section.get("members") if isinstance(ws_section, dict) else None
        if isinstance(raw_members, list):
            for entry in raw_members:
                if not isinstance(entry, str):
                    continue
                if any(ch in entry for ch in ("*", "?", "[")):
                    candidate_dirs = sorted(p for p in ws_root.glob(entry) if p.is_dir())
                else:
                    candidate_dirs = [ws_root / entry]
                for member_dir in candidate_dirs:
                    member_manifest = (member_dir / "Cargo.toml").resolve()
                    if not member_manifest.is_file():
                        continue
                    rel_member = member_dir.relative_to(ws_root).as_posix()
                    member_manifests[rel_member] = member_manifest
                    pkg_name = member_dir.name
                    try:
                        mdata = tomllib.loads(member_manifest.read_text(encoding="utf-8"))
                        pkg = mdata.get("package")
                        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                            pkg_name = pkg["name"]
                    except (tomllib.TOMLDecodeError, OSError):
                        pass
                    member_manifests[pkg_name] = member_manifest

        ctx = CargoWorkspaceContext(
            workspace_root=ws_root,
            workspace_deps=ws_deps,
            member_manifests=member_manifests,
        )
        self._ws_cache[ws_manifest] = ctx
        return ctx

    @staticmethod
    def iter_dep_tables(
        data: dict,
        *,
        include_dev: bool = True,
        include_cfg_targets: bool = True,
    ) -> List[dict]:
        """Collect all Cargo dependency tables from a parsed manifest dict."""
        sections: Tuple[str, ...] = (
            ("dependencies", "dev-dependencies", "build-dependencies")
            if include_dev
            else ("dependencies", "build-dependencies")
        )
        dep_tables: List[dict] = []
        for section in sections:
            table = data.get(section)
            if isinstance(table, dict):
                dep_tables.append(table)
        if include_cfg_targets:
            targets = data.get("target")
            if isinstance(targets, dict):
                for cfg_table in targets.values():
                    if not isinstance(cfg_table, dict):
                        continue
                    for section in sections:
                        table = cfg_table.get(section)
                        if isinstance(table, dict):
                            dep_tables.append(table)
        return dep_tables

    def resolve_local_dep_manifest(
        self,
        manifest_path: pathlib.Path,
        dep_name: str,
        spec: object,
        ws_ctx: CargoWorkspaceContext,
    ) -> Tuple[Optional[pathlib.Path], object]:
        """Resolve a local path or `workspace = true` dependency to `(dep_manifest, matched_ws_spec)`.

        Returns `(None, matched_ws_spec)` if the dependency is external (registry/git/version).
        """
        resolved_manifest = manifest_path.resolve()
        lookup_name = (
            spec.get("package")
            if isinstance(spec, dict) and isinstance(spec.get("package"), str)
            else dep_name
        )
        is_workspace_dep = isinstance(spec, dict) and spec.get("workspace") is True
        if is_workspace_dep:
            matched_ws_spec = ws_ctx.workspace_deps.get(lookup_name)
            if (
                isinstance(matched_ws_spec, dict)
                and isinstance(matched_ws_spec.get("path"), str)
                and not any(k in matched_ws_spec for k in ("version", "git", "registry"))
                and ws_ctx.workspace_root is not None
            ):
                return (
                    (ws_ctx.workspace_root / matched_ws_spec["path"] / "Cargo.toml").resolve(),
                    matched_ws_spec,
                )
            if (
                matched_ws_spec is None
                and lookup_name in ws_ctx.member_manifests
            ):
                return ws_ctx.member_manifests[lookup_name].resolve(), None
            return None, matched_ws_spec

        if (
            isinstance(spec, dict)
            and isinstance(spec.get("path"), str)
            and not any(k in spec for k in ("version", "git", "registry"))
        ):
            return (resolved_manifest.parent / spec["path"] / "Cargo.toml").resolve(), None

        return None, None


# ---------------------------------------------------------------------------
# 5. Fail-Closed Stdlib YAML Workflow Subset Parser
# ---------------------------------------------------------------------------

class YamlParseError(ValueError):
    """Raised when a GitHub Actions YAML workflow is malformed or uses unsupported YAML."""


_BLOCK_SCALAR_HEADER_RE = re.compile(r"^([|>])([+-]?)([1-9])?([+-]?)$")
_YAML_ANCHOR_OR_ALIAS_RE = re.compile(r"^(?:&[A-Za-z0-9_-]+|\*[A-Za-z0-9_-]+)(?:\s|$)")
_YAML_EXPLICIT_TAG_RE = re.compile(r"^(?:!![^\s]+|!<[^>]*>|![A-Za-z0-9_-]+\s+\S)")


def _strip_yaml_inline_comment(raw: str) -> str:
    """Strip an unquoted `# ...` comment (at start or after whitespace)."""
    in_single = False
    in_double = False
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and raw[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            if in_double and ch == '"':
                in_double = False
            elif not in_double:
                in_double = True
        elif ch == "\\" and in_double:
            i += 2
            continue
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or raw[i - 1].isspace():
                return raw[:i].rstrip()
        i += 1
    return raw.rstrip()


def _parse_double_quoted_str(src: str, start: int) -> Tuple[str, int]:
    n = len(src)
    assert src[start] == '"'
    i = start + 1
    out: List[str] = []
    escapes = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "\\": "\\",
        '"': '"',
        "/": "/",
        "0": "\0",
        " ": " ",
    }
    while i < n:
        ch = src[i]
        if ch == "\\":
            if i + 1 >= n:
                raise YamlParseError("unterminated escape sequence in double-quoted string")
            nxt = src[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
            elif nxt == "x" and i + 3 < n:
                out.append(chr(int(src[i + 2 : i + 4], 16)))
                i += 4
            elif nxt == "u" and i + 5 < n:
                out.append(chr(int(src[i + 2 : i + 6], 16)))
                i += 6
            else:
                out.append(nxt)
                i += 2
            continue
        if ch == '"':
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise YamlParseError("unterminated double-quoted string")


def _parse_single_quoted_str(src: str, start: int) -> Tuple[str, int]:
    n = len(src)
    assert src[start] == "'"
    i = start + 1
    out: List[str] = []
    while i < n:
        ch = src[i]
        if ch == "'":
            if i + 1 < n and src[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise YamlParseError("unterminated single-quoted string")


def _check_unsupported_yaml_value_prefix(val: str) -> None:
    if _YAML_ANCHOR_OR_ALIAS_RE.match(val):
        raise YamlParseError(f"unsupported YAML anchor/alias construct: {val!r}")
    if _YAML_EXPLICIT_TAG_RE.match(val):
        raise YamlParseError(f"unsupported YAML tag construct: {val!r}")


class _FlowParser:
    """Recursive-descent parser for YAML flow mappings `{...}` and sequences `[...]`."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.n = len(text)
        self.pos = 0

    def _skip_ws_and_comments(self) -> None:
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in " \t\r\n":
                self.pos += 1
            elif ch == "#":
                while self.pos < self.n and self.text[self.pos] != "\n":
                    self.pos += 1
            else:
                break

    def parse(self) -> object:
        self._skip_ws_and_comments()
        val = self._parse_value()
        self._skip_ws_and_comments()
        if self.pos != self.n:
            raise YamlParseError(
                f"unexpected trailing content in YAML flow expression: {self.text[self.pos:]!r}"
            )
        return val

    def _parse_value(self) -> object:
        self._skip_ws_and_comments()
        if self.pos >= self.n:
            raise YamlParseError("unexpected end of YAML flow expression")
        ch = self.text[self.pos]
        if ch == "{":
            return self._parse_mapping()
        if ch == "[":
            return self._parse_sequence()
        if ch == '"':
            val, self.pos = _parse_double_quoted_str(self.text, self.pos)
            return val
        if ch == "'":
            val, self.pos = _parse_single_quoted_str(self.text, self.pos)
            return val
        if ch in ("}", "]", ","):
            raise YamlParseError(f"unexpected flow delimiter {ch!r}")
        return self._parse_plain_scalar(stop_on_colon=False)

    def _parse_key(self) -> str:
        self._skip_ws_and_comments()
        if self.pos >= self.n:
            raise YamlParseError("unexpected end of YAML flow mapping key")
        ch = self.text[self.pos]
        if ch == '"':
            val, self.pos = _parse_double_quoted_str(self.text, self.pos)
            return val
        if ch == "'":
            val, self.pos = _parse_single_quoted_str(self.text, self.pos)
            return val
        if ch in ("{", "[", "}", "]", ","):
            raise YamlParseError(f"unsupported or invalid flow mapping key starting with {ch!r}")
        key = self._parse_plain_scalar(stop_on_colon=True)
        if not key:
            raise YamlParseError("empty key in YAML flow mapping")
        return key

    def _parse_plain_scalar(self, *, stop_on_colon: bool) -> str:
        start = self.pos
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in (",", "]", "}", "\r", "\n"):
                break
            if ch == "#" and self.pos > start and self.text[self.pos - 1].isspace():
                break
            if stop_on_colon and ch == ":":
                nxt = self.text[self.pos + 1] if self.pos + 1 < self.n else ""
                if not nxt or nxt in " \t\r\n,]}":
                    break
            self.pos += 1
        raw = self.text[start : self.pos].strip()
        _check_unsupported_yaml_value_prefix(raw)
        return raw

    def _parse_mapping(self) -> Dict[str, object]:
        assert self.text[self.pos] == "{"
        self.pos += 1
        result: Dict[str, object] = {}
        self._skip_ws_and_comments()
        if self.pos < self.n and self.text[self.pos] == "}":
            self.pos += 1
            return result
        while True:
            self._skip_ws_and_comments()
            if self.pos >= self.n:
                raise YamlParseError("unterminated YAML flow mapping '{'")
            if self.text[self.pos] == "}":
                self.pos += 1
                return result
            key = self._parse_key()
            if key == "<<":
                raise YamlParseError("unsupported YAML merge key '<<'")
            if key in result:
                raise YamlParseError(f"duplicate key {key!r} in YAML flow mapping")
            self._skip_ws_and_comments()
            if self.pos >= self.n or self.text[self.pos] != ":":
                raise YamlParseError(f"expected ':' after key {key!r} in YAML flow mapping")
            self.pos += 1
            self._skip_ws_and_comments()
            if self.pos >= self.n:
                raise YamlParseError("unterminated YAML flow mapping '{'")
            if self.text[self.pos] in (",", "}"):
                val: object = None
            else:
                val = self._parse_value()
            result[key] = val
            self._skip_ws_and_comments()
            if self.pos >= self.n:
                raise YamlParseError("unterminated YAML flow mapping '{'")
            if self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.text[self.pos] == "}":
                self.pos += 1
                return result
            raise YamlParseError(
                f"expected ',' or '}}' in YAML flow mapping, got {self.text[self.pos]!r}"
            )

    def _parse_sequence(self) -> List[object]:
        assert self.text[self.pos] == "["
        self.pos += 1
        result: List[object] = []
        self._skip_ws_and_comments()
        if self.pos < self.n and self.text[self.pos] == "]":
            self.pos += 1
            return result
        while True:
            self._skip_ws_and_comments()
            if self.pos >= self.n:
                raise YamlParseError("unterminated YAML flow sequence '['")
            if self.text[self.pos] == "]":
                self.pos += 1
                return result
            result.append(self._parse_value())
            self._skip_ws_and_comments()
            if self.pos >= self.n:
                raise YamlParseError("unterminated YAML flow sequence '['")
            if self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.text[self.pos] == "]":
                self.pos += 1
                return result
            raise YamlParseError(
                f"expected ',' or ']' in YAML flow sequence, got {self.text[self.pos]!r}"
            )


def _split_yaml_mapping_line(content: str) -> Optional[Tuple[str, str]]:
    """Split a block mapping line `key: rest` into `(decoded_key, raw_rest)`, or None."""
    n = len(content)
    if not content:
        return None
    if content[0] == '"':
        key, after = _parse_double_quoted_str(content, 0)
        rest_part = content[after:].lstrip(" ")
        if rest_part.startswith(":") and (len(rest_part) == 1 or rest_part[1].isspace()):
            return key, rest_part[1:].strip()
        return None
    if content[0] == "'":
        key, after = _parse_single_quoted_str(content, 0)
        rest_part = content[after:].lstrip(" ")
        if rest_part.startswith(":") and (len(rest_part) == 1 or rest_part[1].isspace()):
            return key, rest_part[1:].strip()
        return None

    # Unquoted key: scan to first `:` followed by whitespace or EOL
    for i, ch in enumerate(content):
        if ch == ":":
            if i + 1 == n or content[i + 1].isspace():
                key = content[:i].strip()
                if not key:
                    return None
                _check_unsupported_yaml_value_prefix(key)
                return key, content[i + 1 :].strip()
    return None


def _flow_collection_is_balanced(text: str) -> bool:
    """Return True if all `{}` and `[]` in `text` are balanced (respecting quotes/comments)."""
    depth = 0
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "\\" and in_double:
            i += 2
            continue
        elif not in_single and not in_double:
            if ch == "#" and (i == 0 or text[i - 1].isspace()):
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if ch in ("{", "["):
                depth += 1
            elif ch in ("}", "]"):
                depth -= 1
                if depth < 0:
                    raise YamlParseError(f"unexpected closing delimiter {ch!r}")
        i += 1
    if in_single or in_double:
        return False
    return depth == 0


def parse_yaml_workflow(text: str) -> Dict[str, object]:
    """Parse a GitHub Actions YAML workflow into a Python dict, failing closed on errors."""
    raw_lines = text.splitlines()
    # Validate indentation (no leading tabs) and normalize line list
    for line_no, raw in enumerate(raw_lines, start=1):
        stripped_leading = raw.lstrip(" ")
        if stripped_leading.startswith("\t"):
            raise YamlParseError(f"line {line_no}: tab indentation is invalid in YAML")

    n = len(raw_lines)

    def _next_significant(idx: int) -> int:
        while idx < n:
            s = raw_lines[idx].strip()
            if not s or s.startswith("#"):
                idx += 1
                continue
            return idx
        return n

    def _line_indent(idx: int) -> int:
        raw = raw_lines[idx]
        return len(raw) - len(raw.lstrip(" "))

    def _collect_flow(initial: str, next_idx: int) -> Tuple[object, int]:
        parts = [initial]
        idx = next_idx
        while not _flow_collection_is_balanced("\n".join(parts)):
            if idx >= n:
                raise YamlParseError("unterminated multi-line YAML flow collection")
            parts.append(raw_lines[idx])
            idx += 1
        return _FlowParser("\n".join(parts)).parse(), idx

    def _parse_block_scalar(header: str, next_idx: int, parent_indent: int) -> Tuple[str, int]:
        hm = _BLOCK_SCALAR_HEADER_RE.match(header)
        if hm is None:
            raise YamlParseError(f"invalid YAML block scalar header: {header!r}")
        style = hm.group(1)
        chomp = hm.group(2) or hm.group(4) or ""
        explicit_indent = int(hm.group(3)) if hm.group(3) else None

        idx = next_idx
        collected: List[Tuple[Optional[int], str]] = []
        base_indent: Optional[int] = (
            parent_indent + explicit_indent if explicit_indent is not None else None
        )
        while idx < n:
            raw = raw_lines[idx]
            if not raw.strip():
                collected.append((None, ""))
                idx += 1
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if base_indent is None:
                if ind <= parent_indent:
                    break
                base_indent = ind
            elif ind < base_indent:
                break
            collected.append((ind, raw[base_indent:]))
            idx += 1

        # Trim trailing blank lines according to chomping indicator
        trailing_blanks = 0
        while collected and collected[-1][0] is None:
            collected.pop()
            trailing_blanks += 1

        if style == "|":
            body = "\n".join(line_text for _, line_text in collected)
        else:
            # Folded scalar (`>`): join adjacent non-empty non-extra-indented lines with spaces
            out_parts: List[str] = []
            prev_normal = False
            for ind, line_text in collected:
                if ind is None:
                    out_parts.append("\n")
                    prev_normal = False
                elif base_indent is not None and ind > base_indent:
                    if out_parts and not out_parts[-1].endswith("\n"):
                        out_parts.append("\n")
                    out_parts.append(line_text + "\n")
                    prev_normal = False
                else:
                    if prev_normal:
                        out_parts.append(" " + line_text)
                    else:
                        out_parts.append(line_text)
                    prev_normal = True
            body = "".join(out_parts)

        if not collected:
            return ("\n" * trailing_blanks) if chomp == "+" else "", idx
        if chomp == "-":
            return body.rstrip("\n"), idx
        if chomp == "+":
            return body + "\n" + ("\n" * trailing_blanks), idx
        return body.rstrip("\n") + "\n", idx

    def _parse_inline_value(raw_val: str, next_idx: int, parent_indent: int) -> Tuple[object, int]:
        cleaned = _strip_yaml_inline_comment(raw_val).strip()
        if not cleaned:
            return None, next_idx
        if cleaned[0] in ("{", "["):
            return _collect_flow(cleaned, next_idx)
        if cleaned[0] in ("|", ">"):
            return _parse_block_scalar(cleaned, next_idx, parent_indent)
        if cleaned[0] == '"':
            val, end_pos = _parse_double_quoted_str(cleaned, 0)
            if cleaned[end_pos:].strip():
                raise YamlParseError(
                    f"unexpected trailing characters after double-quoted scalar: {cleaned!r}"
                )
            return val, next_idx
        if cleaned[0] == "'":
            val, end_pos = _parse_single_quoted_str(cleaned, 0)
            if cleaned[end_pos:].strip():
                raise YamlParseError(
                    f"unexpected trailing characters after single-quoted scalar: {cleaned!r}"
                )
            return val, next_idx
        _check_unsupported_yaml_value_prefix(cleaned)
        # Check for indented multi-line plain scalar continuation
        parts = [cleaned]
        idx = next_idx
        while idx < n:
            s = raw_lines[idx].strip()
            if not s or s.startswith("#"):
                break
            ind = _line_indent(idx)
            if ind <= parent_indent:
                break
            if s.startswith("- ") or s == "-" or _split_yaml_mapping_line(s) is not None:
                break
            cont = _strip_yaml_inline_comment(s).strip()
            if cont:
                parts.append(cont)
            idx += 1
        return " ".join(parts), idx

    def _parse_block_sequence(start_idx: int, seq_indent: int) -> Tuple[List[object], int]:
        items: List[object] = []
        idx = start_idx
        while True:
            idx = _next_significant(idx)
            if idx >= n:
                break
            ind = _line_indent(idx)
            if ind < seq_indent:
                break
            if ind > seq_indent:
                raise YamlParseError(
                    f"line {idx + 1}: unexpected indentation inside YAML sequence"
                )
            stripped = raw_lines[idx].strip()
            if not (stripped == "-" or stripped.startswith("- ")):
                break
            after_dash = raw_lines[idx][ind + 1 :]
            after_stripped = after_dash.strip()
            if not after_stripped or after_stripped.startswith("#"):
                # Value on following indented line(s)
                nxt = _next_significant(idx + 1)
                if nxt >= n or _line_indent(nxt) <= seq_indent:
                    items.append(None)
                    idx = idx + 1
                else:
                    val, idx = _parse_node(nxt, _line_indent(nxt))
                    items.append(val)
                continue

            ws_after_dash = len(after_dash) - len(after_dash.lstrip(" "))
            item_indent = ind + 1 + ws_after_dash
            # Compact mapping item inside sequence: `- key: val`
            kv = _split_yaml_mapping_line(after_stripped)
            if kv is not None and after_stripped[0] not in ("{", "["):
                key, rest = kv
                if key == "<<":
                    raise YamlParseError("unsupported YAML merge key '<<'")
                item_map: Dict[str, object] = {}
                if rest and not rest.startswith("#"):
                    val, idx = _parse_inline_value(rest, idx + 1, item_indent)
                    item_map[key] = val
                else:
                    nxt = _next_significant(idx + 1)
                    if nxt < n and _line_indent(nxt) > item_indent:
                        val, idx = _parse_node(nxt, _line_indent(nxt))
                        item_map[key] = val
                    elif (
                        nxt < n
                        and _line_indent(nxt) == item_indent
                        and (raw_lines[nxt].strip() == "-" or raw_lines[nxt].strip().startswith("- "))
                    ):
                        val, idx = _parse_block_sequence(nxt, item_indent)
                        item_map[key] = val
                    else:
                        item_map[key] = None
                        idx = idx + 1
                # Continue reading remaining keys of this mapping at `item_indent`
                idx = _parse_mapping_entries_into(item_map, idx, item_indent)
                items.append(item_map)
            else:
                val, idx = _parse_inline_value(after_stripped, idx + 1, item_indent)
                items.append(val)
        return items, idx

    def _parse_mapping_entries_into(
        mapping: Dict[str, object], start_idx: int, map_indent: int
    ) -> int:
        idx = start_idx
        while True:
            idx = _next_significant(idx)
            if idx >= n:
                break
            stripped = raw_lines[idx].strip()
            if stripped in ("---", "..."):
                if stripped == "---":
                    raise YamlParseError(
                        f"line {idx + 1}: multiple YAML documents are not supported"
                    )
                idx += 1
                rem = _next_significant(idx)
                if rem < n:
                    raise YamlParseError(
                        f"line {rem + 1}: unexpected content after YAML document end '...'"
                    )
                break
            ind = _line_indent(idx)
            if ind < map_indent:
                break
            if ind > map_indent:
                raise YamlParseError(
                    f"line {idx + 1}: unexpected indentation inside YAML mapping"
                )
            if stripped == "-" or stripped.startswith("- "):
                break
            kv = _split_yaml_mapping_line(stripped)
            if kv is None:
                raise YamlParseError(f"line {idx + 1}: malformed YAML mapping entry: {stripped!r}")
            key, rest = kv
            if key == "<<":
                raise YamlParseError(f"line {idx + 1}: unsupported YAML merge key '<<'")
            if key in mapping:
                raise YamlParseError(f"line {idx + 1}: duplicate YAML mapping key {key!r}")
            if rest and not rest.startswith("#"):
                val, idx = _parse_inline_value(rest, idx + 1, map_indent)
                mapping[key] = val
            else:
                nxt = _next_significant(idx + 1)
                if nxt < n and _line_indent(nxt) > map_indent:
                    val, idx = _parse_node(nxt, _line_indent(nxt))
                    mapping[key] = val
                elif (
                    nxt < n
                    and _line_indent(nxt) == map_indent
                    and (raw_lines[nxt].strip() == "-" or raw_lines[nxt].strip().startswith("- "))
                ):
                    val, idx = _parse_block_sequence(nxt, map_indent)
                    mapping[key] = val
                else:
                    mapping[key] = None
                    idx = idx + 1
        return idx

    def _parse_node(start_idx: int, node_indent: int) -> Tuple[object, int]:
        stripped = raw_lines[start_idx].strip()
        if stripped == "-" or stripped.startswith("- "):
            return _parse_block_sequence(start_idx, node_indent)
        if stripped[0] in ("{", "["):
            return _collect_flow(stripped, start_idx + 1)
        if _split_yaml_mapping_line(stripped) is not None:
            mapping: Dict[str, object] = {}
            next_idx = _parse_mapping_entries_into(mapping, start_idx, node_indent)
            return mapping, next_idx
        return _parse_inline_value(stripped, start_idx + 1, node_indent)

    idx = _next_significant(0)
    if idx < n and raw_lines[idx].strip() == "---":
        idx = _next_significant(idx + 1)
    if idx >= n:
        return {}

    root_indent = _line_indent(idx)
    if root_indent != 0:
        raise YamlParseError(f"line {idx + 1}: root YAML node must not be indented")
    root_val, next_idx = _parse_node(idx, 0)
    rem = _next_significant(next_idx)
    if rem < n:
        if raw_lines[rem].strip() == "...":
            rem = _next_significant(rem + 1)
        if rem < n:
            raise YamlParseError(f"line {rem + 1}: unexpected trailing YAML content")
    if not isinstance(root_val, dict):
        raise YamlParseError("GitHub Actions workflow root must be a YAML mapping")
    return root_val
