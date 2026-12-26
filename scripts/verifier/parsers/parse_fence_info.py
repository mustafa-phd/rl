"""Submodule `parse_fence_info` for `verifier.parsers`."""

from __future__ import annotations

import dataclasses
import pathlib
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple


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
