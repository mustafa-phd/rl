"""Submodule `cargo_workspace_resolver` for `verifier.parsers`."""

from __future__ import annotations

import pathlib
from verifier.snapshot import TOMLDecodeError, get_active_snapshot, load_manifest, snapshot_glob_dirs, snapshot_is_file, snapshot_rel_posix, snapshot_resolve
import re
from typing import Dict, List, Optional, Tuple

from .parse_fence_info import CargoWorkspaceContext


def get_shared_workspace_resolver(
    repo_root: Optional[pathlib.Path] = None,
) -> CargoWorkspaceResolver:
    """Return a CargoWorkspaceResolver shared across the active RepoSnapshot."""
    snap = get_active_snapshot()
    if snap is not None:
        resolved_root = snapshot_resolve(repo_root) if repo_root is not None else snap.resolved_root
        cache = snap.get_cache("workspace_resolver")
        resolver = cache.get(resolved_root)
        if resolver is None:
            resolver = CargoWorkspaceResolver(resolved_root)
            cache[resolved_root] = resolver
        return resolver
    return CargoWorkspaceResolver(repo_root)


class CargoWorkspaceResolver:
    """Cached Cargo workspace & local dependency resolver supporting cross-workspace boundaries."""

    def __init__(self, repo_root: Optional[pathlib.Path] = None) -> None:
        self.repo_root = snapshot_resolve(repo_root) if repo_root is not None else None
        self._dir_to_ws_manifest: Dict[pathlib.Path, Optional[pathlib.Path]] = {}
        self._ws_cache: Dict[pathlib.Path, CargoWorkspaceContext] = {}
        self._empty_ctx = CargoWorkspaceContext(
            workspace_root=None,
            workspace_deps={},
            member_manifests={},
        )

    def find_workspace_manifest(self, manifest_path: pathlib.Path) -> Optional[pathlib.Path]:
        """Walk up from `manifest_path` to find the enclosing `[workspace]` Cargo.toml."""
        cur = snapshot_resolve(manifest_path).parent
        visited_dirs: List[pathlib.Path] = []
        found: Optional[pathlib.Path] = None

        while True:
            if cur in self._dir_to_ws_manifest:
                found = self._dir_to_ws_manifest[cur]
                break
            visited_dirs.append(cur)
            candidate = cur / "Cargo.toml"
            if snapshot_is_file(candidate):
                try:
                    data = load_manifest(candidate)
                except (TOMLDecodeError, OSError):
                    data = {}
                if isinstance(data.get("workspace"), dict):
                    found = snapshot_resolve(candidate)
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
            ws_data = load_manifest(ws_manifest)
        except (TOMLDecodeError, OSError):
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
                    candidate_dirs = snapshot_glob_dirs(ws_root, entry)
                else:
                    candidate_dirs = [ws_root / entry]
                for member_dir in candidate_dirs:
                    member_manifest = snapshot_resolve(member_dir / "Cargo.toml")
                    if not snapshot_is_file(member_manifest):
                        continue
                    rel_member = snapshot_rel_posix(member_dir, ws_root)
                    member_manifests[rel_member] = member_manifest
                    pkg_name = member_dir.name
                    try:
                        mdata = load_manifest(member_manifest)
                        pkg = mdata.get("package")
                        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                            pkg_name = pkg["name"]
                    except (TOMLDecodeError, OSError):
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
        include_build: bool = True,
        include_cfg_targets: bool = True,
    ) -> List[dict]:
        """Collect all Cargo dependency tables from a parsed manifest dict."""
        sections_list: List[str] = ["dependencies"]
        if include_dev:
            sections_list.append("dev-dependencies")
        if include_build:
            sections_list.append("build-dependencies")
        sections: Tuple[str, ...] = tuple(sections_list)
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
        resolved_manifest = snapshot_resolve(manifest_path)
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
                    snapshot_resolve(ws_ctx.workspace_root / matched_ws_spec["path"] / "Cargo.toml"),
                    matched_ws_spec,
                )
            if (
                matched_ws_spec is None
                and lookup_name in ws_ctx.member_manifests
            ):
                return snapshot_resolve(ws_ctx.member_manifests[lookup_name]), None
            return None, matched_ws_spec

        if (
            isinstance(spec, dict)
            and isinstance(spec.get("path"), str)
            and not any(k in spec for k in ("version", "git", "registry"))
        ):
            return snapshot_resolve(resolved_manifest.parent / spec["path"] / "Cargo.toml"), None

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
