"""Immutable single-pass repository snapshot for scripts/verifier/.

Walks the repository once (pruning `.git`, `target`, and Python caches),
caches decoded UTF-8 text for Markdown lessons/READMEs, `Cargo.toml`
manifests, workflows, shell scripts, `مصادر.txt`, and `.rs` files, and
exposes indexed lookup helpers so check modules eliminate redundant
`.rglob(` and `.read_text(` I/O.
"""

from __future__ import annotations

import contextlib
import contextvars
import dataclasses
import os
import pathlib
import tomllib
from types import MappingProxyType
from typing import AbstractSet, Any, Callable, Dict, Iterator, List, Mapping, Optional, Tuple

from verifier.snapshot_helpers import (
    FENCE_OPEN_RE, ParsedMarkdownDoc, ParsedMarkdownView, SnapshotFile, SKIP_DIR_NAMES,
    build_dir_children, digest_text, filter_entries_under, is_course_lesson_path,
    is_course_track_dir, is_course_track_readme, is_extended_teaching_markdown_path,
    is_numbered_level_lesson_path, iter_rel_tails_under, match_glob_rel, parse_markdown_doc,
    walk_dir_filtered as _walk_dir_filtered, walk_dirs_filtered as _walk_dirs_filtered,
)

TOMLDecodeError = tomllib.TOMLDecodeError

_CACHED_SUFFIXES = frozenset({".md", ".rs", ".sh", ".yml", ".yaml"})
_CACHED_FILENAMES = frozenset({"Cargo.toml", "مصادر.txt"})
_INTERNAL_DOC_FILES = frozenset({"AGENTS.md"})
_INTERNAL_DOC_DIRS = frozenset({".github", "scripts"})
RUST_WORKSPACE_ROOTS: Tuple[str, ...] = ("examples", "exercises", "capstones")
RUST_POLICY_WORKSPACE_ROOTS: Tuple[str, ...] = (*RUST_WORKSPACE_ROOTS, "tools")


def iter_rust_workspace_roots(repo_root: pathlib.Path) -> Tuple[Tuple[str, pathlib.Path], ...]:
    """Return `(root_name, root_dir)` pairs for existing Rust workspace/capstone roots."""
    return tuple((ws, repo_root / ws) for ws in RUST_WORKSPACE_ROOTS if snapshot_is_dir(repo_root / ws))


def _is_cached_file(name: str) -> bool:
    if name in _CACHED_FILENAMES:
        return True
    dot = name.rfind(".")
    if dot == -1:
        return False
    return name[dot:].lower() in _CACHED_SUFFIXES


@dataclasses.dataclass(frozen=True, eq=False)
class RepoSnapshot:
    """Immutable single-pass snapshot of repository files and cached text."""

    repo_root: pathlib.Path
    resolved_root: pathlib.Path
    text_by_rel: Mapping[str, str]
    all_files_rel: Tuple[str, ...]
    all_dirs_rel: Tuple[str, ...]
    doc_files: Tuple[pathlib.Path, ...]
    lesson_files: Tuple[pathlib.Path, ...]
    policy_extra_files: Tuple[pathlib.Path, ...]
    rs_files: Tuple[pathlib.Path, ...]
    cargo_manifests: Tuple[pathlib.Path, ...]
    sh_files: Tuple[pathlib.Path, ...]
    workflow_files: Tuple[pathlib.Path, ...]
    md_files: Tuple[pathlib.Path, ...]
    _rs_entries: Tuple[Tuple[str, pathlib.Path], ...] = dataclasses.field(repr=False)
    _manifest_entries: Tuple[Tuple[str, pathlib.Path], ...] = dataclasses.field(repr=False)
    _sh_entries: Tuple[Tuple[str, pathlib.Path], ...] = dataclasses.field(repr=False)
    _md_entries: Tuple[Tuple[str, pathlib.Path], ...] = dataclasses.field(repr=False)
    path_to_rel: Mapping[pathlib.Path, str] = dataclasses.field(repr=False)
    _root_str: str = dataclasses.field(repr=False)
    _root_prefix: str = dataclasses.field(repr=False)
    _all_files_set: frozenset[str] = dataclasses.field(repr=False)
    _all_dirs_set: frozenset[str] = dataclasses.field(repr=False)
    _dir_children: Mapping[str, Tuple[pathlib.Path, ...]] = dataclasses.field(repr=False)
    _runtime_caches: Dict[str, Any] = dataclasses.field(default_factory=dict, repr=False, init=False)
    _rel_posix_cache: Dict[pathlib.Path, Optional[str]] = dataclasses.field(default_factory=dict, repr=False, init=False)

    def get_cache(self, name: str) -> Dict[Any, Any]:
        """Return a snapshot-scoped mutable dictionary for derived parse caches."""
        cache = self._runtime_caches.get(name)
        if cache is None:
            cache = {}
            self._runtime_caches[name] = cache
        return cache

    @classmethod
    def build(cls, repo_root: pathlib.Path) -> RepoSnapshot:
        """Walk `repo_root` once and cache all relevant repository files."""
        root = repo_root.resolve()
        text_map: Dict[str, str] = {}
        path_to_rel: Dict[pathlib.Path, str] = {root: "."}
        all_rels: List[str] = []
        all_dir_rels: List[str] = []
        rs_rels: List[str] = []
        manifest_rels: List[str] = []
        sh_rels: List[str] = []
        workflow_rels: List[str] = []
        md_rels: List[str] = []

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_NAMES)
            dir_p = pathlib.Path(dirpath)
            rel_dir = dir_p.relative_to(root)
            rel_dir_posix = "." if rel_dir == pathlib.Path(".") else rel_dir.as_posix()
            path_to_rel[dir_p] = rel_dir_posix
            if rel_dir_posix != ".":
                all_dir_rels.append(rel_dir_posix)
            for fname in sorted(filenames):
                full_p = dir_p / fname
                rel_p = rel_dir / fname if rel_dir != pathlib.Path(".") else pathlib.Path(fname)
                rel_posix = rel_p.as_posix()
                path_to_rel[full_p] = rel_posix
                all_rels.append(rel_posix)

                suffix_lower = full_p.suffix.lower()
                if fname == "Cargo.toml":
                    manifest_rels.append(rel_posix)
                elif suffix_lower == ".rs":
                    rs_rels.append(rel_posix)
                elif suffix_lower == ".sh":
                    sh_rels.append(rel_posix)
                elif suffix_lower == ".md":
                    md_rels.append(rel_posix)
                elif (
                    suffix_lower in (".yml", ".yaml")
                    and len(rel_p.parts) == 3
                    and rel_p.parts[0] == ".github"
                    and rel_p.parts[1] == "workflows"
                ):
                    workflow_rels.append(rel_posix)

                if _is_cached_file(fname):
                    try:
                        text_map[rel_posix] = full_p.read_text(encoding="utf-8")
                    except (UnicodeDecodeError, OSError):
                        pass

        all_rels.sort()
        all_dir_rels.sort()
        rs_rels.sort()
        manifest_rels.sort()
        sh_rels.sort()
        workflow_rels.sort()
        md_rels.sort()

        doc_files: List[pathlib.Path] = []
        lesson_files: List[pathlib.Path] = []

        for rel_posix in md_rels:
            parts = rel_posix.split("/")
            if (
                len(parts) == 2
                and is_course_track_dir(parts[0])
                and parts[1] != "README.md"
            ):
                lesson_files.append(root / rel_posix)
                continue
            if rel_posix in _INTERNAL_DOC_FILES or parts[0] in _INTERNAL_DOC_DIRS:
                continue
            doc_files.append(root / rel_posix)

        policy_extra: List[pathlib.Path] = []
        if "مصادر.txt" in text_map or "مصادر.txt" in all_rels:
            policy_extra.append(root / "مصادر.txt")
        policy_extra.extend(root / r for r in manifest_rels)
        for prefix in tuple(f"{r}/" for r in RUST_POLICY_WORKSPACE_ROOTS):
            policy_extra.extend(root / r for r in rs_rels if r.startswith(prefix))
        policy_extra.extend(root / r for r in sh_rels)
        policy_extra.extend(root / r for r in workflow_rels)

        rs_entries = tuple((r, root / r) for r in rs_rels)
        manifest_entries = tuple((r, root / r) for r in manifest_rels)
        sh_entries = tuple((r, root / r) for r in sh_rels)
        md_entries = tuple((r, root / r) for r in md_rels)

        root_str = str(root)
        root_prefix = root_str if root_str.endswith(os.sep) else root_str + os.sep

        return cls(
            repo_root=root, resolved_root=root,
            text_by_rel=MappingProxyType(text_map),
            all_files_rel=tuple(all_rels), all_dirs_rel=tuple(all_dir_rels),
            doc_files=tuple(doc_files), lesson_files=tuple(lesson_files),
            policy_extra_files=tuple(policy_extra),
            rs_files=tuple(p for _, p in rs_entries),
            cargo_manifests=tuple(p for _, p in manifest_entries),
            sh_files=tuple(p for _, p in sh_entries),
            workflow_files=tuple(root / r for r in workflow_rels),
            md_files=tuple(p for _, p in md_entries),
            _rs_entries=rs_entries, _manifest_entries=manifest_entries,
            _sh_entries=sh_entries, _md_entries=md_entries,
            path_to_rel=MappingProxyType(path_to_rel),
            _root_str=root_str, _root_prefix=root_prefix,
            _all_files_set=frozenset(all_rels),
            _all_dirs_set=frozenset((".", *all_dir_rels)),
            _dir_children=MappingProxyType(build_dir_children(root, all_rels, all_dir_rels)),
        )

    def rel_posix(self, path: pathlib.Path) -> Optional[str]:
        """Return cached POSIX path relative to `repo_root`, or None if outside snapshot."""
        return self._rel_posix(path)

    def _rel_posix(self, path: pathlib.Path) -> Optional[str]:
        cached = self.path_to_rel.get(path)
        if cached is not None:
            return cached
        if path in self._rel_posix_cache:
            return self._rel_posix_cache[path]
        result = self._compute_rel_posix(path)
        self._rel_posix_cache[path] = result
        return result

    def _compute_rel_posix(self, path: pathlib.Path) -> Optional[str]:
        if path.is_absolute():
            path_str = str(path)
            if path_str == self._root_str:
                return "."
            if path_str.startswith(self._root_prefix):
                tail = path_str[len(self._root_prefix) :]
                if ".." not in tail.split(os.sep):
                    return tail.replace("\\", "/") if os.sep != "/" else tail
                norm = os.path.normpath(path_str)
                if norm == self._root_str:
                    return "."
                if norm.startswith(self._root_prefix):
                    ntail = norm[len(self._root_prefix) :]
                    return ntail.replace("\\", "/") if os.sep != "/" else ntail
        try:
            resolved = path.resolve()
        except OSError:
            return None
        cached = self.path_to_rel.get(resolved)
        if cached is not None:
            return cached
        res_str = str(resolved)
        if res_str == self._root_str:
            return "."
        if res_str.startswith(self._root_prefix):
            tail = res_str[len(self._root_prefix) :]
            return tail.replace("\\", "/") if os.sep != "/" else tail
        if os.name != "nt":
            return None
        try:
            return resolved.relative_to(self.repo_root).as_posix()
        except ValueError:
            return None

    def read_text(self, path: pathlib.Path, *, encoding: str = "utf-8", errors: str = "strict") -> str:
        rel = self._rel_posix(path)
        if rel is not None and encoding.lower().replace("_", "-") == "utf-8" and errors == "strict":
            cached = self.text_by_rel.get(rel)
            if cached is not None:
                return cached
        return path.read_text(encoding=encoding, errors=errors)

    def has_file(self, path: pathlib.Path) -> bool:
        rel = self._rel_posix(path)
        if rel in self._all_files_set:
            return True
        return path.is_file() if (rel is None or any(p in SKIP_DIR_NAMES for p in rel.split("/"))) else False

    def is_file(self, path: pathlib.Path) -> bool:
        return self.has_file(path)

    def is_dir(self, path: pathlib.Path) -> bool:
        rel = self._rel_posix(path)
        if rel in self._all_dirs_set:
            return True
        return path.is_dir() if (rel is None or any(p in SKIP_DIR_NAMES for p in rel.split("/"))) else False

    def exists(self, path: pathlib.Path) -> bool:
        rel = self._rel_posix(path)
        if rel in self._all_files_set or rel in self._all_dirs_set:
            return True
        return path.exists() if (rel is None or any(p in SKIP_DIR_NAMES for p in rel.split("/"))) else False

    def iterdir(self, path: pathlib.Path) -> Tuple[pathlib.Path, ...]:
        rel = self._rel_posix(path)
        if rel is not None and not any(p in SKIP_DIR_NAMES for p in rel.split("/")):
            return self._dir_children.get(rel, ())
        return tuple(sorted(path.iterdir())) if path.is_dir() else ()

    def resolve(self, path: pathlib.Path) -> pathlib.Path:
        rel = self._rel_posix(path)
        return (self.resolved_root if rel == "." else self.resolved_root / rel) if rel is not None else path.resolve()

    def _rs_files_under_rel(self, rel: str) -> Tuple[pathlib.Path, ...]:
        return filter_entries_under(self._rs_entries, self.rs_files, rel)

    def _manifests_under_rel(self, rel: str) -> Tuple[pathlib.Path, ...]:
        return filter_entries_under(self._manifest_entries, self.cargo_manifests, rel)

    def rs_files_under(self, dir_path: pathlib.Path) -> Tuple[pathlib.Path, ...]:
        rel = self._rel_posix(dir_path)
        return self._rs_files_under_rel(rel) if rel is not None else ()

    def manifests_under(self, dir_path: pathlib.Path) -> Tuple[pathlib.Path, ...]:
        rel = self._rel_posix(dir_path)
        return self._manifests_under_rel(rel) if rel is not None else ()

    def sh_files_under(self, dir_path: pathlib.Path) -> Tuple[pathlib.Path, ...]:
        rel = self._rel_posix(dir_path)
        return filter_entries_under(self._sh_entries, self.sh_files, rel) if rel is not None else ()

    def md_files_under(self, dir_path: pathlib.Path) -> Tuple[pathlib.Path, ...]:
        rel = self._rel_posix(dir_path)
        return filter_entries_under(self._md_entries, self.md_files, rel) if rel is not None else ()

    def glob_files(self, dir_path: pathlib.Path, pattern: str) -> List[pathlib.Path]:
        rel = self._rel_posix(dir_path)
        if rel is None:
            return []
        return [p for tail, p in iter_rel_tails_under(self.all_files_rel, self.repo_root, rel) if match_glob_rel(tail, pattern)]

    def glob_dirs(self, dir_path: pathlib.Path, pattern: str) -> List[pathlib.Path]:
        rel = self._rel_posix(dir_path)
        if rel is None:
            return []
        return [p for tail, p in iter_rel_tails_under(self.all_dirs_rel, self.repo_root, rel) if match_glob_rel(tail, pattern)]

    def iter_files(
        self, dir_path: pathlib.Path, *, suffix: Optional[str] = None,
        exclude_dirs: AbstractSet[str] = frozenset(), skip_hidden_dirs: bool = False,
    ) -> List[pathlib.Path]:
        rel = self._rel_posix(dir_path)
        if rel is None:
            return []
        out: List[pathlib.Path] = []
        for tail, p in iter_rel_tails_under(self.all_files_rel, self.repo_root, rel):
            if suffix is not None and not tail.endswith(suffix):
                continue
            if exclude_dirs or skip_hidden_dirs:
                dir_parts = tail.split("/")[:-1]
                if any((d in exclude_dirs) or (skip_hidden_dirs and d.startswith(".")) for d in dir_parts):
                    continue
            out.append(p)
        return out

    def get_parsed_markdown(
        self, path: pathlib.Path, text: Optional[str] = None
    ) -> ParsedMarkdownDoc:
        """Return lazily cached `ParsedMarkdownDoc` keyed by `rel_posix`, `text`, or SHA-256 digest."""
        rel = self._rel_posix(path)
        if text is None:
            text = self.read_text(path)
        by_rel, by_text, by_digest = (
            self.get_cache("parsed_markdown"),
            self.get_cache("parsed_markdown_by_text"),
            self.get_cache("parsed_markdown_by_digest"),
        )
        if rel is not None and self.text_by_rel.get(rel) == text:
            doc = by_rel.get(rel)
            if doc is None:
                doc = parse_markdown_doc(rel, text, file_path=path)
                by_rel[rel] = by_text[text] = by_digest[digest_text(text)] = doc
            return doc.with_path(path, rel)
        if (doc := by_text.get(text)) is None:
            key = digest_text(text)
            if (doc := by_digest.get(key)) is None:
                doc = parse_markdown_doc(rel or path.as_posix(), text, file_path=path)
                by_digest[key] = doc
            by_text[text] = doc
        return doc.with_path(path, rel or path.as_posix())

    def get_parsed_markdown_for_text(self, text: str) -> ParsedMarkdownDoc:
        """Return lazily cached `ParsedMarkdownDoc` keyed by `text` (falling back to SHA-256 digest)."""
        by_text = self.get_cache("parsed_markdown_by_text")
        if (doc := by_text.get(text)) is not None:
            return doc
        by_digest = self.get_cache("parsed_markdown_by_digest")
        key = digest_text(text)
        if (doc := by_digest.get(key)) is None:
            doc = parse_markdown_doc("", text)
            by_digest[key] = doc
        by_text[text] = doc
        return doc


_ACTIVE_SNAPSHOT: contextvars.ContextVar[Optional[RepoSnapshot]] = contextvars.ContextVar(
    "verify_course_active_snapshot", default=None
)
_SNAPSHOT_CLOSE_HOOKS: List[Callable[[RepoSnapshot], None]] = []


def register_snapshot_close_hook(hook: Callable[[RepoSnapshot], None]) -> None:
    """Register a teardown callback invoked when `use_snapshot` exits for a snapshot."""
    if hook not in _SNAPSHOT_CLOSE_HOOKS:
        _SNAPSHOT_CLOSE_HOOKS.append(hook)


@contextlib.contextmanager
def use_snapshot(snapshot: RepoSnapshot) -> Iterator[RepoSnapshot]:
    """Install `snapshot` as the active context-local repository snapshot."""
    token = _ACTIVE_SNAPSHOT.set(snapshot)
    try:
        yield snapshot
    finally:
        _ACTIVE_SNAPSHOT.reset(token)
        if _ACTIVE_SNAPSHOT.get() is not snapshot:
            for hook in list(_SNAPSHOT_CLOSE_HOOKS):
                hook(snapshot)


def get_active_snapshot(repo_root: Optional[pathlib.Path] = None) -> Optional[RepoSnapshot]:
    """Return the active snapshot if it matches `repo_root` (or if `repo_root` is None)."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is None:
        return None
    if repo_root is not None:
        if repo_root == snap.resolved_root:
            return snap
        root_matches = snap.get_cache("root_matches")
        matched = root_matches.get(repo_root)
        if matched is not None:
            return snap if matched else None
        try:
            is_match = repo_root.resolve() == snap.resolved_root
        except OSError:
            is_match = False
        root_matches[repo_root] = is_match
        if not is_match:
            return None
    return snap


def snapshot_resolved_root(repo_root: pathlib.Path) -> pathlib.Path:
    """Return `repo_root.resolve()`, reusing `RepoSnapshot.resolved_root` when active."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None and repo_root == snap.resolved_root:
        return snap.resolved_root
    return repo_root.resolve()


def snapshot_rel_posix(path: pathlib.Path, repo_root: pathlib.Path) -> str:
    """Return POSIX path of `path` relative to `repo_root`, reusing `RepoSnapshot.path_to_rel`."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None and (
        repo_root == snap.resolved_root
        or snap.get_cache("root_matches").get(repo_root) is True
        or get_active_snapshot(repo_root) is snap
    ):
        rel = snap._rel_posix(path)
        if rel is not None:
            return rel
    return path.relative_to(repo_root).as_posix()


def get_parsed_markdown_doc(path: pathlib.Path, text: Optional[str] = None) -> ParsedMarkdownDoc:
    """Return cached `ParsedMarkdownDoc` from the active snapshot, or parse once if standalone."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None:
        return snap.get_parsed_markdown(path, text)
    return parse_markdown_doc("", path.read_text(encoding="utf-8") if text is None else text, file_path=path)


def get_parsed_markdown_view(path: pathlib.Path, text: Optional[str] = None) -> ParsedMarkdownDoc:
    """Backward-compatible alias for `get_parsed_markdown_doc`."""
    return get_parsed_markdown_doc(path, text)


def get_parsed_markdown_view_for_text(text: str) -> ParsedMarkdownDoc:
    """Return cached `ParsedMarkdownDoc` for raw Markdown `text` from the active snapshot."""
    snap = _ACTIVE_SNAPSHOT.get()
    return snap.get_parsed_markdown_for_text(text) if snap is not None else parse_markdown_doc("", text)


def snapshot_read_text(path: pathlib.Path, *, encoding: str = "utf-8", errors: str = "strict") -> str:
    """Read text from the active `RepoSnapshot` if cached, falling back to disk for temp dirs."""
    snap = _ACTIVE_SNAPSHOT.get()
    return snap.read_text(path, encoding=encoding, errors=errors) if snap is not None else path.read_text(encoding=encoding, errors=errors)


def snapshot_is_file(path: pathlib.Path) -> bool:
    """Return True if `path` is a file, using the active `RepoSnapshot` index when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    return snap.is_file(path) if snap is not None else path.is_file()

def snapshot_is_dir(path: pathlib.Path) -> bool:
    """Return True if `path` is a directory, using the active `RepoSnapshot` index when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    return snap.is_dir(path) if snap is not None else path.is_dir()

def snapshot_exists(path: pathlib.Path) -> bool:
    """Return True if `path` exists, using the active `RepoSnapshot` index when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    return snap.exists(path) if snap is not None else path.exists()

def snapshot_iterdir(path: pathlib.Path) -> List[pathlib.Path]:
    """Return sorted direct children of `path`, using the active `RepoSnapshot` index when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None:
        return list(snap.iterdir(path))
    return sorted(path.iterdir()) if path.is_dir() else []

def snapshot_resolve(path: pathlib.Path) -> pathlib.Path:
    """Resolve `path` against the active `RepoSnapshot` without stat syscalls when inside snapshot."""
    snap = _ACTIVE_SNAPSHOT.get()
    return snap.resolve(path) if snap is not None else path.resolve()

def _has_skipped_dir(rel: str) -> bool:
    return any(p in SKIP_DIR_NAMES for p in rel.split("/"))

def snapshot_glob_files(dir_path: pathlib.Path, pattern: str) -> List[pathlib.Path]:
    """Return sorted files under `dir_path` matching `pattern`, using the active snapshot when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None and (rel := snap._rel_posix(dir_path)) is not None and not _has_skipped_dir(rel):
        return snap.glob_files(dir_path, pattern)
    return [p for p in _walk_dir_filtered(dir_path) if match_glob_rel(p.relative_to(dir_path).as_posix(), pattern)]

def snapshot_glob_dirs(dir_path: pathlib.Path, pattern: str) -> List[pathlib.Path]:
    """Return sorted subdirectories under `dir_path` matching `pattern`, using the active snapshot when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None and (rel := snap._rel_posix(dir_path)) is not None and not _has_skipped_dir(rel):
        return snap.glob_dirs(dir_path, pattern)
    return [p for rel, p in _walk_dirs_filtered(dir_path) if match_glob_rel(rel, pattern)]

def snapshot_iter_files(
    dir_path: pathlib.Path, *, suffix: Optional[str] = None,
    exclude_dirs: AbstractSet[str] = frozenset(), skip_hidden_dirs: bool = False,
) -> List[pathlib.Path]:
    """Return sorted files under `dir_path` using the active snapshot when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None and (rel := snap._rel_posix(dir_path)) is not None and not _has_skipped_dir(rel):
        return snap.iter_files(dir_path, suffix=suffix, exclude_dirs=exclude_dirs, skip_hidden_dirs=skip_hidden_dirs)
    return _walk_dir_filtered(dir_path, suffix=suffix, exclude_dirs=exclude_dirs, skip_hidden_dirs=skip_hidden_dirs)

def snapshot_iter_rs_files(dir_path: pathlib.Path) -> List[pathlib.Path]:
    """Return sorted `.rs` files under `dir_path` using the active `RepoSnapshot` when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None and (rel := snap._rel_posix(dir_path)) is not None and not _has_skipped_dir(rel):
        return list(snap._rs_files_under_rel(rel))
    return _walk_dir_filtered(dir_path, suffix=".rs")


def snapshot_iter_rs_entries(dir_path: pathlib.Path, base_root: Optional[pathlib.Path]) -> List[Tuple[str, pathlib.Path]]:
    """Return sorted `(rel_posix, path)` pairs for `.rs` files under `dir_path` relative to `base_root`."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None and base_root is not None:
        dir_rel = snap._rel_posix(dir_path)
        base_rel = snap._rel_posix(base_root)
        if dir_rel is not None and base_rel is not None and not _has_skipped_dir(dir_rel):
            if not dir_rel or dir_rel == ".":
                entries = list(snap._rs_entries)
            else:
                slash = dir_rel + "/"
                entries = [(r, p) for r, p in snap._rs_entries if r == dir_rel or r.startswith(slash)]
            if not base_rel or base_rel == ".":
                return entries
            prefix = base_rel + "/"
            plen = len(prefix)
            return [(r[plen:] if r.startswith(prefix) else r, p) for r, p in entries]
    if base_root is None:
        return [(p.as_posix(), p) for p in snapshot_iter_rs_files(dir_path)]
    return [(p.relative_to(base_root).as_posix(), p) for p in _walk_dir_filtered(dir_path, suffix=".rs")]


def snapshot_iter_manifests(dir_path: pathlib.Path) -> List[pathlib.Path]:
    """Return sorted `Cargo.toml` files under `dir_path` using the active `RepoSnapshot` when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None:
        rel = snap._rel_posix(dir_path)
        if rel is not None and not _has_skipped_dir(rel):
            return list(snap._manifests_under_rel(rel))
    return _walk_dir_filtered(dir_path, name="Cargo.toml")


def load_toml_text(text: str) -> Dict[str, Any]:
    """Parse an inline TOML snippet using stdlib `tomllib`."""
    return tomllib.loads(text)


def load_manifest(path: pathlib.Path) -> Dict[str, Any]:
    """Load and parse a TOML manifest (`Cargo.toml` / `Cargo.lock`) with per-snapshot caching."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None:
        rel = snap._rel_posix(path)
        if rel is not None:
            cache = snap.get_cache("manifests")
            if rel in cache:
                cached = cache[rel]
                if isinstance(cached, BaseException):
                    raise cached
                return cached
            try:
                parsed = tomllib.loads(snap.read_text(path))
            except (tomllib.TOMLDecodeError, OSError) as exc:
                cache[rel] = exc
                raise
            cache[rel] = parsed
            return parsed
    return tomllib.loads(snapshot_read_text(path))
