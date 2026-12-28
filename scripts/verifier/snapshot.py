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
    FENCE_OPEN_RE,
    ParsedMarkdownView,
    filter_entries_under,
    iter_rel_tails_under,
    match_glob_rel,
    parse_markdown_view,
)

TOMLDecodeError = tomllib.TOMLDecodeError

_SKIP_DIR_NAMES = frozenset({".git", "target", "__pycache__", ".pytest_cache"})
_CACHED_SUFFIXES = frozenset({".md", ".rs", ".sh", ".yml", ".yaml"})
_CACHED_FILENAMES = frozenset({"Cargo.toml", "مصادر.txt"})
_INTERNAL_DOC_FILES = frozenset({"AGENTS.md"})
_INTERNAL_DOC_DIRS = frozenset({".github", "scripts"})
_NON_NUMBERED_COURSE_TRACKS = frozenset({"principal-judgment"})
RUST_WORKSPACE_ROOTS: Tuple[str, ...] = ("examples", "exercises", "capstones")
RUST_POLICY_WORKSPACE_ROOTS: Tuple[str, ...] = (*RUST_WORKSPACE_ROOTS, "tools")


def iter_rust_workspace_roots(repo_root: pathlib.Path) -> Tuple[Tuple[str, pathlib.Path], ...]:
    """Return `(root_name, root_dir)` pairs for existing Rust workspace/capstone roots."""
    return tuple((ws, repo_root / ws) for ws in RUST_WORKSPACE_ROOTS if (repo_root / ws).is_dir())


def is_course_track_dir(dir_name: str) -> bool:
    """Return True if `dir_name` is a course track directory (`level-*` or `principal-judgment`)."""
    return dir_name.startswith("level-") or dir_name in _NON_NUMBERED_COURSE_TRACKS


def is_course_lesson_path(rel: pathlib.PurePath) -> bool:
    """Return True for two-part course lesson Markdown paths (`<track>/<lesson>.md`, excluding `README.md`)."""
    return len(rel.parts) == 2 and is_course_track_dir(rel.parts[0]) and rel.suffix == ".md" and rel.name != "README.md"


def is_course_track_readme(rel: pathlib.PurePath) -> bool:
    """Return True for a course track README (`<track>/README.md`)."""
    return len(rel.parts) == 2 and is_course_track_dir(rel.parts[0]) and rel.name == "README.md"


def is_numbered_level_lesson_path(rel: pathlib.PurePath) -> bool:
    """Return True for numbered linear-chain lesson paths (`level-*/*.md`, excluding `README.md`)."""
    return is_course_lesson_path(rel) and rel.parts[0] not in _NON_NUMBERED_COURSE_TRACKS


def is_extended_teaching_markdown_path(rel: pathlib.PurePath) -> bool:
    """Return True for course lessons plus teaching guides under `capstones/` and `principal-judgment/exercises/`."""
    if is_course_lesson_path(rel):
        return True
    if rel.suffix != ".md" or not rel.parts:
        return False
    return rel.parts[0] == "capstones" or (
        len(rel.parts) >= 3 and rel.parts[0] == "principal-judgment" and rel.parts[1] == "exercises"
    )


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
    _runtime_caches: Dict[str, Any] = dataclasses.field(
        default_factory=dict, repr=False, init=False
    )
    _rel_posix_cache: Dict[pathlib.Path, str] = dataclasses.field(
        default_factory=dict, repr=False, init=False
    )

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
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIR_NAMES)
            dir_p = pathlib.Path(dirpath)
            rel_dir = dir_p.relative_to(root)
            rel_dir_posix = "." if rel_dir == pathlib.Path(".") else rel_dir.as_posix()
            path_to_rel[dir_p] = rel_dir_posix
            if rel_dir_posix != ".":
                all_dir_rels.append(rel_dir_posix)
            for fname in sorted(filenames):
                full_p = dir_p / fname
                if not full_p.is_file():
                    continue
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
                    except UnicodeDecodeError:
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
        )

    def rel_posix(self, path: pathlib.Path) -> Optional[str]:
        """Return cached POSIX path relative to `repo_root`, or None if outside snapshot."""
        return self._rel_posix(path)

    def _rel_posix(self, path: pathlib.Path) -> Optional[str]:
        cached = self.path_to_rel.get(path)
        if cached is not None:
            return cached
        if path.is_absolute():
            path_str = str(path)
            if path_str == self._root_str:
                return "."
            if path_str.startswith(self._root_prefix):
                tail = path_str[len(self._root_prefix) :]
                if ".." not in tail.split(os.sep):
                    return tail.replace("\\", "/") if os.sep != "/" else tail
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

    def read_text(
        self,
        path: pathlib.Path,
        *,
        encoding: str = "utf-8",
        errors: str = "strict",
    ) -> str:
        rel = self._rel_posix(path)
        if rel is not None and encoding.lower().replace("_", "-") == "utf-8" and errors == "strict":
            cached = self.text_by_rel.get(rel)
            if cached is not None:
                return cached
        return path.read_text(encoding=encoding, errors=errors)

    def has_file(self, path: pathlib.Path) -> bool:
        rel = self._rel_posix(path)
        if rel is not None:
            return rel in self._all_files_set
        return path.is_file()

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
    ) -> ParsedMarkdownView:
        """Return lazily cached `ParsedMarkdownView` for `path` (and optional `text`)."""
        rel = self._rel_posix(path)
        if text is None:
            text = self.read_text(path)
        by_rel = self.get_cache("parsed_markdown")
        by_text = self.get_cache("parsed_markdown_by_text")
        if rel is not None and self.text_by_rel.get(rel) == text:
            view = by_rel.get(rel)
            if view is None:
                view = parse_markdown_view(rel, text)
                by_rel[rel] = view
                by_text[text] = view
            return view
        view = by_text.get(text)
        if view is None:
            view = parse_markdown_view(rel or path.as_posix(), text)
            by_text[text] = view
        return view

    def get_parsed_markdown_for_text(self, text: str) -> ParsedMarkdownView:
        """Return lazily cached `ParsedMarkdownView` keyed by raw Markdown `text`."""
        by_text = self.get_cache("parsed_markdown_by_text")
        view = by_text.get(text)
        if view is None:
            view = parse_markdown_view("", text)
            by_text[text] = view
        return view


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
        cached = snap.path_to_rel.get(path)
        if cached is not None:
            return cached
        cached = snap._rel_posix_cache.get(path)
        if cached is not None:
            return cached
        rel = snap._rel_posix(path)
        if rel is not None:
            snap._rel_posix_cache[path] = rel
            return rel
    return path.relative_to(repo_root).as_posix()


def get_parsed_markdown_view(path: pathlib.Path, text: Optional[str] = None) -> ParsedMarkdownView:
    """Return cached `ParsedMarkdownView` from the active snapshot, or parse once if standalone."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None:
        return snap.get_parsed_markdown(path, text)
    return parse_markdown_view(path.as_posix(), path.read_text(encoding="utf-8") if text is None else text)


def get_parsed_markdown_view_for_text(text: str) -> ParsedMarkdownView:
    """Return cached `ParsedMarkdownView` for raw Markdown `text` from the active snapshot."""
    snap = _ACTIVE_SNAPSHOT.get()
    return snap.get_parsed_markdown_for_text(text) if snap is not None else parse_markdown_view("", text)


def snapshot_read_text(path: pathlib.Path, *, encoding: str = "utf-8", errors: str = "strict") -> str:
    """Read text from the active `RepoSnapshot` if cached, falling back to disk for temp dirs."""
    snap = _ACTIVE_SNAPSHOT.get()
    return snap.read_text(path, encoding=encoding, errors=errors) if snap is not None else path.read_text(encoding=encoding, errors=errors)


def _walk_dir_filtered(
    dir_path: pathlib.Path, *, suffix: Optional[str] = None, name: Optional[str] = None,
    exclude_dirs: AbstractSet[str] = frozenset(), skip_hidden_dirs: bool = False,
) -> List[pathlib.Path]:
    """Fallback single-pass walk for isolated temporary directories outside an active snapshot."""
    if not dir_path.is_dir():
        return []
    found: List[pathlib.Path] = []
    skip_names = _SKIP_DIR_NAMES | exclude_dirs
    for dp, dnames, fnames in os.walk(dir_path):
        dnames[:] = sorted(d for d in dnames if d not in skip_names and not (skip_hidden_dirs and d.startswith(".")))
        base = pathlib.Path(dp)
        for fn in sorted(fnames):
            if (name is not None and fn != name) or (suffix is not None and not fn.endswith(suffix)):
                continue
            fp = base / fn
            if fp.is_file():
                found.append(fp)
    found.sort()
    return found


def _walk_dirs_filtered(dir_path: pathlib.Path) -> List[Tuple[str, pathlib.Path]]:
    """Fallback directory walk for isolated temporary directories outside an active snapshot."""
    if not dir_path.is_dir():
        return []
    found: List[Tuple[str, pathlib.Path]] = []
    for dp, dnames, _ in os.walk(dir_path):
        dnames[:] = sorted(d for d in dnames if d not in _SKIP_DIR_NAMES)
        base = pathlib.Path(dp)
        for d in dnames:
            sub = base / d
            found.append((sub.relative_to(dir_path).as_posix(), sub))
    found.sort()
    return found


def snapshot_glob_files(dir_path: pathlib.Path, pattern: str) -> List[pathlib.Path]:
    """Return sorted files under `dir_path` matching `pattern`, using the active snapshot when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None and snap._rel_posix(dir_path) is not None:
        return snap.glob_files(dir_path, pattern)
    return [p for p in _walk_dir_filtered(dir_path) if match_glob_rel(p.relative_to(dir_path).as_posix(), pattern)]


def snapshot_glob_dirs(dir_path: pathlib.Path, pattern: str) -> List[pathlib.Path]:
    """Return sorted subdirectories under `dir_path` matching `pattern`, using the active snapshot when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None and snap._rel_posix(dir_path) is not None:
        return snap.glob_dirs(dir_path, pattern)
    return [p for rel, p in _walk_dirs_filtered(dir_path) if match_glob_rel(rel, pattern)]


def snapshot_iter_files(
    dir_path: pathlib.Path, *, suffix: Optional[str] = None,
    exclude_dirs: AbstractSet[str] = frozenset(), skip_hidden_dirs: bool = False,
) -> List[pathlib.Path]:
    """Return sorted files under `dir_path` using the active snapshot when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None and snap._rel_posix(dir_path) is not None:
        return snap.iter_files(dir_path, suffix=suffix, exclude_dirs=exclude_dirs, skip_hidden_dirs=skip_hidden_dirs)
    return _walk_dir_filtered(dir_path, suffix=suffix, exclude_dirs=exclude_dirs, skip_hidden_dirs=skip_hidden_dirs)


def snapshot_iter_rs_files(dir_path: pathlib.Path) -> List[pathlib.Path]:
    """Return sorted `.rs` files under `dir_path` using the active `RepoSnapshot` when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None:
        rel = snap._rel_posix(dir_path)
        if rel is not None:
            return list(snap._rs_files_under_rel(rel))
    return _walk_dir_filtered(dir_path, suffix=".rs")


def snapshot_iter_manifests(dir_path: pathlib.Path) -> List[pathlib.Path]:
    """Return sorted `Cargo.toml` files under `dir_path` using the active `RepoSnapshot` when available."""
    snap = _ACTIVE_SNAPSHOT.get()
    if snap is not None:
        rel = snap._rel_posix(dir_path)
        if rel is not None:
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
