"""Submodule `compile_fail_doctest` for `verifier.core`."""

from __future__ import annotations

import dataclasses
import pathlib
import re
from typing import List, Tuple
from verifier.snapshot import RepoSnapshot, get_active_snapshot


DOCTEST_CRATE_ATTR_RE = re.compile(r"^\s*#!\[")


UNCODED_COMPILE_FAIL_MARKER_RE = re.compile(
    r"^(?:<!--\s*)?verify:\s*uncoded-compile-fail(?:\s*-->)?$",
    re.IGNORECASE,
)


@dataclasses.dataclass(frozen=True)
class CompileFailDoctest:
    file_path: pathlib.Path
    line_no: int
    expected_codes: Tuple[str, ...]
    body: str
    allow_uncoded: bool = False


def collect_markdown_files(repo_root: pathlib.Path) -> Tuple[List[pathlib.Path], List[pathlib.Path]]:
    snap = get_active_snapshot(repo_root)
    if snap is not None:
        return list(snap.doc_files), list(snap.lesson_files)
    snap = RepoSnapshot.build(repo_root)
    return list(snap.doc_files), list(snap.lesson_files)


def collect_policy_extra_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    snap = get_active_snapshot(repo_root)
    if snap is not None:
        return list(snap.policy_extra_files)
    snap = RepoSnapshot.build(repo_root)
    return list(snap.policy_extra_files)
