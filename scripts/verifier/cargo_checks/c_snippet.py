"""Syntax-check fenced `c` code blocks with `cc -fsyntax-only -Wall -Wextra -Werror`."""

from __future__ import annotations

import pathlib
import re
import subprocess
import tempfile
from typing import List, Sequence, Optional

from verifier.core import CodeBlock, LINK_RE, first_diagnostic_line
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_rel_posix, snapshot_resolve

_C_LINK_EXTS = (".c", ".h")


def _resolve_c_include_dirs(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
) -> List[pathlib.Path]:
    """Collect unique include directories referenced by `.c`/`.h` links in the Markdown file."""
    include_dirs: List[pathlib.Path] = []
    seen: set[pathlib.Path] = set()

    def _add_dir(candidate: pathlib.Path) -> None:
        resolved = snapshot_resolve(candidate)
        if snapshot_is_dir(resolved) and resolved not in seen:
            seen.add(resolved)
            include_dirs.append(resolved)

    for match in LINK_RE.finditer(text):
        raw_target = match.group(1).strip()
        if not raw_target or raw_target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        target_path = raw_target.split("#", 1)[0].split("?", 1)[0]
        if not target_path.endswith(_C_LINK_EXTS):
            continue
        candidate = snapshot_resolve(md_file.parent / target_path)
        if snapshot_is_file(candidate):
            _add_dir(candidate.parent)

    default_csrc = repo_root / "examples" / "level-07-unsafe-miri" / "csrc"
    if snapshot_is_dir(default_csrc):
        _add_dir(default_csrc)

    return include_dirs


def verify_fenced_c_blocks(
    md_file: pathlib.Path,
    text: str,
    blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    verbose: bool = False,
    rel_posix: Optional[str] = None,
) -> int:
    """Syntax-check all fenced `c` blocks in a Markdown file using `cc`.

    Returns the number of C blocks that passed syntax checking.
    """
    c_blocks = [
        b
        for b in blocks
        if b.info_tokens
        and b.info_tokens[0].lower() == "c"
        and "ignore" not in {t.lower() for t in b.info_tokens}
    ]
    if not c_blocks:
        return 0

    include_dirs = _resolve_c_include_dirs(md_file, text, repo_root)
    rel = (rel_posix or snapshot_rel_posix(md_file, repo_root))
    passed = 0

    with tempfile.TemporaryDirectory(prefix="rl_c_snippet_") as tmp:
        tmp_dir = pathlib.Path(tmp)
        for idx, block in enumerate(c_blocks):
            src_path = tmp_dir / f"snippet_{idx}.c"
            src_path.write_text(block.body, encoding="utf-8")
            cmd = ["cc", "-fsyntax-only", "-Wall", "-Wextra", "-Werror"]
            for inc in include_dirs:
                cmd.extend(["-I", str(inc)])
            cmd.append(str(src_path))
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            except (OSError, subprocess.TimeoutExpired) as exc:
                errors.append(
                    f"{rel}:{block.line_no}: c-snippet lint: failed to invoke `cc`: {exc}"
                )
                continue
            if res.returncode != 0:
                detail = first_diagnostic_line(res.stderr or res.stdout)
                errors.append(
                    f"{rel}:{block.line_no}: c-snippet lint: C syntax/warning check failed "
                    f"(`cc -fsyntax-only -Wall -Wextra -Werror`): {detail}"
                )
            else:
                passed += 1
                if verbose:
                    print(f"  [OK c:syntax] {rel}:{block.line_no}")

    return passed
