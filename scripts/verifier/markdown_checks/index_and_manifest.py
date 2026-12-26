"""Submodule `index_and_manifest` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
import sys
import urllib.parse
from typing import Dict, List, Optional, Sequence, Set
from verifier.core import _parse_workspace_members, strip_fenced_blocks_for_links
from verifier.parsers import extract_markdown_http_link_urls
from verifier.snapshot import snapshot_read_text


_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]


if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))


def _verify_workspace_manifest_parity(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Verify examples/exercises Cargo.toml workspace members against disk crates and READMEs."""
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        manifest = ws_dir / "Cargo.toml"
        members = _parse_workspace_members(manifest)
        if members is None:
            continue
        manifest_rel = f"{ws_name}/Cargo.toml"
        member_set = set(members)

        for member in members:
            member_manifest = ws_dir / member / "Cargo.toml"
            if not member_manifest.is_file():
                errors.append(
                    f"{manifest_rel}: manifest-parity lint: workspace member '{member}' "
                    f"is missing '{ws_name}/{member}/Cargo.toml'"
                )

        disk_crates = [
            child.name
            for child in sorted(ws_dir.iterdir())
            if child.is_dir()
            and child.name not in ("target", ".git")
            and (child / "Cargo.toml").is_file()
        ]
        for crate_name in disk_crates:
            if crate_name not in member_set:
                errors.append(
                    f"{manifest_rel}: manifest-parity lint: crate directory '{ws_name}/{crate_name}' "
                    "is not listed in [workspace] members"
                )

        ws_readme = ws_dir / "README.md"
        if ws_readme.is_file():
            ws_readme_rel = f"{ws_name}/README.md"
            ws_readme_text = snapshot_read_text(ws_readme)
            if ws_name == "examples":
                from verifier.cargo_checks import INTERNAL_VERIFIER_HARNESS_CRATES

                readme_members = [
                    member
                    for member in members
                    if member.strip().rstrip("/") not in INTERNAL_VERIFIER_HARNESS_CRATES
                ]
            else:
                readme_members = members
            for member in readme_members:
                if not re.search(rf"\b{re.escape(member)}\b", ws_readme_text):
                    errors.append(
                        f"{ws_readme_rel}: index-parity lint: workspace member '{member}' "
                        f"from {manifest_rel} is not listed in {ws_readme_rel}"
                    )
            count_m = re.search(
                r"(?:الحزم\s+الـ\s*(\d+)|\((\d+)\s+حزم(?:ة|)\))",
                ws_readme_text,
            )
            if count_m:
                declared_crates = int(count_m.group(1) or count_m.group(2))
                if declared_crates != len(readme_members):
                    errors.append(
                        f"{ws_readme_rel}: index-parity lint: declared crate count ({declared_crates}) "
                        f"does not match [workspace] members in {manifest_rel} ({len(readme_members)})"
                    )


def _verify_sources_file_parity(
    repo_root: pathlib.Path,
    level_dirs: Sequence[pathlib.Path],
    all_lessons: Sequence[pathlib.Path],
    errors: List[str],
) -> None:
    """Verify مصادر.txt header counts and level headings against disk level-* dirs."""
    sources_file = repo_root / "مصادر.txt"
    if not all_lessons or not sources_file.is_file():
        return
    sources_text = snapshot_read_text(sources_file)
    first_line = sources_text.splitlines()[0] if sources_text.splitlines() else ""
    header_m = re.search(
        r"\((\d+)\s+مستو(?:ى|يان|يين|يات)\s*[—–-]\s*(\d+)\s+(?:درسًا|دروس|درس)\)",
        first_line,
    )
    if not header_m:
        errors.append(
            "مصادر.txt:1: index-parity lint: header is missing '(N مستوى — M درسًا)' level/lesson summary"
        )
    else:
        declared_levels = int(header_m.group(1))
        declared_lessons = int(header_m.group(2))
        if declared_levels != len(level_dirs):
            errors.append(
                f"مصادر.txt:1: index-parity lint: declared level count ({declared_levels}) "
                f"does not match level-* directories on disk ({len(level_dirs)})"
            )
        if declared_lessons != len(all_lessons):
            errors.append(
                f"مصادر.txt:1: index-parity lint: declared lesson count ({declared_lessons}) "
                f"does not match lessons on disk ({len(all_lessons)})"
            )

    expected_level_nums: List[int] = []
    for ldir in level_dirs:
        lm = re.match(r"^level-(\d+)(?:-|$)", ldir.name)
        if lm:
            expected_level_nums.append(int(lm.group(1)))
    found_level_nums: List[int] = []
    seen_level_nums: Set[int] = set()
    for line_no, sline in enumerate(sources_text.splitlines(), start=1):
        hm = re.match(r"^##\s+المستوى\s+(\d+)\s*:", sline.strip())
        if not hm:
            continue
        lvl_num = int(hm.group(1))
        if lvl_num in seen_level_nums:
            errors.append(
                f"مصادر.txt:{line_no}: index-parity lint: duplicate heading for '## المستوى {lvl_num}:'"
            )
        seen_level_nums.add(lvl_num)
        found_level_nums.append(lvl_num)

    expected_set = set(expected_level_nums)
    for lvl_num in expected_level_nums:
        if lvl_num not in seen_level_nums:
            errors.append(
                f"مصادر.txt: index-parity lint: missing level heading '## المستوى {lvl_num}:'"
            )
    for lvl_num in found_level_nums:
        if lvl_num not in expected_set:
            errors.append(
                f"مصادر.txt: index-parity lint: unexpected level heading '## المستوى {lvl_num}:' "
                "has no matching level-* directory on disk"
            )


def verify_index_and_manifest_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify disk lessons and workspace crates match README indexes and Cargo manifests."""
    level_dirs = [
        d for d in sorted(repo_root.glob("level-*")) if d.is_dir()
    ]
    all_lessons: List[pathlib.Path] = []
    lessons_by_level: Dict[pathlib.Path, List[pathlib.Path]] = {}
    for ldir in level_dirs:
        lvl_lessons = [
            p for p in sorted(ldir.glob("*.md")) if p.is_file() and p.name != "README.md"
        ]
        lessons_by_level[ldir] = lvl_lessons
        all_lessons.extend(lvl_lessons)

    root_readme = repo_root / "README.md"
    if all_lessons and root_readme.is_file():
        root_text = snapshot_read_text(root_readme)
        for lesson in all_lessons:
            rel_posix = lesson.relative_to(repo_root).as_posix()
            if rel_posix not in root_text:
                errors.append(
                    f"README.md: index-parity lint: missing link to lesson '{rel_posix}'"
                )
        for m in re.finditer(r"(\d+)\s+درسًا", root_text):
            declared = int(m.group(1))
            if declared != len(all_lessons):
                errors.append(
                    f"README.md: index-parity lint: declared lesson count ({declared}) "
                    f"does not match lessons on disk ({len(all_lessons)})"
                )
                break

    for ldir, lvl_lessons in lessons_by_level.items():
        level_readme = ldir / "README.md"
        if not lvl_lessons or not level_readme.is_file():
            continue
        lvl_rel = level_readme.relative_to(repo_root).as_posix()
        lvl_text = snapshot_read_text(level_readme)
        for lesson in lvl_lessons:
            if lesson.name not in lvl_text:
                errors.append(
                    f"{lvl_rel}: index-parity lint: missing link to lesson '{lesson.name}'"
                )
        heading_m = re.search(
            r"^##\s+المنهج المرتّب\s*\((\d+)\s+(?:دروس|درسًا|درس)\)",
            lvl_text,
            re.M,
        )
        if heading_m:
            declared_lvl = int(heading_m.group(1))
            if declared_lvl != len(lvl_lessons):
                errors.append(
                    f"{lvl_rel}: index-parity lint: declared level lesson count ({declared_lvl}) "
                    f"does not match lessons on disk ({len(lvl_lessons)})"
                )

    _verify_workspace_manifest_parity(repo_root, errors)
    _verify_sources_file_parity(repo_root, level_dirs, all_lessons, errors)
    __import__('verifier.exercise_checks', fromlist=['verify_ex05_module_readme_parity']).verify_ex05_module_readme_parity(repo_root, errors)


UNTRUSTED_MIRROR_DOMAINS: frozenset[str] = frozenset({"practice-rust.beatai.org"})


PLAIN_HTTP_URL_RE = re.compile(r"https?://[^\s<>)\]]+")


def normalize_source_url(url: str) -> str:
    """Normalize a source URL: lowercase scheme & host, strip trailing FQDN dots, `#fragment`, and trailing path slashes."""
    parsed = urllib.parse.urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if hostname:
        host_part = f"[{hostname}]" if ":" in hostname else hostname
        userinfo = ""
        if parsed.username is not None:
            userinfo = parsed.username
            if parsed.password is not None:
                userinfo += f":{parsed.password}"
            userinfo += "@"
        port_part = f":{parsed.port}" if parsed.port is not None else ""
        netloc = f"{userinfo}{host_part}{port_part}"
    else:
        netloc = parsed.netloc.lower()
    path = parsed.path.rstrip("/")
    return urllib.parse.urlunsplit((scheme, netloc, path, parsed.query, ""))


def _untrusted_mirror_domain(url: str) -> Optional[str]:
    """Return the matched untrusted mirror domain if `url` references a disallowed mirror, else None."""
    host = (urllib.parse.urlsplit(url.strip()).hostname or "").lower().rstrip(".")
    for domain in UNTRUSTED_MIRROR_DOMAINS:
        if host == domain or host.endswith(f".{domain}"):
            return domain
    return None


def verify_bibliography_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every lesson `**المصادر:**` URL appears in `مصادر.txt` and reject untrusted mirror domains."""
    sources_file = repo_root / "مصادر.txt"
    has_sources_file = sources_file.is_file()
    bib_urls: Set[str] = set()

    if has_sources_file:
        sources_text = snapshot_read_text(sources_file)
        for line_no, line in enumerate(sources_text.splitlines(), start=1):
            for match in PLAIN_HTTP_URL_RE.finditer(line):
                raw_url = match.group(0).rstrip(".,;:")
                mirror = _untrusted_mirror_domain(raw_url)
                if mirror is not None:
                    errors.append(
                        f"مصادر.txt:{line_no}: bibliography-parity lint: untrusted mirror domain "
                        f"'{mirror}' in '{raw_url}'; replace with the official canonical URL"
                    )
                bib_urls.add(normalize_source_url(raw_url))

    for level_dir in sorted(repo_root.glob("level-*")):
        if not level_dir.is_dir():
            continue
        for md_file in sorted(level_dir.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            rel = md_file.relative_to(repo_root).as_posix()
            text = snapshot_read_text(md_file)
            for line_no, line in strip_fenced_blocks_for_links(text):
                if "**المصادر:**" not in line:
                    continue
                sources_segment = line.split("**المصادر:**", 1)[1]
                for raw_url in extract_markdown_http_link_urls(sources_segment):
                    mirror = _untrusted_mirror_domain(raw_url)
                    if mirror is not None:
                        errors.append(
                            f"{rel}:{line_no}: bibliography-parity lint: untrusted mirror domain "
                            f"'{mirror}' in '{raw_url}'; replace with the official canonical URL"
                        )
                    if has_sources_file and normalize_source_url(raw_url) not in bib_urls:
                        errors.append(
                            f"{rel}:{line_no}: bibliography-parity lint: lesson citation URL "
                            f"'{raw_url}' is missing from مصادر.txt"
                        )
