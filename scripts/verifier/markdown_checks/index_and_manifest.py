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
            for member in members:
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
                if declared_crates != len(members):
                    errors.append(
                        f"{ws_readme_rel}: index-parity lint: declared crate count ({declared_crates}) "
                        f"does not match [workspace] members in {manifest_rel} ({len(members)})"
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


_README_LESSON_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)\s]+\.md)\)")

_TITLE_LEADING_NUM_RE = re.compile(r"^(?:الدرس\s+)?\d+(?:\.\d+)?[أبجدهـ]?\s*[:—–-]?\s*")

_TITLE_PUNCT_SEP_RE = re.compile(r"[\s/،,:&()—–-]+")

_LEGACY_LEVEL_README_TITLE_ALLOWLIST: frozenset[tuple[str, str]] = frozenset(
    {
        (
            "level-02-domain-and-abstractions/README.md",
            "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md",
        ),
        (
            "level-10-os-nostd-and-ebpf/README.md",
            "level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md",
        ),
    }
)


def _normalize_lesson_title_tokens(raw: str) -> List[str]:
    """Normalize a lesson H1 heading or README link label into comparable content tokens."""
    cleaned = raw.strip()
    if cleaned.startswith("#"):
        cleaned = re.sub(r"^#+\s*", "", cleaned)
    cleaned = cleaned.replace("`", "").replace("**", "")
    cleaned = _TITLE_LEADING_NUM_RE.sub("", cleaned)
    cleaned = _TITLE_PUNCT_SEP_RE.sub(" ", cleaned).strip().lower()
    raw_tokens = [tok for tok in cleaned.split() if tok and tok != "و"]
    # Normalize Arabic leading `و` attached to words (e.g. `وPKCE` -> `pkce`, `والملكية` -> `الملكية`).
    out: List[str] = []
    for tok in raw_tokens:
        if tok.startswith("و") and len(tok) > 2:
            out.append(tok[1:])
        else:
            out.append(tok)
    return out


def _extract_lesson_h1(lesson_path: pathlib.Path) -> str:
    """Return the first Markdown H1 heading (`# ...`) of `lesson_path`, or empty string."""
    for line in snapshot_read_text(lesson_path).splitlines():
        stripped = line.strip()
        if stripped.startswith("# "):
            return stripped
    return ""


def _verify_readme_lesson_title_parity(
    readme_rel: str,
    readme_text: str,
    readme_dir: pathlib.Path,
    repo_root: pathlib.Path,
    lesson_h1_tokens: Dict[str, tuple[str, Set[str]]],
    errors: List[str],
) -> None:
    """Ensure every lesson link label in `README.md` / `level-*/README.md` matches its target H1 heading."""
    for line_no, raw_line in strip_fenced_blocks_for_links(readme_text):
        for match in _README_LESSON_LINK_RE.finditer(raw_line):
            link_text = match.group(1).strip()
            target_raw = match.group(2).strip()
            if target_raw.startswith(("http://", "https://")):
                continue
            resolved = (readme_dir / target_raw).resolve()
            try:
                target_rel = resolved.relative_to(repo_root.resolve()).as_posix()
            except ValueError:
                continue
            if target_rel not in lesson_h1_tokens:
                continue
            if (readme_rel, target_rel) in _LEGACY_LEVEL_README_TITLE_ALLOWLIST:
                continue
            h1_raw, h1_tok_set = lesson_h1_tokens[target_rel]
            link_tokens = _normalize_lesson_title_tokens(link_text)
            if not h1_tok_set or not link_tokens:
                continue
            extra_tokens = [tok for tok in link_tokens if tok not in h1_tok_set]
            if extra_tokens:
                errors.append(
                    f"{readme_rel}:{line_no}: index-parity lint: link title `{link_text}` for "
                    f"'{target_rel}' diverges from lesson H1 `{h1_raw}` "
                    f"(unexpected token(s): {', '.join(extra_tokens)})"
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
    lesson_h1_tokens: Dict[str, tuple[str, Set[str]]] = {}
    for ldir in level_dirs:
        lvl_lessons = [
            p for p in sorted(ldir.glob("*.md")) if p.is_file() and p.name != "README.md"
        ]
        lessons_by_level[ldir] = lvl_lessons
        all_lessons.extend(lvl_lessons)
        for lesson in lvl_lessons:
            rel_posix = lesson.relative_to(repo_root).as_posix()
            h1_raw = _extract_lesson_h1(lesson)
            lesson_h1_tokens[rel_posix] = (
                h1_raw,
                set(_normalize_lesson_title_tokens(h1_raw)),
            )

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
        _verify_readme_lesson_title_parity(
            "README.md", root_text, repo_root, repo_root, lesson_h1_tokens, errors
        )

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
        _verify_readme_lesson_title_parity(
            lvl_rel, lvl_text, ldir, repo_root, lesson_h1_tokens, errors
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


# Lesson 4.5 still contains a stale `docs.rs/smol` citation line while locked
# from edits in Wave 7B Seat 3 (where `مصادر.txt` removed `docs.rs/smol`).
_LOCKED_STALE_LESSON_CITATION_URLS: frozenset[tuple[str, str]] = frozenset({
    (
        "level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md",
        "https://docs.rs/smol",
    ),
})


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
                    norm_url = normalize_source_url(raw_url)
                    if (
                        has_sources_file
                        and norm_url not in bib_urls
                        and (rel, norm_url) not in _LOCKED_STALE_LESSON_CITATION_URLS
                    ):
                        errors.append(
                            f"{rel}:{line_no}: bibliography-parity lint: lesson citation URL "
                            f"'{raw_url}' is missing from مصادر.txt"
                        )
