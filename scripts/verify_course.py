#!/usr/bin/env python3
"""Automated verification for the Arabic Rust Systems & Security course.

Checks:
1. Fenced `rust` code blocks in README.md and level-*/*.md:
   - Positive blocks compile and execute with `rustc --edition 2021`
     (or `--test` for `#[test]` blocks without `fn main`, or `--crate-type lib`
     for self-contained `#![no_std]` library blocks without `fn main`).
   - Near-miss blocks (`// ❌` or `compile_fail`) fail compilation (unless
     explicitly marked as runtime failures, which must compile and exit non-zero).
   - Tagged external-crate / tool-specific / nightly / bare-metal conceptual
     blocks are cleanly skipped.
2. Optional `--miri` mode runs `cargo +nightly miri` on self-contained positive
   `unsafe` blocks to catch undefined behavior.
3. Relative Markdown links in README.md and level-*/*.md resolve to existing files.
4. Core `len` instructional structure is present in every lesson file.
"""

from __future__ import annotations

import argparse
import dataclasses
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.parse
from typing import List, Optional, Tuple


SKIP_COMMENT_PREFIXES = (
    "// [خارجي:",
    "// [أداة:",
    "// [ليلي:",
    "// [no_std:",
)

EXTERNAL_CODE_PATTERNS = (
    re.compile(r"\buse\s+(?:tokio|proptest|kani|vstd|creusot_contracts|prusti_contracts|aya|aya_ebpf|embedded_hal|libfuzzer_sys|criterion|thiserror|anyhow|ml_kem|ml_dsa|x25519_dalek|ed25519_dalek|chacha20poly1305|aes_gcm|blake2|base64ct|hmac|hkdf|sha2|serde_json|rustix|seccompiler|syn|quote|proc_macro2|subtle|zeroize|rustls|quinn|snow|io_uring|opentelemetry|tss_esapi|cryptoki|axum|axum_extra|hyper|reqwest|tonic|tower|tower_http|sqlx|libsql|turso|diesel|redb|sled|jsonwebtoken|pasetors|rusty_paseto|oauth2|openidconnect)\b"),
    re.compile(r"\b(?:tokio|kani|proptest|creusot_contracts|prusti_contracts|aya|aya_ebpf|embedded_hal|libfuzzer_sys|criterion|thiserror|anyhow|ml_kem|ml_dsa|x25519_dalek|ed25519_dalek|chacha20poly1305|aes_gcm|blake2|base64ct|hmac|hkdf|sha2|serde_json|rustix|seccompiler|rustls|quinn|snow|io_uring|opentelemetry|tss_esapi|cryptoki|axum|axum_extra|hyper|reqwest|tonic|tower|tower_http|sqlx|libsql|turso|diesel|redb|sled|jsonwebtoken|pasetors|rusty_paseto|oauth2|openidconnect)::"),
    re.compile(r"#\[\s*(?:tokio::main|tokio::test|kani::|creusot::|prusti::|proc_macro|sqlx::test|tonic::async_trait)"),
    re.compile(r"\b(?:proptest|verus|fuzz_target)!\s*[\{\(\[]"),
    re.compile(r"^\s*#!\[feature\(", re.M),
)

REQUIRED_LEN_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("## مثال عملي", re.compile(r"^##\s+مثال عملي", re.M)),
    ("### خطأ قريب", re.compile(r"^###\s+خطأ قريب", re.M)),
    ("## خطأ شائع", re.compile(r"^##\s+خطأ شائع", re.M)),
    ("## توقّع النتيجة", re.compile(r"^##\s+توقّع النتيجة", re.M)),
    ("## تحدي", re.compile(r"^##\s+تحدي", re.M)),
    ("<details>", re.compile(r"<details>")),
    ("**المصادر:**", re.compile(r"\*\*المصادر:\*\*")),
)

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
HTTPS_MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(https://[^)\s]+\)")
INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
ACTIVE_NO_STD_RE = re.compile(r"^\s*#!\[no_std\]", re.M)
UNSAFE_CODE_RE = re.compile(r"\bunsafe\s*(?:\{|fn\b|trait\b|impl\b|extern\b)")
INLINE_ASM_RE = re.compile(r"\b(?:global_)?asm!")
LEVEL11_FORBIDDEN_WASM_RE = re.compile(r"(?:wasm32|wasi|webassembly)", re.I)
COURSE_FORBIDDEN_WASM_RE = re.compile(r"(?:wasm-bindgen|wasm32|wasi|webassembly)", re.I)
COURSE_FORBIDDEN_GAMEDEV_RE = re.compile(r"(?:bevy|wgpu|ggez|macroquad|fyrox)", re.I)
COURSE_FORBIDDEN_GUI_RE = re.compile(r"\b(?:tauri|gtk-rs|gtk4|relm4|relm)\b", re.I)
RUNTIME_MARKER_RE = re.compile(
    r"(?://\s*(?:\[?\s*runtime\b|❌\s*\[?\s*runtime\b|runtime-fail\b)|//\s*\[تشغيل:)",
    re.I,
)


@dataclasses.dataclass
class CodeBlock:
    file_path: pathlib.Path
    line_no: int
    fence_len: int
    info: str
    body: str

    @property
    def info_tokens(self) -> List[str]:
        return [tok.strip().lower() for tok in re.split(r"[,\s]+", self.info) if tok.strip()]


@dataclasses.dataclass
class Stats:
    files_checked: int = 0
    positive_ok: int = 0
    nostd_lib_ok: int = 0
    test_ok: int = 0
    nearmiss_ok: int = 0
    skipped: int = 0
    links_checked: int = 0
    miri_ok: int = 0
    miri_skipped: int = 0


def strip_line_comments(code: str) -> str:
    """Remove `// ...` line comments for lightweight code inspection."""
    return "\n".join(re.sub(r"//.*$", "", line) for line in code.splitlines())


def extract_fenced_blocks(file_path: pathlib.Path, text: str) -> List[CodeBlock]:
    """Extract fenced code blocks supporting 3+ backticks (handles nested fences)."""
    blocks: List[CodeBlock] = []
    lines = text.splitlines(keepends=True)
    in_fence = False
    fence_len = 0
    info = ""
    start_line = 0
    body_lines: List[str] = []

    for idx, line in enumerate(lines, 1):
        stripped = line.lstrip(" ")
        raw = stripped.rstrip("\r\n")
        if not in_fence:
            m = re.match(r"^(`{3,})([^\n]*)$", raw)
            if m:
                in_fence = True
                fence_len = len(m.group(1))
                info = m.group(2).strip()
                start_line = idx
                body_lines = []
        else:
            if re.match(r"^`{" + str(fence_len) + r",}[ \t]*$", raw):
                blocks.append(
                    CodeBlock(
                        file_path=file_path,
                        line_no=start_line,
                        fence_len=fence_len,
                        info=info,
                        body="".join(body_lines),
                    )
                )
                in_fence = False
            else:
                body_lines.append(line)

    return blocks


def should_skip_block(block: CodeBlock) -> Optional[str]:
    """Return a skip reason if the Rust block is conceptual / external-crate / tool-specific."""
    tokens = block.info_tokens
    if "ignore" in tokens:
        return "rust,ignore fence"

    first_nonempty = next((line.strip() for line in block.body.splitlines() if line.strip()), "")
    for prefix in SKIP_COMMENT_PREFIXES:
        if first_nonempty.startswith(prefix):
            return f"tagged conceptual block ({prefix}...)"

    code_no_comments = strip_line_comments(block.body)
    if not code_no_comments.strip():
        return "comment-only block"

    for pat in EXTERNAL_CODE_PATTERNS:
        if pat.search(code_no_comments):
            return f"external crate/tool/nightly feature ({pat.pattern[:32]})"

    return None


def classify_block(block: CodeBlock) -> Tuple[str, str]:
    """Classify a non-skipped Rust block.

    Returns (expectation, compile_mode):
      - expectation: 'positive' | 'positive_norun' | 'compile_fail' | 'runtime_fail'
      - compile_mode: 'bin' | 'test' | 'nostd_lib'
    """
    tokens = block.info_tokens
    code_no_comments = strip_line_comments(block.body)

    has_main = bool(re.search(r"\bfn\s+main\s*\(", code_no_comments))
    has_test = bool(re.search(r"#\[\s*test\s*\]", code_no_comments))
    is_nostd = bool(ACTIVE_NO_STD_RE.search(code_no_comments))

    if has_test and not has_main:
        compile_mode = "test"
    elif is_nostd and not has_main:
        compile_mode = "nostd_lib"
    else:
        compile_mode = "bin"

    is_nearmiss = ("// ❌" in block.body) or ("compile_fail" in tokens)
    is_runtime_marker = bool(RUNTIME_MARKER_RE.search(block.body)) or ("runtime_fail" in tokens)

    if is_nearmiss:
        if is_runtime_marker and "compile_fail" not in tokens:
            expectation = "runtime_fail"
        else:
            expectation = "compile_fail"
    elif "no_run" in tokens or compile_mode == "nostd_lib":
        expectation = "positive_norun"
    else:
        expectation = "positive"

    return expectation, compile_mode


def first_diagnostic_line(stderr: str) -> str:
    for line in stderr.splitlines():
        s = line.strip()
        if s:
            return s
    return "(no stderr output)"


def verify_rust_block(
    block: CodeBlock,
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool,
) -> None:
    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"

    skip_reason = should_skip_block(block)
    if skip_reason is not None:
        stats.skipped += 1
        if verbose:
            print(f"  [SKIP] {loc} ({skip_reason})")
        return

    expectation, compile_mode = classify_block(block)

    src_path = tmp_dir / "snippet.rs"
    out_path = tmp_dir / ("libsnippet.rlib" if compile_mode == "nostd_lib" else "snippet_bin")
    src_path.write_text(block.body, encoding="utf-8")

    edition = "2024" if "edition2024" in block.info_tokens else "2021"
    cmd = ["rustc", "--edition", edition, str(src_path), "-o", str(out_path)]
    if expectation in ("positive", "positive_norun"):
        cmd.extend(["-D", "warnings"])
    if compile_mode == "test":
        cmd.append("--test")
    elif compile_mode == "nostd_lib":
        cmd.extend(["--crate-type", "lib"])

    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: rustc timed out after 30s")
        return

    if expectation == "compile_fail":
        if comp.returncode != 0:
            stats.nearmiss_ok += 1
            if verbose:
                print(f"  [OK near-miss] {loc}")
        else:
            errors.append(
                f"{loc}: near-miss block (// ❌ or compile_fail) unexpectedly compiled cleanly"
            )
        return

    if comp.returncode != 0:
        errors.append(
            f"{loc}: compilation failed ({compile_mode}): {first_diagnostic_line(comp.stderr)}"
        )
        return

    if expectation == "positive_norun":
        if compile_mode == "nostd_lib":
            stats.nostd_lib_ok += 1
        else:
            stats.positive_ok += 1
        if verbose:
            print(f"  [OK compile-only:{compile_mode}] {loc}")
        return

    try:
        run = subprocess.run([str(out_path)], capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: compiled binary timed out after 15s")
        return

    if expectation == "runtime_fail":
        if run.returncode != 0:
            stats.nearmiss_ok += 1
            if verbose:
                print(f"  [OK runtime-fail] {loc}")
        else:
            errors.append(
                f"{loc}: runtime near-miss block unexpectedly exited with status 0"
            )
        return

    if run.returncode != 0:
        detail = first_diagnostic_line(run.stderr or run.stdout)
        errors.append(f"{loc}: execution failed (exit {run.returncode}): {detail}")
        return

    if compile_mode == "test":
        stats.test_ok += 1
    else:
        stats.positive_ok += 1
    if verbose:
        print(f"  [OK {compile_mode}] {loc}")


def is_miri_eligible(block: CodeBlock) -> Tuple[bool, Optional[str]]:
    """Determine whether a positive block has self-contained unsafe code suitable for Miri."""
    if should_skip_block(block) is not None:
        return False, None

    expectation, compile_mode = classify_block(block)
    code_no_comments = strip_line_comments(block.body)
    if not UNSAFE_CODE_RE.search(code_no_comments):
        return False, None

    if compile_mode == "nostd_lib" and expectation in ("positive", "positive_norun"):
        return False, "no_std library block"

    if expectation != "positive":
        return False, None

    if "miri-skip" in block.body:
        return False, "marked miri-skip"
    if 'extern "C"' in code_no_comments:
        return False, "FFI extern \"C\""
    if (
        "std::arch" in code_no_comments
        or "core::arch" in code_no_comments
        or "is_x86_feature_detected" in code_no_comments
    ):
        return False, "target-specific arch/SIMD intrinsics"
    if INLINE_ASM_RE.search(code_no_comments):
        return False, "inline assembly"

    return True, None


def verify_miri_block(
    block: CodeBlock,
    repo_root: pathlib.Path,
    miri_crate_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool,
) -> None:
    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"

    eligible, skip_reason = is_miri_eligible(block)
    if not eligible:
        if skip_reason is not None:
            stats.miri_skipped += 1
            if verbose:
                print(f"  [MIRI SKIP] {loc} ({skip_reason})")
        return

    _, compile_mode = classify_block(block)
    edition = "2024" if "edition2024" in block.info_tokens else "2021"
    (miri_crate_dir / "Cargo.toml").write_text(
        f'[package]\nname = "miri_check"\nversion = "0.1.0"\nedition = "{edition}"\n',
        encoding="utf-8",
    )
    (miri_crate_dir / "src" / "main.rs").write_text(block.body, encoding="utf-8")

    subcmd = "test" if compile_mode == "test" else "run"
    cmd = ["cargo", "+nightly", "miri", subcmd, "--quiet"]
    try:
        res = subprocess.run(
            cmd,
            cwd=miri_crate_dir,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: Miri timed out after 60s")
        return

    if res.returncode != 0:
        detail = first_diagnostic_line(res.stderr or res.stdout)
        errors.append(f"{loc}: Miri failed: {detail}")
    else:
        stats.miri_ok += 1
        if verbose:
            print(f"  [MIRI OK] {loc}")


def strip_fenced_blocks_for_links(text: str) -> List[Tuple[int, str]]:
    """Return (line_no, line_text) pairs outside fenced code blocks."""
    result: List[Tuple[int, str]] = []
    in_fence = False
    fence_len = 0
    for idx, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip(" ")
        if not in_fence:
            m = re.match(r"^(`{3,})", stripped)
            if m:
                in_fence = True
                fence_len = len(m.group(1))
                continue
            result.append((idx, line))
        else:
            if re.match(r"^`{" + str(fence_len) + r",}[ \t]*$", stripped):
                in_fence = False
    return result


def verify_relative_links(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    stats: Stats,
    errors: List[str],
) -> None:
    rel = file_path.relative_to(repo_root)
    for line_no, line in strip_fenced_blocks_for_links(text):
        cleaned = INLINE_CODE_RE.sub("", line)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            # Strip optional Markdown link title: (path "title")
            target = raw_target.split()[0].strip("<>")
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_path = urllib.parse.unquote(target.split("#", 1)[0])
            if not target_path:
                continue
            stats.links_checked += 1
            resolved = (file_path.parent / target_path).resolve()
            if not resolved.exists():
                errors.append(f"{rel}:{line_no}: broken relative link '{target}'")


def verify_level1_source_urls(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or not rel.parts[0].startswith("level-01") or rel.suffix != ".md":
        return
    for line_no, line in strip_fenced_blocks_for_links(text):
        if "**المصادر:**" not in line:
            continue
        sources_segment = line.split("**المصادر:**", 1)[1].split("|", 1)[0]
        if not HTTPS_MARKDOWN_LINK_RE.search(sources_segment):
            errors.append(
                f"{rel}:{line_no}: Level 1 '**المصادر:**' line must include at least one clickable https:// Markdown link before '|'"
            )


def verify_level11_wasm_exclusion(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or not rel.parts[0].startswith("level-11") or rel.suffix != ".md":
        return
    for line_no, line in enumerate(text.splitlines(), 1):
        m = LEVEL11_FORBIDDEN_WASM_RE.search(line)
        if m:
            errors.append(
                f"{rel}:{line_no}: forbidden WebAssembly reference '{m.group(0)}' in Level 11 lesson"
            )


def verify_course_exclusions(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or rel.suffix != ".md":
        return
    if rel.parts[0].startswith("level-05"):
        level_label = "Level 5"
    elif rel.parts[0].startswith("level-06"):
        level_label = "Level 6"
    elif rel.parts[0].startswith("level-09"):
        level_label = "Level 9"
    elif rel.parts[0].startswith("level-10"):
        level_label = "Level 10"
    elif rel.parts[0].startswith("level-12"):
        level_label = "Level 12"
    else:
        return
    for line_no, line in enumerate(text.splitlines(), 1):
        m_wasm = COURSE_FORBIDDEN_WASM_RE.search(line)
        if m_wasm:
            errors.append(
                f"{rel}:{line_no}: forbidden WebAssembly reference '{m_wasm.group(0)}' in {level_label} lesson"
            )
        m_game = COURSE_FORBIDDEN_GAMEDEV_RE.search(line)
        if m_game:
            errors.append(
                f"{rel}:{line_no}: forbidden Game Development reference '{m_game.group(0)}' in {level_label} lesson"
            )
        m_gui = COURSE_FORBIDDEN_GUI_RE.search(line)
        if m_gui:
            errors.append(
                f"{rel}:{line_no}: forbidden Desktop GUI reference '{m_gui.group(0)}' in {level_label} lesson"
            )


def verify_len_structure(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    rel = file_path.relative_to(repo_root)
    for label, pattern in REQUIRED_LEN_PATTERNS:
        if not pattern.search(text):
            errors.append(f"{rel}: missing required len section '{label}'")
    verify_level1_source_urls(file_path, text, repo_root, errors)
    verify_level11_wasm_exclusion(file_path, text, repo_root, errors)
    verify_course_exclusions(file_path, text, repo_root, errors)


def collect_markdown_files(repo_root: pathlib.Path) -> Tuple[Optional[pathlib.Path], List[pathlib.Path]]:
    readme = repo_root / "README.md"
    readme_path = readme if readme.is_file() else None
    lessons = sorted(repo_root.glob("level-*/*.md"))
    return readme_path, lessons


def setup_miri_crate(tmp_dir: pathlib.Path) -> pathlib.Path:
    crate_dir = tmp_dir / "miri_check"
    (crate_dir / "src").mkdir(parents=True, exist_ok=True)
    (crate_dir / "Cargo.toml").write_text(
        '[package]\nname = "miri_check"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    return crate_dir


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Rust code blocks, relative links, and len structure across the course."
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--miri",
        action="store_true",
        help="Run Miri (cargo +nightly miri) on self-contained positive unsafe blocks.",
    )
    parser.add_argument(
        "--miri-only",
        action="store_true",
        help="Skip standard rustc/link/structure checks and run only Miri checks.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print per-block verification results.",
    )
    args = parser.parse_args(argv)

    repo_root = args.root.resolve()
    readme_path, lesson_files = collect_markdown_files(repo_root)

    if not lesson_files and readme_path is None:
        print(f"ERROR: no README.md or level-*/*.md files found under {repo_root}", file=sys.stderr)
        return 1

    all_files: List[pathlib.Path] = []
    if readme_path is not None:
        all_files.append(readme_path)
    all_files.extend(lesson_files)

    stats = Stats(files_checked=len(all_files))
    errors: List[str] = []
    run_standard = not args.miri_only
    run_miri = args.miri or args.miri_only

    with tempfile.TemporaryDirectory(prefix="verify_course_") as tmp:
        tmp_dir = pathlib.Path(tmp)
        miri_crate_dir = setup_miri_crate(tmp_dir) if run_miri else None

        for md_file in all_files:
            text = md_file.read_text(encoding="utf-8")
            is_lesson = md_file != readme_path

            if run_standard:
                verify_relative_links(md_file, text, repo_root, stats, errors)
                if is_lesson:
                    verify_len_structure(md_file, text, repo_root, errors)

            for block in extract_fenced_blocks(md_file, text):
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                if run_standard:
                    verify_rust_block(block, repo_root, tmp_dir, stats, errors, args.verbose)
                if run_miri and miri_crate_dir is not None:
                    verify_miri_block(block, repo_root, miri_crate_dir, stats, errors, args.verbose)

    print("=== Course Verification Summary ===")
    print(f"Files scanned     : {stats.files_checked} ({len(lesson_files)} lessons)")
    if run_standard:
        print(f"Positive blocks   : {stats.positive_ok} passed")
        print(f"Test blocks       : {stats.test_ok} passed")
        print(f"no_std lib blocks : {stats.nostd_lib_ok} passed")
        print(f"Near-miss blocks  : {stats.nearmiss_ok} failed as expected")
        print(f"Skipped blocks    : {stats.skipped} (external/tool/nightly/bare-metal)")
        print(f"Relative links    : {stats.links_checked} verified")
    if run_miri:
        print(f"Miri unsafe blocks: {stats.miri_ok} passed ({stats.miri_skipped} skipped)")

    if errors:
        print(f"\nFAILED with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("PASSED: all course checks succeeded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
