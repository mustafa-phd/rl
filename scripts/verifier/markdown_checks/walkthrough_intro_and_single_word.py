"""Intro-paragraph symbol validation and single-word lowercase walkthrough identifier parity."""

from __future__ import annotations

import re
from typing import List, Sequence, Set, Tuple

from verifier.core import CodeBlock, INLINE_CODE_RE, RUST_IDENT_CAPTURE_RE
from verifier.rust_audit import classify_block

_SINGLE_WORD_LOWER_RE = re.compile(r"^[a-z][a-z0-9]{2,}$")
_INTRO_QUALIFIED_PATH_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)(?:::[A-Za-z_][A-Za-z0-9_]*)*(?:\([^)]*\))?$"
)
_INTRO_SIZED_BYTE_ARRAY_TYPE_RE = re.compile(
    r"^([A-Z][A-Za-z0-9_]*)<\s*\[\s*u8\s*;\s*(\d+)\s*\]\s*>$"
)
_INTRO_EXPLICIT_DEF_CLAIM_RE = re.compile(
    r"(?:تعرّ?ف|نعرّ?ف|تقدّ?م|نقدّ?م|تكتب|نكتب|تبني|نبني|نبدأ\s+ب)"
    r"\s+(?:الدالة|البنية|الهيكل|التعداد|السمة)\s+(?:الموحّ?دة\s+)?`([A-Za-z_][A-Za-z0-9_]*)(?:<[^>]*>)?`"
)
_INTRO_VALIDATION_NEW_RE = re.compile(r"Validation::new\s*\(\s*Algorithm::[A-Za-z0-9_]+\s*\)")
_INTRO_BACK_OR_FWD_REF_RE = re.compile(
    r"(?:أعلاه|السابق|السابقة|الخطوة\s+التالية|لاحقًا|في\s+القسم|"
    r"المعرّ?ف|المعرَّف|قبل\s+`)"
)
_INTRO_STD_ROOTS: frozenset[str] = frozenset(
    {
        "pointer", "CString", "CStr", "DebugStruct", "DebugList", "DebugMap",
        "DebugSet", "DebugTuple", "Path", "PathBuf", "OsStr", "OsString",
        "Command", "File", "BufReader", "BufWriter", "TcpListener", "TcpStream",
        "UdpSocket", "IpAddr", "Ipv4Addr", "Ipv6Addr", "SocketAddr", "Layout",
        "GlobalAlloc", "System", "Waker", "Context", "JoinHandle", "Instant",
        "Duration", "SystemTime", "PhantomPinned", "ManuallyDrop", "MaybeUninit",
        "NonNull", "UnsafeCell", "Algorithm", "Validation", "Header", "DecodingKey",
        "EncodingKey", "Hmac", "Sha256", "Zeroizing",
    }
)

# Curated allowlist of common Rust/crate/tool/ASM/syscall/formal-verification/protocol terms
# so valid lessons across all 12 levels + Level 20 have zero false positives, while renamed
# or inlined local variables (e.g. `context` -> `ctx`, `end`) fail immediately.
_IGNORED_SINGLE_WORD_WALKTHROUGH_IDENTS: frozenset[str] = frozenset(
    {
        # Rust / compiler / Cargo / tooling / build profiles
        "std", "core", "alloc", "main", "rustc", "cargo", "clippy", "miri", "rustfmt",
        "nightly", "debug", "release", "try", "catch", "abort", "panic", "write", "read",
        "vtable", "noalias", "underflow", "overflow", "unreserved", "unterminated",
        # Ecosystem crates referenced in walkthroughs
        "proptest", "tonic", "serde", "subtle", "zeroize", "tracing", "postcard",
        "rppal", "html5ever", "tokio", "axum", "hyper", "reqwest", "sqlx", "diesel",
        "redb", "libsql", "aya", "kani", "verus", "creusot", "loom", "clap", "anyhow",
        "thiserror", "bytes", "rayon", "crossbeam", "futures", "rand", "hmac", "sha2",
        "argon2", "rustls", "quinn", "snow", "rustix", "landlock", "seccompiler",
        # Formal verification specification keywords
        "requires", "ensures", "invariant", "decreases", "forall", "exists", "ghost",
        # CPU / SIMD / assembly / Linux syscalls / libc
        "addps", "vaddps", "mulps", "vmulps", "vfmadd231ps", "xmm", "ymm", "zmm", "jmp",
        "stdout", "stderr", "stdin", "argv", "argc", "brk", "mmap", "munmap", "futex",
        "execve", "clone3", "glibc", "musl", "syscall", "ebpf", "xdp", "mmio", "dma",
        # Protocol / auth / security / networking single-word fields & concepts
        "kid", "x5u", "x5c", "jku", "jwk", "jti", "iss", "sub", "aud", "exp", "nbf",
        "iat", "alg", "typ", "nonce", "sid", "revoked", "timeout", "tmin", "data",
        "http", "https", "json", "toml", "yaml", "html", "sql", "jwt", "paseto",
        "oauth", "oidc", "pkce", "tls", "quic", "tcp", "udp", "icmp", "arp", "dns",
        "bgp", "nat", "cidr", "mtu", "vlan", "elf", "abi", "ffi", "csrf", "xss", "ssrf",
        "sleep", "p99", "p95", "p50",
    }
)


def check_single_word_walkthrough_ident_parity(
    rel_posix: str,
    ln_no: int,
    raw: str,
    span: str,
    match_start: int,
    last_rust_idents: Set[str],
    preceding_idents: Set[str],
    ignored_walkthrough_idents: frozenset[str],
    has_comp_ref: bool,
    wt_has_comp_ref: bool,
    example_prefix_re: re.Pattern[str],
    errors: List[str],
) -> None:
    """Flag single-word lowercase backticked identifiers in walkthrough steps that are absent
    from the immediately preceding Rust snippet (e.g. `context` after rename to `ctx`, or
    inlined local `end`)."""
    if has_comp_ref or wt_has_comp_ref:
        return
    if example_prefix_re.search(raw[:match_start]):
        return
    s = span.strip()
    if not _SINGLE_WORD_LOWER_RE.match(s):
        return
    if s in ignored_walkthrough_idents or s in _IGNORED_SINGLE_WORD_WALKTHROUGH_IDENTS:
        return
    if s in last_rust_idents or s in preceding_idents:
        return
    errors.append(
        f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
        f"walkthrough cites `{s}` which is absent from the immediately preceding Rust snippet"
    )


def _extract_preceding_intro_paragraph(
    lines: Sequence[str],
    block_line_no: int,
) -> Tuple[int, str] | None:
    """Return `(start_line_no, paragraph_text)` for the prose paragraph directly above a fence."""
    idx = block_line_no - 2
    while idx >= 0 and not lines[idx].strip():
        idx -= 1
    para: List[Tuple[int, str]] = []
    while idx >= 0:
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith(
            ("#", "```", "~~~", ">", "<", "|", "---", "**شرح", "**ما يحدث", "**خطوة")
        ):
            break
        para.append((idx + 1, lines[idx]))
        idx -= 1
    if not para:
        return None
    para.reverse()
    return para[0][0], "\n".join(raw for _, raw in para)


def verify_intro_paragraph_symbol_parity(
    rel_posix: str,
    lines: Sequence[str],
    rust_blocks: Sequence[CodeBlock],
    lesson_and_companion_idents: Set[str],
    std_or_external_roots: frozenset[str],
    ignored_walkthrough_idents: frozenset[str],
    explicit_companion_ref_re: re.Pattern[str],
    errors: List[str],
) -> None:
    """Validate the intro paragraph immediately preceding each positive Rust block so explicit
    backticked symbol claims match the following block or carry a companion-file reference."""
    for blk in rust_blocks:
        if classify_block(blk)[0] == "compile_fail" or "// ❌" in blk.body:
            continue
        intro = _extract_preceding_intro_paragraph(lines, blk.line_no)
        if intro is None:
            continue
        para_ln, para_text = intro
        if explicit_companion_ref_re.search(para_text):
            continue
        blk_idents = set(RUST_IDENT_CAPTURE_RE.findall(blk.body))
        has_back_or_fwd = bool(_INTRO_BACK_OR_FWD_REF_RE.search(para_text))

        # 1. Explicit `Validation::new(Algorithm::...)` claim directly above a non-matching block
        for vm in _INTRO_VALIDATION_NEW_RE.finditer(para_text):
            if not has_back_or_fwd and "Validation::new" not in blk.body:
                errors.append(
                    f"{rel_posix}:{para_ln}: intro-symbol-parity lint: intro paragraph cites "
                    f"`{vm.group(0)}` which is absent from the immediately following Rust snippet"
                )

        # 2. Explicit "defines function/struct/enum/trait `Sym`" intro claims
        if not has_back_or_fwd:
            for dm in _INTRO_EXPLICIT_DEF_CLAIM_RE.finditer(para_text):
                sym = dm.group(1)
                if (
                    len(sym) >= 2
                    and sym not in std_or_external_roots
                    and sym not in ignored_walkthrough_idents
                    and sym not in _INTRO_STD_ROOTS
                    and sym not in blk_idents
                ):
                    errors.append(
                        f"{rel_posix}:{para_ln}: intro-symbol-parity lint: intro paragraph "
                        f"introduces `{sym}` which is absent from the immediately following Rust snippet"
                    )

        # 3. Backticked qualified paths (`DecodeErr::Poisoned`) and sized types (`Zeroizing<[u8; 64]>`)
        for m in INLINE_CODE_RE.finditer(para_text):
            span = m.group(0).strip("`").strip()
            mq = _INTRO_QUALIFIED_PATH_RE.match(span)
            if mq:
                root_id, member = mq.group(1), mq.group(2)
                if (
                    root_id not in std_or_external_roots
                    and root_id not in ignored_walkthrough_idents
                    and root_id not in _INTRO_STD_ROOTS
                    and (root_id not in blk_idents or member not in blk_idents)
                    and (
                        root_id not in lesson_and_companion_idents
                        or member not in lesson_and_companion_idents
                    )
                ):
                    errors.append(
                        f"{rel_posix}:{para_ln}: intro-symbol-parity lint: intro paragraph "
                        f"cites `{span}` which is absent from the following Rust snippet and "
                        "referenced companion files"
                    )
                continue

            ms = _INTRO_SIZED_BYTE_ARRAY_TYPE_RE.match(span)
            if ms and not has_back_or_fwd:
                tname, size_str = ms.group(1), ms.group(2)
                if (
                    tname in blk.body
                    and not re.search(rf"\[u8;\s*{re.escape(size_str)}\]", blk.body)
                    and re.search(r"\[u8;\s*\d+\]", blk.body)
                ):
                    errors.append(
                        f"{rel_posix}:{para_ln}: intro-symbol-parity lint: intro paragraph "
                        f"claims `{span}`, but the immediately following Rust snippet uses a "
                        "different `[u8; N]` size"
                    )
