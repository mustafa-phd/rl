"""Canonical positive fixture builders shared across verifier unit test modules."""

from __future__ import annotations

import pathlib
from typing import Tuple


def build_l1_2_good_lesson() -> str:
    """Canonical positive Lesson 1.2 fixture (no pre-2.1 Option/Result or &str)."""
    return (
        "# 1.2 الدوال\n\n"
        "## العوامل الأساسية\n\n"
        "```rust\n"
        "let mut x = 2u16;\n"
        "let prod = x * 3;\n"
        "let ok = (prod == 6) || (prod == 0);\n"
        "let bits = 0b01u8 | 0b10u8;\n"
        "x += 1;\n"
        "assert!(ok && bits == 3);\n"
        "```\n\n"
        "## مطابقة الأنماط بـ `match`\n\n"
        "```rust\n"
        "let p = 443u16;\n"
        "let ok = matches!(p, 80 | 443);\n"
        'let s = match p { 443 => "HTTPS", _ => "other" };\n'
        'assert!(ok && s == "HTTPS");\n'
        "```\n\n"
        "## الحلقات المُسمّاة والكتل المُسمّاة\n\n"
        "```rust\n"
        "let res: u8 = 'blk: { break 'blk 7; };\n"
        "assert_eq!(res, 7);\n"
        "```\n"
    )


def build_l06_01c_hardened_rot_md(*, include_rotate_or_revoke: bool = True) -> str:
    """Canonical Level 6.1c positive fixture with RFC 6265 cookie-octet validation and `std::hint::black_box` digest comparison."""
    header = "## ملحق\n\n```rust" if include_rotate_or_revoke else "```rust"
    lines = [
        header,
        "// Non-cryptographic demo; production code must use `subtle::ConstantTimeEq`.",
        "fn ok_part(s: &str) -> bool {",
        "    s.bytes().all(|b| matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E))",
        "}",
        "fn rot(s: &str, a: u64, b: u64) -> bool {",
        "    ok_part(s) && std::hint::black_box(a ^ b) == 0",
        "}",
    ]
    if include_rotate_or_revoke:
        lines.extend(
            [
                "fn rotate_or_revoke(&mut self, sel: &str, val: &str, next: &str) -> bool {",
                "    ok_part(sel) && ok_part(val) && ok_part(next)",
                "        && std::hint::black_box(self.digest(val) ^ self.digest(next)) != 0",
                "}",
            ]
        )
    lines.append("```\n")
    return "\n".join(lines)


def build_l05_proto_opening_lesson() -> str:
    """Canonical Level 5-6 opening fixture with Step 1 `**المشكلة:**`, analogy, protobuf contract, and Rust block."""
    return (
        "# 5.1ب gRPC\n\n"
        "## 1. عقد الخدمة\n\n"
        "**المشكلة:** تضيع العقود الضمنية بين الخادم والعميل حين تتغيّر الحقول دون مخطط صريح.\n\n"
        "**التشبيه:** فكّر في عقد `.proto` كمخطط معماري مشترك يوقّع عليه الفريقان قبل البناء.\n\n"
        "نبدأ بعقد `.proto` قبل الشيفرة المولّدة:\n\n"
        "```protobuf\n"
        'syntax = "proto3";\n'
        "package greeter;\n"
        "```\n\n"
        "ثم نشغّل `build.rs`:\n\n"
        "```rust\n"
        "let x = 1;\n"
        'println!("{x}");\n'
        "// 1\n"
        "```\n\n"
        "## ملحق: التحصين الإنتاجي\n\n"
        "تفاصيل.\n"
    )


def build_l10_04_xdp_good_md(*, include_parse_l2_l3: bool = False) -> str:
    """Canonical Level 10.4 XDP parity fixture with required tokens inside fenced Rust blocks."""
    body_lines = [
        "```rust,ignore",
        "const ICMP_MIN_HLEN: usize = 8;",
        "fn check_frag(seen_fragment: bool, is_more_fragments: bool) -> bool {",
        "    seen_fragment || is_more_fragments || ICMP_MIN_HLEN == 8",
        "}",
    ]
    if include_parse_l2_l3:
        body_lines.extend(
            [
                "fn parse_l2_l3(ctx: &XdpContext) -> Result<(u8, u16), ()> {",
                "    let (mf, rem) = (true, 16usize);",
                "    if mf && (rem == 0 || rem % 8 != 0) { return Err(()); }",
                "    Ok((6, rem as u16))",
                "}",
            ]
        )
    body_lines.append("```\n")
    return "\n".join(body_lines)


def seed_ex10_nostd_mmio_crate(
    root: pathlib.Path,
    *,
    include_xdp_cases: bool = False,
) -> Tuple[pathlib.Path, pathlib.Path]:
    """Seed minimal compliant `exercises/ex-10-nostd-mmio/` sibling modules and `src/xdp.rs`."""
    ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
    ex10_tests = root / "exercises" / "ex-10-nostd-mmio" / "tests"
    ex10_src.mkdir(parents=True, exist_ok=True)
    ex10_tests.mkdir(parents=True, exist_ok=True)
    (ex10_src / "lib.rs").write_text(
        "pub mod fixed_buf;\npub mod hal;\npub mod milestone;\npub mod sandbox;\npub mod xdp;\n"
        "pub use xdp::{ARP_MIN_HLEN, ETH_HLEN, ICMP_MIN_HLEN, IPV6_FRAG_HLEN, TCP_MIN_HLEN, UDP_MIN_HLEN};\n",
        encoding="utf-8",
    )
    (ex10_src / "sandbox.rs").write_text(
        "#[non_exhaustive]\npub enum PathError { Empty }\n",
        encoding="utf-8",
    )
    (ex10_src / "milestone.rs").write_text(
        "#[non_exhaustive]\npub enum GateError { Denied }\n",
        encoding="utf-8",
    )
    (ex10_src / "hal.rs").write_text(
        "#[non_exhaustive]\npub enum DriverError { Fault }\n",
        encoding="utf-8",
    )
    (ex10_src / "fixed_buf.rs").write_text(
        "pub struct FixedBuf;\nimpl FixedBuf { pub fn clear_zeroize(&mut self) {} }\n",
        encoding="utf-8",
    )
    (ex10_src / "xdp.rs").write_text(
        "pub const ETH_HLEN: usize = 14;\n"
        "pub const ARP_MIN_HLEN: usize = 28;\n"
        "pub const TCP_MIN_HLEN: usize = 20;\n"
        "pub const UDP_MIN_HLEN: usize = 8;\n"
        "pub const ICMP_MIN_HLEN: usize = 8;\n"
        "pub const IPV6_FRAG_HLEN: usize = 8;\n",
        encoding="utf-8",
    )
    if include_xdp_cases:
        xdp_cases = ex10_tests / "xdp_cases"
        xdp_cases.mkdir(parents=True, exist_ok=True)
        (xdp_cases / "basic.rs").write_text(
            "#[test]\nfn minimal_xdp() { assert_eq!(1, 1); }\n",
            encoding="utf-8",
        )
    return ex10_src, ex10_tests


def seed_learner_doc_snapshot_layout(root: pathlib.Path) -> None:
    """Seed canonical learner-doc + lesson + internal-doc layout for `RepoSnapshot` discovery tests."""
    (root / "README.md").write_text("# Course\n", encoding="utf-8")
    (root / "GLOSSARY.md").write_text("# Glossary\n", encoding="utf-8")
    (root / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    (root / ".github").mkdir(exist_ok=True)
    (root / ".github" / "PULL_REQUEST_TEMPLATE.md").write_text("# PR\n", encoding="utf-8")
    (root / "scripts" / "verifier").mkdir(parents=True, exist_ok=True)
    (root / "scripts" / "README.md").write_text("# Scripts\n", encoding="utf-8")
    (root / "scripts" / "verifier" / "NOTES.md").write_text("# Notes\n", encoding="utf-8")
    (root / "capstones" / "mini-cms").mkdir(parents=True, exist_ok=True)
    (root / "capstones" / "mini-cms" / "README.md").write_text("# Mini CMS\n", encoding="utf-8")
    (root / "principal-judgment").mkdir(exist_ok=True)
    (root / "principal-judgment" / "README.md").write_text("# PJ\n", encoding="utf-8")
    (root / "principal-judgment" / "03-principal-code-review.md").write_text(
        "# Review\n", encoding="utf-8"
    )
    (root / "guides").mkdir(exist_ok=True)
    (root / "guides" / "onboarding.md").write_text("# Guide\n", encoding="utf-8")
    (root / "level-01-foundations").mkdir(exist_ok=True)
    (root / "level-01-foundations" / "README.md").write_text("# L1\n", encoding="utf-8")
    (root / "level-01-foundations" / "01-intro.md").write_text("# Intro\n", encoding="utf-8")
