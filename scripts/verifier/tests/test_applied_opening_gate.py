#!/usr/bin/env python3
"""Unit tests for `verify_applied_opening_gate` anti-regression checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks import verify_applied_opening_gate  # noqa: E402


class TestAppliedOpeningGate(unittest.TestCase):
    """Verify Level 5+ applied opening anti-toy gate and short mid-lesson bare-snippet rule."""

    def test_rejects_synthetic_8_line_toy_fn_main_opening_in_level20(self) -> None:
        toy_md = (
            "# 20.1 اختبار بوابة البداية\n\n"
            "## البوابة الأولى: فحص قصير\n\n"
            "شرح تمهيدي قبل الشيفرة.\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let our_asn = 65_100u32;\n"
            "    let incoming = [64_512u32, 65_100];\n"
            "    let has_loop = incoming.contains(&our_asn);\n"
            '    println!("as_path_loop={has_loop}");\n'
            "    // as_path_loop=true\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-20-network-edge-and-protocols" / "01-ip-link-and-addressing.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(toy_md, encoding="utf-8")

            errors: list[str] = []
            verify_applied_opening_gate(lesson, toy_md, root, errors)
            self.assertTrue(
                any("only 7 non-empty lines" in err for err in errors),
                f"expected toy-line error, got: {errors}",
            )
            self.assertTrue(
                any("local request/response protocol exchange" in err for err in errors),
                f"expected protocol-exchange error, got: {errors}",
            )

    def test_rejects_short_toy_opening_in_level11(self) -> None:
        toy_l11_md = (
            "# 11.2 دفاعات الذاكرة\n\n"
            "## برنامجك الأول\n\n"
            "شرح الفكرة قبل الشيفرة.\n\n"
            "```rust\n"
            "fn index_mask(idx: usize, len: usize) -> usize {\n"
            "    let diff = len.wrapping_sub(1).wrapping_sub(idx);\n"
            "    !((idx | diff) as isize >> (usize::BITS - 1)) as usize\n"
            "}\n\n"
            "fn main() {\n"
            "    let ok = index_mask(2, 5);\n"
            '    println!("ok={ok:#x}");\n'
            "    // ok=0xffffffffffffffff\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                root
                / "level-11-reverse-engineering-and-hardening"
                / "02-memory-mitigations-and-side-channels.md"
            )
            lesson.parent.mkdir(parents=True)
            lesson.write_text(toy_l11_md, encoding="utf-8")

            errors: list[str] = []
            verify_applied_opening_gate(lesson, toy_l11_md, root, errors)
            self.assertEqual(len(errors), 1, f"expected 1 error, got: {errors}")
            self.assertIn("applied-opening-gate lint", errors[0])

    def test_accepts_runnable_level20_loopback_exchange_and_bare_mid_snippet(self) -> None:
        good_l20_md = (
            "# 20.2 التوجيه العالمي\n\n"
            "## البوابة الأولى: جلسة محلية\n\n"
            "شرح تمهيدي قبل الشيفرة.\n\n"
            "```rust\n"
            "use std::io::{self, BufRead, BufReader, Write};\n"
            "use std::net::{TcpListener, TcpStream};\n"
            "use std::thread;\n\n"
            "fn main() -> io::Result<()> {\n"
            '    let listener = TcpListener::bind("127.0.0.1:0")?;\n'
            "    let addr = listener.local_addr()?;\n"
            "    let handle = thread::spawn(move || -> io::Result<()> {\n"
            "        let (mut peer, _) = listener.accept()?;\n"
            "        let mut line = String::new();\n"
            "        BufReader::new(&peer).read_line(&mut line)?;\n"
            '        writeln!(peer, "pong={}", line.trim())?;\n'
            "        Ok(())\n"
            "    });\n"
            "    let mut client = TcpStream::connect(addr)?;\n"
            '    writeln!(client, "ping")?;\n'
            "    let mut reply = String::new();\n"
            "    BufReader::new(&client).read_line(&mut reply)?;\n"
            '    println!("{}", reply.trim());\n'
            "    // pong=ping\n"
            "    handle.join().map_err(|_| io::Error::other(\"panic\"))??;\n"
            "    Ok(())\n"
            "}\n"
            "```\n\n"
            "## 1. مفهوم فرعي\n\n"
            "مقتطف قصير بدون `fn main()`:\n\n"
            "```rust\n"
            "let capacity = 100usize;\n"
            "let queued = 100usize;\n"
            'println!("full={}", queued >= capacity);\n'
            "// full=true\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-20-network-edge-and-protocols" / "02-routing-dns-and-edge.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(good_l20_md, encoding="utf-8")

            errors: list[str] = []
            verify_applied_opening_gate(lesson, good_l20_md, root, errors)
            self.assertEqual(errors, [])

    def test_rejects_short_mid_lesson_fn_main_wrapper(self) -> None:
        mid_wrap_md = (
            "# 11.4 داخليات Linux\n\n"
            "## برنامجك الأول\n\n"
            "شرح تمهيدي.\n\n"
            "```rust\n"
            "use std::sync::mpsc;\n"
            "use std::thread;\n\n"
            "fn simulate(mut buf: Vec<u8>, payload: &[u8]) -> (usize, Vec<u8>) {\n"
            "    let count = payload.len().min(buf.len());\n"
            "    buf[..count].copy_from_slice(&payload[..count]);\n"
            "    (count, buf)\n"
            "}\n\n"
            "fn main() {\n"
            "    let (tx, rx) = mpsc::channel();\n"
            "    let worker = thread::spawn(move || {\n"
            "        if let Ok(buf) = rx.recv() {\n"
            '            let (count, _) = simulate(buf, b"uring");\n'
            "            assert_eq!(count, 5);\n"
            "        }\n"
            "    });\n"
            "    let _ = tx.send(vec![0u8; 8]);\n"
            "    let _ = worker.join();\n"
            "}\n"
            "```\n\n"
            "## 1. فحص قصير\n\n"
            "مقتطف قصير يلفّ عبارات بسيطة داخل `fn main()`:\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let limit = 64usize;\n"
            '    println!("limit={limit}");\n'
            "    // limit=64\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                root
                / "level-11-reverse-engineering-and-hardening"
                / "04-advanced-linux-internals-io-uring-and-isolation.md"
            )
            lesson.parent.mkdir(parents=True)
            lesson.write_text(mid_wrap_md, encoding="utf-8")

            errors: list[str] = []
            verify_applied_opening_gate(lesson, mid_wrap_md, root, errors)
            self.assertEqual(len(errors), 1, f"expected 1 mid-lesson error, got: {errors}")
            self.assertIn("short mid-lesson concept snippet", errors[0])


if __name__ == "__main__":
    unittest.main()
