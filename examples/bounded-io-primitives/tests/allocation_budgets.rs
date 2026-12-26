#![forbid(unsafe_code)]

use std::io::{self, ErrorKind, Read};

use bounded_io_primitives::{for_each_bounded_line, read_to_end_bounded};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

struct RepeatByte(u8);

impl Read for RepeatByte {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        buf.fill(self.0);
        Ok(buf.len())
    }
}

/// Runs all bounded-io-primitives allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn bounded_io_primitives_rejection_paths_zero_allocs() {
    let err_zero = ALLOC
        .assert_zero_allocs("for_each_bounded_line(max_line_bytes=0)", || {
            for_each_bounded_line(b"a\n".as_slice(), 0, |_| Ok(()))
        })
        .unwrap_err();
    assert_eq!(err_zero.kind(), ErrorKind::InvalidInput);

    for (label, input) in [
        ("oversized LF", b"123456\n".as_slice()),
        ("oversized CRLF", b"123456\r\n".as_slice()),
        ("oversized EOF", b"123456".as_slice()),
        ("oversized bare CR at EOF", b"12345\r".as_slice()),
        ("oversized CR+CRLF", b"12345\r\r\n".as_slice()),
    ] {
        let err = ALLOC
            .assert_zero_allocs(label, || for_each_bounded_line(input, 5, |_| Ok(())))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    let err_stream_zero = ALLOC
        .assert_zero_allocs("read_to_end_bounded(max_bytes=0, non-empty)", || {
            read_to_end_bounded(b"x".as_slice(), 0)
        })
        .unwrap_err();
    assert_eq!(err_stream_zero.kind(), ErrorKind::InvalidData);

    let err_stream_over = ALLOC
        .assert_zero_allocs("read_to_end_bounded(oversized slice)", || {
            read_to_end_bounded(b"123456".as_slice(), 5)
        })
        .unwrap_err();
    assert_eq!(err_stream_over.kind(), ErrorKind::InvalidData);

    let err_stream_inf = ALLOC
        .assert_zero_allocs("read_to_end_bounded(infinite stream)", || {
            read_to_end_bounded(RepeatByte(b'A'), 64)
        })
        .unwrap_err();
    assert_eq!(err_stream_inf.kind(), ErrorKind::InvalidData);
}
