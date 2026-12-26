use super::*;
use std::io::BufReader;

struct CountingRepeat {
    byte: u8,
    bytes_read: usize,
}

impl Read for CountingRepeat {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        buf.fill(self.byte);
        self.bytes_read = self.bytes_read.saturating_add(buf.len());
        Ok(buf.len())
    }
}

fn collect_lines(input: &[u8], max_line_bytes: usize) -> io::Result<Vec<Vec<u8>>> {
    let mut lines = Vec::new();
    for_each_bounded_line(BufReader::new(input), max_line_bytes, |line| {
        lines.push(line.to_vec());
        Ok(())
    })?;
    Ok(lines)
}

#[test]
fn accepts_exact_limit_lf_crlf_eof_and_preserves_bare_cr_at_eof() {
    assert_eq!(
        collect_lines(b"12345\n", 5).unwrap(),
        vec![b"12345".to_vec()]
    );
    assert_eq!(
        collect_lines(b"12345\r\n", 5).unwrap(),
        vec![b"12345".to_vec()]
    );
    assert_eq!(collect_lines(b"12345", 5).unwrap(), vec![b"12345".to_vec()]);
    assert_eq!(
        collect_lines(b"1234\r", 5).unwrap(),
        vec![b"1234\r".to_vec()]
    );
    assert_eq!(
        collect_lines(b"1234\r\r\n", 5).unwrap(),
        vec![b"1234\r".to_vec()]
    );
    assert_eq!(
        collect_lines(b"\n\r\n12345\r\n12345\n12345", 5).unwrap(),
        vec![
            b"".to_vec(),
            b"".to_vec(),
            b"12345".to_vec(),
            b"12345".to_vec(),
            b"12345".to_vec(),
        ]
    );
}

#[test]
fn rejects_over_limit_lf_crlf_eof_bare_cr_and_zero_limit() {
    for oversized in [
        b"123456\n".as_slice(),
        b"123456\r\n".as_slice(),
        b"123456".as_slice(),
        b"12345\r".as_slice(),
        b"12345\r\r\n".as_slice(),
    ] {
        let err = collect_lines(oversized, 5).unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "expected InvalidData for input {oversized:?}"
        );
    }

    let err_zero = collect_lines(b"a\n", 0).unwrap_err();
    assert_eq!(err_zero.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn passes_non_utf8_bytes_through_without_error() {
    let lines = collect_lines(b"\xff\xfe\r\n\x80\x81", 4).unwrap();
    assert_eq!(lines, vec![b"\xff\xfe".to_vec(), b"\x80\x81".to_vec()]);
}

#[test]
fn read_to_end_bounded_accepts_empty_and_exact_limit() {
    assert_eq!(read_to_end_bounded(b"".as_slice(), 0).unwrap(), b"");
    assert_eq!(read_to_end_bounded(b"".as_slice(), 5).unwrap(), b"");
    assert_eq!(
        read_to_end_bounded(b"12345".as_slice(), 5).unwrap(),
        b"12345"
    );
}

#[test]
fn read_to_end_bounded_rejects_over_limit_without_unbounded_reads() {
    let err_zero = read_to_end_bounded(b"x".as_slice(), 0).unwrap_err();
    assert_eq!(err_zero.kind(), io::ErrorKind::InvalidData);

    let err_over = read_to_end_bounded(b"123456".as_slice(), 5).unwrap_err();
    assert_eq!(err_over.kind(), io::ErrorKind::InvalidData);

    let mut infinite = CountingRepeat {
        byte: b'A',
        bytes_read: 0,
    };
    let err_inf = read_to_end_bounded(&mut infinite, 16).unwrap_err();
    assert_eq!(err_inf.kind(), io::ErrorKind::InvalidData);
    assert!(
        infinite.bytes_read <= 17,
        "must stop reading immediately after max_bytes + 1, read {} bytes",
        infinite.bytes_read
    );
}

#[test]
fn split_chunk_bufread_handles_crlf_bare_cr_and_oversized() {
    let mut lines = Vec::new();
    for_each_bounded_line(
        BufReader::with_capacity(2, b"12345\r\n1234\r".as_slice()),
        5,
        |line| {
            lines.push(line.to_vec());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(lines, vec![b"12345".to_vec(), b"1234\r".to_vec()]);

    let err = for_each_bounded_line(
        BufReader::with_capacity(2, b"12345\r".as_slice()),
        5,
        |_| Ok(()),
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}
