#![forbid(unsafe_code)]

//! بدائية قراءة الأسطر المقيَّدة الحجم والآمنة لنهايات `CRLF` (`\r\n`) دون أي اعتماديات خارجية.
//!
//! توفّر هذه الحزمة مصدر الحقيقة الوحيد لقراءة التدفقات سطرًا بسطر عبر `BufRead` بسقف بايتات
//! صارم (`max_line_bytes`) لمنع هجمات استنفاد الذاكرة (`OOM DoS`) على التدفقات غير الموثوقة،
//! مع معالجة دقيقة لنهايات `LF` (`\n`) و `CRLF` (`\r\n`) و `EOF` دون إسقاط محارف `\r` العارية
//! عند نهاية الملف (`EOF`) عندما يغيب محرف `\n`.

use std::io::{self, BufRead, Read};

/// الحد الأقصى الافتراضي لطول السطر الواحد بالبايت (64 KiB) لمنع استنفاد الذاكرة (`OOM DoS`).
pub const DEFAULT_MAX_LINE_BYTES: usize = 64 * 1024;

/// يقرأ تدفق `BufRead` سطرًا بسطر بسقف حمولة صارم (`max_line_bytes`) ويمرّر بايتات كل سطر
/// (بعد تجريد نهاية السطر `\n` أو `\r\n` فقط) إلى `on_line`.
///
/// - يرفض `max_line_bytes == 0` فورًا بخطأ [`io::ErrorKind::InvalidInput`].
/// - يسمح بقراءة حتى `max_line_bytes + 2` بايت لاستيعاب سطر بطول `max_line_bytes` بالضبط متبوعًا بـ `\r\n`.
/// - يجرّد `\n` الختامي فقط، ويجرّد `\r` السابق له فقط عند وجود `\n` (لا يجرّد `\r` عاريًا عند `EOF`).
/// - يرفض أي سطر تتجاوز حمولته `max_line_bytes` بخطأ [`io::ErrorKind::InvalidData`].
pub fn for_each_bounded_line<R: BufRead, F>(
    mut reader: R,
    max_line_bytes: usize,
    mut on_line: F,
) -> io::Result<()>
where
    F: FnMut(&[u8]) -> io::Result<()>,
{
    if max_line_bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "الحد الأقصى لطول السطر يجب أن يكون أكبر من صفر",
        ));
    }

    let read_limit = u64::try_from(max_line_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(2);
    let mut line_buf = Vec::new();

    loop {
        line_buf.clear();
        let bytes_read = (&mut reader)
            .take(read_limit)
            .read_until(b'\n', &mut line_buf)?;
        if bytes_read == 0 {
            break;
        }

        let mut line_bytes = line_buf.as_slice();
        if let Some(stripped) = line_bytes.strip_suffix(b"\n") {
            line_bytes = stripped;
            if let Some(stripped) = line_bytes.strip_suffix(b"\r") {
                line_bytes = stripped;
            }
        }

        if line_bytes.len() > max_line_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("تجاوز السطر الحد الأقصى المسموح به ({max_line_bytes} بايت)"),
            ));
        }

        on_line(line_bytes)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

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
}
