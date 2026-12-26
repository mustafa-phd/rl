#![forbid(unsafe_code)]

//! بدائية قراءة الأسطر المقيَّدة الحجم والآمنة لنهايات `CRLF` (`\r\n`) — **مختبر مرجعي عابر للمستويات (المستويات 2–4+)** دون أي اعتماديات خارجية.
//!
//! > **ملاحظة للمبتدئين في المستوى 1:** تستخدم هذه الحزمة التعميم والسمات (`BufRead`/`Read`/`FnMut`)
//! > من المستويين 2 و3 وتُستعمل في `level-03-core-lib` و`level-04-tokio`؛ لأمثلة المستوى 1 الخالصة راجع `examples/level-01-basics/`.
//!
//! توفّر هذه الحزمة مصدر الحقيقة الوحيد لقراءة التدفقات سطرًا بسطر عبر `BufRead` بسقف بايتات
//! صارم (`max_line_bytes`) لمنع هجمات استنفاد الذاكرة (`OOM DoS`) على التدفقات غير الموثوقة،
//! مع معالجة دقيقة لنهايات `LF` (`\n`) و `CRLF` (`\r\n`) و `EOF` دون إسقاط محارف `\r` العارية
//! عند نهاية الملف (`EOF`) عندما يغيب محرف `\n`.

use std::io::{self, BufRead, Read};

/// الحد الأقصى الافتراضي لطول السطر الواحد بالبايت (64 KiB) لمنع استنفاد الذاكرة (`OOM DoS`).
pub const DEFAULT_MAX_LINE_BYTES: usize = 64 * 1024;

const STACK_SCRATCH_LEN: usize = 4096;

#[inline]
fn strip_line_ending(mut line: &[u8]) -> &[u8] {
    if let Some(stripped) = line.strip_suffix(b"\n") {
        line = stripped;
        if let Some(stripped) = line.strip_suffix(b"\r") {
            line = stripped;
        }
    }
    line
}

fn read_until_lf_into_slice<R: BufRead>(reader: &mut R, dst: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < dst.len() {
        let (to_copy, found_nl) = {
            let available = match reader.fill_buf() {
                Ok(buf) => buf,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            };
            if available.is_empty() {
                break;
            }
            let remaining = dst.len() - filled;
            let window = &available[..available.len().min(remaining)];
            if let Some(pos) = window.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                dst[filled..filled + take].copy_from_slice(&window[..take]);
                (take, true)
            } else {
                let take = window.len();
                dst[filled..filled + take].copy_from_slice(window);
                (take, false)
            }
        };
        reader.consume(to_copy);
        filled += to_copy;
        if found_nl {
            break;
        }
    }
    Ok(filled)
}

/// يقرأ تدفق `BufRead` سطرًا بسطر بسقف حمولة صارم (`max_line_bytes`) ويمرّر بايتات كل سطر
/// (بعد تجريد نهاية السطر `\n` أو `\r\n` فقط) إلى `on_line`.
///
/// - يرفض `max_line_bytes == 0` فورًا بخطأ [`io::ErrorKind::InvalidInput`] بصفر تخصيصات كومة.
/// - يسمح بقراءة حتى `max_line_bytes + 2` بايت لاستيعاب سطر بطول `max_line_bytes` بالضبط متبوعًا بـ `\r\n`.
/// - يجرّد `\n` الختامي فقط، ويجرّد `\r` السابق له فقط عند وجود `\n` (لا يجرّد `\r` عاريًا عند `EOF`).
/// - يرفض أي سطر تتجاوز حمولته `max_line_bytes` بخطأ [`io::ErrorKind::InvalidData`] بصفر تخصيصات كومة.
pub fn for_each_bounded_line<R: BufRead, F>(
    mut reader: R,
    max_line_bytes: usize,
    mut on_line: F,
) -> io::Result<()>
where
    F: FnMut(&[u8]) -> io::Result<()>,
{
    if max_line_bytes == 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }

    let read_limit_usize = max_line_bytes.saturating_add(2);
    let read_limit_u64 = u64::try_from(max_line_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(2);
    let mut heap_buf = Vec::new();

    loop {
        let fast_consume = {
            let available = match reader.fill_buf() {
                Ok(buf) => buf,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            };
            if available.is_empty() {
                break;
            }
            let scan_len = available.len().min(read_limit_usize);
            if let Some(nl_pos) = available[..scan_len].iter().position(|&b| b == b'\n') {
                let line_bytes = strip_line_ending(&available[..=nl_pos]);
                if line_bytes.len() > max_line_bytes {
                    return Err(io::Error::from(io::ErrorKind::InvalidData));
                }
                on_line(line_bytes)?;
                Some(nl_pos + 1)
            } else if available.len() > max_line_bytes
                && (available.len() >= read_limit_usize || available[max_line_bytes] != b'\r')
            {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            } else {
                None
            }
        };

        if let Some(consumed) = fast_consume {
            reader.consume(consumed);
            continue;
        }

        if read_limit_usize <= STACK_SCRATCH_LEN {
            let mut stack_buf = [0u8; STACK_SCRATCH_LEN];
            let filled = read_until_lf_into_slice(&mut reader, &mut stack_buf[..read_limit_usize])?;
            if filled == 0 {
                break;
            }
            let line_bytes = strip_line_ending(&stack_buf[..filled]);
            if line_bytes.len() > max_line_bytes {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            on_line(line_bytes)?;
        } else {
            heap_buf.clear();
            let bytes_read = (&mut reader)
                .take(read_limit_u64)
                .read_until(b'\n', &mut heap_buf)?;
            if bytes_read == 0 {
                break;
            }
            let line_bytes = strip_line_ending(heap_buf.as_slice());
            if line_bytes.len() > max_line_bytes {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            on_line(line_bytes)?;
        }
    }

    Ok(())
}

/// يقرأ تدفق `Read` بالكامل في `Vec<u8>` بسقف بايتات صارم (`max_bytes`) دون الاعتماد على حجم
/// بيانات وصفية مسبقة، ويفشل بإغلاق آمن ([`io::ErrorKind::InvalidData`]) فور تجاوز السقف
/// بعد قراءة `max_bytes + 1` بايت على الأكثر لمنع استنفاد الذاكرة (`OOM DoS`) وبصفر تخصيصات كومة
/// عند الرفض للحدود التي لا تتجاوز مخزن المكدس.
pub fn read_to_end_bounded<R: Read>(mut reader: R, max_bytes: usize) -> io::Result<Vec<u8>> {
    if max_bytes < STACK_SCRATCH_LEN {
        let mut stack_buf = [0u8; STACK_SCRATCH_LEN];
        let limit = max_bytes + 1;
        let mut filled = 0;
        while filled < limit {
            match reader.read(&mut stack_buf[filled..limit]) {
                Ok(0) => break,
                Ok(n) => {
                    filled += n;
                    if filled > max_bytes {
                        return Err(io::Error::from(io::ErrorKind::InvalidData));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        let mut out = Vec::with_capacity(filled);
        out.extend_from_slice(&stack_buf[..filled]);
        return Ok(out);
    }

    let read_limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    (&mut reader).take(read_limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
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
}
