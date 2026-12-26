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
#[path = "lib_tests.rs"]
mod tests;
