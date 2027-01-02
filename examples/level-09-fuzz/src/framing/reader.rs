//! قارئ مجزّأ حتمي ([`FragmentedInterruptedReader`]) وهدف الاختبار العشوائي لقارئي الإطارات المحدودين.

use level_09_crypto_pqc::framing::{self, MAX_PAYLOAD};
use std::cell::RefCell;
use std::io::{self, Cursor, ErrorKind, Read};
use std::time::{Duration, Instant};

#[derive(Default)]
struct ReaderFuzzScratch {
    cursor_buf: Vec<u8>,
    frag_buf: Vec<u8>,
    future_buf: Vec<u8>,
    future_frag_buf: Vec<u8>,
}

impl ReaderFuzzScratch {
    const fn new() -> Self {
        Self {
            cursor_buf: Vec::new(),
            frag_buf: Vec::new(),
            future_buf: Vec::new(),
            future_frag_buf: Vec::new(),
        }
    }
}

thread_local! {
    static READER_FUZZ_SCRATCH: RefCell<ReaderFuzzScratch> =
        const { RefCell::new(ReaderFuzzScratch::new()) };
}

/// قارئ `Read` حتمي وسريع (بلا `thread::sleep`) يحاكي القراءات الجزئية وإرجاع `ErrorKind::Interrupted`
/// وفق جدول خطوات محدد مسبقًا لاختبار مسارات إعادة المحاولة والتجميع المجزّأ في `read_bounded_frame`.
#[derive(Debug, Clone)]
pub struct FragmentedInterruptedReader<'a> {
    data: &'a [u8],
    pos: usize,
    script: &'a [u8],
    step: usize,
    consecutive_interrupts: u8,
    interrupts_emitted: usize,
    partial_reads: usize,
}

impl<'a> FragmentedInterruptedReader<'a> {
    /// ينشئ قارئًا مجزّأً حتميًا فوق `data` يتحكّم في أحجام الدفعات والمقاطعات عبر `script`.
    #[must_use]
    pub const fn new(data: &'a [u8], script: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            script,
            step: 0,
            consecutive_interrupts: 0,
            interrupts_emitted: 0,
            partial_reads: 0,
        }
    }

    /// يعيد عدد مرات حقن `ErrorKind::Interrupted` أثناء القراءة.
    #[must_use]
    pub const fn interrupts_emitted(&self) -> usize {
        self.interrupts_emitted
    }

    /// يعيد عدد القراءات الجزئية التي أعادت أقل من طول المخزن المطلوب.
    #[must_use]
    pub const fn partial_reads(&self) -> usize {
        self.partial_reads
    }
}

impl Read for FragmentedInterruptedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let code = self.script.get(self.step).copied().unwrap_or(1);
        self.step = if self.script.is_empty() {
            self.step.wrapping_add(1)
        } else {
            (self.step + 1) % self.script.len()
        };

        // حقن ErrorKind::Interrupted بسقف مقاطعتين متتاليتين لضمان التقدّم الحتمي السريع بلا تعليق.
        if (code & 0x03) == 0 && self.consecutive_interrupts < 2 && self.pos < self.data.len() {
            self.consecutive_interrupts += 1;
            self.interrupts_emitted += 1;
            return Err(io::Error::from(ErrorKind::Interrupted));
        }

        self.consecutive_interrupts = 0;
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let max_chunk = (usize::from(code) % 7) + 1;
        let remaining = self.data.len() - self.pos;
        let count = remaining.min(buf.len()).min(max_chunk);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(..count),
            self.data.get(self.pos..self.pos + count),
        ) {
            dst.copy_from_slice(src);
        }
        self.pos += count;
        if count < buf.len() {
            self.partial_reads += 1;
        }
        Ok(count)
    }
}

/// دالة هدف Fuzzing لقارئي الإطارات المحدودين بالتدفّق ([`framing::read_bounded_frame`]
/// و [`framing::read_bounded_frame_with_deadline`]) فوق كل من `std::io::Cursor`
/// و [`FragmentedInterruptedReader`] دون أي `thread::sleep`.
///
/// تتحقق من ثبات سقف `MAX_FRAME_LEN` وصحة `framing::parse_frame(&buf)` وقناع `ALLOWED_FLAGS_MASK` عند النجاح،
/// وتطابق النتائج التام بين القراءة الكاملة والقراءة المجزّأة مع إعادة محاولة `ErrorKind::Interrupted`،
/// وإفراغ `buf` عند الخطأ، وصفر تخصيص (`buf.capacity() == 0`) مع `ErrorKind::TimedOut`
/// عند تمرير مهلة منقضية مسبقًا.
pub fn fuzz_read_bounded_frame(data: &[u8]) {
    READER_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fuzz_read_bounded_frame_with_scratch(data, &mut scratch);
    });
}

fn fuzz_read_bounded_frame_with_scratch(data: &[u8], scratch: &mut ReaderFuzzScratch) {
    const DEFAULT_SCRIPT: &[u8] = &[0, 1, 0, 2, 0, 3, 1, 0, 5];
    let script = if data.is_empty() {
        DEFAULT_SCRIPT
    } else {
        data
    };

    let mut cursor = Cursor::new(data);
    scratch.cursor_buf.clear();
    let cursor_res = framing::read_bounded_frame(&mut cursor, &mut scratch.cursor_buf);

    let mut frag_reader = FragmentedInterruptedReader::new(data, script);
    scratch.frag_buf.clear();
    let frag_res = framing::read_bounded_frame(&mut frag_reader, &mut scratch.frag_buf);

    match (&cursor_res, &frag_res) {
        (Ok(()), Ok(())) => {
            assert_eq!(scratch.cursor_buf, scratch.frag_buf);
            assert!(scratch.cursor_buf.len() <= framing::MAX_FRAME_LEN);
            let (frame, tail) = crate::assert_ok(
                framing::parse_frame(&scratch.cursor_buf),
                "read_bounded_frame output must parse cleanly",
            );
            assert!(tail.is_empty());
            assert_eq!(frame.version, framing::PROTOCOL_VERSION);
            assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
            assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
        }
        (Err(e1), Err(e2)) => {
            assert_eq!(e1.kind(), e2.kind());
            assert!(scratch.cursor_buf.is_empty());
            assert!(scratch.frag_buf.is_empty());
        }
        _ => {
            assert_eq!(
                cursor_res.is_ok(),
                frag_res.is_ok(),
                "Cursor vs FragmentedInterruptedReader mismatch in read_bounded_frame: {cursor_res:?} vs {frag_res:?}"
            );
        }
    }

    let mut future_cursor = Cursor::new(data);
    scratch.future_buf.clear();
    let future_deadline = Instant::now() + Duration::from_secs(60);
    let deadline_cursor_res = framing::read_bounded_frame_with_deadline(
        &mut future_cursor,
        &mut scratch.future_buf,
        future_deadline,
    );

    let mut future_frag = FragmentedInterruptedReader::new(data, DEFAULT_SCRIPT);
    scratch.future_frag_buf.clear();
    let deadline_frag_res = framing::read_bounded_frame_with_deadline(
        &mut future_frag,
        &mut scratch.future_frag_buf,
        future_deadline,
    );

    match (&deadline_cursor_res, &deadline_frag_res) {
        (Ok(()), Ok(())) => {
            assert_eq!(scratch.future_buf, scratch.future_frag_buf);
            assert_eq!(scratch.future_buf, scratch.cursor_buf);
            assert!(scratch.future_buf.len() <= framing::MAX_FRAME_LEN);
            let (frame, tail) = crate::assert_ok(
                framing::parse_frame(&scratch.future_buf),
                "read_bounded_frame_with_deadline output must parse cleanly",
            );
            assert!(tail.is_empty());
            assert_eq!(frame.version, framing::PROTOCOL_VERSION);
            assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
            assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
        }
        (Err(e1), Err(e2)) => {
            assert_eq!(e1.kind(), e2.kind());
            assert!(scratch.future_buf.is_empty());
            assert!(scratch.future_frag_buf.is_empty());
        }
        _ => {
            assert_eq!(
                deadline_cursor_res.is_ok(),
                deadline_frag_res.is_ok(),
                "Cursor vs FragmentedInterruptedReader mismatch in read_bounded_frame_with_deadline: {deadline_cursor_res:?} vs {deadline_frag_res:?}"
            );
        }
    }

    let mut expired_cursor = Cursor::new(data);
    let mut expired_buf = Vec::new();
    let expired_deadline = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap_or_else(Instant::now);
    let err = crate::assert_err(
        framing::read_bounded_frame_with_deadline(
            &mut expired_cursor,
            &mut expired_buf,
            expired_deadline,
        ),
        "already-expired deadline must fail with TimedOut",
    );
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert!(expired_buf.is_empty());
    assert_eq!(expired_buf.capacity(), 0);
}
