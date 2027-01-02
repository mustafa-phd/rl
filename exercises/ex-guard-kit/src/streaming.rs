//! جاسوس تدفق محدود الذاكرة (`O(1)`) لقارئات `Read`/`BufRead`.
//!
//! يتحقق [`StreamingBudgetReader`] من أن المستهلك يعالج التدفق سطرًا بسطر أو دفعةً بدفعة
//! بدل تحميل كامل التدفق في الذاكرة عبر `read_to_end`/`read_to_string` أو تجميع جميع الأسطر
//! في `Vec` قبل البدء في الإخراج.

use std::io::{self, BufRead, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// نوع انتهاك ميزانية البث المتدفق (`O(1)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamingViolation {
    /// استدعى المستهلك `Read::read_to_end` أو `Read::read_to_string` لتحميل التدفق كاملًا في الذاكرة.
    ReadToEndCalled { method: &'static str },
    /// تجاوزت البايتات المقروءة دون تقدّم في الإخراج سقف الذاكرة المسموح به (مثل `lines().collect::<Vec<_>>()`).
    LeadBudgetExceeded {
        lead_bytes: usize,
        max_lead_bytes: usize,
    },
}

/// إحصاءات استهلاك التدفق المسجَّلة بواسطة [`StreamingBudgetReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamingStats {
    pub total_bytes_read: usize,
    pub total_records_emitted: usize,
    pub peak_lead_bytes: usize,
    pub read_to_end_called: bool,
    pub violation: Option<StreamingViolation>,
}

/// مقبض مشترك يتتبّع عدد عمليات الإخراج/البايتات المكتوبة لإثبات المعالجة التدريجية.
#[derive(Debug, Clone, Default)]
pub struct StreamingProgress {
    output_events: Arc<AtomicUsize>,
    output_bytes: Arc<AtomicUsize>,
}

impl StreamingProgress {
    /// يُنشئ مقبض تتبّع جديدًا بحالة صفرية.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// يسجّل حدوث عملية إخراج/معالجة تدريجية بحجم `bytes`.
    pub fn record_output(&self, bytes: usize) {
        if bytes > 0 {
            self.output_events.fetch_add(1, Ordering::Relaxed);
            self.output_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    /// يعيد عدد أحداث الإخراج المسجَّلة.
    #[must_use]
    pub fn output_events(&self) -> usize {
        self.output_events.load(Ordering::Relaxed)
    }

    /// يعيد إجمالي بايتات الإخراج المسجَّلة.
    #[must_use]
    pub fn output_bytes(&self) -> usize {
        self.output_bytes.load(Ordering::Relaxed)
    }
}

/// غلاف `Write` يسجّل تلقائيًا كل عملية كتابة غير فارغة في [`StreamingProgress`].
pub struct ProgressTrackingWriter<W> {
    inner: W,
    progress: StreamingProgress,
    flushed: bool,
}

impl<W> ProgressTrackingWriter<W> {
    /// يُنشئ كاتبًا متتبِّعًا للتقدّم والتفريغ الصريح حول `inner`.
    pub fn new(inner: W, progress: StreamingProgress) -> Self {
        Self {
            inner,
            progress,
            flushed: false,
        }
    }

    /// يعيد `true` إذا كانت آخر عملية هي `flush()` بنجاح.
    #[must_use]
    pub fn is_flushed(&self) -> bool {
        self.flushed
    }

    /// يعيد مرجعًا للكاتب الداخلي.
    #[must_use]
    pub fn inner(&self) -> &W {
        &self.inner
    }

    /// يستهلك الغلاف ويعيد الكاتب الداخلي.
    #[must_use]
    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for ProgressTrackingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.flushed = false;
        let written = self.inner.write(buf)?;
        self.progress.record_output(written);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()?;
        self.flushed = true;
        Ok(())
    }
}

enum StreamSource {
    Slice {
        data: Vec<u8>,
        pos: usize,
    },
    Generator {
        total_records: usize,
        next_record: usize,
        make_record: Box<dyn FnMut(usize) -> String>,
    },
}

/// قارئ `Read` + `BufRead` محدود الميزانية يكشف القراءة الكاملة في الذاكرة (`read_to_end` /
/// `read_to_string`) ويكشف كذلك تجميع كامل التدفق قبل الإخراج عند ربطه بـ [`StreamingProgress`].
pub struct StreamingBudgetReader {
    source: StreamSource,
    chunk_limit: usize,
    buf: Vec<u8>,
    buf_pos: usize,
    total_bytes_read: usize,
    total_records_emitted: usize,
    peak_lead_bytes: usize,
    read_to_end_called: bool,
    violation: Option<StreamingViolation>,
    lead_guard: Option<LeadGuard>,
}

struct LeadGuard {
    max_lead_bytes: usize,
    progress: StreamingProgress,
    last_seen_events: usize,
    bytes_read_at_last_event: usize,
}

impl StreamingBudgetReader {
    /// يُنشئ قارئ تدفق من شريحة بايتات جاهزة بحدّ قطعة تخزين مؤقت `chunk_limit`.
    #[must_use]
    pub fn from_bytes(data: impl Into<Vec<u8>>, chunk_limit: usize) -> Self {
        Self {
            source: StreamSource::Slice {
                data: data.into(),
                pos: 0,
            },
            chunk_limit: chunk_limit.max(1),
            buf: Vec::new(),
            buf_pos: 0,
            total_bytes_read: 0,
            total_records_emitted: 0,
            peak_lead_bytes: 0,
            read_to_end_called: false,
            violation: None,
            lead_guard: None,
        }
    }

    /// يُنشئ قارئ تدفق اصطناعي يولّد `total_records` سجلًا عند الطلب بذاكرة `O(1)` دون
    /// تخصيص التدفق كاملًا مسبقًا.
    #[must_use]
    pub fn from_record_generator<F>(
        total_records: usize,
        chunk_limit: usize,
        make_record: F,
    ) -> Self
    where
        F: FnMut(usize) -> String + 'static,
    {
        Self {
            source: StreamSource::Generator {
                total_records,
                next_record: 0,
                make_record: Box::new(make_record),
            },
            chunk_limit: chunk_limit.max(1),
            buf: Vec::new(),
            buf_pos: 0,
            total_bytes_read: 0,
            total_records_emitted: 0,
            peak_lead_bytes: 0,
            read_to_end_called: false,
            violation: None,
            lead_guard: None,
        }
    }

    /// يفعّل حارس سقف القراءة المسبقة دون إخراج (`max_lead_bytes`) مرتبطًا بمقبض `progress`.
    ///
    /// إذا قرأ المستهلك أكثر من `max_lead_bytes` بايت دون تسجيل أي تقدّم في الإخراج
    /// (مثل `reader.lines().collect::<Vec<_>>()` ثم الكتابة لاحقًا)، يُسجَّل انتهاك فوري
    /// وتُعيد عمليات القراءة خطأ `io::ErrorKind::Other`.
    #[must_use]
    pub fn with_max_lead_bytes(
        mut self,
        max_lead_bytes: usize,
        progress: StreamingProgress,
    ) -> Self {
        let initial_events = progress.output_events();
        self.lead_guard = Some(LeadGuard {
            max_lead_bytes: max_lead_bytes.max(1),
            progress,
            last_seen_events: initial_events,
            bytes_read_at_last_event: 0,
        });
        self
    }

    /// يعيد لقطة إحصاءات الاستهلاك الحالية.
    #[must_use]
    pub fn stats(&self) -> StreamingStats {
        StreamingStats {
            total_bytes_read: self.total_bytes_read,
            total_records_emitted: self.total_records_emitted,
            peak_lead_bytes: self.peak_lead_bytes,
            read_to_end_called: self.read_to_end_called,
            violation: self.violation,
        }
    }

    /// يتحقق من عدم تسجيل أي انتهاك لبث الذاكرة `O(1)` ويعيد رسالة خطأ واضحة عند الفشل.
    pub fn check_streaming_compliant(&self) -> Result<(), String> {
        if let Some(violation) = &self.violation {
            return Err(match violation {
                StreamingViolation::ReadToEndCalled { method } => format!(
                    "انتهاك معالجة التدفق بذاكرة O(1): يُمنع استدعاء `{method}` لتحميل التدفق كاملًا في الذاكرة؛ استخدم القراءة التدريجية عبر `BufRead` (مثل `read_line`/`lines`)."
                ),
                StreamingViolation::LeadBudgetExceeded {
                    lead_bytes,
                    max_lead_bytes,
                } => format!(
                    "انتهاك معالجة التدفق بذاكرة O(1): تم قراءة {lead_bytes} بايت دون إخراج تدريجي (الحد الأقصى {max_lead_bytes} بايت)؛ يُمنع تخزين كامل الأسطر في الذاكرة قبل المعالجة."
                ),
            });
        }
        Ok(())
    }

    fn record_bytes_consumed(&mut self, count: usize) -> io::Result<()> {
        if count == 0 {
            return Ok(());
        }
        self.total_bytes_read = self.total_bytes_read.saturating_add(count);
        if let Some(guard) = &mut self.lead_guard {
            let current_events = guard.progress.output_events();
            if current_events != guard.last_seen_events {
                guard.last_seen_events = current_events;
                guard.bytes_read_at_last_event = self.total_bytes_read;
            }
            let lead_bytes = self
                .total_bytes_read
                .saturating_sub(guard.bytes_read_at_last_event);
            if lead_bytes > self.peak_lead_bytes {
                self.peak_lead_bytes = lead_bytes;
            }
            if lead_bytes > guard.max_lead_bytes {
                let violation = StreamingViolation::LeadBudgetExceeded {
                    lead_bytes,
                    max_lead_bytes: guard.max_lead_bytes,
                };
                self.violation.get_or_insert(violation);
                return Err(io::Error::other(
                    "StreamingBudgetReader: exceeded O(1) lead budget without incremental output",
                ));
            }
        }
        Ok(())
    }

    fn refill_internal(&mut self) -> io::Result<()> {
        if self.buf_pos < self.buf.len() {
            return Ok(());
        }
        self.buf.clear();
        self.buf_pos = 0;

        match &mut self.source {
            StreamSource::Slice { data, pos } => {
                if *pos < data.len() {
                    let end = (*pos + self.chunk_limit).min(data.len());
                    if let Some(chunk) = data.get(*pos..end) {
                        self.buf.extend_from_slice(chunk);
                    }
                    *pos = end;
                }
            }
            StreamSource::Generator {
                total_records,
                next_record,
                make_record,
            } => {
                while self.buf.len() < self.chunk_limit && *next_record < *total_records {
                    let record = make_record(*next_record);
                    *next_record += 1;
                    self.total_records_emitted += 1;
                    self.buf.extend_from_slice(record.as_bytes());
                    if !self.buf.is_empty() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}

impl Read for StreamingBudgetReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if let Some(violation) = &self.violation {
            return Err(io::Error::other(format!(
                "StreamingBudgetReader violation: {violation:?}"
            )));
        }
        if out.is_empty() {
            return Ok(0);
        }
        self.refill_internal()?;
        let available = self.buf.get(self.buf_pos..).unwrap_or(&[]);
        if available.is_empty() {
            return Ok(0);
        }
        let n = available.len().min(out.len()).min(self.chunk_limit);
        if let (Some(dst), Some(src)) = (out.get_mut(..n), available.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.buf_pos += n;
        self.record_bytes_consumed(n)?;
        Ok(n)
    }

    fn read_to_end(&mut self, _buf: &mut Vec<u8>) -> io::Result<usize> {
        self.read_to_end_called = true;
        self.violation = Some(StreamingViolation::ReadToEndCalled {
            method: "read_to_end",
        });
        Err(io::Error::other(
            "StreamingBudgetReader: read_to_end is forbidden for O(1)-memory streaming consumers",
        ))
    }

    fn read_to_string(&mut self, _buf: &mut String) -> io::Result<usize> {
        self.read_to_end_called = true;
        self.violation = Some(StreamingViolation::ReadToEndCalled {
            method: "read_to_string",
        });
        Err(io::Error::other(
            "StreamingBudgetReader: read_to_string is forbidden for O(1)-memory streaming consumers",
        ))
    }
}

impl BufRead for StreamingBudgetReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if let Some(violation) = &self.violation {
            return Err(io::Error::other(format!(
                "StreamingBudgetReader violation: {violation:?}"
            )));
        }
        self.refill_internal()?;
        let remaining = self.buf.get(self.buf_pos..).unwrap_or(&[]);
        let cap = remaining.len().min(self.chunk_limit);
        Ok(remaining.get(..cap).unwrap_or(remaining))
    }

    fn consume(&mut self, amt: usize) {
        let clamped = amt.min(self.buf.len().saturating_sub(self.buf_pos));
        self.buf_pos += clamped;
        let _ = self.record_bytes_consumed(clamped);
    }
}
