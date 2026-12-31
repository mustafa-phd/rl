//! حارس بروتوكول `HTTP/2` ضد هجوم إعادة التعيين السريع (`Rapid Reset`) وتصاريح ملكية `RAII`.

use super::HttpEdgeError;
use std::cell::Cell;
use ttl_store::{FutureDeadline, MonotonicWatermark};

/// حارس بروتوكول `HTTP/2` لفرض `MAX_CONCURRENT_STREAMS` وكشف هجوم `Rapid Reset` (`RST_STREAM`).
///
/// غير قابل للاستنساخ (`!Clone`) حتى لا تتضاعف ميزانية التدفقات أو عدّاد الإلغاءات لاتصال واحد،
/// ويدير فتح التدفقات عبر تصاريح ملكية `RAII` ([`Http2StreamGuard`]) مع ساعة رتيبة ([`MonotonicWatermark`]).
///
/// ```compile_fail,E0599
/// use level_20_network_edge::http_edge::Http2ResetGuard;
///
/// let guard = Http2ResetGuard::new(100, 10, 10);
/// // ❌ لا يُترجم: Http2ResetGuard غير قابل للاستنساخ لمنع مضاعفة ميزانية الاتصال
/// let _dup = guard.clone();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Http2ResetGuard {
    max_concurrent_streams: u32,
    active_streams: Cell<u32>,
    max_resets_per_window: u32,
    window_secs: u64,
    clock: Cell<MonotonicWatermark>,
    window_start_sec: Cell<Option<u64>>,
    resets_in_window: Cell<u32>,
}

/// تصريح ملكية `RAII` لتدفق `HTTP/2` نشط؛ غير قابل للاستنساخ (`!Clone`) ويُحرّر فتحة التدفق
/// تلقائيًا عبر `Drop` عند الخروج الطبيعي أو العودة المبكرة بـ `?` أو فكّ المكدّس عند الذعر.
///
/// ```compile_fail,E0599
/// use level_20_network_edge::http_edge::Http2ResetGuard;
///
/// let guard = Http2ResetGuard::new(100, 10, 10);
/// let stream = guard.open_stream().unwrap();
/// // ❌ لا يُترجم: Http2StreamGuard غير قابل للاستنساخ لمنع تحرير أو إعادة تعيين مزدوجة
/// let _dup = stream.clone();
/// ```
#[derive(Debug)]
#[must_use = "dropping Http2StreamGuard immediately releases the HTTP/2 stream slot"]
pub struct Http2StreamGuard<'a> {
    guard: &'a Http2ResetGuard,
    released: bool,
}

impl Http2StreamGuard<'_> {
    /// يستهلك تصريح التدفق عند وصول إطار `RST_STREAM` ليُحرّر فتحة التدفق مرة واحدة فقط
    /// ويفحص سقف الإلغاءات السريعة بعد تثبيت `now_sec` عبر [`MonotonicWatermark`].
    pub fn reset(mut self, now_sec: u64) -> Result<(), HttpEdgeError> {
        self.released = true;
        self.guard.record_reset(now_sec)
    }
}

impl Drop for Http2StreamGuard<'_> {
    fn drop(&mut self) {
        if !self.released {
            self.guard.release_stream();
        }
    }
}

impl Http2ResetGuard {
    pub const fn new(
        max_concurrent_streams: u32,
        max_resets_per_window: u32,
        window_secs: u64,
    ) -> Self {
        Self {
            max_concurrent_streams,
            active_streams: Cell::new(0),
            max_resets_per_window,
            window_secs: if window_secs == 0 { 1 } else { window_secs },
            clock: Cell::new(MonotonicWatermark::new()),
            window_start_sec: Cell::new(None),
            resets_in_window: Cell::new(0),
        }
    }

    pub fn active_streams(&self) -> u32 {
        self.active_streams.get()
    }

    /// يفتح تدفقًا جديدًا بعد التأكد من عدم تجاوز `MAX_CONCURRENT_STREAMS` ويعيد حارس `RAII`
    /// يتيح تعايش عدة تدفقات متزامنة عبر `&self` ويضمن التحرير الحتمي عند الإسقاط.
    pub fn open_stream(&self) -> Result<Http2StreamGuard<'_>, HttpEdgeError> {
        let active = self.active_streams.get();
        if active >= self.max_concurrent_streams {
            return Err(HttpEdgeError::MaxConcurrentStreamsExceeded {
                limit: self.max_concurrent_streams,
            });
        }
        self.active_streams.set(active + 1);
        Ok(Http2StreamGuard {
            guard: self,
            released: false,
        })
    }

    fn release_stream(&self) {
        self.active_streams
            .set(self.active_streams.get().saturating_sub(1));
    }

    fn record_reset(&self, now_sec: u64) -> Result<(), HttpEdgeError> {
        self.release_stream();
        let mut watermark = self.clock.get();
        let effective_now = watermark.effective_now(now_sec);
        let _ = FutureDeadline::after(effective_now, self.window_secs)
            .ok_or(HttpEdgeError::ClockOverflow)?;
        let effective_now = watermark.observe(now_sec);
        self.clock.set(watermark);

        match self.window_start_sec.get() {
            None => {
                self.window_start_sec.set(Some(effective_now));
                self.resets_in_window.set(0);
            }
            Some(start) if effective_now.saturating_sub(start) >= self.window_secs => {
                self.window_start_sec.set(Some(effective_now));
                self.resets_in_window.set(0);
            }
            Some(_) => {}
        }
        let resets = self.resets_in_window.get().saturating_add(1);
        self.resets_in_window.set(resets);
        if resets > self.max_resets_per_window {
            return Err(HttpEdgeError::Http2RapidResetAbuse { resets });
        }
        Ok(())
    }
}
