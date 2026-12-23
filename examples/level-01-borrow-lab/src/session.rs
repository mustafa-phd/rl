//! وحدة الجلسة والتدقيق: التعايش بين المراجع المستعارة `'a` والتعديل الداخلي عبر `RefCell`.

use std::cell::RefCell;

use crate::error::LineError;
use crate::normalize::NormalizedEvent;
use crate::parser::{Level, safe_utf8_preview};

/// مقاييس قراءة وتدقيق تُحدَّث داخليًا عبر `RefCell` أثناء الاستعلامات المرجعية `&self`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuditMetrics {
    pub queries_executed: usize,
    pub previews_rendered: usize,
    pub zero_copy_events: usize,
    pub redacted_events: usize,
}

/// جلسة تدقيق تحتفظ بعروض مستعارة `'a` وبسجل الأخطاء وبمقاييس داخلية عبر `RefCell`.
#[derive(Debug)]
pub struct AuditSession<'a> {
    events: Vec<NormalizedEvent<'a>>,
    rejected: Vec<LineError>,
    metrics: RefCell<AuditMetrics>,
}

impl<'a> AuditSession<'a> {
    /// يبني جلسة تدقيق من الأحداث الصالحة والأسطر المرفوضة.
    pub fn new(events: Vec<NormalizedEvent<'a>>, rejected: Vec<LineError>) -> Self {
        let zero_copy_events = events.iter().filter(|ev| ev.is_zero_copy()).count();
        let redacted_events = events.len().saturating_sub(zero_copy_events);
        Self {
            events,
            rejected,
            metrics: RefCell::new(AuditMetrics {
                queries_executed: 0,
                previews_rendered: 0,
                zero_copy_events,
                redacted_events,
            }),
        }
    }

    /// يعيد جميع الأحداث الصالحة المستخرجة.
    pub fn events(&self) -> &[NormalizedEvent<'a>] {
        &self.events
    }

    /// يعيد جميع الأخطاء المهيكَلة للأسطر التي رُفضت دون إيقاف الدفعة.
    pub fn rejected(&self) -> &[LineError] {
        &self.rejected
    }

    /// يستعلم عن أحداث خدمة معينة عبر `&self` ويسجّل عدّاد الاستعلامات داخل `RefCell`.
    ///
    /// لاحظ قِصَر نطاق `borrow_mut()` لمنع أي تعارض استعارة وقت التشغيل (`BorrowMutError`).
    pub fn query_by_service(&self, service: &str) -> Vec<&NormalizedEvent<'a>> {
        {
            let mut m = self.metrics.borrow_mut();
            m.queries_executed += 1;
        }
        self.events
            .iter()
            .filter(|ev| ev.service == service)
            .collect()
    }

    /// يستعلم عن أحداث مستوى معيّن عبر `&self` مع تحديث المقاييس الداخلية.
    pub fn query_by_level(&self, level: Level) -> Vec<&NormalizedEvent<'a>> {
        {
            let mut m = self.metrics.borrow_mut();
            m.queries_executed += 1;
        }
        self.events.iter().filter(|ev| ev.level == level).collect()
    }

    /// يولّد معاينة `UTF-8` آمنة لرسالة الحدث رقم `idx` دون `panic!` ويسجّل ذلك في `RefCell`.
    pub fn render_preview(&self, idx: usize, max_bytes: usize) -> Option<&str> {
        let ev = self.events.get(idx)?;
        {
            let mut m = self.metrics.borrow_mut();
            m.previews_rendered += 1;
        }
        Some(safe_utf8_preview(ev.message.as_ref(), max_bytes))
    }

    /// يعيد لقطة مملوكة من المقاييس الحالية (يُحرّر `Ref` فورًا قبل الإرجاع).
    pub fn metrics_snapshot(&self) -> AuditMetrics {
        self.metrics.borrow().clone()
    }
}
