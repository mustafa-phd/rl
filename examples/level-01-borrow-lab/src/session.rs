//! وحدة الجلسة والتدقيق: التعايش بين المراجع المستعارة `'a` والتعديل الداخلي الصفري الكلفة عبر `Cell`.
//!
//! تُستخدم `Cell<AuditMetrics>` هنا لأن `AuditMetrics` نوع `Copy` صغير من العدّادات، فتتجنب
//! فحوصات الاستعارة وقت التشغيل وتخصيصات `.clone()`، بينما تبقى `RefCell` للأنواع غير `Copy`.

use std::cell::Cell;

use crate::error::LineError;
use crate::normalize::NormalizedEvent;
use crate::parser::{Level, safe_utf8_preview};

/// مقاييس قراءة وتدقيق من نوع `Copy` تُحدَّث داخليًا عبر `Cell` أثناء الاستعلامات المرجعية `&self`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AuditMetrics {
    pub queries_executed: usize,
    pub previews_rendered: usize,
    pub zero_copy_events: usize,
    pub redacted_events: usize,
}

/// جلسة تدقيق تحتفظ بعروض مستعارة `'a` وبسجل الأخطاء وبمقاييس داخلية عبر `Cell`.
#[derive(Debug)]
pub struct AuditSession<'a> {
    events: Vec<NormalizedEvent<'a>>,
    rejected: Vec<LineError>,
    metrics: Cell<AuditMetrics>,
}

impl<'a> AuditSession<'a> {
    /// يبني جلسة تدقيق من الأحداث الصالحة والأسطر المرفوضة.
    pub fn new(events: Vec<NormalizedEvent<'a>>, rejected: Vec<LineError>) -> Self {
        let zero_copy_events = events.iter().filter(|ev| ev.is_zero_copy()).count();
        let redacted_events = events.len().saturating_sub(zero_copy_events);
        Self {
            events,
            rejected,
            metrics: Cell::new(AuditMetrics {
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

    /// يستعلم عن أحداث خدمة معينة عبر `&self` ويعيد مُكرّرًا كسولًا صفري التخصيص
    /// مع زيادة عدّاد `queries_executed` فورًا داخل `Cell`.
    pub fn query_by_service(&self, service: &str) -> impl Iterator<Item = &NormalizedEvent<'a>> {
        let mut metrics = self.metrics.get();
        metrics.queries_executed += 1;
        self.metrics.set(metrics);
        self.events.iter().filter(move |ev| ev.service() == service)
    }

    /// يستعلم عن أحداث مستوى معيّن عبر `&self` ويعيد مُكرّرًا كسولًا صفري التخصيص
    /// مع تحديث المقاييس الداخلية فورًا داخل `Cell`.
    pub fn query_by_level(&self, level: Level) -> impl Iterator<Item = &NormalizedEvent<'a>> {
        let mut metrics = self.metrics.get();
        metrics.queries_executed += 1;
        self.metrics.set(metrics);
        self.events.iter().filter(move |ev| ev.level() == level)
    }

    /// يولّد معاينة `UTF-8` آمنة لرسالة الحدث رقم `idx` دون `panic!` ويسجّل ذلك في `Cell`.
    pub fn render_preview(&self, idx: usize, max_bytes: usize) -> Option<&str> {
        let ev = self.events.get(idx)?;
        let mut metrics = self.metrics.get();
        metrics.previews_rendered += 1;
        self.metrics.set(metrics);
        Some(safe_utf8_preview(ev.message(), max_bytes))
    }

    /// يعيد لقطة منسوخة (`Copy`) من المقاييس الحالية دون فحص استعارة وقت التشغيل ودون `.clone()`.
    pub fn metrics_snapshot(&self) -> AuditMetrics {
        self.metrics.get()
    }
}
