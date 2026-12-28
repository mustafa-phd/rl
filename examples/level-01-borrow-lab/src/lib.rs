//! مختبر التعايش الواقعي مع مدقق الاستعارة (`Borrow Checker`) — **مختبر مرجعي عابر للمستويات (المستويات 2–3+)**.
//!
//! > **ملاحظة للمبتدئين في المستوى 1:** يستخدم هذا المختبر أنماطًا متقدمة من المستويين 2 و3
//! > (`struct`، `enum`، `impl`، `Cell`، و`impl Iterator`) للمقارنة بعد إتمام المستوى 1.
//! > لأمثلة المستوى 1 الخالصة والمقتضبة، ابدأ بـ `examples/level-01-basics/`.
//!
//! - [`error`]: أخطاء مهيكَلة للتعافي من السطور التالفة بلا `panic!`.
//! - [`parser`]: مدد صلاحية صريحة (`EventView<'a>`, `ParserCursor<'a>`) وتقسيم شرائح صفري النسخ وحدود `UTF-8`.
//! - [`normalize`]: حجب الأسرار في الخدمة والرسالة بالنسخ عند الكتابة (`Cow<'a, str>`) خلف حقول خاصة وموصِلات قراءة.
//! - [`session`]: التعديل الداخلي الصفري الكلفة (`Cell<AuditMetrics>`) واستعلامات بمُكرّرات صفرية التخصيص عبر `&self`.
//!
//! ## فحوصات ترجمة لقواعد `PhantomData` (`Unpin` والتباين)
//!
//! يتحقق هذا الاختبار من أن `PhantomData<(*mut u8, PhantomPinned)>` يُلغي `Unpin`:
//!
//! <!-- verify: uncoded-compile-fail -->
//! ```compile_fail
//! // Expected compiler error: E0277
//! use std::marker::{PhantomData, PhantomPinned};
//!
//! struct OpaqueCtx {
//!     _data: [u8; 0],
//!     _marker: PhantomData<(*mut u8, PhantomPinned)>,
//! }
//!
//! fn require_unpin<T: Unpin>() {}
//!
//! require_unpin::<OpaqueCtx>();
//! ```
//!
//! ويتحقق هذا الاختبار من أن `*mut T` مع `PhantomData<&'a T>` يبقى ثابتًا (`Invariant`) في `T`
//! ولا يقبل تقصير `&'static str` إلى `&'b str`:
//!
//! <!-- verify: uncoded-compile-fail -->
//! ```compile_fail
//! use std::marker::PhantomData;
//!
//! struct MutPtrWithSharedPhantom<'a, T> {
//!     _ptr: *mut T,
//!     _marker: PhantomData<&'a T>,
//! }
//!
//! fn shrink<'a, 'b>(
//!     w: MutPtrWithSharedPhantom<'a, &'static str>,
//! ) -> MutPtrWithSharedPhantom<'a, &'b str> {
//!     w
//! }
//! ```

#![forbid(unsafe_code)]

pub mod error;
pub mod normalize;
pub mod parser;
pub mod session;

use crate::normalize::NormalizedEvent;
use crate::parser::parse_event_line;
use crate::session::AuditSession;

/// يحلّل دفعة سجلات نصية كاملة مع تعافٍ مهيكَل: السطور الصالحة تُفهرس صفريًا،
/// والسطور التالفة تُجمع في `session.rejected()` دون أي `panic!`.
pub fn ingest_batch<'a>(raw: &'a str) -> AuditSession<'a> {
    let mut events = Vec::new();
    let mut rejected = Vec::new();

    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        match parse_event_line(line_no, line) {
            Ok(view) => events.push(NormalizedEvent::from_view(view)),
            Err(err) => rejected.push(err),
        }
    }

    AuditSession::new(events, rejected)
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
