//! تدريب 03 — معامل النوع غير المستخدم (`E0392`) ومنع تسرّب `!Send` عبر `PhantomData`.
//!
//! المهمة: الهيكل `Ticket<State>` يعلن معامل نوع غير مستخدم (`E0392`).
//! أضف حقل `PhantomData` بالصيغة التي تحافظ على حجم 0 بايت للعلامة وتبقي `Ticket<LocalOnly>`
//! يحقق `Send` رغم أن `LocalOnly` يحتوي `Rc<u8>` (`!Send`).

use std::rc::Rc;

struct LocalOnly(#[expect(dead_code, reason = "علامة اختبار غير Send")] Rc<u8>);

struct Ticket<State> {
    id: u64,
}

impl<State> Ticket<State> {
    fn new(id: u64) -> Self {
        Self { id }
    }

    fn id(&self) -> u64 {
        self.id
    }
}

fn assert_send<T: Send>(_: &T) {}

fn main() {
    let ticket: Ticket<LocalOnly> = Ticket::new(42);
    assert_send(&ticket);
    assert_eq!(ticket.id(), 42);
    assert_eq!(
        std::mem::size_of::<Ticket<LocalOnly>>(),
        std::mem::size_of::<u64>()
    );
}
