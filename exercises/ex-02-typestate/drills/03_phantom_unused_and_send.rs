//! تدريب 03 — معامل النوع غير المستخدم (`E0392`) ومنع تسرّب `!Send` عبر `PhantomData`.
//!
//! المهمة: الهيكل `Ticket<State>` يعلن معامل نوع غير مستخدم (`E0392`).
//! أضف حقل `PhantomData` بالصيغة التي تحافظ على حجم 0 بايت للعلامة وتبقي `Ticket<LocalOnly>`
//! يحقق `Send` رغم أن `LocalOnly` يحتوي `Rc<u8>` (`!Send`).
#![crate_type = "lib"]

use std::rc::Rc;

pub struct LocalOnly(pub Rc<u8>);

pub struct Ticket<State> {
    id: u64,
}

impl<State> Ticket<State> {
    pub fn new(id: u64) -> Self {
        Self { id }
    }

    pub fn id(&self) -> u64 {
        self.id
    }
}
