//! تدريب 03 — تشخيص خطأ المترجم `E0392` وخصائص التزامن التلقائية.
//!
//! الهدف: أصلح `Ticket<State>` مع الحفاظ على `LocalOnly(pub Rc<u8>)`، وبقاء حجم `Ticket<LocalOnly>`
//! مساويًا لـ `size_of::<u64>()`، وتحقيق `Ticket<LocalOnly>: Send` تلقائيًا دون `unsafe`.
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
