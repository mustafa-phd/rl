//! تدريب 01 — حراسة منفذ `CGNAT` بخصوصية الحقل (`Private Witness Constructor` — خطأ `E0603`).
//!
//! المهمة: تحاول `allocate_shared_port` بناء `cgnat::SharedPort(port)` مباشرةً متجاوزةً
//! بوابة التحقق `SharedPort::new`، فيرفضها المترجم (`E0603`). أصلح الدالة لاستخدام
//! البوابة المفحوصة دون جعل الحقل الداخلي عامًا (`pub`).

#![crate_type = "lib"]
#![forbid(unsafe_code)]

pub mod cgnat {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SharedPort(u16);

    impl SharedPort {
        pub const fn new(port: u16) -> Option<Self> {
            if port >= 1024 { Some(Self(port)) } else { None }
        }

        pub const fn value(self) -> u16 {
            self.0
        }
    }
}

pub fn format_port_label(port: cgnat::SharedPort) -> u16 {
    port.value()
}

pub fn allocate_shared_port(port: u16) -> Option<u16> {
    let valid = cgnat::SharedPort(port);
    Some(format_port_label(valid))
}
