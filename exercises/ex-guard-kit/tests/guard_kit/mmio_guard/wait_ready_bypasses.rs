//! اختبارات رفض مسارات التحايل في `verify_volatile_wait_ready_guard`.

use super::assert_wait_ready_bypasses_rejected;

const WAIT_READY_BYPASS_CASES: &[(&str, &str)] = &[
    (
        "file-level fn spin_loop shadowing",
        r#"
        fn spin_loop() {}
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "local closure shadowing spin_loop",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let spin_loop = || {};
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "direct unsafe block inside wait_ready",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    let v = unsafe { core::ptr::read_volatile(self.inner.get()) };
                    if (v & mask) != 0 { return true; }
                    let _ = self.read();
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "missing self.read() call in wait_ready",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, _mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "missing spin_loop() call in wait_ready",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                }
                false
            }
        }
        "#,
    ),
    (
        "dead if false branch wrapping spin_loop inside loop",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    if false {
                        core::hint::spin_loop();
                    }
                }
                false
            }
        }
        "#,
    ),
    (
        "spin_loop placed outside loop",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                core::hint::spin_loop();
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                }
                false
            }
        }
        "#,
    ),
    (
        "spin_loop inside statically empty for 0..0 loop",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                }
                for _ in 0..0 {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "spin_loop inside while false loop",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                }
                while false {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "uninvoked closure decoy hiding spin_loop inside loop",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    let _f = || core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "spin_loop inside if 0 == 1 dead branch",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    if 0 == 1 {
                        core::hint::spin_loop();
                    }
                }
                false
            }
        }
        "#,
    ),
    (
        "spin_loop inside for _ in [] empty array loop",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                }
                for _ in [] {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "spin_loop inside for _ in core::iter::empty() loop",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                }
                for _ in core::iter::empty::<usize>() {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "spin_loop after if true { break; }",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    if true { break; }
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "use self::noop as spin_loop alias shadowing",
        r#"
        fn noop() {}
        use self::noop as spin_loop;
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    spin_loop();
                }
                false
            }
        }
        "#,
    ),
];

pub(super) fn run() {
    assert_wait_ready_bypasses_rejected(WAIT_READY_BYPASS_CASES);
}
