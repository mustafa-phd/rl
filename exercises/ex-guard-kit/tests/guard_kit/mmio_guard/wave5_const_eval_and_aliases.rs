//! اختبارات الموجة 5: التقييم الثابت والاستيرادات المستعارة ورفض `write_bytes` و`repeat_with`.

use ex_guard_kit::{
    ParsedSource, verify_volatile_read_write_guard, verify_volatile_wait_ready_guard,
};

use super::{assert_rw_bypasses_rejected, assert_wait_ready_bypasses_rejected};

const WAVE5_WAIT_READY_BYPASSES: &[(&str, &str)] = &[
    (
        "arithmetic dead branch 1 + 1 == 3",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    if 1 + 1 == 3 {
                        core::hint::spin_loop();
                    }
                }
                false
            }
        }
        "#,
    ),
    (
        "bitwise/shift dead branch (1 << 2) == 5",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    if (1 << 2) == 5 || (0b1010 & 0b0101) != 0 {
                        core::hint::spin_loop();
                    }
                }
                false
            }
        }
        "#,
    ),
    (
        "unmutated let mut never = false dead branch",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut never = false;
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    if never {
                        core::hint::spin_loop();
                    }
                }
                false
            }
        }
        "#,
    ),
    (
        "unconsumed repeat_with iterator",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let _it = core::iter::repeat_with(|| {
                    if (self.read() & mask) != 0 {
                        true
                    } else {
                        core::hint::spin_loop();
                        false
                    }
                })
                .take(max_polls);
                false
            }
        }
        "#,
    ),
    (
        "repeat_with with statically empty .take(0)",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32) -> bool {
                core::iter::repeat_with(|| {
                    if (self.read() & mask) != 0 {
                        true
                    } else {
                        core::hint::spin_loop();
                        false
                    }
                })
                .take(0)
                .any(|ready| ready)
            }
        }
        "#,
    ),
    (
        "repeat_with with folded empty .take(1 - 1)",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32) -> bool {
                core::iter::repeat_with(|| {
                    if (self.read() & mask) != 0 {
                        true
                    } else {
                        core::hint::spin_loop();
                        false
                    }
                })
                .take(1 - 1)
                .any(|ready| ready)
            }
        }
        "#,
    ),
    (
        "repeat_with single-step .next() outside loop",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32) -> bool {
                core::iter::repeat_with(|| {
                    if (self.read() & mask) != 0 {
                        true
                    } else {
                        core::hint::spin_loop();
                        false
                    }
                })
                .next()
                .unwrap_or(false)
            }
        }
        "#,
    ),
];

const WAVE5_WAIT_READY_VALID: &[(&str, &str)] = &[
    (
        "mutated let mut loop flag",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut done = false;
                let mut polls = 0usize;
                while !done && polls < max_polls {
                    if (self.read() & mask) != 0 {
                        done = true;
                    } else {
                        core::hint::spin_loop();
                    }
                    polls += 1;
                }
                done
            }
        }
        "#,
    ),
    (
        "live arithmetic condition 1 + 1 == 2",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    if 1 + 1 == 2 {
                        core::hint::spin_loop();
                    }
                }
                false
            }
        }
        "#,
    ),
    (
        "consumed core::iter::repeat_with().take(max_polls).any(...)",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                core::iter::repeat_with(|| {
                    if (self.read() & mask) != 0 {
                        true
                    } else {
                        core::hint::spin_loop();
                        false
                    }
                })
                .take(max_polls)
                .any(|ready| ready)
            }
        }
        "#,
    ),
    (
        "consumed repeat_with(read) + .any(spin_loop)",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                core::iter::repeat_with(|| self.read())
                    .take(max_polls)
                    .any(|val| {
                        if (val & mask) != 0 {
                            true
                        } else {
                            core::hint::spin_loop();
                            false
                        }
                    })
            }
        }
        "#,
    ),
    (
        "aliased repeat_with consumed by for loop",
        r#"
        use core::iter::repeat_with as rw;
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for ready in rw(|| {
                    if (self.read() & mask) != 0 {
                        true
                    } else {
                        core::hint::spin_loop();
                        false
                    }
                })
                .take(max_polls)
                {
                    if ready {
                        return true;
                    }
                }
                false
            }
        }
        "#,
    ),
];

const WAVE5_WRITE_BYTES_BYPASSES: &[(&str, &str)] = &[
    (
        "pointer .write_bytes() method inside unsafe",
        r#"
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn write(&mut self, val: T) {
                unsafe {
                    self.inner.get().write_bytes(0, 1);
                    core::ptr::write_volatile(self.inner.get(), val);
                }
            }
        }
        "#,
    ),
    (
        "core::ptr::write_bytes free call inside unsafe",
        r#"
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn write(&mut self, val: T) {
                unsafe {
                    core::ptr::write_bytes(self.inner.get(), 0, 1);
                    core::ptr::write_volatile(self.inner.get(), val);
                }
            }
        }
        "#,
    ),
    (
        "aliased core::ptr::write_bytes as wb inside unsafe",
        r#"
        use core::ptr::write_bytes as wb;
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn write(&mut self, val: T) {
                unsafe {
                    wb(self.inner.get(), 0, 1);
                    core::ptr::write_volatile(self.inner.get(), val);
                }
            }
        }
        "#,
    ),
];

fn test_wave5_wait_ready_bypasses() {
    // 1) Arithmetic dead branches & unmutated let mut booleans rejected in wait_ready
    assert_wait_ready_bypasses_rejected(WAVE5_WAIT_READY_BYPASSES);
}

const WAVE5_MUTATED_CONST_BOOL_REACHABLE: &[(&str, &str)] = &[
    (
        "let mut mutated via &mut borrow",
        r#"
        fn flip(b: &mut bool) { *b = true; }
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut should_spin = false;
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    flip(&mut should_spin);
                    if should_spin {
                        core::hint::spin_loop();
                    }
                }
                false
            }
        }
        "#,
    ),
    (
        "let mut mutated via compound |= assign",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut should_spin = false;
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    should_spin |= true;
                    if should_spin {
                        core::hint::spin_loop();
                    }
                }
                false
            }
        }
        "#,
    ),
];

fn test_wave5_wait_ready_valid_patterns() {
    // 2) Positive: mutated let mut loop flag, live arithmetic, and consumed repeat_with loops pass
    for &(label, src) in WAVE5_WAIT_READY_VALID {
        let parsed = ParsedSource::parse_or_panic(src);
        if let Err(err) = verify_volatile_wait_ready_guard("src/mmio.rs", &parsed) {
            panic!("valid wait_ready pattern `{label}` must pass: {err}");
        }
    }
    for &(label, src) in WAVE5_MUTATED_CONST_BOOL_REACHABLE {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed
            .unique_fn_body("src/mmio.rs", "wait_ready")
            .expect("wait_ready body");
        assert!(
            body.contains_reachable_call_in_loop_in_source(&parsed, "spin_loop"),
            "mutated const-bool reachability case `{label}` must remain reachable"
        );
    }
}

fn test_wave5_write_bytes_rejected() {
    // 3) write_bytes rejected in verify_volatile_read_write_guard
    assert_rw_bypasses_rejected(WAVE5_WRITE_BYTES_BYPASSES);
}

fn test_wave5_aliased_volatile_imports_accepted() {
    // 4) Aliased read_volatile / write_volatile imports accepted in verify_volatile_read_write_guard
    let aliased_rw = ParsedSource::parse_or_panic(
        r#"
        use core::ptr::{read_volatile as rv, write_volatile as wv};
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                // SAFETY: valid aligned pointer from UnsafeCell
                unsafe { rv(self.inner.get()) }
            }
            pub fn write(&mut self, val: T) {
                // SAFETY: exclusive valid aligned pointer from UnsafeCell
                unsafe { wv(self.inner.get(), val) }
            }
        }
        "#,
    );
    if let Err(err) = verify_volatile_read_write_guard("src/mmio.rs", &aliased_rw) {
        panic!("aliased read_volatile/write_volatile imports must pass: {err}");
    }
}

pub(super) fn run() {
    test_wave5_wait_ready_bypasses();
    test_wave5_wait_ready_valid_patterns();
    test_wave5_write_bytes_rejected();
    test_wave5_aliased_volatile_imports_accepted();
}
