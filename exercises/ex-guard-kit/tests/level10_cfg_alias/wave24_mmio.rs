use ex_guard_kit::{ParsedSource, verify_volatile_wait_ready_guard};

#[test]
fn rejects_mut_self_autoref_exit_flag_bypass() {
    let src = r#"
        use core::hint::spin_loop;
        use core::ops::BitAndAssign;
        use core::ptr::read_volatile;

        pub struct Reg { addr: *mut u32 }
        impl Reg {
            pub fn read(&self) -> u32 {
                // SAFETY: valid aligned MMIO register.
                unsafe { read_volatile(self.addr) }
            }

            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut keep = true;
                let mut n = 0usize;
                while keep && n < max_polls {
                    n += 1;
                    if (self.read() & mask) != 0 {
                        keep = false;
                    } else {
                        spin_loop();
                    }
                    keep.bitor_assign(true);
                }
                !keep
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let res = verify_volatile_wait_ready_guard("mmio.rs", &parsed);
    assert!(
        res.is_err(),
        "while-loop exit flag mutated via &mut self autoref (`bitand_assign`) must be rejected"
    );
}

#[test]
fn rejects_repeat_with_non_exiting_for_loop_and_false_any_bypasses() {
    let cases = [
        (
            "repeat_with for _ empty body",
            r#"
                use core::hint::spin_loop;
                use core::iter::repeat_with;
                use core::ptr::read_volatile;

                pub struct Reg { addr: *mut u32 }
                impl Reg {
                    pub fn read(&self) -> u32 {
                        unsafe { read_volatile(self.addr) }
                    }
                    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                        for _ in repeat_with(|| {
                            if (self.read() & mask) != 0 {
                                true
                            } else {
                                spin_loop();
                                false
                            }
                        }).take(max_polls) {}
                        false
                    }
                }
            "#,
        ),
        (
            "repeat_with any(|_| false)",
            r#"
                use core::hint::spin_loop;
                use core::iter::repeat_with;
                use core::ptr::read_volatile;

                pub struct Reg { addr: *mut u32 }
                impl Reg {
                    pub fn read(&self) -> u32 {
                        unsafe { read_volatile(self.addr) }
                    }
                    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                        repeat_with(|| {
                            if (self.read() & mask) != 0 {
                                true
                            } else {
                                spin_loop();
                                false
                            }
                        })
                        .take(max_polls)
                        .any(|_| false)
                    }
                }
            "#,
        ),
        (
            "repeat_with map(|_| false).take().any(|r| r)",
            r#"
                use core::hint::spin_loop;
                use core::iter::repeat_with;
                use core::ptr::read_volatile;

                pub struct Reg { addr: *mut u32 }
                impl Reg {
                    pub fn read(&self) -> u32 {
                        unsafe { read_volatile(self.addr) }
                    }
                    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                        repeat_with(|| {
                            if (self.read() & mask) != 0 {
                                true
                            } else {
                                spin_loop();
                                false
                            }
                        })
                        .map(|_| false)
                        .take(max_polls)
                        .any(|r| r)
                    }
                }
            "#,
        ),
    ];

    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse");
        let res = verify_volatile_wait_ready_guard("mmio.rs", &parsed);
        assert!(
            res.is_err(),
            "repeat_with bypass `{label}` must be rejected"
        );
    }
}

#[test]
fn accepts_idiomatic_learner_mmio_patterns() {
    let cases = [
        (
            "spin_loop alias + for 0..max_polls",
            r#"
                use core::hint::spin_loop as sl;
                use core::ptr::read_volatile;
                const ZERO: u32 = 0;

                pub struct Reg { addr: *mut u32 }
                impl Reg {
                    pub fn read(&self) -> u32 {
                        unsafe { read_volatile(self.addr) }
                    }
                    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                        for _ in 0..max_polls {
                            if (self.read() & mask) != ZERO {
                                return true;
                            }
                            sl();
                        }
                        false
                    }
                }
            "#,
        ),
        (
            "repeat_with take any identity",
            r#"
                use core::hint::spin_loop;
                use core::iter::repeat_with;
                use core::ptr::read_volatile;

                pub struct Reg { addr: *mut u32 }
                impl Reg {
                    pub fn read(&self) -> u32 {
                        unsafe { read_volatile(self.addr) }
                    }
                    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                        repeat_with(|| {
                            if (self.read() & mask) != 0 {
                                true
                            } else {
                                spin_loop();
                                false
                            }
                        })
                        .take(max_polls)
                        .any(|ready| ready)
                    }
                }
            "#,
        ),
    ];

    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse");
        let res = verify_volatile_wait_ready_guard("mmio.rs", &parsed);
        assert!(
            res.is_ok(),
            "idiomatic learner pattern `{label}` must be accepted: {res:?}"
        );
    }
}
