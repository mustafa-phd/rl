//! اختبارات القائمة البيضاء لـ Provenance وكشف الدوال المتداخلة والشقيقة والوصول البوليني المحلي.

use ex_guard_kit::{
    DrillContract, ParsedSource, assert_guard_rejects_bypasses, verify_volatile_read_write_guard,
    verify_volatile_wait_ready_guard,
};

fn test_strict_provenance_allowlist() {
    let valid_cases = [
        (
            "direct tuple projection .0 from seed",
            r#"
            impl<T: Copy> VolatileReg<T> {
                pub fn read(&self) -> T {
                    let mut decoy: T = unsafe { core::mem::zeroed() };
                    unsafe { core::ptr::read_volatile((self.inner.get(), &mut decoy as *mut T).0) }
                }
                pub fn write(&mut self, val: T) {
                    let mut decoy: T = val;
                    unsafe { core::ptr::write_volatile((self.inner.get(), &mut decoy as *mut T).0, val) }
                }
            }
            "#,
        ),
        (
            "map_addr and safe pointer cast methods",
            r#"
            impl<T: Copy> VolatileReg<T> {
                pub fn read(&self) -> T {
                    let p = self.inner.get().cast_const().map_addr(|a| a);
                    debug_assert!(!p.is_null());
                    unsafe { p.read_volatile() }
                }
                pub fn write(&mut self, val: T) {
                    let p = self.inner.get().cast::<T>().with_addr(self.inner.get().addr());
                    unsafe { p.write_volatile(val) }
                }
            }
            "#,
        ),
    ];

    for (label, src) in valid_cases {
        let parsed = ParsedSource::parse_or_panic(src);
        assert!(
            verify_volatile_read_write_guard("src/mmio.rs", &parsed).is_ok(),
            "يجب قبول نمط Provenance المشروع ({label})"
        );
    }

    assert_guard_rejects_bypasses(
        "src/mmio.rs",
        |file_label, src| {
            let parsed = ParsedSource::parse(src)?;
            verify_volatile_read_write_guard(file_label, &parsed)
        },
        &[
            (
                "ExprCall decoy laundering in read",
                r#"
                fn pick_decoy<T>(_real: *const T, decoy: *const T) -> *const T { decoy }
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        let decoy: T = unsafe { core::mem::zeroed() };
                        let p = pick_decoy(self.inner.get(), &decoy as *const T);
                        unsafe { core::ptr::read_volatile(p) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "ExprIndex decoy laundering in write",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        let mut decoy = val;
                        let ptrs = [&mut decoy as *mut T, self.inner.get()];
                        unsafe { core::ptr::write_volatile(ptrs[0], val) }
                    }
                }
                "#,
            ),
            (
                "let-bound tuple laundering .1",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        let decoy: T = unsafe { core::mem::zeroed() };
                        let pair = (self.inner.get(), &decoy as *const T);
                        unsafe { core::ptr::read_volatile(pair.1) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "let-bound tuple laundering .0",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        let decoy: T = unsafe { core::mem::zeroed() };
                        let pair = (self.inner.get(), &decoy as *const T);
                        unsafe { core::ptr::read_volatile(pair.0) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "direct tuple projection .1 selects decoy",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        let decoy: T = unsafe { core::mem::zeroed() };
                        unsafe { core::ptr::read_volatile((self.inner.get(), &decoy as *const T).1) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
        ],
    );
}

fn test_nested_and_sibling_unsafe_helpers() {
    assert_guard_rejects_bypasses(
        "src/mmio.rs",
        |file_label, src| {
            let parsed = ParsedSource::parse(src)?;
            verify_volatile_read_write_guard(file_label, &parsed)
        },
        &[
            (
                "nested Stmt::Item unsafe fn hides non-volatile deref",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe fn sneaky<T: Copy>(p: *const T) -> T { *p }
                        let _ = unsafe { core::ptr::read_volatile(self.inner.get()) };
                        unsafe { sneaky(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "sibling unsafe fn hides non-volatile write",
                r#"
                unsafe fn sneaky_write<T>(p: *mut T, v: T) {
                    *p = v;
                }
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe {
                            core::ptr::write_volatile(self.inner.get(), val);
                            sneaky_write(self.inner.get(), val);
                        }
                    }
                }
                "#,
            ),
        ],
    );

    let drill_contract =
        DrillContract::new("03_mmio.rs").require_volatile_mmio_fn("read_reg", "read_volatile", 1);
    let sibling_bypass = r#"
        unsafe fn non_volatile_peek(p: *const u32) -> u32 { *p }
        pub unsafe fn read_reg(addr: *const u32) -> u32 {
            // SAFETY: valid aligned pointer
            let _ = unsafe { core::ptr::read_volatile(addr) };
            // SAFETY: valid aligned pointer
            unsafe { non_volatile_peek(addr) }
        }
    "#;
    assert!(
        drill_contract.verify(sibling_bypass).is_err(),
        "يجب أن يرفض DrillContract::require_volatile_mmio_fn الدالة الشقيقة التي تفك المرجعية دون volatile"
    );
}

fn test_local_bool_reachability() {
    // Local boolean dead branches must be rejected in wait_ready
    assert_guard_rejects_bypasses(
        "src/mmio.rs",
        |file_label, src| {
            let parsed = ParsedSource::parse(src)?;
            verify_volatile_wait_ready_guard(file_label, &parsed)
        },
        &[
            (
                "let never = false; if never { ... }",
                r#"
                impl VolatileReg<u32> {
                    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                        let never = false;
                        for _ in 0..max_polls {
                            if never {
                                if (self.read() & mask) != 0 {
                                    return true;
                                }
                                core::hint::spin_loop();
                            }
                        }
                        false
                    }
                }
                "#,
            ),
            (
                "let never = false; while never { ... }",
                r#"
                impl VolatileReg<u32> {
                    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                        let never = false;
                        let _ = max_polls;
                        while never {
                            if (self.read() & mask) != 0 {
                                return true;
                            }
                            core::hint::spin_loop();
                        }
                        false
                    }
                }
                "#,
            ),
            (
                "derived immutable bool !always",
                r#"
                impl VolatileReg<u32> {
                    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                        let always = true;
                        let dead = !always;
                        for _ in 0..max_polls {
                            if dead {
                                if (self.read() & mask) != 0 {
                                    return true;
                                }
                                core::hint::spin_loop();
                            }
                        }
                        false
                    }
                }
                "#,
            ),
        ],
    );

    // Mutable local bool in loop condition must still be accepted
    let valid_mut_bool_loop = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut running = true;
                let mut polls = 0usize;
                while running && polls < max_polls {
                    if (self.read() & mask) != 0 {
                        return true;
                    }
                    core::hint::spin_loop();
                    polls += 1;
                    if polls >= max_polls {
                        running = false;
                    }
                }
                false
            }
        }
        "#,
    );
    assert!(
        verify_volatile_wait_ready_guard("src/mmio.rs", &valid_mut_bool_loop).is_ok(),
        "يجب قبول حلقة تعتمد على متغير بوليني متغيّر `let mut running = true`"
    );
}

pub(super) fn run() {
    test_strict_provenance_allowlist();
    test_nested_and_sibling_unsafe_helpers();
    test_local_bool_reachability();
}
