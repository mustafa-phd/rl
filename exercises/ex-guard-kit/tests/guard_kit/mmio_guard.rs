//! اختبارات ذاتية لحراس `MMIO` (`verify_volatile_read_write_guard` و`verify_volatile_wait_ready_guard`)
//! ولحراس قابلية الوصول (`contains_reachable_call` / `contains_reachable_call_in_loop`).

use ex_guard_kit::{
    DrillContract, ParsedSource, assert_guard_rejects_bypasses, verify_volatile_read_write_guard,
    verify_volatile_wait_ready_guard,
};

fn test_mmio_source_guards_reject_bypasses() {
    let valid_free_fn = ParsedSource::parse_or_panic(
        r#"
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                let addr = self.inner.get();
                // SAFETY: valid aligned pointer from UnsafeCell
                unsafe { core::ptr::read_volatile(addr) }
            }
            pub fn write(&mut self, val: T) {
                let addr = self.inner.get();
                // SAFETY: exclusive valid aligned pointer from UnsafeCell
                unsafe { core::ptr::write_volatile(addr, val) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 {
                        return true;
                    }
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    );
    assert!(
        verify_volatile_read_write_guard("src/mmio.rs", &valid_free_fn).is_ok(),
        "يجب قبول التنفيذ المرجعي عبر core::ptr::read_volatile/write_volatile"
    );
    assert!(
        verify_volatile_wait_ready_guard("src/mmio.rs", &valid_free_fn).is_ok(),
        "يجب قبول التنفيذ المرجعي لـ VolatileReg::wait_ready مع الحلقة وفحص القناع"
    );

    let valid_ptr_methods = ParsedSource::parse_or_panic(
        r#"
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                // SAFETY: valid aligned pointer from UnsafeCell
                unsafe { self.inner.get().read_volatile() }
            }
            pub fn write(&mut self, value: T) {
                // SAFETY: exclusive valid aligned pointer from UnsafeCell
                unsafe { self.inner.get().write_volatile(value) }
            }
        }
        "#,
    );
    assert!(
        verify_volatile_read_write_guard("src/mmio.rs", &valid_ptr_methods).is_ok(),
        "يجب قبول التنفيذ المرجعي عبر أساليب المؤشر .read_volatile()/.write_volatile() مع إعادة تسمية المعامل"
    );

    let valid_provenance_with_addr = ParsedSource::parse_or_panic(
        r#"
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                let p = self.inner.get();
                let aligned = p.with_addr(p.addr());
                // SAFETY: valid aligned pointer preserving provenance and address of self
                unsafe { core::ptr::read_volatile(aligned) }
            }
            pub fn write(&mut self, val: T) {
                let p = self.inner.get();
                let aligned = p.with_addr(p.addr());
                // SAFETY: exclusive valid aligned pointer preserving provenance and address of self
                unsafe { core::ptr::write_volatile(aligned, val) }
            }
        }
        "#,
    );
    assert!(
        verify_volatile_read_write_guard("src/mmio.rs", &valid_provenance_with_addr).is_ok(),
        "يجب قبول عمليات Strict Provenance المشروعة مثل p.with_addr(p.addr()) دون إنذار كاذب"
    );

    assert_guard_rejects_bypasses(
        "src/mmio.rs",
        |file_label, src| {
            let parsed = ParsedSource::parse(src)?;
            verify_volatile_read_write_guard(file_label, &parsed)
        },
        &[
            (
                "dead-branch read_volatile wrapper",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        if false {
                            unsafe { return core::ptr::read_volatile(self.inner.get()); }
                        }
                        unsafe { *self.inner.get() }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "loop wrapper in write",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        for _ in 0..0 {
                            unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                        }
                        unsafe { *self.inner.get() = val; }
                    }
                }
                "#,
            ),
            (
                "local closure shadowing read_volatile",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        let read_volatile = |p: *const T| unsafe { *p };
                        unsafe { read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "file-level fn write_volatile shadowing",
                r#"
                unsafe fn write_volatile<T>(p: *mut T, v: T) { unsafe { *p = v; } }
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "dummy read_volatile without self dataflow",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        let dummy = 0u32;
                        let _ = unsafe { core::ptr::read_volatile(&raw const dummy) };
                        unsafe { *self.inner.get() }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "split write_volatile calls separating self and val",
                r#"
                impl VolatileReg<u32> {
                    pub fn read(&self) -> u32 {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: u32) {
                        let mut dummy = 0u32;
                        unsafe {
                            core::ptr::write_volatile(self.inner.get(), 0u32);
                            core::ptr::write_volatile(&raw mut dummy, val);
                        }
                    }
                }
                "#,
            ),
            (
                "read_volatile outside unsafe block",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        core::ptr::read_volatile(self.inner.get())
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "raw deref taint laundering via &local in read",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        let p = self.inner.get();
                        let local = unsafe { *p };
                        unsafe { core::ptr::read_volatile(&local) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "raw deref + &mut local taint laundering in write",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        let p = self.inner.get();
                        let mut local = unsafe { *p };
                        unsafe { core::ptr::write_volatile(&mut local, val) };
                        unsafe { *p = val; }
                    }
                }
                "#,
            ),
            (
                "stack local address &raw mut local tainted via ptr-to-int cast in write",
                r#"
                impl VolatileReg<u32> {
                    pub fn read(&self) -> u32 {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: u32) {
                        let mut local = (self.inner.get() as usize) as u32;
                        unsafe { core::ptr::write_volatile(&raw mut local, val) };
                    }
                }
                "#,
            ),
            (
                "uninvoked closure decoy hiding read_volatile in read",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        let _decoy = || unsafe { core::ptr::read_volatile(self.inner.get()) };
                        unsafe { *self.inner.get() }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "uninvoked closure decoy hiding write_volatile in write",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        let _decoy = || unsafe { core::ptr::write_volatile(self.inner.get(), val) };
                    }
                }
                "#,
            ),
            (
                "non-volatile core::ptr::read inside unsafe in read",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        let v = unsafe { core::ptr::read(self.inner.get()) };
                        let _ = unsafe { core::ptr::read_volatile(self.inner.get()) };
                        v
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "non-volatile pointer .write() method inside unsafe in write",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe {
                            self.inner.get().write(val);
                            core::ptr::write_volatile(self.inner.get(), val);
                        }
                    }
                }
                "#,
            ),
            (
                "non-volatile core::ptr::copy_nonoverlapping inside unsafe in write",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe {
                            core::ptr::copy_nonoverlapping(&val, self.inner.get(), 1);
                            core::ptr::write_volatile(self.inner.get(), val);
                        }
                    }
                }
                "#,
            ),
            (
                "macro hiding raw deref inside unsafe in read",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        let p = self.inner.get();
                        let v = unsafe { std::dbg!(*p) };
                        let _ = unsafe { core::ptr::read_volatile(p) };
                        v
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "use core::ptr::read as read_volatile alias shadowing",
                r#"
                use core::ptr::read as read_volatile;
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe { read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "use core::ptr::write as write_volatile alias shadowing",
                r#"
                use core::ptr::write as write_volatile;
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "non-volatile pointer as_ref inside unsafe in read",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        let p = self.inner.get();
                        let r = unsafe { p.as_ref().unwrap() };
                        let _ = unsafe { core::ptr::read_volatile(p) };
                        *r
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "non-volatile pointer as_mut inside unsafe in write",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        let p = self.inner.get();
                        let r = unsafe { p.as_mut().unwrap() };
                        *r = val;
                        unsafe { core::ptr::write_volatile(p, val) }
                    }
                }
                "#,
            ),
            (
                "non-volatile pointer as_ref_unchecked inside unsafe in read",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        let p = self.inner.get();
                        let r = unsafe { p.as_ref_unchecked() };
                        let _ = unsafe { core::ptr::read_volatile(p) };
                        *r
                    }
                    pub fn write(&mut self, val: T) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "non-volatile pointer as_mut_unchecked inside unsafe in write",
                r#"
                impl<T: Copy> VolatileReg<T> {
                    pub fn read(&self) -> T {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: T) {
                        let p = self.inner.get();
                        let r = unsafe { p.as_mut_unchecked() };
                        *r = val;
                        unsafe { core::ptr::write_volatile(p, val) }
                    }
                }
                "#,
            ),
            (
                "with_addr decoy local address taint laundering in read",
                r#"
                impl VolatileReg<u32> {
                    pub fn read(&self) -> u32 {
                        let decoy = 0u32;
                        let fake_ptr = self.inner.get().with_addr((&raw const decoy) as usize);
                        unsafe { core::ptr::read_volatile(fake_ptr) }
                    }
                    pub fn write(&mut self, val: u32) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "with_addr decoy local address taint laundering in write",
                r#"
                impl VolatileReg<u32> {
                    pub fn read(&self) -> u32 {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: u32) {
                        let mut decoy = 0u32;
                        let fake_ptr = self.inner.get().with_addr((&raw mut decoy) as usize);
                        unsafe { core::ptr::write_volatile(fake_ptr, val) }
                    }
                }
                "#,
            ),
            (
                "with_addr decoy receiver with tainted address in read",
                r#"
                impl VolatileReg<u32> {
                    pub fn read(&self) -> u32 {
                        let decoy = 0u32;
                        let fake_ptr = (&raw const decoy).with_addr(self.inner.get().addr());
                        unsafe { core::ptr::read_volatile(fake_ptr) }
                    }
                    pub fn write(&mut self, val: u32) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
        ],
    );

    assert_guard_rejects_bypasses(
        "src/mmio.rs",
        |file_label, src| {
            let parsed = ParsedSource::parse(src)?;
            verify_volatile_wait_ready_guard(file_label, &parsed)
        },
        &[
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
        ],
    );
}

fn test_reachable_call_rejects_dead_branches() {
    let live = ParsedSource::parse_or_panic(
        r#"
        fn inspect_packet(sc: u32, pkt: &[u8]) {
            let _ = eval_seccomp_filter(sc);
            let _ = xdp_filter_packet(pkt);
        }
        fn authorize_artifact_path(sc: u32, p: &str) {
            let _ = eval_seccomp_filter(sc);
            let _ = validate_landlock_rel_path(p);
        }
        "#,
    );
    let inspect = live.fn_body("inspect_packet").unwrap();
    assert!(inspect.contains_reachable_call("eval_seccomp_filter"));
    assert!(inspect.contains_reachable_call("xdp_filter_packet"));
    let auth = live.fn_body("authorize_artifact_path").unwrap();
    assert!(auth.contains_reachable_call("eval_seccomp_filter"));
    assert!(auth.contains_reachable_call("validate_landlock_rel_path"));

    let dead_cases = [
        (
            "if false branch",
            "fn f(sc: u32) { if false { eval_seccomp_filter(sc); } }",
        ),
        (
            "if !true branch",
            "fn f(sc: u32) { if !true { eval_seccomp_filter(sc); } }",
        ),
        (
            "if true else branch",
            "fn f(sc: u32) { if true {} else { eval_seccomp_filter(sc); } }",
        ),
        (
            "while false loop",
            "fn f(sc: u32) { while false { eval_seccomp_filter(sc); } }",
        ),
        (
            "for 0..0 loop",
            "fn f(sc: u32) { for _ in 0..0 { eval_seccomp_filter(sc); } }",
        ),
        (
            "after unconditional return",
            "fn f(sc: u32) { return; eval_seccomp_filter(sc); }",
        ),
        (
            "uninvoked closure decoy",
            "fn f(sc: u32) { let _g = || eval_seccomp_filter(sc); }",
        ),
        (
            "if 0 == 1 dead branch",
            "fn f(sc: u32) { if 0 == 1 { eval_seccomp_filter(sc); } }",
        ),
        (
            "for _ in [] empty array",
            "fn f(sc: u32) { for _ in [] { eval_seccomp_filter(sc); } }",
        ),
        (
            "for _ in [0; 0] empty repeat",
            "fn f(sc: u32) { for _ in [0; 0] { eval_seccomp_filter(sc); } }",
        ),
        (
            "for _ in core::iter::empty()",
            "fn f(sc: u32) { for _ in core::iter::empty::<u8>() { eval_seccomp_filter(sc); } }",
        ),
        (
            "after block containing return",
            "fn f(sc: u32) { { return; } eval_seccomp_filter(sc); }",
        ),
        (
            "after if true { return; }",
            "fn f(sc: u32) { if true { return; } eval_seccomp_filter(sc); }",
        ),
        (
            "empty for_each closure",
            "fn f(sc: u32) { (0..0).for_each(|_| { eval_seccomp_filter(sc); }); }",
        ),
    ];
    for (desc, src) in dead_cases {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("f").unwrap();
        assert!(
            !body.contains_reachable_call("eval_seccomp_filter"),
            "contains_reachable_call must reject dead call ({desc})"
        );
    }

    // إيجابي: الاستدعاءات داخل إغلاقات مُستدعاة فعليًا تبقى مقبولة
    let invoked_cases = [
        (
            "immediately invoked closure",
            "fn f(sc: u32) { (|| eval_seccomp_filter(sc))(); }",
        ),
        (
            "Option::and_then closure",
            "fn f(sc: Option<u32>) { let _ = sc.and_then(|v| Some(eval_seccomp_filter(v))); }",
        ),
        (
            "non-empty for_each closure",
            "fn f(sc: u32) { (0..1).for_each(|_| { eval_seccomp_filter(sc); }); }",
        ),
    ];
    for (desc, src) in invoked_cases {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("f").unwrap();
        assert!(
            body.contains_reachable_call("eval_seccomp_filter"),
            "contains_reachable_call must accept genuinely invoked closure ({desc})"
        );
    }

    // عقد RequireFnCalls يرفض الاستدعاءات داخل فروع ميتة مثل `if false`
    let contract = DrillContract::new("dead_branch_contract.rs")
        .require_fn_calls("launch_isolated_worker", &["new", "apply_sandbox"]);
    assert!(
        contract
            .verify(
                r#"
                pub fn launch_isolated_worker(id: u16) -> u16 {
                    if false {
                        let _ = WorkerContext::new(id).apply_sandbox();
                    }
                    id
                }
                "#,
            )
            .is_err(),
        "ContractRule::RequireFnCalls must reject calls hidden inside `if false` dead branches"
    );
    assert!(
        contract
            .verify(
                r#"
                pub fn launch_isolated_worker(id: u16) -> u16 {
                    let _ = WorkerContext::new(id).apply_sandbox();
                    id
                }
                "#,
            )
            .is_ok(),
        "ContractRule::RequireFnCalls must accept reachable calls"
    );
}

fn test_closure_allowlist_and_helper_invocation_verification() {
    let contract = DrillContract::new("closure_allowlist_contract.rs")
        .require_fn_calls("inspect_payload", &["count_bytes"]);

    let rejected_cases = [
        (
            "ManuallyDrop::new wrapper",
            r#"
            use std::mem::ManuallyDrop;
            pub fn inspect_payload(s: &str) -> usize {
                let _ = ManuallyDrop::new(|| count_bytes(s));
                0
            }
            "#,
        ),
        (
            "Box::new wrapper",
            r#"
            pub fn inspect_payload(s: &str) -> usize {
                let _ = Box::new(|| count_bytes(s));
                0
            }
            "#,
        ),
        (
            "Arc::new wrapper",
            r#"
            use std::sync::Arc;
            pub fn inspect_payload(s: &str) -> usize {
                let _ = Arc::new(|| count_bytes(s));
                0
            }
            "#,
        ),
        (
            "Cell::new wrapper",
            r#"
            use std::cell::Cell;
            pub fn inspect_payload(s: &str) -> usize {
                let _ = Cell::new(|| count_bytes(s));
                0
            }
            "#,
        ),
        (
            "RefCell::new wrapper",
            r#"
            use std::cell::RefCell;
            pub fn inspect_payload(s: &str) -> usize {
                let _ = RefCell::new(|| count_bytes(s));
                0
            }
            "#,
        ),
        (
            "unknown external helper",
            r#"
            pub fn inspect_payload(s: &str) -> usize {
                let _ = external_sink(|| count_bytes(s));
                0
            }
            "#,
        ),
        (
            "local no-op fn ignore<F>(_: F) {}",
            r#"
            pub fn inspect_payload(s: &str) -> usize {
                fn ignore<F>(_: F) {}
                ignore(|| count_bytes(s));
                0
            }
            "#,
        ),
        (
            "same-file no-op fn ignore<F>(_: F) {}",
            r#"
            fn ignore<F>(_: F) {}
            pub fn inspect_payload(s: &str) -> usize {
                ignore(|| count_bytes(s));
                0
            }
            "#,
        ),
        (
            "same-file helper that only drops closure",
            r#"
            fn drop_only<F>(f: F) { drop(f); }
            pub fn inspect_payload(s: &str) -> usize {
                drop_only(|| count_bytes(s));
                0
            }
            "#,
        ),
        (
            "same-file helper invoking closure inside dead if false branch",
            r#"
            fn dead_run<F: FnOnce() -> usize>(f: F) -> usize {
                if false { f() } else { 0 }
            }
            pub fn inspect_payload(s: &str) -> usize {
                dead_run(|| count_bytes(s))
            }
            "#,
        ),
        (
            "mutually recursive helpers that never invoke closure",
            r#"
            fn ping<F: FnOnce() -> usize>(f: F) -> usize { pong(f) }
            fn pong<F: FnOnce() -> usize>(f: F) -> usize { ping(f) }
            pub fn inspect_payload(s: &str) -> usize {
                ping(|| count_bytes(s))
            }
            "#,
        ),
        (
            "ManuallyDrop::new is not fooled by unrelated same-file fn new",
            r#"
            use std::mem::ManuallyDrop;
            fn new<F: FnOnce() -> usize>(f: F) -> usize { f() }
            pub fn inspect_payload(s: &str) -> usize {
                let _ = ManuallyDrop::new(|| count_bytes(s));
                0
            }
            "#,
        ),
    ];

    for (desc, src) in rejected_cases {
        assert!(
            contract.verify(src).is_err(),
            "RequireFnCalls must reject uninvoked closure ({desc})"
        );
    }

    let accepted_cases = [
        (
            "std::thread::spawn",
            r#"
            pub fn inspect_payload(s: String) -> usize {
                std::thread::spawn(move || count_bytes(&s)).join().unwrap()
            }
            "#,
        ),
        (
            "std::thread::scope with s.spawn",
            r#"
            pub fn inspect_payload(s: &str) -> usize {
                std::thread::scope(|sc| {
                    sc.spawn(|| count_bytes(s)).join().unwrap()
                })
            }
            "#,
        ),
        (
            "std::panic::catch_unwind",
            r#"
            pub fn inspect_payload(s: &str) -> usize {
                std::panic::catch_unwind(|| count_bytes(s)).unwrap_or(0)
            }
            "#,
        ),
        (
            "local invoking helper fn run<F: FnOnce()>(f: F) { f(); }",
            r#"
            pub fn inspect_payload(s: &str) -> usize {
                fn run<F: FnOnce()>(f: F) { f(); }
                let mut n = 0;
                run(|| { n = count_bytes(s); });
                n
            }
            "#,
        ),
        (
            "same-file invoking helper fn run<F: FnOnce()>(f: F) { f(); }",
            r#"
            fn run<F: FnOnce()>(f: F) { f(); }
            pub fn inspect_payload(s: &str) -> usize {
                let mut n = 0;
                run(|| { n = count_bytes(s); });
                n
            }
            "#,
        ),
        (
            "transitive same-file helpers outer -> inner -> f()",
            r#"
            fn inner<F: FnOnce() -> usize>(g: F) -> usize { g() }
            fn outer<F: FnOnce() -> usize>(f: F) -> usize { inner(f) }
            pub fn inspect_payload(s: &str) -> usize {
                outer(|| count_bytes(s))
            }
            "#,
        ),
    ];

    for (desc, src) in accepted_cases {
        assert!(
            contract.verify(src).is_ok(),
            "RequireFnCalls must accept genuinely invoked closure ({desc}): {:?}",
            contract.verify(src)
        );
    }

    // التحقّق من نمط `run_bench` المشروع في `ex-08-perf-swar` Drill 04
    let bench_contract = DrillContract::new("04_fnmut_bench_capture_move.rs")
        .require_fn_calls("measure_capture_sum", &["run_bench", "black_box"]);
    let valid_bench = r#"
        use std::hint::black_box;
        pub fn run_bench<F: FnMut() -> u64>(iters: u32, mut f: F) -> u64 {
            let mut acc = 0u64;
            for _ in 0..iters {
                acc = acc.wrapping_add(f());
            }
            acc
        }
        pub fn measure_capture_sum(data: Vec<u64>, iters: u32) -> (u64, usize) {
            let total = run_bench(iters, || {
                black_box(&data).iter().copied().fold(0u64, u64::wrapping_add)
            });
            (total, data.len())
        }
    "#;
    assert!(
        bench_contract.verify(valid_bench).is_ok(),
        "RequireFnCalls must accept legitimate run_bench helper invoking FnMut closure"
    );
}

fn test_value_flow_block_dead_if_and_map_addr_taint() {
    // 1) كتل الجمل المهملة مقابل تعبير الذيل الملوّث في MMIO (`RequireVolatileMmioFn`)
    let mmio_read_contract = DrillContract::new("mmio_value_flow.rs").require_volatile_mmio_fn(
        "mmio_read",
        "read_volatile",
        1,
    );

    let mmio_bypasses = [
        (
            "discarded let _ = addr in block",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile({ let _ = addr; &raw const decoy }) }
            }
            "#,
        ),
        (
            "discarded let unused = addr in block",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile({ let unused = addr; &raw const decoy }) }
            }
            "#,
        ),
        (
            "discarded let _ = addr inside nested unsafe block expression",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                let p = unsafe { let _ = addr; &raw const decoy };
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(p) }
            }
            "#,
        ),
        (
            "method map_addr returning decoy address",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(addr.map_addr(|_| &raw const decoy as usize)) }
            }
            "#,
        ),
        (
            "UFCS core::ptr::map_addr returning decoy address",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                unsafe {
                    core::ptr::read_volatile(core::ptr::map_addr(addr, |_| &raw const decoy as usize))
                }
            }
            "#,
        ),
        (
            "map_addr closure discarding parameter in block",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                unsafe {
                    core::ptr::read_volatile(addr.map_addr(|a| {
                        let _ = a;
                        &raw const decoy as usize
                    }))
                }
            }
            "#,
        ),
        (
            "map_addr on untainted decoy pointer",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                unsafe {
                    core::ptr::read_volatile((&raw const decoy).map_addr(|_| addr as usize))
                }
            }
            "#,
        ),
    ];
    for (desc, src) in mmio_bypasses {
        let err = mmio_read_contract.verify(src).expect_err(&format!(
            "RequireVolatileMmioFn must reject taint-laundering bypass ({desc})"
        ));
        assert!(
            !err.contains("SAFETY"),
            "bypass ({desc}) should fail provenance check, not SAFETY comment check: {err}"
        );
    }

    let mmio_valid = [
        (
            "block propagating addr to tail expression",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile({ let p = addr; p }) }
            }
            "#,
        ),
        (
            "block reassigning local to addr before tail expression",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                // SAFETY: test fixture
                unsafe {
                    core::ptr::read_volatile({
                        let mut p = core::ptr::null();
                        p = addr;
                        p
                    })
                }
            }
            "#,
        ),
        (
            "method map_addr identity",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(addr.map_addr(|a| a)) }
            }
            "#,
        ),
        (
            "UFCS core::ptr::map_addr identity",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(core::ptr::map_addr(addr, |a| a)) }
            }
            "#,
        ),
    ];
    for (desc, src) in mmio_valid {
        assert!(
            mmio_read_contract.verify(src).is_ok(),
            "RequireVolatileMmioFn must accept valid provenance flow ({desc}): {:?}",
            mmio_read_contract.verify(src)
        );
    }

    // 2) تقليم الفروع الميتة ساكنًا في `Expr::If` داخل `RequireVolatileZeroizeFn`
    let zeroize_contract = DrillContract::new("zeroize_dead_if.rs")
        .require_volatile_zeroize_fn("zeroize_bytes", "buf");

    let zeroize_bypasses = [
        (
            "if false { buf.as_mut_ptr() } else { &raw mut decoy }",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize_bytes(buf: &mut [u8]) {
                let mut decoy = 0u8;
                for i in 0..buf.len() {
                    // SAFETY: test fixture
                    unsafe {
                        core::ptr::write_volatile(
                            if false { buf.as_mut_ptr().add(i) } else { &raw mut decoy },
                            0,
                        );
                    }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "if 0 == 1 { buf.as_mut_ptr() } else { &raw mut decoy }",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize_bytes(buf: &mut [u8]) {
                let mut decoy = 0u8;
                for i in 0..buf.len() {
                    // SAFETY: test fixture
                    unsafe {
                        core::ptr::write_volatile(
                            if 0 == 1 { buf.as_mut_ptr().add(i) } else { &raw mut decoy },
                            0,
                        );
                    }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "if true { &raw mut decoy } else { buf.as_mut_ptr() }",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize_bytes(buf: &mut [u8]) {
                let mut decoy = 0u8;
                for i in 0..buf.len() {
                    // SAFETY: test fixture
                    unsafe {
                        core::ptr::write_volatile(
                            if true { &raw mut decoy } else { buf.as_mut_ptr().add(i) },
                            0,
                        );
                    }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "dynamic if cond with untainted else branch",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize_bytes(buf: &mut [u8], flag: bool) {
                let mut decoy = 0u8;
                for i in 0..buf.len() {
                    // SAFETY: test fixture
                    unsafe {
                        core::ptr::write_volatile(
                            if flag { buf.as_mut_ptr().add(i) } else { &raw mut decoy },
                            0,
                        );
                    }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
    ];
    for (desc, src) in zeroize_bypasses {
        let err = zeroize_contract.verify(src).expect_err(&format!(
            "RequireVolatileZeroizeFn must reject dead/untainted if branch ({desc})"
        ));
        assert!(
            !err.contains("SAFETY"),
            "bypass ({desc}) should fail zeroize taint check, not SAFETY comment check: {err}"
        );
    }

    let zeroize_valid = [
        (
            "if true live tainted branch",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize_bytes(buf: &mut [u8]) {
                let mut decoy = 0u8;
                for i in 0..buf.len() {
                    // SAFETY: test fixture
                    unsafe {
                        core::ptr::write_volatile(
                            if true { buf.as_mut_ptr().add(i) } else { &raw mut decoy },
                            0,
                        );
                    }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "dynamic if with both live branches tainted",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize_bytes(buf: &mut [u8], flag: bool) {
                for i in 0..buf.len() {
                    // SAFETY: test fixture
                    unsafe {
                        core::ptr::write_volatile(
                            if flag { buf.as_mut_ptr().add(i) } else { buf.as_mut_ptr().add(i) },
                            0,
                        );
                    }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
    ];
    for (desc, src) in zeroize_valid {
        assert!(
            zeroize_contract.verify(src).is_ok(),
            "RequireVolatileZeroizeFn must accept live tainted if branch ({desc}): {:?}",
            zeroize_contract.verify(src)
        );
    }

    // 3) رفض تهريب `mac` عبر جملة مهملة في `RequireGatewayCtFlows`
    let gateway_contract = DrillContract::new("gateway_block_taint.rs").require_gateway_ct_flows(
        "verify_request",
        "compute_mac",
        "expected_digest",
    );

    let gateway_bypass = r#"
        pub fn verify_request(req: &Request) -> bool {
            let mac = compute_mac(req);
            let a = ct_eq({ let _ = mac; &[0u8; 32] }, &[0u8; 32]);
            let b = ct_eq(&req.expected_digest, &req.provided_digest);
            a && b
        }
    "#;
    assert!(
        gateway_contract.verify(gateway_bypass).is_err(),
        "RequireGatewayCtFlows must reject ct_eq({{ let _ = mac; &[0u8; 32] }}, &[0u8; 32])"
    );

    let gateway_valid = r#"
        pub fn verify_request(req: &Request) -> bool {
            let mac = compute_mac(req);
            let a = ct_eq({ let m = mac; &m }, &req.provided_mac);
            let b = ct_eq(&req.expected_digest, &req.provided_digest);
            a && b
        }
    "#;
    assert!(
        gateway_contract.verify(gateway_valid).is_ok(),
        "RequireGatewayCtFlows must accept ct_eq({{ let m = mac; &m }}, ...)"
    );
}

fn test_part2_value_flow_lazy_iterators_and_local_first_helpers() {
    // 1) Value-flow taint for Expr::Match, Expr::Loop, and unnamed Expr::Field tuple projection
    let mmio_read_contract = DrillContract::new("mmio_part2_value_flow.rs")
        .require_volatile_mmio_fn("mmio_read", "read_volatile", 1);

    let value_flow_bypasses = [
        (
            "match scrutinee unbound wildcard returning decoy",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(match addr { _ => &raw const decoy }) }
            }
            "#,
        ),
        (
            "match dead literal arm returning addr, live wildcard returning decoy",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(match 0 { 1 => addr, _ => &raw const decoy }) }
            }
            "#,
        ),
        (
            "match if false guard arm returning addr, live wildcard returning decoy",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(match addr { p if false => p, _ => &raw const decoy }) }
            }
            "#,
        ),
        (
            "loop discarding addr and breaking with decoy",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(loop { let _ = addr; break &raw const decoy; }) }
            }
            "#,
        ),
        (
            "tuple .1 projection selecting decoy instead of addr",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile((addr, &raw const decoy).1) }
            }
            "#,
        ),
    ];
    for (desc, src) in value_flow_bypasses {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("mmio_read").expect("mmio_read");
        assert!(
            !body.has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[&["addr"]]),
            "value-flow taint must reject bypass ({desc})"
        );
    }

    let value_flow_valid = [
        (
            "match binding scrutinee pattern p => p",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(match addr { p => p }) }
            }
            "#,
        ),
        (
            "loop breaking with addr",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(loop { break addr; }) }
            }
            "#,
        ),
        (
            "tuple .0 projection selecting addr",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let decoy = 0u32;
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile((addr, &raw const decoy).0) }
            }
            "#,
        ),
    ];
    for (desc, src) in value_flow_valid {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("mmio_read").expect("mmio_read");
        assert!(
            body.has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[&["addr"]]),
            "value-flow taint must accept valid ({desc})"
        );
    }
    assert!(
        mmio_read_contract.verify(value_flow_bypasses[4].1).is_err(),
        "RequireVolatileMmioFn must reject tuple .1 decoy projection"
    );
    assert!(
        mmio_read_contract.verify(value_flow_valid[2].1).is_ok(),
        "RequireVolatileMmioFn must accept tuple .0 valid projection"
    );

    // 2) Consumption-aware lazy iterators, dead Option/Result combinators, and local-first helper resolution
    let reach_bypasses = [
        (
            "unconsumed core::iter::from_fn",
            "pub fn f() { let _ = core::iter::from_fn(|| { target(); None::<()> }); }",
        ),
        (
            "unconsumed core::iter::repeat_with",
            "pub fn f() { let _ = core::iter::repeat_with(|| target()); }",
        ),
        (
            "unconsumed iter().map()",
            "pub fn f(xs: &[u8]) { let _ = xs.iter().map(|_| target()); }",
        ),
        (
            "unconsumed iter().filter()",
            "pub fn f(xs: &[u8]) { let _ = xs.iter().filter(|_| { target(); true }); }",
        ),
        (
            "unconsumed iter().inspect()",
            "pub fn f(xs: &[u8]) { let _ = xs.iter().inspect(|_| target()); }",
        ),
        (
            "dead None.map",
            "pub fn f() { let _ = None::<()>.map(|_| target()); }",
        ),
        (
            "dead None.and_then",
            "pub fn f() { let _ = None::<()>.and_then(|_| { target(); Some(()) }); }",
        ),
        (
            "dead None.inspect",
            "pub fn f() { let _ = None::<()>.inspect(|_| target()); }",
        ),
        (
            "dead Some(_).unwrap_or_else",
            "pub fn f() { let _ = Some(()).unwrap_or_else(|| target()); }",
        ),
        (
            "dead Some(_).or_else",
            "pub fn f() { let _ = Some(()).or_else(|| { target(); Some(()) }); }",
        ),
        (
            "dead Ok(_).map_err",
            "pub fn f() { let _ = Ok::<(), ()>(()).map_err(|_| target()); }",
        ),
        (
            "dead Ok(_).or_else",
            "pub fn f() { let _ = Ok::<(), ()>(()).or_else(|_| { target(); Ok::<(), ()>(()) }); }",
        ),
        (
            "dead Ok(_).inspect_err",
            "pub fn f() { let _ = Ok::<(), ()>(()).inspect_err(|_| target()); }",
        ),
        (
            "dead Err(_).map",
            "pub fn f() { let _ = Err::<(), ()>(()).map(|_| target()); }",
        ),
        (
            "dead Err(_).and_then",
            "pub fn f() { let _ = Err::<(), ()>(()).and_then(|_| { target(); Ok::<(), ()>(()) }); }",
        ),
        (
            "dead Err(_).inspect",
            "pub fn f() { let _ = Err::<(), ()>(()).inspect(|_| target()); }",
        ),
        (
            "local no-op fn with shadowing eager allowlist",
            "pub fn f() { fn with<F>(_: F) {} with(|| target()); }",
        ),
        (
            "same-file no-op fn spawn shadowing eager allowlist",
            "fn spawn<F>(_: F) {} pub fn f() { spawn(|| target()); }",
        ),
        (
            "same-file no-op fn map shadowing allowlist",
            "fn map<F>(_: F) {} pub fn f() { map(|| target()); }",
        ),
    ];
    for (desc, src) in reach_bypasses {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("f").expect("fn f");
        assert!(
            !body.contains_reachable_call_in_source(&parsed, "target"),
            "reachability must reject bypass ({desc})"
        );
    }

    let reach_valid = [
        (
            "consumed xs.iter().map().collect()",
            "pub fn f(xs: &[u8]) { let _: Vec<_> = xs.iter().map(|_| target()).collect(); }",
        ),
        (
            "consumed core::iter::from_fn().next()",
            "pub fn f() { let _ = core::iter::from_fn(|| { target(); None::<()> }).next(); }",
        ),
        (
            "for loop driving core::iter::from_fn",
            "pub fn f() { for _ in core::iter::from_fn(|| Some(target())) {} }",
        ),
        (
            "live Some(()).map",
            "pub fn f() { let _ = Some(()).map(|_| target()); }",
        ),
        (
            "non-shadowed std::thread::spawn",
            "pub fn f() { let _ = std::thread::spawn(|| target()); }",
        ),
    ];
    for (desc, src) in reach_valid {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("f").expect("fn f");
        assert!(
            body.contains_reachable_call_in_source(&parsed, "target"),
            "reachability must accept valid ({desc})"
        );
    }
}

fn test_part3_mmio_provenance_and_colocated_loop_guards() {
    let mmio_read_contract = DrillContract::new("mmio_part3_provenance.rs")
        .require_volatile_mmio_fn("mmio_read_u32", "read_volatile", 1);

    let part3_bypasses = [
        (
            "from_raw_parts non-volatile access in unsafe",
            r#"
            pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
                // SAFETY: test fixture
                let s = unsafe { core::slice::from_raw_parts(addr, 1) };
                // SAFETY: test fixture
                let _ = unsafe { core::ptr::read_volatile(addr) };
                s[0]
            }
            "#,
        ),
        (
            "from_raw_parts_mut non-volatile access in unsafe",
            r#"
            pub unsafe fn mmio_read_u32(addr: *mut u32) -> u32 {
                // SAFETY: test fixture
                let s = unsafe { core::slice::from_raw_parts_mut(addr, 1) };
                // SAFETY: test fixture
                let _ = unsafe { core::ptr::read_volatile(addr) };
                s[0]
            }
            "#,
        ),
        (
            "transmute non-volatile cast in unsafe",
            r#"
            pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
                // SAFETY: test fixture
                let r: &u32 = unsafe { core::mem::transmute(addr) };
                // SAFETY: test fixture
                let _ = unsafe { core::ptr::read_volatile(addr) };
                *r
            }
            "#,
        ),
        (
            "wrapping_byte_add pointer-offset decoy redirection",
            r#"
            pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
                let decoy = 0u32;
                let fake = addr.wrapping_byte_add((&raw const decoy as usize).wrapping_sub(addr as usize));
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(fake) }
            }
            "#,
        ),
        (
            "byte_add pointer-offset decoy redirection",
            r#"
            pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
                let fake = unsafe { addr.byte_add(4) };
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(fake) }
            }
            "#,
        ),
        (
            "add pointer-offset decoy redirection",
            r#"
            pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
                let fake = unsafe { addr.add(1) };
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(fake) }
            }
            "#,
        ),
        (
            "with_addr self-cancelling XOR decoy",
            r#"
            pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
                let decoy = 0u32;
                let a = addr.addr();
                let fake = addr.with_addr((&raw const decoy as usize) ^ a ^ a);
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(fake) }
            }
            "#,
        ),
        (
            "map_addr self-cancelling XOR decoy",
            r#"
            pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
                let decoy = 0u32;
                let fake = addr.map_addr(|a| (&raw const decoy as usize) ^ a ^ a);
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(fake) }
            }
            "#,
        ),
        (
            "map_addr arithmetic offset",
            r#"
            pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
                let fake = addr.map_addr(|a| a + 4);
                // SAFETY: test fixture
                unsafe { core::ptr::read_volatile(fake) }
            }
            "#,
        ),
    ];
    for (desc, src) in part3_bypasses {
        assert!(
            mmio_read_contract.verify(src).is_err(),
            "Part 3 MMIO guard must reject bypass ({desc})"
        );
    }

    // Split-loop polling bypass in verify_volatile_wait_ready_guard
    let split_loop_src = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                }
                for _ in 0..1 {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    );
    assert!(
        verify_volatile_wait_ready_guard("src/mmio.rs", &split_loop_src).is_err(),
        "verify_volatile_wait_ready_guard must reject split-loop polling"
    );

    // Co-located while/loop polling must remain accepted
    let colocated_while = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, mut max_polls: usize) -> bool {
                while max_polls > 0 {
                    if (self.read() & mask) != 0 { return true; }
                    core::hint::spin_loop();
                    max_polls -= 1;
                }
                false
            }
        }
        "#,
    );
    assert!(
        verify_volatile_wait_ready_guard("src/mmio.rs", &colocated_while).is_ok(),
        "verify_volatile_wait_ready_guard must accept co-located while loop"
    );

    let colocated_while_cond = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32) -> bool {
                while (self.read() & mask) == 0 {
                    core::hint::spin_loop();
                }
                true
            }
        }
        "#,
    );
    assert!(
        verify_volatile_wait_ready_guard("src/mmio.rs", &colocated_while_cond).is_ok(),
        "verify_volatile_wait_ready_guard must accept while (self.read() & mask) == 0 {{ spin_loop(); }}"
    );
}

fn test_wave5_const_eval_aliases_write_bytes_and_repeat_with() {
    // 1) Arithmetic dead branches & unmutated let mut booleans rejected in wait_ready
    assert_guard_rejects_bypasses(
        "src/mmio.rs",
        |file_label, src| {
            let parsed = ParsedSource::parse(src)?;
            verify_volatile_wait_ready_guard(file_label, &parsed)
        },
        &[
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
        ],
    );

    // 2) Positive: mutated let mut booleans, live arithmetic, and consumed repeat_with loops pass
    for (label, src) in [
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
    ] {
        let parsed = ParsedSource::parse_or_panic(src);
        if let Err(err) = verify_volatile_wait_ready_guard("src/mmio.rs", &parsed) {
            panic!("valid wait_ready pattern `{label}` must pass: {err}");
        }
    }

    // 3) write_bytes rejected in verify_volatile_read_write_guard
    assert_guard_rejects_bypasses(
        "src/mmio.rs",
        |file_label, src| {
            let parsed = ParsedSource::parse(src)?;
            verify_volatile_read_write_guard(file_label, &parsed)
        },
        &[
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
        ],
    );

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

pub fn run() {
    test_mmio_source_guards_reject_bypasses();
    test_reachable_call_rejects_dead_branches();
    test_closure_allowlist_and_helper_invocation_verification();
    test_value_flow_block_dead_if_and_map_addr_taint();
    test_part2_value_flow_lazy_iterators_and_local_first_helpers();
    test_part3_mmio_provenance_and_colocated_loop_guards();
    test_wave5_const_eval_aliases_write_bytes_and_repeat_with();
}
