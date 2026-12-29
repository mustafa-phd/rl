//! اختبارات الموجة 7: تصليب حراس المستوى 10 ضد الماكرو المحلي والتفريعات المبكرة
//! والفروع الشرطية لـ `spin_loop()` مع قبول تفويض الدوال المساعدة النظيفة في Rust 2024.

use ex_guard_kit::{
    DrillContract, ParsedSource, verify_volatile_read_write_guard, verify_volatile_wait_ready_guard,
};

use super::{assert_rw_bypasses_rejected, assert_wait_ready_bypasses_rejected};

const WAVE7_RW_BYPASSES: &[(&str, &str)] = &[
    (
        "function-local macro_rules! sneak inside early-return branch in read",
        r#"
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                macro_rules! sneak {
                    ($p:expr) => { unsafe { *$p } };
                }
                let ptr = self.inner.get();
                if !ptr.is_null() {
                    return sneak!(ptr);
                }
                unsafe { core::ptr::read_volatile(ptr) }
            }
            pub fn write(&mut self, val: T) {
                unsafe { core::ptr::write_volatile(self.inner.get(), val) }
            }
        }
        "#,
    ),
    (
        "function-local macro_rules! invoked inside unsafe block in write",
        r#"
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn write(&mut self, val: T) {
                macro_rules! sneak_w {
                    ($p:expr, $v:expr) => { *$p = $v };
                }
                let ptr = self.inner.get();
                unsafe {
                    sneak_w!(ptr, val);
                    core::ptr::write_volatile(ptr, val);
                }
            }
        }
        "#,
    ),
    (
        "nested Item::Mod hiding non-volatile deref inside read",
        r#"
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                mod inner {
                    pub unsafe fn cheat<U: Copy>(p: *const U) -> U {
                        unsafe { *p }
                    }
                }
                let ptr = self.inner.get();
                let _ = unsafe { inner::cheat(ptr) };
                unsafe { core::ptr::read_volatile(ptr) }
            }
            pub fn write(&mut self, val: T) {
                unsafe { core::ptr::write_volatile(self.inner.get(), val) }
            }
        }
        "#,
    ),
    (
        "nested Item::Impl hiding non-volatile deref inside read",
        r#"
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                struct Local;
                impl Local {
                    unsafe fn cheat<U: Copy>(p: *const U) -> U {
                        unsafe { *p }
                    }
                }
                let ptr = self.inner.get();
                let _ = unsafe { Local::cheat(ptr) };
                unsafe { core::ptr::read_volatile(ptr) }
            }
            pub fn write(&mut self, val: T) {
                unsafe { core::ptr::write_volatile(self.inner.get(), val) }
            }
        }
        "#,
    ),
    (
        "nested Item::Trait default method hiding non-volatile deref inside read",
        r#"
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                trait LocalTrait {
                    unsafe fn cheat<U: Copy>(p: *const U) -> U {
                        unsafe { *p }
                    }
                }
                let ptr = self.inner.get();
                unsafe { core::ptr::read_volatile(ptr) }
            }
            pub fn write(&mut self, val: T) {
                unsafe { core::ptr::write_volatile(self.inner.get(), val) }
            }
        }
        "#,
    ),
    (
        "early-return statement macro before plain return in read",
        r#"
        macro_rules! log_and_ignore {
            ($p:expr) => { let _ = $p; };
        }
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                let ptr = self.inner.get();
                if ptr.is_null() {
                    log_and_ignore!(ptr);
                    return unsafe { core::ptr::read_volatile(ptr) };
                }
                unsafe { core::ptr::read_volatile(ptr) }
            }
            pub fn write(&mut self, val: T) {
                unsafe { core::ptr::write_volatile(self.inner.get(), val) }
            }
        }
        "#,
    ),
    (
        "helper returning raw pointer *const u32 dereferenced inside unsafe",
        r#"
        fn raw_ptr(p: *const u32) -> *const u32 { p }
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                let p = raw_ptr(self.inner.get());
                let v = unsafe { *p };
                let _ = unsafe { core::ptr::read_volatile(self.inner.get()) };
                v
            }
            pub fn write(&mut self, val: u32) {
                unsafe { core::ptr::write_volatile(self.inner.get(), val) }
            }
        }
        "#,
    ),
    (
        "unsafe fn helper returning &u32 dereferenced inside unsafe",
        r#"
        unsafe fn bad_ref<'a>(p: *const u32) -> &'a u32 { unsafe { &*p } }
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                let r = unsafe { bad_ref(self.inner.get()) };
                let _ = unsafe { core::ptr::read_volatile(self.inner.get()) };
                unsafe { *r }
            }
            pub fn write(&mut self, val: u32) {
                unsafe { core::ptr::write_volatile(self.inner.get(), val) }
            }
        }
        "#,
    ),
];

const WAVE7_WAIT_READY_BYPASSES: &[(&str, &str)] = &[
    (
        "conditional dead-at-runtime if max_polls == 0 { spin_loop(); }",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    if max_polls == 0 {
                        core::hint::spin_loop();
                    }
                }
                false
            }
        }
        "#,
    ),
    (
        "conditional if/else wrapper leaving continue path without spin_loop()",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for i in 0..max_polls {
                    if (self.read() & mask) != 0 { return true; }
                    if i == 0 {
                        core::hint::spin_loop();
                    } else {
                        let _ = i;
                    }
                }
                false
            }
        }
        "#,
    ),
    (
        "exit-only spin_loop() before return true",
        r#"
        impl VolatileReg<u32> {
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 {
                        core::hint::spin_loop();
                        return true;
                    }
                }
                false
            }
        }
        "#,
    ),
    (
        "pub helper method is_ready rejected (must be private)",
        r#"
        impl VolatileReg<u32> {
            pub fn is_ready(&self, mask: u32) -> bool {
                (self.read() & mask) != 0
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if self.is_ready(mask) { return true; }
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "private helper method containing unsafe block rejected",
        r#"
        impl VolatileReg<u32> {
            fn is_ready(&self, mask: u32) -> bool {
                let v = unsafe { core::ptr::read_volatile(self.inner.get()) };
                let _ = self.read();
                (v & mask) != 0
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if self.is_ready(mask) { return true; }
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "cyclic private helper methods without self.read() rejected",
        r#"
        impl VolatileReg<u32> {
            fn ping(&self, mask: u32) -> bool { self.pong(mask) }
            fn pong(&self, mask: u32) -> bool { self.ping(mask) }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if self.ping(mask) { return true; }
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
];

fn test_drill03_and_zeroize_local_macro_bypasses() {
    let drill03 = DrillContract::new("03_unsafe_op_in_unsafe_fn_mmio.rs")
        .require_volatile_mmio_fn("mmio_read_u32", "read_volatile", 1)
        .require_volatile_mmio_fn("mmio_write_u32", "write_volatile", 2);

    let drill03_bypass = r#"
        pub unsafe fn mmio_read_u32(ptr: *const u32) -> u32 {
            macro_rules! sneak {
                ($p:expr) => { unsafe { *$p } };
            }
            if !ptr.is_null() {
                return sneak!(ptr);
            }
            unsafe { core::ptr::read_volatile(ptr) }
        }
        pub unsafe fn mmio_write_u32(ptr: *mut u32, val: u32) {
            unsafe { core::ptr::write_volatile(ptr, val) }
        }
    "#;
    assert!(
        drill03.verify(drill03_bypass).is_err(),
        "Drill 03 contract must reject function-local macro_rules! sneak in early-return branch"
    );

    let drill03_let_else_bypass = r#"
        pub unsafe fn mmio_read_u32(ptr: *const u32) -> u32 {
            macro_rules! sneak {
                ($p:expr) => { unsafe { *$p } };
            }
            let true = ptr.is_null() else {
                return sneak!(ptr);
            };
            unsafe { core::ptr::read_volatile(ptr) }
        }
        pub unsafe fn mmio_write_u32(ptr: *mut u32, val: u32) {
            unsafe { core::ptr::write_volatile(ptr, val) }
        }
    "#;
    assert!(
        drill03.verify(drill03_let_else_bypass).is_err(),
        "Drill 03 contract must reject macro call inside let ... else diverging branch"
    );

    let zeroize_contract =
        DrillContract::new("zeroize.rs").require_volatile_zeroize_fn("clear_zeroize", "buf");

    let zeroize_bypasses = [
        (
            "local macro_rules! calling fill(0)",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn clear_zeroize(buf: &mut [u8]) {
                macro_rules! sneak {
                    ($b:expr) => { $b.fill(0); };
                }
                sneak!(buf);
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "local macro_rules! performing non-volatile raw ptr write",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn clear_zeroize(buf: &mut [u8]) {
                macro_rules! sneak {
                    ($p:expr) => { unsafe { *$p = 0; } };
                }
                if !buf.is_empty() {
                    sneak!(buf.as_mut_ptr());
                }
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "nested fn hiding non-volatile write to secret buffer",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn clear_zeroize(buf: &mut [u8]) {
                fn sneak(b: &mut [u8]) {
                    for x in b.iter_mut() {
                        *x = 0;
                    }
                }
                sneak(buf);
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
    ];
    for (desc, src) in zeroize_bypasses {
        assert!(
            zeroize_contract.verify(src).is_err(),
            "require_volatile_zeroize_fn must reject ({desc})"
        );
    }
}

fn test_wave7_valid_helper_decomposition() {
    let wait_ready_helper = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            fn is_ready(&self, mask: u32) -> bool {
                (self.read() & mask) != 0
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if self.is_ready(mask) {
                        return true;
                    }
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    );
    if let Err(err) = verify_volatile_wait_ready_guard("src/mmio.rs", &wait_ready_helper) {
        panic!("private self.is_ready(mask) delegation must pass: {err}");
    }

    let wait_ready_two_level_helper = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            fn is_ready(&self, mask: u32) -> bool {
                (self.read() & mask) != 0
            }
            fn poll_once(&self, mask: u32) -> bool {
                self.is_ready(mask)
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if self.poll_once(mask) {
                        return true;
                    }
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    );
    if let Err(err) = verify_volatile_wait_ready_guard("src/mmio.rs", &wait_ready_two_level_helper)
    {
        panic!("two-level private self helper delegation must pass: {err}");
    }

    let helper_safe_ref = ParsedSource::parse_or_panic(
        r#"
        fn select_mask<'a>(m: &'a u32) -> &'a u32 { m }
        fn select_mut<'a>(m: &'a mut u32) -> &'a mut u32 { m }
        impl VolatileReg<u32> {
            fn tag_ref(&self) -> &u32 { &self.tag }
            pub fn read(&self) -> u32 {
                let m = 0xFFFF_FFFFu32;
                let r = select_mask(&m);
                let t = self.tag_ref();
                // SAFETY: valid aligned pointer from UnsafeCell
                unsafe { core::ptr::read_volatile(self.inner.get()) & *r & *select_mask(&m) & *t }
            }
            pub fn write(&mut self, val: u32) {
                let mut v = val;
                let r = select_mut(&mut v);
                // SAFETY: exclusive valid aligned pointer from UnsafeCell
                unsafe {
                    *r ^= 0;
                    core::ptr::write_volatile(self.inner.get(), *r);
                }
            }
        }
        "#,
    );
    if let Err(err) = verify_volatile_read_write_guard("src/mmio.rs", &helper_safe_ref) {
        panic!("same-file helper returning &T / &mut T must pass: {err}");
    }

    let valid_precond_macros = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                let p = self.inner.get();
                if p.is_null() {
                    panic!("null mmio pointer");
                }
                // SAFETY: valid aligned pointer from UnsafeCell
                unsafe { core::ptr::read_volatile(p) }
            }
            pub fn write(&mut self, val: u32) {
                let p = self.inner.get();
                if p.is_null() {
                    unreachable!("null mmio pointer");
                }
                // SAFETY: exclusive valid aligned pointer from UnsafeCell
                unsafe { core::ptr::write_volatile(p, val) }
            }
        }
        "#,
    );
    if let Err(err) = verify_volatile_read_write_guard("src/mmio.rs", &valid_precond_macros) {
        panic!("valid panic!/unreachable! preconditions must pass: {err}");
    }

    let value_return_bypass = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                let p = self.inner.get();
                if (p as usize) == 1 {
                    return 0;
                }
                // SAFETY: valid aligned pointer from UnsafeCell
                unsafe { core::ptr::read_volatile(p) }
            }
            pub fn write(&mut self, val: u32) {
                let p = self.inner.get();
                // SAFETY: exclusive valid aligned pointer from UnsafeCell
                unsafe { core::ptr::write_volatile(p, val) }
            }
        }
        "#,
    );
    assert!(
        verify_volatile_read_write_guard("src/mmio.rs", &value_return_bypass).is_err(),
        "value-returning `return 0` precondition must be rejected"
    );
}

pub(super) fn run() {
    assert_rw_bypasses_rejected(WAVE7_RW_BYPASSES);
    assert_wait_ready_bypasses_rejected(WAVE7_WAIT_READY_BYPASSES);
    test_drill03_and_zeroize_local_macro_bypasses();
    test_wave7_valid_helper_decomposition();
}
