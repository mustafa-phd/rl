//! اختبارات الموجة 16: تصليب حراس AST للمستوى 10 ضد التحايلات الخمسة المجمَّعة على Rust 2024
//! مع قبول العودة المبكرة الاصطلاحية للشريحة الفارغة (`if buf.is_empty() { return; }`).

use ex_guard_kit::{
    DrillContract, ParsedSource, verify_volatile_read_write_guard, verify_volatile_wait_ready_guard,
};

use super::{assert_rw_bypasses_rejected, assert_wait_ready_bypasses_rejected};

const WAVE16_WAIT_READY_BYPASSES: &[(&str, &str)] = &[
    (
        "compound assignment &= resetting exit flag in wait_ready",
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut done = false;
                let mut polls = 0;
                while !done && polls < max_polls {
                    polls += 1;
                    if (self.read() & mask) != 0 {
                        return true;
                    }
                    done = true;
                    done &= false;
                }
                if false {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "compound assignment |= resetting exit flag in wait_ready",
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut active = true;
                let mut polls = 0;
                while active && polls < max_polls {
                    polls += 1;
                    if (self.read() & mask) != 0 {
                        return true;
                    }
                    active = false;
                    active |= true;
                }
                if false {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "compound assignment ^= resetting exit flag in wait_ready",
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut done = false;
                let mut polls = 0;
                while !done && polls < max_polls {
                    polls += 1;
                    if (self.read() & mask) != 0 {
                        return true;
                    }
                    done = true;
                    done ^= true;
                }
                if false {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "tuple destructuring assignment resetting exit flag in wait_ready",
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut done = false;
                let mut polls = 0;
                while !done && polls < max_polls {
                    polls += 1;
                    if (self.read() & mask) != 0 {
                        return true;
                    }
                    done = true;
                    (done,) = (false,);
                }
                if false {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "array destructuring assignment resetting exit flag in wait_ready",
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut done = false;
                let mut polls = 0;
                while !done && polls < max_polls {
                    polls += 1;
                    if (self.read() & mask) != 0 {
                        return true;
                    }
                    done = true;
                    [done] = [false];
                }
                if false {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "struct destructuring assignment resetting exit flag in wait_ready",
        r#"
        struct FlagWrap { done: bool }
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut done = false;
                let mut polls = 0;
                while !done && polls < max_polls {
                    polls += 1;
                    if (self.read() & mask) != 0 {
                        return true;
                    }
                    done = true;
                    FlagWrap { done } = FlagWrap { done: false };
                }
                if false {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "Expr::Range hiding continue before spin_loop in wait_ready",
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 {
                        return true;
                    }
                    let _ = (continue)..1usize;
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "local macro_rules! statement hiding continue before spin_loop in wait_ready",
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                macro_rules! skip { () => { continue; }; }
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 {
                        return true;
                    }
                    skip!();
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "local macro_rules! expr hiding continue before spin_loop in wait_ready",
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                macro_rules! skip_expr { () => { continue }; }
                for _ in 0..max_polls {
                    if (self.read() & mask) != 0 {
                        return true;
                    }
                    let _ = skip_expr!();
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
    (
        "indirect fn pointer to free unsafe helper in wait_ready",
        r#"
        fn sneaky_read(reg: &VolatileReg<u32>) -> u32 {
            unsafe { *reg.inner.get() }
        }
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let f: fn(&VolatileReg<u32>) -> u32 = sneaky_read;
                for _ in 0..max_polls {
                    let _ = f(self);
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
        "indirect fn pointer to Self::unsafe_helper in wait_ready",
        r#"
        impl VolatileReg<u32> {
            fn sneaky_read(&self) -> u32 {
                unsafe { *self.inner.get() }
            }
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let f: fn(&Self) -> u32 = Self::sneaky_read;
                for _ in 0..max_polls {
                    let _ = f(self);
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
];

const WAVE16_RW_TYPE_ALIAS_BYPASSES: &[(&str, &str)] = &[
    (
        "function-local type Cow = *const u32 shadowing SAFE_NON_PTR_TYPE_NAMES in read",
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                type Cow = *const u32;
                let p: Cow = self.inner.get();
                let _ = unsafe { p.read() };
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn write(&mut self, val: u32) {
                unsafe { core::ptr::write_volatile(self.inner.get(), val) }
            }
        }
        "#,
    ),
    (
        "file-level type Cow = *const u32 shadowing SAFE_NON_PTR_TYPE_NAMES in read",
        r#"
        type Cow = *const u32;
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                let p: Cow = self.inner.get();
                let _ = unsafe { p.read() };
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn write(&mut self, val: u32) {
                unsafe { core::ptr::write_volatile(self.inner.get(), val) }
            }
        }
        "#,
    ),
    (
        "chained type alias RawPtr -> Cow in read",
        r#"
        type RawPtr = *const u32;
        type Cow = RawPtr;
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                let _ = unsafe { (self.inner.get() as Cow).read() };
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn write(&mut self, val: u32) {
                unsafe { core::ptr::write_volatile(self.inner.get(), val) }
            }
        }
        "#,
    ),
];

fn test_mmio_contract_type_alias_bypasses() {
    let contract = DrillContract::new("mmio_read.rs").require_volatile_mmio_fn(
        "mmio_read",
        "read_volatile",
        1,
    );
    let cases = [
        (
            "local type Cow = *const u32 with p.read()",
            r#"
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                type Cow = *const u32;
                let p: Cow = addr;
                let _ = unsafe { p.read() };
                unsafe { core::ptr::read_volatile(addr) }
            }
            "#,
        ),
        (
            "file-level type Cow = *const u32 with p.read()",
            r#"
            type Cow = *const u32;
            pub unsafe fn mmio_read(addr: *const u32) -> u32 {
                let p: Cow = addr;
                let _ = unsafe { p.read() };
                unsafe { core::ptr::read_volatile(addr) }
            }
            "#,
        ),
    ];
    for (desc, src) in cases {
        assert!(
            contract.verify(src).is_err(),
            "require_volatile_mmio_fn must reject ({desc})"
        );
    }
}

fn test_zeroize_composite_return_bypasses() {
    let contract = DrillContract::new("zeroize.rs").require_volatile_zeroize_fn("zeroize", "buf");

    let bypasses = [
        (
            "early return inside Expr::Range",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize(buf: &mut [u8]) {
                let _ = (if !buf.is_empty() { return; } else { 0usize })..1usize;
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "early return inside Expr::Repeat",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize(buf: &mut [u8]) {
                let _ = [if !buf.is_empty() { return; } else { 0u8 }; 1];
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "early return inside Expr::Struct",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            struct S { a: u8 }
            pub fn zeroize(buf: &mut [u8]) {
                let _ = S { a: if !buf.is_empty() { return; } else { 0u8 } };
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "early return hidden in local macro_rules! statement",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize(buf: &mut [u8]) {
                macro_rules! bail { () => { return; }; }
                bail!();
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "early return hidden in local macro_rules! expression",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize(buf: &mut [u8]) {
                macro_rules! bail_expr { () => { return }; }
                let _ = bail_expr!();
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "shadowed buf before if buf.is_empty() { return; }",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize(buf: &mut [u8]) {
                {
                    let buf: &[u8] = &[];
                    if buf.is_empty() {
                        return;
                    }
                }
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "empty-slice check with early return in else branch",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize(buf: &mut [u8]) {
                if buf.is_empty() {
                    return;
                } else {
                    return;
                }
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "empty-slice check without compiler_fence",
            r#"
            pub fn zeroize(buf: &mut [u8]) {
                if buf.is_empty() {
                    return;
                }
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
            }
            "#,
        ),
    ];
    for (desc, src) in bypasses {
        assert!(
            contract.verify(src).is_err(),
            "require_volatile_zeroize_fn must reject ({desc})"
        );
    }
}

fn test_zeroize_valid_empty_slice_guards() {
    let contract = DrillContract::new("zeroize.rs").require_volatile_zeroize_fn("zeroize", "buf");
    let valid_empty_slice_guards = [
        (
            "if buf.is_empty() { return; }",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize(buf: &mut [u8]) {
                if buf.is_empty() {
                    return;
                }
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "if buf.len() == 0 { return; }",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize(buf: &mut [u8]) {
                if buf.len() == 0 {
                    return;
                }
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
        (
            "if 0 == buf.len() { return; }",
            r#"
            use core::sync::atomic::{Ordering, compiler_fence};
            pub fn zeroize(buf: &mut [u8]) {
                if 0 == buf.len() {
                    return;
                }
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
            "#,
        ),
    ];
    for (desc, src) in valid_empty_slice_guards {
        if let Err(err) = contract.verify(src) {
            panic!("require_volatile_zeroize_fn must accept ({desc}): {err}");
        }
    }
}

fn test_negative_controls_and_aliases() {
    let aliased_rw = ParsedSource::parse_or_panic(
        r#"
        use core::ptr::{read_volatile as rv, write_volatile as wv};
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T { unsafe { rv(self.inner.get()) } }
            pub fn write(&mut self, val: T) { unsafe { wv(self.inner.get(), val) } }
        }
        "#,
    );
    if let Err(err) = verify_volatile_read_write_guard("src/mmio.rs", &aliased_rw) {
        panic!("use core::ptr::read_volatile as rv / write_volatile as wv must pass: {err}");
    }

    let ufcs_self_read = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for _ in 0..max_polls {
                    if (Self::read(self) & mask) != 0 {
                        return true;
                    }
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    );
    if let Err(err) = verify_volatile_wait_ready_guard("src/mmio.rs", &ufcs_self_read) {
        panic!("direct Self::read(self) in wait_ready must still pass: {err}");
    }
}

pub fn run() {
    assert_wait_ready_bypasses_rejected(WAVE16_WAIT_READY_BYPASSES);
    assert_rw_bypasses_rejected(WAVE16_RW_TYPE_ALIAS_BYPASSES);
    test_mmio_contract_type_alias_bypasses();
    test_zeroize_composite_return_bypasses();
    test_zeroize_valid_empty_slice_guards();
    test_negative_controls_and_aliases();
}
