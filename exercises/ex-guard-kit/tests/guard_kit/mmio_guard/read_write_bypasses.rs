//! اختبارات قبول الأنماط المرجعية ورفض مسارات التحايل في `verify_volatile_read_write_guard`.

use ex_guard_kit::{
    ParsedSource, verify_volatile_read_write_guard, verify_volatile_wait_ready_guard,
};

use super::assert_rw_bypasses_rejected;

const RW_BYPASS_CASES: &[(&str, &str)] = &[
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
];

fn test_mmio_valid_patterns() {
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
}

fn test_mmio_read_write_bypasses() {
    assert_rw_bypasses_rejected(RW_BYPASS_CASES);
}

pub(super) fn run() {
    test_mmio_valid_patterns();
    test_mmio_read_write_bypasses();
}
