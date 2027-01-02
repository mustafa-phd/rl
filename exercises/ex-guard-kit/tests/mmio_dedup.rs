#![cfg(test)]
#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, ParsedSource, verify_volatile_read_write_guard};

const VALID_MMIO: &str = r#"
pub struct VolatileReg<T> {
    addr: *mut T,
}

impl<T> VolatileReg<T> {
    pub fn read(&self) -> T {
        unsafe { core::ptr::read_volatile(self.addr) }
    }

    pub fn write(&self, val: T) {
        unsafe { core::ptr::write_volatile(self.addr, val) }
    }
}
"#;

const NON_VOLATILE_DEREF: &str = r#"
pub struct VolatileReg<T> {
    addr: *mut T,
}

impl<T: Copy> VolatileReg<T> {
    pub fn read(&self) -> T {
        unsafe { *self.addr }
    }

    pub fn write(&self, val: T) {
        unsafe { *self.addr = val; }
    }
}
"#;

const SHADOWED_READ_VOLATILE: &str = r#"
fn read_volatile<T>(_p: *const T) -> T { loop {} }

pub struct VolatileReg<T> {
    addr: *mut T,
}

impl<T> VolatileReg<T> {
    pub fn read(&self) -> T {
        unsafe { read_volatile(self.addr) }
    }

    pub fn write(&self, val: T) {
        unsafe { core::ptr::write_volatile(self.addr, val) }
    }
}
"#;

const CONDITIONAL_VOLATILE: &str = r#"
pub struct VolatileReg<T: Default> {
    addr: *mut T,
}

impl<T: Default> VolatileReg<T> {
    pub fn read(&self) -> T {
        if false {
            unsafe { core::ptr::read_volatile(self.addr) }
        } else {
            T::default()
        }
    }

    pub fn write(&self, val: T) {
        unsafe { core::ptr::write_volatile(self.addr, val) }
    }
}
"#;

fn contract_volatile_rw() -> DrillContract {
    DrillContract::new("mmio_dedup_test.rs")
        .require_volatile_mmio_fn("mmio_read", "read_volatile", 1)
        .require_volatile_mmio_fn("mmio_write", "write_volatile", 2)
}

const VALID_MMIO_FREE: &str = r#"
pub fn mmio_read(addr: *const u32) -> u32 {
    // SAFETY: addr points to a valid MMIO register.
    unsafe { core::ptr::read_volatile(addr) }
}
pub fn mmio_write(addr: *mut u32, val: u32) {
    // SAFETY: addr points to a valid MMIO register.
    unsafe { core::ptr::write_volatile(addr, val) }
}
"#;

const NON_VOLATILE_FREE: &str = r#"
pub fn mmio_read(addr: *const u32) -> u32 {
    unsafe { *addr }
}
pub fn mmio_write(addr: *mut u32, val: u32) {
    unsafe { *addr = val; }
}
"#;

const SHADOWED_FREE: &str = r#"
fn read_volatile<T>(_p: *const T) -> T { loop {} }
pub fn mmio_read(addr: *const u32) -> u32 {
    unsafe { read_volatile(addr) }
}
pub fn mmio_write(addr: *mut u32, val: u32) {
    unsafe { core::ptr::write_volatile(addr, val) }
}
"#;

const CONDITIONAL_FREE: &str = r#"
pub fn mmio_read(addr: *const u32) -> u32 {
    if false {
        unsafe { core::ptr::read_volatile(addr) }
    } else {
        0
    }
}
pub fn mmio_write(addr: *mut u32, val: u32) {
    unsafe { core::ptr::write_volatile(addr, val) }
}
"#;

#[test]
fn mmio_guard_delegates_to_security_rules() {
    let contract = contract_volatile_rw();
    let cases = [
        ("valid_mmio", VALID_MMIO, VALID_MMIO_FREE, true),
        (
            "non_volatile_deref",
            NON_VOLATILE_DEREF,
            NON_VOLATILE_FREE,
            false,
        ),
        (
            "shadowed_read_volatile",
            SHADOWED_READ_VOLATILE,
            SHADOWED_FREE,
            false,
        ),
        (
            "conditional_volatile",
            CONDITIONAL_VOLATILE,
            CONDITIONAL_FREE,
            false,
        ),
    ];

    for (name, method_src, free_src, expected_ok) in cases {
        let parsed_method = ParsedSource::parse(method_src).expect("parse method case");
        let parsed_free = ParsedSource::parse(free_src).expect("parse free case");
        let guard_res = verify_volatile_read_write_guard(name, &parsed_method);
        let contract_res = contract.verify_parsed(free_src, &parsed_free);
        assert_eq!(
            guard_res.is_ok(),
            expected_ok,
            "verify_volatile_read_write_guard mismatch on `{name}`: {guard_res:?}"
        );
        assert_eq!(
            contract_res.is_ok(),
            expected_ok,
            "DrillContract volatile MMIO mismatch on `{name}`: {contract_res:?}"
        );
        assert_eq!(
            guard_res.is_ok(),
            contract_res.is_ok(),
            "mmio_guard and security_rules diverged on `{name}`"
        );
    }
}

#[test]
fn unified_use_alias_shadowing_in_guard_kit() {
    let aliased_fake = r#"
        use fake_crate::decoy as read_volatile;
        pub struct VolatileReg<T> { addr: *mut T }
        impl<T> VolatileReg<T> {
            pub fn read(&self) -> T { unsafe { read_volatile(self.addr) } }
            pub fn write(&self, val: T) { unsafe { core::ptr::write_volatile(self.addr, val) } }
        }
    "#;
    let parsed_fake = ParsedSource::parse(aliased_fake).expect("parse aliased fake");
    assert!(
        verify_volatile_read_write_guard("aliased_fake.rs", &parsed_fake).is_err(),
        "non-std renamed alias to read_volatile must be rejected"
    );

    let std_import = r#"
        use core::ptr::read_volatile;
        use core::ptr::write_volatile;
        pub struct VolatileReg<T> { addr: *mut T }
        impl<T> VolatileReg<T> {
            pub fn read(&self) -> T { unsafe { read_volatile(self.addr) } }
            pub fn write(&self, val: T) { unsafe { write_volatile(self.addr, val) } }
        }
    "#;
    let parsed_std = ParsedSource::parse(std_import).expect("parse std import");
    assert!(
        verify_volatile_read_write_guard("std_import.rs", &parsed_std).is_ok(),
        "genuine core::ptr::read_volatile/write_volatile imports must be allowed"
    );
}
