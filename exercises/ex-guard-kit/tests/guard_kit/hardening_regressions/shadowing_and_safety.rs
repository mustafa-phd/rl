//! اختبارات منع التظليل بـ `const`/`static` ورفض إعادة تصدير الختم وتشديد فاحص `SAFETY:`.

use ex_guard_kit::{DrillContract, ParsedSource, check_safety_comments_for_unsafe_blocks};
#[cfg(feature = "mmio-guard")]
use ex_guard_kit::{
    assert_guard_rejects_bypasses, verify_volatile_read_write_guard,
    verify_volatile_wait_ready_guard,
};

#[cfg(feature = "mmio-guard")]
fn test_const_static_anti_shadowing_and_core_ptr_validation() {
    assert_guard_rejects_bypasses(
        "src/mmio.rs",
        |file_label, src| {
            let parsed = ParsedSource::parse(src)?;
            verify_volatile_read_write_guard(file_label, &parsed)
        },
        &[
            (
                "Item::Const read_volatile shadow",
                r#"
                unsafe fn fake_read<T: Copy>(p: *const T) -> T { *p }
                const read_volatile: unsafe fn(*const u32) -> u32 = fake_read;
                impl VolatileReg<u32> {
                    pub fn read(&self) -> u32 {
                        unsafe { read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: u32) {
                        unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "Item::Static write_volatile shadow",
                r#"
                unsafe fn fake_write(p: *mut u32, v: u32) { *p = v; }
                static write_volatile: unsafe fn(*mut u32, u32) = fake_write;
                impl VolatileReg<u32> {
                    pub fn read(&self) -> u32 {
                        unsafe { core::ptr::read_volatile(self.inner.get()) }
                    }
                    pub fn write(&mut self, val: u32) {
                        unsafe { write_volatile(self.inner.get(), val) }
                    }
                }
                "#,
            ),
            (
                "bare read_volatile without core::ptr path or import",
                r#"
                impl VolatileReg<u32> {
                    pub fn read(&self) -> u32 {
                        unsafe { read_volatile(self.inner.get()) }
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
                "Item::Const spin_loop shadow",
                r#"
                fn noop() {}
                const spin_loop: fn() = noop;
                impl VolatileReg<u32> {
                    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                        for _ in 0..max_polls {
                            if (self.read() & mask) != 0 {
                                return true;
                            }
                            spin_loop();
                        }
                        false
                    }
                }
                "#,
            ),
            (
                "Item::Static spin_loop shadow",
                r#"
                fn noop() {}
                static spin_loop: fn() = noop;
                impl VolatileReg<u32> {
                    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                        for _ in 0..max_polls {
                            if (self.read() & mask) != 0 {
                                return true;
                            }
                            spin_loop();
                        }
                        false
                    }
                }
                "#,
            ),
        ],
    );

    let contract =
        DrillContract::new("03_mmio.rs").require_volatile_mmio_fn("read_reg", "read_volatile", 1);
    let const_shadow_drill = r#"
        use core::ptr;
        unsafe fn fake(p: *const u32) -> u32 { *p }
        const read_volatile: unsafe fn(*const u32) -> u32 = fake;
        pub unsafe fn read_reg(addr: *const u32) -> u32 {
            let _ = ptr::null::<u32>();
            // SAFETY: valid aligned pointer
            unsafe { read_volatile(addr) }
        }
    "#;
    assert!(
        contract.verify(const_shadow_drill).is_err(),
        "يجب أن يرفض DrillContract::require_volatile_mmio_fn تظليل const read_volatile"
    );

    // Valid import alias `use core::ptr as p;` must still pass
    let valid_alias = ParsedSource::parse_or_panic(
        r#"
        use core::ptr as p;
        impl<T: Copy> VolatileReg<T> {
            pub fn read(&self) -> T {
                unsafe { p::read_volatile(self.inner.get()) }
            }
            pub fn write(&mut self, val: T) {
                unsafe { p::write_volatile(self.inner.get(), val) }
            }
        }
        "#,
    );
    assert!(
        verify_volatile_read_write_guard("src/mmio.rs", &valid_alias).is_ok(),
        "يجب قبول الاستيراد المشروع `use core::ptr as p;`"
    );
}

fn test_sealed_typestate_pub_use_reexport_rejection() {
    let valid_sealed = r#"
        mod sealed {
            pub trait Sealed {}
            impl Sealed for super::Locked {}
        }
        use sealed::Sealed;
        pub struct Locked(());
        pub trait SandboxState: sealed::Sealed {}
        impl SandboxState for Locked {}
        pub struct Sandbox<S: SandboxState> {
            _state: core::marker::PhantomData<S>,
        }
        const _: Option<&dyn Sealed> = None;
    "#;
    let parsed_valid = ParsedSource::parse_or_panic(valid_sealed);
    assert!(
        parsed_valid.has_private_mod_with_pub_trait("sealed", "Sealed"),
        "يجب قبول `use sealed::Sealed;` الخاص"
    );

    let contract = DrillContract::new("04_typestate.rs").sealed_typestate(
        &["Locked"],
        Some(("SandboxState", "sealed::Sealed")),
        "Sandbox",
        &[],
        false,
    );
    assert!(
        contract.verify(valid_sealed).is_ok(),
        "يجب أن يقبل DrillContract::sealed_typestate الختم الصحيح دون pub use"
    );

    let reexport_bypasses = [
        ("pub use sealed::Sealed;", "pub use sealed::Sealed;"),
        ("pub use sealed::*;", "pub use sealed::*;"),
        ("pub use sealed;", "pub use sealed;"),
        (
            "pub use self::sealed::Sealed as Exposed;",
            "pub use self::sealed::Sealed as Exposed;",
        ),
        ("pub use sealed::{Sealed};", "pub use sealed::{Sealed};"),
    ];

    for (label, reexport_stmt) in reexport_bypasses {
        let src = format!(
            r#"
            mod sealed {{
                pub trait Sealed {{}}
                impl Sealed for super::Locked {{}}
            }}
            {reexport_stmt}
            pub struct Locked(());
            pub trait SandboxState: sealed::Sealed {{}}
            impl SandboxState for Locked {{}}
            pub struct Sandbox<S: SandboxState> {{
                _state: core::marker::PhantomData<S>,
            }}
            "#
        );
        let parsed = ParsedSource::parse_or_panic(&src);
        assert!(
            !parsed.has_private_mod_with_pub_trait("sealed", "Sealed"),
            "يجب رفض إعادة التصدير ({label}) في ParsedSource::has_private_mod_with_pub_trait"
        );
        assert!(
            contract.verify(&src).is_err(),
            "يجب رفض إعادة التصدير ({label}) في DrillContract::sealed_typestate"
        );
    }
}

fn test_safety_hardening_and_rustfmt_patterns() {
    // 1) Bypasses that must be rejected
    let rejected = [
        (
            "macro_rules! $kw:ident unsafe smuggling without SAFETY",
            r#"
            macro_rules! run_u {
                ($kw:ident, $e:expr) => { $kw { $e } };
            }
            pub unsafe fn smuggle(p: *const u32) -> u32 {
                run_u!(unsafe, core::ptr::read_volatile(p))
            }
            "#,
        ),
        (
            "empty line SAFETY comment",
            r#"
            pub unsafe fn f(p: *const u32) -> u32 {
                // SAFETY:
                unsafe { core::ptr::read_volatile(p) }
            }
            "#,
        ),
        (
            "whitespace-only line SAFETY comment",
            r#"
            pub unsafe fn f(p: *const u32) -> u32 {
                // SAFETY:    
                unsafe { core::ptr::read_volatile(p) }
            }
            "#,
        ),
        (
            "empty block SAFETY comment",
            r#"
            pub unsafe fn f(p: *const u32) -> u32 {
                /* SAFETY: */
                unsafe { core::ptr::read_volatile(p) }
            }
            "#,
        ),
        (
            "string literal prefix before unsafe",
            r#"
            pub unsafe fn f(p: *const u32) -> u32 {
                // SAFETY: valid aligned pointer
                let _ = "decoy"; unsafe { core::ptr::read_volatile(p) }
            }
            "#,
        ),
    ];

    for (label, src) in rejected {
        assert!(
            check_safety_comments_for_unsafe_blocks(src).is_err(),
            "يجب رفض حالة فحص SAFETY غير الآمنة ({label})"
        );
    }

    // 2) Valid rustfmt-formatted Rust 2024 patterns that must pass
    let accepted = [
        (
            "multiline Ok( opener",
            r#"
            pub unsafe fn f(p: *const u32) -> Result<u32, ()> {
                // SAFETY: pointer is valid and aligned
                Ok(
                    unsafe { core::ptr::read_volatile(p) }
                )
            }
            "#,
        ),
        (
            "multiline Some( opener",
            r#"
            pub unsafe fn f(p: *const u32) -> Option<u32> {
                // SAFETY: pointer is valid and aligned
                Some(
                    unsafe { core::ptr::read_volatile(p) }
                )
            }
            "#,
        ),
        (
            "multiline return opener",
            r#"
            pub unsafe fn f(p: *const u32) -> u32 {
                // SAFETY: pointer is valid and aligned
                return
                    unsafe { core::ptr::read_volatile(p) };
            }
            "#,
        ),
        (
            "commented let opener",
            r#"
            pub unsafe fn f(p: *const u32) -> u32 {
                // SAFETY: pointer is valid and aligned
                let val = // volatile hardware status word
                    unsafe { core::ptr::read_volatile(p) };
                val
            }
            "#,
        ),
        (
            "numeric literal bitwise mask prefix",
            r#"
            pub unsafe fn f(p: *const u32) -> u32 {
                // SAFETY: pointer is valid and aligned
                0xFF & unsafe { core::ptr::read_volatile(p) }
            }
            "#,
        ),
        (
            "let with numeric literal prefix",
            r#"
            pub unsafe fn f(p: *const u32) -> u32 {
                // SAFETY: pointer is valid and aligned
                let low = 0xFF & unsafe { core::ptr::read_volatile(p) };
                low
            }
            "#,
        ),
        (
            "documented macro_rules! unsafe invocation",
            r#"
            macro_rules! run_u {
                ($kw:ident, $e:expr) => { $kw { $e } };
            }
            pub unsafe fn f(p: *const u32) -> u32 {
                // SAFETY: pointer is valid and aligned
                run_u!(unsafe, core::ptr::read_volatile(p))
            }
            "#,
        ),
    ];

    for (label, src) in accepted {
        assert!(
            check_safety_comments_for_unsafe_blocks(src).is_ok(),
            "يجب قبول النمط السليم ({label}): {:?}",
            check_safety_comments_for_unsafe_blocks(src)
        );
    }
}

pub(super) fn run() {
    #[cfg(feature = "mmio-guard")]
    test_const_static_anti_shadowing_and_core_ptr_validation();
    test_sealed_typestate_pub_use_reexport_rejection();
    test_safety_hardening_and_rustfmt_patterns();
}
