//! اختبارات انحدار شاملة لتشديد `ex-guard-kit`:
//! 1. القائمة البيضاء الصارمة لـ Provenance (`provenance.rs`).
//! 2. كشف الدوال المتداخلة (`Stmt::Item`) والشقيقة (`unsafe fn`) وحساب المتغيرات البولينية المحلية.
//! 3. منع التظليل عبر `Item::Const` و`Item::Static` وتوحيد التحقق من مسار `core::ptr`.
//! 4. رفض إعادة تصدير وحدة الختم أو سمتها عبر `pub use`.
//! 5. تشديد فاحص `SAFETY:` ضد تهريب الماكرو والتعليقات الفارغة وقبول أنماط `rustfmt` الصالحة.
//! 6. توسعة القاعدتين A وB في `security_audit`.

use ex_guard_kit::{
    DrillContract, ParsedSource, assert_guard_rejects_bypasses, audit_auth_extractor_encapsulation,
    audit_session_auth_drift, check_safety_comments_for_unsafe_blocks,
    verify_volatile_read_write_guard, verify_volatile_wait_ready_guard,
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

fn test_nested_and_sibling_unsafe_helpers_and_local_bool_reachability() {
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

fn test_security_audit_rule_a_and_rule_b_expansions() {
    // Rule A: verify_password, verify_password_*, verify_mfa_*, verify_totp, verify_otp, complete_mfa
    let rule_a_bypasses = [
        "impl Auth { pub fn verify_password(self, ok: bool) -> Authed { todo!() } }",
        "impl Auth { pub fn verify_password_hash(self, ok: bool) -> Authed { todo!() } }",
        "impl Auth { pub fn verify_mfa_totp(self, ok: bool) -> Authed { todo!() } }",
        "impl Auth { pub fn verify_totp(self, ok: bool) -> Authed { todo!() } }",
        "impl Auth { pub fn verify_otp(self, ok: bool) -> Authed { todo!() } }",
        "impl Auth { pub fn complete_mfa(self, ok: bool) -> Authed { todo!() } }",
    ];
    for src in rule_a_bypasses {
        let parsed = ParsedSource::parse_or_panic(src);
        let findings = audit_session_auth_drift(&parsed);
        assert!(
            !findings.is_empty(),
            "يجب أن ترصد القاعدة A معامل bool في دالة المصادقة: {src}"
        );
    }

    let rule_a_clean = r#"
        impl Auth {
            pub fn verify_password(self, verifier: &PasswordVerifier, raw: &str) -> Result<Authed, ()> {
                let _ = (verifier, raw);
                Err(())
            }
            pub fn complete_mfa(self, verifier: &MfaVerifier, code: &str) -> Result<Authed, ()> {
                let _ = (verifier, code);
                Err(())
            }
        }
    "#;
    let parsed_clean_a = ParsedSource::parse_or_panic(rule_a_clean);
    let clean_a = audit_session_auth_drift(&parsed_clean_a);
    assert!(
        clean_a.is_empty(),
        "يجب ألا تطلق القاعدة A إنذارًا كاذبًا مع دوال التحقق المؤمّنة: {clean_a:?}"
    );

    // Rule B: StoredPasskey, AuthSession, ScopedToken, CanonicalEmail, AdmittedRequest
    for struct_name in [
        "StoredPasskey",
        "AuthSession",
        "ScopedToken",
        "CanonicalEmail",
        "AdmittedRequest",
    ] {
        let exposed = format!("pub struct {struct_name} {{ pub raw: String }}");
        let parsed_exposed = ParsedSource::parse_or_panic(&exposed);
        let findings = audit_auth_extractor_encapsulation(&parsed_exposed);
        assert!(
            !findings.is_empty(),
            "يجب أن ترصد القاعدة B الحقول العامة في البنية `{struct_name}`"
        );

        let sealed = format!("pub struct {struct_name} {{ raw: String }}");
        let parsed_sealed = ParsedSource::parse_or_panic(&sealed);
        let sealed_findings = audit_auth_extractor_encapsulation(&parsed_sealed);
        assert!(
            sealed_findings.is_empty(),
            "يجب أن تقبل القاعدة B البنية `{struct_name}` عندما تكون حقولها خاصة: {sealed_findings:?}"
        );
    }
}

pub fn run() {
    test_strict_provenance_allowlist();
    test_nested_and_sibling_unsafe_helpers_and_local_bool_reachability();
    test_const_static_anti_shadowing_and_core_ptr_validation();
    test_sealed_typestate_pub_use_reexport_rejection();
    test_safety_hardening_and_rustfmt_patterns();
    test_security_audit_rule_a_and_rule_b_expansions();
}
