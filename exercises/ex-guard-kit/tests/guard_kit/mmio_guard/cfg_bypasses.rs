//! Wave 21 regression tests: Level 10 CFG bypasses (A1, A4, B1–B4)
//! and positive controls for `compiler_fence` and `wait_ready` guards.

use ex_guard_kit::{DrillContract, ParsedSource, verify_volatile_wait_ready_guard};

use super::assert_wait_ready_bypasses_rejected;

const WAVE21_ZEROIZE_BYPASSES: &[(&str, &str)] = &[
    (
        "A1: early return inside for-loop body before compiler_fence",
        r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        pub fn zeroize(buf: &mut [u8]) {
            for _ in 0..1 {
                if !buf.is_empty() {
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
        "A1: early return inside while-loop body before compiler_fence",
        r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        pub fn zeroize(buf: &mut [u8]) {
            let mut n = 0usize;
            while n < 1 {
                n += 1;
                if !buf.is_empty() {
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
        "A1: early return inside loop body before compiler_fence",
        r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        pub fn zeroize(buf: &mut [u8]) {
            loop {
                if !buf.is_empty() {
                    return;
                }
                break;
            }
            for b in buf.iter_mut() {
                unsafe { core::ptr::write_volatile(b, 0); }
            }
            compiler_fence(Ordering::SeqCst);
        }
        "#,
    ),
    (
        "A4: early return inside match arm guard before compiler_fence",
        r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        pub fn zeroize(buf: &mut [u8]) {
            match 0u8 {
                _ if { if !buf.is_empty() { return; } false } => {}
                _ => {}
            }
            for b in buf.iter_mut() {
                unsafe { core::ptr::write_volatile(b, 0); }
            }
            compiler_fence(Ordering::SeqCst);
        }
        "#,
    ),
    (
        "A4: early return inside dead-guard match arm before compiler_fence",
        r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        pub fn zeroize(buf: &mut [u8]) {
            match 0u8 {
                _ if { return; } => {}
                _ => {}
            }
            for b in buf.iter_mut() {
                unsafe { core::ptr::write_volatile(b, 0); }
            }
            compiler_fence(Ordering::SeqCst);
        }
        "#,
    ),
];

const WAVE21_WAIT_READY_BYPASSES: &[(&str, &str)] = &[
    (
        "B1: exit flag cleared inside closure invoked after assignment",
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
                    let mut reset = || {
                        done = false;
                    };
                    reset();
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
        "B2: exit flag cleared inside nested for loop",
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
                    for _ in 0..1 {
                        done = false;
                    }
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
        "B2: exit flag cleared inside nested while loop",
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
                    while done {
                        done = false;
                    }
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
        "B2: exit flag cleared inside nested loop",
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
                    loop {
                        done = false;
                        break;
                    }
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
        "B3: exit flag cleared inside match arm guard",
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
                    match 0u8 {
                        _ if { done = false; false } => {}
                        _ => {}
                    }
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
        "B4: repeat_with closure returning true without spin_loop in for loop",
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                let mut polls = 0;
                for ready in core::iter::repeat_with(|| {
                    polls += 1;
                    (self.read() & mask) != 0
                })
                .take(max_polls)
                {
                    if ready {
                        return true;
                    }
                }
                if false {
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    ),
];

fn test_zeroize_bypasses_and_controls() {
    let contract = DrillContract::new("zeroize.rs").require_volatile_zeroize_fn("zeroize", "buf");
    for (desc, src) in WAVE21_ZEROIZE_BYPASSES {
        assert!(
            contract.verify(src).is_err(),
            "require_volatile_zeroize_fn must reject ({desc})"
        );
    }

    let honest_match_guard = r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        pub fn zeroize(buf: &mut [u8]) {
            match buf.len() {
                n if n == 0 => {
                    compiler_fence(Ordering::SeqCst);
                }
                _ => {
                    for b in buf.iter_mut() {
                        unsafe { core::ptr::write_volatile(b, 0); }
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }
        }
    "#;
    if let Err(err) = contract.verify(honest_match_guard) {
        panic!("honest zeroize with match guard must pass: {err}");
    }
}

fn test_wait_ready_positive_controls() {
    let repeat_with_spin = ParsedSource::parse_or_panic(
        r#"
        impl VolatileReg<u32> {
            pub fn read(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.inner.get()) }
            }
            pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                for ready in core::iter::repeat_with(|| (self.read() & mask) != 0).take(max_polls) {
                    if ready {
                        return true;
                    }
                    core::hint::spin_loop();
                }
                false
            }
        }
        "#,
    );
    if let Err(err) = verify_volatile_wait_ready_guard("src/mmio.rs", &repeat_with_spin) {
        panic!("honest repeat_with wait_ready with spin_loop must pass: {err}");
    }
}

pub fn run() {
    test_zeroize_bypasses_and_controls();
    assert_wait_ready_bypasses_rejected(WAVE21_WAIT_READY_BYPASSES);
    test_wait_ready_positive_controls();
}
