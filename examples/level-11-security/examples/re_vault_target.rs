#![forbid(unsafe_code)]

//! هدف تحدّي الهندسة العكسية للثنائي المجرَّد (الدرس 11.1).
//!
//! ابنِ الهدف مجرَّدًا من الرموز ومعلومات التنقيح:
//! ```bash
//! RUSTFLAGS="-C strip=symbols -C debuginfo=0" \
//!   cargo build --release --manifest-path examples/Cargo.toml \
//!   -p level-11-security --example re_vault_target
//! ```
//! ثم افحصه بـ `nm` و`strings` و`readelf -lW` و`objdump -d -M intel` لاستخراج مفتاح الفتح.

use std::env;
use std::process::ExitCode;

// البصمة المشفّرة لمفتاح الفتح (8 بايت) بتسلسل حالة مرتبط — لا يظهر المفتاح الخام في `.rodata`.
const ENCODED_TARGET: [u8; 8] = [0x5D, 0x60, 0x87, 0xAB, 0x73, 0x4D, 0x26, 0xAF];

#[inline(never)]
fn check_unlock_key(candidate: &[u8]) -> bool {
    if candidate.len() != ENCODED_TARGET.len() {
        return false;
    }
    let mut state = std::hint::black_box(0x5Au8);
    let mut diff = 0u8;
    for (&byte, &expected) in candidate.iter().zip(ENCODED_TARGET.iter()) {
        state = (byte ^ state).rotate_left(3).wrapping_add(0x1D);
        diff |= state ^ expected;
    }
    diff == 0
}

fn main() -> ExitCode {
    let Some(arg) = env::args().nth(1) else {
        eprintln!("usage: re_vault_target <8-byte-key>");
        return ExitCode::from(2);
    };

    if check_unlock_key(arg.as_bytes()) {
        println!("UNLOCKED");
        ExitCode::SUCCESS
    } else {
        println!("LOCKED");
        ExitCode::from(1)
    }
}
