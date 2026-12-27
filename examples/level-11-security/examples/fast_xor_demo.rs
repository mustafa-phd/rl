#![forbid(unsafe_code)]

//! مثال الدرس 11.1 القابل لفك التجميع عبر `objdump -d`:
//! دالة `fast_xor` تُشفّر شريحة بايتات في موضعها بحلقة `XOR` وتدوير متغيّر المفتاح.
//!
//! ابنِ المثال وفكّ تجميعه محليًا:
//! ```bash
//! cargo build --release --manifest-path examples/Cargo.toml -p level-11-security --example fast_xor_demo
//! objdump -dC -M intel examples/target/release/examples/fast_xor_demo | grep -A 30 "fast_xor_demo::fast_xor"
//! ```

use std::hint::black_box;

/// تُطبّق `XOR` على كل بايت في الشريحة مع تدوير المفتاح يسارًا بتًا واحدًا في كل دورة.
///
/// يمنع `#[inline(never)]` تضمين الدالة داخل `main` حتى تظهر كرمز مستقل في `objdump -d`.
#[inline(never)]
pub fn fast_xor(buf: &mut [u8], mut key: u8) {
    for byte in buf.iter_mut() {
        *byte ^= key;
        key = key.rotate_left(1);
    }
}

fn main() {
    let mut payload = *b"RUST-RE!";
    let key = black_box(0x5Au8);
    fast_xor(black_box(&mut payload[..]), key);
    println!("encoded={payload:02X?}");
    fast_xor(black_box(&mut payload[..]), key);
    assert_eq!(&payload, b"RUST-RE!");
    println!("decoded={}", String::from_utf8_lossy(&payload));
}
