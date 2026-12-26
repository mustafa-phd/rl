//! مثال المستوى 1 (درسا 1.5 و1.6): مدد الصلاحية (`'a`)، `Cow<'a, str>`،
//! حدود `UTF-8` الآمنة (`is_char_boundary`)، والمسارات المحمية بـ `Path::components()`.
//!
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-01-basics --bin lifetimes_and_utf8`

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::path::Path;

use level_01_basics::{
    longest_slice, safe_join_segment, safe_utf8_prefix, simple_redact_kv, take_field,
};

fn main() {
    // 1. ربط مدد الصلاحية في `longest_slice`
    let first = String::from("rust");
    let second = String::from("systems");
    let chosen = longest_slice(&first, &second);
    assert_eq!(chosen, "systems");

    // 2. فصل عمر المؤشر المتغير عن عمر الشريحة الأصلية في `take_field`
    let record = String::from("INFO|auth|login ok");
    let level;
    {
        let mut cursor = record.as_str();
        level = take_field(&mut cursor, '|');
        let service = take_field(&mut cursor, '|');
        let message = take_field(&mut cursor, '|');
        assert_eq!((level, service, message), ("INFO", "auth", "login ok"));
        assert_eq!(cursor, "");
    }
    // `level` ما زالت صالحة بعد سقوط `cursor` لأنها مرتبطة بعمر `record`.
    assert_eq!(level, "INFO");

    // 3. قصّ `UTF-8` آمن وسط حرف عربي (2 بايت) أو إيموجي (4 بايتات)
    let greeting = "مرحبا🦀";
    let preview = safe_utf8_prefix(greeting, 5);
    assert_eq!(preview, "مر");

    // 4. `Cow<'a, str>`: استعارة صفرية للسطور النظيفة وتخصيص عند الحجب فقط
    let clean = simple_redact_kv("user=alice");
    let secret = simple_redact_kv("token=top_secret");
    assert!(matches!(clean, Cow::Borrowed("user=alice")));
    assert!(matches!(secret, Cow::Owned(_)));
    assert_eq!(secret, "token=[REDACTED]");

    // 5. بناء مسار آمن ورفض محاولات الصعود `..`
    let base = Path::new("/var/log");
    let safe_path = safe_join_segment(base, "audit.log");
    let blocked_path = safe_join_segment(base, "../etc/passwd");
    assert!(safe_path.is_some());
    assert!(blocked_path.is_none());

    println!("chosen={chosen} preview=\"{preview}\" redacted={secret}");
    println!("level-01-basics (lifetimes_and_utf8): all checks passed.");
}
