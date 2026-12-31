//! مثال المستوى 1 (درسا 1.5 و1.6): مدد الصلاحية (`'a`)، حدود `UTF-8` الآمنة
//! (`is_char_boundary`)، الحجب الموضعي داخل `&mut String`، والمسارات المحمية بـ `Path::components()`.
//!
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-01-basics --bin lifetimes_and_utf8`

#![forbid(unsafe_code)]

fn main() {
    // 1. ربط مدد الصلاحية في `longest_slice`
    let first = String::from("rust");
    let second = String::from("systems");
    let chosen = level_01_basics::longest_slice(&first, &second);
    println!("chosen={chosen}");
    // chosen=systems

    // 2. فصل عمر المؤشر المتغير عن عمر الشريحة الأصلية في `take_field`
    let record = String::from("INFO|auth|login ok");
    let level;
    {
        let mut cursor = record.as_str();
        level = level_01_basics::take_field(&mut cursor, '|');
        let service = level_01_basics::take_field(&mut cursor, '|');
        let message = level_01_basics::take_field(&mut cursor, '|');
        println!("fields=({level}, {service}, {message}) rest=\"{cursor}\"");
        // fields=(INFO, auth, login ok) rest=""
    }
    // `level` ما زالت صالحة بعد سقوط `cursor` لأنها مرتبطة بعمر `record`.
    println!("persisted_level={level}");
    // persisted_level=INFO

    // 3. قصّ `UTF-8` آمن وسط حرف عربي (2 بايت) أو إيموجي (4 بايتات)
    let greeting = "مرحبا🦀";
    let preview = level_01_basics::safe_utf8_prefix(greeting, 5);
    println!("preview=\"{preview}\" (bytes={})", preview.len());
    // preview="مر" (bytes=4)

    // 4. تقسيم أزواج `key=value` وحجب الأسرار بالكتابة الموضعية في `&mut String`
    let (kv_ok, kv_key, kv_val) = level_01_basics::split_key_value("  role = engineer=lead ");
    println!("kv=({kv_ok}, {kv_key}, {kv_val})");
    // kv=(true, role, engineer=lead)

    let mut clean_buf = String::with_capacity(32);
    let clean_changed = level_01_basics::simple_redact_kv("user=alice", &mut clean_buf);
    let mut secret_buf = String::with_capacity(32);
    let secret_changed = level_01_basics::simple_redact_kv("token=top_secret", &mut secret_buf);
    println!("clean=({clean_changed}, {clean_buf}) | secret=({secret_changed}, {secret_buf})");
    // clean=(false, user=alice) | secret=(true, token=[REDACTED])

    // 5. بناء مسار آمن ورفض محاولات الصعود `..` عبر `(bool, PathBuf)`
    let base = std::path::Path::new("/var/log");
    let (safe_ok, safe_path) = level_01_basics::safe_join_segment(base, "audit.log");
    let (blocked_ok, _) = level_01_basics::safe_join_segment(base, "../etc/passwd");
    println!(
        "safe=({safe_ok}, {}) | blocked={blocked_ok}",
        safe_path.display()
    );
    // safe=(true, /var/log/audit.log) | blocked=false
}
