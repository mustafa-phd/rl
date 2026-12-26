//! مثال المستوى 1 (درسا 1.3 و1.4): الملكية (`Move`/`Copy`)، الاستعارة (`&T`/`&mut T`)،
//! الشرائح (`&str`/`&[i32]`)، الاستعارات غير المعجمية (`NLL`)، و`split_at_mut`.
//!
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-01-basics --bin ownership_and_slices`

#![forbid(unsafe_code)]

fn byte_len(text: &str) -> usize {
    text.len()
}

fn append_tag(dst: &mut String, tag: &str) {
    dst.push_str(tag);
}

fn adjust_halves(scores: &mut [i32], mid: usize) {
    let (left, right) = scores.split_at_mut(mid);
    for x in left {
        *x += 10;
    }
    for x in right {
        *x -= 1;
    }
}

fn main() {
    // 1. القيم القابلة للنسخ (Copy) مقابل نقل الملكية (Move)
    let retries: u32 = 3;
    let retries_copy = retries;
    assert_eq!(retries + retries_copy, 6);

    let owned = String::from("AUDIT|auth");
    let moved = owned; // نُقلت الملكية إلى `moved` ولا يمكن استخدام `owned` بعدها
    let len = byte_len(&moved); // استعارة مشتركة دون نقل ملكية
    assert_eq!(len, 10);

    // 2. الاستعارة المتغيرة وإعادة الاستخدام عبر NLL
    let mut log_line = moved;
    let prefix = &log_line[..5];
    assert_eq!(prefix, "AUDIT");
    // ينتهي عمر الاستعارة المشتركة `prefix` هنا (NLL)، فيسمح المترجم بالتعديل بعدها:
    append_tag(&mut log_line, "|ok");
    assert_eq!(log_line, "AUDIT|auth|ok");

    // 3. تقسيم شريحة متغيرة إلى نصفين منفصلين دون `unsafe`
    let mut scores = [1, 2, 3, 4];
    adjust_halves(&mut scores, 2);
    assert_eq!(scores, [11, 12, 2, 3]);

    // 4. مجموعات الكومة الأساسية (`Vec`)
    let mut services = vec!["auth"];
    services.push("gateway");
    assert_eq!(services.len(), 2);

    println!("log_line={log_line} scores={scores:?} services={services:?}");
    println!("level-01-basics (ownership_and_slices): all checks passed.");
}
