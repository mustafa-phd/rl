//! ترميز `HTML` سياقي صفري التخصيص (`Cow<'a, str>`) ضد حقن السكربتات (`XSS`).

use std::borrow::Cow;

/// يرمّز نصًا غير موثوق ليكون آمنًا داخل محتوى `HTML` وسمات `HTML` المقتبسة
/// (`&`, `<`, `>`, `"`, `'`) دون أي تخصيص على الكومة للمدخلات النظيفة.
pub fn escape_html<'a>(input: &'a str) -> Cow<'a, str> {
    let bytes = input.as_bytes();
    let Some(first) = bytes
        .iter()
        .position(|&b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\''))
    else {
        return Cow::Borrowed(input);
    };

    let mut out = String::with_capacity(input.len() + 8);
    out.push_str(&input[..first]);
    let mut last = first;
    for (i, &b) in bytes.iter().enumerate().skip(first) {
        let escaped = match b {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&#x27;",
            _ => continue,
        };
        if last < i {
            out.push_str(&input[last..i]);
        }
        out.push_str(escaped);
        last = i + 1;
    }
    if last < input.len() {
        out.push_str(&input[last..]);
    }
    Cow::Owned(out)
}
