//! الدرس 5.1: القوالب الآمنة (`HTML Auto-Escaping`) — ترميز محارف HTML الخاصة تلقائيًا
//! (`&`, `<`, `>`, `"`, `'`) لمنع حقن السكربتات (`XSS`) دون الحاجة إلى محرك قوالب خارجي.

use std::fmt;

use axum::response::Html;

/// يرمّز نصًا غير موثوق ليكون آمنًا داخل محتوى HTML وسمات HTML المقتبسة (`&`, `<`, `>`, `"`, `'`).
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// نص مُرمَّز تلقائيًا لـ HTML (`HtmlEscaped`) يضمن عند الإنشاء عدم احتوائه على وسوم خام غير مُرمَّزة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlEscaped(String);

impl HtmlEscaped {
    /// يرمّز النص الخام تلقائيًا ويغلّفه في [`HtmlEscaped`].
    pub fn from_raw(raw: &str) -> Self {
        Self(escape_html(raw))
    }

    /// يعيد شريحة النص المُرمَّز الآمن للإدراج في HTML.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HtmlEscaped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// بيانات بطاقة مستخدم تُعرَض داخل قالب HTML مُرمَّز تلقائيًا.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserCardTemplate<'a> {
    pub display_name: &'a str,
    pub email: &'a str,
    pub bio: &'a str,
}

impl UserCardTemplate<'_> {
    /// يصيّر بطاقة HTML كاملة مع ترميز تلقائي لجميع الحقول النصية وسمات HTML.
    pub fn render_html(&self) -> String {
        let name = HtmlEscaped::from_raw(self.display_name);
        let email = HtmlEscaped::from_raw(self.email);
        let bio = HtmlEscaped::from_raw(self.bio);
        format!(
            "<article class=\"user-card\" data-user=\"{email}\">\
             <h1>{name}</h1>\
             <p class=\"email\">{email}</p>\
             <p class=\"bio\">{bio}</p>\
             </article>"
        )
    }

    /// يعيد استجابة `Axum` من نوع `Html<String>` (`text/html; charset=utf-8`).
    pub fn into_response(self) -> Html<String> {
        Html(self.render_html())
    }
}

#[cfg(test)]
#[path = "templates_tests.rs"]
mod tests;
