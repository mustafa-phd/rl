//! الدرس 5.4: القوالب الآمنة (`HTML Auto-Escaping`) — ترميز محارف HTML الخاصة تلقائيًا
//! (`&`, `<`, `>`, `"`, `'`) لمنع حقن السكربتات (`XSS`) دون الحاجة إلى محرك قوالب خارجي.

use std::borrow::Cow;
use std::fmt;

use axum::response::Html;

/// يرمّز نصًا غير موثوق ليكون آمنًا داخل محتوى HTML وسمات HTML المقتبسة (`&`, `<`, `>`, `"`, `'`)
/// بصفر تخصيصات للمدخلات النظيفة عبر [`redact_primitives::escape_html`].
pub use redact_primitives::escape_html;

/// نص مُرمَّز تلقائيًا لـ HTML (`HtmlEscaped`) يضمن عند الإنشاء عدم احتوائه على وسوم خام غير مُرمَّزة،
/// ويستعير المدخل النظيف عبر `Cow<'a, str>` دون تخصيص على الكومة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlEscaped<'a>(Cow<'a, str>);

impl<'a> HtmlEscaped<'a> {
    /// يرمّز النص الخام تلقائيًا ويغلّفه في [`HtmlEscaped`] دون تخصيص للمدخلات النظيفة.
    pub fn from_raw(raw: &'a str) -> Self {
        Self(escape_html(raw))
    }

    /// يعيد شريحة النص المُرمَّز الآمن للإدراج في HTML.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HtmlEscaped<'_> {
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
