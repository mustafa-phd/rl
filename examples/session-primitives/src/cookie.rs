//! التحقق القياسي من قيم ملفات تعريف الارتباط وفق RFC 6265 وتنسيق ترويسة `Set-Cookie`
//! داخل غلاف [`SecretString`] محجوب في `Debug` ومُصفَّر عند الإسقاط (`ZeroizeOnDrop`).

use std::error::Error;
use std::fmt::{self, Write as _};

use secret_primitives::SecretString;

/// سياسة `SameSite` لملفات تعريف ارتباط الجلسة (تستبعد `None` افتراضيًا لحماية `CSRF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieSameSite {
    /// يُرسَل ملف تعريف الارتباط مع التنقلات العلوية الآمنة فقط ويُحجب عن طلبات التعديل العابرة للمواقع.
    Lax,
    /// يُرسَل ملف تعريف الارتباط للطلبات الصادرة من الموقع نفسه فقط.
    Strict,
}

impl CookieSameSite {
    /// يعيد التمثيل النصي القياسي لسمة `SameSite`.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
        }
    }
}

/// أخطاء التحقق من اسم أو قيمة أو سمات ترويسة `Set-Cookie`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CookieFormatError {
    /// اسم ملف تعريف الارتباط فارغ أو يحتوي على محارف غير مسموح بها.
    InvalidCookieName,
    /// بادئة `__Host-` تشترط تفعيل سمة `Secure`.
    InvalidHostPrefix,
    /// بادئة `__Secure-` تشترط تفعيل سمة `Secure`.
    InvalidSecurePrefix,
    /// مدة الصلاحية (`Max-Age`) يجب أن تكون أكبر من صفر.
    InvalidMaxAge,
    /// قيمة ملف تعريف الارتباط فارغة.
    EmptyCookieValue,
    /// قيمة ملف تعريف الارتباط تحتوي على بايت خارج نطاق `cookie-octet` في RFC 6265
    /// (مثل `\r` أو `\n` أو `\0` أو `;` أو المسافات أو علامات الاقتباس أو `\` أو `,`).
    InvalidCookieOctet,
}

impl fmt::Display for CookieFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCookieName => {
                f.write_str("cookie name must be non-empty ASCII alphanumeric, '-', or '_'")
            }
            Self::InvalidHostPrefix => f.write_str("__Host- cookie prefix requires Secure=true"),
            Self::InvalidSecurePrefix => {
                f.write_str("__Secure- cookie prefix requires Secure=true")
            }
            Self::InvalidMaxAge => f.write_str("cookie Max-Age must be greater than zero"),
            Self::EmptyCookieValue => f.write_str("cookie value must not be empty"),
            Self::InvalidCookieOctet => {
                f.write_str("cookie value contains a byte outside RFC 6265 cookie-octet")
            }
        }
    }
}

impl Error for CookieFormatError {}

/// يتحقق مما إذا كان البايت `b` ينتمي إلى مجموعة `cookie-octet` القياسية في RFC 6265 §4.1.1:
/// `0x21`, `0x23..=0x2B`, `0x2D..=0x3A`, `0x3C..=0x5B`, `0x5D..=0x7E`.
///
/// يرفض هذا الفحص تلقائيًا محارف التحكم (`\r`, `\n`, `\0`, `\t`), والمسافة (`0x20`),
/// وعلامة الاقتباس (`"`), والفاصلة (`,`), والفاصلة المنقوطة (`;`), والشرطة المائلة العكسية (`\`),
/// وكل بايت خارج نطاق ASCII.
#[inline]
pub const fn is_rfc6265_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}

/// قيمة ملف تعريف ارتباط مُتحقَّق منها وفق قواعد `cookie-octet` في RFC 6265 §4.1.1.
///
/// تحجب القيمة الخام في `Debug` لمنع تسريب رموز الجلسات في السجلات.
#[derive(Clone, Copy)]
pub struct CookieValue<'a>(&'a str);

impl<'a> CookieValue<'a> {
    /// يتحقق من أن `raw` غير فارغة وأن جميع بايتاتها تقع ضمن `cookie-octet` (RFC 6265 §4.1.1)
    /// بصفر تخصيصات كومة.
    #[inline]
    pub fn parse(raw: &'a str) -> Result<Self, CookieFormatError> {
        if raw.is_empty() {
            return Err(CookieFormatError::EmptyCookieValue);
        }
        if !raw.bytes().all(is_rfc6265_cookie_octet) {
            return Err(CookieFormatError::InvalidCookieOctet);
        }
        Ok(Self(raw))
    }

    /// يعير الشريحة النصية المُتحقَّق منها دون تخصيص.
    #[inline]
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

impl fmt::Debug for CookieValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CookieValue([REDACTED])")
    }
}

/// يتحقق مما إذا كانت `name` تبدأ بالبادئة `prefix` بصرف النظر عن حالة أحرف ASCII
/// وفق RFC 6265bis §4.1.3.1 و§4.1.3.2.
#[inline]
fn starts_with_ignore_ascii_case(name: &str, prefix: &str) -> bool {
    name.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// يتحقق من سلامة اسم ملف تعريف الارتباط وقواعد بادئتَي `__Host-` و`__Secure-`
/// (بصرف النظر عن حالة أحرف ASCII وفق RFC 6265bis §4.1.3.1 و§4.1.3.2) عند تعطيل `secure`.
pub fn validate_cookie_name_and_prefix(name: &str, secure: bool) -> Result<(), CookieFormatError> {
    let valid_name = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if !valid_name {
        return Err(CookieFormatError::InvalidCookieName);
    }
    if !secure {
        if starts_with_ignore_ascii_case(name, "__Host-") {
            return Err(CookieFormatError::InvalidHostPrefix);
        }
        if starts_with_ignore_ascii_case(name, "__Secure-") {
            return Err(CookieFormatError::InvalidSecurePrefix);
        }
    }
    Ok(())
}

/// يتحقق من سلامة اسم ملف تعريف الارتباط وقواعد بادئتَي `__Host-` و`__Secure-` ثم ينسّق قيمة
/// ترويسة `Set-Cookie` داخل [`SecretString`] محجوب في `Debug` ومُصفَّر تلقائيًا عند الإسقاط
/// (`ZeroizeOnDrop`).
pub fn format_set_cookie_header(
    name: &str,
    value: &str,
    same_site: CookieSameSite,
    secure: bool,
    max_age_secs: u64,
) -> Result<SecretString, CookieFormatError> {
    validate_cookie_name_and_prefix(name, secure)?;
    if max_age_secs == 0 {
        return Err(CookieFormatError::InvalidMaxAge);
    }
    let validated = CookieValue::parse(value)?;
    let secure_attr = if secure { "; Secure" } else { "" };
    let same_site_str = same_site.as_str();
    let max_age_digits = (max_age_secs.ilog10() as usize) + 1;
    let capacity = name.len()
        + 1
        + validated.as_str().len()
        + "; Path=/; HttpOnly".len()
        + secure_attr.len()
        + "; SameSite=".len()
        + same_site_str.len()
        + "; Max-Age=".len()
        + max_age_digits;
    let mut header = String::with_capacity(capacity);
    header.push_str(name);
    header.push('=');
    header.push_str(validated.as_str());
    header.push_str("; Path=/; HttpOnly");
    header.push_str(secure_attr);
    header.push_str("; SameSite=");
    header.push_str(same_site_str);
    header.push_str("; Max-Age=");
    let _ = write!(&mut header, "{max_age_secs}");
    debug_assert_eq!(header.len(), capacity);
    Ok(SecretString::new(header))
}

/// يتحقق من سلامة اسم ملف تعريف الارتباط وقواعد بادئتَي `__Host-` و`__Secure-` ثم ينسّق قيمة
/// ترويسة `Set-Cookie` لمسح ملف تعريف الارتباط عند تسجيل الخروج (`Max-Age=0`) بتخصيص واحد محسوب مسبقًا.
pub fn format_clear_cookie_header(
    name: &str,
    same_site: CookieSameSite,
    secure: bool,
) -> Result<String, CookieFormatError> {
    validate_cookie_name_and_prefix(name, secure)?;
    let secure_attr = if secure { "; Secure" } else { "" };
    let same_site_str = same_site.as_str();
    let capacity = name.len()
        + "=; Path=/; HttpOnly".len()
        + secure_attr.len()
        + "; SameSite=".len()
        + same_site_str.len()
        + "; Max-Age=0".len();
    let mut header = String::with_capacity(capacity);
    header.push_str(name);
    header.push_str("=; Path=/; HttpOnly");
    header.push_str(secure_attr);
    header.push_str("; SameSite=");
    header.push_str(same_site_str);
    header.push_str("; Max-Age=0");
    debug_assert_eq!(header.len(), capacity);
    Ok(header)
}

#[cfg(test)]
#[path = "cookie_tests.rs"]
mod tests;
