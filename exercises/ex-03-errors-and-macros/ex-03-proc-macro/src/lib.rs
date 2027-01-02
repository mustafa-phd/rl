//! حزمة الماكروز الإجرائية (`proc-macro = true`) لمختبر المستوى 3 بصفر تبعيات خارجية
//! (باستخدام `proc_macro::TokenStream` و `TokenTree` مباشرةً من المكتبة القياسية).
//!
//! التحدي المطلوب من المتعلّم:
//! 1. إكمال `#[derive(AuditFields)]` لاستخراج أسماء الحقول المسماة من بنية `struct { ... }`
//!    وإرجاعها بالترتيب في `field_names() -> &'static [&'static str]` و `field_count() -> usize`.
//! 2. إكمال `#[trace_tag("...")]` لإرجاع نص الوسم المُحقَّق منه من الدالة المرافقة `<fn>_tag()`.

#![forbid(unsafe_code)]

use core::fmt::Write as _;
use proc_macro::{Delimiter, Ident, TokenStream, TokenTree};

struct StackIdentBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
    overflowed: bool,
}

impl<const N: usize> core::fmt::Write for StackIdentBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let Some(end) = self.len.checked_add(bytes.len()) else {
            self.overflowed = true;
            return Ok(());
        };
        let Some(dest) = self.buf.get_mut(self.len..end) else {
            self.overflowed = true;
            return Ok(());
        };
        dest.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

fn ident_keyword(ident: &Ident) -> Option<&'static str> {
    let mut buf = StackIdentBuf::<16> {
        buf: [0; 16],
        len: 0,
        overflowed: false,
    };
    let _ = write!(&mut buf, "{ident}");
    if buf.overflowed {
        return None;
    }
    match buf.buf.get(..buf.len)? {
        b"pub" => Some("pub"),
        b"struct" => Some("struct"),
        b"enum" => Some("enum"),
        b"union" => Some("union"),
        b"fn" => Some("fn"),
        _ => None,
    }
}

fn compile_error(msg: &str) -> TokenStream {
    format!("::core::compile_error!({msg:?});")
        .parse()
        .unwrap_or_default()
}

/// يستخرج معرّف البنية المسمّاة ومجموعة الحقول `{ ... }`.
///
/// المطلوب من المتعلّم: إضافة التحقق الصارم لرفض `enum` و `union` والبنى الصفّية والوحدوية
/// عبر رسائل `compile_error!` المطابقة لاختبارات `tests/ui_diagnostics.rs`.
fn parse_named_struct(input: TokenStream) -> Result<(String, TokenStream), &'static str> {
    let mut iter = input.into_iter().peekable();
    let mut item_ident: Option<Ident> = None;

    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                if let Some(TokenTree::Group(_)) = iter.peek() {
                    let _ = iter.next();
                }
            }
            TokenTree::Ident(ident) => match ident_keyword(&ident) {
                Some("pub") => {
                    if let Some(TokenTree::Group(g)) = iter.peek()
                        && g.delimiter() == Delimiter::Parenthesis
                    {
                        let _ = iter.next();
                    }
                }
                Some("struct" | "enum" | "union") => {
                    if let Some(TokenTree::Ident(name)) = iter.next() {
                        item_ident = Some(name);
                        break;
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    let Some(name_ident) = item_ident else {
        return Err("AuditFields expected a type identifier");
    };
    let name = name_ident.to_string();

    for tt in iter {
        if let TokenTree::Group(g) = tt
            && g.delimiter() == Delimiter::Brace
        {
            return Ok((name, g.stream()));
        }
    }

    Ok((name, TokenStream::new()))
}

/// ماكرو اشتقاق (`#[proc_macro_derive(AuditFields)]`) يولّد:
/// - `pub fn field_names() -> &'static [&'static str]`
/// - `pub fn field_count() -> usize`
///
/// المواصفة:
/// - يرفض `union` و `enum` والبنى الصفّية/الوحدوية عبر `compile_error!`.
/// - يستخرج أسماء جميع الحقول المسمّاة بالترتيب (مع إزالة بادئة `r#` إن وُجدت).
#[proc_macro_derive(AuditFields)]
pub fn derive_audit_fields(input: TokenStream) -> TokenStream {
    let (struct_name, fields_stream) = match parse_named_struct(input) {
        Ok(parsed) => parsed,
        Err(msg) => return compile_error(msg),
    };

    let _ = fields_stream;
    let expanded = format!(
        "impl {struct_name} {{
            pub fn field_names() -> &'static [&'static str] {{
                ::core::todo!(\"نفّذ استخراج أسماء الحقول في #[derive(AuditFields)]\")
            }}
            pub fn field_count() -> usize {{
                ::core::todo!(\"نفّذ حساب عدد الحقول في #[derive(AuditFields)]\")
            }}
        }}"
    );
    expanded
        .parse()
        .unwrap_or_else(|_| compile_error("failed to emit AuditFields impl"))
}

/// يستخرج نص الوسم من معامل سمة `#[trace_tag("...")]`.
///
/// المطلوب من المتعلّم: إضافة التحقق الصارم لرفض الوسوم غير النصية أو الفارغة أو المكونة
/// من مسافات فقط عبر رسائل `compile_error!` المطابقة لاختبارات `tests/ui_diagnostics.rs`.
fn parse_non_empty_tag(attr: TokenStream) -> Result<String, &'static str> {
    let raw = attr.to_string();
    if raw.is_empty() {
        return Err("trace_tag expected an attribute argument");
    }
    Ok(raw)
}

/// يستخرج اسم الدالة الحرة من `TokenStream` لعنصر `fn`.
///
/// المطلوب من المتعلّم: رفض تطبيق `#[trace_tag]` على أي عنصر غير دالة (`fn`)
/// عبر رسالة `compile_error!` المطابقة لاختبارات `tests/ui_diagnostics.rs`.
fn parse_fn_name(item: &TokenStream) -> Result<String, &'static str> {
    let mut iter = item.clone().into_iter().peekable();
    let mut fn_ident: Option<Ident> = None;
    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                if let Some(TokenTree::Group(_)) = iter.peek() {
                    let _ = iter.next();
                }
            }
            TokenTree::Ident(ident) if ident_keyword(&ident) == Some("fn") => {
                if let Some(TokenTree::Ident(name)) = iter.next() {
                    fn_ident = Some(name);
                    break;
                }
            }
            _ => {}
        }
    }
    if let Some(name) = fn_ident {
        return Ok(name.to_string());
    }
    if item.is_empty() {
        return Err("trace_tag expected an item");
    }
    Ok(String::from("unvalidated_item"))
}

/// ماكرو سمة (`#[proc_macro_attribute]`) يتحقق وقت الترجمة من أن الوسم نص غير فارغ،
/// ويحافظ على الدالة الأصلية ويولّد دالة مرافقة `<fn_name>_tag() -> &'static str`.
#[proc_macro_attribute]
pub fn trace_tag(attr: TokenStream, item: TokenStream) -> TokenStream {
    let validated_tag = match parse_non_empty_tag(attr) {
        Ok(tag) => tag,
        Err(msg) => return compile_error(msg),
    };
    let fn_name = match parse_fn_name(&item) {
        Ok(name) => name,
        Err(msg) => return compile_error(msg),
    };

    let _ = validated_tag;
    let clean_name = fn_name.strip_prefix("r#").unwrap_or(&fn_name);
    let helper_src = format!(
        "#[allow(dead_code)]
        pub fn {clean_name}_tag() -> &'static str {{
            ::core::todo!(\"نفّذ إرجاع الوسم في #[trace_tag] لـ {clean_name}\")
        }}"
    );
    let Ok(helper_ts): Result<TokenStream, _> = helper_src.parse() else {
        return compile_error("failed to emit trace_tag helper");
    };

    let mut out = item;
    out.extend(helper_ts);
    out
}
