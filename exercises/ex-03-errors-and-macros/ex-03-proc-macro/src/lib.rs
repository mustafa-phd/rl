//! حزمة الماكروز الإجرائية (`proc-macro = true`) لمختبر المستوى 3 بصفر تبعيات خارجية
//! (باستخدام `proc_macro::TokenStream` و `TokenTree` مباشرةً من المكتبة القياسية).
//!
//! التحدي المطلوب من المتعلّم:
//! 1. إكمال `#[derive(AuditFields)]` لاستخراج أسماء الحقول المسماة من بنية `struct { ... }`
//!    وإرجاعها بالترتيب في `field_names() -> &'static [&'static str]` و `field_count() -> usize`.
//! 2. إكمال `#[trace_tag("...")]` لإرجاع نص الوسم المُحقَّق منه من الدالة المرافقة `<fn>_tag()`.

#![forbid(unsafe_code)]

use proc_macro::{Delimiter, TokenStream, TokenTree};

fn compile_error(msg: &str) -> TokenStream {
    format!("::core::compile_error!({msg:?});")
        .parse()
        .expect("valid compile_error! token stream")
}

/// يستخرج معرّف البنية المسمّاة ومجموعة الحقول `{ ... }` أو يعيد رسالة خطأ ترجمة واضحة
/// عند تطبيقه على `enum` أو `union` أو بنية صفّية/وحدوية.
fn parse_named_struct(input: TokenStream) -> Result<(String, TokenStream), &'static str> {
    let mut iter = input.into_iter().peekable();
    let mut struct_name: Option<String> = None;

    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                // تخطّي السمات الخارجية `#[...]`
                if let Some(TokenTree::Group(_)) = iter.peek() {
                    let _ = iter.next();
                }
            }
            TokenTree::Ident(ident) => {
                let word = ident.to_string();
                match word.as_str() {
                    "pub" => {
                        if let Some(TokenTree::Group(g)) = iter.peek()
                            && g.delimiter() == Delimiter::Parenthesis
                        {
                            let _ = iter.next();
                        }
                    }
                    "enum" | "union" => {
                        return Err("AuditFields supports named structs only (not enum or union)");
                    }
                    "struct" => {
                        let Some(TokenTree::Ident(name)) = iter.next() else {
                            return Err("AuditFields expected a struct identifier");
                        };
                        struct_name = Some(name.to_string());
                        break;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    let Some(name) = struct_name else {
        return Err("AuditFields supports named structs only");
    };

    for tt in iter {
        match tt {
            TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => {
                return Ok((name, g.stream()));
            }
            TokenTree::Group(g) if g.delimiter() == Delimiter::Parenthesis => {
                return Err("AuditFields supports named structs only (tuple structs are rejected)");
            }
            TokenTree::Punct(p) if p.as_char() == ';' => {
                return Err("AuditFields supports named structs only (unit structs are rejected)");
            }
            _ => {}
        }
    }

    Err("AuditFields expected a `{ ... }` field block")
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
    expanded.parse().expect("valid generated impl block")
}

/// يستخرج نص وسم غير فارغ من معامل سمة `#[trace_tag("...")]`.
fn parse_non_empty_tag(attr: TokenStream) -> Result<String, &'static str> {
    let tokens: Vec<TokenTree> = attr.into_iter().collect();
    if tokens.len() != 1 {
        return Err("trace_tag requires exactly one non-empty string literal argument");
    }
    let TokenTree::Literal(lit) = &tokens[0] else {
        return Err("trace_tag argument must be a string literal");
    };
    let raw = lit.to_string();
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Err("trace_tag argument must be a quoted string literal");
    };
    if inner.trim().is_empty() {
        return Err("trace_tag argument must not be empty or whitespace-only");
    }
    Ok(inner.to_string())
}

/// يستخرج اسم الدالة الحرة من `TokenStream` لعنصر `fn`.
fn parse_fn_name(item: &TokenStream) -> Result<String, &'static str> {
    let mut iter = item.clone().into_iter().peekable();
    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                if let Some(TokenTree::Group(_)) = iter.peek() {
                    let _ = iter.next();
                }
            }
            TokenTree::Ident(ident) if ident.to_string() == "fn" => {
                let Some(TokenTree::Ident(name)) = iter.next() else {
                    return Err("trace_tag expected a function identifier after `fn`");
                };
                return Ok(name.to_string());
            }
            _ => {}
        }
    }
    Err("trace_tag can only be applied to a function item")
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
    let helper_ts: TokenStream = helper_src.parse().expect("valid generated helper fn");

    let mut out = item;
    out.extend(helper_ts);
    out
}
