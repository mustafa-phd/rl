//! محلّل صياغة تعابير `#[cfg(...)]` و`#[cfg_attr(...)]` بعمق محدود وإخفاق آمن.

use syn::parse::ParseStream;
use syn::punctuated::Punctuated;
use syn::{LitBool, LitStr, Meta, MetaList, Token};

use super::{CfgExpr, MAX_CFG_EXPR_DEPTH};

impl CfgExpr {
    /// يحلّل قائمة `cfg(...)` مباشرةً عبر `MetaList::parse_args_with` دون نسخ `TokenStream`،
    /// ويفشل بإغلاق آمن عند وجود أي رموز مشوّهة أو زائدة.
    pub(crate) fn parse_meta_list(list: &MetaList) -> Result<Self, String> {
        list.parse_args_with(|input: ParseStream<'_>| {
            let expr = parse_cfg_expr_bounded(input, 0)?;
            if !input.is_empty() {
                return Err(input.error("رموز زائدة غير متوقعة داخل تعبير `cfg(...)`"));
            }
            Ok(expr)
        })
        .map_err(|err| format!("انتهاك صياغة شرط الترجمة `cfg(...)`: {err}"))
    }
}

pub(super) fn parse_cfg_expr_bounded(input: ParseStream<'_>, depth: usize) -> syn::Result<CfgExpr> {
    if depth >= MAX_CFG_EXPR_DEPTH {
        return Err(input.error("عمق تداخل تعبير `cfg(...)` يتجاوز الحد المسموح"));
    }

    if input.peek(LitBool) {
        let lit: LitBool = input.parse()?;
        return Ok(if lit.value {
            CfgExpr::True
        } else {
            CfgExpr::False
        });
    }

    let ident: syn::Ident = input.parse()?;
    let name = crate::shared::ident_to_owned_stripped(&ident);

    if input.peek(syn::token::Paren) {
        let content;
        syn::parenthesized!(content in input);
        return match name.as_str() {
            "all" => {
                let items = parse_cfg_expr_list(&content, depth + 1)?;
                Ok(CfgExpr::All(items))
            }
            "any" => {
                let items = parse_cfg_expr_list(&content, depth + 1)?;
                Ok(CfgExpr::Any(items))
            }
            "not" => {
                if content.is_empty() {
                    return Err(content.error("يتطلب `not(...)` شرطًا فرعيًا واحدًا"));
                }
                let inner = parse_cfg_expr_bounded(&content, depth + 1)?;
                if !content.is_empty() {
                    return Err(content.error("يتطلب `not(...)` شرطًا فرعيًا واحدًا فقط"));
                }
                Ok(CfgExpr::Not(Box::new(inner)))
            }
            _ => Err(syn::Error::new(
                ident.span(),
                format!("مركّب `cfg` غير معروف: `{name}(...)`"),
            )),
        };
    }

    if matches!(name.as_str(), "all" | "any" | "not") {
        return Err(syn::Error::new(
            ident.span(),
            format!("يتطلب المركّب `{name}` قوسين `(...)` داخل `cfg`"),
        ));
    }

    if input.peek(Token![=]) {
        let _eq: Token![=] = input.parse()?;
        let val: LitStr = input.parse()?;
        return Ok(CfgExpr::NameValue {
            key: name,
            value: val.value(),
        });
    }

    if name == "true" {
        return Ok(CfgExpr::True);
    }
    if name == "false" {
        return Ok(CfgExpr::False);
    }

    Ok(CfgExpr::Ident(name))
}

fn parse_cfg_expr_list(input: ParseStream<'_>, depth: usize) -> syn::Result<Vec<CfgExpr>> {
    let mut items = Vec::new();
    while !input.is_empty() {
        items.push(parse_cfg_expr_bounded(input, depth)?);
        if input.is_empty() {
            break;
        }
        let _comma: Token![,] = input.parse()?;
    }
    Ok(items)
}

/// يحلّل قائمة `cfg_attr(pred, meta1, meta2, ...)` عبر `MetaList::parse_args_with`
/// إلى `(CfgExpr, Vec<Meta>)` مع فشل مغلق ودون نسخ `list.tokens`.
pub(super) fn parse_cfg_attr_meta_list(list: &MetaList) -> Result<(CfgExpr, Vec<Meta>), String> {
    list.parse_args_with(|input: ParseStream<'_>| {
        if input.is_empty() {
            return Err(input.error("تعبير `cfg_attr(...)` فارغ"));
        }
        let pred = parse_cfg_expr_bounded(input, 0)?;
        let mut metas = Vec::new();
        if !input.is_empty() {
            let _comma: Token![,] = input.parse()?;
            let parsed = Punctuated::<Meta, Token![,]>::parse_terminated(input)?;
            metas.extend(parsed);
        }
        Ok((pred, metas))
    })
    .map_err(|err| format!("انتهاك صياغة سمة `cfg_attr(...)`: {err}"))
}
