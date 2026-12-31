//! استعلامات كتل التطبيق الذاتي (`ImplQuery<'a>`) المستعارة دون نسخ للـ AST.

use syn::{ImplItem, ItemImpl};

use super::fn_body::{FnBody, type_matches_cast_target, type_matches_cast_target_in_source};
use super::source::ParsedSource;
use super::walker::{AstEvent, any_in_impl, has_call_in_impl};

/// تمثيل مستعار خالٍ من النسخ لكتلة تطبيق ذاتي `impl<...> TypeName<...> { ... }`.
#[derive(Clone, Copy)]
pub struct ImplQuery<'a> {
    pub(super) item: &'a ItemImpl,
}

impl<'a> ImplQuery<'a> {
    /// يستخرج جسم أسلوب داخل كتلة `impl` هذه دون أي نسخ للـ AST.
    pub fn method_body(&self, method_name: &str) -> Option<FnBody<'a>> {
        for item in &self.item.items {
            if let ImplItem::Fn(m) = item
                && m.sig.ident == method_name
            {
                return Some(FnBody {
                    vis: Some(&m.vis),
                    sig: Some(&m.sig),
                    attrs: &m.attrs,
                    block: &m.block,
                });
            }
        }
        None
    }

    /// يتحقق من وجود تحويل `as <target>` (`usize`, `isize`, `*const`, `*mut`، بما في ذلك
    /// المسارات البدائية المؤهَّلة مثل `core::primitive::usize` و`std::primitive::usize`).
    pub fn has_as_cast_to(&self, target: &str) -> bool {
        any_in_impl(self.item, |ev| {
            let AstEvent::ExprCast(node) = ev else {
                return false;
            };
            type_matches_cast_target(&node.ty, target)
        })
    }

    /// نسخة واعية بالمصدر من [`Self::has_as_cast_to`] تفكّ أسماء `use ... as` و`type ... = ...` المحلية.
    pub fn has_as_cast_to_in_source(&self, parsed: &ParsedSource, target: &str) -> bool {
        any_in_impl(self.item, |ev| {
            let AstEvent::ExprCast(node) = ev else {
                return false;
            };
            type_matches_cast_target_in_source(&node.ty, parsed, target)
        })
    }

    /// يتحقق من وجود معرّف داخل كتلة `impl`.
    pub fn contains_ident(&self, ident: &str) -> bool {
        any_in_impl(
            self.item,
            |ev| matches!(ev, AstEvent::Ident(id) if id == ident),
        )
    }

    /// يتحقق من وجود استدعاء دالة أو أسلوب داخل كتلة `impl`.
    pub fn contains_call(&self, callee: &str) -> bool {
        has_call_in_impl(self.item, callee)
    }
}
