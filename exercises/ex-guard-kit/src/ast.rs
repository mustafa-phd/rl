//! استعلامات شجرة الصياغة المجردة (`syn` 2 AST) لفحص الثوابت البنيوية في Rust 2024
//! بعروض مستعارة خالية من النسخ (`FnBody<'a>`, `ImplQuery<'a>`) ومشّاء موحّد قصير الدائرة (`AstWalker`).

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, BinOp, Block, Expr, ExprBinary, ExprCall, ExprCast, ExprField, ExprForLoop,
    ExprIndex, ExprLit, ExprLoop, ExprMatch, ExprMethodCall, ExprPath, ExprRawAddr, ExprReference,
    ExprUnary, ExprUnsafe, ExprWhile, File, FnArg, ForeignItem, GenericArgument, GenericParam,
    ImplItem, ImplItemFn, Item, ItemFn, ItemForeignMod, ItemImpl, ItemMacro, ItemStatic,
    ItemStruct, ItemTrait, ItemUse, Lifetime, Lit, Local, Macro, Member, Meta, Pat, Path,
    PathArguments, Signature, Stmt, Token, TraitItemFn, Type, TypeParamBound, UnOp, UseTree,
    Visibility, WherePredicate,
};

/// تمثيل مصدري مُحلَّل عبر `syn` 2 مع تجريد عناصر `#[cfg(test)]` والاحتفاظ بالأسطر الخام.
pub struct ParsedSource {
    file: File,
    raw_lines: Vec<String>,
}

/// تمثيل مستعار خالٍ من النسخ لجسم دالة أو أسلوب داخل شجرة الـ AST.
#[derive(Clone, Copy)]
pub struct FnBody<'a> {
    vis: Option<&'a Visibility>,
    sig: Option<&'a Signature>,
    attrs: &'a [Attribute],
    block: &'a Block,
}

/// تمثيل مستعار خالٍ من النسخ لكتلة تطبيق ذاتي `impl<...> TypeName<...> { ... }`.
#[derive(Clone, Copy)]
pub struct ImplQuery<'a> {
    item: &'a ItemImpl,
}

/// غلاف مالك لمقطع جمل أو كتلة `{ ... }` مستقلة (مفيد للاختبارات الذاتية للعيّنات الجزئية).
pub struct ParsedBlock {
    block: Block,
}

impl ParsedBlock {
    /// يحلّل مقطع جمل أو كتلة `{ ... }` مباشرةً إلى `ParsedBlock`.
    pub fn parse(raw_stmts: &str) -> Result<Self, String> {
        let trimmed = raw_stmts.trim();
        let wrapped = if trimmed.starts_with('{') && trimmed.ends_with('}') {
            trimmed.to_string()
        } else {
            format!("{{{raw_stmts}}}")
        };
        let block = syn::parse_str::<Block>(&wrapped)
            .map_err(|err| format!("فشل تحليل كتلة Rust عبر syn: {err}"))?;
        Ok(Self { block })
    }

    /// يعيد عرضًا مستعارًا `FnBody<'_>` فوق الكتلة المحلَّلة دون أي نسخ للـ AST.
    pub fn as_body(&self) -> FnBody<'_> {
        FnBody {
            vis: None,
            sig: None,
            attrs: &[],
            block: &self.block,
        }
    }
}

impl ParsedSource {
    /// يحلّل شيفرة Rust 2024 مرة واحدة ويجرّد جميع العناصر الموسومة بـ `#[cfg(test)]`.
    pub fn parse(raw_src: &str) -> Result<Self, String> {
        let mut file = syn::parse_file(raw_src)
            .map_err(|err| format!("فشل تحليل شيفرة Rust عبر syn: {err}"))?;
        strip_cfg_test_from_items(&mut file.items);
        let raw_lines = raw_src.lines().map(ToString::to_string).collect();
        Ok(Self { file, raw_lines })
    }

    /// يحلّل شيفرة Rust 2024 أو يذعر برسالة واضحة عند فشل التحليل.
    pub fn parse_or_panic(raw_src: &str) -> Self {
        Self::parse(raw_src).unwrap_or_else(|err| panic!("{err}"))
    }

    /// يعيد مرجعًا إلى عقدة `syn::File` المجرّدة من `#[cfg(test)]`.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// يعيد الأسطر الخام للمصدر الأصلي.
    pub fn raw_lines(&self) -> &[String] {
        &self.raw_lines
    }

    /// يستخرج جميع تعريفات `fn <name>` الإنتاجية (سواءً دوال حرة أو أساليب داخل `impl` أو `mod` أو `trait`).
    pub fn fn_bodies(&self, name: &str) -> Vec<FnBody<'_>> {
        let mut collector = FnCollector {
            target: name,
            found: Vec::new(),
        };
        collector.visit_file(&self.file);
        collector.found
    }

    /// يستخرج أول تعريف إنتاجي للدالة `fn <name>`.
    pub fn fn_body(&self, name: &str) -> Option<FnBody<'_>> {
        self.fn_bodies(name).into_iter().next()
    }

    /// يستخرج تعريفًا إنتاجيًا وحيدًا للدالة `fn <name>` ويرفض التعريفات الوهمية المكرّرة.
    pub fn unique_fn_body(&self, file_label: &str, fn_name: &str) -> Result<FnBody<'_>, String> {
        let bodies = self.fn_bodies(fn_name);
        if bodies.is_empty() {
            return Err(format!(
                "تعذّر استخراج جسم الدالة `{fn_name}` من `{file_label}`."
            ));
        }
        if bodies.len() > 1 {
            return Err(format!(
                "انتهاك بنية `{file_label}`: وُجدت {} تعريفات إنتاجية للدالة `{fn_name}`؛ يُمنع إضافة تعريفات وهمية مكرّرة للتحايل على فحص البنية.",
                bodies.len()
            ));
        }
        Ok(bodies[0])
    }

    /// يستخرج جسم أسلوب محدّد داخل `impl <type_name>`.
    pub fn method_body(&self, type_name: &str, method_name: &str) -> Option<FnBody<'_>> {
        for imp in self.inherent_impls(type_name) {
            if let Some(body) = imp.method_body(method_name) {
                return Some(body);
            }
        }
        None
    }

    /// يستخرج جميع كتل التطبيق الذاتي `impl<...> TypeName<...> { ... }` دون تطبيقات السمات.
    pub fn inherent_impls(&self, type_name: &str) -> Vec<ImplQuery<'_>> {
        let mut collector = InherentImplCollector {
            target: type_name,
            found: Vec::new(),
        };
        collector.visit_file(&self.file);
        collector.found
    }

    /// يستخرج جسم `Drop::drop` للنوع المحدد `type_name`.
    pub fn drop_impl_body(&self, type_name: &str) -> Option<FnBody<'_>> {
        let mut collector = DropImplCollector {
            target: Some(type_name),
            excluded: None,
            found_body: None,
            found_other: false,
        };
        collector.visit_file(&self.file);
        collector.found_body
    }

    /// يتحقق من وجود تطبيق `impl Drop for <OtherType>` لأي نوع آخر غير `excluded_type`.
    pub fn has_custom_drop_excluding(&self, excluded_type: &str) -> bool {
        let mut collector = DropImplCollector {
            target: None,
            excluded: Some(excluded_type),
            found_body: None,
            found_other: false,
        };
        collector.visit_file(&self.file);
        collector.found_other
    }

    /// يتحقق من وجود سمة داخلية على مستوى الحزمة (مثل `#![no_std]` أو `#![cfg_attr(not(test), no_std)]`).
    pub fn has_inner_attr(&self, expected_attr: &str) -> bool {
        let expected = strip_ws(expected_attr);
        self.file
            .attrs
            .iter()
            .any(|attr| strip_ws(&attr.to_token_stream().to_string()) == expected)
    }

    /// يتحقق من وجود سمة محددة (مثل `#[forbid(unsafe_code)]`) مباشرةً فوق `pub mod <mod_name>;`.
    pub fn mod_has_attr(&self, mod_name: &str, expected_attr: &str) -> bool {
        let expected = strip_ws(expected_attr);
        self.file.items.iter().any(|item| {
            if let Item::Mod(m) = item
                && m.ident == mod_name
            {
                m.attrs
                    .iter()
                    .any(|attr| strip_ws(&attr.to_token_stream().to_string()) == expected)
            } else {
                false
            }
        })
    }

    /// يتحقق من وجود `pub struct <name>(());` (وحدة مغلقة بحقل خاص `()`)
    /// وأن جميع تعريفات `struct <name>` الإنتاجية (بما في ذلك داخل الوحدات المتداخلة)
    /// تلتزم بهذه البنية المغلقة دون أي تعريف مكشوف أو مضلّل.
    pub fn has_pub_sealed_unit_struct(&self, name: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(&self.file, |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != name {
                return false;
            }
            found_any = true;
            let is_valid = matches!(node.vis, Visibility::Public(_))
                && matches!(
                    &node.fields,
                    syn::Fields::Unnamed(fields)
                        if fields.unnamed.len() == 1
                            && matches!(fields.unnamed[0].vis, Visibility::Inherited)
                            && matches!(&fields.unnamed[0].ty, Type::Tuple(t) if t.elems.is_empty())
                );
            !is_valid
        });
        found_any && !failed
    }

    /// يتحقق من وجود `#[derive(...)]` يحتوي السمة `trait_name` على البنية `struct_name` تحديدًا.
    pub fn struct_has_derive(&self, struct_name: &str, trait_name: &str) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            node.attrs.iter().any(|attr| {
                if !attr.path().is_ident("derive") {
                    return false;
                }
                let Meta::List(list) = &attr.meta else {
                    return false;
                };
                let mut matched = false;
                let _ = list.parse_nested_meta(|nested| {
                    if nested
                        .path
                        .segments
                        .last()
                        .is_some_and(|seg| seg.ident == trait_name)
                    {
                        matched = true;
                    }
                    Ok(())
                });
                matched
            })
        })
    }

    /// يتحقق من أن الحقل المسمّى أو الفهرسي (مثل `"0"`) داخل `struct <struct_name>` خاص تمامًا
    /// (`Visibility::Inherited`، أي ليس `pub` ولا `pub(crate)` ولا `pub(super)`).
    pub fn struct_field_is_private(&self, struct_name: &str, field_name_or_index: &str) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            match &node.fields {
                syn::Fields::Named(fields) => fields.named.iter().any(|f| {
                    f.ident.as_ref().is_some_and(|id| id == field_name_or_index)
                        && matches!(f.vis, Visibility::Inherited)
                }),
                syn::Fields::Unnamed(fields) => field_name_or_index
                    .parse::<usize>()
                    .ok()
                    .and_then(|idx| fields.unnamed.get(idx))
                    .is_some_and(|f| matches!(f.vis, Visibility::Inherited)),
                syn::Fields::Unit => false,
            }
        })
    }

    /// يتحقق من أن جميع حقول البنية `struct <struct_name>` (بما في ذلك الوحدات المتداخلة مثل `mod auth`)
    /// تحمل رؤية موروثة خاصة تمامًا (`Visibility::Inherited`؛ فيرفض `pub` و`pub(crate)` و`pub(in crate)` و`pub(in super)`)
    /// وتحتوي جميع أسماء الحقول (أو فهارس حقول الصف مثل `"0"`) المطلوبة في `required_fields`.
    pub fn struct_all_fields_private(&self, struct_name: &str, required_fields: &[&str]) -> bool {
        let mut found_any = false;
        let failed = any_in_file(&self.file, |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            found_any = true;
            match &node.fields {
                syn::Fields::Named(fields) => {
                    let all_inherited = fields
                        .named
                        .iter()
                        .all(|f| matches!(f.vis, Visibility::Inherited));
                    let has_required = required_fields.iter().all(|req| {
                        fields
                            .named
                            .iter()
                            .any(|f| f.ident.as_ref().is_some_and(|id| id == req))
                    });
                    !(all_inherited && has_required)
                }
                syn::Fields::Unnamed(fields) => {
                    if fields.unnamed.is_empty() {
                        return true;
                    }
                    let all_inherited = fields
                        .unnamed
                        .iter()
                        .all(|f| matches!(f.vis, Visibility::Inherited));
                    let has_required = required_fields.iter().all(|req| {
                        req.parse::<usize>()
                            .ok()
                            .is_some_and(|idx| idx < fields.unnamed.len())
                    });
                    !(all_inherited && has_required)
                }
                syn::Fields::Unit => true,
            }
        });
        found_any && !failed
    }

    /// يتحقق من أن نوع الحقل `field_name` داخل `struct <struct_name>` يحتوي أيًا من المعرّفات `idents`.
    pub fn struct_field_type_contains_any_ident(
        &self,
        struct_name: &str,
        field_name: &str,
        idents: &[&str],
    ) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            let target_field = match &node.fields {
                syn::Fields::Named(fields) => fields
                    .named
                    .iter()
                    .find(|f| f.ident.as_ref().is_some_and(|id| id == field_name)),
                syn::Fields::Unnamed(fields) => field_name
                    .parse::<usize>()
                    .ok()
                    .and_then(|idx| fields.unnamed.get(idx)),
                syn::Fields::Unit => None,
            };
            let Some(field) = target_field else {
                return false;
            };
            any_in_type(
                &field.ty,
                |ty_ev| matches!(ty_ev, AstEvent::Ident(id) if idents.iter().any(|&want| id == want)),
            )
        })
    }

    /// يتحقق من وجود تسلسل الرموز `expected_tokens` داخل تعريف `macro_rules! <macro_name> { ... }`
    /// على مستوى `proc_macro2::TokenTree` (فلا ينخدع بالتعليقات أو السلاسل النصية).
    pub fn macro_rules_contains_tokens(&self, macro_name: &str, expected_tokens: &[&str]) -> bool {
        if expected_tokens.is_empty() {
            return false;
        }
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemMacro(node) = ev else {
                return false;
            };
            node.mac.path.is_ident("macro_rules")
                && node.ident.as_ref().is_some_and(|id| id == macro_name)
                && token_stream_contains_sequence(node.mac.tokens.clone(), expected_tokens)
        })
    }

    /// يتحقق من وجود `trait <trait_name>` يرث من `supertrait_snippet` (مثل `sealed::Sealed` أو `Sized`).
    pub fn has_trait_with_supertrait(&self, trait_name: &str, supertrait_snippet: &str) -> bool {
        let expected = strip_ws(supertrait_snippet);
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemTrait(node) = ev else {
                return false;
            };
            node.ident == trait_name
                && node
                    .supertraits
                    .iter()
                    .any(|bound| strip_ws(&bound.to_token_stream().to_string()) == expected)
        })
    }

    /// يتحقق من وجود `impl <trait_name> for <type_name>`.
    pub fn has_trait_impl_for(&self, trait_name: &str, type_name: &str) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemImpl(node) = ev else {
                return false;
            };
            node.trait_.as_ref().is_some_and(|(_, trait_path, _)| {
                trait_path
                    .segments
                    .last()
                    .is_some_and(|seg| seg.ident == trait_name)
            }) && type_root_ident(&node.self_ty).as_deref() == Some(type_name)
        })
    }

    /// يتحقق من وجود سمة Rust 2024 `#[unsafe(<name>)]` أو `#[unsafe(<name> = "<value>")]`.
    pub fn has_unsafe_attr(&self, attr_name: &str, expected_value: Option<&str>) -> bool {
        any_in_file(
            &self.file,
            |ev| matches!(ev, AstEvent::Attribute(attr) if attr_matches_unsafe(attr, attr_name, expected_value)),
        )
    }

    /// يتحقق من وجود `extern "<abi>" fn <fn_name>` (مع خيار اشتراط `pub`).
    pub fn has_extern_fn(&self, abi: &str, fn_name: &str, require_pub: bool) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemFn(node) = ev else {
                return false;
            };
            let vis_ok = !require_pub || matches!(node.vis, Visibility::Public(_));
            let abi_ok = node
                .sig
                .abi
                .as_ref()
                .and_then(|a| a.name.as_ref())
                .is_some_and(|lit| lit.value() == abi);
            vis_ok && abi_ok && node.sig.ident == fn_name
        })
    }

    /// يتحقق من وجود كتلة خارجية `unsafe extern "<abi>" { ... }` (Rust 2024) تحتوي إعلان الدالة `fn_name`.
    pub fn has_unsafe_extern_block(&self, abi: &str, fn_name: &str) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemForeignMod(node) = ev else {
                return false;
            };
            if node.unsafety.is_none() {
                return false;
            }
            let abi_ok = node.abi.name.as_ref().is_some_and(|lit| lit.value() == abi);
            if !abi_ok {
                return false;
            }
            node.items.iter().any(|item| match item {
                ForeignItem::Fn(f) => f.sig.ident == fn_name,
                ForeignItem::Verbatim(ts) => {
                    token_stream_contains_sequence(ts.clone(), &["fn", fn_name])
                }
                _ => false,
            })
        })
    }

    /// يتحقق من وجود كتلة خارجية `unsafe extern "<abi>" { ... }` (Rust 2024) تُعلن
    /// `safe fn <fn_name>(...);` (غير موسومة بـ `#[cfg(test)]`)، ويرفض `fn` العادية و`unsafe fn`
    /// وكتل `extern` غير الموسومة بـ `unsafe`.
    pub fn has_unsafe_extern_safe_fn(&self, abi: &str, fn_name: &str) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemForeignMod(node) = ev else {
                return false;
            };
            if node.unsafety.is_none() {
                return false;
            }
            let abi_ok = node.abi.name.as_ref().is_some_and(|lit| lit.value() == abi);
            if !abi_ok {
                return false;
            }
            node.items.iter().any(|item| match item {
                ForeignItem::Verbatim(ts) => foreign_verbatim_is_safe_fn(ts, fn_name),
                _ => false,
            })
        })
    }

    /// يتحقق من وجود `#[allow(<lint_name>)]` أو `#![allow(<lint_name>)]`
    /// أو سمة Rust 2024 `#[expect(<lint_name>)]` أو `#![expect(<lint_name>)]`.
    pub fn has_allow_lint(&self, lint_name: &str) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::Attribute(attr) = ev else {
                return false;
            };
            if !(attr.path().is_ident("allow") || attr.path().is_ident("expect")) {
                return false;
            }
            let Meta::List(list) = &attr.meta else {
                return false;
            };
            let mut matched = false;
            let _ = list.parse_nested_meta(|nested| {
                if nested
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| seg.ident == lint_name)
                {
                    matched = true;
                }
                if nested.input.peek(Token![=]) {
                    let _ = nested.value()?.parse::<Expr>()?;
                }
                Ok(())
            });
            matched
        })
    }

    /// يتحقق من وجود معرّف مستقل في شجرة الـ AST (دون التطابق مع التعليقات أو السلاسل النصية).
    pub fn contains_ident(&self, ident: &str) -> bool {
        any_in_file(
            &self.file,
            |ev| matches!(ev, AstEvent::Ident(id) if id == ident),
        )
    }

    /// يتحقق من وجود مسار يطابق المقاطع المعطاة متتاليةً (مثل `&["core", "fmt"]` أو `&["Box", "leak"]`).
    pub fn contains_path(&self, segments: &[&str]) -> bool {
        any_in_file(
            &self.file,
            |ev| matches!(ev, AstEvent::Path(path) if path_ends_with(path, segments)),
        )
    }

    /// يتحقق من وجود جملة `use` تبدأ أو تطابق المقاطع المعطاة (مثل `&["crate", "render_metric"]`).
    pub fn has_use_path(&self, segments: &[&str]) -> bool {
        if segments.is_empty() {
            return false;
        }
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemUse(node) = ev else {
                return false;
            };
            let mut current = Vec::new();
            walk_use_tree_prefix(&node.tree, segments, &mut current)
        })
    }

    /// يتحقق من وجود بادئة مسار متتالية (مثل `&["core", "fmt"]`) داخل شجرة `use`
    /// (`Path`, `Group`, `Name`, `Rename`, `Glob`) أو في بداية أي مسار `syn::Path`.
    pub fn contains_use_or_path_prefix(&self, prefix: &[&str]) -> bool {
        if prefix.is_empty() {
            return false;
        }
        any_in_file(&self.file, |ev| match ev {
            AstEvent::Path(node) => path_starts_with(node, prefix),
            AstEvent::ItemUse(node) => {
                let mut current = Vec::new();
                walk_use_tree_prefix(&node.tree, prefix, &mut current)
            }
            _ => false,
        })
    }

    /// يتحقق من وجود تعبير استدعاء دالة أو أسلوب حقيقي باسم `callee`.
    pub fn contains_call(&self, callee: &str) -> bool {
        self.count_calls(callee) > 0
    }

    /// يحسب عدد استدعاءات الدالة أو الأسلوب `callee` في شيفرة الإنتاج.
    pub fn count_calls(&self, callee: &str) -> usize {
        let mut counter = CallCounter { callee, count: 0 };
        counter.visit_file(&self.file);
        counter.count
    }

    /// يتحقق من وجود تعبير `match` يحتوي ذراعًا شاملة (`_`) أو ربطًا عامًا.
    pub fn has_wildcard_match_arm(&self) -> bool {
        any_in_file(
            &self.file,
            |ev| matches!(ev, AstEvent::ExprMatch(node) if node.arms.iter().any(|arm| pat_is_wildcard(&arm.pat))),
        )
    }

    /// يتحقق من وجود تعبير `match` يفحص المعرّف `ident`.
    pub fn has_match_on_ident(&self, ident: &str) -> bool {
        any_in_file(
            &self.file,
            |ev| matches!(ev, AstEvent::ExprMatch(node) if expr_contains_ident(&node.expr, ident)),
        )
    }

    /// يتحقق من وجود مسار متغير تعداد `Enum::Variant` في تعبير أو نمط.
    pub fn contains_variant_path(&self, enum_name: &str, variant_name: &str) -> bool {
        self.contains_path(&[enum_name, variant_name])
    }

    /// يتحقق من وجود سلسلة نصية حرفية تساوي `expected` بالضبط.
    pub fn has_string_literal(&self, expected: &str) -> bool {
        any_in_file(&self.file, |ev| match ev {
            AstEvent::LitStr(node) => node.value() == expected,
            AstEvent::Macro(node) => tokens_contain_lit_str(node.tokens.clone(), expected),
            _ => false,
        })
    }

    /// يتحقق من وجود سلسلة بايتات حرفية `b"..."` تساوي `expected`.
    pub fn has_byte_string_literal(&self, expected: &[u8]) -> bool {
        any_in_file(&self.file, |ev| match ev {
            AstEvent::LitByteStr(node) => node.value() == expected,
            AstEvent::Macro(node) => tokens_contain_lit_byte_str(node.tokens.clone(), expected),
            _ => false,
        })
    }

    /// يتحقق من وجود عنصر `static` أو مدة صلاحية `'static`.
    pub fn has_static_or_static_lifetime(&self) -> bool {
        any_in_file(&self.file, |ev| match ev {
            AstEvent::ItemStatic => true,
            AstEvent::Lifetime(lt) => lt.ident == "static",
            _ => false,
        })
    }

    /// يتحقق من التزام التطبيق الذاتي للنوع `type_name` بقواعد **Strict Provenance**:
    /// يرفض `as usize` / `as isize` / `as *const` / `as *mut` و`expose_provenance` / `with_exposed_provenance`
    /// ويُلزم باستخدام `addr` و(`with_addr` أو `map_addr`).
    pub fn assert_strict_provenance(&self, type_name: &str) {
        let impls = self.inherent_impls(type_name);
        assert!(
            !impls.is_empty(),
            "يجب أن يبقى التطبيق الذاتي `impl {type_name}` معرّفًا في الشيفرة الإنتاجية"
        );

        let forbidden = [
            ("as usize", impls.iter().any(|i| i.has_as_cast_to("usize"))),
            ("as isize", impls.iter().any(|i| i.has_as_cast_to("isize"))),
            (
                "as *const",
                impls.iter().any(|i| i.has_as_cast_to("*const")),
            ),
            ("as *mut", impls.iter().any(|i| i.has_as_cast_to("*mut"))),
            (
                "expose_provenance",
                impls.iter().any(|i| i.contains_ident("expose_provenance")),
            ),
            (
                "with_exposed_provenance",
                impls
                    .iter()
                    .any(|i| i.contains_ident("with_exposed_provenance")),
            ),
        ];

        for (token, found) in forbidden {
            assert!(
                !found,
                "يُحظر استخدام `{token}` داخل `impl {type_name}`؛ التزم بواجهات Strict Provenance (`addr` و `with_addr` أو `map_addr`)"
            );
        }

        assert!(
            impls.iter().any(|i| i.contains_call("addr")),
            "يجب أن يستخدم `impl {type_name}` واجهة Strict Provenance `addr()` لاستخراج العنوان دون كشف Provenance"
        );
        assert!(
            impls
                .iter()
                .any(|i| i.contains_call("with_addr") || i.contains_call("map_addr")),
            "يجب أن يستخدم `impl {type_name}` واجهة Strict Provenance `with_addr` أو `map_addr` لتعديل العنوان مع حفظ Provenance"
        );
    }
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

    /// يتحقق من وجود تحويل `as <target>` (`usize`, `isize`, `*const`, `*mut`).
    pub fn has_as_cast_to(&self, target: &str) -> bool {
        any_in_impl(self.item, |ev| {
            let AstEvent::ExprCast(node) = ev else {
                return false;
            };
            match (target, node.ty.as_ref()) {
                ("*const", Type::Ptr(p)) => p.const_token.is_some(),
                ("*mut", Type::Ptr(p)) => p.mutability.is_some(),
                (name, Type::Path(tp)) => tp.path.is_ident(name),
                _ => false,
            }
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
        let mut counter = CallCounter { callee, count: 0 };
        counter.visit_item_impl(self.item);
        counter.count > 0
    }
}

impl<'a> FnBody<'a> {
    /// يعيد كتلة الـ AST الداخلية.
    pub fn block(&self) -> &'a Block {
        self.block
    }

    /// يعيد توقيع الدالة إن وُجد.
    pub fn sig(&self) -> Option<&'a Signature> {
        self.sig
    }

    /// يعيد ما إذا كانت الدالة معرّفة بـ `pub`.
    pub fn is_pub(&self) -> bool {
        matches!(self.vis, Some(Visibility::Public(_)))
    }

    /// يعيد ما إذا كانت الدالة معرّفة بـ `extern "<abi>"`.
    pub fn has_extern_abi(&self, abi: &str) -> bool {
        self.sig
            .and_then(|s| s.abi.as_ref())
            .and_then(|a| a.name.as_ref())
            .is_some_and(|lit| lit.value() == abi)
    }

    /// يعيد ما إذا كانت الدالة معرّفة بـ `unsafe fn`.
    pub fn is_unsafe_fn(&self) -> bool {
        self.sig.is_some_and(|s| s.unsafety.is_some())
    }

    /// يعيد أسماء المعاملات المسماة للدالة (باستثناء `self` و`_`).
    pub fn param_names(&self) -> Vec<String> {
        let Some(sig) = self.sig else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for input in &sig.inputs {
            if let FnArg::Typed(pat_ty) = input {
                collect_pat_idents(&pat_ty.pat, &mut out);
            }
        }
        out
    }

    /// يتحقق من وجود معامل للدالة بنوع مملوك `Type::Path` يطابق `type_name`
    /// (وليس مرجعًا مثل `&T` أو `&mut T` أو `&'a T`).
    pub fn param_is_owned_type(&self, type_name: &str) -> bool {
        let Some(sig) = self.sig else {
            return false;
        };
        sig.inputs.iter().any(|input| {
            let FnArg::Typed(pat_ty) = input else {
                return false;
            };
            let ty = unwrap_transparent_type(&pat_ty.ty);
            matches!(
                ty,
                Type::Path(tp) if tp.path.segments.last().is_some_and(|s| s.ident == type_name)
            )
        })
    }

    /// يتحقق من وجود معامل للدالة يأخذ مرجعًا `Type::Reference` يستهدف `type_name`
    /// بغضّ النظر عن قابلية التعديل أو مدد الحياة أو التغليف (`&T`, `&mut T`, `&'a mut T`, `Option<&mut T>`, ...).
    pub fn has_reference_param_to(&self, type_name: &str) -> bool {
        let Some(sig) = self.sig else {
            return false;
        };
        sig.inputs.iter().any(|input| {
            let FnArg::Typed(pat_ty) = input else {
                return false;
            };
            type_contains_reference_to(&pat_ty.ty, type_name, false)
        })
    }

    /// يعيد النص المرمَّز للتوقيع مضغوط المسافات (للمطابقة الدقيقة عند الحاجة).
    pub fn sig_compact(&self) -> String {
        self.sig
            .map_or_else(String::new, |s| strip_ws(&s.to_token_stream().to_string()))
    }

    /// يعيد النص المرمَّز لجسم الدالة مضغوط المسافات (دون تعليقات وبتمثيل `quote` القياسي).
    pub fn body_compact(&self) -> String {
        strip_ws(&self.block.to_token_stream().to_string())
    }

    /// يتحقق من وجود سمة محددة مباشرةً فوق تعريف الدالة (مثل `#[forbid(unsafe_code)]` أو `#[must_use]`).
    pub fn has_attr(&self, expected_attr: &str) -> bool {
        let expected = strip_ws(expected_attr);
        self.attrs
            .iter()
            .any(|attr| strip_ws(&attr.to_token_stream().to_string()) == expected)
    }

    /// يتحقق من وجود سمة باسم المسار `attr_name` مباشرةً فوق الدالة
    /// (يقبل `#[must_use]` و`#[must_use = "..."]` وغيرها).
    pub fn has_attr_path(&self, attr_name: &str) -> bool {
        self.attrs
            .iter()
            .any(|attr| attr.path().is_ident(attr_name))
    }

    /// مرادف توافقي لـ [`Self::has_attr_path`].
    pub fn has_attr_ident(&self, attr_name: &str) -> bool {
        self.has_attr_path(attr_name)
    }

    /// يتحقق من وجود سمة Rust 2024 `#[unsafe(<name>)]` أو `#[unsafe(<name> = "<value>")]`
    /// مباشرةً فوق تعريف هذه الدالة.
    pub fn has_unsafe_attr(&self, attr_name: &str, expected_value: Option<&str>) -> bool {
        self.attrs
            .iter()
            .any(|attr| attr_matches_unsafe(attr, attr_name, expected_value))
    }

    /// يتحقق من وجود معرّف داخل التوقيع (وليس الجسم).
    pub fn sig_contains_ident(&self, ident: &str) -> bool {
        let Some(sig) = self.sig else {
            return false;
        };
        any_in_signature(sig, |ev| matches!(ev, AstEvent::Ident(id) if id == ident))
    }

    /// يتحقق من وجود قيد عالي الرتبة (HRTB) مثل `for<'r> FromRow<'r>` في توقيع الدالة.
    pub fn has_hrtb_trait_bound(&self, trait_name: &str) -> bool {
        let Some(sig) = self.sig else {
            return false;
        };
        any_in_signature(sig, |ev| {
            let AstEvent::TypeParamBound(TypeParamBound::Trait(tb)) = ev else {
                return false;
            };
            tb.lifetimes.as_ref().is_some_and(|lt| {
                lt.lifetimes
                    .iter()
                    .any(|gp| matches!(gp, GenericParam::Lifetime(_)))
            }) && tb
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == trait_name)
        })
    }

    /// يتحقق بشكل مستقل عن الترتيب من وجود جميع قيود السمات المطلوبة (ومدة `'static` اختياريًا)
    /// على أحد معاملات النوع في التوقيع (سواء ضمن قائمة المعاملات العامة، أو جملة `where`، أو `impl Trait`).
    pub fn has_type_param_bounds(&self, required_traits: &[&str], require_static: bool) -> bool {
        let Some(sig) = self.sig else {
            return false;
        };

        let bounds_satisfy = |bounds: &[&TypeParamBound]| -> bool {
            let has_all_traits = required_traits.iter().all(|req| {
                bounds.iter().any(|b| match b {
                    TypeParamBound::Trait(tb) => {
                        tb.path.segments.last().is_some_and(|seg| seg.ident == req)
                    }
                    _ => false,
                })
            });
            let has_static = !require_static
                || bounds.iter().any(|b| match b {
                    TypeParamBound::Lifetime(lt) => lt.ident == "static",
                    _ => false,
                });
            has_all_traits && has_static
        };

        // 1) فحص كل معامل نوع عام (بدمج قيوده المضمَّنة وقيود `where` الخاصة به)
        for gp in &sig.generics.params {
            let GenericParam::Type(tp) = gp else {
                continue;
            };
            let mut combined: Vec<&TypeParamBound> = tp.bounds.iter().collect();
            if let Some(wc) = &sig.generics.where_clause {
                for pred in &wc.predicates {
                    if let WherePredicate::Type(pt) = pred
                        && let Type::Path(tp_path) = &pt.bounded_ty
                        && tp_path.qself.is_none()
                        && tp_path.path.is_ident(&tp.ident)
                    {
                        combined.extend(pt.bounds.iter());
                    }
                }
            }
            if bounds_satisfy(&combined) {
                return true;
            }
        }

        // 2) فحص معاملات `impl Trait` (مباشرةً أو خلف `&` / `&mut` / أقواس)
        fn check_impl_trait_ty(
            ty: &Type,
            bounds_satisfy: &impl Fn(&[&TypeParamBound]) -> bool,
        ) -> bool {
            match ty {
                Type::ImplTrait(it) => {
                    let collected: Vec<&TypeParamBound> = it.bounds.iter().collect();
                    bounds_satisfy(&collected)
                }
                Type::Reference(r) => check_impl_trait_ty(&r.elem, bounds_satisfy),
                Type::Paren(p) => check_impl_trait_ty(&p.elem, bounds_satisfy),
                Type::Group(g) => check_impl_trait_ty(&g.elem, bounds_satisfy),
                _ => false,
            }
        }

        for arg in &sig.inputs {
            if let FnArg::Typed(pt) = arg
                && check_impl_trait_ty(&pt.ty, &bounds_satisfy)
            {
                return true;
            }
        }

        false
    }

    /// يتحقق من وجود معرّف مستقل داخل جسم الدالة.
    pub fn contains_ident(&self, ident: &str) -> bool {
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::Ident(id) if id == ident),
        )
    }

    /// يتحقق من وجود مسار يطابق المقاطع المعطاة داخل جسم الدالة.
    pub fn contains_path(&self, segments: &[&str]) -> bool {
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::Path(path) if path_ends_with(path, segments)),
        )
    }

    /// يتحقق من وجود تعبير استدعاء دالة أو أسلوب حقيقي داخل جسم الدالة.
    pub fn contains_call(&self, callee: &str) -> bool {
        self.count_calls(callee) > 0
    }

    /// يحسب عدد استدعاءات دالة أو أسلوب داخل جسم الدالة.
    pub fn count_calls(&self, callee: &str) -> usize {
        let mut counter = CallCounter { callee, count: 0 };
        counter.visit_block(self.block);
        counter.count
    }

    /// يتحقق من وجود استدعاء ماكرو باسم `macro_name` (مثل `assert_eq` أو `matches`).
    pub fn contains_macro_call(&self, macro_name: &str) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::Macro(node)
                    if node.path.segments.last().is_some_and(|seg| seg.ident == macro_name)
            )
        })
    }

    /// يتحقق من وجود أي حلقة (`for` أو `while` أو `loop`) داخل جسم الدالة.
    pub fn has_loop(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprForLoop | AstEvent::ExprWhile | AstEvent::ExprLoop
            )
        })
    }

    /// يتحقق من وجود أي تفرّع شرطي (`if` أو `match`) داخل جسم الدالة.
    pub fn has_branch(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(ev, AstEvent::ExprIf | AstEvent::ExprMatch(_))
        })
    }

    /// يتحقق من وجود فهرسة مصفوفة/شريحة (`Expr::Index`) أو حلقة (`for`/`while`/`loop`)
    /// أو رابط منطقي قصير الدائرة (`&&` / `||`) داخل جسم الدالة.
    pub fn has_index_or_loop_or_bool_combinator(&self) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprIndex(_)
            | AstEvent::ExprForLoop
            | AstEvent::ExprWhile
            | AstEvent::ExprLoop => true,
            AstEvent::ExprBinary(node) => matches!(node.op, BinOp::And(_) | BinOp::Or(_)),
            _ => false,
        })
    }

    /// يتحقق من وجود أي كتلة `unsafe { ... }` داخل جسم الدالة.
    pub fn has_unsafe_block(&self) -> bool {
        any_in_block(self.block, |ev| matches!(ev, AstEvent::ExprUnsafe))
    }

    /// يتحقق من وجود خروج مبكر (`return` أو `break`) داخل أي حلقة (`for`/`while`/`loop`).
    pub fn has_loop_early_exit(&self) -> bool {
        let mut finder = LoopEarlyExitFinder {
            loop_depth: 0,
            found: false,
        };
        finder.visit_block(self.block);
        finder.found
    }

    /// يتحقق من وجود تعبير `match` بذراع شاملة (`_`) أو ربط عام داخل جسم الدالة.
    pub fn has_wildcard_match_arm(&self) -> bool {
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::ExprMatch(node) if node.arms.iter().any(|arm| pat_is_wildcard(&arm.pat))),
        )
    }

    /// يتحقق من وجود تعبير `match` يفحص المعرّف `ident` داخل جسم الدالة.
    pub fn has_match_on_ident(&self, ident: &str) -> bool {
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::ExprMatch(node) if expr_contains_ident(&node.expr, ident)),
        )
    }

    /// يتحقق من وجود مقارنة `==` أو `!=` مباشرة على المعرّف `ident` (مع استثناء `.len()`).
    pub fn has_equality_on_ident(&self, ident: &str, allow_field_access: bool) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprBinary(node)
                    if matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_))
                        && (expr_targets_ident(&node.left, ident, allow_field_access)
                            || expr_targets_ident(&node.right, ident, allow_field_access))
            )
        })
    }

    /// يتحقق من وجود استدعاء قصير الدائرة (`.eq`, `.all`, `.any`, `PartialEq::eq`) يمسّ `ident`.
    pub fn has_short_circuit_method_on_ident(&self, ident: &str, allow_field_access: bool) -> bool {
        let idents = [ident];
        any_in_block(self.block, |ev| {
            event_is_short_circuit_method(ev, &idents, allow_field_access, &[], &[])
        })
    }

    /// يتحقق من وجود مقارنة `==` أو `!=` مباشرة على ناتج استدعاء الدالة `callee` (باستثناء `.len()`).
    pub fn has_equality_on_call(&self, callee: &str) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprBinary(node)
                    if matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_))
                        && (expr_targets_call(&node.left, callee)
                            || expr_targets_call(&node.right, callee))
            )
        })
    }

    /// يتحقق من وجود أي مقارنة قصيرة الدائرة (`==`/`!=`/`.eq`/`.all`/`.any`/`PartialEq::eq`)
    /// على مصادر سرية (استدعاءات مثل `compute_educational_gateway_tag` أو حقول مثل `expected_pkce_digest`)
    /// أو على المتغيّرات المحلية المربوطة بها لاحقًا في النطاقات المتداخلة (`Block`, `if`, `else`,
    /// `match`, `loop`, `while`, `for`) بما في ذلك تفكيك الأنماط (Tuple/Struct/Slice/Reference/Or)،
    /// دون الإنذار الكاذب على المتغيّرات السابقة للإعلان أو حقول البنى مثل `rec.tag`.
    pub fn has_short_circuit_on_secret_bindings(
        &self,
        source_calls: &[&str],
        source_fields: &[&str],
        safe_ct_calls: &[&str],
    ) -> bool {
        let mut secret_locals = Vec::new();
        block_has_short_circuit_on_secrets(
            self.block,
            &mut secret_locals,
            source_calls,
            source_fields,
            safe_ct_calls,
        )
    }

    /// يتحقق من وجود معامل بتّي ثنائي (`^`, `|`, `&`, `<<`, `>>`, `^=`, `|=`, `&=`)
    /// دون الخلط بين `&` البتّي الثنائي وبين المراجع الأحادية `&x` أو المعامل المنطقي `&&`.
    pub fn has_bitwise_op(&self, op: &str) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprBinary(node) = ev else {
                return false;
            };
            matches!(
                (op, &node.op),
                ("^", BinOp::BitXor(_))
                    | ("|", BinOp::BitOr(_))
                    | ("&", BinOp::BitAnd(_))
                    | ("<<", BinOp::Shl(_))
                    | (">>", BinOp::Shr(_))
                    | ("^=", BinOp::BitXorAssign(_))
                    | ("|=", BinOp::BitOrAssign(_))
                    | ("&=", BinOp::BitAndAssign(_))
            )
        })
    }

    /// يتحقق من وجود فهرسة مباشرة غير مقنَّعة `slice_ident[index_ident]`.
    pub fn has_direct_index(&self, slice_ident: &str, index_ident: &str) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprIndex(node)
                    if expr_is_plain_ident(&node.expr, slice_ident)
                        && expr_is_plain_ident(&node.index, index_ident)
            )
        })
    }

    /// يتحقق من وجود استدعاء لمسار (مثل `&["SecretBuf", "new"]`) يمرّر المعرّف `arg_ident` ضمن وسائطه.
    pub fn has_call_with_arg_ident(&self, path_segments: &[&str], arg_ident: &str) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprCall(node) = ev else {
                return false;
            };
            if let Expr::Path(ep) = node.func.as_ref()
                && path_ends_with(&ep.path, path_segments)
            {
                return node
                    .args
                    .iter()
                    .any(|arg| expr_contains_ident(arg, arg_ident));
            }
            false
        })
    }

    /// يتحقق من وجود تعبير `&raw mut ...` (ميزة Rust 2024).
    pub fn has_raw_ref_mut(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprRawAddr(node)
                    if matches!(node.mutability, syn::PointerMutability::Mut(_))
            )
        })
    }

    /// يتحقق من وجود تعبير `&raw const ...` (ميزة Rust 2024).
    pub fn has_raw_ref_const(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprRawAddr(node)
                    if matches!(node.mutability, syn::PointerMutability::Const(_))
            )
        })
    }

    /// يتحقق من وجود استدعاء لمسار أو أسلوب `callee` بوسائط مطابقة بالضبط لأسماء المعرّفات `arg_idents`.
    pub fn has_call_with_exact_ident_args(&self, callee: &str, arg_idents: &[&str]) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprCall(node) => {
                matches!(
                    node.func.as_ref(),
                    Expr::Path(ep) if ep.path.segments.last().is_some_and(|seg| seg.ident == callee)
                ) && node.args.len() == arg_idents.len()
                    && node
                        .args
                        .iter()
                        .zip(arg_idents.iter())
                        .all(|(arg, expected)| expr_is_plain_ident(arg, expected))
            }
            AstEvent::ExprMethodCall(node) => {
                node.method == callee
                    && node.args.len() == arg_idents.len()
                    && node
                        .args
                        .iter()
                        .zip(arg_idents.iter())
                        .all(|(arg, expected)| expr_is_plain_ident(arg, expected))
            }
            _ => false,
        })
    }

    /// يتحقق من استخدام أو إنشاء نوع مُعمَّم `outer<inner>` (سواءً بتعليق نوع مثل `let t: Ticket<LocalOnly>`
    /// أو عبر turbofish مثل `Ticket::<LocalOnly>::new(...)` أو داخل استدعاءات الماكرو) ضمن جسم الدالة.
    pub fn has_generic_type_usage(&self, outer: &str, inner: &str) -> bool {
        let mut finder = GenericTypeUsageFinder {
            outer,
            inner,
            found: false,
        };
        finder.visit_block(self.block);
        finder.found
    }

    /// يتحقق من وجود استدعاء للدالة `callee` يرتبط بالنوع المُعمَّم `outer<inner>` (إما عبر وسيط نوع
    /// turbofish مثل `size_of::<Ticket<LocalOnly>>()` أو بتمرير تعبير أو متغيّر محلي مربوط بـ `outer<inner>`
    /// مثل `let t: Ticket<LocalOnly> = ...; assert_send(&t)` أو `let t = Ticket::<LocalOnly>::new(...); assert_send(&t)`).
    pub fn has_call_with_generic_type_arg(&self, callee: &str, outer: &str, inner: &str) -> bool {
        let mut finder = GenericCallFinder {
            callee,
            outer,
            inner,
            bound_locals: Vec::new(),
            found: false,
        };
        finder.visit_block(self.block);
        finder.found
    }
}

// ============================================================================
// المشّاء الموحّد قصير الدائرة (`AstWalker`) لأحداث الـ AST عديمة الحالة
// ============================================================================

enum AstEvent<'ast> {
    Attribute(&'ast Attribute),
    ItemStruct(&'ast ItemStruct),
    ItemTrait(&'ast ItemTrait),
    ItemImpl(&'ast ItemImpl),
    ItemFn(&'ast ItemFn),
    ItemForeignMod(&'ast ItemForeignMod),
    ItemMacro(&'ast ItemMacro),
    ItemStatic,
    ItemUse(&'ast ItemUse),
    Ident(&'ast proc_macro2::Ident),
    Path(&'ast Path),
    Macro(&'ast Macro),
    ExprForLoop,
    ExprWhile,
    ExprLoop,
    ExprIf,
    ExprMatch(&'ast ExprMatch),
    ExprUnsafe,
    ExprCast(&'ast ExprCast),
    ExprBinary(&'ast ExprBinary),
    ExprIndex(&'ast ExprIndex),
    ExprCall(&'ast ExprCall),
    ExprMethodCall(&'ast ExprMethodCall),
    ExprRawAddr(&'ast ExprRawAddr),
    LitStr(&'ast syn::LitStr),
    LitByteStr(&'ast syn::LitByteStr),
    Lifetime(&'ast Lifetime),
    TypeParamBound(&'ast TypeParamBound),
}

struct AstWalker<F> {
    matched: bool,
    predicate: F,
}

impl<F> AstWalker<F> {
    fn new(predicate: F) -> Self {
        Self {
            matched: false,
            predicate,
        }
    }

    #[inline]
    fn check<'ast>(&mut self, event: AstEvent<'ast>) -> bool
    where
        F: FnMut(AstEvent<'_>) -> bool,
    {
        if !self.matched && (self.predicate)(event) {
            self.matched = true;
        }
        self.matched
    }
}

impl<'ast, F> Visit<'ast> for AstWalker<F>
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    fn visit_attribute(&mut self, node: &'ast Attribute) {
        if self.matched || self.check(AstEvent::Attribute(node)) {
            return;
        }
        visit::visit_attribute(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if self.matched || self.check(AstEvent::ItemStruct(node)) {
            return;
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if self.matched || self.check(AstEvent::ItemTrait(node)) {
            return;
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if self.matched || self.check(AstEvent::ItemImpl(node)) {
            return;
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if self.matched || self.check(AstEvent::ItemFn(node)) {
            return;
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast ItemForeignMod) {
        if self.matched || self.check(AstEvent::ItemForeignMod(node)) {
            return;
        }
        visit::visit_item_foreign_mod(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        if self.matched || self.check(AstEvent::ItemMacro(node)) {
            return;
        }
        visit::visit_item_macro(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if self.matched || self.check(AstEvent::ItemStatic) {
            return;
        }
        visit::visit_item_static(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if self.matched || self.check(AstEvent::ItemUse(node)) {
            return;
        }
        visit::visit_item_use(self, node);
    }

    fn visit_ident(&mut self, node: &'ast proc_macro2::Ident) {
        let _ = self.check(AstEvent::Ident(node));
    }

    fn visit_path(&mut self, node: &'ast Path) {
        if self.matched || self.check(AstEvent::Path(node)) {
            return;
        }
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if self.matched || self.check(AstEvent::Macro(node)) {
            return;
        }
        visit::visit_macro(self, node);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        if self.matched || self.check(AstEvent::ExprForLoop) {
            return;
        }
        visit::visit_expr_for_loop(self, node);
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        if self.matched || self.check(AstEvent::ExprWhile) {
            return;
        }
        visit::visit_expr_while(self, node);
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        if self.matched || self.check(AstEvent::ExprLoop) {
            return;
        }
        visit::visit_expr_loop(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        if self.matched || self.check(AstEvent::ExprIf) {
            return;
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        if self.matched || self.check(AstEvent::ExprMatch(node)) {
            return;
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        if self.matched || self.check(AstEvent::ExprUnsafe) {
            return;
        }
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_expr_cast(&mut self, node: &'ast ExprCast) {
        if self.matched || self.check(AstEvent::ExprCast(node)) {
            return;
        }
        visit::visit_expr_cast(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        if self.matched || self.check(AstEvent::ExprBinary(node)) {
            return;
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_index(&mut self, node: &'ast ExprIndex) {
        if self.matched || self.check(AstEvent::ExprIndex(node)) {
            return;
        }
        visit::visit_expr_index(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if self.matched || self.check(AstEvent::ExprCall(node)) {
            return;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if self.matched || self.check(AstEvent::ExprMethodCall(node)) {
            return;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_raw_addr(&mut self, node: &'ast ExprRawAddr) {
        if self.matched || self.check(AstEvent::ExprRawAddr(node)) {
            return;
        }
        visit::visit_expr_raw_addr(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        let _ = self.check(AstEvent::LitStr(node));
    }

    fn visit_lit_byte_str(&mut self, node: &'ast syn::LitByteStr) {
        let _ = self.check(AstEvent::LitByteStr(node));
    }

    fn visit_lifetime(&mut self, node: &'ast Lifetime) {
        let _ = self.check(AstEvent::Lifetime(node));
    }

    fn visit_type_param_bound(&mut self, node: &'ast TypeParamBound) {
        if self.matched || self.check(AstEvent::TypeParamBound(node)) {
            return;
        }
        visit::visit_type_param_bound(self, node);
    }
}

fn any_in_file<F>(file: &File, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_file(file);
    walker.matched
}

fn any_in_block<F>(block: &Block, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_block(block);
    walker.matched
}

fn any_in_impl<F>(item: &ItemImpl, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_item_impl(item);
    walker.matched
}

fn any_in_signature<F>(sig: &Signature, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_signature(sig);
    walker.matched
}

fn any_in_type<F>(ty: &Type, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_type(ty);
    walker.matched
}

fn any_in_expr<F>(expr: &Expr, predicate: F) -> bool
where
    F: FnMut(AstEvent<'_>) -> bool,
{
    let mut walker = AstWalker::new(predicate);
    walker.visit_expr(expr);
    walker.matched
}

fn expr_contains_ident(expr: &Expr, ident: &str) -> bool {
    any_in_expr(expr, |ev| matches!(ev, AstEvent::Ident(id) if id == ident))
}

// ============================================================================
// أدوات مساعدة داخلية لتجريد #[cfg(test)] والمطابقة على الـ AST والرموز
// ============================================================================

fn strip_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn is_cfg_test_attr(attr: &Attribute) -> bool {
    if !attr.path().is_ident("cfg") {
        return false;
    }
    let Meta::List(list) = &attr.meta else {
        return false;
    };
    let Ok(nested) = list.parse_args::<Meta>() else {
        return false;
    };
    meta_is_cfg_test(&nested)
}

fn meta_is_cfg_test(meta: &Meta) -> bool {
    match meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::List(list) if list.path.is_ident("all") => {
            let mut found = false;
            let _ = list.parse_nested_meta(|nested| {
                if nested.path.is_ident("test") {
                    found = true;
                }
                Ok(())
            });
            found
        }
        _ => false,
    }
}

fn has_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(is_cfg_test_attr)
}

fn strip_cfg_test_from_items(items: &mut Vec<Item>) {
    items.retain(|item| !item_has_cfg_test(item));
    for item in items.iter_mut() {
        match item {
            Item::Mod(m) => {
                if let Some((_, sub_items)) = &mut m.content {
                    strip_cfg_test_from_items(sub_items);
                }
            }
            Item::Impl(imp) => {
                imp.items.retain(|ii| !impl_item_has_cfg_test(ii));
            }
            _ => {}
        }
    }
}

fn item_has_cfg_test(item: &Item) -> bool {
    match item {
        Item::Const(i) => has_cfg_test(&i.attrs),
        Item::Enum(i) => has_cfg_test(&i.attrs),
        Item::ExternCrate(i) => has_cfg_test(&i.attrs),
        Item::Fn(i) => has_cfg_test(&i.attrs),
        Item::ForeignMod(i) => has_cfg_test(&i.attrs),
        Item::Impl(i) => has_cfg_test(&i.attrs),
        Item::Macro(i) => has_cfg_test(&i.attrs),
        Item::Mod(i) => has_cfg_test(&i.attrs),
        Item::Static(i) => has_cfg_test(&i.attrs),
        Item::Struct(i) => has_cfg_test(&i.attrs),
        Item::Trait(i) => has_cfg_test(&i.attrs),
        Item::TraitAlias(i) => has_cfg_test(&i.attrs),
        Item::Type(i) => has_cfg_test(&i.attrs),
        Item::Union(i) => has_cfg_test(&i.attrs),
        Item::Use(i) => has_cfg_test(&i.attrs),
        _ => false,
    }
}

fn impl_item_has_cfg_test(item: &ImplItem) -> bool {
    match item {
        ImplItem::Const(i) => has_cfg_test(&i.attrs),
        ImplItem::Fn(i) => has_cfg_test(&i.attrs),
        ImplItem::Type(i) => has_cfg_test(&i.attrs),
        ImplItem::Macro(i) => has_cfg_test(&i.attrs),
        _ => false,
    }
}

fn unwrap_transparent_type(mut ty: &Type) -> &Type {
    loop {
        match ty {
            Type::Group(g) => ty = &g.elem,
            Type::Paren(p) => ty = &p.elem,
            _ => return ty,
        }
    }
}

fn type_contains_reference_to(ty: &Type, type_name: &str, inside_ref: bool) -> bool {
    match ty {
        Type::Group(g) => type_contains_reference_to(&g.elem, type_name, inside_ref),
        Type::Paren(p) => type_contains_reference_to(&p.elem, type_name, inside_ref),
        Type::Reference(tr) => type_contains_reference_to(&tr.elem, type_name, true),
        Type::Path(tp) => {
            if inside_ref
                && tp
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| seg.ident == type_name)
            {
                return true;
            }
            tp.path.segments.iter().any(|seg| {
                if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                    ab.args.iter().any(|arg| {
                        matches!(arg, GenericArgument::Type(inner) if type_contains_reference_to(inner, type_name, inside_ref))
                    })
                } else {
                    false
                }
            })
        }
        Type::Tuple(tt) => tt
            .elems
            .iter()
            .any(|elem| type_contains_reference_to(elem, type_name, inside_ref)),
        Type::Slice(ts) => type_contains_reference_to(&ts.elem, type_name, inside_ref),
        Type::Array(ta) => type_contains_reference_to(&ta.elem, type_name, inside_ref),
        Type::Ptr(tp) => type_contains_reference_to(&tp.elem, type_name, inside_ref),
        _ => false,
    }
}

fn type_root_ident(ty: &Type) -> Option<String> {
    if let Type::Path(tp) = unwrap_transparent_type(ty) {
        tp.path.segments.last().map(|seg| seg.ident.to_string())
    } else {
        None
    }
}

/// يستخرج جميع المعرّفات المربوطة في نمط `syn::Pat` بشكل عودي
/// (يشمل Tuple وTupleStruct وStruct وSlice وReference وType وParen وOr).
fn collect_pat_idents(pat: &Pat, out: &mut Vec<String>) {
    match pat {
        Pat::Ident(pi) => {
            let s = pi.ident.to_string();
            if s != "_" && !out.contains(&s) {
                out.push(s);
            }
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_idents(sub, out);
            }
        }
        Pat::Type(pt) => collect_pat_idents(&pt.pat, out),
        Pat::Reference(pr) => collect_pat_idents(&pr.pat, out),
        Pat::Paren(pp) => collect_pat_idents(&pp.pat, out),
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                collect_pat_idents(elem, out);
            }
        }
        Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                collect_pat_idents(elem, out);
            }
        }
        Pat::Struct(ps) => {
            for field in &ps.fields {
                collect_pat_idents(&field.pat, out);
            }
        }
        Pat::Slice(ps) => {
            for elem in &ps.elems {
                collect_pat_idents(elem, out);
            }
        }
        Pat::Or(po) => {
            for case in &po.cases {
                collect_pat_idents(case, out);
            }
        }
        _ => {}
    }
}

fn path_ends_with(path: &Path, segments: &[&str]) -> bool {
    if segments.is_empty() || path.segments.len() < segments.len() {
        return false;
    }
    let start = path.segments.len() - segments.len();
    path.segments
        .iter()
        .skip(start)
        .zip(segments.iter())
        .all(|(seg, expected)| seg.ident == expected)
}

fn path_starts_with(path: &Path, prefix: &[&str]) -> bool {
    if prefix.is_empty() || path.segments.len() < prefix.len() {
        return false;
    }
    path.segments
        .iter()
        .zip(prefix.iter())
        .all(|(seg, expected)| seg.ident == expected)
}

fn attr_matches_unsafe(attr: &Attribute, attr_name: &str, expected_value: Option<&str>) -> bool {
    if !attr.path().is_ident("unsafe") {
        return false;
    }
    let Meta::List(list) = &attr.meta else {
        return false;
    };
    let Ok(inner) = list.parse_args::<Meta>() else {
        return false;
    };
    match (&inner, expected_value) {
        (Meta::Path(p), None) => p.is_ident(attr_name),
        (Meta::NameValue(nv), Some(expected)) => {
            nv.path.is_ident(attr_name)
                && matches!(
                    &nv.value,
                    Expr::Lit(ExprLit { lit: Lit::Str(s), .. }) if s.value() == expected
                )
        }
        _ => false,
    }
}

fn foreign_verbatim_is_safe_fn(ts: &TokenStream, fn_name: &str) -> bool {
    let parser = |input: syn::parse::ParseStream<'_>| -> syn::Result<bool> {
        let attrs = input.call(Attribute::parse_outer)?;
        if has_cfg_test(&attrs) {
            return Ok(false);
        }
        let _vis: Visibility = input.parse()?;
        let safe_kw: syn::Ident = input.parse()?;
        if safe_kw != "safe" {
            return Ok(false);
        }
        let sig: Signature = input.parse()?;
        let _semi: Token![;] = input.parse()?;
        if !input.is_empty() {
            return Ok(false);
        }
        Ok(sig.unsafety.is_none() && sig.ident == fn_name)
    };
    parser.parse2(ts.clone()).unwrap_or(false)
}

fn path_has_generic_type_arg(path: &Path, outer: &str, inner: &str) -> bool {
    path.segments.iter().any(|seg| {
        if seg.ident != outer {
            return false;
        }
        let PathArguments::AngleBracketed(ab) = &seg.arguments else {
            return false;
        };
        ab.args.iter().any(|arg| {
            matches!(
                arg,
                GenericArgument::Type(ty) if type_root_ident(ty).as_deref() == Some(inner)
            )
        })
    })
}

fn type_has_generic_type_arg(ty: &Type, outer: &str, inner: &str) -> bool {
    any_in_type(
        ty,
        |ev| matches!(ev, AstEvent::Path(p) if path_has_generic_type_arg(p, outer, inner)),
    )
}

fn expr_has_generic_type_arg(expr: &Expr, outer: &str, inner: &str) -> bool {
    let mut finder = GenericTypeUsageFinder {
        outer,
        inner,
        found: false,
    };
    finder.visit_expr(expr);
    finder.found
}

fn pat_has_generic_type_arg(pat: &Pat, outer: &str, inner: &str) -> bool {
    match pat {
        Pat::Type(pt) => type_has_generic_type_arg(&pt.ty, outer, inner),
        Pat::Paren(pp) => pat_has_generic_type_arg(&pp.pat, outer, inner),
        Pat::Reference(pr) => pat_has_generic_type_arg(&pr.pat, outer, inner),
        _ => false,
    }
}

struct GenericTypeUsageFinder<'a> {
    outer: &'a str,
    inner: &'a str,
    found: bool,
}

impl GenericTypeUsageFinder<'_> {
    fn visit_macro_tokens(&mut self, tokens: TokenStream) {
        if self.found || tokens.is_empty() {
            return;
        }
        if let Ok(exprs) = Punctuated::<Expr, Token![,]>::parse_terminated.parse2(tokens.clone()) {
            for expr in &exprs {
                self.visit_expr(expr);
                if self.found {
                    return;
                }
            }
            return;
        }
        if let Ok(stmts) = Block::parse_within.parse2(tokens) {
            for stmt in &stmts {
                self.visit_stmt(stmt);
                if self.found {
                    return;
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for GenericTypeUsageFinder<'_> {
    fn visit_path(&mut self, node: &'ast Path) {
        if self.found {
            return;
        }
        if path_has_generic_type_arg(node, self.outer, self.inner) {
            self.found = true;
            return;
        }
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if self.found {
            return;
        }
        self.visit_macro_tokens(node.tokens.clone());
        visit::visit_macro(self, node);
    }
}

struct GenericCallFinder<'a> {
    callee: &'a str,
    outer: &'a str,
    inner: &'a str,
    bound_locals: Vec<String>,
    found: bool,
}

impl GenericCallFinder<'_> {
    fn visit_macro_tokens(&mut self, tokens: TokenStream) {
        if self.found || tokens.is_empty() {
            return;
        }
        if let Ok(exprs) = Punctuated::<Expr, Token![,]>::parse_terminated.parse2(tokens.clone()) {
            for expr in &exprs {
                self.visit_expr(expr);
                if self.found {
                    return;
                }
            }
            return;
        }
        if let Ok(stmts) = Block::parse_within.parse2(tokens) {
            for stmt in &stmts {
                self.visit_stmt(stmt);
                if self.found {
                    return;
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for GenericCallFinder<'_> {
    fn visit_local(&mut self, node: &'ast Local) {
        if self.found {
            return;
        }
        if let Some(init) = &node.init {
            self.visit_expr(&init.expr);
            if self.found {
                return;
            }
            if let Some((_, diverge)) = &init.diverge {
                self.visit_expr(diverge);
                if self.found {
                    return;
                }
            }
        }
        let binds_generic = pat_has_generic_type_arg(&node.pat, self.outer, self.inner)
            || node
                .init
                .as_ref()
                .is_some_and(|init| expr_has_generic_type_arg(&init.expr, self.outer, self.inner));
        let mut names = Vec::new();
        collect_pat_idents(&node.pat, &mut names);
        for name in names {
            if binds_generic {
                if !self.bound_locals.contains(&name) {
                    self.bound_locals.push(name);
                }
            } else {
                self.bound_locals.retain(|existing| existing != &name);
            }
        }
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if self.found {
            return;
        }
        if let Expr::Path(ep) = node.func.as_ref()
            && let Some(last_seg) = ep.path.segments.last()
            && last_seg.ident == self.callee
        {
            let turbofish_match = matches!(
                &last_seg.arguments,
                PathArguments::AngleBracketed(ab)
                    if ab.args.iter().any(|arg| matches!(
                        arg,
                        GenericArgument::Type(ty) if type_has_generic_type_arg(ty, self.outer, self.inner)
                    ))
            );
            let arg_inline_match = node
                .args
                .iter()
                .any(|arg| expr_has_generic_type_arg(arg, self.outer, self.inner));
            let arg_local_match = node.args.iter().any(|arg| {
                self.bound_locals
                    .iter()
                    .any(|local| expr_is_plain_ident(arg, local))
            });
            if turbofish_match || arg_inline_match || arg_local_match {
                self.found = true;
                return;
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if self.found {
            return;
        }
        self.visit_macro_tokens(node.tokens.clone());
        visit::visit_macro(self, node);
    }
}

fn walk_use_tree_prefix<'ast>(
    tree: &'ast UseTree,
    prefix: &[&str],
    current: &mut Vec<&'ast proc_macro2::Ident>,
) -> bool {
    let matches_prefix = |segs: &[&proc_macro2::Ident]| {
        segs.len() >= prefix.len()
            && segs
                .iter()
                .zip(prefix.iter())
                .all(|(ident, expected)| *ident == expected)
    };

    match tree {
        UseTree::Path(p) => {
            current.push(&p.ident);
            let found = matches_prefix(current) || walk_use_tree_prefix(&p.tree, prefix, current);
            current.pop();
            found
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|item| walk_use_tree_prefix(item, prefix, current)),
        UseTree::Name(n) => {
            if n.ident == "self" {
                matches_prefix(current)
            } else {
                current.push(&n.ident);
                let found = matches_prefix(current);
                current.pop();
                found
            }
        }
        UseTree::Rename(r) => {
            if r.ident == "self" {
                matches_prefix(current)
            } else {
                current.push(&r.ident);
                let found = matches_prefix(current);
                current.pop();
                found
            }
        }
        UseTree::Glob(_) => matches_prefix(current),
    }
}

fn token_tree_matches_str(tt: &TokenTree, expected: &str) -> bool {
    match tt {
        TokenTree::Ident(id) => id == expected,
        TokenTree::Punct(p) => expected.len() == 1 && expected.as_bytes()[0] == p.as_char() as u8,
        TokenTree::Group(_) | TokenTree::Literal(_) => false,
    }
}

fn token_stream_contains_sequence(tokens: TokenStream, expected: &[&str]) -> bool {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    if !expected.is_empty() && trees.len() >= expected.len() {
        for window in trees.windows(expected.len()) {
            if window
                .iter()
                .zip(expected.iter())
                .all(|(tt, want)| token_tree_matches_str(tt, want))
            {
                return true;
            }
        }
    }
    for tt in trees {
        if let TokenTree::Group(group) = tt
            && token_stream_contains_sequence(group.stream(), expected)
        {
            return true;
        }
    }
    false
}

fn split_token_stream_on_separators(tokens: TokenStream) -> Vec<TokenStream> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    for tt in tokens {
        if matches!(&tt, TokenTree::Punct(p) if p.as_char() == ',' || p.as_char() == ';') {
            if !current.is_empty() {
                chunks.push(current.drain(..).collect());
            }
        } else {
            current.push(tt);
        }
    }
    if !current.is_empty() {
        chunks.push(current.into_iter().collect());
    }
    chunks
}

fn tokens_contain_lit_str(tokens: TokenStream, expected: &str) -> bool {
    for tt in tokens {
        match tt {
            TokenTree::Group(group) => {
                if tokens_contain_lit_str(group.stream(), expected) {
                    return true;
                }
            }
            TokenTree::Literal(lit) => {
                if let Ok(lit_str) =
                    syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(lit)))
                    && lit_str.value() == expected
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn tokens_contain_lit_byte_str(tokens: TokenStream, expected: &[u8]) -> bool {
    for tt in tokens {
        match tt {
            TokenTree::Group(group) => {
                if tokens_contain_lit_byte_str(group.stream(), expected) {
                    return true;
                }
            }
            TokenTree::Literal(lit) => {
                if let Ok(lit_bstr) =
                    syn::parse2::<syn::LitByteStr>(TokenStream::from(TokenTree::Literal(lit)))
                    && lit_bstr.value() == expected
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn pat_is_wildcard(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::Ident(pi) => {
            if let Some((_, sub)) = &pi.subpat {
                return pat_is_wildcard(sub);
            }
            let name = pi.ident.to_string();
            name.starts_with('_') || name.chars().next().is_some_and(char::is_lowercase)
        }
        Pat::Or(po) => po.cases.iter().any(pat_is_wildcard),
        Pat::Paren(pp) => pat_is_wildcard(&pp.pat),
        Pat::Reference(pr) => pat_is_wildcard(&pr.pat),
        Pat::Type(pt) => pat_is_wildcard(&pt.pat),
        _ => false,
    }
}

// ============================================================================
// الجامعات والزوّار ذوو الحالة المحدّدة (صفر نسخ لعقد الـ AST)
// ============================================================================

struct FnCollector<'q, 'ast> {
    target: &'q str,
    found: Vec<FnBody<'ast>>,
}

impl<'ast> Visit<'ast> for FnCollector<'_, 'ast> {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if node.sig.ident == self.target {
            self.found.push(FnBody {
                vis: Some(&node.vis),
                sig: Some(&node.sig),
                attrs: &node.attrs,
                block: &node.block,
            });
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if node.sig.ident == self.target {
            self.found.push(FnBody {
                vis: Some(&node.vis),
                sig: Some(&node.sig),
                attrs: &node.attrs,
                block: &node.block,
            });
        }
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        if node.sig.ident == self.target
            && let Some(block) = &node.default
        {
            self.found.push(FnBody {
                vis: None,
                sig: Some(&node.sig),
                attrs: &node.attrs,
                block,
            });
        }
        visit::visit_trait_item_fn(self, node);
    }
}

struct InherentImplCollector<'q, 'ast> {
    target: &'q str,
    found: Vec<ImplQuery<'ast>>,
}

impl<'ast> Visit<'ast> for InherentImplCollector<'_, 'ast> {
    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if node.trait_.is_none() && type_root_ident(&node.self_ty).as_deref() == Some(self.target) {
            self.found.push(ImplQuery { item: node });
        }
        visit::visit_item_impl(self, node);
    }
}

struct DropImplCollector<'q, 'ast> {
    target: Option<&'q str>,
    excluded: Option<&'q str>,
    found_body: Option<FnBody<'ast>>,
    found_other: bool,
}

impl<'ast> Visit<'ast> for DropImplCollector<'_, 'ast> {
    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if let Some((_, trait_path, _)) = &node.trait_
            && trait_path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "Drop")
            && let Some(self_name) = type_root_ident(&node.self_ty)
        {
            if let Some(target) = self.target
                && self_name == target
                && self.found_body.is_none()
            {
                for item in &node.items {
                    if let ImplItem::Fn(m) = item
                        && m.sig.ident == "drop"
                    {
                        self.found_body = Some(FnBody {
                            vis: Some(&m.vis),
                            sig: Some(&m.sig),
                            attrs: &m.attrs,
                            block: &m.block,
                        });
                        break;
                    }
                }
            }
            if let Some(excluded) = self.excluded
                && self_name != excluded
            {
                self.found_other = true;
            }
        }
        visit::visit_item_impl(self, node);
    }
}

struct CallCounter<'a> {
    callee: &'a str,
    count: usize,
}

impl CallCounter<'_> {
    fn visit_macro_tokens(&mut self, tokens: TokenStream) {
        if tokens.is_empty() {
            return;
        }
        if let Ok(exprs) = Punctuated::<Expr, Token![,]>::parse_terminated.parse2(tokens.clone()) {
            for expr in &exprs {
                self.visit_expr(expr);
            }
            return;
        }
        if let Ok(stmts) = Block::parse_within.parse2(tokens.clone()) {
            for stmt in &stmts {
                self.visit_stmt(stmt);
            }
            return;
        }
        let chunks = split_token_stream_on_separators(tokens.clone());
        if chunks.len() > 1 {
            for chunk in chunks {
                self.visit_macro_tokens(chunk);
            }
            return;
        }
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        for (idx, tt) in trees.iter().enumerate() {
            match tt {
                TokenTree::Ident(ident) if ident == self.callee => {
                    let preceded_by_fn = idx > 0
                        && matches!(&trees[idx - 1], TokenTree::Ident(prev) if prev == "fn");
                    let followed_by_parens = matches!(
                        trees.get(idx + 1),
                        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                    );
                    if !preceded_by_fn && followed_by_parens {
                        self.count += 1;
                    }
                }
                TokenTree::Group(group) => {
                    self.visit_macro_tokens(group.stream());
                }
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for CallCounter<'_> {
    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(ep) = node.func.as_ref()
            && ep
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == self.callee)
        {
            self.count += 1;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if node.method == self.callee {
            self.count += 1;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        self.visit_macro_tokens(node.tokens.clone());
        visit::visit_macro(self, node);
    }
}

struct LoopEarlyExitFinder {
    loop_depth: usize,
    found: bool,
}

impl<'ast> Visit<'ast> for LoopEarlyExitFinder {
    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        if self.found {
            return;
        }
        self.loop_depth += 1;
        visit::visit_expr_for_loop(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        if self.found {
            return;
        }
        self.loop_depth += 1;
        visit::visit_expr_while(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        if self.found {
            return;
        }
        self.loop_depth += 1;
        visit::visit_expr_loop(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        if self.loop_depth > 0 {
            self.found = true;
            return;
        }
        visit::visit_expr_return(self, node);
    }

    fn visit_expr_break(&mut self, node: &'ast syn::ExprBreak) {
        if self.loop_depth > 0 {
            self.found = true;
            return;
        }
        visit::visit_expr_break(self, node);
    }
}

// ============================================================================
// فحص المقارنات قصيرة الدائرة على المعرّفات والأسرار مع تتبّع النطاقات المتداخلة
// ============================================================================

fn unwrap_transparent_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(ExprReference { expr: inner, .. }) => expr = inner,
            Expr::Unary(ExprUnary {
                op: UnOp::Deref(_),
                expr: inner,
                ..
            }) => expr = inner,
            _ => return expr,
        }
    }
}

fn expr_is_plain_ident(expr: &Expr, ident: &str) -> bool {
    matches!(unwrap_transparent_expr(expr), Expr::Path(ExprPath { path, .. }) if path.is_ident(ident))
}

fn expr_is_len_call(expr: &Expr) -> bool {
    matches!(unwrap_transparent_expr(expr), Expr::MethodCall(mc) if mc.method == "len" && mc.args.is_empty())
}

fn expr_targets_ident(expr: &Expr, ident: &str, allow_field_access: bool) -> bool {
    let expr = unwrap_transparent_expr(expr);
    match expr {
        Expr::Path(ep) => ep.path.is_ident(ident),
        Expr::Field(ExprField { member, .. }) => {
            allow_field_access && matches!(member, Member::Named(id) if id == ident)
        }
        Expr::MethodCall(mc) => {
            if mc.method == "len" {
                false
            } else if matches!(
                mc.method.to_string().as_str(),
                "as_slice" | "as_bytes" | "as_ref"
            ) {
                expr_targets_ident(&mc.receiver, ident, allow_field_access)
            } else {
                false
            }
        }
        Expr::Index(ix) => expr_targets_ident(&ix.expr, ident, allow_field_access),
        _ => false,
    }
}

fn expr_targets_call(expr: &Expr, callee: &str) -> bool {
    let expr = unwrap_transparent_expr(expr);
    match expr {
        Expr::Call(ec) => {
            matches!(
                ec.func.as_ref(),
                Expr::Path(ep) if ep.path.segments.last().is_some_and(|seg| seg.ident == callee)
            )
        }
        Expr::MethodCall(mc) => {
            if mc.method == "len" {
                false
            } else if matches!(
                mc.method.to_string().as_str(),
                "as_slice" | "as_bytes" | "as_ref"
            ) {
                expr_targets_call(&mc.receiver, callee)
            } else {
                mc.method == callee
            }
        }
        Expr::Index(ix) => expr_targets_call(&ix.expr, callee),
        _ => false,
    }
}

fn expr_contains_any_call(expr: &Expr, callees: &[&str]) -> bool {
    for &callee in callees {
        let mut counter = CallCounter { callee, count: 0 };
        counter.visit_expr(expr);
        if counter.count > 0 {
            return true;
        }
    }
    false
}

struct SecretRefFinder<'a> {
    secret_locals: &'a [String],
    source_calls: &'a [&'a str],
    source_fields: &'a [&'a str],
    found: bool,
}

impl<'ast> Visit<'ast> for SecretRefFinder<'_> {
    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        if self.found {
            return;
        }
        if self
            .secret_locals
            .iter()
            .any(|local| node.path.is_ident(local))
        {
            self.found = true;
            return;
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast ExprField) {
        if self.found {
            return;
        }
        if let Member::Named(id) = &node.member
            && self.source_fields.iter().any(|&f| id == f)
        {
            self.found = true;
            return;
        }
        visit::visit_expr_field(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if self.found {
            return;
        }
        if let Expr::Path(ep) = node.func.as_ref()
            && ep
                .path
                .segments
                .last()
                .is_some_and(|seg| self.source_calls.iter().any(|&c| seg.ident == c))
        {
            self.found = true;
            return;
        }
        visit::visit_expr_call(self, node);
    }
}

fn expr_references_secret(
    expr: &Expr,
    secret_locals: &[String],
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    let mut finder = SecretRefFinder {
        secret_locals,
        source_calls,
        source_fields,
        found: false,
    };
    finder.visit_expr(expr);
    finder.found
}

fn event_is_short_circuit_method(
    ev: AstEvent<'_>,
    idents: &[&str],
    allow_field_access: bool,
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    let local_strings: Vec<String> = idents.iter().map(|s| (*s).to_string()).collect();
    let expr_matches = |expr: &Expr| -> bool {
        if expr_references_secret(expr, &local_strings, source_calls, source_fields) {
            return true;
        }
        if allow_field_access {
            for &ident in idents {
                if expr_targets_ident(expr, ident, true) {
                    return true;
                }
            }
        }
        false
    };

    match ev {
        AstEvent::ExprMethodCall(node) => {
            matches!(node.method.to_string().as_str(), "eq" | "all" | "any")
                && (expr_matches(&node.receiver) || node.args.iter().any(expr_matches))
        }
        AstEvent::ExprCall(node) => {
            let is_partial_eq = match node.func.as_ref() {
                Expr::Path(ep) => {
                    path_ends_with(&ep.path, &["PartialEq", "eq"])
                        || (ep.qself.is_some()
                            && ep.path.segments.last().is_some_and(|s| s.ident == "eq")
                            && ep.path.segments.iter().any(|s| s.ident == "PartialEq"))
                }
                _ => false,
            };
            is_partial_eq && node.args.iter().any(expr_matches)
        }
        _ => false,
    }
}

fn expr_is_secret_value(
    expr: &Expr,
    secret_locals: &[String],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    let rhs_uses_source = expr_references_secret(expr, secret_locals, source_calls, source_fields);
    let is_safe_ct_or_len = expr_contains_any_call(expr, safe_ct_calls) || expr_is_len_call(expr);
    rhs_uses_source && !is_safe_ct_or_len
}

fn update_secret_locals_for_pat(secret_locals: &mut Vec<String>, pat: &Pat, binds_secret: bool) {
    let mut names = Vec::new();
    collect_pat_idents(pat, &mut names);
    for name in names {
        if binds_secret {
            if !secret_locals.contains(&name) {
                secret_locals.push(name);
            }
        } else {
            secret_locals.retain(|existing| existing != &name);
        }
    }
}

fn expr_direct_short_circuit_on_secrets(
    expr: &Expr,
    secret_locals: &[String],
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    let idents: Vec<&str> = secret_locals.iter().map(String::as_str).collect();
    any_in_expr(expr, |ev| {
        if let AstEvent::ExprBinary(node) = ev
            && matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_))
        {
            let hits_local = secret_locals.iter().any(|local| {
                expr_targets_ident(&node.left, local, false)
                    || expr_targets_ident(&node.right, local, false)
            });
            let hits_field = source_fields.iter().any(|&field| {
                expr_targets_ident(&node.left, field, true)
                    || expr_targets_ident(&node.right, field, true)
            });
            let hits_call = source_calls.iter().any(|&callee| {
                expr_targets_call(&node.left, callee) || expr_targets_call(&node.right, callee)
            });
            if hits_local || hits_field || hits_call {
                return true;
            }
        }
        event_is_short_circuit_method(ev, &idents, false, source_calls, source_fields)
    })
}

fn block_has_short_circuit_on_secrets(
    block: &Block,
    secret_locals: &mut Vec<String>,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if expr_has_short_circuit_on_secrets_scoped(
                        &init.expr,
                        secret_locals,
                        source_calls,
                        source_fields,
                        safe_ct_calls,
                    ) {
                        return true;
                    }
                    if let Some((_, diverge)) = &init.diverge {
                        let mut diverge_scope = secret_locals.clone();
                        if expr_has_short_circuit_on_secrets_scoped(
                            diverge,
                            &mut diverge_scope,
                            source_calls,
                            source_fields,
                            safe_ct_calls,
                        ) {
                            return true;
                        }
                    }
                }
                let binds_secret = local.init.as_ref().is_some_and(|init| {
                    expr_is_secret_value(
                        &init.expr,
                        secret_locals,
                        source_calls,
                        source_fields,
                        safe_ct_calls,
                    )
                });
                update_secret_locals_for_pat(secret_locals, &local.pat, binds_secret);
            }
            Stmt::Expr(expr, _) => {
                if expr_has_short_circuit_on_secrets_scoped(
                    expr,
                    secret_locals,
                    source_calls,
                    source_fields,
                    safe_ct_calls,
                ) {
                    return true;
                }
            }
            Stmt::Macro(m) => {
                if let Ok(exprs) =
                    Punctuated::<Expr, Token![,]>::parse_terminated.parse2(m.mac.tokens.clone())
                {
                    for expr in &exprs {
                        if expr_has_short_circuit_on_secrets_scoped(
                            expr,
                            secret_locals,
                            source_calls,
                            source_fields,
                            safe_ct_calls,
                        ) {
                            return true;
                        }
                    }
                }
            }
            Stmt::Item(_) => {}
        }
    }
    false
}

fn collect_if_let_secret_bindings(
    cond: &Expr,
    scope: &mut Vec<String>,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) {
    match cond {
        Expr::Let(expr_let) => {
            let binds_secret = expr_is_secret_value(
                &expr_let.expr,
                scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
            update_secret_locals_for_pat(scope, &expr_let.pat, binds_secret);
        }
        Expr::Binary(bin) if matches!(bin.op, BinOp::And(_)) => {
            collect_if_let_secret_bindings(
                &bin.left,
                scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
            collect_if_let_secret_bindings(
                &bin.right,
                scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
        }
        Expr::Paren(p) => collect_if_let_secret_bindings(
            &p.expr,
            scope,
            source_calls,
            source_fields,
            safe_ct_calls,
        ),
        Expr::Group(g) => collect_if_let_secret_bindings(
            &g.expr,
            scope,
            source_calls,
            source_fields,
            safe_ct_calls,
        ),
        _ => {}
    }
}

fn expr_has_short_circuit_on_secrets_scoped(
    expr: &Expr,
    secret_locals: &mut Vec<String>,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    match expr {
        Expr::Block(eb) => {
            let mut inner_scope = secret_locals.clone();
            block_has_short_circuit_on_secrets(
                &eb.block,
                &mut inner_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            )
        }
        Expr::Unsafe(eu) => {
            let mut inner_scope = secret_locals.clone();
            block_has_short_circuit_on_secrets(
                &eu.block,
                &mut inner_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            )
        }
        Expr::If(eif) => {
            let mut cond_scope = secret_locals.clone();
            if expr_has_short_circuit_on_secrets_scoped(
                &eif.cond,
                &mut cond_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            ) {
                return true;
            }
            collect_if_let_secret_bindings(
                &eif.cond,
                &mut cond_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
            if block_has_short_circuit_on_secrets(
                &eif.then_branch,
                &mut cond_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            ) {
                return true;
            }
            if let Some((_, else_branch)) = &eif.else_branch {
                let mut else_scope = secret_locals.clone();
                if expr_has_short_circuit_on_secrets_scoped(
                    else_branch,
                    &mut else_scope,
                    source_calls,
                    source_fields,
                    safe_ct_calls,
                ) {
                    return true;
                }
            }
            false
        }
        Expr::Match(em) => {
            if expr_has_short_circuit_on_secrets_scoped(
                &em.expr,
                secret_locals,
                source_calls,
                source_fields,
                safe_ct_calls,
            ) {
                return true;
            }
            let scrutinee_is_secret = expr_is_secret_value(
                &em.expr,
                secret_locals,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
            for arm in &em.arms {
                let mut arm_scope = secret_locals.clone();
                update_secret_locals_for_pat(&mut arm_scope, &arm.pat, scrutinee_is_secret);
                if let Some((_, guard)) = &arm.guard
                    && expr_has_short_circuit_on_secrets_scoped(
                        guard,
                        &mut arm_scope,
                        source_calls,
                        source_fields,
                        safe_ct_calls,
                    )
                {
                    return true;
                }
                if expr_has_short_circuit_on_secrets_scoped(
                    &arm.body,
                    &mut arm_scope,
                    source_calls,
                    source_fields,
                    safe_ct_calls,
                ) {
                    return true;
                }
            }
            false
        }
        Expr::Loop(el) => {
            let mut loop_scope = secret_locals.clone();
            block_has_short_circuit_on_secrets(
                &el.body,
                &mut loop_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            )
        }
        Expr::While(ew) => {
            let mut cond_scope = secret_locals.clone();
            if expr_has_short_circuit_on_secrets_scoped(
                &ew.cond,
                &mut cond_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            ) {
                return true;
            }
            collect_if_let_secret_bindings(
                &ew.cond,
                &mut cond_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
            block_has_short_circuit_on_secrets(
                &ew.body,
                &mut cond_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            )
        }
        Expr::ForLoop(ef) => {
            if expr_has_short_circuit_on_secrets_scoped(
                &ef.expr,
                secret_locals,
                source_calls,
                source_fields,
                safe_ct_calls,
            ) {
                return true;
            }
            let mut body_scope = secret_locals.clone();
            let iter_is_secret = expr_is_secret_value(
                &ef.expr,
                secret_locals,
                source_calls,
                source_fields,
                safe_ct_calls,
            );
            update_secret_locals_for_pat(&mut body_scope, &ef.pat, iter_is_secret);
            block_has_short_circuit_on_secrets(
                &ef.body,
                &mut body_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            )
        }
        Expr::Closure(ec) => {
            let mut closure_scope = secret_locals.clone();
            for pat in &ec.inputs {
                update_secret_locals_for_pat(&mut closure_scope, pat, false);
            }
            expr_has_short_circuit_on_secrets_scoped(
                &ec.body,
                &mut closure_scope,
                source_calls,
                source_fields,
                safe_ct_calls,
            )
        }
        _ => expr_direct_short_circuit_on_secrets(expr, secret_locals, source_calls, source_fields),
    }
}
