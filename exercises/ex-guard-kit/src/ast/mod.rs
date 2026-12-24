//! استعلامات شجرة الصياغة المجردة (`syn` 2 AST) لفحص الثوابت البنيوية في Rust 2024
//! بعروض مستعارة خالية من النسخ (`FnBody<'a>`, `ImplQuery<'a>`) ومشّاء موحّد قصير الدائرة (`AstWalker`).

mod cfg;
mod generics;
pub(crate) mod macros;
mod taint;
mod walker;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};

static PARSE_CALL_COUNT: AtomicU64 = AtomicU64::new(0);

use proc_macro2::TokenStream;
use quote::ToTokens;
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{
    Attribute, BinOp, Block, Expr, ExprLit, ExprPath, ExprReference, ExprUnary, File, FnArg,
    ForeignItem, GenericArgument, ImplItem, Item, ItemImpl, Lit, Meta, Pat, Path, PathArguments,
    Signature, Token, Type, UnOp, UseTree, Visibility,
};

use cfg::{CfgPolarity, any_effective_meta_with_polarity, normalize_block_cfg, normalize_file_cfg};
use generics::{
    block_has_call_with_generic_type_arg, block_has_generic_type_usage, sig_has_hrtb_trait_bound,
    sig_has_type_param_bounds,
};
use macros::{
    macro_rules_tokens_arm_precedes_catchall, token_stream_contains_sequence,
    tokens_contain_lit_byte_str, tokens_contain_lit_str,
};
use taint::{
    block_has_call_with_secret_arg, block_has_call_with_tainted_arg,
    block_has_loop_ptr_call_with_tainted_arg, block_has_non_volatile_write_to_buf,
    event_is_short_circuit_method, expr_targets_call, expr_targets_ident,
    has_short_circuit_on_secret_bindings, has_short_circuit_on_tainted_bindings,
    has_short_circuit_on_tainted_bindings_with_source,
};
use walker::{
    AstEvent, CallCounter, DropImplCollector, FnCollector, InherentImplCollector,
    LoopEarlyExitFinder, UnsafeBlockCallFinder, any_in_block, any_in_file, any_in_impl,
    any_in_signature, any_in_type, block_has_shared_slice_borrow_in_assert_eq, expr_contains_ident,
};

/// تمثيل مصدري مُحلَّل عبر `syn` 2 مع تجريد عناصر `#[cfg(test)]`.
pub struct ParsedSource {
    file: File,
    use_aliases: HashMap<String, Vec<String>>,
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
        let mut block = syn::parse_str::<Block>(&wrapped)
            .map_err(|err| format!("فشل تحليل كتلة Rust عبر syn: {err}"))?;
        normalize_block_cfg(&mut block, false)?;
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
    /// يحلّل شيفرة Rust 2024 مرة واحدة ويرفض تقسيمات `#[cfg(not(test))]` وعناصر `#[cfg(test)]`
    /// التي تظلّل رموزًا إنتاجية، ثم يجرّد وحدات الاختبار المشروعة (مثل `#[cfg(test)] mod tests`).
    pub fn parse(raw_src: &str) -> Result<Self, String> {
        Self::parse_with_cfg_policy(raw_src, false)
    }

    /// يحلّل ملف تدريب يُترجَم داخل سائق اختبار بـ `--cfg test` حيث تُستبدل وحدات `#[cfg(not(test))]`
    /// بنسخة السائق، مع الاستمرار في تجريد `#[cfg(test)]` ومنع تظليل الرموز الإنتاجية.
    pub fn parse_for_test_harness_drill(raw_src: &str) -> Result<Self, String> {
        Self::parse_with_cfg_policy(raw_src, true)
    }

    /// يحلّل شيفرة Rust 2024 كاملة مع الإبقاء على جميع العناصر بما فيها `#[cfg(test)]`
    /// و`#[cfg(...)]` دون تجريد (مخصّص لتدقيق سلامة `unsafe` الشامل بغضّ النظر عن شروط الترجمة).
    pub fn parse_preserving_tests(raw_src: &str) -> Result<Self, String> {
        PARSE_CALL_COUNT.fetch_add(1, Ordering::Relaxed);
        let file = syn::parse_file(raw_src)
            .map_err(|err| format!("فشل تحليل شيفرة Rust عبر syn: {err}"))?;
        let use_aliases = collect_use_aliases(&file);
        Ok(Self { file, use_aliases })
    }

    fn parse_with_cfg_policy(raw_src: &str, allow_cfg_not_test: bool) -> Result<Self, String> {
        PARSE_CALL_COUNT.fetch_add(1, Ordering::Relaxed);
        let mut file = syn::parse_file(raw_src)
            .map_err(|err| format!("فشل تحليل شيفرة Rust عبر syn: {err}"))?;
        normalize_file_cfg(&mut file, allow_cfg_not_test)?;
        let use_aliases = collect_use_aliases(&file);
        Ok(Self { file, use_aliases })
    }

    /// يعيد عدد مرات استدعاء `syn::parse_file` التراكمي في هذه العملية (مخصص لاختبارات الانحدار).
    #[doc(hidden)]
    pub fn __parse_call_count() -> u64 {
        PARSE_CALL_COUNT.load(Ordering::Relaxed)
    }

    /// يحلّل شيفرة Rust 2024 أو يذعر برسالة واضحة عند فشل التحليل.
    pub fn parse_or_panic(raw_src: &str) -> Self {
        Self::parse(raw_src).unwrap_or_else(|err| panic!("{err}"))
    }

    /// يعيد مرجعًا إلى عقدة `syn::File` المجرّدة من `#[cfg(test)]`.
    pub fn file(&self) -> &File {
        &self.file
    }

    pub(crate) fn use_aliases(&self) -> &HashMap<String, Vec<String>> {
        &self.use_aliases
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

    /// يستخرج جميع تعريفات أسلوب محدّد داخل جميع كتل `impl <type_name>` الذاتية.
    pub fn method_bodies(&self, type_name: &str, method_name: &str) -> Vec<FnBody<'_>> {
        let mut out = Vec::new();
        for imp in self.inherent_impls(type_name) {
            for item in &imp.item.items {
                if let ImplItem::Fn(m) = item
                    && m.sig.ident == method_name
                {
                    out.push(FnBody {
                        vis: Some(&m.vis),
                        sig: Some(&m.sig),
                        attrs: &m.attrs,
                        block: &m.block,
                    });
                }
            }
        }
        out
    }

    /// يستخرج جسم أسلوب محدّد داخل `impl <type_name>`.
    pub fn method_body(&self, type_name: &str, method_name: &str) -> Option<FnBody<'_>> {
        self.method_bodies(type_name, method_name)
            .into_iter()
            .next()
    }

    /// يستخرج تعريفًا إنتاجيًا وحيدًا للأسلوب `<type_name>::<method_name>` ويرفض التعريفات المكرّرة.
    pub fn unique_method_body(
        &self,
        file_label: &str,
        type_name: &str,
        method_name: &str,
    ) -> Result<FnBody<'_>, String> {
        let bodies = self.method_bodies(type_name, method_name);
        if bodies.is_empty() {
            return Err(format!(
                "تعذّر استخراج جسم الأسلوب `{type_name}::{method_name}` من `{file_label}`."
            ));
        }
        if bodies.len() > 1 {
            return Err(format!(
                "انتهاك بنية `{file_label}`: وُجدت {} تعريفات إنتاجية للأسلوب `{type_name}::{method_name}`؛ يُمنع إضافة تعريفات وهمية مكرّرة للتحايل على فحص البنية.",
                bodies.len()
            ));
        }
        Ok(bodies[0])
    }

    /// يتحقق عبر المحلّل الموحّد من وجود أي مقارنة قصيرة الدائرة داخل `body` أو داخل الدوال
    /// المساعدة المعرَّفة في الملف نفسه التي تستقبل قيمًا ملوَّثة (مع حماية من الدورات وعمق محدود).
    pub fn fn_has_short_circuit_with_helpers(
        &self,
        body: &FnBody<'_>,
        seed_idents: &[&str],
        source_calls: &[&str],
        source_fields: &[&str],
        safe_ct_calls: &[&str],
    ) -> bool {
        has_short_circuit_on_tainted_bindings_with_source(
            body.block,
            Some(self),
            seed_idents,
            source_calls,
            source_fields,
            safe_ct_calls,
        )
    }

    /// يتحقق عبر المحلّل الموحّد من وجود أي مقارنة قصيرة الدائرة على معاملات الدالة (بما في ذلك `self`)
    /// سواءً مباشرةً داخل `body` أو عبر دوال مساعدة في الملف نفسه.
    pub fn fn_params_have_short_circuit_with_helpers(
        &self,
        body: &FnBody<'_>,
        safe_ct_calls: &[&str],
    ) -> bool {
        let mut params = body.param_names();
        if body.has_receiver_param() && !params.iter().any(|p| p == "self") {
            params.push("self".to_string());
        }
        let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
        self.fn_has_short_circuit_with_helpers(body, &param_refs, &[], &[], safe_ct_calls)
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
    ///
    /// عند البحث عن سمة مباشرة مثل `#![no_std]` أو `#![forbid(unsafe_code)]`، تُفكّ طبقات
    /// `#![cfg_attr(...)]` بقطبية `MustHold` فقط (أي يجب أن يتحقق الشرط في الإنتاج والاختبار معًا).
    pub fn has_inner_attr(&self, expected_attr: &str) -> bool {
        let expected = strip_ws(expected_attr);
        let expected_inner_meta = expected
            .strip_prefix("#![")
            .and_then(|s| s.strip_suffix(']'));
        self.file.attrs.iter().any(|attr| {
            if strip_ws(&attr.to_token_stream().to_string()) == expected {
                return true;
            }
            if let Some(expected_meta) = expected_inner_meta {
                return any_effective_meta_with_polarity(
                    &attr.meta,
                    CfgPolarity::MustHold,
                    &mut |meta| strip_ws(&meta.to_token_stream().to_string()) == expected_meta,
                );
            }
            false
        })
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

    /// يتحقق بشكل كليّ من أن جميع تعريفات البنية `struct <struct_name>` الإنتاجية
    /// (بما في ذلك الوحدات المتداخلة) تحمل `#[derive(...)]` (أو عبر `#[cfg_attr(..., derive(...))]`)
    /// يتضمّن السمة `trait_name` (مع تتبّع أسماء `use ... as Alias`)، ويرفض إضافة بنية تمويهية أو بنية تفتقد الاشتقاق.
    pub fn struct_has_derive(&self, struct_name: &str, trait_name: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(&self.file, |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            found_any = true;
            !attrs_have_derive_with_aliases(&node.attrs, trait_name, &self.use_aliases)
        });
        found_any && !failed
    }

    /// يتحقق بشكل كليّ من أن جميع تعريفات البنية `struct <struct_name>` الإنتاجية
    /// تحمل سمة `#[repr(...)]` (مباشرةً أو عبر `#[cfg_attr(..., repr(...))]`) تتضمّن
    /// التوجيه `expected_repr` (مثل `"C"` أو `"transparent"` أو `"packed"` أو `"align(64)"`).
    pub fn struct_has_repr(&self, struct_name: &str, expected_repr: &str) -> bool {
        let expected = strip_ws(expected_repr);
        if expected.is_empty() {
            return false;
        }
        let mut found_any = false;
        let failed = any_in_file(&self.file, |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            found_any = true;
            !attrs_have_repr(&node.attrs, &expected)
        });
        found_any && !failed
    }

    /// يتحقق بشكل كليّ من أن جميع تعريفات النوع العام `enum <type_name>` أو `struct <type_name>`
    /// الإنتاجية (بما في ذلك داخل الوحدات المتداخلة) تحمل السمة غير المشروطة `#[non_exhaustive]`.
    ///
    /// يرفض التعريفات التمويهية المكرّرة التي يفتقد أيٌّ منها السمة، كما يتجاهل التعليقات
    /// والنصوص ووحدات `#[cfg(test)]`.
    pub fn type_has_non_exhaustive(&self, type_name: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(&self.file, |ev| match ev {
            AstEvent::ItemEnum(node) if node.ident == type_name => {
                found_any = true;
                !attrs_have_non_exhaustive(&node.attrs)
            }
            AstEvent::ItemStruct(node) if node.ident == type_name => {
                found_any = true;
                !attrs_have_non_exhaustive(&node.attrs)
            }
            _ => false,
        });
        found_any && !failed
    }

    /// يتحقق من أن جميع أسماء الأنواع المحددة في `type_names` تحمل السمة `#[non_exhaustive]`
    /// ويعيد أول انتهاك برسالة عربية واضحة.
    pub fn assert_non_exhaustive(
        &self,
        file_label: &str,
        type_names: &[&str],
    ) -> Result<(), String> {
        for &type_name in type_names {
            if !self.type_has_non_exhaustive(type_name) {
                return Err(format!(
                    "انتهاك قابلية التطور (`SemVer`) في `{file_label}`: يجب أن تحمل جميع تعريفات النوع `{type_name}` السمة `#[non_exhaustive]`."
                ));
            }
        }
        Ok(())
    }

    /// يتحقق بشكل كليّ من أن جميع تعريفات `struct <struct_name>` الإنتاجية هي بنية صفّية
    /// أحادية الحقل (Newtype: `struct T(Inner);`) وأن حقلها الداخلي يحمل رؤية موروثة خاصة تمامًا
    /// (`Visibility::Inherited`)، فيرفض `pub` و`pub(crate)` و`pub(super)` و`pub(in ...)`
    /// والبنى المسمّاة أو متعددة الحقول أو التعريفات التمويهية المكرّرة.
    pub fn newtype_field_is_private(&self, struct_name: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(&self.file, |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            found_any = true;
            let is_private_newtype = matches!(
                &node.fields,
                syn::Fields::Unnamed(fields)
                    if fields.unnamed.len() == 1
                        && matches!(fields.unnamed[0].vis, Visibility::Inherited)
            );
            !is_private_newtype
        });
        found_any && !failed
    }

    /// يتحقق من أن البنية `struct_name` تحافظ على تغليف Newtype بحقل داخلي خاص تمامًا
    /// ويعيد رسالة خطأ عربية واضحة عند الانتهاك.
    pub fn assert_newtype_private(
        &self,
        file_label: &str,
        struct_name: &str,
    ) -> Result<(), String> {
        if !self.newtype_field_is_private(struct_name) {
            return Err(format!(
                "انتهاك تغليف Newtype في `{file_label}`: يجب أن تبقى البنية `{struct_name}` صفّية أحادية الحقل بحقل داخلي خاص تمامًا (`Visibility::Inherited` دون `pub` أو `pub(crate)` أو `pub(super)`)."
            ));
        }
        Ok(())
    }

    /// يتحقق بشكل كليّ من أن جميع تعريفات البنية `struct <struct_name>` الإنتاجية
    /// معرّفة داخل وحدة متداخلة (`mod ... { ... }`) وليست في جذر الحزمة بجوار `main`.
    pub fn struct_is_encapsulated_in_mod(&self, struct_name: &str) -> bool {
        struct ModEncapsulationChecker<'a> {
            target: &'a str,
            mod_depth: usize,
            found_any: bool,
            failed: bool,
        }

        impl<'ast> Visit<'ast> for ModEncapsulationChecker<'_> {
            fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
                if self.failed {
                    return;
                }
                self.mod_depth += 1;
                syn::visit::visit_item_mod(self, node);
                self.mod_depth -= 1;
            }

            fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
                if self.failed {
                    return;
                }
                if node.ident == self.target {
                    self.found_any = true;
                    if self.mod_depth == 0 {
                        self.failed = true;
                        return;
                    }
                }
                syn::visit::visit_item_struct(self, node);
            }
        }

        let mut checker = ModEncapsulationChecker {
            target: struct_name,
            mod_depth: 0,
            found_any: false,
            failed: false,
        };
        checker.visit_file(&self.file);
        checker.found_any && !checker.failed
    }

    /// يتحقق مما إذا كان أي تعريف للنوع `type_name` (`struct` أو `enum` أو `union`) يشتق السمة
    /// `trait_name` عبر `#[derive(...)]` أو `#[cfg_attr(..., derive(...))]` أو يطبّقها يدويًا
    /// عبر `impl <trait_name> for <type_name>` (بما في ذلك الأسماء المستعارة `use ... as Alias`).
    pub fn type_implements_or_derives(&self, type_name: &str, trait_name: &str) -> bool {
        if self.has_trait_impl_for(trait_name, type_name) {
            return true;
        }

        struct TypeDeriveFinder<'a> {
            type_name: &'a str,
            trait_name: &'a str,
            use_aliases: &'a HashMap<String, Vec<String>>,
            found: bool,
        }

        impl<'ast> Visit<'ast> for TypeDeriveFinder<'_> {
            fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
                if self.found {
                    return;
                }
                if node.ident == self.type_name
                    && attrs_may_have_derive_with_aliases(
                        &node.attrs,
                        self.trait_name,
                        self.use_aliases,
                    )
                {
                    self.found = true;
                    return;
                }
                syn::visit::visit_item_struct(self, node);
            }

            fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
                if self.found {
                    return;
                }
                if node.ident == self.type_name
                    && attrs_may_have_derive_with_aliases(
                        &node.attrs,
                        self.trait_name,
                        self.use_aliases,
                    )
                {
                    self.found = true;
                    return;
                }
                syn::visit::visit_item_enum(self, node);
            }

            fn visit_item_union(&mut self, node: &'ast syn::ItemUnion) {
                if self.found {
                    return;
                }
                if node.ident == self.type_name
                    && attrs_may_have_derive_with_aliases(
                        &node.attrs,
                        self.trait_name,
                        self.use_aliases,
                    )
                {
                    self.found = true;
                    return;
                }
                syn::visit::visit_item_union(self, node);
            }
        }

        let mut finder = TypeDeriveFinder {
            type_name,
            trait_name,
            use_aliases: &self.use_aliases,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق بشكل كليّ من أن الحقل المسمّى أو الفهرسي (مثل `"0"`) داخل جميع تعريفات
    /// `struct <struct_name>` الإنتاجية خاص تمامًا (`Visibility::Inherited`، أي ليس `pub`
    /// ولا `pub(crate)` ولا `pub(super)`).
    pub fn struct_field_is_private(&self, struct_name: &str, field_name_or_index: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(&self.file, |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            found_any = true;
            let is_private = match &node.fields {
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
            };
            !is_private
        });
        found_any && !failed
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

    /// يتحقق بشكل كليّ من أن نوع الحقل `field_name` داخل جميع تعريفات `struct <struct_name>`
    /// الإنتاجية يحتوي أيًا من المعرّفات `idents`.
    pub fn struct_field_type_contains_any_ident(
        &self,
        struct_name: &str,
        field_name: &str,
        idents: &[&str],
    ) -> bool {
        let mut found_any = false;
        let failed = any_in_file(&self.file, |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            found_any = true;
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
                return true;
            };
            !any_in_type(
                &field.ty,
                |ty_ev| matches!(ty_ev, AstEvent::Ident(id) if idents.iter().any(|&want| id == want)),
            )
        });
        found_any && !failed
    }

    /// يتحقق مما إذا كان نوع الحقل `field_name` (مسمّى أو فهرسيًا مثل `"0"`) داخل أي تعريف
    /// إنتاجي للبنية `struct <struct_name>` يحتوي مؤشرًا خامًا قابلًا للتعديل (`*mut T`)، بما في ذلك
    /// الأنواع المتداخلة مثل `PhantomData<(*mut T,)>` أو `PhantomData<fn() -> *mut T>` أو `*const *mut T`.
    pub fn struct_field_type_contains_mut_ptr(&self, struct_name: &str, field_name: &str) -> bool {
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
                |ty_ev| matches!(ty_ev, AstEvent::TypePtr(ptr) if ptr.mutability.is_some()),
            )
        })
    }

    /// يتحقق من أن جميع تعريفات `struct <struct_name>` الإنتاجية (دون استثناء، بما في ذلك داخل
    /// الوحدات المتداخلة) تعلن معامل مدة صلاحية واحدًا على الأقل (مثل `<'a>` أو `<'hdr>`)،
    /// وأن كل حقل في `required_fields` معرّف كمرجع مستعار للنوع `target_type` (مثل `&'a str`)
    /// باستخدام مدة صلاحية مُعلنة غير `'static`.
    pub fn struct_has_borrowed_fields_with_lifetime(
        &self,
        struct_name: &str,
        required_fields: &[&str],
        target_type: &str,
    ) -> bool {
        if required_fields.is_empty() {
            return false;
        }
        let mut found_any = false;
        let failed = any_in_file(&self.file, |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            found_any = true;

            let declared_lifetimes: Vec<&proc_macro2::Ident> = node
                .generics
                .params
                .iter()
                .filter_map(|gp| match gp {
                    syn::GenericParam::Lifetime(lp) => Some(&lp.lifetime.ident),
                    _ => None,
                })
                .collect();
            if declared_lifetimes.is_empty() {
                return true;
            }

            let all_fields_ok = required_fields.iter().all(|req| {
                let target_field = match &node.fields {
                    syn::Fields::Named(fields) => fields
                        .named
                        .iter()
                        .find(|f| f.ident.as_ref().is_some_and(|id| id == req)),
                    syn::Fields::Unnamed(fields) => req
                        .parse::<usize>()
                        .ok()
                        .and_then(|idx| fields.unnamed.get(idx)),
                    syn::Fields::Unit => None,
                };
                let Some(field) = target_field else {
                    return false;
                };
                let Type::Reference(tr) = unwrap_transparent_type(&field.ty) else {
                    return false;
                };
                let lifetime_ok = tr.lifetime.as_ref().is_some_and(|lt| {
                    lt.ident != "static"
                        && lt.ident != "_"
                        && declared_lifetimes.contains(&&lt.ident)
                });
                let target_ok = matches!(
                    unwrap_transparent_type(&tr.elem),
                    Type::Path(tp) if tp.path.segments.last().is_some_and(|seg| seg.ident == target_type)
                );
                lifetime_ok && target_ok
            });

            !all_fields_ok
        });
        found_any && !failed
    }

    /// يتحقق من أن جميع تعريفات `struct <struct_name>` الإنتاجية (دون استثناء، بما في ذلك داخل
    /// الوحدات المتداخلة) تحتوي حقلًا واحدًا على الأقل (مسمّى أو صفيًا) يشير نوعه في الـ AST
    /// إلى المعرّف `ident` (مثل `Rc` أو `PhantomData` أو `BTreeSet`).
    pub fn struct_has_field_referencing_ident(&self, struct_name: &str, ident: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(&self.file, |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            found_any = true;
            let field_ty_matches = |ty: &Type| {
                any_in_type(
                    ty,
                    |ty_ev| matches!(ty_ev, AstEvent::Ident(id) if id == ident),
                )
            };
            let has_field = match &node.fields {
                syn::Fields::Named(fields) => fields.named.iter().any(|f| field_ty_matches(&f.ty)),
                syn::Fields::Unnamed(fields) => {
                    fields.unnamed.iter().any(|f| field_ty_matches(&f.ty))
                }
                syn::Fields::Unit => false,
            };
            !has_field
        });
        found_any && !failed
    }

    /// مرادف توافقي لـ [`Self::struct_has_field_referencing_ident`].
    pub fn struct_has_field_type_ident(&self, struct_name: &str, ident: &str) -> bool {
        self.struct_has_field_referencing_ident(struct_name, ident)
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
                && token_stream_contains_sequence(&node.mac.tokens, expected_tokens)
        })
    }

    /// يتحقق من أن جميع تعريفات `macro_rules! <macro_name>` الإنتاجية تضع كل ذراع يطابق
    /// نمطها التسلسل `required_matcher_tokens` (مثل `&["@", "munch"]`) قبل أول ذراع شاملة
    /// (`$($t:tt)*` أو `$($t:tt)+`)، وتحتوي `required_transcriber_tokens` (مثل `&["stringify", "!"]`)
    /// داخل جسم التحويل لإحدى تلك الأذرع.
    pub fn macro_rules_arm_precedes_catchall(
        &self,
        macro_name: &str,
        required_matcher_tokens: &[&str],
        required_transcriber_tokens: &[&str],
    ) -> bool {
        let mut found_any = false;
        let failed = any_in_file(&self.file, |ev| {
            let AstEvent::ItemMacro(node) = ev else {
                return false;
            };
            if !node.mac.path.is_ident("macro_rules")
                || !node.ident.as_ref().is_some_and(|id| id == macro_name)
            {
                return false;
            }
            found_any = true;
            !macro_rules_tokens_arm_precedes_catchall(
                &node.mac.tokens,
                required_matcher_tokens,
                required_transcriber_tokens,
            )
        });
        found_any && !failed
    }

    /// يتحقق بشكل كليّ من أن جميع تعريفات `trait <trait_name>` الإنتاجية ترث من
    /// `supertrait_snippet` (مثل `sealed::Sealed` أو `Sized`) بمطابقة بنيوية على مسار
    /// `syn::TypeParamBound::Trait` فتقبل `sealed::Sealed` و`self::sealed::Sealed` و`Sealed`
    /// المستوردة ضمن النطاق، وكذلك `Sized` و`core::marker::Sized` و`std::marker::Sized`.
    pub fn has_trait_with_supertrait(&self, trait_name: &str, supertrait_snippet: &str) -> bool {
        let expected_compact = strip_ws(supertrait_snippet);
        let expected_segs: Vec<&str> = expected_compact
            .split("::")
            .filter(|s| !s.is_empty())
            .collect();
        let has_in_scope_import = expected_segs.len() >= 2
            && (self.has_use_path(&expected_segs)
                || self.has_use_path(&expected_segs[..expected_segs.len() - 1]));

        let mut found_any = false;
        let failed = any_in_file(&self.file, |ev| {
            let AstEvent::ItemTrait(node) = ev else {
                return false;
            };
            if node.ident != trait_name {
                return false;
            }
            found_any = true;
            let has_bound = node.supertraits.iter().any(|bound| match bound {
                syn::TypeParamBound::Trait(tb) => {
                    let segs: Vec<String> = tb
                        .path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect();
                    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                    // تجاهل البادئة `self::` إن وُجدت
                    let normalized = seg_refs.strip_prefix(&["self"]).unwrap_or(&seg_refs);
                    if !expected_segs.is_empty() && normalized.ends_with(&expected_segs) {
                        return true;
                    }
                    // قبول الاستيراد المباشر ضمن النطاق (مثل `use sealed::Sealed; trait X: Sealed`)
                    if expected_segs.len() >= 2
                        && normalized.len() == 1
                        && let Some(&want_leaf) = expected_segs.last()
                    {
                        let leaf_matches = tb.path.segments.last().is_some_and(|seg| {
                            ident_matches_with_aliases(&seg.ident, want_leaf, &self.use_aliases)
                        });
                        if leaf_matches && has_in_scope_import {
                            return true;
                        }
                    }
                    false
                }
                other => strip_ws(&other.to_token_stream().to_string()) == expected_compact,
            });
            !has_bound
        });
        found_any && !failed
    }

    /// يتحقق بشكل كليّ من وجود وحدة ختم خاصة تمامًا `mod <mod_name> { pub trait <trait_name> ... }`
    /// برؤية موروثة (`Visibility::Inherited`؛ يرفض `pub mod` و`pub(crate) mod` و`pub(super) mod`)
    /// في جميع تعريفات `mod <mod_name>`، وأنها تعرّف سمة عامة `pub trait <trait_name>`.
    pub fn has_private_mod_with_pub_trait(&self, mod_name: &str, trait_name: &str) -> bool {
        struct SealedModChecker<'a> {
            mod_name: &'a str,
            trait_name: &'a str,
            found_any: bool,
            failed: bool,
        }

        impl<'ast> Visit<'ast> for SealedModChecker<'_> {
            fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
                if self.failed {
                    return;
                }
                if node.ident == self.mod_name {
                    self.found_any = true;
                    if !matches!(node.vis, Visibility::Inherited) {
                        self.failed = true;
                        return;
                    }
                    let has_pub_trait = node.content.as_ref().is_some_and(|(_, items)| {
                        items.iter().any(|item| {
                            matches!(
                                item,
                                Item::Trait(tr)
                                    if tr.ident == self.trait_name
                                        && matches!(tr.vis, Visibility::Public(_))
                            )
                        })
                    });
                    if !has_pub_trait {
                        self.failed = true;
                        return;
                    }
                }
                syn::visit::visit_item_mod(self, node);
            }
        }

        let mut checker = SealedModChecker {
            mod_name,
            trait_name,
            found_any: false,
            failed: false,
        };
        checker.visit_file(&self.file);
        checker.found_any && !checker.failed
    }

    /// يتحقق من وجود `impl <trait_name> for <type_name>` (بما في ذلك الأسماء المستعارة `use ... as Alias`).
    pub fn has_trait_impl_for(&self, trait_name: &str, type_name: &str) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemImpl(node) = ev else {
                return false;
            };
            node.trait_.as_ref().is_some_and(|(_, trait_path, _)| {
                trait_path.segments.last().is_some_and(|seg| {
                    ident_matches_with_aliases(&seg.ident, trait_name, &self.use_aliases)
                })
            }) && type_root_ident(&node.self_ty).as_deref() == Some(type_name)
        })
    }

    /// يتحقق من وجود تطبيق سمة معمّمة `impl <trait_name><...<type_arg>...> for <type_name>`
    /// (مثل `impl From<ParseIntError> for PortError` بما في ذلك المسارات المؤهّلة مثل
    /// `core::convert::From<std::num::ParseIntError>`).
    pub fn has_trait_impl_with_type_arg(
        &self,
        trait_name: &str,
        type_arg: &str,
        type_name: &str,
    ) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemImpl(node) = ev else {
                return false;
            };
            node.trait_.as_ref().is_some_and(|(_, trait_path, _)| {
                trait_path.segments.last().is_some_and(|seg| {
                    ident_matches_with_aliases(&seg.ident, trait_name, &self.use_aliases)
                        && path_args_have_type_root(&seg.arguments, type_arg)
                })
            }) && type_root_ident(&node.self_ty).as_deref() == Some(type_name)
        })
    }

    /// يتحقق من وجود تطبيق `impl <trait_name> for <LocalStruct>` يستهدف بنية محلية معرّفة
    /// في الملف، وأن جميع تعريفات `<LocalStruct>` تحتوي حقلًا (مسمّى أو صفيًا) يشير نوعه
    /// إلى `wrapped_type_ident` (مثل `BTreeSet`)، وأن جسم الأسلوب `method_name` (مثل `"fmt"`)
    /// داخل التطبيق يصل إلى `self` (سواءً مباشرةً أو داخل استدعاءات الماكرو مثل `write!`).
    pub fn has_local_newtype_trait_impl(
        &self,
        trait_name: &str,
        wrapped_type_ident: &str,
        method_name: &str,
    ) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemImpl(node) = ev else {
                return false;
            };
            let trait_matches = node.trait_.as_ref().is_some_and(|(_, trait_path, _)| {
                trait_path.segments.last().is_some_and(|seg| {
                    ident_matches_with_aliases(&seg.ident, trait_name, &self.use_aliases)
                })
            });
            if !trait_matches {
                return false;
            }
            let Some(self_type_name) = type_root_ident(&node.self_ty) else {
                return false;
            };
            if self_type_name == wrapped_type_ident
                || !self.struct_has_field_referencing_ident(&self_type_name, wrapped_type_ident)
            {
                return false;
            }
            node.items.iter().any(|item| {
                let ImplItem::Fn(m) = item else {
                    return false;
                };
                if m.sig.ident != method_name {
                    return false;
                }
                any_in_block(&m.block, |body_ev| match body_ev {
                    AstEvent::Ident(id) => id == "self",
                    AstEvent::Macro(mac) => token_stream_contains_sequence(&mac.tokens, &["self"]),
                    _ => false,
                })
            })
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
                ForeignItem::Verbatim(ts) => token_stream_contains_sequence(ts, &["fn", fn_name]),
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
    /// أو سمة Rust 2024 `#[expect(<lint_name>)]` أو `#![expect(<lint_name>)]`،
    /// بما في ذلك الصور المتداخلة داخل `#[cfg_attr(..., allow/expect(...))]` أو داخل `macro_rules!`.
    pub fn has_allow_lint(&self, lint_name: &str) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::Attribute(attr) = ev else {
                return false;
            };
            meta_allows_lint(&attr.meta, lint_name)
        })
    }

    /// يتحقق من وجود توجيهات تضمين ملفات خارجية محظورة في ملفات التدريبات
    /// (`include!`, `include_str!`, `include_bytes!`, أو سمة `#[path = ...]`).
    pub fn forbidden_file_inclusion_directive(&self) -> Option<&'static str> {
        let mut found: Option<&'static str> = None;
        let _ = any_in_file(&self.file, |ev| match ev {
            AstEvent::Macro(mac) => {
                if let Some(last) = mac.path.segments.last() {
                    if last.ident == "include" {
                        found = Some("include!");
                        return true;
                    }
                    if last.ident == "include_str" {
                        found = Some("include_str!");
                        return true;
                    }
                    if last.ident == "include_bytes" {
                        found = Some("include_bytes!");
                        return true;
                    }
                }
                false
            }
            AstEvent::Attribute(attr) => {
                let has_path = any_effective_meta_with_polarity(
                    &attr.meta,
                    CfgPolarity::MayHold,
                    &mut |meta| matches!(meta, Meta::NameValue(nv) if nv.path.is_ident("path")),
                );
                if has_path {
                    found = Some("#[path = ...]");
                    return true;
                }
                false
            }
            _ => false,
        });
        found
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

    /// يتحقق من وجود تصريح `extern crate <crate_name>` (بما في ذلك `extern crate <crate_name> as ...;`)
    /// في شيفرة الإنتاج.
    pub fn has_extern_crate(&self, crate_name: &str) -> bool {
        any_in_file(
            &self.file,
            |ev| matches!(ev, AstEvent::ItemExternCrate(node) if node.ident == crate_name),
        )
    }

    /// يتحقق من وجود استيراد شامل `use <prefix>::*;` (بما في ذلك داخل مجموعات `use` المتداخلة).
    pub fn has_use_glob(&self, prefix: &[&str]) -> bool {
        if prefix.is_empty() {
            return false;
        }
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemUse(node) = ev else {
                return false;
            };
            let mut current = Vec::new();
            walk_use_tree_glob(&node.tree, prefix, &mut current)
        })
    }

    /// يعيد جميع الأسماء المحلية المرتبطة بالمسار `target_path` عبر جمل `use`
    /// (مثل `"ptr"` عند `use core::ptr;` أو `"p"` عند `use core::ptr as p;` أو `use core::ptr::{self as p};`)
    /// مع تجاهل إعادة التسمية المهملة `as _`.
    pub fn use_aliases_for_path(&self, target_path: &[&str]) -> Vec<String> {
        if target_path.is_empty() {
            return Vec::new();
        }
        let mut aliases = Vec::new();
        let _ = any_in_file(&self.file, |ev| {
            if let AstEvent::ItemUse(node) = ev {
                let mut current = Vec::new();
                collect_use_tree_aliases_for_path(
                    &node.tree,
                    target_path,
                    &mut current,
                    &mut aliases,
                );
            }
            false
        });
        aliases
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

    /// يتحقق من وجود تعريف تعداد `enum <enum_name>` حقيقي في شجرة الـ AST
    /// يحتوي جميع المتغيرات المطلوبة في `required_variants` (يتجاهل التعليقات وسلاسل النصوص).
    pub fn enum_has_variants(&self, enum_name: &str, required_variants: &[&str]) -> bool {
        any_in_file(&self.file, |ev| {
            let AstEvent::ItemEnum(node) = ev else {
                return false;
            };
            if node.ident != enum_name {
                return false;
            }
            required_variants
                .iter()
                .all(|want| node.variants.iter().any(|v| v.ident == want))
        })
    }

    /// يتحقق من وجود سلسلة نصية حرفية تساوي `expected` بالضبط.
    pub fn has_string_literal(&self, expected: &str) -> bool {
        any_in_file(&self.file, |ev| match ev {
            AstEvent::LitStr(node) => node.value() == expected,
            AstEvent::Macro(node) => tokens_contain_lit_str(&node.tokens, expected),
            _ => false,
        })
    }

    /// يتحقق من وجود سلسلة بايتات حرفية `b"..."` تساوي `expected`.
    pub fn has_byte_string_literal(&self, expected: &[u8]) -> bool {
        any_in_file(&self.file, |ev| match ev {
            AstEvent::LitByteStr(node) => node.value() == expected,
            AstEvent::Macro(node) => tokens_contain_lit_byte_str(&node.tokens, expected),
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

    /// يتحقق من وجود قيد `where Self: Sized` (أو `core::marker::Sized` أو `std::marker::Sized`)
    /// على توقيع الدالة عبر فحص `syn::WhereClause` بنيويًا.
    pub fn has_where_self_sized(&self) -> bool {
        let Some(sig) = self.sig else {
            return false;
        };
        let Some(where_clause) = &sig.generics.where_clause else {
            return false;
        };
        where_clause.predicates.iter().any(|pred| {
            let syn::WherePredicate::Type(pt) = pred else {
                return false;
            };
            let is_self = matches!(
                unwrap_transparent_type(&pt.bounded_ty),
                Type::Path(tp) if tp.path.is_ident("Self")
            );
            if !is_self {
                return false;
            }
            pt.bounds.iter().any(|bound| {
                let syn::TypeParamBound::Trait(tb) = bound else {
                    return false;
                };
                if tb.modifier != syn::TraitBoundModifier::None {
                    return false;
                }
                let segs: Vec<String> = tb
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                matches!(
                    seg_refs.as_slice(),
                    ["Sized"] | ["core", "marker", "Sized"] | ["std", "marker", "Sized"]
                )
            })
        })
    }

    /// يتحقق من وجود قيد عالي الرتبة (HRTB) مثل `for<'r> FromRow<'r>` في توقيع الدالة.
    pub fn has_hrtb_trait_bound(&self, trait_name: &str) -> bool {
        self.sig
            .is_some_and(|sig| sig_has_hrtb_trait_bound(sig, trait_name))
    }

    /// يتحقق بشكل مستقل عن الترتيب من وجود جميع قيود السمات المطلوبة (ومدة `'static` اختياريًا)
    /// على أحد معاملات النوع في التوقيع (سواء ضمن قائمة المعاملات العامة، أو جملة `where`، أو `impl Trait`).
    pub fn has_type_param_bounds(&self, required_traits: &[&str], require_static: bool) -> bool {
        self.sig
            .is_some_and(|sig| sig_has_type_param_bounds(sig, required_traits, require_static))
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

    /// يتحقق من وجود استدعاء دالة مرتبطة على النوع `type_name` باسم `method_name`،
    /// سواء بالصيغة المباشرة `T::from_row(...)` أو بصيغة UFCS المؤهَّلة `<T as FromRow>::from_row(...)`.
    pub fn contains_associated_call(&self, type_name: &str, method_name: &str) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprCall(call) = ev else {
                return false;
            };
            let Expr::Path(ep) = unwrap_transparent_expr(&call.func) else {
                return false;
            };
            if let Some(qself) = &ep.qself {
                type_root_ident(&qself.ty).as_deref() == Some(type_name)
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|seg| seg.ident == method_name)
            } else {
                path_ends_with(&ep.path, &[type_name, method_name])
            }
        })
    }

    /// يتحقق من وجود تحويل `as <target>` (`usize`, `isize`, `*const`, `*mut`) داخل جسم الدالة.
    pub fn has_as_cast_to(&self, target: &str) -> bool {
        any_in_block(self.block, |ev| {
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

    /// يتحقق من وجود تعبير استدعاء دالة أو أسلوب حقيقي داخل جسم الدالة.
    pub fn contains_call(&self, callee: &str) -> bool {
        self.count_calls(callee) > 0
    }

    /// يتحقق من وجود استدعاء حقيقي لدالة بمسار (`callee(...)` أو `Mod::callee(...)`)
    /// أو أسلوب (`.callee(...)`) داخل جسم الدالة، متجاهلًا جميع السلاسل النصية والتعليقات.
    pub fn contains_method_or_path_call(&self, callee: &str) -> bool {
        self.count_calls(callee) > 0
    }

    /// يتحقق من وجود استدعاء أسلوب حقيقي (`.method_name(...)`) داخل جسم الدالة.
    pub fn contains_method_call(&self, method_name: &str) -> bool {
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::ExprMethodCall(mc) if mc.method == method_name),
        )
    }

    /// يتحقق من وجود ربط متغير أو معامل محلي بالاسم `name` داخل الدالة
    /// (مثل `let read_volatile = |...| ...;` أو معامل دالة باسم `read_volatile`).
    pub fn has_local_binding(&self, name: &str) -> bool {
        if self.param_names().iter().any(|p| p == name) {
            return true;
        }
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::Local(local) if pat_binds_ident(&local.pat, name)),
        )
    }

    /// يحسب عدد استدعاءات دالة أو أسلوب داخل جسم الدالة.
    pub fn count_calls(&self, callee: &str) -> usize {
        let mut counter = CallCounter { callee, count: 0 };
        counter.visit_block(self.block);
        counter.count
    }

    /// يتحقق من وجود عامل التفريغ `?` (`Expr::Try`) حقيقي داخل جسم الدالة.
    pub fn has_try_operator(&self) -> bool {
        any_in_block(self.block, |ev| matches!(ev, AstEvent::ExprTry))
    }

    /// يتحقق من وجود قيمة عددية صحيحة حرفية تساوي `value` داخل جسم الدالة
    /// (تُفحص عبر `syn::Lit::Int` متجاهلةً جميع السلاسل النصية مثل `"13"` أو `c"13"`).
    pub fn has_int_literal(&self, value: u128) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprLit(ExprLit { lit: Lit::Int(li), .. })
                    if li.base10_parse::<u128>().ok() == Some(value)
            )
        })
    }

    /// يتحقق من وجود مصفوفة حرفية من أعداد صحيحة `[v0, v1, ...]` تطابق `expected` داخل جسم الدالة.
    pub fn has_int_array_literal(&self, expected: &[u128]) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprArray(arr) = ev else {
                return false;
            };
            arr.elems.len() == expected.len()
                && arr
                    .elems
                    .iter()
                    .zip(expected.iter())
                    .all(|(elem, &want)| expr_int_literal(elem) == Some(want))
        })
    }

    /// يتحقق من وجود عملية إزاحة بتّية (`<<`, `>>`, `<<=`, `>>=`) بمقدار ثابت حرفي `amount` داخل جسم الدالة.
    pub fn has_shift_by_const(&self, op: &str, amount: u128) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprBinary(node) = ev else {
                return false;
            };
            let op_matches = matches!(
                (op, &node.op),
                ("<<", BinOp::Shl(_))
                    | (">>", BinOp::Shr(_))
                    | ("<<=", BinOp::ShlAssign(_))
                    | (">>=", BinOp::ShrAssign(_))
            );
            op_matches && expr_int_literal(&node.right) == Some(amount)
        })
    }

    /// يتحقق من وجود استدعاء للدالة أو الأسلوب `callee` مع وسيط نوع `type_name` عبر turbofish
    /// (مثل `size_of::<ShardCounter>()` أو `align_of::<ShardCounter>()`).
    pub fn has_call_with_type_arg(&self, callee: &str, type_name: &str) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprCall(call) => {
                let Expr::Path(ep) = unwrap_parens_and_groups(&call.func) else {
                    return false;
                };
                ep.path.segments.last().is_some_and(|seg| {
                    seg.ident == callee && path_args_have_type_root(&seg.arguments, type_name)
                })
            }
            AstEvent::ExprMethodCall(call) => {
                call.method == callee
                    && call.turbofish.as_ref().is_some_and(|tf| {
                        tf.args.iter().any(|arg| {
                            matches!(
                                arg,
                                GenericArgument::Type(ty)
                                    if type_root_ident(ty).as_deref() == Some(type_name)
                            )
                        })
                    })
            }
            _ => false,
        })
    }

    /// يتحقق من وجود استدعاء للدالة أو الأسلوب `callee` يمرّر عددًا صحيحًا حرفيًا يساوي `value`
    /// (مثل `.chunks_exact(8)` أو `.chunks(8)`).
    pub fn has_call_with_int_arg(&self, callee: &str, value: u128) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprCall(call) => {
                let Expr::Path(ep) = unwrap_parens_and_groups(&call.func) else {
                    return false;
                };
                ep.path
                    .segments
                    .last()
                    .is_some_and(|seg| seg.ident == callee)
                    && call
                        .args
                        .iter()
                        .any(|arg| expr_int_literal(arg) == Some(value))
            }
            AstEvent::ExprMethodCall(call) => {
                call.method == callee
                    && call
                        .args
                        .iter()
                        .any(|arg| expr_int_literal(arg) == Some(value))
            }
            _ => false,
        })
    }

    /// يتحقق من وجود استدعاء للدالة أو الأسلوب `callee` مع معامل `const` عددي يساوي `value`
    /// عبر turbofish (مثل `.as_chunks::<8>()`).
    pub fn has_call_with_const_int_generic(&self, callee: &str, value: u128) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprCall(call) => {
                let Expr::Path(ep) = unwrap_parens_and_groups(&call.func) else {
                    return false;
                };
                ep.path.segments.last().is_some_and(|seg| {
                    seg.ident == callee && path_args_have_const_int(&seg.arguments, value)
                })
            }
            AstEvent::ExprMethodCall(call) => {
                call.method == callee
                    && call.turbofish.as_ref().is_some_and(|tf| {
                        tf.args.iter().any(|arg| {
                        matches!(
                            arg,
                            GenericArgument::Const(expr) if expr_int_literal(expr) == Some(value)
                        )
                    })
                    })
            }
            _ => false,
        })
    }

    /// يتحقق من وجود نوع مصفوفة ثابت الطول `[elem_ty; len]` (مثل `[u8; 8]` أو `[f32; 8]`) داخل جسم الدالة.
    pub fn has_array_type_len(&self, elem_ty: &str, len: u128) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::TypeArray(arr) = ev else {
                return false;
            };
            type_root_ident(&arr.elem).as_deref() == Some(elem_ty)
                && expr_int_literal(&arr.len) == Some(len)
        })
    }

    /// يتحقق من وجود مصفوفة ثابتة الطول `len` سواء في نوع `[T; len]` أو تعبير تكرار `[v; len]` داخل جسم الدالة.
    pub fn has_array_len_const(&self, len: u128) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::TypeArray(arr) => expr_int_literal(&arr.len) == Some(len),
            AstEvent::ExprRepeat(rep) => expr_int_literal(&rep.len) == Some(len),
            _ => false,
        })
    }

    /// يتحقق من وجود تعبير فهرسة `[...]` (`Expr::Index`) حقيقي داخل جسم الدالة.
    pub fn has_index_expr(&self) -> bool {
        any_in_block(self.block, |ev| matches!(ev, AstEvent::ExprIndex(_)))
    }

    /// يتحقق من وجود تعبير فهرسة بثابت صحيح حرفي `[index]` داخل جسم الدالة.
    pub fn has_index_by_int(&self, index: u128) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprIndex(node) if expr_int_literal(&node.index) == Some(index)
            )
        })
    }

    /// يتحقق من وجود إعادة استعارة متغيّرة صريحة `&mut *ident` (أو `&mut (*ident)`) داخل جسم الدالة.
    pub fn has_mut_reborrow(&self, ident: &str) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprReference(node) = ev else {
                return false;
            };
            if node.mutability.is_none() {
                return false;
            }
            let Expr::Unary(ExprUnary {
                op: UnOp::Deref(_),
                expr: inner,
                ..
            }) = unwrap_parens_and_groups(&node.expr)
            else {
                return false;
            };
            matches!(
                unwrap_parens_and_groups(inner),
                Expr::Path(ExprPath { path, .. }) if path.is_ident(ident)
            )
        })
    }

    /// يتحقق بشكل مستقل عن اسم المتغيّر من وجود إعادة استعارة متغيّرة صريحة `&mut *<ident>`
    /// (أو `&mut (*<ident>)`) داخل جسم الدالة.
    pub fn has_any_mut_reborrow(&self) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprReference(node) = ev else {
                return false;
            };
            if node.mutability.is_none() {
                return false;
            }
            let Expr::Unary(ExprUnary {
                op: UnOp::Deref(_),
                expr: inner,
                ..
            }) = unwrap_parens_and_groups(&node.expr)
            else {
                return false;
            };
            matches!(
                unwrap_parens_and_groups(inner),
                Expr::Path(ExprPath { path, .. }) if path.get_ident().is_some()
            )
        })
    }

    /// يتحقق من وجود ربط محلّي متغيّر `let mut <ident> = ...` داخل جسم الدالة.
    pub fn has_mut_local_binding(&self, ident: &str) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::Local(node) if pat_has_mut_binding(&node.pat, ident)
            )
        })
    }

    /// يتحقق من تفكيك نمط شريحة/مصفوفة متغيرة منفصلة على `&mut <target_ident>` أو `&mut <target_ident>[..]`
    /// أو `<target_ident>.as_mut_slice()`، أو عبر `let [ref mut a, ref mut b, ..] = <target_ident>;`
    /// (عبر `let`, `if let`, أو `match`) مع اشتراط عدد `min_bindings` على الأقل من الربطات المسماة غير `_` و`..`.
    pub fn has_disjoint_mut_slice_pattern(&self, target_ident: &str, min_bindings: usize) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::Local(local) => local.init.as_ref().is_some_and(|init| {
                (expr_is_mut_slice_borrow_of(&init.expr, target_ident)
                    && pat_is_slice_with_named_bindings(&local.pat, min_bindings))
                    || (expr_is_plain_ident(&init.expr, target_ident)
                        && pat_is_slice_with_ref_mut_bindings(&local.pat, min_bindings))
            }),
            AstEvent::ExprLet(expr_let) => {
                (expr_is_mut_slice_borrow_of(&expr_let.expr, target_ident)
                    && pat_is_slice_with_named_bindings(&expr_let.pat, min_bindings))
                    || (expr_is_plain_ident(&expr_let.expr, target_ident)
                        && pat_is_slice_with_ref_mut_bindings(&expr_let.pat, min_bindings))
            }
            AstEvent::ExprMatch(expr_match) => {
                (expr_is_mut_slice_borrow_of(&expr_match.expr, target_ident)
                    && expr_match
                        .arms
                        .iter()
                        .any(|arm| pat_is_slice_with_named_bindings(&arm.pat, min_bindings)))
                    || (expr_is_plain_ident(&expr_match.expr, target_ident)
                        && expr_match
                            .arms
                            .iter()
                            .any(|arm| pat_is_slice_with_ref_mut_bindings(&arm.pat, min_bindings)))
            }
            _ => false,
        })
    }

    /// يتحقق من وجود استدعاء حقيقي لأحد أساليب تقسيم الشرائح المتغيرة في `split_apis`
    /// (مثل `split_at_mut`, `get_disjoint_mut`, `chunks_mut`) دون التخلص من ناتجه عبر
    /// `let _ = ...;` أو `let (_, _) = ...;` أو جملة مهملة بلا ربط.
    pub fn has_non_wildcard_slice_split(&self, split_apis: &[&str]) -> bool {
        struct NonWildcardSplitFinder<'a> {
            split_apis: &'a [&'a str],
            found: bool,
        }

        impl NonWildcardSplitFinder<'_> {
            fn is_split_api(&self, ident: &proc_macro2::Ident) -> bool {
                self.split_apis.iter().any(|&api| ident == api)
            }

            fn expr_is_bare_split_call(&self, expr: &Expr) -> bool {
                match unwrap_parens_and_groups(expr) {
                    Expr::MethodCall(mc) => self.is_split_api(&mc.method),
                    Expr::Call(c) => matches!(
                        unwrap_parens_and_groups(&c.func),
                        Expr::Path(ep)
                            if ep
                                .path
                                .segments
                                .last()
                                .is_some_and(|seg| self.is_split_api(&seg.ident))
                    ),
                    _ => false,
                }
            }
        }

        impl<'ast> Visit<'ast> for NonWildcardSplitFinder<'_> {
            fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
                if self.found {
                    return;
                }
                match node {
                    syn::Stmt::Local(local) => {
                        let mut names = Vec::new();
                        collect_pat_idents(&local.pat, &mut names);
                        if !names.iter().any(|n| !n.starts_with('_')) {
                            // تجاهل الربطات المهملة مثل `let _ = scores.split_at_mut(0);`
                            return;
                        }
                    }
                    syn::Stmt::Expr(expr, Some(_semi)) if self.expr_is_bare_split_call(expr) => {
                        return;
                    }
                    _ => {}
                }
                syn::visit::visit_stmt(self, node);
            }

            fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
                if self.found {
                    return;
                }
                if self.is_split_api(&node.method) {
                    self.found = true;
                    return;
                }
                syn::visit::visit_expr_method_call(self, node);
            }

            fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
                if self.found {
                    return;
                }
                if let Expr::Path(ep) = unwrap_parens_and_groups(&node.func)
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|seg| self.is_split_api(&seg.ident))
                {
                    self.found = true;
                    return;
                }
                syn::visit::visit_expr_call(self, node);
            }

            fn visit_macro(&mut self, node: &'ast syn::Macro) {
                if self.found {
                    return;
                }
                for &api in self.split_apis {
                    let mut counter = CallCounter {
                        callee: api,
                        count: 0,
                    };
                    counter.visit_macro(node);
                    if counter.count > 0 {
                        self.found = true;
                        return;
                    }
                }
            }
        }

        let mut finder = NonWildcardSplitFinder {
            split_apis,
            found: false,
        };
        finder.visit_block(self.block);
        finder.found
    }

    /// يتحقق من وجود سلسلة نصية حرفية تساوي `expected` بالضبط داخل جسم الدالة.
    pub fn has_string_literal(&self, expected: &str) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::LitStr(node) => node.value() == expected,
            AstEvent::Macro(node) => tokens_contain_lit_str(&node.tokens, expected),
            _ => false,
        })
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

    /// يتحقق من وجود أي تفرّع شرطي (`if` أو `match` أو `let ... else`) داخل جسم الدالة.
    pub fn has_branch(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprIf | AstEvent::ExprMatch(_) | AstEvent::LocalDiverge
            )
        })
    }

    /// يتحقق وفق قائمة سماح صارمة من أن جسم الدالة يقتصر على حسابات أعداد صحيحة بلا تفرّع
    /// (`&`, `|`, `^`, `<<`, `>>`, `+`, `-`, `*`, `!`, التحويلات بين الأعداد الصحيحة،
    /// `wrapping_sub`/`wrapping_add`/`wrapping_neg`/`wrapping_mul`/`bitand`/`bitor`/`bitxor`/`not`،
    /// وحاجز `black_box`) ويرفض أي تفرّع أو حلقة أو فهرسة أو `unsafe` أو إغلاق أو مصفوفة أو
    /// استدعاء دالة مساعدة أو ماكرو.
    pub fn is_branchless_integer_select(&self) -> bool {
        is_branchless_select_block(self.block, None)
    }

    /// يتحقق وفق قائمة سماح صارمة مع الوعي بسياق الملف من أن جسم الدالة يقتصر على حسابات
    /// أعداد صحيحة بلا تفرّع، ويرفض تظليل أو إعادة تعريف `black_box` أو `hint` أو سمات
    /// العمليات البتّية (`BitAnd`, `BitOr`, `BitXor`, `Not`) داخل الملف نفسه.
    pub fn is_branchless_integer_select_in_source(&self, source: &ParsedSource) -> bool {
        is_branchless_select_block(self.block, Some(source))
    }

    /// يتحقق من وجود استدعاء `write_volatile` داخل حلقة (`for`/`while`/`loop`) مرتبطة
    /// بالمخزن `buf_param` وتستقبل مؤشرًا مشتقًا منه (مثل `buf.as_mut_ptr().add(i)` أو `buf.iter_mut()`).
    pub fn has_volatile_zeroize_in_loop(&self, buf_param: &str) -> bool {
        block_has_loop_ptr_call_with_tainted_arg(self.block, &["write_volatile"], &[buf_param])
    }

    /// يتحقق مما إذا كان جسم الدالة ينفّذ كتابة غير متطايرة إلى المخزن `buf_param` أو إلى
    /// مرجع/مؤشر مشتق منه (مثل `*b = 0` أو `buf[i] = 0` أو `fill`/`write`/`write_bytes`).
    pub fn has_non_volatile_write_to_buf(&self, buf_param: &str) -> bool {
        block_has_non_volatile_write_to_buf(self.block, buf_param)
    }

    /// يتحقق من وجود استدعاء `compiler_fence(Ordering::SeqCst)` داخل جسم الدالة.
    pub fn has_compiler_fence_seq_cst(&self) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprCall(call) = ev else {
                return false;
            };
            let Expr::Path(ep) = unwrap_parens_and_groups(&call.func) else {
                return false;
            };
            if !ep
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "compiler_fence")
            {
                return false;
            }
            if call.args.len() != 1 {
                return false;
            }
            let Expr::Path(arg_ep) = unwrap_parens_and_groups(&call.args[0]) else {
                return false;
            };
            arg_ep.qself.is_none()
                && (path_ends_with(&arg_ep.path, &["Ordering", "SeqCst"])
                    || path_ends_with(&arg_ep.path, &["SeqCst"]))
        })
    }

    /// يتحقق من أن جسم `Drop::drop` لا يستخدم `.fill(...)` أو `panicking()` وأنه يمرّر
    /// شريحة مشتقة من `self` (وليس شريحة وهمية مثل `&mut []`) إلى `zeroize_fn`.
    pub fn has_zeroize_drop_on_self(&self, zeroize_fn: &str) -> bool {
        !self.contains_call("fill")
            && !self.contains_call("panicking")
            && self.has_call_with_tainted_arg(&[zeroize_fn], &["self"], &[], &[])
    }

    /// يتحقق من مخالفة جسم دالة اختيار ثابت الزمن (`ct_select`) لقائمة السماح الصارمة الخالية من
    /// التفرّعات والفهرسة والحلقات والمركّبات الشرطية والكتل غير الآمنة.
    pub fn has_index_or_loop_or_bool_combinator(&self) -> bool {
        !self.is_branchless_integer_select()
    }

    /// يتحقق من وجود أي كتلة `unsafe { ... }` داخل جسم الدالة.
    pub fn has_unsafe_block(&self) -> bool {
        any_in_block(self.block, |ev| matches!(ev, AstEvent::ExprUnsafe))
    }

    /// يتحقق من وجود استدعاء للدالة أو الأسلوب `callee` داخل كتلة `unsafe { ... }` صريحة
    /// ضمن جسم الدالة (يشمل التعابير والجمل وأجسام الماكرو المتداخلة داخل `syn::ExprUnsafe`).
    pub fn contains_call_in_unsafe_block(&self, callee: &str) -> bool {
        let mut finder = UnsafeBlockCallFinder {
            callee,
            unsafe_depth: 0,
            found: false,
        };
        finder.visit_block(self.block);
        finder.found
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

    /// يتحقق من وجود أي مقارنة قصيرة الدائرة (`==`/`!=`/`.eq`/`.ne`/`.cmp`/`.partial_cmp`/
    /// `.all`/`.any`/`.try_for_each`/`.try_fold`/`.find`/`.position` والصيغ المؤهّلة/UFCS)
    /// على المعرّفات البذرية `seed_idents` أو مصادر الأسرار (`source_calls`, `source_fields`)
    /// أو المتغيّرات المحلية المربوطة أو المُعاد تعيينها (`Stmt::Local` و`Expr::Assign`)
    /// عبر النطاقات المتداخلة مع استثناء المصارف ثابتة الزمن `safe_ct_calls` وفحص `.len()`.
    pub fn has_short_circuit_on_tainted_bindings(
        &self,
        seed_idents: &[&str],
        source_calls: &[&str],
        source_fields: &[&str],
        safe_ct_calls: &[&str],
    ) -> bool {
        has_short_circuit_on_tainted_bindings(
            self.block,
            seed_idents,
            source_calls,
            source_fields,
            safe_ct_calls,
        )
    }

    fn has_receiver_param(&self) -> bool {
        self.sig.is_some_and(|sig| {
            sig.inputs
                .iter()
                .any(|arg| matches!(arg, FnArg::Receiver(_)))
        })
    }

    /// يتحقق عبر المحلّل الموحّد من وجود أي مقارنة قصيرة الدائرة على معاملات الدالة المسماة
    /// (بما في ذلك `self`) أو أي متغيّر محلي يُنسخ منها أو يُعاد تعيينه بها، مع استثناء المصارف ثابتة الزمن `safe_ct_calls`.
    pub fn has_short_circuit_on_params(&self, safe_ct_calls: &[&str]) -> bool {
        let mut params = self.param_names();
        if self.has_receiver_param() && !params.iter().any(|p| p == "self") {
            params.push("self".to_string());
        }
        let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
        self.has_short_circuit_on_tainted_bindings(&param_refs, &[], &[], safe_ct_calls)
    }

    /// يتحقق من وجود أي مقارنة قصيرة الدائرة (`==`/`!=`/`.eq`/`.ne`/`.cmp`/`.partial_cmp`/
    /// `.all`/`.any`/`.try_for_each`/`.try_fold`/`.find`/`.position` والصيغ المؤهّلة/UFCS)
    /// على مصادر سرية (استدعاءات مثل `compute_educational_gateway_tag` أو حقول مثل `expected_pkce_digest`)
    /// أو على المتغيّرات المحلية المربوطة أو المُعاد تعيينها بها لاحقًا في النطاقات المتداخلة
    /// (`Block`, `Unsafe`, `if`, `else`, `match`, `loop`, `while`, `for`, `Closure`) بما في ذلك
    /// تفكيك الأنماط (Tuple/Struct/Slice/Reference/Or)، دون الإنذار الكاذب على المتغيّرات السابقة
    /// للإعلان أو حقول البنى مثل `rec.tag`.
    pub fn has_short_circuit_on_secret_bindings(
        &self,
        source_calls: &[&str],
        source_fields: &[&str],
        safe_ct_calls: &[&str],
    ) -> bool {
        has_short_circuit_on_secret_bindings(self.block, source_calls, source_fields, safe_ct_calls)
    }

    /// يتحقق من تدفّق قيمة سرّية (ناتجة عن `source_calls` أو `source_fields` أو متغيّر محلي
    /// مربوط/مُعاد تعيينه بها في النطاقات المتداخلة) كوسيط أو مُستقبِل لاستدعاء إحدى الدوال
    /// أو الأساليب في `target_calls` (لإحباط استدعاءات `ct_eq` الوهمية).
    pub fn has_call_with_secret_arg(
        &self,
        target_calls: &[&str],
        source_calls: &[&str],
        source_fields: &[&str],
    ) -> bool {
        block_has_call_with_secret_arg(self.block, target_calls, source_calls, source_fields)
    }

    /// يتحقق من تدفّق قيمة ملوَّثة (من `seed_idents` أو `source_calls` أو `source_fields` أو
    /// متغيّرات محلية مشتقة منها) كوسيط أو مُستقبِل لاستدعاء إحدى الدوال في `target_calls`
    /// (مثل التحقق من مرور التراكم السري عبر `black_box` بدل استدعاء وهمي مثل `black_box(0u8)`).
    pub fn has_call_with_tainted_arg(
        &self,
        target_calls: &[&str],
        seed_idents: &[&str],
        source_calls: &[&str],
        source_fields: &[&str],
    ) -> bool {
        block_has_call_with_tainted_arg(
            self.block,
            target_calls,
            seed_idents,
            source_calls,
            source_fields,
        )
    }

    /// يتحقق من تدفّق أحد معاملات الدالة (بما في ذلك `self`) أو متغيّر مشتق منها كوسيط أو
    /// مُستقبِل لاستدعاء إحدى الدوال في `target_calls`.
    pub fn has_call_with_tainted_param_arg(&self, target_calls: &[&str]) -> bool {
        let mut params = self.param_names();
        if self.has_receiver_param() && !params.iter().any(|p| p == "self") {
            params.push("self".to_string());
        }
        let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
        self.has_call_with_tainted_arg(target_calls, &param_refs, &[], &[])
    }

    /// يتحقق من وجود معامل بتّي ثنائي (`^`, `|`, `&`, `<<`, `>>`, `^=`, `|=`, `&=`)
    /// أو استدعاء دالة السمة المكافئة (مثل `u8::bitor`, `BitOr::bitor`, `u8::bitxor`, `.bitor(...)`).
    pub fn has_bitwise_op_or_trait_fn(&self, op: &str) -> bool {
        if self.has_bitwise_op(op) {
            return true;
        }
        let trait_methods: &[&str] = match op {
            "|" | "|=" => &["bitor", "bitor_assign"],
            "^" | "^=" => &["bitxor", "bitxor_assign"],
            "&" | "&=" => &["bitand", "bitand_assign"],
            "<<" | "<<=" => &["shl", "shl_assign"],
            ">>" | ">>=" => &["shr", "shr_assign"],
            _ => return false,
        };
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprMethodCall(mc) => trait_methods.iter().any(|&m| mc.method == m),
            AstEvent::Path(path) => path
                .segments
                .last()
                .is_some_and(|seg| trait_methods.iter().any(|&m| seg.ident == m)),
            _ => false,
        })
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
        block_has_generic_type_usage(self.block, outer, inner)
    }

    /// يتحقق من وجود استدعاء للدالة `callee` يرتبط بالنوع المُعمَّم `outer<inner>` (إما عبر وسيط نوع
    /// turbofish مثل `size_of::<Ticket<LocalOnly>>()` أو بتمرير تعبير أو متغيّر محلي مربوط بـ `outer<inner>`
    /// مثل `let t: Ticket<LocalOnly> = ...; assert_send(&t)` أو `let t = Ticket::<LocalOnly>::new(...); assert_send(&t)`).
    pub fn has_call_with_generic_type_arg(&self, callee: &str, outer: &str, inner: &str) -> bool {
        block_has_call_with_generic_type_arg(self.block, callee, outer, inner)
    }

    /// يتحقق من أن جسم الدالة ينشئ استعارة شريحة مشتركة من أحد المعرّفات في `source_idents`
    /// (مثل `let prefix = &r[..4];` أو `let p = &log[0..4];`) ويستخدم ذلك المتغيّر المربوط
    /// داخل استدعاء `assert_eq!` في النطاق النشط نفسه.
    pub fn has_shared_slice_borrow_in_assert_eq(&self, source_idents: &[&str]) -> bool {
        block_has_shared_slice_borrow_in_assert_eq(self.block, source_idents)
    }
}

// ============================================================================
// أدوات مساعدة داخلية مشتركة لتجريد #[cfg(test)] والمطابقة على الـ AST
// ============================================================================

fn strip_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn collect_use_aliases(file: &File) -> HashMap<String, Vec<String>> {
    struct UseAliasCollector {
        aliases: HashMap<String, Vec<String>>,
    }

    impl UseAliasCollector {
        fn walk_tree(&mut self, tree: &UseTree, parent: Option<&str>) {
            match tree {
                UseTree::Path(p) => {
                    let seg = p.ident.to_string();
                    self.walk_tree(&p.tree, Some(&seg));
                }
                UseTree::Group(g) => {
                    for item in &g.items {
                        self.walk_tree(item, parent);
                    }
                }
                UseTree::Rename(r) => {
                    let target = if r.ident == "self" {
                        parent.map(ToString::to_string)
                    } else {
                        Some(r.ident.to_string())
                    };
                    let alias = r.rename.to_string();
                    if let Some(target_name) = target
                        && alias != "_"
                        && alias != target_name
                    {
                        let entry = self.aliases.entry(alias).or_default();
                        if !entry.contains(&target_name) {
                            entry.push(target_name);
                        }
                    }
                }
                UseTree::Name(_) | UseTree::Glob(_) => {}
            }
        }
    }

    impl<'ast> Visit<'ast> for UseAliasCollector {
        fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
            self.walk_tree(&node.tree, None);
        }
    }

    let mut collector = UseAliasCollector {
        aliases: HashMap::new(),
    };
    collector.visit_file(file);
    collector.aliases
}

fn ident_matches_with_aliases(
    ident: &proc_macro2::Ident,
    target: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    if ident == target {
        return true;
    }
    if aliases.is_empty() {
        return false;
    }
    let start = ident.to_string();
    let mut visited = HashSet::new();
    let mut stack = vec![start];
    let mut steps = 0usize;
    while let Some(cur) = stack.pop() {
        if steps >= 32 {
            break;
        }
        steps += 1;
        if !visited.insert(cur.clone()) {
            continue;
        }
        if let Some(targets) = aliases.get(&cur) {
            for next in targets {
                if next == target {
                    return true;
                }
                if !visited.contains(next) {
                    stack.push(next.clone());
                }
            }
        }
    }
    false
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

const MAX_ATTR_UNWRAP_DEPTH: usize = 16;

#[allow(dead_code)]
pub(crate) fn attrs_have_derive(attrs: &[Attribute], trait_name: &str) -> bool {
    attrs_have_derive_with_aliases(attrs, trait_name, &HashMap::new())
}

pub(crate) fn attrs_have_derive_with_aliases(
    attrs: &[Attribute],
    trait_name: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    attrs_have_derive_with_aliases_polarity(attrs, trait_name, aliases, CfgPolarity::MustHold)
}

pub(crate) fn attrs_may_have_derive_with_aliases(
    attrs: &[Attribute],
    trait_name: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    attrs_have_derive_with_aliases_polarity(attrs, trait_name, aliases, CfgPolarity::MayHold)
}

fn attrs_have_derive_with_aliases_polarity(
    attrs: &[Attribute],
    trait_name: &str,
    aliases: &HashMap<String, Vec<String>>,
    polarity: CfgPolarity,
) -> bool {
    attrs.iter().any(|attr| {
        any_effective_meta_with_polarity(&attr.meta, polarity, &mut |meta| {
            let Meta::List(list) = meta else {
                return false;
            };
            if !list.path.is_ident("derive") {
                return false;
            }
            let mut matched = false;
            let _ =
                list.parse_nested_meta(|nested| {
                    if nested.path.segments.last().is_some_and(|seg| {
                        ident_matches_with_aliases(&seg.ident, trait_name, aliases)
                    }) {
                        matched = true;
                    }
                    Ok(())
                });
            matched
        })
    })
}

fn attrs_have_non_exhaustive(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        any_effective_meta_with_polarity(
            &attr.meta,
            CfgPolarity::MustHold,
            &mut |meta| matches!(meta, Meta::Path(path) if path.is_ident("non_exhaustive")),
        )
    })
}

fn attrs_have_repr(attrs: &[Attribute], expected_compact: &str) -> bool {
    attrs.iter().any(|attr| {
        any_effective_meta_with_polarity(&attr.meta, CfgPolarity::MustHold, &mut |meta| {
            let Meta::List(list) = meta else {
                return false;
            };
            if !list.path.is_ident("repr") {
                return false;
            }
            let Ok(items) =
                Punctuated::<Meta, Token![,]>::parse_terminated.parse2(list.tokens.clone())
            else {
                return false;
            };
            items
                .iter()
                .any(|item| strip_ws(&item.to_token_stream().to_string()) == expected_compact)
        })
    })
}

fn meta_allows_lint(meta: &Meta, lint_name: &str) -> bool {
    any_effective_meta_with_polarity(meta, CfgPolarity::MayHold, &mut |effective| {
        let Meta::List(list) = effective else {
            return false;
        };
        let is_allow_or_expect = list
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "allow" || seg.ident == "expect");
        if !is_allow_or_expect {
            return false;
        }

        let mut matched = false;
        let _ = list.parse_nested_meta(|nested| {
            if nested.input.peek(Token![=]) {
                let _ = nested.value()?.parse::<Expr>()?;
                return Ok(());
            }
            if nested.input.peek(syn::token::Paren) {
                let content;
                syn::parenthesized!(content in nested.input);
                let _: TokenStream = content.parse()?;
                return Ok(());
            }
            if nested
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == lint_name)
            {
                matched = true;
            }
            Ok(())
        });
        matched
    })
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
        if cfg::attrs_cfg_is_false_in_prod(&attrs) {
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
            if r.rename == "_" {
                return false;
            }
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

fn walk_use_tree_glob<'ast>(
    tree: &'ast UseTree,
    prefix: &[&str],
    current: &mut Vec<&'ast proc_macro2::Ident>,
) -> bool {
    match tree {
        UseTree::Path(p) => {
            current.push(&p.ident);
            let found = walk_use_tree_glob(&p.tree, prefix, current);
            current.pop();
            found
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|item| walk_use_tree_glob(item, prefix, current)),
        UseTree::Glob(_) => {
            current.len() == prefix.len()
                && current
                    .iter()
                    .zip(prefix.iter())
                    .all(|(ident, expected)| *ident == expected)
        }
        UseTree::Name(_) | UseTree::Rename(_) => false,
    }
}

fn collect_use_tree_aliases_for_path<'ast>(
    tree: &'ast UseTree,
    target_path: &[&str],
    current: &mut Vec<&'ast proc_macro2::Ident>,
    out: &mut Vec<String>,
) {
    let matches_exact = |segs: &[&proc_macro2::Ident]| {
        segs.len() == target_path.len()
            && segs
                .iter()
                .zip(target_path.iter())
                .all(|(ident, expected)| *ident == expected)
    };

    match tree {
        UseTree::Path(p) => {
            current.push(&p.ident);
            collect_use_tree_aliases_for_path(&p.tree, target_path, current, out);
            current.pop();
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree_aliases_for_path(item, target_path, current, out);
            }
        }
        UseTree::Name(n) => {
            if n.ident == "self" {
                if matches_exact(current)
                    && let Some(last) = current.last()
                {
                    let name = last.to_string();
                    if !out.contains(&name) {
                        out.push(name);
                    }
                }
            } else {
                current.push(&n.ident);
                if matches_exact(current) {
                    let name = n.ident.to_string();
                    if !out.contains(&name) {
                        out.push(name);
                    }
                }
                current.pop();
            }
        }
        UseTree::Rename(r) => {
            if r.rename == "_" {
                return;
            }
            if r.ident == "self" {
                if matches_exact(current) {
                    let alias = r.rename.to_string();
                    if !out.contains(&alias) {
                        out.push(alias);
                    }
                }
            } else {
                current.push(&r.ident);
                if matches_exact(current) {
                    let alias = r.rename.to_string();
                    if !out.contains(&alias) {
                        out.push(alias);
                    }
                }
                current.pop();
            }
        }
        UseTree::Glob(_) => {}
    }
}

fn pat_binds_ident(pat: &Pat, name: &str) -> bool {
    match pat {
        Pat::Ident(pi) => {
            pi.ident == name
                || pi
                    .subpat
                    .as_ref()
                    .is_some_and(|(_, sub)| pat_binds_ident(sub, name))
        }
        Pat::Tuple(pt) => pt.elems.iter().any(|p| pat_binds_ident(p, name)),
        Pat::TupleStruct(pts) => pts.elems.iter().any(|p| pat_binds_ident(p, name)),
        Pat::Struct(ps) => ps.fields.iter().any(|f| pat_binds_ident(&f.pat, name)),
        Pat::Slice(ps) => ps.elems.iter().any(|p| pat_binds_ident(p, name)),
        Pat::Reference(pr) => pat_binds_ident(&pr.pat, name),
        Pat::Type(pt) => pat_binds_ident(&pt.pat, name),
        Pat::Paren(pp) => pat_binds_ident(&pp.pat, name),
        Pat::Or(po) => po.cases.iter().any(|p| pat_binds_ident(p, name)),
        _ => false,
    }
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

fn expr_plain_ident(expr: &Expr) -> Option<&proc_macro2::Ident> {
    match unwrap_transparent_expr(expr) {
        Expr::Path(ExprPath { path, .. }) => path.get_ident(),
        _ => None,
    }
}

fn expr_is_plain_ident(expr: &Expr, ident: &str) -> bool {
    expr_plain_ident(expr).is_some_and(|id| id == ident)
}

fn unwrap_parens_and_groups(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

fn expr_int_literal(expr: &Expr) -> Option<u128> {
    match unwrap_parens_and_groups(expr) {
        Expr::Lit(ExprLit {
            lit: Lit::Int(li), ..
        }) => li.base10_parse::<u128>().ok(),
        _ => None,
    }
}

fn path_args_have_type_root(args: &PathArguments, type_name: &str) -> bool {
    let PathArguments::AngleBracketed(ab) = args else {
        return false;
    };
    ab.args.iter().any(|arg| {
        matches!(
            arg,
            GenericArgument::Type(ty) if type_root_ident(ty).as_deref() == Some(type_name)
        )
    })
}

fn path_args_have_const_int(args: &PathArguments, value: u128) -> bool {
    let PathArguments::AngleBracketed(ab) = args else {
        return false;
    };
    ab.args.iter().any(|arg| {
        matches!(
            arg,
            GenericArgument::Const(expr) if expr_int_literal(expr) == Some(value)
        )
    })
}

fn pat_has_mut_binding(pat: &Pat, ident: &str) -> bool {
    match pat {
        Pat::Ident(pi) => {
            (pi.mutability.is_some() && pi.ident == ident)
                || pi
                    .subpat
                    .as_ref()
                    .is_some_and(|(_, sub)| pat_has_mut_binding(sub, ident))
        }
        Pat::Type(pt) => pat_has_mut_binding(&pt.pat, ident),
        Pat::Reference(pr) => pat_has_mut_binding(&pr.pat, ident),
        Pat::Paren(pp) => pat_has_mut_binding(&pp.pat, ident),
        Pat::Tuple(pt) => pt.elems.iter().any(|e| pat_has_mut_binding(e, ident)),
        Pat::TupleStruct(pts) => pts.elems.iter().any(|e| pat_has_mut_binding(e, ident)),
        Pat::Struct(ps) => ps.fields.iter().any(|f| pat_has_mut_binding(&f.pat, ident)),
        Pat::Slice(ps) => ps.elems.iter().any(|e| pat_has_mut_binding(e, ident)),
        Pat::Or(po) => po.cases.iter().any(|c| pat_has_mut_binding(c, ident)),
        _ => false,
    }
}

fn pat_is_slice_with_named_bindings(pat: &Pat, min_bindings: usize) -> bool {
    match pat {
        Pat::Type(pt) => pat_is_slice_with_named_bindings(&pt.pat, min_bindings),
        Pat::Reference(pr) => pat_is_slice_with_named_bindings(&pr.pat, min_bindings),
        Pat::Paren(pp) => pat_is_slice_with_named_bindings(&pp.pat, min_bindings),
        Pat::Slice(ps) => {
            let mut named = Vec::new();
            for elem in &ps.elems {
                collect_pat_idents(elem, &mut named);
            }
            named.len() >= min_bindings
        }
        Pat::Or(po) => po
            .cases
            .iter()
            .any(|c| pat_is_slice_with_named_bindings(c, min_bindings)),
        _ => false,
    }
}

fn collect_ref_mut_pat_idents(pat: &Pat, out: &mut Vec<String>) {
    match pat {
        Pat::Ident(pi) => {
            if pi.by_ref.is_some() && pi.mutability.is_some() {
                let s = pi.ident.to_string();
                if s != "_" && !out.contains(&s) {
                    out.push(s);
                }
            }
            if let Some((_, sub)) = &pi.subpat {
                collect_ref_mut_pat_idents(sub, out);
            }
        }
        Pat::Type(pt) => collect_ref_mut_pat_idents(&pt.pat, out),
        Pat::Reference(pr) => collect_ref_mut_pat_idents(&pr.pat, out),
        Pat::Paren(pp) => collect_ref_mut_pat_idents(&pp.pat, out),
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                collect_ref_mut_pat_idents(elem, out);
            }
        }
        Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                collect_ref_mut_pat_idents(elem, out);
            }
        }
        Pat::Struct(ps) => {
            for field in &ps.fields {
                collect_ref_mut_pat_idents(&field.pat, out);
            }
        }
        Pat::Slice(ps) => {
            for elem in &ps.elems {
                collect_ref_mut_pat_idents(elem, out);
            }
        }
        Pat::Or(po) => {
            for case in &po.cases {
                collect_ref_mut_pat_idents(case, out);
            }
        }
        _ => {}
    }
}

fn pat_is_slice_with_ref_mut_bindings(pat: &Pat, min_bindings: usize) -> bool {
    match pat {
        Pat::Type(pt) => pat_is_slice_with_ref_mut_bindings(&pt.pat, min_bindings),
        Pat::Reference(pr) => pat_is_slice_with_ref_mut_bindings(&pr.pat, min_bindings),
        Pat::Paren(pp) => pat_is_slice_with_ref_mut_bindings(&pp.pat, min_bindings),
        Pat::Slice(ps) => {
            let mut named = Vec::new();
            for elem in &ps.elems {
                collect_ref_mut_pat_idents(elem, &mut named);
            }
            named.len() >= min_bindings
        }
        Pat::Or(po) => po
            .cases
            .iter()
            .any(|c| pat_is_slice_with_ref_mut_bindings(c, min_bindings)),
        _ => false,
    }
}

fn expr_is_mut_slice_borrow_of(expr: &Expr, target_ident: &str) -> bool {
    match unwrap_parens_and_groups(expr) {
        Expr::Reference(er) if er.mutability.is_some() => {
            match unwrap_parens_and_groups(&er.expr) {
                Expr::Path(ep) => ep.path.is_ident(target_ident),
                Expr::Index(idx) => {
                    matches!(
                        unwrap_parens_and_groups(&idx.expr),
                        Expr::Path(ep) if ep.path.is_ident(target_ident)
                    ) && matches!(unwrap_parens_and_groups(&idx.index), Expr::Range(_))
                }
                _ => false,
            }
        }
        Expr::MethodCall(mc) if mc.method == "as_mut_slice" && mc.args.is_empty() => {
            expr_is_plain_ident(&mc.receiver, target_ident)
        }
        _ => false,
    }
}

const PRIMITIVE_INT_IDENTS: &[&str] = &[
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
];

const BITWISE_TRAIT_IDENTS: &[&str] = &["BitAnd", "BitOr", "BitXor", "Not"];

fn type_is_primitive_int(ty: &Type) -> bool {
    match unwrap_transparent_type(ty) {
        Type::Path(tp) => {
            tp.qself.is_none()
                && tp
                    .path
                    .get_ident()
                    .is_some_and(|id| PRIMITIVE_INT_IDENTS.iter().any(|&want| id == want))
        }
        _ => false,
    }
}

fn pat_is_simple_select_binding(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::Ident(pi) => pi.subpat.is_none() && pi.by_ref.is_none(),
        Pat::Paren(pp) => pat_is_simple_select_binding(&pp.pat),
        Pat::Type(pt) => pat_is_simple_select_binding(&pt.pat) && type_is_primitive_int(&pt.ty),
        _ => false,
    }
}

fn expected_branchless_method_call_arity(method: &proc_macro2::Ident) -> Option<usize> {
    if method == "wrapping_neg" || method == "not" {
        Some(0)
    } else if method == "wrapping_sub"
        || method == "wrapping_add"
        || method == "wrapping_mul"
        || method == "bitand"
        || method == "bitor"
        || method == "bitxor"
    {
        Some(1)
    } else {
        None
    }
}

fn bitwise_trait_for_method(method: &proc_macro2::Ident) -> Option<&'static str> {
    if method == "bitand" {
        Some("BitAnd")
    } else if method == "bitor" {
        Some("BitOr")
    } else if method == "bitxor" {
        Some("BitXor")
    } else if method == "not" {
        Some("Not")
    } else {
        None
    }
}

fn use_tree_shadows_ident(
    tree: &UseTree,
    target_ident: &str,
    allowed_std_paths: &[&[&str]],
    prefix: &mut Vec<String>,
) -> bool {
    let path_is_allowed = |segs: &[String]| {
        allowed_std_paths.iter().any(|allowed| {
            segs.len() == allowed.len()
                && segs
                    .iter()
                    .zip(allowed.iter())
                    .all(|(seg, want)| seg == want)
        })
    };

    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            let shadowed = use_tree_shadows_ident(&p.tree, target_ident, allowed_std_paths, prefix);
            prefix.pop();
            shadowed
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|item| use_tree_shadows_ident(item, target_ident, allowed_std_paths, prefix)),
        UseTree::Name(n) => {
            if n.ident == "self" {
                prefix.last().is_some_and(|last| last == target_ident) && !path_is_allowed(prefix)
            } else if n.ident == target_ident {
                prefix.push(n.ident.to_string());
                let shadowed = !path_is_allowed(prefix);
                prefix.pop();
                shadowed
            } else {
                false
            }
        }
        UseTree::Rename(r) => {
            if r.rename != target_ident {
                return false;
            }
            if r.ident == "self" {
                !path_is_allowed(prefix)
            } else {
                prefix.push(r.ident.to_string());
                let shadowed = !path_is_allowed(prefix);
                prefix.pop();
                shadowed
            }
        }
        UseTree::Glob(_) => false,
    }
}

fn file_shadows_branchless_ident(
    file: &File,
    target_ident: &str,
    allowed_std_paths: &[&[&str]],
) -> bool {
    struct ShadowFinder<'a> {
        target_ident: &'a str,
        allowed_std_paths: &'a [&'a [&'a str]],
        shadowed: bool,
    }

    impl<'ast> Visit<'ast> for ShadowFinder<'_> {
        fn visit_item(&mut self, node: &'ast Item) {
            if self.shadowed {
                return;
            }
            let defines_target = match node {
                Item::Fn(i) => i.sig.ident == self.target_ident,
                Item::Struct(i) => i.ident == self.target_ident,
                Item::Enum(i) => i.ident == self.target_ident,
                Item::Trait(i) => i.ident == self.target_ident,
                Item::Type(i) => i.ident == self.target_ident,
                Item::Mod(i) => i.ident == self.target_ident,
                Item::Const(i) => i.ident == self.target_ident,
                Item::Static(i) => i.ident == self.target_ident,
                Item::Union(i) => i.ident == self.target_ident,
                Item::ForeignMod(fm) => fm.items.iter().any(|fi| match fi {
                    ForeignItem::Fn(f) => f.sig.ident == self.target_ident,
                    ForeignItem::Static(s) => s.ident == self.target_ident,
                    ForeignItem::Type(t) => t.ident == self.target_ident,
                    _ => false,
                }),
                Item::Use(u) => {
                    let mut prefix = Vec::new();
                    use_tree_shadows_ident(
                        &u.tree,
                        self.target_ident,
                        self.allowed_std_paths,
                        &mut prefix,
                    )
                }
                _ => false,
            };
            if defines_target {
                self.shadowed = true;
                return;
            }
            syn::visit::visit_item(self, node);
        }
    }

    let mut finder = ShadowFinder {
        target_ident,
        allowed_std_paths,
        shadowed: false,
    };
    finder.visit_file(file);
    finder.shadowed
}

fn source_shadows_branchless_ident(
    source: Option<&ParsedSource>,
    target_ident: &str,
    allowed_std_paths: &[&[&str]],
) -> bool {
    source.is_some_and(|parsed| {
        file_shadows_branchless_ident(&parsed.file, target_ident, allowed_std_paths)
    })
}

fn is_branchless_select_block(block: &Block, source: Option<&ParsedSource>) -> bool {
    if block.stmts.is_empty() {
        return false;
    }
    block
        .stmts
        .iter()
        .all(|stmt| is_branchless_select_stmt(stmt, source))
}

fn is_branchless_select_stmt(stmt: &syn::Stmt, source: Option<&ParsedSource>) -> bool {
    match stmt {
        syn::Stmt::Local(local) => {
            let Some(init) = &local.init else {
                return false;
            };
            init.diverge.is_none()
                && pat_is_simple_select_binding(&local.pat)
                && is_branchless_select_expr(&init.expr, source)
        }
        syn::Stmt::Expr(expr, _) => is_branchless_select_expr(expr, source),
        syn::Stmt::Item(_) | syn::Stmt::Macro(_) => false,
    }
}

fn is_branchless_select_expr(expr: &Expr, source: Option<&ParsedSource>) -> bool {
    match expr {
        Expr::Paren(ep) => is_branchless_select_expr(&ep.expr, source),
        Expr::Group(eg) => is_branchless_select_expr(&eg.expr, source),
        Expr::Block(eb) => eb.label.is_none() && is_branchless_select_block(&eb.block, source),
        Expr::Path(ep) => ep.qself.is_none() && ep.path.get_ident().is_some(),
        Expr::Lit(ExprLit {
            lit: Lit::Int(_), ..
        }) => true,
        Expr::Cast(ec) => {
            type_is_primitive_int(&ec.ty) && is_branchless_select_expr(&ec.expr, source)
        }
        Expr::Unary(eu) => {
            matches!(eu.op, UnOp::Not(_) | UnOp::Neg(_))
                && is_branchless_select_expr(&eu.expr, source)
        }
        Expr::Binary(eb) => {
            matches!(
                eb.op,
                BinOp::BitAnd(_)
                    | BinOp::BitOr(_)
                    | BinOp::BitXor(_)
                    | BinOp::Shl(_)
                    | BinOp::Shr(_)
                    | BinOp::Add(_)
                    | BinOp::Sub(_)
                    | BinOp::Mul(_)
                    | BinOp::BitAndAssign(_)
                    | BinOp::BitOrAssign(_)
                    | BinOp::BitXorAssign(_)
                    | BinOp::ShlAssign(_)
                    | BinOp::ShrAssign(_)
                    | BinOp::AddAssign(_)
                    | BinOp::SubAssign(_)
                    | BinOp::MulAssign(_)
            ) && is_branchless_select_expr(&eb.left, source)
                && is_branchless_select_expr(&eb.right, source)
        }
        Expr::Assign(ea) => {
            matches!(
                unwrap_parens_and_groups(&ea.left),
                Expr::Path(ep) if ep.qself.is_none() && ep.path.get_ident().is_some()
            ) && is_branchless_select_expr(&ea.right, source)
        }
        Expr::Return(er) => er
            .expr
            .as_deref()
            .is_some_and(|e| is_branchless_select_expr(e, source)),
        Expr::MethodCall(mc) => {
            if mc.turbofish.is_some()
                || expected_branchless_method_call_arity(&mc.method) != Some(mc.args.len())
            {
                return false;
            }
            if let Some(trait_name) = bitwise_trait_for_method(&mc.method)
                && source_shadows_branchless_ident(
                    source,
                    trait_name,
                    &[&["std", "ops", trait_name], &["core", "ops", trait_name]],
                )
            {
                return false;
            }
            is_branchless_select_expr(&mc.receiver, source)
                && mc
                    .args
                    .iter()
                    .all(|arg| is_branchless_select_expr(arg, source))
        }
        Expr::Call(ec) => is_branchless_select_call(ec, source),
        _ => false,
    }
}

fn is_allowed_bitwise_trait_path(seg_refs: &[&str], source: Option<&ParsedSource>) -> bool {
    match seg_refs {
        [trait_name] if BITWISE_TRAIT_IDENTS.contains(trait_name) => {
            !source_shadows_branchless_ident(
                source,
                trait_name,
                &[&["std", "ops", trait_name], &["core", "ops", trait_name]],
            )
        }
        ["ops", trait_name] if BITWISE_TRAIT_IDENTS.contains(trait_name) => {
            !source_shadows_branchless_ident(source, "ops", &[&["std", "ops"], &["core", "ops"]])
        }
        ["core", "ops", trait_name] if BITWISE_TRAIT_IDENTS.contains(trait_name) => {
            !source_shadows_branchless_ident(source, "core", &[])
        }
        ["std", "ops", trait_name] if BITWISE_TRAIT_IDENTS.contains(trait_name) => {
            !source_shadows_branchless_ident(source, "std", &[])
        }
        _ => false,
    }
}

fn is_branchless_select_call(call: &syn::ExprCall, source: Option<&ParsedSource>) -> bool {
    let Expr::Path(ep) = unwrap_parens_and_groups(&call.func) else {
        return false;
    };
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    let segs: Vec<String> = ep
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();

    // Allow `black_box(x)` / `hint::black_box(x)` / `core::hint::black_box(x)` / `std::hint::black_box(x)`
    if last.ident == "black_box" && ep.qself.is_none() {
        let valid_black_box_path = match seg_refs.as_slice() {
            ["black_box"] => !source_shadows_branchless_ident(
                source,
                "black_box",
                &[
                    &["std", "hint", "black_box"],
                    &["core", "hint", "black_box"],
                ],
            ),
            ["hint", "black_box"] => !source_shadows_branchless_ident(
                source,
                "hint",
                &[&["std", "hint"], &["core", "hint"]],
            ),
            ["core", "hint", "black_box"] => !source_shadows_branchless_ident(source, "core", &[]),
            ["std", "hint", "black_box"] => !source_shadows_branchless_ident(source, "std", &[]),
            _ => false,
        };
        return valid_black_box_path
            && call.args.len() == 1
            && call
                .args
                .iter()
                .all(|arg| is_branchless_select_expr(arg, source));
    }

    // Allow explicit primitive integer or bitwise trait calls like `u8::wrapping_sub(0, x)`
    // or `BitOr::bitor(a, b)` or `<u8 as BitXor>::bitxor(a, b)`.
    let Some(expected_arity) = expected_branchless_method_call_arity(&last.ident).map(|n| n + 1)
    else {
        return false;
    };
    if call.args.len() != expected_arity {
        return false;
    }

    let receiver_ok = if let Some(qself) = &ep.qself {
        if !type_is_primitive_int(&qself.ty) {
            false
        } else if qself.position == 0 {
            seg_refs.len() == 1
        } else {
            qself.position == seg_refs.len() - 1
                && is_allowed_bitwise_trait_path(&seg_refs[..qself.position], source)
        }
    } else if seg_refs.len() == 2 && PRIMITIVE_INT_IDENTS.contains(&seg_refs[0]) {
        true
    } else if seg_refs.len() >= 2 {
        is_allowed_bitwise_trait_path(&seg_refs[..seg_refs.len() - 1], source)
    } else {
        false
    };

    receiver_ok
        && call
            .args
            .iter()
            .all(|arg| is_branchless_select_expr(arg, source))
}
