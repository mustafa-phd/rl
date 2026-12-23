//! استعلامات شجرة الصياغة المجردة (`syn` 2 AST) لفحص الثوابت البنيوية في Rust 2024.

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, BinOp, Block, Expr, ExprBinary, ExprCall, ExprCast, ExprField, ExprForLoop,
    ExprIndex, ExprLit, ExprLoop, ExprMatch, ExprMethodCall, ExprPath, ExprRawAddr, ExprReference,
    ExprUnary, ExprUnsafe, ExprWhile, File, FnArg, GenericParam, ImplItem, ImplItemFn, Item,
    ItemFn, ItemImpl, ItemStruct, ItemTrait, ItemUse, Lifetime, Lit, Local, Macro, Member, Meta,
    Pat, Path, Signature, Stmt, Token, TraitItemFn, Type, TypeParamBound, UnOp, UseTree,
    Visibility,
};

/// تمثيل مصدري مُحلَّل عبر `syn` 2 مع تجريد عناصر `#[cfg(test)]` والاحتفاظ بالأسطر الخام.
pub struct ParsedSource {
    file: File,
    raw_lines: Vec<String>,
}

/// تمثيل جسم دالة أو أسلوب مستخرج من شجرة الـ AST.
#[derive(Clone)]
pub struct FnBody {
    vis: Visibility,
    sig: Option<Signature>,
    attrs: Vec<Attribute>,
    block: Block,
}

/// تمثيل كتلة تطبيق ذاتي `impl<...> TypeName<...> { ... }`.
#[derive(Clone)]
pub struct ImplQuery {
    item: ItemImpl,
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

    /// يعيد الأسطر الخام للمصدر الأصلي (تُستخدم لفحص تعليقات `// SAFETY:`).
    pub fn raw_lines(&self) -> &[String] {
        &self.raw_lines
    }

    /// يستخرج جميع تعريفات `fn <name>` الإنتاجية (سواءً دوال حرة أو أساليب داخل `impl` أو `mod`).
    pub fn fn_bodies(&self, name: &str) -> Vec<FnBody> {
        let mut collector = FnCollector {
            target: name,
            found: Vec::new(),
        };
        collector.visit_file(&self.file);
        collector.found
    }

    /// يستخرج أول تعريف إنتاجي للدالة `fn <name>`.
    pub fn fn_body(&self, name: &str) -> Option<FnBody> {
        self.fn_bodies(name).into_iter().next()
    }

    /// يستخرج تعريفًا إنتاجيًا وحيدًا للدالة `fn <name>` ويرفض التعريفات الوهمية المكرّرة.
    pub fn unique_fn_body(&self, file_label: &str, fn_name: &str) -> Result<FnBody, String> {
        let mut bodies = self.fn_bodies(fn_name);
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
        Ok(bodies.remove(0))
    }

    /// يستخرج جسم أسلوب محدّد داخل `impl <type_name>`.
    pub fn method_body(&self, type_name: &str, method_name: &str) -> Option<FnBody> {
        for imp in self.inherent_impls(type_name) {
            if let Some(body) = imp.method_body(method_name) {
                return Some(body);
            }
        }
        None
    }

    /// يستخرج جميع كتل التطبيق الذاتي `impl<...> TypeName<...> { ... }` دون تطبيقات السمات.
    pub fn inherent_impls(&self, type_name: &str) -> Vec<ImplQuery> {
        let mut collector = InherentImplCollector {
            target: type_name,
            found: Vec::new(),
        };
        collector.visit_file(&self.file);
        collector.found
    }

    /// يستخرج جسم `Drop::drop` للنوع المحدد `type_name`.
    pub fn drop_impl_body(&self, type_name: &str) -> Option<FnBody> {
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

    /// يتحقق من وجود `pub struct <name>(());` (وحدة مغلقة بحقل خاص `()`).
    pub fn has_pub_sealed_unit_struct(&self, name: &str) -> bool {
        let mut finder = SealedStructFinder {
            target: name,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق من وجود `trait <trait_name>` يرث من `supertrait_snippet` (مثل `sealed::Sealed` أو `Sized`).
    pub fn has_trait_with_supertrait(&self, trait_name: &str, supertrait_snippet: &str) -> bool {
        let expected = strip_ws(supertrait_snippet);
        let mut finder = TraitSupertraitFinder {
            target: trait_name,
            expected,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق من وجود `impl <trait_name> for <type_name>`.
    pub fn has_trait_impl_for(&self, trait_name: &str, type_name: &str) -> bool {
        let mut finder = TraitImplFinder {
            trait_name,
            type_name,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق من وجود سمة Rust 2024 `#[unsafe(<name>)]` أو `#[unsafe(<name> = "<value>")]`.
    pub fn has_unsafe_attr(&self, attr_name: &str, expected_value: Option<&str>) -> bool {
        let mut finder = UnsafeAttrFinder {
            attr_name,
            expected_value,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق من وجود `extern "<abi>" fn <fn_name>` (مع خيار اشتراط `pub`).
    pub fn has_extern_fn(&self, abi: &str, fn_name: &str, require_pub: bool) -> bool {
        let mut finder = ExternFnFinder {
            abi,
            fn_name,
            require_pub,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق من وجود `#[allow(<lint_name>)]` أو `#![allow(<lint_name>)]`.
    pub fn has_allow_lint(&self, lint_name: &str) -> bool {
        let mut finder = AllowLintFinder {
            lint_name,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق من وجود معرّف مستقل في شجرة الـ AST (دون التطابق مع التعليقات أو السلاسل النصية).
    pub fn contains_ident(&self, ident: &str) -> bool {
        let mut finder = IdentFinder {
            target: ident,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق من وجود مسار يطابق المقاطع المعطاة متتاليةً (مثل `&["core", "fmt"]` أو `&["Box", "leak"]`).
    pub fn contains_path(&self, segments: &[&str]) -> bool {
        let mut finder = PathFinder {
            segments,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق من وجود بادئة مسار متتالية (مثل `&["core", "fmt"]`) داخل شجرة `use`
    /// (`Path`, `Group`, `Name`, `Rename`, `Glob`) أو في بداية أي مسار `syn::Path`.
    pub fn contains_use_or_path_prefix(&self, prefix: &[&str]) -> bool {
        if prefix.is_empty() {
            return false;
        }
        let mut finder = UseOrPathPrefixFinder {
            prefix,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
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
        let mut finder = WildcardMatchFinder { found: false };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق من وجود تعبير `match` يفحص المعرّف `ident`.
    pub fn has_match_on_ident(&self, ident: &str) -> bool {
        let mut finder = MatchOnIdentFinder {
            target: ident,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق من وجود مسار متغير تعداد `Enum::Variant` في تعبير أو نمط.
    pub fn contains_variant_path(&self, enum_name: &str, variant_name: &str) -> bool {
        self.contains_path(&[enum_name, variant_name])
    }

    /// يتحقق من وجود سلسلة نصية حرفية تساوي `expected` بالضبط.
    pub fn has_string_literal(&self, expected: &str) -> bool {
        let mut finder = StringLitFinder {
            expected,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق من وجود سلسلة بايتات حرفية `b"..."` تساوي `expected`.
    pub fn has_byte_string_literal(&self, expected: &[u8]) -> bool {
        let mut finder = ByteStringLitFinder {
            expected,
            found: false,
        };
        finder.visit_file(&self.file);
        finder.found
    }

    /// يتحقق من وجود عنصر `static` أو مدة صلاحية `'static`.
    pub fn has_static_or_static_lifetime(&self) -> bool {
        let mut finder = StaticFinder { found: false };
        finder.visit_file(&self.file);
        finder.found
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

impl ImplQuery {
    /// يستخرج جسم أسلوب داخل كتلة `impl` هذه.
    pub fn method_body(&self, method_name: &str) -> Option<FnBody> {
        for item in &self.item.items {
            if let ImplItem::Fn(m) = item
                && m.sig.ident == method_name
            {
                return Some(FnBody {
                    vis: m.vis.clone(),
                    sig: Some(m.sig.clone()),
                    attrs: m.attrs.clone(),
                    block: m.block.clone(),
                });
            }
        }
        None
    }

    /// يتحقق من وجود تحويل `as <target>` (`usize`, `isize`, `*const`, `*mut`).
    pub fn has_as_cast_to(&self, target: &str) -> bool {
        let mut finder = AsCastFinder {
            target,
            found: false,
        };
        finder.visit_item_impl(&self.item);
        finder.found
    }

    /// يتحقق من وجود معرّف داخل كتلة `impl`.
    pub fn contains_ident(&self, ident: &str) -> bool {
        let mut finder = IdentFinder {
            target: ident,
            found: false,
        };
        finder.visit_item_impl(&self.item);
        finder.found
    }

    /// يتحقق من وجود استدعاء دالة أو أسلوب داخل كتلة `impl`.
    pub fn contains_call(&self, callee: &str) -> bool {
        let mut counter = CallCounter { callee, count: 0 };
        counter.visit_item_impl(&self.item);
        counter.count > 0
    }
}

impl FnBody {
    /// يحلّل مقطع جمل أو كتلة `{ ... }` مباشرةً إلى `FnBody` (مفيد للاختبارات الذاتية للعيّنات الجزئية).
    pub fn parse_block(raw_stmts: &str) -> Result<Self, String> {
        let trimmed = raw_stmts.trim();
        let wrapped = if trimmed.starts_with('{') && trimmed.ends_with('}') {
            trimmed.to_string()
        } else {
            format!("{{{raw_stmts}}}")
        };
        let block = syn::parse_str::<Block>(&wrapped)
            .map_err(|err| format!("فشل تحليل كتلة Rust عبر syn: {err}"))?;
        Ok(Self {
            vis: Visibility::Inherited,
            sig: None,
            attrs: Vec::new(),
            block,
        })
    }

    /// يعيد كتلة الـ AST الداخلية.
    pub fn block(&self) -> &Block {
        &self.block
    }

    /// يعيد توقيع الدالة إن وُجد.
    pub fn sig(&self) -> Option<&Signature> {
        self.sig.as_ref()
    }

    /// يعيد ما إذا كانت الدالة معرّفة بـ `pub`.
    pub fn is_pub(&self) -> bool {
        matches!(self.vis, Visibility::Public(_))
    }

    /// يعيد ما إذا كانت الدالة معرّفة بـ `extern "<abi>"`.
    pub fn has_extern_abi(&self, abi: &str) -> bool {
        self.sig
            .as_ref()
            .and_then(|s| s.abi.as_ref())
            .and_then(|a| a.name.as_ref())
            .is_some_and(|lit| lit.value() == abi)
    }

    /// يعيد ما إذا كانت الدالة معرّفة بـ `unsafe fn`.
    pub fn is_unsafe_fn(&self) -> bool {
        self.sig.as_ref().is_some_and(|s| s.unsafety.is_some())
    }

    /// يعيد أسماء المعاملات المسماة للدالة (باستثناء `self` و`_`).
    pub fn param_names(&self) -> Vec<String> {
        let Some(sig) = &self.sig else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for input in &sig.inputs {
            if let FnArg::Typed(pat_ty) = input
                && let Some(name) = extract_pat_ident(&pat_ty.pat)
            {
                out.push(name);
            }
        }
        out
    }

    /// يعيد النص المرمَّز للتوقيع مضغوط المسافات (للمطابقة الدقيقة عند الحاجة).
    pub fn sig_compact(&self) -> String {
        self.sig
            .as_ref()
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

    /// يتحقق من وجود سمة باسم المعرّف `attr_name` مباشرةً فوق الدالة
    /// (يقبل `#[must_use]` و`#[must_use = "..."]` وغيرها).
    pub fn has_attr_ident(&self, attr_name: &str) -> bool {
        self.attrs
            .iter()
            .any(|attr| attr.path().is_ident(attr_name))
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
        let Some(sig) = &self.sig else {
            return false;
        };
        let mut finder = IdentFinder {
            target: ident,
            found: false,
        };
        finder.visit_signature(sig);
        finder.found
    }

    /// يتحقق من وجود قيد عالي الرتبة (HRTB) مثل `for<'r> FromRow<'r>` في توقيع الدالة.
    pub fn has_hrtb_trait_bound(&self, trait_name: &str) -> bool {
        let Some(sig) = &self.sig else {
            return false;
        };
        let mut finder = HrtbFinder {
            trait_name,
            found: false,
        };
        finder.visit_signature(sig);
        finder.found
    }

    /// يتحقق من وجود معرّف مستقل داخل جسم الدالة.
    pub fn contains_ident(&self, ident: &str) -> bool {
        let mut finder = IdentFinder {
            target: ident,
            found: false,
        };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود مسار يطابق المقاطع المعطاة داخل جسم الدالة.
    pub fn contains_path(&self, segments: &[&str]) -> bool {
        let mut finder = PathFinder {
            segments,
            found: false,
        };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود تعبير استدعاء دالة أو أسلوب حقيقي داخل جسم الدالة.
    pub fn contains_call(&self, callee: &str) -> bool {
        self.count_calls(callee) > 0
    }

    /// يحسب عدد استدعاءات دالة أو أسلوب داخل جسم الدالة.
    pub fn count_calls(&self, callee: &str) -> usize {
        let mut counter = CallCounter { callee, count: 0 };
        counter.visit_block(&self.block);
        counter.count
    }

    /// يتحقق من وجود استدعاء ماكرو باسم `macro_name` (مثل `assert_eq` أو `matches`).
    pub fn contains_macro_call(&self, macro_name: &str) -> bool {
        let mut finder = MacroCallFinder {
            target: macro_name,
            found: false,
        };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود أي حلقة (`for` أو `while` أو `loop`) داخل جسم الدالة.
    pub fn has_loop(&self) -> bool {
        let mut finder = LoopFinder { found: false };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود أي تفرّع شرطي (`if` أو `match`) داخل جسم الدالة.
    pub fn has_branch(&self) -> bool {
        let mut finder = BranchFinder { found: false };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود أي كتلة `unsafe { ... }` داخل جسم الدالة.
    pub fn has_unsafe_block(&self) -> bool {
        let mut finder = UnsafeBlockFinder { found: false };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود خروج مبكر (`return` أو `break`) داخل أي حلقة (`for`/`while`/`loop`).
    pub fn has_loop_early_exit(&self) -> bool {
        let mut finder = LoopEarlyExitFinder {
            loop_depth: 0,
            found: false,
        };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود تعبير `match` بذراع شاملة (`_`) أو ربط عام داخل جسم الدالة.
    pub fn has_wildcard_match_arm(&self) -> bool {
        let mut finder = WildcardMatchFinder { found: false };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود تعبير `match` يفحص المعرّف `ident` داخل جسم الدالة.
    pub fn has_match_on_ident(&self, ident: &str) -> bool {
        let mut finder = MatchOnIdentFinder {
            target: ident,
            found: false,
        };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود مقارنة `==` أو `!=` مباشرة على المعرّف `ident` (مع استثناء `.len()`).
    pub fn has_equality_on_ident(&self, ident: &str, allow_field_access: bool) -> bool {
        let mut finder = EqualityOnIdentFinder {
            ident,
            allow_field_access,
            found: false,
        };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود استدعاء قصير الدائرة (`.eq`, `.all`, `.any`, `PartialEq::eq`) يمسّ `ident`.
    pub fn has_short_circuit_method_on_ident(&self, ident: &str, allow_field_access: bool) -> bool {
        let mut finder = ShortCircuitMethodFinder {
            idents: &[ident],
            allow_field_access,
            source_calls: &[],
            source_fields: &[],
            found: false,
        };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود مقارنة `==` أو `!=` مباشرة على ناتج استدعاء الدالة `callee` (باستثناء `.len()`).
    pub fn has_equality_on_call(&self, callee: &str) -> bool {
        let mut finder = EqualityOnCallFinder {
            callee,
            found: false,
        };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود أي مقارنة قصيرة الدائرة (`==`/`!=`/`.eq`/`.all`/`.any`/`PartialEq::eq`)
    /// على مصادر سرية (استدعاءات مثل `compute_educational_gateway_tag` أو حقول مثل `expected_pkce_digest`)
    /// أو على المتغيّرات المحلية المربوطة بها لاحقًا في نطاق الجمل (دون الإنذار الكاذب على
    /// المتغيّرات السابقة للإعلان أو حقول البنى مثل `rec.tag`).
    pub fn has_short_circuit_on_secret_bindings(
        &self,
        source_calls: &[&str],
        source_fields: &[&str],
        safe_ct_calls: &[&str],
    ) -> bool {
        let mut secret_locals: Vec<String> = Vec::new();
        for stmt in &self.block.stmts {
            if let Stmt::Local(local) = stmt {
                // افحص أولًا ما إذا كان التعبير المبدئي نفسه يقارن أسرارًا قبل تحديث الربط
                if let Some(init) = &local.init
                    && expr_has_short_circuit_on_secrets(
                        &init.expr,
                        &secret_locals,
                        source_calls,
                        source_fields,
                    )
                {
                    return true;
                }
                if let Some(name) = extract_local_binding_name(local) {
                    let binds_secret = local.init.as_ref().is_some_and(|init| {
                        let rhs_uses_source = expr_references_secret(
                            &init.expr,
                            &secret_locals,
                            source_calls,
                            source_fields,
                        );
                        let is_safe_ct_or_len = expr_contains_any_call(&init.expr, safe_ct_calls)
                            || expr_is_len_call(&init.expr);
                        rhs_uses_source && !is_safe_ct_or_len
                    });
                    if binds_secret {
                        if !secret_locals.contains(&name) {
                            secret_locals.push(name);
                        }
                    } else {
                        // إعادة ربط ظلّي (shadowing) بقيمة غير سرية تلغي السرية السابقة للاسم
                        secret_locals.retain(|existing| existing != &name);
                    }
                }
            } else if stmt_has_short_circuit_on_secrets(
                stmt,
                &secret_locals,
                source_calls,
                source_fields,
            ) {
                return true;
            }
        }
        false
    }

    /// يتحقق من وجود معامل بتّي ثنائي (`^`, `|`, `&`, `<<`, `>>`, `^=`, `|=`, `&=`)
    /// دون الخلط بين `&` البتّي الثنائي وبين المراجع الأحادية `&x` أو المعامل المنطقي `&&`.
    pub fn has_bitwise_op(&self, op: &str) -> bool {
        let mut finder = BitwiseOpFinder { op, found: false };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود فهرسة مباشرة غير مقنَّعة `slice_ident[index_ident]`.
    pub fn has_direct_index(&self, slice_ident: &str, index_ident: &str) -> bool {
        let mut finder = DirectIndexFinder {
            slice_ident,
            index_ident,
            found: false,
        };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود استدعاء لمسار (مثل `&["SecretBuf", "new"]`) يمرّر المعرّف `arg_ident` ضمن وسائطه.
    pub fn has_call_with_arg_ident(&self, path_segments: &[&str], arg_ident: &str) -> bool {
        let mut finder = CallWithArgIdentFinder {
            path_segments,
            arg_ident,
            found: false,
        };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود تعبير `&raw mut ...` (ميزة Rust 2024).
    pub fn has_raw_ref_mut(&self) -> bool {
        let mut finder = RawRefMutFinder { found: false };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود تعبير `&raw const ...` (ميزة Rust 2024).
    pub fn has_raw_ref_const(&self) -> bool {
        let mut finder = RawRefConstFinder { found: false };
        finder.visit_block(&self.block);
        finder.found
    }

    /// يتحقق من وجود استدعاء لمسار أو أسلوب `callee` بوسائط مطابقة بالضبط لأسماء المعرّفات `arg_idents`.
    pub fn has_call_with_exact_ident_args(&self, callee: &str, arg_idents: &[&str]) -> bool {
        let mut finder = ExactIdentArgsCallFinder {
            callee,
            arg_idents,
            found: false,
        };
        finder.visit_block(&self.block);
        finder.found
    }
}

// ============================================================================
// أدوات مساعدة داخلية لتجريد #[cfg(test)] والمطابقة على الـ AST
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

fn type_root_ident(ty: &Type) -> Option<String> {
    if let Type::Path(tp) = ty {
        tp.path.segments.last().map(|seg| seg.ident.to_string())
    } else {
        None
    }
}

fn extract_pat_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => {
            let s = pi.ident.to_string();
            if s == "_" { None } else { Some(s) }
        }
        Pat::Type(pt) => extract_pat_ident(&pt.pat),
        Pat::Reference(pr) => extract_pat_ident(&pr.pat),
        Pat::Paren(pp) => extract_pat_ident(&pp.pat),
        _ => None,
    }
}

fn extract_local_binding_name(local: &Local) -> Option<String> {
    extract_pat_ident(&local.pat)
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
// زوّار الـ AST (`syn::visit::Visit`)
// ============================================================================

struct FnCollector<'a> {
    target: &'a str,
    found: Vec<FnBody>,
}

impl<'ast> Visit<'ast> for FnCollector<'_> {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if node.sig.ident == self.target {
            self.found.push(FnBody {
                vis: node.vis.clone(),
                sig: Some(node.sig.clone()),
                attrs: node.attrs.clone(),
                block: (*node.block).clone(),
            });
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if node.sig.ident == self.target {
            self.found.push(FnBody {
                vis: node.vis.clone(),
                sig: Some(node.sig.clone()),
                attrs: node.attrs.clone(),
                block: node.block.clone(),
            });
        }
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        if node.sig.ident == self.target
            && let Some(block) = &node.default
        {
            self.found.push(FnBody {
                vis: Visibility::Inherited,
                sig: Some(node.sig.clone()),
                attrs: node.attrs.clone(),
                block: block.clone(),
            });
        }
        visit::visit_trait_item_fn(self, node);
    }
}

struct InherentImplCollector<'a> {
    target: &'a str,
    found: Vec<ImplQuery>,
}

impl<'ast> Visit<'ast> for InherentImplCollector<'_> {
    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if node.trait_.is_none() && type_root_ident(&node.self_ty).as_deref() == Some(self.target) {
            self.found.push(ImplQuery { item: node.clone() });
        }
        visit::visit_item_impl(self, node);
    }
}

struct DropImplCollector<'a> {
    target: Option<&'a str>,
    excluded: Option<&'a str>,
    found_body: Option<FnBody>,
    found_other: bool,
}

impl<'ast> Visit<'ast> for DropImplCollector<'_> {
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
                            vis: m.vis.clone(),
                            sig: Some(m.sig.clone()),
                            attrs: m.attrs.clone(),
                            block: m.block.clone(),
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

struct SealedStructFinder<'a> {
    target: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for SealedStructFinder<'_> {
    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if node.ident == self.target
            && matches!(node.vis, Visibility::Public(_))
            && let syn::Fields::Unnamed(fields) = &node.fields
            && fields.unnamed.len() == 1
        {
            let f = &fields.unnamed[0];
            if matches!(f.vis, Visibility::Inherited)
                && matches!(&f.ty, Type::Tuple(t) if t.elems.is_empty())
            {
                self.found = true;
            }
        }
        visit::visit_item_struct(self, node);
    }
}

struct TraitSupertraitFinder<'a> {
    target: &'a str,
    expected: String,
    found: bool,
}

impl<'ast> Visit<'ast> for TraitSupertraitFinder<'_> {
    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if node.ident == self.target {
            for bound in &node.supertraits {
                if strip_ws(&bound.to_token_stream().to_string()) == self.expected {
                    self.found = true;
                }
            }
        }
        visit::visit_item_trait(self, node);
    }
}

struct TraitImplFinder<'a> {
    trait_name: &'a str,
    type_name: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for TraitImplFinder<'_> {
    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if let Some((_, trait_path, _)) = &node.trait_
            && trait_path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == self.trait_name)
            && type_root_ident(&node.self_ty).as_deref() == Some(self.type_name)
        {
            self.found = true;
        }
        visit::visit_item_impl(self, node);
    }
}

struct UnsafeAttrFinder<'a> {
    attr_name: &'a str,
    expected_value: Option<&'a str>,
    found: bool,
}

impl<'ast> Visit<'ast> for UnsafeAttrFinder<'_> {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr_matches_unsafe(attr, self.attr_name, self.expected_value) {
            self.found = true;
        }
        visit::visit_attribute(self, attr);
    }
}

struct ExternFnFinder<'a> {
    abi: &'a str,
    fn_name: &'a str,
    require_pub: bool,
    found: bool,
}

impl<'ast> Visit<'ast> for ExternFnFinder<'_> {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let vis_ok = !self.require_pub || matches!(node.vis, Visibility::Public(_));
        let abi_ok = node
            .sig
            .abi
            .as_ref()
            .and_then(|a| a.name.as_ref())
            .is_some_and(|lit| lit.value() == self.abi);
        if vis_ok && abi_ok && node.sig.ident == self.fn_name {
            self.found = true;
        }
        visit::visit_item_fn(self, node);
    }
}

struct AllowLintFinder<'a> {
    lint_name: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for AllowLintFinder<'_> {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr.path().is_ident("allow")
            && let Meta::List(list) = &attr.meta
        {
            let _ = list.parse_nested_meta(|nested| {
                if nested
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| seg.ident == self.lint_name)
                {
                    self.found = true;
                }
                Ok(())
            });
        }
        visit::visit_attribute(self, attr);
    }
}

struct IdentFinder<'a> {
    target: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for IdentFinder<'_> {
    fn visit_ident(&mut self, node: &'ast proc_macro2::Ident) {
        if node == self.target {
            self.found = true;
        }
    }
}

struct PathFinder<'a> {
    segments: &'a [&'a str],
    found: bool,
}

impl<'ast> Visit<'ast> for PathFinder<'_> {
    fn visit_path(&mut self, node: &'ast Path) {
        if path_ends_with(node, self.segments) {
            self.found = true;
        }
        visit::visit_path(self, node);
    }
}

struct UseOrPathPrefixFinder<'a> {
    prefix: &'a [&'a str],
    found: bool,
}

impl<'ast> Visit<'ast> for UseOrPathPrefixFinder<'_> {
    fn visit_path(&mut self, node: &'ast Path) {
        if path_starts_with(node, self.prefix) {
            self.found = true;
        }
        visit::visit_path(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        let mut current = Vec::new();
        if walk_use_tree_prefix(&node.tree, self.prefix, &mut current) {
            self.found = true;
        }
        visit::visit_item_use(self, node);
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

struct MacroCallFinder<'a> {
    target: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for MacroCallFinder<'_> {
    fn visit_macro(&mut self, node: &'ast Macro) {
        if node
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == self.target)
        {
            self.found = true;
        }
        visit::visit_macro(self, node);
    }
}

struct LoopFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for LoopFinder {
    fn visit_expr_for_loop(&mut self, _: &'ast ExprForLoop) {
        self.found = true;
    }
    fn visit_expr_while(&mut self, _: &'ast ExprWhile) {
        self.found = true;
    }
    fn visit_expr_loop(&mut self, _: &'ast ExprLoop) {
        self.found = true;
    }
}

struct BranchFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for BranchFinder {
    fn visit_expr_if(&mut self, _: &'ast syn::ExprIf) {
        self.found = true;
    }
    fn visit_expr_match(&mut self, _: &'ast ExprMatch) {
        self.found = true;
    }
}

struct UnsafeBlockFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for UnsafeBlockFinder {
    fn visit_expr_unsafe(&mut self, _: &'ast ExprUnsafe) {
        self.found = true;
    }
}

struct LoopEarlyExitFinder {
    loop_depth: usize,
    found: bool,
}

impl<'ast> Visit<'ast> for LoopEarlyExitFinder {
    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        self.loop_depth += 1;
        visit::visit_expr_for_loop(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        self.loop_depth += 1;
        visit::visit_expr_while(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        self.loop_depth += 1;
        visit::visit_expr_loop(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        if self.loop_depth > 0 {
            self.found = true;
        }
        visit::visit_expr_return(self, node);
    }

    fn visit_expr_break(&mut self, node: &'ast syn::ExprBreak) {
        if self.loop_depth > 0 {
            self.found = true;
        }
        visit::visit_expr_break(self, node);
    }
}

struct WildcardMatchFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for WildcardMatchFinder {
    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        if node.arms.iter().any(|arm| pat_is_wildcard(&arm.pat)) {
            self.found = true;
        }
        visit::visit_expr_match(self, node);
    }
}

struct MatchOnIdentFinder<'a> {
    target: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for MatchOnIdentFinder<'_> {
    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        let mut id_finder = IdentFinder {
            target: self.target,
            found: false,
        };
        id_finder.visit_expr(&node.expr);
        if id_finder.found {
            self.found = true;
        }
        visit::visit_expr_match(self, node);
    }
}

struct StringLitFinder<'a> {
    expected: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for StringLitFinder<'_> {
    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        if node.value() == self.expected {
            self.found = true;
        }
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if !self.found && tokens_contain_lit_str(node.tokens.clone(), self.expected) {
            self.found = true;
        }
        visit::visit_macro(self, node);
    }
}

struct ByteStringLitFinder<'a> {
    expected: &'a [u8],
    found: bool,
}

impl<'ast> Visit<'ast> for ByteStringLitFinder<'_> {
    fn visit_lit_byte_str(&mut self, node: &'ast syn::LitByteStr) {
        if node.value() == self.expected {
            self.found = true;
        }
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if !self.found && tokens_contain_lit_byte_str(node.tokens.clone(), self.expected) {
            self.found = true;
        }
        visit::visit_macro(self, node);
    }
}

struct StaticFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for StaticFinder {
    fn visit_item_static(&mut self, _: &'ast syn::ItemStatic) {
        self.found = true;
    }

    fn visit_lifetime(&mut self, node: &'ast Lifetime) {
        if node.ident == "static" {
            self.found = true;
        }
    }
}

struct AsCastFinder<'a> {
    target: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for AsCastFinder<'_> {
    fn visit_expr_cast(&mut self, node: &'ast ExprCast) {
        let matched = match (self.target, node.ty.as_ref()) {
            ("*const", Type::Ptr(p)) => p.const_token.is_some(),
            ("*mut", Type::Ptr(p)) => p.mutability.is_some(),
            (name, Type::Path(tp)) => tp.path.is_ident(name),
            _ => false,
        };
        if matched {
            self.found = true;
        }
        visit::visit_expr_cast(self, node);
    }
}

struct HrtbFinder<'a> {
    trait_name: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for HrtbFinder<'_> {
    fn visit_type_param_bound(&mut self, node: &'ast TypeParamBound) {
        if let TypeParamBound::Trait(tb) = node
            && tb.lifetimes.as_ref().is_some_and(|lt| {
                lt.lifetimes
                    .iter()
                    .any(|gp| matches!(gp, GenericParam::Lifetime(_)))
            })
            && tb
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == self.trait_name)
        {
            self.found = true;
        }
        visit::visit_type_param_bound(self, node);
    }
}

struct BitwiseOpFinder<'a> {
    op: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for BitwiseOpFinder<'_> {
    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        let matched = matches!(
            (self.op, &node.op),
            ("^", BinOp::BitXor(_))
                | ("|", BinOp::BitOr(_))
                | ("&", BinOp::BitAnd(_))
                | ("<<", BinOp::Shl(_))
                | (">>", BinOp::Shr(_))
                | ("^=", BinOp::BitXorAssign(_))
                | ("|=", BinOp::BitOrAssign(_))
                | ("&=", BinOp::BitAndAssign(_))
        );
        if matched {
            self.found = true;
        }
        visit::visit_expr_binary(self, node);
    }
}

struct DirectIndexFinder<'a> {
    slice_ident: &'a str,
    index_ident: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for DirectIndexFinder<'_> {
    fn visit_expr_index(&mut self, node: &'ast ExprIndex) {
        if expr_is_plain_ident(&node.expr, self.slice_ident)
            && expr_is_plain_ident(&node.index, self.index_ident)
        {
            self.found = true;
        }
        visit::visit_expr_index(self, node);
    }
}

struct CallWithArgIdentFinder<'a> {
    path_segments: &'a [&'a str],
    arg_ident: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for CallWithArgIdentFinder<'_> {
    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(ep) = node.func.as_ref()
            && path_ends_with(&ep.path, self.path_segments)
        {
            for arg in &node.args {
                let mut id_finder = IdentFinder {
                    target: self.arg_ident,
                    found: false,
                };
                id_finder.visit_expr(arg);
                if id_finder.found {
                    self.found = true;
                }
            }
        }
        visit::visit_expr_call(self, node);
    }
}

struct RawRefMutFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for RawRefMutFinder {
    fn visit_expr_raw_addr(&mut self, node: &'ast ExprRawAddr) {
        if matches!(node.mutability, syn::PointerMutability::Mut(_)) {
            self.found = true;
        }
        visit::visit_expr_raw_addr(self, node);
    }
}

struct RawRefConstFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for RawRefConstFinder {
    fn visit_expr_raw_addr(&mut self, node: &'ast ExprRawAddr) {
        if matches!(node.mutability, syn::PointerMutability::Const(_)) {
            self.found = true;
        }
        visit::visit_expr_raw_addr(self, node);
    }
}

struct ExactIdentArgsCallFinder<'a> {
    callee: &'a str,
    arg_idents: &'a [&'a str],
    found: bool,
}

impl<'ast> Visit<'ast> for ExactIdentArgsCallFinder<'_> {
    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(ep) = node.func.as_ref()
            && ep
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == self.callee)
            && node.args.len() == self.arg_idents.len()
            && node
                .args
                .iter()
                .zip(self.arg_idents.iter())
                .all(|(arg, expected)| expr_is_plain_ident(arg, expected))
        {
            self.found = true;
        }
        visit::visit_expr_call(self, node);
    }
}

// ============================================================================
// فحص المقارنات قصيرة الدائرة على المعرّفات والأسرار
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

struct EqualityOnIdentFinder<'a> {
    ident: &'a str,
    allow_field_access: bool,
    found: bool,
}

impl<'ast> Visit<'ast> for EqualityOnIdentFinder<'_> {
    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        if matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_))
            && (expr_targets_ident(&node.left, self.ident, self.allow_field_access)
                || expr_targets_ident(&node.right, self.ident, self.allow_field_access))
        {
            self.found = true;
        }
        visit::visit_expr_binary(self, node);
    }
}

struct EqualityOnCallFinder<'a> {
    callee: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for EqualityOnCallFinder<'_> {
    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        if matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_))
            && (expr_targets_call(&node.left, self.callee)
                || expr_targets_call(&node.right, self.callee))
        {
            self.found = true;
        }
        visit::visit_expr_binary(self, node);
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

fn expr_references_secret(
    expr: &Expr,
    secret_locals: &[String],
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    struct SecretRefFinder<'a> {
        secret_locals: &'a [String],
        source_calls: &'a [&'a str],
        source_fields: &'a [&'a str],
        found: bool,
    }

    impl<'ast> Visit<'ast> for SecretRefFinder<'_> {
        fn visit_expr_path(&mut self, node: &'ast ExprPath) {
            if self
                .secret_locals
                .iter()
                .any(|local| node.path.is_ident(local))
            {
                self.found = true;
            }
            visit::visit_expr_path(self, node);
        }

        fn visit_expr_field(&mut self, node: &'ast ExprField) {
            if let Member::Named(id) = &node.member
                && self.source_fields.iter().any(|&f| id == f)
            {
                self.found = true;
            }
            visit::visit_expr_field(self, node);
        }

        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if let Expr::Path(ep) = node.func.as_ref()
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| self.source_calls.iter().any(|&c| seg.ident == c))
            {
                self.found = true;
            }
            visit::visit_expr_call(self, node);
        }
    }

    let mut finder = SecretRefFinder {
        secret_locals,
        source_calls,
        source_fields,
        found: false,
    };
    finder.visit_expr(expr);
    finder.found
}

struct ShortCircuitMethodFinder<'a> {
    idents: &'a [&'a str],
    allow_field_access: bool,
    source_calls: &'a [&'a str],
    source_fields: &'a [&'a str],
    found: bool,
}

impl ShortCircuitMethodFinder<'_> {
    fn expr_matches(&self, expr: &Expr) -> bool {
        let local_strings: Vec<String> = self.idents.iter().map(|s| (*s).to_string()).collect();
        if expr_references_secret(expr, &local_strings, self.source_calls, self.source_fields) {
            return true;
        }
        if self.allow_field_access {
            for &ident in self.idents {
                if expr_targets_ident(expr, ident, true) {
                    return true;
                }
            }
        }
        false
    }
}

impl<'ast> Visit<'ast> for ShortCircuitMethodFinder<'_> {
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if matches!(node.method.to_string().as_str(), "eq" | "all" | "any")
            && (self.expr_matches(&node.receiver)
                || node.args.iter().any(|arg| self.expr_matches(arg)))
        {
            self.found = true;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        let is_partial_eq = match node.func.as_ref() {
            Expr::Path(ep) => {
                path_ends_with(&ep.path, &["PartialEq", "eq"])
                    || (ep.qself.is_some()
                        && ep.path.segments.last().is_some_and(|s| s.ident == "eq")
                        && ep.path.segments.iter().any(|s| s.ident == "PartialEq"))
            }
            _ => false,
        };
        if is_partial_eq && node.args.iter().any(|arg| self.expr_matches(arg)) {
            self.found = true;
        }
        visit::visit_expr_call(self, node);
    }
}

fn expr_has_short_circuit_on_secrets(
    expr: &Expr,
    secret_locals: &[String],
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    for local in secret_locals {
        let mut eq = EqualityOnIdentFinder {
            ident: local,
            allow_field_access: false,
            found: false,
        };
        eq.visit_expr(expr);
        if eq.found {
            return true;
        }
    }
    for &field in source_fields {
        let mut eq = EqualityOnIdentFinder {
            ident: field,
            allow_field_access: true,
            found: false,
        };
        eq.visit_expr(expr);
        if eq.found {
            return true;
        }
    }
    for &callee in source_calls {
        let mut eq = EqualityOnCallFinder {
            callee,
            found: false,
        };
        eq.visit_expr(expr);
        if eq.found {
            return true;
        }
    }
    let idents: Vec<&str> = secret_locals.iter().map(String::as_str).collect();
    let mut method = ShortCircuitMethodFinder {
        idents: &idents,
        allow_field_access: false,
        source_calls,
        source_fields,
        found: false,
    };
    method.visit_expr(expr);
    method.found
}

fn stmt_has_short_circuit_on_secrets(
    stmt: &Stmt,
    secret_locals: &[String],
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    for local in secret_locals {
        let mut eq = EqualityOnIdentFinder {
            ident: local,
            allow_field_access: false,
            found: false,
        };
        eq.visit_stmt(stmt);
        if eq.found {
            return true;
        }
    }
    for &field in source_fields {
        let mut eq = EqualityOnIdentFinder {
            ident: field,
            allow_field_access: true,
            found: false,
        };
        eq.visit_stmt(stmt);
        if eq.found {
            return true;
        }
    }
    for &callee in source_calls {
        let mut eq = EqualityOnCallFinder {
            callee,
            found: false,
        };
        eq.visit_stmt(stmt);
        if eq.found {
            return true;
        }
    }
    let idents: Vec<&str> = secret_locals.iter().map(String::as_str).collect();
    let mut method = ShortCircuitMethodFinder {
        idents: &idents,
        allow_field_access: false,
        source_calls,
        source_fields,
        found: false,
    };
    method.visit_stmt(stmt);
    method.found
}
