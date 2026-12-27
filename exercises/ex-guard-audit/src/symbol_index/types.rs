//! هياكل البيانات البنيوية المصدَّرة من `symbol_index`.

use std::sync::Arc;

/// سمات الحزمة الداخلية (`#![...]`) المستخرجة من جذر ملف Rust.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrateAttrs {
    pub forbid_unsafe_code: bool,
    pub cfg_attr_forbid_unsafe_code: Vec<Arc<str>>,
    pub no_std: bool,
    pub cfg_attr_no_std: bool,
    pub forbid: Vec<String>,
    pub deny: Vec<String>,
    pub allow: Vec<String>,
}

/// حقيقة دالة أو أسلوب (`fn`) في ملف Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FnSymbol {
    pub name: String,
    pub kind: &'static str,
    pub owner: Option<Arc<str>>,
    pub in_trait_impl: bool,
    pub visibility: String,
    pub start_line: usize,
    pub end_line: usize,
    pub is_unsafe: bool,
    pub is_async: bool,
    pub is_const: bool,
    pub is_extern: bool,
    pub abi: Option<String>,
    pub has_body: bool,
    pub is_empty_body: bool,
    pub has_todo_or_unimplemented: bool,
    pub is_stub_body: bool,
    pub has_hrtb: bool,
    pub generics: Vec<String>,
    pub param_types: Vec<String>,
    pub return_type: Option<String>,
    pub is_test: bool,
    pub is_proc_macro: bool,
    pub is_deprecated: bool,
    pub has_target_feature: bool,
    pub has_deny_improper_ctypes: bool,
    pub in_cfg_test: bool,
    pub in_fn_body: bool,
    pub is_infallible_result_main: bool,
}

/// حقل داخل هيكل (`struct`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructFieldSymbol {
    pub name: Option<String>,
    pub visibility: String,
    pub ty: String,
}

/// حقيقة هيكل (`struct`) في ملف Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructSymbol {
    pub name: String,
    pub visibility: String,
    pub start_line: usize,
    pub end_line: usize,
    pub kind: &'static str,
    pub fields: Vec<StructFieldSymbol>,
    pub derives: Vec<String>,
    pub serde_attrs: Vec<String>,
    pub reprs: Vec<String>,
    pub is_non_exhaustive: bool,
    pub is_deprecated: bool,
    pub in_cfg_test: bool,
    pub in_fn_body: bool,
}

/// حقيقة تعداد (`enum`) في ملف Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnumSymbol {
    pub name: String,
    pub visibility: String,
    pub start_line: usize,
    pub end_line: usize,
    pub variants: Vec<String>,
    pub is_non_exhaustive: bool,
    pub is_deprecated: bool,
    pub in_cfg_test: bool,
    pub in_fn_body: bool,
}

/// حقيقة سمة (`trait`) في ملف Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraitSymbol {
    pub name: Arc<str>,
    pub visibility: String,
    pub start_line: usize,
    pub end_line: usize,
    pub is_unsafe: bool,
    pub is_deprecated: bool,
    pub in_cfg_test: bool,
    pub in_fn_body: bool,
}

/// حقيقة كتلة تنفيذ (`impl`) في ملف Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImplSymbol {
    pub self_ty: Arc<str>,
    pub trait_name: Option<String>,
    pub is_unsafe: bool,
    pub start_line: usize,
    pub end_line: usize,
    pub in_cfg_test: bool,
    pub in_fn_body: bool,
}

/// حقيقة اسم بديل لنوع (`type`) في ملف Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeAliasSymbol {
    pub name: String,
    pub visibility: String,
    pub start_line: usize,
    pub end_line: usize,
    pub is_deprecated: bool,
    pub in_cfg_test: bool,
    pub in_fn_body: bool,
    pub in_trait_or_trait_impl: bool,
}

/// حقيقة ثابت (`const` أو `static`) في ملف Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstSymbol {
    pub name: String,
    pub kind: &'static str,
    pub visibility: String,
    pub ty: String,
    pub expr: String,
    pub start_line: usize,
    pub end_line: usize,
    pub is_deprecated: bool,
    pub has_global_allocator: bool,
    pub in_cfg_test: bool,
    pub in_fn_body: bool,
    pub in_trait_or_trait_impl: bool,
}

/// حقيقة وحدة (`mod`) في ملف Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModSymbol {
    pub name: String,
    pub visibility: String,
    pub start_line: usize,
    pub end_line: usize,
    pub is_inline: bool,
    pub forbids_unsafe: bool,
    pub path_attr: Option<String>,
    pub has_cfg_not_test: bool,
    pub is_deprecated: bool,
    pub in_cfg_test: bool,
    pub in_fn_body: bool,
}

/// حقيقة استيراد (`use`) في ملف Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UseSymbol {
    pub visibility: String,
    pub start_line: usize,
    pub end_line: usize,
    pub tree: String,
    pub imported_names: Vec<String>,
    pub in_cfg_test: bool,
    pub in_fn_body: bool,
}

/// حقيقة ماكرو تعريفي (`macro_rules!`) في ملف Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacroSymbol {
    pub name: String,
    pub kind: &'static str,
    pub start_line: usize,
    pub end_line: usize,
    pub is_exported: bool,
    pub is_deprecated: bool,
    pub in_cfg_test: bool,
    pub in_fn_body: bool,
}

/// فهرس الرموز والسمات البنيوية الكامل لملف أو مقطع Rust 2024 واحد.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SymbolIndex {
    pub parse_ok: bool,
    pub crate_attrs: CrateAttrs,
    pub functions: Vec<FnSymbol>,
    pub structs: Vec<StructSymbol>,
    pub enums: Vec<EnumSymbol>,
    pub traits: Vec<TraitSymbol>,
    pub impls: Vec<ImplSymbol>,
    pub type_aliases: Vec<TypeAliasSymbol>,
    pub consts: Vec<ConstSymbol>,
    pub mods: Vec<ModSymbol>,
    pub uses: Vec<UseSymbol>,
    pub macros: Vec<MacroSymbol>,
}
