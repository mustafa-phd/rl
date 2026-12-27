//! تقييم أمان تخطيط أنواع C-ABI وأهلية تحسين المؤشر الصفري (`NPO`) لـ `Option<T>` و`NonNull<T>`.

use syn::{GenericArgument, PathArguments, ReturnType, Type};

use super::FileFfiContext;

const MAX_TYPE_DEPTH: usize = 16;

#[rustfmt::skip]
const FFI_SAFE_PRIMITIVES: &[&str] = &[
    "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
    "f32", "f64", "bool", "c_char", "c_schar", "c_uchar", "c_short", "c_ushort", "c_int",
    "c_uint", "c_long", "c_ulong", "c_longlong", "c_ulonglong", "c_float", "c_double",
    "c_void", "size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t",
];

#[rustfmt::skip]
const NON_FFI_STD_TYPES: &[&str] = &[
    "String", "Vec", "Box", "Result", "str", "char", "CStr", "CString", "OsStr", "OsString",
    "Path", "PathBuf", "HashMap", "BTreeMap", "Arc", "Rc", "Cow",
];

pub(super) fn is_ffi_safe_type(ty: &Type, ctx: &FileFfiContext<'_>, d: usize) -> bool {
    if d > MAX_TYPE_DEPTH {
        return false;
    }
    match ty {
        Type::Never(_) | Type::Ptr(_) => true,
        Type::Tuple(t) => t.elems.is_empty(),
        Type::Paren(p) => is_ffi_safe_type(&p.elem, ctx, d + 1),
        Type::Group(g) => is_ffi_safe_type(&g.elem, ctx, d + 1),
        Type::Reference(r) => is_sized_ffi_pointee(&r.elem, ctx, d + 1),
        Type::BareFn(bf) => is_ffi_safe_bare_fn(bf, ctx, d),
        Type::Path(tp) => is_ffi_safe_type_path(tp, ctx, d),
        _ => false,
    }
}

fn is_ffi_safe_bare_fn(bf: &syn::TypeBareFn, ctx: &FileFfiContext<'_>, d: usize) -> bool {
    let foreign = bf
        .abi
        .as_ref()
        .is_some_and(|a| a.name.as_ref().is_none_or(|s| s.value() != "Rust"));
    let out_ok = match &bf.output {
        ReturnType::Default => true,
        ReturnType::Type(_, ret) => is_ffi_safe_type(ret, ctx, d + 1),
    };
    foreign
        && out_ok
        && bf
            .inputs
            .iter()
            .all(|a| is_ffi_safe_type(&a.ty, ctx, d + 1))
}

fn is_ffi_safe_type_path(tp: &syn::TypePath, ctx: &FileFfiContext<'_>, d: usize) -> bool {
    if d > MAX_TYPE_DEPTH {
        return false;
    }
    let (None, Some(last)) = (&tp.qself, tp.path.segments.last()) else {
        return false;
    };
    let id = last.ident.to_string();
    if id == "Option" {
        return is_ffi_safe_option_arg(&last.arguments, ctx, d);
    }
    if id == "NonNull" {
        return is_ffi_safe_nonnull_arg(&last.arguments, ctx, d);
    }
    if FFI_SAFE_PRIMITIVES.contains(&id.as_str()) {
        return true;
    }
    if NON_FFI_STD_TYPES.contains(&id.as_str()) {
        return false;
    }
    ctx.local_aliases.get(&id).map_or_else(
        || ctx.local_repr_safe.get(&id).copied().unwrap_or(true),
        |a| is_ffi_safe_type(a, ctx, d + 1),
    )
}

fn is_ffi_safe_option_arg(args: &PathArguments, ctx: &FileFfiContext<'_>, d: usize) -> bool {
    let PathArguments::AngleBracketed(ab) = args else {
        return false;
    };
    if ab.args.len() != 1 {
        return false;
    }
    match ab.args.first() {
        Some(GenericArgument::Type(inner)) => is_npo_eligible_ffi_type(inner, ctx, d + 1),
        _ => false,
    }
}

/// يتحقق عوديًا من أن `ty` مؤهّل لتحسين المؤشر الصفري (`NPO`) داخل `Option<T>` عبر C-ABI.
fn is_npo_eligible_ffi_type(ty: &Type, ctx: &FileFfiContext<'_>, d: usize) -> bool {
    if d > MAX_TYPE_DEPTH {
        return false;
    }
    match ty {
        Type::Paren(p) => is_npo_eligible_ffi_type(&p.elem, ctx, d + 1),
        Type::Group(g) => is_npo_eligible_ffi_type(&g.elem, ctx, d + 1),
        Type::BareFn(bf) => is_ffi_safe_bare_fn(bf, ctx, d),
        Type::Reference(r) => is_sized_ffi_pointee(&r.elem, ctx, d + 1),
        Type::Path(tp) => {
            let (None, Some(last)) = (&tp.qself, tp.path.segments.last()) else {
                return false;
            };
            let id = last.ident.to_string();
            if id == "NonNull" {
                return is_ffi_safe_nonnull_arg(&last.arguments, ctx, d);
            }
            ctx.local_aliases
                .get(&id)
                .is_some_and(|a| is_npo_eligible_ffi_type(a, ctx, d + 1))
        }
        _ => false,
    }
}

/// يتحقق من أن `NonNull<T>` يمرّر وسيط نوع واحدًا ذا حجم معلوم (`Sized`) وآمن لـ FFI (مؤشر رفيع).
fn is_ffi_safe_nonnull_arg(args: &PathArguments, ctx: &FileFfiContext<'_>, d: usize) -> bool {
    let PathArguments::AngleBracketed(ab) = args else {
        return false;
    };
    if ab.args.len() != 1 {
        return false;
    }
    match ab.args.first() {
        Some(GenericArgument::Type(inner)) => is_sized_ffi_pointee(inner, ctx, d + 1),
        _ => false,
    }
}

fn is_sized_ffi_pointee(ty: &Type, ctx: &FileFfiContext<'_>, d: usize) -> bool {
    if d > MAX_TYPE_DEPTH {
        return false;
    }
    match ty {
        Type::Paren(p) => is_sized_ffi_pointee(&p.elem, ctx, d + 1),
        Type::Group(g) => is_sized_ffi_pointee(&g.elem, ctx, d + 1),
        Type::Slice(_) | Type::TraitObject(_) | Type::ImplTrait(_) => false,
        Type::Path(tp) => {
            let (None, Some(last)) = (&tp.qself, tp.path.segments.last()) else {
                return false;
            };
            let id = last.ident.to_string();
            if let Some(aliased) = ctx.local_aliases.get(&id) {
                return is_sized_ffi_pointee(aliased, ctx, d + 1);
            }
            is_ffi_safe_type_path(tp, ctx, d + 1)
        }
        _ => is_ffi_safe_type(ty, ctx, d + 1),
    }
}
