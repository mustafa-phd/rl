//! تقييم أمان تخطيط أنواع C-ABI وأهلية تحسين المؤشر الصفري (`NPO`) لـ `Option<T>` و`NonNull<T>`.

use std::collections::HashSet;

use ex_ast_core::shared::strip_raw_ident;
use syn::{GenericArgument, PathArguments, ReturnType, Type};

use super::{FileFfiContext, resolve_local_ffi_key};

const MAX_TYPE_DEPTH: usize = 16;

#[rustfmt::skip]
const FFI_SAFE_PRIMITIVES: &[&str] = &[
    "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
    "f32", "f64", "bool", "c_char", "c_schar", "c_uchar", "c_short", "c_ushort", "c_int",
    "c_uint", "c_long", "c_ulong", "c_longlong", "c_ulonglong", "c_float", "c_double",
    "c_void", "size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t",
    "c_size_t", "c_ssize_t", "c_ptrdiff_t", "off_t", "pid_t", "uid_t", "gid_t", "mode_t",
    "time_t", "socklen_t",
    "AtomicBool", "AtomicI8", "AtomicI16", "AtomicI32", "AtomicI64", "AtomicIsize",
    "AtomicU8", "AtomicU16", "AtomicU32", "AtomicU64", "AtomicUsize",
    "NonZeroI8", "NonZeroI16", "NonZeroI32", "NonZeroI64", "NonZeroI128", "NonZeroIsize",
    "NonZeroU8", "NonZeroU16", "NonZeroU32", "NonZeroU64", "NonZeroU128", "NonZeroUsize",
];

#[rustfmt::skip]
const FFI_NPO_NONZERO_TYPES: &[&str] = &[
    "NonZeroI8", "NonZeroI16", "NonZeroI32", "NonZeroI64", "NonZeroI128", "NonZeroIsize",
    "NonZeroU8", "NonZeroU16", "NonZeroU32", "NonZeroU64", "NonZeroU128", "NonZeroUsize",
];

const FFI_TRANSPARENT_WRAPPERS: &[&str] = &["MaybeUninit", "ManuallyDrop", "UnsafeCell"];

#[derive(Default)]
struct FfiVisiting {
    aliases: HashSet<usize>,
    structs: HashSet<String>,
}

pub(super) fn is_ffi_safe_type(
    ty: &Type,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    d: usize,
) -> bool {
    let mut visiting = FfiVisiting::default();
    is_ffi_safe_type_inner(ty, ctx, mod_path, &mut visiting, d)
}

fn is_ffi_safe_type_inner(
    ty: &Type,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    visiting: &mut FfiVisiting,
    d: usize,
) -> bool {
    if d > MAX_TYPE_DEPTH {
        return false;
    }
    match ty {
        Type::Never(_) => true,
        Type::Ptr(p) => is_sized_ffi_pointee(&p.elem, ctx, mod_path, visiting, d + 1),
        Type::Tuple(t) => t.elems.is_empty(),
        Type::Array(a) => is_ffi_safe_type_inner(&a.elem, ctx, mod_path, visiting, d + 1),
        Type::Paren(p) => is_ffi_safe_type_inner(&p.elem, ctx, mod_path, visiting, d + 1),
        Type::Group(g) => is_ffi_safe_type_inner(&g.elem, ctx, mod_path, visiting, d + 1),
        Type::Reference(r) => is_sized_ffi_pointee(&r.elem, ctx, mod_path, visiting, d + 1),
        Type::BareFn(bf) => is_ffi_safe_bare_fn(bf, ctx, mod_path, visiting, d),
        Type::Path(tp) => is_ffi_safe_type_path(ty, tp, ctx, mod_path, visiting, d),
        _ => false,
    }
}

fn is_ffi_safe_bare_fn(
    bf: &syn::TypeBareFn,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    visiting: &mut FfiVisiting,
    d: usize,
) -> bool {
    let foreign = bf
        .abi
        .as_ref()
        .is_some_and(|a| a.name.as_ref().is_none_or(|s| s.value() != "Rust"));
    let out_ok = match &bf.output {
        ReturnType::Default => true,
        ReturnType::Type(_, ret) => is_ffi_safe_type_inner(ret, ctx, mod_path, visiting, d + 1),
    };
    foreign
        && out_ok
        && bf
            .inputs
            .iter()
            .all(|a| is_ffi_safe_type_inner(&a.ty, ctx, mod_path, visiting, d + 1))
}

fn single_type_arg(args: &PathArguments) -> Option<&Type> {
    let PathArguments::AngleBracketed(ab) = args else {
        return None;
    };
    if ab.args.len() != 1 {
        return None;
    }
    match ab.args.first() {
        Some(GenericArgument::Type(inner)) => Some(inner),
        _ => None,
    }
}

fn qualified_type_visit_key(key: &(Vec<String>, String)) -> String {
    if key.0.is_empty() {
        format!("type::{}", key.1)
    } else {
        format!("type::{}::{}", key.0.join("::"), key.1)
    }
}

fn with_visit_guard(
    visiting: &mut FfiVisiting,
    key: String,
    f: impl FnOnce(&mut FfiVisiting) -> bool,
) -> bool {
    if !visiting.structs.insert(key.clone()) {
        return false;
    }
    let ok = f(visiting);
    visiting.structs.remove(&key);
    ok
}

fn is_ffi_safe_type_path(
    ty: &Type,
    tp: &syn::TypePath,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    visiting: &mut FfiVisiting,
    d: usize,
) -> bool {
    if d > MAX_TYPE_DEPTH {
        return false;
    }
    let (None, Some(last)) = (&tp.qself, tp.path.segments.last()) else {
        return false;
    };
    let id = strip_raw_ident(&last.ident);
    let resolver = ctx.parsed.map(|p| p.local_type_resolver());
    let local_key = resolve_local_ffi_key(&tp.path, mod_path);
    if tp.path.segments.len() == 1 {
        if let Some(res) = resolver
            && let Some((alias, def_mod, expanded)) =
                res.resolve_alias_type_in_scope_with_mod(ty, mod_path, &mut visiting.aliases)
        {
            let ok = is_ffi_safe_type_inner(expanded.as_ref(), ctx, def_mod, visiting, d + 1);
            visiting.aliases.remove(&alias);
            return ok;
        }
        if let Some(key) = &local_key
            && let Some((is_repr_c, fields)) = ctx.local_types.get(key)
        {
            if !*is_repr_c {
                return false;
            }
            return with_visit_guard(visiting, qualified_type_visit_key(key), |v| {
                fields
                    .iter()
                    .all(|f| is_ffi_safe_type_inner(f, ctx, &key.0, v, d + 1))
            });
        }
    }
    if id == "Option" {
        return is_ffi_safe_option_arg(&last.arguments, ctx, mod_path, visiting, d);
    }
    if id == "NonNull" {
        return is_ffi_safe_nonnull_arg(&last.arguments, ctx, mod_path, visiting, d);
    }
    if id == "AtomicPtr" || id == "PhantomData" {
        return single_type_arg(&last.arguments).is_some();
    }
    if FFI_TRANSPARENT_WRAPPERS.contains(&id.as_str()) {
        return single_type_arg(&last.arguments)
            .is_some_and(|inner| is_ffi_safe_type_inner(inner, ctx, mod_path, visiting, d + 1));
    }
    if FFI_SAFE_PRIMITIVES.contains(&id.as_str()) {
        return true;
    }
    if let Some(res) = resolver
        && let Some((alias, def_mod, expanded)) =
            res.resolve_alias_last_segment_in_scope_with_mod(ty, mod_path, &mut visiting.aliases)
    {
        let ok = is_ffi_safe_type_inner(expanded.as_ref(), ctx, def_mod, visiting, d + 1);
        visiting.aliases.remove(&alias);
        return ok;
    }
    if let Some(key) = &local_key
        && let Some((true, fields)) = ctx.local_types.get(key)
    {
        return with_visit_guard(visiting, qualified_type_visit_key(key), |v| {
            fields
                .iter()
                .all(|f| is_ffi_safe_type_inner(f, ctx, &key.0, v, d + 1))
        });
    }
    false
}

fn is_ffi_safe_option_arg(
    args: &PathArguments,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    visiting: &mut FfiVisiting,
    d: usize,
) -> bool {
    single_type_arg(args)
        .is_some_and(|inner| is_npo_eligible_ffi_type(inner, ctx, mod_path, visiting, d + 1))
}

/// يتحقق عوديًا من أن `ty` مؤهّل لتحسين المؤشر الصفري (`NPO`) داخل `Option<T>` عبر C-ABI.
fn is_npo_eligible_ffi_type(
    ty: &Type,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    visiting: &mut FfiVisiting,
    d: usize,
) -> bool {
    if d > MAX_TYPE_DEPTH {
        return false;
    }
    match ty {
        Type::Paren(p) => is_npo_eligible_ffi_type(&p.elem, ctx, mod_path, visiting, d + 1),
        Type::Group(g) => is_npo_eligible_ffi_type(&g.elem, ctx, mod_path, visiting, d + 1),
        Type::BareFn(bf) => is_ffi_safe_bare_fn(bf, ctx, mod_path, visiting, d),
        Type::Reference(r) => is_sized_ffi_pointee(&r.elem, ctx, mod_path, visiting, d + 1),
        Type::Path(tp) => {
            let (None, Some(last)) = (&tp.qself, tp.path.segments.last()) else {
                return false;
            };
            let id = strip_raw_ident(&last.ident);
            let resolver = ctx.parsed.map(|p| p.local_type_resolver());
            let local_key = resolve_local_ffi_key(&tp.path, mod_path);
            if tp.path.segments.len() == 1 {
                if let Some(res) = resolver
                    && let Some((alias, def_mod, expanded)) = res
                        .resolve_alias_type_in_scope_with_mod(ty, mod_path, &mut visiting.aliases)
                {
                    let ok =
                        is_npo_eligible_ffi_type(expanded.as_ref(), ctx, def_mod, visiting, d + 1);
                    visiting.aliases.remove(&alias);
                    return ok;
                }
                if local_key
                    .as_ref()
                    .is_some_and(|k| ctx.local_types.contains_key(k))
                {
                    return false;
                }
            }
            if id == "NonNull" {
                return is_ffi_safe_nonnull_arg(&last.arguments, ctx, mod_path, visiting, d);
            }
            if FFI_NPO_NONZERO_TYPES.contains(&id.as_str()) {
                return true;
            }
            if let Some(res) = resolver
                && let Some((alias, def_mod, expanded)) = res
                    .resolve_alias_last_segment_in_scope_with_mod(
                        ty,
                        mod_path,
                        &mut visiting.aliases,
                    )
            {
                let ok = is_npo_eligible_ffi_type(expanded.as_ref(), ctx, def_mod, visiting, d + 1);
                visiting.aliases.remove(&alias);
                return ok;
            }
            false
        }
        _ => false,
    }
}

/// يتحقق من أن `NonNull<T>` يمرّر وسيط نوع واحدًا ذا حجم معلوم (`Sized`) وآمن لـ FFI (مؤشر رفيع).
fn is_ffi_safe_nonnull_arg(
    args: &PathArguments,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    visiting: &mut FfiVisiting,
    d: usize,
) -> bool {
    single_type_arg(args)
        .is_some_and(|inner| is_sized_ffi_pointee(inner, ctx, mod_path, visiting, d + 1))
}

fn is_sized_ffi_pointee(
    ty: &Type,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    visiting: &mut FfiVisiting,
    d: usize,
) -> bool {
    if d > MAX_TYPE_DEPTH {
        return false;
    }
    match ty {
        Type::Paren(p) => is_sized_ffi_pointee(&p.elem, ctx, mod_path, visiting, d + 1),
        Type::Group(g) => is_sized_ffi_pointee(&g.elem, ctx, mod_path, visiting, d + 1),
        Type::Slice(_) | Type::TraitObject(_) | Type::ImplTrait(_) => false,
        Type::Path(tp) => {
            let (None, Some(_)) = (&tp.qself, tp.path.segments.last()) else {
                return false;
            };
            if let Some(key) = resolve_local_ffi_key(&tp.path, mod_path)
                && ctx.local_types.contains_key(&key)
                && visiting.structs.contains(&qualified_type_visit_key(&key))
            {
                return true;
            }
            if let Some(res) = ctx.parsed.map(|p| p.local_type_resolver())
                && let Some((alias, def_mod, expanded)) = res
                    .resolve_alias_last_segment_in_scope_with_mod(
                        ty,
                        mod_path,
                        &mut visiting.aliases,
                    )
            {
                let ok = is_sized_ffi_pointee(expanded.as_ref(), ctx, def_mod, visiting, d + 1);
                visiting.aliases.remove(&alias);
                return ok;
            }
            is_ffi_safe_type_path(ty, tp, ctx, mod_path, visiting, d + 1)
        }
        _ => is_ffi_safe_type_inner(ty, ctx, mod_path, visiting, d + 1),
    }
}
