//! تقييم أمان تخطيط أنواع C-ABI وفق موقع ABI (`FfiPosition`) وأهلية تحسين المؤشر الصفري (`NPO`).

use std::collections::HashSet;

use syn::{GenericArgument, PathArguments, ReturnType, Type};

use super::FileFfiContext;
use super::resolver::{ResolvedFfiPath, resolve_ffi_type_path};

const MAX_TYPE_DEPTH: usize = 16;

/// موقع النوع داخل واجهة C-ABI: معامل/عائد دالة، أو حقل بنية، أو هدف مؤشر.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FfiPosition {
    AbiParamOrReturn,
    StructField,
    Pointee,
}

#[derive(Default)]
struct FfiVisiting {
    aliases: HashSet<usize>,
    structs: HashSet<u32>,
}

pub(super) fn is_ffi_safe_type(
    ty: &Type,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    d: usize,
) -> bool {
    is_ffi_safe_type_in_position(ty, FfiPosition::AbiParamOrReturn, ctx, mod_path, d)
}

pub(super) fn is_ffi_safe_type_in_position(
    ty: &Type,
    pos: FfiPosition,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    d: usize,
) -> bool {
    let mut visiting = FfiVisiting::default();
    is_ffi_safe_type_inner(ty, pos, ctx, mod_path, &mut visiting, d)
}

fn is_ffi_safe_type_inner(
    ty: &Type,
    pos: FfiPosition,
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
        Type::Array(a) => match pos {
            FfiPosition::AbiParamOrReturn => false,
            FfiPosition::StructField | FfiPosition::Pointee => is_ffi_safe_type_inner(
                &a.elem,
                FfiPosition::StructField,
                ctx,
                mod_path,
                visiting,
                d + 1,
            ),
        },
        Type::Paren(p) => is_ffi_safe_type_inner(&p.elem, pos, ctx, mod_path, visiting, d + 1),
        Type::Group(g) => is_ffi_safe_type_inner(&g.elem, pos, ctx, mod_path, visiting, d + 1),
        Type::Reference(r) => is_sized_ffi_pointee(&r.elem, ctx, mod_path, visiting, d + 1),
        Type::BareFn(bf) => is_ffi_safe_bare_fn(bf, ctx, mod_path, visiting, d),
        Type::Path(tp) => is_ffi_safe_type_path(ty, tp, pos, ctx, mod_path, visiting, d),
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
        ReturnType::Type(_, ret) => is_ffi_safe_type_inner(
            ret,
            FfiPosition::AbiParamOrReturn,
            ctx,
            mod_path,
            visiting,
            d + 1,
        ),
    };
    foreign
        && out_ok
        && bf.inputs.iter().all(|a| {
            is_ffi_safe_type_inner(
                &a.ty,
                FfiPosition::AbiParamOrReturn,
                ctx,
                mod_path,
                visiting,
                d + 1,
            )
        })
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

fn with_visit_guard(
    visiting: &mut FfiVisiting,
    type_id: u32,
    f: impl FnOnce(&mut FfiVisiting) -> bool,
) -> bool {
    if !visiting.structs.insert(type_id) {
        return false;
    }
    let ok = f(visiting);
    visiting.structs.remove(&type_id);
    ok
}

fn is_ffi_safe_type_path(
    ty: &Type,
    tp: &syn::TypePath,
    pos: FfiPosition,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    visiting: &mut FfiVisiting,
    d: usize,
) -> bool {
    if d > MAX_TYPE_DEPTH {
        return false;
    }
    match resolve_ffi_type_path(ty, tp, ctx, mod_path, &mut visiting.aliases) {
        ResolvedFfiPath::Alias {
            id,
            def_mod,
            target,
        } => {
            let ok = is_ffi_safe_type_inner(target.as_ref(), pos, ctx, def_mod, visiting, d + 1);
            visiting.aliases.remove(&id);
            ok
        }
        ResolvedFfiPath::LocalType { def_mod_id, info } => {
            if !info.repr_ok {
                return false;
            }
            let def_mod = ctx.mod_path_of(def_mod_id);
            with_visit_guard(visiting, info.id, |v| {
                info.fields.iter().all(|f| {
                    is_ffi_safe_type_inner(
                        f.as_ref(),
                        FfiPosition::StructField,
                        ctx,
                        def_mod,
                        v,
                        d + 1,
                    )
                })
            })
        }
        ResolvedFfiPath::OptionArg(args) => {
            is_ffi_safe_option_arg(args, ctx, mod_path, visiting, d)
        }
        ResolvedFfiPath::NonNullArg(args) => {
            is_ffi_safe_nonnull_arg(args, ctx, mod_path, visiting, d)
        }
        ResolvedFfiPath::AtomicPtrOrPhantom(args) => single_type_arg(args).is_some(),
        ResolvedFfiPath::TransparentWrapper(args) => single_type_arg(args).is_some_and(|inner| {
            is_ffi_safe_type_inner(inner, pos, ctx, mod_path, visiting, d + 1)
        }),
        ResolvedFfiPath::NonZero | ResolvedFfiPath::Primitive => true,
        ResolvedFfiPath::Unknown => false,
    }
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
        Type::Path(tp) => match resolve_ffi_type_path(ty, tp, ctx, mod_path, &mut visiting.aliases)
        {
            ResolvedFfiPath::Alias {
                id,
                def_mod,
                target,
            } => {
                let ok = is_npo_eligible_ffi_type(target.as_ref(), ctx, def_mod, visiting, d + 1);
                visiting.aliases.remove(&id);
                ok
            }
            ResolvedFfiPath::NonNullArg(args) => {
                is_ffi_safe_nonnull_arg(args, ctx, mod_path, visiting, d)
            }
            ResolvedFfiPath::NonZero => true,
            _ => false,
        },
        _ => false,
    }
}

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

/// يتحقق من أن هدف مؤشر/مرجع C-ABI ليس نوعًا غير محدّد الحجم (`[T]`, `str`, `dyn Trait`).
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
        Type::Array(a) => is_ffi_safe_type_inner(
            &a.elem,
            FfiPosition::StructField,
            ctx,
            mod_path,
            visiting,
            d + 1,
        ),
        Type::Path(tp) => match resolve_ffi_type_path(ty, tp, ctx, mod_path, &mut visiting.aliases)
        {
            ResolvedFfiPath::Alias {
                id,
                def_mod,
                target,
            } => {
                let ok = is_sized_ffi_pointee(target.as_ref(), ctx, def_mod, visiting, d + 1);
                visiting.aliases.remove(&id);
                ok
            }
            ResolvedFfiPath::LocalType { def_mod_id, info } => {
                if info.fields.is_empty() {
                    return true;
                }
                if !info.repr_ok {
                    return false;
                }
                if visiting.structs.contains(&info.id) {
                    return true;
                }
                let def_mod = ctx.mod_path_of(def_mod_id);
                with_visit_guard(visiting, info.id, |v| {
                    info.fields.iter().all(|f| {
                        is_ffi_safe_type_inner(
                            f.as_ref(),
                            FfiPosition::StructField,
                            ctx,
                            def_mod,
                            v,
                            d + 1,
                        )
                    })
                })
            }
            ResolvedFfiPath::OptionArg(args) => {
                is_ffi_safe_option_arg(args, ctx, mod_path, visiting, d)
            }
            ResolvedFfiPath::NonNullArg(args) => {
                is_ffi_safe_nonnull_arg(args, ctx, mod_path, visiting, d)
            }
            ResolvedFfiPath::AtomicPtrOrPhantom(args) => single_type_arg(args).is_some(),
            ResolvedFfiPath::TransparentWrapper(args) => single_type_arg(args)
                .is_some_and(|inner| is_sized_ffi_pointee(inner, ctx, mod_path, visiting, d + 1)),
            ResolvedFfiPath::NonZero | ResolvedFfiPath::Primitive => true,
            ResolvedFfiPath::Unknown => false,
        },
        other => {
            is_ffi_safe_type_inner(other, FfiPosition::Pointee, ctx, mod_path, visiting, d + 1)
        }
    }
}
