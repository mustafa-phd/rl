//! محلّل مسارات أنواع FFI الموحّد (المحلي أولًا قبل القوائم البيضاء للأنواع الأولية والقياسية).

use std::borrow::Cow;
use std::collections::HashSet;

use ex_ast_core::shared::strip_raw_ident;
use syn::{Path, PathArguments, Type, TypePath};

use super::{FileFfiContext, LocalTypeInfo, ModId};

#[rustfmt::skip]
pub(super) const FFI_SAFE_PRIMITIVES: &[&str] = &[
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
pub(super) const FFI_NPO_NONZERO_TYPES: &[&str] = &[
    "NonZeroI8", "NonZeroI16", "NonZeroI32", "NonZeroI64", "NonZeroI128", "NonZeroIsize",
    "NonZeroU8", "NonZeroU16", "NonZeroU32", "NonZeroU64", "NonZeroU128", "NonZeroUsize",
];

pub(super) const FFI_TRANSPARENT_WRAPPERS: &[&str] = &["MaybeUninit", "ManuallyDrop", "UnsafeCell"];

#[allow(clippy::large_enum_variant)]
pub(super) enum ResolvedFfiPath<'a> {
    Alias {
        id: usize,
        def_mod: &'a [String],
        target: Cow<'a, Type>,
    },
    LocalType {
        def_mod_id: ModId,
        info: &'a LocalTypeInfo<'a>,
    },
    OptionArg(&'a PathArguments),
    NonNullArg(&'a PathArguments),
    AtomicPtrOrPhantom(&'a PathArguments),
    TransparentWrapper(&'a PathArguments),
    NonZero,
    Primitive,
    Unknown,
}

/// يتحقق مما إذا كان المسار متعدد المقاطع ينتمي صراحةً لبادئة قياسية مسموحة (`core`/`std`/`libc`).
pub(super) fn is_allowlisted_std_type_path(path: &Path) -> bool {
    let segs: Vec<String> = path
        .segments
        .iter()
        .map(|s| strip_raw_ident(&s.ident))
        .collect();
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    match refs.as_slice() {
        [single] => path.leading_colon.is_none() && !single.is_empty(),
        [
            "core" | "std",
            "ffi" | "primitive" | "option" | "ptr" | "num" | "mem" | "cell" | "marker",
            _,
        ] => true,
        ["core" | "std", "os", "raw", _] => true,
        ["core" | "std", "sync", "atomic", _] => true,
        ["libc", _] => true,
        [
            "ffi" | "primitive" | "option" | "ptr" | "num" | "mem" | "cell" | "marker" | "atomic",
            _,
        ] if path.leading_colon.is_none() => true,
        ["os", "raw", _] | ["sync", "atomic", _] if path.leading_colon.is_none() => true,
        _ => false,
    }
}

/// يحلّ مسار نوع FFI بترتيب صارم: الأسماء المستعارة المحلية، ثم التعريفات المحلية،
/// ثم القوائم البيضاء القياسية فقط للمسارات المفردة غير المظلّلة أو بادئات `core`/`std`/`libc`.
pub(super) fn resolve_ffi_type_path<'a>(
    ty: &Type,
    tp: &'a TypePath,
    ctx: &'a FileFfiContext<'a>,
    mod_path: &[String],
    visiting_aliases: &mut HashSet<usize>,
) -> ResolvedFfiPath<'a> {
    let (None, Some(last)) = (&tp.qself, tp.path.segments.last()) else {
        return ResolvedFfiPath::Unknown;
    };

    // 1. Local type alias resolution (all path lengths: single-segment and qualified).
    if let Some(res) = ctx.parsed.map(|p| p.local_type_resolver())
        && let Some((id, def_mod, target)) =
            res.resolve_alias_type_in_scope_with_mod(ty, mod_path, visiting_aliases)
    {
        return ResolvedFfiPath::Alias {
            id,
            def_mod,
            target,
        };
    }

    // 2. Local struct/enum/union resolution (all path lengths, before any primitive/std check).
    if let Some((def_mod_id, info)) = ctx.get_local_type(&tp.path, mod_path) {
        return ResolvedFfiPath::LocalType { def_mod_id, info };
    }

    // 3. Only accept std/core/primitive names on single-segment or allowlisted std/core/libc paths.
    if !is_allowlisted_std_type_path(&tp.path) {
        return ResolvedFfiPath::Unknown;
    }

    let id = strip_raw_ident(&last.ident);
    if id == "Option" {
        return ResolvedFfiPath::OptionArg(&last.arguments);
    }
    if id == "NonNull" {
        return ResolvedFfiPath::NonNullArg(&last.arguments);
    }
    if id == "AtomicPtr" || id == "PhantomData" {
        return ResolvedFfiPath::AtomicPtrOrPhantom(&last.arguments);
    }
    if FFI_TRANSPARENT_WRAPPERS.contains(&id.as_str()) {
        return ResolvedFfiPath::TransparentWrapper(&last.arguments);
    }
    if FFI_NPO_NONZERO_TYPES.contains(&id.as_str()) {
        return ResolvedFfiPath::NonZero;
    }
    if FFI_SAFE_PRIMITIVES.contains(&id.as_str()) {
        return ResolvedFfiPath::Primitive;
    }
    ResolvedFfiPath::Unknown
}
