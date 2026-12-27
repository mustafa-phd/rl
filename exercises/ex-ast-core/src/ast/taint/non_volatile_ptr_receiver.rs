//! تصنيف نوع المُستقبِل والربط المحلّي (`LocalBinding` / `ReceiverKind`) لفاحص الوصول غير
//! المتطاير للمؤشرات (`non_volatile_ptr.rs`)، للتمييز بين المؤشرات الخام و`NonNull`
//! و`UnsafeCell` وبين القيم الآمنة مثل `Option::as_ref` داخل كتل `unsafe`.

use syn::{Expr, FnArg, Item, Local, Member, Pat, ReturnType, Signature, Stmt, Type};

use super::super::walker::ScopeStack;
use super::super::{
    ParsedSource, collect_alias_candidates, collect_pat_idents, unwrap_transparent_expr,
};
use super::non_volatile_ptr::{NON_VOLATILE_PTR_FREE_CALLS, NON_VOLATILE_PTR_METHOD_CALLS};
use crate::shared::{LocalTypeResolver, strip_raw_ident};

const SAFE_NON_PTR_TYPE_NAMES: &[&str] = &[
    "Option", "Result", "Vec", "String", "Box", "Arc", "Rc", "Cow", "BTreeMap", "HashMap",
    "BTreeSet", "HashSet", "VecDeque", "PathBuf", "Path", "OsString", "OsStr", "str", "bool",
    "char", "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
    "f32", "f64",
];

const PTR_RETURNING_METHODS: &[&str] = &[
    "as_ptr",
    "as_mut_ptr",
    "cast",
    "cast_const",
    "cast_mut",
    "add",
    "sub",
    "offset",
    "wrapping_add",
    "wrapping_sub",
    "wrapping_offset",
    "byte_add",
    "byte_sub",
    "byte_offset",
    "with_addr",
    "map_addr",
];

const SAFE_OPTION_RESULT_COMBINATORS: &[&str] = &[
    "as_ref",
    "as_mut",
    "as_deref",
    "as_deref_mut",
    "map",
    "and_then",
    "or",
    "or_else",
    "filter",
    "copied",
    "cloned",
    "ok",
    "err",
    "first",
    "last",
    "get_mut",
    "take",
];

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum ReceiverKind {
    #[default]
    Unknown,
    SafeNonPtr,
    PtrLike,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct LocalBinding {
    pub(super) is_safe_ref: bool,
    pub(super) is_safe_ref_fn: bool,
    pub(super) receiver_kind: ReceiverKind,
    pub(super) fn_return_receiver_kind: ReceiverKind,
}

pub(super) fn type_is_safe_ref(mut ty: &Type) -> bool {
    loop {
        match ty {
            Type::Reference(_) => return true,
            Type::Paren(p) => ty = &p.elem,
            Type::Group(g) => ty = &g.elem,
            _ => return false,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct TypeAliasEnv<'a> {
    pub(super) local_aliases: &'a ScopeStack<Type>,
    pub(super) file_resolver: Option<&'a LocalTypeResolver<'a>>,
}

pub(super) fn classify_type(ty: &Type, aliases: &TypeAliasEnv<'_>) -> ReceiverKind {
    let mut visiting = Vec::new();
    classify_type_inner(ty, aliases, &mut visiting)
}

fn classify_type_inner(
    mut ty: &Type,
    aliases: &TypeAliasEnv<'_>,
    visiting: &mut Vec<String>,
) -> ReceiverKind {
    loop {
        match ty {
            Type::Paren(p) => ty = &p.elem,
            Type::Group(g) => ty = &g.elem,
            Type::Ptr(_) => return ReceiverKind::PtrLike,
            Type::Reference(r) => return classify_type_inner(&r.elem, aliases, visiting),
            Type::Slice(_) | Type::Array(_) | Type::Tuple(_) => return ReceiverKind::SafeNonPtr,
            Type::Path(tp) => {
                let Some(seg) = tp.path.segments.last() else {
                    return ReceiverKind::Unknown;
                };
                let name = strip_raw_ident(&seg.ident);
                let is_explicit_std = tp.qself.is_none()
                    && tp.path.segments.len() >= 2
                    && matches!(
                        strip_raw_ident(&tp.path.segments[0].ident).as_str(),
                        "core" | "std" | "alloc"
                    );
                if !is_explicit_std && tp.qself.is_none() {
                    let resolved = if tp.path.segments.len() == 1 {
                        aliases
                            .local_aliases
                            .lookup_ref(&seg.ident)
                            .or_else(|| aliases.file_resolver.and_then(|r| r.resolve_alias(&name)))
                    } else {
                        aliases.file_resolver.and_then(|r| r.resolve_alias(&name))
                    };
                    if let Some(target) = resolved {
                        if visiting.iter().any(|v| v == &name) {
                            return ReceiverKind::Unknown;
                        }
                        visiting.push(name);
                        let kind = classify_type_inner(target, aliases, visiting);
                        visiting.pop();
                        return kind;
                    }
                    if aliases
                        .file_resolver
                        .is_some_and(|r| r.local_item_fields(&name).is_some())
                    {
                        return ReceiverKind::Unknown;
                    }
                }
                if matches!(name.as_str(), "NonNull" | "UnsafeCell") {
                    return ReceiverKind::PtrLike;
                }
                if SAFE_NON_PTR_TYPE_NAMES.iter().any(|&s| s == name) {
                    return ReceiverKind::SafeNonPtr;
                }
                return ReceiverKind::Unknown;
            }
            _ => return ReceiverKind::Unknown,
        }
    }
}

pub(super) fn sig_returns_safe_ref(sig: &Signature) -> bool {
    matches!(&sig.output, ReturnType::Type(_, ty) if type_is_safe_ref(ty))
}

pub(super) fn sig_return_receiver_kind(
    sig: &Signature,
    aliases: &TypeAliasEnv<'_>,
) -> ReceiverKind {
    match &sig.output {
        ReturnType::Type(_, ty) => classify_type(ty, aliases),
        ReturnType::Default => ReceiverKind::Unknown,
    }
}

pub(super) fn pat_explicit_safe_ref(pat: &Pat) -> bool {
    match pat {
        Pat::Type(pt) => type_is_safe_ref(&pt.ty),
        Pat::Paren(pp) => pat_explicit_safe_ref(&pp.pat),
        _ => false,
    }
}

fn pat_explicit_receiver_kind(pat: &Pat, aliases: &TypeAliasEnv<'_>) -> ReceiverKind {
    match pat {
        Pat::Type(pt) => classify_type(&pt.ty, aliases),
        Pat::Paren(pp) => pat_explicit_receiver_kind(&pp.pat, aliases),
        _ => ReceiverKind::Unknown,
    }
}

fn helper_returns_safe_ref(name: &str, file_source: Option<&ParsedSource>) -> bool {
    let Some(parsed) = file_source else {
        return false;
    };
    let mut found = false;
    for candidate in collect_alias_candidates(name, parsed.use_aliases()) {
        for body in parsed.fn_bodies(candidate) {
            found = true;
            let Some(sig) = body.sig() else {
                return false;
            };
            if body.is_unsafe_fn() || !sig_returns_safe_ref(sig) {
                return false;
            }
        }
    }
    found
}

fn helper_return_receiver_kind(
    name: &str,
    file_source: Option<&ParsedSource>,
    aliases: &TypeAliasEnv<'_>,
) -> ReceiverKind {
    let Some(parsed) = file_source else {
        return ReceiverKind::Unknown;
    };
    let mut found = false;
    let mut all_safe = true;
    for candidate in collect_alias_candidates(name, parsed.use_aliases()) {
        for body in parsed.fn_bodies(candidate) {
            found = true;
            let Some(sig) = body.sig() else {
                return ReceiverKind::Unknown;
            };
            let kind = sig_return_receiver_kind(sig, aliases);
            if kind == ReceiverKind::PtrLike {
                return ReceiverKind::PtrLike;
            }
            if body.is_unsafe_fn() || kind != ReceiverKind::SafeNonPtr {
                all_safe = false;
            }
        }
    }
    if found && all_safe {
        ReceiverKind::SafeNonPtr
    } else {
        ReceiverKind::Unknown
    }
}

fn collect_struct_field_kinds(
    items: &[Item],
    field_name: &str,
    aliases: &TypeAliasEnv<'_>,
    out: &mut Vec<ReceiverKind>,
) {
    for item in items {
        match item {
            Item::Struct(st) => {
                if let syn::Fields::Named(named) = &st.fields {
                    for f in &named.named {
                        if f.ident.as_ref().is_some_and(|id| id == field_name) {
                            out.push(classify_type(&f.ty, aliases));
                        }
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, sub)) = &m.content {
                    collect_struct_field_kinds(sub, field_name, aliases, out);
                }
            }
            _ => {}
        }
    }
}

fn field_receiver_kind(
    field_name: &str,
    file_source: Option<&ParsedSource>,
    aliases: &TypeAliasEnv<'_>,
) -> ReceiverKind {
    let Some(parsed) = file_source else {
        return ReceiverKind::Unknown;
    };
    let mut kinds = Vec::new();
    collect_struct_field_kinds(&parsed.file().items, field_name, aliases, &mut kinds);
    if kinds.is_empty() {
        return ReceiverKind::Unknown;
    }
    if kinds.contains(&ReceiverKind::PtrLike) {
        return ReceiverKind::PtrLike;
    }
    if kinds.iter().all(|&k| k == ReceiverKind::SafeNonPtr) {
        ReceiverKind::SafeNonPtr
    } else {
        ReceiverKind::Unknown
    }
}

pub(super) fn peel_raw_addr_place<'a>(
    mut expr: &'a Expr,
    index_exprs: &mut Vec<&'a Expr>,
) -> &'a Expr {
    loop {
        match expr {
            Expr::Paren(ep) => expr = &ep.expr,
            Expr::Group(eg) => expr = &eg.expr,
            Expr::Field(ef) => expr = &ef.base,
            Expr::Index(ei) => {
                index_exprs.push(&ei.index);
                expr = &ei.expr;
            }
            Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Deref(_)) => return &eu.expr,
            _ => return expr,
        }
    }
}

pub(super) fn expr_is_safe_ref(
    expr: &Expr,
    locals: &ScopeStack<LocalBinding>,
    file_source: Option<&ParsedSource>,
) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Reference(_) => true,
        Expr::Path(ep) if ep.qself.is_none() => ep
            .path
            .get_ident()
            .is_some_and(|id| locals.lookup(id).is_some_and(|b| b.is_safe_ref)),
        Expr::Call(ec) => {
            let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
                return false;
            };
            if ep.qself.is_some() {
                return false;
            }
            if let Some(id) = ep.path.get_ident()
                && let Some(binding) = locals.lookup(id)
            {
                return binding.is_safe_ref_fn;
            }
            let Some(seg) = ep.path.segments.last() else {
                return false;
            };
            let name = seg.ident.to_string();
            !NON_VOLATILE_PTR_FREE_CALLS.iter().any(|&f| f == name)
                && helper_returns_safe_ref(&name, file_source)
        }
        Expr::MethodCall(mc) => {
            let name = mc.method.to_string();
            !NON_VOLATILE_PTR_METHOD_CALLS.iter().any(|&m| m == name)
                && helper_returns_safe_ref(&name, file_source)
        }
        _ => false,
    }
}

pub(super) fn expr_receiver_kind(
    expr: &Expr,
    locals: &ScopeStack<LocalBinding>,
    file_source: Option<&ParsedSource>,
    aliases: &TypeAliasEnv<'_>,
) -> ReceiverKind {
    match unwrap_transparent_expr(expr) {
        Expr::Cast(c) => classify_type(&c.ty, aliases),
        Expr::RawAddr(_) => ReceiverKind::PtrLike,
        Expr::Reference(r) => expr_receiver_kind(&r.expr, locals, file_source, aliases),
        Expr::Lit(_) | Expr::Array(_) | Expr::Repeat(_) | Expr::Tuple(_) => {
            ReceiverKind::SafeNonPtr
        }
        Expr::Path(ep) if ep.qself.is_none() => {
            if let Some(id) = ep.path.get_ident() {
                if let Some(binding) = locals.lookup(id) {
                    return binding.receiver_kind;
                }
                if id == "None" {
                    return ReceiverKind::SafeNonPtr;
                }
            } else if ep.path.segments.len() >= 2
                && ep.path.segments[ep.path.segments.len() - 2].ident == "Option"
                && ep.path.segments.last().is_some_and(|s| s.ident == "None")
            {
                return ReceiverKind::SafeNonPtr;
            }
            ReceiverKind::Unknown
        }
        Expr::Field(ef) => match &ef.member {
            Member::Named(id) => field_receiver_kind(&id.to_string(), file_source, aliases),
            Member::Unnamed(_) => ReceiverKind::Unknown,
        },
        Expr::Call(ec) => {
            let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
                return ReceiverKind::Unknown;
            };
            if ep.qself.is_some() {
                return ReceiverKind::Unknown;
            }
            if let Some(id) = ep.path.get_ident() {
                if let Some(binding) = locals.lookup(id) {
                    return binding.fn_return_receiver_kind;
                }
                if matches!(id.to_string().as_str(), "Some" | "Ok" | "Err") {
                    return ReceiverKind::SafeNonPtr;
                }
            }
            let Some(last) = ep.path.segments.last() else {
                return ReceiverKind::Unknown;
            };
            let last_name = last.ident.to_string();
            if matches!(last_name.as_str(), "Some" | "Ok" | "Err") {
                return ReceiverKind::SafeNonPtr;
            }
            if ep.path.segments.len() >= 2 {
                let prev_seg = &ep.path.segments[ep.path.segments.len() - 2];
                let prev = strip_raw_ident(&prev_seg.ident);
                if prev == "NonNull" {
                    return if last_name == "new" {
                        ReceiverKind::SafeNonPtr
                    } else {
                        ReceiverKind::PtrLike
                    };
                }
                if prev == "UnsafeCell" {
                    return ReceiverKind::PtrLike;
                }
                let prev_shadowed = aliases.local_aliases.lookup_ref(&prev_seg.ident).is_some()
                    || aliases.file_resolver.is_some_and(|r| {
                        r.resolve_alias(&prev).is_some() || r.local_item_fields(&prev).is_some()
                    });
                if !prev_shadowed
                    && matches!(
                        prev.as_str(),
                        "Option" | "Result" | "Box" | "Vec" | "String" | "Arc" | "Rc"
                    )
                    && matches!(
                        last_name.as_str(),
                        "new" | "from" | "with_capacity" | "as_ref" | "as_mut"
                    )
                {
                    return ReceiverKind::SafeNonPtr;
                }
            }
            if NON_VOLATILE_PTR_FREE_CALLS.iter().any(|&f| f == last_name) {
                return ReceiverKind::Unknown;
            }
            helper_return_receiver_kind(&last_name, file_source, aliases)
        }
        Expr::MethodCall(mc) => {
            let name = mc.method.to_string();
            if PTR_RETURNING_METHODS.iter().any(|&m| m == name) {
                return ReceiverKind::PtrLike;
            }
            if name == "get" {
                return if expr_receiver_kind(&mc.receiver, locals, file_source, aliases)
                    == ReceiverKind::SafeNonPtr
                {
                    ReceiverKind::SafeNonPtr
                } else {
                    ReceiverKind::PtrLike
                };
            }
            if SAFE_OPTION_RESULT_COMBINATORS.iter().any(|&m| m == name) {
                return if expr_receiver_kind(&mc.receiver, locals, file_source, aliases)
                    == ReceiverKind::SafeNonPtr
                {
                    ReceiverKind::SafeNonPtr
                } else {
                    ReceiverKind::Unknown
                };
            }
            if NON_VOLATILE_PTR_METHOD_CALLS.iter().any(|&m| m == name) {
                return ReceiverKind::Unknown;
            }
            helper_return_receiver_kind(&name, file_source, aliases)
        }
        Expr::Block(eb) => match eb.block.stmts.last() {
            Some(Stmt::Expr(tail, None)) => expr_receiver_kind(tail, locals, file_source, aliases),
            _ => ReceiverKind::Unknown,
        },
        Expr::Unsafe(eu) => match eu.block.stmts.last() {
            Some(Stmt::Expr(tail, None)) => expr_receiver_kind(tail, locals, file_source, aliases),
            _ => ReceiverKind::Unknown,
        },
        _ => ReceiverKind::Unknown,
    }
}

pub(super) fn bind_pat(
    pat: &Pat,
    is_safe_ref: bool,
    receiver_kind: ReceiverKind,
    locals: &mut ScopeStack<LocalBinding>,
) {
    let binding = LocalBinding {
        is_safe_ref,
        is_safe_ref_fn: false,
        receiver_kind,
        fn_return_receiver_kind: ReceiverKind::Unknown,
    };
    let mut names = Vec::new();
    collect_pat_idents(pat, &mut names);
    for name in names {
        locals.bind(name, binding);
    }
}

pub(super) fn seed_sig_locals(
    sig: &Signature,
    locals: &mut ScopeStack<LocalBinding>,
    aliases: &TypeAliasEnv<'_>,
) {
    for arg in &sig.inputs {
        match arg {
            FnArg::Receiver(r) => {
                let binding = LocalBinding {
                    is_safe_ref: r.reference.is_some(),
                    is_safe_ref_fn: false,
                    receiver_kind: ReceiverKind::Unknown,
                    fn_return_receiver_kind: ReceiverKind::Unknown,
                };
                locals.bind("self".to_string(), binding);
            }
            FnArg::Typed(pt) => bind_pat(
                &pt.pat,
                type_is_safe_ref(&pt.ty),
                classify_type(&pt.ty, aliases),
                locals,
            ),
        }
    }
}

pub(super) fn bind_local(
    local: &Local,
    locals: &mut ScopeStack<LocalBinding>,
    file_source: Option<&ParsedSource>,
    aliases: &TypeAliasEnv<'_>,
) {
    let is_safe_ref = pat_explicit_safe_ref(&local.pat)
        || local
            .init
            .as_ref()
            .is_some_and(|init| expr_is_safe_ref(&init.expr, locals, file_source));
    let explicit_kind = pat_explicit_receiver_kind(&local.pat, aliases);
    let receiver_kind = if explicit_kind != ReceiverKind::Unknown {
        explicit_kind
    } else {
        local.init.as_ref().map_or(ReceiverKind::Unknown, |init| {
            expr_receiver_kind(&init.expr, locals, file_source, aliases)
        })
    };
    bind_pat(&local.pat, is_safe_ref, receiver_kind, locals);
}
