//! ماسح قدرات الأنواع (`TypeCapabilityScanner`) للمؤشرات الخام ومؤشرات `unsafe fn`.
//!
//! يتتبع `LocalTypeResolver::local_item_fields` مع حارس دورات مزدوج (`aliases` و`items`)
//! لاكتشاف `*const T` و`*mut T` و`NonNull<T>` و`AtomicPtr<T>` و`unsafe fn(...)` حتى داخل
//! البنى والتعدادات المغلّفة محليًا.

use std::collections::HashSet;

use syn::{GenericArgument, Path, PathArguments, ReturnType, Type, TypeParamBound};

use ex_ast_core::shared::{LocalTypeResolver, unwrap_type_parens_groups};

/// سياق حلّ الأنواع صفري التخصيص: يحمل مسار الوحدة المعجمي الحالي ونوع `Self` المحيط إن وُجد.
#[derive(Clone, Copy, Default)]
pub struct TypeResolutionCtx<'a> {
    pub mod_path: &'a [String],
    pub self_ty: Option<&'a Type>,
}

impl<'a> TypeResolutionCtx<'a> {
    #[must_use]
    pub const fn new(mod_path: &'a [String], self_ty: Option<&'a Type>) -> Self {
        Self { mod_path, self_ty }
    }

    #[must_use]
    pub const fn with_mod_path(mod_path: &'a [String]) -> Self {
        Self {
            mod_path,
            self_ty: None,
        }
    }

    #[must_use]
    pub const fn in_mod(self, mod_path: &'a [String]) -> Self {
        Self { mod_path, ..self }
    }

    #[must_use]
    pub const fn with_self_ty(self, self_ty: Option<&'a Type>) -> Self {
        Self { self_ty, ..self }
    }
}

#[derive(Default)]
struct CapabilityVisited {
    aliases: HashSet<usize>,
    items: HashSet<usize>,
    visiting_self: bool,
}

/// ماسح موحّد لاكتشاف المؤشرات الخام و`unsafe fn` عبر الأسماء المستعارة والبنى المحلية.
pub struct TypeCapabilityScanner<'a> {
    resolver: &'a LocalTypeResolver<'a>,
}

impl<'a> TypeCapabilityScanner<'a> {
    /// ينشئ ماسح قدرات أنواع يستند إلى [`LocalTypeResolver`].
    #[must_use]
    pub const fn new(resolver: &'a LocalTypeResolver<'a>) -> Self {
        Self { resolver }
    }

    /// يتحقق مما إذا كان النوع يحتوي مؤشرًا خامًا (`*const`, `*mut`, `NonNull`, `AtomicPtr`)
    /// مباشرةً أو عبر اسم مستعار أو داخل بنية/تعداد محلي.
    #[must_use]
    pub fn type_contains_raw_ptr(&self, ty: &Type, mod_path: &[String]) -> bool {
        self.type_contains_raw_ptr_in_ctx(ty, TypeResolutionCtx::with_mod_path(mod_path))
    }

    /// نسخة تقبل [`TypeResolutionCtx`] وتحلّ `Self` إلى نوع كتلة `impl` المحيطة بأمان.
    #[must_use]
    pub fn type_contains_raw_ptr_in_ctx(&self, ty: &Type, ctx: TypeResolutionCtx<'_>) -> bool {
        let mut visited = CapabilityVisited::default();
        self.scan_raw_ptr(ty, ctx, &mut visited)
    }

    /// يتحقق مما إذا كان قيد السمة يحتوي مؤشرًا خامًا.
    #[must_use]
    pub fn bound_contains_raw_ptr(&self, bound: &TypeParamBound, mod_path: &[String]) -> bool {
        self.bound_contains_raw_ptr_in_ctx(bound, TypeResolutionCtx::with_mod_path(mod_path))
    }

    /// نسخة تقبل [`TypeResolutionCtx`] من [`Self::bound_contains_raw_ptr`].
    #[must_use]
    pub fn bound_contains_raw_ptr_in_ctx(
        &self,
        bound: &TypeParamBound,
        ctx: TypeResolutionCtx<'_>,
    ) -> bool {
        let mut visited = CapabilityVisited::default();
        self.scan_raw_ptr_bound(bound, ctx, &mut visited)
    }

    /// يتحقق مما إذا كان النوع يحتوي مؤشر دالة `unsafe fn(...)` مباشرةً أو عبر اسم مستعار
    /// أو داخل بنية/تعداد محلي.
    #[must_use]
    pub fn type_contains_unsafe_bare_fn(&self, ty: &Type, mod_path: &[String]) -> bool {
        self.type_contains_unsafe_bare_fn_in_ctx(ty, TypeResolutionCtx::with_mod_path(mod_path))
    }

    /// نسخة تقبل [`TypeResolutionCtx`] من [`Self::type_contains_unsafe_bare_fn`].
    #[must_use]
    pub fn type_contains_unsafe_bare_fn_in_ctx(
        &self,
        ty: &Type,
        ctx: TypeResolutionCtx<'_>,
    ) -> bool {
        let mut visited = CapabilityVisited::default();
        self.scan_unsafe_bare_fn(ty, ctx, &mut visited)
    }

    /// يتحقق مما إذا كان قيد السمة يحتوي مؤشر دالة `unsafe fn(...)`.
    #[must_use]
    pub fn bound_contains_unsafe_bare_fn(
        &self,
        bound: &TypeParamBound,
        mod_path: &[String],
    ) -> bool {
        self.bound_contains_unsafe_bare_fn_in_ctx(bound, TypeResolutionCtx::with_mod_path(mod_path))
    }

    /// نسخة تقبل [`TypeResolutionCtx`] من [`Self::bound_contains_unsafe_bare_fn`].
    #[must_use]
    pub fn bound_contains_unsafe_bare_fn_in_ctx(
        &self,
        bound: &TypeParamBound,
        ctx: TypeResolutionCtx<'_>,
    ) -> bool {
        let mut visited = CapabilityVisited::default();
        self.scan_unsafe_bare_fn_bound(bound, ctx, &mut visited)
    }

    /// يتحقق مما إذا كان مسار سمة أو نوع يحتوي مؤشر دالة `unsafe fn(...)`.
    #[must_use]
    pub fn path_contains_unsafe_bare_fn(&self, path: &Path, mod_path: &[String]) -> bool {
        self.path_contains_unsafe_bare_fn_in_ctx(path, TypeResolutionCtx::with_mod_path(mod_path))
    }

    /// نسخة تقبل [`TypeResolutionCtx`] من [`Self::path_contains_unsafe_bare_fn`].
    #[must_use]
    pub fn path_contains_unsafe_bare_fn_in_ctx(
        &self,
        path: &Path,
        ctx: TypeResolutionCtx<'_>,
    ) -> bool {
        let mut visited = CapabilityVisited::default();
        self.scan_unsafe_bare_fn_path(path, ctx, &mut visited, false)
    }

    fn scan_raw_ptr_bound(
        &self,
        bound: &TypeParamBound,
        ctx: TypeResolutionCtx<'_>,
        visited: &mut CapabilityVisited,
    ) -> bool {
        let TypeParamBound::Trait(tb) = bound else {
            return false;
        };
        self.scan_raw_ptr_path(&tb.path, ctx, visited, false)
    }

    fn scan_raw_ptr_path(
        &self,
        path: &Path,
        ctx: TypeResolutionCtx<'_>,
        visited: &mut CapabilityVisited,
        check_local_item: bool,
    ) -> bool {
        if path.is_ident("Self")
            && let Some(self_ty) = ctx.self_ty
            && !visited.visiting_self
        {
            visited.visiting_self = true;
            let hit = self.scan_raw_ptr(self_ty, ctx.with_self_ty(None), visited);
            visited.visiting_self = false;
            if hit {
                return true;
            }
        }
        let seg_hit = path.segments.iter().any(|seg| {
            ex_ast_core::shared::ident_in_raw(&seg.ident, &["NonNull", "AtomicPtr"])
                || match &seg.arguments {
                    PathArguments::None => false,
                    PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                        GenericArgument::Type(t) => self.scan_raw_ptr(t, ctx, visited),
                        GenericArgument::AssocType(at) => self.scan_raw_ptr(&at.ty, ctx, visited),
                        GenericArgument::Constraint(c) => c
                            .bounds
                            .iter()
                            .any(|b| self.scan_raw_ptr_bound(b, ctx, visited)),
                        _ => false,
                    }),
                    PathArguments::Parenthesized(p) => {
                        p.inputs.iter().any(|t| self.scan_raw_ptr(t, ctx, visited))
                            || matches!(
                                &p.output,
                                ReturnType::Type(_, ret)
                                    if self.scan_raw_ptr(ret, ctx, visited)
                            )
                    }
                }
        });
        if seg_hit {
            return true;
        }
        if check_local_item
            && let Some((item_id, item_mod, fields)) =
                self.resolver.lookup_local_item_in_scope(path, ctx.mod_path)
            && visited.items.insert(item_id)
        {
            let field_ctx = TypeResolutionCtx::with_mod_path(item_mod);
            let hit = fields
                .iter()
                .any(|f| self.scan_raw_ptr(f.as_ref(), field_ctx, visited));
            visited.items.remove(&item_id);
            return hit;
        }
        false
    }

    fn scan_raw_ptr(
        &self,
        ty: &Type,
        ctx: TypeResolutionCtx<'_>,
        visited: &mut CapabilityVisited,
    ) -> bool {
        let inner = unwrap_type_parens_groups(ty);
        if let Some((alias, def_mod, target)) = self.resolver.resolve_alias_type_in_scope_with_mod(
            inner,
            ctx.mod_path,
            &mut visited.aliases,
        ) {
            let hit = self.scan_raw_ptr(target.as_ref(), ctx.in_mod(def_mod), visited);
            visited.aliases.remove(&alias);
            if hit {
                return true;
            }
        }
        match inner {
            Type::Ptr(_) => true,
            Type::Reference(r) => self.scan_raw_ptr(&r.elem, ctx, visited),
            Type::Slice(s) => self.scan_raw_ptr(&s.elem, ctx, visited),
            Type::Array(a) => self.scan_raw_ptr(&a.elem, ctx, visited),
            Type::Tuple(t) => t.elems.iter().any(|e| self.scan_raw_ptr(e, ctx, visited)),
            Type::BareFn(bf) => {
                bf.inputs
                    .iter()
                    .any(|a| self.scan_raw_ptr(&a.ty, ctx, visited))
                    || matches!(
                        &bf.output,
                        ReturnType::Type(_, ret) if self.scan_raw_ptr(ret, ctx, visited)
                    )
            }
            Type::ImplTrait(it) => it
                .bounds
                .iter()
                .any(|b| self.scan_raw_ptr_bound(b, ctx, visited)),
            Type::TraitObject(to) => to
                .bounds
                .iter()
                .any(|b| self.scan_raw_ptr_bound(b, ctx, visited)),
            Type::Path(tp) => {
                if let Some(qself) = &tp.qself
                    && self.scan_raw_ptr(&qself.ty, ctx, visited)
                {
                    return true;
                }
                self.scan_raw_ptr_path(&tp.path, ctx, visited, true)
            }
            _ => false,
        }
    }

    fn scan_unsafe_bare_fn_bound(
        &self,
        bound: &TypeParamBound,
        ctx: TypeResolutionCtx<'_>,
        visited: &mut CapabilityVisited,
    ) -> bool {
        let TypeParamBound::Trait(tb) = bound else {
            return false;
        };
        self.scan_unsafe_bare_fn_path(&tb.path, ctx, visited, false)
    }

    fn scan_unsafe_bare_fn_path(
        &self,
        path: &Path,
        ctx: TypeResolutionCtx<'_>,
        visited: &mut CapabilityVisited,
        check_local_item: bool,
    ) -> bool {
        if path.is_ident("Self")
            && let Some(self_ty) = ctx.self_ty
            && !visited.visiting_self
        {
            visited.visiting_self = true;
            let hit = self.scan_unsafe_bare_fn(self_ty, ctx.with_self_ty(None), visited);
            visited.visiting_self = false;
            if hit {
                return true;
            }
        }
        let seg_hit = path.segments.iter().any(|s| match &s.arguments {
            PathArguments::AngleBracketed(ab) => ab.args.iter().any(|a| match a {
                GenericArgument::Type(i) => self.scan_unsafe_bare_fn(i, ctx, visited),
                GenericArgument::AssocType(at) => self.scan_unsafe_bare_fn(&at.ty, ctx, visited),
                GenericArgument::Constraint(c) => c
                    .bounds
                    .iter()
                    .any(|b| self.scan_unsafe_bare_fn_bound(b, ctx, visited)),
                _ => false,
            }),
            PathArguments::Parenthesized(p) => {
                p.inputs
                    .iter()
                    .any(|i| self.scan_unsafe_bare_fn(i, ctx, visited))
                    || matches!(
                        &p.output,
                        ReturnType::Type(_, r) if self.scan_unsafe_bare_fn(r, ctx, visited)
                    )
            }
            PathArguments::None => false,
        });
        if seg_hit {
            return true;
        }
        if check_local_item
            && let Some((item_id, item_mod, fields)) =
                self.resolver.lookup_local_item_in_scope(path, ctx.mod_path)
            && visited.items.insert(item_id)
        {
            let field_ctx = TypeResolutionCtx::with_mod_path(item_mod);
            let hit = fields
                .iter()
                .any(|f| self.scan_unsafe_bare_fn(f.as_ref(), field_ctx, visited));
            visited.items.remove(&item_id);
            return hit;
        }
        false
    }

    fn scan_unsafe_bare_fn(
        &self,
        ty: &Type,
        ctx: TypeResolutionCtx<'_>,
        visited: &mut CapabilityVisited,
    ) -> bool {
        let inner = unwrap_type_parens_groups(ty);
        if let Some((alias, def_mod, target)) = self.resolver.resolve_alias_type_in_scope_with_mod(
            inner,
            ctx.mod_path,
            &mut visited.aliases,
        ) {
            let hit = self.scan_unsafe_bare_fn(target.as_ref(), ctx.in_mod(def_mod), visited);
            visited.aliases.remove(&alias);
            if hit {
                return true;
            }
        }
        match inner {
            Type::BareFn(bf) => {
                bf.unsafety.is_some()
                    || bf
                        .inputs
                        .iter()
                        .any(|a| self.scan_unsafe_bare_fn(&a.ty, ctx, visited))
                    || matches!(
                        &bf.output,
                        ReturnType::Type(_, r) if self.scan_unsafe_bare_fn(r, ctx, visited)
                    )
            }
            Type::Reference(r) => self.scan_unsafe_bare_fn(&r.elem, ctx, visited),
            Type::Ptr(p) => self.scan_unsafe_bare_fn(&p.elem, ctx, visited),
            Type::Slice(s) => self.scan_unsafe_bare_fn(&s.elem, ctx, visited),
            Type::Array(a) => self.scan_unsafe_bare_fn(&a.elem, ctx, visited),
            Type::Tuple(t) => t
                .elems
                .iter()
                .any(|e| self.scan_unsafe_bare_fn(e, ctx, visited)),
            Type::ImplTrait(it) => it
                .bounds
                .iter()
                .any(|b| self.scan_unsafe_bare_fn_bound(b, ctx, visited)),
            Type::TraitObject(to) => to
                .bounds
                .iter()
                .any(|b| self.scan_unsafe_bare_fn_bound(b, ctx, visited)),
            Type::Path(tp) => {
                if let Some(qself) = &tp.qself
                    && self.scan_unsafe_bare_fn(&qself.ty, ctx, visited)
                {
                    return true;
                }
                self.scan_unsafe_bare_fn_path(&tp.path, ctx, visited, true)
            }
            _ => false,
        }
    }
}
