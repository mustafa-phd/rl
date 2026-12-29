//! محلّل رموز وأسماء مستعارة مغلق-عند-الفشل (fail-closed) يكتشف التظليل المحلّي وإعادة التسمية المضلّلة.

use std::collections::HashMap;

use syn::{ExprPath, File, Item};

use super::aliases::{alias_resolves_to, ident_eq, ident_name};
use super::source::ParsedSource;
use super::walker::{AstEvent, any_in_file};

/// يتحقق مما إذا كان الملف يعرّف عنصر قيمة أو نوع محليًا بالاسم `name`
/// (بما في ذلك العناصر المتداخلة داخل الكتل والوحدات).
pub(crate) fn file_shadows_value_or_type(file: &File, name: &str) -> bool {
    any_in_file(file, |ev| match ev {
        AstEvent::Item(item) => match item {
            Item::Const(i) => ident_eq(&i.ident, name),
            Item::Static(i) => ident_eq(&i.ident, name),
            Item::Fn(i) => ident_eq(&i.sig.ident, name),
            Item::Struct(i) => ident_eq(&i.ident, name),
            Item::Enum(i) => ident_eq(&i.ident, name),
            Item::Type(i) => ident_eq(&i.ident, name),
            Item::Mod(i) => ident_eq(&i.ident, name),
            Item::Trait(i) => ident_eq(&i.ident, name),
            Item::Union(i) => ident_eq(&i.ident, name),
            _ => false,
        },
        _ => false,
    })
}

/// يتحقق مما إذا كان الملف يعرّف عنصر قيمة أو نوع محليًا بالاسم `name`
/// (بما في ذلك العناصر المتداخلة داخل الكتل والوحدات).
pub fn parsed_shadows_value_or_type(source: &ParsedSource, name: &str) -> bool {
    file_shadows_value_or_type(source.file(), name)
}

pub(crate) fn ident_resolves_to_unshadowed_in_file(
    ident: &syn::Ident,
    target: &str,
    file_and_aliases: Option<(&File, &HashMap<String, Vec<String>>)>,
    local_shadows: &[String],
) -> bool {
    let name = ident_name(ident);
    if local_shadows.iter().any(|s| s == &name) {
        return false;
    }
    let Some((file, aliases)) = file_and_aliases else {
        return name == target;
    };
    if file_shadows_value_or_type(file, &name) {
        return false;
    }
    if let Some(targets) = aliases.get(&name) {
        return !targets.is_empty()
            && targets.iter().all(|t| {
                alias_resolves_to(t, target, aliases) && !file_shadows_value_or_type(file, t)
            });
    }
    name == target
}

/// يتحقق (بشكل مغلق عند الفشل) مما إذا كان المعرّف `ident` يؤول إلى الرمز القياسي `target`
/// دون تظليل محلي أو إعادة تسمية مضلّلة مثل `use Ordering::Acquire as SeqCst;`.
pub fn ident_resolves_to_unshadowed(
    ident: &syn::Ident,
    target: &str,
    source: Option<&ParsedSource>,
    local_shadows: &[String],
) -> bool {
    ident_resolves_to_unshadowed_in_file(
        ident,
        target,
        source.map(|s| (s.file(), s.use_aliases())),
        local_shadows,
    )
}

fn segs_match_prefix(
    prefix: &[&syn::PathSegment],
    expected: &[&str],
    file_and_aliases: Option<(&File, &HashMap<String, Vec<String>>)>,
    local_shadows: &[String],
) -> bool {
    if prefix.len() != expected.len() {
        return false;
    }
    match (prefix.first(), expected.first()) {
        (Some(first), Some(&exp_first)) => {
            if !ident_resolves_to_unshadowed_in_file(
                &first.ident,
                exp_first,
                file_and_aliases,
                local_shadows,
            ) {
                return false;
            }
            prefix[1..]
                .iter()
                .zip(&expected[1..])
                .all(|(s, &e)| ident_eq(&s.ident, e))
        }
        (None, None) => true,
        _ => false,
    }
}

/// يتحقق مما إذا كان المسار `ep` يشير إلى `target_last` بأحد البادئات القياسية المسموح بها فقط
/// مع فحص التظليل المحلّي والأسماء المستعارة داخل `file`.
pub(crate) fn path_matches_canonical_in_file(
    ep: &ExprPath,
    allowed_prefixes: &[&[&str]],
    target_last: &str,
    file_and_aliases: Option<(&File, &HashMap<String, Vec<String>>)>,
    local_shadows: &[String],
) -> bool {
    if ep.qself.is_some() {
        return false;
    }
    let segs: Vec<&syn::PathSegment> = ep.path.segments.iter().collect();
    let Some((&last, prefix)) = segs.split_last() else {
        return false;
    };
    if prefix.is_empty() {
        return allowed_prefixes.iter().any(|p| p.is_empty())
            && ident_resolves_to_unshadowed_in_file(
                &last.ident,
                target_last,
                file_and_aliases,
                local_shadows,
            );
    }
    if !ident_eq(&last.ident, target_last) {
        return false;
    }
    allowed_prefixes
        .iter()
        .any(|exp| segs_match_prefix(prefix, exp, file_and_aliases, local_shadows))
}

/// يتحقق مما إذا كان المسار `ep` يشير إلى `target_last` بأحد البادئات القياسية المسموح بها فقط.
pub fn path_matches_canonical(
    ep: &ExprPath,
    allowed_prefixes: &[&[&str]],
    target_last: &str,
    source: Option<&ParsedSource>,
    local_shadows: &[String],
) -> bool {
    path_matches_canonical_in_file(
        ep,
        allowed_prefixes,
        target_last,
        source.map(|s| (s.file(), s.use_aliases())),
        local_shadows,
    )
}

const ATOMIC_PREFIXES: &[&[&str]] = &[
    &[],
    &["atomic"],
    &["sync", "atomic"],
    &["core", "sync", "atomic"],
    &["std", "sync", "atomic"],
];

const ORDERING_PREFIXES: &[&[&str]] = &[
    &[],
    &["Ordering"],
    &["atomic", "Ordering"],
    &["sync", "atomic", "Ordering"],
    &["core", "sync", "atomic", "Ordering"],
    &["std", "sync", "atomic", "Ordering"],
];

const RESULT_PREFIXES: &[&[&str]] = &[
    &[],
    &["Result"],
    &["result", "Result"],
    &["core", "result", "Result"],
    &["std", "result", "Result"],
];

const OPTION_PREFIXES: &[&[&str]] = &[
    &[],
    &["Option"],
    &["option", "Option"],
    &["core", "option", "Option"],
    &["std", "option", "Option"],
];

mod crypto_verifier;
pub use crypto_verifier::block_has_used_crypto_verifier;

const PROCESS_PREFIXES: &[&[&str]] = &[&[], &["process"], &["std", "process"]];

const CONVERT_IDENTITY_PREFIXES: &[&[&str]] =
    &[&[], &["convert"], &["core", "convert"], &["std", "convert"]];

/// يتحقق (بشكل مغلق عند الفشل) من أن المسار يشير إلى `core::sync::atomic::compiler_fence`.
pub fn path_is_compiler_fence(
    ep: &ExprPath,
    source: Option<&ParsedSource>,
    local_shadows: &[String],
) -> bool {
    path_matches_canonical(ep, ATOMIC_PREFIXES, "compiler_fence", source, local_shadows)
}

/// يتحقق (بشكل مغلق عند الفشل) من أن المسار يشير إلى `Ordering::SeqCst` الحقيقي.
pub fn path_is_ordering_seq_cst(
    ep: &ExprPath,
    source: Option<&ParsedSource>,
    local_shadows: &[String],
) -> bool {
    path_matches_canonical(ep, ORDERING_PREFIXES, "SeqCst", source, local_shadows)
}

/// يتحقق (بشكل مغلق عند الفشل) من أن المسار يشير إلى `Result::Err` القياسي.
pub fn path_is_std_err(
    ep: &ExprPath,
    source: Option<&ParsedSource>,
    local_shadows: &[String],
) -> bool {
    path_matches_canonical(ep, RESULT_PREFIXES, "Err", source, local_shadows)
}

/// يتحقق (بشكل مغلق عند الفشل) من أن المسار يشير إلى `Option::None` القياسي.
pub fn path_is_std_none(
    ep: &ExprPath,
    source: Option<&ParsedSource>,
    local_shadows: &[String],
) -> bool {
    path_matches_canonical(ep, OPTION_PREFIXES, "None", source, local_shadows)
}

/// يتحقق (بشكل مغلق عند الفشل) من أن المسار يشير إلى `std::process::abort` أو `std::process::exit`.
pub fn path_is_process_terminator(
    ep: &ExprPath,
    source: Option<&ParsedSource>,
    local_shadows: &[String],
) -> bool {
    path_matches_canonical(ep, PROCESS_PREFIXES, "abort", source, local_shadows)
        || path_matches_canonical(ep, PROCESS_PREFIXES, "exit", source, local_shadows)
}

/// يتحقق (بشكل مغلق عند الفشل) من أن المسار يشير إلى `core::convert::identity` أو `std::convert::identity`
/// غير المظلَّل محليًا أو عبر `use ... as identity`.
pub fn path_is_convert_identity(
    ep: &ExprPath,
    source: Option<&ParsedSource>,
    local_shadows: &[String],
) -> bool {
    path_matches_canonical(
        ep,
        CONVERT_IDENTITY_PREFIXES,
        "identity",
        source,
        local_shadows,
    )
}

/// مكدس نطاقات معجمي صفري الاستنساخ لتتبع المعرّفات المظلَّلة محليًا (مبني على [`super::LexicalScopeStack`]).
#[derive(Default)]
pub struct LexicalShadowScope {
    stack: super::LexicalScopeStack<()>,
}

impl LexicalShadowScope {
    #[must_use]
    pub fn new() -> Self {
        Self {
            stack: super::LexicalScopeStack::new(),
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        self.stack.names()
    }

    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.stack.lookup_str_ref(name).is_some()
    }

    pub(crate) fn enter_scope(&mut self) -> usize {
        self.stack.enter_scope()
    }

    pub(crate) fn leave_scope(&mut self, checkpoint: usize) {
        self.stack.leave_scope(checkpoint);
    }

    pub fn push_name(&mut self, name: String) {
        let clean = crate::shared::strip_raw_ident_str(&name);
        if !clean.is_empty() && clean != "_" {
            if clean.len() == name.len() {
                self.stack.bind(name, ());
            } else {
                self.stack.bind(clean.to_owned(), ());
            }
        }
    }

    pub fn push_ident(&mut self, ident: &syn::Ident) {
        self.push_name(crate::shared::strip_raw_ident(ident));
    }

    pub fn push_pat(&mut self, pat: &syn::Pat) {
        let mut bound = Vec::new();
        super::collect_pat_idents(pat, &mut bound);
        for name in bound {
            self.push_name(name);
        }
    }

    pub fn push_use_tree(&mut self, tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(p) => self.push_use_tree(&p.tree),
            syn::UseTree::Name(n) => self.push_ident(&n.ident),
            syn::UseTree::Rename(r) => self.push_ident(&r.rename),
            syn::UseTree::Group(g) => {
                for sub in &g.items {
                    self.push_use_tree(sub);
                }
            }
            syn::UseTree::Glob(_) => {}
        }
    }

    pub fn push_item_shadows(&mut self, item: &Item) {
        match item {
            Item::Const(i) => self.push_ident(&i.ident),
            Item::Static(i) => self.push_ident(&i.ident),
            Item::Fn(i) => self.push_ident(&i.sig.ident),
            Item::Struct(i) => self.push_ident(&i.ident),
            Item::Enum(i) => self.push_ident(&i.ident),
            Item::Type(i) => self.push_ident(&i.ident),
            Item::Mod(i) => self.push_ident(&i.ident),
            Item::Trait(i) => self.push_ident(&i.ident),
            Item::Union(i) => self.push_ident(&i.ident),
            Item::ExternCrate(ec) => {
                if let Some((_, alias)) = &ec.rename {
                    self.push_ident(alias);
                } else {
                    self.push_ident(&ec.ident);
                }
            }
            Item::Use(u) => self.push_use_tree(&u.tree),
            _ => {}
        }
    }

    pub fn push_stmt_shadows(&mut self, stmt: &syn::Stmt) {
        match stmt {
            syn::Stmt::Local(loc) => self.push_pat(&loc.pat),
            syn::Stmt::Item(item) => self.push_item_shadows(item),
            _ => {}
        }
    }

    pub fn push_sig_params(&mut self, sig: &syn::Signature) {
        for arg in &sig.inputs {
            if let syn::FnArg::Typed(pt) = arg {
                self.push_pat(&pt.pat);
            }
        }
    }

    pub fn in_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let mark = self.stack.enter_scope();
        let out = f(self);
        self.stack.leave_scope(mark);
        out
    }
}

/// يتحقق مما إذا كان النوع يؤول إلى النوع الأولي `target` (مثل `"bool"`)
/// مع فك الأسماء المستعارة المحلية (بما فيها العامة) أولًا وإزالة بادئة `r#`، وتجاهل `&T`/`&mut T`/`(T)`.
#[must_use]
pub fn type_resolves_to_primitive_alias_first(
    ty: &syn::Type,
    target: &str,
    resolver: &crate::shared::LocalTypeResolver<'_>,
) -> bool {
    fn inner(
        ty: &syn::Type,
        target: &str,
        resolver: &crate::shared::LocalTypeResolver<'_>,
        visiting: &mut std::collections::HashSet<usize>,
    ) -> bool {
        match ty {
            syn::Type::Group(g) => inner(&g.elem, target, resolver, visiting),
            syn::Type::Paren(p) => inner(&p.elem, target, resolver, visiting),
            syn::Type::Reference(r) => inner(&r.elem, target, resolver, visiting),
            syn::Type::Path(tp) if tp.qself.is_none() => {
                if let Some((alias, resolved)) = resolver.resolve_alias_type(ty, visiting) {
                    let ok = inner(resolved.as_ref(), target, resolver, visiting);
                    visiting.remove(&alias);
                    return ok;
                }
                let Some(last) = tp.path.segments.last() else {
                    return false;
                };
                let name = crate::shared::strip_raw_ident(&last.ident);
                if tp.path.segments.len() == 1
                    && (resolver.resolve_alias(&name).is_some()
                        || resolver.local_item_fields(&name).is_some())
                {
                    return false;
                }
                name == target
            }
            _ => false,
        }
    }
    let mut visiting = std::collections::HashSet::new();
    inner(ty, target, resolver, &mut visiting)
}
