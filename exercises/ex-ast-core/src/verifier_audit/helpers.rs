//! وحدة فرعية مستخرجة من `verifier_audit.rs` للحفاظ على حدّ 600 سطر.

use super::*;

type FieldTypeRefs = Vec<(String, Vec<(String, bool)>)>;

pub(super) fn collect_guarded_structs(
    file: &syn::File,
    verifier_impl_structs: &HashSet<String>,
) -> HashMap<String, GuardedStructInfo> {
    let resolver = LocalTypeResolver::from_file(file);
    let mut name_to_idx: HashMap<String, usize> = HashMap::new();
    let mut infos: Vec<GuardedStructInfo> = Vec::new();
    let mut raw_refs: Vec<(usize, FieldTypeRefs)> = Vec::new();
    visit_prod_items(&file.items, &mut |item| {
        let (name, info, refs) = match item {
            Item::Struct(node) => {
                let n = node.ident.to_string();
                let i = struct_raw_secret_info(node, verifier_impl_structs.contains(&n), &resolver);
                (n, i, collect_field_type_refs(&node.fields, &resolver))
            }
            Item::Enum(node) => {
                let n = node.ident.to_string();
                let i = enum_raw_secret_info(node, verifier_impl_structs.contains(&n), &resolver);
                let r = node
                    .variants
                    .iter()
                    .flat_map(|v| collect_field_type_refs(&v.fields, &resolver))
                    .collect();
                (n, i, r)
            }
            _ => return,
        };
        let idx = *name_to_idx.entry(name).or_insert_with(|| {
            infos.push(GuardedStructInfo::default());
            infos.len() - 1
        });
        if info.secret_kind.is_guarded() || info.has_unwrapped_owned_secret {
            let e = &mut infos[idx];
            e.secret_kind.has_owned |= info.secret_kind.has_owned;
            e.secret_kind.has_borrowed |= info.secret_kind.has_borrowed;
            e.has_unwrapped_owned_secret |= info.has_unwrapped_owned_secret;
            e.secret_fields.extend(info.secret_fields);
            e.unwrapped_owned_secret_fields
                .extend(info.unwrapped_owned_secret_fields);
            e.option_secret_fields.extend(info.option_secret_fields);
        }
        if !refs.is_empty() {
            raw_refs.push((idx, refs));
        }
    });

    let mut edges = Vec::new();
    for (owner_idx, fields) in raw_refs {
        for (field_key, refs) in fields {
            let resolved: Vec<_> = refs
                .into_iter()
                .filter_map(|(t, u)| name_to_idx.get(&t).map(|&i| (i, u)))
                .collect();
            if !resolved.is_empty() {
                edges.push((owner_idx, Some(field_key), resolved));
            }
        }
    }

    let mut changed = true;
    while changed {
        changed = false;
        for (owner_idx, field_key, refs) in &mut edges {
            let mut fk = RawSecretKind::default();
            for &(target_idx, under_ref) in refs.iter() {
                let inner = infos[target_idx].secret_kind;
                if inner.is_guarded() || infos[target_idx].has_unwrapped_owned_secret {
                    fk.has_borrowed |= under_ref || inner.has_borrowed;
                    fk.has_owned |= !under_ref && inner.has_owned;
                }
            }
            if fk.is_guarded() {
                let e = &mut infos[*owner_idx];
                let prev = (e.secret_kind.has_owned, e.secret_kind.has_borrowed);
                e.secret_kind.has_owned |= fk.has_owned;
                e.secret_kind.has_borrowed |= fk.has_borrowed;
                let added = field_key.take().is_some_and(|k| e.secret_fields.insert(k));
                changed |= added || prev != (e.secret_kind.has_owned, e.secret_kind.has_borrowed);
            }
        }
    }

    name_to_idx
        .into_iter()
        .filter_map(|(name, idx)| {
            let info = std::mem::take(&mut infos[idx]);
            (info.secret_kind.is_guarded() || info.has_unwrapped_owned_secret)
                .then_some((name, info))
        })
        .collect()
}

fn collect_field_type_refs(fields: &Fields, resolver: &LocalTypeResolver<'_>) -> FieldTypeRefs {
    fields
        .iter()
        .enumerate()
        .filter(|(_, f)| !type_is_phantom_data(&f.ty) && !is_redacted(&f.ty, resolver))
        .map(|(i, f)| {
            let key = f
                .ident
                .as_ref()
                .map_or_else(|| i.to_string(), strip_raw_ident);
            let mut refs = Vec::new();
            collect_type_idents(&f.ty, false, &mut refs);
            (key, refs)
        })
        .collect()
}

fn collect_type_idents(ty: &Type, under_ref: bool, out: &mut Vec<(String, bool)>) {
    match unwrap_type(ty) {
        Type::Reference(tr) => collect_type_idents(&tr.elem, true, out),
        Type::Slice(ts) => collect_type_idents(&ts.elem, under_ref, out),
        Type::Array(ta) => collect_type_idents(&ta.elem, under_ref, out),
        Type::Tuple(tt) => tt
            .elems
            .iter()
            .for_each(|e| collect_type_idents(e, under_ref, out)),
        Type::Path(tp) if let Some(last) = tp.path.segments.last() => {
            out.push((last.ident.to_string(), under_ref));
            if let PathArguments::AngleBracketed(ab) = &last.arguments {
                ab.args.iter().for_each(|arg| {
                    if let GenericArgument::Type(inner) = arg {
                        collect_type_idents(inner, under_ref, out);
                    }
                });
            }
        }
        _ => {}
    }
}

pub(super) fn partial_eq_is_for_self(trait_path: &Path, struct_name: &str) -> bool {
    match trait_path.segments.last().map(|s| &s.arguments) {
        Some(PathArguments::None) => true,
        Some(PathArguments::AngleBracketed(ab)) => {
            let mut tys = ab.args.iter().filter_map(|a| match a {
                GenericArgument::Type(ty) => Some(ty),
                _ => None,
            });
            match (tys.next(), tys.next()) {
                (None, _) => true,
                (Some(ty), None) => {
                    type_is_self(ty) || extract_type_ident(ty).is_some_and(|id| id == struct_name)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

pub(super) fn collect_safe_partial_eq_structs(
    file: &syn::File,
    guarded_structs: &HashMap<String, GuardedStructInfo>,
    aliases: &HashMap<String, Vec<String>>,
) -> HashSet<String> {
    let (mut safe, mut unsafe_set) = (HashSet::new(), HashSet::new());
    visit_prod_items(&file.items, &mut |item| {
        if let Item::Impl(node) = item
            && let Some((None, trait_path, _)) = &node.trait_
            && resolve_audited_secret_trait(trait_path, aliases) == Some("PartialEq")
            && let Some(name) = extract_type_ident(&node.self_ty)
            && let Some(info) = guarded_structs.get(&name)
            && partial_eq_is_for_self(trait_path, &name)
        {
            if partial_eq_impl_has_short_circuit_secret_cmp(node, info) {
                unsafe_set.insert(name);
            } else {
                safe.insert(name);
            }
        }
    });
    safe.retain(|name| !unsafe_set.contains(name));
    safe
}

pub(super) fn unwrap_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Group(g) => expr = &g.expr,
            Expr::Paren(p) => expr = &p.expr,
            Expr::Reference(r) => expr = &r.expr,
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => expr = &u.expr,
            _ => return expr,
        }
    }
}

pub(super) fn expr_root_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() => ep.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

pub(super) fn field_access_is_secret(
    ef: &syn::ExprField,
    info: &GuardedStructInfo,
    allowed_bases: Option<&HashSet<String>>,
) -> bool {
    let base_ok = allowed_bases
        .is_none_or(|bases| expr_root_ident(&ef.base).is_some_and(|id| bases.contains(&id)));
    base_ok
        && match &ef.member {
            Member::Named(id) => info.secret_fields.contains(&strip_raw_ident(id)),
            Member::Unnamed(idx) => info.secret_fields.contains(&idx.index.to_string()),
        }
}

pub(super) fn extend_pat_idents(pat: &Pat, out: &mut HashSet<String>) {
    let mut bound = Vec::new();
    collect_pat_idents(pat, &mut bound);
    out.extend(bound);
}

pub(super) enum ScanMode<'a> {
    DebugRead(HashSet<String>),
    SecretRef(&'a HashSet<String>, &'a HashSet<String>),
    ShortCircuitCmp(HashSet<String>, HashSet<String>),
}

pub(super) struct SecretBodyScan<'a> {
    info: &'a GuardedStructInfo,
    mode: ScanMode<'a>,
    found: bool,
}

impl SecretBodyScan<'_> {
    fn handle_event(&mut self, ev: AstEvent<'_>) -> WalkAction {
        match ev {
            AstEvent::Local(local) => {
                match &mut self.mode {
                    ScanMode::DebugRead(aliases) => {
                        if local.init.as_ref().is_some_and(|i| {
                            expr_root_ident(&i.expr).is_some_and(|id| aliases.contains(&id))
                        }) {
                            extend_pat_idents(&local.pat, aliases);
                        }
                    }
                    ScanMode::ShortCircuitCmp(params, tainted) => {
                        collect_destructured_secret_idents(&local.pat, self.info, tainted);
                        if local.init.as_ref().is_some_and(|i| {
                            expr_references_secret(&i.expr, self.info, params, tainted)
                        }) {
                            extend_pat_idents(&local.pat, tainted);
                        }
                    }
                    ScanMode::SecretRef(_, _) => {}
                }
                WalkAction::Continue
            }
            AstEvent::Arm(arm) => {
                if let ScanMode::ShortCircuitCmp(_, tainted) = &mut self.mode {
                    collect_destructured_secret_idents(&arm.pat, self.info, tainted);
                }
                WalkAction::Continue
            }
            AstEvent::ExprMethodCall(mc) => {
                if matches!(self.mode, ScanMode::DebugRead(_))
                    && matches!(
                        mc.method.to_string().as_str(),
                        "len" | "is_empty" | "capacity"
                    )
                    && mc.args.is_empty()
                {
                    return WalkAction::SkipChildren;
                }
                WalkAction::Continue
            }
            AstEvent::ExprField(ef) => {
                let hit = match &self.mode {
                    ScanMode::DebugRead(a) => field_access_is_secret(ef, self.info, Some(a)),
                    ScanMode::SecretRef(p, _) => field_access_is_secret(
                        ef,
                        self.info,
                        matches!(ef.member, Member::Unnamed(_)).then_some(*p),
                    ),
                    ScanMode::ShortCircuitCmp(_, _) => false,
                };
                if hit {
                    self.found = true;
                    WalkAction::Break
                } else {
                    WalkAction::Continue
                }
            }
            AstEvent::ExprPath(ep) => {
                if let ScanMode::SecretRef(_, tainted) = &self.mode
                    && ep.qself.is_none()
                    && ep
                        .path
                        .get_ident()
                        .is_some_and(|id| tainted.contains(&id.to_string()))
                {
                    self.found = true;
                    return WalkAction::Break;
                }
                WalkAction::Continue
            }
            AstEvent::Pat(pat) => {
                let hit = matches!(self.mode, ScanMode::DebugRead(_))
                    && match pat {
                        Pat::Struct(ps) => ps.fields.iter().any(|fp| {
                            matches!(&fp.member, Member::Named(id) if self.info.secret_fields.contains(&strip_raw_ident(id)))
                                && !matches!(fp.pat.as_ref(), Pat::Wild(_))
                        }),
                        Pat::TupleStruct(pts) => pts.elems.iter().enumerate().any(|(i, e)| {
                            self.info.secret_fields.contains(&i.to_string())
                                && !matches!(e, Pat::Wild(_) | Pat::Rest(_))
                        }),
                        _ => false,
                    };
                if hit {
                    self.found = true;
                    WalkAction::Break
                } else {
                    WalkAction::Continue
                }
            }
            AstEvent::Macro(_) => {
                if matches!(self.mode, ScanMode::DebugRead(_)) {
                    WalkAction::Continue
                } else {
                    WalkAction::SkipChildren
                }
            }
            AstEvent::Expr(expr) => {
                if let ScanMode::ShortCircuitCmp(params, tainted) = &self.mode {
                    let has = |e: &Expr| expr_references_secret(e, self.info, params, tainted);
                    let is_unsafe = match expr {
                        Expr::Binary(eb) if matches!(eb.op, BinOp::Eq(_) | BinOp::Ne(_)) => {
                            has(&eb.left) || has(&eb.right)
                        }
                        Expr::MethodCall(mc) if mc.method == "eq" || mc.method == "ne" => {
                            has(&mc.receiver) || mc.args.iter().any(has)
                        }
                        Expr::Call(ec) => {
                            matches!(unwrap_expr(&ec.func), Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "eq" || s.ident == "ne"))
                                && ec.args.iter().any(has)
                        }
                        _ => false,
                    };
                    if is_unsafe {
                        self.found = true;
                        return WalkAction::Break;
                    }
                }
                WalkAction::Continue
            }
            _ => WalkAction::Continue,
        }
    }

    fn new<'a>(info: &'a GuardedStructInfo, mode: ScanMode<'a>) -> SecretBodyScan<'a> {
        SecretBodyScan {
            info,
            mode,
            found: false,
        }
    }

    fn run_block(info: &GuardedStructInfo, mode: ScanMode<'_>, block: &syn::Block) -> bool {
        let mut s = SecretBodyScan::new(info, mode);
        let _ = walk_block_prunable(block, false, |ev, _| s.handle_event(ev));
        s.found
    }

    fn run_expr(info: &GuardedStructInfo, mode: ScanMode<'_>, expr: &Expr) -> bool {
        let mut s = SecretBodyScan::new(info, mode);
        let _ = walk_expr_prunable(expr, false, |ev, _| s.handle_event(ev));
        s.found
    }
}

pub(super) fn debug_impl_reads_secret_field(node: &ItemImpl, info: &GuardedStructInfo) -> bool {
    node.items.iter().any(|item| {
        matches!(item, ImplItem::Fn(m) if SecretBodyScan::run_block(info, ScanMode::DebugRead(HashSet::from(["self".to_owned()])), &m.block))
    })
}

pub(super) fn expr_references_secret(
    expr: &Expr,
    info: &GuardedStructInfo,
    params: &HashSet<String>,
    tainted: &HashSet<String>,
) -> bool {
    SecretBodyScan::run_expr(info, ScanMode::SecretRef(params, tainted), expr)
}

pub(super) fn collect_destructured_secret_idents(
    pat: &Pat,
    info: &GuardedStructInfo,
    out: &mut HashSet<String>,
) {
    match pat {
        Pat::Reference(p) => collect_destructured_secret_idents(&p.pat, info, out),
        Pat::Paren(p) => collect_destructured_secret_idents(&p.pat, info, out),
        Pat::Type(p) => collect_destructured_secret_idents(&p.pat, info, out),
        Pat::Tuple(p) => p
            .elems
            .iter()
            .for_each(|e| collect_destructured_secret_idents(e, info, out)),
        Pat::Struct(ps) => ps.fields.iter().for_each(|fp| {
            if matches!(&fp.member, Member::Named(id) if info.secret_fields.contains(&strip_raw_ident(id)))
            {
                extend_pat_idents(&fp.pat, out);
            }
        }),
        Pat::TupleStruct(pts) => pts.elems.iter().enumerate().for_each(|(i, e)| {
            if info.secret_fields.contains(&i.to_string()) {
                extend_pat_idents(e, out);
            }
        }),
        _ => {}
    }
}

pub(super) fn partial_eq_impl_has_short_circuit_secret_cmp(
    node: &ItemImpl,
    info: &GuardedStructInfo,
) -> bool {
    node.items.iter().any(|item| {
        let ImplItem::Fn(m) = item else { return false };
        let mut params = HashSet::from(["self".to_owned()]);
        m.sig.inputs.iter().for_each(|i| {
            if let syn::FnArg::Typed(pt) = i {
                extend_pat_idents(&pt.pat, &mut params);
            }
        });
        SecretBodyScan::run_block(
            info,
            ScanMode::ShortCircuitCmp(params, HashSet::new()),
            &m.block,
        )
    })
}

use crate::shared::{LocalTypeResolver, contains_ascii_case_insensitive, strip_raw_ident};

fn name_looks_secret(name: &str) -> bool {
    SECRET_STRUCT_KEYWORDS
        .iter()
        .any(|kw| contains_ascii_case_insensitive(name, kw))
        && !NON_SECRET_STRUCT_SUFFIXES.iter().any(|s| name.ends_with(s))
}

fn is_redacted(ty: &Type, resolver: &LocalTypeResolver<'_>) -> bool {
    resolver.type_matches_any_wrapper(ty, REDACTED_SECRET_WRAPPERS, &mut HashSet::new())
}

fn scan_fields_raw_secrets(
    fields: &Fields,
    unnamed_looks_secret: bool,
    resolver: &LocalTypeResolver<'_>,
    info: &mut GuardedStructInfo,
) {
    let is_plain = |f: &syn::Field| !type_is_phantom_data(&f.ty) && !is_redacted(&f.ty, resolver);
    for (idx, field) in fields.iter().enumerate().filter(|(_, f)| is_plain(f)) {
        let check = field.ident.as_ref().map_or(unnamed_looks_secret, |id| {
            let id_str = strip_raw_ident(id);
            RAW_SECRET_FIELD_NAMES
                .iter()
                .any(|kw| id_str.eq_ignore_ascii_case(kw))
        });
        let mut fk = RawSecretKind::default();
        if check {
            classify_raw_secret_type(&field.ty, false, resolver, &mut HashSet::new(), &mut fk);
        }
        if fk.is_guarded() {
            info.secret_kind.has_owned |= fk.has_owned;
            info.secret_kind.has_borrowed |= fk.has_borrowed;
            info.has_unwrapped_owned_secret |= fk.has_owned;
            let key = field
                .ident
                .as_ref()
                .map_or_else(|| idx.to_string(), strip_raw_ident);
            if fk.has_owned {
                if type_is_option(&field.ty, resolver) {
                    info.option_secret_fields.insert(key.clone());
                }
                info.unwrapped_owned_secret_fields.insert(key.clone());
            }
            info.secret_fields.insert(key);
        }
    }
}

pub(super) fn struct_raw_secret_info(
    node: &ItemStruct,
    is_verifier_impl: bool,
    resolver: &LocalTypeResolver<'_>,
) -> GuardedStructInfo {
    let looks_secret = name_looks_secret(&node.ident.to_string());
    let mut info = GuardedStructInfo::default();
    scan_fields_raw_secrets(&node.fields, looks_secret, resolver, &mut info);
    if is_verifier_impl {
        info.secret_kind.has_owned = true;
        if info.secret_fields.is_empty() {
            info.secret_fields.extend(
                collect_field_type_refs(&node.fields, resolver)
                    .into_iter()
                    .map(|(k, _)| k),
            );
        }
    }
    info
}

pub(super) fn enum_raw_secret_info(
    node: &ItemEnum,
    is_verifier_impl: bool,
    resolver: &LocalTypeResolver<'_>,
) -> GuardedStructInfo {
    let enum_name = node.ident.to_string();
    let is_non_secret = NON_SECRET_STRUCT_SUFFIXES
        .iter()
        .any(|s| enum_name.ends_with(s));
    let enum_looks_secret = !is_non_secret && name_looks_secret(&enum_name);
    let mut info = GuardedStructInfo::default();
    for variant in &node.variants {
        let variant_looks_secret =
            !is_non_secret && (enum_looks_secret || name_looks_secret(&variant.ident.to_string()));
        scan_fields_raw_secrets(&variant.fields, variant_looks_secret, resolver, &mut info);
    }
    if is_verifier_impl {
        info.secret_kind.has_owned = true;
        if info.secret_fields.is_empty() {
            info.secret_fields.extend(
                node.variants
                    .iter()
                    .flat_map(|v| collect_field_type_refs(&v.fields, resolver))
                    .map(|(k, _)| k),
            );
        }
    }
    info
}

pub(super) fn classify_raw_secret_type(
    ty: &Type,
    under_ref: bool,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
    out: &mut RawSecretKind,
) {
    let inner_ty = unwrap_type(ty);
    if let Some((alias, target)) = resolver.resolve_alias_path(inner_ty, visiting) {
        classify_raw_secret_type(target, under_ref, resolver, visiting, out);
        visiting.remove(&alias);
        return;
    }
    match inner_ty {
        Type::Reference(tr) => classify_raw_secret_type(&tr.elem, true, resolver, visiting, out),
        Type::Tuple(tt) => tt
            .elems
            .iter()
            .for_each(|e| classify_raw_secret_type(e, under_ref, resolver, visiting, out)),
        Type::Slice(ts) if resolver.type_is_ident_resolved(&ts.elem, "u8", visiting) => {
            out.record(under_ref);
        }
        Type::Array(ta) if resolver.type_is_ident_resolved(&ta.elem, "u8", visiting) => {
            out.record(under_ref);
        }
        Type::Path(tp) if let Some(last) = tp.path.segments.last() => {
            let id = last.ident.to_string();
            if matches!(id.as_str(), "str" | "String") {
                out.record(under_ref);
            } else if matches!(id.as_str(), "Vec" | "Option" | "Box" | "Arc" | "Rc")
                && let PathArguments::AngleBracketed(ab) = &last.arguments
            {
                for a in &ab.args {
                    let GenericArgument::Type(i) = a else {
                        continue;
                    };
                    if id == "Vec" && resolver.type_is_ident_resolved(i, "u8", visiting) {
                        out.record(under_ref);
                    } else {
                        classify_raw_secret_type(i, under_ref, resolver, visiting, out);
                    }
                }
            }
        }
        _ => {}
    }
}
pub(super) fn type_is_phantom_data(ty: &Type) -> bool {
    matches!(unwrap_type(ty), Type::Path(tp) if tp.path.segments.last().is_some_and(|s| s.ident == "PhantomData"))
}
fn type_is_option(ty: &Type, resolver: &LocalTypeResolver<'_>) -> bool {
    resolver.type_matches_resolved(ty, &mut HashSet::new(), &mut |t, _| {
        matches!(t, Type::Path(tp) if tp.path.segments.last().is_some_and(|s| s.ident == "Option"))
    })
}
