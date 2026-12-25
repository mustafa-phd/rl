//! وحدة فرعية مستخرجة من `verifier_audit.rs` للحفاظ على حدّ 600 سطر.

use super::*;

pub(super) fn resolve_audited_secret_trait(
    trait_path: &Path,
    aliases: &HashMap<String, Vec<String>>,
) -> Option<&'static str> {
    let ident = &trait_path.segments.last()?.ident;
    ["Copy", "Clone", "Debug", "PartialEq", "Eq"]
        .into_iter()
        .find(|&tr| ident_matches_with_aliases(ident, tr, aliases))
}

pub(super) fn collect_guarded_structs(
    file: &syn::File,
    verifier_impl_structs: &HashSet<String>,
) -> HashMap<String, GuardedStructInfo> {
    let mut guarded: HashMap<String, GuardedStructInfo> = HashMap::new();
    visit_prod_items(&file.items, &mut |item| {
        if let Item::Struct(node) = item {
            let name = node.ident.to_string();
            let info = struct_raw_secret_info(node, verifier_impl_structs.contains(&name));
            if info.secret_kind.is_guarded() {
                if let Some(e) = guarded.get_mut(&name) {
                    e.secret_kind.has_owned |= info.secret_kind.has_owned;
                    e.secret_kind.has_borrowed |= info.secret_kind.has_borrowed;
                    e.secret_fields.extend(info.secret_fields);
                } else {
                    guarded.insert(name, info);
                }
            }
        }
    });
    guarded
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
            Member::Named(id) => info.secret_fields.contains(&id.to_string()),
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
                            matches!(&fp.member, Member::Named(id) if self.info.secret_fields.contains(&id.to_string()))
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

    fn run_block(info: &GuardedStructInfo, mode: ScanMode<'_>, block: &syn::Block) -> bool {
        let mut s = SecretBodyScan {
            info,
            mode,
            found: false,
        };
        let _ = walk_block_prunable(block, false, |ev, _| s.handle_event(ev));
        s.found
    }

    fn run_expr(info: &GuardedStructInfo, mode: ScanMode<'_>, expr: &Expr) -> bool {
        let mut s = SecretBodyScan {
            info,
            mode,
            found: false,
        };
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
            if matches!(&fp.member, Member::Named(id) if info.secret_fields.contains(&id.to_string()))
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

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    hb.windows(nb.len())
        .any(|w| w.eq_ignore_ascii_case(nb))
}

pub(super) fn struct_raw_secret_info(
    node: &ItemStruct,
    is_verifier_impl: bool,
) -> GuardedStructInfo {
    let name = node.ident.to_string();
    let looks_secret = SECRET_STRUCT_KEYWORDS
        .iter()
        .any(|kw| contains_ascii_case_insensitive(&name, kw))
        && !NON_SECRET_STRUCT_SUFFIXES.iter().any(|s| name.ends_with(s));
    let field_key = |i: usize, f: &syn::Field| {
        f.ident
            .as_ref()
            .map_or_else(|| i.to_string(), ToString::to_string)
    };
    let is_plain =
        |f: &syn::Field| !type_is_phantom_data(&f.ty) && !type_is_redacted_wrapper(&f.ty);
    let mut info = GuardedStructInfo::default();
    for (idx, field) in node.fields.iter().enumerate().filter(|(_, f)| is_plain(f)) {
        let check = field.ident.as_ref().map_or(looks_secret, |id| {
            let id_str = id.to_string();
            RAW_SECRET_FIELD_NAMES
                .iter()
                .any(|kw| id_str.eq_ignore_ascii_case(kw))
        });
        let mut fk = RawSecretKind::default();
        if check {
            classify_raw_secret_type(&field.ty, false, &mut fk);
        }
        if fk.is_guarded() {
            info.secret_kind.has_owned |= fk.has_owned;
            info.secret_kind.has_borrowed |= fk.has_borrowed;
            info.secret_fields.insert(field_key(idx, field));
        }
    }
    if is_verifier_impl {
        info.secret_kind.has_owned = true;
        if info.secret_fields.is_empty() {
            info.secret_fields.extend(
                node.fields
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| is_plain(f))
                    .map(|(i, f)| field_key(i, f)),
            );
        }
    }
    info
}

pub(super) fn classify_raw_secret_type(ty: &Type, under_ref: bool, out: &mut RawSecretKind) {
    match unwrap_type(ty) {
        Type::Reference(tr) => classify_raw_secret_type(&tr.elem, true, out),
        Type::Slice(ts) if type_is_u8(&ts.elem) => out.record(under_ref),
        Type::Array(ta) if type_is_u8(&ta.elem) => out.record(under_ref),
        Type::Path(tp) if let Some(last) = tp.path.segments.last() => {
            match last.ident.to_string().as_str() {
                "str" | "String" => out.record(under_ref),
                "Vec" => {
                    if let PathArguments::AngleBracketed(ab) = &last.arguments
                        && ab
                            .args
                            .iter()
                            .any(|a| matches!(a, GenericArgument::Type(i) if type_is_u8(i)))
                    {
                        out.record(under_ref);
                    }
                }
                "Option" | "Box" | "Arc" | "Rc" => {
                    if let PathArguments::AngleBracketed(ab) = &last.arguments {
                        for arg in &ab.args {
                            if let GenericArgument::Type(inner) = arg {
                                classify_raw_secret_type(inner, under_ref, out);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
}

pub(super) fn type_is_u8(ty: &Type) -> bool {
    matches!(unwrap_type(ty), Type::Path(tp) if tp.path.is_ident("u8"))
}

pub(super) fn type_is_phantom_data(ty: &Type) -> bool {
    matches!(unwrap_type(ty), Type::Path(tp) if tp.path.segments.last().is_some_and(|s| s.ident == "PhantomData"))
}

pub(super) fn type_is_redacted_wrapper(ty: &Type) -> bool {
    match unwrap_type(ty) {
        Type::Reference(tr) => type_is_redacted_wrapper(&tr.elem),
        Type::Path(tp) if let Some(last) = tp.path.segments.last() => {
            REDACTED_SECRET_WRAPPERS.iter().any(|&w| last.ident == w)
                || (matches!(
                    last.ident.to_string().as_str(),
                    "Option" | "Box" | "Arc" | "Rc"
                ) && matches!(
                    &last.arguments,
                    PathArguments::AngleBracketed(ab)
                        if ab.args.iter().any(|a| matches!(a, GenericArgument::Type(i) if type_is_redacted_wrapper(i)))
                ))
        }
        _ => false,
    }
}
