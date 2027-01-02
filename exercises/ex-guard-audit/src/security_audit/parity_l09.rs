//! Level 9 VM, AEAD, hybrid KEM, VerifiedProgram, and snippet-taint AST passes.

use super::FindingSink;
use ex_ast_core::ast::walker::WalkAction;
use ex_ast_core::ast::{
    ReachableEvent, collect_pat_idents, expr_is_statically_empty_range, walk_reachable_block,
    walk_reachable_expr,
};
use ex_ast_core::shared::{
    extract_type_ident, ident_eq_raw, ident_to_owned_stripped, is_compound_assign_op,
    last_type_ident, path_last_ident, type_mentions_ident, unwrap_closure_expr,
    unwrap_expr_ref_paren, with_stripped_ident,
};
use std::collections::{BTreeSet, HashMap};
use syn::{
    BinOp, Expr, FnArg, GenericArgument, Item, Pat, Path, PathArguments, ReturnType, Stmt, Type,
    UnOp, Visibility,
};
const STD_PFX: &str = "std core alloc Self self super crate Option Result Vec String Box Arc Rc \
    Cell RefCell Duration Instant ErrorKind Ordering IpAddr Ipv4Addr Ipv6Addr SocketAddr \
    TcpListener TcpStream UdpSocket Path PathBuf HashMap HashSet BTreeMap BTreeSet VecDeque Cow \
    Pin PhantomData u8 u16 u32 u64 u128 usize i8 i16 i32 i64 i128 isize f32 f64 bool char str";
fn path_eq(p: &Path, t: &str) -> bool {
    path_last_ident(p).is_some_and(|id| ident_eq_raw(id, t))
}

fn single_id(ep: &syn::ExprPath) -> Option<&syn::Ident> {
    (ep.qself.is_none() && ep.path.segments.len() == 1)
        .then(|| ep.path.segments.first().map(|s| &s.ident))
        .flatten()
}

fn any_expr(expr: &Expr, mut pred: impl FnMut(&Expr) -> bool) -> bool {
    walk_reachable_expr(expr, 0, |ev, _| match ev {
        ReachableEvent::Expr(e) if pred(e) => WalkAction::Break,
        _ => WalkAction::Continue,
    })
}

fn call_eq(e: &Expr, t: &str) -> bool {
    match e {
        Expr::Call(c) => matches!(&*c.func, Expr::Path(ep) if path_eq(&ep.path, t)),
        Expr::MethodCall(mc) => ident_eq_raw(&mc.method, t),
        _ => false,
    }
}

fn before_unwrap_dek(
    block: &syn::Block,
    mut is_a: impl FnMut(&Expr) -> bool,
) -> (Option<usize>, Option<usize>) {
    let (mut seq, mut a, mut b) = (0usize, None, None);
    walk_reachable_block(block, 0, |ev, _| {
        if let ReachableEvent::Expr(e) = ev {
            seq += 1;
            if is_a(e) {
                a = a.or(Some(seq));
            } else if call_eq(e, "unwrap_dek") {
                b = b.or(Some(seq));
            }
        }
        WalkAction::Continue
    });
    (a, b)
}

fn check_hybrid_ikm(block: &syn::Block, line: usize, sink: &mut FindingSink<'_>) {
    let cz = |e: &Expr| any_expr(e, |x| call_eq(x, "is_all_zero"));
    let (mut ok, mut sc) = (false, false);
    walk_reachable_block(block, 0, |ev, _| {
        match ev {
            ReachableEvent::Expr(Expr::Binary(b)) => match b.op {
                BinOp::BitOr(_) if cz(&b.left) && cz(&b.right) => ok = true,
                BinOp::Or(_) | BinOp::And(_) if cz(&b.left) || cz(&b.right) => sc = true,
                _ => {}
            },
            ReachableEvent::Expr(Expr::If(ei)) if cz(&ei.cond) => {
                let bor =
                    |x: &Expr| matches!(x, Expr::Binary(b) if matches!(b.op, BinOp::BitOr(_)));
                sc |= !any_expr(&ei.cond, bor);
            }
            _ => {}
        }
        WalkAction::Continue
    });
    if sc || !ok {
        let k = "l09_hybrid_ikm_short_circuit";
        sink.push(k, line, "assemble_hybrid_ikm", "|");
    }
}

pub(super) fn check_l09_vm_indexing(fn_name: &str, block: &syn::Block, sink: &mut FindingSink<'_>) {
    let line = block.brace_token.span.open().start().line;
    match fn_name {
        "assemble_hybrid_ikm" => return check_hybrid_ikm(block, line, sink),
        "open_record" => {
            let (rec, unw) = before_unwrap_dek(block, |e| {
                matches!(e, Expr::Path(p) if path_eq(&p.path, "RecordIdTooLarge"))
                    || matches!(e, Expr::Struct(s) if path_eq(&s.path, "RecordIdTooLarge"))
                    || matches!(e, Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. }) if s.value().contains("RecordIdTooLarge"))
            });
            if rec.is_none() || matches!((rec, unw), (Some(r), Some(u)) if r > u) {
                let k = "l09_open_record_missing_record_id_too_large";
                sink.push(k, line, fn_name, "rec");
            }
            return;
        }
        "run_arith" | "host_emit" | "run_sandbox" => {}
        _ => return,
    }
    let mut bad = BTreeSet::new();
    walk_reachable_block(block, 0, |ev, _| {
        if let ReachableEvent::Expr(Expr::Index(ix)) = ev
            && let Expr::Path(ep) = &*ix.expr
            && let Some(id) = single_id(ep)
        {
            with_stripped_ident(id, |b| {
                if matches!(b, "st" | "stack" | "slots" | "out" | "mem" | "code") {
                    bad.insert(b.to_owned());
                }
            });
        }
        WalkAction::Continue
    });
    if !bad.is_empty() {
        let list = bad.into_iter().collect::<Vec<_>>().join(",");
        sink.push("l09_vm_unchecked_index", line, fn_name, list);
    }
}

fn is_vp_ctor(expr: &Expr, allow_self: bool) -> bool {
    let p = match expr {
        Expr::Call(c) => match &*c.func {
            Expr::Path(ep) => &ep.path,
            _ => return false,
        },
        Expr::Struct(es) => &es.path,
        _ => return false,
    };
    path_eq(p, "VerifiedProgram") || (allow_self && path_eq(p, "Self"))
}

fn has_vp_ctor(block: &syn::Block, allow_self: bool) -> bool {
    walk_reachable_block(block, 0, |ev, _| match ev {
        ReachableEvent::Expr(e) if is_vp_ctor(e, allow_self) => WalkAction::Break,
        _ => WalkAction::Continue,
    })
}

fn check_vp_verify(
    sig: &syn::Signature,
    block: &syn::Block,
    allow_self: bool,
    sink: &mut FindingSink<'_>,
) {
    let mut params = BTreeSet::new();
    for a in &sig.inputs {
        if let FnArg::Typed(pt) = a {
            params.extend(pat_set(&pt.pat));
        }
    }
    let uses = |e: &Expr| {
        any_expr(e, |x| {
            let Expr::Path(ep) = x else { return false };
            single_id(ep).is_some_and(|i| with_stripped_ident(i, |n| params.contains(n)))
        })
    };
    let (mut ct, mut len, mut lp, mut err, mut up) = (false, false, false, false, false);
    walk_reachable_block(block, 0, |ev, _| {
        use BinOp::*;
        let ReachableEvent::Expr(e) = ev else {
            return WalkAction::Continue;
        };
        ct |= is_vp_ctor(e, allow_self);
        match e {
            Expr::Binary(b) if matches!(b.op, Lt(_) | Le(_) | Gt(_) | Ge(_) | Eq(_) | Ne(_)) => {
                for s in [&b.left, &b.right] {
                    up |= uses(s);
                    len |= any_expr(s, |x| call_eq(x, "len") || call_eq(x, "is_empty"));
                }
            }
            Expr::ForLoop(fl) if !expr_is_statically_empty_range(&fl.expr) => {
                lp = true;
                up |= uses(&fl.expr);
            }
            Expr::While(w) if !matches!(&*w.cond, Expr::Lit(syn::ExprLit { lit: syn::Lit::Bool(b), .. }) if !b.value) => {
                lp = true
            }
            Expr::Match(_) => lp = true,
            Expr::Try(_) => err = true,
            Expr::MethodCall(_) if call_eq(e, "ok_or") || call_eq(e, "ok_or_else") => err = true,
            Expr::Call(c) => {
                if let Expr::Path(ep) = &*c.func
                    && let Some(l) = path_last_ident(&ep.path)
                {
                    with_stripped_ident(l, |n| {
                        err |= n == "Err";
                        lp |= matches!(n.get(..5), Some("decod" | "valid" | "verif" | "check"));
                    });
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    if ct && !((len && err && (params.is_empty() || up)) || lp) {
        let (ln, nm) = (
            sig.ident.span().start().line,
            ident_to_owned_stripped(&sig.ident),
        );
        sink.push("l09_vp_noop_verify", ln, nm, "noop");
    }
}

fn ret_vp_res(out: &ReturnType, allow_self: bool) -> bool {
    matches!(out, ReturnType::Type(_, r) if ty_is(r, "Result")
        && first_ty_arg(r).is_some_and(|t| ty_is(t, "VerifiedProgram") || (allow_self && ty_is(t, "Self"))))
}

pub(super) fn check_l09_impl_methods(imp: &syn::ItemImpl, sink: &mut FindingSink<'_>) {
    let Some(sid) = last_type_ident(&imp.self_ty) else {
        return;
    };
    let st = ident_to_owned_stripped(sid);
    for item in &imp.items {
        let syn::ImplItem::Fn(m) = item else { continue };
        let line = m.sig.ident.span().start().line;
        match st.as_str() {
            "VerifiedProgram" => {
                let mn = ident_to_owned_stripped(&m.sig.ident);
                let recv = matches!(m.sig.inputs.first(), Some(FnArg::Receiver(_)));
                let pub_or_tr = imp.trait_.is_some() || !matches!(m.vis, Visibility::Inherited);
                let r_vp = matches!(&m.sig.output, ReturnType::Type(_, r)
                    if type_mentions_ident(r, "Self") || type_mentions_ident(r, "VerifiedProgram"));
                if imp.trait_.is_none() && !recv && mn == "verify" {
                    if !ret_vp_res(&m.sig.output, true) {
                        sink.push("l09_vp_bypass_ctor", line, mn, "Result");
                    } else {
                        check_vp_verify(&m.sig, &m.block, true, sink);
                    }
                } else if pub_or_tr && !recv && r_vp {
                    sink.push("l09_vp_bypass_ctor", line, mn, "bypass");
                } else if has_vp_ctor(&m.block, true) {
                    sink.push("l09_vp_direct_ctor", line, mn, "direct");
                }
            }
            "AeadOpener" if ident_eq_raw(&m.sig.ident, "open_in_place") => {
                let z = walk_reachable_block(&m.block, 0, |ev, _| {
                    let hit = match ev {
                        ReachableEvent::Expr(Expr::Path(ep)) => ep.path.segments.iter().any(|s| {
                            with_stripped_ident(&s.ident, |n| {
                                matches!(
                                    n,
                                    "Zeroizing" | "AesGcmInboundNonce" | "derive_inbound_nonce"
                                )
                            })
                        }),
                        ReachableEvent::Expr(e) => call_eq(e, "derive_inbound_nonce"),
                        _ => false,
                    };
                    if hit {
                        WalkAction::Break
                    } else {
                        WalkAction::Continue
                    }
                });
                if !z {
                    let k = "l09_aead_open_in_place_no_zeroize";
                    sink.push(k, line, "open_in_place", "z");
                }
            }
            "SealedEnvelope" if ident_eq_raw(&m.sig.ident, "open_record") => {
                let (aad, unw) = before_unwrap_dek(&m.block, |e| call_eq(e, "envelope_aad_len"));
                if aad.is_none() {
                    let k = "l09_sealed_envelope_aad_missing";
                    sink.push(k, line, "open_record", "aad");
                } else if matches!((aad, unw), (Some(a), Some(u)) if a > u) {
                    let k = "l09_sealed_envelope_aad_after_unwrap";
                    sink.push(k, line, "open_record", "ord");
                }
            }
            _ => {}
        }
    }
}

fn ty_is(ty: &Type, target: &str) -> bool {
    matches!(ty, Type::Path(tp) if tp.qself.is_none() && path_eq(&tp.path, target))
}

fn first_ty_arg(ty: &Type) -> Option<&Type> {
    let Type::Path(tp) = ty else { return None };
    let PathArguments::AngleBracketed(ab) = &tp.path.segments.last()?.arguments else {
        return None;
    };
    ab.args.iter().find_map(|a| {
        if let GenericArgument::Type(t) = a {
            Some(t)
        } else {
            None
        }
    })
}

pub(super) fn check_fn_sig_parity(sig: &syn::Signature, is_pub: bool, sink: &mut FindingSink<'_>) {
    let name = ident_to_owned_stripped(&sig.ident);
    let line = sig.ident.span().start().line;
    let tys: Vec<&Type> = sig
        .inputs
        .iter()
        .filter_map(|a| match a {
            FnArg::Typed(p) => Some(&*p.ty),
            _ => None,
        })
        .collect();
    let out = match &sig.output {
        ReturnType::Type(_, r) => Some(&**r),
        _ => None,
    };
    let has = |s| tys.iter().any(|t| ty_is(t, s));
    let out_arg =
        |p, a| out.is_some_and(|r| ty_is(r, p) && first_ty_arg(r).is_some_and(|t| ty_is(t, a)));
    let u64s = tys.iter().filter(|t| ty_is(t, "u64")).count();
    let mut emit = |k, d| sink.push(k, line, name.as_str(), d);
    match name.as_str() {
        "run_sandbox"
            if !tys.iter().any(|t| {
                extract_type_ident(t).is_some_and(|i| ident_eq_raw(i, "VerifiedProgram"))
            }) =>
        {
            emit("l09_run_sandbox_bad_param", "&VerifiedProgram");
        }
        "begin_multipart" if out_arg("Result", "u64") => emit("begin_multipart_raw_u64", "u64"),
        "upload_part" if has("u16") || !has("NonZeroU16") => {
            emit("upload_part_bad_sig", "NonZeroU16")
        }
        "ack" | "nack" if is_pub && !(has("QueueLease") && u64s < 2) => {
            emit("queue_ack_nack_bad_sig", "QueueLease")
        }
        "claim_lease"
            if !(out_arg("Option", "FencedLease") || out_arg("Result", "FencedLease")) =>
        {
            emit("claim_lease_bad_sig", "FencedLease")
        }
        "ack_lease"
            if is_pub
                && (!tys.iter().any(|t| type_mentions_ident(t, "FencedLease")) || u64s > 0) =>
        {
            emit("ack_lease_bad_sig", "FencedLease")
        }
        _ => {}
    }
}

fn base_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr_ref_paren(expr) {
        Expr::Path(ep) => single_id(ep).map(ident_to_owned_stripped),
        Expr::Field(f) => base_ident(&f.base),
        Expr::Index(ix) => base_ident(&ix.expr),
        Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => base_ident(&u.expr),
        _ => None,
    }
}

fn collect_refs(expr: &Expr, refs: &mut BTreeSet<String>) -> bool {
    let mut ext = false;
    walk_reachable_expr(expr, 0, |ev, _| {
        if let ReachableEvent::Expr(Expr::Path(ep)) = ev {
            if ep.path.segments.len() >= 2
                && let Some(s0) = ep.path.segments.first()
                && ep.qself.is_none()
                && matches!(s0.arguments, PathArguments::None)
                && with_stripped_ident(&s0.ident, |p| !STD_PFX.split(' ').any(|s| s == p))
            {
                ext = true;
            }
            refs.extend(
                ep.path
                    .segments
                    .iter()
                    .map(|s| ident_to_owned_stripped(&s.ident)),
            );
        }
        WalkAction::Continue
    });
    ext
}

type TaintEdge = (BTreeSet<String>, bool, BTreeSet<String>);
type HelperMap = HashMap<String, (&'static str, bool, BTreeSet<String>)>;
type AssertSite = (usize, bool, BTreeSet<String>);

fn pat_set(pat: &Pat) -> BTreeSet<String> {
    let mut v = Vec::new();
    collect_pat_idents(pat, &mut v);
    v.into_iter().filter(|n| n != "_").collect()
}

fn collect_taint(block: &syn::Block) -> (HelperMap, Vec<TaintEdge>, Vec<AssertSite>) {
    let (mut hs, mut es, mut as_) = (HashMap::new(), Vec::new(), Vec::new());
    let mut edge = |lhs: BTreeSet<String>, expr: &Expr| {
        if !lhs.is_empty() {
            let mut refs = BTreeSet::new();
            let ext = collect_refs(expr, &mut refs);
            es.push((lhs, ext, refs));
        }
    };
    walk_reachable_block(block, 0, |ev, _| {
        match ev {
            ReachableEvent::Stmt(Stmt::Item(Item::Fn(nfn))) => {
                let (mut r, mut ext) = (BTreeSet::new(), false);
                walk_reachable_block(&nfn.block, 0, |ie, _| {
                    if let ReachableEvent::Expr(e) = ie {
                        ext |= collect_refs(e, &mut r);
                    }
                    WalkAction::Continue
                });
                hs.insert(ident_to_owned_stripped(&nfn.sig.ident), ("helper", ext, r));
                return WalkAction::SkipChildren;
            }
            ReachableEvent::Stmt(Stmt::Item(_)) => return WalkAction::SkipChildren,
            ReachableEvent::Stmt(Stmt::Local(loc)) => {
                let Some(init) = &loc.init else {
                    return WalkAction::Continue;
                };
                let lhs = pat_set(&loc.pat);
                if let Some(cl) = unwrap_closure_expr(&init.expr) {
                    if let Some(n) = lhs.into_iter().next() {
                        let mut r = BTreeSet::new();
                        let ext = collect_refs(&cl.body, &mut r);
                        hs.insert(n, ("closure", ext, r));
                    }
                    return WalkAction::SkipChildren;
                }
                edge(lhs, &init.expr);
            }
            ReachableEvent::Macro(mac) => {
                let Some(l) = path_last_ident(&mac.path) else {
                    return WalkAction::Continue;
                };
                let n = with_stripped_ident(l, |m| match m {
                    "assert" => 1,
                    "assert_eq" | "assert_ne" => 2,
                    _ => 0,
                });
                if n > 0
                    && let Ok(args) = ex_ast_core::ast::parse_macro_expr_args(mac)
                {
                    let (mut ext, mut ids) = (false, BTreeSet::new());
                    for a in args.iter().take(n) {
                        ext |= collect_refs(a, &mut ids);
                    }
                    as_.push((l.span().start().line, ext, ids));
                }
            }
            ReachableEvent::Expr(e) => {
                let pair = match e {
                    Expr::Assign(a) => Some((&*a.left, &*a.right)),
                    Expr::Binary(b) if is_compound_assign_op(&b.op) => Some((&*b.left, &*b.right)),
                    Expr::MethodCall(mc) if !mc.args.is_empty() => Some((&*mc.receiver, e)),
                    _ => None,
                };
                if let Some((l, r)) = pair
                    && let Some(id) = base_ident(l)
                {
                    edge(BTreeSet::from([id]), r);
                } else if let Expr::Call(c) = e {
                    let tg = c
                        .args
                        .iter()
                        .filter_map(|a| match a {
                            Expr::Reference(r) if r.mutability.is_some() => base_ident(&r.expr),
                            _ => None,
                        })
                        .collect();
                    edge(tg, e);
                } else if let Expr::ForLoop(fl) = e {
                    edge(pat_set(&fl.pat), &fl.expr);
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    (hs, es, as_)
}

fn check_snippet_local_taint(item_fn: &syn::ItemFn, sink: &mut FindingSink<'_>) {
    let has_h = walk_reachable_block(&item_fn.block, 0, |ev, _| match ev {
        ReachableEvent::Stmt(Stmt::Item(Item::Fn(_))) | ReachableEvent::Expr(Expr::Closure(_)) => {
            WalkAction::Break
        }
        _ => WalkAction::Continue,
    });
    if !has_h {
        return;
    }
    let (hs, es, as_) = collect_taint(&item_fn.block);
    if hs.is_empty() || as_.is_empty() {
        return;
    }
    let mut real: BTreeSet<String> = hs
        .iter()
        .filter(|e| e.1.1)
        .map(|e| e.0.to_owned())
        .collect();
    let mut deps: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut ch = true;
    while ch {
        ch = false;
        for (lhs, ext, refs) in &es {
            let is_r = *ext || refs.iter().any(|r| real.contains(r));
            let mut add: Vec<String> = refs.iter().map(|s| s.as_str().to_owned()).collect();
            for r in refs {
                if let Some(d) = deps.get(r) {
                    add.extend(d.iter().map(|s| s.as_str().to_owned()));
                }
            }
            for id in lhs {
                if is_r {
                    ch |= real.insert(id.to_owned());
                }
                let ds = deps.entry(id.to_owned()).or_default();
                let before = ds.len();
                ds.extend(add.iter().map(|s| s.as_str().to_owned()));
                ch |= ds.len() > before;
            }
        }
        for (h, (_, _, refs)) in &hs {
            if !real.contains(h) && refs.iter().any(|r| real.contains(r)) {
                ch |= real.insert(h.to_owned());
            }
        }
    }
    let fn_name = ident_to_owned_stripped(&item_fn.sig.ident);
    let k = "l09_local_closure_only_assertion";
    for (ln, ext, ids) in as_ {
        let mut all: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
        for i in &ids {
            if let Some(ds) = deps.get(i) {
                all.extend(ds.iter().map(String::as_str));
            }
        }
        if ext || all.iter().any(|i| real.contains(*i)) {
            continue;
        }
        let Some((hn, (kind, _, hr))) = all.iter().copied().find_map(|i| hs.get(i).map(|v| (i, v)))
        else {
            continue;
        };
        all.extend(hr.iter().map(String::as_str));
        let toks = all.into_iter().collect::<Vec<_>>().join(",");
        sink.push(k, ln, fn_name.as_str(), format!("{kind}:{hn}|{toks}"));
    }
}

pub(super) fn check_token_primitives_passthrough(
    item_fn: &syn::ItemFn,
    sink: &mut FindingSink<'_>,
) {
    let fn_name = ident_to_owned_stripped(&item_fn.sig.ident);
    let line = item_fn.sig.ident.span().start().line;
    let is_pub = !matches!(item_fn.vis, Visibility::Inherited);
    let r_vp = matches!(&item_fn.sig.output, ReturnType::Type(_, r) if type_mentions_ident(r, "VerifiedProgram"));
    if fn_name == "verify_program" || fn_name == "verify" {
        if is_pub && !ret_vp_res(&item_fn.sig.output, false) {
            sink.push("l09_vp_bypass_ctor", line, fn_name.as_str(), "Result");
        } else {
            check_vp_verify(&item_fn.sig, &item_fn.block, false, sink);
        }
    } else if is_pub && r_vp {
        sink.push("l09_vp_bypass_ctor", line, fn_name.as_str(), "free-fn");
    } else if has_vp_ctor(&item_fn.block, false) {
        sink.push("l09_vp_direct_ctor", line, fn_name.as_str(), "direct");
    }
    check_snippet_local_taint(item_fn, sink);
    let [Stmt::Expr(Expr::Call(call), None)] = item_fn.block.stmts.as_slice() else {
        return;
    };
    let Expr::Path(ep) = &*call.func else { return };
    let mut segs = ep.path.segments.iter();
    let (Some(s0), Some(s1), None) = (segs.next(), segs.next(), segs.next()) else {
        return;
    };
    if !ident_eq_raw(&s0.ident, "token_primitives") || item_fn.sig.inputs.len() != call.args.len() {
        return;
    }
    let same = item_fn.sig.inputs.iter().zip(&call.args).all(|(a, b)| {
        let (FnArg::Typed(pt), Expr::Path(p)) = (a, b) else { return false };
        matches!(&*pt.pat, Pat::Ident(pi) if single_id(p).is_some_and(|i| with_stripped_ident(&pi.ident, |x| ident_eq_raw(i, x))))
    });
    if same {
        sink.push(
            "token_primitives_passthrough",
            line,
            fn_name,
            ident_to_owned_stripped(&s1.ident),
        );
    }
}
