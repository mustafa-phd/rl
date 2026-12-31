//! فحص إنشاء البنى المعلّمة بأنواع ZST دون تسلسل نصي عبر `to_token_stream().to_string()`.

use std::collections::HashSet;

use ex_ast_core::shared::ident_in_string_set;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use syn::{GenericArgument, Item, PathArguments, ReturnType, Type};

fn scan_cursor_for_struct_and_zst(
    mut cursor: syn::buffer::Cursor<'_>,
    struct_name: &str,
    zst_structs: &HashSet<String>,
    saw_struct: &mut bool,
    saw_zst: &mut bool,
) {
    while !cursor.eof() {
        if *saw_struct && *saw_zst {
            return;
        }
        if let Some((id, next)) = cursor.ident() {
            if !*saw_struct && id == struct_name {
                *saw_struct = true;
            }
            if !*saw_zst && ident_in_string_set(&id, zst_structs) {
                *saw_zst = true;
            }
            cursor = next;
        } else if let Some((inner, _, _, next)) = cursor.any_group() {
            scan_cursor_for_struct_and_zst(inner, struct_name, zst_structs, saw_struct, saw_zst);
            cursor = next;
        } else if let Some((_, next)) = cursor.token_tree() {
            cursor = next;
        } else {
            break;
        }
    }
}

fn scan_macro_for_struct_and_zst(
    mac: &syn::Macro,
    struct_name: &str,
    zst_structs: &HashSet<String>,
    saw_struct: &mut bool,
    saw_zst: &mut bool,
) {
    let _ = mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
        input.step(|cursor| {
            scan_cursor_for_struct_and_zst(*cursor, struct_name, zst_structs, saw_struct, saw_zst);
            let mut rest = *cursor;
            while let Some((_, next)) = rest.token_tree() {
                rest = next;
            }
            Ok(((), rest))
        })
    });
}

fn scan_type_for_struct_and_zst(
    ty: &Type,
    struct_name: &str,
    zst_structs: &HashSet<String>,
    saw_struct: &mut bool,
    saw_zst: &mut bool,
) {
    if *saw_struct && *saw_zst {
        return;
    }
    match ty {
        Type::Group(g) => {
            scan_type_for_struct_and_zst(&g.elem, struct_name, zst_structs, saw_struct, saw_zst);
        }
        Type::Paren(p) => {
            scan_type_for_struct_and_zst(&p.elem, struct_name, zst_structs, saw_struct, saw_zst);
        }
        Type::Reference(r) => {
            scan_type_for_struct_and_zst(&r.elem, struct_name, zst_structs, saw_struct, saw_zst);
        }
        Type::Ptr(p) => {
            scan_type_for_struct_and_zst(&p.elem, struct_name, zst_structs, saw_struct, saw_zst);
        }
        Type::Slice(s) => {
            scan_type_for_struct_and_zst(&s.elem, struct_name, zst_structs, saw_struct, saw_zst);
        }
        Type::Array(a) => {
            scan_type_for_struct_and_zst(&a.elem, struct_name, zst_structs, saw_struct, saw_zst);
        }
        Type::Tuple(t) => {
            for e in &t.elems {
                scan_type_for_struct_and_zst(e, struct_name, zst_structs, saw_struct, saw_zst);
            }
        }
        Type::Path(tp) => {
            if let Some(q) = &tp.qself {
                scan_type_for_struct_and_zst(&q.ty, struct_name, zst_structs, saw_struct, saw_zst);
            }
            for seg in &tp.path.segments {
                if !*saw_struct && seg.ident == struct_name {
                    *saw_struct = true;
                }
                if !*saw_zst && ex_ast_core::shared::ident_in_string_set(&seg.ident, zst_structs) {
                    *saw_zst = true;
                }
                if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                    for arg in &ab.args {
                        match arg {
                            GenericArgument::Type(inner) => scan_type_for_struct_and_zst(
                                inner,
                                struct_name,
                                zst_structs,
                                saw_struct,
                                saw_zst,
                            ),
                            GenericArgument::AssocType(assoc) => scan_type_for_struct_and_zst(
                                &assoc.ty,
                                struct_name,
                                zst_structs,
                                saw_struct,
                                saw_zst,
                            ),
                            _ => {}
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn scan_block_for_struct_and_zst(
    block: &syn::Block,
    struct_name: &str,
    zst_structs: &HashSet<String>,
    saw_struct: &mut bool,
    saw_zst: &mut bool,
) {
    let _ = walk_block_prunable(block, true, |ev, _| {
        if *saw_struct && *saw_zst {
            return WalkAction::Break;
        }
        match ev {
            AstEvent::Expr(syn::Expr::Path(ep)) => {
                if let Some(q) = &ep.qself {
                    scan_type_for_struct_and_zst(
                        &q.ty,
                        struct_name,
                        zst_structs,
                        saw_struct,
                        saw_zst,
                    );
                }
                for seg in &ep.path.segments {
                    if !*saw_struct && seg.ident == struct_name {
                        *saw_struct = true;
                    }
                    if !*saw_zst
                        && ex_ast_core::shared::ident_in_string_set(&seg.ident, zst_structs)
                    {
                        *saw_zst = true;
                    }
                    if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                        for arg in &ab.args {
                            if let GenericArgument::Type(inner) = arg {
                                scan_type_for_struct_and_zst(
                                    inner,
                                    struct_name,
                                    zst_structs,
                                    saw_struct,
                                    saw_zst,
                                );
                            }
                        }
                    }
                }
            }
            AstEvent::Expr(syn::Expr::Struct(es)) => {
                for seg in &es.path.segments {
                    if !*saw_struct && seg.ident == struct_name {
                        *saw_struct = true;
                    }
                    if !*saw_zst
                        && ex_ast_core::shared::ident_in_string_set(&seg.ident, zst_structs)
                    {
                        *saw_zst = true;
                    }
                }
            }
            AstEvent::Stmt(syn::Stmt::Local(loc)) => {
                if let syn::Pat::Type(pt) = &loc.pat {
                    scan_type_for_struct_and_zst(
                        &pt.ty,
                        struct_name,
                        zst_structs,
                        saw_struct,
                        saw_zst,
                    );
                }
            }
            AstEvent::Macro(mac) => {
                scan_macro_for_struct_and_zst(mac, struct_name, zst_structs, saw_struct, saw_zst);
            }
            _ => {}
        }
        if *saw_struct && *saw_zst {
            WalkAction::Break
        } else {
            WalkAction::Continue
        }
    });
}

fn scan_sig_for_struct_and_zst(
    sig: &syn::Signature,
    struct_name: &str,
    zst_structs: &HashSet<String>,
    saw_struct: &mut bool,
    saw_zst: &mut bool,
) {
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg {
            scan_type_for_struct_and_zst(&pt.ty, struct_name, zst_structs, saw_struct, saw_zst);
        }
    }
    if let ReturnType::Type(_, ret) = &sig.output {
        scan_type_for_struct_and_zst(ret, struct_name, zst_structs, saw_struct, saw_zst);
    }
}

pub(crate) fn items_instantiate_struct_with_zst(
    parsed: &ParsedSource,
    struct_name: &str,
    zst_structs: &HashSet<String>,
) -> bool {
    if zst_structs.is_empty() {
        return false;
    }
    let mut found = false;
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, _ctx| {
        if found || matches!(item, Item::Mod(_)) {
            return;
        }
        let (mut saw_struct, mut saw_zst) = (false, false);
        match item {
            Item::Fn(f) => {
                scan_sig_for_struct_and_zst(
                    &f.sig,
                    struct_name,
                    zst_structs,
                    &mut saw_struct,
                    &mut saw_zst,
                );
                scan_block_for_struct_and_zst(
                    &f.block,
                    struct_name,
                    zst_structs,
                    &mut saw_struct,
                    &mut saw_zst,
                );
            }
            Item::Impl(imp) => {
                scan_type_for_struct_and_zst(
                    &imp.self_ty,
                    struct_name,
                    zst_structs,
                    &mut saw_struct,
                    &mut saw_zst,
                );
                for ii in &imp.items {
                    if let syn::ImplItem::Fn(m) = ii {
                        scan_sig_for_struct_and_zst(
                            &m.sig,
                            struct_name,
                            zst_structs,
                            &mut saw_struct,
                            &mut saw_zst,
                        );
                        scan_block_for_struct_and_zst(
                            &m.block,
                            struct_name,
                            zst_structs,
                            &mut saw_struct,
                            &mut saw_zst,
                        );
                    }
                }
            }
            Item::Type(t) => {
                scan_type_for_struct_and_zst(
                    &t.ty,
                    struct_name,
                    zst_structs,
                    &mut saw_struct,
                    &mut saw_zst,
                );
            }
            Item::Const(c) => {
                scan_type_for_struct_and_zst(
                    &c.ty,
                    struct_name,
                    zst_structs,
                    &mut saw_struct,
                    &mut saw_zst,
                );
            }
            Item::Static(s) => {
                scan_type_for_struct_and_zst(
                    &s.ty,
                    struct_name,
                    zst_structs,
                    &mut saw_struct,
                    &mut saw_zst,
                );
            }
            Item::Struct(s) => {
                if s.ident == struct_name {
                    saw_struct = true;
                }
                for f in &s.fields {
                    scan_type_for_struct_and_zst(
                        &f.ty,
                        struct_name,
                        zst_structs,
                        &mut saw_struct,
                        &mut saw_zst,
                    );
                }
            }
            Item::Enum(e) => {
                for v in &e.variants {
                    for f in &v.fields {
                        scan_type_for_struct_and_zst(
                            &f.ty,
                            struct_name,
                            zst_structs,
                            &mut saw_struct,
                            &mut saw_zst,
                        );
                    }
                }
            }
            Item::Macro(m) => {
                scan_macro_for_struct_and_zst(
                    &m.mac,
                    struct_name,
                    zst_structs,
                    &mut saw_struct,
                    &mut saw_zst,
                );
            }
            _ => {}
        }
        if saw_struct && saw_zst {
            found = true;
        }
    });
    found
}
