//! اختبارات وحدة للآليات الموحّدة في `ex-ast-core`:
//! حراس النطاق المعجمي الآمنة عند التراجع (RAII + unwind safety)،
//! مساعدات ربط الأنماط العامة (`bind_pat_with` / `bind_local_with`)،
//! جدول الوحدات العام (`ModTable<T>`)، ومجتاز `ScopedAstWalker`.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};

use ex_ast_core::ast::{
    LexicalScopeStack, ScopeStack, ScopedAstWalker, push_refcell_scope, with_dual_owner_scope,
    with_owner_scope, with_owner_scope_and_saved,
};
use ex_ast_core::shared::{ModId, ModTable};
use syn::{Block, Expr, Stmt};

#[test]
fn raii_in_scope_and_refcell_guard_unwind_safely_on_panic() {
    let mut stack: ScopeStack<u32> = ScopeStack::new();
    stack.bind("outer".to_owned(), 1);

    let res = catch_unwind(AssertUnwindSafe(|| {
        stack.in_scope(|s| {
            s.bind("outer".to_owned(), 99);
            s.bind("inner".to_owned(), 42);
            assert_eq!(s.lookup_str("outer"), Some(99));
            assert_eq!(s.lookup_str("inner"), Some(42));
            panic!("simulated panic inside in_scope");
        });
    }));
    assert!(res.is_err());
    assert_eq!(stack.lookup_str("outer"), Some(1));
    assert_eq!(stack.lookup_str("inner"), None);

    let cell: RefCell<LexicalScopeStack<u32>> = RefCell::new(LexicalScopeStack::new());
    cell.borrow_mut().bind("root".to_owned(), 7);
    let cell_res = catch_unwind(AssertUnwindSafe(|| {
        let _guard = push_refcell_scope(&cell);
        cell.borrow_mut().bind("root".to_owned(), 77);
        cell.borrow_mut().bind("tmp".to_owned(), 88);
        assert_eq!(cell.borrow().lookup_str("root"), Some(77));
        panic!("simulated panic inside RefCellScopeGuard");
    }));
    assert!(cell_res.is_err());
    assert_eq!(cell.borrow().lookup_str("root"), Some(7));
    assert_eq!(cell.borrow().lookup_str("tmp"), None);
}

#[test]
fn owner_dual_and_saved_flag_scope_guards_restore_on_panic() {
    struct DualOwner {
        primary: ScopeStack<u32>,
        secondary: ScopeStack<bool>,
        flag: bool,
    }

    let mut owner = DualOwner {
        primary: ScopeStack::new(),
        secondary: ScopeStack::new(),
        flag: false,
    };
    owner.primary.bind("x".to_owned(), 10);
    owner.secondary.bind("y".to_owned(), false);

    let res1 = catch_unwind(AssertUnwindSafe(|| {
        with_owner_scope(
            &mut owner,
            |o| &mut o.primary,
            |o| {
                o.primary.bind("x".to_owned(), 20);
                panic!("unwind single owner scope");
            },
        );
    }));
    assert!(res1.is_err());
    assert_eq!(owner.primary.lookup_str("x"), Some(10));

    let res2 = catch_unwind(AssertUnwindSafe(|| {
        with_dual_owner_scope(
            &mut owner,
            |o| &mut o.primary,
            |o| &mut o.secondary,
            |o| {
                o.primary.bind("x".to_owned(), 30);
                o.secondary.bind("y".to_owned(), true);
                o.secondary.bind("z".to_owned(), true);
                panic!("unwind dual owner scope");
            },
        );
    }));
    assert!(res2.is_err());
    assert_eq!(owner.primary.lookup_str("x"), Some(10));
    assert_eq!(owner.secondary.lookup_str("y"), Some(false));
    assert_eq!(owner.secondary.lookup_str("z"), None);

    let res3 = catch_unwind(AssertUnwindSafe(|| {
        with_owner_scope_and_saved(
            &mut owner,
            |o| &mut o.primary,
            |o| &mut o.flag,
            |o| {
                o.primary.bind("x".to_owned(), 40);
                o.flag = true;
                assert!(o.flag);
                panic!("unwind saved flag scope");
            },
        );
    }));
    assert!(res3.is_err());
    assert_eq!(owner.primary.lookup_str("x"), Some(10));
    assert!(!owner.flag, "saved flag must be restored on panic unwind");
}

#[test]
fn bind_pat_with_and_bind_local_with_handle_destructured_and_raw_idents() {
    let mut stack: ScopeStack<usize> = ScopeStack::new();
    stack.bind("seed".to_owned(), 40);
    let stmt: Stmt = syn::parse_str("let (r#type, (a, b)): (u8, (u8, u8)) = (1, (2, 3));")
        .expect("parse local stmt");
    let Stmt::Local(local) = stmt else {
        panic!("expected Stmt::Local");
    };

    stack.bind_local_with(&local, |s, loc| {
        assert!(loc.init.is_some());
        s.lookup_str("seed").unwrap_or(0) + 2
    });
    assert_eq!(stack.lookup_str("type"), Some(42));
    assert_eq!(stack.lookup_str("a"), Some(42));
    assert_eq!(stack.lookup_str("b"), Some(42));

    let uninit_stmt: Stmt = syn::parse_str("let shadow_var;").expect("parse uninit local");
    let Stmt::Local(uninit_local) = uninit_stmt else {
        panic!("expected Stmt::Local");
    };
    stack.in_scope(|s| {
        s.bind_local_with(&uninit_local, |_name, loc| usize::from(loc.init.is_some()));
        assert_eq!(s.lookup_str("shadow_var"), Some(0));

        let pat: syn::Pat =
            syn::parse::Parser::parse_str(syn::Pat::parse_single, "Foo { x: inner_x, y }")
                .expect("parse struct pat");
        s.bind_pat_with(&pat, |name| name.len() * 10);
        assert_eq!(s.lookup_str("inner_x"), Some(70));
        assert_eq!(s.lookup_str("y"), Some(10));
    });
    assert_eq!(stack.lookup_str("shadow_var"), None);
    assert_eq!(stack.lookup_str("inner_x"), None);
}

#[test]
fn bind_local_with_single_ident_performs_zero_clones() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Debug)]
    struct CountedVal {
        id: usize,
        clones: Arc<AtomicUsize>,
    }

    impl Clone for CountedVal {
        fn clone(&self) -> Self {
            self.clones.fetch_add(1, Ordering::Relaxed);
            Self {
                id: self.id,
                clones: Arc::clone(&self.clones),
            }
        }
    }

    let clones = Arc::new(AtomicUsize::new(0));
    let mut stack: ScopeStack<CountedVal> = ScopeStack::new();

    for code in [
        "let x = 1;",
        "let y: u32 = 2;",
        "let (z) = 3;",
        "let _ = 4;",
    ] {
        let Stmt::Local(local) = syn::parse_str::<Stmt>(code).expect("parse local") else {
            panic!("expected Stmt::Local");
        };
        let c = Arc::clone(&clones);
        stack.bind_local_with(&local, |_, _| CountedVal { id: 7, clones: c });
    }
    assert_eq!(
        clones.load(Ordering::Relaxed),
        0,
        "single-ident and wildcard let bindings must perform zero Clone::clone calls"
    );
    assert_eq!(
        stack
            .lookup_ref(&syn::parse_str("x").unwrap())
            .map(|v| v.id),
        Some(7)
    );
    assert_eq!(
        stack
            .lookup_ref(&syn::parse_str("y").unwrap())
            .map(|v| v.id),
        Some(7)
    );
    assert_eq!(
        stack
            .lookup_ref(&syn::parse_str("z").unwrap())
            .map(|v| v.id),
        Some(7)
    );
}

#[test]
fn expanded_file_index_uses_in_block_stmt_with_empty_owned_slices_for_direct_fn_blocks() {
    use ex_ast_core::{ExpandedFileIndex, ParsedSource};

    let src = r#"
        fn top_fn() {
            struct LocalInFn;
            fn helper() {}
        }
        struct Holder;
        impl Holder {
            fn method(&self) {
                struct LocalInImplFn;
            }
        }
        trait Demo {
            fn default_fn(&self) {
                struct LocalInTraitFn;
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse src");
    let index = ExpandedFileIndex::build(&parsed, false);
    assert_eq!(
        index.__owned_slice_count(),
        0,
        "direct fn / impl fn / trait fn blocks must not clone Stmt::Item into owned_slices"
    );
    assert!(
        index.__in_block_stmt_count() >= 4,
        "expected ItemRef::InBlockStmt entries for direct fn blocks, got {}",
        index.__in_block_stmt_count()
    );
    let mut visited_names = Vec::new();
    index.visit(&parsed, true, &mut |item, _| match item {
        syn::Item::Struct(s) => visited_names.push(s.ident.to_string()),
        syn::Item::Fn(f) => visited_names.push(f.sig.ident.to_string()),
        _ => {}
    });
    for expected in ["LocalInFn", "helper", "LocalInImplFn", "LocalInTraitFn"] {
        assert!(
            visited_names.iter().any(|n| n == expected),
            "missing visited block item `{expected}` in {visited_names:?}"
        );
    }

    // Nested expression blocks still resolve soundly via Owned fallback.
    let nested_src = r#"
        fn with_nested(flag: bool) {
            if flag {
                struct NestedOnly;
            }
        }
    "#;
    let nested_parsed = ParsedSource::parse(nested_src).expect("parse nested");
    let nested_index = ExpandedFileIndex::build(&nested_parsed, false);
    let mut found_nested = false;
    nested_index.visit(&nested_parsed, true, &mut |item, _| {
        if let syn::Item::Struct(s) = item
            && s.ident == "NestedOnly"
        {
            found_nested = true;
        }
    });
    assert!(
        found_nested,
        "nested expression block item must still resolve"
    );
}

#[test]
fn use_alias_table_record_use_tree_shares_parent_node_when_cloned() {
    use ex_ast_core::UseAliasTable;

    let mut base = UseAliasTable::new();
    let u1: syn::ItemUse = syn::parse_str("use alpha::Orig as A;").expect("parse u1");
    base.record_use_tree(&u1.tree);

    let mut forked = base.clone();
    let u2: syn::ItemUse = syn::parse_str("use beta::Other as B;").expect("parse u2");
    forked.record_use_tree(&u2.tree);

    assert!(base.resolves_to("A", "Orig"));
    assert!(!base.resolves_to("B", "Other"));
    assert!(forked.resolves_to("A", "Orig"));
    assert!(forked.resolves_to("B", "Other"));
}

#[test]
fn mod_table_auto_syncs_entries_with_arena_and_resolves_paths() {
    #[derive(Default, Debug, PartialEq, Eq)]
    struct NodeData {
        tag: usize,
    }

    let mut table: ModTable<NodeData> = ModTable::new();
    assert_eq!(table.len(), 1);
    assert!(!table.is_empty());
    table.root_mut().tag = 1;
    assert_eq!(table.root().tag, 1);

    let child_a = table.intern_child(ModId::ROOT, "alpha".to_owned());
    let deep = table.intern_mod_path(&["alpha".to_owned(), "beta".to_owned(), "gamma".to_owned()]);
    assert_eq!(table.len(), table.arena().len());

    table[child_a].tag = 10;
    table[deep].tag = 30;
    assert_eq!(table.get(child_a), Some(&NodeData { tag: 10 }));
    assert_eq!(table.get(deep), Some(&NodeData { tag: 30 }));
    assert_eq!(table.path_of(deep), &["alpha", "beta", "gamma"]);
    let beta = table.parent_of(deep).expect("beta parent");
    assert_eq!(table.parent_of(beta), Some(child_a));
    assert_eq!(table.child_of(child_a, "beta"), Some(beta));

    let super_path: syn::Path = syn::parse_str("super::Item").expect("parse super path");
    assert_eq!(
        table.resolve_path_prefix(&super_path, table.path_of(deep)),
        Some(beta)
    );
    let crate_path: syn::Path = syn::parse_str("crate::alpha::Item").expect("parse crate path");
    assert_eq!(
        table.resolve_path_prefix(&crate_path, table.path_of(deep)),
        Some(child_a)
    );
}

#[test]
fn scoped_ast_walker_tracks_ctx_tail_position_and_early_stop() {
    struct Recorder {
        calls: Vec<(String, bool)>,
        tail_exprs: usize,
        stop_on: Option<&'static str>,
        stopped: bool,
    }

    impl<'ast> ScopedAstWalker<'ast> for Recorder {
        type Ctx = bool;

        fn should_stop(&self) -> bool {
            self.stopped
        }

        fn visit_stmt(&mut self, stmt: &'ast Stmt, ctx: Self::Ctx, is_tail: bool) {
            if is_tail {
                self.tail_exprs += 1;
            }
            self.walk_stmt_default(stmt, ctx, is_tail);
        }

        fn visit_expr(&mut self, expr: &'ast Expr, ctx: Self::Ctx) {
            if let Expr::Call(ec) = expr
                && let Expr::Path(ep) = ec.func.as_ref()
                && let Some(id) = ep.path.get_ident()
            {
                let name = id.to_string();
                let hit_stop = self.stop_on == Some(name.as_str());
                self.calls.push((name, ctx));
                if hit_stop {
                    self.stopped = true;
                    return;
                }
            }
            if let Expr::Unsafe(eu) = expr {
                self.visit_block(&eu.block, true);
                return;
            }
            self.walk_expr_default(expr, ctx);
        }
    }

    let block: Block = syn::parse_str(
        r#"{
            first();
            unsafe { second(); }
            if cond { third() } else { fourth() }
        }"#,
    )
    .expect("parse block");

    let mut full = Recorder {
        calls: Vec::new(),
        tail_exprs: 0,
        stop_on: None,
        stopped: false,
    };
    full.walk_block(&block, false);
    assert_eq!(
        full.calls,
        vec![
            ("first".to_owned(), false),
            ("second".to_owned(), true),
            ("third".to_owned(), false),
            ("fourth".to_owned(), false),
        ]
    );
    assert_eq!(full.tail_exprs, 3, "outer if + then tail + else tail");

    let mut early = Recorder {
        calls: Vec::new(),
        tail_exprs: 0,
        stop_on: Some("second"),
        stopped: false,
    };
    early.walk_block(&block, false);
    assert_eq!(
        early.calls,
        vec![("first".to_owned(), false), ("second".to_owned(), true)]
    );
}
