//! تنفيذ `syn::visit::Visit` للمجتاز الموحّد `AstWalker`.

use super::*;

macro_rules! forward_visit {
    ($($fn_name:ident ($ty:ty) => $event:ident),* $(,)?) => {
        $(
            fn $fn_name(&mut self, node: &'ast $ty) {
                if self.check(AstEvent::$event(node)) != WalkAction::Continue {
                    return;
                }
                visit::$fn_name(self, node);
            }
        )*
    };
}

macro_rules! forward_visit_unit {
    ($($fn_name:ident ($ty:ty) => $event:ident),* $(,)?) => {
        $(
            fn $fn_name(&mut self, node: &'ast $ty) {
                if self.check(AstEvent::$event) != WalkAction::Continue {
                    return;
                }
                visit::$fn_name(self, node);
            }
        )*
    };
}

impl<'ast> Visit<'ast> for AstWalker<'_> {
    fn visit_attribute(&mut self, node: &'ast Attribute) {
        if self.check(AstEvent::Attribute(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_attribute(self, node);
    }

    fn visit_block(&mut self, node: &'ast Block) {
        if self.check(AstEvent::Block(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_block(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if self.is_disabled_in_prod(stmt_attrs(node)) {
            return;
        }
        if self.check(AstEvent::Stmt(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_stmt(self, node);
    }

    fn visit_item(&mut self, node: &'ast Item) {
        if self.is_disabled_in_prod(item_attrs(node)) {
            return;
        }
        if self.check(AstEvent::Item(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if self.short_circuit && self.matched {
            return;
        }
        if self.is_disabled_in_prod(expr_attrs(node)) {
            return;
        }
        if self.skip_root_expr {
            self.skip_root_expr = false;
            visit::visit_expr(self, node);
            return;
        }
        if self.check(AstEvent::Expr(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if self.check(AstEvent::ItemStruct(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        if self.check(AstEvent::ItemEnum(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_enum(self, node);
    }

    fn visit_item_union(&mut self, node: &'ast ItemUnion) {
        if self.check(AstEvent::ItemUnion(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_union(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        if self.check(AstEvent::ItemType(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_type(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if self.check(AstEvent::ItemTrait(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_trait_alias(&mut self, node: &'ast ItemTraitAlias) {
        if self.check(AstEvent::ItemTraitAlias(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_trait_alias(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if self.check(AstEvent::ItemImpl(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if self.check(AstEvent::ItemFn(node)) != WalkAction::Continue {
            return;
        }
        let prev_unsafe = self.ctx.unsafe_depth;
        self.ctx.unsafe_depth = 0;
        visit::visit_item_fn(self, node);
        self.ctx.unsafe_depth = prev_unsafe;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if self.is_disabled_in_prod(&node.attrs) {
            return;
        }
        if self.check(AstEvent::ImplItemFn(node)) != WalkAction::Continue {
            return;
        }
        let prev_unsafe = self.ctx.unsafe_depth;
        self.ctx.unsafe_depth = 0;
        visit::visit_impl_item_fn(self, node);
        self.ctx.unsafe_depth = prev_unsafe;
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        if self.is_disabled_in_prod(&node.attrs) {
            return;
        }
        if self.check(AstEvent::TraitItemFn(node)) != WalkAction::Continue {
            return;
        }
        let prev_unsafe = self.ctx.unsafe_depth;
        self.ctx.unsafe_depth = 0;
        visit::visit_trait_item_fn(self, node);
        self.ctx.unsafe_depth = prev_unsafe;
    }

    fn visit_expr_closure(&mut self, node: &'ast ExprClosure) {
        if self.check(AstEvent::ExprClosure(node)) != WalkAction::Continue {
            return;
        }
        let prev_unsafe = self.ctx.unsafe_depth;
        self.ctx.unsafe_depth = 0;
        visit::visit_expr_closure(self, node);
        self.ctx.unsafe_depth = prev_unsafe;
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        if self.check(AstEvent::ItemConst(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_const(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if self.check(AstEvent::ItemMod(node)) != WalkAction::Continue {
            return;
        }
        self.ctx.mod_depth += 1;
        visit::visit_item_mod(self, node);
        self.ctx.mod_depth -= 1;
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast ItemForeignMod) {
        if self.check(AstEvent::ItemForeignMod(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_foreign_mod(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        if self.check(AstEvent::ItemMacro(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_macro(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if self.check(AstEvent::ItemStatic(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_static(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast ItemExternCrate) {
        if self.check(AstEvent::ItemExternCrate(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if self.check(AstEvent::ItemUse(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_item_use(self, node);
    }

    fn visit_ident(&mut self, node: &'ast proc_macro2::Ident) {
        let _ = self.check(AstEvent::Ident(node));
    }

    fn visit_path(&mut self, node: &'ast Path) {
        if self.check(AstEvent::Path(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if self.check(AstEvent::Macro(node)) != WalkAction::Continue {
            return;
        }
        if self.skip_non_executing_macros && is_non_executing_builtin_macro(&node.path) {
            return;
        }
        visit::visit_macro(self, node);
        if !(self.short_circuit && self.matched) {
            if node.path.is_ident("macro_rules") {
                self.scan_macro_rules_transcribers(node);
            } else {
                let prev_assert = self.ctx.in_assert_macro;
                if is_assert_macro_path(&node.path) {
                    self.ctx.in_assert_macro = true;
                }
                self.scan_macro_tokens(node);
                self.ctx.in_assert_macro = prev_assert;
            }
        }
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if self.is_disabled_in_prod(&node.attrs) {
            return;
        }
        if self.check(AstEvent::Local(node)) != WalkAction::Continue {
            return;
        }
        if node
            .init
            .as_ref()
            .is_some_and(|init| init.diverge.is_some())
            && self.check(AstEvent::LocalDiverge) != WalkAction::Continue
        {
            return;
        }
        visit::visit_local(self, node);
    }

    fn visit_arm(&mut self, node: &'ast Arm) {
        if self.is_disabled_in_prod(&node.attrs) {
            return;
        }
        if self.check(AstEvent::Arm(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_arm(self, node);
    }

    fn visit_pat(&mut self, node: &'ast Pat) {
        if self.check(AstEvent::Pat(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_pat(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast ExprAssign) {
        if self.check(AstEvent::ExprAssign(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        if self.check(AstEvent::ExprForLoop) != WalkAction::Continue {
            return;
        }
        self.ctx.loop_depth += 1;
        visit::visit_expr_for_loop(self, node);
        self.ctx.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        if self.check(AstEvent::ExprWhile) != WalkAction::Continue {
            return;
        }
        self.ctx.loop_depth += 1;
        visit::visit_expr_while(self, node);
        self.ctx.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        if self.check(AstEvent::ExprLoop) != WalkAction::Continue {
            return;
        }
        self.ctx.loop_depth += 1;
        visit::visit_expr_loop(self, node);
        self.ctx.loop_depth -= 1;
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        if self.check(AstEvent::ExprIf(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_let(&mut self, node: &'ast ExprLet) {
        if self.check(AstEvent::ExprLet(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_let(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        if self.check(AstEvent::ExprMatch(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        if self.check(AstEvent::ExprUnsafe(node.unsafe_token.span)) != WalkAction::Continue {
            return;
        }
        self.ctx.unsafe_depth += 1;
        visit::visit_expr_unsafe(self, node);
        self.ctx.unsafe_depth -= 1;
    }

    fn visit_expr_async(&mut self, node: &'ast ExprAsync) {
        if self.check(AstEvent::ExprAsync(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_async(self, node);
    }

    fn visit_expr_try_block(&mut self, node: &'ast ExprTryBlock) {
        if self.check(AstEvent::ExprTryBlock(node)) != WalkAction::Continue {
            return;
        }
        visit::visit_expr_try_block(self, node);
    }

    forward_visit! {
        visit_expr_const(ExprConst) => ExprConst,
        visit_expr_block(ExprBlock) => ExprBlock,
        visit_expr_unary(ExprUnary) => ExprUnary,
        visit_expr_path(ExprPath) => ExprPath,
        visit_expr_field(ExprField) => ExprField,
        visit_expr_lit(ExprLit) => ExprLit,
        visit_expr_repeat(ExprRepeat) => ExprRepeat,
        visit_expr_reference(ExprReference) => ExprReference,
        visit_expr_cast(ExprCast) => ExprCast,
        visit_expr_binary(ExprBinary) => ExprBinary,
        visit_expr_index(ExprIndex) => ExprIndex,
        visit_expr_range(ExprRange) => ExprRange,
        visit_expr_call(ExprCall) => ExprCall,
        visit_expr_method_call(ExprMethodCall) => ExprMethodCall,
        visit_expr_raw_addr(ExprRawAddr) => ExprRawAddr,
        visit_type_array(TypeArray) => TypeArray,
        visit_type_param_bound(TypeParamBound) => TypeParamBound,
        visit_type_ptr(TypePtr) => TypePtr,
    }

    forward_visit_unit! {
        visit_expr_try(ExprTry) => ExprTry,
        visit_expr_return(ExprReturn) => ExprReturn,
        visit_expr_break(ExprBreak) => ExprBreak,
        visit_expr_continue(ExprContinue) => ExprContinue,
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        let _ = self.check(AstEvent::LitStr(node));
    }

    fn visit_lifetime(&mut self, node: &'ast Lifetime) {
        let _ = self.check(AstEvent::Lifetime(node));
    }
}
