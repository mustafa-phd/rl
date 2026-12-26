//! استعلامات قابلية الوصول وتدفّق التلوّث والمعاملات البتّية على `FnBody`.

use super::*;

impl<'a> FnBody<'a> {
    /// يتحقق من وجود تعبير فهرسة بثابت صحيح حرفي `[index]` داخل جسم الدالة.
    pub fn has_index_by_int(&self, index: u128) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprIndex(node) if expr_int_literal(&node.index) == Some(index)
            )
        })
    }

    /// يتحقق بشكل مستقل عن اسم المتغيّر من وجود إعادة استعارة متغيّرة صريحة `&mut *<ident>`
    /// (أو `&mut (*<ident>)`) داخل جسم الدالة.
    pub fn has_any_mut_reborrow(&self) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprReference(node) = ev else {
                return false;
            };
            if node.mutability.is_none() {
                return false;
            }
            let Expr::Unary(ExprUnary {
                op: UnOp::Deref(_),
                expr: inner,
                ..
            }) = unwrap_parens_and_groups(&node.expr)
            else {
                return false;
            };
            matches!(
                unwrap_parens_and_groups(inner),
                Expr::Path(ExprPath { path, .. }) if path.get_ident().is_some()
            )
        })
    }

    /// يتحقق من وجود ربط محلّي متغيّر `let mut <ident> = ...` داخل جسم الدالة.
    pub fn has_mut_local_binding(&self, ident: &str) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::Local(node) if pat_has_mut_binding(&node.pat, ident)
            )
        })
    }

    /// يتحقق من تفكيك نمط شريحة/مصفوفة متغيرة منفصلة على `&mut <target_ident>` أو `&mut <target_ident>[..]`
    /// أو `<target_ident>.as_mut_slice()`، أو عبر `let [ref mut a, ref mut b, ..] = <target_ident>;`.
    pub fn has_disjoint_mut_slice_pattern(&self, target_ident: &str, min_bindings: usize) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::Local(local) => local.init.as_ref().is_some_and(|init| {
                (expr_is_mut_slice_borrow_of(&init.expr, target_ident)
                    && pat_is_slice_with_named_bindings(&local.pat, min_bindings))
                    || (expr_is_plain_ident(&init.expr, target_ident)
                        && pat_is_slice_with_ref_mut_bindings(&local.pat, min_bindings))
            }),
            AstEvent::ExprLet(expr_let) => {
                (expr_is_mut_slice_borrow_of(&expr_let.expr, target_ident)
                    && pat_is_slice_with_named_bindings(&expr_let.pat, min_bindings))
                    || (expr_is_plain_ident(&expr_let.expr, target_ident)
                        && pat_is_slice_with_ref_mut_bindings(&expr_let.pat, min_bindings))
            }
            AstEvent::ExprMatch(expr_match) => {
                (expr_is_mut_slice_borrow_of(&expr_match.expr, target_ident)
                    && expr_match
                        .arms
                        .iter()
                        .any(|arm| pat_is_slice_with_named_bindings(&arm.pat, min_bindings)))
                    || (expr_is_plain_ident(&expr_match.expr, target_ident)
                        && expr_match
                            .arms
                            .iter()
                            .any(|arm| pat_is_slice_with_ref_mut_bindings(&arm.pat, min_bindings)))
            }
            _ => false,
        })
    }

    /// يتحقق من وجود استدعاء حقيقي لأحد أساليب تقسيم الشرائح المتغيرة في `split_apis`
    /// دون التخلص من ناتجه عبر `let _ = ...;` أو `let (_, _) = ...;` أو جملة مهملة بلا ربط.
    pub fn has_non_wildcard_slice_split(&self, split_apis: &[&str]) -> bool {
        block_has_non_wildcard_slice_split(self.block, split_apis)
    }

    /// يتحقق من وجود سلسلة نصية حرفية تساوي `expected` بالضبط داخل جسم الدالة.
    pub fn has_string_literal(&self, expected: &str) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::LitStr(node) => node.value() == expected,
            AstEvent::Macro(node) => tokens_contain_lit_str(node, expected),
            _ => false,
        })
    }

    /// يتحقق من وجود استدعاء ماكرو باسم `macro_name` (مثل `assert_eq` أو `matches`).
    pub fn contains_macro_call(&self, macro_name: &str) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::Macro(node)
                    if node.path.segments.last().is_some_and(|seg| seg.ident == macro_name)
            )
        })
    }

    /// يتحقق من وجود استدعاء ماكرو قابل للوصول باسم `macro_name` (بعد تشذيب الفروع الميتة ساكنًا).
    pub fn contains_reachable_macro_call(&self, macro_name: &str) -> bool {
        walk_reachable_block(self.block, 0, |ev, _| {
            if matches!(
                ev,
                ReachableEvent::Macro(node)
                    if node.path.segments.last().is_some_and(|seg| seg.ident == macro_name)
            ) {
                WalkAction::Break
            } else {
                WalkAction::Continue
            }
        })
    }

    /// يتحقق من وجود كتلة `unsafe { ... }` قابلة للوصول داخل جسم الدالة (بعد تشذيب الفروع الميتة ساكنًا).
    pub fn has_reachable_unsafe_block(&self) -> bool {
        walk_reachable_block(self.block, 0, |ev, _| {
            if matches!(ev, ReachableEvent::Expr(Expr::Unsafe(_))) {
                WalkAction::Break
            } else {
                WalkAction::Continue
            }
        })
    }

    /// يتحقق من وجود أي حلقة (`for` أو `while` أو `loop`) داخل جسم الدالة.
    pub fn has_loop(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprForLoop | AstEvent::ExprWhile | AstEvent::ExprLoop
            )
        })
    }

    /// يتحقق من وجود أي تفرّع شرطي (`if` أو `match` أو `let ... else`) داخل جسم الدالة.
    pub fn has_branch(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprIf(_) | AstEvent::ExprMatch(_) | AstEvent::LocalDiverge
            )
        })
    }

    /// يتحقق من أن أي تفرّع داخل جسم الدالة يقتصر على حراس شرطيّين مُتباعدين (diverging preconditions)
    /// مثل `if addr.is_null() { panic!(...); }` أو `let Some(x) = ... else { return ...; }`
    /// دون إخفاء استدعاء `callee` داخل فرع شرطي أو حلقة.
    pub fn has_only_diverging_preconditions(&self, callee: &str) -> bool {
        if self.has_loop() {
            return false;
        }
        block_has_only_diverging_preconditions(self.block, callee)
    }

    /// نسخة واعية بالأسماء المستعارة (`use ... as`) من [`Self::has_only_diverging_preconditions`].
    pub fn has_only_diverging_preconditions_in_source(
        &self,
        source: &ParsedSource,
        callee: &str,
    ) -> bool {
        if self.has_loop() {
            return false;
        }
        block_has_only_diverging_preconditions_in_source(self.block, Some(source), callee)
    }

    /// يتحقق وفق قائمة سماح صارمة من أن جسم الدالة يقتصر على حسابات أعداد صحيحة بلا تفرّع.
    pub fn is_branchless_integer_select(&self) -> bool {
        is_branchless_select_block(self.block, None)
    }

    /// يتحقق وفق قائمة سماح صارمة مع الوعي بسياق الملف من أن جسم الدالة يقتصر على حسابات
    /// أعداد صحيحة بلا تفرّع، ويرفض تظليل `black_box` أو `hint` أو سمات العمليات البتّية.
    pub fn is_branchless_integer_select_in_source(&self, source: &ParsedSource) -> bool {
        is_branchless_select_block(self.block, Some(source))
    }

    /// يتحقق من وجود استدعاء `write_volatile` بقيمة صفرية على مسار غير مشروط داخل حلقة
    /// مرتبطة بالمخزن `buf_param` وتستقبل مؤشرًا مشتقًا منه.
    pub fn has_volatile_zeroize_in_loop(&self, buf_param: &str) -> bool {
        block_has_unconditional_volatile_zeroize_in_loop(self.block, buf_param)
    }

    /// يتحقق مما إذا كان جسم الدالة ينفّذ كتابة غير متطايرة إلى المخزن `buf_param`.
    pub fn has_non_volatile_write_to_buf(&self, buf_param: &str) -> bool {
        block_has_non_volatile_write_to_buf(self.block, buf_param)
    }

    /// نسخة واعية بفهرس الماكروهات (`MacroIndex`) من [`Self::has_non_volatile_write_to_buf`].
    pub fn has_non_volatile_write_to_buf_in_source(
        &self,
        source: &ParsedSource,
        buf_param: &str,
    ) -> bool {
        block_has_non_volatile_write_to_buf_in_source(Some(source), self.block, buf_param)
    }

    /// يتحقق من وجود استدعاء قابل للوصول لـ `compiler_fence(Ordering::SeqCst)` داخل جسم الدالة
    /// (بعد تشذيب الفروع الميتة ساكنًا مثل `if false`).
    pub fn has_compiler_fence_seq_cst(&self) -> bool {
        walk_reachable_block(self.block, 0, |ev, _| {
            let ReachableEvent::Expr(Expr::Call(call)) = ev else {
                return WalkAction::Continue;
            };
            let Expr::Path(ep) = unwrap_parens_and_groups(&call.func) else {
                return WalkAction::Continue;
            };
            if !ep
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "compiler_fence")
            {
                return WalkAction::Continue;
            }
            if call.args.len() != 1 {
                return WalkAction::Continue;
            }
            let Expr::Path(arg_ep) = unwrap_parens_and_groups(&call.args[0]) else {
                return WalkAction::Continue;
            };
            if arg_ep.qself.is_none()
                && (path_ends_with(&arg_ep.path, &["Ordering", "SeqCst"])
                    || path_ends_with(&arg_ep.path, &["SeqCst"]))
            {
                WalkAction::Break
            } else {
                WalkAction::Continue
            }
        })
    }

    /// يتحقق من أن جسم `Drop::drop` لا يستخدم `.fill(...)` أو `panicking()` وأنه يمرّر
    /// شريحة مشتقة من `self` إلى `zeroize_fn`.
    pub fn has_zeroize_drop_on_self(&self, zeroize_fn: &str) -> bool {
        !self.contains_call("fill")
            && !self.contains_call("panicking")
            && self.has_call_with_tainted_arg(&[zeroize_fn], &["self"], &[], &[])
    }

    /// يتحقق من وجود أي كتلة `unsafe { ... }` داخل جسم الدالة.
    pub fn has_unsafe_block(&self) -> bool {
        any_in_block(self.block, |ev| matches!(ev, AstEvent::ExprUnsafe(_)))
    }

    /// يتحقق من وجود استدعاء للدالة أو الأسلوب `callee` داخل كتلة `unsafe { ... }` صريحة.
    pub fn contains_call_in_unsafe_block(&self, callee: &str) -> bool {
        has_call_in_unsafe_block(self.block, callee)
    }

    /// يتحقق من وجود استدعاء للدالة أو الأسلوب `callee` (مع حلّ الأسماء المستعارة `use ... as` من `source`)
    /// داخل كتلة `unsafe { ... }` صريحة.
    pub fn contains_call_in_unsafe_block_in_source(
        &self,
        source: &ParsedSource,
        callee: &str,
    ) -> bool {
        has_call_in_unsafe_block_with_aliases(self.block, callee, Some(source.use_aliases()))
    }

    /// يتحقق من وجود استدعاء قابل للوصول للدالة أو الأسلوب `callee` خارج الفروع الميتة ساكنًا
    /// (مثل `if false` و`while false` و`for _ in 0..0` وما بعد `return`/`break`).
    pub fn contains_reachable_call(&self, callee: &str) -> bool {
        block_contains_reachable_call(self.block, callee, false)
    }

    /// يتحقق من وجود استدعاء قابل للوصول للدالة أو الأسلوب `callee` مع فحص دوال المساعدة
    /// المعرَّفة في نفس الملف (`source`) للتحقّق من استدعائها الفعلي لمعاملات الإغلاق.
    pub fn contains_reachable_call_in_source(&self, source: &ParsedSource, callee: &str) -> bool {
        block_contains_reachable_call_with_source(self.block, Some(source), callee, false)
    }

    /// يتحقق من وجود استدعاء قابل للوصول للدالة أو الأسلوب `callee` داخل حلقة نشطة
    /// وخارج الفروع الميتة ساكنًا (مثل `if false` و`while false` و`for _ in 0..0`).
    pub fn contains_reachable_call_in_loop(&self, callee: &str) -> bool {
        block_contains_reachable_call(self.block, callee, true)
    }

    /// يتحقق من وجود استدعاء قابل للوصول للدالة أو الأسلوب `callee` داخل حلقة نشطة
    /// مع حلّ الأسماء المستعارة (`use ... as`) ودوال المساعدة من `source`.
    pub fn contains_reachable_call_in_loop_in_source(
        &self,
        source: &ParsedSource,
        callee: &str,
    ) -> bool {
        block_contains_reachable_call_with_source(self.block, Some(source), callee, true)
    }

    /// يتحقق من وجود حلقة نشطة وقابلة للوصول تحتوي معًا على جميع الاستدعاءات المطلوبة في `callees`.
    pub fn contains_all_reachable_calls_in_same_loop(&self, callees: &[&str]) -> bool {
        block_contains_all_reachable_calls_in_same_loop(self.block, None, callees)
    }

    /// يتحقق من وجود حلقة نشطة وقابلة للوصول تحتوي معًا على جميع الاستدعاءات المطلوبة في `callees`
    /// مع حلّ الأسماء المستعارة (`use ... as`) ودوال المساعدة من `source`.
    pub fn contains_all_reachable_calls_in_same_loop_in_source(
        &self,
        source: &ParsedSource,
        callees: &[&str],
    ) -> bool {
        block_contains_all_reachable_calls_in_same_loop(self.block, Some(source), callees)
    }

    /// يتحقق من وجود خروج مبكر (`return` أو `break` أو `continue` أو `?`) داخل أي حلقة.
    pub fn has_loop_early_exit(&self) -> bool {
        has_loop_early_exit_in_block(self.block)
    }

    /// يتحقق من وجود تعبير `match` بذراع شاملة (`_`) أو ربط عام داخل جسم الدالة.
    pub fn has_wildcard_match_arm(&self) -> bool {
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::ExprMatch(node) if node.arms.iter().any(|arm| pat_is_wildcard(&arm.pat))),
        )
    }

    /// يتحقق من وجود تعبير `match` يفحص المعرّف `ident` داخل جسم الدالة.
    pub fn has_match_on_ident(&self, ident: &str) -> bool {
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::ExprMatch(node) if expr_contains_ident(&node.expr, ident)),
        )
    }

    /// يتحقق من وجود أي مقارنة قصيرة الدائرة على المعرّفات البذرية أو مصادر الأسرار
    /// أو المتغيّرات المحلية المربوطة/المُعاد تعيينها عبر النطاقات المتداخلة.
    pub fn has_short_circuit_on_tainted_bindings(
        &self,
        seed_idents: &[&str],
        source_calls: &[&str],
        source_fields: &[&str],
        safe_ct_calls: &[&str],
    ) -> bool {
        has_short_circuit_on_tainted_bindings(
            self.block,
            seed_idents,
            source_calls,
            source_fields,
            safe_ct_calls,
        )
    }

    /// نسخة واعية بفهرس الماكروهات (`MacroIndex`) من [`Self::has_short_circuit_on_tainted_bindings`].
    pub fn has_short_circuit_on_tainted_bindings_in_source(
        &self,
        source: &ParsedSource,
        seed_idents: &[&str],
        source_calls: &[&str],
        source_fields: &[&str],
        safe_ct_calls: &[&str],
    ) -> bool {
        crate::ast::taint::has_short_circuit_on_tainted_bindings_with_source(
            self.block,
            Some(source),
            seed_idents,
            source_calls,
            source_fields,
            safe_ct_calls,
        )
    }

    pub(crate) fn has_receiver_param(&self) -> bool {
        self.sig.is_some_and(|sig| {
            sig.inputs
                .iter()
                .any(|arg| matches!(arg, FnArg::Receiver(_)))
        })
    }

    /// يتحقق عبر المحلّل الموحّد من وجود أي مقارنة قصيرة الدائرة على معاملات الدالة المسماة
    /// (بما في ذلك `self`).
    pub fn has_short_circuit_on_params(&self, safe_ct_calls: &[&str]) -> bool {
        let mut params = self.param_names();
        if self.has_receiver_param() && !params.iter().any(|p| p == "self") {
            params.push("self".to_string());
        }
        let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
        self.has_short_circuit_on_tainted_bindings(&param_refs, &[], &[], safe_ct_calls)
    }

    /// يتحقق من وجود أي مقارنة قصيرة الدائرة على مصادر سرية أو متغيّرات مربوطة بها.
    pub fn has_short_circuit_on_secret_bindings(
        &self,
        source_calls: &[&str],
        source_fields: &[&str],
        safe_ct_calls: &[&str],
    ) -> bool {
        has_short_circuit_on_secret_bindings(self.block, source_calls, source_fields, safe_ct_calls)
    }

    /// يتحقق من تدفّق قيمة سرّية كوسيط أو مُستقبِل لاستدعاء إحدى الدوال في `target_calls`.
    pub fn has_call_with_secret_arg(
        &self,
        target_calls: &[&str],
        source_calls: &[&str],
        source_fields: &[&str],
    ) -> bool {
        block_has_call_with_secret_arg(self.block, target_calls, source_calls, source_fields)
    }

    /// يتحقق من تدفّق قيمة ملوَّثة كوسيط أو مُستقبِل لاستدعاء إحدى الدوال في `target_calls`.
    pub fn has_call_with_tainted_arg(
        &self,
        target_calls: &[&str],
        seed_idents: &[&str],
        source_calls: &[&str],
        source_fields: &[&str],
    ) -> bool {
        block_has_call_with_tainted_arg(
            self.block,
            target_calls,
            seed_idents,
            source_calls,
            source_fields,
        )
    }

    /// يتحقق من تدفّق أحد معاملات الدالة (بما في ذلك `self`) كوسيط أو مُستقبِل لاستدعاء في `target_calls`.
    pub fn has_call_with_tainted_param_arg(&self, target_calls: &[&str]) -> bool {
        let mut params = self.param_names();
        if self.has_receiver_param() && !params.iter().any(|p| p == "self") {
            params.push("self".to_string());
        }
        let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
        self.has_call_with_tainted_arg(target_calls, &param_refs, &[], &[])
    }

    /// يتحقق من وجود استدعاء واحد (حرّ أو أسلوب مؤشر) لإحدى الدوال في `target_calls` داخل كتلة
    /// `unsafe { ... }` فعلية بحيث يتلقّى وسائط متمايزة (بما فيها المُستقبِل في استدعاءات الأساليب)
    /// ملوّثة من كل مجموعة بذور مطلوبة في `required_seed_groups`.
    pub fn has_unsafe_call_with_all_tainted_args(
        &self,
        target_calls: &[&str],
        required_seed_groups: &[&[&str]],
    ) -> bool {
        block_has_unsafe_call_with_all_tainted_args(self.block, target_calls, required_seed_groups)
    }

    /// نسخة واعية بسياق الملف من [`Self::has_unsafe_call_with_all_tainted_args`] تفحص أيضًا
    /// الدوال المتداخلة والدوال المساعدة الشقيقة (`unsafe fn`) ضد الوصول غير المتطاير للمؤشرات.
    pub fn has_unsafe_call_with_all_tainted_args_in_source(
        &self,
        source: &ParsedSource,
        target_calls: &[&str],
        required_seed_groups: &[&[&str]],
    ) -> bool {
        block_has_unsafe_call_with_all_tainted_args_in_source_with_sig(
            self.block,
            self.sig,
            Some(source),
            target_calls,
            required_seed_groups,
        )
    }

    /// يتحقق من وجود معامل بتّي ثنائي أو استدعاء دالة السمة المكافئة.
    pub fn has_bitwise_op_or_trait_fn(&self, op: &str) -> bool {
        if self.has_bitwise_op(op) {
            return true;
        }
        let trait_methods: &[&str] = match op {
            "|" | "|=" => &["bitor", "bitor_assign"],
            "^" | "^=" => &["bitxor", "bitxor_assign"],
            "&" | "&=" => &["bitand", "bitand_assign"],
            "<<" | "<<=" => &["shl", "shl_assign"],
            ">>" | ">>=" => &["shr", "shr_assign"],
            _ => return false,
        };
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprMethodCall(mc) => trait_methods.iter().any(|&m| mc.method == m),
            AstEvent::Path(path) => path
                .segments
                .last()
                .is_some_and(|seg| trait_methods.iter().any(|&m| seg.ident == m)),
            _ => false,
        })
    }

    /// يتحقق من وجود معامل بتّي ثنائي (`^`, `|`, `&`, `<<`, `>>`, `^=`, `|=`, `&=`).
    pub fn has_bitwise_op(&self, op: &str) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprBinary(node) = ev else {
                return false;
            };
            matches!(
                (op, &node.op),
                ("^", BinOp::BitXor(_))
                    | ("|", BinOp::BitOr(_))
                    | ("&", BinOp::BitAnd(_))
                    | ("<<", BinOp::Shl(_))
                    | (">>", BinOp::Shr(_))
                    | ("^=", BinOp::BitXorAssign(_))
                    | ("|=", BinOp::BitOrAssign(_))
                    | ("&=", BinOp::BitAndAssign(_))
            )
        })
    }

    /// يتحقق من وجود فهرسة مباشرة غير مقنَّعة `slice_ident[index_ident]`.
    pub fn has_direct_index(&self, slice_ident: &str, index_ident: &str) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprIndex(node)
                    if expr_is_plain_ident(&node.expr, slice_ident)
                        && expr_is_plain_ident(&node.index, index_ident)
            )
        })
    }

    /// يتحقق من وجود استدعاء لمسار يمرّر المعرّف `arg_ident` ضمن وسائطه.
    pub fn has_call_with_arg_ident(&self, path_segments: &[&str], arg_ident: &str) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprCall(node) = ev else {
                return false;
            };
            if let Expr::Path(ep) = node.func.as_ref()
                && path_ends_with(&ep.path, path_segments)
            {
                return node
                    .args
                    .iter()
                    .any(|arg| expr_contains_ident(arg, arg_ident));
            }
            false
        })
    }

    /// يتحقق من وجود تعبير `&raw mut ...` (ميزة Rust 2024).
    pub fn has_raw_ref_mut(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprRawAddr(node)
                    if matches!(node.mutability, syn::PointerMutability::Mut(_))
            )
        })
    }

    /// يتحقق من وجود تعبير `&raw const ...` (ميزة Rust 2024).
    pub fn has_raw_ref_const(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprRawAddr(node)
                    if matches!(node.mutability, syn::PointerMutability::Const(_))
            )
        })
    }

    /// يتحقق من وجود استدعاء لمسار أو أسلوب `callee` بوسائط مطابقة بالضبط لأسماء المعرّفات `arg_idents`.
    pub fn has_call_with_exact_ident_args(&self, callee: &str, arg_idents: &[&str]) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprCall(node) => {
                matches!(
                    node.func.as_ref(),
                    Expr::Path(ep) if ep.path.segments.last().is_some_and(|seg| seg.ident == callee)
                ) && node.args.len() == arg_idents.len()
                    && node
                        .args
                        .iter()
                        .zip(arg_idents.iter())
                        .all(|(arg, expected)| expr_is_plain_ident(arg, expected))
            }
            AstEvent::ExprMethodCall(node) => {
                node.method == callee
                    && node.args.len() == arg_idents.len()
                    && node
                        .args
                        .iter()
                        .zip(arg_idents.iter())
                        .all(|(arg, expected)| expr_is_plain_ident(arg, expected))
            }
            _ => false,
        })
    }
}
