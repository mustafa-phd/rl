//! نقاط الدخول لتحليل المقارنات قصيرة الدائرة المستخرجة من `short_circuit_policy.rs`.

use syn::Block;

use super::super::super::ParsedSource;
use super::super::super::walker::ScopeStack;
use super::super::const_eval::ConstBoolScope;
use super::super::expr_taint::{TaintKind, TaintScope};
use super::super::short_circuit::TaintAnalyzer;
use super::super::walker::{ScopedExprPolicy, WalkEnv};

fn run_short_circuit_taint_analysis(
    block: &Block,
    file_source: Option<&ParsedSource>,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
    prune_dead_branches: bool,
) -> bool {
    let mut secret_locals: TaintScope = ScopeStack::new();
    for &ident in seed_idents {
        secret_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let mut short_circuit_fns: ScopeStack<bool> = ScopeStack::new();
    let mut analyzer = TaintAnalyzer::new(
        seed_idents,
        source_calls,
        source_fields,
        safe_ct_calls,
        file_source,
        block,
    );
    analyzer.prune_dead_branches = prune_dead_branches;
    let mut const_bools = ConstBoolScope::for_block(block);
    let mut env = WalkEnv {
        taint: &mut secret_locals,
        aux: &mut short_circuit_fns,
        const_bools: &mut const_bools,
        loop_depth: 0,
    };
    analyzer.walk_block(&mut env, block)
}

pub fn has_short_circuit_on_tainted_bindings_with_source(
    block: &Block,
    file_source: Option<&ParsedSource>,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    run_short_circuit_taint_analysis(
        block,
        file_source,
        seed_idents,
        source_calls,
        source_fields,
        safe_ct_calls,
        false,
    )
}

pub fn has_reachable_short_circuit_on_tainted_bindings_with_source(
    block: &Block,
    file_source: Option<&ParsedSource>,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    run_short_circuit_taint_analysis(
        block,
        file_source,
        seed_idents,
        source_calls,
        source_fields,
        safe_ct_calls,
        true,
    )
}

pub(in crate::ast) fn has_short_circuit_on_tainted_bindings(
    block: &Block,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    has_short_circuit_on_tainted_bindings_with_source(
        block,
        None,
        seed_idents,
        source_calls,
        source_fields,
        safe_ct_calls,
    )
}

pub(in crate::ast) fn has_short_circuit_on_secret_bindings(
    block: &Block,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    has_short_circuit_on_tainted_bindings(block, &[], source_calls, source_fields, safe_ct_calls)
}
