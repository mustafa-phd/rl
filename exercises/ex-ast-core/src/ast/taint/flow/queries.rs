//! استعلامات تدفق الوسائط الملوّثة المستخرجة من `ast/taint/flow.rs`.

use std::collections::HashMap;

use syn::Block;

use super::super::super::ParsedSource;
use super::super::super::walker::ScopeStack;
use super::super::const_eval::{
    ConstBoolScope, block_has_non_volatile_ptr_access_in_unsafe_with_sig,
};
use super::super::expr_taint::{TaintKind, TaintScope};
use super::super::walker::{ScopedExprPolicy, WalkEnv};
use super::SecretArgFlowAnalyzer;

pub(in crate::ast) fn block_has_call_with_tainted_arg_with_len(
    block: &Block,
    target_calls: &[&str],
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    preserve_len_taint: bool,
) -> bool {
    let mut secret_locals: TaintScope = ScopeStack::new();
    let mut len_locals: ScopeStack<bool> = ScopeStack::new();
    for &ident in seed_idents {
        secret_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let mut analyzer = SecretArgFlowAnalyzer {
        target_calls,
        source_calls,
        source_fields,
        require_loop: false,
        require_buf_bound_loop: false,
        first_arg_or_receiver_only: false,
        require_unsafe: false,
        strict_pointer_provenance: false,
        preserve_len_taint,
        seed_idents: &[],
        file_source: None,
        use_aliases: None,
        unsafe_depth: 0,
        matched_call_slots: None,
    };
    let mut const_bools = ConstBoolScope::for_block(block);
    let mut env = WalkEnv {
        taint: &mut secret_locals,
        aux: &mut len_locals,
        const_bools: &mut const_bools,
        loop_depth: 0,
    };
    analyzer.walk_block(&mut env, block)
}

pub(in crate::ast) fn block_has_call_with_secret_arg(
    block: &Block,
    target_calls: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    block_has_call_with_tainted_arg_with_len(
        block,
        target_calls,
        &[],
        source_calls,
        source_fields,
        false,
    )
}

fn has_distinct_slot_assignment(
    group_slots: &[Vec<usize>],
    group_idx: usize,
    used_slots: &mut Vec<usize>,
) -> bool {
    if group_idx == group_slots.len() {
        return true;
    }
    for &slot in &group_slots[group_idx] {
        if !used_slots.contains(&slot) {
            used_slots.push(slot);
            if has_distinct_slot_assignment(group_slots, group_idx + 1, used_slots) {
                return true;
            }
            used_slots.pop();
        }
    }
    false
}

/// يتحقق من وجود استدعاء واحد (حرّ أو أسلوب مؤشر) لإحدى الدوال في `target_calls`
/// داخل كتلة `unsafe { ... }` فعلية بحيث يتلقّى وسائط متمايزة (بما فيها المُستقبِل
/// في استدعاءات الأساليب) ملوّثة من كل مجموعة بذور مطلوبة في `required_seed_groups`،
/// مع رفض أي فك مرجعية خام `*ptr` داخل `unsafe` ومنع تسريب تلوّث المؤشّر عبر `&local`/`&mut local`.
pub(in crate::ast) fn block_has_unsafe_call_with_all_tainted_args(
    block: &Block,
    target_calls: &[&str],
    required_seed_groups: &[&[&str]],
) -> bool {
    block_has_unsafe_call_with_all_tainted_args_in_source(
        block,
        None,
        target_calls,
        required_seed_groups,
    )
}

pub(in crate::ast) fn block_has_unsafe_call_with_all_tainted_args_in_source(
    block: &Block,
    file_source: Option<&ParsedSource>,
    target_calls: &[&str],
    required_seed_groups: &[&[&str]],
) -> bool {
    block_has_unsafe_call_with_all_tainted_args_in_source_with_sig(
        block,
        None,
        file_source,
        target_calls,
        required_seed_groups,
    )
}

pub(in crate::ast) fn block_has_unsafe_call_with_all_tainted_args_in_source_with_sig(
    block: &Block,
    sig: Option<&syn::Signature>,
    file_source: Option<&ParsedSource>,
    target_calls: &[&str],
    required_seed_groups: &[&[&str]],
) -> bool {
    if required_seed_groups.is_empty() || required_seed_groups.iter().any(|g| g.is_empty()) {
        return false;
    }
    if block_has_non_volatile_ptr_access_in_unsafe_with_sig(block, false, sig, file_source) {
        return false;
    }

    let mut candidates: HashMap<usize, Vec<Vec<usize>>> = HashMap::new();
    for (group_idx, &seeds) in required_seed_groups.iter().enumerate() {
        let mut secret_locals: TaintScope = ScopeStack::new();
        let mut len_locals: ScopeStack<bool> = ScopeStack::new();
        for &ident in seeds {
            secret_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
        }
        let mut analyzer = SecretArgFlowAnalyzer {
            target_calls,
            source_calls: &[],
            source_fields: &[],
            require_loop: false,
            require_buf_bound_loop: false,
            first_arg_or_receiver_only: group_idx == 0,
            require_unsafe: true,
            strict_pointer_provenance: group_idx == 0,
            preserve_len_taint: false,
            seed_idents: seeds,
            file_source,
            use_aliases: file_source.map(ParsedSource::use_aliases),
            unsafe_depth: 0,
            matched_call_slots: Some(HashMap::new()),
        };
        let mut const_bools = ConstBoolScope::for_block(block);
        let mut env = WalkEnv {
            taint: &mut secret_locals,
            aux: &mut len_locals,
            const_bools: &mut const_bools,
            loop_depth: 0,
        };
        let _ = analyzer.walk_block(&mut env, block);
        let mut group_hits = analyzer.matched_call_slots.unwrap_or_default();
        if group_idx == 0 {
            for (call_ptr, slots) in group_hits {
                candidates.insert(call_ptr, vec![slots]);
            }
        } else {
            candidates.retain(|call_ptr, all_slots| {
                if let Some(slots) = group_hits.remove(call_ptr) {
                    all_slots.push(slots);
                    true
                } else {
                    false
                }
            });
        }
        if candidates.is_empty() {
            return false;
        }
    }

    let mut used_slots = Vec::with_capacity(required_seed_groups.len());
    candidates.values().any(|group_slots| {
        used_slots.clear();
        has_distinct_slot_assignment(group_slots, 0, &mut used_slots)
    })
}
