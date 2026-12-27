//! نقاط الدخول العامة لفحص الكتابات غير المتطايرة على المتغيّرات والذاكرة الحسّاسة.

use super::*;

fn run_non_volatile_write_check(
    file_source: Option<&ParsedSource>,
    block: &Block,
    param_seeds: &[&str],
    local_seeds: &[&str],
    ignored_fields: &[&str],
    zero_only: bool,
) -> bool {
    let mut buf_locals: TaintScope = ScopeStack::new();
    let mut aux: ScopeStack<bool> = ScopeStack::new();
    let mut const_bools = ConstBoolScope::for_block(block);
    for &ident in param_seeds {
        buf_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let mut policy = NonVolatileWritePolicy {
        iter_consumed: false,
        zero_only,
        local_seeds,
        ignored_fields,
        file_source,
        depth: 0,
    };
    let mut env = WalkEnv {
        taint: &mut buf_locals,
        aux: &mut aux,
        const_bools: &mut const_bools,
        loop_depth: 0,
    };
    policy.walk_block(&mut env, block)
}

/// يتحقق من وجود كتابة غير متطايرة (تصفير عادي أو إسناد أو `write_bytes` أو حلقة مكرّر مستهلَكة)
/// على أي من المتغيّرات البذرية في `seed_idents`.
pub fn block_has_non_volatile_write_to_locals(block: &Block, seed_idents: &[&str]) -> bool {
    run_non_volatile_write_check(None, block, seed_idents, seed_idents, &[], false)
}

/// نسخة واعية بفهرس الماكروهات `MacroIndex` من [`block_has_non_volatile_write_to_locals`].
pub fn block_has_non_volatile_write_to_locals_in_source(
    parsed: &ParsedSource,
    block: &Block,
    seed_idents: &[&str],
) -> bool {
    run_non_volatile_write_check(Some(parsed), block, seed_idents, seed_idents, &[], false)
}

/// نسخة تتجاهل الإسناد المباشر إلى حقول قياسية محدّدة (مثل `self.len = 0`) دون تجاهل كتابات المصفوفات أو الشرائح.
pub fn block_has_non_volatile_write_to_locals_in_source_ignoring_fields(
    parsed: &ParsedSource,
    block: &Block,
    seed_idents: &[&str],
    ignored_fields: &[&str],
) -> bool {
    run_non_volatile_write_check(
        Some(parsed),
        block,
        seed_idents,
        seed_idents,
        ignored_fields,
        false,
    )
}

/// يتحقق من وجود كتابة تصفير غير متطايرة على أي من المتغيّرات البذرية في `seed_idents`.
pub fn block_has_non_volatile_zero_write_to_locals(block: &Block, seed_idents: &[&str]) -> bool {
    run_non_volatile_write_check(None, block, seed_idents, seed_idents, &[], true)
}

/// نسخة واعية بفهرس الماكروهات `MacroIndex` من [`block_has_non_volatile_zero_write_to_locals`].
pub fn block_has_non_volatile_zero_write_to_locals_in_source(
    parsed: &ParsedSource,
    block: &Block,
    seed_idents: &[&str],
) -> bool {
    run_non_volatile_write_check(Some(parsed), block, seed_idents, seed_idents, &[], true)
}

/// نسخة تتجاهل الإسناد المباشر إلى حقول قياسية محدّدة (مثل `self.len = 0`).
pub fn block_has_non_volatile_zero_write_to_locals_in_source_ignoring_fields(
    parsed: &ParsedSource,
    block: &Block,
    seed_idents: &[&str],
    ignored_fields: &[&str],
) -> bool {
    run_non_volatile_write_check(
        Some(parsed),
        block,
        seed_idents,
        seed_idents,
        ignored_fields,
        true,
    )
}

pub(in crate::ast) fn block_has_non_volatile_write_to_buf(block: &Block, buf_param: &str) -> bool {
    block_has_non_volatile_write_to_buf_in_source(None, block, buf_param)
}

pub(in crate::ast) fn block_has_non_volatile_write_to_buf_in_source(
    file_source: Option<&ParsedSource>,
    block: &Block,
    buf_param: &str,
) -> bool {
    run_non_volatile_write_check(file_source, block, &[buf_param], &[], &[], false)
}
