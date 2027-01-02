//! تدقيق البنى الحاملة للأسرار وتصدير السمات المختومة المستخرج من `verifier_audit.rs`.

use std::collections::HashMap;

use syn::Attribute;

use super::drop_audit::DropScrubAudit;
use super::{
    BORROWED_SECRET_FORBIDDEN_DERIVES, FORBIDDEN_SECRET_DERIVES, VerifierAuditFinding,
    VerifierAuditKind,
};
use ex_ast_core::ast::{
    FilteredAstView, attrs_may_have_derive_with_aliases, ident_matches_with_aliases,
};
use ex_ast_core::shared::path_is_ident_raw;

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RawSecretKind {
    pub(super) has_owned: bool,
    pub(super) has_borrowed: bool,
    pub(super) has_move_only_owned: bool,
    pub(super) has_copy_owned: bool,
}

impl RawSecretKind {
    pub(super) const fn is_guarded(self) -> bool {
        self.has_owned || self.has_borrowed
    }
    pub(super) const fn record(&mut self, under_ref: bool, move_only_heap: bool) {
        self.has_borrowed |= under_ref;
        if !under_ref {
            self.has_owned = true;
            if move_only_heap {
                self.has_move_only_owned = true;
            } else {
                self.has_copy_owned = true;
            }
        }
    }
}

pub(super) const FIELD_SECRET: u8 = 1 << 0;
pub(super) const FIELD_UNWRAPPED_OWNED: u8 = 1 << 1;
pub(super) const FIELD_OPTION: u8 = 1 << 2;
pub(super) const FIELD_MOVE_ONLY_HEAP: u8 = 1 << 3;

#[derive(Clone, Debug, Default)]
pub(super) struct GuardedStructInfo {
    pub(super) secret_kind: RawSecretKind,
    /// هل يحتوي النوع مباشرةً على حقل سري خام مملوك غير مغلَّف بنوع محجوب من `secret-primitives`.
    pub(super) has_unwrapped_owned_secret: bool,
    /// أسماء الحقول السرية الخام أو فهارسها النصية لبنى الصفوف (`"0"`, `"1"`) مع أعلامها.
    pub(super) secret_fields: HashMap<String, u8>,
}

const VARIANT_FIELD_STACK_CAP: usize = 128;

const SMALL_TUPLE_INDICES: [&str; 16] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15",
];

/// ينسّق مفتاح `"{variant}::{bare}"` داخل مخزن مكدس `[u8; 128]` دون تخصيص كومة
/// (مع تراجع آمن إلى `String` فقط عند تجاوز الطول 128 بايت).
pub(super) fn with_variant_field_key<R>(variant: &str, bare: &str, f: impl FnOnce(&str) -> R) -> R {
    if let Some(total) = variant
        .len()
        .checked_add(2)
        .and_then(|n| n.checked_add(bare.len()))
        && total <= VARIANT_FIELD_STACK_CAP
    {
        let mut buf = [0u8; VARIANT_FIELD_STACK_CAP];
        let v_len = variant.len();
        let sep_end = v_len + 2;
        if let Some(dst) = buf.get_mut(..v_len) {
            dst.copy_from_slice(variant.as_bytes());
        }
        if let Some(dst) = buf.get_mut(v_len..sep_end) {
            dst.copy_from_slice(b"::");
        }
        if let Some(dst) = buf.get_mut(sep_end..total) {
            dst.copy_from_slice(bare.as_bytes());
        }
        if let Some(slice) = buf.get(..total)
            && let Ok(key) = std::str::from_utf8(slice)
        {
            return f(key);
        }
    }
    let owned = format!("{variant}::{bare}");
    f(&owned)
}

/// يحوّل فهرس حقل صف (`usize`) إلى `&str` دون تخصيص كومة عبر جدول ثابت للأعداد `0..=15`
/// ومخزن مكدس `[u8; 20]` للفهارس الأكبر.
pub(super) fn with_tuple_index_key<R>(index: usize, f: impl FnOnce(&str) -> R) -> R {
    if let Some(&static_key) = SMALL_TUPLE_INDICES.get(index) {
        return f(static_key);
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    let mut rem = index;
    while rem > 0 {
        let Some(next_pos) = pos.checked_sub(1) else {
            break;
        };
        pos = next_pos;
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0' + (rem % 10) as u8;
        }
        rem /= 10;
    }
    if let Some(slice) = buf.get(pos..)
        && let Ok(key) = std::str::from_utf8(slice)
    {
        return f(key);
    }
    let owned = index.to_string();
    f(&owned)
}

impl GuardedStructInfo {
    pub(super) fn mark_field(&mut self, key: String, flags: u8) -> bool {
        let entry = self.secret_fields.entry(key).or_insert(0);
        let prev = *entry;
        *entry |= flags;
        *entry != prev
    }

    pub(super) fn unwrapped_owned_fields(&self) -> impl Iterator<Item = &str> {
        self.secret_fields
            .iter()
            .filter_map(|(k, &f)| (f & FIELD_UNWRAPPED_OWNED != 0).then_some(k.as_str()))
    }

    pub(super) fn has_secret_pat_field(&self, path: &syn::Path, bare_key: &str) -> bool {
        if let Some(last) = path.segments.last()
            && ex_ast_core::shared::with_stripped_ident(&last.ident, |variant| {
                with_variant_field_key(variant, bare_key, |key| {
                    self.secret_fields.contains_key(key)
                })
            })
        {
            return true;
        }
        self.secret_fields.contains_key(bare_key)
    }
}

pub(super) fn audit_guarded_item(
    view: &FilteredAstView<'_>,
    name: &str,
    line: usize,
    attrs: &[Attribute],
    guarded_structs: &HashMap<String, GuardedStructInfo>,
    drop_audit: &DropScrubAudit,
    findings: &mut Vec<VerifierAuditFinding>,
) {
    let Some(info) = guarded_structs.get(name) else {
        return;
    };
    let check_derives = if info.secret_kind.has_owned {
        FORBIDDEN_SECRET_DERIVES
    } else if info.secret_kind.has_borrowed {
        BORROWED_SECRET_FORBIDDEN_DERIVES
    } else {
        &[]
    };
    let mut forbidden: Vec<String> = check_derives
        .iter()
        .filter(|&&tr| attrs_may_have_derive_with_aliases(attrs, tr, view.use_aliases()))
        .map(|&tr| tr.to_owned())
        .collect();

    if !forbidden.is_empty() {
        forbidden.sort();
        forbidden.dedup();
        let detail = format!(
            "النوع الحامل للأسرار `{name}` يشتق سمات محظورة ({}) مع حقل سري خام غير مغلَّف بنوع محجوب من `secret-primitives`.",
            forbidden.join(", ")
        );
        findings.push(VerifierAuditFinding {
            kind: VerifierAuditKind::ForbiddenSecretDerive,
            line,
            item_name: name.to_owned(),
            detail,
            forbidden_derives: forbidden,
        });
    }

    if info.has_unwrapped_owned_secret
        && !drop_audit.scrubbed.contains(name)
        && !attrs_have_prod_derive(attrs, "ZeroizeOnDrop", view.use_aliases())
    {
        let detail = if let Some(missing) = drop_audit.unscrubbed_by_type.get(name) {
            format!(
                "النوع الحامل للأسرار `{name}` ينفّذ `Drop` دون تصفير مقاوم لـ DSE للحقل/الحقول ({})؛ استخدم `zeroize()` أو `zeroize_slice()` أو `volatile_zeroize()` أو `write_volatile` مع `compiler_fence` دون شروط.",
                missing.join(", ")
            )
        } else {
            format!(
                "النوع الحامل للأسرار `{name}` يخزّن حقل سرّ مملوكًا خامًا دون `Drop` أو `ZeroizeOnDrop`؛ غلّف الحقل بنوع من `secret-primitives` أو نفّذ تصفير الذاكرة عند الإسقاط."
            )
        };
        findings.push(VerifierAuditFinding {
            kind: VerifierAuditKind::MissingSecretDropScrubbing,
            line,
            item_name: name.to_owned(),
            forbidden_derives: Vec::new(),
            detail,
        });
    }
}

fn attrs_have_prod_derive(
    attrs: &[Attribute],
    target: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    attrs.iter().any(|attr| {
        let mut hit = false;
        if path_is_ident_raw(attr.path(), "derive") {
            let _ = attr.parse_nested_meta(|n| {
                hit |= n
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| ident_matches_with_aliases(&s.ident, target, aliases));
                Ok(())
            });
        }
        hit
    })
}
