//! تنسيق مخرجات JSON الحتمية لـ `symbol_index` داخل `ex_guard_audit`.

use std::fmt::Write as _;

use crate::SymbolIndex;
use crate::json_mini::push_json_str;

use super::push_str_array;

fn push_line_range(out: &mut String, start_line: usize, end_line: usize) {
    let _ = write!(out, ",\"start_line\":{start_line},\"end_line\":{end_line}");
}

fn push_bool(out: &mut String, val: bool) {
    out.push_str(if val { "true" } else { "false" });
}

fn push_bool_field(out: &mut String, key: &str, val: bool, compact: bool) {
    if compact && !val {
        return;
    }
    out.push_str(",\"");
    out.push_str(key);
    out.push_str("\":");
    push_bool(out, val);
}

fn push_opt_str_field(out: &mut String, key: &str, val: Option<&str>, compact: bool) {
    if compact && val.is_none() {
        return;
    }
    out.push_str(",\"");
    out.push_str(key);
    out.push_str("\":");
    push_opt_str(out, val);
}

fn push_str_array_field<S: AsRef<str>>(out: &mut String, key: &str, items: &[S], compact: bool) {
    if compact && items.is_empty() {
        return;
    }
    out.push_str(",\"");
    out.push_str(key);
    out.push_str("\":");
    push_str_array(out, items);
}

fn push_str_field_default(
    out: &mut String,
    key: &str,
    val: &str,
    default_val: &str,
    compact: bool,
) {
    if compact && val == default_val {
        return;
    }
    out.push_str(",\"");
    out.push_str(key);
    out.push_str("\":");
    push_json_str(out, val);
}

fn push_opt_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

pub(super) fn push_symbol_index_json(out: &mut String, sym: &SymbolIndex, compact: bool) {
    out.push_str(",\"symbol_index\":{\"parse_ok\":");
    push_bool(out, sym.parse_ok);

    let ca = &sym.crate_attrs;
    let ca_non_empty = ca.forbid_unsafe_code
        || !ca.cfg_attr_forbid_unsafe_code.is_empty()
        || ca.no_std
        || ca.cfg_attr_no_std
        || !ca.forbid.is_empty()
        || !ca.deny.is_empty()
        || !ca.allow.is_empty();
    if !compact || ca_non_empty {
        out.push_str(",\"crate_attrs\":{\"forbid_unsafe_code\":");
        push_bool(out, ca.forbid_unsafe_code);
        push_str_array_field(
            out,
            "cfg_attr_forbid_unsafe_code",
            &ca.cfg_attr_forbid_unsafe_code,
            compact,
        );
        push_bool_field(out, "no_std", ca.no_std, compact);
        push_bool_field(out, "cfg_attr_no_std", ca.cfg_attr_no_std, compact);
        push_str_array_field(out, "forbid", &ca.forbid, compact);
        push_str_array_field(out, "deny", &ca.deny, compact);
        push_str_array_field(out, "allow", &ca.allow, compact);
        out.push('}');
    }

    push_functions_json(out, sym, compact);
    push_structs_json(out, sym, compact);
    push_enums_traits_impls_json(out, sym, compact);
    push_aliases_consts_mods_uses_macros_json(out, sym, compact);
    out.push('}');
}

fn push_functions_json(out: &mut String, sym: &SymbolIndex, compact: bool) {
    if compact && sym.functions.is_empty() {
        return;
    }
    out.push_str(",\"functions\":[");
    for (i, f) in sym.functions.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(out, &f.name);
        push_str_field_default(out, "kind", f.kind, "free", compact);
        push_opt_str_field(out, "owner", f.owner.as_deref(), compact);
        push_bool_field(out, "in_trait_impl", f.in_trait_impl, compact);
        push_str_field_default(out, "visibility", &f.visibility, "private", compact);
        push_line_range(out, f.start_line, f.end_line);
        push_bool_field(out, "is_unsafe", f.is_unsafe, compact);
        push_bool_field(out, "is_async", f.is_async, compact);
        push_bool_field(out, "is_const", f.is_const, compact);
        push_bool_field(out, "is_extern", f.is_extern, compact);
        push_opt_str_field(out, "abi", f.abi.as_deref(), compact);
        push_bool_field(out, "has_body", f.has_body, compact);
        push_bool_field(out, "is_empty_body", f.is_empty_body, compact);
        push_bool_field(
            out,
            "has_todo_or_unimplemented",
            f.has_todo_or_unimplemented,
            compact,
        );
        push_bool_field(out, "is_stub_body", f.is_stub_body, compact);
        push_bool_field(out, "has_hrtb", f.has_hrtb, compact);
        push_str_array_field(out, "generics", &f.generics, compact);
        push_str_array_field(out, "param_types", &f.param_types, compact);
        push_opt_str_field(out, "return_type", f.return_type.as_deref(), compact);
        push_bool_field(out, "is_test", f.is_test, compact);
        push_bool_field(out, "is_proc_macro", f.is_proc_macro, compact);
        push_bool_field(out, "is_deprecated", f.is_deprecated, compact);
        push_bool_field(out, "has_target_feature", f.has_target_feature, compact);
        push_bool_field(
            out,
            "has_deny_improper_ctypes",
            f.has_deny_improper_ctypes,
            compact,
        );
        push_bool_field(out, "in_cfg_test", f.in_cfg_test, compact);
        push_bool_field(out, "in_fn_body", f.in_fn_body, compact);
        push_bool_field(
            out,
            "is_infallible_result_main",
            f.is_infallible_result_main,
            compact,
        );
        out.push('}');
    }
    out.push(']');
}

fn push_structs_json(out: &mut String, sym: &SymbolIndex, compact: bool) {
    if compact && sym.structs.is_empty() {
        return;
    }
    out.push_str(",\"structs\":[");
    for (i, st) in sym.structs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(out, &st.name);
        push_str_field_default(out, "visibility", &st.visibility, "private", compact);
        push_line_range(out, st.start_line, st.end_line);
        push_str_field_default(out, "kind", st.kind, "unit", compact);
        if !compact || !st.fields.is_empty() {
            out.push_str(",\"fields\":[");
            for (fi, fld) in st.fields.iter().enumerate() {
                if fi > 0 {
                    out.push(',');
                }
                out.push_str("{\"ty\":");
                push_json_str(out, &fld.ty);
                push_opt_str_field(out, "name", fld.name.as_deref(), compact);
                push_str_field_default(out, "visibility", &fld.visibility, "private", compact);
                out.push('}');
            }
            out.push(']');
        }
        push_str_array_field(out, "derives", &st.derives, compact);
        push_str_array_field(out, "serde_attrs", &st.serde_attrs, compact);
        push_str_array_field(out, "reprs", &st.reprs, compact);
        push_bool_field(out, "is_non_exhaustive", st.is_non_exhaustive, compact);
        push_bool_field(out, "is_deprecated", st.is_deprecated, compact);
        push_bool_field(out, "in_cfg_test", st.in_cfg_test, compact);
        push_bool_field(out, "in_fn_body", st.in_fn_body, compact);
        out.push('}');
    }
    out.push(']');
}

fn push_enums_traits_impls_json(out: &mut String, sym: &SymbolIndex, compact: bool) {
    if !compact || !sym.enums.is_empty() {
        out.push_str(",\"enums\":[");
        for (i, en) in sym.enums.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(out, &en.name);
            push_str_field_default(out, "visibility", &en.visibility, "private", compact);
            push_line_range(out, en.start_line, en.end_line);
            push_str_array_field(out, "variants", &en.variants, compact);
            push_bool_field(out, "is_non_exhaustive", en.is_non_exhaustive, compact);
            push_bool_field(out, "is_deprecated", en.is_deprecated, compact);
            push_bool_field(out, "in_cfg_test", en.in_cfg_test, compact);
            push_bool_field(out, "in_fn_body", en.in_fn_body, compact);
            out.push('}');
        }
        out.push(']');
    }

    if !compact || !sym.traits.is_empty() {
        out.push_str(",\"traits\":[");
        for (i, tr) in sym.traits.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(out, &tr.name);
            push_str_field_default(out, "visibility", &tr.visibility, "private", compact);
            push_line_range(out, tr.start_line, tr.end_line);
            push_bool_field(out, "is_unsafe", tr.is_unsafe, compact);
            push_bool_field(out, "is_deprecated", tr.is_deprecated, compact);
            push_bool_field(out, "in_cfg_test", tr.in_cfg_test, compact);
            push_bool_field(out, "in_fn_body", tr.in_fn_body, compact);
            out.push('}');
        }
        out.push(']');
    }

    if !compact || !sym.impls.is_empty() {
        out.push_str(",\"impls\":[");
        for (i, imp) in sym.impls.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"self_ty\":");
            push_json_str(out, &imp.self_ty);
            push_opt_str_field(out, "trait_name", imp.trait_name.as_deref(), compact);
            push_bool_field(out, "is_unsafe", imp.is_unsafe, compact);
            push_line_range(out, imp.start_line, imp.end_line);
            push_bool_field(out, "in_cfg_test", imp.in_cfg_test, compact);
            push_bool_field(out, "in_fn_body", imp.in_fn_body, compact);
            out.push('}');
        }
        out.push(']');
    }
}

fn push_aliases_consts_mods_uses_macros_json(out: &mut String, sym: &SymbolIndex, compact: bool) {
    if !compact || !sym.type_aliases.is_empty() {
        out.push_str(",\"type_aliases\":[");
        for (i, ta) in sym.type_aliases.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(out, &ta.name);
            push_str_field_default(out, "visibility", &ta.visibility, "private", compact);
            push_line_range(out, ta.start_line, ta.end_line);
            push_bool_field(out, "is_deprecated", ta.is_deprecated, compact);
            push_bool_field(out, "in_cfg_test", ta.in_cfg_test, compact);
            push_bool_field(out, "in_fn_body", ta.in_fn_body, compact);
            push_bool_field(
                out,
                "in_trait_or_trait_impl",
                ta.in_trait_or_trait_impl,
                compact,
            );
            out.push('}');
        }
        out.push(']');
    }

    if !compact || !sym.consts.is_empty() {
        out.push_str(",\"consts\":[");
        for (i, c) in sym.consts.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(out, &c.name);
            push_str_field_default(out, "kind", c.kind, "const", compact);
            push_str_field_default(out, "visibility", &c.visibility, "private", compact);
            out.push_str(",\"ty\":");
            push_json_str(out, &c.ty);
            out.push_str(",\"expr\":");
            push_json_str(out, &c.expr);
            push_line_range(out, c.start_line, c.end_line);
            push_bool_field(out, "is_deprecated", c.is_deprecated, compact);
            push_bool_field(out, "has_global_allocator", c.has_global_allocator, compact);
            push_bool_field(out, "in_cfg_test", c.in_cfg_test, compact);
            push_bool_field(out, "in_fn_body", c.in_fn_body, compact);
            push_bool_field(
                out,
                "in_trait_or_trait_impl",
                c.in_trait_or_trait_impl,
                compact,
            );
            out.push('}');
        }
        out.push(']');
    }

    if !compact || !sym.mods.is_empty() {
        out.push_str(",\"mods\":[");
        for (i, m) in sym.mods.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(out, &m.name);
            push_str_field_default(out, "visibility", &m.visibility, "private", compact);
            push_line_range(out, m.start_line, m.end_line);
            push_bool_field(out, "is_inline", m.is_inline, compact);
            push_bool_field(out, "forbids_unsafe", m.forbids_unsafe, compact);
            push_opt_str_field(out, "path_attr", m.path_attr.as_deref(), compact);
            push_bool_field(out, "has_cfg_not_test", m.has_cfg_not_test, compact);
            push_bool_field(out, "is_deprecated", m.is_deprecated, compact);
            push_bool_field(out, "in_cfg_test", m.in_cfg_test, compact);
            push_bool_field(out, "in_fn_body", m.in_fn_body, compact);
            out.push('}');
        }
        out.push(']');
    }

    if !compact || !sym.uses.is_empty() {
        out.push_str(",\"uses\":[");
        for (i, u) in sym.uses.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"tree\":");
            push_json_str(out, &u.tree);
            push_str_field_default(out, "visibility", &u.visibility, "private", compact);
            push_line_range(out, u.start_line, u.end_line);
            push_str_array_field(out, "imported_names", &u.imported_names, compact);
            push_bool_field(out, "in_cfg_test", u.in_cfg_test, compact);
            push_bool_field(out, "in_fn_body", u.in_fn_body, compact);
            out.push('}');
        }
        out.push(']');
    }

    if !compact || !sym.macros.is_empty() {
        out.push_str(",\"macros\":[");
        for (i, mc) in sym.macros.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(out, &mc.name);
            out.push_str(",\"kind\":");
            push_json_str(out, mc.kind);
            push_line_range(out, mc.start_line, mc.end_line);
            push_bool_field(out, "is_exported", mc.is_exported, compact);
            push_bool_field(out, "is_deprecated", mc.is_deprecated, compact);
            push_bool_field(out, "in_cfg_test", mc.in_cfg_test, compact);
            push_bool_field(out, "in_fn_body", mc.in_fn_body, compact);
            out.push('}');
        }
        out.push(']');
    }
}
