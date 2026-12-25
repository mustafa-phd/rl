//! تنسيق مخرجات JSON الحتمية لـ `symbol_index` داخل `ex_guard_audit`.

use ex_guard_audit::SymbolIndex;
use ex_guard_audit::json_mini::push_json_str;

use super::render::push_str_array;

fn push_bool(out: &mut String, val: bool) {
    out.push_str(if val { "true" } else { "false" });
}

fn push_opt_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

pub(super) fn push_symbol_index_json(out: &mut String, sym: &SymbolIndex) {
    out.push_str(",\"symbol_index\":{\"parse_ok\":");
    push_bool(out, sym.parse_ok);

    let ca = &sym.crate_attrs;
    out.push_str(",\"crate_attrs\":{\"forbid_unsafe_code\":");
    push_bool(out, ca.forbid_unsafe_code);
    out.push_str(",\"cfg_attr_forbid_unsafe_code\":");
    push_str_array(out, &ca.cfg_attr_forbid_unsafe_code);
    out.push_str(",\"no_std\":");
    push_bool(out, ca.no_std);
    out.push_str(",\"cfg_attr_no_std\":");
    push_bool(out, ca.cfg_attr_no_std);
    out.push_str(",\"forbid\":");
    push_str_array(out, &ca.forbid);
    out.push_str(",\"deny\":");
    push_str_array(out, &ca.deny);
    out.push_str(",\"allow\":");
    push_str_array(out, &ca.allow);
    out.push('}');

    push_functions_json(out, sym);
    push_structs_json(out, sym);
    push_enums_traits_impls_json(out, sym);
    push_aliases_consts_mods_uses_macros_json(out, sym);
    out.push('}');
}

fn push_functions_json(out: &mut String, sym: &SymbolIndex) {
    out.push_str(",\"functions\":[");
    for (i, f) in sym.functions.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(out, &f.name);
        out.push_str(",\"kind\":");
        push_json_str(out, f.kind);
        out.push_str(",\"owner\":");
        push_opt_str(out, f.owner.as_deref());
        out.push_str(",\"in_trait_impl\":");
        push_bool(out, f.in_trait_impl);
        out.push_str(",\"visibility\":");
        push_json_str(out, &f.visibility);
        out.push_str(",\"start_line\":");
        out.push_str(&f.start_line.to_string());
        out.push_str(",\"end_line\":");
        out.push_str(&f.end_line.to_string());
        out.push_str(",\"is_unsafe\":");
        push_bool(out, f.is_unsafe);
        out.push_str(",\"is_async\":");
        push_bool(out, f.is_async);
        out.push_str(",\"is_const\":");
        push_bool(out, f.is_const);
        out.push_str(",\"is_extern\":");
        push_bool(out, f.is_extern);
        out.push_str(",\"abi\":");
        push_opt_str(out, f.abi.as_deref());
        out.push_str(",\"has_body\":");
        push_bool(out, f.has_body);
        out.push_str(",\"is_empty_body\":");
        push_bool(out, f.is_empty_body);
        out.push_str(",\"has_todo_or_unimplemented\":");
        push_bool(out, f.has_todo_or_unimplemented);
        out.push_str(",\"is_stub_body\":");
        push_bool(out, f.is_stub_body);
        out.push_str(",\"has_hrtb\":");
        push_bool(out, f.has_hrtb);
        out.push_str(",\"generics\":");
        push_str_array(out, &f.generics);
        out.push_str(",\"is_test\":");
        push_bool(out, f.is_test);
        out.push_str(",\"is_proc_macro\":");
        push_bool(out, f.is_proc_macro);
        out.push_str(",\"is_deprecated\":");
        push_bool(out, f.is_deprecated);
        out.push_str(",\"has_target_feature\":");
        push_bool(out, f.has_target_feature);
        out.push_str(",\"has_deny_improper_ctypes\":");
        push_bool(out, f.has_deny_improper_ctypes);
        out.push_str(",\"in_cfg_test\":");
        push_bool(out, f.in_cfg_test);
        out.push_str(",\"in_fn_body\":");
        push_bool(out, f.in_fn_body);
        out.push('}');
    }
    out.push(']');
}

fn push_structs_json(out: &mut String, sym: &SymbolIndex) {
    out.push_str(",\"structs\":[");
    for (i, st) in sym.structs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(out, &st.name);
        out.push_str(",\"visibility\":");
        push_json_str(out, &st.visibility);
        out.push_str(",\"start_line\":");
        out.push_str(&st.start_line.to_string());
        out.push_str(",\"end_line\":");
        out.push_str(&st.end_line.to_string());
        out.push_str(",\"kind\":");
        push_json_str(out, st.kind);
        out.push_str(",\"fields\":[");
        for (fi, fld) in st.fields.iter().enumerate() {
            if fi > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_opt_str(out, fld.name.as_deref());
            out.push_str(",\"visibility\":");
            push_json_str(out, &fld.visibility);
            out.push_str(",\"ty\":");
            push_json_str(out, &fld.ty);
            out.push('}');
        }
        out.push_str("],\"derives\":");
        push_str_array(out, &st.derives);
        out.push_str(",\"serde_attrs\":");
        push_str_array(out, &st.serde_attrs);
        out.push_str(",\"reprs\":");
        push_str_array(out, &st.reprs);
        out.push_str(",\"is_non_exhaustive\":");
        push_bool(out, st.is_non_exhaustive);
        out.push_str(",\"is_deprecated\":");
        push_bool(out, st.is_deprecated);
        out.push_str(",\"in_cfg_test\":");
        push_bool(out, st.in_cfg_test);
        out.push_str(",\"in_fn_body\":");
        push_bool(out, st.in_fn_body);
        out.push('}');
    }
    out.push(']');
}

fn push_enums_traits_impls_json(out: &mut String, sym: &SymbolIndex) {
    out.push_str(",\"enums\":[");
    for (i, en) in sym.enums.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(out, &en.name);
        out.push_str(",\"visibility\":");
        push_json_str(out, &en.visibility);
        out.push_str(",\"start_line\":");
        out.push_str(&en.start_line.to_string());
        out.push_str(",\"end_line\":");
        out.push_str(&en.end_line.to_string());
        out.push_str(",\"variants\":");
        push_str_array(out, &en.variants);
        out.push_str(",\"is_non_exhaustive\":");
        push_bool(out, en.is_non_exhaustive);
        out.push_str(",\"is_deprecated\":");
        push_bool(out, en.is_deprecated);
        out.push_str(",\"in_cfg_test\":");
        push_bool(out, en.in_cfg_test);
        out.push_str(",\"in_fn_body\":");
        push_bool(out, en.in_fn_body);
        out.push('}');
    }

    out.push_str("],\"traits\":[");
    for (i, tr) in sym.traits.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(out, &tr.name);
        out.push_str(",\"visibility\":");
        push_json_str(out, &tr.visibility);
        out.push_str(",\"start_line\":");
        out.push_str(&tr.start_line.to_string());
        out.push_str(",\"end_line\":");
        out.push_str(&tr.end_line.to_string());
        out.push_str(",\"is_unsafe\":");
        push_bool(out, tr.is_unsafe);
        out.push_str(",\"is_deprecated\":");
        push_bool(out, tr.is_deprecated);
        out.push_str(",\"in_cfg_test\":");
        push_bool(out, tr.in_cfg_test);
        out.push_str(",\"in_fn_body\":");
        push_bool(out, tr.in_fn_body);
        out.push('}');
    }

    out.push_str("],\"impls\":[");
    for (i, imp) in sym.impls.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"self_ty\":");
        push_json_str(out, &imp.self_ty);
        out.push_str(",\"trait_name\":");
        push_opt_str(out, imp.trait_name.as_deref());
        out.push_str(",\"is_unsafe\":");
        push_bool(out, imp.is_unsafe);
        out.push_str(",\"start_line\":");
        out.push_str(&imp.start_line.to_string());
        out.push_str(",\"end_line\":");
        out.push_str(&imp.end_line.to_string());
        out.push_str(",\"in_cfg_test\":");
        push_bool(out, imp.in_cfg_test);
        out.push_str(",\"in_fn_body\":");
        push_bool(out, imp.in_fn_body);
        out.push('}');
    }
    out.push(']');
}

fn push_aliases_consts_mods_uses_macros_json(out: &mut String, sym: &SymbolIndex) {
    out.push_str(",\"type_aliases\":[");
    for (i, ta) in sym.type_aliases.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(out, &ta.name);
        out.push_str(",\"visibility\":");
        push_json_str(out, &ta.visibility);
        out.push_str(",\"start_line\":");
        out.push_str(&ta.start_line.to_string());
        out.push_str(",\"end_line\":");
        out.push_str(&ta.end_line.to_string());
        out.push_str(",\"is_deprecated\":");
        push_bool(out, ta.is_deprecated);
        out.push_str(",\"in_cfg_test\":");
        push_bool(out, ta.in_cfg_test);
        out.push_str(",\"in_fn_body\":");
        push_bool(out, ta.in_fn_body);
        out.push_str(",\"in_trait_or_trait_impl\":");
        push_bool(out, ta.in_trait_or_trait_impl);
        out.push('}');
    }

    out.push_str("],\"consts\":[");
    for (i, c) in sym.consts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(out, &c.name);
        out.push_str(",\"kind\":");
        push_json_str(out, c.kind);
        out.push_str(",\"visibility\":");
        push_json_str(out, &c.visibility);
        out.push_str(",\"ty\":");
        push_json_str(out, &c.ty);
        out.push_str(",\"expr\":");
        push_json_str(out, &c.expr);
        out.push_str(",\"start_line\":");
        out.push_str(&c.start_line.to_string());
        out.push_str(",\"end_line\":");
        out.push_str(&c.end_line.to_string());
        out.push_str(",\"is_deprecated\":");
        push_bool(out, c.is_deprecated);
        out.push_str(",\"has_global_allocator\":");
        push_bool(out, c.has_global_allocator);
        out.push_str(",\"in_cfg_test\":");
        push_bool(out, c.in_cfg_test);
        out.push_str(",\"in_fn_body\":");
        push_bool(out, c.in_fn_body);
        out.push_str(",\"in_trait_or_trait_impl\":");
        push_bool(out, c.in_trait_or_trait_impl);
        out.push('}');
    }

    out.push_str("],\"mods\":[");
    for (i, m) in sym.mods.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(out, &m.name);
        out.push_str(",\"visibility\":");
        push_json_str(out, &m.visibility);
        out.push_str(",\"start_line\":");
        out.push_str(&m.start_line.to_string());
        out.push_str(",\"end_line\":");
        out.push_str(&m.end_line.to_string());
        out.push_str(",\"is_inline\":");
        push_bool(out, m.is_inline);
        out.push_str(",\"forbids_unsafe\":");
        push_bool(out, m.forbids_unsafe);
        out.push_str(",\"path_attr\":");
        push_opt_str(out, m.path_attr.as_deref());
        out.push_str(",\"has_cfg_not_test\":");
        push_bool(out, m.has_cfg_not_test);
        out.push_str(",\"is_deprecated\":");
        push_bool(out, m.is_deprecated);
        out.push_str(",\"in_cfg_test\":");
        push_bool(out, m.in_cfg_test);
        out.push_str(",\"in_fn_body\":");
        push_bool(out, m.in_fn_body);
        out.push('}');
    }

    out.push_str("],\"uses\":[");
    for (i, u) in sym.uses.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"visibility\":");
        push_json_str(out, &u.visibility);
        out.push_str(",\"start_line\":");
        out.push_str(&u.start_line.to_string());
        out.push_str(",\"end_line\":");
        out.push_str(&u.end_line.to_string());
        out.push_str(",\"tree\":");
        push_json_str(out, &u.tree);
        out.push_str(",\"imported_names\":");
        push_str_array(out, &u.imported_names);
        out.push_str(",\"in_cfg_test\":");
        push_bool(out, u.in_cfg_test);
        out.push_str(",\"in_fn_body\":");
        push_bool(out, u.in_fn_body);
        out.push('}');
    }

    out.push_str("],\"macros\":[");
    for (i, mc) in sym.macros.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(out, &mc.name);
        out.push_str(",\"start_line\":");
        out.push_str(&mc.start_line.to_string());
        out.push_str(",\"end_line\":");
        out.push_str(&mc.end_line.to_string());
        out.push_str(",\"is_exported\":");
        push_bool(out, mc.is_exported);
        out.push_str(",\"is_deprecated\":");
        push_bool(out, mc.is_deprecated);
        out.push_str(",\"in_cfg_test\":");
        push_bool(out, mc.in_cfg_test);
        out.push_str(",\"in_fn_body\":");
        push_bool(out, mc.in_fn_body);
        out.push('}');
    }
    out.push(']');
}
