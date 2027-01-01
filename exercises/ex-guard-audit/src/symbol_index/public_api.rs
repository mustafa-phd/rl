//! استعلامات الواجهة العامة (`pub`) فوق [`SymbolIndex`] لاستخراج الأساليب المتأصّلة
//! والبناة القابلين للفشل والثوابت والأنواع العامة دون إعادة تحليل الملف.

use super::{ConstSymbol, FnSymbol, SymbolIndex};

fn param_is_self_receiver(param: &str) -> bool {
    let trimmed = param.trim();
    trimmed == "self"
        || trimmed == "mut self"
        || trimmed == "&self"
        || trimmed == "&mut self"
        || trimmed.starts_with("self:")
        || (trimmed.starts_with("&'")
            && (trimmed.ends_with(" self") || trimmed.ends_with("mut self")))
}

fn return_type_is_fallible_for_owner(ret: &str, owner: Option<&str>) -> bool {
    let trimmed = ret.trim();
    let Some(inner) = strip_fallible_wrapper(trimmed) else {
        return false;
    };
    let ok_ty = first_generic_arg(inner).trim();
    if ok_ty == "Self" || ok_ty.starts_with("Self<") {
        return true;
    }
    if let Some(owner_name) = owner {
        let base = ok_ty.split('<').next().unwrap_or(ok_ty).trim();
        let last_seg = base.rsplit("::").next().unwrap_or(base);
        if last_seg == owner_name {
            return true;
        }
    }
    false
}

fn strip_fallible_wrapper(ty: &str) -> Option<&str> {
    for prefix in [
        "Result<",
        "core::result::Result<",
        "std::result::Result<",
        "Option<",
        "core::option::Option<",
        "std::option::Option<",
    ] {
        if let Some(rest) = ty.strip_prefix(prefix) {
            return rest.strip_suffix('>');
        }
    }
    None
}

fn first_generic_arg(args: &str) -> &str {
    let mut depth: usize = 0;
    for (idx, ch) in args.char_indices() {
        match ch {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => return &args[..idx],
            _ => {}
        }
    }
    args
}

fn is_camel_case_type_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_uppercase() && chars.any(|ch| ch.is_ascii_lowercase())
}

impl FnSymbol {
    /// يعيد `true` إذا كانت الدالة أسلوبًا أو دالةً مرتبطة عامة داخل `impl` متأصّل (غير سمة).
    #[must_use]
    pub fn is_public_inherent(&self) -> bool {
        self.kind == "impl"
            && !self.in_trait_impl
            && self.visibility == "pub"
            && !self.in_cfg_test
            && !self.in_fn_body
            && !self.is_deprecated
    }

    /// يعيد `true` إذا كان المعامل الأول مستقبِل `self` (`self` أو `&self` أو `&mut self`).
    #[must_use]
    pub fn has_self_receiver(&self) -> bool {
        self.param_types
            .first()
            .is_some_and(|first| param_is_self_receiver(first))
    }

    /// يعيد `true` إذا كانت الدالة بانيًا عامًا قابلًا للفشل (`Result<Self, _>` أو `Option<Self>`).
    #[must_use]
    pub fn is_fallible_constructor(&self) -> bool {
        self.is_public_inherent()
            && !self.has_self_receiver()
            && self
                .return_type
                .as_deref()
                .is_some_and(|ret| return_type_is_fallible_for_owner(ret, self.owner.as_deref()))
    }
}

impl ConstSymbol {
    /// يعيد `true` إذا كان العنصر ثابتًا عامًا (`pub const`) خارج اختبارات `#[cfg(test)]` والسمات.
    #[must_use]
    pub fn is_public_const(&self) -> bool {
        self.kind == "const"
            && self.visibility == "pub"
            && !self.in_cfg_test
            && !self.in_fn_body
            && !self.is_deprecated
            && !self.in_trait_or_trait_impl
    }
}

impl SymbolIndex {
    /// يعيد جميع الدوال والأساليب العامة المتأصّلة داخل كتل `impl` (غير تنفيذات السمات).
    pub fn public_inherent_methods(&self) -> impl Iterator<Item = &FnSymbol> {
        self.functions.iter().filter(|f| f.is_public_inherent())
    }

    /// يعيد جميع البناة العامّين القابلين للفشل (`Result<Self, _>` أو `Option<Self>`).
    pub fn public_fallible_constructors(&self) -> impl Iterator<Item = &FnSymbol> {
        self.functions
            .iter()
            .filter(|f| f.is_fallible_constructor())
    }

    /// يعيد جميع الثوابت العامة (`pub const`) خارج الاختبارات والسمات.
    pub fn public_consts(&self) -> impl Iterator<Item = &ConstSymbol> {
        self.consts.iter().filter(|c| c.is_public_const())
    }

    /// يعيد أسماء الأنواع العامة (`struct`/`enum`/`trait`/`type`) بترتيب الظهور.
    #[must_use]
    pub fn public_types(&self) -> Vec<&str> {
        let mut names = Vec::new();
        for st in &self.structs {
            if st.visibility == "pub"
                && !st.in_cfg_test
                && !st.in_fn_body
                && !st.is_deprecated
                && is_camel_case_type_name(&st.name)
            {
                names.push(st.name.as_str());
            }
        }
        for en in &self.enums {
            if en.visibility == "pub"
                && !en.in_cfg_test
                && !en.in_fn_body
                && !en.is_deprecated
                && is_camel_case_type_name(&en.name)
            {
                names.push(en.name.as_str());
            }
        }
        for tr in &self.traits {
            if tr.visibility == "pub"
                && !tr.in_cfg_test
                && !tr.in_fn_body
                && !tr.is_deprecated
                && is_camel_case_type_name(&tr.name)
            {
                names.push(tr.name.as_ref());
            }
        }
        for ta in &self.type_aliases {
            if ta.visibility == "pub"
                && !ta.in_cfg_test
                && !ta.in_fn_body
                && !ta.is_deprecated
                && !ta.in_trait_or_trait_impl
                && is_camel_case_type_name(&ta.name)
            {
                names.push(ta.name.as_str());
            }
        }
        names
    }
}
