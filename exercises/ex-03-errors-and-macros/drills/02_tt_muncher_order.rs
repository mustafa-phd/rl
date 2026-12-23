//! تدريب 02 — ترتيب قواعد ملتهم الرموز (`TT-Muncher`) ومنع العودية اللانهائية.
//!
//! المهمة: أصلح ترتيب القواعد داخل `audit_spec!` بحيث يلتهم بنود `flag <ident>;`
//! و `set <ident> = <expr>;` بنظافة دون ضرب حدّ العودية في المترجم.

macro_rules! audit_spec {
    // خطأ مقصود: القاعدة العامة هنا تبتلع استدعاءات `@munch` العودية قبل وصولها لقواعدها!
    ( $($tokens:tt)* ) => {{
        let mut entries: Vec<(&'static str, String)> = Vec::new();
        audit_spec!(@munch entries; $($tokens)*);
        entries
    }};
    ( @munch $out:ident; ) => {};
    ( @munch $out:ident; flag $name:ident; $($rest:tt)* ) => {
        $out.push((stringify!($name), String::from("true")));
        audit_spec!(@munch $out; $($rest)*);
    };
    ( @munch $out:ident; set $name:ident = $val:expr; $($rest:tt)* ) => {
        $out.push((stringify!($name), ($val).to_string()));
        audit_spec!(@munch $out; $($rest)*);
    };
}

fn main() {
    let items = audit_spec! {
        flag tls;
        set port = 8443u16;
    };
    assert_eq!(
        items,
        vec![
            ("tls", String::from("true")),
            ("port", String::from("8443")),
        ]
    );
}
