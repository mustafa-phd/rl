use level_03_derive::{audit_call, route_table, TypeName};

#[derive(TypeName)]
struct Guarded<'a, T>
where
    T: Copy,
{
    value: &'a T,
}

#[audit_call("auth.check")]
fn check_access(ok: bool) -> bool {
    ok
}

fn health() -> &'static str {
    "ok"
}

fn main() {
    let n = 7u8;
    let g = Guarded { value: &n };
    assert_eq!(*g.value, 7);
    assert_eq!(Guarded::<'_, u8>::type_name(), "Guarded");

    assert_eq!(check_access_audit_info(), ("auth.check", 0));
    assert!(check_access(true));
    assert_eq!(check_access_audit_info(), ("auth.check", 1));

    let router = route_table! {
        GET "/health" => health;
    };
    assert_eq!(router("GET", "/health"), Some("ok"));
}
