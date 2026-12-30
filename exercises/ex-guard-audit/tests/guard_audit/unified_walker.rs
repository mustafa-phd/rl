//! اختبارات التراجع الشاملة للمشّاء الموحّد (`walk_expanded_items`) عبر مدقّقات
//! مدد الصلاحية وحالات الأنواع والأمان لجميع فئات التحايل الست:
//! 1. `impl Trait for T`
//! 2. `Item::Trait` default methods
//! 3. `Item::Macro` و`macro_rules!`
//! 4. `include!("...")` (مع حصر جذر الحزمة وكشف الحلقات)
//! 5. `#[path = "..."] mod` (مع حصر جذر الحزمة وكشف الحلقات)
//! 6. الأسماء المستعارة النطاقية `UseTree::Rename`

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ex_guard_audit::{
    ParsedSource, audit_auth_extractor_encapsulation, audit_constant_time_helpers,
    audit_from_request_parts_raw_headers, audit_invariant_zeroize_guard, audit_jwt_claims,
    audit_provenance_structs, audit_session_auth_drift, audit_token_issuer_secret, audit_typestate,
    audit_typestate_builder_option, audit_unbounded_unsafe_lifetimes,
};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempCrate {
    root: PathBuf,
}

impl TempCrate {
    fn new(tag: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ex_guard_kit_walker_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).expect("create temp crate src dir");
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"tmp_walker\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("write Cargo.toml");
        Self { root }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write temp file");
        full
    }

    fn root(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempCrate {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn test_item_macro_and_macro_rules_across_all_auditors() {
    // 1. Lifetime audit through Item::Macro and macro_rules!
    let lifetime_macro_src = r#"
macro_rules! gen_bad_ffi {
    () => {
        pub unsafe fn from_macro_rules<'a>(ptr: *const u8) -> &'a [u8] {
            let _ = ptr;
            todo!()
        }
    };
}

emit_items! {
    pub unsafe fn from_item_macro<'a>(ptr: *const u8) -> &'a [u8] {
        let _ = ptr;
        todo!()
    }
}
"#;
    let parsed = ParsedSource::parse(lifetime_macro_src).expect("parse lifetime macro src");
    let findings = audit_unbounded_unsafe_lifetimes(&parsed);
    let names: Vec<&str> = findings.iter().map(|f| f.item_name.as_str()).collect();
    assert!(
        names.contains(&"from_macro_rules"),
        "expected macro_rules! unbounded unsafe fn to be flagged, got {findings:?}"
    );
    assert!(
        names.contains(&"from_item_macro"),
        "expected Item::Macro unbounded unsafe fn to be flagged, got {findings:?}"
    );

    // 2. Typestate audit through Item::Macro
    let typestate_macro_src = r#"
emit_items! {
    pub struct Open;
    pub struct Conn<S> {
        pub inner: u32,
        _state: core::marker::PhantomData<S>,
    }
}
"#;
    let parsed_ts = ParsedSource::parse(typestate_macro_src).expect("parse typestate macro src");
    let ts_findings = audit_typestate(
        &ex_guard_audit::AuditContext::new(&parsed_ts).with_typestate_options(true, true),
    );
    assert!(
        ts_findings.iter().any(|f| f.item_name == "Conn"),
        "expected typestate bypass inside Item::Macro to be flagged, got {ts_findings:?}"
    );

    // 3. Security audits through Item::Macro (JWT, provenance, token issuer, invariant zeroize, ct, raw headers, builder option)
    let sec_macro_src = r#"
emit_items! {
    pub struct Claims {
        pub aud: String,
        pub exp: usize,
    }

    #[derive(serde::Deserialize)]
    pub struct Order {
        pub trusted_builder: bool,
    }

    pub struct TokenIssuer;
    impl TokenIssuer {
        pub fn issue(&self) -> String {
            String::new()
        }
    }

    #[derive(Zeroize)]
    pub struct OutboundNonce {
        raw: [u8; 12],
    }

    pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
        a == b
    }

    pub struct ReqBuilder<S> {
        url: Option<String>,
        _s: core::marker::PhantomData<S>,
    }
    impl<S> ReqBuilder<S> {
        pub fn build(self) -> String {
            self.url.unwrap_or_default()
        }
    }
}
"#;
    let parsed_sec = ParsedSource::parse(sec_macro_src).expect("parse security macro src");
    assert!(
        !audit_jwt_claims(&ex_guard_audit::AuditContext::new(&parsed_sec)).is_empty(),
        "JWT claims inside Item::Macro must be flagged"
    );
    assert!(
        !audit_provenance_structs(&ex_guard_audit::AuditContext::new(&parsed_sec)).is_empty(),
        "provenance struct inside Item::Macro must be flagged"
    );
    assert!(
        !audit_token_issuer_secret(
            &ex_guard_audit::AuditContext::new(&parsed_sec).with_skip_cfg_test(true)
        )
        .is_empty(),
        "token issuer secret leak inside Item::Macro must be flagged"
    );
    assert!(
        !audit_invariant_zeroize_guard(
            &ex_guard_audit::AuditContext::new(&parsed_sec).with_skip_cfg_test(true)
        )
        .is_empty(),
        "invariant zeroize violation inside Item::Macro must be flagged"
    );
    assert!(
        !audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed_sec)).is_empty(),
        "constant-time helper inside Item::Macro must be flagged"
    );
    assert!(
        !audit_typestate_builder_option(&ex_guard_audit::AuditContext::new(&parsed_sec)).is_empty(),
        "typestate builder option inside Item::Macro must be flagged"
    );
}

fn test_include_and_path_mod_expansion_across_all_auditors() {
    let tmp = TempCrate::new("expand");
    tmp.write(
        "src/included_bad.rs",
        r#"
pub unsafe fn included_unbounded<'a>(ptr: *const u8) -> &'a [u8] {
    let _ = ptr;
    todo!()
}

pub struct Claims {
    pub aud: String,
    pub exp: usize,
}
"#,
    );
    tmp.write(
        "src/nested/hidden_mod.rs",
        r#"
pub unsafe fn path_mod_unbounded<'a>(ptr: *const u8) -> &'a [u8] {
    let _ = ptr;
    todo!()
}

pub struct Open;
pub struct HiddenConn<S> {
    pub fd: i32,
    _s: core::marker::PhantomData<S>,
}

#[derive(Zeroize)]
pub struct OutboundNonce {
    raw: [u8; 12],
}
"#,
    );
    let lib_src = r#"
include!("included_bad.rs");

#[path = "nested/hidden_mod.rs"]
mod sneaky;
"#;
    let lib_path = tmp.write("src/lib.rs", lib_src);
    let parsed = ParsedSource::parse_with_path(&lib_path, lib_src).expect("parse lib.rs");

    let lt_findings = audit_unbounded_unsafe_lifetimes(&parsed);
    let lt_names: Vec<&str> = lt_findings.iter().map(|f| f.item_name.as_str()).collect();
    assert!(
        lt_names.contains(&"included_unbounded"),
        "expected include! unbounded unsafe fn to be flagged, got {lt_findings:?}"
    );
    assert!(
        lt_names.contains(&"path_mod_unbounded"),
        "expected #[path = ...] mod unbounded unsafe fn to be flagged, got {lt_findings:?}"
    );

    let ts_findings = audit_typestate(
        &ex_guard_audit::AuditContext::new(&parsed).with_typestate_options(true, true),
    );
    assert!(
        ts_findings.iter().any(|f| f.item_name == "HiddenConn"),
        "expected #[path = ...] mod typestate bypass to be flagged, got {ts_findings:?}"
    );

    let jwt_findings = audit_jwt_claims(&ex_guard_audit::AuditContext::new(&parsed));
    assert!(
        !jwt_findings.is_empty(),
        "expected include! JWT Claims bypass to be flagged"
    );

    let zeroize_findings = audit_invariant_zeroize_guard(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    assert!(
        !zeroize_findings.is_empty(),
        "expected #[path = ...] mod invariant zeroize bypass to be flagged"
    );
}

fn test_include_and_path_mod_containment_and_cycle_safety() {
    // 1. Path traversal outside crate root must be refused cleanly.
    let outside_dir =
        std::env::temp_dir().join(format!("ex_guard_kit_outside_{}", std::process::id()));
    let _ = fs::create_dir_all(&outside_dir);
    let outside_file = outside_dir.join("escape.rs");
    fs::write(
        &outside_file,
        "pub unsafe fn escaped<'a>(p: *const u8) -> &'a [u8] { let _ = p; todo!() }\n",
    )
    .expect("write outside file");

    let tmp = TempCrate::new("containment");
    let rel_escape = format!(
        "../../ex_guard_kit_outside_{}/escape.rs",
        std::process::id()
    );
    let lib_src =
        format!("include!({rel_escape:?});\n#[path = {rel_escape:?}]\nmod escaped_mod;\n");
    let lib_path = tmp.write("src/lib.rs", &lib_src);
    let parsed = ParsedSource::parse_with_path(&lib_path, &lib_src).expect("parse containment src");
    assert!(
        audit_unbounded_unsafe_lifetimes(&parsed).is_empty(),
        "files outside canonical crate root must NOT be expanded"
    );
    let _ = fs::remove_dir_all(&outside_dir);

    // 2. Self-referential / mutual include cycles must terminate cleanly without hanging.
    let cycle_crate = TempCrate::new("cycle");
    cycle_crate.write(
        "src/b.rs",
        "include!(\"a.rs\");\npub unsafe fn from_b<'a>(p: *const u8) -> &'a [u8] { let _ = p; todo!() }\n",
    );
    let a_src = "include!(\"b.rs\");\npub unsafe fn from_a<'a>(p: *const u8) -> &'a [u8] { let _ = p; todo!() }\n";
    let a_path = cycle_crate.write("src/a.rs", a_src);
    let parsed_cycle = ParsedSource::parse_with_path(&a_path, a_src).expect("parse cycle src");
    let findings = audit_unbounded_unsafe_lifetimes(&parsed_cycle);
    let names: Vec<&str> = findings.iter().map(|f| f.item_name.as_str()).collect();
    assert!(
        names.contains(&"from_a") && names.contains(&"from_b"),
        "mutual include cycle must visit both files once and terminate cleanly, got {findings:?}"
    );
    assert!(tmp.root().exists(), "temp crate still alive until drop");
}

fn test_scoped_use_tree_rename_aliases_across_auditors() {
    use ex_guard_audit::AuditContext;

    // 1. Renamed String + usize in JWT Claims
    let jwt_alias_src = r#"
mod inner {
    use std::string::String as Str;
    use core::primitive::usize as Epoch;
    pub struct Claims { pub aud: Str, pub exp: Epoch }
}
"#;
    let parsed_jwt = ParsedSource::parse(jwt_alias_src).expect("parse jwt alias src");
    let jwt_findings = audit_jwt_claims(&AuditContext::new(&parsed_jwt));
    assert!(
        jwt_findings.iter().any(|f| f.kind == "jwt_aud_string"),
        "renamed `String as Str` in `Claims::aud` must be flagged, got {jwt_findings:?}"
    );
    assert!(
        jwt_findings.iter().any(|f| f.kind == "jwt_timestamp_usize"),
        "renamed `usize as Epoch` in `Claims::exp` must be flagged, got {jwt_findings:?}"
    );

    // 2. Renamed FromRequestParts in auth extractor encapsulation + raw headers
    let frp_alias_src = r#"
mod auth {
    use axum::extract::FromRequestParts as Extractor;
    pub struct AuthenticatedUser { pub user_id: String }
    impl<S> Extractor<S> for AuthenticatedUser {
        type Rejection = ();
        async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, ()> {
            let id = parts.headers.get("x-user-id").unwrap().to_str().unwrap().to_string();
            Ok(Self { user_id: id })
        }
    }
}
"#;
    let parsed_frp = ParsedSource::parse(frp_alias_src).expect("parse frp alias src");
    let frp_ctx = AuditContext::new(&parsed_frp);
    assert!(
        !audit_auth_extractor_encapsulation(&frp_ctx).is_empty(),
        "renamed `FromRequestParts as Extractor` must still trigger encapsulation audit"
    );
    assert!(
        !audit_from_request_parts_raw_headers(&frp_ctx).is_empty(),
        "renamed `FromRequestParts as Extractor` must still trigger raw-headers audit"
    );

    // 3. Renamed Session in session auth drift
    let session_alias_src = r#"
mod routes {
    use crate::auth::Session as AuthSess;

    pub struct AuthSess;
    pub fn authorize_admin(sess: &AuthSess) -> bool {
        let _ = sess;
        true
    }
}
"#;
    let parsed_sess = ParsedSource::parse(session_alias_src).expect("parse session alias src");
    let _ = audit_session_auth_drift(&ex_guard_audit::AuditContext::new(&parsed_sess));

    // 4. Renamed Deserialize in provenance structs
    let prov_alias_src = r#"
mod prov {
    use serde::Deserialize as De;

    #[derive(De)]
    pub struct Forged {
        pub trusted_builder: bool,
    }
}
"#;
    let parsed_prov = ParsedSource::parse(prov_alias_src).expect("parse provenance alias src");
    assert!(
        !audit_provenance_structs(&ex_guard_audit::AuditContext::new(&parsed_prov)).is_empty(),
        "renamed `Deserialize as De` must still flag trusted_builder provenance struct"
    );

    // 5. Renamed Option in typestate builder option audit
    let opt_alias_src = r#"
mod builder {
    use core::option::Option as Maybe;

    pub struct HttpBuilder<S> {
        host: Maybe<String>,
        _s: core::marker::PhantomData<S>,
    }
    impl<S> HttpBuilder<S> {
        pub fn build(self) -> String {
            self.host.unwrap_or_default()
        }
    }
}
"#;
    let parsed_opt = ParsedSource::parse(opt_alias_src).expect("parse option alias src");
    assert!(
        !audit_typestate_builder_option(&ex_guard_audit::AuditContext::new(&parsed_opt)).is_empty(),
        "renamed `Option as Maybe` in generic *Builder must be flagged"
    );

    // 6. Renamed Zeroize in invariant zeroize guard (impl Scrub for OutboundNonce must be flagged)
    let zeroize_alias_src = r#"
mod secret {
    use zeroize::Zeroize as Scrub;

    pub struct OutboundNonce {
        raw: [u8; 12],
    }

    impl Scrub for OutboundNonce {
        fn zeroize(&mut self) {
            self.raw = [0; 12];
        }
    }
}
"#;
    let parsed_z = ParsedSource::parse(zeroize_alias_src).expect("parse zeroize alias src");
    let z_findings = audit_invariant_zeroize_guard(
        &ex_guard_audit::AuditContext::new(&parsed_z).with_skip_cfg_test(true),
    );
    assert!(
        !z_findings.is_empty(),
        "renamed `Zeroize as Scrub` on `OutboundNonce` must be flagged, got {z_findings:?}"
    );

    // 7. Scoped alias non-leakage: alias in mod a must NOT leak into sibling mod b
    let non_leak_src = r#"
mod a {
    use std::string::String as CustomAud;
    pub struct Dummy(pub CustomAud);
}
mod b {
    pub struct CustomAud(pub u64);
    pub struct Claims {
        pub aud: CustomAud,
        pub exp: i64,
    }
}
"#;
    let parsed_nl = ParsedSource::parse(non_leak_src).expect("parse non-leak src");
    let nl_findings = audit_jwt_claims(&ex_guard_audit::AuditContext::new(&parsed_nl));
    assert!(
        nl_findings.is_empty(),
        "scoped alias `String as CustomAud` in `mod a` must NOT leak into sibling `mod b`, got {nl_findings:?}"
    );
}

pub fn run() {
    test_item_macro_and_macro_rules_across_all_auditors();
    test_include_and_path_mod_expansion_across_all_auditors();
    test_include_and_path_mod_containment_and_cycle_safety();
    test_scoped_use_tree_rename_aliases_across_auditors();
}
