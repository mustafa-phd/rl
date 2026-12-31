//! Negative bypass and positive parity tests covering all 6 hardened AST audit families
//! plus constant `include!(concat!(...))` expansion and containment.

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_guard_audit::{
    AuditContext, ParsedSource, audit_api_guard_calls, audit_generic_zeroize_on_drop,
    audit_level11_slsa_gate, audit_newtype_privacy, audit_prod_panics, audit_transport_typestate,
};

#[test]
fn api_guard_calls_rejects_uncalled_tautology_negated_and_shadow_bypasses() {
    let bad = r#"
        struct FakeParsed;
        impl FakeParsed {
            fn assert_non_exhaustive(&self, _file: &str, _ty: &str) {}
            fn type_has_non_exhaustive(&self, _ty: &str) -> bool { true }
        }

        fn uncalled_helper(p: &ParsedSource) {
            p.assert_non_exhaustive("lib.rs", "UncalledEnum");
        }

        #[test]
        fn bypass_suite() {
            let p = ParsedSource::parse_or_panic("");
            if false {
                p.assert_non_exhaustive("lib.rs", "DeadBranchEnum");
            }
            let _unused = || {
                p.assert_non_exhaustive("lib.rs", "UncalledClosureEnum");
            };
            let ok = p.type_has_non_exhaustive("NegatedLocalEnum");
            assert!(!ok);
            assert!(p.type_has_non_exhaustive("OrTrueEnum") || true);
            let fake = FakeParsed;
            fake.assert_non_exhaustive("lib.rs", "ShadowedReceiverEnum");
        }
    "#;
    let parsed = ParsedSource::parse_or_panic(bad);
    let findings = audit_api_guard_calls(&AuditContext::new(&parsed).with_skip_cfg_test(false));
    let guarded: Vec<&str> = findings.iter().map(|f| f.item_name.as_str()).collect();
    assert!(
        guarded.is_empty(),
        "all bypasses must produce zero guarded targets, got {guarded:?}"
    );

    let good = r#"
        fn called_helper(p: &ParsedSource) {
            p.assert_non_exhaustive("lib.rs", "ReachableEnum");
        }

        #[test]
        fn real_suite() {
            let p = ParsedSource::parse_or_panic("");
            called_helper(&p);
            let ok = p.type_has_non_exhaustive("PositiveLocalEnum");
            assert!(ok);
            if !p.type_has_non_exhaustive("FailClosedIfEnum") {
                panic!("missing");
            }
        }
    "#;
    let parsed_good = ParsedSource::parse_or_panic(good);
    let good_findings =
        audit_api_guard_calls(&AuditContext::new(&parsed_good).with_skip_cfg_test(false));
    let good_names: Vec<&str> = good_findings.iter().map(|f| f.item_name.as_str()).collect();
    assert!(good_names.contains(&"ReachableEnum"), "{good_names:?}");
    assert!(good_names.contains(&"PositiveLocalEnum"), "{good_names:?}");
    assert!(good_names.contains(&"FailClosedIfEnum"), "{good_names:?}");
}

#[test]
fn slsa_gate_catches_aliased_and_glob_signature_alg_jwt_decode_and_ufcs_le_bytes() {
    let bad = r#"
        use crate::SignatureAlgorithm as Alg;
        use jsonwebtoken::decode as jwt_dec;

        impl<T> SigningKey for GenericKey<T> {
            fn algorithm(&self) -> SignatureAlgorithm {
                Alg::Ed25519
            }
        }

        fn verify_token(tok: &str, now_unix: u64, key: &DecodingKey) {
            let mut v = Validation::new(Algorithm::HS256);
            v.validate_exp = false;
            let _ = jwt_dec::<Claims>(tok, key, &v);
        }

        fn encode_dsse_pae(payload: &[u8]) -> Vec<u8> {
            let mut out = b"DSSEv1 ".to_vec();
            out.extend_from_slice(&u64::to_le_bytes(payload.len() as u64));
            out
        }
    "#;
    let parsed = ParsedSource::parse_or_panic(bad);
    let findings = audit_level11_slsa_gate(&AuditContext::new(&parsed));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "generic_signing_key_hardcoded_alg"),
        "expected generic_signing_key_hardcoded_alg via alias, got {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.kind == "jwt_split_clock"),
        "expected jwt_split_clock via aliased decode, got {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.kind == "dsse_encoder_framing"),
        "expected dsse_encoder_framing via UFCS to_le_bytes, got {findings:?}"
    );

    let bad_glob = r#"
        use crate::SignatureAlgorithm::*;

        impl<T> SigningKey for GlobKey<T> {
            fn algorithm(&self) -> SignatureAlgorithm {
                Ed25519
            }
        }
    "#;
    let parsed_glob = ParsedSource::parse_or_panic(bad_glob);
    let glob_findings = audit_level11_slsa_gate(&AuditContext::new(&parsed_glob));
    assert!(
        glob_findings
            .iter()
            .any(|f| f.kind == "generic_signing_key_hardcoded_alg"),
        "expected generic_signing_key_hardcoded_alg via glob import, got {glob_findings:?}"
    );
}

#[test]
fn transport_typestate_honors_cfg_test_resolves_aliases_traits_and_cross_mod_helpers() {
    let bad = r#"
        pub struct QuicConnection {
            peer_addr: SocketAddr,
        }
        type ConnAlias = QuicConnection;

        mod net {
            pub fn overwrite_peer(c: &mut super::QuicConnection, addr: SocketAddr) {
                c.peer_addr = addr;
            }
        }

        trait QuicExt {
            fn hijack(&mut self, addr: SocketAddr) {
                self.peer_addr = addr;
            }
        }

        impl QuicExt for ConnAlias {}

        impl ConnAlias {
            pub fn update_via_helper(&mut self, addr: SocketAddr) {
                net::overwrite_peer(self, addr);
            }
            pub fn new(&mut self, addr: SocketAddr) {
                self.peer_addr = addr;
            }
        }

        #[cfg(test)]
        mod tests {
            use super::*;
            impl QuicConnection {
                pub fn test_only_mut(&mut self, addr: SocketAddr) {
                    self.peer_addr = addr;
                }
            }
        }
    "#;
    let parsed = ParsedSource::parse_preserving_tests(bad).expect("parse preserving tests");
    let prod_findings =
        audit_transport_typestate(&AuditContext::new(&parsed).with_skip_cfg_test(true));
    let prod_items: Vec<&str> = prod_findings.iter().map(|f| f.item_name.as_str()).collect();
    assert!(prod_items.contains(&"hijack"), "{prod_findings:?}");
    assert!(
        prod_items.contains(&"update_via_helper"),
        "{prod_findings:?}"
    );
    assert!(prod_items.contains(&"new"), "{prod_findings:?}");
    assert!(
        !prod_items.contains(&"test_only_mut"),
        "#[cfg(test)] method must be skipped when skip_cfg_test=true: {prod_findings:?}"
    );

    let all_findings =
        audit_transport_typestate(&AuditContext::new(&parsed).with_skip_cfg_test(false));
    assert!(
        all_findings.iter().any(|f| f.item_name == "test_only_mut"),
        "#[cfg(test)] method must be inspected when skip_cfg_test=false: {all_findings:?}"
    );
}

#[test]
fn prod_panics_and_zeroize_resolve_aliases_fn_values_and_cfg_test() {
    let bad = r#"
        use core::panic as boom;
        use zeroize::ZeroizeOnDrop as Zod;
        type Opt<T> = Option<T>;

        pub struct SecretBuf<T> { inner: T }
        impl<T> Zod for SecretBuf<T> {}

        pub fn aliased_panic() {
            boom!("oops");
        }

        pub fn fn_value_unwrap(v: Option<u32>) -> u32 {
            let f = Option::unwrap;
            f(v)
        }

        pub fn aliased_option_unwrap(v: Opt<u32>) -> u32 {
            Opt::unwrap(v)
        }

        #[cfg(test)]
        fn test_panic() {
            boom!("ok in test");
        }
    "#;
    let parsed = ParsedSource::parse_or_panic(bad);
    let panic_prod = audit_prod_panics(&AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        panic_prod.len() >= 3,
        "expected >= 3 prod panic/unwrap findings, got {panic_prod:?}"
    );
    assert!(
        panic_prod
            .iter()
            .all(|f| !f.detail.contains("ok in test") && f.item_name != "test_panic"),
        "test_panic should be skipped in prod: {panic_prod:?}"
    );

    let ttl_zeroize =
        audit_generic_zeroize_on_drop(&AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        ttl_zeroize
            .iter()
            .any(|f| f.kind == "unbounded_generic_zeroize_on_drop"),
        "expected unbounded_generic_zeroize_on_drop via alias, got {ttl_zeroize:?}"
    );
}

#[test]
fn newtype_privacy_flags_pub_crate_and_pub_super_named_structs_but_exempts_private_and_dtos() {
    let src = r#"
        pub(crate) struct CrateSecretToken {
            pub raw: String,
        }
        pub(super) struct SuperApiKey {
            pub inner: String,
        }
        struct PrivateWrapper {
            pub raw: String,
        }
        pub(crate) struct AppConfig {
            pub id: String,
        }
    "#;
    let parsed = ParsedSource::parse_or_panic(src);
    let findings = audit_newtype_privacy(&AuditContext::new(&parsed));
    let flagged: Vec<&str> = findings.iter().map(|f| f.item_name.as_str()).collect();
    assert!(flagged.contains(&"CrateSecretToken"), "{findings:?}");
    assert!(flagged.contains(&"SuperApiKey"), "{findings:?}");
    assert!(!flagged.contains(&"PrivateWrapper"), "{findings:?}");
    assert!(!flagged.contains(&"AppConfig"), "{findings:?}");
}

#[test]
fn include_concat_expands_contained_files_and_blocks_traversal() {
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("wave49_include_concat_{uniq}"));
    let sub = tmp.join("sub");
    std::fs::create_dir_all(&sub).expect("create temp sub dir");
    std::fs::write(
        sub.join("inc.rs"),
        "pub fn hidden_panic() { panic!(\"boom\"); }\n",
    )
    .expect("write inc.rs");
    let main_rs = tmp.join("lib.rs");
    let src = r#"
        include!(concat!("sub", "/inc.rs"));
        include!(concat!("../", "outside.rs"));
    "#;
    std::fs::write(&main_rs, src).expect("write lib.rs");

    let parsed = ParsedSource::parse_with_path(&main_rs, src).expect("parse with path");
    let mut fn_names = Vec::new();
    walk_expanded_items(&parsed, ItemWalkOptions::default(), &mut |item, _| {
        if let syn::Item::Fn(f) = item {
            fn_names.push(f.sig.ident.to_string());
        }
    });
    assert!(
        fn_names.iter().any(|n| n == "hidden_panic"),
        "expected include!(concat!(...)) to expand hidden_panic, got {fn_names:?}"
    );
    let panics = audit_prod_panics(&AuditContext::new(&parsed));
    assert!(
        !panics.is_empty(),
        "expected prod_panics to catch panic! inside include!(concat!(...))"
    );
    assert!(
        !parsed.expanded_index(true).unresolved_includes().is_empty(),
        "expected traversal include to be recorded in unresolved_includes()"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
