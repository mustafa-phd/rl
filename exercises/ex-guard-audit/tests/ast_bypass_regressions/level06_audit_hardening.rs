use ex_guard_audit::{
    AuditContext, ParsedSource, audit_discarded_audit_log, audit_from_request_parts_raw_headers,
    audit_ttl_store_hygiene,
};

#[test]
fn raw_headers_catches_byte_strings_module_consts_and_dummy_authenticate() {
    let cases = [
        (
            "byte_string_header",
            r#"
            struct BadByteExtractor;
            impl FromRequestParts<()> for BadByteExtractor {
                async fn from_request_parts(parts: &mut Parts, _state: &()) -> Result<Self, ()> {
                    let _ = parts.headers.get(b"x-user-id");
                    Ok(Self)
                }
            }
            "#,
        ),
        (
            "module_const_str_header",
            r#"
            const USER_HDR: &str = "x-user-id";
            struct BadConstExtractor;
            impl FromRequestParts<()> for BadConstExtractor {
                async fn from_request_parts(parts: &mut Parts, _state: &()) -> Result<Self, ()> {
                    let _ = parts.headers.get(USER_HDR);
                    Ok(Self)
                }
            }
            "#,
        ),
        (
            "module_const_bstr_header",
            r#"
            const ROLE_HDR: &[u8] = b"x-role";
            struct BadConstBytesExtractor;
            impl FromRequestParts<()> for BadConstBytesExtractor {
                async fn from_request_parts(parts: &mut Parts, _state: &()) -> Result<Self, ()> {
                    let _ = parts.headers.get(ROLE_HDR);
                    Ok(Self)
                }
            }
            "#,
        ),
        (
            "dummy_authenticate_receiver",
            r#"
            struct Dummy;
            impl Dummy {
                fn authenticate(&self) {}
            }
            struct BadDummyAuthExtractor;
            impl FromRequestParts<()> for BadDummyAuthExtractor {
                async fn from_request_parts(parts: &mut Parts, _state: &()) -> Result<Self, ()> {
                    let _ = parts.headers.get("x-user-id");
                    let d = Dummy;
                    d.authenticate();
                    Ok(Self)
                }
            }
            "#,
        ),
        (
            "dummy_authenticate_at_receiver",
            r#"
            struct FakeAuth;
            impl FakeAuth {
                fn new() -> Self { Self }
                fn authenticate_at(&self, _tok: &str, _now: u64) {}
            }
            struct BadFakeAuthExtractor;
            impl FromRequestParts<()> for BadFakeAuthExtractor {
                async fn from_request_parts(parts: &mut Parts, _state: &()) -> Result<Self, ()> {
                    let _ = parts.headers.get("x-tenant-id");
                    FakeAuth::new().authenticate_at("tok", 1);
                    Ok(Self)
                }
            }
            "#,
        ),
    ];

    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse fixture");
        let findings = audit_from_request_parts_raw_headers(&AuditContext::new(&parsed));
        assert!(
            !findings.is_empty(),
            "expected raw_headers finding for `{label}`, got none"
        );
    }
}

#[test]
fn raw_headers_accepts_verified_actor_and_auth_issuer_receivers() {
    let clean = r#"
        struct AppState {
            auth_issuer: AuthIssuer,
        }
        struct GoodExtractor;
        impl FromRequestParts<AppState> for GoodExtractor {
            async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ()> {
                let _ = parts.headers.get("x-user-id");
                let _ = state.auth_issuer.authenticate("tok");
                Ok(Self)
            }
        }
        struct GoodDirectExtractor;
        impl FromRequestParts<()> for GoodDirectExtractor {
            async fn from_request_parts(parts: &mut Parts, _state: &()) -> Result<Self, ()> {
                let _ = parts.headers.get("x-role");
                let issuer = AuthIssuer::new();
                let _ = issuer.authenticate_at("tok", 42);
                Ok(Self)
            }
        }
    "#;
    let parsed = ParsedSource::parse(clean).expect("parse clean fixture");
    let findings = audit_from_request_parts_raw_headers(&AuditContext::new(&parsed));
    assert!(
        findings.is_empty(),
        "expected no findings for verified auth receivers, got: {findings:?}"
    );
}

#[test]
fn audit_log_rule_catches_all_four_discard_forms_and_allows_propagation() {
    let bad = r#"
        fn write_events() -> Result<(), ()> {
            let _ignored = append_audit_log("evt1");
            _ = append_audit_log("evt2");
            drop(append_audit_log("evt3"));
            append_audit_log("evt4").ok();
            Ok(())
        }
    "#;
    let parsed = ParsedSource::parse(bad).expect("parse bad audit log fixture");
    let findings = audit_discarded_audit_log(&AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert_eq!(
        findings.len(),
        4,
        "expected 4 findings for all 4 discard forms, got: {findings:?}"
    );

    let clean = r#"
        fn write_events_ok() -> Result<(), ()> {
            append_audit_log("evt1")?;
            let entry = append_audit_log("evt2")?;
            let _ = entry;
            Ok(())
        }
        fn write_events_opt() -> Option<()> {
            append_audit_log("evt3").ok()
        }
    "#;
    let parsed_clean = ParsedSource::parse(clean).expect("parse clean audit log fixture");
    let clean_findings =
        audit_discarded_audit_log(&AuditContext::new(&parsed_clean).with_skip_cfg_test(true));
    assert!(
        clean_findings.is_empty(),
        "expected 0 findings for clean audit log propagation, got: {clean_findings:?}"
    );
}

#[test]
fn policy_ttl_consumer_catches_raw_ptr_qualified_path_and_type_alias_with_cycle_guard() {
    let bad_ptr = r#"
        struct PtrStore<V> {
            raw: *mut V,
        }
        impl<V> Drop for PtrStore<V> {
            fn drop(&mut self) { self.raw.zeroize(); }
        }
        impl<V> ZeroizeOnDrop for PtrStore<V> {}
    "#;
    let parsed_ptr = ParsedSource::parse(bad_ptr).expect("parse ptr fixture");
    let ptr_findings =
        audit_ttl_store_hygiene(&AuditContext::new(&parsed_ptr).with_skip_cfg_test(true));
    assert!(
        ptr_findings
            .iter()
            .any(|f| f.kind == "unconditional_generic_zeroize_on_drop"),
        "expected unconditional_generic_zeroize_on_drop for `*mut V`, got: {ptr_findings:?}"
    );

    let bad_qself = r#"
        trait Holder { type Assoc; }
        struct AssocStore<V: Holder> {
            item: <V as Holder>::Assoc,
        }
        impl<V: Holder> Drop for AssocStore<V> {
            fn drop(&mut self) { self.item.zeroize(); }
        }
        impl<V: Holder> ZeroizeOnDrop for AssocStore<V> {}
    "#;
    let parsed_qself = ParsedSource::parse(bad_qself).expect("parse qself fixture");
    let qself_findings =
        audit_ttl_store_hygiene(&AuditContext::new(&parsed_qself).with_skip_cfg_test(true));
    assert!(
        qself_findings
            .iter()
            .any(|f| f.kind == "unconditional_generic_zeroize_on_drop"),
        "expected unconditional_generic_zeroize_on_drop for `<V as Holder>::Assoc`, got: {qself_findings:?}"
    );

    let bad_alias = r#"
        struct InnerStore<V> {
            val: V,
        }
        type StoreAlias<V> = InnerStore<V>;
        impl<V> Drop for InnerStore<V> {
            fn drop(&mut self) { self.val.zeroize(); }
        }
        impl<V> ZeroizeOnDrop for StoreAlias<V> {}
    "#;
    let parsed_alias = ParsedSource::parse(bad_alias).expect("parse alias fixture");
    let alias_findings =
        audit_ttl_store_hygiene(&AuditContext::new(&parsed_alias).with_skip_cfg_test(true));
    assert!(
        alias_findings
            .iter()
            .any(|f| f.kind == "unconditional_generic_zeroize_on_drop"),
        "expected unconditional_generic_zeroize_on_drop for `StoreAlias<V>`, got: {alias_findings:?}"
    );

    let cyclic_alias = r#"
        type CycleA<V> = CycleB<V>;
        type CycleB<V> = CycleA<V>;
        impl<V> ZeroizeOnDrop for CycleA<V> {}
    "#;
    let parsed_cycle = ParsedSource::parse(cyclic_alias).expect("parse cyclic alias fixture");
    let _ = audit_ttl_store_hygiene(&AuditContext::new(&parsed_cycle).with_skip_cfg_test(true));

    let clean_alias = r#"
        struct CleanStore<V> {
            val: V,
        }
        type CleanAlias<V> = CleanStore<V>;
        impl<V> Drop for CleanStore<V> {
            fn drop(&mut self) { self.val.zeroize(); }
        }
        impl<V: ZeroizeOnDrop> ZeroizeOnDrop for CleanAlias<V> {}
    "#;
    let parsed_clean = ParsedSource::parse(clean_alias).expect("parse clean alias fixture");
    let clean_findings =
        audit_ttl_store_hygiene(&AuditContext::new(&parsed_clean).with_skip_cfg_test(true));
    assert!(
        !clean_findings
            .iter()
            .any(|f| f.kind == "unconditional_generic_zeroize_on_drop"),
        "expected no unconditional_generic_zeroize_on_drop for bounded alias, got: {clean_findings:?}"
    );
}
