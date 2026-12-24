use super::*;

const SECRET_V1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECRET_V2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SECRET_BAD: &str = "ccccccccccccccccccccccccccccccccccccccccccc";

#[test]
fn parse_api_key_enforces_env_prefix_key_id_charset_and_secret_length() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("api_keys.rs"))
        .expect("api_keys.rs must parse cleanly");
    ast.assert_non_exhaustive("src/api_keys.rs", &["ApiKeyError"])
        .expect("حارس #[non_exhaustive] على ApiKeyError");
    assert!(
        ast.struct_all_fields_private("ParsedApiKey", &["env_prefix", "key_id", "secret"]),
        "يجب أن تبقى جميع حقول ParsedApiKey خاصة لمنع تسريب السرّ أو تزوير التحليل"
    );
    assert!(
        ast.struct_all_fields_private(
            "ApiKeyRecord",
            &[
                "key_id",
                "owner_id",
                "env_prefix",
                "digest",
                "scopes",
                "status"
            ]
        ),
        "يجب أن تبقى جميع حقول ApiKeyRecord خاصة لمنع كشف البصمة أو تعديل الحالة مباشرة"
    );
    assert!(
        ast.struct_all_fields_private("VerifiedApiKey", &["key_id", "owner_id", "scopes"]),
        "يجب أن تبقى جميع حقول VerifiedApiKey خاصة لمنع التزوير"
    );

    // حراس التحايل الاصطناعي: التأكد من أن AST يرفض أي حقول secret أو digest أو revocation عامة
    for (struct_name, req_fields, bypass_src) in [
        (
            "ParsedApiKey",
            &["env_prefix", "key_id", "secret"][..],
            "pub struct ParsedApiKey<'a> { env_prefix: EnvPrefix, key_id: &'a str, pub secret: &'a str }",
        ),
        (
            "ApiKeyRecord",
            &[
                "key_id",
                "owner_id",
                "env_prefix",
                "digest",
                "scopes",
                "status",
            ][..],
            "pub struct ApiKeyRecord { key_id: String, owner_id: String, env_prefix: EnvPrefix, pub digest: [u8; 32], scopes: HashSet<String>, status: ApiKeyStatus }",
        ),
        (
            "ApiKeyRecord",
            &[
                "key_id",
                "owner_id",
                "env_prefix",
                "digest",
                "scopes",
                "status",
            ][..],
            "pub struct ApiKeyRecord { key_id: String, owner_id: String, env_prefix: EnvPrefix, digest: [u8; 32], scopes: HashSet<String>, pub status: ApiKeyStatus }",
        ),
        (
            "ApiKeyRecord",
            &[
                "key_id",
                "owner_id",
                "env_prefix",
                "digest",
                "scopes",
                "revoked",
            ][..],
            "pub struct ApiKeyRecord { key_id: String, owner_id: String, env_prefix: EnvPrefix, digest: [u8; 32], scopes: HashSet<String>, pub revoked: bool }",
        ),
    ] {
        let bypass_ast = ex_guard_kit::ParsedSource::parse(bypass_src)
            .expect("synthetic bypass fixture must parse");
        assert!(
            !bypass_ast.struct_all_fields_private(struct_name, req_fields),
            "AST guard must reject synthetic public-field bypass for {struct_name}: {bypass_src}"
        );
    }

    let valid = format!("sk_live_k-01-Prod_{SECRET_V1}");
    let parsed = ParsedApiKey::parse(&valid).unwrap();
    assert_eq!(parsed.env_prefix(), EnvPrefix::Live);
    assert_eq!(parsed.env_prefix().as_str(), "sk_live");
    assert_eq!(parsed.key_id(), "k-01-Prod");
    assert_eq!(parsed.secret(), SECRET_V1);
    let parsed_dbg = format!("{parsed:?}");
    assert!(parsed_dbg.contains("sk_live"));
    assert!(parsed_dbg.contains("k-01-Prod"));
    assert!(parsed_dbg.contains("[REDACTED]"));
    assert!(!parsed_dbg.contains(SECRET_V1));

    let test_key = format!("sk_test_t1_{SECRET_V2}");
    let parsed_test = ParsedApiKey::parse(&test_key).unwrap();
    assert_eq!(parsed_test.env_prefix(), EnvPrefix::Test);
    assert_eq!(parsed_test.key_id(), "t1");
    assert_eq!(parsed_test.secret(), SECRET_V2);

    assert_eq!(
        ParsedApiKey::parse(&format!("pk_live_k01_{SECRET_V1}")).unwrap_err(),
        ApiKeyError::MalformedFormat
    );
    for bad_id in ["", "k:01", "k/01", "k 01", "k.01", "مفتاح"] {
        assert_eq!(
            ParsedApiKey::parse(&format!("sk_live_{bad_id}_{SECRET_V1}")).unwrap_err(),
            ApiKeyError::MalformedFormat
        );
    }
    assert_eq!(
        ParsedApiKey::parse("sk_live_k01_too_short").unwrap_err(),
        ApiKeyError::WeakSecret
    );
}

#[test]
fn pae_digest_binds_env_prefix_and_prevents_concatenation_ambiguity() {
    let pepper = [0x42; 32];
    let other_pepper = [0x43; 32];
    assert_ne!(
        educational_keyed_digest(&pepper, "sk_live", "k01", SECRET_V1),
        educational_keyed_digest(&other_pepper, "sk_live", "k01", SECRET_V1)
    );
    assert_ne!(
        educational_keyed_digest(&pepper, "sk_live", "k01", SECRET_V1),
        educational_keyed_digest(&pepper, "sk_test", "k01", SECRET_V1)
    );
    assert_ne!(
        educational_keyed_digest(&pepper, "sk_live", "ab", "c"),
        educational_keyed_digest(&pepper, "sk_live", "a", "bc")
    );
}

#[test]
fn verify_checks_mac_first_in_constant_time_and_hides_state_oracles() {
    let mut store = ApiKeyStore::with_capacity([0xA5; 32], 2);
    assert_eq!(store.max_entries(), 2);
    let key = store
        .issue(
            "sk_live",
            "k-01",
            "svc-billing",
            SECRET_V1,
            &["invoices:read"],
            Some(2_000),
        )
        .unwrap();
    let store_dbg = format!("{store:?}");
    assert!(store_dbg.contains("[REDACTED]"));
    assert!(store_dbg.contains("record_count: 1"));
    assert!(store_dbg.contains("max_entries: 2"));
    assert!(!store_dbg.contains("165"));
    assert!(!store_dbg.contains(SECRET_V1));

    assert!(ct_digest_eq(&[0x11; 32], &[0x11; 32]));
    assert!(!ct_digest_eq(&[0x11; 32], &[0x12; 32]));

    // 1) نجاح بنطاق مسموح
    let verified = store.verify(&key, "invoices:read", 1_000).unwrap();
    assert_eq!(verified.owner_id(), "svc-billing");
    assert_eq!(verified.key_id(), "k-01");

    // 2) MAC-first: غياب key_id أو تبديل env_prefix أو سرّ مزوّر (حتى بعد انتهاء الصلاحية/نطاق خاطئ)
    // يعيد نفس الخطأ المعتم InvalidKey دون كشف الحالة!
    let unknown = format!("sk_live_k-unknown_{SECRET_BAD}");
    assert_eq!(
        store.verify(&unknown, "invoices:read", 1_000),
        Err(ApiKeyError::InvalidKey)
    );
    let swapped_prefix = key.replacen("sk_live_", "sk_test_", 1);
    assert_eq!(
        store.verify(&swapped_prefix, "invoices:read", 1_000),
        Err(ApiKeyError::InvalidKey)
    );
    let forged = format!("sk_live_k-01_{SECRET_BAD}");
    assert_eq!(
        store.verify(&forged, "admin:delete", 9_999),
        Err(ApiKeyError::InvalidKey)
    );

    // 3) بعد صحة البصمة: فحص النطاق (بصفر تخصيص) والانتهاء والإلغاء
    assert_eq!(
        store.verify(&key, "admin:delete", 1_000),
        Err(ApiKeyError::MissingScope)
    );
    assert_eq!(
        store.verify(&key, "invoices:read", 2_000),
        Err(ApiKeyError::Expired)
    );

    // 4) التحقق من سقف السعة وتقليم المنتهي
    let perm_key = store
        .issue(
            "sk_live",
            "k-perm",
            "svc-billing",
            SECRET_V2,
            &["invoices:read"],
            None,
        )
        .unwrap();
    assert_eq!(
        store.issue(
            "sk_live",
            "k-full",
            "svc-billing",
            SECRET_BAD,
            &["invoices:read"],
            None
        ),
        Err(ApiKeyError::CapacityExceeded)
    );
    assert_eq!(store.prune_expired(2_000), 1);
    assert_eq!(store.len(), 1);
    assert!(store.verify(&perm_key, "invoices:read", 2_000).is_ok());

    store.revoke("k-perm").unwrap();
    let forged_perm = format!("sk_live_k-perm_{SECRET_BAD}");
    assert_eq!(
        store.verify(&forged_perm, "invoices:read", 1_000),
        Err(ApiKeyError::InvalidKey)
    );
    assert_eq!(
        store.verify(&perm_key, "invoices:read", 1_000),
        Err(ApiKeyError::Revoked)
    );
}

#[test]
fn rotate_with_grace_supports_dual_key_window_and_rejects_invalid_rotations() {
    let mut store = ApiKeyStore::new([0x5A; 32]);
    for bad_id in ["", "k:01", "k_01", "k 01"] {
        assert_eq!(
            store.issue("sk_live", bad_id, "svc-billing", SECRET_V1, &["read"], None),
            Err(ApiKeyError::MalformedFormat)
        );
    }

    let key_v1 = store
        .issue(
            "sk_live",
            "k01",
            "svc-billing",
            SECRET_V1,
            &["invoices:read", "invoices:write"],
            Some(2_000),
        )
        .unwrap();

    // رفض معرف غير صالح أو مكرر أو سرّ ضعيف دون إتلاف المفتاح القديم
    assert_eq!(
        store.rotate_with_grace("k01", "bad:id", SECRET_V2, 1_000, 300),
        Err(ApiKeyError::MalformedFormat)
    );
    assert_eq!(
        store.rotate_with_grace("k01", "k01", SECRET_V2, 1_000, 300),
        Err(ApiKeyError::DuplicateKeyId)
    );
    assert_eq!(
        store.rotate_with_grace("k01", "k02", "short", 1_000, 300),
        Err(ApiKeyError::WeakSecret)
    );

    // تدوير سليم بنافذة سماح 300 ثانية (1000..1300): المفتاحان يعملان معًا
    let key_v2 = store
        .rotate_with_grace("k01", "k02", SECRET_V2, 1_000, 300)
        .unwrap();
    assert!(store.verify(&key_v1, "invoices:read", 1_200).is_ok());
    assert!(store.verify(&key_v2, "invoices:read", 1_200).is_ok());

    // عند 1300: ينتهي k01 ويبقى k02 نشطًا
    assert_eq!(
        store.verify(&key_v1, "invoices:read", 1_300),
        Err(ApiKeyError::Expired)
    );
    assert!(store.verify(&key_v2, "invoices:read", 1_300).is_ok());

    // رفض تدوير مفتاح منتهٍ أو ملغًى
    assert_eq!(
        store.rotate_with_grace("k01", "k03", SECRET_BAD, 1_300, 300),
        Err(ApiKeyError::Expired)
    );
    store.revoke("k02").unwrap();
    assert_eq!(
        store.rotate_with_grace("k02", "k03", SECRET_BAD, 1_301, 300),
        Err(ApiKeyError::Revoked)
    );
}
