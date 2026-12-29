use super::*;

fn kid(raw: &str) -> ApiKeyId {
    ApiKeyId::parse(raw).unwrap()
}

fn owner(raw: &str) -> OwnerId {
    OwnerId::parse(raw).unwrap()
}

fn scope(raw: &str) -> ApiKeyScope {
    ApiKeyScope::parse(raw).unwrap()
}

fn issue_live(
    store: &mut ApiKeyStore,
    id: &str,
    own: &str,
    entropy: &[u8; 32],
    scope_name: &str,
    exp: Option<u64>,
) -> Result<IssuedApiKey, ApiKeyError> {
    store.issue(
        EnvPrefix::Live,
        &kid(id),
        &owner(own),
        entropy,
        &[scope(scope_name)],
        exp,
    )
}

#[test]
fn api_key_issue_verify_scope_and_zero_downtime_rotation() {
    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0xA5; 32])).unwrap();
    let entropy_v1 = [0x12; 32];
    let entropy_v2 = [0x34; 32];

    let key_v1 = store
        .issue(
            EnvPrefix::Live,
            &kid("k01"),
            &owner("svc-billing"),
            &entropy_v1,
            &[scope("invoices:read"), scope("invoices:write")],
            Some(2000),
        )
        .unwrap();

    // 1) التحقق بنطاق مسموح ينجح
    let verified = store
        .verify(key_v1.expose_once(), "invoices:read", 1000)
        .unwrap();
    assert_eq!(verified.owner_id(), "svc-billing");
    assert_eq!(verified.key_id(), "k01");
    assert!(verified.scopes().contains("invoices:read"));

    // 2) رفض نطاق غير ممنوح (أقل صلاحية) بصفر تخصيص كومة
    assert_eq!(
        store.verify(key_v1.expose_once(), "admin:delete", 1000),
        Err(ApiKeyError::MissingScope)
    );

    // 3) رفض سرّ مزوّر بنفس key_id بخطأ واحد معتم
    let forged = format!("sk_live_k01_{}", base64url_encode(&[0xFF; 32]));
    assert_eq!(
        store.verify(&forged, "invoices:read", 1000),
        Err(ApiKeyError::InvalidKey)
    );

    // 4) تدوير بلا توقف: نافذة سماح 300 ثانية (1000 -> 1300) يعمل فيها المفتاحان معًا
    let key_v2 = store
        .rotate_with_grace("k01", "k02", &entropy_v2, 1000, 300, Some(5000))
        .unwrap();
    assert!(
        store
            .verify(key_v1.expose_once(), "invoices:read", 1200)
            .is_ok()
    );
    assert!(
        store
            .verify(key_v2.expose_once(), "invoices:read", 1200)
            .is_ok()
    );

    // 5) بعد انتهاء نافذة السماح (1300): ينتهي k01 ويبقى k02 نشطًا
    assert_eq!(
        store.verify(key_v1.expose_once(), "invoices:read", 1300),
        Err(ApiKeyError::Expired)
    );
    assert!(
        store
            .verify(key_v2.expose_once(), "invoices:read", 1300)
            .is_ok()
    );

    // 6) تقليم k01 بعد نافذة السماح يزيله من كومة الانتهاء ويبقي k02
    assert_eq!(store.prune_expired(1300), 1);
    assert_eq!(store.len(), 1);
    assert_eq!(
        store.verify(key_v1.expose_once(), "invoices:read", 1301),
        Err(ApiKeyError::InvalidKey)
    );
    assert_eq!(
        store.verify(key_v2.expose_once(), "invoices:read", 5000),
        Err(ApiKeyError::Expired)
    );

    // 7) الإلغاء الفوري لـ k02
    store.revoke("k02").unwrap();
    assert_eq!(
        store.verify(key_v2.expose_once(), "invoices:read", 5001),
        Err(ApiKeyError::Revoked)
    );
}

#[test]
fn verify_hides_existence_prefix_revocation_and_expiry_oracles_before_mac() {
    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0xA5; 32])).unwrap();
    let secret_active = [0x11; 32];
    let secret_revoked = [0x22; 32];
    let secret_expired = [0x33; 32];
    let wrong_secret_b64 = base64url_encode(&[0xEE; 32]);

    let active_key = issue_live(
        &mut store,
        "k-active",
        "svc-a",
        &secret_active,
        "read",
        Some(2000),
    )
    .unwrap();
    let revoked_key = issue_live(
        &mut store,
        "k-revoked",
        "svc-a",
        &secret_revoked,
        "read",
        Some(2000),
    )
    .unwrap();
    store.revoke("k-revoked").unwrap();
    let expired_key = issue_live(
        &mut store,
        "k-expired",
        "svc-a",
        &secret_expired,
        "read",
        Some(500),
    )
    .unwrap();

    // 1) key_id غير موجود -> InvalidKey
    let unknown = format!("sk_live_k-unknown_{wrong_secret_b64}");
    assert_eq!(
        store.verify(&unknown, "read", 1000),
        Err(ApiKeyError::InvalidKey)
    );

    // 2) تبديل env_prefix مع نفس السر الحقيقي -> InvalidKey (مربوط تشفيريًا عبر PAE)
    let swapped_prefix = active_key.expose_once().replacen("sk_live_", "sk_test_", 1);
    assert_eq!(
        store.verify(&swapped_prefix, "read", 1000),
        Err(ApiKeyError::InvalidKey)
    );

    // 3) سر خاطئ على مفتاح مُلغًى -> InvalidKey (وليس Revoked!)
    let forged_revoked = format!("sk_live_k-revoked_{wrong_secret_b64}");
    assert_eq!(
        store.verify(&forged_revoked, "read", 1000),
        Err(ApiKeyError::InvalidKey)
    );

    // 4) سر خاطئ على مفتاح منتهي الصلاحية -> InvalidKey (وليس Expired!)
    let forged_expired = format!("sk_live_k-expired_{wrong_secret_b64}");
    assert_eq!(
        store.verify(&forged_expired, "read", 1000),
        Err(ApiKeyError::InvalidKey)
    );

    // 5) بعد إثبات السر الحقيقي عبر MAC: تُعاد أخطاء الحالة الدقيقة
    assert_eq!(
        store.verify(revoked_key.expose_once(), "read", 1000),
        Err(ApiKeyError::Revoked)
    );
    assert_eq!(
        store.verify(expired_key.expose_once(), "read", 1000),
        Err(ApiKeyError::Expired)
    );
    assert_eq!(
        store.verify(active_key.expose_once(), "write", 1000),
        Err(ApiKeyError::MissingScope)
    );
}

#[test]
fn mac_binds_env_prefix_and_prevents_pae_concatenation_ambiguity() {
    let pepper = ApiKeyPepper::new([0x42; 32]);
    let secret = base64url_encode(&[0x77; 32]);

    let live_mac = compute_api_key_mac(&pepper, "sk_live", "k01", &secret);
    let test_mac = compute_api_key_mac(&pepper, "sk_test", "k01", &secret);
    assert_ne!(live_mac, test_mac);

    assert_ne!(
        compute_api_key_mac(&pepper, "sk_live", "ab", "c"),
        compute_api_key_mac(&pepper, "sk_live", "a", "bc")
    );
}

#[test]
fn parse_validates_key_id_charset_owner_id_and_base64url_secret_entropy() {
    let valid_secret = base64url_encode(&[0xAB; MIN_API_KEY_SECRET_BYTES]);

    // معرّفات تحتوي على أحرف ASCII أبجدية رقمية و '-' مقبولة
    let raw_valid = format!("sk_live_k-01-Prod_{valid_secret}");
    let parsed = ParsedApiKey::parse(&raw_valid).unwrap();
    assert_eq!(parsed.env_prefix(), ApiKeyEnv::Live);
    assert_eq!(parsed.env_prefix().as_str(), "sk_live");
    assert_eq!(std::mem::size_of::<ApiKeyEnv>(), 1);
    assert_eq!(parsed.key_id(), "k-01-Prod");
    assert_eq!(parsed.secret(), valid_secret);

    // ApiKeyId و OwnerId يرفضان القيم الفارغة أو غير الصالحة عند البناء
    for bad_id in ["", "k:01", "k/01", "k 01", "k.01", "k_01", "مفتاح"] {
        assert_eq!(
            ApiKeyId::parse(bad_id).unwrap_err(),
            ApiKeyError::MalformedFormat
        );
        assert_eq!(
            ParsedApiKey::parse(&format!("sk_live_{bad_id}_{valid_secret}")).unwrap_err(),
            ApiKeyError::MalformedFormat
        );
    }
    for bad_owner in ["", "   ", "owner a", "owner\nb", "owner\0c"] {
        assert_eq!(
            OwnerId::parse(bad_owner).unwrap_err(),
            ApiKeyError::MalformedFormat
        );
    }
    for bad_scope in ["", "   ", "read write", "read\nwrite", "read\0write"] {
        assert_eq!(
            ApiKeyScope::parse(bad_scope).unwrap_err(),
            ApiKeyError::MalformedFormat
        );
    }

    // سرّ غير صالح بترميز Base64url (حشو '=' أو محارف '+'/'/'/'!')
    let padded_secret = format!("{valid_secret}=");
    assert_eq!(
        ParsedApiKey::parse(&format!("sk_live_k01_{padded_secret}")).unwrap_err(),
        ApiKeyError::MalformedFormat
    );
    let non_b64url = format!("{}!", &valid_secret[..42]);
    assert_eq!(
        ParsedApiKey::parse(&format!("sk_live_k01_{non_b64url}")).unwrap_err(),
        ApiKeyError::MalformedFormat
    );
    let std_b64_chars = format!("{}+/", &valid_secret[..41]);
    assert_eq!(
        ParsedApiKey::parse(&format!("sk_live_k01_{std_b64_chars}")).unwrap_err(),
        ApiKeyError::MalformedFormat
    );

    // سرّ بترميز Base64url صالح لكنه أقل من 32 بايت (31 بايت)
    let short_secret = base64url_encode(&[0xAB; MIN_API_KEY_SECRET_BYTES - 1]);
    assert_eq!(
        ParsedApiKey::parse(&format!("sk_live_k01_{short_secret}")).unwrap_err(),
        ApiKeyError::WeakSecret
    );
}

#[test]
fn issue_rejects_duplicate_key_id_and_enforces_capacity_and_ttl_pruning() {
    let mut store = ApiKeyStore::try_with_capacity(ApiKeyPepper::new([0x5A; 32]), 2).unwrap();
    assert_eq!(store.max_entries(), 2);
    assert!(store.is_empty());

    let key_v1 = issue_live(
        &mut store,
        "k-01",
        "owner-a",
        &[0x10; 32],
        "read",
        Some(1_000),
    )
    .unwrap();

    // رفض تكرار key_id دون استبدال السجل الأصلي
    assert_eq!(
        issue_live(&mut store, "k-01", "owner-b", &[0x20; 32], "admin", None).unwrap_err(),
        ApiKeyError::DuplicateKeyId
    );
    let verified = store.verify(key_v1.expose_once(), "read", 100).unwrap();
    assert_eq!(verified.owner_id(), "owner-a");

    // إدراج مفتاح ثانٍ دائم يملأ السعة (2/2)
    let key_perm = issue_live(&mut store, "k-02", "owner-b", &[0x22; 32], "read", None).unwrap();
    assert_eq!(store.len(), 2);

    // رفض المفتاح الثالث تحت سياسة RejectOnFull
    assert_eq!(
        issue_live(
            &mut store,
            "k-03",
            "owner-c",
            &[0x33; 32],
            "read",
            Some(2_000)
        )
        .unwrap_err(),
        ApiKeyError::CapacityExceeded
    );

    // بعد تقليم المنتهي عند now=1000 يُزال k-01 فقط ويبقى الدائم k-02 ويُقبل k-03
    assert_eq!(store.prune_expired(1_000), 1);
    assert_eq!(store.len(), 1);
    assert!(store.verify(key_perm.expose_once(), "read", 1_000).is_ok());

    let key_v3 = issue_live(
        &mut store,
        "k-03",
        "owner-c",
        &[0x33; 32],
        "read",
        Some(2_000),
    )
    .unwrap();
    assert!(store.verify(key_v3.expose_once(), "read", 1_500).is_ok());
}

#[test]
fn rotate_with_grace_guards_revoked_expired_duplicate_and_invalid_ids_without_mutation() {
    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0x33; 32])).unwrap();

    issue_live(&mut store, "k-rev", "svc", &[0x01; 32], "read", Some(5000)).unwrap();
    store.revoke("k-rev").unwrap();
    issue_live(&mut store, "k-exp", "svc", &[0x02; 32], "read", Some(1000)).unwrap();
    issue_live(&mut store, "k-ok", "svc", &[0x03; 32], "read", Some(5000)).unwrap();

    // 1) تدوير مفتاح مُلغًى مرفوض ولا يُنشئ المفتاح الجديد ولا يعدّل القديم
    assert_eq!(
        store
            .rotate_with_grace("k-rev", "k-rev-2", &[0x11; 32], 1200, 300, Some(9000))
            .unwrap_err(),
        ApiKeyError::Revoked
    );
    assert!(!store.records.contains_key("k-rev-2"));
    assert_eq!(
        store.records.get("k-rev").unwrap().status(),
        ApiKeyStatus::Revoked
    );

    // 2) تدوير مفتاح منتهي الصلاحية مرفوض ولا يُنشئ المفتاح الجديد ولا يعدّل القديم
    assert_eq!(
        store
            .rotate_with_grace("k-exp", "k-exp-2", &[0x12; 32], 1000, 300, Some(9000))
            .unwrap_err(),
        ApiKeyError::Expired
    );
    assert!(!store.records.contains_key("k-exp-2"));
    assert_eq!(
        store.records.get("k-exp").unwrap().status(),
        ApiKeyStatus::Active {
            expires_at_unix: Some(1000)
        }
    );

    // 3) تدوير إلى new_key_id مكرّر مرفوض دون تعديل حالة القديم
    assert_eq!(
        store
            .rotate_with_grace("k-ok", "k-rev", &[0x13; 32], 1200, 300, Some(9000))
            .unwrap_err(),
        ApiKeyError::DuplicateKeyId
    );
    assert_eq!(
        store.records.get("k-ok").unwrap().status(),
        ApiKeyStatus::Active {
            expires_at_unix: Some(5000)
        }
    );

    // 4) تدوير إلى new_key_id غير صالح مرفوض دون تعديل حالة القديم
    assert_eq!(
        store
            .rotate_with_grace("k-ok", "bad:id", &[0x14; 32], 1200, 300, Some(9000))
            .unwrap_err(),
        ApiKeyError::MalformedFormat
    );
    assert_eq!(
        store.records.get("k-ok").unwrap().status(),
        ApiKeyStatus::Active {
            expires_at_unix: Some(5000)
        }
    );

    // 5) التدوير الصالح يطبّق new_expires_at_unix الصريح ويُقلّص صلاحية القديم بنافذة السماح
    let rotated = store
        .rotate_with_grace("k-ok", "k-ok-2", &[0x15; 32], 1200, 300, Some(8000))
        .unwrap();
    assert_eq!(
        store.records.get("k-ok").unwrap().status(),
        ApiKeyStatus::Active {
            expires_at_unix: Some(1500)
        }
    );
    assert_eq!(
        store.records.get("k-ok-2").unwrap().status(),
        ApiKeyStatus::Active {
            expires_at_unix: Some(8000)
        }
    );
    assert!(store.verify(rotated.expose_once(), "read", 7999).is_ok());
    assert_eq!(
        store.verify(rotated.expose_once(), "read", 8000),
        Err(ApiKeyError::Expired)
    );
}

#[test]
fn debug_output_redacts_secrets_and_pepper_and_types_zeroize() {
    use rl_test_utils::assert_zeroize_on_drop;
    assert_zeroize_on_drop::<ApiKeyPepper>();
    assert_zeroize_on_drop::<IssuedApiKey>();
    assert_zeroize_on_drop::<CtDigest32>();
    assert_zeroize_on_drop::<ApiKeyRecord>();
    assert_zeroize_on_drop::<ApiKeyStore>();

    let mut pepper = ApiKeyPepper::new([0x99; 32]);
    assert_eq!(format!("{pepper:?}"), "ApiKeyPepper([REDACTED])");
    pepper.zeroize();
    assert!(bool::from(pepper.ct_eq(&ApiKeyPepper::new([0u8; 32]))));

    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0x99; 32])).unwrap();
    let mut key = store
        .issue(
            EnvPrefix::Test,
            &kid("t1"),
            &owner("ci-bot"),
            &[0x55; 32],
            &[scope("read")],
            None,
        )
        .unwrap();
    assert_eq!(format!("{key:?}"), "IssuedApiKey([REDACTED])");

    let parsed = ParsedApiKey::parse(key.expose_once()).unwrap();
    let parsed_dbg = format!("{parsed:?}");
    assert!(parsed_dbg.contains("sk_test"));
    assert!(parsed_dbg.contains("t1"));
    assert!(parsed_dbg.contains("[REDACTED]"));
    assert!(!parsed_dbg.contains(parsed.secret()));
    assert!(!parsed_dbg.contains(key.expose_once()));

    let record = store.records.get("t1").unwrap();
    assert_eq!(record.key_id(), "t1");
    assert_eq!(record.owner_id(), "ci-bot");
    assert_eq!(record.env_prefix(), EnvPrefix::Test);
    assert!(record.scopes().contains("read"));
    let record_dbg = format!("{record:?}");
    assert!(record_dbg.contains("digest: CtDigest32([REDACTED])"));
    assert!(record_dbg.contains("t1"));
    assert!(record_dbg.contains("ci-bot"));
    assert!(record_dbg.contains("sk_test"));
    let raw_decimal = format!("{:?}", record.digest.as_bytes());
    assert!(!record_dbg.contains(&raw_decimal));
    let raw_hex_lower: String = record
        .digest
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let raw_hex_upper = raw_hex_lower.to_ascii_uppercase();
    assert!(!record_dbg.contains(&raw_hex_lower));
    assert!(!record_dbg.contains(&raw_hex_upper));
    for chunk in record.digest.as_bytes().as_chunks::<4>().0 {
        let chunk_hex_lower = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            chunk[0], chunk[1], chunk[2], chunk[3]
        );
        let chunk_hex_upper = chunk_hex_lower.to_ascii_uppercase();
        assert!(!record_dbg.contains(&chunk_hex_lower));
        assert!(!record_dbg.contains(&chunk_hex_upper));
        let chunk_decimal = format!("{}, {}, {}, {}", chunk[0], chunk[1], chunk[2], chunk[3]);
        assert!(!record_dbg.contains(&chunk_decimal));
    }

    let store_dbg = format!("{store:?}");
    assert!(store_dbg.contains("[REDACTED]"));
    assert!(store_dbg.contains("record_count: 1"));
    assert!(!store_dbg.contains("153"));
    assert!(!store_dbg.contains(parsed.secret()));

    key.zeroize();
    assert!(key.expose_once().is_empty());
}

#[test]
fn issue_and_rotate_with_grace_share_arc_metadata_without_reallocation() {
    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0x7E; 32])).unwrap();
    let _k1 = store
        .issue(
            EnvPrefix::Live,
            &kid("k-rot-1"),
            &owner("svc-payments"),
            &[0x11; 32],
            &[scope("payments:read"), scope("payments:write")],
            Some(4000),
        )
        .unwrap();
    let _k2 = store
        .rotate_with_grace("k-rot-1", "k-rot-2", &[0x22; 32], 1000, 300, Some(8000))
        .unwrap();

    let rec1 = store.records.get("k-rot-1").unwrap();
    let rec2 = store.records.get("k-rot-2").unwrap();

    // التدوير يتشارك owner_id و scopes عبر Arc::clone دون إعادة تخصيص
    assert_eq!(rec1.env_prefix(), EnvPrefix::Live);
    assert_eq!(rec2.env_prefix(), EnvPrefix::Live);
    assert!(Arc::ptr_eq(&rec1.owner_id, &rec2.owner_id));
    assert!(Arc::ptr_eq(&rec1.scopes, &rec2.scopes));
}

#[test]
fn stored_api_key_digest_is_one_way_never_contains_raw_secret_and_verifies_ct() {
    let pepper = ApiKeyPepper::new([0xC3; 32]);
    let wrong_pepper = ApiKeyPepper::new([0x3C; 32]);
    let mut store = ApiKeyStore::try_new(pepper).unwrap();
    let secret_entropy = [0x42; MIN_API_KEY_SECRET_BYTES];

    let issued = store
        .issue(
            EnvPrefix::Live,
            &kid("k-hash"),
            &owner("alice@example.com"),
            &secret_entropy,
            &[scope("orders:read")],
            Some(5_000),
        )
        .unwrap();

    let parsed = ParsedApiKey::parse(issued.expose_once()).unwrap();
    let record = store.records.get("k-hash").unwrap();
    let digest_bytes = record.digest.as_bytes();
    let digest_hex: String = digest_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let digest_b64 = base64url_encode(digest_bytes);

    // Stored digest is a 32-byte one-way HMAC-SHA256 output, never plaintext or length-prefixed secret.
    assert_eq!(digest_bytes.len(), 32);
    assert!(!digest_hex.contains(parsed.secret()));
    assert!(!digest_b64.contains(parsed.secret()));
    assert!(!digest_hex.contains("sk_live"));
    assert!(!digest_b64.contains("sk_live"));
    assert_ne!(digest_bytes, &secret_entropy);

    // Constant-time verification succeeds for the valid key and fails for wrong pepper or tampered secret.
    let expected = compute_api_key_mac(
        &ApiKeyPepper::new([0xC3; 32]),
        "sk_live",
        "k-hash",
        parsed.secret(),
    );
    assert!(bool::from(record.digest.ct_eq(&expected)));
    let wrong_pepper_mac = compute_api_key_mac(&wrong_pepper, "sk_live", "k-hash", parsed.secret());
    assert!(!bool::from(record.digest.ct_eq(&wrong_pepper_mac)));
    assert!(
        store
            .verify(issued.expose_once(), "orders:read", 1_000)
            .is_ok()
    );
}

#[test]
fn revoked_expiring_key_tombstone_survives_prune_and_blocks_resurrection() {
    let mut s = ApiKeyStore::try_new(ApiKeyPepper::new([0xD4; 32])).unwrap();
    let k = issue_live(&mut s, "k-rev", "svc", &[0x11; 32], "r", Some(2_000)).unwrap();
    let src = issue_live(&mut s, "k-src", "svc", &[0x22; 32], "r", Some(10_000)).unwrap();
    s.revoke("k-rev").unwrap();
    assert_eq!(s.prune_expired(5_000), 0);
    assert_eq!(s.len(), 2);
    let v = s.verify(k.expose_once(), "r", 5_000);
    assert_eq!(v, Err(ApiKeyError::Revoked));
    let (e, id, own, d, sc) = (
        EnvPrefix::Live,
        kid("k-rev"),
        owner("a"),
        [0x44; 32],
        [scope("r")],
    );
    let re = s.issue_at(e, &id, &own, &d, &sc, Some(9_000), 5_000);
    assert_eq!(re.unwrap_err(), ApiKeyError::DuplicateKeyId);
    let rot = s.rotate_with_grace("k-src", "k-rev", &[0x66; 32], 5_000, 300, Some(9_000));
    assert_eq!(rot.unwrap_err(), ApiKeyError::DuplicateKeyId);
    assert!(s.verify(src.expose_once(), "r", 5_500).is_ok());
}

#[path = "api_keys_watermark_tests.rs"]
mod watermark_tests;
