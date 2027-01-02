use super::*;

const SECRET_V1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECRET_V2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SECRET_BAD: &str = "ccccccccccccccccccccccccccccccccccccccccccc";

fn scope(raw: &str) -> ApiKeyScope {
    ApiKeyScope::parse(raw).unwrap()
}

#[test]
fn parse_api_key_enforces_env_prefix_key_id_charset_and_secret_length() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("api_keys.rs"))
        .expect("api_keys.rs must parse cleanly");
    ast.assert_non_exhaustive("src/api_keys.rs", &["ApiKeyError"])
        .expect("حارس #[non_exhaustive] على ApiKeyError");
    ast.assert_newtype_private("src/api_keys.rs", "ApiKeyScope")
        .expect("حارس خصوصية الحقل الداخلي في ApiKeyScope");
    ast.assert_newtype_private("src/api_keys.rs", "IssuedApiKey")
        .expect("حارس خصوصية الحقل الداخلي في IssuedApiKey");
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
    for bad_scope in ["", "   ", "read write", "read\nwrite", "read\0write"] {
        assert_eq!(
            ApiKeyScope::parse(bad_scope).unwrap_err(),
            ApiKeyError::MalformedFormat
        );
    }
    assert_eq!(
        ParsedApiKey::parse("sk_live_k01_too_short").unwrap_err(),
        ApiKeyError::WeakSecret
    );
}

fn count_differing_bytes_and_bits(a: &[u8; 32], b: &[u8; 32]) -> (usize, u32) {
    let mut diff_bytes = 0usize;
    let mut diff_bits = 0u32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let d = x ^ y;
        if d != 0 {
            diff_bytes += 1;
            diff_bits += d.count_ones();
        }
    }
    (diff_bytes, diff_bits)
}

#[test]
fn pae_digest_binds_env_prefix_and_prevents_concatenation_ambiguity() {
    let pepper = [0x42; 32];
    let other_pepper = [0x43; 32];
    let distinct_secret = "S3cr3t_API_Key_Material_0123456789_ABCDEFGHIJ";
    let d1 = educational_keyed_digest(&pepper, "sk_live", "k01", distinct_secret);
    let d1_repeat = educational_keyed_digest(&pepper, "sk_live", "k01", distinct_secret);
    assert_eq!(d1, d1_repeat, "digest must be deterministic");

    // 1) ربط الفلفل وبادئة البيئة ومنع تصادم الحدود (PAE)
    assert_ne!(
        d1,
        educational_keyed_digest(&other_pepper, "sk_live", "k01", distinct_secret)
    );
    assert_ne!(
        d1,
        educational_keyed_digest(&pepper, "sk_test", "k01", distinct_secret)
    );
    assert_ne!(
        educational_keyed_digest(&pepper, "sk_live", "ab", "c"),
        educational_keyed_digest(&pepper, "sk_live", "a", "bc")
    );

    // 2) أحادية الاتجاه: لا يجوز تسريب السرّ الخام أو الفلفل أو XOR بسيط داخل البصمة
    assert_ne!(d1, [0u8; 32], "digest must not be all-zero");
    assert!(d1[..16].iter().any(|&b| b != 0) && d1[16..].iter().any(|&b| b != 0));
    let secret_bytes = distinct_secret.as_bytes();
    for win in secret_bytes.windows(4) {
        assert!(
            !d1.windows(4).any(|w| w == win),
            "API key fingerprint must never leak plaintext secret bytes"
        );
    }
    let mut xor_bypass = [0u8; 32];
    for i in 0..32 {
        xor_bypass[i] = secret_bytes[i] ^ pepper[i];
    }
    assert_ne!(
        d1, xor_bypass,
        "trivial XOR with pepper is not a one-way cryptographic digest"
    );

    // 3) أثر الانهيار (Avalanche): تغيير بت واحد في السرّ أو الفلفل يغيّر عددًا كبيرًا من البايتات والبتات
    let flipped_secret = "S3cr3t_API_Key_Material_0123456789_ABCDEFGHIK";
    let d_flipped_secret = educational_keyed_digest(&pepper, "sk_live", "k01", flipped_secret);
    let (s_bytes, s_bits) = count_differing_bytes_and_bits(&d1, &d_flipped_secret);
    assert!(
        s_bytes >= 16 && s_bits >= 64,
        "1-char secret change must trigger cryptographic avalanche (got {s_bytes} bytes, {s_bits} bits)"
    );
    let mut flipped_pepper = pepper;
    flipped_pepper[31] ^= 0x01;
    let d_flipped_pepper =
        educational_keyed_digest(&flipped_pepper, "sk_live", "k01", distinct_secret);
    let (p_bytes, p_bits) = count_differing_bytes_and_bits(&d1, &d_flipped_pepper);
    assert!(
        p_bytes >= 16 && p_bits >= 64,
        "1-bit pepper change must trigger cryptographic avalanche (got {p_bytes} bytes, {p_bits} bits)"
    );
}

fn assert_ct_digest_eq_ast_guard() {
    let crypto_src = include_str!("api_keys/crypto.rs");
    let crypto_ast = ex_guard_kit::ParsedSource::parse(crypto_src)
        .expect("api_keys/crypto.rs must parse cleanly");
    let ct_contract = ex_guard_kit::DrillContract::new("src/api_keys/crypto.rs")
        .require_ct_eq_fn("ct_digest_eq")
        .forbid_call_in_fn("ct_digest_eq", "ct_digest_eq");
    assert!(
        ct_contract
            .verify(
                "pub fn ct_digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool { \
                 let mut diff = 0u8; \
                 for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; } \
                 std::hint::black_box(diff) == 0 }"
            )
            .is_ok(),
        "يجب أن يقبل حارس الثبات الزمني تنفيذًا بتّيًا سليمًا بـ `^` و`|` و`black_box`"
    );
    ct_contract.assert_rejects_bypasses(&[
        (
            "مقارنة قصيرة الدائرة بـ ==",
            "pub fn ct_digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool { a == b }",
        ),
        (
            "مقارنة قصيرة الدائرة عبر .eq()",
            "pub fn ct_digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool { a.eq(b) }",
        ),
        (
            "خروج مبكر بـ return داخل حلقة المقارنة",
            "pub fn ct_digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool { \
             let mut diff = 0u8; \
             for (&x, &y) in a.iter().zip(b.iter()) { \
                 if x != y { return false; } \
                 diff |= x ^ y; \
             } \
             std::hint::black_box(diff) == 0 }",
        ),
        (
            "خروج مبكر بـ break داخل حلقة المقارنة",
            "pub fn ct_digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool { \
             let mut diff = 0u8; \
             for (&x, &y) in a.iter().zip(b.iter()) { \
                 diff |= x ^ y; \
                 if diff != 0 { break; } \
             } \
             std::hint::black_box(diff) == 0 }",
        ),
    ]);

    assert!(ct_digest_eq(&[0x11; 32], &[0x11; 32]));
    assert!(!ct_digest_eq(&[0x11; 32], &[0x12; 32]));
    ct_contract
        .verify_parsed(crypto_src, &crypto_ast)
        .expect("حارس الثبات الزمني على ct_digest_eq في src/api_keys/crypto.rs");
}

#[test]
fn verify_checks_mac_first_in_constant_time_and_hides_state_oracles() {
    rl_test_utils::assert_zeroize_on_drop::<ApiKeyRecord>();
    rl_test_utils::assert_zeroize_on_drop::<ApiKeyStore>();
    rl_test_utils::assert_zeroize_on_drop::<ApiKeyPepper>();
    rl_test_utils::assert_zeroize_on_drop::<CtDigest32>();
    rl_test_utils::assert_zeroize_on_drop::<IssuedApiKey>();
    assert_ne!(ApiKeyError::RngUnavailable, ApiKeyError::CapacityExceeded);

    let mut store = ApiKeyStore::try_with_capacity(ApiKeyPepper::new([0xA5; 32]), 2).unwrap();
    assert_eq!(store.max_entries(), 2);
    let key = store
        .issue(
            "sk_live",
            "k-01",
            "svc-billing",
            SECRET_V1,
            &[scope("invoices:read")],
            Some(2_000),
        )
        .unwrap();
    let key_dbg = format!("{key:?}");
    assert!(key_dbg.contains("[REDACTED]"));
    assert!(!key_dbg.contains(SECRET_V1));
    let store_dbg = format!("{store:?}");
    assert!(store_dbg.contains("[REDACTED]"));
    assert!(store_dbg.contains("record_count: 1"));
    assert!(store_dbg.contains("max_entries: 2"));
    assert!(!store_dbg.contains("165"));
    assert!(!store_dbg.contains("k-01"));
    assert!(!store_dbg.contains(SECRET_V1));

    assert_ct_digest_eq_ast_guard();

    // 1) نجاح بنطاق مسموح مع استعارة صفرية النسخ VerifiedApiKey<'_>
    let verified: VerifiedApiKey<'_> = store
        .verify(key.expose_once(), "invoices:read", 1_000)
        .unwrap();
    assert_eq!(verified.owner_id(), "svc-billing");
    assert_eq!(verified.key_id(), "k-01");
    assert!(verified.scopes().contains("invoices:read"));
    assert_eq!(store.watermark(), Some(1_000));

    // 2) MAC-first: غياب key_id أو تبديل env_prefix أو سرّ مزوّر (حتى بعد انتهاء الصلاحية/نطاق خاطئ)
    // يعيد نفس الخطأ المعتم InvalidKey دون كشف الحالة ودون تلويث العلامة المائية!
    let unknown = format!("sk_live_k-unknown_{SECRET_BAD}");
    assert_eq!(
        store.verify(&unknown, "invoices:read", 9_999),
        Err(ApiKeyError::InvalidKey)
    );
    let swapped_prefix = key.expose_once().replacen("sk_live_", "sk_test_", 1);
    assert_eq!(
        store.verify(&swapped_prefix, "invoices:read", 9_999),
        Err(ApiKeyError::InvalidKey)
    );
    let forged = format!("sk_live_k-01_{SECRET_BAD}");
    assert_eq!(
        store.verify(&forged, "admin:delete", 9_999),
        Err(ApiKeyError::InvalidKey)
    );
    assert_eq!(store.watermark(), Some(1_000));

    // 3) بعد صحة البصمة: فحص النطاق (بصفر تخصيص) والانتهاء دون تلويث العلامة المائية عند الرفض
    assert_eq!(
        store.verify(key.expose_once(), "admin:delete", 1_000),
        Err(ApiKeyError::MissingScope)
    );
    assert_eq!(
        store.verify(key.expose_once(), "invoices:read", 2_000),
        Err(ApiKeyError::Expired)
    );
    assert_eq!(
        store.verify(key.expose_once(), "invoices:read", u64::MAX),
        Err(ApiKeyError::Expired)
    );
    // جميع محاولات التحقق المرفوضة تحافظ على العلامة المائية دون تغيير.
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(store.prune_expired(u64::MAX), 0);
    assert_eq!(store.watermark(), Some(1_000));

    // 4) التحقق من سقف السعة وتقليم المنتهي مع احترام العلامة المائية الرتيبة وحارس الأفق
    let perm_key = store
        .issue(
            "sk_live",
            "k-perm",
            "svc-billing",
            SECRET_V2,
            &[scope("invoices:read")],
            None,
        )
        .unwrap();
    assert_eq!(
        store.verify(perm_key.expose_once(), "admin:delete", u64::MAX),
        Err(ApiKeyError::MissingScope)
    );
    assert_eq!(
        store.verify(perm_key.expose_once(), "invoices:read", u64::MAX),
        Err(ApiKeyError::ClockOverflow)
    );
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(
        store
            .issue(
                "sk_live",
                "k-full",
                "svc-billing",
                SECRET_BAD,
                &[scope("invoices:read")],
                None
            )
            .unwrap_err(),
        ApiKeyError::CapacityExceeded
    );
    // التحقق الناجح للمفتاح الدائم عند 2_000 يقدّم العلامة المائية شرعيًا إلى 2_000.
    assert!(
        store
            .verify(perm_key.expose_once(), "invoices:read", 2_000)
            .is_ok()
    );
    assert_eq!(store.watermark(), Some(2_000));
    // تراجع الساعة إلى 1_500 لا يُحيي المفتاح المنتهي عند 2_000.
    assert_eq!(
        store.verify(key.expose_once(), "invoices:read", 1_500),
        Err(ApiKeyError::Expired)
    );
    // حتى عند تمرير طابع قديم (1_500)، العلامة المائية الرتيبة (2_000) تقلّم المفتاح المنتهي.
    assert_eq!(store.prune_expired(1_500), 1);
    assert_eq!(store.len(), 1);

    store.revoke("k-perm").unwrap();
    let forged_perm = format!("sk_live_k-perm_{SECRET_BAD}");
    assert_eq!(
        store.verify(&forged_perm, "invoices:read", 1_000),
        Err(ApiKeyError::InvalidKey)
    );
    assert_eq!(
        store.verify(perm_key.expose_once(), "invoices:read", u64::MAX),
        Err(ApiKeyError::Revoked)
    );
    assert_eq!(store.watermark(), Some(2_000));
}

#[test]
fn rotate_with_grace_supports_dual_key_window_and_rejects_invalid_rotations() {
    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0x5A; 32])).unwrap();
    for bad_id in ["", "k:01", "k_01", "k 01"] {
        assert_eq!(
            store
                .issue(
                    "sk_live",
                    bad_id,
                    "svc-billing",
                    SECRET_V1,
                    &[scope("read")],
                    None
                )
                .unwrap_err(),
            ApiKeyError::MalformedFormat
        );
    }

    let key_v1 = store
        .issue(
            "sk_live",
            "k01",
            "svc-billing",
            SECRET_V1,
            &[scope("invoices:read"), scope("invoices:write")],
            Some(2_000),
        )
        .unwrap();

    // رفض معرف غير صالح أو مكرر أو سرّ ضعيف أو فيضان الساعة دون إتلاف المفتاح القديم أو تلويث العلامة المائية
    assert_eq!(
        store
            .rotate_with_grace("k01", "bad:id", SECRET_V2, 1_000, 300)
            .unwrap_err(),
        ApiKeyError::MalformedFormat
    );
    assert_eq!(
        store
            .rotate_with_grace("k01", "k01", SECRET_V2, 1_000, 300)
            .unwrap_err(),
        ApiKeyError::DuplicateKeyId
    );
    assert_eq!(
        store
            .rotate_with_grace("k01", "k02", "short", 1_000, 300)
            .unwrap_err(),
        ApiKeyError::WeakSecret
    );
    assert_eq!(
        store
            .rotate_with_grace("k01", "k02", SECRET_V2, u64::MAX, 60)
            .unwrap_err(),
        ApiKeyError::ClockOverflow
    );
    assert_eq!(
        store
            .rotate_with_grace("k01", "k02", SECRET_V2, u64::MAX - 59, 60)
            .unwrap_err(),
        ApiKeyError::ClockOverflow
    );
    assert_eq!(store.watermark(), None);

    // تدوير سليم بنافذة سماح 300 ثانية (1000..1300): المفتاحان يعملان معًا
    let key_v2 = store
        .rotate_with_grace("k01", "k02", SECRET_V2, 1_000, 300)
        .unwrap();
    assert!(
        store
            .verify(key_v1.expose_once(), "invoices:read", 1_200)
            .is_ok()
    );
    assert!(
        store
            .verify(key_v2.expose_once(), "invoices:read", 1_200)
            .is_ok()
    );

    // عند 1300: ينتهي k01 ويبقى k02 نشطًا
    assert_eq!(
        store.verify(key_v1.expose_once(), "invoices:read", 1_300),
        Err(ApiKeyError::Expired)
    );
    assert!(
        store
            .verify(key_v2.expose_once(), "invoices:read", 1_300)
            .is_ok()
    );

    // رفض تدوير مفتاح منتهٍ أو ملغًى
    assert_eq!(
        store
            .rotate_with_grace("k01", "k03", SECRET_BAD, 1_300, 300)
            .unwrap_err(),
        ApiKeyError::Expired
    );
    store.revoke("k02").unwrap();
    assert_eq!(
        store
            .rotate_with_grace("k02", "k03", SECRET_BAD, 1_301, 300)
            .unwrap_err(),
        ApiKeyError::Revoked
    );
}
