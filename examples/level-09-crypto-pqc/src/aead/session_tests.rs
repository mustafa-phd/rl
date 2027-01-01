use super::*;

#[test]
fn directional_sealer_and_opener_enforce_roles_rekey_overflow_and_anti_replay() {
    let master = [0x55u8; 32];
    let (init_sealer, mut init_opener) = derive_directional_channels_with_limit(
        SecretKey::new(master),
        PeerRole::Initiator,
        NonZeroU64::new(2).unwrap(),
    )
    .unwrap();
    let (resp_sealer, mut resp_opener) = derive_directional_channels_with_limit(
        SecretKey::new(master),
        PeerRole::Responder,
        NonZeroU64::new(2).unwrap(),
    )
    .unwrap();

    assert_eq!(init_sealer.emitted(), 0);
    assert_eq!(init_sealer.max_messages(), 2);
    assert_eq!(init_sealer.next_seq(), Some(0));
    assert!(!init_sealer.needs_rekey());
    assert_eq!(resp_opener.highest_seq(), None);

    let rendered_sealer = format!("{init_sealer:?}");
    assert!(rendered_sealer.contains("AeadSealer"));
    assert!(rendered_sealer.contains("[REDACTED]"));
    let rendered_opener = format!("{resp_opener:?}");
    assert!(rendered_opener.contains("AeadOpener"));
    assert!(rendered_opener.contains("[REDACTED]"));

    // تبادل ثنائي الاتجاه بين المبادر والمستجيب مع الانتقال الأفيني الإلزامي إلى RekeyNeeded عند بلوغ السقف
    let (ct_i0, seq_i0, step_i0) = init_sealer.seal(b"hdr-i0", b"from-init-0").unwrap();
    let init_sealer = step_i0.into_active().unwrap();
    let (ct_i1, seq_i1, step_i1) = init_sealer.seal(b"hdr-i1", b"from-init-1").unwrap();
    assert_eq!((seq_i0, seq_i1), (0, 1));
    assert!(step_i1.is_rekey_needed());
    let locked = step_i1.into_rekey_needed().unwrap();
    assert!(locked.needs_rekey());

    let (ct_r0, seq_r0, step_r0) = resp_sealer.seal(b"hdr-r0", b"from-resp-0").unwrap();
    assert_eq!(seq_r0, 0);
    assert!(!step_r0.is_rekey_needed());

    // انعكاس النص المشفّر (Reflection) على نفس الطرف يفشل بـ AuthenticationFailed ولا يحرّك النافذة
    assert_eq!(
        init_opener.open(seq_i0, b"hdr-i0", &ct_i0).unwrap_err(),
        AeadError::AuthenticationFailed
    );
    assert_eq!(init_opener.highest_seq(), None);

    // فتح الرسائل الصالحة على الطرف المقابل
    assert_eq!(
        init_opener
            .open(seq_r0, b"hdr-r0", &ct_r0)
            .unwrap()
            .as_slice(),
        b"from-resp-0"
    );
    assert_eq!(init_opener.highest_seq(), Some(0));

    // دعم الاستلام بغير ترتيب داخل نافذة 64 إطارًا (1 ثم 0) مع رفض إعادة التشغيل
    assert_eq!(
        resp_opener
            .open(seq_i1, b"hdr-i1", &ct_i1)
            .unwrap()
            .as_slice(),
        b"from-init-1"
    );
    assert_eq!(resp_opener.highest_seq(), Some(1));
    assert_eq!(
        resp_opener
            .open(seq_i0, b"hdr-i0", &ct_i0)
            .unwrap()
            .as_slice(),
        b"from-init-0"
    );
    assert_eq!(
        resp_opener.open(seq_i0, b"hdr-i0", &ct_i0).unwrap_err(),
        AeadError::ReplayDetected
    );
    assert_eq!(
        resp_opener.open(seq_i1, b"hdr-i1", &ct_i1).unwrap_err(),
        AeadError::ReplayDetected
    );

    // بعد بلوغ max_messages انتقلت القناة تلقائيًا إلى AeadSealer<RekeyNeeded>؛
    // نُدوّر المفتاح عبر rekey (يحفظ max_messages = 2)
    let rotated_sealer = locked.rekey(
        SecretKey::new([0x66u8; 32]),
        SecretKeyBytes::new([0x44u8; 12]),
    );
    assert_eq!(rotated_sealer.emitted(), 0);
    assert_eq!(rotated_sealer.max_messages(), 2);
    assert_eq!(rotated_sealer.next_seq(), Some(0));
    let mut rotated_opener = resp_opener.rekey(
        SecretKey::new([0x66u8; 32]),
        SecretKeyBytes::new([0x44u8; 12]),
    );
    assert_eq!(rotated_opener.highest_seq(), None);

    let (ct_new, seq_new, step_new) = rotated_sealer.seal(b"hdr-new", b"fresh-epoch").unwrap();
    let rotated_sealer = step_new.into_active().unwrap();
    assert_eq!(seq_new, 0);
    assert_eq!(
        rotated_opener
            .open(seq_new, b"hdr-new", &ct_new)
            .unwrap()
            .as_slice(),
        b"fresh-epoch"
    );
    // الرسالة القديمة لا تُفك تحت المفتاح الجديد
    assert_eq!(
        rotated_opener.open(1, b"hdr-i1", &ct_i1).unwrap_err(),
        AeadError::AuthenticationFailed
    );

    // rekey_with_limit يغيّر السقف
    let rotated_custom = rotated_sealer.rekey_with_limit(
        SecretKey::new([0x67u8; 32]),
        SecretKeyBytes::new([0x45u8; 12]),
        NonZeroU64::new(10).unwrap(),
    );
    assert_eq!(rotated_custom.max_messages(), 10);

    // استنفاد u64::MAX في AeadSealer::seal ينقل القناة تلقائيًا إلى SealerStep::RekeyNeeded
    let iv = [0x33u8; 12];
    let at_max = AeadSealer::starting_at(
        SecretKey::new([0x77u8; 32]),
        SecretKeyBytes::new(iv),
        u64::MAX,
    );
    let mut at_max_opener = AeadOpener::new(SecretKey::new([0x77u8; 32]), SecretKeyBytes::new(iv));
    let (ct_max, s_max, step_max) = at_max.seal(b"max", b"last").unwrap();
    assert_eq!(s_max, u64::MAX);
    assert!(step_max.is_rekey_needed());
    let locked_max = step_max.into_rekey_needed().unwrap();
    assert_eq!(locked_max.next_seq(), None);
    assert_eq!(
        at_max_opener
            .open(s_max, b"max", &ct_max)
            .unwrap()
            .as_slice(),
        b"last"
    );
}

#[test]
fn affine_seal_in_place_transitions_automatically_to_rekey_needed_and_roundtrips_open_in_place() {
    let master = [0x91u8; 32];
    let (sealer, _init_opener) = derive_directional_channels_with_limit(
        SecretKey::new(master),
        PeerRole::Initiator,
        NonZeroU64::new(2).unwrap(),
    )
    .unwrap();
    let (_resp_sealer, mut opener) = derive_directional_channels_with_limit(
        SecretKey::new(master),
        PeerRole::Responder,
        NonZeroU64::new(2).unwrap(),
    )
    .unwrap();

    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"frame-zero");
    let (seq0, step0) = sealer.seal_in_place(b"aad-0", &mut buf).unwrap();
    assert_eq!(seq0, 0);
    assert!(!step0.is_rekey_needed());
    opener.open_in_place(seq0, b"aad-0", &mut buf).unwrap();
    assert_eq!(buf.as_slice(), b"frame-zero");

    let sealer = step0.into_active().unwrap();
    buf.clear();
    buf.extend_from_slice(b"frame-one-final");
    let (seq1, step1) = sealer.seal_in_place(b"aad-1", &mut buf).unwrap();
    assert_eq!(seq1, 1);
    assert!(step1.is_rekey_needed());
    let locked = step1.into_rekey_needed().unwrap();
    assert_eq!(locked.emitted(), 2);
    assert!(locked.needs_rekey());

    opener.open_in_place(seq1, b"aad-1", &mut buf).unwrap();
    assert_eq!(buf.as_slice(), b"frame-one-final");
    // إعادة تشغيل نفس رقم التسلسل مرفوضة في open_in_place أيضًا
    assert_eq!(
        opener.open_in_place(seq1, b"aad-1", &mut buf).unwrap_err(),
        AeadError::ReplayDetected
    );

    // تدوير المفتاح يعيد القناة إلى Active مع حفظ max_messages = 2
    let rotated = locked.rekey(
        SecretKey::new([0x92u8; 32]),
        SecretKeyBytes::new([0x21u8; 12]),
    );
    let mut rotated_opener = AeadOpener::new(
        SecretKey::new([0x92u8; 32]),
        SecretKeyBytes::new([0x21u8; 12]),
    );
    buf.clear();
    buf.extend_from_slice(b"post-rekey");
    let (seq_new, step_new) = rotated.seal_in_place(b"aad-new", &mut buf).unwrap();
    assert_eq!(seq_new, 0);
    assert!(!step_new.is_rekey_needed());
    rotated_opener
        .open_in_place(seq_new, b"aad-new", &mut buf)
        .unwrap();
    assert_eq!(buf.as_slice(), b"post-rekey");

    // استنفاد u64::MAX ينقل القناة تلقائيًا إلى SealerStep::RekeyNeeded أيضًا
    let at_max = AeadSealer::starting_at(
        SecretKey::new([0x77u8; 32]),
        SecretKeyBytes::new([0x33u8; 12]),
        u64::MAX,
    );
    buf.clear();
    buf.extend_from_slice(b"u64-max-msg");
    let (seq_max, step_max) = at_max.seal_in_place(b"max", &mut buf).unwrap();
    assert_eq!(seq_max, u64::MAX);
    assert!(step_max.is_rekey_needed());
}

#[test]
fn opener_anti_replay_window_rejects_too_old_and_ignores_unauthenticated_forgeries() {
    let key_bytes = [0x88u8; 32];
    let iv = [0x22u8; 12];
    let mut sealer = AeadSealer::new(SecretKey::new(key_bytes), SecretKeyBytes::new(iv));
    let mut opener = AeadOpener::new(SecretKey::new(key_bytes), SecretKeyBytes::new(iv));

    let mut frames = Vec::new();
    for i in 0..70u64 {
        let (ct, seq, step) = sealer.seal(b"win", &i.to_be_bytes()).unwrap();
        sealer = step.into_active().unwrap();
        assert_eq!(seq, i);
        frames.push((seq, ct));
    }

    // إطار مزوّر برقم تسلسل مرتفع جدًا (10_000) يفشل المصادقة ولا يُزيح النافذة
    assert_eq!(
        opener.open(10_000, b"win", &frames[0].1).unwrap_err(),
        AeadError::AuthenticationFailed
    );
    assert_eq!(opener.highest_seq(), None);

    // قبول الإطار 65 يُثبّت النافذة عند [2..=65]
    assert_eq!(
        opener.open(65, b"win", &frames[65].1).unwrap().as_slice(),
        &65u64.to_be_bytes()
    );
    assert_eq!(opener.highest_seq(), Some(65));

    // الإطار 1 خارج نافذة 64 بت (delta = 64) -> ReplayDetected
    assert_eq!(
        opener.open(1, b"win", &frames[1].1).unwrap_err(),
        AeadError::ReplayDetected
    );
    // الإطار 2 عند حافة النافذة بالضبط (delta = 63) -> يُقبل مرة واحدة ثم يُرفض
    assert_eq!(
        opener.open(2, b"win", &frames[2].1).unwrap().as_slice(),
        &2u64.to_be_bytes()
    );
    assert_eq!(
        opener.open(2, b"win", &frames[2].1).unwrap_err(),
        AeadError::ReplayDetected
    );
}

#[test]
fn opener_enforces_ciphertext_bounds_saturation_and_mismatched_aad_without_advancing_window() {
    let key_bytes = [0x99u8; 32];
    let iv = [0x44u8; 12];
    let sealer = AeadSealer::new(SecretKey::new(key_bytes), SecretKeyBytes::new(iv));
    let mut opener = AeadOpener::new(SecretKey::new(key_bytes), SecretKeyBytes::new(iv));

    let plaintext0 = b"bounded-msg0";
    let (ct0, seq0, step) = sealer.seal(b"aad-0", plaintext0).unwrap();
    let sealer = step.into_active().unwrap();
    let (ct_empty, seq_empty, step) = sealer.seal(b"aad-empty", b"").unwrap();
    let sealer = step.into_active().unwrap();
    let plaintext2 = b"exact-cap-payload";
    let (ct2, seq2, _step) = sealer.seal(b"aad-2", plaintext2).unwrap();

    // 1) نصوص مبتورة (0 و 15 بايت) تُرفض في open و open_bounded و open_in_place دون تحريك النافذة
    for bad_len in [0usize, AES_GCM_TAG_LEN - 1] {
        let mut short = vec![0xAAu8; bad_len];
        let expected = AeadError::CiphertextTooShort {
            ciphertext_len: bad_len,
            min_ciphertext_len: AES_GCM_TAG_LEN,
        };
        assert_eq!(opener.open(seq0, b"aad-0", &short).unwrap_err(), expected);
        assert_eq!(
            opener.open_bounded(seq0, b"aad-0", &short, 64).unwrap_err(),
            expected
        );
        assert_eq!(
            opener
                .open_in_place(seq0, b"aad-0", &mut short)
                .unwrap_err(),
            expected
        );
        assert_eq!(opener.highest_seq(), None);
    }

    // 2) نص متضخّم يتجاوز سقف open_bounded أو سقف DEFAULT_MAX_PLAINTEXT_LEN في open يُرفض دون تحريك النافذة
    assert_eq!(
        opener.open_bounded(seq0, b"aad-0", &ct0, 8).unwrap_err(),
        AeadError::CiphertextTooLarge {
            ciphertext_len: ct0.len(),
            max_ciphertext_len: 8 + AES_GCM_TAG_LEN,
        }
    );
    assert_eq!(opener.highest_seq(), None);

    let oversized_default = vec![0xBBu8; DEFAULT_MAX_PLAINTEXT_LEN + AES_GCM_TAG_LEN + 1];
    assert_eq!(
        opener.open(seq0, b"aad-0", &oversized_default).unwrap_err(),
        AeadError::CiphertextTooLarge {
            ciphertext_len: oversized_default.len(),
            max_ciphertext_len: DEFAULT_MAX_PLAINTEXT_LEN + AES_GCM_TAG_LEN,
        }
    );
    assert_eq!(opener.highest_seq(), None);

    // 3) عدم تطابق AAD يُرفض بـ AuthenticationFailed دون تحريك النافذة
    assert_eq!(
        opener.open(seq0, b"wrong-aad", &ct0).unwrap_err(),
        AeadError::AuthenticationFailed
    );
    assert_eq!(
        opener
            .open_bounded(seq0, b"wrong-aad", &ct0, 64)
            .unwrap_err(),
        AeadError::AuthenticationFailed
    );
    assert_eq!(opener.highest_seq(), None);

    // 4) max_plaintext = usize::MAX لا يسبب فيضانًا حسابيًا بفضل saturating_add(AES_GCM_TAG_LEN)
    assert_eq!(
        opener
            .open_bounded(seq0, b"aad-0", &ct0, usize::MAX)
            .unwrap()
            .as_slice(),
        plaintext0
    );
    assert_eq!(opener.highest_seq(), Some(seq0));

    // 5) نص واضح فارغ عند max_plaintext = 0 يُقبل بنجاح (طول النص المشفّر = AES_GCM_TAG_LEN بالضبط)
    assert_eq!(
        opener
            .open_bounded(seq_empty, b"aad-empty", &ct_empty, 0)
            .unwrap()
            .as_slice(),
        b""
    );
    assert_eq!(opener.highest_seq(), Some(seq_empty));

    // 6) فشل لاحق بعد تهيئة النافذة لا يغيّر highest_seq()، ثم ينجح الفتح عند السقف المطابق تمامًا
    assert_eq!(
        opener.open(seq2, b"wrong-aad-2", &ct2).unwrap_err(),
        AeadError::AuthenticationFailed
    );
    assert_eq!(
        opener
            .open_bounded(seq2, b"aad-2", &ct2, plaintext2.len() - 1)
            .unwrap_err(),
        AeadError::CiphertextTooLarge {
            ciphertext_len: ct2.len(),
            max_ciphertext_len: plaintext2.len() - 1 + AES_GCM_TAG_LEN,
        }
    );
    assert_eq!(opener.highest_seq(), Some(seq_empty));

    assert_eq!(
        opener
            .open_bounded(seq2, b"aad-2", &ct2, plaintext2.len())
            .unwrap()
            .as_slice(),
        plaintext2
    );
    assert_eq!(opener.highest_seq(), Some(seq2));
}

#[test]
fn sealer_seal_in_place_fails_closed_on_undersized_secret_stack_buf_without_mutating_bytes() {
    use super::super::oneshot::SecretStackBuf;

    let key = SecretKey::new([0x3Au8; 32]);
    let iv = SecretKeyBytes::new([0x5Cu8; 12]);
    let mut sealer = AeadSealer::new(key, iv);
    let original = b"plain-secret-payload";

    // السعة 35 بايت = 20 (نص واضح) + 15 (أقل ببايت واحد من AES_GCM_TAG_LEN)
    let mut undersized = SecretStackBuf::<{ 20 + AES_GCM_TAG_LEN - 1 }>::new();
    undersized.try_extend_from_slice(original).unwrap();

    // التحقق من seal_in_place_raw مباشرةً للتأكد أيضًا من عدم استهلاك قيمة `Nonce` قبل التحقق من السعة
    assert_eq!(
        sealer.seal_in_place_raw(b"aad", &mut undersized),
        Err(AeadError::EncryptionFailed)
    );
    assert_eq!(undersized.len(), original.len());
    assert_eq!(undersized.as_bytes(), original);
    assert_eq!(sealer.emitted(), 0);
    assert_eq!(sealer.next_seq(), Some(0));

    // والتحقق من الواجهة العامة seal_in_place على مخزن ناقص السعة
    assert_eq!(
        sealer.seal_in_place(b"aad", &mut undersized).unwrap_err(),
        AeadError::EncryptionFailed
    );
    assert_eq!(undersized.len(), original.len());
    assert_eq!(undersized.as_bytes(), original);
}

#[test]
fn replay_window_enforces_sliding_64_frame_window_and_rejects_replays() {
    let mut window = ReplayWindow::default();
    assert_eq!(window.highest_seq(), None);
    assert_eq!(window.check(0), Ok(()));

    window.accept(10);
    assert_eq!(window.highest_seq(), Some(10));
    assert_eq!(window.check(10), Err(AeadError::ReplayDetected));
    assert_eq!(window.check(11), Ok(()));
    assert_eq!(window.check(5), Ok(()));

    // قبول حزمة متأخرة داخل النافذة ثم رفض تكرارها
    window.accept(5);
    assert_eq!(window.highest_seq(), Some(10));
    assert_eq!(window.check(5), Err(AeadError::ReplayDetected));

    // قفزة تتجاوز 64 إطارًا تُسقط الإطارات الأقدم من النافذة الجديدة
    assert_eq!(window.check(100), Ok(()));
    window.accept(100);
    assert_eq!(window.highest_seq(), Some(100));
    assert_eq!(window.check(36), Err(AeadError::ReplayDetected));
    assert_eq!(window.check(37), Ok(()));
}
