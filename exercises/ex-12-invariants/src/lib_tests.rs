use super::*;
use std::collections::VecDeque;

fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[test]
fn rle_roundtrip_and_nonzero_count_property() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("lib.rs"))
        .expect("lib.rs must parse cleanly");
    ast.assert_non_exhaustive("src/lib.rs", &["FrameError", "RleDecodeError"])
        .expect("حارس #[non_exhaustive] على FrameError و RleDecodeError");
    ast.assert_newtype_private("src/lib.rs", "BoundedIndex")
        .expect("حارس خصوصية الحقل الداخلي في BoundedIndex");
    ast.assert_newtype_private("src/lib.rs", "PositiveBalance")
        .expect("حارس خصوصية الحقل الداخلي في PositiveBalance");

    let exact_max = [0x55u8; 255];
    let over_max = [0xAAu8; 300];
    let mut pattern = Vec::new();
    for i in 0u8..40 {
        let run_len = usize::from((i % 5) + 1);
        for _ in 0..run_len {
            pattern.push(i.wrapping_mul(17));
        }
    }

    let samples: [&[u8]; 8] = [
        &[],
        &[7],
        &[0, 0, 0, 0],
        &[1, 1, 1, 2, 2, 3],
        &[9, 8, 9, 8],
        &exact_max,
        &over_max,
        &pattern,
    ];

    for sample in samples {
        let encoded = rle_encode(sample);
        assert!(
            encoded.iter().all(|&(_, count)| count >= 1),
            "يجب أن يكون كل عدّاد في RLE أكبر من أو يساوي 1"
        );
        assert!(
            encoded
                .windows(2)
                .all(|w| w[0].0 != w[1].0 || w[0].1 == u8::MAX),
            "يجب دمج البايتات المتتالية المتماثلة حتى u8::MAX دون تجزئة غير مبرّرة"
        );
        assert_eq!(
            rle_decode(&encoded, sample.len()),
            Ok(sample.to_vec()),
            "يجب أن تستعيد rle_decode المدخل الأصلي بدقة ضمن السقف"
        );
        if let Some(smaller) = sample.len().checked_sub(1) {
            assert_eq!(
                rle_decode(&encoded, smaller),
                Err(RleDecodeError::OutputTooLarge {
                    max_output: smaller
                }),
                "يجب رفض أي مخرجات تتجاوز max_output قبل التخصيص"
            );
        }
    }

    assert_eq!(rle_decode(&[(0x42, 0)], 0), Ok(Vec::<u8>::new()));
    assert_eq!(
        rle_decode(&[(0xFF, u8::MAX), (0xEE, u8::MAX)], 256),
        Err(RleDecodeError::OutputTooLarge { max_output: 256 }),
        "يجب رفض قنبلة التضخيم قبل تخصيص أي ذاكرة"
    );
    assert_eq!(
        rle_encode(&[1, 1, 1, 2, 2, 3]),
        vec![(1, 3), (2, 2), (3, 1)]
    );
    assert_eq!(rle_encode(&over_max), vec![(0xAA, 255), (0xAA, 45)]);

    let mut seed = 0x51EE_1201u64;
    for _ in 0..64 {
        let len = (xorshift64(&mut seed) % 96) as usize;
        let mut input = Vec::with_capacity(len);
        for _ in 0..len {
            input.push((xorshift64(&mut seed) % 5) as u8);
        }
        let encoded = rle_encode(&input);
        assert!(encoded.iter().all(|&(_, count)| count >= 1));
        assert!(
            encoded
                .windows(2)
                .all(|w| w[0].0 != w[1].0 || w[0].1 == u8::MAX)
        );
        assert_eq!(rle_decode(&encoded, input.len()), Ok(input));
    }
}

#[test]
fn normalize_spaces_is_idempotent_and_canonical() {
    let samples = [
        ("", ""),
        ("   \t\n  ", ""),
        ("rust", "rust"),
        ("  rust   lang ", "rust lang"),
        ("\thello\t\tworld\n", "hello world"),
        ("a  b   c\r\nd", "a b c d"),
        ("  ثوابت   البرهان  ", "ثوابت البرهان"),
    ];

    for (input, expected) in samples {
        let once = normalize_spaces(input);
        assert_eq!(once, expected);
        let twice = normalize_spaces(&once);
        assert_eq!(twice, once, "يجب أن تكون normalize_spaces متكافئة بالتكرار");
        assert!(!once.starts_with(char::is_whitespace));
        assert!(!once.ends_with(char::is_whitespace));
        assert!(!once.contains("  "));
    }
}

#[test]
fn safe_midpoint_handles_boundaries_and_symmetry_without_overflow() {
    assert_eq!(safe_midpoint(10, 20), 15);
    assert_eq!(safe_midpoint(20, 10), 15);
    assert_eq!(safe_midpoint(1, 2), 1);
    assert_eq!(safe_midpoint(0, 0), 0);
    assert_eq!(safe_midpoint(u32::MAX, u32::MAX), u32::MAX);
    assert_eq!(safe_midpoint(u32::MAX, u32::MAX - 1), u32::MAX - 1);
    assert_eq!(safe_midpoint(u32::MAX - 2, u32::MAX), u32::MAX - 1);
    assert_eq!(safe_midpoint(u32::MAX, u32::MAX - 2), u32::MAX - 1);
    assert_eq!(safe_midpoint(0, u32::MAX), u32::MAX / 2);
    assert_eq!(safe_midpoint(u32::MAX, 0), u32::MAX / 2);

    let mut seed = 0xA11C_1202u64;
    for _ in 0..256 {
        let a = xorshift64(&mut seed) as u32;
        let b = (xorshift64(&mut seed) >> 32) as u32;
        let oracle = ((u64::from(a) + u64::from(b)) / 2) as u32;
        let ab = safe_midpoint(a, b);
        let ba = safe_midpoint(b, a);
        assert_eq!(ab, oracle);
        assert_eq!(ab, ba);
    }
}

#[test]
fn clamp_u32_enforces_bounds_and_preserves_in_range_values() {
    let cases = [
        (0, 10, 20, 10),
        (9, 10, 20, 10),
        (10, 10, 20, 10),
        (15, 10, 20, 15),
        (20, 10, 20, 20),
        (21, 10, 20, 20),
        (u32::MAX, 10, 20, 20),
        (0, 0, 0, 0),
        (42, 0, 0, 0),
        (0, u32::MAX, u32::MAX, u32::MAX),
        (u32::MAX, u32::MAX, u32::MAX, u32::MAX),
        (0, 0, u32::MAX, 0),
        (u32::MAX, 0, u32::MAX, u32::MAX),
    ];

    for (val, lo, hi, expected) in cases {
        let res = clamp_u32(val, lo, hi);
        assert!(res >= lo && res <= hi);
        if val >= lo && val <= hi {
            assert_eq!(res, val);
        }
        assert_eq!(res, expected);
        assert_eq!(clamp_u32(res, lo, hi), res);
    }

    let mut seed = 0xB0B_1202u64;
    for _ in 0..128 {
        let a = xorshift64(&mut seed) as u32;
        let b = xorshift64(&mut seed) as u32;
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let v1 = xorshift64(&mut seed) as u32;
        let v2 = xorshift64(&mut seed) as u32;
        let c1 = clamp_u32(v1, lo, hi);
        let c2 = clamp_u32(v2, lo, hi);
        assert!(c1 >= lo && c1 <= hi);
        assert_eq!(clamp_u32(c1, lo, hi), c1);
        if v1 <= v2 {
            assert!(c1 <= c2);
        }
    }

    // الشرط المسبق lo <= hi يجب أن يطلق panic! عند مخالفته
    assert!(std::panic::catch_unwind(|| clamp_u32(15, 20, 10)).is_err());
}

#[test]
fn binary_search_sorted_handles_empty_boundaries_duplicates_and_missing() {
    fn assert_traced_search<T: Ord + core::fmt::Debug>(slice: &[T], target: &T) -> Option<usize> {
        let mut steps: Vec<(usize, usize, usize)> = Vec::new();
        let result = binary_search_sorted_with_trace(slice, target, |lo, mid, hi| {
            steps.push((lo, mid, hi));
        });

        if slice.is_empty() {
            assert!(
                steps.is_empty(),
                "الشريحة الفارغة لا يجب أن تُنفّذ أي دورة بحث"
            );
            assert_eq!(result, None);
            return result;
        }

        assert!(
            !steps.is_empty(),
            "يجب استدعاء on_step(lo, mid, hi) في كل دورة بحث ثنائي (لا يجوز التحايل عبر slice.binary_search)"
        );
        let max_steps = (slice.len().ilog2() as usize) + 1;
        assert!(
            steps.len() <= max_steps,
            "عدد دورات البحث الثنائي ({}) يجب ألا يتجاوز floor(log2({})) + 1 = {}",
            steps.len(),
            slice.len(),
            max_steps
        );

        let (first_lo, _, first_hi) = steps[0];
        assert_eq!(first_lo, 0, "يجب أن يبدأ نطاق البحث من lo == 0");
        assert_eq!(
            first_hi,
            slice.len(),
            "يجب أن يبدأ نطاق البحث عند hi == slice.len()"
        );

        for &(lo, mid, hi) in &steps {
            assert!(
                lo <= mid && mid < hi && hi <= slice.len(),
                "انتهاك ثابت الحلقة: lo={lo}, mid={mid}, hi={hi}, len={}",
                slice.len()
            );
        }

        for pair in steps.windows(2) {
            let (prev_lo, _, prev_hi) = pair[0];
            let (lo, _, hi) = pair[1];
            assert!(
                lo >= prev_lo && hi <= prev_hi,
                "يجب أن يبقى النطاق متداخلًا: [{lo}, {hi}) ليس ضمن [{prev_lo}, {prev_hi})"
            );
            assert!(
                (hi - lo) < (prev_hi - prev_lo),
                "يجب أن يتناقص طول النطاق hi - lo بصرامة: {} لم يصغر عن {}",
                hi - lo,
                prev_hi - prev_lo
            );
        }

        let &(last_lo, last_mid, last_hi) = steps.last().expect("توجد خطوة واحدة على الأقل");
        match result {
            Some(idx) => {
                assert_eq!(slice[idx], *target, "الشرط اللاحق: slice[idx] == target");
                assert_eq!(
                    last_mid, idx,
                    "يجب أن تنتهي آخر دورة تتبّع عند الفهرس المُعاد"
                );
            }
            None => {
                assert!(
                    last_hi - last_lo <= 2,
                    "عند غياب العنصر يجب أن ينكمش النطاق حتى الانتهاء الفعلي للحلقة"
                );
            }
        }

        result
    }

    assert_eq!(assert_traced_search::<u32>(&[], &0), None);
    assert_eq!(binary_search_sorted(&[], 0), None);
    assert_eq!(assert_traced_search(&[7u32], &7), Some(0));
    assert_eq!(assert_traced_search(&[7u32], &6), None);
    assert_eq!(assert_traced_search(&[7u32], &8), None);

    let xs = [2u32, 5, 9, 14, 21];
    assert_eq!(assert_traced_search(&xs, &2), Some(0));
    assert_eq!(assert_traced_search(&xs, &9), Some(2));
    assert_eq!(assert_traced_search(&xs, &21), Some(4));
    assert_eq!(assert_traced_search(&xs, &0), None);
    assert_eq!(assert_traced_search(&xs, &7), None);
    assert_eq!(assert_traced_search(&xs, &22), None);
    assert_eq!(assert_traced_search(&xs, &u32::MAX), None);
    assert_eq!(binary_search_sorted(&xs, 9), Some(2));
    assert_eq!(binary_search_sorted(&xs, 7), None);

    let large: Vec<u32> = (0..65u32).map(|i| i * 3 + 1).collect();
    for (idx, &val) in large.iter().enumerate() {
        assert_eq!(assert_traced_search(&large, &val), Some(idx));
        assert_eq!(assert_traced_search(&large, &(val - 1)), None);
    }
    assert_eq!(
        assert_traced_search(&large, &(large[large.len() - 1] + 1)),
        None
    );

    let dups = [1u32, 4, 4, 4, 9, 9];
    let idx4 = assert_traced_search(&dups, &4).expect("يجب إيجاد القيمة المكررة 4");
    assert_eq!(dups[idx4], 4);
    let idx9 = assert_traced_search(&dups, &9).expect("يجب إيجاد القيمة المكررة 9");
    assert_eq!(dups[idx9], 9);
    assert_eq!(assert_traced_search(&dups, &5), None);

    // تحقّق من التعميم على T: Ord عبر شريحة نصوص مرتّبة
    let words = ["alpha", "beta", "gamma", "omega"];
    assert_eq!(assert_traced_search(&words, &"gamma"), Some(2));
    assert_eq!(assert_traced_search(&words, &"delta"), None);

    // الشرط المسبق (debug_assert!) يجب أن يرفض الشريحة غير المرتّبة في وضع التطوير
    #[cfg(debug_assertions)]
    assert!(std::panic::catch_unwind(|| binary_search_sorted(&[3, 1, 2], 1)).is_err());
}

#[test]
fn bounded_index_enforces_upper_bound_and_reads_slot() {
    let table = [10u32, 20, 30, 40];
    let first = BoundedIndex::<4>::new(0).expect("الفهرس 0 صالح ضمن 4");
    let mid = BoundedIndex::<4>::new(2).expect("الفهرس 2 صالح ضمن 4");
    let last = BoundedIndex::<4>::new(3).expect("الفهرس 3 صالح ضمن 4");

    assert_eq!(read_slot(&table, first), 10);
    assert_eq!(read_slot(&table, mid), 30);
    assert_eq!(read_slot(&table, last), 40);
    assert_eq!(BoundedIndex::<4>::new(4), None);
    assert_eq!(BoundedIndex::<4>::new(usize::MAX), None);
    assert_eq!(BoundedIndex::<0>::new(0), None);
}

#[test]
fn positive_balance_sub_rejects_zero_and_underflow() {
    assert_eq!(PositiveBalance::new(0), None);
    let balance = PositiveBalance::new(100).expect("الرصيد 100 موجب وصالح");

    let remaining = balance.sub(40).expect("الخصم 40 يبقي رصيدًا موجبًا");
    assert_eq!(remaining.get(), 60);
    assert_eq!(balance.sub(0).map(PositiveBalance::get), Some(100));
    assert_eq!(balance.sub(100), None);
    assert_eq!(balance.sub(101), None);
    assert_eq!(balance.sub(u64::MAX), None);
}

#[test]
fn valid_range_enforces_ordering_and_computes_len_without_underflow() {
    assert_eq!(ValidRange::new(10, 5), None);
    assert_eq!(ValidRange::new(u32::MAX, 0), None);

    let empty = ValidRange::new(7, 7).expect("النطاق [7, 7] صالح وفارغ");
    assert_eq!(empty.start(), 7);
    assert_eq!(empty.end(), 7);
    assert_eq!(empty.len(), 0);
    assert!(empty.is_empty());

    let range = ValidRange::new(10, 25).expect("النطاق [10, 25] صالح");
    assert_eq!(range.len(), 15);
    assert!(!range.is_empty());

    let full = ValidRange::new(0, u32::MAX).expect("النطاق الكامل صالح");
    assert_eq!(full.len(), u32::MAX);
}

#[test]
fn ring_queue_enforces_backpressure_and_fifo_wrap_around() {
    let mut q: RingQueue<u32, 4> = RingQueue::new();
    assert_eq!(q.capacity(), 4);
    assert!(q.is_empty());
    assert!(!q.is_full());
    assert_eq!(q.try_pop(), None);

    for i in 0..4 {
        assert_eq!(q.try_push(i), Ok(()));
    }
    assert!(q.is_full());
    assert_eq!(q.len(), 4);
    assert_eq!(q.try_push(99), Err(99));

    for step in 0..100u32 {
        assert_eq!(q.try_pop(), Some(step));
        assert_eq!(q.len(), 3);
        assert_eq!(q.try_push(step + 4), Ok(()));
        assert_eq!(q.len(), 4);
    }

    for expected in 100..104u32 {
        assert_eq!(q.try_pop(), Some(expected));
    }
    assert!(q.is_empty());
    assert_eq!(q.try_pop(), None);

    // نموذج مرجعي ذو حالة (Stateful VecDeque Oracle) عبر 500 عملية التفاف متتابعة
    let mut sut: RingQueue<u16, 5> = RingQueue::new();
    let mut model: VecDeque<u16> = VecDeque::with_capacity(5);
    let mut seed = 0xD00D_1207u64;
    for step in 0..500u16 {
        if xorshift64(&mut seed).is_multiple_of(2) {
            let sut_res = sut.try_push(step);
            let model_res = if model.len() < 5 {
                model.push_back(step);
                Ok(())
            } else {
                Err(step)
            };
            assert_eq!(sut_res, model_res);
        } else {
            assert_eq!(sut.try_pop(), model.pop_front());
        }
        assert_eq!(sut.len(), model.len());
        assert_eq!(sut.is_empty(), model.is_empty());
        assert_eq!(sut.is_full(), model.len() == 5);
    }
}

#[test]
fn ring_queue_handles_zero_capacity_and_owned_values() {
    let mut zero = RingQueue::<u8, 0>::default();
    assert_eq!(zero.capacity(), 0);
    assert!(zero.is_empty());
    assert!(zero.is_full());
    assert_eq!(zero.try_push(7), Err(7));
    assert_eq!(zero.try_pop(), None);

    let mut owned: RingQueue<String, 2> = RingQueue::new();
    assert_eq!(owned.try_push(String::from("alpha")), Ok(()));
    assert_eq!(owned.try_push(String::from("beta")), Ok(()));
    assert_eq!(
        owned.try_push(String::from("gamma")),
        Err(String::from("gamma"))
    );
    assert_eq!(owned.try_pop().as_deref(), Some("alpha"));
    assert_eq!(owned.try_push(String::from("gamma")), Ok(()));
    assert_eq!(owned.try_pop().as_deref(), Some("beta"));
    assert_eq!(owned.try_pop().as_deref(), Some("gamma"));
    assert_eq!(owned.try_pop(), None);
}

#[test]
fn parse_frame_header_validates_bounds_magic_version_and_max_payload() {
    assert_eq!(parse_frame_header(&[]), Err(FrameError::Truncated));
    assert_eq!(parse_frame_header(&[0u8; 9]), Err(FrameError::Truncated));

    let bad_magic = [b'X', b'L', 1, 2, 0, 0, 0, 7, 0, 4];
    assert_eq!(
        parse_frame_header(&bad_magic),
        Err(FrameError::InvalidMagic)
    );

    let bad_ver = [b'R', b'L', 2, 2, 0, 0, 0, 7, 0, 4];
    assert_eq!(
        parse_frame_header(&bad_ver),
        Err(FrameError::UnsupportedVersion(2))
    );

    let too_large = [b'R', b'L', 1, 1, 0, 0, 0, 1, 0x04, 0x01]; // 1025 > 1024
    assert_eq!(
        parse_frame_header(&too_large),
        Err(FrameError::PayloadTooLarge(1025))
    );

    let valid = [b'R', b'L', 1, 2, 0x00, 0x00, 0x01, 0x02, 0x04, 0x00]; // seq=258, len=1024
    assert_eq!(
        parse_frame_header(&valid),
        Ok(FrameHeader {
            version: 1,
            kind: 2,
            seq: 258,
            payload_len: 1024,
        })
    );

    // شريحة أطول من الترويسة (ترويسة + بايتات حمولة) وطول حمولة صفري وأولوية الأخطاء
    let with_trailing = [b'R', b'L', 1, 9, 0, 0, 0, 1, 0, 0, 0xDE, 0xAD];
    assert_eq!(
        parse_frame_header(&with_trailing),
        Ok(FrameHeader {
            version: 1,
            kind: 9,
            seq: 1,
            payload_len: 0,
        })
    );
    assert_eq!(
        parse_frame_header(&[b'X', b'X', 9, 0, 0]),
        Err(FrameError::Truncated)
    );
    assert_eq!(
        parse_frame_header(&[b'X', b'X', 9, 0, 0, 0, 0, 0, 0xFF, 0xFF]),
        Err(FrameError::InvalidMagic)
    );
    assert_eq!(
        parse_frame_header(&[b'R', b'L', 9, 0, 0, 0, 0, 0, 0xFF, 0xFF]),
        Err(FrameError::UnsupportedVersion(9))
    );
}

#[test]
fn sealed_tx_transitions_and_send_sync_zero_size() {
    use rl_test_utils::{assert_send_sync, assert_zeroize_on_drop};
    assert_send_sync::<SealedTx<Draft>>();
    assert_send_sync::<SealedTx<Signed>>();
    assert_send_sync::<SealedTx<Committed>>();
    assert_zeroize_on_drop::<KeyedTxVerifier>();
    assert!(core::mem::needs_drop::<KeyedTxVerifier>());

    assert_eq!(
        core::mem::size_of::<SealedTx<Draft>>(),
        core::mem::size_of::<(u64, u64)>()
    );
    assert_eq!(
        core::mem::size_of::<SealedTx<Committed>>(),
        core::mem::size_of::<(u64, u64)>()
    );

    let verifier_key = [0x5Eu8; 32];
    let verifier = KeyedTxVerifier::new(verifier_key);
    let compact_debug = format!("{verifier:?}");
    let pretty_debug = format!("{verifier:#?}");
    assert_eq!(compact_debug, "KeyedTxVerifier([REDACTED])");
    assert_eq!(pretty_debug, "KeyedTxVerifier([REDACTED])");
    for output in [&compact_debug, &pretty_debug] {
        assert!(!output.contains("94"));
        assert!(!output.contains("5e"));
        assert!(!output.contains("5E"));
    }

    let valid_sig = verifier.compute_tag(7, 500);
    assert_eq!(valid_sig.as_slice().len(), 32);
    // رفض التزوير بتعديل المبلغ عبر XOR خطي ورفض إعادة التشغيل من نطاق transfer-v1
    let mut xor_forged = *valid_sig.as_bytes();
    let delta = (500u64.rotate_right(13) ^ 999_999u64.rotate_right(13)).to_be_bytes();
    for (slot, d) in xor_forged[..8].iter_mut().zip(delta) {
        *slot ^= d;
    }
    assert!(!verifier.verify_tx_signature(7, 999_999, &xor_forged));
    let other_domain = DomainHmacVerifier::new(
        milestone::TRANSFER_MAC_DOMAIN,
        "KeyedTransferVerifier",
        verifier_key,
    );
    let cross_domain_tag = other_domain.compute_tag(&[&7u64.to_be_bytes(), &500u64.to_be_bytes()]);
    assert!(!verifier.verify_tx_signature(7, 500, cross_domain_tag.as_slice()));

    let draft = SealedTx::new_draft(7, 500);

    let draft = draft
        .sign(&[], &verifier)
        .expect_err("التوقيع الفارغ يجب أن يُبقي المعاملة في حالة Draft");
    let draft = draft
        .sign(&[0u8; 32], &verifier)
        .expect_err("التوقيع الصفري بالكامل يجب أن يُرفض ويُبقي المعاملة في Draft");
    let wrong_amount_sig = verifier.compute_tag(7, 501);
    let draft = draft
        .sign(wrong_amount_sig.as_slice(), &verifier)
        .expect_err("التوقيع المربوط بمبلغ مختلف يجب أن يُرفض ويُبقي المعاملة في Draft");
    assert_eq!(draft.id(), 7);
    assert_eq!(draft.amount(), 500);

    let signed = draft
        .sign(valid_sig.as_slice(), &verifier)
        .expect("التوقيع الصالح المربوط بـ (id, amount) يجب أن ينقل المعاملة إلى Signed");
    let committed = signed.commit();
    assert_eq!(committed.id(), 7);
    assert_eq!(committed.amount(), 500);
    assert_eq!(committed.receipt(), (7, 500));

    // التحقّق من وحدة المصافحة المختومة `mod handshake` ورفض الوسم الصفري والمزوّر
    assert_send_sync::<handshake::Session<handshake::Disconnected>>();
    assert_send_sync::<handshake::Session<handshake::Handshaking>>();
    assert_send_sync::<handshake::Session<handshake::Authenticated>>();
    assert_zeroize_on_drop::<handshake::HandshakeVerifier>();
    assert_eq!(
        core::mem::size_of::<handshake::Session<handshake::Authenticated>>(),
        16
    );
    let hs_verifier = handshake::HandshakeVerifier::new([0x42u8; 32]);
    let hs = handshake::Session::new_disconnected(42, 9001).begin_handshake();
    let hs = hs
        .try_authenticate(&[0u8; 32], &hs_verifier)
        .expect_err("الوسم الصفري بالكامل يجب أن يُرفض لأن السر مملوك للخادم");
    let valid_hs_tag = hs_verifier.compute_tag(42, 9001);
    let mut forged_hs_tag = *valid_hs_tag.as_bytes();
    forged_hs_tag[0] ^= 0xFF;
    let hs = hs
        .try_authenticate(&forged_hs_tag, &hs_verifier)
        .expect_err("الوسم المزوَّر يجب أن يُرفض ويُعيد الجلسة في حالة Handshaking");
    let authed = hs
        .try_authenticate(valid_hs_tag.as_slice(), &hs_verifier)
        .expect("الوسم الصحيح المحسوب من سر الخادم ينقل الجلسة إلى Authenticated");
    assert_eq!(authed.authenticated_ids(), (42, 9001));
}
