use super::*;
use std::collections::hash_map::DefaultHasher;

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

fn assert_core_error<E: Error>(err: &E) {
    let _ = err.source();
}

#[test]
fn fixed_buf_formats_without_heap_allocation() {
    let mut buf = FixedBuf::<32>::new();
    assert!(buf.is_empty());
    assert_eq!(buf.capacity(), 32);
    assert_eq!(buf.remaining(), 32);

    write!(&mut buf, "boot: cpu={} ok", 0).unwrap();
    assert_eq!(buf.try_as_str(), Ok("boot: cpu=0 ok"));
    assert_eq!(buf.len(), 14);
    assert_eq!(buf.remaining(), 18);
}

#[test]
fn fixed_buf_rejects_overflow_surfaces_invalid_utf8_and_reuses_on_clear() {
    let mut buf = FixedBuf::<4>::default();
    assert_eq!(buf.push_byte(b'a'), Ok(()));
    assert_eq!(buf.push_byte(b'b'), Ok(()));
    let full_err = buf.push_slice(b"cde").unwrap_err();
    assert_eq!(full_err, BufFull);
    assert_core_error(&full_err);
    assert_eq!(
        buf.try_as_str(),
        Ok("ab"),
        "يجب عدم حدوث كتابة جزئية عند تجاوز السعة"
    );
    assert!(write!(&mut buf, "cde").is_err());
    assert_eq!(buf.try_as_str(), Ok("ab"));

    assert!(write!(&mut buf, "cd").is_ok());
    assert_eq!(buf.try_as_str(), Ok("abcd"));
    assert_eq!(buf.push_byte(b'e'), Err(BufFull));

    buf.clear();
    assert!(buf.is_empty());
    assert_eq!(buf.remaining(), 4);
    let fresh_empty = FixedBuf::<4>::new();
    assert_eq!(buf, fresh_empty);
    assert_eq!(buf, b""[..]);
    assert_eq!(hash_of(&buf), hash_of(&fresh_empty));
    let cleared_dbg = format!("{buf:?}");
    assert_eq!(cleared_dbg, format!("{fresh_empty:?}"));
    assert!(!cleared_dbg.contains(&b'a'.to_string()));

    assert_eq!(buf.push_slice(b"ok"), Ok(()));
    assert_eq!(buf.try_as_str(), Ok("ok"));
    let mut fresh_ok = FixedBuf::<4>::new();
    assert_eq!(fresh_ok.push_slice(b"ok"), Ok(()));
    assert_eq!(buf, fresh_ok);
    assert_eq!(buf, b"ok"[..]);
    assert_eq!(hash_of(&buf), hash_of(&fresh_ok));
    let ok_dbg = format!("{buf:?}");
    assert_eq!(ok_dbg, format!("{fresh_ok:?}"));
    assert!(!ok_dbg.contains(&b'c'.to_string()));
    assert!(!ok_dbg.contains(&b'd'.to_string()));

    // كشف بايتات UTF-8 غير الصالحة صراحةً عبر try_as_str بدل إخفائها كسلسلة فارغة
    assert_eq!(buf.push_byte(0xFF), Ok(()));
    assert_eq!(buf.push_byte(0xFE), Ok(()));
    let utf8_err = buf.try_as_str().unwrap_err();
    assert_eq!(utf8_err.valid_up_to(), 2);
    assert_eq!(buf.as_bytes(), &[b'o', b'k', 0xFF, 0xFE]);

    let mut zero = FixedBuf::<0>::new();
    assert_eq!(zero.push_byte(1), Err(BufFull));
    assert!(write!(&mut zero, "x").is_err());
    assert!(write!(&mut zero, "").is_ok());
    assert_eq!(zero.try_as_str(), Ok(""));
    assert_clear_zeroize_parity(&mut zero);
    assert!(zero.is_empty());

    // clear_zeroize يصفّر كامل مصفوفة التخزين [u8; N] بما في ذلك الذيل القديم بعد clear() وكتابة أقصر
    let mut zeroized = FixedBuf::<8>::new();
    assert_eq!(zeroized.push_slice(b"SECRET99"), Ok(()));
    zeroized.clear();
    assert_eq!(zeroized.push_slice(b"ok"), Ok(()));
    zeroized.clear_zeroize();
    assert!(zeroized.is_empty());
    assert_eq!(zeroized, FixedBuf::<8>::new());
    assert_eq!(zeroized.data, [0; 8]);
}

#[test]
fn fixed_str_guarantees_valid_utf8_and_atomic_writes() {
    let mut text = FixedStr::<16>::new();
    assert!(text.is_empty());
    assert_eq!(text.capacity(), 16);
    assert_eq!(text.as_str(), "");

    write!(&mut text, "cpu={} ", 0).unwrap();
    assert_eq!(text.push_char('✓'), Ok(()));
    assert_eq!(text.push_char('🦀'), Ok(())); // '🦀' = 4 بايت UTF-8
    assert_eq!(text.as_str(), "cpu=0 ✓🦀");
    assert_eq!(text.as_ref(), "cpu=0 ✓🦀");

    let mut err_msg = FixedStr::<64>::new();
    write!(&mut err_msg, "{BufFull}").unwrap();
    assert_eq!(err_msg.as_str(), "المخزن الثابت ممتلئ");

    // حرف متعدد البايتات لا يُكتب جزئيًا عند عدم كفاية المساحة (3 بايت و4 بايت UTF-8)
    let mut small = FixedStr::<2>::default();
    assert_eq!(small.push_char('✓'), Err(BufFull));
    assert!(small.is_empty());
    let mut small3 = FixedStr::<3>::new();
    assert_eq!(small3.push_char('🦀'), Err(BufFull)); // '🦀' = 4 بايت
    assert!(small3.is_empty());
    assert_eq!(small3.as_str(), "");
    assert_eq!(small.push_str("ok"), Ok(()));
    assert_eq!(small.as_str(), "ok");
    assert_eq!(small.push_str("!"), Err(BufFull));
    assert_eq!(small.as_str(), "ok");

    small.clear();
    assert!(small.is_empty());
    assert_eq!(small.as_str(), "");
    let fresh_empty = FixedStr::<2>::new();
    assert_eq!(small, fresh_empty);
    assert_eq!(small, *"");
    assert_eq!(hash_of(&small), hash_of(&fresh_empty));
    let cleared_dbg = format!("{small:?}");
    assert_eq!(cleared_dbg, format!("{fresh_empty:?}"));
    assert!(!cleared_dbg.contains("ok"));

    assert_eq!(small.push_str("a"), Ok(()));
    let mut fresh_a = FixedStr::<2>::new();
    assert_eq!(fresh_a.push_str("a"), Ok(()));
    assert_eq!(small, fresh_a);
    assert_eq!(small, *"a");
    assert_eq!(hash_of(&small), hash_of(&fresh_a));
    let a_dbg = format!("{small:?}");
    assert_eq!(a_dbg, format!("{fresh_a:?}"));
    assert!(!a_dbg.contains('k'));

    let mut zero = FixedStr::<0>::new();
    assert_eq!(zero.push_str("x"), Err(BufFull));
    assert_eq!(zero.push_str(""), Ok(()));
    assert!(write!(&mut zero, "x").is_err());
    assert!(write!(&mut zero, "").is_ok());
    assert_eq!(zero.as_str(), "");
    zero.clear_zeroize();
    assert!(zero.is_empty());

    // clear_zeroize يصفّر كامل مصفوفة التخزين [u8; N] بما في ذلك الذيل القديم بعد clear() وكتابة أقصر
    let mut zeroized = FixedStr::<8>::new();
    assert_eq!(zeroized.push_str("SECRET99"), Ok(()));
    zeroized.clear();
    assert_eq!(zeroized.push_str("ok"), Ok(()));
    zeroized.clear_zeroize();
    assert!(zeroized.is_empty());
    assert_eq!(zeroized, FixedStr::<8>::new());
    assert_eq!(zeroized.buf.data, [0; 8]);
}
