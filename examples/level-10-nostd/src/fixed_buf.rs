//! الدرس 10.1: مخزن بايتات ثابت السعة (`FixedBuf<N>`) ومخزن نصي مضمون UTF-8 (`FixedStr<N>`)
//! على المكدّس لبيئات `#![no_std]` بلا مخصّص Heap.
//!
//! تُعاد هنا تصدير البدائيات المدقَّقة من حزمة [`stack_buf_primitives`] (بصفر تبعيات خارجية)
//! حتى تبقى وحدة `fixed_buf` تحت `#[forbid(unsafe_code)]` مع الاستفادة من:
//! - [`volatile_zeroize`] المقاوم لـ LLVM Dead Store Elimination في `clear_zeroize` عبر كامل `[0..N]`.
//! - [`FixedStr::as_str`] بزمن `O(1)` وبلا أي مسار `panic!` خلف حدود `unsafe` مفحوصة بـ Miri.

pub use stack_buf_primitives::{
    BufFull, FixedAscii, FixedAsciiError, FixedBuf, FixedStr, volatile_zeroize,
};

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write;
    use core::hash::{Hash, Hasher};
    use std::collections::hash_map::DefaultHasher;

    fn hash_of<T: Hash>(value: &T) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn formats_without_heap_allocation() {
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
    fn rejects_overflow_without_partial_write() {
        let mut buf = FixedBuf::<4>::new();
        assert!(write!(&mut buf, "ab").is_ok());
        assert!(write!(&mut buf, "cde").is_err());
        assert_eq!(buf.try_as_str(), Ok("ab"));
        assert_eq!(buf.len(), 2);

        assert!(write!(&mut buf, "cd").is_ok());
        assert_eq!(buf.try_as_str(), Ok("abcd"));
        assert_eq!(buf.remaining(), 0);
    }

    #[test]
    fn push_byte_and_clear_reuse_buffer() {
        let mut buf = FixedBuf::<2>::default();
        assert_eq!(buf.push_byte(0x10), Ok(()));
        assert_eq!(buf.push_byte(0x20), Ok(()));
        assert_eq!(buf.push_byte(0x30), Err(BufFull));
        assert_eq!(buf.as_bytes(), &[0x10, 0x20]);

        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.remaining(), 2);
        assert_eq!(buf.push_slice(b"ok"), Ok(()));
        assert_eq!(buf.try_as_str(), Ok("ok"));
    }

    #[test]
    fn try_as_str_surfaces_invalid_utf8_explicitly() {
        let mut buf = FixedBuf::<8>::new();
        assert_eq!(buf.push_slice(b"ok"), Ok(()));
        assert_eq!(buf.push_byte(0xFF), Ok(()));
        assert_eq!(buf.push_byte(0xFE), Ok(()));

        let err = buf.try_as_str().unwrap_err();
        assert_eq!(err.valid_up_to(), 2);
        assert_eq!(buf.as_bytes(), &[b'o', b'k', 0xFF, 0xFE]);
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

        // حرف متعدد البايتات لا يُكتب جزئيًا عند عدم كفاية المساحة (3 بايت و4 بايت UTF-8)
        let mut small = FixedStr::<2>::default();
        assert_eq!(small.push_char('✓'), Err(BufFull)); // '✓' = 3 بايت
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
    }

    #[test]
    fn zero_capacity_buffers_never_panic() {
        let mut buf = FixedBuf::<0>::new();
        assert_eq!(buf.push_byte(1), Err(BufFull));
        assert!(write!(&mut buf, "x").is_err());
        assert!(write!(&mut buf, "").is_ok());
        assert_eq!(buf.try_as_str(), Ok(""));

        let mut text = FixedStr::<0>::new();
        assert_eq!(text.push_str("x"), Err(BufFull));
        assert_eq!(text.push_str(""), Ok(()));
        assert!(write!(&mut text, "x").is_err());
        assert!(write!(&mut text, "").is_ok());
        assert_eq!(text.as_str(), "");

        let fresh_buf = FixedBuf::<0>::new();
        buf.clear();
        buf.clear_zeroize();
        assert_eq!(buf, fresh_buf);
        assert_eq!(buf, b""[..]);
        assert_eq!(hash_of(&buf), hash_of(&fresh_buf));
        assert_eq!(format!("{buf:?}"), "FixedBuf([])");

        let fresh_text = FixedStr::<0>::new();
        text.clear();
        text.clear_zeroize();
        assert_eq!(text, fresh_text);
        assert_eq!(text, *"");
        assert_eq!(hash_of(&text), hash_of(&fresh_text));
        assert_eq!(format!("{text:?}"), "FixedStr(\"\")");
    }

    #[test]
    fn fixed_buf_equality_hash_and_debug_ignore_stale_tail_after_clear() {
        let mut cleared = FixedBuf::<8>::new();
        cleared.push_slice(b"SECRET99").unwrap();
        cleared.clear();

        let fresh = FixedBuf::<8>::new();
        assert_eq!(cleared, fresh);
        assert_eq!(cleared, b""[..]);
        assert_eq!(hash_of(&cleared), hash_of(&fresh));
        let cleared_dbg = format!("{cleared:?}");
        assert_eq!(cleared_dbg, format!("{fresh:?}"));
        assert_eq!(cleared_dbg, "FixedBuf([])");
        assert!(!cleared_dbg.contains(&b'S'.to_string()));

        // كتابة أقصر فوق ذيل قديم لا تغيّر المساواة ولا التجزئة ولا مخرجات Debug
        cleared.push_slice(b"ok").unwrap();
        let mut fresh_ok = FixedBuf::<8>::new();
        fresh_ok.push_slice(b"ok").unwrap();
        assert_eq!(cleared, fresh_ok);
        assert_eq!(cleared, b"ok"[..]);
        assert_eq!(hash_of(&cleared), hash_of(&fresh_ok));
        let ok_dbg = format!("{cleared:?}");
        assert_eq!(ok_dbg, format!("{fresh_ok:?}"));
        assert_eq!(ok_dbg, "FixedBuf([111, 107])");
        assert!(!ok_dbg.contains(&b'C'.to_string()));
        assert!(!ok_dbg.contains(&b'9'.to_string()));

        // clear_zeroize يصفّر كامل مصفوفة التخزين [u8; N] عبر volatile_zeroize (التحقق الداخلي في stack-buf-primitives)
        let mut zeroized = FixedBuf::<8>::new();
        zeroized.push_slice(b"SECRET99").unwrap();
        zeroized.clear();
        zeroized.push_slice(b"ok").unwrap();
        zeroized.clear_zeroize();
        assert!(zeroized.is_empty());
        assert_eq!(zeroized, fresh);
    }

    #[test]
    fn fixed_str_equality_hash_and_debug_ignore_stale_tail_after_clear() {
        let mut cleared = FixedStr::<8>::new();
        cleared.push_str("SECRET99").unwrap();
        cleared.clear();

        let fresh = FixedStr::<8>::new();
        assert_eq!(cleared, fresh);
        assert_eq!(cleared, *"");
        assert_eq!(hash_of(&cleared), hash_of(&fresh));
        let cleared_dbg = format!("{cleared:?}");
        assert_eq!(cleared_dbg, format!("{fresh:?}"));
        assert_eq!(cleared_dbg, "FixedStr(\"\")");
        assert!(!cleared_dbg.contains("SECRET"));

        // كتابة أقصر فوق ذيل قديم لا تغيّر المساواة ولا التجزئة ولا مخرجات Debug
        cleared.push_str("ok").unwrap();
        let mut fresh_ok = FixedStr::<8>::new();
        fresh_ok.push_str("ok").unwrap();
        assert_eq!(cleared, fresh_ok);
        assert_eq!(cleared, *"ok");
        assert_eq!(hash_of(&cleared), hash_of(&fresh_ok));
        let ok_dbg = format!("{cleared:?}");
        assert_eq!(ok_dbg, format!("{fresh_ok:?}"));
        assert_eq!(ok_dbg, "FixedStr(\"ok\")");
        assert!(!ok_dbg.contains("CRET"));

        // clear_zeroize يصفّر كامل مصفوفة التخزين [u8; N] عبر volatile_zeroize
        let mut zeroized = FixedStr::<8>::new();
        zeroized.push_str("SECRET99").unwrap();
        zeroized.clear();
        zeroized.push_str("ok").unwrap();
        zeroized.clear_zeroize();
        assert!(zeroized.is_empty());
        assert_eq!(zeroized, fresh);
    }

    #[test]
    fn fixed_buf_debug_formats_invalid_utf8_safely() {
        let mut buf = FixedBuf::<8>::new();
        buf.push_slice(&[b'o', b'k', 0xFF, 0xFE]).unwrap();
        assert!(buf.try_as_str().is_err());
        assert_eq!(format!("{buf:?}"), "FixedBuf([111, 107, 255, 254])");
    }
}
