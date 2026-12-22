//! الدرس 11.1: الهندسة العكسية، بصمات `ABI`، تصنيف تشويه رموز Rust (`legacy`/`v0`)،
//! وفك ترويسة جدول الدوال الافتراضية (`VtableHeader`) تحت `#![forbid(unsafe_code)]`.
//!
//! **القاعدة الجوهرية:**
//! - تفصل ثنائيات Rust المجرَّدة الرموز بين المخطّط التقليدي (`_ZN...`) والمخطّط الحديث
//!   `v0` وفق **RFC 2603** (`_R...`).
//! - تبدأ كل ترويسة `vtable` على معمارية 64-بت بثلاثة حقول `u64` ثابتة الترتيب في `.data.rel.ro`:
//!   `drop_in_place` (`+0x00`)، و`size` (`+0x08`)، و`align` (`+0x10` — يجب أن تكون قوة للعدد 2).

/// تدوير بتّي يساري لعدد `u32` عبر [`u32::rotate_left`] (يلتفّ مقدار الإزاحة `n` تلقائيًا بتردّد 32).
///
/// يترجمه LLVM إلى تعليمة عتادية واحدة (`rol` على `x86_64` أو `ror` على `AArch64`) بلا تفرّع.
#[inline]
pub const fn rotl32(x: u32, n: u32) -> u32 {
    x.rotate_left(n)
}

/// مخطّط تشويه رموز Rust (`Symbol Mangling Scheme`) في ثنائيات `ELF`/`Mach-O`/`PE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManglingScheme {
    /// التشويه التقليدي (`legacy`) المشتق من Itanium C++ بالبادئة `_ZN`.
    Legacy,
    /// التشويه الحديث (`v0`، RFC 2603) بالبادئة `_R` متبوعةً بوسم المسار (مثل `_RNv` أو `_RINv` أو `_RNC`).
    V0,
    /// رمز غير مشوّه أو لا يتبع بادئتي Rust القياسيتين.
    Unknown,
}

/// يتحقق من أن البايت وسم مسار جذري صالح في مخطّط تشويه `v0` (RFC 2603).
#[inline]
const fn is_v0_path_tag(b: u8) -> bool {
    matches!(b, b'N' | b'C' | b'M' | b'X' | b'Y' | b'I')
}

/// استدلال سريع لبنية تشويه `v0` وفق RFC 2603 (`_R` متبوعةً بوسم مسار جذري صالح ووسم/نطاق لاحق صالح).
fn is_v0_mangled(symbol: &str) -> bool {
    let Some(rest) = symbol.strip_prefix("_R") else {
        return false;
    };
    let mut bytes = rest.as_bytes();
    // التخصيص العام (`I <path> ... E`) يغلّف مسارًا داخليًا صالحًا.
    while let Some(tail) = bytes.strip_prefix(b"I") {
        bytes = tail;
    }
    if bytes.len() < 2 {
        return false;
    }
    match bytes[0] {
        // مسار متداخل: `N <namespace> <path> <ident>` (أحرف صغيرة أو `C` للـ closure أو `S` للـ shim)
        b'N' => matches!(bytes[1], b'a'..=b'z' | b'C' | b'S'),
        // جذر حزمة: `C [<disambiguator 's'>] ["u"] <decimal-len> ...`
        b'C' => matches!(bytes[1], b's' | b'u' | b'0'..=b'9'),
        // تنفيذ متأصّل أو لسمة: `M`/`X` متبوعة بـ `'s'` أو وسم مسار
        b'M' | b'X' => bytes[1] == b's' || is_v0_path_tag(bytes[1]),
        // تعريف سمة: `Y <type> <path>`
        b'Y' => {
            bytes[1].is_ascii_lowercase()
                || is_v0_path_tag(bytes[1])
                || matches!(
                    bytes[1],
                    b'A' | b'S' | b'T' | b'R' | b'Q' | b'P' | b'F' | b'O' | b'D' | b'B'
                )
        }
        _ => false,
    }
}

/// يصنّف اسم رمز ثنائي حسب بنية تشويه رموز Rust دون أي تخصيص للذاكرة.
///
/// - `_ZN...` -> [`ManglingScheme::Legacy`].
/// - `_R` متبوعةً بوسم مسار `v0` صالح وفق **RFC 2603** (`N`، `C`، `M`، `X`، `Y`، `I`) ووسم/نطاق/رقم
///   لاحق صالح (مثل `_RNv...`، `_RINv...`، `_RIC...`، `_RC...`) -> [`ManglingScheme::V0`].
/// - خلاف ذلك (مثل رموز C الخام `_READ`/`_RESET`/`_RUNTIME_INIT` أو C++ `_Z3fooi`) -> [`ManglingScheme::Unknown`].
///
/// > **ملاحظة:** هذه الدالة استدلال تصنيف سريع (`fast classification heuristic`) يُستخدم قبل
/// > فك التشويه الكامل عبر `rustfilt` أو حزمة `rustc-demangle`.
pub fn classify_rust_symbol(symbol: &str) -> ManglingScheme {
    if symbol.starts_with("_ZN") {
        ManglingScheme::Legacy
    } else if is_v0_mangled(symbol) {
        ManglingScheme::V0
    } else {
        ManglingScheme::Unknown
    }
}

/// ترويسة جدول الدوال الافتراضية (`Vtable Header`) على معمارية 64-بت (أول 24 بايت في `.data.rel.ro`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VtableHeader {
    /// مؤشر دالة الهدم `drop_in_place::<T>` عند الإزاحة `+0x00`.
    pub drop_ptr: u64,
    /// حجم النوع الملموس بالبايت (`size_of::<T>`) عند الإزاحة `+0x08`.
    pub size: u64,
    /// محاذاة النوع بالبايت (`align_of::<T>`) عند الإزاحة `+0x10` (قوة للعدد 2 دائمًا).
    pub align: u64,
}

/// يفكّ ترميز ترويسة [`VtableHeader`] من شريحة بطول **24 بايت بالضبط** بترتيب Little-Endian بلا `panic!`.
///
/// - يرفض أي شريحة أقصر أو أطول من 24 بايت بإعادة `None`.
/// - يرفض أي قيمة محاذاة ليست قوة للعدد 2 (بما في ذلك الصفر) بإعادة `None`.
pub fn parse_vtable_header(bytes: &[u8]) -> Option<VtableHeader> {
    if bytes.len() != 24 {
        return None;
    }
    let drop_ptr = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let size = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let align = u64::from_le_bytes(bytes[16..24].try_into().ok()?);

    if !align.is_power_of_two() {
        return None;
    }

    Some(VtableHeader {
        drop_ptr,
        size,
        align,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotl32_rotates_bits_and_wraps_shift_amount() {
        assert_eq!(rotl32(0x8000_0001, 1), 0x0000_0003);
        assert_eq!(rotl32(0x8000_0001, 33), 0x0000_0003);
        assert_eq!(rotl32(0x1234_5678, 8), 0x3456_7812);
        assert_eq!(rotl32(0xDEAD_BEEF, 0), 0xDEAD_BEEF);
        assert_eq!(rotl32(0xDEAD_BEEF, 32), 0xDEAD_BEEF);
    }

    #[test]
    fn classify_rust_symbol_distinguishes_legacy_v0_and_unknown() {
        assert_eq!(
            classify_rust_symbol("_ZN4core3fmt5write17h1234567890abcdefE"),
            ManglingScheme::Legacy
        );
        assert_eq!(classify_rust_symbol("_ZN"), ManglingScheme::Legacy);
        assert_eq!(
            classify_rust_symbol("_RNvCs1234_7mycrate8fast_xor"),
            ManglingScheme::V0
        );
        assert_eq!(
            classify_rust_symbol("_RINvCs1234_7mycrate7genericmE"),
            ManglingScheme::V0
        );
        assert_eq!(
            classify_rust_symbol("_RNCNvCs1234_7mycrate4main0"),
            ManglingScheme::V0
        );
        assert_eq!(
            classify_rust_symbol("_RICs1234_7mycrate3fooE"),
            ManglingScheme::V0
        );
        assert_eq!(
            classify_rust_symbol("_RCs1234_7mycrate"),
            ManglingScheme::V0
        );
        assert_eq!(classify_rust_symbol("_RC7mycrate"), ManglingScheme::V0);
        assert_eq!(
            classify_rust_symbol("_RMCs1234_7mycrate3Foo"),
            ManglingScheme::V0
        );
        assert_eq!(
            classify_rust_symbol("_RYOhCs1234_7mycrate5Trait"),
            ManglingScheme::V0
        );

        // رموز C تبدأ بـ `_R` أو بادئات ناقصة لا يجوز تصنيفها خطأً كـ `V0`
        assert_eq!(classify_rust_symbol("_READ"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("_RESET"), ManglingScheme::Unknown);
        assert_eq!(
            classify_rust_symbol("_RUNTIME_INIT"),
            ManglingScheme::Unknown
        );
        assert_eq!(classify_rust_symbol("_RINIT"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("_RC_INIT"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("_R"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("_RN"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("fast_xor"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("_Z3fooi"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("_"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol(""), ManglingScheme::Unknown);
    }

    #[test]
    fn parse_vtable_header_decodes_le_fields_and_validates_alignment() {
        let mut raw = [0u8; 24];
        raw[0..8].copy_from_slice(&0x0000_5555_5555_1234u64.to_le_bytes());
        raw[8..16].copy_from_slice(&8u64.to_le_bytes());
        raw[16..24].copy_from_slice(&8u64.to_le_bytes());
        assert_eq!(
            parse_vtable_header(&raw),
            Some(VtableHeader {
                drop_ptr: 0x0000_5555_5555_1234,
                size: 8,
                align: 8,
            })
        );

        // نوع صفري الحجم (ZST): size = 0 ومحاذاة صالحة = 1
        let mut zst = [0u8; 24];
        zst[16..24].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(
            parse_vtable_header(&zst),
            Some(VtableHeader {
                drop_ptr: 0,
                size: 0,
                align: 1,
            })
        );

        // شرائح أقصر أو أطول من 24 بايت تُرفض بلا panic!
        assert_eq!(parse_vtable_header(&[]), None);
        assert_eq!(parse_vtable_header(&raw[..23]), None);
        let mut too_long = [0u8; 25];
        too_long[..24].copy_from_slice(&raw);
        assert_eq!(parse_vtable_header(&too_long), None);

        // محاذاة صفرية أو ليست قوة للعدد 2 تُرفض
        let mut zero_align = raw;
        zero_align[16..24].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(parse_vtable_header(&zero_align), None);

        let mut bad_align = raw;
        bad_align[16..24].copy_from_slice(&6u64.to_le_bytes());
        assert_eq!(parse_vtable_header(&bad_align), None);
    }
}
