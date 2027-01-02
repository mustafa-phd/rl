//! الدرس 11.1: الهندسة العكسية، بصمات `ABI`، تصنيف تشويه رموز Rust (`legacy`/`v0`)،
//! وفك ترويسة جدول الدوال الافتراضية (`VtableHeader`) تحت `#![forbid(unsafe_code)]`.
//!
//! **القاعدة الجوهرية:**
//! - تفصل ثنائيات Rust المجرَّدة الرموز بين المخطّط التقليدي (`_ZN...`) والمخطّط الحديث
//!   `v0` وفق **RFC 2603** (`_R...`).
//! - تبدأ كل ترويسة `vtable` على معمارية 64-بت بثلاثة حقول `u64` ثابتة الترتيب في `.data.rel.ro`:
//!   `drop_in_place` (`+0x00`)، و`size` (`+0x08`)، و`align` (`+0x10` — يجب أن تكون قوة للعدد 2).

/// تدوير بتّي يساري لعدد `u32` عبر [`u32::rotate_left`] (يلتفّ مقدار الإزاحة `shift_bits` تلقائيًا بتردّد 32).
///
/// يترجمه LLVM إلى تعليمة عتادية واحدة (`rol` على `x86_64` أو `ror` على `AArch64`) بلا تفرّع.
#[inline]
pub const fn rotl32(value: u32, shift_bits: u32) -> u32 {
    value.rotate_left(shift_bits)
}

/// مخطّط تشويه رموز Rust (`Symbol Mangling Scheme`) في ثنائيات `ELF`.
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
const fn is_v0_path_tag(tag_byte: u8) -> bool {
    matches!(tag_byte, b'N' | b'C' | b'M' | b'X' | b'Y' | b'I')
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
    let [first, second, ..] = *bytes else {
        return false;
    };
    match first {
        // مسار متداخل: `N <namespace> <path> <ident>` (أحرف صغيرة أو `C` للدالة المغلقة (`closure`) أو `S` لطبقة التكييف (`shim`))
        b'N' => matches!(second, b'a'..=b'z' | b'C' | b'S'),
        // جذر حزمة: `C [<disambiguator 's'>] ["u"] <decimal-len> ...`
        b'C' => matches!(second, b's' | b'u' | b'0'..=b'9'),
        // تنفيذ متأصّل أو لسمة: `M`/`X` متبوعة بـ `'s'` أو وسم مسار
        b'M' | b'X' => second == b's' || is_v0_path_tag(second),
        // تعريف سمة: `Y <type> <path>`
        b'Y' => {
            second.is_ascii_lowercase()
                || is_v0_path_tag(second)
                || matches!(
                    second,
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
    let (chunks, rem) = bytes.as_chunks::<8>();
    if !rem.is_empty() {
        return None;
    }
    let [drop_bytes, size_bytes, align_bytes] = *chunks else {
        return None;
    };
    let drop_ptr = u64::from_le_bytes(drop_bytes);
    let size = u64::from_le_bytes(size_bytes);
    let align = u64::from_le_bytes(align_bytes);

    if !align.is_power_of_two() {
        return None;
    }

    Some(VtableHeader {
        drop_ptr,
        size,
        align,
    })
}

/// يعكس تحويل هدف الهندسة العكسية (`re_vault_target`) لاستعادة المفتاح الخام (8 بايت)
/// من البصمة المشفّرة المستخرجة عبر `objdump -d`.
pub fn recover_re_vault_key(encoded: &[u8; 8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    let mut prev = 0x5Au8;
    for (&byte, dst) in encoded.iter().zip(out.iter_mut()) {
        *dst = byte.wrapping_sub(0x1D).rotate_right(3) ^ prev;
        prev = byte;
    }
    out
}
