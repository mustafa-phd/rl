//! أنواع الأخطاء والرموز وأقنعة المحدّدات لماسح XML (`simdxml`).

use std::fmt;

/// أخطاء ماسح XML المغلق على الفشل (`Fail-Closed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum XmlScanError {
    /// تصريح `<!DOCTYPE` أو `<!ENTITY` محظور عند الإزاحة `pos` لمنع `XXE`/`Billion-Laughs` وفساد التأطير.
    ForbiddenDoctypeOrEntity { pos: usize },
    /// وسم فُتح عند `open_pos` ولم يُغلق بـ `>` قبل نهاية المدخل.
    UnclosedTag { open_pos: usize },
    /// مقطع `<![CDATA[` فُتح عند `open_pos` ولم يُغلق بـ `]]>` قبل نهاية المدخل.
    UnclosedCData { open_pos: usize },
    /// تعليق `<!--` فُتح عند `open_pos` ولم يُغلق بـ `-->` قبل نهاية المدخل.
    UnclosedComment { open_pos: usize },
}

impl fmt::Display for XmlScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ForbiddenDoctypeOrEntity { pos } => {
                write!(f, "forbidden XML DOCTYPE/ENTITY declaration at byte {pos}")
            }
            Self::UnclosedTag { open_pos } => {
                write!(f, "unclosed XML tag opened at byte {open_pos}")
            }
            Self::UnclosedCData { open_pos } => {
                write!(f, "unclosed XML CDATA section opened at byte {open_pos}")
            }
            Self::UnclosedComment { open_pos } => {
                write!(f, "unclosed XML comment opened at byte {open_pos}")
            }
        }
    }
}

impl std::error::Error for XmlScanError {}

#[inline]
pub(super) fn is_forbidden_dtd_decl(tail: &[u8]) -> bool {
    tail.get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"<!DOCTYPE"))
        || tail
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"<!ENTITY"))
}

/// نوع الرمز في الشريط المسطّح (`Flat Tape`) لماسح XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlTokenKind {
    /// وسم فتح أو ذاتي الإغلاق (مثل `<item id="1">` أو `<br/>`) — يحمل الشريحة بين `<` و `>`.
    StartTag,
    /// وسم إغلاق (مثل `</item>`) — يحمل الشريحة بين `</` و `>`.
    EndTag,
    /// نص ظاهر بين الوسوم (شريحة غير فارغة).
    Text,
    /// مقطع CDATA (مثل `<![CDATA[...]]>`) — يحمل المحتوى الداخلي بين `<![CDATA[` و `]]>`.
    CData,
    /// تعليق XML (مثل `<!--...-->`) — يحمل المحتوى الداخلي بين `<!--` و `-->`.
    Comment,
}

impl XmlTokenKind {
    /// إزاحة الترويسة بالبايت لكل نوع رمز XML (`Text` = 0، `<` = 1، `</` = 2، `<!--` = 4، `<![CDATA[` = 9).
    #[inline]
    pub const fn header_offset(self) -> usize {
        match self {
            Self::Text => 0,
            Self::StartTag => 1,
            Self::EndTag => 2,
            Self::Comment => 4,
            Self::CData => 9,
        }
    }
}

/// رمز واحد في الشريط المسطّح يحمل شريحة صفرية النسخ `&'a [u8]` تشير مباشرةً إلى المدخل الأصلي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlToken<'a> {
    pub kind: XmlTokenKind,
    pub pos: usize,
    pub slice: &'a [u8],
}

/// الشريط المسطّح (`Flat Tape`) لـ XML: مصفوفة متجاورة بدل شجرة DOM مبعثرة على ذاكرة الكومة (`Heap`).
pub type XmlTape<'a> = Vec<XmlToken<'a>>;

/// مدخل شريط إزاحات خالٍ من مدد الصلاحية لرموز XML (24 بايت على 64-بت).
pub type XmlTokenSpan = crate::SpanEntry<XmlTokenKind>;

/// شريط إزاحات مسطّح لـ XML قابل لإعادة الاستخدام عبر `clear()` دون أي تخصيص جديد على الكومة.
pub type XmlSpanTape = crate::SpanTape<XmlTokenKind>;

impl XmlTokenSpan {
    /// استرجاع شريحة `&'a [u8]` صفرية النسخ بزمن `O(1)` عبر إزاحة الترويسة الحتمية لكل نوع رمز XML
    /// مع فحص الفيضان والحدود، وإرجاع `None` بدل `panic!` عند تمرير مخزن مبتور أو غير مطابق.
    #[inline]
    pub fn slice<'a>(&self, input: &'a [u8]) -> Option<&'a [u8]> {
        self.checked_slice_with_offset(input, self.kind().header_offset())
    }

    /// تحويل مدخل الإزاحة إلى [`XmlToken`] يحمل الشريحة المستعارة من `input`، أو `None` عند تجاوز الحدود.
    #[inline]
    pub fn to_token<'a>(&self, input: &'a [u8]) -> Option<XmlToken<'a>> {
        Some(XmlToken {
            kind: *self.kind(),
            pos: self.pos(),
            slice: self.slice(input)?,
        })
    }
}

/// بناء مصرف [`crate::SliceTapeSink`] يجمع رموز [`XmlToken`] في تمريرة واحدة دون شريط إزاحات وسيط.
#[inline]
pub(super) fn xml_tape_sink<'a>(
    input: &'a [u8],
) -> crate::SliceTapeSink<
    'a,
    XmlTokenKind,
    XmlToken<'a>,
    impl crate::SliceTokenBuilder<'a, XmlTokenKind, XmlToken<'a>>,
> {
    let cap = if input.is_empty() {
        0
    } else {
        (input.len() / 8).max(4)
    };
    crate::SliceTapeSink::with_capacity(
        input,
        cap,
        |buf: &'a [u8], kind: XmlTokenKind, pos: usize, len: usize| {
            let start = pos + kind.header_offset();
            XmlToken {
                kind,
                pos,
                slice: buf.get(start..start + len).unwrap_or_default(),
            }
        },
    )
}

/// أقنعة المحارف الهيكلية الإحدى عشر (`11` محرفًا) لـ XML في كتلة 64 بايت (`< > / ! ? [ ] = " ' -`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct XmlBlockMasks {
    pub(super) lt: u64,
    pub(super) gt: u64,
    pub(super) rbracket: u64,
    pub(super) dquote: u64,
    pub(super) squote: u64,
    pub(super) dash: u64,
    /// قناع مجمّع لجميع المحارف الهيكلية الإحدى عشر (`11` محرفًا) (`< > / ! ? [ ] = " ' -`) لتسريع تخطي الكتل النصية الخالصة.
    pub(super) structural: u64,
}

/// أقنعة المحدّدات متعددة البايتات المحسوبة بإزاحة الأقنعة مع ترحيل عبر حدود 64 بايت.
///
/// كل بت مضاء `i` يشير إلى **آخر بايت** في المحدّد:
/// - `cdata_prefix_end`: نهاية `<![` (عند `[` -> البداية `i - 2`)
/// - `cdata_end`: نهاية `]]>` (عند `>` -> البداية `i - 2`)
/// - `comment_start_end`: نهاية `<!--` (عند ثاني `-` -> البداية `i - 3`)
/// - `comment_end`: نهاية `-->` (عند `>` -> البداية `i - 2`)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DelimiterMasks64 {
    pub cdata_prefix_end: u64,
    pub cdata_end: u64,
    pub comment_start_end: u64,
    pub comment_end: u64,
}

/// حالة الترحيل للأقنعة المزاحة عبر حدود كتل 64 بايت (آخر 1–3 بتات من الكتلة السابقة).
#[derive(Debug, Clone, Copy, Default)]
pub struct DelimiterCarry {
    prev_lt: u64,
    prev_bang: u64,
    prev_rbracket: u64,
    prev_dash: u64,
}

impl DelimiterCarry {
    /// حساب أقنعة المحدّدات متعددة البايتات (`<![`, `]]>`, `<!--`, `-->`) للكتلة الحالية وتحديث الترحيل.
    #[inline]
    pub fn advance(
        &mut self,
        lt: u64,
        gt: u64,
        bang: u64,
        lbracket: u64,
        rbracket: u64,
        dash: u64,
    ) -> DelimiterMasks64 {
        let lt_prev2 = (lt << 2) | ((self.prev_lt >> 1) & 0b11);
        let lt_prev3 = (lt << 3) | (self.prev_lt & 0b111);
        let bang_prev1 = (bang << 1) | ((self.prev_bang >> 1) & 0b1);
        let bang_prev2 = (bang << 2) | (self.prev_bang & 0b11);
        let rbracket_prev1 = (rbracket << 1) | ((self.prev_rbracket >> 1) & 0b1);
        let rbracket_prev2 = (rbracket << 2) | (self.prev_rbracket & 0b11);
        let dash_prev1 = (dash << 1) | ((self.prev_dash >> 1) & 0b1);
        let dash_prev2 = (dash << 2) | (self.prev_dash & 0b11);

        // حفظ أعلى البتات (61..=63 أو 62..=63) للكتلة التالية
        self.prev_lt = lt >> 61;
        self.prev_bang = bang >> 62;
        self.prev_rbracket = rbracket >> 62;
        self.prev_dash = dash >> 62;

        DelimiterMasks64 {
            cdata_prefix_end: lbracket & bang_prev1 & lt_prev2,
            cdata_end: gt & rbracket_prev1 & rbracket_prev2,
            comment_start_end: dash & dash_prev1 & bang_prev2 & lt_prev3,
            comment_end: gt & dash_prev1 & dash_prev2,
        }
    }
}

/// أقنعة محدّدَي الإغلاق (`]]>` و `-->`) المحسوبة في الحلقة الساخنة فقط.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct ClosingDelimiterMasks64 {
    pub(super) cdata_end: u64,
    pub(super) comment_end: u64,
}

/// حالة الترحيل الخاصة بالحلقة الساخنة لمحدّدَي الإغلاق (`]]>` و `-->`) عبر حدود 64 بايت.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ClosingDelimiterCarry {
    prev_rbracket: u64,
    prev_dash: u64,
}

impl ClosingDelimiterCarry {
    #[inline(always)]
    pub(super) fn advance(&mut self, gt: u64, rbracket: u64, dash: u64) -> ClosingDelimiterMasks64 {
        let rbracket_prev1 = (rbracket << 1) | ((self.prev_rbracket >> 1) & 0b1);
        let rbracket_prev2 = (rbracket << 2) | (self.prev_rbracket & 0b11);
        let dash_prev1 = (dash << 1) | ((self.prev_dash >> 1) & 0b1);
        let dash_prev2 = (dash << 2) | (self.prev_dash & 0b11);

        self.prev_rbracket = rbracket >> 62;
        self.prev_dash = dash >> 62;

        ClosingDelimiterMasks64 {
            cdata_end: gt & rbracket_prev1 & rbracket_prev2,
            comment_end: gt & dash_prev1 & dash_prev2,
        }
    }
}
