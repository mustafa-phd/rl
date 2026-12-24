//! ماسح XML فائق السرعة بنمط **`simdxml`** (64 بايت بـ **AVX2** على `x86_64` و **ARM64 NEON** على `aarch64` + مسار محمول آمن)
//! يعيد استخدام `eq_mask_u64` و `prefix_xor_u64` من [`crate::scanner`]، وتستخدم الحلقة الساخنة
//! أقنعة مزاحة مع ترحيل عبر حدود 64 بايت لكشف محدّدَي الإغلاق `]]>` و `-->` دون تفرّع بينما
//! تتحقق من `<![CDATA[` و `<!--` عند `<`، وتبقى [`DelimiterCarry`] عامة لتعليم الأقنعة المزاحة
//! للمحدّدات الأربعة كلها، ثم يُصدر شريطًا مسطّحًا صفري النسخ (`Flat Tape`: `Vec<XmlToken<'a>>`)
//! مطابقًا لـ `scan_xml_naive` بايتًا لبايت.
//!
//! ## ملاحظات أمنية ومعمارية للمرحلة 2 (`Stage 2`)
//! - **رفض `<!DOCTYPE` و `<!ENTITY` صراحةً:** تجاهل توسيع `DTD` يمنع *تنفيذ* هجمات `XXE` و `Billion-Laughs`،
//!   **ولكن** إدخالًا مثل `<!DOCTYPE foo [ <!ENTITY a "x"> ]>` يُؤطَّر هنا كـ [`XmlTokenKind::StartTag`]
//!   يُغلق عند أول `>` داخلية مما يفسد تأطير الشريط المسطّح (`Flat Tape`)؛ لذلك يجب على المرحلة 2
//!   رفض `<!DOCTYPE` و `<!ENTITY` صراحةً على مدخلات XML غير الموثوقة.
//! - **إرجاع `Err` صريح للبنى غير المغلقة:** بينما تكتمل المرحلة 1 بزمن خطي `O(n)` دون `panic!`،
//!   يجب على المرحلة 2 إرجاع `Err` صريح عند وجود نصوص مقتبسة أو وسوم أو مقاطع `CDATA` أو تعليقات غير مغلقة/مبتورة.
//! - **دعم المعماريات (`aarch64`):** يوفّر `simdxml.rs` مسار **ARM64 NEON** أصليًا بكتل 64 بايت
//!   (`vqtbl1q_u8` و `vtstq_u8` و `vceqq_u8` و [`crate::neon_movemask_64`]) على `Apple Silicon`
//!   و `AWS Graviton` بتطابق كامل مع مسار `AVX2` والمسار المحمول الآمن (`scan_xml_simd_portable`).

use crate::scanner::{eq_mask_u64, prefix_xor_u64};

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

/// رمز واحد في الشريط المسطّح يحمل شريحة صفرية النسخ `&'a [u8]` تشير مباشرةً إلى المدخل الأصلي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlToken<'a> {
    pub kind: XmlTokenKind,
    pub pos: usize,
    pub slice: &'a [u8],
}

/// الشريط المسطّح (`Flat Tape`) لـ XML: مصفوفة متجاورة بدل شجرة DOM مبعثرة على الـ Heap.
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
        let header_offset = match self.kind {
            XmlTokenKind::Text => 0,
            XmlTokenKind::StartTag => 1,
            XmlTokenKind::EndTag => 2,
            XmlTokenKind::Comment => 4,
            XmlTokenKind::CData => 9,
        };
        self.checked_slice_with_offset(input, header_offset)
    }

    /// تحويل مدخل الإزاحة إلى [`XmlToken`] يحمل الشريحة المستعارة من `input`، أو `None` عند تجاوز الحدود.
    #[inline]
    pub fn to_token<'a>(&self, input: &'a [u8]) -> Option<XmlToken<'a>> {
        Some(XmlToken {
            kind: self.kind,
            pos: self.pos(),
            slice: self.slice(input)?,
        })
    }
}

/// مصرف مباشر يبني [`XmlTape`] من شرائح مستعارة `&'a [u8]` في تمريرة واحدة دون شريط إزاحات وسيط.
struct XmlTapeSink<'a> {
    input: &'a [u8],
    tape: XmlTape<'a>,
}

impl<'a> XmlTapeSink<'a> {
    #[inline]
    fn for_input(input: &'a [u8]) -> Self {
        let cap = if input.is_empty() {
            0
        } else {
            (input.len() / 8).max(4)
        };
        Self {
            input,
            tape: XmlTape::with_capacity(cap),
        }
    }
}

impl crate::SpanSink<XmlTokenKind> for XmlTapeSink<'_> {
    #[inline(always)]
    fn clear(&mut self) {
        self.tape.clear();
    }

    #[inline(always)]
    fn push_span(&mut self, kind: XmlTokenKind, pos: usize, len: usize) {
        let header_offset = match kind {
            XmlTokenKind::Text => 0,
            XmlTokenKind::StartTag => 1,
            XmlTokenKind::EndTag => 2,
            XmlTokenKind::Comment => 4,
            XmlTokenKind::CData => 9,
        };
        let start = pos + header_offset;
        self.tape.push(XmlToken {
            kind,
            pos,
            slice: &self.input[start..start + len],
        });
    }
}

#[inline]
fn find_delim3(input: &[u8], start: usize, delim: &[u8; 3]) -> Option<usize> {
    input
        .get(start..)?
        .windows(3)
        .position(|w| w == delim)
        .map(|rel| start + rel)
}

#[inline]
fn scan_xml_naive_sink<S: crate::SpanSink<XmlTokenKind>>(input: &[u8], out: &mut S) {
    out.clear();
    let mut i = 0usize;
    let mut text_start = 0usize;
    let len = input.len();

    while i < len {
        if input[i] != b'<' {
            i += 1;
            continue;
        }
        if text_start < i {
            out.push_span(XmlTokenKind::Text, text_start, i - text_start);
        }

        let open_pos = i;
        if input[i..].starts_with(b"<![CDATA[") {
            let content_start = i + 9;
            let Some(end) = find_delim3(input, content_start, b"]]>") else {
                return;
            };
            out.push_span(XmlTokenKind::CData, open_pos, end - content_start);
            i = end + 3;
            text_start = i;
        } else if input[i..].starts_with(b"<!--") {
            let content_start = i + 4;
            let Some(end) = find_delim3(input, content_start, b"-->") else {
                return;
            };
            out.push_span(XmlTokenKind::Comment, open_pos, end - content_start);
            i = end + 3;
            text_start = i;
        } else {
            let is_end = input.get(i + 1) == Some(&b'/');
            let mut j = if is_end { i + 2 } else { i + 1 };
            let mut active_quote: Option<u8> = None;
            let mut closed = false;
            while j < len {
                let b = input[j];
                match active_quote {
                    Some(q) if b == q => active_quote = None,
                    Some(_) => {}
                    None if b == b'"' || b == b'\'' => active_quote = Some(b),
                    None if b == b'>' => {
                        let slice_start = if is_end { open_pos + 2 } else { open_pos + 1 };
                        let kind = if is_end {
                            XmlTokenKind::EndTag
                        } else {
                            XmlTokenKind::StartTag
                        };
                        out.push_span(kind, open_pos, j - slice_start);
                        i = j + 1;
                        text_start = i;
                        closed = true;
                        break;
                    }
                    None => {}
                }
                j += 1;
            }
            if !closed {
                return;
            }
        }
    }

    if text_start < len {
        out.push_span(XmlTokenKind::Text, text_start, len - text_start);
    }
}

/// خط الأساس الساذج لـ XML مع إعادة استخدام شريط إزاحات [`XmlSpanTape`] دون تخصيص جديد على الكومة.
pub fn scan_xml_naive_into(input: &[u8], out: &mut XmlSpanTape) {
    scan_xml_naive_sink(input, out);
}

/// خط الأساس الساذج: مسح XML بايتًا تلو الآخر مع تفرعات شرطية (المرجع الحتمي `Scalar Oracle`).
pub fn scan_xml_naive(input: &[u8]) -> XmlTape<'_> {
    let mut sink = XmlTapeSink::for_input(input);
    scan_xml_naive_sink(input, &mut sink);
    sink.tape
}

/// أقنعة المحارف الهيكلية الـ 11 لـ XML في كتلة 64 بايت (`< > / ! ? [ ] = " ' -`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct XmlBlockMasks {
    lt: u64,
    gt: u64,
    rbracket: u64,
    dquote: u64,
    squote: u64,
    dash: u64,
    /// قناع مجمّع لجميع المحارف الهيكلية الـ 11 (`< > / ! ? [ ] = " ' -`) لتسريع تخطي الكتل النصية الخالصة.
    structural: u64,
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

/// حالة آلة المسح في المرحلة 2 عبر كتل 64 بايت.
#[derive(Debug, Clone, Copy)]
enum ScanMode {
    Text {
        text_start: usize,
    },
    Tag {
        open_pos: usize,
        is_end: bool,
        active_quote: Option<u8>,
    },
    CData {
        open_pos: usize,
        content_start: usize,
    },
    Comment {
        open_pos: usize,
        content_start: usize,
    },
}

/// أقنعة محدّدَي الإغلاق (`]]>` و `-->`) المحسوبة في الحلقة الساخنة فقط.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ClosingDelimiterMasks64 {
    cdata_end: u64,
    comment_end: u64,
}

/// حالة الترحيل الخاصة بالحلقة الساخنة لمحدّدَي الإغلاق (`]]>` و `-->`) عبر حدود 64 بايت.
#[derive(Debug, Clone, Copy, Default)]
struct ClosingDelimiterCarry {
    prev_rbracket: u64,
    prev_dash: u64,
}

impl ClosingDelimiterCarry {
    #[inline(always)]
    fn advance(&mut self, gt: u64, rbracket: u64, dash: u64) -> ClosingDelimiterMasks64 {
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

struct XmlScanState<'a, S> {
    mode: ScanMode,
    cursor: usize,
    carry: ClosingDelimiterCarry,
    out: &'a mut S,
}

impl<'a, S: crate::SpanSink<XmlTokenKind>> XmlScanState<'a, S> {
    #[inline]
    fn new(out: &'a mut S) -> Self {
        Self {
            mode: ScanMode::Text { text_start: 0 },
            cursor: 0,
            carry: ClosingDelimiterCarry::default(),
            out,
        }
    }

    #[inline(always)]
    fn process_block_with<F>(
        &mut self,
        raw: XmlBlockMasks,
        valid_mask: u64,
        base: usize,
        input: &[u8],
        mut prefix_xor_fn: F,
    ) where
        F: FnMut(u64) -> u64,
    {
        let lt = raw.lt & valid_mask;
        let gt = raw.gt & valid_mask;
        let rbracket = raw.rbracket & valid_mask;
        let dquote = raw.dquote & valid_mask;
        let squote = raw.squote & valid_mask;
        let dash = raw.dash & valid_mask;

        // المرحلة 1.5: أقنعة محدّدَي الإغلاق (`]]>` و `-->`) المزاحة مع ترحيل عبر حدود 64 بايت
        let delims = self.carry.advance(gt, rbracket, dash);

        // مسار سريع: إذا لم يحتوِ المقطع على أي رمز هيكلي XML نتخطى الكتلة كلها في فرع واحد
        if (raw.structural & valid_mask) == 0 {
            return;
        }

        let block_end = base + 64;
        while self.cursor < block_end {
            let offset = self.cursor.saturating_sub(base);
            if offset >= 64 {
                break;
            }
            let rem_mask = (!0u64 << offset) & valid_mask;
            if rem_mask == 0 {
                break;
            }

            match self.mode {
                ScanMode::Text { text_start } => {
                    let active_lt = lt & rem_mask;
                    if active_lt == 0 {
                        self.cursor = block_end;
                        break;
                    }
                    let pos = base + active_lt.trailing_zeros() as usize;
                    if text_start < pos {
                        self.out
                            .push_span(XmlTokenKind::Text, text_start, pos - text_start);
                    }

                    if input[pos..].starts_with(b"<![CDATA[") {
                        let content_start = pos + 9;
                        self.mode = ScanMode::CData {
                            open_pos: pos,
                            content_start,
                        };
                        // `]]>` يتكون من 3 بايتات؛ أول نهاية صالحة عند `content_start + 2`
                        self.cursor = content_start + 2;
                    } else if input[pos..].starts_with(b"<!--") {
                        let content_start = pos + 4;
                        self.mode = ScanMode::Comment {
                            open_pos: pos,
                            content_start,
                        };
                        // `-->` يتكون من 3 بايتات؛ أول نهاية صالحة عند `content_start + 2` (يمنع `<!-->`)
                        self.cursor = content_start + 2;
                    } else if input.get(pos + 1) == Some(&b'/') {
                        self.mode = ScanMode::Tag {
                            open_pos: pos,
                            is_end: true,
                            active_quote: None,
                        };
                        self.cursor = pos + 2;
                    } else {
                        self.mode = ScanMode::Tag {
                            open_pos: pos,
                            is_end: false,
                            active_quote: None,
                        };
                        self.cursor = pos + 1;
                    }
                }
                ScanMode::CData {
                    open_pos,
                    content_start,
                } => {
                    let active_end = delims.cdata_end & rem_mask;
                    if active_end == 0 {
                        self.cursor = block_end;
                        break;
                    }
                    let end_pos = base + active_end.trailing_zeros() as usize;
                    self.out.push_span(
                        XmlTokenKind::CData,
                        open_pos,
                        (end_pos - 2) - content_start,
                    );
                    self.mode = ScanMode::Text {
                        text_start: end_pos + 1,
                    };
                    self.cursor = end_pos + 1;
                }
                ScanMode::Comment {
                    open_pos,
                    content_start,
                } => {
                    let active_end = delims.comment_end & rem_mask;
                    if active_end == 0 {
                        self.cursor = block_end;
                        break;
                    }
                    let end_pos = base + active_end.trailing_zeros() as usize;
                    self.out.push_span(
                        XmlTokenKind::Comment,
                        open_pos,
                        (end_pos - 2) - content_start,
                    );
                    self.mode = ScanMode::Text {
                        text_start: end_pos + 1,
                    };
                    self.cursor = end_pos + 1;
                }
                ScanMode::Tag {
                    open_pos,
                    is_end,
                    mut active_quote,
                } => {
                    let dq = dquote & rem_mask;
                    let sq = squote & rem_mask;
                    let gt_rem = gt & rem_mask;

                    // المسار السريع بـ `prefix_xor` بلا تفرّع (عتاديًا بـ PCLMULQDQ/PMULL أو قياسيًا)
                    let single_quote_kind = match active_quote {
                        None => dq == 0 || sq == 0,
                        Some(b'"') => sq == 0,
                        Some(b'\'') => dq == 0,
                        _ => false,
                    };

                    if single_quote_kind {
                        let (q_mask, q_byte, init_in_q) = if active_quote == Some(b'\'')
                            || (active_quote.is_none() && dq == 0 && sq != 0)
                        {
                            (
                                sq,
                                b'\'',
                                if active_quote == Some(b'\'') {
                                    u64::MAX
                                } else {
                                    0
                                },
                            )
                        } else {
                            (
                                dq,
                                b'"',
                                if active_quote == Some(b'"') {
                                    u64::MAX
                                } else {
                                    0
                                },
                            )
                        };

                        let in_quote = prefix_xor_fn(q_mask) ^ init_in_q;
                        let unquoted_gt = gt_rem & !in_quote;
                        if unquoted_gt != 0 {
                            let close_pos = base + unquoted_gt.trailing_zeros() as usize;
                            self.emit_tag(open_pos, close_pos, is_end);
                        } else {
                            // ترحيل حالة الاقتباس للكتلة التالية عبر فحص البت 63 من `in_quote`
                            let still_in_quote = (in_quote as i64) < 0;
                            self.mode = ScanMode::Tag {
                                open_pos,
                                is_end,
                                active_quote: if still_in_quote { Some(q_byte) } else { None },
                            };
                            self.cursor = block_end;
                            break;
                        }
                    } else {
                        // مسار احتياطي للسمات المختلطة (`"it's > ok"` مع `'say "hi"'` في نفس الكتلة) عبر `blsr`
                        let mut events = dq | sq | gt_rem;
                        let mut closed = false;
                        while events != 0 {
                            let bit = events.trailing_zeros() as usize;
                            events &= events - 1;
                            let pos = base + bit;
                            let b = input[pos];
                            match active_quote {
                                Some(q) if b == q => active_quote = None,
                                Some(_) => {}
                                None if b == b'"' || b == b'\'' => active_quote = Some(b),
                                None if b == b'>' => {
                                    self.emit_tag(open_pos, pos, is_end);
                                    closed = true;
                                    break;
                                }
                                None => {}
                            }
                        }
                        if !closed {
                            self.mode = ScanMode::Tag {
                                open_pos,
                                is_end,
                                active_quote,
                            };
                            self.cursor = block_end;
                            break;
                        }
                    }
                }
            }
        }
    }

    #[inline(always)]
    fn process_block(&mut self, raw: XmlBlockMasks, valid_mask: u64, base: usize, input: &[u8]) {
        self.process_block_with(raw, valid_mask, base, input, prefix_xor_u64);
    }

    #[inline]
    fn emit_tag(&mut self, open_pos: usize, close_pos: usize, is_end: bool) {
        let slice_start = if is_end { open_pos + 2 } else { open_pos + 1 };
        let kind = if is_end {
            XmlTokenKind::EndTag
        } else {
            XmlTokenKind::StartTag
        };
        self.out.push_span(kind, open_pos, close_pos - slice_start);
        self.mode = ScanMode::Text {
            text_start: close_pos + 1,
        };
        self.cursor = close_pos + 1;
    }

    #[inline]
    fn finish(self, input_len: usize) {
        if let ScanMode::Text { text_start } = self.mode
            && text_start < input_len
        {
            self.out
                .push_span(XmlTokenKind::Text, text_start, input_len - text_start);
        }
    }
}

/// تصنيف كتلة 64 بايت عبر المسار المحمول (إعادة استخدام `eq_mask_u64` من `scanner.rs`).
#[inline]
fn classify_xml_64_portable(block: &[u8; 64]) -> XmlBlockMasks {
    let mut m = XmlBlockMasks::default();
    let (words, _) = block.as_chunks::<8>();

    for (i, chunk) in words.iter().enumerate() {
        let word = u64::from_le_bytes(*chunk);
        let shift = i * 8;

        let lt = eq_mask_u64(word, b'<');
        let gt = eq_mask_u64(word, b'>');
        let slash = eq_mask_u64(word, b'/');
        let bang = eq_mask_u64(word, b'!');
        let question = eq_mask_u64(word, b'?');
        let lbracket = eq_mask_u64(word, b'[');
        let rbracket = eq_mask_u64(word, b']');
        let eq = eq_mask_u64(word, b'=');
        let dquote = eq_mask_u64(word, b'"');
        let squote = eq_mask_u64(word, b'\'');
        let dash = eq_mask_u64(word, b'-');

        m.lt |= u64::from(lt) << shift;
        m.gt |= u64::from(gt) << shift;
        m.rbracket |= u64::from(rbracket) << shift;
        m.dquote |= u64::from(dquote) << shift;
        m.squote |= u64::from(squote) << shift;
        m.dash |= u64::from(dash) << shift;
        m.structural |= u64::from(
            lt | gt | slash | bang | question | lbracket | rbracket | eq | dquote | squote | dash,
        ) << shift;
    }

    m
}

#[inline]
fn scan_xml_simd_portable_sink<S: crate::SpanSink<XmlTokenKind>>(input: &[u8], out: &mut S) {
    out.clear();
    let mut state = XmlScanState::new(out);
    crate::simd_ops::for_each_block_64!(input, |chunk, valid_mask, base| {
        let masks = classify_xml_64_portable(chunk);
        state.process_block(masks, valid_mask, base, input);
    });
    state.finish(input.len());
}

/// المسار الاحتياطي المحمول (64 بايت لكل كتلة) مع إعادة استخدام شريط إزاحات [`XmlSpanTape`].
pub fn scan_xml_simd_portable_into(input: &[u8], out: &mut XmlSpanTape) {
    scan_xml_simd_portable_sink(input, out);
}

/// المسار الاحتياطي المحمول (64 بايت لكل كتلة) عند غياب AVX2 أو على معماريات غير `x86_64`.
pub fn scan_xml_simd_portable(input: &[u8]) -> XmlTape<'_> {
    let mut sink = XmlTapeSink::for_input(input);
    scan_xml_simd_portable_sink(input, &mut sink);
    sink.tape
}

// جدول Nibble مشترك (16 بايت) لتصنيف الرموز الـ 11 (< > / ! ? [ ] = " ' -) دون أي إيجابيات كاذبة:
// bit 0 (0x01): '!'(0x21), '"'(0x22), '\''(0x27), '-'(0x2D), '/'(0x2F) -> hi = 2, lo in {1, 2, 7, D, F}
// bit 1 (0x02): '<'(0x3C), '='(0x3D), '>'(0x3E), '?'(0x3F)             -> hi = 3, lo in {C, D, E, F}
// bit 2 (0x04): '['(0x5B), ']'(0x5D)                                   -> hi = 5, lo in {B, D}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const XML_LO_LANE: [u8; 16] = [
    0, 0x01, 0x01, 0, 0, 0, 0, 0x01, 0, 0, 0, 0x04, 0x02, 0x07, 0x02, 0x03,
];
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const XML_HI_LANE: [u8; 16] = [0, 0, 0x01, 0x02, 0, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// الحلقة المشتركة للمرحلة 1 بـ **AVX2 (64 بايت لكل دورة)** مع تخصص ثابت لدالة `prefix_xor`:
/// جدول Nibble (`_mm256_shuffle_epi8`) لتصنيف المحارف الهيكلية الـ 11 معًا (`< > / ! ? [ ] = " ' -`)
/// + `_mm256_cmpeq_epi8`/`_mm256_movemask_epi8` لإنتاج الأقنعة الفردية للمحدّدات المزاحة.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
fn scan_xml_simd_avx2_with_sink<S, F>(
    _token: crate::simd_ops::Avx2Token,
    input: &[u8],
    out: &mut S,
    mut prefix_xor_fn: F,
) where
    S: crate::SpanSink<XmlTokenKind>,
    F: FnMut(u64) -> u64,
{
    use std::arch::x86_64::*;

    struct Avx2Tables {
        lo_tbl: __m256i,
        hi_tbl: __m256i,
        mask_0f: __m256i,
        zero: __m256i,
        v_lt: __m256i,
        v_gt: __m256i,
        v_rbracket: __m256i,
        v_dquote: __m256i,
        v_squote: __m256i,
        v_dash: __m256i,
    }

    let tbl = Avx2Tables {
        lo_tbl: crate::simd_ops::broadcast_lut_128(&XML_LO_LANE),
        hi_tbl: crate::simd_ops::broadcast_lut_128(&XML_HI_LANE),
        mask_0f: _mm256_set1_epi8(0x0F),
        zero: _mm256_setzero_si256(),
        v_lt: _mm256_set1_epi8(b'<' as i8),
        v_gt: _mm256_set1_epi8(b'>' as i8),
        v_rbracket: _mm256_set1_epi8(b']' as i8),
        v_dquote: _mm256_set1_epi8(b'"' as i8),
        v_squote: _mm256_set1_epi8(b'\'' as i8),
        v_dash: _mm256_set1_epi8(b'-' as i8),
    };

    #[target_feature(enable = "avx2")]
    #[inline]
    fn eq_mask_64(v0: __m256i, v1: __m256i, target: __m256i) -> u64 {
        let m0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, target)) as u32 as u64;
        let m1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, target)) as u32 as u64;
        m0 | (m1 << 32)
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn classify_64(chunk: &[u8; 64], t: &Avx2Tables) -> XmlBlockMasks {
        let (v0, v1) = crate::simd_ops::load_u8x64(chunk);

        let lo0 = _mm256_shuffle_epi8(t.lo_tbl, _mm256_and_si256(v0, t.mask_0f));
        let hi0 = _mm256_shuffle_epi8(
            t.hi_tbl,
            _mm256_and_si256(_mm256_srli_epi16(v0, 4), t.mask_0f),
        );
        let non_s0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(lo0, hi0), t.zero))
            as u32 as u64;

        let lo1 = _mm256_shuffle_epi8(t.lo_tbl, _mm256_and_si256(v1, t.mask_0f));
        let hi1 = _mm256_shuffle_epi8(
            t.hi_tbl,
            _mm256_and_si256(_mm256_srli_epi16(v1, 4), t.mask_0f),
        );
        let non_s1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(lo1, hi1), t.zero))
            as u32 as u64;

        let structural = !(non_s0 | (non_s1 << 32));
        if structural == 0 {
            return XmlBlockMasks::default();
        }
        XmlBlockMasks {
            lt: eq_mask_64(v0, v1, t.v_lt),
            gt: eq_mask_64(v0, v1, t.v_gt),
            rbracket: eq_mask_64(v0, v1, t.v_rbracket),
            dquote: eq_mask_64(v0, v1, t.v_dquote),
            squote: eq_mask_64(v0, v1, t.v_squote),
            dash: eq_mask_64(v0, v1, t.v_dash),
            structural,
        }
    }

    out.clear();
    let mut state = XmlScanState::new(out);
    crate::simd_ops::for_each_block_64!(input, |chunk, valid_mask, base| {
        let masks = classify_64(chunk, &tbl);
        state.process_block_with(masks, valid_mask, base, input, &mut prefix_xor_fn);
    });
    state.finish(input.len());
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn scan_xml_simd_avx2_sink<S: crate::SpanSink<XmlTokenKind>>(
    token: crate::simd_ops::Avx2Token,
    input: &[u8],
    out: &mut S,
) {
    scan_xml_simd_avx2_with_sink(token, input, out, prefix_xor_u64);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,pclmulqdq")]
fn scan_xml_simd_avx2_pclmul_sink<S: crate::SpanSink<XmlTokenKind>>(
    token: crate::simd_ops::Avx2PclmulToken,
    input: &[u8],
    out: &mut S,
) {
    scan_xml_simd_avx2_with_sink(token.avx2(), input, out, |mask| token.prefix_xor_u64(mask));
}

#[cfg(all(test, target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
fn scan_xml_simd_avx2(token: crate::simd_ops::Avx2Token, input: &[u8]) -> XmlTape<'_> {
    let mut sink = XmlTapeSink::for_input(input);
    scan_xml_simd_avx2_sink(token, input, &mut sink);
    sink.tape
}

#[cfg(all(test, target_arch = "x86_64"))]
#[target_feature(enable = "avx2,pclmulqdq")]
fn scan_xml_simd_avx2_pclmul(token: crate::simd_ops::Avx2PclmulToken, input: &[u8]) -> XmlTape<'_> {
    let mut sink = XmlTapeSink::for_input(input);
    scan_xml_simd_avx2_pclmul_sink(token, input, &mut sink);
    sink.tape
}

/// الحلقة المشتركة للمرحلة 1 بـ **ARM64 NEON (64 بايت لكل دورة عبر 4 متجهات 128-بت)** مع تخصص ثابت لدالة `prefix_xor`:
/// جدول Nibble (`vqtbl1q_u8` + `vshrq_n_u8::<4>` + `vtstq_u8`) لتصنيف المحارف الهيكلية الـ 11 معًا
/// (`< > / ! ? [ ] = " ' -`) + `vceqq_u8` و [`crate::neon_movemask_64`] لإنتاج الأقنعة الفردية.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
fn scan_xml_simd_neon_with_sink<S, F>(
    _token: crate::simd_ops::NeonToken,
    input: &[u8],
    out: &mut S,
    mut prefix_xor_fn: F,
) where
    S: crate::SpanSink<XmlTokenKind>,
    F: FnMut(u64) -> u64,
{
    use std::arch::aarch64::*;

    struct NeonTables {
        lo_tbl: uint8x16_t,
        hi_tbl: uint8x16_t,
        mask_0f: uint8x16_t,
        v_lt: uint8x16_t,
        v_gt: uint8x16_t,
        v_rbracket: uint8x16_t,
        v_dquote: uint8x16_t,
        v_squote: uint8x16_t,
        v_dash: uint8x16_t,
    }

    let lo_tbl = crate::simd_ops::load_u8x16(&XML_LO_LANE);
    let hi_tbl = crate::simd_ops::load_u8x16(&XML_HI_LANE);
    let tbl = NeonTables {
        lo_tbl,
        hi_tbl,
        mask_0f: vdupq_n_u8(0x0F),
        v_lt: vdupq_n_u8(b'<'),
        v_gt: vdupq_n_u8(b'>'),
        v_rbracket: vdupq_n_u8(b']'),
        v_dquote: vdupq_n_u8(b'"'),
        v_squote: vdupq_n_u8(b'\''),
        v_dash: vdupq_n_u8(b'-'),
    };

    #[target_feature(enable = "neon")]
    #[inline]
    fn eq_mask_64(
        v0: uint8x16_t,
        v1: uint8x16_t,
        v2: uint8x16_t,
        v3: uint8x16_t,
        target: uint8x16_t,
    ) -> u64 {
        crate::neon_movemask_64(
            vceqq_u8(v0, target),
            vceqq_u8(v1, target),
            vceqq_u8(v2, target),
            vceqq_u8(v3, target),
        )
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn classify_64(chunk: &[u8; 64], t: &NeonTables) -> XmlBlockMasks {
        let (v0, v1, v2, v3) = crate::simd_ops::load_u8x64(chunk);

        let s0 = vtstq_u8(
            vqtbl1q_u8(t.lo_tbl, vandq_u8(v0, t.mask_0f)),
            vqtbl1q_u8(t.hi_tbl, vshrq_n_u8::<4>(v0)),
        );
        let s1 = vtstq_u8(
            vqtbl1q_u8(t.lo_tbl, vandq_u8(v1, t.mask_0f)),
            vqtbl1q_u8(t.hi_tbl, vshrq_n_u8::<4>(v1)),
        );
        let s2 = vtstq_u8(
            vqtbl1q_u8(t.lo_tbl, vandq_u8(v2, t.mask_0f)),
            vqtbl1q_u8(t.hi_tbl, vshrq_n_u8::<4>(v2)),
        );
        let s3 = vtstq_u8(
            vqtbl1q_u8(t.lo_tbl, vandq_u8(v3, t.mask_0f)),
            vqtbl1q_u8(t.hi_tbl, vshrq_n_u8::<4>(v3)),
        );
        let structural = crate::neon_movemask_64(s0, s1, s2, s3);
        if structural == 0 {
            return XmlBlockMasks::default();
        }
        XmlBlockMasks {
            lt: eq_mask_64(v0, v1, v2, v3, t.v_lt),
            gt: eq_mask_64(v0, v1, v2, v3, t.v_gt),
            rbracket: eq_mask_64(v0, v1, v2, v3, t.v_rbracket),
            dquote: eq_mask_64(v0, v1, v2, v3, t.v_dquote),
            squote: eq_mask_64(v0, v1, v2, v3, t.v_squote),
            dash: eq_mask_64(v0, v1, v2, v3, t.v_dash),
            structural,
        }
    }

    out.clear();
    let mut state = XmlScanState::new(out);
    crate::simd_ops::for_each_block_64!(input, |chunk, valid_mask, base| {
        let masks = classify_64(chunk, &tbl);
        state.process_block_with(masks, valid_mask, base, input, &mut prefix_xor_fn);
    });
    state.finish(input.len());
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
fn scan_xml_simd_neon_sink<S: crate::SpanSink<XmlTokenKind>>(
    token: crate::simd_ops::NeonToken,
    input: &[u8],
    out: &mut S,
) {
    scan_xml_simd_neon_with_sink(token, input, out, prefix_xor_u64);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
fn scan_xml_simd_neon_pmull_sink<S: crate::SpanSink<XmlTokenKind>>(
    token: crate::simd_ops::NeonPmullToken,
    input: &[u8],
    out: &mut S,
) {
    scan_xml_simd_neon_with_sink(token.neon(), input, out, |mask| token.prefix_xor_u64(mask));
}

#[cfg(all(test, target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
fn scan_xml_simd_neon(token: crate::simd_ops::NeonToken, input: &[u8]) -> XmlTape<'_> {
    let mut sink = XmlTapeSink::for_input(input);
    scan_xml_simd_neon_sink(token, input, &mut sink);
    sink.tape
}

#[cfg(all(test, target_arch = "aarch64"))]
#[target_feature(enable = "neon,aes")]
fn scan_xml_simd_neon_pmull(token: crate::simd_ops::NeonPmullToken, input: &[u8]) -> XmlTape<'_> {
    let mut sink = XmlTapeSink::for_input(input);
    scan_xml_simd_neon_pmull_sink(token, input, &mut sink);
    sink.tape
}

#[inline]
fn scan_xml_simd_sink<S: crate::SpanSink<XmlTokenKind>>(input: &[u8], out: &mut S) {
    #[cfg(target_arch = "x86_64")]
    {
        if let Some(token) = crate::simd_ops::Avx2PclmulToken::summon() {
            // SAFETY: `token: Avx2PclmulToken` يثبت التحقق وقت التشغيل من دعم `avx2` و `pclmulqdq`.
            unsafe { scan_xml_simd_avx2_pclmul_sink(token, input, out) };
            return;
        }
        if let Some(token) = crate::simd_ops::Avx2Token::summon() {
            // SAFETY: `token: Avx2Token` يثبت التحقق وقت التشغيل من دعم `avx2`.
            unsafe { scan_xml_simd_avx2_sink(token, input, out) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if let Some(token) = crate::simd_ops::NeonPmullToken::summon() {
            // SAFETY: `token: NeonPmullToken` يثبت التحقق وقت التشغيل من دعم `neon` و `aes` و `pmull`.
            unsafe { scan_xml_simd_neon_pmull_sink(token, input, out) };
            return;
        }
        if let Some(token) = crate::simd_ops::NeonToken::summon() {
            // SAFETY: `token: NeonToken` يثبت التحقق وقت التشغيل من دعم `neon`.
            unsafe { scan_xml_simd_neon_sink(token, input, out) };
            return;
        }
    }
    scan_xml_simd_portable_sink(input, out);
}

/// ماسح XML فائق السرعة بكتل 64 بايت مع إعادة استخدام شريط إزاحات [`XmlSpanTape`]
/// وتوجيه تلقائي وقت التشغيل إلى **AVX2 / PCLMULQDQ** (`x86_64`) أو **ARM64 NEON / PMULL** (`aarch64`).
pub fn scan_xml_simd_into(input: &[u8], out: &mut XmlSpanTape) {
    scan_xml_simd_sink(input, out);
}

/// ماسح XML فائق السرعة بكتل 64 بايت مع توجيه تلقائي وقت التشغيل إلى **AVX2 / PCLMULQDQ** (`x86_64`)
/// أو **ARM64 NEON / PMULL** (`aarch64`) ومسار احتياطي محمول آمن.
///
/// # ملاحظات أمنية ومعمارية
/// - **تأطير `DTD`:** تجاهل توسيع `DTD` يمنع *تنفيذ* `XXE`/`Billion-Laughs`، لكن
///   `<!DOCTYPE foo [ <!ENTITY a "x"> ]>` يُعامل كـ [`XmlTokenKind::StartTag`] ينتهي عند أول `>`
///   داخلية ويفسد تأطير الشريط المسطّح؛ لذا يجب على المرحلة 2 رفض `<!DOCTYPE` / `<!ENTITY` صراحةً
///   على المدخلات غير الموثوقة.
/// - **البنى غير المغلقة:** تكتمل المرحلة 1 بزمن خطي `O(n)` دون `panic!`، لكن يجب على المرحلة 2
///   إرجاع `Err` صريح عند وجود نصوص أو وسوم أو تعليقات غير مغلقة.
/// - **معمارية `aarch64`:** يوجَّه هذا الماسح على `Apple Silicon` / `AWS Graviton` تلقائيًا إلى
///   مسار `ARM64 NEON` الأصلي (64 بايت عبر `vqtbl1q_u8` و `vtstq_u8` و [`crate::neon_movemask_64`]).
pub fn scan_xml_simd(input: &[u8]) -> XmlTape<'_> {
    let mut sink = XmlTapeSink::for_input(input);
    scan_xml_simd_sink(input, &mut sink);
    sink.tape
}

/// توليد حمولة XML حتمية تحتوي وسومًا وسمات مقتبَسة و `CDATA` وتعليقات للاختبارات وقياسات `criterion`.
pub fn sample_xml_payload(records: usize) -> Vec<u8> {
    let mut out = String::with_capacity(records * 140 + 16);
    out.push_str("<root>");
    for i in 0..records {
        out.push_str(r#"<item id=""#);
        out.push_str(&i.to_string());
        out.push_str(r#"" expr="a>b">hello world<!-- skip <fake> & <![CDATA[x]]> --><![CDATA[<raw>1>2</raw>]]></item>"#);
    }
    out.push_str("</root>");
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_all_xml_scanners_match(input: &[u8]) {
        let naive = scan_xml_naive(input);
        let portable = scan_xml_simd_portable(input);
        let simd = scan_xml_simd(input);

        let label = String::from_utf8_lossy(input);
        assert_eq!(
            portable, naive,
            "scan_xml_simd_portable mismatch on {label}"
        );
        assert_eq!(simd, naive, "scan_xml_simd mismatch on {label}");

        #[cfg(target_arch = "x86_64")]
        if let Some(token) = crate::simd_ops::Avx2Token::summon() {
            // SAFETY: `token: Avx2Token` يثبت دعم `avx2` وقت التشغيل.
            let avx2 = unsafe { scan_xml_simd_avx2(token, input) };
            assert_eq!(avx2, naive, "scan_xml_simd_avx2 mismatch on {label}");
            if let Some(pclmul_token) = crate::simd_ops::Avx2PclmulToken::summon() {
                // SAFETY: `pclmul_token: Avx2PclmulToken` يثبت دعم `avx2` و `pclmulqdq` وقت التشغيل.
                let avx2_pclmul = unsafe { scan_xml_simd_avx2_pclmul(pclmul_token, input) };
                assert_eq!(
                    avx2_pclmul, naive,
                    "scan_xml_simd_avx2_pclmul mismatch on {label}"
                );
            }
        }
        #[cfg(target_arch = "aarch64")]
        if let Some(token) = crate::simd_ops::NeonToken::summon() {
            // SAFETY: `token: NeonToken` يثبت دعم `neon` وقت التشغيل.
            let neon = unsafe { scan_xml_simd_neon(token, input) };
            assert_eq!(neon, naive, "scan_xml_simd_neon mismatch on {label}");
            if let Some(pmull_token) = crate::simd_ops::NeonPmullToken::summon() {
                // SAFETY: `pmull_token: NeonPmullToken` يثبت دعم `neon` و `aes` و `pmull` وقت التشغيل.
                let neon_pmull = unsafe { scan_xml_simd_neon_pmull(pmull_token, input) };
                assert_eq!(
                    neon_pmull, naive,
                    "scan_xml_simd_neon_pmull mismatch on {label}"
                );
            }
        }

        // التحقق أن جميع شرائح الشريط المسطّح صفرية النسخ وتشير مباشرة إلى داخل `input`
        let base_ptr = input.as_ptr() as usize;
        let end_ptr = base_ptr + input.len();
        for tok in &simd {
            let p = tok.slice.as_ptr() as usize;
            assert!(p >= base_ptr && p + tok.slice.len() <= end_ptr);
        }
    }

    #[test]
    fn handles_empty_and_unaligned_tail_lengths() {
        assert!(scan_xml_naive(b"").is_empty());
        assert!(scan_xml_simd(b"").is_empty());
        assert_all_xml_scanners_match(b"");

        let samples: &[&[u8]] = &[
            b"plain text without tags",
            b"<a/>",
            b"<a>text</a>",
            b"<p>don't \"quote\" me</p>",
            b"<!---->",
            b"<!-->",
            b"<![CDATA[]]>",
            b"</>",
            b"<unterminated attr=\"1\"",
            b"<!-- unterminated comment",
            b"<![CDATA[ unterminated cdata",
        ];
        for &s in samples {
            assert_all_xml_scanners_match(s);
        }

        // اختبار جميع الأطوال من 1 إلى 130 بايت (عبور حدود 32 و 64 و 128 بايت)
        let base = sample_xml_payload(2);
        for len in 1..=130.min(base.len()) {
            assert_all_xml_scanners_match(&base[..len]);
        }
    }

    #[test]
    fn masks_out_tags_inside_cdata_comments_and_quoted_attributes() {
        let input = br#"<doc a="1>2" b='it"s>ok'><!-- <ignored> <![CDATA[no]]> -->hi<![CDATA[<fake attr="1">]]c]]>done</doc>"#;
        assert_all_xml_scanners_match(input);

        let tape = scan_xml_simd(input);
        let kinds_and_slices: Vec<(XmlTokenKind, &[u8])> =
            tape.iter().map(|t| (t.kind, t.slice)).collect();
        assert_eq!(
            kinds_and_slices,
            vec![
                (XmlTokenKind::StartTag, &br#"doc a="1>2" b='it"s>ok'"#[..]),
                (XmlTokenKind::Comment, &b" <ignored> <![CDATA[no]]> "[..]),
                (XmlTokenKind::Text, &b"hi"[..]),
                (XmlTokenKind::CData, &br#"<fake attr="1">]]c"#[..]),
                (XmlTokenKind::Text, &b"done"[..]),
                (XmlTokenKind::EndTag, &b"doc"[..]),
            ]
        );
    }

    #[test]
    fn cdata_and_comment_delimiters_crossing_64_byte_boundaries() {
        // عبور `<![CDATA[` و `]]>` و `<!--` و `-->` للحد 64 عند كل إزاحة من 55 إلى 66
        for prefix_len in 55..=66 {
            let mut cdata_buf = vec![b'x'; prefix_len];
            cdata_buf.extend_from_slice(b"<![CDATA[<tag>a]b]]c]]>after");
            assert_all_xml_scanners_match(&cdata_buf);

            let mut cdata_close_buf = b"<![CDATA[".to_vec();
            cdata_close_buf.resize(prefix_len, b'y');
            cdata_close_buf.extend_from_slice(b"]]><ok/>");
            assert_all_xml_scanners_match(&cdata_close_buf);

            let mut comment_buf = vec![b'z'; prefix_len];
            comment_buf.extend_from_slice(b"<!-- <ignored> a-b--c --><end/>");
            assert_all_xml_scanners_match(&comment_buf);

            let mut comment_close_buf = b"<!--".to_vec();
            comment_close_buf.resize(prefix_len, b'w');
            comment_close_buf.extend_from_slice(b"--><after/>");
            assert_all_xml_scanners_match(&comment_close_buf);
        }
    }

    #[test]
    fn quoted_attributes_crossing_64_byte_boundaries() {
        for prefix_len in 56..=66 {
            let mut buf = b"<tag k=\"".to_vec();
            buf.resize(prefix_len, b'a');
            buf.extend_from_slice(b">still_in_quote\" second='x>y'>body</tag>");
            assert_all_xml_scanners_match(&buf);
        }
    }

    fn byte_mask_64(block: &[u8; 64], target: u8) -> u64 {
        let mut mask = 0u64;
        for (i, &b) in block.iter().enumerate() {
            if b == target {
                mask |= 1u64 << i;
            }
        }
        mask
    }

    #[test]
    fn delimiter_carry_detects_split_delimiters_across_blocks() {
        // وضع `]]` في آخر بايتين من الكتلة 0 (62..=63) و `>` في البايت 0 من الكتلة 1
        let mut b0 = [b'a'; 64];
        b0[62] = b']';
        b0[63] = b']';
        let mut b1 = [b'a'; 64];
        b1[0] = b'>';

        let m0 = classify_xml_64_portable(&b0);
        let m1 = classify_xml_64_portable(&b1);

        let mut carry = DelimiterCarry::default();
        let d0 = carry.advance(
            m0.lt,
            m0.gt,
            byte_mask_64(&b0, b'!'),
            byte_mask_64(&b0, b'['),
            m0.rbracket,
            m0.dash,
        );
        let d1 = carry.advance(
            m1.lt,
            m1.gt,
            byte_mask_64(&b1, b'!'),
            byte_mask_64(&b1, b'['),
            m1.rbracket,
            m1.dash,
        );
        assert_eq!(d0.cdata_end, 0);
        assert_eq!(d1.cdata_end, 1u64 << 0);
    }

    fn advance_two_blocks(buf: &[u8; 128]) -> (DelimiterMasks64, DelimiterMasks64) {
        let b0: &[u8; 64] = buf[..64].try_into().unwrap();
        let b1: &[u8; 64] = buf[64..].try_into().unwrap();
        let m0 = classify_xml_64_portable(b0);
        let m1 = classify_xml_64_portable(b1);

        let mut carry = DelimiterCarry::default();
        let d0 = carry.advance(
            m0.lt,
            m0.gt,
            byte_mask_64(b0, b'!'),
            byte_mask_64(b0, b'['),
            m0.rbracket,
            m0.dash,
        );
        let d1 = carry.advance(
            m1.lt,
            m1.gt,
            byte_mask_64(b1, b'!'),
            byte_mask_64(b1, b'['),
            m1.rbracket,
            m1.dash,
        );
        (d0, d1)
    }

    #[test]
    fn closing_delimiter_carry_detects_split_closing_delimiters_and_masks_tail() {
        // `]]>` مقسوم عبر الحدود 62..=64 و 63..=65
        for (start, expected_bit) in [(62usize, 0u32), (63, 1)] {
            let mut buf = [b'a'; 128];
            buf[start..start + 3].copy_from_slice(b"]]>");
            let b0: &[u8; 64] = buf[..64].try_into().unwrap();
            let b1: &[u8; 64] = buf[64..].try_into().unwrap();
            let m0 = classify_xml_64_portable(b0);
            let m1 = classify_xml_64_portable(b1);

            let mut carry = ClosingDelimiterCarry::default();
            let d0 = carry.advance(m0.gt, m0.rbracket, m0.dash);
            let d1 = carry.advance(m1.gt, m1.rbracket, m1.dash);
            assert_eq!(d0.cdata_end, 0);
            assert_eq!(d1.cdata_end, 1u64 << expected_bit);
            assert_eq!(d0.comment_end, 0);
            assert_eq!(d1.comment_end, 0);
        }

        // `-->` مقسوم عبر الحدود 62..=64 و 63..=65
        for (start, expected_bit) in [(62usize, 0u32), (63, 1)] {
            let mut buf = [b'a'; 128];
            buf[start..start + 3].copy_from_slice(b"-->");
            let b0: &[u8; 64] = buf[..64].try_into().unwrap();
            let b1: &[u8; 64] = buf[64..].try_into().unwrap();
            let m0 = classify_xml_64_portable(b0);
            let m1 = classify_xml_64_portable(b1);

            let mut carry = ClosingDelimiterCarry::default();
            let d0 = carry.advance(m0.gt, m0.rbracket, m0.dash);
            let d1 = carry.advance(m1.gt, m1.rbracket, m1.dash);
            assert_eq!(d0.comment_end, 0);
            assert_eq!(d1.comment_end, 1u64 << expected_bit);
            assert_eq!(d0.cdata_end, 0);
            assert_eq!(d1.cdata_end, 0);
        }

        // حالة سلبية: فجوة تمنع المطابقة عبر الحد
        let mut gap = [b'a'; 128];
        gap[61..65].copy_from_slice(b"]x]>");
        let m0 = classify_xml_64_portable(gap[..64].try_into().unwrap());
        let m1 = classify_xml_64_portable(gap[64..].try_into().unwrap());
        let mut carry = ClosingDelimiterCarry::default();
        let d0 = carry.advance(m0.gt, m0.rbracket, m0.dash);
        let d1 = carry.advance(m1.gt, m1.rbracket, m1.dash);
        assert_eq!(d0.cdata_end, 0);
        assert_eq!(d1.cdata_end, 0);

        // الحفاظ على قناع الذيل `valid_mask`: البايتات خارج `valid_mask` لا تُنتج إغلاقًا كاذبًا
        let mut tail_buf = [b'a'; 128];
        tail_buf[63..66].copy_from_slice(b"]]>");
        let m0 = classify_xml_64_portable(tail_buf[..64].try_into().unwrap());
        let m1 = classify_xml_64_portable(tail_buf[64..].try_into().unwrap());
        let valid_mask = (1u64 << 1) - 1; // البايت 0 فقط صالح (البايت 1 `>` خارج الذيل)
        let mut carry = ClosingDelimiterCarry::default();
        let _ = carry.advance(m0.gt, m0.rbracket, m0.dash);
        let d1 = carry.advance(
            m1.gt & valid_mask,
            m1.rbracket & valid_mask,
            m1.dash & valid_mask,
        );
        assert_eq!(d1.cdata_end, 0);
    }

    #[test]
    fn delimiter_carry_detects_split_cdata_prefix_across_blocks() {
        // `<` عند 62، `!` عند 63، `[` عند 64 -> البت 0 في الكتلة 1
        let mut buf = [b'a'; 128];
        buf[62..65].copy_from_slice(b"<![");
        let (d0, d1) = advance_two_blocks(&buf);
        assert_eq!(d0.cdata_prefix_end, 0);
        assert_eq!(d1.cdata_prefix_end, 1u64 << 0);

        // `<` عند 63، `!` عند 64، `[` عند 65 -> البت 1 في الكتلة 1
        let mut buf = [b'a'; 128];
        buf[63..66].copy_from_slice(b"<![");
        let (d0, d1) = advance_two_blocks(&buf);
        assert_eq!(d0.cdata_prefix_end, 0);
        assert_eq!(d1.cdata_prefix_end, 1u64 << 1);

        // حالة سلبية: فجوة بين `<` و `!` (`<` عند 61، `x` عند 62، `!` عند 63، `[` عند 64)
        let mut buf = [b'a'; 128];
        buf[61..65].copy_from_slice(b"<x![");
        let (d0, d1) = advance_two_blocks(&buf);
        assert_eq!(d0.cdata_prefix_end, 0);
        assert_eq!(d1.cdata_prefix_end, 0);
    }

    #[test]
    fn delimiter_carry_detects_split_comment_delimiters_across_blocks() {
        // `<!--` مقسوم عبر الحدود 61..=64 و 62..=65 و 63..=66
        for (start, expected_bit) in [(61usize, 0u32), (62, 1), (63, 2)] {
            let mut buf = [b'a'; 128];
            buf[start..start + 4].copy_from_slice(b"<!--");
            let (d0, d1) = advance_two_blocks(&buf);
            assert_eq!(d0.comment_start_end, 0);
            assert_eq!(d1.comment_start_end, 1u64 << expected_bit);
        }

        // `-->` مقسوم عبر الحدود 62..=64 و 63..=65
        for (start, expected_bit) in [(62usize, 0u32), (63, 1)] {
            let mut buf = [b'a'; 128];
            buf[start..start + 3].copy_from_slice(b"-->");
            let (d0, d1) = advance_two_blocks(&buf);
            assert_eq!(d0.comment_end, 0);
            assert_eq!(d1.comment_end, 1u64 << expected_bit);
        }
    }

    #[test]
    fn large_xml_payload_parity() {
        let payload = sample_xml_payload(256);
        assert_all_xml_scanners_match(&payload);
        let tape = scan_xml_simd(&payload);
        assert!(tape.iter().any(|t| t.kind == XmlTokenKind::StartTag));
        assert!(tape.iter().any(|t| t.kind == XmlTokenKind::EndTag));
        assert!(tape.iter().any(|t| t.kind == XmlTokenKind::Text));
        assert!(tape.iter().any(|t| t.kind == XmlTokenKind::CData));
        assert!(tape.iter().any(|t| t.kind == XmlTokenKind::Comment));
    }

    #[test]
    fn pure_text_multiblock_fast_path_and_closing_carry_reset_parity() {
        // 1) نص نقي يمتد عبر عدة كتل 64 بايت داخل عنصر و CDATA وتعليق (structural == 0 في الكتل الوسطى)
        let pure_192 = vec![b'a'; 192];
        let mut doc = Vec::new();
        doc.extend_from_slice(b"<root><p>");
        doc.extend_from_slice(&pure_192);
        doc.extend_from_slice(b"</p><![CDATA[");
        doc.extend_from_slice(&pure_192);
        doc.extend_from_slice(b"]]><!--");
        doc.extend_from_slice(&pure_192);
        doc.extend_from_slice(b"--></root>");
        assert_all_xml_scanners_match(&doc);

        // 2) ملف نصي نقي بالكامل دون أي محرف هيكلي عبر عدة كتل + ذيل غير محاذٍ
        let only_text = vec![b'z'; 205];
        assert_all_xml_scanners_match(&only_text);

        // 3) التحقق من تصفير `ClosingDelimiterCarry` بعد كتلة نص نقي (structural == 0):
        // الكتلة 0 تنتهي بـ `]]` عند 62..=63 داخل CDATA، تليها كتلة 1 نص نقي (64 بايت `a`)،
        // ثم تبدأ الكتلة 2 بـ `>` عند الموضع 128 — يجب ألا تُغلق CDATA كذبًا!
        let mut cdata_carry = Vec::with_capacity(200);
        cdata_carry.extend_from_slice(b"<![CDATA[");
        cdata_carry.resize(62, b'x');
        cdata_carry.extend_from_slice(b"]]");
        assert_eq!(cdata_carry.len(), 64);
        cdata_carry.extend_from_slice(&[b'a'; 64]); // كتلة 1: structural == 0
        cdata_carry.extend_from_slice(b">still_inside_cdata]]><after/>");
        assert_all_xml_scanners_match(&cdata_carry);
        let cdata_tape = scan_xml_simd(&cdata_carry);
        assert_eq!(cdata_tape.len(), 2);
        assert_eq!(cdata_tape[0].kind, XmlTokenKind::CData);
        assert!(cdata_tape[0].slice.ends_with(b">still_inside_cdata"));
        assert_eq!(cdata_tape[1].kind, XmlTokenKind::StartTag);

        // 4) نفس الاختبار للتعليق: الكتلة 0 تنتهي بـ `--` عند 62..=63، تليها كتلة 1 نص نقي،
        // ثم تبدأ الكتلة 2 بـ `>` عند الموضع 128 — يجب ألا يُغلق التعليق كذبًا!
        let mut comment_carry = Vec::with_capacity(200);
        comment_carry.extend_from_slice(b"<!--");
        comment_carry.resize(62, b'y');
        comment_carry.extend_from_slice(b"--");
        assert_eq!(comment_carry.len(), 64);
        comment_carry.extend_from_slice(&[b'b'; 64]); // كتلة 1: structural == 0
        comment_carry.extend_from_slice(b">still_inside_comment--><ok/>");
        assert_all_xml_scanners_match(&comment_carry);
        let comment_tape = scan_xml_simd(&comment_carry);
        assert_eq!(comment_tape.len(), 2);
        assert_eq!(comment_tape[0].kind, XmlTokenKind::Comment);
        assert!(comment_tape[0].slice.ends_with(b">still_inside_comment"));
        assert_eq!(comment_tape[1].kind, XmlTokenKind::StartTag);
    }

    #[test]
    fn xml_span_tape_into_apis_match_scalar_oracle_and_preserve_capacity() {
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<XmlTokenSpan>(), 24);

        let payload = sample_xml_payload(16);
        let expected = scan_xml_naive(&payload);

        let mut spans = XmlSpanTape::with_capacity(expected.len() + 16);
        let initial_cap = spans.capacity();

        for scan_fn in [
            scan_xml_naive_into,
            scan_xml_simd_portable_into,
            scan_xml_simd_into,
        ] {
            scan_fn(&payload, &mut spans);
            let reconstructed: XmlTape<'_> = spans
                .iter()
                .map(|s| s.to_token(&payload).expect("valid span"))
                .collect();
            assert_eq!(reconstructed, expected);
            assert_eq!(spans.capacity(), initial_cap);
        }

        scan_xml_simd_into(b"", &mut spans);
        assert!(spans.is_empty());
        assert_eq!(spans.capacity(), initial_cap);
    }

    #[test]
    fn xml_span_checked_slice_returns_none_on_mismatched_or_overflowing_inputs() {
        let input = b"<item><![CDATA[raw]]></item>";
        let mut spans = XmlSpanTape::new();
        scan_xml_simd_into(input, &mut spans);
        let cdata = spans[1];
        assert_eq!(cdata.slice(input), Some(&b"raw"[..]));
        // مدخل مبتور يرجع None دون panic
        assert_eq!(cdata.slice(b"<item>"), None);
        assert_eq!(cdata.to_token(b"<item>"), None);

        // فيضان pos + header_offset (9 لـ CData) وفيضان start + len يرجعان None دون panic
        let overflow_header = XmlTokenSpan::new(XmlTokenKind::CData, usize::MAX - 3, 1);
        assert_eq!(overflow_header.slice(input), None);
        assert_eq!(overflow_header.to_token(input), None);

        let overflow_len = XmlTokenSpan::new(XmlTokenKind::Comment, 0, usize::MAX);
        assert_eq!(overflow_len.slice(input), None);
        assert_eq!(overflow_len.to_token(input), None);
    }
}
