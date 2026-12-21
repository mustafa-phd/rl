//! ماسح هيكلي فائق السرعة بنمط **SWAR (`u64` — 8 بايت دفعة واحدة)** مع أقنعة بتّية (`Bitmasks`)
//! وشريط مسطّح صفري النسخ (`Flat Tape`) — النواة الهندسية وراء `simdjson` و `gigatoken` و `simdxml`.

/// نوع الرمز الهيكلي في الشريط المسطّح (`Flat Tape`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    LBrace,   // {
    RBrace,   // }
    LBracket, // [
    RBracket, // ]
    Colon,    // :
    Comma,    // ,
    String,   // نص محصور بين "..." (شريحة صفرية النسخ دون علامتي الاقتباس)
}

/// رمز واحد في الشريط المسطّح يحمل شريحة صفرية النسخ `&'a [u8]` تشير مباشرةً إلى المدخل الأصلي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token<'a> {
    pub kind: TokenKind,
    pub pos: usize,
    pub slice: &'a [u8],
}

/// الشريط المسطّح (`Flat Tape`): مصفوفة متجاورة في الذاكرة بدل شجرة AST مبعثرة على الـ Heap.
pub type Tape<'a> = Vec<Token<'a>>;

/// توليد قناع 8-بت بحيث يكون البت `i` مضاءً (`1`) إذا كان البايت `i` في الكلمة `word` يساوي `target`.
///
/// يعتمد على اختبار البايت الصفري لـ Mycroft ثم ضغط البتات العليا الثمانية في 8 بتات بضرب واحد (`SWAR movemask`).
#[inline]
pub fn eq_mask_u64(word: u64, target: u8) -> u8 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const MOVEMASK_MAGIC: u64 = 0x0002_0408_1020_4081;

    let x = word ^ (LO * u64::from(target));
    let has_zero = x.wrapping_sub(LO) & !x & HI;
    (has_zero.wrapping_mul(MOVEMASK_MAGIC) >> 56) as u8
}

/// حساب قناع «داخل النص» بلا أي تفرّع عبر XOR التراكمي (`prefix_xor` المكافئ لـ `CLMUL`).
///
/// كل بت `1` في `quote_mask` يقلب حالة «داخل النص» لما بعده داخل الكتلة.
#[inline]
pub fn prefix_xor(mut mask: u8) -> u8 {
    mask ^= mask << 1;
    mask ^= mask << 2;
    mask ^= mask << 4;
    mask
}

/// حساب قناع البايتات المُهرَّبة بعد `\` مع ترحيل الحالة عبر حدود كتل 8 بايت.
#[inline]
fn compute_escaped_mask(bs_mask: u8, prev_escaped: &mut bool) -> u8 {
    if bs_mask == 0 && !*prev_escaped {
        return 0;
    }
    let mut escaped = 0u8;
    let mut prev = *prev_escaped;
    for i in 0..8 {
        if prev {
            escaped |= 1 << i;
            prev = false;
        } else if (bs_mask & (1 << i)) != 0 {
            prev = true;
        }
    }
    *prev_escaped = prev;
    escaped
}

#[inline]
fn structural_kind(byte: u8) -> Option<TokenKind> {
    match byte {
        b'{' => Some(TokenKind::LBrace),
        b'}' => Some(TokenKind::RBrace),
        b'[' => Some(TokenKind::LBracket),
        b']' => Some(TokenKind::RBracket),
        b':' => Some(TokenKind::Colon),
        b',' => Some(TokenKind::Comma),
        _ => None,
    }
}

/// خط الأساس الساذج: مسح بايتًا تلو الآخر مع تفرعات شرطية في كل دورة.
pub fn scan_naive(input: &[u8]) -> Tape<'_> {
    let mut tape = Vec::with_capacity(input.len() / 4);
    let mut in_string = false;
    let mut escaped = false;
    let mut open_quote = 0usize;

    for (pos, &b) in input.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if b == b'"' {
            if in_string {
                tape.push(Token {
                    kind: TokenKind::String,
                    pos: open_quote,
                    slice: &input[open_quote + 1..pos],
                });
                in_string = false;
            } else {
                open_quote = pos;
                in_string = true;
            }
            continue;
        }
        if !in_string {
            if let Some(kind) = structural_kind(b) {
                tape.push(Token {
                    kind,
                    pos,
                    slice: &input[pos..pos + 1],
                });
            }
        }
    }

    tape
}

/// حالة الترحيل بين كتل 8 بايت في ماسح SWAR.
struct SwarState<'a> {
    prev_escaped: bool,
    prev_in_string: u8,
    open_quote: Option<usize>,
    tape: Tape<'a>,
}

impl<'a> SwarState<'a> {
    /// معالجة كتلة 8 بايت واحدة (أو ذيل مُقنَّع بـ `valid_mask`) وتحديث الشريط المسطّح.
    #[inline]
    fn process_word(&mut self, word: u64, base: usize, valid_mask: u8, input: &'a [u8]) {
        // المرحلة 1 (Stage 1): تصنيف 8 بايت دفعة واحدة إلى أقنعة بتّية بلا تفرّع
        let bs_mask = eq_mask_u64(word, b'\\') & valid_mask;
        let escaped = compute_escaped_mask(bs_mask, &mut self.prev_escaped);

        let unescaped_quotes = eq_mask_u64(word, b'"') & !escaped & valid_mask;
        let string_mask = prefix_xor(unescaped_quotes) ^ self.prev_in_string;
        // ترحيل البت الأعلى (bit 7) كقناع 0x00 أو 0xFF للكتلة التالية بلا تفرّع
        self.prev_in_string = ((string_mask as i8) >> 7) as u8;

        let struct_mask = (eq_mask_u64(word, b'{')
            | eq_mask_u64(word, b'}')
            | eq_mask_u64(word, b'[')
            | eq_mask_u64(word, b']')
            | eq_mask_u64(word, b':')
            | eq_mask_u64(word, b','))
            & valid_mask;

        // تجاهل الرموز الهيكلية الواقعة داخل النصوص في تعليمة واحدة
        let active_struct = struct_mask & !string_mask;

        // المرحلة 2 (Stage 2): الدوران فقط على البتات المضاءة بـ trailing_zeros و blsr (mask &= mask - 1)
        let mut combined = active_struct | unescaped_quotes;
        while combined != 0 {
            let bit = combined.trailing_zeros() as usize;
            combined &= combined - 1;
            let pos = base + bit;
            let byte = input[pos];
            if byte == b'"' {
                if let Some(start) = self.open_quote.take() {
                    self.tape.push(Token {
                        kind: TokenKind::String,
                        pos: start,
                        slice: &input[start + 1..pos],
                    });
                } else {
                    self.open_quote = Some(pos);
                }
            } else if let Some(kind) = structural_kind(byte) {
                self.tape.push(Token {
                    kind,
                    pos,
                    slice: &input[pos..pos + 1],
                });
            }
        }
    }
}

/// الماسح الهيكلي السريع بنمط **SWAR (`u64`)** مع قناع النصوص بلا تفرّع وشريط `Tape` مسطّح صفري النسخ.
pub fn scan_swar(input: &[u8]) -> Tape<'_> {
    let mut state = SwarState {
        prev_escaped: false,
        prev_in_string: 0,
        open_quote: None,
        tape: Vec::with_capacity(input.len() / 4),
    };

    let (chunks, remainder) = input.as_chunks::<8>();
    for (idx, chunk) in chunks.iter().enumerate() {
        state.process_word(u64::from_le_bytes(*chunk), idx * 8, 0xFF, input);
    }

    // معالجة البايتات المتبقية (الذيل < 8 بايت) دون نسخ المدخل الأصلي أو تجاوز الحدود
    if !remainder.is_empty() {
        let mut tail = [0u8; 8];
        tail[..remainder.len()].copy_from_slice(remainder);
        let valid_mask = (1u8 << remainder.len()) - 1;
        state.process_word(u64::from_le_bytes(tail), chunks.len() * 8, valid_mask, input);
    }

    state.tape
}

/// توليد حمولة JSON حتمية للاختبارات وقياسات الأداء (`criterion`).
pub fn sample_json_payload(records: usize) -> Vec<u8> {
    let mut out = String::with_capacity(records * 64 + 2);
    out.push('[');
    for i in 0..records {
        if i > 0 {
            out.push(',');
        }
        out.push_str(r#"{"id":"rec_"#);
        out.push_str(&i.to_string());
        out.push_str(r#"","msg":"skip {a,b:[1:2]} \"ok\"","tags":["fast","swar"]}"#);
    }
    out.push(']');
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eq_mask_u64_matches_all_256_bit_patterns() {
        for expected in 0u8..=255 {
            let mut bytes = [b'x'; 8];
            for (i, slot) in bytes.iter_mut().enumerate() {
                if (expected & (1 << i)) != 0 {
                    *slot = b',';
                }
            }
            let word = u64::from_le_bytes(bytes);
            assert_eq!(eq_mask_u64(word, b','), expected);
        }
    }

    #[test]
    fn handles_empty_and_unaligned_tail_lengths() {
        assert!(scan_swar(b"").is_empty());
        assert_eq!(scan_swar(b""), scan_naive(b""));

        let samples: &[&[u8]] = &[
            b"{",
            b"{}",
            b"[1,2]",
            b"{\"k\":1}",
            b"{\"a\":\"b\"}",
            b"{\"a\":\"{,}\",\"c\":[1,2,3]}",
        ];
        for &s in samples {
            assert_eq!(scan_swar(s), scan_naive(s), "mismatch on {:?}", s);
        }
    }

    #[test]
    fn ignores_structural_bytes_inside_strings_and_zero_copy_slices() {
        let input = br#"{"k":"{a:[1,2]:3}","x":[1,2]}"#;
        let tape = scan_swar(input);
        assert_eq!(tape, scan_naive(input));

        let strings: Vec<&[u8]> = tape
            .iter()
            .filter(|t| t.kind == TokenKind::String)
            .map(|t| t.slice)
            .collect();
        assert_eq!(strings, vec![&b"k"[..], &b"{a:[1,2]:3}"[..], &b"x"[..]]);

        // التحقق أن الشرائح صفرية النسخ وتشير مباشرة إلى داخل ذاكرة `input`
        let base_ptr = input.as_ptr() as usize;
        let end_ptr = base_ptr + input.len();
        for tok in &tape {
            let p = tok.slice.as_ptr() as usize;
            assert!(p >= base_ptr && p + tok.slice.len() <= end_ptr);
        }
    }

    #[test]
    fn handles_escaped_quotes_and_backslashes_across_chunk_boundaries() {
        // وضع `\"` و `\\"` عبر حدود 8 بايت بدقة
        let cases: &[&[u8]] = &[
            br#"{"a":"x\"y{,}z","b":1}"#,
            br#"{"a":"123456\"78","b":"end\\"}"#,
            br#"{"p":"0123456\\","q":"{}"}"#,
            br#"{"unterminated":"{,}"#,
        ];
        for &c in cases {
            assert_eq!(
                scan_swar(c),
                scan_naive(c),
                "mismatch on {}",
                String::from_utf8_lossy(c)
            );
        }
    }

    #[test]
    fn swar_matches_naive_on_large_payload() {
        let payload = sample_json_payload(256);
        let naive = scan_naive(&payload);
        let swar = scan_swar(&payload);
        assert_eq!(swar, naive);
        assert!(!swar.is_empty());
    }
}
