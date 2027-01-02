//! محلّل ومُخرِج JSON خفيف بصفر تبعيات خارجية وتحت `#![forbid(unsafe_code)]`.
//!
//! يُستخدم داخل أداة `ex-guard-audit` لقراءة حزم الأوامر الدُفعية عبر `stdin`
//! وإخراج نتائج التدقيق والاستعلام البنيوي بصيغة JSON حتمية.

use std::borrow::Cow;
use std::fmt::Write as _;

/// قيمة JSON مصغّرة كافية لقراءة حزم الإدخال الدُفعية دون تخصيص سلاسل غير مُهرَّبة.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue<'a> {
    Null,
    Bool(bool),
    Number(i64),
    Str(Cow<'a, str>),
    Array(Vec<JsonValue<'a>>),
    Object(Vec<(Cow<'a, str>, JsonValue<'a>)>),
}

impl<'a> JsonValue<'a> {
    /// يعيد القيمة المرتبطة بمفتاح داخل كائن JSON إن وُجد.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&JsonValue<'a>> {
        if let JsonValue::Object(entries) = self {
            entries
                .iter()
                .find(|(k, _)| k.as_ref() == key)
                .map(|(_, v)| v)
        } else {
            None
        }
    }

    /// يعيد مرجعًا نصيًا إن كانت القيمة سلسلة.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        if let JsonValue::Str(s) = self {
            Some(s.as_ref())
        } else {
            None
        }
    }

    /// يعيد قيمة منطقية إن كانت القيمة `bool`.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        if let JsonValue::Bool(b) = self {
            Some(*b)
        } else {
            None
        }
    }

    /// يعيد شريحة العناصر إن كانت القيمة مصفوفة.
    #[must_use]
    pub fn as_array(&self) -> Option<&[JsonValue<'a>]> {
        if let JsonValue::Array(items) = self {
            Some(items.as_slice())
        } else {
            None
        }
    }
}

/// يحلّل نص JSON إلى [`JsonValue`] مع استعارة السلاسل والمفاتيح غير المُهرَّبة مباشرةً من `input`.
pub fn parse_json(input: &str) -> Result<JsonValue<'_>, String> {
    let mut parser = Parser {
        input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes in JSON at byte {}", parser.pos));
    }
    Ok(val)
}

/// يُلحق سلسلة مُهرَّبة بصيغة JSON داخل المخزن المؤقت `out`.
pub fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// يُلحق مصفوفة سلاسل مُهرَّبة بصيغة JSON داخل المخزن المؤقت `out`.
pub fn push_str_array<S: AsRef<str>>(out: &mut String, items: &[S]) {
    out.push('[');
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, s.as_ref());
    }
    out.push(']');
}

/// يُلحق سلسلة اختيارية بصيغة JSON (`"..."` أو `null`) داخل المخزن المؤقت `out`.
pub fn push_opt_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

const MAX_JSON_DEPTH: usize = 64;

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

const JSON_LBRACE: u8 = 0x7b;
const JSON_RBRACE: u8 = 0x7d;

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue<'a>, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of JSON".to_owned())?;
        match b {
            JSON_LBRACE => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.expect_lit(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonValue::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!(
                "unexpected byte 0x{other:02x} in JSON at byte {}",
                self.pos
            )),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonValue<'a>) -> Result<JsonValue<'a>, String> {
        if self
            .bytes
            .get(self.pos..)
            .is_some_and(|s| s.starts_with(lit))
        {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue<'a>, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        let raw = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| "invalid number span".to_owned())?;
        let s = std::str::from_utf8(raw).map_err(|_| "invalid UTF-8 in number".to_owned())?;
        s.parse::<i64>()
            .map(JsonValue::Number)
            .map_err(|e| format!("invalid JSON integer `{s}`: {e}"))
    }

    fn parse_string(&mut self) -> Result<Cow<'a, str>, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        self.pos += 1;
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'"' {
                let end = self.pos;
                self.pos += 1;
                let s = self
                    .input
                    .get(start..end)
                    .ok_or_else(|| "invalid UTF-8 boundary in JSON string".to_owned())?;
                return Ok(Cow::Borrowed(s));
            }
            if b == b'\\' {
                let mut out = String::with_capacity(self.pos - start + 16);
                let prefix = self
                    .input
                    .get(start..self.pos)
                    .ok_or_else(|| "invalid UTF-8 boundary in JSON string".to_owned())?;
                out.push_str(prefix);
                self.parse_escape(&mut out)?;
                while let Some(c) = self.peek() {
                    if c == b'"' {
                        self.pos += 1;
                        return Ok(Cow::Owned(out));
                    }
                    if c == b'\\' {
                        self.parse_escape(&mut out)?;
                    } else {
                        let seg_start = self.pos;
                        while let Some(ch) = self.peek() {
                            if ch == b'"' || ch == b'\\' {
                                break;
                            }
                            self.pos += 1;
                        }
                        let seg = self
                            .input
                            .get(seg_start..self.pos)
                            .ok_or_else(|| "invalid UTF-8 boundary in JSON string".to_owned())?;
                        out.push_str(seg);
                    }
                }
                return Err("unterminated JSON string".to_owned());
            }
            self.pos += 1;
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), String> {
        self.pos += 1;
        let esc = self
            .peek()
            .ok_or_else(|| "unterminated JSON escape".to_owned())?;
        self.pos += 1;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\x08'),
            b'f' => out.push('\x0c'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => self.parse_unicode_escape(out)?,
            other => return Err(format!("unknown JSON escape `\\x{other:02x}`")),
        }
        Ok(())
    }

    fn parse_unicode_escape(&mut self, out: &mut String) -> Result<(), String> {
        let code_unit = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&code_unit) {
            if !self
                .bytes
                .get(self.pos..)
                .is_some_and(|s| s.starts_with(b"\\u"))
            {
                return Err("unpaired high surrogate in JSON string".to_owned());
            }
            self.pos += 2;
            let low = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err("invalid low surrogate in JSON string".to_owned());
            }
            let cp =
                0x10000 + (((u32::from(code_unit) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
            let ch = char::from_u32(cp).ok_or_else(|| "invalid Unicode scalar".to_owned())?;
            out.push(ch);
        } else {
            let ch = char::from_u32(u32::from(code_unit))
                .ok_or_else(|| "invalid Unicode scalar".to_owned())?;
            out.push(ch);
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let Some(hex_bytes) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err("truncated \\uXXXX escape".to_owned());
        };
        let s =
            std::str::from_utf8(hex_bytes).map_err(|_| "invalid UTF-8 in \\uXXXX".to_owned())?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|e| format!("invalid hex escape `{s}`: {e}"))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue<'a>, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue<'a>, String> {
        self.pos += 1;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(JSON_RBRACE) {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at byte {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(JSON_RBRACE) => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or closing brace at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }
}
