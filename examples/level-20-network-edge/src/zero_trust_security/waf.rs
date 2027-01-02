//! تطبيع وفحص جدار تطبيقات الويب (`WAF`) بصفر تخصيص على المكدس (حتى `4 KiB`)
//! وبمسح خطي واحد لجميع تواقيع الهجوم العشرة مع قناع بتّات للقواعد المطابقة.

use super::{ZeroTrustError, hex_digit_value};
use std::fmt;
use std::ops::Deref;

const MAX_WAF_DECODE_ROUNDS: usize = 4;
const WAF_STACK_SCRATCH_BYTES: usize = 4_096;
const MAX_WAF_RULES: usize = 5;

const RULE_PATH_TRAVERSAL: u8 = 1 << 0;
const RULE_SQLI_SIGNATURE: u8 = 1 << 1;
const RULE_XSS_SIGNATURE: u8 = 1 << 2;
const RULE_DOUBLE_ENCODING: u8 = 1 << 3;
const RULE_EXCESSIVE_ENCODING: u8 = 1 << 4;
const ALL_PATTERN_RULES: u8 = RULE_PATH_TRAVERSAL | RULE_SQLI_SIGNATURE | RULE_XSS_SIGNATURE;

/// قائمة القواعد المطابقة في `WAF` مخزّنة على المكدس (`[&'static str; 5]`) بصفر تخصيص على الكومة.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WafMatchedRules {
    rules: [&'static str; MAX_WAF_RULES],
    len: usize,
    mask: u8,
}

impl WafMatchedRules {
    fn from_mask(mask: u8) -> Self {
        let mut rules = [""; MAX_WAF_RULES];
        let mut len = 0usize;
        for (bit, name) in [
            (RULE_PATH_TRAVERSAL, "PATH_TRAVERSAL"),
            (RULE_SQLI_SIGNATURE, "SQLI_SIGNATURE"),
            (RULE_XSS_SIGNATURE, "XSS_SIGNATURE"),
            (RULE_DOUBLE_ENCODING, "DOUBLE_ENCODING"),
            (RULE_EXCESSIVE_ENCODING, "EXCESSIVE_ENCODING"),
        ] {
            if mask & bit != 0
                && let Some(slot) = rules.get_mut(len)
            {
                *slot = name;
                len += 1;
            }
        }
        Self { rules, len, mask }
    }

    /// يعيد شريحة أسماء القواعد المطابقة دون أي تخصيص.
    pub fn as_slice(&self) -> &[&'static str] {
        self.rules.get(..self.len).unwrap_or(&[])
    }

    /// يعيد قناع البتّات المضغوط للقواعد المطابقة.
    pub const fn rule_mask(&self) -> u8 {
        self.mask
    }
}

impl Deref for WafMatchedRules {
    type Target = [&'static str];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl fmt::Debug for WafMatchedRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.as_slice()).finish()
    }
}

/// نتيجة فحص جدار تطبيقات الويب (`WAF`) على المكدس بصفر تخصيص للمسار الساخن.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WafVerdict {
    pub canonical_len: usize,
    pub anomaly_score: u16,
    pub matched_rules: WafMatchedRules,
    pub blocked: bool,
}

fn canonicalize_waf_slice(
    buf: &mut [u8],
    len: &mut usize,
    reject_residual: bool,
) -> Result<(usize, bool), ZeroTrustError> {
    let mut decode_rounds = 0usize;
    for round in 0..MAX_WAF_DECODE_ROUNDS {
        let active = buf
            .get_mut(..*len)
            .ok_or(ZeroTrustError::MalformedEncoding)?;
        let (new_len, changed) = percent_decode_in_place(active, round == 0)?;
        *len = new_len;
        if !changed {
            break;
        }
        decode_rounds += 1;
    }
    let active = buf
        .get_mut(..*len)
        .ok_or(ZeroTrustError::MalformedEncoding)?;
    let residual_encoding = contains_percent_encoding(active);
    if reject_residual && residual_encoding {
        return Err(ZeroTrustError::MalformedEncoding);
    }

    let mut in_query = !active.starts_with(b"/");
    for byte in active.iter_mut() {
        if *byte == b'?' {
            in_query = true;
        } else if in_query && *byte == b'+' {
            *byte = b' ';
        } else if *byte == b'\\' {
            *byte = b'/';
        } else {
            byte.make_ascii_lowercase();
        }
    }

    *len = normalize_sql_comments_and_whitespace(active);
    let final_slice = buf.get(..*len).ok_or(ZeroTrustError::MalformedEncoding)?;
    let _ = std::str::from_utf8(final_slice).map_err(|_| ZeroTrustError::MalformedEncoding)?;
    Ok((decode_rounds, residual_encoding))
}

fn with_canonical_waf_bytes<R, F>(
    raw: &str,
    max_bytes: usize,
    reject_residual: bool,
    inspect: F,
) -> Result<R, ZeroTrustError>
where
    F: FnOnce(&[u8], usize, bool) -> R,
{
    if raw.len() > max_bytes {
        return Err(ZeroTrustError::PayloadTooLarge { max_bytes });
    }
    validate_percent_bytes(raw.as_bytes())?;
    if raw.len() <= WAF_STACK_SCRATCH_BYTES {
        let mut scratch = [0u8; WAF_STACK_SCRATCH_BYTES];
        let mut len = raw.len();
        scratch
            .get_mut(..len)
            .ok_or(ZeroTrustError::MalformedEncoding)?
            .copy_from_slice(raw.as_bytes());
        let (decode_rounds, residual_encoding) =
            canonicalize_waf_slice(&mut scratch, &mut len, reject_residual)?;
        let out = scratch
            .get(..len)
            .ok_or(ZeroTrustError::MalformedEncoding)?;
        return Ok(inspect(out, decode_rounds, residual_encoding));
    }

    let mut heap_buf = raw.as_bytes().to_vec();
    let mut len = heap_buf.len();
    let (decode_rounds, residual_encoding) =
        canonicalize_waf_slice(&mut heap_buf, &mut len, reject_residual)?;
    let out = heap_buf
        .get(..len)
        .ok_or(ZeroTrustError::MalformedEncoding)?;
    Ok(inspect(out, decode_rounds, residual_encoding))
}

/// يفكّ ترميز النسبة المئوية (`%XX`) حتى 4 جولات مع تطبيع `+` وتعليقات `SQL` والمسافات موضعيًا.
pub fn canonicalize_waf_input(raw: &str, max_bytes: usize) -> Result<String, ZeroTrustError> {
    with_canonical_waf_bytes(raw, max_bytes, true, |canonical, _, _| {
        String::from_utf8_lossy(canonical).into_owned()
    })
}

fn contains_percent_encoding(bytes: &[u8]) -> bool {
    bytes.windows(3).any(|w| {
        matches!(w, [b'%', hi, lo] if hex_digit_value(*hi).is_some() && hex_digit_value(*lo).is_some())
    })
}

fn push_waf_byte(buf: &mut [u8], write: &mut usize, byte: u8) {
    if let Some(slot) = buf.get_mut(*write) {
        *slot = byte;
        *write += 1;
    }
}

fn normalize_sql_comments_and_whitespace(buf: &mut [u8]) -> usize {
    let len = buf.len();
    let mut read = 0usize;
    let mut write = 0usize;
    let mut prev_space = false;
    let mut no_more_close_comment = false;

    while read < len {
        if !no_more_close_comment && buf.get(read..read + 2) == Some(b"/*") {
            let mut close = read + 2;
            while close + 1 < len && buf.get(close..close + 2) != Some(b"*/") {
                close += 1;
            }
            if close + 1 < len {
                let is_mysql_exec = read + 2 < close && buf.get(read + 2) == Some(&b'!');
                if is_mysql_exec {
                    let mut inner = read + 3;
                    while inner < close && buf.get(inner).is_some_and(u8::is_ascii_digit) {
                        inner += 1;
                    }
                    if write > 0 && !prev_space {
                        push_waf_byte(buf, &mut write, b' ');
                        prev_space = true;
                    }
                    while inner < close {
                        let Some(&byte) = buf.get(inner) else {
                            break;
                        };
                        inner += 1;
                        if byte.is_ascii_whitespace() {
                            if !prev_space {
                                push_waf_byte(buf, &mut write, b' ');
                                prev_space = true;
                            }
                        } else {
                            push_waf_byte(buf, &mut write, byte);
                            prev_space = false;
                        }
                    }
                    if !prev_space {
                        push_waf_byte(buf, &mut write, b' ');
                        prev_space = true;
                    }
                } else if !prev_space {
                    push_waf_byte(buf, &mut write, b' ');
                    prev_space = true;
                }
                read = close + 2;
                continue;
            }
            no_more_close_comment = true;
        }
        let Some(&byte) = buf.get(read) else {
            break;
        };
        read += 1;
        if byte.is_ascii_whitespace() {
            if !prev_space {
                push_waf_byte(buf, &mut write, b' ');
                prev_space = true;
            }
        } else {
            push_waf_byte(buf, &mut write, byte);
            prev_space = false;
        }
    }
    write
}

fn validate_percent_bytes(bytes: &[u8]) -> Result<(), ZeroTrustError> {
    let mut idx = 0;
    while let Some(&byte) = bytes.get(idx) {
        if byte == 0 {
            return Err(ZeroTrustError::MalformedEncoding);
        }
        if byte == b'%' {
            let &[hi_b, lo_b] = bytes
                .get(idx + 1..idx + 3)
                .and_then(|s| s.try_into().ok())
                .ok_or(ZeroTrustError::MalformedEncoding)?;
            let hi = hex_digit_value(hi_b).ok_or(ZeroTrustError::MalformedEncoding)?;
            let lo = hex_digit_value(lo_b).ok_or(ZeroTrustError::MalformedEncoding)?;
            if ((hi << 4) | lo) == 0 {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            idx += 3;
        } else {
            idx += 1;
        }
    }
    Ok(())
}

fn percent_decode_in_place(buf: &mut [u8], strict: bool) -> Result<(usize, bool), ZeroTrustError> {
    let mut read = 0;
    let mut write = 0;
    let mut changed = false;
    while let Some(&byte) = buf.get(read) {
        if byte == b'%' {
            let decoded = buf
                .get(read + 1..read + 3)
                .and_then(|s| <[u8; 2]>::try_from(s).ok())
                .and_then(|[hi_b, lo_b]| {
                    hex_digit_value(hi_b)
                        .zip(hex_digit_value(lo_b))
                        .map(|(hi, lo)| (hi << 4) | lo)
                });
            if let Some(val) = decoded {
                if val == 0 {
                    return Err(ZeroTrustError::MalformedEncoding);
                }
                push_waf_byte(buf, &mut write, val);
                read += 3;
                changed = true;
            } else if strict {
                return Err(ZeroTrustError::MalformedEncoding);
            } else {
                push_waf_byte(buf, &mut write, b'%');
                read += 1;
            }
        } else {
            if byte == 0 {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            push_waf_byte(buf, &mut write, byte);
            read += 1;
        }
    }
    Ok((write, changed))
}

fn scan_waf_signatures_single_pass(canonical: &[u8]) -> u8 {
    let mut mask = 0u8;
    if canonical == b".." || canonical.ends_with(b"/..") {
        mask |= RULE_PATH_TRAVERSAL;
    }

    for idx in 0..canonical.len() {
        if mask == ALL_PATTERN_RULES {
            break;
        }
        let Some(rest) = canonical.get(idx..) else {
            break;
        };
        let Some(&first) = rest.first() else {
            break;
        };
        match first {
            b'.' if (mask & RULE_PATH_TRAVERSAL) == 0
                && (rest.starts_with(b"../")
                    || rest.starts_with(b"..?")
                    || rest.starts_with(b"..#")) =>
            {
                mask |= RULE_PATH_TRAVERSAL;
            }
            b'u' if (mask & RULE_SQLI_SIGNATURE) == 0 && rest.starts_with(b"union select") => {
                mask |= RULE_SQLI_SIGNATURE;
            }
            b'\''
                if (mask & RULE_SQLI_SIGNATURE) == 0
                    && (rest.starts_with(b"' or 1=1") || rest.starts_with(b"' or '1'='1")) =>
            {
                mask |= RULE_SQLI_SIGNATURE;
            }
            b';' if (mask & RULE_SQLI_SIGNATURE) == 0 && rest.starts_with(b"; drop table") => {
                mask |= RULE_SQLI_SIGNATURE;
            }
            b'<' if (mask & RULE_XSS_SIGNATURE) == 0 && rest.starts_with(b"<script") => {
                mask |= RULE_XSS_SIGNATURE;
            }
            b'j' if (mask & RULE_XSS_SIGNATURE) == 0 && rest.starts_with(b"javascript:") => {
                mask |= RULE_XSS_SIGNATURE;
            }
            b'o' if (mask & RULE_XSS_SIGNATURE) == 0 && rest.starts_with(b"onerror=") => {
                mask |= RULE_XSS_SIGNATURE;
            }
            _ => {}
        }
    }
    mask
}

/// يقيّم مدخلات الطلب (المسار والاستعلام) بنظام درجات الشذوذ (`Anomaly Scoring`)
/// بمسح خطي واحد وصفر تخصيص على الكومة للحمولات حتى `4 KiB`.
pub fn inspect_waf_request(
    raw_target: &str,
    block_threshold: u16,
    max_bytes: usize,
) -> Result<WafVerdict, ZeroTrustError> {
    with_canonical_waf_bytes(
        raw_target,
        max_bytes,
        false,
        |canonical, decode_rounds, residual_encoding| {
            let mut mask = scan_waf_signatures_single_pass(canonical);
            let mut score = 0u16;
            if mask & RULE_PATH_TRAVERSAL != 0 {
                score = score.saturating_add(5);
            }
            if mask & RULE_SQLI_SIGNATURE != 0 {
                score = score.saturating_add(5);
            }
            if mask & RULE_XSS_SIGNATURE != 0 {
                score = score.saturating_add(5);
            }
            if decode_rounds > 1 {
                score = score.saturating_add(3);
                mask |= RULE_DOUBLE_ENCODING;
            }
            if residual_encoding {
                score = score.saturating_add(5);
                mask |= RULE_EXCESSIVE_ENCODING;
            }

            WafVerdict {
                canonical_len: canonical.len(),
                anomaly_score: score,
                matched_rules: WafMatchedRules::from_mask(mask),
                blocked: score >= block_threshold,
            }
        },
    )
}
