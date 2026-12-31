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
            if mask & bit != 0 {
                rules[len] = name;
                len += 1;
            }
        }
        Self { rules, len, mask }
    }

    /// يعيد شريحة أسماء القواعد المطابقة دون أي تخصيص.
    pub fn as_slice(&self) -> &[&'static str] {
        &self.rules[..self.len]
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
        let (new_len, changed) = percent_decode_in_place(&mut buf[..*len], round == 0)?;
        *len = new_len;
        if !changed {
            break;
        }
        decode_rounds += 1;
    }
    let residual_encoding = contains_percent_encoding(&buf[..*len]);
    if reject_residual && residual_encoding {
        return Err(ZeroTrustError::MalformedEncoding);
    }

    let mut in_query = !buf[..*len].starts_with(b"/");
    for byte in &mut buf[..*len] {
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

    *len = normalize_sql_comments_and_whitespace(&mut buf[..*len]);
    let _ = std::str::from_utf8(&buf[..*len]).map_err(|_| ZeroTrustError::MalformedEncoding)?;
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
        scratch[..len].copy_from_slice(raw.as_bytes());
        let (decode_rounds, residual_encoding) =
            canonicalize_waf_slice(&mut scratch, &mut len, reject_residual)?;
        return Ok(inspect(&scratch[..len], decode_rounds, residual_encoding));
    }

    let mut heap_buf = raw.as_bytes().to_vec();
    let mut len = heap_buf.len();
    let (decode_rounds, residual_encoding) =
        canonicalize_waf_slice(&mut heap_buf, &mut len, reject_residual)?;
    Ok(inspect(&heap_buf[..len], decode_rounds, residual_encoding))
}

/// يفكّ ترميز النسبة المئوية (`%XX`) حتى 4 جولات مع تطبيع `+` وتعليقات `SQL` والمسافات موضعيًا.
pub fn canonicalize_waf_input(raw: &str, max_bytes: usize) -> Result<String, ZeroTrustError> {
    with_canonical_waf_bytes(raw, max_bytes, true, |canonical, _, _| {
        String::from_utf8_lossy(canonical).into_owned()
    })
}

fn contains_percent_encoding(bytes: &[u8]) -> bool {
    let mut idx = 0;
    while idx + 2 < bytes.len() {
        if bytes[idx] == b'%'
            && hex_digit_value(bytes[idx + 1]).is_some()
            && hex_digit_value(bytes[idx + 2]).is_some()
        {
            return true;
        }
        idx += 1;
    }
    false
}

fn normalize_sql_comments_and_whitespace(buf: &mut [u8]) -> usize {
    let len = buf.len();
    let mut read = 0usize;
    let mut write = 0usize;
    let mut prev_space = false;
    let mut no_more_close_comment = false;

    while read < len {
        if !no_more_close_comment && read + 1 < len && buf[read] == b'/' && buf[read + 1] == b'*' {
            let mut close = read + 2;
            while close + 1 < len && !(buf[close] == b'*' && buf[close + 1] == b'/') {
                close += 1;
            }
            if close + 1 < len {
                let is_mysql_exec = read + 2 < close && buf[read + 2] == b'!';
                if is_mysql_exec {
                    let mut inner = read + 3;
                    while inner < close && buf[inner].is_ascii_digit() {
                        inner += 1;
                    }
                    if write > 0 && !prev_space {
                        buf[write] = b' ';
                        write += 1;
                        prev_space = true;
                    }
                    while inner < close {
                        let byte = buf[inner];
                        inner += 1;
                        if byte.is_ascii_whitespace() {
                            if !prev_space {
                                buf[write] = b' ';
                                write += 1;
                                prev_space = true;
                            }
                        } else {
                            buf[write] = byte;
                            write += 1;
                            prev_space = false;
                        }
                    }
                    if !prev_space {
                        buf[write] = b' ';
                        write += 1;
                        prev_space = true;
                    }
                } else if !prev_space {
                    buf[write] = b' ';
                    write += 1;
                    prev_space = true;
                }
                read = close + 2;
                continue;
            }
            no_more_close_comment = true;
        }
        let byte = buf[read];
        read += 1;
        if byte.is_ascii_whitespace() {
            if !prev_space {
                buf[write] = b' ';
                write += 1;
                prev_space = true;
            }
        } else {
            buf[write] = byte;
            write += 1;
            prev_space = false;
        }
    }
    write
}

fn validate_percent_bytes(bytes: &[u8]) -> Result<(), ZeroTrustError> {
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == 0 {
            return Err(ZeroTrustError::MalformedEncoding);
        }
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            let hi = hex_digit_value(bytes[idx + 1]).ok_or(ZeroTrustError::MalformedEncoding)?;
            let lo = hex_digit_value(bytes[idx + 2]).ok_or(ZeroTrustError::MalformedEncoding)?;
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
    while read < buf.len() {
        if buf[read] == b'%' {
            let decoded = if read + 2 < buf.len() {
                hex_digit_value(buf[read + 1])
                    .zip(hex_digit_value(buf[read + 2]))
                    .map(|(hi, lo)| (hi << 4) | lo)
            } else {
                None
            };
            if let Some(val) = decoded {
                if val == 0 {
                    return Err(ZeroTrustError::MalformedEncoding);
                }
                buf[write] = val;
                write += 1;
                read += 3;
                changed = true;
            } else if strict {
                return Err(ZeroTrustError::MalformedEncoding);
            } else {
                buf[write] = b'%';
                write += 1;
                read += 1;
            }
        } else {
            if buf[read] == 0 {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            buf[write] = buf[read];
            write += 1;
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
        let rest = &canonical[idx..];
        match rest[0] {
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
