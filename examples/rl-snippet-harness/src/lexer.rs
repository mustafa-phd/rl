//! ماسح رموز Rust 2024 بدون فقدان للمواضع (لأغراض ترقية الرؤية التلقائية).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenKind {
    Ident,
    Punct(char),
    Other,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Token {
    pub(crate) kind: TokenKind,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

impl Token {
    pub(crate) fn text(self, src: &str) -> &str {
        &src[self.start..self.end]
    }

    pub(crate) fn is_ident(self, src: &str, kw: &str) -> bool {
        self.kind == TokenKind::Ident && self.text(src) == kw
    }

    pub(crate) fn is_punct(self, ch: char) -> bool {
        self.kind == TokenKind::Punct(ch)
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize) -> usize {
    let mut depth = 1usize;
    i += 2;
    while i < bytes.len() && depth > 0 {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn skip_quoted_string(bytes: &[u8], mut i: usize) -> usize {
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
        } else if bytes[i] == b'"' {
            return i + 1;
        } else {
            i += 1;
        }
    }
    bytes.len()
}

fn try_skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    if i < bytes.len() && (bytes[i] == b'b' || bytes[i] == b'c') {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'r' {
        return None;
    }
    i += 1;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'"' {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut matched = 0usize;
            while matched < hashes
                && i + 1 + matched < bytes.len()
                && bytes[i + 1 + matched] == b'#'
            {
                matched += 1;
            }
            if matched == hashes {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    Some(bytes.len())
}

fn skip_char_or_lifetime(src: &str, bytes: &[u8], start: usize) -> usize {
    let i = start + 1;
    if i >= bytes.len() {
        return bytes.len();
    }
    if bytes[i] == b'\\' {
        let mut j = i + 1;
        if j < bytes.len() {
            j += 1;
        }
        while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' {
            j += 1;
        }
        return if j < bytes.len() && bytes[j] == b'\'' {
            j + 1
        } else {
            j
        };
    }
    if let Some(ch) = src[i..].chars().next() {
        let after_ch = i + ch.len_utf8();
        if after_ch < bytes.len() && bytes[after_ch] == b'\'' {
            return after_ch + 1;
        }
    }
    let mut j = i;
    while j < bytes.len() && is_ident_continue(bytes[j]) {
        j += 1;
    }
    j
}

pub(crate) fn tokenize(src: &str) -> Vec<Token> {
    let bytes = src.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i = skip_line_comment(bytes, i + 2);
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i = skip_block_comment(bytes, i);
            continue;
        }
        if let Some(end) = try_skip_raw_string(bytes, i) {
            tokens.push(Token {
                kind: TokenKind::Other,
                start: i,
                end,
            });
            i = end;
            continue;
        }
        if b == b'"' {
            let end = skip_quoted_string(bytes, i);
            tokens.push(Token {
                kind: TokenKind::Other,
                start: i,
                end,
            });
            i = end;
            continue;
        }
        if (b == b'b' || b == b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
            let end = skip_quoted_string(bytes, i + 1);
            tokens.push(Token {
                kind: TokenKind::Other,
                start: i,
                end,
            });
            i = end;
            continue;
        }
        if b == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            let end = skip_char_or_lifetime(src, bytes, i + 1);
            tokens.push(Token {
                kind: TokenKind::Other,
                start: i,
                end,
            });
            i = end;
            continue;
        }
        if b == b'\'' {
            let end = skip_char_or_lifetime(src, bytes, i);
            tokens.push(Token {
                kind: TokenKind::Other,
                start: i,
                end,
            });
            i = end;
            continue;
        }
        if b == b'r' && i + 2 < bytes.len() && bytes[i + 1] == b'#' && is_ident_start(bytes[i + 2])
        {
            let mut end = i + 2;
            while end < bytes.len() && is_ident_continue(bytes[end]) {
                end += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Ident,
                start: i,
                end,
            });
            i = end;
            continue;
        }
        if is_ident_start(b) {
            let mut end = i + 1;
            while end < bytes.len() && is_ident_continue(bytes[end]) {
                end += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Ident,
                start: i,
                end,
            });
            i = end;
            continue;
        }
        if b.is_ascii_digit() {
            let mut end = i + 1;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Other,
                start: i,
                end,
            });
            i = end;
            continue;
        }
        let ch = src[i..].chars().next().unwrap_or(' ');
        let end = i + ch.len_utf8();
        tokens.push(Token {
            kind: TokenKind::Punct(ch),
            start: i,
            end,
        });
        i = end;
    }

    tokens
}
