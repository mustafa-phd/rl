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
        src.get(self.start..self.end).unwrap_or("")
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
    while bytes.get(i).is_some_and(|&b| b != b'\n') {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize) -> usize {
    let mut depth = 1usize;
    i += 2;
    while i < bytes.len() && depth > 0 {
        if bytes.get(i..i + 2) == Some(b"/*".as_slice()) {
            depth += 1;
            i += 2;
        } else if bytes.get(i..i + 2) == Some(b"*/".as_slice()) {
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
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
        } else if b == b'"' {
            return i + 1;
        } else {
            i += 1;
        }
    }
    bytes.len()
}

fn try_skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    if matches!(bytes.get(i), Some(b'b' | b'c')) {
        i += 1;
    }
    if bytes.get(i) != Some(&b'r') {
        return None;
    }
    i += 1;
    let mut hashes = 0usize;
    while bytes.get(i) == Some(&b'#') {
        hashes += 1;
        i += 1;
    }
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    while let Some(&b) = bytes.get(i) {
        if b == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(i + 1 + matched) == Some(&b'#') {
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
    let Some(&first) = bytes.get(i) else {
        return bytes.len();
    };
    if first == b'\\' {
        let mut j = i + 1;
        if j < bytes.len() {
            j += 1;
        }
        while bytes.get(j).is_some_and(|&b| b != b'\'' && b != b'\n') {
            j += 1;
        }
        return if bytes.get(j) == Some(&b'\'') {
            j + 1
        } else {
            j
        };
    }
    if let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) {
        let after_ch = i + ch.len_utf8();
        if bytes.get(after_ch) == Some(&b'\'') {
            return after_ch + 1;
        }
    }
    let mut j = i;
    while bytes.get(j).is_some_and(|&b| is_ident_continue(b)) {
        j += 1;
    }
    j
}

pub(crate) fn tokenize(src: &str) -> Vec<Token> {
    let bytes = src.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;

    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i = skip_line_comment(bytes, i + 2);
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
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
        if (b == b'b' || b == b'c') && bytes.get(i + 1) == Some(&b'"') {
            let end = skip_quoted_string(bytes, i + 1);
            tokens.push(Token {
                kind: TokenKind::Other,
                start: i,
                end,
            });
            i = end;
            continue;
        }
        if b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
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
        if b == b'r'
            && bytes.get(i + 1) == Some(&b'#')
            && bytes.get(i + 2).is_some_and(|&c| is_ident_start(c))
        {
            let mut end = i + 2;
            while bytes.get(end).is_some_and(|&c| is_ident_continue(c)) {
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
            while bytes.get(end).is_some_and(|&c| is_ident_continue(c)) {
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
            while bytes
                .get(end)
                .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
            {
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
        let ch = src.get(i..).and_then(|s| s.chars().next()).unwrap_or(' ');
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
