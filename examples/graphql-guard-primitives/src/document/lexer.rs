//! التمريرة المعجمية الموحّدة لوثيقة `GraphQL` مع سقوف ما قبل التحليل (`max_query_bytes`،
//! `max_tokens`، `max_paren_depth`)، وحدود العمق والأسماء المستعارة وكائنات الإدخال،
//! وحجب الاستكشاف (`Introspection`) داخل مخزن [`CopyHybridVec`] المضمَّن على المكدس.

use crate::is_blocked_introspection_field;
use crate::policy::{GraphQlGuardError, GraphQlGuardPolicy, IntrospectionPolicy};
use crate::stack::CopyHybridVec;

use super::{GraphQlStats, INLINE_TOKEN_CAP};

#[derive(Debug, Clone, Copy)]
pub(super) enum GqlToken<'a> {
    Ident(&'a str),
    Int(usize),
    LBrace,
    RBrace,
    LParen,
    RParen,
    Colon,
    Equals,
    Spread,
    At,
    Dollar,
}

#[inline]
fn record_token<'a>(
    token_count: &mut usize,
    max_tokens: usize,
    collect_tokens: bool,
    tokens: &mut CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>,
    tok: Option<GqlToken<'a>>,
) -> Result<(), GraphQlGuardError> {
    *token_count = token_count.saturating_add(1);
    if *token_count > max_tokens {
        return Err(GraphQlGuardError::TokenLimitExceeded {
            tokens: *token_count,
            max: max_tokens,
        });
    }
    if collect_tokens && let Some(t) = tok {
        tokens.push(t);
    }
    Ok(())
}

struct LexerState<'a, 'p> {
    bytes: &'a [u8],
    policy: &'p GraphQlGuardPolicy,
    collect_tokens: bool,
    tokens: CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>,
    token_count: usize,
    depth: usize,
    max_depth_seen: usize,
    aliases_seen: usize,
    paren_depth: usize,
    input_obj_depth: usize,
    idx: usize,
}

impl<'a, 'p> LexerState<'a, 'p> {
    #[inline]
    fn new(query: &'a str, policy: &'p GraphQlGuardPolicy, collect_tokens: bool) -> Self {
        Self {
            bytes: query.as_bytes(),
            policy,
            collect_tokens,
            tokens: CopyHybridVec::new(GqlToken::LBrace),
            token_count: 0,
            depth: 0,
            max_depth_seen: 0,
            aliases_seen: 0,
            paren_depth: 0,
            input_obj_depth: 0,
            idx: 0,
        }
    }

    #[inline]
    fn emit(&mut self, token: Option<GqlToken<'a>>) -> Result<(), GraphQlGuardError> {
        record_token(
            &mut self.token_count,
            self.policy.max_tokens(),
            self.collect_tokens,
            &mut self.tokens,
            token,
        )
    }

    #[inline]
    fn scan_block_string(&mut self) -> Result<(), GraphQlGuardError> {
        self.idx += 3;
        let mut closed = false;
        while let Some(rest) = self.bytes.get(self.idx..) {
            if rest.is_empty() {
                break;
            }
            if rest.starts_with(b"\\\"\"\"") {
                self.idx += 4;
            } else if rest.starts_with(b"\"\"\"") {
                self.idx += 3;
                closed = true;
                break;
            } else {
                self.idx += 1;
            }
        }
        if !closed {
            return Err(GraphQlGuardError::Malformed);
        }
        self.emit(None)
    }

    #[inline]
    fn scan_string(&mut self) -> Result<(), GraphQlGuardError> {
        self.idx += 1;
        let mut closed = false;
        while let Some(&b) = self.bytes.get(self.idx) {
            if b == b'\\' {
                self.idx += 2;
            } else if b == b'"' {
                self.idx += 1;
                closed = true;
                break;
            } else {
                self.idx += 1;
            }
        }
        if !closed {
            return Err(GraphQlGuardError::Malformed);
        }
        self.emit(None)
    }

    #[inline]
    fn scan_lparen(&mut self) -> Result<(), GraphQlGuardError> {
        self.paren_depth = self.paren_depth.saturating_add(1);
        if self.paren_depth > self.policy.max_paren_depth() {
            return Err(GraphQlGuardError::ParenDepthExceeded {
                depth: self.paren_depth,
                max: self.policy.max_paren_depth(),
            });
        }
        self.emit(Some(GqlToken::LParen))?;
        self.idx += 1;
        Ok(())
    }

    #[inline]
    fn scan_rparen(&mut self) -> Result<(), GraphQlGuardError> {
        if self.paren_depth == 0 || self.input_obj_depth != 0 {
            return Err(GraphQlGuardError::Malformed);
        }
        self.paren_depth -= 1;
        self.emit(Some(GqlToken::RParen))?;
        self.idx += 1;
        Ok(())
    }

    #[inline]
    fn scan_lbrace(&mut self) -> Result<(), GraphQlGuardError> {
        if self.paren_depth > 0 {
            self.input_obj_depth = self.input_obj_depth.saturating_add(1);
            if self.input_obj_depth > self.policy.max_depth() {
                return Err(GraphQlGuardError::DepthExceeded {
                    depth: self.input_obj_depth,
                    max: self.policy.max_depth(),
                });
            }
        } else {
            self.depth = self.depth.saturating_add(1);
            if self.depth > self.max_depth_seen {
                self.max_depth_seen = self.depth;
            }
            if self.depth > self.policy.max_depth() {
                return Err(GraphQlGuardError::DepthExceeded {
                    depth: self.depth,
                    max: self.policy.max_depth(),
                });
            }
        }
        self.emit(Some(GqlToken::LBrace))?;
        self.idx += 1;
        Ok(())
    }

    #[inline]
    fn scan_rbrace(&mut self) -> Result<(), GraphQlGuardError> {
        if self.paren_depth > 0 {
            if self.input_obj_depth == 0 {
                return Err(GraphQlGuardError::Malformed);
            }
            self.input_obj_depth -= 1;
        } else {
            if self.depth == 0 {
                return Err(GraphQlGuardError::Malformed);
            }
            self.depth -= 1;
        }
        self.emit(Some(GqlToken::RBrace))?;
        self.idx += 1;
        Ok(())
    }

    #[inline]
    fn scan_colon(&mut self) -> Result<(), GraphQlGuardError> {
        if self.depth > 0 && self.paren_depth == 0 {
            self.aliases_seen = self.aliases_seen.saturating_add(1);
            if self.aliases_seen > self.policy.max_aliases() {
                return Err(GraphQlGuardError::AliasLimitExceeded {
                    aliases: self.aliases_seen,
                    max: self.policy.max_aliases(),
                });
            }
        }
        self.emit(Some(GqlToken::Colon))?;
        self.idx += 1;
        Ok(())
    }

    #[inline]
    fn scan_ident(&mut self) -> Result<(), GraphQlGuardError> {
        let start = self.idx;
        while self
            .bytes
            .get(self.idx)
            .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            self.idx += 1;
        }
        let raw = self
            .bytes
            .get(start..self.idx)
            .ok_or(GraphQlGuardError::Malformed)?;
        let ident = std::str::from_utf8(raw).map_err(|_| GraphQlGuardError::Malformed)?;
        if self.policy.introspection() == IntrospectionPolicy::Disabled
            && is_blocked_introspection_field(ident)
        {
            return Err(GraphQlGuardError::IntrospectionDisabled);
        }
        self.emit(Some(GqlToken::Ident(ident)))
    }

    #[inline]
    fn scan_int(&mut self) -> Result<(), GraphQlGuardError> {
        let start = self.idx;
        while self.bytes.get(self.idx).is_some_and(u8::is_ascii_digit) {
            self.idx += 1;
        }
        let tok = if self.collect_tokens {
            let raw = self
                .bytes
                .get(start..self.idx)
                .ok_or(GraphQlGuardError::Malformed)?;
            let num_str = std::str::from_utf8(raw).map_err(|_| GraphQlGuardError::Malformed)?;
            let val = num_str.parse::<usize>().unwrap_or(usize::MAX);
            Some(GqlToken::Int(val))
        } else {
            None
        };
        self.emit(tok)
    }
}

/// تمريرة مسح بايت واحدة تدمج فحص السقوف الأولية (`max_query_bytes`/`max_tokens`/`max_paren_depth`)
/// وفحص الميزانية (`check_graphql_budget`) وفحص الاستكشاف (`Introspection`) والتقطيع المعجمي
/// داخل مخزن [`CopyHybridVec`] المضمَّن على المكدس بصفر تخصيصات كومة للاستعلامات الاعتيادية
/// ومسارات الرفض المبكر.
pub(super) fn scan_and_tokenize<'a>(
    query: &'a str,
    policy: &GraphQlGuardPolicy,
    collect_tokens: bool,
) -> Result<(GraphQlStats, CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>), GraphQlGuardError> {
    if query.len() > policy.max_query_bytes() {
        return Err(GraphQlGuardError::QueryTooLarge {
            bytes: query.len(),
            max: policy.max_query_bytes(),
        });
    }

    let mut lexer = LexerState::new(query, policy, collect_tokens);

    while let Some(&b) = lexer.bytes.get(lexer.idx) {
        match b {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => lexer.idx += 1,
            b'#' => {
                while lexer
                    .bytes
                    .get(lexer.idx)
                    .is_some_and(|&ch| ch != b'\n' && ch != b'\r')
                {
                    lexer.idx += 1;
                }
            }
            b'"' if lexer
                .bytes
                .get(lexer.idx..)
                .is_some_and(|rest| rest.starts_with(b"\"\"\"")) =>
            {
                lexer.scan_block_string()?;
            }
            b'"' => lexer.scan_string()?,
            b'(' => lexer.scan_lparen()?,
            b')' => lexer.scan_rparen()?,
            b'{' => lexer.scan_lbrace()?,
            b'}' => lexer.scan_rbrace()?,
            b':' => lexer.scan_colon()?,
            b'=' => {
                lexer.emit(Some(GqlToken::Equals))?;
                lexer.idx += 1;
            }
            b'@' => {
                lexer.emit(Some(GqlToken::At))?;
                lexer.idx += 1;
            }
            b'$' => {
                lexer.emit(Some(GqlToken::Dollar))?;
                lexer.idx += 1;
            }
            b'.' if lexer
                .bytes
                .get(lexer.idx..)
                .is_some_and(|rest| rest.starts_with(b"...")) =>
            {
                lexer.emit(Some(GqlToken::Spread))?;
                lexer.idx += 3;
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => lexer.scan_ident()?,
            b'0'..=b'9' => lexer.scan_int()?,
            _ => lexer.idx += 1,
        }
    }

    if lexer.depth != 0 || lexer.paren_depth != 0 || lexer.input_obj_depth != 0 {
        return Err(GraphQlGuardError::Malformed);
    }

    Ok((
        GraphQlStats {
            max_depth_seen: lexer.max_depth_seen,
            aliases_seen: lexer.aliases_seen,
        },
        lexer.tokens,
    ))
}
