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

/// تمريرة مسح بايت واحدة تدمج فحص السقوف الأولية (`max_query_bytes`/`max_tokens`/`max_paren_depth`)
/// وفحص الميزانية (`check_graphql_budget`) وفحص الاستكشاف (`Introspection`) والتقطيع المعجمي
/// داخل مخزن [`CopyHybridVec`] المضمَّن على المكدس بصفر تخصيصات كومة للاستعلامات الاعتيادية
/// ومسارات الرفض المبكر.
pub(super) fn scan_and_tokenize<'a>(
    query: &'a str,
    policy: &GraphQlGuardPolicy,
    collect_tokens: bool,
) -> Result<(GraphQlStats, CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>), GraphQlGuardError> {
    if query.len() > policy.max_query_bytes {
        return Err(GraphQlGuardError::QueryTooLarge {
            bytes: query.len(),
            max: policy.max_query_bytes,
        });
    }

    let bytes = query.as_bytes();
    let mut tokens = CopyHybridVec::new(GqlToken::LBrace);
    let mut token_count: usize = 0;
    let mut depth: usize = 0;
    let mut max_depth_seen: usize = 0;
    let mut aliases_seen: usize = 0;
    let mut paren_depth: usize = 0;
    let mut input_obj_depth: usize = 0;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => i += 1,
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    i += 1;
                }
            }
            b'"' if bytes[i..].starts_with(b"\"\"\"") => {
                i += 3;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i..].starts_with(b"\\\"\"\"") {
                        i += 4;
                    } else if bytes[i..].starts_with(b"\"\"\"") {
                        i += 3;
                        closed = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return Err(GraphQlGuardError::Malformed);
                }
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    None,
                )?;
            }
            b'"' => {
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return Err(GraphQlGuardError::Malformed);
                }
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    None,
                )?;
            }
            b'(' => {
                paren_depth = paren_depth.saturating_add(1);
                if paren_depth > policy.max_paren_depth {
                    return Err(GraphQlGuardError::ParenDepthExceeded {
                        depth: paren_depth,
                        max: policy.max_paren_depth,
                    });
                }
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    Some(GqlToken::LParen),
                )?;
                i += 1;
            }
            b')' => {
                if paren_depth == 0 || input_obj_depth != 0 {
                    return Err(GraphQlGuardError::Malformed);
                }
                paren_depth -= 1;
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    Some(GqlToken::RParen),
                )?;
                i += 1;
            }
            b'{' => {
                if paren_depth > 0 {
                    input_obj_depth = input_obj_depth.saturating_add(1);
                    if input_obj_depth > policy.max_depth {
                        return Err(GraphQlGuardError::DepthExceeded {
                            depth: input_obj_depth,
                            max: policy.max_depth,
                        });
                    }
                } else {
                    depth = depth.saturating_add(1);
                    if depth > max_depth_seen {
                        max_depth_seen = depth;
                    }
                    if depth > policy.max_depth {
                        return Err(GraphQlGuardError::DepthExceeded {
                            depth,
                            max: policy.max_depth,
                        });
                    }
                }
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    Some(GqlToken::LBrace),
                )?;
                i += 1;
            }
            b'}' => {
                if paren_depth > 0 {
                    if input_obj_depth == 0 {
                        return Err(GraphQlGuardError::Malformed);
                    }
                    input_obj_depth -= 1;
                } else {
                    if depth == 0 {
                        return Err(GraphQlGuardError::Malformed);
                    }
                    depth -= 1;
                }
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    Some(GqlToken::RBrace),
                )?;
                i += 1;
            }
            b':' => {
                if depth > 0 && paren_depth == 0 {
                    aliases_seen = aliases_seen.saturating_add(1);
                    if aliases_seen > policy.max_aliases {
                        return Err(GraphQlGuardError::AliasLimitExceeded {
                            aliases: aliases_seen,
                            max: policy.max_aliases,
                        });
                    }
                }
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    Some(GqlToken::Colon),
                )?;
                i += 1;
            }
            b'=' => {
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    Some(GqlToken::Equals),
                )?;
                i += 1;
            }
            b'@' => {
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    Some(GqlToken::At),
                )?;
                i += 1;
            }
            b'$' => {
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    Some(GqlToken::Dollar),
                )?;
                i += 1;
            }
            b'.' if bytes[i..].starts_with(b"...") => {
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    Some(GqlToken::Spread),
                )?;
                i += 3;
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = std::str::from_utf8(&bytes[start..i])
                    .map_err(|_| GraphQlGuardError::Malformed)?;
                if policy.introspection == IntrospectionPolicy::Disabled
                    && is_blocked_introspection_field(ident)
                {
                    return Err(GraphQlGuardError::IntrospectionDisabled);
                }
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    Some(GqlToken::Ident(ident)),
                )?;
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let tok = if collect_tokens {
                    let num_str = std::str::from_utf8(&bytes[start..i])
                        .map_err(|_| GraphQlGuardError::Malformed)?;
                    let val = num_str.parse::<usize>().unwrap_or(usize::MAX);
                    Some(GqlToken::Int(val))
                } else {
                    None
                };
                record_token(
                    &mut token_count,
                    policy.max_tokens,
                    collect_tokens,
                    &mut tokens,
                    tok,
                )?;
            }
            _ => i += 1,
        }
    }

    if depth != 0 || paren_depth != 0 || input_obj_depth != 0 {
        return Err(GraphQlGuardError::Malformed);
    }

    Ok((
        GraphQlStats {
            max_depth_seen,
            aliases_seen,
        },
        tokens,
    ))
}
