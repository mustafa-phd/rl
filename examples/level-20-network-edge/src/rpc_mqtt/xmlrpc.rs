//! محلّل `XML-RPC` قائم على قارئ رموز صارم (`Strict Token Lexer`) يرفض `<!DOCTYPE`/`<!ENTITY`
//! والتعليقات عند طبقة الوسوم، ويسمح بالنصوص الحميدة مثل `"system ready"` داخل `<string>`.

use super::RpcMqttError;

/// قيمة معامل مدعومة في `XML-RPC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlRpcValue {
    Int(i64),
    Bool(bool),
    String(String),
}

/// طلب `XML-RPC` محلَّل ومقيّد.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlRpcCall {
    pub method_name: String,
    pub params: Vec<XmlRpcValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XmlToken<'a> {
    StartTag(&'a str),
    EndTag(&'a str),
    Text(&'a str),
}

struct XmlLexer<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> XmlLexer<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn next_token(&mut self) -> Result<Option<XmlToken<'a>>, RpcMqttError> {
        let rest = self.rest();
        if rest.is_empty() {
            return Ok(None);
        }
        if rest.starts_with('<') {
            self.read_markup_token().map(Some)
        } else {
            let next_lt = rest.find('<').unwrap_or(rest.len());
            let text = &rest[..next_lt];
            if contains_disallowed_entity(text) {
                return Err(RpcMqttError::XxeOrDtdForbidden);
            }
            self.pos += next_lt;
            Ok(Some(XmlToken::Text(text)))
        }
    }

    fn read_markup_token(&mut self) -> Result<XmlToken<'a>, RpcMqttError> {
        let rest = self.rest();
        if rest.starts_with("<!") {
            let upper_prefix = rest.get(..9).unwrap_or(rest);
            if upper_prefix.eq_ignore_ascii_case("<!doctype")
                || upper_prefix.eq_ignore_ascii_case("<!entity ")
                || upper_prefix.eq_ignore_ascii_case("<!entity\t")
            {
                return Err(RpcMqttError::XxeOrDtdForbidden);
            }
            if rest.starts_with("<!--") {
                return Err(RpcMqttError::MalformedXmlRpc {
                    detail: "XML comments are forbidden",
                });
            }
            return Err(RpcMqttError::XxeOrDtdForbidden);
        }
        if rest.starts_with("<?") {
            return Err(RpcMqttError::MalformedXmlRpc {
                detail: "XML processing instructions are forbidden",
            });
        }
        let Some(gt_rel) = rest.find('>') else {
            return Err(RpcMqttError::MalformedXmlRpc {
                detail: "unclosed XML tag",
            });
        };
        let inner = &rest[1..gt_rel];
        self.pos += gt_rel + 1;

        if inner.is_empty() || inner.contains('<') {
            return Err(RpcMqttError::MalformedXmlRpc {
                detail: "malformed XML tag",
            });
        }
        if let Some(name) = inner.strip_prefix('/') {
            if !is_valid_tag_name(name) {
                return Err(RpcMqttError::MalformedXmlRpc {
                    detail: "invalid closing tag name",
                });
            }
            Ok(XmlToken::EndTag(name))
        } else {
            if !is_valid_tag_name(inner) {
                return Err(RpcMqttError::MalformedXmlRpc {
                    detail: "invalid opening tag name",
                });
            }
            Ok(XmlToken::StartTag(inner))
        }
    }

    fn next_non_ws_token(&mut self) -> Result<Option<XmlToken<'a>>, RpcMqttError> {
        while let Some(tok) = self.next_token()? {
            if let XmlToken::Text(t) = tok
                && t.trim().is_empty()
            {
                continue;
            }
            return Ok(Some(tok));
        }
        Ok(None)
    }

    fn expect_start(&mut self, expected: &str) -> Result<(), RpcMqttError> {
        match self.next_non_ws_token()? {
            Some(XmlToken::StartTag(name)) if name == expected => Ok(()),
            _ => Err(RpcMqttError::MalformedXmlRpc {
                detail: "unexpected or missing opening tag",
            }),
        }
    }

    fn expect_end(&mut self, expected: &str) -> Result<(), RpcMqttError> {
        match self.next_non_ws_token()? {
            Some(XmlToken::EndTag(name)) if name == expected => Ok(()),
            _ => Err(RpcMqttError::MalformedXmlRpc {
                detail: "unexpected or missing closing tag",
            }),
        }
    }

    fn read_text_until_end(&mut self, expected_end: &str) -> Result<&'a str, RpcMqttError> {
        match self.next_token()? {
            Some(XmlToken::Text(text)) => match self.next_token()? {
                Some(XmlToken::EndTag(name)) if name == expected_end => Ok(text),
                _ => Err(RpcMqttError::MalformedXmlRpc {
                    detail: "missing matching closing tag",
                }),
            },
            Some(XmlToken::EndTag(name)) if name == expected_end => Ok(""),
            _ => Err(RpcMqttError::MalformedXmlRpc {
                detail: "expected text content inside element",
            }),
        }
    }
}

fn is_valid_tag_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn contains_disallowed_entity(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let rest = &text[i..];
            let allowed = rest.starts_with("&lt;")
                || rest.starts_with("&gt;")
                || rest.starts_with("&amp;")
                || rest.starts_with("&apos;")
                || rest.starts_with("&quot;");
            if !allowed {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// يحلّل طلب `XML-RPC` بقارئ رموز صارم ضمن حدّ حجم محدد، ويرفض `<!DOCTYPE`/`<!ENTITY`
/// والتعليقات وأي تداخل غير قياسي، بينما يسمح بالنصوص العادية مثل `"system ready"` داخل `<string>`.
pub fn parse_xmlrpc_bounded(xml: &str, max_bytes: usize) -> Result<XmlRpcCall, RpcMqttError> {
    if xml.len() > max_bytes {
        return Err(RpcMqttError::XmlTooLarge { max_bytes });
    }
    let mut lexer = XmlLexer::new(xml);
    lexer.expect_start("methodCall")?;
    lexer.expect_start("methodName")?;
    let method_name = lexer.read_text_until_end("methodName")?.trim().to_string();
    if method_name.is_empty() {
        return Err(RpcMqttError::MalformedXmlRpc {
            detail: "empty <methodName>",
        });
    }

    let mut params = Vec::new();
    match lexer.next_non_ws_token()? {
        Some(XmlToken::EndTag("methodCall")) => {}
        Some(XmlToken::StartTag("params")) => {
            loop {
                match lexer.next_non_ws_token()? {
                    Some(XmlToken::EndTag("params")) => break,
                    Some(XmlToken::StartTag("param")) => {
                        lexer.expect_start("value")?;
                        params.push(parse_xmlrpc_value_tokens(&mut lexer)?);
                        lexer.expect_end("value")?;
                        lexer.expect_end("param")?;
                    }
                    _ => {
                        return Err(RpcMqttError::MalformedXmlRpc {
                            detail: "expected <param> or </params>",
                        });
                    }
                }
            }
            lexer.expect_end("methodCall")?;
        }
        _ => {
            return Err(RpcMqttError::MalformedXmlRpc {
                detail: "expected <params> or </methodCall>",
            });
        }
    }

    if lexer.next_non_ws_token()?.is_some() {
        return Err(RpcMqttError::MalformedXmlRpc {
            detail: "trailing tokens after </methodCall>",
        });
    }

    Ok(XmlRpcCall {
        method_name,
        params,
    })
}

fn parse_xmlrpc_value_tokens(lexer: &mut XmlLexer<'_>) -> Result<XmlRpcValue, RpcMqttError> {
    let Some(XmlToken::StartTag(tag)) = lexer.next_non_ws_token()? else {
        return Err(RpcMqttError::MalformedXmlRpc {
            detail: "expected typed value element inside <value>",
        });
    };
    match tag {
        "int" | "i4" => {
            let raw = lexer.read_text_until_end(tag)?;
            let parsed = raw
                .trim()
                .parse::<i64>()
                .map_err(|_| RpcMqttError::MalformedXmlRpc {
                    detail: "invalid <int>",
                })?;
            Ok(XmlRpcValue::Int(parsed))
        }
        "boolean" => {
            let raw = lexer.read_text_until_end("boolean")?;
            match raw.trim() {
                "1" => Ok(XmlRpcValue::Bool(true)),
                "0" => Ok(XmlRpcValue::Bool(false)),
                _ => Err(RpcMqttError::MalformedXmlRpc {
                    detail: "invalid <boolean>",
                }),
            }
        }
        "string" => {
            let raw = lexer.read_text_until_end("string")?;
            Ok(XmlRpcValue::String(raw.to_string()))
        }
        _ => Err(RpcMqttError::MalformedXmlRpc {
            detail: "unsupported value type",
        }),
    }
}

/// يستخرج المحتوى الداخلي بين وسمي `<tag>` و`</tag>` بصفر تخصيص على الكومة
/// مع رفض أي إعلانات `<!` أو تعليقات قبل الوسم المستهدف.
pub fn extract_tag_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let mut search = 0usize;
    let start = loop {
        let lt = xml[search..].find('<')? + search;
        let after_lt = &xml[lt + 1..];
        if after_lt.starts_with('!') {
            return None;
        }
        if let Some(rest) = after_lt.strip_prefix(tag)
            && rest.starts_with('>')
        {
            break lt + 1 + tag.len() + 1;
        }
        search = lt + 1;
    };
    let mut close_search = start;
    let end = loop {
        let lt = xml[close_search..].find("</")? + close_search;
        let after_slash = &xml[lt + 2..];
        if let Some(rest) = after_slash.strip_prefix(tag)
            && rest.starts_with('>')
        {
            break lt;
        }
        close_search = lt + 2;
    };
    Some(&xml[start..end])
}
