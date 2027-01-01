//! محلّل `XML-RPC` قائم على قارئ رموز صارم (`Strict Token Lexer`) يرفض `<!DOCTYPE`/`<!ENTITY`
//! والتعليقات عند طبقة الوسوم، ويسمح بالنصوص الحميدة مثل `"system ready"` داخل `<string>`.

use crate::rpc_mqtt::RpcMqttError;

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

#[derive(Clone, Copy)]
enum XmlLexeme<'a> {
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

    fn next_lexeme(&mut self) -> Result<Option<XmlLexeme<'a>>, RpcMqttError> {
        let rest = self.rest();
        if rest.is_empty() {
            return Ok(None);
        }
        if rest.starts_with('<') {
            self.read_markup_lexeme().map(Some)
        } else {
            let next_lt = rest.find('<').unwrap_or(rest.len());
            let text = &rest[..next_lt];
            if contains_disallowed_entity(text) {
                return Err(RpcMqttError::XxeOrDtdForbidden);
            }
            self.pos += next_lt;
            Ok(Some(XmlLexeme::Text(text)))
        }
    }

    fn read_markup_lexeme(&mut self) -> Result<XmlLexeme<'a>, RpcMqttError> {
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
            Ok(XmlLexeme::EndTag(name))
        } else {
            if !is_valid_tag_name(inner) {
                return Err(RpcMqttError::MalformedXmlRpc {
                    detail: "invalid opening tag name",
                });
            }
            Ok(XmlLexeme::StartTag(inner))
        }
    }

    fn next_non_ws_lexeme(&mut self) -> Result<Option<XmlLexeme<'a>>, RpcMqttError> {
        while let Some(tok) = self.next_lexeme()? {
            if let XmlLexeme::Text(text) = tok
                && text.trim().is_empty()
            {
                continue;
            }
            return Ok(Some(tok));
        }
        Ok(None)
    }

    fn expect_start(&mut self, expected: &str) -> Result<(), RpcMqttError> {
        match self.next_non_ws_lexeme()? {
            Some(XmlLexeme::StartTag(name)) if name == expected => Ok(()),
            _ => Err(RpcMqttError::MalformedXmlRpc {
                detail: "unexpected or missing opening tag",
            }),
        }
    }

    fn expect_end(&mut self, expected: &str) -> Result<(), RpcMqttError> {
        match self.next_non_ws_lexeme()? {
            Some(XmlLexeme::EndTag(name)) if name == expected => Ok(()),
            _ => Err(RpcMqttError::MalformedXmlRpc {
                detail: "unexpected or missing closing tag",
            }),
        }
    }

    fn read_text_until_end(&mut self, expected_end: &str) -> Result<&'a str, RpcMqttError> {
        match self.next_lexeme()? {
            Some(XmlLexeme::Text(text)) => match self.next_lexeme()? {
                Some(XmlLexeme::EndTag(name)) if name == expected_end => Ok(text),
                _ => Err(RpcMqttError::MalformedXmlRpc {
                    detail: "missing matching closing tag",
                }),
            },
            Some(XmlLexeme::EndTag(name)) if name == expected_end => Ok(""),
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
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn contains_disallowed_entity(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut byte_idx = 0;
    while byte_idx < bytes.len() {
        if bytes[byte_idx] == b'&' {
            let rest = &text[byte_idx..];
            let allowed = rest.starts_with("&lt;")
                || rest.starts_with("&gt;")
                || rest.starts_with("&amp;")
                || rest.starts_with("&apos;")
                || rest.starts_with("&quot;");
            if !allowed {
                return true;
            }
        }
        byte_idx += 1;
    }
    false
}

fn unescape_xml_entities(raw: &str) -> String {
    let Some(first_amp) = raw.find('&') else {
        return raw.to_string();
    };
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    let mut amp_pos = first_amp;
    loop {
        out.push_str(&rest[..amp_pos]);
        let after = &rest[amp_pos..];
        if let Some(tail) = after.strip_prefix("&lt;") {
            out.push('<');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&gt;") {
            out.push('>');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&amp;") {
            out.push('&');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&apos;") {
            out.push('\'');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&quot;") {
            out.push('"');
            rest = tail;
        } else {
            out.push('&');
            rest = &after[1..];
        }
        match rest.find('&') {
            Some(pos) => amp_pos = pos,
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

enum ParsedValue<'a> {
    Int(i64),
    Bool(bool),
    String(&'a str),
}

/// يحلّل طلب `XML-RPC` بقارئ رموز صارم ضمن حدّ حجم محدد، ويرفض `<!DOCTYPE`/`<!ENTITY`
/// والتعليقات وأي تداخل غير قياسي، بينما يسمح بالنصوص العادية مثل `"system ready"` داخل `<string>`.
pub fn parse_xmlrpc_bounded(xml: &str, max_bytes: usize) -> Result<XmlRpcCall, RpcMqttError> {
    if xml.len() > max_bytes {
        return Err(RpcMqttError::XmlTooLarge { max_bytes });
    }
    // Pass 1: validate full structure, value types, closing tags, and trailing tokens with zero allocs.
    let (method_name_slice, param_count) = walk_xmlrpc(xml, |_| {})?;
    let mut params = Vec::with_capacity(param_count);
    if param_count > 0 {
        // Pass 2: materialize owned params only after Pass 1 succeeds.
        let _ = walk_xmlrpc(xml, |val| {
            params.push(match val {
                ParsedValue::Int(n) => XmlRpcValue::Int(n),
                ParsedValue::Bool(b) => XmlRpcValue::Bool(b),
                ParsedValue::String(s) => XmlRpcValue::String(unescape_xml_entities(s)),
            });
        })?;
    }
    Ok(XmlRpcCall {
        method_name: method_name_slice.to_string(),
        params,
    })
}

fn walk_xmlrpc<'a>(
    xml: &'a str,
    mut on_param: impl FnMut(ParsedValue<'a>),
) -> Result<(&'a str, usize), RpcMqttError> {
    let mut lexer = XmlLexer::new(xml);
    lexer.expect_start("methodCall")?;
    lexer.expect_start("methodName")?;
    let method_name = lexer.read_text_until_end("methodName")?.trim();
    if method_name.is_empty() {
        return Err(RpcMqttError::MalformedXmlRpc {
            detail: "empty <methodName>",
        });
    }
    let mut param_count = 0usize;
    match lexer.next_non_ws_lexeme()? {
        Some(XmlLexeme::EndTag("methodCall")) => {}
        Some(XmlLexeme::StartTag("params")) => {
            loop {
                match lexer.next_non_ws_lexeme()? {
                    Some(XmlLexeme::EndTag("params")) => break,
                    Some(XmlLexeme::StartTag("param")) => {
                        lexer.expect_start("value")?;
                        on_param(parse_xmlrpc_value_borrowed(&mut lexer)?);
                        param_count += 1;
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
    if lexer.next_non_ws_lexeme()?.is_some() {
        return Err(RpcMqttError::MalformedXmlRpc {
            detail: "trailing tokens after </methodCall>",
        });
    }
    Ok((method_name, param_count))
}

fn parse_xmlrpc_value_borrowed<'a>(
    lexer: &mut XmlLexer<'a>,
) -> Result<ParsedValue<'a>, RpcMqttError> {
    let Some(XmlLexeme::StartTag(tag)) = lexer.next_non_ws_lexeme()? else {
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
            Ok(ParsedValue::Int(parsed))
        }
        "boolean" => {
            let raw = lexer.read_text_until_end("boolean")?;
            match raw.trim() {
                "1" => Ok(ParsedValue::Bool(true)),
                "0" => Ok(ParsedValue::Bool(false)),
                _ => Err(RpcMqttError::MalformedXmlRpc {
                    detail: "invalid <boolean>",
                }),
            }
        }
        "string" => Ok(ParsedValue::String(lexer.read_text_until_end("string")?)),
        _ => Err(RpcMqttError::MalformedXmlRpc {
            detail: "unsupported value type",
        }),
    }
}

/// يستخرج المحتوى الداخلي بين وسمي `<tag>` و`</tag>` بصفر تخصيص على الكومة
/// مع رفض أي إعلانات `<!` أو تعليقات قبل الوسم المستهدف أو داخله.
pub fn extract_tag_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let mut search = 0usize;
    let start = loop {
        let lt = xml[search..].find('<')? + search;
        let after_lt = &xml[lt + 1..];
        if after_lt.starts_with('!') || after_lt.starts_with('?') {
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
    let inner = &xml[start..end];
    if inner.contains("<!") || inner.contains("<?") {
        return None;
    }
    Some(inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_tag_inner_rejects_processing_instructions() {
        assert_eq!(
            extract_tag_inner(
                "<?xml version=\"1.0\"?><methodName>ping</methodName>",
                "methodName"
            ),
            None
        );
        assert_eq!(
            extract_tag_inner("<methodName>ping<?pi x?></methodName>", "methodName"),
            None
        );
        assert_eq!(
            extract_tag_inner("<methodName>ping</methodName>", "methodName"),
            Some("ping")
        );
    }

    #[test]
    fn parse_xmlrpc_bounded_decodes_standard_entities_in_strings() {
        let xml = "<methodCall><methodName>echo</methodName><params>\
            <param><value><string>&lt;a&gt; &amp; &apos;b&apos; &quot;c&quot; &amp;lt;</string></value></param>\
            </params></methodCall>";
        let call = parse_xmlrpc_bounded(xml, 1024).unwrap();
        assert_eq!(call.method_name, "echo");
        assert_eq!(
            call.params,
            vec![XmlRpcValue::String("<a> & 'b' \"c\" &lt;".to_string())]
        );
    }
}
