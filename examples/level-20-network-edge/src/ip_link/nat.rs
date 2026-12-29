//! محرّك ترجمة العناوين `NAT`/`PAT`/`CGNAT` (`RFC 6598` / `RFC 4787`) ببحث `O(1)` وإخلاء كسول.

use super::{IpLinkError, Ipv4Class, classify_ipv4};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::net::Ipv4Addr;
use ttl_store::MonotonicWatermark;

/// بروتوكول طبقة النقل لخماسية التدفق (`5-Tuple`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TransportProto {
    Tcp,
    Udp,
}

/// خماسية تدفّق `IPv4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FiveTuple {
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub proto: TransportProto,
}

/// نمط ترجمة العناوين: `PAT` القياسي أو `CGNAT` على نطاق `RFC 6598` (`100.64.0.0/10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatMode {
    Pat,
    CgnatRfc6598,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct InternalEndpoint {
    ip: Ipv4Addr,
    port: u16,
    proto: TransportProto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NatBinding {
    internal: InternalEndpoint,
    external_port: u16,
    expires_at: u64,
    generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ExpiryItem {
    expires_at: u64,
    generation: u64,
    internal: InternalEndpoint,
}

#[derive(Debug)]
struct PortPool {
    next_fresh: Option<u16>,
    end: u16,
    recycled: VecDeque<u16>,
}

impl PortPool {
    fn allocate(&mut self) -> Result<u16, IpLinkError> {
        if let Some(port) = self.recycled.pop_front() {
            return Ok(port);
        }
        let port = self.next_fresh.ok_or(IpLinkError::PortExhausted)?;
        self.next_fresh = (port < self.end).then(|| port + 1);
        Ok(port)
    }
}

/// محرّك ترجمة `NAT`/`PAT`/`CGNAT` بتعيين مستقل عن الوجهة (`RFC 4787`/`RFC 7857`)
/// مع بحث `O(1)` في المسارين الصادر والوارد وإخلاء كسول عبر كومة انتهاء صغرى.
#[derive(Debug)]
pub struct NatTable {
    public_ip: Ipv4Addr,
    mode: NatMode,
    idle_ttl_secs: u64,
    ports: [PortPool; 2],
    next_generation: u64,
    clock: MonotonicWatermark,
    by_internal: HashMap<InternalEndpoint, NatBinding>,
    by_external: HashMap<(TransportProto, u16), NatBinding>,
    expiry_heap: BinaryHeap<Reverse<ExpiryItem>>,
}

impl NatTable {
    pub fn new(
        public_ip: Ipv4Addr,
        mode: NatMode,
        port_start: u16,
        port_end: u16,
        idle_ttl_secs: u64,
    ) -> Result<Self, IpLinkError> {
        if port_start == 0 || port_start > port_end {
            return Err(IpLinkError::InvalidPortRange {
                start: port_start,
                end: port_end,
            });
        }
        Ok(Self {
            public_ip,
            mode,
            idle_ttl_secs,
            ports: std::array::from_fn(|_| PortPool {
                next_fresh: Some(port_start),
                end: port_end,
                recycled: VecDeque::new(),
            }),
            next_generation: 0,
            clock: MonotonicWatermark::new(),
            by_internal: HashMap::new(),
            by_external: HashMap::new(),
            expiry_heap: BinaryHeap::new(),
        })
    }

    /// يترجم حزمة صادرة إلى العنوان العام مع إعادة استخدام نفس المنفذ الخارجي لنفس النقطة الداخلية (EIM).
    pub fn translate_outbound(
        &mut self,
        tuple: FiveTuple,
        now_secs: u64,
    ) -> Result<FiveTuple, IpLinkError> {
        if self.mode == NatMode::CgnatRfc6598
            && classify_ipv4(tuple.src_ip) != Ipv4Class::CgnatRfc6598
        {
            return Err(IpLinkError::DisallowedCgnatSource { ip: tuple.src_ip });
        }
        let now = self.clock.observe(now_secs);
        self.evict_expired(now);
        let key = InternalEndpoint {
            ip: tuple.src_ip,
            port: tuple.src_port,
            proto: tuple.proto,
        };
        let expires_at = now.saturating_add(self.idle_ttl_secs);

        let external_port = if let Some(binding) = self.by_internal.get_mut(&key) {
            if binding.expires_at == expires_at {
                return Ok(FiveTuple {
                    src_ip: self.public_ip,
                    src_port: binding.external_port,
                    ..tuple
                });
            }
            self.next_generation = self.next_generation.wrapping_add(1);
            binding.expires_at = expires_at;
            binding.generation = self.next_generation;
            let updated = *binding;
            self.by_external
                .insert((tuple.proto, updated.external_port), updated);
            updated.external_port
        } else {
            let port = self.ports[tuple.proto as usize].allocate()?;
            self.next_generation = self.next_generation.wrapping_add(1);
            let binding = NatBinding {
                internal: key,
                external_port: port,
                expires_at,
                generation: self.next_generation,
            };
            self.by_internal.insert(key, binding);
            self.by_external.insert((tuple.proto, port), binding);
            port
        };
        self.expiry_heap.push(Reverse(ExpiryItem {
            expires_at,
            generation: self.next_generation,
            internal: key,
        }));
        self.compact_expiry_heap();
        Ok(FiveTuple {
            src_ip: self.public_ip,
            src_port: external_port,
            ..tuple
        })
    }

    /// يترجم حزمة عائدة إلى العنوان الداخلي الأصلي ببحث `O(1)` واحد دون فحص جدولين.
    pub fn translate_inbound(&self, tuple: FiveTuple, now_secs: u64) -> Option<FiveTuple> {
        (tuple.dst_ip == self.public_ip).then_some(())?;
        let binding = self.by_external.get(&(tuple.proto, tuple.dst_port))?;
        let effective_now = self.clock.current().map_or(now_secs, |wm| wm.max(now_secs));
        (effective_now < binding.expires_at).then_some(FiveTuple {
            dst_ip: binding.internal.ip,
            dst_port: binding.internal.port,
            ..tuple
        })
    }

    fn evict_expired(&mut self, now_secs: u64) {
        while let Some(&Reverse(top)) = self.expiry_heap.peek() {
            if top.expires_at > now_secs {
                break;
            }
            let _ = self.expiry_heap.pop();
            if let Some(current) = self.by_internal.get(&top.internal).copied()
                && current.generation == top.generation
                && current.expires_at <= now_secs
            {
                self.by_internal.remove(&top.internal);
                self.by_external
                    .remove(&(current.internal.proto, current.external_port));
                self.ports[current.internal.proto as usize]
                    .recycled
                    .push_back(current.external_port);
            }
        }
    }

    fn compact_expiry_heap(&mut self) {
        let bound = self.by_internal.len().max(1).saturating_mul(4);
        if self.expiry_heap.len() > bound {
            self.expiry_heap.retain(|Reverse(item)| {
                self.by_internal
                    .get(&item.internal)
                    .is_some_and(|binding| binding.generation == item.generation)
            });
        }
    }
}

pub(crate) mod xmlrpc {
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
                if let XmlLexeme::Text(t) = tok
                    && t.trim().is_empty()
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
                    ParsedValue::String(s) => XmlRpcValue::String(s.to_string()),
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
                let parsed =
                    raw.trim()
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_table_skips_same_second_pushes_and_bounds_expiry_heap() {
        let mut nat = NatTable::new(
            Ipv4Addr::new(198, 51, 100, 1),
            NatMode::Pat,
            10_000,
            10_100,
            60,
        )
        .expect("valid nat table");
        let flow = FiveTuple {
            src_ip: Ipv4Addr::new(10, 0, 0, 2),
            src_port: 40_000,
            dst_ip: Ipv4Addr::new(93, 184, 216, 34),
            dst_port: 443,
            proto: TransportProto::Tcp,
        };

        let first = nat.translate_outbound(flow, 1_000).expect("first packet");
        assert_eq!(nat.expiry_heap.len(), 1);
        for _ in 0..1_000 {
            let out = nat.translate_outbound(flow, 1_000).expect("same second");
            assert_eq!(out.src_port, first.src_port);
        }
        assert_eq!(nat.expiry_heap.len(), 1);
        for t in 1_001..=101_000u64 {
            let out = nat.translate_outbound(flow, t).expect("advancing time");
            assert_eq!(out.src_port, first.src_port);
            assert!(nat.expiry_heap.len() <= nat.by_internal.len().max(1) * 4);
        }
        assert_eq!(nat.by_internal.len(), 1);
        assert!(nat.expiry_heap.len() <= 4);
    }
}
