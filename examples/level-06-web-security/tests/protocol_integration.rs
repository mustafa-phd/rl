#![cfg(test)]
#![forbid(unsafe_code)]

use level_06_web_security::protocol::*;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use std::str::FromStr;
use std::thread;

#[path = "protocol_integration/cache_key.rs"]
mod cache_key;
#[path = "protocol_integration/concurrency_and_webhook.rs"]
mod concurrency_and_webhook;
#[path = "protocol_integration/graphql.rs"]
mod graphql;
#[path = "protocol_integration/smuggling_h2.rs"]
mod smuggling_h2;
#[path = "protocol_integration/smuggling_http1_and_chunked.rs"]
mod smuggling_http1_and_chunked;
#[path = "protocol_integration/ssrf_and_redirect.rs"]
mod ssrf_and_redirect;
