#![forbid(unsafe_code)]
#![cfg(test)]

//! Allocation-budget integration tests for `mini-cms-core` using `rl-alloc-counter`.
//!
//! Guards zero-heap-allocation invariants for:
//! - `CspNonce::from_array` and `CspNonce::from_bytes` (valid & rejection paths)
//! - `CspHeader::from_nonce`
//! - `ClientSourceIp::new`, `check_rate_limit`, and `check_public_rate_limit`
//! - `EditScope` projection via `CanEditPost::project` / `PolicyActor::edit_scope`

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use mini_cms_core::csp::{CSP_HEADER_LEN, CSP_NONCE_LEN, CspHeader, CspNonce, CspNonceError};
use mini_cms_core::error::CmsError;
use mini_cms_core::extractors::{
    CanEditPost, Capability, ClientSourceIp, EditScope, PolicyActor, RateLimitSink,
};

rl_alloc_counter::allocation_budget_suite! {
    runner mini_cms_core_alloc_budgets {
        assert_csp_nonce_and_header_zero_allocs,
        assert_client_source_ip_zero_allocs,
        assert_edit_scope_projection_zero_allocs,
    }
}

struct StackRateLimitSink;

impl RateLimitSink for StackRateLimitSink {
    fn check_parts(&self, parts: &[&[u8]]) -> Result<(), CmsError> {
        let total_bytes: usize = parts.iter().map(|part| part.len()).sum();
        if black_box(total_bytes) == 0 {
            return Err(CmsError::RateLimited);
        }
        Ok(())
    }
}

struct TestActor {
    user_id: Arc<str>,
    is_editor: bool,
    is_viewer: bool,
}

impl PolicyActor for TestActor {
    fn can_create_post(&self) -> bool {
        !self.is_viewer
    }

    fn can_publish_post(&self) -> bool {
        self.is_editor
    }

    fn can_upload_media(&self) -> bool {
        !self.is_viewer
    }

    fn can_read_audit_logs(&self) -> bool {
        false
    }

    fn edit_scope(&self) -> Option<EditScope> {
        if self.is_viewer {
            None
        } else if self.is_editor {
            Some(EditScope::Any)
        } else {
            Some(EditScope::OwnOnly {
                author_id: Arc::clone(&self.user_id),
            })
        }
    }
}

fn assert_csp_nonce_and_header_zero_allocs() {
    let valid_bytes = *b"AZaz09-_0123456789abcd";
    let bad_bytes = *b"' unsafe-inline;evil12";

    ALLOC.assert_zero_allocs(
        "CspNonce::from_array/from_bytes & CspHeader::from_nonce",
        || {
            let nonce_arr = CspNonce::from_array(black_box(valid_bytes)).expect("valid nonce");
            let nonce_slice = CspNonce::from_bytes(black_box(&valid_bytes)).expect("valid slice");
            assert_eq!(nonce_arr, nonce_slice);
            assert_eq!(nonce_arr.as_str().len(), CSP_NONCE_LEN);

            let header = CspHeader::from_nonce(&nonce_arr);
            assert_eq!(black_box(header.as_bytes()).len(), CSP_HEADER_LEN);
            assert!(header.as_str().contains(nonce_arr.as_str()));

            assert_eq!(
                CspNonce::from_array(black_box(bad_bytes)),
                Err(CspNonceError::InvalidByte {
                    index: 0,
                    byte: b'\'',
                })
            );
            assert_eq!(
                CspNonce::from_bytes(black_box(b"short")),
                Err(CspNonceError::LengthMismatch {
                    expected: CSP_NONCE_LEN,
                    actual: 5,
                })
            );
        },
    );
}

fn assert_client_source_ip_zero_allocs() {
    let sink = StackRateLimitSink;
    let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
    let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001));

    ALLOC.assert_zero_allocs("ClientSourceIp normalization and rate-limit checks", || {
        let src_v4 = ClientSourceIp::new(Some(black_box(v4)));
        let src_v6 = ClientSourceIp::new(Some(black_box(v6)));
        let src_mapped = ClientSourceIp::new(Some(black_box(mapped)));
        let src_none = ClientSourceIp::new(None);

        assert_eq!(src_mapped.ip(), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(src_v4.check_public_rate_limit(&sink, "posts").is_ok());
        assert!(src_v6.check_rate_limit(&sink, "auth", "login").is_ok());
        assert!(src_mapped.check_public_rate_limit(&sink, "media").is_ok());
        assert!(src_none.check_public_rate_limit(&sink, "posts").is_ok());
    });
}

fn assert_edit_scope_projection_zero_allocs() {
    let author = TestActor {
        user_id: Arc::from("usr_0123456789abcdef0123456789abcdef"),
        is_editor: false,
        is_viewer: false,
    };
    let editor = TestActor {
        user_id: Arc::from("usr_editor"),
        is_editor: true,
        is_viewer: false,
    };
    let viewer = TestActor {
        user_id: Arc::from("usr_viewer"),
        is_editor: false,
        is_viewer: true,
    };

    ALLOC.assert_zero_allocs("CanEditPost::project and EditScope::OwnOnly", || {
        let own = CanEditPost::project(black_box(&author)).expect("author can edit own");
        assert_eq!(
            own.required_author_id(),
            Some("usr_0123456789abcdef0123456789abcdef")
        );

        let any = CanEditPost::project(black_box(&editor)).expect("editor can edit any");
        assert_eq!(any, EditScope::Any);
        assert_eq!(any.required_author_id(), None);

        assert_eq!(CanEditPost::project(black_box(&viewer)), None);
    });
}
