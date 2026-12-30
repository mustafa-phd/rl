use super::*;

#[test]
fn validate_cookie_name_and_prefix_enforces_case_insensitive_host_and_secure_prefixes() {
    for host_name in ["__Host-sid", "__host-sid", "__HOST-sid"] {
        assert_eq!(
            validate_cookie_name_and_prefix(host_name, false),
            Err(CookieFormatError::InvalidHostPrefix),
            "validate_cookie_name_and_prefix must reject {host_name:?} when secure=false"
        );
        assert_eq!(
            format_set_cookie_header(host_name, "ok_val", CookieSameSite::Lax, false, 600)
                .unwrap_err(),
            CookieFormatError::InvalidHostPrefix,
            "format_set_cookie_header must reject {host_name:?} when secure=false"
        );
        assert_eq!(validate_cookie_name_and_prefix(host_name, true), Ok(()));
        let header =
            format_set_cookie_header(host_name, "ok_val", CookieSameSite::Lax, true, 600).unwrap();
        assert!(header.as_str().starts_with(&format!("{host_name}=ok_val;")));
        assert!(header.as_str().contains("; Secure"));
    }

    for secure_name in ["__Secure-sid", "__secure-sid", "__SECURE-sid"] {
        assert_eq!(
            validate_cookie_name_and_prefix(secure_name, false),
            Err(CookieFormatError::InvalidSecurePrefix),
            "validate_cookie_name_and_prefix must reject {secure_name:?} when secure=false"
        );
        assert_eq!(
            format_set_cookie_header(secure_name, "ok_val", CookieSameSite::Strict, false, 600)
                .unwrap_err(),
            CookieFormatError::InvalidSecurePrefix,
            "format_set_cookie_header must reject {secure_name:?} when secure=false"
        );
        assert_eq!(validate_cookie_name_and_prefix(secure_name, true), Ok(()));
        let header =
            format_set_cookie_header(secure_name, "ok_val", CookieSameSite::Strict, true, 600)
                .unwrap();
        assert!(
            header
                .as_str()
                .starts_with(&format!("{secure_name}=ok_val;"))
        );
        assert!(header.as_str().contains("; Secure"));
    }

    // Non-prefixed cookie names remain allowed with secure=false.
    assert_eq!(validate_cookie_name_and_prefix("dev_sid", false), Ok(()));
}
