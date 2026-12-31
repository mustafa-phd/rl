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

#[test]
fn format_clear_cookie_header_validates_prefix_and_formats_exact_clearing_header() {
    assert_eq!(
        format_clear_cookie_header("__Host-session", CookieSameSite::Lax, false),
        Err(CookieFormatError::InvalidHostPrefix)
    );
    assert_eq!(
        format_clear_cookie_header("__Secure-session", CookieSameSite::Strict, false),
        Err(CookieFormatError::InvalidSecurePrefix)
    );
    assert_eq!(
        format_clear_cookie_header("bad;name", CookieSameSite::Lax, true),
        Err(CookieFormatError::InvalidCookieName)
    );
    assert_eq!(
        format_clear_cookie_header("__Host-session", CookieSameSite::Lax, true).unwrap(),
        "__Host-session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
    );
    assert_eq!(
        format_clear_cookie_header("dev_sid", CookieSameSite::Strict, false).unwrap(),
        "dev_sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
    );
}
