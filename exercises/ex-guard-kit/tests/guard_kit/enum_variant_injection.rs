//! اختبارات وحدة لـ `ParsedSource::inject_enum_variant`.

use ex_guard_kit::ParsedSource;

fn test_ignores_block_comments_and_string_literals() {
    let src = r##"
/*
pub enum FetchSite {
    FakeInBlockComment,
}
*/
const DECOY_STR: &str = "pub enum FetchSite { FakeInString }";
const RAW_DECOY: &str = r#"enum FetchSite { FakeInRawString }"#;

pub enum FetchSite {
    SameOrigin,
    CrossSite,
}
"##;
    let parsed = ParsedSource::parse(src).expect("source parses");
    let injected = parsed
        .inject_enum_variant(src, "FetchSite", "__ExhaustivenessCanary")
        .expect("inject succeeds");

    assert!(injected.contains("FakeInBlockComment"));
    assert!(injected.contains("FakeInString"));
    assert!(injected.contains("FakeInRawString"));

    let reparsed = ParsedSource::parse(&injected).expect("injected source parses");
    assert!(reparsed.enum_has_variants(
        "FetchSite",
        &["SameOrigin", "CrossSite", "__ExhaustivenessCanary"],
    ));
}

fn test_handles_multiline_enum_header_and_crlf() {
    let src = concat!(
        "#[derive(Debug, Clone, Copy)]\r\n",
        "pub enum\r\n",
        "    FetchSite\r\n",
        "{\r\n",
        "    SameOrigin,\r\n",
        "    Unknown,\r\n",
        "}\r\n",
    );
    let parsed = ParsedSource::parse(src).expect("multiline CRLF source parses");
    let injected = parsed
        .inject_enum_variant(src, "FetchSite", "__ExhaustivenessCanary")
        .expect("inject succeeds on multiline CRLF header");

    let reparsed = ParsedSource::parse(&injected).expect("injected CRLF source parses");
    assert!(reparsed.enum_has_variants(
        "FetchSite",
        &["SameOrigin", "Unknown", "__ExhaustivenessCanary"],
    ));
}

fn test_skips_cfg_test_decoy_enum() {
    let test_only = r#"
#[cfg(test)]
enum FetchSite {
    OnlyInTest,
}
"#;
    let parsed_test_only = ParsedSource::parse(test_only).expect("test-only source parses");
    assert!(
        parsed_test_only
            .inject_enum_variant(test_only, "FetchSite", "__ExhaustivenessCanary")
            .is_err(),
        "#[cfg(test)]-only enum must not be accepted as a production enum"
    );

    let test_mod_only = r#"
#[cfg(test)]
mod tests {
    enum FetchSite {
        NestedTestDecoy,
    }
}
"#;
    let parsed_mod_only = ParsedSource::parse(test_mod_only).expect("test-mod-only source parses");
    assert!(
        parsed_mod_only
            .inject_enum_variant(test_mod_only, "FetchSite", "__ExhaustivenessCanary")
            .is_err(),
        "enum inside #[cfg(test)] mod must not be accepted as a production enum"
    );

    let shadowing = r#"
#[cfg(test)]
enum FetchSite {
    TestDecoy,
}

pub enum FetchSite {
    SameOrigin,
    SameSite,
}
"#;
    assert!(
        ParsedSource::parse(shadowing).is_err(),
        "ParsedSource::parse must reject #[cfg(test)] enum shadowing a production enum"
    );
}

fn test_missing_enum_returns_err() {
    let src = r#"
pub enum OtherEnum {
    Alpha,
}
"#;
    let parsed = ParsedSource::parse(src).expect("source parses");
    let err = parsed
        .inject_enum_variant(src, "FetchSite", "__ExhaustivenessCanary")
        .expect_err("missing enum must return Err");
    assert!(err.contains("FetchSite"), "unexpected error: {err}");
}

pub fn run() {
    test_ignores_block_comments_and_string_literals();
    test_handles_multiline_enum_header_and_crlf();
    test_skips_cfg_test_decoy_enum();
    test_missing_enum_returns_err();
}
