use super::*;

#[test]
fn inline_label_handles_exact_qualified_joined_lowercase_and_utf8_truncation() {
    let exact = InlineLabel::from("FragA");
    assert_eq!(exact.as_str(), "FragA");
    assert!(!exact.is_truncated());
    assert_eq!(exact, "FragA");
    assert_eq!(exact.to_string(), "FragA");

    let lower = InlineLabel::from_ascii_lowercase_trunc("Grpc-Message");
    assert_eq!(lower, "grpc-message");
    assert!(!lower.is_truncated());

    let qualified = InlineLabel::from_qualified("User", '.', "ssn");
    assert_eq!(qualified, InlineLabel::from("User.ssn"));
    assert!(!qualified.is_truncated());
    assert_eq!(qualified.to_string(), "User.ssn");

    let joined = InlineLabel::from_joined(&["api-a", "api-b"], ",");
    assert_eq!(joined, "api-a,api-b");
    assert!(!joined.is_truncated());

    let empty_joined = InlineLabel::from_joined(&[] as &[&str], ", ");
    assert_eq!(empty_joined, "");
    assert!(!empty_joined.is_truncated());

    let long_utf8 = "مقطع_".repeat(20);
    let trunc = InlineLabel::from_str_trunc(&long_utf8);
    assert!(trunc.is_truncated());
    assert!(trunc.as_str().len() <= INLINE_LABEL_CAP);
    assert!(trunc.to_string().ends_with("..."));

    let long_qualified = InlineLabel::from_qualified(&"A".repeat(36), '.', &"B".repeat(20));
    assert!(long_qualified.is_truncated());
    assert_eq!(long_qualified.as_str().len(), INLINE_LABEL_CAP);
    assert!(long_qualified.as_str().starts_with(&"A".repeat(36)));
    assert!(long_qualified.as_str().contains('.'));
}

#[test]
fn inline_label_debug_escapes_special_control_and_bidi_chars_when_truncated() {
    let prefix = "a\"b\\c\nd\re\tf\0g\x1bh'i\u{202E}j\u{200E}k\u{200F}l\u{061C}m\u{2066}n";
    assert!(prefix.len() <= INLINE_LABEL_CAP);

    let untrunc = InlineLabel::from_str_trunc(prefix);
    assert!(!untrunc.is_truncated());
    let untrunc_dbg = format!("{untrunc:?}");
    assert_eq!(untrunc_dbg, format!("{prefix:?}"));

    let long = format!("{prefix}{}", "Z".repeat(INLINE_LABEL_CAP));
    let trunc = InlineLabel::from_str_trunc(&long);
    assert!(trunc.is_truncated());
    let trunc_dbg = format!("{trunc:?}");

    // يجب أن يتطابق التهريب تمامًا مع fmt::Debug لـ &str مع إضافة `...` قبل علامة الاقتباس الختامية
    let expected_inner = format!("{:?}", trunc.as_str());
    let expected_trunc_dbg = format!("{}...\"", &expected_inner[..expected_inner.len() - 1]);
    assert_eq!(trunc_dbg, expected_trunc_dbg);

    // التحقق الصريح من بقاء المخرجات على سطر واحد وخلوها من محارف التحكّم وBidi الخام
    assert!(trunc_dbg.starts_with('"') && trunc_dbg.ends_with("...\""));
    assert!(!trunc_dbg.contains('\n'));
    assert!(!trunc_dbg.contains('\r'));
    assert!(!trunc_dbg.contains('\0'));
    assert!(!trunc_dbg.contains('\x1b'));
    assert!(!trunc_dbg.contains('\u{202E}'));
    assert!(!trunc_dbg.contains('\u{200E}'));
    assert!(!trunc_dbg.contains('\u{200F}'));
    assert!(!trunc_dbg.contains('\u{061C}'));
    assert!(!trunc_dbg.contains('\u{2066}'));
    assert!(trunc_dbg.contains(r#"\""#));
    assert!(trunc_dbg.contains(r#"\\"#));
    assert!(trunc_dbg.contains(r#"\n"#));
    assert!(trunc_dbg.contains(r#"\r"#));
    assert!(trunc_dbg.contains(r#"\u{202e}"#));
    assert!(trunc_dbg.contains(r#"\u{200e}"#));
    assert!(trunc_dbg.contains(r#"\u{200f}"#));
    assert!(trunc_dbg.contains(r#"\u{61c}"#));
    assert!(trunc_dbg.contains(r#"\u{2066}"#));
}
