use super::*;

#[test]
fn escape_html_neutralizes_all_five_critical_characters() {
    let payload = r#"<script>alert("xss" & 'pwnd')</script>"#;
    let escaped = escape_html(payload);
    assert_eq!(
        escaped,
        "&lt;script&gt;alert(&quot;xss&quot; &amp; &#x27;pwnd&#x27;)&lt;/script&gt;"
    );
    assert!(!escaped.contains('<'));
    assert!(!escaped.contains('>'));
    assert!(!escaped.contains('"'));
    assert!(!escaped.contains('\''));
}

#[test]
fn user_card_template_auto_escapes_text_and_attribute_breakout_payloads() {
    let card = UserCardTemplate {
        display_name: "Alice <img src=x onerror=alert(1)>",
        email: "alice\" onmouseover=\"alert(1)@example.com",
        bio: "Rust & 'Web' security",
    };

    let html = card.render_html();
    assert!(!html.contains("<img"));
    assert!(!html.contains("\" onmouseover=\""));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(html.contains("&quot; onmouseover=&quot;"));
    assert!(html.contains("Rust &amp; &#x27;Web&#x27; security"));

    let response = card.into_response();
    assert_eq!(response.0, html);
}
