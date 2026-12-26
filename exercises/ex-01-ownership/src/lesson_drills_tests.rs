use super::*;

#[test]
fn lesson_1_1_kilobytes_to_bytes() {
    assert_eq!(kilobytes_to_bytes(0), Some(0));
    assert_eq!(kilobytes_to_bytes(1), Some(1_024));
    assert_eq!(kilobytes_to_bytes(4), Some(4_096));
    assert_eq!(kilobytes_to_bytes(usize::MAX), None);
}

#[test]
fn lesson_1_2_classify_http_status() {
    assert_eq!(classify_http_status(200), "ok");
    assert_eq!(classify_http_status(204), "ok");
    assert_eq!(classify_http_status(404), "client_error");
    assert_eq!(classify_http_status(429), "client_error");
    assert_eq!(classify_http_status(500), "server_error");
    assert_eq!(classify_http_status(503), "server_error");
    assert_eq!(classify_http_status(100), "other");
    assert_eq!(classify_http_status(302), "other");
}

#[test]
fn lesson_1_3_take_and_count_bytes() {
    let original = String::from("AUDIT|auth");
    let ptr_before = original.as_ptr();
    let (returned, len) = take_and_count_bytes(original);
    assert_eq!(len, 10);
    assert_eq!(returned, "AUDIT|auth");
    assert_eq!(returned.as_ptr(), ptr_before);

    let (empty, empty_len) = take_and_count_bytes(String::new());
    assert_eq!(empty_len, 0);
    assert!(empty.is_empty());
}

#[test]
fn lesson_1_4_sum_and_double_in_place() {
    let mut values = [1, -3, 5, 10];
    let total = sum_and_double_in_place(&mut values);
    assert_eq!(values, [2, -6, 10, 20]);
    assert_eq!(total, 26);

    let mut empty: [i32; 0] = [];
    assert_eq!(sum_and_double_in_place(&mut empty), 0);
}
