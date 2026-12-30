#![forbid(unsafe_code)]

//! اختبارات سلوكية مترجمة لمقتطفات دروس المستوى 1 المستخرجة حيًّا عبر `rl-snippet-harness`.

use level_01_basics::{longest_slice, safe_join_segment, safe_utf8_prefix, take_field};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[test]
fn l11_extracted_constants_and_tuples_compute_total_timeout() {
    let (service, retries, total) = l11_constants_and_tuples::run();
    assert_eq!(service, "edge-gw");
    assert_eq!(retries, 3);
    assert_eq!(total, 4_500);
}

#[test]
fn l12_extracted_first_multiple_of_7_handles_normal_and_max_boundary() {
    l12_first_multiple_of_7::run();
    assert_eq!(
        [
            l12_first_multiple_of_7::first_multiple_of_7(22).1,
            l12_first_multiple_of_7::first_multiple_of_7(30).1,
            l12_first_multiple_of_7::first_multiple_of_7(41).1,
        ],
        [28, 35, 42]
    );
    assert_eq!(l12_first_multiple_of_7::first_multiple_of_7(0), (true, 0));
    assert_eq!(
        l12_first_multiple_of_7::first_multiple_of_7(u32::MAX),
        (false, 0)
    );
}

#[test]
fn l13_extracted_append_tag_transfers_and_returns_owned_string() {
    l13_append_tag::run();
    assert_eq!(
        l13_append_tag::append_tag(String::from("service")),
        "service-v1"
    );
    assert_eq!(
        l13_append_tag::append_tag(String::from("worker")),
        "worker-v1"
    );
}

#[test]
fn l14_extracted_trim_bearer_returns_borrowed_subslice_without_allocating() {
    l14_trim_bearer::run();
    assert_eq!(l14_trim_bearer::trim_bearer("Bearer token123"), "token123");
    assert_eq!(std::mem::size_of::<&str>(), 2 * std::mem::size_of::<&u8>());
    assert_eq!(l14_trim_bearer::trim_bearer("raw-token"), "raw-token");
}

#[test]
fn l15_extracted_take_word_advances_slice_cursor_with_explicit_lifetime() {
    l15_take_word::run();
    let mut rest = "GET /health HTTP/1.1";
    assert_eq!(l15_take_word::take_word(&mut rest), "GET");
    assert_eq!(l15_take_word::take_word(&mut rest), "/health");
    assert_eq!(rest, "HTTP/1.1");

    let mut s = "  solo";
    assert_eq!(l15_take_word::take_word(&mut s), "solo");
    assert_eq!(s, "");
}

#[test]
fn l16_extracted_safe_path_rejects_parent_dir_traversal_and_joins_normal_paths() {
    l16_safe_path::run();
    let (ok_good, good_path) = l16_safe_path::safe_path(
        std::path::Path::new("/srv"),
        std::path::Path::new("app.txt"),
    );
    assert!(ok_good);
    assert_eq!(good_path, std::path::PathBuf::from("/srv/app.txt"));

    let (ok_bad, _) = l16_safe_path::safe_path(
        std::path::Path::new("/srv"),
        std::path::Path::new("../etc/passwd"),
    );
    assert!(!ok_bad);

    let (ok_abs, _) = l16_safe_path::safe_path(
        std::path::Path::new("/srv"),
        std::path::Path::new("/etc/hosts"),
    );
    assert!(!ok_abs);
}

#[test]
fn l17_extracted_next_retry_caps_attempts_at_three() {
    l17_next_retry::run();
    let mut retries = 2u8;
    assert_eq!(
        l17_next_retry::next_retry("sync-job", &mut retries),
        (true, 3)
    );
    assert_eq!(
        l17_next_retry::next_retry("sync-job", &mut retries),
        (false, 3)
    );
    assert_eq!(retries, 3);
}

#[test]
fn l18_extracted_pick_longer_lived_coerces_static_str_covariantly() {
    l18_pick_longer_lived::run();
    let local_s = String::from("hi");
    assert_eq!(
        l18_pick_longer_lived::pick_longer_lived("principal-rust", &local_s),
        "principal-rust"
    );
    let longer_local = String::from("much-longer-local-string");
    assert_eq!(
        l18_pick_longer_lived::pick_longer_lived("short", &longer_local),
        "much-longer-local-string"
    );
    assert_eq!(
        l18_pick_longer_lived::pick_longer_lived("short", &longer_local),
        longest_slice("short", &longer_local)
    );
}

#[test]
fn l1_companion_crate_parity_and_expanded_snippets() {
    l11_wrapping_add::run();
    l11_narrowed_cast::run();
    l12_clamp_port::run();
    l13_temp_buf_scope::run();
    l14_first_word::run();
    l14_fat_pointer_size::run();
    l15_packet_header::run();
    l16_split_at_ceil::run();
    l17_check_port::run();
    l18_call_on_local::run();

    // Parity between lesson snippets and `level_01_basics` companion crate APIs.
    let mut lesson_cur = "GET /health HTTP/1.1";
    let mut crate_cur = "GET /health HTTP/1.1";
    assert_eq!(
        l15_take_word::take_word(&mut lesson_cur),
        take_field(&mut crate_cur, ' ')
    );
    let (ok_good, good_path) = l16_safe_path::safe_path(
        std::path::Path::new("/srv"),
        std::path::Path::new("app.txt"),
    );
    assert!(ok_good);
    assert_eq!(
        Some(good_path),
        safe_join_segment(std::path::Path::new("/srv"), "app.txt")
    );
    assert!(safe_join_segment(std::path::Path::new("/srv"), "../etc/passwd").is_none());
    assert_eq!(safe_utf8_prefix("Aع€🦀", 4), "Aع");
}
