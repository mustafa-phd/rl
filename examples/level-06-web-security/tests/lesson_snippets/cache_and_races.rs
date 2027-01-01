use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use level_06_web_security::protocol::{CacheKeyPolicy, CacheKeyRequest, canonicalize_cache_key};

use super::*;

const L65B_ORDER_FLOW_RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l65b_order_flow_raw.rs"));
const L65B_ATOMIC_DEBIT_SRC: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l65b_try_atomic_debit.rs"));
const L65B_CHECKOUT_SRC: &str = include_str!(concat!(env!("OUT_DIR"), "/l65b_checkout.rs"));
const L65B_CHECKOUT_RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l65b_checkout_raw.rs"));

#[test]
fn l65b_cache_poisoning_query_and_csv_invariants() {
    l65b_canonicalize_query_full::run();
    let enc =
        l65b_canonicalize_query_full::canonicalize_query_full("/d", Some("a=1%26b%3D2"), &["a"])
            .unwrap();
    let split =
        l65b_canonicalize_query_full::canonicalize_query_full("/d", Some("a=1&b=2"), &["a", "b"])
            .unwrap();
    assert_eq!(enc, "/d?a=1%26b%3D2");
    assert_ne!(enc, split);
    assert_eq!(
        l65b_canonicalize_query_full::canonicalize_query_full("/d", Some("utm=1"), &["a"]).unwrap(),
        "/d"
    );
    assert_eq!(
        l65b_canonicalize_query_full::canonicalize_query_full("/d", None, &["a"]).unwrap(),
        "/d"
    );
    assert!(
        l65b_canonicalize_query_full::canonicalize_query_full("/d", Some("a=1&a=2"), &["a"])
            .is_err()
    );
    assert!(
        l65b_canonicalize_query_full::canonicalize_query_full(
            "/d",
            Some("lang=a%2520b"),
            &["lang"]
        )
        .is_err()
    );
    assert_eq!(
        l65b_canonicalize_query_full::canonicalize_query_full(
            "/docs",
            Some("lang=ar%26page%3d2"),
            &["lang"]
        ),
        Ok("/docs?lang=ar%26page%3D2".into())
    );
    let raw_ar = l65b_canonicalize_query_full::canonicalize_query_full(
        "/search",
        Some("q=أمن Rust&utm=1"),
        &["q"],
    )
    .unwrap();
    let pct_ar = l65b_canonicalize_query_full::canonicalize_query_full(
        "/search",
        Some("q=%D8%A3%D9%85%D9%86%20Rust"),
        &["q"],
    )
    .unwrap();
    assert_eq!(raw_ar, "/search?q=أمن%20Rust");
    assert_eq!(pct_ar, "/search?q=أمن%20Rust");

    l65b_check_cache_deception::run();
    let protected = ["/account", "/admin"];
    for attack in [
        "/account/x%2ecss",
        "/account/%2e%2e/admin",
        "/account/%2e%2e/admin.css",
        "/account/%252e%252e/x.css",
    ] {
        assert!(l65b_check_cache_deception::check_cache_deception(attack, &protected).is_err());
    }
    assert_eq!(
        l65b_check_cache_deception::check_cache_deception("/accountant/logo.css", &protected),
        Ok("/accountant/logo.css".into())
    );

    let pol = CacheKeyPolicy::untrusted_edge(&["lang"], &["/account"]);
    for bad_path in [
        "/docs/%2e%2e/secret",
        "/docs/%252e%252e/secret",
        "/account/profile.css",
    ] {
        let req = CacheKeyRequest {
            method: "GET",
            scheme: "https",
            canonical_host: "app.example",
            path: bad_path,
            query: None,
            body_len: 0,
            headers: &[],
        };
        assert!(canonicalize_cache_key(&req, &pol).is_err());
    }

    l65b_check_cache_entry::run();
    assert!(
        l65b_check_cache_entry::check_cache_entry("HEAD", 0, &[("Accept", "application/json")])
            .is_ok()
    );
    assert!(l65b_check_cache_entry::check_cache_entry("POST", 0, &[]).is_err());
    assert!(l65b_check_cache_entry::check_cache_entry("GET", 1, &[]).is_err());
    assert!(
        l65b_check_cache_entry::check_cache_entry("GET", 0, &[("X-Original-URL", "/admin")])
            .is_err()
    );

    l65b_split_quoted_csv::run();
    assert!(l65b_split_quoted_csv::split_quoted_csv("no-store, ").is_err());
    assert!(l65b_split_quoted_csv::split_quoted_csv("no-store, café").is_err());
    assert_eq!(
        l65b_split_quoted_csv::split_quoted_csv(r#"no-cache="X-Foo, no-store", private"#).unwrap(),
        vec![r#"no-cache="X-Foo, no-store""#, "private"]
    );
}

#[test]
fn l65b_atomic_debit_order_flow_and_checkout_invariants() {
    assert!(L65B_ATOMIC_DEBIT_SRC.contains("compare_exchange_weak("));
    l65b_try_atomic_debit::run();
    let shared = Arc::new(AtomicU64::new(100));
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (b, bar) = (Arc::clone(&shared), Arc::clone(&barrier));
            thread::spawn(move || {
                bar.wait();
                l65b_try_atomic_debit::try_atomic_debit(&b, 30)
            })
        })
        .collect();
    let (mut ok, mut err) = (0usize, 0usize);
    for h in handles {
        if h.join().unwrap().is_ok() {
            ok += 1;
        } else {
            err += 1;
        }
    }
    assert_eq!((ok, err, shared.load(Ordering::Acquire)), (3, 5, 10));

    l65b_order_flow::run();
    let s = l65b_order_flow::order_flow::PendingOrder::new(42, 2500)
        .pay("r1")
        .unwrap()
        .ship();
    assert_eq!(s.summary(), (42, "r1"));
    assert!(
        l65b_order_flow::order_flow::PendingOrder::new(42, 0)
            .pay("r1")
            .is_none()
    );
    assert!(
        l65b_order_flow::order_flow::PendingOrder::new(42, 2500)
            .pay("   ")
            .is_none()
    );
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l65b_forge_paid_order",
        L65B_ORDER_FLOW_RAW,
        r#"let _forged = order_flow::PaidOrder { order_id: 1, receipt_id: "FORGED".into() };"#,
        None,
    );
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l65b_forge_shipped_order",
        L65B_ORDER_FLOW_RAW,
        r#"let _forged = order_flow::ShippedOrder { order_id: 1, receipt_id: "FORGED".into() };"#,
        None,
    );

    l65b_compute_subtotal_cents::run();
    assert_eq!(
        l65b_compute_subtotal_cents::compute_subtotal_cents(
            u64::MAX,
            NonZeroU32::new(2).unwrap(),
            l65b_compute_subtotal_cents::Currency::Usd,
            l65b_compute_subtotal_cents::Currency::Usd,
        ),
        Err(l65b_compute_subtotal_cents::LineError::PriceOverflow)
    );

    assert!(L65B_CHECKOUT_SRC.contains("u128::from"));
    assert!(L65B_CHECKOUT_SRC.contains("checked_sub"));
    l65b_checkout::run();
    let mut big = l65b_checkout::billing::Checkout::new(u64::MAX);
    assert!(
        big.apply_discount(l65b_checkout::billing::AppliedDiscount::Percent(51))
            .is_err()
    );
    assert!(
        big.apply_discount(l65b_checkout::billing::AppliedDiscount::Percent(50))
            .is_ok()
    );
    assert!(
        big.apply_discount(l65b_checkout::billing::AppliedDiscount::Percent(10))
            .is_err()
    );
    let expected = u64::MAX - ((u128::from(u64::MAX) * 50) / 100) as u64;
    assert_eq!(big.payable_cents(), expected);

    let mut loyalty = l65b_checkout::billing::Checkout::new(10_000);
    assert_eq!(
        loyalty.apply_discount(l65b_checkout::billing::AppliedDiscount::LoyaltyCents(
            10_000
        )),
        Err(l65b_checkout::billing::DiscountError::DiscountCapExceeded)
    );
    assert_eq!(
        loyalty.apply_discount(l65b_checkout::billing::AppliedDiscount::LoyaltyCents(5_001)),
        Err(l65b_checkout::billing::DiscountError::DiscountCapExceeded)
    );
    assert_eq!(
        loyalty.apply_discount(l65b_checkout::billing::AppliedDiscount::LoyaltyCents(5_000)),
        Ok(())
    );
    assert_eq!(loyalty.payable_cents(), 5_000);
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l65b_forge_checkout",
        L65B_CHECKOUT_RAW,
        r#"let _forged = billing::Checkout { subtotal_cents: 10_000, discount: Some(billing::AppliedDiscount::Percent(99)) };"#,
        Some("E0451"),
    );

    l65b_coupon_ledger::run();
    let mut l = l65b_coupon_ledger::CouponLedger::new(1);
    assert!(l.redeem("").is_err());
    assert!(l.redeem("   ").is_err());
    assert_eq!(l.redeem("k1"), Ok(0));
    assert!(l.redeem("k1").is_err());
}
