//! سكربت بناء (`build.rs`) لتمرين الدرس 3.1:
//! يُصدر متغيرات بيئة وقت الترجمة عبر تعليمات `cargo::rustc-env` ويُقيّد إعادة التشغيل
//! عبر `cargo::rerun-if-changed` دون أي آثار جانبية خارجية.

#![forbid(unsafe_code)]

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-env=EX03_SCHEMA_VERSION=3.1.0");

    let profile = std::env::var("PROFILE").unwrap_or_else(|_| String::from("unknown"));
    println!("cargo::rustc-env=EX03_BUILD_PROFILE={profile}");

    let target = std::env::var("TARGET").unwrap_or_else(|_| String::from("unknown"));
    println!("cargo::rustc-env=EX03_BUILD_TARGET={target}");
}
