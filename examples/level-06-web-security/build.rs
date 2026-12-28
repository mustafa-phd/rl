#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn extract_rust_block(md: &str, required_needles: &[&str], label: &str) -> String {
    let mut in_rust = false;
    let mut current = String::new();
    for line in md.lines() {
        if !in_rust {
            if matches!(line.trim(), "```rust" | "```rust,lib") {
                in_rust = true;
                current.clear();
            }
        } else if line.trim() == "```" {
            in_rust = false;
            if required_needles
                .iter()
                .all(|needle| current.contains(needle))
            {
                return current;
            }
        } else {
            current.push_str(line);
            current.push('\n');
        }
    }
    panic!("build.rs: missing ```rust block for `{label}`");
}

fn write_module(out_dir: &Path, file_name: &str, content: &str) {
    let dest = out_dir.join(file_name);
    fs::write(&dest, content)
        .unwrap_or_else(|e| panic!("build.rs: failed to write {}: {e}", dest.display()));
}

fn read_lesson(lessons_dir: &Path, file_name: &str) -> String {
    let path = lessons_dir.join(file_name);
    println!("cargo:rerun-if-changed={}", path.display());
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("build.rs: failed to read {}: {e}", path.display()))
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-06-web-and-application-security");

    let l02 = read_lesson(&lessons_dir, "02-authorization-idor-and-data-exposure.md");
    let l02_profile = extract_rust_block(
        &l02,
        &["struct UpdateProfileRequest", "async fn update_profile("],
        "l62_update_profile",
    )
    .replace(
        "struct UpdateProfileRequest",
        "pub(crate) struct UpdateProfileRequest",
    )
    .replace(
        "async fn update_profile(",
        "pub(crate) async fn update_profile(",
    );
    write_module(&out_dir, "l62_update_profile.rs", &l02_profile);

    let l02_actor = extract_rust_block(&l02, &["fn extract_actor("], "l62_extract_actor")
        .replace("fn extract_actor(", "pub(crate) fn extract_actor(");
    write_module(&out_dir, "l62_extract_actor.rs", &l02_actor);

    let l03 = read_lesson(&lessons_dir, "03-csrf-clickjacking-cors-and-cswsh.md");
    let l03_raw = extract_rust_block(
        &l03,
        &["const ALLOWED_ORIGIN", "async fn transfer_funds("],
        "l63_transfer_funds",
    );
    let l03_body = l03_raw.split("#[tokio::main]").next().unwrap_or(&l03_raw);
    let l03_transfer = l03_body
        .replace("const ALLOWED_ORIGIN", "pub(crate) const ALLOWED_ORIGIN")
        .replace(
            "async fn transfer_funds(",
            "pub(crate) async fn transfer_funds(",
        );
    write_module(&out_dir, "l63_transfer_funds.rs", &l03_transfer);

    let l04 = read_lesson(&lessons_dir, "04-injection-xss-file-upload-and-parsing.md");
    let l04_sql = extract_rust_block(&l04, &["async fn find_role_by_email("], "l64_find_role")
        .replace(
            "async fn find_role_by_email(",
            "pub(crate) async fn find_role_by_email(",
        );
    write_module(&out_dir, "l64_find_role_by_email.rs", &l04_sql);

    let l04_upload = extract_rust_block(&l04, &["pub fn validate_upload("], "l64_validate_upload");
    write_module(&out_dir, "l64_validate_upload.rs", &l04_upload);

    let l06 = read_lesson(&lessons_dir, "06-infrastructure-dos-and-patch-bypass.md");
    let l06_router = extract_rust_block(
        &l06,
        &["fn hardened_upload_router("],
        "l66_hardened_upload_router",
    )
    .replace(
        "fn hardened_upload_router(",
        "pub(crate) fn hardened_upload_router(",
    );
    write_module(&out_dir, "l66_hardened_upload_router.rs", &l06_router);
}
