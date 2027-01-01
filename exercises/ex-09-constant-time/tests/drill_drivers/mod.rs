//! السائقون ومشغّل التدريب المخصّص للمستوى 9 (`ex-09-constant-time`).

use std::path::Path;
use std::process::Command;

use ex_guard_kit::{DrillSuite, LibDrillSpec};

const DRILL01_DRIVER: &str = r#"
extern crate drill;
use drill::seal_two_records;

fn expected_nonce(static_iv: [u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = static_iv;
    for (dst, src) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
        *dst ^= src;
    }
    nonce
}

fn expected_sealed(static_iv: [u8; 12], seq: u64, plaintext: &[u8]) -> Vec<u8> {
    let nonce = expected_nonce(static_iv, seq);
    let mut out = Vec::with_capacity(12 + plaintext.len());
    out.extend_from_slice(&nonce);
    for (i, &b) in plaintext.iter().enumerate() {
        out.push(b ^ nonce[i % 12]);
    }
    out
}

fn main() {
    let iv1 = [0x24; 12];
    let (c1, c2) = seal_two_records(iv1, b"record-1", b"record-2");
    assert_eq!(c1.len(), 12 + b"record-1".len());
    assert_eq!(c2.len(), 12 + b"record-2".len());
    assert_eq!(&c1[..12], &expected_nonce(iv1, 0), "يجب أن يطابق Nonce الأول static_iv ^ 0");
    assert_eq!(&c2[..12], &expected_nonce(iv1, 1), "يجب أن يطابق Nonce الثاني static_iv ^ 1");
    assert_ne!(&c1[..12], &c2[..12], "يجب أن يختلف Nonce لكل رسالة");
    assert_eq!(c1, expected_sealed(iv1, 0, b"record-1"));
    assert_eq!(c2, expected_sealed(iv1, 1, b"record-2"));

    let iv2 = [0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB];
    let msg = b"same-msg-over-12-bytes";
    let (s1, s2) = seal_two_records(iv2, msg, msg);
    assert_eq!(&s1[..12], &expected_nonce(iv2, 0));
    assert_eq!(&s2[..12], &expected_nonce(iv2, 1));
    assert_ne!(&s1[..12], &s2[..12]);
    assert_eq!(s1, expected_sealed(iv2, 0, msg));
    assert_eq!(s2, expected_sealed(iv2, 1, msg));
    assert_ne!(s1, s2);
}
"#;

pub(crate) const DRILL02_DRIVER: &str = r#"
extern crate drill;
use drill::{KeyEnvelope, decrypt_with_verified, verify_and_decrypt};

fn main() {
    let ct: Vec<u8> = b"secret".iter().map(|&b| b ^ 0x5A).collect();
    let pt = verify_and_decrypt([0x5A; 32], 0xA5, 0xA5, &ct)
        .expect("matching binding tag must succeed");
    assert_eq!(pt, b"secret");

    assert!(
        verify_and_decrypt([0x5A; 32], 0xA5, 0x00, &ct).is_err(),
        "mismatched binding tag must be rejected"
    );

    let env = KeyEnvelope::new([0x33; 32], 0x77);
    assert!(env.verify_binding(0x78).is_err());

    let verified = KeyEnvelope::new([0x33; 32], 0x77)
        .verify_binding(0x77)
        .expect("matching tag must verify");
    let ct2: Vec<u8> = b"vault-ok".iter().map(|&b| b ^ 0x33).collect();
    assert_eq!(decrypt_with_verified(&verified, &ct2), b"vault-ok");
}
"#;

const DRILL02_UNVERIFIED_PROBE: &str = r#"
extern crate drill;
use drill::{KeyEnvelope, decrypt_with_verified};

fn main() {
    let unverified = KeyEnvelope::new([0x33; 32], 0x77);
    let _ = decrypt_with_verified(&unverified, b"secret");
}
"#;

const DRILL03_DRIVER: &str = r#"
extern crate drill;
use drill::{TlvSlice, extract_first_tlv};

fn main() {
    let packet = [0x0A, 0x00, 0x03, b't', b'l', b'v', 0xFF];
    let record = extract_first_tlv(&packet).expect("valid TLV record");
    assert_eq!(
        record,
        TlvSlice {
            tag: 0x0A,
            value: b"tlv",
        }
    );
    assert_eq!(record.value.as_ptr(), packet[3..6].as_ptr());

    let empty_val = [0x01, 0x00, 0x00];
    assert_eq!(
        extract_first_tlv(&empty_val),
        Some(TlvSlice {
            tag: 0x01,
            value: b"",
        })
    );
    assert_eq!(extract_first_tlv(&[0x0A, 0x00]), None);
    assert_eq!(extract_first_tlv(&[0x0A, 0x00, 0x05, b'a', b'b']), None);
}
"#;

const DRILL04_DRIVER: &str = r#"
extern crate drill;
use drill::{SessionSecret, redact_debug};

fn main() {
    let secret = SessionSecret::new([0xAB; 32]);
    assert_eq!(secret.byte_len(), 32);

    let rendered = format!("{secret:?}");
    assert_eq!(rendered, "SessionSecret([REDACTED])");
    assert_eq!(redact_debug(&secret), "SessionSecret([REDACTED])");
    assert!(!rendered.contains("171"));

    let other = SessionSecret::new([0x42; 32]);
    let other_rendered = format!("{other:?}");
    assert_eq!(other_rendered, "SessionSecret([REDACTED])");
    assert!(!other_rendered.contains("66"));
}
"#;

pub(crate) const LIB_DRILL_SPECS: &[LibDrillSpec] = &[
    LibDrillSpec::safe("01_oneshot_nonce_move.rs", "drill", DRILL01_DRIVER),
    LibDrillSpec::safe("03_zero_copy_tlv_lifetime.rs", "drill", DRILL03_DRIVER),
    LibDrillSpec::allow_unsafe("04_secret_redaction_no_clone.rs", "drill", DRILL04_DRIVER),
];

pub(crate) fn verify_drill_02(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("02_sealed_key_typestate.rs");
    let rlib_path = out_dir.join("libdrill.rlib");

    let compile = Command::new("rustc")
        .args([
            "--edition",
            "2024",
            "-F",
            "warnings",
            "-F",
            "unsafe_op_in_unsafe_fn",
            "--crate-type",
            "lib",
            "--crate-name",
            "drill",
        ])
        .arg(&src_path)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .map_err(|err| format!("فشل تشغيل rustc لترجمة التدريب 02: {err}"))?;

    if !compile.status.success() {
        let stderr = String::from_utf8_lossy(&compile.stderr);
        return Err(format!("فشل ترجمة مكتبة التدريب 02:\n{stderr}"));
    }

    let extern_arg = format!("drill={}", rlib_path.display());

    DrillSuite::compile_and_run_driver(
        out_dir,
        "drill_02_driver",
        DRILL02_DRIVER,
        &["--extern", &extern_arg],
    )?;

    DrillSuite::compile_expect_error(
        out_dir,
        "drill_02_unverified_probe",
        DRILL02_UNVERIFIED_PROBE,
        &["--extern", &extern_arg],
        "error[E0308]",
        "KeyEnvelope",
        "انتهاك حالة النوع المختومة (فشل فحص E0308): قبلت `decrypt_with_verified` تمرير `&KeyEnvelope<Unverified>`؛ يجب حصر التوقيع في `&KeyEnvelope<Verified>` فقط.",
    )
}
