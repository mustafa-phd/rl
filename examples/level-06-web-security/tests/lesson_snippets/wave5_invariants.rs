#[test]
fn level_06_rebuilt_l65_to_l67_bypass_regressions() {
    let level_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../level-06-web-and-application-security");

    // 1) Lesson 6.5: SSRF (CGNAT, 6to4, Teredo, 0x7f000001, IPv6 public allowed, pin mismatch)
    //    + chunked EOF error + HTTP/2 CRLF & +5 Content-Length rejection
    let l65 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .expect("Lesson 6.5 must exist");
    assert!(!l65.contains("rust,ignore"));
    assert!(
        l65.contains("100.64.0.1")
            && l65.contains("2002::1")
            && l65.contains("2001::1")
            && l65.contains("0x7f000001")
            && l65.contains("2606:4700:4700::1111"),
        "Lesson 6.5 must cover CGNAT, 6to4, Teredo, 0x7f000001 rejection and public IPv6 allowance"
    );
    assert!(
        l65.contains("validate_pinned_webhook_target") && l65.contains("PinnedPublicEndpoint"),
        "Lesson 6.5 must delegate pinned webhook validation and enforce PinnedPublicEndpoint"
    );
    assert!(
        l65.contains("trunc") && (l65.contains("\"+5\"") || l65.contains("parse_http1_framing")),
        "Lesson 6.5 must return Err on truncated chunked EOF and reject +5 Content-Length"
    );

    // 2) Lesson 6.5b: query values not double-encoded + empty/whitespace idempotency keys rejected
    let l65b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .expect("Lesson 6.5b must exist");
    assert!(!l65b.contains("rust,ignore"));
    assert!(
        (l65b.contains("lang=a%20b") && l65b.contains("/docs?lang=a%20b"))
            || (l65b.contains("fn canonicalize_query_full(") && l65b.contains("decode_strict(v)?")),
        "Lesson 6.5b must preserve single-encoded query values without double-encoding"
    );
    assert!(
        l65b.contains(r#"redeem("")"#) && l65b.contains(r#"redeem("   ")"#),
        "Lesson 6.5b must reject empty and whitespace-only idempotency keys"
    );

    // 3) Lesson 6.5c: token-aware GraphQL scanner + safe_relative_redirect + ActorContext/FieldAuthzPolicy
    let l65c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .expect("Lesson 6.5c must exist");
    assert!(!l65c.contains("rust,ignore"));
    assert!(
        l65c.contains("unterminated")
            && l65c.contains("IntrospectionPolicy")
            && l65c.contains("FieldAuthzPolicy")
            && l65c.contains("ActorContext"),
        "Lesson 6.5c must include token-aware GraphQL scanner and ActorContext/FieldAuthzPolicy"
    );
    assert!(
        l65c.contains("/%255cevil.com") && l65c.contains("/\\tevil.com"),
        "Lesson 6.5c must test tab and double-encoded backslash (%255c) redirect bypasses"
    );

    // 4) Lesson 6.6: classify_route rejects /%6detrics & fullwidth /ｍｅｔｒｉｃｓ; cites CVE-2024-28182/RUSTSEC-2024-0332
    let l66 = std::fs::read_to_string(level_dir.join("06-infrastructure-dos-and-patch-bypass.md"))
        .expect("Lesson 6.6 must exist");
    assert!(!l66.contains("rust,ignore"));
    assert!(
        l66.contains("/%6detrics") && l66.contains("ｍｅｔｒｉｃｓ"),
        "Lesson 6.6 must test percent-encoded and fullwidth route bypasses"
    );
    assert!(
        l66.contains("CVE-2024-28182")
            && l66.contains("RUSTSEC-2024-0332")
            && !l66.contains("CVE-2024-27316"),
        "Lesson 6.6 must cite CVE-2024-28182 / RUSTSEC-2024-0332 instead of CVE-2024-27316"
    );
}

mod wave5_sess_check {
    use std::marker::PhantomData;
    mod sealed {
        pub trait Tier {}
        pub trait Sealed {}
    }
    pub struct Primary(());
    pub struct StepUp(());
    impl sealed::Tier for Primary {}
    impl sealed::Tier for StepUp {}
    pub trait Tier: sealed::Tier {}
    impl Tier for Primary {}
    impl Tier for StepUp {}
    pub trait StepUpVerifier: sealed::Sealed {
        fn verify(&self, otp: &[u8]) -> bool;
    }
    pub struct OtpCheck([u8; 6]);
    impl sealed::Sealed for OtpCheck {}
    impl StepUpVerifier for OtpCheck {
        fn verify(&self, otp: &[u8]) -> bool {
            let d = self
                .0
                .iter()
                .zip(otp)
                .fold(0u8, |a, (&x, &y)| a | std::hint::black_box(x ^ y));
            otp.len() == 6 && std::hint::black_box(d) == 0
        }
    }
    pub struct Session<T: Tier> {
        token: String,
        _t: PhantomData<fn() -> T>,
    }
    fn rotate<T: Tier>(old: &str, next: String) -> Option<Session<T>> {
        (!next.is_empty() && next != old).then_some(Session {
            token: next,
            _t: PhantomData,
        })
    }
    pub fn issue_primary(next: String) -> Option<Session<Primary>> {
        rotate("", next)
    }
    pub fn lookup_otp() -> OtpCheck {
        OtpCheck(*b"482910")
    }
    impl Session<Primary> {
        pub fn step_up<V: StepUpVerifier>(
            self,
            v: &V,
            otp: &[u8],
            next: String,
        ) -> Option<Session<StepUp>> {
            v.verify(otp).then(|| rotate(&self.token, next)).flatten()
        }
    }
}

mod wave5_k8s_policy {
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum RootFsPolicy {
        ReadOnly,
        Writable,
    }
    pub struct NonRootContainer {
        uid: u32,
    }
    impl NonRootContainer {
        pub fn verify(uid: u32, fs: RootFsPolicy) -> Result<Self, &'static str> {
            (uid != 0 && fs == RootFsPolicy::ReadOnly)
                .then_some(Self { uid })
                .ok_or("K01")
        }
        pub const fn uid(&self) -> u32 {
            self.uid
        }
    }
}

fn assert_wave5_l65_ssrf_and_h2(level_dir: &std::path::Path) {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn is_pub_v4(ip: Ipv4Addr) -> bool {
        !(ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_broadcast()
            || ip.is_documentation()
            || ip.is_multicast()
            || matches!(ip.octets(), [0 | 240.., ..] | [100, 64..=127, ..]))
    }
    fn is_public_pin(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v) => is_pub_v4(v),
            IpAddr::V6(v6) => {
                if let Some(m) = v6.to_ipv4_mapped() {
                    return is_pub_v4(m);
                }
                let s = v6.segments();
                (s[0] & 0xe000) == 0x2000
                    && s[0] != 0x2002
                    && !(s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8))
            }
        }
    }
    assert!(!is_pub_v4(Ipv4Addr::new(224, 0, 0, 1)));
    assert!(!is_pub_v4(Ipv4Addr::new(100, 64, 0, 1)));
    assert!(!is_pub_v4(Ipv4Addr::new(169, 254, 169, 254)));
    assert!(is_pub_v4(Ipv4Addr::new(93, 184, 216, 34)));
    assert!(!is_public_pin("224.0.0.1".parse().unwrap()));
    assert!(!is_public_pin(IpAddr::V6(Ipv6Addr::new(
        0, 0, 0, 0, 0, 0xffff, 0x6440, 1
    ))));
    assert!(!is_public_pin("2002::1".parse().unwrap()));
    assert!(!is_public_pin("2001::1".parse().unwrap()));
    assert!(is_public_pin("2606:4700:4700::1111".parse().unwrap()));

    fn validate_h2_name_and_cl(hdrs: &[(&str, &str)]) -> Result<(), &'static str> {
        for &(k, v) in hdrs {
            if k.is_empty()
                || k.bytes()
                    .any(|b| b < 0x21 || b == 0x7f || b.is_ascii_uppercase())
            {
                return Err("bad header name or control byte");
            }
            if v.bytes()
                .any(|b| matches!(b, b'\r' | b'\n' | 0 | 0x7f) || (b < 0x20 && b != b'\t'))
            {
                return Err("CRLF or control byte in value");
            }
            if k == "content-length" && (v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit())) {
                return Err("bad CL");
            }
        }
        Ok(())
    }
    assert!(validate_h2_name_and_cl(&[("x\r\ny", "1")]).is_err());
    assert!(validate_h2_name_and_cl(&[("x\x00y", "1")]).is_err());
    assert!(validate_h2_name_and_cl(&[("content-length", "+5")]).is_err());
    assert!(validate_h2_name_and_cl(&[(":method", "GET"), ("content-length", "5")]).is_ok());

    let l65 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .expect("Lesson 6.5 must exist");
    assert!(
        l65.contains("is_multicast()") && l65.contains("224.0.0.1"),
        "Lesson 6.5 must reject multicast (224.0.0.0/4) in SSRF guards"
    );
    assert!(
        l65.contains("is_safe_h2_pair") && l65.contains(r#""x\r\ny""#),
        "Lesson 6.5 HTTP/2 downgrade guard must reject CR/LF/control bytes in HTTP/2 header names"
    );
}

fn assert_wave5_l61_and_l61c(level_dir: &std::path::Path) {
    use std::collections::HashMap;

    let s1 = wave5_sess_check::issue_primary("s1".into()).unwrap();
    let v = wave5_sess_check::lookup_otp();
    assert!(s1.step_up(&v, b"482910", "s1".into()).is_none());
    let s2 = wave5_sess_check::issue_primary("s1".into()).unwrap();
    assert!(s2.step_up(&v, b"482910", "s2".into()).is_some());

    struct OtpGuard {
        expected: [u8; 6],
        fails: u8,
        locked: bool,
    }
    impl OtpGuard {
        fn verify(&mut self, c: &[u8]) -> Result<(), &'static str> {
            if self.locked {
                return Err("locked");
            }
            if c == self.expected {
                self.fails = 0;
                return Ok(());
            }
            self.fails += 1;
            if self.fails >= 3 {
                self.locked = true;
            }
            Err("invalid")
        }
    }
    let mut g = OtpGuard {
        expected: *b"482910",
        fails: 0,
        locked: false,
    };
    for _ in 0..3 {
        assert_eq!(g.verify(b"000000"), Err("invalid"));
    }
    assert_eq!(g.verify(b"482910"), Err("locked"));

    let l61 = std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md"))
        .expect("Lesson 6.1 must exist");
    assert!(
        !l61.contains("pub fn rotate<") && !l61.contains("pub fn token(&self)"),
        "Lesson 6.1 must keep sess::rotate private and avoid exposing raw token(&self)"
    );
    assert!(
        l61.contains("OtpGuard") && l61.contains("locked"),
        "Lesson 6.1 must document OtpGuard lockout"
    );

    struct DeviceTokenVault {
        devices: HashMap<String, (String, String)>,
    }
    impl DeviceTokenVault {
        fn register_device(
            &mut self,
            user: &str,
            selector: &str,
            validator: &str,
        ) -> Result<(), &'static str> {
            if user.trim().is_empty() || selector.trim().is_empty() || validator.trim().is_empty() {
                return Err("invalid");
            }
            if self.devices.contains_key(selector) {
                return Err("duplicate");
            }
            self.devices
                .insert(selector.into(), (user.into(), validator.into()));
            Ok(())
        }
        fn verify_and_rotate(
            &mut self,
            selector: &str,
            validator: &str,
            next_validator: &str,
        ) -> Result<(), &'static str> {
            if next_validator.trim().is_empty() {
                return Err("empty next");
            }
            let (user, stored) = self.devices.get(selector).ok_or("unknown")?.clone();
            if stored != validator {
                self.devices.retain(|_, (u, _)| u != &user);
                return Err("theft");
            }
            self.devices
                .insert(selector.into(), (user, next_validator.into()));
            Ok(())
        }
    }
    let mut dv = DeviceTokenVault {
        devices: HashMap::new(),
    };
    assert!(dv.register_device("", "s1", "v1").is_err());
    assert!(dv.register_device("alice", "s1", "v1").is_ok());
    assert!(dv.register_device("alice", "s1", "v2").is_err());
    assert!(dv.register_device("alice", "s2", "v2").is_ok());
    assert!(dv.verify_and_rotate("s1", "v1", "").is_err());
    assert_eq!(dv.verify_and_rotate("s1", "wrong", "v3"), Err("theft"));
    assert!(dv.devices.is_empty());

    let l61c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .expect("Lesson 6.1c must exist");
    assert!(
        l61c.contains("DeviceTokenVault") && l61c.contains("register_device"),
        "Lesson 6.1c must document DeviceTokenVault with register_device"
    );
}

fn assert_wave5_l62_to_l67(level_dir: &std::path::Path) {
    // 7) Lesson 6.2: TenantScoped<Invoice> + sealed Actor with Role enum
    let l62 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .expect("Lesson 6.2 must exist");
    assert!(
        l62.contains("pub enum Role") && l62.contains("TenantScoped<Invoice>"),
        "Lesson 6.2 must use typed Role enum and TenantScoped<Invoice>"
    );

    // 8) Lesson 6.3: length-prefixed CsrfGuard::issue prevents ("a|b", "c") == ("a", "b|c")
    let l63 = std::fs::read_to_string(level_dir.join("03-csrf-clickjacking-cors-and-cswsh.md"))
        .expect("Lesson 6.3 must exist");
    assert!(
        l63.contains(r#"g.issue("a|b", "c") != g.issue("a", "b|c")"#),
        "Lesson 6.3 must prove CsrfGuard::issue is collision-free via length-prefixed framing"
    );

    // 9) Lesson 6.4: marker-scanning JPEG SOF handles preceding APP0 (0xFF 0xE0)
    fn scan_jpeg_sof(b: &[u8]) -> Result<(u32, u32), &'static str> {
        if b.len() < 4 || b[..2] != [0xFF, 0xD8] {
            return Err("not JPEG");
        }
        let mut i = 2usize;
        while i < b.len() && b[i] == 0xFF {
            while b.get(i) == Some(&0xFF) {
                i += 1;
            }
            let m = *b.get(i).ok_or("eof")?;
            if matches!(m, 0x01 | 0xD0..=0xD7) {
                i += 1;
                continue;
            }
            if matches!(m, 0xDA | 0xD9) {
                break;
            }
            let hi = *b.get(i + 1).ok_or("eof")?;
            let lo = *b.get(i + 2).ok_or("eof")?;
            let l = usize::from(u16::from_be_bytes([hi, lo]));
            let end = (i + 1)
                .checked_add(l)
                .filter(|&e| l >= 2 && e <= b.len())
                .ok_or("len")?;
            if matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) && l >= 7 {
                let h = u32::from(u16::from_be_bytes([b[i + 4], b[i + 5]]));
                let w = u32::from(u16::from_be_bytes([b[i + 6], b[i + 7]]));
                return Ok((w, h));
            }
            i = end;
        }
        Err("no SOF")
    }
    let jpeg_with_app0 = [
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
    ];
    assert_eq!(scan_jpeg_sof(&jpeg_with_app0), Ok((6, 4)));

    let l64 =
        std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md"))
            .expect("Lesson 6.4 must exist");
    assert!(
        l64.contains("0xE0") && l64.contains("0xC0"),
        "Lesson 6.4 must scan JPEG markers past APP0 (0xE0) to SOF (0xC0)"
    );

    // 10) Lesson 6.6: IIS Tilde (~1 / 8.3 shortname) coverage preserved
    let l66 = std::fs::read_to_string(level_dir.join("06-infrastructure-dos-and-patch-bypass.md"))
        .expect("Lesson 6.6 must exist");
    assert!(
        l66.contains("IIS Tilde") && l66.contains("~1") && l66.contains("8.3"),
        "Lesson 6.6 must retain Microsoft IIS Tilde (~1 / 8.3) shortname enumeration coverage"
    );

    // 11) Lesson 6.7: NonRootContainer uses typed RootFsPolicy enum instead of raw bool
    assert!(
        wave5_k8s_policy::NonRootContainer::verify(0, wave5_k8s_policy::RootFsPolicy::ReadOnly)
            .is_err()
    );
    assert!(
        wave5_k8s_policy::NonRootContainer::verify(1000, wave5_k8s_policy::RootFsPolicy::Writable)
            .is_err()
    );
    assert_eq!(
        wave5_k8s_policy::NonRootContainer::verify(1000, wave5_k8s_policy::RootFsPolicy::ReadOnly)
            .unwrap()
            .uid(),
        1000
    );

    let l67 =
        std::fs::read_to_string(level_dir.join("07-owasp-2020-2026-matrix-and-rust-defenses.md"))
            .expect("Lesson 6.7 must exist");
    assert!(
        l67.contains("RootFsPolicy")
            && l67.contains("ReadOnly")
            && l67.contains("Writable")
            && l67.contains("fs: RootFsPolicy")
            && !l67.contains("fn verify(uid: u32, ro_fs: bool)"),
        "Lesson 6.7 must use typed RootFsPolicy enum instead of raw ro_fs: bool"
    );
}

#[test]
fn level_06_wave5_l61_to_l67_anti_regression_invariants() {
    let level_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../level-06-web-and-application-security");
    assert_wave5_l65_ssrf_and_h2(&level_dir);
    assert_wave5_l61_and_l61c(&level_dir);
    assert_wave5_l62_to_l67(&level_dir);
}
