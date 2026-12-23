#![cfg_attr(not(test), no_std)]

//! # مختبر المستوى 10: برمجة `#![no_std]`، سجلات `MMIO`، تجريد `embedded-hal`، عزل `seccomp`/`Landlock`، وترشيح `XDP`
//!
//! الهدف: إتقان الركائز الخمس لبرمجة الأنظمة المنخفضة في Rust دون أي تبعيات خارجية
//! وببناء `#![no_std]` نقي يعتمد على `core` فقط عبر خمس وحدات مرتّبة وفق دروس المستوى:
//! 1. **وحدة [`fixed_buf`] (درس 10.1):** مخزن المكدس الثابت [`FixedBuf`] مع `core::fmt::Write`
//!    وحماية الفيضان بلا Heap (بـ `#[forbid(unsafe_code)]`).
//! 2. **وحدة [`mmio`] (درس 10.2):** سجل العتاد المحاكى [`VolatileReg`] (`read` و `write` و `modify`
//!    و `set_bits` و `clear_bits` و `wait_ready`) عبر `read_volatile`/`write_volatile`. هذه هي الوحدة الوحيدة المسموح لها بـ `unsafe`.
//! 3. **وحدة [`hal`] (درس 10.2ب):** مشغّل محمول عام فوق سمتَي [`OutputPin`] و [`SpiDevice`]
//!    ([`TempSensor`] و [`pulse_reset`]) مع اختبار Mock حتمي (بـ `#[forbid(unsafe_code)]`).
//! 4. **وحدة [`sandbox`] (درس 10.3):** مرشّح `seccomp-bpf` ([`eval_seccomp_filter`] مع فحص
//!    `AUDIT_ARCH` أولًا والقتل الافتراضي `KillProcess`) ومدقّق احتواء المسارات النسبية بأسلوب
//!    Landlock ([`validate_landlock_rel_path`]) (بـ `#[forbid(unsafe_code)]`).
//! 5. **وحدة [`xdp`] (درس 10.4):** مرشّح حزم [`xdp_filter_packet`] بفحوصات حدود صريحة
//!    (Ethernet ووسوم 802.1Q/QinQ وIPv4/IPv6 وTCP/UDP) بسياسة Fail-Closed وبلا `panic!`
//!    (بـ `#[forbid(unsafe_code)]`).
//! 6. **مشروع المرحلة ([`milestone`]):** بوابة استيعاب حزم وتفويض مسارات `#![no_std]`
//!    ([`TelemetryGate`]) تجمع آلة الحالة المختومة و`FixedBuf` و`seccomp` و`Landlock` و`XDP`
//!    (بـ `#[forbid(unsafe_code)]`).
//! 7. **تدريبات أخطاء المترجم (`drills/`):** 5 ملفات Rustlings-style مستقلة (`01` حتى `05`)
//!    تغطي نقاء `#![no_std]`، سمات Rust 2024 غير الآمنة، `unsafe_op_in_unsafe_fn` في `MMIO`،
//!    آلة الحالة المختومة للعزل، وعمر شرائح `XDP` الصفرية النسخ (`drills_compile_and_pass`).
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-10-nostd-mmio
//! ```
//! وتحقّق من الترجمة النقية بـ `#![no_std]` فقط:
//! ```text
//! cargo check -p ex-10-nostd-mmio
//! ```

#[forbid(unsafe_code)]
pub mod fixed_buf;
#[forbid(unsafe_code)]
pub mod hal;
#[forbid(unsafe_code)]
pub mod milestone;
pub mod mmio;
#[forbid(unsafe_code)]
pub mod sandbox;
#[forbid(unsafe_code)]
pub mod xdp;

pub use fixed_buf::{BufFull, FixedBuf};
pub use hal::{DriverError, OutputPin, SpiDevice, TempSensor, pulse_reset};
pub use milestone::{Confined, GateError, TelemetryGate, Unrestricted};
pub use mmio::VolatileReg;
pub use sandbox::{
    AuditArch, ENOSYS, PathError, SYS_STATX, SeccompData, SeccompVerdict, WORKER_ALLOWED_SYSCALLS,
    X32_SYSCALL_BIT, eval_seccomp_filter, validate_landlock_rel_path,
};
pub use xdp::{
    BLOCKED_PORTS, ETH_HLEN, ETH_P_8021AD, ETH_P_8021Q, ETH_P_IPV4, ETH_P_IPV6, IPPROTO_TCP,
    IPPROTO_UDP, IPV4_MIN_HLEN, IPV6_HLEN, L4_PORTS_LEN, MAX_VLAN_TAGS, VLAN_TAG_LEN, XdpAction,
    xdp_filter_packet,
};

#[cfg(test)]
pub(crate) mod source_guards {
    use std::fs;
    use std::path::Path;

    /// يزيل تعليقات Rust (`//...` و `/* ... */` المتداخلة) مع الحفاظ على السلاسل النصية العادية والخام.
    pub(crate) fn strip_rust_comments(src: &str) -> String {
        let bytes = src.as_bytes();
        let mut out = String::with_capacity(src.len());
        let mut i = 0;
        let mut block_depth = 0usize;

        while i < bytes.len() {
            if block_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                continue;
            }

            // بداية تعليق سطري `//`
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }

            // بداية تعليق كتلي `/*`
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth = 1;
                i += 2;
                continue;
            }

            // سلسلة نصية خام `r"..."` أو `r#"..."#`
            if bytes[i] == b'r' {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j] == b'#' {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    let hashes = j - (i + 1);
                    let start = i;
                    j += 1;
                    while j < bytes.len() {
                        if bytes[j] == b'"' {
                            let mut k = j + 1;
                            let mut matched = 0;
                            while matched < hashes && k < bytes.len() && bytes[k] == b'#' {
                                matched += 1;
                                k += 1;
                            }
                            if matched == hashes {
                                out.push_str(&src[start..k]);
                                i = k;
                                break;
                            }
                        }
                        j += 1;
                    }
                    if j >= bytes.len() {
                        out.push_str(&src[start..]);
                        break;
                    }
                    continue;
                }
            }

            // سلسلة نصية عادية `"..."`
            if bytes[i] == b'"' {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                out.push_str(&src[start..i]);
                continue;
            }

            let ch = src[i..].chars().next().expect("valid UTF-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }

        out
    }

    /// يضغط المسافات المتتالية إلى مسافة واحدة ويزيل المسافات المحيطة بـ `(`, `)`, `;` لتوحيد المطابقة.
    pub(crate) fn compact_tokens(code: &str) -> String {
        let mut out = String::with_capacity(code.len());
        let mut prev_space = false;
        for ch in code.chars() {
            if ch.is_whitespace() {
                if !prev_space && !out.is_empty() {
                    out.push(' ');
                    prev_space = true;
                }
            } else {
                if matches!(ch, '(' | ')' | ';') && out.ends_with(' ') {
                    out.pop();
                }
                out.push(ch);
                prev_space = matches!(ch, '(');
            }
        }
        out
    }

    /// يقتطع شيفرة الإنتاج فقط قبل أول وسم `#[cfg(test)]` على مستوى الوحدة (بداية السطر).
    pub(crate) fn production_source(raw_src: &str) -> &str {
        if raw_src.starts_with("#[cfg(test)]") {
            return "";
        }
        if let Some(idx) = raw_src.find("\n#[cfg(test)]") {
            &raw_src[..idx]
        } else {
            raw_src
        }
    }

    fn skip_string_literal(bytes: &[u8], i: usize) -> Option<usize> {
        // سلسلة نصية خام `r"..."` أو `r#"..."#`
        if bytes[i] == b'r' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                let hashes = j - (i + 1);
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut k = j + 1;
                        let mut matched = 0;
                        while matched < hashes && k < bytes.len() && bytes[k] == b'#' {
                            matched += 1;
                            k += 1;
                        }
                        if matched == hashes {
                            return Some(k);
                        }
                    }
                    j += 1;
                }
                return Some(bytes.len());
            }
        }

        // سلسلة نصية عادية `"..."`
        if bytes[i] == b'"' {
            let mut j = i + 1;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j = (j + 2).min(bytes.len());
                    continue;
                }
                if bytes[j] == b'"' {
                    return Some(j + 1);
                }
                j += 1;
            }
            return Some(bytes.len());
        }

        None
    }

    /// يستخرج جسم دالة `fn <fn_name>(...) { ... }` بمطابقة أقواس متوازنة من شيفرة مجردة من التعليقات.
    pub(crate) fn extract_fn_body<'a>(code: &'a str, fn_name: &str) -> Option<&'a str> {
        let bytes = code.as_bytes();
        let name_bytes = fn_name.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            if let Some(next_i) = skip_string_literal(bytes, i) {
                i = next_i;
                continue;
            }

            // البحث عن الكلمة المفتاحية `fn` بحدود كلمة صالحة
            if i + 2 < bytes.len()
                && bytes[i] == b'f'
                && bytes[i + 1] == b'n'
                && bytes[i + 2].is_ascii_whitespace()
                && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
            {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }

                if j + name_bytes.len() <= bytes.len()
                    && &bytes[j..j + name_bytes.len()] == name_bytes
                {
                    let mut k = j + name_bytes.len();
                    let after_name_ok =
                        k < bytes.len() && !bytes[k].is_ascii_alphanumeric() && bytes[k] != b'_';
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }

                    if after_name_ok && k < bytes.len() && matches!(bytes[k], b'(' | b'<') {
                        // تقدّم حتى بداية جسم الدالة `{` وتجاهل توقيعات السمات المنتهية بـ `;`
                        let mut sig = k;
                        let mut open_brace = None;
                        while sig < bytes.len() {
                            if let Some(next_sig) = skip_string_literal(bytes, sig) {
                                sig = next_sig;
                                continue;
                            }
                            if bytes[sig] == b'{' {
                                open_brace = Some(sig);
                                break;
                            }
                            if bytes[sig] == b';' {
                                break;
                            }
                            sig += 1;
                        }

                        if let Some(start_brace) = open_brace {
                            let mut depth = 1usize;
                            let mut p = start_brace + 1;
                            while p < bytes.len() {
                                if let Some(next_p) = skip_string_literal(bytes, p) {
                                    p = next_p;
                                    continue;
                                }
                                // تجاهل ثوابت المحارف أحادية البايت مثل `'{'` أو `'}'` دون الخلط مع `'a`
                                if bytes[p] == b'\'' {
                                    if p + 3 < bytes.len()
                                        && bytes[p + 1] == b'\\'
                                        && bytes[p + 3] == b'\''
                                    {
                                        p += 4;
                                        continue;
                                    }
                                    if p + 2 < bytes.len()
                                        && bytes[p + 1] != b'\''
                                        && bytes[p + 2] == b'\''
                                    {
                                        p += 3;
                                        continue;
                                    }
                                }
                                match bytes[p] {
                                    b'{' => depth += 1,
                                    b'}' => {
                                        depth -= 1;
                                        if depth == 0 {
                                            return Some(&code[start_brace + 1..p]);
                                        }
                                    }
                                    _ => {}
                                }
                                p += 1;
                            }
                            return None;
                        }
                    }
                }
            }

            i += 1;
        }

        None
    }

    /// يتحقق من وجود كلمة كاملة بحدود معرّف صالحة داخل النص.
    pub(crate) fn contains_word(haystack: &str, word: &str) -> bool {
        let bytes = haystack.as_bytes();
        let wbytes = word.as_bytes();
        if wbytes.is_empty() || wbytes.len() > bytes.len() {
            return false;
        }
        let mut i = 0;
        while i + wbytes.len() <= bytes.len() {
            if &bytes[i..i + wbytes.len()] == wbytes {
                let left_ok =
                    i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
                let right_idx = i + wbytes.len();
                let right_ok = right_idx == bytes.len()
                    || (!bytes[right_idx].is_ascii_alphanumeric() && bytes[right_idx] != b'_');
                if left_ok && right_ok {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    /// يتحقق من أن كل كتلة `unsafe {` في الشيفرة مسبوقة مباشرةً بتعليق `// SAFETY:`.
    pub(crate) fn check_safety_comments_for_unsafe_blocks(raw_src: &str) -> Result<(), String> {
        let lines: Vec<&str> = raw_src.lines().collect();
        let bytes = raw_src.as_bytes();
        let mut i = 0;
        let mut line_idx = 0usize;
        let mut block_depth = 0usize;

        while i < bytes.len() {
            if block_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        line_idx += 1;
                    }
                    i += 1;
                }
                continue;
            }

            if bytes[i] == b'\n' {
                line_idx += 1;
                i += 1;
                continue;
            }

            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }

            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth = 1;
                i += 2;
                continue;
            }

            if let Some(next_i) = skip_string_literal(bytes, i) {
                line_idx += bytes[i..next_i].iter().filter(|&&b| b == b'\n').count();
                i = next_i;
                continue;
            }

            if i + 6 <= bytes.len()
                && &bytes[i..i + 6] == b"unsafe"
                && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
                && (i + 6 == bytes.len()
                    || (!bytes[i + 6].is_ascii_alphanumeric() && bytes[i + 6] != b'_'))
            {
                let mut j = i + 6;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'{' {
                    let mut found_safety = false;
                    let mut k = line_idx;
                    while k > 0 {
                        k -= 1;
                        let trimmed = lines[k].trim();
                        if trimmed.starts_with("//") {
                            if trimmed.contains("// SAFETY:") {
                                found_safety = true;
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    if !found_safety {
                        return Err(format!(
                            "انتهاك توثيق الأمان: كتلة `unsafe {{` في السطر {} يجب أن يسبقها تعليق `// SAFETY:` مباشرةً.",
                            line_idx + 1
                        ));
                    }
                }
                i += 6;
                continue;
            }

            i += 1;
        }

        Ok(())
    }

    /// يتحقق من الحفاظ على `#![cfg_attr(not(test), no_std)]` و`#[forbid(unsafe_code)]`
    /// فوق جميع الوحدات الآمنة في `src/lib.rs`.
    pub(crate) fn assert_crate_safety_invariants() {
        let lib_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("lib.rs");
        let raw_src =
            fs::read_to_string(&lib_path).expect("قراءة src/lib.rs للتحقق من ثوابت أمان الحزمة");
        let prod_src = production_source(&raw_src);
        let stripped = strip_rust_comments(prod_src);
        let compact = compact_tokens(&stripped);

        assert!(
            compact.contains("#![cfg_attr(not(test), no_std)]")
                || compact.contains("#![cfg_attr(not(test),no_std)]"),
            "انتهاك ثابت `#![no_std]`: يجب الإبقاء على `#![cfg_attr(not(test), no_std)]` في `src/lib.rs`."
        );

        for safe_mod in ["fixed_buf", "hal", "milestone", "sandbox", "xdp"] {
            let expected = format!("#[forbid(unsafe_code)] pub mod {safe_mod};");
            assert!(
                compact.contains(&expected),
                "انتهاك ثابت عزل `unsafe`: يجب الإبقاء على `#[forbid(unsafe_code)]` مباشرةً فوق `pub mod {safe_mod};` في `src/lib.rs`."
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::source_guards::{
        assert_crate_safety_invariants, check_safety_comments_for_unsafe_blocks, compact_tokens,
        contains_word, extract_fn_body, strip_rust_comments,
    };

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        let stripped = strip_rust_comments(raw_src);
        let compact = compact_tokens(&stripped);

        match file_name {
            "01_nostd_core_not_std.rs" => {
                if !compact.contains("#![no_std]") {
                    return Err(
                        "انتهاك ثابت `#![no_std]`: يجب الإبقاء على `#![no_std]` في التدريب 01."
                            .to_string(),
                    );
                }
                if !stripped.contains("core::fmt") {
                    return Err(
                        "انتهاك اعتماد `core`: يجب استخدام `core::fmt` بدل `std::fmt` في التدريب 01."
                            .to_string(),
                    );
                }
                if !compact.contains("impl Write for TinyLog") {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على `impl Write for TinyLog` في التدريب 01."
                            .to_string(),
                    );
                }
                if !compact.contains(
                    "pub fn format_boot_tag(out: &mut TinyLog, cpu_id: u8) -> fmt::Result",
                ) {
                    return Err(
                        "انتهاك توقيع الدالة: يجب الإبقاء على `pub fn format_boot_tag(out: &mut TinyLog, cpu_id: u8) -> fmt::Result`."
                            .to_string(),
                    );
                }
            }
            "02_rust2024_unsafe_attr.rs" => {
                if !compact.contains("#[unsafe(no_mangle)]") {
                    return Err(
                        "انتهاك سمة Rust 2024: يجب استخدام `#[unsafe(no_mangle)]` في التدريب 02."
                            .to_string(),
                    );
                }
                if !compact.contains("#[unsafe(link_section = \".text\")]")
                    && !compact.contains("#[unsafe(link_section=\".text\")]")
                {
                    return Err(
                        "انتهاك سمة Rust 2024: يجب استخدام `#[unsafe(link_section = \".text\")]` في التدريب 02."
                            .to_string(),
                    );
                }
                if !compact.contains("pub extern \"C\" fn xdp_status_code") {
                    return Err(
                        "انتهاك توقيع التصدير: يجب الإبقاء على `pub extern \"C\" fn xdp_status_code` في التدريب 02."
                            .to_string(),
                    );
                }
            }
            "03_unsafe_op_in_unsafe_fn_mmio.rs" => {
                if compact.contains("allow(unsafe_op_in_unsafe_fn)")
                    || stripped.contains("unsafe_op_in_unsafe_fn")
                {
                    return Err(
                        "انتهاك قاعدة Rust 2024: يُمنع تعطيل تحذير `unsafe_op_in_unsafe_fn`؛ غلّف العمليات غير الآمنة بكتل `unsafe { ... }`."
                            .to_string(),
                    );
                }
                if !compact.contains("unsafe fn mmio_read_u32") {
                    return Err(
                        "انتهاك توقيع الدالة: يجب الإبقاء على `unsafe fn mmio_read_u32` في التدريب 03."
                            .to_string(),
                    );
                }
                let read_body = extract_fn_body(&stripped, "mmio_read_u32").ok_or_else(|| {
                    "تعذّر استخراج جسم الدالة `mmio_read_u32` في التدريب 03.".to_string()
                })?;
                if !read_body.contains("read_volatile") {
                    return Err(
                        "انتهاك الوصول المتطاير: يجب أن تستخدم `mmio_read_u32` الدالة `read_volatile`."
                            .to_string(),
                    );
                }
                if !compact.contains("unsafe fn mmio_write_u32") {
                    return Err(
                        "انتهاك توقيع الدالة: يجب الإبقاء على `unsafe fn mmio_write_u32` في التدريب 03."
                            .to_string(),
                    );
                }
                let write_body = extract_fn_body(&stripped, "mmio_write_u32").ok_or_else(|| {
                    "تعذّر استخراج جسم الدالة `mmio_write_u32` في التدريب 03.".to_string()
                })?;
                if !write_body.contains("write_volatile") {
                    return Err(
                        "انتهاك الوصول المتطاير: يجب أن تستخدم `mmio_write_u32` الدالة `write_volatile`."
                            .to_string(),
                    );
                }
                if !raw_src.contains("// SAFETY:") {
                    return Err(
                        "انتهاك توثيق الأمان: يجب تضمين تعليقات `// SAFETY:` فوق كتل `unsafe` في التدريب 03."
                            .to_string(),
                    );
                }
                check_safety_comments_for_unsafe_blocks(raw_src)?;
            }
            "04_sealed_sandbox_typestate.rs" => {
                if !compact.contains("pub struct Unverified(());") {
                    return Err(
                        "انتهاك ثابت الإغلاق: يجب الإبقاء على `pub struct Unverified(());` بحقل خاص في التدريب 04."
                            .to_string(),
                    );
                }
                if !compact.contains("pub struct Sandboxed(());") {
                    return Err(
                        "انتهاك ثابت الإغلاق: يجب الإبقاء على `pub struct Sandboxed(());` بحقل خاص في التدريب 04."
                            .to_string(),
                    );
                }
                if !compact.contains("#[must_use]") {
                    return Err(
                        "انتهاك سمة الانتقال: يجب الإبقاء على `#[must_use]` فوق `apply_sandbox` في التدريب 04."
                            .to_string(),
                    );
                }
                if !compact.contains("fn apply_sandbox(self) -> WorkerContext<Sandboxed>") {
                    return Err(
                        "انتهاك انتقال الحالة: يجب الإبقاء على `fn apply_sandbox(self) -> WorkerContext<Sandboxed>`."
                            .to_string(),
                    );
                }
                if !compact
                    .contains("fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16")
                {
                    return Err(
                        "انتهاك توقيع العزل: يجب الإبقاء على `fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16`."
                            .to_string(),
                    );
                }
            }
            "05_xdp_slice_lifetime_escape.rs" => {
                if compact.contains("Box::leak") {
                    return Err(
                        "انتهاك الصفرية في النسخ: يُمنع تسريب الذاكرة عبر `Box::leak` في التدريب 05."
                            .to_string(),
                    );
                }
                if compact.contains("Vec::leak") {
                    return Err(
                        "انتهاك الصفرية في النسخ: يُمنع تسريب الذاكرة عبر `Vec::leak` في التدريب 05."
                            .to_string(),
                    );
                }
                if contains_word(&stripped, "static") {
                    return Err(
                        "انتهاك عمر الشريحة: يُمنع الهروب عبر `static` أو `'static` في التدريب 05؛ استعِر مباشرةً من `pkt`."
                            .to_string(),
                    );
                }
                if !stripped.contains(".as_ptr()") {
                    return Err(
                        "انتهاك تأكيدات الصفرية في النسخ: يجب الإبقاء على فحص هوية المؤشر `.as_ptr()` في التدريب 05."
                            .to_string(),
                    );
                }
            }
            _ => {}
        }

        Ok(())
    }

    #[test]
    fn drills_compile_and_pass() {
        use std::fs;
        use std::path::Path;
        use std::process::Command;

        assert_crate_safety_invariants();

        let drills_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("drills");
        // (اسم الملف، هل هو مكتبة `#![no_std]` تُفحص بـ `--crate-type lib` دون تشغيل ثنائي)
        let expected_drills = [
            ("01_nostd_core_not_std.rs", true),
            ("02_rust2024_unsafe_attr.rs", false),
            ("03_unsafe_op_in_unsafe_fn_mmio.rs", false),
            ("04_sealed_sandbox_typestate.rs", false),
            ("05_xdp_slice_lifetime_escape.rs", false),
        ];

        let out_dir = std::env::temp_dir().join(format!(
            "ex_10_drills_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&out_dir).expect("إنشاء مجلد مؤقت لترجمة التدريبات");

        let mut failures = Vec::new();
        for (file_name, is_nostd_lib) in expected_drills {
            let src_path = drills_dir.join(file_name);
            let raw_src =
                fs::read_to_string(&src_path).expect("قراءة ملف التدريب للتحقق من ثوابته");
            if let Err(msg) = verify_drill_source_invariants(file_name, &raw_src) {
                failures.push(format!("[{file_name}] {msg}"));
                continue;
            }

            let stem = file_name.trim_end_matches(".rs");
            let mut cmd = Command::new("rustc");
            cmd.args(["--edition", "2024", "-D", "warnings"]);

            let out_path = if is_nostd_lib {
                cmd.args(["--crate-type", "lib"]);
                out_dir.join(format!("lib{stem}.rlib"))
            } else {
                out_dir.join(stem)
            };

            let compile = cmd
                .arg(&src_path)
                .arg("-o")
                .arg(&out_path)
                .output()
                .expect("فشل تشغيل rustc لترجمة ملف التدريب");

            if !compile.status.success() {
                let stderr = String::from_utf8_lossy(&compile.stderr);
                failures.push(format!("[{file_name}] فشل الترجمة:\n{stderr}"));
                continue;
            }

            if !is_nostd_lib {
                let run = Command::new(&out_path)
                    .output()
                    .expect("فشل تشغيل الملف الثنائي للتدريب");
                if !run.status.success() {
                    let stderr = String::from_utf8_lossy(&run.stderr);
                    failures.push(format!("[{file_name}] فشل التشغيل:\n{stderr}"));
                }
            }
        }

        let _ = fs::remove_dir_all(&out_dir);

        assert!(
            failures.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            failures.join("\n---\n")
        );
    }
}
