//! فحوصات الحزم الخارجية (`run_crate_probes`) وتشغيل `rustc` المؤقت وتحديد `lib*.rlib`.

use super::*;

impl DrillSuite {
    pub fn run_crate_probes(&self, crate_name: &str, source_override: Option<&str>) -> Vec<String> {
        let temp = TempDirGuard::new(&format!("{}_crate_probes", self.crate_label));
        let (rlib, dep_dirs) = match source_override {
            Some(raw) => {
                let (name, cn) = (
                    format!("lib{crate_name}.rlib"),
                    format!("--crate-name={crate_name}"),
                );
                let flags = ["--edition=2024", "--crate-type=lib", &cn];
                match invoke_rustc(temp.path(), &name, raw, &flags) {
                    Ok(o) if o.status.success() => {
                        (temp.path().join(name), vec![temp.path().to_path_buf()])
                    }
                    Ok(o) => {
                        return vec![format!(
                            "فشل ترجمة الحزمة المؤقتة:\n{}",
                            String::from_utf8_lossy(&o.stderr)
                        )];
                    }
                    Err(e) => return vec![e],
                }
            }
            None => match locate_crate_rlib(crate_name) {
                Ok(pair) => pair,
                Err(e) => return vec![e],
            },
        };
        let mut owned: Vec<_> = dep_dirs
            .iter()
            .map(|d| format!("-Ldependency={}", d.display()))
            .collect();
        owned.push(format!("--extern={crate_name}={}", rlib.display()));
        let mut args = vec!["--crate-type=lib", "--emit=metadata"];
        args.extend(owned.iter().map(String::as_str));
        let (mut errs, mut idx) = (Vec::new(), 0usize);
        let mut run = |f, src: &str, code, sym, msg: &str| {
            let k = format!("p_{idx}");
            idx += 1;
            if let Err(e) = Self::compile_expect_error(temp.path(), &k, src, &args, code, sym, msg)
            {
                errs.push(format!("[{f}] {e}"));
            }
        };
        for p in &self.external_compile_fail_probes {
            run(
                p.file_name,
                p.probe_src,
                p.expected_error_code,
                p.expected_symbol,
                p.unexpected_success_msg,
            );
        }
        for p in &self.negative_trait_proofs {
            let tr = match p.2 {
                "Copy" => "::core::marker::Copy",
                "Clone" => "::core::clone::Clone",
                "Debug" => "::core::fmt::Debug",
                "Unpin" => "::core::marker::Unpin",
                o => o,
            };
            let src = format!(
                "extern crate {crate_name};\n#[allow(dead_code)]\nfn __p() {{ fn __r<T: {tr} + ?Sized>() {{}} __r::<{crate_name}::{}>(); }}\n",
                p.1
            );
            let msg = format!("انتهاك إثبات المترجم (`E0277`): `{}` يطبّق `{}`.", p.1, p.2);
            run(p.0, &src, "error[E0277]", p.2, &msg);
        }
        errs
    }
}

pub(super) fn json_u(s: &str, key: &str) -> Option<usize> {
    let rest = s.split_once(key)?.1;
    let end = rest.bytes().take_while(u8::is_ascii_digit).count();
    rest[..end].parse().ok()
}

pub(super) fn json_span_in(line: &str, file: &str, start: usize, end: usize) -> bool {
    let Some((_, after)) = line.split_once("\"spans\":[") else {
        return false;
    };
    let spans = after.split_once("],\"children\":[").map_or(after, |p| p.0);
    spans.split("\"file_name\":\"").skip(1).any(|seg| {
        seg.contains(file)
            && seg.contains("\"is_primary\":true")
            && json_u(seg, "\"line_start\":").is_some_and(|v| v >= start)
            && json_u(seg, "\"line_end\":").is_some_and(|v| v <= end)
    })
}

pub(super) fn invoke_rustc(
    dir: &Path,
    name: &str,
    src: &str,
    flags: &[&str],
) -> Result<std::process::Output, String> {
    let p = dir.join(format!("{name}.rs"));
    fs::write(&p, src).map_err(|e| format!("فشل كتابة الملف المؤقت: {e}"))?;
    let out = dir.join(name);
    Command::new("rustc")
        .args(flags)
        .args([p.as_os_str(), "-o".as_ref(), out.as_os_str()])
        .output()
        .map_err(|e| format!("فشل تشغيل rustc: {e}"))
}

pub(super) fn locate_crate_rlib(c: &str) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let exe = std::env::current_exe().map_err(|e| format!("تعذّر تحديد مسار الاختبار: {e}"))?;
    let rd = |p: &Path| {
        fs::read_dir(p)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
    };
    let dirs: Vec<_> = if let Some(b) = exe
        .ancestors()
        .find(|a| a.file_name() == Some("build".as_ref()))
    {
        rd(b)
            .flat_map(|p| rd(&p))
            .map(|h| h.join("out"))
            .filter(|o| o.is_dir())
            .collect()
    } else {
        exe.parent().map(Path::to_path_buf).into_iter().collect()
    };
    let (exact, pfx) = (format!("lib{c}.rlib"), format!("lib{c}-"));
    let ok = |p: &PathBuf| {
        p.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n == exact || (n.starts_with(&pfx) && n.ends_with(".rlib")))
    };
    let best = dirs
        .iter()
        .flat_map(|d| rd(d))
        .filter(ok)
        .max_by_key(|p| fs::metadata(p).and_then(|m| m.modified()).ok());
    Ok((
        best.ok_or_else(|| format!("لم يُعثر على lib{c}*.rlib داخل مخرجات Cargo"))?,
        dirs,
    ))
}
