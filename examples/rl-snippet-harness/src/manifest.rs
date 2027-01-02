//! محلّل ملفات فهرس المقتطفات التصريحية (`snippets.toml`) بلا تبعيات خارجية.

use std::fs;
use std::path::Path;

/// نمط التغليف المملوك المقروء من فهرس `snippets.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestWrapper {
    Module,
    RunFn,
    ModuleAndRunFrom(String),
    AutoModuleAndRun,
    RunFnReturn {
        return_expr: String,
        return_ty: String,
    },
    RawOnly,
}

/// مواصفة مقتطف واحدة مقروءة من فهرس `snippets.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSnippetSpec {
    module_name: String,
    lesson_file: String,
    required_needles: Vec<String>,
    strip_tokio_main: bool,
    auto_pub_crate: bool,
    replacements: Vec<(String, String)>,
    wrapper: ManifestWrapper,
    first_match: bool,
    entrypoint: Option<String>,
    capture_stdout: bool,
    skip_stdout_check: bool,
    skip_stdout_reason: Option<String>,
    standalone: Option<bool>,
}

impl ManifestSnippetSpec {
    pub fn module_name(&self) -> &str {
        &self.module_name
    }

    pub fn lesson_file(&self) -> &str {
        &self.lesson_file
    }

    pub fn required_needles(&self) -> &[String] {
        &self.required_needles
    }

    pub fn strip_tokio_main(&self) -> bool {
        self.strip_tokio_main
    }

    pub fn auto_pub_crate(&self) -> bool {
        self.auto_pub_crate
    }

    pub fn replacements(&self) -> &[(String, String)] {
        &self.replacements
    }

    pub fn wrapper(&self) -> &ManifestWrapper {
        &self.wrapper
    }

    pub fn first_match(&self) -> bool {
        self.first_match
    }

    pub fn entrypoint(&self) -> Option<&str> {
        self.entrypoint.as_deref()
    }

    pub fn capture_stdout(&self) -> bool {
        self.capture_stdout
    }

    pub fn skip_stdout_check(&self) -> bool {
        self.skip_stdout_check
    }

    pub fn skip_stdout_reason(&self) -> Option<&str> {
        self.skip_stdout_reason.as_deref()
    }

    pub fn standalone(&self) -> Option<bool> {
        self.standalone
    }
}

/// فهرس المقتطفات التصريحي الكامل لحزمة أمثلة واحدة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnippetManifest {
    pub lessons_dir: String,
    pub snippets: Vec<ManifestSnippetSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TomlValue {
    Str(String),
    Bool(bool),
    StrList(Vec<String>),
    PairList(Vec<(String, String)>),
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn line_no(&self) -> usize {
        self.bytes
            .get(..self.pos)
            .unwrap_or(self.bytes)
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1
    }

    fn err(&self, msg: impl Into<String>) -> String {
        format!("snippets.toml:{}: {}", self.line_no(), msg.into())
    }

    fn skip_ws_inline(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_ws_and_comments(&mut self) {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                b'#' => {
                    while self.peek().is_some_and(|c| c != b'\n') {
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(self.err("unterminated escape sequence"));
                };
                match esc {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    other => {
                        return Err(self.err(format!("unsupported escape `\\{}`", other as char)));
                    }
                }
                self.pos += 1;
                continue;
            }
            let ch = self
                .src
                .get(self.pos..)
                .and_then(|s| s.chars().next())
                .ok_or_else(|| self.err("invalid UTF-8"))?;
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(self.err("unterminated basic string"))
    }

    fn parse_literal_string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening '\''
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' {
                let s = self
                    .src
                    .get(start..self.pos)
                    .ok_or_else(|| self.err("invalid literal string bounds"))?
                    .to_owned();
                self.pos += 1;
                return Ok(s);
            }
            if b == b'\n' {
                return Err(self.err("unterminated literal string"));
            }
            self.pos += 1;
        }
        Err(self.err("unterminated literal string"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments();
        match self.peek() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            Some(_) => Err(self.err("expected quoted string")),
            None => Err(self.err("expected string")),
        }
    }

    fn parse_array(&mut self) -> Result<TomlValue, String> {
        self.pos += 1; // '['
        self.skip_ws_and_comments();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(TomlValue::StrList(Vec::new()));
        }
        if self.peek() == Some(b'[') {
            let mut pairs = Vec::new();
            loop {
                self.skip_ws_and_comments();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(TomlValue::PairList(pairs));
                }
                if self.peek() != Some(b'[') {
                    return Err(self.err("expected `[from, to]` replacement pair"));
                }
                self.pos += 1;
                let from = self.parse_string()?;
                self.skip_ws_and_comments();
                if self.peek() != Some(b',') {
                    return Err(self.err("expected `,` in replacement pair"));
                }
                self.pos += 1;
                let to = self.parse_string()?;
                self.skip_ws_and_comments();
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws_and_comments();
                }
                if self.peek() != Some(b']') {
                    return Err(self.err("expected `]` closing replacement pair"));
                }
                self.pos += 1;
                pairs.push((from, to));
                self.skip_ws_and_comments();
                if self.peek() == Some(b',') {
                    self.pos += 1;
                }
            }
        }
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(TomlValue::StrList(items));
            }
            items.push(self.parse_string()?);
            self.skip_ws_and_comments();
            if self.peek() == Some(b',') {
                self.pos += 1;
            }
        }
    }

    fn parse_value(&mut self) -> Result<TomlValue, String> {
        self.skip_ws_inline();
        let Some(b) = self.peek() else {
            return Err(self.err("expected value"));
        };
        match b {
            b'"' => Ok(TomlValue::Str(self.parse_basic_string()?)),
            b'\'' => Ok(TomlValue::Str(self.parse_literal_string()?)),
            b'[' => self.parse_array(),
            _ => {
                let start = self.pos;
                while self
                    .peek()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    self.pos += 1;
                }
                let raw = self
                    .src
                    .get(start..self.pos)
                    .ok_or_else(|| self.err("invalid value bounds"))?;
                match raw {
                    "true" => Ok(TomlValue::Bool(true)),
                    "false" => Ok(TomlValue::Bool(false)),
                    other => Err(self.err(format!("unexpected value `{other}`"))),
                }
            }
        }
    }

    fn parse_key(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.err("expected key"));
        }
        self.src
            .get(start..self.pos)
            .map(str::to_owned)
            .ok_or_else(|| self.err("invalid key bounds"))
    }
}

#[derive(Default)]
struct RawSnippet {
    module: Option<String>,
    lesson: Option<String>,
    needles: Vec<String>,
    strip_tokio_main: bool,
    auto_pub_crate: bool,
    first_match: bool,
    wrapper: Option<String>,
    run_from: Option<String>,
    return_expr: Option<String>,
    return_ty: Option<String>,
    replacements: Vec<(String, String)>,
    entrypoint: Option<String>,
    capture_stdout: bool,
    skip_stdout_check: bool,
    skip_stdout_reason: Option<String>,
    standalone: Option<bool>,
}

impl RawSnippet {
    fn into_spec(self, index: usize) -> Result<ManifestSnippetSpec, String> {
        let module_name = self
            .module
            .ok_or_else(|| format!("snippet #{index} missing required `module`"))?;
        let lesson_file = self
            .lesson
            .ok_or_else(|| format!("snippet `{module_name}` missing required `lesson`"))?;
        if self.needles.is_empty() {
            return Err(format!(
                "snippet `{module_name}` missing non-empty `needles`"
            ));
        }
        let wrapper = match self.wrapper.as_deref().unwrap_or("module") {
            "module" => ManifestWrapper::Module,
            "run_fn" => ManifestWrapper::RunFn,
            "raw_only" => ManifestWrapper::RawOnly,
            "module_and_run_from" => {
                let marker = self.run_from.ok_or_else(|| {
                    format!(
                        "snippet `{module_name}` wrapper `module_and_run_from` requires `run_from`"
                    )
                })?;
                ManifestWrapper::ModuleAndRunFrom(marker)
            }
            "auto_module_and_run" => {
                if self.run_from.is_some() {
                    return Err(format!(
                        "snippet `{module_name}` wrapper `auto_module_and_run` does not accept `run_from`"
                    ));
                }
                ManifestWrapper::AutoModuleAndRun
            }
            "run_fn_return" => {
                let return_expr = self.return_expr.ok_or_else(|| {
                    format!(
                        "snippet `{module_name}` wrapper `run_fn_return` requires `return_expr`"
                    )
                })?;
                let return_ty = self.return_ty.ok_or_else(|| {
                    format!("snippet `{module_name}` wrapper `run_fn_return` requires `return_ty`")
                })?;
                ManifestWrapper::RunFnReturn {
                    return_expr,
                    return_ty,
                }
            }
            other => {
                return Err(format!(
                    "snippet `{module_name}` has unknown wrapper `{other}`"
                ));
            }
        };
        for (from, to) in &self.replacements {
            if let Some(reason) = crate::attributes::is_forbidden_attr_strip_target(from, to) {
                return Err(format!(
                    "snippet `{module_name}` has forbidden replacement ({reason}): `{from}` -> `{to}`"
                ));
            }
        }
        if self.skip_stdout_check {
            let valid_reason = self
                .skip_stdout_reason
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty());
            if !valid_reason {
                return Err(format!(
                    "snippet `{module_name}` with `skip_stdout_check = true` requires a non-empty `skip_stdout_reason`"
                ));
            }
        } else if self.skip_stdout_reason.is_some() {
            return Err(format!(
                "snippet `{module_name}` sets `skip_stdout_reason` without `skip_stdout_check = true`"
            ));
        }
        Ok(ManifestSnippetSpec {
            module_name,
            lesson_file,
            required_needles: self.needles,
            strip_tokio_main: self.strip_tokio_main,
            auto_pub_crate: self.auto_pub_crate,
            replacements: self.replacements,
            wrapper,
            first_match: self.first_match,
            entrypoint: self.entrypoint,
            capture_stdout: self.capture_stdout,
            skip_stdout_check: self.skip_stdout_check,
            skip_stdout_reason: self.skip_stdout_reason,
            standalone: self.standalone,
        })
    }
}

fn apply_snippet_field(raw: &mut RawSnippet, key: &str, val: TomlValue) -> Result<(), String> {
    match (key, val) {
        ("module", TomlValue::Str(s)) => raw.module = Some(s),
        ("lesson", TomlValue::Str(s)) => raw.lesson = Some(s),
        ("needles", TomlValue::StrList(v)) => raw.needles = v,
        ("strip_tokio_main", TomlValue::Bool(b)) => raw.strip_tokio_main = b,
        ("auto_pub_crate", TomlValue::Bool(b)) => raw.auto_pub_crate = b,
        ("first_match", TomlValue::Bool(b)) => raw.first_match = b,
        ("wrapper", TomlValue::Str(s)) => raw.wrapper = Some(s),
        ("run_from", TomlValue::Str(s)) => raw.run_from = Some(s),
        ("return_expr", TomlValue::Str(s)) => raw.return_expr = Some(s),
        ("return_ty", TomlValue::Str(s)) => raw.return_ty = Some(s),
        ("replacements", TomlValue::PairList(p)) => raw.replacements = p,
        ("replacements", TomlValue::StrList(v)) if v.is_empty() => raw.replacements = Vec::new(),
        ("entrypoint", TomlValue::Str(s)) => raw.entrypoint = Some(s),
        ("capture_stdout", TomlValue::Bool(b)) => raw.capture_stdout = b,
        ("skip_stdout_check", TomlValue::Bool(b)) => raw.skip_stdout_check = b,
        ("skip_stdout_reason", TomlValue::Str(s)) => raw.skip_stdout_reason = Some(s),
        ("standalone", TomlValue::Bool(b)) => raw.standalone = Some(b),
        (k, _) => {
            return Err(format!(
                "invalid key or value type for `{k}` in [[snippet]]"
            ));
        }
    }
    Ok(())
}

/// يحلّل نص فهرس `snippets.toml` التصريحي بلا أي تبعيات خارجية.
pub fn parse_snippet_manifest(src: &str) -> Result<SnippetManifest, String> {
    let mut parser = Parser::new(src);
    let mut lessons_dir: Option<String> = None;
    let mut current: Option<RawSnippet> = None;
    let mut snippets = Vec::new();

    loop {
        parser.skip_ws_and_comments();
        if parser.pos >= parser.bytes.len() {
            break;
        }
        if parser
            .src
            .get(parser.pos..)
            .is_some_and(|rest| rest.starts_with("[[snippet]]"))
        {
            if let Some(raw) = current.take() {
                snippets.push(raw.into_spec(snippets.len())?);
            }
            parser.pos += "[[snippet]]".len();
            current = Some(RawSnippet::default());
            continue;
        }
        let key = parser.parse_key()?;
        parser.skip_ws_inline();
        if parser.peek() != Some(b'=') {
            return Err(parser.err(format!("expected `=` after key `{key}`")));
        }
        parser.pos += 1;
        let val = parser.parse_value()?;
        if let Some(raw) = current.as_mut() {
            apply_snippet_field(raw, &key, val).map_err(|e| parser.err(e))?;
        } else if key == "lessons_dir" {
            let TomlValue::Str(s) = val else {
                return Err(parser.err("`lessons_dir` must be a string"));
            };
            lessons_dir = Some(s);
        } else {
            return Err(parser.err(format!("unexpected top-level key `{key}`")));
        }
    }

    if let Some(raw) = current.take() {
        snippets.push(raw.into_spec(snippets.len())?);
    }
    let lessons_dir =
        lessons_dir.ok_or_else(|| "snippets.toml: missing `lessons_dir`".to_owned())?;
    Ok(SnippetManifest {
        lessons_dir,
        snippets,
    })
}

/// يقرأ ملف فهرس `snippets.toml` ويولّد جميع وحدات المقتطفات في `out_dir` مع إصدار
/// `cargo::rerun-if-changed=` لملف الفهرس وملف `build.rs` وكل ملف درس مشار إليه.
#[expect(
    clippy::panic,
    reason = "build-script harness fails the build explicitly when snippets.toml cannot be read or parsed"
)]
pub fn emit_snippet_modules_from_manifest(
    manifest_dir: &Path,
    manifest_path: &Path,
    out_dir: &Path,
) {
    crate::emit_rerun_if_changed("build.rs");
    crate::emit_rerun_if_changed(manifest_path);

    let text = fs::read_to_string(manifest_path).unwrap_or_else(|err| {
        panic!(
            "rl-snippet-harness: failed to read manifest {}: {err}",
            manifest_path.display()
        )
    });
    let parsed = parse_snippet_manifest(&text).unwrap_or_else(|err| {
        panic!(
            "rl-snippet-harness: failed to parse manifest {}: {err}",
            manifest_path.display()
        )
    });

    let lessons_dir = manifest_dir.join(&parsed.lessons_dir);
    crate::emit_manifest_specs(&lessons_dir, out_dir, &parsed.snippets);
}
