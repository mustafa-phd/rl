//! استخراج تعليقات المخرجات المتوقّعة تحت `println!` ورصد علامة `nondeterministic-stdout`.

const NON_OUTPUT_COMMENT_PREFIXES: &[&str] = &[
    "❌",
    "SAFETY:",
    "verify:",
    "[خارجي:",
    "[أداة:",
    "[توضيحي:",
    "[no_std:",
];

fn strip_output_label_prefix(text: &str) -> &str {
    for prefix in ["الناتج المتوقّع", "الناتج المتوقع", "الناتج", "المخرج"]
    {
        if let Some(rest) = text.strip_prefix(prefix) {
            let trimmed = rest.trim_start();
            if let Some(after_colon) = trimmed.strip_prefix(':') {
                return after_colon.trim_start();
            }
        }
    }
    if text.len() >= 6 && text.as_bytes()[..6].eq_ignore_ascii_case(b"output") {
        let rest = text[6..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            return after_colon.trim_start();
        }
    }
    text
}

fn clean_expected_stdout_comment(raw_comment: &str) -> Option<String> {
    let trimmed = raw_comment.trim();
    if trimmed.is_empty() {
        return None;
    }
    if NON_OUTPUT_COMMENT_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return None;
    }
    let cleaned = strip_output_label_prefix(trimmed);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_owned())
    }
}

fn skip_string_or_char(src: &str, bytes: &[u8], i: usize) -> Option<usize> {
    let n = bytes.len();
    let b = bytes[i];
    let prev_id = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
    if !prev_id && matches!(b, b'r' | b'b' | b'c') {
        let p = i + usize::from(matches!(b, b'b' | b'c'));
        if p < n && bytes[p] == b'r' {
            let mut q = p + 1;
            while q < n && bytes[q] == b'#' {
                q += 1;
            }
            if q < n && bytes[q] == b'"' {
                let hashes = q - p - 1;
                let mut j = q + 1;
                while j < n {
                    if bytes[j] == b'"'
                        && j + hashes < n
                        && bytes[j + 1..j + 1 + hashes].iter().all(|&c| c == b'#')
                    {
                        return Some(j + 1 + hashes);
                    }
                    j += 1;
                }
                return Some(n);
            }
        }
        if matches!(b, b'b' | b'c') && i + 1 < n && bytes[i + 1] == b'"' {
            let mut j = i + 2;
            while j < n && bytes[j] != b'"' {
                j += if bytes[j] == b'\\' { 2 } else { 1 };
            }
            return Some((j + 1).min(n));
        }
    }
    if b == b'"' {
        let mut j = i + 1;
        while j < n && bytes[j] != b'"' {
            j += if bytes[j] == b'\\' { 2 } else { 1 };
        }
        return Some((j + 1).min(n));
    }
    if b == b'\'' {
        if i + 1 < n && bytes[i + 1] == b'\\' {
            if let Some(rel_end) = src[i + 3..].find('\'')
                && !src[i..i + 3 + rel_end].contains('\n')
            {
                return Some(i + 3 + rel_end + 1);
            }
        } else if i + 2 < n && bytes[i + 2] == b'\'' && bytes[i + 1] != b'\n' {
            return Some(i + 3);
        }
    }
    None
}

fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        if let Some(next_i) = skip_string_or_char(line, bytes, i) {
            i = next_i;
            continue;
        }
        i += 1;
    }
    line
}

fn find_println_open_col(code_part: &str) -> Option<usize> {
    let bytes = code_part.as_bytes();
    let needle = b"println!";
    let mut offset = 0usize;
    while let Some(pos) = code_part[offset..].find("println!") {
        let abs = offset + pos;
        let prev_ok =
            abs == 0 || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_');
        if prev_ok {
            let mut j = abs + needle.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && matches!(bytes[j], b'(' | b'[' | b'{') {
                return Some(j);
            }
        }
        offset = abs + needle.len();
    }
    None
}

fn find_macro_call_end_line(lines: &[&str], start_idx: usize, open_col: usize) -> usize {
    let src = lines[start_idx..].join("\n");
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = open_col;
    let mut depth = 0usize;
    while i < n {
        let b = bytes[i];
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            match src[i + 2..].find('\n') {
                Some(nl) => i = i + 2 + nl + 1,
                None => return start_idx,
            }
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let mut cd = 1usize;
            i += 2;
            while i < n && cd > 0 {
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    cd += 1;
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    cd -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if let Some(next_i) = skip_string_or_char(&src, bytes, i) {
            i = next_i;
            continue;
        }
        if matches!(b, b'(' | b'[' | b'{') {
            depth += 1;
        } else if matches!(b, b')' | b']' | b'}') {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                let newlines = bytes[..i].iter().filter(|&&c| c == b'\n').count();
                return start_idx + newlines;
            }
        }
        i += 1;
    }
    start_idx
}

/// يستخرج أسطر المخرجات المتوقّعة من تعليقات `// ...` الموضوعة مباشرة تحت استدعاءات `println!`
/// (أو التعليق السطري المرافق لسطر `println!` إن لم توجد تعليقات مستقلة أسفله).
pub fn extract_expected_stdout_lines(body: &str) -> Vec<String> {
    let lines: Vec<&str> = body.lines().collect();
    let mut expected = Vec::new();
    let mut idx = 0usize;
    while idx < lines.len() {
        let code_part = strip_line_comment(lines[idx]);
        let Some(open_col) = find_println_open_col(code_part) else {
            idx += 1;
            continue;
        };
        let end_idx = find_macro_call_end_line(&lines, idx, open_col);
        let tail_end = (end_idx + 4).min(lines.len());
        let has_process_exit = lines[end_idx + 1..tail_end]
            .iter()
            .any(|l| l.contains("process::exit("));
        if has_process_exit && lines[idx].starts_with([' ', '\t']) {
            idx = end_idx + 1;
            continue;
        }
        let mut next_idx = end_idx + 1;
        while next_idx < lines.len() && lines[next_idx].trim().is_empty() {
            next_idx += 1;
        }
        let mut below_comments = Vec::new();
        let mut scan_idx = next_idx;
        while scan_idx < lines.len() {
            let trimmed = lines[scan_idx].trim();
            let Some(rest) = trimmed.strip_prefix("//") else {
                break;
            };
            if let Some(cleaned) = clean_expected_stdout_comment(rest) {
                below_comments.push(cleaned);
            }
            scan_idx += 1;
        }
        if !below_comments.is_empty() {
            expected.extend(below_comments);
            idx = scan_idx;
            continue;
        }
        let end_line = lines[end_idx];
        let end_code_len = strip_line_comment(end_line).trim_end().len();
        if let Some(rel) = end_line[end_code_len..].find("//") {
            let comment_start = end_code_len + rel + 2;
            if let Some(cleaned) = clean_expected_stdout_comment(&end_line[comment_start..]) {
                expected.push(cleaned);
            }
        }
        idx = end_idx + 1;
    }
    expected
}

fn is_nondeterministic_html_comment(line: &str) -> bool {
    let trimmed = line.trim();
    let Some(inner) = trimmed
        .strip_prefix("<!--")
        .and_then(|s| s.strip_suffix("-->"))
    else {
        return false;
    };
    let inner = inner.trim();
    let Some(rest) = inner.strip_prefix("verify:").or_else(|| {
        if inner.len() >= 7 && inner.as_bytes()[..7].eq_ignore_ascii_case(b"verify:") {
            Some(&inner[7..])
        } else {
            None
        }
    }) else {
        return false;
    };
    rest.trim().eq_ignore_ascii_case("nondeterministic-stdout")
}

/// يتحقق ما إذا كان المقتطف يحمل علامة استثناء للمخرجات غير الحتمية (`nondeterministic-stdout`)
/// سواء بتعليق `// verify: nondeterministic-stdout` داخل الكتلة أو تعليق HTML يسبق السياج مباشرة.
pub fn has_nondeterministic_stdout_marker(md: &str, raw_block: &str) -> bool {
    for line in raw_block.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("//") {
            let rest = rest.trim_start();
            if rest.len() >= 7 && rest.as_bytes()[..7].eq_ignore_ascii_case(b"verify:") {
                let after = rest[7..].trim_start();
                if after.len() >= 23
                    && after.as_bytes()[..23].eq_ignore_ascii_case(b"nondeterministic-stdout")
                {
                    return true;
                }
            }
        }
    }
    let md_start = md.as_ptr() as usize;
    let block_start = raw_block.as_ptr() as usize;
    let offset = if block_start >= md_start && block_start <= md_start + md.len() {
        Some(block_start - md_start)
    } else {
        md.find(raw_block)
    };
    let Some(offset) = offset else {
        return false;
    };
    let prefix = &md[..offset];
    let mut lines_before = prefix.lines().rev();
    let _fence = lines_before.next();
    for prev in lines_before {
        if prev.trim().is_empty() {
            continue;
        }
        return is_nondeterministic_html_comment(prev);
    }
    false
}
