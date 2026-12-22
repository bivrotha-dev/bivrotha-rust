//! Identifier helpers (shared vectors: sdk/conformance.d/dx-sdk-helpers.json, run by every SDK).
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

const SENSITIVE: [&str; 10] = [
    "password", "passwd", "secret", "token", "ssn", "cvv", "cvc", "cardnumber", "authorization", "apikey",
];

/// Trimmed, lower-cased address; for gmail.com and googlemail.com also without dots and `+tag`. `None` when it is not an address.
pub fn normalize_email(raw: &str) -> Option<String> {
    let s = raw.trim().to_lowercase();
    let at = s.find('@')?;
    if at < 1 || Some(at) != s.rfind('@') || s.chars().any(char::is_whitespace) {
        return None;
    }
    let (mut local, mut domain) = (s[..at].to_string(), s[at + 1..].to_string());
    if !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
        return None;
    }
    if domain == "gmail.com" || domain == "googlemail.com" {
        local = local.split('+').next().unwrap_or("").replace('.', "");
        domain = "gmail.com".into();
        if local.is_empty() {
            return None;
        }
    }
    Some(format!("{local}@{domain}"))
}

/// E.164 (`+14155552671`) or `None`. A number without `+` or `00` needs `default_calling_code` (digits, e.g. "44");
/// its one leading 0 is dropped, except for code 1.
pub fn normalize_phone(raw: &str, default_calling_code: Option<&str>) -> Option<String> {
    let s = raw.trim();
    if !s.chars().enumerate().all(|(i, c)| c.is_ascii_digit() || c.is_whitespace() || "().-".contains(c) || (i == 0 && c == '+')) {
        return None;
    }
    let mut digits: String = s.chars().filter(char::is_ascii_digit).collect();
    if s.starts_with('+') {
    } else if let Some(rest) = digits.strip_prefix("00") {
        digits = rest.to_string();
    } else if let Some(cc) = default_calling_code.filter(|c| (1..=3).contains(&c.len()) && c.chars().all(|d| d.is_ascii_digit())) {
        let national = if cc == "1" { digits.as_str() } else { digits.strip_prefix('0').unwrap_or(&digits) };
        digits = format!("{cc}{national}");
    } else {
        return None;
    }
    let ok = (8..=15).contains(&digits.len()) && !digits.starts_with('0');
    ok.then(|| format!("+{digits}"))
}

/// SHA-256 (lower-case hex) of the normalized email or phone (`kind` is "email" or "phone"), the form ad
/// platforms match on; `None` when it does not normalize or `kind` is neither.
pub fn hash_identifier(kind: &str, raw: &str, default_calling_code: Option<&str>) -> Option<String> {
    let v = match kind {
        "email" => normalize_email(raw)?,
        "phone" => normalize_phone(raw, default_calling_code)?,
        _ => return None,
    };
    Some(Sha256::digest(v.as_bytes()).iter().map(|b| format!("{b:02x}")).collect())
}

fn scrub_text(s: &str) -> String {
    // `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}` without a regex dependency: widen around each @
    let b = s.as_bytes();
    let local = |c: u8| c.is_ascii_alphanumeric() || b"._%+-".contains(&c);
    let host = |c: u8| c.is_ascii_alphanumeric() || b".-".contains(&c);
    let (mut out, mut i, mut copied) = (String::new(), 0, 0);
    while i < b.len() {
        if b[i] == b'@' {
            let mut start = i;
            while start > copied && local(b[start - 1]) {
                start -= 1;
            }
            let mut end = i + 1;
            while end < b.len() && host(b[end]) {
                end += 1;
            }
            // the host must end in `.` + 2 or more letters (backtrack over a trailing run of . and -)
            let dom = &s[i + 1..end];
            let tld_ok = |d: &str| d.rfind('.').is_some_and(|p| p > 0 && d.len() - p - 1 >= 2 && d[p + 1..].bytes().all(|c| c.is_ascii_alphabetic()));
            let mut d = dom;
            while !d.is_empty() && !tld_ok(d) {
                d = &d[..d.len() - 1];
            }
            if start < i && !d.is_empty() {
                out.push_str(&s[copied..start]);
                out.push_str("[email]");
                copied = i + 1 + d.len();
                i = copied;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&s[copied..]);
    out
}

/// A copy with sensitive keys set to `"[redacted]"` and email addresses in text to `"[email]"`.
pub fn scrub_pii(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(scrub_text(s)),
        Value::Array(a) => Value::Array(a.iter().map(scrub_pii).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| {
                    let key = k.to_lowercase().replace(['_', '-'], "");
                    let hit = SENSITIVE.iter().any(|w| key.contains(w));
                    (k.clone(), if hit { Value::String("[redacted]".into()) } else { scrub_pii(v) })
                })
                .collect::<Map<_, _>>(),
        ),
        _ => v.clone(),
    }
}
