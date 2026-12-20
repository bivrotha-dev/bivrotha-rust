//! Flags ruleset v2 evaluation, mirroring engine/crates/experiment and sdk/py/bivrotha/flags.py.
//! Pure: no I/O. sdk/flags-v2-vectors.json pins every SDK to the same answers.

use serde_json::{json, Value};

/// FNV-1a 64 over salt, flag and subject (each followed by 0xff); top 53 bits as [0, 1).
pub fn bucket(salt: &str, flag: &str, subject: &str) -> f64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in [salt, flag, subject] {
        for b in part.bytes().chain(std::iter::once(0xff)) {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    (h >> 11) as f64 / (1u64 << 53) as f64
}

/// JSON equality: numbers by value, never a bool against a number.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Number(_), _) | (_, Value::Number(_)) => false,
        _ => a == b,
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// RFC 3339 to Unix ms; `None` when malformed (the bound is then ignored, like the engine).
pub fn parse_rfc3339_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = s.get(r)?;
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse().ok())?
    };
    let (y, mo, d, h, mi, se) = (
        n(0..4)?,
        n(5..7)?,
        n(8..10)?,
        n(11..13)?,
        n(14..16)?,
        n(17..19)?,
    );
    let mut rest = &s[19..];
    let mut ms = 0;
    if let Some(f) = rest.strip_prefix('.') {
        let digits = f.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        ms = format!("{:0<3}", &f[..digits.min(3)]).parse().ok()?;
        rest = &f[digits..];
    }
    let off = match rest {
        "Z" | "z" => 0,
        _ => {
            let rb = rest.as_bytes();
            if rb.len() != 6 || !matches!(rb[0], b'+' | b'-') || rb[3] != b':' {
                return None;
            }
            let (oh, om) = (n(s.len() - 5..s.len() - 3)?, n(s.len() - 2..s.len())?);
            let v = oh * 3600 + om * 60;
            if rb[0] == b'-' {
                -v
            } else {
                v
            }
        }
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mo)
        || d < 1
        || d > dim[(mo - 1) as usize]
        || h > 23
        || mi > 59
        || se > 59
    {
        return None;
    }
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - off;
    Some(secs * 1000 + ms)
}

/// One targeting condition; a missing attribute only satisfies the negative operators.
pub fn matches(c: &Value, ctx: &Value) -> bool {
    let attr = c["attr"].as_str().unwrap_or("");
    let op = c["op"].as_str().unwrap_or("");
    let want = &c["value"];
    let actual = match attr {
        "audience" => json!(ctx["segments"].as_array().cloned().unwrap_or_default()),
        "environment" => ctx["environment"].clone(),
        "subject" => json!(ctx["subject"].as_str().unwrap_or("")),
        a if a.starts_with("trait.") => ctx["traits"][&a[6..]].clone(),
        _ => Value::Null,
    };
    let missing = actual.is_null();
    match op {
        "exists" | "known" => return !missing,
        "not_exists" | "unknown" => return missing,
        _ => {}
    }
    let wants: Vec<&Value> = match want {
        Value::Array(a) => a.iter().collect(),
        w => vec![w],
    };
    let any_in = |a: &Value| match a {
        Value::Array(xs) => xs.iter().any(|x| wants.iter().any(|w| same(x, w))),
        x => wants.iter().any(|w| same(x, w)),
    };
    if op == "not_in" || op == "neq" {
        return missing || !any_in(&actual);
    }
    if missing {
        return false;
    }
    match op {
        "in" | "eq" => any_in(&actual),
        "gt" | "gte" | "lt" | "lte" => {
            let o = match (&actual, want) {
                (Value::Number(a), Value::Number(w)) => a.as_f64().partial_cmp(&w.as_f64()),
                (Value::String(a), Value::String(w)) => Some(a.cmp(w)),
                _ => None,
            };
            let Some(o) = o else { return false };
            match op {
                "gt" => o.is_gt(),
                "gte" => o.is_ge(),
                "lt" => o.is_lt(),
                _ => o.is_le(),
            }
        }
        "contains" => match (&actual, want) {
            (Value::String(a), Value::String(w)) => a.contains(w.as_str()),
            (Value::String(_), _) => false,
            (Value::Array(xs), w) => xs.iter().any(|x| same(x, w)),
            _ => false,
        },
        _ => false,
    }
}

/// A decision: the variant key, its typed value, and whether it was a random assignment.
#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub variant: String,
    pub value: Value,
    pub exposure: bool,
    /// `evaluated`, `default`, `no_consent` or `unknown_flag` (empty from [`evaluate`]).
    pub reason: &'static str,
}

impl Decision {
    pub(crate) fn miss(fallback: &str, reason: &'static str) -> Self {
        Decision {
            variant: fallback.into(),
            value: json!(fallback),
            exposure: false,
            reason,
        }
    }

    /// `{variant, value, exposure}`, the shape of the shared vectors.
    pub fn to_json(&self) -> Value {
        json!({"variant": self.variant, "value": self.value, "exposure": self.exposure})
    }
}

/// `ctx` is a JSON object: subject, personalization, segments, traits, environment, now (Unix ms;
/// absent = no schedule), the shape of the shared vectors.
pub fn evaluate(flag: &Value, ctx: &Value) -> Decision {
    let empty = vec![];
    let variants = flag["variants"].as_array().unwrap_or(&empty);
    let weight = |v: &Value| v["weight"].as_f64().unwrap_or(0.0);
    let decide = |key: &str, exposure: bool| {
        let v = variants
            .iter()
            .find(|x| x["key"].as_str() == Some(key))
            .map(|x| &x["value"]);
        let value = match v {
            Some(v) if !v.is_null() => v.clone(),
            _ => json!(key),
        };
        Decision {
            variant: key.into(),
            value,
            exposure,
            reason: "",
        }
    };
    let dflt = decide(flag["default_variant"].as_str().unwrap_or("control"), false);
    let total: f64 = variants.iter().map(weight).sum();
    let subject = ctx["subject"].as_str().unwrap_or("");
    if ctx["personalization"] != json!(true)
        || flag["enabled"] != json!(true)
        || total == 0.0
        || subject.is_empty()
    {
        return dflt;
    }
    if let Some(envs) = flag["environments"].as_array() {
        if !envs.is_empty()
            && !envs
                .iter()
                .any(|e| same(e, &ctx["environment"]) && !e.is_null())
        {
            return dflt;
        }
    }
    if let Some(now) = ctx["now"].as_f64() {
        let bound = |k: &str| flag[k].as_str().and_then(parse_rfc3339_ms);
        if bound("start_at").is_some_and(|s| now < s as f64)
            || bound("end_at").is_some_and(|e| now >= e as f64)
        {
            return dflt;
        }
    }
    let key = flag["key"].as_str().unwrap_or("");
    let split = |pct: f64| {
        if bucket("rollout", key, subject) * 100.0 >= pct.clamp(0.0, 100.0) {
            return dflt.clone();
        }
        let mut at = bucket("variant", key, subject) * total;
        for v in variants {
            if at < weight(v) {
                return decide(v["key"].as_str().unwrap_or(""), true);
            }
            at -= weight(v);
        }
        dflt.clone()
    };
    for r in flag["rules"].as_array().unwrap_or(&empty) {
        if !r["conditions"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .all(|c| matches(c, ctx))
        {
            continue;
        }
        if let Some(v) = r["variant"].as_str() {
            return decide(v, false);
        }
        return split(r["rollout_pct"].as_f64().unwrap_or(100.0));
    }
    if let Some(aud) = flag["audience"].as_str().filter(|a| !a.is_empty()) {
        if !ctx["segments"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .any(|s| s.as_str() == Some(aud))
        {
            return dflt;
        }
    }
    split(flag["rollout_pct"].as_f64().unwrap_or(100.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_v2_vectors() {
        let dir = env!("CARGO_MANIFEST_DIR");
        let raw = std::fs::read_to_string(format!("{dir}/testdata/flags-v2-vectors.json"))
            .or_else(|_| std::fs::read_to_string(format!("{dir}/../flags-v2-vectors.json")))
            .expect("flags-v2-vectors.json");
        let v: Value = serde_json::from_str(&raw).unwrap();
        for b in v["bucket"].as_array().unwrap() {
            let got = bucket(
                b["salt"].as_str().unwrap(),
                b["flag"].as_str().unwrap(),
                b["subject"].as_str().unwrap(),
            );
            assert_eq!(format!("{got:.12}"), b["value"].as_str().unwrap());
        }
        let flags = v["flags"].as_array().unwrap();
        for c in v["cases"].as_array().unwrap() {
            let f = flags.iter().find(|f| f["key"] == c["flag"]).unwrap();
            assert_eq!(
                evaluate(f, &c["ctx"]).to_json(),
                c["expect"],
                "{}",
                c["name"]
            );
        }
    }

    #[test]
    fn rfc3339() {
        let start = parse_rfc3339_ms("2026-12-17T10:00:00Z").unwrap();
        assert_eq!(start, 1_797_501_600_000);
        assert_eq!(
            parse_rfc3339_ms("2026-12-18T10:00:00.500+01:00"),
            Some(start + 23 * 3_600_000 + 500)
        );
        assert_eq!(parse_rfc3339_ms("2026-13-01T00:00:00Z"), None);
    }
}
