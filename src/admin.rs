//! Plumbing of the generated management methods (`admin_gen.rs`); see sdk/go/gen/mgmt_ops.json.
use super::*;

/// Where an op's params go: the query string, the JSON body (outside `query`), or all of them as the body.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Body {
    None,
    Rest,
    Whole,
}

pub(crate) struct MgmtOpt {
    pub body: Body,
    /// Body::Rest: the params that go to the query string instead of the body.
    pub query: &'static [&'static str],
    pub fixed: &'static [(&'static str, &'static str)],
    /// param name -> wire name (query)
    pub rename: &'static [(&'static str, &'static str)],
    /// params normalised to ISO-8601 UTC with milliseconds
    pub time: &'static [&'static str],
    /// JSON object text of default params
    pub defaults: &'static str,
}

pub(crate) const NONE: MgmtOpt = MgmtOpt {
    body: Body::None,
    query: &[],
    fixed: &[],
    rename: &[],
    time: &[],
    defaults: "",
};

/// A query value: a list is comma-joined; null is left out.
fn qstr(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Array(a) => Some(a.iter().filter_map(qstr).collect::<Vec<_>>().join(",")),
        other => Some(other.to_string()),
    }
}

fn num(s: &str, a: usize, b: usize) -> Option<i64> {
    s.get(a..b)?.parse().ok()
}

/// An RFC 3339 time as UTC with milliseconds (no date crate); None when it does not parse.
fn iso_ms(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d) = (num(s, 0, 4)?, num(s, 5, 7)?, num(s, 8, 10)?);
    let (h, mi, sec) = (num(s, 11, 13)?, num(s, 14, 16)?, num(s, 17, 19)?);
    let mut rest = s.get(19..)?;
    let mut ms = 0;
    if let Some(r) = rest.strip_prefix('.') {
        let digits: String = r.chars().take_while(char::is_ascii_digit).collect();
        ms = format!("{digits:0<3}")[..3].parse::<i64>().ok()?;
        rest = &r[digits.len()..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) => {
            let sign = if rest.starts_with('-') { -1 } else { 1 };
            sign * (num(rest, 1, 3)? * 3600 + num(rest, 4, 6)? * 60)
        }
        _ => return None,
    };
    // Howard Hinnant's days_from_civil, then civil_from_days back.
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let secs = (era * 146_097 + doe - 719_468) * 86_400 + h * 3600 + mi * 60 + sec - offset;
    let (days, sod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    ))
}

fn params(p: &Value, o: &MgmtOpt) -> Map<String, Value> {
    let mut m = Map::new();
    if !o.defaults.is_empty() {
        if let Ok(Value::Object(d)) = serde_json::from_str(o.defaults) {
            m.extend(d);
        }
    }
    if let Some(x) = p.as_object() {
        for (k, v) in x {
            m.insert(k.clone(), v.clone());
        }
    }
    for k in o.time {
        let t = match m.get(*k) {
            Some(Value::String(s)) => iso_ms(s),
            _ => None,
        };
        if let Some(t) = t {
            m.insert((*k).to_string(), Value::String(t));
        }
    }
    m
}

/// The query string params; with `rest` only the params named in `o.query` go to it.
fn query_pairs(m: &Map<String, Value>, o: &MgmtOpt, rest: bool) -> Vec<(String, String)> {
    let mut q: Vec<(String, String)> = o
        .fixed
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    for (k, v) in m {
        if rest && !o.query.contains(&k.as_str()) {
            continue;
        }
        if let Some(s) = qstr(v) {
            let wire = o
                .rename
                .iter()
                .find(|(a, _)| *a == k.as_str())
                .map_or(k.as_str(), |(_, b)| *b);
            q.push((wire.to_string(), s));
        }
    }
    q
}

impl Client {
    /// One management call: path ids fill the `{}` holes; see [`Body`] for where `p` goes.
    pub(crate) fn mgmt_call(
        &self,
        method: &str,
        path: &str,
        args: &[&str],
        p: &Value,
        o: &MgmtOpt,
    ) -> Result<Value> {
        let mut path = path.to_string();
        for a in args {
            path = path.replacen("{}", &pct(a), 1);
        }
        let m = params(p, o);
        let q = query_pairs(&m, o, o.body != Body::None);
        let qr: Vec<(&str, Option<&str>)> = q
            .iter()
            .map(|(k, v)| (k.as_str(), Some(v.as_str())))
            .collect();
        let body = match o.body {
            Body::Whole => Some(p.clone()),
            Body::Rest => Some(Value::Object(
                m.into_iter()
                    .filter(|(k, _)| !o.query.contains(&k.as_str()))
                    .collect(),
            )),
            Body::None => None,
        };
        let idem = if matches!(method, "POST" | "PUT" | "PATCH") {
            uuid_v7()
        } else {
            String::new()
        };
        Ok(self
            .send(method, &self.mgmt(&path, &qr), body.as_ref(), &idem)?
            .unwrap_or(Value::Null))
    }

    /// Every item of a list, page by page; the filters go with every page.
    pub(crate) fn mgmt_pager(&self, path: &str, p: &Value, o: &MgmtOpt) -> Pages<'_> {
        let m = params(p, o);
        let q = query_pairs(&m, o, false);
        let qr: Vec<(&str, &str)> = q.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        self.paginate(path, &qr)
    }

    /// The rows of a done bulk run, read from the NDJSON of its result link (no credential is sent
    /// to it). Fails with code `bulk_not_done` while the run has no link.
    pub fn recommend_bulk_download(&self, id: &str) -> Result<Vec<Value>> {
        let run = self.recommend_bulk_get(id, &Value::Null)?;
        let url = run
            .get("resultUrl")
            .and_then(Value::as_str)
            .filter(|u| !u.is_empty())
            .ok_or_else(|| Error::Http {
                status: 409,
                body: json!({"error": "bulk_not_done", "message": format!("run {id} has no result link yet")})
                    .to_string(),
                retry_after: None,
            })?;
        let res = match self.agent.get(url).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(status, _)) => {
                return Err(Error::Http {
                    status,
                    body: format!("bulk results: HTTP {status}"),
                    retry_after: None,
                })
            }
            Err(e) => return Err(Error::Transport(e.to_string())),
        };
        let text = res
            .into_string()
            .map_err(|e| Error::Transport(e.to_string()))?;
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<Value>(l).map_err(|e| Error::Transport(e.to_string())))
            .collect()
    }
}
