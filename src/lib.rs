//! Server SDK for Bivrotha (blocking). It mirrors sdk/go.
//!
//! Consent is fail-closed: nothing is sent until [`Client::set_consent`] is called,
//! and only events whose purpose is granted leave the process.
#![doc = include_str!("../README.md")]

use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_PURPOSE: &str = "analytics";
const PURPOSES: &[(&str, &str)] = &[
    ("personalization", "PURPOSE_PERSONALIZATION"),
    ("analytics", "PURPOSE_ANALYTICS"),
    ("advertising", "PURPOSE_ADVERTISING"),
    ("recommendations", "PURPOSE_RECOMMENDATIONS"),
    ("measurement", "PURPOSE_MEASUREMENT"),
    ("research", "PURPOSE_RESEARCH"),
    ("security", "PURPOSE_SECURITY"),
    ("clean_room", "PURPOSE_CLEAN_ROOM"),
];

pub type Props = Map<String, Value>;

/// Who an event is about.
#[derive(Clone, Debug, Default)]
pub struct Subject {
    pub account_id: String,
    pub anonymous_id: String,
}

#[derive(Clone, Debug, Default)]
pub struct Contact {
    pub email: String,
    pub phone: String,
}

/// One event. Empty `purpose` means [`DEFAULT_PURPOSE`].
#[derive(Clone, Debug, Default)]
pub struct Event {
    pub name: String,
    pub props: Props,
    pub subject: Subject,
    pub purpose: String,
}

#[derive(Clone, Debug)]
pub struct Options {
    pub base_url: String,
    pub api_key: String,
    pub client_id: String,
    pub client_secret: String,
    /// Set: `api_key` is a property secret, sent as `X-Bivrotha-*` headers.
    pub property_id: String,
    /// Retries after the first attempt (default 3; 0 disables).
    pub max_retries: u32,
    pub timeout: Duration,
    pub sleep: fn(Duration),
}

impl Default for Options {
    fn default() -> Self {
        Options {
            base_url: String::new(),
            api_key: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            property_id: String::new(),
            max_retries: 3,
            timeout: Duration::from_secs(10),
            sleep: std::thread::sleep,
        }
    }
}

#[derive(Debug)]
pub enum Error {
    /// Non-retryable (or exhausted) HTTP failure.
    Http { status: u16, body: String },
    Transport(String),
    Config(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Http { status, body } => write!(f, "bivrotha: http {status}: {body}"),
            Error::Transport(e) => write!(f, "bivrotha: {e}"),
            Error::Config(e) => write!(f, "bivrotha: {e}"),
        }
    }
}
impl std::error::Error for Error {}

/// Accessors over the API error shape `{error, message, fields:[{path, rule}], requestId, docs}`
/// carried in [`Error::Http`]'s body. They return `None` for transport and config errors.
impl Error {
    fn api(&self) -> Option<(u16, Value)> {
        match self {
            Error::Http { status, body } => {
                Some((*status, serde_json::from_str(body).unwrap_or(Value::Null)))
            }
            _ => None,
        }
    }

    fn api_str(&self, key: &str) -> Option<String> {
        let (_, j) = self.api()?;
        j.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string)
    }

    /// The API error code (`invalid_request`, ...), or `http_<status>` when the body has none.
    pub fn code(&self) -> Option<String> {
        let (status, _) = self.api()?;
        Some(self.api_str("error").or_else(|| self.api_str("code")).unwrap_or_else(|| format!("http_{status}")))
    }

    /// The API message, else the first 500 bytes of the body.
    pub fn message(&self) -> Option<String> {
        if let Some(m) = self.api_str("message") {
            return Some(m);
        }
        match self {
            Error::Http { body, .. } if !body.is_empty() => {
                Some(body.chars().take(500).collect())
            }
            _ => self.code(),
        }
    }

    /// Invalid fields as `(path, rule)`.
    pub fn fields(&self) -> Vec<(String, String)> {
        let Some((_, j)) = self.api() else { return vec![] };
        j.get("fields").and_then(Value::as_array).into_iter().flatten().filter_map(|f| {
            let path = f.get("path")?.as_str()?.to_string();
            Some((path, f.get("rule").and_then(Value::as_str).unwrap_or("").to_string()))
        }).collect()
    }

    pub fn request_id(&self) -> Option<String> {
        self.api_str("requestId")
    }

    pub fn docs(&self) -> Option<String> {
        self.api_str("docs")
    }

    /// True for 408, 429 and 5xx.
    pub fn retryable(&self) -> bool {
        matches!(self, Error::Http { status, .. } if *status == 408 || *status == 429 || *status >= 500)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub struct Client {
    o: Options,
    agent: ureq::Agent,
    jwt: Mutex<Option<(String, Instant)>>,
    consent: Mutex<Option<HashSet<String>>>, // None = unset = denied
}

/// Lowercases/trims email and reduces phone to E.164-ish. The edge tokenises.
pub fn normalize_contact(c: &Contact) -> Contact {
    let mut phone: String = c.phone.chars().filter(|ch| ch.is_ascii_digit() || *ch == '+').collect();
    if let Some(rest) = phone.strip_prefix('+') {
        phone = format!("+{}", rest.replace('+', ""));
    }
    Contact { email: c.email.trim().to_lowercase(), phone }
}

/// A UUIDv7 (the edge requires v7 event ids).
pub fn uuid_v7() -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("os rng");
    let ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[6] = b[6] & 0x0f | 0x70;
    b[8] = b[8] & 0x3f | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// RFC 3339 UTC with millis, without a date crate.
fn now_rfc3339() -> String {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let (secs, ms) = (d.as_secs() as i64, d.subsec_millis());
    let (days, sod) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z", sod / 3600, sod % 3600 / 60, sod % 60)
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn jitter_ms(attempt: u32) -> u64 {
    let mut r = [0u8; 8];
    let _ = getrandom::getrandom(&mut r);
    let cap = 5000u64.min(100u64.saturating_mul(1u64 << attempt.min(20)));
    u64::from_le_bytes(r) % (cap + 1)
}

/// Builds the proto-JSON event.v1.Envelope. The scoped id falls back to account/anonymous id, then the event id.
fn envelope(id: &str, name: &str, props: &Props, who: &Subject, purpose: &str, ids: Vec<Value>) -> Value {
    let purpose = if purpose.is_empty() { DEFAULT_PURPOSE } else { purpose };
    let purpose = PURPOSES.iter().find(|(k, _)| *k == purpose).map_or(purpose, |(_, v)| v);
    let scoped = [&who.anonymous_id, &who.account_id].into_iter().find(|s| !s.is_empty()).map_or(id, |s| s.as_str());
    let mut subject = json!({"propertyIdScoped": scoped});
    if !who.account_id.is_empty() {
        subject["accountId"] = json!(who.account_id);
    }
    if !ids.is_empty() {
        subject["identifiers"] = Value::Array(ids);
    }
    let mut env = json!({
        "eventId": id, "eventName": name, "schemaVersion": 1, "occurredAt": now_rfc3339(),
        "subject": subject, "purposes": [purpose],
        "provenance": {"sdk": "bivrotha-rust", "sdkVersion": env!("CARGO_PKG_VERSION")},
    });
    if !props.is_empty() {
        env["attributes"] = Value::Object(props.clone());
    }
    env
}

impl Client {
    pub fn new(mut o: Options) -> Result<Self> {
        if o.api_key.is_empty() && (o.client_id.is_empty() || o.client_secret.is_empty()) {
            return Err(Error::Config("api_key or client_id+client_secret required"));
        }
        o.base_url = o.base_url.trim_end_matches('/').to_string();
        let agent = ureq::AgentBuilder::new().timeout(o.timeout).build();
        Ok(Client { o, agent, jwt: Mutex::new(None), consent: Mutex::new(None) })
    }

    /// Replaces the granted purposes. Until called, every send is dropped.
    pub fn set_consent(&self, purposes: &[&str]) {
        *self.consent.lock().unwrap() = Some(purposes.iter().map(|p| p.to_string()).collect());
    }

    fn allowed(&self, p: &str) -> bool {
        let p = if p.is_empty() { DEFAULT_PURPOSE } else { p };
        self.consent.lock().unwrap().as_ref().is_some_and(|s| s.contains(p))
    }

    fn token(&self) -> Result<String> {
        if !self.o.api_key.is_empty() {
            return Ok(self.o.api_key.clone());
        }
        let mut jwt = self.jwt.lock().unwrap();
        if let Some((t, exp)) = jwt.as_ref() {
            if exp.saturating_duration_since(Instant::now()) > Duration::from_secs(30) {
                return Ok(t.clone());
            }
        }
        let res = self.agent.post(&format!("{}/v1/oauth/token", self.o.base_url)).send_form(&[
            ("grant_type", "client_credentials"),
            ("client_id", &self.o.client_id),
            ("client_secret", &self.o.client_secret),
        ]);
        let res = match res {
            Ok(r) => r,
            Err(ureq::Error::Status(status, _)) => return Err(Error::Http { status, body: "token request failed".into() }),
            Err(e) => return Err(Error::Transport(e.to_string())),
        };
        let raw = res.into_string().map_err(|e| Error::Transport(e.to_string()))?;
        let j: Value = serde_json::from_str(&raw).map_err(|e| Error::Transport(e.to_string()))?;
        let t = j["access_token"].as_str().unwrap_or_default().to_string();
        let exp = Instant::now() + Duration::from_secs(j["expires_in"].as_u64().unwrap_or(0));
        *jwt = Some((t.clone(), exp));
        Ok(t)
    }

    fn once(&self, method: &str, path: &str, payload: Option<&str>, idem: &str) -> Result<(u16, String)> {
        let mut req = self.agent.request(method, &format!("{}{}", self.o.base_url, path));
        if self.o.property_id.is_empty() {
            req = req.set("authorization", &format!("Bearer {}", self.token()?));
        } else {
            req = req.set("x-bivrotha-property", &self.o.property_id).set("x-bivrotha-secret", &self.o.api_key);
        }
        if !idem.is_empty() {
            req = req.set("idempotency-key", idem);
        }
        let res = match payload {
            Some(p) => req.set("content-type", "application/json").send_string(p),
            None => req.call(),
        };
        let res = match res {
            Ok(r) | Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(Error::Transport(e.to_string())),
        };
        let status = res.status();
        let body = res.into_string().map_err(|e| Error::Transport(e.to_string()))?;
        Ok((status, body))
    }

    fn send(&self, method: &str, path: &str, body: Option<&Value>, idem: &str) -> Result<Option<Value>> {
        let payload = body.map(Value::to_string);
        let mut attempt = 0;
        loop {
            let last = attempt >= self.o.max_retries;
            match self.once(method, path, payload.as_deref(), idem) {
                Ok((s, raw)) if s < 300 => {
                    if s == 204 || raw.is_empty() {
                        return Ok(None);
                    }
                    return serde_json::from_str(&raw).map(Some).map_err(|e| Error::Transport(e.to_string()));
                }
                Ok((status, body)) if !(status == 429 || status >= 500) || last => return Err(Error::Http { status, body }),
                Err(e) if last => return Err(e),
                _ => {}
            }
            (self.o.sleep)(Duration::from_millis(jitter_ms(attempt)));
            attempt += 1;
        }
    }

    /// Returns `Ok(false)` (nothing on the wire) when the purpose is not consented.
    /// The idempotency key is generated once and reused across retries.
    pub fn track(&self, e: &Event) -> Result<bool> {
        if !self.allowed(&e.purpose) {
            return Ok(false);
        }
        let id = uuid_v7();
        self.send("POST", "/v1/events", Some(&envelope(&id, &e.name, &e.props, &e.subject, &e.purpose, vec![])), &id)?;
        Ok(true)
    }

    /// Sends only consented events and returns how many.
    pub fn batch(&self, events: &[Event]) -> Result<usize> {
        let items: Vec<Value> = events
            .iter()
            .filter(|e| self.allowed(&e.purpose))
            .map(|e| envelope(&uuid_v7(), &e.name, &e.props, &e.subject, &e.purpose, vec![]))
            .collect();
        if items.is_empty() {
            return Ok(0);
        }
        let n = items.len();
        self.send("POST", "/v1/batch", Some(&json!({"events": items})), &uuid_v7())?;
        Ok(n)
    }

    /// Sends the normalised raw contact over TLS; the edge tokenises it.
    pub fn identify(&self, who: &Subject, contact: Option<&Contact>, traits: &Props, purpose: &str) -> Result<bool> {
        if !self.allowed(purpose) {
            return Ok(false);
        }
        let mut ids = vec![];
        if let Some(c) = contact.map(normalize_contact) {
            if !c.email.is_empty() {
                ids.push(json!({"kind": "email", "value": c.email}));
            }
            if !c.phone.is_empty() {
                ids.push(json!({"kind": "phone", "value": c.phone}));
            }
        }
        let id = uuid_v7();
        self.send("POST", "/v1/identify", Some(&envelope(&id, "identify", traits, who, purpose, ids)), &id)?;
        Ok(true)
    }

    pub fn features(&self, subject: &str, patterns: &[&str], purpose: &str) -> Result<Value> {
        let path = format!("/v1/profiles/{}/features?names={}&purpose={}", pct(subject), pct(&patterns.join(",")), pct(purpose));
        Ok(self.send("GET", &path, None, "")?.unwrap_or(Value::Null))
    }

    /// `req` is the one recommend body (docs/recommendations.md): `subject`, `slot`, `catalog`,
    /// `strategy`, `itemId`, `segmentId`, `candidateIds`, `seenIds`, `filters`, `rules`, `limit`,
    /// `purpose`, `fields`. Omit `subject` for non-personal (session-less) recommendations.
    pub fn recommend(&self, req: &Value) -> Result<Value> {
        Ok(self.send("POST", "/v1/recommend", Some(req), "")?.unwrap_or(Value::Null))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rfc3339_shape() {
        let t = super::now_rfc3339();
        assert_eq!(t.len(), 24, "{t}");
        assert!(t.starts_with("20") && t.ends_with('Z'));
    }
}
