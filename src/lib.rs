//! Server SDK for Bivrotha (blocking). It mirrors sdk/go.
//!
//! Consent is fail-closed: nothing is sent until [`Client::set_consent`] is called,
//! and only events whose purpose is granted leave the process.
#![doc = include_str!("../README.md")]

mod admin;
mod admin_gen;
pub mod alias;
pub mod envelopes;
pub mod event_id;
pub mod flags;
pub mod identifiers;
pub mod receipts;
pub mod routes;
pub mod sse;
pub mod trace;
mod webhooks_gen;
pub use alias::{AliasBatchResult, AliasBatchRow, AliasPair};
pub use envelopes::{
    construct_event, send_envelopes, sign_webhook, verify_webhook, ConstructOptions, EnvelopeResult, WebhookEvent, MAX_ENVELOPE_BATCH,
};
pub use event_id::event_id_from;
pub use flags::Decision;
pub use receipts::{BatchDefaults, BatchResult, Receipt, Receipts, WaitOutcome, WaitedWrite};
pub use trace::{pick_traceparent, valid_traceparent};

use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_PURPOSE: &str = "analytics";
/// Client credentials are exchanged at the management app, not the edge (C7).
pub const DEFAULT_TOKEN_URL: &str = "https://app.bivrotha.com/api/oauth/token";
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

/// One entry of the `sizes` preference (PF-72): a size in one garment domain. At most 100 entries,
/// none twice. `domain` is shoes (or footwear), tops, bottoms, dresses or outerwear; `value` is the
/// size as written in its system (1 to 32 characters); `system` is us, uk, eu, fr, it, jp, au, intl,
/// alpha, cm, in or mondopoint (empty: the catalog's or org's system is assumed); `scale` is mens,
/// womens, kids or unisex (empty: the domain's default table). `width` and `length` are kept, not
/// compared. Empty strings are left out of the request.
#[derive(Clone, Debug, Default)]
pub struct SizeEntry {
    pub domain: String,
    pub value: String,
    pub system: String,
    pub scale: String,
    pub width: String,
    pub length: String,
}

impl SizeEntry {
    /// The wire form of the entry.
    pub fn to_value(&self) -> Value {
        let mut o = json!({ "domain": self.domain, "value": self.value });
        for (k, v) in [
            ("system", &self.system),
            ("scale", &self.scale),
            ("width", &self.width),
            ("length", &self.length),
        ] {
            if !v.is_empty() {
                o[k] = json!(v);
            }
        }
        o
    }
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
    /// W3C trace context (DX-107) of this event; sent as the event's `traceparent` only when valid,
    /// else [`Options::traceparent`] is tried. Empty = none.
    pub traceparent: String,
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
    /// Client-credentials endpoint; default [`DEFAULT_TOKEN_URL`].
    pub token_url: String,
    /// How long the flag ruleset is cached before an ETag re-read (default 30 s).
    pub flags_ttl: Duration,
    /// Overrides the property environment in the flag document; also the data space of management
    /// calls (sent as `?environment=`, `prod` is not sent).
    pub environment: String,
    /// Keeps sends that fail transiently in an outbox file here, replayed in order.
    pub offline_dir: Option<PathBuf>,
    /// Sent as `?orgId` on management calls, for tokens that reach several orgs; default `BIVROTHA_ORG`.
    pub org: String,
    /// Default `traceparent` for events without a valid one of their own, e.g. the incoming request's
    /// header on a client built per request. Invalid values are never sent.
    pub traceparent: String,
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
            token_url: DEFAULT_TOKEN_URL.into(),
            flags_ttl: Duration::from_secs(30),
            environment: String::new(),
            offline_dir: None,
            org: String::new(),
            traceparent: String::new(),
        }
    }
}

#[derive(Debug)]
pub enum Error {
    /// Non-retryable (or exhausted) HTTP failure.
    /// `retry_after` is the `Retry-After` header in seconds, when the server sent one.
    Http {
        status: u16,
        body: String,
        retry_after: Option<u64>,
    },
    Transport(String),
    Config(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Http { status, body, .. } => write!(f, "bivrotha: http {status}: {body}"),
            Error::Transport(e) => write!(f, "bivrotha: {e}"),
            Error::Config(e) => write!(f, "bivrotha: {e}"),
        }
    }
}
impl std::error::Error for Error {}

/// Accessors over the API error shape `{error, message, fields:[{path, rule}], requestId, docs, retryable, retryAfter}`
/// carried in [`Error::Http`]'s body. They return `None` for transport and config errors.
impl Error {
    fn api(&self) -> Option<(u16, Value)> {
        match self {
            Error::Http { status, body, .. } => {
                Some((*status, serde_json::from_str(body).unwrap_or(Value::Null)))
            }
            _ => None,
        }
    }

    fn api_str(&self, key: &str) -> Option<String> {
        let (_, j) = self.api()?;
        j.get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    /// The API error code (`invalid_request`, `plan_upgrade_required`, `server_only`, ...), or
    /// `http_<status>` when the body has none. A field rule `invalid_cursor` makes it `invalid_cursor`.
    pub fn code(&self) -> Option<String> {
        let (status, _) = self.api()?;
        if self.fields().iter().any(|(_, r)| r == "invalid_cursor") {
            return Some("invalid_cursor".into());
        }
        Some(
            self.api_str("error")
                .or_else(|| self.api_str("code"))
                .unwrap_or_else(|| format!("http_{status}")),
        )
    }

    /// The API message, else the first 500 bytes of the body.
    pub fn message(&self) -> Option<String> {
        if let Some(m) = self.api_str("message") {
            return Some(m);
        }
        match self {
            Error::Http { body, .. } if !body.is_empty() => Some(body.chars().take(500).collect()),
            _ => self.code(),
        }
    }

    /// Invalid fields as `(path, rule)`.
    pub fn fields(&self) -> Vec<(String, String)> {
        let Some((_, j)) = self.api() else {
            return vec![];
        };
        j.get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|f| {
                let path = f.get("path")?.as_str()?.to_string();
                Some((
                    path,
                    f.get("rule")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                ))
            })
            .collect()
    }

    pub fn request_id(&self) -> Option<String> {
        self.api_str("requestId")
    }

    pub fn docs(&self) -> Option<String> {
        self.api_str("docs")
    }

    /// 402 `plan_upgrade_required`: the plan that unlocks the feature.
    pub fn required_plan(&self) -> Option<String> {
        self.api_str("requiredPlan")
    }

    /// 402 `plan_upgrade_required`: the feature the plan lacks.
    pub fn feature(&self) -> Option<String> {
        self.api_str("feature")
    }

    pub fn is_plan_upgrade_required(&self) -> bool {
        self.code().as_deref() == Some("plan_upgrade_required")
    }

    /// 429 `quota_exceeded`: the plan's quota is used up until `resets_at()`; never retried.
    pub fn is_quota_exceeded(&self) -> bool {
        self.code().as_deref() == Some("quota_exceeded")
    }

    /// 429 `quota_exceeded`: the metered quantity, e.g. `accepted_events`.
    pub fn meter(&self) -> Option<String> {
        self.api_str("meter")
    }

    /// 429 `quota_exceeded`: `plan` or `dev_allowance`.
    pub fn scope(&self) -> Option<String> {
        self.api_str("scope")
    }

    /// 429 `quota_exceeded`: the quota.
    pub fn limit(&self) -> Option<u64> {
        self.api()?.1.get("limit")?.as_u64()
    }

    /// 429 `quota_exceeded`: what was used.
    pub fn used(&self) -> Option<u64> {
        self.api()?.1.get("used")?.as_u64()
    }

    /// 429 `quota_exceeded`: the RFC 3339 instant the meter starts again.
    pub fn resets_at(&self) -> Option<String> {
        self.api_str("resetsAt")
    }

    /// 429 `quota_exceeded`: the billing page.
    pub fn upgrade_url(&self) -> Option<String> {
        self.api_str("upgradeUrl")
    }

    /// A stale or foreign list cursor: restart the listing without one.
    pub fn is_invalid_cursor(&self) -> bool {
        self.code().as_deref() == Some("invalid_cursor")
    }

    /// The body's `retryable` when the server sent it, else true for 408, 429 and 5xx. Never 429
    /// `erase_rate_limited` (the hourly erase limit does not clear by retrying; wait `retry_after()` seconds).
    pub fn retryable(&self) -> bool {
        match self {
            Error::Http { status, .. } => {
                if matches!(
                    self.code().as_deref(),
                    Some("erase_rate_limited" | "quota_exceeded")
                ) {
                    return false;
                }
                match self
                    .api()
                    .and_then(|(_, j)| j.get("retryable").and_then(Value::as_bool))
                {
                    Some(r) => r,
                    None => *status == 408 || *status == 429 || *status >= 500,
                }
            }
            _ => false,
        }
    }

    /// Seconds to wait before trying again: the `Retry-After` header, else the body's `retryAfter`;
    /// `None` when neither names one.
    pub fn retry_after(&self) -> Option<u64> {
        if let Error::Http {
            retry_after: Some(s),
            ..
        } = self
        {
            return Some(*s);
        }
        let (_, j) = self.api()?;
        j.get("retryAfter")
            .and_then(Value::as_f64)
            .filter(|n| *n > 0.0)
            .map(|n| n.ceil() as u64)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Blocking iterator over every item of a management list; see [`Client::paginate`].
/// Yields `Err` once and stops when a page fails.
pub struct Pages<'a> {
    client: &'a Client,
    path: String,
    query: Vec<(String, String)>,
    cursor: Option<String>,
    buf: std::collections::VecDeque<Value>,
    done: bool,
}

impl Iterator for Pages<'_> {
    type Item = Result<Value>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.buf.is_empty() {
            if self.done {
                return None;
            }
            let mut q: Vec<(&str, Option<&str>)> = self
                .query
                .iter()
                .map(|(k, v)| (k.as_str(), Some(v.as_str())))
                .collect();
            q.push(("cursor", self.cursor.as_deref()));
            let page = match self
                .client
                .send("GET", &self.client.mgmt(&self.path, &q), None, "")
            {
                Ok(p) => p.unwrap_or(Value::Null),
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            };
            for k in ["items", "rows", "members", "nodes", "profiles"] {
                if let Some(a) = page.get(k).and_then(Value::as_array) {
                    self.buf.extend(a.iter().cloned());
                }
            }
            self.cursor = page
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .or_else(|| {
                    // profile export answers `next`
                    page.get("next")
                        .and_then(Value::as_str)
                        .filter(|c| !c.is_empty())
                })
                .map(str::to_string);
            self.done = self.cursor.is_none();
        }
        self.buf.pop_front().map(Ok)
    }
}

/// The management jobs resource, from [`Client::jobs`].
pub struct Jobs<'a> {
    client: &'a Client,
}

impl Jobs<'_> {
    /// GET /jobs, one page `{items, total, nextCursor}`, newest first. `query`: `kind`, `status`,
    /// `limit`, `cursor`.
    pub fn list(&self, query: &[(&str, &str)]) -> Result<Value> {
        let q: Vec<_> = query.iter().map(|(k, v)| (*k, Some(*v))).collect();
        Ok(self
            .client
            .send("GET", &self.client.mgmt("/jobs", &q), None, "")?
            .unwrap_or(Value::Null))
    }

    /// GET /jobs/{id}.
    pub fn get(&self, id: &str) -> Result<Value> {
        let url = self.client.mgmt(&format!("/jobs/{}", pct(id)), &[]);
        Ok(self
            .client
            .send("GET", &url, None, "")?
            .unwrap_or(Value::Null))
    }

    /// POST /jobs/{id}/cancel; a job that has already ended is a 409 conflict.
    pub fn cancel(&self, id: &str) -> Result<Value> {
        let url = self.client.mgmt(&format!("/jobs/{}/cancel", pct(id)), &[]);
        Ok(self
            .client
            .send("POST", &url, None, &uuid_v7())?
            .unwrap_or(Value::Null))
    }

    /// Polls until the job has ended and returns it (succeeded, failed or cancelled: check
    /// `status`). After `timeout` (None = 5 minutes) it fails with code `job_wait_timeout`; the job
    /// keeps running. `interval` None = 2 seconds.
    pub fn wait(
        &self,
        id: &str,
        timeout: Option<Duration>,
        interval: Option<Duration>,
    ) -> Result<Value> {
        let until = Instant::now() + timeout.unwrap_or(Duration::from_secs(300));
        let interval = interval.unwrap_or(Duration::from_secs(2));
        loop {
            let job = self.get(id)?;
            let status = job["status"].as_str().unwrap_or_default();
            if status != "queued" && status != "running" {
                return Ok(job);
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                let body = json!({"error": "job_wait_timeout", "message": format!("job {id} is still {status}")});
                return Err(Error::Http {
                    status: 0,
                    body: body.to_string(),
                    retry_after: None,
                });
            }
            (self.client.o.sleep)(interval.min(left));
        }
    }
}

pub struct Client {
    o: Options,
    agent: ureq::Agent,
    jwt: Mutex<Option<(String, Instant)>>,
    consent: Mutex<Option<HashSet<String>>>, // None = unset = denied
    flags: Mutex<Option<FlagCache>>,
    exposed: Mutex<HashSet<String>>,
    outbox: Mutex<()>,
}

#[derive(Clone)]
struct FlagCache {
    flags: HashMap<String, Value>,
    env: Option<String>,
    etag: String,
    at: Instant,
}

/// Options for [`Client::revoke`]: empty `purposes` means all; `erase` also deletes raw events.
#[derive(Clone, Debug, Default)]
pub struct RevokeOptions {
    pub purposes: Vec<String>,
    pub erase: bool,
}

/// Network errors and retryable HTTP statuses.
fn transient(e: &Error) -> bool {
    matches!(e, Error::Transport(_)) || e.retryable()
}

/// Lowercases/trims email and reduces phone to E.164-ish. The edge tokenises.
pub fn normalize_contact(c: &Contact) -> Contact {
    let mut phone: String = c
        .phone
        .chars()
        .filter(|ch| ch.is_ascii_digit() || *ch == '+')
        .collect();
    if let Some(rest) = phone.strip_prefix('+') {
        phone = format!("+{}", rest.replace('+', ""));
    }
    Contact {
        email: c.email.trim().to_lowercase(),
        phone,
    }
}

/// A UUIDv7 (the edge requires v7 event ids).
pub fn uuid_v7() -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("os rng");
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[6] = b[6] & 0x0f | 0x70;
    b[8] = b[8] & 0x3f | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// RFC 3339 UTC with millis, without a date crate.
fn now_rfc3339() -> String {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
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
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn subject_path(route: &str, subject: &str) -> String {
    route.replace("{subject}", &pct(subject))
}

/// `k=v&...` for the present values, percent-encoded.
fn query(kv: &[(&str, Option<&str>)]) -> String {
    kv.iter()
        .filter_map(|(k, v)| v.map(|v| format!("{k}={}", pct(v))))
        .collect::<Vec<_>>()
        .join("&")
}

fn jitter_ms(attempt: u32) -> u64 {
    let mut r = [0u8; 8];
    let _ = getrandom::getrandom(&mut r);
    let cap = 5000u64.min(100u64.saturating_mul(1u64 << attempt.min(20)));
    u64::from_le_bytes(r) % (cap + 1)
}

/// Builds the proto-JSON event.v1.Envelope. `propertyIdScoped` is the anonymous id only: with an account id
/// alone the edge stores the event under the account, and an event id never stands in for a subject.
fn envelope(
    id: &str,
    name: &str,
    props: &Props,
    who: &Subject,
    purpose: &str,
    ids: Vec<Value>,
    traceparent: &str,
) -> Value {
    let purpose = if purpose.is_empty() {
        DEFAULT_PURPOSE
    } else {
        purpose
    };
    let purpose = PURPOSES
        .iter()
        .find(|(k, _)| *k == purpose)
        .map_or(purpose, |(_, v)| v);
    let mut subject = json!({});
    if !who.anonymous_id.is_empty() {
        subject["propertyIdScoped"] = json!(who.anonymous_id);
    }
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
    if let Some(t) = valid_traceparent(traceparent) {
        env["traceparent"] = json!(t);
    }
    env
}

/// Used when neither `base_url` nor `BIVROTHA_EDGE_URL` is set.
pub const DEFAULT_EDGE_URL: &str = "https://edge.bivrotha.com";

/// The variables the CLI, the MCP server and every server SDK share (CLI-1): `BIVROTHA_<name>`
/// wins; `NET_<name>` is the deprecated pre-rename spelling. Empty counts as unset.
pub fn env_default(name: &str) -> Option<String> {
    env_default_with(name, |k| std::env::var(k).ok())
}

fn env_default_with(name: &str, get: impl Fn(&str) -> Option<String>) -> Option<String> {
    let mut keys = vec![format!("BIVROTHA_{name}"), format!("NET_{name}")];
    if name == "TOKEN" {
        keys.push("NET_API_TOKEN".to_string());
    }
    keys.iter().filter_map(|k| get(k)).find(|v| !v.is_empty())
}

/// Credential kind by prefix (DX-11): a server SDK takes a `bvk_` secret key. The text never holds the key.
pub fn api_key_warning(api_key: &str) -> Option<&'static str> {
    if api_key.is_empty() || api_key.starts_with("bvk_") {
        None
    } else {
        Some("api_key: expected a bvk_ secret key")
    }
}

impl Client {
    /// Unset `base_url`, `api_key` and `property_id` come from `BIVROTHA_EDGE_URL`,
    /// `BIVROTHA_API_KEY` and `BIVROTHA_PROPERTY_ID` (`NET_*` still work).
    pub fn new(mut o: Options) -> Result<Self> {
        if o.base_url.is_empty() {
            o.base_url = env_default("EDGE_URL").unwrap_or_else(|| DEFAULT_EDGE_URL.to_string());
        }
        if o.api_key.is_empty() && o.client_id.is_empty() {
            o.api_key = env_default("API_KEY").unwrap_or_default();
        }
        if o.property_id.is_empty() {
            o.property_id = env_default("PROPERTY_ID").unwrap_or_default();
        }
        if o.org.is_empty() {
            o.org = env_default("ORG").unwrap_or_default();
        }
        if o.api_key.is_empty() && (o.client_id.is_empty() || o.client_secret.is_empty()) {
            return Err(Error::Config("api_key or client_id+client_secret required"));
        }
        if let Some(w) = api_key_warning(&o.api_key) {
            eprintln!("bivrotha: {w}");
        }
        o.base_url = o.base_url.trim_end_matches('/').to_string();
        let agent = ureq::AgentBuilder::new().timeout(o.timeout).build();
        Ok(Client {
            o,
            agent,
            jwt: Mutex::new(None),
            consent: Mutex::new(None),
            flags: Mutex::new(None),
            exposed: Mutex::new(HashSet::new()),
            outbox: Mutex::new(()),
        })
    }

    /// Replaces the granted purposes. Until called, every send is dropped.
    pub fn set_consent(&self, purposes: &[&str]) {
        *self.consent.lock().unwrap() = Some(purposes.iter().map(|p| p.to_string()).collect());
    }

    fn allowed(&self, p: &str) -> bool {
        let p = if p.is_empty() { DEFAULT_PURPOSE } else { p };
        self.consent
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|s| s.contains(p))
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
        let res = self.agent.post(&self.o.token_url).send_form(&[
            ("grant_type", "client_credentials"),
            ("client_id", &self.o.client_id),
            ("client_secret", &self.o.client_secret),
        ]);
        let res = match res {
            Ok(r) => r,
            Err(ureq::Error::Status(status, _)) => {
                return Err(Error::Http {
                    status,
                    body: "token request failed".into(),
                    retry_after: None,
                })
            }
            Err(e) => return Err(Error::Transport(e.to_string())),
        };
        let raw = res
            .into_string()
            .map_err(|e| Error::Transport(e.to_string()))?;
        let j: Value = serde_json::from_str(&raw).map_err(|e| Error::Transport(e.to_string()))?;
        let t = j["access_token"].as_str().unwrap_or_default().to_string();
        let exp = Instant::now() + Duration::from_secs(j["expires_in"].as_u64().unwrap_or(0));
        *jwt = Some((t.clone(), exp));
        Ok(t)
    }

    fn once(
        &self,
        method: &str,
        path: &str,
        payload: Option<&str>,
        idem: &str,
        extra: Duration,
    ) -> Result<(u16, String, Option<u64>)> {
        let url = if path.starts_with("http://") || path.starts_with("https://") {
            path.to_string()
        } else {
            format!("{}{}", self.o.base_url, path)
        };
        let mut req = self.authorize(self.agent.request(method, &url))?;
        if !extra.is_zero() {
            req = req.timeout(self.o.timeout + extra);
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
        let retry_after = res
            .header("retry-after")
            .and_then(|v| v.trim().parse().ok());
        let body = res
            .into_string()
            .map_err(|e| Error::Transport(e.to_string()))?;
        Ok((status, body, retry_after))
    }

    fn authorize(&self, req: ureq::Request) -> Result<ureq::Request> {
        Ok(if self.o.property_id.is_empty() {
            req.set("authorization", &format!("Bearer {}", self.token()?))
        } else {
            req.set("x-bivrotha-property", &self.o.property_id)
                .set("x-bivrotha-secret", &self.o.api_key)
        })
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        idem: &str,
    ) -> Result<Option<Value>> {
        self.send_for(method, path, body, idem, Duration::ZERO)
    }

    /// [`Client::send`] with `extra` request time on top of the client timeout (a waiting write).
    fn send_for(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        idem: &str,
        extra: Duration,
    ) -> Result<Option<Value>> {
        let payload = body.map(Value::to_string);
        let mut attempt = 0;
        loop {
            let last = attempt >= self.o.max_retries;
            let mut wait = 0;
            match self.once(method, path, payload.as_deref(), idem, extra) {
                Ok((s, raw, _)) if s < 300 => {
                    if s == 204 || raw.is_empty() {
                        return Ok(None);
                    }
                    return serde_json::from_str(&raw)
                        .map(Some)
                        .map_err(|e| Error::Transport(e.to_string()));
                }
                Ok((status, body, retry_after)) => {
                    let e = Error::Http {
                        status,
                        body,
                        retry_after,
                    };
                    if !e.retryable() || last {
                        return Err(e);
                    }
                    wait = e.retry_after().map_or(0, |s| s * 1000);
                }
                Err(e) if last => return Err(e),
                _ => {}
            }
            (self.o.sleep)(Duration::from_millis(jitter_ms(attempt).max(wait)));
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
        self.deliver(
            routes::EVENTS,
            envelope(
                &id,
                &e.name,
                &e.props,
                &e.subject,
                &e.purpose,
                vec![],
                &self.trace(&e.traceparent),
            ),
            &id,
        )?;
        Ok(true)
    }

    /// The event's own valid traceparent, else the client's, else empty.
    fn trace(&self, own: &str) -> String {
        pick_traceparent(&[own, &self.o.traceparent]).unwrap_or_default()
    }

    /// Tracks one event and waits until the edge has processed it (`POST /v1/events?wait=processed`,
    /// EV-19): the answer is the event's fate, not just "queued". `timeout_ms` is how long the edge
    /// may wait (`None`/0 = its default, 2 s); the request gets that much extra time on top of the
    /// client timeout. The write is sent now and never queued offline. `Ok(None)` (nothing on the
    /// wire) when the purpose is not consented. `reached` false with `skipped` `busy` means the
    /// edge was full and did not wait; the event was still accepted.
    pub fn wait_processed(
        &self,
        e: &Event,
        timeout_ms: Option<u64>,
    ) -> Result<Option<WaitedWrite>> {
        if !self.allowed(&e.purpose) {
            return Ok(None);
        }
        let id = uuid_v7();
        let body = envelope(
            &id,
            &e.name,
            &e.props,
            &e.subject,
            &e.purpose,
            vec![],
            &self.trace(&e.traceparent),
        );
        let wait_ms = timeout_ms.filter(|t| *t > 0);
        let path = match wait_ms {
            Some(t) => format!("{}?wait=processed&timeoutMs={t}", routes::EVENTS),
            None => format!("{}?wait=processed", routes::EVENTS),
        };
        let extra = Duration::from_millis(wait_ms.unwrap_or(2000));
        let raw = self
            .send_for("POST", &path, Some(&body), &id, extra)?
            .unwrap_or(Value::Null);
        let receipts = Receipts::from_value(&raw);
        let w = receipts.wait.clone().unwrap_or_default();
        Ok(Some(WaitedWrite {
            fate: receipts.events.first().and_then(|r| r.fate.clone()),
            reached: w.reached,
            waited_ms: w.waited_ms,
            skipped: Some(w.skipped).filter(|s| !s.is_empty()),
            receipts,
        }))
    }

    /// Sends only consented events and returns how many.
    pub fn batch(&self, events: &[Event]) -> Result<usize> {
        Ok(self.batch_with(events, None)?.sent)
    }

    /// [`Client::batch`] with fields the events share sent once in `defaults` (EV-20), and the edge's
    /// receipts back: `replayed` (the whole batch was a retry that already landed) and
    /// `payload_mismatches` (duplicates whose body differs from the first one), per event
    /// `duplicate_of`, `first_received_at` and `payload_matches`.
    pub fn batch_with(
        &self,
        events: &[Event],
        defaults: Option<&BatchDefaults>,
    ) -> Result<BatchResult> {
        let items: Vec<Value> = events
            .iter()
            .filter(|e| self.allowed(&e.purpose))
            .map(|e| {
                envelope(
                    &uuid_v7(),
                    &e.name,
                    &e.props,
                    &e.subject,
                    &e.purpose,
                    vec![],
                    &self.trace(&e.traceparent),
                )
            })
            .collect();
        if items.is_empty() {
            return Ok(BatchResult::default());
        }
        let sent = items.len();
        let mut body = json!({"events": items});
        if let Some(d) = defaults {
            body["defaults"] = d.to_wire();
        }
        let raw = self.deliver(routes::BATCH, body, &uuid_v7())?;
        Ok(BatchResult {
            sent,
            receipts: raw.as_ref().map(Receipts::from_value).unwrap_or_default(),
        })
    }

    /// Sends the normalised raw contact over TLS; the edge tokenises it.
    pub fn identify(
        &self,
        who: &Subject,
        contact: Option<&Contact>,
        traits: &Props,
        purpose: &str,
    ) -> Result<bool> {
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
        self.deliver(
            routes::IDENTIFY,
            envelope(&id, "identify", traits, who, purpose, ids, &self.trace("")),
            &id,
        )?;
        Ok(true)
    }

    /// Stored consent of the person `subject` belongs to (`GET /v1/consent/{subject}`): answers
    /// recorded on any linked id count; per scope the newest answer wins and a denial wins a tie.
    /// Returns `{subject, ids, found, purposes, denied, answers, receipts}`.
    pub fn consent(&self, subject: &str) -> Result<Value> {
        Ok(self
            .send("GET", &subject_path(routes::CONSENT, subject), None, "")?
            .unwrap_or(Value::Null))
    }

    /// Withdraws purposes for `subject`: collection stops and derived data is dropped.
    pub fn revoke(&self, subject: &str, o: &RevokeOptions) -> Result<Value> {
        let mut body = json!({"subject": subject});
        if !o.purposes.is_empty() {
            let ps: Vec<&str> = o
                .purposes
                .iter()
                .map(|p| {
                    PURPOSES
                        .iter()
                        .find(|(k, _)| *k == p.as_str())
                        .map_or(p.as_str(), |(_, w)| w)
                })
                .collect();
            body["purposes"] = json!(ps);
        }
        if o.erase {
            body["erase"] = json!(true);
        }
        Ok(self
            .send("POST", routes::CONSENT_REVOKE, Some(&body), &uuid_v7())?
            .unwrap_or(Value::Null))
    }

    fn outbox_file(&self) -> Option<PathBuf> {
        self.o
            .offline_dir
            .as_ref()
            .map(|d| d.join("bivrotha-outbox.jsonl"))
    }

    /// POST with retries; with `offline_dir` a transient failure is kept on disk (with its
    /// idempotency key, so a replay never double-counts) instead of returned.
    /// Returns the edge's answer; `None` when it had no body or the send waits in the outbox.
    fn deliver(&self, path: &str, body: Value, idem: &str) -> Result<Option<Value>> {
        match self.send("POST", path, Some(&body), idem) {
            Ok(r) => {
                if self.o.offline_dir.is_some() {
                    let _ = self.flush_offline();
                }
                Ok(r)
            }
            Err(e) => {
                let Some(file) = self.outbox_file().filter(|_| transient(&e)) else {
                    return Err(e);
                };
                let _g = self.outbox.lock().unwrap();
                let line = json!({"path": path, "body": body, "idem": idem}).to_string();
                use std::io::Write;
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&file)
                    .and_then(|mut f| writeln!(f, "{line}"))
                    .map(|_| None)
                    .map_err(|_| e)
            }
        }
    }

    /// Replays the offline outbox in order; stops at the first transient failure. A permanent 4xx
    /// drops that entry. Returns how many entries are still waiting.
    pub fn flush_offline(&self) -> Result<usize> {
        let Some(file) = self.outbox_file() else {
            return Ok(0);
        };
        let _g = self.outbox.lock().unwrap();
        let Ok(raw) = std::fs::read_to_string(&file) else {
            return Ok(0);
        };
        let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
        let mut left: &[&str] = &[];
        for (i, line) in lines.iter().enumerate() {
            let Ok(it) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let r = self.send(
                "POST",
                it["path"].as_str().unwrap_or(""),
                Some(&it["body"]),
                it["idem"].as_str().unwrap_or(""),
            );
            if let Err(e) = r {
                if transient(&e) {
                    left = &lines[i..];
                    break;
                }
            }
        }
        let tmp = file.with_extension("jsonl.tmp");
        let body: String = left.iter().map(|l| format!("{l}\n")).collect();
        std::fs::write(&tmp, body)
            .and_then(|_| std::fs::rename(&tmp, &file))
            .map_err(|e| Error::Transport(e.to_string()))?;
        Ok(left.len())
    }

    /// Fetches the flag document now (conditional on the last ETag).
    pub fn refresh_flags(&self) -> Result<()> {
        let cur = self.flags.lock().unwrap().clone();
        let mut req = self.authorize(self.agent.get(&format!(
            "{}{}",
            self.o.base_url,
            routes::FLAGS
        )))?;
        if let Some(c) = cur.as_ref().filter(|c| !c.etag.is_empty()) {
            req = req.set("if-none-match", &c.etag);
        }
        let res = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(status, r)) => {
                return Err(Error::Http {
                    status,
                    body: r.into_string().unwrap_or_default(),
                    retry_after: None,
                })
            }
            Err(e) => return Err(Error::Transport(e.to_string())),
        };
        if res.status() == 304 {
            if let Some(mut c) = cur {
                c.at = Instant::now();
                *self.flags.lock().unwrap() = Some(c);
                return Ok(());
            }
        }
        let etag = res.header("etag").unwrap_or("").to_string();
        let raw = res
            .into_string()
            .map_err(|e| Error::Transport(e.to_string()))?;
        let doc: Value = serde_json::from_str(&raw).map_err(|e| Error::Transport(e.to_string()))?;
        let flags = doc["flags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| Some((f["key"].as_str()?.to_string(), f.clone())))
            .collect();
        let env = doc["environment"].as_str().map(str::to_string);
        *self.flags.lock().unwrap() = Some(FlagCache {
            flags,
            env,
            etag,
            at: Instant::now(),
        });
        Ok(())
    }

    /// Evaluates `key` locally for `subject` (the account id once known, so the variant is the
    /// same on every device). Without the personalization purpose or for an unknown flag: the
    /// fallback. One `$exposure` event is tracked per subject, flag and variant.
    pub fn flag_decision(
        &self,
        key: &str,
        subject: &str,
        segments: &[&str],
        traits: &Props,
        fallback: &str,
    ) -> Decision {
        if !self.allowed("personalization") {
            return Decision::miss(fallback, "no_consent");
        }
        let stale = self
            .flags
            .lock()
            .unwrap()
            .as_ref()
            .map_or(true, |c| c.at.elapsed() >= self.o.flags_ttl);
        if stale && self.refresh_flags().is_err() && self.flags.lock().unwrap().is_none() {
            return Decision::miss(fallback, "unknown_flag");
        }
        let (flag, env) = {
            let g = self.flags.lock().unwrap();
            let c = g.as_ref().expect("loaded above");
            (c.flags.get(key).cloned(), c.env.clone())
        };
        let Some(flag) = flag else {
            return Decision::miss(fallback, "unknown_flag");
        };
        let env = if self.o.environment.is_empty() {
            env
        } else {
            Some(self.o.environment.clone())
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let ctx = json!({
            "subject": subject, "personalization": true, "segments": segments, "traits": traits,
            "environment": env, "now": now,
        });
        let mut d = flags::evaluate(&flag, &ctx);
        if d.exposure && !subject.is_empty() {
            let epoch = flag.get("epoch").and_then(serde_json::Value::as_i64).unwrap_or(0);
            self.expose(key, &d.variant, subject, epoch);
        }
        d.reason = if d.exposure { "evaluated" } else { "default" };
        d
    }

    /// The variant key; see [`Client::flag_decision`].
    pub fn flag(&self, key: &str, subject: &str) -> String {
        self.flag_decision(key, subject, &[], &Props::new(), "control")
            .variant
    }

    /// AJ-83: the epoch is raised when an experiment on the flag starts or resumes; a new one sends again.
    fn expose(&self, key: &str, variant: &str, subject: &str, epoch: i64) {
        let k = format!("{key}\0{variant}\0{subject}\0{epoch}");
        {
            let mut seen = self.exposed.lock().unwrap();
            if seen.len() >= 50_000 {
                seen.clear(); // bounded; readouts dedupe repeats
            }
            if !seen.insert(k) {
                return;
            }
        }
        let mut props = Props::new();
        props.insert("flag".into(), json!(key));
        props.insert("variant".into(), json!(variant));
        let who = Subject {
            anonymous_id: subject.into(),
            ..Default::default()
        };
        // An exposure failure must never break the caller's request.
        let _ = self.track(&Event {
            name: "$exposure".into(),
            props,
            subject: who,
            purpose: String::new(),
            traceparent: String::new(),
        });
    }

    pub fn features(&self, subject: &str, patterns: &[&str], purpose: &str) -> Result<Value> {
        let path = format!(
            "{}?keys={}&purpose={}",
            subject_path(routes::PROFILE_FEATURES, subject),
            pct(&patterns.join(",")),
            pct(purpose)
        );
        Ok(self.send("GET", &path, None, "")?.unwrap_or(Value::Null))
    }

    /// The profile document (PRO-1); an unknown subject is `{"known": false}`, not an error.
    /// `include` and `keys` (empty = all) narrow it; `explain` adds why each value is there
    /// (PRO-4).
    pub fn profile(
        &self,
        subject: &str,
        purpose: &str,
        include: &[&str],
        keys: &[&str],
        explain: bool,
    ) -> Result<Value> {
        let purpose = if purpose.is_empty() {
            "personalization"
        } else {
            purpose
        };
        let mut path = format!(
            "{}?purpose={}",
            subject_path(routes::PROFILE, subject),
            pct(purpose)
        );
        if !include.is_empty() {
            path += &format!("&include={}", pct(&include.join(",")));
        }
        if !keys.is_empty() {
            path += &format!("&keys={}", pct(&keys.join(",")));
        }
        if explain {
            path += "&explain=1";
        }
        match self.send("GET", &path, None, "") {
            Err(Error::Http { status: 404, .. }) => Ok(json!({"known": false})),
            r => Ok(r?.unwrap_or(Value::Null)),
        }
    }

    pub fn get_preferences(&self, subject: &str) -> Result<Value> {
        let path = subject_path(routes::PROFILE_PREFERENCES, subject);
        Ok(self.send("GET", &path, None, "")?.unwrap_or(Value::Null))
    }

    /// Stated preferences (PREF-1); `null` as a value clears that key. Needs personalization;
    /// `Ok(false)` without a call when it is not granted.
    pub fn set_preferences(&self, subject: &str, values: &Value) -> Result<bool> {
        if !self.allowed("personalization") {
            return Ok(false);
        }
        let path = subject_path(routes::PROFILE_PREFERENCES, subject);
        self.send("PUT", &path, Some(&json!({ "values": values })), &uuid_v7())?;
        Ok(true)
    }

    /// Sets the `sizes` preference: the person's sizes per garment domain and sizing system.
    pub fn set_sizes(&self, subject: &str, sizes: &[SizeEntry]) -> Result<bool> {
        let list: Vec<Value> = sizes.iter().map(SizeEntry::to_value).collect();
        self.set_preferences(subject, &json!({ "sizes": list }))
    }

    pub fn clear_preferences(&self, subject: &str) -> Result<Value> {
        let path = subject_path(routes::PROFILE_PREFERENCES, subject);
        Ok(self.send("DELETE", &path, None, "")?.unwrap_or(Value::Null))
    }

    /// Joins an anonymous id to an account at login (ID-2) and says what happened:
    /// `{profileId, merged, accountWasKnown, eventsMoved}`. `Ok(None)` without consent; a
    /// shared-device clash is `Error::Http { status: 409, .. }` (identity_conflict).
    pub fn alias(
        &self,
        anonymous_id: &str,
        account_id: &str,
        purpose: &str,
    ) -> Result<Option<Value>> {
        if !self.allowed(purpose) {
            return Ok(None);
        }
        let body = json!({ "anonymousId": anonymous_id, "accountId": account_id });
        self.send("POST", routes::ALIAS, Some(&body), "")
    }

    /// Joins many anonymous ids to accounts (`POST /v1/alias/batch`), 1000 pairs per request: longer
    /// lists are sent in chunks and the answers joined, `index` counting over the whole list. Each
    /// pair is answered on its own, so a conflict in one never fails the others. Load the aliases
    /// first, then import the history, so imported events land on the account profiles. With
    /// `dry_run` nothing is changed and each row says what would happen. Needs personalization
    /// consent like [`Client::alias`] (`purpose` empty = `personalization`): `Ok(None)` and nothing
    /// sent without it.
    pub fn alias_batch(
        &self,
        pairs: &[AliasPair],
        dry_run: bool,
        purpose: &str,
    ) -> Result<Option<AliasBatchResult>> {
        if !self.allowed(if purpose.is_empty() {
            "personalization"
        } else {
            purpose
        }) {
            return Ok(None);
        }
        let mut out = AliasBatchResult {
            dry_run,
            counts: alias::ALIAS_STATUSES
                .iter()
                .map(|k| (k.to_string(), 0))
                .collect(),
            ..Default::default()
        };
        for (n, chunk) in pairs.chunks(1000).enumerate() {
            let items: Vec<Value> = chunk
                .iter()
                .map(|p| {
                    let mut o = json!({"anonymousId": p.anonymous_id, "accountId": p.account_id});
                    if !p.observed_at.is_empty() {
                        o["observedAt"] = json!(p.observed_at);
                    }
                    o
                })
                .collect();
            let mut body = json!({ "pairs": items });
            if dry_run {
                body["dryRun"] = json!(true);
            }
            let r = self
                .send("POST", routes::ALIAS_BATCH, Some(&body), "")?
                .unwrap_or(Value::Null);
            for row in r["results"].as_array().into_iter().flatten() {
                out.results.push(AliasBatchRow::from_value(row, n * 1000));
            }
            for (k, v) in r["counts"].as_object().into_iter().flatten() {
                *out.counts.entry(k.clone()).or_insert(0) += v.as_u64().unwrap_or(0);
            }
        }
        Ok(Some(out))
    }

    /// Did it arrive: `{event: {id, status, reason, ...}}`.
    pub fn event_fate(&self, event_id: &str) -> Result<Value> {
        let path = routes::EVENT_FATE.replace("{id}", &pct(event_id));
        Ok(self.send("GET", &path, None, "")?.unwrap_or(Value::Null))
    }

    /// Newest events of the property in any lane, by status and subject (P0-3).
    pub fn recent_events(
        &self,
        status: Option<&str>,
        subject: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Value> {
        let lim = limit.map(|l| l.to_string());
        let q = query(&[
            ("status", status),
            ("subject", subject),
            ("limit", lim.as_deref()),
        ]);
        let path = if q.is_empty() {
            routes::EVENTS.to_string()
        } else {
            format!("{}?{q}", routes::EVENTS)
        };
        Ok(self.send("GET", &path, None, "")?.unwrap_or(Value::Null))
    }

    /// Profile changes after `after` (PRO-10): `{changes, next}`. `names: Some("legacy")` returns
    /// segment_* kinds.
    pub fn changes(
        &self,
        after: Option<&str>,
        subject: Option<&str>,
        limit: Option<u32>,
        names: Option<&str>,
    ) -> Result<Value> {
        let lim = limit.map(|l| l.to_string());
        let q = query(&[
            ("after", after),
            ("subject", subject),
            ("limit", lim.as_deref()),
            ("names", names),
        ]);
        let path = format!("{}?{q}", routes::PROFILE_CHANGES);
        Ok(self.send("GET", &path, None, "")?.unwrap_or(Value::Null))
    }

    /// Follows the SSE change stream, calling `on_change` per change, reconnecting from the last
    /// id with jittered backoff until `stop` returns true. A 4xx other than 429 is returned.
    pub fn change_stream(
        &self,
        after: Option<&str>,
        subject: Option<&str>,
        names: Option<&str>,
        stop: &dyn Fn() -> bool,
        on_change: &mut dyn FnMut(Value),
    ) -> Result<()> {
        use std::io::Read;
        let mut after = after.map(str::to_string);
        let mut backoff = 1000u64;
        while !stop() {
            let q = query(&[
                ("after", after.as_deref()),
                ("subject", subject),
                ("names", names),
            ]);
            let url = format!("{}{}?{q}", self.o.base_url, routes::PROFILE_CHANGES_STREAM);
            let req = self
                .authorize(self.agent.get(&url))?
                .timeout(Duration::from_secs(90).max(self.o.timeout))
                .set("accept", "text/event-stream");
            match req.call() {
                Err(ureq::Error::Status(status, r))
                    if (400..500).contains(&status) && status != 429 =>
                {
                    return Err(Error::Http {
                        status,
                        body: r.into_string().unwrap_or_default(),
                        retry_after: None,
                    });
                }
                Ok(r) if r.status() == 200 => {
                    let mut reader = r.into_reader();
                    let mut parser = sse::Sse::default();
                    let mut buf = [0u8; 8192];
                    while !stop() {
                        let n = match reader.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        for ev in parser.feed(&buf[..n]) {
                            if ev.event != "change" {
                                continue;
                            }
                            let Ok(ch) = serde_json::from_str::<Value>(&ev.data) else {
                                continue;
                            };
                            after = Some(if ev.id.is_empty() {
                                let id = &ch["id"];
                                id.as_str().map_or_else(|| id.to_string(), str::to_string)
                            } else {
                                ev.id
                            });
                            backoff = 1000;
                            on_change(ch);
                        }
                    }
                }
                _ => {} // transport error, 429 or 5xx: reconnect below
            }
            if stop() {
                break;
            }
            let mut r = [0u8; 8];
            let _ = getrandom::getrandom(&mut r);
            let wait = backoff / 2 + u64::from_le_bytes(r) % (backoff + 1);
            (self.o.sleep)(Duration::from_millis(wait));
            backoff = (backoff * 2).min(30_000);
        }
        Ok(())
    }

    /// Mints a visitor token (PRO-6) for the anonymous visitor this server served; their browser
    /// sends it as `X-Bivrotha-Visitor` to read or change only that visitor's profile. Returns
    /// `{token, header, subject, expiresAt}`. `ttl_seconds`: 60 to 2592000 (None = 24h).
    pub fn visitor_token(&self, subject: &str, ttl_seconds: Option<u32>) -> Result<Value> {
        let mut body = json!({ "subject": subject });
        if let Some(t) = ttl_seconds {
            body["ttlSeconds"] = json!(t);
        }
        Ok(self
            .send("POST", routes::VISITOR_TOKENS, Some(&body), "")?
            .unwrap_or(Value::Null))
    }

    /// Who or what set each preference value (stated, inferred or network), newest first.
    pub fn preference_history(&self, subject: &str, limit: u32) -> Result<Value> {
        let path = format!(
            "{}?limit={limit}",
            subject_path(routes::PREFERENCE_HISTORY, subject)
        );
        Ok(self.send("GET", &path, None, "")?.unwrap_or(Value::Null))
    }

    /// Account or group profile (PRO-12). `update`: `kind`, `traits`, `members`, `addMembers`,
    /// `removeMembers` (members are `{subject, role}`). Traits merge; `members` replaces the list.
    pub fn set_group(&self, group_id: &str, update: &Value) -> Result<Value> {
        let path = routes::GROUP.replace("{group}", &pct(group_id));
        Ok(self
            .send("PUT", &path, Some(update), "")?
            .unwrap_or(Value::Null))
    }

    /// The group rolled up from its members' consent-gated documents (default purpose analytics).
    pub fn get_group(
        &self,
        group_id: &str,
        purpose: Option<&str>,
        after: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Value> {
        let mut q: Vec<String> = Vec::new();
        if let Some(p) = purpose {
            q.push(format!("purpose={}", pct(p)));
        }
        if let Some(a) = after {
            q.push(format!("after={}", pct(a)));
        }
        if let Some(l) = limit {
            q.push(format!("limit={l}"));
        }
        let mut path = routes::GROUP.replace("{group}", &pct(group_id));
        if !q.is_empty() {
            path = format!("{path}?{}", q.join("&"));
        }
        Ok(self.send("GET", &path, None, "")?.unwrap_or(Value::Null))
    }

    /// `req` is the one recommend body (docs/recommendations.md): `subject`, `slot`, `catalog`,
    /// `strategy`, `itemId`, `segmentId`, `candidateIds`, `candidates`, `seenIds`, `filters`, `rules`, `limit`,
    /// `purpose`, `fields`. Omit `subject` for non-personal (session-less) recommendations.
    /// `candidates`: `[{"id", "brand", "size", "category", "price" (number or {"amount", "currency"})}]`;
    /// the response's `removed` lists `{"id", "reason"}` for candidates left out.
    pub fn recommend(&self, req: &Value) -> Result<Value> {
        Ok(self
            .send("POST", routes::RECOMMEND, Some(req), "")?
            .unwrap_or(Value::Null))
    }

    /// What visitors like this one went on to do (POST /v1/lookalike, docs/lookalikes.md): aggregates
    /// over at least 50 similar past visitors, never ids. `context` is the first request and session
    /// (`referrer`, `utm`, `userAgent`, `landingUrl`, `localHour`, `events`); `options` may hold
    /// `subject`, `consent`, `scope`, `outcomes`, `explain`. Nulls are dropped; nothing is attached.
    pub fn lookalike(&self, context: Option<&Value>, options: Option<&Value>) -> Result<Value> {
        let mut body = lookalike_body(options);
        if let Some(c) = context.filter(|c| !c.is_null()) {
            body.insert("context".into(), c.clone());
        }
        Ok(self
            .send("POST", routes::LOOKALIKE, Some(&Value::Object(body)), "")?
            .unwrap_or(Value::Null))
    }

    /// Similarity to a seed (segment, audience, list, `best_customers`): `{score, percentile}`.
    /// `options` names who is scored: `subject` or `context`.
    pub fn lookalike_score(&self, seed: &str, options: Option<&Value>) -> Result<Value> {
        if seed.is_empty() {
            return Err(Error::Config("lookalike_score: seed is required"));
        }
        let mut body = Map::new();
        body.insert("seed".into(), Value::from(seed));
        body.extend(lookalike_body(options));
        Ok(self
            .send(
                "POST",
                routes::LOOKALIKE_SCORE,
                Some(&Value::Object(body)),
                "",
            )?
            .unwrap_or(Value::Null))
    }

    // Management API (EV-10, REC-3): the host the token URL points at, like the py SDK.
    fn mgmt(&self, path: &str, q: &[(&str, Option<&str>)]) -> String {
        let base = self
            .o
            .token_url
            .split("/api/oauth/token")
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        // `environment` selects the data space (prod is the default and is not sent); a per-call value wins.
        let own = q.iter().any(|(k, _)| *k == "orgId"); // a call that names its own orgId wins
        let own_env = q.iter().any(|(k, _)| *k == "environment");
        let env = (!own_env && !matches!(self.o.environment.as_str(), "" | "prod"))
            .then_some(self.o.environment.as_str());
        let org = [
            ("orgId", if own { None } else { Some(self.o.org.as_str()) }), // orgId first, like the py SDK
            ("environment", env),
        ];
        let present: Vec<_> = org
            .iter()
            .chain(q)
            .copied()
            .filter(|(_, v)| v.is_some_and(|v| !v.is_empty()))
            .collect();
        let qs = query(&present);
        if qs.is_empty() {
            format!("{base}/api/v1{path}")
        } else {
            format!("{base}/api/v1{path}?{qs}")
        }
    }

    /// GET /aspects, one page `{items, total, nextCursor}`. `query`: `search`, `domain`, `sensitivity`,
    /// `limit`, `cursor`.
    pub fn aspects(&self, query: &[(&str, &str)]) -> Result<Value> {
        let q: Vec<_> = query.iter().map(|(k, v)| (*k, Some(*v))).collect();
        Ok(self
            .send("GET", &self.mgmt("/aspects", &q), None, "")?
            .unwrap_or(Value::Null))
    }

    /// Every aspect matching `query` (any `cursor` is ignored), fetched page by page as you iterate.
    pub fn aspects_all(&self, query: &[(&str, &str)]) -> Pages<'_> {
        let q: Vec<_> = query
            .iter()
            .copied()
            .filter(|(k, _)| *k != "cursor")
            .collect();
        self.paginate("/aspects", &q)
    }

    /// GET /aspects/{key} with `relations` and `graph`; `depth` 1 or 2 (None = server default).
    pub fn aspect(&self, key: &str, depth: Option<u8>) -> Result<Value> {
        self.aspect_with(key, depth, None, None)
    }

    /// [`Client::aspect`] narrowed to relation kinds (`types`, comma-separated, e.g.
    /// `"correlates_with,derived_from"`) and to edges of at least `min_weight`.
    pub fn aspect_with(
        &self,
        key: &str,
        depth: Option<u8>,
        types: Option<&str>,
        min_weight: Option<f64>,
    ) -> Result<Value> {
        let d = depth.map(|d| d.to_string());
        let w = min_weight.map(|w| w.to_string());
        let url = self.mgmt(
            &format!("/aspects/{}", pct(key)),
            &[
                ("depth", d.as_deref()),
                ("types", types),
                ("minWeight", w.as_deref()),
            ],
        );
        Ok(self.send("GET", &url, None, "")?.unwrap_or(Value::Null))
    }

    /// GET /aspects/domains: `{items: [{domain, scope, aspects}]}`.
    pub fn aspect_domains(&self) -> Result<Value> {
        Ok(self
            .send("GET", &self.mgmt("/aspects/domains", &[]), None, "")?
            .unwrap_or(Value::Null))
    }

    /// PUT /aspects/{key}/override with `{disabled?, label?, purposes?, explicitConsent?}` (null clears a field).
    pub fn set_aspect_override(&self, key: &str, over: &Value) -> Result<Value> {
        let url = self.mgmt(&format!("/aspects/{}/override", pct(key)), &[]);
        Ok(self
            .send("PUT", &url, Some(over), "")?
            .unwrap_or(Value::Null))
    }

    /// DELETE /aspects/{key}/override: back to the standard aspect.
    pub fn clear_aspect_override(&self, key: &str) -> Result<()> {
        self.send(
            "DELETE",
            &self.mgmt(&format!("/aspects/{}/override", pct(key)), &[]),
            None,
            "",
        )?;
        Ok(())
    }

    /// Lazily pages through any management list (`/audiences`, `/aspects`, ...) until `nextCursor` is
    /// null, keeping `query` (sort, `filter[x]`, limit) and adding the cursor. Yields each item.
    pub fn paginate(&self, path: &str, query: &[(&str, &str)]) -> Pages<'_> {
        Pages {
            client: self,
            path: path.to_string(),
            query: query
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            cursor: None,
            buf: Default::default(),
            done: false,
        }
    }

    /// The management jobs API: every long-running operation reports its status here.
    pub fn jobs(&self) -> Jobs<'_> {
        Jobs { client: self }
    }

    /// GET /consent/tombstones: the erasure tombstone of a subject.
    pub fn tombstone(&self, subject: &str) -> Result<Value> {
        let url = self.mgmt("/consent/tombstones", &[("subject", Some(subject))]);
        Ok(self.send("GET", &url, None, "")?.unwrap_or(Value::Null))
    }

    /// DELETE /consent/tombstones: lifts a subject's tombstone, with a reason.
    pub fn lift_tombstone(&self, subject: &str, reason: &str) -> Result<Value> {
        let url = self.mgmt("/consent/tombstones", &[("subject", Some(subject))]);
        Ok(self
            .send("DELETE", &url, Some(&json!({"reason": reason})), "")?
            .unwrap_or(Value::Null))
    }

    /// GET /billing, including `devLookups {used, limit}`.
    pub fn billing(&self) -> Result<Value> {
        Ok(self
            .send("GET", &self.mgmt("/billing", &[]), None, "")?
            .unwrap_or(Value::Null))
    }

    /// POST /schemas/vocabulary (`version` None = "v1"); `merge` also adds the vocabulary's missing
    /// optional fields to events the org registered. Returns `{vocabulary, events}`.
    pub fn install_vocabulary(&self, version: Option<&str>, merge: bool) -> Result<Value> {
        self.install_vocabulary_pack(version, merge, None)
    }

    /// [`Client::install_vocabulary`] for one named `pack` (`core`, `app_lifecycle`, `live_commerce`,
    /// `marketplace`); an unknown pack is a 404 `unknown_pack`.
    pub fn install_vocabulary_pack(
        &self,
        version: Option<&str>,
        merge: bool,
        pack: Option<&str>,
    ) -> Result<Value> {
        let url = self.mgmt(
            "/schemas/vocabulary",
            &[
                ("version", Some(version.unwrap_or("v1"))),
                ("merge", merge.then_some("true")),
                ("pack", pack),
            ],
        );
        Ok(self.send("POST", &url, None, "")?.unwrap_or(Value::Null))
    }

    /// DELETE /events by subject, event id or time range; `dry_run` counts without deleting.
    pub fn delete_events(
        &self,
        subject: Option<&str>,
        event_id: Option<&str>,
        from: Option<&str>,
        to: Option<&str>,
        event_name: Option<&str>,
        dry_run: bool,
    ) -> Result<Value> {
        if subject.is_none() && event_id.is_none() && from.is_none() && to.is_none() {
            return Err(Error::Config("subject, event_id or a time range required"));
        }
        let url = self.mgmt(
            "/events",
            &[
                ("subject", subject),
                ("eventId", event_id),
                ("from", from),
                ("to", to),
                ("eventName", event_name),
                ("propertyId", Some(self.o.property_id.as_str())),
                ("dryRun", dry_run.then_some("true")),
            ],
        );
        Ok(self
            .send("DELETE", &url, None, &uuid_v7())?
            .unwrap_or(Value::Null))
    }

    /// POST /events/refunds: full refund when `amount` (a decimal string) is `None`.
    pub fn refund(
        &self,
        event_id: &str,
        reason: &str,
        amount: Option<&str>,
        currency: Option<&str>,
    ) -> Result<Value> {
        let mut body = json!({"eventId": event_id, "reason": reason});
        if let Some(a) = amount {
            body["amount"] = json!(a);
        }
        if let Some(c) = currency {
            body["currency"] = json!(c);
        }
        Ok(self
            .send(
                "POST",
                &self.mgmt("/events/refunds", &[]),
                Some(&body),
                &uuid_v7(),
            )?
            .unwrap_or(Value::Null))
    }

    /// GET /events/refunds, optionally for one purchase.
    pub fn refunds(&self, event_id: Option<&str>) -> Result<Value> {
        Ok(self
            .send(
                "GET",
                &self.mgmt("/events/refunds", &[("eventId", event_id)]),
                None,
                "",
            )?
            .unwrap_or(Value::Null))
    }

    /// PUT /catalogs/items in chunks of 1000. `mode` "replace" over more than one chunk uses a replace
    /// session: nothing is deleted until commit; a failed chunk aborts it. Returns `{upserted[, deleted]}`.
    pub fn catalog_upsert(&self, items: &[Value], catalog: &str, mode: &str) -> Result<Value> {
        self.catalog_upsert_with(items, catalog, mode, None)
    }

    /// `catalog_upsert` with the MK-44 `effects`: `profile_only` or `none` stores the items without
    /// letting their changes start journeys (a history load); `all` or `None` sends nothing.
    pub fn catalog_upsert_with(
        &self,
        items: &[Value],
        catalog: &str,
        mode: &str,
        effects: Option<&str>,
    ) -> Result<Value> {
        if items.is_empty() {
            return Ok(json!({"upserted": 0}));
        }
        let url = self.mgmt("/catalogs/items", &[]);
        let rid = if mode == "replace" && items.len() > 1000 {
            let r = self.send(
                "POST",
                &self.mgmt("/catalogs/items/replace", &[]),
                Some(&json!({"catalog": catalog})),
                &uuid_v7(),
            )?;
            r.and_then(|v| v["replaceId"].as_str().map(String::from))
        } else {
            None
        };
        let run = || -> Result<Value> {
            let (mut upserted, mut deleted) = (0u64, Value::Null);
            for chunk in items.chunks(1000) {
                let mut body = json!({"catalog": catalog, "mode": mode, "items": chunk});
                if let Some(r) = &rid {
                    body["replaceId"] = json!(r);
                }
                if let Some(e @ ("profile_only" | "none")) = effects {
                    body["effects"] = json!(e);
                }
                let r = self
                    .send("PUT", &url, Some(&body), &uuid_v7())?
                    .unwrap_or(Value::Null);
                upserted += r["upserted"].as_u64().unwrap_or(0);
                if !r["deleted"].is_null() {
                    deleted = r["deleted"].clone();
                }
            }
            if let Some(r) = &rid {
                let c = self.send(
                    "POST",
                    &self.mgmt("/catalogs/items/replace/commit", &[]),
                    Some(&json!({"catalog": catalog, "replaceId": r})),
                    &uuid_v7(),
                )?;
                deleted = c.map(|v| v["deleted"].clone()).unwrap_or(Value::Null);
            }
            let mut out = json!({"upserted": upserted});
            if !deleted.is_null() {
                out["deleted"] = deleted;
            }
            Ok(out)
        };
        run().map_err(|e| {
            if let Some(r) = &rid {
                let _ = self.send(
                    "DELETE",
                    &self.mgmt("/catalogs/items/replace", &[("replaceId", Some(r))]),
                    None,
                    "",
                );
            }
            e
        })
    }

    /// POST /catalogs/items/import (RC-27): queues an import of a file. `options` (`url`, `catalog`,
    /// `format`, `compression`, `mode`, `replaceId`, `maxRejects`, `effects`) are posted as given.
    pub fn catalog_import(&self, options: &Value) -> Result<Value> {
        Ok(self
            .send(
                "POST",
                &self.mgmt("/catalogs/items/import", &[]),
                Some(options),
                &uuid_v7(),
            )?
            .unwrap_or(Value::Null))
    }

    /// DELETE /catalogs/items by `ids`, in chunks of 1000. `reason` "sold" (MK-44) logs each delete as a
    /// sale, which starts the journeys whose entry is a sold change; the default "removed" starts none.
    /// Returns `{catalog, deleted}`.
    pub fn catalog_delete(
        &self,
        ids: &[String],
        catalog: &str,
        reason: Option<&str>,
    ) -> Result<Value> {
        let mut deleted = 0u64;
        for chunk in ids.chunks(1000) {
            let mut body = json!({"catalog": catalog, "ids": chunk});
            if reason == Some("sold") {
                body["reason"] = json!("sold");
            }
            let r = self
                .send(
                    "DELETE",
                    &self.mgmt("/catalogs/items", &[]),
                    Some(&body),
                    &uuid_v7(),
                )?
                .unwrap_or(Value::Null);
            deleted += r["deleted"].as_u64().unwrap_or(0);
        }
        Ok(json!({"catalog": catalog, "deleted": deleted}))
    }

    /// GET /catalogs/changes (MK-44): what the catalog log detected (created, price_dropped,
    /// back_in_stock, sold, ...), oldest first. Page with `after` (the last `changeId` read); `nextAfter`
    /// is set while more follow. Only the options given are sent; the answer is returned as it came.
    pub fn catalog_changes(
        &self,
        catalog: Option<&str>,
        kind: Option<&str>,
        after: Option<u64>,
        limit: Option<u64>,
    ) -> Result<Value> {
        let (after, limit) = (after.map(|n| n.to_string()), limit.map(|n| n.to_string()));
        Ok(self
            .send(
                "GET",
                &self.mgmt(
                    "/catalogs/changes",
                    &[
                        ("catalog", catalog),
                        ("kind", kind),
                        ("after", after.as_deref()),
                        ("limit", limit.as_deref()),
                    ],
                ),
                None,
                "",
            )?
            .unwrap_or(Value::Null))
    }
}

#[cfg(test)]
mod env_tests {
    use super::env_default_with;
    use std::collections::HashMap;

    #[test]
    fn new_names_win_over_net() {
        let m = |p: &[(&str, &str)]| {
            let h: HashMap<String, String> = p
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |k: &str| h.get(k).cloned()
        };
        assert_eq!(
            env_default_with("ORG", m(&[("NET_ORG", "old")])).as_deref(),
            Some("old")
        );
        let both = m(&[("NET_ORG", "old"), ("BIVROTHA_ORG", "new")]);
        assert_eq!(env_default_with("ORG", both).as_deref(), Some("new"));
        let legacy = m(&[("NET_API_TOKEN", "legacy")]);
        assert_eq!(env_default_with("TOKEN", legacy).as_deref(), Some("legacy"));
        assert_eq!(env_default_with("ORG", m(&[("BIVROTHA_ORG", "")])), None);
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

    #[test]
    fn mgmt_sends_org_first() {
        let o = super::Options {
            api_key: "k".into(),
            token_url: "https://m.invalid/api/oauth/token".into(),
            org: "o 1".into(),
            ..Default::default()
        };
        let c = super::Client::new(o).unwrap();
        assert_eq!(
            c.mgmt("/catalogs/items/replace", &[("replaceId", Some("r"))]),
            "https://m.invalid/api/v1/catalogs/items/replace?orgId=o%201&replaceId=r"
        );
    }
}

/// The non-null fields of a lookalike options object.
fn lookalike_body(options: Option<&Value>) -> Map<String, Value> {
    options
        .and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default()
}
