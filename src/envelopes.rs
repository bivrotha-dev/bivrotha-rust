//! Signed envelopes (IN-P22): the webhook signature and [`send_envelopes`], which posts 1 to
//! [`MAX_ENVELOPE_BATCH`] envelopes to a connector source (the `ingestUrl` of `POST /integrations`).

use crate::{Error, Result};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The signature header of a webhook delivery or signed envelope.
pub const WEBHOOK_SIGNATURE_HEADER: &str = "X-Bivrotha-Signature";
/// The largest clock difference [`verify_webhook`] accepts by default, in seconds.
pub const DEFAULT_WEBHOOK_TOLERANCE_SECS: u64 = 300;
/// The most envelopes one request carries (the edge answers 400 too_many past it).
pub const MAX_ENVELOPE_BATCH: usize = 100;

fn mac_hex(secret: &str, msg: &str) -> String {
    let mut m = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac takes any key length");
    m.update(msg.as_bytes());
    m.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// The signature header value for `body` at unix time `unix_secs`: `t=<unix>,v1=<hex hmac-sha256 of "<t>.<body>">`.
pub fn sign_webhook(secret: &str, body: &str, unix_secs: i64) -> String {
    format!("t={unix_secs},v1={}", mac_hex(secret, &format!("{unix_secs}.{body}")))
}

/// Whether `header` signs `body` and its timestamp is within `tolerance_secs` (0 = 300) of
/// `now_secs`. Any v1 may match: while a secret is rotated the header carries one v1 per secret.
/// Verify against the raw body, before any JSON parsing.
pub fn verify_webhook(secret: &str, body: &str, header: &str, tolerance_secs: u64, now_secs: i64) -> bool {
    let tol = (if tolerance_secs == 0 { DEFAULT_WEBHOOK_TOLERANCE_SECS } else { tolerance_secs }) as i64;
    let (mut ts, mut v1s) = (None, vec![]);
    for p in header.split(',') {
        match p.trim().split_once('=') {
            Some(("t", v)) => ts = Some(v),
            Some(("v1", v)) if !v.is_empty() => v1s.push(v),
            _ => {}
        }
    }
    let Some(ts) = ts else { return false };
    let Ok(t) = ts.parse::<i64>() else { return false };
    if v1s.is_empty() || (now_secs - t).abs() > tol {
        return false;
    }
    let want = mac_hex(secret, &format!("{ts}.{body}"));
    // Constant time over the bytes; an unequal length is no match (as hmac.Equal).
    v1s.iter().fold(false, |ok, v| {
        let eq = v.len() == want.len() && v.bytes().zip(want.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0;
        ok | eq
    })
}

/// A verified webhook: its type, the family that sends it, the delivery id and the parsed body.
#[derive(Clone, Debug, PartialEq)]
pub struct WebhookEvent {
    /// The event type, with a deprecated `segment_*` name already replaced by its successor.
    pub event_type: String,
    /// `data`, `management`, `alert`, `incident` or `journey`; `None` for a type this SDK version does not know.
    pub family: Option<String>,
    /// X-Bivrotha-Delivery, else the `id` of a management body.
    pub delivery_id: Option<String>,
    pub data: Value,
}

/// What [`construct_event`] needs besides the body. A zero `tolerance_secs` is 300; no `now_secs` is the clock.
#[derive(Clone, Debug, Default)]
pub struct ConstructOptions<'a> {
    pub tolerance_secs: u64,
    pub now_secs: Option<i64>,
    /// The type, when the request carries no `X-Bivrotha-Event` header.
    pub event: Option<&'a str>,
    pub delivery_id: Option<&'a str>,
    /// Refuse a type this SDK version does not know (`webhook_unknown_type`) instead of returning it with no family.
    pub strict: bool,
}

fn refusal(status: u16, code: &str, message: &str) -> Error {
    Error::Http { status, body: serde_json::json!({"error": code, "message": message}).to_string(), retry_after: None }
}

fn header<'a>(headers: &'a [(&str, &str)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, v)| k.eq_ignore_ascii_case(name) && !v.is_empty()).map(|(_, v)| *v)
}

/// The type of a body that carries no X-Bivrotha-Event (journey sends, or a bare signature).
fn type_of(data: &Value) -> Option<String> {
    if let Some(t) = data.get("type").and_then(Value::as_str) {
        return Some(t.to_string());
    }
    if data.get("source").and_then(Value::as_str) == Some("bivrotha") {
        if let Some(st @ ("firing" | "resolved")) = data.get("status").and_then(Value::as_str) {
            return Some(format!("alert.{st}"));
        }
    }
    if data.get("name").and_then(Value::as_str) == Some("journey.send") {
        let failed = data.get("attributes").and_then(Value::as_object).is_some_and(|a| a.contains_key("reason"));
        return Some(if failed { "journey.message_failed" } else { "journey.message_sent" }.to_string());
    }
    match (data.get("kind").and_then(Value::as_str), data.get("change_id")) {
        (Some(k), Some(_)) => Some(k.to_string()),
        _ => None,
    }
}

/// Verifies a webhook against its raw `body` and returns the typed event. `signature` is the
/// `X-Bivrotha-Signature` value (empty: it is read from `headers`). Refuses with `webhook_signature_invalid`
/// (401: bad or missing signature, or a timestamp outside the tolerance) or `webhook_payload_invalid` (400:
/// the body is not JSON). The legacy `sha256=<hmac of body>` of status subscriptions is accepted. A type this
/// SDK version does not know comes back with no family, so a type added later never breaks a receiver.
pub fn construct_event(secret: &str, body: &str, signature: &str, headers: &[(&str, &str)], opts: &ConstructOptions<'_>) -> Result<WebhookEvent> {
    let sig = if signature.is_empty() { header(headers, "x-bivrotha-signature").unwrap_or("") } else { signature };
    let now = opts.now_secs.unwrap_or_else(|| SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64));
    let ok = match sig.strip_prefix("sha256=") {
        Some(hex) => hex.len() == 64 && hex.bytes().zip(mac_hex(secret, body).bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0,
        None => verify_webhook(secret, body, sig, opts.tolerance_secs, now),
    };
    if !ok {
        return Err(refusal(401, "webhook_signature_invalid", "webhook signature does not match the body, or its timestamp is outside the tolerance"));
    }
    let data: Value = serde_json::from_str(body).map_err(|_| refusal(400, "webhook_payload_invalid", "webhook body is not JSON"))?;
    let named = header(headers, "x-bivrotha-event").map(str::to_string).or_else(|| opts.event.map(str::to_string)).or_else(|| type_of(&data));
    let Some(named) = named else {
        return Err(refusal(400, "webhook_unknown_type", "the webhook names no event type"));
    };
    let lookup = |t: &[(&str, &str)], k: &str| t.iter().find(|(a, _)| *a == k).map(|(_, b)| b.to_string());
    let kind = lookup(crate::webhooks_gen::WEBHOOK_SUCCESSORS, &named).unwrap_or(named);
    let family = lookup(crate::webhooks_gen::WEBHOOK_TYPES, &kind);
    if family.is_none() && opts.strict {
        return Err(refusal(400, "webhook_unknown_type", &format!("unknown webhook event type {kind}")));
    }
    let mut delivery = header(headers, "x-bivrotha-delivery").map(str::to_string).or_else(|| opts.delivery_id.map(str::to_string));
    if delivery.is_none() && family.as_deref() == Some("management") {
        delivery = data.get("id").and_then(Value::as_str).map(str::to_string);
    }
    Ok(WebhookEvent { event_type: kind, family, delivery_id: delivery, data })
}

/// What became of one envelope of a batch.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EnvelopeResult {
    pub id: String,
    /// accepted, ignored or invalid.
    pub status: String,
    pub events: u64,
    pub error: Option<String>,
    /// `Some("anonymous")` when the consent lane counted the event and did not profile it.
    pub lane: Option<String>,
    pub reason: Option<String>,
}

fn too_many(n: usize) -> Error {
    Error::Http {
        status: 400,
        body: serde_json::json!({"error": "too_many", "message": format!("a batch holds 1 to {MAX_ENVELOPE_BATCH} envelopes, got {n}")}).to_string(),
        retry_after: None,
    }
}

/// Sends 1 to [`MAX_ENVELOPE_BATCH`] envelopes in one request (one is posted as an object, more as
/// an array), signed with the source's `secret`. A batch is not atomic: read the per-item results,
/// one per envelope in request order. A single envelope that the consent lane did not keep comes
/// back with `lane: Some("anonymous")`. A refused request (401, 400 too_many) is an [`Error::Http`];
/// an empty or oversized batch is refused without a request. `now_secs` is unix time (None = now).
pub fn send_envelopes(ingest_url: &str, secret: &str, envelopes: &[Value], now_secs: Option<i64>) -> Result<Vec<EnvelopeResult>> {
    if envelopes.is_empty() || envelopes.len() > MAX_ENVELOPE_BATCH {
        return Err(too_many(envelopes.len()));
    }
    let body = if envelopes.len() == 1 { envelopes[0].to_string() } else { Value::Array(envelopes.to_vec()).to_string() };
    let now = now_secs.unwrap_or_else(|| SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64));
    let res = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .build()
        .post(ingest_url)
        .set("Content-Type", "application/json")
        .set(WEBHOOK_SIGNATURE_HEADER, &sign_webhook(secret, &body, now))
        .send_string(&body);
    let raw = match res {
        Ok(r) => r.into_string().unwrap_or_default(),
        Err(ureq::Error::Status(status, r)) => {
            return Err(Error::Http { status, body: r.into_string().unwrap_or_default(), retry_after: None })
        }
        Err(e) => return Err(Error::Transport(e.to_string())),
    };
    // An unreadable 2xx body is an answer with nothing in it.
    let answer: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    if let Some(results) = answer.get("results").and_then(Value::as_array) {
        return Ok(results
            .iter()
            .map(|r| EnvelopeResult {
                id: text(r, "id").unwrap_or_default(),
                status: text(r, "status").unwrap_or_default(),
                events: r.get("events").and_then(Value::as_u64).unwrap_or(0),
                error: text(r, "error"),
                lane: text(r, "lane"),
                reason: text(r, "reason"),
            })
            .collect());
    }
    let warn = answer.get("warnings").and_then(Value::as_array).and_then(|w| w.first());
    Ok(vec![EnvelopeResult {
        id: text(&envelopes[0], "id").unwrap_or_default(),
        status: "accepted".into(),
        events: answer.get("accepted").and_then(Value::as_u64).unwrap_or(0),
        error: None,
        lane: warn.map(|_| "anonymous".to_string()),
        reason: warn.and_then(|w| text(w, "code")),
    }])
}
