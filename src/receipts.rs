//! Typed answers of the edge write routes: receipts (EV-31), a waited write (EV-19) and the batch
//! defaults (EV-20).

use crate::{Subject, PURPOSES};
use serde_json::{json, Value};
use std::collections::HashMap;

/// One event's receipt.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Receipt {
    pub index: usize,
    pub id: String,
    /// accepted, quarantined, duplicate, test, rejected, valid, anonymous, sampled or overBudget.
    pub status: String,
    pub reason: String,
    /// Present on a request that waited (EV-19): what became of the event, `{status, ...}`.
    pub fate: Option<Value>,
    /// duplicate: the id of the first event it repeats (its own id when the same eventId came before).
    pub duplicate_of: String,
    /// duplicate: when the edge first received the event it repeats (RFC 3339).
    pub first_received_at: String,
    /// duplicate: whether the body equals the first one's; `None` when the first body is unknown.
    /// `Some(false)` means the first body stays and yours is ignored.
    pub payload_matches: Option<bool>,
}

/// What a write that waited reports (EV-19).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WaitOutcome {
    /// true: every waited event left the queue and the answer was a 200.
    pub reached: bool,
    pub waited_ms: u64,
    /// `busy`: the edge was holding its maximum number of waiting requests and did not wait.
    pub skipped: String,
}

/// The 202 body of an edge write route.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Receipts {
    /// Events per status (`accepted`, `duplicate`, `rejected`, ...).
    pub counts: HashMap<String, u64>,
    pub dry_run: bool,
    /// true when every event of the request was a duplicate: a retry of a request that already landed.
    pub replayed: bool,
    /// How many duplicates carry a body that differs from the first one.
    pub payload_mismatches: u64,
    pub events: Vec<Receipt>,
    pub request_id: String,
    pub wait: Option<WaitOutcome>,
    /// The body as the edge sent it.
    pub raw: Value,
}

const COUNTERS: [&str; 9] = [
    "accepted",
    "quarantined",
    "duplicate",
    "test",
    "rejected",
    "valid",
    "anonymous",
    "sampled",
    "overBudget",
];

impl Receipts {
    pub fn from_value(v: &Value) -> Receipts {
        let s = |o: &Value, k: &str| o[k].as_str().unwrap_or_default().to_string();
        Receipts {
            counts: COUNTERS
                .iter()
                .map(|k| (k.to_string(), v[k].as_u64().unwrap_or(0)))
                .collect(),
            dry_run: v["dryRun"].as_bool().unwrap_or(false),
            replayed: v["replayed"].as_bool().unwrap_or(false),
            payload_mismatches: v["payloadMismatches"].as_u64().unwrap_or(0),
            events: v["events"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .enumerate()
                        .map(|(i, r)| Receipt {
                            index: r["index"].as_u64().map_or(i, |n| n as usize),
                            id: s(r, "id"),
                            status: s(r, "status"),
                            reason: s(r, "reason"),
                            fate: r.get("fate").filter(|f| !f.is_null()).cloned(),
                            duplicate_of: s(r, "duplicateOf"),
                            first_received_at: s(r, "firstReceivedAt"),
                            payload_matches: r["payloadMatches"].as_bool(),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            request_id: s(v, "requestId"),
            wait: v["wait"].is_object().then(|| WaitOutcome {
                reached: v["wait"]["reached"].as_bool().unwrap_or(false),
                waited_ms: v["wait"]["waitedMs"].as_u64().unwrap_or(0),
                skipped: s(&v["wait"], "skipped"),
            }),
            raw: v.clone(),
        }
    }
}

/// What [`crate::Client::wait_processed`] returns: the event's fate and the full receipts.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WaitedWrite {
    /// The fate of the event, `{status, ...}`; `None` when the edge did not accept it (read `receipts.events`).
    pub fate: Option<Value>,
    pub reached: bool,
    pub waited_ms: u64,
    /// `busy` when the edge did not wait.
    pub skipped: Option<String>,
    pub receipts: Receipts,
}

/// What [`crate::Client::batch_with`] returns.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BatchResult {
    /// Events sent (those whose purpose is consented).
    pub sent: usize,
    /// The edge's receipts; empty when nothing was sent or the send waits in the offline outbox.
    pub receipts: Receipts,
}

/// Fields shared by the events of one batch, sent once in `defaults` and applied by the edge to each
/// event that lacks them (EV-20). `subject`, `context` and `provenance` merge one level deep (the
/// event's keys win); the rest are whole values. This client always sends its own purposes and
/// provenance on each event, so use defaults for `context`, `consent_ref` and `sent_at`.
/// Empty fields are not sent.
#[derive(Clone, Debug, Default)]
pub struct BatchDefaults {
    pub subject: Option<Subject>,
    /// Short purpose names (`analytics`, ...).
    pub purposes: Vec<String>,
    pub context: Option<Value>,
    /// Client clock at send time (RFC 3339); the edge removes the clock skew from every occurredAt.
    pub sent_at: String,
    pub consent_ref: String,
    pub provenance: Vec<(String, String)>,
    pub test: Option<bool>,
}

impl BatchDefaults {
    pub(crate) fn to_wire(&self) -> Value {
        let mut d = json!({});
        if let Some(who) = &self.subject {
            let mut s = json!({});
            if !who.anonymous_id.is_empty() {
                s["propertyIdScoped"] = json!(who.anonymous_id);
            }
            if !who.account_id.is_empty() {
                s["accountId"] = json!(who.account_id);
            }
            d["subject"] = s;
        }
        if !self.purposes.is_empty() {
            let ps: Vec<&str> = self
                .purposes
                .iter()
                .map(|p| {
                    PURPOSES
                        .iter()
                        .find(|(k, _)| *k == p.as_str())
                        .map_or(p.as_str(), |(_, w)| w)
                })
                .collect();
            d["purposes"] = json!(ps);
        }
        if let Some(c) = &self.context {
            d["context"] = c.clone();
        }
        if !self.sent_at.is_empty() {
            d["sentAt"] = json!(self.sent_at);
        }
        if !self.consent_ref.is_empty() {
            d["consentRef"] = json!(self.consent_ref);
        }
        if !self.provenance.is_empty() {
            d["provenance"] = Value::Object(
                self.provenance
                    .iter()
                    .map(|(k, v)| (k.clone(), json!(v)))
                    .collect(),
            );
        }
        if let Some(t) = self.test {
            d["test"] = json!(t);
        }
        d
    }
}
