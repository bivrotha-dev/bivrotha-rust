//! Typed answers of `POST /v1/alias/batch` (see [`crate::Client::alias_batch`]).

use serde_json::Value;
use std::collections::HashMap;

/// One pair of `alias_batch`: the anonymous id and the account it belongs to.
#[derive(Clone, Debug, Default)]
pub struct AliasPair {
    pub anonymous_id: String,
    pub account_id: String,
    /// RFC 3339 time the link was seen (not in the future); empty = now. History is back-filled with it.
    pub observed_at: String,
}

/// The outcome of one pair.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AliasBatchRow {
    /// Position of the pair in the list you sent.
    pub index: usize,
    /// merged, linked, noop, denied, conflict, frozen or invalid.
    pub status: String,
    pub profile_id: String,
    pub merged: bool,
    pub account_was_known: bool,
    pub events_moved: u64,
    /// `{code, message, details}` of a conflict, frozen or invalid pair.
    pub error: Option<Value>,
}

/// One row per pair, in order, and the count of each status.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AliasBatchResult {
    pub results: Vec<AliasBatchRow>,
    pub counts: HashMap<String, u64>,
    /// true when the call was a dry run: nothing was changed.
    pub dry_run: bool,
}

pub(crate) const ALIAS_STATUSES: [&str; 7] = [
    "merged", "linked", "noop", "denied", "conflict", "frozen", "invalid",
];

impl AliasBatchRow {
    pub(crate) fn from_value(v: &Value, offset: usize) -> Self {
        let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        AliasBatchRow {
            index: v["index"].as_u64().unwrap_or(0) as usize + offset,
            status: s("status"),
            profile_id: s("profileId"),
            merged: v["merged"].as_bool().unwrap_or(false),
            account_was_known: v["accountWasKnown"].as_bool().unwrap_or(false),
            events_moved: v["eventsMoved"].as_u64().unwrap_or(0),
            error: v.get("error").filter(|e| !e.is_null()).cloned(),
        }
    }
}
