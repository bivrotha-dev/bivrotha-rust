# Bivrotha Rust SDK

Server-side Rust client for Bivrotha: consent-gated events, identify with contact tokenisation, and profile reads. Blocking HTTP.

## Install

Not on crates.io yet:

```sh
cargo add bivrotha --git https://github.com/bivrotha-dev/bivrotha-rust
```

## Usage

```rust,no_run
use bivrotha::{Client, Event, Options, Subject};
use serde_json::json;

let c = Client::new(Options {
    base_url: "https://edge.bivrotha.com".into(),
    api_key: std::env::var("BV_SECRET").unwrap(),
    property_id: std::env::var("BV_PROPERTY").unwrap(),
    ..Default::default()
})?;
c.set_consent(&["analytics"]); // nothing is sent until consent is set
c.track(&Event {
    name: "purchase".into(),
    props: json!({"total": 42}).as_object().cloned().unwrap_or_default(),
    subject: Subject { account_id: "u1".into(), ..Default::default() },
    purpose: String::new(), // empty = "analytics"
    ..Default::default()
})?;
let f = c.features("u1", &["intent"], "personalization")?;
// the one recommend body (docs/recommendations.md)
let r = c.recommend(&json!({"subject": "u1", "slot": "home", "limit": 5}))?;
# Ok::<(), bivrotha::Error>(())
```

## API

| Method                                                        | Does                                                                                                                                                                                  |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Client::new(Options)`                                        | `base_url`, `api_key`, `property_id`, `client_id`/`client_secret`                                                                                                                     |
| `set_consent(&[&str])`                                        | Granted purposes                                                                                                                                                                      |
| `track(&Event)`                                               | `Ok(true)` if sent                                                                                                                                                                    |
| `batch(&[Event])`                                             | Number sent                                                                                                                                                                           |
| `batch_with(&[Event], Option<&BatchDefaults>)`                | Batch with shared `defaults` sent once; returns `BatchResult { sent, receipts }` (`replayed`, `payload_mismatches`, per-event `duplicate_of`, `first_received_at`, `payload_matches`) |
| `wait_processed(&Event, timeout_ms)`                          | `?wait=processed`: the event's fate (`fate`, `reached`, `waited_ms`, `skipped`); `Ok(None)` without consent                                                                           |
| `alias_batch(&[AliasPair], dry_run, purpose)`                 | `POST /v1/alias/batch`: per-pair status, `observed_at`, dry run; needs `personalization` consent                                                                                      |
| `event_id_from(namespace, &[parts])`                          | Deterministic UUIDv5 event id (EV-18)                                                                                                                                                 |
| `identify(&Subject, Option<&Contact>, &Props, purpose)`       | Links ids, tokenises contacts                                                                                                                                                         |
| `features(subject, patterns, purpose)`                        | Profile features                                                                                                                                                                      |
| `recommend(&Value)`                                           | Posts the one recommend body as given (`subject`, `slot`, `catalog`, `strategy`, `filters`, ...)                                                                                      |
| `flag(key, subject)`, `flag_decision(...)`, `refresh_flags()` | Local flag evaluation (ruleset v2, `GET /v1/flags`, ETag re-read every `flags_ttl`); needs the `personalization` purpose                                                              |
| `revoke(subject, &RevokeOptions)`                             | `POST /v1/consent/revoke`: withdraws purposes (all when empty)                                                                                                                        |
| `consent(subject)`                                            | `GET /v1/consent/{subject}`: stored consent of the person the subject belongs to                                                                                                      |
| `flush_offline()`                                             | With `offline_dir`, transiently failed sends wait in an outbox and replay in order                                                                                                    |
| `token_url`                                                   | Client-credentials endpoint, default `https://app.bivrotha.com/api/oauth/token`                                                                                                       |
| `normalize_contact`, `uuid_v7`                                | Helpers                                                                                                                                                                               |

Trace context: set `Event::traceparent` (or `Options::traceparent` for a client built per request from the
incoming `traceparent` header). Only valid W3C values (lower-case hex, non-zero ids, version not `ff`) are sent, as the
event's top-level `traceparent`; an invalid one is dropped and the event still goes out. `valid_traceparent` checks one.

Signed envelopes: `send_envelopes(ingest_url, &secret, &[envelope], None)` posts 1 to 100 envelopes (`serde_json::Value`) to a connector source (the `ingestUrl` of `POST /integrations`), signed with the source's secret, and returns one `EnvelopeResult` per envelope in request order (`lane` is `Some("anonymous")` when the consent lane did not profile a single envelope). A refused request is an `Error::Http` (`bad_signature`, `too_many`). `sign_webhook(secret, body, unix)` and `verify_webhook(secret, body, header, tolerance_secs, now)` are the `X-Bivrotha-Signature` helpers (`t=<unix>,v1=<hex hmac-sha256 of "<t>.<body>">`; constant-time compare).

Management API (`/api/v1` on the host `token_url` points at; needs `client_id`/`client_secret`):

```rust,ignore
let page = client.aspects(&[("domain", "demographics"), ("limit", "50")])?;
for a in client.paginate("/audiences", &[("sort", "-createdAt")]) {
    let a = a?; // stops after the first error
}
client.set_aspect_override("demographics.age_band", &json!({"label": "Age group"}))?;
```

Jobs of long operations: `client.jobs().list(&[("status", "running")])`, `get(id)`, `cancel(id)` and
`wait(id, timeout, interval)`, which returns the ended job or an error with code `job_wait_timeout`.

Also `aspects_all`, `aspect(key, depth)`, `aspect_domains`, `clear_aspect_override`, `billing`
(with `devLookups`), `install_vocabulary(Some("v1"), merge)`, `delete_events`, `refund`, `refunds`,
`catalog_upsert`, `catalog_upsert_with` (effects), `catalog_import`, `catalog_delete` (reason), `catalog_changes`. `recommend` results carry `removed: [{id, reason}]`.

Every other management operation is a client method named for the Node call in snake case, for example
`dsr_export_link(id, &params)`, `log_drains_create(&params)`, `operator_access_approve(id, &Value::Null)`,
`limits_get(&params)`. Path ids are arguments; `params` is a JSON object (`&Value::Null` for none) carrying the query
fields or the JSON body (a list is comma-joined in a query); the result is the decoded JSON. `aspects_all_changes` and
`profiles_export` return a `Pages` iterator over every page; `recommend_bulk_download(id)` returns the run's rows;
`aspect_with(key, depth, types, min_weight)` and `install_vocabulary_pack(version, merge, pack)` take the graph and pack
options. The methods are generated (`node ../go/gen/gen_mgmt.mjs`) from `../go/gen/mgmt_ops.json` into `src/admin_gen.rs`; do not edit it.

Errors: `Error::Http { status, body, retry_after }` for API failures (`retry_after()` reads `Retry-After`; a 429
`erase_rate_limited` on `revoke` with `erase` is returned at once, never retried); `code()`, `message()`, `fields()`,
`request_id()`, `docs()` and `retryable()` read the API error shape; `is_plan_upgrade_required()`
with `required_plan()`/`feature()` (402) and `is_invalid_cursor()` (restart the listing), `is_quota_exceeded()` with `meter()`/`scope()`/`limit()`/`used()`/`resets_at()`/`upgrade_url()` (429 `quota_exceeded`, never retried). 429 and 5xx are retried first.

## Compatibility and support

- Feature support across every SDK: [SDK support matrix](SUPPORT-MATRIX.md). Every SDK runs the one shared conformance file (`sdk/conformance.json`, `testdata/conformance.json` in this repo): consent gating, batching, retries, UUIDv7 ids, purposes.
- Versioning: semver. Before 1.0 a minor release may change the API and says so in `CHANGELOG.md`; see the [stability promise](STABILITY.md).
- This repository is a read-only mirror of the SDK in the Bivrotha monorepo. Open issues [here](https://github.com/bivrotha-dev/bivrotha-rust/issues/new?template=sdk.yml); changes land upstream and sync automatically.
