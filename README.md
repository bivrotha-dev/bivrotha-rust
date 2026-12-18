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
})?;
let f = c.features("u1", &["intent"], "personalization")?;
// the one recommend body (docs/recommendations.md)
let r = c.recommend(&json!({"subject": "u1", "slot": "home", "limit": 5}))?;
# Ok::<(), bivrotha::Error>(())
```

## API

| Method                                                        | Does                                                                                                                     |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `Client::new(Options)`                                        | `base_url`, `api_key`, `property_id`, `client_id`/`client_secret`                                                        |
| `set_consent(&[&str])`                                        | Granted purposes                                                                                                         |
| `track(&Event)`                                               | `Ok(true)` if sent                                                                                                       |
| `batch(&[Event])`                                             | Number sent                                                                                                              |
| `identify(&Subject, Option<&Contact>, &Props, purpose)`       | Links ids, tokenises contacts                                                                                            |
| `features(subject, patterns, purpose)`                        | Profile features                                                                                                         |
| `recommend(&Value)`                                           | Posts the one recommend body as given (`subject`, `slot`, `catalog`, `strategy`, `filters`, ...)                         |
| `flag(key, subject)`, `flag_decision(...)`, `refresh_flags()` | Local flag evaluation (ruleset v2, `GET /v1/flags`, ETag re-read every `flags_ttl`); needs the `personalization` purpose |
| `revoke(subject, &RevokeOptions)`                             | `POST /v1/consent/revoke`: withdraws purposes (all when empty)                                                           |
| `flush_offline()`                                             | With `offline_dir`, transiently failed sends wait in an outbox and replay in order                                       |
| `token_url`                                                   | Client-credentials endpoint, default `https://app.bivrotha.com/api/oauth/token`                                          |
| `normalize_contact`, `uuid_v7`                                | Helpers                                                                                                                  |

Errors: `Error::Http { status, body }` for API failures; `code()`, `message()`, `fields()`,
`request_id()`, `docs()` and `retryable()` read the API error shape. 429 and 5xx are retried first.

## Compatibility and support

- Feature support across every SDK: [SDK support matrix](SUPPORT-MATRIX.md). Every mobile SDK passes the same conformance tests (`mobile-conformance.json`: consent gating, batching, retries, UUIDv7 ids, purposes); every server SDK passes `conformance.json`.
- Versioning: semver. Before 1.0 a minor release may change the API and says so in `CHANGELOG.md`; see the [stability promise](STABILITY.md).
- This repository is a read-only mirror of the SDK in the Bivrotha monorepo. Open issues here; changes land upstream and sync automatically.
