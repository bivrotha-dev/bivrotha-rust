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
// recommend takes any JSON body, so the edge's shape works today:
let r = c.recommend(&json!({"subjectId": "u1", "purpose": "PURPOSE_RECOMMENDATIONS", "limit": 5}))?;
# Ok::<(), bivrotha::Error>(())
```

## API

| Method | Does |
|---|---|
| `Client::new(Options)` | `base_url`, `api_key`, `property_id`, `client_id`/`client_secret` |
| `set_consent(&[&str])` | Granted purposes |
| `track(&Event)` | `Ok(true)` if sent |
| `batch(&[Event])` | Number sent |
| `identify(&Subject, Option<&Contact>, &Props, purpose)` | Links ids, tokenises contacts |
| `features(subject, patterns, purpose)` | Profile features |
| `recommend(&Value)` | Posts the body as given; use the edge shape |
| `normalize_contact`, `uuid_v7` | Helpers |

## Rules that apply to every call

- **Authenticate with the property id plus the `bvk_` secret.** They are sent as `X-Bivrotha-Property` and `X-Bivrotha-Secret`. An API key without a property id goes out as a bearer token, which the edge refuses for `bvk_` keys. The client-credentials (OAuth) option posts to the edge in 0.1.x, which does not serve the token endpoint; mint tokens at `https://app.bivrotha.com/api/oauth/token` yourself if you need them.
- **Set the base URL** to `https://edge.bivrotha.com`. There is no default.
- **Consent fails closed.** Nothing is sent until you set the purposes the person granted. A call for a purpose not granted returns false (or 0) and sends nothing. The default purpose is `analytics`; short (`advertising`) and long (`PURPOSE_ADVERTISING`) forms both work.
- **The server must also see consent.** The engine processes an event only when the person has a stored consent receipt and your organization's member policy permits the purpose ([purposes](https://bivrotha.com/docs/concepts/purposes)).
- **Retries**: 429 and 5xx are retried with jittered exponential backoff and the same `Idempotency-Key`. Other failures raise an error carrying the HTTP status and body.
- **Event ids** are generated as UUIDv7.
- **Contacts** (email, phone) are normalised and sent raw over TLS from your server; the engine tokenises them. Never hash them yourself.

## Known issues in 0.1.x

- `recommend` sends `{subject, slot, catalog}`; the edge wants `{subjectId, purpose, candidateIds, seenIds, limit}` and returns `400 bad_request`. Call `POST /v1/recommend` directly ([body](https://bivrotha.com/docs/reference/edge)).
- `features` sends `names=` (the edge reads `keys=`, so you get every feature; filter yourself) and passes the purpose through unchanged. Pass the **short** purpose, for example `personalization`; the long form returns `502`.

See [known issue K4](https://bivrotha.com/docs/known-issues#k4).

## Documentation

- [Quickstart](https://bivrotha.com/docs/quickstart)
- [Purposes and consent](https://bivrotha.com/docs/concepts/purposes)
- [Edge API reference](https://bivrotha.com/docs/reference/edge)
- [SDK matrix](https://bivrotha.com/docs/sdks)
- [Known issues](https://bivrotha.com/docs/known-issues)
- Changelog: https://bivrotha.com/docs/changelog

## License

Apache-2.0.

This repository is a read-only mirror of the package in the Bivrotha monorepo. Open issues here; changes land upstream and sync automatically.
