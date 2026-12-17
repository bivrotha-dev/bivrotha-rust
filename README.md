# Bivrotha Rust SDK

Server-side Rust client for sending consent-gated events to Bivrotha.

```sh
cargo add bivrotha
```

```rust,no_run
use bivrotha::{Client, Event, Options, Subject};
use serde_json::json;

let c = Client::new(Options { base_url: "https://edge.example.com".into(), api_key: "sk_...".into(), ..Default::default() })?;
c.set_consent(&["analytics"]); // nothing is sent until consent is set
c.track(&Event {
    name: "purchase".into(),
    props: json!({"total": 42}).as_object().cloned().unwrap_or_default(),
    subject: Subject { account_id: "u1".into(), ..Default::default() },
    purpose: String::new(), // empty = "analytics"
})?;
# Ok::<(), bivrotha::Error>(())
```

Auth: `api_key` alone is a bearer API key; `client_id` + `client_secret` use OAuth client credentials; `property_id` + `api_key` sends a property secret as `X-Bivrotha-*` headers.

Docs: https://bivrotha.com/docs

## Compatibility and support

- Feature support across every SDK: [SDK support matrix](SUPPORT-MATRIX.md). Every mobile SDK passes the same conformance suite (`mobile-conformance.json`: consent gating, batching, retries, UUIDv7 ids, purposes); every server SDK passes `conformance.json`.
- Versioning: semver. Before 1.0 a minor release may change the API and says so in `CHANGELOG.md`; see the [stability promise](STABILITY.md).
- This repository is a read-only mirror of the SDK in the Bivrotha monorepo. Open issues here; changes land upstream and sync automatically.
