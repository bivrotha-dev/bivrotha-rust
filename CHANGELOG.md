# Changelog

All notable changes to this SDK. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [semver](https://semver.org/) (see STABILITY.md).

## [Unreleased]

### Removed

- **Breaking:** flags and experiments: `Client::flag`, `flag_decision`, `refresh_flags`, the `flags` module, `Decision` and `Options::flags_ttl`.

### Migration

- Feature flags and experiments are no longer part of Bivrotha; use a flag service such as Lucida or any OpenFeature provider. Customers keep sending `$exposure` through `track` if they want it in Bivrotha.

## [0.5.0] - 2026-12-22

The deprecation-notice period and the release-candidate week were waived for this pre-1.0 release; see Migration.

### Added

- Identifier helpers (shared vectors, `identifierHelpers`): `bivrotha::identifiers`: `normalize_email`, `normalize_phone`, `hash_identifier`, `scrub_pii`.
- Signed envelopes (IN-P22): `send_envelopes(ingest_url, secret, &[Value], now)` posts 1 to 100 envelopes to a connector source, signed like a webhook (`X-Bivrotha-Signature: t=<unix>,v1=<hex hmac-sha256 of "<t>.<body>">`), and returns one `EnvelopeResult` per envelope in request order; a refused request is an `Error::Http` (`too_many` for an empty or oversized batch, without a request). `sign_webhook` and `verify_webhook` (constant-time, any `v1` of a rotated header, 300 s tolerance) are the signature helpers. New dependencies: `hmac` and `sha2`.
- Management methods for the rest of the ops the shared conformance file names: region moves (`region_moves_plan`, `region_moves_cancel`), sandbox seed and clear, network agreement and reports, market licenses, ledger and statements, billing profile, portal, plan change, estimate and usage export, org get and update, `properties_promote`, interest settings and aspect coverage. `Options::environment` (`dev` or `staging`) now also picks the data space of management calls, sent as `?environment=` (OP-12).
- Flag rules: the `known` and `unknown` condition operators (MK-20) match like `exists` and `not_exists`; the shared vectors pin them.

- Exposure epoch (AJ-83): a flag's `epoch` (raised each time an experiment on it starts or resumes) is part of the exposure memory's key, so a new epoch sends each `$exposure` again.
- `SizeEntry` and `set_sizes(subject, sizes)` write the `sizes` preference (PF-72, PF-P40): an entry per garment domain and sizing system; empty `system`, `scale`, `width` and `length` are left out.
- `catalog_changes(catalog, kind, after, limit)` (`GET /v1/catalogs/changes`), `catalog_import(options)`, `catalog_delete(ids, catalog, reason)` and `catalog_upsert_with(.., effects)` (`profile_only` or `none` for a history load; `all` sends nothing); reason `sold` logs a delete as a sale (MK-44).
- Every management operation of the shared conformance file as a client method (about 100: `dsr_*`, `rights_*`, `limits_*`, `log_drains_*`, `properties_*`, `property_groups_*`, `operator_access_*`, `connectors_*`, `interests_*`, `requests_*`, `members_*`, `recommend_bulk_*`, `profiles_export`, `profiles_at`, ...), generated from `sdk/go/gen/mgmt_ops.json` into `src/admin_gen.rs`; `recommend_bulk_download`, `aspect_with`, `install_vocabulary_pack`.
- `Error::is_quota_exceeded()`, `meter()`, `scope()`, `limit()`, `used()`, `resets_at()` and `upgrade_url()`
  (OP-45): a 429 `quota_exceeded` is never retried, even when the body lacks `retryable:false`.
- `jobs()` (management API): `list`, `get`, `cancel` and `wait` for long-running operations; `wait` fails with
  code `job_wait_timeout` when the job is still running at the timeout.
- `consent(subject)`: the stored consent of the person a subject belongs to (`GET /v1/consent/{subject}`).
- `Error::Http` gains `retry_after` (seconds, from `Retry-After`) and `Error::retry_after()`; a 429
  `erase_rate_limited` on `revoke` with `erase` is returned at once and never retried.
- `tombstone` and `lift_tombstone` (management API).
- `alias_batch(&[AliasPair], dry_run, purpose)` (`POST /v1/alias/batch`): 1000 pairs per request, one typed row per
  pair (`status`, `observed_at` on the pair), counts per status; needs personalization consent like `alias`.
- `event_id_from(namespace, &parts)`: deterministic UUIDv5 event ids (EV-18), same vectors as every SDK.
- `batch_with(&[Event], Option<&BatchDefaults>)`: fields the events share sent once in `defaults` (EV-20), and typed
  `Receipts` back: `replayed`, `payload_mismatches`, and per event `duplicate_of`, `first_received_at`, `payload_matches`.
  `batch` is unchanged.
- `wait_processed(&Event, timeout_ms)` (`POST /v1/events?wait=processed`, EV-19): returns a `WaitedWrite` with the
  event's `fate`, `reached`, `waited_ms` and `skipped` (`busy`); the request gets the wait on top of `timeout`.
- W3C trace context (DX-107): `Event::traceparent` and `Options::traceparent` (default, e.g. the incoming request's
  header) are sent as the event's top-level `traceparent` only when valid (`valid_traceparent`, `pick_traceparent`);
  an invalid one is dropped and the event is still sent. `Event` and `Options` gain a field: use `..Default::default()`.

### Changed

- Warns once when the `api_key` does not start with `bvk_` (`expected a bvk_ secret key`). The key is never printed. `api_key_warning` is public.
- An event with only an account id sends `subject {accountId}` alone; `propertyIdScoped` is sent only for an
  anonymous id, and an event id no longer stands in for a missing subject.
- `Error::Http` has a third field, `retry_after: Option<u64>`: construct it with `retry_after: None`.

### Migration

- Code that constructs `Error::Http` adds `retry_after: None`.
- A new one-time warning appears if the API key does not start with `bvk_`; use a secret key to silence it.
- A server event with only an account id now sends `subject {accountId}`; nothing to change unless you relied on the event id as the subject.

## [0.4.1] - 2026-12-19

### Added

- `org` option (default `BIVROTHA_ORG`) sent as `?orgId` on management calls.

## [0.4.0] - 2026-12-18

### Added

- Aspects (management API): `aspects(query)` (one page), `aspects_all(query)` (every page, lazily),
  `aspect(key, depth)`, `aspect_domains()`, `set_aspect_override(key, &Value)`, `clear_aspect_override(key)`.
- `paginate(path, query)` returns `Pages`, a blocking `Iterator<Item = Result<Value>>` over any
  management list: keeps your sort and filters, adds the cursor, stops when `nextCursor` is null.
  Reads `items`, `rows`, `members` or `nodes`.
- `billing()` (includes `devLookups {used, limit}`) and `install_vocabulary(version, merge)`.
- Typed errors on `Error`: `required_plan()`, `feature()`, `is_plan_upgrade_required()` (402) and
  `is_invalid_cursor()`; `code()` is `invalid_cursor` for a 400 whose field rule is `invalid_cursor`.
  A 403 from the edge keeps its code (`server_only`, `visitor_token_invalid`, ...).

### Added

- Lookalikes: `lookalike(context, options)` (`POST /v1/lookalike`) and `lookalikeScore(seed)`
  (`POST /v1/lookalike/score`). Answers are aggregates over at least 50 neighbours; see
  docs/lookalikes.md. Scoring a known user (`accountId`/`userId`) needs a server secret key.

## [0.3.0] - 2026-12-18

### Added

- `Client::new` reads `BIVROTHA_EDGE_URL`, `BIVROTHA_API_KEY` and `BIVROTHA_PROPERTY_ID` when
  unset (`NET_*` still work); `env_default(name)`.
- `profile` (include, keys, explain), `get/set/clear_preferences`, `alias` (merge result),
  `event_fate`, `recent_events`, `changes` and `change_stream` (SSE, `names = legacy`).
- `features` sends `keys=`; routes come from the generated `routes` module.
- Local flag evaluation (`flag`, `flag_decision`, `refresh_flags`, `flags` module; ruleset v2, ETag re-reads), `revoke`, an offline outbox (`offline_dir`, `flush_offline`).
- `Error::code()`, `message()`, `fields()`, `request_id()`, `docs()`, `retryable()` read the API error shape.
- README documents every method, its edge route, retries and errors; links to the SDK support matrix and stability promise.
- Release workflow publishes to the registry when enabled (see the monorepo `docs/runbooks/sdk-releasing.md`).

### Fixed

- Client credentials go to `token_url` (default `https://app.bivrotha.com/api/oauth/token`), not the edge.

## [0.1.0]

First release.
