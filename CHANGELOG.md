# Changelog

All notable changes to this SDK. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [semver](https://semver.org/) (see STABILITY.md).

## [Unreleased]

### Added

- `jobs()` (management API): `list`, `get`, `cancel` and `wait` for long-running operations; `wait` fails with
  code `job_wait_timeout` when the job is still running at the timeout.
- `consent(subject)`: the stored consent of the person a subject belongs to (`GET /v1/consent/{subject}`).
- `Error::Http` gains `retry_after` (seconds, from `Retry-After`) and `Error::retry_after()`; a 429
  `erase_rate_limited` on `revoke` with `erase` is returned at once and never retried.
- `tombstone` and `lift_tombstone` (management API).

### Changed

- Warns once when the `api_key` does not start with `bvk_` (`expected a bvk_ secret key`). The key is never printed. `api_key_warning` is public.
- An event with only an account id sends `subject {accountId}` alone; `propertyIdScoped` is sent only for an
  anonymous id, and an event id no longer stands in for a missing subject.
- `Error::Http` has a third field, `retry_after: Option<u64>`: construct it with `retry_after: None`.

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
