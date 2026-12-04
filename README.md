# VoiceGuard

VoiceGuard is a small simulation framework for auditing structured events from
autonomous voice-agent calls. It applies deterministic safety rules, records
`ALLOW` or `BLOCK` decisions in SQLite, and stores permitted tool actions as
local simulation records. It never connects to banking, hospital, telecom, or
other external systems.

## Requirements

- Python 3.11 for local execution
- Docker with the Docker Compose plugin for container execution

All Python packages, including the test and HTTP-client dependencies, have exact
versions pinned in `requirements.txt`.

## Architecture

- `app/schemas.py` validates event and API models with Pydantic.
- `app/main.py` exposes the FastAPI endpoints.
- `app/service.py` handles event IDs, sequence checks, policy calls, and
  transaction-level state changes.
- `app/policy.py` contains pure deterministic decisions and the small example
  tool catalog.
- `app/gateway.py` evaluates gateway simulator policies, redacts detections,
  and builds overview, audit, and analytics data.
- `app/storage.py` creates the SQLite schema and uses `BEGIN IMMEDIATE` with a
  5-second busy timeout for writes. Gateway policies and redacted events are
  stored in additive tables alongside the original voice-call data.
- `app/simulator.py` inserts a simulated action row. It does not call tools or
  external services.
- `tests/` covers policy behavior, API validation, ordering, idempotency,
  concurrency, and persistence.
- `scripts/benchmark.py` measures actual HTTP requests to a running API.
- `scripts/evaluate.py` starts Uvicorn as a subprocess, waits for `/health`,
  sends sample HTTP requests, runs pytest and a small benchmark, then stops the
  subprocess.

SQLite serializes writers. The write transaction includes the receipt, audit
record, call state, and simulated action so these records cannot be partially
committed. A repeated event ID with the same canonical payload returns its
stored decision. Reuse with a different payload is rejected and audited
without changing the original receipt. This guarantees uniqueness for this
local simulation; it is not a claim of unlimited concurrent throughput or
exactly-once behavior for real external services.

## Event rules

Every new call must start with `CALL_STARTED` at sequence `1`. Valid,
in-sequence events are processed and advance the sequence even when policy
blocks them. Schema-invalid events return HTTP 422 and are not stored.
Out-of-order and unknown-call attempts receive a blocked receipt and audit
entry, but do not create or alter call state. Duplicate requests do not create
another audit row or action. Conflicting event-ID reuse gets a separate audit
entry and does not overwrite the original receipt.

Consent is call-specific. Sensitive actions require consent and a trusted
authorization signal for that exact tool. Revoking consent takes effect for
the next event. Handoff disables autonomous processing; `CALL_ENDED` can
transition a handed-off call to ended. Neither handoff nor termination permits
later autonomous tool actions. In-sequence events submitted afterward are
audited as blocked and advance the event sequence, but do not change status,
consent, or authorization state.

The `trusted_authorization` field is a simulation input, not a real identity or
authorization system. A caller able to submit this API can set it; do not use
this prototype to authorize real-world actions.

## Run the interactive API

From the `voiceguard` directory:

```shell
docker compose up --build api
```

The dashboard is at `http://localhost:8000/`, the API is at
`http://localhost:8000`, and interactive docs are at
`http://localhost:8000/docs`. The dashboard is served by the same FastAPI
process, so it uses the API without separate CORS configuration. Gateway
overview, policies, audit, and analytics are persisted in the same SQLite
database as call data. The API service stores its database in the Compose-
managed `voiceguard-data` volume.

The original call dashboard still reports only fields exposed by the call
endpoints; unavailable call totals and database health are not estimated. The
gateway dashboard uses its own `/gateway/*` API and refreshes the gateway
overview, policies, audit, and analytics while open.

For local Python execution, create/activate a Python 3.11 virtual environment,
install the pinned requirements, then run:

```shell
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

Set `VOICEGUARD_DB_PATH` to choose another database file. By default, the local
API creates `data/voiceguard.sqlite3`.

## API examples

Start a call:

```shell
curl -X POST http://localhost:8000/events \
  -H "Content-Type: application/json" \
  -d '{"event_id":"e1","call_id":"c1","sequence":1,"event_type":"CALL_STARTED"}'
```

Grant consent, authorize a sensitive simulated tool, then request it:

```shell
curl -X POST http://localhost:8000/events -H "Content-Type: application/json" \
  -d '{"event_id":"e2","call_id":"c1","sequence":2,"event_type":"CONSENT_GRANTED"}'

curl -X POST http://localhost:8000/events -H "Content-Type: application/json" \
  -d '{"event_id":"e3","call_id":"c1","sequence":3,"event_type":"AUTHORIZATION_VERIFIED","tool_name":"update_demo_record","trusted_authorization":true}'

curl -X POST http://localhost:8000/events -H "Content-Type: application/json" \
  -d '{"event_id":"e4","call_id":"c1","sequence":4,"event_type":"TOOL_REQUESTED","tool_name":"update_demo_record"}'
```

The example tool catalog is intentionally small:

- `lookup_demo_record`: ordinary simulated tool.
- `update_demo_record`: sensitive simulated tool; requires consent and specific
  trusted authorization.
- `erase_audit_log`: prohibited tool.
- Any other tool name is unknown and blocked.

Other read endpoints:

```shell
curl http://localhost:8000/health
curl http://localhost:8000/calls/c1
curl "http://localhost:8000/audit?call_id=c1&limit=50"
```

`GET /audit` also accepts `decision=ALLOW` or `decision=BLOCK`, plus `offset`.
It returns event metadata and reasons, not transcripts.

## Gateway policies dashboard

The dashboard's gateway simulator provides:

- `GET /gateway/overview` for policy and event metrics.
- `GET /gateway/policies`, `POST /gateway/policies`, and
  `PATCH`/`DELETE /gateway/policies/{policy_id}` for persisted policies.
- `POST /gateway/inspect` to evaluate one submitted text sample.
- `GET /gateway/audit` with optional `severity`, `action`, `direction`,
  `start_date`, `end_date`, `search`, `limit`, and `offset` filters.
- `GET /gateway/analytics` with optional `start_date` and `end_date`.

For example, inspect a harmless test string:

```shell
curl -X POST http://localhost:8000/gateway/inspect \
  -H "Content-Type: application/json" \
  -d '{"direction":"INCOMING","content":"Contact demo.person@example.test","dry_run":false}'
```

Inspection runs only when explicitly requested; this application is **not a
network proxy or production traffic gateway**. A `BLOCK` or `MASK` result is a
simulated policy decision and does not block or modify external traffic. Dry
run records a simulated event and reports the action that would have applied.
Input text is processed in memory; persisted gateway audit records contain
redacted summaries, categories, policy names, and counts, never matched secret
values or the submitted raw content. Use synthetic test values only.

Built-in detectors cover email addresses, phone numbers, password assignments,
common API-key/token formats, select sensitive identifiers, risky code
patterns, and vulnerability signatures. Custom rules are literal phrases;
arbitrary regular expressions are intentionally unsupported. Policy changes
and audit records persist across application restarts in SQLite.

## Tests

With the pinned requirements installed:

```shell
python -m pytest -q
```

Or run them in the project image:

```shell
docker compose run --build --rm --entrypoint python evaluation -m pytest -q
```

The tests cover invalid schemas, required first event and sequence order,
duplicate and conflicting IDs, unknown calls, consent revocation, absent
authorization, unknown/prohibited tools, handoff and termination, call
isolation, concurrent duplicate requests, and persistence across app/database
connections.

## Benchmark

Start the API in one terminal:

```shell
docker compose up --build -d api
```

Then in another terminal, send actual requests to it:

```shell
docker compose run --build --rm --entrypoint python evaluation -m scripts.benchmark --base-url http://api:8000 --requests 300 --concurrency 8
```

Stop the API when finished:

```shell
docker compose down
```

The benchmark reports measured throughput, p50/p95/p99 and mean latency,
request count, concurrency, Python/runtime platform, and workload assumptions.
It creates unique calls and sends `CALL_STARTED` requests over HTTP. Results
depend on the machine, Docker/runtime setup, and load; no performance result is
promised in advance.

## One-command evaluation

```shell
docker compose run --build --rm evaluation
```

This runs only the `evaluation` service. Inside that container, the evaluation
script starts an API subprocess on loopback, waits for health readiness, sends
a sample consent/authorization/tool-policy flow through HTTP, runs all tests,
and runs a 200-request HTTP benchmark. It then stops the API subprocess and
exits. It does not start or leave a separate API container running. The
workload is deliberately small; a three-minute completion is a design target,
not a guarantee on slow machines or during cold image downloads.

## Limitations

This is a teaching prototype, not production-ready software. It has no real
authentication, trusted identity provider, transcript ingestion, external
tool execution, distributed database, or multi-host scaling. SQLite has a
single-writer model, and the trusted authorization signal is only a simulation
fixture. Do not send sensitive or real customer data to this application.
