# VoiceGuard: Voice-Call Security Gateway

**Problem Number & Title:** [Problem #] – [Problem Title]
**Candidate Name:** [Full Name]
**Institution & Roll Identifier:** [College Name | Roll Number]
**GitHub Repository Link:** https://github.com/Tejaswi-1803/voiceguard
**Target Commit Hash:** [full SHA of the commit that contains this file]

---

## 1. Problem Definition

Voice-call systems exchange a stream of events (call started, transcript chunk, call ended). Those events can carry sensitive content such as emails, phone numbers, passwords, API keys, or risky code. A gateway must inspect each event, decide whether to **allow, block, or mask** it, and keep a trustworthy record of what happened, without ever storing the secret it detected. Events must also arrive in a valid order, so a call cannot, for example, produce content after it has ended.

VoiceGuard is a simulator of that gateway: an operator submits voice events, and the system enforces policy and shows the results on a dashboard.

## 2. Solution Approach with Use Case

**Use case:** a security operator wants to stop an agent or caller from leaking an API key mid-call, and then review what was blocked.

1. The operator opens the dashboard and sees live counts, a threat score, security status and system health.
2. They create or edit policies (add, enable/disable, delete) mapping a pattern category to an action: allow, block, or mask.
3. Events are posted to `/events`. The gateway validates sequence and state, scans content, and returns a decision.
4. The Call/Event monitor polls the backend and shows each call with expandable details.
5. The operator reviews the audit history, filters or searches it, and exports CSV.
6. Before changing a policy for real, they use **Dry Run**, which records the simulated decision without enforcing it.

**Trade-offs and rationale**
- *Policy-driven actions over hard-coded rules:* operators can change behaviour without a redeploy.
- *Log the finding, not the value:* the audit log records category and decision but never the matched secret, so the log cannot become a leak itself.
- *SQLite over a server database:* zero setup and easy to evaluate, at the cost of write concurrency (see Section 7).
- *Polling over WebSockets:* simpler and more robust for a demo, with slightly higher latency.

## 3. User Interface Design

A responsive vanilla HTML/CSS/JavaScript dashboard served directly by the FastAPI backend, so there is no separate frontend build step. Views: Gateway Overview (counts, threat score, status, health), Policy Management, Audit History with filter/search/CSV export, Dry Run, and Call/Event Monitor with expandable rows.

## 4. System Architecture & Technical Approach

**Formulation.** Each event is processed as a decision function: *decision = f(event, call state, enabled policies)*, with output in {allow, block, mask}. Event validation is a per-call state machine: an event is accepted only if its sequence number and the call's current state permit it.

**Components**
- **FastAPI** exposes `/health`, `/events`, `/calls/{call_id}`, `/audit`, plus policy endpoints; chosen for typed request validation and low overhead.
- **Detection layer** covers email, phone, password, API-key, sensitive-information, risky-code and vulnerability-like patterns. [Confirm: regex-based pattern matching.] Scanning is linear in content length, which suits short transcript events.
- **SQLite** stores calls, audit records and metrics, so analytics survive restarts.
- **Docker Compose** gives a reproducible run, bound to `127.0.0.1:8000` so the demo is not exposed publicly.

## 5. Invariants, Concurrency & Edge Conditions

**Invariants**
- Event sequence and call state are always valid; an out-of-order or post-termination event is rejected.
- Every decision is an explicit allow, block, or mask driven by an enabled policy.
- Matched secret values are never written to logs or the audit store.
- Dry Run never enforces: it records the simulated decision only.
- Every processed event produces an audit record.

**Edge cases covered by the 23-test suite** [adjust to your actual tests]
- Duplicate, skipped, and out-of-order sequence numbers.
- Events on unknown or already-ended calls.
- Disabled, edited, and deleted policies taking effect on the next event.
- Multiple sensitive patterns in one event.
- Dry Run versus enforced mode for the same input.
- Verification that raw secrets do not appear in audit rows or CSV export.

## 6. Empirical Benchmarks & Performance Metrics

- **Correctness:** Docker evaluation passed **23 / 23** tests.
- **Environment:** local Docker Compose, single container, SQLite, [your OS / CPU / RAM].
- **Latency / throughput:** [p50 / p95 / p99 per `/events` request and events per second, measured on your machine, with the number of events used.]
- **Baseline assumptions:** simulated events, short text payloads, single client, no network latency to a real voice provider.

## 7. Trade-Off Analysis & Scalability Limits

**Trade-offs:** simplicity (SQLite, polling, no frontend framework) was chosen over horizontal scalability and real-time push.

**Bottlenecks at 10× scale**
- *SQLite single-writer:* audit writes serialize. **Fix:** move to PostgreSQL with batched inserts.
- *Browser polling:* load grows with every open dashboard. **Fix:** WebSockets or server-sent events.
- *In-request scanning:* pattern checks add latency. **Fix:** compile patterns once, and use a queue plus worker pool for heavy analysis.
- *Per-call state in one process:* prevents scaling out. **Fix:** a shared store such as Redis.
- *No authentication:* this is a simulator, not a live voice-provider gateway. Production use needs authentication, authorization, TLS, and rate limiting.

## 8. AI Assistance Audit Log

**Tools used:** [e.g., ChatGPT, Claude, GitHub Copilot, list all with their purpose].

**Flawed-output instance:** [Write one real example. Include: (a) what you asked, (b) what the AI produced that was wrong, (c) how you detected it (a failing test, a log line, manual review), (d) the root cause, (e) your fix.]
