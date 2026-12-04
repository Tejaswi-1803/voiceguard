VoiceGuard: Voice-Call Security Gateway

Problem Number & Title: Problem 4 –VoiceGuard: Voice-Call Security Gateway
Candidate Name: Valluri Tejaswi
Institution & Roll Identifier: VIT-AP 23BCE8513
GitHub Repository Link:https://github.com/Tejaswi-1803/voiceguard
Target Commit Hash: 

 1. Problem Definition

Voice-call systems exchange a stream of events (call started, transcript chunk, call ended). Those events can carry sensitive content such as emails, phone numbers, passwords, API keys, or risky code. A gateway must inspect each event, decide whether to **allow, block, or mask** it, and keep a trustworthy record of what happened, without ever storing the secret it detected. Events must also arrive in a valid order, so a call cannot, for example, produce content after it has ended.

VoiceGuard is a simulator of that gateway: an operator submits voice events, and the system enforces policy and shows the results on a dashboard.

2. Solution Approach with Use Case

Use case: a security operator wants to stop an agent or caller from leaking an API key mid-call, and then review what was blocked.

1. The operator opens the dashboard and sees live counts, a threat score, security status and system health.
2. They create or edit policies (add, enable/disable, delete) mapping a pattern category to an action: allow, block, or mask.
3. Events are posted to `/events`. The gateway validates sequence and state, scans content, and returns a decision.
4. The Call/Event monitor polls the backend and shows each call with expandable details.
5. The operator reviews the audit history, filters or searches it, and exports CSV.
6. Before changing a policy for real, they use **Dry Run**, which records the simulated decision without enforcing it.

Trade-offs and rationale
- Policy-driven actions over hard-coded rules: operators can change behaviour without a redeploy.
- Log the finding, not the value: the audit log records category and decision but never the matched secret, so the log cannot become a leak itself.
- SQLite over a server database:zero setup and easy to evaluate, at the cost of write concurrency (see Section 7).
- Polling over WebSockets:simpler and more robust for a demo, with slightly higher latency.

3. User Interface Design

A responsive vanilla HTML/CSS/JavaScript dashboard served directly by the FastAPI backend, so there is no separate frontend build step. Views: Gateway Overview (counts, threat score, status, health), Policy Management, Audit History with filter/search/CSV export, Dry Run, and Call/Event Monitor with expandable rows.

4. System Architecture & Technical Approach

Formulation.Each event is processed as a decision function: decision = f(event, call state, enabled policies), with output in {allow, block, mask}. Event validation is a per-call state machine: an event is accepted only if its sequence number and the call's current state permit it.

Components
- FastAPI exposes `/health`, `/events`, `/calls/{call_id}`, `/audit`, plus policy endpoints; chosen for typed request validation and low overhead.
- Detection layer covers email, phone, password, API-key, sensitive-information, risky-code and vulnerability-like patterns. [Confirm: regex-based pattern matching.] Scanning is linear in content length, which suits short transcript events.
- SQLite stores calls, audit records and metrics, so analytics survive restarts.
- Docker Compose  gives a reproducible run, bound to `127.0.0.1:8000` so the demo is not exposed publicly.

 5. Invariants, Concurrency & Edge Conditions

Invariants
- Event sequence and call state are always valid; an out-of-order or post-termination event is rejected.
- Every decision is an explicit allow, block, or mask driven by an enabled policy.
- Matched secret values are never written to logs or the audit store.
- Dry Run never enforces: it records the simulated decision only.
- Every processed event produces an audit record.

Edge cases covered by the 23-test suite
- Duplicate, skipped, and out-of-order sequence numbers.
- Events on unknown or already-ended calls.
- Disabled, edited, and deleted policies taking effect on the next event.
- Multiple sensitive patterns in one event.
- Dry Run versus enforced mode for the same input.
- Verification that raw secrets do not appear in audit rows or CSV export.

6. Empirical Benchmarks & Performance Metrics

- Correctness: Docker evaluation passed 23 / 23 tests.
- Environment:local Docker Compose, single container, SQLite.
- Latency / throughput: [p50 / p95 / p99 per `/events` request and events per second, measured on your machine, with the number of events used.]
- Baseline assumptions: simulated events, short text payloads, single client, no network latency to a real voice provider.

7. Trade-Off Analysis & Scalability Limits

Trade-offs: simplicity was chosen over horizontal scalability and real-time push.

Bottlenecks at 10× scale
- SQLite single-writer: audit writes serialize. Fix: move to PostgreSQL with batched inserts.
- Browser polling:load grows with every open dashboard. Fix: WebSockets or server-sent events.
- In-request scanning: pattern checks add latency. Fix: compile patterns once, and use a queue plus worker pool for heavy analysis.
- Per-call state in one process: prevents scaling out. Fix: a shared store such as Redis.
- No authentication: this is a simulator, not a live voice-provider gateway. Production use needs authentication, authorization, TLS, and rate limiting.

8. AI Assistance Audit Log

Tools used:Python 3.11   Runs the backend, event processing, detection logic, and scripts.
            FastAPI      Provides the VoiceGuard REST API and serves the dashboard.
            Pydantic     Defines and validates API request and response data.
            SQLite       Persists call events, gateway policies, audit records, and analytics data locally.
            (sqlite3)
            Uvicorn      Runs the FastAPI application as an ASGI server.
            HTML         Defines the dashboard structure and pages.
            CSS	         Provides the dark responsive layout and visual styling.
            VanillaJS    Handles navigation, API calls, policy actions, filtering, CSV export,                                        monitoring updates, and dashboard state; no frontend framework is used.
            Docker	     Packages the backend and its runtime dependencies into a container.
            Docker       Starts the local API and runs the evaluation service;
            Compose
            pytest	     Runs the automated backend/API test suite; the Docker evaluation passed 23 tests.
            httpx	       Provides HTTP client support used by the tests
            Git	         Tracks the source locally. Commit 9f2bc86 exists on main.
            GitHub	     Intended remote repository, but the project has not been pushed yet because GitHub                          wasn’t signed in and no remote repository was created. GitHub Pages would not run                           this FastAPI backend.
            VS Code/     Development environment and coding assistant.
            Copilot
            
            

Flawed-output instance: 
AI Assistance Audit Log – Incorrect Product Branding

(a) What I asked:
I asked the AI assistant to build a professional dashboard for my project, VoiceGuard – AI Voice Agent Safety & Invariant Verification Framework.

(b) What the AI produced that was wrong:
The AI initially named the dashboard 'Cybersecurity Gateway Policies Dashboard' instead of using the actual project name, VoiceGuard.

(c) How I detected it:
I manually reviewed the running dashboard in my browser and noticed that its title did not match my project. I asked the AI to correct the branding. This was detected through manual review, not a failing test.

(d) Root cause:
The AI incorrectly used the name of a gateway feature as the overall application name, even though I had specified VoiceGuard as the project identity.

(e) My fix:
I instructed the AI to replace the incorrect branding with VoiceGuard. The page title and descriptive text were updated. I also verified the browser title in index.html and added an assertion in test_api.py to check the expected title.
