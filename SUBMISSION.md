 VoiceGuard: Voice-Call Security Gateway

Problem Number & Title: Problem 4 – AI Voice Agent Safety & Invariant Verification  
Candidate Name: Valluri Tejaswi  
Institution & Roll Identifier: VIT-AP, 23BCE8513  
GitHub Repository Link:https://github.com/Tejaswi-1803/voiceguard  
Target Commit Hash: cd99ebb93fabb80e2a4efc8f7759b5409f9c4411

1. Problem Definition

AI voice systems process sensitive information and execute actions based on conversation events. Incorrect event ordering, duplicate requests, missing consent, or unsafe content can cause security and privacy risks. VoiceGuard is a prototype that demonstrates policy-based inspection and voice-event safety checks through simulated gateway decisions.

 2. Solution Approach with Use Case

VoiceGuard provides an operator dashboard to manage security policies and inspect submitted content. It supports ALLOW, BLOCK, and MASK decisions, with the highest-priority matching policy determining the result. Dry Run records the simulated decision without enforcing an action on external traffic.

For example, when submitted content contains an email address or a selected API-key pattern, the inspection engine identifies the matching category and applies the configured policy. Audit records retain safe summaries rather than the submitted sensitive content.

The voice-event component validates event order, consent, authorization state, and call transitions. Duplicate events are handled using event identifiers and payload fingerprints.

3. User Interface Design

The responsive dashboard is built using HTML, CSS, and JavaScript. It provides gateway overview metrics, policy management, content inspection, Dry Run, audit history, filtering, and CSV export. Operators can review decisions and monitor events through a single interface.

CSV export covers the currently loaded or filtered audit entries, rather than guaranteeing a complete server-side history export.

 4. System Architecture & Technical Approach

The backend uses Python, FastAPI, and SQLite. FastAPI exposes endpoints for health checks, event processing, call status, audit history, gateway inspection, policies, and analytics.

The inspection engine uses deterministic pattern matching: regular expressions for built-in detection signatures and case-insensitive literal matching for custom phrases. It supports selected patterns for email addresses, phone numbers, password assignments, API-key/token formats, and risky-code indicators. It is not a comprehensive DLP or vulnerability-scanning engine.

SQLite stores policy, event, and audit information. Docker Compose provides a reproducible local execution environment. The gateway is a simulator: ALLOW, BLOCK, and MASK are recorded decisions, not enforcement on real external network traffic.

 5. Invariants, Concurrency & Edge Conditions

The event processor checks call initialization, sequence numbers, consent, authorization, handoff, and call termination before allowing simulated tool actions. Duplicate requests with the same event ID and payload return the original result. Reuse of an event ID with a different payload is treated as a conflict.

Database transactions protect state updates and duplicate handling. Tests cover out-of-order events, duplicate requests, concurrent duplicate submissions, consent changes, handoff, call termination, policy operations, and Dry Run behavior. Blocked events after call termination may still advance the expected sequence number; they do not execute autonomous actions.

6. Empirical Benchmarks & Performance Metrics

The Docker evaluation completed with 23/23 automated tests passing.

One synthetic local benchmark run used 200 HTTP requests with concurrency 8:

- Throughput: 135.93 requests/second
- p50 latency: 13.08 ms
- p95 latency: 237.11 ms
- p99 latency: 940.81 ms

These results represent a local Docker, FastAPI, and SQLite test environment. They are not production capacity guarantees.

7. Trade-Off Analysis & Scalability Limits

SQLite keeps the prototype simple and reproducible but may become a write bottleneck under high concurrency. Pattern-based detection is explainable and fast for known signatures but cannot identify every possible secret or unsafe code pattern. The dashboard's CSV export is limited to loaded or filtered entries. Production deployment would require authentication, authorization backed by a trusted identity provider, TLS, rate limiting, stronger monitoring, and scalable storage.

8. AI Assistance Audit Log

Development used ChatGPT and GitHub Copilot in Visual Studio Code for implementation guidance, code review, debugging, and documentation. Supporting tools included Python, FastAPI, SQLite, Docker Compose, pytest, and Git/GitHub.

One AI-generated issue involved using “Cybersecurity Gateway Policies Dashboard” instead of the intended VoiceGuard identity. Manual browser review identified the mismatch. The branding was corrected and checked in the frontend and tests. AI-generated code and suggestions were reviewed against implementation behavior, and the final Docker evaluation passed all 23 tests.
