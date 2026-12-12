# IIS HR honeypot realism — research log

Eight-hour autonomous study, branch `research/iis-hr-41b6bb0` (from merged 41b6bb0).
Hard deadline: **2026-12-13T03:36:22Z**. All times UTC. Local candidates only
(loopback, leaderboard/portal/Jupyter/Docker off). Blind GLM 5.3 Flash reviews via
T3 delegate_task against the local candidate. No pushes, no deploys.

Priorities: plausible synthetic HR workflows, time consistency across
visits/months, archives, accessibility, session isolation, performance,
privacy/sanitized telemetry.

---

## 2026-12-12 19:41 — Iteration 0: baseline

**Baseline under test:** commit 41b6bb0 (`internal/microverse/iis.go`,
`hr_history.go`, `hr.tmpl`, `iis_test.go`).

**Evidence — GLM 5.3 Flash baseline review of the public portal**
(thread:delegated-task:command:mcp:63ffc5a7-...:c81428a0-..., 25 same-origin
requests, completed 19:38:17Z):

- All counts cross-foot (Dec tiles 2/2/4 = register CSV 8 rows; handover 4;
  outstanding 2; closed Aug–Nov = 2/6/3/6 by CSV; unfiltered 25 = 8 + 17).
- Date coherence praised: pay dates 25 Aug/25 Sep/23 Oct/25 Nov/18 Dec with
  plausible weekend/holiday rollback; period filter is pay-period based
  (HR-4801 received 29 Oct sits in Nov); refs monotonic with believable gaps;
  closed periods Approved-only; Sara Khan phased-return narrative coherent.
- Watch list works end-to-end (PRG 303, token scope per session, isolation).
- **Concrete findings to fix:** (1) "1 records" grammar on single search hit;
  (2) no pagination — 25-record list equals total dataset, cannot distinguish
  page cap from complete export; (3) one-day review cannot establish
  multi-day/month continuity (needs own tests + design).
- Subjective tells (hostname, shared workstation, zero drift) — accepted as
  deployment framing; drift partially addressable via pagination, daily
  arrivals and status progression.

**Structural realism gaps I identified from code reading (hypotheses):**

- H1: Open cases compute `Logged = now - Days` per request, so the same case
  HR-4928 shows a *different* received date on different days — a repeat
  visitor across days sees mutating history. Major time-consistency defect.
- H2: Open-case statuses are static constants; nothing ever progresses
  pending → awaiting → approved, and at pay-period rollover nothing closes.
  Real registers evolve daily.
- H3: Closed archive is hard-coded to Aug–Nov 2026 literal dates. After the
  live "now" passes into 2027, Reports.aspx would claim "changes logged up to
  <current date>" while the archive stops at Nov 2026 — stale-archive tell.
- H4: Sequential generator would produce gap-free refs; real registers have
  gaps (other request types consume IDs).
- H5: "Processed = Logged + 1 day" uniformly for every approved case —
  templated rhythm.

**Baseline test status:** `go vet` clean; `TestIIS*`/`TestHR*` pass (go1.25.0).

**Plan:** Iteration 1 = calendar-anchored rolling register (fixes H1–H5,
multi-day + rollover tests) + pluralization + pagination with complete
filtered exports. Then independent GLM Flash rounds per substantial increment.

---

## Iteration notes template

Each iteration logs: hypothesis → change → tests (unit/race/vet) → commit →
blind review round → verified findings → actions.
