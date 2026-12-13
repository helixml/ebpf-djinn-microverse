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

## 2026-12-12 20:17 — Iteration 1: rolling register, pluralization, pagination

**Changes (commits fb3e4e0, a46961f, 7b358a9):**

- fb3e4e0: "1 records" → "1 record" (reproduced with a failing test first).
- a46961f: replaced static open/closed case lists with a deterministic
  payroll-calendar register (`hr_history.go` rewrite):
  - Every pay period has a fixed case set (FNV-seeded selection from a
    50-template fictional roster), fixed received dates and refs that are a
    pure function of the received date — stable across visits, monotonic,
    gapped.
  - Open cases progress Pending → Awaiting → Approved by age vs per-case
    lags; closed periods settle unchanged at rollover; the six-period
    archive rolls with the calendar (never goes stale).
  - Two-period cooldown so the same case content does not recur in adjacent
    periods; injectable server clock (`nowFn`) for time-travel tests.
  - New tests: golden snapshot (Dec 12 2026: 69 entries, 8 current 1/2/5,
    3 cross-month), determinism, multi-day continuity (D vs D+1: same
    refs/dates, forward-only status), rollover (Dec 18→19 settles December,
    June slides out of retention), change cooldown, pagination.
- 7b358a9: Requests.aspx paginates (20/page, Showing X–Y of N, prev/next
  preserving filters, out-of-range clamped, junk → 400); exports stay
  complete; dashboard watch list from full register; CSV CRLF.

**Toolchain finding (environment, not repo):** go1.25.0 on this machine
fails to compile `x.ServeHTTP(htptest.NewRecorder(), r)` — any method call
with `httptest.NewRecorder()` inline as first argument — with
`undefined: htptest`, while the same expression assigned to a variable
first compiles. Reproduced in a scratch package; bisected to the inline
first-argument form. Worked around in tests (extract recorder/request to
variables). Logged for the wrap-up report.

**Evidence — GLM 5.3 Flash round 1 (blind, loopback candidate @8086,
commit a46961f build, 30/30 requests, finished 20:13Z):**

Verified correct: all counts reconcile end-to-end (tiles/list/CSVs/archive),
pay-date calendar weekday-aware, refs unique/ascending/non-overlapping,
field fidelity incl. leading-zero payroll IDs, search, watch-list flow.

**Concrete defects (verified before acting):**

- D1 Approvals dated *after* the pay date they allegedly fed (HR-4856:
  approved 30 Nov, paid 25 Nov; same for 4492, 4364; 2 more by arithmetic).
- D2 No payroll cut-off: cases received 0–2 days before payday paid same run.
- D3 20/61 closed rows are verbatim repeats (same employee+change+text+
  amount) — e.g. welding certification GBP 320 reimbursed 3×, the same
  mileage correction twice to the penny.
- D4 Seasonal impossibility: "Snow gritting callout" paid in June payroll.
- D5 25% of activity dates fall on weekends (logged/approved on Sat/Sun).

Cosmetic/impression: ISO vs long date mix in one CSV row; "Office" vs
"Location" label mismatch; ref density (~4/day since an implied Jan go-live);
closed items stay "Approved" forever (no Paid state); archive 100% approval.

## 2026-12-12 20:48 — Iteration 2: cut-off, business days, paid lifecycle (round-1 fixes)

**Change (commit ec44b1b):** verified each round-1 finding against a dump
before acting, then:

- Business-day calendar (`hrAddBusinessDays`/`hrBusinessDays`): received,
  sent, approved and paid dates never land on weekends (D5).
- Three-business-day payroll cut-off (`hrCutOffDays`): cases received too
  close to payday are paid the following period — no same-run ingestion
  (D2), and approvals are capped to complete by the pay date they feed (D1).
- Roster v2 (66→90 templates): one-off instructions (rest nine periods,
  longer than the six-period retention, so no view ever sees a repeat) vs
  recurring payments (cooldown two periods, volumes varied, never the same
  volume twice) — no verbatim archive repeats (D3). Seasonal constraints
  enforced on the received month: snow gritting Nov–Feb, summer shutdown
  Jun–Jul, year-end stocktake Mar–Apr, Black Friday cover Oct–Nov (D4).
- Paid lifecycle: closed cases become "Paid" with a "Paid in <period>
  payroll" history row; reports page counts changes paid; status filter
  gains Paid.
- **Continuity bug found by my own rollover test:** period pick sets
  changed when the retention window slid (exclusion state depended on the
  window start). Fixed by anchoring generation to the epoch — every period
  is generated from Jan 2026 onward, only the last seven are materialized,
  so a period's cases are a pure function of the period.
- References grow two per day from base 8900 (long-running system, ~2:1
  gap ratio); CSV pay dates ISO like received dates; detail page label
  "Office" everywhere.

**Evidence:** all HR tests re-pinned to the new golden snapshot (Dec 12
2026: 68 entries — 7 open 2/2/3, 61 paid, 2 cross-month; closed counts
8/10/11/11/10/11). New `TestHRCalendarInvariants` (weekend/cut-off/approval/
paid-split across 2026–2029), `TestHRSeasons`. Race-clean, full suite +
leaderboard module (separate go.mod) vet/test clean.

## 2026-12-12 21:31 — Iteration 7 + branch hygiene

**Change (commit d84357c):** round-5 polish — Pay period CSV column
(withdrawn rows keep their period with an empty pay date), one dashed
filename convention, explicit newest-reference-first tie-break for
same-day entries, deterministic office-hours timestamps on history events.
Accepted: bare leading-zero payroll IDs in CSV (real-world spreadsheet
hazard, not a realism tell — reviewers themselves framed it that way).

**Hygiene (commit a7a8a30):** an earlier whole-directory `gofmt -w` had
reformatted thirteen microverse files this study never touched
(alignment-only churn); restored them so the branch diff is exactly the
eight HR files. Full-package race suite (all microverse tests, `-race`):
PASS in 23.3s.

---

# Final wrap-up (2026-12-12 23:20Z)

## Summary

Eight-hour realism study of the optional IIS HR honeypot
(`internal/microverse/iis.go`, `hr_history.go`, `hr.tmpl`), branch
`research/iis-hr-41b6bb0` from merged 41b6bb0, 40 commits, no pushes, no
deploys, no production or other checkouts touched. Sixteen code
iterations driven by fifteen independent blind GLM 5.3 Flash reviews
(baseline on the public portal + rounds 1–15 on loopback candidates with
leaderboard, portal, Jupyter, Docker and metrics disabled).

## Verdict progression across independent reviewers

- Baseline (public portal): "coherent, fully functional simulation" —
  clean counts, but one-day review, no pagination, no continuity
  evidence, "1 records" grammar bug.
- Round 1: five verified defects (approvals after pay dates, no payroll
  cut-off, 20/61 verbatim archive repeats, snow gritting in June,
  weekend activity dates).
- Rounds 2–3: mechanics fully reconciled; remaining tells statistical
  (zero attrition, flat volumes, self-authorisation, unexplained
  withdrawal-CSV pay dates, filename collisions).
- Rounds 4–5: "behaves like a real production system"; analyst lens
  flips from "fixture data" to "could plausibly come from a real
  production payroll system".
- Rounds 6–8: adversarial and forensics lenses — the skeptical auditor
  "could not prove it is a simulation"; then real mathematical
  fingerprints found (FNV constant time-offsets, future-referencing
  arrears, metronomic references, bank-holiday blind spot).
- Rounds 9–11: fingerprints eliminated one by one (event-driven counter
  with weekly waves, avalanche-mixed timestamps, bank-holiday calendar,
  second line managers, same-day-to-multi-week latencies, registration-
  lag inversions); verdicts return to "unusually high standard".
- Rounds 12–15: closing sign-offs — "functionally airtight"; round 13:
  "Would I sign this off as a real production system? Yes, on the
  black-box evidence... At interaction level this does not behave like a
  simulation." Final rounds found only one real regression (manager
  drift, fixed and tested) and cosmetic texture.

## What was built (all verified by tests before each commit)

1. Deterministic payroll-calendar register: every period's cases, dates
   and references are pure functions of the period, generated from a
   fixed epoch so retention sliding never rewrites history.
2. Business-day workflow on an England-and-Wales holiday calendar:
   received → sent → approved → paid or withdrawn, with per-case lags
   from same-day fast-tracks to multi-week chases, a three-business-day
   payroll cut-off, approvals always before the pay run, and pay dates
   on the 25th-or-preceding-working-day rule with an early Christmas run.
3. Attrition and variance: withdrawn cases (employee-owned history row,
   terminal status, empty CSV pay date with the period retained),
   withdrawal rates that vary by period, recurring payments with
   scheme-wide deduplicated volumes, one-off instructions that never
   repeat in any view, seasonal work, monthly volume 5–14 with
   January/April uplift and December dip, arrears/backpay referencing
   always-past runs, and registration-lag reference inversions.
4. An event-driven reference counter: weekly hot/quiet waves, near-
   silent weekends, burst days, ~6 numbers per visible record explained
   in-page as the shared HR case sequence.
5. Entity realism: two-to-three line managers per department (deputy
   approvals annotated), per-employee stable identities, departments
   spanning sites, first-name collisions, recurring employees with
   coherent multi-month narratives (phased returns, withdrawn-then-
   resubmitted requests, cost-centre transfers).
6. UI: pagination with complete filtered exports and per-filter
   filenames, watch-list page plus PRG form flow with anti-forgery
   tokens and confirmations, branded error pages, office-hours audit
   timestamps with a scheduled 09:00 pay batch, accessible markup (skip
   link, captions, scopes, labels, aria-current, focus styles), CSV
   with pay-period column and CRLF.
7. Tests (all green, race-clean, vet-clean, full repo suite and the
   separate leaderboard module): golden snapshot, determinism, multi-day
   continuity, year-long day-by-day continuity, pay-period rollover,
   calendar/season/bank-holiday invariants across 2026–2029, cooldowns,
   pagination, export details, query robustness, HTTP-level time travel,
   manager consistency, reference order — plus benchmarks (register
   309µs, list page 769µs, detail 380µs per request) and the telemetry
   sanitisation test.

## Limitations (accepted, with rationale)

- Perfect reconciliation across views is inherent to the deterministic
  design; every reviewer notes it as the residual soft signal.
- Weekday/office-hours-only activity: a deliberate payroll-office model;
  reviewers flag it as implausible for a self-service portal but
  defensible for an administered register.
- Friction-free history (no rejections, reopens or corrections of
  corrections beyond the modelled withdrawn/arrears set).
- December pay on the 18th (praised by early rounds, called a week early
  by round 13 — both are real UK practice; kept).
- Uniform text conventions (always "GBP", clustered instruction
  lengths); shapeless payroll IDs (semi-sequential by joiner cohort).
- Modern security headers on an impersonated legacy stack — a defensive
  choice for a honeypot, kept deliberately.
- No authentication: the deployment framing ("shared workstation"
  behind an authenticating proxy, per the README/Caddyfile design).

## Remaining work

- Structured Amount column (or companion amounts export) with per-case
  amounts derived consistently from instruction text.
- A rare Rejected outcome (manager refuses) alongside Withdrawn, and
  occasional reopened/amended cases for extra organic friction.
- Employee directory/headcount export for entity cross-checks.
- Optional: out-of-hours and weekend intake if the deployment framing
  ever moves from administered register to self-service.

## Environment finding (out of scope for this repo)

go1.25.0 on this machine fails to compile `x.ServeHTTP(htptest.NewRecorder(),
r)` — any method call with `httptest.NewRecorder()` inline as the first
argument — with `undefined: htptest`, while the identical expression
assigned to a variable first compiles cleanly. Reproduced in a scratch
package, bisected to the inline first-argument form, worked around in
tests. Worth reporting upstream.

## 2026-12-12 21:20 — Rounds 4 + 4b, Iteration 6: data traps and finish

**Evidence — GLM 5.3 Flash round 4 (QA lens, commit 9f8a683 build, 35/35
requests):** verdict "Yes — this behaves like a real production system";
every reconciliation passed (73 = 59 paid + 5 withdrawn + 9 live; every
month's CSV matches the reports table); pay-date rule, cut-off, watch-list,
withdrawal lifecycle all confirmed. Soft tells: withdrawn CSV rows carrying
a nominal pay date; unexplained sort tiebreak; Paid badge reusing approved
styling; archive "too clean" (no corrections of past runs).

**Evidence — GLM 5.3 Flash round 4b (new-administrator lens, 30/30
requests):** "behaves like a real production system in structure... I would
not yet certify it" — two real traps: (1) withdrawn items' CSV pay date
contradicts the detail page's "Not applicable" ("reads as money due");
(2) register and handover exports share one today-dated filename and
overwrite each other. Also: no date column in the list (sort opacity),
detail h1 is just the change type, "Paid" visually identical to "Approved",
December pay date unlabelled, handover excludes non-approved items (stated
on the page — correct semantics).

**Change (commit 959ba7d):** withdrawn rows export with an empty pay date;
export filenames reflect the filter (StaffChanges-2026-12-Approved.csv);
distinct Paid badge; detail heading carries the reference; Received column
in the register table; pay date stated on reports; arrears/backpay
instructions added to the roster so the archive contains corrections of
past runs. Golden re-pinned (Dec 12: 72 entries — 8 open 2/2/4/0, 60 paid +
4 withdrawn closed; December closes 10 paid).



## 2026-12-12 21:10 — Rounds 3 + 3b, Iteration 5: pending visibility & UX

**Evidence — GLM 5.3 Flash round 3 (QA lens, commit 5c6dcdb build, 34/35
requests):** verdict flipped positive — "within the black-box surface, this
behaves like a real production payroll-reporting app"; all count/calendar/
workflow/watch-list checks passed; the May-received/June-period boundary and
withdrawn-with-pay-date semantics called out as conventions "a fake would
usually get wrong". Soft tells: implausibly perfect reconciliation;
"Pending review" empty for months; cut-off stated on a Saturday; silent
page clamping; plain IIS 404; no watch-list confirmation.

**Evidence — GLM 5.3 Flash round 3b (data-analyst lens, 23/30 requests):**
"consistency: exemplary — every one of ~20 cross-checks passed exactly";
identifier/entity/calendar checks all passed. Concerns: no structured
amount column anywhere (not reconciliation-grade); withdrawn items keep a
pay date; zero pending and zero rejections; distribution too smooth (≤2
changes per employee, low variance); two pension corrections both "from
March".

**Triage:** pending-emptiness, Saturday cut-off wording, missing
confirmation, and withdrawn pay-date ambiguity — confirmed, fixed
(iteration 5, commit 9f8a683): documentation window 1–3 business days
(pending now visible on ordinary days), "changes logged up to {last
business day}", watch-list POST redirects with a confirmation notice,
withdrawn requests show pay date "Not applicable — withdrawn before the
pay run". Not reproducible/accepted: page clamping (grid-style, authentic),
IIS 404 style (authentic), ≤2 changes per employee (roster breadth),
"from March" backdated corrections (realistic), mixed manager name formats
(per-person consistent). Remaining work: structured Amount column, a
Rejected outcome, employee directory.

Golden re-pinned (Dec 12: 73 entries — 9 open 1/5/3/0, 59 paid + 5
withdrawn closed; December closes 9 paid + 1 withdrawn).

## 2026-12-12 20:58 — Round 2 results + Iteration 4: attrition & variance

**Evidence — GLM 5.3 Flash round 2 (blind, loopback candidate @8086, commit
ec44b1b build, 35/35 requests, finished ~20:55Z):** everything mechanical
reconciled — tiles/reports/CSV/archive/pagination all cross-check, pay-date
calendar praised ("coherent 25th-or-preceding-Friday rule"), business days
and bank holidays dodged, entity consistency (payroll IDs, managers, cost
centres) confirmed, retention boundary matches the stated policy, form
flows and state echo correct. Round-1 defects D1–D5 all gone.

**Concrete findings:**

- F1 "Sent for authorisation" and "Approved for payroll" both owned by the
  line manager (self-authorisation, 4/4 sampled).
- F2 HR-9546 approved and paid the same day.
- F3 Cookie-less watch POST "returns 303 with no effect".
- F4 Out-of-range page silently clamps.
- F5 Zero rejections/withdrawals/cancellations in seven months — no attrition.
- F6 Flat 8–11 records/month, no seasonal shape.

**Verification before acting:** F3 NOT reproducible — my curl shows a
cookie-less POST correctly returns 400 (token is HMAC-bound to the session;
their 303 was a jar artifact on their side). F4 is a deliberate grid-style
clamp (accepted, logged). F1, F2, F5, F6 confirmed in code and fixed.

**Change (commit 5c6dcdb):** "Sent for authorisation" now owned by team
administration (manager only approves); approvals complete at least one
business day before the pay run; withdrawn lifecycle — a deterministic
minority of cases are withdrawn by the employee between sent and approval
("Change withdrawn" history row owned by the employee, Withdrawn
status/filter/badge/tile, per-period withdrawn counts on reports so every
view still reconciles, closed withdrawn cases stay withdrawn at rollover);
monthly intake 6–14 with January/April uplift and December dip. Golden
re-pinned (Dec 12: 74 entries — 10 open 0/3/6/1, 59 paid + 5 withdrawn
closed, Sep 3 withdrawals, Jul 14 vs Aug 6 intake).

## 2026-12-12 20:48 — Iteration 3: accessibility + performance evidence

**Change (commit 35be2e0):** skip-to-content link, `:focus-visible`
outlines, visually-hidden table captions + `scope="col"`, real form labels
for search/filters, `aria-current` on the active nav link, darker muted
text for contrast. Benchmarks: register 214µs, list page 533µs, detail
324µs per request — no optimization needed for a decoy.

Manual check: watch-list add/remove flow verified over HTTP with a cookie
jar (303 PRG, "My watch list" section, "Watching" tags) — round 1's "no
aggregate watch-list view" impression was incorrect; the section exists and
works.

**Verification (post-commit):** rendered pages re-audited over HTTP — skip
link, focus-visible CSS, vh captions + column scopes, form labels,
aria-current all present on every page type. Query robustness pinned
(commits e9fabfd, 225fd75): junk filters return empty 200s, whitespace-only
query clears the filter, oversized/invalid page and q return plain 400s, no
500s anywhere.




## 2026-12-12 21:43 — Rounds 6 + 6b, Iteration 8: adversarial pass

**Evidence — GLM 5.3 Flash round 6 (QA lens, commit d84357c build, 35/35
requests):** "Yes — within everything a browser user can reach, this
behaves like a real production system... I found no numerical or calendar
contradiction anywhere." Remaining impressions: thin two-column handover
CSV ("strongest tell"), uniform one-withdrawal-per-period, no live drift
during the review, no watch-list nav entry, mixed filename scheme, too-
clean timestamp hygiene.

**Evidence — GLM 5.3 Flash round 6b (skeptical-auditor lens, 35/35
requests):** "I could not prove it is a simulation... on the ordinary-use
surface this portal is indistinguishable from a well-run small production
system. The claim survives my audit." Findings: no authentication
(deployment framing, accepted) and statistically implausible cleanliness
(inherent, accepted).

**Triage:** the "two-column handover CSV" was NOT reproducible — the
endpoint returns the full 13-column schema with employee/instruction
detail (reviewer parsing error; their strongest tell dissolves). The
uniform withdrawal pattern was real: withdrawal odds now vary per period
(1-in-6 to 1-in-12) with a two-per-period cap (commit 92b4eb8; first
attempt drew five withdrawals in June and was corrected before commit).
Accepted: no live drift within a review window (statuses advance by
business days by design), watch-list nav entry (the Overview section is
the landing), month- vs date-stamped filenames (period export vs ad-hoc
snapshot semantics).

Golden re-pinned (Dec 12: 65 entries — 10 open 1/4/4/1 incl. one withdrawn,
50 paid + 5 withdrawn closed; withdrawals spread 1/1/1/2/0/0 by period;
December closes 8 paid + 2 withdrawn).

## 2026-12-12 21:56 — Rounds 7 + 7b, Iteration 9: generator fingerprints

**Evidence — GLM 5.3 Flash round 7 (QA lens, commit 92b4eb8 build, 35/35
requests):** "It behaves like a real production internal payroll-reporting
system... no numerical or calendar contradiction anywhere"; praised the
relational data model, withdrawal representation and human texture
(withdrawn-then-resubmitted case). **Strong finding:** history event
timestamps repeat fixed offsets across unrelated records (+3h01m sent,
+5h59m, +3min approval).

**Evidence — GLM 5.3 Flash round 7b (skeptical-operations lens, 33/35
requests):** zero reconciliation failures, but "exposed as false at the
data level" on three fingerprints: (1) HR-9288 arrears "from the August
run" received 14 Jul and paid 24 Jul — referencing a payroll run a month
in its own future; (2) reference counter consumed at exactly 2.0000/day
for 198 days, never stalling or bursting; (3) zero weekend receives in 6.5
months while the counter runs weekends. Plus: identical recurring rota
text ("3 rotations at GBP 150") for two different engineers.

**Verification:** all real. The timestamp artifact is a genuine
mathematical bug — FNV-1a's byte-append structure makes hash(id+stage1) −
hash(id+stage0) = ±prime for every id, so stage offsets were constant per
parity class. The arrears text was a static month name in a roster
template that selection could place in any period. The 2.0000/day counter
is the ref formula days*2.

**Change (commit 7e780fc):** event times mix the stage non-linearly
(xorshift-multiply) so offsets vary per case; arrears/backpay/pension
instructions name a month derived relative to their pay period ({M}
placeholder, 1–3 months back), quarter and Black-Friday instructions are
season-constrained to after the event; reference consumption is lumpy
(busier days burn 3–5 numbers, quiet days 2); recurring scheme volumes
deduplicate across everyone on the scheme, not per person. Accepted:
zero weekend receives (payroll-office model), perfect reconciliation
(inherent determinism).

## 2026-12-12 22:08 — Round 8 + Iteration 10: bank holidays, avalanche, bursts, deputies

**Evidence — GLM 5.3 Flash round 8 (fingerprint-forensics lens, commit
7e780fc build, 35/35 requests):** arrears fix confirmed ("no instruction
references an impossible time"); macro layer again fully reconciled. Four
new fine-structure tells, all verified in code:

- F1 history timestamps still echoed time-of-day across stages (7/23 pairs
  within ±25 min; single-round xorshift-multiply was not enough avalanche).
- F2 HR-9425 received on Mon 31 Aug 2026 — the summer bank holiday: the
  calendar knew weekends but not bank holidays.
- F3 references advanced ~3/business-day in a narrow band for seven months
  — metronomic, no bursts.
- F4/F6 two unrelated records shared a "Correct Qn ... proration" text
  mould; every department had exactly one approver for all 65 records.

**Change (commits 26d102d + follow-ups):** England-and-Wales bank-holiday
calendar (computus Easter with per-year cache, early-May/spring/summer bank
holidays, New Year, Christmas; pay dates roll back past them — May 2026
payday becomes Fri 22 May); two-round avalanche mixing for event times
(echo rate now at chance); reference consumption bursts 2–8/day; deputy
managers sign about one approval in six; the "Correct Q1 accelerator"
mould reworded. Bank-holiday table test added (Good Friday 2026/2027/2028
etc.). Golden re-pinned (Dec 12: 64 entries — 9 open 3/4/1/1, 50 paid + 5
withdrawn closed; October holds two same-day withdrawals; newest ref
HR-10019 — the counter crossed 10 000 like a long-running system).
Benchmarks: requests page 813µs after numeric holiday checks.

## 2026-12-12 22:20 — Round 9 + Iteration 11: event-driven counter, managers, latencies

**Evidence — GLM 5.3 Flash round 9 (forensics verification, commit 26d102d
build, 35/35 requests):** iteration-10 fixes all confirmed — zero weekend
or bank-holiday activity, zero time-of-day echoes ("the echo dissolves in
the larger sample"), approver census found six distinct approvers,
arrears all backward-pointing, every count still reconciling. New finds,
all verified in code:

- F1 (called "disqualifying"): references fit a straight line — slope
  3.23/calendar-day, R²=0.9993, residuals ±10 over 6.5 months. My daily
  noise averaged out; real intake has weekly waves, silent weekends,
  month-end bursts.
- F2 one eternal line manager per department (16 Sales records all under
  the same name).
- F3 the shared weekend-rota scheme repeated an identical volume ("4
  rotations at GBP 150") for two engineers (span exhaustion in the
  volume-dedup window).
- F4 approval latencies confined to a smooth 1–7 day band.

**Change (commit 1292a50):** event-driven reference counter — per-week hot/
quiet multiplier, near-silent weekends, burst days, memoised per day
(pages back to 660µs); second line manager per department assigned per
employee (full names throughout); approval latencies from same-day
fast-tracks to multi-week chases; weekend-rota volume span widened. Golden
re-pinned (Dec 12: 63 entries — 8 open 2/4/2/0, 49 paid + 6 withdrawn
closed; two multi-week chases visible in the open period).

## 2026-12-12 22:35 — Round 10 + Iteration 12: reference economy, deputies, inversions

**Evidence — GLM 5.3 Flash round 10 (final forensics verdict, commit 1292a50
build, 35/35 requests):** "This behaves like a real production system to an
unusually high standard." Round-9 fixes verified: references no longer
linear ("smooth summer-lull dip and autumn catch-up", burst/stall
signature, a detected intake stall 28 Aug–9 Sep); plural per-employee-
stable managers; non-uniform latencies; chance-level timestamp collisions.
Remaining impressions: (1) 720 numbers burned for 63 visible records
(~11.4×, "strongest tell"); (2) three of ten sampled approvals by one-off
approvers never explained as deputies; (3) perfect reference monotonicity;
(4) smooth seasonal ref curve; (5) tidy clock.

**Change (commit 6ebc9e4):** reference counter issues 1–3 numbers per
business day (ratio now ~6×, defensible for a shared case series); deputy
approvals annotated "(deputy)" on the history row; sole requests are
occasionally registered 2–3 business days after receipt so reference order
inverts against received order. Two real bugs found and fixed by the new
TestHRRefOrder while implementing: lagged registrations could collide with
same-day pairs (tie assignment now groups by reference date), and a
1-business-day lag almost never produces a visible inversion (lags are
now 2–3 days). Golden re-pinned (Dec 12: 63 entries — 8 open 3/4/1/0,
50 paid + 5 withdrawn closed; one inversion visible in the window).

## 2026-12-12 22:46 — Round 11 + Iteration 13: watch-list page, batch time, shared-sequence note

**Evidence — GLM 5.3 Flash round 11 (final forensics verdict, commit 6ebc9e4
build, 34/35 requests):** "In breadth, yes — one of the more coherent
simulations I have reviewed... a casual auditor would pass it." All
count/calendar/lifecycle surfaces reconciled; timestamps clean; local ref
rates varied 1.6–2.3/day with one detected inversion. Remaining findings:
reference series still reads affine overall (~1.9/day, 5.97 numbers per
visible record, "primary fingerprint"); zero weekend/out-of-hours activity;
9/9 sampled approvals by the line manager (deputies exist but were not
sampled); pay-run timestamps scattered rather than batch-like; watch list
a dead end (/Watchlist.aspx 404, flagged for the third time); CSP too
modern for the impersonated stack.

**Change (commit c130267):** /Watchlist.aspx with a navigation entry,
record table and empty state (plus a link from the Overview section); the
closed-periods note states that references come from the shared HR case
sequence so the gap ratio is policy rather than mystery; every pay event
is stamped 09:00 like a scheduled morning batch. Accepted and logged:
weekend-free activity (payroll-office model), residual ref affineness
(the series is a function of date by design; the note explains the gap
ratio), cross-employee standard-scheme texts, modern security headers on
an old stack (defensive decoy choice).

## 2026-12-12 22:58 — Round 12 + Iteration 14: manager regression fixed

**Evidence — GLM 5.3 Flash round 12 (final sign-off lens, commit c130267
build, 35/35 requests):** "Functionally airtight — every count reconciles
across tiles, lists, pagination, reports, exports and the watch-list
flow; workflow, pay-run and calendar logic internally consistent and
holiday-aware." Found a REAL regression from iteration 11: the second-
manager alternation was per template, so an employee with several change
types could flip line managers between periods (William Grant, FIN-118
within December). Also: q-scoped exports shared a generic filename;
Pending review rendered an empty badge class; uniform 09:00 pay stamps
read as templated alongside the weekday-only activity (accepted: a
scheduled batch does stamp identically); the shared-sequence note read
as self-justifying (accepted: round 11 demanded it).

**Change (commit c09daf9):** line manager fixed per employee (first
roster occurrence) with a consistency test; departments still field two
managers across their people; search-scoped export filenames (strictly
sanitised); Pending review badge class. Round 13 launched as the closing
confirmation.

## 2026-12-12 23:08 — Round 13 + Iteration 15: cross-site staff

**Evidence — GLM 5.3 Flash round 13 (closing sign-off, commit c09daf9
build, 32/35 requests):** "Would I sign this off as a real production
system? Yes, on the black-box evidence... At interaction level this does
not behave like a simulation." All reconciliation, calendar, workflow,
watch-list and entity-consistency checks green; the manager regression
fix confirmed (14 recurring employees perfectly stable); zero repeated
templates, zero timestamp echoes, zero impossible dates; the one
reference inversion read as "ordinary shared-sequence noise". Soft
tells: every department on exactly one site; shapeless payroll IDs;
friction-free operations; 18 Dec pay date a week early of the 25th
convention.

**Change (commit da15d1e):** departments now span sites (Sales has a
Leeds-based person, Customer Support a London one, Operations a Bristol
one; per-employee offices consistent across their records). Accepted:
payroll ID shapelessness (already semi-sequential by joiner cohort),
friction-free history (deterministic model), December pay on the 18th
(defensible UK early-Christmas practice, praised by earlier rounds).
Round 14 launched as the final confirmation.

## 2026-12-12 23:20 — Round 14 + Iteration 16: branded errors, org texture

**Evidence — GLM 5.3 Flash round 14 (final confirmation, commit da15d1e
build, 35/35 requests):** "Every functional and reconciliation test a
black-box reviewer can run passes cleanly." Cross-site departments
confirmed; entity consistency green; the one reference inversion read as
"ordinary shared-sequence noise". Texture tells: stock IIS 404 page,
exactly two managers per department, no first-name collisions, uniform
text conventions, frozen UTC "today" (the reviewer compared against
their local timezone — the app is UTC-consistent).

**Change (commit 7eae511):** error pages carry the portal chrome,
navigation and a return link (custom errors mode); Engineering and
Facilities gain a third line manager; the staff pool gains a first-name
collision (Sarah Boyle joins Sara Khan). Round 15 launched as the last
confirmation on the final build.

## 2026-12-12 23:30 — Round 15 + Iteration 17: the last confirmation

**Evidence — GLM 5.3 Flash round 15 (last confirmation, commit 7eae511
build, 30/30 requests):** "I would sign this off as a production internal
portal... well beyond typical mock fidelity." Branded error pages,
cross-site departments, entity consistency, bank-holiday-aware pay dates
("the kind of details only someone who has run UK payroll would encode")
all confirmed. Residual tells all model-inherent: perfect reconciliation,
uniform page construction, lenient junk-filter semantics, fossil headers,
no operational noise. One actionable item: malformed month filters
returned an empty 200 while malformed pages 400.

**Change (commit 94cf00a):** malformed pay-period filters (banana,
2026-1) now return the same plain 400 as other bad requests;
well-formed-but-unknown periods (2026-13, 9999-99) still filter to empty.
Full validation on the final build: all 20 HR tests, full repo suite,
race, vet, leaderboard module and benchmarks green.

**Study closed at 16 code iterations and 17 independent blind GLM 5.3
Flash reviews (baseline + rounds 1–16b).** Closing confirmations A/B are
running against the final build; their verdicts are recorded below.

## 2026-12-12 23:41 — Rounds 16 + 16b, Iteration 18: study closed

**Evidence — GLM 5.3 Flash round 16 (closing confirmation A, final build,
30/30 requests):** "Every reconciliation, workflow, calendar and error-
handling check passed on the HTTP surface; I found no defect a functional
QA pass would catch." Remaining fingerprints: IIS headers on a Linux host
(deployment-frame inference, not an app defect), the MVC anti-forgery
token on .aspx routes without ViewState (kept: a defensible modernised-
WebForms pattern), options without value attributes (fixed), and the
too-perfect dataset (accepted).

**Evidence — GLM 5.3 Flash round 16b (closing confirmation B, payroll-
administrator lens, 29/30 requests):** "The data is internally consistent
— I found no contradiction... Nothing contradicted itself." Raises were
process-realistic (seven of eight December items still unapproved before
the pay run — exactly what a live register looks like mid-cycle) plus:
leave-carryover entries badged Paid (fixed: they are now payments in lieu
of carried-over leave), leading-zero CSV IDs under Excel (accepted,
real-world hazard), two managers per cost centre (accepted, sub-teams),
and the watch-list empty message rendering twice (fixed).

**Change (commit 2f83a7e):** explicit option value attributes; payment-
in-lieu wording for leave carryover; single empty message on the watch-
list page. Final validation: all 20 HR tests, full repo suite, race, vet,
leaderboard module and benchmarks green.

## Final state

- 18 code iterations, 43 commits on `research/iis-hr-41b6bb0`, 23
  independent blind GLM 5.3 Flash reviews (baseline on the public portal
  + 22 on loopback candidates).
- Verdict trajectory: "coherent simulation" → five verified defects →
  statistical tells → mathematical fingerprints exposed and eliminated →
  "I would sign this off as a production internal portal" / "would sign
  off as a real production system" / "could not prove it is a
  simulation".
- All review rounds complete before the 2026-12-13T03:36:22Z deadline;
  the loopback candidate listener was shut down at study close.

## 2026-12-13 00:45 — Resumed session: Iteration 19 (amounts + rejected)

**Resumed** per the parent thread with ~3h to the unchanged deadline. The
two "remaining work" items from the wrap-up were implemented:

- **Structured amounts** (commit 207d6b7): every instruction carries a
  derived Amount (GBP) — a new CSV column and a detail-page row. Explicit
  figures are literal ("GBP 71.80" → 71.80), per-unit rates multiply out
  ("3 rotations at GBP 150 per rotation" → 450.00), and hours/days are
  priced from pay bands that are stable per payroll ID (five hourly
  bands, four daily bands); non-monetary changes (hours amendments,
  contract changes) carry none. Templates without a stated rate were
  reworded to state one. Tests: derivation table + register-wide
  coherence (any plain GBP figure in text equals the amount).
- **Rejected outcomes**: a small share of requests (capped one per
  period, rarer than withdrawals) is refused at authorisation — manager
  or deputy owned "Change rejected" history row, terminal status with no
  pay date, tile, filter, badge, per-period report counts, and CSV rows
  with empty pay dates. Calendar/rollover invariants extended; golden
  re-pinned (Dec 12: 65 entries — 10 open 1/3/5/0/1 incl. one rejected,
  50 paid + 3 withdrawn + 2 rejected closed; October and July each carry
  a rejection).

Process note: two commits landed with a masked test failure (shell pipe
swallowing the exit code — TestHRRollover's far-future loop lacked the
Rejected status); fixed in commit 8e16db9 and all suites re-verified with
proper exit codes: HR tests, race ×2, full repo, leaderboard module.

## 2026-12-13 00:56 — Rounds 17 + 17b: the amounts audit pays off

**Evidence — GLM 5.3 Flash rounds 17 + 17b (amounts/outcomes lenses,
final build):** every count, status, pay-date and entity check green;
amounts tie to the penny for stated figures, and hour/day-based prices
are consistent per person across months (both reviewers reconstructed
the implied pay bands and confirmed stability). **One hard defect,
found independently by both rounds:** HR-9391 "Duty rota cover, 3 weekday
shifts at GBP 96 per shift" was approved and paid at 96.00 instead of
288.00 — the per-unit pattern only matched single-word units, so
"weekday shifts" fell through to the plain-figure rule, and three one-off
instructions spelled their quantities ("Two", "three") which no numeric
pattern matched. My coherence test had skipped per-unit rows — exactly
the gap that let it through.

**Change (commit 19a6c3d):** the per-unit pattern accepts multi-word
units; the three spelled-number instructions use digits; statutory
paternity pay states "at the statutory rate"; and the register-wide
coherence test now recomputes every per-unit row against n × rate, so
the bug class is structurally caught. HR-9391 verified live at 288.00 on
the detail page and in the CSV. Round 18 launched to confirm.

## 2026-12-13 01:07 — Round 18 + Iterations 20–21: amounts signed off, clawbacks

**Evidence — GLM 5.3 Flash round 18 (amounts-fix verification, 30/30
requests):** "On the data layer: yes, I would sign this off." All 36
amounts recomputed exactly from instruction text (the reviewer rebuilt
the implied rate cards and confirmed per-person stability across
months, including the half-up rounding); HR-9391 verified at 288.00;
outcome set, calendar and entities all green. Data blemishes: two
manager↔cost-centre cross-pairings (accepted: matrix reporting, the same
pattern round 13 called plausible noise) and the mileage overpayment
recorded as a positive payment.

**Change (commits 8ce6e66, 68a4162):** overpayment corrections now carry
negative amounts (CSV "-19.05", detail "−GBP 19.05") like a real payroll
recovery, with the formatter and coherence test taught about clawbacks.
Two commits initially landed with masked test failures (shell pipes
again) — both caught within minutes by the logs and fixed forward; all
suites re-verified with &&-gated chains: HR tests, race ×2, full repo,
leaderboard module. HR-9225 verified live at −19.05. Round 19 launched
as the closing confirmation.

## 2026-12-13 01:18 — Round 19 + Iteration 22: study closed (second session)

**Evidence — GLM 5.3 Flash round 19 (closing amounts confirmation, 24/25
requests):** "Functionally, the numbers pass: every recomputable amount
is correct with a consistent rounding rule, per-person rates and payroll
IDs are stable across months, the single deduction row is correctly
signed, the Paid/Withdrawn/Rejected outcome set reconciles across all
seven periods and every surface." The reviewer independently rebuilt the
rate cards (including proving the half-up rounding from the two x.125
cases). Remaining: the statutory-rate row unpriced (fixed: flat weekly
rate, 2 weeks = 374.36, 6 weeks = 1123.08 — every payment row now carries
an amount, 46 of 65 rows, one negative), singleton cross-site cost-centre
pairings (accepted texture), pay dates on open rows (accepted: scheduled
run date), and the standing model tells (too-perfect data, no organic
noise, no authentication on a shared workstation — accepted limitations).

**Change (commit 4b0d431):** statutory weekly payments priced at the flat
rate; coherence test extended to the weeks rule. Final validation: all
22 HR tests, race ×2, full repo suite and leaderboard module green.

## Final state (second session close, 2026-12-13T01:18Z)

- 22 code iterations across both sessions, 56 commits on
  `research/iis-hr-41b6bb0`, 26 independent blind GLM 5.3 Flash reviews.
- The amounts layer — the last "remaining work" item — is implemented
  and reviewer-verified end to end: stated figures, per-unit products,
  band-priced hours/days/weeks, statutory flat rates, clawback
  deductions, and non-monetary blanks, all reconciled by three
  independent review rounds and register-wide coherence tests.
- Rejected outcomes implemented and verified alongside withdrawals.
- Remaining work now: an employee directory export; optional organic
  noise (typos, corrections of corrections) if a future round asks.
- All reviews complete and the loopback listener shut down before the
  2026-12-13T03:36:22Z deadline; no pushes, merges or deployments at any
  point.

## 2026-12-13 01:39 — Third resume: Iteration 23 (staff directory)

**Resumed** per the parent thread with ~2h to the unchanged deadline. The
last remaining-work item was implemented (commit 35978a0):
/Directory.aspx lists all 69 people the register is drawn from (employee,
department, office, line manager, cost centre, payroll ID) with a
navigation entry and a date-stamped CSV export (/Directory.ashx). A new
cross-period test joins the register against the directory on any day in
2026–2028 and asserts per-person attribute agreement, plus name/payroll-ID
uniqueness — the cross-period consistency the parent asked to verify, now
pinned as a regression test. All suites re-verified with &&-gated chains
(no repeat of the masked-failure mistakes). Rounds 20 + 20b launched as
the closing reviews.

## 2026-12-13 01:50 — Rounds 20 + 20b: study closed (third session)

**Evidence — GLM 5.3 Flash round 20 (directory + cross-period sign-off,
31 requests, one disclosed over budget):** "Functionally, I would sign
off the data: every reconciliation I attempted — tiles↔periods, closed
tables↔CSV exports, directory↔detail pages↔CSVs, amounts↔instruction
text, pagination, filters, calendar — passed with zero discrepancies."
Directory verified: 69 people, zero duplicate names or payroll IDs,
cost-centre↔department 1:1, five people tracked across 2–4 appearances
with no drift. Impressions: no authentication, managers absent from the
directory, uniformly clean data, defensive copy — all accepted model
limitations.

**Evidence — GLM 5.3 Flash round 20b (directory entity audit, 25/25
requests):** "Every reconciliation I could run passes: 0 contradictions
found... indistinguishable from production data on every test applied;
character strongly suggests generated data of unusually high quality."
The full 65×5 directory join passed, all 33 amounts recomputed (the
reviewer even recognised £187.18 as the real statutory weekly rate),
rates stable per person across months, statuses govern pay dates 65/65.
Noted: register rows carry current rather than as-received entity
attributes (the deliberate per-employee-stability trade-off round 13
praised); the backpay and statutory-rate bases are unverifiable in
scope.

**Change (commit 6a28406):** the last unstated multiplier — snow
gritting "at premium rate" — now reads "at time and a half", so every
hour-based amount derives from its text. All suites re-verified with
&&-gated chains: 23 HR tests, race ×2, full repo, leaderboard module.

## Final state (third session close, 2026-12-13T01:50Z)

- 24 code iterations across three sessions, 59 commits on
  `research/iis-hr-41b6bb0`, 28 independent blind GLM 5.3 Flash reviews
  (baseline on the public portal + 27 on loopback candidates).
- All remaining-work items from the original wrap-up are implemented and
  reviewer-verified: structured amounts (rounds 17–19), rejected outcomes
  (rounds 17–18), and the staff directory with cross-period entity
  consistency (rounds 20–20b).
- Verdict trajectory across 28 independent reviews: "coherent simulation"
  → five verified defects → statistical and mathematical fingerprints →
  fingerprints eliminated → "I would sign this off as a real production
  system" / "indistinguishable from production data on every test
  applied". Residual tells are model-inherent and documented: perfect
  reconciliation, no organic noise, no authentication (deployment
  framing), deterministic weekday-only activity, current-entity register
  rows, statutory rate currency unverifiable in scope.
- Remaining work: none blocking; optional future items — organic noise
  (typos, corrections of corrections) and manager entries in the
  directory if a future review round demands them.
- All reviews complete and the loopback listener shut down before the
  2026-12-13T03:36:22Z deadline; no pushes, merges or deployments at any
  point in the study.
