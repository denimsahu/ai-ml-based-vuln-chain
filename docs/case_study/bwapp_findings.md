# Case Study 2 — bWAPP (buggy Web Application)

> Data-entry sheet and report source for the integration-testing chapter.
> bWAPP is an intentionally vulnerable PHP/MySQL training application, run locally
> for authorised academic testing. It is the broadest of the three testbeds and
> covers **all 9** of the project's vulnerability types — including **SSRF**, which
> DVWA lacks.

**How the CVSS values were assigned:** bWAPP findings are not in the NVD, so each
vector is assigned by hand from the documented behaviour of that vulnerability
class, cross-checked against the typical NVD vector for the same CWE. Proposed
values for review — note any you change and why.

---

## Finding set (enter these as the vulnerability inventory)

| ID | bWAPP area | type | AV | AC | PR | UI | Scope | C | I | A | exposes_session | input_type |
|----|------------|------|----|----|----|----|-------|---|---|---|-----------------|------------|
| B1 | Reflected XSS (GET) | XSS | NETWORK | LOW | NONE | REQUIRED | CHANGED | LOW | LOW | NONE | 1 | parameter |
| B2 | Stored XSS (Blog) | XSS | NETWORK | LOW | LOW | REQUIRED | CHANGED | LOW | LOW | NONE | 1 | parameter |
| B3 | SQL Injection (GET/Search) | SQLi | NETWORK | LOW | LOW | NONE | UNCHANGED | HIGH | LOW | NONE | 0 | parameter |
| B4 | Local File Inclusion | LFI | NETWORK | LOW | LOW | NONE | UNCHANGED | HIGH | NONE | NONE | 0 | parameter |
| B6 | Unrestricted File Upload | File Upload | NETWORK | LOW | LOW | NONE | CHANGED | HIGH | HIGH | HIGH | 0 | file |
| B7 | CSRF (Change Password) | CSRF | NETWORK | LOW | NONE | REQUIRED | UNCHANGED | NONE | HIGH | NONE | 0 | parameter |
| B8 | Session Mgmt (weak session ID) | Weak Session Handling | NETWORK | LOW | NONE | NONE | UNCHANGED | LOW | LOW | NONE | 1 | cookie |
| B9 | Insecure DOR | IDOR | NETWORK | LOW | LOW | NONE | UNCHANGED | LOW | LOW | NONE | 0 | parameter |
| B10 | Unvalidated Redirect | Open Redirect | NETWORK | LOW | NONE | REQUIRED | CHANGED | NONE | LOW | NONE | 0 | url |
| B11 | SSRF (via RFI/XXE) | SSRF | NETWORK | LOW | LOW | NONE | CHANGED | LOW | NONE | LOW | 0 | parameter |

`same_target` = **true** for the whole set.

> Numbering skips B5 to keep IDs aligned with an earlier draft; it is cosmetic.

---

## Per-field rationale (differences from the DVWA sheet)

Most vectors match their DVWA equivalents (same vulnerability classes). The new
and changed ones:

- **B11 SSRF** — server is coerced into making requests to internal resources.
  Scope CHANGED (it reaches beyond the vulnerable component into the internal
  network — the signal Rule 4 needs), availability LOW, no direct data read on its
  own. `input_type = parameter` (the attacker-controlled URL field).
- **B7 CSRF (Change Password)** — integrity HIGH (changes the victim's password),
  UI REQUIRED by definition. Pairs with B8 under Rule 5.
- **B8 Weak Session** — `PR = NONE`: bWAPP's session flaw is exploitable without
  authentication, which is exactly what Rule 5 requires for the CSRF chain.
- **B3 SQL Injection** — confidentiality HIGH (reads the user table).

---

## Chains to expect (validated on `best_model_v2.joblib`)

Pair analysis calls a pair chainable at **prob ≥ 0.50**; the attack graph draws an
edge at **prob ≥ 0.65**.

| Pair | Chain meaning | Rule | `is_chainable_v2` | ML prob | In graph? |
|------|---------------|------|-------------------|---------|-----------|
| B1 → B8 (Reflected XSS → Weak Session) | script reads weak session cookie | Rule 2 + Rule 6 | True | 0.960 | edge |
| B2 → B8 (Stored XSS → Weak Session) | stored script harvests sessions | Rule 2 | True | 0.766 | edge |
| B3 → B9 (SQLi → IDOR) | dump credentials, reuse to reach an object | Rule 3 | True | 0.983 | edge |
| B7 → B8 (CSRF → Weak Session) | forged request + unauth session flaw → takeover | Rule 5 | True | 0.710 | edge |
| B6 → B4 (File Upload → LFI) | write then include executable file | Rule 1 | True | 0.561 | chainable in pair view, **no edge** |
| B11 → B6 (SSRF → File Upload) | pivot inward to reach the upload endpoint | Rule 4 | True | 0.577 | chainable in pair view, **no edge** |
| B11 → B4 (SSRF → LFI) | pivot inward to reach an inclusion point | Rule 4 | True | **0.397** | **model disagrees** — not chainable |
| B10 → B3 (Open Redirect → SQLi) | no shared mechanism | none | False | 0.202 | not chainable (negative) |
| B9 → B10 (IDOR → Open Redirect) | no shared mechanism | none | False | 0.030 | not chainable (negative) |

### The SSRF disagreement — report this, don't hide it

**B11 → B4 (SSRF → LFI)** is the clearest model/rule disagreement in the whole
study: the rule layer calls it chainable (Rule 4, SSRF scope CHANGED), but the
model gives only **0.397** — it predicts *not chainable*. Flipping the SSRF scope
makes no real difference to the model (CHANGED 0.397 vs UNCHANGED 0.386), so the
model has essentially **not learned Rule 4**.

This is a genuine, defensible limitation worth a paragraph:
- SSRF is one of the rarer types, and Rule 4 fires on a narrow combination
  (SSRF + File Upload/LFI with scope CHANGED), so there are few positive SSRF
  examples in the 2,000-row dataset for the model to learn from.
- It shows the honest gap between the **rule layer** (deterministic, always fires
  Rule 4) and the **ML layer** (learned, probabilistic, under-confident on rare
  patterns). The system surfaces SSRF chains through the rules; the model is weaker
  on them.
- Good future-work line: oversample SSRF-positive pairs, or let the rule layer
  override the model for known high-value chains.

---

## Gate demonstration — CSRF + Weak Session (Rule 5), clean at both levels

This is the cleanest gate demo in the study. DVWA's D7 → D8 uses identical vectors
and gives identical numbers, so it works in either app; it is presented here so
each case-study sheet shows a different gate (scope in DVWA, PR here). B7→B8 depends on
Rule 5, which requires the Weak-Session end to be unauthenticated (`PR = NONE`).
Re-enter B8 with `PR = LOW`:

| B8 privileges_required | Rule 5 fires? | `is_chainable_v2` | ML prob |
|------------------------|---------------|-------------------|---------|
| NONE | yes | **True** | 0.710 (edge) |
| LOW  | no  | **False** | 0.324 |

Both layers flip cleanly — the single CVSS field decides the chain. (The SSRF
scope gate flips the rule but not the model, as noted above; use the CSRF one for
the clean demonstration and cite the SSRF one as the limitation.)

---

## Building the attack graph

All 10 findings at once: **38 edges of 90, 1,586 paths** — dense, same as DVWA.
Use a curated 5-finding subset for a legible screenshot:
**B2 (Stored XSS), B8 (Weak Session), B9 (IDOR), B6 (File Upload), B11 (SSRF)**.

Validated output: nodes = 5, edges = 9 of 20, paths = 27.
- **Longest Paths tab, as the app ranks it** (all 3 hops, so ordered by score):
  1. **B6 → B9 → B2 → B8** — File Upload → IDOR → Stored XSS → Weak Session, score 0.413.
  2. **B2 → B8 → B9 → B6** — Stored XSS → Weak Session → IDOR → File Upload,
     score 0.379. This is the escalation narrative to use in the report. It is
     #2 on the screen.
  3. B11 → B9 → B2 → B8 — the only long path that starts from SSRF (score 0.321).
- **Top Paths tab #1:** B9 → B6 (IDOR → File Upload), 1 hop, score 0.796.
- B11 (SSRF) is only weakly connected in the graph — a visual echo of the
  model's under-confidence on SSRF. Present SSRF through the pair-analysis
  disagreement instead of the graph.

## What to record for the report

1. Inventory screenshot (curated 5, same_target on).
2. Pair analysis for B7→B8 (Rule 5 chain, 0.71) and the B11→B4 SSRF disagreement
   (0.40) — the two most distinctive bWAPP results.
3. The CSRF gate demo: B7→B8 with B8 PR = NONE vs LOW (0.71 → 0.32).
4. Attack-graph screenshot with B2 → B8 → B9 → B6 pointed out (#2 in Longest Paths).

> All probabilities validated by running the exact vectors through
> `best_model_v2.joblib`. If the app differs, re-check the entered fields.

---

## Results in the app (run 2026-11-17)

Every finding above was loaded into the VulnChain app, and every pair and graph
in this sheet was run through the app's Pair Analysis and Attack Graph screens.
**The app reproduced every documented number exactly.**

| Check | Sheet | App |
|---|---|---|
| 10 pair predictions | as in the tables above | identical to 0.1% (e.g. B7 → B8 71.0%, B11 → B4 39.7% not chainable, B7 → B8-prLow 32.4%) |
| Full graph (10 findings) | 38 edges, 1,586 paths | 10 nodes, 38 edges, 1,586 paths |
| Curated graph (5 findings) | 9 edges, 27 paths | 5 nodes, 9 edges, 27 paths |

Findings were loaded into the app's local storage in the format its form saves,
with IDs B1–B11 to match this sheet (see the DVWA sheet for the form screenshot).
For the Rule 5 gate demo, the second version of B8 was added as its own finding,
`B8-prLow`.

Screenshots are in `screenshots/bwapp/` (2880 px wide):

| File | Shows |
|---|---|
| `01-inventory-all-findings.png` | All 10 findings plus `B8-prLow` |
| `02`–`10-pair-*.png` | The nine pairs in "Chains to expect" |
| `11-pair-B7-to-B8-prLow.png` | Rule 5 gate: B8 with PR = LOW → 32.4% not chainable (compare 71.0% in `05`) |
| `08-pair-B11-to-B4.png` | The SSRF disagreement: rule says chainable, model 39.7% |
| `12-graph-all-findings.png` | Full 10-finding graph stats |
| `13-inventory-curated.png` | Curated 5-finding subset |
| `14-graph-curated-top-paths.png` | Curated graph, Top Paths tab |
| `15-graph-curated-longest-paths.png` | Curated graph, Longest Paths tab (B2 → B8 → B9 → B6 is #2) |

**Not done:** hands-on exploitation inside a running bWAPP instance (optional).
