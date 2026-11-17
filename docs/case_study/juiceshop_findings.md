# Case Study 3 — OWASP Juice Shop

> Data-entry sheet and report source for the integration-testing chapter.
> OWASP Juice Shop is an intentionally vulnerable **Node.js / Angular** single-page
> application with a JWT-based session model, run locally for authorised academic
> testing. Its modern architecture makes it a useful contrast to the PHP testbeds
> (DVWA, bWAPP): some chains that work in PHP do **not** apply here, and the study
> is more honest for showing that.

**How the CVSS values were assigned:** not in the NVD; each vector assigned by hand
from the documented behaviour of the Juice Shop challenge for that class,
cross-checked against the typical NVD vector for the same CWE. Proposed values for
review.

**Two architecture caveats (state these in the report):**
- Juice Shop has **no PHP-style file inclusion**. "LFI" here is approximated by its
  **path-traversal file-read** challenges (reading local files via `../`), which is
  the same *confidentiality* effect without PHP `include()`.
- Its **file upload is not a web-shell → RCE** path (Node backend). So the upload
  finding is given **integrity = LOW**, and the File Upload + LFI → RCE chain
  correctly should **not** fire at the rule level — a deliberate, honest contrast
  with DVWA/bWAPP.

---

## Finding set (enter these as the vulnerability inventory)

| ID | Juice Shop challenge area | type | AV | AC | PR | UI | Scope | C | I | A | exposes_session | input_type |
|----|---------------------------|------|----|----|----|----|-------|---|---|---|-----------------|------------|
| J1 | DOM / Reflected XSS | XSS | NETWORK | LOW | NONE | REQUIRED | CHANGED | LOW | LOW | NONE | 1 | parameter |
| J2 | Stored XSS (API/review) | XSS | NETWORK | LOW | LOW | REQUIRED | CHANGED | LOW | LOW | NONE | 1 | parameter |
| J3 | SQL Injection (login bypass) | SQLi | NETWORK | LOW | NONE | NONE | UNCHANGED | HIGH | HIGH | NONE | 0 | parameter |
| J4 | Broken Access Control (view other basket) | IDOR | NETWORK | LOW | LOW | NONE | UNCHANGED | LOW | LOW | NONE | 0 | parameter |
| J5 | Forged / unsigned JWT | Weak Session Handling | NETWORK | LOW | NONE | NONE | UNCHANGED | LOW | LOW | NONE | 1 | cookie |
| J6 | CSRF (profile change) | CSRF | NETWORK | LOW | NONE | REQUIRED | UNCHANGED | NONE | HIGH | NONE | 0 | parameter |
| J7 | SSRF | SSRF | NETWORK | LOW | LOW | NONE | CHANGED | LOW | NONE | LOW | 0 | parameter |
| J8 | Unvalidated Redirect | Open Redirect | NETWORK | LOW | NONE | REQUIRED | CHANGED | NONE | LOW | NONE | 0 | url |
| J9 | Improper file upload (type/XXE) | File Upload | NETWORK | LOW | LOW | NONE | CHANGED | HIGH | LOW | NONE | 0 | file |
| J10 | Path-traversal file read ("LFI") | LFI | NETWORK | LOW | NONE | NONE | UNCHANGED | HIGH | NONE | NONE | 0 | parameter |

`same_target` = **true** for the whole set.

Notable differences from DVWA/bWAPP: **J3 SQLi** has integrity HIGH (login-bypass
grants admin, not just data read); **J9 File Upload** has integrity LOW (no RCE);
**J5** is JWT-based broken auth, classified as Weak Session Handling.

---

## Chains to expect (validated on `best_model_v2.joblib`)

| Pair | Chain meaning | Rule | `is_chainable_v2` | ML prob | In graph? |
|------|---------------|------|-------------------|---------|-----------|
| J1 → J5 (XSS → forged JWT session) | script steals/abuses the JWT | Rule 2 + Rule 6 | True | 0.960 | edge |
| J2 → J5 (Stored XSS → session) | stored script harvests tokens | Rule 2 | True | 0.766 | edge |
| J3 → J4 (SQLi login-bypass → IDOR) | admin access, then reach any object | Rule 3 | True | 0.966 | edge |
| J6 → J5 (CSRF → session) | forged request + weak auth | Rule 5 | True | 0.710 | edge |
| J9 → J10 (File Upload → "LFI") | **not** an RCE path in Node | Rule 1 (needs integrity HIGH) | **False** | **0.539** | model over-flags |
| J7 → J10 (SSRF → file read) | pivot inward | Rule 4 | True | **0.417** | model under-flags |
| J7 → J9 (SSRF → File Upload) | pivot to upload endpoint | Rule 4 | True | **0.456** | model under-flags |
| J8 → J3 (Open Redirect → SQLi) | no shared mechanism | none | False | 0.368 | not chainable (negative) |
| J4 → J8 (IDOR → Open Redirect) | no shared mechanism | none | False | 0.030 | not chainable (negative) |

### Disagreements in BOTH directions — the study's key honest result

Across the three case studies the model diverges from the rules in two opposite
ways, and Juice Shop shows both in one place:

- **Model too strict (SSRF, J7 → J10/J9).** Rule 4 says chainable; the model says
  no (~0.42–0.46). SSRF is rare in the training data, so the model under-learned
  Rule 4. (Also seen in bWAPP.)
- **Model too loose (File Upload → LFI, J9 → J10).** The rule correctly says *not*
  chainable here — Juice Shop's upload has integrity LOW, so it is not an RCE
  chain — but the model gives 0.539 and over-flags it. The model keyed on the
  upload's **high confidentiality**, not its integrity; raising/lowering integrity
  alone does not move the 0.539 (verified), confirming the model learned overall
  impact rather than the specific integrity gate.

Together these make the fair, examinable point: **the ML layer is a smoothed
approximation of the rule layer, not a perfect reproduction** — exactly what the
7% training-label noise and the "learn the pattern, don't memorise" design intend.
The deterministic rules remain the precise authority; the model generalises.

---

## Gate demonstration note

The clean two-level gate demos are in the other sheets (scope gate in DVWA,
Rule-5 PR gate in bWAPP). Juice Shop's value is the **two-directional
disagreement** above, so present J9 → J10 and J7 → J10 side by side rather than a
field-flip here. The integrity flip on J9 is itself the illustration: rule flips
False↔True, model stays 0.539 — the model ignores the integrity field for this
pair.

---

## Building the attack graph

All 10 findings: **40 edges of 90, 1,921 paths** — dense. Curated subset for a
legible screenshot: **J2 (Stored XSS), J5 (JWT session), J4 (IDOR), J3 (SQLi),
J9 (File Upload)**.

Validated: nodes = 5, edges = 15 of 20 (denser than the other two, because J3's
login-bypass SQLi is high-impact and links widely), paths = 119.
- **Longest path (4 hops):** **J9 → J4 → J2 → J3 → J5** — File Upload → IDOR →
  Stored XSS → SQLi → weak JWT session. The deepest escalation narrative in the
  study, and a good Longest-Paths screenshot.
- If you want a sparser graph, drop J3; the density comes mostly from it.

## What to record for the report

1. Inventory screenshot (curated 5, same_target on).
2. Pair analysis for the two disagreement pairs: J9 → J10 (model too loose, 0.54)
   and J7 → J10 (model too strict, 0.42) — Juice Shop's headline contribution.
3. Attack-graph screenshot with the 4-hop J9 → J4 → J2 → J3 → J5 path pointed out.

> All probabilities validated by running the exact vectors through
> `best_model_v2.joblib`. If the app differs, re-check the entered fields.

---

## Results in the app (run 2026-11-17)

Every finding above was loaded into the VulnChain app, and every pair and graph
in this sheet was run through the app's Pair Analysis and Attack Graph screens.
**The app reproduced every documented number exactly**, including the 4-hop
longest path.

| Check | Sheet | App |
|---|---|---|
| 9 pair predictions | as in the table above | identical to 0.1% (e.g. J9 → J10 53.9% chainable, J7 → J10 41.7% not chainable) |
| Full graph (10 findings) | 40 edges, 1,921 paths | 10 nodes, 40 edges, 1,921 paths |
| Curated graph (5 findings) | 15 edges, 119 paths | 5 nodes, 15 edges, 119 paths |
| Longest path | J9 → J4 → J2 → J3 → J5 | #1 in Longest Paths, 4 hops, score 0.338 |
| Top path | — | J3 → J4 (SQLi → IDOR), 1 hop, score 0.639 |

Findings were loaded into the app's local storage in the format its form saves,
with IDs J1–J10 to match this sheet (see the DVWA sheet for the form screenshot).

Screenshots are in `screenshots/juiceshop/` (2880 px wide):

| File | Shows |
|---|---|
| `01-inventory-all-findings.png` | All 10 findings |
| `02`–`10-pair-*.png` | The nine pairs in "Chains to expect" |
| `06-pair-J9-to-J10.png` / `07-pair-J7-to-J10.png` | The two-way disagreement: model too loose (53.9%) and too strict (41.7%) |
| `11-graph-all-findings.png` | Full 10-finding graph stats |
| `12-inventory-curated.png` | Curated 5-finding subset |
| `13-graph-curated-top-paths.png` | Curated graph, Top Paths tab |
| `14-graph-curated-longest-paths.png` | Curated graph, Longest Paths tab (J9 → J4 → J2 → J3 → J5 is #1) |

**Not done:** hands-on exploitation inside a running Juice Shop instance (optional).

---

## Cross-case summary (for the results chapter)

| Signature chain | DVWA | bWAPP | Juice Shop |
|-----------------|------|-------|------------|
| XSS → Weak Session (Rule 2) | ✅ strong | ✅ strong | ✅ strong |
| SQLi → IDOR (Rule 3) | ✅ strong | ✅ strong | ✅ strong |
| CSRF → Weak Session (Rule 5) | ✅ strong | ✅ clean gate | ✅ strong |
| File Upload → LFI (Rule 1) | rule ✓, below edge | rule ✓, below edge | rule ✗ (no RCE), model over-flags |
| SSRF → LFI/Upload (Rule 4) | n/a (no SSRF) | rule ✓, model under-flags | rule ✓, model under-flags |
| Negative pairs (no rule) | ✅ correctly low | ✅ correctly low | ✅ correctly low |

Headline: the three strong chains reproduce consistently everywhere; the model's
two weak spots (SSRF too strict, impact-vs-integrity too loose) are consistent and
explainable; negative pairs are correctly rejected across all three apps.
