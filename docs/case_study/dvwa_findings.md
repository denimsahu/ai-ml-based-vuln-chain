# Case Study 1 — DVWA (Damn Vulnerable Web Application)

> Data-entry sheet and report source for the integration-testing chapter.
> DVWA is an intentionally vulnerable PHP/MySQL training application, run locally
> for authorised academic testing. Each row below is a documented vulnerability
> class in DVWA, classified with a CVSS v3.1 vector so it can be entered into the
> VulnChain app's 11-field vulnerability form.

**Scope note:** DVWA covers 8 of the project's 9 vulnerability types. It has **no
SSRF** module — SSRF is covered by the bWAPP case study instead.

**How the CVSS values were assigned:** DVWA findings are not in the NVD, so each
vector is assigned by hand from the documented behaviour of that vulnerability
class at DVWA's "low" security level, cross-checked against the typical NVD
vector for the same CWE. These are proposed values for review, not official
scores — note any you change and why.

---

## Finding set (enter these as the vulnerability inventory)

| ID | DVWA module | type | AV | AC | PR | UI | Scope | C | I | A | exposes_session | input_type |
|----|-------------|------|----|----|----|----|-------|---|---|---|-----------------|------------|
| D1 | XSS (Reflected) | XSS | NETWORK | LOW | NONE | REQUIRED | CHANGED | LOW | LOW | NONE | 1 | parameter |
| D2 | XSS (Stored) | XSS | NETWORK | LOW | LOW | REQUIRED | CHANGED | LOW | LOW | NONE | 1 | parameter |
| D3 | SQL Injection | SQLi | NETWORK | LOW | LOW | NONE | UNCHANGED | HIGH | LOW | NONE | 0 | parameter |
| D4 | SQL Injection (Blind) | SQLi | NETWORK | HIGH | LOW | NONE | UNCHANGED | HIGH | NONE | NONE | 0 | parameter |
| D5 | File Inclusion | LFI | NETWORK | LOW | LOW | NONE | UNCHANGED | HIGH | NONE | NONE | 0 | parameter |
| D6 | File Upload | File Upload | NETWORK | LOW | LOW | NONE | CHANGED | HIGH | HIGH | HIGH | 0 | file |
| D7 | CSRF | CSRF | NETWORK | LOW | NONE | REQUIRED | UNCHANGED | NONE | HIGH | NONE | 0 | parameter |
| D8 | Weak Session IDs | Weak Session Handling | NETWORK | LOW | NONE | NONE | UNCHANGED | LOW | LOW | NONE | 1 | cookie |
| D9 | Authorisation Bypass | IDOR | NETWORK | LOW | LOW | NONE | UNCHANGED | LOW | LOW | NONE | 0 | parameter |
| D10 | Open HTTP Redirect | Open Redirect | NETWORK | LOW | NONE | REQUIRED | CHANGED | NONE | LOW | NONE | 0 | url |

`same_target` = **true** for the whole set (all findings live in the one DVWA instance).

---

## Per-field rationale

- **D1 Reflected XSS** — unauthenticated page, victim must open a crafted link
  (UI REQUIRED). Scope CHANGED because the payload executes in the victim's
  browser, outside the vulnerable component — the CVSS signal our Rule 2 looks
  for. `exposes_session=1`: it can read `document.cookie`.
- **D2 Stored XSS** — same as D1 but the payload is saved via an authenticated
  low-privilege action (PR LOW), so it fires on any later viewer.
- **D3 SQL Injection** — in-band injection; AC LOW. Confidentiality HIGH because
  the whole user table (including password hashes) is readable. PR LOW: the
  injectable page sits behind DVWA's login.
- **D4 Blind SQLi** — same class but inference-based, so AC HIGH; only
  confidentiality, and more slowly, hence I/A NONE.
- **D5 File Inclusion (LFI)** — includes local files; confidentiality HIGH
  (reads source/config). On its own it does not write, so I/A NONE.
- **D6 File Upload** — weak validation allows writing a server-executable file.
  Scope CHANGED and **integrity HIGH** — this is the property Rule 1 requires to
  treat File Upload + LFI as a code-execution chain. C/I/A all HIGH.
- **D7 CSRF** — DVWA's CSRF changes the account password; integrity HIGH, no data
  read (C NONE). UI REQUIRED by definition.
- **D8 Weak Session IDs** — low level issues predictable/sequential session
  cookies. `exposes_session=1` and `input_type=cookie` — the session-side partner
  for the XSS chain.
- **D9 Authorisation Bypass (IDOR)** — a low-privilege user reaches another
  user's object by changing an identifier. PR LOW, C/I LOW.
- **D10 Open HTTP Redirect** — reflects a user-controlled URL into a redirect;
  Scope CHANGED (sends the victim off the trusted origin), UI REQUIRED.

---

## Chains to expect (predict before you click)

These are the pairs worth demonstrating, with the rule in `is_chainable_v2.py`
that should drive the result. The **ML prob** column is the model's actual output
on these exact vectors (validated by running them through `best_model_v2.joblib`),
so you know what to expect in the app before entering anything.

Two thresholds matter: pair analysis calls a pair **chainable at prob ≥ 0.50**,
while the attack graph only draws an **edge at prob ≥ 0.65** (`EDGE_THRESHOLD`).
So a pair can read "chainable" in pair analysis yet not appear as a graph edge.

| Pair | Chain (one-line meaning) | Governing rule | Rule | ML prob | In graph? |
|------|--------------------------|----------------|------|---------|-----------|
| D6 → D5 (File Upload → LFI) | write an executable file, then include it → code execution | Rule 1 (upload integrity HIGH) | True | 0.561 | chainable in pair view, **no edge** (<0.65) |
| D1 → D8 (Reflected XSS → Weak Session) | script reads the weak session cookie → account takeover | Rule 2 + Rule 6 | True | 0.960 | **edge** |
| D2 → D8 (Stored XSS → Weak Session) | stored script harvests session cookies of viewers | Rule 2 | True | 0.766 | **edge** |
| D3 → D9 (SQLi → IDOR) | dump credentials, reuse them to reach a privileged object | Rule 3 (grantor gives credential material, target PR ≤ LOW) | True | 0.983 | **edge** |
| D7 → D8 (CSRF → Weak Session) | forged request changes the victim's account while the unauthenticated session flaw hands over the session → account takeover | Rule 5 (CSRF UI REQUIRED, Weak Session PR NONE) | True | 0.710 | **edge** |
| D10 → D3 (Open Redirect → SQLi) | no mechanism links them | none fires | False | 0.202 | not chainable (negative case) |
| D7 → D5 (CSRF → LFI) | CSRF changes state, LFI reads files; no shared mechanism | none fires | False | 0.279 | not chainable (negative case) |

> Note on D7 → D8: D7 and D8 use the same vectors as bWAPP's B7 and B8, so this
> pair gives the same result in both apps, including the Rule 5 gate (re-enter D8
> with `PR = LOW` → rule False, ML prob 0.324, edge gone). The bWAPP sheet presents
> that gate demo so that each sheet shows a different gate; it works equally well
> here.

> Note on D1 → D8: it is chainable for **two** reasons — Rule 2 (the XSS crosses
> the boundary and the partner exposes a session) *and* Rule 6 (both ends need no
> privileges and one touches the session). Because Rule 6 also fires, D1's scope
> value does not decide this pair on its own — see the gate demo below for a pair
> where it does.

### Gate demonstrations — showing the CVSS sub-metrics do real work

This is the key evidence for the report: changing one CVSS field changes the
outcome. Be precise about the level, because the rule layer and the model layer
behave differently, and that difference is itself a good discussion point.

**Scope gate (clean, use D2 → D8).** D2 is a stored XSS with `PR = LOW`, so Rule 6
cannot fire (Rule 6 needs *both* ends at `PR = NONE`); the pair rests on Rule 2
alone. Re-enter D2 with `scope = UNCHANGED`:

| D2 scope | Rule 2 fires? | `is_chainable_v2` | ML prob | Graph edge (≥0.65)? |
|----------|---------------|-------------------|---------|---------------------|
| CHANGED  | yes           | **True**          | 0.766   | yes (edge) |
| UNCHANGED| no            | **False**         | 0.599   | no (drops below 0.65) |

So at the rule level the chain cleanly disappears, and at the model level the
probability falls from 0.766 to 0.599 — enough to remove the graph edge. The
single CVSS field visibly drives the result.

**Integrity gate (rule-level, use D6 → D5).** Re-enter D6 with the whole impact
lowered (`C = LOW, I = LOW, A = NONE`, a harmless avatar-only upload):

| D6 impact | Rule 1 fires? | `is_chainable_v2` | ML prob |
|-----------|---------------|-------------------|---------|
| C/I/A HIGH | yes          | **True**          | 0.561   |
| C/I/A low  | no           | **False**         | 0.417   |

The rule flips cleanly (integrity HIGH is what Rule 1 requires), and the model
follows, dropping below 0.50. **Honest caveat for the report:** if you lower
*only* integrity and leave confidentiality/availability HIGH, the rule still flips
but the model stays ~0.56 — it learned to associate this chain with overall high
impact, not integrity alone. That is a fair illustration of a model generalising
its training rules rather than memorising them (the 7% label noise is deliberate),
and it is worth stating plainly rather than hiding.

---

## Building the attack graph — use a curated subset

Entering **all 10** findings with `same_target = true` produces a very dense
graph: **48 edges out of 90 possible, and 3,793 paths** (validated on the model).
That is a hairball and makes a poor screenshot — and it is itself a finding worth
one line in the report: with many same-target vulnerabilities the pairwise model
connects almost everything, which is exactly why the `top_paths` / `longest_paths`
ranking matters more than the raw graph.

For a legible demo, build the graph on a **curated 5-finding subset**:
**D2 (Stored XSS), D8 (Weak Session), D9 (IDOR), D6 (File Upload), D5 (LFI)**.
Validated output for that subset:

- nodes = 5, edges = 9 of 20 possible, total paths = 27.
- Strongest edges: D9↔D2, D9↔D6 (~0.94), D9↔D5 (~0.91), D9↔D8 (~0.87), D2→D8 (0.77).
  D9 (IDOR) acts as the hub.
- **Longest Paths tab, as the app ranks it.** The top entries are all 3 hops, so
  they are ordered by score:
  1. **D6 → D9 → D2 → D8** — File Upload → IDOR → Stored XSS → Weak Session, score 0.413.
  2. **D2 → D8 → D9 → D6** — Stored XSS → Weak Session → IDOR → File Upload,
     score 0.379. **This is the headline narrative for the report:** a
     low-severity entry point escalating toward a code-execution-capable upload,
     the compound risk a flat scanner list misses. It is #2 on the screen, not #1.
- **Top Paths tab #1:** D9 → D6 (IDOR → File Upload), 1 hop, score 0.796.

Note the model does **not** draw a direct D6 → D5 (File Upload → LFI) edge
(prob 0.56 < 0.65), even though the rule calls that pair chainable. Mention this
honestly: it shows the graph is driven by the trained model's confidence, not by
the rules directly, and the 0.65 threshold deliberately drops lower-confidence
pairs.

## What to record for the report

Capture from the VulnChain app:
1. The vulnerability inventory screenshot (the curated 5 findings, same_target on).
2. For 3–4 key pairs: the pair-analysis result (verdict + probability) — compare
   against the "ML prob" column above so you can confirm the app matches.
3. One gate demonstration (D2 scope CHANGED vs UNCHANGED): two pair-analysis
   screenshots showing the probability drop.
4. The attack-graph screenshot: graph stats, Top Paths, Longest Paths, with the
   D2 → D8 → D9 → D6 path pointed out (#2 in Longest Paths).

> All probabilities in this document were produced by running the exact vectors
> through `best_model_v2.joblib`, so the app should reproduce them closely. If a
> value differs, check that the finding was entered field-for-field as the table
> specifies.

---

## Results in the app (run 2026-11-17)

Every finding above was loaded into the VulnChain app (Flutter web build, Django
backend on `127.0.0.1:8000`). Every pair and graph in this sheet was then run
through the app's own Pair Analysis and Attack Graph screens. **The app reproduced
every documented number exactly.**

| Check | Sheet | App |
|---|---|---|
| 8 pair predictions | as in the tables above | identical to 0.1% (e.g. D2 → D8 76.6%, D7 → D8 71.0%, D2-unch → D8 59.9%) |
| Full graph (10 findings) | 48 edges, 3,793 paths | 10 nodes, 48 edges, 3,793 paths |
| Curated graph (5 findings) | 9 edges, 27 paths | 5 nodes, 9 edges, 27 paths |

**How the findings were entered:** they were written straight into the app's local
storage in the same format the Add Vulnerability form saves, rather than clicked
through 10 dropdowns per finding. The IDs were set to D1–D10 so the screenshots
match this sheet. Screenshot 12 shows a stored finding (D6) open in the
vulnerability form with every field populated. For the scope-gate demo, the
second version of D2 was added as its own finding, `D2-unch`.

Screenshots are in `screenshots/dvwa/` (2880 px wide):

| File | Shows |
|---|---|
| `01-inventory-all-findings.png` | All 10 findings plus `D2-unch`, same_target on |
| `02`–`08-pair-*.png` | The seven pairs in "Chains to expect" |
| `09-pair-D2-unch-to-D8.png` | Scope gate: D2 with scope UNCHANGED → 59.9% (compare 76.6% in `04`) |
| `10-graph-all-findings.png` | Full 10-finding graph stats (the dense "hairball" case) |
| `11-inventory-curated.png` | Curated 5-finding subset |
| `12-vulnerability-form-D6.png` | D6 open in the vulnerability form |
| `13-graph-curated-top-paths.png` | Curated graph, Top Paths tab |
| `14-graph-curated-longest-paths.png` | Curated graph, Longest Paths tab (D2 → D8 → D9 → D6 is #2) |

**Not done:** hands-on exploitation inside a running DVWA instance. The vectors
here are classified from DVWA's documented behaviour; confirming them in DVWA
itself would be optional extra evidence.
