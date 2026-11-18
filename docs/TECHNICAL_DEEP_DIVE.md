# ML-Based Vulnerability Chaining: Technical Deep Dive

This document provides a comprehensive technical breakdown of the Machine Learning-Based Vulnerability Chaining project. It is designed for readers with a background in Computer Science and Machine Learning (specifically Python-based data science pipelines) who may not have prior experience in cybersecurity. 

By the end of this document, you will understand the problem we are solving, the data we used, how the models are trained, every algorithm involved in building attack graphs, and the engineering decisions made along the way.

---

## 1. The Problem Statement

In the world of web application penetration testing (security auditing), automated tools and human testers find individual vulnerabilities. Each vulnerability is typically assigned a severity score. For example:
- A Cross-Site Scripting (XSS) vulnerability might score a 4.3 (Medium).
- An Insecure Direct Object Reference (IDOR) might score a 6.5 (Medium).

If a security team only looks at these individual scores, neither seems critical. However, **attackers chain vulnerabilities together**. 
An attacker might use the XSS vulnerability to steal an administrator's session cookie, and then use that authenticated session to exploit the IDOR vulnerability and take over the entire system. What were individually "Medium" severity issues become a "Critical" (9.0+) severity attack chain.

Traditional vulnerability scanners and management tools fail to recognize these chains. They present a flat list of issues. 

**This project builds a system that:**
1. Takes a list of already-identified vulnerabilities as input.
2. Uses Machine Learning to predict which pairs of vulnerabilities can be chained together.
3. Uses graph algorithms to assemble these pairwise predictions into multi-step attack graphs.
4. Scores and ranks the resulting attack paths to show security teams the true risk.

> [!IMPORTANT]
> This system is **not a vulnerability scanner**. It does not find vulnerabilities in code. It reasons about vulnerabilities that have *already been found*, identifying how they could be combined.

---

## 2. The Core Challenge: No Real Dataset

In Machine Learning, training a supervised classification model requires a dataset with features and labels (e.g., `feature_A`, `feature_B`, `label: chainable = 1 or 0`).

**There is no public dataset that labels vulnerability pairs as chainable or not chainable.** Public databases like the National Vulnerability Database (NVD) score vulnerabilities in isolation. 

To solve this, we used **Knowledge-Based Synthetic Data Generation** (sometimes called programmatic labeling).
1. We encoded known web attack patterns (drawn from OWASP guidance and public bug-bounty write-ups, and gated on the CVSS v3.1 specification) into hand-written programmatic rules.
2. We generated thousands of randomized pairs of vulnerabilities.
3. We used the programmatic rules to automatically label these pairs as `chainable (1)` or `not chainable (0)`.
4. We injected ~7% random label noise (flipping labels arbitrarily) to simulate the messiness of the real world and prevent the ML model from perfectly memorizing the rules.

In essence, the Machine Learning model is learning to generalize the expert rules. This is a recognized approach in academic ML when ground truth is unavailable.

---

## 3. Security Primer: CVSS for ML

To represent vulnerabilities as data for the ML model, we use the industry-standard **Common Vulnerability Scoring System (CVSS) v3.1**. Every public vulnerability (CVE) in the NVD has a CVSS vector.

A CVSS vector is composed of several sub-metrics. Understanding these is critical because they form the feature columns for our V2 model.

**Exploitability Metrics (How hard is the attack?):**
- **Attack Vector (AV):** Where must the attacker be? `PHYSICAL` (hands on keyboard), `LOCAL` (shell access), `ADJACENT_NETWORK` (same wifi), or `NETWORK` (over the internet).
- **Attack Complexity (AC):** How complex is the exploit? `LOW` (easy to automate), `HIGH` (requires precise timing or specific conditions).
- **Privileges Required (PR):** What access does the attacker already need before exploiting? `NONE` (unauthenticated), `LOW` (basic user), `HIGH` (admin).
- **User Interaction (UI):** Does a victim need to do something? `NONE`, `REQUIRED` (e.g., clicking a phishing link).
- **Scope (S):** Does exploiting this vulnerability reach beyond its own isolated component? `UNCHANGED`, `CHANGED`. (A critical metric for chaining).

**Impact Metrics (What is the damage?):**
- **Confidentiality (C):** What data is exposed? `NONE`, `LOW`, `HIGH`.
- **Integrity (I):** Can the attacker modify data? `NONE`, `LOW`, `HIGH`.
- **Availability (A):** Can the attacker cause downtime? `NONE`, `LOW`, `HIGH`.

These sub-metrics roll up via a mathematical formula into a final CVSS Score (0.0 to 10.0).

---

## 4. V1 — The Baseline Model

The V1 system was our proof-of-concept. It was a simplified, coarse-grained approach.

### V1 Schema (7 fields per vulnerability)
Instead of using raw CVSS metrics, V1 used 7 simplified fields, generating data from hand-guessed probability distributions:
- `type`: The class of vulnerability (XSS, CSRF, IDOR, SQLi, LFI, File Upload, SSRF, Open Redirect, Weak Session Handling).
- `cvss_exploit`: Float 0-10, representing how easy it is to exploit.
- `cvss_impact`: Float 0-10, representing the damage.
- `auth_required`: Boolean (0 or 1).
- `input_type`: String (e.g., 'parameter', 'cookie', 'file').
- `privilege`: String ('none', 'user', 'admin').
- `exposes_session`: Boolean (0 or 1).

**Limitation:** All values were generated from hand-authored profiles (e.g., "Assume XSS has an exploit score between 5-9"). They were not grounded in real data. The `privilege` field was uniformly random across all types, which is completely unrealistic.

### V1 Pair Generation & Labeling
For each pair of vulnerabilities generated, V1 followed these steps:
1. **Force Different Types:** It guaranteed that a pair never consisted of the same vulnerability type (e.g., no XSS + XSS pairs).
2. **Same Scope Probability:** Assigned a `same_scope` boolean (1 with 75% probability, as most vulns in a pentest belong to the same app).
3. **Apply Rules:** Evaluated the pair against hand-coded rules to assign a label (1 for chainable, 0 for not).

**V1 Labeling Rules:**
V1 rules primarily triggered on the *types* of the vulnerabilities, checking a few proxy fields.
- **Hard Gate:** If `same_scope == 0`, immediately return 0.
- **Rule 1 (RCE):** `{File Upload, LFI}` -> 1 (Upload a script, include it to execute).
- **Rule 2 (Session Hijack):** XSS in pair AND either vulnerability `exposes_session` -> 1.
- **Rule 3 (SQLi Escalation):** SQLi in pair AND either vulnerability requires `admin` privilege -> 1.
- ...and so on.

### V1 ML Pipeline
Categorical fields were one-hot encoded (`pd.get_dummies()`), resulting in 43 feature columns. We trained three models (Decision Tree, Random Forest, Logistic Regression) on 400 rows using an 80/20 stratified split.

**Results:** Random Forest was the best performer (F1=0.80, ROC-AUC=0.86, Accuracy=0.76, Precision=0.72, Recall=0.90). A high recall was expected and desired; a security tool should err on the side of over-flagging potential chains rather than missing them. The top feature importance was `same_scope` (≈0.19), showing the model correctly learned the hard gate rule.

---

## 5. V2 — The Upgrade

V1 proved the concept but lacked defensibility. The rules relied on generic types, and two aggregate numbers (`cvss_exploit`, `cvss_impact`) lost too much discriminating signal.

**The Hypothesis:** If we feed the model the raw CVSS sub-metrics (the 8 fields from Section 3) AND ground those metrics in real NVD data, the model will extract better signals and the entire system becomes defensible.

### NVD Data Pull
We built a script (`fetch_nvd_data.py`) to query the NVD REST API. We pulled 150 real CVEs for each of our 9 vulnerability types (1,350 total rows).
This revealed insights that validated our approach. For example, 75% of real XSS vulnerabilities have `Scope=CHANGED` (meaning they cross the boundary from the app to the user's browser).

### V2 Schema (11 fields per vuln)
- `type`
- 8 raw CVSS v3.1 sub-metrics (bootstrapped from the real NVD data).
- `exposes_session` (hand-set probability, not in NVD).
- `input_type` (hand-set probability, not in NVD).

In addition, the pair has a `same_target` boolean (renamed from V1's `same_scope` to avoid confusing it with the CVSS `scope` metric).

**Bootstrap Sampling:** When generating an 'XSS' vulnerability for a pair, V2 picks a random real XSS CVE from the NVD pull and copies its exact CVSS vector. This ensures the features are realistic.

### Ordinal Rank Dictionaries (CRITICAL CONCEPT)
CVSS metrics have inherent order (e.g., High impact is worse than Low impact). If we treat them as pure categorical strings, the ML model loses this relationship. We map them to integer ranks.

**The Counterintuitive PR_RANK:**
```python
AV_RANK = {'PHYSICAL': 0, 'LOCAL': 1, 'ADJACENT_NETWORK': 2, 'NETWORK': 3}
# Higher = more remotely exploitable = more accessible to attacker

CIA_RANK = {'NONE': 0, 'LOW': 1, 'HIGH': 2}
# Higher = more impact

PR_RANK = {'HIGH': 0, 'LOW': 1, 'NONE': 2}
```
**Why does `NONE` get the highest rank (2) and `HIGH` get the lowest (0)?**
This ranking represents **Attacker Ease**, not privilege level. 
- If Privileges Required is HIGH, the attacker faces a massive barrier. It is hard. Rank 0.
- If Privileges Required is NONE, there is no barrier. It is easy. Rank 2.

When you see V2 rules check `PR_RANK[x] <= PR_RANK['LOW']` (meaning `<= 1`), it translates to "Requires LOW or HIGH privileges." 

### V2 Labeling Rules (Grounding in CVSS)
V2 rules look at specific CVSS metrics, acting as "gates" to ensure the vulnerabilities are actually chainable in practice.

**Hard gate:** `if not same_target: return False`

**Rule 1: File Upload + LFI (Integrity Gate)**
```python
if {tA, tB} == {'File Upload', 'LFI'}:
    upload_vuln = vulnA if tA == 'File Upload' else vulnB
    if CIA_RANK[upload_vuln['integrity']] == CIA_RANK['HIGH']:  # == 2
        return True
```
*Security Reasoning:* A File Upload vuln that only allows low-integrity writes (like replacing an avatar image) cannot be chained to LFI for Remote Code Execution (RCE). It must allow arbitrary file writes (HIGH integrity). V1 missed this entirely.

**Rule 2: XSS (Scope Gate)**
```python
if 'XSS' in (tA, tB):
    xss_vuln = ...; other = ...
    if crosses_trust_boundary(xss_vuln) and other['exposes_session'] == 1:
        return True
```
*Security Reasoning:* An XSS vulnerability only allows session theft if it escapes its own scope to execute in the victim's browser context. 75% of NVD XSS CVEs are `CHANGED`; the 25% that are `UNCHANGED` cannot fulfill this chain.

**Rule 3: Privilege Escalation via Credentials**
```python
def grants_credential_material(vuln):
    return (CIA_RANK[vuln['confidentiality']] >= CIA_RANK['LOW'] 
            or CIA_RANK[vuln['integrity']] == CIA_RANK['HIGH'])

if {tA, tB} & {'SQLi', 'IDOR'}:
    for grantor, target in ((vulnA, vulnB), (vulnB, vulnA)):
        if (grants_credential_material(grantor)
            and PR_RANK[target['privileges_required']] <= PR_RANK['LOW']): # <= 1
            return True
```
*Security Reasoning:* If a vulnerability (grantor) leaks data (confidentiality) or allows arbitrary modification (integrity), the attacker can steal or forge credentials. These credentials are only useful if the *target* vulnerability actually requires privileges to exploit (LOW or HIGH). If the target requires NONE (rank 2), stolen credentials don't help exploit it, so it's not an escalation chain.

**Rule 4: SSRF Pivoting (Scope Gate)**
```python
if 'SSRF' in (tA, tB) and ({tA, tB} & {'File Upload', 'LFI'}):
    ssrf_vuln = ...
    if crosses_trust_boundary(ssrf_vuln):
        return True
```
*Security Reasoning:* Server-Side Request Forgery (SSRF) is used to pivot deeper into an internal network. If the SSRF `scope == UNCHANGED`, the attacker is trapped within the vulnerable service. If `CHANGED`, they can reach internal backend services to hit LFI/Upload flaws.

**Rule 5: CSRF + Weak Session Handling (Mechanism Validation)**
```python
if {tA, tB} == {'CSRF', 'Weak Session Handling'}:
    if (csrf_vuln['user_interaction'] == 'REQUIRED'
        and PR_RANK[wsh_vuln['privileges_required']] == PR_RANK['NONE']):
        return True
```
*Security Reasoning:* CSRF inherently requires a victim to click or visit a page (`REQUIRED` interaction). Weak Session Handling typically allows an attacker to exploit the session flaw directly without authentication (`NONE` privileges required).

**Rule 6: Generic Low-Barrier Heuristic**
```python
if (PR_RANK[vulnA['privileges_required']] == PR_RANK['NONE'] 
    and PR_RANK[vulnB['privileges_required']] == PR_RANK['NONE']
    and (vulnA['exposes_session'] == 1 or vulnB['exposes_session'] == 1)):
    return True
```
*Security Reasoning:* If neither vulnerability requires privileges, and one touches session mechanics, it's highly likely they can be linked in an unauthenticated attack flow.

### Allowing Same-Type Pairs (Intentional Design)
Unlike V1, V2 allows pairs where `tA == tB` (e.g., XSS + XSS). This is an intentional design decision.
Because we bootstrap from the NVD, two XSS vulnerabilities in the same pair will have different CVSS vectors. 
- XSS #1 might be on a public search page (`PR: NONE`). 
- XSS #2 might be on a profile page requiring login (`PR: LOW`).
An attacker can use XSS #1 to steal a session, log in, and then execute XSS #2 to hit an admin. Forcing different types would delete this highly realistic scenario from the training data.

### V2 ML Pipeline — Two-Step Encoding
Because V2 uses ordinal fields, naive one-hot encoding destroys the relationship (e.g., NONE < LOW < HIGH). We use a critical two-step encoding:

**Step 1:** Map ordinal strings to integers using the dictionaries (`AV_RANK`, `CIA_RANK`, `PR_RANK`).
**Step 2:** Apply one-hot encoding (`pd.get_dummies()`) *only* to genuinely categorical fields (`type`, `attack_complexity`, `user_interaction`, `scope`, `input_type`).

This results in 53 manageable, principled feature columns.

**Results & Validation:**
Trained on 2000 rows across a 4-model evaluation suite. **Official V2 benchmark results (confirmed Aug 31 2026):**

| Model | Accuracy | Precision | Recall | F1 Score | ROC-AUC |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **XGBoost (Selected)** | **0.885** | **0.879** | **0.859** | **0.869** | **0.929** |
| **Random Forest** | 0.840 | 0.830 | 0.802 | 0.816 | 0.905 |
| **Decision Tree** | 0.825 | 0.802 | 0.802 | 0.802 | 0.823 |
| **Logistic Regression** | 0.772 | 0.756 | 0.718 | 0.736 | 0.842 |

- **Top feature (XGBoost):** `same_target` (0.139), followed by vulnerability type indicators (`SQLi`, `IDOR`) and `privileges_required`.
- **Why XGBoost is superior:** Gradient boosting sequentially corrects edge-case classification errors, achieving both higher Precision (87.9%) and higher Recall (85.9%) without suffering the recall drop observed in Random Forest.

We validated that the CVSS granularity actually works by comparing V2's labels against a coarse baseline (labeling based only on types). 
- 11.2% of pairs received a different label under V2.
- 5.7% of the time, V2 was stricter (the CVSS vector proved the specific vulnerability instance lacked the properties to chain, even if the general type usually does).
- 5.5% of the time, V2 was looser (finding chains the general type heuristics missed).
The granularity is not decorative; it fundamentally alters the predictions based on real-world constraints.

---

## 6. Attack Graph Construction

The ML model predicts pairs (A -> B). To find full attack paths (A -> B -> C), we treat the vulnerabilities as nodes and the predictions as edges in a directed graph.

### Edge Prediction (`predict.py`)
For any given pair, we apply the same two-step encoding. 
Because a single pair might not contain all categories seen in training, we reindex to ensure shape compatibility:
```python
df = df.reindex(columns=feature_columns, fill_value=0)
```
The model outputs a probability (e.g., 0.82). 

### Graph Building (`build_attack_graph.py`)
We evaluate every permutation of vulnerabilities (A->B is different from B->A).
If the model's predicted probability exceeds `EDGE_THRESHOLD = 0.65`, we add a directed edge to a NetworkX graph. (A threshold of 0.5 created graphs that were too densely connected).

We then use NetworkX to find all simple paths up to `MAX_HOPS = 4`.

### Scoring Formulas (The Synopsis Formulas)
Once paths are generated, we must score them to rank their severity.

1. **Path Likelihood:** The probability that the entire chain succeeds.
   `Path Likelihood = product of edge probabilities along path`

2. **Path Impact:** The cumulative damage. We calculate a normalized impact (0-1) for each node by averaging its Confidentiality, Integrity, and Availability ranks.
   `Path Impact = 1 - product of (1 - impact_i) per node`
   *(This ensures that chaining highly damaging nodes results in a higher overall impact than a single node).*

3. **Path Score:** The final severity metric.
   `Path Score = Path_Likelihood × Path_Impact × LAMBDA_DECAY^hops` 
   `LAMBDA_DECAY` is set to 0.85.

### The Dual Output Ranking (Why both?)
The `0.85^hops` decay structurally penalizes long chains:
- 1-hop: 0.85^1 = 0.85
- 4-hop: 0.85^4 = 0.52

A 4-hop chain will almost always have a lower mathematical score than a 1-hop chain. However, exposing long escalation paths is the primary purpose of this tool. 
To solve this, the backend returns two separate rankings:
1. **Top Paths (`top_paths_by_score`):** Sorted strictly by `Path Score`. Answers: *"What is the most immediate, highly-probable danger?"*
2. **Longest Paths (`longest_paths`):** Sorted by length (hop count), then by score. Answers: *"Show me the deepest architectural flaws and longest possible escalation chains, regardless of mathematical decay."*

---

## 7. V1 vs V2 Comparison Summary

| Dimension | V1 (Baseline) | V2 (Upgrade) |
| :--- | :--- | :--- |
| **Data source** | Hand-guessed probability ranges | Real NVD CVE bootstrap sampling (1,350 CVEs) |
| **Per-vuln fields** | 7 (2 aggregate CVSS scores) | 11 (8 raw CVSS sub-metrics + 3 others) |
| **Same-type pairs** | Forced different (`random.sample`) | Allowed (intentional design choice for real scenarios) |
| **Rule grounding** | Proxy fields (made-up privilege, context) | Actual CVSS sub-metrics |
| **Rule specificity** | Type-pair triggers mostly | CVSS-property gates added per rule (e.g., `scope==CHANGED`) |
| **Label field** | `same_scope` | `same_target` (renamed to avoid collision with CVSS scope) |
| **Feature columns** | 43 | 53 |
| **Encoding** | All one-hot or numeric | Ordinal-then-one-hot (two-step) |
| **Training rows** | 400 | 2000 |
| **Best Model** | Random Forest | **XGBoost** (with RF as secondary benchmark) |
| **Top Model F1** | 0.80 (RF) | **0.869** (XGBoost) / 0.816 (RF) |
| **Top Model ROC-AUC** | 0.86 (RF) | **0.929** (XGBoost) / 0.905 (RF) |
| **Top Model Accuracy** | 0.76 (RF) | **0.885** (XGBoost) / 0.840 (RF) |
| **Top Model Precision** | 0.72 (RF) | **0.879** (XGBoost) / 0.830 (RF) |
| **Top Model Recall** | 0.90 (RF) | **0.859** (XGBoost) / 0.802 (RF) |
| **Top feature** | `same_scope` (≈0.19) | `same_target` (0.139 XGB / 0.149 RF) |

---

## 8. Architecture: Frontend & Backend

The system is designed around a client-server architecture tailored for security professionals.

**Backend (Django):**
- Exposes REST APIs:
  - `GET /api/health/`: Reports whether the backend is up and the model loaded.
  - `POST /api/predict-pair/`: Takes two vulnerabilities and returns a prediction and probability.
  - `POST /api/build-attack-graph/`: Takes a list of vulnerabilities, evaluates all ordered pairs, builds the graph, and returns `graph_stats`, the retained `edges`, and both `top_paths` and `longest_paths`.
- The backend loads the trained `best_model_v2.joblib` and `feature_columns_v2.joblib` artifacts into memory at startup. It utilizes the exact same two-step encoding process used during training to process incoming JSON requests.

**Frontend (Flutter):**
- Designed for penetration testers. Because the V2 model requires granular CVSS sub-metrics for highly accurate predictions, the form asks for every field explicitly: ten drop-downs (type, the eight CVSS sub-metrics and input type) plus the exposes-session switch, with no defaults.
- There is no simplified "tier" system; high data-entry effort is expected and justified for professional use cases where accuracy is paramount.
- The UI calls the backend endpoints and visually renders the ranked attack paths. It is implemented as a Flutter app (clean architecture + BLoC) with three screens: vulnerability inventory, pair analysis, and attack graph; the inventory and the global `same_target` flag persist locally on the device.

---

## 9. Honest Assessment

As with any ML system, it is critical to understand its limitations alongside its strengths.

**What is NOT solved (Limitations):**
- **No Ground Truth:** There is no objective dataset proving "Vulnerability A definitively chained into Vulnerability B in the real world." Both V1 and V2 rely on hand-authored heuristics validated only against themselves.
- **Metric Interpretation:** The F1 and Accuracy scores measure how well the model *reproduces our hand-written rules*, not the accuracy of those rules against reality. 

**What IS real and defensible (Strengths):**
- **NVD Grounding:** The feature distributions in V2 are grounded in 1,350 real published CVEs. This is a citable, verifiable foundation.
- **Industry Standard Rules:** The V2 rules translate the official CVSS v3.1 specification directly into chaining logic. This is defensible and aligns with practitioner standards.
- **Proven Granularity:** The 11.2% relabeling rate in validation proves that adding raw CVSS sub-metrics provides real discriminative power, catching edge cases that generic type-based heuristics miss.
- **Algorithmic Honesty:** The dual-output ranking correctly addresses the mathematical decay bias, ensuring long chains are surfaced to the user.
- **Appropriate Trade-offs:** The selected XGBoost model keeps Recall high (85.9%) while also lifting Precision (87.9%), so it still errs toward flagging potential chains rather than missing them—the correct risk profile for a cybersecurity tool—without the extra false positives of the Random Forest candidate.
