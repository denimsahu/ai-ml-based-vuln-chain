# PROJECT HANDOFF — ML-Based Vulnerability Chaining for Web App Pentesting

> **Last updated:** 2026-08-31  
> **Purpose:** project status, design decisions, API contract and how to run everything.

---

## 1. Project Overview

**Full title:** AI and ML-Based Vulnerability Chaining for Web Application Penetration Testing  
**Degree:** MCA Semester 4  
**Timeline:** ~1 month remaining as of 2026-08-31  

**Core idea:**
1. Accept a list of identified web vulnerabilities (each described by CVSS v3.1 sub-metrics).
2. Use a trained ML model to predict which pairs are chainable.
3. Use a rule-based graph engine (NetworkX) to build complete multi-step attack paths.

**Tech stack:** Python · scikit-learn · NetworkX · Django · Django REST Framework · Flutter

---

## 2. Folder Structure

```
ML based Vuln Chain\                          ← repo root
├── PROJECT_HANDOFF.md                        ← this file
├── MCA Project Synopsis.pdf
├── ML based Vuln Chain V1\                   ← COMPLETE BASELINE — DO NOT TOUCH
│   ├── generate_dataset.py
│   ├── train_model.py
│   ├── predict.py
│   ├── build_attack_graph.py
│   ├── data/
│   │   └── vuln_pairs_dataset.csv            (400 rows)
│   └── models/
│       ├── best_model.joblib
│       └── feature_columns.joblib
└── ML Based Vuln Chain V2\                   ← PRIMARY — ML LAYER COMPLETE, DO NOT TOUCH
    ├── fetch_nvd_data.py
    ├── is_chainable_v2.py
    ├── generate_dataset_v2.py
    ├── train_model_v2.py
    ├── predict.py
    ├── build_attack_graph.py
    ├── data/
    │   ├── nvd_real_cvss_data.csv            (1350 rows — real NVD data, 150/type, all validated)
    │   └── vuln_pairs_dataset_v2.csv         (2000 rows, seed=42, 44.4% chainable)
    └── models/
        ├── decision_tree_v2.joblib
        ├── random_forest_v2.joblib
        ├── logistic_regression_v2.joblib
        ├── best_model_v2.joblib              ← Random Forest — production model
        └── feature_columns_v2.joblib
```

---

## 3. V1 — Complete Baseline (DO NOT TOUCH)

V1 exists solely as the documented "before" state showing methodological progression. Reference it in the report; do not modify it.

### 3.1 Schema (7 fields per vulnerability)
| Field | Type | Notes |
|---|---|---|
| `type` | categorical | vulnerability type |
| `cvss_exploit` | float 0–10 | hand-sampled from VULN_PROFILES |
| `cvss_impact` | float 0–10 | hand-sampled from VULN_PROFILES |
| `auth_required` | 0/1 | |
| `input_type` | categorical | |
| `privilege` | none/user/admin | |
| `exposes_session` | 0/1 | |

All values are hand-sampled — **not from real data**.

### 3.2 Dataset Generation
- `random.sample(VULN_TYPES, 2)` — forces different types always.
- 400 rows, includes `same_scope` field, 7% label noise.

### 3.3 Chaining Rules
- **Hard gate:** `same_scope == 0` → `False`
- Rule 1: FileUpload + LFI
- Rule 2: XSS + session exposure
- Rule 3: SQLi → admin_privilege escalation
- Rule 4: SSRF + FileUpload or LFI
- Rule 5: IDOR + admin_privilege
- Rule 6: CSRF + WeakSession
- Rule 7: both low-auth AND session exposed

### 3.4 Model Results (V1)
- Encoding: all columns → one-hot or numeric → **43 feature columns**
- Models trained: Decision Tree, Random Forest, Logistic Regression
- **Winner: Random Forest**
  - F1 = 0.80 | ROC-AUC = 0.86 | Accuracy = 0.76 | Recall = 0.90 | Precision = 0.72
  - Top feature: `same_scope` (importance ≈ 0.19)

---

## 4. V2 — Primary Submission (ML Layer Complete — DO NOT TOUCH)

### 4.1 NVD Data Pull (`fetch_nvd_data.py`)
- Source: NVD REST API
- `WINDOW_DAYS = 119` — **fixed, do not change**
- 150 CVEs × 9 vulnerability types = **1350 rows** → `nvd_real_cvss_data.csv`
- Columns: `cve_id`, `vuln_type`, `attack_vector`, `attack_complexity`, `privileges_required`, `user_interaction`, `scope`, `confidentiality`, `integrity`, `availability`
- Data is validated and clean.

**Cross-tab findings (use in report):**
- XSS: 75% `scope = CHANGED`
- CSRF: 88% `user_interaction = REQUIRED`
- SSRF: 53% `scope = CHANGED`

### 4.2 V2 Schema (11 fields per vulnerability)
| Field | Source |
|---|---|
| `type` | categorical |
| `attack_vector` | real NVD |
| `attack_complexity` | real NVD |
| `privileges_required` | real NVD |
| `user_interaction` | real NVD |
| `scope` | real NVD |
| `confidentiality` | real NVD |
| `integrity` | real NVD |
| `availability` | real NVD |
| `exposes_session` | hand-set probability (legitimately outside NVD) |
| `input_type` | hand-set weights (legitimately outside NVD) |

Plus `same_target` (bool) — renamed from `same_scope` to avoid collision with the CVSS `scope` field.

### 4.3 Ordinal Rank Dictionaries

Used in **both** labeling and training. These must remain consistent everywhere.

```python
AV_RANK  = {"PHYSICAL": 0, "LOCAL": 1, "ADJACENT_NETWORK": 2, "NETWORK": 3}
CIA_RANK = {"NONE": 0, "LOW": 1, "HIGH": 2}
PR_RANK  = {"HIGH": 0, "LOW": 1, "NONE": 2}
# PR_RANK is counterintuitive by design:
# Higher number = lower privilege requirement = easier for attacker.
```

### 4.4 Chaining Rules (`is_chainable_v2.py`)

**Hard gate:** `same_target == False` → return `False`

**Helper functions:**
```python
grants_credential_material(vuln):
    CIA_RANK[vuln.confidentiality] >= 1  OR  CIA_RANK[vuln.integrity] == 2

crosses_trust_boundary(vuln):
    vuln.scope == "CHANGED"
```

**Rules:**
| Rule | Condition |
|---|---|
| 1 | FileUpload + LFI AND `CIA_RANK[upload.integrity] == 2` |
| 2 | XSS present AND `crosses_trust_boundary(xss)` AND `other.exposes_session == 1` |
| 3 | SQLi or IDOR present → `grants_credential_material(grantor)` AND `PR_RANK[target.PR] <= PR_RANK["LOW"]` (i.e., ≤ 1) |
| 4 | SSRF + (FileUpload or LFI) AND `crosses_trust_boundary(ssrf)` |
| 5 | CSRF + WeakSession AND `csrf.user_interaction == "REQUIRED"` AND `PR_RANK[wsh.PR] == PR_RANK["NONE"]` |
| 6 | both `PR == NONE` AND at least one `exposes_session == 1` |

#### ⚠️ CRITICAL — Rule 3 Operator

**Current code uses `<=` and this is CORRECT.**

`PR_RANK[target.PR] <= PR_RANK["LOW"]` evaluates to `<= 1`.  
This matches `HIGH (rank=0)` and `LOW (rank=1)`. Excludes `NONE (rank=2)`.  
**Design intent:** Stolen credentials matter when the target has a real privilege barrier (LOW or HIGH). NONE means no barrier — the chain adds nothing meaningful.

A bugged `>=` version existed in an earlier session. It was identified and fixed before final delivery. **Do not suggest reverting to `>=`.**

### 4.5 Dataset Generation (`generate_dataset_v2.py`)
- Bootstrap-samples all 8 CVSS fields from real NVD rows per type.
- `exposes_session` and `input_type` remain hand-set (by design — they are legitimately outside NVD data).
- Uses `random.choice` twice → **allows same-type pairs (e.g., XSS + XSS). This is intentional.**
- 2000 rows, `seed=42`.
- Label balance: **887 chainable (44.4%) / 1113 not chainable (55.6%)**
- The inline `is_chainable()` in this file is logic-identical to the standalone `is_chainable_v2.py`.

> **Note:** A previous handoff document cited 48.4% chainable. That figure came from a pre-fix (bugged Rule 3) dataset. **44.4% is the correct current number.**

### 4.6 Model Training (`train_model_v2.py`)

**Two-step encoding (critical — must be replicated exactly in Django):**
1. Ordinal fields (`attack_vector`, `privileges_required`, `confidentiality`, `integrity`, `availability`) are mapped through rank dicts **first**.
2. `pd.get_dummies()` is applied **only** to genuinely categorical fields: `type`, `attack_complexity`, `user_interaction`, `scope`, `input_type`.

Result: **53 feature columns**.

Models trained: Decision Tree, Random Forest, Logistic Regression, and **XGBoost**.  
**Winner: XGBoost** (F1 = 0.869, ROC-AUC = 0.929).

**Official confirmed metrics** (4-model benchmark suite on 2,000 rows):
- **XGBoost (Top Performer):** F1 = **0.869** | ROC-AUC = **0.929** | Accuracy = **0.885** | Precision = **0.879** | Recall = **0.859**
- **Random Forest:** F1 = **0.816** | ROC-AUC = **0.905** | Accuracy = **0.840** | Precision = **0.830** | Recall = **0.802**
- **Decision Tree:** F1 = 0.802 | ROC-AUC = 0.823 | Accuracy = 0.825 | Precision = 0.802 | Recall = 0.802
- **Logistic Regression:** F1 = 0.736 | ROC-AUC = 0.842 | Accuracy = 0.772 | Precision = 0.756 | Recall = 0.718

**Why XGBoost won:** Sequential gradient boosting corrects edge-case misclassifications (such as no-credential SQLi false positives) and simultaneously boosts Recall (85.9%) and Precision (87.9%).

`best_model_v2.joblib` is saved as the XGBoost model artifact.

V2 correctly outperforms V1 across all architectures. **Do not lead with the F1 delta as the primary quality argument** — it's mechanically circular (the model has direct access to its own rules' variables). Use the arguments in Section 6 instead.

### 4.7 Inference Layer (`predict.py` and `build_attack_graph.py`)

**`predict.py`:**
- Applies the same two-step encoding.
- Uses `reindex(columns=feature_columns, fill_value=0)` pattern to handle unseen dummies.

**`build_attack_graph.py`:**
- Imports from `predict.py` to avoid encoding drift.
- `EDGE_THRESHOLD = 0.65` (0.5 was too permissive — produced 17/20 edges on a 5-vulnerability test)
- `MAX_HOPS = 4`
- `LAMBDA_DECAY = 0.85`
- `normalized_impact` derived from CIA triad mean (there is no single `cvss_impact` field in V2).
- Dual output: `top_paths_by_score()` + `longest_paths()` — both needed because decay penalizes long chains, but long chains are the actual point of attack graph analysis.

---

## 5. Decisions Made — All Final, Do Not Re-Open

| # | Decision | Rationale |
|---|---|---|
| 1 | Rule 3 uses `<=` | Correct. See Section 4.4. Do not change. |
| 2 | Same-type pairs allowed | Each instance independently samples real NVD properties. Real scenario: public XSS (PR=NONE) → authenticated XSS (PR=LOW) → IDOR. Forcing different types would delete legitimate attack chains. |
| 3 | No tiered levels system | V2 user inputs all 9 raw CVSS sub-metric fields directly. No 3-tier dropdown abstraction. No CVSS score calculation. No `cvss_calculator.dart`. Build the UI around what the model needs. |
| 4 | V2 is the primary submission | V1 is documented baseline only. |
| 5 | Label balance is 44.4% | The 48.4% figure is stale. Current correct number is 44.4%. |
| 6 | Primary quality argument is not F1 delta | Lead with: (a) NVD-grounded per-type distributions, (b) rules map to CVSS v3.1 spec, (c) 11.2% relabeling on 5000 pairs vs. coarse type-only baseline. |
| 7 | Django API is stateless | POST `/api/predict-pair/` and POST `/api/build-attack-graph/`. Both receive raw V2 sub-metric fields. Vulnerability IDs generated client-side. |

---

## 6. Validation Completed (Use in Report)

- **NVD cross-tabs match security intuition:** XSS scope behaviour, CSRF interaction requirement, SSRF trust boundary crossing — all align with expected real-world distributions.
- **11.2% relabeling on 5000 pairs:** V2 is stricter than a type-pair-only baseline on 5.7% of pairs, looser on 5.5%. Overall positive rate barely changes (40.5% → 40.3%). This proves that the CVSS sub-metric granularity is doing real discriminative work — not just shifting the label balance.
- **`same_target` feature importance: 0.182** — top feature in V2 RF model. Confirms the hard gate is structurally sound and not a no-op.
- **Rule 6 inputs (mid-tier ≈ 0.03–0.04)** — not disproportionately dominant. Rule 6 is justified as-is.

---

## 7. Next Steps (In Order)

### Step 1 — ~~Refresh Official Metrics~~ DONE
All 4 models trained on scikit-learn 1.9.0 (Aug 31, 2026). **Official final metrics:**
- **XGBoost (Selected Best Model):** F1 = **0.869** | ROC-AUC = **0.929** | Accuracy = **0.885** | Precision = **0.879** | Recall = **0.859**
- **Random Forest:** F1 = 0.816 | ROC-AUC = 0.905 | Accuracy = 0.840 | Precision = 0.830 | Recall = 0.802
- **Decision Tree:** F1 = 0.802 | ROC-AUC = 0.823 | Accuracy = 0.825
- **Logistic Regression:** F1 = 0.736 | ROC-AUC = 0.842 | Accuracy = 0.772
- Top feature (XGBoost): `same_target` (0.139), followed by `SQLi` and `IDOR` type indicators and `privileges_required`.

These are the numbers to put in the report. `best_model_v2.joblib` holds the trained XGBoost model.

---

### Step 2 — Django Backend

Create a Django project inside `ML Based Vuln Chain V2\` (or a sibling `backend\` folder — student's preference).

#### Endpoint A: `POST /api/predict-pair/`
```json
// Request
{
  "vuln_a": {
    "type": "XSS",
    "attack_vector": "NETWORK",
    "attack_complexity": "LOW",
    "privileges_required": "NONE",
    "user_interaction": "REQUIRED",
    "scope": "CHANGED",
    "confidentiality": "LOW",
    "integrity": "NONE",
    "availability": "NONE",
    "exposes_session": 1,
    "input_type": "reflected"
  },
  "vuln_b": { "...same 11 fields..." },
  "same_target": true
}

// Response
{
  "chainable": true,
  "probability": 0.83
}
```

#### Endpoint B: `POST /api/build-attack-graph/`
```json
// Request
{
  "vulnerabilities": [
    {"id": "vuln-001", "type": "XSS", "...9 CVSS fields + exposes_session + input_type..."},
    {"id": "vuln-002", "..."}
  ],
  "same_target": true
}

// Response
{
  "top_paths": [...],
  "longest_paths": [...]
}
```

**Implementation notes:**
- Load `models/best_model_v2.joblib` and `models/feature_columns_v2.joblib` at app startup (not per-request).
- Replicate the exact two-step encoding from `predict.py` inside the Django view. Do not call `predict.py` as a subprocess — import the logic directly or copy it into a `ml_utils.py` module.
- Both endpoints are stateless. No database required for ML inference.

---

### Step 3 — Flutter Frontend

**Input form per vulnerability:**
- `type` — dropdown (9 options)
- `attack_vector` — dropdown (PHYSICAL / LOCAL / ADJACENT_NETWORK / NETWORK)
- `attack_complexity` — dropdown (LOW / HIGH)
- `privileges_required` — dropdown (NONE / LOW / HIGH)
- `user_interaction` — dropdown (NONE / REQUIRED)
- `scope` — dropdown (UNCHANGED / CHANGED)
- `confidentiality` — dropdown (NONE / LOW / HIGH)
- `integrity` — dropdown (NONE / LOW / HIGH)
- `availability` — dropdown (NONE / LOW / HIGH)
- `exposes_session` — toggle (0 / 1)
- `input_type` — dropdown (options from the hand-set weights in generate_dataset_v2.py)

**`same_target`** — single global toggle (applies to all pair/graph operations in a session).

**Views needed:**
1. Add / edit vulnerability list
2. Pair analysis — select two vulns, call `/api/predict-pair/`, show result
3. Attack graph — call `/api/build-attack-graph/` on the full list, visualise `top_paths` and `longest_paths`

**ID generation:** Use UUID (`uuid` package) or simple incrementing client-side ID. No server-side ID assignment needed.

---

### Step 4 — Testing with Realistic Inputs

Use manually entered findings from known vulnerable apps:
- **DVWA** (Damn Vulnerable Web Application)
- **OWASP Juice Shop**
- **bWAPP**

Look up their real CVSSv3 sub-metrics where available, or assign them by hand using the vulnerability's known behaviour. Automated scanner integration is out of scope; findings are entered manually.

---

## 8. Environment

| Item | Detail |
|---|---|
| OS | Windows |
| Editor | VSCode |
| Shell | PowerShell |
| Working directory | Always `cd` into the relevant version folder before running scripts |
| Python command | `python script.py` (not `python3`) |

**Key pip packages:**
```
pandas  scikit-learn  joblib  networkx  requests  django  djangorestframework
```

**PowerShell note:** `curl` in PowerShell is an alias for `Invoke-WebRequest`. For HTTP debugging, use `curl.exe` explicitly.

**NVD API key:** stored locally in a `.env` file (gitignored). It is used only by `fetch_nvd_data.py`, which does not need to be re-run.

---

## 9. What Is Done vs. What Remains

| Component | Status |
|---|---|
| V1 complete baseline | ✅ Done |
| NVD data pull (1350 rows) | ✅ Done |
| V2 chaining rules | ✅ Done |
| V2 dataset generation (2000 rows) | ✅ Done |
| V2 model training (RF, 53 features) | ✅ Done |
| V2 predict.py | ✅ Done |
| V2 build_attack_graph.py | ✅ Done |
| Validation & cross-tab analysis | ✅ Done |
| Refresh final metrics (Step 1) | ⏳ Pending |
| Django REST API | ⏳ Pending |
| Flutter frontend | ⏳ Pending |
| Integration testing with DVWA/Juice Shop inputs | ⏳ Pending |
| Report writing | ⏳ Pending |

---

*End of handoff. The ML layer is solid. Focus is now entirely on the integration stack.*
