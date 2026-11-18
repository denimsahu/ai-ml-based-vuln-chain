# PROJECT HANDOFF — ML-Based Vulnerability Chaining for Web App Pentesting

> **Last updated:** 2026-11-18  
> **Purpose:** project status, design decisions, API contract and how to run everything.

---

## 1. Project Overview

**Full title:** AI and ML-Based Vulnerability Chaining for Web Application Penetration Testing  
**Degree:** MCA Semester 4 capstone, JAIN (Deemed-to-be University), Bengaluru  
**Status (2026-11-18):** ML engine, Django REST backend and Flutter frontend are all **complete**. The DVWA / bWAPP / Juice Shop case studies were run in the app, every number matched the sheets, and 43 screenshots are saved under `docs/case_study/screenshots/`. The final report is written (`report/`), reviewed by the guide, and his changes are applied.  
**Core idea:**
1. Accept a list of identified web vulnerabilities (each described by CVSS v3.1 sub-metrics).
2. Use a trained ML model to predict which pairs are chainable.
3. Use a rule-based graph engine (NetworkX) to build complete multi-step attack paths.

**Tech stack:** Python · scikit-learn · XGBoost · NetworkX · Django · Django REST Framework · Flutter

---

## 2. Folder Structure (monorepo)

```
ML based Vuln Chain/                          ← repo root (origin: github.com/denimsahu/ai-ml-based-vuln-chain)
├── README.md                                 ← architecture overview + quick start
├── requirements.txt                          ← the ONLY Python dependency list (ML + Django)
├── pyrightconfig.json                        ← adds ml_engine/v2_production to IDE import paths
├── venv/                                     ← Python 3.14 virtualenv, gitignored
├── docs/
│   ├── MCA Project Synopsis.pdf              ← original Semester 2 "Project-I" proposal (Sept 2025)
│   ├── PROJECT_HANDOFF.md                    ← this file
│   ├── TECHNICAL_DEEP_DIVE.md
│   └── case_study/                           ← Step 4 data-entry sheets + expected results
│       ├── dvwa_findings.md
│       ├── bwapp_findings.md
│       ├── juiceshop_findings.md             (also holds the cross-case summary table)
│       └── screenshots/{dvwa,bwapp,juiceshop}/  ← in-app results, 2880 px PNGs
├── ml_engine/
│   ├── README.md
│   ├── .env.example                          ← NVD API key template (.env itself is gitignored)
│   ├── v1_baseline/                          ← COMPLETE BASELINE — DO NOT TOUCH
│   │   ├── generate_dataset.py
│   │   ├── train_model.py
│   │   ├── predict.py
│   │   ├── build_attack_graph.py
│   │   ├── data/vuln_pairs_dataset.csv       (400 rows)
│   │   └── models/best_model.joblib, feature_columns.joblib
│   └── v2_production/                        ← PRIMARY — ML LAYER COMPLETE, DO NOT TOUCH
│       ├── fetch_nvd_data.py
│       ├── is_chainable_v2.py
│       ├── generate_dataset_v2.py
│       ├── train_model_v2.py
│       ├── predict.py                        ← imported by the Django backend
│       ├── build_attack_graph.py             ← imported by the Django backend
│       ├── data/
│       │   ├── nvd_real_cvss_data.csv        (1350 rows — real NVD data, 150/type, all validated)
│       │   └── vuln_pairs_dataset_v2.csv     (2000 rows, seed=42, 44.4% chainable)
│       └── models/
│           ├── best_model_v2.joblib          ← XGBoost — production model
│           ├── xgboost_v2.joblib             (same artifact as best_model_v2)
│           ├── random_forest_v2.joblib
│           ├── decision_tree_v2.joblib
│           ├── logistic_regression_v2.joblib
│           └── feature_columns_v2.joblib     (53 columns)
├── backend/                                  ← Django REST API — COMPLETE (18/18 tests pass)
│   ├── manage.py
│   ├── config/settings.py, urls.py
│   └── api/ml_service.py, serializers.py, views.py, urls.py, apps.py, tests.py
└── frontend/                                 ← Flutter app — COMPLETE (clean architecture + BLoC)
    ├── pubspec.yaml
    └── lib/
        ├── main.dart
        ├── core/        (api, constants, di, error, router, theme, widgets)
        └── features/    (vulnerability, pair_analysis, attack_graph)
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
- Data is validated and clean. Does **not** need to be re-run.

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

**Two-step encoding (critical — the Django backend reproduces it exactly because it imports `predict.py` directly):**
1. Ordinal fields (`attack_vector`, `privileges_required`, `confidentiality`, `integrity`, `availability`) are mapped through rank dicts **first**.
2. `pd.get_dummies()` is applied **only** to genuinely categorical fields: `type`, `attack_complexity`, `user_interaction`, `scope`, `input_type`.

Result: **53 feature columns**.

Models trained: Decision Tree, Random Forest, Logistic Regression, and **XGBoost**.  
**Winner: XGBoost** (F1 = 0.869, ROC-AUC = 0.929).

**Official confirmed metrics** (4-model benchmark suite on 2,000 rows, scikit-learn 1.9, Aug 31 2026):
- **XGBoost (Selected Best Model):** F1 = **0.869** | ROC-AUC = **0.929** | Accuracy = **0.885** | Precision = **0.879** | Recall = **0.859**
- **Random Forest:** F1 = **0.816** | ROC-AUC = **0.905** | Accuracy = **0.840** | Precision = **0.830** | Recall = **0.802**
- **Decision Tree:** F1 = 0.802 | ROC-AUC = 0.823 | Accuracy = 0.825 | Precision = 0.802 | Recall = 0.802
- **Logistic Regression:** F1 = 0.736 | ROC-AUC = 0.842 | Accuracy = 0.772 | Precision = 0.756 | Recall = 0.718
- Top feature (XGBoost): `same_target` (0.139), followed by `SQLi` and `IDOR` type indicators and `privileges_required`.

**Why XGBoost won:** Sequential gradient boosting corrects edge-case misclassifications (such as no-credential SQLi false positives) and simultaneously boosts Recall (85.9%) and Precision (87.9%).

`best_model_v2.joblib` is the XGBoost model artifact (`xgboost_v2.joblib` is the same object).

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
- Path enumeration uses `nx.all_simple_paths` (DFS). The synopsis also mentioned Dijkstra; it was not needed because every simple path is enumerated and scored anyway. Say so in the report.
- Dual output: `top_paths_by_score()` + `longest_paths()` — both needed because decay penalizes long chains, but long chains are the actual point of attack graph analysis.

---

## 5. Decisions Made — All Final, Do Not Re-Open

| # | Decision | Rationale |
|---|---|---|
| 1 | Rule 3 uses `<=` | Correct. See Section 4.4. Do not change. |
| 2 | Same-type pairs allowed | Each instance independently samples real NVD properties. Real scenario: public XSS (PR=NONE) → authenticated XSS (PR=LOW) → IDOR. Forcing different types would delete legitimate attack chains. |
| 3 | No tiered levels system | V2 user inputs all 9 raw CVSS sub-metric fields directly. No 3-tier dropdown abstraction. No CVSS score calculation. No `cvss_calculator.dart`. The UI is built around what the model needs. |
| 4 | V2 is the primary submission | V1 is documented baseline only. |
| 5 | Label balance is 44.4% | The 48.4% figure is stale. Current correct number is 44.4%. |
| 6 | Primary quality argument is not F1 delta | Lead with: (a) NVD-grounded per-type distributions, (b) rules map to CVSS v3.1 spec, (c) 11.2% relabeling on 5000 pairs vs. coarse type-only baseline. |
| 7 | Django API is stateless | `GET /api/health/`, `POST /api/predict-pair/`, `POST /api/build-attack-graph/`. Both POST endpoints receive raw V2 sub-metric fields. Vulnerability IDs are generated client-side (UUID v4). No database is used for inference. |
| 8 | Backend imports the ML modules directly | `backend/api/ml_service.py` puts `ml_engine/v2_production` on `sys.path` and imports `predict.py` / `build_attack_graph.py`. One source of truth for encoding; no copied logic, no subprocess. |
| 9 | Frontend state lives on the device | Vulnerability inventory and the `same_target` flag persist via `shared_preferences`. Nothing is stored server-side. |

---

## 6. Validation Completed (Use in Report)

- **NVD cross-tabs match security intuition:** XSS scope behaviour, CSRF interaction requirement, SSRF trust boundary crossing — all align with expected real-world distributions.
- **11.2% relabeling on 5000 pairs:** V2 is stricter than a type-pair-only baseline on 5.7% of pairs, looser on 5.5%. Overall positive rate barely changes (40.5% → 40.3%). This proves that the CVSS sub-metric granularity is doing real discriminative work — not just shifting the label balance.
- **`same_target` feature importance: 0.139 (XGBoost) / 0.149 (RF)** — top feature in both. Confirms the hard gate is structurally sound and not a no-op.
- **Rule 6 inputs (mid-tier ≈ 0.03–0.04)** — not disproportionately dominant. Rule 6 is justified as-is.

---

## 7. Work Completed & Next Steps

### Step 1 — Refresh Official Metrics — ✅ DONE
All 4 models retrained on scikit-learn 1.9 (Aug 31, 2026). The numbers in Section 4.6 are the official ones for the report.

### Step 2 — Django Backend — ✅ DONE

Lives in `backend/` (Django 6.1, DRF 3.18, django-cors-headers). Settings are dev-only: `DEBUG=True`, `ALLOWED_HOSTS=['*']`, `CORS_ALLOW_ALL_ORIGINS=True`.

- `api/ml_service.py` — loads `best_model_v2.joblib` + `feature_columns_v2.joblib` **once at import**; `api/apps.py` `ready()` triggers that import at startup and logs whether the model loaded.
- `api/serializers.py` — validates all 11 fields as choice fields using the exact training vocabulary (9 types; 5 input types: cookie/parameter/file/header/url; `exposes_session` ∈ {0,1}). Graph requests need 2–20 vulnerabilities with unique IDs.
- `api/views.py` — three endpoints. Validation errors → 400, model-not-loaded → 503, unexpected → 500.
- `api/tests.py` — 18 tests: `cd backend && python manage.py test api` → all pass.

#### `GET /api/health/`
```json
{ "status": "ok", "model_loaded": true }
```

#### `POST /api/predict-pair/`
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
    "input_type": "parameter"
  },
  "vuln_b": { "...same 11 fields..." },
  "same_target": true
}

// Response
{ "chainable": true, "probability": 0.8312 }
```

#### `POST /api/build-attack-graph/`
```json
// Request
{
  "vulnerabilities": [
    {"id": "<client uuid>", "type": "XSS", "...9 CVSS fields + exposes_session + input_type..."},
    {"id": "<client uuid>", "..."}
  ],
  "same_target": true
}

// Response
{
  "graph_stats": { "nodes": 3, "edges": 4, "threshold": 0.65, "total_paths": 6 },
  "edges": [ { "source": "<id>", "target": "<id>", "probability": 0.82 } ],
  "top_paths":     [ { "path": ["<id>", "<id>"], "hops": 1, "likelihood": 0.82, "impact": 0.45, "score": 0.31 } ],
  "longest_paths": [ "...same shape, sorted by hops desc then score desc..." ]
}
```

### Step 3 — Flutter Frontend — ✅ DONE

Lives in `frontend/` (package `vuln_chain_app`). Clean architecture per feature (`data/` → `domain/` → `presentation/`), `flutter_bloc`, `get_it` DI, `go_router`, `fpdart` `Either<String, T>` for errors, `equatable`, `shared_preferences`, `uuid`.

- **Routes:** `/` vulnerability inventory · `/add-vulnerability` · `/edit-vulnerability` (passes the entity via `extra`) · `/pair-analysis` · `/attack-graph`.
- **Vulnerability form:** every one of the 10 dropdown fields must be explicitly chosen (no defaults) + the `exposes_session` switch. Dropdown vocab lives in `lib/core/constants/vuln_constants.dart` and **must stay in sync with `backend/api/serializers.py`**.
- **`same_target`** is a single global switch on the inventory page, persisted, and sent with every pair/graph request.
- **Attack graph page** auto-builds on open, shows graph stats, and tabs between Top Paths and Longest Paths. Each node chip is clickable and opens a full details dialog.
- **Backend URL:** `lib/core/api/api_config.dart` → `http://127.0.0.1:8000/api` on Windows/web, `http://10.0.2.2:8000/api` on the Android emulator. Android manifest has `INTERNET` + `usesCleartextTraffic` for local HTTP.
- **Connection errors** (backend not running) surface as a readable "Unable to connect to the server" message rather than a raw exception.
- `flutter analyze` is clean.
- `test/widget_test.dart` is still Flutter's default counter smoke test, left as-is on purpose. It does not exercise the real app and will fail if run; a failing `flutter test` is **not** a regression signal for this project.

### Step 4 — Testing with Realistic Inputs — ✅ DONE

Manually entered findings from three known vulnerable apps:
- **DVWA** (Damn Vulnerable Web Application) — `docs/case_study/dvwa_findings.md`
- **bWAPP** — `docs/case_study/bwapp_findings.md`
- **OWASP Juice Shop** — `docs/case_study/juiceshop_findings.md`

CVSS v3.1 vectors are assigned by hand from each vulnerability's documented behaviour and cross-checked against typical NVD vectors for the same CWE. Automated scanner integration is out of scope; findings are entered manually.

**Done:** all three sheets — finding sets, expected chains (rule result + ML probability, validated against `best_model_v2.joblib`), gate demonstrations, curated graph subsets, and a cross-case summary (end of the Juice Shop sheet).

**In-app run (2026-11-17):** all findings were loaded into the app (Flutter web build + Django backend) and every documented pair (27) and graph (6) was run through the app's Pair Analysis and Attack Graph screens. **Every number matched the sheets exactly.** Each sheet now ends with a "Results in the app" section and a screenshot index; the PNGs are in `docs/case_study/screenshots/<app>/`. The findings were written directly into the app's local storage (same format the form saves, IDs matching the sheets) rather than typed in. One correction came out of the run: for DVWA and bWAPP, the Stored XSS → Weak Session → IDOR → File Upload path is #2 in Longest Paths, not #1. The sheets now say so.

**Optional, not done:** hands-on exploitation inside running DVWA / bWAPP / Juice Shop instances to confirm the hand-assigned vectors.

**Re-running the app in a browser:** start the backend with `python backend/manage.py runserver 127.0.0.1:8000`, build the web app with `flutter build web --release --no-web-resources-cdn` (in `frontend/`), then serve it with `python -m http.server 8080 --bind 127.0.0.1 --directory frontend/build/web` and open http://127.0.0.1:8080.

### Step 5 — Report — ✅ DONE

The report (`report/Project_Report_draft.docx`, JAIN CDOE June 2026 format, 66 pages) covers all the points below. It was emailed to the guide for review; he asked for two changes (guide name on the certificate, no Preamble divider page), both applied. Upload the PDF on the exam portal on exam day.

Points the report addresses:

- Metrics: Section 4.6. Quality argument: Section 6 (not the F1 delta).
- Be explicit about limitations (see `TECHNICAL_DEEP_DIVE.md` §9): no ground-truth chaining dataset; metrics measure rule reproduction.
- Deviations from the synopsis to explain:
  - DFS simple-path enumeration instead of Dijkstra (Section 4.7).
  - XGBoost added to the three classifiers originally proposed.
  - Evaluation uses manually entered DVWA / Juice Shop / bWAPP findings rather than live exploitation.
  - **No cross-validation.** Synopsis §3.3.4 promises it; `train_model_v2.py` uses a single stratified 80/20 split (`random_state=42`). Either add a k-fold run or state this plainly.
  - **The rule layer does not check the model's output at runtime.** Synopsis §3.1 says rule-based logic is "used to validate ML predictions". In the build, the rules label the training data, and the attack graph is driven only by model probabilities (see the DVWA sheet: D6 → D5 is rule-chainable but gets no edge). Explain this, or cite the bWAPP sheet's future-work idea of letting the rules override the model for known chains.
  - **Feature set changed.** The synopsis lists aggregate features (exploitability score, impact score, auth required, privilege level). V2 uses the 8 raw CVSS v3.1 sub-metrics instead — an improvement, but say so.
- Synopsis issues not to carry into the report:
  - Ou et al. is cited as 2005 in the text but 2006 (the CCS scalability paper) in the references. MulVAL itself is Ou, Govindavajhala & Appel, USENIX Security 2005.
  - Wang et al. "k-Zero Day Safety" is cited as 2008; the linked Springer chapter is ESORICS 2010.
  - The "Indigenous Research (Pakistan Context)" section does not fit a JAIN (Bengaluru) submission; replace it with Indian context (e.g. CERT-In, the DPDP Act 2023).

---

## 8. Environment

| Item | Detail |
|---|---|
| OS | Windows 11 |
| Editor | VSCode |
| Shell | PowerShell |
| Python | 3.14 in `venv/` at the repo root — created from the root `requirements.txt` |
| Flutter | stable channel |
| Working directory | Always `cd` into the relevant folder before running scripts (ML scripts use relative `models/` and `data/` paths) |
| Python command | `python script.py` (not `python3`) with the venv activated |

**Run everything:**
```powershell
# one-time
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# backend (terminal 1)
cd backend
python manage.py runserver

# frontend (terminal 2)
cd frontend
flutter pub get
flutter run -d windows      # or -d chrome, or an Android emulator
```

**PowerShell note:** `curl` in PowerShell is an alias for `Invoke-WebRequest`. For HTTP debugging, use `curl.exe` explicitly.

**NVD API key:** stored in `ml_engine/.env` (gitignored; see `.env.example`). It is used only by `fetch_nvd_data.py`, which does not need to be re-run.

---

## 9. What Is Done vs. What Remains

| Component | Status |
|---|---|
| V1 complete baseline | ✅ Done |
| NVD data pull (1350 rows) | ✅ Done |
| V2 chaining rules | ✅ Done |
| V2 dataset generation (2000 rows) | ✅ Done |
| V2 model training (XGBoost selected, 53 features) | ✅ Done |
| V2 predict.py | ✅ Done |
| V2 build_attack_graph.py | ✅ Done |
| Validation & cross-tab analysis | ✅ Done |
| Refresh final metrics (Step 1) | ✅ Done |
| Django REST API (Step 2) | ✅ Done — 18/18 tests pass |
| Flutter frontend (Step 3) | ✅ Done — `flutter analyze` clean |
| Case-study sheets for DVWA/bWAPP/Juice Shop (Step 4) | ✅ Done — model-validated |
| In-app case-study runs + screenshots (Step 4) | ✅ Done — all 27 pairs and 6 graphs match |
| Report writing (Step 5) | ✅ Done — reviewed by the guide |

---

*The full stack works end to end, the case studies are run and screenshotted, and the report is complete.*
