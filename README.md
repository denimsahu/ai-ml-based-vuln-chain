# AI & ML-Based Vulnerability Chaining for Web Application Penetration Testing

> **MCA Semester 4 Capstone Project** — JAIN (Deemed-to-be University), Bengaluru

## Overview

Traditional vulnerability scanners report individual security flaws in isolation. In reality, attackers **chain multiple low/medium-severity vulnerabilities together** to achieve critical impact — session hijacking, privilege escalation, and remote code execution.

This project uses **Machine Learning** to predict which vulnerability pairs are chainable, and **graph algorithms** to construct multi-step attack paths, giving penetration testers a view of compound risk that flat vulnerability lists miss.

## Architecture

```
┌────────────────────────────────────────────────────────┐
│                    Flutter Frontend                     │
│  Vulnerability inventory · Pair analysis · Attack graph │
│  (clean architecture + BLoC, state persisted locally)   │
└──────────────────────┬─────────────────────────────────┘
                       │ REST API (JSON)
┌──────────────────────▼─────────────────────────────────┐
│                    Django Backend                       │
│  GET  /api/health/                                      │
│  POST /api/predict-pair/                                │
│  POST /api/build-attack-graph/                          │
│  (Imports the ML engine directly, loads model once,     │
│   stateless inference — no database needed)             │
└──────────────────────┬─────────────────────────────────┘
                       │ predict.py + build_attack_graph.py
┌──────────────────────▼─────────────────────────────────┐
│                    ML Engine                            │
│  XGBoost classifier (F1=0.869, ROC-AUC=0.929)           │
│  NVD-grounded CVSS v3.1 features (53 columns)           │
│  NetworkX attack graph construction & path scoring      │
└────────────────────────────────────────────────────────┘
```

## Project Structure

```
ai-ml-based-vuln-chain/           ← Monorepo root
├── README.md                     ← You are here
├── requirements.txt              ← Python dependencies (ML engine + Django backend)
├── pyrightconfig.json            ← IDE import resolution for ml_engine/v2_production
│
├── docs/                         ← Project documentation
│   ├── MCA Project Synopsis.pdf
│   ├── PROJECT_HANDOFF.md        ← Status, decisions, API contract, next steps
│   ├── TECHNICAL_DEEP_DIVE.md    ← How the ML and graph layers work
│   └── case_study/               ← DVWA / bWAPP / Juice Shop findings + expected results
│
├── report/                       ← Final project report (Word document)
│
├── supporting_material/          ← Not part of the project itself (mostly kept local)
│   ├── college_session_2026-08-08/ ← Session recording + transcript
│   └── sample_reports/           ← Older sample reports, for format reference
│
├── ml_engine/                    ← AI/ML research & training pipeline
│   ├── README.md
│   ├── .env.example              ← NVD API key template
│   ├── v1_baseline/              ← V1 proof-of-concept (DO NOT MODIFY)
│   └── v2_production/            ← V2 primary ML pipeline
│       ├── data/                 ← NVD data + synthetic pairs dataset
│       ├── models/               ← Trained model artifacts (.joblib)
│       ├── predict.py            ← Inference logic (imported by Django)
│       ├── build_attack_graph.py ← Graph construction (imported by Django)
│       ├── fetch_nvd_data.py     ← [Optional] NVD data pull
│       ├── generate_dataset_v2.py← [Optional] Dataset generation
│       ├── train_model_v2.py     ← [Optional] Model training
│       └── is_chainable_v2.py    ← Ground-truth labeling rules
│
├── backend/                      ← Django REST API (see backend/README.md)
│   ├── manage.py
│   ├── config/                   ← settings, root urls
│   └── api/                      ← ml_service, serializers, views, urls, tests
│
└── frontend/                     ← Flutter app (see frontend/README.md)
    ├── pubspec.yaml
    └── lib/
        ├── main.dart
        ├── core/                 ← api client, constants, DI, router, theme, shared widgets
        └── features/             ← vulnerability, pair_analysis, attack_graph
```

## Tech Stack

| Layer        | Technology                                           |
| ------------ | ---------------------------------------------------- |
| Frontend     | Flutter (Dart) — flutter_bloc, go_router, get_it, fpdart |
| Backend      | Django 6 + Django REST Framework + django-cors-headers |
| ML Model     | XGBoost (scikit-learn compatible, joblib-serialized)  |
| Graph Engine | NetworkX                                             |
| Data Source  | NVD REST API (1,350 real CVEs)                       |

## Quick Start

All Python code shares one virtual environment and one `requirements.txt` at the repo root.

### 1. Python environment (once)
```bash
python -m venv venv
.\venv\Scripts\Activate.ps1          # PowerShell (use venv/bin/activate on macOS/Linux)
pip install -r requirements.txt
```

### 2. Backend (Django)
```bash
cd backend
python manage.py runserver           # serves http://127.0.0.1:8000/api/
python manage.py test api            # 18 tests
```

### 3. Frontend (Flutter)
```bash
cd frontend
flutter pub get
flutter run -d windows               # or -d chrome, or an Android emulator
```
The app talks to `http://127.0.0.1:8000/api` on desktop/web and `http://10.0.2.2:8000/api` on the Android emulator (see `frontend/lib/core/api/api_config.dart`).

### ML Engine (standalone, optional)
```bash
cd ml_engine/v2_production
python predict.py                    # Run test predictions
python build_attack_graph.py         # Build a demo attack graph
```

## Model Performance (V2 — Official Benchmarks)

| Model                  | F1        | ROC-AUC   | Accuracy  | Precision | Recall    |
| ---------------------- | --------- | --------- | --------- | --------- | --------- |
| **XGBoost (Selected)** | **0.869** | **0.929** | **0.885** | **0.879** | **0.859** |
| Random Forest          | 0.816     | 0.905     | 0.840     | 0.830     | 0.802     |
| Decision Tree          | 0.802     | 0.823     | 0.825     | 0.802     | 0.802     |
| Logistic Regression    | 0.736     | 0.842     | 0.772     | 0.756     | 0.718     |

## Status

ML engine, backend and frontend are complete and working end to end. Case studies for DVWA / bWAPP / OWASP Juice Shop have been run in the app; every result matched the sheets, and the screenshots are in `docs/case_study/screenshots/`. The final report is in `report/`. See `docs/PROJECT_HANDOFF.md` for full status.

## License

This project is an academic submission for MCA Semester 4 at Jain University.
