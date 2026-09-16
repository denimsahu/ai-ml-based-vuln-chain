# AI & ML-Based Vulnerability Chaining for Web Application Penetration Testing

> **MCA Semester 4 Capstone Project**

## Overview

Traditional vulnerability scanners report individual security flaws in isolation. In reality, attackers **chain multiple low/medium-severity vulnerabilities together** to achieve critical impact — session hijacking, privilege escalation, and remote code execution.

This project uses **Machine Learning** to predict which vulnerability pairs are chainable, and **graph algorithms** to construct multi-step attack paths, giving penetration testers a view of compound risk that flat vulnerability lists miss.

## Architecture

```
┌────────────────────────────────────────────────────────┐
│                    Flutter Frontend                     │
│  (Vulnerability input, pair analysis, graph display)   │
└──────────────────────┬─────────────────────────────────┘
                       │ REST API (JSON)
┌──────────────────────▼─────────────────────────────────┐
│                    Django Backend                       │
│  POST /api/predict-pair/                               │
│  POST /api/build-attack-graph/                         │
│  (Loads ML model at startup, stateless inference)      │
└──────────────────────┬─────────────────────────────────┘
                       │ joblib model + feature columns
┌──────────────────────▼─────────────────────────────────┐
│                    ML Engine                            │
│  XGBoost classifier (F1=0.869, ROC-AUC=0.929)         │
│  NVD-grounded CVSS v3.1 features (53 columns)         │
│  NetworkX attack graph construction                    │
└────────────────────────────────────────────────────────┘
```

## Project Structure

```
ai-ml-based-vuln-chain/           ← Monorepo root
├── .gitignore
├── README.md                     ← You are here
│
├── docs/                         ← Project documentation
│   ├── MCA Project Synopsis.pdf
│   ├── PROJECT_HANDOFF.md
│   └── TECHNICAL_DEEP_DIVE.md
│
├── ml_engine/                    ← AI/ML research & training pipeline
│   ├── README.md
│   ├── requirements.txt
│   ├── .env.example              ← NVD API key template
│   ├── v1_baseline/              ← V1 proof-of-concept (DO NOT MODIFY)
│   └── v2_production/            ← V2 primary ML pipeline
│       ├── data/                 ← NVD data + synthetic pairs dataset
│       ├── models/               ← Trained model artifacts (.joblib)
│       ├── predict.py            ← Inference logic (used by Django)
│       ├── build_attack_graph.py ← Graph construction (used by Django)
│       ├── fetch_nvd_data.py     ← [Optional] NVD data pull
│       ├── generate_dataset_v2.py← [Optional] Dataset generation
│       ├── train_model_v2.py     ← [Optional] Model training
│       └── is_chainable_v2.py    ← Ground-truth labeling rules
│
├── backend/                      ← Django REST API
│   └── (to be initialized)
│
└── frontend/                     ← Flutter app
    └── (to be initialized)
```

## Tech Stack

| Layer       | Technology                                        |
| ----------- | ------------------------------------------------- |
| Frontend    | Flutter (Dart)                                    |
| Backend     | Django + Django REST Framework                    |
| ML Model    | XGBoost (scikit-learn compatible, joblib-serialized) |
| Graph Engine| NetworkX                                          |
| Data Source  | NVD REST API (1,350 real CVEs)                   |

## Quick Start

### ML Engine (standalone testing)
```bash
cd ml_engine/v2_production
python predict.py              # Run test predictions
python build_attack_graph.py   # Build a demo attack graph
```

### Backend (Django)
```bash
cd backend
pip install -r requirements.txt
python manage.py runserver
```

### Frontend (Flutter)
```bash
cd frontend
flutter pub get
flutter run
```

## Model Performance (V2 — Official Benchmarks)

| Model               | F1    | ROC-AUC | Accuracy | Precision | Recall |
| -------------------- | ----- | ------- | -------- | --------- | ------ |
| **XGBoost (Selected)** | **0.869** | **0.929** | **0.885** | **0.879** | **0.859** |
| Random Forest        | 0.816 | 0.905   | 0.840    | 0.830     | 0.802  |
| Decision Tree        | 0.802 | 0.823   | 0.825    | 0.802     | 0.802  |
| Logistic Regression  | 0.736 | 0.842   | 0.772    | 0.756     | 0.718  |

## License

This project is an academic submission for MCA Semester 4 at Jain University.
