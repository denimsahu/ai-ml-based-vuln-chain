# ML Engine — AI/ML Research & Training Pipeline

This directory contains the complete Machine Learning pipeline for vulnerability chaining prediction.

## Structure

```
ml_engine/
├── .env.example          ← NVD API key template (copy to .env)
├── requirements.txt      ← Python dependencies
├── v1_baseline/          ← V1 proof-of-concept — DO NOT MODIFY
│   ├── data/             ← 400-row synthetic dataset
│   ├── models/           ← Trained V1 models (Random Forest best)
│   ├── generate_dataset.py
│   ├── train_model.py
│   ├── predict.py
│   └── build_attack_graph.py
│
└── v2_production/        ← V2 primary pipeline — ML LAYER COMPLETE
    ├── data/
    │   ├── nvd_real_cvss_data.csv      ← 1,350 real NVD CVEs (150/type × 9 types)
    │   └── vuln_pairs_dataset_v2.csv   ← 2,000 synthetic pairs (44.4% chainable)
    ├── models/
    │   ├── best_model_v2.joblib        ← XGBoost — production model
    │   ├── feature_columns_v2.joblib   ← 53 feature column names
    │   ├── random_forest_v2.joblib     ← Benchmark model
    │   ├── decision_tree_v2.joblib     ← Benchmark model
    │   ├── logistic_regression_v2.joblib← Benchmark model
    │   └── xgboost_v2.joblib           ← Same as best_model_v2
    │
    │ --- Core inference (USED BY DJANGO BACKEND) ---
    ├── predict.py                ← Two-step encoding + pair prediction
    ├── build_attack_graph.py     ← NetworkX graph construction & scoring
    │
    │ --- Optional / one-time pipeline scripts ---
    ├── fetch_nvd_data.py         ← Pull real CVEs from NVD API
    ├── generate_dataset_v2.py    ← Generate synthetic pair dataset
    ├── train_model_v2.py         ← Train & benchmark all 4 models
    └── is_chainable_v2.py        ← Ground-truth labeling rules
```

## Running Scripts

All scripts use **relative paths** (`models/`, `data/`). Always `cd` into the script's directory before running:

```bash
# V2 (primary)
cd ml_engine/v2_production
python predict.py
python build_attack_graph.py

# V1 (baseline reference only)
cd ml_engine/v1_baseline
python predict.py
python build_attack_graph.py
```

## Optional Pipeline (only if retraining)

These scripts do **not** need to run for the application to work. The trained models in `models/` are the final artifacts.

```bash
cd ml_engine/v2_production

# 1. Pull fresh NVD data (requires API key in .env)
python fetch_nvd_data.py

# 2. Generate new synthetic dataset
python generate_dataset_v2.py

# 3. Retrain all models
python train_model_v2.py
```

## How Django Uses This

The Django backend imports the inference logic and model artifacts:
- **Model files:** `ml_engine/v2_production/models/best_model_v2.joblib` and `feature_columns_v2.joblib`
- **Encoding logic:** The two-step encoding (ordinal mapping → one-hot) from `predict.py` is replicated in Django's service layer
- Models are loaded **once at startup** via Django's `AppConfig.ready()` hook
