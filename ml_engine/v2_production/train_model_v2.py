"""
train_model_v2.py

Trains and compares Decision Tree, Random Forest, Logistic Regression, and XGBoost
on the V2 vulnerability-pair dataset (data/vuln_pairs_dataset_v2.csv).

Key difference from a naive port of V1's train_model.py: the CSV stores
CVSS sub-metrics as their original NVD strings ("NETWORK", "HIGH", etc.),
not pre-encoded as ordinals. If we ran pd.get_dummies() on the raw frame,
those ordinal fields would get silently one-hot-encoded too (since they're
strings), throwing away the ordinal relationship (NONE < LOW < HIGH) and
ballooning the column count back toward V1's original ~90-column problem.

So: ordinal fields are explicitly mapped through AV_RANK / PR_RANK / CIA_RANK
FIRST. Only the genuinely categorical fields (vuln type, input_type,
attack_complexity, user_interaction, scope) go through get_dummies().
"""

import os
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from xgboost import XGBClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix
)
import joblib

DATA_PATH = "data/vuln_pairs_dataset_v2.csv"
MODEL_DIR = "models"

# Same rank dicts as is_chainable_v2.py / generate_dataset_v2.py -- must
# stay consistent with how the labels were generated.
AV_RANK = {"PHYSICAL": 0, "LOCAL": 1, "ADJACENT_NETWORK": 2, "NETWORK": 3}
CIA_RANK = {"NONE": 0, "LOW": 1, "HIGH": 2}
PR_RANK = {"HIGH": 0, "LOW": 1, "NONE": 2}

ORDINAL_FIELDS = {
    "attack_vector": AV_RANK,
    "privileges_required": PR_RANK,
    "confidentiality": CIA_RANK,
    "integrity": CIA_RANK,
    "availability": CIA_RANK,
}

# Everything else that's a string column is genuinely categorical (no
# inherent order) and should go through one-hot encoding instead.
CATEGORICAL_FIELDS = ["type", "attack_complexity", "user_interaction", "scope", "input_type"]


def load_and_encode(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)

    # --- Step 1: ordinal-encode BEFORE one-hot, for both vulnA_ and vulnB_ ---
    for prefix in ("vulnA_", "vulnB_"):
        for field, rank_map in ORDINAL_FIELDS.items():
            col = prefix + field
            df[col] = df[col].map(rank_map)
            assert df[col].isnull().sum() == 0, f"Unmapped value found in {col}"

    # --- Step 2: one-hot encode only the genuinely categorical columns ---
    cat_cols = [prefix + f for prefix in ("vulnA_", "vulnB_") for f in CATEGORICAL_FIELDS]
    df = pd.get_dummies(df, columns=cat_cols)

    return df


def main():
    df = load_and_encode(DATA_PATH)

    y = df["chainable"]
    X = df.drop(columns=["chainable"])

    print(f"Total feature columns after encoding: {X.shape[1]}")
    print(f"(V1 comparison: 43 feature columns)\n")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    models = {
        "Decision Tree": DecisionTreeClassifier(random_state=42),
        "Random Forest": RandomForestClassifier(random_state=42),
        "Logistic Regression": LogisticRegression(max_iter=1000, random_state=42),
        "XGBoost": XGBClassifier(
            random_state=42,
            eval_metric="logloss",
            n_estimators=100,
            max_depth=4,
            learning_rate=0.1
        ),
    }

    results = {}
    trained_models = {}

    for name, model in models.items():
        model.fit(X_train, y_train)
        preds = model.predict(X_test)
        probs = model.predict_proba(X_test)[:, 1]

        results[name] = {
            "Accuracy": accuracy_score(y_test, preds),
            "Precision": precision_score(y_test, preds),
            "Recall": recall_score(y_test, preds),
            "F1": f1_score(y_test, preds),
            "ROC-AUC": roc_auc_score(y_test, probs),
        }
        trained_models[name] = model

        print(f"=== {name} ===")
        for metric, val in results[name].items():
            print(f"  {metric}: {val:.3f}")
        print(f"  Confusion matrix:\n{confusion_matrix(y_test, preds)}")
        print()

    # --- Model Comparison Table ---
    results_df = pd.DataFrame(results).T.sort_values(by="F1", ascending=False)
    print("=== Summary Benchmark (Sorted by F1) ===")
    print(results_df.to_string())
    print()

    # Best model selection
    best_model_name = results_df.index[0]
    best_model = trained_models[best_model_name]
    print(f"--> Best Model Selected: {best_model_name} (F1: {results_df.loc[best_model_name, 'F1']:.3f}, ROC-AUC: {results_df.loc[best_model_name, 'ROC-AUC']:.3f})\n")

    # --- Feature importance ---
    if hasattr(best_model, "feature_importances_"):
        importances = pd.Series(best_model.feature_importances_, index=X.columns)
        importances = importances.sort_values(ascending=False)

        print(f"=== Top 15 feature importances ({best_model_name}) ===")
        print(importances.head(15))
        print()

    # --- Save models ---
    os.makedirs(MODEL_DIR, exist_ok=True)
    for name, model in trained_models.items():
        fname = name.lower().replace(" ", "_")
        joblib.dump(model, f"{MODEL_DIR}/{fname}_v2.joblib")

    # Save best model + feature columns
    joblib.dump(best_model, f"{MODEL_DIR}/best_model_v2.joblib")
    joblib.dump(list(X.columns), f"{MODEL_DIR}/feature_columns_v2.joblib")

    print(f"\nAll models saved to {MODEL_DIR}/")
    print(f"Best model ({best_model_name}) + feature column list saved to {MODEL_DIR}/best_model_v2.joblib")


if __name__ == "__main__":
    main()
