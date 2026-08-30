"""
train_model.py

Loads the synthetic vulnerability-pair dataset, prepares it for ML
(encoding categorical columns to numbers), trains three classifiers
(Decision Tree, Random Forest, Logistic Regression), evaluates each
on a held-out test set, and saves the best-performing model to disk.
"""

import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, roc_auc_score, confusion_matrix
)

# ----------------------------------------------------------------------
# 1. Load the dataset
# ----------------------------------------------------------------------
df = pd.read_csv("data/vuln_pairs_dataset.csv")
print(f"Loaded {len(df)} rows, {df.shape[1]} columns\n")

# ----------------------------------------------------------------------
# 2. Separate features (X) from the label (y)
# ----------------------------------------------------------------------
# y = what we want to PREDICT (chainable: 0 or 1)
# X = everything else (the properties of vulnA and vulnB, same_scope)
y = df["chainable"]
X = df.drop(columns=["chainable"])

# ----------------------------------------------------------------------
# 3. Encode categorical columns to numbers
# ----------------------------------------------------------------------
# ML models can't work with text like "XSS" or "cookie" directly.
# pd.get_dummies() converts each category into its own 0/1 column.
# e.g. vulnA_type=XSS becomes: vulnA_type_XSS=1, vulnA_type_CSRF=0, ...
categorical_cols = [
    "vulnA_type", "vulnA_input_type", "vulnA_privilege",
    "vulnB_type", "vulnB_input_type", "vulnB_privilege",
]
X_encoded = pd.get_dummies(X, columns=categorical_cols)

print(f"After encoding: {X_encoded.shape[1]} feature columns")
print("(started with", X.shape[1], "columns, categorical ones got expanded)\n")

# ----------------------------------------------------------------------
# 4. Train/test split
# ----------------------------------------------------------------------
# We hold back 20% of the data that the model NEVER sees during training.
# This is how we check if it actually generalizes, not just memorizes.
X_train, X_test, y_train, y_test = train_test_split(
    X_encoded, y, test_size=0.2, random_state=42, stratify=y
)
print(f"Train set: {len(X_train)} rows | Test set: {len(X_test)} rows\n")

# ----------------------------------------------------------------------
# 5. Define the three models from the synopsis
# ----------------------------------------------------------------------
models = {
    "Decision Tree": DecisionTreeClassifier(max_depth=6, random_state=42),
    "Random Forest": RandomForestClassifier(n_estimators=200, max_depth=8, random_state=42),
    "Logistic Regression": LogisticRegression(max_iter=1000),
}

# ----------------------------------------------------------------------
# 6. Train + evaluate each model
# ----------------------------------------------------------------------
results = []
trained_models = {}

for name, model in models.items():
    model.fit(X_train, y_train)               # TRAINING happens here
    y_pred = model.predict(X_test)             # predict on UNSEEN test data
    y_proba = model.predict_proba(X_test)[:, 1]  # probability of class "1"

    metrics = {
        "Model": name,
        "Accuracy": accuracy_score(y_test, y_pred),
        "Precision": precision_score(y_test, y_pred),
        "Recall": recall_score(y_test, y_pred),
        "F1": f1_score(y_test, y_pred),
        "ROC-AUC": roc_auc_score(y_test, y_proba),
    }
    results.append(metrics)
    trained_models[name] = model

    print(f"--- {name} ---")
    for k, v in metrics.items():
        if k != "Model":
            print(f"  {k}: {v:.3f}")
    print(f"  Confusion Matrix:\n{confusion_matrix(y_test, y_pred)}\n")

# ----------------------------------------------------------------------
# 7. Summary table + pick the best model (by F1 score)
# ----------------------------------------------------------------------
results_df = pd.DataFrame(results).sort_values("F1", ascending=False)
print("=== Summary (sorted by F1) ===")
print(results_df.to_string(index=False))

best_model_name = results_df.iloc[0]["Model"]
best_model = trained_models[best_model_name]
print(f"\nBest model: {best_model_name}")

# ----------------------------------------------------------------------
# 8. Save the best model + the column structure (needed later for
#    encoding new incoming data the same way)
# ----------------------------------------------------------------------
joblib.dump(best_model, "models/best_model.joblib")
joblib.dump(list(X_encoded.columns), "models/feature_columns.joblib")
print("\nSaved best model -> models/best_model.joblib")
print("Saved feature column list -> models/feature_columns.joblib")

# ----------------------------------------------------------------------
# 9. Feature importance (only works for tree-based models)
#    This tells us WHICH features the model relied on most.
# ----------------------------------------------------------------------
if hasattr(best_model, "feature_importances_"):
    importances = pd.Series(
        best_model.feature_importances_, index=X_encoded.columns
    ).sort_values(ascending=False)
    print("\nTop 10 most important features:")
    print(importances.head(10).to_string())
