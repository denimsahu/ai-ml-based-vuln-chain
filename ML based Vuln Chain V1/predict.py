"""
predict.py

Loads the trained model and lets you test it on a BRAND NEW vulnerability
pair you define yourself - not from the training data. This shows how
the whole pipeline is actually used once training is done.
"""

import pandas as pd
import joblib

# ----------------------------------------------------------------------
# 1. Load the saved model + the exact column structure it was trained on
# ----------------------------------------------------------------------
model = joblib.load("models/best_model.joblib")
feature_columns = joblib.load("models/feature_columns.joblib")

print(f"Loaded model: {type(model).__name__}")
print(f"Expects {len(feature_columns)} feature columns\n")


# ----------------------------------------------------------------------
# 2. Helper: turn ONE new vulnerability pair (as plain dicts) into the
#    same encoded row format the model was trained on.
# ----------------------------------------------------------------------
def prepare_input(vulnA: dict, vulnB: dict, same_scope: int) -> pd.DataFrame:
    """
    vulnA / vulnB should look like:
    {
        "type": "XSS",
        "cvss_exploit": 7.5,
        "cvss_impact": 4.0,
        "auth_required": 0,
        "input_type": "cookie",
        "privilege": "none",
        "exposes_session": 1,
    }
    """
    row = {
        "vulnA_type": vulnA["type"],
        "vulnA_cvss_exploit": vulnA["cvss_exploit"],
        "vulnA_cvss_impact": vulnA["cvss_impact"],
        "vulnA_auth_required": vulnA["auth_required"],
        "vulnA_input_type": vulnA["input_type"],
        "vulnA_privilege": vulnA["privilege"],
        "vulnA_exposes_session": vulnA["exposes_session"],

        "vulnB_type": vulnB["type"],
        "vulnB_cvss_exploit": vulnB["cvss_exploit"],
        "vulnB_cvss_impact": vulnB["cvss_impact"],
        "vulnB_auth_required": vulnB["auth_required"],
        "vulnB_input_type": vulnB["input_type"],
        "vulnB_privilege": vulnB["privilege"],
        "vulnB_exposes_session": vulnB["exposes_session"],

        "same_scope": same_scope,
    }

    df_row = pd.DataFrame([row])

    # one-hot encode the SAME categorical columns as during training
    categorical_cols = [
        "vulnA_type", "vulnA_input_type", "vulnA_privilege",
        "vulnB_type", "vulnB_input_type", "vulnB_privilege",
    ]
    df_encoded = pd.get_dummies(df_row, columns=categorical_cols)

    # CRITICAL STEP: align columns to match training exactly.
    # If this new pair uses a vuln type/category that creates a column
    # the model never saw, or is MISSING a column the model expects,
    # this fixes it by adding missing columns as 0 and dropping extras.
    df_aligned = df_encoded.reindex(columns=feature_columns, fill_value=0)

    return df_aligned


def predict_chain(vulnA: dict, vulnB: dict, same_scope: int):
    X_new = prepare_input(vulnA, vulnB, same_scope)
    prediction = model.predict(X_new)[0]           # 0 or 1
    probability = model.predict_proba(X_new)[0][1]  # probability of "1" (chainable)

    print(f"Pair: {vulnA['type']} + {vulnB['type']} (same_scope={same_scope})")
    print(f"  -> Predicted chainable: {bool(prediction)}")
    print(f"  -> Chaining probability: {probability:.2%}")
    print()
    return prediction, probability


# ----------------------------------------------------------------------
# 3. TEST IT: try a few pairs, including ones NOT explicitly in your
#    hand-written rules, to see how the model generalizes.
# ----------------------------------------------------------------------
if __name__ == "__main__":

    print("=== Test 1: Classic case straight from your rules ===")
    # XSS that exposes a session, low auth barrier -> should predict chainable
    predict_chain(
        vulnA={"type": "XSS", "cvss_exploit": 7.0, "cvss_impact": 3.5,
               "auth_required": 0, "input_type": "cookie", "privilege": "none",
               "exposes_session": 1},
        vulnB={"type": "Weak Session Handling", "cvss_exploit": 4.0, "cvss_impact": 5.0,
               "auth_required": 0, "input_type": "cookie", "privilege": "none",
               "exposes_session": 1},
        same_scope=1,
    )

    print("=== Test 2: Same pair, but DIFFERENT scope ===")
    # identical vulns as Test 1, but same_scope=0 this time
    predict_chain(
        vulnA={"type": "XSS", "cvss_exploit": 7.0, "cvss_impact": 3.5,
               "auth_required": 0, "input_type": "cookie", "privilege": "none",
               "exposes_session": 1},
        vulnB={"type": "Weak Session Handling", "cvss_exploit": 4.0, "cvss_impact": 5.0,
               "auth_required": 0, "input_type": "cookie", "privilege": "none",
               "exposes_session": 1},
        same_scope=0,
    )

    print("=== Test 3: Unrelated low-risk pair (should be NOT chainable) ===")
    predict_chain(
        vulnA={"type": "Open Redirect", "cvss_exploit": 4.0, "cvss_impact": 2.0,
               "auth_required": 1, "input_type": "url", "privilege": "user",
               "exposes_session": 0},
        vulnB={"type": "CSRF", "cvss_exploit": 5.0, "cvss_impact": 4.0,
               "auth_required": 1, "input_type": "header", "privilege": "user",
               "exposes_session": 0},
        same_scope=1,
    )

    print("=== Test 4: An AMBIGUOUS/edge case not directly in your rules ===")
    # SSRF + Open Redirect: not one of your explicit rule combos,
    # but has SOME risky properties (session exposure) - see what the
    # model does here vs a rigid if/else rule engine (which would just say 0)
    predict_chain(
        vulnA={"type": "SSRF", "cvss_exploit": 6.5, "cvss_impact": 6.0,
               "auth_required": 0, "input_type": "parameter", "privilege": "none",
               "exposes_session": 0},
        vulnB={"type": "Open Redirect", "cvss_exploit": 4.5, "cvss_impact": 2.5,
               "auth_required": 0, "input_type": "url", "privilege": "none",
               "exposes_session": 1},
        same_scope=1,
    )
