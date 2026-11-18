"""
predict.py (V2)

Loads the trained V2 model + feature column list, and predicts whether a
pair of vulnerabilities is chainable. Mirrors V1's predict.py design:
encode new input the same way training data was encoded, then reindex to
the exact training column set so the model sees a compatible shape.

V2's per-vulnerability schema (9 fields, vs. V1's 7):
    type                  (string, one of the 9 types)
    attack_vector         (string: PHYSICAL/LOCAL/ADJACENT_NETWORK/NETWORK)
    attack_complexity     (string: LOW/HIGH)
    privileges_required   (string: NONE/LOW/HIGH)
    user_interaction       (string: NONE/REQUIRED)
    scope                 (string: UNCHANGED/CHANGED)
    confidentiality       (string: NONE/LOW/HIGH)
    integrity             (string: NONE/LOW/HIGH)
    availability          (string: NONE/LOW/HIGH)
    exposes_session       (0/1)
    input_type            (string: cookie/parameter/file/header/url)

This is richer than V1's 7-field schema (which used two aggregate
cvss_exploit/cvss_impact numbers) -- see docs/TECHNICAL_DEEP_DIVE.md §5 for why.
"""

import pandas as pd
import joblib

MODEL_PATH = "models/best_model_v2.joblib"
FEATURE_COLUMNS_PATH = "models/feature_columns_v2.joblib"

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
CATEGORICAL_FIELDS = ["type", "attack_complexity", "user_interaction", "scope", "input_type"]


def prepare_input(vulnA: dict, vulnB: dict, same_target: bool, feature_columns: list) -> pd.DataFrame:
    """Takes two vulnerability dicts + same_target flag, encodes them
    identically to training (ordinal fields mapped first, then one-hot on
    categorical fields), and reindexes to the exact training column set --
    this is the step that makes new/unseen input compatible with the
    trained model, same role as V1's reindex step."""
    row = {"same_target": int(same_target)}
    for prefix, v in (("vulnA_", vulnA), ("vulnB_", vulnB)):
        for field, rank_map in ORDINAL_FIELDS.items():
            row[prefix + field] = rank_map[v[field]]
        for field in CATEGORICAL_FIELDS:
            row[prefix + field] = v[field]
        row[prefix + "exposes_session"] = v["exposes_session"]

    df = pd.DataFrame([row])
    cat_cols = [prefix + f for prefix in ("vulnA_", "vulnB_") for f in CATEGORICAL_FIELDS]
    df = pd.get_dummies(df, columns=cat_cols)

    # Reindex to match the exact training columns -- any one-hot category
    # not present in this single row gets filled with 0, any column this
    # row doesn't need is dropped. Critical for shape compatibility.
    df = df.reindex(columns=feature_columns, fill_value=0)
    return df


def predict_chain(vulnA: dict, vulnB: dict, same_target: bool, model, feature_columns: list) -> tuple:
    X = prepare_input(vulnA, vulnB, same_target, feature_columns)
    pred = model.predict(X)[0]
    prob = model.predict_proba(X)[0][1]
    return bool(pred), prob


def main():
    model = joblib.load(MODEL_PATH)
    feature_columns = joblib.load(FEATURE_COLUMNS_PATH)

    # --- Test cases (mirrors V1's demo of 4 cases, including an edge case
    # not covered by any explicit rule, to show graded uncertainty) ---

    test_cases = [
        {
            "name": "File Upload -> LFI (clear RCE chain, high-integrity upload)",
            "vulnA": {"type": "File Upload", "attack_vector": "NETWORK", "attack_complexity": "LOW",
                      "privileges_required": "NONE", "user_interaction": "NONE", "scope": "CHANGED",
                      "confidentiality": "HIGH", "integrity": "HIGH", "availability": "HIGH",
                      "exposes_session": 0, "input_type": "file"},
            "vulnB": {"type": "LFI", "attack_vector": "NETWORK", "attack_complexity": "LOW",
                      "privileges_required": "NONE", "user_interaction": "NONE", "scope": "UNCHANGED",
                      "confidentiality": "HIGH", "integrity": "NONE", "availability": "NONE",
                      "exposes_session": 0, "input_type": "parameter"},
            "same_target": True,
        },
        {
            "name": "XSS -> session hijack (Scope=CHANGED, session exposed)",
            "vulnA": {"type": "XSS", "attack_vector": "NETWORK", "attack_complexity": "LOW",
                      "privileges_required": "NONE", "user_interaction": "REQUIRED", "scope": "CHANGED",
                      "confidentiality": "LOW", "integrity": "LOW", "availability": "NONE",
                      "exposes_session": 1, "input_type": "parameter"},
            "vulnB": {"type": "CSRF", "attack_vector": "NETWORK", "attack_complexity": "LOW",
                      "privileges_required": "NONE", "user_interaction": "REQUIRED", "scope": "UNCHANGED",
                      "confidentiality": "NONE", "integrity": "LOW", "availability": "NONE",
                      "exposes_session": 1, "input_type": "cookie"},
            "same_target": True,
        },
        {
            "name": "Not chainable (different targets, hard gate)",
            "vulnA": {"type": "SQLi", "attack_vector": "NETWORK", "attack_complexity": "LOW",
                      "privileges_required": "NONE", "user_interaction": "NONE", "scope": "UNCHANGED",
                      "confidentiality": "HIGH", "integrity": "HIGH", "availability": "HIGH",
                      "exposes_session": 0, "input_type": "parameter"},
            "vulnB": {"type": "IDOR", "attack_vector": "NETWORK", "attack_complexity": "LOW",
                      "privileges_required": "LOW", "user_interaction": "NONE", "scope": "UNCHANGED",
                      "confidentiality": "LOW", "integrity": "NONE", "availability": "NONE",
                      "exposes_session": 0, "input_type": "parameter"},
            "same_target": False,
        },
        {
            "name": "Edge case: SSRF + Open Redirect (no explicit rule covers this pair)",
            "vulnA": {"type": "SSRF", "attack_vector": "NETWORK", "attack_complexity": "LOW",
                      "privileges_required": "NONE", "user_interaction": "NONE", "scope": "CHANGED",
                      "confidentiality": "LOW", "integrity": "NONE", "availability": "LOW",
                      "exposes_session": 0, "input_type": "parameter"},
            "vulnB": {"type": "Open Redirect", "attack_vector": "NETWORK", "attack_complexity": "LOW",
                      "privileges_required": "NONE", "user_interaction": "REQUIRED", "scope": "UNCHANGED",
                      "confidentiality": "NONE", "integrity": "LOW", "availability": "NONE",
                      "exposes_session": 0, "input_type": "url"},
            "same_target": True,
        },
    ]

    for case in test_cases:
        pred, prob = predict_chain(case["vulnA"], case["vulnB"], case["same_target"], model, feature_columns)
        print(f"{case['name']}")
        print(f"  Prediction: {'CHAINABLE' if pred else 'NOT chainable'} (probability: {prob:.3f})")
        print()


if __name__ == "__main__":
    main()
