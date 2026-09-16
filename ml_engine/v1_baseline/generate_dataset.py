"""
generate_dataset.py

Generates a SYNTHETIC dataset of vulnerability PAIRS, labeled as
chainable (1) or not chainable (0), based on rule-of-thumb logic
derived from OWASP-style exploitation patterns.

IMPORTANT (be honest about this in your report):
This is not real-world incident data (no such labeled dataset exists
publicly). We are encoding expert knowledge as a labeling function,
then generating many randomized examples from it, so the ML model
has enough varied data to learn the underlying PATTERN rather than
memorize exact rows.
"""

import random
import pandas as pd

random.seed(42)  # reproducibility - same "random" data every run

# ----------------------------------------------------------------------
# 1. Define the universe of vulnerability types and their typical traits
# ----------------------------------------------------------------------
# For each vuln type we define TYPICAL ranges/values for its properties.
# When we generate a sample vuln of that type, we'll pick randomly
# within these ranges - this gives natural variation.

VULN_PROFILES = {
    "XSS":          {"exploit_range": (5, 9), "impact_range": (2, 5), "auth_required_prob": 0.1, "input_types": ["parameter", "cookie"], "exposes_session_prob": 0.7},
    "CSRF":         {"exploit_range": (4, 7), "impact_range": (3, 6), "auth_required_prob": 0.3, "input_types": ["cookie", "header"], "exposes_session_prob": 0.2},
    "IDOR":         {"exploit_range": (5, 8), "impact_range": (4, 7), "auth_required_prob": 0.6, "input_types": ["parameter", "url"], "exposes_session_prob": 0.1},
    "SQLi":         {"exploit_range": (6, 9), "impact_range": (6, 9), "auth_required_prob": 0.2, "input_types": ["parameter"], "exposes_session_prob": 0.3},
    "LFI":          {"exploit_range": (5, 8), "impact_range": (5, 8), "auth_required_prob": 0.2, "input_types": ["parameter", "file"], "exposes_session_prob": 0.1},
    "File Upload":  {"exploit_range": (4, 7), "impact_range": (5, 9), "auth_required_prob": 0.5, "input_types": ["file"], "exposes_session_prob": 0.05},
    "SSRF":         {"exploit_range": (5, 8), "impact_range": (5, 9), "auth_required_prob": 0.3, "input_types": ["parameter", "url"], "exposes_session_prob": 0.1},
    "Open Redirect":{"exploit_range": (3, 6), "impact_range": (1, 4), "auth_required_prob": 0.1, "input_types": ["url", "parameter"], "exposes_session_prob": 0.15},
    "Weak Session Handling": {"exploit_range": (3, 6), "impact_range": (4, 7), "auth_required_prob": 0.1, "input_types": ["cookie", "header"], "exposes_session_prob": 0.8},
}

PRIVILEGE_LEVELS = ["none", "user", "admin"]

VULN_TYPES = list(VULN_PROFILES.keys())

# ----------------------------------------------------------------------
# 2. Function to generate ONE random vulnerability instance of a given type
# ----------------------------------------------------------------------
def sample_vuln(vuln_type):
    profile = VULN_PROFILES[vuln_type]
    return {
        "type": vuln_type,
        "cvss_exploit": round(random.uniform(*profile["exploit_range"]), 1),
        "cvss_impact": round(random.uniform(*profile["impact_range"]), 1),
        "auth_required": 1 if random.random() < profile["auth_required_prob"] else 0,
        "input_type": random.choice(profile["input_types"]),
        "privilege": random.choice(PRIVILEGE_LEVELS),
        "exposes_session": 1 if random.random() < profile["exposes_session_prob"] else 0,
    }

# ----------------------------------------------------------------------
# 3. The LABELING FUNCTION - this is where your "expert rules" live.
#    This encodes the same logic described in the synopsis
#    (File Upload+LFI->RCE, XSS->Session Hijack, etc.)
# ----------------------------------------------------------------------
def is_chainable(vA, vB, same_scope):
    """
    Returns 1 if this pair SHOULD be considered chainable, else 0.
    Rules are deliberately similar to the ones in synopsis section 3.3.4.
    """
    if not same_scope:
        # if they don't even occur in the same app/session scope,
        # chaining is essentially impossible
        return 0

    types = {vA["type"], vB["type"]}

    # Rule 1: File Upload + LFI -> RCE
    if types == {"File Upload", "LFI"}:
        return 1

    # Rule 2: XSS -> Session Hijack (needs a session to hijack)
    if "XSS" in types and (vA.get("exposes_session") or vB.get("exposes_session")):
        return 1

    # Rule 3: SQLi -> Credential Dump -> Priv Esc (admin reachable)
    if "SQLi" in types and (vA["privilege"] == "admin" or vB["privilege"] == "admin"):
        return 1

    # Rule 4: SSRF -> Internal Service Access -> RCE
    if types == {"SSRF", "File Upload"} or types == {"SSRF", "LFI"}:
        return 1

    # Rule 5: IDOR -> Priv Esc (if either side touches admin-level resource)
    if "IDOR" in types and (vA["privilege"] == "admin" or vB["privilege"] == "admin"):
        return 1

    # Rule 6: CSRF + Weak Session Handling -> account takeover
    if types == {"CSRF", "Weak Session Handling"}:
        return 1

    # Rule 7: generic heuristic - low auth barrier on both + session exposure
    low_auth = (vA["auth_required"] == 0) and (vB["auth_required"] == 0)
    session_exposed = vA["exposes_session"] or vB["exposes_session"]
    if low_auth and session_exposed:
        return 1

    return 0


def generate_row():
    type_a, type_b = random.sample(VULN_TYPES, 2)  # two DIFFERENT vuln types
    vA = sample_vuln(type_a)
    vB = sample_vuln(type_b)
    same_scope = 1 if random.random() < 0.75 else 0  # most pairs assumed same app

    label = is_chainable(vA, vB, same_scope)

    # --- Add label noise: flip ~7% of labels randomly ---
    # Real-world data is never perfectly clean, and a model trained on
    # a 100%-clean synthetic dataset looks suspicious / overfits trivially.
    if random.random() < 0.07:
        label = 1 - label

    row = {
        "vulnA_type": vA["type"],
        "vulnA_cvss_exploit": vA["cvss_exploit"],
        "vulnA_cvss_impact": vA["cvss_impact"],
        "vulnA_auth_required": vA["auth_required"],
        "vulnA_input_type": vA["input_type"],
        "vulnA_privilege": vA["privilege"],
        "vulnA_exposes_session": vA["exposes_session"],

        "vulnB_type": vB["type"],
        "vulnB_cvss_exploit": vB["cvss_exploit"],
        "vulnB_cvss_impact": vB["cvss_impact"],
        "vulnB_auth_required": vB["auth_required"],
        "vulnB_input_type": vB["input_type"],
        "vulnB_privilege": vB["privilege"],
        "vulnB_exposes_session": vB["exposes_session"],

        "same_scope": same_scope,
        "chainable": label,
    }
    return row


if __name__ == "__main__":
    N_ROWS = 400  # generate more than 200 - we'll have plenty for train/test split

    rows = [generate_row() for _ in range(N_ROWS)]
    df = pd.DataFrame(rows)

    # drop exact duplicate rows (can happen with random generation)
    df = df.drop_duplicates().reset_index(drop=True)

    out_path = "data/vuln_pairs_dataset.csv"
    df.to_csv(out_path, index=False)

    print(f"Generated {len(df)} rows -> {out_path}")
    print("\nLabel balance:")
    print(df["chainable"].value_counts(normalize=True).round(2))
    print("\nFirst 5 rows:")
    print(df.head())
