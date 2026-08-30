"""
generate_dataset_v2.py

Generates the V2 synthetic vulnerability-PAIR dataset. Same overall
approach as V1's generate_dataset.py (expert-knowledge labeling function +
randomized sampling + ~7% label noise), but two things changed:

1. The 8 CVSS sub-metrics per vulnerability are bootstrap-sampled from the
   REAL per-type distributions in data/nvd_real_cvss_data.csv (pulled from
   NVD), not hand-guessed VULN_PROFILES ranges like V1 used.
2. The labeling function (is_chainable_v2) branches on that granularity
   instead of carrying it as unused decoration -- see is_chainable_v2.py
   for the full rule-by-rule rationale. Embedded here so this script is
   self-contained, matching V1's convention.

Fields NOT in NVD (exposes_session, input_type) are still synthesized with
hand-set per-type probabilities, same as V1 -- these are legitimately
outside what CVSS captures, so there's no "real data" to pull them from.
"""

import random
import csv
import pandas as pd

REAL_DATA_PATH = "data/nvd_real_cvss_data.csv"
OUTPUT_PATH = "data/vuln_pairs_dataset_v2.csv"

N_ROWS = 2000          # target dataset size (handoff target: 1500-3000)
SAME_TARGET_PROB = 0.75  # P(both vulns in this pair share a target/app)
NOISE_RATE = 0.07        # matches V1's noise rate

# --- Ordinal encodings (rank-based, agreed in the schema design step) ---
AV_RANK = {"PHYSICAL": 0, "LOCAL": 1, "ADJACENT_NETWORK": 2, "NETWORK": 3}
CIA_RANK = {"NONE": 0, "LOW": 1, "HIGH": 2}
PR_RANK = {"HIGH": 0, "LOW": 1, "NONE": 2}

# exposes_session probability per type -- hand-set, since NVD has no such
# field. Types where session hijack/theft is a classic outcome get a
# higher probability.
EXPOSES_SESSION_PROB = {
    "XSS": 0.70,
    "CSRF": 0.60,
    "Weak Session Handling": 0.80,
    "Open Redirect": 0.30,
    "IDOR": 0.30,
    "SQLi": 0.20,
    "SSRF": 0.15,
    "LFI": 0.15,
    "File Upload": 0.10,
}

# input_type weighted choices per type -- also hand-set (not in NVD data),
# reflecting the typical attack surface for that vuln type.
INPUT_TYPE_WEIGHTS = {
    "XSS": {"parameter": 0.4, "url": 0.3, "cookie": 0.2, "header": 0.1},
    "CSRF": {"cookie": 0.5, "parameter": 0.5},
    "IDOR": {"parameter": 0.5, "url": 0.5},
    "SQLi": {"parameter": 0.8, "header": 0.2},
    "LFI": {"parameter": 0.6, "file": 0.4},
    "File Upload": {"file": 1.0},
    "SSRF": {"parameter": 0.6, "url": 0.4},
    "Open Redirect": {"url": 0.7, "parameter": 0.3},
    "Weak Session Handling": {"cookie": 0.7, "header": 0.3},
}


def weighted_choice(weights: dict) -> str:
    items, probs = zip(*weights.items())
    return random.choices(items, weights=probs, k=1)[0]


def load_real_profiles(path: str) -> dict:
    """Group real NVD rows by type for bootstrap sampling."""
    df = pd.read_csv(path)
    return {t: g.to_dict("records") for t, g in df.groupby("vuln_type")}


def sample_vuln(vtype: str, real_profiles: dict) -> dict:
    """Build one vulnerability instance: real CVSS sub-metrics bootstrapped
    from an actual NVD CVE of this type, plus synthesized exposes_session
    and input_type."""
    real_row = dict(random.choice(real_profiles[vtype]))
    return {
        "type": vtype,
        "attack_vector": real_row["attack_vector"],
        "attack_complexity": real_row["attack_complexity"],
        "privileges_required": real_row["privileges_required"],
        "user_interaction": real_row["user_interaction"],
        "scope": real_row["scope"],
        "confidentiality": real_row["confidentiality"],
        "integrity": real_row["integrity"],
        "availability": real_row["availability"],
        "exposes_session": 1 if random.random() < EXPOSES_SESSION_PROB[vtype] else 0,
        "input_type": weighted_choice(INPUT_TYPE_WEIGHTS[vtype]),
        "source_cve": real_row["cve_id"],  # kept for traceability/debugging, not a model feature
    }


# --- Labeling function (see is_chainable_v2.py for full per-rule rationale) ---

def grants_credential_material(vuln: dict) -> bool:
    return (
        CIA_RANK[vuln["confidentiality"]] >= CIA_RANK["LOW"]
        or CIA_RANK[vuln["integrity"]] == CIA_RANK["HIGH"]
    )


def crosses_trust_boundary(vuln: dict) -> bool:
    return vuln["scope"] == "CHANGED"


def is_chainable_v2(vulnA: dict, vulnB: dict, same_target: bool) -> bool:
    if not same_target:
        return False

    tA, tB = vulnA["type"], vulnB["type"]

    if {tA, tB} == {"File Upload", "LFI"}:
        upload_vuln = vulnA if tA == "File Upload" else vulnB
        if CIA_RANK[upload_vuln["integrity"]] == CIA_RANK["HIGH"]:
            return True

    if "XSS" in (tA, tB):
        xss_vuln = vulnA if tA == "XSS" else vulnB
        other = vulnB if tA == "XSS" else vulnA
        if crosses_trust_boundary(xss_vuln) and other["exposes_session"] == 1:
            return True

    if {tA, tB} & {"SQLi", "IDOR"}:
        for grantor, target in ((vulnA, vulnB), (vulnB, vulnA)):
            if (
                grants_credential_material(grantor)
                and PR_RANK[target["privileges_required"]] <= PR_RANK["LOW"]
            ):
                return True

    if "SSRF" in (tA, tB) and ({tA, tB} & {"File Upload", "LFI"}):
        ssrf_vuln = vulnA if tA == "SSRF" else vulnB
        if crosses_trust_boundary(ssrf_vuln):
            return True

    if {tA, tB} == {"CSRF", "Weak Session Handling"}:
        csrf_vuln = vulnA if tA == "CSRF" else vulnB
        wsh_vuln = vulnB if tA == "CSRF" else vulnA
        if (
            csrf_vuln["user_interaction"] == "REQUIRED"
            and PR_RANK[wsh_vuln["privileges_required"]] == PR_RANK["NONE"]
        ):
            return True

    if (
        PR_RANK[vulnA["privileges_required"]] == PR_RANK["NONE"]
        and PR_RANK[vulnB["privileges_required"]] == PR_RANK["NONE"]
        and (vulnA["exposes_session"] == 1 or vulnB["exposes_session"] == 1)
    ):
        return True

    return False


def flatten_row(vulnA: dict, vulnB: dict, same_target: bool, label: bool) -> dict:
    row = {"same_target": int(same_target)}
    for prefix, v in (("vulnA", vulnA), ("vulnB", vulnB)):
        for k, val in v.items():
            if k == "source_cve":
                continue  # traceability only, not a feature -- excluded from the CSV
            row[f"{prefix}_{k}"] = val
    row["chainable"] = int(label)
    return row


def main():
    random.seed(42)
    real_profiles = load_real_profiles(REAL_DATA_PATH)
    types = list(real_profiles.keys())

    rows = []
    for _ in range(N_ROWS):
        tA, tB = random.choice(types), random.choice(types)
        vulnA = sample_vuln(tA, real_profiles)
        vulnB = sample_vuln(tB, real_profiles)
        same_target = random.random() < SAME_TARGET_PROB

        true_label = is_chainable_v2(vulnA, vulnB, same_target)
        # ~7% label noise, matching V1
        label = (not true_label) if random.random() < NOISE_RATE else true_label

        rows.append(flatten_row(vulnA, vulnB, same_target, label))

    df = pd.DataFrame(rows)
    df.to_csv(OUTPUT_PATH, index=False)

    n_chainable = df["chainable"].sum()
    print(f"Generated {len(df)} rows -> {OUTPUT_PATH}")
    print(f"Label balance: {n_chainable} chainable ({n_chainable/len(df)*100:.1f}%), "
          f"{len(df)-n_chainable} not chainable ({(1-n_chainable/len(df))*100:.1f}%)")
    print(f"Feature columns: {len(df.columns) - 1}")  # minus the label column


if __name__ == "__main__":
    main()
