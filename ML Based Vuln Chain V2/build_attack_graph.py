"""
build_attack_graph.py (V2)

Takes a list of vulnerabilities (with unique IDs) + a global same_target
flag, scores every ORDERED pair with the trained V2 model (direction
matters -- A chaining into B differs from B into A), keeps edges above
EDGE_THRESHOLD, then builds a directed graph and enumerates attack paths.

Mirrors V1's design decisions:
- EDGE_THRESHOLD = 0.65 (not 0.5) -- V1 found 0.5 produced a near-fully-
  connected graph (17/20 edges on a 5-vuln test case), too permissive.
  0.65 keeps only genuinely confident edges.
- Implements the synopsis's exact scoring formulas:
    path_likelihood = product of edge probabilities along the path
    path_impact     = 1 - product of (1 - normalized_impact) per node
    path_score      = path_likelihood * path_impact * LAMBDA_DECAY^hops
- Dual output, per V1's fix for the decay-formula bias toward short chains:
    top_paths_by_score()  -- most confident/dangerous, favors short chains
    longest_paths()       -- deepest multi-step chains, sorted by hop count
                             first then score, to surface escalation
                             narratives the pure-score ranking would hide.

Impact normalization: V2 has no single "impact" field per vulnerability
(unlike V1's cvss_impact 0-10 number). We derive a per-vulnerability
impact proxy from the CIA triad, matching the real CVSS Impact sub-score
spirit: normalized_impact = mean(confidentiality, integrity, availability)
on the 0-2 CIA_RANK scale, rescaled to 0-1.
"""

import itertools
import networkx as nx
import joblib
import pandas as pd

from predict import prepare_input, ORDINAL_FIELDS, CATEGORICAL_FIELDS, CIA_RANK

MODEL_PATH = "models/best_model_v2.joblib"
FEATURE_COLUMNS_PATH = "models/feature_columns_v2.joblib"

EDGE_THRESHOLD = 0.65   # same value V1 settled on after tuning
MAX_HOPS = 4
LAMBDA_DECAY = 0.85


def normalized_impact(vuln: dict) -> float:
    """Impact proxy from the CIA triad, rescaled to 0-1 (CIA_RANK max is 2)."""
    scores = [CIA_RANK[vuln[f]] for f in ("confidentiality", "integrity", "availability")]
    return (sum(scores) / len(scores)) / max(CIA_RANK.values())


def score_all_pairs(vulns: dict, same_target: bool, model, feature_columns: list) -> nx.DiGraph:
    """vulns: dict of {vuln_id: vuln_dict}. Scores every ORDERED pair
    (permutations, not combinations -- direction matters) and keeps edges
    where probability >= EDGE_THRESHOLD."""
    G = nx.DiGraph()
    for vid, v in vulns.items():
        G.add_node(vid, **v, impact=normalized_impact(v))

    for a_id, b_id in itertools.permutations(vulns.keys(), 2):
        vulnA, vulnB = vulns[a_id], vulns[b_id]
        X = prepare_input(vulnA, vulnB, same_target, feature_columns)
        prob = model.predict_proba(X)[0][1]
        if prob >= EDGE_THRESHOLD:
            G.add_edge(a_id, b_id, probability=prob)

    return G


def path_likelihood(G: nx.DiGraph, path: list) -> float:
    likelihood = 1.0
    for u, v in zip(path[:-1], path[1:]):
        likelihood *= G.edges[u, v]["probability"]
    return likelihood


def path_impact(G: nx.DiGraph, path: list) -> float:
    """1 - product of (1 - normalized_impact) per node -- aggregated risk,
    same formula as V1/the synopsis."""
    product = 1.0
    for node in path:
        product *= (1 - G.nodes[node]["impact"])
    return 1 - product


def path_score(G: nx.DiGraph, path: list) -> float:
    hops = len(path) - 1
    return path_likelihood(G, path) * path_impact(G, path) * (LAMBDA_DECAY ** hops)


def enumerate_paths(G: nx.DiGraph, max_hops: int = MAX_HOPS) -> list:
    """All simple paths up to max_hops between any two distinct nodes,
    each scored with likelihood/impact/score."""
    all_paths = []
    nodes = list(G.nodes)
    for source, target in itertools.permutations(nodes, 2):
        for path in nx.all_simple_paths(G, source, target, cutoff=max_hops):
            if len(path) < 2:
                continue
            all_paths.append({
                "path": path,
                "hops": len(path) - 1,
                "likelihood": path_likelihood(G, path),
                "impact": path_impact(G, path),
                "score": path_score(G, path),
            })
    return all_paths


def top_paths_by_score(paths: list, n: int = 10) -> list:
    """Most confident/dangerous paths -- favors short high-confidence chains."""
    return sorted(paths, key=lambda p: p["score"], reverse=True)[:n]


def longest_paths(paths: list, n: int = 10) -> list:
    """Deepest multi-step chains -- sorted by hop count first, then score.
    Surfaces escalation narratives the pure-score ranking would bury."""
    return sorted(paths, key=lambda p: (p["hops"], p["score"]), reverse=True)[:n]


def format_path(p: dict) -> str:
    chain = " -> ".join(p["path"])
    return f"{chain}  [hops={p['hops']}, likelihood={p['likelihood']:.3f}, impact={p['impact']:.3f}, score={p['score']:.3f}]"


def main():
    model = joblib.load(MODEL_PATH)
    feature_columns = joblib.load(FEATURE_COLUMNS_PATH)

    # --- Demo: a 5-vulnerability test case (same shape as V1's tuning test) ---
    vulns = {
        "V1": {"type": "Weak Session Handling", "attack_vector": "NETWORK", "attack_complexity": "LOW",
               "privileges_required": "NONE", "user_interaction": "NONE", "scope": "UNCHANGED",
               "confidentiality": "LOW", "integrity": "LOW", "availability": "NONE",
               "exposes_session": 1, "input_type": "cookie"},
        "V2": {"type": "XSS", "attack_vector": "NETWORK", "attack_complexity": "LOW",
               "privileges_required": "NONE", "user_interaction": "REQUIRED", "scope": "CHANGED",
               "confidentiality": "LOW", "integrity": "LOW", "availability": "NONE",
               "exposes_session": 1, "input_type": "parameter"},
        "V3": {"type": "IDOR", "attack_vector": "NETWORK", "attack_complexity": "LOW",
               "privileges_required": "LOW", "user_interaction": "NONE", "scope": "UNCHANGED",
               "confidentiality": "HIGH", "integrity": "LOW", "availability": "NONE",
               "exposes_session": 0, "input_type": "parameter"},
        "V4": {"type": "File Upload", "attack_vector": "NETWORK", "attack_complexity": "LOW",
               "privileges_required": "LOW", "user_interaction": "NONE", "scope": "CHANGED",
               "confidentiality": "HIGH", "integrity": "HIGH", "availability": "HIGH",
               "exposes_session": 0, "input_type": "file"},
        "V5": {"type": "LFI", "attack_vector": "NETWORK", "attack_complexity": "LOW",
               "privileges_required": "NONE", "user_interaction": "NONE", "scope": "UNCHANGED",
               "confidentiality": "HIGH", "integrity": "NONE", "availability": "NONE",
               "exposes_session": 0, "input_type": "parameter"},
    }
    same_target = True

    G = score_all_pairs(vulns, same_target, model, feature_columns)
    print(f"Graph built: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges "
          f"(threshold={EDGE_THRESHOLD})")
    print(f"Possible directed edges: {len(vulns) * (len(vulns) - 1)}")
    print()

    print("=== Edges (probability >= threshold) ===")
    for u, v, data in G.edges(data=True):
        print(f"  {u} -> {v}  (p={data['probability']:.3f})")
    print()

    paths = enumerate_paths(G)
    print(f"Total simple paths found (up to {MAX_HOPS} hops): {len(paths)}")
    print()

    print("=== Top paths by score (most confident/dangerous) ===")
    for p in top_paths_by_score(paths):
        print(f"  {format_path(p)}")
    print()

    print("=== Longest paths (deepest escalation chains) ===")
    for p in longest_paths(paths):
        print(f"  {format_path(p)}")


if __name__ == "__main__":
    main()
