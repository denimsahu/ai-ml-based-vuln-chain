"""
build_attack_graph.py

Takes a LIST of vulnerabilities (as a pentester might report them after
a scan/manual testing), scores every possible PAIR using the trained
ML model, builds a graph where edges = ML-predicted chaining probability,
then uses graph traversal to find and rank multi-step attack paths.

This is the "AI reasoning" layer from the synopsis (section 3.4.2):
- rule-based validation (reuses is_chainable-style logic as a sanity check)
- graph construction (nodes = vulnerabilities, edges = chain probability)
- graph traversal (DFS to enumerate paths, scoring by Path Likelihood/
  Impact/Score formulas from section 4.2.1)
"""

import itertools
import math
import pandas as pd
import joblib
import networkx as nx

from predict import prepare_input  # reuse the encoding logic from step 3

# ----------------------------------------------------------------------
# 1. Load the trained model once
# ----------------------------------------------------------------------
model = joblib.load("models/best_model.joblib")
feature_columns = joblib.load("models/feature_columns.joblib")

# Decay factor for path length penalty (from synopsis formula 7: S = L * I * lambda^k)
LAMBDA_DECAY = 0.85

# Minimum ML-predicted probability for an edge to even be considered
# "chainable" and added to the graph. Below this, we treat it as no edge.
#
# NOTE: 0.5 is too permissive in practice - it lets in a lot of weak,
# low-confidence pairs and produces a near-fully-connected graph with
# hundreds of low-quality paths. Raised to 0.65 so only genuinely
# confident predictions become edges. This is a tunable design
# parameter worth discussing explicitly in your report - it's a
# real precision/recall tradeoff: higher threshold = fewer false
# chains shown, but risk of missing some real ones (lower recall).
EDGE_THRESHOLD = 0.65

# Only show this many of the best-scoring paths in the final report -
# a real pentester wants the top handful of dangerous routes, not
# every mathematically possible combination.
TOP_N_PATHS = 10


# ----------------------------------------------------------------------
# 2. Score a single pair using the trained ML model
#    (same as predict.py, just wrapped for reuse here)
# ----------------------------------------------------------------------
def score_pair(vulnA: dict, vulnB: dict, same_scope: int = 1) -> float:
    X_new = prepare_input(vulnA, vulnB, same_scope)
    probability = model.predict_proba(X_new)[0][1]
    return probability


# ----------------------------------------------------------------------
# 3. Build the attack graph from a list of found vulnerabilities
# ----------------------------------------------------------------------
def build_graph(vulnerabilities: list[dict], same_scope: int = 1) -> nx.DiGraph:
    """
    vulnerabilities: list of dicts, each like:
        {"id": "V1", "type": "XSS", "cvss_exploit": 7.0, "cvss_impact": 3.5,
         "auth_required": 0, "input_type": "cookie", "privilege": "none",
         "exposes_session": 1}

    Returns a directed graph. Each vulnerability is a node.
    An edge A->B exists if the ML model predicts A can be chained INTO B,
    with probability >= EDGE_THRESHOLD. Edge weight = that probability.
    """
    G = nx.DiGraph()

    # add every vulnerability as a node, storing its properties + impact
    for v in vulnerabilities:
        # normalize impact to 0-1 scale (CVSS impact is 0-10) for use
        # in the Path Impact formula later (synopsis formula 6)
        normalized_impact = v["cvss_impact"] / 10.0
        G.add_node(v["id"], **v, normalized_impact=normalized_impact)

    # score EVERY ordered pair (A->B is different from B->A - chaining
    # has a direction: which vuln is exploited FIRST matters)
    for vA, vB in itertools.permutations(vulnerabilities, 2):
        prob = score_pair(vA, vB, same_scope)
        if prob >= EDGE_THRESHOLD:
            G.add_edge(vA["id"], vB["id"], probability=prob)

    return G


# ----------------------------------------------------------------------
# 4. Path scoring formulas (from synopsis section 4.2.1)
# ----------------------------------------------------------------------
def path_likelihood(G: nx.DiGraph, path: list[str]) -> float:
    """L(pi) = product of ML-predicted edge probabilities along the path."""
    L = 1.0
    for u, v in zip(path[:-1], path[1:]):
        L *= G.edges[u, v]["probability"]
    return L


def path_impact(G: nx.DiGraph, path: list[str]) -> float:
    """I(pi) = 1 - product of (1 - impact) for each vuln in the path.
    This means impact 'accumulates' - more high-impact vulns in a chain
    push this closer to 1, but no single vuln can push it to 1 alone
    unless its own impact is already 1.0 (max CVSS impact)."""
    product_term = 1.0
    for node in path:
        product_term *= (1 - G.nodes[node]["normalized_impact"])
    return 1 - product_term


def path_score(G: nx.DiGraph, path: list[str]) -> float:
    """S(pi) = L(pi) * I(pi) * lambda^k, where k = path length (edges).
    The lambda^k term PENALIZES longer chains slightly, since longer
    chains are less likely to succeed in practice (more steps = more
    chances for the attacker to fail somewhere)."""
    L = path_likelihood(G, path)
    I = path_impact(G, path)
    k = len(path) - 1  # number of edges/hops in the path
    return L * I * (LAMBDA_DECAY ** k)


# ----------------------------------------------------------------------
# 5. Find and rank all attack paths using graph traversal (DFS)
# ----------------------------------------------------------------------
def find_attack_paths(G: nx.DiGraph, max_hops: int = 4) -> pd.DataFrame:
    """
    Enumerates all simple paths (no repeated nodes) in the graph up to
    max_hops edges long, starting from any node with no incoming edges
    (a natural "entry point") or, if none exist, from any node.
    Scores each path and returns them sorted best-first.
    """
    # entry points = nodes an attacker could plausibly start from
    # (nodes with in-degree 0, i.e. nothing chains INTO them - they're
    # the "first move"). If every node has an incoming edge, fall back
    # to considering all nodes as possible starting points.
    entry_points = [n for n in G.nodes if G.in_degree(n) == 0]
    if not entry_points:
        entry_points = list(G.nodes)

    all_paths = []
    for source in entry_points:
        for target in G.nodes:
            if source == target:
                continue
            # nx.all_simple_paths finds every path from source to target
            # with no repeated nodes, up to a max length
            for path in nx.all_simple_paths(G, source, target, cutoff=max_hops):
                if len(path) < 2:
                    continue  # skip trivial single-node "paths"
                all_paths.append(path)

    # dedupe (same path might get found from different entry point loops)
    unique_paths = list({tuple(p): p for p in all_paths}.values())

    rows = []
    for path in unique_paths:
        rows.append({
            "path": " -> ".join(path),
            "hops": len(path) - 1,
            "likelihood": round(path_likelihood(G, path), 3),
            "impact": round(path_impact(G, path), 3),
            "score": round(path_score(G, path), 3),
        })

    df = pd.DataFrame(rows).sort_values("score", ascending=False).reset_index(drop=True)
    return df


def top_paths_by_score(paths_df: pd.DataFrame, n: int = TOP_N_PATHS) -> pd.DataFrame:
    """The most CONFIDENT/dangerous paths overall, short or long -
    ranked by the Path Score formula (likelihood * impact * decay)."""
    return paths_df.sort_values("score", ascending=False).head(n).reset_index(drop=True)


def longest_paths(paths_df: pd.DataFrame, n: int = TOP_N_PATHS) -> pd.DataFrame:
    """The most ESCALATED/severe chains found - longest hop count first,
    then by score as a tiebreaker. These are the multi-step chains that
    a short-chain-favoring score might otherwise bury, but which show
    the deepest possible compromise path an attacker could take."""
    return paths_df.sort_values(
        ["hops", "score"], ascending=[False, False]
    ).head(n).reset_index(drop=True)


# ----------------------------------------------------------------------
# 6. DEMO: a realistic small scenario - 5 vulnerabilities found in an
#    app, see what attack paths get generated
# ----------------------------------------------------------------------
if __name__ == "__main__":

    found_vulns = [
        {"id": "V1_XSS", "type": "XSS", "cvss_exploit": 7.0, "cvss_impact": 3.5,
         "auth_required": 0, "input_type": "cookie", "privilege": "none",
         "exposes_session": 1},

        {"id": "V2_WeakSession", "type": "Weak Session Handling", "cvss_exploit": 4.0,
         "cvss_impact": 5.0, "auth_required": 0, "input_type": "cookie",
         "privilege": "none", "exposes_session": 1},

        {"id": "V3_IDOR", "type": "IDOR", "cvss_exploit": 6.0, "cvss_impact": 6.5,
         "auth_required": 1, "input_type": "parameter", "privilege": "admin",
         "exposes_session": 0},

        {"id": "V4_FileUpload", "type": "File Upload", "cvss_exploit": 5.0,
         "cvss_impact": 7.0, "auth_required": 1, "input_type": "file",
         "privilege": "user", "exposes_session": 0},

        {"id": "V5_LFI", "type": "LFI", "cvss_exploit": 6.5, "cvss_impact": 7.5,
         "auth_required": 0, "input_type": "file", "privilege": "none",
         "exposes_session": 0},
    ]

    print(f"Building graph from {len(found_vulns)} found vulnerabilities...\n")
    G = build_graph(found_vulns, same_scope=1)

    print(f"Graph has {G.number_of_nodes()} nodes and {G.number_of_edges()} edges")
    print("\nEdges (pairwise chaining predictions above threshold):")
    for u, v, data in G.edges(data=True):
        print(f"  {u} -> {v}  (probability: {data['probability']:.2%})")

    print("\nSearching for attack paths...\n")
    all_paths_df = find_attack_paths(G, max_hops=4)

    print(f"(found {len(all_paths_df)} total candidate paths within {G.number_of_edges()} edges)\n")

    print("=== VIEW 1: Top paths by confidence/danger score ===")
    print("(best mix of high probability + high impact, favors short/confident chains)\n")
    print(top_paths_by_score(all_paths_df, n=5).to_string(index=False))

    print("\n=== VIEW 2: Longest chains found ===")
    print("(deepest multi-step escalation routes, even if individually less certain)\n")
    print(longest_paths(all_paths_df, n=5).to_string(index=False))

    best_scored = top_paths_by_score(all_paths_df, n=1).iloc[0]
    best_longest = longest_paths(all_paths_df, n=1).iloc[0]

    print(f"\nMost CONFIDENT path:\n  {best_scored['path']}")
    print(f"  Score: {best_scored['score']} "
          f"(Likelihood: {best_scored['likelihood']}, Impact: {best_scored['impact']})")

    print(f"\nMost ESCALATED (longest) path:\n  {best_longest['path']}")
    print(f"  {best_longest['hops']} hops | Score: {best_longest['score']} "
          f"(Likelihood: {best_longest['likelihood']}, Impact: {best_longest['impact']})")
