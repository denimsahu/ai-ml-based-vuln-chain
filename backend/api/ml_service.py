"""
ml_service.py

Singleton service module that loads the trained V2 ML model and feature
columns ONCE at import time, and provides clean bridge functions for the
Django views to call.

Design decisions:
- Imports predict.py and build_attack_graph.py from ml_engine/v2_production/
  directly via sys.path manipulation (not subprocess), so there is one
  source of truth for the encoding.
- Model artifacts are loaded once — not per-request.
- Exposes two functions: predict_pair() and build_attack_graph().
"""

import sys
import os
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Path setup: add ml_engine/v2_production/ to sys.path so we can import
# predict.py and build_attack_graph.py directly.
# ---------------------------------------------------------------------------
# backend/ is BASE_DIR. ml_engine/v2_production/ is a sibling.
_BACKEND_DIR = Path(__file__).resolve().parent.parent          # backend/
_PROJECT_ROOT = _BACKEND_DIR.parent                            # ML based Vuln Chain/
_ML_ENGINE_DIR = _PROJECT_ROOT / "ml_engine" / "v2_production"
_MODELS_DIR = _ML_ENGINE_DIR / "models"

if str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

# ---------------------------------------------------------------------------
# Import ML engine modules (after path setup)
# ---------------------------------------------------------------------------
from predict import prepare_input, predict_chain, CIA_RANK  # noqa: E402
from build_attack_graph import (                              # noqa: E402
    score_all_pairs,
    enumerate_paths,
    top_paths_by_score,
    longest_paths,
    normalized_impact,
    EDGE_THRESHOLD,
)

# ---------------------------------------------------------------------------
# Model loading (singleton — happens once at import time)
# ---------------------------------------------------------------------------
import joblib  # noqa: E402

_MODEL_PATH = _MODELS_DIR / "best_model_v2.joblib"
_FEATURE_COLUMNS_PATH = _MODELS_DIR / "feature_columns_v2.joblib"

_model = None
_feature_columns = None
_load_error = None


def _load_model():
    """Load model artifacts. Called once at module import."""
    global _model, _feature_columns, _load_error
    try:
        _model = joblib.load(str(_MODEL_PATH))
        _feature_columns = joblib.load(str(_FEATURE_COLUMNS_PATH))
        logger.info(
            "ML model loaded successfully from %s (%d feature columns)",
            _MODEL_PATH,
            len(_feature_columns),
        )
    except Exception as e:
        _load_error = str(e)
        logger.error("Failed to load ML model: %s", e)


# Load immediately on import
_load_model()


def is_model_loaded() -> bool:
    """Check if the model was loaded successfully."""
    return _model is not None and _feature_columns is not None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def predict_pair(vuln_a: dict, vuln_b: dict, same_target: bool) -> dict:
    """
    Predict whether a pair of vulnerabilities is chainable.

    Args:
        vuln_a: dict with the 11 vulnerability fields
        vuln_b: dict with the 11 vulnerability fields
        same_target: bool indicating if both vulns target the same app

    Returns:
        {"chainable": bool, "probability": float}

    Raises:
        RuntimeError: if model is not loaded
    """
    if not is_model_loaded():
        raise RuntimeError(f"ML model not loaded: {_load_error}")

    chainable, probability = predict_chain(
        vuln_a, vuln_b, same_target, _model, _feature_columns
    )
    return {
        "chainable": chainable,
        "probability": round(float(probability), 4),
    }


def build_graph(vulnerabilities: list, same_target: bool) -> dict:
    """
    Build an attack graph from a list of vulnerabilities.

    Args:
        vulnerabilities: list of dicts, each with "id" + 11 vulnerability fields
        same_target: bool indicating if all vulns target the same app

    Returns:
        {
            "graph_stats": {"nodes": int, "edges": int, "threshold": float, "total_paths": int},
            "edges": [{"source": str, "target": str, "probability": float}, ...],
            "top_paths": [...],
            "longest_paths": [...]
        }

    Raises:
        RuntimeError: if model is not loaded
    """
    if not is_model_loaded():
        raise RuntimeError(f"ML model not loaded: {_load_error}")

    # Convert list to dict keyed by ID (what build_attack_graph.py expects)
    vulns_dict = {}
    for v in vulnerabilities:
        vid = v["id"]
        # Strip 'id' from the dict passed to the ML engine
        vuln_data = {k: v for k, v in v.items() if k != "id"}
        vulns_dict[vid] = vuln_data

    # Build the graph using the ML engine's function
    G = score_all_pairs(vulns_dict, same_target, _model, _feature_columns)

    # Extract edges with probabilities
    edges = [
        {
            "source": u,
            "target": v,
            "probability": round(float(data["probability"]), 4),
        }
        for u, v, data in G.edges(data=True)
    ]

    # Enumerate and rank paths
    all_paths = enumerate_paths(G)
    top = top_paths_by_score(all_paths)
    longest = longest_paths(all_paths)

    def serialize_path(p: dict) -> dict:
        return {
            "path": p["path"],
            "hops": p["hops"],
            "likelihood": round(float(p["likelihood"]), 4),
            "impact": round(float(p["impact"]), 4),
            "score": round(float(p["score"]), 4),
        }

    return {
        "graph_stats": {
            "nodes": G.number_of_nodes(),
            "edges": G.number_of_edges(),
            "threshold": EDGE_THRESHOLD,
            "total_paths": len(all_paths),
        },
        "edges": edges,
        "top_paths": [serialize_path(p) for p in top],
        "longest_paths": [serialize_path(p) for p in longest],
    }
