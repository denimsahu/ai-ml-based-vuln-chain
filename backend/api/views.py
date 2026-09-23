"""
views.py

Django REST Framework API views for the ML-Based Vulnerability Chaining system.

Endpoints:
- POST /api/predict-pair/     — predict if a vulnerability pair is chainable
- POST /api/build-attack-graph/ — build full attack graph from a vulnerability list
- GET  /api/health/            — health check (model load status)
"""

import logging

from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status

from .serializers import PredictPairSerializer, BuildAttackGraphSerializer
from . import ml_service

logger = logging.getLogger(__name__)


class HealthCheckView(APIView):
    """
    GET /api/health/

    Returns the backend status and whether the ML model loaded successfully.
    Useful for the Flutter frontend to verify the backend is alive before
    making prediction requests.
    """

    def get(self, request):
        return Response({
            "status": "ok",
            "model_loaded": ml_service.is_model_loaded(),
        })


class PredictPairView(APIView):
    """
    POST /api/predict-pair/

    Accepts two vulnerabilities (each with 11 fields) and a same_target flag.
    Returns whether the pair is chainable and the ML model's confidence.

    Request body:
        {
            "vuln_a": { ...11 fields... },
            "vuln_b": { ...11 fields... },
            "same_target": true
        }

    Response (200):
        {
            "chainable": true,
            "probability": 0.83
        }
    """

    def post(self, request):
        serializer = PredictPairSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        data = serializer.validated_data

        try:
            result = ml_service.predict_pair(
                vuln_a=data["vuln_a"],
                vuln_b=data["vuln_b"],
                same_target=data["same_target"],
            )
            return Response(result)
        except RuntimeError as e:
            logger.error("ML service error in predict_pair: %s", e)
            return Response(
                {"error": str(e)},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        except Exception as e:
            logger.exception("Unexpected error in predict_pair")
            return Response(
                {"error": "Internal server error during prediction."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )


class BuildAttackGraphView(APIView):
    """
    POST /api/build-attack-graph/

    Accepts a list of vulnerabilities (each with id + 11 fields) and a
    same_target flag. Evaluates all ordered pairs, builds a directed attack
    graph, and returns ranked paths.

    Request body:
        {
            "vulnerabilities": [
                {"id": "vuln-001", ...11 fields...},
                {"id": "vuln-002", ...11 fields...}
            ],
            "same_target": true
        }

    Response (200):
        {
            "graph_stats": { "nodes": 3, "edges": 4, "threshold": 0.65, "total_paths": 6 },
            "edges": [ {"source": "...", "target": "...", "probability": 0.82} ],
            "top_paths": [ {"path": [...], "hops": 1, "likelihood": 0.82, "impact": 0.45, "score": 0.31} ],
            "longest_paths": [ ... ]
        }
    """

    def post(self, request):
        serializer = BuildAttackGraphSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        data = serializer.validated_data

        try:
            result = ml_service.build_graph(
                vulnerabilities=data["vulnerabilities"],
                same_target=data["same_target"],
            )
            return Response(result)
        except RuntimeError as e:
            logger.error("ML service error in build_graph: %s", e)
            return Response(
                {"error": str(e)},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        except Exception as e:
            logger.exception("Unexpected error in build_graph")
            return Response(
                {"error": "Internal server error during graph construction."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )